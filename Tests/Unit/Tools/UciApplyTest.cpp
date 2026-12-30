// uci_apply 工具的单元测试：参数校验、错误脱敏、预览/确认/应用流程与权限检查。
// SPDX-License-Identifier: GPL-3.0-only

#include "Support/TestFramework.h"

#include "Base/Arena.h"
#include "Base/Array.h"
#include "Base/Status.h"
#include "Base/TextBuffer.h"
#include "Base/TextView.h"
#include "Json/JsonValue.h"
#include "Json/JsonWriter.h"
#include "Platform/UciRollback.h"
#include "Platform/UciStore.h"
#include "Policy/ToolGuard.h"
#include "System/Clock.h"
#include "Tools/ConfigChange.h"
#include "Tools/Tool.h"

#include <dirent.h>
#include <fcntl.h>
#include <stddef.h>
#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/stat.h>
#include <unistd.h>

namespace Tools::UciApply {
extern const Tools::ToolSpec SPEC;
Base::Status ApplyUciChanges(
    Tools::ToolContext& context,
    const Json::JsonValue& arguments,
    const Tools::ConfigChangeEnvironment* environment,
    Json::JsonWriter& result);
}

using Base::Arena;
using Base::Array;
using Base::Status;
using Base::StatusCode;
using Base::TextBuffer;
using Base::TextView;
using Json::JsonDocument;
using Json::JsonValue;
using Json::JsonWriter;
using Platform::UciDirectories;
using Policy::ToolGrants;
using Policy::ToolGuard;
using System::MonotonicMs;
using Tools::ConfigChangeEnvironment;
using Tools::RiskLevel;
using Tools::TOOL_CATALOG;
using Tools::TOOL_COUNT;
using Tools::ToolContext;
using Tools::ToolSpec;

namespace {

const size_t DEFAULT_CHUNK_BYTES = 4096;
const size_t DEFAULT_MAX_BYTES = 4194304;
const size_t OUTPUT_LIMIT = 262144;
const int64_t TEST_TIMEOUT_MS = 10000;

TextView View(const char* text)
{
    return TextView::FromCString(text);
}

class FakeGuard : public ToolGuard {
public:
    FakeGuard(Arena& arena, const char* stateDir)
        : writePaths(arena),
          runPaths(arena),
          services(arena),
          ubusMethods(arena),
          probeTargets(arena),
          grants{&writePaths, &runPaths, &services, &ubusMethods, &probeTargets},
          directory(stateDir),
          auditBuffer(arena, 4096)
    {
    }

    const ToolGrants& Grants() const override
    {
        return grants;
    }

    const char* StateDirectory() const override
    {
        return directory;
    }

    void RecordDetail(const char* toolName, TextView clientName, TextView detail) override
    {
        (void)clientName;
        (void)auditBuffer.Append(View(toolName));
        (void)auditBuffer.Append(View(":"));
        (void)auditBuffer.Append(detail);
        (void)auditBuffer.Append(View("\n"));
    }

    TextView AuditText() const
    {
        return auditBuffer.View();
    }

private:
    Array<TextView> writePaths;
    Array<TextView> runPaths;
    Array<TextView> services;
    Array<TextView> ubusMethods;
    Array<TextView> probeTargets;
    ToolGrants grants;
    const char* directory;
    TextBuffer auditBuffer;
};

struct FakeUbusState {
    int applyCount;
};

Status FakeUbusCall(
    void* context,
    const char* objectName,
    const char* methodName,
    const char* argumentsJson,
    int timeoutMs,
    TextBuffer& reply)
{
    (void)argumentsJson;
    (void)timeoutMs;
    FakeUbusState* state = static_cast<FakeUbusState*>(context);
    if (strcmp(objectName, "session") == 0 && strcmp(methodName, "create") == 0) {
        return reply.Append(View("{\"ubus_rpc_session\":\"0123456789abcdef0123456789abcdef\"}"));
    }
    if (strcmp(methodName, "apply") == 0) {
        if (state != nullptr) {
            ++state->applyCount;
        }
        return reply.Append(View("{}"));
    }
    return reply.Append(View("{}"));
}

bool WriteTextFile(const char* path, const char* content)
{
    const int fileDescriptor = open(path, O_WRONLY | O_CREAT | O_TRUNC | O_CLOEXEC, 0644);
    if (fileDescriptor < 0) {
        return false;
    }
    const size_t length = strlen(content);
    const ssize_t written = write(fileDescriptor, content, length);
    close(fileDescriptor);
    return written >= 0 && static_cast<size_t>(written) == length;
}

void RemoveDirectoryRecursive(const char* path)
{
    DIR* directory = opendir(path);
    if (directory == nullptr) {
        return;
    }
    struct dirent* entry = nullptr;
    while ((entry = readdir(directory)) != nullptr) {
        if (strcmp(entry->d_name, ".") == 0 || strcmp(entry->d_name, "..") == 0) {
            continue;
        }
        char childPath[512];
        const int written = snprintf(childPath, sizeof(childPath), "%s/%s", path, entry->d_name);
        if (written < 0 || static_cast<size_t>(written) >= sizeof(childPath)) {
            continue;
        }
        struct stat info = {};
        if (lstat(childPath, &info) == 0 && S_ISDIR(info.st_mode)) {
            RemoveDirectoryRecursive(childPath);
        } else {
            unlink(childPath);
        }
    }
    closedir(directory);
    rmdir(path);
}

bool CreateTempEnvironment(
    char* rootPath,
    size_t rootPathBytes,
    char* configDir,
    size_t configDirBytes,
    char* pendingDir,
    size_t pendingDirBytes,
    char* stateDir,
    size_t stateDirBytes,
    char* snapshotDir,
    size_t snapshotDirBytes)
{
    const int rootWritten = snprintf(rootPath, rootPathBytes, "/tmp/openwrt-mcp-uci-apply-XXXXXX");
    if (rootWritten < 0 || static_cast<size_t>(rootWritten) >= rootPathBytes) {
        return false;
    }
    if (mkdtemp(rootPath) == nullptr) {
        return false;
    }
    const int cWritten = snprintf(configDir, configDirBytes, "%s/config", rootPath);
    const int pWritten = snprintf(pendingDir, pendingDirBytes, "%s/pending", rootPath);
    const int sWritten = snprintf(stateDir, stateDirBytes, "%s/state", rootPath);
    const int nWritten = snprintf(snapshotDir, snapshotDirBytes, "%s/snapshot", rootPath);
    if (cWritten < 0 || static_cast<size_t>(cWritten) >= configDirBytes ||
        pWritten < 0 || static_cast<size_t>(pWritten) >= pendingDirBytes ||
        sWritten < 0 || static_cast<size_t>(sWritten) >= stateDirBytes ||
        nWritten < 0 || static_cast<size_t>(nWritten) >= snapshotDirBytes) {
        RemoveDirectoryRecursive(rootPath);
        return false;
    }
    if (mkdir(configDir, 0755) != 0 ||
        mkdir(pendingDir, 0755) != 0 ||
        mkdir(stateDir, 0755) != 0 ||
        mkdir(snapshotDir, 0755) != 0) {
        RemoveDirectoryRecursive(rootPath);
        return false;
    }
    char systemConfig[512];
    const int sysWritten = snprintf(systemConfig, sizeof(systemConfig), "%s/system", configDir);
    if (sysWritten < 0 || static_cast<size_t>(sysWritten) >= sizeof(systemConfig)) {
        RemoveDirectoryRecursive(rootPath);
        return false;
    }
    if (!WriteTextFile(systemConfig, "config system 'cfg01'\n\toption hostname 'OpenWrt'\n")) {
        RemoveDirectoryRecursive(rootPath);
        return false;
    }
    return true;
}

Status CallApply(
    Arena& arena,
    TextBuffer& output,
    JsonDocument& argumentDocument,
    ToolGuard* guard,
    const ConfigChangeEnvironment* environment,
    const char* argumentsJson)
{
    CHECK(argumentDocument.Parse(View(argumentsJson)).IsOk());
    ToolContext context = {arena, View("test-client"), MonotonicMs() + TEST_TIMEOUT_MS, guard};
    JsonWriter writer(output);
    return Tools::UciApply::ApplyUciChanges(context, argumentDocument.Root(), environment, writer);
}

}

TEST_CASE(UciApplySpecAndCatalog)
{
    bool found = false;
    for (size_t index = 0; index < TOOL_COUNT; ++index) {
        if (strcmp(TOOL_CATALOG[index]->name, "uci_apply") == 0) {
            found = true;
            break;
        }
    }
    CHECK(found);
    CHECK(Tools::UciApply::SPEC.risk == RiskLevel::DANGEROUS);

    JsonDocument schemaDoc;
    CHECK(schemaDoc.Parse(View(Tools::UciApply::SPEC.inputSchema)).IsOk());
    CHECK(schemaDoc.Root().Type() == Json::JsonType::OBJECT);
}

TEST_CASE(UciApplyRejectsMissingGuard)
{
    Arena arena(DEFAULT_CHUNK_BYTES, DEFAULT_MAX_BYTES);
    TextBuffer output(arena, OUTPUT_LIMIT);
    JsonDocument argDoc;
    const Status status = CallApply(
        arena,
        output,
        argDoc,
        nullptr,
        nullptr,
        "{\"changes\":[{\"action\":\"set\",\"config\":\"system\",\"section\":\"cfg01\",\"option\":\"hostname\",\"value\":\"Router\"}]}");
    CHECK(status.code == StatusCode::PERMISSION_DENIED);
}

TEST_CASE(UciApplyRejectsUnknownAndInvalidArguments)
{
    Arena arena(DEFAULT_CHUNK_BYTES, DEFAULT_MAX_BYTES);
    FakeGuard guard(arena, "/tmp");

    {
        TextBuffer output(arena, OUTPUT_LIMIT);
        JsonDocument argDoc;
        const Status status = CallApply(arena, output, argDoc, &guard, nullptr, "{\"x\":1}");
        CHECK(status.code == StatusCode::INVALID_ARGUMENT);
    }
    {
        TextBuffer output(arena, OUTPUT_LIMIT);
        JsonDocument argDoc;
        const Status status = CallApply(arena, output, argDoc, &guard, nullptr, "{}");
        CHECK(status.code == StatusCode::INVALID_ARGUMENT);
    }
    {
        TextBuffer output(arena, OUTPUT_LIMIT);
        JsonDocument argDoc;
        const Status status = CallApply(
            arena,
            output,
            argDoc,
            &guard,
            nullptr,
            "{\"changes\":[{\"action\":\"add\",\"config\":\"system\",\"options\":{\"bad\":\"x\"}}]}");
        CHECK(status.code == StatusCode::INVALID_ARGUMENT);
        size_t pos = 0;
        CHECK(View(status.message).Find(View("changes[0]"), pos));
    }
    {
        TextBuffer output(arena, OUTPUT_LIMIT);
        JsonDocument argDoc;
        const Status status = CallApply(
            arena,
            output,
            argDoc,
            &guard,
            nullptr,
            "{\"changes\":[{\"action\":\"add\",\"config\":\"system\",\"type\":\"system\",\"option\":\"hostname\"}]}");
        CHECK(status.code == StatusCode::INVALID_ARGUMENT);
    }
    {
        TextBuffer output(arena, OUTPUT_LIMIT);
        JsonDocument argDoc;
        const Status status = CallApply(
            arena,
            output,
            argDoc,
            &guard,
            nullptr,
            "{\"changes\":[{\"action\":\"set\",\"config\":\"system\",\"option\":\"hostname\",\"value\":\"a\"}]}");
        CHECK(status.code == StatusCode::INVALID_ARGUMENT);
    }
    {
        TextBuffer output(arena, OUTPUT_LIMIT);
        JsonDocument argDoc;
        const Status status = CallApply(
            arena,
            output,
            argDoc,
            &guard,
            nullptr,
            "{\"changes\":[{\"action\":\"set\",\"config\":\"system\",\"section\":\"cfg01\",\"option\":\"hostname\",\"value\":\"a\",\"values\":[\"b\"]}]}");
        CHECK(status.code == StatusCode::INVALID_ARGUMENT);
    }
    {
        TextBuffer output(arena, OUTPUT_LIMIT);
        JsonDocument argDoc;
        const Status status = CallApply(
            arena,
            output,
            argDoc,
            &guard,
            nullptr,
            "{\"changes\":[{\"action\":\"remove\",\"config\":\"system\",\"section\":\"cfg01\",\"value\":\"a\"}]}");
        CHECK(status.code == StatusCode::INVALID_ARGUMENT);
    }
}

TEST_CASE(UciApplyRejects201ChangesAndDoesNotLeakSecret)
{
    Arena arena(DEFAULT_CHUNK_BYTES, DEFAULT_MAX_BYTES);
    FakeGuard guard(arena, "/tmp");

    TextBuffer tooManyBuffer(arena, 65536);
    CHECK(tooManyBuffer.Append(View("{\"changes\":[")).IsOk());
    for (size_t index = 0; index < 201; ++index) {
        if (index > 0) {
            CHECK(tooManyBuffer.Append(View(",")).IsOk());
        }
        CHECK(tooManyBuffer.Append(View("{\"action\":\"remove\",\"config\":\"system\",\"section\":\"cfg01\"}")).IsOk());
    }
    CHECK(tooManyBuffer.Append(View("]}")).IsOk());
    const char* tooManyJson = nullptr;
    CHECK(tooManyBuffer.ToCString(tooManyJson).IsOk());

    TextBuffer output(arena, OUTPUT_LIMIT);
    JsonDocument argDoc;
    const Status tooManyStatus = CallApply(arena, output, argDoc, &guard, nullptr, tooManyJson);
    CHECK(tooManyStatus.code == StatusCode::INVALID_ARGUMENT);

    char rootPath[256];
    char configDir[256];
    char pendingDir[256];
    char stateDir[256];
    char snapshotDir[256];
    CHECK(CreateTempEnvironment(
        rootPath, sizeof(rootPath),
        configDir, sizeof(configDir),
        pendingDir, sizeof(pendingDir),
        stateDir, sizeof(stateDir),
        snapshotDir, sizeof(snapshotDir)));

    const UciDirectories dirs = {configDir, pendingDir};
    FakeUbusState ubusState = {0};
    const ConfigChangeEnvironment env = {&dirs, snapshotDir, FakeUbusCall, &ubusState};

    TextBuffer secretOutput(arena, OUTPUT_LIMIT);
    JsonDocument secretArgDoc;
    const Status secretStatus = CallApply(
        arena,
        secretOutput,
        secretArgDoc,
        &guard,
        &env,
        "{\"changes\":[{\"action\":\"set\",\"config\":\"system\",\"section\":\"cfg01\",\"option\":\"bad option!\",\"value\":\"FakeSecretValue123\"}]}");
    CHECK(secretStatus.code == StatusCode::INVALID_ARGUMENT);
    size_t pos = 0;
    CHECK(!View(secretStatus.message).Find(View("FakeSecretValue123"), pos));

    RemoveDirectoryRecursive(rootPath);
}

TEST_CASE(UciApplyRejectsProtectedConfig)
{
    char rootPath[256];
    char configDir[256];
    char pendingDir[256];
    char stateDir[256];
    char snapshotDir[256];
    CHECK(CreateTempEnvironment(
        rootPath, sizeof(rootPath),
        configDir, sizeof(configDir),
        pendingDir, sizeof(pendingDir),
        stateDir, sizeof(stateDir),
        snapshotDir, sizeof(snapshotDir)));

    Arena arena(DEFAULT_CHUNK_BYTES, DEFAULT_MAX_BYTES);
    FakeGuard guard(arena, stateDir);
    const UciDirectories dirs = {configDir, pendingDir};
    FakeUbusState ubusState = {0};
    const ConfigChangeEnvironment env = {&dirs, snapshotDir, FakeUbusCall, &ubusState};

    TextBuffer output(arena, OUTPUT_LIMIT);
    JsonDocument argDoc;
    const Status status = CallApply(
        arena,
        output,
        argDoc,
        &guard,
        &env,
        "{\"changes\":[{\"action\":\"set\",\"config\":\"openwrt-mcp\",\"section\":\"cfg01\",\"option\":\"enabled\",\"value\":\"1\"}]}");
    CHECK(status.code == StatusCode::PERMISSION_DENIED);

    RemoveDirectoryRecursive(rootPath);
}

TEST_CASE(UciApplyPreviewConfirmAndApply)
{
    char rootPath[256];
    char configDir[256];
    char pendingDir[256];
    char stateDir[256];
    char snapshotDir[256];
    CHECK(CreateTempEnvironment(
        rootPath, sizeof(rootPath),
        configDir, sizeof(configDir),
        pendingDir, sizeof(pendingDir),
        stateDir, sizeof(stateDir),
        snapshotDir, sizeof(snapshotDir)));

    const UciDirectories dirs = {configDir, pendingDir};
    FakeUbusState ubusState = {0};
    const ConfigChangeEnvironment env = {&dirs, snapshotDir, FakeUbusCall, &ubusState};

    Arena arena1(DEFAULT_CHUNK_BYTES, DEFAULT_MAX_BYTES);
    FakeGuard guard(arena1, stateDir);
    TextBuffer previewOutput(arena1, OUTPUT_LIMIT);
    JsonDocument previewArgDoc;
    const Status previewStatus = CallApply(
        arena1,
        previewOutput,
        previewArgDoc,
        &guard,
        &env,
        "{\"changes\":[{\"action\":\"set\",\"config\":\"system\",\"section\":\"cfg01\",\"option\":\"hostname\",\"value\":\"RouterNew\"}]}");
    CHECK(previewStatus.IsOk());
    CHECK_INT(0, ubusState.applyCount);

    JsonDocument previewDoc;
    CHECK(previewDoc.Parse(previewOutput.View()).IsOk());
    JsonValue appliedNode;
    bool applied = true;
    CHECK(previewDoc.Root().FindMember("applied", appliedNode));
    CHECK(appliedNode.GetBool(applied));
    CHECK(!applied);
    JsonValue codeNode;
    TextView confirmCode = {nullptr, 0};
    CHECK(previewDoc.Root().FindMember("confirmCode", codeNode));
    CHECK(codeNode.GetText(confirmCode));
    CHECK(confirmCode.length > 0);
    JsonValue noticeNode;
    CHECK(previewDoc.Root().FindMember("notice", noticeNode));

    TextBuffer confirmArgBuffer(arena1, 1024);
    CHECK(confirmArgBuffer.Append(View("{\"changes\":[{\"action\":\"set\",\"config\":\"system\",\"section\":\"cfg01\",\"option\":\"hostname\",\"value\":\"RouterNew\"}],\"confirm_code\":\"")).IsOk());
    CHECK(confirmArgBuffer.Append(confirmCode).IsOk());
    CHECK(confirmArgBuffer.Append(View("\"}")).IsOk());
    const char* confirmArgJson = nullptr;
    CHECK(confirmArgBuffer.ToCString(confirmArgJson).IsOk());

    Arena arena2(DEFAULT_CHUNK_BYTES, DEFAULT_MAX_BYTES);
    TextBuffer applyOutput(arena2, OUTPUT_LIMIT);
    JsonDocument applyArgDoc;
    const Status applyStatus = CallApply(arena2, applyOutput, applyArgDoc, &guard, &env, confirmArgJson);
    CHECK(applyStatus.IsOk());
    CHECK_INT(1, ubusState.applyCount);

    JsonDocument applyDoc;
    CHECK(applyDoc.Parse(applyOutput.View()).IsOk());
    JsonValue handleNode;
    TextView handleText = {nullptr, 0};
    CHECK(applyDoc.Root().FindMember("handle", handleNode));
    CHECK(handleNode.GetText(handleText));
    CHECK_UINT(16, handleText.length);

    RemoveDirectoryRecursive(rootPath);
}
