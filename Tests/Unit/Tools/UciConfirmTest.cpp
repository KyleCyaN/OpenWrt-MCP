// uci_confirm 工具的单元测试：确认、立即回滚、未知句柄、格式错误与权限检查。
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
#include "Tools/Tool.h"

#include <dirent.h>
#include <stddef.h>
#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/stat.h>
#include <unistd.h>

namespace Tools::UciConfirm {
extern const Tools::ToolSpec SPEC;
Base::Status ConfirmUciChange(
    Tools::ToolContext& context,
    const Json::JsonValue& arguments,
    Platform::UbusCall ubusCall,
    void* ubusContext,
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
using Platform::PendingUciChange;
using Platform::UciEdit;
using Platform::UciEditKind;
using Platform::UciOption;
using Platform::UciRollback;
using Policy::ToolGrants;
using Policy::ToolGuard;
using System::MonotonicMs;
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
          directory(stateDir)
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
        (void)toolName;
        (void)clientName;
        (void)detail;
    }

private:
    Array<TextView> writePaths;
    Array<TextView> runPaths;
    Array<TextView> services;
    Array<TextView> ubusMethods;
    Array<TextView> probeTargets;
    ToolGrants grants;
    const char* directory;
};

Status FakeUbusCall(
    void* context,
    const char* objectName,
    const char* methodName,
    const char* argumentsJson,
    int timeoutMs,
    TextBuffer& reply)
{
    (void)context;
    (void)argumentsJson;
    (void)timeoutMs;
    if (strcmp(objectName, "session") == 0 && strcmp(methodName, "create") == 0) {
        return reply.Append(View("{\"ubus_rpc_session\":\"0123456789abcdef0123456789abcdef\"}"));
    }
    return reply.Append(View("{}"));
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

bool CreateTempStateDir(char* stateDir, size_t stateDirBytes)
{
    const int written = snprintf(stateDir, stateDirBytes, "/tmp/openwrt-mcp-uci-confirm-XXXXXX");
    if (written < 0 || static_cast<size_t>(written) >= stateDirBytes) {
        return false;
    }
    return mkdtemp(stateDir) != nullptr;
}

Status CallConfirm(
    Arena& arena,
    TextBuffer& output,
    JsonDocument& argumentDocument,
    ToolGuard* guard,
    const char* argumentsJson)
{
    CHECK(argumentDocument.Parse(View(argumentsJson)).IsOk());
    ToolContext context = {arena, View("test-client"), MonotonicMs() + TEST_TIMEOUT_MS, guard};
    JsonWriter writer(output);
    return Tools::UciConfirm::ConfirmUciChange(context, argumentDocument.Root(), FakeUbusCall, nullptr, writer);
}

}

TEST_CASE(UciConfirmSpecAndCatalog)
{
    bool found = false;
    for (size_t index = 0; index < TOOL_COUNT; ++index) {
        if (strcmp(TOOL_CATALOG[index]->name, "uci_confirm") == 0) {
            found = true;
            break;
        }
    }
    CHECK(found);
    CHECK(Tools::UciConfirm::SPEC.risk == RiskLevel::RECOVERABLE);

    JsonDocument schemaDoc;
    CHECK(schemaDoc.Parse(View(Tools::UciConfirm::SPEC.inputSchema)).IsOk());
    CHECK(schemaDoc.Root().Type() == Json::JsonType::OBJECT);
}

TEST_CASE(UciConfirmRejectsMissingGuardAndInvalidArguments)
{
    Arena arena(DEFAULT_CHUNK_BYTES, DEFAULT_MAX_BYTES);

    {
        TextBuffer output(arena, OUTPUT_LIMIT);
        JsonDocument argDoc;
        const Status status = CallConfirm(arena, output, argDoc, nullptr, "{\"handle\":\"0123456789abcdef\"}");
        CHECK(status.code == StatusCode::PERMISSION_DENIED);
    }

    FakeGuard guard(arena, "/tmp");
    {
        TextBuffer output(arena, OUTPUT_LIMIT);
        JsonDocument argDoc;
        const Status status = CallConfirm(arena, output, argDoc, &guard, "{\"x\":1}");
        CHECK(status.code == StatusCode::INVALID_ARGUMENT);
    }
    {
        TextBuffer output(arena, OUTPUT_LIMIT);
        JsonDocument argDoc;
        const Status status = CallConfirm(arena, output, argDoc, &guard, "{}");
        CHECK(status.code == StatusCode::INVALID_ARGUMENT);
    }
    {
        TextBuffer output(arena, OUTPUT_LIMIT);
        JsonDocument argDoc;
        const Status status = CallConfirm(arena, output, argDoc, &guard, "{\"handle\":\"BAD_HANDLE\"}");
        CHECK(status.code == StatusCode::INVALID_ARGUMENT);
    }
    {
        TextBuffer output(arena, OUTPUT_LIMIT);
        JsonDocument argDoc;
        const Status status = CallConfirm(arena, output, argDoc, &guard, "{\"handle\":\"0123456789abcdef\",\"action\":\"invalid\"}");
        CHECK(status.code == StatusCode::INVALID_ARGUMENT);
    }
}

TEST_CASE(UciConfirmUnknownHandleReturnsNotFound)
{
    char stateDir[256];
    CHECK(CreateTempStateDir(stateDir, sizeof(stateDir)));

    Arena arena(DEFAULT_CHUNK_BYTES, DEFAULT_MAX_BYTES);
    FakeGuard guard(arena, stateDir);
    TextBuffer output(arena, OUTPUT_LIMIT);
    JsonDocument argDoc;
    const Status status = CallConfirm(arena, output, argDoc, &guard, "{\"handle\":\"0123456789abcdef\"}");
    CHECK(status.code == StatusCode::NOT_FOUND);

    RemoveDirectoryRecursive(stateDir);
}

TEST_CASE(UciConfirmAndRollbackPendingChanges)
{
    char stateDir[256];
    CHECK(CreateTempStateDir(stateDir, sizeof(stateDir)));

    Arena arena(DEFAULT_CHUNK_BYTES, DEFAULT_MAX_BYTES);
    FakeGuard guard(arena, stateDir);
    UciRollback rollback(stateDir, FakeUbusCall, nullptr);

    const TextView val = View("Router");
    const UciOption opt = {View("hostname"), &val, 1, false};
    Array<UciEdit> edits(arena);
    CHECK(edits.Push({UciEditKind::SET, View("system"), View("cfg01"), {nullptr, 0}, &opt, 1}).IsOk());

    PendingUciChange pending1 = {};
    CHECK(rollback.Apply(arena, edits, 60, MonotonicMs() + TEST_TIMEOUT_MS, pending1).IsOk());

    TextBuffer confirmArg(arena, 256);
    CHECK(confirmArg.Append(View("{\"handle\":\"")).IsOk());
    CHECK(confirmArg.Append(pending1.handle).IsOk());
    CHECK(confirmArg.Append(View("\"}")).IsOk());
    const char* confirmArgJson = nullptr;
    CHECK(confirmArg.ToCString(confirmArgJson).IsOk());

    TextBuffer confirmOut(arena, OUTPUT_LIMIT);
    JsonDocument confirmArgDoc;
    CHECK(CallConfirm(arena, confirmOut, confirmArgDoc, &guard, confirmArgJson).IsOk());

    JsonDocument confirmResultDoc;
    CHECK(confirmResultDoc.Parse(confirmOut.View()).IsOk());
    JsonValue stateNode;
    TextView stateText = {nullptr, 0};
    CHECK(confirmResultDoc.Root().FindMember("state", stateNode));
    CHECK(stateNode.GetText(stateText));
    CHECK(stateText.Equals(View("confirmed")));

    PendingUciChange pending2 = {};
    CHECK(rollback.Apply(arena, edits, 60, MonotonicMs() + TEST_TIMEOUT_MS, pending2).IsOk());

    TextBuffer rollbackArg(arena, 256);
    CHECK(rollbackArg.Append(View("{\"handle\":\"")).IsOk());
    CHECK(rollbackArg.Append(pending2.handle).IsOk());
    CHECK(rollbackArg.Append(View("\",\"action\":\"rollback\"}")).IsOk());
    const char* rollbackArgJson = nullptr;
    CHECK(rollbackArg.ToCString(rollbackArgJson).IsOk());

    TextBuffer rollbackOut(arena, OUTPUT_LIMIT);
    JsonDocument rollbackArgDoc;
    CHECK(CallConfirm(arena, rollbackOut, rollbackArgDoc, &guard, rollbackArgJson).IsOk());

    JsonDocument rollbackResultDoc;
    CHECK(rollbackResultDoc.Parse(rollbackOut.View()).IsOk());
    JsonValue rollbackStateNode;
    TextView rollbackStateText = {nullptr, 0};
    CHECK(rollbackResultDoc.Root().FindMember("state", rollbackStateNode));
    CHECK(rollbackStateNode.GetText(rollbackStateText));
    CHECK(rollbackStateText.Equals(View("rolled_back")));

    RemoveDirectoryRecursive(stateDir);
}
