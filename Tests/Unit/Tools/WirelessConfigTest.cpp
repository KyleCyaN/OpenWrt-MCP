// wireless_config 工具的单元测试：参数校验、预览与确认码、密码脱敏、警告与回滚环境。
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

#include <errno.h>
#include <fcntl.h>
#include <stddef.h>
#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/stat.h>
#include <unistd.h>

namespace Tools::WirelessConfig {
extern const ToolSpec SPEC;
Base::Status ChangeWireless(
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
using Tools::ToolContext;
using Tools::ToolSpec;

namespace {

const size_t TEST_CHUNK_BYTES = 4096;
const size_t TEST_MAX_BYTES = 1048576;
const size_t OUTPUT_LIMIT = 262144;
const int64_t TEST_TIMEOUT_MS = 10000;

TextView View(const char* text)
{
    return TextView::FromCString(text);
}

bool ContainsText(TextView haystack, const char* needle)
{
    size_t position = 0;
    return haystack.Find(View(needle), position);
}

// 假授权闸门：记录审计内容并保存状态目录
class FakeToolGuard final : public ToolGuard {
public:
    FakeToolGuard(Arena& arena, const char* stateDir)
        : writePaths(arena),
          runPaths(arena),
          services(arena),
          ubusMethods(arena),
          probeTargets(arena),
          auditLog(arena, 8192),
          directory(stateDir)
    {
        grants = {&writePaths, &runPaths, &services, &ubusMethods, &probeTargets};
    }

    const ToolGrants& Grants() const override { return grants; }
    const char* StateDirectory() const override { return directory; }

    void RecordDetail(const char* toolName, TextView clientName, TextView detail) override
    {
        (void)auditLog.Append(View(toolName));
        (void)auditLog.Append(View("|"));
        (void)auditLog.Append(clientName);
        (void)auditLog.Append(View("|"));
        (void)auditLog.Append(detail);
        (void)auditLog.Append(View("\n"));
    }

    TextView AuditText() const { return auditLog.View(); }

private:
    Array<TextView> writePaths;
    Array<TextView> runPaths;
    Array<TextView> services;
    Array<TextView> ubusMethods;
    Array<TextView> probeTargets;
    ToolGrants grants;
    TextBuffer auditLog;
    const char* directory;
};

// 假 ubus 上下文：记录收到的参数
struct FakeUbusState {
    Arena* arena;
    TextBuffer receivedCalls;
    bool failNext;

    explicit FakeUbusState(Arena& requestArena)
        : arena(&requestArena), receivedCalls(requestArena, 16384), failNext(false)
    {
    }
};

Status FakeUbusCall(
    void* context,
    const char* objectName,
    const char* methodName,
    const char* argumentsJson,
    int timeoutMs,
    TextBuffer& reply)
{
    (void)timeoutMs;
    FakeUbusState* state = static_cast<FakeUbusState*>(context);
    if (state->failNext) {
        return Status::Fail(StatusCode::UNAVAILABLE, "ubus failed");
    }
    (void)state->receivedCalls.Append(View(objectName));
    (void)state->receivedCalls.Append(View("."));
    (void)state->receivedCalls.Append(View(methodName));
    (void)state->receivedCalls.Append(View(":"));
    if (argumentsJson != nullptr) {
        (void)state->receivedCalls.Append(View(argumentsJson));
    }
    (void)state->receivedCalls.Append(View("\n"));

    if (strcmp(objectName, "session") == 0 && strcmp(methodName, "create") == 0) {
        return reply.Append(View("{\"ubus_rpc_session\":\"0123456789abcdef0123456789abcdef\"}"));
    }
    return reply.Append(View("{}"));
}

// 写入文件辅助函数
bool WriteFileText(const char* path, const char* content)
{
    const int fileDescriptor = open(path, O_WRONLY | O_CREAT | O_TRUNC | O_CLOEXEC, 0600);
    if (fileDescriptor < 0) {
        return false;
    }
    const size_t length = strlen(content);
    size_t offset = 0;
    while (offset < length) {
        const ssize_t written = write(fileDescriptor, content + offset, length - offset);
        if (written < 0) {
            if (errno == EINTR) {
                continue;
            }
            close(fileDescriptor);
            return false;
        }
        offset += static_cast<size_t>(written);
    }
    close(fileDescriptor);
    return true;
}

// 拼接路径
bool JoinPath(char* out, size_t outBytes, const char* base, const char* leaf)
{
    const int written = snprintf(out, outBytes, "%s/%s", base, leaf);
    return written >= 0 && static_cast<size_t>(written) < outBytes;
}

// 临时测试目录环境
struct TempWirelessEnv {
    char root[128];
    char configDir[160];
    char pendingDir[160];
    char stateDir[160];
    char snapshotDir[160];
    char wirelessPath[192];
    UciDirectories uciDirs;
    bool valid;

    TempWirelessEnv() : uciDirs{nullptr, nullptr}, valid(false)
    {
        snprintf(root, sizeof(root), "/tmp/openwrt-mcp-wcfg-XXXXXX");
        if (mkdtemp(root) == nullptr) {
            return;
        }
        if (!JoinPath(configDir, sizeof(configDir), root, "config") ||
            !JoinPath(pendingDir, sizeof(pendingDir), root, "pending") ||
            !JoinPath(stateDir, sizeof(stateDir), root, "state") ||
            !JoinPath(snapshotDir, sizeof(snapshotDir), root, "snapshots") ||
            !JoinPath(wirelessPath, sizeof(wirelessPath), configDir, "wireless")) {
            return;
        }
        if (mkdir(configDir, 0700) != 0 ||
            mkdir(pendingDir, 0700) != 0 ||
            mkdir(stateDir, 0700) != 0 ||
            mkdir(snapshotDir, 0700) != 0) {
            return;
        }
        const char* initialWireless =
            "config wifi-device 'radio0'\n"
            "\toption type 'mac80211'\n"
            "\toption channel '36'\n"
            "\toption country 'US'\n"
            "\n"
            "config wifi-iface 'default_radio0'\n"
            "\toption device 'radio0'\n"
            "\toption mode 'ap'\n"
            "\toption ssid 'OldSsid'\n"
            "\toption encryption 'psk2'\n"
            "\toption key 'OldSecret123'\n"
            "\n"
            "config wifi-iface 'open_iface'\n"
            "\toption device 'radio0'\n"
            "\toption mode 'ap'\n"
            "\toption ssid 'GuestNet'\n"
            "\toption encryption 'none'\n";
        if (!WriteFileText(wirelessPath, initialWireless)) {
            return;
        }
        uciDirs = {configDir, pendingDir};
        valid = true;
    }

    ~TempWirelessEnv()
    {
        if (root[0] != '\0') {
            char command[256];
            const int written = snprintf(command, sizeof(command), "rm -rf %s", root);
            if (written > 0 && static_cast<size_t>(written) < sizeof(command)) {
                const int exitCode = system(command);
                (void)exitCode;
            }
        }
    }
};

Status CallWireless(
    Arena& arena,
    TextBuffer& output,
    JsonDocument& argDoc,
    const char* argsJson,
    ToolGuard* guard,
    const ConfigChangeEnvironment* env)
{
    const Status parseStatus = argDoc.Parse(View(argsJson));
    CHECK(parseStatus.IsOk());
    ToolContext context = {arena, View("test-client"), MonotonicMs() + TEST_TIMEOUT_MS, guard};
    JsonWriter writer(output);
    return Tools::WirelessConfig::ChangeWireless(context, argDoc.Root(), env, writer);
}

}  // namespace

TEST_CASE(WirelessConfigListedInCatalogAndValidSchema)
{
    bool found = false;
    for (size_t index = 0; index < Tools::TOOL_COUNT; ++index) {
        const ToolSpec* tool = Tools::TOOL_CATALOG[index];
        if (tool != nullptr && tool->name != nullptr && strcmp(tool->name, "wireless_config") == 0) {
            found = true;
            CHECK(tool->risk == RiskLevel::DANGEROUS);
            CHECK(tool->isAvailable != nullptr);
            CHECK(tool->handler != nullptr);
            JsonDocument schemaDoc;
            CHECK(schemaDoc.Parse(View(tool->inputSchema)).IsOk());
            CHECK(schemaDoc.Root().Type() == Json::JsonType::OBJECT);
        }
    }
    CHECK(found);
}

TEST_CASE(WirelessConfigRejectsUnknownArgumentAndMissingGuard)
{
    Arena arena(TEST_CHUNK_BYTES, TEST_MAX_BYTES);
    TextBuffer output(arena, OUTPUT_LIMIT);
    JsonDocument argDoc;
    const Status unknownStatus = CallWireless(arena, output, argDoc, "{\"x\":1}", nullptr, nullptr);
    CHECK(unknownStatus.code == StatusCode::INVALID_ARGUMENT);

    TextBuffer output2(arena, OUTPUT_LIMIT);
    JsonDocument argDoc2;
    const Status noGuardStatus = CallWireless(
        arena,
        output2,
        argDoc2,
        "{\"section\":\"radio0\",\"channel\":\"6\"}",
        nullptr,
        nullptr);
    CHECK(noGuardStatus.code == StatusCode::PERMISSION_DENIED);
}

TEST_CASE(WirelessConfigChangeChannelPreviewAndConfirm)
{
    TempWirelessEnv envFiles;
    CHECK(envFiles.valid);
    Arena arena(TEST_CHUNK_BYTES, TEST_MAX_BYTES);
    FakeToolGuard guard(arena, envFiles.stateDir);
    FakeUbusState ubusState(arena);
    ConfigChangeEnvironment env = {&envFiles.uciDirs, envFiles.snapshotDir, FakeUbusCall, &ubusState};

    TextBuffer previewOutput(arena, OUTPUT_LIMIT);
    JsonDocument previewArgDoc;
    const Status previewStatus = CallWireless(
        arena,
        previewOutput,
        previewArgDoc,
        "{\"section\":\"radio0\",\"channel\":\"6\"}",
        &guard,
        &env);
    CHECK(previewStatus.IsOk());
    CHECK(previewOutput.View().length > 0);
    CHECK(ubusState.receivedCalls.View().length == 0);

    JsonDocument previewDoc;
    CHECK(previewDoc.Parse(previewOutput.View()).IsOk());
    JsonValue appliedValue;
    CHECK(previewDoc.Root().FindMember("applied", appliedValue));
    bool applied = true;
    CHECK(appliedValue.GetBool(applied));
    CHECK(!applied);

    JsonValue codeValue;
    CHECK(previewDoc.Root().FindMember("confirmCode", codeValue));
    TextView codeView = View("");
    CHECK(codeValue.GetText(codeView));
    CHECK(codeView.length > 0);

    char confirmJson[256];
    const int written = snprintf(
        confirmJson,
        sizeof(confirmJson),
        "{\"section\":\"radio0\",\"channel\":\"6\",\"confirm_code\":\"%.*s\"}",
        static_cast<int>(codeView.length),
        codeView.data);
    CHECK(written > 0 && static_cast<size_t>(written) < sizeof(confirmJson));

    TextBuffer applyOutput(arena, OUTPUT_LIMIT);
    JsonDocument applyArgDoc;
    const Status applyStatus = CallWireless(arena, applyOutput, applyArgDoc, confirmJson, &guard, &env);
    CHECK(applyStatus.IsOk());
    CHECK(ContainsText(ubusState.receivedCalls.View(), "\"channel\":\"6\""));

    JsonDocument applyDoc;
    CHECK(applyDoc.Parse(applyOutput.View()).IsOk());
    JsonValue noticeValue;
    CHECK(applyDoc.Root().FindMember("notice", noticeValue));
}

TEST_CASE(WirelessConfigChangeSsidAndPasswordRedactsSecret)
{
    TempWirelessEnv envFiles;
    CHECK(envFiles.valid);
    Arena arena(TEST_CHUNK_BYTES, TEST_MAX_BYTES);
    FakeToolGuard guard(arena, envFiles.stateDir);
    FakeUbusState ubusState(arena);
    ConfigChangeEnvironment env = {&envFiles.uciDirs, envFiles.snapshotDir, FakeUbusCall, &ubusState};

    TextBuffer previewOutput(arena, OUTPUT_LIMIT);
    JsonDocument previewArgDoc;
    const Status previewStatus = CallWireless(
        arena,
        previewOutput,
        previewArgDoc,
        "{\"section\":\"default_radio0\",\"ssid\":\"NewNet\",\"password\":\"FakeSecretValue123\"}",
        &guard,
        &env);
    CHECK(previewStatus.IsOk());
    CHECK(!ContainsText(previewOutput.View(), "FakeSecretValue123"));

    JsonDocument previewDoc;
    CHECK(previewDoc.Parse(previewOutput.View()).IsOk());
    JsonValue codeValue;
    CHECK(previewDoc.Root().FindMember("confirmCode", codeValue));
    TextView codeView = View("");
    CHECK(codeValue.GetText(codeView));

    char confirmJson[256];
    const int written = snprintf(
        confirmJson,
        sizeof(confirmJson),
        "{\"section\":\"default_radio0\",\"ssid\":\"NewNet\",\"password\":\"FakeSecretValue123\",\"confirm_code\":\"%.*s\"}",
        static_cast<int>(codeView.length),
        codeView.data);
    CHECK(written > 0 && static_cast<size_t>(written) < sizeof(confirmJson));

    TextBuffer applyOutput(arena, OUTPUT_LIMIT);
    JsonDocument applyArgDoc;
    const Status applyStatus = CallWireless(arena, applyOutput, applyArgDoc, confirmJson, &guard, &env);
    CHECK(applyStatus.IsOk());
    CHECK(!ContainsText(applyOutput.View(), "FakeSecretValue123"));
    CHECK(!ContainsText(guard.AuditText(), "FakeSecretValue123"));
    CHECK(ContainsText(ubusState.receivedCalls.View(), "FakeSecretValue123"));
}

TEST_CASE(WirelessConfigEncryptionNoneRemovesKeyAndWarns)
{
    TempWirelessEnv envFiles;
    CHECK(envFiles.valid);
    Arena arena(TEST_CHUNK_BYTES, TEST_MAX_BYTES);
    FakeToolGuard guard(arena, envFiles.stateDir);
    FakeUbusState ubusState(arena);
    ConfigChangeEnvironment env = {&envFiles.uciDirs, envFiles.snapshotDir, FakeUbusCall, &ubusState};

    TextBuffer previewOutput(arena, OUTPUT_LIMIT);
    JsonDocument previewArgDoc;
    const Status previewStatus = CallWireless(
        arena,
        previewOutput,
        previewArgDoc,
        "{\"section\":\"default_radio0\",\"encryption\":\"none\"}",
        &guard,
        &env);
    CHECK(previewStatus.IsOk());
    CHECK(ContainsText(previewOutput.View(), "This wireless network will be open to anyone nearby."));

    JsonDocument previewDoc;
    CHECK(previewDoc.Parse(previewOutput.View()).IsOk());
    JsonValue codeValue;
    CHECK(previewDoc.Root().FindMember("confirmCode", codeValue));
    TextView codeView = View("");
    CHECK(codeValue.GetText(codeView));

    char confirmJson[256];
    const int written = snprintf(
        confirmJson,
        sizeof(confirmJson),
        "{\"section\":\"default_radio0\",\"encryption\":\"none\",\"confirm_code\":\"%.*s\"}",
        static_cast<int>(codeView.length),
        codeView.data);
    CHECK(written > 0 && static_cast<size_t>(written) < sizeof(confirmJson));

    TextBuffer applyOutput(arena, OUTPUT_LIMIT);
    JsonDocument applyArgDoc;
    const Status applyStatus = CallWireless(arena, applyOutput, applyArgDoc, confirmJson, &guard, &env);
    CHECK(applyStatus.IsOk());
    CHECK(ContainsText(ubusState.receivedCalls.View(), "uci.delete"));
    CHECK(ContainsText(ubusState.receivedCalls.View(), "\"key\""));
}

TEST_CASE(WirelessConfigValidationErrors)
{
    TempWirelessEnv envFiles;
    CHECK(envFiles.valid);
    Arena arena(TEST_CHUNK_BYTES, TEST_MAX_BYTES);
    FakeToolGuard guard(arena, envFiles.stateDir);
    FakeUbusState ubusState(arena);
    ConfigChangeEnvironment env = {&envFiles.uciDirs, envFiles.snapshotDir, FakeUbusCall, &ubusState};

    // psk2 没有密码
    {
        TextBuffer output(arena, OUTPUT_LIMIT);
        JsonDocument argDoc;
        const Status status = CallWireless(
            arena,
            output,
            argDoc,
            "{\"section\":\"open_iface\",\"encryption\":\"psk2\"}",
            &guard,
            &env);
        CHECK(status.code == StatusCode::INVALID_ARGUMENT);
    }

    // wifi-iface 给 channel
    {
        TextBuffer output(arena, OUTPUT_LIMIT);
        JsonDocument argDoc;
        const Status status = CallWireless(
            arena,
            output,
            argDoc,
            "{\"section\":\"default_radio0\",\"channel\":\"6\"}",
            &guard,
            &env);
        CHECK(status.code == StatusCode::INVALID_ARGUMENT);
    }

    // 节不存在
    {
        TextBuffer output(arena, OUTPUT_LIMIT);
        JsonDocument argDoc;
        const Status status = CallWireless(
            arena,
            output,
            argDoc,
            "{\"section\":\"missing_section\",\"channel\":\"6\"}",
            &guard,
            &env);
        CHECK(status.code == StatusCode::NOT_FOUND);
    }

    // 7 个字符的密码
    {
        TextBuffer output(arena, OUTPUT_LIMIT);
        JsonDocument argDoc;
        const Status status = CallWireless(
            arena,
            output,
            argDoc,
            "{\"section\":\"default_radio0\",\"password\":\"1234567\"}",
            &guard,
            &env);
        CHECK(status.code == StatusCode::INVALID_ARGUMENT);
    }

    // ssid 33 字节
    {
        TextBuffer output(arena, OUTPUT_LIMIT);
        JsonDocument argDoc;
        const Status status = CallWireless(
            arena,
            output,
            argDoc,
            "{\"section\":\"default_radio0\",\"ssid\":\"123456789012345678901234567890123\"}",
            &guard,
            &env);
        CHECK(status.code == StatusCode::INVALID_ARGUMENT);
    }

    // 没有任何改动
    {
        TextBuffer output(arena, OUTPUT_LIMIT);
        JsonDocument argDoc;
        const Status status = CallWireless(
            arena,
            output,
            argDoc,
            "{\"section\":\"radio0\"}",
            &guard,
            &env);
        CHECK(status.code == StatusCode::INVALID_ARGUMENT);
    }

    // channel "06" 被拒绝
    {
        TextBuffer output(arena, OUTPUT_LIMIT);
        JsonDocument argDoc;
        const Status status = CallWireless(
            arena,
            output,
            argDoc,
            "{\"section\":\"radio0\",\"channel\":\"06\"}",
            &guard,
            &env);
        CHECK(status.code == StatusCode::INVALID_ARGUMENT);
    }

    // 现有加密为 none 的 wifi-iface 只给 password 被拒绝，且说明里没有密码的值
    {
        TextBuffer output(arena, OUTPUT_LIMIT);
        JsonDocument argDoc;
        const Status status = CallWireless(
            arena,
            output,
            argDoc,
            "{\"section\":\"open_iface\",\"password\":\"FakeSecretValue123\"}",
            &guard,
            &env);
        CHECK(status.code == StatusCode::INVALID_ARGUMENT);
        CHECK(!ContainsText(View(status.message), "FakeSecretValue123"));
    }
}
