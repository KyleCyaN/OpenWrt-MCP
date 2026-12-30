// interface_control 工具的单元测试：参数校验、连接保护、确认码流程、重试与审计。
// SPDX-License-Identifier: GPL-3.0-only

#include "Support/TestFramework.h"

#include "Base/Arena.h"
#include "Base/Array.h"
#include "Base/Status.h"
#include "Base/TextBuffer.h"
#include "Base/TextView.h"
#include "Json/JsonValue.h"
#include "Json/JsonWriter.h"
#include "Platform/NetworkGuard.h"
#include "Platform/UciRollback.h"
#include "Policy/ToolGuard.h"
#include "System/Clock.h"
#include "Tools/Tool.h"
#include "Tools/ToolSupport.h"

#include <dirent.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <unistd.h>

namespace Tools::InterfaceControl {
extern const ToolSpec SPEC;
Base::Status ControlInterface(
    ToolContext& context,
    const Json::JsonValue& arguments,
    const Platform::ConnectionAddress* connection,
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
using Platform::ConnectionAddress;
using Policy::ToolGrants;
using Policy::ToolGuard;
using System::MonotonicMs;
using Tools::RiskLevel;
using Tools::ToolContext;
using Tools::ToolSpec;

namespace {

const size_t TEST_CHUNK_BYTES = 4096;
const size_t TEST_MAX_BYTES = 2097152;
const size_t OUTPUT_LIMIT = 262144;
const int64_t TEST_TIMEOUT_MS = 10000;

TextView View(const char* text)
{
    return TextView::FromCString(text);
}

class FakeToolGuard : public ToolGuard {
public:
    FakeToolGuard(Arena& arena, const char* stateDir)
        : grants{nullptr, nullptr, nullptr, nullptr, nullptr},
          stateDirectory(stateDir),
          auditBuffer(arena, 4096)
    {
    }

    const ToolGrants& Grants() const override
    {
        return grants;
    }

    const char* StateDirectory() const override
    {
        return stateDirectory;
    }

    void RecordDetail(const char* toolName, TextView clientName, TextView detail) override
    {
        (void)toolName;
        (void)clientName;
        (void)auditBuffer.Append(detail);
        (void)auditBuffer.Append(View("\n"));
    }

    TextView AuditText() const
    {
        return auditBuffer.View();
    }

private:
    ToolGrants grants;
    const char* stateDirectory;
    TextBuffer auditBuffer;
};

struct FakeUbusState {
    const char* dumpJsonBeforeAction;
    const char* dumpJsonAfterAction;
    bool actionCalled;
    int upCallCount;
    int failUpCount;
    int downCallCount;
    bool failDownTimeout;
    char callLog[1024];
    size_t callLogLength;
};

void AppendCallLog(FakeUbusState* state, const char* objectName, const char* methodName)
{
    const size_t remaining = sizeof(state->callLog) - state->callLogLength;
    const int written = snprintf(
        state->callLog + state->callLogLength,
        remaining,
        "%s.%s;",
        objectName,
        methodName);
    if (written > 0 && static_cast<size_t>(written) < remaining) {
        state->callLogLength += static_cast<size_t>(written);
    }
}

Status FakeUbus(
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
    AppendCallLog(state, objectName, methodName);

    if (strcmp(objectName, "network.interface") == 0 && strcmp(methodName, "dump") == 0) {
        const char* dump = state->actionCalled ? state->dumpJsonAfterAction : state->dumpJsonBeforeAction;
        return reply.Append(View(dump));
    }

    if (strcmp(methodName, "down") == 0) {
        ++state->downCallCount;
        if (state->failDownTimeout) {
            return Status::Fail(StatusCode::TIMED_OUT, "ubus down timed out");
        }
        state->actionCalled = true;
        return reply.Append(View("{}"));
    }

    if (strcmp(methodName, "up") == 0) {
        ++state->upCallCount;
        if (state->upCallCount <= state->failUpCount) {
            return Status::Fail(StatusCode::UNAVAILABLE, "ubus up failed");
        }
        state->actionCalled = true;
        return reply.Append(View("{}"));
    }

    return Status::Fail(StatusCode::NOT_FOUND, "unknown ubus method");
}

void RemoveTempDirectory(const char* path)
{
    DIR* directory = opendir(path);
    if (directory != nullptr) {
        struct dirent* entry = nullptr;
        while ((entry = readdir(directory)) != nullptr) {
            if (strcmp(entry->d_name, ".") == 0 || strcmp(entry->d_name, "..") == 0) {
                continue;
            }
            char childPath[512];
            const int written = snprintf(childPath, sizeof(childPath), "%s/%s", path, entry->d_name);
            if (written > 0 && static_cast<size_t>(written) < sizeof(childPath)) {
                (void)unlink(childPath);
            }
        }
        closedir(directory);
    }
    (void)rmdir(path);
}

const char* const STANDARD_DUMP =
    "{\"interface\":["
    "{\"interface\":\"lan\",\"up\":true,\"device\":\"br-lan\",\"ipv4-address\":[{\"address\":\"192.168.1.1\",\"mask\":24}]},"
    "{\"interface\":\"lan6\",\"up\":true,\"device\":\"br-lan\",\"ipv6-address\":[{\"address\":\"fd00::1\",\"mask\":64}]},"
    "{\"interface\":\"wan\",\"up\":true,\"device\":\"eth1\",\"ipv4-address\":[{\"address\":\"10.0.0.2\",\"mask\":24}]},"
    "{\"interface\":\"loopback\",\"up\":true,\"device\":\"lo\",\"ipv4-address\":[{\"address\":\"127.0.0.1\",\"mask\":8}]}"
    "]}";

const char* const WAN_DOWN_DUMP =
    "{\"interface\":["
    "{\"interface\":\"lan\",\"up\":true,\"device\":\"br-lan\",\"ipv4-address\":[{\"address\":\"192.168.1.1\",\"mask\":24}]},"
    "{\"interface\":\"lan6\",\"up\":true,\"device\":\"br-lan\",\"ipv6-address\":[{\"address\":\"fd00::1\",\"mask\":64}]},"
    "{\"interface\":\"wan\",\"up\":false,\"device\":\"eth1\",\"ipv4-address\":[{\"address\":\"10.0.0.2\",\"mask\":24}]},"
    "{\"interface\":\"loopback\",\"up\":true,\"device\":\"lo\",\"ipv4-address\":[{\"address\":\"127.0.0.1\",\"mask\":8}]}"
    "]}";

} // namespace

TEST_CASE(InterfaceControlSpecAndSchema)
{
    const ToolSpec* found = nullptr;
    for (size_t index = 0; index < Tools::TOOL_COUNT; ++index) {
        if (strcmp(Tools::TOOL_CATALOG[index]->name, "interface_control") == 0) {
            found = Tools::TOOL_CATALOG[index];
            break;
        }
    }
    CHECK(found != nullptr);
    if (found == nullptr) {
        return;
    }
    CHECK(found->risk == RiskLevel::DANGEROUS);

    JsonDocument schemaDoc;
    CHECK(schemaDoc.Parse(View(found->inputSchema)).IsOk());

    Arena arena(TEST_CHUNK_BYTES, TEST_MAX_BYTES);
    char tempDir[] = "/tmp/openwrt-mcp-ic-XXXXXX";
    CHECK(mkdtemp(tempDir) != nullptr);
    FakeToolGuard guard(arena, tempDir);
    ConnectionAddress conn = {true, View("192.168.1.1"), View("192.168.1.100")};
    FakeUbusState ubus = {STANDARD_DUMP, STANDARD_DUMP, false, 0, 0, 0, false, {0}, 0};

    // 未知参数
    {
        JsonDocument argDoc;
        CHECK(argDoc.Parse(View("{\"interface\":\"wan\",\"action\":\"up\",\"x\":1}")).IsOk());
        TextBuffer output(arena, OUTPUT_LIMIT);
        JsonWriter writer(output);
        ToolContext ctx = {arena, View("test"), MonotonicMs() + TEST_TIMEOUT_MS, &guard};
        const Status status = Tools::InterfaceControl::ControlInterface(ctx, argDoc.Root(), &conn, FakeUbus, &ubus, writer);
        CHECK(status.code == StatusCode::INVALID_ARGUMENT);
    }

    // 缺少必填参数
    {
        JsonDocument argDoc;
        CHECK(argDoc.Parse(View("{\"action\":\"up\"}")).IsOk());
        TextBuffer output(arena, OUTPUT_LIMIT);
        JsonWriter writer(output);
        ToolContext ctx = {arena, View("test"), MonotonicMs() + TEST_TIMEOUT_MS, &guard};
        const Status status = Tools::InterfaceControl::ControlInterface(ctx, argDoc.Root(), &conn, FakeUbus, &ubus, writer);
        CHECK(status.code == StatusCode::INVALID_ARGUMENT);
    }

    // 非法动作
    {
        JsonDocument argDoc;
        CHECK(argDoc.Parse(View("{\"interface\":\"wan\",\"action\":\"bounce\"}")).IsOk());
        TextBuffer output(arena, OUTPUT_LIMIT);
        JsonWriter writer(output);
        ToolContext ctx = {arena, View("test"), MonotonicMs() + TEST_TIMEOUT_MS, &guard};
        const Status status = Tools::InterfaceControl::ControlInterface(ctx, argDoc.Root(), &conn, FakeUbus, &ubus, writer);
        CHECK(status.code == StatusCode::INVALID_ARGUMENT);
    }

    RemoveTempDirectory(tempDir);
}

TEST_CASE(InterfaceControlRequiresGuardAndRejectsLoopback)
{
    Arena arena(TEST_CHUNK_BYTES, TEST_MAX_BYTES);
    ConnectionAddress conn = {true, View("192.168.1.1"), View("192.168.1.100")};
    FakeUbusState ubus = {STANDARD_DUMP, STANDARD_DUMP, false, 0, 0, 0, false, {0}, 0};

    // 没有 guard 拒绝
    {
        JsonDocument argDoc;
        CHECK(argDoc.Parse(View("{\"interface\":\"wan\",\"action\":\"up\"}")).IsOk());
        TextBuffer output(arena, OUTPUT_LIMIT);
        JsonWriter writer(output);
        ToolContext ctx = {arena, View("test"), MonotonicMs() + TEST_TIMEOUT_MS, nullptr};
        const Status status = Tools::InterfaceControl::ControlInterface(ctx, argDoc.Root(), &conn, FakeUbus, &ubus, writer);
        CHECK(status.code == StatusCode::PERMISSION_DENIED);
    }

    // loopback 永远拒绝
    char tempDir[] = "/tmp/openwrt-mcp-ic-XXXXXX";
    CHECK(mkdtemp(tempDir) != nullptr);
    FakeToolGuard guard(arena, tempDir);
    {
        JsonDocument argDoc;
        CHECK(argDoc.Parse(View("{\"interface\":\"loopback\",\"action\":\"up\"}")).IsOk());
        TextBuffer output(arena, OUTPUT_LIMIT);
        JsonWriter writer(output);
        ToolContext ctx = {arena, View("test"), MonotonicMs() + TEST_TIMEOUT_MS, &guard};
        const Status status = Tools::InterfaceControl::ControlInterface(ctx, argDoc.Root(), &conn, FakeUbus, &ubus, writer);
        CHECK(status.code == StatusCode::PERMISSION_DENIED);
    }

    RemoveTempDirectory(tempDir);
}

TEST_CASE(InterfaceControlConnectionProtection)
{
    Arena arena(TEST_CHUNK_BYTES, TEST_MAX_BYTES);
    char tempDir[] = "/tmp/openwrt-mcp-ic-XXXXXX";
    CHECK(mkdtemp(tempDir) != nullptr);
    FakeToolGuard guard(arena, tempDir);
    ConnectionAddress conn = {true, View("192.168.1.1"), View("192.168.1.100")};
    FakeUbusState ubus = {STANDARD_DUMP, STANDARD_DUMP, false, 0, 0, 0, false, {0}, 0};

    // 连接所在接口 down 拒绝
    {
        JsonDocument argDoc;
        CHECK(argDoc.Parse(View("{\"interface\":\"lan\",\"action\":\"down\"}")).IsOk());
        TextBuffer output(arena, OUTPUT_LIMIT);
        JsonWriter writer(output);
        ToolContext ctx = {arena, View("test"), MonotonicMs() + TEST_TIMEOUT_MS, &guard};
        const Status status = Tools::InterfaceControl::ControlInterface(ctx, argDoc.Root(), &conn, FakeUbus, &ubus, writer);
        CHECK(status.code == StatusCode::PERMISSION_DENIED);
    }

    // 连接所在接口 restart 拒绝
    {
        JsonDocument argDoc;
        CHECK(argDoc.Parse(View("{\"interface\":\"lan\",\"action\":\"restart\"}")).IsOk());
        TextBuffer output(arena, OUTPUT_LIMIT);
        JsonWriter writer(output);
        ToolContext ctx = {arena, View("test"), MonotonicMs() + TEST_TIMEOUT_MS, &guard};
        const Status status = Tools::InterfaceControl::ControlInterface(ctx, argDoc.Root(), &conn, FakeUbus, &ubus, writer);
        CHECK(status.code == StatusCode::PERMISSION_DENIED);
    }

    // 连接所在接口 up 允许（返回预览）
    {
        JsonDocument argDoc;
        CHECK(argDoc.Parse(View("{\"interface\":\"lan\",\"action\":\"up\"}")).IsOk());
        TextBuffer output(arena, OUTPUT_LIMIT);
        JsonWriter writer(output);
        ToolContext ctx = {arena, View("test"), MonotonicMs() + TEST_TIMEOUT_MS, &guard};
        const Status status = Tools::InterfaceControl::ControlInterface(ctx, argDoc.Root(), &conn, FakeUbus, &ubus, writer);
        CHECK(status.IsOk());
    }

    // 与连接所在接口同一设备的 lan6 也拒绝 down
    {
        JsonDocument argDoc;
        CHECK(argDoc.Parse(View("{\"interface\":\"lan6\",\"action\":\"down\"}")).IsOk());
        TextBuffer output(arena, OUTPUT_LIMIT);
        JsonWriter writer(output);
        ToolContext ctx = {arena, View("test"), MonotonicMs() + TEST_TIMEOUT_MS, &guard};
        const Status status = Tools::InterfaceControl::ControlInterface(ctx, argDoc.Root(), &conn, FakeUbus, &ubus, writer);
        CHECK(status.code == StatusCode::PERMISSION_DENIED);
    }

    // connection.isKnown 为 false 时拒绝 down
    {
        ConnectionAddress unknownConn = {false, {nullptr, 0}, {nullptr, 0}};
        JsonDocument argDoc;
        CHECK(argDoc.Parse(View("{\"interface\":\"wan\",\"action\":\"down\"}")).IsOk());
        TextBuffer output(arena, OUTPUT_LIMIT);
        JsonWriter writer(output);
        ToolContext ctx = {arena, View("test"), MonotonicMs() + TEST_TIMEOUT_MS, &guard};
        const Status status = Tools::InterfaceControl::ControlInterface(ctx, argDoc.Root(), &unknownConn, FakeUbus, &ubus, writer);
        CHECK(status.code == StatusCode::PERMISSION_DENIED);
    }

    RemoveTempDirectory(tempDir);
}

TEST_CASE(InterfaceControlConfirmFlowAndRetry)
{
    Arena arena(TEST_CHUNK_BYTES, TEST_MAX_BYTES);
    char tempDir[] = "/tmp/openwrt-mcp-ic-XXXXXX";
    CHECK(mkdtemp(tempDir) != nullptr);
    FakeToolGuard guard(arena, tempDir);
    ConnectionAddress conn = {true, View("192.168.1.1"), View("192.168.1.100")};

    // 1. 第一次调用 restart wan 只返回预览，没有 up/down 调用
    FakeUbusState ubus = {STANDARD_DUMP, STANDARD_DUMP, false, 0, 1, 0, false, {0}, 0};
    TextView confirmCode = {nullptr, 0};
    {
        JsonDocument argDoc;
        CHECK(argDoc.Parse(View("{\"interface\":\"wan\",\"action\":\"restart\"}")).IsOk());
        TextBuffer output(arena, OUTPUT_LIMIT);
        JsonWriter writer(output);
        ToolContext ctx = {arena, View("test"), MonotonicMs() + TEST_TIMEOUT_MS, &guard};
        const Status status = Tools::InterfaceControl::ControlInterface(ctx, argDoc.Root(), &conn, FakeUbus, &ubus, writer);
        CHECK(status.IsOk());
        CHECK_INT(0, ubus.downCallCount);
        CHECK_INT(0, ubus.upCallCount);

        JsonDocument outDoc;
        CHECK(outDoc.Parse(output.View()).IsOk());
        JsonValue appliedVal;
        CHECK(outDoc.Root().FindMember("applied", appliedVal));
        bool applied = true;
        CHECK(appliedVal.GetBool(applied));
        CHECK(!applied);

        JsonValue codeVal;
        CHECK(outDoc.Root().FindMember("confirmCode", codeVal));
        CHECK(codeVal.GetText(confirmCode));
        confirmCode = Tools::CopyText(arena, confirmCode);
    }

    // 2. 确认后执行 restart，up 第一次失败时重试并成功
    {
        char reqJson[128];
        const int written = snprintf(
            reqJson,
            sizeof(reqJson),
            "{\"interface\":\"wan\",\"action\":\"restart\",\"confirm_code\":\"%.*s\"}",
            static_cast<int>(confirmCode.length),
            confirmCode.data);
        CHECK(written > 0 && static_cast<size_t>(written) < sizeof(reqJson));

        JsonDocument argDoc;
        CHECK(argDoc.Parse(View(reqJson)).IsOk());
        TextBuffer output(arena, OUTPUT_LIMIT);
        JsonWriter writer(output);
        ToolContext ctx = {arena, View("test"), MonotonicMs() + TEST_TIMEOUT_MS, &guard};
        const Status status = Tools::InterfaceControl::ControlInterface(ctx, argDoc.Root(), &conn, FakeUbus, &ubus, writer);
        CHECK(status.IsOk());
        CHECK_INT(1, ubus.downCallCount);
        CHECK_INT(2, ubus.upCallCount);

        JsonDocument outDoc;
        CHECK(outDoc.Parse(output.View()).IsOk());
        JsonValue outcomeVal;
        CHECK(outDoc.Root().FindMember("outcome", outcomeVal));
        TextView outcomeText = {nullptr, 0};
        CHECK(outcomeVal.GetText(outcomeText));
        CHECK(outcomeText.Equals(View("completed")));
    }

    // 3. 同一确认码第二次无效
    {
        char reqJson[128];
        const int written = snprintf(
            reqJson,
            sizeof(reqJson),
            "{\"interface\":\"wan\",\"action\":\"restart\",\"confirm_code\":\"%.*s\"}",
            static_cast<int>(confirmCode.length),
            confirmCode.data);
        CHECK(written > 0 && static_cast<size_t>(written) < sizeof(reqJson));

        JsonDocument argDoc;
        CHECK(argDoc.Parse(View(reqJson)).IsOk());
        TextBuffer output(arena, OUTPUT_LIMIT);
        JsonWriter writer(output);
        ToolContext ctx = {arena, View("test"), MonotonicMs() + TEST_TIMEOUT_MS, &guard};
        const Status status = Tools::InterfaceControl::ControlInterface(ctx, argDoc.Root(), &conn, FakeUbus, &ubus, writer);
        CHECK(status.code == StatusCode::PERMISSION_DENIED);
    }

    // 4. 两次调用之间接口变成承载连接时拒绝
    {
        FakeUbusState ubusSwitch = {STANDARD_DUMP, WAN_DOWN_DUMP, false, 0, 0, 0, false, {0}, 0};
        TextView switchCode = {nullptr, 0};
        {
            JsonDocument argDoc;
            CHECK(argDoc.Parse(View("{\"interface\":\"wan\",\"action\":\"down\"}")).IsOk());
            TextBuffer output(arena, OUTPUT_LIMIT);
            JsonWriter writer(output);
            ToolContext ctx = {arena, View("test"), MonotonicMs() + TEST_TIMEOUT_MS, &guard};
            CHECK(Tools::InterfaceControl::ControlInterface(ctx, argDoc.Root(), &conn, FakeUbus, &ubusSwitch, writer).IsOk());
            JsonDocument outDoc;
            CHECK(outDoc.Parse(output.View()).IsOk());
            JsonValue codeVal;
            CHECK(outDoc.Root().FindMember("confirmCode", codeVal));
            CHECK(codeVal.GetText(switchCode));
            switchCode = Tools::CopyText(arena, switchCode);
        }

        // 此时连接地址变为 wan 的 10.0.0.2
        ConnectionAddress wanConn = {true, View("10.0.0.2"), View("10.0.0.100")};
        char reqJson[128];
        const int written = snprintf(
            reqJson,
            sizeof(reqJson),
            "{\"interface\":\"wan\",\"action\":\"down\",\"confirm_code\":\"%.*s\"}",
            static_cast<int>(switchCode.length),
            switchCode.data);
        CHECK(written > 0 && static_cast<size_t>(written) < sizeof(reqJson));

        JsonDocument argDoc;
        CHECK(argDoc.Parse(View(reqJson)).IsOk());
        TextBuffer output(arena, OUTPUT_LIMIT);
        JsonWriter writer(output);
        ToolContext ctx = {arena, View("test"), MonotonicMs() + TEST_TIMEOUT_MS, &guard};
        const Status status = Tools::InterfaceControl::ControlInterface(ctx, argDoc.Root(), &wanConn, FakeUbus, &ubusSwitch, writer);
        CHECK(status.code == StatusCode::PERMISSION_DENIED);
    }

    RemoveTempDirectory(tempDir);
}

TEST_CASE(InterfaceControlRestartDownTimeoutStillCallsUp)
{
    Arena arena(TEST_CHUNK_BYTES, TEST_MAX_BYTES);
    char tempDir[] = "/tmp/openwrt-mcp-ic-XXXXXX";
    CHECK(mkdtemp(tempDir) != nullptr);
    FakeToolGuard guard(arena, tempDir);
    ConnectionAddress conn = {true, View("192.168.1.1"), View("192.168.1.100")};
    FakeUbusState ubus = {STANDARD_DUMP, STANDARD_DUMP, false, 0, 0, 0, true, {0}, 0};

    TextView confirmCode = {nullptr, 0};
    {
        JsonDocument argDoc;
        CHECK(argDoc.Parse(View("{\"interface\":\"wan\",\"action\":\"restart\"}")).IsOk());
        TextBuffer output(arena, OUTPUT_LIMIT);
        JsonWriter writer(output);
        ToolContext ctx = {arena, View("test"), MonotonicMs() + TEST_TIMEOUT_MS, &guard};
        CHECK(Tools::InterfaceControl::ControlInterface(ctx, argDoc.Root(), &conn, FakeUbus, &ubus, writer).IsOk());

        JsonDocument outDoc;
        CHECK(outDoc.Parse(output.View()).IsOk());
        JsonValue codeVal;
        CHECK(outDoc.Root().FindMember("confirmCode", codeVal));
        CHECK(codeVal.GetText(confirmCode));
        confirmCode = Tools::CopyText(arena, confirmCode);
    }

    {
        char reqJson[128];
        const int written = snprintf(
            reqJson,
            sizeof(reqJson),
            "{\"interface\":\"wan\",\"action\":\"restart\",\"confirm_code\":\"%.*s\"}",
            static_cast<int>(confirmCode.length),
            confirmCode.data);
        CHECK(written > 0 && static_cast<size_t>(written) < sizeof(reqJson));

        JsonDocument argDoc;
        CHECK(argDoc.Parse(View(reqJson)).IsOk());
        TextBuffer output(arena, OUTPUT_LIMIT);
        JsonWriter writer(output);
        ToolContext ctx = {arena, View("test"), MonotonicMs() + TEST_TIMEOUT_MS, &guard};
        const Status status = Tools::InterfaceControl::ControlInterface(ctx, argDoc.Root(), &conn, FakeUbus, &ubus, writer);
        CHECK(status.IsOk());
        CHECK_INT(1, ubus.downCallCount);
        CHECK_INT(1, ubus.upCallCount);

        JsonDocument outDoc;
        CHECK(outDoc.Parse(output.View()).IsOk());
        JsonValue outcomeVal;
        CHECK(outDoc.Root().FindMember("outcome", outcomeVal));
        TextView outcomeText = {nullptr, 0};
        CHECK(outcomeVal.GetText(outcomeText));
        CHECK(outcomeText.Equals(View("unknown")));
    }

    RemoveTempDirectory(tempDir);
}
