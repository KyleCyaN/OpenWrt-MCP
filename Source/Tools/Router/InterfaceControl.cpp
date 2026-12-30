// interface_control 工具：启用、停用或重启逻辑网络接口，拒绝停用承载当前连接的接口，高危操作需一次一码确认。
// SPDX-License-Identifier: GPL-3.0-only

#include "Base/Arena.h"
#include "Base/Array.h"
#include "Base/Status.h"
#include "Base/TextBuffer.h"
#include "Base/TextView.h"
#include "Json/JsonValue.h"
#include "Json/JsonWriter.h"
#include "Platform/NetworkGuard.h"
#include "Platform/UbusClient.h"
#include "Platform/UciRollback.h"
#include "Policy/ConfirmCode.h"
#include "Policy/ToolGuard.h"
#include "System/Clock.h"
#include "Tools/GuardSupport.h"
#include "Tools/Tool.h"
#include "Tools/ToolSupport.h"

#include <errno.h>
#include <stddef.h>
#include <stdint.h>
#include <time.h>

namespace {

// 局部内存池大小与输出限制
const size_t LOCAL_CHUNK_BYTES = 65536;
const size_t LOCAL_MAX_BYTES = 8388608;
const size_t BOUND_TEXT_MAX_BYTES = 512;
const size_t AUDIT_DETAIL_MAX_BYTES = 256;
const size_t UBUS_REPLY_MAX_BYTES = 1048576;
const size_t UBUS_OBJECT_MAX_BYTES = 96;

// 接口名称最大长度与操作超时
const size_t MAX_INTERFACE_NAME_BYTES = 64;
const int UBUS_CALL_TIMEOUT_MS = 5000;
const int64_t POLL_INTERVAL_MS = 500;
const int64_t POLL_MAX_DURATION_MS = 10000;

// 允许的参数名与动作选项
const char* const ALLOWED_ARGUMENTS[] = {"interface", "action", "confirm_code"};
const char* const ACTION_CHOICES[] = {"up", "down", "restart"};

// 动作枚举
enum class InterfaceAction { UP = 0, DOWN = 1, RESTART = 2 };

// 检查接口名是否合法：1 到 64 个字母、数字、'_'、'-'、'.'，且不以 '-' 或 '.' 开头
bool IsValidInterfaceName(Base::TextView name)
{
    if (name.length == 0 || name.length > MAX_INTERFACE_NAME_BYTES) {
        return false;
    }
    const char first = name.data[0];
    if (first == '-' || first == '.') {
        return false;
    }
    for (size_t index = 0; index < name.length; ++index) {
        const char ch = name.data[index];
        const bool isLower = (ch >= 'a' && ch <= 'z');
        const bool isUpper = (ch >= 'A' && ch <= 'Z');
        const bool isDigit = (ch >= '0' && ch <= '9');
        const bool isPunct = (ch == '_' || ch == '-' || ch == '.');
        if (!isLower && !isUpper && !isDigit && !isPunct) {
            return false;
        }
    }
    return true;
}

// 休眠指定毫秒数，被信号中断时继续
void SleepMs(int64_t durationMs)
{
    if (durationMs <= 0) {
        return;
    }
    struct timespec remaining;
    remaining.tv_sec = static_cast<time_t>(durationMs / 1000);
    remaining.tv_nsec = static_cast<long>((durationMs % 1000) * 1000000);
    while (nanosleep(&remaining, &remaining) == -1 && errno == EINTR) {
    }
}

// 调用 ubus：ubusCall 不为空时使用测试注入的回调，否则连接真正的 ubusd
Base::Status InvokeUbus(
    Platform::UbusCall ubusCall,
    void* ubusContext,
    const char* objectName,
    const char* methodName,
    const char* argumentsJson,
    int64_t deadlineMs,
    Base::TextBuffer& reply)
{
    const int timeoutMs = Tools::RemainingTimeoutMs(deadlineMs, UBUS_CALL_TIMEOUT_MS);
    if (timeoutMs == 0) {
        return Base::Status::Fail(Base::StatusCode::TIMED_OUT, "deadline reached");
    }
    if (ubusCall != nullptr) {
        return ubusCall(ubusContext, objectName, methodName, argumentsJson, timeoutMs, reply);
    }
    Platform::UbusClient client;
    const Base::Status connectStatus = client.Connect();
    if (!connectStatus.IsOk()) {
        return connectStatus;
    }
    return client.Call(objectName, methodName, argumentsJson, timeoutMs, reply);
}

// 读取 network.interface dump 并解析受保护接口列表
Base::Status LoadInterfaces(
    Base::Arena& arena,
    const Platform::ConnectionAddress& connection,
    Platform::UbusCall ubusCall,
    void* ubusContext,
    int64_t deadlineMs,
    Base::Array<Platform::GuardedInterface>& interfaces)
{
    Base::TextBuffer reply(arena, UBUS_REPLY_MAX_BYTES);
    const Base::Status callStatus = InvokeUbus(
        ubusCall,
        ubusContext,
        "network.interface",
        "dump",
        nullptr,
        deadlineMs,
        reply);
    if (!callStatus.IsOk()) {
        return callStatus;
    }
    return Platform::ParseGuardedInterfaces(arena, reply.View(), connection, interfaces);
}

// 在接口列表中查找指定名称的接口
bool FindInterfaceByName(
    const Base::Array<Platform::GuardedInterface>& interfaces,
    Base::TextView name,
    Platform::GuardedInterface& found)
{
    for (size_t index = 0; index < interfaces.Count(); ++index) {
        const Platform::GuardedInterface& item = interfaces.At(index);
        if (item.name.Equals(name)) {
            found = item;
            return true;
        }
    }
    return false;
}

// 构造确认码绑定文本：{"interface":...,"action":...,"up":...}
Base::Status BuildBoundText(
    Base::Arena& arena,
    Base::TextView interfaceName,
    Base::TextView actionName,
    bool isUp,
    Base::TextBuffer& boundBuffer)
{
    (void)arena;
    Json::JsonWriter writer(boundBuffer);
    writer.BeginObject();
    writer.Key("interface");
    writer.Text(interfaceName);
    writer.Key("action");
    writer.Text(actionName);
    writer.Key("up");
    writer.Bool(isUp);
    writer.EndObject();
    return writer.Finish();
}

// 构造 ubus 对象名 "network.interface.<name>"
Base::Status BuildInterfaceObjectName(
    Base::Arena& arena,
    Base::TextView interfaceName,
    const char*& objectName)
{
    Base::TextBuffer buffer(arena, UBUS_OBJECT_MAX_BYTES);
    const Base::Status prefixStatus = buffer.Append(Base::TextView::FromCString("network.interface."));
    if (!prefixStatus.IsOk()) {
        return prefixStatus;
    }
    const Base::Status nameStatus = buffer.Append(interfaceName);
    if (!nameStatus.IsOk()) {
        return nameStatus;
    }
    return buffer.ToCString(objectName);
}

// 构造审计日志文本 "interface <action> <name>"
Base::Status BuildAuditDetail(
    Base::Arena& arena,
    Base::TextView actionName,
    Base::TextView interfaceName,
    Base::TextView& detail)
{
    Base::TextBuffer buffer(arena, AUDIT_DETAIL_MAX_BYTES);
    const Base::Status part1 = buffer.Append(Base::TextView::FromCString("interface "));
    if (!part1.IsOk()) {
        return part1;
    }
    const Base::Status part2 = buffer.Append(actionName);
    if (!part2.IsOk()) {
        return part2;
    }
    const Base::Status part3 = buffer.Append(Base::TextView::FromCString(" "));
    if (!part3.IsOk()) {
        return part3;
    }
    const Base::Status part4 = buffer.Append(interfaceName);
    if (!part4.IsOk()) {
        return part4;
    }
    detail = buffer.View();
    return Base::Status::Ok();
}

} // namespace

namespace Tools::InterfaceControl {

Base::Status ControlInterface(
    ToolContext& context,
    const Json::JsonValue& arguments,
    const Platform::ConnectionAddress* connection,
    Platform::UbusCall ubusCall,
    void* ubusContext,
    Json::JsonWriter& result)
{
    const ToolArguments parser(context.arena, arguments);
    const Base::Status allowStatus = parser.AllowOnly(ALLOWED_ARGUMENTS, 3);
    if (!allowStatus.IsOk()) {
        return allowStatus;
    }

    Base::TextView interfaceName = {nullptr, 0};
    const Base::Status interfaceStatus = parser.ReadText("interface", MAX_INTERFACE_NAME_BYTES, interfaceName);
    if (!interfaceStatus.IsOk()) {
        return interfaceStatus;
    }
    if (interfaceName.length == 0) {
        return Base::Status::Fail(Base::StatusCode::INVALID_ARGUMENT, "interface: required");
    }
    if (!IsValidInterfaceName(interfaceName)) {
        return Base::Status::Fail(Base::StatusCode::INVALID_ARGUMENT, "interface: invalid format");
    }

    size_t actionIndex = 3;
    const Base::Status actionStatus = parser.ReadChoice("action", ACTION_CHOICES, 3, actionIndex);
    if (!actionStatus.IsOk()) {
        return actionStatus;
    }
    if (actionIndex >= 3) {
        return Base::Status::Fail(Base::StatusCode::INVALID_ARGUMENT, "action: required");
    }
    const InterfaceAction action = static_cast<InterfaceAction>(actionIndex);
    const Base::TextView actionName = Base::TextView::FromCString(ACTION_CHOICES[actionIndex]);

    Base::TextView confirmCode = {nullptr, 0};
    const Base::Status confirmArgStatus = parser.ReadText("confirm_code", Policy::CONFIRM_CODE_LENGTH, confirmCode);
    if (!confirmArgStatus.IsOk()) {
        return confirmArgStatus;
    }

    Policy::ToolGuard* guard = nullptr;
    const Base::Status guardStatus = Tools::RequireGuard(context, guard);
    if (!guardStatus.IsOk()) {
        return guardStatus;
    }

    if (interfaceName.Equals(Base::TextView::FromCString("loopback"))) {
        return Base::Status::Fail(Base::StatusCode::PERMISSION_DENIED, "loopback interface cannot be controlled");
    }

    Base::Arena localArena(LOCAL_CHUNK_BYTES, LOCAL_MAX_BYTES);

    Platform::ConnectionAddress currentConnection = {false, {nullptr, 0}, {nullptr, 0}};
    if (connection != nullptr) {
        currentConnection = *connection;
    } else {
        const Base::Status connStatus = Platform::FindConnectionAddress(localArena, currentConnection);
        if (!connStatus.IsOk()) {
            return connStatus;
        }
    }

    Base::Array<Platform::GuardedInterface> interfaces(localArena);
    const Base::Status loadStatus = LoadInterfaces(
        localArena,
        currentConnection,
        ubusCall,
        ubusContext,
        context.deadlineMs,
        interfaces);
    if (!loadStatus.IsOk()) {
        return loadStatus;
    }

    Platform::GuardedInterface targetInterface = {{nullptr, 0}, {nullptr, 0}, false, false};
    if (!FindInterfaceByName(interfaces, interfaceName, targetInterface)) {
        return Base::Status::Fail(Base::StatusCode::NOT_FOUND, "interface not found");
    }

    if (action == InterfaceAction::DOWN || action == InterfaceAction::RESTART) {
        const Base::Status stopStatus = Platform::CheckInterfaceStop(currentConnection, interfaces, interfaceName);
        if (!stopStatus.IsOk()) {
            return stopStatus;
        }
    }

    Base::TextBuffer boundBuffer(localArena, BOUND_TEXT_MAX_BYTES);
    const Base::Status boundStatus = BuildBoundText(localArena, interfaceName, actionName, targetInterface.isUp, boundBuffer);
    if (!boundStatus.IsOk()) {
        return boundStatus;
    }

    Tools::Confirmation confirmation = {false, {0}};
    const Base::Status confirmStatus = Tools::CheckConfirmation(
        context,
        "interface_control",
        boundBuffer.View(),
        confirmCode,
        confirmation);
    if (!confirmStatus.IsOk()) {
        return confirmStatus;
    }

    if (!confirmation.isConfirmed) {
        result.BeginObject();
        result.Key("interface");
        result.Text(interfaceName);
        result.Key("action");
        result.Text(actionName);
        result.Key("device");
        result.Text(targetInterface.device);
        result.Key("isUp");
        result.Bool(targetInterface.isUp);
        Tools::WriteConfirmationRequest(result, confirmation);
        Tools::WriteDataNotice(result);
        result.EndObject();
        return result.Finish();
    }

    // 确认后重新读取状态并再次检查连接保护
    Base::Array<Platform::GuardedInterface> recheckInterfaces(localArena);
    const Base::Status recheckLoadStatus = LoadInterfaces(
        localArena,
        currentConnection,
        ubusCall,
        ubusContext,
        context.deadlineMs,
        recheckInterfaces);
    if (!recheckLoadStatus.IsOk()) {
        return recheckLoadStatus;
    }

    Platform::GuardedInterface recheckTarget = {{nullptr, 0}, {nullptr, 0}, false, false};
    if (!FindInterfaceByName(recheckInterfaces, interfaceName, recheckTarget)) {
        return Base::Status::Fail(Base::StatusCode::NOT_FOUND, "interface not found");
    }

    if (action == InterfaceAction::DOWN || action == InterfaceAction::RESTART) {
        const Base::Status recheckStopStatus = Platform::CheckInterfaceStop(currentConnection, recheckInterfaces, interfaceName);
        if (!recheckStopStatus.IsOk()) {
            return recheckStopStatus;
        }
    }

    const bool wasUp = recheckTarget.isUp;
    bool currentIsUp = wasUp;

    Base::TextView auditDetail = {nullptr, 0};
    const Base::Status auditStatus = BuildAuditDetail(localArena, actionName, interfaceName, auditDetail);
    if (!auditStatus.IsOk()) {
        return auditStatus;
    }
    Tools::RecordChange(context, "interface_control", auditDetail);

    const char* objectName = nullptr;
    const Base::Status objStatus = BuildInterfaceObjectName(localArena, interfaceName, objectName);
    if (!objStatus.IsOk()) {
        return objStatus;
    }

    const char* outcome = "pending";
    bool callSucceeded = true;
    Base::TextBuffer actionReply(localArena, UBUS_REPLY_MAX_BYTES);

    if (action == InterfaceAction::DOWN) {
        const Base::Status downStatus = InvokeUbus(ubusCall, ubusContext, objectName, "down", nullptr, context.deadlineMs, actionReply);
        if (!downStatus.IsOk()) {
            callSucceeded = false;
            outcome = "unknown";
        }
    } else if (action == InterfaceAction::UP) {
        const Base::Status upStatus = InvokeUbus(ubusCall, ubusContext, objectName, "up", nullptr, context.deadlineMs, actionReply);
        if (!upStatus.IsOk()) {
            callSucceeded = false;
            outcome = "unknown";
        }
    } else {
        const Base::Status downStatus = InvokeUbus(ubusCall, ubusContext, objectName, "down", nullptr, context.deadlineMs, actionReply);
        Base::TextBuffer upReply(localArena, UBUS_REPLY_MAX_BYTES);
        Base::Status upStatus = InvokeUbus(ubusCall, ubusContext, objectName, "up", nullptr, context.deadlineMs, upReply);
        if (!upStatus.IsOk()) {
            Base::TextBuffer retryReply(localArena, UBUS_REPLY_MAX_BYTES);
            upStatus = InvokeUbus(ubusCall, ubusContext, objectName, "up", nullptr, context.deadlineMs, retryReply);
        }
        if (!downStatus.IsOk() || !upStatus.IsOk()) {
            callSucceeded = false;
            outcome = "unknown";
        }
    }

    if (callSucceeded) {
        const bool targetUp = (action != InterfaceAction::DOWN);
        const int64_t pollEndMs = System::MonotonicMs() + POLL_MAX_DURATION_MS;
        for (;;) {
            Base::Arena pollArena(LOCAL_CHUNK_BYTES, LOCAL_MAX_BYTES);
            Base::Array<Platform::GuardedInterface> pollInterfaces(pollArena);
            const Base::Status pollStatus = LoadInterfaces(
                pollArena,
                currentConnection,
                ubusCall,
                ubusContext,
                context.deadlineMs,
                pollInterfaces);
            if (pollStatus.IsOk()) {
                Platform::GuardedInterface pollTarget = {{nullptr, 0}, {nullptr, 0}, false, false};
                if (FindInterfaceByName(pollInterfaces, interfaceName, pollTarget)) {
                    currentIsUp = pollTarget.isUp;
                    if (currentIsUp == targetUp) {
                        outcome = "completed";
                        break;
                    }
                }
            }
            const int64_t nowMs = System::MonotonicMs();
            if (nowMs >= pollEndMs || nowMs >= context.deadlineMs) {
                outcome = "pending";
                break;
            }
            int64_t sleepDuration = POLL_INTERVAL_MS;
            if (pollEndMs - nowMs < sleepDuration) {
                sleepDuration = pollEndMs - nowMs;
            }
            if (context.deadlineMs - nowMs < sleepDuration) {
                sleepDuration = context.deadlineMs - nowMs;
            }
            SleepMs(sleepDuration);
        }
    }

    result.BeginObject();
    result.Key("interface");
    result.Text(interfaceName);
    result.Key("action");
    result.Text(actionName);
    result.Key("applied");
    result.Bool(true);
    result.Key("wasUp");
    result.Bool(wasUp);
    result.Key("isUp");
    result.Bool(currentIsUp);
    result.Key("outcome");
    result.Text(Base::TextView::FromCString(outcome));
    Tools::WriteDataNotice(result);
    result.EndObject();
    return result.Finish();
}

static Base::Status Handle(ToolContext& context, const Json::JsonValue& arguments, Json::JsonWriter& result)
{
    return ControlInterface(context, arguments, nullptr, nullptr, nullptr, result);
}

extern const ToolSpec SPEC;
const ToolSpec SPEC = {
    "interface_control",
    "Control a network interface",
    "Bring one logical interface up or down, or restart it. The interface that carries the current connection is refused. The first call only returns the current state and a one-time confirm code.",
    "{\"type\":\"object\",\"additionalProperties\":false,\"required\":[\"interface\",\"action\"],\"properties\":{\"interface\":{\"type\":\"string\",\"minLength\":1,\"maxLength\":64,\"description\":\"Logical network interface name.\"},\"action\":{\"type\":\"string\",\"enum\":[\"up\",\"down\",\"restart\"],\"description\":\"Action to perform on the interface.\"},\"confirm_code\":{\"type\":\"string\",\"maxLength\":10,\"description\":\"One-time confirmation code from the preview response.\"}}}",
    RiskLevel::DANGEROUS,
    nullptr,
    Handle
};

} // namespace Tools::InterfaceControl
