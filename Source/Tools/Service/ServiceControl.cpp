// service_control 工具：启动、停止、重启、重载、启用或禁用系统服务。
// SPDX-License-Identifier: GPL-3.0-only
#include "Base/Arena.h"
#include "Base/Array.h"
#include "Base/Status.h"
#include "Base/TextBuffer.h"
#include "Base/TextView.h"
#include "Json/JsonValue.h"
#include "Json/JsonWriter.h"
#include "Platform/ServiceAction.h"
#include "Platform/ServiceManager.h"
#include "Policy/Redactor.h"
#include "Policy/ToolGuard.h"
#include "Tools/GuardSupport.h"
#include "Tools/Tool.h"
#include "Tools/ToolSupport.h"

#include <stddef.h>
#include <stdint.h>

namespace {

// 允许的参数名
const char* const ALLOWED_ARGUMENTS[] = {"service", "action"};

// 允许的服务动作名，与 ServiceAction 枚举顺序一致
const char* const ACTION_CHOICES[] = {"start", "stop", "restart", "reload", "enable", "disable"};

// 服务名最大长度
const size_t MAX_SERVICE_NAME_BYTES = 64;

// 输出文本最大长度
const size_t MAX_OUTPUT_BYTES = 4096;

// 局部内存池大小
const size_t LOCAL_ARENA_CHUNK_BYTES = 65536;
const size_t LOCAL_ARENA_MAX_BYTES = 8388608;

// 动作执行输出缓冲上限
const size_t ACTION_OUTPUT_LIMIT = 32768;

// 留给状态读取的期限余量（毫秒）
const int64_t ACTION_DEADLINE_MARGIN_MS = 5000;

// 在服务列表里查找有启动脚本的同名服务
bool FindScriptService(const Base::Array<Platform::ServiceInfo>& services, Base::TextView name, Platform::ServiceInfo& found)
{
    for (size_t index = 0; index < services.Count(); ++index) {
        const Platform::ServiceInfo& item = services.At(index);
        if (item.hasScript && item.name.Equals(name)) {
            found = item;
            return true;
        }
    }
    return false;
}

// 读取服务列表；系统目录走 LoadServices，测试目录走 BuildServiceList
Base::Status LoadServiceSnapshot(Base::Arena& arena, const Platform::ServiceDirectories& directories, int64_t deadlineMs, Base::Array<Platform::ServiceInfo>& services, bool& hasRunState)
{
    if (directories.scripts == Platform::SYSTEM_SERVICE_DIRECTORIES.scripts) {
        return Platform::LoadServices(arena, deadlineMs, services, hasRunState);
    }
    hasRunState = false;
    return Platform::BuildServiceList(arena, directories, Base::TextView{}, services);
}

// 写入服务状态对象
void WriteServiceState(Json::JsonWriter& writer, const char* key, bool enabled, bool hasRunState, bool running)
{
    writer.Key(key);
    writer.BeginObject();
    writer.Key("enabled");
    writer.Bool(enabled);
    if (hasRunState) {
        writer.Key("running");
        writer.Bool(running);
    }
    writer.EndObject();
}

} // namespace

namespace Tools::ServiceControl {

Base::Status ControlService(ToolContext& context, const Json::JsonValue& arguments, const Platform::ServiceDirectories& directories, Json::JsonWriter& result)
{
    ToolArguments reader(context.arena, arguments);
    Base::Status status = reader.AllowOnly(ALLOWED_ARGUMENTS, sizeof(ALLOWED_ARGUMENTS) / sizeof(ALLOWED_ARGUMENTS[0]));
    if (!status.IsOk()) {
        return status;
    }

    Base::TextView serviceName = {};
    status = reader.ReadText("service", MAX_SERVICE_NAME_BYTES, serviceName);
    if (!status.IsOk()) {
        return status;
    }
    if (serviceName.length == 0) {
        return Base::Status::Fail(Base::StatusCode::INVALID_ARGUMENT, "service: required");
    }

    size_t actionIndex = sizeof(ACTION_CHOICES) / sizeof(ACTION_CHOICES[0]);
    status = reader.ReadChoice("action", ACTION_CHOICES, sizeof(ACTION_CHOICES) / sizeof(ACTION_CHOICES[0]), actionIndex);
    if (!status.IsOk()) {
        return status;
    }
    if (actionIndex >= sizeof(ACTION_CHOICES) / sizeof(ACTION_CHOICES[0])) {
        return Base::Status::Fail(Base::StatusCode::INVALID_ARGUMENT, "action: required");
    }

    Policy::ToolGuard* guard = nullptr;
    status = RequireGuard(context, guard);
    if (!status.IsOk()) {
        return status;
    }

    if (Platform::IsForbiddenService(serviceName)) {
        return Base::Status::Fail(Base::StatusCode::PERMISSION_DENIED, "this service cannot be controlled");
    }
    if (Platform::IsSensitiveService(serviceName) && !Policy::HasGrant(guard->Grants().services, serviceName)) {
        return Base::Status::Fail(Base::StatusCode::PERMISSION_DENIED, "this service can cut the connection; add list allow_service in /etc/config/openwrt-mcp to allow it");
    }

    Base::Arena localArena(LOCAL_ARENA_CHUNK_BYTES, LOCAL_ARENA_MAX_BYTES);
    Base::Array<Platform::ServiceInfo> beforeServices(localArena);
    bool hasBeforeRunState = false;
    status = LoadServiceSnapshot(localArena, directories, context.deadlineMs, beforeServices, hasBeforeRunState);
    if (!status.IsOk()) {
        return status;
    }

    Platform::ServiceInfo beforeInfo = {};
    if (!FindScriptService(beforeServices, serviceName, beforeInfo)) {
        return Base::Status::Fail(Base::StatusCode::NOT_FOUND, "service not found");
    }

    const Platform::ServiceAction action = static_cast<Platform::ServiceAction>(actionIndex);
    const char* const actionName = Platform::ServiceActionName(action);

    Base::TextBuffer detailBuffer(localArena, 256);
    status = detailBuffer.Append(Base::TextView::FromCString(actionName));
    if (status.IsOk()) {
        status = detailBuffer.Append(Base::TextView::FromCString(" "));
    }
    if (status.IsOk()) {
        status = detailBuffer.Append(serviceName);
    }
    if (!status.IsOk()) {
        return status;
    }
    RecordChange(context, "service_control", detailBuffer.View());

    const int64_t actionDeadlineMs = context.deadlineMs > ACTION_DEADLINE_MARGIN_MS ? context.deadlineMs - ACTION_DEADLINE_MARGIN_MS : 0;
    Base::TextBuffer actionOutput(localArena, ACTION_OUTPUT_LIMIT);
    int exitCode = 0;
    const Base::Status actionStatus = Platform::RunServiceAction(directories.scripts, serviceName, action, actionDeadlineMs, actionOutput, exitCode);
    if (!actionStatus.IsOk() && actionStatus.code != Base::StatusCode::TIMED_OUT) {
        return actionStatus;
    }
    const bool timedOut = (actionStatus.code == Base::StatusCode::TIMED_OUT);

    Base::Array<Platform::ServiceInfo> afterServices(localArena);
    bool hasAfterRunState = false;
    const Base::Status afterStatus = LoadServiceSnapshot(localArena, directories, context.deadlineMs, afterServices, hasAfterRunState);
    Platform::ServiceInfo afterInfo = beforeInfo;
    bool hasAfterInfo = false;
    if (afterStatus.IsOk()) {
        hasAfterInfo = FindScriptService(afterServices, serviceName, afterInfo);
    }

    Base::TextView redactedOutput = {};
    if (!Policy::RedactText(localArena, actionOutput.View(), redactedOutput).IsOk()) {
        redactedOutput = Base::TextView::FromCString(Policy::REDACTED_TEXT);
    }
    if (redactedOutput.length > MAX_OUTPUT_BYTES) {
        redactedOutput = redactedOutput.Slice(0, MAX_OUTPUT_BYTES);
    }

    result.BeginObject();
    result.Key("service");
    result.Text(serviceName);
    result.Key("action");
    result.Text(Base::TextView::FromCString(actionName));
    result.Key("outcome");
    if (timedOut) {
        result.Text(Base::TextView::FromCString("unknown"));
    } else if (exitCode == 0) {
        result.Text(Base::TextView::FromCString("completed"));
        result.Key("exitCode");
        result.Int64(exitCode);
    } else {
        result.Text(Base::TextView::FromCString("failed"));
        result.Key("exitCode");
        result.Int64(exitCode);
    }
    result.Key("output");
    result.Text(redactedOutput);
    WriteServiceState(result, "before", beforeInfo.isEnabled, hasBeforeRunState, beforeInfo.isRunning);
    WriteServiceState(result, "after", hasAfterInfo ? afterInfo.isEnabled : beforeInfo.isEnabled, hasAfterRunState && hasAfterInfo, afterInfo.isRunning);
    WriteDataNotice(result);
    result.EndObject();
    return Base::Status::Ok();
}

namespace {

Base::Status Handle(ToolContext& context, const Json::JsonValue& arguments, Json::JsonWriter& result)
{
    return ControlService(context, arguments, Platform::SYSTEM_SERVICE_DIRECTORIES, result);
}

} // namespace

extern const ToolSpec SPEC;
const ToolSpec SPEC = {
    "service_control",
    "Control a service",
    "Start, stop, restart, reload, enable or disable an init script. Services that can cut the connection must be allowed by the user with allow_service.",
    "{\"type\":\"object\",\"additionalProperties\":false,\"properties\":{\"service\":{\"type\":\"string\",\"description\":\"Service name\"},\"action\":{\"type\":\"string\",\"enum\":[\"start\",\"stop\",\"restart\",\"reload\",\"enable\",\"disable\"],\"description\":\"Action to perform\"}},\"required\":[\"service\",\"action\"]}",
    RiskLevel::RECOVERABLE,
    nullptr,
    Handle,
};

}
