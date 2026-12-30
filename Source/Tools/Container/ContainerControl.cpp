// container_control 工具：启动、停止或重启已存在的 Docker 容器，不允许创建、删除或进入容器。
// SPDX-License-Identifier: GPL-3.0-only

#include "Tools/Tool.h"

#include "Base/Arena.h"
#include "Base/Array.h"
#include "Base/Status.h"
#include "Base/TextBuffer.h"
#include "Base/TextView.h"
#include "Json/JsonValue.h"
#include "Json/JsonWriter.h"
#include "Platform/DockerClient.h"
#include "Policy/Redactor.h"
#include "Policy/ToolGuard.h"
#include "System/Clock.h"
#include "Tools/GuardSupport.h"
#include "Tools/ToolSupport.h"

#include <stddef.h>
#include <stdint.h>

namespace Tools::ContainerControl {

Base::Status ControlOne(ToolContext& context, const Json::JsonValue& arguments, const char* socketPath, Json::JsonWriter& result);

namespace {
// 工具元信息
const char* const TOOL_NAME = "container_control";
const char* const TOOL_TITLE = "Control a container";
const char* const TOOL_DESCRIPTION = "Start, stop or restart an existing Docker container. Containers cannot be created, removed or entered.";
const char* const TOOL_SCHEMA = "{\"type\":\"object\",\"additionalProperties\":false,\"required\":[\"container\",\"action\"],\"properties\":{\"container\":{\"type\":\"string\",\"minLength\":1,\"maxLength\":128,\"description\":\"Container name or ID prefix (at least 12 characters for ID prefix).\"},\"action\":{\"type\":\"string\",\"enum\":[\"start\",\"stop\",\"restart\"],\"description\":\"Action to perform on the container.\"}}}";

// 允许的参数名与动作选项
const char* const ALLOWED_ARGUMENTS[] = {"container", "action"};
const char* const ACTION_CHOICES[] = {"start", "stop", "restart"};

// 参数与内存池上限
const size_t MAX_CONTAINER_BYTES = 128;
const size_t MIN_ID_PREFIX_BYTES = 12;
const size_t LOCAL_ARENA_CHUNK_BYTES = 65536;
const size_t LOCAL_ARENA_MAX_BYTES = 8388608;
const size_t DETAIL_BUFFER_MAX_BYTES = 512;
const int64_t CONTROL_RESERVE_MS = 5000;

// 错误说明
const char* const CONTAINER_REQUIRED_MESSAGE = "container: required";
const char* const CONTAINER_INVALID_MESSAGE = "container: invalid container name or id";
const char* const CONTAINER_AMBIGUOUS_MESSAGE = "container: ambiguous id prefix";
const char* const CONTAINER_NOT_FOUND_MESSAGE = "container not found";
const char* const ACTION_REQUIRED_MESSAGE = "action: required";
const char* const DEADLINE_REACHED_MESSAGE = "deadline reached";
const char* const REDACTED_FALLBACK = "***";

// 检查容器是否可用
bool IsContainerControlAvailable()
{
    return Platform::IsDockerAvailable(Platform::DOCKER_SOCKET_PATH);
}

// 脱敏文本，失败时返回 "***"
Base::TextView SafeRedact(Base::Arena& arena, Base::TextView text)
{
    Base::TextView redacted = Base::TextView::FromCString("");
    if (!Policy::RedactText(arena, text, redacted).IsOk()) {
        return Base::TextView::FromCString(REDACTED_FALLBACK);
    }
    return redacted;
}

// 判断容器信息是否与输入匹配（完整名字、完整编号或至少 12 字符的编号前缀）
bool MatchesContainer(const Platform::ContainerInfo& info, Base::TextView query)
{
    if (info.name.Equals(query) || info.id.Equals(query)) {
        return true;
    }
    if (query.length >= MIN_ID_PREFIX_BYTES && info.id.StartsWith(query)) {
        return true;
    }
    return false;
}

// 把动作下标转成平台枚举
Platform::ContainerAction ToContainerAction(size_t actionIndex)
{
    if (actionIndex == 0) {
        return Platform::ContainerAction::START;
    }
    if (actionIndex == 1) {
        return Platform::ContainerAction::STOP;
    }
    return Platform::ContainerAction::RESTART;
}

// 写出结果对象
Base::Status WriteResult(
    Json::JsonWriter& result,
    Base::TextView containerName,
    Base::TextView containerId,
    const char* actionText,
    bool changed,
    Base::TextView stateBefore,
    Base::TextView stateAfter,
    const char* outcomeText)
{
    result.BeginObject();
    result.Key("container");
    result.Text(containerName);
    result.Key("id");
    result.Text(containerId);
    result.Key("action");
    result.Text(Base::TextView::FromCString(actionText));
    result.Key("changed");
    result.Bool(changed);
    result.Key("stateBefore");
    result.Text(stateBefore);
    result.Key("stateAfter");
    result.Text(stateAfter);
    result.Key("outcome");
    result.Text(Base::TextView::FromCString(outcomeText));
    Tools::WriteDataNotice(result);
    result.EndObject();
    return Base::Status::Ok();
}

// 工具入口：使用默认 Docker 套接字
Base::Status Handle(ToolContext& context, const Json::JsonValue& arguments, Json::JsonWriter& result)
{
    return ControlOne(context, arguments, Platform::DOCKER_SOCKET_PATH, result);
}
}

Base::Status ControlOne(ToolContext& context, const Json::JsonValue& arguments, const char* socketPath, Json::JsonWriter& result)
{
    ToolArguments args(context.arena, arguments);
    Base::Status status = args.AllowOnly(ALLOWED_ARGUMENTS, sizeof(ALLOWED_ARGUMENTS) / sizeof(ALLOWED_ARGUMENTS[0]));
    if (!status.IsOk()) {
        return status;
    }

    Base::TextView container = Base::TextView::FromCString("");
    status = args.ReadText("container", MAX_CONTAINER_BYTES, container);
    if (!status.IsOk()) {
        return status;
    }
    if (container.length == 0) {
        return Base::Status::Fail(Base::StatusCode::INVALID_ARGUMENT, CONTAINER_REQUIRED_MESSAGE);
    }
    if (!Platform::IsValidContainerName(container)) {
        return Base::Status::Fail(Base::StatusCode::INVALID_ARGUMENT, CONTAINER_INVALID_MESSAGE);
    }

    size_t actionIndex = 3;
    status = args.ReadChoice("action", ACTION_CHOICES, sizeof(ACTION_CHOICES) / sizeof(ACTION_CHOICES[0]), actionIndex);
    if (!status.IsOk()) {
        return status;
    }
    if (actionIndex >= 3) {
        return Base::Status::Fail(Base::StatusCode::INVALID_ARGUMENT, ACTION_REQUIRED_MESSAGE);
    }

    Policy::ToolGuard* guard = nullptr;
    status = Tools::RequireGuard(context, guard);
    if (!status.IsOk()) {
        return status;
    }

    if (System::MonotonicMs() >= context.deadlineMs) {
        return Base::Status::Fail(Base::StatusCode::TIMED_OUT, DEADLINE_REACHED_MESSAGE);
    }

    Base::Arena localArena(LOCAL_ARENA_CHUNK_BYTES, LOCAL_ARENA_MAX_BYTES);
    Base::Array<Platform::ContainerInfo> containers(localArena);
    status = Platform::ListContainers(localArena, socketPath, true, context.deadlineMs, containers);
    if (!status.IsOk()) {
        return status;
    }

    size_t matchCount = 0;
    Platform::ContainerInfo matched = {};
    for (size_t index = 0; index < containers.Count(); ++index) {
        const Platform::ContainerInfo& info = containers.At(index);
        if (MatchesContainer(info, container)) {
            matched = info;
            ++matchCount;
        }
    }
    if (matchCount == 0) {
        return Base::Status::Fail(Base::StatusCode::NOT_FOUND, CONTAINER_NOT_FOUND_MESSAGE);
    }
    if (matchCount > 1) {
        return Base::Status::Fail(Base::StatusCode::INVALID_ARGUMENT, CONTAINER_AMBIGUOUS_MESSAGE);
    }

    Base::TextBuffer detailBuffer(localArena, DETAIL_BUFFER_MAX_BYTES);
    if (!detailBuffer.Append(Base::TextView::FromCString("container ")).IsOk() ||
        !detailBuffer.Append(Base::TextView::FromCString(ACTION_CHOICES[actionIndex])).IsOk() ||
        !detailBuffer.Append(Base::TextView::FromCString(" ")).IsOk() ||
        !detailBuffer.Append(matched.name).IsOk()) {
        return Base::Status::Fail(Base::StatusCode::INTERNAL, "failed to format audit detail");
    }
    Tools::RecordChange(context, TOOL_NAME, detailBuffer.View());

    bool changed = false;
    bool isUnknownOutcome = false;
    const int64_t controlDeadlineMs = context.deadlineMs - CONTROL_RESERVE_MS;
    status = Platform::ControlContainer(localArena, socketPath, matched.id, ToContainerAction(actionIndex), controlDeadlineMs, changed);
    if (!status.IsOk()) {
        if (status.code == Base::StatusCode::TIMED_OUT) {
            isUnknownOutcome = true;
            changed = false;
        } else {
            return status;
        }
    }

    Base::TextView stateAfter = Base::TextView::FromCString("unknown");
    Base::Array<Platform::ContainerInfo> afterContainers(localArena);
    if (Platform::ListContainers(localArena, socketPath, true, context.deadlineMs, afterContainers).IsOk()) {
        for (size_t index = 0; index < afterContainers.Count(); ++index) {
            const Platform::ContainerInfo& info = afterContainers.At(index);
            if (info.id.Equals(matched.id)) {
                stateAfter = info.state;
                break;
            }
        }
    }

    return WriteResult(
        result,
        SafeRedact(localArena, matched.name),
        SafeRedact(localArena, matched.id),
        ACTION_CHOICES[actionIndex],
        changed,
        SafeRedact(localArena, matched.state),
        SafeRedact(localArena, stateAfter),
        isUnknownOutcome ? "unknown" : "completed");
}

extern const ToolSpec SPEC;
const ToolSpec SPEC = {
    TOOL_NAME,
    TOOL_TITLE,
    TOOL_DESCRIPTION,
    TOOL_SCHEMA,
    RiskLevel::NEEDS_GRANT,
    IsContainerControlAvailable,
    Handle,
};

}
