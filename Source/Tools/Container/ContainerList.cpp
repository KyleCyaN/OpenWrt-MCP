// container_list 工具：列出 Docker 与 LXC 容器，省略标签与环境变量。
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
#include "Platform/LxcReport.h"
#include "Platform/UbusClient.h"
#include "Policy/Redactor.h"
#include "System/Clock.h"
#include "Tools/ToolSupport.h"

#include <stddef.h>
#include <stdint.h>

namespace Tools::ContainerList {

Base::Status ListAll(ToolContext& context, const Json::JsonValue& arguments, const char* socketPath, Json::JsonWriter& result);

namespace {

// 内存池与输出限制
const size_t WORK_CHUNK_BYTES = 65536;
const size_t WORK_MAX_BYTES = 8388608;
const size_t LXC_REPLY_LIMIT = 262144;
const size_t MAX_ARRAY_TEXT_BYTES = 120000;
const size_t SHORT_ID_LENGTH = 12;

// 参数范围
const int64_t MIN_LIMIT = 1;
const int64_t MAX_LIMIT = 200;
const int64_t DEFAULT_LIMIT = 100;

// 超时上限（毫秒）
const int DOCKER_TIMEOUT_MS = 10000;
const int LXC_TIMEOUT_MS = 5000;

// LXC 可执行文件路径
const char* const LXC_PATHS[] = {"/usr/bin/lxc-start", nullptr};

// 允许的参数名
const char* const ALLOWED_ARGUMENTS[] = {"includeStopped", "limit"};

// 不可用来源记录
struct UnavailableSource {
    const char* source;
    const char* message;
};

// 对设备文本进行脱敏；失败时返回 "***"
Base::TextView SafeRedact(Base::Arena& arena, Base::TextView input)
{
    if (input.length == 0) {
        return Base::TextView{"", 0};
    }
    Base::TextView redacted{nullptr, 0};
    if (!Policy::RedactText(arena, input, redacted).IsOk()) {
        return Base::TextView::FromCString("***");
    }
    return redacted;
}

// 判断 LXC 容器是否应包含在结果中
bool ShouldIncludeLxc(const Platform::LxcContainer& container, bool includeStopped)
{
    if (includeStopped) {
        return true;
    }
    return container.state.Equals(Base::TextView::FromCString("running"));
}

// 判断工具是否可用
bool IsAvailable()
{
    return Platform::IsDockerAvailable(Platform::DOCKER_SOCKET_PATH) || Tools::FindExecutable(LXC_PATHS) != nullptr;
}

// 工具入口：使用默认 Docker 套接字
Base::Status Handle(ToolContext& context, const Json::JsonValue& arguments, Json::JsonWriter& result)
{
    return ListAll(context, arguments, Platform::DOCKER_SOCKET_PATH, result);
}

}

Base::Status ListAll(ToolContext& context, const Json::JsonValue& arguments, const char* socketPath, Json::JsonWriter& result)
{
    Tools::ToolArguments args(context.arena, arguments);
    Base::Status status = args.AllowOnly(ALLOWED_ARGUMENTS, sizeof(ALLOWED_ARGUMENTS) / sizeof(ALLOWED_ARGUMENTS[0]));
    if (!status.IsOk()) {
        return status;
    }

    bool includeStopped = true;
    status = args.ReadBool("includeStopped", includeStopped);
    if (!status.IsOk()) {
        return status;
    }

    int64_t limit = DEFAULT_LIMIT;
    status = args.ReadInt64("limit", MIN_LIMIT, MAX_LIMIT, limit);
    if (!status.IsOk()) {
        return status;
    }

    Base::Arena workArena(WORK_CHUNK_BYTES, WORK_MAX_BYTES);
    Base::Array<Platform::ContainerInfo> dockerContainers(workArena);
    Base::Array<Platform::LxcContainer> lxcContainers(workArena);
    Base::Array<UnavailableSource> unavailable(workArena);

    size_t attemptedCount = 0;
    size_t failedCount = 0;

    if (socketPath != nullptr && Platform::IsDockerAvailable(socketPath)) {
        ++attemptedCount;
        const int timeoutMs = Tools::RemainingTimeoutMs(context.deadlineMs, DOCKER_TIMEOUT_MS);
        if (timeoutMs == 0) {
            return Base::Status::Fail(Base::StatusCode::TIMED_OUT, "deadline reached");
        }
        const int64_t callDeadlineMs = System::MonotonicMs() + static_cast<int64_t>(timeoutMs);
        const Base::Status dockerStatus = Platform::ListContainers(workArena, socketPath, includeStopped, callDeadlineMs, dockerContainers);
        if (!dockerStatus.IsOk()) {
            ++failedCount;
            const Base::Status pushStatus = unavailable.Push(UnavailableSource{"docker", dockerStatus.message});
            if (!pushStatus.IsOk()) {
                return pushStatus;
            }
        }
    }

    if (Tools::FindExecutable(LXC_PATHS) != nullptr) {
        ++attemptedCount;
        const int timeoutMs = Tools::RemainingTimeoutMs(context.deadlineMs, LXC_TIMEOUT_MS);
        if (timeoutMs == 0) {
            return Base::Status::Fail(Base::StatusCode::TIMED_OUT, "deadline reached");
        }
        Platform::UbusClient ubus;
        Base::Status lxcStatus = ubus.Connect();
        if (lxcStatus.IsOk()) {
            Base::TextBuffer lxcBuffer(workArena, LXC_REPLY_LIMIT);
            lxcStatus = ubus.Call("lxc", "list", nullptr, timeoutMs, lxcBuffer);
            if (lxcStatus.IsOk()) {
                lxcStatus = Platform::ParseLxcList(workArena, lxcBuffer.View(), lxcContainers);
            }
        }
        if (!lxcStatus.IsOk()) {
            ++failedCount;
            const Base::Status pushStatus = unavailable.Push(UnavailableSource{"lxc", lxcStatus.message});
            if (!pushStatus.IsOk()) {
                return pushStatus;
            }
        }
    }

    if (attemptedCount > 0 && failedCount == attemptedCount) {
        return Base::Status::Fail(Base::StatusCode::UNAVAILABLE, "failed to list containers");
    }

    size_t lxcFilteredCount = 0;
    for (size_t index = 0; index < lxcContainers.Count(); ++index) {
        if (ShouldIncludeLxc(lxcContainers.At(index), includeStopped)) {
            ++lxcFilteredCount;
        }
    }

    const size_t totalCount = dockerContainers.Count() + lxcFilteredCount;
    const size_t itemLimit = static_cast<size_t>(limit);
    size_t writtenCount = 0;
    size_t writtenTextBytes = 0;
    bool truncated = false;

    result.BeginObject();
    result.Key("containers");
    result.BeginArray();

    for (size_t index = 0; index < dockerContainers.Count(); ++index) {
        if (writtenCount >= itemLimit || writtenTextBytes >= MAX_ARRAY_TEXT_BYTES) {
            truncated = true;
            break;
        }

        const Platform::ContainerInfo& item = dockerContainers.At(index);
        const Base::TextView shortId = item.id.Slice(0, SHORT_ID_LENGTH);
        const Base::TextView name = SafeRedact(workArena, item.name);
        const Base::TextView image = SafeRedact(workArena, item.image);
        const Base::TextView state = SafeRedact(workArena, item.state);
        const Base::TextView itemStatus = SafeRedact(workArena, item.status);

        result.BeginObject();
        result.Key("runtime");
        result.Text(Base::TextView::FromCString("docker"));
        writtenTextBytes += 6;

        if (shortId.length > 0) {
            result.Key("id");
            result.Text(shortId);
            writtenTextBytes += shortId.length;
        }
        if (name.length > 0) {
            result.Key("name");
            result.Text(name);
            writtenTextBytes += name.length;
        }
        if (image.length > 0) {
            result.Key("image");
            result.Text(image);
            writtenTextBytes += image.length;
        }
        if (state.length > 0) {
            result.Key("state");
            result.Text(state);
            writtenTextBytes += state.length;
        }
        if (itemStatus.length > 0) {
            result.Key("status");
            result.Text(itemStatus);
            writtenTextBytes += itemStatus.length;
        }
        result.Key("createdAt");
        result.Int64(item.createdAt);

        if (item.portCount > 0 && item.ports != nullptr) {
            result.Key("ports");
            result.BeginArray();
            for (size_t portIndex = 0; portIndex < item.portCount; ++portIndex) {
                const Base::TextView port = SafeRedact(workArena, item.ports[portIndex]);
                result.Text(port);
                writtenTextBytes += port.length;
            }
            result.EndArray();
        }
        result.EndObject();
        ++writtenCount;
    }

    if (!truncated) {
        for (size_t index = 0; index < lxcContainers.Count(); ++index) {
            const Platform::LxcContainer& item = lxcContainers.At(index);
            if (!ShouldIncludeLxc(item, includeStopped)) {
                continue;
            }
            if (writtenCount >= itemLimit || writtenTextBytes >= MAX_ARRAY_TEXT_BYTES) {
                truncated = true;
                break;
            }

            const Base::TextView name = SafeRedact(workArena, item.name);
            const Base::TextView state = SafeRedact(workArena, item.state);

            result.BeginObject();
            result.Key("runtime");
            result.Text(Base::TextView::FromCString("lxc"));
            writtenTextBytes += 3;

            if (name.length > 0) {
                result.Key("name");
                result.Text(name);
                writtenTextBytes += name.length;
            }
            if (state.length > 0) {
                result.Key("state");
                result.Text(state);
                writtenTextBytes += state.length;
            }
            result.EndObject();
            ++writtenCount;
        }
    }

    result.EndArray();

    result.Key("totalCount");
    result.Uint64(static_cast<uint64_t>(totalCount));

    result.Key("truncated");
    result.Bool(truncated);

    result.Key("unavailable");
    result.BeginArray();
    for (size_t index = 0; index < unavailable.Count(); ++index) {
        const UnavailableSource& item = unavailable.At(index);
        result.BeginObject();
        result.Key("source");
        result.Text(Base::TextView::FromCString(item.source));
        result.Key("message");
        result.Text(Base::TextView::FromCString(item.message));
        result.EndObject();
    }
    result.EndArray();

    Tools::WriteDataNotice(result);
    result.EndObject();

    return Base::Status::Ok();
}

extern const ToolSpec SPEC;
const ToolSpec SPEC = {
    "container_list",
    "List containers",
    "List Docker and LXC containers with basic runtime metadata.",
    "{\"type\":\"object\",\"additionalProperties\":false,\"properties\":{\"includeStopped\":{\"type\":\"boolean\",\"description\":\"Include stopped containers\",\"default\":true},\"limit\":{\"type\":\"integer\",\"description\":\"Maximum number of containers to return\",\"minimum\":1,\"maximum\":200,\"default\":100}}}",
    RiskLevel::READ_ONLY,
    IsAvailable,
    Handle
};

}
