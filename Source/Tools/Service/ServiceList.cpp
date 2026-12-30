// service_list 工具：列出启动脚本与 procd 服务的运行状态、进程号、退出码和自启顺序。
// SPDX-License-Identifier: GPL-3.0-only

#include "Tools/Tool.h"

#include "Base/Arena.h"
#include "Base/Array.h"
#include "Base/Status.h"
#include "Base/TextView.h"
#include "Json/JsonValue.h"
#include "Json/JsonWriter.h"
#include "Platform/ServiceManager.h"
#include "Policy/Redactor.h"
#include "Tools/ToolSupport.h"

#include <stddef.h>
#include <stdint.h>

namespace Tools::ServiceList {

namespace {
// 收集服务数据的内存池：块大小与总量上限
const size_t DATA_ARENA_CHUNK_BYTES = 65536;
const size_t DATA_ARENA_MAX_BYTES = 8388608;

// 参数长度上限
const size_t MAX_NAME_ARGUMENT_BYTES = 128;

// 服务名最多使用的长度
const size_t MAX_SERVICE_NAME_BYTES = 128;

// 最多输出的服务个数，与设备文本累计的字节上限
const size_t MAX_SERVICE_OUTPUT_COUNT = 300;
const size_t MAX_DEVICE_TEXT_BYTES = 120000;

// 单个实例命令行的字节上限
const size_t MAX_COMMAND_BYTES = 512;

// 每个实例估算字节数时的固定开销
const uint64_t MAX_INSTANCE_OVERHEAD_BYTES = 64;

// 服务状态的固定选项
const char* const STATE_CHOICES[] = { "all", "running", "stopped" };
const size_t STATE_CHOICE_COUNT = sizeof(STATE_CHOICES) / sizeof(STATE_CHOICES[0]);
const size_t STATE_ALL_INDEX = 0;
const size_t STATE_RUNNING_INDEX = 1;

// 调用平台读取服务时的超时上限
const int MAX_SERVICE_TIMEOUT_MS = 5000;

// 错误说明
const char* const STATE_UNAVAILABLE_MESSAGE = "service state is not available";
const char* const DEADLINE_REACHED_MESSAGE = "deadline reached";

// procd 未管理服务时给出的提示
const char* const NOT_MANAGED_NOTE = "not managed by procd; state may be unknown";

// 遮蔽失败时写入的文本
const char* const FALLBACK_REDACTED_TEXT = "***";

// 参数名
const char* const NAME_ARGUMENT = "name";
const char* const STATE_ARGUMENT = "state";

// 服务名复制失败时使用的缓冲，内容为空并以 0 字节结尾
const char EMPTY_NAME_BUFFER[] = "";

// 空文本视图
Base::TextView EmptyView()
{
    return Base::TextView::FromCString("");
}

// 复制服务名并以 0 字节结尾；失败时返回空视图
Base::TextView CopyServiceName(Base::Arena& arena, Base::TextView name)
{
    const char* copied = CopyCString(arena, name.Slice(0, MAX_SERVICE_NAME_BYTES));
    if (copied == nullptr) {
        return Base::TextView::FromCString(EMPTY_NAME_BUFFER);
    }
    return Base::TextView::FromCString(copied);
}

// 把若干长度相加，溢出时返回 uint64 的最大值，保证不会回绕
uint64_t AddLengths(uint64_t total, uint64_t length)
{
    if (length > UINT64_MAX - total) {
        return UINT64_MAX;
    }
    return total + length;
}

// 估算一个服务写进结果占用的字节数：服务名、各实例的命令行与名字，再加每个实例 64 字节的开销；
// 命令行遮蔽后最多 MAX_COMMAND_BYTES 字节，名字最多 MAX_SERVICE_NAME_BYTES 字节
uint64_t EstimateServiceBytes(Base::TextView name, const Platform::ServiceInfo& service)
{
    uint64_t bytes = static_cast<uint64_t>(name.length);
    const Platform::ServiceInstance* instances = service.instances;
    if (instances == nullptr || service.instanceCount == 0) {
        return bytes;
    }
    for (size_t index = 0; index < service.instanceCount; ++index) {
        const Platform::ServiceInstance& instance = instances[index];
        const uint64_t instanceNameBytes = instance.name.length > MAX_SERVICE_NAME_BYTES
            ? static_cast<uint64_t>(MAX_SERVICE_NAME_BYTES)
            : static_cast<uint64_t>(instance.name.length);
        const bool hasCommand = instance.command != nullptr && instance.commandCount > 0;
        const uint64_t commandBytes = hasCommand ? static_cast<uint64_t>(MAX_COMMAND_BYTES) : 0;
        bytes = AddLengths(bytes, AddLengths(instanceNameBytes, AddLengths(commandBytes, MAX_INSTANCE_OVERHEAD_BYTES)));
    }
    return bytes;
}

// 服务是否通过运行状态筛选
bool MatchesState(const Platform::ServiceInfo& service, bool hasRunState, size_t stateIndex)
{
    if (hasRunState == false || stateIndex == STATE_ALL_INDEX) {
        return true;
    }
    if (stateIndex == STATE_RUNNING_INDEX) {
        return service.isRunning;
    }
    // stopped：正在运行的不算
    return !service.isRunning;
}

// 服务是否通过运行状态和名字筛选
bool MatchesFilter(const Platform::ServiceInfo& service, bool hasRunState, size_t stateIndex, Base::TextView nameFilter)
{
    if (MatchesState(service, hasRunState, stateIndex) == false) {
        return false;
    }
    return ContainsIgnoreCase(service.name, nameFilter);
}

// 遮蔽一条实例的命令行；没有命令时返回空视图
Base::TextView RedactInstanceCommand(Base::Arena& arena, const Platform::ServiceInstance& instance)
{
    if (instance.command == nullptr || instance.commandCount == 0) {
        return EmptyView();
    }
    Base::Array<Base::TextView> commandArguments(arena);
    for (size_t index = 0; index < instance.commandCount; ++index) {
        const Base::Status pushStatus = commandArguments.Push(instance.command[index]);
        if (!pushStatus.IsOk()) {
            return Base::TextView::FromCString(FALLBACK_REDACTED_TEXT);
        }
    }
    Base::TextView redacted = EmptyView();
    const Base::Status redactStatus = Policy::RedactCommandLine(arena, commandArguments, MAX_COMMAND_BYTES, redacted);
    if (!redactStatus.IsOk()) {
        return Base::TextView::FromCString(FALLBACK_REDACTED_TEXT);
    }
    return redacted;
}

// 写一个服务对象
void WriteService(Json::JsonWriter& writer, Base::Arena& arena, Base::TextView name, const Platform::ServiceInfo& service,
    bool hasRunState)
{
    // 有脚本但 procd 没有注册，运行状态不可知，既省略 running 又加提示
    const bool stateUnknown = service.isRegistered == false && service.hasScript;

    writer.BeginObject();
    writer.Key("name");
    writer.Text(name);
    writer.Key("enabled");
    writer.Bool(service.isEnabled);
    if (service.startOrder >= 0) {
        writer.Key("startOrder");
        writer.Int64(service.startOrder);
    }
    writer.Key("hasScript");
    writer.Bool(service.hasScript);
    writer.Key("registered");
    writer.Bool(service.isRegistered);
    if (hasRunState && stateUnknown == false) {
        writer.Key("running");
        writer.Bool(service.isRunning);
    }
    if (hasRunState && stateUnknown) {
        writer.Key("note");
        writer.Text(Base::TextView::FromCString(NOT_MANAGED_NOTE));
    }
    if (service.instanceCount > 0 && service.instances != nullptr) {
        writer.Key("instances");
        writer.BeginArray();
        for (size_t index = 0; index < service.instanceCount; ++index) {
            const Platform::ServiceInstance& instance = service.instances[index];
            writer.BeginObject();
            writer.Key("name");
            writer.Text(CopyServiceName(arena, instance.name));
            writer.Key("running");
            writer.Bool(instance.isRunning);
            if (instance.pid != 0) {
                writer.Key("pid");
                writer.Int64(instance.pid);
            }
            if (instance.hasExitCode) {
                writer.Key("exitCode");
                writer.Int64(instance.exitCode);
            }
            const Base::TextView command = RedactInstanceCommand(arena, instance);
            if (command.length > 0) {
                writer.Key("command");
                writer.Text(command);
            }
            writer.EndObject();
        }
        writer.EndArray();
    }
    writer.EndObject();
}

// 工具处理函数：检查参数，收集服务列表并按筛选条件写出
Base::Status HandleServiceList(ToolContext& context, const Json::JsonValue& arguments, Json::JsonWriter& result)
{
    // 1) 参数检查：错误说明要放进 context.arena，函数返回后仍然有效
    ToolArguments checker(context.arena, arguments);
    const char* const allowedNames[] = { NAME_ARGUMENT, STATE_ARGUMENT };
    Base::Status status = checker.AllowOnly(allowedNames, sizeof(allowedNames) / sizeof(allowedNames[0]));
    if (!status.IsOk()) {
        return status;
    }
    Base::TextView nameFilter = EmptyView();
    status = checker.ReadText(NAME_ARGUMENT, MAX_NAME_ARGUMENT_BYTES, nameFilter);
    if (!status.IsOk()) {
        return status;
    }
    size_t stateIndex = STATE_ALL_INDEX;
    status = checker.ReadChoice(STATE_ARGUMENT, STATE_CHOICES, STATE_CHOICE_COUNT, stateIndex);
    if (!status.IsOk()) {
        return status;
    }

    // 2) 期限检查
    const int timeoutMs = RemainingTimeoutMs(context.deadlineMs, MAX_SERVICE_TIMEOUT_MS);
    if (timeoutMs == 0) {
        return Base::Status::Fail(Base::StatusCode::TIMED_OUT, DEADLINE_REACHED_MESSAGE);
    }

    // 3) 读取服务列表
    Base::Arena dataArena(DATA_ARENA_CHUNK_BYTES, DATA_ARENA_MAX_BYTES);
    Base::Array<Platform::ServiceInfo> services(dataArena);
    bool hasRunState = false;
    status = Platform::LoadServices(dataArena, context.deadlineMs, services, hasRunState);
    if (!status.IsOk()) {
        return status;
    }
    if (hasRunState == false && stateIndex != STATE_ALL_INDEX) {
        return Base::Status::Fail(Base::StatusCode::UNAVAILABLE, STATE_UNAVAILABLE_MESSAGE);
    }

    // 4) 统计筛选后的总数
    size_t matchedCount = 0;
    for (size_t index = 0; index < services.Count(); ++index) {
        if (MatchesFilter(services.At(index), hasRunState, stateIndex, nameFilter)) {
            ++matchedCount;
        }
    }

    // 5) 写结果：写入以后不再返回错误
    result.BeginObject();
    result.Key("runStateAvailable");
    result.Bool(hasRunState);
    result.Key("total");
    result.Uint64(static_cast<uint64_t>(matchedCount));
    result.Key("services");
    result.BeginArray();
    size_t writtenCount = 0;
    size_t deviceBytes = 0;
    bool truncated = false;
    for (size_t index = 0; index < services.Count(); ++index) {
        const Platform::ServiceInfo& service = services.At(index);
        if (MatchesFilter(service, hasRunState, stateIndex, nameFilter) == false) {
            continue;
        }
        if (writtenCount >= MAX_SERVICE_OUTPUT_COUNT) {
            truncated = true;
            break;
        }
        const Base::TextView name = CopyServiceName(dataArena, service.name);
        // 先按估算的字节数占用额度，放不下就停止且不再写这个服务
        const uint64_t serviceBytes = EstimateServiceBytes(name, service);
        if (serviceBytes > static_cast<uint64_t>(MAX_DEVICE_TEXT_BYTES - deviceBytes)) {
            truncated = true;
            break;
        }
        deviceBytes += static_cast<size_t>(serviceBytes);
        WriteService(result, dataArena, name, service, hasRunState);
        ++writtenCount;
    }
    result.EndArray();
    result.Key("truncated");
    result.Bool(truncated);
    Tools::WriteDataNotice(result);
    result.EndObject();
    return Base::Status::Ok();
}
}

extern const ToolSpec SPEC;
const ToolSpec SPEC = {
    "service_list",
    "List services",
    "List init scripts and procd services with running state, process ids, exit codes and start at boot.",
    "{\"type\":\"object\",\"additionalProperties\":false,\"properties\":{\"name\":{\"type\":\"string\",\"maxLength\":128,\"description\":\"Only list services whose names contain this text, ignoring case.\"},\"state\":{\"type\":\"string\",\"enum\":[\"all\",\"running\",\"stopped\"],\"default\":\"all\",\"description\":\"Which services to list by running state.\"}}}",
    RiskLevel::READ_ONLY,
    nullptr,
    &HandleServiceList,
};

}
