// 服务管理实现：从脚本目录、自启链接目录和 ubus service list 回复合并服务列表。
// SPDX-License-Identifier: GPL-3.0-only

#include "Platform/ServiceManager.h"

#include "Base/TextBuffer.h"
#include "Json/JsonValue.h"
#include "Platform/UbusClient.h"
#include "System/Clock.h"

#include <dirent.h>
#include <stdint.h>
#include <stdio.h>
#include <string.h>
#include <sys/stat.h>
#include <unistd.h>

namespace Platform {

namespace {

// 系统目录 /etc/init.d 和 /etc/rc.d
const char* const SYSTEM_SCRIPTS_DIRECTORY = "/etc/init.d";
const char* const SYSTEM_LINKS_DIRECTORY = "/etc/rc.d";

// 上限：服务、每个服务的实例、实例的命令参数
const size_t MAX_SERVICE_COUNT = 1024;
const size_t MAX_INSTANCE_COUNT = 64;
const size_t MAX_COMMAND_COUNT = 128;

// 读取 ubus 回复的超时、回复上限与回复内存池
const int UBUS_TIMEOUT_MS = 3000;
const size_t UBUS_REPLY_BYTES = 1048576;
const size_t REPLY_ARENA_CHUNK_BYTES = 65536;
const size_t REPLY_ARENA_MAX_BYTES = 4194304;

// 服务名与路径长度上限
const size_t MAX_SERVICE_NAME_LENGTH = 128;
const size_t PATH_BUFFER_BYTES = 4096;

// JSON 回复里的成员名
const char* const INSTANCES_KEY = "instances";
const char* const RUNNING_KEY = "running";
const char* const PID_KEY = "pid";
const char* const COMMAND_KEY = "command";
const char* const EXIT_CODE_KEY = "exit_code";

// 自启链接名的前缀字符
const char ENABLED_PREFIX = 'S';
const char DISABLED_PREFIX = 'K';

// 空文本使用的静态内容，保证空文本的 data 不为空
const char EMPTY_TEXT[] = "";

// 失败说明
const char* const OUT_OF_MEMORY_MESSAGE = "out of memory";

// 空文本的视图
Base::TextView EmptyText()
{
    Base::TextView view;
    view.data = EMPTY_TEXT;
    view.length = 0;
    return view;
}

// 复制文本；内存不足时返回 data 为空视图；空文本返回静态空串
Base::TextView CopyText(Base::Arena& arena, Base::TextView text)
{
    if (text.length == 0) {
        return EmptyText();
    }
    char* copy = static_cast<char*>(arena.Allocate(text.length, 1));
    if (copy == nullptr) {
        Base::TextView failed;
        failed.data = nullptr;
        failed.length = 0;
        return failed;
    }
    memcpy(copy, text.data, text.length);
    Base::TextView result;
    result.data = copy;
    result.length = text.length;
    return result;
}

// 在 Arena 上分配 count 个 T；数量为 0、乘法溢出或内存不足时返回 nullptr
template <typename T> T* AllocateArray(Base::Arena& arena, size_t count)
{
    if (count == 0 || count > SIZE_MAX / sizeof(T)) {
        return nullptr;
    }
    return static_cast<T*>(arena.Allocate(count * sizeof(T), alignof(T)));
}

// 服务名是否可用：1 到 128 个字母、数字、'.'、'_'、'+'、'-'
bool IsValidServiceName(Base::TextView name)
{
    if (name.length == 0 || name.length > MAX_SERVICE_NAME_LENGTH || name.data == nullptr) {
        return false;
    }
    for (size_t index = 0; index < name.length; ++index) {
        const char value = name.data[index];
        const bool isLetter = (value >= 'a' && value <= 'z') || (value >= 'A' && value <= 'Z');
        const bool isDigit = value >= '0' && value <= '9';
        if (!isLetter && !isDigit && value != '.' && value != '_' && value != '+' && value != '-') {
            return false;
        }
    }
    return true;
}

// 按字节比较两个名字，name 小于 other 时返回负数
int CompareNames(Base::TextView name, Base::TextView other)
{
    const size_t common = name.length < other.length ? name.length : other.length;
    const int order = common == 0 ? 0 : memcmp(name.data, other.data, common);
    if (order != 0) {
        return order;
    }
    if (name.length < other.length) {
        return -1;
    }
    if (name.length > other.length) {
        return 1;
    }
    return 0;
}

// 合并服务时的工作记录
struct ServiceEntry {
    // 服务名，指向 Arena 里的文本
    Base::TextView name;
    // 是否有启动脚本
    bool hasScript;
    // 是否自启
    bool isEnabled;
    // 自启序号，没有时为 -1
    int startOrder;
    // 是否在 procd 的回复里
    bool isRegistered;
    // 实例是否在运行
    bool isRunning;
    // 实例数组，指向 Arena 里的内存
    const ServiceInstance* instances;
    // 实例个数
    size_t instanceCount;
};

// 合并服务的工作区：维护按名字升序的记录数组
struct BuildState {
    // 内存池，不拥有
    Base::Arena* arena;
    // 记录数组，指向 Arena 里的内存
    ServiceEntry* entries;
    // 记录个数
    size_t count;
    // 记录容量
    size_t capacity;
};

// 按名字查找记录：找到时返回下标，没有时返回应插入的位置
size_t FindServiceEntry(const BuildState& state, Base::TextView name)
{
    size_t index = 0;
    while (index < state.count) {
        const int order = CompareNames(name, state.entries[index].name);
        if (order == 0) {
            return index;
        }
        if (order < 0) {
            return index;
        }
        ++index;
    }
    return state.count;
}

// 扩大记录数组容量，失败返回 false
bool GrowServiceEntries(BuildState& state)
{
    size_t newCapacity = state.capacity == 0 ? 64 : state.capacity * 2;
    if (newCapacity > MAX_SERVICE_COUNT) {
        newCapacity = MAX_SERVICE_COUNT;
    }
    if (newCapacity <= state.capacity) {
        return false;
    }
    ServiceEntry* newEntries = AllocateArray<ServiceEntry>(*state.arena, newCapacity);
    if (newEntries == nullptr) {
        return false;
    }
    if (state.count > 0) {
        memcpy(newEntries, state.entries, state.count * sizeof(ServiceEntry));
    }
    state.entries = newEntries;
    state.capacity = newCapacity;
    return true;
}

// 加入或更新一个服务记录，返回记录下标；服务数到上限时返回 SIZE_MAX
size_t AddServiceEntry(BuildState& state, Base::TextView name, bool hasScript, bool isEnabled, int startOrder,
    bool isRegistered)
{
    const size_t position = FindServiceEntry(state, name);
    if (position < state.count && state.entries[position].name.Equals(name)) {
        ServiceEntry& existing = state.entries[position];
        if (hasScript) {
            existing.hasScript = true;
        }
        if (isEnabled) {
            existing.isEnabled = true;
            existing.startOrder = startOrder;
        }
        if (isRegistered) {
            existing.isRegistered = true;
        }
        return position;
    }
    if (state.count >= MAX_SERVICE_COUNT) {
        return SIZE_MAX;
    }
    if (state.count == state.capacity && !GrowServiceEntries(state)) {
        return SIZE_MAX;
    }
    Base::TextView copied = CopyText(*state.arena, name);
    if (copied.data == nullptr) {
        return SIZE_MAX;
    }
    // 插入位置之后的记录后移一位，保持按名字升序
    for (size_t moveIndex = state.count; moveIndex > position; --moveIndex) {
        state.entries[moveIndex] = state.entries[moveIndex - 1];
    }
    ServiceEntry entry;
    entry.name = copied;
    entry.hasScript = hasScript;
    entry.isEnabled = isEnabled;
    entry.startOrder = startOrder;
    entry.isRegistered = isRegistered;
    entry.isRunning = false;
    entry.instances = nullptr;
    entry.instanceCount = 0;
    state.entries[position] = entry;
    ++state.count;
    return position;
}

// 读取脚本目录：普通文件（符号链接先 stat）且有任意执行权限，跳过 '.' 开头的名字
void CollectScripts(BuildState& state, const char* scriptsDirectory)
{
    if (scriptsDirectory == nullptr || scriptsDirectory[0] == '\0') {
        return;
    }
    DIR* directory = opendir(scriptsDirectory);
    if (directory == nullptr) {
        return;
    }
    for (;;) {
        const struct dirent* entry = readdir(directory);
        if (entry == nullptr) {
            break;
        }
        Base::TextView name = Base::TextView::FromCString(entry->d_name);
        if (name.length == 0 || name.data[0] == '.' || !IsValidServiceName(name)) {
            continue;
        }
        char path[PATH_BUFFER_BYTES];
        const int written = snprintf(path, sizeof(path), "%s/%s", scriptsDirectory, entry->d_name);
        if (written < 0 || static_cast<size_t>(written) >= sizeof(path)) {
            continue;
        }
        struct stat fileStatus;
        if (stat(path, &fileStatus) != 0) {
            continue;
        }
        if (!S_ISREG(fileStatus.st_mode) || (fileStatus.st_mode & (S_IXUSR | S_IXGRP | S_IXOTH)) == 0) {
            continue;
        }
        (void)AddServiceEntry(state, name, true, false, -1, false);
    }
    closedir(directory);
}

// 解析自启链接名：S + 两位数字 + 服务名，成功时取出序号与服务名
bool ParseEnabledLink(Base::TextView name, int& startOrder, Base::TextView& serviceName)
{
    if (name.length < 4 || name.data[0] != ENABLED_PREFIX) {
        return false;
    }
    const char first = name.data[1];
    const char second = name.data[2];
    if (first < '0' || first > '9' || second < '0' || second > '9') {
        return false;
    }
    Base::TextView rest = name.Slice(3, name.length - 3);
    if (rest.length == 0 || !IsValidServiceName(rest)) {
        return false;
    }
    startOrder = (first - '0') * 10 + (second - '0');
    serviceName = rest;
    return true;
}

// 读取自启链接目录：只认已有脚本的服务，K 开头的忽略
void CollectLinks(BuildState& state, const char* linksDirectory)
{
    if (linksDirectory == nullptr || linksDirectory[0] == '\0') {
        return;
    }
    DIR* directory = opendir(linksDirectory);
    if (directory == nullptr) {
        return;
    }
    for (;;) {
        const struct dirent* entry = readdir(directory);
        if (entry == nullptr) {
            break;
        }
        Base::TextView linkName = Base::TextView::FromCString(entry->d_name);
        if (linkName.length > 0 && linkName.data[0] == DISABLED_PREFIX) {
            continue;
        }
        int startOrder = -1;
        Base::TextView serviceName;
        if (!ParseEnabledLink(linkName, startOrder, serviceName)) {
            continue;
        }
        const size_t position = FindServiceEntry(state, serviceName);
        if (position >= state.count || !state.entries[position].name.Equals(serviceName)
            || !state.entries[position].hasScript) {
            continue;
        }
        state.entries[position].isEnabled = true;
        state.entries[position].startOrder = startOrder;
    }
    closedir(directory);
}

// 读取一个实例的命令参数：只取文本元素，超过上限的忽略
Base::Status ReadCommand(Base::Arena& arena, const Json::JsonValue& commandValue, const Base::TextView*& command,
    size_t& commandCount)
{
    command = nullptr;
    commandCount = 0;
    if (commandValue.Type() != Json::JsonType::ARRAY) {
        return Base::Status::Ok();
    }
    size_t total = commandValue.ItemCount();
    if (total == 0) {
        return Base::Status::Ok();
    }
    if (total > MAX_COMMAND_COUNT) {
        total = MAX_COMMAND_COUNT;
    }
    Base::TextView* items = AllocateArray<Base::TextView>(arena, total);
    if (items == nullptr) {
        return Base::Status::Fail(Base::StatusCode::UNAVAILABLE, OUT_OF_MEMORY_MESSAGE);
    }
    size_t index = 0;
    for (size_t itemIndex = 0; itemIndex < total; ++itemIndex) {
        Json::JsonValue item;
        if (!commandValue.ItemAt(itemIndex, item)) {
            continue;
        }
        Base::TextView text;
        if (!item.GetText(text)) {
            // 不是文本的元素跳过
            continue;
        }
        Base::TextView copied = CopyText(arena, text);
        if (copied.data == nullptr) {
            return Base::Status::Fail(Base::StatusCode::UNAVAILABLE, OUT_OF_MEMORY_MESSAGE);
        }
        items[index] = copied;
        ++index;
    }
    command = items;
    commandCount = index;
    return Base::Status::Ok();
}

// 读取一个实例的字段；只取 name、running、pid、command、exit_code，绝不读取 env、data
Base::Status ReadInstance(Base::Arena& arena, Base::TextView instanceName, const Json::JsonValue& instanceValue,
    ServiceInstance& instance, bool& anyRunning)
{
    instance.name = CopyText(arena, instanceName);
    if (instance.name.data == nullptr) {
        return Base::Status::Fail(Base::StatusCode::UNAVAILABLE, OUT_OF_MEMORY_MESSAGE);
    }
    instance.isRunning = false;
    instance.pid = 0;
    instance.hasExitCode = false;
    instance.exitCode = 0;
    instance.command = nullptr;
    instance.commandCount = 0;

    Json::JsonValue field;
    if (instanceValue.FindMember(RUNNING_KEY, field)) {
        bool running = false;
        if (field.GetBool(running) && running) {
            instance.isRunning = true;
            anyRunning = true;
        }
    }
    if (instanceValue.FindMember(PID_KEY, field)) {
        int64_t pid = 0;
        if (field.GetInt64(pid)) {
            instance.pid = pid;
        }
    }
    if (instanceValue.FindMember(EXIT_CODE_KEY, field)) {
        int64_t exitCode = 0;
        if (field.GetInt64(exitCode)) {
            instance.hasExitCode = true;
            instance.exitCode = exitCode;
        }
    }
    if (instanceValue.FindMember(COMMAND_KEY, field)) {
        return ReadCommand(arena, field, instance.command, instance.commandCount);
    }
    return Base::Status::Ok();
}

// 读取一个服务的 instances 对象，最多 MAX_INSTANCE_COUNT 个
Base::Status ReadInstances(Base::Arena& arena, const Json::JsonValue& instancesValue, bool& anyRunning,
    const ServiceInstance*& instances, size_t& instanceCount)
{
    anyRunning = false;
    instances = nullptr;
    instanceCount = 0;
    Json::JsonMemberCursor counter(instancesValue);
    Base::TextView name;
    Json::JsonValue value;
    size_t total = 0;
    while (counter.Next(name, value)) {
        ++total;
    }
    if (total == 0) {
        return Base::Status::Ok();
    }
    const size_t capacity = total > MAX_INSTANCE_COUNT ? MAX_INSTANCE_COUNT : total;
    ServiceInstance* items = AllocateArray<ServiceInstance>(arena, capacity);
    if (items == nullptr) {
        return Base::Status::Fail(Base::StatusCode::UNAVAILABLE, OUT_OF_MEMORY_MESSAGE);
    }
    Json::JsonMemberCursor fill(instancesValue);
    size_t index = 0;
    while (index < capacity && fill.Next(name, value)) {
        Base::Status readStatus = ReadInstance(arena, name, value, items[index], anyRunning);
        if (!readStatus.IsOk()) {
            return readStatus;
        }
        ++index;
    }
    instances = items;
    instanceCount = index;
    return Base::Status::Ok();
}

// 合并 procd 的 service list 回复
Base::Status MergeServiceList(Base::Arena& arena, BuildState& state, Base::TextView serviceListJson)
{
    if (serviceListJson.length == 0 || serviceListJson.data == nullptr) {
        return Base::Status::Ok();
    }
    Json::JsonDocument document;
    Base::Status parseStatus = document.Parse(serviceListJson);
    if (!parseStatus.IsOk()) {
        // 解析失败当作没有数据
        return Base::Status::Ok();
    }
    Json::JsonValue root = document.Root();
    if (root.Type() != Json::JsonType::OBJECT) {
        return Base::Status::Ok();
    }
    Json::JsonMemberCursor cursor(root);
    Base::TextView serviceName;
    Json::JsonValue serviceValue;
    while (cursor.Next(serviceName, serviceValue)) {
        if (!IsValidServiceName(serviceName)) {
            continue;
        }
        const size_t position = AddServiceEntry(state, serviceName, false, false, -1, true);
        if (position == SIZE_MAX) {
            continue;
        }
        Json::JsonValue instancesValue;
        if (!serviceValue.FindMember(INSTANCES_KEY, instancesValue)
            || instancesValue.Type() != Json::JsonType::OBJECT) {
            continue;
        }
        bool anyRunning = false;
        const ServiceInstance* instances = nullptr;
        size_t instanceCount = 0;
        Base::Status instancesStatus = ReadInstances(arena, instancesValue, anyRunning, instances, instanceCount);
        if (!instancesStatus.IsOk()) {
            return instancesStatus;
        }
        state.entries[position].instances = instances;
        state.entries[position].instanceCount = instanceCount;
        if (anyRunning) {
            state.entries[position].isRunning = true;
        }
    }
    return Base::Status::Ok();
}

}

const ServiceDirectories SYSTEM_SERVICE_DIRECTORIES = { SYSTEM_SCRIPTS_DIRECTORY, SYSTEM_LINKS_DIRECTORY };

Base::Status BuildServiceList(Base::Arena& arena, const ServiceDirectories& directories,
    Base::TextView serviceListJson, Base::Array<ServiceInfo>& services)
{
    BuildState state;
    state.arena = &arena;
    state.entries = nullptr;
    state.count = 0;
    state.capacity = 0;

    CollectScripts(state, directories.scripts);
    CollectLinks(state, directories.links);
    Base::Status mergeStatus = MergeServiceList(arena, state, serviceListJson);
    if (!mergeStatus.IsOk()) {
        return mergeStatus;
    }

    // 记录已经按名字升序，直接发布
    for (size_t index = 0; index < state.count; ++index) {
        const ServiceEntry& entry = state.entries[index];
        ServiceInfo info;
        info.name = entry.name;
        info.hasScript = entry.hasScript;
        info.isEnabled = entry.isEnabled;
        info.startOrder = entry.startOrder;
        info.isRegistered = entry.isRegistered;
        info.isRunning = entry.isRunning;
        info.instances = entry.instances;
        info.instanceCount = entry.instanceCount;
        Base::Status pushStatus = services.Push(info);
        if (!pushStatus.IsOk()) {
            return pushStatus;
        }
    }
    return Base::Status::Ok();
}

Base::Status LoadServices(Base::Arena& arena, int64_t deadlineMs, Base::Array<ServiceInfo>& services,
    bool& hasRunState)
{
    hasRunState = false;
    Base::TextView serviceListJson = EmptyText();

    Base::Arena replyArena(REPLY_ARENA_CHUNK_BYTES, REPLY_ARENA_MAX_BYTES);
    Base::TextBuffer reply(replyArena, UBUS_REPLY_BYTES);
    int64_t remainingMs = deadlineMs - System::MonotonicMs();
    if (remainingMs < 0) {
        remainingMs = 0;
    }
    int timeoutMs = UBUS_TIMEOUT_MS;
    if (remainingMs < static_cast<int64_t>(UBUS_TIMEOUT_MS)) {
        timeoutMs = static_cast<int>(remainingMs);
    }
    // 超时为 0 时 libubus 会一直等待，所以剩余时间用完就跳过 ubus 调用
    if (timeoutMs > 0) {
        UbusClient client;
        Base::Status connectStatus = client.Connect();
        if (connectStatus.IsOk()) {
            Base::Status callStatus = client.Call("service", "list", nullptr, timeoutMs, reply);
            if (callStatus.IsOk()) {
                serviceListJson = reply.View();
                hasRunState = true;
            }
        }
    }
    // ubus 不可用时只用目录，运行状态未知
    return BuildServiceList(arena, SYSTEM_SERVICE_DIRECTORIES, serviceListJson, services);
}

}
