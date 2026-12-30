// 插件状态实现：收集本机数据，按插件描述判断安装、自启与运行状态，并列出端口持有进程。
// SPDX-License-Identifier: GPL-3.0-only

#include "Platform/PluginState.h"

#include "Platform/UciStore.h"

#include <stdint.h>
#include <stdlib.h>
#include <string.h>
#include <unistd.h>

namespace Platform {

namespace {
// 单个进程命令行的字节上限与所有命令行合计的字节上限
const size_t MAX_COMMAND_LINE_BYTES = 4096;
const size_t MAX_ALL_COMMAND_LINE_BYTES = 4194304;

// 软件包列表的数量上限
const size_t MAX_PACKAGE_COUNT = 20000;

// 进程号列表的数量上限
const size_t MAX_PROCESS_ID_COUNT = 64;

// 每个进程读取描述符的数量上限
const size_t MAX_DESCRIPTOR_COUNT = 4096;

// 进程名在 /proc 里的最大长度
const size_t MAX_PROCESS_NAME_BYTES = 15;

// 局部内存池的块大小与总量上限
const size_t LOCAL_ARENA_CHUNK_BYTES = 4096;
const size_t LOCAL_ARENA_MAX_BYTES = 4194304;

// 失败说明
const char* const OUT_OF_MEMORY_MESSAGE = "out of request memory";

// 状态名
const char* const RUNNING_NAME = "running";
const char* const STOPPED_NAME = "stopped";
const char* const UNKNOWN_NAME = "unknown";

// 空文本使用的静态内容，保证空文本的 data 不为空
const char EMPTY_TEXT[] = "";

// 空文本的视图
Base::TextView EmptyText()
{
    Base::TextView view;
    view.data = EMPTY_TEXT;
    view.length = 0;
    return view;
}

// 内存不足的结果
Base::Status OutOfMemory()
{
    return Base::Status::Fail(Base::StatusCode::UNAVAILABLE, OUT_OF_MEMORY_MESSAGE);
}

// 把文本复制到 Arena，结果不以 0 结尾；空文本返回静态空串，内存不足返回 data 为 nullptr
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

// 把命令行参数用空格连接成一行；失败或内核线程时把空文本作为命令行，保证下标一致
void AppendCommandLine(Base::Arena& arena, const char* procRoot, int processId, size_t& totalBytes,
    Base::Arena& lineArena, Base::TextView& commandLine)
{
    commandLine = EmptyText();
    if (totalBytes >= MAX_ALL_COMMAND_LINE_BYTES) {
        return;
    }
    Base::Array<Base::TextView> arguments(lineArena);
    if (!System::ReadCommandLine(lineArena, procRoot, processId, arguments).IsOk()) {
        return;
    }
    const size_t argumentCount = arguments.Count();
    if (argumentCount == 0) {
        return;
    }
    size_t limitBytes = MAX_ALL_COMMAND_LINE_BYTES - totalBytes;
    if (limitBytes > MAX_COMMAND_LINE_BYTES) {
        limitBytes = MAX_COMMAND_LINE_BYTES;
    }
    char* text = static_cast<char*>(arena.Allocate(limitBytes + 1, 1));
    if (text == nullptr) {
        return;
    }
    size_t lineBytes = 0;
    for (size_t index = 0; index < argumentCount; ++index) {
        const Base::TextView argument = arguments.At(index);
        const size_t separatorBytes = index > 0 ? 1 : 0;
        if (separatorBytes + argument.length > limitBytes - lineBytes) {
            break;
        }
        if (separatorBytes > 0) {
            text[lineBytes] = ' ';
            ++lineBytes;
        }
        if (argument.length > 0) {
            memcpy(text + lineBytes, argument.data, argument.length);
            lineBytes += argument.length;
        }
    }
    text[lineBytes] = '\0';
    totalBytes += lineBytes;
    commandLine.data = text;
    commandLine.length = lineBytes;
}

// 服务名是否与插件描述里的某一项完全相同
bool HasServiceName(const PluginDescriptor& descriptor, const ServiceInfo& service)
{
    const size_t serviceCount = descriptor.services.Count();
    for (size_t index = 0; index < serviceCount; ++index) {
        if (descriptor.services.At(index).Equals(service.name)) {
            return true;
        }
    }
    return false;
}

// 进程名是否与插件描述里的一列相同；/proc 里的进程名最多 15 个字节，比较时也只取前 15 个字节
bool MatchesProcessName(Base::TextView processName, const Base::Array<Base::TextView>& names)
{
    const size_t nameCount = names.Count();
    for (size_t index = 0; index < nameCount; ++index) {
        const Base::TextView expected = names.At(index);
        const size_t expectedBytes =
            expected.length < MAX_PROCESS_NAME_BYTES ? expected.length : MAX_PROCESS_NAME_BYTES;
        if (processName.length != expectedBytes) {
            continue;
        }
        if (processName.Equals(expected.Slice(0, expectedBytes))) {
            return true;
        }
    }
    return false;
}

// 命令行是否包含插件描述里的一处路径片段，区分大小写
bool ContainsMarker(Base::TextView commandLine, const Base::Array<Base::TextView>& markers)
{
    const size_t markerCount = markers.Count();
    for (size_t index = 0; index < markerCount; ++index) {
        const Base::TextView marker = markers.At(index);
        if (marker.length == 0) {
            continue;
        }
        size_t position = 0;
        if (commandLine.Find(marker, position)) {
            return true;
        }
    }
    return false;
}

// 进程号是否已经记录
bool HasProcessId(const Base::Array<int>& processIds, int processId)
{
    const size_t count = processIds.Count();
    for (size_t index = 0; index < count; ++index) {
        if (processIds.At(index) == processId) {
            return true;
        }
    }
    return false;
}

// 记录一个进程号；已记录或已到上限时什么也不做，内存不足时返回 false
bool AppendProcessId(Base::Array<int>& processIds, int processId)
{
    if (processIds.Count() >= MAX_PROCESS_ID_COUNT || HasProcessId(processIds, processId)) {
        return true;
    }
    return processIds.Push(processId).IsOk();
}

// 套接字 inode 到套接字下标的散列表，开放寻址，容量为不小于套接字数两倍的 2 的幂
struct InodeTable {
    // 每个桶记录的套接字下标，空桶为 SIZE_MAX
    size_t* slots;
    // 桶的个数与掩码
    size_t capacity;
    size_t mask;
};

// 计算 inode 的散列值
size_t HashInode(uint64_t inode)
{
    return static_cast<size_t>(inode ^ (inode >> 32));
}

// 把套接字的 inode 放入表；inode 为 0 的跳过
void InsertInode(InodeTable& table, uint64_t inode, size_t socketIndex)
{
    if (inode == 0) {
        return;
    }
    size_t position = HashInode(inode) & table.mask;
    for (;;) {
        if (table.slots[position] == SIZE_MAX) {
            table.slots[position] = socketIndex;
            return;
        }
        position = (position + 1) & table.mask;
    }
}

// 查找 inode 对应的套接字下标；找不到返回 SIZE_MAX
size_t FindInode(const InodeTable& table, const Base::Array<System::ListeningSocket>& sockets, uint64_t inode)
{
    size_t position = HashInode(inode) & table.mask;
    for (;;) {
        const size_t socketIndex = table.slots[position];
        if (socketIndex == SIZE_MAX) {
            return SIZE_MAX;
        }
        if (sockets.At(socketIndex).inode == inode) {
            return socketIndex;
        }
        position = (position + 1) & table.mask;
    }
}

// 比较两个文本，text 小于 other 时返回负数
int CompareText(Base::TextView text, Base::TextView other)
{
    const size_t common = text.length < other.length ? text.length : other.length;
    const int order = common == 0 ? 0 : memcmp(text.data, other.data, common);
    if (order != 0) {
        return order;
    }
    if (text.length < other.length) {
        return -1;
    }
    if (text.length > other.length) {
        return 1;
    }
    return 0;
}

// 比较两个端口持有记录：按 port、protocol、address 升序
int ComparePortOwners(const void* leftValue, const void* rightValue)
{
    const PortOwner& left = *static_cast<const PortOwner*>(leftValue);
    const PortOwner& right = *static_cast<const PortOwner*>(rightValue);
    if (left.socket.port != right.socket.port) {
        return left.socket.port < right.socket.port ? -1 : 1;
    }
    const Base::TextView leftProtocol = Base::TextView::FromCString(left.socket.protocol);
    const Base::TextView rightProtocol = Base::TextView::FromCString(right.socket.protocol);
    const int protocolOrder = CompareText(leftProtocol, rightProtocol);
    if (protocolOrder != 0) {
        return protocolOrder;
    }
    return CompareText(left.socket.address, right.socket.address);
}

// 把排好序的端口持有记录复制到调用方的 Arena；文本都换成 Arena 里的副本
Base::Status CopyPortOwners(Base::Arena& arena, const Base::Array<PortOwner>& result, size_t resultCount,
    Base::Array<PortOwner>& owners)
{
    for (size_t index = 0; index < resultCount; ++index) {
        const PortOwner& source = result.At(index);
        Base::TextView addressCopy = CopyText(arena, source.socket.address);
        Base::TextView nameCopy = CopyText(arena, source.processName);
        if (addressCopy.data == nullptr || nameCopy.data == nullptr) {
            return OutOfMemory();
        }
        const size_t protocolBytes = strlen(source.socket.protocol);
        char* protocolCopy = static_cast<char*>(arena.Allocate(protocolBytes + 1, 1));
        if (protocolCopy == nullptr) {
            return OutOfMemory();
        }
        memcpy(protocolCopy, source.socket.protocol, protocolBytes + 1);
        PortOwner copied;
        copied.socket.protocol = protocolCopy;
        copied.socket.address = addressCopy;
        copied.socket.port = source.socket.port;
        copied.socket.inode = source.socket.inode;
        copied.processId = source.processId;
        copied.processName = nameCopy;
        const Base::Status pushStatus = owners.Push(copied);
        if (!pushStatus.IsOk()) {
            return pushStatus;
        }
    }
    return Base::Status::Ok();
}
}

PluginState::PluginState(Base::Arena& arena)
    : processIds(arena)
{
    descriptor = nullptr;
    service = nullptr;
    isInstalled = false;
    isEnabled = false;
    runState = PluginRunState::UNKNOWN;
    packageName = EmptyText();
    version = EmptyText();
}

PluginEnvironment::PluginEnvironment(Base::Arena& arena)
    : services(arena), processes(arena), commandLines(arena), configurations(arena), packages(arena)
{
    hasRunState = false;
}

Base::Status LoadPluginEnvironment(Base::Arena& arena, int64_t deadlineMs, PluginEnvironment& environment)
{
    // 服务：失败时列表为空
    const Base::Status serviceStatus = LoadServices(arena, deadlineMs, environment.services, environment.hasRunState);
    (void)serviceStatus;

    // 配置名：失败时列表为空
    const Base::Status configurationStatus = ListUciPackages(arena, SYSTEM_UCI_DIRECTORIES, environment.configurations);
    (void)configurationStatus;

    // 软件包：有本地数据库时才读取，失败时列表为空
    const PackageSource source = DetectPackageSource();
    if (source.format != PackageFormat::NONE) {
        size_t totalCount = 0;
        const Base::Status packageStatus =
            ListPackages(arena, source, EmptyText(), MAX_PACKAGE_COUNT, environment.packages, totalCount);
        (void)packageStatus;
    }

    // 进程与命令行：进程读取失败时列表为空，命令行列表也为空
    const Base::Status processStatus = System::ListProcesses(arena, System::PROC_ROOT, environment.processes);
    if (!processStatus.IsOk()) {
        return Base::Status::Ok();
    }
    Base::Arena lineArena(LOCAL_ARENA_CHUNK_BYTES, LOCAL_ARENA_MAX_BYTES);
    const size_t processCount = environment.processes.Count();
    size_t totalCommandBytes = 0;
    for (size_t index = 0; index < processCount; ++index) {
        Base::TextView commandLine = EmptyText();
        AppendCommandLine(arena, System::PROC_ROOT, environment.processes.At(index).processId, totalCommandBytes,
            lineArena, commandLine);
        const Base::Status pushStatus = environment.commandLines.Push(commandLine);
        if (!pushStatus.IsOk()) {
            return pushStatus;
        }
    }
    return Base::Status::Ok();
}

Base::Status EvaluatePlugin(Base::Arena& arena, const PluginDescriptor& descriptor,
    const PluginEnvironment& environment, PluginState& state)
{
    // 先放入调用方的 Arena，全部算完后再放进状态，重复调用也不会留下上一次的进程号
    Base::Array<int> processIds(arena);
    state.descriptor = &descriptor;
    state.service = nullptr;
    state.isInstalled = false;
    state.isEnabled = false;
    state.runState = PluginRunState::UNKNOWN;
    state.packageName = EmptyText();
    state.version = EmptyText();

    // 1) 第一个在设备上有启动脚本的服务；任何一个匹配的服务自启就算已启用
    const size_t serviceCount = environment.services.Count();
    for (size_t index = 0; index < serviceCount; ++index) {
        const ServiceInfo& service = environment.services.At(index);
        if (!service.hasScript || !HasServiceName(descriptor, service)) {
            continue;
        }
        if (state.service == nullptr) {
            state.service = &service;
        }
        if (service.isEnabled) {
            state.isEnabled = true;
        }
    }

    // 2) 第一个已安装的软件包，名字完全相同
    const size_t packageCount = descriptor.packages.Count();
    for (size_t index = 0; index < packageCount; ++index) {
        const Base::TextView wanted = descriptor.packages.At(index);
        bool isFound = false;
        for (size_t installedIndex = 0; installedIndex < environment.packages.Count(); ++installedIndex) {
            const PackageInfo& installed = environment.packages.At(installedIndex);
            if (installed.name.Equals(wanted)) {
                state.packageName = installed.name;
                state.version = installed.version;
                isFound = true;
                break;
            }
        }
        if (isFound) {
            break;
        }
    }

    // 3) 有启动脚本或已安装的软件包才算已安装，只有配置文件不算
    state.isInstalled = state.service != nullptr || state.packageName.length > 0;

    // 4) 进程：进程名相同或命令行包含路径片段；忽略本进程
    const int selfProcessId = static_cast<int>(getpid());
    const bool hasProcessNames = descriptor.processes.Count() > 0;
    const bool hasCommandMarkers = descriptor.commandMarkers.Count() > 0;
    const size_t processCount = environment.processes.Count();
    for (size_t index = 0; index < processCount; ++index) {
        const System::ProcessInfo& process = environment.processes.At(index);
        if (process.processId <= 0 || process.processId == selfProcessId) {
            continue;
        }
        if (hasProcessNames && MatchesProcessName(process.name, descriptor.processes)) {
            if (!AppendProcessId(processIds, process.processId)) {
                return OutOfMemory();
            }
            continue;
        }
        if (hasCommandMarkers && index < environment.commandLines.Count()
            && ContainsMarker(environment.commandLines.At(index), descriptor.commandMarkers)) {
            if (!AppendProcessId(processIds, process.processId)) {
                return OutOfMemory();
            }
        }
    }

    // 匹配服务的实例里正在运行的进程号
    bool anyServiceRunning = false;
    for (size_t index = 0; index < serviceCount; ++index) {
        const ServiceInfo& service = environment.services.At(index);
        if (!service.hasScript || !HasServiceName(descriptor, service)) {
            continue;
        }
        if (service.isRunning) {
            anyServiceRunning = true;
        }
        const size_t instanceCount = service.instances == nullptr ? 0 : service.instanceCount;
        for (size_t instanceIndex = 0; instanceIndex < instanceCount; ++instanceIndex) {
            const ServiceInstance& instance = service.instances[instanceIndex];
            if (!instance.isRunning || instance.pid <= 0 || instance.pid > static_cast<int64_t>(INT32_MAX)) {
                continue;
            }
            const int instanceProcessId = static_cast<int>(instance.pid);
            if (instanceProcessId == selfProcessId) {
                continue;
            }
            if (!AppendProcessId(processIds, instanceProcessId)) {
                return OutOfMemory();
            }
        }
    }

    // 5) 运行状态
    if (processIds.Count() > 0 || anyServiceRunning) {
        state.runState = PluginRunState::RUNNING;
    } else if ((hasProcessNames || hasCommandMarkers) && processCount > 0) {
        state.runState = PluginRunState::STOPPED;
    } else {
        bool isRegistered = false;
        for (size_t index = 0; index < serviceCount; ++index) {
            const ServiceInfo& service = environment.services.At(index);
            if (service.hasScript && service.isRegistered && HasServiceName(descriptor, service)) {
                isRegistered = true;
                break;
            }
        }
        if (isRegistered && environment.hasRunState) {
            state.runState = PluginRunState::STOPPED;
        } else if (!state.isInstalled) {
            state.runState = PluginRunState::STOPPED;
        } else {
            state.runState = PluginRunState::UNKNOWN;
        }
    }

    // 把进程号放进状态
    const size_t processIdCount = processIds.Count();
    for (size_t index = 0; index < processIdCount; ++index) {
        const Base::Status pushStatus = state.processIds.Push(processIds.At(index));
        if (!pushStatus.IsOk()) {
            return pushStatus;
        }
    }
    return Base::Status::Ok();
}

Base::Status LoadPortOwners(Base::Arena& arena, const char* procRoot, Base::Array<PortOwner>& owners)
{
    // 所有中间结果都在局部 Arena 里，结果按值复制到调用方的 Arena
    Base::Arena localArena(LOCAL_ARENA_CHUNK_BYTES, LOCAL_ARENA_MAX_BYTES);
    Base::Array<System::ListeningSocket> sockets(localArena);
    const Base::Status socketStatus = System::ListListeningSockets(localArena, procRoot, sockets);
    if (!socketStatus.IsOk()) {
        return Base::Status::Ok();
    }
    const size_t socketCount = sockets.Count();

    // 把套接字的 inode 放进散列表：容量为不小于套接字数两倍的 2 的幂
    if (socketCount > SIZE_MAX / 2) {
        return OutOfMemory();
    }
    const size_t wantedCapacity = socketCount * 2;
    size_t tableCapacity = 8;
    while (tableCapacity < wantedCapacity) {
        if (tableCapacity > SIZE_MAX / 2) {
            return OutOfMemory();
        }
        tableCapacity *= 2;
    }
    if (tableCapacity > SIZE_MAX / sizeof(size_t)) {
        return OutOfMemory();
    }
    size_t* tableSlots = static_cast<size_t*>(localArena.Allocate(tableCapacity * sizeof(size_t), alignof(size_t)));
    if (tableSlots == nullptr) {
        return OutOfMemory();
    }
    for (size_t index = 0; index < tableCapacity; ++index) {
        tableSlots[index] = SIZE_MAX;
    }
    InodeTable table;
    table.slots = tableSlots;
    table.capacity = tableCapacity;
    table.mask = tableCapacity - 1;
    for (size_t index = 0; index < socketCount; ++index) {
        InsertInode(table, sockets.At(index).inode, index);
    }

    // 进程列表按进程号升序：先记下的持有进程就是进程号最小的
    Base::Array<System::ProcessInfo> processes(localArena);
    const Base::Status processStatus = System::ListProcesses(localArena, procRoot, processes);
    if (!processStatus.IsOk()) {
        // 进程读不到时归属未知，但每个监听端口仍然要列出来
        Base::Array<PortOwner> unowned(localArena);
        for (size_t index = 0; index < socketCount; ++index) {
            PortOwner owner;
            owner.socket = sockets.At(index);
            owner.processId = 0;
            owner.processName = EmptyText();
            const Base::Status pushStatus = unowned.Push(owner);
            if (!pushStatus.IsOk()) {
                return OutOfMemory();
            }
        }
        if (socketCount > 1) {
            qsort(&unowned.At(0), socketCount, sizeof(PortOwner), ComparePortOwners);
        }
        return CopyPortOwners(arena, unowned, socketCount, owners);
    }
    const size_t processCount = processes.Count();
    Base::Array<Base::TextView> processNames(localArena);
    for (size_t index = 0; index < processCount; ++index) {
        const Base::TextView nameCopy = CopyText(localArena, processes.At(index).name);
        if (nameCopy.data == nullptr) {
            return OutOfMemory();
        }
        const Base::Status pushStatus = processNames.Push(nameCopy);
        if (!pushStatus.IsOk()) {
            return OutOfMemory();
        }
    }

    // 每个套接字的持有进程号，0 表示还没有找到
    Base::Array<int> ownerProcessIds(localArena);
    for (size_t index = 0; index < socketCount; ++index) {
        const Base::Status pushStatus = ownerProcessIds.Push(0);
        if (!pushStatus.IsOk()) {
            return OutOfMemory();
        }
    }

    // 每个进程用一个新建的局部 Arena 读描述符，读不到就跳过
    for (size_t index = 0; index < processCount; ++index) {
        const int processId = processes.At(index).processId;
        Base::Arena descriptorArena(LOCAL_ARENA_CHUNK_BYTES, LOCAL_ARENA_MAX_BYTES);
        Base::Array<System::OpenDescriptor> descriptors(descriptorArena);
        size_t totalCount = 0;
        const Base::Status descriptorStatus =
            System::ListDescriptors(descriptorArena, procRoot, processId, MAX_DESCRIPTOR_COUNT, descriptors, totalCount);
        if (!descriptorStatus.IsOk()) {
            continue;
        }
        const size_t descriptorCount = descriptors.Count();
        for (size_t descriptorIndex = 0; descriptorIndex < descriptorCount; ++descriptorIndex) {
            uint64_t inode = 0;
            if (!System::ParseSocketInode(descriptors.At(descriptorIndex).target, inode) || inode == 0) {
                continue;
            }
            const size_t socketIndex = FindInode(table, sockets, inode);
            if (socketIndex == SIZE_MAX) {
                continue;
            }
            const int ownerProcessId = ownerProcessIds.At(socketIndex);
            if (ownerProcessId == 0 || processId < ownerProcessId) {
                ownerProcessIds.At(socketIndex) = processId;
            }
        }
    }

    Base::Array<PortOwner> result(localArena);
    for (size_t index = 0; index < socketCount; ++index) {
        PortOwner owner;
        owner.socket = sockets.At(index);
        owner.processId = ownerProcessIds.At(index);
        owner.processName = EmptyText();
        for (size_t processIndex = 0; processIndex < processCount; ++processIndex) {
            if (processes.At(processIndex).processId == owner.processId) {
                owner.processName = processNames.At(processIndex);
                break;
            }
        }
        const Base::Status pushStatus = result.Push(owner);
        if (!pushStatus.IsOk()) {
            return OutOfMemory();
        }
    }
    const size_t resultCount = result.Count();
    if (resultCount > 1) {
        qsort(&result.At(0), resultCount, sizeof(PortOwner), ComparePortOwners);
    }
    return CopyPortOwners(arena, result, resultCount, owners);
}

const char* PluginRunStateName(PluginRunState state)
{
    switch (state) {
    case PluginRunState::RUNNING:
        return RUNNING_NAME;
    case PluginRunState::STOPPED:
        return STOPPED_NAME;
    case PluginRunState::UNKNOWN:
        return UNKNOWN_NAME;
    }
    return UNKNOWN_NAME;
}

}
