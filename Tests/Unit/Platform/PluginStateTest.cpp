// 插件状态的单元测试：手工数据判断安装与运行状态，真实 /proc 的监听端口持有进程。
// SPDX-License-Identifier: GPL-3.0-only

#include "Support/TestFramework.h"

#include "Base/Arena.h"
#include "Base/Array.h"
#include "Base/Runtime.h"
#include "Base/Status.h"
#include "Base/TextView.h"
#include "Platform/PluginCatalog.h"
#include "Platform/PluginState.h"
#include "System/ProcFs.h"

#include <arpa/inet.h>
#include <netinet/in.h>
#include <stddef.h>
#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/socket.h>
#include <unistd.h>

using Base::Arena;
using Base::Array;
using Base::Status;
using Base::StatusCode;
using Base::TextView;
using Platform::EvaluatePlugin;
using Platform::LoadPluginCatalog;
using Platform::LoadPortOwners;
using Platform::PackageInfo;
using Platform::PluginDescriptor;
using Platform::PluginEnvironment;
using Platform::PluginRunState;
using Platform::PluginRunStateName;
using Platform::PluginState;
using Platform::PortOwner;
using Platform::ServiceInfo;
using Platform::ServiceInstance;
using System::ListeningSocket;
using System::ProcessInfo;

namespace {
// 测试用内存池的块大小与总量上限
const size_t ARENA_CHUNK_BYTES = 4096;
const size_t ARENA_MAX_BYTES = 4194304;

// 按 id 查找插件，找不到返回 nullptr
const PluginDescriptor* FindPlugin(const Array<PluginDescriptor*>& plugins, const char* id)
{
    const TextView wanted = TextView::FromCString(id);
    for (size_t index = 0; index < plugins.Count(); ++index) {
        if (plugins.At(index)->id.Equals(wanted)) {
            return plugins.At(index);
        }
    }
    return nullptr;
}

// 建立一条服务记录；name 指向常量文本，instanceCount 为 0
ServiceInfo MakeService(const char* name, bool hasScript, bool isRegistered, bool isRunning)
{
    ServiceInfo service;
    service.name = TextView::FromCString(name);
    service.hasScript = hasScript;
    service.isEnabled = false;
    service.startOrder = -1;
    service.isRegistered = isRegistered;
    service.isRunning = isRunning;
    service.instances = nullptr;
    service.instanceCount = 0;
    return service;
}

// 建立一条进程记录；name 指向常量文本
ProcessInfo MakeProcess(int processId, const char* name)
{
    ProcessInfo process;
    process.processId = processId;
    process.parentId = 0;
    process.name = TextView::FromCString(name);
    process.state = 'S';
    process.threadCount = 1;
    process.residentBytes = 0;
    process.virtualBytes = 0;
    process.cpuTicks = 0;
    process.startTicks = 0;
    return process;
}

// 建立一条软件包记录
PackageInfo MakePackage(const char* name, const char* version)
{
    PackageInfo package;
    package.name = TextView::FromCString(name);
    package.version = TextView::FromCString(version);
    package.architecture = TextView::FromCString("");
    package.description = TextView::FromCString("");
    package.dependencies = TextView::FromCString("");
    package.installedBytes = -1;
    return package;
}

// 建立一条带一个运行实例的服务记录，实例进程号为 instanceProcessId
ServiceInfo MakeRunningService(Arena& arena, const char* name, int64_t instanceProcessId)
{
    ServiceInfo service = MakeService(name, true, false, true);
    void* storage = arena.Allocate(sizeof(ServiceInstance), alignof(ServiceInstance));
    if (storage == nullptr) {
        return service;
    }
    ServiceInstance* instance = new (storage) ServiceInstance;
    instance->name = TextView::FromCString("instance");
    instance->isRunning = true;
    instance->pid = instanceProcessId;
    instance->hasExitCode = false;
    instance->exitCode = 0;
    instance->command = nullptr;
    instance->commandCount = 0;
    service.instances = instance;
    service.instanceCount = 1;
    return service;
}
}

TEST_CASE(PluginStateEvaluateManualEnvironment)
{
    Arena arena(ARENA_CHUNK_BYTES, ARENA_MAX_BYTES);
    Array<PluginDescriptor*> plugins(arena);
    CHECK(LoadPluginCatalog(arena, plugins).IsOk());

    const PluginDescriptor* passwall = FindPlugin(plugins, "passwall");
    const PluginDescriptor* passwall2 = FindPlugin(plugins, "passwall2");
    const PluginDescriptor* sqm = FindPlugin(plugins, "sqm");
    const PluginDescriptor* mosdns = FindPlugin(plugins, "mosdns");
    CHECK(passwall != nullptr);
    CHECK(passwall2 != nullptr);
    CHECK(sqm != nullptr);
    CHECK(mosdns != nullptr);
    if (passwall == nullptr || passwall2 == nullptr || sqm == nullptr || mosdns == nullptr) {
        return;
    }

    // 1) 只有配置文件时未安装
    Arena configurationArena(ARENA_CHUNK_BYTES, ARENA_MAX_BYTES);
    PluginEnvironment configurationEnvironment(configurationArena);
    CHECK(configurationEnvironment.configurations.Push(TextView::FromCString("passwall")).IsOk());
    PluginState configurationState(configurationArena);
    CHECK(EvaluatePlugin(configurationArena, *passwall, configurationEnvironment, configurationState).IsOk());
    CHECK(!configurationState.isInstalled);
    CHECK(configurationState.service == nullptr);
    CHECK(configurationState.packageName.length == 0);
    CHECK(configurationState.processIds.Count() == 0);
    CHECK(configurationState.runState == PluginRunState::STOPPED);

    // 2) 有服务也有同名进程时 RUNNING
    Arena runningArena(ARENA_CHUNK_BYTES, ARENA_MAX_BYTES);
    PluginEnvironment runningEnvironment(runningArena);
    CHECK(runningEnvironment.services.Push(MakeService("mosdns", true, false, false)).IsOk());
    CHECK(runningEnvironment.processes.Push(MakeProcess(4242, "mosdns")).IsOk());
    CHECK(runningEnvironment.commandLines.Push(TextView::FromCString("")).IsOk());
    PluginState runningState(runningArena);
    CHECK(EvaluatePlugin(runningArena, *mosdns, runningEnvironment, runningState).IsOk());
    CHECK(runningState.isInstalled);
    CHECK(runningState.service != nullptr);
    CHECK(runningState.runState == PluginRunState::RUNNING);
    CHECK_UINT(1, runningState.processIds.Count());
    if (runningState.processIds.Count() > 0) {
        CHECK_INT(4242, runningState.processIds.At(0));
    }
    CHECK_TEXT("running", PluginRunStateName(runningState.runState));

    // 3) 命令行含 passwall 的路径片段时 passwall 为 RUNNING，passwall2 不是
    Arena commandArena(ARENA_CHUNK_BYTES, ARENA_MAX_BYTES);
    PluginEnvironment commandEnvironment(commandArena);
    CHECK(commandEnvironment.services.Push(MakeService("passwall", true, false, false)).IsOk());
    CHECK(commandEnvironment.services.Push(MakeService("passwall2", true, false, false)).IsOk());
    CHECK(commandEnvironment.processes.Push(MakeProcess(5100, "xray")).IsOk());
    CHECK(commandEnvironment.commandLines
              .Push(TextView::FromCString("/tmp/etc/passwall/bin/xray -config /tmp/etc/passwall/config.json"))
              .IsOk());
    PluginState commandState(commandArena);
    CHECK(EvaluatePlugin(commandArena, *passwall, commandEnvironment, commandState).IsOk());
    CHECK(commandState.runState == PluginRunState::RUNNING);
    CHECK_UINT(1, commandState.processIds.Count());
    if (commandState.processIds.Count() > 0) {
        CHECK_INT(5100, commandState.processIds.At(0));
    }
    PluginState commandState2(commandArena);
    CHECK(EvaluatePlugin(commandArena, *passwall2, commandEnvironment, commandState2).IsOk());
    CHECK(commandState2.runState != PluginRunState::RUNNING);
    CHECK_UINT(0, commandState2.processIds.Count());
    CHECK(commandState2.isInstalled);

    // 4) sqm 有脚本、没有注册、没有进程时 UNKNOWN
    Arena sqmArena(ARENA_CHUNK_BYTES, ARENA_MAX_BYTES);
    PluginEnvironment sqmEnvironment(sqmArena);
    CHECK(sqmEnvironment.services.Push(MakeService("sqm", true, false, false)).IsOk());
    PluginState sqmState(sqmArena);
    CHECK(EvaluatePlugin(sqmArena, *sqm, sqmEnvironment, sqmState).IsOk());
    CHECK(sqmState.isInstalled);
    CHECK(sqmState.runState == PluginRunState::UNKNOWN);
    CHECK_TEXT("unknown", PluginRunStateName(sqmState.runState));

    // 5) mosdns 有脚本、没有进程时 STOPPED
    Arena stoppedArena(ARENA_CHUNK_BYTES, ARENA_MAX_BYTES);
    PluginEnvironment stoppedEnvironment(stoppedArena);
    CHECK(stoppedEnvironment.services.Push(MakeService("mosdns", true, true, false)).IsOk());
    CHECK(stoppedEnvironment.processes.Push(MakeProcess(4243, "other")).IsOk());
    CHECK(stoppedEnvironment.commandLines.Push(TextView::FromCString("other")).IsOk());
    stoppedEnvironment.hasRunState = true;
    PluginState stoppedState(stoppedArena);
    CHECK(EvaluatePlugin(stoppedArena, *mosdns, stoppedEnvironment, stoppedState).IsOk());
    CHECK(stoppedState.isInstalled);
    CHECK(stoppedState.runState == PluginRunState::STOPPED);
    CHECK_UINT(0, stoppedState.processIds.Count());
    CHECK_TEXT("stopped", PluginRunStateName(stoppedState.runState));

    // 6) 已安装的软件包记在 packageName 与 version 里
    Arena packageArena(ARENA_CHUNK_BYTES, ARENA_MAX_BYTES);
    PluginEnvironment packageEnvironment(packageArena);
    CHECK(packageEnvironment.packages.Push(MakePackage("sqm-scripts", "1.5.0")).IsOk());
    PluginState packageState(packageArena);
    CHECK(EvaluatePlugin(packageArena, *sqm, packageEnvironment, packageState).IsOk());
    CHECK(packageState.isInstalled);
    CHECK(packageState.service == nullptr);
    CHECK(packageState.packageName.Equals(TextView::FromCString("sqm-scripts")));
    CHECK(packageState.version.Equals(TextView::FromCString("1.5.0")));

    // 7) 服务的实例在运行时记下它的进程号
    Arena instanceArena(ARENA_CHUNK_BYTES, ARENA_MAX_BYTES);
    PluginEnvironment instanceEnvironment(instanceArena);
    CHECK(instanceEnvironment.services.Push(MakeRunningService(instanceArena, "mosdns", 7001)).IsOk());
    PluginState instanceState(instanceArena);
    CHECK(EvaluatePlugin(instanceArena, *mosdns, instanceEnvironment, instanceState).IsOk());
    CHECK(instanceState.runState == PluginRunState::RUNNING);
    CHECK_UINT(1, instanceState.processIds.Count());
    if (instanceState.processIds.Count() > 0) {
        CHECK_INT(7001, instanceState.processIds.At(0));
    }
}

TEST_CASE(PluginStateProcessNameTruncatedToFifteenBytes)
{
    Arena arena(ARENA_CHUNK_BYTES, ARENA_MAX_BYTES);
    Array<PluginDescriptor*> plugins(arena);
    CHECK(LoadPluginCatalog(arena, plugins).IsOk());
    const PluginDescriptor* zerotier = FindPlugin(plugins, "zerotier");
    CHECK(zerotier != nullptr);
    if (zerotier == nullptr) {
        return;
    }
    // 描述里的进程名是 zerotier-one（12 字节），/proc 里的进程名只取前 15 个字节
    PluginEnvironment environment(arena);
    CHECK(environment.processes.Push(MakeProcess(6001, "zerotier-one")).IsOk());
    CHECK(environment.commandLines.Push(TextView::FromCString("")).IsOk());
    CHECK(environment.processes.Push(MakeProcess(6002, "zerotier-one123")).IsOk());
    CHECK(environment.commandLines.Push(TextView::FromCString("")).IsOk());
    PluginState state(arena);
    CHECK(EvaluatePlugin(arena, *zerotier, environment, state).IsOk());
    CHECK(state.runState == PluginRunState::RUNNING);
    CHECK_UINT(1, state.processIds.Count());
    if (state.processIds.Count() > 0) {
        CHECK_INT(6001, state.processIds.At(0));
    }
}

TEST_CASE(PluginStatePortOwnersRealProc)
{
#if __BYTE_ORDER__ == __ORDER_BIG_ENDIAN__
    if (getenv("OPENWRT_MCP_TEST_EMULATED") != nullptr) {
        printf("未测：PluginStatePortOwnersRealProc：大端架构在 QEMU 用户模式下 /proc/net/tcp 字节序与宿主机不一致\n");
        return;
    }
#endif
    // 在 127.0.0.1 的随机端口上建立监听套接字
    const int listenFd = socket(AF_INET, SOCK_STREAM | SOCK_CLOEXEC, 0);
    if (listenFd < 0) {
        printf("cannot create a loopback socket; skipped the port owner check\n");
        return;
    }
    struct sockaddr_in address;
    memset(&address, 0, sizeof(address));
    address.sin_family = AF_INET;
    address.sin_port = htons(0);
    if (inet_pton(AF_INET, "127.0.0.1", &address.sin_addr) != 1) {
        close(listenFd);
        printf("cannot set the loopback address; skipped the port owner check\n");
        return;
    }
    if (bind(listenFd, reinterpret_cast<const struct sockaddr*>(&address), sizeof(address)) != 0) {
        close(listenFd);
        printf("cannot bind the loopback socket; skipped the port owner check\n");
        return;
    }
    if (listen(listenFd, 1) != 0) {
        close(listenFd);
        printf("cannot listen on the loopback socket; skipped the port owner check\n");
        return;
    }
    struct sockaddr_in boundAddress;
    socklen_t boundLength = sizeof(boundAddress);
    memset(&boundAddress, 0, sizeof(boundAddress));
    if (getsockname(listenFd, reinterpret_cast<struct sockaddr*>(&boundAddress), &boundLength) != 0) {
        close(listenFd);
        printf("cannot read the bound address; skipped the port owner check\n");
        return;
    }
    const uint16_t listenPort = ntohs(boundAddress.sin_port);

    Arena arena(ARENA_CHUNK_BYTES, ARENA_MAX_BYTES);
    Array<ListeningSocket> sockets(arena);
    if (!System::ListListeningSockets(arena, System::PROC_ROOT, sockets).IsOk()) {
        close(listenFd);
        printf("/proc cannot be read; skipped the port owner check\n");
        return;
    }

    Array<PortOwner> owners(arena);
    const Status ownersStatus = LoadPortOwners(arena, System::PROC_ROOT, owners);
    close(listenFd);
    CHECK(ownersStatus.IsOk());

    const int selfProcessId = static_cast<int>(getpid());
    bool foundListener = false;
    for (size_t index = 0; index < owners.Count(); ++index) {
        const PortOwner& owner = owners.At(index);
        if (owner.socket.port == listenPort && strcmp(owner.socket.protocol, "tcp") == 0
            && owner.socket.address.Equals(TextView::FromCString("127.0.0.1"))) {
            foundListener = true;
            CHECK_INT(selfProcessId, owner.processId);
            CHECK(owner.processName.length > 0);
        }
    }
    CHECK(foundListener);

    // 结果按 port、protocol、address 升序
    for (size_t index = 1; index < owners.Count(); ++index) {
        const PortOwner& previous = owners.At(index - 1);
        const PortOwner& current = owners.At(index);
        CHECK(previous.socket.port <= current.socket.port);
        if (previous.socket.port == current.socket.port) {
            CHECK(strcmp(previous.socket.protocol, current.socket.protocol) <= 0);
        }
    }
}
