// 插件状态：由插件描述和本机收集到的数据判断插件是否安装、自启、运行。
// SPDX-License-Identifier: GPL-3.0-only
#pragma once

#include "Base/Arena.h"
#include "Base/Array.h"
#include "Base/Status.h"
#include "Base/TextView.h"
#include "Platform/PackageManager.h"
#include "Platform/PluginCatalog.h"
#include "Platform/ServiceManager.h"
#include "System/ProcFs.h"

#include <stddef.h>
#include <stdint.h>

namespace Platform {

// 运行状态：无法判断时为 UNKNOWN
enum class PluginRunState { RUNNING, STOPPED, UNKNOWN };

// 一个插件在本机的状态；descriptor 为空表示没有描述文件的服务，此时只有 service 有内容
struct PluginState {
    // 插件描述，没有时为空
    const PluginDescriptor* descriptor;
    // 第一个在设备上有启动脚本的服务，没有时为空
    const ServiceInfo* service;
    // 是否有启动脚本或已安装的软件包
    bool isInstalled;
    // 是否有匹配的服务开启了自启
    bool isEnabled;
    // 运行状态
    PluginRunState runState;
    // 第一个已安装的软件包名，没有时为空文本
    Base::TextView packageName;
    // 这个软件包的版本，未知时为空文本
    Base::TextView version;
    // 匹配的进程号，最多 64 个
    Base::Array<int> processIds;
    // 建立空的状态，processIds 绑定到 arena
    explicit PluginState(Base::Arena& arena);
};

// 一个监听端口和持有它的进程；找不到进程时 processId 为 0，processName 长度为 0
struct PortOwner { System::ListeningSocket socket; int processId; Base::TextView processName; };

// 判断插件状态需要的本机数据，只收集一次
struct PluginEnvironment {
    // 本机的服务列表
    Base::Array<ServiceInfo> services;
    // 服务列表是否带有 procd 的运行状态
    bool hasRunState;
    // 本机的进程列表
    Base::Array<System::ProcessInfo> processes;
    // 与 processes 下标相同，每个进程的命令行，参数之间用一个空格隔开，未遮蔽，只用来匹配
    Base::Array<Base::TextView> commandLines;
    // 本机的 UCI 配置名
    Base::Array<Base::TextView> configurations;
    // 本机的软件包列表
    Base::Array<PackageInfo> packages;
    // 建立空的环境，各数组绑定到 arena
    explicit PluginEnvironment(Base::Arena& arena);
};

// 收集本机数据；单项失败时对应的数组为空，不返回错误；只有 arena 用完时返回错误
[[nodiscard]] Base::Status LoadPluginEnvironment(Base::Arena& arena, int64_t deadlineMs, PluginEnvironment& environment);

// 由描述和本机数据得出状态；不访问设备，便于测试
[[nodiscard]] Base::Status EvaluatePlugin(Base::Arena& arena, const PluginDescriptor& descriptor, const PluginEnvironment& environment, PluginState& state);

// 列出监听端口和持有它们的进程；procRoot 正常为 System::PROC_ROOT
[[nodiscard]] Base::Status LoadPortOwners(Base::Arena& arena, const char* procRoot, Base::Array<PortOwner>& owners);

// 状态名：running、stopped、unknown
const char* PluginRunStateName(PluginRunState state);

}
