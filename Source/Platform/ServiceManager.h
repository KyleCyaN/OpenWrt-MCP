// 服务管理：合并 /etc/init.d 启动脚本、自启链接与 procd 的 ubus service list 回复。
// SPDX-License-Identifier: GPL-3.0-only
#pragma once

#include "Base/Arena.h"
#include "Base/Array.h"
#include "Base/Status.h"
#include "Base/TextView.h"

#include <stddef.h>
#include <stdint.h>

namespace Platform {

// procd 管理的一个实例；pid 为 0 表示没有运行；command 是启动参数，可能含密码，返回给用户前必须遮蔽
struct ServiceInstance { Base::TextView name; bool isRunning; int64_t pid; bool hasExitCode; int64_t exitCode; const Base::TextView* command; size_t commandCount; };

// 一个服务：来自 /etc/init.d 或 procd。startOrder 没有自启链接时为 -1
struct ServiceInfo { Base::TextView name; bool hasScript; bool isEnabled; int startOrder; bool isRegistered; bool isRunning; const ServiceInstance* instances; size_t instanceCount; };

// 启动脚本目录
struct ServiceDirectories { const char* scripts; const char* links; };

// 系统目录 /etc/init.d 和 /etc/rc.d
extern const ServiceDirectories SYSTEM_SERVICE_DIRECTORIES;

// 合并脚本目录、自启链接和 ubus service list 的回复，按名字升序放入 services；serviceListJson 为空时只用目录
[[nodiscard]] Base::Status BuildServiceList(Base::Arena& arena, const ServiceDirectories& directories, Base::TextView serviceListJson, Base::Array<ServiceInfo>& services);

// 读取本机服务；ubus 不可用时 hasRunState 为 false，此时运行状态未知
[[nodiscard]] Base::Status LoadServices(Base::Arena& arena, int64_t deadlineMs, Base::Array<ServiceInfo>& services, bool& hasRunState);

}
