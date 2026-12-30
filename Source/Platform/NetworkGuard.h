// 网络接口保护：判断客户端连接走哪个网络接口，并据此拒绝停用承载连接的接口。
// SPDX-License-Identifier: GPL-3.0-only
#pragma once

#include "Base/Arena.h"
#include "Base/Array.h"
#include "Base/Status.h"
#include "Base/TextView.h"

#include <stdint.h>

namespace Platform {

// 当前客户端连接到本机使用的地址；取不到时 isKnown 为 false
struct ConnectionAddress { bool isKnown; Base::TextView localAddress; Base::TextView remoteAddress; };

// 一个接口和它与当前连接的关系
struct GuardedInterface { Base::TextView name; Base::TextView device; bool isUp; bool carriesConnection; };

// 解析 SSH_CONNECTION 的内容 "客户端地址 端口 本机地址 端口"
bool ParseSshConnection(Base::Arena& arena, Base::TextView text, ConnectionAddress& address);

// 先看环境变量 SSH_CONNECTION，再看本进程已经连接的 TCP 套接字（HTTP 服务）；回环地址算作不知道
[[nodiscard]] Base::Status FindConnectionAddress(Base::Arena& arena, ConnectionAddress& address);

// 解析 ubus network.interface dump 的回复；拥有 localAddress 的接口、与它使用同一个设备的接口，carriesConnection 为 true
[[nodiscard]] Base::Status ParseGuardedInterfaces(Base::Arena& arena, Base::TextView dumpJson, const ConnectionAddress& address, Base::Array<GuardedInterface>& interfaces);

// 读取本机的接口并标出承载当前连接的
[[nodiscard]] Base::Status LoadGuardedInterfaces(Base::Arena& arena, int64_t deadlineMs, ConnectionAddress& address, Base::Array<GuardedInterface>& interfaces);

// 能不能停用或重启这个接口：不知道连接走哪个接口、接口承载当前连接、或接口不存在时返回错误
[[nodiscard]] Base::Status CheckInterfaceStop(const ConnectionAddress& address, const Base::Array<GuardedInterface>& interfaces, Base::TextView name);

}
