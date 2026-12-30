// 路由器地址解析与格式化：解析 [user@]host[:port]，生成 ssh 目标与连接标识。
// SPDX-License-Identifier: GPL-3.0-only
#pragma once

#include "Address/IpAddress.h"
#include "Base/Arena.h"
#include "Base/Status.h"
#include "Base/TextView.h"

#include <stdint.h>

namespace Address {

// 用户说的一台路由器；文本指向输入。hasIp 为 true 时 host 是 IP，ip 有效
struct RouterAddress {
    Base::TextView user;
    Base::TextView host;
    uint16_t port;
    bool hasIp;
    IpAddress ip;
};

// 默认用户名和端口
const char* const DEFAULT_USER = "root";
const uint16_t DEFAULT_PORT = 22;

// 解析 [user@]host[:port]
[[nodiscard]] Base::Status ParseRouterAddress(Base::TextView text, RouterAddress& address);

// ssh 的目标：user@ip，IPv6 不加方括号
[[nodiscard]] Base::Status FormatTarget(Base::Arena& arena, Base::TextView user, const IpAddress& ip, Base::TextView& target);

// 连接的唯一标识：user@ip:port，IPv6 加方括号
[[nodiscard]] Base::Status FormatKey(Base::Arena& arena, Base::TextView user, const IpAddress& ip, uint16_t port, Base::TextView& key);

}
