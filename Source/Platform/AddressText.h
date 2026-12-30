// IP 地址、网络前缀与子网掩码文本校验。
// SPDX-License-Identifier: GPL-3.0-only
#pragma once

#include "Base/TextView.h"

namespace Platform {

// IPv4 地址文本，四段十进制，不允许前导 0
bool IsIpv4Address(Base::TextView text);

// IPv6 地址文本，不带接口名
bool IsIpv6Address(Base::TextView text);

// "地址/前缀长度"；IPv4 前缀 0 到 32，IPv6 前缀 0 到 128
bool IsNetworkPrefix(Base::TextView text);

// 连续的 IPv4 掩码，如 255.255.255.0
bool IsIpv4Netmask(Base::TextView text);

}
