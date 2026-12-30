// 探测目标解析与分类：解析 IPv4/IPv6 地址（可带 %接口名），按内网/公网/禁止分类，并格式化为文本。
// SPDX-License-Identifier: GPL-3.0-only
#pragma once

#include "Base/Arena.h"
#include "Base/Status.h"
#include "Base/TextView.h"

#include <stdint.h>

namespace Platform {

// 地址的类别
enum class AddressScope { PRIVATE, PUBLIC, FORBIDDEN };

// 一个已解析的探测目标；family 为 4 或 6
struct ProbeAddress {
    int family;
    unsigned char bytes[16];
    uint32_t scopeId;
};

// 解析 IPv4 或 IPv6 地址文本，可以带 %接口名；不是地址时返回 false
bool ParseProbeAddress(Base::TextView text, ProbeAddress& address);

// 分类；::ffff:a.b.c.d 按 IPv4 处理
AddressScope ClassifyAddress(const ProbeAddress& address);

// 地址文本，写进 arena
[[nodiscard]] Base::Status FormatProbeAddress(Base::Arena& arena, const ProbeAddress& address, Base::TextView& text);

}
