// IP 地址表示与解析：支持 IPv4、IPv6（含 zone）、本地地址判断与 RFC 5952 格式化。
// SPDX-License-Identifier: GPL-3.0-only
#pragma once

#include "Base/Status.h"
#include "Base/TextBuffer.h"
#include "Base/TextView.h"

#include <stdint.h>

namespace Address {

// 一个 IP 地址；IPv4 用 bytes 的前 4 个；zone 是 IPv6 的区域，没有时长度为 0
struct IpAddress {
    bool isV6;
    uint8_t bytes[16];
    Base::TextView zone;
};

// 解析 IP 文本，zone 指向 text；不合法返回 false
bool ParseIp(Base::TextView text, IpAddress& address);

// 是否是内网、链路本地或本机地址
bool IsLocalIp(const IpAddress& address);

// 写成标准文本：IPv4 点分十进制；IPv6 全部小写、按 RFC 5952 压缩，带 %zone
[[nodiscard]] Base::Status AppendIp(const IpAddress& address, Base::TextBuffer& buffer);

}
