// Wake-on-LAN 目标解析与魔术包构造。
// SPDX-License-Identifier: GPL-3.0-only
#pragma once

#include "Base/TextView.h"

#include <stddef.h>

namespace Platform {

// 魔术包的长度：6 个 0xFF 加 16 次 MAC
const size_t WAKE_PACKET_BYTES = 102;

// 解析 "aa:bb:cc:dd:ee:ff" 或用 '-' 分隔的 MAC；多播、广播和全 0 返回 false
bool ParseWakeAddress(Base::TextView text, unsigned char (&address)[6]);

// 生成魔术包
void BuildWakePacket(const unsigned char (&address)[6], unsigned char (&packet)[WAKE_PACKET_BYTES]);

// 在 /etc/ethers 格式的文本里按主机名找 MAC（"MAC 名字"，'#' 开头是注释），忽略大小写
bool FindEthersAddress(Base::TextView text, Base::TextView host, unsigned char (&address)[6]);

// 在 dnsmasq 租约文本里按主机名找 MAC（"到期 MAC 地址 名字 客户端编号"）
bool FindLeaseAddress(Base::TextView text, Base::TextView host, unsigned char (&address)[6]);

}
