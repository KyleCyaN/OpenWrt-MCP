// DNS 上游解析：从 dnsmasq、resolv.conf、smartdns 配置中提取上游服务器。
// SPDX-License-Identifier: GPL-3.0-only
#pragma once

#include "Base/Arena.h"
#include "Base/Array.h"
#include "Base/Status.h"
#include "Base/TextView.h"

#include <stddef.h>
#include <stdint.h>

namespace Platform {

// 一个上游；address 是 IP 地址，加密 DNS 为主机名；kind 为 "udp"、"encrypted" 或 "blocked"（该域名只在本地回答）
struct DnsUpstream {
    const char* kind;
    Base::TextView address;
    uint16_t port;
};

// 解析 dnsmasq 的一条 server 值："1.1.1.1"、"127.0.0.1#5335"、"fd00::1#53"、"8.8.8.8@eth0"、"/a.com/b.com/1.1.1.1"、"/a.com/"、"/a.com/#"。
// matchLength 为匹配到的域名段长度：没有域名段时为 0；和 name 不匹配时返回 false。"#" 表示用默认上游，返回 false。
bool ParseDnsmasqServer(Base::TextView value, Base::TextView name, DnsUpstream& upstream, size_t& matchLength);

// 从多条 server 值里选上游：匹配最长的域名段优先，同样长的全部保留；最多 16 个，多的忽略
[[nodiscard]] Base::Status SelectDnsmasqServers(Base::Arena& arena, const Base::TextView* values, size_t valueCount, Base::TextView name, Base::Array<DnsUpstream>& upstreams);

// 解析 resolv.conf 文本里的 nameserver 行，端口 53；最多 16 个
[[nodiscard]] Base::Status ParseResolvConf(Base::Arena& arena, Base::TextView text, Base::Array<DnsUpstream>& upstreams);

// 解析 smartdns 的一个上游地址："1.1.1.1"、"1.1.1.1:53"、"[fd00::1]:53"、"https://主机/路径"、"tls://主机:853"
bool ParseSmartdnsServer(Base::TextView value, DnsUpstream& upstream);

// 地址是不是本机：127.0.0.0/8、::1、0.0.0.0、::
bool IsLocalDnsAddress(Base::TextView address);

}
