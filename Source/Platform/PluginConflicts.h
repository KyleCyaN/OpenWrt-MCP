// 插件冲突检测：识别 DNS 重定向规则、多进程共享端口，以及代理插件日志脱敏。
// SPDX-License-Identifier: GPL-3.0-only
#pragma once

#include "Base/Arena.h"
#include "Base/Array.h"
#include "Base/Status.h"
#include "Base/TextView.h"
#include "Platform/FirewallRules.h"
#include "Platform/PluginState.h"

#include <stddef.h>
#include <stdint.h>

namespace Platform {

// 一条把 DNS 查询转走的规则；targetPort 是目标端口，没有写端口时为 0
struct DnsRedirect { const FirewallRule* rule; uint16_t targetPort; };

// 两个不同的进程使用同一个端口；first 和 second 是 owners 的下标
struct SharedPort { size_t first; size_t second; };

// 找出目标端口是 53 的 redirect、dnat、tproxy 规则（nft 和 iptables 两种写法）
[[nodiscard]] Base::Status FindDnsRedirects(const FirewallRuleset& ruleset, Base::Array<DnsRedirect>& redirects);

// 找出不同进程占用同一协议、同一端口且地址重叠的情况
[[nodiscard]] Base::Status FindSharedPorts(const Base::Array<PortOwner>& owners, Base::Array<SharedPort>& sharedPorts);

// 遮蔽一行代理插件日志：可能含节点或订阅信息的行返回 false，不能输出；
// 其余的行把域名和公网地址换成 "***"
[[nodiscard]] bool MaskProxyLogLine(Base::Arena& arena, Base::TextView line, Base::TextView& result);

}
