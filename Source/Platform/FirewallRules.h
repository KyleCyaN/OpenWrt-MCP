// 防火墙规则解析：解析 nft 与 iptables-save 的规则文本，并读取本机规则。
// SPDX-License-Identifier: GPL-3.0-only
#pragma once

#include "Base/Arena.h"
#include "Base/Array.h"
#include "Base/Status.h"
#include "Base/TextView.h"

#include <stdint.h>

namespace Platform {

// 一条链；backend 为 nft、iptables、ip6tables；definition 是 nft 的 "type filter hook input priority filter" 部分，policy 为默认动作，没有时长度为 0
struct FirewallChain { const char* backend; Base::TextView family; Base::TextView table; Base::TextView name; Base::TextView definition; Base::TextView policy; };

// 一条规则；text 是原文，未遮蔽；没有计数器时 hasCounters 为 false
struct FirewallRule { const char* backend; Base::TextView family; Base::TextView table; Base::TextView chain; Base::TextView text; bool hasCounters; uint64_t packets; uint64_t bytes; };

// 一份完整的规则
struct FirewallRuleset {
    explicit FirewallRuleset(Base::Arena& arena);
    Base::Array<FirewallChain> chains;
    Base::Array<FirewallRule> rules;
    bool hasNft;
    bool hasIptables;
    bool hasIp6tables;
    // 输出过长，或链、规则超过数量上限
    bool isTruncated;
};

// 解析 nft -t list ruleset 的文本
[[nodiscard]] Base::Status ParseNftRuleset(Base::Arena& arena, Base::TextView text, FirewallRuleset& ruleset);

// 解析 iptables-save -c 的文本；backend 为 "iptables" 或 "ip6tables"
[[nodiscard]] Base::Status ParseIptablesSave(Base::Arena& arena, const char* backend, Base::TextView text, FirewallRuleset& ruleset);

// 是否至少有一个可以读取防火墙规则的程序
bool HasFirewallProgram();

// 读取本机规则；nft 和 iptables 都有时都读；全部失败时返回最后一个错误
[[nodiscard]] Base::Status LoadFirewall(Base::Arena& arena, int64_t deadlineMs, FirewallRuleset& ruleset);

}
