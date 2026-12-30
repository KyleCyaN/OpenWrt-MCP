// 防火墙规则解析的单元测试：nft 与 iptables-save 样本、边界输入、数量上限与本机读取。
// SPDX-License-Identifier: GPL-3.0-only

#include "Support/TestFramework.h"

#include "Base/Arena.h"
#include "Base/Status.h"
#include "Base/TextBuffer.h"
#include "Base/TextView.h"
#include "Platform/FirewallRules.h"

#include <stddef.h>
#include <stdint.h>
#include <string.h>

using Base::Arena;
using Base::Status;
using Base::StatusCode;
using Base::TextBuffer;
using Base::TextView;
using Platform::FirewallChain;
using Platform::FirewallRule;
using Platform::FirewallRuleset;
using Platform::HasFirewallProgram;
using Platform::LoadFirewall;
using Platform::ParseIptablesSave;
using Platform::ParseNftRuleset;

namespace {
// 默认内存池的块大小与总量上限
const size_t DEFAULT_CHUNK_BYTES = 1024;
const size_t DEFAULT_MAX_BYTES = 4194304;

// nft 样本：包含地址集合、链定义、跨行规则与带引号的花括号
const char* const NFT_SAMPLE =
    "table inet fw4 {\n"
    "\tset blocked {\n"
    "\t\ttype ipv4_addr\n"
    "\t\telements = { 192.0.2.1, 192.0.2.2,\n"
    "\t\t\t     192.0.2.3 }\n"
    "\t}\n"
    "\n"
    "\tchain input {\n"
    "\t\ttype filter hook input priority filter; policy drop;\n"
    "\t\tiif \"lo\" accept comment \"!fw4: { odd\"\n"
    "\t\ttcp dport { 22,\n"
    "\t\t\t    80 } counter packets 5 bytes 300 accept\n"
    "\t}\n"
    "\n"
    "\tchain dstnat_lan {\n"
    "\t\tudp dport 53 redirect to :53\n"
    "\t}\n"
    "}\n"
    "table ip empty {\n"
    "}\n";

// iptables 样本
const char* const IPTABLES_SAMPLE =
    "# Generated\n"
    "*nat\n"
    ":PREROUTING ACCEPT [10:200]\n"
    ":custom - [0:0]\n"
    "[12:3456] -A PREROUTING -p udp -m udp --dport 53 -j REDIRECT --to-ports 53\n"
    "-A custom -j RETURN\n"
    "COMMIT\n";

// 判断文本是否包含 needle
bool ContainsText(TextView text, const char* needle)
{
    size_t position = 0;
    return text.Find(TextView::FromCString(needle), position);
}

// 核对 nft 样本的解析结果
void CheckNftSample()
{
    Arena arena(DEFAULT_CHUNK_BYTES, DEFAULT_MAX_BYTES);
    FirewallRuleset ruleset(arena);
    const Status status = ParseNftRuleset(arena, TextView::FromCString(NFT_SAMPLE), ruleset);
    CHECK(status.IsOk());
    CHECK_UINT(2, ruleset.chains.Count());
    CHECK_UINT(3, ruleset.rules.Count());

    const FirewallChain& input = ruleset.chains.At(0);
    CHECK_TEXT("nft", input.backend);
    CHECK(input.family.Equals(TextView::FromCString("inet")));
    CHECK(input.table.Equals(TextView::FromCString("fw4")));
    CHECK(input.name.Equals(TextView::FromCString("input")));
    CHECK(input.definition.Equals(TextView::FromCString("type filter hook input priority filter")));
    CHECK(input.policy.Equals(TextView::FromCString("drop")));

    const FirewallChain& dstnat = ruleset.chains.At(1);
    CHECK(dstnat.name.Equals(TextView::FromCString("dstnat_lan")));
    CHECK_UINT(0, dstnat.definition.length);
    CHECK_UINT(0, dstnat.policy.length);

    const FirewallRule& first = ruleset.rules.At(0);
    CHECK(first.chain.Equals(TextView::FromCString("input")));
    CHECK(first.text.Equals(TextView::FromCString("iif \"lo\" accept comment \"!fw4: { odd\"")));
    CHECK(!first.hasCounters);
    CHECK_UINT(0, first.packets);
    CHECK_UINT(0, first.bytes);

    const FirewallRule& second = ruleset.rules.At(1);
    CHECK(second.chain.Equals(TextView::FromCString("input")));
    CHECK(second.text.Equals(TextView::FromCString("tcp dport { 22, 80 } counter packets 5 bytes 300 accept")));
    CHECK(second.hasCounters);
    CHECK_UINT(5, second.packets);
    CHECK_UINT(300, second.bytes);

    const FirewallRule& third = ruleset.rules.At(2);
    CHECK(third.chain.Equals(TextView::FromCString("dstnat_lan")));
    CHECK(third.text.Equals(TextView::FromCString("udp dport 53 redirect to :53")));
    CHECK(!third.hasCounters);

    for (size_t index = 0; index < ruleset.rules.Count(); ++index) {
        CHECK(!ContainsText(ruleset.rules.At(index).text, "192.0.2"));
    }
}

// 核对 iptables 样本的解析结果
void CheckIptablesSample()
{
    Arena arena(DEFAULT_CHUNK_BYTES, DEFAULT_MAX_BYTES);
    FirewallRuleset ruleset(arena);
    const Status status = ParseIptablesSave(arena, "iptables", TextView::FromCString(IPTABLES_SAMPLE), ruleset);
    CHECK(status.IsOk());
    CHECK_UINT(2, ruleset.chains.Count());
    CHECK_UINT(2, ruleset.rules.Count());

    const FirewallChain& prerouting = ruleset.chains.At(0);
    CHECK_TEXT("iptables", prerouting.backend);
    CHECK(prerouting.family.Equals(TextView::FromCString("ip")));
    CHECK(prerouting.table.Equals(TextView::FromCString("nat")));
    CHECK(prerouting.name.Equals(TextView::FromCString("PREROUTING")));
    CHECK(prerouting.policy.Equals(TextView::FromCString("ACCEPT")));
    CHECK_UINT(0, prerouting.definition.length);

    const FirewallChain& custom = ruleset.chains.At(1);
    CHECK(custom.name.Equals(TextView::FromCString("custom")));
    CHECK_UINT(0, custom.policy.length);

    const FirewallRule& first = ruleset.rules.At(0);
    CHECK(first.chain.Equals(TextView::FromCString("PREROUTING")));
    CHECK(first.table.Equals(TextView::FromCString("nat")));
    CHECK(first.text.Equals(TextView::FromCString("-A PREROUTING -p udp -m udp --dport 53 -j REDIRECT --to-ports 53")));
    CHECK(first.hasCounters);
    CHECK_UINT(12, first.packets);
    CHECK_UINT(3456, first.bytes);

    const FirewallRule& second = ruleset.rules.At(1);
    CHECK(second.chain.Equals(TextView::FromCString("custom")));
    CHECK(second.text.Equals(TextView::FromCString("-A custom -j RETURN")));
    CHECK(!second.hasCounters);
    CHECK_UINT(0, second.packets);
    CHECK_UINT(0, second.bytes);
}

// 构造包含指定条数 nft 规则的文本
void BuildManyRulesText(TextBuffer& buffer, size_t ruleCount)
{
    (void)buffer.Append(TextView::FromCString("table inet fw4 {\n\tchain input {\n"));
    for (size_t index = 0; index < ruleCount; ++index) {
        (void)buffer.Append(TextView::FromCString("\t\tiif \"lo\" accept\n"));
    }
    (void)buffer.Append(TextView::FromCString("\t}\n}\n"));
}

// 把 padding 个字符 'a' 追加到缓冲
void AppendPadding(TextBuffer& buffer, size_t padding)
{
    char chunk[256];
    memset(chunk, 'a', sizeof(chunk));
    while (padding > 0) {
        size_t part = padding < sizeof(chunk) ? padding : sizeof(chunk);
        (void)buffer.Append(TextView{chunk, part});
        padding -= part;
    }
}
}

TEST_CASE(FirewallRulesNftSample)
{
    CheckNftSample();
}

TEST_CASE(FirewallRulesIptablesSample)
{
    CheckIptablesSample();
}

TEST_CASE(FirewallRulesEmptyAndMalformedNft)
{
    Arena arena(DEFAULT_CHUNK_BYTES, DEFAULT_MAX_BYTES);
    FirewallRuleset emptyRuleset(arena);
    CHECK(ParseNftRuleset(arena, TextView::FromCString(""), emptyRuleset).IsOk());
    CHECK_UINT(0, emptyRuleset.chains.Count());
    CHECK_UINT(0, emptyRuleset.rules.Count());

    FirewallRuleset tableOnly(arena);
    CHECK(ParseNftRuleset(arena, TextView::FromCString("table inet fw4 {\n"), tableOnly).IsOk());
    CHECK_UINT(0, tableOnly.chains.Count());
    CHECK_UINT(0, tableOnly.rules.Count());

    FirewallRuleset unpaired(arena);
    CHECK(ParseNftRuleset(arena,
        TextView::FromCString("table inet fw4 {\n\tchain input {\n\t\tset x {\n\t\t\ttype ipv4_addr\n"), unpaired)
              .IsOk());
    CHECK_UINT(1, unpaired.chains.Count());

    FirewallRuleset strayClose(arena);
    CHECK(ParseNftRuleset(arena, TextView::FromCString("}\n}\n}\n"), strayClose).IsOk());
    CHECK_UINT(0, strayClose.rules.Count());

    FirewallRuleset reversed(arena);
    CHECK(ParseNftRuleset(arena, TextView::FromCString("table inet fw4 {\n\tchain x {\n\t\t}}}\\n"), reversed).IsOk());
    CHECK_UINT(1, reversed.chains.Count());
}

TEST_CASE(FirewallRulesMalformedIptables)
{
    Arena arena(DEFAULT_CHUNK_BYTES, DEFAULT_MAX_BYTES);
    FirewallRuleset ruleset(arena);
    CHECK(ParseIptablesSave(arena, "ip6tables", TextView::FromCString(""), ruleset).IsOk());
    CHECK_UINT(0, ruleset.chains.Count());
    CHECK(ParseIptablesSave(arena, "ip6tables", TextView::FromCString("*filter\n:\n[bad\n-A \nCOMMIT\n"), ruleset).IsOk());
    CHECK_UINT(0, ruleset.chains.Count());
    CHECK_UINT(0, ruleset.rules.Count());

    FirewallRuleset ip6Ruleset(arena);
    CHECK(ParseIptablesSave(arena, "ip6tables",
        TextView::FromCString("*filter\n:INPUT ACCEPT [0:0]\n[7:8] -A INPUT -p tcp --dport 22 -j ACCEPT\nCOMMIT\n"), ip6Ruleset)
              .IsOk());
    CHECK_UINT(1, ip6Ruleset.chains.Count());
    CHECK_UINT(1, ip6Ruleset.rules.Count());
    CHECK(ip6Ruleset.chains.At(0).family.Equals(TextView::FromCString("ip6")));
    CHECK(ip6Ruleset.rules.At(0).family.Equals(TextView::FromCString("ip6")));
    CHECK(ip6Ruleset.rules.At(0).hasCounters);
    CHECK_UINT(7, ip6Ruleset.rules.At(0).packets);
    CHECK_UINT(8, ip6Ruleset.rules.At(0).bytes);
}

TEST_CASE(FirewallRulesRuleLimit)
{
    Arena buildArena(65536, 16777216);
    TextBuffer buffer(buildArena, 4194304);
    BuildManyRulesText(buffer, 10000);
    Arena arena(65536, 16777216);
    FirewallRuleset ruleset(arena);
    CHECK(ParseNftRuleset(arena, buffer.View(), ruleset).IsOk());
    CHECK(ruleset.isTruncated);
    CHECK_UINT(8192, ruleset.rules.Count());
    CHECK_UINT(1, ruleset.chains.Count());
}

TEST_CASE(FirewallRulesChainLimit)
{
    Arena buildArena(65536, 16777216);
    TextBuffer buffer(buildArena, 4194304);
    (void)buffer.Append(TextView::FromCString("table inet fw4 {\n"));
    for (size_t index = 0; index < 3000; ++index) {
        (void)buffer.Append(TextView::FromCString("\tchain c {\n\t}\n"));
    }
    (void)buffer.Append(TextView::FromCString("}\n"));
    Arena arena(65536, 16777216);
    FirewallRuleset ruleset(arena);
    CHECK(ParseNftRuleset(arena, buffer.View(), ruleset).IsOk());
    CHECK(ruleset.isTruncated);
    CHECK_UINT(2048, ruleset.chains.Count());
}

TEST_CASE(FirewallRulesLongRule)
{
    // 一条花括号跨行、总长超过 8192 字节的规则：保留已写入的部分并设 isTruncated
    Arena buildArena(65536, 16777216);
    TextBuffer buffer(buildArena, 65536);
    (void)buffer.Append(TextView::FromCString("table inet fw4 {\n\tchain input {\n\t\ttcp dport { 22,\n"));
    AppendPadding(buffer, 200);
    (void)buffer.Append(TextView::FromCString("\n"));
    AppendPadding(buffer, 9000);
    (void)buffer.Append(TextView::FromCString(" } counter packets 6 bytes 700 accept\n\t}\n}\n"));
    Arena arena(65536, 16777216);
    FirewallRuleset ruleset(arena);
    CHECK(ParseNftRuleset(arena, buffer.View(), ruleset).IsOk());
    CHECK(ruleset.isTruncated);
    CHECK_UINT(1, ruleset.rules.Count());
    const FirewallRule& rule = ruleset.rules.At(0);
    CHECK(rule.text.length > 0);
    CHECK(rule.text.length <= 8192);
    CHECK(rule.text.StartsWith(TextView::FromCString("tcp dport { 22, ")));
    CHECK(rule.chain.Equals(TextView::FromCString("input")));
}

TEST_CASE(FirewallRulesManyRulesSmallArena)
{
    // 8192 条规则在 8 MB 的 Arena 里可以解析成功
    Arena buildArena(65536, 4194304);
    TextBuffer buffer(buildArena, 4194304);
    BuildManyRulesText(buffer, 8192);
    Arena arena(65536, 8388608);
    FirewallRuleset ruleset(arena);
    CHECK(ParseNftRuleset(arena, buffer.View(), ruleset).IsOk());
    CHECK_UINT(8192, ruleset.rules.Count());
    CHECK_UINT(1, ruleset.chains.Count());
}

TEST_CASE(FirewallRulesTwoTables)
{
    // 两个表依次出现时，第二个表的表和链都要正确
    Arena arena(DEFAULT_CHUNK_BYTES, DEFAULT_MAX_BYTES);
    FirewallRuleset ruleset(arena);
    CHECK(ParseNftRuleset(arena,
        TextView::FromCString("table inet fw4 {\n\tchain input {\n\t\tiif \"lo\" accept\n\t}\n}\n"
                              "table ip nat {\n\tchain prerouting {\n\t\tudp dport 53 redirect to :53\n\t}\n}\n"),
        ruleset)
              .IsOk());
    CHECK_UINT(2, ruleset.chains.Count());
    CHECK_UINT(2, ruleset.rules.Count());
    const FirewallChain& secondChain = ruleset.chains.At(1);
    CHECK(secondChain.family.Equals(TextView::FromCString("ip")));
    CHECK(secondChain.table.Equals(TextView::FromCString("nat")));
    CHECK(secondChain.name.Equals(TextView::FromCString("prerouting")));
    const FirewallRule& secondRule = ruleset.rules.At(1);
    CHECK(secondRule.table.Equals(TextView::FromCString("nat")));
    CHECK(secondRule.chain.Equals(TextView::FromCString("prerouting")));
    CHECK(secondRule.text.Equals(TextView::FromCString("udp dport 53 redirect to :53")));
    CHECK(ruleset.rules.At(0).table.Equals(TextView::FromCString("fw4")));
}

TEST_CASE(FirewallRulesLoadAvailability)
{
    // 测试环境没有防火墙程序时返回 UNAVAILABLE，有程序时只要求不崩溃
    const bool hasProgram = HasFirewallProgram();
    Arena arena(DEFAULT_CHUNK_BYTES, DEFAULT_MAX_BYTES);
    FirewallRuleset ruleset(arena);
    const Status status = LoadFirewall(arena, 0, ruleset);
    if (!hasProgram) {
        CHECK(status.code == StatusCode::UNAVAILABLE);
        CHECK_TEXT("no firewall program found", status.message);
    } else {
        // 截止时间为 0，有防火墙程序时可能立即超时
        CHECK(status.IsOk() || status.code == StatusCode::UNAVAILABLE || status.code == StatusCode::TIMED_OUT);
    }
}

TEST_CASE(FirewallRulesLoadWithoutDeadline)
{
    const bool hasProgram = HasFirewallProgram();
    Arena arena(65536, 16777216);
    FirewallRuleset ruleset(arena);
    const Status status = LoadFirewall(arena, INT64_MAX, ruleset);
    if (!hasProgram) {
        CHECK(status.code == StatusCode::UNAVAILABLE);
    } else {
        // 有程序时可能因为权限不足失败，只要求不崩溃
        CHECK(status.IsOk() || status.code == StatusCode::UNAVAILABLE);
    }
}
