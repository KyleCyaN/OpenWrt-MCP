// PluginConflicts 单元测试：DNS 重定向匹配、共享端口检测与代理日志脱敏。
// SPDX-License-Identifier: GPL-3.0-only

#include "Support/TestFramework.h"

#include "Base/Arena.h"
#include "Base/Array.h"
#include "Base/Status.h"
#include "Base/TextView.h"
#include "Platform/FirewallRules.h"
#include "Platform/PluginConflicts.h"
#include "Platform/PluginState.h"

#include <stddef.h>
#include <stdint.h>

using Base::Arena;
using Base::Array;
using Base::TextView;
using Platform::DnsRedirect;
using Platform::FindDnsRedirects;
using Platform::FindSharedPorts;
using Platform::FirewallRule;
using Platform::FirewallRuleset;
using Platform::MaskProxyLogLine;
using Platform::PortOwner;
using Platform::SharedPort;

namespace {

const size_t TEST_CHUNK_BYTES = 4096;
const size_t TEST_MAX_BYTES = 1048576;

TextView View(const char* text)
{
    return TextView::FromCString(text);
}

FirewallRule MakeRule(const char* backend, const char* text)
{
    FirewallRule rule = {};
    rule.backend = backend;
    rule.family = View("inet");
    rule.table = View("fw4");
    rule.chain = View("dstnat");
    rule.text = View(text);
    return rule;
}

PortOwner MakeOwner(const char* protocol, const char* address, uint16_t port, int pid, const char* procName)
{
    PortOwner owner = {};
    owner.socket.protocol = protocol;
    owner.socket.address = View(address);
    owner.socket.port = port;
    owner.processId = pid;
    owner.processName = View(procName);
    return owner;
}

} // namespace

TEST_CASE(PluginConflictsFindDnsRedirectsNft)
{
    Arena arena(TEST_CHUNK_BYTES, TEST_MAX_BYTES);
    FirewallRuleset ruleset(arena);
    CHECK(ruleset.rules.Push(MakeRule("nft", "udp dport 53 redirect to :5353")).IsOk());
    CHECK(ruleset.rules.Push(MakeRule("nft", "meta l4proto { tcp, udp } th dport { 53, 853 } dnat ip to 192.168.1.2:5335")).IsOk());
    CHECK(ruleset.rules.Push(MakeRule("nft", "tcp dport 5353 redirect to :53")).IsOk());
    CHECK(ruleset.rules.Push(MakeRule("nft", "udp dport 53 accept")).IsOk());
    CHECK(ruleset.rules.Push(MakeRule("nft", "udp dport 53 dnat ip6 to fd00::2")).IsOk());

    Array<DnsRedirect> redirects(arena);
    CHECK(FindDnsRedirects(ruleset, redirects).IsOk());
    CHECK_UINT(3, redirects.Count());
    CHECK_UINT(5353, redirects.At(0).targetPort);
    CHECK_UINT(5335, redirects.At(1).targetPort);
    CHECK_UINT(0, redirects.At(2).targetPort);
}

TEST_CASE(PluginConflictsFindDnsRedirectsIptables)
{
    Arena arena(TEST_CHUNK_BYTES, TEST_MAX_BYTES);
    FirewallRuleset ruleset(arena);
    CHECK(ruleset.rules.Push(MakeRule("iptables", "-A PREROUTING -p udp -m udp --dport 53 -j REDIRECT --to-ports 7874")).IsOk());
    CHECK(ruleset.rules.Push(MakeRule("iptables", "-A X -p udp -m multiport --dports 53,853 -j DNAT --to-destination 192.168.1.2:5335")).IsOk());
    CHECK(ruleset.rules.Push(MakeRule("iptables", "-A X -p udp --dport 5353 -j REDIRECT --to-ports 53")).IsOk());
    CHECK(ruleset.rules.Push(MakeRule("ip6tables", "-A X -p udp --dport 53 -j DNAT --to-destination fd00::2")).IsOk());
    CHECK(ruleset.rules.Push(MakeRule("ip6tables", "-A X -p udp --dport 53 -j DNAT --to-destination [fd00::2]:5335")).IsOk());

    Array<DnsRedirect> redirects(arena);
    CHECK(FindDnsRedirects(ruleset, redirects).IsOk());
    CHECK_UINT(4, redirects.Count());
    CHECK_UINT(7874, redirects.At(0).targetPort);
    CHECK_UINT(5335, redirects.At(1).targetPort);
    CHECK_UINT(0, redirects.At(2).targetPort);
    CHECK_UINT(5335, redirects.At(3).targetPort);
}

TEST_CASE(PluginConflictsFindSharedPorts)
{
    Arena arena(TEST_CHUNK_BYTES, TEST_MAX_BYTES);
    Array<PortOwner> owners(arena);
    CHECK(owners.Push(MakeOwner("tcp", "0.0.0.0", 53, 10, "dnsmasq")).IsOk());
    CHECK(owners.Push(MakeOwner("tcp", "192.168.1.1", 53, 20, "smartdns")).IsOk());
    CHECK(owners.Push(MakeOwner("tcp", "127.0.0.1", 80, 30, "uhttpd")).IsOk());
    CHECK(owners.Push(MakeOwner("tcp", "192.168.1.1", 80, 40, "nginx")).IsOk());
    CHECK(owners.Push(MakeOwner("tcp", "127.0.0.1", 443, 50, "nginx")).IsOk());
    CHECK(owners.Push(MakeOwner("tcp6", "127.0.0.1", 443, 51, "nginx")).IsOk());
    CHECK(owners.Push(MakeOwner("udp", "127.0.0.1", 1053, 60, "procA")).IsOk());
    CHECK(owners.Push(MakeOwner("tcp", "127.0.0.1", 1053, 61, "procB")).IsOk());

    Array<SharedPort> shared(arena);
    CHECK(FindSharedPorts(owners, shared).IsOk());
    CHECK_UINT(1, shared.Count());
    CHECK_UINT(0, shared.At(0).first);
    CHECK_UINT(1, shared.At(0).second);
}

TEST_CASE(PluginConflictsMaskProxyLogLine)
{
    Arena arena(TEST_CHUNK_BYTES, TEST_MAX_BYTES);
    TextView masked = View("");

    CHECK(MaskProxyLogLine(arena, View("start on 192.168.1.1:7890"), masked));
    CHECK(masked.Equals(View("start on 192.168.1.1:7890")));

    CHECK(MaskProxyLogLine(arena, View("dial 203.0.113.5:443 timeout"), masked));
    CHECK(masked.Equals(View("dial *** timeout")));

    CHECK(MaskProxyLogLine(arena, View("lookup a.example.com failed"), masked));
    CHECK(masked.Equals(View("lookup *** failed")));

    CHECK(MaskProxyLogLine(arena, View("load config.yaml"), masked));
    CHECK(masked.Equals(View("load config.yaml")));

    CHECK(!MaskProxyLogLine(arena, View("connect \xE8\x8A\x82\xE7\x82\xB9 A"), masked));
    CHECK(!MaskProxyLogLine(arena, View("fetch https://example.com/sub"), masked));

    CHECK(MaskProxyLogLine(arena, View("dial 2001:db8::5 timeout"), masked));
    CHECK(masked.Equals(View("dial *** timeout")));

    CHECK(MaskProxyLogLine(arena, View("dial [2001:db8::5]:443 timeout"), masked));
    size_t pos = 0;
    CHECK(!masked.Find(View("2001:db8"), pos));

    CHECK(MaskProxyLogLine(arena, View("from fd00::5 ok"), masked));
    CHECK(masked.Equals(View("from fd00::5 ok")));

    CHECK(MaskProxyLogLine(arena, View("via tcp/203.0.113.5 ok"), masked));
    CHECK(masked.Equals(View("via tcp/*** ok")));

    CHECK(MaskProxyLogLine(arena, View("load /etc/openclash/config.yaml"), masked));
    CHECK(masked.Equals(View("load /etc/openclash/config.yaml")));
}
