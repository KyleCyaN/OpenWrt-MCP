// DnsUpstreams 单元测试：dnsmasq、resolv.conf、smartdns 上游解析与本机地址判断。
// SPDX-License-Identifier: GPL-3.0-only

#include "Support/TestFramework.h"

#include "Base/Arena.h"
#include "Base/Array.h"
#include "Base/Status.h"
#include "Base/TextView.h"
#include "Platform/DnsUpstreams.h"

#include <stddef.h>
#include <stdint.h>

using Base::Arena;
using Base::Array;
using Base::Status;
using Base::TextView;
using Platform::DnsUpstream;
using Platform::IsLocalDnsAddress;
using Platform::ParseDnsmasqServer;
using Platform::ParseResolvConf;
using Platform::ParseSmartdnsServer;
using Platform::SelectDnsmasqServers;

namespace {

const size_t DEFAULT_CHUNK_BYTES = 4096;
const size_t DEFAULT_MAX_BYTES = 1048576;

TextView View(const char* text)
{
    return TextView::FromCString(text);
}

}

TEST_CASE(DnsUpstreamsParseDnsmasqFormats)
{
    DnsUpstream upstream {};
    size_t matchLength = 99;

    CHECK(ParseDnsmasqServer(View("1.1.1.1"), View("example.com"), upstream, matchLength));
    CHECK(View(upstream.kind).Equals(View("udp")));
    CHECK(upstream.address.Equals(View("1.1.1.1")));
    CHECK_UINT(53, upstream.port);
    CHECK_UINT(0, matchLength);

    CHECK(ParseDnsmasqServer(View("127.0.0.1#5335"), View("example.com"), upstream, matchLength));
    CHECK(upstream.address.Equals(View("127.0.0.1")));
    CHECK_UINT(5335, upstream.port);
    CHECK_UINT(0, matchLength);

    CHECK(ParseDnsmasqServer(View("fd00::1#53"), View("example.com"), upstream, matchLength));
    CHECK(upstream.address.Equals(View("fd00::1")));
    CHECK_UINT(53, upstream.port);

    CHECK(ParseDnsmasqServer(View("8.8.8.8@eth0"), View("example.com"), upstream, matchLength));
    CHECK(upstream.address.Equals(View("8.8.8.8")));
    CHECK_UINT(53, upstream.port);

    CHECK(ParseDnsmasqServer(View("/a.com/b.com/1.1.1.1"), View("x.a.com"), upstream, matchLength));
    CHECK(View(upstream.kind).Equals(View("udp")));
    CHECK(upstream.address.Equals(View("1.1.1.1")));
    CHECK_UINT(5, matchLength);

    CHECK(!ParseDnsmasqServer(View("/a.com/1.1.1.1"), View("ba.com"), upstream, matchLength));

    CHECK(ParseDnsmasqServer(View("/a.com/"), View("a.com"), upstream, matchLength));
    CHECK(View(upstream.kind).Equals(View("blocked")));
    CHECK_UINT(5, matchLength);

    CHECK(!ParseDnsmasqServer(View("/a.com/#"), View("a.com"), upstream, matchLength));

    CHECK(!ParseDnsmasqServer(View("1.1.1.1#0"), View("a.com"), upstream, matchLength));
    CHECK(!ParseDnsmasqServer(View("1.1.1.1#70000"), View("a.com"), upstream, matchLength));
    CHECK(!ParseDnsmasqServer(View(""), View("a.com"), upstream, matchLength));
    CHECK(!ParseDnsmasqServer(View("#53"), View("a.com"), upstream, matchLength));
}

TEST_CASE(DnsUpstreamsSelectLongestMatch)
{
    Arena arena(DEFAULT_CHUNK_BYTES, DEFAULT_MAX_BYTES);
    const TextView values[] = {
        View("/a.com/1.1.1.1"),
        View("/x.a.com/2.2.2.2")
    };
    Array<DnsUpstream> upstreams(arena);
    const Status status = SelectDnsmasqServers(arena, values, 2, View("x.a.com"), upstreams);
    CHECK(status.IsOk());
    CHECK_UINT(1, upstreams.Count());
    if (upstreams.Count() == 1) {
        CHECK(upstreams.At(0).address.Equals(View("2.2.2.2")));
    }
}

TEST_CASE(DnsUpstreamsParseResolvConf)
{
    Arena arena(DEFAULT_CHUNK_BYTES, DEFAULT_MAX_BYTES);
    const TextView content = View(
        "# comment\n"
        "\n"
        "; another comment\n"
        "search lan\n"
        "nameserver 1.1.1.1\n"
        "nameserver fd00::1 # inline\n");
    Array<DnsUpstream> upstreams(arena);
    const Status status = ParseResolvConf(arena, content, upstreams);
    CHECK(status.IsOk());
    CHECK_UINT(2, upstreams.Count());
    if (upstreams.Count() == 2) {
        CHECK(upstreams.At(0).address.Equals(View("1.1.1.1")));
        CHECK_UINT(53, upstreams.At(0).port);
        CHECK(upstreams.At(1).address.Equals(View("fd00::1")));
        CHECK_UINT(53, upstreams.At(1).port);
    }
}

TEST_CASE(DnsUpstreamsParseSmartdns)
{
    DnsUpstream upstream {};

    CHECK(ParseSmartdnsServer(View("1.1.1.1"), upstream));
    CHECK(View(upstream.kind).Equals(View("udp")));
    CHECK(upstream.address.Equals(View("1.1.1.1")));
    CHECK_UINT(53, upstream.port);

    CHECK(ParseSmartdnsServer(View("1.1.1.1:5353"), upstream));
    CHECK(upstream.address.Equals(View("1.1.1.1")));
    CHECK_UINT(5353, upstream.port);

    CHECK(ParseSmartdnsServer(View("[fd00::1]:53"), upstream));
    CHECK(upstream.address.Equals(View("fd00::1")));
    CHECK_UINT(53, upstream.port);

    CHECK(ParseSmartdnsServer(View("https://dns.example/dns-query?key=secret"), upstream));
    CHECK(View(upstream.kind).Equals(View("encrypted")));
    CHECK(upstream.address.Equals(View("dns.example")));
    CHECK_UINT(443, upstream.port);

    CHECK(ParseSmartdnsServer(View("tls://dns.example:853"), upstream));
    CHECK(View(upstream.kind).Equals(View("encrypted")));
    CHECK(upstream.address.Equals(View("dns.example")));
    CHECK_UINT(853, upstream.port);
}

TEST_CASE(DnsUpstreamsLocalAddressCheck)
{
    CHECK(IsLocalDnsAddress(View("127.0.0.1")));
    CHECK(IsLocalDnsAddress(View("127.0.1.1")));
    CHECK(IsLocalDnsAddress(View("0.0.0.0")));
    CHECK(IsLocalDnsAddress(View("::1")));
    CHECK(IsLocalDnsAddress(View("::")));
    CHECK(!IsLocalDnsAddress(View("1.1.1.1")));
    CHECK(!IsLocalDnsAddress(View("2001:db8::1")));
}
