// ProbeTarget 单元测试：验证地址解析、网段分类与格式化。
// SPDX-License-Identifier: GPL-3.0-only
#include "Base/Arena.h"
#include "Base/Status.h"
#include "Base/TextView.h"
#include "Platform/ProbeTarget.h"
#include "Support/TestFramework.h"

namespace {

void CheckScope(const char* text, Platform::AddressScope expected)
{
    Platform::ProbeAddress address;
    bool parsed = Platform::ParseProbeAddress(Base::TextView::FromCString(text), address);
    CHECK(parsed);
    if (!parsed) {
        return;
    }
    CHECK(Platform::ClassifyAddress(address) == expected);
}

}

TEST_CASE(ProbeTarget_ParseRejectsInvalidText)
{
    Platform::ProbeAddress address;
    CHECK(!Platform::ParseProbeAddress(Base::TextView::FromCString("1.2.3"), address));
    CHECK(!Platform::ParseProbeAddress(Base::TextView::FromCString("01.2.3.4"), address));
    CHECK(!Platform::ParseProbeAddress(Base::TextView::FromCString("a"), address));
    CHECK(!Platform::ParseProbeAddress(Base::TextView::FromCString(""), address));
    CHECK(!Platform::ParseProbeAddress(Base::TextView::FromCString("256.0.0.1"), address));
    CHECK(!Platform::ParseProbeAddress(Base::TextView::FromCString("fe80::1%"), address));
}

TEST_CASE(ProbeTarget_ClassifyForbiddenRanges)
{
    CheckScope("0.0.0.0", Platform::AddressScope::FORBIDDEN);
    CheckScope("0.255.255.255", Platform::AddressScope::FORBIDDEN);
    CheckScope("127.0.0.0", Platform::AddressScope::FORBIDDEN);
    CheckScope("127.255.255.255", Platform::AddressScope::FORBIDDEN);
    CheckScope("224.0.0.0", Platform::AddressScope::FORBIDDEN);
    CheckScope("239.255.255.255", Platform::AddressScope::FORBIDDEN);
    CheckScope("240.0.0.0", Platform::AddressScope::FORBIDDEN);
    CheckScope("255.255.255.255", Platform::AddressScope::FORBIDDEN);
    CheckScope("::", Platform::AddressScope::FORBIDDEN);
    CheckScope("::1", Platform::AddressScope::FORBIDDEN);
    CheckScope("ff00::", Platform::AddressScope::FORBIDDEN);
    CheckScope("ffff:ffff:ffff:ffff:ffff:ffff:ffff:ffff", Platform::AddressScope::FORBIDDEN);
}

TEST_CASE(ProbeTarget_ClassifyPrivateRanges)
{
    CheckScope("10.0.0.0", Platform::AddressScope::PRIVATE);
    CheckScope("10.255.255.255", Platform::AddressScope::PRIVATE);
    CheckScope("172.16.0.0", Platform::AddressScope::PRIVATE);
    CheckScope("172.31.255.255", Platform::AddressScope::PRIVATE);
    CheckScope("192.168.0.0", Platform::AddressScope::PRIVATE);
    CheckScope("192.168.255.255", Platform::AddressScope::PRIVATE);
    CheckScope("169.254.0.0", Platform::AddressScope::PRIVATE);
    CheckScope("169.254.255.255", Platform::AddressScope::PRIVATE);
    CheckScope("100.64.0.0", Platform::AddressScope::PRIVATE);
    CheckScope("100.127.255.255", Platform::AddressScope::PRIVATE);
    CheckScope("fc00::", Platform::AddressScope::PRIVATE);
    CheckScope("fdff:ffff:ffff:ffff:ffff:ffff:ffff:ffff", Platform::AddressScope::PRIVATE);
    CheckScope("fe80::", Platform::AddressScope::PRIVATE);
    CheckScope("febf:ffff:ffff:ffff:ffff:ffff:ffff:ffff", Platform::AddressScope::PRIVATE);
}

TEST_CASE(ProbeTarget_ClassifyPublicAndEmbedded)
{
    CheckScope("8.8.8.8", Platform::AddressScope::PUBLIC);
    CheckScope("172.15.255.255", Platform::AddressScope::PUBLIC);
    CheckScope("172.32.0.0", Platform::AddressScope::PUBLIC);
    CheckScope("100.63.255.255", Platform::AddressScope::PUBLIC);
    CheckScope("100.128.0.0", Platform::AddressScope::PUBLIC);
    CheckScope("2001:4860:4860::8888", Platform::AddressScope::PUBLIC);

    CheckScope("::ffff:127.0.0.1", Platform::AddressScope::FORBIDDEN);
    CheckScope("64:ff9b::7f00:1", Platform::AddressScope::FORBIDDEN);
    CheckScope("2002:7f00:1::", Platform::AddressScope::FORBIDDEN);
    CheckScope("64:ff9b::0a00:1", Platform::AddressScope::PRIVATE);
    CheckScope("2002:c0a8:0101::", Platform::AddressScope::PRIVATE);
}

TEST_CASE(ProbeTarget_FormatRoundTrip)
{
    Base::Arena arena(4096, 65536);
    Platform::ProbeAddress address;
    CHECK(Platform::ParseProbeAddress(Base::TextView::FromCString("192.168.1.10"), address));
    Base::TextView formatted{nullptr, 0};
    Base::Status status = Platform::FormatProbeAddress(arena, address, formatted);
    CHECK(status.IsOk());
    CHECK(formatted.Equals(Base::TextView::FromCString("192.168.1.10")));
}
