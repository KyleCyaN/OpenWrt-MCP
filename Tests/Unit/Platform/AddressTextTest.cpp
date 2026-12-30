// AddressText 单元测试。
// SPDX-License-Identifier: GPL-3.0-only
#include "Platform/AddressText.h"
#include "Base/TextView.h"
#include "Support/TestFramework.h"

TEST_CASE(AddressText_Ipv4Address)
{
    CHECK(Platform::IsIpv4Address(Base::TextView::FromCString("0.0.0.0")));
    CHECK(Platform::IsIpv4Address(Base::TextView::FromCString("192.168.1.1")));
    CHECK(Platform::IsIpv4Address(Base::TextView::FromCString("255.255.255.255")));

    CHECK(!Platform::IsIpv4Address(Base::TextView::FromCString("1.2.3.04")));
    CHECK(!Platform::IsIpv4Address(Base::TextView::FromCString("256.0.0.1")));
    CHECK(!Platform::IsIpv4Address(Base::TextView::FromCString("1.2.3")));
    CHECK(!Platform::IsIpv4Address(Base::TextView::FromCString("1.2.3.4.5")));
    CHECK(!Platform::IsIpv4Address(Base::TextView::FromCString("")));
}

TEST_CASE(AddressText_Ipv6Address)
{
    CHECK(Platform::IsIpv6Address(Base::TextView::FromCString("::1")));
    CHECK(Platform::IsIpv6Address(Base::TextView::FromCString("2001:db8::1")));
    CHECK(Platform::IsIpv6Address(Base::TextView::FromCString("fe80::1ff:fe23:4567:890a")));
    CHECK(Platform::IsIpv6Address(Base::TextView::FromCString("::ffff:192.0.2.128")));

    CHECK(!Platform::IsIpv6Address(Base::TextView::FromCString("fe80::1%eth0")));
    CHECK(!Platform::IsIpv6Address(Base::TextView::FromCString("2001::db8::1")));
    CHECK(!Platform::IsIpv6Address(Base::TextView::FromCString("2001:db8:1")));
    CHECK(!Platform::IsIpv6Address(Base::TextView::FromCString(":1")));
}

TEST_CASE(AddressText_NetworkPrefix)
{
    CHECK(Platform::IsNetworkPrefix(Base::TextView::FromCString("192.168.1.0/24")));
    CHECK(Platform::IsNetworkPrefix(Base::TextView::FromCString("0.0.0.0/0")));
    CHECK(Platform::IsNetworkPrefix(Base::TextView::FromCString("10.0.0.1/32")));
    CHECK(Platform::IsNetworkPrefix(Base::TextView::FromCString("::1/128")));
    CHECK(Platform::IsNetworkPrefix(Base::TextView::FromCString("2001:db8::/32")));

    CHECK(!Platform::IsNetworkPrefix(Base::TextView::FromCString("192.168.1.0/33")));
    CHECK(!Platform::IsNetworkPrefix(Base::TextView::FromCString("::1/129")));
    CHECK(!Platform::IsNetworkPrefix(Base::TextView::FromCString("192.168.1.0/024")));
    CHECK(!Platform::IsNetworkPrefix(Base::TextView::FromCString("192.168.1.0")));
}

TEST_CASE(AddressText_Ipv4Netmask)
{
    CHECK(Platform::IsIpv4Netmask(Base::TextView::FromCString("255.255.255.0")));
    CHECK(Platform::IsIpv4Netmask(Base::TextView::FromCString("255.255.0.0")));
    CHECK(Platform::IsIpv4Netmask(Base::TextView::FromCString("255.255.255.255")));
    CHECK(Platform::IsIpv4Netmask(Base::TextView::FromCString("0.0.0.0")));

    CHECK(!Platform::IsIpv4Netmask(Base::TextView::FromCString("255.0.255.0")));
    CHECK(!Platform::IsIpv4Netmask(Base::TextView::FromCString("255.255.255.1")));
    CHECK(!Platform::IsIpv4Netmask(Base::TextView::FromCString("1.2.3.04")));
}
