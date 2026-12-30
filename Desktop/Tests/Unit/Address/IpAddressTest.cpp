// IP 地址单元测试：覆盖 IPv4/IPv6 解析、边界网段本地判断与 RFC 5952 压缩输出。
// SPDX-License-Identifier: GPL-3.0-only
#include "Address/IpAddress.h"
#include "Base/Arena.h"
#include "Base/TextBuffer.h"
#include "Support/TestFramework.h"

namespace {

// 辅助函数：解析 IP 并验证是否为本地地址
bool ExpectLocal(const char* text, bool expectedLocal)
{
    Address::IpAddress address;
    if (!Address::ParseIp(Base::TextView::FromCString(text), address)) {
        return false;
    }
    return Address::IsLocalIp(address) == expectedLocal;
}

}

TEST_CASE(IpAddress_Ipv4ValidAndInvalid)
{
    Address::IpAddress address;
    CHECK(Address::ParseIp(Base::TextView::FromCString("0.0.0.0"), address));
    CHECK(!address.isV6);
    CHECK_UINT(0, address.bytes[0]);
    CHECK_UINT(0, address.bytes[1]);
    CHECK_UINT(0, address.bytes[2]);
    CHECK_UINT(0, address.bytes[3]);
    CHECK_UINT(0, address.zone.length);

    CHECK(Address::ParseIp(Base::TextView::FromCString("192.168.1.1"), address));
    CHECK(!address.isV6);
    CHECK_UINT(192, address.bytes[0]);
    CHECK_UINT(168, address.bytes[1]);
    CHECK_UINT(1, address.bytes[2]);
    CHECK_UINT(1, address.bytes[3]);

    CHECK(!Address::ParseIp(Base::TextView::FromCString("01.2.3.4"), address));
    CHECK(!Address::ParseIp(Base::TextView::FromCString("1.2.3"), address));
    CHECK(!Address::ParseIp(Base::TextView::FromCString("1.2.3.4.5"), address));
    CHECK(!Address::ParseIp(Base::TextView::FromCString("256.1.1.1"), address));
    CHECK(!Address::ParseIp(Base::TextView::FromCString(" 1.1.1.1"), address));
    CHECK(!Address::ParseIp(Base::TextView::FromCString("1.1.1.1/24"), address));
    CHECK(!Address::ParseIp(Base::TextView::FromCString(""), address));
    CHECK(!Address::ParseIp(Base::TextView::FromCString("1.1.1.1%eth0"), address));
}

TEST_CASE(IpAddress_Ipv6ValidAndInvalid)
{
    Address::IpAddress address;
    CHECK(Address::ParseIp(Base::TextView::FromCString("::"), address));
    CHECK(address.isV6);
    CHECK(!Address::IsLocalIp(address));

    CHECK(Address::ParseIp(Base::TextView::FromCString("::1"), address));
    CHECK(address.isV6);
    CHECK(Address::IsLocalIp(address));

    CHECK(Address::ParseIp(Base::TextView::FromCString("1::"), address));
    CHECK(address.isV6);

    CHECK(Address::ParseIp(Base::TextView::FromCString("2001:db8::1"), address));
    CHECK(address.isV6);

    CHECK(Address::ParseIp(Base::TextView::FromCString("fe80::1%eth0"), address));
    CHECK(address.isV6);
    CHECK(address.zone.Equals(Base::TextView::FromCString("eth0")));

    CHECK(Address::ParseIp(Base::TextView::FromCString("fe80::1%5"), address));
    CHECK(address.isV6);
    CHECK(address.zone.Equals(Base::TextView::FromCString("5")));

    CHECK(Address::ParseIp(Base::TextView::FromCString("::ffff:192.168.1.1"), address));
    CHECK(address.isV6);
    CHECK(Address::IsLocalIp(address));

    CHECK(Address::ParseIp(Base::TextView::FromCString("::ffff:8.8.8.8"), address));
    CHECK(address.isV6);
    CHECK(!Address::IsLocalIp(address));

    CHECK(!Address::ParseIp(Base::TextView::FromCString("1::2::3"), address));
    CHECK(!Address::ParseIp(Base::TextView::FromCString(":1"), address));
    CHECK(!Address::ParseIp(Base::TextView::FromCString("1:"), address));
    CHECK(!Address::ParseIp(Base::TextView::FromCString("12345::"), address));
    CHECK(!Address::ParseIp(Base::TextView::FromCString("1:2:3:4:5:6:7"), address));
    CHECK(!Address::ParseIp(Base::TextView::FromCString("1:2:3:4:5:6:7:8:9"), address));
    CHECK(!Address::ParseIp(Base::TextView::FromCString("1:2:3:4:5:6:7::8"), address));
    CHECK(!Address::ParseIp(Base::TextView::FromCString("fe80::1%"), address));
    CHECK(!Address::ParseIp(Base::TextView::FromCString("fe80::1%-x"), address));
    CHECK(!Address::ParseIp(Base::TextView::FromCString("[::1]"), address));
    CHECK(!Address::ParseIp(Base::TextView::FromCString("1.2.3.4::"), address));
    CHECK(!Address::ParseIp(Base::TextView::FromCString("1:2.3.4.5::"), address));
    CHECK(!Address::ParseIp(Base::TextView::FromCString("::1.2.3.4:5"), address));
}

TEST_CASE(IpAddress_IsLocalBoundaries)
{
    // 10.0.0.0/8
    CHECK(ExpectLocal("9.255.255.255", false));
    CHECK(ExpectLocal("10.0.0.0", true));
    CHECK(ExpectLocal("10.255.255.255", true));
    CHECK(ExpectLocal("11.0.0.0", false));

    // 172.16.0.0/12
    CHECK(ExpectLocal("172.15.255.255", false));
    CHECK(ExpectLocal("172.16.0.0", true));
    CHECK(ExpectLocal("172.31.255.255", true));
    CHECK(ExpectLocal("172.32.0.0", false));

    // 192.168.0.0/16
    CHECK(ExpectLocal("192.167.255.255", false));
    CHECK(ExpectLocal("192.168.0.0", true));
    CHECK(ExpectLocal("192.168.255.255", true));
    CHECK(ExpectLocal("192.169.0.0", false));

    // 169.254.0.0/16
    CHECK(ExpectLocal("169.253.255.255", false));
    CHECK(ExpectLocal("169.254.0.0", true));
    CHECK(ExpectLocal("169.254.255.255", true));
    CHECK(ExpectLocal("169.255.0.0", false));

    // 127.0.0.0/8
    CHECK(ExpectLocal("126.255.255.255", false));
    CHECK(ExpectLocal("127.0.0.0", true));
    CHECK(ExpectLocal("127.255.255.255", true));
    CHECK(ExpectLocal("128.0.0.0", false));

    // 非本地 IPv4
    CHECK(ExpectLocal("0.0.0.0", false));
    CHECK(ExpectLocal("100.64.0.0", false));
    CHECK(ExpectLocal("255.255.255.255", false));
    CHECK(ExpectLocal("224.0.0.1", false));

    // ::1
    CHECK(ExpectLocal("::", false));
    CHECK(ExpectLocal("::1", true));
    CHECK(ExpectLocal("::2", false));

    // fc00::/7
    CHECK(ExpectLocal("fbff:ffff:ffff:ffff:ffff:ffff:ffff:ffff", false));
    CHECK(ExpectLocal("fc00::", true));
    CHECK(ExpectLocal("fdff:ffff:ffff:ffff:ffff:ffff:ffff:ffff", true));
    CHECK(ExpectLocal("fe00::", false));

    // fe80::/10
    CHECK(ExpectLocal("fe7f:ffff:ffff:ffff:ffff:ffff:ffff:ffff", false));
    CHECK(ExpectLocal("fe80::", true));
    CHECK(ExpectLocal("febf:ffff:ffff:ffff:ffff:ffff:ffff:ffff", true));
    CHECK(ExpectLocal("fec0::", false));

    // 其他非本地 IPv6
    CHECK(ExpectLocal("64:ff9b::1", false));
    CHECK(ExpectLocal("2002::1", false));
    CHECK(ExpectLocal("ff02::1", false));
}

TEST_CASE(IpAddress_AppendIpCompression)
{
    Base::Arena arena(4096, 65536);

    {
        Address::IpAddress address;
        CHECK(Address::ParseIp(Base::TextView::FromCString("2001:0DB8:0:0:0:0:0:1"), address));
        Base::TextBuffer buffer(arena, 256);
        CHECK(Address::AppendIp(address, buffer).IsOk());
        const char* text = nullptr;
        CHECK(buffer.ToCString(text).IsOk());
        if (text == nullptr) {
            return;
        }
        CHECK_TEXT("2001:db8::1", text);
    }

    {
        Address::IpAddress address;
        CHECK(Address::ParseIp(Base::TextView::FromCString("2001:0:0:1:0:0:2:3"), address));
        Base::TextBuffer buffer(arena, 256);
        CHECK(Address::AppendIp(address, buffer).IsOk());
        const char* text = nullptr;
        CHECK(buffer.ToCString(text).IsOk());
        if (text == nullptr) {
            return;
        }
        CHECK_TEXT("2001::1:0:0:2:3", text);
    }

    {
        Address::IpAddress address;
        CHECK(Address::ParseIp(Base::TextView::FromCString("2001:db8:0:1:1:1:1:1"), address));
        Base::TextBuffer buffer(arena, 256);
        CHECK(Address::AppendIp(address, buffer).IsOk());
        const char* text = nullptr;
        CHECK(buffer.ToCString(text).IsOk());
        if (text == nullptr) {
            return;
        }
        CHECK_TEXT("2001:db8:0:1:1:1:1:1", text);
    }

    {
        Address::IpAddress address;
        CHECK(Address::ParseIp(Base::TextView::FromCString("fe80::1%eth0"), address));
        Base::TextBuffer buffer(arena, 256);
        CHECK(Address::AppendIp(address, buffer).IsOk());
        const char* text = nullptr;
        CHECK(buffer.ToCString(text).IsOk());
        if (text == nullptr) {
            return;
        }
        CHECK_TEXT("fe80::1%eth0", text);
    }
}
