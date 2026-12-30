// 路由器地址单元测试：覆盖地址解析字段校验、目标/标识格式化与全部非法输入。
// SPDX-License-Identifier: GPL-3.0-only
#include "Address/RouterAddress.h"
#include "Base/Arena.h"
#include "Support/TestFramework.h"

namespace {

// 辅助函数：检查文本是否匹配
void CheckViewText(const char* expected, Base::TextView actual)
{
    CHECK(actual.Equals(Base::TextView::FromCString(expected)));
}

}

TEST_CASE(RouterAddress_ValidInputsAndFields)
{
    Address::RouterAddress address;

    CHECK(Address::ParseRouterAddress(Base::TextView::FromCString("192.168.1.1"), address).IsOk());
    CheckViewText("root", address.user);
    CheckViewText("192.168.1.1", address.host);
    CHECK_UINT(22, address.port);
    CHECK(address.hasIp);
    CHECK(!address.ip.isV6);

    CHECK(Address::ParseRouterAddress(Base::TextView::FromCString("admin@192.168.1.1:2222"), address).IsOk());
    CheckViewText("admin", address.user);
    CheckViewText("192.168.1.1", address.host);
    CHECK_UINT(2222, address.port);
    CHECK(address.hasIp);
    CHECK(!address.ip.isV6);

    CHECK(Address::ParseRouterAddress(Base::TextView::FromCString("router.lan"), address).IsOk());
    CheckViewText("root", address.user);
    CheckViewText("router.lan", address.host);
    CHECK_UINT(22, address.port);
    CHECK(!address.hasIp);

    CHECK(Address::ParseRouterAddress(Base::TextView::FromCString("router.lan:22"), address).IsOk());
    CheckViewText("root", address.user);
    CheckViewText("router.lan", address.host);
    CHECK_UINT(22, address.port);
    CHECK(!address.hasIp);

    CHECK(Address::ParseRouterAddress(Base::TextView::FromCString("::1"), address).IsOk());
    CheckViewText("root", address.user);
    CheckViewText("::1", address.host);
    CHECK_UINT(22, address.port);
    CHECK(address.hasIp);
    CHECK(address.ip.isV6);

    CHECK(Address::ParseRouterAddress(Base::TextView::FromCString("root@fe80::1%eth0"), address).IsOk());
    CheckViewText("root", address.user);
    CheckViewText("fe80::1%eth0", address.host);
    CHECK_UINT(22, address.port);
    CHECK(address.hasIp);
    CHECK(address.ip.isV6);
    CheckViewText("eth0", address.ip.zone);

    CHECK(Address::ParseRouterAddress(Base::TextView::FromCString("[fe80::1%eth0]:2222"), address).IsOk());
    CheckViewText("root", address.user);
    CheckViewText("fe80::1%eth0", address.host);
    CHECK_UINT(2222, address.port);
    CHECK(address.hasIp);
    CHECK(address.ip.isV6);
    CheckViewText("eth0", address.ip.zone);
}

TEST_CASE(RouterAddress_FormatTargetAndKey)
{
    Base::Arena arena(4096, 65536);

    Address::IpAddress ipv4;
    CHECK(Address::ParseIp(Base::TextView::FromCString("192.168.1.1"), ipv4));
    Base::TextView target;
    CHECK(Address::FormatTarget(arena, Base::TextView::FromCString("admin"), ipv4, target).IsOk());
    CheckViewText("admin@192.168.1.1", target);

    Base::TextView key;
    CHECK(Address::FormatKey(arena, Base::TextView::FromCString("admin"), ipv4, 2222, key).IsOk());
    CheckViewText("admin@192.168.1.1:2222", key);

    Address::IpAddress ipv6;
    CHECK(Address::ParseIp(Base::TextView::FromCString("fe80::1%eth0"), ipv6));
    CHECK(Address::FormatTarget(arena, Base::TextView::FromCString("root"), ipv6, target).IsOk());
    CheckViewText("root@fe80::1%eth0", target);

    CHECK(Address::FormatKey(arena, Base::TextView::FromCString("root"), ipv6, 2222, key).IsOk());
    CheckViewText("root@[fe80::1%eth0]:2222", key);
}

TEST_CASE(RouterAddress_InvalidInputs)
{
    const char* const invalidCases[] = {
        "",
        "-oProxyCommand=x",
        "root@-oProxyCommand=x",
        "-x@192.168.1.1",
        "a b",
        "192.168.1.1 -p 1",
        "192.168.1.1;id",
        "$(id)",
        "`id`",
        "a@b@c",
        "@192.168.1.1",
        "root@",
        "192.168.1.1:0",
        "192.168.1.1:65536",
        "192.168.1.1:022",
        "192.168.1.1:",
        "router..lan",
        "router.lan.",
        "3232235777",
        "0xC0A80101",
        "192.168.257",
        "1.0x7f",
        "-router",
        "router-",
        "192.168.1.1\n",
        "\xE4\xB8\xAD\xE6\x96\x87"
    };

    const size_t caseCount = sizeof(invalidCases) / sizeof(invalidCases[0]);
    for (size_t index = 0; index < caseCount; ++index) {
        Address::RouterAddress address;
        Base::Status status = Address::ParseRouterAddress(
            Base::TextView::FromCString(invalidCases[index]), address);
        CHECK(!status.IsOk());
        CHECK(status.code == Base::StatusCode::INVALID_ARGUMENT);
    }

    // 含 0 字节
    {
        const char zeroByteInput[] = {'1', '9', '2', '.', '1', '6', '8', '.', '1', '.', '1', '\0', 'a'};
        Address::RouterAddress address;
        Base::Status status = Address::ParseRouterAddress(
            Base::TextView{zeroByteInput, sizeof(zeroByteInput)}, address);
        CHECK(!status.IsOk());
        CHECK(status.code == Base::StatusCode::INVALID_ARGUMENT);
    }

    // 321 个字符
    {
        char longInput[321];
        for (size_t index = 0; index < sizeof(longInput); ++index) {
            longInput[index] = 'a';
        }
        Address::RouterAddress address;
        Base::Status status = Address::ParseRouterAddress(
            Base::TextView{longInput, sizeof(longInput)}, address);
        CHECK(!status.IsOk());
        CHECK(status.code == Base::StatusCode::INVALID_ARGUMENT);
    }
}
