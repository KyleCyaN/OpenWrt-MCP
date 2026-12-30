// 网络客户端数据解析的单元测试：租约、邻居表、ARP 表与 iwinfo 回复的解析。
// SPDX-License-Identifier: GPL-3.0-only

#include "Support/TestFramework.h"

#include "Base/Arena.h"
#include "Base/Array.h"
#include "Base/Status.h"
#include "Base/TextView.h"
#include "Platform/NetworkClients.h"

#include <stddef.h>
#include <stdint.h>

using Base::Arena;
using Base::Array;
using Base::Status;
using Base::StatusCode;
using Base::TextView;
using Platform::DhcpLease;
using Platform::IsMacAddress;
using Platform::Neighbour;
using Platform::ParseArpTable;
using Platform::ParseDhcpLeases;
using Platform::ParseIpNeighbours;
using Platform::ParseWirelessDevices;
using Platform::ParseWirelessStations;
using Platform::WirelessStation;

namespace {
// 默认内存池的块大小与总量上限
const size_t DEFAULT_CHUNK_BYTES = 1024;
const size_t DEFAULT_MAX_BYTES = 1048576;

// 由常量文本构造视图的简写
TextView View(const char* text)
{
    return TextView::FromCString(text);
}
}

TEST_CASE(NetworkClientsIsMacAddress)
{
    CHECK(IsMacAddress(View("aa:bb:cc:dd:ee:ff")));
    CHECK(IsMacAddress(View("AA:BB:CC:DD:EE:01")));
    CHECK(IsMacAddress(View("00:00:00:00:00:00")));

    CHECK(!IsMacAddress(View("")));
    CHECK(!IsMacAddress(View("aa:bb:cc:dd:ee")));
    CHECK(!IsMacAddress(View("aa:bb:cc:dd:ee:ff:00")));
    CHECK(!IsMacAddress(View("gg:bb:cc:dd:ee:ff")));
    CHECK(!IsMacAddress(View("aa-bb-cc-dd-ee-ff")));
    CHECK(!IsMacAddress(View("aa:bb:cc:dd:ee/f")));
}

TEST_CASE(NetworkClientsParseDhcpLeases)
{
    Arena arena(DEFAULT_CHUNK_BYTES, DEFAULT_MAX_BYTES);
    Array<DhcpLease> leases(arena);
    const char* const sample =
        "1790000000 AA:BB:CC:DD:EE:01 192.168.1.10 phone 01:aa:bb:cc:dd:ee:01\n"
        "0 aa:bb:cc:dd:ee:02 192.168.1.11 *\n"
        "1790000000 00:11:22:33:44:55 192.168.1.12 *\n"
        "duid 00:01:00:01\n"
        "1790000000 2001:db8::1 host 01:aa\n"
        "notanumber aa:bb:cc:dd:ee:03 192.168.1.13 other\n"
        "1790000000 aa:bb:cc:dd:ee";
    CHECK(ParseDhcpLeases(arena, View(sample), leases).IsOk());
    CHECK_UINT(3, leases.Count());

    const DhcpLease& first = leases.At(0);
    CHECK_INT(1790000000, first.expiresAt);
    CHECK(first.macAddress.Equals(View("aa:bb:cc:dd:ee:01")));
    CHECK(first.address.Equals(View("192.168.1.10")));
    CHECK(first.hostName.Equals(View("phone")));

    const DhcpLease& second = leases.At(1);
    CHECK_INT(0, second.expiresAt);
    CHECK(second.macAddress.Equals(View("aa:bb:cc:dd:ee:02")));
    CHECK(second.address.Equals(View("192.168.1.11")));
    CHECK_UINT(0, second.hostName.length);

    const DhcpLease& third = leases.At(2);
    CHECK(third.macAddress.Equals(View("00:11:22:33:44:55")));
    CHECK_UINT(0, third.hostName.length);
}

TEST_CASE(NetworkClientsParseDhcpLeasesEmpty)
{
    Arena arena(DEFAULT_CHUNK_BYTES, DEFAULT_MAX_BYTES);
    Array<DhcpLease> leases(arena);
    CHECK(ParseDhcpLeases(arena, View(""), leases).IsOk());
    CHECK_UINT(0, leases.Count());
    CHECK(ParseDhcpLeases(arena, View("garbage\n\n"), leases).IsOk());
    CHECK_UINT(0, leases.Count());
}

TEST_CASE(NetworkClientsParseIpNeighbours)
{
    Arena arena(DEFAULT_CHUNK_BYTES, DEFAULT_MAX_BYTES);
    Array<Neighbour> neighbours(arena);
    const char* const sample =
        "192.168.1.10 dev br-lan lladdr AA:BB:CC:DD:EE:01 REACHABLE\n"
        "192.168.1.9 dev br-lan FAILED\n"
        "fe80::1 dev br-lan lladdr aa:bb:cc:dd:ee:02 router STALE\n"
        "192.168.1.20 lladdr aa:bb:cc:dd:ee:03 REACHABLE\n"
        "192.168.1.21 dev br-lan lladdr not-a-mac DELAY\n"
        "192.168.1.22 dev br-lan lladdr aa:bb:cc:dd:ee:04 PERMANENT";
    CHECK(ParseIpNeighbours(arena, View(sample), neighbours).IsOk());
    CHECK_UINT(5, neighbours.Count());

    const Neighbour& first = neighbours.At(0);
    CHECK(first.address.Equals(View("192.168.1.10")));
    CHECK(first.device.Equals(View("br-lan")));
    CHECK(first.macAddress.Equals(View("aa:bb:cc:dd:ee:01")));
    CHECK(first.state.Equals(View("reachable")));

    const Neighbour& second = neighbours.At(1);
    CHECK(second.address.Equals(View("192.168.1.9")));
    CHECK(second.device.Equals(View("br-lan")));
    CHECK_UINT(0, second.macAddress.length);
    CHECK(second.state.Equals(View("failed")));

    const Neighbour& third = neighbours.At(2);
    CHECK(third.address.Equals(View("fe80::1")));
    CHECK(third.macAddress.Equals(View("aa:bb:cc:dd:ee:02")));
    CHECK(third.state.Equals(View("stale")));

    const Neighbour& fourth = neighbours.At(3);
    CHECK(fourth.address.Equals(View("192.168.1.21")));
    CHECK_UINT(0, fourth.macAddress.length);
    CHECK(fourth.state.Equals(View("delay")));
}

TEST_CASE(NetworkClientsParseIpNeighboursEmpty)
{
    Arena arena(DEFAULT_CHUNK_BYTES, DEFAULT_MAX_BYTES);
    Array<Neighbour> neighbours(arena);
    CHECK(ParseIpNeighbours(arena, View(""), neighbours).IsOk());
    CHECK_UINT(0, neighbours.Count());
}

TEST_CASE(NetworkClientsParseArpTable)
{
    Arena arena(DEFAULT_CHUNK_BYTES, DEFAULT_MAX_BYTES);
    Array<Neighbour> neighbours(arena);
    const char* const sample =
        "IP address       HW type     Flags       HW address            Mask     Device\n"
        "192.168.1.10     0x1         0x2         aa:bb:cc:dd:ee:01     *        br-lan\n"
        "192.168.1.11     0x1         0x0         00:00:00:00:00:00     *        br-lan\n"
        "192.168.1.12     0x1         0x2         AA:BB:CC:DD:EE:02     *        br-lan\n";
    CHECK(ParseArpTable(arena, View(sample), neighbours).IsOk());
    CHECK_UINT(3, neighbours.Count());

    const Neighbour& first = neighbours.At(0);
    CHECK(first.address.Equals(View("192.168.1.10")));
    CHECK(first.device.Equals(View("br-lan")));
    CHECK(first.macAddress.Equals(View("aa:bb:cc:dd:ee:01")));
    CHECK_UINT(0, first.state.length);

    const Neighbour& second = neighbours.At(1);
    CHECK(second.address.Equals(View("192.168.1.11")));
    CHECK_UINT(0, second.macAddress.length);

    const Neighbour& third = neighbours.At(2);
    CHECK(third.macAddress.Equals(View("aa:bb:cc:dd:ee:02")));
}

TEST_CASE(NetworkClientsParseArpTableOnlyHeader)
{
    Arena arena(DEFAULT_CHUNK_BYTES, DEFAULT_MAX_BYTES);
    Array<Neighbour> neighbours(arena);
    CHECK(ParseArpTable(arena, View("IP address       HW type\n"), neighbours).IsOk());
    CHECK_UINT(0, neighbours.Count());
    CHECK(ParseArpTable(arena, View(""), neighbours).IsOk());
    CHECK_UINT(0, neighbours.Count());
}

TEST_CASE(NetworkClientsParseWirelessDevices)
{
    Arena arena(DEFAULT_CHUNK_BYTES, DEFAULT_MAX_BYTES);
    Array<TextView> devices(arena);
    CHECK(ParseWirelessDevices(arena, View("{\"devices\":[\"phy0-ap0\",\"phy0-ap1\"]}"), devices).IsOk());
    CHECK_UINT(2, devices.Count());
    CHECK(devices.At(0).Equals(View("phy0-ap0")));
    CHECK(devices.At(1).Equals(View("phy0-ap1")));

    Array<TextView> empty(arena);
    CHECK(ParseWirelessDevices(arena, View("{\"devices\":[]}"), empty).IsOk());
    CHECK_UINT(0, empty.Count());
}

TEST_CASE(NetworkClientsParseWirelessDevicesBadJson)
{
    Arena arena(DEFAULT_CHUNK_BYTES, DEFAULT_MAX_BYTES);
    Array<TextView> devices(arena);

    const Status badStatus = ParseWirelessDevices(arena, View("{not json"), devices);
    CHECK(badStatus.code == StatusCode::UNAVAILABLE);
    CHECK_TEXT("unexpected iwinfo reply", badStatus.message);

    const Status missingStatus = ParseWirelessDevices(arena, View("{\"other\":1}"), devices);
    CHECK(missingStatus.code == StatusCode::UNAVAILABLE);
    CHECK_TEXT("unexpected iwinfo reply", missingStatus.message);
    CHECK_UINT(0, devices.Count());
}

TEST_CASE(NetworkClientsParseWirelessStations)
{
    Arena arena(DEFAULT_CHUNK_BYTES, DEFAULT_MAX_BYTES);
    Array<WirelessStation> stations(arena);
    const char* const sample =
        "{\"results\":[{\"mac\":\"AA:BB:CC:DD:EE:01\",\"signal\":-50,\"noise\":-95,\"inactive\":10,"
        "\"rx\":{\"rate\":866700},\"tx\":{\"rate\":866700}},"
        "{\"mac\":\"not-a-mac\",\"signal\":-60},"
        "{\"mac\":\"aa:bb:cc:dd:ee:02\"}]}";
    CHECK(ParseWirelessStations(arena, View(sample), stations).IsOk());
    CHECK_UINT(2, stations.Count());

    const WirelessStation& first = stations.At(0);
    CHECK(first.macAddress.Equals(View("aa:bb:cc:dd:ee:01")));
    CHECK_INT(-50, first.signal);
    CHECK_INT(-95, first.noise);
    CHECK_INT(10, first.inactiveMs);
    CHECK_INT(866700, first.receiveRate);
    CHECK_INT(866700, first.transmitRate);

    const WirelessStation& second = stations.At(1);
    CHECK(second.macAddress.Equals(View("aa:bb:cc:dd:ee:02")));
    CHECK_INT(0, second.signal);
    CHECK_INT(0, second.noise);
    CHECK_INT(0, second.inactiveMs);
    CHECK_INT(0, second.receiveRate);
    CHECK_INT(0, second.transmitRate);
}

TEST_CASE(NetworkClientsParseWirelessStationsLowercasesMac)
{
    Arena arena(DEFAULT_CHUNK_BYTES, DEFAULT_MAX_BYTES);
    Array<WirelessStation> stations(arena);
    const char* const sample = "{\"results\":[{\"mac\":\"AA:BB:CC:00:00:01\"}]}";
    CHECK(ParseWirelessStations(arena, View(sample), stations).IsOk());
    CHECK_UINT(1, stations.Count());
    CHECK(stations.At(0).macAddress.Equals(View("aa:bb:cc:00:00:01")));
}

TEST_CASE(NetworkClientsParseWirelessStationsBadJson)
{
    Arena arena(DEFAULT_CHUNK_BYTES, DEFAULT_MAX_BYTES);
    Array<WirelessStation> stations(arena);

    const Status badStatus = ParseWirelessStations(arena, View("[]"), stations);
    CHECK(badStatus.code == StatusCode::UNAVAILABLE);
    CHECK_TEXT("unexpected iwinfo reply", badStatus.message);

    const Status missingStatus = ParseWirelessStations(arena, View("{\"other\":[]}"), stations);
    CHECK(missingStatus.code == StatusCode::UNAVAILABLE);
    CHECK_TEXT("unexpected iwinfo reply", missingStatus.message);
    CHECK_UINT(0, stations.Count());
}
