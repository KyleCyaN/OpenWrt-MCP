// 网络客户端数据解析：解析 DHCP 租约、邻居表、无线设备列表与无线客户端列表。
// SPDX-License-Identifier: GPL-3.0-only
#pragma once

#include "Base/Arena.h"
#include "Base/Array.h"
#include "Base/Status.h"
#include "Base/TextView.h"

#include <stdint.h>

namespace Platform {

// 一条 DHCP 租约；expiresAt 为 UTC 秒，0 表示永久；macAddress 一律小写；没有主机名时 hostName 长度为 0
struct DhcpLease { int64_t expiresAt; Base::TextView macAddress; Base::TextView address; Base::TextView hostName; };

// 一条邻居记录；没有 MAC 时 macAddress 长度为 0；state 为小写英文，来自 /proc/net/arp 时长度为 0
struct Neighbour { Base::TextView address; Base::TextView device; Base::TextView macAddress; Base::TextView state; };

// 一个无线客户端；signal 和 noise 单位 dBm，速率单位 kbit/s，没有的字段为 0
struct WirelessStation { Base::TextView macAddress; int64_t signal; int64_t noise; int64_t inactiveMs; int64_t receiveRate; int64_t transmitRate; };

// 是否是 aa:bb:cc:dd:ee:ff 形式的 MAC 地址
bool IsMacAddress(Base::TextView text);

// 解析 dnsmasq 租约文件；格式不对的行跳过，文本复制到 arena
[[nodiscard]] Base::Status ParseDhcpLeases(Base::Arena& arena, Base::TextView text, Base::Array<DhcpLease>& leases);

// 解析 ip neigh show 的输出
[[nodiscard]] Base::Status ParseIpNeighbours(Base::Arena& arena, Base::TextView text, Base::Array<Neighbour>& neighbours);

// 解析 /proc/net/arp
[[nodiscard]] Base::Status ParseArpTable(Base::Arena& arena, Base::TextView text, Base::Array<Neighbour>& neighbours);

// 解析 ubus iwinfo devices 的回复 {"devices":["phy0-ap0"]}
[[nodiscard]] Base::Status ParseWirelessDevices(Base::Arena& arena, Base::TextView replyJson, Base::Array<Base::TextView>& devices);

// 解析 ubus iwinfo assoclist 的回复 {"results":[...]}
[[nodiscard]] Base::Status ParseWirelessStations(Base::Arena& arena, Base::TextView replyJson, Base::Array<WirelessStation>& stations);

}
