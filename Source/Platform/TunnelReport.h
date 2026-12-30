// 隧道状态报告：把 WireGuard、ZeroTier、IPsec 的命令输出和 OpenVPN、frp 的 UCI 配置写成 JSON 成员。
// SPDX-License-Identifier: GPL-3.0-only
// 这些函数都在调用者已经打开的 JSON 对象里写成员，不写密钥、令牌和密码。
#pragma once

#include "Base/Arena.h"
#include "Base/TextView.h"
#include "Json/JsonWriter.h"
#include "Platform/UciStore.h"

#include <stddef.h>

namespace Platform {

// 一次报告共用的数量与文本字节限制
struct TunnelBudget {
    // 已经写入数组的设备文本字节数
    size_t textBytes;
    // 是否有数组因为上限没有写完
    bool isTruncated;
};

// 解析 wg show all dump 的输出，写 "interfaces" 和 "interfaceCount"；私钥和预共享密钥两列直接丢弃
void WriteWireguardDump(Base::Arena& arena, Base::TextView dump, Json::JsonWriter& writer, TunnelBudget& budget);

// 解析 zerotier-cli -j info 和 -j listnetworks 的输出，写 "node"、"networks" 和 "networkCount"；
// 某一份解析不了时对应的 "nodeParsed" 或 "networksParsed" 为 false
void WriteZerotierReport(Base::Arena& arena, Base::TextView infoJson, Base::TextView networksJson, Json::JsonWriter& writer, TunnelBudget& budget);

// 解析 ipsec statusall 的输出，写 "securityAssociations" 和 "associationCount"
void WriteIpsecStatusAll(Base::Arena& arena, Base::TextView text, Json::JsonWriter& writer, TunnelBudget& budget);

// 解析 swanctl --list-sas 的输出，写 "securityAssociations" 和 "associationCount"
void WriteSwanctlSas(Base::Arena& arena, Base::TextView text, Json::JsonWriter& writer, TunnelBudget& budget);

// 从 openvpn 的 UCI 配置写 "instances" 和 "instanceCount"，只含名字、开关、设备、协议、端口和角色
void WriteOpenvpnInstances(Base::Arena& arena, const UciPackage& package, Json::JsonWriter& writer, TunnelBudget& budget);

// 从 frpc 的 UCI 配置写 "proxies" 和 "proxyCount"，只含代理名、类型、本地端口和远端端口
void WriteFrpcProxies(Base::Arena& arena, const UciPackage& package, Json::JsonWriter& writer, TunnelBudget& budget);

// 从 frps 的 UCI 配置写 "server"，只含监听端口
void WriteFrpsPorts(const UciPackage& package, Json::JsonWriter& writer);

}
