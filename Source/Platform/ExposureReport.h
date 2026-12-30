// 外网暴露推断：根据监听端口、UCI 防火墙配置和已加载的规则，推断哪些端口可能从外网访问。
// SPDX-License-Identifier: GPL-3.0-only
// 只是设备内部的推断，没有实际从外网连接验证；判断不出来时写 unknown。
#pragma once

#include "Base/Arena.h"
#include "Base/TextView.h"
#include "Json/JsonWriter.h"
#include "Platform/FirewallRules.h"
#include "Platform/UciStore.h"

#include <stddef.h>
#include <stdint.h>

namespace Platform {

// 一个监听端口；protocol 为 tcp、tcp6、udp、udp6
struct ExposureSocket {
    const char* protocol;
    Base::TextView address;
    uint16_t port;
};

// 推断所需的数据；读不到的部分为 nullptr，socketsRead 为 false 表示监听端口读取失败
struct ExposureInputs {
    const ExposureSocket* sockets;
    size_t socketCount;
    bool socketsRead;
    const UciPackage* firewall;
    const FirewallRuleset* ruleset;
};

// 在已经打开的 JSON 对象里写 "limitation"、读取情况、"entries"、"totalCount" 和 "truncated"
void WriteExposureReport(Base::Arena& arena, const ExposureInputs& inputs, Json::JsonWriter& writer);

}
