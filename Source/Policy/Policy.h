// 策略接口：服务配置与策略闸门，策略闸门决定工具是否可见、能否调用并记录每次调用。
// SPDX-License-Identifier: GPL-3.0-only
#pragma once

#include "Base/Array.h"
#include "Base/Sha256.h"
#include "Base/Status.h"
#include "Base/TextView.h"
#include "Tools/Tool.h"

#include <stdint.h>

namespace Policy {

// 改动类工具的授权闸门，定义在 ToolGuard.h
class ToolGuard;

// 服务配置
// 文本和数组与加载时传入的 Arena 同寿命，本结构不拥有它们
struct ServerConfig {
    bool enabled;
    uint16_t port;
    Base::TextView bindAddress;
    bool hasToken;
    // tokenHash 是令牌的 SHA-256，程序不保存令牌原文
    uint8_t tokenHash[Base::SHA256_BYTES];
    const Base::Array<Base::TextView>* allowedOrigins;
    // allowedHosts 是除监听地址外允许的 Host 名字
    const Base::Array<Base::TextView>* allowedHosts;
};

// 策略闸门
class PolicyGate {
public:
    virtual ~PolicyGate() {}
    // 未授权的工具返回 false
    virtual bool IsVisible(const Tools::ToolSpec& tool) = 0;
    // 每次调用都先 CheckCall，结束后 RecordCall，被拒绝的也要记录
    [[nodiscard]] virtual Base::Status CheckCall(const Tools::ToolSpec& tool) = 0;
    // clientName 来自客户端，不可信
    virtual void RecordCall(const Tools::ToolSpec& tool, Base::TextView clientName, Base::Status outcome, int64_t durationMs) = 0;
    // 改动类工具使用的授权范围；默认没有
    virtual ToolGuard* Guard() { return nullptr; }
};

}
