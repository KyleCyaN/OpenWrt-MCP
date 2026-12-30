// 网络探测原语：执行单次 TCP 连接探测或 ICMP/ICMPv6 回显探测。
// SPDX-License-Identifier: GPL-3.0-only
#pragma once

#include "Platform/ProbeTarget.h"

#include <stdint.h>

namespace Platform {

// 一次探测；elapsedMicroseconds 没有结果时为 -1；error 为常量文本，成功时为空文本
struct ProbeAttempt {
    bool isSuccess;
    int64_t elapsedMicroseconds;
    const char* error;
};

// TCP 连接一次后立即关闭，不发送数据
ProbeAttempt ProbeTcp(const ProbeAddress& address, uint16_t port, int64_t deadlineMs);

// 发一个 ICMP 或 ICMPv6 回显请求，等待匹配的回答；内容固定 32 字节
ProbeAttempt ProbeEcho(const ProbeAddress& address, uint16_t identifier, uint16_t sequence, int64_t deadlineMs);

}
