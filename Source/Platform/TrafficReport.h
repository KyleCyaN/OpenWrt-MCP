// 流量统计：解析 nlbw（nlbwmon 的客户端）的 JSON 输出和周期列表。
// SPDX-License-Identifier: GPL-3.0-only
#pragma once

#include "Base/Arena.h"
#include "Base/Array.h"
#include "Base/Status.h"
#include "Base/TextView.h"

#include <stdint.h>

namespace Platform {

// 一行统计。没有的文本成员长度为 0；下行指客户端接收（nlbw 的 rx），上行指客户端发送（tx）
struct TrafficRow {
    Base::TextView ip;
    Base::TextView mac;
    // IP 协议名，如 TCP
    Base::TextView protocol;
    // 按协议和端口识别出的应用协议名，如 HTTPS
    Base::TextView application;
    bool hasPort;
    uint64_t port;
    uint64_t connections;
    uint64_t downloadBytes;
    uint64_t downloadPackets;
    uint64_t uploadBytes;
    uint64_t uploadPackets;
};

// 解析 nlbw -c json 的输出；结构不符时返回 INVALID_ARGUMENT，缺少计数的行丢弃。内容复制到 arena
[[nodiscard]] Base::Status ParseTrafficJson(Base::Arena& arena, Base::TextView text, Base::Array<TrafficRow>& rows);

// 按上下行字节之和从大到小排序
void SortTrafficRows(Base::Array<TrafficRow>& rows);

// 从 nlbw -c list 的输出取第一行的日期（当前周期的开始日期）；第一行不是 YYYY-MM-DD 时返回长度 0 的视图
Base::TextView ParsePeriodStart(Base::TextView listOutput);

}
