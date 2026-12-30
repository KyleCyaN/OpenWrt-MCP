// QoS 信息：解析 tc 的 qdisc 输出（JSON 或文本），并把 QoS 相关的 UCI 配置写成报告。
// SPDX-License-Identifier: GPL-3.0-only
#pragma once

#include "Base/Arena.h"
#include "Base/Array.h"
#include "Base/Status.h"
#include "Base/TextView.h"
#include "Platform/UciStore.h"

#include <stddef.h>
#include <stdint.h>

namespace Json {
class JsonWriter;
}

namespace Platform {

// 一个 qdisc。文本成员指向解析时使用的 arena；没有的成员长度为 0
struct QdiscInfo {
    Base::TextView device;
    Base::TextView kind;
    Base::TextView handle;
    Base::TextView parent;
    bool isRoot;
    // 是否带有统计数字（tc -s 的输出）
    bool hasStats;
    uint64_t bytes;
    uint64_t packets;
    uint64_t drops;
    uint64_t overlimits;
    uint64_t requeues;
    // JSON 输出里的限速，单位为字节每秒
    bool hasBandwidthBytes;
    uint64_t bandwidthBytesPerSecond;
    // 文本输出里的限速原文，例如 20Mbit；不限速时为 unlimited
    Base::TextView bandwidthText;
};

// 解析 tc -s -j qdisc show 的输出；不是 JSON 数组时返回 INVALID_ARGUMENT。内容复制到 arena
[[nodiscard]] Base::Status ParseQdiscJson(Base::Arena& arena, Base::TextView text, Base::Array<QdiscInfo>& qdiscs);

// 解析 tc [-s] qdisc show 的文本输出；一个 qdisc 也没有且文本非空时返回 INVALID_ARGUMENT。内容复制到 arena
[[nodiscard]] Base::Status ParseQdiscText(Base::Arena& arena, Base::TextView text, Base::Array<QdiscInfo>& qdiscs);

// 读取 sqm、qos、qosify、nft-qos、eqos 配置，写出 "configs" 数组与 "totalConfigEntries" 两个成员。
// 调用时 result 必须位于对象内部。textBytes 累计写入的设备文本字节数；因上限省略内容时 truncated 置为 true
void WriteQosConfigs(Base::Arena& arena, const UciDirectories& directories, Json::JsonWriter& result, size_t& textBytes, bool& truncated);

}
