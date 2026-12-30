// 抓包过滤条件构造：校验协议、地址和端口，并拼装为 tcpdump 过滤参数数组。
// SPDX-License-Identifier: GPL-3.0-only
#pragma once

#include "Base/Arena.h"
#include "Base/Array.h"
#include "Base/Status.h"
#include "Base/TextView.h"

#include <stdint.h>

namespace Platform {

// 抓包的过滤条件；没有的文本长度为 0，port 为 0 表示不限制，excludePort 用来排除当前的 SSH 连接
struct CaptureFilter {
    Base::TextView protocol;
    Base::TextView host;
    uint16_t port;
    Base::TextView excludeHost;
    uint16_t excludePort;
};

// 拼成 tcpdump 的过滤参数，每个词是一个数组元素；没有条件时 words 为空
[[nodiscard]] Base::Status BuildCaptureFilter(Base::Arena& arena, const CaptureFilter& filter, Base::Array<const char*>& words);

}
