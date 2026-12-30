// strace 输出解析：提取系统调用记录并按调用名汇总次数、错误与耗时。
// SPDX-License-Identifier: GPL-3.0-only
#pragma once

#include "Base/Arena.h"
#include "Base/Array.h"
#include "Base/Status.h"
#include "Base/TextView.h"

#include <stddef.h>
#include <stdint.h>

namespace Platform {

// strace 的一次系统调用；errorName 没有错误时长度为 0；durationMicroseconds 没有时为 -1
struct TraceCall {
    int processId;
    Base::TextView name;
    Base::TextView arguments;
    Base::TextView result;
    Base::TextView errorName;
    int64_t durationMicroseconds;
};

// 按调用名的统计
struct TraceCount {
    Base::TextView name;
    uint64_t calls;
    uint64_t errors;
    uint64_t microseconds;
};

// 解析 "strace -f -T -q" 的输出；看不懂的行跳过并计入 skippedLines
[[nodiscard]] Base::Status ParseTrace(Base::Arena& arena, Base::TextView text, size_t maximumCalls, Base::Array<TraceCall>& calls, Base::Array<TraceCount>& counts, size_t& skippedLines);

}
