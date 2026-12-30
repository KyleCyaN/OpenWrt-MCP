// 崩溃报告收集：从内核日志和崩溃目录提取崩溃记录。
// SPDX-License-Identifier: GPL-3.0-only
#pragma once

#include "Base/Arena.h"
#include "Base/Array.h"
#include "Base/Status.h"
#include "Base/TextView.h"

#include <stddef.h>
#include <stdint.h>

namespace Platform {

// 一次崩溃；timeSeconds 为 UNIX 时间，不知道时为 0；kind 为 "segfault"、"oops"、"panic"、"oom"、"core"、"pstore"
struct CrashRecord {
    const char* kind;
    int64_t timeSeconds;
    Base::TextView program;
    int processId;
    Base::TextView signalName;
    Base::TextView path;
    uint64_t sizeBytes;
    Base::TextView summary;
};

// 从内核日志文本里找崩溃：bootTimeSeconds 用来把 "[  123.456]" 换成 UNIX 时间
[[nodiscard]] Base::Status FindKernelCrashes(Base::Arena& arena, Base::TextView text, int64_t bootTimeSeconds, size_t maximumCount, Base::Array<CrashRecord>& records);

// 列出目录里的 core 和 pstore 文件，不读取 core 的内容
[[nodiscard]] Base::Status ListCrashFiles(Base::Arena& arena, const char* directory, const char* kind, size_t maximumCount, Base::Array<CrashRecord>& records);

}
