// 日志记录：解析 ubus 系统日志与 /dev/kmsg 内核日志，并读取系统日志和内核日志。
// SPDX-License-Identifier: GPL-3.0-only
#pragma once

#include "Base/Arena.h"
#include "Base/Array.h"
#include "Base/Status.h"
#include "Base/TextView.h"

#include <stdint.h>

namespace Platform {

// 一条日志。timeMs 是 UTC 毫秒时间，未知时为 -1；uptimeMs 是开机后的毫秒数，未知时为 -1
struct LogRecord { int64_t timeMs; int64_t uptimeMs; int severity; Base::TextView process; int64_t processId; Base::TextView message; };

// 级别名：0 到 7 依次为 emergency、alert、critical、error、warning、notice、info、debug；其他返回 "unknown"
const char* SeverityName(int severity);

// 解析 ubus log read 的回复 {"log":[{"msg":"dnsmasq[12]: started","id":1,"priority":30,"source":1,"time":1790000000123}]}；文本复制到 arena
[[nodiscard]] Base::Status ParseSystemLog(Base::Arena& arena, Base::TextView replyJson, Base::Array<LogRecord>& records);

// 解析 /dev/kmsg 的一条记录 "6,339,5140900,-;NET: registered\n SUBSYSTEM=net"；格式不对返回 false；message 指向 record
bool ParseKernelRecord(Base::TextView record, LogRecord& result);

// 读取系统日志，最多 maximumLines 条，从旧到新
[[nodiscard]] Base::Status ReadSystemLog(Base::Arena& arena, int64_t deadlineMs, int maximumLines, Base::Array<LogRecord>& records);

// 非阻塞读取内核日志，不清空缓冲；从旧到新
[[nodiscard]] Base::Status ReadKernelLog(Base::Arena& arena, Base::Array<LogRecord>& records);

}
