// 日志记录解析的单元测试：系统日志 JSON、内核记录格式、级别名与内核日志读取时限。
// SPDX-License-Identifier: GPL-3.0-only

#include "Support/TestFramework.h"

#include "Base/Arena.h"
#include "Base/Array.h"
#include "Base/Status.h"
#include "Base/TextView.h"
#include "Platform/LogRecords.h"
#include "System/Clock.h"

#include <stddef.h>
#include <stdint.h>
#include <string.h>

using Base::Arena;
using Base::Array;
using Base::Status;
using Base::StatusCode;
using Base::TextView;
using Platform::LogRecord;
using Platform::ParseKernelRecord;
using Platform::ParseSystemLog;
using Platform::ReadKernelLog;
using Platform::SeverityName;
using System::MonotonicMs;

namespace {
// 测试用内存池的块大小与总量上限
const size_t ARENA_CHUNK_BYTES = 4096;
const size_t ARENA_MAX_BYTES = 4194304;

// 内核日志读取必须在此毫秒数内返回
const int64_t KERNEL_LOG_LIMIT_MS = 2000;

// 由常量文本构造视图的简写
TextView View(const char* text)
{
    return TextView::FromCString(text);
}

// 解析系统日志例子，核对文本
void CheckSampleRecord(const LogRecord& record)
{
    CHECK_INT(1790000000123, record.timeMs);
    CHECK_INT(-1, record.uptimeMs);
    CHECK_INT(6, record.severity);
    CHECK(record.process.Equals(View("dnsmasq")));
    CHECK_INT(12, record.processId);
    CHECK(record.message.Equals(View("started")));

    // 文本必须指向 arena 里复制的内容
    CHECK(record.process.data != nullptr);
    CHECK(record.message.data != nullptr);
}
}

TEST_CASE(LogRecordsParseSystemLogSample)
{
    Arena arena(ARENA_CHUNK_BYTES, ARENA_MAX_BYTES);
    Array<LogRecord> records(arena);
    const Status status = ParseSystemLog(arena,
        View("{\"log\":[{\"msg\":\"dnsmasq[12]: started\",\"id\":1,\"priority\":30,\"source\":1,"
             "\"time\":1790000000123}]}"),
        records);
    CHECK(status.IsOk());
    CHECK_UINT(1, records.Count());
    CheckSampleRecord(records.At(0));
}

TEST_CASE(LogRecordsParseSystemLogWithoutProcess)
{
    Arena arena(ARENA_CHUNK_BYTES, ARENA_MAX_BYTES);
    Array<LogRecord> records(arena);
    const Status status = ParseSystemLog(arena, View("{\"log\":[{\"msg\":\"hello world\\n\",\"priority\":37}]}"),
        records);
    CHECK(status.IsOk());
    CHECK_UINT(1, records.Count());
    const LogRecord& record = records.At(0);
    CHECK_INT(-1, record.timeMs);
    CHECK_INT(-1, record.uptimeMs);
    CHECK_INT(37 & 7, record.severity);
    CHECK_UINT(0, record.process.length);
    CHECK_INT(-1, record.processId);
    CHECK(record.message.Equals(View("hello world")));
}

TEST_CASE(LogRecordsParseSystemLogRejectsSpaceInProcess)
{
    Arena arena(ARENA_CHUNK_BYTES, ARENA_MAX_BYTES);
    Array<LogRecord> records(arena);
    const Status status = ParseSystemLog(arena, View("{\"log\":[{\"msg\":\"a b: c\",\"priority\":32}]}"), records);
    CHECK(status.IsOk());
    CHECK_UINT(1, records.Count());
    const LogRecord& record = records.At(0);
    CHECK_UINT(0, record.process.length);
    CHECK_INT(-1, record.processId);
    CHECK(record.message.Equals(View("a b: c")));
}

TEST_CASE(LogRecordsParseSystemLogBadJson)
{
    Arena arena(ARENA_CHUNK_BYTES, ARENA_MAX_BYTES);
    Array<LogRecord> records(arena);
    Arena otherArena(ARENA_CHUNK_BYTES, ARENA_MAX_BYTES);
    Array<LogRecord> otherRecords(otherArena);
    const Status status = ParseSystemLog(arena, View("{not json"), records);
    CHECK(status.code == StatusCode::UNAVAILABLE);
    CHECK_TEXT("unexpected log format", status.message);
    const Status missingStatus = ParseSystemLog(otherArena, View("{\"other\":[]}"), otherRecords);
    CHECK(missingStatus.code == StatusCode::UNAVAILABLE);
    CHECK_TEXT("unexpected log format", missingStatus.message);
}

TEST_CASE(LogRecordsParseKernelRecordSample)
{
    LogRecord record;
    memset(&record, 0, sizeof(record));
    CHECK(ParseKernelRecord(View("6,339,5140900,-;NET: registered\n SUBSYSTEM=net"), record));
    CHECK_INT(-1, record.timeMs);
    CHECK_INT(5140, record.uptimeMs);
    CHECK_INT(6, record.severity);
    CHECK(record.process.Equals(View("kernel")));
    CHECK_INT(-1, record.processId);
    CHECK(record.message.Equals(View("NET: registered")));
}

TEST_CASE(LogRecordsParseKernelRecordRejectsBadInput)
{
    LogRecord record;
    memset(&record, 0, sizeof(record));
    CHECK(!ParseKernelRecord(View("bad"), record));
    CHECK(!ParseKernelRecord(View(""), record));
    CHECK(!ParseKernelRecord(View("1,2;msg"), record));
    CHECK(!ParseKernelRecord(View("x,2,3;msg"), record));
}

TEST_CASE(LogRecordsSeverityNames)
{
    CHECK_TEXT("emergency", SeverityName(0));
    CHECK_TEXT("alert", SeverityName(1));
    CHECK_TEXT("critical", SeverityName(2));
    CHECK_TEXT("error", SeverityName(3));
    CHECK_TEXT("warning", SeverityName(4));
    CHECK_TEXT("notice", SeverityName(5));
    CHECK_TEXT("info", SeverityName(6));
    CHECK_TEXT("debug", SeverityName(7));
    CHECK_TEXT("unknown", SeverityName(8));
    CHECK_TEXT("unknown", SeverityName(-1));
}

TEST_CASE(LogRecordsReadKernelLogReturnsQuickly)
{
    Arena arena(ARENA_CHUNK_BYTES, ARENA_MAX_BYTES);
    Array<LogRecord> records(arena);
    const int64_t deadlineMs = MonotonicMs() + KERNEL_LOG_LIMIT_MS;
    const Status status = ReadKernelLog(arena, records);
    // 没有权限的容器里允许失败，但必须在时限内返回
    CHECK(MonotonicMs() <= deadlineMs);
    if (!status.IsOk()) {
        CHECK(status.code == StatusCode::PERMISSION_DENIED || status.code == StatusCode::UNAVAILABLE);
    }
    for (size_t index = 0; index < records.Count(); ++index) {
        const LogRecord& record = records.At(index);
        CHECK(record.severity >= 0 && record.severity <= 7);
        CHECK(record.process.Equals(View("kernel")));
        CHECK_INT(-1, record.timeMs);
    }
}
