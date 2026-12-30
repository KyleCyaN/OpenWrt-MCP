// log_read 工具：读取系统日志或内核日志，按关键字、级别和进程筛选，脱敏后按从旧到新输出。
// SPDX-License-Identifier: GPL-3.0-only

#include "Tools/Tool.h"
#include "Tools/ToolSupport.h"

#include "Base/Arena.h"
#include "Base/Array.h"
#include "Base/Status.h"
#include "Base/TextBuffer.h"
#include "Base/TextView.h"
#include "Json/JsonValue.h"
#include "Json/JsonWriter.h"
#include "Platform/LogRecords.h"
#include "Policy/Redactor.h"

#include <stddef.h>
#include <stdint.h>
#include <string.h>
#include <time.h>

namespace Tools::LogRead {

namespace {
// 允许的参数名
const char* const SOURCE_ARGUMENT = "source";
const char* const LINES_ARGUMENT = "lines";
const char* const KEYWORD_ARGUMENT = "keyword";
const char* const MINIMUM_LEVEL_ARGUMENT = "minimumLevel";
const char* const PROCESS_ARGUMENT = "process";
const char* const ARGUMENT_NAMES[] = {
    SOURCE_ARGUMENT, LINES_ARGUMENT, KEYWORD_ARGUMENT, MINIMUM_LEVEL_ARGUMENT, PROCESS_ARGUMENT,
};
const size_t ARGUMENT_NAME_COUNT = sizeof(ARGUMENT_NAMES) / sizeof(ARGUMENT_NAMES[0]);

// source 选项
const char* const SOURCE_CHOICES[] = {"system", "kernel"};
const size_t SOURCE_SYSTEM = 0;
const size_t SOURCE_KERNEL = 1;
const size_t SOURCE_CHOICE_COUNT = sizeof(SOURCE_CHOICES) / sizeof(SOURCE_CHOICES[0]);

// minimumLevel 选项，顺序与级别数字一致
const char* const LEVEL_CHOICES[] = {
    "emergency", "alert", "critical", "error", "warning", "notice", "info", "debug",
};
const size_t LEVEL_CHOICE_COUNT = sizeof(LEVEL_CHOICES) / sizeof(LEVEL_CHOICES[0]);
const size_t DEFAULT_MINIMUM_LEVEL = LEVEL_CHOICE_COUNT - 1;

// lines 范围与默认值
const int64_t MIN_LINES = 1;
const int64_t MAX_LINES = 1000;
const int64_t DEFAULT_LINES = 100;

// 关键字与进程名的长度上限
const size_t KEYWORD_MAX_BYTES = 128;
const size_t PROCESS_MAX_BYTES = 64;

// 有条件时读取系统日志的条数
const int FILTERED_SYSTEM_LINES = 5000;

// 设备文本总量上限与每条日志的固定开销
const size_t DEVICE_TEXT_LIMIT_BYTES = 200000;
const size_t ENTRY_OVERHEAD_BYTES = 130;

// 单条内容的字节上限
const size_t MESSAGE_MAX_BYTES = 2048;

// 时间文本的缓冲
const size_t TIME_TEXT_BYTES = 32;

// 输出字段名
const char* const KEY_SOURCE = "source";
const char* const KEY_MATCHED = "matched";
const char* const KEY_TRUNCATED = "truncated";
const char* const KEY_ENTRIES = "entries";
const char* const KEY_TIME = "time";
const char* const KEY_UPTIME_MS = "uptimeMs";
const char* const KEY_LEVEL = "level";
const char* const KEY_PROCESS = "process";
const char* const KEY_PID = "pid";
const char* const KEY_MESSAGE = "message";
const char* const KEY_MESSAGE_TRUNCATED = "messageTruncated";

// 脱敏失败时使用的遮蔽文本
const char* const REDACTED_FALLBACK = "***";

// 静态空串
const char EMPTY_TEXT[] = "";

// 是不是 UTF-8 续字节
bool IsContinuationByte(char value)
{
    return (static_cast<unsigned char>(value) & 0xC0) == 0x80;
}

// 把终点向前调整到 UTF-8 字符边界：position 是被排除的第一个字节
size_t AlignEnd(const char* data, size_t length, size_t position)
{
    size_t aligned = position > length ? length : position;
    while (aligned > 0 && aligned < length && IsContinuationByte(data[aligned])) {
        --aligned;
    }
    return aligned;
}

// 把时间格式化成 "2026-12-28T10:00:00Z"；milliseconds 为负或超出范围返回 false
bool FormatTimeUtc(int64_t milliseconds, char* output, size_t outputBytes)
{
    if (milliseconds < 0) {
        return false;
    }
    const int64_t seconds = milliseconds / 1000;
    const time_t timeValue = static_cast<time_t>(seconds);
    if (static_cast<int64_t>(timeValue) != seconds) {
        // time_t 可能是 32 位，超出范围时省略时间
        return false;
    }
    struct tm brokenDown;
    memset(&brokenDown, 0, sizeof(brokenDown));
    if (gmtime_r(&timeValue, &brokenDown) == nullptr) {
        return false;
    }
    const int written = snprintf(output, outputBytes, "%04d-%02d-%02dT%02d:%02d:%02dZ",
        brokenDown.tm_year + 1900, brokenDown.tm_mon + 1, brokenDown.tm_mday, brokenDown.tm_hour,
        brokenDown.tm_min, brokenDown.tm_sec);
    return written >= 0 && static_cast<size_t>(written) < outputBytes;
}

// 脱敏一条内容，再截到 MESSAGE_MAX_BYTES 字节（不切在 UTF-8 字符中间）；
// 脱敏失败时使用遮蔽文本；返回脱敏截短后的文本
Base::TextView PrepareMessage(Base::Arena& arena, Base::TextView text, bool& truncated)
{
    truncated = false;
    Base::TextView redacted;
    const Base::Status redactStatus = Policy::RedactText(arena, text, redacted);
    if (!redactStatus.IsOk()) {
        redacted = Base::TextView::FromCString(REDACTED_FALLBACK);
    }
    Base::TextView result = redacted;
    if (result.length > MESSAGE_MAX_BYTES) {
        const size_t end = AlignEnd(result.data, result.length, MESSAGE_MAX_BYTES);
        result.length = end;
        truncated = true;
    }
    return result;
}

// 脱敏一段设备文本（进程名、传感器名等），失败时使用遮蔽文本
Base::TextView RedactOrFallback(Base::Arena& arena, Base::TextView text)
{
    Base::TextView redacted;
    const Base::Status redactStatus = Policy::RedactText(arena, text, redacted);
    if (!redactStatus.IsOk()) {
        return Base::TextView::FromCString(REDACTED_FALLBACK);
    }
    return redacted;
}

// 一条输出的日志；除了时间文本基本是 LogRecord 的副本
struct OutputEntry {
    bool hasTime;
    char timeText[TIME_TEXT_BYTES];
    int64_t uptimeMs;
    int severity;
    Base::TextView process;
    int64_t processId;
    Base::TextView message;
    bool messageTruncated;
};

// 工具处理函数：检查参数，读取日志，筛选后写出结果
Base::Status HandleLogRead(ToolContext& context, const Json::JsonValue& arguments, Json::JsonWriter& result)
{
    Tools::ToolArguments argumentReader(context.arena, arguments);
    const Base::Status allowStatus = argumentReader.AllowOnly(ARGUMENT_NAMES, ARGUMENT_NAME_COUNT);
    if (!allowStatus.IsOk()) {
        return allowStatus;
    }

    size_t sourceIndex = SOURCE_SYSTEM;
    const Base::Status sourceStatus = argumentReader.ReadChoice(SOURCE_ARGUMENT, SOURCE_CHOICES, SOURCE_CHOICE_COUNT,
        sourceIndex);
    if (!sourceStatus.IsOk()) {
        return sourceStatus;
    }

    int64_t lines = DEFAULT_LINES;
    const Base::Status linesStatus = argumentReader.ReadInt64(LINES_ARGUMENT, MIN_LINES, MAX_LINES, lines);
    if (!linesStatus.IsOk()) {
        return linesStatus;
    }

    Base::TextView keyword = Base::TextView::FromCString(EMPTY_TEXT);
    const Base::Status keywordStatus = argumentReader.ReadText(KEYWORD_ARGUMENT, KEYWORD_MAX_BYTES, keyword);
    if (!keywordStatus.IsOk()) {
        return keywordStatus;
    }

    size_t minimumLevel = DEFAULT_MINIMUM_LEVEL;
    const Base::Status levelStatus = argumentReader.ReadChoice(MINIMUM_LEVEL_ARGUMENT, LEVEL_CHOICES, LEVEL_CHOICE_COUNT,
        minimumLevel);
    if (!levelStatus.IsOk()) {
        return levelStatus;
    }

    Base::TextView process = Base::TextView::FromCString(EMPTY_TEXT);
    const Base::Status processStatus = argumentReader.ReadText(PROCESS_ARGUMENT, PROCESS_MAX_BYTES, process);
    if (!processStatus.IsOk()) {
        return processStatus;
    }

    if (Tools::RemainingTimeoutMs(context.deadlineMs, 1000) == 0) {
        return Base::Status::Fail(Base::StatusCode::TIMED_OUT, "deadline reached");
    }

    // 关键字、进程名与级别条件是否设置；没有条件时系统日志只读 lines 条
    const bool hasKeyword = keyword.length > 0;
    const bool hasProcess = process.length > 0;
    const bool hasLevelCondition = minimumLevel != DEFAULT_MINIMUM_LEVEL;
    const bool hasFilter = hasKeyword || hasProcess || hasLevelCondition;

    // 大块原始数据放在 handler 的局部内存池，不占用 context.arena
    Base::Arena localArena(65536, 8388608);
    Base::Array<Platform::LogRecord> records(localArena);
    const Base::Status readStatus = sourceIndex == SOURCE_KERNEL
        ? Platform::ReadKernelLog(localArena, records)
        : Platform::ReadSystemLog(localArena, context.deadlineMs, hasFilter ? FILTERED_SYSTEM_LINES
                                                                           : static_cast<int>(lines),
            records);
    if (!readStatus.IsOk()) {
        return readStatus;
    }

    // 逐条脱敏后再筛选；筛选结果先存到数组，再统一输出
    const size_t recordCount = records.Count();
    Base::Array<OutputEntry> entries(localArena);
    size_t matchedCount = 0;
    for (size_t index = 0; index < recordCount; ++index) {
        const Platform::LogRecord& record = records.At(index);
        if (hasProcess && !record.process.EqualsIgnoreCase(process)) {
            continue;
        }
        if (hasLevelCondition && (record.severity < 0 || static_cast<size_t>(record.severity) > minimumLevel)) {
            continue;
        }
        bool messageTruncated = false;
        const Base::TextView message = PrepareMessage(localArena, record.message, messageTruncated);
        const Base::TextView redactedProcess = record.process.length > 0 ? RedactOrFallback(localArena, record.process)
                                                                         : record.process;
        if (hasKeyword && !Tools::ContainsIgnoreCase(message, keyword)
            && !Tools::ContainsIgnoreCase(redactedProcess, keyword)) {
            continue;
        }
        ++matchedCount;
        OutputEntry entry;
        memset(&entry, 0, sizeof(entry));
        entry.hasTime = FormatTimeUtc(record.timeMs, entry.timeText, sizeof(entry.timeText));
        entry.uptimeMs = record.uptimeMs;
        entry.severity = record.severity;
        entry.process = redactedProcess;
        entry.processId = record.processId;
        entry.message = message;
        entry.messageTruncated = messageTruncated;
        const Base::Status pushStatus = entries.Push(entry);
        if (!pushStatus.IsOk()) {
            return Base::Status::Fail(Base::StatusCode::UNAVAILABLE, "out of request memory");
        }
    }

    // 保留筛选后最新的 lines 条，按从旧到新输出；文本总量超过上限时丢掉较旧的
    size_t startIndex = matchedCount > static_cast<size_t>(lines) ? matchedCount - static_cast<size_t>(lines) : 0;
    size_t totalTextBytes = 0;
    size_t keptStart = entries.Count();
    for (size_t index = entries.Count(); index > startIndex; --index) {
        const OutputEntry& entry = entries.At(index - 1);
        const size_t entryBytes = entry.process.length + entry.message.length + ENTRY_OVERHEAD_BYTES;
        if (totalTextBytes >= DEVICE_TEXT_LIMIT_BYTES || entryBytes > DEVICE_TEXT_LIMIT_BYTES - totalTextBytes) {
            break;
        }
        totalTextBytes += entryBytes;
        keptStart = index - 1;
    }
    // kernel 日志总是全部读出再筛选，读到 5000 条表示读到的条数达到这个上限
    const bool readLimitReached = recordCount >= static_cast<size_t>(FILTERED_SYSTEM_LINES);
    const bool truncated = keptStart > startIndex || readLimitReached;

    result.BeginObject();
    result.Key(KEY_SOURCE);
    result.Text(Base::TextView::FromCString(SOURCE_CHOICES[sourceIndex]));
    result.Key(KEY_MATCHED);
    result.Uint64(static_cast<uint64_t>(matchedCount));
    result.Key(KEY_TRUNCATED);
    result.Bool(truncated);
    result.Key(KEY_ENTRIES);
    result.BeginArray();
    for (size_t index = keptStart; index < entries.Count(); ++index) {
        const OutputEntry& entry = entries.At(index);
        result.BeginObject();
        if (entry.hasTime) {
            result.Key(KEY_TIME);
            result.Text(Base::TextView::FromCString(entry.timeText));
        }
        if (entry.uptimeMs >= 0) {
            result.Key(KEY_UPTIME_MS);
            result.Int64(entry.uptimeMs);
        }
        result.Key(KEY_LEVEL);
        result.Text(Base::TextView::FromCString(Platform::SeverityName(entry.severity)));
        if (entry.process.length > 0) {
            result.Key(KEY_PROCESS);
            result.Text(entry.process);
        }
        if (entry.processId >= 0) {
            result.Key(KEY_PID);
            result.Int64(entry.processId);
        }
        result.Key(KEY_MESSAGE);
        result.Text(entry.message);
        if (entry.messageTruncated) {
            result.Key(KEY_MESSAGE_TRUNCATED);
            result.Bool(true);
        }
        result.EndObject();
    }
    result.EndArray();
    Tools::WriteDataNotice(result);
    result.EndObject();
    return Base::Status::Ok();
}
}

extern const ToolSpec SPEC;
const ToolSpec SPEC = {
    "log_read",
    "Read logs",
    "Read the system log or the kernel log, newest entries last. Reading does not clear the log. Passwords and keys are masked.",
    "{\"type\":\"object\",\"additionalProperties\":false,\"properties\":{\"source\":{\"type\":\"string\",\"enum\":[\"system\",\"kernel\"],\"default\":\"system\",\"description\":\"Which log to read\"},\"lines\":{\"type\":\"integer\",\"minimum\":1,\"maximum\":1000,\"default\":100,\"description\":\"Maximum number of log entries to return\"},\"keyword\":{\"type\":\"string\",\"maxLength\":128,\"description\":\"Only keep entries whose process name or message contains this text, ignoring case\"},\"minimumLevel\":{\"type\":\"string\",\"enum\":[\"emergency\",\"alert\",\"critical\",\"error\",\"warning\",\"notice\",\"info\",\"debug\"],\"default\":\"debug\",\"description\":\"Keep entries whose level number is not larger than this level\"},\"process\":{\"type\":\"string\",\"maxLength\":64,\"description\":\"Only keep entries from this process name, ignoring case\"}}}",
    RiskLevel::READ_ONLY,
    nullptr,
    &HandleLogRead,
};

}
