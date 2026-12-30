// 日志记录实现：解析 ubus 系统日志的 JSON 回复、解析 /dev/kmsg 的单条记录，并读取系统日志和内核日志。
// SPDX-License-Identifier: GPL-3.0-only

#include "Platform/LogRecords.h"

#include "Base/TextBuffer.h"
#include "Base/TextView.h"
#include "Json/JsonValue.h"
#include "Platform/UbusClient.h"
#include "Tools/ToolSupport.h"

#include <errno.h>
#include <fcntl.h>
#include <limits.h>
#include <stdio.h>
#include <string.h>
#include <unistd.h>

namespace Platform {

namespace {
// 级别名，下标就是级别数字
const char* const SEVERITY_NAMES[] = {
    "emergency", "alert", "critical", "error", "warning", "notice", "info", "debug",
};
const int SEVERITY_COUNT = 8;

// 未知级别使用的名字
const char* const UNKNOWN_SEVERITY_NAME = "unknown";

// 系统日志 ubus 对象与方法
const char* const LOG_OBJECT_NAME = "log";
const char* const LOG_READ_METHOD = "read";

// 系统日志回复的 JSON 成员名
const char* const LOG_ARRAY_KEY = "log";
const char* const MESSAGE_KEY = "msg";
const char* const PRIORITY_KEY = "priority";
const char* const TIME_KEY = "time";

// 系统日志的单次调用超时上限与回复上限
const int SYSTEM_LOG_TIMEOUT_MS = 5000;
const size_t SYSTEM_LOG_REPLY_LIMIT = 2097152;
const size_t REPLY_CHUNK_BYTES = 65536;
const size_t REPLY_MAX_BYTES = 8388608;

// 调用参数 JSON 的缓冲与格式
const size_t ARGUMENTS_BYTES = 128;
const char* const ARGUMENTS_FORMAT = "{\"lines\":%d,\"stream\":false,\"oneshot\":true}";

// 失败说明
const char* const SYSTEM_LOG_FORMAT_MESSAGE = "unexpected log format";
const char* const SYSTEM_LOG_UNAVAILABLE_MESSAGE = "system log service is not available";
const char* const KERNEL_LOG_PERMISSION_MESSAGE = "permission denied";
const char* const KERNEL_LOG_UNAVAILABLE_MESSAGE = "kernel log is not available";
const char* const OUT_OF_MEMORY_MESSAGE = "out of request memory";

// 进程部分的长度上限与分隔符
const size_t MAX_PROCESS_BYTES = 64;
const char* const MESSAGE_SEPARATOR = ": ";

// 进程号段：进程名后面跟着 [数字]
const char OPEN_BRACKET = '[';
const char CLOSE_BRACKET = ']';

// 内核日志设备的路径、读取缓冲、读取次数与连续跳过次数上限
const char* const KERNEL_LOG_PATH = "/dev/kmsg";
const size_t KERNEL_READ_BUFFER_BYTES = 8192;
const size_t KERNEL_READ_MAXIMUM_COUNT = 20000;
const size_t KERNEL_INVALID_MAXIMUM_COUNT = 16;

// 内核记录里的进程名
const char* const KERNEL_PROCESS_NAME = "kernel";

// 内核记录里的分隔符
const char RECORD_FIELD_SEPARATOR = ',';
const char RECORD_MESSAGE_SEPARATOR = ';';

// 微秒换算成毫秒的除数
const uint64_t MICROSECONDS_PER_MILLISECOND = 1000;

// 静态空串，保证空文本的 data 不为空
const char EMPTY_TEXT[] = "";

// 取文本里第一个换行符之前的内容
Base::TextView TakeLine(Base::TextView text)
{
    Base::TextView line = text;
    for (size_t index = 0; index < text.length; ++index) {
        if (text.data[index] == '\n') {
            line.length = index;
            break;
        }
    }
    return line;
}

// 去掉文本末尾的换行符
Base::TextView WithoutTrailingNewline(Base::TextView text)
{
    Base::TextView trimmed = text;
    while (trimmed.length > 0 && (trimmed.data[trimmed.length - 1] == '\n' || trimmed.data[trimmed.length - 1] == '\r')) {
        --trimmed.length;
    }
    return trimmed;
}

// 把文本复制到 arena；失败返回 false
bool CopyTextToArena(Base::Arena& arena, Base::TextView text, Base::TextView& result)
{
    if (text.length == 0) {
        result.data = EMPTY_TEXT;
        result.length = 0;
        return true;
    }
    char* copied = static_cast<char*>(arena.Allocate(text.length, 1));
    if (copied == nullptr) {
        return false;
    }
    memcpy(copied, text.data, text.length);
    result.data = copied;
    result.length = text.length;
    return true;
}

// 判断文本里是否含有空格
bool ContainsSpace(Base::TextView text)
{
    for (size_t index = 0; index < text.length; ++index) {
        if (text.data[index] == ' ') {
            return true;
        }
    }
    return false;
}

// 解析 JSON 对象里的整数成员；成员不存在、类型不符或超出 int64 时返回 false
bool ReadIntegralValue(const Json::JsonValue& object, const char* name, int64_t& value)
{
    Json::JsonValue member;
    if (!object.FindMember(name, member)) {
        return false;
    }
    return member.GetInt64(value);
}

// 把消息拆成进程名、进程号和内容；文本复制到 arena，内存不足返回 false
bool SplitMessage(Base::Arena& arena, Base::TextView message, LogRecord& record)
{
    Base::TextView process = Base::TextView::FromCString(EMPTY_TEXT);
    int64_t processId = -1;
    Base::TextView body = message;

    const Base::TextView separator = Base::TextView::FromCString(MESSAGE_SEPARATOR);
    size_t separatorPosition = 0;
    if (message.Find(separator, separatorPosition) && separatorPosition > 0 && separatorPosition <= MAX_PROCESS_BYTES) {
        const Base::TextView candidate = message.Slice(0, separatorPosition);
        if (!ContainsSpace(candidate)) {
            process = candidate;
            body = message.Slice(separatorPosition + separator.length, message.length);
            // 进程名末尾是 "[数字]" 时取出进程号，名字去掉这一段
            if (process.length > 2 && process.data[process.length - 1] == CLOSE_BRACKET) {
                size_t openIndex = 0;
                bool openFound = false;
                for (size_t position = process.length - 1; position > 0; --position) {
                    if (process.data[position] == OPEN_BRACKET) {
                        openIndex = position;
                        openFound = true;
                        break;
                    }
                }
                if (openFound && openIndex > 0 && openIndex + 1 < process.length - 1) {
                    const Base::TextView digits = process.Slice(openIndex + 1, process.length - openIndex - 2);
                    uint64_t number = 0;
                    if (digits.ParseUint64(number) && number <= static_cast<uint64_t>(INT64_MAX)) {
                        process = process.Slice(0, openIndex);
                        processId = static_cast<int64_t>(number);
                    }
                }
            }
        }
    }

    record.processId = processId;
    if (!CopyTextToArena(arena, process, record.process)) {
        return false;
    }
    return CopyTextToArena(arena, body, record.message);
}
}

const char* SeverityName(int severity)
{
    if (severity < 0 || severity >= SEVERITY_COUNT) {
        return UNKNOWN_SEVERITY_NAME;
    }
    return SEVERITY_NAMES[severity];
}

Base::Status ParseSystemLog(Base::Arena& arena, Base::TextView replyJson, Base::Array<LogRecord>& records)
{
    Json::JsonDocument document;
    const Base::Status parseStatus = document.Parse(replyJson);
    if (!parseStatus.IsOk()) {
        return Base::Status::Fail(Base::StatusCode::UNAVAILABLE, SYSTEM_LOG_FORMAT_MESSAGE);
    }
    Json::JsonValue root = document.Root();
    Json::JsonValue logArray;
    if (root.Type() != Json::JsonType::OBJECT || !root.FindMember(LOG_ARRAY_KEY, logArray)
        || logArray.Type() != Json::JsonType::ARRAY) {
        return Base::Status::Fail(Base::StatusCode::UNAVAILABLE, SYSTEM_LOG_FORMAT_MESSAGE);
    }

    const size_t itemCount = logArray.ItemCount();
    for (size_t index = 0; index < itemCount; ++index) {
        Json::JsonValue item;
        if (!logArray.ItemAt(index, item) || item.Type() != Json::JsonType::OBJECT) {
            return Base::Status::Fail(Base::StatusCode::UNAVAILABLE, SYSTEM_LOG_FORMAT_MESSAGE);
        }
        Json::JsonValue messageValue;
        if (!item.FindMember(MESSAGE_KEY, messageValue) || messageValue.Type() != Json::JsonType::TEXT) {
            return Base::Status::Fail(Base::StatusCode::UNAVAILABLE, SYSTEM_LOG_FORMAT_MESSAGE);
        }
        Base::TextView messageText;
        if (!messageValue.GetText(messageText)) {
            return Base::Status::Fail(Base::StatusCode::UNAVAILABLE, SYSTEM_LOG_FORMAT_MESSAGE);
        }
        messageText = WithoutTrailingNewline(messageText);

        LogRecord record;
        memset(&record, 0, sizeof(record));
        record.timeMs = -1;
        record.uptimeMs = -1;
        record.severity = -1;
        record.process = Base::TextView::FromCString(EMPTY_TEXT);
        record.processId = -1;
        record.message = Base::TextView::FromCString(EMPTY_TEXT);

        int64_t priority = 0;
        if (ReadIntegralValue(item, PRIORITY_KEY, priority)) {
            record.severity = static_cast<int>(priority & 7);
        }
        int64_t timeMs = 0;
        if (ReadIntegralValue(item, TIME_KEY, timeMs)) {
            record.timeMs = timeMs;
        }
        if (!SplitMessage(arena, messageText, record)) {
            return Base::Status::Fail(Base::StatusCode::UNAVAILABLE, OUT_OF_MEMORY_MESSAGE);
        }
        const Base::Status pushStatus = records.Push(record);
        if (!pushStatus.IsOk()) {
            return Base::Status::Fail(Base::StatusCode::UNAVAILABLE, OUT_OF_MEMORY_MESSAGE);
        }
    }
    return Base::Status::Ok();
}

bool ParseKernelRecord(Base::TextView record, LogRecord& result)
{
    const Base::TextView line = TakeLine(record);
    size_t messageStart = 0;
    bool found = false;
    for (size_t index = 0; index < line.length; ++index) {
        if (line.data[index] == RECORD_MESSAGE_SEPARATOR) {
            messageStart = index;
            found = true;
            break;
        }
    }
    if (!found) {
        return false;
    }
    const Base::TextView header = line.Slice(0, messageStart);
    // message 是 ';' 之后到第一个 '\n' 之前的内容；没有 '\n' 时取到末尾
    Base::TextView message = record.Slice(messageStart + 1, record.length);
    size_t newlinePosition = 0;
    if (message.Find(Base::TextView::FromCString("\n"), newlinePosition)) {
        message.length = newlinePosition;
    }

    // 按 ',' 分割，第 1 个数是优先级，第 3 个数是微秒
    uint64_t priority = 0;
    uint64_t microseconds = 0;
    int fieldCount = 0;
    size_t fieldStart = 0;
    for (size_t index = 0; index <= header.length; ++index) {
        const bool atEnd = index == header.length;
        if (!atEnd && header.data[index] != RECORD_FIELD_SEPARATOR) {
            continue;
        }
        const Base::TextView field = header.Slice(fieldStart, index - fieldStart);
        ++fieldCount;
        if (fieldCount == 1) {
            if (!field.ParseUint64(priority)) {
                return false;
            }
        } else if (fieldCount == 3) {
            if (!field.ParseUint64(microseconds)) {
                return false;
            }
        }
        fieldStart = index + 1;
    }
    if (fieldCount < 3) {
        return false;
    }

    result.timeMs = -1;
    result.uptimeMs = static_cast<int64_t>(microseconds / MICROSECONDS_PER_MILLISECOND);
    result.severity = static_cast<int>(priority & 7);
    result.process = Base::TextView::FromCString(KERNEL_PROCESS_NAME);
    result.processId = -1;
    result.message = message;
    return true;
}

Base::Status ReadSystemLog(Base::Arena& arena, int64_t deadlineMs, int maximumLines, Base::Array<LogRecord>& records)
{
    const int timeoutMs = Tools::RemainingTimeoutMs(deadlineMs, SYSTEM_LOG_TIMEOUT_MS);
    if (timeoutMs <= 0) {
        return Base::Status::Fail(Base::StatusCode::TIMED_OUT, "deadline reached");
    }

    char arguments[ARGUMENTS_BYTES];
    const int written = snprintf(arguments, sizeof(arguments), ARGUMENTS_FORMAT, maximumLines);
    if (written < 0 || static_cast<size_t>(written) >= sizeof(arguments)) {
        return Base::Status::Fail(Base::StatusCode::INVALID_ARGUMENT, "invalid line count");
    }

    Platform::UbusClient client;
    const Base::Status connectStatus = client.Connect();
    if (!connectStatus.IsOk()) {
        return Base::Status::Fail(Base::StatusCode::UNAVAILABLE, SYSTEM_LOG_UNAVAILABLE_MESSAGE);
    }

    Base::Arena replyArena(REPLY_CHUNK_BYTES, REPLY_MAX_BYTES);
    Base::TextBuffer reply(replyArena, SYSTEM_LOG_REPLY_LIMIT);
    const Base::Status callStatus = client.Call(LOG_OBJECT_NAME, LOG_READ_METHOD, arguments, timeoutMs, reply);
    if (!callStatus.IsOk()) {
        // 连接失败、对象不存在以及其他调用失败都按服务不可用处理
        return Base::Status::Fail(Base::StatusCode::UNAVAILABLE, SYSTEM_LOG_UNAVAILABLE_MESSAGE);
    }
    return ParseSystemLog(arena, reply.View(), records);
}

Base::Status ReadKernelLog(Base::Arena& arena, Base::Array<LogRecord>& records)
{
    const int fileDescriptor = open(KERNEL_LOG_PATH, O_RDONLY | O_NONBLOCK | O_CLOEXEC);
    if (fileDescriptor < 0) {
        if (errno == EACCES || errno == EPERM) {
            return Base::Status::Fail(Base::StatusCode::PERMISSION_DENIED, KERNEL_LOG_PERMISSION_MESSAGE);
        }
        return Base::Status::Fail(Base::StatusCode::UNAVAILABLE, KERNEL_LOG_UNAVAILABLE_MESSAGE);
    }

    char buffer[KERNEL_READ_BUFFER_BYTES];
    size_t invalidCount = 0;
    for (size_t attempt = 0; attempt < KERNEL_READ_MAXIMUM_COUNT; ++attempt) {
        const ssize_t received = read(fileDescriptor, buffer, sizeof(buffer));
        if (received < 0) {
            if (errno == EAGAIN) {
                break;
            }
            if (errno == EPIPE) {
                continue;
            }
            if (errno == EINTR) {
                continue;
            }
            if (errno == EINVAL) {
                ++invalidCount;
                if (invalidCount >= KERNEL_INVALID_MAXIMUM_COUNT) {
                    break;
                }
                continue;
            }
            close(fileDescriptor);
            return Base::Status::Fail(Base::StatusCode::UNAVAILABLE, KERNEL_LOG_UNAVAILABLE_MESSAGE);
        }
        if (received == 0) {
            break;
        }
        invalidCount = 0;

        Base::TextView recordText;
        recordText.data = buffer;
        recordText.length = static_cast<size_t>(received);
        LogRecord record;
        if (!ParseKernelRecord(recordText, record)) {
            continue;
        }
        const Base::TextView messageCopy = Tools::CopyText(arena, record.message);
        if (messageCopy.data == nullptr && record.message.length > 0) {
            // arena 用完时停止，返回成功
            break;
        }
        record.message = messageCopy;
        record.process = Base::TextView::FromCString(KERNEL_PROCESS_NAME);
        const Base::Status pushStatus = records.Push(record);
        if (!pushStatus.IsOk()) {
            break;
        }
    }
    close(fileDescriptor);
    return Base::Status::Ok();
}

}
