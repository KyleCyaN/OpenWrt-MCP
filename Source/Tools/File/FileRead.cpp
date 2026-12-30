// file_read 工具：按偏移读取普通文件的一段内容，文本先脱敏再截取，二进制按 base64 返回。
// SPDX-License-Identifier: GPL-3.0-only

#include "Tools/ToolSupport.h"
#include "Tools/Tool.h"

#include "Base/Arena.h"
#include "Base/Status.h"
#include "Base/TextView.h"
#include "Json/JsonValue.h"
#include "Json/JsonWriter.h"
#include "Policy/PathGuard.h"
#include "Policy/Redactor.h"

#include <errno.h>
#include <stddef.h>
#include <stdint.h>
#include <string.h>
#include <sys/stat.h>
#include <sys/types.h>
#include <unistd.h>

namespace Tools::FileRead {

namespace {
// 允许的参数名
const char* const PATH_ARGUMENT = "path";
const char* const OFFSET_ARGUMENT = "offset";
const char* const LENGTH_ARGUMENT = "length";
const char* const ARGUMENT_NAMES[] = {PATH_ARGUMENT, OFFSET_ARGUMENT, LENGTH_ARGUMENT};
const size_t ARGUMENT_NAME_COUNT = sizeof(ARGUMENT_NAMES) / sizeof(ARGUMENT_NAMES[0]);

// 参数范围与默认值
const size_t PATH_ARGUMENT_MAX_BYTES = 4095;
const int64_t MIN_OFFSET = 0;
const int64_t MAX_OFFSET = 9007199254740991;
const int64_t DEFAULT_OFFSET = 0;
const int64_t MIN_LENGTH = 1;
const int64_t MAX_LENGTH = 65536;
const int64_t DEFAULT_LENGTH = 16384;

// 读取窗口的大小与窗口后面多读的字节数
const size_t WINDOW_BYTES = 1048576;
const size_t OVERRUN_BYTES = 4096;
const size_t READ_LIMIT_BYTES = WINDOW_BYTES + OVERRUN_BYTES;

// 局部内存池的块大小与总量上限
const size_t LOCAL_CHUNK_BYTES = 65536;
const size_t LOCAL_MAX_BYTES = 8388608;

// base64 的分组与编码表
const size_t BASE64_GROUP_BYTES = 3;
const size_t BASE64_OUTPUT_BYTES = 4;
const char BASE64_ALPHABET[] = "ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789+/";

// ELF 文件头的魔数
const char ELF_PREFIX[] = "\x7f" "ELF";
const size_t ELF_PREFIX_BYTES = 4;

// 私钥块的行标记
const char* const PRIVATE_KEY_BEGIN = "-----BEGIN ";
const char* const PRIVATE_KEY_END = "-----END ";
const char* const PRIVATE_KEY_MARKER = "PRIVATE KEY-----";

// 脱敏失败时使用的遮蔽文本
const char* const REDACTED_FALLBACK = "***";

// 错误说明
const char* const PATH_REQUIRED_MESSAGE = "path: required";
const char* const DEADLINE_REACHED_MESSAGE = "deadline reached";
const char* const UNSAFE_WINDOW_MESSAGE = "cannot read this part of the file safely";
const char* const BINARY_SECRET_MESSAGE = "binary data contains text that looks like a secret";
const char* const READ_FAILED_MESSAGE = "cannot read file";
const char* const OUT_OF_MEMORY_MESSAGE = "out of request memory";

// 输出字段名
const char* const KEY_PATH = "path";
const char* const KEY_SIZE_BYTES = "sizeBytes";
const char* const KEY_OFFSET = "offset";
const char* const KEY_RETURNED_BYTES = "returnedBytes";
const char* const KEY_ENCODING = "encoding";
const char* const KEY_CONTENT = "content";
const char* const KEY_REDACTED = "redacted";
const char* const KEY_TRUNCATED = "truncated";
const char* const KEY_NEXT_OFFSET = "nextOffset";

// 编码名称
const char* const ENCODING_TEXT = "text";
const char* const ENCODING_BASE64 = "base64";

// 空内容使用的静态文本，保证传给 JsonWriter 的 data 不为 nullptr
const char EMPTY_TEXT[] = "";

// 读满 maximumBytes；到文件结尾时提前结束
Base::Status ReadFully(int fileDescriptor, off_t startOffset, char* buffer, size_t maximumBytes, size_t& readBytes)
{
    readBytes = 0;
    while (readBytes < maximumBytes) {
        const ssize_t chunk = pread(fileDescriptor, buffer + readBytes, maximumBytes - readBytes,
            startOffset + static_cast<off_t>(readBytes));
        if (chunk < 0) {
            if (errno == EINTR) {
                continue;
            }
            return Base::Status::Fail(Base::StatusCode::UNAVAILABLE, READ_FAILED_MESSAGE);
        }
        if (chunk == 0) {
            break;
        }
        readBytes += static_cast<size_t>(chunk);
    }
    return Base::Status::Ok();
}

// 判断缓冲区里是否含 0 字节；含 0 当作二进制
bool ContainsNul(const char* buffer, size_t length)
{
    return length > 0 && memchr(buffer, 0, length) != nullptr;
}

// 判断缓冲区是否以 ELF 魔数开头
bool StartsWithElf(const char* buffer, size_t length)
{
    return length >= ELF_PREFIX_BYTES && memcmp(buffer, ELF_PREFIX, ELF_PREFIX_BYTES) == 0;
}

// 读取文件开头 4 字节并判断是否为 ELF 魔数
bool FileStartsWithElf(int fileDescriptor)
{
    char header[ELF_PREFIX_BYTES];
    size_t headerBytes = 0;
    while (headerBytes < ELF_PREFIX_BYTES) {
        const ssize_t chunk = pread(fileDescriptor, header + headerBytes, ELF_PREFIX_BYTES - headerBytes,
            static_cast<off_t>(headerBytes));
        if (chunk < 0) {
            if (errno == EINTR) {
                continue;
            }
            return false;
        }
        if (chunk == 0) {
            break;
        }
        headerBytes += static_cast<size_t>(chunk);
    }
    return headerBytes == ELF_PREFIX_BYTES && StartsWithElf(header, headerBytes);
}

// 判断是否位于 UTF-8 续字节上
bool IsContinuationByte(char value)
{
    return (static_cast<unsigned char>(value) & 0xC0) == 0x80;
}

// 把起点向后调整到 UTF-8 字符边界
size_t AlignStart(const char* buffer, size_t length, size_t position)
{
    size_t aligned = position;
    if (aligned > length) {
        aligned = length;
    }
    while (aligned < length && IsContinuationByte(buffer[aligned])) {
        ++aligned;
    }
    return aligned;
}

// 把终点向前调整到 UTF-8 字符边界：position 是被排除的第一个字节
size_t AlignEnd(const char* buffer, size_t length, size_t position)
{
    size_t aligned = position;
    if (aligned > length) {
        aligned = length;
    }
    while (aligned > 0 && aligned < length && IsContinuationByte(buffer[aligned])) {
        --aligned;
    }
    return aligned;
}

// 计算 base64 编码后的长度：(n + 2) / 3 * 4
size_t Base64Length(size_t inputBytes)
{
    return (inputBytes + BASE64_GROUP_BYTES - 1) / BASE64_GROUP_BYTES * BASE64_OUTPUT_BYTES;
}

// 按标准 base64 编码，带 '=' 填充
void EncodeBase64(const char* input, size_t inputBytes, char* output)
{
    size_t position = 0;
    size_t index = 0;
    while (index + BASE64_GROUP_BYTES <= inputBytes) {
        const unsigned int first = static_cast<unsigned char>(input[index]);
        const unsigned int second = static_cast<unsigned char>(input[index + 1]);
        const unsigned int third = static_cast<unsigned char>(input[index + 2]);
        output[position] = BASE64_ALPHABET[(first >> 2) & 0x3F];
        output[position + 1] = BASE64_ALPHABET[((first << 4) | (second >> 4)) & 0x3F];
        output[position + 2] = BASE64_ALPHABET[((second << 2) | (third >> 6)) & 0x3F];
        output[position + 3] = BASE64_ALPHABET[third & 0x3F];
        position += BASE64_OUTPUT_BYTES;
        index += BASE64_GROUP_BYTES;
    }
    const size_t remaining = inputBytes - index;
    if (remaining == 0) {
        return;
    }
    const unsigned int first = static_cast<unsigned char>(input[index]);
    if (remaining == 1) {
        output[position] = BASE64_ALPHABET[(first >> 2) & 0x3F];
        output[position + 1] = BASE64_ALPHABET[(first << 4) & 0x3F];
        output[position + 2] = '=';
        output[position + 3] = '=';
        return;
    }
    const unsigned int second = static_cast<unsigned char>(input[index + 1]);
    output[position] = BASE64_ALPHABET[(first >> 2) & 0x3F];
    output[position + 1] = BASE64_ALPHABET[((first << 4) | (second >> 4)) & 0x3F];
    output[position + 2] = BASE64_ALPHABET[(second << 2) & 0x3F];
    output[position + 3] = '=';
}

// 判断缓冲区从 start 开始是否以指定文本开头
bool StartsWithText(const char* buffer, size_t length, size_t start, const char* prefix)
{
    const size_t prefixLength = strlen(prefix);
    if (start > length || prefixLength > length - start) {
        return false;
    }
    return memcmp(buffer + start, prefix, prefixLength) == 0;
}

// 判断缓冲区从 start 到 end 之间是否含有指定文本
bool ContainsText(const char* buffer, size_t start, size_t end, const char* needle)
{
    const size_t needleLength = strlen(needle);
    if (start > end || needleLength > end - start) {
        return false;
    }
    for (size_t index = start; index + needleLength <= end; ++index) {
        if (memcmp(buffer + index, needle, needleLength) == 0) {
            return true;
        }
    }
    return false;
}

// 窗口里第一个换行符之后的位置：找到时写入 position 并返回 true；找不到返回 false
bool FirstNewlineEnd(const char* buffer, size_t length, size_t& position)
{
    const char* newline = static_cast<const char*>(memchr(buffer, '\n', length));
    if (newline == nullptr) {
        return false;
    }
    position = static_cast<size_t>(newline - buffer) + 1;
    return true;
}

// 从 from 开始往后读一行，返回行尾（换行符之后）；行太长或没有换行符时返回缓冲区末尾
size_t ReadLine(const char* buffer, size_t length, size_t from)
{
    size_t position = from;
    while (position < length && buffer[position] != '\n') {
        ++position;
    }
    return position < length ? position + 1 : length;
}

// 找到并返回可用的内容范围；返回 false 表示这段不能安全返回
bool DetermineUsableRange(const char* buffer, size_t readBytes, size_t blockBytes, uint64_t windowStart,
    bool hasMore, bool elf, size_t& usableStart, size_t& usableEnd, bool& privateKeyCut)
{
    usableStart = 0;
    usableEnd = hasMore ? blockBytes : readBytes;
    privateKeyCut = false;
    if (elf) {
        // ELF 文件不用换行符边界，整块都可用
        return true;
    }
    if (windowStart > 0) {
        // 窗口开头可能是被切开的密码，丢掉第一个换行符之前的内容
        size_t newlineEnd = 0;
        if (!FirstNewlineEnd(buffer, blockBytes, newlineEnd)) {
            if (hasMore) {
                // 窗口里找不到换行符，整段都不能安全返回
                return false;
            }
            // 读到了文件结尾且 blockBytes 范围内没有换行符：没有可返回的内容，不算错误
            usableStart = readBytes;
        } else {
            usableStart = newlineEnd;
        }
    }
    if (hasMore) {
        // 窗口后面还有内容：从 WINDOW_BYTES 位置开始找换行符，让跨边界的一行完整留在前一个窗口，
        // 正好是后一个窗口丢掉的那一行
        bool boundaryFound = false;
        if (readBytes > WINDOW_BYTES) {
            const char* newline = static_cast<const char*>(
                memchr(buffer + WINDOW_BYTES, '\n', readBytes - WINDOW_BYTES));
            if (newline != nullptr) {
                usableEnd = static_cast<size_t>(newline - buffer) + 1;
                boundaryFound = true;
            }
        }
        if (!boundaryFound) {
            // 多读的部分没有换行符：只保留前 blockBytes 字节里最后一个换行符之后的内容
            size_t lastNewline = blockBytes;
            while (lastNewline > 0 && buffer[lastNewline - 1] != '\n') {
                --lastNewline;
            }
            if (lastNewline == 0) {
                return false;
            }
            usableEnd = lastNewline;
        }
    }
    if (usableEnd < usableStart) {
        usableEnd = usableStart;
    }
    // 后一个窗口的开头也可能是私钥的后半段：逐行找出第一个 BEGIN 或 END 行
    if (windowStart > 0) {
        size_t position = usableStart;
        while (position < usableEnd) {
            const size_t lineEnd = ReadLine(buffer, usableEnd, position);
            const bool beginLine = StartsWithText(buffer, usableEnd, position, PRIVATE_KEY_BEGIN);
            const bool endLine = StartsWithText(buffer, usableEnd, position, PRIVATE_KEY_END);
            if (beginLine) {
                // 私钥块从这里开始，后面的行会完整包含在脱敏里
                break;
            }
            if (endLine) {
                if (ContainsText(buffer, position, lineEnd, PRIVATE_KEY_MARKER)) {
                    // 先遇到私钥的结尾行：把它之前的内容一起丢掉
                    usableStart = lineEnd;
                    privateKeyCut = true;
                }
                break;
            }
            position = lineEnd;
        }
        if (usableEnd < usableStart) {
            usableEnd = usableStart;
        }
    }
    return true;
}

// 工具处理函数：检查参数，读出窗口内容，最后写结果
Base::Status HandleFileRead(ToolContext& context, const Json::JsonValue& arguments, Json::JsonWriter& result)
{
    Tools::ToolArguments argumentReader(context.arena, arguments);
    const Base::Status allowStatus = argumentReader.AllowOnly(ARGUMENT_NAMES, ARGUMENT_NAME_COUNT);
    if (!allowStatus.IsOk()) {
        return allowStatus;
    }

    Base::TextView path = Base::TextView::FromCString("");
    const Base::Status pathStatus = argumentReader.ReadText(PATH_ARGUMENT, PATH_ARGUMENT_MAX_BYTES, path);
    if (!pathStatus.IsOk()) {
        return pathStatus;
    }
    if (path.length == 0) {
        return Base::Status::Fail(Base::StatusCode::INVALID_ARGUMENT, PATH_REQUIRED_MESSAGE);
    }

    int64_t offset = DEFAULT_OFFSET;
    const Base::Status offsetStatus = argumentReader.ReadInt64(OFFSET_ARGUMENT, MIN_OFFSET, MAX_OFFSET, offset);
    if (!offsetStatus.IsOk()) {
        return offsetStatus;
    }

    int64_t length = DEFAULT_LENGTH;
    const Base::Status lengthStatus = argumentReader.ReadInt64(LENGTH_ARGUMENT, MIN_LENGTH, MAX_LENGTH, length);
    if (!lengthStatus.IsOk()) {
        return lengthStatus;
    }

    // 调用开始时先看期限，已到期直接返回
    if (Tools::RemainingTimeoutMs(context.deadlineMs, 1000) == 0) {
        return Base::Status::Fail(Base::StatusCode::TIMED_OUT, DEADLINE_REACHED_MESSAGE);
    }

    // 打开文件：错误原样返回
    int fileDescriptor = -1;
    Base::TextView realPath = Base::TextView::FromCString("");
    const Base::Status openStatus = Policy::OpenGuardedFile(context.arena, path, fileDescriptor, realPath);
    if (!openStatus.IsOk()) {
        return openStatus;
    }

    struct stat fileStatus;
    if (fstat(fileDescriptor, &fileStatus) != 0) {
        close(fileDescriptor);
        return Base::Status::Fail(Base::StatusCode::UNAVAILABLE, READ_FAILED_MESSAGE);
    }

    // 大块内容放在局部内存池，不占用 context.arena
    Base::Arena localArena(LOCAL_CHUNK_BYTES, LOCAL_MAX_BYTES);
    char* window = static_cast<char*>(localArena.Allocate(READ_LIMIT_BYTES, 1));
    if (window == nullptr) {
        close(fileDescriptor);
        return Base::Status::Fail(Base::StatusCode::UNAVAILABLE, OUT_OF_MEMORY_MESSAGE);
    }

    const int64_t statSizeSigned = static_cast<int64_t>(fileStatus.st_size);
    const uint64_t statSize = statSizeSigned > 0 ? static_cast<uint64_t>(statSizeSigned) : 0;
    const uint64_t requestedOffset = static_cast<uint64_t>(offset);
    const uint64_t requestedLength = static_cast<uint64_t>(length);
    // stat 大小为 0 的 /proc 文件在偏移超过一个窗口后也要按窗口读取，否则 nextOffset 会原地踏步
    const bool useWindows = statSize > WINDOW_BYTES || (statSize == 0 && requestedOffset >= WINDOW_BYTES);

    // 窗口起点：不分窗口时从 0 开始；不分窗口且 offset 超过文件大小时取文件末尾；
    // 否则取 offset 所在的 1048576 字节块开头
    uint64_t windowStart = 0;
    if (useWindows) {
        if (statSize > 0 && requestedOffset >= statSize) {
            // 偏移超过文件大小：没有内容可读，读出 0 字节，按空结果处理
            windowStart = statSize;
        } else {
            windowStart = requestedOffset / WINDOW_BYTES * WINDOW_BYTES;
        }
    }

    // 不分窗口时总是读取；stat 大小为 0 的文件总是读取；大文件在 offset 在文件内时读取
    size_t readBytes = 0;
    const bool shouldRead = !useWindows || statSize == 0 || requestedOffset < statSize;
    if (shouldRead) {
        if (windowStart > static_cast<uint64_t>(INT64_MAX)) {
            close(fileDescriptor);
            return Base::Status::Fail(Base::StatusCode::INVALID_ARGUMENT, UNSAFE_WINDOW_MESSAGE);
        }
        const Base::Status readStatus
            = ReadFully(fileDescriptor, static_cast<off_t>(windowStart), window, READ_LIMIT_BYTES, readBytes);
        if (!readStatus.IsOk()) {
            close(fileDescriptor);
            return readStatus;
        }
    }

    const size_t blockBytes = readBytes < WINDOW_BYTES ? readBytes : WINDOW_BYTES;
    // 读满 READ_LIMIT_BYTES 说明后面还有内容；读到文件结尾时 readBytes 的全部都属于这个窗口
    const bool hasMore = readBytes == READ_LIMIT_BYTES;
    const uint64_t nextWindowStart = windowStart + WINDOW_BYTES;

    // 判断二进制：读到的内容里含 0 字节就是二进制
    const bool binary = ContainsNul(window, readBytes);
    bool elf = false;
    if (binary) {
        elf = StartsWithElf(window, readBytes);
        if (!elf && windowStart > 0) {
            elf = FileStartsWithElf(fileDescriptor);
        }
    }

    size_t usableStart = 0;
    size_t usableEnd = 0;
    bool privateKeyCut = false;
    if (readBytes > 0) {
        if (!DetermineUsableRange(window, readBytes, blockBytes, windowStart, hasMore, elf, usableStart, usableEnd,
                privateKeyCut)) {
            close(fileDescriptor);
            return Base::Status::Fail(Base::StatusCode::INVALID_ARGUMENT, UNSAFE_WINDOW_MESSAGE);
        }
    }

    // 只对可用部分做脱敏，之后的位置都是脱敏结果里的位置
    Base::TextView slice;
    slice.data = window + usableStart;
    slice.length = usableEnd - usableStart;
    Base::TextView redacted;
    const Base::Status redactStatus = Policy::RedactText(localArena, slice, redacted);
    if (!redactStatus.IsOk()) {
        // 脱敏失败时更保守：整段换成遮蔽文本
        redacted = Base::TextView::FromCString(REDACTED_FALLBACK);
    }
    const size_t redactedLength = redacted.length;
    const bool redactedChanged = privateKeyCut || redactedLength != slice.length
        || (slice.length > 0 && memcmp(redacted.data, slice.data, slice.length) != 0);

    if (binary && !elf && redactedChanged) {
        close(fileDescriptor);
        return Base::Status::Fail(Base::StatusCode::PERMISSION_DENIED, BINARY_SECRET_MESSAGE);
    }

    const uint64_t baseOffset = windowStart + static_cast<uint64_t>(usableStart);
    size_t position = 0;
    if (requestedOffset > baseOffset) {
        const uint64_t relative = requestedOffset - baseOffset;
        position = relative > redactedLength ? redactedLength : static_cast<size_t>(relative);
    }
    if (!binary) {
        // 文本：起点调整到 UTF-8 字符边界
        position = AlignStart(redacted.data, redactedLength, position);
    }
    // 偏移超过文件大小时没有内容可读，offset 原样回报请求的 offset
    const uint64_t reportedOffset = shouldRead ? baseOffset + static_cast<uint64_t>(position) : requestedOffset;
    const uint64_t wantedEnd = static_cast<uint64_t>(position) + requestedLength;
    size_t end = wantedEnd > redactedLength ? redactedLength : static_cast<size_t>(wantedEnd);
    if (!binary) {
        end = AlignEnd(redacted.data, redactedLength, end);
        if (end <= position && position < redactedLength) {
            // 至少返回一个完整字符，避免原地踏步
            end = position + 1;
            while (end < redactedLength && IsContinuationByte(redacted.data[end])) {
                ++end;
            }
        }
    }
    if (end < position) {
        end = position;
    }

    // 剩余内容和下一次的 offset
    bool truncated = false;
    uint64_t nextOffset = nextWindowStart;
    if (end < redactedLength) {
        truncated = true;
        nextOffset = baseOffset + static_cast<uint64_t>(end);
        if (nextOffset >= nextWindowStart) {
            // 下一次会落到下一个窗口：本窗口剩下的内容不超过一个最大长度时一起返回，
            // 否则只再取 65536 字节并对齐到字符边界
            const size_t remaining = redactedLength - end;
            if (remaining <= MAX_LENGTH) {
                end = redactedLength;
            } else {
                end = end + static_cast<size_t>(MAX_LENGTH);
                if (!binary) {
                    end = AlignEnd(redacted.data, redactedLength, end);
                }
            }
            truncated = hasMore || end < redactedLength;
            nextOffset = nextWindowStart;
        }
    } else {
        truncated = hasMore;
        nextOffset = nextWindowStart;
    }

    const size_t returnedBytes = end - position;
    const char* contentText = EMPTY_TEXT;
    size_t contentBytes = 0;
    const char* encodingName = ENCODING_TEXT;
    if (binary) {
        char* encoded = static_cast<char*>(localArena.Allocate(Base64Length(returnedBytes), 1));
        if (encoded == nullptr) {
            close(fileDescriptor);
            return Base::Status::Fail(Base::StatusCode::UNAVAILABLE, OUT_OF_MEMORY_MESSAGE);
        }
        if (returnedBytes > 0) {
            EncodeBase64(redacted.data + position, returnedBytes, encoded);
        }
        contentText = encoded;
        contentBytes = Base64Length(returnedBytes);
        encodingName = ENCODING_BASE64;
    } else if (returnedBytes > 0) {
        contentText = redacted.data + position;
        contentBytes = returnedBytes;
    }
    close(fileDescriptor);

    uint64_t sizeBytes = statSize;
    if (statSize == 0 && readBytes > 0) {
        sizeBytes = static_cast<uint64_t>(readBytes);
    }

    result.BeginObject();
    result.Key(KEY_PATH);
    result.Text(realPath);
    result.Key(KEY_SIZE_BYTES);
    result.Uint64(sizeBytes);
    result.Key(KEY_OFFSET);
    result.Uint64(reportedOffset);
    result.Key(KEY_RETURNED_BYTES);
    result.Uint64(static_cast<uint64_t>(returnedBytes));
    result.Key(KEY_ENCODING);
    result.Text(Base::TextView::FromCString(encodingName));
    result.Key(KEY_CONTENT);
    Base::TextView contentView;
    contentView.data = contentText;
    contentView.length = contentBytes;
    result.Text(contentView);
    result.Key(KEY_REDACTED);
    result.Bool(redactedChanged);
    result.Key(KEY_TRUNCATED);
    result.Bool(truncated);
    if (truncated) {
        result.Key(KEY_NEXT_OFFSET);
        result.Uint64(nextOffset);
    }
    Tools::WriteDataNotice(result);
    result.EndObject();
    return Base::Status::Ok();
}
}

extern const ToolSpec SPEC;
const ToolSpec SPEC = {
    "file_read",
    "Read a file",
    "Read part of a regular file as text, or base64 for binary data. Passwords and keys are masked before the offset is applied. Private keys, password files and this server's own configuration cannot be read.",
    "{\"type\":\"object\",\"additionalProperties\":false,\"properties\":{\"path\":{\"type\":\"string\",\"description\":\"Path of the file to read\"},\"offset\":{\"type\":\"integer\",\"minimum\":0,\"maximum\":9007199254740991,\"default\":0,\"description\":\"Byte offset to start reading from\"},\"length\":{\"type\":\"integer\",\"minimum\":1,\"maximum\":65536,\"default\":16384,\"description\":\"Maximum number of bytes to return\"}},\"required\":[\"path\"]}",
    RiskLevel::READ_ONLY,
    nullptr,
    &HandleFileRead,
};

}
