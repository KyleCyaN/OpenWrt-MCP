// 文本缓冲实现：在 Arena 上按倍数扩容，超过上限时截断。
// SPDX-License-Identifier: GPL-3.0-only

#include "Base/TextBuffer.h"

#include <string.h>

namespace Base {

namespace {
// 没有内容时返回的空文本
const char* const EMPTY_TEXT = "";

// 初始容量（含结尾的 0）
const size_t INITIAL_CAPACITY = 256;

// 截断原因的英文说明
const char* const OUTPUT_TOO_LARGE_MESSAGE = "output too large";
const char* const OUT_OF_REQUEST_MEMORY_MESSAGE = "out of request memory";
const char* const TEXT_CONTAINS_NUL_MESSAGE = "text contains NUL";

// 一个 64 位整数的十进制文本最多 20 个字符，含减号
const size_t MAX_INTEGER_TEXT = 20;

// 从低位到高位写入 text 的末尾，返回数字文本；negative 为 true 时前面加减号
TextView FormatInteger(uint64_t magnitude, bool negative, char (&text)[MAX_INTEGER_TEXT])
{
    size_t start = MAX_INTEGER_TEXT;
    do {
        --start;
        text[start] = static_cast<char>('0' + static_cast<int>(magnitude % 10));
        magnitude /= 10;
    } while (magnitude != 0);
    if (negative) {
        --start;
        text[start] = '-';
    }
    TextView number;
    number.data = text + start;
    number.length = MAX_INTEGER_TEXT - start;
    return number;
}
}

TextBuffer::TextBuffer(Arena& requestArena, size_t maxBytes)
{
    arena = &requestArena;
    buffer = nullptr;
    length = 0;
    capacity = 0;
    // 无符号上限要留出结尾的 0，否则无法追加任何内容
    maxLength = maxBytes == SIZE_MAX ? SIZE_MAX - 1 : maxBytes;
    truncated = false;
}

bool TextBuffer::EnsureCapacity(size_t neededLength)
{
    if (neededLength <= capacity) {
        return true;
    }
    // maxLength 最大为 SIZE_MAX - 1，加 1 不会溢出
    size_t limit = maxLength + 1;
    if (neededLength > limit) {
        return false;
    }
    // 从 256 开始翻倍，直到够用，不超过上限
    size_t newCapacity = capacity < INITIAL_CAPACITY ? INITIAL_CAPACITY : capacity;
    while (newCapacity < neededLength) {
        newCapacity = newCapacity > limit / 2 ? limit : newCapacity * 2;
    }
    if (newCapacity > limit) {
        newCapacity = limit;
    }
    char* newBuffer = static_cast<char*>(arena->Allocate(newCapacity, 1));
    if (newBuffer == nullptr) {
        return false;
    }
    if (length > 0) {
        memcpy(newBuffer, buffer, length);
    }
    buffer = newBuffer;
    capacity = newCapacity;
    return true;
}

Status TextBuffer::Append(TextView newText)
{
    if (truncated) {
        return Status::Fail(StatusCode::TOO_LARGE, OUTPUT_TOO_LARGE_MESSAGE);
    }
    if (newText.length == 0) {
        return Status::Ok();
    }
    size_t remaining = maxLength - length;
    bool fits = newText.length <= remaining;
    size_t writable = fits ? newText.length : remaining;
    if (writable > 0) {
        // length + writable 不超过 maxLength，再加结尾的 0 不会溢出
        if (!EnsureCapacity(length + writable + 1)) {
            truncated = true;
            return Status::Fail(StatusCode::UNAVAILABLE, OUT_OF_REQUEST_MEMORY_MESSAGE);
        }
        // newText 可能指向本缓冲：旧内存在 Arena 重置前一直有效，且与写入位置不重叠
        memcpy(buffer + length, newText.data, writable);
        length += writable;
        buffer[length] = '\0';
    }
    if (!fits) {
        truncated = true;
        return Status::Fail(StatusCode::TOO_LARGE, OUTPUT_TOO_LARGE_MESSAGE);
    }
    return Status::Ok();
}

Status TextBuffer::AppendUint64(uint64_t value)
{
    char text[MAX_INTEGER_TEXT];
    TextView number = FormatInteger(value, false, text);
    // 放不下时完全不写
    if (truncated || number.length > maxLength - length) {
        truncated = true;
        return Status::Fail(StatusCode::TOO_LARGE, OUTPUT_TOO_LARGE_MESSAGE);
    }
    return Append(number);
}

Status TextBuffer::AppendInt64(int64_t value)
{
    // 先转成无符号数再取相反数，INT64_MIN 也正确
    uint64_t magnitude = value < 0
        ? static_cast<uint64_t>(0) - static_cast<uint64_t>(value)
        : static_cast<uint64_t>(value);
    char text[MAX_INTEGER_TEXT];
    TextView number = FormatInteger(magnitude, value < 0, text);
    // 放不下时完全不写
    if (truncated || number.length > maxLength - length) {
        truncated = true;
        return Status::Fail(StatusCode::TOO_LARGE, OUTPUT_TOO_LARGE_MESSAGE);
    }
    return Append(number);
}

TextView TextBuffer::View() const
{
    TextView view;
    if (length == 0 || buffer == nullptr) {
        view.data = EMPTY_TEXT;
        view.length = 0;
        return view;
    }
    view.data = buffer;
    view.length = length;
    return view;
}

Status TextBuffer::ToCString(const char*& text)
{
    if (length == 0) {
        text = EMPTY_TEXT;
        return Status::Ok();
    }
    if (memchr(buffer, '\0', length) != nullptr) {
        return Status::Fail(StatusCode::INVALID_ARGUMENT, TEXT_CONTAINS_NUL_MESSAGE);
    }
    // 每次追加都已写入结尾的 0
    text = buffer;
    return Status::Ok();
}

bool TextBuffer::IsTruncated() const
{
    return truncated;
}

}
