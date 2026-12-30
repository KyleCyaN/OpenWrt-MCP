// 文本视图实现：所有操作只在 length 范围内访问 data。
// SPDX-License-Identifier: GPL-3.0-only

#include "Base/TextView.h"

#include <string.h>

namespace Base {

namespace {
// 把 ASCII 大写字母折叠成小写字母，其余字节不变
char FoldAsciiCase(char value)
{
    if (value >= 'A' && value <= 'Z') {
        return static_cast<char>(value - 'A' + 'a');
    }
    return value;
}

// 判断是否为 Trim 需要去掉的空白字符
bool IsTrimSpace(char value)
{
    return value == ' ' || value == '\t' || value == '\r' || value == '\n';
}

// 按十进制累加数字，溢出时返回 false 且不改 output
bool AccumulateDecimal(TextView text, size_t start, uint64_t& output)
{
    uint64_t result = 0;
    for (size_t index = start; index < text.length; ++index) {
        char character = text.data[index];
        if (character < '0' || character > '9') {
            return false;
        }
        uint64_t digit = static_cast<uint64_t>(character - '0');
        if (result > (UINT64_MAX - digit) / 10) {
            return false;
        }
        result = result * 10 + digit;
    }
    output = result;
    return true;
}
}

TextView TextView::FromCString(const char* text)
{
    TextView view;
    if (text == nullptr) {
        view.data = nullptr;
        view.length = 0;
        return view;
    }
    view.data = text;
    view.length = strlen(text);
    return view;
}

bool TextView::Equals(TextView other) const
{
    if (length != other.length) {
        return false;
    }
    if (length == 0) {
        return true;
    }
    if (data == nullptr || other.data == nullptr) {
        return false;
    }
    return memcmp(data, other.data, length) == 0;
}

bool TextView::EqualsIgnoreCase(TextView other) const
{
    if (length != other.length) {
        return false;
    }
    if (length == 0) {
        return true;
    }
    if (data == nullptr || other.data == nullptr) {
        return false;
    }
    for (size_t index = 0; index < length; ++index) {
        if (FoldAsciiCase(data[index]) != FoldAsciiCase(other.data[index])) {
            return false;
        }
    }
    return true;
}

bool TextView::StartsWith(TextView prefix) const
{
    if (prefix.length > length) {
        return false;
    }
    if (prefix.length == 0) {
        return true;
    }
    return memcmp(data, prefix.data, prefix.length) == 0;
}

bool TextView::EndsWith(TextView suffix) const
{
    if (suffix.length > length) {
        return false;
    }
    if (suffix.length == 0) {
        return true;
    }
    return memcmp(data + (length - suffix.length), suffix.data, suffix.length) == 0;
}

bool TextView::Find(TextView needle, size_t& position) const
{
    if (needle.length == 0) {
        position = 0;
        return true;
    }
    if (needle.length > length || data == nullptr || needle.data == nullptr) {
        return false;
    }
    // 只需检查到剩余长度刚好容纳 needle 的位置
    size_t lastStart = length - needle.length;
    for (size_t start = 0; start <= lastStart; ++start) {
        if (memcmp(data + start, needle.data, needle.length) == 0) {
            position = start;
            return true;
        }
    }
    return false;
}

TextView TextView::Slice(size_t start, size_t count) const
{
    size_t actualStart = start < length ? start : length;
    size_t remaining = length - actualStart;
    TextView view;
    view.data = data == nullptr ? nullptr : data + actualStart;
    view.length = count < remaining ? count : remaining;
    return view;
}

TextView TextView::Trim() const
{
    size_t start = 0;
    size_t end = length;
    while (start < end && IsTrimSpace(data[start])) {
        ++start;
    }
    while (end > start && IsTrimSpace(data[end - 1])) {
        --end;
    }
    TextView view;
    view.data = data == nullptr ? nullptr : data + start;
    view.length = end - start;
    return view;
}

bool TextView::ParseUint64(uint64_t& value) const
{
    if (length == 0 || data == nullptr) {
        return false;
    }
    return AccumulateDecimal(*this, 0, value);
}

bool TextView::ParseInt64(int64_t& value) const
{
    if (length == 0 || data == nullptr) {
        return false;
    }
    bool negative = data[0] == '-';
    size_t digitStart = negative ? 1 : 0;
    if (digitStart >= length) {
        return false;
    }
    uint64_t magnitude = 0;
    if (!AccumulateDecimal(*this, digitStart, magnitude)) {
        return false;
    }
    if (negative) {
        // 负数的绝对值上限比正数多 1
        if (magnitude > static_cast<uint64_t>(INT64_MAX) + 1) {
            return false;
        }
        if (magnitude == static_cast<uint64_t>(INT64_MAX) + 1) {
            value = INT64_MIN;
        } else {
            value = -static_cast<int64_t>(magnitude);
        }
        return true;
    }
    if (magnitude > static_cast<uint64_t>(INT64_MAX)) {
        return false;
    }
    value = static_cast<int64_t>(magnitude);
    return true;
}

}
