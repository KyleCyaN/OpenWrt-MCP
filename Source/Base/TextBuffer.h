// 文本缓冲：在 Arena 上追加式构造文本，容量按倍数增长，超过上限时截断。
// SPDX-License-Identifier: GPL-3.0-only
#pragma once

#include "Base/Arena.h"
#include "Base/Status.h"
#include "Base/TextView.h"

#include <stddef.h>
#include <stdint.h>

namespace Base {

class TextBuffer {
public:
    // maxBytes 是内容上限，不含结尾的 0，内存总是多留 1 字节
    TextBuffer(Arena& requestArena, size_t maxBytes);

    TextBuffer(const TextBuffer&) = delete;
    TextBuffer& operator=(const TextBuffer&) = delete;

    // 追加文本；超出上限时截断并返回 TOO_LARGE
    [[nodiscard]] Status Append(TextView newText);

    // 追加十进制有符号整数，要么完整写入要么不写
    [[nodiscard]] Status AppendInt64(int64_t value);

    // 追加十进制无符号整数，要么完整写入要么不写
    [[nodiscard]] Status AppendUint64(uint64_t value);

    // 当前内容视图，不包含结尾的 0
    TextView View() const;

    // 取以 0 结尾的内容；内容含有 0 字节时返回 INVALID_ARGUMENT
    [[nodiscard]] Status ToCString(const char*& text);

    // 是否已因超出上限或内存不足被截断
    bool IsTruncated() const;

private:
    // 保证容量不小于 neededLength（含结尾的 0），内存不足返回 false
    bool EnsureCapacity(size_t neededLength);

    Arena* arena;
    char* buffer;
    size_t length;
    size_t capacity;
    size_t maxLength;
    bool truncated;
};

}
