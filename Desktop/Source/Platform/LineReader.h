// 按行读取器：从跨平台流按行读取文本，自动去除行尾换行与回车。
// SPDX-License-Identifier: GPL-3.0-only
#pragma once

#include "Base/TextView.h"
#include "Platform/Stream.h"

#include <stddef.h>

namespace Platform {

// 读一行的结果
enum class ReadResult { LINE, END, TOO_LONG, FAILED };

// 按行读流：行尾的 \n 和它前面的 \r 不算内容；缓冲用 malloc，按需要增长，最多 maxLineBytes
class LineReader {
public:
    // 构造按行读取器
    LineReader(Stream stream, size_t maxLineBytes);
    // 析构按行读取器
    ~LineReader();
    LineReader(const LineReader&) = delete;
    LineReader& operator=(const LineReader&) = delete;

    // 读下一行，line 到下次调用前有效；最后一行没有换行也算一行
    ReadResult ReadLine(Base::TextView& line);

private:
    Stream readStream;
    size_t maxBytes;
    char* buffer;
    size_t capacity;
    size_t startOffset;
    size_t endOffset;
    size_t searchOffset;
    bool tooLong;
    bool reachedEnd;
};

}
