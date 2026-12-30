// 按行读取器实现：增量搜索换行符并在缓冲满时按需搬移或扩容。
// SPDX-License-Identifier: GPL-3.0-only
#include "Platform/LineReader.h"

#include <stdlib.h>
#include <string.h>

namespace Platform {

namespace {

// 按行读取器初始缓冲区大小（4 KiB）
const size_t INITIAL_BUFFER_BYTES = 4096;

}

// 构造按行读取器
LineReader::LineReader(Stream stream, size_t maxLineBytes)
{
    readStream = stream;
    maxBytes = maxLineBytes;
    buffer = nullptr;
    capacity = 0;
    startOffset = 0;
    endOffset = 0;
    searchOffset = 0;
    tooLong = false;
    reachedEnd = false;
}

// 析构按行读取器
LineReader::~LineReader()
{
    free(buffer);
    buffer = nullptr;
}

// 读下一行，line 到下次调用前有效；最后一行没有换行也算一行
ReadResult LineReader::ReadLine(Base::TextView& line)
{
    line = Base::TextView{nullptr, 0};
    if (tooLong) {
        return ReadResult::TOO_LONG;
    }

    for (;;) {
        for (size_t index = searchOffset; index < endOffset; ++index) {
            if (buffer[index] == '\n') {
                size_t lineLength = index - startOffset;
                if (lineLength > 0 && buffer[index - 1] == '\r') {
                    --lineLength;
                }
                if (lineLength > maxBytes) {
                    tooLong = true;
                    return ReadResult::TOO_LONG;
                }
                line = Base::TextView{buffer + startOffset, lineLength};
                startOffset = index + 1;
                searchOffset = startOffset;
                return ReadResult::LINE;
            }
        }
        searchOffset = endOffset;

        if (reachedEnd) {
            if (endOffset > startOffset) {
                size_t lineLength = endOffset - startOffset;
                if (lineLength > maxBytes) {
                    tooLong = true;
                    return ReadResult::TOO_LONG;
                }
                line = Base::TextView{buffer + startOffset, lineLength};
                startOffset = endOffset;
                searchOffset = endOffset;
                return ReadResult::LINE;
            }
            return ReadResult::END;
        }

        // 未找到换行，且当前未消费字节已超过最大行长（多留 1 字节给可能的 \r）
        if (endOffset - startOffset > maxBytes + 1) {
            tooLong = true;
            return ReadResult::TOO_LONG;
        }

        if (endOffset == capacity) {
            if (startOffset > 0) {
                size_t remaining = endOffset - startOffset;
                memmove(buffer, buffer + startOffset, remaining);
                endOffset = remaining;
                searchOffset -= startOffset;
                startOffset = 0;
            } else {
                size_t maxCapacity = maxBytes + 2;
                if (capacity >= maxCapacity) {
                    tooLong = true;
                    return ReadResult::TOO_LONG;
                }
                size_t newCapacity = capacity == 0 ? INITIAL_BUFFER_BYTES : capacity * 2;
                if (newCapacity > maxCapacity) {
                    newCapacity = maxCapacity;
                }
                if (newCapacity < 64 && maxCapacity >= 64) {
                    newCapacity = 64;
                }
                char* newBuffer = static_cast<char*>(realloc(buffer, newCapacity));
                if (newBuffer == nullptr) {
                    return ReadResult::FAILED;
                }
                buffer = newBuffer;
                capacity = newCapacity;
            }
        }

        size_t bytesRead = 0;
        ReadStatus status = ReadStream(readStream, buffer + endOffset, capacity - endOffset, bytesRead);
        if (status == ReadStatus::FAILED) {
            return ReadResult::FAILED;
        }
        if (status == ReadStatus::END || bytesRead == 0) {
            reachedEnd = true;
            continue;
        }
        endOffset += bytesRead;
    }
}

}
