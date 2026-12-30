// Windows 流实现：基于 Win32 HANDLE 封装标准流与管道读写。
// SPDX-License-Identifier: GPL-3.0-only
#include "Platform/Stream.h"

#include <windows.h>

namespace Platform {

namespace {

// 单次 Win32 读写最大字节数
const size_t MAX_IO_CHUNK = 0x7FFFFFFFu;

// 将 Win32 标准句柄转换为 Stream
Stream GetStandardStreamHandle(DWORD standardId)
{
    HANDLE handle = GetStdHandle(standardId);
    if (handle == nullptr || handle == INVALID_HANDLE_VALUE) {
        return INVALID_STREAM;
    }
    return reinterpret_cast<Stream>(handle);
}

}

// 获取标准输入流
Stream StandardInput()
{
    return GetStandardStreamHandle(STD_INPUT_HANDLE);
}

// 获取标准输出流
Stream StandardOutput()
{
    return GetStandardStreamHandle(STD_OUTPUT_HANDLE);
}

// 获取标准错误流
Stream StandardError()
{
    return GetStandardStreamHandle(STD_ERROR_HANDLE);
}

// 读一段；对方关闭返回 END
ReadStatus ReadStream(Stream stream, char* buffer, size_t capacity, size_t& bytesRead)
{
    bytesRead = 0;
    if (stream == INVALID_STREAM) {
        return ReadStatus::FAILED;
    }
    if (capacity == 0) {
        return ReadStatus::DATA;
    }

    size_t chunk = capacity > MAX_IO_CHUNK ? MAX_IO_CHUNK : capacity;
    DWORD readCount = 0;
    BOOL ok = ReadFile(reinterpret_cast<HANDLE>(stream), buffer, static_cast<DWORD>(chunk), &readCount, nullptr);
    if (!ok) {
        DWORD errorCode = GetLastError();
        if (errorCode == ERROR_BROKEN_PIPE || errorCode == ERROR_HANDLE_EOF) {
            return ReadStatus::END;
        }
        return ReadStatus::FAILED;
    }
    if (readCount == 0) {
        return ReadStatus::END;
    }
    bytesRead = static_cast<size_t>(readCount);
    return ReadStatus::DATA;
}

// 写完全部内容才返回 true
bool WriteStream(Stream stream, const char* data, size_t length)
{
    if (stream == INVALID_STREAM) {
        return false;
    }
    size_t totalWritten = 0;
    while (totalWritten < length) {
        size_t remaining = length - totalWritten;
        size_t chunk = remaining > MAX_IO_CHUNK ? MAX_IO_CHUNK : remaining;
        DWORD written = 0;
        if (!WriteFile(reinterpret_cast<HANDLE>(stream), data + totalWritten, static_cast<DWORD>(chunk), &written, nullptr) || written == 0) {
            return false;
        }
        totalWritten += static_cast<size_t>(written);
    }
    return true;
}

}
