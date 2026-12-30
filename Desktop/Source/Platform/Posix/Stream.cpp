// Posix 流实现：基于文件描述符封装标准流与管道读写。
// SPDX-License-Identifier: GPL-3.0-only
#include "Platform/Stream.h"

#include <errno.h>
#include <signal.h>
#include <unistd.h>

namespace Platform {

namespace {

// 忽略 SIGPIPE 信号，避免写入已关闭管道时进程被终止
void EnsureSigpipeIgnored()
{
    static bool initialized = false;
    if (!initialized) {
        signal(SIGPIPE, SIG_IGN);
        initialized = true;
    }
}

}

// 获取标准输入流
Stream StandardInput()
{
    return static_cast<Stream>(STDIN_FILENO);
}

// 获取标准输出流
Stream StandardOutput()
{
    return static_cast<Stream>(STDOUT_FILENO);
}

// 获取标准错误流
Stream StandardError()
{
    return static_cast<Stream>(STDERR_FILENO);
}

// 读一段；对方关闭返回 END
ReadStatus ReadStream(Stream stream, char* buffer, size_t capacity, size_t& bytesRead)
{
    bytesRead = 0;
    if (stream < 0) {
        return ReadStatus::FAILED;
    }
    if (capacity == 0) {
        return ReadStatus::DATA;
    }

    for (;;) {
        ssize_t result = read(static_cast<int>(stream), buffer, capacity);
        if (result < 0) {
            if (errno == EINTR) {
                continue;
            }
            return ReadStatus::FAILED;
        }
        if (result == 0) {
            return ReadStatus::END;
        }
        bytesRead = static_cast<size_t>(result);
        return ReadStatus::DATA;
    }
}

// 写完全部内容才返回 true
bool WriteStream(Stream stream, const char* data, size_t length)
{
    if (stream < 0) {
        return false;
    }
    EnsureSigpipeIgnored();

    size_t totalWritten = 0;
    while (totalWritten < length) {
        ssize_t result = write(static_cast<int>(stream), data + totalWritten, length - totalWritten);
        if (result < 0) {
            if (errno == EINTR) {
                continue;
            }
            return false;
        }
        if (result == 0) {
            return false;
        }
        totalWritten += static_cast<size_t>(result);
    }
    return true;
}

}
