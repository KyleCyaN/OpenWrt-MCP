// 标准输入输出服务实现：按行切分输入，每行交给处理者并写出响应，不使用线程。
// SPDX-License-Identifier: GPL-3.0-only

#include "Transport/Stdio/StdioServer.h"

#include "Base/Arena.h"
#include "Base/Status.h"
#include "Base/TextBuffer.h"
#include "Base/TextView.h"

#include <errno.h>
#include <poll.h>
#include <stddef.h>
#include <stdint.h>
#include <string.h>
#include <sys/types.h>
#include <unistd.h>

namespace Transport {

namespace {
// 每行请求用的内存池参数
const size_t LINE_ARENA_CHUNK_BYTES = 16384;
const size_t LINE_ARENA_MAX_BYTES = 8388608;

// 响应输出的上限
const size_t MAX_OUTPUT_BYTES = 2097152;

// 读取错误的返回码
const int EXIT_READ_FAILURE = 74;

// 内部错误的 HTTP 状态码
const int STATUS_INTERNAL_ERROR = 500;

// 各类错误的响应文本
const char* const TOO_LARGE_RESPONSE = "{\"jsonrpc\":\"2.0\",\"error\":{\"code\":-32600,\"message\":\"Message too large\"}}";
const char* const INTERNAL_ERROR_RESPONSE = "{\"jsonrpc\":\"2.0\",\"error\":{\"code\":-32603,\"message\":\"Internal error\"}}";

// 由常量文本构造视图的简写
Base::TextView View(const char* text)
{
    return Base::TextView::FromCString(text);
}

// 读取描述符：遇到 EINTR 重试，EAGAIN 时用 poll 等待可读。
// 返回 true 表示读到了数据；返回 false 表示输入结束或读取失败，由 errorCode 区分
bool ReadInput(int fd, char* buffer, size_t capacity, size_t& readBytes, int& errorCode)
{
    readBytes = 0;
    errorCode = 0;
    for (;;) {
        ssize_t result = read(fd, buffer, capacity);
        if (result > 0) {
            readBytes = static_cast<size_t>(result);
            return true;
        }
        if (result == 0) {
            // 输入结束
            return false;
        }
        if (errno == EINTR) {
            continue;
        }
        if (errno != EAGAIN && errno != EWOULDBLOCK) {
            errorCode = EXIT_READ_FAILURE;
            return false;
        }
        // 暂时没有数据，等待描述符可读
        struct pollfd descriptor;
        descriptor.fd = fd;
        descriptor.events = POLLIN;
        descriptor.revents = 0;
        int ready = poll(&descriptor, 1, -1);
        if (ready < 0 && errno != EINTR) {
            errorCode = EXIT_READ_FAILURE;
            return false;
        }
    }
}

// 把全部字节写到描述符：遇到 EINTR 重试，EAGAIN 时用 poll 等待可写。
// 返回 false 表示写入失败，包括对端已关闭（EPIPE）
bool WriteAll(int fd, const char* data, size_t length)
{
    size_t writtenBytes = 0;
    while (writtenBytes < length) {
        ssize_t result = write(fd, data + writtenBytes, length - writtenBytes);
        if (result > 0) {
            writtenBytes += static_cast<size_t>(result);
            continue;
        }
        if (result < 0 && errno == EINTR) {
            continue;
        }
        if (result < 0 && (errno == EAGAIN || errno == EWOULDBLOCK)) {
            struct pollfd descriptor;
            descriptor.fd = fd;
            descriptor.events = POLLOUT;
            descriptor.revents = 0;
            int ready = poll(&descriptor, 1, -1);
            if (ready < 0 && errno != EINTR) {
                return false;
            }
            continue;
        }
        return false;
    }
    return true;
}
}

StdioServer::StdioServer(int inputDescriptor, int outputDescriptor, MessageHandler& messageHandler)
    : inputFd(inputDescriptor)
    , outputFd(outputDescriptor)
    , handler(messageHandler)
    , lineBuffer(nullptr)
{
    // 多出的 1 字节用来在一行正好等于上限时读到后面的换行符
    lineBuffer = new char[MAX_LINE_BYTES + 1];
}

StdioServer::~StdioServer()
{
    delete[] lineBuffer;
}

int StdioServer::Run()
{
    // 缓冲区开头是尚未处理完的行
    size_t usedBytes = 0;
    // 是否正在丢弃超长行的剩余部分
    bool discarding = false;

    for (;;) {
        // 先在缓冲区里处理已有的完整行
        size_t consumeBytes = 0;
        for (;;) {
            const char* newline = static_cast<const char*>(memchr(lineBuffer + consumeBytes, '\n', usedBytes - consumeBytes));
            if (newline == nullptr) {
                break;
            }
            const size_t lineStart = consumeBytes;
            const size_t lineEnd = static_cast<size_t>(newline - lineBuffer);
            consumeBytes = lineEnd + 1;
            if (discarding) {
                // 超长行的剩余部分到这里结束，输出错误后继续处理后面的行
                discarding = false;
                if (!WriteLine(View(TOO_LARGE_RESPONSE))) {
                    return 0;
                }
                continue;
            }
            // 行尾的回车符也计入长度；超长行在缓冲区满时处理，这里的行都不超过上限
            // 行尾的一个回车符去掉，只有空白或什么都没有的行忽略
            size_t lineLength = lineEnd - lineStart;
            if (lineLength > 0 && lineBuffer[lineEnd - 1] == '\r') {
                --lineLength;
            }
            Base::TextView line;
            line.data = lineBuffer + lineStart;
            line.length = lineLength;
            if (line.Trim().length == 0) {
                continue;
            }
            if (!HandleLine(line)) {
                // 写入失败表示对方已离开
                return 0;
            }
        }
        size_t remainingBytes = usedBytes - consumeBytes;
        if (remainingBytes > 0 && consumeBytes > 0) {
            memmove(lineBuffer, lineBuffer + consumeBytes, remainingBytes);
        }
        usedBytes = remainingBytes;

        // 缓冲区已满：剩下的字节是超长行的开头，丢弃到下一个换行符为止
        if (usedBytes > MAX_LINE_BYTES) {
            discarding = true;
            usedBytes = 0;
        }

        // 读取更多数据；缓冲区已满时最多只读 1 字节，刚好能读到换行符
        size_t readBytes = 0;
        int errorCode = 0;
        if (!ReadInput(inputFd, lineBuffer + usedBytes, (MAX_LINE_BYTES + 1) - usedBytes, readBytes, errorCode)) {
            if (errorCode != 0) {
                return errorCode;
            }
            // 输入结束：没有换行符的最后一行照常处理，正在丢弃的超长行输出错误
            if (discarding) {
                if (!WriteLine(View(TOO_LARGE_RESPONSE))) {
                    return 0;
                }
            } else if (usedBytes > 0) {
                size_t lineLength = usedBytes;
                if (lineLength > 0 && lineBuffer[lineLength - 1] == '\r') {
                    --lineLength;
                }
                Base::TextView line;
                line.data = lineBuffer;
                line.length = lineLength;
                if (line.Trim().length > 0) {
                    (void)HandleLine(line);
                }
            }
            return 0;
        }
        usedBytes += readBytes;
    }
}

bool StdioServer::HandleLine(Base::TextView line)
{
    Base::Arena arena(LINE_ARENA_CHUNK_BYTES, LINE_ARENA_MAX_BYTES);
    Base::TextBuffer output(arena, MAX_OUTPUT_BYTES);
    RequestInfo request;
    request.kind = TransportKind::STDIO;
    request.protocolVersion = {nullptr, 0};
    request.methodName = {nullptr, 0};
    request.toolName = {nullptr, 0};
    ResponseInfo response;
    response.httpStatus = 0;
    response.hasBody = false;
    handler.HandleMessage(arena, request, line, response, output);
    if (response.hasBody) {
        if (output.IsTruncated()) {
            // 输出被截断时不能发出不完整的文本
            return WriteLine(View(INTERNAL_ERROR_RESPONSE));
        }
        // 输出文本与一个换行符一起写出
        const Base::TextView text = output.View();
        if (text.length > 0 && !WriteAll(outputFd, text.data, text.length)) {
            return false;
        }
        return WriteAll(outputFd, "\n", 1);
    }
    if (response.httpStatus == STATUS_INTERNAL_ERROR) {
        return WriteLine(View(INTERNAL_ERROR_RESPONSE));
    }
    // 其他情况不输出，包括忽略 httpStatus 为 202 的情况
    return true;
}

bool StdioServer::WriteLine(Base::TextView text)
{
    if (text.length > 0 && !WriteAll(outputFd, text.data, text.length)) {
        return false;
    }
    return WriteAll(outputFd, "\n", 1);
}

}
