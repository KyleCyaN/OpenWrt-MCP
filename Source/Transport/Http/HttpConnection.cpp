// 连接处理实现：只用 poll 与阻塞式 send/recv，不使用线程。
// SPDX-License-Identifier: GPL-3.0-only

#include "Transport/Http/HttpConnection.h"

#include "Base/Arena.h"
#include "Base/Status.h"
#include "Base/TextBuffer.h"
#include "Base/TextView.h"
#include "System/Clock.h"
#include "Transport/Http/HttpAccess.h"
#include "Transport/Http/HttpHeadParser.h"

#include <errno.h>
#include <poll.h>
#include <stddef.h>
#include <stdint.h>
#include <string.h>
#include <sys/socket.h>

namespace Transport {

namespace {
// 每个请求与正文内存池的参数
const size_t REQUEST_ARENA_CHUNK_BYTES = 16384;
const size_t REQUEST_ARENA_MAX_BYTES = 8388608;

// 响应正文的上限
const size_t MAX_OUTPUT_BYTES = 2097152;

// 读取请求头与正文、写入响应的限时
const int64_t IO_TIMEOUT_MS = 10000;

// 发送完后继续读取并丢弃剩余数据的时间与字节上限
const int64_t DRAIN_TIMEOUT_MS = 1000;
const size_t MAX_DRAIN_BYTES = 2097152;

// 单次收发缓冲区大小
const size_t IO_BUFFER_BYTES = 16384;

// 各种状态码
const int STATUS_OK = 200;
const int STATUS_UNAUTHORIZED = 401;
const int STATUS_METHOD_NOT_ALLOWED = 405;
const int STATUS_REQUEST_TIMEOUT = 408;
const int STATUS_INTERNAL_ERROR = 500;

// 由常量文本构造视图的简写
Base::TextView View(const char* text)
{
    return Base::TextView::FromCString(text);
}

// 状态说明文字，未列出的代码用 "Unknown"
const char* StatusReason(int httpStatus)
{
    switch (httpStatus) {
    case 200:
        return "OK";
    case 202:
        return "Accepted";
    case 400:
        return "Bad Request";
    case 401:
        return "Unauthorized";
    case 403:
        return "Forbidden";
    case 404:
        return "Not Found";
    case 405:
        return "Method Not Allowed";
    case 408:
        return "Request Timeout";
    case 411:
        return "Length Required";
    case 413:
        return "Content Too Large";
    case 414:
        return "URI Too Long";
    case 415:
        return "Unsupported Media Type";
    case 417:
        return "Expectation Failed";
    case 429:
        return "Too Many Requests";
    case 431:
        return "Request Header Fields Too Large";
    case 500:
        return "Internal Server Error";
    case 501:
        return "Not Implemented";
    case 503:
        return "Service Unavailable";
    case 505:
        return "HTTP Version Not Supported";
    default:
        return "Unknown";
    }
}

// 当前单调时刻（毫秒）
int64_t NowMs()
{
    return System::MonotonicMs();
}

// 距离 deadlineMs 还剩多少毫秒：<= 0 表示已到期；上限取 1000000 毫秒以便放进 int
int RemainingMs(int64_t deadlineMs)
{
    int64_t remaining = deadlineMs - NowMs();
    if (remaining <= 0) {
        return 0;
    }
    if (remaining > 1000000) {
        return 1000000;
    }
    return static_cast<int>(remaining);
}

// 等待描述符就绪；返回 false 时（超时、EINTR 或出错）由调用者重新计算时限
bool WaitDescriptor(int fd, short events, int64_t deadlineMs)
{
    int timeoutMs = RemainingMs(deadlineMs);
    if (timeoutMs == 0) {
        return false;
    }
    struct pollfd descriptor;
    descriptor.fd = fd;
    descriptor.events = events;
    descriptor.revents = 0;
    int ready = poll(&descriptor, 1, timeoutMs);
    if (ready < 0) {
        // EINTR 或其他错误都不算就绪，由调用者重新计算时限
        return false;
    }
    return ready > 0;
}

// 在时限内把全部数据写完；返回 false 表示超时或出错
bool SendAll(int fd, const char* data, size_t length, int64_t deadlineMs)
{
    size_t sent = 0;
    while (sent < length) {
        if (RemainingMs(deadlineMs) == 0) {
            return false;
        }
        if (!WaitDescriptor(fd, POLLOUT, deadlineMs)) {
            continue;
        }
        ssize_t written = send(fd, data + sent, length - sent, MSG_NOSIGNAL);
        if (written < 0) {
            if (errno == EINTR) {
                continue;
            }
            if (errno == EAGAIN || errno == EWOULDBLOCK) {
                continue;
            }
            return false;
        }
        sent += static_cast<size_t>(written);
    }
    return true;
}

// 发送完后结束写方向，并读取丢弃剩余数据直到对方关闭、满 1 秒或满 2097152 字节
void DrainConnection(int fd)
{
    shutdown(fd, SHUT_WR);
    int64_t deadlineMs = NowMs() + DRAIN_TIMEOUT_MS;
    size_t drained = 0;
    char scratch[IO_BUFFER_BYTES];
    while (drained < MAX_DRAIN_BYTES) {
        if (RemainingMs(deadlineMs) == 0) {
            break;
        }
        if (!WaitDescriptor(fd, POLLIN, deadlineMs)) {
            // 时限由循环开头检查，这里回到开头继续等待
            continue;
        }
        ssize_t received = recv(fd, scratch, sizeof(scratch), 0);
        if (received < 0) {
            if (errno == EINTR || errno == EAGAIN || errno == EWOULDBLOCK) {
                continue;
            }
            break;
        }
        if (received == 0) {
            // 对方已关闭
            break;
        }
        drained += static_cast<size_t>(received);
    }
}

// 拼装响应头：状态行、Content-Length、Connection: close、Cache-Control: no-store，
// 401 加 WWW-Authenticate，405 加 Allow，hasBody 为 true 时加 Content-Type，最后是空行
bool AppendResponseHead(Base::TextBuffer& response, int httpStatus, bool hasBody, size_t bodyLength)
{
    if (!response.Append(View("HTTP/1.1 ")).IsOk()
        || !response.AppendUint64(static_cast<uint64_t>(httpStatus)).IsOk()
        || !response.Append(View(" ")).IsOk()
        || !response.Append(View(StatusReason(httpStatus))).IsOk()
        || !response.Append(View("\r\nContent-Length: ")).IsOk()
        || !response.AppendUint64(static_cast<uint64_t>(bodyLength)).IsOk()
        || !response.Append(View("\r\nConnection: close\r\nCache-Control: no-store\r\n")).IsOk()) {
        return false;
    }
    if (httpStatus == STATUS_UNAUTHORIZED) {
        if (!response.Append(View("WWW-Authenticate: Bearer\r\n")).IsOk()) {
            return false;
        }
    }
    if (httpStatus == STATUS_METHOD_NOT_ALLOWED) {
        if (!response.Append(View("Allow: POST\r\n")).IsOk()) {
            return false;
        }
    }
    if (hasBody) {
        if (!response.Append(View("Content-Type: application/json\r\n")).IsOk()) {
            return false;
        }
    }
    return response.Append(View("\r\n")).IsOk();
}

// 发送只带状态的响应并读取丢弃剩余数据；返回是否发送成功
bool SendStatusResponse(int fd, int httpStatus)
{
    Base::Arena smallArena(1024, 4096);
    Base::TextBuffer response(smallArena, 512);
    if (!AppendResponseHead(response, httpStatus, false, 0)) {
        return false;
    }
    const Base::TextView text = response.View();
    if (!SendAll(fd, text.data, text.length, NowMs() + IO_TIMEOUT_MS)) {
        return false;
    }
    DrainConnection(fd);
    return true;
}

// 发送处理者的响应：hasBody 为 true 时发送 JSON 正文，正文长度由 body 决定
bool SendResponse(int fd, int httpStatus, bool hasBody, Base::TextView body)
{
    Base::Arena smallArena(1024, 4096);
    Base::TextBuffer response(smallArena, 512);
    if (!AppendResponseHead(response, httpStatus, hasBody, body.length)) {
        return false;
    }
    int64_t deadlineMs = NowMs() + IO_TIMEOUT_MS;
    const Base::TextView header = response.View();
    if (!SendAll(fd, header.data, header.length, deadlineMs)) {
        return false;
    }
    if (body.length == 0) {
        return true;
    }
    return SendAll(fd, body.data, body.length, deadlineMs);
}
}

void SendStatusOnly(int connectionFd, int httpStatus)
{
    if (connectionFd < 0) {
        return;
    }
    Base::Arena smallArena(1024, 4096);
    Base::TextBuffer response(smallArena, 512);
    if (!AppendResponseHead(response, httpStatus, false, 0)) {
        return;
    }
    const Base::TextView text = response.View();
    // 只用一次发送，不等待；发送失败不影响调用者
    (void)send(connectionFd, text.data, text.length, MSG_NOSIGNAL | MSG_DONTWAIT);
    // 丢弃一次已到达的数据，不等待
    char scratch[IO_BUFFER_BYTES];
    (void)recv(connectionFd, scratch, sizeof(scratch), MSG_DONTWAIT);
}

int ServeConnection(int connectionFd, const Policy::ServerConfig& config, MessageHandler& handler)
{
    if (connectionFd < 0) {
        return 0;
    }
    Base::Arena requestArena(REQUEST_ARENA_CHUNK_BYTES, REQUEST_ARENA_MAX_BYTES);
    const int64_t readDeadlineMs = NowMs() + IO_TIMEOUT_MS;
    HttpHeadParser parser(requestArena);
    char readBuffer[IO_BUFFER_BYTES];
    bool peerClosed = false;
    // 请求头完成后仍留在缓冲里的、属于正文的字节
    size_t bodyStart = 0;
    size_t bodyEnd = 0;

    // 读取请求头
    for (;;) {
        // 先在已读到的字节里继续解析
        Base::TextView pending;
        pending.data = readBuffer + bodyStart;
        pending.length = bodyEnd - bodyStart;
        size_t consumedBytes = 0;
        HeadState headState = parser.Feed(pending, consumedBytes);
        if (headState == HeadState::FAILED) {
            (void)SendStatusResponse(connectionFd, parser.ErrorStatus());
            return 0;
        }
        if (headState == HeadState::COMPLETE) {
            bodyStart += consumedBytes;
            break;
        }
        // NEED_MORE 时输入已全部消耗，清空缓冲再读
        bodyStart = 0;
        bodyEnd = 0;
        if (peerClosed) {
            // 对方提前关闭，不响应
            return 0;
        }
        if (RemainingMs(readDeadlineMs) == 0) {
            (void)SendStatusResponse(connectionFd, STATUS_REQUEST_TIMEOUT);
            return 0;
        }
        if (!WaitDescriptor(connectionFd, POLLIN, readDeadlineMs)) {
            // 超时或被打断，回到循环顶部按剩余时限重试
            continue;
        }
        ssize_t received = recv(connectionFd, readBuffer + bodyEnd, sizeof(readBuffer) - bodyEnd, 0);
        if (received < 0) {
            if (errno == EINTR || errno == EAGAIN || errno == EWOULDBLOCK) {
                continue;
            }
            // 连接出错，不响应
            return 0;
        }
        if (received == 0) {
            // 已读到的内容用完后按对方提前关闭处理
            peerClosed = true;
            continue;
        }
        bodyEnd += static_cast<size_t>(received);
    }

    const HttpHead& head = parser.Head();
    const AccessResult access = CheckAccess(config, head);
    if (access.httpStatus != 0) {
        (void)SendStatusResponse(connectionFd, access.httpStatus);
        return access.tokenRejected ? EXIT_TOKEN_REJECTED : 0;
    }

    // 通过访问检查后才读取正文
    const size_t contentLength = head.contentLength;
    if (head.expectContinue && bodyEnd - bodyStart < contentLength) {
        if (!SendAll(connectionFd, "HTTP/1.1 100 Continue\r\n\r\n", 25, NowMs() + IO_TIMEOUT_MS)) {
            return 0;
        }
    }
    char* body = static_cast<char*>(requestArena.Allocate(contentLength, 1));
    if (body == nullptr) {
        (void)SendStatusResponse(connectionFd, STATUS_INTERNAL_ERROR);
        return 0;
    }
    size_t bodyReceived = 0;
    size_t alreadyAvailable = bodyEnd - bodyStart;
    if (alreadyAvailable > contentLength) {
        alreadyAvailable = contentLength;
    }
    if (alreadyAvailable > 0) {
        memcpy(body, readBuffer + bodyStart, alreadyAvailable);
        bodyReceived = alreadyAvailable;
    }
    for (;;) {
        if (bodyReceived >= contentLength) {
            break;
        }
        if (peerClosed) {
            // 对方提前关闭，不响应
            return 0;
        }
        if (RemainingMs(readDeadlineMs) == 0) {
            (void)SendStatusResponse(connectionFd, STATUS_REQUEST_TIMEOUT);
            return 0;
        }
        if (!WaitDescriptor(connectionFd, POLLIN, readDeadlineMs)) {
            // 超时或被打断，回到循环顶部按剩余时限重试
            continue;
        }
        size_t wanted = contentLength - bodyReceived;
        ssize_t received = recv(connectionFd, body + bodyReceived, wanted, 0);
        if (received < 0) {
            if (errno == EINTR || errno == EAGAIN || errno == EWOULDBLOCK) {
                continue;
            }
            return 0;
        }
        if (received == 0) {
            peerClosed = true;
            continue;
        }
        bodyReceived += static_cast<size_t>(received);
    }

    // 调用处理者
    RequestInfo request;
    request.kind = TransportKind::HTTP;
    request.protocolVersion = head.protocolVersion;
    request.methodName = head.methodName;
    request.toolName = head.toolName;
    ResponseInfo response;
    response.httpStatus = STATUS_OK;
    response.hasBody = true;
    Base::TextBuffer output(requestArena, MAX_OUTPUT_BYTES);
    Base::TextView requestBody;
    requestBody.data = body;
    requestBody.length = contentLength;
    handler.HandleMessage(requestArena, request, requestBody, response, output);

    Base::TextView sentBody;
    sentBody.data = nullptr;
    sentBody.length = 0;
    if (response.hasBody) {
        if (output.IsTruncated()) {
            // 输出被截断时不能发出不完整的正文，改发 500
            response.httpStatus = STATUS_INTERNAL_ERROR;
            response.hasBody = false;
        } else {
            sentBody = output.View();
        }
    }
    if (!SendResponse(connectionFd, response.httpStatus, response.hasBody, sentBody)) {
        return 0;
    }
    DrainConnection(connectionFd);
    return 0;
}

}
