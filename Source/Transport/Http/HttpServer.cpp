// HTTP 服务实现：只用 poll 等待监听描述符与 signalfd，不使用 epoll 和线程。
// SPDX-License-Identifier: GPL-3.0-only

#include "Transport/Http/HttpServer.h"

#include "Base/Status.h"
#include "Base/TextView.h"
#include "System/Clock.h"
#include "Transport/Http/HttpConnection.h"

#include <arpa/inet.h>
#include <errno.h>
#include <netinet/in.h>
#include <poll.h>
#include <signal.h>
#include <stddef.h>
#include <stdint.h>
#include <string.h>
#include <sys/signalfd.h>
#include <sys/socket.h>
#include <sys/wait.h>
#include <time.h>
#include <unistd.h>

namespace Transport {

namespace {
// 监听队列长度
const int LISTEN_BACKLOG = 16;

// 主循环等待的最长时间
const int POLL_TIMEOUT_MS = 500;

// 子进程运行多久后发送 SIGTERM，再过多久发送 SIGKILL
const int64_t CHILD_TERMINATE_MS = 75000;
const int64_t CHILD_KILL_MS = 2000;

// 等待全部子进程结束的最长时间
const int64_t SHUTDOWN_WAIT_MS = 3000;

// 等待子进程时每次睡眠的毫秒数
const int64_t SHUTDOWN_STEP_MS = 10;

// 子进程退出码不是成功时的取值
const int EXIT_FAILURE_CODE = 1;

// 运行过多的返回码：先成功调用 Start 才能调用 Run
const int EXIT_NOT_STARTED = 71;

// 地址文本的最大长度（含结尾的 0）
const size_t ADDRESS_BYTES = 46;

// 各种状态码
const int STATUS_TOO_MANY_REQUESTS = 429;
const int STATUS_SERVICE_UNAVAILABLE = 503;

// 各类配置错误的英文说明
const char* const NO_TOKEN_MESSAGE = "no access token is configured";
const char* const BAD_BIND_ADDRESS_MESSAGE = "bind address must be a specific local address";
const char* const LISTEN_FAILED_MESSAGE = "cannot listen on the configured address";

// 判断地址的指定字节段是否全为 0
bool AllZero(const unsigned char* data, size_t length)
{
    for (size_t index = 0; index < length; ++index) {
        if (data[index] != 0) {
            return false;
        }
    }
    return true;
}

// 把地址转为文本：IPv4 映射的 IPv6 地址按 IPv4 文本记录
void FormatAddress(const struct sockaddr_storage& storage, char (&text)[ADDRESS_BYTES])
{
    text[0] = '\0';
    if (storage.ss_family == AF_INET) {
        const struct sockaddr_in* address = reinterpret_cast<const struct sockaddr_in*>(&storage);
        if (inet_ntop(AF_INET, &address->sin_addr, text, sizeof(text)) == nullptr) {
            text[0] = '\0';
        }
        return;
    }
    if (storage.ss_family == AF_INET6) {
        const struct sockaddr_in6* address = reinterpret_cast<const struct sockaddr_in6*>(&storage);
        const unsigned char* bytes = address->sin6_addr.s6_addr;
        // ::ffff:a.b.c.d 的前 10 个字节为 0，接着是 2 个 0xFF
        bool mapped = AllZero(bytes, 10) && bytes[10] == 0xFF && bytes[11] == 0xFF;
        if (mapped) {
            if (inet_ntop(AF_INET, bytes + 12, text, sizeof(text)) == nullptr) {
                text[0] = '\0';
            }
            return;
        }
        if (inet_ntop(AF_INET6, &address->sin6_addr, text, sizeof(text)) == nullptr) {
            text[0] = '\0';
        }
        return;
    }
}

// 把绑定地址解析成地址与长度；不是具体的 IPv4 或 IPv6 地址时返回 false
bool ParseBindAddress(Base::TextView bindAddress, struct sockaddr_storage& storage, socklen_t& addressLength)
{
    if (bindAddress.data == nullptr || bindAddress.length == 0) {
        return false;
    }
    if (bindAddress.length >= ADDRESS_BYTES) {
        // 超长的文本不可能是合法地址
        return false;
    }
    char addressText[ADDRESS_BYTES];
    memcpy(addressText, bindAddress.data, bindAddress.length);
    addressText[bindAddress.length] = '\0';

    struct in_addr ipv4Address;
    if (inet_pton(AF_INET, addressText, &ipv4Address) == 1) {
        if (ipv4Address.s_addr == INADDR_ANY) {
            // 全零地址
            return false;
        }
        struct sockaddr_in* address = reinterpret_cast<struct sockaddr_in*>(&storage);
        memset(&storage, 0, sizeof(storage));
        address->sin_family = AF_INET;
        address->sin_addr = ipv4Address;
        addressLength = sizeof(struct sockaddr_in);
        return true;
    }

    struct in6_addr ipv6Address;
    if (inet_pton(AF_INET6, addressText, &ipv6Address) == 1) {
        const unsigned char* bytes = ipv6Address.s6_addr;
        bool zero = AllZero(bytes, 16);
        bool mappedZero = AllZero(bytes, 10) && bytes[10] == 0xFF && bytes[11] == 0xFF
            && AllZero(bytes + 12, 4);
        if (zero || mappedZero) {
            return false;
        }
        struct sockaddr_in6* address = reinterpret_cast<struct sockaddr_in6*>(&storage);
        memset(&storage, 0, sizeof(storage));
        address->sin6_family = AF_INET6;
        address->sin6_addr = ipv6Address;
        addressLength = sizeof(struct sockaddr_in6);
        return true;
    }
    return false;
}

// 关闭描述符，-1 表示没有打开的描述符
void CloseDescriptor(int& descriptor)
{
    if (descriptor >= 0) {
        close(descriptor);
        descriptor = -1;
    }
}
}

HttpServer::HttpServer(const Policy::ServerConfig& serverConfig, MessageHandler& messageHandler)
    : handler(messageHandler)
{
    config = serverConfig;
    childCount = 0;
    listenFd = -1;
    signalFd = -1;
    boundPort = serverConfig.port;
    sigemptyset(&previousMask);
    for (size_t index = 0; index < MAX_CHILDREN; ++index) {
        children[index].processId = 0;
        children[index].address[0] = '\0';
        children[index].startedMs = 0;
        children[index].terminating = false;
    }
}

HttpServer::~HttpServer()
{
    // 正常运行结束时 Run 已经结束全部子进程并关闭描述符
    if (listenFd >= 0) {
        CloseDescriptor(listenFd);
    }
    while (childCount > 0) {
        pid_t processId = children[0].processId;
        kill(processId, SIGKILL);
        while (waitpid(processId, nullptr, 0) < 0 && errno == EINTR) {
        }
        --childCount;
        for (size_t index = 0; index < childCount; ++index) {
            children[index] = children[index + 1];
        }
    }
    if (signalFd >= 0) {
        CloseDescriptor(signalFd);
    }
}

Base::Status HttpServer::Start()
{
    if (!config.hasToken) {
        return Base::Status::Fail(Base::StatusCode::PERMISSION_DENIED, NO_TOKEN_MESSAGE);
    }
    struct sockaddr_storage storage;
    memset(&storage, 0, sizeof(storage));
    socklen_t addressLength = 0;
    if (!ParseBindAddress(config.bindAddress, storage, addressLength)) {
        return Base::Status::Fail(Base::StatusCode::INVALID_ARGUMENT, BAD_BIND_ADDRESS_MESSAGE);
    }
    int family = storage.ss_family;
    if (family == AF_INET) {
        reinterpret_cast<struct sockaddr_in*>(&storage)->sin_port = htons(config.port);
    } else {
        reinterpret_cast<struct sockaddr_in6*>(&storage)->sin6_port = htons(config.port);
    }
    int socketFd = socket(family, SOCK_STREAM | SOCK_CLOEXEC | SOCK_NONBLOCK, 0);
    if (socketFd < 0) {
        return Base::Status::Fail(Base::StatusCode::UNAVAILABLE, LISTEN_FAILED_MESSAGE);
    }
    int reuse = 1;
    if (setsockopt(socketFd, SOL_SOCKET, SO_REUSEADDR, &reuse, sizeof(reuse)) < 0) {
        close(socketFd);
        return Base::Status::Fail(Base::StatusCode::UNAVAILABLE, LISTEN_FAILED_MESSAGE);
    }
    if (family == AF_INET6) {
        int onlyIpv6 = 1;
        if (setsockopt(socketFd, IPPROTO_IPV6, IPV6_V6ONLY, &onlyIpv6, sizeof(onlyIpv6)) < 0) {
            close(socketFd);
            return Base::Status::Fail(Base::StatusCode::UNAVAILABLE, LISTEN_FAILED_MESSAGE);
        }
    }
    if (bind(socketFd, reinterpret_cast<const struct sockaddr*>(&storage), addressLength) < 0) {
        close(socketFd);
        return Base::Status::Fail(Base::StatusCode::UNAVAILABLE, LISTEN_FAILED_MESSAGE);
    }
    if (listen(socketFd, LISTEN_BACKLOG) < 0) {
        close(socketFd);
        return Base::Status::Fail(Base::StatusCode::UNAVAILABLE, LISTEN_FAILED_MESSAGE);
    }
    // 读取系统分配的实际端口
    struct sockaddr_storage boundStorage;
    memset(&boundStorage, 0, sizeof(boundStorage));
    socklen_t boundLength = sizeof(boundStorage);
    if (getsockname(socketFd, reinterpret_cast<struct sockaddr*>(&boundStorage), &boundLength) < 0) {
        close(socketFd);
        return Base::Status::Fail(Base::StatusCode::UNAVAILABLE, LISTEN_FAILED_MESSAGE);
    }
    uint16_t actualPort = 0;
    if (boundStorage.ss_family == AF_INET) {
        actualPort = ntohs(reinterpret_cast<const struct sockaddr_in*>(&boundStorage)->sin_port);
    } else {
        actualPort = ntohs(reinterpret_cast<const struct sockaddr_in6*>(&boundStorage)->sin6_port);
    }
    config.port = actualPort;
    boundPort = actualPort;
    listenFd = socketFd;
    return Base::Status::Ok();
}

uint16_t HttpServer::BoundPort() const
{
    return boundPort;
}

int HttpServer::Run()
{
    if (listenFd < 0) {
        return EXIT_NOT_STARTED;
    }
    // 忽略 SIGPIPE，避免对端关闭时进程被终止
    signal(SIGPIPE, SIG_IGN);
    // 阻塞 SIGTERM、SIGINT、SIGCHLD，用 signalfd 接收
    sigset_t mask;
    sigemptyset(&mask);
    sigaddset(&mask, SIGTERM);
    sigaddset(&mask, SIGINT);
    sigaddset(&mask, SIGCHLD);
    if (sigprocmask(SIG_BLOCK, &mask, &previousMask) < 0) {
        return EXIT_FAILURE_CODE;
    }
    int eventFd = signalfd(-1, &mask, SFD_NONBLOCK | SFD_CLOEXEC);
    if (eventFd < 0) {
        sigprocmask(SIG_SETMASK, &previousMask, nullptr);
        return EXIT_FAILURE_CODE;
    }
    signalFd = eventFd;

    bool stopRequested = false;
    while (!stopRequested) {
        struct pollfd descriptors[2];
        descriptors[0].fd = listenFd;
        descriptors[0].events = POLLIN;
        descriptors[0].revents = 0;
        descriptors[1].fd = signalFd;
        descriptors[1].events = POLLIN;
        descriptors[1].revents = 0;
        int ready = poll(descriptors, 2, POLL_TIMEOUT_MS);
        if (ready < 0) {
            if (errno != EINTR) {
                break;
            }
            ready = 0;
        }
        if (ready > 0 && descriptors[1].revents != 0) {
            struct signalfd_siginfo info;
            for (;;) {
                ssize_t readBytes = read(signalFd, &info, sizeof(info));
                if (readBytes != static_cast<ssize_t>(sizeof(info))) {
                    break;
                }
                if (info.ssi_signo == SIGTERM || info.ssi_signo == SIGINT) {
                    stopRequested = true;
                } else if (info.ssi_signo == SIGCHLD) {
                    ReapChildren();
                }
            }
        }
        if (ready > 0 && descriptors[0].revents != 0) {
            AcceptConnection();
        }
        ReapChildren();
        StopSlowChildren(System::MonotonicMs());
    }
    const int result = Shutdown();
    if (listenFd >= 0) {
        CloseDescriptor(listenFd);
    }
    if (signalFd >= 0) {
        CloseDescriptor(signalFd);
    }
    sigprocmask(SIG_SETMASK, &previousMask, nullptr);
    return result;
}

void HttpServer::AcceptConnection()
{
    for (;;) {
        struct sockaddr_storage storage;
        memset(&storage, 0, sizeof(storage));
        socklen_t addressLength = sizeof(storage);
        int connectionFd = accept4(listenFd, reinterpret_cast<struct sockaddr*>(&storage), &addressLength,
            SOCK_CLOEXEC | SOCK_NONBLOCK);
        if (connectionFd < 0) {
            if (errno == EINTR) {
                continue;
            }
            // EAGAIN 表示已没有等待的连接
            return;
        }
        char address[ADDRESS_BYTES];
        FormatAddress(storage, address);
        int64_t nowMs = System::MonotonicMs();
        if (limiter.IsBlocked(address, nowMs)) {
            SendStatusOnly(connectionFd, STATUS_TOO_MANY_REQUESTS);
            close(connectionFd);
            continue;
        }
        if (childCount >= MAX_CHILDREN) {
            SendStatusOnly(connectionFd, STATUS_SERVICE_UNAVAILABLE);
            close(connectionFd);
            continue;
        }
        pid_t processId = fork();
        if (processId < 0) {
            SendStatusOnly(connectionFd, STATUS_SERVICE_UNAVAILABLE);
            close(connectionFd);
            continue;
        }
        if (processId == 0) {
            // 子进程：恢复原来的信号掩码，恢复默认信号处理，关闭继承的描述符
            sigprocmask(SIG_SETMASK, &previousMask, nullptr);
            signal(SIGTERM, SIG_DFL);
            signal(SIGINT, SIG_DFL);
            signal(SIGCHLD, SIG_DFL);
            CloseDescriptor(listenFd);
            CloseDescriptor(signalFd);
            int exitCode = ServeConnection(connectionFd, config, handler);
            _exit(exitCode);
        }
        close(connectionFd);
        Child& child = children[childCount];
        child.processId = processId;
        memcpy(child.address, address, sizeof(address));
        child.startedMs = nowMs;
        child.terminating = false;
        ++childCount;
    }
}

void HttpServer::ReapChildren()
{
    for (;;) {
        int status = 0;
        pid_t processId = waitpid(-1, &status, WNOHANG);
        if (processId <= 0) {
            if (processId < 0 && errno == EINTR) {
                continue;
            }
            return;
        }
        size_t index = childCount;
        for (size_t candidate = 0; candidate < childCount; ++candidate) {
            if (children[candidate].processId == processId) {
                index = candidate;
                break;
            }
        }
        if (index == childCount) {
            continue;
        }
        bool exited = WIFEXITED(status) && WEXITSTATUS(status) == EXIT_TOKEN_REJECTED;
        if (exited) {
            // 令牌错误：对该地址记录一次失败
            limiter.RecordFailure(children[index].address, System::MonotonicMs());
        }
        --childCount;
        for (size_t move = index; move < childCount; ++move) {
            children[move] = children[move + 1];
        }
    }
}

void HttpServer::StopSlowChildren(int64_t nowMs)
{
    for (size_t index = 0; index < childCount; ++index) {
        Child& child = children[index];
        if (child.terminating) {
            if (nowMs - child.startedMs >= CHILD_TERMINATE_MS + CHILD_KILL_MS) {
                kill(child.processId, SIGKILL);
            }
            continue;
        }
        if (nowMs - child.startedMs >= CHILD_TERMINATE_MS) {
            kill(child.processId, SIGTERM);
            child.terminating = true;
        }
    }
}

int HttpServer::Shutdown()
{
    // 关闭监听描述符，不再接受新连接
    if (listenFd >= 0) {
        CloseDescriptor(listenFd);
    }
    // 向所有子进程发 SIGTERM
    for (size_t index = 0; index < childCount; ++index) {
        kill(children[index].processId, SIGTERM);
    }
    int64_t deadlineMs = System::MonotonicMs() + SHUTDOWN_WAIT_MS;
    while (childCount > 0) {
        ReapChildren();
        if (childCount == 0) {
            break;
        }
        int64_t remainingMs = deadlineMs - System::MonotonicMs();
        if (remainingMs <= 0) {
            break;
        }
        struct timespec waitTime;
        waitTime.tv_sec = 0;
        int64_t stepMs = remainingMs < SHUTDOWN_STEP_MS ? remainingMs : SHUTDOWN_STEP_MS;
        waitTime.tv_nsec = static_cast<long>(stepMs * 1000000);
        nanosleep(&waitTime, nullptr);
    }
    // 仍未结束的发 SIGKILL 并回收
    for (size_t index = 0; index < childCount; ++index) {
        kill(children[index].processId, SIGKILL);
    }
    while (childCount > 0) {
        pid_t processId = children[0].processId;
        while (waitpid(processId, nullptr, 0) < 0 && errno == EINTR) {
        }
        --childCount;
        for (size_t move = 0; move < childCount; ++move) {
            children[move] = children[move + 1];
        }
    }
    return 0;
}

}
