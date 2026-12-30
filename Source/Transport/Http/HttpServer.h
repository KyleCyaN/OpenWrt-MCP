// HTTP 服务：只监听指定局域网地址，每个连接由一个子进程处理一个请求。
// SPDX-License-Identifier: GPL-3.0-only
#pragma once

#include "Base/Status.h"
#include "Policy/Policy.h"
#include "Transport/Http/FailureLimiter.h"
#include "Transport/Transport.h"

#include <signal.h>
#include <stddef.h>
#include <stdint.h>
#include <sys/types.h>

namespace Transport {

class HttpServer {
public:
    HttpServer(const Policy::ServerConfig& serverConfig, MessageHandler& messageHandler);
    ~HttpServer();
    HttpServer(const HttpServer&) = delete;
    HttpServer& operator=(const HttpServer&) = delete;

    // 校验配置并开始监听；成功后 config.port 是实际端口
    [[nodiscard]] Base::Status Start();

    // 实际监听的端口
    uint16_t BoundPort() const;

    // 事件循环：收到 SIGTERM 或 SIGINT 后返回 0
    int Run();

private:
    // 同时处理的子进程上限
    static const size_t MAX_CHILDREN = 4;

    // 一个子进程的记录
    struct Child {
        pid_t processId;
        char address[46];
        int64_t startedMs;
        bool terminating;
    };

    // 接受一个连接
    void AcceptConnection();

    // 回收已结束的子进程
    void ReapChildren();

    // 向运行过久的子进程发送信号
    void StopSlowChildren(int64_t nowMs);

    // 关闭监听描述符，结束全部子进程
    int Shutdown();

    Policy::ServerConfig config;
    MessageHandler& handler;
    FailureLimiter limiter;
    Child children[MAX_CHILDREN];
    size_t childCount;
    int listenFd;
    int signalFd;
    uint16_t boundPort;
    sigset_t previousMask;
};

}
