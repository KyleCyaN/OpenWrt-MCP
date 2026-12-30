// HTTP 连接处理：每个连接在子进程中处理一个请求。
// SPDX-License-Identifier: GPL-3.0-only
#pragma once

#include "Policy/Policy.h"
#include "Transport/Transport.h"

namespace Transport {

// 令牌错误时子进程的退出码
static const int EXIT_TOKEN_REJECTED = 10;

// 处理一个连接，返回子进程的退出码；令牌错误返回 10，其他情况返回 0
int ServeConnection(int connectionFd, const Policy::ServerConfig& config, MessageHandler& handler);

// 只发送带状态的响应，供父进程使用：不等待，不关闭描述符
void SendStatusOnly(int connectionFd, int httpStatus);

}
