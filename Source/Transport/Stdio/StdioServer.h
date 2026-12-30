// 标准输入输出传输：按行读取 JSON-RPC 消息，处理结果按行写回。
// SPDX-License-Identifier: GPL-3.0-only
#pragma once

#include "Transport/Transport.h"

#include <stddef.h>

namespace Transport {

// 标准输入输出服务：阻塞式读取输入描述符，每行一条消息
class StdioServer {
public:
    StdioServer(int inputDescriptor, int outputDescriptor, MessageHandler& messageHandler);
    ~StdioServer();
    StdioServer(const StdioServer&) = delete;
    StdioServer& operator=(const StdioServer&) = delete;

    // 读取并处理消息直到输入结束；读到错误返回 74，其余返回 0
    int Run();

private:
    // 单行内容的字节上限（不含换行符）
    static const size_t MAX_LINE_BYTES = 1048576;

    // 处理一行内容并写出结果；写入失败返回 false
    bool HandleLine(Base::TextView line);

    // 写出一整行文本；写入失败返回 false
    bool WriteLine(Base::TextView text);

    int inputFd;
    int outputFd;
    MessageHandler& handler;
    char* lineBuffer;
};

}
