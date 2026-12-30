// 传输接口：描述一次消息请求与响应，以及处理消息的抽象回调。
// SPDX-License-Identifier: GPL-3.0-only
#pragma once

#include "Base/Arena.h"
#include "Base/TextBuffer.h"
#include "Base/TextView.h"

namespace Transport {

// 传输方式：HTTP 或标准输入输出
enum class TransportKind { HTTP, STDIO };

// 请求信息
// protocolVersion、methodName、toolName 分别来自请求头 MCP-Protocol-Version、Mcp-Method、Mcp-Name；
// 请求头不存在时 data 为 nullptr，存在但为空时 data 不为 nullptr 且 length 为 0；
// STDIO 下三个都不存在
struct RequestInfo {
    TransportKind kind;
    Base::TextView protocolVersion;
    Base::TextView methodName;
    Base::TextView toolName;
};

// 响应信息
// hasBody 为 false 时不发送正文，HTTP 用 202；STDIO 忽略 httpStatus
// hasBody 为 false 时，output 可能含有不完整的内容，调用者必须忽略它
struct ResponseInfo {
    int httpStatus;
    bool hasBody;
};

// 消息处理回调
class MessageHandler {
public:
    virtual ~MessageHandler() {}
    // 所有视图和 body 在 HandleMessage 返回前有效；
    // output 是单行 JSON，不带结尾换行
    virtual void HandleMessage(Base::Arena& arena, const RequestInfo& request, Base::TextView body, ResponseInfo& response, Base::TextBuffer& output) = 0;
};

}
