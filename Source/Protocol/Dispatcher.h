// 协议调度：处理 MCP 消息，同时支持 2026-07-28 与 2025-11-25 两个版本，只有 tools 能力。
// SPDX-License-Identifier: GPL-3.0-only
#pragma once

#include "Base/Arena.h"
#include "Base/Status.h"
#include "Base/TextBuffer.h"
#include "Base/TextView.h"
#include "Json/JsonValue.h"
#include "Json/JsonWriter.h"
#include "Policy/Policy.h"
#include "Tools/Tool.h"
#include "Transport/Transport.h"

#include <stddef.h>
#include <stdint.h>

namespace Protocol {

class Dispatcher : public Transport::MessageHandler {
public:
    Dispatcher(Policy::PolicyGate& gate, const Tools::ToolSpec* const* catalog, size_t catalogSize, const char* version);
    void HandleMessage(Base::Arena& arena, const Transport::RequestInfo& request, Base::TextView body, Transport::ResponseInfo& response, Base::TextBuffer& output) override;

private:
    // 一次请求的上下文：解析后的成员与输出目标
    struct Call {
        Base::Arena* arena;
        const Transport::RequestInfo* request;
        Transport::ResponseInfo* response;
        Base::TextBuffer* output;
        Json::JsonValue id;
        bool hasId;
        Base::TextView method;
        Json::JsonValue params;
        bool hasParams;
        bool isModern;
        Base::TextView clientName;
    };

    // 写错误响应
    void SendError(Call& call, int httpStatus, int64_t errorCode, const char* message);

    // 写协议版本不支持的错误响应
    void SendUnsupportedVersion(Call& call, Base::TextView requestedVersion);

    // 写结果响应的开头：外层对象与 result 成员，新版先写 resultType 与 _meta
    void BeginResult(Call& call, Json::JsonWriter& writer);

    // 结束结果响应并一次性追加到输出
    void EndResult(Call& call, Json::JsonWriter& writer, Base::TextBuffer& composed);

    // 新版请求检查，失败时已写出错误响应
    bool CheckModernRequest(Call& call, const Json::JsonValue& meta);

    // 旧版请求检查，失败时已写出错误响应
    bool CheckLegacyRequest(Call& call);

    // 处理 server/discover
    void HandleDiscover(Call& call);

    // 处理 initialize
    void HandleInitialize(Call& call);

    // 处理 ping
    void HandlePing(Call& call);

    // 处理 tools/list
    void HandleToolsList(Call& call);

    // 处理 tools/call
    void HandleToolsCall(Call& call);

    // 写工具失败的调用结果
    void SendToolFailure(Call& call, const char* message);

    // 写工具成功的调用结果
    void SendToolSuccess(Call& call, Base::TextView resultJson);

    // 按名字查找工具，找不到返回 nullptr
    const Tools::ToolSpec* FindTool(Base::TextView toolName) const;

    // 记录旧版客户端名字，截断到 64 字节
    void RememberClientName(Base::TextView clientName);

    Policy::PolicyGate& policyGate;
    const Tools::ToolSpec* const* toolCatalog;
    size_t toolCount;
    const char* serverVersion;
    char legacyClientName[65];
};

}
