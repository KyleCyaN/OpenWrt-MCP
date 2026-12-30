// 传输接口头文件的单元测试：通过基类引用核对 HandleMessage 的输出与请求信息。
// SPDX-License-Identifier: GPL-3.0-only
#include "Transport/Transport.h"

#include "Support/TestFramework.h"

#include <stddef.h>
#include <stdint.h>

using Base::Arena;
using Base::TextBuffer;
using Base::TextView;
using Transport::MessageHandler;
using Transport::RequestInfo;
using Transport::ResponseInfo;
using Transport::TransportKind;

namespace {
// 默认内存池的块大小与总量上限
const size_t DEFAULT_CHUNK_BYTES = 1024;
const size_t DEFAULT_MAX_BYTES = 1048576;

// 测试用处理器：把 body 原样追加到 output
class EchoHandler : public MessageHandler {
public:
    void HandleMessage(Base::Arena& arena, const RequestInfo& request, Base::TextView body, ResponseInfo& response, Base::TextBuffer& output) override
    {
        (void)arena;
        (void)request;
        (void)output.Append(body);
        response.httpStatus = 200;
        response.hasBody = true;
    }
};

// 由常量文本构造视图的简写
TextView View(const char* text)
{
    return TextView::FromCString(text);
}
}

TEST_CASE(TransportEchoMessage)
{
    Arena arena(DEFAULT_CHUNK_BYTES, DEFAULT_MAX_BYTES);
    TextBuffer output(arena, 128);
    ResponseInfo response;
    response.httpStatus = 0;
    response.hasBody = false;

    RequestInfo request;
    request.kind = TransportKind::HTTP;
    request.protocolVersion = View("2025-06-18");
    request.methodName = View("tools/call");
    request.toolName = View("system_info");

    EchoHandler handler;
    MessageHandler& handlerReference = handler;
    handlerReference.HandleMessage(arena, request, View("{\"ok\":true}"), response, output);

    CHECK(output.View().Equals(View("{\"ok\":true}")));
    CHECK_INT(200, response.httpStatus);
    CHECK(response.hasBody);
}

TEST_CASE(TransportMissingHeaderView)
{
    // 请求头不存在时 data 为 nullptr；存在但为空时 data 不为 nullptr 且 length 为 0
    const TextView missingHeader = {nullptr, 0};
    const TextView emptyHeader = {"", 0};
    CHECK(missingHeader.data == nullptr);
    CHECK(emptyHeader.data != nullptr);
    CHECK_UINT(0, missingHeader.length);
    CHECK_UINT(0, emptyHeader.length);
    CHECK(missingHeader.data != emptyHeader.data);
}
