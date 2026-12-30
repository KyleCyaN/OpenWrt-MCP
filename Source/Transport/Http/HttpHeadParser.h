// HTTP 请求头：描述一次请求的头字段，以及逐字节解析请求头的解析器。
// SPDX-License-Identifier: GPL-3.0-only
#pragma once

#include "Base/Arena.h"
#include "Base/TextView.h"

#include <stddef.h>
#include <stdint.h>

namespace Transport {

// 解析得到的请求头；请求头不存在时对应 TextView 的 data 为 nullptr
struct HttpHead {
    Base::TextView method;
    Base::TextView path;
    Base::TextView host;
    Base::TextView origin;
    Base::TextView authorization;
    Base::TextView contentType;
    Base::TextView protocolVersion;
    Base::TextView methodName;
    Base::TextView toolName;
    size_t contentLength;
    bool hasContentLength;
    bool expectContinue;
};

// 解析状态
enum class HeadState { NEED_MORE, COMPLETE, FAILED };

// 请求头解析器：逐字节处理，块大小不影响结果
class HttpHeadParser {
public:
    explicit HttpHeadParser(Base::Arena& requestArena);

    // 喂入一段输入，consumedBytes 返回本次用掉的字节数；
    // COMPLETE 时停在空行之后，剩下的字节是正文；COMPLETE 或 FAILED 之后不再消耗
    HeadState Feed(Base::TextView input, size_t& consumedBytes);

    // 解析结果
    const HttpHead& Head() const;

    // 失败时的 HTTP 状态码，未失败时为 0
    int ErrorStatus() const;

private:
    // 以 httpStatus 失败，返回 FAILED
    HeadState Reject(int httpStatus);

    // 处理一行（不含 CRLF），返回 false 表示已经失败
    bool FinishLine();

    // 解析请求行
    bool ParseRequestLine(Base::TextView line);

    // 解析一行请求头
    bool ParseHeaderLine(Base::TextView line);

    Base::Arena* arena;
    char* buffer;
    size_t bufferedBytes;
    size_t lineStart;
    size_t headerBytes;
    size_t headerCount;
    bool requestLineDone;
    bool sawCarriageReturn;
    HeadState state;
    int errorStatus;
    HttpHead head;
};

}
