// 请求头解析器的单元测试：合法请求、分块输入、各条拒绝规则与上限。
// SPDX-License-Identifier: GPL-3.0-only

#include "Support/TestFramework.h"

#include "Base/Arena.h"
#include "Base/Runtime.h"
#include "Base/TextView.h"
#include "Transport/Http/HttpHeadParser.h"

#include <stddef.h>
#include <stdint.h>
#include <stdlib.h>
#include <string.h>

using Base::Arena;
using Base::TextView;
using Transport::HeadState;
using Transport::HttpHead;
using Transport::HttpHeadParser;

namespace {
// 默认内存池的块大小与总量上限
const size_t DEFAULT_CHUNK_BYTES = 4096;
const size_t DEFAULT_MAX_BYTES = 1048576;

// 由常量文本构造视图的简写
TextView View(const char* text)
{
    return TextView::FromCString(text);
}

// 合法请求，正文的第一个字节紧跟空行之后
const char* const VALID_REQUEST =
    "POST /mcp HTTP/1.1\r\n"
    "Host: 192.168.1.1\r\n"
    "Content-Type: application/json\r\n"
    "Content-Length: 2\r\n"
    "MCP-Protocol-Version: 2025-06-18\r\n"
    "Mcp-Method: tools/call\r\n"
    "Mcp-Name: system_info\r\n"
    "\r\n"
    "{}trailing";

// 合法请求头部分的长度，也就是一次输入时应消耗的字节数
const size_t VALID_REQUEST_HEAD_BYTES = 173;

// 在内存池上创建解析器并逐字节喂入，返回最终状态
HeadState ParseByteByByte(Arena& arena, const char* text, size_t length, HttpHeadParser*& parserOut, size_t& totalConsumed)
{
    HttpHeadParser* parser = static_cast<HttpHeadParser*>(arena.Allocate(sizeof(HttpHeadParser), alignof(HttpHeadParser)));
    parser = new (parser) HttpHeadParser(arena);
    parserOut = parser;
    totalConsumed = 0;
    HeadState state = HeadState::NEED_MORE;
    for (size_t index = 0; index < length; ++index) {
        TextView input;
        input.data = text + index;
        input.length = 1;
        size_t consumedBytes = 0;
        state = parser->Feed(input, consumedBytes);
        totalConsumed += consumedBytes;
        if (state != HeadState::NEED_MORE) {
            break;
        }
    }
    return state;
}

// 整块解析一段请求：返回最终状态，errorStatus 与 consumedBytes 写入输出参数
HeadState ParseWithStatus(const char* text, size_t length, int& errorStatus, size_t& consumedBytes)
{
    Arena arena(DEFAULT_CHUNK_BYTES, DEFAULT_MAX_BYTES);
    HttpHeadParser parser(arena);
    TextView input;
    input.data = text;
    input.length = length;
    HeadState state = parser.Feed(input, consumedBytes);
    errorStatus = parser.ErrorStatus();
    return state;
}

// 整块解析一段以 0 结尾的请求并返回最终状态
HeadState ParseText(const char* text, int& errorStatus)
{
    size_t consumedBytes = 0;
    return ParseWithStatus(text, strlen(text), errorStatus, consumedBytes);
}

// 分配一块可写的文本缓冲，返回整块长度
size_t BuildRequestLine(char* buffer, size_t pathLength)
{
    size_t length = 0;
    const char* prefix = "POST ";
    size_t prefixLength = strlen(prefix);
    memcpy(buffer, prefix, prefixLength);
    length += prefixLength;
    buffer[length] = '/';
    ++length;
    // pathLength 包含开头的 '/'，从 1 开始填 'a'
    for (size_t index = 1; index < pathLength; ++index) {
        buffer[length] = 'a';
        ++length;
    }
    const char* suffix = " HTTP/1.1\r\nHost: 192.168.1.1\r\n\r\n";
    size_t suffixLength = strlen(suffix);
    memcpy(buffer + length, suffix, suffixLength);
    length += suffixLength;
    return length;
}

// 分配一个含 count 个头的请求，返回整块长度
size_t BuildHeaders(char* buffer, size_t count)
{
    size_t length = 0;
    const char* requestLine = "GET / HTTP/1.1\r\n";
    size_t requestLineLength = strlen(requestLine);
    memcpy(buffer, requestLine, requestLineLength);
    length += requestLineLength;
    for (size_t index = 0; index < count; ++index) {
        const char* name = index == 0 ? "Host: 192.168.1.1\r\n" : "X-Other: v\r\n";
        size_t nameLength = strlen(name);
        memcpy(buffer + length, name, nameLength);
        length += nameLength;
    }
    const char* end = "\r\n";
    memcpy(buffer + length, end, 2);
    length += 2;
    return length;
}

// 写出请求行之后恰好 headerBytes 字节的请求，返回总长度
size_t BuildHeaderBytes(char* buffer, size_t headerBytes)
{
    size_t length = 0;
    const char* requestLine = "GET / HTTP/1.1\r\n";
    memcpy(buffer, requestLine, strlen(requestLine));
    length += strlen(requestLine);
    const char* hostLine = "Host: h\r\n";
    memcpy(buffer + length, hostLine, strlen(hostLine));
    length += strlen(hostLine);
    const char* namePrefix = "X-A: ";
    memcpy(buffer + length, namePrefix, strlen(namePrefix));
    length += strlen(namePrefix);
    // 请求行之后共 headerBytes 字节，构成是 9 + 5 + 'v' 个数 + 2 + 2
    for (size_t index = 0; index < headerBytes - 18; ++index) {
        buffer[length] = 'v';
        ++length;
    }
    const char* end = "\r\n\r\n";
    memcpy(buffer + length, end, strlen(end));
    length += strlen(end);
    return length;
}
}

TEST_CASE(HttpParserValidRequest)
{
    Arena arena(DEFAULT_CHUNK_BYTES, DEFAULT_MAX_BYTES);
    HttpHeadParser parser(arena);
    TextView input = View(VALID_REQUEST);
    size_t consumedBytes = 0;
    HeadState state = parser.Feed(input, consumedBytes);
    CHECK(state == HeadState::COMPLETE);
    CHECK_INT(0, parser.ErrorStatus());
    CHECK_UINT(VALID_REQUEST_HEAD_BYTES, consumedBytes);
    // 正文的第一个字节没有被消耗
    CHECK(input.data[consumedBytes] == '{');

    const HttpHead& head = parser.Head();
    CHECK(head.method.Equals(View("POST")));
    CHECK(head.path.Equals(View("/mcp")));
    CHECK(head.host.Equals(View("192.168.1.1")));
    CHECK(head.origin.data == nullptr);
    CHECK(head.authorization.data == nullptr);
    CHECK(head.contentType.Equals(View("application/json")));
    CHECK_UINT(2, head.contentLength);
    CHECK(head.hasContentLength);
    CHECK(!head.expectContinue);
    CHECK(head.protocolVersion.Equals(View("2025-06-18")));
    CHECK(head.methodName.Equals(View("tools/call")));
    CHECK(head.toolName.Equals(View("system_info")));

    // COMPLETE 之后再次 Feed 返回原状态且不消耗字节
    size_t againConsumed = 0;
    TextView again;
    again.data = input.data + consumedBytes;
    again.length = input.length - consumedBytes;
    HeadState againState = parser.Feed(again, againConsumed);
    CHECK(againState == HeadState::COMPLETE);
    CHECK_UINT(0, againConsumed);
}

TEST_CASE(HttpParserSameForChunks)
{
    Arena wholeArena(DEFAULT_CHUNK_BYTES, DEFAULT_MAX_BYTES);
    HttpHeadParser wholeParser(wholeArena);
    TextView wholeInput = View(VALID_REQUEST);
    size_t wholeConsumed = 0;
    HeadState wholeState = wholeParser.Feed(wholeInput, wholeConsumed);

    Arena chunkArena(DEFAULT_CHUNK_BYTES, DEFAULT_MAX_BYTES);
    HttpHeadParser* chunkParser = nullptr;
    size_t chunkConsumed = 0;
    HeadState chunkState = ParseByteByByte(chunkArena, VALID_REQUEST, strlen(VALID_REQUEST), chunkParser, chunkConsumed);

    CHECK(wholeState == HeadState::COMPLETE);
    CHECK(chunkState == wholeState);
    CHECK_INT(wholeParser.ErrorStatus(), chunkParser->ErrorStatus());
    CHECK_UINT(wholeConsumed, chunkConsumed);
    const HttpHead& wholeHead = wholeParser.Head();
    const HttpHead& chunkHead = chunkParser->Head();
    CHECK(wholeHead.method.Equals(chunkHead.method));
    CHECK(wholeHead.path.Equals(chunkHead.path));
    CHECK(wholeHead.host.Equals(chunkHead.host));
    CHECK(wholeHead.contentType.Equals(chunkHead.contentType));
    CHECK_UINT(wholeHead.contentLength, chunkHead.contentLength);
    CHECK(wholeHead.hasContentLength == chunkHead.hasContentLength);
    CHECK(wholeHead.expectContinue == chunkHead.expectContinue);
    CHECK(wholeHead.protocolVersion.Equals(chunkHead.protocolVersion));
    CHECK(wholeHead.methodName.Equals(chunkHead.methodName));
    CHECK(wholeHead.toolName.Equals(chunkHead.toolName));
    CHECK(chunkHead.origin.data == nullptr);
    CHECK(chunkHead.authorization.data == nullptr);
}

TEST_CASE(HttpParserRejectRules)
{
    int errorStatus = 0;
    // 单独的 LF
    CHECK(ParseText("GET / HTTP/1.1\nHost: h\r\n\r\n", errorStatus) == HeadState::FAILED);
    CHECK_INT(400, errorStatus);
    // 后面不是 LF 的 CR
    CHECK(ParseText("GET / HTTP/1.1\rXHost: h\r\n\r\n", errorStatus) == HeadState::FAILED);
    CHECK_INT(400, errorStatus);
    // 开头的空行
    CHECK(ParseText("\r\nGET / HTTP/1.1\r\nHost: h\r\n\r\n", errorStatus) == HeadState::FAILED);
    CHECK_INT(400, errorStatus);
    // 请求行只有一个空格
    CHECK(ParseText("GET /HTTP/1.1\r\nHost: h\r\n\r\n", errorStatus) == HeadState::FAILED);
    CHECK_INT(400, errorStatus);
    // 请求行有三个空格
    CHECK(ParseText("GET / extra HTTP/1.1\r\nHost: h\r\n\r\n", errorStatus) == HeadState::FAILED);
    CHECK_INT(400, errorStatus);
    // 方法不是大写字母
    CHECK(ParseText("get / HTTP/1.1\r\nHost: h\r\n\r\n", errorStatus) == HeadState::FAILED);
    CHECK_INT(400, errorStatus);
    // 方法为空
    CHECK(ParseText(" / HTTP/1.1\r\nHost: h\r\n\r\n", errorStatus) == HeadState::FAILED);
    CHECK_INT(400, errorStatus);
    // 方法超过 16 个字符
    CHECK(ParseText("ABCDEFGHIJKLMNOPQ / HTTP/1.1\r\nHost: h\r\n\r\n", errorStatus) == HeadState::FAILED);
    CHECK_INT(400, errorStatus);
    // 路径为空
    CHECK(ParseText("GET  HTTP/1.1\r\nHost: h\r\n\r\n", errorStatus) == HeadState::FAILED);
    CHECK_INT(400, errorStatus);
    // 路径含 0x7F
    CHECK(ParseText("GET /\x7F HTTP/1.1\r\nHost: h\r\n\r\n", errorStatus) == HeadState::FAILED);
    CHECK_INT(400, errorStatus);
    // 版本不是 HTTP/数字.数字
    CHECK(ParseText("GET / HTTP/1\r\nHost: h\r\n\r\n", errorStatus) == HeadState::FAILED);
    CHECK_INT(400, errorStatus);
    CHECK(ParseText("GET / http/1.1\r\nHost: h\r\n\r\n", errorStatus) == HeadState::FAILED);
    CHECK_INT(400, errorStatus);
    // 版本形如 HTTP/数字.数字 但不是 1.1
    CHECK(ParseText("GET / HTTP/2.0\r\nHost: h\r\n\r\n", errorStatus) == HeadState::FAILED);
    CHECK_INT(505, errorStatus);
    // 没有主机名
    CHECK(ParseText("GET / HTTP/1.1\r\n\r\n", errorStatus) == HeadState::FAILED);
    CHECK_INT(400, errorStatus);
    // 以空格开头的续行
    CHECK(ParseText("GET / HTTP/1.1\r\nHost: h\r\n folded\r\n\r\n", errorStatus) == HeadState::FAILED);
    CHECK_INT(400, errorStatus);
    // 以制表符开头的续行
    CHECK(ParseText("GET / HTTP/1.1\r\nHost: h\r\n\tfolded\r\n\r\n", errorStatus) == HeadState::FAILED);
    CHECK_INT(400, errorStatus);
    // 头名为空
    CHECK(ParseText("GET / HTTP/1.1\r\nHost: h\r\n: v\r\n\r\n", errorStatus) == HeadState::FAILED);
    CHECK_INT(400, errorStatus);
    // 头名与冒号之间有空格
    CHECK(ParseText("GET / HTTP/1.1\r\nHost: h\r\nX-A : v\r\n\r\n", errorStatus) == HeadState::FAILED);
    CHECK_INT(400, errorStatus);
    // 头名含非 tchar 字符
    CHECK(ParseText("GET / HTTP/1.1\r\nHost: h\r\nX(A): v\r\n\r\n", errorStatus) == HeadState::FAILED);
    CHECK_INT(400, errorStatus);
    // 行内没有冒号
    CHECK(ParseText("GET / HTTP/1.1\r\nHost: h\r\nNoColon\r\n\r\n", errorStatus) == HeadState::FAILED);
    CHECK_INT(400, errorStatus);
    // 头值含控制字符
    CHECK(ParseText("GET / HTTP/1.1\r\nHost: h\r\nX-A: a\x01" "b\r\n\r\n", errorStatus) == HeadState::FAILED);
    CHECK_INT(400, errorStatus);
    // 头值含 0x7F
    CHECK(ParseText("GET / HTTP/1.1\r\nHost: h\r\nX-A: a\x7F" "b\r\n\r\n", errorStatus) == HeadState::FAILED);
    CHECK_INT(400, errorStatus);
    // 识别出的头出现两次
    CHECK(ParseText("GET / HTTP/1.1\r\nHost: h\r\nHost: h\r\n\r\n", errorStatus) == HeadState::FAILED);
    CHECK_INT(400, errorStatus);
    CHECK(ParseText("GET / HTTP/1.1\r\nHost: h\r\nMcp-Name: a\r\nmcp-name: b\r\n\r\n", errorStatus) == HeadState::FAILED);
    CHECK_INT(400, errorStatus);
    // Transfer-Encoding
    CHECK(ParseText("GET / HTTP/1.1\r\nHost: h\r\nTransfer-Encoding: chunked\r\n\r\n", errorStatus) == HeadState::FAILED);
    CHECK_INT(501, errorStatus);
    // Content-Length 不是 1 到 10 位数字
    CHECK(ParseText("GET / HTTP/1.1\r\nHost: h\r\nContent-Length: \r\n\r\n", errorStatus) == HeadState::FAILED);
    CHECK_INT(400, errorStatus);
    CHECK(ParseText("GET / HTTP/1.1\r\nHost: h\r\nContent-Length: abc\r\n\r\n", errorStatus) == HeadState::FAILED);
    CHECK_INT(400, errorStatus);
    CHECK(ParseText("GET / HTTP/1.1\r\nHost: h\r\nContent-Length: 12345678901\r\n\r\n", errorStatus) == HeadState::FAILED);
    CHECK_INT(400, errorStatus);
    CHECK(ParseText("GET / HTTP/1.1\r\nHost: h\r\nContent-Length: 1\r\nContent-Length: 2\r\n\r\n", errorStatus) == HeadState::FAILED);
    CHECK_INT(400, errorStatus);
    // Expect 只接受 100-continue
    CHECK(ParseText("GET / HTTP/1.1\r\nHost: h\r\nExpect: other\r\n\r\n", errorStatus) == HeadState::FAILED);
    CHECK_INT(417, errorStatus);
    // 超过 64 个头
    char* manyHeaders = static_cast<char*>(malloc(DEFAULT_MAX_BYTES));
    CHECK(manyHeaders != nullptr);
    size_t manyLength = BuildHeaders(manyHeaders, 65);
    size_t manyConsumed = 0;
    CHECK(ParseWithStatus(manyHeaders, manyLength, errorStatus, manyConsumed) == HeadState::FAILED);
    CHECK_INT(431, errorStatus);
    free(manyHeaders);
}

TEST_CASE(HttpParserRequestLineLimit)
{
    int errorStatus = 0;
    // 请求行恰好 1024 字节可以接受
    char* buffer = static_cast<char*>(malloc(DEFAULT_MAX_BYTES));
    CHECK(buffer != nullptr);
    const char* requestLinePrefix = "POST ";
    const char* requestLineSuffix = " HTTP/1.1";
    size_t overhead = strlen(requestLinePrefix) + strlen(requestLineSuffix);
    size_t pathLength = 1024 - overhead;
    size_t length = BuildRequestLine(buffer, pathLength);
    CHECK_UINT(length, strlen(requestLinePrefix) + pathLength + strlen(requestLineSuffix) + strlen("\r\nHost: 192.168.1.1\r\n\r\n"));
    size_t consumedBytes = 0;
    HeadState state = ParseWithStatus(buffer, length, errorStatus, consumedBytes);
    CHECK(state == HeadState::COMPLETE);
    CHECK_INT(0, errorStatus);

    // 请求行 1025 字节返回 414
    length = BuildRequestLine(buffer, pathLength + 1);
    state = ParseWithStatus(buffer, length, errorStatus, consumedBytes);
    CHECK(state == HeadState::FAILED);
    CHECK_INT(414, errorStatus);
    free(buffer);
}

TEST_CASE(HttpParserHeaderCountLimit)
{
    int errorStatus = 0;
    char* buffer = static_cast<char*>(malloc(DEFAULT_MAX_BYTES));
    CHECK(buffer != nullptr);
    // 64 个头可以接受
    size_t length = BuildHeaders(buffer, 64);
    size_t consumedBytes = 0;
    CHECK(ParseWithStatus(buffer, length, errorStatus, consumedBytes) == HeadState::COMPLETE);
    CHECK_INT(0, errorStatus);
    // 65 个头返回 431（上面的失败用例已验证）
    length = BuildHeaders(buffer, 65);
    CHECK(ParseWithStatus(buffer, length, errorStatus, consumedBytes) == HeadState::FAILED);
    CHECK_INT(431, errorStatus);
    free(buffer);
}

TEST_CASE(HttpParserHeaderFieldsTooLarge)
{
    int errorStatus = 0;
    // 请求行之后的头恰好 8192 字节可以接受，8193 字节返回 431
    char* buffer = static_cast<char*>(malloc(DEFAULT_MAX_BYTES));
    CHECK(buffer != nullptr);
    size_t consumedBytes = 0;
    size_t length = BuildHeaderBytes(buffer, 8192);
    CHECK(ParseWithStatus(buffer, length, errorStatus, consumedBytes) == HeadState::COMPLETE);
    CHECK_INT(0, errorStatus);
    length = BuildHeaderBytes(buffer, 8193);
    CHECK(ParseWithStatus(buffer, length, errorStatus, consumedBytes) == HeadState::FAILED);
    CHECK_INT(431, errorStatus);
    free(buffer);
}

TEST_CASE(HttpParserHeaderNamesIgnoreCase)
{
    // 头名的大小写可以任意变化，识别时不区分大小写
    const char* request =
        "GET / HTTP/1.1\r\n"
        "host: h1\r\n"
        "ORIGIN: http://a\r\n"
        "authorization: Bearer x\r\n"
        "content-type: application/json\r\n"
        "content-length: 5\r\n"
        "mcp-protocol-version: 1\r\n"
        "MCP-METHOD: m\r\n"
        "mcp-NAME: n\r\n"
        "expect: 100-CONTINUE\r\n"
        "\r\n";
    size_t consumedBytes = 0;
    Arena arena(DEFAULT_CHUNK_BYTES, DEFAULT_MAX_BYTES);
    HttpHeadParser parser(arena);
    TextView input = View(request);
    HeadState state = parser.Feed(input, consumedBytes);
    CHECK(state == HeadState::COMPLETE);
    CHECK_INT(0, parser.ErrorStatus());
    const HttpHead& head = parser.Head();
    CHECK(head.host.Equals(View("h1")));
    CHECK(head.origin.Equals(View("http://a")));
    CHECK(head.authorization.Equals(View("Bearer x")));
    CHECK(head.contentType.Equals(View("application/json")));
    CHECK_UINT(5, head.contentLength);
    CHECK(head.hasContentLength);
    CHECK(head.expectContinue);
    CHECK(head.protocolVersion.Equals(View("1")));
    CHECK(head.methodName.Equals(View("m")));
    CHECK(head.toolName.Equals(View("n")));
}

TEST_CASE(HttpParserEmptyOrigin)
{
    Arena arena(DEFAULT_CHUNK_BYTES, DEFAULT_MAX_BYTES);
    HttpHeadParser parser(arena);
    TextView input = View("GET / HTTP/1.1\r\nHost: h\r\nOrigin:\r\n\r\n");
    size_t consumedBytes = 0;
    CHECK(parser.Feed(input, consumedBytes) == HeadState::COMPLETE);
    CHECK_INT(0, parser.ErrorStatus());
    // 空的 Origin 与不存在的 Origin 能区分
    CHECK(parser.Head().origin.data != nullptr);
    CHECK_UINT(0, parser.Head().origin.length);
    CHECK(parser.Head().authorization.data == nullptr);
    CHECK(parser.Head().toolName.data == nullptr);
}

TEST_CASE(HttpParserHugeContentLength)
{
    // 4294967298 超过 32 位 size_t，解析结果不能截断成 2
    Arena arena(DEFAULT_CHUNK_BYTES, DEFAULT_MAX_BYTES);
    HttpHeadParser parser(arena);
    TextView input = View("GET / HTTP/1.1\r\nHost: h\r\nContent-Length: 4294967298\r\n\r\n");
    size_t consumedBytes = 0;
    CHECK(parser.Feed(input, consumedBytes) == HeadState::COMPLETE);
    CHECK_INT(0, parser.ErrorStatus());
    CHECK(parser.Head().contentLength > 1048576);
}

TEST_CASE(HttpParserHeaderValueTrim)
{
    Arena arena(DEFAULT_CHUNK_BYTES, DEFAULT_MAX_BYTES);
    HttpHeadParser parser(arena);
    // 值去掉两端的空格和制表符，可以含 0x80 以上的字节
    TextView input = View("GET / HTTP/1.1\r\nHost: h\r\nX-A: \t \xFF\x80 \t\r\n\r\n");
    size_t consumedBytes = 0;
    CHECK(parser.Feed(input, consumedBytes) == HeadState::COMPLETE);
    CHECK_INT(0, parser.ErrorStatus());
    // 未识别的头被忽略
    const HttpHead& head = parser.Head();
    CHECK(head.method.Equals(View("GET")));
    CHECK(head.path.Equals(View("/")));
    CHECK(head.host.Equals(View("h")));
}

TEST_CASE(HttpParserFeedAfterFailure)
{
    Arena arena(DEFAULT_CHUNK_BYTES, DEFAULT_MAX_BYTES);
    HttpHeadParser parser(arena);
    TextView input = View("BAD\r\n");
    size_t consumedBytes = 0;
    CHECK(parser.Feed(input, consumedBytes) == HeadState::FAILED);
    CHECK_INT(400, parser.ErrorStatus());
    size_t againConsumed = 5;
    TextView again = View("more");
    CHECK(parser.Feed(again, againConsumed) == HeadState::FAILED);
    CHECK_UINT(0, againConsumed);
    CHECK_INT(400, parser.ErrorStatus());
}

TEST_CASE(HttpParserAllocationFailure)
{
    // 内存池太小，构造时分配缓冲失败，第一次 Feed 以 500 失败
    Arena arena(1, 1);
    HttpHeadParser parser(arena);
    TextView input = View("GET / HTTP/1.1\r\nHost: h\r\n\r\n");
    size_t consumedBytes = 0;
    CHECK(parser.Feed(input, consumedBytes) == HeadState::FAILED);
    CHECK_INT(500, parser.ErrorStatus());
    CHECK_UINT(0, consumedBytes);
}
