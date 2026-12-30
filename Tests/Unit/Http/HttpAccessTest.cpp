// 访问检查的单元测试：按顺序核对每一步的通过与失败。
// SPDX-License-Identifier: GPL-3.0-only

#include "Support/TestFramework.h"

#include "Base/Arena.h"
#include "Base/Array.h"
#include "Base/Sha256.h"
#include "Base/TextView.h"
#include "Policy/Policy.h"
#include "Transport/Http/HttpAccess.h"
#include "Transport/Http/HttpHeadParser.h"

#include <stddef.h>
#include <string.h>

using Base::Arena;
using Base::Array;
using Base::TextView;
using Policy::ServerConfig;
using Transport::AccessResult;
using Transport::CheckAccess;
using Transport::HttpHead;

namespace {
// 监听地址与端口
const char* const BIND_ADDRESS = "192.168.1.1";
const uint16_t LISTEN_PORT = 8080;

// 固定的测试令牌
const char* const TEST_TOKEN = "test-token";

// 允许的来源
const char* const ALLOWED_ORIGIN = "http://192.168.1.1:3000";

// 默认内存池的参数
const size_t DEFAULT_CHUNK_BYTES = 1024;
const size_t DEFAULT_MAX_BYTES = 1048576;

// 由常量文本构造视图的简写
TextView View(const char* text)
{
    return TextView::FromCString(text);
}

// 测试配置：监听 192.168.1.1:8080，令牌为 "test-token"
struct TestContext {
    Arena arena;
    Array<TextView> origins;
    Array<TextView> hosts;
    ServerConfig config;

    TestContext()
        : arena(DEFAULT_CHUNK_BYTES, DEFAULT_MAX_BYTES)
        , origins(arena)
        , hosts(arena)
    {
        memset(&config, 0, sizeof(config));
        config.enabled = true;
        config.port = LISTEN_PORT;
        config.bindAddress = View(BIND_ADDRESS);
        config.hasToken = true;
        Base::Sha256 hasher;
        hasher.Update(TEST_TOKEN, strlen(TEST_TOKEN));
        hasher.Finish(config.tokenHash);
        config.allowedOrigins = &origins;
        config.allowedHosts = &hosts;
    }

    // 追加允许的来源
    bool AddOrigin(const char* origin)
    {
        return origins.Push(View(origin)).IsOk();
    }

    // 追加允许的主机名
    bool AddHost(const char* host)
    {
        return hosts.Push(View(host)).IsOk();
    }
};

// 构造一个完全通过检查的请求头
HttpHead MakeValidHead()
{
    HttpHead head;
    memset(&head, 0, sizeof(head));
    head.method = View("POST");
    head.path = View("/mcp");
    head.host = View("192.168.1.1");
    head.contentType = View("application/json");
    head.authorization = View("Bearer test-token");
    head.contentLength = 2;
    head.hasContentLength = true;
    return head;
}

// 检查结果是否是某种状态
void ExpectStatus(const AccessResult& result, int httpStatus)
{
    CHECK_INT(httpStatus, result.httpStatus);
}
}

TEST_CASE(HttpAccessAllowed)
{
    TestContext context;
    CHECK(context.AddOrigin(ALLOWED_ORIGIN));
    CHECK(context.AddHost("lan.local"));
    HttpHead head = MakeValidHead();
    head.origin = View(ALLOWED_ORIGIN);
    AccessResult result = CheckAccess(context.config, head);
    ExpectStatus(result, 0);
    CHECK(!result.tokenRejected);
}

TEST_CASE(HttpAccessHostRules)
{
    TestContext context;
    CHECK(context.AddHost("lan.local"));
    // 不带端口
    HttpHead head = MakeValidHead();
    head.host = View("192.168.1.1");
    ExpectStatus(CheckAccess(context.config, head), 0);
    // 带正确端口
    head.host = View("192.168.1.1:8080");
    ExpectStatus(CheckAccess(context.config, head), 0);
    // 带错误端口
    head.host = View("192.168.1.1:8081");
    ExpectStatus(CheckAccess(context.config, head), 403);
    // 不在允许列表中的名字
    head.host = View("evil.example");
    ExpectStatus(CheckAccess(context.config, head), 403);
    // 允许列表中的名字，忽略大小写
    head.host = View("LAN.LOCAL");
    ExpectStatus(CheckAccess(context.config, head), 0);
    // 端口不是数字
    head.host = View("192.168.1.1:abc");
    ExpectStatus(CheckAccess(context.config, head), 403);
    // 没有 Host
    head.host = TextView{nullptr, 0};
    ExpectStatus(CheckAccess(context.config, head), 403);
}

TEST_CASE(HttpAccessIpv6Host)
{
    // 监听 fd00::1 时，Host 要写成方括号形式
    Arena arena(DEFAULT_CHUNK_BYTES, DEFAULT_MAX_BYTES);
    Array<TextView> origins(arena);
    ServerConfig config;
    memset(&config, 0, sizeof(config));
    config.enabled = true;
    config.port = LISTEN_PORT;
    config.bindAddress = View("fd00::1");
    config.hasToken = true;
    Base::Sha256 hasher;
    hasher.Update(TEST_TOKEN, strlen(TEST_TOKEN));
    hasher.Finish(config.tokenHash);
    config.allowedOrigins = &origins;
    config.allowedHosts = nullptr;
    HttpHead head = MakeValidHead();
    head.host = View("[fd00::1]:8080");
    ExpectStatus(CheckAccess(config, head), 0);
    head.host = View("[fd00::1]:9");
    ExpectStatus(CheckAccess(config, head), 403);
    // 不带方括号
    head.host = View("fd00::1");
    ExpectStatus(CheckAccess(config, head), 403);
    // allowedHosts 为 nullptr 时按空列表处理
    head.host = View("[fd00::2]:8080");
    ExpectStatus(CheckAccess(config, head), 403);
    // 不带端口的方括号形式也能通过
    head.host = View("[fd00::1]");
    ExpectStatus(CheckAccess(config, head), 0);
    // 方括号里不是 IPv6 地址要拒绝
    head.host = View("[lan.local]");
    ExpectStatus(CheckAccess(config, head), 403);
}

TEST_CASE(HttpAccessPathRules)
{
    TestContext context;
    HttpHead head = MakeValidHead();
    // 带查询参数也是 404
    head.path = View("/mcp?x=1");
    ExpectStatus(CheckAccess(context.config, head), 404);
    // 其他路径
    head.path = View("/other");
    ExpectStatus(CheckAccess(context.config, head), 404);
    head.path = View("/");
    ExpectStatus(CheckAccess(context.config, head), 404);
    // 正确路径
    head.path = View("/mcp");
    ExpectStatus(CheckAccess(context.config, head), 0);
}

TEST_CASE(HttpAccessOriginRules)
{
    TestContext context;
    // 没有 Origin 时允许
    HttpHead head = MakeValidHead();
    head.origin = TextView{nullptr, 0};
    ExpectStatus(CheckAccess(context.config, head), 0);
    // allowedOrigins 为空
    context.config.allowedOrigins = nullptr;
    head.origin = View(ALLOWED_ORIGIN);
    ExpectStatus(CheckAccess(context.config, head), 403);
    // allowedOrigins 为 nullptr 时为空 Origin 也拒绝
    head.origin = TextView{"", 0};
    ExpectStatus(CheckAccess(context.config, head), 403);
    // 允许列表中的来源
    TestContext secondContext;
    CHECK(secondContext.AddOrigin(ALLOWED_ORIGIN));
    head.origin = View(ALLOWED_ORIGIN);
    ExpectStatus(CheckAccess(secondContext.config, head), 0);
    // 不完全相同就要拒绝
    head.origin = View("http://192.168.1.1:3001");
    ExpectStatus(CheckAccess(secondContext.config, head), 403);
    // Origin 与 Host 同时错误时返回 Host 的错误
    head.host = View("evil.example");
    ExpectStatus(CheckAccess(secondContext.config, head), 403);
    // Host 通过、路径错误、Origin 也错误时返回路径的错误
    head.host = View("192.168.1.1");
    head.path = View("/other");
    ExpectStatus(CheckAccess(secondContext.config, head), 404);
}

TEST_CASE(HttpAccessTokenRules)
{
    TestContext context;
    HttpHead head = MakeValidHead();
    // 没有 Authorization：tokenRejected 为 false
    head.authorization = TextView{nullptr, 0};
    AccessResult result = CheckAccess(context.config, head);
    ExpectStatus(result, 401);
    CHECK(!result.tokenRejected);
    // 格式不对：tokenRejected 为 true
    head.authorization = View("Basic abc");
    result = CheckAccess(context.config, head);
    ExpectStatus(result, 401);
    CHECK(result.tokenRejected);
    // 方案与令牌之间没有空格
    head.authorization = View("Bearertest-token");
    result = CheckAccess(context.config, head);
    ExpectStatus(result, 401);
    CHECK(result.tokenRejected);
    // 令牌为空
    head.authorization = View("Bearer ");
    result = CheckAccess(context.config, head);
    ExpectStatus(result, 401);
    CHECK(result.tokenRejected);
    head.authorization = View("Bearer");
    result = CheckAccess(context.config, head);
    ExpectStatus(result, 401);
    CHECK(result.tokenRejected);
    // 令牌内容不对
    head.authorization = View("Bearer wrong-token");
    result = CheckAccess(context.config, head);
    ExpectStatus(result, 401);
    CHECK(result.tokenRejected);
    // 方案不区分大小写，多个空格也可以
    head.authorization = View("bearer   test-token");
    result = CheckAccess(context.config, head);
    ExpectStatus(result, 0);
    CHECK(!result.tokenRejected);
    // 没有配置令牌时一律 401 且不算令牌错误
    head.authorization = View("Bearer test-token");
    context.config.hasToken = false;
    result = CheckAccess(context.config, head);
    ExpectStatus(result, 401);
    CHECK(!result.tokenRejected);
}

TEST_CASE(HttpAccessMethodAndTypeRules)
{
    TestContext context;
    HttpHead head = MakeValidHead();
    // 方法不是 POST
    head.method = View("GET");
    AccessResult result = CheckAccess(context.config, head);
    ExpectStatus(result, 405);
    CHECK(!result.tokenRejected);
    // 内容类型不对
    head.method = View("POST");
    head.contentType = View("text/plain");
    ExpectStatus(CheckAccess(context.config, head), 415);
    // 内容类型缺少
    head.contentType = TextView{nullptr, 0};
    ExpectStatus(CheckAccess(context.config, head), 415);
    // 内容类型带参数并忽略大小写
    head.contentType = View(" Application/JSON ; charset=utf-8");
    ExpectStatus(CheckAccess(context.config, head), 0);
    // 内容类型以分号开头
    head.contentType = View("; charset=utf-8");
    ExpectStatus(CheckAccess(context.config, head), 415);
}

TEST_CASE(HttpAccessContentLengthRules)
{
    TestContext context;
    HttpHead head = MakeValidHead();
    // 没有 Content-Length
    head.hasContentLength = false;
    ExpectStatus(CheckAccess(context.config, head), 411);
    // 超过上限
    head.hasContentLength = true;
    head.contentLength = Transport::MAX_BODY_BYTES + 1;
    ExpectStatus(CheckAccess(context.config, head), 413);
    // 恰好等于上限可以接受
    head.contentLength = Transport::MAX_BODY_BYTES;
    ExpectStatus(CheckAccess(context.config, head), 0);
    // 没有 Content-Length 且方法不对时返回方法错误
    head.hasContentLength = false;
    head.method = View("GET");
    ExpectStatus(CheckAccess(context.config, head), 405);
}

TEST_CASE(HttpAccessOrderOfErrors)
{
    TestContext context;
    // 所有条件都不对时，返回顺序最靠前的 Host 错误
    HttpHead head;
    memset(&head, 0, sizeof(head));
    head.method = View("GET");
    head.path = View("/other");
    head.host = View("evil.example");
    head.origin = View("http://bad");
    head.contentType = View("text/plain");
    head.hasContentLength = false;
    AccessResult result = CheckAccess(context.config, head);
    ExpectStatus(result, 403);
    // 只修正 Host 后返回路径错误
    head.host = View("192.168.1.1");
    ExpectStatus(CheckAccess(context.config, head), 404);
    // 只修正路径后返回来源错误
    head.path = View("/mcp");
    ExpectStatus(CheckAccess(context.config, head), 403);
    // 去掉 Origin 后返回令牌错误（没有 Authorization，tokenRejected 为 false）
    head.origin = TextView{nullptr, 0};
    result = CheckAccess(context.config, head);
    ExpectStatus(result, 401);
    CHECK(!result.tokenRejected);
    // 修正令牌后返回方法错误
    head.authorization = View("Bearer test-token");
    ExpectStatus(CheckAccess(context.config, head), 405);
    // 修正方法后返回类型错误
    head.method = View("POST");
    ExpectStatus(CheckAccess(context.config, head), 415);
    // 修正类型后返回正文长度错误
    head.contentType = View("application/json");
    ExpectStatus(CheckAccess(context.config, head), 411);
}

TEST_CASE(HttpAccessWithParsedHead)
{
    // 把解析结果直接交给 CheckAccess
    TestContext context;
    Arena arena(DEFAULT_CHUNK_BYTES, DEFAULT_MAX_BYTES);
    Transport::HttpHeadParser parser(arena);
    TextView input = View(
        "POST /mcp HTTP/1.1\r\n"
        "Host: 192.168.1.1:8080\r\n"
        "Authorization: bearer test-token\r\n"
        "Content-Type: application/json; charset=utf-8\r\n"
        "Content-Length: 2\r\n"
        "\r\n"
        "{}");
    size_t consumedBytes = 0;
    CHECK(parser.Feed(input, consumedBytes) == Transport::HeadState::COMPLETE);
    AccessResult result = CheckAccess(context.config, parser.Head());
    ExpectStatus(result, 0);
    CHECK(!result.tokenRejected);
}
