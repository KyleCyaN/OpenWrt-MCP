// HTTP 服务的集成测试：真实 socket、端口 0，子进程运行 Run。
// SPDX-License-Identifier: GPL-3.0-only

#include "Support/TestFramework.h"

#include "Base/Arena.h"
#include "Base/Sha256.h"
#include "Base/TextBuffer.h"
#include "Base/TextView.h"
#include "Policy/Policy.h"
#include "Transport/Http/HttpServer.h"
#include "Transport/Transport.h"

#include <arpa/inet.h>
#include <errno.h>
#include <netinet/in.h>
#include <poll.h>
#include <signal.h>
#include <stddef.h>
#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/socket.h>
#include <sys/types.h>
#include <sys/wait.h>
#include <time.h>
#include <unistd.h>

using Base::Status;
using Base::StatusCode;
using Base::TextView;
using Policy::ServerConfig;
using Transport::HttpServer;
using Transport::MessageHandler;
using Transport::RequestInfo;
using Transport::ResponseInfo;

namespace {
// 响应缓冲的上限
const size_t MAX_RESPONSE_BYTES = 65536;

// 请求缓冲的上限
const size_t MAX_REQUEST_BYTES = 4096;

// 同时占用连接的慢请求数量
const int SLOW_COUNT = 4;

// 等待响应的时间
const int RESPONSE_WAIT_MS = 5000;
const int SLOW_RESPONSE_WAIT_MS = 15000;
// 超时用例允许的时间范围
const int TIMEOUT_MIN_MS = 9000;
const int TIMEOUT_MAX_MS = 13000;

// 测试用令牌
const char* const TEST_TOKEN = "test-token";

// 每个请求之后父进程回收子进程需要时间，等待对方关闭连接后再等这么久
const int REAP_WAIT_MS = 20;

// 慢请求的持续时间，必须小于响应等待时间
const int SLOW_SLEEP_MS = 2000;

// 由常量文本构造视图的简写
TextView View(const char* text)
{
    return TextView::FromCString(text);
}

// 当前单调时刻（毫秒）
int64_t NowMs()
{
    struct timespec now;
    clock_gettime(CLOCK_MONOTONIC, &now);
    return static_cast<int64_t>(now.tv_sec) * 1000 + static_cast<int64_t>(now.tv_nsec / 1000000);
}

// 睡眠指定的毫秒数
void SleepMs(int milliseconds)
{
    struct timespec waitTime;
    waitTime.tv_sec = milliseconds / 1000;
    waitTime.tv_nsec = static_cast<long>((milliseconds % 1000) * 1000000);
    nanosleep(&waitTime, nullptr);
}

// 测试处理器：正文为 "crash" 时 abort，为 "slow" 时睡眠 2 秒，其他情况原样返回正文
class TestHandler : public MessageHandler {
public:
    void HandleMessage(Base::Arena& arena, const RequestInfo& request, Base::TextView body, ResponseInfo& response, Base::TextBuffer& output) override
    {
        (void)arena;
        (void)request;
        if (body.Equals(View("crash"))) {
            abort();
        }
        if (body.Equals(View("slow"))) {
            SleepMs(SLOW_SLEEP_MS);
        }
        (void)output.Append(body);
        response.httpStatus = 200;
        response.hasBody = true;
    }
};

// 监听配置：地址来自参数，端口 0，令牌为测试令牌
ServerConfig MakeConfig(const char* bindAddress, bool hasToken)
{
    ServerConfig config;
    memset(&config, 0, sizeof(config));
    config.enabled = true;
    config.port = 0;
    config.bindAddress = View(bindAddress);
    config.hasToken = hasToken;
    if (hasToken) {
        Base::Sha256 hasher;
        hasher.Update(TEST_TOKEN, strlen(TEST_TOKEN));
        hasher.Finish(config.tokenHash);
    }
    config.allowedOrigins = nullptr;
    config.allowedHosts = nullptr;
    return config;
}

// 等待子进程退出并确认退出码为 0；reapedProcessId 是回收到的进程号
bool WaitServerExit(pid_t processId, pid_t& reapedProcessId)
{
    int status = 0;
    for (;;) {
        reapedProcessId = waitpid(processId, &status, 0);
        if (reapedProcessId >= 0 || errno != EINTR) {
            break;
        }
    }
    if (reapedProcessId != processId) {
        return false;
    }
    if (!WIFEXITED(status)) {
        return false;
    }
    return WEXITSTATUS(status) == 0;
}

// 测试用服务器：处理者、服务器对象、子进程与端口
struct TestServer {
    TestHandler handler;
    HttpServer serverObject;
    pid_t processId;
    uint16_t port;

    explicit TestServer(const char* bindAddress)
        : handler()
        , serverObject(MakeConfig(bindAddress, true), handler)
        , processId(-1)
        , port(0)
    {
    }
};

// 启动测试服务器：先在测试进程里 Start（端口 0 由系统分配），再 fork 子进程运行 Run
bool StartTestServer(TestServer& server)
{
    Status startStatus = server.serverObject.Start();
    if (!startStatus.IsOk()) {
        return false;
    }
    // 成功后 config.port 是实际端口
    server.port = server.serverObject.BoundPort();
    pid_t childPid = fork();
    if (childPid < 0) {
        return false;
    }
    if (childPid == 0) {
        // 子进程里运行事件循环，退出码就是 Run 的返回值
        _exit(server.serverObject.Run());
    }
    server.processId = childPid;
    return true;
}

// 结束测试服务器：发 SIGTERM 并确认退出码为 0
void StopTestServer(TestServer& server)
{
    if (server.processId <= 0) {
        return;
    }
    kill(server.processId, SIGTERM);
    pid_t reapedProcessId = 0;
    bool exitedNormally = WaitServerExit(server.processId, reapedProcessId);
    CHECK(exitedNormally);
    server.processId = -1;
}

// 连接测试服务器；失败返回 -1
int ConnectToServer(uint16_t port)
{
    int fd = socket(AF_INET, SOCK_STREAM | SOCK_CLOEXEC, 0);
    if (fd < 0) {
        return -1;
    }
    struct sockaddr_in address;
    memset(&address, 0, sizeof(address));
    address.sin_family = AF_INET;
    address.sin_port = htons(port);
    if (inet_pton(AF_INET, "127.0.0.1", &address.sin_addr) != 1) {
        close(fd);
        return -1;
    }
    for (;;) {
        int result = connect(fd, reinterpret_cast<const struct sockaddr*>(&address), sizeof(address));
        if (result == 0) {
            return fd;
        }
        if (errno != EINTR) {
            close(fd);
            return -1;
        }
    }
}

// 把数据全部写入描述符
bool SendAllBytes(int fd, const char* data, size_t length)
{
    size_t sent = 0;
    while (sent < length) {
        ssize_t written = send(fd, data + sent, length - sent, MSG_NOSIGNAL);
        if (written < 0) {
            if (errno == EINTR) {
                continue;
            }
            return false;
        }
        sent += static_cast<size_t>(written);
    }
    return true;
}

// 等待描述符可读
bool WaitReadable(int fd, int timeoutMs)
{
    int64_t deadlineMs = NowMs() + timeoutMs;
    for (;;) {
        int64_t remaining = deadlineMs - NowMs();
        if (remaining <= 0) {
            return false;
        }
        struct pollfd descriptor;
        descriptor.fd = fd;
        descriptor.events = POLLIN;
        descriptor.revents = 0;
        int ready = poll(&descriptor, 1, static_cast<int>(remaining));
        if (ready > 0) {
            return true;
        }
        if (ready < 0 && errno != EINTR) {
            return false;
        }
    }
}

// 读取响应直到对方关闭；返回读取到的字节数
size_t ReadResponse(int fd, char* buffer, size_t capacity, int timeoutMs)
{
    int64_t deadlineMs = NowMs() + timeoutMs;
    size_t total = 0;
    while (total + 1 < capacity) {
        int64_t remaining = deadlineMs - NowMs();
        if (remaining <= 0) {
            break;
        }
        if (!WaitReadable(fd, static_cast<int>(remaining))) {
            continue;
        }
        ssize_t received = recv(fd, buffer + total, capacity - 1 - total, 0);
        if (received < 0) {
            if (errno == EINTR) {
                continue;
            }
            break;
        }
        if (received == 0) {
            break;
        }
        total += static_cast<size_t>(received);
    }
    buffer[total] = '\0';
    return total;
}

// 响应文本是否包含某段文本
bool ResponseContains(const char* response, const char* needle)
{
    return strstr(response, needle) != nullptr;
}

// 解析响应中的状态码；解析失败返回 0
int ResponseStatus(const char* response)
{
    if (strncmp(response, "HTTP/1.1 ", 9) != 0) {
        return 0;
    }
    int value = 0;
    for (size_t index = 9; response[index] >= '0' && response[index] <= '9'; ++index) {
        value = value * 10 + (response[index] - '0');
    }
    return value;
}

// 响应正文的起点；找不到空行返回 nullptr
const char* ResponseBody(const char* response)
{
    const char* found = strstr(response, "\r\n\r\n");
    if (found == nullptr) {
        return nullptr;
    }
    return found + 4;
}

// 发送一个完整请求并读取响应；返回响应字节数
size_t Exchange(uint16_t port, const char* request, char* response, size_t capacity, int timeoutMs)
{
    int fd = ConnectToServer(port);
    if (fd < 0) {
        return 0;
    }
    (void)SendAllBytes(fd, request, strlen(request));
    size_t total = ReadResponse(fd, response, capacity, timeoutMs);
    close(fd);
    return total;
}

// 写出一段文本
void AppendText(char* buffer, size_t capacity, size_t& length, const char* text)
{
    size_t textLength = strlen(text);
    if (length + textLength + 1 >= capacity) {
        return;
    }
    memcpy(buffer + length, text, textLength);
    length += textLength;
    buffer[length] = '\0';
}

// 构造一个发往 127.0.0.1 的 POST 请求；token 为 nullptr 时不带 Authorization
void BuildPost(char* request, size_t capacity, const char* token, const char* body)
{
    char number[32];
    size_t length = 0;
    request[0] = '\0';
    AppendText(request, capacity, length, "POST /mcp HTTP/1.1\r\nHost: 127.0.0.1\r\n");
    if (token != nullptr) {
        AppendText(request, capacity, length, "Authorization: Bearer ");
        AppendText(request, capacity, length, token);
        AppendText(request, capacity, length, "\r\n");
    }
    AppendText(request, capacity, length, "Content-Type: application/json\r\nContent-Length: ");
    snprintf(number, sizeof(number), "%u\r\n\r\n", static_cast<unsigned int>(strlen(body)));
    AppendText(request, capacity, length, number);
    AppendText(request, capacity, length, body);
}

// 发出一个带令牌的 POST 请求并核对状态与正文；返回响应是否可解析
bool SendPostAndCheck(uint16_t port, const char* body, int expectedStatus, const char* expectedBody, char* response)
{
    char request[MAX_REQUEST_BYTES];
    BuildPost(request, sizeof(request), TEST_TOKEN, body);
    size_t total = Exchange(port, request, response, MAX_RESPONSE_BYTES, RESPONSE_WAIT_MS);
    bool ok = total > 0;
    CHECK(ok);
    if (!ok) {
        return false;
    }
    CHECK_INT(expectedStatus, ResponseStatus(response));
    if (expectedBody != nullptr) {
        const char* responseBody = ResponseBody(response);
        CHECK(responseBody != nullptr);
        if (responseBody != nullptr) {
            CHECK_TEXT(expectedBody, responseBody);
        }
    }
    // 等待父进程回收子进程
    SleepMs(REAP_WAIT_MS);
    return true;
}
}

TEST_CASE(HttpServerStartRejectsBadConfig)
{
    TestHandler handler;
    // 没有令牌
    ServerConfig noTokenConfig = MakeConfig("127.0.0.1", false);
    HttpServer noTokenServer(noTokenConfig, handler);
    Status status = noTokenServer.Start();
    CHECK(status.code == StatusCode::PERMISSION_DENIED);
    CHECK_TEXT("no access token is configured", status.message);
    // 全零地址、空地址、不是 IP 的地址
    const char* badAddresses[] = {"0.0.0.0", "::", "", "lan", "::ffff:0.0.0.0"};
    for (size_t index = 0; index < sizeof(badAddresses) / sizeof(badAddresses[0]); ++index) {
        ServerConfig config = MakeConfig(badAddresses[index], true);
        HttpServer server(config, handler);
        Status result = server.Start();
        CHECK(result.code == StatusCode::INVALID_ARGUMENT);
        CHECK_TEXT("bind address must be a specific local address", result.message);
    }
}

TEST_CASE(HttpServerRunWithoutStart)
{
    TestHandler handler;
    ServerConfig config = MakeConfig("127.0.0.1", true);
    HttpServer server(config, handler);
    // 没有先 Start 成功就返回 71
    CHECK_INT(71, server.Run());
}

TEST_CASE(HttpServerNormalRequest)
{
    TestServer server("127.0.0.1");
    CHECK(StartTestServer(server));
    char* response = static_cast<char*>(malloc(MAX_RESPONSE_BYTES));
    CHECK(response != nullptr);
    if (response != nullptr && server.processId > 0) {
        // 正常 POST 得到 200 和相同正文，响应含 Connection: close
        (void)SendPostAndCheck(server.port, "{\"ok\":true}", 200, "{\"ok\":true}", response);
        CHECK(ResponseContains(response, "Connection: close"));
        CHECK(ResponseContains(response, "Cache-Control: no-store"));
        CHECK(ResponseContains(response, "Content-Type: application/json"));

        // 没有令牌得到 401 和 WWW-Authenticate
        char request[MAX_REQUEST_BYTES];
        BuildPost(request, sizeof(request), nullptr, "{}");
        size_t total = Exchange(server.port, request, response, MAX_RESPONSE_BYTES, RESPONSE_WAIT_MS);
        CHECK(total > 0);
        CHECK_INT(401, ResponseStatus(response));
        CHECK(ResponseContains(response, "WWW-Authenticate: Bearer"));
        SleepMs(REAP_WAIT_MS);

        // GET 得到 405 和 Allow
        size_t length = 0;
        request[0] = '\0';
        AppendText(request, sizeof(request), length, "GET /mcp HTTP/1.1\r\nHost: 127.0.0.1\r\nAuthorization: Bearer ");
        AppendText(request, sizeof(request), length, TEST_TOKEN);
        AppendText(request, sizeof(request), length, "\r\n\r\n");
        total = Exchange(server.port, request, response, MAX_RESPONSE_BYTES, RESPONSE_WAIT_MS);
        CHECK(total > 0);
        CHECK_INT(405, ResponseStatus(response));
        CHECK(ResponseContains(response, "Allow: POST"));
        SleepMs(REAP_WAIT_MS);

        // "crash" 之后，下一个正常请求得到 200
        BuildPost(request, sizeof(request), TEST_TOKEN, "crash");
        total = Exchange(server.port, request, response, MAX_RESPONSE_BYTES, RESPONSE_WAIT_MS);
        (void)total;
        SleepMs(REAP_WAIT_MS);
        (void)SendPostAndCheck(server.port, "{\"after\":1}", 200, "{\"after\":1}", response);
        free(response);
    }
    StopTestServer(server);
}

TEST_CASE(HttpServerChunkedBodyAndContinue)
{
    TestServer server("127.0.0.1");
    CHECK(StartTestServer(server));
    char* response = static_cast<char*>(malloc(MAX_RESPONSE_BYTES));
    CHECK(response != nullptr);
    if (response != nullptr && server.processId > 0) {
        // 正文分三次、每次间隔 50 毫秒发送
        int fd = ConnectToServer(server.port);
        CHECK(fd >= 0);
        if (fd >= 0) {
            char head[MAX_REQUEST_BYTES];
            size_t headLength = 0;
            head[0] = '\0';
            AppendText(head, sizeof(head), headLength, "POST /mcp HTTP/1.1\r\nHost: 127.0.0.1\r\nAuthorization: Bearer ");
            AppendText(head, sizeof(head), headLength, TEST_TOKEN);
            AppendText(head, sizeof(head), headLength,
                "\r\nContent-Type: application/json\r\nContent-Length: 3\r\n\r\n");
            CHECK(SendAllBytes(fd, head, strlen(head)));
            SleepMs(50);
            CHECK(SendAllBytes(fd, "a", 1));
            SleepMs(50);
            CHECK(SendAllBytes(fd, "b", 1));
            SleepMs(50);
            CHECK(SendAllBytes(fd, "c", 1));
            size_t total = ReadResponse(fd, response, MAX_RESPONSE_BYTES, RESPONSE_WAIT_MS);
            close(fd);
            CHECK(total > 0);
            CHECK_INT(200, ResponseStatus(response));
            const char* body = ResponseBody(response);
            CHECK(body != nullptr);
            if (body != nullptr) {
                CHECK_TEXT("abc", body);
            }
        }
        SleepMs(REAP_WAIT_MS);

        // Expect: 100-continue 先得到 100 再得到 200
        fd = ConnectToServer(server.port);
        CHECK(fd >= 0);
        if (fd >= 0) {
            char head[MAX_REQUEST_BYTES];
            size_t headLength = 0;
            head[0] = '\0';
            AppendText(head, sizeof(head), headLength, "POST /mcp HTTP/1.1\r\nHost: 127.0.0.1\r\nAuthorization: Bearer ");
            AppendText(head, sizeof(head), headLength, TEST_TOKEN);
            AppendText(head, sizeof(head), headLength,
                "\r\nContent-Type: application/json\r\nContent-Length: 4\r\nExpect: 100-continue\r\n\r\n");
            CHECK(SendAllBytes(fd, head, strlen(head)));
            // 读取中间响应 "HTTP/1.1 100 Continue\r\n\r\n"，共 25 字节
            char interim[128];
            size_t interimTotal = 0;
            while (interimTotal < 25) {
                if (!WaitReadable(fd, RESPONSE_WAIT_MS)) {
                    break;
                }
                ssize_t received = recv(fd, interim + interimTotal, sizeof(interim) - 1 - interimTotal, 0);
                if (received <= 0) {
                    break;
                }
                interimTotal += static_cast<size_t>(received);
            }
            interim[interimTotal] = '\0';
            CHECK(interimTotal >= 25);
            CHECK_INT(100, ResponseStatus(interim));
            CHECK(ResponseContains(interim, "100 Continue"));
            // 发送正文并读取最终响应
            CHECK(SendAllBytes(fd, "body", 4));
            size_t total = ReadResponse(fd, response, MAX_RESPONSE_BYTES, RESPONSE_WAIT_MS);
            close(fd);
            CHECK(total > 0);
            CHECK_INT(200, ResponseStatus(response));
            const char* body = ResponseBody(response);
            CHECK(body != nullptr);
            if (body != nullptr) {
                CHECK_TEXT("body", body);
            }
        }
        SleepMs(REAP_WAIT_MS);
        free(response);
    }
    StopTestServer(server);
}

TEST_CASE(HttpServerChildLimit)
{
    TestServer server("127.0.0.1");
    CHECK(StartTestServer(server));
    char* response = static_cast<char*>(malloc(MAX_RESPONSE_BYTES));
    CHECK(response != nullptr);
    if (response != nullptr && server.processId > 0) {
        // 4 个 "slow" 请求进行中时，第 5 个请求得到 503
        int slowFds[SLOW_COUNT];
        char slowRequest[MAX_REQUEST_BYTES];
        BuildPost(slowRequest, sizeof(slowRequest), TEST_TOKEN, "slow");
        for (int index = 0; index < SLOW_COUNT; ++index) {
            slowFds[index] = ConnectToServer(server.port);
            CHECK(slowFds[index] >= 0);
            if (slowFds[index] >= 0) {
                CHECK(SendAllBytes(slowFds[index], slowRequest, strlen(slowRequest)));
            }
        }
        // 等 4 个子进程都建立起来
        SleepMs(200);
        char normalRequest[MAX_REQUEST_BYTES];
        BuildPost(normalRequest, sizeof(normalRequest), TEST_TOKEN, "{}");
        size_t total = Exchange(server.port, normalRequest, response, MAX_RESPONSE_BYTES, RESPONSE_WAIT_MS);
        CHECK(total > 0);
        CHECK_INT(503, ResponseStatus(response));
        // 读完 4 个 slow 请求的响应并关闭连接
        for (int index = 0; index < SLOW_COUNT; ++index) {
            if (slowFds[index] < 0) {
                continue;
            }
            total = ReadResponse(slowFds[index], response, MAX_RESPONSE_BYTES, SLOW_RESPONSE_WAIT_MS);
            close(slowFds[index]);
            CHECK(total > 0);
            CHECK_INT(200, ResponseStatus(response));
        }
        SleepMs(REAP_WAIT_MS);
        // 它们结束后又能得到 200
        (void)SendPostAndCheck(server.port, "{}", 200, "{}", response);
        free(response);
    }
    StopTestServer(server);
}

TEST_CASE(HttpServerTokenFailuresBlocked)
{
    TestServer server("127.0.0.1");
    CHECK(StartTestServer(server));
    char* response = static_cast<char*>(malloc(MAX_RESPONSE_BYTES));
    CHECK(response != nullptr);
    if (response != nullptr && server.processId > 0) {
        // 连续 10 次错误令牌各得到 401；计数显式累加
        int sentFailures = 0;
        while (sentFailures < 10) {
            char request[MAX_REQUEST_BYTES];
            BuildPost(request, sizeof(request), "wrong-token", "{}");
            size_t total = Exchange(server.port, request, response, MAX_RESPONSE_BYTES, RESPONSE_WAIT_MS);
            CHECK(total > 0);
            CHECK_INT(401, ResponseStatus(response));
            // 等待父进程回收子进程并记录失败
            SleepMs(REAP_WAIT_MS);
            ++sentFailures;
        }
        // 之后正确令牌也得到 429
        char finalRequest[MAX_REQUEST_BYTES];
        BuildPost(finalRequest, sizeof(finalRequest), TEST_TOKEN, "{}");
        size_t finalTotal = Exchange(server.port, finalRequest, response, MAX_RESPONSE_BYTES, RESPONSE_WAIT_MS);
        CHECK(finalTotal > 0);
        CHECK_INT(429, ResponseStatus(response));
        SleepMs(REAP_WAIT_MS);
        free(response);
    }
    StopTestServer(server);
}

TEST_CASE(HttpServerRequestTimeout)
{
    TestServer server("127.0.0.1");
    CHECK(StartTestServer(server));
    char* response = static_cast<char*>(malloc(MAX_RESPONSE_BYTES));
    CHECK(response != nullptr);
    if (response != nullptr && server.processId > 0) {
        int fd = ConnectToServer(server.port);
        CHECK(fd >= 0);
        if (fd >= 0) {
            // 只连接不发数据，约 10 秒后得到 408
            int64_t startMs = NowMs();
            size_t total = ReadResponse(fd, response, MAX_RESPONSE_BYTES, TIMEOUT_MAX_MS + 2000);
            int64_t elapsedMs = NowMs() - startMs;
            close(fd);
            CHECK(total > 0);
            CHECK_INT(408, ResponseStatus(response));
            // 允许 9 到 13 秒
            CHECK(elapsedMs >= TIMEOUT_MIN_MS);
            CHECK(elapsedMs <= TIMEOUT_MAX_MS);
        }
        SleepMs(REAP_WAIT_MS);
        free(response);
    }
    StopTestServer(server);
}

TEST_CASE(HttpServerSplitHead)
{
    TestServer server("127.0.0.1");
    CHECK(StartTestServer(server));
    char* response = static_cast<char*>(malloc(MAX_RESPONSE_BYTES));
    CHECK(response != nullptr);
    if (response != nullptr && server.processId > 0) {
        // 请求头分三次发送，每次间隔 50 毫秒，检查分块到达时不会解析错
        char request[MAX_REQUEST_BYTES];
        BuildPost(request, sizeof(request), TEST_TOKEN, "{}");
        size_t requestLength = strlen(request);
        int fd = ConnectToServer(server.port);
        CHECK(fd >= 0);
        if (fd >= 0) {
            // 第一段是前 10 个字节，第二段到第 40 个字节，第三段是剩下的全部
            size_t firstEnd = 10;
            size_t secondEnd = 40;
            CHECK(requestLength > secondEnd);
            CHECK(SendAllBytes(fd, request, firstEnd));
            SleepMs(50);
            CHECK(SendAllBytes(fd, request + firstEnd, secondEnd - firstEnd));
            SleepMs(50);
            CHECK(SendAllBytes(fd, request + secondEnd, requestLength - secondEnd));
            size_t total = ReadResponse(fd, response, MAX_RESPONSE_BYTES, RESPONSE_WAIT_MS);
            close(fd);
            CHECK(total > 0);
            CHECK_INT(200, ResponseStatus(response));
            const char* body = ResponseBody(response);
            CHECK(body != nullptr);
            if (body != nullptr) {
                CHECK_TEXT("{}", body);
            }
        }
        SleepMs(REAP_WAIT_MS);
        free(response);
    }
    StopTestServer(server);
}
