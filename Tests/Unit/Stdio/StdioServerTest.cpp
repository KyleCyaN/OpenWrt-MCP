// 标准输入输出服务的集成测试：用管道与子进程运行 Run，父进程负责读写。
// SPDX-License-Identifier: GPL-3.0-only

#include "Support/TestFramework.h"

#include "Base/Arena.h"
#include "Base/TextBuffer.h"
#include "Base/TextView.h"
#include "Transport/Stdio/StdioServer.h"
#include "Transport/Transport.h"

#include <errno.h>
#include <poll.h>
#include <signal.h>
#include <stddef.h>
#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/types.h>
#include <sys/wait.h>
#include <time.h>
#include <unistd.h>

using Base::TextBuffer;
using Base::TextView;
using Transport::MessageHandler;
using Transport::RequestInfo;
using Transport::ResponseInfo;
using Transport::StdioServer;

namespace {
// 检查无输出时单次读取的缓冲大小
const size_t PEEK_BUFFER_BYTES = 4096;

// 响应缓冲的上限
const size_t MAX_RESPONSE_BYTES = 4194304;

// 等待响应的时间
const int RESPONSE_WAIT_MS = 10000;

// 单行内容的字节上限
const size_t MAX_LINE_BYTES = 1048576;

// 超长错误与内部错误响应文本
const char* const TOO_LARGE_RESPONSE = "{\"jsonrpc\":\"2.0\",\"error\":{\"code\":-32600,\"message\":\"Message too large\"}}";
const char* const INTERNAL_ERROR_RESPONSE = "{\"jsonrpc\":\"2.0\",\"error\":{\"code\":-32603,\"message\":\"Internal error\"}}";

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

// 测试处理者：正文为 "silent" 时不输出、状态 202；为 "broken" 时不输出、状态 500；其他情况原样返回
class TestHandler : public MessageHandler {
public:
    void HandleMessage(Base::Arena& arena, const RequestInfo& request, Base::TextView body, ResponseInfo& response, TextBuffer& output) override
    {
        (void)arena;
        (void)request;
        if (body.Equals(View("silent"))) {
            response.httpStatus = 202;
            response.hasBody = false;
            return;
        }
        if (body.Equals(View("broken"))) {
            response.httpStatus = 500;
            response.hasBody = false;
            return;
        }
        (void)output.Append(body);
        response.httpStatus = 200;
        response.hasBody = true;
    }
};

// 测试用服务：子进程与该子进程的输入、输出描述符；描述符小于 0 表示已关闭
struct TestServer {
    pid_t childPid;
    int inputFd;
    int outputFd;

    TestServer()
        : childPid(-1)
        , inputFd(-1)
        , outputFd(-1)
    {
    }
};

// 等待描述符可读；返回 false 表示超时或出错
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

// 把全部字节写到描述符
bool SendAll(int fd, const char* data, size_t length)
{
    size_t sent = 0;
    while (sent < length) {
        ssize_t written = write(fd, data + sent, length - sent);
        if (written > 0) {
            sent += static_cast<size_t>(written);
            continue;
        }
        if (written < 0 && errno == EINTR) {
            continue;
        }
        return false;
    }
    return true;
}

// 从描述符读取一行（到换行符为止，不含换行符）；超时或输入结束返回 false
bool ReadLine(int fd, char* buffer, size_t capacity, int timeoutMs)
{
    size_t length = 0;
    int64_t deadlineMs = NowMs() + timeoutMs;
    while (length + 1 < capacity) {
        int64_t remaining = deadlineMs - NowMs();
        if (remaining <= 0) {
            return false;
        }
        if (!WaitReadable(fd, static_cast<int>(remaining))) {
            continue;
        }
        char received = 0;
        ssize_t result = read(fd, &received, 1);
        if (result == 0) {
            return false;
        }
        if (result < 0) {
            if (errno == EINTR) {
                continue;
            }
            return false;
        }
        if (received == '\n') {
            buffer[length] = '\0';
            return true;
        }
        buffer[length] = received;
        ++length;
    }
    buffer[length] = '\0';
    return false;
}

// 确认当前的输出里没有任何数据；返回是否确实没有
bool ExpectNoOutput(int fd, int waitMs)
{
    char buffer[PEEK_BUFFER_BYTES];
    if (!WaitReadable(fd, waitMs)) {
        return true;
    }
    ssize_t received = read(fd, buffer, sizeof(buffer));
    if (received < 0) {
        return true;
    }
    return received == 0;
}

// 启动测试用服务：建立两个管道，fork 子进程运行 Run
bool StartTestServer(TestServer& server)
{
    int inputPipe[2];
    int outputPipe[2];
    if (pipe(inputPipe) != 0) {
        return false;
    }
    if (pipe(outputPipe) != 0) {
        close(inputPipe[0]);
        close(inputPipe[1]);
        return false;
    }
    pid_t childPid = fork();
    if (childPid < 0) {
        close(inputPipe[0]);
        close(inputPipe[1]);
        close(outputPipe[0]);
        close(outputPipe[1]);
        return false;
    }
    if (childPid == 0) {
        // 子进程：忽略 SIGPIPE，退出码就是 Run 的返回值
        signal(SIGPIPE, SIG_IGN);
        close(inputPipe[1]);
        close(outputPipe[0]);
        TestHandler handler;
        StdioServer serverObject(inputPipe[0], outputPipe[1], handler);
        int exitCode = serverObject.Run();
        close(inputPipe[0]);
        close(outputPipe[1]);
        _exit(exitCode);
    }
    close(inputPipe[0]);
    close(outputPipe[1]);
    server.childPid = childPid;
    server.inputFd = inputPipe[1];
    server.outputFd = outputPipe[0];
    return true;
}

// 回收子进程并返回退出码；被信号结束返回 -1，回收失败返回 -2，超时返回 -3
// 每 10 毫秒查询一次，最长等待 RESPONSE_WAIT_MS 毫秒；超时时结束并回收子进程
int WaitServerExit(TestServer& server)
{
    if (server.childPid <= 0) {
        return -2;
    }
    int status = 0;
    int64_t deadlineMs = NowMs() + RESPONSE_WAIT_MS;
    for (;;) {
        pid_t reaped = waitpid(server.childPid, &status, WNOHANG);
        if (reaped == server.childPid) {
            server.childPid = -1;
            if (!WIFEXITED(status)) {
                return -1;
            }
            return WEXITSTATUS(status);
        }
        if (reaped < 0 && errno != EINTR) {
            server.childPid = -1;
            return -2;
        }
        if (NowMs() >= deadlineMs) {
            // 到时限仍未结束：结束并回收子进程
            kill(server.childPid, SIGKILL);
            for (;;) {
                reaped = waitpid(server.childPid, &status, 0);
                if (reaped >= 0 || errno != EINTR) {
                    break;
                }
            }
            server.childPid = -1;
            return -3;
        }
        struct timespec waitTime;
        waitTime.tv_sec = 0;
        waitTime.tv_nsec = 10 * 1000000;
        nanosleep(&waitTime, nullptr);
    }
}

// 停止测试用服务：关闭描述符并结束子进程
void StopTestServer(TestServer& server)
{
    if (server.inputFd >= 0) {
        close(server.inputFd);
        server.inputFd = -1;
    }
    if (server.outputFd >= 0) {
        close(server.outputFd);
        server.outputFd = -1;
    }
    if (server.childPid > 0) {
        kill(server.childPid, SIGKILL);
        int status = 0;
        while (waitpid(server.childPid, &status, 0) < 0 && errno == EINTR) {
        }
        server.childPid = -1;
    }
}

// 写入一条输入行并核对输出的下一行
void ExpectLine(TestServer& server, const char* input, const char* expectedLine)
{
    char* line = static_cast<char*>(malloc(MAX_RESPONSE_BYTES));
    CHECK(line != nullptr);
    if (line == nullptr) {
        return;
    }
    CHECK(SendAll(server.inputFd, input, strlen(input)));
    bool received = ReadLine(server.outputFd, line, MAX_RESPONSE_BYTES, RESPONSE_WAIT_MS);
    CHECK(received);
    if (received) {
        CHECK_TEXT(expectedLine, line);
    }
    free(line);
}
}

TEST_CASE(StdioServerMultipleLinesInOneWrite)
{
    TestServer server;
    CHECK(StartTestServer(server));
    if (server.childPid > 0) {
        // 一次写入三行，得到三行且顺序相同
        const char* input = "one\ntwo\nthree\n";
        CHECK(SendAll(server.inputFd, input, strlen(input)));
        char* line = static_cast<char*>(malloc(MAX_RESPONSE_BYTES));
        CHECK(line != nullptr);
        if (line != nullptr) {
            const char* expected[3] = {"one", "two", "three"};
            for (size_t index = 0; index < 3; ++index) {
                bool received = ReadLine(server.outputFd, line, MAX_RESPONSE_BYTES, RESPONSE_WAIT_MS);
                CHECK(received);
                if (received) {
                    CHECK_TEXT(expected[index], line);
                }
            }
            free(line);
        }
        CHECK(close(server.inputFd) == 0);
        server.inputFd = -1;
        CHECK_INT(0, WaitServerExit(server));
    }
    StopTestServer(server);
}

TEST_CASE(StdioServerByteByByte)
{
    TestServer server;
    CHECK(StartTestServer(server));
    if (server.childPid > 0) {
        // 逐字节写入一行
        const char* input = "bytewise\n";
        bool sent = true;
        for (size_t index = 0; index < strlen(input); ++index) {
            if (!SendAll(server.inputFd, input + index, 1)) {
                sent = false;
            }
        }
        CHECK(sent);
        char* line = static_cast<char*>(malloc(MAX_RESPONSE_BYTES));
        CHECK(line != nullptr);
        if (line != nullptr) {
            bool received = ReadLine(server.outputFd, line, MAX_RESPONSE_BYTES, RESPONSE_WAIT_MS);
            CHECK(received);
            if (received) {
                CHECK_TEXT("bytewise", line);
            }
            free(line);
        }
        CHECK(close(server.inputFd) == 0);
        server.inputFd = -1;
        CHECK_INT(0, WaitServerExit(server));
    }
    StopTestServer(server);
}

TEST_CASE(StdioServerBlankLinesAndCarriageReturn)
{
    TestServer server;
    CHECK(StartTestServer(server));
    if (server.childPid > 0) {
        // 空行与只有空白字符的行都没有输出
        const char* blanks = "\n   \n\t\t\n";
        CHECK(SendAll(server.inputFd, blanks, strlen(blanks)));
        CHECK(ExpectNoOutput(server.outputFd, 200));
        // 行尾的一个回车符去掉
        ExpectLine(server, "a\r\n", "a");
        CHECK(close(server.inputFd) == 0);
        server.inputFd = -1;
        CHECK_INT(0, WaitServerExit(server));
    }
    StopTestServer(server);
}

TEST_CASE(StdioServerLastLineWithoutNewline)
{
    TestServer server;
    CHECK(StartTestServer(server));
    if (server.childPid > 0) {
        // 最后一行没有换行符，关闭输入后仍输出且退出码为 0
        CHECK(SendAll(server.inputFd, "last", 4));
        CHECK(close(server.inputFd) == 0);
        server.inputFd = -1;
        char* line = static_cast<char*>(malloc(MAX_RESPONSE_BYTES));
        CHECK(line != nullptr);
        if (line != nullptr) {
            bool received = ReadLine(server.outputFd, line, MAX_RESPONSE_BYTES, RESPONSE_WAIT_MS);
            CHECK(received);
            if (received) {
                CHECK_TEXT("last", line);
            }
            free(line);
        }
        CHECK_INT(0, WaitServerExit(server));
    }
    StopTestServer(server);
}

TEST_CASE(StdioServerSilentAndBroken)
{
    TestServer server;
    CHECK(StartTestServer(server));
    if (server.childPid > 0) {
        // silent 没有输出
        CHECK(SendAll(server.inputFd, "silent\n", 7));
        CHECK(ExpectNoOutput(server.outputFd, 200));
        // broken 输出内部错误
        ExpectLine(server, "broken\n", INTERNAL_ERROR_RESPONSE);
        // 之后的普通行照常输出
        ExpectLine(server, "after\n", "after");
        CHECK(close(server.inputFd) == 0);
        server.inputFd = -1;
        CHECK_INT(0, WaitServerExit(server));
    }
    StopTestServer(server);
}

TEST_CASE(StdioServerLineTooLarge)
{
    TestServer server;
    CHECK(StartTestServer(server));
    if (server.childPid > 0) {
        char* input = static_cast<char*>(malloc(MAX_LINE_BYTES + 2));
        char* line = static_cast<char*>(malloc(MAX_RESPONSE_BYTES));
        CHECK(input != nullptr);
        CHECK(line != nullptr);
        if (input != nullptr && line != nullptr) {
            // 正好等于上限的行正常处理
            memset(input, 'x', MAX_LINE_BYTES);
            input[MAX_LINE_BYTES] = '\n';
            CHECK(SendAll(server.inputFd, input, MAX_LINE_BYTES + 1));
            bool received = ReadLine(server.outputFd, line, MAX_RESPONSE_BYTES, RESPONSE_WAIT_MS);
            CHECK(received);
            if (received) {
                CHECK_UINT(MAX_LINE_BYTES, strlen(line));
            }

            // 超出上限 1 字节的行得到 Message too large，后面的行仍正常
            memset(input, 'y', MAX_LINE_BYTES + 1);
            input[MAX_LINE_BYTES + 1] = '\n';
            CHECK(SendAll(server.inputFd, input, MAX_LINE_BYTES + 2));
            received = ReadLine(server.outputFd, line, MAX_RESPONSE_BYTES, RESPONSE_WAIT_MS);
            CHECK(received);
            if (received) {
                CHECK_TEXT(TOO_LARGE_RESPONSE, line);
            }
            ExpectLine(server, "next\n", "next");
        }
        free(input);
        free(line);
        CHECK(close(server.inputFd) == 0);
        server.inputFd = -1;
        CHECK_INT(0, WaitServerExit(server));
    }
    StopTestServer(server);
}

TEST_CASE(StdioServerOutputClosed)
{
    TestServer server;
    CHECK(StartTestServer(server));
    if (server.childPid > 0) {
        // 关闭输出端后写入一行：Run 返回 0，子进程没有被 SIGPIPE 结束
        CHECK(close(server.outputFd) == 0);
        server.outputFd = -1;
        char input[1024];
        memset(input, 'z', sizeof(input));
        input[sizeof(input) - 2] = '\n';
        input[sizeof(input) - 1] = '\0';
        (void)SendAll(server.inputFd, input, sizeof(input) - 1);
        CHECK(close(server.inputFd) == 0);
        server.inputFd = -1;
        CHECK_INT(0, WaitServerExit(server));
    }
    StopTestServer(server);
}
