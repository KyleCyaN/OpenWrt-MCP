// container_control 工具的单元测试：参数校验、权限检查、完整编号请求、未找到与目录登记。
// SPDX-License-Identifier: GPL-3.0-only

#include "Support/TestFramework.h"

#include "Base/Arena.h"
#include "Base/Array.h"
#include "Base/Status.h"
#include "Base/TextBuffer.h"
#include "Base/TextView.h"
#include "Json/JsonValue.h"
#include "Json/JsonWriter.h"
#include "Policy/ToolGuard.h"
#include "System/Clock.h"
#include "Tools/Tool.h"

#include <errno.h>
#include <fcntl.h>
#include <signal.h>
#include <stddef.h>
#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/socket.h>
#include <sys/types.h>
#include <sys/un.h>
#include <sys/wait.h>
#include <unistd.h>

namespace Tools::ContainerControl {
extern const Tools::ToolSpec SPEC;
Base::Status ControlOne(Tools::ToolContext& context, const Json::JsonValue& arguments, const char* socketPath, Json::JsonWriter& result);
}

using Base::Arena;
using Base::Array;
using Base::Status;
using Base::StatusCode;
using Base::TextBuffer;
using Base::TextView;
using Json::JsonDocument;
using Json::JsonValue;
using Json::JsonWriter;
using System::MonotonicMs;
using Tools::RiskLevel;
using Tools::ToolContext;
using Tools::ToolSpec;

namespace {
const size_t TEST_ARENA_CHUNK_BYTES = 4096;
const size_t TEST_ARENA_MAX_BYTES = 1048576;
const size_t OUTPUT_LIMIT = 262144;
const int64_t TEST_TIMEOUT_MS = 10000;

TextView View(const char* text)
{
    return TextView::FromCString(text);
}

// 测试用的授权闸门
class FakeToolGuard : public Policy::ToolGuard {
public:
    explicit FakeToolGuard(Arena& arena)
        : writePaths(arena), runPaths(arena), services(arena), ubusMethods(arena), probeTargets(arena),
          grants{&writePaths, &runPaths, &services, &ubusMethods, &probeTargets}
    {
    }

    const Policy::ToolGrants& Grants() const override
    {
        return grants;
    }

    const char* StateDirectory() const override
    {
        return "/tmp";
    }

    void RecordDetail(const char* toolName, TextView clientName, TextView detail) override
    {
        (void)toolName;
        (void)clientName;
        (void)detail;
    }

private:
    Array<TextView> writePaths;
    Array<TextView> runPaths;
    Array<TextView> services;
    Array<TextView> ubusMethods;
    Array<TextView> probeTargets;
    Policy::ToolGrants grants;
};

struct TestServer {
    char socketPath[128];
    char directoryPath[128];
    char requestFilePath[128];
    pid_t childPid;
    bool isRunning;
};

bool CopyCString(char* target, size_t targetBytes, const char* source)
{
    const size_t sourceBytes = strlen(source);
    if (sourceBytes + 1 > targetBytes) {
        return false;
    }
    memcpy(target, source, sourceBytes + 1);
    return true;
}

size_t ReadRequestLine(int connectionFd, char* buffer, size_t bufferBytes)
{
    size_t length = 0;
    while (length + 1 < bufferBytes) {
        char byte = 0;
        const ssize_t received = recv(connectionFd, &byte, 1, 0);
        if (received <= 0) {
            break;
        }
        if (byte == '\n') {
            break;
        }
        if (byte != '\r') {
            buffer[length] = byte;
            ++length;
        }
    }
    buffer[length] = '\0';
    // 读完剩余请求头，避免直接 close 触发对端 ECONNRESET
    int crlfState = 0;
    while (crlfState < 2) {
        char byte = 0;
        const ssize_t received = recv(connectionFd, &byte, 1, 0);
        if (received <= 0) {
            break;
        }
        if (byte == '\n') {
            ++crlfState;
        } else if (byte != '\r') {
            crlfState = 0;
        }
    }
    return length;
}

void AppendRequestLine(const char* requestFilePath, const char* requestLine)
{
    const int fileDescriptor = open(requestFilePath, O_WRONLY | O_CREAT | O_APPEND | O_CLOEXEC, 0600);
    if (fileDescriptor < 0) {
        return;
    }
    const size_t lineBytes = strlen(requestLine);
    if (lineBytes > 0) {
        const ssize_t writtenLine = write(fileDescriptor, requestLine, lineBytes);
        if (writtenLine < 0) {
            (void)close(fileDescriptor);
            return;
        }
    }
    const ssize_t writtenNewline = write(fileDescriptor, "\n", 1);
    if (writtenNewline < 0) {
        (void)close(fileDescriptor);
        return;
    }
    (void)close(fileDescriptor);
}

bool SendBytes(int connectionFd, const char* data, size_t dataBytes)
{
    const ssize_t sentCount = send(connectionFd, data, dataBytes, MSG_NOSIGNAL);
    return sentCount >= 0 && static_cast<size_t>(sentCount) == dataBytes;
}

bool StartControlServer(TestServer& server, bool failSecondList)
{
    memset(&server, 0, sizeof(server));
    if (!CopyCString(server.directoryPath, sizeof(server.directoryPath), "/tmp/openwrt-mcp-cc-XXXXXX")) {
        return false;
    }
    if (mkdtemp(server.directoryPath) == nullptr) {
        return false;
    }
    int written = snprintf(server.socketPath, sizeof(server.socketPath), "%s/docker.sock", server.directoryPath);
    if (written < 0 || static_cast<size_t>(written) >= sizeof(server.socketPath)) {
        return false;
    }
    written = snprintf(server.requestFilePath, sizeof(server.requestFilePath), "%s/requests.txt", server.directoryPath);
    if (written < 0 || static_cast<size_t>(written) >= sizeof(server.requestFilePath)) {
        return false;
    }

    const int listenFd = socket(AF_UNIX, SOCK_STREAM | SOCK_CLOEXEC, 0);
    if (listenFd < 0) {
        return false;
    }
    struct sockaddr_un address;
    memset(&address, 0, sizeof(address));
    address.sun_family = AF_UNIX;
    if (!CopyCString(address.sun_path, sizeof(address.sun_path), server.socketPath)) {
        (void)close(listenFd);
        return false;
    }
    if (bind(listenFd, reinterpret_cast<const struct sockaddr*>(&address), sizeof(address)) != 0) {
        (void)close(listenFd);
        return false;
    }
    if (listen(listenFd, 8) != 0) {
        (void)close(listenFd);
        return false;
    }

    const pid_t childPid = fork();
    if (childPid < 0) {
        (void)close(listenFd);
        return false;
    }
    if (childPid == 0) {
        // 最多处理 3 次请求（List -> Control -> List）
        for (int round = 0; round < 3; ++round) {
            const int connectionFd = accept(listenFd, nullptr, nullptr);
            if (connectionFd < 0) {
                break;
            }
            char requestLine[512];
            ReadRequestLine(connectionFd, requestLine, sizeof(requestLine));
            AppendRequestLine(server.requestFilePath, requestLine);

            const char* response =
                "HTTP/1.1 200 OK\r\n"
                "Content-Type: application/json\r\n"
                "Connection: close\r\n\r\n"
                "[{\"Id\":\"0123456789abcdef0123456789abcdef\",\"Names\":[\"/web\"],\"Image\":\"nginx:latest\",\"State\":\"exited\",\"Status\":\"Exited (0)\",\"Created\":1700000000,\"Ports\":[]}]";
            if (strncmp(requestLine, "POST ", 5) == 0) {
                response = "HTTP/1.1 204 No Content\r\nConnection: close\r\n\r\n";
            } else if (round == 2) {
                if (failSecondList) {
                    response = "HTTP/1.1 500 Internal Server Error\r\nConnection: close\r\n\r\n";
                } else {
                    response =
                        "HTTP/1.1 200 OK\r\n"
                        "Content-Type: application/json\r\n"
                        "Connection: close\r\n\r\n"
                        "[{\"Id\":\"0123456789abcdef0123456789abcdef\",\"Names\":[\"/web\"],\"Image\":\"nginx:latest\",\"State\":\"running\",\"Status\":\"Up 1 second\",\"Created\":1700000000,\"Ports\":[]}]";
                }
            }
            (void)SendBytes(connectionFd, response, strlen(response));
            (void)close(connectionFd);
        }
        (void)close(listenFd);
        _exit(0);
    }

    (void)close(listenFd);
    server.childPid = childPid;
    server.isRunning = true;
    return true;
}

void StopServer(TestServer& server)
{
    if (server.isRunning) {
        (void)kill(server.childPid, SIGTERM);
        int status = 0;
        while (waitpid(server.childPid, &status, 0) < 0 && errno == EINTR) {
        }
        server.isRunning = false;
    }
    if (server.socketPath[0] != '\0') {
        (void)unlink(server.socketPath);
    }
    if (server.requestFilePath[0] != '\0') {
        (void)unlink(server.requestFilePath);
    }
    if (server.directoryPath[0] != '\0') {
        (void)rmdir(server.directoryPath);
    }
}

bool ReadFileContent(const char* path, char* buffer, size_t bufferBytes)
{
    const int fileDescriptor = open(path, O_RDONLY | O_CLOEXEC);
    if (fileDescriptor < 0) {
        return false;
    }
    size_t total = 0;
    while (total + 1 < bufferBytes) {
        const ssize_t readCount = read(fileDescriptor, buffer + total, bufferBytes - 1 - total);
        if (readCount < 0) {
            if (errno == EINTR) {
                continue;
            }
            (void)close(fileDescriptor);
            return false;
        }
        if (readCount == 0) {
            break;
        }
        total += static_cast<size_t>(readCount);
    }
    buffer[total] = '\0';
    (void)close(fileDescriptor);
    return true;
}
}

TEST_CASE(ContainerControlCatalogAndSchema)
{
    bool found = false;
    for (size_t index = 0; index < Tools::TOOL_COUNT; ++index) {
        const ToolSpec* spec = Tools::TOOL_CATALOG[index];
        if (spec != nullptr && strcmp(spec->name, "container_control") == 0) {
            found = true;
            CHECK(spec->risk == RiskLevel::NEEDS_GRANT);
            break;
        }
    }
    CHECK(found);

    JsonDocument schemaDoc;
    CHECK(schemaDoc.Parse(View(Tools::ContainerControl::SPEC.inputSchema)).IsOk());
    CHECK(schemaDoc.Root().Type() == Json::JsonType::OBJECT);
}

TEST_CASE(ContainerControlRejectsInvalidArguments)
{
    Arena arena(TEST_ARENA_CHUNK_BYTES, TEST_ARENA_MAX_BYTES);
    FakeToolGuard guard(arena);
    ToolContext context = {arena, View("test-client"), MonotonicMs() + TEST_TIMEOUT_MS, &guard};

    const char* cases[] = {
        "{\"x\":1}",
        "{\"container\":\"web\",\"action\":\"remove\"}",
        "{\"container\":\"-bad\",\"action\":\"start\"}",
        "{\"action\":\"start\"}",
        "{\"container\":\"web\"}",
    };
    for (size_t index = 0; index < sizeof(cases) / sizeof(cases[0]); ++index) {
        Arena roundArena(TEST_ARENA_CHUNK_BYTES, TEST_ARENA_MAX_BYTES);
        TextBuffer output(roundArena, OUTPUT_LIMIT);
        JsonWriter writer(output);
        JsonDocument argDoc;
        CHECK(argDoc.Parse(View(cases[index])).IsOk());
        const Status status = Tools::ContainerControl::ControlOne(context, argDoc.Root(), "/tmp/nonexistent.sock", writer);
        CHECK(status.code == StatusCode::INVALID_ARGUMENT);
    }
}

TEST_CASE(ContainerControlRejectsWithoutGuard)
{
    Arena arena(TEST_ARENA_CHUNK_BYTES, TEST_ARENA_MAX_BYTES);
    TextBuffer output(arena, OUTPUT_LIMIT);
    JsonWriter writer(output);
    JsonDocument argDoc;
    CHECK(argDoc.Parse(View("{\"container\":\"web\",\"action\":\"start\"}")).IsOk());

    ToolContext context = {arena, View("test-client"), MonotonicMs() + TEST_TIMEOUT_MS, nullptr};
    const Status status = Tools::ContainerControl::ControlOne(context, argDoc.Root(), "/tmp/nonexistent.sock", writer);
    CHECK(status.code == StatusCode::PERMISSION_DENIED);
}

TEST_CASE(ContainerControlStartsByFullIdAndHandlesNotFound)
{
    TestServer server;
    CHECK(StartControlServer(server, false));
    if (!server.isRunning) {
        return;
    }

    Arena arena(TEST_ARENA_CHUNK_BYTES, TEST_ARENA_MAX_BYTES);
    FakeToolGuard guard(arena);
    ToolContext context = {arena, View("test-client"), MonotonicMs() + TEST_TIMEOUT_MS, &guard};

    // 1. 找不到容器
    {
        TextBuffer output(arena, OUTPUT_LIMIT);
        JsonWriter writer(output);
        JsonDocument argDoc;
        CHECK(argDoc.Parse(View("{\"container\":\"missing\",\"action\":\"start\"}")).IsOk());
        const Status notFoundStatus = Tools::ContainerControl::ControlOne(context, argDoc.Root(), server.socketPath, writer);
        CHECK(notFoundStatus.code == StatusCode::NOT_FOUND);
    }

    StopServer(server);
    CHECK(StartControlServer(server, false));
    if (!server.isRunning) {
        return;
    }

    // 2. 启动存在的容器，请求路径含完整编号
    {
        TextBuffer output(arena, OUTPUT_LIMIT);
        JsonWriter writer(output);
        JsonDocument argDoc;
        CHECK(argDoc.Parse(View("{\"container\":\"web\",\"action\":\"start\"}")).IsOk());
        const Status okStatus = Tools::ContainerControl::ControlOne(context, argDoc.Root(), server.socketPath, writer);
        CHECK(okStatus.IsOk());
        CHECK(writer.Finish().IsOk());

        JsonDocument resultDoc;
        CHECK(resultDoc.Parse(output.View()).IsOk());
        JsonValue root = resultDoc.Root();
        CHECK(root.Type() == Json::JsonType::OBJECT);

        JsonValue outcomeVal;
        CHECK(root.FindMember("outcome", outcomeVal));
        TextView outcomeText = View("");
        CHECK(outcomeVal.GetText(outcomeText));
        CHECK(outcomeText.Equals(View("completed")));

        JsonValue noticeVal;
        CHECK(root.FindMember("notice", noticeVal));

        char requests[1024];
        CHECK(ReadFileContent(server.requestFilePath, requests, sizeof(requests)));
        CHECK(strstr(requests, "POST /containers/0123456789ab/start") != nullptr);
    }

    StopServer(server);
}

TEST_CASE(ContainerControlSetsStateAfterUnknownWhenSecondListFails)
{
    TestServer server;
    CHECK(StartControlServer(server, true));
    if (!server.isRunning) {
        return;
    }

    Arena arena(TEST_ARENA_CHUNK_BYTES, TEST_ARENA_MAX_BYTES);
    FakeToolGuard guard(arena);
    ToolContext context = {arena, View("test-client"), MonotonicMs() + TEST_TIMEOUT_MS, &guard};

    TextBuffer output(arena, OUTPUT_LIMIT);
    JsonWriter writer(output);
    JsonDocument argDoc;
    CHECK(argDoc.Parse(View("{\"container\":\"web\",\"action\":\"start\"}")).IsOk());
    const Status okStatus = Tools::ContainerControl::ControlOne(context, argDoc.Root(), server.socketPath, writer);
    CHECK(okStatus.IsOk());
    CHECK(writer.Finish().IsOk());

    JsonDocument resultDoc;
    CHECK(resultDoc.Parse(output.View()).IsOk());
    JsonValue root = resultDoc.Root();
    CHECK(root.Type() == Json::JsonType::OBJECT);

    JsonValue outcomeVal;
    CHECK(root.FindMember("outcome", outcomeVal));
    TextView outcomeText = View("");
    CHECK(outcomeVal.GetText(outcomeText));
    CHECK(outcomeText.Equals(View("completed")));

    JsonValue stateAfterVal;
    CHECK(root.FindMember("stateAfter", stateAfterVal));
    TextView stateAfterText = View("");
    CHECK(stateAfterVal.GetText(stateAfterText));
    CHECK(stateAfterText.Equals(View("unknown")));

    StopServer(server);
}
