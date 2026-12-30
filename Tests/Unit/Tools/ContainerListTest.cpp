// container_list 工具单元测试：目录登记、参数校验、Docker 列表与脱敏。
// SPDX-License-Identifier: GPL-3.0-only

#include "Support/TestFramework.h"

#include "Base/Arena.h"
#include "Base/Status.h"
#include "Base/TextBuffer.h"
#include "Base/TextView.h"
#include "Json/JsonValue.h"
#include "Json/JsonWriter.h"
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

namespace Tools::ContainerList {
extern const ToolSpec SPEC;
Base::Status ListAll(ToolContext& context, const Json::JsonValue& arguments, const char* socketPath, Json::JsonWriter& result);
}

using Base::Arena;
using Base::Status;
using Base::StatusCode;
using Base::TextBuffer;
using Base::TextView;
using Json::JsonDocument;
using Json::JsonType;
using Json::JsonValue;
using Json::JsonWriter;
using System::MonotonicMs;
using Tools::RiskLevel;
using Tools::TOOL_CATALOG;
using Tools::TOOL_COUNT;
using Tools::ToolContext;
using Tools::ToolSpec;

namespace {

const size_t TEST_CHUNK_BYTES = 4096;
const size_t TEST_MAX_BYTES = 1048576;
const size_t OUTPUT_LIMIT = 262144;
const int64_t TEST_TIMEOUT_MS = 10000;

TextView View(const char* text)
{
    return TextView::FromCString(text);
}

const ToolSpec* FindToolSpec(const char* name)
{
    for (size_t index = 0; index < TOOL_COUNT; ++index) {
        if (strcmp(TOOL_CATALOG[index]->name, name) == 0) {
            return TOOL_CATALOG[index];
        }
    }
    return nullptr;
}

struct MockDockerServer {
    char directoryPath[128];
    char socketPath[128];
    pid_t childPid;
};

void CloseFd(int fileDescriptor)
{
    if (fileDescriptor >= 0) {
        close(fileDescriptor);
    }
}

void CleanupServer(MockDockerServer& server)
{
    if (server.childPid > 0) {
        int status = 0;
        if (waitpid(server.childPid, &status, WNOHANG) == 0) {
            kill(server.childPid, SIGTERM);
            while (waitpid(server.childPid, &status, 0) < 0 && errno == EINTR) {
            }
        }
        server.childPid = 0;
    }
    if (server.socketPath[0] != '\0') {
        unlink(server.socketPath);
        server.socketPath[0] = '\0';
    }
    if (server.directoryPath[0] != '\0') {
        rmdir(server.directoryPath);
        server.directoryPath[0] = '\0';
    }
}

bool StartMockServer(MockDockerServer& server, const char* httpResponse)
{
    memset(&server, 0, sizeof(server));
    snprintf(server.directoryPath, sizeof(server.directoryPath), "/tmp/openwrt-mcp-clist-XXXXXX");
    if (mkdtemp(server.directoryPath) == nullptr) {
        server.directoryPath[0] = '\0';
        return false;
    }
    const int written = snprintf(server.socketPath, sizeof(server.socketPath), "%s/docker.sock", server.directoryPath);
    if (written < 0 || static_cast<size_t>(written) >= sizeof(server.socketPath)) {
        CleanupServer(server);
        return false;
    }

    const int listenFd = socket(AF_UNIX, SOCK_STREAM | SOCK_CLOEXEC, 0);
    if (listenFd < 0) {
        CleanupServer(server);
        return false;
    }

    struct sockaddr_un address;
    memset(&address, 0, sizeof(address));
    address.sun_family = AF_UNIX;
    const size_t socketPathLength = strlen(server.socketPath);
    if (socketPathLength >= sizeof(address.sun_path)) {
        CloseFd(listenFd);
        CleanupServer(server);
        return false;
    }
    memcpy(address.sun_path, server.socketPath, socketPathLength + 1);

    if (bind(listenFd, reinterpret_cast<struct sockaddr*>(&address), sizeof(address)) != 0) {
        CloseFd(listenFd);
        CleanupServer(server);
        return false;
    }
    if (listen(listenFd, 4) != 0) {
        CloseFd(listenFd);
        CleanupServer(server);
        return false;
    }

    const pid_t child = fork();
    if (child < 0) {
        CloseFd(listenFd);
        CleanupServer(server);
        return false;
    }
    if (child == 0) {
        const int connFd = accept(listenFd, nullptr, nullptr);
        CloseFd(listenFd);
        if (connFd >= 0) {
            char buffer[1024];
            (void)recv(connFd, buffer, sizeof(buffer), 0);
            const size_t total = strlen(httpResponse);
            size_t sent = 0;
            while (sent < total) {
                const ssize_t n = send(connFd, httpResponse + sent, total - sent, MSG_NOSIGNAL);
                if (n <= 0) {
                    break;
                }
                sent += static_cast<size_t>(n);
            }
            CloseFd(connFd);
        }
        _exit(0);
    }

    CloseFd(listenFd);
    server.childPid = child;
    return true;
}

}

TEST_CASE(ContainerListRegisteredInCatalog)
{
    const ToolSpec* spec = FindToolSpec("container_list");
    CHECK(spec != nullptr);
    if (spec == nullptr) {
        return;
    }
    CHECK(spec->risk == RiskLevel::READ_ONLY);

    JsonDocument schemaDoc;
    CHECK(schemaDoc.Parse(View(spec->inputSchema)).IsOk());
    CHECK(schemaDoc.Root().Type() == JsonType::OBJECT);
}

TEST_CASE(ContainerListRejectsInvalidArguments)
{
    const char* cases[] = {
        "{\"x\":1}",
        "{\"limit\":0}",
        "{\"limit\":201}",
        "{\"includeStopped\":\"yes\"}"
    };

    for (size_t index = 0; index < sizeof(cases) / sizeof(cases[0]); ++index) {
        Arena arena(TEST_CHUNK_BYTES, TEST_MAX_BYTES);
        TextBuffer output(arena, OUTPUT_LIMIT);
        JsonDocument argDoc;
        CHECK(argDoc.Parse(View(cases[index])).IsOk());
        ToolContext context = {arena, View("test"), MonotonicMs() + TEST_TIMEOUT_MS};
        JsonWriter writer(output);
        const Status status = Tools::ContainerList::ListAll(context, argDoc.Root(), nullptr, writer);
        CHECK_INT(static_cast<int64_t>(StatusCode::INVALID_ARGUMENT), static_cast<int64_t>(status.code));
    }
}

TEST_CASE(ContainerListFormatsDockerAndOmitsSecrets)
{
    const char* body =
        "[{\"Id\":\"1234567890abcdef1234567890abcdef\",\"Names\":[\"/web\"],"
        "\"Image\":\"nginx:latest\",\"State\":\"running\",\"Status\":\"Up 2 hours\","
        "\"Created\":1700000000,\"Ports\":[{\"IP\":\"0.0.0.0\",\"PrivatePort\":80,\"PublicPort\":8080,\"Type\":\"tcp\"}],"
        "\"Labels\":{\"secret\":\"FakeSecretValue123\"},\"Env\":[\"TOKEN=FakeSecretValue123\"]},"
        "{\"Id\":\"abcdef1234567890abcdef1234567890\",\"Names\":[\"/db\"],"
        "\"Image\":\"postgres:15\",\"State\":\"exited\",\"Status\":\"Exited (0)\","
        "\"Created\":1700000100,\"Ports\":[]}]";

    char response[4096];
    const int written = snprintf(
        response,
        sizeof(response),
        "HTTP/1.1 200 OK\r\nContent-Type: application/json\r\nContent-Length: %zu\r\nConnection: close\r\n\r\n%s",
        strlen(body),
        body);
    CHECK(written > 0 && static_cast<size_t>(written) < sizeof(response));

    MockDockerServer server;
    CHECK(StartMockServer(server, response));

    Arena arena(TEST_CHUNK_BYTES, TEST_MAX_BYTES);
    TextBuffer output(arena, OUTPUT_LIMIT);
    JsonDocument argDoc;
    CHECK(argDoc.Parse(View("{\"limit\":1}")).IsOk());
    ToolContext context = {arena, View("test"), MonotonicMs() + TEST_TIMEOUT_MS};
    JsonWriter writer(output);

    const Status status = Tools::ContainerList::ListAll(context, argDoc.Root(), server.socketPath, writer);
    CleanupServer(server);

    CHECK(status.IsOk());
    CHECK(writer.Finish().IsOk());

    const TextView outView = output.View();
    size_t secretPos = 0;
    CHECK(!outView.Find(View("FakeSecretValue123"), secretPos));

    JsonDocument outDoc;
    CHECK(outDoc.Parse(outView).IsOk());
    const JsonValue root = outDoc.Root();
    CHECK(root.Type() == JsonType::OBJECT);

    JsonValue notice;
    CHECK(root.FindMember("notice", notice));

    JsonValue truncated;
    CHECK(root.FindMember("truncated", truncated));
    bool isTruncated = false;
    CHECK(truncated.GetBool(isTruncated));
    CHECK(isTruncated);

    JsonValue containers;
    CHECK(root.FindMember("containers", containers));
    CHECK_UINT(1, containers.ItemCount());

    JsonValue first;
    CHECK(containers.ItemAt(0, first));
    JsonValue idVal;
    CHECK(first.FindMember("id", idVal));
    TextView idText{nullptr, 0};
    CHECK(idVal.GetText(idText));
    CHECK(idText.Equals(View("1234567890ab")));
}

TEST_CASE(ContainerListReturnsAllWithEmptyArguments)
{
    const char* body =
        "[{\"Id\":\"1234567890abcdef1234567890abcdef\",\"Names\":[\"/web\"],"
        "\"Image\":\"nginx:latest\",\"State\":\"running\",\"Status\":\"Up 2 hours\","
        "\"Created\":1700000000,\"Ports\":[]},"
        "{\"Id\":\"abcdef1234567890abcdef1234567890\",\"Names\":[\"/db\"],"
        "\"Image\":\"postgres:15\",\"State\":\"exited\",\"Status\":\"Exited (0)\","
        "\"Created\":1700000100,\"Ports\":[]}]";

    char response[4096];
    const int written = snprintf(
        response,
        sizeof(response),
        "HTTP/1.1 200 OK\r\nContent-Type: application/json\r\nContent-Length: %zu\r\nConnection: close\r\n\r\n%s",
        strlen(body),
        body);
    CHECK(written > 0 && static_cast<size_t>(written) < sizeof(response));

    MockDockerServer server;
    CHECK(StartMockServer(server, response));

    Arena arena(TEST_CHUNK_BYTES, TEST_MAX_BYTES);
    TextBuffer output(arena, OUTPUT_LIMIT);
    JsonDocument argDoc;
    CHECK(argDoc.Parse(View("{}")).IsOk());
    ToolContext context = {arena, View("test"), MonotonicMs() + TEST_TIMEOUT_MS};
    JsonWriter writer(output);

    const Status status = Tools::ContainerList::ListAll(context, argDoc.Root(), server.socketPath, writer);
    CleanupServer(server);

    CHECK(status.IsOk());
    CHECK(writer.Finish().IsOk());

    JsonDocument outDoc;
    CHECK(outDoc.Parse(output.View()).IsOk());
    const JsonValue root = outDoc.Root();
    CHECK(root.Type() == JsonType::OBJECT);

    JsonValue totalCountVal;
    CHECK(root.FindMember("totalCount", totalCountVal));
    int64_t totalCount = 0;
    CHECK(totalCountVal.GetInt64(totalCount));
    CHECK_INT(2, totalCount);

    JsonValue truncatedVal;
    CHECK(root.FindMember("truncated", truncatedVal));
    bool isTruncated = true;
    CHECK(truncatedVal.GetBool(isTruncated));
    CHECK(!isTruncated);

    JsonValue containers;
    CHECK(root.FindMember("containers", containers));
    CHECK_UINT(2, containers.ItemCount());
}
