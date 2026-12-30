// dns_chain 工具的单元测试：目录登记、参数校验、本地模拟 DNS 服务器与未监听端口。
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
#include <sys/wait.h>
#include <unistd.h>

namespace Tools::DnsChain {
extern const ToolSpec SPEC;
}

using Base::Arena;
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

const size_t DEFAULT_CHUNK_BYTES = 4096;
const size_t DEFAULT_MAX_BYTES = 1048576;
const size_t OUTPUT_LIMIT = 262144;
const int64_t TEST_TIMEOUT_MS = 10000;

TextView View(const char* text)
{
    return TextView::FromCString(text);
}

Status CallHandler(Arena& arena, TextBuffer& output, JsonDocument& argumentDocument, const char* argumentsJson)
{
    const Status parseStatus = argumentDocument.Parse(View(argumentsJson));
    CHECK(parseStatus.IsOk());
    ToolContext context = {arena, View("test-client"), MonotonicMs() + TEST_TIMEOUT_MS};
    JsonWriter writer(output);
    return Tools::DnsChain::SPEC.handler(context, argumentDocument.Root(), writer);
}

// 启动一个本地 UDP 模拟 DNS 服务器，返回 A 记录 93.184.216.34
bool StartMockDnsServer(uint16_t& port, pid_t& childPid)
{
    const int serverFd = socket(AF_INET, SOCK_DGRAM, 0);
    if (serverFd < 0) {
        return false;
    }

    struct sockaddr_in addr {};
    addr.sin_family = AF_INET;
    addr.sin_addr.s_addr = htonl(INADDR_LOOPBACK);
    addr.sin_port = 0;
    if (bind(serverFd, reinterpret_cast<struct sockaddr*>(&addr), sizeof(addr)) != 0) {
        close(serverFd);
        return false;
    }

    socklen_t addrLen = sizeof(addr);
    if (getsockname(serverFd, reinterpret_cast<struct sockaddr*>(&addr), &addrLen) != 0) {
        close(serverFd);
        return false;
    }
    port = ntohs(addr.sin_port);

    childPid = fork();
    if (childPid < 0) {
        close(serverFd);
        return false;
    }

    if (childPid == 0) {
        struct pollfd pfd {};
        pfd.fd = serverFd;
        pfd.events = POLLIN;
        const int ready = poll(&pfd, 1, 5000);
        if (ready > 0) {
            unsigned char req[512];
            struct sockaddr_in clientAddr {};
            socklen_t clientLen = sizeof(clientAddr);
            const ssize_t reqLen = recvfrom(serverFd, req, sizeof(req), 0, reinterpret_cast<struct sockaddr*>(&clientAddr), &clientLen);
            if (reqLen >= 12) {
                size_t questionEnd = 12;
                while (questionEnd < static_cast<size_t>(reqLen) && req[questionEnd] != 0) {
                    questionEnd += 1 + static_cast<size_t>(req[questionEnd]);
                }
                if (questionEnd + 5 <= static_cast<size_t>(reqLen)) {
                    questionEnd += 5;
                    unsigned char resp[512];
                    memcpy(resp, req, questionEnd);
                    resp[2] = 0x81;
                    resp[3] = 0x80;
                    resp[6] = 0x00;
                    resp[7] = 0x01;
                    resp[8] = 0x00;
                    resp[9] = 0x00;
                    resp[10] = 0x00;
                    resp[11] = 0x00;
                    size_t pos = questionEnd;
                    if (pos + 16 <= sizeof(resp)) {
                        resp[pos++] = 0xC0;
                        resp[pos++] = 0x0C;
                        resp[pos++] = 0x00;
                        resp[pos++] = 0x01;
                        resp[pos++] = 0x00;
                        resp[pos++] = 0x01;
                        resp[pos++] = 0x00;
                        resp[pos++] = 0x00;
                        resp[pos++] = 0x00;
                        resp[pos++] = 0x3C;
                        resp[pos++] = 0x00;
                        resp[pos++] = 0x04;
                        resp[pos++] = 93;
                        resp[pos++] = 184;
                        resp[pos++] = 216;
                        resp[pos++] = 34;
                        (void)sendto(serverFd, resp, pos, 0, reinterpret_cast<struct sockaddr*>(&clientAddr), clientLen);
                    }
                }
            }
        }
        close(serverFd);
        _exit(0);
    }

    close(serverFd);
    return true;
}

void StopMockDnsServer(pid_t childPid)
{
    if (childPid > 0) {
        (void)kill(childPid, SIGTERM);
        int status = 0;
        while (waitpid(childPid, &status, 0) < 0 && errno == EINTR) {
        }
    }
}

}

TEST_CASE(DnsChainRegisteredInCatalog)
{
    bool found = false;
    for (size_t index = 0; index < Tools::TOOL_COUNT; ++index) {
        const ToolSpec* spec = Tools::TOOL_CATALOG[index];
        if (spec != nullptr && View(spec->name).Equals(View("dns_chain"))) {
            found = true;
            CHECK(spec->risk == RiskLevel::READ_ONLY);
            JsonDocument schemaDoc;
            CHECK(schemaDoc.Parse(View(spec->inputSchema)).IsOk());
            CHECK(schemaDoc.Root().Type() == Json::JsonType::OBJECT);
            break;
        }
    }
    CHECK(found);
}

TEST_CASE(DnsChainRejectsInvalidArguments)
{
    const char* const invalidCases[] = {
        "{\"x\":1}",
        "{}",
        "{\"name\":\"bad..name\"}",
        "{\"name\":\"example.com\",\"server\":\"not-an-ip\"}",
        "{\"name\":\"example.com\",\"port\":0}",
        "{\"name\":\"example.com\",\"type\":\"MX\"}"
    };

    for (size_t index = 0; index < sizeof(invalidCases) / sizeof(invalidCases[0]); ++index) {
        Arena arena(DEFAULT_CHUNK_BYTES, DEFAULT_MAX_BYTES);
        TextBuffer output(arena, OUTPUT_LIMIT);
        JsonDocument argDoc;
        const Status status = CallHandler(arena, output, argDoc, invalidCases[index]);
        CHECK(status.code == StatusCode::INVALID_ARGUMENT);
    }
}

TEST_CASE(DnsChainQueriesMockServer)
{
    uint16_t port = 0;
    pid_t childPid = -1;
    CHECK(StartMockDnsServer(port, childPid));
    if (childPid <= 0) {
        return;
    }

    char argsJson[256];
    const int written = snprintf(argsJson, sizeof(argsJson), "{\"name\":\"example.com\",\"server\":\"127.0.0.1\",\"port\":%u,\"type\":\"A\"}", static_cast<unsigned int>(port));
    CHECK(written > 0 && static_cast<size_t>(written) < sizeof(argsJson));

    Arena arena(DEFAULT_CHUNK_BYTES, DEFAULT_MAX_BYTES);
    TextBuffer output(arena, OUTPUT_LIMIT);
    JsonDocument argDoc;
    const Status status = CallHandler(arena, output, argDoc, argsJson);
    StopMockDnsServer(childPid);

    CHECK(status.IsOk());

    JsonDocument outDoc;
    CHECK(outDoc.Parse(output.View()).IsOk());
    const JsonValue root = outDoc.Root();
    CHECK(root.Type() == Json::JsonType::OBJECT);

    JsonValue notice;
    CHECK(root.FindMember("notice", notice));

    JsonValue hops;
    CHECK(root.FindMember("hops", hops));
    CHECK_UINT(1, hops.ItemCount());
    if (hops.ItemCount() == 1) {
        JsonValue hop;
        CHECK(hops.ItemAt(0, hop));
        JsonValue reply;
        CHECK(hop.FindMember("reply", reply));
        JsonValue hasReply;
        CHECK(reply.FindMember("hasReply", hasReply));
        bool hasReplyBool = false;
        CHECK(hasReply.GetBool(hasReplyBool));
        CHECK(hasReplyBool);

        JsonValue answers;
        CHECK(reply.FindMember("answers", answers));
        CHECK_UINT(1, answers.ItemCount());
        if (answers.ItemCount() == 1) {
            JsonValue answer;
            CHECK(answers.ItemAt(0, answer));
            JsonValue value;
            CHECK(answer.FindMember("value", value));
            TextView ipText = View("");
            CHECK(value.GetText(ipText));
            CHECK(ipText.Equals(View("93.184.216.34")));
        }
    }
}

TEST_CASE(DnsChainHandlesUnlistenedPort)
{
    const int probeFd = socket(AF_INET, SOCK_DGRAM, 0);
    CHECK(probeFd >= 0);
    if (probeFd < 0) {
        return;
    }
    struct sockaddr_in addr {};
    addr.sin_family = AF_INET;
    addr.sin_addr.s_addr = htonl(INADDR_LOOPBACK);
    addr.sin_port = 0;
    CHECK(bind(probeFd, reinterpret_cast<struct sockaddr*>(&addr), sizeof(addr)) == 0);
    socklen_t addrLen = sizeof(addr);
    CHECK(getsockname(probeFd, reinterpret_cast<struct sockaddr*>(&addr), &addrLen) == 0);
    const uint16_t unusedPort = ntohs(addr.sin_port);
    close(probeFd);

    char argsJson[256];
    const int written = snprintf(argsJson, sizeof(argsJson), "{\"name\":\"example.com\",\"server\":\"127.0.0.1\",\"port\":%u}", static_cast<unsigned int>(unusedPort));
    CHECK(written > 0 && static_cast<size_t>(written) < sizeof(argsJson));

    Arena arena(DEFAULT_CHUNK_BYTES, DEFAULT_MAX_BYTES);
    TextBuffer output(arena, OUTPUT_LIMIT);
    JsonDocument argDoc;
    const Status status = CallHandler(arena, output, argDoc, argsJson);
    CHECK(status.IsOk());

    JsonDocument outDoc;
    CHECK(outDoc.Parse(output.View()).IsOk());
    const JsonValue root = outDoc.Root();
    JsonValue notice;
    CHECK(root.FindMember("notice", notice));

    JsonValue hops;
    CHECK(root.FindMember("hops", hops));
    CHECK_UINT(1, hops.ItemCount());
    if (hops.ItemCount() == 1) {
        JsonValue hop;
        CHECK(hops.ItemAt(0, hop));
        JsonValue reply;
        JsonValue error;
        const bool hasReplyMember = hop.FindMember("reply", reply);
        const bool hasErrorMember = hop.FindMember("error", error);
        CHECK(hasReplyMember || hasErrorMember);
        if (hasReplyMember) {
            JsonValue hasReply;
            CHECK(reply.FindMember("hasReply", hasReply));
            bool hasReplyBool = true;
            CHECK(hasReply.GetBool(hasReplyBool));
            CHECK(!hasReplyBool);
        }
    }
}
