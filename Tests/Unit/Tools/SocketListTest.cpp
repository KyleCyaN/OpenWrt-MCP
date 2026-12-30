// socket_list 工具的单元测试：目录登记、schema 解析、参数校验与本机监听端口检查。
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
#include <netinet/in.h>
#include <stddef.h>
#include <stdint.h>
#include <string.h>
#include <sys/socket.h>
#include <unistd.h>

// 工具目录里声明的描述
namespace Tools::SocketList {
extern const ToolSpec SPEC;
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
using Tools::ToolContext;
using Tools::ToolSpec;

namespace {
// 默认内存池的块大小与总量上限
const size_t DEFAULT_CHUNK_BYTES = 4096;
const size_t DEFAULT_MAX_BYTES = 1048576;

// 输出缓冲上限与期限
const size_t OUTPUT_LIMIT = 262144;
const int64_t TEST_TIMEOUT_MS = 10000;

// 由常量文本构造视图的简写
TextView View(const char* text)
{
    return TextView::FromCString(text);
}

// 解析参数文本并调用 handler，输出写入 output
Status CallHandler(Arena& arena, TextBuffer& output, JsonDocument& argumentDocument, const char* argumentsJson)
{
    const Status parseStatus = argumentDocument.Parse(View(argumentsJson));
    CHECK(parseStatus.IsOk());
    ToolContext context = {arena, View("test-client"), MonotonicMs() + TEST_TIMEOUT_MS};
    JsonWriter writer(output);
    return Tools::SocketList::SPEC.handler(context, argumentDocument.Root(), writer);
}
}

TEST_CASE(SocketListListedInCatalog)
{
    bool found = false;
    for (size_t index = 0; index < Tools::TOOL_COUNT; ++index) {
        const ToolSpec* tool = Tools::TOOL_CATALOG[index];
        if (tool != nullptr && tool->name != nullptr && strcmp(tool->name, "socket_list") == 0) {
            found = true;
            CHECK(tool->risk == RiskLevel::READ_ONLY);
            CHECK(tool->isAvailable == nullptr);
            CHECK(tool->handler != nullptr);
        }
    }
    CHECK(found);
}

TEST_CASE(SocketListSchemaIsValidJson)
{
    JsonDocument schemaDocument;
    CHECK(schemaDocument.Parse(View(Tools::SocketList::SPEC.inputSchema)).IsOk());
    JsonValue root = schemaDocument.Root();
    CHECK(root.Type() == JsonType::OBJECT);

    JsonValue typeValue;
    CHECK(root.FindMember("type", typeValue));
    TextView typeText = View("");
    CHECK(typeValue.GetText(typeText));
    CHECK(typeText.Equals(View("object")));
}

TEST_CASE(SocketListRejectsInvalidArguments)
{
    const char* const invalidCases[] = {
        "{\"x\":1}",
        "{\"protocol\":\"icmp\"}",
        "{\"port\":0}",
        "{\"port\":65536}",
        "{\"port\":\"80\"}",
        "{\"limit\":0}",
        "{\"limit\":501}"
    };

    for (size_t index = 0; index < sizeof(invalidCases) / sizeof(invalidCases[0]); ++index) {
        Arena arena(DEFAULT_CHUNK_BYTES, DEFAULT_MAX_BYTES);
        TextBuffer output(arena, OUTPUT_LIMIT);
        JsonDocument argumentDocument;
        const Status status = CallHandler(arena, output, argumentDocument, invalidCases[index]);
        CHECK(status.code == StatusCode::INVALID_ARGUMENT);
    }
}

TEST_CASE(SocketListFindsOwnListeningSocketAndFiltersByPort)
{
    const int listenSocket = socket(AF_INET, SOCK_STREAM | SOCK_CLOEXEC, 0);
    CHECK(listenSocket >= 0);
    if (listenSocket < 0) {
        return;
    }

    struct sockaddr_in address;
    memset(&address, 0, sizeof(address));
    address.sin_family = AF_INET;
    address.sin_addr.s_addr = htonl(INADDR_LOOPBACK);
    address.sin_port = 0;

    if (bind(listenSocket, reinterpret_cast<struct sockaddr*>(&address), sizeof(address)) != 0) {
        close(listenSocket);
        CHECK(false);
        return;
    }
    if (listen(listenSocket, 1) != 0) {
        close(listenSocket);
        CHECK(false);
        return;
    }

    socklen_t addressLength = sizeof(address);
    if (getsockname(listenSocket, reinterpret_cast<struct sockaddr*>(&address), &addressLength) != 0) {
        close(listenSocket);
        CHECK(false);
        return;
    }
    const uint16_t boundPort = ntohs(address.sin_port);
    CHECK(boundPort > 0);

    {
        Arena arena(DEFAULT_CHUNK_BYTES, DEFAULT_MAX_BYTES);
        TextBuffer output(arena, OUTPUT_LIMIT);
        JsonDocument argumentDocument;
        const Status status = CallHandler(arena, output, argumentDocument, "{}");
        CHECK(status.IsOk());

        JsonDocument responseDocument;
        CHECK(responseDocument.Parse(output.View()).IsOk());
        JsonValue root = responseDocument.Root();
        CHECK(root.Type() == JsonType::OBJECT);

        JsonValue noticeValue;
        CHECK(root.FindMember("notice", noticeValue));
        JsonValue totalCountValue;
        CHECK(root.FindMember("totalCount", totalCountValue));
        JsonValue truncatedValue;
        CHECK(root.FindMember("truncated", truncatedValue));

        JsonValue socketsArray;
        CHECK(root.FindMember("sockets", socketsArray));
        CHECK(socketsArray.Type() == JsonType::ARRAY);

        bool foundOwnPort = false;
        for (size_t index = 0; index < socketsArray.ItemCount(); ++index) {
            JsonValue item;
            CHECK(socketsArray.ItemAt(index, item));
            JsonValue portValue;
            if (!item.FindMember("port", portValue)) {
                continue;
            }
            int64_t itemPort = 0;
            if (portValue.GetInt64(itemPort) && itemPort == static_cast<int64_t>(boundPort)) {
                foundOwnPort = true;
                JsonValue stateValue;
                CHECK(item.FindMember("state", stateValue));
                TextView stateText = View("");
                CHECK(stateValue.GetText(stateText));
                CHECK(stateText.Equals(View("listening")));

                JsonValue pidValue;
                CHECK(item.FindMember("processId", pidValue));
                int64_t itemPid = 0;
                CHECK(pidValue.GetInt64(itemPid));
                CHECK_INT(static_cast<int64_t>(getpid()), itemPid);

                JsonValue programValue;
                CHECK(item.FindMember("program", programValue));
                TextView programText = View("");
                CHECK(programValue.GetText(programText));
                CHECK(programText.length > 0);
                break;
            }
        }
        CHECK(foundOwnPort);
    }

    {
        Arena arena(DEFAULT_CHUNK_BYTES, DEFAULT_MAX_BYTES);
        TextBuffer output(arena, OUTPUT_LIMIT);
        TextBuffer argumentsBuffer(arena, 256);
        JsonWriter argumentsWriter(argumentsBuffer);
        argumentsWriter.BeginObject();
        argumentsWriter.Key("protocol");
        argumentsWriter.Text(View("tcp"));
        argumentsWriter.Key("port");
        argumentsWriter.Uint64(boundPort);
        argumentsWriter.EndObject();
        CHECK(argumentsWriter.Finish().IsOk());

        TextView argumentsText = View("");
        const char* argumentsCString = nullptr;
        CHECK(argumentsBuffer.ToCString(argumentsCString).IsOk());
        argumentsText = View(argumentsCString);
        (void)argumentsText;

        JsonDocument argumentDocument;
        const Status status = CallHandler(arena, output, argumentDocument, argumentsCString);
        CHECK(status.IsOk());

        JsonDocument responseDocument;
        CHECK(responseDocument.Parse(output.View()).IsOk());
        JsonValue root = responseDocument.Root();
        JsonValue socketsArray;
        CHECK(root.FindMember("sockets", socketsArray));
        CHECK(socketsArray.ItemCount() >= 1);

        JsonValue firstItem;
        CHECK(socketsArray.ItemAt(0, firstItem));
        JsonValue portValue;
        CHECK(firstItem.FindMember("port", portValue));
        int64_t itemPort = 0;
        CHECK(portValue.GetInt64(itemPort));
        CHECK_INT(static_cast<int64_t>(boundPort), itemPort);
    }

    close(listenSocket);
}
