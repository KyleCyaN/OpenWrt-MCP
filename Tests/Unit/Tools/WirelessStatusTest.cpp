// wireless_status 工具的单元测试：参数检查、可用性、目录登记与 schema 解析。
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

#include <stddef.h>
#include <stdint.h>
#include <stdio.h>
#include <string.h>
#include <sys/socket.h>
#include <sys/un.h>
#include <unistd.h>

// 工具目录里声明的描述
namespace Tools::WirelessStatus {
extern const ToolSpec SPEC;
}

using Base::Arena;
using Base::Status;
using Base::StatusCode;
using Base::TextBuffer;
using Base::TextView;
using Json::JsonDocument;
using Json::JsonWriter;
using System::MonotonicMs;
using Tools::RiskLevel;
using Tools::ToolContext;
using Tools::ToolSpec;

namespace {
// 默认内存池的块大小与总量上限
const size_t DEFAULT_CHUNK_BYTES = 1024;
const size_t DEFAULT_MAX_BYTES = 1048576;

// 输出缓冲上限与期限
const size_t OUTPUT_LIMIT = 262144;
const int64_t TEST_TIMEOUT_MS = 10000;

// ubusd 的 Unix 套接字路径
const char* const UBUS_SOCKET_PATH = "/var/run/ubus/ubus.sock";

// 由常量文本构造视图的简写
TextView View(const char* text)
{
    return TextView::FromCString(text);
}

// 判断运行环境里是否有 ubusd
bool HasUbusDaemon()
{
    const int socketDescriptor = socket(AF_UNIX, SOCK_STREAM, 0);
    if (socketDescriptor < 0) {
        return false;
    }
    struct sockaddr_un address;
    memset(&address, 0, sizeof(address));
    address.sun_family = AF_UNIX;
    const size_t pathLength = strlen(UBUS_SOCKET_PATH);
    if (pathLength >= sizeof(address.sun_path)) {
        close(socketDescriptor);
        return false;
    }
    memcpy(address.sun_path, UBUS_SOCKET_PATH, pathLength + 1);
    const bool connected =
        connect(socketDescriptor, reinterpret_cast<const struct sockaddr*>(&address), sizeof(address)) == 0;
    close(socketDescriptor);
    return connected;
}

// 解析参数文本并调用 handler
Status CallHandler(Arena& arena, TextBuffer& output, JsonDocument& argumentDocument, const char* argumentsJson)
{
    const Status parseStatus = argumentDocument.Parse(View(argumentsJson));
    CHECK(parseStatus.IsOk());
    ToolContext context = {arena, View("test-client"), MonotonicMs() + TEST_TIMEOUT_MS};
    JsonWriter writer(output);
    return Tools::WirelessStatus::SPEC.handler(context, argumentDocument.Root(), writer);
}
}

TEST_CASE(WirelessStatusListedInCatalog)
{
    bool found = false;
    for (size_t index = 0; index < Tools::TOOL_COUNT; ++index) {
        const ToolSpec* tool = Tools::TOOL_CATALOG[index];
        if (tool != nullptr && tool->name != nullptr && strcmp(tool->name, "wireless_status") == 0) {
            found = true;
            CHECK(tool->risk == RiskLevel::READ_ONLY);
            CHECK(tool->isAvailable != nullptr);
            CHECK(tool->handler != nullptr);
        }
    }
    CHECK(found);
}

TEST_CASE(WirelessStatusSchemaIsValidJson)
{
    JsonDocument document;
    CHECK(document.Parse(View(Tools::WirelessStatus::SPEC.inputSchema)).IsOk());
    CHECK(document.Root().Type() == Json::JsonType::OBJECT);
}

TEST_CASE(WirelessStatusRejectsUnknownArgument)
{
    Arena arena(DEFAULT_CHUNK_BYTES, DEFAULT_MAX_BYTES);
    TextBuffer output(arena, OUTPUT_LIMIT);
    JsonDocument argumentDocument;
    const Status status = CallHandler(arena, output, argumentDocument, "{\"x\":1}");
    CHECK(status.code == StatusCode::INVALID_ARGUMENT);
}

TEST_CASE(WirelessStatusRejectsInvalidName)
{
    Arena arena(DEFAULT_CHUNK_BYTES, DEFAULT_MAX_BYTES);
    TextBuffer output(arena, OUTPUT_LIMIT);
    JsonDocument argumentDocument;
    const Status status = CallHandler(arena, output, argumentDocument, "{\"device\":\"a b\"}");
    CHECK(status.code == StatusCode::INVALID_ARGUMENT);
    CHECK_TEXT("device: invalid name", status.message);
}

TEST_CASE(WirelessStatusRejectsWrongType)
{
    Arena arena(DEFAULT_CHUNK_BYTES, DEFAULT_MAX_BYTES);
    TextBuffer output(arena, OUTPUT_LIMIT);
    JsonDocument argumentDocument;
    const Status status = CallHandler(arena, output, argumentDocument, "{\"device\":1}");
    CHECK(status.code == StatusCode::INVALID_ARGUMENT);
    CHECK_TEXT("device: wrong type", status.message);
}

TEST_CASE(WirelessStatusRejectsTooLongName)
{
    Arena arena(DEFAULT_CHUNK_BYTES, DEFAULT_MAX_BYTES);
    TextBuffer output(arena, OUTPUT_LIMIT);
    JsonDocument argumentDocument;
    const Status status = CallHandler(arena, output, argumentDocument,
        "{\"device\":\"aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa\"}");
    CHECK(status.code == StatusCode::INVALID_ARGUMENT);
    CHECK_TEXT("device: too long", status.message);
}

TEST_CASE(WirelessStatusFailsWithoutIwinfo)
{
    if (HasUbusDaemon()) {
        printf("ubusd is running; skipped the unavailable check\n");
        return;
    }
    Arena arena(DEFAULT_CHUNK_BYTES, DEFAULT_MAX_BYTES);
    TextBuffer output(arena, OUTPUT_LIMIT);
    JsonDocument argumentDocument;
    CHECK(!Tools::WirelessStatus::SPEC.isAvailable());
    const Status status = CallHandler(arena, output, argumentDocument, "{}");
    CHECK(status.code == StatusCode::UNAVAILABLE);
    CHECK_TEXT("iwinfo is not available", status.message);
}

TEST_CASE(WirelessStatusReportsDeadline)
{
    Arena arena(DEFAULT_CHUNK_BYTES, DEFAULT_MAX_BYTES);
    TextBuffer output(arena, OUTPUT_LIMIT);
    JsonDocument argumentDocument;
    CHECK(argumentDocument.Parse(View("{}")).IsOk());
    ToolContext context = {arena, View("test-client"), MonotonicMs() - 1000};
    JsonWriter writer(output);
    const Status status = Tools::WirelessStatus::SPEC.handler(context, argumentDocument.Root(), writer);
    CHECK(status.code == StatusCode::TIMED_OUT);
    CHECK_TEXT("deadline reached", status.message);
}
