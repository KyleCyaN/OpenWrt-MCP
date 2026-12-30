// client_list 工具的单元测试：参数检查、目录登记、schema 解析与没有数据来源时的输出。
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
#include <string.h>

// 工具目录里声明的描述
namespace Tools::ClientList {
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
// 默认内存池的块大小与总量上限
const size_t DEFAULT_CHUNK_BYTES = 1024;
const size_t DEFAULT_MAX_BYTES = 1048576;

// 输出缓冲上限与期限
const size_t OUTPUT_LIMIT = 262144;
const int64_t TEST_TIMEOUT_MS = 10000;

// 由常量文本构造视图的简写
TextView View(const char* text)
{
    return TextView::FromCString(text);
}

// 解析参数文本并调用 handler
Status CallHandler(Arena& arena, TextBuffer& output, JsonDocument& argumentDocument, const char* argumentsJson)
{
    const Status parseStatus = argumentDocument.Parse(View(argumentsJson));
    CHECK(parseStatus.IsOk());
    ToolContext context = {arena, View("test-client"), MonotonicMs() + TEST_TIMEOUT_MS};
    JsonWriter writer(output);
    return Tools::ClientList::SPEC.handler(context, argumentDocument.Root(), writer);
}

// 核对一次参数错误
void CheckInvalidArgument(const char* argumentsJson, const char* expectedMessage)
{
    Arena arena(DEFAULT_CHUNK_BYTES, DEFAULT_MAX_BYTES);
    TextBuffer output(arena, OUTPUT_LIMIT);
    JsonDocument argumentDocument;
    const Status status = CallHandler(arena, output, argumentDocument, argumentsJson);
    CHECK(status.code == StatusCode::INVALID_ARGUMENT);
    if (expectedMessage != nullptr) {
        CHECK_TEXT(expectedMessage, status.message);
    }
}
}

TEST_CASE(ClientListListedInCatalog)
{
    bool found = false;
    for (size_t index = 0; index < Tools::TOOL_COUNT; ++index) {
        const ToolSpec* tool = Tools::TOOL_CATALOG[index];
        if (tool != nullptr && tool->name != nullptr && strcmp(tool->name, "client_list") == 0) {
            found = true;
            CHECK(tool->risk == RiskLevel::READ_ONLY);
            CHECK(tool->isAvailable == nullptr);
            CHECK(tool->handler != nullptr);
        }
    }
    CHECK(found);
}

TEST_CASE(ClientListSchemaIsValidJson)
{
    JsonDocument document;
    CHECK(document.Parse(View(Tools::ClientList::SPEC.inputSchema)).IsOk());
    CHECK(document.Root().Type() == Json::JsonType::OBJECT);
}

TEST_CASE(ClientListRejectsUnknownArgument)
{
    CheckInvalidArgument("{\"x\":1}", nullptr);
}

TEST_CASE(ClientListRejectsLimitOutOfRange)
{
    CheckInvalidArgument("{\"limit\":0}", "limit: out of range");
    CheckInvalidArgument("{\"limit\":1001}", "limit: out of range");
}

TEST_CASE(ClientListRejectsLimitWrongType)
{
    CheckInvalidArgument("{\"limit\":\"5\"}", "limit: wrong type");
}

TEST_CASE(ClientListRejectsQueryTooLong)
{
    CheckInvalidArgument(
        "{\"query\":\"aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa\"}",
        "query: too long");
}

TEST_CASE(ClientListRejectsQueryWrongType)
{
    CheckInvalidArgument("{\"query\":1}", "query: wrong type");
}

TEST_CASE(ClientListReturnsOkWithoutSources)
{
    Arena arena(DEFAULT_CHUNK_BYTES, DEFAULT_MAX_BYTES);
    TextBuffer output(arena, OUTPUT_LIMIT);
    JsonDocument argumentDocument;
    const Status status = CallHandler(arena, output, argumentDocument, "{}");
    CHECK(status.IsOk());

    JsonDocument document;
    CHECK(document.Parse(output.View()).IsOk());
    JsonValue root = document.Root();
    CHECK(root.Type() == Json::JsonType::OBJECT);

    JsonValue clients;
    CHECK(root.FindMember("clients", clients));
    CHECK(clients.Type() == Json::JsonType::ARRAY);

    JsonValue sources;
    CHECK(root.FindMember("sources", sources));
    CHECK(sources.Type() == Json::JsonType::ARRAY);

    JsonValue total;
    CHECK(root.FindMember("total", total));
    CHECK(total.Type() == Json::JsonType::INTEGER);

    JsonValue truncated;
    CHECK(root.FindMember("truncated", truncated));
    CHECK(truncated.Type() == Json::JsonType::BOOLEAN);

    JsonValue notice;
    CHECK(root.FindMember("notice", notice));
}
