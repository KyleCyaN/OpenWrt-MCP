// firewall_status 工具的单元测试：参数检查、可用性、目录登记与 schema 解析。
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
namespace Tools::FirewallStatus {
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
    return Tools::FirewallStatus::SPEC.handler(context, argumentDocument.Root(), writer);
}

}

TEST_CASE(FirewallStatusListedInCatalog)
{
    bool found = false;
    for (size_t index = 0; index < Tools::TOOL_COUNT; ++index) {
        const ToolSpec* tool = Tools::TOOL_CATALOG[index];
        if (tool != nullptr && tool->name != nullptr && strcmp(tool->name, "firewall_status") == 0) {
            found = true;
            CHECK(tool->risk == RiskLevel::READ_ONLY);
            CHECK(tool->isAvailable != nullptr);
            CHECK(tool->handler != nullptr);
        }
    }
    CHECK(found);
}

TEST_CASE(FirewallStatusSchemaIsValidJson)
{
    JsonDocument document;
    CHECK(document.Parse(View(Tools::FirewallStatus::SPEC.inputSchema)).IsOk());
    CHECK(document.Root().Type() == Json::JsonType::OBJECT);
}

TEST_CASE(FirewallStatusRejectsUnknownArgument)
{
    Arena arena(DEFAULT_CHUNK_BYTES, DEFAULT_MAX_BYTES);
    TextBuffer output(arena, OUTPUT_LIMIT);
    JsonDocument argumentDocument;
    const Status status = CallHandler(arena, output, argumentDocument, "{\"x\":1}");
    CHECK(status.code == StatusCode::INVALID_ARGUMENT);
}

TEST_CASE(FirewallStatusRejectsTableTooLong)
{
    Arena arena(DEFAULT_CHUNK_BYTES, DEFAULT_MAX_BYTES);
    TextBuffer output(arena, OUTPUT_LIMIT);
    JsonDocument argumentDocument;
    const Status status = CallHandler(arena, output, argumentDocument,
        "{\"table\":\"aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa\"}");
    CHECK(status.code == StatusCode::INVALID_ARGUMENT);
    CHECK_TEXT("table: too long", status.message);
}

TEST_CASE(FirewallStatusRejectsTableWrongType)
{
    Arena arena(DEFAULT_CHUNK_BYTES, DEFAULT_MAX_BYTES);
    TextBuffer output(arena, OUTPUT_LIMIT);
    JsonDocument argumentDocument;
    const Status status = CallHandler(arena, output, argumentDocument, "{\"table\":1}");
    CHECK(status.code == StatusCode::INVALID_ARGUMENT);
    CHECK_TEXT("table: wrong type", status.message);
}

TEST_CASE(FirewallStatusRejectsChainTooLong)
{
    Arena arena(DEFAULT_CHUNK_BYTES, DEFAULT_MAX_BYTES);
    TextBuffer output(arena, OUTPUT_LIMIT);
    JsonDocument argumentDocument;
    const Status status = CallHandler(arena, output, argumentDocument,
        "{\"chain\":\"aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa\"}");
    CHECK(status.code == StatusCode::INVALID_ARGUMENT);
    CHECK_TEXT("chain: too long", status.message);
}

TEST_CASE(FirewallStatusRejectsChainWrongType)
{
    Arena arena(DEFAULT_CHUNK_BYTES, DEFAULT_MAX_BYTES);
    TextBuffer output(arena, OUTPUT_LIMIT);
    JsonDocument argumentDocument;
    const Status status = CallHandler(arena, output, argumentDocument, "{\"chain\":true}");
    CHECK(status.code == StatusCode::INVALID_ARGUMENT);
    CHECK_TEXT("chain: wrong type", status.message);
}

TEST_CASE(FirewallStatusRejectsBackendChoice)
{
    Arena arena(DEFAULT_CHUNK_BYTES, DEFAULT_MAX_BYTES);
    TextBuffer output(arena, OUTPUT_LIMIT);
    JsonDocument argumentDocument;
    const Status status = CallHandler(arena, output, argumentDocument, "{\"backend\":\"other\"}");
    CHECK(status.code == StatusCode::INVALID_ARGUMENT);
    CHECK_TEXT("backend: not one of the allowed values", status.message);
}

TEST_CASE(FirewallStatusRejectsBackendWrongType)
{
    Arena arena(DEFAULT_CHUNK_BYTES, DEFAULT_MAX_BYTES);
    TextBuffer output(arena, OUTPUT_LIMIT);
    JsonDocument argumentDocument;
    const Status status = CallHandler(arena, output, argumentDocument, "{\"backend\":1}");
    CHECK(status.code == StatusCode::INVALID_ARGUMENT);
    CHECK_TEXT("backend: wrong type", status.message);
}

TEST_CASE(FirewallStatusRejectsLimitOutOfRange)
{
    Arena arena(DEFAULT_CHUNK_BYTES, DEFAULT_MAX_BYTES);
    TextBuffer output(arena, OUTPUT_LIMIT);
    JsonDocument argumentDocument;
    const Status low = CallHandler(arena, output, argumentDocument, "{\"limit\":0}");
    CHECK(low.code == StatusCode::INVALID_ARGUMENT);
    CHECK_TEXT("limit: out of range", low.message);
    const Status high = CallHandler(arena, output, argumentDocument, "{\"limit\":1001}");
    CHECK(high.code == StatusCode::INVALID_ARGUMENT);
    CHECK_TEXT("limit: out of range", high.message);
}

TEST_CASE(FirewallStatusRejectsLimitWrongType)
{
    Arena arena(DEFAULT_CHUNK_BYTES, DEFAULT_MAX_BYTES);
    TextBuffer output(arena, OUTPUT_LIMIT);
    JsonDocument argumentDocument;
    const Status status = CallHandler(arena, output, argumentDocument, "{\"limit\":\"5\"}");
    CHECK(status.code == StatusCode::INVALID_ARGUMENT);
    CHECK_TEXT("limit: wrong type", status.message);
}

TEST_CASE(FirewallStatusRejectsOffsetOutOfRange)
{
    Arena arena(DEFAULT_CHUNK_BYTES, DEFAULT_MAX_BYTES);
    TextBuffer output(arena, OUTPUT_LIMIT);
    JsonDocument argumentDocument;
    const Status low = CallHandler(arena, output, argumentDocument, "{\"offset\":-1}");
    CHECK(low.code == StatusCode::INVALID_ARGUMENT);
    CHECK_TEXT("offset: out of range", low.message);
    const Status high = CallHandler(arena, output, argumentDocument, "{\"offset\":100001}");
    CHECK(high.code == StatusCode::INVALID_ARGUMENT);
    CHECK_TEXT("offset: out of range", high.message);
}

TEST_CASE(FirewallStatusRejectsOffsetWrongType)
{
    Arena arena(DEFAULT_CHUNK_BYTES, DEFAULT_MAX_BYTES);
    TextBuffer output(arena, OUTPUT_LIMIT);
    JsonDocument argumentDocument;
    const Status status = CallHandler(arena, output, argumentDocument, "{\"offset\":1.5}");
    CHECK(status.code == StatusCode::INVALID_ARGUMENT);
    CHECK_TEXT("offset: wrong type", status.message);
}

TEST_CASE(FirewallStatusWithoutProgram)
{
    if (Tools::FirewallStatus::SPEC.isAvailable()) {
        // 本机有防火墙程序，读取结果可能是 Ok、UNAVAILABLE 或 TIMED_OUT
        Arena arena(DEFAULT_CHUNK_BYTES, DEFAULT_MAX_BYTES);
        TextBuffer output(arena, OUTPUT_LIMIT);
        JsonDocument argumentDocument;
        const Status status = CallHandler(arena, output, argumentDocument, "{}");
        CHECK(status.IsOk() || status.code == StatusCode::UNAVAILABLE || status.code == StatusCode::TIMED_OUT);
        return;
    }
    Arena arena(DEFAULT_CHUNK_BYTES, DEFAULT_MAX_BYTES);
    TextBuffer output(arena, OUTPUT_LIMIT);
    JsonDocument argumentDocument;
    CHECK(!Tools::FirewallStatus::SPEC.isAvailable());
    const Status status = CallHandler(arena, output, argumentDocument, "{}");
    CHECK(status.code == StatusCode::UNAVAILABLE);
}
