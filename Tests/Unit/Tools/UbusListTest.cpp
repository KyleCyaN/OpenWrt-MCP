// ubus_list 工具的单元测试：参数检查、对象名校验、目录登记与 schema 解析。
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

// 工具目录里声明的描述
namespace Tools::UbusList {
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

// 带 129 个字符的对象名，用于超出长度上限
const char LONG_OBJECT[] = "aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa";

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
    return Tools::UbusList::SPEC.handler(context, argumentDocument.Root(), writer);
}

// 核对对象里有 notice 成员且是文本
bool HasNotice(const JsonValue& root)
{
    JsonValue notice;
    if (!root.FindMember("notice", notice)) {
        return false;
    }
    TextView noticeText = View("");
    return notice.GetText(noticeText);
}
}

TEST_CASE(UbusListListedInCatalog)
{
    bool found = false;
    for (size_t index = 0; index < Tools::TOOL_COUNT; ++index) {
        const ToolSpec* tool = Tools::TOOL_CATALOG[index];
        if (tool != nullptr && tool->name != nullptr && strcmp(tool->name, "ubus_list") == 0) {
            found = true;
            CHECK(tool->risk == RiskLevel::READ_ONLY);
            CHECK(tool->isAvailable != nullptr);
            CHECK(tool->handler != nullptr);
        }
    }
    CHECK(found);
}

TEST_CASE(UbusListSchemaIsValidJson)
{
    JsonDocument document;
    CHECK(document.Parse(View(Tools::UbusList::SPEC.inputSchema)).IsOk());
    JsonValue root = document.Root();
    CHECK(root.Type() == Json::JsonType::OBJECT);
}

TEST_CASE(UbusListRejectsUnknownArgument)
{
    Arena arena(DEFAULT_CHUNK_BYTES, DEFAULT_MAX_BYTES);
    TextBuffer output(arena, OUTPUT_LIMIT);
    JsonDocument argumentDocument;
    const Status status = CallHandler(arena, output, argumentDocument, "{\"x\":1}");
    CHECK(status.code == StatusCode::INVALID_ARGUMENT);
}

TEST_CASE(UbusListRejectsInvalidObjectName)
{
    Arena arena(DEFAULT_CHUNK_BYTES, DEFAULT_MAX_BYTES);
    TextBuffer output(arena, OUTPUT_LIMIT);
    JsonDocument argumentDocument;
    const Status status = CallHandler(arena, output, argumentDocument, "{\"object\":\"a b\"}");
    CHECK(status.code == StatusCode::INVALID_ARGUMENT);
    CHECK_TEXT("object: invalid name", status.message);
}

TEST_CASE(UbusListRejectsWrongType)
{
    Arena arena(DEFAULT_CHUNK_BYTES, DEFAULT_MAX_BYTES);
    TextBuffer output(arena, OUTPUT_LIMIT);
    JsonDocument argumentDocument;
    const Status status = CallHandler(arena, output, argumentDocument, "{\"object\":5}");
    CHECK(status.code == StatusCode::INVALID_ARGUMENT);
}

TEST_CASE(UbusListRejectsTooLongObject)
{
    Arena arena(DEFAULT_CHUNK_BYTES, DEFAULT_MAX_BYTES);
    TextBuffer output(arena, OUTPUT_LIMIT);
    JsonDocument argumentDocument;
    char argumentsJson[512];
    const int written = snprintf(argumentsJson, sizeof(argumentsJson), "{\"object\":\"%s\"}", LONG_OBJECT);
    CHECK(written > 0 && static_cast<size_t>(written) < sizeof(argumentsJson));
    const Status status = CallHandler(arena, output, argumentDocument, argumentsJson);
    CHECK(status.code == StatusCode::INVALID_ARGUMENT);
}

TEST_CASE(UbusListHandlerWithoutUbus)
{
    Arena arena(DEFAULT_CHUNK_BYTES, DEFAULT_MAX_BYTES);
    TextBuffer output(arena, OUTPUT_LIMIT);
    JsonDocument argumentDocument;
    const Status status = CallHandler(arena, output, argumentDocument, "{}");
    // 没有 ubusd 时返回 UNAVAILABLE；有 ubusd 时返回 Ok
    if (status.IsOk()) {
        JsonDocument document;
        CHECK(document.Parse(output.View()).IsOk());
        JsonValue root = document.Root();
        JsonValue objects;
        CHECK(root.FindMember("objects", objects));
        CHECK(HasNotice(root));
    } else {
        CHECK(status.code == StatusCode::UNAVAILABLE);
    }
}
