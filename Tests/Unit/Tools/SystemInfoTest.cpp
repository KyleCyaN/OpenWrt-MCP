// system_info 工具的单元测试：参数检查、报告生成、目录登记与 schema 解析。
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
namespace Tools::SystemInfo {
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
const size_t OUTPUT_LIMIT = 8192;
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
    return Tools::SystemInfo::SPEC.handler(context, argumentDocument.Root(), writer);
}

// 核对文本成员存在
bool HasMember(const JsonValue& object, const char* name)
{
    JsonValue value;
    return object.FindMember(name, value);
}
}

TEST_CASE(SystemInfoAcceptsEmptyArguments)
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

    JsonValue byteOrder;
    CHECK(root.FindMember("byteOrder", byteOrder));
    TextView byteOrderText = View("");
    CHECK(byteOrder.GetText(byteOrderText));
    const bool isKnown = byteOrderText.Equals(View("little")) || byteOrderText.Equals(View("big"));
    CHECK(isKnown);

    JsonValue pointerBits;
    CHECK(root.FindMember("pointerBits", pointerBits));
    CHECK(HasMember(root, "packageManager"));
}

TEST_CASE(SystemInfoRejectsArguments)
{
    Arena arena(DEFAULT_CHUNK_BYTES, DEFAULT_MAX_BYTES);
    TextBuffer output(arena, OUTPUT_LIMIT);
    JsonDocument argumentDocument;
    const Status status = CallHandler(arena, output, argumentDocument, "{\"x\":1}");
    CHECK(status.code == StatusCode::INVALID_ARGUMENT);
    CHECK_TEXT("system_info takes no arguments", status.message);
}

TEST_CASE(SystemInfoListedInCatalog)
{
    bool found = false;
    for (size_t index = 0; index < Tools::TOOL_COUNT; ++index) {
        const ToolSpec* tool = Tools::TOOL_CATALOG[index];
        if (tool != nullptr && tool->name != nullptr && strcmp(tool->name, "system_info") == 0) {
            found = true;
            CHECK(tool->risk == RiskLevel::READ_ONLY);
            CHECK(tool->isAvailable == nullptr);
            CHECK(tool->handler != nullptr);
        }
    }
    CHECK(found);
}

TEST_CASE(SystemInfoSchemaIsValidJson)
{
    JsonDocument document;
    CHECK(document.Parse(View(Tools::SystemInfo::SPEC.inputSchema)).IsOk());
    JsonValue root = document.Root();
    CHECK(root.Type() == Json::JsonType::OBJECT);
}
