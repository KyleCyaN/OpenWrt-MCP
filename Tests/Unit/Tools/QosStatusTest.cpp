// qos_status 工具的单元测试：参数检查、结果结构、目录登记与 schema 解析。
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
namespace Tools::QosStatus {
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
using Tools::RiskLevel;
using Tools::ToolContext;
using Tools::ToolSpec;

namespace {
const size_t CHUNK_BYTES = 4096;
const size_t ARENA_LIMIT = 4194304;
const size_t OUTPUT_LIMIT = 262144;
const int64_t TEST_TIMEOUT_MS = 20000;

TextView View(const char* text)
{
    return TextView::FromCString(text);
}

Status CallHandler(Arena& arena, TextBuffer& output, JsonDocument& argumentDocument, const char* argumentsJson)
{
    CHECK(argumentDocument.Parse(View(argumentsJson)).IsOk());
    ToolContext context = {arena, View("test-client"), System::MonotonicMs() + TEST_TIMEOUT_MS};
    JsonWriter writer(output);
    const Status status = Tools::QosStatus::SPEC.handler(context, argumentDocument.Root(), writer);
    if (status.IsOk()) {
        CHECK(writer.Finish().IsOk());
    }
    return status;
}
}

TEST_CASE(QosStatusReturnsReport)
{
    Arena arena(CHUNK_BYTES, ARENA_LIMIT);
    TextBuffer output(arena, OUTPUT_LIMIT);
    JsonDocument argumentDocument;
    CHECK(CallHandler(arena, output, argumentDocument, "{}").IsOk());
    JsonDocument document;
    CHECK(document.Parse(output.View()).IsOk());
    JsonValue member;
    CHECK(document.Root().FindMember("tcAvailable", member));
    CHECK(document.Root().FindMember("qdiscs", member));
    CHECK(document.Root().FindMember("configs", member));
    CHECK(document.Root().FindMember("truncated", member));
    CHECK(document.Root().FindMember("notice", member));
}

TEST_CASE(QosStatusRejectsUnknownArgument)
{
    Arena arena(CHUNK_BYTES, ARENA_LIMIT);
    TextBuffer output(arena, OUTPUT_LIMIT);
    JsonDocument argumentDocument;
    CHECK(CallHandler(arena, output, argumentDocument, "{\"x\":1}").code == StatusCode::INVALID_ARGUMENT);
}

TEST_CASE(QosStatusListedInCatalog)
{
    bool found = false;
    for (size_t index = 0; index < Tools::TOOL_COUNT; ++index) {
        const ToolSpec* tool = Tools::TOOL_CATALOG[index];
        if (strcmp(tool->name, "qos_status") == 0) {
            found = true;
            CHECK(tool->risk == RiskLevel::READ_ONLY);
            CHECK(tool->isAvailable == nullptr);
        }
    }
    CHECK(found);
}

TEST_CASE(QosStatusSchemaIsValidJson)
{
    JsonDocument document;
    CHECK(document.Parse(View(Tools::QosStatus::SPEC.inputSchema)).IsOk());
    CHECK(document.Root().Type() == Json::JsonType::OBJECT);
}
