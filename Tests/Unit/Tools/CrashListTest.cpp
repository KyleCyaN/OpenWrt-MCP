// crash_list 工具的单元测试：目录登记、schema 解析、参数校验与基本运行输出。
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

namespace Tools::CrashList {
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

const size_t DEFAULT_CHUNK_BYTES = 4096;
const size_t DEFAULT_MAX_BYTES = 1048576;
const size_t OUTPUT_LIMIT = 262144;
const int64_t TEST_TIMEOUT_MS = 10000;

TextView View(const char* text)
{
    return TextView::FromCString(text);
}

Status CallHandler(Arena& arena, JsonDocument& argumentDocument, const char* argumentsJson, JsonWriter& writer)
{
    const Status parseStatus = argumentDocument.Parse(View(argumentsJson));
    CHECK(parseStatus.IsOk());
    ToolContext context = {arena, View("test-client"), MonotonicMs() + TEST_TIMEOUT_MS};
    return Tools::CrashList::SPEC.handler(context, argumentDocument.Root(), writer);
}

}

TEST_CASE(CrashListListedInCatalog)
{
    bool found = false;
    for (size_t index = 0; index < Tools::TOOL_COUNT; ++index) {
        const ToolSpec* tool = Tools::TOOL_CATALOG[index];
        if (tool != nullptr && tool->name != nullptr && strcmp(tool->name, "crash_list") == 0) {
            found = true;
            CHECK(tool->risk == RiskLevel::READ_ONLY);
            CHECK(tool->isAvailable == nullptr);
            CHECK(tool->handler != nullptr);
        }
    }
    CHECK(found);
}

TEST_CASE(CrashListSchemaIsValidJson)
{
    JsonDocument schemaDoc;
    CHECK(schemaDoc.Parse(View(Tools::CrashList::SPEC.inputSchema)).IsOk());
    CHECK(schemaDoc.Root().Type() == JsonType::OBJECT);
}

TEST_CASE(CrashListRejectsInvalidArguments)
{
    const char* const invalidCases[] = {
        "{\"x\":1}",
        "{\"sinceHours\":0}",
        "{\"sinceHours\":8761}",
        "{\"sinceHours\":\"24\"}",
        "{\"limit\":0}",
        "{\"limit\":101}",
        "{\"limit\":\"10\"}"
    };

    for (size_t index = 0; index < sizeof(invalidCases) / sizeof(invalidCases[0]); ++index) {
        Arena arena(DEFAULT_CHUNK_BYTES, DEFAULT_MAX_BYTES);
        TextBuffer output(arena, OUTPUT_LIMIT);
        JsonDocument argumentDocument;
        JsonWriter writer(output);
        const Status status = CallHandler(arena, argumentDocument, invalidCases[index], writer);
        CHECK(status.code == StatusCode::INVALID_ARGUMENT);
    }
}

TEST_CASE(CrashListAcceptsEmptyArguments)
{
    Arena arena(DEFAULT_CHUNK_BYTES, DEFAULT_MAX_BYTES);
    TextBuffer output(arena, OUTPUT_LIMIT);
    JsonDocument argumentDocument;
    JsonWriter writer(output);
    const Status status = CallHandler(arena, argumentDocument, "{}", writer);
    CHECK(status.IsOk());
    CHECK(writer.Finish().IsOk());

    JsonDocument resultDoc;
    CHECK(resultDoc.Parse(output.View()).IsOk());
    JsonValue root = resultDoc.Root();
    CHECK(root.Type() == JsonType::OBJECT);

    JsonValue crashes;
    CHECK(root.FindMember("crashes", crashes));
    CHECK(crashes.Type() == JsonType::ARRAY);

    JsonValue sources;
    CHECK(root.FindMember("sources", sources));
    CHECK(sources.Type() == JsonType::ARRAY);

    JsonValue unavailable;
    CHECK(root.FindMember("unavailable", unavailable));
    CHECK(unavailable.Type() == JsonType::ARRAY);

    JsonValue truncated;
    CHECK(root.FindMember("truncated", truncated));
    CHECK(truncated.Type() == JsonType::BOOLEAN);

    JsonValue notice;
    CHECK(root.FindMember("notice", notice));
}
