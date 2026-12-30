// ddns_status 工具的单元测试：参数检查、没有配置时的结果、目录登记与 schema 解析。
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

namespace Tools::DdnsStatus {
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
const size_t ARENA_CHUNK_BYTES = 4096;
const size_t ARENA_MAX_BYTES = 1048576;
const size_t OUTPUT_LIMIT = 262144;
const int64_t TEST_TIMEOUT_MS = 10000;

TextView View(const char* text)
{
    return TextView::FromCString(text);
}

// 调用 handler；返回 Ok 时检查输出是带 notice 的合法 JSON
Status Call(const char* argumentsJson, int64_t timeoutMs)
{
    Arena arena(ARENA_CHUNK_BYTES, ARENA_MAX_BYTES);
    TextBuffer output(arena, OUTPUT_LIMIT);
    JsonDocument argumentDocument;
    CHECK(argumentDocument.Parse(View(argumentsJson)).IsOk());
    ToolContext context = {arena, View("test-client"), System::MonotonicMs() + timeoutMs};
    JsonWriter writer(output);
    const Status status = Tools::DdnsStatus::SPEC.handler(context, argumentDocument.Root(), writer);
    if (status.IsOk()) {
        CHECK(writer.Finish().IsOk());
        JsonDocument document;
        CHECK(document.Parse(output.View()).IsOk());
        JsonValue member;
        CHECK(document.Root().FindMember("notice", member));
        CHECK(document.Root().FindMember("services", member));
        CHECK(document.Root().FindMember("totalCount", member));
        CHECK(document.Root().FindMember("truncated", member));
    }
    return status;
}
}

TEST_CASE(DdnsStatusRuns)
{
    CHECK(Call("{}", TEST_TIMEOUT_MS).IsOk());
}

TEST_CASE(DdnsStatusRejectsArguments)
{
    CHECK(Call("{\"x\":1}", TEST_TIMEOUT_MS).code == StatusCode::INVALID_ARGUMENT);
}

TEST_CASE(DdnsStatusDeadline)
{
    CHECK(Call("{}", 0).code == StatusCode::TIMED_OUT);
}

TEST_CASE(DdnsStatusListedInCatalog)
{
    bool found = false;
    for (size_t index = 0; index < Tools::TOOL_COUNT; ++index) {
        const ToolSpec* tool = Tools::TOOL_CATALOG[index];
        if (tool != nullptr && strcmp(tool->name, "ddns_status") == 0) {
            found = true;
            CHECK(tool->risk == RiskLevel::READ_ONLY);
            CHECK(tool->isAvailable != nullptr);
        }
    }
    CHECK(found);
}

TEST_CASE(DdnsStatusSchemaIsValidJson)
{
    JsonDocument document;
    CHECK(document.Parse(View(Tools::DdnsStatus::SPEC.inputSchema)).IsOk());
    CHECK(document.Root().Type() == Json::JsonType::OBJECT);
}
