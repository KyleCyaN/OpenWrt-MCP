// plugin_conflict_check 工具的单元测试。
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

namespace Tools::PluginConflictCheck {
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
    CHECK(argumentDocument.Parse(View(argumentsJson)).IsOk());
    ToolContext context = {arena, View("test-client"), MonotonicMs() + TEST_TIMEOUT_MS};
    JsonWriter writer(output);
    const Status status = Tools::PluginConflictCheck::SPEC.handler(context, argumentDocument.Root(), writer);
    if (status.IsOk()) {
        CHECK(writer.Finish().IsOk());
    }
    return status;
}

} // namespace

TEST_CASE(PluginConflictCheckListedInCatalog)
{
    bool found = false;
    for (size_t index = 0; index < Tools::TOOL_COUNT; ++index) {
        const ToolSpec* tool = Tools::TOOL_CATALOG[index];
        if (tool != nullptr && tool->name != nullptr && strcmp(tool->name, "plugin_conflict_check") == 0) {
            found = true;
            CHECK(tool->risk == RiskLevel::READ_ONLY);
            CHECK(tool->handler != nullptr);
        }
    }
    CHECK(found);
}

TEST_CASE(PluginConflictCheckSchemaIsValidJson)
{
    JsonDocument doc;
    CHECK(doc.Parse(View(Tools::PluginConflictCheck::SPEC.inputSchema)).IsOk());
    CHECK(doc.Root().Type() == Json::JsonType::OBJECT);
}

TEST_CASE(PluginConflictCheckRejectsUnknownArguments)
{
    Arena arena(DEFAULT_CHUNK_BYTES, DEFAULT_MAX_BYTES);
    TextBuffer output(arena, OUTPUT_LIMIT);
    JsonDocument doc;
    CHECK(CallHandler(arena, output, doc, "{\"x\":1}").code == StatusCode::INVALID_ARGUMENT);
}

TEST_CASE(PluginConflictCheckReturnsValidResult)
{
    Arena arena(DEFAULT_CHUNK_BYTES, DEFAULT_MAX_BYTES);
    TextBuffer output(arena, OUTPUT_LIMIT);
    JsonDocument argDoc;
    const Status status = CallHandler(arena, output, argDoc, "{}");
    CHECK(status.IsOk());

    JsonDocument doc;
    CHECK(doc.Parse(output.View()).IsOk());
    const JsonValue root = doc.Root();
    CHECK(root.Type() == Json::JsonType::OBJECT);

    JsonValue findings;
    CHECK(root.FindMember("findings", findings));
    CHECK(findings.Type() == Json::JsonType::ARRAY);

    JsonValue limitations;
    CHECK(root.FindMember("limitations", limitations));
    TextView limText = View("");
    CHECK(limitations.GetText(limText));
    CHECK(limText.length > 0);

    JsonValue notice;
    CHECK(root.FindMember("notice", notice));
}
