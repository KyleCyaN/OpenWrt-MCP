// plugin_list 工具的单元测试。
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

namespace Tools::PluginList {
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
    const Status status = Tools::PluginList::SPEC.handler(context, argumentDocument.Root(), writer);
    if (status.IsOk()) {
        CHECK(writer.Finish().IsOk());
    }
    return status;
}

} // namespace

TEST_CASE(PluginListListedInCatalog)
{
    bool found = false;
    for (size_t index = 0; index < Tools::TOOL_COUNT; ++index) {
        const ToolSpec* tool = Tools::TOOL_CATALOG[index];
        if (tool != nullptr && tool->name != nullptr && strcmp(tool->name, "plugin_list") == 0) {
            found = true;
            CHECK(tool->risk == RiskLevel::READ_ONLY);
            CHECK(tool->handler != nullptr);
        }
    }
    CHECK(found);
}

TEST_CASE(PluginListSchemaIsValidJson)
{
    JsonDocument doc;
    CHECK(doc.Parse(View(Tools::PluginList::SPEC.inputSchema)).IsOk());
    CHECK(doc.Root().Type() == Json::JsonType::OBJECT);
}

TEST_CASE(PluginListRejectsInvalidArguments)
{
    Arena arena(DEFAULT_CHUNK_BYTES, DEFAULT_MAX_BYTES);
    TextBuffer output1(arena, OUTPUT_LIMIT);
    JsonDocument doc1;
    CHECK(CallHandler(arena, output1, doc1, "{\"x\":1}").code == StatusCode::INVALID_ARGUMENT);

    TextBuffer output2(arena, OUTPUT_LIMIT);
    JsonDocument doc2;
    CHECK(CallHandler(arena, output2, doc2, "{\"category\":\"x\"}").code == StatusCode::INVALID_ARGUMENT);

    TextBuffer output3(arena, OUTPUT_LIMIT);
    JsonDocument doc3;
    CHECK(CallHandler(arena, output3, doc3, "{\"running\":\"yes\"}").code == StatusCode::INVALID_ARGUMENT);
}

TEST_CASE(PluginListReturnsValidResult)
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

    JsonValue plugins;
    CHECK(root.FindMember("plugins", plugins));
    CHECK(plugins.Type() == Json::JsonType::ARRAY);

    JsonValue notice;
    CHECK(root.FindMember("notice", notice));
}
