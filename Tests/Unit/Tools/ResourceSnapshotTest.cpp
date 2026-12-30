// resource_snapshot 工具的单元测试：参数检查、输出结构、schema 解析与目录登记。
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
namespace Tools::ResourceSnapshot {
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
// 测试用内存池的块大小与总量上限
const size_t ARENA_CHUNK_BYTES = 4096;
const size_t ARENA_MAX_BYTES = 4194304;

// 输出缓冲上限与期限
const size_t OUTPUT_LIMIT = 262144;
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
    return Tools::ResourceSnapshot::SPEC.handler(context, argumentDocument.Root(), writer);
}

// 核对结果有 notice 成员
void CheckResultHasNotice(const JsonValue& root)
{
    JsonValue notice;
    CHECK(root.FindMember("notice", notice));
}
}

TEST_CASE(ResourceSnapshotAcceptsNoArguments)
{
    Arena arena(ARENA_CHUNK_BYTES, ARENA_MAX_BYTES);
    TextBuffer output(arena, OUTPUT_LIMIT);
    JsonDocument argumentDocument;
    const Status status = CallHandler(arena, output, argumentDocument, "{}");
    CHECK(status.IsOk());

    JsonDocument document;
    CHECK(document.Parse(output.View()).IsOk());
    JsonValue root = document.Root();
    CHECK(root.Type() == Json::JsonType::OBJECT);
    CheckResultHasNotice(root);

    JsonValue sampleMs;
    CHECK(root.FindMember("sampleMs", sampleMs));
    CHECK(sampleMs.Type() == Json::JsonType::INTEGER);

    JsonValue temperatureStatus;
    CHECK(root.FindMember("temperatureStatus", temperatureStatus));
    TextView temperatureText = View("");
    CHECK(temperatureStatus.GetText(temperatureText));
    CHECK(temperatureText.Equals(View("ok"))
        || temperatureText.Equals(View("no temperature sensor is exposed by the kernel")));

    JsonValue truncated;
    CHECK(root.FindMember("truncated", truncated));
    bool truncatedFlag = true;
    CHECK(truncated.GetBool(truncatedFlag));
    CHECK(!truncatedFlag);
}

TEST_CASE(ResourceSnapshotRejectsUnknownArgument)
{
    Arena arena(ARENA_CHUNK_BYTES, ARENA_MAX_BYTES);
    TextBuffer output(arena, OUTPUT_LIMIT);
    JsonDocument argumentDocument;
    const Status status = CallHandler(arena, output, argumentDocument, "{\"x\":1}");
    CHECK(status.code == StatusCode::INVALID_ARGUMENT);
    CHECK_TEXT("x: unknown argument", status.message);
}

TEST_CASE(ResourceSnapshotValidatesSampleMs)
{
    Arena arena(ARENA_CHUNK_BYTES, ARENA_MAX_BYTES);
    TextBuffer output(arena, OUTPUT_LIMIT);
    JsonDocument lowDocument;
    const Status lowStatus = CallHandler(arena, output, lowDocument, "{\"sampleMs\":99}");
    CHECK(lowStatus.code == StatusCode::INVALID_ARGUMENT);

    Arena otherArena(ARENA_CHUNK_BYTES, ARENA_MAX_BYTES);
    TextBuffer otherOutput(otherArena, OUTPUT_LIMIT);
    JsonDocument highDocument;
    const Status highStatus = CallHandler(otherArena, otherOutput, highDocument, "{\"sampleMs\":5001}");
    CHECK(highStatus.code == StatusCode::INVALID_ARGUMENT);

    Arena typeArena(ARENA_CHUNK_BYTES, ARENA_MAX_BYTES);
    TextBuffer typeOutput(typeArena, OUTPUT_LIMIT);
    JsonDocument typeDocument;
    const Status typeStatus = CallHandler(typeArena, typeOutput, typeDocument, "{\"sampleMs\":\"fast\"}");
    CHECK(typeStatus.code == StatusCode::INVALID_ARGUMENT);
}

TEST_CASE(ResourceSnapshotListedInCatalog)
{
    bool found = false;
    for (size_t index = 0; index < Tools::TOOL_COUNT; ++index) {
        const ToolSpec* tool = Tools::TOOL_CATALOG[index];
        if (tool != nullptr && tool->name != nullptr && strcmp(tool->name, "resource_snapshot") == 0) {
            found = true;
            CHECK(tool->risk == RiskLevel::READ_ONLY);
            CHECK(tool->isAvailable == nullptr);
            CHECK(tool->handler != nullptr);
        }
    }
    CHECK(found);
}

TEST_CASE(ResourceSnapshotSchemaIsValidJson)
{
    JsonDocument document;
    CHECK(document.Parse(View(Tools::ResourceSnapshot::SPEC.inputSchema)).IsOk());
    JsonValue root = document.Root();
    CHECK(root.Type() == Json::JsonType::OBJECT);
}
