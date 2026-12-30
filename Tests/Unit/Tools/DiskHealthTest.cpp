// disk_health 工具的单元测试：参数检查、结果结构、目录登记与 schema 解析。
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
namespace Tools::DiskHealth {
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
// 内存池与输出上限、期限
const size_t CHUNK_BYTES = 4096;
const size_t MAX_BYTES = 1048576;
const size_t OUTPUT_LIMIT = 262144;
const int64_t TEST_TIMEOUT_MS = 30000;

// 由常量文本构造视图的简写
TextView View(const char* text)
{
    return TextView::FromCString(text);
}

// 解析参数文本并调用 handler，返回状态
Status Call(Arena& arena, TextBuffer& output, const char* argumentsJson)
{
    JsonDocument argumentDocument;
    CHECK(argumentDocument.Parse(View(argumentsJson)).IsOk());
    ToolContext context = {arena, View("test-client"), System::MonotonicMs() + TEST_TIMEOUT_MS};
    JsonWriter writer(output);
    const Status status = Tools::DiskHealth::SPEC.handler(context, argumentDocument.Root(), writer);
    if (status.IsOk()) {
        CHECK(writer.Finish().IsOk());
    }
    return status;
}

// 核对参数被拒绝时的状态码
void CheckRejected(const char* argumentsJson, StatusCode expected)
{
    Arena arena(CHUNK_BYTES, MAX_BYTES);
    TextBuffer output(arena, OUTPUT_LIMIT);
    CHECK(Call(arena, output, argumentsJson).code == expected);
}
}

TEST_CASE(DiskHealthReportsStructure)
{
    Arena arena(CHUNK_BYTES, MAX_BYTES);
    TextBuffer output(arena, OUTPUT_LIMIT);
    CHECK(Call(arena, output, "{}").IsOk());

    JsonDocument document;
    CHECK(document.Parse(output.View()).IsOk());
    const JsonValue root = document.Root();
    JsonValue value;
    CHECK(root.FindMember("smartAvailable", value));
    CHECK(root.FindMember("disks", value));
    CHECK(value.Type() == Json::JsonType::ARRAY);
    CHECK(root.FindMember("arrays", value));
    CHECK(root.FindMember("mounts", value));
    CHECK(root.FindMember("truncated", value));
    CHECK(root.FindMember("notice", value));
}

TEST_CASE(DiskHealthRejectsArguments)
{
    CheckRejected("{\"x\":1}", StatusCode::INVALID_ARGUMENT);
    CheckRejected("{\"device\":1}", StatusCode::INVALID_ARGUMENT);
    CheckRejected("{\"device\":\"\"}", StatusCode::INVALID_ARGUMENT);
    CheckRejected("{\"device\":\"../sda\"}", StatusCode::INVALID_ARGUMENT);
    CheckRejected("{\"device\":\"abcdefghijklmnopqrstuvwxyzabcdefg\"}", StatusCode::INVALID_ARGUMENT);
    CheckRejected("{\"device\":\"nosuchdisk\"}", StatusCode::NOT_FOUND);
}

TEST_CASE(DiskHealthListedInCatalog)
{
    bool found = false;
    for (size_t index = 0; index < Tools::TOOL_COUNT; ++index) {
        const ToolSpec* tool = Tools::TOOL_CATALOG[index];
        if (tool != nullptr && tool->name != nullptr && strcmp(tool->name, "disk_health") == 0) {
            found = true;
            CHECK(tool->risk == RiskLevel::READ_ONLY);
            CHECK(tool->isAvailable == nullptr);
        }
    }
    CHECK(found);
}

TEST_CASE(DiskHealthSchemaIsValidJson)
{
    JsonDocument document;
    CHECK(document.Parse(View(Tools::DiskHealth::SPEC.inputSchema)).IsOk());
    CHECK(document.Root().Type() == Json::JsonType::OBJECT);
}
