// cron_list 工具的单元测试：参数检查、结果结构、目录登记与 schema 解析。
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
namespace Tools::CronList {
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
const int64_t TEST_TIMEOUT_MS = 10000;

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
    const Status status = Tools::CronList::SPEC.handler(context, argumentDocument.Root(), writer);
    if (status.IsOk()) {
        CHECK(writer.Finish().IsOk());
    }
    return status;
}

// 核对参数被拒绝
void CheckRejected(const char* argumentsJson)
{
    Arena arena(CHUNK_BYTES, MAX_BYTES);
    TextBuffer output(arena, OUTPUT_LIMIT);
    CHECK(Call(arena, output, argumentsJson).code == StatusCode::INVALID_ARGUMENT);
}
}

TEST_CASE(CronListReportsStructure)
{
    Arena arena(CHUNK_BYTES, MAX_BYTES);
    TextBuffer output(arena, OUTPUT_LIMIT);
    CHECK(Call(arena, output, "{\"user\":\"nosuchuser\"}").IsOk());

    JsonDocument document;
    CHECK(document.Parse(output.View()).IsOk());
    const JsonValue root = document.Root();
    JsonValue value;
    CHECK(root.FindMember("jobs", value));
    CHECK(value.Type() == Json::JsonType::ARRAY);
    CHECK_UINT(0, value.ItemCount());
    CHECK(root.FindMember("totalJobs", value));
    CHECK(root.FindMember("truncated", value));
    CHECK(root.FindMember("notice", value));
}

TEST_CASE(CronListRejectsArguments)
{
    CheckRejected("{\"x\":1}");
    CheckRejected("{\"user\":1}");
    CheckRejected("{\"user\":\"\"}");
    CheckRejected("{\"user\":\"../root\"}");
    CheckRejected("{\"user\":\"abcdefghijklmnopqrstuvwxyzabcdefg\"}");
}

TEST_CASE(CronListListedInCatalog)
{
    bool found = false;
    for (size_t index = 0; index < Tools::TOOL_COUNT; ++index) {
        const ToolSpec* tool = Tools::TOOL_CATALOG[index];
        if (tool != nullptr && tool->name != nullptr && strcmp(tool->name, "cron_list") == 0) {
            found = true;
            CHECK(tool->risk == RiskLevel::READ_ONLY);
            CHECK(tool->isAvailable == nullptr);
        }
    }
    CHECK(found);
}

TEST_CASE(CronListSchemaIsValidJson)
{
    JsonDocument document;
    CHECK(document.Parse(View(Tools::CronList::SPEC.inputSchema)).IsOk());
    CHECK(document.Root().Type() == Json::JsonType::OBJECT);
}
