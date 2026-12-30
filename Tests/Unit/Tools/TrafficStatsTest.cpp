// traffic_stats 工具的单元测试：参数检查、没有 nlbw 时的行为、目录登记与 schema 解析。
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
namespace Tools::TrafficStats {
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

Status CallHandler(const char* argumentsJson)
{
    Arena arena(CHUNK_BYTES, ARENA_LIMIT);
    TextBuffer output(arena, OUTPUT_LIMIT);
    JsonDocument argumentDocument;
    CHECK(argumentDocument.Parse(View(argumentsJson)).IsOk());
    ToolContext context = {arena, View("test-client"), System::MonotonicMs() + TEST_TIMEOUT_MS};
    JsonWriter writer(output);
    const Status status = Tools::TrafficStats::SPEC.handler(context, argumentDocument.Root(), writer);
    if (!status.IsOk()) {
        // 错误说明指向局部 arena，只把错误码带出去
        return Status::Fail(status.code, "");
    }
    CHECK(writer.Finish().IsOk());
    JsonDocument document;
    CHECK(document.Parse(output.View()).IsOk());
    JsonValue member;
    CHECK(document.Root().FindMember("rows", member));
    CHECK(document.Root().FindMember("truncated", member));
    CHECK(document.Root().FindMember("notice", member));
    return status;
}
}

TEST_CASE(TrafficStatsValidArguments)
{
    const Status status = CallHandler("{\"groupBy\":\"protocol\",\"limit\":200}");
    // 没有 nlbw 或 nlbwmon 没有运行时返回 UNAVAILABLE
    CHECK(status.IsOk() || status.code == StatusCode::UNAVAILABLE);
}

TEST_CASE(TrafficStatsRejectsBadArguments)
{
    CHECK(CallHandler("{\"x\":1}").code == StatusCode::INVALID_ARGUMENT);
    CHECK(CallHandler("{\"groupBy\":\"port\"}").code == StatusCode::INVALID_ARGUMENT);
    CHECK(CallHandler("{\"groupBy\":1}").code == StatusCode::INVALID_ARGUMENT);
    CHECK(CallHandler("{\"limit\":0}").code == StatusCode::INVALID_ARGUMENT);
    CHECK(CallHandler("{\"limit\":201}").code == StatusCode::INVALID_ARGUMENT);
    CHECK(CallHandler("{\"limit\":\"5\"}").code == StatusCode::INVALID_ARGUMENT);
}

TEST_CASE(TrafficStatsListedInCatalog)
{
    bool found = false;
    for (size_t index = 0; index < Tools::TOOL_COUNT; ++index) {
        const ToolSpec* tool = Tools::TOOL_CATALOG[index];
        if (strcmp(tool->name, "traffic_stats") == 0) {
            found = true;
            CHECK(tool->risk == RiskLevel::READ_ONLY);
            CHECK(tool->isAvailable != nullptr);
        }
    }
    CHECK(found);
}

TEST_CASE(TrafficStatsSchemaIsValidJson)
{
    JsonDocument document;
    CHECK(document.Parse(View(Tools::TrafficStats::SPEC.inputSchema)).IsOk());
    CHECK(document.Root().Type() == Json::JsonType::OBJECT);
}
