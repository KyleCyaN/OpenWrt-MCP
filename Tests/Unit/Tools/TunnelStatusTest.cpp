// tunnel_status 工具的单元测试：参数检查、无程序时的结果、目录登记与 schema 解析。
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

namespace Tools::TunnelStatus {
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
const int64_t TEST_TIMEOUT_MS = 30000;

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
    const Status status = Tools::TunnelStatus::SPEC.handler(context, argumentDocument.Root(), writer);
    if (status.IsOk()) {
        CHECK(writer.Finish().IsOk());
        JsonDocument document;
        CHECK(document.Parse(output.View()).IsOk());
        JsonValue notice;
        CHECK(document.Root().FindMember("notice", notice));
        JsonValue truncated;
        CHECK(document.Root().FindMember("truncated", truncated));
    }
    return status;
}
}

TEST_CASE(TunnelStatusAllTypes)
{
    CHECK(Call("{}", TEST_TIMEOUT_MS).IsOk());
}

TEST_CASE(TunnelStatusEachType)
{
    CHECK(Call("{\"type\":\"wireguard\"}", TEST_TIMEOUT_MS).IsOk());
    CHECK(Call("{\"type\":\"zerotier\"}", TEST_TIMEOUT_MS).IsOk());
    CHECK(Call("{\"type\":\"ipsec\"}", TEST_TIMEOUT_MS).IsOk());
    CHECK(Call("{\"type\":\"openvpn\"}", TEST_TIMEOUT_MS).IsOk());
    CHECK(Call("{\"type\":\"frp\"}", TEST_TIMEOUT_MS).IsOk());
}

TEST_CASE(TunnelStatusRejectsArguments)
{
    CHECK(Call("{\"x\":1}", TEST_TIMEOUT_MS).code == StatusCode::INVALID_ARGUMENT);
    CHECK(Call("{\"type\":\"pptp\"}", TEST_TIMEOUT_MS).code == StatusCode::INVALID_ARGUMENT);
    CHECK(Call("{\"type\":1}", TEST_TIMEOUT_MS).code == StatusCode::INVALID_ARGUMENT);
}

TEST_CASE(TunnelStatusDeadline)
{
    CHECK(Call("{}", 0).code == StatusCode::TIMED_OUT);
}

TEST_CASE(TunnelStatusListedInCatalog)
{
    bool found = false;
    for (size_t index = 0; index < Tools::TOOL_COUNT; ++index) {
        const ToolSpec* tool = Tools::TOOL_CATALOG[index];
        if (tool != nullptr && strcmp(tool->name, "tunnel_status") == 0) {
            found = true;
            CHECK(tool->risk == RiskLevel::READ_ONLY);
        }
    }
    CHECK(found);
}

TEST_CASE(TunnelStatusSchemaIsValidJson)
{
    JsonDocument document;
    CHECK(document.Parse(View(Tools::TunnelStatus::SPEC.inputSchema)).IsOk());
    CHECK(document.Root().Type() == Json::JsonType::OBJECT);
}
