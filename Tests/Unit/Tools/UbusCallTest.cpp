// ubus_call 工具的单元测试：目录登记、方法分类、参数校验与授权检查。
// SPDX-License-Identifier: GPL-3.0-only
#include "Support/TestFramework.h"

#include "Base/Arena.h"
#include "Base/Array.h"
#include "Base/Status.h"
#include "Base/TextBuffer.h"
#include "Base/TextView.h"
#include "Json/JsonValue.h"
#include "Json/JsonWriter.h"
#include "Policy/ToolGuard.h"
#include "System/Clock.h"
#include "Tools/Tool.h"

#include <string.h>

namespace Tools::UbusCall {
enum class UbusDecision { READ_ONLY, NEEDS_GRANT, REFUSED };
UbusDecision ClassifyUbusMethod(Base::TextView objectName, Base::TextView methodName);
void WriteUbusReply(Base::Arena& arena, const Json::JsonValue& value, Base::TextView memberName, size_t depth, size_t& totalTextBytes, bool& truncated, Json::JsonWriter& writer);
extern const Tools::ToolSpec SPEC;
}

using Base::Arena;
using Base::Array;
using Base::Status;
using Base::StatusCode;
using Base::TextBuffer;
using Base::TextView;
using Json::JsonDocument;
using Json::JsonWriter;
using Policy::ToolGrants;
using Policy::ToolGuard;
using System::MonotonicMs;
using Tools::RiskLevel;
using Tools::ToolContext;
using Tools::ToolSpec;
using Tools::UbusCall::ClassifyUbusMethod;
using Tools::UbusCall::UbusDecision;

namespace {

const size_t TEST_ARENA_CHUNK = 4096;
const size_t TEST_ARENA_MAX = 1048576;
const size_t OUTPUT_LIMIT = 262144;
const int64_t TEST_TIMEOUT_MS = 10000;

TextView View(const char* text)
{
    return TextView::FromCString(text);
}

class FakeUbusGuard final : public ToolGuard {
public:
    explicit FakeUbusGuard(Arena& arena) : allowedMethods(arena)
    {
        grants = {};
        grants.ubusMethods = &allowedMethods;
    }

    const ToolGrants& Grants() const override
    {
        return grants;
    }

    const char* StateDirectory() const override
    {
        return "/tmp";
    }

    void RecordDetail(const char*, TextView, TextView) override
    {
    }

    Array<TextView> allowedMethods;
    ToolGrants grants;
};

Status CallUbusTool(Arena& arena, ToolGuard* guard, const char* argsJson, TextBuffer& output)
{
    JsonDocument doc;
    CHECK(doc.Parse(View(argsJson)).IsOk());
    ToolContext context = {arena, View("test-client"), MonotonicMs() + TEST_TIMEOUT_MS, guard};
    JsonWriter writer(output);
    return Tools::UbusCall::SPEC.handler(context, doc.Root(), writer);
}

} // namespace

TEST_CASE(UbusCallListedInCatalog)
{
    bool found = false;
    for (size_t index = 0; index < Tools::TOOL_COUNT; ++index) {
        const ToolSpec* tool = Tools::TOOL_CATALOG[index];
        if (tool != nullptr && tool->name != nullptr && strcmp(tool->name, "ubus_call") == 0) {
            found = true;
            CHECK(tool->risk == RiskLevel::NEEDS_GRANT);
            CHECK(tool->isAvailable == nullptr);
            CHECK(tool->handler != nullptr);
            JsonDocument schemaDoc;
            CHECK(schemaDoc.Parse(View(tool->inputSchema)).IsOk());
        }
    }
    CHECK(found);
}

TEST_CASE(UbusCallClassifyMethods)
{
    CHECK(ClassifyUbusMethod(View("system"), View("board")) == UbusDecision::READ_ONLY);
    CHECK(ClassifyUbusMethod(View("service"), View("list")) == UbusDecision::READ_ONLY);
    CHECK(ClassifyUbusMethod(View("network.interface.lan"), View("status")) == UbusDecision::READ_ONLY);
    CHECK(ClassifyUbusMethod(View("hostapd.wlan0"), View("get_clients")) == UbusDecision::READ_ONLY);
    CHECK(ClassifyUbusMethod(View("hostapd.wlan0"), View("get_status")) == UbusDecision::READ_ONLY);

    CHECK(ClassifyUbusMethod(View("uci"), View("get")) == UbusDecision::REFUSED);
    CHECK(ClassifyUbusMethod(View("file"), View("exec")) == UbusDecision::REFUSED);
    CHECK(ClassifyUbusMethod(View("system"), View("reboot")) == UbusDecision::REFUSED);
    CHECK(ClassifyUbusMethod(View("service"), View("delete")) == UbusDecision::REFUSED);
    CHECK(ClassifyUbusMethod(View("network"), View("reload")) == UbusDecision::REFUSED);
    CHECK(ClassifyUbusMethod(View("network.interface.lan"), View("down")) == UbusDecision::REFUSED);

    CHECK(ClassifyUbusMethod(View("foo"), View("bar")) == UbusDecision::NEEDS_GRANT);
}

TEST_CASE(UbusCallValidatesArgumentsAndGrants)
{
    Arena arena(TEST_ARENA_CHUNK, TEST_ARENA_MAX);
    FakeUbusGuard guard(arena);
    CHECK(guard.allowedMethods.Push(View("file exec")).IsOk());
    TextBuffer output(arena, OUTPUT_LIMIT);

    CHECK(CallUbusTool(arena, &guard, "{\"x\":1}", output).code == StatusCode::INVALID_ARGUMENT);
    CHECK(CallUbusTool(arena, &guard, "{\"object\":\"network.*\",\"method\":\"status\"}", output).code == StatusCode::INVALID_ARGUMENT);
    CHECK(CallUbusTool(arena, &guard, "{\"object\":\"foo\",\"method\":\"bar\",\"timeoutSeconds\":99}", output).code == StatusCode::INVALID_ARGUMENT);
    CHECK(CallUbusTool(arena, &guard, "{\"object\":\"file\",\"method\":\"exec\"}", output).code == StatusCode::PERMISSION_DENIED);
    CHECK(CallUbusTool(arena, &guard, "{\"object\":\"foo\",\"method\":\"bar\"}", output).code == StatusCode::PERMISSION_DENIED);
    CHECK(CallUbusTool(arena, nullptr, "{\"object\":\"foo\",\"method\":\"bar\"}", output).code == StatusCode::PERMISSION_DENIED);
}

TEST_CASE(UbusCallWriteUbusReplyRedactsCommandAndEnv)
{
    Arena arena(TEST_ARENA_CHUNK, TEST_ARENA_MAX);
    JsonDocument doc;
    CHECK(doc.Parse(View("{\"demo\":{\"instances\":{\"a\":{\"command\":[\"/usr/bin/demo\",\"--password\",\"FakeSecretValue123\"],\"env\":{\"API_TOKEN\":\"FakeSecretValue123\"}}}}}")).IsOk());
    TextBuffer output(arena, OUTPUT_LIMIT);
    JsonWriter writer(output);
    size_t totalTextBytes = 0;
    bool truncated = false;
    Tools::UbusCall::WriteUbusReply(arena, doc.Root(), View(""), 0, totalTextBytes, truncated, writer);
    CHECK(writer.Finish().IsOk());

    size_t pos = 0;
    CHECK(output.View().Find(View("/usr/bin/demo"), pos));
    CHECK(!output.View().Find(View("FakeSecretValue123"), pos));
}

TEST_CASE(UbusCallWriteUbusReplyRedactsConfigKey)
{
    Arena arena(TEST_ARENA_CHUNK, TEST_ARENA_MAX);
    JsonDocument doc;
    CHECK(doc.Parse(View("{\"config\":{\"ssid\":\"home\",\"key\":\"FakeSecretValue123\"}}")).IsOk());
    TextBuffer output(arena, OUTPUT_LIMIT);
    JsonWriter writer(output);
    size_t totalTextBytes = 0;
    bool truncated = false;
    Tools::UbusCall::WriteUbusReply(arena, doc.Root(), View(""), 0, totalTextBytes, truncated, writer);
    CHECK(writer.Finish().IsOk());

    size_t pos = 0;
    CHECK(output.View().Find(View("home"), pos));
    CHECK(!output.View().Find(View("FakeSecretValue123"), pos));
}

TEST_CASE(UbusCallWriteUbusReplyTruncatesDeepArray)
{
    Arena arena(TEST_ARENA_CHUNK, TEST_ARENA_MAX);
    JsonDocument doc;
    CHECK(doc.Parse(View("[[[[[1]]]]]")).IsOk());
    TextBuffer output(arena, OUTPUT_LIMIT);
    JsonWriter writer(output);
    size_t totalTextBytes = 0;
    bool truncated = false;
    Tools::UbusCall::WriteUbusReply(arena, doc.Root(), View(""), 30, totalTextBytes, truncated, writer);
    CHECK(writer.Finish().IsOk());
    CHECK(truncated);

    JsonDocument verifyDoc;
    CHECK(verifyDoc.Parse(output.View()).IsOk());
}
