// device_capabilities 工具的单元测试：参数检查、输出结构、schema 解析与目录登记。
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
namespace Tools::DeviceCapabilities {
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
    return Tools::DeviceCapabilities::SPEC.handler(context, argumentDocument.Root(), writer);
}

// 取出数组成员的元素个数；不存在或不是数组返回 0
size_t MemberCount(const JsonValue& object, const char* name)
{
    JsonValue value;
    if (!object.FindMember(name, value)) {
        return 0;
    }
    return value.ItemCount();
}
}

TEST_CASE(DeviceCapabilitiesAcceptsEmptyArguments)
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

    JsonValue notice;
    CHECK(root.FindMember("notice", notice));
    CHECK(root.FindMember("programs", notice));
    CHECK(root.FindMember("missingPrograms", notice));
    CHECK(root.FindMember("kernel", notice));
    CHECK(MemberCount(root, "tools") > 0);

    JsonValue truncated;
    CHECK(root.FindMember("truncated", truncated));
    bool truncatedFlag = true;
    CHECK(truncated.GetBool(truncatedFlag));
    CHECK(!truncatedFlag);

    // 找到的程序数与缺失程序数之和等于固定的程序名个数
    const size_t foundCount = MemberCount(root, "programs");
    const size_t missingCount = MemberCount(root, "missingPrograms");
    CHECK_UINT(32, foundCount + missingCount);
}

TEST_CASE(DeviceCapabilitiesRejectsUnknownArgument)
{
    Arena arena(ARENA_CHUNK_BYTES, ARENA_MAX_BYTES);
    TextBuffer output(arena, OUTPUT_LIMIT);
    JsonDocument argumentDocument;
    const Status status = CallHandler(arena, output, argumentDocument, "{\"x\":1}");
    CHECK(status.code == StatusCode::INVALID_ARGUMENT);
    CHECK_TEXT("x: unknown argument", status.message);
}

TEST_CASE(DeviceCapabilitiesListedInCatalog)
{
    bool found = false;
    for (size_t index = 0; index < Tools::TOOL_COUNT; ++index) {
        const ToolSpec* tool = Tools::TOOL_CATALOG[index];
        if (tool != nullptr && tool->name != nullptr && strcmp(tool->name, "device_capabilities") == 0) {
            found = true;
            CHECK(tool->risk == RiskLevel::READ_ONLY);
            CHECK(tool->isAvailable == nullptr);
            CHECK(tool->handler != nullptr);
        }
    }
    CHECK(found);
}

TEST_CASE(DeviceCapabilitiesSchemaIsValidJson)
{
    JsonDocument document;
    CHECK(document.Parse(View(Tools::DeviceCapabilities::SPEC.inputSchema)).IsOk());
    JsonValue root = document.Root();
    CHECK(root.Type() == Json::JsonType::OBJECT);
}
