// process_inspect 工具的单元测试：参数检查、读取各部分的进程信息、不返回环境变量。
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
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <unistd.h>

// 工具目录里声明的描述
namespace Tools::ProcessInspect {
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
const size_t TEST_CHUNK_BYTES = 4096;
const size_t TEST_MAX_BYTES = 8388608;

// 输出缓冲上限与期限
const size_t OUTPUT_LIMIT = 262144;
const int64_t TEST_TIMEOUT_MS = 10000;

// 通常不存在的进程号上限
const int64_t ABSENT_PID = 4194304;

// 环境变量名与假密码
const char* const SECRET_NAME = "OPENWRT_MCP_TEST_SECRET";
const char* const SECRET_VALUE = "FakeSecretValue123";

// 由常量文本构造视图的简写
TextView View(const char* text)
{
    return TextView::FromCString(text);
}

// 解析参数文本并调用处理函数
Status CallHandler(Arena& arena, TextBuffer& output, JsonDocument& argumentDocument, const char* argumentsJson)
{
    const Status parseStatus = argumentDocument.Parse(View(argumentsJson));
    CHECK(parseStatus.IsOk());
    ToolContext context = {arena, View("test-client"), MonotonicMs() + TEST_TIMEOUT_MS};
    JsonWriter writer(output);
    return Tools::ProcessInspect::SPEC.handler(context, argumentDocument.Root(), writer);
}

// 判断文本里是否出现指定片段
bool TextContains(const Base::TextView& text, const char* needle)
{
    size_t position = 0;
    return text.Find(View(needle), position);
}

// 判断输出里有没有某个成员
bool HasMember(const JsonValue& object, const char* name)
{
    JsonValue value;
    return object.FindMember(name, value);
}
}

TEST_CASE(ProcessInspectListedInCatalog)
{
    bool found = false;
    for (size_t index = 0; index < Tools::TOOL_COUNT; ++index) {
        const ToolSpec* tool = Tools::TOOL_CATALOG[index];
        if (tool != nullptr && tool->name != nullptr && strcmp(tool->name, "process_inspect") == 0) {
            found = true;
            CHECK(tool->risk == RiskLevel::READ_ONLY);
            CHECK(tool->isAvailable == nullptr);
            CHECK(tool->handler != nullptr);
        }
    }
    CHECK(found);
}

TEST_CASE(ProcessInspectSchemaIsValidJson)
{
    JsonDocument document;
    CHECK(document.Parse(View(Tools::ProcessInspect::SPEC.inputSchema)).IsOk());
    JsonValue root = document.Root();
    CHECK(root.Type() == Json::JsonType::OBJECT);
}

TEST_CASE(ProcessInspectRejectsUnknownArgument)
{
    Arena arena(TEST_CHUNK_BYTES, TEST_MAX_BYTES);
    TextBuffer output(arena, OUTPUT_LIMIT);
    JsonDocument argumentDocument;
    const Status status = CallHandler(arena, output, argumentDocument, "{\"x\":1}");
    CHECK(status.code == StatusCode::INVALID_ARGUMENT);
}

TEST_CASE(ProcessInspectRejectsBadPid)
{
    Arena arena(TEST_CHUNK_BYTES, TEST_MAX_BYTES);
    TextBuffer output(arena, OUTPUT_LIMIT);
    JsonDocument argumentDocument;
    CHECK(CallHandler(arena, output, argumentDocument, "{\"pid\":0}").code == StatusCode::INVALID_ARGUMENT);
    CHECK(CallHandler(arena, output, argumentDocument, "{\"pid\":999999999}").code == StatusCode::INVALID_ARGUMENT);
    CHECK(CallHandler(arena, output, argumentDocument, "{\"pid\":\"123\"}").code == StatusCode::INVALID_ARGUMENT);
    CHECK(CallHandler(arena, output, argumentDocument, "{}").code == StatusCode::INVALID_ARGUMENT);
}

TEST_CASE(ProcessInspectRejectsBadSections)
{
    Arena arena(TEST_CHUNK_BYTES, TEST_MAX_BYTES);
    TextBuffer output(arena, OUTPUT_LIMIT);
    JsonDocument argumentDocument;
    CHECK(CallHandler(arena, output, argumentDocument, "{\"pid\":1,\"sections\":[]}").code
        == StatusCode::INVALID_ARGUMENT);
    CHECK(CallHandler(arena, output, argumentDocument, "{\"pid\":1,\"sections\":[\"environ\"]}").code
        == StatusCode::INVALID_ARGUMENT);
    CHECK(CallHandler(arena, output, argumentDocument, "{\"pid\":1,\"sections\":\"maps\"}").code
        == StatusCode::INVALID_ARGUMENT);
    CHECK(CallHandler(arena, output, argumentDocument, "{\"pid\":1,\"sections\":[\"maps\",\"maps\",\"maps\",\"maps\",\"maps\"]}").code
        == StatusCode::INVALID_ARGUMENT);
}

TEST_CASE(ProcessInspectReadsOwnProcess)
{
    Arena arena(TEST_CHUNK_BYTES, TEST_MAX_BYTES);
    TextBuffer output(arena, OUTPUT_LIMIT);
    JsonDocument argumentDocument;
    char arguments[64];
    const int written = snprintf(arguments, sizeof(arguments), "{\"pid\":%d}", static_cast<int>(getpid()));
    CHECK(written > 0 && static_cast<size_t>(written) < sizeof(arguments));
    const Status status = CallHandler(arena, output, argumentDocument, arguments);
    CHECK(status.IsOk());
    if (!status.IsOk()) {
        return;
    }
    JsonDocument document;
    CHECK(document.Parse(output.View()).IsOk());
    JsonValue root = document.Root();
    CHECK(root.Type() == Json::JsonType::OBJECT);
    CHECK(HasMember(root, "notice"));

    // 四个部分都应有内容
    JsonValue maps;
    CHECK(root.FindMember("maps", maps));
    CHECK(maps.Type() == Json::JsonType::OBJECT);
    JsonValue mapEntries;
    CHECK(maps.FindMember("entries", mapEntries) && mapEntries.ItemCount() > 0);

    JsonValue descriptors;
    CHECK(root.FindMember("descriptors", descriptors));
    CHECK(descriptors.Type() == Json::JsonType::OBJECT);

    JsonValue threads;
    CHECK(root.FindMember("threads", threads));
    CHECK(threads.Type() == Json::JsonType::OBJECT);

    JsonValue limits;
    CHECK(root.FindMember("limits", limits));
    CHECK(limits.Type() == Json::JsonType::ARRAY);
    CHECK(limits.ItemCount() > 0);
}

TEST_CASE(ProcessInspectThreadsOnlyOmitsMaps)
{
    Arena arena(TEST_CHUNK_BYTES, TEST_MAX_BYTES);
    TextBuffer output(arena, OUTPUT_LIMIT);
    JsonDocument argumentDocument;
    char arguments[96];
    const int written = snprintf(arguments, sizeof(arguments), "{\"pid\":%d,\"sections\":[\"threads\"]}",
        static_cast<int>(getpid()));
    CHECK(written > 0 && static_cast<size_t>(written) < sizeof(arguments));
    const Status status = CallHandler(arena, output, argumentDocument, arguments);
    CHECK(status.IsOk());
    if (!status.IsOk()) {
        return;
    }
    JsonDocument document;
    CHECK(document.Parse(output.View()).IsOk());
    JsonValue root = document.Root();
    CHECK(!HasMember(root, "maps"));
    CHECK(!HasMember(root, "descriptors"));
    CHECK(!HasMember(root, "limits"));
    CHECK(HasMember(root, "threads"));
}

TEST_CASE(ProcessInspectAbsentProcess)
{
    // 4194304 通常不存在，存在时跳过
    char processPath[64];
    const int pathWritten = snprintf(processPath, sizeof(processPath), "/proc/%ld", static_cast<long>(ABSENT_PID));
    CHECK(pathWritten > 0 && static_cast<size_t>(pathWritten) < sizeof(processPath));
    if (access(processPath, F_OK) == 0) {
        return;
    }
    Arena arena(TEST_CHUNK_BYTES, TEST_MAX_BYTES);
    TextBuffer output(arena, OUTPUT_LIMIT);
    JsonDocument argumentDocument;
    char arguments[64];
    const int written = snprintf(arguments, sizeof(arguments), "{\"pid\":%ld}", static_cast<long>(ABSENT_PID));
    CHECK(written > 0 && static_cast<size_t>(written) < sizeof(arguments));
    const Status status = CallHandler(arena, output, argumentDocument, arguments);
    CHECK(status.code == StatusCode::NOT_FOUND);
}

TEST_CASE(ProcessInspectNeverReturnsEnvironment)
{
    // 设置一个假密码环境变量，确认输出里不出现
    CHECK(setenv(SECRET_NAME, SECRET_VALUE, 1) == 0);
    Arena arena(TEST_CHUNK_BYTES, TEST_MAX_BYTES);
    TextBuffer output(arena, OUTPUT_LIMIT);
    JsonDocument argumentDocument;
    char arguments[64];
    const int written = snprintf(arguments, sizeof(arguments), "{\"pid\":%d}", static_cast<int>(getpid()));
    CHECK(written > 0 && static_cast<size_t>(written) < sizeof(arguments));
    const Status status = CallHandler(arena, output, argumentDocument, arguments);
    CHECK(status.IsOk());
    if (!status.IsOk()) {
        return;
    }
    CHECK(!TextContains(output.View(), SECRET_VALUE));
    unsetenv(SECRET_NAME);
}
