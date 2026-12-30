// log_read 工具的单元测试：参数检查、来源与级别校验、schema 解析与目录登记。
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
#include <string.h>

// 工具目录里声明的描述
namespace Tools::LogRead {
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
    return Tools::LogRead::SPEC.handler(context, argumentDocument.Root(), writer);
}
}

TEST_CASE(LogReadRejectsUnknownArgument)
{
    Arena arena(ARENA_CHUNK_BYTES, ARENA_MAX_BYTES);
    TextBuffer output(arena, OUTPUT_LIMIT);
    JsonDocument argumentDocument;
    const Status status = CallHandler(arena, output, argumentDocument, "{\"x\":1}");
    CHECK(status.code == StatusCode::INVALID_ARGUMENT);
    CHECK_TEXT("x: unknown argument", status.message);
}

TEST_CASE(LogReadValidatesLines)
{
    Arena arena(ARENA_CHUNK_BYTES, ARENA_MAX_BYTES);
    TextBuffer output(arena, OUTPUT_LIMIT);
    JsonDocument zeroDocument;
    const Status zeroStatus = CallHandler(arena, output, zeroDocument, "{\"lines\":0}");
    CHECK(zeroStatus.code == StatusCode::INVALID_ARGUMENT);

    Arena otherArena(ARENA_CHUNK_BYTES, ARENA_MAX_BYTES);
    TextBuffer otherOutput(otherArena, OUTPUT_LIMIT);
    JsonDocument highDocument;
    const Status highStatus = CallHandler(otherArena, otherOutput, highDocument, "{\"lines\":1001}");
    CHECK(highStatus.code == StatusCode::INVALID_ARGUMENT);

    Arena typeArena(ARENA_CHUNK_BYTES, ARENA_MAX_BYTES);
    TextBuffer typeOutput(typeArena, OUTPUT_LIMIT);
    JsonDocument typeDocument;
    const Status typeStatus = CallHandler(typeArena, typeOutput, typeDocument, "{\"lines\":\"many\"}");
    CHECK(typeStatus.code == StatusCode::INVALID_ARGUMENT);
}

TEST_CASE(LogReadValidatesChoicesAndTexts)
{
    Arena arena(ARENA_CHUNK_BYTES, ARENA_MAX_BYTES);
    TextBuffer output(arena, OUTPUT_LIMIT);
    JsonDocument levelDocument;
    const Status levelStatus = CallHandler(arena, output, levelDocument, "{\"minimumLevel\":\"x\"}");
    CHECK(levelStatus.code == StatusCode::INVALID_ARGUMENT);

    Arena sourceArena(ARENA_CHUNK_BYTES, ARENA_MAX_BYTES);
    TextBuffer sourceOutput(sourceArena, OUTPUT_LIMIT);
    JsonDocument sourceDocument;
    const Status sourceStatus = CallHandler(sourceArena, sourceOutput, sourceDocument, "{\"source\":\"syslog\"}");
    CHECK(sourceStatus.code == StatusCode::INVALID_ARGUMENT);

    // keyword 超过 128 字节
    char longKeywordArguments[256];
    char keywordText[160];
    memset(keywordText, 'a', 129);
    keywordText[129] = '\0';
    const int keywordWritten = snprintf(longKeywordArguments, sizeof(longKeywordArguments), "{\"keyword\":\"%s\"}",
        keywordText);
    CHECK(keywordWritten > 0 && static_cast<size_t>(keywordWritten) < sizeof(longKeywordArguments));
    Arena keywordArena(ARENA_CHUNK_BYTES, ARENA_MAX_BYTES);
    TextBuffer keywordOutput(keywordArena, OUTPUT_LIMIT);
    JsonDocument keywordDocument;
    const Status keywordStatus = CallHandler(keywordArena, keywordOutput, keywordDocument, longKeywordArguments);
    CHECK(keywordStatus.code == StatusCode::INVALID_ARGUMENT);

    // process 超过 64 字节
    char longProcessArguments[256];
    const int processWritten = snprintf(longProcessArguments, sizeof(longProcessArguments), "{\"process\":\"%s\"}",
        "0123456789012345678901234567890123456789012345678901234567890123456789");
    CHECK(processWritten > 0 && static_cast<size_t>(processWritten) < sizeof(longProcessArguments));
    Arena processArena(ARENA_CHUNK_BYTES, ARENA_MAX_BYTES);
    TextBuffer processOutput(processArena, OUTPUT_LIMIT);
    JsonDocument processDocument;
    const Status processStatus = CallHandler(processArena, processOutput, processDocument, longProcessArguments);
    CHECK(processStatus.code == StatusCode::INVALID_ARGUMENT);
}

TEST_CASE(LogReadSystemSourceWithoutUbus)
{
    Arena arena(ARENA_CHUNK_BYTES, ARENA_MAX_BYTES);
    TextBuffer output(arena, OUTPUT_LIMIT);
    JsonDocument argumentDocument;
    const Status status = CallHandler(arena, output, argumentDocument, "{\"source\":\"system\"}");
    // 没有 ubus 的容器里返回 UNAVAILABLE；有 ubus 时也可能成功
    if (!status.IsOk()) {
        CHECK(status.code == StatusCode::UNAVAILABLE);
        CHECK_TEXT("system log service is not available", status.message);
    } else {
        JsonDocument document;
        CHECK(document.Parse(output.View()).IsOk());
        JsonValue root = document.Root();
        CHECK(root.Type() == Json::JsonType::OBJECT);
        JsonValue notice;
        CHECK(root.FindMember("notice", notice));
    }
}

TEST_CASE(LogReadKernelSourceReturnsResult)
{
    Arena arena(ARENA_CHUNK_BYTES, ARENA_MAX_BYTES);
    TextBuffer output(arena, OUTPUT_LIMIT);
    JsonDocument argumentDocument;
    const Status status = CallHandler(arena, output, argumentDocument, "{\"source\":\"kernel\"}");
    // 没有权限的容器里允许失败
    if (!status.IsOk()) {
        CHECK(status.code == StatusCode::PERMISSION_DENIED || status.code == StatusCode::UNAVAILABLE);
        return;
    }
    JsonDocument document;
    CHECK(document.Parse(output.View()).IsOk());
    JsonValue root = document.Root();
    CHECK(root.Type() == Json::JsonType::OBJECT);
    JsonValue notice;
    CHECK(root.FindMember("notice", notice));
    JsonValue source;
    CHECK(root.FindMember("source", source));
    TextView sourceText = View("");
    CHECK(source.GetText(sourceText));
    CHECK(sourceText.Equals(View("kernel")));
    JsonValue entries;
    CHECK(root.FindMember("entries", entries));
    CHECK(entries.Type() == Json::JsonType::ARRAY);
    JsonValue truncated;
    CHECK(root.FindMember("truncated", truncated));
}

TEST_CASE(LogReadListedInCatalog)
{
    bool found = false;
    for (size_t index = 0; index < Tools::TOOL_COUNT; ++index) {
        const ToolSpec* tool = Tools::TOOL_CATALOG[index];
        if (tool != nullptr && tool->name != nullptr && strcmp(tool->name, "log_read") == 0) {
            found = true;
            CHECK(tool->risk == RiskLevel::READ_ONLY);
            CHECK(tool->isAvailable == nullptr);
            CHECK(tool->handler != nullptr);
        }
    }
    CHECK(found);
}

TEST_CASE(LogReadSchemaIsValidJson)
{
    JsonDocument document;
    CHECK(document.Parse(View(Tools::LogRead::SPEC.inputSchema)).IsOk());
    JsonValue root = document.Root();
    CHECK(root.Type() == Json::JsonType::OBJECT);
}
