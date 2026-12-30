// package_query 工具的单元测试：参数检查、目录登记、schema 解析与没有软件包数据库时的行为。
// SPDX-License-Identifier: GPL-3.0-only

#include "Support/TestFramework.h"

#include "Base/Arena.h"
#include "Base/Status.h"
#include "Base/TextBuffer.h"
#include "Base/TextView.h"
#include "Json/JsonValue.h"
#include "Json/JsonWriter.h"
#include "Platform/PackageManager.h"
#include "System/Clock.h"
#include "Tools/Tool.h"

#include <stddef.h>
#include <stdint.h>
#include <stdio.h>
#include <string.h>

// 工具目录里声明的描述
namespace Tools::PackageQuery {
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
// 默认内存池的块大小与总量上限
const size_t DEFAULT_CHUNK_BYTES = 1024;
const size_t DEFAULT_MAX_BYTES = 1048576;

// 输出缓冲上限与期限
const size_t OUTPUT_LIMIT = 262144;
const int64_t TEST_TIMEOUT_MS = 10000;

// 参数文本缓冲的字节数
const size_t ARGUMENTS_BUFFER_BYTES = 8192;

// 超长参数的长度：包名 129 个字符，路径 4096 个字符
const size_t LONG_NAME_BYTES = 129;
const size_t LONG_PATH_BYTES = 4096;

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
    return Tools::PackageQuery::SPEC.handler(context, argumentDocument.Root(), writer);
}

// 核对对象里有 notice 成员且是文本
bool HasNotice(const JsonValue& root)
{
    JsonValue notice;
    if (!root.FindMember("notice", notice)) {
        return false;
    }
    TextView noticeText = View("");
    return notice.GetText(noticeText);
}

// 是否真的有软件包数据库
bool HasPackageDatabase()
{
    return Platform::DetectPackageSource().format != Platform::PackageFormat::NONE;
}

// 生成 {"<key>":"<fill 重复 fillBytes 次>"} 形式的参数文本；buffer 需要 fillBytes 加 128 字节以上
bool BuildLongArgument(char* buffer, size_t bufferBytes, const char* key, size_t fillBytes)
{
    const int prefixWritten = snprintf(buffer, bufferBytes, "{\"%s\":\"", key);
    if (prefixWritten < 0 || static_cast<size_t>(prefixWritten) >= bufferBytes) {
        return false;
    }
    size_t length = static_cast<size_t>(prefixWritten);
    if (fillBytes > bufferBytes - length - 3) {
        return false;
    }
    memset(buffer + length, 'a', fillBytes);
    length += fillBytes;
    buffer[length] = '"';
    buffer[length + 1] = '}';
    buffer[length + 2] = '\0';
    return true;
}
}

TEST_CASE(PackageQueryListedInCatalog)
{
    bool found = false;
    for (size_t index = 0; index < Tools::TOOL_COUNT; ++index) {
        const ToolSpec* tool = Tools::TOOL_CATALOG[index];
        if (tool != nullptr && tool->name != nullptr && strcmp(tool->name, "package_query") == 0) {
            found = true;
            CHECK(tool->risk == RiskLevel::READ_ONLY);
            CHECK(tool->isAvailable != nullptr);
            CHECK(tool->handler != nullptr);
        }
    }
    CHECK(found);
}

TEST_CASE(PackageQuerySchemaIsValidJson)
{
    JsonDocument document;
    CHECK(document.Parse(View(Tools::PackageQuery::SPEC.inputSchema)).IsOk());
    JsonValue root = document.Root();
    CHECK(root.Type() == Json::JsonType::OBJECT);
}

TEST_CASE(PackageQueryRejectsUnknownArgument)
{
    Arena arena(DEFAULT_CHUNK_BYTES, DEFAULT_MAX_BYTES);
    TextBuffer output(arena, OUTPUT_LIMIT);
    JsonDocument argumentDocument;
    const Status status = CallHandler(arena, output, argumentDocument, "{\"x\":1}");
    CHECK(status.code == StatusCode::INVALID_ARGUMENT);
}

TEST_CASE(PackageQueryRejectsTwoArguments)
{
    Arena arena(DEFAULT_CHUNK_BYTES, DEFAULT_MAX_BYTES);
    TextBuffer output(arena, OUTPUT_LIMIT);
    JsonDocument argumentDocument;
    const Status status = CallHandler(arena, output, argumentDocument, "{\"name\":\"busybox\",\"search\":\"busy\"}");
    CHECK(status.code == StatusCode::INVALID_ARGUMENT);
    CHECK_TEXT("use only one of name, search and file", status.message);
}

TEST_CASE(PackageQueryRejectsLimitOutOfRange)
{
    Arena arena(DEFAULT_CHUNK_BYTES, DEFAULT_MAX_BYTES);
    TextBuffer output(arena, OUTPUT_LIMIT);
    JsonDocument argumentDocument;
    const Status status = CallHandler(arena, output, argumentDocument, "{\"limit\":0}");
    CHECK(status.code == StatusCode::INVALID_ARGUMENT);
}

TEST_CASE(PackageQueryRejectsLimitWrongType)
{
    Arena arena(DEFAULT_CHUNK_BYTES, DEFAULT_MAX_BYTES);
    TextBuffer output(arena, OUTPUT_LIMIT);
    JsonDocument argumentDocument;
    const Status status = CallHandler(arena, output, argumentDocument, "{\"limit\":\"many\"}");
    CHECK(status.code == StatusCode::INVALID_ARGUMENT);
}

TEST_CASE(PackageQueryRejectsTooLongName)
{
    Arena arena(DEFAULT_CHUNK_BYTES, DEFAULT_MAX_BYTES);
    TextBuffer output(arena, OUTPUT_LIMIT);
    JsonDocument argumentDocument;
    char argumentsJson[ARGUMENTS_BUFFER_BYTES];
    CHECK(BuildLongArgument(argumentsJson, sizeof(argumentsJson), "name", LONG_NAME_BYTES));
    const Status status = CallHandler(arena, output, argumentDocument, argumentsJson);
    CHECK(status.code == StatusCode::INVALID_ARGUMENT);
}

TEST_CASE(PackageQueryRejectsTooLongFile)
{
    Arena arena(DEFAULT_CHUNK_BYTES, DEFAULT_MAX_BYTES);
    TextBuffer output(arena, OUTPUT_LIMIT);
    JsonDocument argumentDocument;
    char argumentsJson[ARGUMENTS_BUFFER_BYTES];
    CHECK(BuildLongArgument(argumentsJson, sizeof(argumentsJson), "file", LONG_PATH_BYTES));
    const Status status = CallHandler(arena, output, argumentDocument, argumentsJson);
    CHECK(status.code == StatusCode::INVALID_ARGUMENT);
}

TEST_CASE(PackageQueryRejectsWrongType)
{
    Arena arena(DEFAULT_CHUNK_BYTES, DEFAULT_MAX_BYTES);
    TextBuffer output(arena, OUTPUT_LIMIT);
    JsonDocument argumentDocument;
    const Status status = CallHandler(arena, output, argumentDocument, "{\"search\":true}");
    CHECK(status.code == StatusCode::INVALID_ARGUMENT);
}

TEST_CASE(PackageQueryRejectsInvalidPackageName)
{
    Arena arena(DEFAULT_CHUNK_BYTES, DEFAULT_MAX_BYTES);
    TextBuffer output(arena, OUTPUT_LIMIT);
    JsonDocument argumentDocument;
    const Status status = CallHandler(arena, output, argumentDocument, "{\"name\":\"busy box\"}");
    CHECK(status.code == StatusCode::INVALID_ARGUMENT);
    CHECK_TEXT("name: invalid package name", status.message);
}

TEST_CASE(PackageQueryRejectsRelativeFile)
{
    Arena arena(DEFAULT_CHUNK_BYTES, DEFAULT_MAX_BYTES);
    TextBuffer output(arena, OUTPUT_LIMIT);
    JsonDocument argumentDocument;
    const Status status = CallHandler(arena, output, argumentDocument, "{\"file\":\"bin/busybox\"}");
    CHECK(status.code == StatusCode::INVALID_ARGUMENT);
    CHECK_TEXT("file: must be an absolute path", status.message);
}

TEST_CASE(PackageQueryWithoutDatabase)
{
    if (HasPackageDatabase()) {
        printf("package database exists; skipped the no-database check\n");
        return;
    }
    Arena arena(DEFAULT_CHUNK_BYTES, DEFAULT_MAX_BYTES);
    TextBuffer output(arena, OUTPUT_LIMIT);
    JsonDocument argumentDocument;
    const Status status = CallHandler(arena, output, argumentDocument, "{}");
    CHECK(status.code == StatusCode::UNAVAILABLE);
    CHECK_TEXT("no package database found", status.message);
}

TEST_CASE(PackageQueryWithDatabase)
{
    if (!HasPackageDatabase()) {
        printf("no package database; skipped the database check\n");
        return;
    }
    Arena arena(DEFAULT_CHUNK_BYTES, DEFAULT_MAX_BYTES);
    TextBuffer output(arena, OUTPUT_LIMIT);
    JsonDocument argumentDocument;
    const Status status = CallHandler(arena, output, argumentDocument, "{\"limit\":5}");
    CHECK(status.IsOk());
    if (!status.IsOk()) {
        return;
    }
    JsonDocument document;
    CHECK(document.Parse(output.View()).IsOk());
    JsonValue root = document.Root();
    JsonValue manager;
    CHECK(root.FindMember("manager", manager));
    JsonValue packages;
    CHECK(root.FindMember("packages", packages));
    CHECK(packages.Type() == Json::JsonType::ARRAY);
    CHECK(HasNotice(root));
}
