// uci_get 工具的单元测试：参数检查、保护配置、目录登记与 schema 解析。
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
namespace Tools::UciGet {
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
const size_t ARGUMENTS_BUFFER_BYTES = 1024;

// 超长参数的长度：config 65 个字符，section 与 option 各 129 个字符
const size_t LONG_CONFIG_BYTES = 65;
const size_t LONG_SECTION_BYTES = 129;
const size_t LONG_OPTION_BYTES = 129;

// 测试用的配置名：列表中常见的一个与肯定不存在的一个
const char* const EXISTING_CONFIG = "network";
const char* const MISSING_CONFIG = "openwrt-mcp-missing-config";
const char* const EMPTY_CONFIG_NAME = "";

// 超过设备文本额度测试用的配置：目录 /etc/config、文件名与路径缓冲
const char* const CONFIG_DIRECTORY = "/etc/config";
const char* const LARGE_CONFIG_NAME = "mcp_test_large";
const size_t CONFIG_PATH_BUFFER_BYTES = 4096;

// 超过设备文本额度测试用的规模：400 个节，每节一个 2000 字节的值
const size_t LARGE_SECTION_COUNT = 400;
const size_t LARGE_VALUE_BYTES = 2000;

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
    return Tools::UciGet::SPEC.handler(context, argumentDocument.Root(), writer);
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

// 判断结果对象里的 truncated 成员是否为 true
bool ResultIsTruncated(const JsonValue& root)
{
    JsonValue truncated;
    if (!root.FindMember("truncated", truncated)) {
        return false;
    }
    bool value = false;
    if (!truncated.GetBool(value)) {
        return false;
    }
    return value;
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

TEST_CASE(UciGetListedInCatalog)
{
    bool found = false;
    for (size_t index = 0; index < Tools::TOOL_COUNT; ++index) {
        const ToolSpec* tool = Tools::TOOL_CATALOG[index];
        if (tool != nullptr && tool->name != nullptr && strcmp(tool->name, "uci_get") == 0) {
            found = true;
            CHECK(tool->risk == RiskLevel::READ_ONLY);
            CHECK(tool->isAvailable != nullptr);
            CHECK(tool->handler != nullptr);
        }
    }
    CHECK(found);
}

TEST_CASE(UciGetSchemaIsValidJson)
{
    JsonDocument document;
    CHECK(document.Parse(View(Tools::UciGet::SPEC.inputSchema)).IsOk());
    JsonValue root = document.Root();
    CHECK(root.Type() == Json::JsonType::OBJECT);
}

TEST_CASE(UciGetRejectsUnknownArgument)
{
    Arena arena(DEFAULT_CHUNK_BYTES, DEFAULT_MAX_BYTES);
    TextBuffer output(arena, OUTPUT_LIMIT);
    JsonDocument argumentDocument;
    const Status status = CallHandler(arena, output, argumentDocument, "{\"x\":1}");
    CHECK(status.code == StatusCode::INVALID_ARGUMENT);
}

TEST_CASE(UciGetRejectsInvalidConfigName)
{
    Arena arena(DEFAULT_CHUNK_BYTES, DEFAULT_MAX_BYTES);
    TextBuffer output(arena, OUTPUT_LIMIT);
    JsonDocument argumentDocument;
    const Status status = CallHandler(arena, output, argumentDocument, "{\"config\":\"../x\"}");
    CHECK(status.code == StatusCode::INVALID_ARGUMENT);
    CHECK_TEXT("config: invalid name", status.message);
}

TEST_CASE(UciGetRejectsOptionWithoutSection)
{
    Arena arena(DEFAULT_CHUNK_BYTES, DEFAULT_MAX_BYTES);
    TextBuffer output(arena, OUTPUT_LIMIT);
    JsonDocument argumentDocument;
    const Status status = CallHandler(arena, output, argumentDocument, "{\"config\":\"system\",\"option\":\"hostname\"}");
    CHECK(status.code == StatusCode::INVALID_ARGUMENT);
    CHECK_TEXT("option: section is required", status.message);
}

TEST_CASE(UciGetRejectsSectionWithoutConfig)
{
    Arena arena(DEFAULT_CHUNK_BYTES, DEFAULT_MAX_BYTES);
    TextBuffer output(arena, OUTPUT_LIMIT);
    JsonDocument argumentDocument;
    const Status status = CallHandler(arena, output, argumentDocument, "{\"section\":\"system\"}");
    CHECK(status.code == StatusCode::INVALID_ARGUMENT);
    CHECK_TEXT("section: config is required", status.message);
}

TEST_CASE(UciGetProtectsOwnConfiguration)
{
    Arena arena(DEFAULT_CHUNK_BYTES, DEFAULT_MAX_BYTES);
    TextBuffer output(arena, OUTPUT_LIMIT);
    JsonDocument argumentDocument;
    const Status status = CallHandler(arena, output, argumentDocument, "{\"config\":\"openwrt-mcp\"}");
    CHECK(status.code == StatusCode::PERMISSION_DENIED);
    CHECK_TEXT("this configuration is protected", status.message);
}

TEST_CASE(UciGetRejectsTooLongConfig)
{
    Arena arena(DEFAULT_CHUNK_BYTES, DEFAULT_MAX_BYTES);
    TextBuffer output(arena, OUTPUT_LIMIT);
    JsonDocument argumentDocument;
    char argumentsJson[ARGUMENTS_BUFFER_BYTES];
    CHECK(BuildLongArgument(argumentsJson, sizeof(argumentsJson), "config", LONG_CONFIG_BYTES));
    const Status status = CallHandler(arena, output, argumentDocument, argumentsJson);
    CHECK(status.code == StatusCode::INVALID_ARGUMENT);
}

TEST_CASE(UciGetRejectsTooLongSection)
{
    Arena arena(DEFAULT_CHUNK_BYTES, DEFAULT_MAX_BYTES);
    TextBuffer output(arena, OUTPUT_LIMIT);
    JsonDocument argumentDocument;
    char argumentsJson[ARGUMENTS_BUFFER_BYTES];
    CHECK(BuildLongArgument(argumentsJson, sizeof(argumentsJson), "section", LONG_SECTION_BYTES));
    const Status status = CallHandler(arena, output, argumentDocument, argumentsJson);
    CHECK(status.code == StatusCode::INVALID_ARGUMENT);
}

TEST_CASE(UciGetRejectsTooLongOption)
{
    Arena arena(DEFAULT_CHUNK_BYTES, DEFAULT_MAX_BYTES);
    TextBuffer output(arena, OUTPUT_LIMIT);
    JsonDocument argumentDocument;
    char argumentsJson[ARGUMENTS_BUFFER_BYTES];
    CHECK(BuildLongArgument(argumentsJson, sizeof(argumentsJson), "option", LONG_OPTION_BYTES));
    const Status status = CallHandler(arena, output, argumentDocument, argumentsJson);
    CHECK(status.code == StatusCode::INVALID_ARGUMENT);
}

TEST_CASE(UciGetRejectsWrongType)
{
    Arena arena(DEFAULT_CHUNK_BYTES, DEFAULT_MAX_BYTES);
    TextBuffer output(arena, OUTPUT_LIMIT);
    JsonDocument argumentDocument;
    const Status status = CallHandler(arena, output, argumentDocument, "{\"config\":[\"system\"]}");
    CHECK(status.code == StatusCode::INVALID_ARGUMENT);
}

TEST_CASE(UciGetMissingConfiguration)
{
    Arena arena(DEFAULT_CHUNK_BYTES, DEFAULT_MAX_BYTES);
    TextBuffer output(arena, OUTPUT_LIMIT);
    JsonDocument argumentDocument;
    char argumentsJson[256];
    const int written = snprintf(argumentsJson, sizeof(argumentsJson), "{\"config\":\"%s\"}", MISSING_CONFIG);
    CHECK(written > 0 && static_cast<size_t>(written) < sizeof(argumentsJson));
    const Status status = CallHandler(arena, output, argumentDocument, argumentsJson);
    // 没有 /etc/config 的环境同样返回 NOT_FOUND
    CHECK(status.code == StatusCode::NOT_FOUND);
}

TEST_CASE(UciGetRejectsInvalidSectionSyntax)
{
    Arena arena(DEFAULT_CHUNK_BYTES, DEFAULT_MAX_BYTES);
    TextBuffer output(arena, OUTPUT_LIMIT);
    JsonDocument argumentDocument;
    char argumentsJson[256];
    // 配置不存在时先得到 NOT_FOUND；有配置时以 @ 开头且格式错误的节名得到 INVALID_ARGUMENT
    const int written = snprintf(argumentsJson, sizeof(argumentsJson), "{\"config\":\"%s\",\"section\":\"@bad\"}",
        EXISTING_CONFIG);
    CHECK(written > 0 && static_cast<size_t>(written) < sizeof(argumentsJson));
    const Status status = CallHandler(arena, output, argumentDocument, argumentsJson);
    CHECK(status.code == StatusCode::NOT_FOUND || status.code == StatusCode::INVALID_ARGUMENT);
    if (status.code == StatusCode::INVALID_ARGUMENT) {
        CHECK_TEXT("section: invalid syntax", status.message);
    }
}

TEST_CASE(UciGetNormalRead)
{
    Arena arena(DEFAULT_CHUNK_BYTES, DEFAULT_MAX_BYTES);
    TextBuffer output(arena, OUTPUT_LIMIT);
    JsonDocument argumentDocument;
    char argumentsJson[256];
    const int written = snprintf(argumentsJson, sizeof(argumentsJson), "{\"config\":\"%s\"}", EXISTING_CONFIG);
    CHECK(written > 0 && static_cast<size_t>(written) < sizeof(argumentsJson));
    const Status status = CallHandler(arena, output, argumentDocument, argumentsJson);
    if (!status.IsOk()) {
        // 容器里没有这个配置时跳过，这一项由集成测试覆盖；配置存在但读不出来才算失败
        CHECK(status.code == StatusCode::NOT_FOUND);
        printf("configuration %s is not available; skipped the normal read check\n", EXISTING_CONFIG);
        return;
    }
    JsonDocument document;
    CHECK(document.Parse(output.View()).IsOk());
    JsonValue root = document.Root();
    JsonValue config;
    CHECK(root.FindMember("config", config));
    JsonValue sections;
    CHECK(root.FindMember("sections", sections));
    CHECK(sections.Type() == Json::JsonType::ARRAY);
    JsonValue pendingChanges;
    CHECK(root.FindMember("pendingChanges", pendingChanges));
    CHECK(HasNotice(root));
}

TEST_CASE(UciGetListsConfigurationNames)
{
    Arena arena(DEFAULT_CHUNK_BYTES, DEFAULT_MAX_BYTES);
    TextBuffer output(arena, OUTPUT_LIMIT);
    JsonDocument argumentDocument;
    const Status status = CallHandler(arena, output, argumentDocument, "{}");
    if (!status.IsOk()) {
        // 没有 /etc/config 的环境返回 NOT_FOUND
        printf("configuration directory is not available; skipped the configuration list check\n");
        CHECK(status.code == StatusCode::NOT_FOUND);
        return;
    }
    JsonDocument document;
    CHECK(document.Parse(output.View()).IsOk());
    JsonValue root = document.Root();
    JsonValue configs;
    CHECK(root.FindMember("configs", configs));
    CHECK(configs.Type() == Json::JsonType::ARRAY);
    // 列表里不得出现本程序自己的配置
    for (size_t index = 0; index < configs.ItemCount(); ++index) {
        JsonValue item;
        CHECK(configs.ItemAt(index, item));
        TextView name = View(EMPTY_CONFIG_NAME);
        CHECK(item.GetText(name));
        if (item.GetText(name)) {
            CHECK(!name.Equals(View("openwrt-mcp")));
        }
    }
    JsonValue total;
    CHECK(root.FindMember("total", total));
    JsonValue truncated;
    CHECK(root.FindMember("truncated", truncated));
    CHECK(HasNotice(root));
}

TEST_CASE(UciGetProtectsOwnConfigurationForAnySection)
{
    // 带 section 时保护检查同样在读取之前
    Arena arena(DEFAULT_CHUNK_BYTES, DEFAULT_MAX_BYTES);
    TextBuffer output(arena, OUTPUT_LIMIT);
    JsonDocument argumentDocument;
    const Status status = CallHandler(arena, output, argumentDocument, "{\"config\":\"openwrt-mcp\",\"section\":\"main\"}");
    CHECK(status.code == StatusCode::PERMISSION_DENIED);
    CHECK_TEXT("this configuration is protected", status.message);
}

TEST_CASE(UciGetLargeConfigurationIsTruncated)
{
    // 写一个 400 个节、每节一个 2000 字节值的配置，结果必须被截断并且仍然能完整写出
    if (access(CONFIG_DIRECTORY, W_OK) != 0) {
        printf("configuration directory is not writable; skipped the large configuration check\n");
        return;
    }
    char configPath[CONFIG_PATH_BUFFER_BYTES];
    const int written = snprintf(configPath, sizeof(configPath), "%s/%s", CONFIG_DIRECTORY, LARGE_CONFIG_NAME);
    if (written < 0 || static_cast<size_t>(written) >= sizeof(configPath)) {
        printf("large configuration path is too long; skipped the large configuration check\n");
        return;
    }

    // 生成配置内容：每节 secN 的类型为 section，选项 value 是一个 2000 字节的字符串
    char* valueBuffer = static_cast<char*>(malloc(LARGE_VALUE_BYTES + 1));
    CHECK(valueBuffer != nullptr);
    if (valueBuffer == nullptr) {
        return;
    }
    memset(valueBuffer, 'a', LARGE_VALUE_BYTES);
    valueBuffer[LARGE_VALUE_BYTES] = '\0';
    bool fileOk = false;
    FILE* file = fopen(configPath, "w");
    if (file != nullptr) {
        fileOk = true;
        for (size_t index = 0; index < LARGE_SECTION_COUNT && fileOk; ++index) {
            const int sectionWritten = fprintf(file, "config section 'sec%zu'\n\toption value '%s'\n", index, valueBuffer);
            if (sectionWritten <= 0) {
                fileOk = false;
            }
        }
        if (fclose(file) != 0) {
            fileOk = false;
        }
    }
    free(valueBuffer);
    CHECK(fileOk);

    if (fileOk) {
        Arena arena(DEFAULT_CHUNK_BYTES, DEFAULT_MAX_BYTES);
        TextBuffer output(arena, OUTPUT_LIMIT);
        JsonDocument argumentDocument;
        const Status status = CallHandler(arena, output, argumentDocument, "{\"config\":\"mcp_test_large\"}");
        CHECK(status.IsOk());
        if (status.IsOk()) {
            JsonDocument document;
            CHECK(document.Parse(output.View()).IsOk());
            JsonValue root = document.Root();
            CHECK(root.Type() == Json::JsonType::OBJECT);
            JsonValue sections;
            CHECK(root.FindMember("sections", sections));
            CHECK(sections.Type() == Json::JsonType::ARRAY);
            CHECK(sections.ItemCount() < LARGE_SECTION_COUNT);
            CHECK(ResultIsTruncated(root));
            JsonValue pendingChanges;
            CHECK(root.FindMember("pendingChanges", pendingChanges));
            CHECK(pendingChanges.Type() == Json::JsonType::ARRAY);
            CHECK(HasNotice(root));
        }
    }

    // 无论成败都要删掉测试文件
    CHECK(unlink(configPath) == 0);
}
