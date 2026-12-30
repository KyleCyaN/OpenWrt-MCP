// elf_inspect 工具的单元测试：参数检查、读取 ELF 信息、库检查和受保护文件。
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
namespace Tools::ElfInspect {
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

// 本机可执行文件的路径缓冲
const size_t PATH_BUFFER_BYTES = 4096;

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
    return Tools::ElfInspect::SPEC.handler(context, argumentDocument.Root(), writer);
}

// 取自己进程的可执行文件真实路径
bool ReadSelfPath(char (&path)[PATH_BUFFER_BYTES])
{
    const ssize_t length = readlink("/proc/self/exe", path, PATH_BUFFER_BYTES - 1);
    if (length <= 0 || static_cast<size_t>(length) >= PATH_BUFFER_BYTES) {
        return false;
    }
    path[static_cast<size_t>(length)] = '\0';
    return true;
}

// 取对象里的布尔成员
bool GetBool(const JsonValue& object, const char* name, bool& value)
{
    JsonValue member;
    return object.FindMember(name, member) && member.GetBool(value);
}

// 取路径文本的最后一段文件名
TextView LastSegment(TextView text)
{
    size_t start = 0;
    for (size_t index = 0; index < text.length; ++index) {
        if (text.data[index] == '/') {
            start = index + 1;
        }
    }
    return text.Slice(start, text.length - start);
}

// 解释器文件名的最后一段是否以 "ld-musl-" 开头
bool IsMuslInterpreter(const JsonValue& root)
{
    JsonValue interpreter;
    Base::TextView interpreterText = View("");
    if (!root.FindMember("interpreter", interpreter) || !interpreter.GetText(interpreterText)) {
        return false;
    }
    return LastSegment(interpreterText).StartsWith(View("ld-musl-"));
}
}

TEST_CASE(ElfInspectListedInCatalog)
{
    bool found = false;
    for (size_t index = 0; index < Tools::TOOL_COUNT; ++index) {
        const ToolSpec* tool = Tools::TOOL_CATALOG[index];
        if (tool != nullptr && tool->name != nullptr && strcmp(tool->name, "elf_inspect") == 0) {
            found = true;
            CHECK(tool->risk == RiskLevel::READ_ONLY);
            CHECK(tool->isAvailable == nullptr);
            CHECK(tool->handler != nullptr);
        }
    }
    CHECK(found);
}

TEST_CASE(ElfInspectSchemaIsValidJson)
{
    JsonDocument document;
    CHECK(document.Parse(View(Tools::ElfInspect::SPEC.inputSchema)).IsOk());
    JsonValue root = document.Root();
    CHECK(root.Type() == Json::JsonType::OBJECT);
}

TEST_CASE(ElfInspectRejectsUnknownArgument)
{
    Arena arena(TEST_CHUNK_BYTES, TEST_MAX_BYTES);
    TextBuffer output(arena, OUTPUT_LIMIT);
    JsonDocument argumentDocument;
    const Status status = CallHandler(arena, output, argumentDocument, "{\"x\":1}");
    CHECK(status.code == StatusCode::INVALID_ARGUMENT);
}

TEST_CASE(ElfInspectRejectsBadArguments)
{
    Arena arena(TEST_CHUNK_BYTES, TEST_MAX_BYTES);
    TextBuffer output(arena, OUTPUT_LIMIT);
    JsonDocument argumentDocument;
    CHECK(CallHandler(arena, output, argumentDocument, "{}").code == StatusCode::INVALID_ARGUMENT);
    CHECK(CallHandler(arena, output, argumentDocument, "{\"path\":123}").code == StatusCode::INVALID_ARGUMENT);
    CHECK(CallHandler(arena, output, argumentDocument, "{\"path\":\"relative/file\"}").code
        == StatusCode::INVALID_ARGUMENT);
}

TEST_CASE(ElfInspectRejectsNonElf)
{
    Arena arena(TEST_CHUNK_BYTES, TEST_MAX_BYTES);
    TextBuffer output(arena, OUTPUT_LIMIT);
    JsonDocument argumentDocument;
    const Status status = CallHandler(arena, output, argumentDocument, "{\"path\":\"/etc/passwd\"}");
    CHECK(status.code == StatusCode::INVALID_ARGUMENT);
    CHECK_TEXT("not an ELF file", status.message);
}

TEST_CASE(ElfInspectRejectsProtectedFile)
{
    Arena arena(TEST_CHUNK_BYTES, TEST_MAX_BYTES);
    TextBuffer output(arena, OUTPUT_LIMIT);
    JsonDocument argumentDocument;
    const Status status = CallHandler(arena, output, argumentDocument, "{\"path\":\"/etc/shadow\"}");
    CHECK(!status.IsOk());
}

TEST_CASE(ElfInspectReadsSelfExecutable)
{
    if (getenv("OPENWRT_MCP_TEST_LOADER") != nullptr) {
        printf("未测：ElfInspectReadsSelfExecutable：通过加载器启动时 /proc/self/exe 指向加载器\n");
        return;
    }
    char selfPath[PATH_BUFFER_BYTES];
    if (!ReadSelfPath(selfPath)) {
        return;
    }
    char arguments[PATH_BUFFER_BYTES + 64];
    const int written = snprintf(arguments, sizeof(arguments), "{\"path\":\"%s\"}", selfPath);
    CHECK(written > 0 && static_cast<size_t>(written) < sizeof(arguments));
    Arena arena(TEST_CHUNK_BYTES, TEST_MAX_BYTES);
    TextBuffer output(arena, OUTPUT_LIMIT);
    JsonDocument argumentDocument;
    const Status status = CallHandler(arena, output, argumentDocument, arguments);
    CHECK(status.IsOk());
    if (!status.IsOk()) {
        return;
    }
    JsonDocument document;
    CHECK(document.Parse(output.View()).IsOk());
    JsonValue root = document.Root();
    CHECK(root.Type() == Json::JsonType::OBJECT);

    bool matchesDevice = false;
    CHECK(GetBool(root, "matchesDevice", matchesDevice));
    CHECK(matchesDevice);

    JsonValue libraries;
    CHECK(root.FindMember("libraries", libraries));
    CHECK(libraries.Type() == Json::JsonType::ARRAY);
    CHECK(libraries.ItemCount() > 0);

    JsonValue missing;
    CHECK(root.FindMember("missingLibraries", missing));
    CHECK(missing.Type() == Json::JsonType::ARRAY);
    // musl 解释器下应全部找到；glibc 等库在子目录时只要求不会多于依赖库数量
    if (IsMuslInterpreter(root)) {
        CHECK(missing.ItemCount() == 0);
    } else {
        CHECK(missing.ItemCount() <= libraries.ItemCount());
    }
}
