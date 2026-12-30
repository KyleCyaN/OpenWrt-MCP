// process_list 工具的单元测试：参数检查、列出进程、排序、截断和命令行脱敏。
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

#include <errno.h>
#include <signal.h>
#include <stddef.h>
#include <stdint.h>
#include <string.h>
#include <sys/types.h>
#include <sys/wait.h>
#include <unistd.h>

// 工具目录里声明的描述
namespace Tools::ProcessList {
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

// 等待子进程出现时的重试次数与每次间隔，单位微秒
const int RETRY_COUNT = 50;
const useconds_t RETRY_MICROSECONDS = 50000;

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
    return Tools::ProcessList::SPEC.handler(context, argumentDocument.Root(), writer);
}

// 取对象里的整数成员
bool GetInt(const JsonValue& object, const char* name, int64_t& value)
{
    JsonValue member;
    return object.FindMember(name, member) && member.GetInt64(value);
}

// 在进程数组里确认能看到指定的进程号
bool ContainsPid(const JsonValue& processes, int64_t pid)
{
    const size_t count = processes.ItemCount();
    for (size_t index = 0; index < count; ++index) {
        JsonValue item;
        if (!processes.ItemAt(index, item)) {
            continue;
        }
        int64_t itemPid = 0;
        if (GetInt(item, "pid", itemPid) && itemPid == pid) {
            return true;
        }
    }
    return false;
}

// 检查进程数组按进程号严格升序
bool IsPidAscending(const JsonValue& processes)
{
    int64_t previous = 0;
    bool hasPrevious = false;
    const size_t count = processes.ItemCount();
    for (size_t index = 0; index < count; ++index) {
        JsonValue item;
        if (!processes.ItemAt(index, item)) {
            continue;
        }
        int64_t pid = 0;
        if (!GetInt(item, "pid", pid)) {
            return false;
        }
        if (hasPrevious && pid <= previous) {
            return false;
        }
        previous = pid;
        hasPrevious = true;
    }
    return true;
}

// 在进程数组里找指定进程号，找到后取出它的命令行并检查是否泄漏了假密码
void InspectChildCommand(const JsonValue& processes, int64_t childPid, bool& foundChild, bool& leakedSecret)
{
    const size_t count = processes.ItemCount();
    for (size_t index = 0; index < count; ++index) {
        JsonValue item;
        if (!processes.ItemAt(index, item)) {
            continue;
        }
        int64_t pid = 0;
        if (!GetInt(item, "pid", pid) || pid != childPid) {
            continue;
        }
        foundChild = true;
        JsonValue command;
        Base::TextView commandText;
        if (item.FindMember("command", command) && command.GetText(commandText)) {
            size_t foundPosition = 0;
            if (commandText.Find(View("FakeSecretValue123"), foundPosition)) {
                leakedSecret = true;
            }
        }
    }
}
}

TEST_CASE(ProcessListListedInCatalog)
{
    bool found = false;
    for (size_t index = 0; index < Tools::TOOL_COUNT; ++index) {
        const ToolSpec* tool = Tools::TOOL_CATALOG[index];
        if (tool != nullptr && tool->name != nullptr && strcmp(tool->name, "process_list") == 0) {
            found = true;
            CHECK(tool->risk == RiskLevel::READ_ONLY);
            CHECK(tool->isAvailable == nullptr);
            CHECK(tool->handler != nullptr);
        }
    }
    CHECK(found);
}

TEST_CASE(ProcessListSchemaIsValidJson)
{
    JsonDocument document;
    CHECK(document.Parse(View(Tools::ProcessList::SPEC.inputSchema)).IsOk());
    JsonValue root = document.Root();
    CHECK(root.Type() == Json::JsonType::OBJECT);
}

TEST_CASE(ProcessListRejectsUnknownArgument)
{
    Arena arena(TEST_CHUNK_BYTES, TEST_MAX_BYTES);
    TextBuffer output(arena, OUTPUT_LIMIT);
    JsonDocument argumentDocument;
    const Status status = CallHandler(arena, output, argumentDocument, "{\"x\":1}");
    CHECK(status.code == StatusCode::INVALID_ARGUMENT);
}

TEST_CASE(ProcessListRejectsBadArguments)
{
    Arena arena(TEST_CHUNK_BYTES, TEST_MAX_BYTES);
    TextBuffer output(arena, OUTPUT_LIMIT);
    JsonDocument argumentDocument;
    CHECK(CallHandler(arena, output, argumentDocument, "{\"limit\":0}").code == StatusCode::INVALID_ARGUMENT);
    CHECK(CallHandler(arena, output, argumentDocument, "{\"sampleMs\":6000}").code == StatusCode::INVALID_ARGUMENT);
    CHECK(CallHandler(arena, output, argumentDocument, "{\"sort\":\"bogus\"}").code == StatusCode::INVALID_ARGUMENT);
    CHECK(CallHandler(arena, output, argumentDocument, "{\"includeKernelThreads\":\"yes\"}").code
        == StatusCode::INVALID_ARGUMENT);
    CHECK(CallHandler(arena, output, argumentDocument, "{\"name\":123}").code == StatusCode::INVALID_ARGUMENT);
}

TEST_CASE(ProcessListFindsOwnProcess)
{
    Arena arena(TEST_CHUNK_BYTES, TEST_MAX_BYTES);
    TextBuffer output(arena, OUTPUT_LIMIT);
    JsonDocument argumentDocument;
    // 不测 CPU，加快速度，避免等待
    const Status status = CallHandler(arena, output, argumentDocument,
        "{\"limit\":500,\"sampleMs\":0,\"includeKernelThreads\":true}");
    CHECK(status.IsOk());
    if (!status.IsOk()) {
        return;
    }
    JsonDocument document;
    CHECK(document.Parse(output.View()).IsOk());
    JsonValue root = document.Root();
    CHECK(root.Type() == Json::JsonType::OBJECT);
    JsonValue notice;
    CHECK(root.FindMember("notice", notice));

    JsonValue processes;
    CHECK(root.FindMember("processes", processes));
    CHECK(processes.Type() == Json::JsonType::ARRAY);
    CHECK(ContainsPid(processes, static_cast<int64_t>(getpid())));
}

TEST_CASE(ProcessListSortByPidIsAscending)
{
    Arena arena(TEST_CHUNK_BYTES, TEST_MAX_BYTES);
    TextBuffer output(arena, OUTPUT_LIMIT);
    JsonDocument argumentDocument;
    const Status status = CallHandler(arena, output, argumentDocument,
        "{\"sort\":\"pid\",\"limit\":500,\"sampleMs\":0,\"includeKernelThreads\":true}");
    CHECK(status.IsOk());
    if (!status.IsOk()) {
        return;
    }
    JsonDocument document;
    CHECK(document.Parse(output.View()).IsOk());
    JsonValue processes;
    CHECK(document.Root().FindMember("processes", processes));
    CHECK(IsPidAscending(processes));
}

TEST_CASE(ProcessListLimitOneTruncates)
{
    Arena arena(TEST_CHUNK_BYTES, TEST_MAX_BYTES);
    TextBuffer output(arena, OUTPUT_LIMIT);
    JsonDocument argumentDocument;
    const Status status = CallHandler(arena, output, argumentDocument, "{\"limit\":1,\"sampleMs\":0}");
    CHECK(status.IsOk());
    if (!status.IsOk()) {
        return;
    }
    JsonDocument document;
    CHECK(document.Parse(output.View()).IsOk());
    JsonValue root = document.Root();
    JsonValue processes;
    CHECK(root.FindMember("processes", processes));
    const size_t count = processes.ItemCount();
    CHECK(count <= 1);
    JsonValue truncated;
    bool isTruncated = false;
    CHECK(root.FindMember("truncated", truncated) && truncated.GetBool(isTruncated));
    // 系统中通常有多个进程，只取一条时应标记为截断
    int64_t total = 0;
    CHECK(GetInt(root, "total", total));
    if (total > 1) {
        CHECK(isTruncated);
    }
}

TEST_CASE(ProcessListMasksPasswordInCommandLine)
{
    // 启动一个带假密码参数的后台 shell 进程，模拟命令行泄漏
    const pid_t childPid = fork();
    if (childPid == 0) {
        char* const childArguments[] = {
            const_cast<char*>("/bin/sh"), const_cast<char*>("-c"), const_cast<char*>("sleep 5"),
            const_cast<char*>("--password"), const_cast<char*>("FakeSecretValue123"), nullptr,
        };
        execv("/bin/sh", childArguments);
        _exit(127);
    }
    CHECK(childPid > 0);
    if (childPid <= 0) {
        return;
    }

    // 找到子进程出现在列表里并检查命令行已经脱敏
    bool foundChild = false;
    bool leakedSecret = false;
    for (int attempt = 0; attempt < RETRY_COUNT && !foundChild; ++attempt) {
        // 每一轮使用新的内存池
        Arena arena(TEST_CHUNK_BYTES, TEST_MAX_BYTES);
        TextBuffer output(arena, OUTPUT_LIMIT);
        JsonDocument argumentDocument;
        const Status status = CallHandler(arena, output, argumentDocument,
            "{\"limit\":500,\"sampleMs\":0,\"includeKernelThreads\":true}");
        if (!status.IsOk()) {
            break;
        }
        JsonDocument document;
        if (!document.Parse(output.View()).IsOk()) {
            break;
        }
        JsonValue processes;
        if (!document.Root().FindMember("processes", processes)) {
            break;
        }
        InspectChildCommand(processes, static_cast<int64_t>(childPid), foundChild, leakedSecret);
        if (!foundChild) {
            usleep(RETRY_MICROSECONDS);
        }
    }

    // 收尾：结束并等待子进程
    kill(childPid, SIGKILL);
    int childStatus = 0;
    while (waitpid(childPid, &childStatus, 0) < 0 && errno == EINTR) {
    }

    CHECK(foundChild);
    CHECK(!leakedSecret);
}
