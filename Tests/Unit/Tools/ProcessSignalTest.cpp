// process_signal 工具的单元测试：参数校验、权限闸门、关键进程保护与信号发送。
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
#include "System/ProcFs.h"
#include "Tools/Tool.h"

#include <errno.h>
#include <signal.h>
#include <stdio.h>
#include <string.h>
#include <sys/types.h>
#include <sys/wait.h>
#include <unistd.h>

namespace Tools::ProcessSignal {
extern const ToolSpec SPEC;
}

using Base::Arena;
using Base::Array;
using Base::Status;
using Base::StatusCode;
using Base::TextBuffer;
using Base::TextView;
using Json::JsonDocument;
using Json::JsonType;
using Json::JsonValue;
using Json::JsonWriter;
using Policy::ToolGrants;
using Policy::ToolGuard;
using System::MonotonicMs;
using System::PROC_ROOT;
using System::ProcessInfo;
using System::ReadProcess;
using Tools::RiskLevel;
using Tools::ToolContext;
using Tools::ToolSpec;

namespace {

const size_t DEFAULT_CHUNK_BYTES = 4096;
const size_t DEFAULT_MAX_BYTES = 1048576;
const size_t OUTPUT_LIMIT = 262144;
const int64_t TEST_TIMEOUT_MS = 10000;

TextView View(const char* text)
{
    return TextView::FromCString(text);
}

class FakeToolGuard final : public ToolGuard {
public:
    explicit FakeToolGuard(Arena& arena)
        : writePaths(arena),
          runPaths(arena),
          services(arena),
          ubusMethods(arena),
          probeTargets(arena),
          grants{&writePaths, &runPaths, &services, &ubusMethods, &probeTargets}
    {
    }

    const ToolGrants& Grants() const override
    {
        return grants;
    }

    const char* StateDirectory() const override
    {
        return "/tmp";
    }

    void RecordDetail(const char* toolName, TextView clientName, TextView detail) override
    {
        (void)toolName;
        (void)clientName;
        (void)detail;
    }

private:
    Array<TextView> writePaths;
    Array<TextView> runPaths;
    Array<TextView> services;
    Array<TextView> ubusMethods;
    Array<TextView> probeTargets;
    ToolGrants grants;
};

Status CallHandler(
    Arena& arena,
    TextBuffer& output,
    JsonDocument& argumentDocument,
    const char* argumentsJson,
    ToolGuard* guard)
{
    const Status parseStatus = argumentDocument.Parse(View(argumentsJson));
    CHECK(parseStatus.IsOk());
    ToolContext context = {arena, View("test-client"), MonotonicMs() + TEST_TIMEOUT_MS, guard};
    JsonWriter writer(output);
    return Tools::ProcessSignal::SPEC.handler(context, argumentDocument.Root(), writer);
}

// 启动一个恢复默认信号处理并进入 pause 循环的子进程，通过管道等待其就绪
pid_t ForkPausedChild()
{
    int pipeFds[2] = {-1, -1};
    const int pipeResult = pipe(pipeFds);
    CHECK(pipeResult == 0);
    if (pipeResult != 0) {
        return -1;
    }

    const pid_t childPid = fork();
    CHECK(childPid >= 0);
    if (childPid < 0) {
        close(pipeFds[0]);
        close(pipeFds[1]);
        return -1;
    }
    if (childPid == 0) {
        close(pipeFds[0]);
        signal(SIGTERM, SIG_DFL);
        signal(SIGINT, SIG_DFL);
        signal(SIGALRM, SIG_DFL);
        alarm(20);
        const char readyByte = '1';
        while (write(pipeFds[1], &readyByte, 1) == -1 && errno == EINTR) {
        }
        close(pipeFds[1]);
        for (;;) {
            pause();
        }
    }

    close(pipeFds[1]);
    char readyByte = 0;
    while (read(pipeFds[0], &readyByte, 1) == -1 && errno == EINTR) {
    }
    close(pipeFds[0]);
    return childPid;
}

} // namespace

TEST_CASE(ProcessSignalListedInCatalog)
{
    bool found = false;
    for (size_t index = 0; index < Tools::TOOL_COUNT; ++index) {
        const ToolSpec* tool = Tools::TOOL_CATALOG[index];
        if (tool != nullptr && tool->name != nullptr && strcmp(tool->name, "process_signal") == 0) {
            found = true;
            CHECK(tool->risk == RiskLevel::NEEDS_GRANT);
            CHECK(tool->isAvailable == nullptr);
            CHECK(tool->handler != nullptr);
        }
    }
    CHECK(found);
}

TEST_CASE(ProcessSignalSchemaIsValidJson)
{
    JsonDocument schemaDocument;
    const Status status = schemaDocument.Parse(View(Tools::ProcessSignal::SPEC.inputSchema));
    CHECK(status.IsOk());
    CHECK(schemaDocument.Root().Type() == JsonType::OBJECT);
}

TEST_CASE(ProcessSignalRejectsUnknownArgument)
{
    Arena arena(DEFAULT_CHUNK_BYTES, DEFAULT_MAX_BYTES);
    TextBuffer output(arena, OUTPUT_LIMIT);
    JsonDocument argumentDocument;
    FakeToolGuard guard(arena);
    const Status status = CallHandler(arena, output, argumentDocument, "{\"x\":1}", &guard);
    CHECK(status.code == StatusCode::INVALID_ARGUMENT);
}

TEST_CASE(ProcessSignalRejectsInvalidArguments)
{
    Arena arena(DEFAULT_CHUNK_BYTES, DEFAULT_MAX_BYTES);
    FakeToolGuard guard(arena);

    {
        TextBuffer output(arena, OUTPUT_LIMIT);
        JsonDocument argumentDocument;
        const Status status = CallHandler(arena, output, argumentDocument, "{\"signal\":\"TERM\"}", &guard);
        CHECK(status.code == StatusCode::INVALID_ARGUMENT);
    }
    {
        TextBuffer output(arena, OUTPUT_LIMIT);
        JsonDocument argumentDocument;
        const Status status = CallHandler(arena, output, argumentDocument, "{\"processId\":1}", &guard);
        CHECK(status.code == StatusCode::INVALID_ARGUMENT);
    }
    {
        TextBuffer output(arena, OUTPUT_LIMIT);
        JsonDocument argumentDocument;
        const Status status = CallHandler(arena, output, argumentDocument, "{\"processId\":0,\"signal\":\"TERM\"}", &guard);
        CHECK(status.code == StatusCode::INVALID_ARGUMENT);
    }
    {
        TextBuffer output(arena, OUTPUT_LIMIT);
        JsonDocument argumentDocument;
        const Status status = CallHandler(arena, output, argumentDocument, "{\"processId\":10,\"signal\":\"FOO\"}", &guard);
        CHECK(status.code == StatusCode::INVALID_ARGUMENT);
    }
    {
        TextBuffer output(arena, OUTPUT_LIMIT);
        JsonDocument argumentDocument;
        const Status status = CallHandler(arena, output, argumentDocument, "{\"processId\":10,\"signal\":\"TERM\",\"waitMs\":10001}", &guard);
        CHECK(status.code == StatusCode::INVALID_ARGUMENT);
    }
}

TEST_CASE(ProcessSignalRequiresGuard)
{
    Arena arena(DEFAULT_CHUNK_BYTES, DEFAULT_MAX_BYTES);
    TextBuffer output(arena, OUTPUT_LIMIT);
    JsonDocument argumentDocument;
    const Status status = CallHandler(arena, output, argumentDocument, "{\"processId\":1,\"signal\":\"TERM\"}", nullptr);
    CHECK(status.code == StatusCode::PERMISSION_DENIED);
}

TEST_CASE(ProcessSignalRejectsProtectedTargets)
{
    Arena arena(DEFAULT_CHUNK_BYTES, DEFAULT_MAX_BYTES);
    FakeToolGuard guard(arena);

    {
        TextBuffer output(arena, OUTPUT_LIMIT);
        JsonDocument argumentDocument;
        const Status status = CallHandler(arena, output, argumentDocument, "{\"processId\":1,\"signal\":\"TERM\"}", &guard);
        CHECK(status.code == StatusCode::PERMISSION_DENIED);
    }

    char selfArgs[128] = {};
    const int selfWritten = snprintf(selfArgs, sizeof(selfArgs), "{\"processId\":%d,\"signal\":\"TERM\"}", static_cast<int>(getpid()));
    CHECK(selfWritten > 0 && static_cast<size_t>(selfWritten) < sizeof(selfArgs));
    {
        TextBuffer output(arena, OUTPUT_LIMIT);
        JsonDocument argumentDocument;
        const Status status = CallHandler(arena, output, argumentDocument, selfArgs, &guard);
        CHECK(status.code == StatusCode::PERMISSION_DENIED);
    }

    char parentArgs[128] = {};
    const int parentWritten = snprintf(parentArgs, sizeof(parentArgs), "{\"processId\":%d,\"signal\":\"TERM\"}", static_cast<int>(getppid()));
    CHECK(parentWritten > 0 && static_cast<size_t>(parentWritten) < sizeof(parentArgs));
    {
        TextBuffer output(arena, OUTPUT_LIMIT);
        JsonDocument argumentDocument;
        const Status status = CallHandler(arena, output, argumentDocument, parentArgs, &guard);
        CHECK(status.code == StatusCode::PERMISSION_DENIED);
    }
}

TEST_CASE(ProcessSignalRejectsMismatchedStartTicks)
{
    const pid_t childPid = ForkPausedChild();
    if (childPid < 0) {
        return;
    }

    Arena arena(DEFAULT_CHUNK_BYTES, DEFAULT_MAX_BYTES);
    FakeToolGuard guard(arena);
    ProcessInfo childInfo = {};
    CHECK(ReadProcess(arena, PROC_ROOT, static_cast<int>(childPid), childInfo).IsOk());

    const uint64_t wrongTicks = childInfo.startTicks + 1;
    char argumentsJson[192] = {};
    const int written = snprintf(
        argumentsJson,
        sizeof(argumentsJson),
        "{\"processId\":%d,\"signal\":\"TERM\",\"startTicks\":%llu}",
        static_cast<int>(childPid),
        static_cast<unsigned long long>(wrongTicks));
    CHECK(written > 0 && static_cast<size_t>(written) < sizeof(argumentsJson));

    TextBuffer output(arena, OUTPUT_LIMIT);
    JsonDocument argumentDocument;
    const Status status = CallHandler(arena, output, argumentDocument, argumentsJson, &guard);
    CHECK(status.code == StatusCode::NOT_FOUND);

    kill(childPid, SIGKILL);
    kill(childPid, SIGKILL);
    int childStatus = 0;
    waitpid(childPid, &childStatus, 0);
}

TEST_CASE(ProcessSignalTerminatesChildProcess)
{
    const pid_t childPid = ForkPausedChild();
    if (childPid < 0) {
        return;
    }

    Arena arena(DEFAULT_CHUNK_BYTES, DEFAULT_MAX_BYTES);
    FakeToolGuard guard(arena);
    char argumentsJson[128] = {};
    const int written = snprintf(
        argumentsJson,
        sizeof(argumentsJson),
        "{\"processId\":%d,\"signal\":\"TERM\",\"waitMs\":5000}",
        static_cast<int>(childPid));
    CHECK(written > 0 && static_cast<size_t>(written) < sizeof(argumentsJson));

    TextBuffer output(arena, OUTPUT_LIMIT);
    JsonDocument argumentDocument;
    const Status status = CallHandler(arena, output, argumentDocument, argumentsJson, &guard);
    CHECK(status.IsOk());

    JsonDocument resultDocument;
    CHECK(resultDocument.Parse(output.View()).IsOk());
    const JsonValue root = resultDocument.Root();
    CHECK(root.Type() == JsonType::OBJECT);

    JsonValue deliveredValue;
    CHECK(root.FindMember("delivered", deliveredValue));
    bool delivered = false;
    CHECK(deliveredValue.GetBool(delivered));
    CHECK(delivered);

    JsonValue exitedValue;
    CHECK(root.FindMember("exited", exitedValue));
    bool exited = false;
    CHECK(exitedValue.GetBool(exited));
    CHECK(exited);

    JsonValue noticeValue;
    CHECK(root.FindMember("notice", noticeValue));

    kill(childPid, SIGKILL);
    int childStatus = 0;
    waitpid(childPid, &childStatus, 0);
}
