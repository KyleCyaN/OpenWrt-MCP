// program_run 工具的单元测试：校验参数、权限、不经过 shell 传参、超时、脱敏与审计日志。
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

#include <dirent.h>
#include <fcntl.h>
#include <stddef.h>
#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/stat.h>
#include <unistd.h>

namespace Tools::ProgramRun {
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
using Tools::RiskLevel;
using Tools::TOOL_CATALOG;
using Tools::TOOL_COUNT;
using Tools::ToolContext;
using Tools::ToolSpec;

namespace {

const size_t DEFAULT_CHUNK_BYTES = 4096;
const size_t DEFAULT_MAX_BYTES = 2097152;
const size_t OUTPUT_LIMIT = 262144;
const int64_t TEST_TIMEOUT_MS = 15000;

TextView View(const char* text)
{
    return TextView::FromCString(text);
}

class FakeGuard : public ToolGuard {
public:
    FakeGuard(Arena& arena, const char* stateDir)
        : writePaths(arena), runPaths(arena), services(arena), ubusMethods(arena), probeTargets(arena),
          stateDirectory(stateDir), auditLog(arena, 8192)
    {
        grants.writePaths = &writePaths;
        grants.runPaths = &runPaths;
        grants.services = &services;
        grants.ubusMethods = &ubusMethods;
        grants.probeTargets = &probeTargets;
    }

    const ToolGrants& Grants() const override
    {
        return grants;
    }

    const char* StateDirectory() const override
    {
        return stateDirectory;
    }

    void RecordDetail(const char* toolName, TextView clientName, TextView detail) override
    {
        (void)toolName;
        (void)clientName;
        (void)auditLog.Append(detail);
        (void)auditLog.Append(View("\n"));
    }

    Array<TextView> writePaths;
    Array<TextView> runPaths;
    Array<TextView> services;
    Array<TextView> ubusMethods;
    Array<TextView> probeTargets;
    ToolGrants grants;
    const char* stateDirectory;
    TextBuffer auditLog;
};

void RemoveDirectoryRecursive(const char* path)
{
    DIR* dir = opendir(path);
    if (dir == nullptr) {
        (void)unlink(path);
        return;
    }
    struct dirent* entry = nullptr;
    while ((entry = readdir(dir)) != nullptr) {
        if (strcmp(entry->d_name, ".") == 0 || strcmp(entry->d_name, "..") == 0) {
            continue;
        }
        char childPath[4096];
        const int written = snprintf(childPath, sizeof(childPath), "%s/%s", path, entry->d_name);
        if (written < 0 || static_cast<size_t>(written) >= sizeof(childPath)) {
            continue;
        }
        struct stat childStat;
        if (lstat(childPath, &childStat) == 0 && S_ISDIR(childStat.st_mode)) {
            RemoveDirectoryRecursive(childPath);
        } else {
            (void)unlink(childPath);
        }
    }
    closedir(dir);
    (void)rmdir(path);
}

bool WriteScript(const char* path, const char* content, mode_t mode)
{
    const int fd = open(path, O_WRONLY | O_CREAT | O_TRUNC | O_CLOEXEC, mode);
    if (fd < 0) {
        return false;
    }
    const size_t len = strlen(content);
    const ssize_t written = write(fd, content, len);
    close(fd);
    if (chmod(path, mode) != 0) {
        return false;
    }
    return written >= 0 && static_cast<size_t>(written) == len;
}

Status CallRun(Arena& arena, ToolGuard* guard, const char* argsJson, TextBuffer& output)
{
    JsonDocument doc;
    CHECK(doc.Parse(View(argsJson)).IsOk());
    ToolContext context = {arena, View("test-client"), MonotonicMs() + TEST_TIMEOUT_MS, guard};
    JsonWriter writer(output);
    return Tools::ProgramRun::SPEC.handler(context, doc.Root(), writer);
}

}  // namespace

TEST_CASE(ProgramRunCatalogAndSchema)
{
    const ToolSpec* found = nullptr;
    for (size_t index = 0; index < TOOL_COUNT; ++index) {
        if (strcmp(TOOL_CATALOG[index]->name, "program_run") == 0) {
            found = TOOL_CATALOG[index];
            break;
        }
    }
    CHECK(found != nullptr);
    if (found == nullptr) {
        return;
    }
    CHECK(found->risk == RiskLevel::NEEDS_GRANT);

    JsonDocument schemaDoc;
    CHECK(schemaDoc.Parse(View(found->inputSchema)).IsOk());
    CHECK(schemaDoc.Root().Type() == JsonType::OBJECT);
}

TEST_CASE(ProgramRunArgumentAndGuardValidation)
{
    Arena arena(DEFAULT_CHUNK_BYTES, DEFAULT_MAX_BYTES);
    TextBuffer out1(arena, OUTPUT_LIMIT);
    CHECK(CallRun(arena, nullptr, "{\"x\":1}", out1).code == StatusCode::INVALID_ARGUMENT);

    TextBuffer out2(arena, OUTPUT_LIMIT);
    CHECK(CallRun(arena, nullptr, "{\"program\":\"/tmp/test\",\"timeoutSeconds\":99}", out2).code == StatusCode::INVALID_ARGUMENT);

    TextBuffer out3(arena, OUTPUT_LIMIT);
    CHECK(CallRun(arena, nullptr, "{\"program\":\"/tmp/test\"}", out3).code == StatusCode::PERMISSION_DENIED);
}

TEST_CASE(ProgramRunExecutionTimeoutAndRedaction)
{
    char tempDir[] = "/tmp/openwrt-mcp-run-XXXXXX";
    CHECK(mkdtemp(tempDir) != nullptr);

    Arena arena(DEFAULT_CHUNK_BYTES, DEFAULT_MAX_BYTES);
    FakeGuard guard(arena, tempDir);
    CHECK(guard.runPaths.Push(View(tempDir)).IsOk());

    char echoScript[4096];
    char sleepScript[4096];
    CHECK(snprintf(echoScript, sizeof(echoScript), "%s/echo_test", tempDir) > 0);
    CHECK(snprintf(sleepScript, sizeof(sleepScript), "%s/sleep_test", tempDir) > 0);

    CHECK(WriteScript(
        echoScript,
        "#!/bin/sh\nprintf '%s\\n' \"$1\"\nprintf 'password=FakeSecretValue123\\n'\nprintf 'errline\\n' >&2\nexit 7\n",
        0755));
    CHECK(WriteScript(sleepScript, "#!/bin/sh\nsleep 10\n", 0755));

    char args1[8192];
    CHECK(snprintf(args1, sizeof(args1),
        "{\"program\":\"%s\",\"arguments\":[\"a b;c$(id)\"]}", echoScript) > 0);
    TextBuffer out1(arena, OUTPUT_LIMIT);
    CHECK(CallRun(arena, &guard, args1, out1).IsOk());

    JsonDocument doc1;
    CHECK(doc1.Parse(out1.View()).IsOk());
    JsonValue exitCodeVal;
    CHECK(doc1.Root().FindMember("exitCode", exitCodeVal));
    int64_t exitCode = 0;
    CHECK(exitCodeVal.GetInt64(exitCode));
    CHECK_INT(7, exitCode);

    JsonValue stdoutVal;
    CHECK(doc1.Root().FindMember("stdout", stdoutVal));
    TextView stdoutText = {nullptr, 0};
    CHECK(stdoutVal.GetText(stdoutText));
    size_t pos = 0;
    CHECK(stdoutText.Find(View("a b;c$(id)"), pos));
    CHECK(!stdoutText.Find(View("FakeSecretValue123"), pos));

    JsonValue stderrVal;
    CHECK(doc1.Root().FindMember("stderr", stderrVal));
    TextView stderrText = {nullptr, 0};
    CHECK(stderrVal.GetText(stderrText));
    CHECK(stderrText.Find(View("errline"), pos));

    CHECK(!guard.auditLog.View().Find(View("a b;c$(id)"), pos));

    // 超时测试
    char args2[8192];
    CHECK(snprintf(args2, sizeof(args2),
        "{\"program\":\"%s\",\"timeoutSeconds\":1}", sleepScript) > 0);
    TextBuffer out2(arena, OUTPUT_LIMIT);
    const int64_t beforeMs = MonotonicMs();
    CHECK(CallRun(arena, &guard, args2, out2).IsOk());
    const int64_t elapsed = MonotonicMs() - beforeMs;
    CHECK(elapsed < 3000);

    JsonDocument doc2;
    CHECK(doc2.Parse(out2.View()).IsOk());
    JsonValue timedOutVal;
    CHECK(doc2.Root().FindMember("timedOut", timedOutVal));
    bool timedOut = false;
    CHECK(timedOutVal.GetBool(timedOut));
    CHECK(timedOut);

    RemoveDirectoryRecursive(tempDir);
}

TEST_CASE(ProgramRunRejectsUnsafeFilesAndShells)
{
    char tempDir[] = "/tmp/openwrt-mcp-run-bad-XXXXXX";
    CHECK(mkdtemp(tempDir) != nullptr);

    Arena arena(DEFAULT_CHUNK_BYTES, DEFAULT_MAX_BYTES);
    FakeGuard guard(arena, tempDir);

    char allowedDir[4096];
    char unauthDir[4096];
    char worldWritable[4096];
    char symTarget[4096];
    char symLink[4096];
    char shellName[4096];
    char unauthProg[4096];
    CHECK(snprintf(allowedDir, sizeof(allowedDir), "%s/allowed", tempDir) > 0);
    CHECK(snprintf(unauthDir, sizeof(unauthDir), "%s/unauth", tempDir) > 0);
    CHECK(snprintf(worldWritable, sizeof(worldWritable), "%s/ww", allowedDir) > 0);
    CHECK(snprintf(symTarget, sizeof(symTarget), "%s/real", allowedDir) > 0);
    CHECK(snprintf(symLink, sizeof(symLink), "%s/link", allowedDir) > 0);
    CHECK(snprintf(shellName, sizeof(shellName), "%s/sh", allowedDir) > 0);
    CHECK(snprintf(unauthProg, sizeof(unauthProg), "%s/prog", unauthDir) > 0);

    CHECK(mkdir(allowedDir, 0755) == 0);
    CHECK(mkdir(unauthDir, 0755) == 0);
    CHECK(guard.runPaths.Push(View(allowedDir)).IsOk());

    CHECK(WriteScript(worldWritable, "#!/bin/sh\n", 0777));
    CHECK(WriteScript(symTarget, "#!/bin/sh\n", 0755));
    CHECK(symlink(symTarget, symLink) == 0);
    CHECK(WriteScript(shellName, "#!/bin/sh\n", 0755));
    CHECK(WriteScript(unauthProg, "#!/bin/sh\n", 0755));

    char args[8192];
    TextBuffer out1(arena, OUTPUT_LIMIT);
    CHECK(snprintf(args, sizeof(args), "{\"program\":\"%s\"}", worldWritable) > 0);
    CHECK(CallRun(arena, &guard, args, out1).code == StatusCode::PERMISSION_DENIED);

    TextBuffer out2(arena, OUTPUT_LIMIT);
    CHECK(snprintf(args, sizeof(args), "{\"program\":\"%s\"}", symLink) > 0);
    CHECK(CallRun(arena, &guard, args, out2).code == StatusCode::PERMISSION_DENIED);

    TextBuffer out3(arena, OUTPUT_LIMIT);
    CHECK(snprintf(args, sizeof(args), "{\"program\":\"%s\"}", shellName) > 0);
    CHECK(CallRun(arena, &guard, args, out3).code == StatusCode::PERMISSION_DENIED);

    TextBuffer out4(arena, OUTPUT_LIMIT);
    CHECK(snprintf(args, sizeof(args), "{\"program\":\"%s\"}", unauthProg) > 0);
    CHECK(CallRun(arena, &guard, args, out4).code == StatusCode::PERMISSION_DENIED);

    RemoveDirectoryRecursive(tempDir);
}

TEST_CASE(ProgramRunTruncatedUtf8Output)
{
    char tempDir[] = "/tmp/openwrt-mcp-run-utf8-XXXXXX";
    CHECK(mkdtemp(tempDir) != nullptr);

    Arena arena(DEFAULT_CHUNK_BYTES, DEFAULT_MAX_BYTES);
    FakeGuard guard(arena, tempDir);
    CHECK(guard.runPaths.Push(View(tempDir)).IsOk());

    char utf8Script[4096];
    CHECK(snprintf(utf8Script, sizeof(utf8Script), "%s/utf8_test", tempDir) > 0);
    CHECK(WriteScript(
        utf8Script,
        "#!/bin/sh\nawk 'BEGIN { printf \"a\"; for (i = 0; i < 22000; i++) printf \"\\xe4\\xb8\\xad\" }'\n",
        0755));

    char args[8192];
    CHECK(snprintf(args, sizeof(args), "{\"program\":\"%s\",\"timeoutSeconds\":5}", utf8Script) > 0);
    TextBuffer out(arena, OUTPUT_LIMIT);
    CHECK(CallRun(arena, &guard, args, out).IsOk());

    JsonDocument doc;
    CHECK(doc.Parse(out.View()).IsOk());
    JsonValue truncatedVal;
    CHECK(doc.Root().FindMember("stdoutTruncated", truncatedVal));
    bool truncated = false;
    CHECK(truncatedVal.GetBool(truncated));
    CHECK(truncated);

    JsonValue stdoutVal;
    CHECK(doc.Root().FindMember("stdout", stdoutVal));
    TextView stdoutText = {nullptr, 0};
    CHECK(stdoutVal.GetText(stdoutText));
    CHECK(!stdoutText.Equals(View("[binary output omitted]")));
    CHECK(stdoutText.StartsWith(View("a")));

    RemoveDirectoryRecursive(tempDir);
}
