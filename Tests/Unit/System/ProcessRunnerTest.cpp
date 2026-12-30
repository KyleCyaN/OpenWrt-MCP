// 进程执行的单元测试：输出收集、退出码、信号、超时、截断、启动失败与描述符泄漏。
// SPDX-License-Identifier: GPL-3.0-only

#include "Support/TestFramework.h"

#include "Base/Arena.h"
#include "Base/Status.h"
#include "Base/TextBuffer.h"
#include "Base/TextView.h"
#include "System/Clock.h"
#include "System/ProcessRunner.h"

#include <dirent.h>
#include <signal.h>
#include <stddef.h>
#include <stdint.h>
#include <string.h>

using Base::Arena;
using Base::Status;
using Base::StatusCode;
using Base::TextBuffer;
using Base::TextView;
using System::MonotonicMs;
using System::ProcessResult;
using System::RunProcess;

namespace {
// 默认内存池的块大小与总量上限
const size_t DEFAULT_CHUNK_BYTES = 4096;
const size_t DEFAULT_MAX_BYTES = 2 * 1048576;

// 输出缓冲的上限
const size_t OUTPUT_LIMIT = 4096;

// 期限
const int64_t TEST_TIMEOUT_MS = 5000;
const int64_t SHORT_TIMEOUT_MS = 300;

// /proc/self/fd 的路径
const char* const FD_DIRECTORY_PATH = "/proc/self/fd";

// 统计 /proc/self/fd 里的条目数，读不到时返回 -1
int CountOpenDescriptors()
{
    DIR* directory = opendir(FD_DIRECTORY_PATH);
    if (directory == nullptr) {
        return -1;
    }
    int count = 0;
    while (readdir(directory) != nullptr) {
        ++count;
    }
    closedir(directory);
    return count;
}
}

TEST_CASE(ProcessRunnerCapturesOutput)
{
    Arena arena(DEFAULT_CHUNK_BYTES, DEFAULT_MAX_BYTES);
    TextBuffer standardOutput(arena, OUTPUT_LIMIT);
    TextBuffer standardError(arena, OUTPUT_LIMIT);
    ProcessResult result;
    const char* const arguments[] = {
        "/bin/sh", "-c", "echo out; echo err >&2; exit 3", nullptr,
    };
    const Status status = RunProcess(arguments, MonotonicMs() + TEST_TIMEOUT_MS, standardOutput, standardError, result);
    CHECK(status.IsOk());
    CHECK(result.exited);
    CHECK_INT(3, result.exitCode);
    CHECK_INT(0, result.signalNumber);
    CHECK(!result.timedOut);
    CHECK(standardOutput.View().Equals(TextView::FromCString("out\n")));
    CHECK(standardError.View().Equals(TextView::FromCString("err\n")));
}

TEST_CASE(ProcessRunnerSignalExit)
{
    Arena arena(DEFAULT_CHUNK_BYTES, DEFAULT_MAX_BYTES);
    TextBuffer standardOutput(arena, OUTPUT_LIMIT);
    TextBuffer standardError(arena, OUTPUT_LIMIT);
    ProcessResult result;
    const char* const arguments[] = {
        "/bin/sh", "-c", "kill -TERM $$", nullptr,
    };
    const Status status = RunProcess(arguments, MonotonicMs() + TEST_TIMEOUT_MS, standardOutput, standardError, result);
    CHECK(status.IsOk());
    CHECK(!result.exited);
    CHECK_INT(SIGTERM, result.signalNumber);
    CHECK(!result.timedOut);
}

TEST_CASE(ProcessRunnerTimeout)
{
    Arena arena(DEFAULT_CHUNK_BYTES, DEFAULT_MAX_BYTES);
    TextBuffer standardOutput(arena, OUTPUT_LIMIT);
    TextBuffer standardError(arena, OUTPUT_LIMIT);
    ProcessResult result;
    const char* const arguments[] = {"/bin/sleep", "10", nullptr};
    const int64_t startMs = MonotonicMs();
    const Status status = RunProcess(arguments, startMs + SHORT_TIMEOUT_MS, standardOutput, standardError, result);
    const int64_t elapsedMs = MonotonicMs() - startMs;
    CHECK(status.code == StatusCode::TIMED_OUT);
    CHECK_TEXT("program timed out", status.message);
    CHECK(result.timedOut);
    CHECK(elapsedMs < 2000);
}

TEST_CASE(ProcessRunnerTruncatesOutput)
{
    Arena arena(DEFAULT_CHUNK_BYTES, DEFAULT_MAX_BYTES);
    TextBuffer standardOutput(arena, 1000);
    TextBuffer standardError(arena, 1000);
    ProcessResult result;
    const char* const arguments[] = {
        "/bin/sh", "-c", "head -c 200000 /dev/zero", nullptr,
    };
    const int64_t startMs = MonotonicMs();
    const Status status = RunProcess(arguments, startMs + TEST_TIMEOUT_MS, standardOutput, standardError, result);
    const int64_t elapsedMs = MonotonicMs() - startMs;
    CHECK(status.IsOk());
    CHECK(result.exited);
    CHECK_INT(0, result.exitCode);
    CHECK(standardOutput.IsTruncated());
    CHECK_UINT(1000, standardOutput.View().length);
    CHECK(elapsedMs < 2000);
}

TEST_CASE(ProcessRunnerDetachedWriter)
{
    Arena arena(DEFAULT_CHUNK_BYTES, DEFAULT_MAX_BYTES);
    TextBuffer standardOutput(arena, OUTPUT_LIMIT);
    TextBuffer standardError(arena, OUTPUT_LIMIT);
    ProcessResult result;
    const char* const arguments[] = {
        "/bin/sh", "-c", "setsid /bin/sh -c 'while :; do echo x; done' & sleep 0.2; echo done", nullptr,
    };
    const int64_t startMs = MonotonicMs();
    const Status status = RunProcess(arguments, startMs + TEST_TIMEOUT_MS, standardOutput, standardError, result);
    const int64_t elapsedMs = MonotonicMs() - startMs;
    CHECK(status.IsOk());
    CHECK(result.exited);
    CHECK(elapsedMs < 2000);
}

TEST_CASE(ProcessRunnerMissingProgram)
{
    Arena arena(DEFAULT_CHUNK_BYTES, DEFAULT_MAX_BYTES);
    TextBuffer standardOutput(arena, OUTPUT_LIMIT);
    TextBuffer standardError(arena, OUTPUT_LIMIT);
    ProcessResult result;
    const char* const arguments[] = {"/no/such/program", nullptr};
    const Status status = RunProcess(arguments, MonotonicMs() + TEST_TIMEOUT_MS, standardOutput, standardError, result);
    CHECK(status.code == StatusCode::NOT_FOUND);
    CHECK_TEXT("program not found", status.message);
}

TEST_CASE(ProcessRunnerPermissionDenied)
{
    Arena arena(DEFAULT_CHUNK_BYTES, DEFAULT_MAX_BYTES);
    TextBuffer standardOutput(arena, OUTPUT_LIMIT);
    TextBuffer standardError(arena, OUTPUT_LIMIT);
    ProcessResult result;
    const char* const arguments[] = {"/etc/passwd", nullptr};
    const Status status = RunProcess(arguments, MonotonicMs() + TEST_TIMEOUT_MS, standardOutput, standardError, result);
    CHECK(status.code == StatusCode::PERMISSION_DENIED);
}

TEST_CASE(ProcessRunnerRelativeProgram)
{
    Arena arena(DEFAULT_CHUNK_BYTES, DEFAULT_MAX_BYTES);
    TextBuffer standardOutput(arena, OUTPUT_LIMIT);
    TextBuffer standardError(arena, OUTPUT_LIMIT);
    ProcessResult result;
    const char* const arguments[] = {"sh", "-c", "true", nullptr};
    const Status status = RunProcess(arguments, MonotonicMs() + TEST_TIMEOUT_MS, standardOutput, standardError, result);
    CHECK(status.code == StatusCode::INVALID_ARGUMENT);
}

TEST_CASE(ProcessRunnerBackgroundJob)
{
    Arena arena(DEFAULT_CHUNK_BYTES, DEFAULT_MAX_BYTES);
    TextBuffer standardOutput(arena, OUTPUT_LIMIT);
    TextBuffer standardError(arena, OUTPUT_LIMIT);
    ProcessResult result;
    const char* const arguments[] = {
        "/bin/sh", "-c", "/bin/sleep 30 & echo done", nullptr,
    };
    const int64_t startMs = MonotonicMs();
    const Status status = RunProcess(arguments, startMs + TEST_TIMEOUT_MS, standardOutput, standardError, result);
    const int64_t elapsedMs = MonotonicMs() - startMs;
    CHECK(status.IsOk());
    CHECK(elapsedMs < 2000);
    CHECK(standardOutput.View().Equals(TextView::FromCString("done\n")));
}

TEST_CASE(ProcessRunnerEnvironment)
{
    Arena arena(DEFAULT_CHUNK_BYTES, DEFAULT_MAX_BYTES);
    TextBuffer standardOutput(arena, OUTPUT_LIMIT);
    TextBuffer standardError(arena, OUTPUT_LIMIT);
    ProcessResult result;
    const char* const arguments[] = {"/usr/bin/env", nullptr};
    const Status status = RunProcess(arguments, MonotonicMs() + TEST_TIMEOUT_MS, standardOutput, standardError, result);
    CHECK(status.IsOk());
    CHECK(standardOutput.View().Equals(TextView::FromCString("PATH=/usr/sbin:/usr/bin:/sbin:/bin\nLANG=C\n")));
}

TEST_CASE(ProcessRunnerNoDescriptorLeak)
{
    Arena arena(DEFAULT_CHUNK_BYTES, DEFAULT_MAX_BYTES);
    const int beforeCount = CountOpenDescriptors();
    ProcessResult lastResult;
    for (int round = 0; round < 50; ++round) {
        TextBuffer standardOutput(arena, OUTPUT_LIMIT);
        TextBuffer standardError(arena, OUTPUT_LIMIT);
        ProcessResult result;
        const char* const arguments[] = {"/bin/true", nullptr};
        const Status status = RunProcess(arguments, MonotonicMs() + TEST_TIMEOUT_MS, standardOutput, standardError, result);
        CHECK(status.IsOk());
        lastResult = result;
    }
    const int afterCount = CountOpenDescriptors();
    CHECK(lastResult.exited);
    CHECK_INT(0, lastResult.exitCode);
    CHECK(beforeCount > 0);
    CHECK_INT(beforeCount, afterCount);
}
