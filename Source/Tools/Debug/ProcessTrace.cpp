// 系统调用跟踪工具：使用 strace 短时跟踪运行中进程的系统调用。
// SPDX-License-Identifier: GPL-3.0-only
#include "Base/Arena.h"
#include "Base/Array.h"
#include "Base/Status.h"
#include "Base/TextBuffer.h"
#include "Base/TextView.h"
#include "Json/JsonValue.h"
#include "Json/JsonWriter.h"
#include "Platform/TraceReport.h"
#include "Policy/Redactor.h"
#include "Policy/ToolGuard.h"
#include "System/Clock.h"
#include "System/ProcFs.h"
#include "System/ProcessRunner.h"
#include "Tools/GuardSupport.h"
#include "Tools/ProcessGuard.h"
#include "Tools/Tool.h"
#include "Tools/ToolSupport.h"

#include <stdio.h>
#include <unistd.h>

namespace {

const char* const STRACE_PATHS[] = {
    "/usr/bin/strace",
    "/usr/sbin/strace",
    nullptr,
};

const char* const ALLOWED_ARGUMENTS[] = {
    "processId",
    "seconds",
    "filter",
    "maxCalls",
};

const char* const FILTER_CHOICES[] = {
    "file",
    "network",
    "process",
    "signal",
    "desc",
    "memory",
};

const size_t LOCAL_ARENA_CHUNK = 65536;
const size_t LOCAL_ARENA_MAX = 8388608;
const size_t STRACE_BUFFER_BYTES = 1048576;
const size_t MAX_ARGUMENT_OUTPUT_BYTES = 512;
const size_t MAX_SUMMARY_ITEMS = 50;
const size_t MAX_DEVICE_TEXT_BYTES = 120000;

bool IsAvailable()
{
    return Tools::FindExecutable(STRACE_PATHS) != nullptr;
}

Base::TextView RedactAndClamp(Base::Arena& arena, Base::TextView text, size_t maxBytes)
{
    Base::TextView redacted = {nullptr, 0};
    Base::Status status = Policy::RedactText(arena, text, redacted);
    if (!status.IsOk()) {
        return Base::TextView::FromCString("***");
    }
    if (redacted.length > maxBytes) {
        redacted = redacted.Slice(0, maxBytes);
    }
    return redacted;
}

}  // namespace

namespace Tools::ProcessTrace {

static Base::Status Handle(ToolContext& context, const Json::JsonValue& arguments, Json::JsonWriter& result)
{
    Tools::ToolArguments parser(context.arena, arguments);
    Base::Status status = parser.AllowOnly(ALLOWED_ARGUMENTS, sizeof(ALLOWED_ARGUMENTS) / sizeof(ALLOWED_ARGUMENTS[0]));
    if (!status.IsOk()) {
        return status;
    }

    int64_t processId = -1;
    status = parser.ReadInt64("processId", 1, 4194304, processId);
    if (!status.IsOk()) {
        return status;
    }
    if (processId < 0) {
        return Base::Status::Fail(Base::StatusCode::INVALID_ARGUMENT, "processId: required");
    }

    int64_t seconds = 5;
    status = parser.ReadInt64("seconds", 1, 30, seconds);
    if (!status.IsOk()) {
        return status;
    }

    size_t filterIndex = sizeof(FILTER_CHOICES) / sizeof(FILTER_CHOICES[0]);
    status = parser.ReadChoice("filter", FILTER_CHOICES, sizeof(FILTER_CHOICES) / sizeof(FILTER_CHOICES[0]), filterIndex);
    if (!status.IsOk()) {
        return status;
    }

    int64_t maxCalls = 100;
    status = parser.ReadInt64("maxCalls", 1, 500, maxCalls);
    if (!status.IsOk()) {
        return status;
    }

    Base::Arena localArena(LOCAL_ARENA_CHUNK, LOCAL_ARENA_MAX);
    status = Tools::CheckProcessTarget(localArena, System::PROC_ROOT, static_cast<int>(processId), static_cast<int>(getpid()));
    if (!status.IsOk()) {
        return status;
    }

    Policy::ToolGuard* guard = nullptr;
    status = Tools::RequireGuard(context, guard);
    if (!status.IsOk()) {
        return status;
    }
    (void)guard;

    const char* stracePath = Tools::FindExecutable(STRACE_PATHS);
    if (stracePath == nullptr) {
        return Base::Status::Fail(Base::StatusCode::UNAVAILABLE, "strace is not available");
    }

    char detailText[128];
    int detailWritten = snprintf(detailText, sizeof(detailText), "strace pid=%d seconds=%d", static_cast<int>(processId), static_cast<int>(seconds));
    if (detailWritten > 0 && static_cast<size_t>(detailWritten) < sizeof(detailText)) {
        Tools::RecordChange(context, "process_trace", Base::TextView::FromCString(detailText));
    }

    char pidText[32];
    int pidWritten = snprintf(pidText, sizeof(pidText), "%d", static_cast<int>(processId));
    if (pidWritten < 0 || static_cast<size_t>(pidWritten) >= sizeof(pidText)) {
        return Base::Status::Fail(Base::StatusCode::INTERNAL, "failed to format processId");
    }

    char filterArg[32];
    const char* straceArgs[12] = {};
    size_t argIndex = 0;
    straceArgs[argIndex++] = stracePath;
    straceArgs[argIndex++] = "-f";
    straceArgs[argIndex++] = "-q";
    straceArgs[argIndex++] = "-T";
    straceArgs[argIndex++] = "-s";
    straceArgs[argIndex++] = "0";
    if (filterIndex < sizeof(FILTER_CHOICES) / sizeof(FILTER_CHOICES[0])) {
        int filterWritten = snprintf(filterArg, sizeof(filterArg), "trace=%s", FILTER_CHOICES[filterIndex]);
        if (filterWritten < 0 || static_cast<size_t>(filterWritten) >= sizeof(filterArg)) {
            return Base::Status::Fail(Base::StatusCode::INTERNAL, "failed to format filter");
        }
        straceArgs[argIndex++] = "-e";
        straceArgs[argIndex++] = filterArg;
    }
    straceArgs[argIndex++] = "-p";
    straceArgs[argIndex++] = pidText;
    straceArgs[argIndex] = nullptr;

    int64_t nowMs = System::MonotonicMs();
    int64_t traceDeadlineMs = nowMs + seconds * 1000;
    if (context.deadlineMs > 0 && context.deadlineMs < traceDeadlineMs) {
        traceDeadlineMs = context.deadlineMs;
    }

    Base::TextBuffer standardOutput(localArena, 4096);
    Base::TextBuffer standardError(localArena, STRACE_BUFFER_BYTES);
    System::ProcessResult processResult = {};
    status = System::RunProcess(straceArgs, traceDeadlineMs, standardOutput, standardError, processResult);
    if (!status.IsOk() && status.code != Base::StatusCode::TIMED_OUT) {
        return status;
    }

    Base::Array<Platform::TraceCall> calls(localArena);
    Base::Array<Platform::TraceCount> counts(localArena);
    size_t skippedLines = 0;
    status = Platform::ParseTrace(localArena, standardError.View(), static_cast<size_t>(maxCalls), calls, counts, skippedLines);
    if (!status.IsOk()) {
        return status;
    }

    if (!processResult.timedOut && status.code != Base::StatusCode::TIMED_OUT && calls.Count() == 0 && counts.Count() == 0) {
        return Base::Status::Fail(Base::StatusCode::UNAVAILABLE, "strace could not attach");
    }

    bool truncated = standardError.IsTruncated();
    size_t deviceTextBytes = 0;

    result.BeginObject();
    result.Key("processId");
    result.Int64(processId);
    result.Key("seconds");
    result.Int64(seconds);

    result.Key("calls");
    result.BeginArray();
    for (size_t index = 0; index < calls.Count(); ++index) {
        const Platform::TraceCall& call = calls.At(index);
        Base::TextView safeName = RedactAndClamp(localArena, call.name, MAX_ARGUMENT_OUTPUT_BYTES);
        Base::TextView safeArgs = RedactAndClamp(localArena, call.arguments, MAX_ARGUMENT_OUTPUT_BYTES);
        Base::TextView safeResult = RedactAndClamp(localArena, call.result, MAX_ARGUMENT_OUTPUT_BYTES);
        Base::TextView safeError = RedactAndClamp(localArena, call.errorName, MAX_ARGUMENT_OUTPUT_BYTES);

        size_t entryBytes = safeName.length + safeArgs.length + safeResult.length + safeError.length;
        if (deviceTextBytes + entryBytes > MAX_DEVICE_TEXT_BYTES) {
            truncated = true;
            break;
        }
        deviceTextBytes += entryBytes;

        result.BeginObject();
        result.Key("processId");
        result.Int64(static_cast<int64_t>(call.processId));
        result.Key("name");
        result.Text(safeName);
        result.Key("arguments");
        result.Text(safeArgs);
        result.Key("result");
        result.Text(safeResult);
        result.Key("error");
        result.Text(safeError);
        result.Key("durationUs");
        result.Int64(call.durationMicroseconds);
        result.EndObject();
    }
    result.EndArray();

    result.Key("summary");
    result.BeginArray();
    size_t summaryLimit = counts.Count() < MAX_SUMMARY_ITEMS ? counts.Count() : MAX_SUMMARY_ITEMS;
    if (counts.Count() > MAX_SUMMARY_ITEMS) {
        truncated = true;
    }
    for (size_t index = 0; index < summaryLimit; ++index) {
        const Platform::TraceCount& count = counts.At(index);
        Base::TextView safeName = RedactAndClamp(localArena, count.name, MAX_ARGUMENT_OUTPUT_BYTES);
        if (deviceTextBytes + safeName.length > MAX_DEVICE_TEXT_BYTES) {
            truncated = true;
            break;
        }
        deviceTextBytes += safeName.length;

        result.BeginObject();
        result.Key("name");
        result.Text(safeName);
        result.Key("calls");
        result.Uint64(count.calls);
        result.Key("errors");
        result.Uint64(count.errors);
        result.Key("totalUs");
        result.Uint64(count.microseconds);
        result.EndObject();
    }
    result.EndArray();

    result.Key("truncated");
    result.Bool(truncated);
    result.Key("skippedLines");
    result.Uint64(static_cast<uint64_t>(skippedLines));
    Tools::WriteDataNotice(result);
    result.EndObject();
    return Base::Status::Ok();
}

extern const ToolSpec SPEC;
const ToolSpec SPEC = {
    "process_trace",
    "Trace system calls",
    "Trace the system calls of a running process for a short time with strace. The process is slowed down while it is traced. File contents and buffers are not returned.",
    "{\"type\":\"object\",\"additionalProperties\":false,\"required\":[\"processId\"],\"properties\":{\"processId\":{\"type\":\"integer\",\"description\":\"Running process ID to trace\",\"minimum\":1,\"maximum\":4194304},\"seconds\":{\"type\":\"integer\",\"description\":\"Trace duration in seconds\",\"minimum\":1,\"maximum\":30,\"default\":5},\"filter\":{\"type\":\"string\",\"description\":\"System call category filter\",\"enum\":[\"file\",\"network\",\"process\",\"signal\",\"desc\",\"memory\"]},\"maxCalls\":{\"type\":\"integer\",\"description\":\"Maximum number of calls to return\",\"minimum\":1,\"maximum\":500,\"default\":100}}}",
    RiskLevel::NEEDS_GRANT,
    IsAvailable,
    Handle,
};

}  // namespace Tools::ProcessTrace
