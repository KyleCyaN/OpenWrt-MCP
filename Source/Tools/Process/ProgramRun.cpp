// program_run 工具：在授权的 run_path 目录内安全执行程序，不经过 shell，限制参数与超时。
// SPDX-License-Identifier: GPL-3.0-only

#include "Base/Arena.h"
#include "Base/Status.h"
#include "Base/TextBuffer.h"
#include "Base/TextView.h"
#include "Json/JsonValue.h"
#include "Json/JsonWriter.h"
#include "Policy/Redactor.h"
#include "Policy/ToolGuard.h"
#include "System/Clock.h"
#include "System/ProcessRunner.h"
#include "Tools/GuardSupport.h"
#include "Tools/Tool.h"
#include "Tools/ToolSupport.h"

#include <limits.h>
#include <stddef.h>
#include <stdint.h>
#include <stdlib.h>
#include <sys/stat.h>
#include <unistd.h>

namespace {

const char* const TOOL_NAME = "program_run";
const char* const TOOL_TITLE = "Run a program";
const char* const TOOL_DESCRIPTION =
    "Run one program from a directory the user allowed with run_path. "
    "Arguments are passed as an array without a shell. "
    "The program runs as root and is killed at the timeout.";
const char* const TOOL_SCHEMA =
    "{\"type\":\"object\",\"additionalProperties\":false,"
    "\"required\":[\"program\"],"
    "\"properties\":{"
    "\"program\":{\"type\":\"string\",\"minLength\":2,\"maxLength\":4095,"
    "\"description\":\"Normalized absolute path to an executable under an allowed run_path.\"},"
    "\"arguments\":{\"type\":\"array\",\"maxItems\":64,"
    "\"items\":{\"type\":\"string\",\"maxLength\":4096},"
    "\"description\":\"Optional command-line arguments passed directly without a shell.\"},"
    "\"timeoutSeconds\":{\"type\":\"integer\",\"minimum\":1,\"maximum\":45,\"default\":10,"
    "\"description\":\"Execution timeout in seconds.\"}"
    "}}";

const char* const ALLOWED_ARGUMENTS[] = {"program", "arguments", "timeoutSeconds"};
const size_t ALLOWED_ARGUMENT_COUNT = sizeof(ALLOWED_ARGUMENTS) / sizeof(ALLOWED_ARGUMENTS[0]);

const char* const FORBIDDEN_BASENAMES[] = {
    "sh", "ash", "bash", "dash", "zsh", "busybox", "env", "xargs",
    "lua", "python", "python3", "perl", "ucode", "ssh", "dropbear", "dbclient"
};
const size_t FORBIDDEN_BASENAME_COUNT = sizeof(FORBIDDEN_BASENAMES) / sizeof(FORBIDDEN_BASENAMES[0]);

const size_t MAX_ARGUMENT_ITEMS = 64;
const size_t MAX_SINGLE_ARGUMENT_BYTES = 4096;
const size_t MAX_TOTAL_ARGUMENT_BYTES = 32768;
const size_t OUTPUT_BUFFER_BYTES = 65536;
const size_t LOCAL_ARENA_CHUNK_BYTES = 65536;
const size_t LOCAL_ARENA_MAX_BYTES = 8388608;
const int64_t DEFAULT_TIMEOUT_SECONDS = 10;
const int64_t MIN_TIMEOUT_SECONDS = 1;
const int64_t MAX_TIMEOUT_SECONDS = 45;
const int64_t DEADLINE_RESERVE_MS = 3000;

// 提取规范路径的最后一段文件名
Base::TextView BasenameView(Base::TextView normalizedPath)
{
    size_t lastSlash = 0;
    for (size_t index = 0; index < normalizedPath.length; ++index) {
        if (normalizedPath.data[index] == '/') {
            lastSlash = index;
        }
    }
    return normalizedPath.Slice(lastSlash + 1, normalizedPath.length - lastSlash - 1);
}

// 检查文件名是否是禁止的 shell 或解释器
bool IsForbiddenBasename(Base::TextView basename)
{
    for (size_t index = 0; index < FORBIDDEN_BASENAME_COUNT; ++index) {
        if (basename.Equals(Base::TextView::FromCString(FORBIDDEN_BASENAMES[index]))) {
            return true;
        }
    }
    return false;
}

// 检查文本是否包含 0 字节或非法 UTF-8 序列
bool IsValidUtf8WithoutNull(Base::TextView text)
{
    size_t index = 0;
    while (index < text.length) {
        const unsigned char byte0 = static_cast<unsigned char>(text.data[index]);
        if (byte0 == 0) {
            return false;
        }
        if (byte0 < 0x80) {
            ++index;
            continue;
        }
        size_t extraBytes = 0;
        uint32_t codePoint = 0;
        uint32_t minCodePoint = 0;
        if ((byte0 & 0xE0) == 0xC0) {
            extraBytes = 1;
            codePoint = byte0 & 0x1F;
            minCodePoint = 0x80;
        } else if ((byte0 & 0xF0) == 0xE0) {
            extraBytes = 2;
            codePoint = byte0 & 0x0F;
            minCodePoint = 0x800;
        } else if ((byte0 & 0xF8) == 0xF0) {
            extraBytes = 3;
            codePoint = byte0 & 0x07;
            minCodePoint = 0x10000;
        } else {
            return false;
        }
        if (index + extraBytes >= text.length) {
            return false;
        }
        for (size_t offset = 1; offset <= extraBytes; ++offset) {
            const unsigned char cont = static_cast<unsigned char>(text.data[index + offset]);
            if ((cont & 0xC0) != 0x80) {
                return false;
            }
            codePoint = (codePoint << 6) | (cont & 0x3F);
        }
        if (codePoint < minCodePoint || codePoint > 0x10FFFF || (codePoint >= 0xD800 && codePoint <= 0xDFFF)) {
            return false;
        }
        index += 1 + extraBytes;
    }
    return true;
}

// 截断末尾被缓冲切半的不完整 UTF-8 字符
Base::TextView TrimIncompleteTrailingUtf8(Base::TextView text)
{
    if (text.length == 0) {
        return text;
    }
    const size_t lookbackLimit = text.length < 3 ? text.length : 3;
    for (size_t offset = 1; offset <= lookbackLimit; ++offset) {
        const size_t pos = text.length - offset;
        const unsigned char byte0 = static_cast<unsigned char>(text.data[pos]);
        if ((byte0 & 0xC0) == 0x80) {
            continue;
        }
        size_t expectedBytes = 1;
        if ((byte0 & 0xE0) == 0xC0) {
            expectedBytes = 2;
        } else if ((byte0 & 0xF0) == 0xE0) {
            expectedBytes = 3;
        } else if ((byte0 & 0xF8) == 0xF0) {
            expectedBytes = 4;
        }
        if (expectedBytes > offset) {
            return text.Slice(0, pos);
        }
        return text;
    }
    return text;
}

// 脱敏并检查二进制输出
Base::TextView SanitizeOutput(Base::Arena& arena, Base::TextView rawOutput, bool isTruncated)
{
    const Base::TextView trimmed = isTruncated ? TrimIncompleteTrailingUtf8(rawOutput) : rawOutput;
    if (!IsValidUtf8WithoutNull(trimmed)) {
        return Base::TextView::FromCString("[binary output omitted]");
    }
    Base::TextView redacted = {nullptr, 0};
    if (!Policy::RedactText(arena, trimmed, redacted).IsOk()) {
        return Base::TextView::FromCString("***");
    }
    return redacted;
}

}  // namespace

namespace Tools::ProgramRun {

static Base::Status Handle(ToolContext& context, const Json::JsonValue& arguments, Json::JsonWriter& result)
{
    ToolArguments reader(context.arena, arguments);
    Base::Status status = reader.AllowOnly(ALLOWED_ARGUMENTS, ALLOWED_ARGUMENT_COUNT);
    if (!status.IsOk()) {
        return status;
    }

    Base::TextView programPath = {nullptr, 0};
    status = reader.ReadText("program", 4095, programPath);
    if (!status.IsOk()) {
        return status;
    }
    if (programPath.length == 0) {
        return Base::Status::Fail(Base::StatusCode::INVALID_ARGUMENT, "program: required");
    }

    int64_t timeoutSeconds = DEFAULT_TIMEOUT_SECONDS;
    status = reader.ReadInt64("timeoutSeconds", MIN_TIMEOUT_SECONDS, MAX_TIMEOUT_SECONDS, timeoutSeconds);
    if (!status.IsOk()) {
        return status;
    }

    Base::Arena localArena(LOCAL_ARENA_CHUNK_BYTES, LOCAL_ARENA_MAX_BYTES);
    const char* argv[MAX_ARGUMENT_ITEMS + 2];
    size_t argumentCount = 0;

    Json::JsonValue argsArray;
    if (arguments.FindMember("arguments", argsArray) && argsArray.Type() != Json::JsonType::NONE) {
        if (argsArray.Type() != Json::JsonType::ARRAY) {
            return Base::Status::Fail(Base::StatusCode::INVALID_ARGUMENT, "arguments: must be an array");
        }
        const size_t count = argsArray.ItemCount();
        if (count > MAX_ARGUMENT_ITEMS) {
            return Base::Status::Fail(Base::StatusCode::INVALID_ARGUMENT, "arguments: too many items");
        }
        size_t totalBytes = 0;
        for (size_t index = 0; index < count; ++index) {
            Json::JsonValue item;
            Base::TextView itemText = {nullptr, 0};
            if (!argsArray.ItemAt(index, item) || item.Type() != Json::JsonType::TEXT || !item.GetText(itemText)) {
                return Base::Status::Fail(Base::StatusCode::INVALID_ARGUMENT, "arguments: items must be strings");
            }
            if (itemText.length > MAX_SINGLE_ARGUMENT_BYTES) {
                return Base::Status::Fail(Base::StatusCode::INVALID_ARGUMENT, "arguments: item exceeds 4096 bytes");
            }
            for (size_t charIndex = 0; charIndex < itemText.length; ++charIndex) {
                if (itemText.data[charIndex] == '\0') {
                    return Base::Status::Fail(Base::StatusCode::INVALID_ARGUMENT, "arguments: item contains null byte");
                }
            }
            if (totalBytes > MAX_TOTAL_ARGUMENT_BYTES - itemText.length) {
                return Base::Status::Fail(Base::StatusCode::INVALID_ARGUMENT, "arguments: total length exceeds 32768 bytes");
            }
            totalBytes += itemText.length;
            const char* argCString = CopyCString(localArena, itemText);
            if (argCString == nullptr) {
                return Base::Status::Fail(Base::StatusCode::UNAVAILABLE, "out of memory");
            }
            argv[1 + argumentCount] = argCString;
            ++argumentCount;
        }
    }

    if (!Policy::IsNormalizedPath(programPath)) {
        return Base::Status::Fail(Base::StatusCode::INVALID_ARGUMENT, "program: must be a normalized absolute path");
    }

    Policy::ToolGuard* guard = nullptr;
    status = RequireGuard(context, guard);
    if (!status.IsOk()) {
        return status;
    }
    const Policy::ToolGrants& grants = guard->Grants();

    if (!Policy::IsUnderGrantedPath(grants.runPaths, programPath)) {
        return Base::Status::Fail(Base::StatusCode::PERMISSION_DENIED, "the program is not in a directory allowed by run_path");
    }

    const char* programCString = CopyCString(localArena, programPath);
    if (programCString == nullptr) {
        return Base::Status::Fail(Base::StatusCode::UNAVAILABLE, "out of memory");
    }

    char resolvedProgram[PATH_MAX];
    if (realpath(programCString, resolvedProgram) == nullptr ||
        !Base::TextView::FromCString(resolvedProgram).Equals(programPath)) {
        return Base::Status::Fail(Base::StatusCode::PERMISSION_DENIED, "symbolic links are not allowed");
    }

    struct stat programStat;
    if (lstat(programCString, &programStat) != 0 ||
        !S_ISREG(programStat.st_mode) ||
        (programStat.st_mode & (S_IXUSR | S_IXGRP | S_IXOTH)) == 0 ||
        (programStat.st_mode & (S_IWGRP | S_IWOTH)) != 0 ||
        (programStat.st_uid != 0 && programStat.st_uid != geteuid())) {
        return Base::Status::Fail(Base::StatusCode::PERMISSION_DENIED, "the program file is not safe to run");
    }

    if (Policy::IsImmutablePath(programPath)) {
        return Base::Status::Fail(Base::StatusCode::PERMISSION_DENIED, "the program file is not safe to run");
    }

    if (IsForbiddenBasename(BasenameView(programPath))) {
        return Base::Status::Fail(Base::StatusCode::PERMISSION_DENIED, "shells and interpreters cannot be run");
    }

    Base::TextBuffer auditBuffer(localArena, 4200);
    if (!auditBuffer.Append(Base::TextView::FromCString("run ")).IsOk() ||
        !auditBuffer.Append(programPath).IsOk() ||
        !auditBuffer.Append(Base::TextView::FromCString(" argc=")).IsOk() ||
        !auditBuffer.AppendUint64(argumentCount).IsOk()) {
        return Base::Status::Fail(Base::StatusCode::UNAVAILABLE, "out of memory");
    }
    RecordChange(context, TOOL_NAME, auditBuffer.View());

    argv[0] = programCString;
    argv[1 + argumentCount] = nullptr;

    const int64_t startMs = System::MonotonicMs();
    int64_t deadlineMs = startMs + timeoutSeconds * 1000;
    const int64_t contextCap = context.deadlineMs - DEADLINE_RESERVE_MS;
    if (contextCap < deadlineMs) {
        deadlineMs = contextCap;
    }
    if (deadlineMs <= startMs) {
        return Base::Status::Fail(Base::StatusCode::TIMED_OUT, "deadline reached");
    }

    Base::TextBuffer stdoutBuffer(localArena, OUTPUT_BUFFER_BYTES);
    Base::TextBuffer stderrBuffer(localArena, OUTPUT_BUFFER_BYTES);
    System::ProcessResult procResult = {false, 0, 0, false};
    status = System::RunProcess(argv, deadlineMs, stdoutBuffer, stderrBuffer, procResult);
    const int64_t elapsedMs = System::MonotonicMs() - startMs;

    if (!status.IsOk() && status.code != Base::StatusCode::TIMED_OUT) {
        return status;
    }
    if (status.code == Base::StatusCode::TIMED_OUT) {
        procResult.timedOut = true;
    }

    const Base::TextView safeStdout = SanitizeOutput(localArena, stdoutBuffer.View(), stdoutBuffer.IsTruncated());
    const Base::TextView safeStderr = SanitizeOutput(localArena, stderrBuffer.View(), stderrBuffer.IsTruncated());

    result.BeginObject();
    result.Key("program");
    result.Text(programPath);
    if (procResult.exited) {
        result.Key("exitCode");
        result.Int64(procResult.exitCode);
    } else if (procResult.signalNumber != 0) {
        result.Key("signal");
        result.Int64(procResult.signalNumber);
    }
    result.Key("timedOut");
    result.Bool(procResult.timedOut);
    result.Key("elapsedMs");
    result.Int64(elapsedMs < 0 ? 0 : elapsedMs);
    result.Key("stdout");
    result.Text(safeStdout);
    result.Key("stderr");
    result.Text(safeStderr);
    result.Key("stdoutTruncated");
    result.Bool(stdoutBuffer.IsTruncated());
    result.Key("stderrTruncated");
    result.Bool(stderrBuffer.IsTruncated());
    WriteDataNotice(result);
    result.EndObject();
    return Base::Status::Ok();
}

extern const ToolSpec SPEC;
const ToolSpec SPEC = {
    TOOL_NAME,
    TOOL_TITLE,
    TOOL_DESCRIPTION,
    TOOL_SCHEMA,
    RiskLevel::NEEDS_GRANT,
    nullptr,
    Handle
};

}  // namespace Tools::ProgramRun
