// 崩溃报告收集实现：解析内核日志中的崩溃行，以及列出 core/pstore 目录中的文件。
// SPDX-License-Identifier: GPL-3.0-only

#include "Platform/CrashReport.h"

#include "Base/TextBuffer.h"

#include <dirent.h>
#include <errno.h>
#include <limits.h>
#include <stdio.h>
#include <string.h>
#include <sys/stat.h>

namespace Platform {

namespace {

const size_t MAX_SUMMARY_BYTES = 1024;
const size_t MAX_OOPS_FOLLOW_LINES = 7;
const size_t PATH_BUFFER_BYTES = 1024;

// 复制视图内容到 arena，内存不足返回空视图
Base::TextView CopyTextToArena(Base::Arena& arena, Base::TextView source)
{
    if (source.length == 0) {
        return Base::TextView{"", 0};
    }
    char* copy = static_cast<char*>(arena.Allocate(source.length, 1));
    if (copy == nullptr) {
        return Base::TextView{nullptr, 0};
    }
    memcpy(copy, source.data, source.length);
    return Base::TextView{copy, source.length};
}

// 格式化 "signal N" 到 arena
Base::TextView FormatSignalName(Base::Arena& arena, uint64_t signalNumber)
{
    Base::TextBuffer buffer(arena, 32);
    if (!buffer.Append(Base::TextView::FromCString("signal ")).IsOk()) {
        return Base::TextView{nullptr, 0};
    }
    if (!buffer.AppendUint64(signalNumber).IsOk()) {
        return Base::TextView{nullptr, 0};
    }
    return buffer.View();
}

// 去掉行首的 "[  123.456]" 时间戳，并按 bootTimeSeconds 换算为 UNIX 时间
Base::TextView StripTimePrefix(Base::TextView line, int64_t bootTimeSeconds, int64_t& timeSeconds)
{
    timeSeconds = 0;
    Base::TextView trimmed = line.Trim();
    if (trimmed.length == 0 || trimmed.data[0] != '[') {
        return trimmed;
    }

    size_t closeBracket = 0;
    if (!trimmed.Find(Base::TextView::FromCString("]"), closeBracket)) {
        return trimmed;
    }

    Base::TextView inside = trimmed.Slice(1, closeBracket - 1).Trim();
    size_t dotPos = 0;
    Base::TextView secPart = inside;
    if (inside.Find(Base::TextView::FromCString("."), dotPos)) {
        secPart = inside.Slice(0, dotPos);
    }

    int64_t offsetSec = 0;
    if (bootTimeSeconds > 0 && secPart.ParseInt64(offsetSec) && offsetSec >= 0) {
        if (bootTimeSeconds <= INT64_MAX - offsetSec) {
            timeSeconds = bootTimeSeconds + offsetSec;
        }
    }

    return trimmed.Slice(closeBracket + 1, trimmed.length - (closeBracket + 1)).Trim();
}

// 从 "... NAME[PID]" 形式的前缀里提取程序名和 PID
void ParseProgramAndPid(Base::TextView prefix, Base::TextView& program, int& processId)
{
    program = Base::TextView{"", 0};
    processId = 0;
    Base::TextView clean = prefix.Trim();
    if (clean.length == 0 || clean.data[clean.length - 1] != ']') {
        return;
    }

    size_t openBracket = clean.length;
    for (size_t index = clean.length; index > 0; --index) {
        if (clean.data[index - 1] == '[') {
            openBracket = index - 1;
            break;
        }
    }
    if (openBracket >= clean.length) {
        return;
    }

    Base::TextView pidText = clean.Slice(openBracket + 1, clean.length - openBracket - 2);
    int64_t parsedPid = 0;
    if (!pidText.ParseInt64(parsedPid) || parsedPid < 0 || parsedPid > INT_MAX) {
        return;
    }
    processId = static_cast<int>(parsedPid);

    Base::TextView beforeBracket = clean.Slice(0, openBracket).Trim();
    size_t nameStart = 0;
    for (size_t index = beforeBracket.length; index > 0; --index) {
        const char ch = beforeBracket.data[index - 1];
        if (ch == ' ' || ch == '\t' || ch == ':') {
            nameStart = index;
            break;
        }
    }
    program = beforeBracket.Slice(nameStart, beforeBracket.length - nameStart);
}

// 判断是否包含任意一个 oops/panic 有效上下文关键字，且不含寄存器/代码/栈转储行
bool IsOopsContextLine(Base::TextView body)
{
    size_t pos = 0;
    if (body.Find(Base::TextView::FromCString("Code:"), pos) ||
        body.Find(Base::TextView::FromCString("Stack:"), pos)) {
        return false;
    }
    return body.Find(Base::TextView::FromCString("PC is at"), pos) ||
           body.Find(Base::TextView::FromCString("pc :"), pos) ||
           body.Find(Base::TextView::FromCString("epc"), pos) ||
           body.Find(Base::TextView::FromCString("RIP:"), pos) ||
           body.Find(Base::TextView::FromCString("Call Trace"), pos) ||
           body.Find(Base::TextView::FromCString("Modules linked in"), pos);
}

// 从 text 中取下一行（不含 \r\n），并推进 offset
bool NextLine(Base::TextView text, size_t& offset, Base::TextView& line)
{
    if (offset >= text.length) {
        return false;
    }
    size_t end = offset;
    while (end < text.length && text.data[end] != '\n') {
        ++end;
    }
    size_t lineLength = end - offset;
    if (lineLength > 0 && text.data[offset + lineLength - 1] == '\r') {
        --lineLength;
    }
    line = text.Slice(offset, lineLength);
    offset = (end < text.length) ? (end + 1) : end;
    return true;
}

// 解析 OpenWrt 四段式 core 文件名：<prog>.<time>.<pid>.<sig>.core
bool ParseOpenWrtCoreName(Base::Arena& arena, Base::TextView fileName, CrashRecord& record)
{
    const Base::TextView coreSuffix = Base::TextView::FromCString(".core");
    if (!fileName.EndsWith(coreSuffix) || fileName.length <= coreSuffix.length) {
        return false;
    }
    Base::TextView stem = fileName.Slice(0, fileName.length - coreSuffix.length);

    // 从右向左找三个点号，拆出 sig、pid、time、program
    size_t dotPositions[3] = {0, 0, 0};
    size_t foundDots = 0;
    for (size_t index = stem.length; index > 0 && foundDots < 3; --index) {
        if (stem.data[index - 1] == '.') {
            dotPositions[foundDots] = index - 1;
            ++foundDots;
        }
    }
    if (foundDots < 3) {
        return false;
    }

    const size_t dotSig = dotPositions[0];
    const size_t dotPid = dotPositions[1];
    const size_t dotTime = dotPositions[2];

    Base::TextView progPart = stem.Slice(0, dotTime);
    Base::TextView timePart = stem.Slice(dotTime + 1, dotPid - dotTime - 1);
    Base::TextView pidPart = stem.Slice(dotPid + 1, dotSig - dotPid - 1);
    Base::TextView sigPart = stem.Slice(dotSig + 1, stem.length - dotSig - 1);

    int64_t parsedTime = 0;
    int64_t parsedPid = 0;
    uint64_t parsedSig = 0;
    if (progPart.length == 0 ||
        !timePart.ParseInt64(parsedTime) || parsedTime < 0 ||
        !pidPart.ParseInt64(parsedPid) || parsedPid < 0 || parsedPid > INT_MAX ||
        !sigPart.ParseUint64(parsedSig)) {
        return false;
    }

    Base::TextView progCopy = CopyTextToArena(arena, progPart);
    Base::TextView sigCopy = FormatSignalName(arena, parsedSig);
    if (progCopy.data == nullptr || sigCopy.data == nullptr) {
        return false;
    }

    record.program = progCopy;
    record.timeSeconds = parsedTime;
    record.processId = static_cast<int>(parsedPid);
    record.signalName = sigCopy;
    return true;
}

bool IsCoreFileName(Base::TextView fileName)
{
    return fileName.Equals(Base::TextView::FromCString("core")) ||
           fileName.StartsWith(Base::TextView::FromCString("core.")) ||
           fileName.EndsWith(Base::TextView::FromCString(".core"));
}

}

Base::Status FindKernelCrashes(Base::Arena& arena, Base::TextView text, int64_t bootTimeSeconds, size_t maximumCount, Base::Array<CrashRecord>& records)
{
    size_t offset = 0;
    Base::TextView rawLine;
    while (records.Count() < maximumCount && NextLine(text, offset, rawLine)) {
        int64_t timeSeconds = 0;
        Base::TextView body = StripTimePrefix(rawLine, bootTimeSeconds, timeSeconds);
        if (body.length == 0) {
            continue;
        }

        size_t pos = 0;
        // 1. x86: NAME[PID]: segfault at ...
        if (body.Find(Base::TextView::FromCString(": segfault at"), pos)) {
            CrashRecord record = {};
            record.kind = "segfault";
            record.timeSeconds = timeSeconds;
            ParseProgramAndPid(body.Slice(0, pos), record.program, record.processId);
            record.program = CopyTextToArena(arena, record.program);
            record.signalName = Base::TextView::FromCString("SIGSEGV");
            record.summary = CopyTextToArena(arena, body.Slice(0, MAX_SUMMARY_BYTES));
            if (record.summary.data == nullptr) {
                return Base::Status::Fail(Base::StatusCode::UNAVAILABLE, "out of request memory");
            }
            const Base::Status pushStatus = records.Push(record);
            if (!pushStatus.IsOk()) {
                return pushStatus;
            }
            continue;
        }

        // 2. MIPS: do_page_fault(): sending SIGSEGV to NAME for invalid ...
        if (body.Find(Base::TextView::FromCString("do_page_fault(): sending SIGSEGV to "), pos)) {
            CrashRecord record = {};
            record.kind = "segfault";
            record.timeSeconds = timeSeconds;
            const size_t nameStart = pos + strlen("do_page_fault(): sending SIGSEGV to ");
            Base::TextView rest = body.Slice(nameStart, body.length - nameStart);
            size_t forPos = 0;
            if (rest.Find(Base::TextView::FromCString(" for invalid"), forPos)) {
                record.program = CopyTextToArena(arena, rest.Slice(0, forPos).Trim());
            }
            record.signalName = Base::TextView::FromCString("SIGSEGV");
            record.summary = CopyTextToArena(arena, body.Slice(0, MAX_SUMMARY_BYTES));
            if (record.summary.data == nullptr) {
                return Base::Status::Fail(Base::StatusCode::UNAVAILABLE, "out of request memory");
            }
            const Base::Status pushStatus = records.Push(record);
            if (!pushStatus.IsOk()) {
                return pushStatus;
            }
            continue;
        }

        // 3. ARM/ARM64: NAME[PID]: unhandled signal N ...
        if (body.Find(Base::TextView::FromCString(": unhandled signal "), pos)) {
            CrashRecord record = {};
            record.kind = "segfault";
            record.timeSeconds = timeSeconds;
            ParseProgramAndPid(body.Slice(0, pos), record.program, record.processId);
            record.program = CopyTextToArena(arena, record.program);

            const size_t sigStart = pos + strlen(": unhandled signal ");
            Base::TextView sigTail = body.Slice(sigStart, body.length - sigStart).Trim();
            size_t spacePos = 0;
            if (sigTail.Find(Base::TextView::FromCString(" "), spacePos)) {
                sigTail = sigTail.Slice(0, spacePos);
            }
            uint64_t sigNum = 0;
            if (sigTail.ParseUint64(sigNum)) {
                record.signalName = FormatSignalName(arena, sigNum);
            } else {
                record.signalName = Base::TextView::FromCString("SIGSEGV");
            }
            record.summary = CopyTextToArena(arena, body.Slice(0, MAX_SUMMARY_BYTES));
            if (record.summary.data == nullptr) {
                return Base::Status::Fail(Base::StatusCode::UNAVAILABLE, "out of request memory");
            }
            const Base::Status pushStatus = records.Push(record);
            if (!pushStatus.IsOk()) {
                return pushStatus;
            }
            continue;
        }

        // 4. ARM: NAME[PID]: unhandled page fault ...
        if (body.Find(Base::TextView::FromCString(": unhandled page fault"), pos)) {
            CrashRecord record = {};
            record.kind = "segfault";
            record.timeSeconds = timeSeconds;
            ParseProgramAndPid(body.Slice(0, pos), record.program, record.processId);
            record.program = CopyTextToArena(arena, record.program);
            record.signalName = Base::TextView::FromCString("SIGSEGV");
            record.summary = CopyTextToArena(arena, body.Slice(0, MAX_SUMMARY_BYTES));
            if (record.summary.data == nullptr) {
                return Base::Status::Fail(Base::StatusCode::UNAVAILABLE, "out of request memory");
            }
            const Base::Status pushStatus = records.Push(record);
            if (!pushStatus.IsOk()) {
                return pushStatus;
            }
            continue;
        }

        // 5. OOM: Out of memory: Kill ...
        if (body.Find(Base::TextView::FromCString("Out of memory: Kill"), pos)) {
            CrashRecord record = {};
            record.kind = "oom";
            record.timeSeconds = timeSeconds;
            size_t procPos = 0;
            if (body.Find(Base::TextView::FromCString("process "), procPos)) {
                const size_t pidStart = procPos + strlen("process ");
                Base::TextView pidRest = body.Slice(pidStart, body.length - pidStart);
                size_t openParen = 0;
                if (pidRest.Find(Base::TextView::FromCString(" ("), openParen)) {
                    int64_t parsedPid = 0;
                    if (pidRest.Slice(0, openParen).Trim().ParseInt64(parsedPid) && parsedPid >= 0 && parsedPid <= INT_MAX) {
                        record.processId = static_cast<int>(parsedPid);
                    }
                    Base::TextView afterParen = pidRest.Slice(openParen + 2, pidRest.length - openParen - 2);
                    size_t closeParen = 0;
                    if (afterParen.Find(Base::TextView::FromCString(")"), closeParen)) {
                        record.program = CopyTextToArena(arena, afterParen.Slice(0, closeParen));
                    }
                }
            }
            record.summary = CopyTextToArena(arena, body.Slice(0, MAX_SUMMARY_BYTES));
            if (record.summary.data == nullptr) {
                return Base::Status::Fail(Base::StatusCode::UNAVAILABLE, "out of request memory");
            }
            const Base::Status pushStatus = records.Push(record);
            if (!pushStatus.IsOk()) {
                return pushStatus;
            }
            continue;
        }

        // 6. Oops / Panic
        const bool isPanic = body.Find(Base::TextView::FromCString("Kernel panic"), pos);
        const bool isOops = !isPanic && (
            body.Find(Base::TextView::FromCString("Oops:"), pos) ||
            body.Find(Base::TextView::FromCString("Internal error:"), pos) ||
            body.Find(Base::TextView::FromCString("Unable to handle kernel"), pos) ||
            body.Find(Base::TextView::FromCString("BUG: "), pos));
        if (isPanic || isOops) {
            CrashRecord record = {};
            record.kind = isPanic ? "panic" : "oops";
            record.timeSeconds = timeSeconds;

            Base::TextBuffer summaryBuffer(arena, MAX_SUMMARY_BYTES);
            const Base::Status firstAppendStatus = summaryBuffer.Append(body.Slice(0, MAX_SUMMARY_BYTES));
            if (!firstAppendStatus.IsOk() && firstAppendStatus.code != Base::StatusCode::TOO_LARGE) {
                return firstAppendStatus;
            }

            for (size_t follow = 0; follow < MAX_OOPS_FOLLOW_LINES; ++follow) {
                Base::TextView nextRaw;
                if (!NextLine(text, offset, nextRaw)) {
                    break;
                }
                int64_t unusedTime = 0;
                Base::TextView nextBody = StripTimePrefix(nextRaw, 0, unusedTime);
                if (IsOopsContextLine(nextBody)) {
                    if (!summaryBuffer.Append(Base::TextView::FromCString("; ")).IsOk()) {
                        break;
                    }
                    if (!summaryBuffer.Append(nextBody).IsOk()) {
                        break;
                    }
                }
            }
            record.summary = summaryBuffer.View();
            const Base::Status pushStatus = records.Push(record);
            if (!pushStatus.IsOk()) {
                return pushStatus;
            }
        }
    }
    return Base::Status::Ok();
}

Base::Status ListCrashFiles(Base::Arena& arena, const char* directory, const char* kind, size_t maximumCount, Base::Array<CrashRecord>& records)
{
    if (directory == nullptr || directory[0] == '\0' || kind == nullptr || kind[0] == '\0') {
        return Base::Status::Fail(Base::StatusCode::INVALID_ARGUMENT, "directory and kind are required");
    }

    DIR* dirHandle = opendir(directory);
    if (dirHandle == nullptr) {
        if (errno == ENOENT || errno == ENOTDIR) {
            return Base::Status::Fail(Base::StatusCode::NOT_FOUND, "crash directory not found");
        }
        if (errno == EACCES || errno == EPERM) {
            return Base::Status::Fail(Base::StatusCode::PERMISSION_DENIED, "crash directory permission denied");
        }
        return Base::Status::Fail(Base::StatusCode::INTERNAL, "failed to open crash directory");
    }

    const bool isCore = strcmp(kind, "core") == 0;
    struct dirent* entry = nullptr;
    while (records.Count() < maximumCount && (entry = readdir(dirHandle)) != nullptr) {
        if (strcmp(entry->d_name, ".") == 0 || strcmp(entry->d_name, "..") == 0) {
            continue;
        }

        const Base::TextView fileName = Base::TextView::FromCString(entry->d_name);
        if (isCore && !IsCoreFileName(fileName)) {
            continue;
        }

        char fullPath[PATH_BUFFER_BYTES];
        const int written = snprintf(fullPath, sizeof(fullPath), "%s/%s", directory, entry->d_name);
        if (written < 0 || static_cast<size_t>(written) >= sizeof(fullPath)) {
            continue;
        }

        struct stat fileStat = {};
        if (lstat(fullPath, &fileStat) != 0 || !S_ISREG(fileStat.st_mode)) {
            continue;
        }

        CrashRecord record = {};
        record.kind = isCore ? "core" : "pstore";
        record.path = CopyTextToArena(arena, Base::TextView::FromCString(fullPath));
        if (record.path.data == nullptr) {
            closedir(dirHandle);
            return Base::Status::Fail(Base::StatusCode::UNAVAILABLE, "out of request memory");
        }
        record.sizeBytes = static_cast<uint64_t>(fileStat.st_size);

        if (!isCore || !ParseOpenWrtCoreName(arena, fileName, record)) {
            record.program = CopyTextToArena(arena, fileName);
            if (record.program.data == nullptr) {
                closedir(dirHandle);
                return Base::Status::Fail(Base::StatusCode::UNAVAILABLE, "out of request memory");
            }
            record.timeSeconds = static_cast<int64_t>(fileStat.st_mtime);
        }

        const Base::Status pushStatus = records.Push(record);
        if (!pushStatus.IsOk()) {
            closedir(dirHandle);
            return pushStatus;
        }
    }

    closedir(dirHandle);
    return Base::Status::Ok();
}

}
