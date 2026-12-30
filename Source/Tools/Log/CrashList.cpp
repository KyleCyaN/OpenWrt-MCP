// crash_list 工具：收集内核崩溃日志、core 转储与 pstore 记录。
// SPDX-License-Identifier: GPL-3.0-only

#include "Tools/Tool.h"

#include "Base/Arena.h"
#include "Base/Array.h"
#include "Base/Status.h"
#include "Base/TextBuffer.h"
#include "Base/TextView.h"
#include "Json/JsonValue.h"
#include "Json/JsonWriter.h"
#include "Platform/CrashReport.h"
#include "Policy/Redactor.h"
#include "System/FileReader.h"
#include "System/ProcFs.h"
#include "System/ProcessRunner.h"
#include "Tools/ToolSupport.h"

#include <stddef.h>
#include <stdint.h>
#include <stdio.h>
#include <string.h>
#include <time.h>

namespace Tools::CrashList {

namespace {

const size_t DATA_CHUNK_BYTES = 65536;
const size_t DATA_MAX_BYTES = 8388608;
const size_t DMESG_LIMIT_BYTES = 1048576;
const size_t PSTORE_READ_LIMIT = 65536;
const size_t CORE_PATTERN_LIMIT = 1024;
const size_t MAX_COLLECT_PER_SOURCE = 200;
const size_t MAX_KERNEL_RECORDS = 2000;
const size_t MAX_ARRAY_TEXT_BYTES = 120000;
const int DMESG_TIMEOUT_MS = 5000;

const char* const ALLOWED_ARGS[] = {"sinceHours", "limit"};
const char* const DMESG_CANDIDATES[] = {"/bin/dmesg", "/usr/bin/dmesg", nullptr};
const char* const CORE_PATTERN_PATH = "/proc/sys/kernel/core_pattern";
const char* const TMP_DIR = "/tmp";
const char* const PSTORE_DIR = "/sys/fs/pstore";
const char* const REDACT_FALLBACK = "***";

// 脱敏文本，失败时返回 "***"
Base::TextView SafeRedact(Base::Arena& arena, Base::TextView input)
{
    if (input.length == 0) {
        return Base::TextView{"", 0};
    }
    Base::TextView redacted;
    if (!Policy::RedactText(arena, input, redacted).IsOk()) {
        return Base::TextView::FromCString(REDACT_FALLBACK);
    }
    return redacted;
}

// 格式化 UNIX 秒数为 UTC ISO-8601 文本
bool FormatUtcTime(int64_t timeSeconds, char* output, size_t outputBytes)
{
    if (timeSeconds <= 0) {
        return false;
    }
    time_t rawTime = static_cast<time_t>(timeSeconds);
    struct tm utcTime = {};
    if (gmtime_r(&rawTime, &utcTime) == nullptr) {
        return false;
    }
    const int written = snprintf(
        output,
        outputBytes,
        "%04d-%02d-%02dT%02d:%02d:%02dZ",
        utcTime.tm_year + 1900,
        utcTime.tm_mon + 1,
        utcTime.tm_mday,
        utcTime.tm_hour,
        utcTime.tm_min,
        utcTime.tm_sec);
    return written > 0 && static_cast<size_t>(written) < outputBytes;
}

// 比较两条崩溃记录的排序顺序：时间从新到旧，时间为 0 的排在最后
bool ComesBefore(const Platform::CrashRecord& left, const Platform::CrashRecord& right)
{
    if (left.timeSeconds == 0 && right.timeSeconds == 0) {
        return false;
    }
    if (left.timeSeconds == 0) {
        return false;
    }
    if (right.timeSeconds == 0) {
        return true;
    }
    return left.timeSeconds > right.timeSeconds;
}

// 简单插入排序：记录数最多几百条，且保持稳定
void SortCrashRecords(Base::Array<Platform::CrashRecord>& records)
{
    const size_t count = records.Count();
    for (size_t index = 1; index < count; ++index) {
        Platform::CrashRecord current = records.At(index);
        size_t pos = index;
        while (pos > 0 && ComesBefore(current, records.At(pos - 1))) {
            records.At(pos) = records.At(pos - 1);
            --pos;
        }
        records.At(pos) = current;
    }
}

Base::Status HandleCrashList(ToolContext& context, const Json::JsonValue& arguments, Json::JsonWriter& result)
{
    ToolArguments argReader(context.arena, arguments);
    Base::Status argStatus = argReader.AllowOnly(ALLOWED_ARGS, sizeof(ALLOWED_ARGS) / sizeof(ALLOWED_ARGS[0]));
    if (!argStatus.IsOk()) {
        return argStatus;
    }

    int64_t sinceHours = 0;
    argStatus = argReader.ReadInt64("sinceHours", 1, 8760, sinceHours);
    if (!argStatus.IsOk()) {
        return argStatus;
    }

    int64_t limit = 20;
    argStatus = argReader.ReadInt64("limit", 1, 100, limit);
    if (!argStatus.IsOk()) {
        return argStatus;
    }

    Base::Arena dataArena(DATA_CHUNK_BYTES, DATA_MAX_BYTES);
    Base::Array<Platform::CrashRecord> allCrashes(dataArena);
    Base::Array<const char*> sources(dataArena);
    Base::Array<const char*> unavailable(dataArena);

    // 1. /tmp 下的 core 文件
    if (Platform::ListCrashFiles(dataArena, TMP_DIR, "core", MAX_COLLECT_PER_SOURCE, allCrashes).IsOk()) {
        (void)sources.Push("tmp_core");
    } else {
        (void)unavailable.Push("tmp_core");
    }

    // 2. /proc/sys/kernel/core_pattern 指定的目录
    Base::TextBuffer corePatternBuffer(dataArena, CORE_PATTERN_LIMIT);
    Base::TextView corePattern = Base::TextView{"", 0};
    if (System::ReadFile(CORE_PATTERN_PATH, corePatternBuffer).IsOk()) {
        corePattern = corePatternBuffer.View().Trim();
        if (corePattern.length > 0 && corePattern.data[0] == '/') {
            size_t lastSlash = 0;
            for (size_t index = corePattern.length; index > 0; --index) {
                if (corePattern.data[index - 1] == '/') {
                    lastSlash = index - 1;
                    break;
                }
            }
            Base::TextView dirView = (lastSlash == 0) ? Base::TextView::FromCString("/") : corePattern.Slice(0, lastSlash);
            if (!dirView.Equals(Base::TextView::FromCString(TMP_DIR))) {
                const char* dirCString = Tools::CopyCString(dataArena, dirView);
                if (dirCString != nullptr &&
                    Platform::ListCrashFiles(dataArena, dirCString, "core", MAX_COLLECT_PER_SOURCE, allCrashes).IsOk()) {
                    (void)sources.Push("core_pattern");
                } else {
                    (void)unavailable.Push("core_pattern");
                }
            }
        }
    }

    // 3. /sys/fs/pstore 下的文件
    Base::Array<Platform::CrashRecord> pstoreFiles(dataArena);
    if (Platform::ListCrashFiles(dataArena, PSTORE_DIR, "pstore", MAX_COLLECT_PER_SOURCE, pstoreFiles).IsOk()) {
        (void)sources.Push("pstore");
        for (size_t index = 0; index < pstoreFiles.Count(); ++index) {
            Platform::CrashRecord record = pstoreFiles.At(index);
            const char* pathCString = Tools::CopyCString(dataArena, record.path);
            if (pathCString != nullptr) {
                Base::TextBuffer pstoreContent(dataArena, PSTORE_READ_LIMIT);
                const Base::Status readStatus = System::ReadFile(pathCString, pstoreContent);
                if (readStatus.IsOk() || readStatus.code == Base::StatusCode::TOO_LARGE) {
                    Base::Array<Platform::CrashRecord> parsed(dataArena);
                    if (Platform::FindKernelCrashes(dataArena, pstoreContent.View(), 0, 1, parsed).IsOk() && parsed.Count() > 0) {
                        record.summary = parsed.At(0).summary;
                    }
                }
            }
            (void)allCrashes.Push(record);
        }
    } else {
        (void)unavailable.Push("pstore");
    }

    // 4. dmesg 内核日志
    const char* dmesgPath = Tools::FindExecutable(DMESG_CANDIDATES);
    if (dmesgPath == nullptr) {
        (void)unavailable.Push("dmesg");
    } else {
        const int timeoutMs = Tools::RemainingTimeoutMs(context.deadlineMs, DMESG_TIMEOUT_MS);
        if (timeoutMs == 0) {
            return Base::Status::Fail(Base::StatusCode::TIMED_OUT, "deadline reached");
        }
        const char* const dmesgArgs[] = {dmesgPath, nullptr};
        Base::TextBuffer dmesgOut(dataArena, DMESG_LIMIT_BYTES);
        Base::TextBuffer dmesgErr(dataArena, 4096);
        System::ProcessResult procResult = {};
        const Base::Status runStatus = System::RunProcess(dmesgArgs, context.deadlineMs, dmesgOut, dmesgErr, procResult);
        if (runStatus.code == Base::StatusCode::TIMED_OUT) {
            return runStatus;
        }
        if (runStatus.IsOk() && procResult.exited && procResult.exitCode == 0) {
            int64_t bootTimeSeconds = 0;
            int64_t uptimeMs = 0;
            if (System::ReadUptimeMs(System::PROC_ROOT, uptimeMs).IsOk()) {
                const int64_t nowSeconds = static_cast<int64_t>(time(nullptr));
                const int64_t uptimeSeconds = uptimeMs / 1000;
                if (nowSeconds > uptimeSeconds) {
                    bootTimeSeconds = nowSeconds - uptimeSeconds;
                }
            }
            (void)Platform::FindKernelCrashes(dataArena, dmesgOut.View(), bootTimeSeconds, MAX_KERNEL_RECORDS, allCrashes);
            (void)sources.Push("dmesg");
        } else {
            (void)unavailable.Push("dmesg");
        }
    }

    // 过滤 since_hours（只过滤时间大于 0 的记录）
    Base::Array<Platform::CrashRecord> filtered(dataArena);
    int64_t cutoffSeconds = 0;
    if (sinceHours > 0) {
        const int64_t nowSeconds = static_cast<int64_t>(time(nullptr));
        const int64_t deltaSeconds = sinceHours * 3600;
        cutoffSeconds = (nowSeconds > deltaSeconds) ? (nowSeconds - deltaSeconds) : 0;
    }
    for (size_t index = 0; index < allCrashes.Count(); ++index) {
        const Platform::CrashRecord& record = allCrashes.At(index);
        if (sinceHours > 0 && record.timeSeconds > 0 && record.timeSeconds < cutoffSeconds) {
            continue;
        }
        (void)filtered.Push(record);
    }

    SortCrashRecords(filtered);

    // 写出 JSON 结果
    result.BeginObject();
    result.Key("crashes");
    result.BeginArray();
    bool truncated = false;
    size_t writtenCount = 0;
    size_t totalTextBytes = 0;
    const size_t maxLimit = static_cast<size_t>(limit);

    for (size_t index = 0; index < filtered.Count(); ++index) {
        if (writtenCount >= maxLimit || totalTextBytes >= MAX_ARRAY_TEXT_BYTES) {
            truncated = true;
            break;
        }

        const Platform::CrashRecord& record = filtered.At(index);
        Base::TextView program = SafeRedact(dataArena, record.program);
        Base::TextView signalName = SafeRedact(dataArena, record.signalName);
        Base::TextView path = SafeRedact(dataArena, record.path);
        Base::TextView summary = SafeRedact(dataArena, record.summary);

        const size_t entryTextBytes = program.length + signalName.length + path.length + summary.length;
        if (writtenCount > 0 && totalTextBytes + entryTextBytes > MAX_ARRAY_TEXT_BYTES) {
            truncated = true;
            break;
        }

        result.BeginObject();
        result.Key("kind");
        result.Text(Base::TextView::FromCString(record.kind != nullptr ? record.kind : ""));

        char timeBuffer[32];
        if (FormatUtcTime(record.timeSeconds, timeBuffer, sizeof(timeBuffer))) {
            result.Key("time");
            result.Text(Base::TextView::FromCString(timeBuffer));
        }

        result.Key("program");
        result.Text(program);
        result.Key("processId");
        result.Int64(static_cast<int64_t>(record.processId));
        result.Key("signal");
        result.Text(signalName);
        result.Key("path");
        result.Text(path);
        result.Key("sizeBytes");
        result.Uint64(record.sizeBytes);
        result.Key("summary");
        result.Text(summary);
        result.EndObject();

        ++writtenCount;
        totalTextBytes += entryTextBytes;
    }
    result.EndArray();

    result.Key("sources");
    result.BeginArray();
    for (size_t index = 0; index < sources.Count(); ++index) {
        result.Text(Base::TextView::FromCString(sources.At(index)));
    }
    result.EndArray();

    result.Key("unavailable");
    result.BeginArray();
    for (size_t index = 0; index < unavailable.Count(); ++index) {
        result.Text(Base::TextView::FromCString(unavailable.At(index)));
    }
    result.EndArray();

    result.Key("truncated");
    result.Bool(truncated);

    result.Key("corePattern");
    result.Text(SafeRedact(dataArena, corePattern));

    Tools::WriteDataNotice(result);
    result.EndObject();
    return Base::Status::Ok();
}

}

extern const ToolSpec SPEC;
const ToolSpec SPEC = {
    "crash_list",
    "List crashes",
    "List recent kernel crashes, OOM kills, core dumps, and pstore records.",
    "{\"type\":\"object\",\"additionalProperties\":false,\"properties\":{\"sinceHours\":{\"type\":\"integer\",\"description\":\"Only include crashes with known timestamps within the last N hours.\",\"minimum\":1,\"maximum\":8760},\"limit\":{\"type\":\"integer\",\"description\":\"Maximum number of crashes to return.\",\"minimum\":1,\"maximum\":100,\"default\":20}}}",
    RiskLevel::READ_ONLY,
    nullptr,
    HandleCrashList
};

}
