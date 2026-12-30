// traffic_stats 工具：读取 nlbwmon 记录的当前周期流量，按 IP、MAC 或协议汇总。
// SPDX-License-Identifier: GPL-3.0-only

#include "Tools/Tool.h"

#include "Base/Arena.h"
#include "Base/Array.h"
#include "Base/Status.h"
#include "Base/TextBuffer.h"
#include "Base/TextView.h"
#include "Json/JsonValue.h"
#include "Json/JsonWriter.h"
#include "Platform/TrafficReport.h"
#include "Platform/UciStore.h"
#include "Policy/Redactor.h"
#include "System/Clock.h"
#include "System/ProcessRunner.h"
#include "Tools/ToolSupport.h"

#include <stddef.h>
#include <stdint.h>

namespace Tools::TrafficStats {

namespace {
// 内存池与输出上限
const size_t CHUNK_BYTES = 65536;
const size_t ARENA_LIMIT = 8388608;
const size_t OUTPUT_LIMIT = 2097152;
const size_t ERROR_LIMIT = 4096;
const size_t LIST_LIMIT = 4096;

const int JSON_TIMEOUT_MS = 10000;
const int LIST_TIMEOUT_MS = 3000;

const int64_t DEFAULT_LIMIT = 50;
const int64_t MAX_LIMIT = 200;
const size_t TEXT_BUDGET_BYTES = 120000;

const char* const NLBW_PATHS[] = {"/usr/sbin/nlbw", "/usr/bin/nlbw", nullptr};

// 参数值和对应的 nlbw 分组列
const char* const GROUP_NAMES[] = {"ip", "mac", "protocol"};
const char* const GROUP_COLUMNS[] = {"ip", "mac", "layer7"};
const size_t GROUP_COUNT = sizeof(GROUP_NAMES) / sizeof(GROUP_NAMES[0]);

const char* const ARGUMENT_NAMES[] = {"groupBy", "limit"};

const char* const DEADLINE_REACHED_MESSAGE = "deadline reached";
const char* const NOT_INSTALLED_MESSAGE = "nlbw is not installed";
const char* const NLBW_FAILED_MESSAGE = "nlbw failed; check that the nlbwmon service is running";
const char* const OUTPUT_TOO_LARGE_MESSAGE = "nlbw output is too large";
const char* const MASKED_TEXT = "***";

Base::TextView View(const char* text)
{
    return Base::TextView::FromCString(text);
}

bool IsAvailable()
{
    return Tools::FindExecutable(NLBW_PATHS) != nullptr;
}

// 运行 nlbw 并要求正常退出
Base::Status RunNlbw(const char* const* arguments, int64_t deadlineMs, int maximumMs, Base::TextBuffer& standardOutput,
    Base::TextBuffer& standardError)
{
    const int timeoutMs = Tools::RemainingTimeoutMs(deadlineMs, maximumMs);
    if (timeoutMs == 0) {
        return Base::Status::Fail(Base::StatusCode::TIMED_OUT, DEADLINE_REACHED_MESSAGE);
    }
    System::ProcessResult processResult = {};
    const Base::Status status = System::RunProcess(arguments, System::MonotonicMs() + timeoutMs,
        standardOutput, standardError, processResult);
    if (!status.IsOk()) {
        return status;
    }
    if (!processResult.exited || processResult.exitCode != 0) {
        return Base::Status::Fail(Base::StatusCode::UNAVAILABLE, NLBW_FAILED_MESSAGE);
    }
    return Base::Status::Ok();
}

// 读取 nlbwmon 配置里的周期设置；没有时返回长度 0 的视图
Base::TextView ReadPeriodInterval(Base::Arena& arena)
{
    Platform::UciPackage package = {};
    if (!Platform::ReadUciPackage(arena, Platform::SYSTEM_UCI_DIRECTORIES, View("nlbwmon"), false, package).IsOk()) {
        return View("");
    }
    for (size_t index = 0; index < package.sectionCount; ++index) {
        if (package.sections[index].type.Equals(View("nlbwmon"))) {
            return Platform::FindUciValue(package.sections[index], "database_interval");
        }
    }
    return View("");
}

// 脱敏后写一个文本成员，空文本不写
void WriteMember(Base::Arena& arena, Json::JsonWriter& result, const char* name, Base::TextView value, size_t& textBytes)
{
    if (value.length == 0) {
        return;
    }
    Base::TextView safe;
    if (!Policy::RedactText(arena, value, safe).IsOk()) {
        safe = View(MASKED_TEXT);
    }
    result.Key(name);
    result.Text(safe);
    textBytes += safe.length;
}

void WriteRow(Base::Arena& arena, const Platform::TrafficRow& row, Json::JsonWriter& result, size_t& textBytes)
{
    result.BeginObject();
    // IP 和 MAC 由 nlbw 从二进制地址格式化，不需要脱敏
    if (row.ip.length > 0) {
        result.Key("ip");
        result.Text(row.ip);
        textBytes += row.ip.length;
    }
    if (row.mac.length > 0) {
        result.Key("mac");
        result.Text(row.mac);
        textBytes += row.mac.length;
    }
    WriteMember(arena, result, "protocol", row.protocol, textBytes);
    if (row.hasPort) {
        result.Key("port");
        result.Uint64(row.port);
    }
    WriteMember(arena, result, "application", row.application, textBytes);
    result.Key("connections");
    result.Uint64(row.connections);
    result.Key("downloadBytes");
    result.Uint64(row.downloadBytes);
    result.Key("downloadPackets");
    result.Uint64(row.downloadPackets);
    result.Key("uploadBytes");
    result.Uint64(row.uploadBytes);
    result.Key("uploadPackets");
    result.Uint64(row.uploadPackets);
    result.EndObject();
}

Base::Status HandleTrafficStats(ToolContext& context, const Json::JsonValue& arguments, Json::JsonWriter& result)
{
    const Tools::ToolArguments toolArguments(context.arena, arguments);
    Base::Status status = toolArguments.AllowOnly(ARGUMENT_NAMES, sizeof(ARGUMENT_NAMES) / sizeof(ARGUMENT_NAMES[0]));
    if (!status.IsOk()) {
        return status;
    }
    size_t group = 0;
    status = toolArguments.ReadChoice("groupBy", GROUP_NAMES, GROUP_COUNT, group);
    if (!status.IsOk()) {
        return status;
    }
    int64_t limit = DEFAULT_LIMIT;
    status = toolArguments.ReadInt64("limit", 1, MAX_LIMIT, limit);
    if (!status.IsOk()) {
        return status;
    }

    const char* nlbwPath = Tools::FindExecutable(NLBW_PATHS);
    if (nlbwPath == nullptr) {
        return Base::Status::Fail(Base::StatusCode::UNAVAILABLE, NOT_INSTALLED_MESSAGE);
    }

    Base::Arena outputArena(CHUNK_BYTES, ARENA_LIMIT);
    Base::TextBuffer standardOutput(outputArena, OUTPUT_LIMIT);
    Base::TextBuffer standardError(outputArena, ERROR_LIMIT);
    const char* const jsonArguments[] = {
        nlbwPath, "-c", "json", "-g", GROUP_COLUMNS[group], "-o", "-rx_bytes,-tx_bytes", nullptr};
    status = RunNlbw(jsonArguments, context.deadlineMs, JSON_TIMEOUT_MS, standardOutput, standardError);
    if (!status.IsOk()) {
        return status;
    }
    if (standardOutput.IsTruncated()) {
        return Base::Status::Fail(Base::StatusCode::TOO_LARGE, OUTPUT_TOO_LARGE_MESSAGE);
    }
    Base::Arena dataArena(CHUNK_BYTES, ARENA_LIMIT);
    Base::Array<Platform::TrafficRow> rows(dataArena);
    status = Platform::ParseTrafficJson(dataArena, standardOutput.View(), rows);
    if (!status.IsOk()) {
        return Base::Status::Fail(Base::StatusCode::UNAVAILABLE, status.message);
    }
    Platform::SortTrafficRows(rows);

    // 周期开始日期取不到时省略
    Base::TextBuffer listOutput(dataArena, LIST_LIMIT);
    Base::TextBuffer listError(dataArena, ERROR_LIMIT);
    const char* const listArguments[] = {nlbwPath, "-c", "list", nullptr};
    Base::TextView periodStart = View("");
    if (RunNlbw(listArguments, context.deadlineMs, LIST_TIMEOUT_MS, listOutput, listError).IsOk()) {
        periodStart = Platform::ParsePeriodStart(listOutput.View());
    }
    const Base::TextView periodInterval = ReadPeriodInterval(dataArena);

    size_t textBytes = 0;
    bool truncated = false;
    result.BeginObject();
    result.Key("groupBy");
    result.Text(View(GROUP_NAMES[group]));
    if (periodStart.length > 0) {
        result.Key("periodStart");
        result.Text(periodStart);
    }
    WriteMember(dataArena, result, "periodInterval", periodInterval, textBytes);
    result.Key("rows");
    result.BeginArray();
    for (size_t index = 0; index < rows.Count(); ++index) {
        if (index >= static_cast<size_t>(limit) || textBytes >= TEXT_BUDGET_BYTES) {
            truncated = true;
            break;
        }
        WriteRow(dataArena, rows.At(index), result, textBytes);
    }
    result.EndArray();
    result.Key("totalRows");
    result.Uint64(rows.Count());
    result.Key("truncated");
    result.Bool(truncated);
    Tools::WriteDataNotice(result);
    result.EndObject();
    return Base::Status::Ok();
}
}

extern const ToolSpec SPEC;
const ToolSpec SPEC = {
    "traffic_stats",
    "Traffic statistics",
    "Read the per-client or per-protocol traffic of the current accounting period recorded by nlbwmon: download and upload bytes, packets and connections, largest total first.",
    "{\"type\":\"object\",\"additionalProperties\":false,\"properties\":{\"groupBy\":{\"type\":\"string\",\"enum\":[\"ip\",\"mac\",\"protocol\"],\"default\":\"ip\",\"description\":\"What to group the traffic by.\"},\"limit\":{\"type\":\"integer\",\"minimum\":1,\"maximum\":200,\"default\":50,\"description\":\"Maximum number of rows to return.\"}}}",
    RiskLevel::READ_ONLY,
    &IsAvailable,
    &HandleTrafficStats,
};

}
