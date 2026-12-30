// qos_status 工具：读取当前的 tc qdisc 和 QoS 软件包（sqm、qos、qosify、nft-qos、eqos）的配置。
// SPDX-License-Identifier: GPL-3.0-only

#include "Tools/Tool.h"

#include "Base/Arena.h"
#include "Base/Array.h"
#include "Base/Status.h"
#include "Base/TextBuffer.h"
#include "Base/TextView.h"
#include "Json/JsonValue.h"
#include "Json/JsonWriter.h"
#include "Platform/QosReport.h"
#include "Platform/UciStore.h"
#include "Policy/Redactor.h"
#include "System/Clock.h"
#include "System/ProcessRunner.h"
#include "Tools/ToolSupport.h"

#include <stddef.h>
#include <stdint.h>

namespace Tools::QosStatus {

namespace {
// 内存池与输出上限
const size_t CHUNK_BYTES = 65536;
const size_t ARENA_LIMIT = 8388608;
const size_t OUTPUT_LIMIT = 1048576;
const size_t ERROR_LIMIT = 4096;

// 写入结果的数量与文本上限
const size_t MAX_QDISCS = 128;
const size_t TEXT_BUDGET_BYTES = 120000;

// 单次运行 tc 的超时
const int TC_TIMEOUT_MS = 5000;

const char* const TC_PATHS[] = {"/sbin/tc", "/usr/sbin/tc", "/bin/tc", "/usr/bin/tc", nullptr};

const char* const DEADLINE_REACHED_MESSAGE = "deadline reached";
const char* const MASKED_TEXT = "***";

// 依次尝试的参数：JSON、带统计的文本、不带统计的文本（busybox 的 tc 可能不支持 -s 和 -j）
const size_t ATTEMPT_COUNT = 3;
const size_t ARGUMENT_SLOTS = 6;
const char* const ATTEMPT_OPTIONS[ATTEMPT_COUNT][ARGUMENT_SLOTS - 1] = {
    {"-s", "-j", "qdisc", "show", nullptr},
    {"-s", "qdisc", "show", nullptr, nullptr},
    {"qdisc", "show", nullptr, nullptr, nullptr},
};

Base::TextView View(const char* text)
{
    return Base::TextView::FromCString(text);
}

// 运行 tc 并解析；source 为 "json"、"text" 或 "unavailable"。只有期限用完时返回错误
Base::Status CollectQdiscs(Base::Arena& arena, int64_t deadlineMs, const char* tcPath, Base::Array<Platform::QdiscInfo>& qdiscs,
    const char*& source, bool& truncated)
{
    for (size_t attempt = 0; attempt < ATTEMPT_COUNT; ++attempt) {
        const int timeoutMs = Tools::RemainingTimeoutMs(deadlineMs, TC_TIMEOUT_MS);
        if (timeoutMs == 0) {
            return Base::Status::Fail(Base::StatusCode::TIMED_OUT, DEADLINE_REACHED_MESSAGE);
        }
        const char* arguments[ARGUMENT_SLOTS] = {tcPath};
        for (size_t index = 1; index < ARGUMENT_SLOTS; ++index) {
            arguments[index] = ATTEMPT_OPTIONS[attempt][index - 1];
        }
        Base::TextBuffer standardOutput(arena, OUTPUT_LIMIT);
        Base::TextBuffer standardError(arena, ERROR_LIMIT);
        System::ProcessResult processResult = {};
        const Base::Status status = System::RunProcess(arguments, System::MonotonicMs() + timeoutMs,
            standardOutput, standardError, processResult);
        if (!status.IsOk() || !processResult.exited || processResult.exitCode != 0) {
            continue;
        }
        // 不支持 -j 的 tc 会照常输出文本，所以 JSON 解析失败后仍按文本解析
        Base::Array<Platform::QdiscInfo> parsed(arena);
        if (Platform::ParseQdiscJson(arena, standardOutput.View(), parsed).IsOk()) {
            source = "json";
        } else {
            Base::Array<Platform::QdiscInfo> parsedText(arena);
            if (!Platform::ParseQdiscText(arena, standardOutput.View(), parsedText).IsOk()) {
                continue;
            }
            parsed = parsedText;
            source = "text";
        }
        qdiscs = parsed;
        truncated = truncated || standardOutput.IsTruncated();
        break;
    }
    return Base::Status::Ok();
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

void WriteQdisc(Base::Arena& arena, const Platform::QdiscInfo& qdisc, Json::JsonWriter& result, size_t& textBytes)
{
    result.BeginObject();
    WriteMember(arena, result, "device", qdisc.device, textBytes);
    WriteMember(arena, result, "kind", qdisc.kind, textBytes);
    WriteMember(arena, result, "handle", qdisc.handle, textBytes);
    WriteMember(arena, result, "parent", qdisc.parent, textBytes);
    result.Key("root");
    result.Bool(qdisc.isRoot);
    if (qdisc.hasStats) {
        result.Key("sentBytes");
        result.Uint64(qdisc.bytes);
        result.Key("sentPackets");
        result.Uint64(qdisc.packets);
        result.Key("drops");
        result.Uint64(qdisc.drops);
        result.Key("overlimits");
        result.Uint64(qdisc.overlimits);
        result.Key("requeues");
        result.Uint64(qdisc.requeues);
    }
    if (qdisc.hasBandwidthBytes) {
        result.Key("bandwidthBytesPerSecond");
        result.Uint64(qdisc.bandwidthBytesPerSecond);
    }
    WriteMember(arena, result, "bandwidth", qdisc.bandwidthText, textBytes);
    result.EndObject();
}

Base::Status HandleQosStatus(ToolContext& context, const Json::JsonValue& arguments, Json::JsonWriter& result)
{
    const Tools::ToolArguments toolArguments(context.arena, arguments);
    const Base::Status argumentStatus = toolArguments.AllowOnly(nullptr, 0);
    if (!argumentStatus.IsOk()) {
        return argumentStatus;
    }

    Base::Arena dataArena(CHUNK_BYTES, ARENA_LIMIT);
    Base::Array<Platform::QdiscInfo> qdiscs(dataArena);
    const char* source = "unavailable";
    bool truncated = false;
    const char* tcPath = Tools::FindExecutable(TC_PATHS);
    if (tcPath != nullptr) {
        const Base::Status status = CollectQdiscs(dataArena, context.deadlineMs, tcPath, qdiscs, source, truncated);
        if (!status.IsOk()) {
            return status;
        }
    }

    size_t textBytes = 0;
    result.BeginObject();
    result.Key("tcAvailable");
    result.Bool(tcPath != nullptr);
    result.Key("qdiscSource");
    result.Text(View(source));
    result.Key("qdiscs");
    result.BeginArray();
    for (size_t index = 0; index < qdiscs.Count(); ++index) {
        if (index >= MAX_QDISCS || textBytes >= TEXT_BUDGET_BYTES) {
            truncated = true;
            break;
        }
        WriteQdisc(dataArena, qdiscs.At(index), result, textBytes);
    }
    result.EndArray();
    result.Key("totalQdiscs");
    result.Uint64(qdiscs.Count());
    Platform::WriteQosConfigs(dataArena, Platform::SYSTEM_UCI_DIRECTORIES, result, textBytes, truncated);
    result.Key("truncated");
    result.Bool(truncated);
    Tools::WriteDataNotice(result);
    result.EndObject();
    return Base::Status::Ok();
}
}

extern const ToolSpec SPEC;
const ToolSpec SPEC = {
    "qos_status",
    "QoS status",
    "Read the active tc queueing disciplines with their counters and the settings of the QoS packages (sqm, qos, qosify, nft-qos, eqos): whether each is enabled and the rate limits per interface or client.",
    "{\"type\":\"object\",\"additionalProperties\":false,\"properties\":{}}",
    RiskLevel::READ_ONLY,
    nullptr,
    &HandleQosStatus,
};

}
