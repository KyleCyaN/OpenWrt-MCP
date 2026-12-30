// port_exposure 工具：从监听端口和防火墙配置推断哪些端口可能从外网访问。
// SPDX-License-Identifier: GPL-3.0-only

#include "Tools/Tool.h"

#include "Base/Arena.h"
#include "Base/Array.h"
#include "Base/Status.h"
#include "Base/TextView.h"
#include "Json/JsonValue.h"
#include "Json/JsonWriter.h"
#include "Platform/ExposureReport.h"
#include "Platform/FirewallRules.h"
#include "Platform/UciStore.h"
#include "System/ProcFs.h"
#include "Tools/ToolSupport.h"

#include <stddef.h>
#include <stdint.h>

namespace Tools::PortExposure {

namespace {
// 只用于判断期限是否已到
const int DEADLINE_PROBE_MS = 1;

// 内存上限
const size_t ARENA_CHUNK_BYTES = 65536;
const size_t ARENA_MAX_BYTES = 8388608;

const char* const DEADLINE_REACHED_MESSAGE = "deadline reached";
const char* const OUT_OF_MEMORY_MESSAGE = "out of request memory";

Base::Status HandlePortExposure(ToolContext& context, const Json::JsonValue& arguments, Json::JsonWriter& result)
{
    const ToolArguments toolArguments(context.arena, arguments);
    const Base::Status status = toolArguments.AllowOnly(nullptr, 0);
    if (!status.IsOk()) {
        return status;
    }
    if (RemainingTimeoutMs(context.deadlineMs, DEADLINE_PROBE_MS) == 0) {
        return Base::Status::Fail(Base::StatusCode::TIMED_OUT, DEADLINE_REACHED_MESSAGE);
    }

    Base::Arena arena(ARENA_CHUNK_BYTES, ARENA_MAX_BYTES);
    Base::Array<System::ListeningSocket> listening(arena);
    const bool socketsRead = System::ListListeningSockets(arena, System::PROC_ROOT, listening).IsOk();
    Base::Array<Platform::ExposureSocket> sockets(arena);
    for (size_t index = 0; index < listening.Count(); ++index) {
        const System::ListeningSocket& source = listening.At(index);
        const Platform::ExposureSocket socket = {source.protocol, source.address, source.port};
        if (!sockets.Push(socket).IsOk()) {
            return Base::Status::Fail(Base::StatusCode::UNAVAILABLE, OUT_OF_MEMORY_MESSAGE);
        }
    }

    Platform::UciPackage firewall = {};
    const bool configRead = Platform::ReadUciPackage(arena, Platform::SYSTEM_UCI_DIRECTORIES, Base::TextView::FromCString("firewall"), false, firewall).IsOk();

    // 规则可能很大，单独用一个内存池
    Base::Arena rulesArena(ARENA_CHUNK_BYTES, ARENA_MAX_BYTES);
    Platform::FirewallRuleset ruleset(rulesArena);
    const bool rulesRead = Platform::HasFirewallProgram() && Platform::LoadFirewall(rulesArena, context.deadlineMs, ruleset).IsOk();

    // Count 为 0 时不能取 At(0)
    Platform::ExposureInputs inputs = {};
    inputs.sockets = sockets.Count() > 0 ? &sockets.At(0) : nullptr;
    inputs.socketCount = sockets.Count();
    inputs.socketsRead = socketsRead;
    inputs.firewall = configRead ? &firewall : nullptr;
    inputs.ruleset = rulesRead ? &ruleset : nullptr;

    result.BeginObject();
    Platform::WriteExposureReport(arena, inputs, result);
    WriteDataNotice(result);
    result.EndObject();
    return Base::Status::Ok();
}
}

extern const ToolSpec SPEC;
const ToolSpec SPEC = {
    "port_exposure",
    "Port exposure",
    "Infer which listening ports and port forwards may be reachable from the internet, based on listening sockets and the firewall. This is an inference from inside the device, not a test from outside; unknown does not mean safe.",
    "{\"type\":\"object\",\"additionalProperties\":false}",
    RiskLevel::READ_ONLY,
    nullptr,
    &HandlePortExposure,
};

}
