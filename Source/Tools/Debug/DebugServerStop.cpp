// 停止 gdbserver 调试会话工具。
// SPDX-License-Identifier: GPL-3.0-only
#include "Base/Arena.h"
#include "Base/Status.h"
#include "Base/TextBuffer.h"
#include "Base/TextView.h"
#include "Json/JsonValue.h"
#include "Json/JsonWriter.h"
#include "Platform/DebugSession.h"
#include "Policy/ToolGuard.h"
#include "Tools/GuardSupport.h"
#include "Tools/Tool.h"
#include "Tools/ToolSupport.h"

namespace {

const char* const GDBSERVER_PATHS[] = {
    "/usr/bin/gdbserver",
    "/usr/sbin/gdbserver",
    "/bin/gdbserver",
    nullptr,
};

const char* const ALLOWED_ARGUMENTS[] = {
    "sessionId",
};

bool IsAvailable()
{
    return Tools::FindExecutable(GDBSERVER_PATHS) != nullptr;
}

bool IsValidSessionId(Base::TextView sessionId)
{
    if (sessionId.length < 1 || sessionId.length > 32) {
        return false;
    }
    for (size_t index = 0; index < sessionId.length; ++index) {
        char ch = sessionId.data[index];
        bool isLowerHex = (ch >= '0' && ch <= '9') || (ch >= 'a' && ch <= 'f');
        if (!isLowerHex) {
            return false;
        }
    }
    return true;
}

}  // namespace

namespace Tools::DebugServerStop {

static Base::Status Handle(ToolContext& context, const Json::JsonValue& arguments, Json::JsonWriter& result)
{
    Tools::ToolArguments parser(context.arena, arguments);
    Base::Status status = parser.AllowOnly(ALLOWED_ARGUMENTS, sizeof(ALLOWED_ARGUMENTS) / sizeof(ALLOWED_ARGUMENTS[0]));
    if (!status.IsOk()) {
        return status;
    }

    Base::TextView sessionId = {nullptr, 0};
    status = parser.ReadText("sessionId", 32, sessionId);
    if (!status.IsOk()) {
        return status;
    }
    if (sessionId.length == 0) {
        return Base::Status::Fail(Base::StatusCode::INVALID_ARGUMENT, "sessionId: required");
    }
    if (!IsValidSessionId(sessionId)) {
        return Base::Status::Fail(Base::StatusCode::INVALID_ARGUMENT, "sessionId: must be 1 to 32 lowercase hex characters");
    }

    Policy::ToolGuard* guard = nullptr;
    status = Tools::RequireGuard(context, guard);
    if (!status.IsOk()) {
        return status;
    }

    Base::Arena localArena(4096, 16384);
    Base::TextBuffer detailBuffer(localArena, 256);
    (void)detailBuffer.Append(Base::TextView::FromCString("stop debug session "));
    (void)detailBuffer.Append(sessionId);
    Tools::RecordChange(context, "debug_server_stop", detailBuffer.View());

    Platform::DebugStopResult stopResult = Platform::DebugStopResult::ALREADY_ENDED;
    status = Platform::StopDebugSession(guard->StateDirectory(), sessionId, context.deadlineMs, stopResult);
    if (!status.IsOk()) {
        return status;
    }

    const char* stateText = (stopResult == Platform::DebugStopResult::STOPPED) ? "stopped" : "already_ended";

    result.BeginObject();
    result.Key("sessionId");
    result.Text(sessionId);
    result.Key("state");
    result.Text(Base::TextView::FromCString(stateText));
    Tools::WriteDataNotice(result);
    result.EndObject();
    return Base::Status::Ok();
}

extern const ToolSpec SPEC;
const ToolSpec SPEC = {
    "debug_server_stop",
    "Stop a debug server",
    "Stop a running gdbserver debug session by session ID.",
    "{\"type\":\"object\",\"additionalProperties\":false,\"required\":[\"sessionId\"],\"properties\":{\"sessionId\":{\"type\":\"string\",\"description\":\"Debug session ID\"}}}",
    RiskLevel::RECOVERABLE,
    IsAvailable,
    Handle,
};

}  // namespace Tools::DebugServerStop
