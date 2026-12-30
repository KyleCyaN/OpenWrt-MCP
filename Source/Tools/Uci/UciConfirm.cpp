// uci_confirm 工具：确认或立即回滚待确认的 UCI 配置改动。
// SPDX-License-Identifier: GPL-3.0-only

#include "Base/Status.h"
#include "Base/TextBuffer.h"
#include "Base/TextView.h"
#include "Json/JsonValue.h"
#include "Json/JsonWriter.h"
#include "Platform/UciRollback.h"
#include "Policy/ToolGuard.h"
#include "Tools/ConfigChange.h"
#include "Tools/GuardSupport.h"
#include "Tools/Tool.h"
#include "Tools/ToolSupport.h"

#include <stddef.h>

namespace Tools::UciConfirm {
Base::Status ConfirmUciChange(
    ToolContext& context,
    const Json::JsonValue& arguments,
    Platform::UbusCall ubusCall,
    void* ubusContext,
    Json::JsonWriter& result);
}

namespace {

using Base::Status;
using Base::StatusCode;
using Base::TextBuffer;
using Base::TextView;
using Json::JsonValue;
using Json::JsonWriter;
using Platform::UbusCall;
using Platform::UciChangeState;
using Platform::UciChangeStateName;
using Platform::UciRollback;
using Policy::ToolGuard;
using Tools::RecordChange;
using Tools::RequireGuard;
using Tools::RiskLevel;
using Tools::ToolArguments;
using Tools::ToolContext;
using Tools::ToolSpec;
using Tools::WriteDataNotice;

const char* const ALLOWED_ARGUMENTS[] = {"handle", "action"};
const char* const ACTION_CHOICES[] = {"confirm", "rollback"};
const size_t HANDLE_LENGTH = 16;
const size_t DETAIL_MAX_BYTES = 64;

bool IsLowerHex(TextView text)
{
    if (text.length != HANDLE_LENGTH) {
        return false;
    }
    for (size_t index = 0; index < text.length; ++index) {
        const char ch = text.data[index];
        const bool isDigit = (ch >= '0' && ch <= '9');
        const bool isLowerHexChar = (ch >= 'a' && ch <= 'f');
        if (!isDigit && !isLowerHexChar) {
            return false;
        }
    }
    return true;
}

const char* StateMessage(UciChangeState state)
{
    if (state == UciChangeState::CONFIRMED) {
        return "The change is permanent.";
    }
    if (state == UciChangeState::ROLLED_BACK) {
        return "The previous configuration was restored.";
    }
    return "The deadline passed; the device already restored the previous configuration.";
}

Status Handle(ToolContext& context, const JsonValue& arguments, JsonWriter& result)
{
    return Tools::UciConfirm::ConfirmUciChange(context, arguments, nullptr, nullptr, result);
}

}

namespace Tools::UciConfirm {

Status ConfirmUciChange(
    ToolContext& context,
    const JsonValue& arguments,
    UbusCall ubusCall,
    void* ubusContext,
    JsonWriter& result)
{
    const ToolArguments parser(context.arena, arguments);
    const Status allowStatus = parser.AllowOnly(ALLOWED_ARGUMENTS, sizeof(ALLOWED_ARGUMENTS) / sizeof(ALLOWED_ARGUMENTS[0]));
    if (!allowStatus.IsOk()) {
        return allowStatus;
    }

    TextView handle = {nullptr, 0};
    const Status handleStatus = parser.ReadText("handle", HANDLE_LENGTH, handle);
    if (!handleStatus.IsOk()) {
        return handleStatus;
    }
    if (handle.length == 0) {
        return Status::Fail(StatusCode::INVALID_ARGUMENT, "handle: required");
    }
    if (!IsLowerHex(handle)) {
        return Status::Fail(StatusCode::INVALID_ARGUMENT, "handle: invalid");
    }

    size_t actionIndex = 0;
    const Status actionStatus = parser.ReadChoice("action", ACTION_CHOICES, sizeof(ACTION_CHOICES) / sizeof(ACTION_CHOICES[0]), actionIndex);
    if (!actionStatus.IsOk()) {
        return actionStatus;
    }

    ToolGuard* guard = nullptr;
    const Status guardStatus = RequireGuard(context, guard);
    if (!guardStatus.IsOk()) {
        return guardStatus;
    }

    TextBuffer detailBuffer(context.arena, DETAIL_MAX_BYTES);
    const char* actionName = ACTION_CHOICES[actionIndex];
    if (!detailBuffer.Append(TextView::FromCString(actionName)).IsOk() ||
        !detailBuffer.Append(TextView::FromCString(" ")).IsOk() ||
        !detailBuffer.Append(handle).IsOk()) {
        return Status::Fail(StatusCode::INTERNAL, "failed to format audit detail");
    }
    RecordChange(context, "uci_confirm", detailBuffer.View());

    UciRollback rollback(guard->StateDirectory(), ubusCall, ubusContext);
    UciChangeState state = UciChangeState::EXPIRED;
    const Status callStatus = (actionIndex == 0)
        ? rollback.Confirm(handle, context.deadlineMs, state)
        : rollback.Rollback(handle, context.deadlineMs, state);
    if (!callStatus.IsOk()) {
        return callStatus;
    }

    result.BeginObject();
    result.Key("handle");
    result.Text(handle);
    result.Key("state");
    result.Text(TextView::FromCString(UciChangeStateName(state)));
    result.Key("message");
    result.Text(TextView::FromCString(StateMessage(state)));
    WriteDataNotice(result);
    result.EndObject();
    return result.Finish();
}

extern const ToolSpec SPEC;
const ToolSpec SPEC = {
    "uci_confirm",
    "Confirm or roll back a configuration change",
    "Confirm a pending configuration change made by this server, or roll it back immediately. Without confirmation the device rolls back automatically at the deadline.",
    "{\"type\":\"object\",\"additionalProperties\":false,\"required\":[\"handle\"],\"properties\":{\"handle\":{\"type\":\"string\",\"minLength\":16,\"maxLength\":16,\"description\":\"16-character hex handle returned by uci_apply.\"},\"action\":{\"type\":\"string\",\"enum\":[\"confirm\",\"rollback\"],\"default\":\"confirm\",\"description\":\"Whether to confirm or roll back the pending change.\"}}}",
    RiskLevel::RECOVERABLE,
    Tools::IsConfigChangeAvailable,
    Handle
};

}
