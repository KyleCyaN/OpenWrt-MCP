// 改动类工具共用的授权支持：取得授权闸门、核对一次性确认码、写确认请求与改动审计。
// SPDX-License-Identifier: GPL-3.0-only
#pragma once

#include "Base/Status.h"
#include "Base/TextView.h"
#include "Json/JsonWriter.h"
#include "Policy/ConfirmCode.h"
#include "Tools/Tool.h"

namespace Policy {
// 改动类工具使用的授权闸门，定义在 Policy/ToolGuard.h
class ToolGuard;
}

namespace Tools {

// 确认的结果：isConfirmed 为 false 时工具只能返回预览
struct Confirmation { bool isConfirmed; char code[Policy::CONFIRM_CODE_LENGTH + 1]; };

// 取得 guard；context.guard 为空时返回 PERMISSION_DENIED "this tool is not allowed on this device"
[[nodiscard]] Base::Status RequireGuard(const ToolContext& context, Policy::ToolGuard*& guard);

// 高危工具调用：code 长度为 0 时生成确认码，isConfirmed 为 false；否则核对并作废确认码，成功时 isConfirmed 为 true。
// boundText 是全部参数和当前状态的规范文本，参数或状态变化后旧的确认码无效
[[nodiscard]] Base::Status CheckConfirmation(const ToolContext& context, const char* toolName, Base::TextView boundText, Base::TextView code, Confirmation& confirmation);

// 在结果对象里写入 "applied":false、confirmCode、confirmExpiresInSeconds 和 nextStep
void WriteConfirmationRequest(Json::JsonWriter& writer, const Confirmation& confirmation);

// 遮蔽 detail 后写入审计日志；在真正改动之前调用
void RecordChange(const ToolContext& context, const char* toolName, Base::TextView detail);

}
