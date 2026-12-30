// 改动类工具共用支持实现：确认码的生成与核对、确认请求的写入，以及改动内容的遮蔽与审计。
// SPDX-License-Identifier: GPL-3.0-only

#include "Tools/GuardSupport.h"

#include "Base/Arena.h"
#include "Policy/Redactor.h"
#include "Policy/ToolGuard.h"
#include "System/Clock.h"

#include <stddef.h>
#include <stdint.h>
#include <string.h>

namespace Tools {

namespace {
// 确认码有效期的秒数，与确认码的毫秒有效期一致
const int64_t CONFIRM_LIFETIME_MS = 300000;
const int64_t CONFIRM_EXPIRES_IN_SECONDS = CONFIRM_LIFETIME_MS / 1000;

// 一次调用能绑定的最大字节数，超过时拒绝
const size_t MAX_BOUND_TEXT_BYTES = 262144;

// 遮蔽改动内容用的临时内存池参数
const size_t REDACT_ARENA_CHUNK_BYTES = 4096;
const size_t REDACT_ARENA_MAX_BYTES = 1048576;

// 失败说明
const char* const NOT_ALLOWED_MESSAGE = "this tool is not allowed on this device";
const char* const TOO_MANY_CHANGES_MESSAGE = "too many changes in one call";

// 遮蔽失败时写入审计日志的替代文本
const char* const REDACT_FAILED_TEXT = "***";

// 确认请求里给 AI 的下一步说明
const char* const NEXT_STEP_TEXT =
    "Nothing was changed. Show this preview to the user. Only after the user agrees, call this tool again with exactly the same arguments plus confirm_code.";

// 结果成员的名称
const char* const APPLIED_KEY = "applied";
const char* const CONFIRM_CODE_KEY = "confirmCode";
const char* const CONFIRM_EXPIRES_KEY = "confirmExpiresInSeconds";
const char* const NEXT_STEP_KEY = "nextStep";

// 由常量文本构造视图
Base::TextView View(const char* text)
{
    return Base::TextView::FromCString(text);
}
}

Base::Status RequireGuard(const ToolContext& context, Policy::ToolGuard*& guard)
{
    guard = context.guard;
    if (guard == nullptr) {
        return Base::Status::Fail(Base::StatusCode::PERMISSION_DENIED, NOT_ALLOWED_MESSAGE);
    }
    return Base::Status::Ok();
}

Base::Status CheckConfirmation(const ToolContext& context, const char* toolName, Base::TextView boundText,
    Base::TextView code, Confirmation& confirmation)
{
    Policy::ToolGuard* guard = nullptr;
    Base::Status guardStatus = RequireGuard(context, guard);
    if (!guardStatus.IsOk()) {
        return guardStatus;
    }
    if (boundText.length > MAX_BOUND_TEXT_BYTES) {
        return Base::Status::Fail(Base::StatusCode::TOO_LARGE, TOO_MANY_CHANGES_MESSAGE);
    }
    confirmation.isConfirmed = false;
    memset(confirmation.code, 0, sizeof(confirmation.code));

    const int64_t nowMs = System::MonotonicMs();
    if (code.length == 0) {
        // 没有带确认码：生成一个新的确认码，工具只能返回预览
        Policy::ConfirmCodeStore store(guard->StateDirectory());
        Base::Status issueStatus = store.Issue(toolName, boundText, nowMs, confirmation.code);
        if (!issueStatus.IsOk()) {
            memset(confirmation.code, 0, sizeof(confirmation.code));
            return issueStatus;
        }
        confirmation.isConfirmed = false;
        return Base::Status::Ok();
    }

    // 带了确认码：核对后作废，内容一致才允许真正改动
    Policy::ConfirmCodeStore store(guard->StateDirectory());
    Base::Status consumeStatus = store.Consume(toolName, boundText, code, nowMs);
    if (!consumeStatus.IsOk()) {
        return consumeStatus;
    }
    confirmation.isConfirmed = true;
    return Base::Status::Ok();
}

void WriteConfirmationRequest(Json::JsonWriter& writer, const Confirmation& confirmation)
{
    writer.Key(APPLIED_KEY);
    writer.Bool(false);
    writer.Key(CONFIRM_CODE_KEY);
    writer.Text(View(confirmation.code));
    writer.Key(CONFIRM_EXPIRES_KEY);
    writer.Int64(CONFIRM_EXPIRES_IN_SECONDS);
    writer.Key(NEXT_STEP_KEY);
    writer.Text(View(NEXT_STEP_TEXT));
}

void RecordChange(const ToolContext& context, const char* toolName, Base::TextView detail)
{
    Policy::ToolGuard* guard = nullptr;
    Base::Status guardStatus = RequireGuard(context, guard);
    if (!guardStatus.IsOk()) {
        // 没有授权闸门时没有审计日志可写
        return;
    }
    Base::Arena arena(REDACT_ARENA_CHUNK_BYTES, REDACT_ARENA_MAX_BYTES);
    Base::TextView redacted;
    Base::Status redactStatus = Policy::RedactText(arena, detail, redacted);
    if (!redactStatus.IsOk()) {
        // 遮蔽失败时不能把原文写进日志
        guard->RecordDetail(toolName, context.clientName, View(REDACT_FAILED_TEXT));
        return;
    }
    guard->RecordDetail(toolName, context.clientName, redacted);
}

}
