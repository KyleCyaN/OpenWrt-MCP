// system_reboot 工具：延迟重启设备，首次调用仅返回一次性确认码。
// SPDX-License-Identifier: GPL-3.0-only

#include "Base/Arena.h"
#include "Base/Status.h"
#include "Base/TextBuffer.h"
#include "Base/TextView.h"
#include "Json/JsonValue.h"
#include "Json/JsonWriter.h"
#include "Policy/ConfirmCode.h"
#include "Policy/ToolGuard.h"
#include "System/Clock.h"
#include "System/DetachedProcess.h"
#include "System/ProcessRunner.h"
#include "System/StateFile.h"
#include "Platform/UbusClient.h"
#include "Tools/GuardSupport.h"
#include "Tools/Tool.h"
#include "Tools/ToolSupport.h"

#include <errno.h>
#include <stddef.h>
#include <stdint.h>
#include <stdio.h>
#include <string.h>
#include <sys/sysinfo.h>
#include <time.h>

namespace Tools::SystemReboot {

// 重启回调类型
using RebootFunction = bool (*)(void* context);

// 前向声明
Base::Status ScheduleReboot(ToolContext& context, const Json::JsonValue& arguments, RebootFunction reboot, void* rebootContext, Json::JsonWriter& result);

namespace {

// 参数范围与状态文件名常量
const int64_t MIN_DELAY_SECONDS = 5;
const int64_t MAX_DELAY_SECONDS = 300;
const int64_t DEFAULT_DELAY_SECONDS = 10;
const char* const UCI_PENDING_STATE = "uci-pending";
const char* const REBOOT_PENDING_STATE = "reboot-pending";
const int UBUS_REBOOT_TIMEOUT_MS = 5000;
const int64_t REBOOT_PROCESS_TIMEOUT_MS = 10000;
const size_t LOCAL_ARENA_CHUNK_BYTES = 4096;
const size_t LOCAL_ARENA_MAX_BYTES = 65536;
const size_t BOUND_TEXT_LIMIT = 256;
const size_t STATE_READ_LIMIT = 1024;
const size_t PROCESS_OUTPUT_LIMIT = 4096;
const size_t AUDIT_DETAIL_LIMIT = 128;

// 传递给独立进程的参数
struct DetachedRebootContext {
    int64_t delaySeconds;
    RebootFunction reboot;
    void* rebootContext;
    char stateDirectory[512];
};

// 默认重启实现：先尝试 ubus system reboot，失败时执行 /sbin/reboot
bool DefaultReboot(void* /*context*/)
{
    Base::Arena localArena(LOCAL_ARENA_CHUNK_BYTES, LOCAL_ARENA_MAX_BYTES);
    Base::TextBuffer reply(localArena, PROCESS_OUTPUT_LIMIT);
    Platform::UbusClient ubus;
    if (ubus.Connect().IsOk()) {
        if (ubus.Call("system", "reboot", nullptr, UBUS_REBOOT_TIMEOUT_MS, reply).IsOk()) {
            return true;
        }
    }

    const char* const rebootArgs[] = {"/sbin/reboot", nullptr};
    Base::TextBuffer standardOutput(localArena, PROCESS_OUTPUT_LIMIT);
    Base::TextBuffer standardError(localArena, PROCESS_OUTPUT_LIMIT);
    System::ProcessResult processResult;
    const int64_t deadlineMs = System::MonotonicMs() + REBOOT_PROCESS_TIMEOUT_MS;
    const Base::Status runStatus = System::RunProcess(rebootArgs, deadlineMs, standardOutput, standardError, processResult);
    return runStatus.IsOk() && processResult.exited && processResult.exitCode == 0;
}

// 检查 uci-pending 是否仍在等待确认（未过期）
bool IsConfigChangeWaiting(const char* stateDirectory)
{
    Base::Arena localArena(LOCAL_ARENA_CHUNK_BYTES, LOCAL_ARENA_MAX_BYTES);
    Base::TextBuffer content(localArena, STATE_READ_LIMIT);
    if (!System::ReadStateFile(stateDirectory, UCI_PENDING_STATE, content).IsOk()) {
        return false;
    }
    Json::JsonDocument document;
    if (!document.Parse(content.View()).IsOk()) {
        return false;
    }
    Json::JsonValue expiresVal;
    if (!document.Root().FindMember("expiresAtMs", expiresVal)) {
        return false;
    }
    int64_t expiresAtMs = 0;
    if (!expiresVal.GetInt64(expiresAtMs)) {
        return false;
    }
    return System::MonotonicMs() < expiresAtMs + 5000;
}

// 独立进程入口：按 CLOCK_MONOTONIC 绝对时间休眠 delaySeconds 后执行重启
int DetachedRebootMain(void* rawContext)
{
    const DetachedRebootContext* context = static_cast<const DetachedRebootContext*>(rawContext);
    struct timespec targetTime;
    if (clock_gettime(CLOCK_MONOTONIC, &targetTime) != 0) {
        (void)System::RemoveStateFile(context->stateDirectory, REBOOT_PENDING_STATE);
        return 1;
    }
    targetTime.tv_sec += static_cast<time_t>(context->delaySeconds);

    while (true) {
        const int sleepResult = clock_nanosleep(CLOCK_MONOTONIC, TIMER_ABSTIME, &targetTime, nullptr);
        if (sleepResult == 0) {
            break;
        }
        if (sleepResult != EINTR) {
            (void)System::RemoveStateFile(context->stateDirectory, REBOOT_PENDING_STATE);
            return 1;
        }
    }

    if (IsConfigChangeWaiting(context->stateDirectory)) {
        (void)System::RemoveStateFile(context->stateDirectory, REBOOT_PENDING_STATE);
        return 1;
    }

    if (context->reboot == nullptr || !context->reboot(context->rebootContext)) {
        (void)System::RemoveStateFile(context->stateDirectory, REBOOT_PENDING_STATE);
        return 1;
    }
    return 0;
}

// 读取设备运行秒数
int64_t ReadUptimeSeconds()
{
    struct sysinfo info;
    if (sysinfo(&info) != 0) {
        return 0;
    }
    return static_cast<int64_t>(info.uptime);
}

// 格式化预计重启的 UTC 时间
Base::Status FormatScheduledUtc(int64_t delaySeconds, char* output, size_t outputBytes)
{
    const time_t scheduledEpoch = time(nullptr) + static_cast<time_t>(delaySeconds);
    struct tm utcTime;
    if (gmtime_r(&scheduledEpoch, &utcTime) == nullptr) {
        return Base::Status::Fail(Base::StatusCode::INTERNAL, "failed to format scheduled time");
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
    if (written < 0 || static_cast<size_t>(written) >= outputBytes) {
        return Base::Status::Fail(Base::StatusCode::INTERNAL, "failed to format scheduled time");
    }
    return Base::Status::Ok();
}

// 检查状态文件是否存在
Base::Status CheckNoPendingState(Base::Arena& arena, const char* stateDirectory, const char* stateName, const char* busyMessage)
{
    Base::TextBuffer content(arena, STATE_READ_LIMIT);
    const Base::Status readStatus = System::ReadStateFile(stateDirectory, stateName, content);
    if (readStatus.IsOk()) {
        return Base::Status::Fail(Base::StatusCode::UNAVAILABLE, busyMessage);
    }
    if (readStatus.code == Base::StatusCode::NOT_FOUND) {
        return Base::Status::Ok();
    }
    return readStatus;
}

// 工具入口
Base::Status Handle(ToolContext& context, const Json::JsonValue& arguments, Json::JsonWriter& result)
{
    return ScheduleReboot(context, arguments, DefaultReboot, nullptr, result);
}

} // namespace

Base::Status ScheduleReboot(ToolContext& context, const Json::JsonValue& arguments, RebootFunction reboot, void* rebootContext, Json::JsonWriter& result)
{
    const char* const allowedNames[] = {"delaySeconds", "confirm_code"};
    const Tools::ToolArguments parser(context.arena, arguments);
    const Base::Status allowStatus = parser.AllowOnly(allowedNames, 2);
    if (!allowStatus.IsOk()) {
        return allowStatus;
    }

    int64_t delaySeconds = DEFAULT_DELAY_SECONDS;
    const Base::Status delayStatus = parser.ReadInt64("delaySeconds", MIN_DELAY_SECONDS, MAX_DELAY_SECONDS, delaySeconds);
    if (!delayStatus.IsOk()) {
        return delayStatus;
    }

    Base::TextView confirmCode = Base::TextView::FromCString("");
    const Base::Status codeStatus = parser.ReadText("confirm_code", Policy::CONFIRM_CODE_LENGTH, confirmCode);
    if (!codeStatus.IsOk()) {
        return codeStatus;
    }

    Policy::ToolGuard* guard = nullptr;
    const Base::Status guardStatus = Tools::RequireGuard(context, guard);
    if (!guardStatus.IsOk()) {
        return guardStatus;
    }

    Base::Arena localArena(LOCAL_ARENA_CHUNK_BYTES, LOCAL_ARENA_MAX_BYTES);
    const char* const stateDirectory = guard->StateDirectory();
    if (IsConfigChangeWaiting(stateDirectory)) {
        return Base::Status::Fail(Base::StatusCode::UNAVAILABLE, "a configuration change is waiting for confirmation");
    }
    const Base::Status rebootStateStatus = CheckNoPendingState(localArena, stateDirectory, REBOOT_PENDING_STATE, "a reboot is already scheduled");
    if (!rebootStateStatus.IsOk()) {
        return rebootStateStatus;
    }

    Base::TextBuffer boundBuffer(localArena, BOUND_TEXT_LIMIT);
    Json::JsonWriter boundWriter(boundBuffer);
    boundWriter.BeginObject();
    boundWriter.Key("delaySeconds");
    boundWriter.Int64(delaySeconds);
    boundWriter.EndObject();
    const Base::Status boundStatus = boundWriter.Finish();
    if (!boundStatus.IsOk()) {
        return boundStatus;
    }

    Tools::Confirmation confirmation;
    const Base::Status confirmStatus = Tools::CheckConfirmation(context, "system_reboot", boundBuffer.View(), confirmCode, confirmation);
    if (!confirmStatus.IsOk()) {
        return confirmStatus;
    }

    if (!confirmation.isConfirmed) {
        result.BeginObject();
        result.Key("delaySeconds");
        result.Int64(delaySeconds);
        result.Key("uptimeSeconds");
        result.Int64(ReadUptimeSeconds());
        result.Key("message");
        result.Text(Base::TextView::FromCString("The reboot is cancelled if a configuration change is waiting for confirmation at that time."));
        Tools::WriteConfirmationRequest(result, confirmation);
        Tools::WriteDataNotice(result);
        result.EndObject();
        return Base::Status::Ok();
    }

    char auditDetail[AUDIT_DETAIL_LIMIT];
    const int auditWritten = snprintf(auditDetail, sizeof(auditDetail), "reboot in %lld seconds", static_cast<long long>(delaySeconds));
    if (auditWritten < 0 || static_cast<size_t>(auditWritten) >= sizeof(auditDetail)) {
        return Base::Status::Fail(Base::StatusCode::INTERNAL, "failed to format audit detail");
    }
    Tools::RecordChange(context, "system_reboot", Base::TextView::FromCString(auditDetail));

    char scheduledAt[32];
    const Base::Status scheduledStatus = FormatScheduledUtc(delaySeconds, scheduledAt, sizeof(scheduledAt));
    if (!scheduledStatus.IsOk()) {
        return scheduledStatus;
    }

    const Base::Status createStateStatus = System::CreateStateFile(stateDirectory, REBOOT_PENDING_STATE, Base::TextView::FromCString(scheduledAt));
    if (!createStateStatus.IsOk()) {
        return createStateStatus;
    }

    DetachedRebootContext detachedContext;
    memset(&detachedContext, 0, sizeof(detachedContext));
    detachedContext.delaySeconds = delaySeconds;
    detachedContext.reboot = reboot != nullptr ? reboot : DefaultReboot;
    detachedContext.rebootContext = rebootContext;
    const int dirWritten = snprintf(detachedContext.stateDirectory, sizeof(detachedContext.stateDirectory), "%s", stateDirectory);
    if (dirWritten < 0 || static_cast<size_t>(dirWritten) >= sizeof(detachedContext.stateDirectory)) {
        (void)System::RemoveStateFile(stateDirectory, REBOOT_PENDING_STATE);
        return Base::Status::Fail(Base::StatusCode::INTERNAL, "state directory path is too long");
    }

    pid_t childPid = 0;
    const Base::Status detachStatus = System::StartDetached(DetachedRebootMain, &detachedContext, childPid);
    if (!detachStatus.IsOk()) {
        (void)System::RemoveStateFile(stateDirectory, REBOOT_PENDING_STATE);
        return detachStatus;
    }

    result.BeginObject();
    result.Key("applied");
    result.Bool(true);
    result.Key("delaySeconds");
    result.Int64(delaySeconds);
    result.Key("scheduledAt");
    result.Text(Base::TextView::FromCString(scheduledAt));
    Tools::WriteDataNotice(result);
    result.EndObject();
    return Base::Status::Ok();
}

extern const ToolSpec SPEC;
const ToolSpec SPEC = {
    "system_reboot",
    "Reboot the device",
    "Reboot the device after a delay. The first call only returns a one-time confirm code. Unconfirmed configuration changes and files in /tmp are lost.",
    "{\"type\":\"object\",\"additionalProperties\":false,\"properties\":{\"delaySeconds\":{\"type\":\"integer\",\"description\":\"Delay in seconds before rebooting\",\"minimum\":5,\"maximum\":300,\"default\":10},\"confirm_code\":{\"type\":\"string\",\"description\":\"One-time confirmation code from the preview step\",\"maxLength\":10}}}",
    RiskLevel::DANGEROUS,
    nullptr,
    Handle
};

}
