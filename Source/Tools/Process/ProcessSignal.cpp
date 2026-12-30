// process_signal 工具：向指定进程发送信号并等待其退出，拒绝系统关键进程与本服务自身。
// SPDX-License-Identifier: GPL-3.0-only

#include "Base/Arena.h"
#include "Base/Status.h"
#include "Base/TextBuffer.h"
#include "Base/TextView.h"
#include "Json/JsonValue.h"
#include "Json/JsonWriter.h"
#include "Policy/Redactor.h"
#include "Policy/ToolGuard.h"
#include "System/Clock.h"
#include "System/ProcFs.h"
#include "Tools/GuardSupport.h"
#include "Tools/ProcessGuard.h"
#include "Tools/Tool.h"
#include "Tools/ToolSupport.h"

#include <errno.h>
#include <signal.h>
#include <stddef.h>
#include <stdint.h>
#include <sys/syscall.h>
#include <sys/types.h>
#include <time.h>
#include <unistd.h>

namespace {

using Base::Arena;
using Base::Status;
using Base::StatusCode;
using Base::TextBuffer;
using Base::TextView;
using Json::JsonValue;
using Json::JsonWriter;
using Policy::RedactText;
using Policy::ToolGuard;
using System::MonotonicMs;
using System::PROC_ROOT;
using System::ProcessInfo;
using System::ReadProcess;
using Tools::CheckProcessTarget;
using Tools::RecordChange;
using Tools::RequireGuard;
using Tools::RiskLevel;
using Tools::ToolArguments;
using Tools::ToolContext;
using Tools::ToolSpec;
using Tools::WriteDataNotice;

// 局部内存池大小限制
const size_t LOCAL_CHUNK_BYTES = 65536;
const size_t LOCAL_MAX_BYTES = 8388608;

// 进程号、等待时间与轮询间隔限制
const int64_t MIN_PROCESS_ID = 1;
const int64_t MAX_PROCESS_ID = 4194304;
const int64_t MIN_WAIT_MS = 0;
const int64_t MAX_WAIT_MS = 10000;
const int64_t DEFAULT_WAIT_MS = 2000;
const int64_t POLL_INTERVAL_MS = 50;

// 审计日志文本上限
const size_t AUDIT_DETAIL_MAX_BYTES = 256;

// 允许的参数名列表
const char* const ALLOWED_ARGUMENTS[] = {"processId", "signal", "startTicks", "waitMs"};

// 允许的信号名称与对应的系统信号编号
const char* const SIGNAL_NAMES[] = {"TERM", "KILL", "INT", "HUP", "USR1", "USR2", "QUIT", "STOP", "CONT"};
const int SIGNAL_NUMBERS[] = {SIGTERM, SIGKILL, SIGINT, SIGHUP, SIGUSR1, SIGUSR2, SIGQUIT, SIGSTOP, SIGCONT};

// 休眠指定毫秒数，遇到 EINTR 时继续等待剩余时间
void SleepMs(int64_t durationMs)
{
    if (durationMs <= 0) {
        return;
    }
    struct timespec remaining = {};
    remaining.tv_sec = static_cast<time_t>(durationMs / 1000);
    remaining.tv_nsec = static_cast<long>((durationMs % 1000) * 1000000);
    while (nanosleep(&remaining, &remaining) == -1 && errno == EINTR) {
    }
}

// 关闭 pidfd（若有效）
void ClosePidFd(int& pidfd)
{
    if (pidfd >= 0) {
        close(pidfd);
        pidfd = -1;
    }
}

// 把发送信号失败的 errno 映射为 Status
Status MapSignalError(int errorNumber)
{
    if (errorNumber == ESRCH) {
        return Status::Fail(StatusCode::NOT_FOUND, "target process does not exist");
    }
    if (errorNumber == EPERM) {
        return Status::Fail(StatusCode::PERMISSION_DENIED, "permission denied to signal target process");
    }
    return Status::Fail(StatusCode::INTERNAL, "failed to send signal to target process");
}

// 构造审计记录文本
TextView BuildAuditDetail(Arena& arena, const char* signalName, int processId, TextView processName)
{
    TextBuffer buffer(arena, AUDIT_DETAIL_MAX_BYTES);
    if (!buffer.Append(TextView::FromCString("signal ")).IsOk() ||
        !buffer.Append(TextView::FromCString(signalName)).IsOk() ||
        !buffer.Append(TextView::FromCString(" pid=")).IsOk() ||
        !buffer.AppendInt64(static_cast<int64_t>(processId)).IsOk() ||
        !buffer.Append(TextView::FromCString(" name=")).IsOk() ||
        !buffer.Append(processName).IsOk()) {
        return TextView::FromCString("signal");
    }
    return buffer.View();
}

// 工具主处理函数
Status Handle(ToolContext& context, const JsonValue& arguments, JsonWriter& result)
{
    const ToolArguments parser(context.arena, arguments);
    const Status allowStatus = parser.AllowOnly(ALLOWED_ARGUMENTS, sizeof(ALLOWED_ARGUMENTS) / sizeof(ALLOWED_ARGUMENTS[0]));
    if (!allowStatus.IsOk()) {
        return allowStatus;
    }

    int64_t processIdValue = -1;
    const Status pidStatus = parser.ReadInt64("processId", MIN_PROCESS_ID, MAX_PROCESS_ID, processIdValue);
    if (!pidStatus.IsOk()) {
        return pidStatus;
    }
    if (processIdValue < MIN_PROCESS_ID) {
        return Status::Fail(StatusCode::INVALID_ARGUMENT, "processId: required");
    }

    size_t signalIndex = sizeof(SIGNAL_NAMES) / sizeof(SIGNAL_NAMES[0]);
    const Status signalStatus = parser.ReadChoice(
        "signal",
        SIGNAL_NAMES,
        sizeof(SIGNAL_NAMES) / sizeof(SIGNAL_NAMES[0]),
        signalIndex);
    if (!signalStatus.IsOk()) {
        return signalStatus;
    }
    if (signalIndex >= sizeof(SIGNAL_NAMES) / sizeof(SIGNAL_NAMES[0])) {
        return Status::Fail(StatusCode::INVALID_ARGUMENT, "signal: required");
    }

    int64_t expectedStartTicks = -1;
    const Status ticksStatus = parser.ReadInt64("startTicks", 0, INT64_MAX, expectedStartTicks);
    if (!ticksStatus.IsOk()) {
        return ticksStatus;
    }
    const bool hasStartTicks = expectedStartTicks >= 0;

    int64_t waitMs = DEFAULT_WAIT_MS;
    const Status waitStatus = parser.ReadInt64("waitMs", MIN_WAIT_MS, MAX_WAIT_MS, waitMs);
    if (!waitStatus.IsOk()) {
        return waitStatus;
    }

    ToolGuard* guard = nullptr;
    const Status guardStatus = RequireGuard(context, guard);
    if (!guardStatus.IsOk()) {
        return guardStatus;
    }

    const int targetPid = static_cast<int>(processIdValue);
    const int selfPid = static_cast<int>(getpid());

    Arena localArena(LOCAL_CHUNK_BYTES, LOCAL_MAX_BYTES);
    ProcessInfo initialProcess = {};
    const Status readStatus = ReadProcess(localArena, PROC_ROOT, targetPid, initialProcess);
    if (!readStatus.IsOk()) {
        return readStatus;
    }

    const Status targetStatus = CheckProcessTarget(localArena, PROC_ROOT, targetPid, selfPid);
    if (!targetStatus.IsOk()) {
        return targetStatus;
    }

    if (hasStartTicks && initialProcess.startTicks != static_cast<uint64_t>(expectedStartTicks)) {
        return Status::Fail(StatusCode::NOT_FOUND, "the process has changed");
    }

    int pidfd = -1;
#ifdef SYS_pidfd_open
    const long openedFd = syscall(SYS_pidfd_open, targetPid, 0);
    if (openedFd >= 0) {
        pidfd = static_cast<int>(openedFd);
    } else if (errno == ESRCH) {
        return MapSignalError(ESRCH);
    }
#endif

    ProcessInfo verifiedProcess = {};
    const Status verifyStatus = ReadProcess(localArena, PROC_ROOT, targetPid, verifiedProcess);
    if (!verifyStatus.IsOk()) {
        ClosePidFd(pidfd);
        return verifyStatus;
    }
    if (verifiedProcess.startTicks != initialProcess.startTicks) {
        ClosePidFd(pidfd);
        return Status::Fail(StatusCode::NOT_FOUND, "the process has changed");
    }

    const char* signalName = SIGNAL_NAMES[signalIndex];
    const int signalNumber = SIGNAL_NUMBERS[signalIndex];
    const TextView auditDetail = BuildAuditDetail(localArena, signalName, targetPid, initialProcess.name);
    RecordChange(context, "process_signal", auditDetail);

    int sendResult = -1;
    int sendErrno = 0;
    if (pidfd >= 0) {
#ifdef SYS_pidfd_send_signal
        sendResult = static_cast<int>(syscall(SYS_pidfd_send_signal, pidfd, signalNumber, nullptr, 0));
        if (sendResult != 0) {
            sendErrno = errno;
            if (sendErrno == ENOSYS || sendErrno == EPERM) {
                ClosePidFd(pidfd);
                ProcessInfo recheckProcess = {};
                const Status recheckStatus = ReadProcess(localArena, PROC_ROOT, targetPid, recheckProcess);
                if (!recheckStatus.IsOk()) {
                    return recheckStatus;
                }
                if (recheckProcess.startTicks != initialProcess.startTicks) {
                    return Status::Fail(StatusCode::NOT_FOUND, "the process has changed");
                }
                sendResult = kill(static_cast<pid_t>(targetPid), signalNumber);
                if (sendResult != 0) {
                    sendErrno = errno;
                }
            }
        }
#else
        sendResult = kill(static_cast<pid_t>(targetPid), signalNumber);
        if (sendResult != 0) {
            sendErrno = errno;
        }
#endif
    } else {
        sendResult = kill(static_cast<pid_t>(targetPid), signalNumber);
        if (sendResult != 0) {
            sendErrno = errno;
        }
    }
    ClosePidFd(pidfd);

    if (sendResult != 0) {
        return MapSignalError(sendErrno);
    }

    const int64_t waitStartMs = MonotonicMs();
    bool exited = false;
    int64_t elapsedMs = 0;

    for (;;) {
        Arena pollArena(LOCAL_CHUNK_BYTES, LOCAL_MAX_BYTES);
        ProcessInfo currentProcess = {};
        const Status pollStatus = ReadProcess(pollArena, PROC_ROOT, targetPid, currentProcess);
        if (!pollStatus.IsOk()) {
            exited = true;
            elapsedMs = MonotonicMs() - waitStartMs;
            break;
        }
        if (currentProcess.startTicks != initialProcess.startTicks || currentProcess.state == 'Z') {
            exited = true;
            elapsedMs = MonotonicMs() - waitStartMs;
            break;
        }

        elapsedMs = MonotonicMs() - waitStartMs;
        if (elapsedMs >= waitMs) {
            break;
        }

        const int64_t remainingWaitMs = waitMs - elapsedMs;
        const int64_t sleepStepMs = remainingWaitMs < POLL_INTERVAL_MS ? remainingWaitMs : POLL_INTERVAL_MS;
        SleepMs(sleepStepMs);
    }

    TextView safeName = TextView::FromCString("***");
    if (!RedactText(localArena, initialProcess.name, safeName).IsOk()) {
        safeName = TextView::FromCString("***");
    }

    result.BeginObject();
    result.Key("processId");
    result.Int64(static_cast<int64_t>(targetPid));
    result.Key("name");
    result.Text(safeName);
    result.Key("signal");
    result.Text(TextView::FromCString(signalName));
    result.Key("delivered");
    result.Bool(true);
    result.Key("exited");
    result.Bool(exited);
    result.Key("elapsedMs");
    result.Int64(elapsedMs < 0 ? 0 : elapsedMs);
    WriteDataNotice(result);
    result.EndObject();
    return Status::Ok();
}

} // namespace

namespace Tools::ProcessSignal {

extern const ToolSpec SPEC;
const ToolSpec SPEC = {
    "process_signal",
    "Send a signal to a process",
    "Send a signal to one process and report whether it exited. PID 1, SSH sessions, core system daemons and this server are refused.",
    "{\"type\":\"object\",\"additionalProperties\":false,\"required\":[\"processId\",\"signal\"],\"properties\":{\"processId\":{\"type\":\"integer\",\"description\":\"Target process ID\",\"minimum\":1,\"maximum\":4194304},\"signal\":{\"type\":\"string\",\"description\":\"Signal name to send\",\"enum\":[\"TERM\",\"KILL\",\"INT\",\"HUP\",\"USR1\",\"USR2\",\"QUIT\",\"STOP\",\"CONT\"]},\"startTicks\":{\"type\":\"integer\",\"description\":\"Optional process start ticks from process_list\",\"minimum\":0},\"waitMs\":{\"type\":\"integer\",\"description\":\"Milliseconds to wait for process exit\",\"minimum\":0,\"maximum\":10000,\"default\":2000}}}",
    RiskLevel::NEEDS_GRANT,
    nullptr,
    Handle
};

} // namespace Tools::ProcessSignal
