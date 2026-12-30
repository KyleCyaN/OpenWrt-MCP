// 调试会话：启动、列出、到期与停止由独立进程里运行的 gdbserver 组成的调试会话。
// SPDX-License-Identifier: GPL-3.0-only
#pragma once

#include "Base/Arena.h"
#include "Base/Array.h"
#include "Base/Status.h"
#include "Base/TextView.h"

#include <stdint.h>

namespace Platform {

// 启动调试服务的参数；arguments[0] 是 gdbserver 的绝对路径，以 nullptr 结尾；程序由调用者拼成，不经过 shell；
// 程序通过标准输入输出与调试器通信，自己不监听端口；连接到来之后才启动
struct DebugRequest {
    // 程序与参数，以空指针结尾
    const char* const* arguments;
    // 调试服务监听的端口
    uint16_t port;
    // 会话的存活秒数
    int lifetimeSeconds;
};

// 一个调试会话；expiresAtMs 是 CLOCK_MONOTONIC 的毫秒时刻
struct DebugSession {
    // 16 个十六进制字符的会话编号
    Base::TextView id;
    // 调试服务进程号
    int processId;
    // 调试服务监听的端口
    uint16_t port;
    // 会话到期的毫秒时刻
    int64_t expiresAtMs;
};

// 停止的结果：STOPPED 刚刚停止，ALREADY_ENDED 之前已经结束
enum class DebugStopResult { STOPPED, ALREADY_ENDED };

// 启动：在独立进程里运行，SSH 断开后继续，到期自动结束；最多同时 4 个，端口被占用时返回 UNAVAILABLE
[[nodiscard]] Base::Status StartDebugSession(Base::Arena& arena, const char* stateDirectory, const DebugRequest& request, int64_t deadlineMs, DebugSession& session);

// 启动一个在 expiresAtMs 到期的调试会话；StartDebugSession 按存活秒数算出到期时刻后调用它
[[nodiscard]] Base::Status StartDebugSessionUntil(Base::Arena& arena, const char* stateDirectory, const DebugRequest& request, int64_t expiresAtMs, int64_t deadlineMs, DebugSession& session);

// 列出还在运行的会话，并清除已经结束的记录
[[nodiscard]] Base::Status ListDebugSessions(Base::Arena& arena, const char* stateDirectory, Base::Array<DebugSession>& sessions);

// 停止；编号不存在返回 NOT_FOUND
[[nodiscard]] Base::Status StopDebugSession(const char* stateDirectory, Base::TextView id, int64_t deadlineMs, DebugStopResult& result);

}
