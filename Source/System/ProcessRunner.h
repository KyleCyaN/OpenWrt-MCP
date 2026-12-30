// 进程执行：不经过 shell 启动子进程，同时收集标准输出与标准错误。
// SPDX-License-Identifier: GPL-3.0-only
#pragma once

#include "Base/Status.h"
#include "Base/TextBuffer.h"

#include <stdint.h>

namespace System {

// 子进程的结束方式
struct ProcessResult {
    // 子进程是否正常退出
    bool exited;
    // 正常退出时的退出码
    int exitCode;
    // 被信号结束时为信号编号，否则为 0
    int signalNumber;
    // 是否因为超过期限被强制结束
    bool timedOut;
};

// 运行 arguments[0]，arguments 以空指针结尾且 arguments[0] 必须是绝对路径；
// deadlineMs 是 CLOCK_MONOTONIC 的毫秒时刻，超过期限时对进程组发送 SIGKILL 并返回 TIMED_OUT；
// 标准输出与标准错误分别追加到 standardOutput 和 standardError，缓冲写满后继续读取并丢弃，
// 由调用者用 IsTruncated 判断是否截断
[[nodiscard]] Base::Status RunProcess(const char* const* arguments, int64_t deadlineMs, Base::TextBuffer& standardOutput, Base::TextBuffer& standardError, ProcessResult& result);

}
