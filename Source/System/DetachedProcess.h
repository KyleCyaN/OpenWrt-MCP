// 独立进程：在独立会话里启动一个与当前进程和终端无关的后台进程。
// SPDX-License-Identifier: GPL-3.0-only
#pragma once

#include "Base/Status.h"

#include <sys/types.h>

namespace System {

// 在独立进程里执行的函数；context 是父进程内存的副本；返回值是进程的退出码
using DetachedTask = int (*)(void* context);

// 启动一个与当前会话无关的进程：两次 fork、setsid、标准输入输出接到 /dev/null、关闭其他所有描述符、恢复信号的默认处理。
// 当前进程结束、SSH 断开都不影响它。成功时 processId 是新进程的进程号
[[nodiscard]] Base::Status StartDetached(DetachedTask task, void* context, pid_t& processId);

}
