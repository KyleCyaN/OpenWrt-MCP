// 进程保护检查：判断能否对目标进程附加调试器或发送信号。
// SPDX-License-Identifier: GPL-3.0-only
#pragma once

#include "Base/Arena.h"
#include "Base/Status.h"

namespace Tools {

// 能不能对这个进程附加、发信号；不能时返回 PERMISSION_DENIED，不存在时返回 NOT_FOUND
[[nodiscard]] Base::Status CheckProcessTarget(Base::Arena& arena, const char* procRoot, int processId, int selfId);

}
