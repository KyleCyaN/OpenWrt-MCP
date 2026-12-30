// 时钟：提供单调递增的毫秒时刻。
// SPDX-License-Identifier: GPL-3.0-only

#include "System/Clock.h"

#include <stdint.h>
#include <time.h>

namespace System {

int64_t MonotonicMs()
{
    struct timespec now;
    if (clock_gettime(CLOCK_MONOTONIC, &now) != 0) {
        return 0;
    }
    // 先转成 int64_t 再乘 1000，避免 32 位运算溢出
    int64_t seconds = static_cast<int64_t>(now.tv_sec);
    int64_t nanoseconds = static_cast<int64_t>(now.tv_nsec);
    return seconds * 1000 + nanoseconds / 1000000;
}

}
