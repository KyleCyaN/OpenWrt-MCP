// 时钟：提供单调递增的毫秒时刻。
// SPDX-License-Identifier: GPL-3.0-only
#pragma once

#include <stdint.h>

namespace System {

// 读取 CLOCK_MONOTONIC 并换算成毫秒
int64_t MonotonicMs();

}
