// 时钟的单元测试：核对单调不减小与经过时间。
// SPDX-License-Identifier: GPL-3.0-only
#include "System/Clock.h"

#include "Support/TestFramework.h"

#include <stdint.h>
#include <unistd.h>

TEST_CASE(ClockMonotonicNoDecrease)
{
    int64_t first = System::MonotonicMs();
    int64_t second = System::MonotonicMs();
    CHECK(first >= 0);
    CHECK(second >= first);
}

TEST_CASE(ClockMonotonicElapsed)
{
    int64_t start = System::MonotonicMs();
    usleep(20000);
    int64_t end = System::MonotonicMs();
    CHECK(end - start >= 15);
}
