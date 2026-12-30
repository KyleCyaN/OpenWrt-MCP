// 故意失败的测试，用来证明失败能被发现。
// SPDX-License-Identifier: GPL-3.0-only

#include "Support/TestFramework.h"

TEST_CASE(AlwaysFails)
{
    CHECK_INT(1, 2);
}
