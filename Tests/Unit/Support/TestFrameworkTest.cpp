// 测试框架自身的单元测试。
// SPDX-License-Identifier: GPL-3.0-only

#include "Support/TestFramework.h"

TEST_CASE(ConditionPasses)
{
    CHECK(1 + 1 == 2);
}

TEST_CASE(IntLimitsPass)
{
    CHECK_INT(INT64_MIN, INT64_MIN);
    CHECK_INT(INT64_MAX, INT64_MAX);
}

TEST_CASE(UintLimitPasses)
{
    CHECK_UINT(UINT64_MAX, UINT64_MAX);
}

TEST_CASE(TextPasses)
{
    CHECK_TEXT("abc", "abc");
}

TEST_CASE(NullTextPasses)
{
    CHECK_TEXT(nullptr, nullptr);
}
