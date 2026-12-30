// 随机填充的单元测试。
// SPDX-License-Identifier: GPL-3.0-only

#include "Support/TestFramework.h"

#include "Base/Random.h"

#include <stdint.h>
#include <string.h>

using Base::FillRandom;

TEST_CASE(RandomFillsBuffer)
{
    uint8_t buffer[1000];
    memset(buffer, 0, sizeof(buffer));
    CHECK(FillRandom(buffer, sizeof(buffer)).IsOk());
    bool allZero = true;
    for (size_t index = 0; index < sizeof(buffer); ++index) {
        if (buffer[index] != 0) {
            allZero = false;
            break;
        }
    }
    CHECK(!allZero);
}

TEST_CASE(RandomTwoDrawsDiffer)
{
    uint8_t first[32];
    uint8_t second[32];
    CHECK(FillRandom(first, sizeof(first)).IsOk());
    CHECK(FillRandom(second, sizeof(second)).IsOk());
    CHECK(memcmp(first, second, sizeof(first)) != 0);
}

TEST_CASE(RandomZeroLength)
{
    CHECK(FillRandom(nullptr, 0).IsOk());
}
