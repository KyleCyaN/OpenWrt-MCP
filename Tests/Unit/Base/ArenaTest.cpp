// 内存池的单元测试。
// SPDX-License-Identifier: GPL-3.0-only

#include "Support/TestFramework.h"

#include "Base/Arena.h"

#include <stdint.h>
#include <string.h>

using Base::Arena;

TEST_CASE(ArenaAligns)
{
    Arena arena(64, 1024);
    CHECK(arena.Allocate(1, 1) != nullptr);
    const size_t alignments[5] = {2, 4, 8, 16, 32};
    for (int index = 0; index < 5; ++index) {
        size_t alignment = alignments[index];
        void* memory = arena.Allocate(1, alignment);
        CHECK(memory != nullptr);
        CHECK(reinterpret_cast<uintptr_t>(memory) % alignment == 0);
    }
}

TEST_CASE(ArenaZeroSize)
{
    Arena arena(64, 1024);
    void* first = arena.Allocate(0, 1);
    void* second = arena.Allocate(0, 1);
    CHECK(first != nullptr);
    CHECK(second != nullptr);
    CHECK(first != second);
}

TEST_CASE(ArenaBadAlignment)
{
    Arena arena(64, 1024);
    CHECK(arena.Allocate(8, 0) == nullptr);
    CHECK(!arena.IsExhausted());
    CHECK(arena.Allocate(8, 3) == nullptr);
    CHECK(!arena.IsExhausted());
}

TEST_CASE(ArenaKeepsOldData)
{
    Arena arena(64, 4096);
    uint8_t* blocks[20];
    for (int index = 0; index < 20; ++index) {
        blocks[index] = static_cast<uint8_t*>(arena.Allocate(16, 1));
        CHECK(blocks[index] != nullptr);
        memset(blocks[index], index, 16);
    }
    for (int index = 0; index < 20; ++index) {
        for (int byteIndex = 0; byteIndex < 16; ++byteIndex) {
            CHECK_INT(index, blocks[index][byteIndex]);
        }
    }
    CHECK_UINT(320, arena.UsedBytes());
}

TEST_CASE(ArenaLargeBlock)
{
    Arena arena(64, 4096);
    CHECK(arena.Allocate(1000, 8) != nullptr);
    CHECK(arena.Allocate(8, 8) != nullptr);
    // 已有普通块时再申请大块，之后普通块仍可继续使用
    CHECK(arena.Allocate(1000, 8) != nullptr);
    CHECK(arena.Allocate(8, 8) != nullptr);
    CHECK(!arena.IsExhausted());
}

TEST_CASE(ArenaLimit)
{
    Arena arena(64, 128);
    CHECK(arena.Allocate(200, 1) == nullptr);
    CHECK(arena.IsExhausted());
    CHECK(arena.Allocate(8, 1) != nullptr);
    arena.Reset();
    CHECK(!arena.IsExhausted());
    CHECK_UINT(0, arena.UsedBytes());
}

TEST_CASE(ArenaOverflow)
{
    Arena arena(64, 1024);
    CHECK(arena.Allocate(SIZE_MAX, 16) == nullptr);
}

TEST_CASE(ArenaReuse)
{
    Arena arena(64, 64);
    for (int index = 0; index < 1000; ++index) {
        CHECK(arena.Allocate(64, 1) != nullptr);
        arena.Reset();
    }
}
