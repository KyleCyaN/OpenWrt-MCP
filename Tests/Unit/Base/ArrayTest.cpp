// 动态数组的单元测试。
// SPDX-License-Identifier: GPL-3.0-only

#include "Support/TestFramework.h"

#include "Base/Arena.h"
#include "Base/Array.h"
#include "Base/Status.h"
#include "Base/TextView.h"

#include <stdint.h>

using Base::Arena;
using Base::Array;
using Base::Status;
using Base::StatusCode;
using Base::TextView;

namespace {
// 默认内存池的块大小与总量上限
const size_t DEFAULT_CHUNK_BYTES = 1024;
const size_t DEFAULT_MAX_BYTES = 1048576;

// 测试用结构体元素
struct LabelEntry {
    TextView label;
    int value;
};
}

TEST_CASE(ArrayPushes)
{
    Arena arena(DEFAULT_CHUNK_BYTES, DEFAULT_MAX_BYTES);
    Array<int> items(arena);
    for (int index = 0; index < 1000; ++index) {
        CHECK(items.Push(index).IsOk());
    }
    CHECK_UINT(1000, items.Count());
    for (int index = 0; index < 1000; ++index) {
        CHECK_INT(index, items.At(static_cast<size_t>(index)));
    }
}

TEST_CASE(ArraySelfPush)
{
    Arena arena(DEFAULT_CHUNK_BYTES, DEFAULT_MAX_BYTES);
    Array<int> items(arena);
    for (int index = 0; index < 8; ++index) {
        CHECK(items.Push(index).IsOk());
    }
    CHECK(items.Push(items.At(0)).IsOk());
    CHECK_UINT(9, items.Count());
    CHECK_INT(0, items.At(8));
}

TEST_CASE(ArrayExhausted)
{
    Arena arena(256, 256);
    Array<int64_t> items(arena);
    int64_t index = 0;
    Status lastStatus = Status::Ok();
    for (; index < 100; ++index) {
        lastStatus = items.Push(index);
        if (!lastStatus.IsOk()) {
            break;
        }
    }
    CHECK(lastStatus.code == StatusCode::UNAVAILABLE);
    CHECK_UINT(16, items.Count());
    for (int64_t itemIndex = 0; itemIndex < 16; ++itemIndex) {
        CHECK_INT(itemIndex, items.At(static_cast<size_t>(itemIndex)));
    }
}

TEST_CASE(ArrayStruct)
{
    Arena arena(DEFAULT_CHUNK_BYTES, DEFAULT_MAX_BYTES);
    Array<LabelEntry> entries(arena);
    LabelEntry first;
    first.label = TextView::FromCString("alpha");
    first.value = 1;
    LabelEntry second;
    second.label = TextView::FromCString("beta");
    second.value = 2;
    CHECK(entries.Push(first).IsOk());
    CHECK(entries.Push(second).IsOk());
    CHECK_UINT(2, entries.Count());
    CHECK(entries.At(0).label.Equals(TextView::FromCString("alpha")));
    CHECK_INT(1, entries.At(0).value);
    CHECK(entries.At(1).label.Equals(TextView::FromCString("beta")));
    CHECK_INT(2, entries.At(1).value);
}
