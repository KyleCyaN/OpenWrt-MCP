// 文本键映射的单元测试。
// SPDX-License-Identifier: GPL-3.0-only

#include "Support/TestFramework.h"

#include "Base/Arena.h"
#include "Base/Status.h"
#include "Base/TextMap.h"
#include "Base/TextView.h"

using Base::Arena;
using Base::TextMap;
using Base::TextView;

namespace {
// 默认内存池的块大小与总量上限
const size_t DEFAULT_CHUNK_BYTES = 1024;
const size_t DEFAULT_MAX_BYTES = 1048576;

// 由常量文本构造视图的简写
TextView View(const char* text)
{
    return TextView::FromCString(text);
}
}

TEST_CASE(MapSetFind)
{
    Arena arena(DEFAULT_CHUNK_BYTES, DEFAULT_MAX_BYTES);
    TextMap<int> map(arena);
    CHECK(map.Set(View("a"), 1).IsOk());
    CHECK(map.Set(View("b"), 2).IsOk());
    const int* found = map.Find(View("b"));
    CHECK(found != nullptr);
    if (found != nullptr) {
        CHECK_INT(2, *found);
    }
    CHECK(map.Find(View("c")) == nullptr);
}

TEST_CASE(MapReplace)
{
    Arena arena(DEFAULT_CHUNK_BYTES, DEFAULT_MAX_BYTES);
    TextMap<int> map(arena);
    CHECK(map.Set(View("a"), 1).IsOk());
    CHECK(map.Set(View("a"), 5).IsOk());
    CHECK_UINT(1, map.Count());
    const int* found = map.Find(View("a"));
    CHECK(found != nullptr);
    if (found != nullptr) {
        CHECK_INT(5, *found);
    }
}

TEST_CASE(MapEmptyKey)
{
    Arena arena(DEFAULT_CHUNK_BYTES, DEFAULT_MAX_BYTES);
    TextMap<int> map(arena);
    TextView emptyKey;
    emptyKey.data = nullptr;
    emptyKey.length = 0;
    CHECK(map.Set(emptyKey, 9).IsOk());
    const int* found = map.Find(View(""));
    CHECK(found != nullptr);
    if (found != nullptr) {
        CHECK_INT(9, *found);
    }
}
