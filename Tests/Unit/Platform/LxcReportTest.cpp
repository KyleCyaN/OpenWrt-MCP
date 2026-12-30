// LxcReport 单元测试：解析 ubus lxc list 回复。
// SPDX-License-Identifier: GPL-3.0-only

#include "Support/TestFramework.h"

#include "Base/Arena.h"
#include "Base/Array.h"
#include "Base/Status.h"
#include "Base/TextView.h"
#include "Platform/LxcReport.h"

#include <stddef.h>

using Base::Arena;
using Base::Array;
using Base::Status;
using Base::StatusCode;
using Base::TextView;
using Platform::LxcContainer;
using Platform::ParseLxcList;

namespace {

const size_t TEST_CHUNK_BYTES = 4096;
const size_t TEST_MAX_BYTES = 65536;

TextView View(const char* text)
{
    return TextView::FromCString(text);
}

}

TEST_CASE(LxcReportParsesTwoContainersSorted)
{
    Arena arena(TEST_CHUNK_BYTES, TEST_MAX_BYTES);
    Array<LxcContainer> containers(arena);
    const Status status = ParseLxcList(arena, View("{\"web\":\"RUNNING\",\"db\":\"STOPPED\"}"), containers);
    CHECK(status.IsOk());
    CHECK_UINT(2, containers.Count());
    CHECK(containers.At(0).name.Equals(View("db")));
    CHECK(containers.At(0).state.Equals(View("stopped")));
    CHECK(containers.At(1).name.Equals(View("web")));
    CHECK(containers.At(1).state.Equals(View("running")));
}

TEST_CASE(LxcReportParsesEmptyObject)
{
    Arena arena(TEST_CHUNK_BYTES, TEST_MAX_BYTES);
    Array<LxcContainer> containers(arena);
    const Status status = ParseLxcList(arena, View("{}"), containers);
    CHECK(status.IsOk());
    CHECK_UINT(0, containers.Count());
}

TEST_CASE(LxcReportRejectsNonObject)
{
    Arena arena(TEST_CHUNK_BYTES, TEST_MAX_BYTES);
    Array<LxcContainer> containers(arena);
    const Status status = ParseLxcList(arena, View("[]"), containers);
    CHECK(!status.IsOk());
    CHECK_INT(static_cast<int64_t>(StatusCode::INTERNAL), static_cast<int64_t>(status.code));
}

TEST_CASE(LxcReportSkipsNonTextValues)
{
    Arena arena(TEST_CHUNK_BYTES, TEST_MAX_BYTES);
    Array<LxcContainer> containers(arena);
    const Status status = ParseLxcList(arena, View("{\"a\":123,\"b\":true,\"c\":null,\"d\":\"FROZEN\"}"), containers);
    CHECK(status.IsOk());
    CHECK_UINT(1, containers.Count());
    CHECK(containers.At(0).name.Equals(View("d")));
    CHECK(containers.At(0).state.Equals(View("frozen")));
}
