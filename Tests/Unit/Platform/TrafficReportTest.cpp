// 流量统计解析的单元测试。
// SPDX-License-Identifier: GPL-3.0-only

#include "Support/TestFramework.h"

#include "Base/Arena.h"
#include "Base/Array.h"
#include "Base/TextView.h"
#include "Platform/TrafficReport.h"

#include <stddef.h>

using Base::Arena;
using Base::Array;
using Base::StatusCode;
using Base::TextView;
using Platform::TrafficRow;

namespace {
const size_t CHUNK_BYTES = 4096;
const size_t ARENA_LIMIT = 1048576;

TextView View(const char* text)
{
    return TextView::FromCString(text);
}
}

TEST_CASE(TrafficReportParsesAndSorts)
{
    Arena arena(CHUNK_BYTES, ARENA_LIMIT);
    Array<TrafficRow> rows(arena);
    CHECK(Platform::ParseTrafficJson(arena, View(
        "{\"columns\":[\"ip\",\"conns\",\"rx_bytes\",\"rx_pkts\",\"tx_bytes\",\"tx_pkts\"],"
        "\"data\":[[\"192.168.1.2\",1,100,2,50,3],[\"192.168.1.3\",4,9000,5,1,6],[\"short\",1]]}"),
        rows).IsOk());
    CHECK_UINT(2, rows.Count());
    if (rows.Count() != 2) {
        return;
    }
    Platform::SortTrafficRows(rows);
    CHECK(rows.At(0).ip.Equals(View("192.168.1.3")));
    CHECK_UINT(4, rows.At(0).connections);
    CHECK_UINT(9000, rows.At(0).downloadBytes);
    CHECK_UINT(5, rows.At(0).downloadPackets);
    CHECK_UINT(1, rows.At(0).uploadBytes);
    CHECK_UINT(6, rows.At(0).uploadPackets);
    CHECK(!rows.At(0).hasPort);
}

TEST_CASE(TrafficReportParsesProtocolRows)
{
    Arena arena(CHUNK_BYTES, ARENA_LIMIT);
    Array<TrafficRow> rows(arena);
    CHECK(Platform::ParseTrafficJson(arena, View(
        "{\"columns\":[\"proto\",\"port\",\"conns\",\"rx_bytes\",\"rx_pkts\",\"tx_bytes\",\"tx_pkts\",\"layer7\"],"
        "\"data\":[[\"TCP\",443,1,2,3,4,5,\"HTTPS\"],[\"UDP\",9999,1,2,3,4,5,null]]}"),
        rows).IsOk());
    CHECK_UINT(2, rows.Count());
    if (rows.Count() != 2) {
        return;
    }
    CHECK(rows.At(0).protocol.Equals(View("TCP")));
    CHECK(rows.At(0).hasPort);
    CHECK_UINT(443, rows.At(0).port);
    CHECK(rows.At(0).application.Equals(View("HTTPS")));
    CHECK_UINT(0, rows.At(1).application.length);
}

TEST_CASE(TrafficReportRejectsBadOutput)
{
    Arena arena(CHUNK_BYTES, ARENA_LIMIT);
    Array<TrafficRow> rows(arena);
    CHECK(Platform::ParseTrafficJson(arena, View("Error while processing command"), rows).code == StatusCode::INVALID_ARGUMENT);
    CHECK(Platform::ParseTrafficJson(arena, View("{\"data\":[]}"), rows).code == StatusCode::INVALID_ARGUMENT);
    CHECK_UINT(0, rows.Count());
}

TEST_CASE(TrafficReportParsesPeriodStart)
{
    CHECK(Platform::ParsePeriodStart(View("2026-12-01\n2026-11-01\n")).Equals(View("2026-12-01")));
    CHECK_UINT(0, Platform::ParsePeriodStart(View("")).length);
    CHECK_UINT(0, Platform::ParsePeriodStart(View("error: no socket\n")).length);
}
