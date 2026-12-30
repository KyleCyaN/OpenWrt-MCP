// 多线路状态整理的单元测试。
// SPDX-License-Identifier: GPL-3.0-only

#include "Support/TestFramework.h"

#include "Base/Arena.h"
#include "Base/TextBuffer.h"
#include "Base/TextView.h"
#include "Json/JsonValue.h"
#include "Json/JsonWriter.h"
#include "Platform/MultiwanReport.h"

#include <stddef.h>

using Base::Arena;
using Base::StatusCode;
using Base::TextBuffer;
using Base::TextView;
using Json::JsonDocument;
using Json::JsonValue;
using Json::JsonWriter;

namespace {
const size_t CHUNK_BYTES = 4096;
const size_t ARENA_LIMIT = 1048576;
const size_t OUTPUT_LIMIT = 262144;

TextView View(const char* text)
{
    return TextView::FromCString(text);
}

bool Contains(TextView text, const char* needle)
{
    size_t position = 0;
    return text.Find(View(needle), position);
}
}

TEST_CASE(MultiwanReportWritesInterfacesAndPolicies)
{
    Arena arena(CHUNK_BYTES, ARENA_LIMIT);
    TextBuffer output(arena, OUTPUT_LIMIT);
    JsonWriter writer(output);
    writer.BeginObject();
    CHECK(Platform::WriteMultiwanStatus(arena,
        View("{\"interfaces\":{\"wan\":{\"status\":\"online\",\"enabled\":true,\"up\":true,\"running\":true,\"online\":120,"
             "\"track_ip\":[{\"ip\":\"1.1.1.1\",\"status\":\"up\",\"latency\":12,\"packetloss\":0}]}}}"),
        View("{\"policies\":{\"ipv4\":{\"balanced\":[{\"interface\":\"wan\",\"percent\":50}]},\"ipv6\":{}}}"),
        writer).IsOk());
    writer.EndObject();
    CHECK(writer.Finish().IsOk());

    JsonDocument document;
    CHECK(document.Parse(output.View()).IsOk());
    CHECK(Contains(output.View(), "\"name\":\"wan\""));
    CHECK(Contains(output.View(), "\"onlineSeconds\":120"));
    CHECK(Contains(output.View(), "\"latencyMs\":12"));
    CHECK(Contains(output.View(), "\"packetLossPercent\":0"));
    CHECK(Contains(output.View(), "\"family\":\"ipv4\""));
    CHECK(Contains(output.View(), "\"percent\":50"));
    CHECK(Contains(output.View(), "\"totalInterfaces\":1"));
    CHECK(Contains(output.View(), "\"totalPolicies\":1"));
    CHECK(Contains(output.View(), "\"truncated\":false"));
}

TEST_CASE(MultiwanReportWithoutPolicies)
{
    Arena arena(CHUNK_BYTES, ARENA_LIMIT);
    TextBuffer output(arena, OUTPUT_LIMIT);
    JsonWriter writer(output);
    writer.BeginObject();
    CHECK(Platform::WriteMultiwanStatus(arena, View("{\"interfaces\":{}}"), View(""), writer).IsOk());
    writer.EndObject();
    CHECK(writer.Finish().IsOk());
    CHECK(Contains(output.View(), "\"policiesAvailable\":false"));
}

TEST_CASE(MultiwanReportRejectsBadReply)
{
    Arena arena(CHUNK_BYTES, ARENA_LIMIT);
    TextBuffer output(arena, OUTPUT_LIMIT);
    JsonWriter writer(output);
    CHECK(Platform::WriteMultiwanStatus(arena, View("{}"), View(""), writer).code == StatusCode::UNAVAILABLE);
    CHECK(Platform::WriteMultiwanStatus(arena, View("not json"), View(""), writer).code == StatusCode::UNAVAILABLE);
    CHECK_UINT(0, output.View().length);
}
