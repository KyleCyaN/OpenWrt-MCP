// JSON 写入器的单元测试：结构、转义、UTF-8 检查与错误。
// SPDX-License-Identifier: GPL-3.0-only

#include "Support/TestFramework.h"

#include "Base/Arena.h"
#include "Base/Status.h"
#include "Base/TextBuffer.h"
#include "Base/TextView.h"
#include "Json/JsonWriter.h"

#include <stdint.h>

using Base::Arena;
using Base::Status;
using Base::StatusCode;
using Base::TextBuffer;
using Base::TextView;
using Json::JsonWriter;

namespace {
// 默认内存池的块大小与总量上限
const size_t DEFAULT_CHUNK_BYTES = 1024;
const size_t DEFAULT_MAX_BYTES = 1048576;

// 输出缓冲的上限
const size_t OUTPUT_LIMIT = 4096;

// 允许的最大嵌套层数与超出的层数
const size_t NESTED_DEPTH_OK = 32;
const size_t NESTED_DEPTH_TOO_MANY = 33;

// 结构非法的英文说明
const char* const INVALID_JSON_STRUCTURE_MESSAGE = "invalid JSON structure";

// 由常量文本构造视图的简写
TextView View(const char* text)
{
    return TextView::FromCString(text);
}

// 由指针和长度构造视图
TextView ViewOf(const char* data, size_t length)
{
    TextView view;
    view.data = data;
    view.length = length;
    return view;
}

// 检查结果是否为结构非法
void CheckInvalidStructure(Status status)
{
    CHECK(status.code == StatusCode::INTERNAL);
    CHECK_TEXT(INVALID_JSON_STRUCTURE_MESSAGE, status.message);
}
}

TEST_CASE(JsonWriterNested)
{
    Arena arena(DEFAULT_CHUNK_BYTES, DEFAULT_MAX_BYTES);
    TextBuffer buffer(arena, OUTPUT_LIMIT);
    JsonWriter writer(buffer);

    writer.BeginObject();
    writer.Key("a");
    writer.BeginArray();
    writer.Int64(1);
    writer.Text(View("x"));
    writer.Bool(true);
    writer.Null();
    writer.EndArray();
    writer.Key("b");
    writer.BeginObject();
    writer.EndObject();
    writer.EndObject();

    CHECK(writer.Finish().IsOk());
    CHECK(buffer.View().Equals(View("{\"a\":[1,\"x\",true,null],\"b\":{}}")));
}

TEST_CASE(JsonWriterEscapes)
{
    Arena arena(DEFAULT_CHUNK_BYTES, DEFAULT_MAX_BYTES);
    TextBuffer buffer(arena, OUTPUT_LIMIT);
    JsonWriter writer(buffer);

    const char text[] = {
        0x22, 0x5C, 0x08, 0x0C, 0x0A, 0x0D, 0x09,
        0x01, 0x1F, 0x7F
    };
    writer.Text(ViewOf(text, sizeof(text)));

    CHECK(writer.Finish().IsOk());
    CHECK(buffer.View().Equals(View(
        "\"\\\"\\\\\\b\\f\\n\\r\\t\\u0001\\u001f\x7F\"")));
}

#define REPLACED "\xEF\xBF\xBD"
TEST_CASE(JsonWriterReplacesInvalidUtf8)
{
    Arena arena(DEFAULT_CHUNK_BYTES, DEFAULT_MAX_BYTES);
    TextBuffer buffer(arena, OUTPUT_LIMIT);
    JsonWriter writer(buffer);

    writer.BeginArray();
    writer.Text(View("a\xFF" "b"));
    writer.Text(View("\xC0\xAF"));
    writer.Text(View("\xE2\x82"));
    writer.Text(View("\xED\xA0\x80"));
    writer.Text(View("\xF4\x90\x80\x80"));
    writer.EndArray();

    CHECK(writer.Finish().IsOk());
    CHECK(buffer.View().Equals(View(
        "[\"a" REPLACED "b\",\"" REPLACED REPLACED "\",\"" REPLACED REPLACED
        "\",\"" REPLACED REPLACED REPLACED "\",\"" REPLACED REPLACED REPLACED
        REPLACED "\"]")));
}
#undef REPLACED

TEST_CASE(JsonWriterKeepsValidUtf8)
{
    Arena arena(DEFAULT_CHUNK_BYTES, DEFAULT_MAX_BYTES);
    TextBuffer buffer(arena, OUTPUT_LIMIT);
    JsonWriter writer(buffer);

    const char valid[] = "\xC3\xA9\xE4\xB8\xAD\xF0\x9F\x98\x80";
    writer.Text(View(valid));

    CHECK(writer.Finish().IsOk());
    CHECK(buffer.View().Equals(View("\"\xC3\xA9\xE4\xB8\xAD\xF0\x9F\x98\x80\"")));
}

TEST_CASE(JsonWriterValueWithoutKey)
{
    Arena arena(DEFAULT_CHUNK_BYTES, DEFAULT_MAX_BYTES);
    TextBuffer buffer(arena, OUTPUT_LIMIT);
    JsonWriter writer(buffer);

    writer.BeginObject();
    writer.Int64(1);

    CheckInvalidStructure(writer.Finish());
}

TEST_CASE(JsonWriterTwoKeysInRow)
{
    Arena arena(DEFAULT_CHUNK_BYTES, DEFAULT_MAX_BYTES);
    TextBuffer buffer(arena, OUTPUT_LIMIT);
    JsonWriter writer(buffer);

    writer.BeginObject();
    writer.Key("a");
    writer.Key("b");
    writer.Int64(1);
    writer.EndObject();

    CheckInvalidStructure(writer.Finish());
}

TEST_CASE(JsonWriterKeyOutsideObject)
{
    Arena arena(DEFAULT_CHUNK_BYTES, DEFAULT_MAX_BYTES);
    TextBuffer buffer(arena, OUTPUT_LIMIT);
    JsonWriter writer(buffer);

    writer.BeginArray();
    writer.Key("a");

    CheckInvalidStructure(writer.Finish());
}

TEST_CASE(JsonWriterMismatchedEnd)
{
    Arena arena(DEFAULT_CHUNK_BYTES, DEFAULT_MAX_BYTES);
    TextBuffer buffer(arena, OUTPUT_LIMIT);
    JsonWriter writer(buffer);

    writer.BeginObject();
    writer.EndArray();

    CheckInvalidStructure(writer.Finish());
}

TEST_CASE(JsonWriterKeyWithoutValue)
{
    Arena arena(DEFAULT_CHUNK_BYTES, DEFAULT_MAX_BYTES);
    TextBuffer buffer(arena, OUTPUT_LIMIT);
    JsonWriter writer(buffer);

    writer.BeginObject();
    writer.Key("a");
    writer.EndObject();

    CheckInvalidStructure(writer.Finish());
}

TEST_CASE(JsonWriterTooDeep)
{
    Arena deepArena(DEFAULT_CHUNK_BYTES, DEFAULT_MAX_BYTES);
    TextBuffer deepBuffer(deepArena, OUTPUT_LIMIT);
    JsonWriter deepWriter(deepBuffer);
    for (size_t index = 0; index < NESTED_DEPTH_OK; ++index) {
        deepWriter.BeginArray();
        deepWriter.Int64(1);
    }
    for (size_t index = 0; index < NESTED_DEPTH_OK; ++index) {
        deepWriter.EndArray();
    }
    CHECK(deepWriter.Finish().IsOk());

    Arena tooManyArena(DEFAULT_CHUNK_BYTES, DEFAULT_MAX_BYTES);
    TextBuffer tooManyBuffer(tooManyArena, OUTPUT_LIMIT);
    JsonWriter tooManyWriter(tooManyBuffer);
    for (size_t index = 0; index < NESTED_DEPTH_TOO_MANY; ++index) {
        tooManyWriter.BeginArray();
    }
    CheckInvalidStructure(tooManyWriter.Finish());
}

TEST_CASE(JsonWriterSecondRootValue)
{
    Arena arena(DEFAULT_CHUNK_BYTES, DEFAULT_MAX_BYTES);
    TextBuffer buffer(arena, OUTPUT_LIMIT);
    JsonWriter writer(buffer);

    writer.Null();
    writer.Null();

    CheckInvalidStructure(writer.Finish());
}

TEST_CASE(JsonWriterTruncates)
{
    Arena arena(DEFAULT_CHUNK_BYTES, DEFAULT_MAX_BYTES);
    TextBuffer buffer(arena, 5);
    JsonWriter writer(buffer);

    writer.Text(View("abcdefgh"));

    Status status = writer.Finish();
    CHECK(status.code == StatusCode::TOO_LARGE);
}

TEST_CASE(JsonWriterIntegers)
{
    Arena arena(DEFAULT_CHUNK_BYTES, DEFAULT_MAX_BYTES);
    TextBuffer buffer(arena, OUTPUT_LIMIT);
    JsonWriter writer(buffer);

    writer.BeginArray();
    writer.Int64(INT64_MIN);
    writer.Uint64(UINT64_MAX);
    writer.EndArray();

    CHECK(writer.Finish().IsOk());
    CHECK(buffer.View().Equals(View("[-9223372036854775808,18446744073709551615]")));
}

TEST_CASE(JsonWriterNullKeyText)
{
    Arena arena(DEFAULT_CHUNK_BYTES, DEFAULT_MAX_BYTES);
    TextBuffer buffer(arena, OUTPUT_LIMIT);
    JsonWriter writer(buffer);

    writer.BeginObject();
    writer.Key(nullptr);
    writer.Text(View(""));
    writer.EndObject();

    CHECK(writer.Finish().IsOk());
    CHECK(buffer.View().Equals(View("{\"\":\"\"}")));
}

TEST_CASE(JsonWriterUnfinished)
{
    Arena emptyArena(DEFAULT_CHUNK_BYTES, DEFAULT_MAX_BYTES);
    TextBuffer emptyBuffer(emptyArena, OUTPUT_LIMIT);
    JsonWriter emptyWriter(emptyBuffer);
    CheckInvalidStructure(emptyWriter.Finish());

    Arena openArena(DEFAULT_CHUNK_BYTES, DEFAULT_MAX_BYTES);
    TextBuffer openBuffer(openArena, OUTPUT_LIMIT);
    JsonWriter openWriter(openBuffer);
    openWriter.BeginObject();
    CheckInvalidStructure(openWriter.Finish());
}
