// JSON 值的单元测试：解析、类型读取与往返输出。
// SPDX-License-Identifier: GPL-3.0-only

#include "Support/TestFramework.h"

#include "Base/Arena.h"
#include "Base/Status.h"
#include "Base/TextBuffer.h"
#include "Base/TextView.h"
#include "Json/JsonValue.h"
#include "Json/JsonWriter.h"

#include <stdint.h>

using Base::Arena;
using Base::TextBuffer;
using Base::TextView;
using Json::JsonDocument;
using Json::JsonType;
using Json::JsonValue;
using Json::JsonWriter;

namespace {
// 默认内存池的块大小与总量上限
const size_t DEFAULT_CHUNK_BYTES = 1024;
const size_t DEFAULT_MAX_BYTES = 1048576;

// 输出缓冲的上限
const size_t OUTPUT_LIMIT = 4096;

// 单层数组的文本长度与层数
const size_t NESTING_UNIT_LENGTH = 2;
const size_t NESTED_DEPTH_OK = 16;
const size_t NESTED_DEPTH_TOO_DEEP = 17;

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

// 构造左括号右括号层层嵌套的数组文本，depth 层共 2 * depth 个字符
void BuildNestedArray(size_t depth, char* text)
{
    for (size_t index = 0; index < depth; ++index) {
        text[index] = '[';
        text[depth * NESTING_UNIT_LENGTH - 1 - index] = ']';
    }
    text[depth * NESTING_UNIT_LENGTH] = '\0';
}
}

TEST_CASE(JsonValueAcceptsScalars)
{
    JsonDocument document;

    CHECK(document.Parse(View("{}")).IsOk());
    CHECK(document.Root().Type() == JsonType::OBJECT);
    CHECK_UINT(0, document.Root().ItemCount());

    CHECK(document.Parse(View("[]")).IsOk());
    CHECK(document.Root().Type() == JsonType::ARRAY);
    CHECK_UINT(0, document.Root().ItemCount());

    CHECK(document.Parse(View("null")).IsOk());
    CHECK(document.Root().Type() == JsonType::NONE);

    CHECK(document.Parse(View("123")).IsOk());
    CHECK(document.Root().Type() == JsonType::INTEGER);

    CHECK(document.Parse(View("\"x\"")).IsOk());
    CHECK(document.Root().Type() == JsonType::TEXT);

    CHECK(document.Parse(View("true")).IsOk());
    CHECK(document.Root().Type() == JsonType::BOOLEAN);
    bool flag = false;
    CHECK(document.Root().GetBool(flag));
    CHECK(flag);
}

TEST_CASE(JsonValueAcceptsTrailingWhitespace)
{
    JsonDocument document;
    CHECK(document.Parse(View("{} \n")).IsOk());
    CHECK(document.Root().Type() == JsonType::OBJECT);
}

TEST_CASE(JsonValueRejectsText)
{
    JsonDocument document;

    CHECK(document.Parse(View("{} x")).code == Base::StatusCode::INVALID_ARGUMENT);
    CHECK(document.Parse(View("{}{}")).code == Base::StatusCode::INVALID_ARGUMENT);
    CHECK(document.Parse(View("nul")).code == Base::StatusCode::INVALID_ARGUMENT);
    CHECK(document.Parse(View("\"abc")).code == Base::StatusCode::INVALID_ARGUMENT);
    CHECK(document.Parse(View("[1,]")).code == Base::StatusCode::INVALID_ARGUMENT);
    CHECK(document.Parse(View("{a:1}")).code == Base::StatusCode::INVALID_ARGUMENT);
    CHECK(document.Parse(View("01")).code == Base::StatusCode::INVALID_ARGUMENT);
    CHECK(document.Parse(View("[-]")).code == Base::StatusCode::INVALID_ARGUMENT);
}

TEST_CASE(JsonValueRejectsNonJsonNumbers)
{
    JsonDocument document;

    Base::Status status = document.Parse(View("NaN"));
    CHECK(status.code == Base::StatusCode::INVALID_ARGUMENT);
    CHECK_TEXT("invalid JSON", status.message);

    status = document.Parse(View("[Infinity]"));
    CHECK(status.code == Base::StatusCode::INVALID_ARGUMENT);
    CHECK_TEXT("invalid JSON", status.message);

    status = document.Parse(View("[1.]"));
    CHECK(status.code == Base::StatusCode::INVALID_ARGUMENT);
    CHECK_TEXT("invalid JSON", status.message);
}

TEST_CASE(JsonValueRejectsCommentAndEmpty)
{
    JsonDocument document;

    CHECK(document.Parse(View("/*c*/{}")).code == Base::StatusCode::INVALID_ARGUMENT);

    Base::Status status = document.Parse(View(""));
    CHECK(status.code == Base::StatusCode::INVALID_ARGUMENT);
    CHECK_TEXT("invalid JSON", status.message);

    status = document.Parse(View("   "));
    CHECK(status.code == Base::StatusCode::INVALID_ARGUMENT);
    CHECK_TEXT("invalid JSON", status.message);
}

TEST_CASE(JsonValueRejectsTextAfterObjectWithNul)
{
    JsonDocument document;
    const char text[] = {'{', '}', '\0'};
    Base::Status status = document.Parse(ViewOf(text, 3));
    CHECK(status.code == Base::StatusCode::INVALID_ARGUMENT);
    CHECK(document.Root().Type() == JsonType::NONE);
}

TEST_CASE(JsonValueRejectsInvalidUtf8)
{
    JsonDocument document;
    const char text[] = {'"', static_cast<char>(0xFF), '"'};
    Base::Status status = document.Parse(ViewOf(text, 3));
    CHECK(status.code == Base::StatusCode::INVALID_ARGUMENT);
    CHECK_TEXT("invalid JSON", status.message);
}

TEST_CASE(JsonValueAcceptsNonAscii)
{
    JsonDocument document;
    const char* input =
        "{\"\xE5\x90\x8D\xE5\xAD\x97\":\"\xE4\xB8\xAD\xE6\x96\x87 \xC3\xA9 \xF0\x9F\x98\x80 "
        "abc\"}";
    CHECK(document.Parse(View(input)).IsOk());

    JsonValue member;
    CHECK(document.Root().FindMember("\xE5\x90\x8D\xE5\xAD\x97", member));
    TextView value;
    CHECK(member.GetText(value));
    const TextView expected = View("\xE4\xB8\xAD\xE6\x96\x87 \xC3\xA9 \xF0\x9F\x98\x80 " "abc");
    CHECK_UINT(expected.length, value.length);
    CHECK(value.Equals(expected));
}

TEST_CASE(JsonValueAcceptsNonAsciiAfterEscapes)
{
    JsonDocument document;
    const char* input = "\"a\\\"\xE4\xB8\xAD\\\\\xE6\x96\x87\"";
    CHECK(document.Parse(View(input)).IsOk());

    TextView value;
    CHECK(document.Root().GetText(value));
    CHECK(value.Equals(View("a\"\xE4\xB8\xAD\\\xE6\x96\x87")));
}

TEST_CASE(JsonValueRejectsMisplacedNonAscii)
{
    JsonDocument document;

    Base::Status status = document.Parse(View("{\"a\":1}\xE4\xB8\xAD"));
    CHECK(status.code == Base::StatusCode::INVALID_ARGUMENT);
    CHECK_TEXT("invalid JSON", status.message);

    status = document.Parse(View("\xE4\xB8\xAD"));
    CHECK(status.code == Base::StatusCode::INVALID_ARGUMENT);
    CHECK_TEXT("invalid JSON", status.message);

    status = document.Parse(View("\"\\\xE4\xB8\xAD\""));
    CHECK(status.code == Base::StatusCode::INVALID_ARGUMENT);
    CHECK_TEXT("invalid JSON", status.message);

    status = document.Parse(View("\"\xE4\xB8\xAD\n\""));
    CHECK(status.code == Base::StatusCode::INVALID_ARGUMENT);
    CHECK_TEXT("invalid JSON", status.message);

    status = document.Parse(View("\"\xE4\xB8\xAD\x01\""));
    CHECK(status.code == Base::StatusCode::INVALID_ARGUMENT);
    CHECK_TEXT("invalid JSON", status.message);
}

TEST_CASE(JsonValueRejectsBrokenUtf8)
{
    JsonDocument document;

    CHECK(document.Parse(View("\"\xE4\xB8\"")).code == Base::StatusCode::INVALID_ARGUMENT);
    CHECK(document.Parse(View("\"\xC0\xAF\"")).code == Base::StatusCode::INVALID_ARGUMENT);
    CHECK(document.Parse(View("\"\xE0\x80\xAF\"")).code == Base::StatusCode::INVALID_ARGUMENT);
    CHECK(document.Parse(View("\"\xED\xA0\x80\"")).code == Base::StatusCode::INVALID_ARGUMENT);
    CHECK(document.Parse(View("\"\xF4\x90\x80\x80\"")).code == Base::StatusCode::INVALID_ARGUMENT);
    CHECK(document.Parse(View("\"\x80\"")).code == Base::StatusCode::INVALID_ARGUMENT);
    CHECK(document.Parse(View("\"\xF5\x80\x80\x80\"")).code == Base::StatusCode::INVALID_ARGUMENT);
}

TEST_CASE(JsonValueNonAsciiReuse)
{
    JsonDocument document;

    CHECK(document.Parse(View("\"\xE4\xB8\xAD\"")).IsOk());
    CHECK(document.Root().Type() == JsonType::TEXT);

    CHECK(document.Parse(View("{\"a\":1}")).IsOk());
    CHECK(document.Root().Type() == JsonType::OBJECT);

    CHECK(document.Parse(View("\"\xE4\xB8\"")).code == Base::StatusCode::INVALID_ARGUMENT);
    CHECK(document.Root().Type() == JsonType::NONE);
}

TEST_CASE(JsonValueRejectsOutOfRangeIntegers)
{
    JsonDocument document;
    CHECK(document.Parse(View("18446744073709551616")).code == Base::StatusCode::INVALID_ARGUMENT);
    CHECK(document.Parse(View("-9223372036854775809")).code == Base::StatusCode::INVALID_ARGUMENT);
}

TEST_CASE(JsonValueNestedDepth)
{
    JsonDocument document;
    char text[NESTING_UNIT_LENGTH * (NESTED_DEPTH_TOO_DEEP + 1)];

    BuildNestedArray(NESTED_DEPTH_OK, text);
    CHECK(document.Parse(View(text)).IsOk());
    CHECK(document.Root().Type() == JsonType::ARRAY);
    CHECK_UINT(1, document.Root().ItemCount());

    BuildNestedArray(NESTED_DEPTH_TOO_DEEP, text);
    Base::Status status = document.Parse(View(text));
    CHECK(status.code == Base::StatusCode::INVALID_ARGUMENT);
    CHECK_TEXT("JSON nested too deeply", status.message);
    CHECK(document.Root().Type() == JsonType::NONE);
}

TEST_CASE(JsonValueIntegerRange)
{
    JsonDocument document;

    CHECK(document.Parse(View("9223372036854775807")).IsOk());
    int64_t value = 0;
    CHECK(document.Root().GetInt64(value));
    CHECK_INT(INT64_MAX, value);

    CHECK(document.Parse(View("-9223372036854775808")).IsOk());
    value = 0;
    CHECK(document.Root().GetInt64(value));
    CHECK_INT(INT64_MIN, value);

    CHECK(document.Parse(View("9223372036854775808")).IsOk());
    CHECK(document.Root().Type() == JsonType::INTEGER);
    value = 7;
    CHECK(!document.Root().GetInt64(value));
    CHECK_INT(7, value);
}

TEST_CASE(JsonValueFindMember)
{
    JsonDocument document;
    CHECK(document.Parse(View("{\"a\":null,\"b\":2}")).IsOk());

    JsonValue member;
    CHECK(document.Root().FindMember("a", member));
    CHECK(member.Type() == JsonType::NONE);

    CHECK(document.Root().FindMember("b", member));
    CHECK(member.Type() == JsonType::INTEGER);
    int64_t value = 0;
    CHECK(member.GetInt64(value));
    CHECK_INT(2, value);

    CHECK(!document.Root().FindMember("c", member));
}

TEST_CASE(JsonValueDuplicateKey)
{
    JsonDocument document;
    CHECK(document.Parse(View("{\"a\":1,\"a\":2}")).IsOk());

    JsonValue member;
    CHECK(document.Root().FindMember("a", member));
    int64_t value = 0;
    CHECK(member.GetInt64(value));
    CHECK_INT(2, value);
}

TEST_CASE(JsonValueTypeMismatch)
{
    JsonDocument document;

    CHECK(document.Parse(View("\"5\"")).IsOk());
    CHECK(document.Root().Type() == JsonType::TEXT);
    int64_t number = 42;
    CHECK(!document.Root().GetInt64(number));
    CHECK_INT(42, number);

    CHECK(document.Parse(View("1.5")).IsOk());
    CHECK(document.Root().Type() == JsonType::NUMBER);
    TextView text = View("keep");
    CHECK(!document.Root().GetText(text));
    CHECK(text.Equals(View("keep")));
    JsonValue member;
    CHECK(!document.Root().FindMember("a", member));
}

TEST_CASE(JsonValueTextWithNul)
{
    JsonDocument document;
    CHECK(document.Parse(View("\"\\u0000x\"")).IsOk());

    TextView text;
    CHECK(document.Root().GetText(text));
    CHECK_UINT(2, text.length);
    CHECK_INT(0, static_cast<int64_t>(text.data[0]));
    CHECK_INT(static_cast<int64_t>('x'), static_cast<int64_t>(text.data[1]));
}

TEST_CASE(JsonValueReuseAfterFailure)
{
    JsonDocument document;

    CHECK(document.Parse(View("{\"a\":1}")).IsOk());
    CHECK(document.Root().Type() == JsonType::OBJECT);
    CHECK(document.Parse(View("{")).code == Base::StatusCode::INVALID_ARGUMENT);
    CHECK(document.Root().Type() == JsonType::NONE);
    CHECK_UINT(0, document.Root().ItemCount());
}

TEST_CASE(JsonValueRoundTrip)
{
    const char* const source =
        "{\"n\":9007199254740993,\"u\":18446744073709551615,\"d\":1.10,"
        "\"e\":1e3,\"t\":\"a\\\"b\",\"l\":[1,[],{}],\"z\":null}";

    JsonDocument document;
    CHECK(document.Parse(View(source)).IsOk());

    Arena arena(DEFAULT_CHUNK_BYTES, DEFAULT_MAX_BYTES);
    TextBuffer buffer(arena, OUTPUT_LIMIT);
    JsonWriter writer(buffer);
    CHECK(document.Root().WriteTo(writer).IsOk());
    CHECK(writer.Finish().IsOk());
    CHECK(buffer.View().Equals(View(source)));
}

TEST_CASE(JsonValueItems)
{
    JsonDocument document;
    CHECK(document.Parse(View("[10,-20,null]")).IsOk());

    CHECK_UINT(3, document.Root().ItemCount());

    JsonValue item;
    CHECK(document.Root().ItemAt(1, item));
    int64_t value = 0;
    CHECK(item.GetInt64(value));
    CHECK_INT(-20, value);

    CHECK(document.Root().ItemAt(2, item));
    CHECK(item.Type() == JsonType::NONE);

    CHECK(!document.Root().ItemAt(3, item));

    CHECK(document.Parse(View("{}")).IsOk());
    CHECK(!document.Root().ItemAt(0, item));
}

TEST_CASE(JsonValueWritesNegative)
{
    const char* const source = "[-1,-9223372036854775808,-1.5]";

    JsonDocument document;
    CHECK(document.Parse(View(source)).IsOk());

    Arena arena(DEFAULT_CHUNK_BYTES, DEFAULT_MAX_BYTES);
    TextBuffer buffer(arena, OUTPUT_LIMIT);
    JsonWriter writer(buffer);
    CHECK(document.Root().WriteTo(writer).IsOk());
    CHECK(writer.Finish().IsOk());
    CHECK(buffer.View().Equals(View(source)));
}
