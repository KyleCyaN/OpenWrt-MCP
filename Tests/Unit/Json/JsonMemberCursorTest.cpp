// JSON 成员游标的单元测试：按插入顺序遍历对象成员，以及非对象上的行为。
// SPDX-License-Identifier: GPL-3.0-only

#include "Support/TestFramework.h"

#include "Base/Arena.h"
#include "Base/Status.h"
#include "Base/TextView.h"
#include "Json/JsonValue.h"

#include <stddef.h>
#include <stdint.h>

using Base::TextView;
using Json::JsonDocument;
using Json::JsonMemberCursor;
using Json::JsonType;
using Json::JsonValue;

namespace {
// 由常量文本构造视图的简写
TextView View(const char* text)
{
    return TextView::FromCString(text);
}
}

TEST_CASE(JsonMemberCursorVisitsInInsertionOrder)
{
    JsonDocument document;
    CHECK(document.Parse(View("{\"b\":1,\"a\":\"x\",\"c\":null}")).IsOk());

    JsonMemberCursor cursor(document.Root());
    TextView name;
    JsonValue value;

    CHECK(cursor.Next(name, value));
    CHECK(name.Equals(View("b")));
    CHECK(value.Type() == JsonType::INTEGER);
    int64_t number = 0;
    CHECK(value.GetInt64(number));
    CHECK_INT(1, number);

    CHECK(cursor.Next(name, value));
    CHECK(name.Equals(View("a")));
    CHECK(value.Type() == JsonType::TEXT);
    TextView text;
    CHECK(value.GetText(text));
    CHECK(text.Equals(View("x")));

    CHECK(cursor.Next(name, value));
    CHECK(name.Equals(View("c")));
    CHECK(value.Type() == JsonType::NONE);

    CHECK(!cursor.Next(name, value));
    CHECK(!cursor.Next(name, value));
}

TEST_CASE(JsonMemberCursorEmptyAndNonObject)
{
    JsonDocument document;
    TextView name;
    JsonValue value;

    // 空对象
    CHECK(document.Parse(View("{}")).IsOk());
    JsonMemberCursor emptyCursor(document.Root());
    CHECK(!emptyCursor.Next(name, value));

    // 数组
    CHECK(document.Parse(View("[1,2]")).IsOk());
    JsonMemberCursor arrayCursor(document.Root());
    CHECK(!arrayCursor.Next(name, value));

    // 文本
    CHECK(document.Parse(View("\"text\"")).IsOk());
    JsonMemberCursor textCursor(document.Root());
    CHECK(!textCursor.Next(name, value));

    // 默认构造的 JsonValue
    JsonValue defaultValue;
    JsonMemberCursor defaultValueCursor(defaultValue);
    CHECK(!defaultValueCursor.Next(name, value));
}

TEST_CASE(JsonMemberCursorNestedObject)
{
    JsonDocument document;
    CHECK(document.Parse(View("{\"outer\":{\"inner\":2,\"other\":\"y\"}}")).IsOk());

    JsonMemberCursor outerCursor(document.Root());
    TextView outerName;
    JsonValue outerValue;
    CHECK(outerCursor.Next(outerName, outerValue));
    CHECK(outerName.Equals(View("outer")));
    CHECK(outerValue.Type() == JsonType::OBJECT);

    JsonMemberCursor innerCursor(outerValue);
    TextView innerName;
    JsonValue innerValue;

    CHECK(innerCursor.Next(innerName, innerValue));
    CHECK(innerName.Equals(View("inner")));
    CHECK(innerValue.Type() == JsonType::INTEGER);
    int64_t number = 0;
    CHECK(innerValue.GetInt64(number));
    CHECK_INT(2, number);

    CHECK(innerCursor.Next(innerName, innerValue));
    CHECK(innerName.Equals(View("other")));
    CHECK(innerValue.Type() == JsonType::TEXT);
    TextView text;
    CHECK(innerValue.GetText(text));
    CHECK(text.Equals(View("y")));

    CHECK(!innerCursor.Next(innerName, innerValue));
    CHECK(!outerCursor.Next(outerName, outerValue));
}
