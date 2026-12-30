// 文本视图的单元测试。
// SPDX-License-Identifier: GPL-3.0-only

#include "Support/TestFramework.h"

#include "Base/TextView.h"

#include <stdint.h>
#include <string.h>

using Base::TextView;

namespace {
// 由常量文本构造视图的简写
TextView View(const char* text)
{
    return TextView::FromCString(text);
}
}

TEST_CASE(TextEquality)
{
    TextView emptyNull;
    emptyNull.data = nullptr;
    emptyNull.length = 0;
    TextView emptyLiteral;
    emptyLiteral.data = "";
    emptyLiteral.length = 0;
    CHECK(emptyNull.Equals(emptyLiteral));
    CHECK(emptyLiteral.Equals(emptyNull));
    CHECK(View(nullptr).Equals(emptyNull));
    CHECK_UINT(0, View(nullptr).length);

    CHECK(!View("abc").Equals(View("abd")));
    CHECK(View("Content-Type").EqualsIgnoreCase(View("content-type")));
    CHECK(!View("[").EqualsIgnoreCase(View("{")));
}

TEST_CASE(TextPrefixSuffix)
{
    CHECK(View("abc").StartsWith(View("ab")));
    CHECK(View("abc").EndsWith(View("bc")));
    CHECK(!View("ab").StartsWith(View("abc")));

    TextView emptyNull;
    emptyNull.data = nullptr;
    emptyNull.length = 0;
    // 空文本是任何文本的开头和结尾，非空文本不是空文本的开头或结尾
    CHECK(View("abc").StartsWith(emptyNull));
    CHECK(View("abc").EndsWith(emptyNull));
    CHECK(!emptyNull.StartsWith(View("abc")));
    CHECK(!emptyNull.EndsWith(View("abc")));
    CHECK(emptyNull.StartsWith(emptyNull));
    CHECK(emptyNull.EndsWith(emptyNull));
}

TEST_CASE(TextFind)
{
    size_t position = 99;
    CHECK(View("abcabc").Find(View("ca"), position));
    CHECK_UINT(2, position);

    position = 77;
    CHECK(!View("abcabc").Find(View("x"), position));
    CHECK_UINT(77, position);

    position = 99;
    CHECK(View("aab").Find(View("ab"), position));
    CHECK_UINT(1, position);

    // 空 needle 立刻命中开头
    position = 99;
    CHECK(View("abc").Find(TextView(), position));
    CHECK_UINT(0, position);
}

TEST_CASE(TextSlice)
{
    CHECK(View("abcdef").Slice(2, 3).Equals(View("cde")));
    CHECK(View("abcdef").Slice(4, 100).Equals(View("ef")));
    CHECK_UINT(0, View("abcdef").Slice(7, 1).length);
    CHECK(View("abcdef").Slice(1, SIZE_MAX).Equals(View("bcdef")));
    CHECK(View("abcdef").Slice(7, 1).data != nullptr);
}

TEST_CASE(TextTrim)
{
    CHECK(View("\t a b \r\n").Trim().Equals(View("a b")));
    CHECK_UINT(0, View(" \t\r\n").Trim().length);
    CHECK(View(" \t\r\n").Trim().data != nullptr);
}

TEST_CASE(ParseInt64Limits)
{
    int64_t value = 0;
    CHECK(View("-9223372036854775808").ParseInt64(value));
    CHECK_INT(INT64_MIN, value);

    value = 0;
    CHECK(View("9223372036854775807").ParseInt64(value));
    CHECK_INT(INT64_MAX, value);

    value = 77;
    CHECK(!View("-9223372036854775809").ParseInt64(value));
    CHECK_INT(77, value);
    CHECK(!View("9223372036854775808").ParseInt64(value));
    CHECK_INT(77, value);

    value = 55;
    CHECK(View("-0").ParseInt64(value));
    CHECK_INT(0, value);
}

TEST_CASE(ParseUint64Limits)
{
    uint64_t value = 0;
    CHECK(View("18446744073709551615").ParseUint64(value));
    CHECK_UINT(UINT64_MAX, value);

    value = 77;
    CHECK(!View("18446744073709551616").ParseUint64(value));
    CHECK_UINT(77, value);

    value = 0;
    CHECK(View("0007").ParseUint64(value));
    CHECK_UINT(7, value);
}

TEST_CASE(ParseRejects)
{
    const char* rejected[7] = {"", "-", "+1", " 1", "1 ", "1a", "0x10"};
    for (int index = 0; index < 7; ++index) {
        TextView text = View(rejected[index]);
        int64_t signedValue = 77;
        CHECK(!text.ParseInt64(signedValue));
        CHECK_INT(77, signedValue);
        uint64_t unsignedValue = 77;
        CHECK(!text.ParseUint64(unsignedValue));
        CHECK_UINT(77, unsignedValue);
    }

    uint64_t unsignedValue = 77;
    CHECK(!View("-1").ParseUint64(unsignedValue));
    CHECK_UINT(77, unsignedValue);
}
