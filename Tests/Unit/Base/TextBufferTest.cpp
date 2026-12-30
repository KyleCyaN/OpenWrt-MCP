// 文本缓冲的单元测试。
// SPDX-License-Identifier: GPL-3.0-only

#include "Support/TestFramework.h"

#include "Base/Arena.h"
#include "Base/TextBuffer.h"
#include "Base/TextView.h"

#include <stdint.h>
#include <string.h>

using Base::Arena;
using Base::Status;
using Base::StatusCode;
using Base::TextBuffer;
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

TEST_CASE(BufferAppends)
{
    Arena arena(DEFAULT_CHUNK_BYTES, DEFAULT_MAX_BYTES);
    TextBuffer buffer(arena, 64);
    CHECK(buffer.Append(View("abc")).IsOk());
    CHECK(buffer.Append(View("")).IsOk());
    CHECK(buffer.Append(View("def")).IsOk());
    CHECK(buffer.View().Equals(View("abcdef")));
    CHECK(!buffer.IsTruncated());
}

TEST_CASE(BufferExactLimit)
{
    Arena arena(DEFAULT_CHUNK_BYTES, DEFAULT_MAX_BYTES);
    TextBuffer buffer(arena, 5);
    CHECK(buffer.Append(View("abcde")).IsOk());
    CHECK(!buffer.IsTruncated());
    Status status = buffer.Append(View("f"));
    CHECK(status.code == StatusCode::TOO_LARGE);
    CHECK_TEXT("output too large", status.message);
    CHECK(buffer.View().Equals(View("abcde")));
    CHECK(buffer.IsTruncated());
}

TEST_CASE(BufferPartial)
{
    Arena arena(DEFAULT_CHUNK_BYTES, DEFAULT_MAX_BYTES);
    TextBuffer buffer(arena, 5);
    Status status = buffer.Append(View("abcdefg"));
    CHECK(status.code == StatusCode::TOO_LARGE);
    CHECK(buffer.View().Equals(View("abcde")));
    CHECK(buffer.IsTruncated());
}

TEST_CASE(BufferIntegers)
{
    Arena arena(DEFAULT_CHUNK_BYTES, DEFAULT_MAX_BYTES);
    TextBuffer buffer(arena, 128);
    CHECK(buffer.AppendInt64(INT64_MIN).IsOk());
    CHECK(buffer.Append(View(" ")).IsOk());
    CHECK(buffer.AppendUint64(UINT64_MAX).IsOk());
    CHECK(buffer.Append(View(" ")).IsOk());
    CHECK(buffer.AppendUint64(0).IsOk());
    CHECK(buffer.View().Equals(View("-9223372036854775808 18446744073709551615 0")));
}

TEST_CASE(BufferIntegerNotSplit)
{
    Arena arena(DEFAULT_CHUNK_BYTES, DEFAULT_MAX_BYTES);
    TextBuffer buffer(arena, 3);
    Status status = buffer.AppendInt64(1234);
    CHECK(status.code == StatusCode::TOO_LARGE);
    CHECK_UINT(0, buffer.View().length);
    CHECK(buffer.IsTruncated());
}

TEST_CASE(BufferGrows)
{
    Arena arena(DEFAULT_CHUNK_BYTES, DEFAULT_MAX_BYTES);
    TextBuffer buffer(arena, 16384);
    for (int index = 0; index < 1000; ++index) {
        CHECK(buffer.Append(View("0123456789")).IsOk());
    }
    TextView view = buffer.View();
    CHECK_UINT(10000, view.length);
    CHECK(view.data[9999] == '9');
}

TEST_CASE(BufferSelfAppend)
{
    Arena arena(DEFAULT_CHUNK_BYTES, DEFAULT_MAX_BYTES);
    TextBuffer buffer(arena, 1024);
    char block[201];
    memset(block, 'a', 200);
    block[200] = '\0';
    CHECK(buffer.Append(View(block)).IsOk());
    CHECK(buffer.Append(buffer.View()).IsOk());
    TextView view = buffer.View();
    CHECK_UINT(400, view.length);
    for (size_t index = 0; index < view.length; ++index) {
        CHECK(view.data[index] == 'a');
    }
}

TEST_CASE(BufferCString)
{
    Arena arena(DEFAULT_CHUNK_BYTES, DEFAULT_MAX_BYTES);
    TextBuffer buffer(arena, 64);
    const char* text = nullptr;
    CHECK(buffer.ToCString(text).IsOk());
    CHECK_TEXT("", text);

    Arena nulArena(DEFAULT_CHUNK_BYTES, DEFAULT_MAX_BYTES);
    TextBuffer nulBuffer(nulArena, 64);
    const char withNul[3] = {'a', '\0', 'b'};
    TextView nulText;
    nulText.data = withNul;
    nulText.length = 3;
    CHECK(nulBuffer.Append(nulText).IsOk());
    Status status = nulBuffer.ToCString(text);
    CHECK(status.code == StatusCode::INVALID_ARGUMENT);
    CHECK_TEXT("text contains NUL", status.message);
}

TEST_CASE(BufferArenaExhausted)
{
    Arena arena(64, 64);
    TextBuffer buffer(arena, 1000);
    Status status = buffer.Append(View("a"));
    CHECK(status.code == StatusCode::UNAVAILABLE);
    CHECK_TEXT("out of request memory", status.message);
    CHECK(buffer.IsTruncated());
}
