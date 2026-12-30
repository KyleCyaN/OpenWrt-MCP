// 请求头取值解码的单元测试：原样返回、Base64 解码与各类非法输入。
// SPDX-License-Identifier: GPL-3.0-only

#include "Support/TestFramework.h"

#include "Base/Arena.h"
#include "Base/Status.h"
#include "Base/TextView.h"
#include "Protocol/HeaderValue.h"

#include <stddef.h>

using Base::Arena;
using Base::Status;
using Base::StatusCode;
using Base::TextView;
using Protocol::DecodeHeaderValue;

namespace {
// 默认内存池的块大小与总量上限
const size_t DEFAULT_CHUNK_BYTES = 1024;
const size_t DEFAULT_MAX_BYTES = 1048576;

// 解码失败的英文说明
const char* const INVALID_BASE64_MESSAGE = "invalid base64 header value";

// 由常量文本构造视图的简写
TextView View(const char* text)
{
    return TextView::FromCString(text);
}

// 核对解码失败的结果
void CheckInvalid(const Status& status)
{
    CHECK(!status.IsOk());
    CHECK(status.code == StatusCode::INVALID_ARGUMENT);
    CHECK_TEXT(INVALID_BASE64_MESSAGE, status.message);
}
}

TEST_CASE(HeaderValuePlainPassesThrough)
{
    Arena arena(DEFAULT_CHUNK_BYTES, DEFAULT_MAX_BYTES);
    TextView decoded = View("before");
    const Status status = DecodeHeaderValue(arena, View("system_info"), decoded);
    CHECK(status.IsOk());
    CHECK(decoded.Equals(View("system_info")));
}

TEST_CASE(HeaderValueDecodesBase64)
{
    Arena arena(DEFAULT_CHUNK_BYTES, DEFAULT_MAX_BYTES);
    TextView decoded;
    Status status = DecodeHeaderValue(arena, View("=?base64?c3lzdGVtX2luZm8=?="), decoded);
    CHECK(status.IsOk());
    CHECK(decoded.Equals(View("system_info")));

    // “中”的 UTF-8 编码是 E4 B8 AD
    status = DecodeHeaderValue(arena, View("=?base64?5Lit?="), decoded);
    CHECK(status.IsOk());
    CHECK(decoded.Equals(View("\xE4\xB8\xAD")));

    status = DecodeHeaderValue(arena, View("=?base64?" "?="), decoded);
    CHECK(status.IsOk());
    CHECK_UINT(0, decoded.length);

    // 补齐 1 个与补齐 2 个的正常用例
    status = DecodeHeaderValue(arena, View("=?base64?YWI=?="), decoded);
    CHECK(status.IsOk());
    CHECK(decoded.Equals(View("ab")));

    status = DecodeHeaderValue(arena, View("=?base64?YQ==?="), decoded);
    CHECK(status.IsOk());
    CHECK(decoded.Equals(View("a")));
}

TEST_CASE(HeaderValueRejectsInvalidBase64)
{
    Arena arena(DEFAULT_CHUNK_BYTES, DEFAULT_MAX_BYTES);
    TextView decoded;

    // 长度不是 4 的倍数
    CheckInvalid(DecodeHeaderValue(arena, View("=?base64?abc?="), decoded));
    // 补齐符出现在中间
    CheckInvalid(DecodeHeaderValue(arena, View("=?base64?ab=c?="), decoded));
    // 多余的低位不为 0
    CheckInvalid(DecodeHeaderValue(arena, View("=?base64?YR==?="), decoded));
    // 补齐 1 个时低位也不为 0
    CheckInvalid(DecodeHeaderValue(arena, View("=?base64?YWJ=?="), decoded));
}

TEST_CASE(HeaderValuePrefixIsCaseSensitive)
{
    Arena arena(DEFAULT_CHUNK_BYTES, DEFAULT_MAX_BYTES);
    TextView decoded;
    const Status status = DecodeHeaderValue(arena, View("=?BASE64?YQ==?="), decoded);
    CHECK(status.IsOk());
    CHECK(decoded.Equals(View("=?BASE64?YQ==?=")));
}
