// SHA-256 与摘要辅助函数的单元测试。
// SPDX-License-Identifier: GPL-3.0-only

#include "Support/TestFramework.h"

#include "Base/Arena.h"
#include "Base/Sha256.h"
#include "Base/TextBuffer.h"

#include <stdint.h>
#include <string.h>

using Base::AppendHex;
using Base::Arena;
using Base::ConstantTimeEquals;
using Base::SHA256_BYTES;
using Base::Sha256;
using Base::TextBuffer;

namespace {
// 用 AppendHex 把摘要转成十六进制文本，output 至少 65 字节
void DigestToHex(const uint8_t* digest, char* output)
{
    Arena arena(1024, 4096);
    TextBuffer buffer(arena, 64);
    CHECK(AppendHex(buffer, digest, SHA256_BYTES).IsOk());
    CHECK_UINT(64, buffer.View().length);
    const char* text = nullptr;
    CHECK(buffer.ToCString(text).IsOk());
    memset(output, 0, 65);
    if (text != nullptr) {
        memcpy(output, text, buffer.View().length);
    }
}

// 一次输入并转成十六进制文本
void DigestHex(const void* data, size_t length, char* output)
{
    uint8_t digest[32];
    Sha256 hash;
    hash.Update(data, length);
    hash.Finish(digest);
    DigestToHex(digest, output);
}

// 逐字节输入并转成十六进制文本
void DigestByteByByte(const uint8_t* data, size_t length, char* output)
{
    uint8_t digest[32];
    Sha256 hash;
    for (size_t index = 0; index < length; ++index) {
        hash.Update(&data[index], 1);
    }
    hash.Finish(digest);
    DigestToHex(digest, output);
}
}

TEST_CASE(Sha256Empty)
{
    char output[65];
    DigestHex(nullptr, 0, output);
    CHECK_TEXT("e3b0c44298fc1c149afbf4c8996fb92427ae41e4649b934ca495991b7852b855", output);
}

TEST_CASE(Sha256Abc)
{
    char output[65];
    DigestHex("abc", 3, output);
    CHECK_TEXT("ba7816bf8f01cfea414140de5dae2223b00361a396177a9cb410ff61f20015ad", output);
}

TEST_CASE(Sha256MillionA)
{
    uint8_t digest[32];
    Sha256 hash;
    char block[1000];
    memset(block, 'a', sizeof(block));
    for (int index = 0; index < 1000; ++index) {
        hash.Update(block, sizeof(block));
    }
    hash.Finish(digest);
    char output[65];
    DigestToHex(digest, output);
    CHECK_TEXT("cdc76e5c9914fb9281a1c7e284d73e67f1809a48a497200e046d39ccc7112cd0", output);
}

TEST_CASE(Sha256Chunked)
{
    uint8_t data[200];
    for (size_t index = 0; index < sizeof(data); ++index) {
        data[index] = static_cast<uint8_t>(index);
    }
    char wholeHex[65];
    char byteHex[65];
    for (size_t length = 0; length <= sizeof(data); ++length) {
        DigestHex(data, length, wholeHex);
        DigestByteByByte(data, length, byteHex);
        CHECK_TEXT(wholeHex, byteHex);
    }
}

TEST_CASE(Sha256Compare)
{
    uint8_t left[32];
    uint8_t right[32];
    for (size_t index = 0; index < 32; ++index) {
        left[index] = static_cast<uint8_t>(index);
        right[index] = static_cast<uint8_t>(index);
    }
    CHECK(ConstantTimeEquals(left, right, SHA256_BYTES));
    right[31] = static_cast<uint8_t>(right[31] + 1);
    CHECK(!ConstantTimeEquals(left, right, SHA256_BYTES));
    right[31] = left[31];
    right[0] = static_cast<uint8_t>(right[0] + 1);
    CHECK(!ConstantTimeEquals(left, right, SHA256_BYTES));
    CHECK(ConstantTimeEquals(left, right, 0));
}
