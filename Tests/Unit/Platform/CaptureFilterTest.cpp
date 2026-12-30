// CaptureFilter 单元测试：过滤词组合、IPv4/IPv6 校验、注入拒绝与协议端口限制。
// SPDX-License-Identifier: GPL-3.0-only
#include "Support/TestFramework.h"

#include "Base/Arena.h"
#include "Base/Array.h"
#include "Base/Status.h"
#include "Base/TextView.h"
#include "Platform/CaptureFilter.h"

#include <stddef.h>
#include <string.h>

using Base::Arena;
using Base::Array;
using Base::Status;
using Base::StatusCode;
using Base::TextView;
using Platform::BuildCaptureFilter;
using Platform::CaptureFilter;

namespace {

const size_t TEST_CHUNK_BYTES = 1024;
const size_t TEST_MAX_BYTES = 65536;

TextView View(const char* text)
{
    return TextView::FromCString(text);
}

void CheckWords(const Array<const char*>& words, const char* const* expected, size_t expectedCount)
{
    CHECK_UINT(expectedCount, words.Count());
    if (words.Count() != expectedCount) {
        return;
    }
    for (size_t index = 0; index < expectedCount; ++index) {
        CHECK_TEXT(expected[index], words.At(index));
    }
}

}

TEST_CASE(CaptureFilterEmpty)
{
    Arena arena(TEST_CHUNK_BYTES, TEST_MAX_BYTES);
    Array<const char*> words(arena);
    CaptureFilter filter = {View(""), View(""), 0, View(""), 0};
    const Status status = BuildCaptureFilter(arena, filter, words);
    CHECK(status.IsOk());
    CHECK_UINT(0, words.Count());
}

TEST_CASE(CaptureFilterAllParts)
{
    Arena arena(TEST_CHUNK_BYTES, TEST_MAX_BYTES);
    Array<const char*> words(arena);
    CaptureFilter filter = {View("tcp"), View("192.168.1.10"), 443, View("10.0.0.5"), 22};
    const Status status = BuildCaptureFilter(arena, filter, words);
    CHECK(status.IsOk());
    const char* const expected[] = {
        "tcp", "and", "host", "192.168.1.10", "and", "port", "443",
        "and", "not", "(", "host", "10.0.0.5", "and", "port", "22", ")"
    };
    CheckWords(words, expected, sizeof(expected) / sizeof(expected[0]));
}

TEST_CASE(CaptureFilterOnlyExclude)
{
    Arena arena(TEST_CHUNK_BYTES, TEST_MAX_BYTES);
    Array<const char*> words(arena);
    CaptureFilter filter = {View(""), View(""), 0, View("192.168.1.2"), 22};
    const Status status = BuildCaptureFilter(arena, filter, words);
    CHECK(status.IsOk());
    const char* const expected[] = {"not", "(", "host", "192.168.1.2", "and", "port", "22", ")"};
    CheckWords(words, expected, sizeof(expected) / sizeof(expected[0]));
}

TEST_CASE(CaptureFilterHostAndPortWithoutProtocol)
{
    Arena arena(TEST_CHUNK_BYTES, TEST_MAX_BYTES);
    Array<const char*> words(arena);
    CaptureFilter filter = {View(""), View("10.0.0.1"), 53, View(""), 0};
    const Status status = BuildCaptureFilter(arena, filter, words);
    CHECK(status.IsOk());
    const char* const expected[] = {"host", "10.0.0.1", "and", "port", "53"};
    CheckWords(words, expected, sizeof(expected) / sizeof(expected[0]));
}

TEST_CASE(CaptureFilterIpv6Host)
{
    Arena arena(TEST_CHUNK_BYTES, TEST_MAX_BYTES);
    Array<const char*> words(arena);
    CaptureFilter filter = {View("udp"), View("2001:db8::1"), 5353, View("::1"), 0};
    const Status status = BuildCaptureFilter(arena, filter, words);
    CHECK(status.IsOk());
    const char* const expected[] = {
        "udp", "and", "host", "2001:db8::1", "and", "port", "5353",
        "and", "not", "(", "host", "::1", ")"
    };
    CheckWords(words, expected, sizeof(expected) / sizeof(expected[0]));
}

TEST_CASE(CaptureFilterRejectsInjectionAndFlags)
{
    Arena arena(TEST_CHUNK_BYTES, TEST_MAX_BYTES);
    Array<const char*> words1(arena);
    CaptureFilter injection = {View(""), View("1.2.3.4 or port 22"), 0, View(""), 0};
    CHECK(BuildCaptureFilter(arena, injection, words1).code == StatusCode::INVALID_ARGUMENT);

    Array<const char*> words2(arena);
    CaptureFilter flagHost = {View(""), View("-r"), 0, View(""), 0};
    CHECK(BuildCaptureFilter(arena, flagHost, words2).code == StatusCode::INVALID_ARGUMENT);
}

TEST_CASE(CaptureFilterRejectsIcmpWithPort)
{
    Arena arena(TEST_CHUNK_BYTES, TEST_MAX_BYTES);
    Array<const char*> words(arena);
    CaptureFilter filter = {View("icmp"), View(""), 80, View(""), 0};
    CHECK(BuildCaptureFilter(arena, filter, words).code == StatusCode::INVALID_ARGUMENT);
}
