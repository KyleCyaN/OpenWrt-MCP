// 失败限速的单元测试：窗口内计数、封锁到期、窗口过期与替换最早的地址。
// SPDX-License-Identifier: GPL-3.0-only

#include "Support/TestFramework.h"

#include "Transport/Http/FailureLimiter.h"

#include <stddef.h>
#include <stdint.h>

using Transport::FailureLimiter;

namespace {
// 令牌失败后达到封锁的次数
const int FAILURE_LIMIT = 10;

// 计算窗口与封锁时长（毫秒）
const int64_t WINDOW_MS = 60000;

// 最多记录的地址个数
const size_t MAX_TRACKED_ADDRESSES = 64;

// 地址文本缓冲区的大小
const size_t ADDRESS_TEXT_BYTES = 16;

// 地址文本表，由 AddressText 按需填入
char addressTexts[MAX_TRACKED_ADDRESSES + 1][ADDRESS_TEXT_BYTES];

// 第 index 个测试地址的文本
const char* AddressText(size_t index)
{
    char* text = addressTexts[index];
    size_t length = 0;
    const char* prefix = "10.0.0.";
    while (prefix[length] != '\0') {
        text[length] = prefix[length];
        ++length;
    }
    size_t number = index;
    if (number < 10) {
        text[length] = static_cast<char>('0' + static_cast<int>(number));
        ++length;
    } else {
        text[length] = static_cast<char>('0' + static_cast<int>(number / 10));
        ++length;
        text[length] = static_cast<char>('0' + static_cast<int>(number % 10));
        ++length;
    }
    text[length] = '\0';
    return text;
}

// 连续记录 count 次失败，时刻从 startMs 开始每次加 1
void RecordFailures(FailureLimiter& limiter, const char* address, int64_t startMs, int count)
{
    for (int index = 0; index < count; ++index) {
        limiter.RecordFailure(address, startMs + index);
    }
}
}

TEST_CASE(FailureLimiterNineFailuresNotBlocked)
{
    FailureLimiter limiter;
    const char* address = "192.168.1.5";
    RecordFailures(limiter, address, 1000, FAILURE_LIMIT - 1);
    CHECK(!limiter.IsBlocked(address, 1000 + FAILURE_LIMIT));
    // 其他地址不受影响
    CHECK(!limiter.IsBlocked("192.168.1.6", 1000));
}

TEST_CASE(FailureLimiterTenthFailureBlocks)
{
    FailureLimiter limiter;
    const char* address = "192.168.1.5";
    RecordFailures(limiter, address, 1000, FAILURE_LIMIT);
    // 第 10 次失败的时刻
    int64_t tenthMs = 1000 + FAILURE_LIMIT - 1;
    CHECK(limiter.IsBlocked(address, tenthMs + 1));
    // 封锁后 59999 毫秒仍封锁
    CHECK(limiter.IsBlocked(address, tenthMs + WINDOW_MS - 1));
    // 60000 毫秒解除
    CHECK(!limiter.IsBlocked(address, tenthMs + WINDOW_MS));
    // 其他地址不受影响
    CHECK(!limiter.IsBlocked("192.168.1.6", tenthMs));
}

TEST_CASE(FailureLimiterWindowExpires)
{
    FailureLimiter limiter;
    const char* address = "192.168.1.7";
    // 每 7000 毫秒失败一次，第 10 次在 63000 毫秒，已超出第一次失败起的 60000 毫秒窗口
    int64_t nowMs = 0;
    for (int index = 0; index < FAILURE_LIMIT; ++index) {
        limiter.RecordFailure(address, nowMs);
        CHECK(!limiter.IsBlocked(address, nowMs));
        nowMs += 7000;
    }
    // 最后一次失败之后仍不封锁
    CHECK(!limiter.IsBlocked(address, nowMs));
}

TEST_CASE(FailureLimiterResetAfterBlockExpires)
{
    FailureLimiter limiter;
    const char* address = "192.168.1.8";
    RecordFailures(limiter, address, 0, FAILURE_LIMIT);
    int64_t tenthMs = FAILURE_LIMIT - 1;
    // 封锁到期后计数清零：再失败一次不会马上封锁
    int64_t afterBlockMs = tenthMs + WINDOW_MS;
    limiter.RecordFailure(address, afterBlockMs);
    CHECK(!limiter.IsBlocked(address, afterBlockMs));
    // 之后需要重新失败满 10 次才会再次封锁
    RecordFailures(limiter, address, afterBlockMs + 1, FAILURE_LIMIT - 1);
    CHECK(limiter.IsBlocked(address, afterBlockMs + FAILURE_LIMIT));
}

TEST_CASE(FailureLimiterReplacesOldestAddress)
{
    FailureLimiter limiter;
    // 0 到 63 号地址各失败一次，时刻等于序号
    for (size_t index = 0; index < MAX_TRACKED_ADDRESSES; ++index) {
        limiter.RecordFailure(AddressText(index), static_cast<int64_t>(index));
    }
    // 64 号地址在时刻 100 失败一次，替换 lastFailureMs 最早的 0 号
    limiter.RecordFailure(AddressText(MAX_TRACKED_ADDRESSES), 100);
    // 0 号地址的旧记录已不在，再失败 9 次只算 9 次，不会封锁；这一步替换了 1 号
    RecordFailures(limiter, AddressText(0), 200, FAILURE_LIMIT - 1);
    CHECK(!limiter.IsBlocked(AddressText(0), 209));
    // 2 号地址的旧记录还在，再失败 9 次共 10 次，会封锁
    RecordFailures(limiter, AddressText(2), 300, FAILURE_LIMIT - 1);
    CHECK(limiter.IsBlocked(AddressText(2), 309));
}

TEST_CASE(FailureLimiterBlockIsNotExtended)
{
    FailureLimiter limiter;
    const char* address = "192.168.1.9";
    // 时刻 0 到 9 失败 10 次，第 10 次起封锁 60000 毫秒
    RecordFailures(limiter, address, 0, FAILURE_LIMIT);
    // 封锁期间再失败一次不能延长封锁
    limiter.RecordFailure(address, 100);
    CHECK(limiter.IsBlocked(address, 60008));
    CHECK(!limiter.IsBlocked(address, 60009));
}
