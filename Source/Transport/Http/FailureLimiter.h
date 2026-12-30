// 失败限速：按来源地址统计令牌失败次数，短时间失败过多时暂时封锁。
// SPDX-License-Identifier: GPL-3.0-only
#pragma once

#include <stddef.h>
#include <stdint.h>

namespace Transport {

class FailureLimiter {
public:
    FailureLimiter();

    // 该地址当前是否处于封锁中
    bool IsBlocked(const char* address, int64_t nowMs) const;

    // 记录一次失败
    void RecordFailure(const char* address, int64_t nowMs);

private:
    // 最多记录多少个地址
    static const size_t MAX_ADDRESSES = 64;

    // 单个地址的记录
    struct Entry {
        char address[46];
        int64_t windowStartMs;
        int64_t lastFailureMs;
        int64_t blockedUntilMs;
        int failureCount;
    };

    Entry entries[MAX_ADDRESSES];
    size_t entryCount;
};

}
