// 失败限速实现：同一地址在窗口内失败满次数后被封锁一段时间。
// SPDX-License-Identifier: GPL-3.0-only

#include "Transport/Http/FailureLimiter.h"

#include <stddef.h>
#include <string.h>

namespace Transport {

namespace {
// 计数窗口与封锁时长
const int64_t WINDOW_MS = 60000;
const int64_t BLOCK_MS = 60000;

// 窗口内失败多少次后被封锁
const int FAILURE_THRESHOLD = 10;

// 地址文本的最大长度（含结尾的 0）
const size_t MAX_ADDRESS_BYTES = 46;

// 把地址文本复制到记录的固定数组，超长部分截断
void CopyAddress(char (&destination)[MAX_ADDRESS_BYTES], const char* address)
{
    if (address == nullptr) {
        destination[0] = '\0';
        return;
    }
    size_t length = strlen(address);
    if (length >= MAX_ADDRESS_BYTES) {
        length = MAX_ADDRESS_BYTES - 1;
    }
    memcpy(destination, address, length);
    destination[length] = '\0';
}
}

FailureLimiter::FailureLimiter()
{
    entryCount = 0;
    for (size_t index = 0; index < MAX_ADDRESSES; ++index) {
        entries[index].address[0] = '\0';
        entries[index].windowStartMs = 0;
        entries[index].lastFailureMs = 0;
        entries[index].blockedUntilMs = 0;
        entries[index].failureCount = 0;
    }
}

bool FailureLimiter::IsBlocked(const char* address, int64_t nowMs) const
{
    if (address == nullptr) {
        return false;
    }
    for (size_t index = 0; index < entryCount; ++index) {
        const Entry& entry = entries[index];
        if (strcmp(entry.address, address) == 0) {
            return nowMs < entry.blockedUntilMs;
        }
    }
    return false;
}

void FailureLimiter::RecordFailure(const char* address, int64_t nowMs)
{
    if (address == nullptr) {
        return;
    }
    Entry* target = nullptr;
    for (size_t index = 0; index < entryCount; ++index) {
        if (strcmp(entries[index].address, address) == 0) {
            target = &entries[index];
            break;
        }
    }
    if (target == nullptr && entryCount < MAX_ADDRESSES) {
        // 新地址：窗口与计数从这次失败开始
        target = &entries[entryCount];
        ++entryCount;
        CopyAddress(target->address, address);
        target->windowStartMs = nowMs;
        target->lastFailureMs = nowMs;
        target->blockedUntilMs = 0;
        target->failureCount = 0;
    }
    if (target == nullptr) {
        // 已满：替换 lastFailureMs 最早的一个
        Entry* oldest = &entries[0];
        for (size_t index = 1; index < entryCount; ++index) {
            if (entries[index].lastFailureMs < oldest->lastFailureMs) {
                oldest = &entries[index];
            }
        }
        target = oldest;
        CopyAddress(target->address, address);
        target->windowStartMs = nowMs;
        target->lastFailureMs = nowMs;
        target->blockedUntilMs = 0;
        target->failureCount = 0;
    }

    // 封锁期间不再计数，也不延长封锁时间
    if (nowMs < target->blockedUntilMs) {
        return;
    }
    if (target->blockedUntilMs != 0) {
        // 封锁到期后计数清零
        target->failureCount = 0;
        target->blockedUntilMs = 0;
    }
    if (target->failureCount == 0 || nowMs - target->windowStartMs >= WINDOW_MS) {
        // 窗口过期后重新计数
        target->windowStartMs = nowMs;
        target->failureCount = 0;
    }
    ++target->failureCount;
    target->lastFailureMs = nowMs;
    if (target->failureCount >= FAILURE_THRESHOLD) {
        target->blockedUntilMs = nowMs + BLOCK_MS;
    }
}

}
