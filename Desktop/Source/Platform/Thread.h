// 跨平台线程与同步原语：提供单调时钟、互斥锁、事件与线程封装。
// SPDX-License-Identifier: GPL-3.0-only
#pragma once

#include "Base/Status.h"

#include <stdint.h>

namespace Platform {

// 无限等待超时常量
const uint32_t WAIT_FOREVER = 0xFFFFFFFFu;

// 单调时钟的毫秒数
uint64_t NowMs();
// 马上结束本进程，不运行析构
[[noreturn]] void ExitNow(int exitCode);

// 互斥锁（可重入）
class Mutex {
public:
    // 构造互斥锁
    Mutex();
    // 析构互斥锁
    ~Mutex();
    Mutex(const Mutex&) = delete;
    Mutex& operator=(const Mutex&) = delete;
    // 加锁
    void Lock();
    // 解锁
    void Unlock();
private:
    alignas(16) unsigned char storage[128];
};

// 作用域锁
class MutexLock {
public:
    // 构造时加锁
    explicit MutexLock(Mutex& mutex) : heldMutex(mutex)
    {
        heldMutex.Lock();
    }
    // 析构时解锁
    ~MutexLock()
    {
        heldMutex.Unlock();
    }
    MutexLock(const MutexLock&) = delete;
    MutexLock& operator=(const MutexLock&) = delete;
private:
    Mutex& heldMutex;
};

// 事件；manualReset 为 false 时一次 Wait 成功后自动复位
class Event {
public:
    // 构造事件对象
    explicit Event(bool manualReset);
    // 析构事件对象
    ~Event();
    Event(const Event&) = delete;
    Event& operator=(const Event&) = delete;
    // 触发事件
    void Set();
    // 复位事件
    void Reset();
    // 等到为 true，超时为 false；timeoutMs 为 0 只检查
    bool Wait(uint32_t timeoutMs);
private:
    alignas(16) unsigned char storage[192];
};

// 线程；析构前没有 Join 成功时，析构会一直等到线程结束
class Thread {
public:
    // 构造线程对象
    Thread();
    // 析构线程对象
    ~Thread();
    Thread(const Thread&) = delete;
    Thread& operator=(const Thread&) = delete;
    // 正在运行或还没有 Join 时返回 INTERNAL；Join 成功后可以再次启动
    [[nodiscard]] Base::Status Start(void (*entry)(void* parameter), void* parameter);
    // 没启动过时返回 true；超时返回 false
    bool Join(uint32_t timeoutMs);
private:
    alignas(16) unsigned char storage[256];
    void (*entryFunction)(void*);
    void* entryParameter;
    bool started;
    bool joined;
    // 平台入口需要访问私有成员
    friend struct ThreadAccess;
};

}
