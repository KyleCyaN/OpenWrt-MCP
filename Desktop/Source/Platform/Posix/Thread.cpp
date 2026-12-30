// Posix 线程与同步原语实现：使用 pthread、CLOCK_MONOTONIC 与 _exit。
// SPDX-License-Identifier: GPL-3.0-only
#include "Platform/Thread.h"

#include "Base/Runtime.h"

#include <errno.h>
#include <pthread.h>
#include <time.h>
#include <unistd.h>

namespace Platform {

namespace {

// Posix 互斥锁内部状态
struct MutexState {
    pthread_mutex_t mutex;
};

// Posix 事件内部状态
struct EventState {
    pthread_mutex_t mutex;
    pthread_cond_t condition;
    bool signaled;
    bool manualReset;
};

// Posix 线程内部状态
struct ThreadState {
    pthread_t handle;
    Event finishedEvent;

    // 构造线程内部状态
    ThreadState() : handle(0), finishedEvent(true)
    {
    }
};

}

// 线程入口访问辅助结构
struct ThreadAccess {
    // Posix 线程入口函数
    static void* Run(void* parameter)
    {
        Thread* thread = static_cast<Thread*>(parameter);
        thread->entryFunction(thread->entryParameter);
        ThreadState* state = reinterpret_cast<ThreadState*>(thread->storage);
        state->finishedEvent.Set();
        return nullptr;
    }
};

// 单调时钟的毫秒数
uint64_t NowMs()
{
    struct timespec ts;
    clock_gettime(CLOCK_MONOTONIC, &ts);
    return static_cast<uint64_t>(ts.tv_sec) * 1000ULL + static_cast<uint64_t>(ts.tv_nsec) / 1000000ULL;
}

// 马上结束本进程，不运行析构
[[noreturn]] void ExitNow(int exitCode)
{
    _exit(exitCode);
}

// 构造互斥锁
Mutex::Mutex()
{
    static_assert(sizeof(MutexState) <= sizeof(storage), "Mutex storage too small");
    static_assert(alignof(MutexState) <= 16, "Mutex storage alignment too small");
    MutexState* state = new (storage) MutexState();
    pthread_mutexattr_t attr;
    pthread_mutexattr_init(&attr);
    pthread_mutexattr_settype(&attr, PTHREAD_MUTEX_RECURSIVE);
    pthread_mutex_init(&state->mutex, &attr);
    pthread_mutexattr_destroy(&attr);
}

// 析构互斥锁
Mutex::~Mutex()
{
    MutexState* state = reinterpret_cast<MutexState*>(storage);
    pthread_mutex_destroy(&state->mutex);
}

// 加锁
void Mutex::Lock()
{
    MutexState* state = reinterpret_cast<MutexState*>(storage);
    pthread_mutex_lock(&state->mutex);
}

// 解锁
void Mutex::Unlock()
{
    MutexState* state = reinterpret_cast<MutexState*>(storage);
    pthread_mutex_unlock(&state->mutex);
}

// 构造事件对象
Event::Event(bool manualReset)
{
    static_assert(sizeof(EventState) <= sizeof(storage), "Event storage too small");
    static_assert(alignof(EventState) <= 16, "Event storage alignment too small");
    EventState* state = new (storage) EventState();
    state->signaled = false;
    state->manualReset = manualReset;
    pthread_mutex_init(&state->mutex, nullptr);
    pthread_condattr_t attr;
    pthread_condattr_init(&attr);
    pthread_condattr_setclock(&attr, CLOCK_MONOTONIC);
    pthread_cond_init(&state->condition, &attr);
    pthread_condattr_destroy(&attr);
}

// 析构事件对象
Event::~Event()
{
    EventState* state = reinterpret_cast<EventState*>(storage);
    pthread_cond_destroy(&state->condition);
    pthread_mutex_destroy(&state->mutex);
}

// 触发事件
void Event::Set()
{
    EventState* state = reinterpret_cast<EventState*>(storage);
    pthread_mutex_lock(&state->mutex);
    state->signaled = true;
    if (state->manualReset) {
        pthread_cond_broadcast(&state->condition);
    } else {
        pthread_cond_signal(&state->condition);
    }
    pthread_mutex_unlock(&state->mutex);
}

// 复位事件
void Event::Reset()
{
    EventState* state = reinterpret_cast<EventState*>(storage);
    pthread_mutex_lock(&state->mutex);
    state->signaled = false;
    pthread_mutex_unlock(&state->mutex);
}

// 等到为 true，超时为 false；timeoutMs 为 0 只检查
bool Event::Wait(uint32_t timeoutMs)
{
    EventState* state = reinterpret_cast<EventState*>(storage);
    pthread_mutex_lock(&state->mutex);

    if (timeoutMs == 0) {
        bool result = state->signaled;
        if (result && !state->manualReset) {
            state->signaled = false;
        }
        pthread_mutex_unlock(&state->mutex);
        return result;
    }

    if (timeoutMs == WAIT_FOREVER) {
        while (!state->signaled) {
            pthread_cond_wait(&state->condition, &state->mutex);
        }
        if (!state->manualReset) {
            state->signaled = false;
        }
        pthread_mutex_unlock(&state->mutex);
        return true;
    }

    struct timespec deadline;
    clock_gettime(CLOCK_MONOTONIC, &deadline);
    uint64_t addNs = static_cast<uint64_t>(timeoutMs) * 1000000ULL + static_cast<uint64_t>(deadline.tv_nsec);
    deadline.tv_sec += static_cast<time_t>(addNs / 1000000000ULL);
    deadline.tv_nsec = static_cast<long>(addNs % 1000000000ULL);

    while (!state->signaled) {
        int waitResult = pthread_cond_timedwait(&state->condition, &state->mutex, &deadline);
        if (waitResult == ETIMEDOUT) {
            break;
        }
    }

    bool result = state->signaled;
    if (result && !state->manualReset) {
        state->signaled = false;
    }
    pthread_mutex_unlock(&state->mutex);
    return result;
}

// 构造线程对象
Thread::Thread()
{
    static_assert(sizeof(ThreadState) <= sizeof(storage), "Thread storage too small");
    static_assert(alignof(ThreadState) <= 16, "Thread storage alignment too small");
    entryFunction = nullptr;
    entryParameter = nullptr;
    started = false;
    joined = false;
    new (storage) ThreadState();
}

// 析构线程对象
Thread::~Thread()
{
    if (started && !joined) {
        (void)Join(WAIT_FOREVER);
    }
    ThreadState* state = reinterpret_cast<ThreadState*>(storage);
    state->~ThreadState();
}

// 正在运行或还没有 Join 时返回 INTERNAL；Join 成功后可以再次启动
Base::Status Thread::Start(void (*entry)(void* parameter), void* parameter)
{
    if (started && !joined) {
        return Base::Status::Fail(Base::StatusCode::INTERNAL, "thread already started");
    }
    if (entry == nullptr) {
        return Base::Status::Fail(Base::StatusCode::INVALID_ARGUMENT, "thread entry is null");
    }

    ThreadState* state = reinterpret_cast<ThreadState*>(storage);
    state->finishedEvent.Reset();
    entryFunction = entry;
    entryParameter = parameter;
    if (pthread_create(&state->handle, nullptr, &ThreadAccess::Run, this) != 0) {
        entryFunction = nullptr;
        entryParameter = nullptr;
        started = false;
        joined = false;
        return Base::Status::Fail(Base::StatusCode::UNAVAILABLE, "cannot start thread");
    }
    started = true;
    joined = false;
    return Base::Status::Ok();
}

// 没启动过时返回 true；超时返回 false
bool Thread::Join(uint32_t timeoutMs)
{
    if (!started || joined) {
        return true;
    }
    ThreadState* state = reinterpret_cast<ThreadState*>(storage);
    if (!state->finishedEvent.Wait(timeoutMs)) {
        return false;
    }
    pthread_join(state->handle, nullptr);
    joined = true;
    return true;
}

}
