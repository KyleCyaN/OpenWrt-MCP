// Windows 线程与同步原语实现：使用 CRITICAL_SECTION、Event、CreateThread 与 GetTickCount64。
// SPDX-License-Identifier: GPL-3.0-only
#include "Platform/Thread.h"

#include "Base/Runtime.h"

#include <windows.h>

namespace Platform {

namespace {

// Windows 互斥锁内部状态
struct MutexState {
    CRITICAL_SECTION criticalSection;
};

// Windows 事件内部状态
struct EventState {
    HANDLE eventHandle;
};

// Windows 线程内部状态
struct ThreadState {
    HANDLE threadHandle;
};

}

// 线程入口访问辅助结构
struct ThreadAccess {
    // Windows 线程入口函数
    static DWORD WINAPI Run(LPVOID parameter)
    {
        Thread* thread = static_cast<Thread*>(parameter);
        thread->entryFunction(thread->entryParameter);
        return 0;
    }
};

// 单调时钟的毫秒数
uint64_t NowMs()
{
    return static_cast<uint64_t>(GetTickCount64());
}

// 马上结束本进程，不运行析构
[[noreturn]] void ExitNow(int exitCode)
{
    ExitProcess(static_cast<UINT>(exitCode));
}

// 构造互斥锁
Mutex::Mutex()
{
    static_assert(sizeof(MutexState) <= sizeof(storage), "Mutex storage too small");
    static_assert(alignof(MutexState) <= 16, "Mutex storage alignment too small");
    MutexState* state = new (storage) MutexState();
    InitializeCriticalSection(&state->criticalSection);
}

// 析构互斥锁
Mutex::~Mutex()
{
    MutexState* state = reinterpret_cast<MutexState*>(storage);
    DeleteCriticalSection(&state->criticalSection);
}

// 加锁
void Mutex::Lock()
{
    MutexState* state = reinterpret_cast<MutexState*>(storage);
    EnterCriticalSection(&state->criticalSection);
}

// 解锁
void Mutex::Unlock()
{
    MutexState* state = reinterpret_cast<MutexState*>(storage);
    LeaveCriticalSection(&state->criticalSection);
}

// 构造事件对象
Event::Event(bool manualReset)
{
    static_assert(sizeof(EventState) <= sizeof(storage), "Event storage too small");
    static_assert(alignof(EventState) <= 16, "Event storage alignment too small");
    EventState* state = new (storage) EventState();
    state->eventHandle = CreateEventW(nullptr, manualReset ? TRUE : FALSE, FALSE, nullptr);
}

// 析构事件对象
Event::~Event()
{
    EventState* state = reinterpret_cast<EventState*>(storage);
    if (state->eventHandle != nullptr) {
        CloseHandle(state->eventHandle);
        state->eventHandle = nullptr;
    }
}

// 触发事件
void Event::Set()
{
    EventState* state = reinterpret_cast<EventState*>(storage);
    if (state->eventHandle != nullptr) {
        SetEvent(state->eventHandle);
    }
}

// 复位事件
void Event::Reset()
{
    EventState* state = reinterpret_cast<EventState*>(storage);
    if (state->eventHandle != nullptr) {
        ResetEvent(state->eventHandle);
    }
}

// 等到为 true，超时为 false；timeoutMs 为 0 只检查
bool Event::Wait(uint32_t timeoutMs)
{
    EventState* state = reinterpret_cast<EventState*>(storage);
    if (state->eventHandle == nullptr) {
        return false;
    }
    DWORD waitMs = timeoutMs == WAIT_FOREVER ? INFINITE : static_cast<DWORD>(timeoutMs);
    return WaitForSingleObject(state->eventHandle, waitMs) == WAIT_OBJECT_0;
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
    ThreadState* state = new (storage) ThreadState();
    state->threadHandle = nullptr;
}

// 析构线程对象
Thread::~Thread()
{
    if (started && !joined) {
        (void)Join(WAIT_FOREVER);
    }
    ThreadState* state = reinterpret_cast<ThreadState*>(storage);
    if (state->threadHandle != nullptr) {
        CloseHandle(state->threadHandle);
        state->threadHandle = nullptr;
    }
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
    if (state->threadHandle != nullptr) {
        CloseHandle(state->threadHandle);
        state->threadHandle = nullptr;
    }
    entryFunction = entry;
    entryParameter = parameter;
    state->threadHandle = CreateThread(nullptr, 0, &ThreadAccess::Run, this, 0, nullptr);
    if (state->threadHandle == nullptr) {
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
    if (state->threadHandle == nullptr) {
        joined = true;
        return true;
    }
    DWORD waitMs = timeoutMs == WAIT_FOREVER ? INFINITE : static_cast<DWORD>(timeoutMs);
    if (WaitForSingleObject(state->threadHandle, waitMs) == WAIT_OBJECT_0) {
        joined = true;
        return true;
    }
    return false;
}

}
