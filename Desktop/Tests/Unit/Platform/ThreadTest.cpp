// 平台线程与同步原语单元测试：验证互斥锁、事件与线程的生命周期行为。
// SPDX-License-Identifier: GPL-3.0-only
#include "Platform/Thread.h"
#include "Support/TestFramework.h"

#include <stdint.h>

namespace {

// 计数器测试上下文
struct CounterContext {
    Platform::Mutex mutex;
    int count = 0;
};

// 线程递增计数函数
void IncrementCounter(void* parameter)
{
    CounterContext* context = static_cast<CounterContext*>(parameter);
    for (int index = 0; index < 100000; ++index) {
        Platform::MutexLock lock(context->mutex);
        context->count += 1;
    }
}

// 睡眠测试线程函数
void SleepBriefly(void* parameter)
{
    Platform::Event* stopEvent = static_cast<Platform::Event*>(parameter);
    (void)stopEvent->Wait(200);
}

}

// 两个线程各加 100000 次计数，结果 200000
TEST_CASE(PlatformThreadMutexCounter)
{
    CounterContext context;
    Platform::Thread firstThread;
    Platform::Thread secondThread;

    CHECK(firstThread.Start(IncrementCounter, &context).IsOk());
    CHECK(secondThread.Start(IncrementCounter, &context).IsOk());
    CHECK(firstThread.Join(Platform::WAIT_FOREVER));
    CHECK(secondThread.Join(Platform::WAIT_FOREVER));
    CHECK_INT(200000, context.count);
}

// 自动复位事件 Set 一次只能 Wait 成功一次；手动复位可以多次
TEST_CASE(PlatformEventAutoAndManualReset)
{
    Platform::Event autoEvent(false);
    CHECK(!autoEvent.Wait(0));
    autoEvent.Set();
    CHECK(autoEvent.Wait(0));
    CHECK(!autoEvent.Wait(0));

    Platform::Event manualEvent(true);
    CHECK(!manualEvent.Wait(0));
    manualEvent.Set();
    CHECK(manualEvent.Wait(0));
    CHECK(manualEvent.Wait(0));
    manualEvent.Reset();
    CHECK(!manualEvent.Wait(0));
}

// Wait(50) 超时返回 false 且至少过了 40 毫秒
TEST_CASE(PlatformEventWaitTimeout)
{
    Platform::Event event(false);
    uint64_t startMs = Platform::NowMs();
    bool signaled = event.Wait(50);
    uint64_t elapsedMs = Platform::NowMs() - startMs;

    CHECK(!signaled);
    CHECK(elapsedMs >= 40);
}

// Join(20) 对睡眠中的线程返回 false，之后等到结束返回 true；重复 Start 返回 INTERNAL
TEST_CASE(PlatformThreadJoinTimeoutAndDuplicateStart)
{
    Platform::Event stopEvent(true);
    Platform::Thread worker;

    CHECK(worker.Start(SleepBriefly, &stopEvent).IsOk());
    Base::Status duplicate = worker.Start(SleepBriefly, &stopEvent);
    CHECK(!duplicate.IsOk());
    CHECK(duplicate.code == Base::StatusCode::INTERNAL);

    CHECK(!worker.Join(20));
    stopEvent.Set();
    CHECK(worker.Join(Platform::WAIT_FOREVER));
}

// 递增计数线程入口
static void RestartIncrementCounter(void* parameter)
{
    int* counter = static_cast<int*>(parameter);
    *counter += 1;
}

// 同一个 Thread 在 Join 成功后可以连续多次重新 Start
TEST_CASE(PlatformThreadRestartAfterJoin)
{
    Platform::Thread worker;
    int counter = 0;
    for (int round = 0; round < 5; ++round) {
        CHECK(worker.Start(RestartIncrementCounter, &counter).IsOk());
        CHECK(worker.Join(Platform::WAIT_FOREVER));
    }
    CHECK_INT(5, counter);

    Platform::Event stopEvent(true);
    CHECK(worker.Start(SleepBriefly, &stopEvent).IsOk());
    Base::Status duplicate = worker.Start(SleepBriefly, &stopEvent);
    CHECK(!duplicate.IsOk());
    CHECK(duplicate.code == Base::StatusCode::INTERNAL);
    stopEvent.Set();
    CHECK(worker.Join(Platform::WAIT_FOREVER));
}
