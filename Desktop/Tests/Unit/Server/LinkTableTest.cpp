// 路由器连接表单元测试：验证连接复用、引用计数、空闲回收、停止与多线程并发安全。
// SPDX-License-Identifier: GPL-3.0-only
#include "Base/Status.h"
#include "Base/TextView.h"
#include "Platform/Thread.h"
#include "Server/LinkTable.h"
#include "Server/RouterLink.h"
#include "Support/TestDirectory.h"
#include "Support/TestFramework.h"
#include "Text/JsonTree.h"

#include <stddef.h>
#include <stdint.h>
#include <stdio.h>

namespace {

// 记录连接回调的观察者
class RecordingObserver : public Server::LinkObserver {
public:
    RecordingObserver() : messageCount(0), disconnectCount(0) {}

    void OnMessage(uint64_t linkId, int64_t requestId, const Text::JsonNode& message) override
    {
        (void)linkId;
        (void)requestId;
        (void)message;
        Platform::MutexLock guard(lock);
        messageCount += 1;
    }

    void OnDisconnected(uint64_t linkId, Base::TextView reason) override
    {
        (void)linkId;
        (void)reason;
        Platform::MutexLock guard(lock);
        disconnectCount += 1;
    }

    size_t DisconnectCount()
    {
        Platform::MutexLock guard(lock);
        return disconnectCount;
    }

private:
    Platform::Mutex lock;
    size_t messageCount;
    size_t disconnectCount;
};

// 并发测试线程参数
struct WorkerContext {
    Server::LinkTable* table;
    size_t workerIndex;
    bool allOk;
};

// 并发 Acquire/Release 线程入口
void ConcurrentWorker(void* parameter)
{
    WorkerContext* ctx = static_cast<WorkerContext*>(parameter);
    static const char* const KEYS[4] = {
        "root@192.168.1.1:22",
        "root@192.168.1.2:22",
        "root@192.168.1.3:22",
        "root@192.168.1.4:22"
    };
    static const char* const TARGETS[4] = {
        "root@192.168.1.1",
        "root@192.168.1.2",
        "root@192.168.1.3",
        "root@192.168.1.4"
    };
    static const char* const HOSTS[4] = {
        "192.168.1.1",
        "192.168.1.2",
        "192.168.1.3",
        "192.168.1.4"
    };

    ctx->allOk = true;
    for (size_t round = 0; round < 10; ++round) {
        size_t slot = (ctx->workerIndex + round) % 4;
        Server::RouterLink* link = nullptr;
        Base::Status status = ctx->table->Acquire(
            Base::TextView::FromCString(KEYS[slot]),
            Base::TextView::FromCString(TARGETS[slot]),
            Base::TextView::FromCString(HOSTS[slot]),
            22,
            link);
        if (!status.IsOk() || link == nullptr) {
            ctx->allOk = false;
            return;
        }
        ctx->table->Release(link);
    }
}

// 将路径中的正斜杠在 Windows 下替换为反斜杠
void FormatNativePath(const char* source, char* destination, size_t capacity)
{
    size_t index = 0;
    for (; source[index] != '\0' && index + 1 < capacity; ++index) {
#ifdef _WIN32
        destination[index] = (source[index] == '/') ? '\\' : source[index];
#else
        destination[index] = source[index];
#endif
    }
    destination[index] = '\0';
}

// 统计状态目录中 started.txt 的行数
size_t CountStartedLines(const char* stateDir)
{
    char path[1024];
    int written = snprintf(path, sizeof(path), "%s/started.txt", stateDir);
    if (written <= 0 || static_cast<size_t>(written) >= sizeof(path)) {
        return 0;
    }
    FILE* file = fopen(path, "rb");
    if (file == nullptr) {
        return 0;
    }
    size_t lines = 0;
    int ch = 0;
    while ((ch = fgetc(file)) != EOF) {
        if (ch == '\n') {
            lines += 1;
        }
    }
    (void)fclose(file);
    return lines;
}

}

TEST_CASE(LinkTableReuseCloseMaintainStopAndConcurrency)
{
    char stateDir[1024];
    CHECK(Support::CreateTestDirectory(stateDir, sizeof(stateDir)));
    Support::SetTestEnvironment("FAKE_SSH_STATE", stateDir);

    char fakeSshPath[1024];
    FormatNativePath(FAKE_SSH_PATH, fakeSshPath, sizeof(fakeSshPath));

    RecordingObserver observer;
    {
        Server::LinkTable table(observer, Base::TextView::FromCString(fakeSshPath), "0.1.0", 200);

        Server::RouterLink* first = nullptr;
        Server::RouterLink* second = nullptr;
        Base::Status st1 = table.Acquire(
            Base::TextView::FromCString("root@192.168.1.1:22"),
            Base::TextView::FromCString("root@192.168.1.1"),
            Base::TextView::FromCString("192.168.1.1"),
            22,
            first);
        CHECK(st1.IsOk());
        CHECK(first != nullptr);
        if (first == nullptr) {
            Support::SetTestEnvironment("FAKE_SSH_STATE", nullptr);
            Support::RemoveTestDirectory(stateDir);
            return;
        }
        CHECK(first->WaitSettled(5000));

        Base::Status st2 = table.Acquire(
            Base::TextView::FromCString("root@192.168.1.1:22"),
            Base::TextView::FromCString("root@192.168.1.1"),
            Base::TextView::FromCString("192.168.1.1"),
            22,
            second);
        CHECK(st2.IsOk());
        CHECK(first == second);

        uint64_t linkId = first->Id();
        table.AddCall(linkId);
        CHECK(!table.CloseIfUnused(first, 0));
        table.RemoveCall(linkId);

        // 引用数大于 0 时，即使空闲超时也不删除
        Platform::Event sleeper(true);
        (void)sleeper.Wait(300);
        table.Maintain(Platform::NowMs());
        Server::RouterLink* stillThere = table.AcquireById(linkId);
        CHECK(stillThere == first);
        if (stillThere != nullptr) {
            table.Release(stillThere);
        }

        // 归还全部引用后，空闲超时会关闭并删除
        table.Release(second);
        table.Release(first);
        (void)sleeper.Wait(300);
        table.Maintain(Platform::NowMs());
        (void)sleeper.Wait(200);
        table.Maintain(Platform::NowMs());
        CHECK(table.AcquireById(linkId) == nullptr);

        // StopAll 后没有连接，且拒绝新建
        table.StopAll();
        Server::RouterLink* afterStop = nullptr;
        CHECK(!table.Acquire(
            Base::TextView::FromCString("root@192.168.1.2:22"),
            Base::TextView::FromCString("root@192.168.1.2"),
            Base::TextView::FromCString("192.168.1.2"),
            22,
            afterStop).IsOk());
    }
    CHECK_INT(1, static_cast<int>(observer.DisconnectCount()));

    // 17 个不同 key 依次 Acquire、WaitSettled、Release 全部成功
    {
        Server::LinkTable evictTable(observer, Base::TextView::FromCString(fakeSshPath), "0.1.0", 60000);
        for (int index = 0; index < 17; ++index) {
            char key[64];
            char target[64];
            char host[64];
            (void)snprintf(key, sizeof(key), "root@192.168.10.%d:22", index + 1);
            (void)snprintf(target, sizeof(target), "root@192.168.10.%d", index + 1);
            (void)snprintf(host, sizeof(host), "192.168.10.%d", index + 1);
            Server::RouterLink* link = nullptr;
            CHECK(evictTable.Acquire(
                Base::TextView::FromCString(key),
                Base::TextView::FromCString(target),
                Base::TextView::FromCString(host),
                22,
                link).IsOk());
            CHECK(link != nullptr);
            if (link != nullptr) {
                CHECK(link->WaitSettled(5000));
                evictTable.Release(link);
            }
        }
        evictTable.StopAll();
    }

    // 32 个线程同时 Acquire/Release 4 个地址，没有崩溃、没有多余的连接
    char concStateDir[1024];
    CHECK(Support::CreateTestDirectory(concStateDir, sizeof(concStateDir)));
    Support::SetTestEnvironment("FAKE_SSH_STATE", concStateDir);
    RecordingObserver concObserver;
    {
        Server::LinkTable concTable(concObserver, Base::TextView::FromCString(fakeSshPath), "0.1.0", 60000);
        const size_t THREAD_COUNT = 32;
        Platform::Thread threads[THREAD_COUNT];
        WorkerContext contexts[THREAD_COUNT];
        for (size_t index = 0; index < THREAD_COUNT; ++index) {
            contexts[index].table = &concTable;
            contexts[index].workerIndex = index;
            contexts[index].allOk = false;
            CHECK(threads[index].Start(ConcurrentWorker, &contexts[index]).IsOk());
        }
        for (size_t index = 0; index < THREAD_COUNT; ++index) {
            CHECK(threads[index].Join(15000));
            CHECK(contexts[index].allOk);
        }
        concTable.StopAll();
    }
    CHECK(CountStartedLines(concStateDir) <= 4);

    Support::SetTestEnvironment("FAKE_SSH_STATE", nullptr);
    Support::RemoveTestDirectory(concStateDir);
    Support::RemoveTestDirectory(stateDir);
}
