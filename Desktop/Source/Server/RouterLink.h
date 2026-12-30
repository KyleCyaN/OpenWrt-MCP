// 路由器连接：在独立线程中通过 ssh 连接单台路由器、完成握手、转发请求并记录状态。
// SPDX-License-Identifier: GPL-3.0-only
#pragma once

#include "Base/Arena.h"
#include "Base/Status.h"
#include "Base/TextView.h"
#include "Platform/ChildProcess.h"
#include "Platform/Thread.h"
#include "Text/JsonTree.h"

#include <stddef.h>
#include <stdint.h>

namespace Server {

// 连接状态
enum class LinkState { CONNECTING, ONLINE, CLOSED };

// 连接的回调
class LinkObserver {
public:
    // 在连接的线程里调用，message 只在调用期间有效
    virtual void OnMessage(uint64_t linkId, int64_t requestId, const Text::JsonNode& message) = 0;
    // 状态已经是 CLOSED
    virtual void OnDisconnected(uint64_t linkId, Base::TextView reason) = 0;
protected:
    ~LinkObserver() = default;
};

// 连接参数；文本在构造时复制
struct LinkSettings {
    uint64_t linkId;
    Base::TextView key;
    Base::TextView target;
    Base::TextView host;
    uint16_t port;
    Base::TextView sshProgram;
    const char* version;
};

// 转发请求的编号从这里开始，小于它的编号由连接自己使用
const int64_t FIRST_FORWARD_ID = 1000;

// 单次路由器连接：自己的线程里启动 ssh、握手、读应答，断开后不重连
class RouterLink {
public:
    RouterLink(const LinkSettings& linkSettings, LinkObserver& linkObserver);
    ~RouterLink();
    RouterLink(const RouterLink&) = delete;
    RouterLink& operator=(const RouterLink&) = delete;

    // 启动连接线程
    [[nodiscard]] Base::Status Start();
    // 要求停止并结束 ssh，不等待
    void RequestStop();
    // 等连接线程结束，超时返回 false
    bool Join(uint32_t timeoutMs);
    // 等连接成功或失败
    bool WaitSettled(uint32_t timeoutMs);
    // 当前连接状态
    LinkState State();
    // 连接编号
    uint64_t Id() const;
    // 连接唯一标识
    Base::TextView Key() const;
    // 不在线时一个字节也不发，返回 UNAVAILABLE "router is offline"；写到一半失败返回 INTERNAL "connection lost while sending"
    [[nodiscard]] Base::Status Send(Base::TextView line);
    // 以 reason 为原因断开
    void Reset(const char* reason);
    // 检查握手期限
    void CheckDeadline(uint64_t nowMs);
    // 最近一次收到任何一行的时刻
    uint64_t LastReceiveMs();
    // 连接成功的时刻，没有成功过是 0
    uint64_t OnlineSinceMs();
    // 路由器是否提供这个工具
    bool OffersTool(Base::TextView toolName);
    // 失败说明；还没有时长度为 0
    [[nodiscard]] Base::Status CopyFailure(Base::Arena& arena, Base::TextView& failure);

private:
    // 连接线程入口
    static void ThreadEntry(void* parameter);
    // 标准错误读取线程入口
    static void ErrorThreadEntry(void* parameter);
    // 连接主流程
    void RunSession();
    // 读标准错误，只保留最后 4096 字节
    void ReadErrorLoop();
    // 发送握手请求
    bool SendHandshake();
    // 处理从路由器收到的一行文本，返回是否继续读取
    bool HandleLine(Base::TextView line, Base::Arena& lineArena);
    // 在 stateLock 下记录断开原因（已有原因时不覆盖）
    void RecordDisconnectReasonLocked(Base::TextView reason);
    // 复制文本到堆内存
    static char* DuplicateText(Base::TextView text, size_t& outLength);

    uint64_t id;
    char* keyText;
    size_t keyLength;
    char* targetText;
    size_t targetLength;
    char* hostText;
    size_t hostLength;
    uint16_t port;
    char* sshProgramText;
    size_t sshProgramLength;
    char* versionText;
    size_t versionLength;

    LinkObserver& observer;
    Platform::Mutex sendLock;
    Platform::Mutex stateLock;
    Platform::Event settledEvent;
    Platform::Thread workerThread;
    Platform::ChildProcess child;

    LinkState state;
    bool stopRequested;
    bool childRunning;
    uint64_t handshakeDeadlineMs;
    uint64_t lastReceiveMs;
    uint64_t onlineSinceMs;
    char disconnectReasonBuffer[512];
    size_t disconnectReasonLength;
    char* failureText;
    size_t failureLength;
    char* toolsRaw;
    size_t toolsRawLength;
    char errorTailBuffer[4096];
    size_t errorTailLength;
};

}
