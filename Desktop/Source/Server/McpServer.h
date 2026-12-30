// 电脑端 MCP 服务：读取客户端请求，按需连接路由器并转发工具调用，收集应答写回标准输出。
// SPDX-License-Identifier: GPL-3.0-only
#pragma once

#include "Base/Arena.h"
#include "Base/TextView.h"
#include "Platform/Stream.h"
#include "Platform/Thread.h"
#include "Server/LinkTable.h"
#include "Server/RouterLink.h"
#include "Text/JsonTree.h"

#include <stddef.h>
#include <stdint.h>

namespace Server {

// MCP 服务配置参数
struct ServerSettings {
    Base::TextView sshProgram;
    const char* version;
    bool allowPublic;
    uint32_t callTimeoutSeconds;
    uint64_t idleCloseMs;
};

// 电脑端 MCP 服务：从 input 按行读客户端消息，按需转发给路由器，应答写到 output
class McpServer : public LinkObserver {
public:
    McpServer(const ServerSettings& serverSettings, Platform::Stream input, Platform::Stream output);
    ~McpServer();
    McpServer(const McpServer&) = delete;
    McpServer& operator=(const McpServer&) = delete;

    // 运行到输入结束，返回进程退出码
    int Run();
    void OnMessage(uint64_t linkId, int64_t requestId, const Text::JsonNode& message) override;
    void OnDisconnected(uint64_t linkId, Base::TextView reason) override;

private:
    static const size_t MAX_PENDING_CALLS = 32;

    // 等待中的工具调用槽位
    struct PendingCall {
        bool active;
        bool threadRunning;
        bool cancelled;
        bool sendAttempted;
        int64_t forwardId;
        uint64_t linkId;
        bool isModern;
        bool isReadOnly;
        uint16_t port;
        bool hasIp;
        uint8_t ipBytes[16];
        bool ipIsV6;
        uint64_t sentMs;
        uint64_t deadlineMs;
        char* clientIdRaw;
        size_t clientIdLength;
        char* toolName;
        size_t toolNameLength;
        char* argumentsJson;
        size_t argumentsJsonLength;
        char* routerRaw;
        size_t routerRawLength;
        char* userText;
        size_t userLength;
        char* hostText;
        size_t hostLength;
        char* zoneText;
        size_t zoneLength;
        char* keyText;
        size_t keyLength;
        char* clientNameText;
        size_t clientNameLength;
    };

    // 传入调用线程的参数
    struct CallThreadArg {
        McpServer* server;
        size_t slotIndex;
    };

    // 定时线程入口
    static void TimerThreadEntry(void* parameter);
    // 调用线程入口
    static void CallThreadEntry(void* parameter);
    // 定时维护连接表与检查调用超时
    void RunTimerLoop();
    // 执行单个工具调用
    void RunCallSlot(size_t slotIndex);
    // 停止服务并回收所有线程与连接
    void Shutdown();
    // 处理单行输入
    void HandleLine(Base::Arena& arena, Base::TextView line);
    // 处理新版协议请求
    void HandleModernRequest(Base::Arena& arena, const Text::JsonNode* idNode, Base::TextView method, const Text::JsonNode* paramsNode);
    // 处理旧版协议请求
    void HandleLegacyRequest(Base::Arena& arena, const Text::JsonNode* idNode, Base::TextView method, const Text::JsonNode* paramsNode);
    // 处理 tools/list
    void HandleToolsList(Base::Arena& arena, const Text::JsonNode* idNode, bool isModern, const Text::JsonNode* paramsNode);
    // 处理 tools/call
    void HandleToolsCall(Base::Arena& arena, const Text::JsonNode* idNode, bool isModern, Base::TextView clientName, const Text::JsonNode* paramsNode);
    // 记录旧版客户端名字
    void RememberLegacyClientName(Base::TextView name);
    // 向标准输出写一行 JSON
    void WriteOutputLine(Base::TextView line);
    // 写错误应答到标准输出
    void SendError(Base::Arena& arena, const Text::JsonNode* idNode, bool sendId, int64_t errorCode, const char* message);
    // 写工具失败应答到标准输出
    void SendToolFailure(Base::Arena& arena, Base::TextView idRaw, bool isModern, Base::TextView routerName, Base::TextView message);
    // 释放槽位堆内存（不销毁线程对象）
    static void FreeSlotStrings(PendingCall& slot);
    // 把槽位内容转移到 snapshot 并清空原槽位指针
    static void MoveSlot(PendingCall& slot, PendingCall& snapshot);
    // 按客户端 id 原文取消等待项
    void CancelPendingByClientId(Base::TextView clientIdRaw);
    // 尝试完成并取出槽位（按 forwardId 和 linkId 匹配）
    bool TryTakeByForwardId(int64_t forwardId, uint64_t linkId, PendingCall& outSnapshot);
    // 按槽位索引完成并取出槽位
    bool TryTakeBySlotIndex(size_t slotIndex, PendingCall& outSnapshot);
    // 复制文本到堆内存
    static char* DuplicateText(Base::TextView text, size_t& outLength);

    ServerSettings settings;
    Platform::Stream inputStream;
    Platform::Stream outputStream;
    Platform::Mutex outputLock;
    Platform::Mutex pendingLock;
    Platform::Mutex clientLock;
    Platform::Event timerStopEvent;
    Platform::Event allDoneEvent;
    Platform::Thread timerThread;
    LinkTable linkTable;

    Base::Arena toolsArena;
    const Text::JsonNode* builtinTools;
    PendingCall pendingCalls[MAX_PENDING_CALLS];
    Platform::Thread workerThreads[MAX_PENDING_CALLS];
    CallThreadArg threadArgs[MAX_PENDING_CALLS];
    int64_t nextForwardId;
    bool legacyInitialized;
    bool shutdownCalled;
    char legacyClientName[65];
};

}
