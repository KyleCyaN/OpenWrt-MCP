// 电脑端 MCP 服务整体测试：通过 FakeSsh 启动真实的 openwrt-mcp 并验证全部协议、连接池、容错与命令行行为。
// SPDX-License-Identifier: GPL-3.0-only
#include "Base/Arena.h"
#include "Base/Array.h"
#include "Base/Status.h"
#include "Base/TextBuffer.h"
#include "Base/TextView.h"
#include "Json/JsonWriter.h"
#include "Platform/ChildProcess.h"
#include "Platform/LineReader.h"
#include "Platform/Thread.h"
#include "Support/TestDirectory.h"
#include "Support/TestFramework.h"
#include "Text/JsonTree.h"

#include <stddef.h>
#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>

namespace {

const uint32_t DEFAULT_WAIT_MS = 15000;
const size_t MAX_STORED_LINES = 256;
const size_t LINE_READER_MAX_BYTES = 1024 * 1024;
const size_t TEST_ARENA_MAX_BYTES = 64 * 1024 * 1024;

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

// 统计状态目录下指定文件的行数
size_t CountStateLines(const char* stateDir, const char* fileName)
{
    char path[1024];
    int written = snprintf(path, sizeof(path), "%s/%s", stateDir, fileName);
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

// 检查状态目录下指定文件是否存在
bool StateFileExists(const char* stateDir, const char* fileName)
{
    char path[1024];
    int written = snprintf(path, sizeof(path), "%s/%s", stateDir, fileName);
    if (written <= 0 || static_cast<size_t>(written) >= sizeof(path)) {
        return false;
    }
    FILE* file = fopen(path, "rb");
    if (file == nullptr) {
        return false;
    }
    (void)fclose(file);
    return true;
}

// 在状态目录下创建空标记文件
bool CreateStateFile(const char* stateDir, const char* fileName)
{
    char path[1024];
    int written = snprintf(path, sizeof(path), "%s/%s", stateDir, fileName);
    if (written <= 0 || static_cast<size_t>(written) >= sizeof(path)) {
        return false;
    }
    FILE* file = fopen(path, "wb");
    if (file == nullptr) {
        return false;
    }
    (void)fclose(file);
    return true;
}

// 按 '>' 分隔的路径查找 JSON 对象成员
const Text::JsonNode* FindPath(const Text::JsonNode* node, const char* path)
{
    if (node == nullptr || path == nullptr) {
        return nullptr;
    }
    const char* cursor = path;
    while (*cursor != '\0') {
        if (node == nullptr || node->type != Text::NodeType::OBJECT) {
            return nullptr;
        }
        const char* sep = strchr(cursor, '>');
        size_t segLen = (sep != nullptr) ? static_cast<size_t>(sep - cursor) : strlen(cursor);
        char segment[128];
        if (segLen == 0 || segLen >= sizeof(segment)) {
            return nullptr;
        }
        memcpy(segment, cursor, segLen);
        segment[segLen] = '\0';
        node = node->Find(segment);
        if (sep == nullptr) {
            break;
        }
        cursor = sep + 1;
    }
    return node;
}

// 判断节点是否为指定整数
bool IntIs(const Text::JsonNode* node, int64_t expected)
{
    int64_t value = 0;
    return node != nullptr && node->GetInt64(value) && value == expected;
}

// 判断节点是否为指定文本
bool TextIs(const Text::JsonNode* node, const char* expected)
{
    return node != nullptr &&
           node->type == Text::NodeType::TEXT &&
           node->text.Equals(Base::TextView::FromCString(expected));
}

// 检查 TextView 是否包含子串
bool ContainsText(Base::TextView haystack, const char* needle)
{
    Base::TextView needleView = Base::TextView::FromCString(needle);
    if (needleView.length == 0) {
        return true;
    }
    if (haystack.length < needleView.length) {
        return false;
    }
    for (size_t index = 0; index <= haystack.length - needleView.length; ++index) {
        if (memcmp(haystack.data + index, needleView.data, needleView.length) == 0) {
            return true;
        }
    }
    return false;
}

// 检查 tools/call 应答的 result>content 中任意一项文本是否包含指定子串
bool ResultContains(const Text::JsonNode* resp, const char* needle)
{
    const Text::JsonNode* content = FindPath(resp, "result>content");
    if (content == nullptr || content->type != Text::NodeType::ARRAY) {
        return false;
    }
    for (const Text::JsonNode* item = content->firstChild; item != nullptr; item = item->next) {
        const Text::JsonNode* textNode = FindPath(item, "text");
        if (textNode != nullptr && textNode->type == Text::NodeType::TEXT && ContainsText(textNode->text, needle)) {
            return true;
        }
    }
    return false;
}

// 检查 result>isError 是否为 true
bool IsResultError(const Text::JsonNode* resp)
{
    const Text::JsonNode* errNode = FindPath(resp, "result>isError");
    return errNode != nullptr && errNode->type == Text::NodeType::BOOLEAN && errNode->boolean;
}

// 检查 result>isError 存在、为布尔值且为 false
bool IsResultOk(const Text::JsonNode* resp)
{
    const Text::JsonNode* errNode = FindPath(resp, "result>isError");
    return errNode != nullptr && errNode->type == Text::NodeType::BOOLEAN && !errNode->boolean;
}

// 测试会话辅助类：管理临时状态目录、openwrt-mcp 子进程和异步输出读取
class ServerHarness {
public:
    ServerHarness()
        : started(false),
          lineEvent(false),
          lineCount(0),
          readEnded(false)
    {
        stateDir[0] = '\0';
        for (size_t index = 0; index < MAX_STORED_LINES; ++index) {
            lines[index] = nullptr;
            lineLengths[index] = 0;
        }
    }

    ~ServerHarness()
    {
        Stop();
        for (size_t index = 0; index < lineCount; ++index) {
            free(lines[index]);
            lines[index] = nullptr;
        }
        Support::SetTestEnvironment("FAKE_SSH_STATE", nullptr);
        if (stateDir[0] != '\0') {
            Support::RemoveTestDirectory(stateDir);
        }
    }

    ServerHarness(const ServerHarness&) = delete;
    ServerHarness& operator=(const ServerHarness&) = delete;

    // 启动 openwrt-mcp stdio 进程
    bool Start(int timeoutSeconds = 0, bool allowPublic = false, int idleMs = 0)
    {
        if (!Support::CreateTestDirectory(stateDir, sizeof(stateDir))) {
            return false;
        }
        Support::SetTestEnvironment("FAKE_SSH_STATE", stateDir);

        char desktopPath[1024];
        char fakeSshPath[1024];
        FormatNativePath(DESKTOP_PROGRAM_PATH, desktopPath, sizeof(desktopPath));
        FormatNativePath(FAKE_SSH_PATH, fakeSshPath, sizeof(fakeSshPath));

        Base::Arena argArena(4096, 16384);
        Base::Array<Base::TextView> args(argArena);
        (void)args.Push(Base::TextView::FromCString(desktopPath));
        (void)args.Push(Base::TextView::FromCString("--ssh"));
        (void)args.Push(Base::TextView::FromCString(fakeSshPath));

        char timeoutBuf[32];
        if (timeoutSeconds > 0) {
            (void)snprintf(timeoutBuf, sizeof(timeoutBuf), "%d", timeoutSeconds);
            (void)args.Push(Base::TextView::FromCString("--timeout"));
            (void)args.Push(Base::TextView::FromCString(timeoutBuf));
        }
        if (allowPublic) {
            (void)args.Push(Base::TextView::FromCString("--allow-public"));
        }
        char idleBuf[32];
        if (idleMs > 0) {
            (void)snprintf(idleBuf, sizeof(idleBuf), "%d", idleMs);
            (void)args.Push(Base::TextView::FromCString("--idle-ms"));
            (void)args.Push(Base::TextView::FromCString(idleBuf));
        }
        (void)args.Push(Base::TextView::FromCString("stdio"));

        if (!child.Start(args).IsOk()) {
            return false;
        }
        if (!readerThread.Start(ReaderEntry, this).IsOk()) {
            child.Terminate();
            child.Close();
            return false;
        }
        started = true;
        return true;
    }

    // 停止进程并回收线程
    void Stop()
    {
        if (!started) {
            return;
        }
        child.Terminate();
        (void)readerThread.Join(5000);
        child.Close();
        started = false;
    }

    // 发送一行 JSON-RPC 消息
    bool SendLine(Base::TextView line)
    {
        return child.WriteLine(line).IsOk();
    }

    // 发送 initialize 请求并等待应答
    bool SendInitialize(int64_t id, Base::Arena& arena, const Text::JsonNode*& outResponse)
    {
        outResponse = nullptr;
        Base::TextBuffer buf(arena, 4096);
        Json::JsonWriter writer(buf);
        (void)writer.BeginObject();
        (void)writer.Key("jsonrpc");
        (void)writer.Text(Base::TextView::FromCString("2.0"));
        (void)writer.Key("id");
        (void)writer.Int64(id);
        (void)writer.Key("method");
        (void)writer.Text(Base::TextView::FromCString("initialize"));
        (void)writer.Key("params");
        (void)writer.BeginObject();
        (void)writer.Key("protocolVersion");
        (void)writer.Text(Base::TextView::FromCString("2025-11-25"));
        (void)writer.Key("capabilities");
        (void)writer.BeginObject();
        (void)writer.EndObject();
        (void)writer.Key("clientInfo");
        (void)writer.BeginObject();
        (void)writer.Key("name");
        (void)writer.Text(Base::TextView::FromCString("test-client"));
        (void)writer.Key("version");
        (void)writer.Text(Base::TextView::FromCString("1.0"));
        (void)writer.EndObject();
        (void)writer.EndObject();
        (void)writer.EndObject();
        if (!writer.Finish().IsOk() || !SendLine(buf.View())) {
            return false;
        }
        return WaitForId(id, DEFAULT_WAIT_MS, arena, outResponse);
    }

    // 发送 tools/call（不等待应答）
    bool PostToolCall(int64_t id, const char* toolName, const char* router, const char* behavior)
    {
        Base::Arena arena(4096, 32768);
        Base::TextBuffer buf(arena, 16384);
        Json::JsonWriter writer(buf);
        (void)writer.BeginObject();
        (void)writer.Key("jsonrpc");
        (void)writer.Text(Base::TextView::FromCString("2.0"));
        (void)writer.Key("id");
        (void)writer.Int64(id);
        (void)writer.Key("method");
        (void)writer.Text(Base::TextView::FromCString("tools/call"));
        (void)writer.Key("params");
        (void)writer.BeginObject();
        (void)writer.Key("name");
        (void)writer.Text(Base::TextView::FromCString(toolName));
        (void)writer.Key("arguments");
        (void)writer.BeginObject();
        if (router != nullptr) {
            (void)writer.Key("router");
            (void)writer.Text(Base::TextView::FromCString(router));
        }
        if (behavior != nullptr) {
            (void)writer.Key("behavior");
            (void)writer.Text(Base::TextView::FromCString(behavior));
        }
        (void)writer.EndObject();
        (void)writer.EndObject();
        (void)writer.EndObject();
        return writer.Finish().IsOk() && SendLine(buf.View());
    }

    // 发送 tools/call 并等待应答
    bool CallTool(
        int64_t id,
        const char* toolName,
        const char* router,
        const char* behavior,
        Base::Arena& arena,
        const Text::JsonNode*& outResponse,
        uint32_t timeoutMs = DEFAULT_WAIT_MS)
    {
        outResponse = nullptr;
        if (!PostToolCall(id, toolName, router, behavior)) {
            return false;
        }
        return WaitForId(id, timeoutMs, arena, outResponse);
    }

    // 发送 notifications/cancelled
    bool SendCancel(int64_t requestId)
    {
        Base::Arena arena(2048, 8192);
        Base::TextBuffer buf(arena, 4096);
        Json::JsonWriter writer(buf);
        (void)writer.BeginObject();
        (void)writer.Key("jsonrpc");
        (void)writer.Text(Base::TextView::FromCString("2.0"));
        (void)writer.Key("method");
        (void)writer.Text(Base::TextView::FromCString("notifications/cancelled"));
        (void)writer.Key("params");
        (void)writer.BeginObject();
        (void)writer.Key("requestId");
        (void)writer.Int64(requestId);
        (void)writer.EndObject();
        (void)writer.EndObject();
        return writer.Finish().IsOk() && SendLine(buf.View());
    }

    // 按指定 id 等待应答
    bool WaitForId(int64_t targetId, uint32_t timeoutMs, Base::Arena& arena, const Text::JsonNode*& outNode)
    {
        outNode = nullptr;
        uint64_t deadline = Platform::NowMs() + timeoutMs;
        size_t scanned = 0;
        for (;;) {
            {
                Platform::MutexLock guard(linesLock);
                while (scanned < lineCount) {
                    Base::TextView view{lines[scanned], lineLengths[scanned]};
                    scanned += 1;
                    const Text::JsonNode* parsed = nullptr;
                    if (Text::ParseJson(arena, view, parsed).IsOk() && parsed != nullptr && parsed->type == Text::NodeType::OBJECT) {
                        const Text::JsonNode* idNode = parsed->Find("id");
                        int64_t parsedId = 0;
                        if (idNode != nullptr && idNode->GetInt64(parsedId) && parsedId == targetId) {
                            outNode = parsed;
                            return true;
                        }
                    }
                }
                if (readEnded) {
                    return false;
                }
            }
            uint64_t now = Platform::NowMs();
            if (now >= deadline) {
                return false;
            }
            uint32_t remain = static_cast<uint32_t>(deadline - now);
            (void)lineEvent.Wait(remain > 200 ? 200 : remain);
        }
    }

    // 等待第 targetCount 行输出
    bool WaitForLineCount(size_t targetCount, uint32_t timeoutMs, Base::Arena& arena, const Text::JsonNode*& outNode)
    {
        outNode = nullptr;
        uint64_t deadline = Platform::NowMs() + timeoutMs;
        for (;;) {
            {
                Platform::MutexLock guard(linesLock);
                if (lineCount >= targetCount) {
                    Base::TextView view{lines[targetCount - 1], lineLengths[targetCount - 1]};
                    return Text::ParseJson(arena, view, outNode).IsOk() && outNode != nullptr;
                }
                if (readEnded) {
                    return false;
                }
            }
            uint64_t now = Platform::NowMs();
            if (now >= deadline) {
                return false;
            }
            uint32_t remain = static_cast<uint32_t>(deadline - now);
            (void)lineEvent.Wait(remain > 200 ? 200 : remain);
        }
    }

    // 等待输出流读到 END
    bool WaitForReadEnd(uint32_t timeoutMs)
    {
        uint64_t deadline = Platform::NowMs() + timeoutMs;
        for (;;) {
            {
                Platform::MutexLock guard(linesLock);
                if (readEnded) {
                    return true;
                }
            }
            uint64_t now = Platform::NowMs();
            if (now >= deadline) {
                return false;
            }
            uint32_t remain = static_cast<uint32_t>(deadline - now);
            (void)lineEvent.Wait(remain > 200 ? 200 : remain);
        }
    }

    // 等待子进程退出
    bool WaitForExit(uint32_t timeoutMs, int& exitCode)
    {
        return child.WaitForExit(timeoutMs, exitCode);
    }

    const char* StateDir() const { return stateDir; }

private:
    static void ReaderEntry(void* parameter)
    {
        static_cast<ServerHarness*>(parameter)->ReadLoop();
    }

    void ReadLoop()
    {
        Platform::LineReader reader(child.OutputStream(), LINE_READER_MAX_BYTES);
        Base::TextView line{nullptr, 0};
        while (reader.ReadLine(line) == Platform::ReadResult::LINE) {
            char* copy = static_cast<char*>(malloc(line.length + 1));
            if (copy != nullptr) {
                if (line.length > 0) {
                    memcpy(copy, line.data, line.length);
                }
                copy[line.length] = '\0';
            }
            Platform::MutexLock guard(linesLock);
            if (lineCount < MAX_STORED_LINES && copy != nullptr) {
                lines[lineCount] = copy;
                lineLengths[lineCount] = line.length;
                lineCount += 1;
            } else {
                free(copy);
            }
            lineEvent.Set();
        }
        Platform::MutexLock guard(linesLock);
        readEnded = true;
        lineEvent.Set();
    }

    bool started;
    char stateDir[1024];
    Platform::ChildProcess child;
    Platform::Thread readerThread;
    Platform::Mutex linesLock;
    Platform::Event lineEvent;
    char* lines[MAX_STORED_LINES];
    size_t lineLengths[MAX_STORED_LINES];
    size_t lineCount;
    bool readEnded;
};

// 运行命令行子进程并等待退出，返回退出码并可选收集标准输出
bool RunCommandExpectExit(const Base::Array<Base::TextView>& args, int& exitCode, char* stdoutBuffer = nullptr, size_t stdoutCapacity = 0)
{
    Platform::ChildProcess proc;
    if (!proc.Start(args).IsOk()) {
        return false;
    }
    if (stdoutBuffer != nullptr && stdoutCapacity > 0) {
        size_t total = 0;
        for (;;) {
            char chunk[512];
            size_t got = 0;
            Platform::ReadStatus rs = Platform::ReadStream(proc.OutputStream(), chunk, sizeof(chunk), got);
            if (rs != Platform::ReadStatus::DATA || got == 0) {
                break;
            }
            size_t copyLen = (total + got < stdoutCapacity - 1) ? got : (stdoutCapacity - 1 - total);
            if (copyLen > 0) {
                memcpy(stdoutBuffer + total, chunk, copyLen);
                total += copyLen;
            }
        }
        stdoutBuffer[total] = '\0';
    }
    bool exited = proc.WaitForExit(10000, exitCode);
    proc.Close();
    return exited;
}

}

// 1. 旧版协议：initialize(2025-11-25)、tools/list（至少 60 个，第一个参数是 router 且必填，没有 router_list），不启动 ssh
TEST_CASE(McpServerLegacyInitializeAndToolsList)
{
    ServerHarness harness;
    CHECK(harness.Start());

    Base::Arena arena(16384, TEST_ARENA_MAX_BYTES);
    const Text::JsonNode* initResp = nullptr;
    CHECK(harness.SendInitialize(1, arena, initResp));
    CHECK(initResp != nullptr);
    if (initResp == nullptr) {
        return;
    }
    CHECK(TextIs(FindPath(initResp, "result>protocolVersion"), "2025-11-25"));
    CHECK(TextIs(FindPath(initResp, "result>serverInfo>name"), "openwrt-mcp"));
    const Text::JsonNode* capTools = FindPath(initResp, "result>capabilities>tools");
    CHECK(capTools != nullptr && capTools->type == Text::NodeType::OBJECT && capTools->firstChild == nullptr);

    CHECK(harness.SendLine(Base::TextView::FromCString("{\"jsonrpc\":\"2.0\",\"id\":2,\"method\":\"tools/list\",\"params\":{}}")));
    const Text::JsonNode* listResp = nullptr;
    CHECK(harness.WaitForId(2, DEFAULT_WAIT_MS, arena, listResp));
    CHECK(listResp != nullptr);
    if (listResp == nullptr) {
        return;
    }
    const Text::JsonNode* tools = FindPath(listResp, "result>tools");
    CHECK(tools != nullptr && tools->type == Text::NodeType::ARRAY);
    if (tools == nullptr) {
        return;
    }

    size_t toolCount = 0;
    bool hasRouterList = false;
    for (const Text::JsonNode* tool = tools->firstChild; tool != nullptr; tool = tool->next) {
        toolCount += 1;
        if (TextIs(FindPath(tool, "name"), "router_list")) {
            hasRouterList = true;
        }
        const Text::JsonNode* props = FindPath(tool, "inputSchema>properties");
        CHECK(props != nullptr && props->type == Text::NodeType::OBJECT && props->firstChild != nullptr);
        if (props != nullptr && props->firstChild != nullptr) {
            CHECK(props->firstChild->name.Equals(Base::TextView::FromCString("router")));
        }
        const Text::JsonNode* required = FindPath(tool, "inputSchema>required");
        CHECK(required != nullptr && required->type == Text::NodeType::ARRAY);
        if (required != nullptr) {
            CHECK(TextIs(required->firstChild, "router"));
        }
    }
    CHECK(toolCount >= 60);
    CHECK(!hasRouterList);
    CHECK(!StateFileExists(harness.StateDir(), "started.txt"));
}

// 2. 新版协议：server/discover、tools/list、tools/call、缺少 clientCapabilities、不支持的版本、无 _meta
TEST_CASE(McpServerDiscoverProtocolAndErrors)
{
    ServerHarness harness;
    CHECK(harness.Start());

    Base::Arena arena(16384, TEST_ARENA_MAX_BYTES);

    // 有 protocolVersion 没有 clientCapabilities -> -32602
    CHECK(harness.SendLine(Base::TextView::FromCString(
        "{\"jsonrpc\":\"2.0\",\"id\":1,\"method\":\"server/discover\",\"params\":{\"_meta\":{\"io.modelcontextprotocol/protocolVersion\":\"2026-07-28\"}}}")));
    const Text::JsonNode* missingCap = nullptr;
    CHECK(harness.WaitForId(1, DEFAULT_WAIT_MS, arena, missingCap));
    CHECK(IntIs(FindPath(missingCap, "error>code"), -32602));

    // 版本 1999-01-01 -> -32022，error>data>requested 是 1999-01-01
    CHECK(harness.SendLine(Base::TextView::FromCString(
        "{\"jsonrpc\":\"2.0\",\"id\":2,\"method\":\"server/discover\",\"params\":{\"_meta\":{\"io.modelcontextprotocol/protocolVersion\":\"1999-01-01\",\"io.modelcontextprotocol/clientCapabilities\":{}}}}")));
    const Text::JsonNode* badVer = nullptr;
    CHECK(harness.WaitForId(2, DEFAULT_WAIT_MS, arena, badVer));
    CHECK(IntIs(FindPath(badVer, "error>code"), -32022));
    CHECK(TextIs(FindPath(badVer, "error>data>requested"), "1999-01-01"));

    // 正确的 server/discover -> resultType 是 complete
    CHECK(harness.SendLine(Base::TextView::FromCString(
        "{\"jsonrpc\":\"2.0\",\"id\":3,\"method\":\"server/discover\",\"params\":{\"_meta\":{\"io.modelcontextprotocol/protocolVersion\":\"2026-07-28\",\"io.modelcontextprotocol/clientCapabilities\":{},\"io.modelcontextprotocol/clientInfo\":{\"name\":\"modern-client\"}}}}")));
    const Text::JsonNode* okDisc = nullptr;
    CHECK(harness.WaitForId(3, DEFAULT_WAIT_MS, arena, okDisc));
    CHECK(TextIs(FindPath(okDisc, "result>resultType"), "complete"));
    CHECK(TextIs(FindPath(okDisc, "result>_meta>io.modelcontextprotocol/serverInfo>name"), "openwrt-mcp"));

    // 正确的 tools/list -> 至少 60 个工具
    CHECK(harness.SendLine(Base::TextView::FromCString(
        "{\"jsonrpc\":\"2.0\",\"id\":4,\"method\":\"tools/list\",\"params\":{\"_meta\":{\"io.modelcontextprotocol/protocolVersion\":\"2026-07-28\",\"io.modelcontextprotocol/clientCapabilities\":{},\"io.modelcontextprotocol/clientInfo\":{\"name\":\"modern-client\"}}}}")));
    const Text::JsonNode* listResp = nullptr;
    CHECK(harness.WaitForId(4, DEFAULT_WAIT_MS, arena, listResp));
    const Text::JsonNode* tools = FindPath(listResp, "result>tools");
    CHECK(tools != nullptr && tools->type == Text::NodeType::ARRAY);
    size_t count = 0;
    if (tools != nullptr) {
        for (const Text::JsonNode* item = tools->firstChild; item != nullptr; item = item->next) {
            count += 1;
        }
    }
    CHECK(count >= 60);

    // 正确的 tools/call -> 成功，client 是 modern-client
    CHECK(harness.SendLine(Base::TextView::FromCString(
        "{\"jsonrpc\":\"2.0\",\"id\":5,\"method\":\"tools/call\",\"params\":{\"_meta\":{\"io.modelcontextprotocol/protocolVersion\":\"2026-07-28\",\"io.modelcontextprotocol/clientCapabilities\":{},\"io.modelcontextprotocol/clientInfo\":{\"name\":\"modern-client\"}},\"name\":\"system_info\",\"arguments\":{\"router\":\"192.168.1.1\"}}}")));
    const Text::JsonNode* callResp = nullptr;
    CHECK(harness.WaitForId(5, DEFAULT_WAIT_MS, arena, callResp));
    CHECK(IsResultOk(callResp));
    CHECK(TextIs(FindPath(callResp, "result>structuredContent>result>client"), "modern-client"));

    // params 里没有 _meta 的 server/discover -> -32601
    CHECK(harness.SendLine(Base::TextView::FromCString(
        "{\"jsonrpc\":\"2.0\",\"id\":6,\"method\":\"server/discover\",\"params\":{\"version\":\"2026-07-28\"}}")));
    const Text::JsonNode* noMeta = nullptr;
    CHECK(harness.WaitForId(6, DEFAULT_WAIT_MS, arena, noMeta));
    CHECK(IntIs(FindPath(noMeta, "error>code"), -32601));
}

// 3 & 4 & 7. 直接用 IP、结构化应答、client 为 test-client 与连接复用
TEST_CASE(McpServerDirectIpTargetsAndReuse)
{
    ServerHarness harness;
    CHECK(harness.Start());

    Base::Arena arena(16384, TEST_ARENA_MAX_BYTES);
    const Text::JsonNode* resp = nullptr;
    CHECK(harness.SendInitialize(1, arena, resp));

    // 192.168.1.1 -> router root@192.168.1.1:22, target root@192.168.1.1, port 22, client test-client
    CHECK(harness.CallTool(2, "system_info", "192.168.1.1", "echo", arena, resp));
    CHECK(IsResultOk(resp));
    CHECK(TextIs(FindPath(resp, "result>structuredContent>router"), "root@192.168.1.1:22"));
    CHECK(TextIs(FindPath(resp, "result>structuredContent>result>target"), "root@192.168.1.1"));
    CHECK(IntIs(FindPath(resp, "result>structuredContent>result>port"), 22));
    CHECK(TextIs(FindPath(resp, "result>structuredContent>result>client"), "test-client"));
    CHECK(FindPath(resp, "result>structuredContent>result>arguments>router") == nullptr);
    CHECK(TextIs(FindPath(resp, "result>structuredContent>result>arguments>behavior"), "echo"));

    // root@192.168.1.1:22 复用同一条连接
    CHECK(harness.CallTool(3, "system_info", "root@192.168.1.1:22", "echo", arena, resp));
    CHECK(IsResultOk(resp));
    CHECK_INT(1, static_cast<int>(CountStateLines(harness.StateDir(), "started.txt")));

    // admin@10.0.0.2:2222
    CHECK(harness.CallTool(4, "system_info", "admin@10.0.0.2:2222", "echo", arena, resp));
    CHECK(IsResultOk(resp));
    CHECK(TextIs(FindPath(resp, "result>structuredContent>router"), "admin@10.0.0.2:2222"));
    CHECK(TextIs(FindPath(resp, "result>structuredContent>result>target"), "admin@10.0.0.2"));
    CHECK(IntIs(FindPath(resp, "result>structuredContent>result>port"), 2222));

    // [fe80::1%eth0]:2200
    CHECK(harness.CallTool(5, "system_info", "[fe80::1%eth0]:2200", "echo", arena, resp));
    CHECK(IsResultOk(resp));
    CHECK(TextIs(FindPath(resp, "result>structuredContent>router"), "root@[fe80::1%eth0]:2200"));
    CHECK(TextIs(FindPath(resp, "result>structuredContent>result>target"), "root@fe80::1%eth0"));
    CHECK(IntIs(FindPath(resp, "result>structuredContent>result>port"), 2200));

    // fd00::1
    CHECK(harness.CallTool(6, "system_info", "fd00::1", "echo", arena, resp));
    CHECK(IsResultOk(resp));
    CHECK(TextIs(FindPath(resp, "result>structuredContent>router"), "root@[fd00::1]:22"));
    CHECK(TextIs(FindPath(resp, "result>structuredContent>result>target"), "root@fd00::1"));

    // localhost -> 127.0.0.1 或 ::1
    CHECK(harness.CallTool(7, "system_info", "localhost", "echo", arena, resp));
    CHECK(IsResultOk(resp));
    const Text::JsonNode* localTarget = FindPath(resp, "result>structuredContent>result>target");
    CHECK(TextIs(localTarget, "root@127.0.0.1") || TextIs(localTarget, "root@::1"));
}

// 5. 公网地址默认拒绝（含关键文字），--allow-public 后允许
TEST_CASE(McpServerPublicAddressPolicy)
{
    {
        ServerHarness harness;
        CHECK(harness.Start(0, false, 0));
        Base::Arena arena(8192, TEST_ARENA_MAX_BYTES);
        const Text::JsonNode* resp = nullptr;
        CHECK(harness.SendInitialize(1, arena, resp));

        CHECK(harness.CallTool(2, "system_info", "8.8.8.8", "echo", arena, resp));
        CHECK(IsResultError(resp));
        CHECK(ResultContains(resp, "is not on a local network"));
        CHECK(ResultContains(resp, "--allow-public"));

        CHECK(harness.CallTool(3, "system_info", "::ffff:8.8.8.8", "echo", arena, resp));
        CHECK(IsResultError(resp));
        CHECK(ResultContains(resp, "is not on a local network"));
        CHECK(!StateFileExists(harness.StateDir(), "started.txt"));
    }
    {
        ServerHarness harness;
        CHECK(harness.Start(0, true, 0));
        Base::Arena arena(8192, TEST_ARENA_MAX_BYTES);
        const Text::JsonNode* resp = nullptr;
        CHECK(harness.SendInitialize(1, arena, resp));

        CHECK(harness.CallTool(2, "system_info", "8.8.8.8", "echo", arena, resp));
        CHECK(IsResultOk(resp));
        CHECK(TextIs(FindPath(resp, "result>structuredContent>result>target"), "root@8.8.8.8"));
    }
}

// 6 & 7. 非法 router 注入拦截、缺少/非文本 router、未知工具 -32602、未知主机名
TEST_CASE(McpServerInvalidRouterAndToolParams)
{
    ServerHarness harness;
    CHECK(harness.Start());

    Base::Arena arena(16384, TEST_ARENA_MAX_BYTES);
    const Text::JsonNode* resp = nullptr;
    CHECK(harness.SendInitialize(1, arena, resp));

    static const char* const BAD_ROUTERS[] = {
        "",
        "   ",
        "-oProxyCommand=id@192.168.1.1",
        "root@-oProxyCommand=id",
        "root@192.168.1.1 -oProxyCommand=id",
        "root@192.168.1.1;id",
        "root@192.168.1.1\nid",
        "root@192.168.1.1:0",
        "root@192.168.1.1:65536",
        "root@192.168.1.1:abc",
        "user name@192.168.1.1",
        "@192.168.1.1",
        "root@"
    };
    for (size_t index = 0; index < sizeof(BAD_ROUTERS) / sizeof(BAD_ROUTERS[0]); ++index) {
        int64_t reqId = static_cast<int64_t>(10 + index);
        CHECK(harness.CallTool(reqId, "system_info", BAD_ROUTERS[index], "echo", arena, resp));
        CHECK(IsResultError(resp));
        CHECK(ResultContains(resp, "invalid router address"));
    }

    // 缺少 router
    CHECK(harness.CallTool(100, "system_info", nullptr, "echo", arena, resp));
    CHECK(IsResultError(resp));
    CHECK(ResultContains(resp, "router is required"));

    // router 非文本
    CHECK(harness.SendLine(Base::TextView::FromCString(
        "{\"jsonrpc\":\"2.0\",\"id\":101,\"method\":\"tools/call\",\"params\":{\"name\":\"system_info\",\"arguments\":{\"router\":123}}}")));
    CHECK(harness.WaitForId(101, DEFAULT_WAIT_MS, arena, resp));
    CHECK(IsResultError(resp));
    CHECK(ResultContains(resp, "router must be a string"));

    // 未知工具返回 -32602，message 为 Unknown tool: no_such_tool
    CHECK(harness.CallTool(102, "no_such_tool", "192.168.1.1", "echo", arena, resp));
    CHECK(IntIs(FindPath(resp, "error>code"), -32602));
    CHECK(TextIs(FindPath(resp, "error>message"), "Unknown tool: no_such_tool"));

    // 主机名找不到
    CHECK(harness.CallTool(103, "system_info", "no-such-host.invalid", "echo", arena, resp));
    CHECK(IsResultError(resp));
    // 有些代理软件会给不存在的域名返回 198.18 开头的地址，这时按非内网拒绝
    CHECK(ResultContains(resp, "was not found") || ResultContains(resp, "is not on a local network"));

    CHECK(!StateFileExists(harness.StateDir(), "started.txt"));
}

// 8 & 9. dead、refused、denied、changed、missing、old 关键错误文字与失败后重连；once
TEST_CASE(McpServerFailureModesAndOnceRecovery)
{
    ServerHarness harness;
    CHECK(harness.Start());

    Base::Arena arena(16384, TEST_ARENA_MAX_BYTES);
    const Text::JsonNode* resp = nullptr;
    CHECK(harness.SendInitialize(1, arena, resp));

    // dead 调两次，每次都重新连接（started.txt 多两行）
    CHECK(harness.CallTool(10, "system_info", "dead@192.168.1.10", "echo", arena, resp));
    CHECK(IsResultError(resp));
    CHECK(ResultContains(resp, "the device did not answer"));
    CHECK(harness.CallTool(11, "system_info", "dead@192.168.1.10", "echo", arena, resp));
    CHECK(IsResultError(resp));
    CHECK_INT(2, static_cast<int>(CountStateLines(harness.StateDir(), "started.txt")));

    CHECK(harness.CallTool(12, "system_info", "refused@192.168.1.11", "echo", arena, resp));
    CHECK(IsResultError(resp));
    CHECK(ResultContains(resp, "refused SSH on port 22"));

    CHECK(harness.CallTool(13, "system_info", "denied@192.168.1.12", "echo", arena, resp));
    CHECK(IsResultError(resp));
    CHECK(ResultContains(resp, "SSH key login is not set up for denied@192.168.1.12"));

    CHECK(harness.CallTool(14, "system_info", "changed@192.168.1.13", "echo", arena, resp));
    CHECK(IsResultError(resp));
    CHECK(ResultContains(resp, "ssh-keygen -R 192.168.1.13"));

    CHECK(harness.CallTool(15, "system_info", "missing@192.168.1.14", "echo", arena, resp));
    CHECK(IsResultError(resp));
    CHECK(ResultContains(resp, "openwrt-mcp is not installed"));

    CHECK(harness.CallTool(16, "system_info", "old@192.168.1.15", "echo", arena, resp));
    CHECK(IsResultError(resp));
    CHECK(ResultContains(resp, "not compatible with this program"));

    size_t beforeOnce = CountStateLines(harness.StateDir(), "started.txt");
    CHECK(harness.CallTool(20, "system_info", "once@192.168.1.20", "echo", arena, resp));
    CHECK(IsResultError(resp));
    CHECK(harness.CallTool(21, "system_info", "once@192.168.1.20", "echo", arena, resp));
    CHECK(IsResultOk(resp));
    CHECK_INT(static_cast<int>(beforeOnce + 2), static_cast<int>(CountStateLines(harness.StateDir(), "started.txt")));
}

// 10. guarded 与 partial 工具权限及授权后自动重连
TEST_CASE(McpServerGuardedAndPartialTools)
{
    ServerHarness harness;
    CHECK(harness.Start());

    Base::Arena arena(16384, TEST_ARENA_MAX_BYTES);
    const Text::JsonNode* resp = nullptr;
    CHECK(harness.SendInitialize(1, arena, resp));

    // partial 缺少 network_status
    CHECK(harness.CallTool(2, "network_status", "partial@192.168.1.30", "echo", arena, resp));
    CHECK(IsResultError(resp));
    CHECK(ResultContains(resp, "does not offer network_status"));
    CHECK(ResultContains(resp, "may lack the software"));

    // guarded 缺少 system_reboot，提示 allow_tool='system_reboot'
    CHECK(harness.CallTool(3, "system_reboot", "guarded@192.168.1.31", "echo", arena, resp));
    CHECK(IsResultError(resp));
    CHECK(ResultContains(resp, "allow_tool='system_reboot'"));

    // 等 5.5 秒后建立 allowed 文件，再调用成功，started.txt 至少有 3 行（partial 1 + guarded 2）
    Platform::Event sleeper(true);
    (void)sleeper.Wait(5500);
    CHECK(CreateStateFile(harness.StateDir(), "allowed"));
    CHECK(harness.CallTool(4, "system_reboot", "guarded@192.168.1.31", "echo", arena, resp));
    CHECK(IsResultOk(resp));
    CHECK(CountStateLines(harness.StateDir(), "started.txt") >= 3);
}

// 11 & 18. mute 超时返回 "The call was not sent"、slow 不阻塞另一台 echo、8 台并发不串
TEST_CASE(McpServerConcurrentCallsAndIsolation)
{
    ServerHarness harness;
    CHECK(harness.Start(5, false, 0));

    Base::Arena arena(32768, TEST_ARENA_MAX_BYTES);
    const Text::JsonNode* resp = nullptr;
    CHECK(harness.SendInitialize(1, arena, resp));

    // 先对不同地址发起 slow，再对另一台发起 echo：echo 在 1200ms 内返回且 slow 尚未完成，之后 slow 成功
    CHECK(harness.PostToolCall(2, "system_info", "192.168.1.40", "slow"));
    uint64_t echoStart = Platform::NowMs();
    CHECK(harness.CallTool(3, "system_info", "192.168.1.41", "echo", arena, resp, 1200));
    CHECK(Platform::NowMs() - echoStart <= 1200);
    CHECK(IsResultOk(resp));
    CHECK(TextIs(FindPath(resp, "result>structuredContent>result>target"), "root@192.168.1.41"));
    CHECK(!harness.WaitForId(2, 0, arena, resp));
    CHECK(harness.WaitForId(2, DEFAULT_WAIT_MS, arena, resp));
    CHECK(IsResultOk(resp));

    // 8 台并发调用
    for (int index = 0; index < 8; ++index) {
        char router[64];
        (void)snprintf(router, sizeof(router), "192.168.1.%d", 50 + index);
        CHECK(harness.PostToolCall(100 + index, "system_info", router, (index == 0) ? "slow" : "echo"));
    }
    for (int index = 0; index < 8; ++index) {
        char expectedTarget[64];
        (void)snprintf(expectedTarget, sizeof(expectedTarget), "root@192.168.1.%d", 50 + index);
        CHECK(harness.WaitForId(100 + index, DEFAULT_WAIT_MS, arena, resp));
        CHECK(IsResultOk(resp));
        CHECK(TextIs(FindPath(resp, "result>structuredContent>result>target"), expectedTarget));
    }

    // 对 mute 的调用在 --timeout 5 时返回 "The call was not sent"
    CHECK(harness.CallTool(200, "system_info", "mute@192.168.1.42", "echo", arena, resp, 10000));
    CHECK(IsResultError(resp));
    CHECK(ResultContains(resp, "The call was not sent"));
}

// 12 & 20. drop、garbage、huge、refuse 与路由器 JSON-RPC 错误
TEST_CASE(McpServerStreamErrorsRefuseAndRpcError)
{
    ServerHarness harness;
    CHECK(harness.Start());

    Base::Arena arena(16384, TEST_ARENA_MAX_BYTES);
    const Text::JsonNode* resp = nullptr;
    CHECK(harness.SendInitialize(1, arena, resp));

    static const char* const BEHAVIORS[] = {"drop", "garbage", "huge"};
    for (size_t index = 0; index < 3; ++index) {
        int64_t failId = static_cast<int64_t>(10 + index * 2);
        int64_t okId = static_cast<int64_t>(11 + index * 2);
        CHECK(harness.CallTool(failId, "system_info", "192.168.1.60", BEHAVIORS[index], arena, resp));
        CHECK(IsResultError(resp));
        CHECK(ResultContains(resp, "connection to the router was lost"));
        CHECK(ResultContains(resp, "may or may not have finished"));

        CHECK(harness.CallTool(okId, "system_info", "192.168.1.60", "echo", arena, resp));
        CHECK(IsResultOk(resp));
    }

    CHECK(harness.CallTool(30, "system_info", "192.168.1.60", "refuse", arena, resp));
    CHECK(IsResultError(resp));
    CHECK(ResultContains(resp, "tool refused"));

    CHECK(harness.CallTool(31, "system_info", "192.168.1.60", "rpc_error", arena, resp));
    CHECK(IsResultError(resp));
    CHECK(ResultContains(resp, "router rpc error"));
    CHECK(ResultContains(resp, "192.168.1.60"));
}

// 13 & 14. --timeout 5 超时与 notifications/cancelled 取消（含 mute 取消）
TEST_CASE(McpServerTimeoutAndCancellation)
{
    ServerHarness harness;
    CHECK(harness.Start(5, false, 0));

    Base::Arena arena(16384, TEST_ARENA_MAX_BYTES);
    const Text::JsonNode* resp = nullptr;
    CHECK(harness.SendInitialize(1, arena, resp));

    // silent 在 5~9 秒内返回超时
    uint64_t startMs = Platform::NowMs();
    CHECK(harness.CallTool(2, "system_info", "192.168.1.70", "silent", arena, resp, 12000));
    uint64_t elapsedMs = Platform::NowMs() - startMs;
    CHECK(IsResultError(resp));
    CHECK(ResultContains(resp, "did not answer within 5 seconds"));
    CHECK(ResultContains(resp, "check before repeating it"));
    CHECK(elapsedMs >= 4500 && elapsedMs <= 9500);

    // slow 发出后取消，不再有应答
    CHECK(harness.PostToolCall(3, "system_info", "192.168.1.70", "slow"));
    CHECK(harness.SendCancel(3));
    CHECK(!harness.WaitForId(3, 2500, arena, resp));

    // 对 mute 发出调用，200ms 后取消，6.5s 内无应答，期间另一台 echo 成功
    CHECK(harness.PostToolCall(4, "system_info", "mute@192.168.1.71", "echo"));
    Platform::Event sleeper(true);
    (void)sleeper.Wait(200);
    CHECK(harness.SendCancel(4));
    CHECK(harness.CallTool(5, "system_info", "192.168.1.70", "echo", arena, resp));
    CHECK(IsResultOk(resp));
    CHECK(!harness.WaitForId(4, 6500, arena, resp));
}

// 15 & 16. 空闲关闭与 17 台淘汰
TEST_CASE(McpServerIdleEvictionAndCapacity)
{
    {
        ServerHarness harness;
        CHECK(harness.Start(0, false, 1000));
        Base::Arena arena(16384, TEST_ARENA_MAX_BYTES);
        const Text::JsonNode* resp = nullptr;
        CHECK(harness.SendInitialize(1, arena, resp));

        CHECK(harness.CallTool(2, "system_info", "192.168.1.80", "echo", arena, resp));
        CHECK(IsResultOk(resp));

        Platform::Event sleeper(true);
        (void)sleeper.Wait(2500);
        CHECK(harness.CallTool(3, "system_info", "192.168.1.80", "echo", arena, resp));
        CHECK(IsResultOk(resp));
        CHECK_INT(2, static_cast<int>(CountStateLines(harness.StateDir(), "started.txt")));
    }

    ServerHarness harness;
    CHECK(harness.Start());
    Base::Arena arena(32768, TEST_ARENA_MAX_BYTES);
    const Text::JsonNode* resp = nullptr;
    CHECK(harness.SendInitialize(1, arena, resp));
    for (int index = 0; index < 17; ++index) {
        char router[64];
        (void)snprintf(router, sizeof(router), "192.168.2.%d", index + 1);
        CHECK(harness.CallTool(10 + index, "system_info", router, "echo", arena, resp));
        CHECK(IsResultOk(resp));
    }
}

// 17. 干净退出：3 台成功 + 1 个未完成的 mute，发超过 1 MiB 的行，10 秒内读到 END 且退出码 0
TEST_CASE(McpServerCleanExitWithActiveConnections)
{
    ServerHarness harness;
    CHECK(harness.Start());

    Base::Arena arena(16384, TEST_ARENA_MAX_BYTES);
    const Text::JsonNode* resp = nullptr;
    CHECK(harness.SendInitialize(1, arena, resp));

    for (int index = 0; index < 3; ++index) {
        char router[64];
        (void)snprintf(router, sizeof(router), "192.168.3.%d", index + 1);
        CHECK(harness.CallTool(10 + index, "system_info", router, "echo", arena, resp));
        CHECK(IsResultOk(resp));
    }
    CHECK(harness.PostToolCall(20, "system_info", "mute@192.168.3.99", "echo"));

    size_t overSize = 1024 * 1024 + 64;
    char* bigLine = static_cast<char*>(malloc(overSize));
    CHECK(bigLine != nullptr);
    if (bigLine != nullptr) {
        memset(bigLine, ' ', overSize);
        CHECK(harness.SendLine(Base::TextView{bigLine, overSize}));
        free(bigLine);
    }

    CHECK(harness.WaitForReadEnd(10000));
    int exitCode = -1;
    CHECK(harness.WaitForExit(10000, exitCode));
    CHECK_INT(0, exitCode);
}

// 18. 非法 JSON(-32700)、数组(-32600)、缺 jsonrpc(-32600)、超过 1 MiB 的一行(-32600 且退出 0)
TEST_CASE(McpServerMalformedInputLines)
{
    ServerHarness harness;
    CHECK(harness.Start());

    Base::Arena arena(16384, TEST_ARENA_MAX_BYTES);
    const Text::JsonNode* resp = nullptr;

    CHECK(harness.SendLine(Base::TextView::FromCString("{bad json")));
    CHECK(harness.WaitForLineCount(1, DEFAULT_WAIT_MS, arena, resp));
    CHECK(IntIs(FindPath(resp, "error>code"), -32700));

    CHECK(harness.SendLine(Base::TextView::FromCString("[]")));
    CHECK(harness.WaitForLineCount(2, DEFAULT_WAIT_MS, arena, resp));
    CHECK(IntIs(FindPath(resp, "error>code"), -32600));

    CHECK(harness.SendLine(Base::TextView::FromCString("{\"id\":9,\"method\":\"initialize\"}")));
    CHECK(harness.WaitForId(9, DEFAULT_WAIT_MS, arena, resp));
    CHECK(IntIs(FindPath(resp, "error>code"), -32600));

    size_t overSize = 1024 * 1024 + 64;
    char* bigLine = static_cast<char*>(malloc(overSize));
    CHECK(bigLine != nullptr);
    if (bigLine != nullptr) {
        memset(bigLine, ' ', overSize);
        CHECK(harness.SendLine(Base::TextView{bigLine, overSize}));
        free(bigLine);
        CHECK(harness.WaitForLineCount(4, DEFAULT_WAIT_MS, arena, resp));
        CHECK(IntIs(FindPath(resp, "error>code"), -32600));
    }

    CHECK(harness.WaitForReadEnd(10000));
    int exitCode = -1;
    CHECK(harness.WaitForExit(10000, exitCode));
    CHECK_INT(0, exitCode);
}

// 19. 命令行参数与退出码
TEST_CASE(McpServerCommandLineValidation)
{
    char desktopPath[1024];
    FormatNativePath(DESKTOP_PROGRAM_PATH, desktopPath, sizeof(desktopPath));

    Base::Arena arena(4096, 16384);
    int exitCode = -1;

    // version
    {
        Base::Array<Base::TextView> args(arena);
        (void)args.Push(Base::TextView::FromCString(desktopPath));
        (void)args.Push(Base::TextView::FromCString("version"));
        char outBuf[256];
        CHECK(RunCommandExpectExit(args, exitCode, outBuf, sizeof(outBuf)));
        CHECK_INT(0, exitCode);
        CHECK(strstr(outBuf, "openwrt-mcp") != nullptr);
    }

    // --ssh 指向不存在的文件 -> 69
    {
        Base::Array<Base::TextView> args(arena);
        (void)args.Push(Base::TextView::FromCString(desktopPath));
        (void)args.Push(Base::TextView::FromCString("--ssh"));
        (void)args.Push(Base::TextView::FromCString("/no/such/ssh/binary"));
        (void)args.Push(Base::TextView::FromCString("stdio"));
        CHECK(RunCommandExpectExit(args, exitCode));
        CHECK_INT(69, exitCode);
    }

    // 各类非法参数与旧命令均返回 64
    const char* const INVALID_CASES[][6] = {
        {desktopPath, nullptr, nullptr, nullptr, nullptr, nullptr},
        {desktopPath, "unknown", nullptr, nullptr, nullptr, nullptr},
        {desktopPath, "--unknown-opt", "stdio", nullptr, nullptr, nullptr},
        {desktopPath, "--timeout", "4", "stdio", nullptr, nullptr},
        {desktopPath, "--timeout", "10", "--timeout", "10", "stdio"},
        {desktopPath, "--idle-ms", "0", "stdio", nullptr, nullptr},
        {desktopPath, "stdio", "extra", nullptr, nullptr, nullptr},
        {desktopPath, "add", nullptr, nullptr, nullptr, nullptr},
        {desktopPath, "list", nullptr, nullptr, nullptr, nullptr},
        {desktopPath, "remove", nullptr, nullptr, nullptr, nullptr},
        {desktopPath, "check", nullptr, nullptr, nullptr, nullptr}
    };
    for (size_t index = 0; index < sizeof(INVALID_CASES) / sizeof(INVALID_CASES[0]); ++index) {
        Base::Array<Base::TextView> args(arena);
        for (size_t argIdx = 0; argIdx < 6 && INVALID_CASES[index][argIdx] != nullptr; ++argIdx) {
            (void)args.Push(Base::TextView::FromCString(INVALID_CASES[index][argIdx]));
        }
        CHECK(RunCommandExpectExit(args, exitCode));
        CHECK_INT(64, exitCode);
    }
}
