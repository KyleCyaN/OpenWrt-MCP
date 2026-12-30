// 路由器连接实现：管理 ssh 子进程、标准错误收集、握手、消息转发与状态同步。
// SPDX-License-Identifier: GPL-3.0-only
#include "Server/RouterLink.h"

#include "Base/Array.h"
#include "Base/TextBuffer.h"
#include "Json/JsonWriter.h"
#include "Platform/LineReader.h"
#include "Platform/Stream.h"
#include "Server/ConnectionError.h"
#include "Server/SshArguments.h"

#include <stdlib.h>
#include <string.h>

namespace Server {

namespace {

const uint64_t HANDSHAKE_TIMEOUT_MS = 20000;
const uint32_t EXIT_WAIT_TIMEOUT_MS = 1000;
const size_t MAX_LINE_BYTES = 4 * 1024 * 1024;
const size_t LINE_ARENA_MAX_BYTES = 64 * 1024 * 1024;
const int64_t DISCOVER_REQUEST_ID = 1;
const int64_t TOOLS_LIST_REQUEST_ID = 2;
const char* const PROTOCOL_VERSION = "2026-07-28";
const char* const CLIENT_NAME = "openwrt-mcp-desktop";
const char* const PROTOCOL_VERSION_FIELD = "io.modelcontextprotocol/protocolVersion";
const char* const CLIENT_CAPABILITIES_FIELD = "io.modelcontextprotocol/clientCapabilities";
const char* const CLIENT_INFO_FIELD = "io.modelcontextprotocol/clientInfo";

// 写握手请求里的 _meta 对象
void WriteHandshakeMeta(Json::JsonWriter& writer, const char* version)
{
    writer.Key("_meta");
    writer.BeginObject();
    writer.Key(PROTOCOL_VERSION_FIELD);
    writer.Text(Base::TextView::FromCString(PROTOCOL_VERSION));
    writer.Key(CLIENT_CAPABILITIES_FIELD);
    writer.BeginObject();
    writer.EndObject();
    writer.Key(CLIENT_INFO_FIELD);
    writer.BeginObject();
    writer.Key("name");
    writer.Text(Base::TextView::FromCString(CLIENT_NAME));
    writer.Key("version");
    writer.Text(Base::TextView::FromCString(version != nullptr ? version : ""));
    writer.EndObject();
    writer.EndObject();
}

// 把错误文本追加到环形/滑动尾部缓冲，只保留最后 4096 字节
void AppendErrorTail(char* buffer, size_t capacity, size_t& currentLength, const char* data, size_t dataLength)
{
    if (dataLength == 0) {
        return;
    }
    if (dataLength >= capacity) {
        memcpy(buffer, data + (dataLength - capacity), capacity);
        currentLength = capacity;
        return;
    }
    if (currentLength + dataLength <= capacity) {
        memcpy(buffer + currentLength, data, dataLength);
        currentLength += dataLength;
        return;
    }
    size_t drop = currentLength + dataLength - capacity;
    size_t keep = currentLength - drop;
    if (keep > 0) {
        memmove(buffer, buffer + drop, keep);
    }
    memcpy(buffer + keep, data, dataLength);
    currentLength = capacity;
}

}

char* RouterLink::DuplicateText(Base::TextView text, size_t& outLength)
{
    outLength = text.length;
    char* copy = static_cast<char*>(malloc(text.length + 1));
    if (copy == nullptr) {
        outLength = 0;
        return nullptr;
    }
    if (text.length > 0 && text.data != nullptr) {
        memcpy(copy, text.data, text.length);
    }
    copy[text.length] = '\0';
    return copy;
}

RouterLink::RouterLink(const LinkSettings& linkSettings, LinkObserver& linkObserver)
    : id(linkSettings.linkId),
      keyText(DuplicateText(linkSettings.key, keyLength)),
      targetText(DuplicateText(linkSettings.target, targetLength)),
      hostText(DuplicateText(linkSettings.host, hostLength)),
      port(linkSettings.port),
      sshProgramText(DuplicateText(linkSettings.sshProgram, sshProgramLength)),
      versionText(DuplicateText(
          linkSettings.version != nullptr ? Base::TextView::FromCString(linkSettings.version) : Base::TextView{nullptr, 0},
          versionLength)),
      observer(linkObserver),
      settledEvent(true),
      state(LinkState::CONNECTING),
      stopRequested(false),
      childRunning(false),
      handshakeDeadlineMs(0),
      lastReceiveMs(0),
      onlineSinceMs(0),
      disconnectReasonBuffer{},
      disconnectReasonLength(0),
      failureText(nullptr),
      failureLength(0),
      toolsRaw(nullptr),
      toolsRawLength(0),
      errorTailBuffer{},
      errorTailLength(0)
{
}

RouterLink::~RouterLink()
{
    RequestStop();
    (void)Join(Platform::WAIT_FOREVER);
    free(keyText);
    free(targetText);
    free(hostText);
    free(sshProgramText);
    free(versionText);
    free(failureText);
    free(toolsRaw);
}

Base::Status RouterLink::Start()
{
    if (keyText == nullptr || targetText == nullptr || hostText == nullptr ||
        sshProgramText == nullptr || versionText == nullptr) {
        return Base::Status::Fail(Base::StatusCode::UNAVAILABLE, "out of memory");
    }
    {
        Platform::MutexLock lock(stateLock);
        handshakeDeadlineMs = Platform::NowMs() + HANDSHAKE_TIMEOUT_MS;
    }
    return workerThread.Start(&RouterLink::ThreadEntry, this);
}

void RouterLink::RequestStop()
{
    Platform::MutexLock lock(stateLock);
    stopRequested = true;
    RecordDisconnectReasonLocked(Base::TextView::FromCString("stopped"));
    if (childRunning) {
        child.Terminate();
    }
}

bool RouterLink::Join(uint32_t timeoutMs)
{
    return workerThread.Join(timeoutMs);
}

bool RouterLink::WaitSettled(uint32_t timeoutMs)
{
    return settledEvent.Wait(timeoutMs);
}

LinkState RouterLink::State()
{
    Platform::MutexLock lock(stateLock);
    return state;
}

uint64_t RouterLink::Id() const
{
    return id;
}

Base::TextView RouterLink::Key() const
{
    return Base::TextView{keyText, keyLength};
}

Base::Status RouterLink::Send(Base::TextView line)
{
    Platform::MutexLock sendGuard(sendLock);
    {
        Platform::MutexLock stateGuard(stateLock);
        if (state != LinkState::ONLINE || !childRunning) {
            return Base::Status::Fail(Base::StatusCode::UNAVAILABLE, "router is offline");
        }
    }
    Base::Status status = child.WriteLine(line);
    if (!status.IsOk()) {
        return Base::Status::Fail(Base::StatusCode::INTERNAL, "connection lost while sending");
    }
    return Base::Status::Ok();
}

void RouterLink::Reset(const char* reason)
{
    Platform::MutexLock lock(stateLock);
    if (state != LinkState::CLOSED) {
        RecordDisconnectReasonLocked(reason != nullptr ? Base::TextView::FromCString(reason) : Base::TextView::FromCString("connection reset"));
        if (childRunning) {
            child.Terminate();
        }
    }
}

void RouterLink::CheckDeadline(uint64_t nowMs)
{
    Platform::MutexLock lock(stateLock);
    if (state == LinkState::CONNECTING && handshakeDeadlineMs > 0 && nowMs >= handshakeDeadlineMs) {
        RecordDisconnectReasonLocked(Base::TextView::FromCString("timed out while connecting"));
        if (childRunning) {
            child.Terminate();
        }
    }
}

uint64_t RouterLink::LastReceiveMs()
{
    Platform::MutexLock lock(stateLock);
    return lastReceiveMs;
}

uint64_t RouterLink::OnlineSinceMs()
{
    Platform::MutexLock lock(stateLock);
    return onlineSinceMs;
}

bool RouterLink::OffersTool(Base::TextView toolName)
{
    if (toolName.length == 0) {
        return false;
    }
    char* rawCopy = nullptr;
    size_t rawLength = 0;
    {
        Platform::MutexLock lock(stateLock);
        if (toolsRaw == nullptr || toolsRawLength == 0) {
            return false;
        }
        rawLength = toolsRawLength;
        rawCopy = static_cast<char*>(malloc(rawLength));
        if (rawCopy == nullptr) {
            return false;
        }
        memcpy(rawCopy, toolsRaw, rawLength);
    }

    Base::Arena arena(8192, 8 * 1024 * 1024);
    const Text::JsonNode* root = nullptr;
    Base::Status status = Text::ParseJson(arena, Base::TextView{rawCopy, rawLength}, root);
    bool found = false;
    if (status.IsOk() && root != nullptr && root->type == Text::NodeType::ARRAY) {
        for (const Text::JsonNode* item = root->firstChild; item != nullptr; item = item->next) {
            if (item->type != Text::NodeType::OBJECT) {
                continue;
            }
            const Text::JsonNode* nameNode = item->Find("name");
            if (nameNode != nullptr && nameNode->type == Text::NodeType::TEXT && nameNode->text.Equals(toolName)) {
                found = true;
                break;
            }
        }
    }
    free(rawCopy);
    return found;
}

Base::Status RouterLink::CopyFailure(Base::Arena& arena, Base::TextView& failure)
{
    Platform::MutexLock lock(stateLock);
    if (failureText == nullptr || failureLength == 0) {
        failure = Base::TextView{nullptr, 0};
        return Base::Status::Ok();
    }
    char* copy = static_cast<char*>(arena.Allocate(failureLength, 1));
    if (copy == nullptr) {
        return Base::Status::Fail(Base::StatusCode::UNAVAILABLE, "out of request memory");
    }
    memcpy(copy, failureText, failureLength);
    failure = Base::TextView{copy, failureLength};
    return Base::Status::Ok();
}

void RouterLink::ThreadEntry(void* parameter)
{
    RouterLink* self = static_cast<RouterLink*>(parameter);
    if (self != nullptr) {
        self->RunSession();
    }
}

void RouterLink::ErrorThreadEntry(void* parameter)
{
    RouterLink* self = static_cast<RouterLink*>(parameter);
    if (self != nullptr) {
        self->ReadErrorLoop();
    }
}

void RouterLink::ReadErrorLoop()
{
    Platform::Stream errorStream = child.ErrorStream();
    if (errorStream == Platform::INVALID_STREAM) {
        return;
    }
    char chunk[1024];
    for (;;) {
        size_t bytesRead = 0;
        Platform::ReadStatus status = Platform::ReadStream(errorStream, chunk, sizeof(chunk), bytesRead);
        if (status == Platform::ReadStatus::DATA) {
            if (bytesRead > sizeof(chunk)) {
                bytesRead = sizeof(chunk);
            }
            AppendErrorTail(errorTailBuffer, sizeof(errorTailBuffer), errorTailLength, chunk, bytesRead);
            continue;
        }
        break;
    }
}

void RouterLink::RecordDisconnectReasonLocked(Base::TextView reason)
{
    if (disconnectReasonLength > 0 || reason.length == 0) {
        return;
    }
    size_t copyLength = reason.length;
    if (copyLength >= sizeof(disconnectReasonBuffer)) {
        copyLength = sizeof(disconnectReasonBuffer) - 1;
    }
    memcpy(disconnectReasonBuffer, reason.data, copyLength);
    disconnectReasonBuffer[copyLength] = '\0';
    disconnectReasonLength = copyLength;
}

bool RouterLink::SendHandshake()
{
    Base::Arena arena(2048, 8192);
    const char* methods[2] = { "server/discover", "tools/list" };
    for (int64_t requestId = 1; requestId <= 2; ++requestId) {
        arena.Reset();
        Base::TextBuffer buffer(arena, 4096);
        Json::JsonWriter writer(buffer);
        writer.BeginObject();
        writer.Key("jsonrpc");
        writer.Text(Base::TextView::FromCString("2.0"));
        writer.Key("id");
        writer.Int64(requestId);
        writer.Key("method");
        writer.Text(Base::TextView::FromCString(methods[requestId - 1]));
        writer.Key("params");
        writer.BeginObject();
        WriteHandshakeMeta(writer, versionText);
        writer.EndObject();
        writer.EndObject();
        if (!writer.Finish().IsOk()) {
            return false;
        }
        Platform::MutexLock sendGuard(sendLock);
        Base::Status sendStatus = child.WriteLine(buffer.View());
        if (!sendStatus.IsOk()) {
            return false;
        }
    }
    return true;
}

bool RouterLink::HandleLine(Base::TextView line, Base::Arena& lineArena)
{
    const Text::JsonNode* root = nullptr;
    Base::Status parseStatus = Text::ParseJson(lineArena, line, root);
    if (!parseStatus.IsOk() || root == nullptr || root->type != Text::NodeType::OBJECT) {
        Platform::MutexLock lock(stateLock);
        RecordDisconnectReasonLocked(Base::TextView::FromCString("the router sent invalid data"));
        return false;
    }

    const Text::JsonNode* idNode = root->Find("id");
    int64_t requestId = 0;
    if (idNode == nullptr || !idNode->GetInt64(requestId)) {
        return true;
    }
    if (requestId == DISCOVER_REQUEST_ID) {
        const Text::JsonNode* errorNode = root->Find("error");
        const Text::JsonNode* resultNode = root->Find("result");
        if (errorNode != nullptr || resultNode == nullptr || resultNode->type != Text::NodeType::OBJECT) {
            Platform::MutexLock lock(stateLock);
            RecordDisconnectReasonLocked(Base::TextView::FromCString(
                "openwrt-mcp on this router is not compatible with this program. Update the package on the router."));
            return false;
        }
        return true;
    }

    if (requestId == TOOLS_LIST_REQUEST_ID) {
        const Text::JsonNode* errorNode = root->Find("error");
        const Text::JsonNode* resultNode = root->Find("result");
        const Text::JsonNode* toolsNode = (resultNode != nullptr && resultNode->type == Text::NodeType::OBJECT)
            ? resultNode->Find("tools")
            : nullptr;
        if (errorNode != nullptr || toolsNode == nullptr || toolsNode->type != Text::NodeType::ARRAY) {
            Platform::MutexLock lock(stateLock);
            RecordDisconnectReasonLocked(Base::TextView::FromCString(
                "openwrt-mcp on this router is not compatible with this program. Update the package on the router."));
            return false;
        }

        char* newToolsRaw = static_cast<char*>(malloc(toolsNode->raw.length));
        if (newToolsRaw == nullptr) {
            Platform::MutexLock lock(stateLock);
            RecordDisconnectReasonLocked(Base::TextView::FromCString("out of memory"));
            return false;
        }
        if (toolsNode->raw.length > 0) {
            memcpy(newToolsRaw, toolsNode->raw.data, toolsNode->raw.length);
        }

        {
            Platform::MutexLock lock(stateLock);
            free(toolsRaw);
            toolsRaw = newToolsRaw;
            toolsRawLength = toolsNode->raw.length;
            if (state == LinkState::CONNECTING) {
                state = LinkState::ONLINE;
                onlineSinceMs = Platform::NowMs();
            }
        }
        settledEvent.Set();
        return true;
    }

    if (requestId >= FIRST_FORWARD_ID) {
        observer.OnMessage(id, requestId, *root);
    }
    return true;
}

void RouterLink::RunSession()
{
    Base::Arena startupArena(4096, 65536);
    Base::Array<Base::TextView> sshArguments(startupArena);
    Base::Status status = BuildSshArguments(
        startupArena,
        Base::TextView{sshProgramText, sshProgramLength},
        Base::TextView{targetText, targetLength},
        port,
        sshArguments);

    bool started = false;
    if (status.IsOk()) {
        status = child.Start(sshArguments);
        started = status.IsOk();
    }

    if (!started) {
        Base::TextView reasonText = Base::TextView::FromCString(status.message);
        Base::TextBuffer failureBuffer(startupArena, 1024);
        ConnectionFailure failureInfo{};
        failureInfo.errorText = Base::TextView{nullptr, 0};
        failureInfo.reason = reasonText;
        failureInfo.hasExitCode = false;
        failureInfo.exitCode = 0;
        failureInfo.wasOnline = false;
        failureInfo.target = Base::TextView{targetText, targetLength};
        failureInfo.host = Base::TextView{hostText, hostLength};
        failureInfo.port = port;
        DescribeConnectionFailure(failureInfo, failureBuffer);
        Base::TextView described = failureBuffer.View();

        {
            Platform::MutexLock lock(stateLock);
            RecordDisconnectReasonLocked(reasonText);
            free(failureText);
            failureText = DuplicateText(described, failureLength);
            state = LinkState::CLOSED;
        }
        settledEvent.Set();
        observer.OnDisconnected(id, described);
        return;
    }

    {
        Platform::MutexLock lock(stateLock);
        childRunning = true;
        if (stopRequested) {
            child.Terminate();
        }
    }

    Platform::Thread errorThread;
    bool errorThreadStarted = errorThread.Start(&RouterLink::ErrorThreadEntry, this).IsOk();

    if (SendHandshake()) {
        Platform::LineReader reader(child.OutputStream(), MAX_LINE_BYTES);
        Base::Arena lineArena(8192, LINE_ARENA_MAX_BYTES);
        for (;;) {
            Base::TextView line;
            Platform::ReadResult readResult = reader.ReadLine(line);
            if (readResult == Platform::ReadResult::LINE) {
                {
                    Platform::MutexLock lock(stateLock);
                    lastReceiveMs = Platform::NowMs();
                }
                lineArena.Reset();
                if (!HandleLine(line, lineArena)) {
                    break;
                }
                continue;
            }
            if (readResult == Platform::ReadResult::TOO_LONG) {
                Platform::MutexLock lock(stateLock);
                RecordDisconnectReasonLocked(Base::TextView::FromCString("the router sent an oversized message"));
            }
            break;
        }
    }

    int exitCode = 0;
    bool hasExitCode = child.WaitForExit(EXIT_WAIT_TIMEOUT_MS, exitCode);
    if (!hasExitCode) {
        child.Terminate();
        hasExitCode = child.WaitForExit(EXIT_WAIT_TIMEOUT_MS, exitCode);
    }

    if (errorThreadStarted) {
        (void)errorThread.Join(Platform::WAIT_FOREVER);
    }

    Base::TextView reasonCopy;
    bool wasOnline = false;
    {
        Platform::MutexLock lock(stateLock);
        wasOnline = (onlineSinceMs != 0);
        reasonCopy = Base::TextView{disconnectReasonBuffer, disconnectReasonLength};
    }

    Base::Arena failureArena(4096, 32768);
    Base::TextBuffer failureBuffer(failureArena, 2048);
    ConnectionFailure failureInfo{};
    failureInfo.errorText = Base::TextView{errorTailBuffer, errorTailLength};
    failureInfo.reason = reasonCopy;
    failureInfo.hasExitCode = hasExitCode;
    failureInfo.exitCode = exitCode;
    failureInfo.wasOnline = wasOnline;
    failureInfo.target = Base::TextView{targetText, targetLength};
    failureInfo.host = Base::TextView{hostText, hostLength};
    failureInfo.port = port;
    DescribeConnectionFailure(failureInfo, failureBuffer);
    Base::TextView described = failureBuffer.View();

    {
        Platform::MutexLock lock(stateLock);
        childRunning = false;
        state = LinkState::CLOSED;
        free(failureText);
        failureText = DuplicateText(described, failureLength);
    }
    settledEvent.Set();
    {
        Platform::MutexLock sendGuard(sendLock);
        child.Close();
    }
    observer.OnDisconnected(id, described);
}

}
