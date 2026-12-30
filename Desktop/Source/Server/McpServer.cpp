// 电脑端 MCP 服务实现：处理本地客户端协议、按需建立路由器连接并并发转发工具调用。
// SPDX-License-Identifier: GPL-3.0-only
#include "Server/McpServer.h"

#include "Address/IpAddress.h"
#include "Address/RouterAddress.h"
#include "Base/Array.h"
#include "Base/TextBuffer.h"
#include "Catalog/BuiltinTools.h"
#include "Json/JsonWriter.h"
#include "Platform/Host.h"
#include "Platform/LineReader.h"
#include "Server/ResponseWriter.h"

#include <stdlib.h>
#include <string.h>

namespace Server {

namespace {

const char* const MODERN_VERSION = "2026-07-28";
const char* const PROTOCOL_VERSION_FIELD = "io.modelcontextprotocol/protocolVersion";
const char* const CLIENT_CAPABILITIES_FIELD = "io.modelcontextprotocol/clientCapabilities";
const char* const CLIENT_INFO_FIELD = "io.modelcontextprotocol/clientInfo";
const size_t MAX_INPUT_LINE_BYTES = 1024 * 1024;
const size_t MAX_TOOLS_LIST_RESPONSE_BYTES = 8 * 1024 * 1024;
const size_t MAX_ANSWER_RESPONSE_BYTES = 16 * 1024 * 1024;
const size_t MAX_SMALL_RESPONSE_BYTES = 65536;
const size_t LINE_ARENA_CHUNK_BYTES = 64 * 1024;
const size_t LINE_ARENA_MAX_BYTES = 64 * 1024 * 1024;
const size_t REQUEST_BUFFER_MAX_BYTES = 2 * 1024 * 1024;
const uint32_t TIMER_INTERVAL_MS = 200;
const uint32_t SHUTDOWN_WAIT_MS = 5000;
const uint32_t SHUTDOWN_JOIN_WAIT_MS = 3000;
const uint32_t SETTLE_WAIT_MS = 25000;
const uint64_t REFRESH_TOOLS_MIN_AGE_MS = 5000;

const int64_t PARSE_ERROR = -32700;
const int64_t INVALID_REQUEST = -32600;
const int64_t METHOD_NOT_FOUND = -32601;
const int64_t INVALID_PARAMS = -32602;
const int64_t INTERNAL_ERROR = -32603;

// 在不切断 UTF-8 字符的前提下截断到 maxBytes
size_t TruncateUtf8Length(Base::TextView text, size_t maxBytes)
{
    if (text.length <= maxBytes) {
        return text.length;
    }
    size_t length = maxBytes;
    while (length > 0 && (static_cast<unsigned char>(text.data[length]) & 0xC0) == 0x80) {
        --length;
    }
    return length;
}

}

char* McpServer::DuplicateText(Base::TextView text, size_t& outLength)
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

void McpServer::FreeSlotStrings(PendingCall& slot)
{
    free(slot.clientIdRaw);
    free(slot.toolName);
    free(slot.argumentsJson);
    free(slot.routerRaw);
    free(slot.userText);
    free(slot.hostText);
    free(slot.zoneText);
    free(slot.keyText);
    free(slot.clientNameText);
    slot.clientIdRaw = nullptr;
    slot.clientIdLength = 0;
    slot.toolName = nullptr;
    slot.toolNameLength = 0;
    slot.argumentsJson = nullptr;
    slot.argumentsJsonLength = 0;
    slot.routerRaw = nullptr;
    slot.routerRawLength = 0;
    slot.userText = nullptr;
    slot.userLength = 0;
    slot.hostText = nullptr;
    slot.hostLength = 0;
    slot.zoneText = nullptr;
    slot.zoneLength = 0;
    slot.keyText = nullptr;
    slot.keyLength = 0;
    slot.clientNameText = nullptr;
    slot.clientNameLength = 0;
}

void McpServer::MoveSlot(PendingCall& slot, PendingCall& snapshot)
{
    snapshot = slot;
    slot.active = false;
    slot.clientIdRaw = nullptr;
    slot.clientIdLength = 0;
    slot.toolName = nullptr;
    slot.toolNameLength = 0;
    slot.argumentsJson = nullptr;
    slot.argumentsJsonLength = 0;
    slot.routerRaw = nullptr;
    slot.routerRawLength = 0;
    slot.userText = nullptr;
    slot.userLength = 0;
    slot.hostText = nullptr;
    slot.hostLength = 0;
    slot.zoneText = nullptr;
    slot.zoneLength = 0;
    slot.keyText = nullptr;
    slot.keyLength = 0;
    slot.clientNameText = nullptr;
    slot.clientNameLength = 0;
}

McpServer::McpServer(const ServerSettings& serverSettings, Platform::Stream input, Platform::Stream output)
    : settings(serverSettings),
      inputStream(input),
      outputStream(output),
      timerStopEvent(true),
      allDoneEvent(true),
      linkTable(*this, serverSettings.sshProgram, serverSettings.version, serverSettings.idleCloseMs),
      toolsArena(16384, 8 * 1024 * 1024),
      builtinTools(nullptr),
      pendingCalls{},
      workerThreads{},
      threadArgs{},
      nextForwardId(FIRST_FORWARD_ID),
      legacyInitialized(false),
      shutdownCalled(false),
      legacyClientName{}
{
    allDoneEvent.Set();
    (void)Catalog::LoadBuiltinTools(toolsArena, builtinTools);
    for (size_t index = 0; index < MAX_PENDING_CALLS; ++index) {
        threadArgs[index].server = this;
        threadArgs[index].slotIndex = index;
    }
}

McpServer::~McpServer()
{
    Shutdown();
}

void McpServer::Shutdown()
{
    if (shutdownCalled) {
        return;
    }
    shutdownCalled = true;
    timerStopEvent.Set();
    (void)timerThread.Join(Platform::WAIT_FOREVER);
    linkTable.RequestStopAll();

    uint64_t deadlineMs = Platform::NowMs() + SHUTDOWN_JOIN_WAIT_MS;
    for (size_t index = 0; index < MAX_PENDING_CALLS; ++index) {
        uint64_t nowMs = Platform::NowMs();
        uint32_t remainingMs = (nowMs < deadlineMs) ? static_cast<uint32_t>(deadlineMs - nowMs) : 0;
        if (!workerThreads[index].Join(remainingMs)) {
            Platform::ExitNow(0);
        }
    }

    linkTable.StopAll();
    for (size_t index = 0; index < MAX_PENDING_CALLS; ++index) {
        FreeSlotStrings(pendingCalls[index]);
    }
}

int McpServer::Run()
{
    if (!timerThread.Start(&McpServer::TimerThreadEntry, this).IsOk()) {
        return 1;
    }

    Platform::LineReader reader(inputStream, MAX_INPUT_LINE_BYTES);
    Base::Arena lineArena(LINE_ARENA_CHUNK_BYTES, LINE_ARENA_MAX_BYTES);
    for (;;) {
        Base::TextView line;
        Platform::ReadResult readResult = reader.ReadLine(line);
        if (readResult == Platform::ReadResult::TOO_LONG) {
            lineArena.Reset();
            SendError(lineArena, nullptr, true, INVALID_REQUEST, "Message too large");
            break;
        }
        if (readResult != Platform::ReadResult::LINE) {
            break;
        }
        if (line.Trim().length == 0) {
            continue;
        }
        lineArena.Reset();
        HandleLine(lineArena, line);
    }

    (void)allDoneEvent.Wait(SHUTDOWN_WAIT_MS);
    Shutdown();
    return 0;
}

void McpServer::TimerThreadEntry(void* parameter)
{
    McpServer* self = static_cast<McpServer*>(parameter);
    if (self != nullptr) {
        self->RunTimerLoop();
    }
}

void McpServer::CallThreadEntry(void* parameter)
{
    CallThreadArg* arg = static_cast<CallThreadArg*>(parameter);
    if (arg != nullptr && arg->server != nullptr) {
        arg->server->RunCallSlot(arg->slotIndex);
        Platform::MutexLock lock(arg->server->pendingLock);
        arg->server->pendingCalls[arg->slotIndex].threadRunning = false;
    }
}

void McpServer::RunTimerLoop()
{
    for (;;) {
        if (timerStopEvent.Wait(TIMER_INTERVAL_MS)) {
            break;
        }
        uint64_t nowMs = Platform::NowMs();
        linkTable.Maintain(nowMs);

        PendingCall expiredSnapshots[MAX_PENDING_CALLS]{};
        size_t expiredCount = 0;

        {
            Platform::MutexLock lock(pendingLock);
            bool anyActive = false;
            for (size_t index = 0; index < MAX_PENDING_CALLS; ++index) {
                PendingCall& slot = pendingCalls[index];
                if (!slot.active) {
                    continue;
                }
                if (nowMs >= slot.deadlineMs) {
                    MoveSlot(slot, expiredSnapshots[expiredCount]);
                    expiredSnapshots[expiredCount].cancelled = true;
                    expiredCount += 1;
                    slot.cancelled = true;
                } else {
                    anyActive = true;
                }
            }
            if (!anyActive) {
                allDoneEvent.Set();
            }
        }

        for (size_t index = 0; index < expiredCount; ++index) {
            PendingCall& item = expiredSnapshots[index];
            if (item.linkId != 0) {
                if (item.sentMs != 0) {
                    RouterLink* link = linkTable.AcquireById(item.linkId);
                    if (link != nullptr) {
                        if (link->LastReceiveMs() < item.sentMs) {
                            link->Reset("no answer from the router");
                        }
                        linkTable.Release(link);
                    }
                }
                linkTable.RemoveCall(item.linkId);
            }
            Base::Arena arena(4096, 65536);
            Base::TextView routerName = item.keyLength > 0
                ? Base::TextView{item.keyText, item.keyLength}
                : Base::TextView{item.routerRaw, item.routerRawLength};
            Base::TextBuffer messageBuffer(arena, 1024);
            (void)messageBuffer.Append(Base::TextView::FromCString("router did not answer within "));
            (void)messageBuffer.AppendUint64(settings.callTimeoutSeconds);
            if (item.sentMs != 0) {
                (void)messageBuffer.Append(Base::TextView::FromCString(" seconds. The operation may still be running or may have finished; check before repeating it."));
            } else {
                (void)messageBuffer.Append(Base::TextView::FromCString(" seconds. The call was not sent."));
            }
            SendToolFailure(
                arena,
                Base::TextView{item.clientIdRaw, item.clientIdLength},
                item.isModern,
                routerName,
                messageBuffer.View());
            FreeSlotStrings(item);
        }
    }
}

void McpServer::WriteOutputLine(Base::TextView line)
{
    size_t totalLength = line.length + 1;
    char* buffer = static_cast<char*>(malloc(totalLength));
    if (buffer == nullptr) {
        Platform::ExitNow(74);
    }
    if (line.length > 0 && line.data != nullptr) {
        memcpy(buffer, line.data, line.length);
    }
    buffer[line.length] = '\n';

    {
        Platform::MutexLock lock(outputLock);
        if (!Platform::WriteStream(outputStream, buffer, totalLength)) {
            free(buffer);
            Platform::ExitNow(74);
        }
    }
    free(buffer);
}

void McpServer::SendError(Base::Arena& arena, const Text::JsonNode* idNode, bool sendId, int64_t errorCode, const char* message)
{
    Base::TextBuffer buffer(arena, MAX_SMALL_RESPONSE_BYTES);
    Json::JsonWriter writer(buffer);
    WriteErrorResponse(writer, idNode, sendId, errorCode, message);
    if (writer.Finish().IsOk()) {
        WriteOutputLine(buffer.View());
    }
}

void McpServer::SendToolFailure(Base::Arena& arena, Base::TextView idRaw, bool isModern, Base::TextView routerName, Base::TextView message)
{
    Base::TextBuffer buffer(arena, MAX_SMALL_RESPONSE_BYTES);
    Json::JsonWriter writer(buffer);
    WriteToolFailureResponse(writer, idRaw, isModern, settings.version, routerName, message);
    if (writer.Finish().IsOk()) {
        WriteOutputLine(buffer.View());
    }
}

void McpServer::RememberLegacyClientName(Base::TextView name)
{
    size_t copyLength = TruncateUtf8Length(name, 64);
    Platform::MutexLock lock(clientLock);
    if (copyLength > 0 && name.data != nullptr) {
        memcpy(legacyClientName, name.data, copyLength);
    }
    legacyClientName[copyLength] = '\0';
}

bool McpServer::TryTakeByForwardId(int64_t forwardId, uint64_t linkId, PendingCall& outSnapshot)
{
    Platform::MutexLock lock(pendingLock);
    bool anyActive = false;
    bool found = false;
    for (size_t index = 0; index < MAX_PENDING_CALLS; ++index) {
        PendingCall& slot = pendingCalls[index];
        if (!slot.active) {
            continue;
        }
        if (!found && slot.forwardId == forwardId && slot.linkId == linkId) {
            MoveSlot(slot, outSnapshot);
            found = true;
        } else {
            anyActive = true;
        }
    }
    if (!anyActive) {
        allDoneEvent.Set();
    }
    return found;
}

bool McpServer::TryTakeBySlotIndex(size_t slotIndex, PendingCall& outSnapshot)
{
    Platform::MutexLock lock(pendingLock);
    PendingCall& slot = pendingCalls[slotIndex];
    if (!slot.active) {
        return false;
    }
    MoveSlot(slot, outSnapshot);

    bool anyActive = false;
    for (size_t index = 0; index < MAX_PENDING_CALLS; ++index) {
        if (pendingCalls[index].active) {
            anyActive = true;
            break;
        }
    }
    if (!anyActive) {
        allDoneEvent.Set();
    }
    return true;
}

void McpServer::CancelPendingByClientId(Base::TextView clientIdRaw)
{
    PendingCall cancelled[MAX_PENDING_CALLS]{};
    size_t cancelledCount = 0;

    {
        Platform::MutexLock lock(pendingLock);
        bool anyActive = false;
        for (size_t index = 0; index < MAX_PENDING_CALLS; ++index) {
            PendingCall& slot = pendingCalls[index];
            if (!slot.active) {
                continue;
            }
            Base::TextView itemId{slot.clientIdRaw, slot.clientIdLength};
            if (itemId.Equals(clientIdRaw)) {
                MoveSlot(slot, cancelled[cancelledCount]);
                cancelled[cancelledCount].cancelled = true;
                cancelledCount += 1;
                slot.cancelled = true;
            } else {
                anyActive = true;
            }
        }
        if (!anyActive) {
            allDoneEvent.Set();
        }
    }

    for (size_t index = 0; index < cancelledCount; ++index) {
        if (cancelled[index].linkId != 0) {
            linkTable.RemoveCall(cancelled[index].linkId);
        }
        FreeSlotStrings(cancelled[index]);
    }
}

void McpServer::OnMessage(uint64_t linkId, int64_t requestId, const Text::JsonNode& message)
{
    PendingCall item{};
    if (!TryTakeByForwardId(requestId, linkId, item)) {
        return;
    }

    linkTable.RemoveCall(linkId);

    Base::Arena arena(LINE_ARENA_CHUNK_BYTES, LINE_ARENA_MAX_BYTES);
    Base::TextView idRaw{item.clientIdRaw, item.clientIdLength};
    Base::TextView routerName = item.keyLength > 0
        ? Base::TextView{item.keyText, item.keyLength}
        : Base::TextView{item.routerRaw, item.routerRawLength};

    const Text::JsonNode* errorNode = message.Find("error");
    const Text::JsonNode* resultNode = message.Find("result");
    if (resultNode != nullptr && resultNode->type == Text::NodeType::OBJECT) {
        Base::TextBuffer buffer(arena, MAX_ANSWER_RESPONSE_BYTES);
        Json::JsonWriter writer(buffer);
        WriteRouterResultResponse(writer, idRaw, item.isModern, settings.version, routerName, *resultNode);
        if (writer.Finish().IsOk()) {
            WriteOutputLine(buffer.View());
        } else {
            SendToolFailure(arena, idRaw, item.isModern, routerName, Base::TextView::FromCString("router answer is too large"));
        }
    } else if (errorNode != nullptr && errorNode->type == Text::NodeType::OBJECT) {
        Base::TextView errMsg = Base::TextView::FromCString("router returned an error");
        const Text::JsonNode* msgNode = errorNode->Find("message");
        if (msgNode != nullptr && msgNode->type == Text::NodeType::TEXT && msgNode->text.length > 0) {
            errMsg = msgNode->text;
        }
        SendToolFailure(arena, idRaw, item.isModern, routerName, errMsg);
    } else {
        SendToolFailure(arena, idRaw, item.isModern, routerName, Base::TextView::FromCString("router returned an invalid answer"));
    }

    FreeSlotStrings(item);
}

void McpServer::OnDisconnected(uint64_t linkId, Base::TextView reason)
{
    PendingCall disconnected[MAX_PENDING_CALLS]{};
    size_t count = 0;

    {
        Platform::MutexLock lock(pendingLock);
        bool anyActive = false;
        for (size_t index = 0; index < MAX_PENDING_CALLS; ++index) {
            PendingCall& slot = pendingCalls[index];
            if (!slot.active) {
                continue;
            }
            if (slot.linkId == linkId) {
                MoveSlot(slot, disconnected[count]);
                count += 1;
            } else {
                anyActive = true;
            }
        }
        if (!anyActive) {
            allDoneEvent.Set();
        }
    }

    for (size_t index = 0; index < count; ++index) {
        linkTable.RemoveCall(linkId);
        Base::Arena arena(4096, 65536);
        Base::TextView routerName = disconnected[index].keyLength > 0
            ? Base::TextView{disconnected[index].keyText, disconnected[index].keyLength}
            : Base::TextView{disconnected[index].routerRaw, disconnected[index].routerRawLength};
        Base::TextBuffer msg(arena, 2048);
        (void)msg.Append(Base::TextView::FromCString("connection to the router was lost: "));
        Base::TextView reasonView = reason.length > 0 ? reason : Base::TextView::FromCString("disconnected");
        (void)msg.Append(reasonView);
        if (reasonView.data[reasonView.length - 1] != '.') {
            (void)msg.Append(Base::TextView::FromCString("."));
        }
        (void)msg.Append(Base::TextView::FromCString(" The operation may or may not have finished; check before repeating it."));
        SendToolFailure(
            arena,
            Base::TextView{disconnected[index].clientIdRaw, disconnected[index].clientIdLength},
            disconnected[index].isModern,
            routerName,
            msg.View());
        FreeSlotStrings(disconnected[index]);
    }
}

void McpServer::HandleLine(Base::Arena& arena, Base::TextView line)
{
    const Text::JsonNode* root = nullptr;
    if (!Text::ParseJson(arena, line, root).IsOk() || root == nullptr) {
        SendError(arena, nullptr, false, PARSE_ERROR, "Parse error");
        return;
    }
    if (root->type != Text::NodeType::OBJECT) {
        SendError(arena, nullptr, false, INVALID_REQUEST, "Invalid request");
        return;
    }

    const Text::JsonNode* methodNode = root->Find("method");
    if (methodNode == nullptr && (root->Find("result") != nullptr || root->Find("error") != nullptr)) {
        return;
    }

    const Text::JsonNode* idNode = root->Find("id");
    bool hasId = false;
    if (idNode != nullptr) {
        int64_t idInt = 0;
        if (idNode->type != Text::NodeType::TEXT && !(idNode->type == Text::NodeType::NUMBER && idNode->GetInt64(idInt))) {
            SendError(arena, nullptr, false, INVALID_REQUEST, "Invalid request");
            return;
        }
        hasId = true;
    }

    const Text::JsonNode* jsonRpcNode = root->Find("jsonrpc");
    if (jsonRpcNode == nullptr || jsonRpcNode->type != Text::NodeType::TEXT
        || !jsonRpcNode->text.Equals(Base::TextView::FromCString("2.0"))) {
        SendError(arena, idNode, hasId, INVALID_REQUEST, "Invalid request");
        return;
    }

    if (methodNode == nullptr || methodNode->type != Text::NodeType::TEXT || methodNode->text.length == 0) {
        SendError(arena, idNode, hasId, INVALID_REQUEST, "Invalid request");
        return;
    }
    Base::TextView method = methodNode->text;

    const Text::JsonNode* paramsNode = root->Find("params");
    if (!hasId) {
        if (method.Equals(Base::TextView::FromCString("notifications/cancelled"))
            && paramsNode != nullptr && paramsNode->type == Text::NodeType::OBJECT) {
            const Text::JsonNode* requestIdNode = paramsNode->Find("requestId");
            if (requestIdNode != nullptr && requestIdNode->raw.length > 0) {
                CancelPendingByClientId(requestIdNode->raw);
            }
        }
        return;
    }

    if (paramsNode != nullptr && paramsNode->type != Text::NodeType::OBJECT) {
        SendError(arena, idNode, true, INVALID_PARAMS, "params must be an object");
        return;
    }

    bool isModern = false;
    if (paramsNode != nullptr) {
        const Text::JsonNode* metaNode = paramsNode->Find("_meta");
        if (metaNode != nullptr && metaNode->type == Text::NodeType::OBJECT) {
            if (metaNode->Find(PROTOCOL_VERSION_FIELD) != nullptr) {
                isModern = true;
            }
        }
    }

    if (isModern) {
        HandleModernRequest(arena, idNode, method, paramsNode);
    } else {
        HandleLegacyRequest(arena, idNode, method, paramsNode);
    }
}

void McpServer::HandleModernRequest(Base::Arena& arena, const Text::JsonNode* idNode, Base::TextView method, const Text::JsonNode* paramsNode)
{
    const Text::JsonNode* metaNode = paramsNode->Find("_meta");
    const Text::JsonNode* versionNode = metaNode->Find(PROTOCOL_VERSION_FIELD);
    if (versionNode == nullptr || versionNode->type != Text::NodeType::TEXT) {
        SendError(arena, idNode, true, INVALID_PARAMS, "missing required _meta field: io.modelcontextprotocol/protocolVersion");
        return;
    }
    if (!versionNode->text.Equals(Base::TextView::FromCString(MODERN_VERSION))) {
        Base::TextBuffer buffer(arena, MAX_SMALL_RESPONSE_BYTES);
        Json::JsonWriter writer(buffer);
        WriteUnsupportedVersionResponse(writer, idNode, true, versionNode->text);
        if (writer.Finish().IsOk()) {
            WriteOutputLine(buffer.View());
        } else {
            SendError(arena, idNode, true, INTERNAL_ERROR, "Internal error");
        }
        return;
    }

    const Text::JsonNode* capabilitiesNode = metaNode->Find(CLIENT_CAPABILITIES_FIELD);
    if (capabilitiesNode == nullptr || capabilitiesNode->type != Text::NodeType::OBJECT) {
        SendError(arena, idNode, true, INVALID_PARAMS, "missing required _meta field: io.modelcontextprotocol/clientCapabilities");
        return;
    }

    Base::TextView clientName = Base::TextView::FromCString("unknown");
    const Text::JsonNode* clientInfoNode = metaNode->Find(CLIENT_INFO_FIELD);
    if (clientInfoNode != nullptr && clientInfoNode->type == Text::NodeType::OBJECT) {
        const Text::JsonNode* nameNode = clientInfoNode->Find("name");
        if (nameNode != nullptr && nameNode->type == Text::NodeType::TEXT && nameNode->text.length > 0) {
            clientName = nameNode->text;
        }
    }

    if (method.Equals(Base::TextView::FromCString("server/discover"))) {
        Base::TextBuffer buffer(arena, MAX_SMALL_RESPONSE_BYTES);
        Json::JsonWriter writer(buffer);
        WriteDiscoverResponse(writer, idNode->raw, true, settings.version);
        if (writer.Finish().IsOk()) {
            WriteOutputLine(buffer.View());
        } else {
            SendError(arena, idNode, true, INTERNAL_ERROR, "Internal error");
        }
    } else if (method.Equals(Base::TextView::FromCString("tools/list"))) {
        HandleToolsList(arena, idNode, true, paramsNode);
    } else if (method.Equals(Base::TextView::FromCString("tools/call"))) {
        HandleToolsCall(arena, idNode, true, clientName, paramsNode);
    } else {
        SendError(arena, idNode, true, METHOD_NOT_FOUND, "Method not found");
    }
}

void McpServer::HandleLegacyRequest(Base::Arena& arena, const Text::JsonNode* idNode, Base::TextView method, const Text::JsonNode* paramsNode)
{
    if (method.Equals(Base::TextView::FromCString("initialize"))) {
        const Text::JsonNode* versionNode = paramsNode != nullptr ? paramsNode->Find("protocolVersion") : nullptr;
        if (versionNode == nullptr || versionNode->type != Text::NodeType::TEXT) {
            SendError(arena, idNode, true, INVALID_PARAMS, "protocolVersion is required");
            return;
        }
        const Text::JsonNode* clientInfoNode = paramsNode->Find("clientInfo");
        if (clientInfoNode != nullptr && clientInfoNode->type == Text::NodeType::OBJECT) {
            const Text::JsonNode* nameNode = clientInfoNode->Find("name");
            if (nameNode != nullptr && nameNode->type == Text::NodeType::TEXT) {
                RememberLegacyClientName(nameNode->text);
            }
        }
        {
            Platform::MutexLock lock(clientLock);
            legacyInitialized = true;
        }

        Base::TextBuffer buffer(arena, MAX_SMALL_RESPONSE_BYTES);
        Json::JsonWriter writer(buffer);
        WriteInitializeResponse(writer, idNode->raw, settings.version);
        if (writer.Finish().IsOk()) {
            WriteOutputLine(buffer.View());
        } else {
            SendError(arena, idNode, true, INTERNAL_ERROR, "Internal error");
        }
        return;
    }

    if (method.Equals(Base::TextView::FromCString("ping"))) {
        Base::TextBuffer buffer(arena, MAX_SMALL_RESPONSE_BYTES);
        Json::JsonWriter writer(buffer);
        WritePingResponse(writer, idNode->raw, false, settings.version);
        if (writer.Finish().IsOk()) {
            WriteOutputLine(buffer.View());
        } else {
            SendError(arena, idNode, true, INTERNAL_ERROR, "Internal error");
        }
        return;
    }

    if (method.Equals(Base::TextView::FromCString("tools/list"))) {
        HandleToolsList(arena, idNode, false, paramsNode);
        return;
    }

    if (method.Equals(Base::TextView::FromCString("tools/call"))) {
        Base::TextView clientName;
        char localName[65];
        {
            Platform::MutexLock lock(clientLock);
            if (legacyClientName[0] != '\0') {
                memcpy(localName, legacyClientName, sizeof(localName));
                clientName = Base::TextView::FromCString(localName);
            } else {
                clientName = Base::TextView::FromCString("unknown");
            }
        }
        HandleToolsCall(arena, idNode, false, clientName, paramsNode);
        return;
    }

    SendError(arena, idNode, true, METHOD_NOT_FOUND, "Method not found");
}

void McpServer::HandleToolsList(Base::Arena& arena, const Text::JsonNode* idNode, bool isModern, const Text::JsonNode* paramsNode)
{
    if (paramsNode != nullptr && paramsNode->type == Text::NodeType::OBJECT) {
        const Text::JsonNode* cursorNode = paramsNode->Find("cursor");
        if (cursorNode != nullptr && cursorNode->type != Text::NodeType::NONE) {
            SendError(arena, idNode, true, INVALID_PARAMS, "invalid cursor");
            return;
        }
    }
    Base::TextBuffer buffer(arena, MAX_TOOLS_LIST_RESPONSE_BYTES);
    Json::JsonWriter writer(buffer);
    BeginResult(writer, idNode->raw, isModern, settings.version);
    writer.Key("tools");
    writer.BeginArray();
    if (builtinTools != nullptr) {
        if (!Catalog::WriteBuiltinTools(arena, *builtinTools, writer).IsOk()) {
            SendError(arena, idNode, true, INTERNAL_ERROR, "Internal error");
            return;
        }
    }
    writer.EndArray();
    if (isModern) {
        WriteToolsListCacheMembers(writer);
    }
    EndResult(writer);
    if (!writer.Finish().IsOk()) {
        SendError(arena, idNode, true, INTERNAL_ERROR, "Internal error");
        return;
    }
    WriteOutputLine(buffer.View());
}

void McpServer::HandleToolsCall(Base::Arena& arena, const Text::JsonNode* idNode, bool isModern, Base::TextView clientName, const Text::JsonNode* paramsNode)
{
    if (paramsNode == nullptr || paramsNode->type != Text::NodeType::OBJECT) {
        SendError(arena, idNode, true, INVALID_PARAMS, "Invalid params");
        return;
    }

    const Text::JsonNode* nameNode = paramsNode->Find("name");
    if (nameNode == nullptr || nameNode->type != Text::NodeType::TEXT || nameNode->text.length == 0) {
        SendError(arena, idNode, true, INVALID_PARAMS, "tool name is required");
        return;
    }

    const Text::JsonNode* argumentsNode = paramsNode->Find("arguments");
    if (argumentsNode != nullptr && argumentsNode->type != Text::NodeType::OBJECT && argumentsNode->type != Text::NodeType::NONE) {
        SendError(arena, idNode, true, INVALID_PARAMS, "arguments must be an object");
        return;
    }

    Base::TextView toolName = nameNode->text;
    const Text::JsonNode* builtinTool = Catalog::FindToolByName(builtinTools, toolName);
    if (builtinTool == nullptr) {
        Base::TextBuffer errorBuffer(arena, 256);
        (void)errorBuffer.Append(Base::TextView::FromCString("Unknown tool: "));
        size_t nameLimit = TruncateUtf8Length(toolName, 64);
        (void)errorBuffer.Append(Base::TextView{toolName.data, nameLimit});
        const char* errorCString = nullptr;
        if (errorBuffer.ToCString(errorCString).IsOk()) {
            SendError(arena, idNode, true, INVALID_PARAMS, errorCString);
        } else {
            SendError(arena, idNode, true, INVALID_PARAMS, "Unknown tool");
        }
        return;
    }

    const Text::JsonNode* routerNode = (argumentsNode != nullptr && argumentsNode->type == Text::NodeType::OBJECT)
        ? argumentsNode->Find(Catalog::ROUTER_PARAMETER)
        : nullptr;
    if (routerNode == nullptr) {
        SendToolFailure(
            arena,
            idNode->raw,
            isModern,
            Base::TextView{nullptr, 0},
            Base::TextView::FromCString(
                "router is required: give the IP address or host name of the router, for example 192.168.1.1. "
                "If the user has not said which router, ask."));
        return;
    }
    if (routerNode->type != Text::NodeType::TEXT) {
        SendToolFailure(
            arena,
            idNode->raw,
            isModern,
            Base::TextView{nullptr, 0},
            Base::TextView::FromCString("router must be a string"));
        return;
    }

    Base::TextView routerRaw = routerNode->text;
    Address::RouterAddress parsedAddress{};
    Base::Status parseStatus = Address::ParseRouterAddress(routerRaw, parsedAddress);
    if (!parseStatus.IsOk()) {
        SendToolFailure(
            arena,
            idNode->raw,
            isModern,
            routerRaw,
            Base::TextView::FromCString(parseStatus.message));
        return;
    }

    Base::TextView cleanArgumentsJson;
    if (!Catalog::RemoveRouterParameter(arena, argumentsNode, cleanArgumentsJson).IsOk()) {
        SendError(arena, idNode, true, INTERNAL_ERROR, "out of memory");
        return;
    }

    bool isReadOnly = Catalog::IsReadOnlyTool(*builtinTool);

    size_t allocatedSlot = MAX_PENDING_CALLS;
    {
        Platform::MutexLock lock(pendingLock);
        for (size_t index = 0; index < MAX_PENDING_CALLS; ++index) {
            if (!pendingCalls[index].active && !pendingCalls[index].threadRunning) {
                allocatedSlot = index;
                break;
            }
        }
    }

    if (allocatedSlot == MAX_PENDING_CALLS) {
        SendToolFailure(
            arena,
            idNode->raw,
            isModern,
            routerRaw,
            Base::TextView::FromCString("too many calls in progress"));
        return;
    }

    // 等待该槽位上已退出的旧线程完成 Join
    (void)workerThreads[allocatedSlot].Join(Platform::WAIT_FOREVER);

    uint64_t nowMs = Platform::NowMs();
    uint64_t timeoutMs = static_cast<uint64_t>(settings.callTimeoutSeconds) * 1000;
    bool startFailed = false;

    {
        Platform::MutexLock lock(pendingLock);
        PendingCall& slot = pendingCalls[allocatedSlot];
        FreeSlotStrings(slot);
        slot.active = true;
        slot.threadRunning = true;
        slot.cancelled = false;
        slot.sendAttempted = false;
        slot.forwardId = 0;
        slot.linkId = 0;
        slot.isModern = isModern;
        slot.isReadOnly = isReadOnly;
        slot.port = parsedAddress.port;
        slot.hasIp = parsedAddress.hasIp;
        slot.ipIsV6 = parsedAddress.ip.isV6;
        if (parsedAddress.hasIp) {
            memcpy(slot.ipBytes, parsedAddress.ip.bytes, 16);
        }
        slot.sentMs = 0;
        slot.deadlineMs = nowMs + timeoutMs;

        size_t dummyLen = 0;
        slot.clientIdRaw = DuplicateText(idNode->raw, slot.clientIdLength);
        slot.toolName = DuplicateText(toolName, slot.toolNameLength);
        slot.argumentsJson = DuplicateText(cleanArgumentsJson, slot.argumentsJsonLength);
        slot.routerRaw = DuplicateText(routerRaw, slot.routerRawLength);
        slot.userText = DuplicateText(parsedAddress.user, slot.userLength);
        slot.hostText = DuplicateText(parsedAddress.host, slot.hostLength);
        slot.zoneText = parsedAddress.hasIp
            ? DuplicateText(parsedAddress.ip.zone, slot.zoneLength)
            : DuplicateText(Base::TextView{nullptr, 0}, dummyLen);
        slot.keyText = nullptr;
        slot.keyLength = 0;
        slot.clientNameText = DuplicateText(clientName, slot.clientNameLength);

        if (slot.clientIdRaw == nullptr || slot.toolName == nullptr ||
            slot.argumentsJson == nullptr || slot.routerRaw == nullptr ||
            slot.userText == nullptr || slot.hostText == nullptr ||
            slot.zoneText == nullptr || slot.clientNameText == nullptr) {
            slot.active = false;
            slot.threadRunning = false;
            FreeSlotStrings(slot);
            startFailed = true;
        } else {
            allDoneEvent.Reset();
            Base::Status threadStatus = workerThreads[allocatedSlot].Start(&McpServer::CallThreadEntry, &threadArgs[allocatedSlot]);
            if (!threadStatus.IsOk()) {
                slot.active = false;
                slot.threadRunning = false;
                FreeSlotStrings(slot);
                startFailed = true;
            }
        }
    }

    if (startFailed) {
        SendToolFailure(arena, idNode->raw, isModern, routerRaw, Base::TextView::FromCString("out of memory"));
    }
}

void McpServer::RunCallSlot(size_t slotIndex)
{
    Base::Arena arena(64 * 1024, 16 * 1024 * 1024);

    bool hasIp = false;
    uint16_t port = 0;
    bool isReadOnly = false;
    Base::TextView userView{};
    Base::TextView hostView{};
    Base::TextView toolNameView{};
    Base::TextView argumentsView{};
    Base::TextView routerRawView{};
    Base::TextView clientNameView{};
    Address::IpAddress resolvedIp{};
    bool copyFailed = false;

    {
        Platform::MutexLock lock(pendingLock);
        const PendingCall& slot = pendingCalls[slotIndex];
        if (!slot.active || slot.cancelled) {
            return;
        }
        hasIp = slot.hasIp;
        port = slot.port;
        isReadOnly = slot.isReadOnly;
        resolvedIp.isV6 = slot.ipIsV6;
        memcpy(resolvedIp.bytes, slot.ipBytes, 16);

        auto copyIntoArena = [&](const char* src, size_t len, Base::TextView& out) {
            char* dst = static_cast<char*>(arena.Allocate(len + 1, 1));
            if (dst == nullptr) {
                return false;
            }
            if (len > 0) {
                memcpy(dst, src, len);
            }
            dst[len] = '\0';
            out = Base::TextView{dst, len};
            return true;
        };
        if (!copyIntoArena(slot.userText, slot.userLength, userView) ||
            !copyIntoArena(slot.hostText, slot.hostLength, hostView) ||
            !copyIntoArena(slot.toolName, slot.toolNameLength, toolNameView) ||
            !copyIntoArena(slot.argumentsJson, slot.argumentsJsonLength, argumentsView) ||
            !copyIntoArena(slot.routerRaw, slot.routerRawLength, routerRawView) ||
            !copyIntoArena(slot.clientNameText, slot.clientNameLength, clientNameView)) {
            copyFailed = true;
        } else if (hasIp && slot.zoneLength > 0) {
            if (!copyIntoArena(slot.zoneText, slot.zoneLength, resolvedIp.zone)) {
                copyFailed = true;
            }
        }
    }

    if (copyFailed) {
        PendingCall snapshot{};
        if (TryTakeBySlotIndex(slotIndex, snapshot)) {
            SendToolFailure(arena, Base::TextView{snapshot.clientIdRaw, snapshot.clientIdLength}, snapshot.isModern, routerRawView, Base::TextView::FromCString("out of memory"));
            FreeSlotStrings(snapshot);
        }
        return;
    }

    auto failCall = [&](Base::TextView routerDisplay, Base::TextView message) {
        PendingCall snapshot{};
        if (TryTakeBySlotIndex(slotIndex, snapshot)) {
            SendToolFailure(
                arena,
                Base::TextView{snapshot.clientIdRaw, snapshot.clientIdLength},
                snapshot.isModern,
                routerDisplay,
                message);
            FreeSlotStrings(snapshot);
        }
    };

    if (!hasIp) {
        Base::Array<Base::TextView> candidates(arena);
        if (!Platform::ResolveHost(arena, hostView, candidates).IsOk() || candidates.Count() == 0) {
            Base::TextBuffer msg(arena, 512);
            (void)msg.Append(Base::TextView::FromCString("the host name "));
            (void)msg.Append(hostView);
            (void)msg.Append(Base::TextView::FromCString(" was not found. Check the name or use the IP address."));
            failCall(routerRawView, msg.View());
            return;
        }

        bool foundLocal = false;
        bool foundAny = false;
        Address::IpAddress firstIp{};
        Base::TextView firstIpText{};

        for (size_t index = 0; index < candidates.Count(); ++index) {
            Address::IpAddress candidateIp{};
            if (!Address::ParseIp(candidates.At(index), candidateIp)) {
                continue;
            }
            if (!foundAny) {
                foundAny = true;
                firstIp = candidateIp;
                firstIpText = candidates.At(index);
            }
            if (Address::IsLocalIp(candidateIp)) {
                resolvedIp = candidateIp;
                foundLocal = true;
                break;
            }
        }

        if (!foundAny) {
            Base::TextBuffer msg(arena, 512);
            (void)msg.Append(Base::TextView::FromCString("the host name "));
            (void)msg.Append(hostView);
            (void)msg.Append(Base::TextView::FromCString(" was not found. Check the name or use the IP address."));
            failCall(routerRawView, msg.View());
            return;
        }

        if (!foundLocal) {
            if (settings.allowPublic) {
                resolvedIp = firstIp;
            } else {
                Base::TextBuffer msg(arena, 512);
                (void)msg.Append(firstIpText);
                (void)msg.Append(Base::TextView::FromCString(
                    " is not on a local network. By default only local addresses are allowed. "
                    "To allow others, the user can add --allow-public before stdio in the MCP client's settings."));
                failCall(routerRawView, msg.View());
                return;
            }
        }
    } else if (!Address::IsLocalIp(resolvedIp) && !settings.allowPublic) {
        Base::TextBuffer ipBuf(arena, 128);
        (void)Address::AppendIp(resolvedIp, ipBuf);
        Base::TextBuffer msg(arena, 512);
        (void)msg.Append(ipBuf.View());
        (void)msg.Append(Base::TextView::FromCString(
            " is not on a local network. By default only local addresses are allowed. "
            "To allow others, the user can add --allow-public before stdio in the MCP client's settings."));
        failCall(routerRawView, msg.View());
        return;
    }

    Base::TextView targetView;
    Base::TextView keyView;
    Base::TextBuffer ipHostBuf(arena, 128);
    if (!Address::FormatTarget(arena, userView, resolvedIp, targetView).IsOk() ||
        !Address::FormatKey(arena, userView, resolvedIp, port, keyView).IsOk() ||
        !Address::AppendIp(resolvedIp, ipHostBuf).IsOk()) {
        failCall(routerRawView, Base::TextView::FromCString("out of memory"));
        return;
    }
    Base::TextView ipHostView = ipHostBuf.View();

    {
        Platform::MutexLock lock(pendingLock);
        PendingCall& slot = pendingCalls[slotIndex];
        if (!slot.active || slot.cancelled) {
            return;
        }
        slot.keyText = DuplicateText(keyView, slot.keyLength);
    }

    RouterLink* link = nullptr;
    for (int attempt = 0; attempt < 2; ++attempt) {
        Base::Status acquireStatus = linkTable.Acquire(keyView, targetView, ipHostView, port, link);
        if (!acquireStatus.IsOk()) {
            failCall(keyView, Base::TextView::FromCString(acquireStatus.message));
            return;
        }

        (void)link->WaitSettled(SETTLE_WAIT_MS);
        if (link->State() != LinkState::ONLINE) {
            Base::TextView failureMsg;
            (void)link->CopyFailure(arena, failureMsg);
            linkTable.Release(link);
            if (failureMsg.length == 0) {
                failureMsg = Base::TextView::FromCString("the router did not finish connecting in time");
            }
            failCall(keyView, failureMsg);
            return;
        }

        if (!link->OffersTool(toolNameView)) {
            if (attempt == 0 && linkTable.CloseIfUnused(link, REFRESH_TOOLS_MIN_AGE_MS)) {
                linkTable.Release(link);
                continue;
            }
            linkTable.Release(link);
            Base::TextBuffer msg(arena, 1024);
            if (isReadOnly) {
                (void)msg.Append(Base::TextView::FromCString("this router does not offer "));
                (void)msg.Append(toolNameView);
                (void)msg.Append(Base::TextView::FromCString(". It may lack the software the tool needs, or have an older openwrt-mcp."));
            } else {
                (void)msg.Append(Base::TextView::FromCString("this router does not offer "));
                (void)msg.Append(toolNameView);
                (void)msg.Append(Base::TextView::FromCString(
                    ". Tools that change a router are off until its owner allows them. Ask the user; if they agree, they can run this on the router: "
                    "uci add_list openwrt-mcp.main.allow_tool='"));
                (void)msg.Append(toolNameView);
                (void)msg.Append(Base::TextView::FromCString(
                    "'; uci commit openwrt-mcp. Then call again. "
                    "If it is already allowed, the router lacks the software the tool needs or has an older openwrt-mcp. "
                    "Do not change this setting yourself."));
            }
            failCall(keyView, msg.View());
            return;
        }

        int64_t forwardId = 0;
        uint64_t linkId = link->Id();
        linkTable.AddCall(linkId);
        {
            Platform::MutexLock lock(pendingLock);
            PendingCall& slot = pendingCalls[slotIndex];
            if (!slot.active || slot.cancelled) {
                linkTable.RemoveCall(linkId);
                linkTable.Release(link);
                return;
            }
            forwardId = nextForwardId;
            nextForwardId += 1;
            slot.forwardId = forwardId;
            slot.linkId = linkId;
            slot.sentMs = Platform::NowMs();
            slot.sendAttempted = true;
        }

        Base::TextBuffer requestBuffer(arena, REQUEST_BUFFER_MAX_BYTES);
        Json::JsonWriter writer(requestBuffer);
        writer.BeginObject();
        writer.Key("jsonrpc");
        writer.Text(Base::TextView::FromCString("2.0"));
        writer.Key("id");
        writer.Int64(forwardId);
        writer.Key("method");
        writer.Text(Base::TextView::FromCString("tools/call"));
        writer.Key("params");
        writer.BeginObject();
        writer.Key("name");
        writer.Text(toolNameView);
        writer.Key("arguments");
        writer.Raw(argumentsView);
        writer.Key("_meta");
        writer.BeginObject();
        writer.Key(PROTOCOL_VERSION_FIELD);
        writer.Text(Base::TextView::FromCString(MODERN_VERSION));
        writer.Key(CLIENT_CAPABILITIES_FIELD);
        writer.BeginObject();
        writer.EndObject();
        writer.Key(CLIENT_INFO_FIELD);
        writer.BeginObject();
        writer.Key("name");
        writer.Text(clientNameView);
        writer.Key("version");
        writer.Text(Base::TextView::FromCString(settings.version != nullptr ? settings.version : ""));
        writer.EndObject();
        writer.EndObject();
        writer.EndObject();
        writer.EndObject();
        if (!writer.Finish().IsOk()) {
            PendingCall snapshot{};
            if (TryTakeBySlotIndex(slotIndex, snapshot)) {
                linkTable.RemoveCall(linkId);
                SendToolFailure(arena, Base::TextView{snapshot.clientIdRaw, snapshot.clientIdLength}, snapshot.isModern, keyView, Base::TextView::FromCString("arguments are too large"));
                FreeSlotStrings(snapshot);
            }
            linkTable.Release(link);
            return;
        }

        Base::Status sendStatus = link->Send(requestBuffer.View());
        if (sendStatus.IsOk()) {
            linkTable.Release(link);
            return;
        }

        if (sendStatus.code == Base::StatusCode::UNAVAILABLE) {
            bool cleared = false;
            {
                Platform::MutexLock lock(pendingLock);
                PendingCall& slot = pendingCalls[slotIndex];
                if (slot.active && slot.linkId == linkId) {
                    slot.linkId = 0;
                    slot.forwardId = 0;
                    cleared = true;
                }
            }
            if (!cleared) {
                linkTable.Release(link);
                return;
            }
            linkTable.RemoveCall(linkId);
            linkTable.Release(link);
            if (attempt == 0) {
                continue;
            }
            failCall(keyView, Base::TextView::FromCString("the connection closed before the call was sent; try again"));
            return;
        }

        if (sendStatus.code == Base::StatusCode::INTERNAL) {
            linkTable.Release(link);
            return;
        }

        linkTable.RemoveCall(linkId);
        linkTable.Release(link);
        failCall(keyView, Base::TextView::FromCString(sendStatus.message));
        return;
    }
}

}
