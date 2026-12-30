// 协议调度实现：按顺序校验消息、区分新旧两个版本、检查请求头并处理只有 tools 能力的方法。
// SPDX-License-Identifier: GPL-3.0-only

#include "Protocol/Dispatcher.h"

#include "Json/JsonValue.h"
#include "Protocol/HeaderValue.h"
#include "Protocol/ToolSpecWriter.h"
#include "System/Clock.h"

#include <string.h>


namespace Protocol {

namespace {
// 协议版本
const char* const MODERN_VERSION = "2026-07-28";
const char* const LEGACY_VERSION = "2025-11-25";

// 各类长度与时间上限
const size_t MAX_TOOL_RESULT_BYTES = 262144;
const size_t MAX_RESPONSE_BYTES = 1048576;
const int64_t MAX_TOOL_DURATION_MS = 55000;
const int64_t CACHE_TTL_MS = 60000;

// 缓存范围
const char* const CACHE_SCOPE = "private";

// JSON-RPC 错误代码
const int64_t PARSE_ERROR = -32700;
const int64_t INVALID_REQUEST = -32600;
const int64_t METHOD_NOT_FOUND = -32601;
const int64_t INVALID_PARAMS = -32602;
const int64_t INTERNAL_ERROR = -32603;
const int64_t HEADER_MISMATCH = -32020;
const int64_t UNSUPPORTED_PROTOCOL_VERSION = -32022;

// 内部错误的响应
const int INTERNAL_ERROR_HTTP_STATUS = 500;
const char* const INTERNAL_ERROR_MESSAGE = "Internal error";

// _meta 成员名
const char* const PROTOCOL_VERSION_FIELD = "io.modelcontextprotocol/protocolVersion";
const char* const CLIENT_CAPABILITIES_FIELD = "io.modelcontextprotocol/clientCapabilities";
const char* const CLIENT_INFO_FIELD = "io.modelcontextprotocol/clientInfo";
const char* const SERVER_INFO_FIELD = "io.modelcontextprotocol/serverInfo";

// 固定的名字
const char* const SERVER_NAME = "openwrt-mcp";
const char* const UNKNOWN_CLIENT_NAME = "unknown";

// 说明文本
const char* const INSTRUCTIONS = "Tools for inspecting and developing on the OpenWrt device that runs this server. Tools that change the device must be allowed by the device owner first.";

// 请求方法名
const char* const METHOD_DISCOVER = "server/discover";
const char* const METHOD_INITIALIZE = "initialize";
const char* const METHOD_PING = "ping";
const char* const METHOD_TOOLS_LIST = "tools/list";
const char* const METHOD_TOOLS_CALL = "tools/call";

// 各类错误说明
const char* const PARSE_ERROR_MESSAGE = "Parse error";
const char* const INVALID_REQUEST_MESSAGE = "Invalid request";
const char* const METHOD_NOT_FOUND_MESSAGE = "Method not found";
const char* const PARAMS_NOT_OBJECT_MESSAGE = "params must be an object";
const char* const MISSING_PROTOCOL_VERSION_FIELD_MESSAGE = "missing required _meta field: io.modelcontextprotocol/protocolVersion";
const char* const MISSING_CLIENT_CAPABILITIES_MESSAGE = "missing required _meta field: io.modelcontextprotocol/clientCapabilities";
const char* const UNSUPPORTED_VERSION_MESSAGE = "Unsupported protocol version";
const char* const HEADER_PROTOCOL_VERSION_MESSAGE = "Header mismatch: MCP-Protocol-Version";
const char* const HEADER_METHOD_MESSAGE = "Header mismatch: Mcp-Method";
const char* const HEADER_TOOL_MESSAGE = "Header mismatch: Mcp-Name";
const char* const PROTOCOL_VERSION_REQUIRED_MESSAGE = "protocolVersion is required";
const char* const INVALID_CURSOR_MESSAGE = "invalid cursor";
const char* const TOOL_NAME_REQUIRED_MESSAGE = "tool name is required";
const char* const UNKNOWN_TOOL_MESSAGE = "Unknown tool";
const char* const ARGUMENTS_NOT_OBJECT_MESSAGE = "arguments must be an object";
const char* const RESULT_TOO_LARGE_MESSAGE = "result too large, request less data";
const char* const INVALID_RESULT_MESSAGE = "tool produced an invalid result";
const char* const DEFAULT_TOOL_FAILURE_MESSAGE = "tool failed";

// 工具不可用时记录的说明
const char* const TOOL_UNAVAILABLE_MESSAGE = "tool is unavailable";

// 旧版客户端名字的最大保留字节数
const size_t CLIENT_NAME_MAX_BYTES = 64;

// 由常量文本构造视图
Base::TextView View(const char* text)
{
    return Base::TextView::FromCString(text);
}

// 构造空视图
Base::TextView EmptyView()
{
    Base::TextView view;
    view.data = nullptr;
    view.length = 0;
    return view;
}

// 判断请求是否来自 HTTP
bool IsHttp(const Transport::RequestInfo& request)
{
    return request.kind == Transport::TransportKind::HTTP;
}

// 判断请求头成员是否存在：不存在时 data 为空指针
bool HasHeader(Base::TextView header)
{
    return header.data != nullptr;
}

// 判断请求头成员存在且内容完全相同
bool HeaderEquals(Base::TextView header, Base::TextView expected)
{
    return HasHeader(header) && header.Equals(expected);
}

// 判断请求头成员存在且内容等于指定常量文本
bool HeaderEqualsLiteral(Base::TextView header, const char* expectedText)
{
    return HasHeader(header) && header.Equals(View(expectedText));
}

// 没有提供客户端名字时使用的视图
Base::TextView UnknownClientName()
{
    return View(UNKNOWN_CLIENT_NAME);
}

// 判断请求方法是否等于指定方法名
bool IsMethod(Base::TextView method, const char* methodName)
{
    return method.Equals(View(methodName));
}

// 写版本数组，只支持新版
void WriteSupportedVersions(Json::JsonWriter& writer)
{
    writer.BeginArray();
    writer.Text(View(MODERN_VERSION));
    writer.EndArray();
}

// 写只有 tools 的能力对象
void WriteToolsCapability(Json::JsonWriter& writer)
{
    writer.BeginObject();
    writer.Key("tools");
    writer.BeginObject();
    writer.EndObject();
    writer.EndObject();
}

// 写服务器信息对象
void WriteServerInfo(Json::JsonWriter& writer, const char* serverVersion)
{
    writer.BeginObject();
    writer.Key("name");
    writer.Text(View(SERVER_NAME));
    writer.Key("version");
    writer.Text(View(serverVersion));
    writer.EndObject();
}

// 写缓存时长与范围
void WriteCacheMembers(Json::JsonWriter& writer)
{
    writer.Key("ttlMs");
    writer.Int64(CACHE_TTL_MS);
    writer.Key("cacheScope");
    writer.Text(View(CACHE_SCOPE));
}

// 判断工具是否可用：没有可用性检查或检查返回 true
bool IsToolAvailable(const Tools::ToolSpec& tool)
{
    if (tool.isAvailable == nullptr) {
        return true;
    }
    return tool.isAvailable();
}

// 写错误响应；sendId 为 false 时省略 id 成员
void WriteErrorResponse(Json::JsonWriter& writer, const Json::JsonValue* id, bool sendId, int64_t errorCode, const char* message)
{
    writer.BeginObject();
    writer.Key("jsonrpc");
    writer.Text(View("2.0"));
    if (sendId && id != nullptr) {
        writer.Key("id");
        (void)id->WriteTo(writer);
    }
    writer.Key("error");
    writer.BeginObject();
    writer.Key("code");
    writer.Int64(errorCode);
    writer.Key("message");
    writer.Text(View(message));
    writer.EndObject();
    writer.EndObject();
}

// 写不支持协议版本的错误响应，附加 supported 与 requested
void WriteUnsupportedVersionResponse(Json::JsonWriter& writer, const Json::JsonValue* id, bool sendId, Base::TextView requestedVersion)
{
    writer.BeginObject();
    writer.Key("jsonrpc");
    writer.Text(View("2.0"));
    if (sendId && id != nullptr) {
        writer.Key("id");
        (void)id->WriteTo(writer);
    }
    writer.Key("error");
    writer.BeginObject();
    writer.Key("code");
    writer.Int64(UNSUPPORTED_PROTOCOL_VERSION);
    writer.Key("message");
    writer.Text(View(UNSUPPORTED_VERSION_MESSAGE));
    writer.Key("data");
    writer.BeginObject();
    writer.Key("supported");
    WriteSupportedVersions(writer);
    writer.Key("requested");
    writer.Text(requestedVersion);
    writer.EndObject();
    writer.EndObject();
    writer.EndObject();
}

// 响应写不出来时的处理：output 还是空的就写内部错误，否则不发送正文
void SendInternalError(Base::Arena& arena, const Json::JsonValue& id, bool hasId, Transport::ResponseInfo& response, Base::TextBuffer& output)
{
    response.httpStatus = INTERNAL_ERROR_HTTP_STATUS;
    response.hasBody = false;
    if (output.View().length != 0) {
        return;
    }
    Base::TextBuffer composed(arena, MAX_RESPONSE_BYTES);
    Json::JsonWriter writer(composed);
    WriteErrorResponse(writer, &id, hasId, INTERNAL_ERROR, INTERNAL_ERROR_MESSAGE);
    if (writer.Finish().IsOk() && output.Append(composed.View()).IsOk()) {
        response.hasBody = true;
    }
}
}

Dispatcher::Dispatcher(Policy::PolicyGate& gate, const Tools::ToolSpec* const* catalog, size_t catalogSize, const char* version)
    : policyGate(gate), toolCatalog(catalog), toolCount(catalogSize), serverVersion(version)
{
    for (size_t index = 0; index < sizeof(legacyClientName); ++index) {
        legacyClientName[index] = '\0';
    }
}

void Dispatcher::HandleMessage(Base::Arena& arena, const Transport::RequestInfo& request, Base::TextView body, Transport::ResponseInfo& response, Base::TextBuffer& output)
{
    response.httpStatus = 400;
    response.hasBody = false;

    Call call;
    call.arena = &arena;
    call.request = &request;
    call.response = &response;
    call.output = &output;
    call.id = Json::JsonValue();
    call.hasId = false;
    call.method = EmptyView();
    call.params = Json::JsonValue();
    call.hasParams = false;
    call.isModern = false;
    call.clientName = EmptyView();

    // 1) 解析 body，失败返回解析错误，此时 id 未知
    Json::JsonDocument document;
    const Base::Status parseStatus = document.Parse(body);
    if (!parseStatus.IsOk()) {
        SendError(call, 400, PARSE_ERROR, PARSE_ERROR_MESSAGE);
        return;
    }
    const Json::JsonValue root = document.Root();

    // 2) 根必须是对象，批量请求在这里被拒绝
    if (root.Type() != Json::JsonType::OBJECT) {
        SendError(call, 400, INVALID_REQUEST, INVALID_REQUEST_MESSAGE);
        return;
    }

    // 3) 没有 method 但有 result 或 error 时，这是对方发来的响应，不处理
    Json::JsonValue ignoredMember;
    if (!root.FindMember("method", ignoredMember)
        && (root.FindMember("result", ignoredMember) || root.FindMember("error", ignoredMember))) {
        response.httpStatus = 202;
        response.hasBody = false;
        return;
    }

    // 4) 有 id 时必须是字符串或整数，否则按无效请求处理，错误响应里不带 id
    Json::JsonValue idValue;
    if (root.FindMember("id", idValue)) {
        const Json::JsonType idType = idValue.Type();
        if (idType != Json::JsonType::TEXT && idType != Json::JsonType::INTEGER) {
            SendError(call, 400, INVALID_REQUEST, INVALID_REQUEST_MESSAGE);
            return;
        }
        call.id = idValue;
        call.hasId = true;
    }

    // 5) jsonrpc 必须是文本 "2.0"，method 必须是非空文本
    Json::JsonValue jsonRpcValue;
    Base::TextView jsonRpcText = EmptyView();
    if (!root.FindMember("jsonrpc", jsonRpcValue)
        || !jsonRpcValue.GetText(jsonRpcText)
        || !jsonRpcText.Equals(View("2.0"))) {
        SendError(call, 400, INVALID_REQUEST, INVALID_REQUEST_MESSAGE);
        return;
    }
    Json::JsonValue methodValue;
    Base::TextView methodText = EmptyView();
    if (!root.FindMember("method", methodValue)
        || !methodValue.GetText(methodText)
        || methodText.length == 0) {
        SendError(call, 400, INVALID_REQUEST, INVALID_REQUEST_MESSAGE);
        return;
    }
    call.method = methodText;

    // 6) 没有 id 的通知不执行任何操作
    if (!call.hasId) {
        response.httpStatus = 202;
        response.hasBody = false;
        return;
    }

    // 7) params 存在时必须是对象
    Json::JsonValue paramsValue;
    if (root.FindMember("params", paramsValue)) {
        if (paramsValue.Type() != Json::JsonType::OBJECT) {
            SendError(call, 400, INVALID_PARAMS, PARAMS_NOT_OBJECT_MESSAGE);
            return;
        }
        call.params = paramsValue;
        call.hasParams = true;
    }

    // 8) 判断版本：params._meta 是对象且含协议版本成员时按新版，
    // 否则 HTTP 请求头协议版本等于新版时也按新版，其余按旧版
    Json::JsonValue metaValue;
    bool hasVersionMeta = false;
    if (call.hasParams) {
        Json::JsonValue candidateMeta;
        if (call.params.FindMember("_meta", candidateMeta) && candidateMeta.Type() == Json::JsonType::OBJECT) {
            Json::JsonValue versionMember;
            if (candidateMeta.FindMember(PROTOCOL_VERSION_FIELD, versionMember)) {
                hasVersionMeta = true;
                metaValue = candidateMeta;
            }
        }
    }
    if (hasVersionMeta || (IsHttp(request) && HeaderEqualsLiteral(request.protocolVersion, MODERN_VERSION))) {
        call.isModern = true;
    }

    if (call.isModern) {
        // 只用请求头识别出新版却没有 _meta 时，按缺少 _meta 必填成员处理
        if (!hasVersionMeta) {
            SendError(call, 400, INVALID_PARAMS, MISSING_PROTOCOL_VERSION_FIELD_MESSAGE);
            return;
        }
        if (!CheckModernRequest(call, metaValue)) {
            return;
        }
        if (IsMethod(call.method, METHOD_DISCOVER)) {
            HandleDiscover(call);
        } else if (IsMethod(call.method, METHOD_TOOLS_LIST)) {
            HandleToolsList(call);
        } else if (IsMethod(call.method, METHOD_TOOLS_CALL)) {
            HandleToolsCall(call);
        } else {
            SendError(call, 404, METHOD_NOT_FOUND, METHOD_NOT_FOUND_MESSAGE);
        }
        return;
    }

    if (!CheckLegacyRequest(call)) {
        return;
    }
    if (IsMethod(call.method, METHOD_INITIALIZE)) {
        HandleInitialize(call);
    } else if (IsMethod(call.method, METHOD_PING)) {
        HandlePing(call);
    } else if (IsMethod(call.method, METHOD_TOOLS_LIST)) {
        HandleToolsList(call);
    } else if (IsMethod(call.method, METHOD_TOOLS_CALL)) {
        HandleToolsCall(call);
    } else {
        SendError(call, 200, METHOD_NOT_FOUND, METHOD_NOT_FOUND_MESSAGE);
    }
}

void Dispatcher::SendError(Call& call, int httpStatus, int64_t errorCode, const char* message)
{
    Base::TextBuffer composed(*call.arena, MAX_RESPONSE_BYTES);
    Json::JsonWriter writer(composed);
    WriteErrorResponse(writer, &call.id, call.hasId, errorCode, message);
    if (!writer.Finish().IsOk() || !call.output->Append(composed.View()).IsOk()) {
        SendInternalError(*call.arena, call.id, call.hasId, *call.response, *call.output);
        return;
    }
    call.response->httpStatus = httpStatus;
    call.response->hasBody = true;
}

void Dispatcher::SendUnsupportedVersion(Call& call, Base::TextView requestedVersion)
{
    Base::TextBuffer composed(*call.arena, MAX_RESPONSE_BYTES);
    Json::JsonWriter writer(composed);
    WriteUnsupportedVersionResponse(writer, &call.id, call.hasId, requestedVersion);
    if (!writer.Finish().IsOk() || !call.output->Append(composed.View()).IsOk()) {
        SendInternalError(*call.arena, call.id, call.hasId, *call.response, *call.output);
        return;
    }
    call.response->httpStatus = 400;
    call.response->hasBody = true;
}

void Dispatcher::BeginResult(Call& call, Json::JsonWriter& writer)
{
    writer.BeginObject();
    writer.Key("jsonrpc");
    writer.Text(View("2.0"));
    writer.Key("id");
    (void)call.id.WriteTo(writer);
    writer.Key("result");
    writer.BeginObject();
    if (call.isModern) {
        writer.Key("resultType");
        writer.Text(View("complete"));
        writer.Key("_meta");
        writer.BeginObject();
        writer.Key(SERVER_INFO_FIELD);
        WriteServerInfo(writer, serverVersion);
        writer.EndObject();
    }
}

void Dispatcher::EndResult(Call& call, Json::JsonWriter& writer, Base::TextBuffer& composed)
{
    writer.EndObject();
    writer.EndObject();
    if (!writer.Finish().IsOk() || !call.output->Append(composed.View()).IsOk()) {
        SendInternalError(*call.arena, call.id, call.hasId, *call.response, *call.output);
        return;
    }
    call.response->httpStatus = 200;
    call.response->hasBody = true;
}

bool Dispatcher::CheckModernRequest(Call& call, const Json::JsonValue& meta)
{
    // 1) _meta 必须提供文本形式的协议版本
    Json::JsonValue versionValue;
    Base::TextView requestedVersion = EmptyView();
    if (!meta.FindMember(PROTOCOL_VERSION_FIELD, versionValue) || !versionValue.GetText(requestedVersion)) {
        SendError(call, 400, INVALID_PARAMS, MISSING_PROTOCOL_VERSION_FIELD_MESSAGE);
        return false;
    }

    // 2) HTTP 请求头协议版本必须存在且与 _meta 一致
    if (IsHttp(*call.request) && !HeaderEquals(call.request->protocolVersion, requestedVersion)) {
        SendError(call, 400, HEADER_MISMATCH, HEADER_PROTOCOL_VERSION_MESSAGE);
        return false;
    }

    // 3) 只支持新版版本
    if (!requestedVersion.Equals(View(MODERN_VERSION))) {
        SendUnsupportedVersion(call, requestedVersion);
        return false;
    }

    // 4) HTTP 请求头方法名必须存在且与 method 一致
    if (IsHttp(*call.request) && !HeaderEquals(call.request->methodName, call.method)) {
        SendError(call, 400, HEADER_MISMATCH, HEADER_METHOD_MESSAGE);
        return false;
    }

    // 5) 必须提供对象形式的客户端能力
    Json::JsonValue capabilitiesValue;
    if (!meta.FindMember(CLIENT_CAPABILITIES_FIELD, capabilitiesValue)
        || capabilitiesValue.Type() != Json::JsonType::OBJECT) {
        SendError(call, 400, INVALID_PARAMS, MISSING_CLIENT_CAPABILITIES_MESSAGE);
        return false;
    }

    // 6) 取客户端名字，取不到时按 unknown
    call.clientName = UnknownClientName();
    Json::JsonValue clientInfoValue;
    if (meta.FindMember(CLIENT_INFO_FIELD, clientInfoValue) && clientInfoValue.Type() == Json::JsonType::OBJECT) {
        Json::JsonValue nameValue;
        Base::TextView nameText = EmptyView();
        if (clientInfoValue.FindMember("name", nameValue) && nameValue.GetText(nameText)) {
            call.clientName = nameText;
        }
    }
    return true;
}

bool Dispatcher::CheckLegacyRequest(Call& call)
{
    // HTTP 请求头协议版本存在时必须等于旧版版本
    if (IsHttp(*call.request) && HasHeader(call.request->protocolVersion)
        && !HeaderEqualsLiteral(call.request->protocolVersion, LEGACY_VERSION)) {
        SendUnsupportedVersion(call, call.request->protocolVersion);
        return false;
    }
    if (legacyClientName[0] == '\0') {
        call.clientName = UnknownClientName();
    } else {
        call.clientName = View(legacyClientName);
    }
    return true;
}

void Dispatcher::HandleDiscover(Call& call)
{
    Base::TextBuffer composed(*call.arena, MAX_RESPONSE_BYTES);
    Json::JsonWriter writer(composed);
    BeginResult(call, writer);
    writer.Key("supportedVersions");
    WriteSupportedVersions(writer);
    writer.Key("capabilities");
    WriteToolsCapability(writer);
    writer.Key("instructions");
    writer.Text(View(INSTRUCTIONS));
    WriteCacheMembers(writer);
    EndResult(call, writer, composed);
}

void Dispatcher::HandleInitialize(Call& call)
{
    // 协议版本必须提供且为文本
    Json::JsonValue versionValue;
    Base::TextView protocolVersion = EmptyView();
    if (!call.hasParams || !call.params.FindMember("protocolVersion", versionValue)
        || !versionValue.GetText(protocolVersion)) {
        SendError(call, 200, INVALID_PARAMS, PROTOCOL_VERSION_REQUIRED_MESSAGE);
        return;
    }

    // 记录客户端名字，截断到 64 字节
    Json::JsonValue clientInfoValue;
    if (call.params.FindMember("clientInfo", clientInfoValue) && clientInfoValue.Type() == Json::JsonType::OBJECT) {
        Json::JsonValue nameValue;
        Base::TextView nameText = EmptyView();
        if (clientInfoValue.FindMember("name", nameValue) && nameValue.GetText(nameText)) {
            RememberClientName(nameText);
        }
    }

    // 不论请求哪个版本都返回旧版版本
    Base::TextBuffer composed(*call.arena, MAX_RESPONSE_BYTES);
    Json::JsonWriter writer(composed);
    BeginResult(call, writer);
    writer.Key("protocolVersion");
    writer.Text(View(LEGACY_VERSION));
    writer.Key("capabilities");
    WriteToolsCapability(writer);
    writer.Key("serverInfo");
    WriteServerInfo(writer, serverVersion);
    writer.Key("instructions");
    writer.Text(View(INSTRUCTIONS));
    EndResult(call, writer, composed);
}

void Dispatcher::HandlePing(Call& call)
{
    Base::TextBuffer composed(*call.arena, MAX_RESPONSE_BYTES);
    Json::JsonWriter writer(composed);
    BeginResult(call, writer);
    EndResult(call, writer, composed);
}

void Dispatcher::HandleToolsList(Call& call)
{
    // cursor 存在且不为 null 时拒绝
    Json::JsonValue cursorValue;
    if (call.hasParams && call.params.FindMember("cursor", cursorValue)
        && cursorValue.Type() != Json::JsonType::NONE) {
        SendError(call, 200, INVALID_PARAMS, INVALID_CURSOR_MESSAGE);
        return;
    }

    Base::TextBuffer composed(*call.arena, MAX_RESPONSE_BYTES);
    Json::JsonWriter writer(composed);
    BeginResult(call, writer);
    writer.Key("tools");
    writer.BeginArray();
    for (size_t index = 0; index < toolCount; ++index) {
        const Tools::ToolSpec* tool = toolCatalog[index];
        if (tool == nullptr || !policyGate.IsVisible(*tool) || !IsToolAvailable(*tool)) {
            continue;
        }
        WriteToolSpec(writer, *tool);
    }
    writer.EndArray();
    if (call.isModern) {
        WriteCacheMembers(writer);
    }
    EndResult(call, writer, composed);
}

void Dispatcher::HandleToolsCall(Call& call)
{
    // 1) 工具名必须存在且为文本
    Json::JsonValue nameValue;
    Base::TextView toolName = EmptyView();
    if (!call.hasParams || !call.params.FindMember("name", nameValue) || !nameValue.GetText(toolName)) {
        SendError(call, 400, INVALID_PARAMS, TOOL_NAME_REQUIRED_MESSAGE);
        return;
    }

    // 2) 新版 HTTP 需要核对 Mcp-Name 请求头，先判断请求头是否存在
    if (call.isModern && IsHttp(*call.request)) {
        if (!HasHeader(call.request->toolName)) {
            SendError(call, 400, HEADER_MISMATCH, HEADER_TOOL_MESSAGE);
            return;
        }
        Base::TextView headerToolName = EmptyView();
        const Base::Status decodeStatus = DecodeHeaderValue(*call.arena, call.request->toolName, headerToolName);
        if (!decodeStatus.IsOk() || !headerToolName.Equals(toolName)) {
            SendError(call, 400, HEADER_MISMATCH, HEADER_TOOL_MESSAGE);
            return;
        }
    }

    // 3) 目录里没有这个工具
    const Tools::ToolSpec* tool = FindTool(toolName);
    if (tool == nullptr) {
        SendError(call, 200, INVALID_PARAMS, UNKNOWN_TOOL_MESSAGE);
        return;
    }

    // 4) 策略检查；被拒绝的工具不执行，但照样记录，不可见的工具按未知工具回答
    const Base::Status checkStatus = policyGate.CheckCall(*tool);
    if (!checkStatus.IsOk()) {
        policyGate.RecordCall(*tool, call.clientName, checkStatus, 0);
        if (!policyGate.IsVisible(*tool)) {
            SendError(call, 200, INVALID_PARAMS, UNKNOWN_TOOL_MESSAGE);
        } else {
            SendToolFailure(call, checkStatus.message);
        }
        return;
    }

    // 5) 不可用的工具按未知工具处理
    if (!IsToolAvailable(*tool)) {
        policyGate.RecordCall(*tool, call.clientName, Base::Status::Fail(Base::StatusCode::UNAVAILABLE, TOOL_UNAVAILABLE_MESSAGE), 0);
        SendError(call, 200, INVALID_PARAMS, UNKNOWN_TOOL_MESSAGE);
        return;
    }

    // 6) 参数：不存在或为 null 时按空对象处理，其他非对象一律拒绝
    Json::JsonDocument emptyArguments;
    Json::JsonValue argumentsValue;
    if (call.hasParams && call.params.FindMember("arguments", argumentsValue)
        && argumentsValue.Type() != Json::JsonType::NONE) {
        if (argumentsValue.Type() != Json::JsonType::OBJECT) {
            policyGate.RecordCall(*tool, call.clientName, Base::Status::Fail(Base::StatusCode::INVALID_ARGUMENT, ARGUMENTS_NOT_OBJECT_MESSAGE), 0);
            SendError(call, 200, INVALID_PARAMS, ARGUMENTS_NOT_OBJECT_MESSAGE);
            return;
        }
    } else {
        if (!emptyArguments.Parse(View("{}")).IsOk()) {
            policyGate.RecordCall(*tool, call.clientName, Base::Status::Fail(Base::StatusCode::UNAVAILABLE, "out of memory"), 0);
            SendToolFailure(call, "out of memory");
            return;
        }
        argumentsValue = emptyArguments.Root();
    }

    // 7) 执行处理函数，结果写入独立的缓冲与写入器
    const int64_t startMs = System::MonotonicMs();
    Tools::ToolContext context = {*call.arena, call.clientName, startMs + MAX_TOOL_DURATION_MS, policyGate.Guard()};
    Base::TextBuffer resultBuffer(*call.arena, MAX_TOOL_RESULT_BYTES);
    Json::JsonWriter resultWriter(resultBuffer);
    Base::Status toolStatus = tool->handler(context, argumentsValue, resultWriter);

    // 8) 处理函数返回成功时再检查结果：太大或不可用统一报体积超限，其他问题报内部错误
    if (toolStatus.IsOk()) {
        const Base::Status finishStatus = resultWriter.Finish();
        if (!finishStatus.IsOk()) {
            if (finishStatus.code == Base::StatusCode::TOO_LARGE || finishStatus.code == Base::StatusCode::UNAVAILABLE) {
                toolStatus = Base::Status::Fail(Base::StatusCode::TOO_LARGE, RESULT_TOO_LARGE_MESSAGE);
            } else {
                toolStatus = Base::Status::Fail(Base::StatusCode::INTERNAL, INVALID_RESULT_MESSAGE);
            }
        } else {
            const Base::TextView resultView = resultBuffer.View();
            if (resultView.length == 0 || resultView.data[0] != '{') {
                toolStatus = Base::Status::Fail(Base::StatusCode::INTERNAL, INVALID_RESULT_MESSAGE);
            }
        }
    }

    // 9) 记录最终状态与耗时，再写响应；每次调用恰好记录一次
    const int64_t durationMs = System::MonotonicMs() - startMs;
    policyGate.RecordCall(*tool, call.clientName, toolStatus, durationMs);
    if (toolStatus.IsOk()) {
        SendToolSuccess(call, resultBuffer.View());
    } else {
        SendToolFailure(call, toolStatus.message);
    }
}

void Dispatcher::SendToolFailure(Call& call, const char* message)
{
    const Base::TextView failureMessage = message == nullptr ? EmptyView() : View(message);
    Base::TextBuffer composed(*call.arena, MAX_RESPONSE_BYTES);
    Json::JsonWriter writer(composed);
    BeginResult(call, writer);
    writer.Key("content");
    writer.BeginArray();
    writer.BeginObject();
    writer.Key("type");
    writer.Text(View("text"));
    writer.Key("text");
    if (failureMessage.length == 0) {
        writer.Text(View(DEFAULT_TOOL_FAILURE_MESSAGE));
    } else {
        writer.Text(failureMessage);
    }
    writer.EndObject();
    writer.EndArray();
    writer.Key("isError");
    writer.Bool(true);
    EndResult(call, writer, composed);
}

void Dispatcher::SendToolSuccess(Call& call, Base::TextView resultJson)
{
    Base::TextBuffer composed(*call.arena, MAX_RESPONSE_BYTES);
    Json::JsonWriter writer(composed);
    BeginResult(call, writer);
    writer.Key("content");
    writer.BeginArray();
    writer.BeginObject();
    writer.Key("type");
    writer.Text(View("text"));
    writer.Key("text");
    writer.Text(resultJson);
    writer.EndObject();
    writer.EndArray();
    writer.Key("structuredContent");
    writer.Raw(resultJson);
    writer.Key("isError");
    writer.Bool(false);
    EndResult(call, writer, composed);
}

const Tools::ToolSpec* Dispatcher::FindTool(Base::TextView toolName) const
{
    for (size_t index = 0; index < toolCount; ++index) {
        const Tools::ToolSpec* tool = toolCatalog[index];
        if (tool == nullptr || tool->name == nullptr) {
            continue;
        }
        if (toolName.Equals(View(tool->name))) {
            return tool;
        }
    }
    return nullptr;
}

void Dispatcher::RememberClientName(Base::TextView clientName)
{
    // 名字里含 0 字节时无法按文本保存，当成没有提供名字
    for (size_t index = 0; index < clientName.length; ++index) {
        if (clientName.data[index] == '\0') {
            legacyClientName[0] = '\0';
            return;
        }
    }
    size_t copyLength = clientName.length;
    if (copyLength > CLIENT_NAME_MAX_BYTES) {
        copyLength = CLIENT_NAME_MAX_BYTES;
    }
    if (copyLength > 0) {
        memcpy(legacyClientName, clientName.data, copyLength);
    }
    legacyClientName[copyLength] = '\0';
}

}
