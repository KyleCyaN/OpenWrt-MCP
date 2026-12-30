// 协议调度新版行为的单元测试：server/discover、请求头核对、版本检查与 tools/list。
// SPDX-License-Identifier: GPL-3.0-only

#include "Support/TestFramework.h"

#include "Base/Arena.h"
#include "Base/Status.h"
#include "Base/TextBuffer.h"
#include "Base/TextView.h"
#include "Json/JsonValue.h"
#include "Policy/Policy.h"
#include "Protocol/Dispatcher.h"
#include "Tools/Tool.h"
#include "Transport/Transport.h"

#include <stddef.h>
#include <stdint.h>
#include <string.h>

using Base::Arena;
using Base::Status;
using Base::StatusCode;
using Base::TextBuffer;
using Base::TextView;
using Json::JsonDocument;
using Json::JsonType;
using Json::JsonValue;
using Policy::PolicyGate;
using Protocol::Dispatcher;
using Tools::RiskLevel;
using Tools::ToolContext;
using Tools::ToolSpec;
using Transport::RequestInfo;
using Transport::ResponseInfo;
using Transport::TransportKind;

namespace {
// 默认内存池的块大小与总量上限
const size_t DEFAULT_CHUNK_BYTES = 1024;
const size_t DEFAULT_MAX_BYTES = 1048576;

// 响应输出的上限
const size_t OUTPUT_LIMIT = 1048576;

// 响应状态码
const int HTTP_OK = 200;
const int HTTP_NOT_FOUND = 404;
const int HTTP_INVALID = 400;

// JSON-RPC 错误代码
const int64_t METHOD_NOT_FOUND_CODE = -32601;
const int64_t INVALID_PARAMS_CODE = -32602;
const int64_t HEADER_MISMATCH_CODE = -32020;
const int64_t UNSUPPORTED_VERSION_CODE = -32022;

// 测试用服务器版本
const char* const SERVER_VERSION = "0.1.0-test";

// 说明文本
const char* const INSTRUCTIONS = "Tools for inspecting and developing on the OpenWrt device that runs this server. Tools that change the device must be allowed by the device owner first.";

// 测试用策略闸门：可设定被拒绝的工具、不可见的工具，并记录调用
class TestGate : public PolicyGate {
public:
    TestGate()
        : deniedToolName(nullptr), hiddenToolName(nullptr), recordCount(0), lastOutcomeCode(StatusCode::OK), hasClientName(false)
    {
    }

    bool IsVisible(const Tools::ToolSpec& tool) override
    {
        if (hiddenToolName == nullptr || tool.name == nullptr) {
            return true;
        }
        return strcmp(tool.name, hiddenToolName) != 0;
    }

    [[nodiscard]] Status CheckCall(const Tools::ToolSpec& tool) override
    {
        if (deniedToolName != nullptr && tool.name != nullptr && strcmp(tool.name, deniedToolName) == 0) {
            return Status::Fail(StatusCode::PERMISSION_DENIED, "tool requires permission");
        }
        return Status::Ok();
    }

    void RecordCall(const Tools::ToolSpec& tool, Base::TextView clientName, Base::Status outcome, int64_t durationMs) override
    {
        (void)tool;
        (void)durationMs;
        ++recordCount;
        lastOutcomeCode = outcome.code;
        lastClientName = clientName;
        hasClientName = true;
    }

    // 被拒绝的工具名
    const char* deniedToolName;
    // 不可见的工具名
    const char* hiddenToolName;
    // 记录次数
    size_t recordCount;
    // 最后一次记录的状态码
    StatusCode lastOutcomeCode;
    // 最后一次记录的客户端名字
    TextView lastClientName;
    bool hasClientName;
};

// 只读工具：返回 {"text":<arguments.text>}
Status EchoTextHandler(ToolContext& context, const JsonValue& arguments, Json::JsonWriter& result)
{
    (void)context;
    JsonValue textValue;
    Base::TextView text = TextView::FromCString("");
    if (!arguments.FindMember("text", textValue) || !textValue.GetText(text)) {
        return Status::Fail(StatusCode::INVALID_ARGUMENT, "text is required");
    }
    result.BeginObject();
    result.Key("text");
    result.Text(text);
    result.EndObject();
    return Status::Ok();
}

// 只读工具：写出超过结果上限的文本
Status BigResultHandler(ToolContext& context, const JsonValue& arguments, Json::JsonWriter& result)
{
    (void)context;
    (void)arguments;
    // 生成 1000 字节的填充文本，循环 300 次超过 262144 字节上限
    char fillerText[1001];
    memset(fillerText, 'x', 1000);
    fillerText[1000] = '\0';
    TextView filler;
    filler.data = fillerText;
    filler.length = 1000;
    result.BeginObject();
    result.Key("text");
    result.BeginArray();
    for (size_t index = 0; index < 300; ++index) {
        result.Text(filler);
    }
    result.EndArray();
    result.EndObject();
    return Status::Ok();
}

// 危险工具：执行时把静态计数加 1
int changeThingCount = 0;

Status ChangeThingHandler(ToolContext& context, const JsonValue& arguments, Json::JsonWriter& result)
{
    (void)context;
    (void)arguments;
    ++changeThingCount;
    result.BeginObject();
    result.Key("changed");
    result.Bool(true);
    result.EndObject();
    return Status::Ok();
}

// 工具目录
const ToolSpec ECHO_TEXT_SPEC = {
    "echo_text", "Echo Text", "Echo text back", "{\"type\":\"object\"}", RiskLevel::READ_ONLY, nullptr, EchoTextHandler,
};
const ToolSpec BIG_RESULT_SPEC = {
    "big_result", "Big Result", "Produce a big result", "{\"type\":\"object\"}", RiskLevel::READ_ONLY, nullptr, BigResultHandler,
};
const ToolSpec CHANGE_THING_SPEC = {
    "change_thing", "Change Thing", "Change something", "{\"type\":\"object\"}", RiskLevel::DANGEROUS, nullptr, ChangeThingHandler,
};
const ToolSpec* const TOOL_LIST[] = {&ECHO_TEXT_SPEC, &BIG_RESULT_SPEC, &CHANGE_THING_SPEC};
const size_t TOOL_LIST_COUNT = sizeof(TOOL_LIST) / sizeof(TOOL_LIST[0]);

// 发送一次请求并保存输出；输出内存由调用者的 Arena 持有，必须早于本函数内的缓冲存活
void Send(Dispatcher& dispatcher, Arena& arena, const RequestInfo& request, const char* body, ResponseInfo& response, TextView& outputSnapshot)
{
    TextBuffer output(arena, OUTPUT_LIMIT);
    dispatcher.HandleMessage(arena, request, TextView::FromCString(body), response, output);
    outputSnapshot = output.View();
}

// 取结果的错误对象，取不到返回 false
bool FindError(const JsonValue& root, JsonValue& errorValue)
{
    return root.FindMember("error", errorValue) && errorValue.Type() == JsonType::OBJECT;
}

// 取整数成员
bool GetIntMember(const JsonValue& object, const char* name, int64_t& value)
{
    JsonValue member;
    if (!object.FindMember(name, member)) {
        return false;
    }
    return member.GetInt64(value);
}

// 取文本成员
bool GetTextMember(const JsonValue& object, const char* name, TextView& value)
{
    JsonValue member;
    if (!object.FindMember(name, member)) {
        return false;
    }
    return member.GetText(value);
}
}

TEST_CASE(ModernDiscoverHttpAndStdio)
{
    Arena arena(DEFAULT_CHUNK_BYTES, DEFAULT_MAX_BYTES);
    TestGate gate;
    Dispatcher dispatcher(gate, TOOL_LIST, TOOL_LIST_COUNT, SERVER_VERSION);

    // STDIO 下直接按新版 _meta 走新版流程
    RequestInfo stdioRequest = {};
    stdioRequest.kind = TransportKind::STDIO;
    ResponseInfo stdioResponse;
    TextView stdioOutput;
    const char* stdioBody = "{\"jsonrpc\":\"2.0\",\"id\":\"a1\",\"method\":\"server/discover\",\"params\":{\"_meta\":{\"io.modelcontextprotocol/protocolVersion\":\"2026-07-28\",\"io.modelcontextprotocol/clientCapabilities\":{}}}}";
    Send(dispatcher, arena, stdioRequest, stdioBody, stdioResponse, stdioOutput);
    CHECK_INT(HTTP_OK, stdioResponse.httpStatus);
    CHECK(stdioResponse.hasBody);

    // 核对 stdio 响应的全部字段
    {
        JsonDocument document;
        CHECK(document.Parse(stdioOutput).IsOk());
        const JsonValue root = document.Root();
        TextView idText;
        CHECK(GetTextMember(root, "id", idText));
        CHECK(idText.Equals(TextView::FromCString("a1")));
        JsonValue result;
        CHECK(root.FindMember("result", result));
        CHECK(result.Type() == JsonType::OBJECT);
        TextView resultType;
        CHECK(GetTextMember(result, "resultType", resultType));
        CHECK(resultType.Equals(TextView::FromCString("complete")));
        JsonValue meta;
        CHECK(result.FindMember("_meta", meta));
        JsonValue serverInfo;
        CHECK(meta.FindMember("io.modelcontextprotocol/serverInfo", serverInfo));
        TextView nameText;
        CHECK(GetTextMember(serverInfo, "name", nameText));
        CHECK(nameText.Equals(TextView::FromCString("openwrt-mcp")));
        TextView versionText;
        CHECK(GetTextMember(serverInfo, "version", versionText));
        CHECK(versionText.Equals(TextView::FromCString(SERVER_VERSION)));
        JsonValue versions;
        CHECK(result.FindMember("supportedVersions", versions));
        CHECK_UINT(1, versions.ItemCount());
        JsonValue firstVersion;
        CHECK(versions.ItemAt(0, firstVersion));
        TextView firstVersionText;
        CHECK(firstVersion.GetText(firstVersionText));
        CHECK(firstVersionText.Equals(TextView::FromCString("2026-07-28")));
        JsonValue capabilities;
        CHECK(result.FindMember("capabilities", capabilities));
        JsonValue toolsCapability;
        CHECK(capabilities.FindMember("tools", toolsCapability));
        CHECK(toolsCapability.Type() == JsonType::OBJECT);
        TextView instructions;
        CHECK(GetTextMember(result, "instructions", instructions));
        CHECK(instructions.Equals(TextView::FromCString(INSTRUCTIONS)));
        int64_t ttlMs = 0;
        CHECK(GetIntMember(result, "ttlMs", ttlMs));
        CHECK_INT(60000, ttlMs);
        TextView cacheScope;
        CHECK(GetTextMember(result, "cacheScope", cacheScope));
        CHECK(cacheScope.Equals(TextView::FromCString("private")));
    }

    // HTTP 下请求头与 _meta 一致时成功
    RequestInfo httpRequest = {};
    httpRequest.kind = TransportKind::HTTP;
    httpRequest.protocolVersion = TextView::FromCString("2026-07-28");
    httpRequest.methodName = TextView::FromCString("server/discover");
    ResponseInfo httpResponse;
    TextView httpOutput;
    const char* httpBody = "{\"jsonrpc\":\"2.0\",\"id\":\"a1\",\"method\":\"server/discover\",\"params\":{\"_meta\":{\"io.modelcontextprotocol/protocolVersion\":\"2026-07-28\",\"io.modelcontextprotocol/clientCapabilities\":{}}}}";
    Send(dispatcher, arena, httpRequest, httpBody, httpResponse, httpOutput);
    CHECK_INT(HTTP_OK, httpResponse.httpStatus);
    CHECK(httpResponse.hasBody);
    {
        JsonDocument document;
        CHECK(document.Parse(httpOutput).IsOk());
        JsonValue result;
        CHECK(document.Root().FindMember("result", result));
        JsonValue versions;
        CHECK(result.FindMember("supportedVersions", versions));
        CHECK_UINT(1, versions.ItemCount());
    }
}

TEST_CASE(ModernIdIsEchoedAsIs)
{
    Arena arena(DEFAULT_CHUNK_BYTES, DEFAULT_MAX_BYTES);
    TestGate gate;
    Dispatcher dispatcher(gate, TOOL_LIST, TOOL_LIST_COUNT, SERVER_VERSION);

    RequestInfo request = {};
    request.kind = TransportKind::STDIO;
    ResponseInfo response;
    TextView output;
    const char* body = "{\"jsonrpc\":\"2.0\",\"id\":9007199254740993,\"method\":\"server/discover\",\"params\":{\"_meta\":{\"io.modelcontextprotocol/protocolVersion\":\"2026-07-28\",\"io.modelcontextprotocol/clientCapabilities\":{}}}}";
    Send(dispatcher, arena, request, body, response, output);
    CHECK_INT(HTTP_OK, response.httpStatus);
    CHECK(response.hasBody);
    {
        JsonDocument document;
        CHECK(document.Parse(output).IsOk());
        int64_t idValue = 0;
        CHECK(GetIntMember(document.Root(), "id", idValue));
        CHECK_INT(9007199254740993, idValue);
    }
}

TEST_CASE(ModernHeaderMismatch)
{
    Arena arena(DEFAULT_CHUNK_BYTES, DEFAULT_MAX_BYTES);
    TestGate gate;
    Dispatcher dispatcher(gate, TOOL_LIST, TOOL_LIST_COUNT, SERVER_VERSION);
    const char* body = "{\"jsonrpc\":\"2.0\",\"id\":1,\"method\":\"server/discover\",\"params\":{\"_meta\":{\"io.modelcontextprotocol/protocolVersion\":\"2026-07-28\",\"io.modelcontextprotocol/clientCapabilities\":{}}}}";

    // 版本请求头缺失
    RequestInfo missingVersion = {};
    missingVersion.kind = TransportKind::HTTP;
    missingVersion.methodName = TextView::FromCString("server/discover");
    ResponseInfo response;
    TextView output;
    Send(dispatcher, arena, missingVersion, body, response, output);
    CHECK_INT(HTTP_INVALID, response.httpStatus);
    CHECK(response.hasBody);
    {
        JsonDocument document;
        CHECK(document.Parse(output).IsOk());
        JsonValue errorValue;
        CHECK(FindError(document.Root(), errorValue));
        int64_t code = 0;
        CHECK(GetIntMember(errorValue, "code", code));
        CHECK_INT(HEADER_MISMATCH_CODE, code);
    }

    // 版本请求头不同
    RequestInfo differentVersion = {};
    differentVersion.kind = TransportKind::HTTP;
    differentVersion.protocolVersion = TextView::FromCString("2025-11-25");
    differentVersion.methodName = TextView::FromCString("server/discover");
    Send(dispatcher, arena, differentVersion, body, response, output);
    CHECK_INT(HTTP_INVALID, response.httpStatus);
    {
        JsonDocument document;
        CHECK(document.Parse(output).IsOk());
        JsonValue errorValue;
        CHECK(FindError(document.Root(), errorValue));
        int64_t code = 0;
        CHECK(GetIntMember(errorValue, "code", code));
        CHECK_INT(HEADER_MISMATCH_CODE, code);
    }

    // 方法名请求头缺失
    RequestInfo missingMethod = {};
    missingMethod.kind = TransportKind::HTTP;
    missingMethod.protocolVersion = TextView::FromCString("2026-07-28");
    Send(dispatcher, arena, missingMethod, body, response, output);
    CHECK_INT(HTTP_INVALID, response.httpStatus);
    {
        JsonDocument document;
        CHECK(document.Parse(output).IsOk());
        JsonValue errorValue;
        CHECK(FindError(document.Root(), errorValue));
        int64_t code = 0;
        CHECK(GetIntMember(errorValue, "code", code));
        CHECK_INT(HEADER_MISMATCH_CODE, code);
    }

    // 方法名请求头大小写不同
    RequestInfo differentMethodCase = {};
    differentMethodCase.kind = TransportKind::HTTP;
    differentMethodCase.protocolVersion = TextView::FromCString("2026-07-28");
    differentMethodCase.methodName = TextView::FromCString("Server/Discover");
    Send(dispatcher, arena, differentMethodCase, body, response, output);
    CHECK_INT(HTTP_INVALID, response.httpStatus);
    {
        JsonDocument document;
        CHECK(document.Parse(output).IsOk());
        JsonValue errorValue;
        CHECK(FindError(document.Root(), errorValue));
        int64_t code = 0;
        CHECK(GetIntMember(errorValue, "code", code));
        CHECK_INT(HEADER_MISMATCH_CODE, code);
    }

    // 同样的正文在 STDIO 下成功，因为 STDIO 不检查请求头
    RequestInfo stdioRequest = {};
    stdioRequest.kind = TransportKind::STDIO;
    Send(dispatcher, arena, stdioRequest, body, response, output);
    CHECK_INT(HTTP_OK, response.httpStatus);
    CHECK(response.hasBody);
}

TEST_CASE(ModernUnsupportedVersion)
{
    Arena arena(DEFAULT_CHUNK_BYTES, DEFAULT_MAX_BYTES);
    TestGate gate;
    Dispatcher dispatcher(gate, TOOL_LIST, TOOL_LIST_COUNT, SERVER_VERSION);

    RequestInfo request = {};
    request.kind = TransportKind::HTTP;
    request.protocolVersion = TextView::FromCString("2027-01-01");
    request.methodName = TextView::FromCString("server/discover");
    ResponseInfo response;
    TextView output;
    const char* body = "{\"jsonrpc\":\"2.0\",\"id\":1,\"method\":\"server/discover\",\"params\":{\"_meta\":{\"io.modelcontextprotocol/protocolVersion\":\"2027-01-01\",\"io.modelcontextprotocol/clientCapabilities\":{}}}}";
    Send(dispatcher, arena, request, body, response, output);
    CHECK_INT(HTTP_INVALID, response.httpStatus);
    CHECK(response.hasBody);
    {
        JsonDocument document;
        CHECK(document.Parse(output).IsOk());
        JsonValue errorValue;
        CHECK(FindError(document.Root(), errorValue));
        int64_t code = 0;
        CHECK(GetIntMember(errorValue, "code", code));
        CHECK_INT(UNSUPPORTED_VERSION_CODE, code);
        JsonValue data;
        CHECK(errorValue.FindMember("data", data));
        JsonValue supported;
        CHECK(data.FindMember("supported", supported));
        CHECK_UINT(1, supported.ItemCount());
        JsonValue firstSupported;
        CHECK(supported.ItemAt(0, firstSupported));
        TextView supportedText;
        CHECK(firstSupported.GetText(supportedText));
        CHECK(supportedText.Equals(TextView::FromCString("2026-07-28")));
        TextView requested;
        CHECK(GetTextMember(data, "requested", requested));
        CHECK(requested.Equals(TextView::FromCString("2027-01-01")));
    }
}

TEST_CASE(ModernMissingMetaFields)
{
    Arena arena(DEFAULT_CHUNK_BYTES, DEFAULT_MAX_BYTES);
    TestGate gate;
    Dispatcher dispatcher(gate, TOOL_LIST, TOOL_LIST_COUNT, SERVER_VERSION);

    // 只有请求头是新版而没有 _meta
    RequestInfo request = {};
    request.kind = TransportKind::HTTP;
    request.protocolVersion = TextView::FromCString("2026-07-28");
    request.methodName = TextView::FromCString("server/discover");
    ResponseInfo response;
    TextView output;
    Send(dispatcher, arena, request, "{\"jsonrpc\":\"2.0\",\"id\":1,\"method\":\"server/discover\"}", response, output);
    CHECK_INT(HTTP_INVALID, response.httpStatus);
    {
        JsonDocument document;
        CHECK(document.Parse(output).IsOk());
        JsonValue errorValue;
        CHECK(FindError(document.Root(), errorValue));
        int64_t code = 0;
        CHECK(GetIntMember(errorValue, "code", code));
        CHECK_INT(INVALID_PARAMS_CODE, code);
    }

    // 缺少 clientCapabilities
    RequestInfo stdioRequest = {};
    stdioRequest.kind = TransportKind::STDIO;
    const char* body = "{\"jsonrpc\":\"2.0\",\"id\":1,\"method\":\"server/discover\",\"params\":{\"_meta\":{\"io.modelcontextprotocol/protocolVersion\":\"2026-07-28\"}}}";
    Send(dispatcher, arena, stdioRequest, body, response, output);
    CHECK_INT(HTTP_INVALID, response.httpStatus);
    {
        JsonDocument document;
        CHECK(document.Parse(output).IsOk());
        JsonValue errorValue;
        CHECK(FindError(document.Root(), errorValue));
        int64_t code = 0;
        CHECK(GetIntMember(errorValue, "code", code));
        CHECK_INT(INVALID_PARAMS_CODE, code);
    }
}

TEST_CASE(ModernMethodNotFound)
{
    Arena arena(DEFAULT_CHUNK_BYTES, DEFAULT_MAX_BYTES);
    TestGate gate;
    Dispatcher dispatcher(gate, TOOL_LIST, TOOL_LIST_COUNT, SERVER_VERSION);

    RequestInfo request = {};
    request.kind = TransportKind::STDIO;
    ResponseInfo response;
    TextView output;

    // ping、initialize 与未知方法在新版 _meta 下都不支持
    const char* pingBody = "{\"jsonrpc\":\"2.0\",\"id\":1,\"method\":\"ping\",\"params\":{\"_meta\":{\"io.modelcontextprotocol/protocolVersion\":\"2026-07-28\",\"io.modelcontextprotocol/clientCapabilities\":{}}}}";
    Send(dispatcher, arena, request, pingBody, response, output);
    CHECK_INT(HTTP_NOT_FOUND, response.httpStatus);
    {
        JsonDocument document;
        CHECK(document.Parse(output).IsOk());
        JsonValue errorValue;
        CHECK(FindError(document.Root(), errorValue));
        int64_t code = 0;
        CHECK(GetIntMember(errorValue, "code", code));
        CHECK_INT(METHOD_NOT_FOUND_CODE, code);
    }

    const char* initializeBody = "{\"jsonrpc\":\"2.0\",\"id\":1,\"method\":\"initialize\",\"params\":{\"protocolVersion\":\"2025-11-25\",\"_meta\":{\"io.modelcontextprotocol/protocolVersion\":\"2026-07-28\",\"io.modelcontextprotocol/clientCapabilities\":{}}}}";
    Send(dispatcher, arena, request, initializeBody, response, output);
    CHECK_INT(HTTP_NOT_FOUND, response.httpStatus);
    {
        JsonDocument document;
        CHECK(document.Parse(output).IsOk());
        JsonValue errorValue;
        CHECK(FindError(document.Root(), errorValue));
        int64_t code = 0;
        CHECK(GetIntMember(errorValue, "code", code));
        CHECK_INT(METHOD_NOT_FOUND_CODE, code);
    }

    const char* unknownBody = "{\"jsonrpc\":\"2.0\",\"id\":1,\"method\":\"unknown/method\",\"params\":{\"_meta\":{\"io.modelcontextprotocol/protocolVersion\":\"2026-07-28\",\"io.modelcontextprotocol/clientCapabilities\":{}}}}";
    Send(dispatcher, arena, request, unknownBody, response, output);
    CHECK_INT(HTTP_NOT_FOUND, response.httpStatus);
    {
        JsonDocument document;
        CHECK(document.Parse(output).IsOk());
        JsonValue errorValue;
        CHECK(FindError(document.Root(), errorValue));
        int64_t code = 0;
        CHECK(GetIntMember(errorValue, "code", code));
        CHECK_INT(METHOD_NOT_FOUND_CODE, code);
    }
}

TEST_CASE(ModernToolsListHidesInvisibleTool)
{
    Arena arena(DEFAULT_CHUNK_BYTES, DEFAULT_MAX_BYTES);
    TestGate gate;
    gate.hiddenToolName = "change_thing";
    Dispatcher dispatcher(gate, TOOL_LIST, TOOL_LIST_COUNT, SERVER_VERSION);

    RequestInfo request = {};
    request.kind = TransportKind::STDIO;
    ResponseInfo response;
    TextView output;
    const char* body = "{\"jsonrpc\":\"2.0\",\"id\":1,\"method\":\"tools/list\",\"params\":{\"_meta\":{\"io.modelcontextprotocol/protocolVersion\":\"2026-07-28\",\"io.modelcontextprotocol/clientCapabilities\":{}}}}";
    Send(dispatcher, arena, request, body, response, output);
    CHECK_INT(HTTP_OK, response.httpStatus);
    CHECK(response.hasBody);
    {
        JsonDocument document;
        CHECK(document.Parse(output).IsOk());
        JsonValue result;
        CHECK(document.Root().FindMember("result", result));
        JsonValue tools;
        CHECK(result.FindMember("tools", tools));
        CHECK_UINT(2, tools.ItemCount());
        for (size_t index = 0; index < tools.ItemCount(); ++index) {
            JsonValue tool;
            CHECK(tools.ItemAt(index, tool));
            TextView name;
            CHECK(GetTextMember(tool, "name", name));
            CHECK(!name.Equals(TextView::FromCString("change_thing")));
        }
        int64_t ttlMs = 0;
        CHECK(GetIntMember(result, "ttlMs", ttlMs));
        CHECK_INT(60000, ttlMs);
    }

    // cursor 不为 null 时拒绝
    const char* cursorBody = "{\"jsonrpc\":\"2.0\",\"id\":1,\"method\":\"tools/list\",\"params\":{\"cursor\":\"x\",\"_meta\":{\"io.modelcontextprotocol/protocolVersion\":\"2026-07-28\",\"io.modelcontextprotocol/clientCapabilities\":{}}}}";
    Send(dispatcher, arena, request, cursorBody, response, output);
    CHECK_INT(HTTP_OK, response.httpStatus);
    {
        JsonDocument document;
        CHECK(document.Parse(output).IsOk());
        JsonValue errorValue;
        CHECK(FindError(document.Root(), errorValue));
        int64_t code = 0;
        CHECK(GetIntMember(errorValue, "code", code));
        CHECK_INT(INVALID_PARAMS_CODE, code);
    }
}
