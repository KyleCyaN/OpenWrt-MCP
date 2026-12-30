// 协议调度旧版行为的单元测试：initialize、ping、tools/list、通知与各类错误响应。
// SPDX-License-Identifier: GPL-3.0-only

#include "Support/TestFramework.h"

#include "Base/Arena.h"
#include "Base/Status.h"
#include "Base/TextBuffer.h"
#include "Base/TextView.h"
#include "Json/JsonValue.h"
#include "Json/JsonWriter.h"
#include "Policy/Policy.h"
#include "Protocol/Dispatcher.h"
#include "Tools/Tool.h"
#include "Transport/Transport.h"

#include <stddef.h>
#include <stdint.h>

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
const int HTTP_ACCEPTED = 202;
const int HTTP_INVALID = 400;

// JSON-RPC 错误代码
const int64_t PARSE_ERROR_CODE = -32700;
const int64_t INVALID_REQUEST_CODE = -32600;
const int64_t INVALID_PARAMS_CODE = -32602;
const int64_t UNSUPPORTED_VERSION_CODE = -32022;

// 测试用服务器版本
const char* const SERVER_VERSION = "0.1.0-test";

// 说明文本
const char* const INSTRUCTIONS = "Tools for inspecting and developing on the OpenWrt device that runs this server. Tools that change the device must be allowed by the device owner first.";

// 测试用策略闸门：全部可见、全部允许，只记录调用
class TestGate : public PolicyGate {
public:
    TestGate()
        : recordCount(0), lastOutcomeCode(StatusCode::OK), hasClientName(false)
    {
    }

    bool IsVisible(const Tools::ToolSpec& tool) override
    {
        (void)tool;
        return true;
    }

    [[nodiscard]] Status CheckCall(const Tools::ToolSpec& tool) override
    {
        (void)tool;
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
    Base::TextView text = Base::TextView::FromCString("");
    if (!arguments.FindMember("text", textValue) || !textValue.GetText(text)) {
        return Status::Fail(StatusCode::INVALID_ARGUMENT, "text is required");
    }
    result.BeginObject();
    result.Key("text");
    result.Text(text);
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
const ToolSpec CHANGE_THING_SPEC = {
    "change_thing", "Change Thing", "Change something", "{\"type\":\"object\"}", RiskLevel::DANGEROUS, nullptr, ChangeThingHandler,
};
const ToolSpec* const TOOL_LIST[] = {&ECHO_TEXT_SPEC, &CHANGE_THING_SPEC};
const size_t TOOL_LIST_COUNT = sizeof(TOOL_LIST) / sizeof(TOOL_LIST[0]);

// 发送一次请求并保存输出；输出内存由调用者的 Arena 持有，必须早于本函数内的缓冲存活
void Send(Dispatcher& dispatcher, Arena& arena, const RequestInfo& request, const char* body, ResponseInfo& response, TextView& outputSnapshot)
{
    TextBuffer output(arena, OUTPUT_LIMIT);
    dispatcher.HandleMessage(arena, request, TextView::FromCString(body), response, output);
    outputSnapshot = output.View();
}

// 构造 STDIO 请求
RequestInfo StdioRequest()
{
    RequestInfo request = {};
    request.kind = TransportKind::STDIO;
    return request;
}

// 构造不带请求头的 HTTP 请求
RequestInfo HttpRequest()
{
    RequestInfo request = {};
    request.kind = TransportKind::HTTP;
    return request;
}

// 校验错误响应的代码为指定 JSON-RPC 代码
void CheckErrorCode(const TextView& output, int64_t expectedCode)
{
    JsonDocument document;
    CHECK(document.Parse(output).IsOk());
    JsonValue errorValue;
    CHECK(document.Root().FindMember("error", errorValue));
    CHECK(errorValue.Type() == JsonType::OBJECT);
    int64_t code = 0;
    JsonValue codeValue;
    CHECK(errorValue.FindMember("code", codeValue));
    CHECK(codeValue.GetInt64(code));
    CHECK_INT(expectedCode, code);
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

TEST_CASE(LegacyInitializeReturnsLegacyVersion)
{
    Arena arena(DEFAULT_CHUNK_BYTES, DEFAULT_MAX_BYTES);
    TestGate gate;
    Dispatcher dispatcher(gate, TOOL_LIST, TOOL_LIST_COUNT, SERVER_VERSION);

    RequestInfo request = StdioRequest();
    ResponseInfo response;
    TextView output;
    const char* body = "{\"jsonrpc\":\"2.0\",\"id\":1,\"method\":\"initialize\",\"params\":{\"protocolVersion\":\"2025-06-18\",\"clientInfo\":{\"name\":\"TestClient\"}}}";
    Send(dispatcher, arena, request, body, response, output);
    CHECK_INT(HTTP_OK, response.httpStatus);
    CHECK(response.hasBody);
    {
        JsonDocument document;
        CHECK(document.Parse(output).IsOk());
        const JsonValue root = document.Root();
        JsonValue result;
        CHECK(root.FindMember("result", result));
        CHECK(result.Type() == JsonType::OBJECT);
        // 旧版结果不带 resultType 与 _meta
        JsonValue ignored;
        CHECK(!result.FindMember("resultType", ignored));
        CHECK(!result.FindMember("_meta", ignored));
        TextView protocolVersion;
        CHECK(GetTextMember(result, "protocolVersion", protocolVersion));
        CHECK(protocolVersion.Equals(TextView::FromCString("2025-11-25")));
        JsonValue capabilities;
        CHECK(result.FindMember("capabilities", capabilities));
        JsonValue toolsCapability;
        CHECK(capabilities.FindMember("tools", toolsCapability));
        CHECK(toolsCapability.Type() == JsonType::OBJECT);
        JsonValue serverInfo;
        CHECK(result.FindMember("serverInfo", serverInfo));
        TextView nameText;
        CHECK(GetTextMember(serverInfo, "name", nameText));
        CHECK(nameText.Equals(TextView::FromCString("openwrt-mcp")));
        TextView versionText;
        CHECK(GetTextMember(serverInfo, "version", versionText));
        CHECK(versionText.Equals(TextView::FromCString(SERVER_VERSION)));
        TextView instructions;
        CHECK(GetTextMember(result, "instructions", instructions));
        CHECK(instructions.Equals(TextView::FromCString(INSTRUCTIONS)));
    }
}

TEST_CASE(LegacyPingAndToolsList)
{
    Arena arena(DEFAULT_CHUNK_BYTES, DEFAULT_MAX_BYTES);
    TestGate gate;
    Dispatcher dispatcher(gate, TOOL_LIST, TOOL_LIST_COUNT, SERVER_VERSION);

    RequestInfo request = StdioRequest();
    ResponseInfo response;
    TextView output;

    Send(dispatcher, arena, request, "{\"jsonrpc\":\"2.0\",\"id\":1,\"method\":\"ping\"}", response, output);
    CHECK_INT(HTTP_OK, response.httpStatus);
    CHECK(response.hasBody);
    CHECK(output.Equals(TextView::FromCString("{\"jsonrpc\":\"2.0\",\"id\":1,\"result\":{}}")));

    // 旧版 tools/list 没有 ttlMs
    Send(dispatcher, arena, request, "{\"jsonrpc\":\"2.0\",\"id\":1,\"method\":\"tools/list\"}", response, output);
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
        JsonValue ttlValue;
        CHECK(!result.FindMember("ttlMs", ttlValue));
        JsonValue cacheScopeValue;
        CHECK(!result.FindMember("cacheScope", cacheScopeValue));
    }
}

TEST_CASE(LegacyHeaderVersionCheck)
{
    Arena arena(DEFAULT_CHUNK_BYTES, DEFAULT_MAX_BYTES);
    TestGate gate;
    Dispatcher dispatcher(gate, TOOL_LIST, TOOL_LIST_COUNT, SERVER_VERSION);

    // 请求头版本不是旧版时拒绝
    RequestInfo request = HttpRequest();
    request.protocolVersion = TextView::FromCString("2025-06-18");
    ResponseInfo response;
    TextView output;
    Send(dispatcher, arena, request, "{\"jsonrpc\":\"2.0\",\"id\":1,\"method\":\"tools/list\"}", response, output);
    CHECK_INT(HTTP_INVALID, response.httpStatus);
    CHECK(response.hasBody);
    CheckErrorCode(output, UNSUPPORTED_VERSION_CODE);
    {
        JsonDocument document;
        CHECK(document.Parse(output).IsOk());
        JsonValue errorValue;
        CHECK(document.Root().FindMember("error", errorValue));
        JsonValue data;
        CHECK(errorValue.FindMember("data", data));
        TextView requested;
        CHECK(GetTextMember(data, "requested", requested));
        CHECK(requested.Equals(TextView::FromCString("2025-06-18")));
    }

    // 没有请求头时放行
    RequestInfo noHeader = HttpRequest();
    Send(dispatcher, arena, noHeader, "{\"jsonrpc\":\"2.0\",\"id\":1,\"method\":\"tools/list\"}", response, output);
    CHECK_INT(HTTP_OK, response.httpStatus);
    CHECK(response.hasBody);
}

TEST_CASE(LegacyNotificationsDoNothing)
{
    Arena arena(DEFAULT_CHUNK_BYTES, DEFAULT_MAX_BYTES);
    TestGate gate;
    Dispatcher dispatcher(gate, TOOL_LIST, TOOL_LIST_COUNT, SERVER_VERSION);

    RequestInfo request = StdioRequest();
    ResponseInfo response;
    TextView output;

    Send(dispatcher, arena, request, "{\"jsonrpc\":\"2.0\",\"method\":\"notifications/initialized\"}", response, output);
    CHECK_INT(HTTP_ACCEPTED, response.httpStatus);
    CHECK(!response.hasBody);
    CHECK_UINT(0, output.length);

    // 没有 id 的 tools/call 不执行也不记录
    changeThingCount = 0;
    Send(dispatcher, arena, request, "{\"jsonrpc\":\"2.0\",\"method\":\"tools/call\",\"params\":{\"name\":\"change_thing\"}}", response, output);
    CHECK_INT(HTTP_ACCEPTED, response.httpStatus);
    CHECK(!response.hasBody);
    CHECK_UINT(0, output.length);
    CHECK_INT(0, changeThingCount);
    CHECK_UINT(0, gate.recordCount);
}

TEST_CASE(LegacyResponseFromPeerIsIgnored)
{
    Arena arena(DEFAULT_CHUNK_BYTES, DEFAULT_MAX_BYTES);
    TestGate gate;
    Dispatcher dispatcher(gate, TOOL_LIST, TOOL_LIST_COUNT, SERVER_VERSION);

    RequestInfo request = StdioRequest();
    ResponseInfo response;
    TextView output;
    Send(dispatcher, arena, request, "{\"jsonrpc\":\"2.0\",\"id\":1,\"result\":{}}", response, output);
    CHECK_INT(HTTP_ACCEPTED, response.httpStatus);
    CHECK(!response.hasBody);
    CHECK_UINT(0, output.length);
}

TEST_CASE(LegacyParseAndInvalidRequest)
{
    Arena arena(DEFAULT_CHUNK_BYTES, DEFAULT_MAX_BYTES);
    TestGate gate;
    Dispatcher dispatcher(gate, TOOL_LIST, TOOL_LIST_COUNT, SERVER_VERSION);

    RequestInfo request = StdioRequest();
    ResponseInfo response;
    TextView output;

    // 非法 JSON：-32700，错误响应里没有 id 成员
    Send(dispatcher, arena, request, "{\"jsonrpc\":", response, output);
    CHECK_INT(HTTP_INVALID, response.httpStatus);
    CHECK(response.hasBody);
    CheckErrorCode(output, PARSE_ERROR_CODE);
    {
        JsonDocument document;
        CHECK(document.Parse(output).IsOk());
        JsonValue idValue;
        CHECK(!document.Root().FindMember("id", idValue));
    }

    // 各类无效请求都是 -32600；后三项的 id 不是字符串或整数，错误响应里不带 id
    const char* invalidBodies[] = {
        "[]",
        "{\"jsonrpc\":\"2.0\",\"id\":null,\"method\":\"ping\"}",
        "{\"jsonrpc\":\"2.0\",\"id\":1.5,\"method\":\"ping\"}",
        "{\"jsonrpc\":\"2.0\",\"id\":{},\"method\":\"ping\"}",
        "{\"jsonrpc\":\"1.0\",\"id\":1,\"method\":\"ping\"}",
        "{\"jsonrpc\":\"2.0\",\"id\":1}",
    };
    for (size_t index = 0; index < sizeof(invalidBodies) / sizeof(invalidBodies[0]); ++index) {
        Send(dispatcher, arena, request, invalidBodies[index], response, output);
        CHECK_INT(HTTP_INVALID, response.httpStatus);
        CHECK(response.hasBody);
        CheckErrorCode(output, INVALID_REQUEST_CODE);
        JsonDocument document;
        CHECK(document.Parse(output).IsOk());
        if (index >= 1 && index <= 3) {
            JsonValue idValue;
            CHECK(!document.Root().FindMember("id", idValue));
        }
    }

    // params 为数组时按参数错误处理
    Send(dispatcher, arena, request, "{\"jsonrpc\":\"2.0\",\"id\":1,\"method\":\"ping\",\"params\":[]}", response, output);
    CHECK_INT(HTTP_INVALID, response.httpStatus);
    CHECK(response.hasBody);
    CheckErrorCode(output, INVALID_PARAMS_CODE);
}

TEST_CASE(LegacyRemembersClientNameForToolsCall)
{
    Arena arena(DEFAULT_CHUNK_BYTES, DEFAULT_MAX_BYTES);
    TestGate gate;
    Dispatcher dispatcher(gate, TOOL_LIST, TOOL_LIST_COUNT, SERVER_VERSION);

    RequestInfo request = StdioRequest();
    ResponseInfo response;
    TextView output;

    const char* initializeBody = "{\"jsonrpc\":\"2.0\",\"id\":1,\"method\":\"initialize\",\"params\":{\"protocolVersion\":\"2025-11-25\",\"clientInfo\":{\"name\":\"TestClient\"}}}";
    Send(dispatcher, arena, request, initializeBody, response, output);
    CHECK_INT(HTTP_OK, response.httpStatus);

    // 之后旧版的工具调用使用记录下来的客户端名字
    const char* callBody = "{\"jsonrpc\":\"2.0\",\"id\":2,\"method\":\"tools/call\",\"params\":{\"name\":\"echo_text\",\"arguments\":{\"text\":\"hi\"}}}";
    Send(dispatcher, arena, request, callBody, response, output);
    CHECK_INT(HTTP_OK, response.httpStatus);
    CHECK(response.hasBody);
    CHECK_UINT(1, gate.recordCount);
    CHECK(gate.hasClientName);
    CHECK(gate.lastClientName.Equals(TextView::FromCString("TestClient")));
    CHECK(gate.lastOutcomeCode == StatusCode::OK);
}
