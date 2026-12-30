// 协议调度 tools/call 的单元测试：成功、工具失败、体积超限、权限、请求头与输出上限。
// SPDX-License-Identifier: GPL-3.0-only

#include "Support/TestFramework.h"

#include "Base/Arena.h"
#include "Base/Status.h"
#include "Base/TextBuffer.h"
#include "Base/TextView.h"
#include "Json/JsonValue.h"
#include "Json/JsonWriter.h"
#include "Policy/Policy.h"
#include "Policy/ToolGuard.h"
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

// 输出上限被压到很小的情况
const size_t TINY_OUTPUT_LIMIT = 10;

// 新版请求的 _meta 片段：带协议版本、客户端能力与客户端信息
const char* const MODERN_META_FRAGMENT = "\"_meta\":{\"io.modelcontextprotocol/protocolVersion\":\"2026-07-28\",\"io.modelcontextprotocol/clientCapabilities\":{},\"io.modelcontextprotocol/clientInfo\":{\"name\":\"tool-test\"}}";

// 响应状态码
const int HTTP_OK = 200;
const int HTTP_INTERNAL = 500;
const int HTTP_INVALID = 400;

// JSON-RPC 错误代码
const int64_t INVALID_PARAMS_CODE = -32602;
const int64_t HEADER_MISMATCH_CODE = -32020;

// 测试用服务器版本
const char* const SERVER_VERSION = "0.1.0-test";

// 测试用策略闸门：可以设定被拒绝的工具与不可见的工具，并记录调用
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
    // 测试里直接设置的授权闸门，空指针表示不提供
    Policy::ToolGuard* guard = nullptr;

    Policy::ToolGuard* Guard() override
    {
        return guard;
    }
};

// 测试用的授权闸门：只用来核对处理函数拿到的指针
class TestGuard : public Policy::ToolGuard {
public:
    TestGuard() : grantsValue() {}

    const Policy::ToolGrants& Grants() const override
    {
        return grantsValue;
    }

    const char* StateDirectory() const override
    {
        return "/tmp";
    }

    void RecordDetail(const char* toolName, Base::TextView clientName, Base::TextView detail) override
    {
        (void)toolName;
        (void)clientName;
        (void)detail;
    }

private:
    Policy::ToolGrants grantsValue;
};

// 处理函数收到的 guard 指针
Policy::ToolGuard* capturedGuard = nullptr;
bool capturedGuardSet = false;

// 把处理函数收到的 guard 指针记下来
Status GuardCaptureHandler(ToolContext& context, const JsonValue& arguments, Json::JsonWriter& result)
{
    (void)arguments;
    capturedGuard = context.guard;
    capturedGuardSet = true;
    result.BeginObject();
    result.Key("hasGuard");
    result.Bool(context.guard != nullptr);
    result.EndObject();
    return Status::Ok();
}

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

// 只读工具：报告参数是不是对象
Status ArgumentKindHandler(ToolContext& context, const JsonValue& arguments, Json::JsonWriter& result)
{
    (void)context;
    result.BeginObject();
    result.Key("isObject");
    result.Bool(arguments.Type() == JsonType::OBJECT);
    result.EndObject();
    return Status::Ok();
}

// 工具目录：四个工具分别用于成功、体积超限、危险操作与参数类型检查；另一个用于核对授权闸门
const ToolSpec ECHO_TEXT_SPEC = {
    "echo_text", "Echo Text", "Echo text back", "{\"type\":\"object\"}", RiskLevel::READ_ONLY, nullptr, EchoTextHandler,
};
const ToolSpec BIG_RESULT_SPEC = {
    "big_result", "Big Result", "Produce a big result", "{\"type\":\"object\"}", RiskLevel::READ_ONLY, nullptr, BigResultHandler,
};
const ToolSpec CHANGE_THING_SPEC = {
    "change_thing", "Change Thing", "Change something", "{\"type\":\"object\"}", RiskLevel::DANGEROUS, nullptr, ChangeThingHandler,
};
const ToolSpec ARGUMENT_KIND_SPEC = {
    "argument_kind", "Argument Kind", "Report argument kind", "{\"type\":\"object\"}", RiskLevel::READ_ONLY, nullptr, ArgumentKindHandler,
};
// 工具目录里的授权检查工具
const ToolSpec GUARD_CAPTURE_SPEC = {
    "guard_capture", "Guard Capture", "Capture the guard pointer", "{\"type\":\"object\"}", RiskLevel::READ_ONLY, nullptr,
    GuardCaptureHandler,
};
const ToolSpec* const TOOL_LIST[] = {&ECHO_TEXT_SPEC, &BIG_RESULT_SPEC, &CHANGE_THING_SPEC, &ARGUMENT_KIND_SPEC};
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

// 构造新版 HTTP 请求，请求头与正文保持一致
RequestInfo ModernHttpRequest(const char* method, const char* toolNameHeader, bool hasToolHeader)
{
    RequestInfo request = {};
    request.kind = TransportKind::HTTP;
    request.protocolVersion = TextView::FromCString("2026-07-28");
    request.methodName = TextView::FromCString(method);
    if (hasToolHeader) {
        request.toolName = TextView::FromCString(toolNameHeader);
    }
    return request;
}

// 新版 tools/call 的正文：把工具名与参数拼进固定模板
TextView ModernCallBody(const char* toolName, const char* arguments)
{
    static char body[2048];
    body[0] = '\0';
    (void)strcat(body, "{\"jsonrpc\":\"2.0\",\"id\":1,\"method\":\"tools/call\",\"params\":{\"name\":\"");
    (void)strcat(body, toolName);
    (void)strcat(body, "\",\"arguments\":");
    (void)strcat(body, arguments);
    (void)strcat(body, ",");
    (void)strcat(body, MODERN_META_FRAGMENT);
    (void)strcat(body, "}}");
    TextView view;
    view.data = body;
    view.length = strlen(body);
    return view;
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

// 取调用结果里 content 数组第一项的文本
bool GetFirstContentText(const JsonValue& result, TextView& text)
{
    JsonValue content;
    if (!result.FindMember("content", content) || content.Type() != JsonType::ARRAY) {
        return false;
    }
    JsonValue firstItem;
    if (!content.ItemAt(0, firstItem) || firstItem.Type() != JsonType::OBJECT) {
        return false;
    }
    return GetTextMember(firstItem, "text", text);
}

// 取 error 对象的代码
bool GetErrorCode(const JsonValue& root, int64_t& code)
{
    JsonValue errorValue;
    if (!root.FindMember("error", errorValue) || errorValue.Type() != JsonType::OBJECT) {
        return false;
    }
    return GetIntMember(errorValue, "code", code);
}

// 取调用结果里的 isError，取不到返回 false
bool GetIsError(const JsonValue& result, bool& isError)
{
    JsonValue member;
    if (!result.FindMember("isError", member)) {
        return false;
    }
    return member.GetBool(isError);
}

// 把 JSON 值序列化成单行文本，用于比较两个值的内容
TextView RenderValue(Base::Arena& arena, const JsonValue& value)
{
    Base::TextBuffer buffer(arena, OUTPUT_LIMIT);
    Json::JsonWriter writer(buffer);
    const Base::Status status = value.WriteTo(writer);
    CHECK(status.IsOk());
    CHECK(writer.Finish().IsOk());
    return buffer.View();
}
}

TEST_CASE(ToolCallEchoTextSucceeds)
{
    Arena arena(DEFAULT_CHUNK_BYTES, DEFAULT_MAX_BYTES);
    TestGate gate;
    Dispatcher dispatcher(gate, TOOL_LIST, TOOL_LIST_COUNT, SERVER_VERSION);

    RequestInfo request = StdioRequest();
    ResponseInfo response;
    TextView output;
    const char* body = "{\"jsonrpc\":\"2.0\",\"id\":1,\"method\":\"tools/call\",\"params\":{\"name\":\"echo_text\",\"arguments\":{\"text\":\"hello\"}}}";
    Send(dispatcher, arena, request, body, response, output);
    CHECK_INT(HTTP_OK, response.httpStatus);
    CHECK(response.hasBody);
    CHECK_UINT(1, gate.recordCount);
    CHECK(gate.lastOutcomeCode == StatusCode::OK);

    JsonDocument document;
    CHECK(document.Parse(output).IsOk());
    const JsonValue root = document.Root();
    JsonValue result;
    CHECK(root.FindMember("result", result));
    // 旧版结果没有 resultType 与 _meta
    JsonValue ignored;
    CHECK(!result.FindMember("resultType", ignored));
    CHECK(!result.FindMember("_meta", ignored));
    bool isError = true;
    CHECK(GetIsError(result, isError));
    CHECK(!isError);

    // structuredContent 与 content[0].text 解析后的内容一致
    JsonValue structuredContent;
    CHECK(result.FindMember("structuredContent", structuredContent));
    TextView structuredText;
    CHECK(GetTextMember(structuredContent, "text", structuredText));
    CHECK(structuredText.Equals(TextView::FromCString("hello")));

    TextView contentText;
    CHECK(GetFirstContentText(result, contentText));
    JsonDocument contentDocument;
    CHECK(contentDocument.Parse(contentText).IsOk());
    TextView contentField;
    CHECK(GetTextMember(contentDocument.Root(), "text", contentField));
    CHECK(contentField.Equals(TextView::FromCString("hello")));
}

TEST_CASE(ToolCallEchoTextMissingText)
{
    Arena arena(DEFAULT_CHUNK_BYTES, DEFAULT_MAX_BYTES);
    TestGate gate;
    Dispatcher dispatcher(gate, TOOL_LIST, TOOL_LIST_COUNT, SERVER_VERSION);

    RequestInfo request = StdioRequest();
    ResponseInfo response;
    TextView output;
    const char* body = "{\"jsonrpc\":\"2.0\",\"id\":1,\"method\":\"tools/call\",\"params\":{\"name\":\"echo_text\",\"arguments\":{}}}";
    Send(dispatcher, arena, request, body, response, output);
    CHECK_INT(HTTP_OK, response.httpStatus);
    CHECK(response.hasBody);
    CHECK_UINT(1, gate.recordCount);
    CHECK(gate.lastOutcomeCode == StatusCode::INVALID_ARGUMENT);

    JsonDocument document;
    CHECK(document.Parse(output).IsOk());
    JsonValue result;
    CHECK(document.Root().FindMember("result", result));
    bool isError = false;
    CHECK(GetIsError(result, isError));
    CHECK(isError);
    TextView contentText;
    CHECK(GetFirstContentText(result, contentText));
    CHECK(contentText.Equals(TextView::FromCString("text is required")));
}

TEST_CASE(ToolCallBigResultTooLarge)
{
    Arena arena(DEFAULT_CHUNK_BYTES, DEFAULT_MAX_BYTES);
    TestGate gate;
    Dispatcher dispatcher(gate, TOOL_LIST, TOOL_LIST_COUNT, SERVER_VERSION);

    RequestInfo request = StdioRequest();
    ResponseInfo response;
    TextView output;
    const char* body = "{\"jsonrpc\":\"2.0\",\"id\":1,\"method\":\"tools/call\",\"params\":{\"name\":\"big_result\",\"arguments\":{}}}";
    Send(dispatcher, arena, request, body, response, output);
    CHECK_INT(HTTP_OK, response.httpStatus);
    CHECK(response.hasBody);
    CHECK_UINT(1, gate.recordCount);
    CHECK(gate.lastOutcomeCode == StatusCode::TOO_LARGE);

    // 响应必须是合法 JSON，且是工具失败结果
    JsonDocument document;
    CHECK(document.Parse(output).IsOk());
    JsonValue result;
    CHECK(document.Root().FindMember("result", result));
    bool isError = false;
    CHECK(GetIsError(result, isError));
    CHECK(isError);
}

TEST_CASE(ToolCallDeniedInvisibleTool)
{
    Arena arena(DEFAULT_CHUNK_BYTES, DEFAULT_MAX_BYTES);
    TestGate gate;
    gate.deniedToolName = "change_thing";
    gate.hiddenToolName = "change_thing";
    Dispatcher dispatcher(gate, TOOL_LIST, TOOL_LIST_COUNT, SERVER_VERSION);

    RequestInfo request = StdioRequest();
    ResponseInfo response;
    TextView invisibleOutput;
    changeThingCount = 0;
    const char* deniedBody = "{\"jsonrpc\":\"2.0\",\"id\":1,\"method\":\"tools/call\",\"params\":{\"name\":\"change_thing\"}}";
    Send(dispatcher, arena, request, deniedBody, response, invisibleOutput);
    CHECK_INT(HTTP_OK, response.httpStatus);
    CHECK(response.hasBody);
    // 被拒绝的调用不执行处理函数，但有审计记录
    CHECK_INT(0, changeThingCount);
    CHECK_UINT(1, gate.recordCount);
    CHECK(gate.lastOutcomeCode == StatusCode::PERMISSION_DENIED);

    // 与调用不存在的工具相比，除 id 外完全相同
    TextView missingOutput;
    const char* missingBody = "{\"jsonrpc\":\"2.0\",\"id\":2,\"method\":\"tools/call\",\"params\":{\"name\":\"no_such_tool\"}}";
    Send(dispatcher, arena, request, missingBody, response, missingOutput);
    CHECK_INT(HTTP_OK, response.httpStatus);
    CHECK(response.hasBody);
    // 只有一次记录，不存在的工具不记录
    CHECK_UINT(1, gate.recordCount);

    JsonDocument invisibleDocument;
    CHECK(invisibleDocument.Parse(invisibleOutput).IsOk());
    JsonDocument missingDocument;
    CHECK(missingDocument.Parse(missingOutput).IsOk());
    JsonValue invisibleError;
    CHECK(invisibleDocument.Root().FindMember("error", invisibleError));
    JsonValue missingError;
    CHECK(missingDocument.Root().FindMember("error", missingError));
    TextView invisibleErrorJson = RenderValue(arena, invisibleError);
    TextView missingErrorJson = RenderValue(arena, missingError);
    CHECK(invisibleErrorJson.Equals(missingErrorJson));

    int64_t invisibleCode = 0;
    CHECK(GetErrorCode(invisibleDocument.Root(), invisibleCode));
    CHECK_INT(INVALID_PARAMS_CODE, invisibleCode);
    TextView invisibleMessage;
    JsonValue messageValue;
    CHECK(invisibleError.FindMember("message", messageValue));
    CHECK(messageValue.GetText(invisibleMessage));
    CHECK(invisibleMessage.Equals(TextView::FromCString("Unknown tool")));
}

TEST_CASE(ToolCallDeniedVisibleTool)
{
    Arena arena(DEFAULT_CHUNK_BYTES, DEFAULT_MAX_BYTES);
    TestGate gate;
    gate.deniedToolName = "change_thing";
    Dispatcher dispatcher(gate, TOOL_LIST, TOOL_LIST_COUNT, SERVER_VERSION);

    RequestInfo request = StdioRequest();
    ResponseInfo response;
    TextView output;
    changeThingCount = 0;
    const char* body = "{\"jsonrpc\":\"2.0\",\"id\":1,\"method\":\"tools/call\",\"params\":{\"name\":\"change_thing\"}}";
    Send(dispatcher, arena, request, body, response, output);
    CHECK_INT(HTTP_OK, response.httpStatus);
    CHECK(response.hasBody);
    CHECK_INT(0, changeThingCount);
    CHECK_UINT(1, gate.recordCount);
    CHECK(gate.lastOutcomeCode == StatusCode::PERMISSION_DENIED);

    // 可见的工具被拒绝时返回工具失败结果
    JsonDocument document;
    CHECK(document.Parse(output).IsOk());
    JsonValue result;
    CHECK(document.Root().FindMember("result", result));
    bool isError = false;
    CHECK(GetIsError(result, isError));
    CHECK(isError);
}

// 判断工具是否可用的开关
bool bigResultAvailable = false;

bool BigResultAvailabilityCheck()
{
    return bigResultAvailable;
}

TEST_CASE(ToolCallUnavailableTool)
{
    Arena arena(DEFAULT_CHUNK_BYTES, DEFAULT_MAX_BYTES);
    TestGate gate;
    // 与上面的目录相同，但 big_result 带可用性检查
    const ToolSpec unavailableSpec = {
        "big_result", "Big Result", "Produce a big result", "{\"type\":\"object\"}", RiskLevel::READ_ONLY, BigResultAvailabilityCheck, BigResultHandler,
    };
    const ToolSpec* const catalog[] = {&ECHO_TEXT_SPEC, &unavailableSpec, &CHANGE_THING_SPEC};
    Dispatcher dispatcher(gate, catalog, 3, SERVER_VERSION);

    RequestInfo request = StdioRequest();
    ResponseInfo response;
    TextView output;
    bigResultAvailable = false;
    const char* body = "{\"jsonrpc\":\"2.0\",\"id\":1,\"method\":\"tools/call\",\"params\":{\"name\":\"big_result\"}}";
    Send(dispatcher, arena, request, body, response, output);
    CHECK_INT(HTTP_OK, response.httpStatus);
    CHECK(response.hasBody);

    JsonDocument document;
    CHECK(document.Parse(output).IsOk());
    int64_t code = 0;
    CHECK(GetErrorCode(document.Root(), code));
    CHECK_INT(INVALID_PARAMS_CODE, code);
    CHECK_UINT(1, gate.recordCount);
    CHECK(gate.lastOutcomeCode == StatusCode::UNAVAILABLE);
}

TEST_CASE(ToolCallArgumentsMustBeObject)
{
    Arena arena(DEFAULT_CHUNK_BYTES, DEFAULT_MAX_BYTES);
    TestGate gate;
    Dispatcher dispatcher(gate, TOOL_LIST, TOOL_LIST_COUNT, SERVER_VERSION);

    RequestInfo request = StdioRequest();
    ResponseInfo response;
    TextView output;

    // arguments 是数组时按参数错误处理
    const char* arrayBody = "{\"jsonrpc\":\"2.0\",\"id\":1,\"method\":\"tools/call\",\"params\":{\"name\":\"echo_text\",\"arguments\":[]}}";
    Send(dispatcher, arena, request, arrayBody, response, output);
    CHECK_INT(HTTP_OK, response.httpStatus);
    CHECK(response.hasBody);
    {
        JsonDocument document;
        CHECK(document.Parse(output).IsOk());
        int64_t code = 0;
        CHECK(GetErrorCode(document.Root(), code));
        CHECK_INT(INVALID_PARAMS_CODE, code);
    }

    // arguments 为 null 时按空对象处理，echo_text 因缺少 text 失败
    const char* nullBody = "{\"jsonrpc\":\"2.0\",\"id\":1,\"method\":\"tools/call\",\"params\":{\"name\":\"echo_text\",\"arguments\":null}}";
    Send(dispatcher, arena, request, nullBody, response, output);
    CHECK_INT(HTTP_OK, response.httpStatus);
    CHECK(response.hasBody);
    {
        JsonDocument document;
        CHECK(document.Parse(output).IsOk());
        JsonValue result;
        CHECK(document.Root().FindMember("result", result));
        bool isError = false;
        CHECK(GetIsError(result, isError));
        CHECK(isError);
        TextView contentText;
        CHECK(GetFirstContentText(result, contentText));
        CHECK(contentText.Equals(TextView::FromCString("text is required")));
    }
}

TEST_CASE(ToolCallModernHeaderName)
{
    Arena arena(DEFAULT_CHUNK_BYTES, DEFAULT_MAX_BYTES);
    TestGate gate;
    Dispatcher dispatcher(gate, TOOL_LIST, TOOL_LIST_COUNT, SERVER_VERSION);
    const TextView body = ModernCallBody("echo_text", "{\"text\":\"hello\"}");
    ResponseInfo response;
    TextView output;

    // 缺少 Mcp-Name 请求头
    RequestInfo missingHeader = ModernHttpRequest("tools/call", "", false);
    Send(dispatcher, arena, missingHeader, body.data, response, output);
    CHECK_INT(HTTP_INVALID, response.httpStatus);
    CHECK(response.hasBody);
    {
        JsonDocument document;
        CHECK(document.Parse(output).IsOk());
        int64_t code = 0;
        CHECK(GetErrorCode(document.Root(), code));
        CHECK_INT(HEADER_MISMATCH_CODE, code);
    }

    // 请求头与工具名不同
    RequestInfo differentHeader = ModernHttpRequest("tools/call", "change_thing", true);
    Send(dispatcher, arena, differentHeader, body.data, response, output);
    CHECK_INT(HTTP_INVALID, response.httpStatus);
    {
        JsonDocument document;
        CHECK(document.Parse(output).IsOk());
        int64_t code = 0;
        CHECK(GetErrorCode(document.Root(), code));
        CHECK_INT(HEADER_MISMATCH_CODE, code);
    }

    // 非法 Base64 请求头
    RequestInfo invalidBase64 = ModernHttpRequest("tools/call", "=?base64?abc?=", true);
    Send(dispatcher, arena, invalidBase64, body.data, response, output);
    CHECK_INT(HTTP_INVALID, response.httpStatus);
    {
        JsonDocument document;
        CHECK(document.Parse(output).IsOk());
        int64_t code = 0;
        CHECK(GetErrorCode(document.Root(), code));
        CHECK_INT(HEADER_MISMATCH_CODE, code);
    }

    // 正确的 Base64 形式成功，echo_text 的 Base64 是 ZWNob190ZXh0
    RequestInfo encodedHeader = ModernHttpRequest("tools/call", "=?base64?ZWNob190ZXh0?=", true);
    Send(dispatcher, arena, encodedHeader, body.data, response, output);
    CHECK_INT(HTTP_OK, response.httpStatus);
    CHECK(response.hasBody);
    {
        JsonDocument document;
        CHECK(document.Parse(output).IsOk());
        JsonValue result;
        CHECK(document.Root().FindMember("result", result));
        bool isError = true;
        CHECK(GetIsError(result, isError));
        CHECK(!isError);
    }
}

TEST_CASE(ToolCallModernResultHasMeta)
{
    Arena arena(DEFAULT_CHUNK_BYTES, DEFAULT_MAX_BYTES);
    TestGate gate;
    Dispatcher dispatcher(gate, TOOL_LIST, TOOL_LIST_COUNT, SERVER_VERSION);
    const TextView body = ModernCallBody("echo_text", "{\"text\":\"hello\"}");
    ResponseInfo response;
    TextView output;

    RequestInfo request = ModernHttpRequest("tools/call", "echo_text", true);
    Send(dispatcher, arena, request, body.data, response, output);
    CHECK_INT(HTTP_OK, response.httpStatus);
    CHECK(response.hasBody);
    {
        JsonDocument document;
        CHECK(document.Parse(output).IsOk());
        JsonValue result;
        CHECK(document.Root().FindMember("result", result));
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
    }
}

TEST_CASE(ToolCallOutputLimitFailsSafely)
{
    Arena arena(DEFAULT_CHUNK_BYTES, DEFAULT_MAX_BYTES);
    TestGate gate;
    Dispatcher dispatcher(gate, TOOL_LIST, TOOL_LIST_COUNT, SERVER_VERSION);

    RequestInfo request = StdioRequest();
    ResponseInfo response;
    TextBuffer smallOutput(arena, TINY_OUTPUT_LIMIT);
    const char* body = "{\"jsonrpc\":\"2.0\",\"id\":1,\"method\":\"tools/call\",\"params\":{\"name\":\"echo_text\",\"arguments\":{\"text\":\"hello\"}}}";
    dispatcher.HandleMessage(arena, request, TextView::FromCString(body), response, smallOutput);
    CHECK_INT(HTTP_INTERNAL, response.httpStatus);
    CHECK(!response.hasBody);
}

TEST_CASE(ToolCallMissingArgumentsBecomeEmptyObject)
{
    Arena arena(DEFAULT_CHUNK_BYTES, DEFAULT_MAX_BYTES);
    TestGate gate;
    Dispatcher dispatcher(gate, TOOL_LIST, TOOL_LIST_COUNT, SERVER_VERSION);

    RequestInfo request = StdioRequest();
    ResponseInfo response;
    TextView output;

    // 没有 arguments 成员
    const char* missingBody = "{\"jsonrpc\":\"2.0\",\"id\":1,\"method\":\"tools/call\",\"params\":{\"name\":\"argument_kind\"}}";
    Send(dispatcher, arena, request, missingBody, response, output);
    CHECK_INT(HTTP_OK, response.httpStatus);
    CHECK(response.hasBody);
    {
        JsonDocument document;
        CHECK(document.Parse(output).IsOk());
        JsonValue result;
        CHECK(document.Root().FindMember("result", result));
        bool isError = true;
        CHECK(GetIsError(result, isError));
        CHECK(!isError);
        JsonValue structuredContent;
        CHECK(result.FindMember("structuredContent", structuredContent));
        JsonValue isObjectValue;
        CHECK(structuredContent.FindMember("isObject", isObjectValue));
        bool isObject = false;
        CHECK(isObjectValue.GetBool(isObject));
        CHECK(isObject);
    }

    // arguments 为 null
    const char* nullBody = "{\"jsonrpc\":\"2.0\",\"id\":1,\"method\":\"tools/call\",\"params\":{\"name\":\"argument_kind\",\"arguments\":null}}";
    Send(dispatcher, arena, request, nullBody, response, output);
    CHECK_INT(HTTP_OK, response.httpStatus);
    CHECK(response.hasBody);
    {
        JsonDocument document;
        CHECK(document.Parse(output).IsOk());
        JsonValue result;
        CHECK(document.Root().FindMember("result", result));
        bool isError = true;
        CHECK(GetIsError(result, isError));
        CHECK(!isError);
        JsonValue structuredContent;
        CHECK(result.FindMember("structuredContent", structuredContent));
        JsonValue isObjectValue;
        CHECK(structuredContent.FindMember("isObject", isObjectValue));
        bool isObject = false;
        CHECK(isObjectValue.GetBool(isObject));
        CHECK(isObject);
    }
}

TEST_CASE(ToolCallPassesGuardToHandler)
{
    Arena arena(DEFAULT_CHUNK_BYTES, DEFAULT_MAX_BYTES);
    TestGate gate;
    TestGuard guard;
    gate.guard = &guard;
    const ToolSpec* const catalog[] = {&GUARD_CAPTURE_SPEC};
    Dispatcher dispatcher(gate, catalog, 1, SERVER_VERSION);

    RequestInfo request = StdioRequest();
    ResponseInfo response;
    TextView output;
    capturedGuard = nullptr;
    capturedGuardSet = false;
    const char* body = "{\"jsonrpc\":\"2.0\",\"id\":1,\"method\":\"tools/call\",\"params\":{\"name\":\"guard_capture\",\"arguments\":{}}}";
    Send(dispatcher, arena, request, body, response, output);
    CHECK_INT(HTTP_OK, response.httpStatus);
    CHECK(response.hasBody);
    CHECK(capturedGuardSet);
    // 处理函数拿到的是 gate 返回的同一个指针
    CHECK(capturedGuard == &guard);
    CHECK_UINT(1, gate.recordCount);

    JsonDocument document;
    CHECK(document.Parse(output).IsOk());
    JsonValue result;
    CHECK(document.Root().FindMember("result", result));
    JsonValue structuredContent;
    CHECK(result.FindMember("structuredContent", structuredContent));
    JsonValue hasGuardValue;
    CHECK(structuredContent.FindMember("hasGuard", hasGuardValue));
    bool hasGuard = false;
    CHECK(hasGuardValue.GetBool(hasGuard));
    CHECK(hasGuard);
}

TEST_CASE(ToolCallDefaultGuardIsNull)
{
    Arena arena(DEFAULT_CHUNK_BYTES, DEFAULT_MAX_BYTES);
    TestGate gate;
    const ToolSpec* const catalog[] = {&GUARD_CAPTURE_SPEC};
    Dispatcher dispatcher(gate, catalog, 1, SERVER_VERSION);

    RequestInfo request = StdioRequest();
    ResponseInfo response;
    TextView output;
    capturedGuard = nullptr;
    capturedGuardSet = false;
    const char* body = "{\"jsonrpc\":\"2.0\",\"id\":1,\"method\":\"tools/call\",\"params\":{\"name\":\"guard_capture\",\"arguments\":{}}}";
    Send(dispatcher, arena, request, body, response, output);
    CHECK_INT(HTTP_OK, response.httpStatus);
    CHECK(response.hasBody);
    CHECK(capturedGuardSet);
    // 默认的 gate 不提供授权闸门
    CHECK(capturedGuard == nullptr);
    CHECK_UINT(1, gate.recordCount);

    JsonDocument document;
    CHECK(document.Parse(output).IsOk());
    JsonValue result;
    CHECK(document.Root().FindMember("result", result));
    JsonValue structuredContent;
    CHECK(result.FindMember("structuredContent", structuredContent));
    JsonValue hasGuardValue;
    CHECK(structuredContent.FindMember("hasGuard", hasGuardValue));
    bool hasGuard = true;
    CHECK(hasGuardValue.GetBool(hasGuard));
    CHECK(!hasGuard);
}
