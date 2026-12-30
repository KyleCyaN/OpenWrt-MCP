// ubus_call 工具：调用指定的 ubus 对象方法，内置只读名单外的方法需要授权。
// SPDX-License-Identifier: GPL-3.0-only
#include "Base/Arena.h"
#include "Base/Array.h"
#include "Base/Status.h"
#include "Base/TextBuffer.h"
#include "Base/TextView.h"
#include "Json/JsonValue.h"
#include "Json/JsonWriter.h"
#include "Platform/UbusClient.h"
#include "Policy/Redactor.h"
#include "Policy/ToolGuard.h"
#include "Tools/GuardSupport.h"
#include "Tools/Tool.h"
#include "Tools/ToolSupport.h"

#include <stddef.h>
#include <stdint.h>

namespace Tools::UbusCall {

enum class UbusDecision { READ_ONLY, NEEDS_GRANT, REFUSED };

UbusDecision ClassifyUbusMethod(Base::TextView objectName, Base::TextView methodName);

void WriteUbusReply(Base::Arena& arena, const Json::JsonValue& value, Base::TextView memberName, size_t depth, size_t& totalTextBytes, bool& truncated, Json::JsonWriter& writer);

} // namespace Tools::UbusCall

namespace {

// 允许的参数名
const char* const ALLOWED_ARGUMENTS[] = {"object", "method", "arguments", "timeoutSeconds"};

// 对象名与方法名长度上限
const size_t MAX_OBJECT_NAME_BYTES = 128;
const size_t MAX_METHOD_NAME_BYTES = 64;

// 参数序列化上限与回复缓冲上限
const size_t MAX_ARGUMENTS_JSON_BYTES = 65536;
const size_t MAX_REPLY_BYTES = 1048576;

// 局部内存池大小
const size_t LOCAL_ARENA_CHUNK_BYTES = 65536;
const size_t LOCAL_ARENA_MAX_BYTES = 8388608;

// 超时范围（秒）
const int64_t MIN_TIMEOUT_SECONDS = 1;
const int64_t MAX_TIMEOUT_SECONDS = 30;
const int64_t DEFAULT_TIMEOUT_SECONDS = 10;

// 命令行参数脱敏上限
const size_t MAX_COMMAND_LINE_BYTES = 2048;

// 递归写出回复时的深度和文本总量上限
const size_t MAX_REPLY_DEPTH = 32;
const size_t MAX_REPLY_TEXT_BYTES = 120000;

// 永远拒绝的对象名单
const char* const REFUSED_OBJECTS[] = {
    "uci",
    "file",
    "session",
    "rc",
    "rpc-sys",
    "luci",
    "rpcd",
    "openwrt-mcp",
    "container",
};

// 内置只读方法对
struct MethodPair {
    const char* objectName;
    const char* methodName;
};

const MethodPair READ_ONLY_METHODS[] = {
    {"system", "board"},
    {"system", "info"},
    {"service", "list"},
    {"network.interface", "dump"},
    {"network.device", "status"},
    {"network.wireless", "status"},
    {"dhcp", "ipv4leases"},
    {"dhcp", "ipv6leases"},
    {"iwinfo", "devices"},
    {"iwinfo", "info"},
    {"iwinfo", "assoclist"},
    {"iwinfo", "scan"},
    {"mwan3", "status"},
    {"luci-rpc", "getBoardJSON"},
    {"luci-rpc", "getHostHints"},
    {"luci-rpc", "getNetworkDevices"},
    {"luci-rpc", "getDHCPLeases"},
    {"lxc", "list"},
};

// 检查字符是否为合法的 ubus 对象名字符
bool IsAllowedObjectChar(char character)
{
    if ((character >= 'a' && character <= 'z') || (character >= 'A' && character <= 'Z') || (character >= '0' && character <= '9')) {
        return true;
    }
    return character == '_' || character == '-' || character == '.';
}

// 检查字符是否为合法的 ubus 方法名字符
bool IsAllowedMethodChar(char character)
{
    if ((character >= 'a' && character <= 'z') || (character >= 'A' && character <= 'Z') || (character >= '0' && character <= '9')) {
        return true;
    }
    return character == '_' || character == '-';
}

bool IsValidObjectName(Base::TextView objectName)
{
    if (objectName.length == 0 || objectName.length > MAX_OBJECT_NAME_BYTES || objectName.data == nullptr) {
        return false;
    }
    for (size_t index = 0; index < objectName.length; ++index) {
        if (!IsAllowedObjectChar(objectName.data[index])) {
            return false;
        }
    }
    return true;
}

bool IsValidMethodName(Base::TextView methodName)
{
    if (methodName.length == 0 || methodName.length > MAX_METHOD_NAME_BYTES || methodName.data == nullptr) {
        return false;
    }
    for (size_t index = 0; index < methodName.length; ++index) {
        if (!IsAllowedMethodChar(methodName.data[index])) {
            return false;
        }
    }
    return true;
}

bool IsReadOnlyPair(Base::TextView objectName, Base::TextView methodName)
{
    for (size_t index = 0; index < sizeof(READ_ONLY_METHODS) / sizeof(READ_ONLY_METHODS[0]); ++index) {
        if (objectName.Equals(Base::TextView::FromCString(READ_ONLY_METHODS[index].objectName)) &&
            methodName.Equals(Base::TextView::FromCString(READ_ONLY_METHODS[index].methodName))) {
            return true;
        }
    }
    if (objectName.StartsWith(Base::TextView::FromCString("network.interface.")) &&
        methodName.Equals(Base::TextView::FromCString("status"))) {
        return true;
    }
    if (objectName.StartsWith(Base::TextView::FromCString("hostapd.")) &&
        (methodName.Equals(Base::TextView::FromCString("get_clients")) ||
         methodName.Equals(Base::TextView::FromCString("get_status")))) {
        return true;
    }
    return false;
}

Base::Status Handle(Tools::ToolContext& context, const Json::JsonValue& arguments, Json::JsonWriter& result)
{
    Tools::ToolArguments reader(context.arena, arguments);
    Base::Status status = reader.AllowOnly(ALLOWED_ARGUMENTS, sizeof(ALLOWED_ARGUMENTS) / sizeof(ALLOWED_ARGUMENTS[0]));
    if (!status.IsOk()) {
        return status;
    }

    Base::TextView objectName = {};
    status = reader.ReadText("object", MAX_OBJECT_NAME_BYTES, objectName);
    if (!status.IsOk()) {
        return status;
    }
    if (objectName.length == 0) {
        return Base::Status::Fail(Base::StatusCode::INVALID_ARGUMENT, "object: required");
    }
    if (!IsValidObjectName(objectName)) {
        return Base::Status::Fail(Base::StatusCode::INVALID_ARGUMENT, "object: invalid characters");
    }

    Base::TextView methodName = {};
    status = reader.ReadText("method", MAX_METHOD_NAME_BYTES, methodName);
    if (!status.IsOk()) {
        return status;
    }
    if (methodName.length == 0) {
        return Base::Status::Fail(Base::StatusCode::INVALID_ARGUMENT, "method: required");
    }
    if (!IsValidMethodName(methodName)) {
        return Base::Status::Fail(Base::StatusCode::INVALID_ARGUMENT, "method: invalid characters");
    }

    int64_t timeoutSeconds = DEFAULT_TIMEOUT_SECONDS;
    status = reader.ReadInt64("timeoutSeconds", MIN_TIMEOUT_SECONDS, MAX_TIMEOUT_SECONDS, timeoutSeconds);
    if (!status.IsOk()) {
        return status;
    }

    Json::JsonValue callArguments;
    const bool hasArguments = arguments.FindMember("arguments", callArguments) && callArguments.Type() != Json::JsonType::NONE;
    if (hasArguments && callArguments.Type() != Json::JsonType::OBJECT) {
        return Base::Status::Fail(Base::StatusCode::INVALID_ARGUMENT, "arguments: must be an object");
    }

    const Tools::UbusCall::UbusDecision decision = Tools::UbusCall::ClassifyUbusMethod(objectName, methodName);
    if (decision == Tools::UbusCall::UbusDecision::REFUSED) {
        return Base::Status::Fail(Base::StatusCode::PERMISSION_DENIED, "use the dedicated tool for this operation");
    }

    Base::Arena localArena(LOCAL_ARENA_CHUNK_BYTES, LOCAL_ARENA_MAX_BYTES);
    if (decision == Tools::UbusCall::UbusDecision::NEEDS_GRANT) {
        Policy::ToolGuard* guard = nullptr;
        status = Tools::RequireGuard(context, guard);
        if (!status.IsOk()) {
            return status;
        }

        Base::TextBuffer grantBuffer(localArena, 256);
        status = grantBuffer.Append(objectName);
        if (status.IsOk()) {
            status = grantBuffer.Append(Base::TextView::FromCString(" "));
        }
        if (status.IsOk()) {
            status = grantBuffer.Append(methodName);
        }
        if (!status.IsOk()) {
            return status;
        }

        if (!Policy::HasGrant(guard->Grants().ubusMethods, grantBuffer.View())) {
            return Base::Status::Fail(Base::StatusCode::PERMISSION_DENIED, "this method is not allowed; add list allow_ubus '<object> <method>' in /etc/config/openwrt-mcp");
        }

        Base::TextBuffer auditBuffer(localArena, 256);
        status = auditBuffer.Append(Base::TextView::FromCString("ubus "));
        if (status.IsOk()) {
            status = auditBuffer.Append(grantBuffer.View());
        }
        if (!status.IsOk()) {
            return status;
        }
        Tools::RecordChange(context, "ubus_call", auditBuffer.View());
    }

    const char* argumentsJson = "{}";
    if (hasArguments) {
        Base::TextBuffer argsBuffer(localArena, MAX_ARGUMENTS_JSON_BYTES);
        Json::JsonWriter argsWriter(argsBuffer);
        status = callArguments.WriteTo(argsWriter);
        if (!status.IsOk()) {
            return status;
        }
        status = argsWriter.Finish();
        if (!status.IsOk()) {
            return status;
        }
        status = argsBuffer.ToCString(argumentsJson);
        if (!status.IsOk()) {
            return status;
        }
    }

    const int timeoutMs = Tools::RemainingTimeoutMs(context.deadlineMs, static_cast<int>(timeoutSeconds * 1000));
    if (timeoutMs == 0) {
        return Base::Status::Fail(Base::StatusCode::TIMED_OUT, "deadline reached");
    }

    const char* objectCString = Tools::CopyCString(localArena, objectName);
    const char* methodCString = Tools::CopyCString(localArena, methodName);
    if (objectCString == nullptr || methodCString == nullptr) {
        return Base::Status::Fail(Base::StatusCode::UNAVAILABLE, "out of memory");
    }

    Platform::UbusClient client;
    status = client.Connect();
    if (!status.IsOk()) {
        return status;
    }

    Base::TextBuffer replyBuffer(localArena, MAX_REPLY_BYTES);
    status = client.Call(objectCString, methodCString, argumentsJson, timeoutMs, replyBuffer);
    if (!status.IsOk()) {
        return status;
    }

    Json::JsonDocument replyDocument;
    if (!replyDocument.Parse(replyBuffer.View()).IsOk()) {
        return Base::Status::Fail(Base::StatusCode::INTERNAL, "unexpected ubus reply");
    }

    result.BeginObject();
    result.Key("object");
    result.Text(objectName);
    result.Key("method");
    result.Text(methodName);
    result.Key("reply");
    size_t totalTextBytes = 0;
    bool truncated = false;
    Tools::UbusCall::WriteUbusReply(localArena, replyDocument.Root(), Base::TextView{}, 0, totalTextBytes, truncated, result);
    result.Key("truncated");
    result.Bool(truncated);
    Tools::WriteDataNotice(result);
    result.EndObject();
    return Base::Status::Ok();
}

} // namespace

namespace Tools::UbusCall {

void WriteUbusReply(Base::Arena& arena, const Json::JsonValue& value, Base::TextView memberName, size_t depth, size_t& totalTextBytes, bool& truncated, Json::JsonWriter& writer)
{
    if (depth >= MAX_REPLY_DEPTH) {
        truncated = true;
        writer.Null();
        return;
    }

    switch (value.Type()) {
        case Json::JsonType::NONE:
            writer.Null();
            break;
        case Json::JsonType::BOOLEAN: {
            bool boolValue = false;
            (void)value.GetBool(boolValue);
            writer.Bool(boolValue);
            break;
        }
        case Json::JsonType::INTEGER: {
            int64_t intValue = 0;
            (void)value.GetInt64(intValue);
            writer.Int64(intValue);
            break;
        }
        case Json::JsonType::NUMBER: {
            // JsonValue 没有浮点数读取接口，用 WriteTo 写出原始数字
            (void)value.WriteTo(writer);
            break;
        }
        case Json::JsonType::TEXT: {
            Base::TextView text = {};
            (void)value.GetText(text);
            Base::TextView redacted = {};
            if (!Policy::RedactNamedValue(arena, memberName, text, redacted).IsOk()) {
                redacted = Base::TextView::FromCString(Policy::REDACTED_TEXT);
            }
            if (totalTextBytes + redacted.length > MAX_REPLY_TEXT_BYTES) {
                const size_t remaining = MAX_REPLY_TEXT_BYTES - totalTextBytes;
                redacted = redacted.Slice(0, remaining);
                truncated = true;
            }
            totalTextBytes += redacted.length;
            writer.Text(redacted);
            break;
        }
        case Json::JsonType::ARRAY: {
            const size_t count = value.ItemCount();
            if (memberName.Equals(Base::TextView::FromCString("command")) ||
                memberName.Equals(Base::TextView::FromCString("args"))) {
                Base::Array<Base::TextView> commandArgs(arena);
                bool allText = true;
                for (size_t index = 0; index < count; ++index) {
                    Json::JsonValue item;
                    Base::TextView itemText = {};
                    if (!value.ItemAt(index, item) || item.Type() != Json::JsonType::TEXT || !item.GetText(itemText)) {
                        allText = false;
                        break;
                    }
                    if (!commandArgs.Push(itemText).IsOk()) {
                        allText = false;
                        break;
                    }
                }
                if (allText) {
                    Base::TextView redacted = {};
                    if (!Policy::RedactCommandLine(arena, commandArgs, MAX_COMMAND_LINE_BYTES, redacted).IsOk()) {
                        redacted = Base::TextView::FromCString(Policy::REDACTED_TEXT);
                    }
                    if (totalTextBytes + redacted.length > MAX_REPLY_TEXT_BYTES) {
                        const size_t remaining = MAX_REPLY_TEXT_BYTES - totalTextBytes;
                        redacted = redacted.Slice(0, remaining);
                        truncated = true;
                    }
                    totalTextBytes += redacted.length;
                    writer.Text(redacted);
                    break;
                }
            }

            writer.BeginArray();
            for (size_t index = 0; index < count; ++index) {
                if (totalTextBytes >= MAX_REPLY_TEXT_BYTES) {
                    truncated = true;
                    break;
                }
                Json::JsonValue item;
                if (value.ItemAt(index, item)) {
                    WriteUbusReply(arena, item, memberName, depth + 1, totalTextBytes, truncated, writer);
                }
            }
            writer.EndArray();
            break;
        }
        case Json::JsonType::OBJECT: {
            writer.BeginObject();
            Json::JsonMemberCursor cursor(value);
            Base::TextView key = {};
            Json::JsonValue memberValue;
            while (cursor.Next(key, memberValue)) {
                if (totalTextBytes >= MAX_REPLY_TEXT_BYTES) {
                    truncated = true;
                    break;
                }
                const char* keyCString = Tools::CopyCString(arena, key);
                if (keyCString == nullptr) {
                    truncated = true;
                    break;
                }
                writer.Key(keyCString);
                WriteUbusReply(arena, memberValue, key, depth + 1, totalTextBytes, truncated, writer);
            }
            writer.EndObject();
            break;
        }
    }
}

UbusDecision ClassifyUbusMethod(Base::TextView objectName, Base::TextView methodName)
{
    for (size_t index = 0; index < sizeof(REFUSED_OBJECTS) / sizeof(REFUSED_OBJECTS[0]); ++index) {
        if (objectName.Equals(Base::TextView::FromCString(REFUSED_OBJECTS[index]))) {
            return UbusDecision::REFUSED;
        }
    }
    if (objectName.Equals(Base::TextView::FromCString("system")) &&
        !methodName.Equals(Base::TextView::FromCString("board")) &&
        !methodName.Equals(Base::TextView::FromCString("info"))) {
        return UbusDecision::REFUSED;
    }
    if (objectName.Equals(Base::TextView::FromCString("service")) &&
        !methodName.Equals(Base::TextView::FromCString("list"))) {
        return UbusDecision::REFUSED;
    }
    if (objectName.StartsWith(Base::TextView::FromCString("network")) && !IsReadOnlyPair(objectName, methodName)) {
        return UbusDecision::REFUSED;
    }
    if (IsReadOnlyPair(objectName, methodName)) {
        return UbusDecision::READ_ONLY;
    }
    return UbusDecision::NEEDS_GRANT;
}

extern const ToolSpec SPEC;
const ToolSpec SPEC = {
    "ubus_call",
    "Call a ubus method",
    "Call one ubus method. Read-only methods on the built-in list are always possible; others must be allowed by the user with allow_ubus. Methods covered by other tools are refused.",
    "{\"type\":\"object\",\"additionalProperties\":false,\"properties\":{\"object\":{\"type\":\"string\",\"description\":\"ubus object name\"},\"method\":{\"type\":\"string\",\"description\":\"ubus method name\"},\"arguments\":{\"type\":\"object\",\"description\":\"Optional JSON object arguments\"},\"timeoutSeconds\":{\"type\":\"integer\",\"minimum\":1,\"maximum\":30,\"default\":10,\"description\":\"Call timeout in seconds\"}},\"required\":[\"object\",\"method\"]}",
    RiskLevel::NEEDS_GRANT,
    nullptr,
    Handle,
};

}
