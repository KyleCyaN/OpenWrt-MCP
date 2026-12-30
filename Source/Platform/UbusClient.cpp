// ubus 客户端实现：用 blobmsg 准备参数，同步调用 ubus_invoke 并把回复转成 JSON 文本。
// SPDX-License-Identifier: GPL-3.0-only

#include "Platform/UbusClient.h"

#include "Base/TextView.h"
#include "Json/JsonWriter.h"

#include <stdlib.h>
#include <string.h>

extern "C" {
#include <libubox/blobmsg.h>
#include <libubox/blobmsg_json.h>
#include <libubus.h>
}

namespace Platform {

namespace {
// 调用失败的英文说明
const char* const NOT_CONNECTED_MESSAGE = "ubus is not connected";
const char* const UNAVAILABLE_MESSAGE = "ubus is not available";
const char* const INVALID_ARGUMENTS_MESSAGE = "invalid ubus arguments";
const char* const NOT_FOUND_MESSAGE = "ubus object not found";
const char* const PERMISSION_DENIED_MESSAGE = "ubus permission denied";
const char* const TIMED_OUT_MESSAGE = "ubus call timed out";
const char* const INVALID_ARGUMENT_REPLY_MESSAGE = "invalid ubus argument";
const char* const NO_DATA_MESSAGE = "ubus call returned no data";

// 空对象的 JSON 文本：没有参数时作参数，没有返回内容时作回复
const char* const EMPTY_OBJECT_JSON = "{}";

// 对象列表 JSON 里的成员名
const char* const OBJECT_NAME_KEY = "name";
const char* const OBJECT_METHODS_KEY = "methods";

// 对象列表回调使用的状态：回调与 List 共享，记录匹配总数与最多写入的对象个数
struct ListState {
    // 结果写入器，不拥有
    Json::JsonWriter* writer;
    // 最多写入的对象个数
    size_t maximumCount;
    // 匹配到的对象总数
    size_t totalCount;
};

// 把 blobmsg 的参数类型映射成类型名
const char* BlobTypeName(enum blobmsg_type blobType)
{
    switch (blobType) {
    case BLOBMSG_TYPE_INT8:
        return "boolean";
    case BLOBMSG_TYPE_INT16:
    case BLOBMSG_TYPE_INT32:
    case BLOBMSG_TYPE_INT64:
        return "integer";
    case BLOBMSG_TYPE_DOUBLE:
        return "number";
    case BLOBMSG_TYPE_STRING:
        return "string";
    case BLOBMSG_TYPE_ARRAY:
        return "array";
    case BLOBMSG_TYPE_TABLE:
        return "object";
    default:
        break;
    }
    return "any";
}

// 一次同步调用的状态：回调与调用方共享，记录是否已经收到回复以及追加失败的错误
struct CallState {
    // 回复缓冲，不拥有
    Base::TextBuffer* reply;
    // 是否已经收到第一份回复
    bool received;
    // 追加失败时的错误
    Base::Status appendStatus;
};

// 把 ubus_invoke 的返回值映射成项目的结果码
Base::Status MapInvokeStatus(int status)
{
    switch (status) {
    case UBUS_STATUS_OK:
        return Base::Status::Ok();
    case UBUS_STATUS_NOT_FOUND:
    case UBUS_STATUS_METHOD_NOT_FOUND:
        return Base::Status::Fail(Base::StatusCode::NOT_FOUND, NOT_FOUND_MESSAGE);
    case UBUS_STATUS_PERMISSION_DENIED:
        return Base::Status::Fail(Base::StatusCode::PERMISSION_DENIED, PERMISSION_DENIED_MESSAGE);
    case UBUS_STATUS_TIMEOUT:
        return Base::Status::Fail(Base::StatusCode::TIMED_OUT, TIMED_OUT_MESSAGE);
    case UBUS_STATUS_INVALID_ARGUMENT:
        return Base::Status::Fail(Base::StatusCode::INVALID_ARGUMENT, INVALID_ARGUMENT_REPLY_MESSAGE);
    default:
        break;
    }
    return Base::Status::Fail(Base::StatusCode::UNAVAILABLE, UNAVAILABLE_MESSAGE);
}

// 同步调用的回复回调：只取第一份回复，转成 JSON 文本后追加到 reply
void HandleReply(struct ubus_request* request, int type, struct blob_attr* message)
{
    (void)type;
    CallState* state = static_cast<CallState*>(request->priv);
    if (state == nullptr || state->received) {
        return;
    }
    if (message == nullptr) {
        return;
    }
    state->received = true;
    char* text = blobmsg_format_json(message, true);
    if (text == nullptr) {
        state->appendStatus = Base::Status::Fail(Base::StatusCode::UNAVAILABLE, NO_DATA_MESSAGE);
        return;
    }
    state->appendStatus = state->reply->Append(Base::TextView::FromCString(text));
    free(text);
}

// 对象列表的回调：把匹配到的对象写进 JSON 数组，超过上限的只计数
void HandleObject(struct ubus_context* context, struct ubus_object_data* object, void* priv)
{
    (void)context;
    ListState* state = static_cast<ListState*>(priv);
    if (state == nullptr || object == nullptr) {
        return;
    }
    ++state->totalCount;
    if (state->totalCount > state->maximumCount) {
        return;
    }
    Json::JsonWriter& writer = *state->writer;
    writer.BeginObject();
    writer.Key(OBJECT_NAME_KEY);
    writer.Text(Base::TextView::FromCString(object->path));
    writer.Key(OBJECT_METHODS_KEY);
    writer.BeginObject();
    if (object->signature != nullptr) {
        struct blob_attr* method = nullptr;
        size_t methodRemaining = 0;
        blob_for_each_attr(method, object->signature, methodRemaining) {
            writer.Key(blobmsg_name(method));
            writer.BeginObject();
            struct blob_attr* argument = nullptr;
            size_t argumentRemaining = 0;
            blobmsg_for_each_attr(argument, method, argumentRemaining) {
                writer.Key(blobmsg_name(argument));
                writer.Text(Base::TextView::FromCString(BlobTypeName(static_cast<enum blobmsg_type>(blobmsg_type(argument)))));
            }
            writer.EndObject();
        }
    }
    writer.EndObject();
    writer.EndObject();
}
}

UbusClient::UbusClient()
{
    connection = nullptr;
}

UbusClient::~UbusClient()
{
    if (connection != nullptr) {
        ubus_free(static_cast<struct ubus_context*>(connection));
        connection = nullptr;
    }
}

Base::Status UbusClient::Connect()
{
    if (connection != nullptr) {
        return Base::Status::Ok();
    }
    struct ubus_context* context = ubus_connect(nullptr);
    if (context == nullptr) {
        return Base::Status::Fail(Base::StatusCode::UNAVAILABLE, UNAVAILABLE_MESSAGE);
    }
    connection = context;
    return Base::Status::Ok();
}

Base::Status UbusClient::Call(const char* objectName, const char* methodName, const char* argumentsJson, int timeoutMs, Base::TextBuffer& reply)
{
    if (connection == nullptr) {
        return Base::Status::Fail(Base::StatusCode::UNAVAILABLE, NOT_CONNECTED_MESSAGE);
    }
    struct ubus_context* context = static_cast<struct ubus_context*>(connection);
    if (objectName == nullptr || methodName == nullptr) {
        return Base::Status::Fail(Base::StatusCode::INVALID_ARGUMENT, INVALID_ARGUMENTS_MESSAGE);
    }
    const char* argumentsText = argumentsJson != nullptr ? argumentsJson : EMPTY_OBJECT_JSON;

    struct blob_buf arguments;
    memset(&arguments, 0, sizeof(arguments));
    blob_buf_init(&arguments, 0);
    if (blobmsg_add_json_from_string(&arguments, argumentsText) == 0) {
        blob_buf_free(&arguments);
        return Base::Status::Fail(Base::StatusCode::INVALID_ARGUMENT, INVALID_ARGUMENTS_MESSAGE);
    }

    uint32_t objectId = 0;
    const int lookupResult = ubus_lookup_id(context, objectName, &objectId);
    if (lookupResult != 0) {
        blob_buf_free(&arguments);
        return MapInvokeStatus(lookupResult);
    }

    CallState state;
    state.reply = &reply;
    state.received = false;
    state.appendStatus = Base::Status::Ok();
    const int invokeResult = ubus_invoke(context, objectId, methodName, arguments.head, &HandleReply, &state, timeoutMs);
    blob_buf_free(&arguments);
    if (invokeResult != 0) {
        return MapInvokeStatus(invokeResult);
    }
    if (!state.appendStatus.IsOk()) {
        return state.appendStatus;
    }
    if (!state.received) {
        return reply.Append(Base::TextView::FromCString(EMPTY_OBJECT_JSON));
    }
    return Base::Status::Ok();
}

Base::Status UbusClient::List(const char* pattern, size_t maximumCount, Json::JsonWriter& writer, size_t& totalCount)
{
    totalCount = 0;
    if (connection == nullptr) {
        return Base::Status::Fail(Base::StatusCode::UNAVAILABLE, NOT_CONNECTED_MESSAGE);
    }
    struct ubus_context* context = static_cast<struct ubus_context*>(connection);
    writer.BeginArray();
    ListState state;
    state.writer = &writer;
    state.maximumCount = maximumCount;
    state.totalCount = 0;
    const int lookupResult = ubus_lookup(context, pattern, &HandleObject, &state);
    totalCount = state.totalCount;
    writer.EndArray();
    // 没有匹配不算错误，仍返回 Ok 并写出空数组；其他错误在数组结束后再返回
    if (lookupResult == UBUS_STATUS_OK || lookupResult == UBUS_STATUS_NOT_FOUND) {
        return Base::Status::Ok();
    }
    return MapInvokeStatus(lookupResult);
}

}
