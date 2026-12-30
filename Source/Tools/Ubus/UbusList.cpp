// ubus_list 工具：列出 ubus 对象及其方法参数类型。
// SPDX-License-Identifier: GPL-3.0-only

#include "Tools/Tool.h"

#include "Base/Arena.h"
#include "Base/Status.h"
#include "Base/TextBuffer.h"
#include "Base/TextView.h"
#include "Json/JsonValue.h"
#include "Json/JsonWriter.h"
#include "Platform/UbusClient.h"
#include "Tools/ToolSupport.h"

#include <stddef.h>
#include <stdint.h>

namespace Tools::UbusList {

namespace {
// 对象列表输出用的内存池与文本上限
const size_t LIST_ARENA_CHUNK_BYTES = 65536;
const size_t LIST_ARENA_MAX_BYTES = 8388608;
const size_t LIST_TEXT_BYTES = 200000;

// 参数长度上限
const size_t MAX_OBJECT_ARGUMENT_BYTES = 128;

// 最多输出的对象个数
const size_t MAX_OBJECT_COUNT = 300;

// 错误说明
const char* const INVALID_OBJECT_MESSAGE = "object: invalid name";
const char* const UNAVAILABLE_MESSAGE = "ubus is not available";
const char* const TOO_MANY_OBJECTS_MESSAGE = "too many objects, use the object argument";

// 参数名
const char* const OBJECT_ARGUMENT = "object";

// 空文本视图
Base::TextView EmptyView()
{
    return Base::TextView::FromCString("");
}

// 判断是否允许的字节：字母、数字或 '.'、'_'、'-'、':'、'@'、'/'
bool IsAllowedObjectChar(char value)
{
    if (value >= 'a' && value <= 'z') {
        return true;
    }
    if (value >= 'A' && value <= 'Z') {
        return true;
    }
    if (value >= '0' && value <= '9') {
        return true;
    }
    return value == '.' || value == '_' || value == '-' || value == ':' || value == '@' || value == '/';
}

// 对象名是否合法：非空，只含允许的字符，末尾最多一个 '*'
bool IsValidObjectName(Base::TextView name)
{
    if (name.length == 0 || name.data == nullptr) {
        return false;
    }
    size_t checkedLength = name.length;
    if (name.data[checkedLength - 1] == '*') {
        // 只有一个 '*' 的模式等于匹配全部对象
        if (checkedLength == 1) {
            return true;
        }
        --checkedLength;
    }
    for (size_t index = 0; index < checkedLength; ++index) {
        if (IsAllowedObjectChar(name.data[index]) == false) {
            return false;
        }
    }
    return true;
}

// 可用性检查：ubus 能连上
bool IsUbusAvailable()
{
    Platform::UbusClient client;
    return client.Connect().IsOk();
}

// 工具处理函数：检查参数，列出 ubus 对象并写出结果
Base::Status HandleUbusList(ToolContext& context, const Json::JsonValue& arguments, Json::JsonWriter& result)
{
    // 1) 参数检查：错误说明要放进 context.arena，函数返回后仍然有效
    ToolArguments checker(context.arena, arguments);
    const char* const allowedNames[] = { OBJECT_ARGUMENT };
    Base::Status status = checker.AllowOnly(allowedNames, sizeof(allowedNames) / sizeof(allowedNames[0]));
    if (!status.IsOk()) {
        return status;
    }
    Base::TextView objectName = EmptyView();
    status = checker.ReadText(OBJECT_ARGUMENT, MAX_OBJECT_ARGUMENT_BYTES, objectName);
    if (!status.IsOk()) {
        return status;
    }
    if (objectName.length > 0 && IsValidObjectName(objectName) == false) {
        return Base::Status::Fail(Base::StatusCode::INVALID_ARGUMENT, INVALID_OBJECT_MESSAGE);
    }

    // 2) 连接 ubus；连接不上时返回 UNAVAILABLE
    Platform::UbusClient client;
    status = client.Connect();
    if (!status.IsOk()) {
        return Base::Status::Fail(Base::StatusCode::UNAVAILABLE, UNAVAILABLE_MESSAGE);
    }

    // 3) 列出对象，数组先写进独立的文本缓冲
    Base::Arena listArena(LIST_ARENA_CHUNK_BYTES, LIST_ARENA_MAX_BYTES);
    Base::TextBuffer listBuffer(listArena, LIST_TEXT_BYTES);
    Json::JsonWriter listWriter(listBuffer);
    const char* pattern = nullptr;
    if (objectName.length > 0) {
        pattern = CopyCString(context.arena, objectName);
        if (pattern == nullptr) {
            return Base::Status::Fail(Base::StatusCode::INVALID_ARGUMENT, INVALID_OBJECT_MESSAGE);
        }
    }
    size_t totalCount = 0;
    status = client.List(pattern, MAX_OBJECT_COUNT, listWriter, totalCount);
    if (!status.IsOk()) {
        return status;
    }
    const Base::Status finishStatus = listWriter.Finish();
    if (!finishStatus.IsOk()) {
        if (finishStatus.code == Base::StatusCode::TOO_LARGE) {
            return Base::Status::Fail(Base::StatusCode::TOO_LARGE, TOO_MANY_OBJECTS_MESSAGE);
        }
        return finishStatus;
    }

    // 4) 写结果：写入以后不再返回错误
    result.BeginObject();
    result.Key("total");
    result.Uint64(static_cast<uint64_t>(totalCount));
    result.Key("truncated");
    result.Bool(totalCount > MAX_OBJECT_COUNT);
    result.Key("objects");
    result.Raw(listBuffer.View());
    Tools::WriteDataNotice(result);
    result.EndObject();
    return Base::Status::Ok();
}
}

extern const ToolSpec SPEC;
const ToolSpec SPEC = {
    "ubus_list",
    "List ubus objects",
    "List ubus objects with their methods and argument types.",
    "{\"type\":\"object\",\"additionalProperties\":false,\"properties\":{\"object\":{\"type\":\"string\",\"maxLength\":128,\"description\":\"Object name to list; a trailing * matches a prefix.\"}}}",
    RiskLevel::READ_ONLY,
    &IsUbusAvailable,
    &HandleUbusList,
};

}
