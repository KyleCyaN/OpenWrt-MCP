// JSON 值实现：用 json-c 解析，自己检查浮点文本，再按类型读出。
// SPDX-License-Identifier: GPL-3.0-only

#include "Json/JsonValue.h"

#include "Json/JsonWriter.h"

#include <json-c/json.h>
#include <json-c/linkhash.h>
#include <stdint.h>
#include <stdlib.h>
#include <string.h>

namespace Json {

namespace {
// 解析失败的英文说明
const char* const INVALID_JSON_MESSAGE = "invalid JSON";
const char* const JSON_TOO_LARGE_MESSAGE = "JSON too large";
const char* const JSON_NESTED_TOO_DEEPLY_MESSAGE = "JSON nested too deeply";
const char* const OUT_OF_MEMORY_MESSAGE = "out of memory";

// 解析器初始深度，与 json_tokener_new 的默认值一致
const int TOKENER_DEPTH = 16;

// 转义后长度最多是原来的 3 倍（2 字节变 6，3 字节变 6，4 字节变 12）
const size_t MAX_ESCAPE_GROWTH = 3;
const char HEX_DIGITS[] = "0123456789abcdef";

// 从 position 处解码一个非 ASCII 的 UTF-8 字符；成功时 position 移到下一个字符，不合法时返回 false
bool DecodeUtf8(const unsigned char* bytes, size_t length, size_t& position, uint32_t& codePoint)
{
    const unsigned char lead = bytes[position];
    size_t continuationCount = 0;
    uint32_t minCodePoint = 0;
    uint32_t decoded = 0;
    if (lead >= 0xC2U && lead <= 0xDFU) {
        continuationCount = 1;
        decoded = lead & 0x1FU;
        minCodePoint = 0x80U;
    } else if (lead >= 0xE0U && lead <= 0xEFU) {
        continuationCount = 2;
        decoded = lead & 0x0FU;
        minCodePoint = 0x800U;
    } else if (lead >= 0xF0U && lead <= 0xF4U) {
        continuationCount = 3;
        decoded = lead & 0x07U;
        minCodePoint = 0x10000U;
    } else {
        return false;
    }
    if (length - position <= continuationCount) {
        return false;
    }
    for (size_t index = 1; index <= continuationCount; ++index) {
        const unsigned char byte = bytes[position + index];
        if ((byte & 0xC0U) != 0x80U) {
            return false;
        }
        decoded = (decoded << 6) | static_cast<uint32_t>(byte & 0x3FU);
    }
    if (decoded < minCodePoint || decoded > 0x10FFFFU || (decoded >= 0xD800U && decoded <= 0xDFFFU)) {
        return false;
    }
    codePoint = decoded;
    position += 1 + continuationCount;
    return true;
}

// 写入一个 \uXXXX，target 移到写入内容之后
void WriteUnicodeEscape(char*& target, uint32_t unit)
{
    target[0] = '\\';
    target[1] = 'u';
    target[2] = HEX_DIGITS[(unit >> 12) & 0x0FU];
    target[3] = HEX_DIGITS[(unit >> 8) & 0x0FU];
    target[4] = HEX_DIGITS[(unit >> 4) & 0x0FU];
    target[5] = HEX_DIGITS[unit & 0x0FU];
    target += 6;
}

// 是否含有非 ASCII 字节
bool HasNonAscii(Base::TextView text)
{
    for (size_t index = 0; index < text.length; ++index) {
        if (static_cast<unsigned char>(text.data[index]) >= 0x80U) {
            return true;
        }
    }
    return false;
}

// 把字符串里的非 ASCII 字符换成 \uXXXX；target 至少有 text.length * MAX_ESCAPE_GROWTH 字节；
// 非 ASCII 字符出现在字符串外面、紧跟在反斜杠后面或不是合法 UTF-8 时返回 false
bool EscapeNonAscii(Base::TextView text, char* target, size_t& targetLength)
{
    const unsigned char* bytes = reinterpret_cast<const unsigned char*>(text.data);
    char* cursor = target;
    bool inString = false;
    bool afterBackslash = false;
    size_t position = 0;
    while (position < text.length) {
        const unsigned char byte = bytes[position];
        if (byte >= 0x80U) {
            if (!inString || afterBackslash) {
                return false;
            }
            uint32_t codePoint = 0;
            if (!DecodeUtf8(bytes, text.length, position, codePoint)) {
                return false;
            }
            if (codePoint < 0x10000U) {
                WriteUnicodeEscape(cursor, codePoint);
            } else {
                const uint32_t offset = codePoint - 0x10000U;
                WriteUnicodeEscape(cursor, 0xD800U + (offset >> 10));
                WriteUnicodeEscape(cursor, 0xDC00U + (offset & 0x3FFU));
            }
            continue;
        }
        *cursor = static_cast<char>(byte);
        ++cursor;
        ++position;
        if (inString) {
            if (byte < 0x20U) {
                return false;
            }
            if (afterBackslash) {
                afterBackslash = false;
            } else if (byte == '\\') {
                afterBackslash = true;
            } else if (byte == '"') {
                inString = false;
            }
        } else if (byte == '"') {
            inString = true;
        }
    }
    targetLength = static_cast<size_t>(cursor - target);
    return true;
}

// 判断是否为允许出现在 JSON 文本之后的空白字节
bool IsTrailingWhitespace(char value)
{
    return value == ' ' || value == '\t' || value == '\r' || value == '\n';
}

// 判断是否为十进制数字字符
bool IsDigit(char value)
{
    return value >= '0' && value <= '9';
}

// 匹配一个或多个数字，消费后返回是否至少匹配到一个
bool MatchDigits(const char* text, size_t length, size_t& position)
{
    const size_t start = position;
    while (position < length && IsDigit(text[position])) {
        ++position;
    }
    return position > start;
}

// 判断文本是否为合法的 JSON 数字：
// -?(0|[1-9][0-9]*)(\.[0-9]+)?([eE][+-]?[0-9]+)?
bool IsValidJsonNumber(const char* text, size_t length)
{
    if (text == nullptr || length == 0) {
        return false;
    }
    size_t position = 0;
    if (text[position] == '-') {
        ++position;
    }
    if (position >= length) {
        return false;
    }
    if (text[position] == '0') {
        ++position;
    } else if (text[position] >= '1' && text[position] <= '9') {
        ++position;
        while (position < length && IsDigit(text[position])) {
            ++position;
        }
    } else {
        return false;
    }
    if (position < length && text[position] == '.') {
        ++position;
        if (!MatchDigits(text, length, position)) {
            return false;
        }
    }
    if (position < length && (text[position] == 'e' || text[position] == 'E')) {
        ++position;
        if (position < length && (text[position] == '+' || text[position] == '-')) {
            ++position;
        }
        if (!MatchDigits(text, length, position)) {
            return false;
        }
    }
    return position == length;
}

// 递归检查子树里的浮点数文本；json-c 的严格模式仍然接受 NaN、Infinity 和 1. 这样的写法
bool HasOnlyValidNumbers(json_object* node)
{
    if (node == nullptr) {
        return true;
    }
    const json_type nodeType = json_object_get_type(node);
    if (nodeType == json_type_double) {
        const char* numberText = json_object_to_json_string_ext(node, JSON_C_TO_STRING_PLAIN);
        if (numberText == nullptr) {
            return false;
        }
        return IsValidJsonNumber(numberText, strlen(numberText));
    }
    if (nodeType == json_type_array) {
        const size_t itemCount = json_object_array_length(node);
        for (size_t index = 0; index < itemCount; ++index) {
            if (!HasOnlyValidNumbers(json_object_array_get_idx(node, index))) {
                return false;
            }
        }
        return true;
    }
    if (nodeType == json_type_object) {
        json_object_iterator iterator = json_object_iter_begin(node);
        const json_object_iterator end = json_object_iter_end(node);
        while (!json_object_iter_equal(&iterator, &end)) {
            json_object* child = static_cast<json_object*>(json_object_iter_peek_value(&iterator));
            if (!HasOnlyValidNumbers(child)) {
                return false;
            }
            json_object_iter_next(&iterator);
        }
        return true;
    }
    return true;
}

// 把 json-c 节点类型映射到 JsonType
JsonType ToJsonType(json_object* node)
{
    if (node == nullptr) {
        return JsonType::NONE;
    }
    switch (json_object_get_type(node)) {
    case json_type_boolean:
        return JsonType::BOOLEAN;
    case json_type_int:
        return JsonType::INTEGER;
    case json_type_double:
        return JsonType::NUMBER;
    case json_type_string:
        return JsonType::TEXT;
    case json_type_array:
        return JsonType::ARRAY;
    case json_type_object:
        return JsonType::OBJECT;
    default:
        break;
    }
    return JsonType::NONE;
}
}

JsonValue::JsonValue()
{
    node = nullptr;
}

JsonValue::JsonValue(void* jsonNode)
{
    node = jsonNode;
}

JsonType JsonValue::Type() const
{
    return ToJsonType(static_cast<json_object*>(node));
}

bool JsonValue::GetText(Base::TextView& value) const
{
    json_object* object = static_cast<json_object*>(node);
    if (object == nullptr || json_object_get_type(object) != json_type_string) {
        return false;
    }
    // 用长度而不是 0 结尾来判断，允许内容里有 0 字节
    const char* text = json_object_get_string(object);
    const int textLength = json_object_get_string_len(object);
    if (text == nullptr || textLength < 0) {
        return false;
    }
    value.data = text;
    value.length = static_cast<size_t>(textLength);
    return true;
}

bool JsonValue::GetInt64(int64_t& value) const
{
    json_object* object = static_cast<json_object*>(node);
    if (object == nullptr || json_object_get_type(object) != json_type_int) {
        return false;
    }
    // json-c 用 uint64 保存所有整数，大于 INT64_MAX 的在这里拒绝
    // json_object_get_uint64 对负数返回 0，所以取值必须用 json_object_get_int64
    const uint64_t number = json_object_get_uint64(object);
    if (number > static_cast<uint64_t>(INT64_MAX)) {
        return false;
    }
    value = json_object_get_int64(object);
    return true;
}

bool JsonValue::GetBool(bool& value) const
{
    json_object* object = static_cast<json_object*>(node);
    if (object == nullptr || json_object_get_type(object) != json_type_boolean) {
        return false;
    }
    value = json_object_get_boolean(object) != 0;
    return true;
}

bool JsonValue::FindMember(const char* name, JsonValue& value) const
{
    json_object* object = static_cast<json_object*>(node);
    if (object == nullptr || name == nullptr || json_object_get_type(object) != json_type_object) {
        return false;
    }
    json_object* member = nullptr;
    if (json_object_object_get_ex(object, name, &member) == 0) {
        return false;
    }
    // 成员存在但值为 null 时也返回 true，此时 value 的类型是 NONE
    value = JsonValue(member);
    return true;
}

size_t JsonValue::ItemCount() const
{
    json_object* object = static_cast<json_object*>(node);
    if (object == nullptr || json_object_get_type(object) != json_type_array) {
        return 0;
    }
    return json_object_array_length(object);
}

bool JsonValue::ItemAt(size_t index, JsonValue& value) const
{
    json_object* object = static_cast<json_object*>(node);
    if (object == nullptr || json_object_get_type(object) != json_type_array) {
        return false;
    }
    const size_t itemCount = json_object_array_length(object);
    if (index >= itemCount) {
        return false;
    }
    value = JsonValue(json_object_array_get_idx(object, index));
    return true;
}

Base::Status JsonValue::WriteTo(JsonWriter& writer) const
{
    json_object* object = static_cast<json_object*>(node);
    if (object == nullptr) {
        writer.Null();
        return Base::Status::Ok();
    }
    switch (json_object_get_type(object)) {
    case json_type_boolean:
        writer.Bool(json_object_get_boolean(object) != 0);
        return Base::Status::Ok();
    case json_type_int: {
        // json_object_get_uint64 对负数返回 0，所以取值必须用 json_object_get_int64
        const uint64_t number = json_object_get_uint64(object);
        if (number > static_cast<uint64_t>(INT64_MAX)) {
            writer.Uint64(number);
        } else {
            writer.Int64(json_object_get_int64(object));
        }
        return Base::Status::Ok();
    }
    case json_type_double: {
        // 解析阶段已经检查过浮点文本，这里原样写出
        const char* numberText = json_object_to_json_string_ext(object, JSON_C_TO_STRING_PLAIN);
        writer.Raw(Base::TextView::FromCString(numberText));
        return Base::Status::Ok();
    }
    case json_type_string: {
        Base::TextView text;
        if (GetText(text)) {
            writer.Text(text);
        }
        return Base::Status::Ok();
    }
    case json_type_array: {
        writer.BeginArray();
        const size_t itemCount = json_object_array_length(object);
        for (size_t index = 0; index < itemCount; ++index) {
            json_object* item = json_object_array_get_idx(object, index);
            const Base::Status status = JsonValue(item).WriteTo(writer);
            if (!status.IsOk()) {
                return status;
            }
        }
        writer.EndArray();
        return Base::Status::Ok();
    }
    case json_type_object: {
        writer.BeginObject();
        json_object_iterator iterator = json_object_iter_begin(object);
        const json_object_iterator end = json_object_iter_end(object);
        while (!json_object_iter_equal(&iterator, &end)) {
            const char* memberName = json_object_iter_peek_name(&iterator);
            json_object* memberValue = static_cast<json_object*>(json_object_iter_peek_value(&iterator));
            writer.Key(memberName);
            const Base::Status status = JsonValue(memberValue).WriteTo(writer);
            if (!status.IsOk()) {
                return status;
            }
            json_object_iter_next(&iterator);
        }
        writer.EndObject();
        return Base::Status::Ok();
    }
    default:
        break;
    }
    writer.Null();
    return Base::Status::Ok();
}

JsonDocument::JsonDocument()
{
    root = nullptr;
}

JsonDocument::~JsonDocument()
{
    if (root != nullptr) {
        json_object_put(static_cast<json_object*>(root));
        root = nullptr;
    }
}

Base::Status JsonDocument::Parse(Base::TextView text)
{
    // 先释放上一次的结果
    if (root != nullptr) {
        json_object_put(static_cast<json_object*>(root));
        root = nullptr;
    }
    if (text.length == 0) {
        return Base::Status::Fail(Base::StatusCode::INVALID_ARGUMENT, INVALID_JSON_MESSAGE);
    }
    if (text.length > static_cast<size_t>(INT32_MAX)) {
        return Base::Status::Fail(Base::StatusCode::TOO_LARGE, JSON_TOO_LARGE_MESSAGE);
    }

    // json-c 0.18 在 char 有符号的平台上会误拒非 ASCII 字符
    char* escaped = nullptr;
    Base::TextView source = text;
    if (HasNonAscii(text)) {
        if (text.length > static_cast<size_t>(INT32_MAX) / MAX_ESCAPE_GROWTH) {
            return Base::Status::Fail(Base::StatusCode::TOO_LARGE, JSON_TOO_LARGE_MESSAGE);
        }
        escaped = static_cast<char*>(malloc(text.length * MAX_ESCAPE_GROWTH));
        if (escaped == nullptr) {
            return Base::Status::Fail(Base::StatusCode::UNAVAILABLE, OUT_OF_MEMORY_MESSAGE);
        }
        size_t escapedLength = 0;
        if (!EscapeNonAscii(text, escaped, escapedLength)) {
            free(escaped);
            return Base::Status::Fail(Base::StatusCode::INVALID_ARGUMENT, INVALID_JSON_MESSAGE);
        }
        source.data = escaped;
        source.length = escapedLength;
    }

    json_tokener* tokener = json_tokener_new_ex(TOKENER_DEPTH);
    if (tokener == nullptr) {
        free(escaped);
        return Base::Status::Fail(Base::StatusCode::UNAVAILABLE, OUT_OF_MEMORY_MESSAGE);
    }
    json_tokener_set_flags(tokener, JSON_TOKENER_STRICT | JSON_TOKENER_VALIDATE_UTF8);

    json_object* parsed = json_tokener_parse_ex(
        tokener, source.data, static_cast<int>(source.length));
    // 第一次调用之后的剩余位置
    const size_t parseEnd = json_tokener_get_parse_end(tokener);
    if (json_tokener_get_error(tokener) == json_tokener_continue) {
        // 让顶层的数字和 null 结束
        parsed = json_tokener_parse_ex(tokener, "", 1);
    }
    const enum json_tokener_error error = json_tokener_get_error(tokener);
    if (error == json_tokener_error_depth) {
        free(escaped);
        json_tokener_free(tokener);
        json_object_put(parsed);
        return Base::Status::Fail(Base::StatusCode::INVALID_ARGUMENT, JSON_NESTED_TOO_DEEPLY_MESSAGE);
    }
    if (error != json_tokener_success) {
        free(escaped);
        json_tokener_free(tokener);
        json_object_put(parsed);
        return Base::Status::Fail(Base::StatusCode::INVALID_ARGUMENT, INVALID_JSON_MESSAGE);
    }
    // 解析成功时剩余字节只能是空白，否则拒绝；json-c 会接受对象后面跟一个 0 字节
    for (size_t index = parseEnd; index < source.length; ++index) {
        if (!IsTrailingWhitespace(source.data[index])) {
            free(escaped);
            json_object_put(parsed);
            json_tokener_free(tokener);
            return Base::Status::Fail(Base::StatusCode::INVALID_ARGUMENT, INVALID_JSON_MESSAGE);
        }
    }
    free(escaped);
    // 返回指针不能用来判断成功：JSON null 的返回值就是空指针
    if (!HasOnlyValidNumbers(parsed)) {
        json_object_put(parsed);
        json_tokener_free(tokener);
        return Base::Status::Fail(Base::StatusCode::INVALID_ARGUMENT, INVALID_JSON_MESSAGE);
    }
    json_tokener_free(tokener);
    root = parsed;
    return Base::Status::Ok();
}

JsonValue JsonDocument::Root() const
{
    return JsonValue(root);
}

JsonMemberCursor::JsonMemberCursor(const JsonValue& object)
{
    json_object* node = static_cast<json_object*>(object.node);
    if (node == nullptr || json_object_get_type(node) != json_type_object) {
        entry = nullptr;
        return;
    }
    // 哈希表按插入顺序串成链表，head 指向第一个成员
    entry = json_object_get_object(node)->head;
}

bool JsonMemberCursor::Next(Base::TextView& name, JsonValue& value)
{
    lh_entry* current = static_cast<lh_entry*>(entry);
    if (current == nullptr) {
        return false;
    }
    name = Base::TextView::FromCString(static_cast<const char*>(lh_entry_k(current)));
    value = JsonValue(static_cast<json_object*>(lh_entry_v(current)));
    entry = lh_entry_next(current);
    return true;
}

}
