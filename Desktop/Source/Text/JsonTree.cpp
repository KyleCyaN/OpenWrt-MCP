// JSON 树形解析器实现：按 RFC 8259 递归下降解析并校验 UTF-8。
// SPDX-License-Identifier: GPL-3.0-only
#include "Text/JsonTree.h"

#include "Base/Runtime.h"

#include <string.h>

namespace Text {

namespace {

const size_t MAX_JSON_DEPTH = 64;

// 判断字符是否为空白
bool IsWhitespace(char character)
{
    return character == ' ' || character == '\t' || character == '\n' || character == '\r';
}

// 解析十六进制字符
bool ParseHexDigit(char character, uint32_t& digit)
{
    if (character >= '0' && character <= '9') {
        digit = static_cast<uint32_t>(character - '0');
        return true;
    }
    if (character >= 'a' && character <= 'f') {
        digit = static_cast<uint32_t>(character - 'a' + 10);
        return true;
    }
    if (character >= 'A' && character <= 'F') {
        digit = static_cast<uint32_t>(character - 'A' + 10);
        return true;
    }
    return false;
}

// 将 Unicode 码点编码为 UTF-8
size_t EncodeUtf8(uint32_t codePoint, char* output)
{
    if (codePoint <= 0x7FU) {
        output[0] = static_cast<char>(codePoint);
        return 1;
    }
    if (codePoint <= 0x7FFU) {
        output[0] = static_cast<char>(0xC0U | (codePoint >> 6));
        output[1] = static_cast<char>(0x80U | (codePoint & 0x3FU));
        return 2;
    }
    if (codePoint <= 0xFFFFU) {
        output[0] = static_cast<char>(0xE0U | (codePoint >> 12));
        output[1] = static_cast<char>(0x80U | ((codePoint >> 6) & 0x3FU));
        output[2] = static_cast<char>(0x80U | (codePoint & 0x3FU));
        return 3;
    }
    output[0] = static_cast<char>(0xF0U | (codePoint >> 18));
    output[1] = static_cast<char>(0x80U | ((codePoint >> 12) & 0x3FU));
    output[2] = static_cast<char>(0x80U | ((codePoint >> 6) & 0x3FU));
    output[3] = static_cast<char>(0x80U | (codePoint & 0x3FU));
    return 4;
}

// 校验并跳过一段合法的 UTF-8 序列（首字节 >= 0x80）
bool ValidateUtf8Sequence(Base::TextView text, size_t& position)
{
    if (position >= text.length) {
        return false;
    }
    uint8_t lead = static_cast<uint8_t>(text.data[position]);
    if (lead >= 0xC2U && lead <= 0xDFU) {
        if (position + 1 >= text.length) {
            return false;
        }
        uint8_t second = static_cast<uint8_t>(text.data[position + 1]);
        if ((second & 0xC0U) != 0x80U) {
            return false;
        }
        position += 2;
        return true;
    }
    if (lead >= 0xE0U && lead <= 0xEFU) {
        if (position + 2 >= text.length) {
            return false;
        }
        uint8_t second = static_cast<uint8_t>(text.data[position + 1]);
        uint8_t third = static_cast<uint8_t>(text.data[position + 2]);
        if ((second & 0xC0U) != 0x80U || (third & 0xC0U) != 0x80U) {
            return false;
        }
        if (lead == 0xE0U && second < 0xA0U) {
            return false;
        }
        if (lead == 0xEDU && second >= 0xA0U) {
            return false;
        }
        position += 3;
        return true;
    }
    if (lead >= 0xF0U && lead <= 0xF4U) {
        if (position + 3 >= text.length) {
            return false;
        }
        uint8_t second = static_cast<uint8_t>(text.data[position + 1]);
        uint8_t third = static_cast<uint8_t>(text.data[position + 2]);
        uint8_t fourth = static_cast<uint8_t>(text.data[position + 3]);
        if ((second & 0xC0U) != 0x80U || (third & 0xC0U) != 0x80U || (fourth & 0xC0U) != 0x80U) {
            return false;
        }
        if (lead == 0xF0U && second < 0x90U) {
            return false;
        }
        if (lead == 0xF4U && second > 0x8FU) {
            return false;
        }
        position += 4;
        return true;
    }
    return false;
}

// 递归下降 JSON 解析器
class JsonParser {
public:
    JsonParser(Base::Arena& targetArena, Base::TextView sourceText)
        : arena(targetArena)
        , text(sourceText)
        , position(0)
        , depth(0)
    {
    }

    // 解析根节点并确保后面只有空白
    Base::Status Parse(const JsonNode*& root)
    {
        root = nullptr;
        SkipWhitespace();
        if (position >= text.length) {
            return Base::Status::Fail(Base::StatusCode::INVALID_ARGUMENT, "invalid JSON");
        }
        JsonNode* parsedRoot = nullptr;
        Base::Status status = ParseValue(parsedRoot);
        if (!status.IsOk()) {
            return status;
        }
        SkipWhitespace();
        if (position != text.length) {
            return Base::Status::Fail(Base::StatusCode::INVALID_ARGUMENT, "invalid JSON");
        }
        root = parsedRoot;
        return Base::Status::Ok();
    }

private:
    Base::Arena& arena;
    Base::TextView text;
    size_t position;
    size_t depth;

    // 跳过空白字符
    void SkipWhitespace()
    {
        while (position < text.length && IsWhitespace(text.data[position])) {
            ++position;
        }
    }

    // 分配并初始化一个节点
    JsonNode* AllocateNode(NodeType nodeType)
    {
        void* memory = arena.Allocate(sizeof(JsonNode), alignof(JsonNode));
        if (memory == nullptr) {
            return nullptr;
        }
        JsonNode* node = new (memory) JsonNode();
        node->type = nodeType;
        node->raw = {nullptr, 0};
        node->rawName = {nullptr, 0};
        node->name = {nullptr, 0};
        node->text = {nullptr, 0};
        node->boolean = false;
        node->firstChild = nullptr;
        node->next = nullptr;
        return node;
    }

    // 解析任意 JSON 值
    Base::Status ParseValue(JsonNode*& node)
    {
        if (position >= text.length) {
            return Base::Status::Fail(Base::StatusCode::INVALID_ARGUMENT, "invalid JSON");
        }
        char current = text.data[position];
        if (current == '{') {
            return ParseObject(node);
        }
        if (current == '[') {
            return ParseArray(node);
        }
        if (current == '"') {
            return ParseStringNode(node);
        }
        if (current == 't' || current == 'f') {
            return ParseBoolean(node);
        }
        if (current == 'n') {
            return ParseNull(node);
        }
        if (current == '-' || (current >= '0' && current <= '9')) {
            return ParseNumber(node);
        }
        return Base::Status::Fail(Base::StatusCode::INVALID_ARGUMENT, "invalid JSON");
    }

    // 解析 null
    Base::Status ParseNull(JsonNode*& node)
    {
        size_t start = position;
        if (position + 4 > text.length || memcmp(text.data + position, "null", 4) != 0) {
            return Base::Status::Fail(Base::StatusCode::INVALID_ARGUMENT, "invalid JSON");
        }
        position += 4;
        node = AllocateNode(NodeType::NONE);
        if (node == nullptr) {
            return Base::Status::Fail(Base::StatusCode::UNAVAILABLE, "out of memory");
        }
        node->raw = text.Slice(start, 4);
        return Base::Status::Ok();
    }

    // 解析布尔值
    Base::Status ParseBoolean(JsonNode*& node)
    {
        size_t start = position;
        bool value = false;
        size_t length = 0;
        if (position + 4 <= text.length && memcmp(text.data + position, "true", 4) == 0) {
            value = true;
            length = 4;
        } else if (position + 5 <= text.length && memcmp(text.data + position, "false", 5) == 0) {
            value = false;
            length = 5;
        } else {
            return Base::Status::Fail(Base::StatusCode::INVALID_ARGUMENT, "invalid JSON");
        }
        position += length;
        node = AllocateNode(NodeType::BOOLEAN);
        if (node == nullptr) {
            return Base::Status::Fail(Base::StatusCode::UNAVAILABLE, "out of memory");
        }
        node->boolean = value;
        node->raw = text.Slice(start, length);
        return Base::Status::Ok();
    }

    // 解析数字
    Base::Status ParseNumber(JsonNode*& node)
    {
        size_t start = position;
        if (text.data[position] == '-') {
            ++position;
            if (position >= text.length) {
                return Base::Status::Fail(Base::StatusCode::INVALID_ARGUMENT, "invalid JSON");
            }
        }
        if (text.data[position] == '0') {
            ++position;
        } else if (text.data[position] >= '1' && text.data[position] <= '9') {
            ++position;
            while (position < text.length && text.data[position] >= '0' && text.data[position] <= '9') {
                ++position;
            }
        } else {
            return Base::Status::Fail(Base::StatusCode::INVALID_ARGUMENT, "invalid JSON");
        }

        if (position < text.length && text.data[position] == '.') {
            ++position;
            if (position >= text.length || text.data[position] < '0' || text.data[position] > '9') {
                return Base::Status::Fail(Base::StatusCode::INVALID_ARGUMENT, "invalid JSON");
            }
            while (position < text.length && text.data[position] >= '0' && text.data[position] <= '9') {
                ++position;
            }
        }

        if (position < text.length && (text.data[position] == 'e' || text.data[position] == 'E')) {
            ++position;
            if (position < text.length && (text.data[position] == '+' || text.data[position] == '-')) {
                ++position;
            }
            if (position >= text.length || text.data[position] < '0' || text.data[position] > '9') {
                return Base::Status::Fail(Base::StatusCode::INVALID_ARGUMENT, "invalid JSON");
            }
            while (position < text.length && text.data[position] >= '0' && text.data[position] <= '9') {
                ++position;
            }
        }

        node = AllocateNode(NodeType::NUMBER);
        if (node == nullptr) {
            return Base::Status::Fail(Base::StatusCode::UNAVAILABLE, "out of memory");
        }
        node->raw = text.Slice(start, position - start);
        return Base::Status::Ok();
    }

    // 解析四位十六进制转义
    bool ParseHex4(uint32_t& codeUnit)
    {
        if (position + 4 > text.length) {
            return false;
        }
        uint32_t result = 0;
        for (size_t index = 0; index < 4; ++index) {
            uint32_t digit = 0;
            if (!ParseHexDigit(text.data[position + index], digit)) {
                return false;
            }
            result = (result << 4) | digit;
        }
        position += 4;
        codeUnit = result;
        return true;
    }

    // 解析带引号的字符串并输出原文视图与解码视图
    Base::Status ParseStringViews(Base::TextView& rawView, Base::TextView& decodedView)
    {
        if (position >= text.length || text.data[position] != '"') {
            return Base::Status::Fail(Base::StatusCode::INVALID_ARGUMENT, "invalid JSON");
        }
        size_t rawStart = position;
        ++position;
        size_t contentStart = position;
        bool hasEscape = false;

        while (position < text.length) {
            uint8_t byte = static_cast<uint8_t>(text.data[position]);
            if (byte == '"') {
                size_t contentEnd = position;
                ++position;
                rawView = text.Slice(rawStart, position - rawStart);
                if (!hasEscape) {
                    decodedView = text.Slice(contentStart, contentEnd - contentStart);
                    return Base::Status::Ok();
                }
                return DecodeEscapedString(contentStart, contentEnd, decodedView);
            }
            if (byte < 0x20U) {
                return Base::Status::Fail(Base::StatusCode::INVALID_ARGUMENT, "invalid JSON");
            }
            if (byte == '\\') {
                hasEscape = true;
                ++position;
                if (position >= text.length) {
                    return Base::Status::Fail(Base::StatusCode::INVALID_ARGUMENT, "invalid JSON");
                }
                char escaped = text.data[position];
                if (escaped == '"' || escaped == '\\' || escaped == '/' || escaped == 'b'
                    || escaped == 'f' || escaped == 'n' || escaped == 'r' || escaped == 't') {
                    ++position;
                } else if (escaped == 'u') {
                    ++position;
                    uint32_t codeUnit = 0;
                    if (!ParseHex4(codeUnit)) {
                        return Base::Status::Fail(Base::StatusCode::INVALID_ARGUMENT, "invalid JSON");
                    }
                    if (codeUnit >= 0xDC00U && codeUnit <= 0xDFFFU) {
                        return Base::Status::Fail(Base::StatusCode::INVALID_ARGUMENT, "invalid JSON");
                    }
                    if (codeUnit >= 0xD800U && codeUnit <= 0xDBFFU) {
                        if (position + 2 > text.length || text.data[position] != '\\' || text.data[position + 1] != 'u') {
                            return Base::Status::Fail(Base::StatusCode::INVALID_ARGUMENT, "invalid JSON");
                        }
                        position += 2;
                        uint32_t lowUnit = 0;
                        if (!ParseHex4(lowUnit) || lowUnit < 0xDC00U || lowUnit > 0xDFFFU) {
                            return Base::Status::Fail(Base::StatusCode::INVALID_ARGUMENT, "invalid JSON");
                        }
                    }
                } else {
                    return Base::Status::Fail(Base::StatusCode::INVALID_ARGUMENT, "invalid JSON");
                }
                continue;
            }
            if (byte < 0x80U) {
                ++position;
                continue;
            }
            if (!ValidateUtf8Sequence(text, position)) {
                return Base::Status::Fail(Base::StatusCode::INVALID_ARGUMENT, "invalid JSON");
            }
        }
        return Base::Status::Fail(Base::StatusCode::INVALID_ARGUMENT, "invalid JSON");
    }

    // 将已校验的含转义字符串解码到内存池
    Base::Status DecodeEscapedString(size_t contentStart, size_t contentEnd, Base::TextView& decodedView)
    {
        size_t maxLength = contentEnd - contentStart;
        char* output = static_cast<char*>(arena.Allocate(maxLength, 1));
        if (output == nullptr) {
            return Base::Status::Fail(Base::StatusCode::UNAVAILABLE, "out of memory");
        }
        size_t writePosition = 0;
        size_t readPosition = contentStart;

        while (readPosition < contentEnd) {
            char current = text.data[readPosition];
            if (current != '\\') {
                output[writePosition++] = current;
                ++readPosition;
                continue;
            }
            ++readPosition;
            char escaped = text.data[readPosition++];
            switch (escaped) {
            case '"': output[writePosition++] = '"'; break;
            case '\\': output[writePosition++] = '\\'; break;
            case '/': output[writePosition++] = '/'; break;
            case 'b': output[writePosition++] = '\b'; break;
            case 'f': output[writePosition++] = '\f'; break;
            case 'n': output[writePosition++] = '\n'; break;
            case 'r': output[writePosition++] = '\r'; break;
            case 't': output[writePosition++] = '\t'; break;
            case 'u': {
                uint32_t codeUnit = 0;
                for (size_t index = 0; index < 4; ++index) {
                    uint32_t digit = 0;
                    ParseHexDigit(text.data[readPosition + index], digit);
                    codeUnit = (codeUnit << 4) | digit;
                }
                readPosition += 4;
                uint32_t codePoint = codeUnit;
                if (codeUnit >= 0xD800U && codeUnit <= 0xDBFFU) {
                    readPosition += 2;
                    uint32_t lowUnit = 0;
                    for (size_t index = 0; index < 4; ++index) {
                        uint32_t digit = 0;
                        ParseHexDigit(text.data[readPosition + index], digit);
                        lowUnit = (lowUnit << 4) | digit;
                    }
                    readPosition += 4;
                    codePoint = 0x10000U + (((codeUnit - 0xD800U) << 10) | (lowUnit - 0xDC00U));
                }
                writePosition += EncodeUtf8(codePoint, output + writePosition);
                break;
            }
            default:
                break;
            }
        }
        decodedView = {output, writePosition};
        return Base::Status::Ok();
    }

    // 解析字符串节点
    Base::Status ParseStringNode(JsonNode*& node)
    {
        Base::TextView rawView{nullptr, 0};
        Base::TextView decodedView{nullptr, 0};
        Base::Status status = ParseStringViews(rawView, decodedView);
        if (!status.IsOk()) {
            return status;
        }
        node = AllocateNode(NodeType::TEXT);
        if (node == nullptr) {
            return Base::Status::Fail(Base::StatusCode::UNAVAILABLE, "out of memory");
        }
        node->raw = rawView;
        node->text = decodedView;
        return Base::Status::Ok();
    }

    // 解析数组
    Base::Status ParseArray(JsonNode*& node)
    {
        if (depth + 1 > MAX_JSON_DEPTH) {
            return Base::Status::Fail(Base::StatusCode::INVALID_ARGUMENT, "JSON nested too deeply");
        }
        ++depth;
        size_t start = position;
        ++position;

        node = AllocateNode(NodeType::ARRAY);
        if (node == nullptr) {
            --depth;
            return Base::Status::Fail(Base::StatusCode::UNAVAILABLE, "out of memory");
        }

        SkipWhitespace();
        if (position < text.length && text.data[position] == ']') {
            ++position;
            node->raw = text.Slice(start, position - start);
            --depth;
            return Base::Status::Ok();
        }

        JsonNode* head = nullptr;
        JsonNode* tail = nullptr;
        while (true) {
            SkipWhitespace();
            JsonNode* element = nullptr;
            Base::Status status = ParseValue(element);
            if (!status.IsOk()) {
                --depth;
                return status;
            }
            if (head == nullptr) {
                head = element;
                tail = element;
            } else {
                tail->next = element;
                tail = element;
            }
            SkipWhitespace();
            if (position >= text.length) {
                --depth;
                return Base::Status::Fail(Base::StatusCode::INVALID_ARGUMENT, "invalid JSON");
            }
            if (text.data[position] == ']') {
                ++position;
                break;
            }
            if (text.data[position] != ',') {
                --depth;
                return Base::Status::Fail(Base::StatusCode::INVALID_ARGUMENT, "invalid JSON");
            }
            ++position;
        }

        node->firstChild = head;
        node->raw = text.Slice(start, position - start);
        --depth;
        return Base::Status::Ok();
    }

    // 解析对象
    Base::Status ParseObject(JsonNode*& node)
    {
        if (depth + 1 > MAX_JSON_DEPTH) {
            return Base::Status::Fail(Base::StatusCode::INVALID_ARGUMENT, "JSON nested too deeply");
        }
        ++depth;
        size_t start = position;
        ++position;

        node = AllocateNode(NodeType::OBJECT);
        if (node == nullptr) {
            --depth;
            return Base::Status::Fail(Base::StatusCode::UNAVAILABLE, "out of memory");
        }

        SkipWhitespace();
        if (position < text.length && text.data[position] == '}') {
            ++position;
            node->raw = text.Slice(start, position - start);
            --depth;
            return Base::Status::Ok();
        }

        JsonNode* head = nullptr;
        JsonNode* tail = nullptr;
        while (true) {
            SkipWhitespace();
            Base::TextView rawNameView{nullptr, 0};
            Base::TextView decodedNameView{nullptr, 0};
            Base::Status keyStatus = ParseStringViews(rawNameView, decodedNameView);
            if (!keyStatus.IsOk()) {
                --depth;
                return keyStatus;
            }
            SkipWhitespace();
            if (position >= text.length || text.data[position] != ':') {
                --depth;
                return Base::Status::Fail(Base::StatusCode::INVALID_ARGUMENT, "invalid JSON");
            }
            ++position;
            SkipWhitespace();

            JsonNode* member = nullptr;
            Base::Status valueStatus = ParseValue(member);
            if (!valueStatus.IsOk()) {
                --depth;
                return valueStatus;
            }
            member->rawName = rawNameView;
            member->name = decodedNameView;

            if (head == nullptr) {
                head = member;
                tail = member;
            } else {
                tail->next = member;
                tail = member;
            }

            SkipWhitespace();
            if (position >= text.length) {
                --depth;
                return Base::Status::Fail(Base::StatusCode::INVALID_ARGUMENT, "invalid JSON");
            }
            if (text.data[position] == '}') {
                ++position;
                break;
            }
            if (text.data[position] != ',') {
                --depth;
                return Base::Status::Fail(Base::StatusCode::INVALID_ARGUMENT, "invalid JSON");
            }
            ++position;
        }

        node->firstChild = head;
        node->raw = text.Slice(start, position - start);
        --depth;
        return Base::Status::Ok();
    }
};

}

// 按解码后的名字找对象成员；同名时取最后一个；不是对象或没有时返回 nullptr
const JsonNode* JsonNode::Find(const char* memberName) const
{
    if (type != NodeType::OBJECT || memberName == nullptr) {
        return nullptr;
    }
    Base::TextView target = Base::TextView::FromCString(memberName);
    const JsonNode* matched = nullptr;
    for (const JsonNode* child = firstChild; child != nullptr; child = child->next) {
        if (child->name.Equals(target)) {
            matched = child;
        }
    }
    return matched;
}

// 取整数：只接受 -?数字、没有小数和指数、在 int64 范围内
bool JsonNode::GetInt64(int64_t& value) const
{
    if (type != NodeType::NUMBER) {
        return false;
    }
    return raw.ParseInt64(value);
}

// 解析一个 JSON 值，前后只允许空白；text 必须比结果活得久
Base::Status ParseJson(Base::Arena& arena, Base::TextView text, const JsonNode*& root)
{
    JsonParser parser(arena, text);
    return parser.Parse(root);
}

}
