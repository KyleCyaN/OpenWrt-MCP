// 请求头解析实现：逐字节处理，缓冲在构造时从 Arena 一次分配。
// SPDX-License-Identifier: GPL-3.0-only

#include "Transport/Http/HttpHeadParser.h"

#include "Base/TextView.h"

#include <stddef.h>
#include <string.h>

namespace Transport {

namespace {
// 请求行上限（不含 CRLF）
const size_t MAX_REQUEST_LINE_BYTES = 1024;

// 请求行之后的全部头上限（含 CRLF）
const size_t MAX_HEADER_BYTES = 8192;

// 请求头数量上限
const size_t MAX_HEADER_COUNT = 64;

// 缓冲区大小：请求行上限再加一行头的总上限
const size_t BUFFER_BYTES = MAX_REQUEST_LINE_BYTES + MAX_HEADER_BYTES;

// 方法名长度范围
const size_t MAX_METHOD_BYTES = 16;

// Content-Length 的十进制位数上限
const size_t MAX_CONTENT_LENGTH_DIGITS = 10;

// 各种错误对应的 HTTP 状态码
const int STATUS_BAD_REQUEST = 400;
const int STATUS_INTERNAL_ERROR = 500;
const int STATUS_NOT_IMPLEMENTED = 501;
const int STATUS_VERSION_NOT_SUPPORTED = 505;
const int STATUS_EXPECTATION_FAILED = 417;
const int STATUS_REQUEST_HEADER_FIELDS_TOO_LARGE = 431;
const int STATUS_URI_TOO_LONG = 414;

// 判断是否为 RFC 9110 的 tchar
bool IsTokenChar(char value)
{
    unsigned char byte = static_cast<unsigned char>(value);
    if ((byte >= 'a' && byte <= 'z') || (byte >= 'A' && byte <= 'Z')
        || (byte >= '0' && byte <= '9')) {
        return true;
    }
    return byte == '!' || byte == '#' || byte == '$' || byte == '%' || byte == '&'
        || byte == '\'' || byte == '*' || byte == '+' || byte == '-'
        || byte == '.' || byte == '^' || byte == '_' || byte == '`'
        || byte == '|' || byte == '~';
}

// 判断是否为大写字母
bool IsUpperLetter(char value)
{
    return value >= 'A' && value <= 'Z';
}

// 判断是否为空白（空格或制表符）
bool IsBlank(char value)
{
    return value == ' ' || value == '\t';
}

// 判断是否为十进制数字
bool IsDigit(char value)
{
    return value >= '0' && value <= '9';
}

// 忽略大小写比较视图与常量文本
bool EqualsLiteralIgnoreCase(Base::TextView text, const char* literal)
{
    return text.EqualsIgnoreCase(Base::TextView::FromCString(literal));
}

// 头部字段种类
enum class HeaderField {
    OTHER,
    HOST,
    ORIGIN,
    AUTHORIZATION,
    CONTENT_TYPE,
    CONTENT_LENGTH,
    PROTOCOL_VERSION,
    METHOD_NAME,
    TOOL_NAME,
    EXPECT,
    TRANSFER_ENCODING
};

// 按名字识别头部字段，不区分大小写
HeaderField ClassifyHeader(Base::TextView name)
{
    if (EqualsLiteralIgnoreCase(name, "Host")) {
        return HeaderField::HOST;
    }
    if (EqualsLiteralIgnoreCase(name, "Origin")) {
        return HeaderField::ORIGIN;
    }
    if (EqualsLiteralIgnoreCase(name, "Authorization")) {
        return HeaderField::AUTHORIZATION;
    }
    if (EqualsLiteralIgnoreCase(name, "Content-Type")) {
        return HeaderField::CONTENT_TYPE;
    }
    if (EqualsLiteralIgnoreCase(name, "Content-Length")) {
        return HeaderField::CONTENT_LENGTH;
    }
    if (EqualsLiteralIgnoreCase(name, "MCP-Protocol-Version")) {
        return HeaderField::PROTOCOL_VERSION;
    }
    if (EqualsLiteralIgnoreCase(name, "Mcp-Method")) {
        return HeaderField::METHOD_NAME;
    }
    if (EqualsLiteralIgnoreCase(name, "Mcp-Name")) {
        return HeaderField::TOOL_NAME;
    }
    if (EqualsLiteralIgnoreCase(name, "Expect")) {
        return HeaderField::EXPECT;
    }
    if (EqualsLiteralIgnoreCase(name, "Transfer-Encoding")) {
        return HeaderField::TRANSFER_ENCODING;
    }
    return HeaderField::OTHER;
}
}

HttpHeadParser::HttpHeadParser(Base::Arena& requestArena)
{
    arena = &requestArena;
    buffer = static_cast<char*>(arena->Allocate(BUFFER_BYTES, 1));
    bufferedBytes = 0;
    lineStart = 0;
    headerBytes = 0;
    headerCount = 0;
    requestLineDone = false;
    sawCarriageReturn = false;
    state = HeadState::NEED_MORE;
    errorStatus = 0;
    head.method = {nullptr, 0};
    head.path = {nullptr, 0};
    head.host = {nullptr, 0};
    head.origin = {nullptr, 0};
    head.authorization = {nullptr, 0};
    head.contentType = {nullptr, 0};
    head.protocolVersion = {nullptr, 0};
    head.methodName = {nullptr, 0};
    head.toolName = {nullptr, 0};
    head.contentLength = 0;
    head.hasContentLength = false;
    head.expectContinue = false;
}

HeadState HttpHeadParser::Reject(int httpStatus)
{
    state = HeadState::FAILED;
    errorStatus = httpStatus;
    return HeadState::FAILED;
}

const HttpHead& HttpHeadParser::Head() const
{
    return head;
}

int HttpHeadParser::ErrorStatus() const
{
    return errorStatus;
}

HeadState HttpHeadParser::Feed(Base::TextView input, size_t& consumedBytes)
{
    consumedBytes = 0;
    if (state != HeadState::NEED_MORE) {
        return state;
    }
    if (buffer == nullptr) {
        // 构造时分配失败
        Reject(STATUS_INTERNAL_ERROR);
        return HeadState::FAILED;
    }
    size_t index = 0;
    while (index < input.length) {
        if (requestLineDone) {
            // 请求行之后的每个字节（含 CRLF）都计入头上限
            if (headerBytes >= MAX_HEADER_BYTES) {
                consumedBytes = index;
                Reject(STATUS_REQUEST_HEADER_FIELDS_TOO_LARGE);
                return HeadState::FAILED;
            }
            ++headerBytes;
        }
        char value = input.data[index];
        ++index;
        if (sawCarriageReturn) {
            sawCarriageReturn = false;
            if (value != '\n') {
                // CR 后面不是 LF
                consumedBytes = index;
                Reject(STATUS_BAD_REQUEST);
                return HeadState::FAILED;
            }
            if (!FinishLine()) {
                consumedBytes = index;
                return HeadState::FAILED;
            }
            if (state != HeadState::NEED_MORE) {
                consumedBytes = index;
                return state;
            }
            continue;
        }
        if (value == '\r') {
            sawCarriageReturn = true;
            continue;
        }
        if (value == '\n') {
            // 单独的 LF
            consumedBytes = index;
            Reject(STATUS_BAD_REQUEST);
            return HeadState::FAILED;
        }
        if (!requestLineDone && bufferedBytes - lineStart >= MAX_REQUEST_LINE_BYTES) {
            // 请求行超过上限
            consumedBytes = index;
            Reject(STATUS_URI_TOO_LONG);
            return HeadState::FAILED;
        }
        buffer[bufferedBytes] = value;
        ++bufferedBytes;
    }
    consumedBytes = index;
    return state;
}

bool HttpHeadParser::FinishLine()
{
    Base::TextView line;
    line.data = buffer + lineStart;
    line.length = bufferedBytes - lineStart;
    lineStart = bufferedBytes;
    if (!requestLineDone) {
        requestLineDone = true;
        return ParseRequestLine(line);
    }
    if (line.length == 0) {
        // 空行表示请求头结束，Host 必须存在
        if (head.host.data == nullptr) {
            Reject(STATUS_BAD_REQUEST);
            return false;
        }
        state = HeadState::COMPLETE;
        return true;
    }
    ++headerCount;
    if (headerCount > MAX_HEADER_COUNT) {
        Reject(STATUS_REQUEST_HEADER_FIELDS_TOO_LARGE);
        return false;
    }
    return ParseHeaderLine(line);
}

bool HttpHeadParser::ParseRequestLine(Base::TextView line)
{
    // 请求行不能以空白开头，方法和版本只能用 0x21 到 0x7E 的字符
    if (line.length == 0 || line.data[0] == ' ') {
        Reject(STATUS_BAD_REQUEST);
        return false;
    }
    // 恰好两个空格：方法 路径 版本
    size_t firstSpace = line.length;
    size_t secondSpace = line.length;
    for (size_t index = 0; index < line.length; ++index) {
        if (line.data[index] != ' ') {
            continue;
        }
        if (firstSpace == line.length) {
            firstSpace = index;
        } else if (secondSpace == line.length) {
            secondSpace = index;
        } else {
            Reject(STATUS_BAD_REQUEST);
            return false;
        }
    }
    if (firstSpace == line.length || secondSpace == line.length) {
        Reject(STATUS_BAD_REQUEST);
        return false;
    }
    Base::TextView method = line.Slice(0, firstSpace);
    Base::TextView path = line.Slice(firstSpace + 1, secondSpace - firstSpace - 1);
    Base::TextView version = line.Slice(secondSpace + 1, line.length - secondSpace - 1);

    // 方法只能是大写字母，长度 1 到 16
    if (method.length < 1 || method.length > MAX_METHOD_BYTES) {
        Reject(STATUS_BAD_REQUEST);
        return false;
    }
    for (size_t index = 0; index < method.length; ++index) {
        if (!IsUpperLetter(method.data[index])) {
            Reject(STATUS_BAD_REQUEST);
            return false;
        }
    }
    // 路径不能为空，只能含 0x21 到 0x7E
    if (path.length == 0) {
        Reject(STATUS_BAD_REQUEST);
        return false;
    }
    for (size_t index = 0; index < path.length; ++index) {
        unsigned char byte = static_cast<unsigned char>(path.data[index]);
        if (byte < 0x21 || byte > 0x7E) {
            Reject(STATUS_BAD_REQUEST);
            return false;
        }
    }
    // 版本不是 HTTP/1.1 时：形如 HTTP/数字.数字 返回 505，否则 400
    if (!version.Equals(Base::TextView::FromCString("HTTP/1.1"))) {
        const char* versionPrefix = "HTTP/";
        const size_t versionPrefixLength = 5;
        bool wellFormed = version.length == versionPrefixLength + 3
            && memcmp(version.data, versionPrefix, versionPrefixLength) == 0
            && IsDigit(version.data[versionPrefixLength])
            && version.data[versionPrefixLength + 1] == '.'
            && IsDigit(version.data[versionPrefixLength + 2]);
        if (!wellFormed) {
            Reject(STATUS_BAD_REQUEST);
            return false;
        }
        Reject(STATUS_VERSION_NOT_SUPPORTED);
        return false;
    }
    head.method = method;
    head.path = path;
    return true;
}

bool HttpHeadParser::ParseHeaderLine(Base::TextView line)
{
    // 以空格或制表符开头的是续行
    if (IsBlank(line.data[0])) {
        Reject(STATUS_BAD_REQUEST);
        return false;
    }
    size_t colonPosition = line.length;
    for (size_t index = 0; index < line.length; ++index) {
        if (line.data[index] == ':') {
            colonPosition = index;
            break;
        }
    }
    if (colonPosition == line.length) {
        Reject(STATUS_BAD_REQUEST);
        return false;
    }
    Base::TextView name = line.Slice(0, colonPosition);
    if (name.length == 0) {
        Reject(STATUS_BAD_REQUEST);
        return false;
    }
    for (size_t index = 0; index < name.length; ++index) {
        if (!IsTokenChar(name.data[index])) {
            // 名字含非 tchar 字符，含冒号前的空格
            Reject(STATUS_BAD_REQUEST);
            return false;
        }
    }
    // 值去掉两端的空格和制表符
    Base::TextView value = line.Slice(colonPosition + 1, line.length - colonPosition - 1).Trim();
    for (size_t index = 0; index < value.length; ++index) {
        unsigned char byte = static_cast<unsigned char>(value.data[index]);
        if (byte == '\t') {
            continue;
        }
        if (byte < 0x20 || byte == 0x7F) {
            Reject(STATUS_BAD_REQUEST);
            return false;
        }
    }

    HeaderField field = ClassifyHeader(name);
    if (field == HeaderField::OTHER) {
        return true;
    }
    if (field == HeaderField::TRANSFER_ENCODING) {
        Reject(STATUS_NOT_IMPLEMENTED);
        return false;
    }

    // 除 Transfer-Encoding 外的识别头出现两次都是 400
    Base::TextView* slot = nullptr;
    switch (field) {
    case HeaderField::HOST:
        slot = &head.host;
        break;
    case HeaderField::ORIGIN:
        slot = &head.origin;
        break;
    case HeaderField::AUTHORIZATION:
        slot = &head.authorization;
        break;
    case HeaderField::CONTENT_TYPE:
        slot = &head.contentType;
        break;
    case HeaderField::PROTOCOL_VERSION:
        slot = &head.protocolVersion;
        break;
    case HeaderField::METHOD_NAME:
        slot = &head.methodName;
        break;
    case HeaderField::TOOL_NAME:
        slot = &head.toolName;
        break;
    default:
        slot = nullptr;
        break;
    }
    if (slot != nullptr) {
        if (slot->data != nullptr) {
            Reject(STATUS_BAD_REQUEST);
            return false;
        }
        *slot = value;
        return true;
    }

    if (field == HeaderField::CONTENT_LENGTH) {
        if (head.hasContentLength) {
            Reject(STATUS_BAD_REQUEST);
            return false;
        }
        if (value.length < 1 || value.length > MAX_CONTENT_LENGTH_DIGITS) {
            Reject(STATUS_BAD_REQUEST);
            return false;
        }
        uint64_t contentLength = 0;
        for (size_t index = 0; index < value.length; ++index) {
            if (!IsDigit(value.data[index])) {
                Reject(STATUS_BAD_REQUEST);
                return false;
            }
            contentLength = contentLength * 10 + static_cast<uint64_t>(value.data[index] - '0');
        }
        // 32 位设备的 size_t 放不下 10 位数字，超出时取最大值，由后面的正文上限拒绝
        if (contentLength > 0xFFFFFFFFu) {
            contentLength = 0xFFFFFFFFu;
        }
        head.contentLength = static_cast<size_t>(contentLength);
        head.hasContentLength = true;
        return true;
    }

    // Expect：只接受 100-continue
    if (!EqualsLiteralIgnoreCase(value, "100-continue")) {
        Reject(STATUS_EXPECTATION_FAILED);
        return false;
    }
    head.expectContinue = true;
    return true;
}

}
