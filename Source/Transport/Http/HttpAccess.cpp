// 访问检查实现：检查顺序固定，第一个不满足的条件决定结果。
// SPDX-License-Identifier: GPL-3.0-only

#include "Transport/Http/HttpAccess.h"

#include "Base/Sha256.h"
#include "Base/TextView.h"

#include <stddef.h>
#include <stdint.h>

namespace Transport {

namespace {
// 各种拒绝对应的 HTTP 状态码
const int STATUS_UNAUTHORIZED = 401;
const int STATUS_FORBIDDEN = 403;
const int STATUS_NOT_FOUND = 404;
const int STATUS_METHOD_NOT_ALLOWED = 405;
const int STATUS_LENGTH_REQUIRED = 411;
const int STATUS_PAYLOAD_TOO_LARGE = 413;
const int STATUS_UNSUPPORTED_MEDIA_TYPE = 415;

// 允许的路径与内容类型
const char* const MCP_PATH = "/mcp";
const char* const JSON_CONTENT_TYPE = "application/json";

// 承载体认证方案的名称
const char* const BEARER_SCHEME = "bearer";

// 允许的请求方法
const char* const POST_METHOD = "POST";

// 由常量文本构造视图的简写
Base::TextView View(const char* text)
{
    return Base::TextView::FromCString(text);
}

// 判断是否为十进制数字
bool IsDigit(char value)
{
    return value >= '0' && value <= '9';
}

// 去掉两端的空格和制表符
Base::TextView TrimBlanks(Base::TextView text)
{
    size_t start = 0;
    size_t end = text.length;
    while (start < end && (text.data[start] == ' ' || text.data[start] == '\t')) {
        ++start;
    }
    while (end > start && (text.data[end - 1] == ' ' || text.data[end - 1] == '\t')) {
        --end;
    }
    return text.Slice(start, end - start);
}

// 端口文本必须全是数字并等于配置端口
bool PortMatches(Base::TextView port, uint16_t configuredPort)
{
    if (port.length == 0) {
        return false;
    }
    uint32_t value = 0;
    for (size_t index = 0; index < port.length; ++index) {
        if (!IsDigit(port.data[index])) {
            return false;
        }
        value = value * 10 + static_cast<uint32_t>(port.data[index] - '0');
        if (value > 65535) {
            return false;
        }
    }
    return value == static_cast<uint32_t>(configuredPort);
}

// 判断 Host 是否与允许的主机名相符，忽略大小写
bool HostMatches(const Policy::ServerConfig& config, Base::TextView hostName)
{
    if (hostName.length == 0) {
        return false;
    }
    if (hostName.EqualsIgnoreCase(config.bindAddress)) {
        return true;
    }
    if (config.allowedHosts == nullptr) {
        return false;
    }
    size_t allowedCount = config.allowedHosts->Count();
    for (size_t index = 0; index < allowedCount; ++index) {
        if (hostName.EqualsIgnoreCase(config.allowedHosts->At(index))) {
            return true;
        }
    }
    return false;
}

// Host 头：去掉可选的端口后与允许的主机名相符，端口必须是数字并等于配置端口
bool HostAllowed(const Policy::ServerConfig& config, Base::TextView host)
{
    if (host.data == nullptr || host.length == 0) {
        return false;
    }
    Base::TextView hostName = host;
    if (host.data[0] == '[') {
        // IPv6 地址写在方括号里
        size_t closing = host.length;
        for (size_t index = 1; index < host.length; ++index) {
            if (host.data[index] == ']') {
                closing = index;
                break;
            }
        }
        if (closing == host.length) {
            return false;
        }
        // 去掉方括号，只比较里面的地址文本
        hostName = host.Slice(1, closing - 1);
        // 方括号里必须是 IPv6 地址，至少要含一个冒号
        size_t colonIndex = 0;
        if (!hostName.Find(View(":"), colonIndex)) {
            return false;
        }
        size_t restStart = closing + 1;
        if (restStart < host.length) {
            if (host.data[restStart] != ':') {
                return false;
            }
            Base::TextView port = host.Slice(restStart + 1, host.length - restStart - 1);
            if (!PortMatches(port, config.port)) {
                return false;
            }
        }
        return HostMatches(config, hostName);
    }
    size_t colonPosition = host.length;
    for (size_t index = 0; index < host.length; ++index) {
        if (host.data[index] == ':') {
            colonPosition = index;
            break;
        }
    }
    hostName = host.Slice(0, colonPosition);
    if (colonPosition < host.length) {
        Base::TextView port = host.Slice(colonPosition + 1, host.length - colonPosition - 1);
        if (!PortMatches(port, config.port)) {
            return false;
        }
    }
    return HostMatches(config, hostName);
}

// Origin 必须与 allowedOrigins 中的一项完全相同
bool OriginAllowed(const Policy::ServerConfig& config, Base::TextView origin)
{
    if (origin.data == nullptr) {
        return true;
    }
    if (config.allowedOrigins == nullptr) {
        return false;
    }
    size_t allowedCount = config.allowedOrigins->Count();
    for (size_t index = 0; index < allowedCount; ++index) {
        if (origin.Equals(config.allowedOrigins->At(index))) {
            return true;
        }
    }
    return false;
}

// 令牌检查：没有配置令牌一律 401；格式或内容不对时 tokenRejected 为 true
AccessResult CheckToken(const Policy::ServerConfig& config, Base::TextView authorization)
{
    AccessResult result;
    result.httpStatus = STATUS_UNAUTHORIZED;
    result.tokenRejected = false;
    if (!config.hasToken) {
        return result;
    }
    if (authorization.data == nullptr) {
        return result;
    }
    result.tokenRejected = true;
    // 格式是 Bearer、一个或多个空格、令牌
    const size_t schemeLength = 6;
    if (authorization.length <= schemeLength) {
        return result;
    }
    if (!authorization.Slice(0, schemeLength).EqualsIgnoreCase(View(BEARER_SCHEME))) {
        return result;
    }
    size_t spaceCount = 0;
    while (schemeLength + spaceCount < authorization.length
        && authorization.data[schemeLength + spaceCount] == ' ') {
        ++spaceCount;
    }
    if (spaceCount == 0) {
        return result;
    }
    size_t tokenStart = schemeLength + spaceCount;
    if (tokenStart >= authorization.length) {
        // 令牌为空
        return result;
    }
    Base::TextView token = authorization.Slice(tokenStart, authorization.length - tokenStart);
    uint8_t digest[Base::SHA256_BYTES];
    Base::Sha256 hasher;
    hasher.Update(token.data, token.length);
    hasher.Finish(digest);
    if (!Base::ConstantTimeEquals(digest, config.tokenHash, Base::SHA256_BYTES)) {
        return result;
    }
    result.httpStatus = 0;
    result.tokenRejected = false;
    return result;
}

// Content-Type 去掉分号后的参数和两端空格后必须是 application/json
bool ContentTypeAllowed(Base::TextView contentType)
{
    if (contentType.data == nullptr) {
        return false;
    }
    Base::TextView mediaType = contentType;
    for (size_t index = 0; index < contentType.length; ++index) {
        if (contentType.data[index] == ';') {
            mediaType = contentType.Slice(0, index);
            break;
        }
    }
    return TrimBlanks(mediaType).EqualsIgnoreCase(View(JSON_CONTENT_TYPE));
}
}

AccessResult CheckAccess(const Policy::ServerConfig& config, const HttpHead& head)
{
    AccessResult result;
    result.httpStatus = 0;
    result.tokenRejected = false;
    // 1) Host
    if (!HostAllowed(config, head.host)) {
        result.httpStatus = STATUS_FORBIDDEN;
        return result;
    }
    // 2) 路径
    if (!head.path.Equals(View(MCP_PATH))) {
        result.httpStatus = STATUS_NOT_FOUND;
        return result;
    }
    // 3) Origin
    if (!OriginAllowed(config, head.origin)) {
        result.httpStatus = STATUS_FORBIDDEN;
        return result;
    }
    // 4) 令牌
    AccessResult tokenResult = CheckToken(config, head.authorization);
    if (tokenResult.httpStatus != 0) {
        return tokenResult;
    }
    // 5) 方法
    if (!head.method.Equals(View(POST_METHOD))) {
        result.httpStatus = STATUS_METHOD_NOT_ALLOWED;
        return result;
    }
    // 6) Content-Type
    if (!ContentTypeAllowed(head.contentType)) {
        result.httpStatus = STATUS_UNSUPPORTED_MEDIA_TYPE;
        return result;
    }
    // 7) Content-Length
    if (!head.hasContentLength) {
        result.httpStatus = STATUS_LENGTH_REQUIRED;
        return result;
    }
    if (head.contentLength > MAX_BODY_BYTES) {
        result.httpStatus = STATUS_PAYLOAD_TOO_LARGE;
        return result;
    }
    return result;
}

}
