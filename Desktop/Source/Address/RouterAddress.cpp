// 路由器地址解析与格式化实现：校验用户名、主机名、IP 与端口，格式化目标与标识。
// SPDX-License-Identifier: GPL-3.0-only
#include "Address/RouterAddress.h"

#include "Base/TextBuffer.h"

#include <stddef.h>

namespace Address {

namespace {

const size_t MAX_ROUTER_ADDRESS_LENGTH = 320;
const size_t MAX_USER_LENGTH = 32;
const size_t MAX_HOST_LENGTH = 253;
const size_t MAX_LABEL_LENGTH = 63;
const size_t FORMAT_BUFFER_MAX_BYTES = 512;
const char* const INVALID_ROUTER_ADDRESS_MESSAGE =
    "invalid router address. Use an IP address or a host name, for example 192.168.1.1, root@192.168.1.1:22 or [fe80::1%eth0]:22";

// 返回统一的无效路由器地址错误
Base::Status InvalidRouterAddress()
{
    return Base::Status::Fail(Base::StatusCode::INVALID_ARGUMENT, INVALID_ROUTER_ADDRESS_MESSAGE);
}

// 判断字符是否是 ASCII 十进制数字
bool IsDigit(char character)
{
    return character >= '0' && character <= '9';
}

// 判断字符是否是 ASCII 字母
bool IsAlpha(char character)
{
    return (character >= 'a' && character <= 'z') || (character >= 'A' && character <= 'Z');
}

// 判断字符是否是 ASCII 字母或数字
bool IsAlphaNumeric(char character)
{
    return IsAlpha(character) || IsDigit(character);
}

// 校验用户名是否合法
bool IsValidUser(Base::TextView user)
{
    if (user.length == 0 || user.length > MAX_USER_LENGTH || user.data == nullptr) {
        return false;
    }
    char first = user.data[0];
    if (!IsAlpha(first) && first != '_') {
        return false;
    }
    for (size_t index = 1; index < user.length; ++index) {
        char character = user.data[index];
        if (!IsAlphaNumeric(character) && character != '.' && character != '_' && character != '-') {
            return false;
        }
    }
    return true;
}

// 解析端口号（1 到 65535，无前导零）
bool ParsePort(Base::TextView portText, uint16_t& port)
{
    if (portText.length == 0 || portText.length > 5 || portText.data == nullptr) {
        return false;
    }
    if (portText.data[0] == '0') {
        return false;
    }
    uint32_t value = 0;
    for (size_t index = 0; index < portText.length; ++index) {
        char character = portText.data[index];
        if (!IsDigit(character)) {
            return false;
        }
        value = value * 10 + static_cast<uint32_t>(character - '0');
        if (value > 65535) {
            return false;
        }
    }
    if (value == 0) {
        return false;
    }
    port = static_cast<uint16_t>(value);
    return true;
}

// 校验主机名是否合法
bool IsValidHostName(Base::TextView host)
{
    if (host.length == 0 || host.length > MAX_HOST_LENGTH || host.data == nullptr) {
        return false;
    }

    size_t position = 0;
    Base::TextView lastLabel{nullptr, 0};

    while (position < host.length) {
        size_t labelStart = position;
        while (position < host.length && host.data[position] != '.') {
            char character = host.data[position];
            if (!IsAlphaNumeric(character) && character != '_' && character != '-') {
                return false;
            }
            ++position;
        }

        size_t labelLength = position - labelStart;
        if (labelLength == 0 || labelLength > MAX_LABEL_LENGTH) {
            return false;
        }
        if (host.data[labelStart] == '-' || host.data[position - 1] == '-') {
            return false;
        }

        lastLabel = host.Slice(labelStart, labelLength);

        if (position < host.length) {
            ++position;
            if (position == host.length) {
                return false;
            }
        }
    }

    bool allDigits = true;
    for (size_t index = 0; index < lastLabel.length; ++index) {
        if (!IsDigit(lastLabel.data[index])) {
            allDigits = false;
            break;
        }
    }
    if (allDigits) {
        return false;
    }

    if (lastLabel.length >= 2 && lastLabel.data[0] == '0' &&
        (lastLabel.data[1] == 'x' || lastLabel.data[1] == 'X')) {
        return false;
    }

    return true;
}

// 将 IpAddress 清零
void ClearIpAddress(IpAddress& ip)
{
    ip.isV6 = false;
    for (size_t index = 0; index < 16; ++index) {
        ip.bytes[index] = 0;
    }
    ip.zone = Base::TextView{nullptr, 0};
}

}

Base::Status ParseRouterAddress(Base::TextView text, RouterAddress& address)
{
    if (text.length == 0 || text.length > MAX_ROUTER_ADDRESS_LENGTH || text.data == nullptr) {
        return InvalidRouterAddress();
    }

    for (size_t index = 0; index < text.length; ++index) {
        unsigned char character = static_cast<unsigned char>(text.data[index]);
        if (character < 0x21 || character > 0x7E) {
            return InvalidRouterAddress();
        }
    }

    Base::TextView userPart = Base::TextView::FromCString(DEFAULT_USER);
    Base::TextView remainder = text;

    size_t atPosition = 0;
    if (text.Find(Base::TextView{"@", 1}, atPosition)) {
        userPart = text.Slice(0, atPosition);
        remainder = text.Slice(atPosition + 1, text.length - atPosition - 1);
        size_t extraAt = 0;
        if (remainder.Find(Base::TextView{"@", 1}, extraAt)) {
            return InvalidRouterAddress();
        }
        if (!IsValidUser(userPart)) {
            return InvalidRouterAddress();
        }
    }

    if (remainder.length == 0) {
        return InvalidRouterAddress();
    }

    address.user = userPart;
    address.port = DEFAULT_PORT;
    address.hasIp = false;
    ClearIpAddress(address.ip);

    if (remainder.data[0] == '[') {
        size_t closeBracket = 0;
        if (!remainder.Find(Base::TextView{"]", 1}, closeBracket)) {
            return InvalidRouterAddress();
        }
        Base::TextView ipPart = remainder.Slice(1, closeBracket - 1);
        IpAddress parsedIp;
        if (!ParseIp(ipPart, parsedIp) || !parsedIp.isV6) {
            return InvalidRouterAddress();
        }

        Base::TextView tail = remainder.Slice(closeBracket + 1, remainder.length - closeBracket - 1);
        if (tail.length > 0) {
            if (tail.data[0] != ':') {
                return InvalidRouterAddress();
            }
            uint16_t parsedPort = 0;
            if (!ParsePort(tail.Slice(1, tail.length - 1), parsedPort)) {
                return InvalidRouterAddress();
            }
            address.port = parsedPort;
        }

        address.host = ipPart;
        address.hasIp = true;
        address.ip = parsedIp;
        return Base::Status::Ok();
    }

    size_t colonCount = 0;
    size_t lastColonPosition = 0;
    for (size_t index = 0; index < remainder.length; ++index) {
        if (remainder.data[index] == ':') {
            ++colonCount;
            lastColonPosition = index;
        }
    }

    if (colonCount >= 2) {
        IpAddress parsedIp;
        if (!ParseIp(remainder, parsedIp) || !parsedIp.isV6) {
            return InvalidRouterAddress();
        }
        address.host = remainder;
        address.hasIp = true;
        address.ip = parsedIp;
        return Base::Status::Ok();
    }

    Base::TextView hostPart = remainder;
    if (colonCount == 1) {
        hostPart = remainder.Slice(0, lastColonPosition);
        Base::TextView portPart = remainder.Slice(
            lastColonPosition + 1, remainder.length - lastColonPosition - 1);
        uint16_t parsedPort = 0;
        if (!ParsePort(portPart, parsedPort)) {
            return InvalidRouterAddress();
        }
        address.port = parsedPort;
    }

    IpAddress parsedIp;
    if (ParseIp(hostPart, parsedIp) && !parsedIp.isV6) {
        address.host = hostPart;
        address.hasIp = true;
        address.ip = parsedIp;
        return Base::Status::Ok();
    }

    if (IsValidHostName(hostPart)) {
        address.host = hostPart;
        address.hasIp = false;
        return Base::Status::Ok();
    }

    return InvalidRouterAddress();
}

Base::Status FormatTarget(Base::Arena& arena, Base::TextView user, const IpAddress& ip, Base::TextView& target)
{
    Base::TextBuffer buffer(arena, FORMAT_BUFFER_MAX_BYTES);

    Base::Status status = buffer.Append(user);
    if (!status.IsOk()) {
        return status;
    }
    status = buffer.Append(Base::TextView{"@", 1});
    if (!status.IsOk()) {
        return status;
    }
    status = AppendIp(ip, buffer);
    if (!status.IsOk()) {
        return status;
    }

    target = buffer.View();
    return Base::Status::Ok();
}

Base::Status FormatKey(Base::Arena& arena, Base::TextView user, const IpAddress& ip, uint16_t port, Base::TextView& key)
{
    Base::TextBuffer buffer(arena, FORMAT_BUFFER_MAX_BYTES);

    Base::Status status = buffer.Append(user);
    if (!status.IsOk()) {
        return status;
    }
    status = buffer.Append(Base::TextView{"@", 1});
    if (!status.IsOk()) {
        return status;
    }

    if (ip.isV6) {
        status = buffer.Append(Base::TextView{"[", 1});
        if (!status.IsOk()) {
            return status;
        }
        status = AppendIp(ip, buffer);
        if (!status.IsOk()) {
            return status;
        }
        status = buffer.Append(Base::TextView{"]", 1});
        if (!status.IsOk()) {
            return status;
        }
    } else {
        status = AppendIp(ip, buffer);
        if (!status.IsOk()) {
            return status;
        }
    }

    status = buffer.Append(Base::TextView{":", 1});
    if (!status.IsOk()) {
        return status;
    }
    status = buffer.AppendUint64(port);
    if (!status.IsOk()) {
        return status;
    }

    key = buffer.View();
    return Base::Status::Ok();
}

}
