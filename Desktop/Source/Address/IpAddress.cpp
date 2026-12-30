// IP 地址表示与解析实现：解析 IPv4/IPv6、判断本地地址并按标准格式输出。
// SPDX-License-Identifier: GPL-3.0-only
#include "Address/IpAddress.h"

#include <stddef.h>

namespace Address {

namespace {

const size_t MAX_ZONE_LENGTH = 32;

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

// 解析十六进制数字，不合法返回 -1
int ParseHexDigit(char character)
{
    if (character >= '0' && character <= '9') {
        return static_cast<int>(character - '0');
    }
    if (character >= 'a' && character <= 'f') {
        return static_cast<int>(character - 'a') + 10;
    }
    if (character >= 'A' && character <= 'F') {
        return static_cast<int>(character - 'A') + 10;
    }
    return -1;
}

// 解析 IPv4 文本到 4 字节数组，不合法返回 false
bool ParseIpv4Bytes(Base::TextView text, uint8_t outputBytes[4])
{
    if (text.length < 7 || text.length > 15 || text.data == nullptr) {
        return false;
    }

    size_t segmentIndex = 0;
    size_t position = 0;

    while (position < text.length) {
        if (segmentIndex >= 4) {
            return false;
        }

        size_t segmentStart = position;
        uint32_t value = 0;
        while (position < text.length && text.data[position] != '.') {
            char character = text.data[position];
            if (!IsDigit(character)) {
                return false;
            }
            value = value * 10 + static_cast<uint32_t>(character - '0');
            if (value > 255) {
                return false;
            }
            ++position;
        }

        size_t segmentLength = position - segmentStart;
        if (segmentLength == 0 || segmentLength > 3) {
            return false;
        }
        if (segmentLength > 1 && text.data[segmentStart] == '0') {
            return false;
        }

        outputBytes[segmentIndex] = static_cast<uint8_t>(value);
        ++segmentIndex;

        if (position < text.length) {
            if (text.data[position] != '.') {
                return false;
            }
            ++position;
            if (position == text.length) {
                return false;
            }
        }
    }

    return segmentIndex == 4;
}

// 校验 IPv6 zone 文本是否合法
bool IsValidZone(Base::TextView zone)
{
    if (zone.length == 0 || zone.length > MAX_ZONE_LENGTH || zone.data == nullptr) {
        return false;
    }
    if (!IsAlphaNumeric(zone.data[0])) {
        return false;
    }
    for (size_t index = 1; index < zone.length; ++index) {
        char character = zone.data[index];
        if (!IsAlphaNumeric(character) && character != '.' && character != '_' && character != '-') {
            return false;
        }
    }
    return true;
}

// 解析不含 :: 的一侧 IPv6 组序列，允许最后一组是 IPv4（仅当 allowIpv4 为 true）
bool ParseIpv6Side(Base::TextView sideText, bool allowIpv4, uint16_t groups[8], size_t& groupCount)
{
    groupCount = 0;
    if (sideText.length == 0) {
        return true;
    }

    size_t position = 0;
    while (position < sideText.length) {
        size_t groupStart = position;
        while (position < sideText.length && sideText.data[position] != ':') {
            ++position;
        }

        Base::TextView groupText = sideText.Slice(groupStart, position - groupStart);
        if (groupText.length == 0) {
            return false;
        }

        bool isLastGroup = (position == sideText.length);
        size_t dotPosition = 0;
        if (allowIpv4 && isLastGroup && groupText.Find(Base::TextView{".", 1}, dotPosition)) {
            if (groupCount + 2 > 8) {
                return false;
            }
            uint8_t ipv4Bytes[4] = {0, 0, 0, 0};
            if (!ParseIpv4Bytes(groupText, ipv4Bytes)) {
                return false;
            }
            groups[groupCount] = static_cast<uint16_t>((static_cast<uint16_t>(ipv4Bytes[0]) << 8) |
                                                       static_cast<uint16_t>(ipv4Bytes[1]));
            groups[groupCount + 1] = static_cast<uint16_t>((static_cast<uint16_t>(ipv4Bytes[2]) << 8) |
                                                           static_cast<uint16_t>(ipv4Bytes[3]));
            groupCount += 2;
        } else {
            if (groupText.length > 4 || groupCount >= 8) {
                return false;
            }
            uint16_t value = 0;
            for (size_t index = 0; index < groupText.length; ++index) {
                int digit = ParseHexDigit(groupText.data[index]);
                if (digit < 0) {
                    return false;
                }
                value = static_cast<uint16_t>((value << 4) | static_cast<uint16_t>(digit));
            }
            groups[groupCount] = value;
            ++groupCount;
        }

        if (position < sideText.length) {
            ++position;
            if (position == sideText.length) {
                return false;
            }
        }
    }

    return true;
}

// 解析 IPv6 文本（含可选 %zone）
bool ParseIpv6(Base::TextView text, IpAddress& address)
{
    Base::TextView addressPart = text;
    Base::TextView zonePart{nullptr, 0};

    size_t percentPosition = 0;
    if (text.Find(Base::TextView{"%", 1}, percentPosition)) {
        addressPart = text.Slice(0, percentPosition);
        zonePart = text.Slice(percentPosition + 1, text.length - percentPosition - 1);
        if (!IsValidZone(zonePart)) {
            return false;
        }
    }

    if (addressPart.length < 2) {
        return false;
    }

    size_t doubleColonPosition = 0;
    bool hasDoubleColon = addressPart.Find(Base::TextView{"::", 2}, doubleColonPosition);

    uint16_t groups[8] = {0, 0, 0, 0, 0, 0, 0, 0};

    if (hasDoubleColon) {
        Base::TextView leftPart = addressPart.Slice(0, doubleColonPosition);
        Base::TextView rightPart = addressPart.Slice(
            doubleColonPosition + 2, addressPart.length - doubleColonPosition - 2);

        size_t extraDoubleColon = 0;
        if (rightPart.Find(Base::TextView{"::", 2}, extraDoubleColon)) {
            return false;
        }
        if (leftPart.length > 0 && leftPart.data[leftPart.length - 1] == ':') {
            return false;
        }
        if (rightPart.length > 0 && rightPart.data[0] == ':') {
            return false;
        }

        uint16_t leftGroups[8] = {0, 0, 0, 0, 0, 0, 0, 0};
        size_t leftCount = 0;
        if (!ParseIpv6Side(leftPart, false, leftGroups, leftCount)) {
            return false;
        }

        uint16_t rightGroups[8] = {0, 0, 0, 0, 0, 0, 0, 0};
        size_t rightCount = 0;
        if (!ParseIpv6Side(rightPart, true, rightGroups, rightCount)) {
            return false;
        }

        if (leftCount + rightCount >= 8) {
            return false;
        }

        for (size_t index = 0; index < leftCount; ++index) {
            groups[index] = leftGroups[index];
        }
        size_t rightStart = 8 - rightCount;
        for (size_t index = 0; index < rightCount; ++index) {
            groups[rightStart + index] = rightGroups[index];
        }
    } else {
        size_t totalCount = 0;
        if (!ParseIpv6Side(addressPart, true, groups, totalCount)) {
            return false;
        }
        if (totalCount != 8) {
            return false;
        }
    }

    address.isV6 = true;
    for (size_t index = 0; index < 8; ++index) {
        address.bytes[index * 2] = static_cast<uint8_t>((groups[index] >> 8) & 0xFF);
        address.bytes[index * 2 + 1] = static_cast<uint8_t>(groups[index] & 0xFF);
    }
    address.zone = zonePart;
    return true;
}

// 判断 4 字节 IPv4 地址是否是内网、链路本地或本机地址
bool IsLocalIpv4Bytes(const uint8_t bytes[4])
{
    if (bytes[0] == 10) {
        return true;
    }
    if (bytes[0] == 172 && bytes[1] >= 16 && bytes[1] <= 31) {
        return true;
    }
    if (bytes[0] == 192 && bytes[1] == 168) {
        return true;
    }
    if (bytes[0] == 169 && bytes[1] == 254) {
        return true;
    }
    if (bytes[0] == 127) {
        return true;
    }
    return false;
}

// 追加小写十六进制 16 位组（无前导零）
Base::Status AppendHexGroup(uint16_t value, Base::TextBuffer& buffer)
{
    const char hexDigits[] = "0123456789abcdef";
    char output[4];
    size_t length = 0;

    if (value == 0) {
        output[0] = '0';
        length = 1;
    } else {
        bool started = false;
        for (int shift = 12; shift >= 0; shift -= 4) {
            uint8_t nibble = static_cast<uint8_t>((value >> shift) & 0xF);
            if (nibble != 0 || started) {
                output[length] = hexDigits[nibble];
                ++length;
                started = true;
            }
        }
    }

    return buffer.Append(Base::TextView{output, length});
}

}

bool ParseIp(Base::TextView text, IpAddress& address)
{
    if (text.length == 0 || text.data == nullptr) {
        return false;
    }

    size_t colonPosition = 0;
    if (text.Find(Base::TextView{":", 1}, colonPosition)) {
        return ParseIpv6(text, address);
    }

    uint8_t ipv4Bytes[4] = {0, 0, 0, 0};
    if (!ParseIpv4Bytes(text, ipv4Bytes)) {
        return false;
    }

    address.isV6 = false;
    for (size_t index = 0; index < 4; ++index) {
        address.bytes[index] = ipv4Bytes[index];
    }
    for (size_t index = 4; index < 16; ++index) {
        address.bytes[index] = 0;
    }
    address.zone = Base::TextView{nullptr, 0};
    return true;
}

bool IsLocalIp(const IpAddress& address)
{
    if (!address.isV6) {
        return IsLocalIpv4Bytes(address.bytes);
    }

    bool firstFourteenZero = true;
    for (size_t index = 0; index < 14; ++index) {
        if (address.bytes[index] != 0) {
            firstFourteenZero = false;
            break;
        }
    }

    if (firstFourteenZero && address.bytes[14] == 0 && address.bytes[15] == 1) {
        return true;
    }

    if ((address.bytes[0] & 0xFE) == 0xFC) {
        return true;
    }

    if (address.bytes[0] == 0xFE && (address.bytes[1] & 0xC0) == 0x80) {
        return true;
    }

    bool firstTenZero = true;
    for (size_t index = 0; index < 10; ++index) {
        if (address.bytes[index] != 0) {
            firstTenZero = false;
            break;
        }
    }
    if (firstTenZero && address.bytes[10] == 0xFF && address.bytes[11] == 0xFF) {
        return IsLocalIpv4Bytes(&address.bytes[12]);
    }

    return false;
}

Base::Status AppendIp(const IpAddress& address, Base::TextBuffer& buffer)
{
    if (!address.isV6) {
        for (size_t index = 0; index < 4; ++index) {
            if (index > 0) {
                Base::Status dotStatus = buffer.Append(Base::TextView{".", 1});
                if (!dotStatus.IsOk()) {
                    return dotStatus;
                }
            }
            Base::Status partStatus = buffer.AppendUint64(address.bytes[index]);
            if (!partStatus.IsOk()) {
                return partStatus;
            }
        }
        return Base::Status::Ok();
    }

    uint16_t groups[8];
    for (size_t index = 0; index < 8; ++index) {
        groups[index] = static_cast<uint16_t>((static_cast<uint16_t>(address.bytes[index * 2]) << 8) |
                                              static_cast<uint16_t>(address.bytes[index * 2 + 1]));
    }

    size_t bestStart = 0;
    size_t bestLength = 0;
    size_t currentStart = 0;
    size_t currentLength = 0;

    for (size_t index = 0; index < 8; ++index) {
        if (groups[index] == 0) {
            if (currentLength == 0) {
                currentStart = index;
            }
            ++currentLength;
            if (currentLength > bestLength) {
                bestStart = currentStart;
                bestLength = currentLength;
            }
        } else {
            currentLength = 0;
        }
    }

    if (bestLength < 2) {
        bestLength = 0;
    }

    for (size_t index = 0; index < 8; ++index) {
        if (bestLength > 0 && index == bestStart) {
            Base::Status compressStatus = buffer.Append(Base::TextView{"::", 2});
            if (!compressStatus.IsOk()) {
                return compressStatus;
            }
            index += bestLength - 1;
            continue;
        }

        if (index > 0 && !(bestLength > 0 && index == bestStart + bestLength)) {
            Base::Status colonStatus = buffer.Append(Base::TextView{":", 1});
            if (!colonStatus.IsOk()) {
                return colonStatus;
            }
        }

        Base::Status groupStatus = AppendHexGroup(groups[index], buffer);
        if (!groupStatus.IsOk()) {
            return groupStatus;
        }
    }

    if (address.zone.length > 0) {
        Base::Status percentStatus = buffer.Append(Base::TextView{"%", 1});
        if (!percentStatus.IsOk()) {
            return percentStatus;
        }
        Base::Status zoneStatus = buffer.Append(address.zone);
        if (!zoneStatus.IsOk()) {
            return zoneStatus;
        }
    }

    return Base::Status::Ok();
}

}
