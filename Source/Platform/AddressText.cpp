// IP 地址、网络前缀与子网掩码文本校验实现。
// SPDX-License-Identifier: GPL-3.0-only
#include "Platform/AddressText.h"

#include <stddef.h>
#include <stdint.h>

namespace Platform {
namespace {

bool IsDigit(char ch)
{
    return ch >= '0' && ch <= '9';
}

bool IsHexDigit(char ch)
{
    return (ch >= '0' && ch <= '9') || (ch >= 'a' && ch <= 'f') || (ch >= 'A' && ch <= 'F');
}

bool ParseIpv4Octet(Base::TextView text, uint8_t& value)
{
    if (text.data == nullptr || text.length == 0 || text.length > 3) {
        return false;
    }
    if (text.length > 1 && text.data[0] == '0') {
        return false;
    }
    uint32_t acc = 0;
    for (size_t index = 0; index < text.length; ++index) {
        const char ch = text.data[index];
        if (!IsDigit(ch)) {
            return false;
        }
        acc = acc * 10U + static_cast<uint32_t>(ch - '0');
    }
    if (acc > 255U) {
        return false;
    }
    value = static_cast<uint8_t>(acc);
    return true;
}

bool ParseIpv4Bytes(Base::TextView text, uint8_t octets[4])
{
    if (text.data == nullptr || text.length == 0) {
        return false;
    }
    size_t start = 0;
    size_t partIndex = 0;
    for (size_t index = 0; index <= text.length; ++index) {
        if (index == text.length || text.data[index] == '.') {
            if (partIndex >= 4) {
                return false;
            }
            const Base::TextView part = text.Slice(start, index - start);
            if (!ParseIpv4Octet(part, octets[partIndex])) {
                return false;
            }
            ++partIndex;
            start = index + 1;
        }
    }
    return partIndex == 4;
}

bool ParsePrefixLength(Base::TextView text, uint32_t maxPrefix)
{
    if (text.data == nullptr || text.length == 0 || text.length > 3) {
        return false;
    }
    if (text.length > 1 && text.data[0] == '0') {
        return false;
    }
    uint32_t value = 0;
    for (size_t index = 0; index < text.length; ++index) {
        const char ch = text.data[index];
        if (!IsDigit(ch)) {
            return false;
        }
        value = value * 10U + static_cast<uint32_t>(ch - '0');
    }
    return value <= maxPrefix;
}

} // namespace

bool IsIpv4Address(Base::TextView text)
{
    uint8_t octets[4] = {0, 0, 0, 0};
    return ParseIpv4Bytes(text, octets);
}

bool IsIpv6Address(Base::TextView text)
{
    if (text.data == nullptr || text.length < 2) {
        return false;
    }
    for (size_t index = 0; index < text.length; ++index) {
        if (text.data[index] == '%') {
            return false;
        }
    }

    bool hasDoubleColon = false;
    size_t groupCount = 0;
    size_t pos = 0;

    if (text.data[0] == ':') {
        if (text.data[1] != ':') {
            return false;
        }
        hasDoubleColon = true;
        pos = 2;
        if (pos == text.length) {
            return true;
        }
    }

    while (pos < text.length) {
        // 查找下一个 ':' 或结尾
        size_t colonPos = pos;
        bool hasDot = false;
        while (colonPos < text.length && text.data[colonPos] != ':') {
            if (text.data[colonPos] == '.') {
                hasDot = true;
            }
            ++colonPos;
        }

        if (hasDot) {
            // 仅允许在最后一段出现 IPv4 映射地址
            if (colonPos != text.length) {
                return false;
            }
            const Base::TextView ipv4Part = text.Slice(pos, text.length - pos);
            if (!IsIpv4Address(ipv4Part)) {
                return false;
            }
            groupCount += 2;
            break;
        }

        const size_t groupLen = colonPos - pos;
        if (groupLen == 0 || groupLen > 4) {
            return false;
        }
        for (size_t index = pos; index < colonPos; ++index) {
            if (!IsHexDigit(text.data[index])) {
                return false;
            }
        }
        ++groupCount;
        if (groupCount > 8) {
            return false;
        }

        if (colonPos == text.length) {
            break;
        }

        // 处理 ':' 或 '::'
        if (colonPos + 1 < text.length && text.data[colonPos + 1] == ':') {
            if (hasDoubleColon) {
                return false;
            }
            hasDoubleColon = true;
            pos = colonPos + 2;
            if (pos == text.length) {
                break;
            }
        } else {
            pos = colonPos + 1;
            if (pos == text.length) {
                // 不允许以单个 ':' 结尾
                return false;
            }
        }
    }

    if (hasDoubleColon) {
        return groupCount < 8;
    }
    return groupCount == 8;
}

bool IsNetworkPrefix(Base::TextView text)
{
    if (text.data == nullptr || text.length == 0) {
        return false;
    }
    size_t slashPos = 0;
    if (!text.Find(Base::TextView::FromCString("/"), slashPos)) {
        return false;
    }
    const Base::TextView addrPart = text.Slice(0, slashPos);
    const Base::TextView prefixPart = text.Slice(slashPos + 1, text.length - slashPos - 1);
    if (IsIpv4Address(addrPart)) {
        return ParsePrefixLength(prefixPart, 32U);
    }
    if (IsIpv6Address(addrPart)) {
        return ParsePrefixLength(prefixPart, 128U);
    }
    return false;
}

bool IsIpv4Netmask(Base::TextView text)
{
    uint8_t octets[4] = {0, 0, 0, 0};
    if (!ParseIpv4Bytes(text, octets)) {
        return false;
    }
    const uint32_t mask = (static_cast<uint32_t>(octets[0]) << 24) |
                          (static_cast<uint32_t>(octets[1]) << 16) |
                          (static_cast<uint32_t>(octets[2]) << 8) |
                          static_cast<uint32_t>(octets[3]);
    const uint32_t inverted = ~mask;
    return (inverted & (inverted + 1U)) == 0U;
}

}
