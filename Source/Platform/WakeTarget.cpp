// Wake-on-LAN 目标解析与魔术包构造实现。
// SPDX-License-Identifier: GPL-3.0-only
#include "Platform/WakeTarget.h"

#include <string.h>

namespace {

bool ParseHexNibble(char character, unsigned char& value)
{
    if (character >= '0' && character <= '9') {
        value = static_cast<unsigned char>(character - '0');
        return true;
    }
    if (character >= 'a' && character <= 'f') {
        value = static_cast<unsigned char>(10 + (character - 'a'));
        return true;
    }
    if (character >= 'A' && character <= 'F') {
        value = static_cast<unsigned char>(10 + (character - 'A'));
        return true;
    }
    return false;
}

bool IsSpaceOrTab(char character)
{
    return character == ' ' || character == '\t';
}

Base::TextView NextLine(Base::TextView text, size_t& offset)
{
    if (offset >= text.length) {
        return {nullptr, 0};
    }
    const size_t start = offset;
    while (offset < text.length && text.data[offset] != '\n') {
        ++offset;
    }
    size_t lineLength = offset - start;
    if (offset < text.length && text.data[offset] == '\n') {
        ++offset;
    }
    if (lineLength > 0 && text.data[start + lineLength - 1] == '\r') {
        --lineLength;
    }
    return text.Slice(start, lineLength);
}

Base::TextView NextToken(Base::TextView line, size_t& offset)
{
    while (offset < line.length && IsSpaceOrTab(line.data[offset])) {
        ++offset;
    }
    if (offset >= line.length) {
        return {nullptr, 0};
    }
    const size_t start = offset;
    while (offset < line.length && !IsSpaceOrTab(line.data[offset])) {
        ++offset;
    }
    return line.Slice(start, offset - start);
}

}

namespace Platform {

bool ParseWakeAddress(Base::TextView text, unsigned char (&address)[6])
{
    if (text.data == nullptr || text.length != 17) {
        return false;
    }
    const char separator = text.data[2];
    if (separator != ':' && separator != '-') {
        return false;
    }

    unsigned char parsed[6] = {};
    for (size_t byteIndex = 0; byteIndex < 6; ++byteIndex) {
        const size_t charIndex = byteIndex * 3;
        if (byteIndex > 0 && text.data[charIndex - 1] != separator) {
            return false;
        }
        unsigned char high = 0;
        unsigned char low = 0;
        if (!ParseHexNibble(text.data[charIndex], high) ||
            !ParseHexNibble(text.data[charIndex + 1], low)) {
            return false;
        }
        parsed[byteIndex] = static_cast<unsigned char>((high << 4) | low);
    }

    // 拒绝多播与广播地址（最低位为 1）
    if ((parsed[0] & 0x01U) != 0) {
        return false;
    }

    // 拒绝全 0 地址
    bool allZero = true;
    for (size_t byteIndex = 0; byteIndex < 6; ++byteIndex) {
        if (parsed[byteIndex] != 0) {
            allZero = false;
            break;
        }
    }
    if (allZero) {
        return false;
    }

    memcpy(address, parsed, sizeof(parsed));
    return true;
}

void BuildWakePacket(const unsigned char (&address)[6], unsigned char (&packet)[WAKE_PACKET_BYTES])
{
    for (size_t byteIndex = 0; byteIndex < 6; ++byteIndex) {
        packet[byteIndex] = 0xFFU;
    }
    for (size_t repeatIndex = 0; repeatIndex < 16; ++repeatIndex) {
        memcpy(packet + 6 + repeatIndex * 6, address, 6);
    }
}

bool FindEthersAddress(Base::TextView text, Base::TextView host, unsigned char (&address)[6])
{
    if (text.data == nullptr || host.data == nullptr || host.length == 0) {
        return false;
    }

    size_t lineOffset = 0;
    while (lineOffset < text.length) {
        const Base::TextView line = NextLine(text, lineOffset).Trim();
        if (line.length == 0 || line.data[0] == '#') {
            continue;
        }
        size_t tokenOffset = 0;
        const Base::TextView macToken = NextToken(line, tokenOffset);
        const Base::TextView nameToken = NextToken(line, tokenOffset);
        if (macToken.length == 0 || nameToken.length == 0 || nameToken.data[0] == '#') {
            continue;
        }
        if (!nameToken.EqualsIgnoreCase(host)) {
            continue;
        }
        if (ParseWakeAddress(macToken, address)) {
            return true;
        }
    }
    return false;
}

bool FindLeaseAddress(Base::TextView text, Base::TextView host, unsigned char (&address)[6])
{
    if (text.data == nullptr || host.data == nullptr || host.length == 0) {
        return false;
    }

    size_t lineOffset = 0;
    while (lineOffset < text.length) {
        const Base::TextView line = NextLine(text, lineOffset).Trim();
        if (line.length == 0) {
            continue;
        }
        size_t tokenOffset = 0;
        const Base::TextView expiryToken = NextToken(line, tokenOffset);
        const Base::TextView macToken = NextToken(line, tokenOffset);
        const Base::TextView ipToken = NextToken(line, tokenOffset);
        const Base::TextView nameToken = NextToken(line, tokenOffset);
        if (expiryToken.length == 0 || macToken.length == 0 || ipToken.length == 0 || nameToken.length == 0) {
            continue;
        }
        if (nameToken.Equals(Base::TextView::FromCString("*"))) {
            continue;
        }
        if (!nameToken.EqualsIgnoreCase(host)) {
            continue;
        }
        if (ParseWakeAddress(macToken, address)) {
            return true;
        }
    }
    return false;
}

}
