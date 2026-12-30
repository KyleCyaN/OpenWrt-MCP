// 探测目标解析与分类实现：严格解析 IPv4/IPv6 地址并按网段分类。
// SPDX-License-Identifier: GPL-3.0-only
#include "Platform/ProbeTarget.h"

#include <arpa/inet.h>
#include <net/if.h>
#include <stddef.h>
#include <stdio.h>
#include <string.h>

namespace Platform {

namespace {

bool ParseStrictIpv4(Base::TextView text, unsigned char output[4])
{
    if (text.length == 0 || text.length > 15 || text.data == nullptr) {
        return false;
    }
    size_t octetIndex = 0;
    size_t position = 0;
    while (position < text.length) {
        if (octetIndex >= 4) {
            return false;
        }
        size_t digitCount = 0;
        uint32_t value = 0;
        char firstChar = text.data[position];
        while (position < text.length && text.data[position] != '.') {
            char ch = text.data[position];
            if (ch < '0' || ch > '9') {
                return false;
            }
            if (digitCount == 1 && firstChar == '0') {
                return false;
            }
            value = value * 10U + static_cast<uint32_t>(ch - '0');
            if (value > 255U) {
                return false;
            }
            ++digitCount;
            ++position;
        }
        if (digitCount == 0) {
            return false;
        }
        output[octetIndex] = static_cast<unsigned char>(value);
        ++octetIndex;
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
    return octetIndex == 4;
}

AddressScope ClassifyIpv4Bytes(const unsigned char bytes[4])
{
    unsigned char b0 = bytes[0];
    unsigned char b1 = bytes[1];
    if (b0 == 0 || b0 == 127 || (b0 & 0xF0U) == 224U || (b0 & 0xF0U) == 240U) {
        return AddressScope::FORBIDDEN;
    }
    if (b0 == 10 ||
        (b0 == 172 && b1 >= 16 && b1 <= 31) ||
        (b0 == 192 && b1 == 168) ||
        (b0 == 169 && b1 == 254) ||
        (b0 == 100 && b1 >= 64 && b1 <= 127)) {
        return AddressScope::PRIVATE;
    }
    return AddressScope::PUBLIC;
}

bool IsAllZero(const unsigned char* data, size_t count)
{
    for (size_t index = 0; index < count; ++index) {
        if (data[index] != 0) {
            return false;
        }
    }
    return true;
}

uint32_t ParseScopeZone(Base::TextView zone)
{
    if (zone.length == 0 || zone.length >= IF_NAMESIZE || zone.data == nullptr) {
        return 0;
    }
    char zoneBuffer[IF_NAMESIZE];
    memcpy(zoneBuffer, zone.data, zone.length);
    zoneBuffer[zone.length] = '\0';
    unsigned int interfaceIndex = if_nametoindex(zoneBuffer);
    if (interfaceIndex != 0) {
        return static_cast<uint32_t>(interfaceIndex);
    }
    uint64_t numericScope = 0;
    if (zone.ParseUint64(numericScope) && numericScope <= UINT32_MAX) {
        return static_cast<uint32_t>(numericScope);
    }
    return 0;
}

}

bool ParseProbeAddress(Base::TextView text, ProbeAddress& address)
{
    if (text.length == 0 || text.data == nullptr) {
        return false;
    }
    unsigned char ipv4Bytes[4];
    if (ParseStrictIpv4(text, ipv4Bytes)) {
        address.family = 4;
        memset(address.bytes, 0, sizeof(address.bytes));
        memcpy(address.bytes, ipv4Bytes, 4);
        address.scopeId = 0;
        return true;
    }

    size_t percentPos = 0;
    Base::TextView ipPart = text;
    uint32_t scopeId = 0;
    if (text.Find(Base::TextView::FromCString("%"), percentPos)) {
        ipPart = text.Slice(0, percentPos);
        Base::TextView zonePart = text.Slice(percentPos + 1, text.length - percentPos - 1);
        if (zonePart.length == 0) {
            return false;
        }
        scopeId = ParseScopeZone(zonePart);
    }

    if (ipPart.length == 0 || ipPart.length >= INET6_ADDRSTRLEN) {
        return false;
    }
    char ipBuffer[INET6_ADDRSTRLEN];
    memcpy(ipBuffer, ipPart.data, ipPart.length);
    ipBuffer[ipPart.length] = '\0';
    unsigned char ipv6Bytes[16];
    if (inet_pton(AF_INET6, ipBuffer, ipv6Bytes) != 1) {
        return false;
    }
    address.family = 6;
    memcpy(address.bytes, ipv6Bytes, 16);
    address.scopeId = scopeId;
    return true;
}

AddressScope ClassifyAddress(const ProbeAddress& address)
{
    if (address.family == 4) {
        return ClassifyIpv4Bytes(address.bytes);
    }
    if (address.family != 6) {
        return AddressScope::FORBIDDEN;
    }

    // ::ffff:a.b.c.d
    if (IsAllZero(address.bytes, 10) && address.bytes[10] == 0xFF && address.bytes[11] == 0xFF) {
        return ClassifyIpv4Bytes(address.bytes + 12);
    }

    // 64:ff9b::/96
    if (address.bytes[0] == 0x00 && address.bytes[1] == 0x64 &&
        address.bytes[2] == 0xFF && address.bytes[3] == 0x9B &&
        IsAllZero(address.bytes + 4, 8)) {
        AddressScope embedded = ClassifyIpv4Bytes(address.bytes + 12);
        return embedded == AddressScope::PUBLIC ? AddressScope::PUBLIC : embedded;
    }

    // 2002::/16
    if (address.bytes[0] == 0x20 && address.bytes[1] == 0x02) {
        AddressScope embedded = ClassifyIpv4Bytes(address.bytes + 2);
        return embedded == AddressScope::PUBLIC ? AddressScope::PUBLIC : embedded;
    }

    // :: and ::1
    if (IsAllZero(address.bytes, 15) && (address.bytes[15] == 0 || address.bytes[15] == 1)) {
        return AddressScope::FORBIDDEN;
    }

    // ff00::/8
    if (address.bytes[0] == 0xFF) {
        return AddressScope::FORBIDDEN;
    }

    // fc00::/7
    if ((address.bytes[0] & 0xFEU) == 0xFCU) {
        return AddressScope::PRIVATE;
    }

    // fe80::/10
    if (address.bytes[0] == 0xFE && (address.bytes[1] & 0xC0U) == 0x80U) {
        return AddressScope::PRIVATE;
    }

    return AddressScope::PUBLIC;
}

Base::Status FormatProbeAddress(Base::Arena& arena, const ProbeAddress& address, Base::TextView& text)
{
    char buffer[INET6_ADDRSTRLEN + IF_NAMESIZE + 2];
    if (address.family == 4) {
        if (inet_ntop(AF_INET, address.bytes, buffer, sizeof(buffer)) == nullptr) {
            return Base::Status::Fail(Base::StatusCode::INVALID_ARGUMENT, "invalid IPv4 address");
        }
    } else if (address.family == 6) {
        if (inet_ntop(AF_INET6, address.bytes, buffer, sizeof(buffer)) == nullptr) {
            return Base::Status::Fail(Base::StatusCode::INVALID_ARGUMENT, "invalid IPv6 address");
        }
        if (address.scopeId != 0) {
            size_t baseLen = strlen(buffer);
            char ifName[IF_NAMESIZE];
            if (if_indextoname(address.scopeId, ifName) != nullptr) {
                int written = snprintf(buffer + baseLen, sizeof(buffer) - baseLen, "%%%s", ifName);
                if (written < 0 || static_cast<size_t>(written) >= sizeof(buffer) - baseLen) {
                    return Base::Status::Fail(Base::StatusCode::INTERNAL, "address formatting overflow");
                }
            } else {
                int written = snprintf(buffer + baseLen, sizeof(buffer) - baseLen, "%%%u", address.scopeId);
                if (written < 0 || static_cast<size_t>(written) >= sizeof(buffer) - baseLen) {
                    return Base::Status::Fail(Base::StatusCode::INTERNAL, "address formatting overflow");
                }
            }
        }
    } else {
        return Base::Status::Fail(Base::StatusCode::INVALID_ARGUMENT, "unsupported address family");
    }

    size_t length = strlen(buffer);
    char* copy = static_cast<char*>(arena.Allocate(length + 1, 1));
    if (copy == nullptr) {
        return Base::Status::Fail(Base::StatusCode::UNAVAILABLE, "out of request memory");
    }
    memcpy(copy, buffer, length + 1);
    text = Base::TextView{copy, length};
    return Base::Status::Ok();
}

}
