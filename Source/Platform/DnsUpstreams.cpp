// DNS 上游解析实现：支持 dnsmasq server、resolv.conf 与 smartdns 上游格式。
// SPDX-License-Identifier: GPL-3.0-only

#include "Platform/DnsUpstreams.h"

#include <arpa/inet.h>
#include <netinet/in.h>
#include <string.h>
#include <sys/socket.h>

namespace Platform {

namespace {

// 上游列表的最大数量
const size_t MAX_UPSTREAMS = 16;

// 默认 DNS 与加密 DNS 端口
const uint16_t DEFAULT_DNS_PORT = 53;
const uint16_t DEFAULT_DOH_PORT = 443;
const uint16_t DEFAULT_DOT_PORT = 853;

// 地址缓冲区上限（含 IPv6 与接口名）
const size_t ADDRESS_BUFFER_BYTES = 128;

// 上游类型常量
const char* const KIND_UDP = "udp";
const char* const KIND_ENCRYPTED = "encrypted";
const char* const KIND_BLOCKED = "blocked";

// 解析 1 到 65535 的端口号
bool ParsePortNumber(Base::TextView text, uint16_t& port)
{
    if (text.length == 0) {
        return false;
    }
    uint64_t parsed = 0;
    if (!text.ParseUint64(parsed) || parsed == 0 || parsed > 65535) {
        return false;
    }
    port = static_cast<uint16_t>(parsed);
    return true;
}

// 去掉 IPv6 地址末尾的 %接口名，并复制到以 0 结尾的缓冲区
bool CopyAddressWithoutZone(Base::TextView address, char* buffer, size_t bufferBytes, bool& hasZone)
{
    hasZone = false;
    if (address.length == 0 || address.data == nullptr) {
        return false;
    }
    size_t copyLength = address.length;
    size_t percentIndex = 0;
    if (address.Find(Base::TextView::FromCString("%"), percentIndex)) {
        if (percentIndex == 0 || percentIndex + 1 >= address.length) {
            return false;
        }
        hasZone = true;
        copyLength = percentIndex;
    }
    if (copyLength >= bufferBytes) {
        return false;
    }
    memcpy(buffer, address.data, copyLength);
    buffer[copyLength] = '\0';
    return true;
}

// 检查是否为合法的 IPv4 或 IPv6 地址（IPv6 允许带 %接口名）
bool IsValidIpAddress(Base::TextView address)
{
    char buffer[ADDRESS_BUFFER_BYTES];
    bool hasZone = false;
    if (!CopyAddressWithoutZone(address, buffer, sizeof(buffer), hasZone)) {
        return false;
    }
    if (!hasZone) {
        struct in_addr ipv4 {};
        if (inet_pton(AF_INET, buffer, &ipv4) == 1) {
            return true;
        }
    }
    struct in6_addr ipv6 {};
    return inet_pton(AF_INET6, buffer, &ipv6) == 1;
}

// 去掉域名末尾的一个 '.'
Base::TextView StripTrailingDot(Base::TextView domain)
{
    if (domain.length > 0 && domain.data[domain.length - 1] == '.') {
        return domain.Slice(0, domain.length - 1);
    }
    return domain;
}

// 判断域名模式是否匹配目标域名（不分大小写）
bool DomainMatches(Base::TextView pattern, Base::TextView name)
{
    const Base::TextView cleanPattern = StripTrailingDot(pattern);
    const Base::TextView cleanName = StripTrailingDot(name);
    if (cleanPattern.length == 0 || cleanName.length < cleanPattern.length) {
        return false;
    }
    if (cleanName.EqualsIgnoreCase(cleanPattern)) {
        return true;
    }
    if (cleanName.length == cleanPattern.length) {
        return false;
    }
    const size_t prefixLength = cleanName.length - cleanPattern.length;
    if (cleanName.data[prefixLength - 1] != '.') {
        return false;
    }
    const Base::TextView suffix = cleanName.Slice(prefixLength, cleanPattern.length);
    return suffix.EqualsIgnoreCase(cleanPattern);
}

// 判断字符是否为空白
bool IsSpaceChar(char ch)
{
    return ch == ' ' || ch == '\t' || ch == '\r' || ch == '\n';
}

// 统计视图中冒号的数量
size_t CountColons(Base::TextView text)
{
    size_t count = 0;
    for (size_t index = 0; index < text.length; ++index) {
        if (text.data[index] == ':') {
            ++count;
        }
    }
    return count;
}

// 解析加密 DNS URL（https://、tls://、quic://），只提取主机名和端口
bool ParseEncryptedUrl(Base::TextView value, Base::TextView scheme, uint16_t defaultPort, DnsUpstream& upstream)
{
    Base::TextView rest = value.Slice(scheme.length, value.length - scheme.length);
    for (size_t index = 0; index < rest.length; ++index) {
        const char ch = rest.data[index];
        if (ch == '/' || ch == '?' || ch == '#') {
            rest = rest.Slice(0, index);
            break;
        }
    }
    if (rest.length == 0) {
        return false;
    }

    Base::TextView host = Base::TextView::FromCString("");
    uint16_t port = defaultPort;

    if (rest.data[0] == '[') {
        size_t closeIndex = 0;
        if (!rest.Find(Base::TextView::FromCString("]"), closeIndex) || closeIndex <= 1) {
            return false;
        }
        host = rest.Slice(1, closeIndex - 1);
        const Base::TextView afterBracket = rest.Slice(closeIndex + 1, rest.length - closeIndex - 1);
        if (afterBracket.length > 0) {
            if (afterBracket.data[0] != ':') {
                return false;
            }
            if (!ParsePortNumber(afterBracket.Slice(1, afterBracket.length - 1), port)) {
                return false;
            }
        }
    } else {
        size_t colonIndex = 0;
        if (rest.Find(Base::TextView::FromCString(":"), colonIndex)) {
            host = rest.Slice(0, colonIndex);
            if (!ParsePortNumber(rest.Slice(colonIndex + 1, rest.length - colonIndex - 1), port)) {
                return false;
            }
        } else {
            host = rest;
        }
    }

    if (host.length == 0) {
        return false;
    }
    upstream = {KIND_ENCRYPTED, host, port};
    return true;
}

}

bool ParseDnsmasqServer(Base::TextView value, Base::TextView name, DnsUpstream& upstream, size_t& matchLength)
{
    const Base::TextView trimmed = value.Trim();
    if (trimmed.length == 0) {
        return false;
    }

    Base::TextView serverPart = trimmed;
    size_t bestMatchLength = 0;

    if (trimmed.data[0] == '/') {
        size_t lastSlash = 0;
        bool foundSecondSlash = false;
        for (size_t index = 1; index < trimmed.length; ++index) {
            if (trimmed.data[index] == '/') {
                lastSlash = index;
                foundSecondSlash = true;
            }
        }
        if (!foundSecondSlash) {
            return false;
        }

        const Base::TextView domainList = trimmed.Slice(1, lastSlash - 1);
        size_t start = 0;
        while (start < domainList.length) {
            size_t end = start;
            while (end < domainList.length && domainList.data[end] != '/') {
                ++end;
            }
            const Base::TextView segment = domainList.Slice(start, end - start);
            if (segment.length > 0 && DomainMatches(segment, name)) {
                const Base::TextView cleanSegment = StripTrailingDot(segment);
                if (cleanSegment.length > bestMatchLength) {
                    bestMatchLength = cleanSegment.length;
                }
            }
            start = end + 1;
        }

        if (bestMatchLength == 0) {
            return false;
        }

        serverPart = trimmed.Slice(lastSlash + 1, trimmed.length - lastSlash - 1);
        if (serverPart.length == 0) {
            matchLength = bestMatchLength;
            upstream = {KIND_BLOCKED, Base::TextView::FromCString(""), 0};
            return true;
        }
        if (serverPart.Equals(Base::TextView::FromCString("#"))) {
            return false;
        }
    }

    size_t atIndex = 0;
    if (serverPart.Find(Base::TextView::FromCString("@"), atIndex)) {
        if (atIndex == 0 || atIndex + 1 >= serverPart.length) {
            return false;
        }
        serverPart = serverPart.Slice(0, atIndex);
    }

    Base::TextView addressPart = serverPart;
    uint16_t port = DEFAULT_DNS_PORT;
    size_t hashIndex = 0;
    if (serverPart.Find(Base::TextView::FromCString("#"), hashIndex)) {
        addressPart = serverPart.Slice(0, hashIndex);
        const Base::TextView portPart = serverPart.Slice(hashIndex + 1, serverPart.length - hashIndex - 1);
        if (!ParsePortNumber(portPart, port)) {
            return false;
        }
    }

    if (!IsValidIpAddress(addressPart)) {
        return false;
    }

    matchLength = bestMatchLength;
    upstream = {KIND_UDP, addressPart, port};
    return true;
}

Base::Status SelectDnsmasqServers(Base::Arena& arena, const Base::TextView* values, size_t valueCount, Base::TextView name, Base::Array<DnsUpstream>& upstreams)
{
    (void)arena; // upstreams 已绑定到 arena
    if (valueCount > 0 && values == nullptr) {
        return Base::Status::Fail(Base::StatusCode::INVALID_ARGUMENT, "values: null pointer");
    }

    bool hasMatch = false;
    size_t maxMatchLength = 0;
    for (size_t index = 0; index < valueCount; ++index) {
        DnsUpstream candidate {};
        size_t matchLength = 0;
        if (ParseDnsmasqServer(values[index], name, candidate, matchLength)) {
            if (!hasMatch || matchLength > maxMatchLength) {
                hasMatch = true;
                maxMatchLength = matchLength;
            }
        }
    }

    if (!hasMatch) {
        return Base::Status::Ok();
    }

    for (size_t index = 0; index < valueCount; ++index) {
        if (upstreams.Count() >= MAX_UPSTREAMS) {
            break;
        }
        DnsUpstream candidate {};
        size_t matchLength = 0;
        if (ParseDnsmasqServer(values[index], name, candidate, matchLength) && matchLength == maxMatchLength) {
            const Base::Status pushStatus = upstreams.Push(candidate);
            if (!pushStatus.IsOk()) {
                return pushStatus;
            }
        }
    }

    return Base::Status::Ok();
}

Base::Status ParseResolvConf(Base::Arena& arena, Base::TextView text, Base::Array<DnsUpstream>& upstreams)
{
    (void)arena; // upstreams 已绑定到 arena
    size_t lineStart = 0;
    while (lineStart < text.length && upstreams.Count() < MAX_UPSTREAMS) {
        size_t lineEnd = lineStart;
        while (lineEnd < text.length && text.data[lineEnd] != '\n') {
            ++lineEnd;
        }
        const Base::TextView line = text.Slice(lineStart, lineEnd - lineStart).Trim();
        lineStart = lineEnd + 1;

        if (line.length == 0 || line.data[0] == '#' || line.data[0] == ';') {
            continue;
        }

        const Base::TextView keyword = Base::TextView::FromCString("nameserver");
        if (!line.StartsWith(keyword) || line.length <= keyword.length || !IsSpaceChar(line.data[keyword.length])) {
            continue;
        }

        size_t tokenStart = keyword.length;
        while (tokenStart < line.length && IsSpaceChar(line.data[tokenStart])) {
            ++tokenStart;
        }
        size_t tokenEnd = tokenStart;
        while (tokenEnd < line.length && !IsSpaceChar(line.data[tokenEnd]) && line.data[tokenEnd] != '#' && line.data[tokenEnd] != ';') {
            ++tokenEnd;
        }
        const Base::TextView address = line.Slice(tokenStart, tokenEnd - tokenStart);
        if (IsValidIpAddress(address)) {
            const Base::Status pushStatus = upstreams.Push({KIND_UDP, address, DEFAULT_DNS_PORT});
            if (!pushStatus.IsOk()) {
                return pushStatus;
            }
        }
    }
    return Base::Status::Ok();
}

bool ParseSmartdnsServer(Base::TextView value, DnsUpstream& upstream)
{
    const Base::TextView trimmed = value.Trim();
    if (trimmed.length == 0) {
        return false;
    }

    const Base::TextView httpsScheme = Base::TextView::FromCString("https://");
    if (trimmed.StartsWith(httpsScheme)) {
        return ParseEncryptedUrl(trimmed, httpsScheme, DEFAULT_DOH_PORT, upstream);
    }
    const Base::TextView tlsScheme = Base::TextView::FromCString("tls://");
    if (trimmed.StartsWith(tlsScheme)) {
        return ParseEncryptedUrl(trimmed, tlsScheme, DEFAULT_DOT_PORT, upstream);
    }
    const Base::TextView quicScheme = Base::TextView::FromCString("quic://");
    if (trimmed.StartsWith(quicScheme)) {
        return ParseEncryptedUrl(trimmed, quicScheme, DEFAULT_DOT_PORT, upstream);
    }

    Base::TextView addressPart = Base::TextView::FromCString("");
    uint16_t port = DEFAULT_DNS_PORT;

    if (trimmed.data[0] == '[') {
        size_t closeIndex = 0;
        if (!trimmed.Find(Base::TextView::FromCString("]"), closeIndex) || closeIndex <= 1) {
            return false;
        }
        addressPart = trimmed.Slice(1, closeIndex - 1);
        const Base::TextView afterBracket = trimmed.Slice(closeIndex + 1, trimmed.length - closeIndex - 1);
        if (afterBracket.length > 0) {
            if (afterBracket.data[0] != ':') {
                return false;
            }
            if (!ParsePortNumber(afterBracket.Slice(1, afterBracket.length - 1), port)) {
                return false;
            }
        }
    } else {
        const size_t colons = CountColons(trimmed);
        if (colons == 1) {
            size_t colonIndex = 0;
            (void)trimmed.Find(Base::TextView::FromCString(":"), colonIndex);
            addressPart = trimmed.Slice(0, colonIndex);
            if (!ParsePortNumber(trimmed.Slice(colonIndex + 1, trimmed.length - colonIndex - 1), port)) {
                return false;
            }
        } else {
            addressPart = trimmed;
        }
    }

    if (!IsValidIpAddress(addressPart)) {
        return false;
    }

    upstream = {KIND_UDP, addressPart, port};
    return true;
}

bool IsLocalDnsAddress(Base::TextView address)
{
    char buffer[ADDRESS_BUFFER_BYTES];
    bool hasZone = false;
    if (!CopyAddressWithoutZone(address.Trim(), buffer, sizeof(buffer), hasZone)) {
        return false;
    }

    if (!hasZone) {
        struct in_addr ipv4 {};
        if (inet_pton(AF_INET, buffer, &ipv4) == 1) {
            const uint32_t hostOrder = ntohl(ipv4.s_addr);
            return hostOrder == 0 || (hostOrder & 0xFF000000U) == 0x7F000000U;
        }
    }

    struct in6_addr ipv6 {};
    if (inet_pton(AF_INET6, buffer, &ipv6) == 1) {
        bool allZero = true;
        for (size_t index = 0; index < 15; ++index) {
            if (ipv6.s6_addr[index] != 0) {
                allZero = false;
                break;
            }
        }
        if (allZero && (ipv6.s6_addr[15] == 0 || ipv6.s6_addr[15] == 1)) {
            return true;
        }
    }
    return false;
}

}
