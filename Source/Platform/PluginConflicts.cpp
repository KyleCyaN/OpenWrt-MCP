// 插件冲突检测：识别 DNS 重定向规则、多进程共享端口，以及代理插件日志脱敏。
// SPDX-License-Identifier: GPL-3.0-only

#include "Platform/PluginConflicts.h"

#include "Base/TextBuffer.h"
#include "Policy/Redactor.h"

#include <arpa/inet.h>
#include <string.h>

namespace Platform {

namespace {

// 结果数量上限
const size_t MAX_DNS_REDIRECTS = 256;
const size_t MAX_SHARED_PORTS = 128;

// 代理日志最大行长（与工具限制一致）
const size_t MAX_LOG_LINE_BYTES = 4096;

// 敏感词列表（忽略大小写）
const char* const PROXY_SENSITIVE_KEYWORDS[] = {
    "://",
    "-->",
    " using ",
    "node",
    "\xE8\x8A\x82\xE7\x82\xB9", // 节点
    "server",
    "\xE6\x9C\x8D\xE5\x8A\xA1\xE5\x99\xA8", // 服务器
    "subscri",
    "\xE8\xAE\xA2\xE9\x98\x85", // 订阅
    "password",
    "uuid",
    "sni",
};
const size_t PROXY_SENSITIVE_KEYWORD_COUNT = sizeof(PROXY_SENSITIVE_KEYWORDS) / sizeof(PROXY_SENSITIVE_KEYWORDS[0]);

// 不当作域名遮蔽的常见后缀（小写）
const char* const SAFE_SUFFIXES[] = {
    "log", "yaml", "yml", "json", "conf", "sh", "lua", "db", "mmdb",
    "dat", "txt", "list", "lock", "gz", "pid", "sock", "lan", "local", "so"
};
const size_t SAFE_SUFFIX_COUNT = sizeof(SAFE_SUFFIXES) / sizeof(SAFE_SUFFIXES[0]);

// 字符分类
bool IsSpaceChar(char ch)
{
    return ch == ' ' || ch == '\t' || ch == '\r' || ch == '\n';
}

bool IsAsciiAlpha(char ch)
{
    return (ch >= 'a' && ch <= 'z') || (ch >= 'A' && ch <= 'Z');
}

bool IsAsciiDigit(char ch)
{
    return ch >= '0' && ch <= '9';
}

// 忽略大小写查找子串
bool ContainsIgnoreCase(Base::TextView haystack, Base::TextView needle)
{
    if (needle.length == 0) {
        return true;
    }
    if (needle.length > haystack.length) {
        return false;
    }
    const size_t limit = haystack.length - needle.length;
    for (size_t offset = 0; offset <= limit; ++offset) {
        if (haystack.Slice(offset, needle.length).EqualsIgnoreCase(needle)) {
            return true;
        }
    }
    return false;
}

// 按空白取下一个词
bool NextWhitespaceToken(Base::TextView text, size_t& cursor, Base::TextView& token)
{
    while (cursor < text.length && IsSpaceChar(text.data[cursor])) {
        ++cursor;
    }
    if (cursor >= text.length) {
        return false;
    }
    const size_t start = cursor;
    while (cursor < text.length && !IsSpaceChar(text.data[cursor])) {
        ++cursor;
    }
    token = text.Slice(start, cursor - start);
    return true;
}

// 解析 1..65535 的端口号（0 也允许，由调用者决定）
bool ParsePortNumber(Base::TextView text, uint16_t& port)
{
    if (text.length == 0) {
        return false;
    }
    uint64_t parsed = 0;
    if (!text.ParseUint64(parsed) || parsed > 65535) {
        return false;
    }
    port = static_cast<uint16_t>(parsed);
    return true;
}

// 检查词是否是 "53" 或 "domain"
bool IsDnsPortToken(Base::TextView token)
{
    return token.Equals(Base::TextView::FromCString("53")) ||
           token.Equals(Base::TextView::FromCString("domain"));
}

// 从形如 ":5353" 或 "192.168.1.2:5335" 的词中提取末尾 ":数字"
bool ExtractTrailingColonPort(Base::TextView token, uint16_t& port)
{
    size_t colonCount = 0;
    size_t colonPos = token.length;
    for (size_t index = token.length; index > 0; --index) {
        if (token.data[index - 1] == ':') {
            ++colonCount;
            if (colonPos == token.length) {
                colonPos = index - 1;
            }
        }
    }
    if (colonCount >= 2 && token.length > 0 && token.data[0] != '[') {
        return false;
    }
    if (colonPos == token.length || colonPos + 1 >= token.length) {
        return false;
    }
    const Base::TextView portPart = token.Slice(colonPos + 1, token.length - colonPos - 1);
    return ParsePortNumber(portPart, port);
}

// 检查 nft 规则是否把 dport 53 重定向，并提取目标端口
bool MatchNftDnsRedirect(Base::TextView ruleText, uint16_t& targetPort)
{
    targetPort = 0;
    size_t cursor = 0;
    Base::TextView token = Base::TextView::FromCString("");
    bool hasDport53 = false;
    bool hasAction = false;
    size_t actionEndCursor = 0;

    while (NextWhitespaceToken(ruleText, cursor, token)) {
        if (token.Equals(Base::TextView::FromCString("dport"))) {
            Base::TextView nextToken = Base::TextView::FromCString("");
            if (NextWhitespaceToken(ruleText, cursor, nextToken)) {
                if (IsDnsPortToken(nextToken)) {
                    hasDport53 = true;
                } else if (nextToken.Equals(Base::TextView::FromCString("{"))) {
                    Base::TextView item = Base::TextView::FromCString("");
                    while (NextWhitespaceToken(ruleText, cursor, item)) {
                        if (item.Equals(Base::TextView::FromCString("}"))) {
                            break;
                        }
                        Base::TextView trimmed = item;
                        if (trimmed.length > 0 && trimmed.data[trimmed.length - 1] == ',') {
                            trimmed = trimmed.Slice(0, trimmed.length - 1);
                        }
                        if (IsDnsPortToken(trimmed)) {
                            hasDport53 = true;
                        }
                    }
                }
            }
        } else if (token.Equals(Base::TextView::FromCString("redirect")) ||
                   token.Equals(Base::TextView::FromCString("dnat")) ||
                   token.Equals(Base::TextView::FromCString("tproxy"))) {
            if (!hasAction) {
                hasAction = true;
                actionEndCursor = cursor;
            }
        }
    }

    if (!hasDport53 || !hasAction) {
        return false;
    }

    size_t portCursor = actionEndCursor;
    while (NextWhitespaceToken(ruleText, portCursor, token)) {
        uint16_t parsedPort = 0;
        if (ExtractTrailingColonPort(token, parsedPort)) {
            targetPort = parsedPort;
            break;
        }
    }
    return true;
}

// 检查逗号分隔的端口列表中是否包含 "53"
bool ContainsPort53InList(Base::TextView listText)
{
    size_t start = 0;
    for (size_t index = 0; index <= listText.length; ++index) {
        if (index == listText.length || listText.data[index] == ',') {
            const Base::TextView item = listText.Slice(start, index - start);
            if (item.Equals(Base::TextView::FromCString("53"))) {
                return true;
            }
            start = index + 1;
        }
    }
    return false;
}

// 从 --to-destination 提取目标端口（IPv6 只有在 ']' 后有 ':' 时才算端口）
bool ExtractDnatDestinationPort(Base::TextView dest, uint16_t& port)
{
    if (dest.length == 0) {
        return false;
    }
    size_t searchStart = 0;
    if (dest.data[0] == '[') {
        size_t closeBracket = 0;
        if (!dest.Find(Base::TextView::FromCString("]"), closeBracket)) {
            return false;
        }
        searchStart = closeBracket + 1;
    } else {
        size_t colonCount = 0;
        for (size_t index = 0; index < dest.length; ++index) {
            if (dest.data[index] == ':') {
                ++colonCount;
            }
        }
        if (colonCount >= 2) {
            return false;
        }
    }
    size_t lastColon = dest.length;
    for (size_t index = dest.length; index > searchStart; --index) {
        if (dest.data[index - 1] == ':') {
            lastColon = index - 1;
            break;
        }
    }
    if (lastColon == dest.length || lastColon + 1 >= dest.length) {
        return false;
    }
    return ParsePortNumber(dest.Slice(lastColon + 1, dest.length - lastColon - 1), port);
}

// 检查 iptables / ip6tables 规则是否把 dport 53 重定向，并提取目标端口
bool MatchIptablesDnsRedirect(Base::TextView ruleText, uint16_t& targetPort)
{
    targetPort = 0;
    size_t cursor = 0;
    Base::TextView token = Base::TextView::FromCString("");
    bool hasDport53 = false;
    Base::TextView action = Base::TextView::FromCString("");
    Base::TextView toPorts = Base::TextView::FromCString("");
    Base::TextView onPort = Base::TextView::FromCString("");
    Base::TextView toDest = Base::TextView::FromCString("");

    while (NextWhitespaceToken(ruleText, cursor, token)) {
        if (token.Equals(Base::TextView::FromCString("--dport"))) {
            Base::TextView nextToken = Base::TextView::FromCString("");
            if (NextWhitespaceToken(ruleText, cursor, nextToken) &&
                nextToken.Equals(Base::TextView::FromCString("53"))) {
                hasDport53 = true;
            }
        } else if (token.Equals(Base::TextView::FromCString("--dports"))) {
            Base::TextView nextToken = Base::TextView::FromCString("");
            if (NextWhitespaceToken(ruleText, cursor, nextToken) &&
                ContainsPort53InList(nextToken)) {
                hasDport53 = true;
            }
        } else if (token.Equals(Base::TextView::FromCString("-j"))) {
            Base::TextView nextToken = Base::TextView::FromCString("");
            if (NextWhitespaceToken(ruleText, cursor, nextToken)) {
                action = nextToken;
            }
        } else if (token.Equals(Base::TextView::FromCString("--to-ports"))) {
            (void)NextWhitespaceToken(ruleText, cursor, toPorts);
        } else if (token.Equals(Base::TextView::FromCString("--on-port"))) {
            (void)NextWhitespaceToken(ruleText, cursor, onPort);
        } else if (token.Equals(Base::TextView::FromCString("--to-destination"))) {
            (void)NextWhitespaceToken(ruleText, cursor, toDest);
        }
    }

    if (!hasDport53) {
        return false;
    }

    if (action.Equals(Base::TextView::FromCString("REDIRECT"))) {
        uint16_t parsed = 0;
        if (ParsePortNumber(toPorts, parsed)) {
            targetPort = parsed;
        }
        return true;
    }
    if (action.Equals(Base::TextView::FromCString("TPROXY"))) {
        uint16_t parsed = 0;
        if (ParsePortNumber(onPort, parsed)) {
            targetPort = parsed;
        }
        return true;
    }
    if (action.Equals(Base::TextView::FromCString("DNAT"))) {
        uint16_t parsed = 0;
        if (ExtractDnatDestinationPort(toDest, parsed)) {
            targetPort = parsed;
        }
        return true;
    }
    return false;
}

// 规范化协议名：tcp/tcp6 -> 1，udp/udp6 -> 2，其他 -> 0
int NormalizeProtocol(const char* protocol)
{
    if (protocol == nullptr) {
        return 0;
    }
    const Base::TextView view = Base::TextView::FromCString(protocol);
    if (view.Equals(Base::TextView::FromCString("tcp")) ||
        view.Equals(Base::TextView::FromCString("tcp6"))) {
        return 1;
    }
    if (view.Equals(Base::TextView::FromCString("udp")) ||
        view.Equals(Base::TextView::FromCString("udp6"))) {
        return 2;
    }
    return 0;
}

// 判断地址是否为 IPv4
bool IsIpv4Address(Base::TextView address)
{
    if (address.length == 0 || address.length >= INET_ADDRSTRLEN) {
        return false;
    }
    char buffer[INET_ADDRSTRLEN];
    memcpy(buffer, address.data, address.length);
    buffer[address.length] = '\0';
    struct in_addr addr;
    return inet_pton(AF_INET, buffer, &addr) == 1;
}

// 判断两个地址是否重叠
bool AddressesOverlap(Base::TextView first, Base::TextView second)
{
    if (first.Equals(second)) {
        return true;
    }
    const Base::TextView anyV4 = Base::TextView::FromCString("0.0.0.0");
    const Base::TextView anyV6 = Base::TextView::FromCString("::");
    if (first.Equals(anyV6) || second.Equals(anyV6)) {
        return true;
    }
    if (first.Equals(anyV4) && IsIpv4Address(second)) {
        return true;
    }
    if (second.Equals(anyV4) && IsIpv4Address(first)) {
        return true;
    }
    return false;
}

// 判断是否是分隔符
bool IsMaskDelimiter(char ch)
{
    return IsSpaceChar(ch) || ch == '"' || ch == '\'' ||
           ch == '[' || ch == ']' || ch == '(' || ch == ')' ||
           ch == ',' || ch == '=' || ch == '<' || ch == '>' ||
           ch == '/' || ch == ';' || ch == '|' || ch == '@' ||
           ch == '{' || ch == '}';
}

// 去掉词末尾的 "."
Base::TextView StripTrailingDot(Base::TextView token)
{
    Base::TextView current = token;
    while (current.length > 0 && current.data[current.length - 1] == '.') {
        current = current.Slice(0, current.length - 1);
    }
    return current;
}

// 去掉词末尾的 ":数字"
bool StripTrailingColonPort(Base::TextView token, Base::TextView& stripped)
{
    size_t colonPos = token.length;
    for (size_t index = token.length; index > 0; --index) {
        if (token.data[index - 1] == ':') {
            colonPos = index - 1;
            break;
        }
        if (!IsAsciiDigit(token.data[index - 1])) {
            break;
        }
    }
    if (colonPos < token.length && colonPos + 1 < token.length) {
        uint16_t unusedPort = 0;
        if (ParsePortNumber(token.Slice(colonPos + 1, token.length - colonPos - 1), unusedPort)) {
            stripped = token.Slice(0, colonPos);
            return true;
        }
    }
    return false;
}

// 判断 IPv4 是否为内网/保留地址
bool IsPrivateOrLoopbackIpv4(const struct in_addr& addr)
{
    const uint32_t hostOrder = ntohl(addr.s_addr);
    const uint8_t b0 = static_cast<uint8_t>((hostOrder >> 24) & 0xFFU);
    const uint8_t b1 = static_cast<uint8_t>((hostOrder >> 16) & 0xFFU);
    if (hostOrder == 0) {
        return true; // 0.0.0.0
    }
    if (b0 == 10 || b0 == 127) {
        return true; // 10/8, 127/8
    }
    if (b0 == 172 && b1 >= 16 && b1 <= 31) {
        return true; // 172.16/12
    }
    if (b0 == 192 && b1 == 168) {
        return true; // 192.168/16
    }
    if (b0 == 169 && b1 == 254) {
        return true; // 169.254/16
    }
    return false;
}

// 判断 IPv6 是否为链路本地/ULA/回环/未指定
bool IsPrivateOrLoopbackIpv6(Base::TextView text, const struct in6_addr& addr)
{
    if (text.Equals(Base::TextView::FromCString("::")) ||
        text.Equals(Base::TextView::FromCString("::1"))) {
        return true;
    }
    const uint8_t b0 = addr.s6_addr[0];
    const uint8_t b1 = addr.s6_addr[1];
    if (b0 == 0xFE && (b1 & 0xC0U) == 0x80U) {
        return true; // fe80::/10
    }
    if (b0 == 0xFC || b0 == 0xFD) {
        return true; // fc00::/7
    }
    return false;
}

// 判断是否是需要遮蔽的域名
bool IsPublicDomainToken(Base::TextView token)
{
    if (token.length < 3) {
        return false;
    }
    size_t lastDot = token.length;
    for (size_t index = 0; index < token.length; ++index) {
        const char ch = token.data[index];
        if (ch == '.') {
            lastDot = index;
        } else if (!IsAsciiAlpha(ch) && !IsAsciiDigit(ch) && ch != '-' && ch != '_') {
            return false;
        }
    }
    if (lastDot == token.length || lastDot == 0 || lastDot + 1 >= token.length) {
        return false;
    }
    const Base::TextView tld = token.Slice(lastDot + 1, token.length - lastDot - 1);
    if (tld.length < 2) {
        return false;
    }
    for (size_t index = 0; index < tld.length; ++index) {
        if (!IsAsciiAlpha(tld.data[index])) {
            return false;
        }
    }
    for (size_t index = 0; index < SAFE_SUFFIX_COUNT; ++index) {
        if (tld.EqualsIgnoreCase(Base::TextView::FromCString(SAFE_SUFFIXES[index]))) {
            return false;
        }
    }
    return true;
}

// 判断单个词是否为 IPv4 或 IPv6 地址，如果是则输出是否需要遮蔽
bool TryClassifyIpToken(Base::TextView token, bool& shouldMask)
{
    if (token.length < INET_ADDRSTRLEN) {
        char buf4[INET_ADDRSTRLEN];
        memcpy(buf4, token.data, token.length);
        buf4[token.length] = '\0';
        struct in_addr addr4;
        if (inet_pton(AF_INET, buf4, &addr4) == 1) {
            shouldMask = !IsPrivateOrLoopbackIpv4(addr4);
            return true;
        }
    }

    Base::TextView ip6Part = token;
    size_t percentPos = 0;
    if (ip6Part.Find(Base::TextView::FromCString("%"), percentPos)) {
        ip6Part = ip6Part.Slice(0, percentPos);
    }
    if (ip6Part.length > 0 && ip6Part.length < INET6_ADDRSTRLEN) {
        char buf6[INET6_ADDRSTRLEN];
        memcpy(buf6, ip6Part.data, ip6Part.length);
        buf6[ip6Part.length] = '\0';
        struct in6_addr addr6;
        if (inet_pton(AF_INET6, buf6, &addr6) == 1) {
            shouldMask = !IsPrivateOrLoopbackIpv6(ip6Part, addr6);
            return true;
        }
    }
    return false;
}

// 判断单个词是否需要被替换成 "***"
bool ShouldMaskToken(Base::TextView rawToken)
{
    const Base::TextView noDot = StripTrailingDot(rawToken);
    if (noDot.length == 0) {
        return false;
    }

    bool shouldMaskIp = false;
    if (TryClassifyIpToken(noDot, shouldMaskIp)) {
        return shouldMaskIp;
    }

    Base::TextView candidate = noDot;
    Base::TextView withoutPort = Base::TextView::FromCString("");
    if (StripTrailingColonPort(noDot, withoutPort)) {
        if (TryClassifyIpToken(withoutPort, shouldMaskIp)) {
            return shouldMaskIp;
        }
        candidate = withoutPort;
    }

    return IsPublicDomainToken(candidate);
}

} // namespace

Base::Status FindDnsRedirects(const FirewallRuleset& ruleset, Base::Array<DnsRedirect>& redirects)
{
    for (size_t index = 0; index < ruleset.rules.Count(); ++index) {
        if (redirects.Count() >= MAX_DNS_REDIRECTS) {
            break;
        }
        const FirewallRule& rule = ruleset.rules.At(index);
        if (rule.backend == nullptr) {
            continue;
        }
        const Base::TextView backend = Base::TextView::FromCString(rule.backend);
        uint16_t targetPort = 0;
        bool matched = false;
        if (backend.Equals(Base::TextView::FromCString("nft"))) {
            matched = MatchNftDnsRedirect(rule.text, targetPort);
        } else if (backend.Equals(Base::TextView::FromCString("iptables")) ||
                   backend.Equals(Base::TextView::FromCString("ip6tables"))) {
            matched = MatchIptablesDnsRedirect(rule.text, targetPort);
        }
        if (matched) {
            const DnsRedirect entry = {&rule, targetPort};
            const Base::Status pushStatus = redirects.Push(entry);
            if (!pushStatus.IsOk()) {
                return pushStatus;
            }
        }
    }
    return Base::Status::Ok();
}

Base::Status FindSharedPorts(const Base::Array<PortOwner>& owners, Base::Array<SharedPort>& sharedPorts)
{
    for (size_t first = 0; first < owners.Count(); ++first) {
        if (sharedPorts.Count() >= MAX_SHARED_PORTS) {
            break;
        }
        const PortOwner& left = owners.At(first);
        if (left.processId <= 0) {
            continue;
        }
        const int leftProto = NormalizeProtocol(left.socket.protocol);
        if (leftProto == 0) {
            continue;
        }
        for (size_t second = first + 1; second < owners.Count(); ++second) {
            const PortOwner& right = owners.At(second);
            if (right.socket.port != left.socket.port) {
                break; // owners 已按端口升序
            }
            if (right.processId <= 0 || right.processId == left.processId) {
                continue;
            }
            if (right.processName.Equals(left.processName)) {
                continue;
            }
            if (NormalizeProtocol(right.socket.protocol) != leftProto) {
                continue;
            }
            if (!AddressesOverlap(left.socket.address, right.socket.address)) {
                continue;
            }
            const SharedPort pair = {first, second};
            const Base::Status pushStatus = sharedPorts.Push(pair);
            if (!pushStatus.IsOk()) {
                return pushStatus;
            }
            if (sharedPorts.Count() >= MAX_SHARED_PORTS) {
                break;
            }
        }
    }
    return Base::Status::Ok();
}

bool MaskProxyLogLine(Base::Arena& arena, Base::TextView line, Base::TextView& result)
{
    for (size_t index = 0; index < PROXY_SENSITIVE_KEYWORD_COUNT; ++index) {
        if (ContainsIgnoreCase(line, Base::TextView::FromCString(PROXY_SENSITIVE_KEYWORDS[index]))) {
            return false;
        }
    }

    Base::TextBuffer buffer(arena, MAX_LOG_LINE_BYTES);
    size_t cursor = 0;
    while (cursor < line.length) {
        if (IsMaskDelimiter(line.data[cursor])) {
            const size_t delimStart = cursor;
            while (cursor < line.length && IsMaskDelimiter(line.data[cursor])) {
                ++cursor;
            }
            if (!buffer.Append(line.Slice(delimStart, cursor - delimStart)).IsOk()) {
                return false;
            }
        } else {
            const size_t wordStart = cursor;
            while (cursor < line.length && !IsMaskDelimiter(line.data[cursor])) {
                ++cursor;
            }
            const Base::TextView word = line.Slice(wordStart, cursor - wordStart);
            if (ShouldMaskToken(word)) {
                if (!buffer.Append(Base::TextView::FromCString("***")).IsOk()) {
                    return false;
                }
            } else {
                if (!buffer.Append(word).IsOk()) {
                    return false;
                }
            }
        }
    }

    Base::TextView redacted = Base::TextView::FromCString("");
    if (!Policy::RedactText(arena, buffer.View(), redacted).IsOk()) {
        return false;
    }
    result = redacted;
    return true;
}

}
