// 脱敏实现：按顺序尝试规则，把文本里的密码、密钥、令牌和带账号的地址换成遮蔽文本。
// SPDX-License-Identifier: GPL-3.0-only

#include "Policy/Redactor.h"

#include "Base/TextBuffer.h"
#include "Base/TextView.h"

#include <stddef.h>
#include <stdint.h>
#include <string.h>

namespace Policy {

namespace {
// 遮蔽文本
const char* const REDACTED_MARK = "***";

// 名字判断只看最后一段，且超过 128 字节时只看末尾 128 字节
const size_t NAME_WINDOW_BYTES = 128;

// 规则 2 的路径段和查询值长度门槛
const size_t PATH_SEGMENT_LENGTH = 24;
const size_t QUERY_VALUE_LENGTH = 16;

// 地址方案名最长长度、地址最长字节数、私钥块首行的最大扫描长度
const size_t MAX_SCHEME_BYTES = 32;
const size_t MAX_ADDRESS_BYTES = 4096;
const size_t PRIVATE_KEY_LINE_BYTES = 256;

// 规则 3 的令牌长度门槛
const size_t TOKEN_LENGTH = 8;

// 规则 6 的 WireGuard 密钥长度（43 个字符加一个 '='）
const size_t WIREGUARD_KEY_LENGTH = 44;
const size_t WIREGUARD_BODY_LENGTH = 43;

// 输出缓冲的余量：text.length * 3 + 64
const size_t TEXT_BUFFER_EXTRA_BYTES = 64;

// 直接使用的字符文本
const char SPACE_TEXT[] = " ";
const char AT_TEXT[] = "@";
const char QUERY_TEXT[] = "?";
const char EQUALS_TEXT[] = "=";
const char AMPERSAND_TEXT[] = "&";
const char PRIVATE_BEGIN_TEXT[] = "-----BEGIN ";
const char PRIVATE_END_TEXT[] = "-----END ";
const char PRIVATE_KEY_SUFFIX_TEXT[] = "PRIVATE KEY-----";
const char BEARER_TEXT[] = "Bearer ";
const char BASIC_TEXT[] = "Basic ";

// 密码散列前缀
const char* const HASH_PREFIXES[] = { "$1$", "$2a$", "$2b$", "$2y$", "$5$", "$6$", "$y$" };
const size_t HASH_PREFIX_COUNT = sizeof(HASH_PREFIXES) / sizeof(HASH_PREFIXES[0]);

// 满足其中之一就整段遮蔽的地址方案
const char* const FULL_ADDRESS_SCHEMES[] = {
    "ss", "ssr", "vmess", "vless", "trojan", "hysteria", "hysteria2", "hy2", "tuic", "snell", "socks", "socks5",
    "wireguard",
};
const size_t FULL_ADDRESS_SCHEME_COUNT = sizeof(FULL_ADDRESS_SCHEMES) / sizeof(FULL_ADDRESS_SCHEMES[0]);

// 名字否定：等于其中任意一个就不算密码
const char* const PUBLIC_NAME_EQUALS[] = {
    "public_key", "publickey", "peer_public_key", "key_type", "keyid", "key_mgmt", "token_type",
};
const size_t PUBLIC_NAME_EQUALS_COUNT = sizeof(PUBLIC_NAME_EQUALS) / sizeof(PUBLIC_NAME_EQUALS[0]);

// 名字否定：以其中任意一个结尾就不算密码
const char* const PUBLIC_NAME_SUFFIXES[] = { "_file", "_path", "_dir", "_length", "_size" };
const size_t PUBLIC_NAME_SUFFIX_COUNT = sizeof(PUBLIC_NAME_SUFFIXES) / sizeof(PUBLIC_NAME_SUFFIXES[0]);

// 名字肯定：包含其中任意一个就算密码
const char* const SECRET_NAME_PARTS[] = {
    "password", "passwd", "passphrase", "secret", "token", "private_key", "privatekey", "preshared", "psk",
    "apikey", "api_key", "credential", "auth_key", "authkey", "access_key", "accesskey", "wepkey",
    "encryption_key",
};
const size_t SECRET_NAME_PART_COUNT = sizeof(SECRET_NAME_PARTS) / sizeof(SECRET_NAME_PARTS[0]);

// 名字肯定：等于其中任意一个就算密码
const char* const SECRET_NAME_EQUALS[] = {
    "key", "key1", "key2", "key3", "key4", "pass", "pwd", "uuid", "auth", "authorization", "cookie",
    "sae_password", "obfs_param", "protocol_param", "subscribe_url", "subscription_url",
};
const size_t SECRET_NAME_EQUALS_COUNT = sizeof(SECRET_NAME_EQUALS) / sizeof(SECRET_NAME_EQUALS[0]);

// 名字肯定：以其中任意一个结尾就算密码
const char* const SECRET_NAME_SUFFIXES[] = { "_key", "_pass", "_pwd", "_uuid" };
const size_t SECRET_NAME_SUFFIX_COUNT = sizeof(SECRET_NAME_SUFFIXES) / sizeof(SECRET_NAME_SUFFIXES[0]);

// 规则 4 中不需要遮蔽的字面值（忽略大小写）
const char* const INERT_VALUES[] = { "true", "false", "null", "none", "yes", "no", "0", "1" };
const size_t INERT_VALUE_COUNT = sizeof(INERT_VALUES) / sizeof(INERT_VALUES[0]);

// 后面紧跟的值会被遮蔽的短选项
const char* const SHORT_SECRET_OPTIONS[] = { "-p", "-P", "-k", "-w" };
const size_t SHORT_SECRET_OPTION_COUNT = sizeof(SHORT_SECRET_OPTIONS) / sizeof(SHORT_SECRET_OPTIONS[0]);

// ASCII 小写转换
char ToLower(char value)
{
    if (value >= 'A' && value <= 'Z') {
        return static_cast<char>(value - 'A' + 'a');
    }
    return value;
}

// 是否 ASCII 字母
bool IsLetter(char value)
{
    return (value >= 'A' && value <= 'Z') || (value >= 'a' && value <= 'z');
}

// 是否 ASCII 数字
bool IsDigit(char value)
{
    return value >= '0' && value <= '9';
}

// 是否字母或数字
bool IsAlphanumeric(char value)
{
    return IsLetter(value) || IsDigit(value);
}

// 是否空白
bool IsSpace(char value)
{
    return value == ' ' || value == '\t' || value == '\r' || value == '\n';
}

// 是否单词边界：位置为 0，或前一个字节不是字母、数字、下划线、减号、点号
bool IsWordBoundary(Base::TextView text, size_t position)
{
    if (position == 0) {
        return true;
    }
    char previous = text.data[position - 1];
    if (IsAlphanumeric(previous)) {
        return false;
    }
    return previous != '_' && previous != '-' && previous != '.';
}

// 是否引号
bool IsQuote(char value)
{
    return value == '"' || value == '\'';
}

// 文本是否从 position 开始出现 prefix（区分大小写），不超过 limit
bool HasPrefixAt(Base::TextView text, size_t position, const char* prefix, size_t limit)
{
    size_t prefixLength = strlen(prefix);
    if (position >= limit || limit - position < prefixLength) {
        return false;
    }
    return memcmp(text.data + position, prefix, prefixLength) == 0;
}

// 文本是否从 position 开始出现 prefix（忽略大小写），不超过 limit
bool HasPrefixIgnoreCaseAt(Base::TextView text, size_t position, const char* prefix, size_t limit)
{
    size_t prefixLength = strlen(prefix);
    if (position >= limit || limit - position < prefixLength) {
        return false;
    }
    for (size_t index = 0; index < prefixLength; ++index) {
        if (ToLower(text.data[position + index]) != ToLower(prefix[index])) {
            return false;
        }
    }
    return true;
}

// 忽略大小写比较文本与常量字符串
bool EqualsIgnoreCaseText(Base::TextView text, const char* constant)
{
    size_t constantLength = strlen(constant);
    if (text.length != constantLength) {
        return false;
    }
    for (size_t index = 0; index < constantLength; ++index) {
        if (ToLower(text.data[index]) != ToLower(constant[index])) {
            return false;
        }
    }
    return true;
}

// 文本是否以文本常量结尾
bool EndsWithText(Base::TextView text, const char* suffix)
{
    size_t suffixLength = strlen(suffix);
    if (text.length < suffixLength) {
        return false;
    }
    return memcmp(text.data + text.length - suffixLength, suffix, suffixLength) == 0;
}

// 文本是否包含文本常量
bool ContainsText(Base::TextView text, const char* part)
{
    size_t partLength = strlen(part);
    if (partLength == 0 || text.length < partLength) {
        return false;
    }
    for (size_t index = 0; index + partLength <= text.length; ++index) {
        if (memcmp(text.data + index, part, partLength) == 0) {
            return true;
        }
    }
    return false;
}

// 地址里需要遮蔽的部分
struct AddressSecret {
    // 地址里有需要遮蔽的部分
    bool secret;
    // 地址太长，按整段遮蔽处理
    bool isTooLong;
    // 地址的结束位置
    size_t end;
    // 账号分隔的 '@' 位置，没有时为 authorityEnd
    size_t atPosition;
    // authority 范围
    size_t authorityStart;
    size_t authorityEnd;
    // 路径范围
    size_t pathEnd;
    // 是否有 '?'，queryStart 到 queryEnd 是 '?' 之后的查询部分
    bool hasQuery;
    size_t queryStart;
    size_t queryEnd;
    // '#' 之后的范围
    size_t fragmentStart;
};

// 规则 1：私钥块，匹配时 next 指向结束标记所在行的行尾（不含换行）
bool MatchPrivateKeyBlock(Base::TextView text, size_t position, size_t& next)
{
    if (!HasPrefixAt(text, position, PRIVATE_BEGIN_TEXT, text.length)) {
        return false;
    }
    size_t lineEnd = position;
    while (lineEnd < text.length && text.data[lineEnd] != '\n') {
        ++lineEnd;
    }
    // 这一行最多看 256 个字节
    size_t scanLimit = lineEnd - position > PRIVATE_KEY_LINE_BYTES ? position + PRIVATE_KEY_LINE_BYTES : lineEnd;
    size_t suffixLength = strlen(PRIVATE_KEY_SUFFIX_TEXT);
    bool foundSuffix = false;
    for (size_t scan = position; scan + suffixLength <= scanLimit; ++scan) {
        if (memcmp(text.data + scan, PRIVATE_KEY_SUFFIX_TEXT, suffixLength) == 0) {
            foundSuffix = true;
            break;
        }
    }
    if (!foundSuffix) {
        return false;
    }
    // 到对应的 END 行行尾；没有 END 时丢弃后面全部内容
    size_t lineStart = lineEnd;
    while (lineStart < text.length && !HasPrefixAt(text, lineStart, PRIVATE_END_TEXT, text.length)) {
        ++lineStart;
    }
    if (lineStart >= text.length) {
        next = text.length;
        return true;
    }
    size_t endLine = lineStart;
    while (endLine < text.length && text.data[endLine] != '\n') {
        ++endLine;
    }
    next = endLine;
    return true;
}

// 规则 2 的地址方案：以字母开头，后接字母数字和 + - .，最后是 "://"
bool MeasureScheme(Base::TextView text, size_t position, size_t& schemeEnd)
{
    if (position >= text.length || !IsLetter(text.data[position])) {
        return false;
    }
    size_t index = position + 1;
    while (index < text.length && index - position <= MAX_SCHEME_BYTES) {
        char value = text.data[index];
        if (IsAlphanumeric(value) || value == '+' || value == '-' || value == '.') {
            ++index;
            continue;
        }
        break;
    }
    // 方案名太长时不算地址
    if (index - position > MAX_SCHEME_BYTES) {
        return false;
    }
    if (index + 3 > text.length) {
        return false;
    }
    if (text.data[index] != ':' || text.data[index + 1] != '/' || text.data[index + 2] != '/') {
        return false;
    }
    schemeEnd = index;
    return true;
}

// 路径段是否像随机令牌：长度不小于 24，只含字母数字下划线和减号，而且有字母也有数字
bool IsSecretPathSegment(Base::TextView segment)
{
    if (segment.length < PATH_SEGMENT_LENGTH) {
        return false;
    }
    bool hasLetter = false;
    bool hasDigit = false;
    for (size_t index = 0; index < segment.length; ++index) {
        char value = segment.data[index];
        if (IsLetter(value)) {
            hasLetter = true;
        } else if (IsDigit(value)) {
            hasDigit = true;
        } else if (value != '_' && value != '-') {
            return false;
        }
    }
    return hasLetter && hasDigit;
}

// 方案是否需要整段丢弃
bool IsFullRedactScheme(Base::TextView scheme)
{
    for (size_t index = 0; index < FULL_ADDRESS_SCHEME_COUNT; ++index) {
        if (EqualsIgnoreCaseText(scheme, FULL_ADDRESS_SCHEMES[index])) {
            return true;
        }
    }
    return false;
}

// 查询项是否包含需要遮蔽的值：有 '='，值为空时不算
bool IsSecretQueryItem(Base::TextView item)
{
    size_t equals = 0;
    while (equals < item.length && item.data[equals] != '=') {
        ++equals;
    }
    if (equals >= item.length) {
        return false;
    }
    size_t valueLength = item.length - equals - 1;
    if (valueLength == 0) {
        return false;
    }
    if (valueLength >= QUERY_VALUE_LENGTH) {
        return true;
    }
    return IsSecretName(item.Slice(0, equals));
}

// 分析地址，找出需要遮蔽的片段
AddressSecret AnalyzeAddress(Base::TextView text, size_t schemeEnd)
{
    AddressSecret info;
    info.secret = false;
    info.isTooLong = false;
    info.end = schemeEnd + 3;
    // 地址到空白、引号、尖括号、反引号、反斜杠或文本结尾为止
    while (info.end < text.length) {
        char value = text.data[info.end];
        if (IsSpace(value) || IsQuote(value) || value == '<' || value == '>' || value == '`' || value == '\\') {
            break;
        }
        // 地址达到上限时标记为过长，继续找到真正的结尾
        if (info.end - schemeEnd >= MAX_ADDRESS_BYTES) {
            info.isTooLong = true;
        }
        ++info.end;
    }
    info.authorityStart = schemeEnd + 3;
    info.authorityEnd = info.authorityStart;
    while (info.authorityEnd < info.end) {
        char value = text.data[info.authorityEnd];
        if (value == '/' || value == '?' || value == '#') {
            break;
        }
        ++info.authorityEnd;
    }
    info.atPosition = info.authorityEnd;
    size_t scan = info.authorityEnd;
    while (scan > info.authorityStart) {
        --scan;
        if (text.data[scan] == '@') {
            info.atPosition = scan;
            break;
        }
    }
    if (info.atPosition > info.authorityStart && text.data[info.atPosition] == '@') {
        info.secret = true;
    }
    info.pathEnd = info.authorityEnd;
    while (info.pathEnd < info.end && text.data[info.pathEnd] != '?' && text.data[info.pathEnd] != '#') {
        ++info.pathEnd;
    }
    info.hasQuery = info.pathEnd < info.end && text.data[info.pathEnd] == '?';
    if (info.hasQuery) {
        info.queryStart = info.pathEnd + 1;
        info.queryEnd = info.queryStart;
        while (info.queryEnd < info.end && text.data[info.queryEnd] != '#') {
            ++info.queryEnd;
        }
        info.fragmentStart = info.queryEnd;
    } else {
        info.queryStart = info.pathEnd;
        info.queryEnd = info.pathEnd;
        info.fragmentStart = info.pathEnd;
    }
    // 逐个路径段判断
    size_t segmentStart = info.authorityEnd;
    while (segmentStart < info.pathEnd) {
        size_t segmentEnd = segmentStart;
        while (segmentEnd < info.pathEnd && text.data[segmentEnd] != '/') {
            ++segmentEnd;
        }
        if (segmentStart > info.authorityEnd && segmentEnd > segmentStart
            && IsSecretPathSegment(text.Slice(segmentStart, segmentEnd - segmentStart))) {
            info.secret = true;
        }
        segmentStart = segmentEnd + 1;
    }
    // 逐个查询项判断
    size_t itemStart = info.queryStart;
    while (itemStart < info.queryEnd) {
        size_t itemEnd = itemStart;
        while (itemEnd < info.queryEnd && text.data[itemEnd] != '&') {
            ++itemEnd;
        }
        if (IsSecretQueryItem(text.Slice(itemStart, itemEnd - itemStart))) {
            info.secret = true;
        }
        itemStart = itemEnd;
        if (itemEnd < info.queryEnd) {
            ++itemStart;
        }
    }
    return info;
}

// 规则 3：认证头，保留前缀，值换成遮蔽文本
bool MatchAuthHeader(Base::TextView text, size_t position, size_t& valueStart, size_t& valueEnd)
{
    size_t prefixLength = 0;
    if (HasPrefixIgnoreCaseAt(text, position, BEARER_TEXT, text.length)) {
        prefixLength = strlen(BEARER_TEXT);
    } else if (HasPrefixIgnoreCaseAt(text, position, BASIC_TEXT, text.length)) {
        prefixLength = strlen(BASIC_TEXT);
    } else {
        return false;
    }
    size_t tokenStart = position + prefixLength;
    size_t tokenEnd = tokenStart;
    while (tokenEnd < text.length) {
        char value = text.data[tokenEnd];
        if (IsAlphanumeric(value) || value == '.' || value == '_' || value == '~' || value == '+' || value == '/'
            || value == '=' || value == '-') {
            ++tokenEnd;
            continue;
        }
        break;
    }
    if (tokenEnd - tokenStart < TOKEN_LENGTH) {
        return false;
    }
    valueStart = tokenStart;
    valueEnd = tokenEnd;
    return true;
}

// 规则 4 的值是否是没有引号的 true、false、null、none、yes、no、0、1
bool IsInertValue(Base::TextView text, size_t start, size_t end)
{
    if (end <= start) {
        return true;
    }
    if (IsQuote(text.data[start])) {
        return false;
    }
    Base::TextView value = text.Slice(start, end - start);
    for (size_t index = 0; index < INERT_VALUE_COUNT; ++index) {
        size_t constantLength = strlen(INERT_VALUES[index]);
        if (value.length == constantLength && memcmp(value.data, INERT_VALUES[index], constantLength) == 0) {
            return true;
        }
    }
    return false;
}

// 规则 4 的值结束位置：带引号时到同种引号，否则到空白或分隔符
size_t FindValueEnd(Base::TextView text, size_t start)
{
    if (start >= text.length) {
        return start;
    }
    char first = text.data[start];
    if (IsQuote(first)) {
        size_t index = start + 1;
        while (index < text.length && text.data[index] != first) {
            if (text.data[index] == '\\' && index + 1 < text.length) {
                index += 2;
                continue;
            }
            ++index;
        }
        if (index >= text.length) {
            // 没有结束引号时到这一行的末尾
            index = start + 1;
            while (index < text.length && text.data[index] != '\n') {
                ++index;
            }
            return index;
        }
        return index;
    }
    if (first == '[') {
        // 数组：从 '[' 之后开始到对应的 ']' 之前；引号里的 ']' 不算，没有 ']' 时到文本结尾
        char quote = '\0';
        size_t index = start + 1;
        while (index < text.length) {
            char value = text.data[index];
            if (quote != '\0') {
                if (value == quote) {
                    quote = '\0';
                } else if (value == '\\' && index + 1 < text.length) {
                    index += 2;
                    continue;
                }
            } else if (value == ']') {
                break;
            } else if (IsQuote(value)) {
                quote = value;
            }
            ++index;
        }
        return index;
    }
    size_t index = start;
    while (index < text.length) {
        char value = text.data[index];
        if (IsSpace(value) || value == ',' || value == ';' || value == '&' || value == '}' || value == ']'
            || value == ')') {
            break;
        }
        ++index;
    }
    return index;
}

// 规则 4：名字和值；返回需要遮蔽的值范围，next 是值之后的位置
bool MatchNameValue(Base::TextView text, size_t position, size_t& valueStart, size_t& valueEnd, size_t& next)
{
    size_t nameEnd = position;
    while (nameEnd < text.length && nameEnd - position < NAME_WINDOW_BYTES) {
        char value = text.data[nameEnd];
        if (!IsAlphanumeric(value) && value != '_' && value != '.' && value != '-') {
            break;
        }
        ++nameEnd;
    }
    size_t nameLength = nameEnd - position;
    if (nameLength == 0) {
        return false;
    }
    // 名字超过 128 字节时本规则不匹配
    if (nameLength >= NAME_WINDOW_BYTES && nameEnd < text.length) {
        char following = text.data[nameEnd];
        if (IsAlphanumeric(following) || following == '_' || following == '.' || following == '-') {
            return false;
        }
    }
    if (!IsSecretName(text.Slice(position, nameLength))) {
        return false;
    }
    // 名字后面紧跟着引号时，跳过这个引号（标识符前的引号已经作为普通字节输出）
    if (nameEnd < text.length && IsQuote(text.data[nameEnd])) {
        ++nameEnd;
        if (nameEnd - position > NAME_WINDOW_BYTES) {
            return false;
        }
    }
    size_t index = nameEnd;
    while (index < text.length && (text.data[index] == ' ' || text.data[index] == '\t')) {
        ++index;
    }
    bool hasSpace = index > nameEnd;
    bool matched = false;
    size_t valuePosition = 0;
    if (index < text.length && (text.data[index] == '=' || text.data[index] == ':')) {
        // 遇到 '=' 或 ':' 后再跳过空格和制表符
        ++index;
        while (index < text.length && (text.data[index] == ' ' || text.data[index] == '\t')) {
            ++index;
        }
        valuePosition = index;
        matched = true;
    } else if (hasSpace && index < text.length && IsQuote(text.data[index])) {
        // 例如 option password 'x'
        valuePosition = index;
        matched = true;
    } else if (hasSpace && nameLength >= 2 && text.data[position] == '-' && text.data[position + 1] == '-'
        && index < text.length) {
        // 例如 --password x
        valuePosition = index;
        matched = true;
    }
    if (!matched || valuePosition >= text.length) {
        return false;
    }
    // 引号保留在两侧，只替换里面的内容
    size_t end = FindValueEnd(text, valuePosition);
    // 值以 "Bearer " 或 "Basic " 开头时，整个 "Bearer 值" 一起换成遮蔽文本
    if (HasPrefixIgnoreCaseAt(text, valuePosition, BEARER_TEXT, text.length)
        || HasPrefixIgnoreCaseAt(text, valuePosition, BASIC_TEXT, text.length)) {
        size_t tokenStart = valuePosition + strlen(BEARER_TEXT);
        size_t tokenEnd = tokenStart;
        while (tokenEnd < text.length) {
            char value = text.data[tokenEnd];
            if (IsAlphanumeric(value) || value == '.' || value == '_' || value == '~' || value == '+'
                || value == '/' || value == '=' || value == '-') {
                ++tokenEnd;
                continue;
            }
            break;
        }
        if (tokenEnd <= tokenStart) {
            return false;
        }
        valueStart = valuePosition;
        valueEnd = tokenEnd;
        next = tokenEnd;
        return true;
    }
    // 值以 '{' 开头时不匹配，里面的名字以后会逐个判断
    if (text.data[valuePosition] == '{') {
        return false;
    }
    size_t innerStart = valuePosition;
    size_t innerEnd = end;
    bool isArray = text.data[valuePosition] == '[';
    if (IsQuote(text.data[valuePosition]) || isArray) {
        // 引号和方括号保留在两侧，只替换里面的内容
        innerStart = valuePosition + 1;
    }
    if (innerEnd <= innerStart) {
        return false;
    }
    if (!isArray && IsInertValue(text, valuePosition, end)) {
        return false;
    }
    valueStart = innerStart;
    valueEnd = innerEnd;
    // 结束引号、']' 和没有结束标记时的行尾都留给后续字节原样输出
    next = end;
    return true;
}

// 规则 5：密码散列
bool MatchHash(Base::TextView text, size_t position, size_t& next)
{
    bool matched = false;
    for (size_t index = 0; index < HASH_PREFIX_COUNT; ++index) {
        if (HasPrefixAt(text, position, HASH_PREFIXES[index], text.length)) {
            matched = true;
            break;
        }
    }
    if (!matched) {
        return false;
    }
    size_t index = position;
    while (index < text.length) {
        char value = text.data[index];
        if (IsSpace(value) || value == ':' || IsQuote(value)) {
            break;
        }
        ++index;
    }
    next = index;
    return true;
}

// 规则 6：WireGuard 密钥，43 个字符加一个 '='
bool MatchWireguardKey(Base::TextView text, size_t position, size_t& next)
{
    if (position + WIREGUARD_KEY_LENGTH > text.length) {
        return false;
    }
    for (size_t index = 0; index < WIREGUARD_BODY_LENGTH; ++index) {
        char value = text.data[position + index];
        if (!IsAlphanumeric(value) && value != '+' && value != '/') {
            return false;
        }
    }
    if (text.data[position + WIREGUARD_BODY_LENGTH] != '=') {
        return false;
    }
    if (position + WIREGUARD_KEY_LENGTH < text.length) {
        char following = text.data[position + WIREGUARD_KEY_LENGTH];
        if (IsAlphanumeric(following) || following == '+' || following == '/' || following == '=') {
            return false;
        }
    }
    next = position + WIREGUARD_KEY_LENGTH;
    return true;
}

// 参数是不是会被遮蔽后一个值的短选项
bool IsShortSecretOption(Base::TextView argument)
{
    for (size_t index = 0; index < SHORT_SECRET_OPTION_COUNT; ++index) {
        if (argument.length == 2 && argument.data[0] == '-'
            && memcmp(argument.data, SHORT_SECRET_OPTIONS[index], 2) == 0) {
            return true;
        }
    }
    return false;
}

// 参数是否全是数字
bool IsAllDigits(Base::TextView argument)
{
    if (argument.length == 0) {
        return false;
    }
    for (size_t index = 0; index < argument.length; ++index) {
        if (!IsDigit(argument.data[index])) {
            return false;
        }
    }
    return true;
}

// 参数是不是后面要遮蔽一个值的选项
bool IsSecretOption(Base::TextView argument)
{
    if (argument.length == 0 || argument.data[0] != '-') {
        return false;
    }
    for (size_t index = 0; index < argument.length; ++index) {
        if (argument.data[index] == '=') {
            return false;
        }
    }
    return IsSecretName(argument);
}

// 截短命令行结果：总长超过 maxBytes 时去掉末尾，并退到不是 UTF-8 续字节的位置
Base::TextView TruncateCommandLine(Base::TextView text, size_t maxBytes)
{
    if (text.length <= maxBytes) {
        return text;
    }
    size_t length = maxBytes;
    while (length > 0 && (static_cast<unsigned char>(text.data[length]) & 0xc0) == 0x80) {
        --length;
    }
    Base::TextView cut;
    cut.data = text.data;
    cut.length = length;
    return cut;
}

// 把控制字符换成空格，避免命令行里出现不可见控制字符
void WriteControlFree(Base::TextBuffer& buffer, Base::TextView text, bool& appendOk)
{
    appendOk = true;
    size_t start = 0;
    for (size_t index = 0; index <= text.length; ++index) {
        if (index < text.length) {
            unsigned char value = static_cast<unsigned char>(text.data[index]);
            if (value >= 0x20 && value != 0x7f) {
                continue;
            }
        }
        if (index > start) {
            if (!buffer.Append(text.Slice(start, index - start)).IsOk()) {
                appendOk = false;
                return;
            }
        }
        if (index < text.length) {
            if (!buffer.Append(Base::TextView::FromCString(SPACE_TEXT)).IsOk()) {
                appendOk = false;
                return;
            }
        }
        start = index + 1;
    }
}

// 把地址按遮蔽形式写入
Base::Status AppendRedactedAddress(Base::TextBuffer& buffer, Base::TextView text, size_t position,
    size_t schemeEnd, const AddressSecret& info)
{
    Base::Status status = buffer.Append(text.Slice(position, schemeEnd - position + 3));
    if (!status.IsOk()) {
        return status;
    }
    bool hasAccount = info.atPosition > info.authorityStart && text.data[info.atPosition] == '@';
    if (hasAccount) {
        status = buffer.Append(Base::TextView::FromCString(REDACTED_MARK));
        if (!status.IsOk()) {
            return status;
        }
        status = buffer.Append(Base::TextView::FromCString(AT_TEXT));
        if (!status.IsOk()) {
            return status;
        }
    }
    size_t hostStart = hasAccount ? info.atPosition + 1 : info.authorityStart;
    status = buffer.Append(text.Slice(hostStart, info.authorityEnd - hostStart));
    if (!status.IsOk()) {
        return status;
    }
    size_t cursor = info.authorityEnd;
    while (cursor < info.pathEnd) {
        size_t segmentEnd = cursor;
        while (segmentEnd < info.pathEnd && text.data[segmentEnd] != '/') {
            ++segmentEnd;
        }
        bool secretSegment = cursor > info.authorityEnd
            && IsSecretPathSegment(text.Slice(cursor, segmentEnd - cursor));
        if (secretSegment) {
            status = buffer.Append(Base::TextView::FromCString(REDACTED_MARK));
            if (!status.IsOk()) {
                return status;
            }
        } else {
            status = buffer.Append(text.Slice(cursor, segmentEnd - cursor));
            if (!status.IsOk()) {
                return status;
            }
        }
        cursor = segmentEnd;
        if (cursor < info.pathEnd) {
            status = buffer.Append(text.Slice(cursor, 1));
            if (!status.IsOk()) {
                return status;
            }
            ++cursor;
        }
    }
    if (info.hasQuery) {
        status = buffer.Append(Base::TextView::FromCString(QUERY_TEXT));
        if (!status.IsOk()) {
            return status;
        }
        size_t itemStart = info.queryStart;
        bool firstItem = true;
        while (itemStart < info.queryEnd) {
            size_t itemEnd = itemStart;
            while (itemEnd < info.queryEnd && text.data[itemEnd] != '&') {
                ++itemEnd;
            }
            if (!firstItem) {
                status = buffer.Append(Base::TextView::FromCString(AMPERSAND_TEXT));
                if (!status.IsOk()) {
                    return status;
                }
            }
            firstItem = false;
            size_t equals = itemStart;
            while (equals < itemEnd && text.data[equals] != '=') {
                ++equals;
            }
            if (equals >= itemEnd) {
                status = buffer.Append(text.Slice(itemStart, itemEnd - itemStart));
                if (!status.IsOk()) {
                    return status;
                }
            } else {
                status = buffer.Append(text.Slice(itemStart, equals - itemStart));
                if (!status.IsOk()) {
                    return status;
                }
                status = buffer.Append(Base::TextView::FromCString(EQUALS_TEXT));
                if (!status.IsOk()) {
                    return status;
                }
                bool secretValue = IsSecretQueryItem(text.Slice(itemStart, itemEnd - itemStart));
                Base::TextView valueText = secretValue
                    ? Base::TextView::FromCString(REDACTED_MARK)
                    : text.Slice(equals + 1, itemEnd - equals - 1);
                status = buffer.Append(valueText);
                if (!status.IsOk()) {
                    return status;
                }
            }
            itemStart = itemEnd;
            if (itemEnd < info.queryEnd) {
                ++itemStart;
            }
        }
    }
    if (info.end > info.fragmentStart) {
        status = buffer.Append(text.Slice(info.fragmentStart, info.end - info.fragmentStart));
        if (!status.IsOk()) {
            return status;
        }
    }
    return Base::Status::Ok();
}
}

const char* const REDACTED_TEXT = REDACTED_MARK;

bool IsSecretName(Base::TextView name)
{
    if (name.data == nullptr || name.length == 0) {
        return false;
    }
    // 只看最后一个 '.' 之后的部分
    size_t start = 0;
    for (size_t index = 0; index < name.length; ++index) {
        if (name.data[index] == '.') {
            start = index + 1;
        }
    }
    size_t segmentLength = name.length - start;
    // 超过 128 字节时只看最后 128 字节
    if (segmentLength > NAME_WINDOW_BYTES) {
        start = name.length - NAME_WINDOW_BYTES;
        segmentLength = NAME_WINDOW_BYTES;
    }
    // 去掉开头的 '-'，转成小写并把 '-' 换成 '_'
    while (segmentLength > 0 && name.data[start] == '-') {
        ++start;
        --segmentLength;
    }
    char normalized[NAME_WINDOW_BYTES];
    for (size_t index = 0; index < segmentLength; ++index) {
        char value = ToLower(name.data[start + index]);
        if (value == '-') {
            value = '_';
        }
        normalized[index] = value;
    }
    Base::TextView candidate;
    candidate.data = normalized;
    candidate.length = segmentLength;
    for (size_t index = 0; index < PUBLIC_NAME_EQUALS_COUNT; ++index) {
        size_t length = strlen(PUBLIC_NAME_EQUALS[index]);
        if (segmentLength == length && memcmp(normalized, PUBLIC_NAME_EQUALS[index], length) == 0) {
            return false;
        }
    }
    for (size_t index = 0; index < PUBLIC_NAME_SUFFIX_COUNT; ++index) {
        if (EndsWithText(candidate, PUBLIC_NAME_SUFFIXES[index])) {
            return false;
        }
    }
    for (size_t index = 0; index < SECRET_NAME_PART_COUNT; ++index) {
        if (ContainsText(candidate, SECRET_NAME_PARTS[index])) {
            return true;
        }
    }
    for (size_t index = 0; index < SECRET_NAME_EQUALS_COUNT; ++index) {
        size_t length = strlen(SECRET_NAME_EQUALS[index]);
        if (segmentLength == length && memcmp(normalized, SECRET_NAME_EQUALS[index], length) == 0) {
            return true;
        }
    }
    for (size_t index = 0; index < SECRET_NAME_SUFFIX_COUNT; ++index) {
        if (EndsWithText(candidate, SECRET_NAME_SUFFIXES[index])) {
            return true;
        }
    }
    return false;
}

Base::Status RedactText(Base::Arena& arena, Base::TextView text, Base::TextView& result)
{
    result = text;
    if (text.data == nullptr || text.length == 0) {
        return Base::Status::Ok();
    }
    if (text.length > (SIZE_MAX - TEXT_BUFFER_EXTRA_BYTES) / 3) {
        return Base::Status::Fail(Base::StatusCode::TOO_LARGE, "text is too large");
    }
    size_t bufferLimit = text.length * 3 + TEXT_BUFFER_EXTRA_BYTES;
    Base::TextBuffer buffer(arena, bufferLimit);
    bool changed = false;
    size_t position = 0;
    size_t pendingStart = 0;
    while (position < text.length) {
        // 规则 1（私钥块）在每个位置都要尝试，其余规则只在单词边界上尝试
        bool matched = false;
        bool addressMatch = false;
        bool fullRedact = false;
        size_t schemeEnd = 0;
        size_t matchEnd = 0;
        size_t matchValueStart = 0;
        size_t matchValueEnd = 0;
        AddressSecret addressSecret = {};
        if (MatchPrivateKeyBlock(text, position, matchEnd)) {
            matched = true;
            matchValueStart = position;
            matchValueEnd = matchEnd;
        }
        if (!matched && IsWordBoundary(text, position)) {
            // 地址匹配了格式但没有要遮蔽的内容时，继续尝试规则 3 到 6
            bool hasScheme = false;
            if (MeasureScheme(text, position, schemeEnd)) {
                hasScheme = true;
                addressSecret = AnalyzeAddress(text, schemeEnd);
                fullRedact = IsFullRedactScheme(text.Slice(position, schemeEnd - position))
                    || addressSecret.isTooLong;
            }
            if (hasScheme && (addressSecret.secret || fullRedact)) {
                matched = true;
                addressMatch = true;
                matchEnd = addressSecret.end;
            } else if (MatchAuthHeader(text, position, matchValueStart, matchValueEnd)) {
                matched = true;
                matchEnd = matchValueEnd;
            } else if (MatchNameValue(text, position, matchValueStart, matchValueEnd, matchEnd)) {
                matched = true;
            } else if (MatchHash(text, position, matchEnd)) {
                matched = true;
                matchValueStart = position;
                matchValueEnd = matchEnd;
            } else if (MatchWireguardKey(text, position, matchEnd)) {
                matched = true;
                matchValueStart = position;
                matchValueEnd = matchEnd;
            }
        }
        if (!matched) {
            ++position;
            continue;
        }
        if (position > pendingStart) {
            Base::Status pendingStatus = buffer.Append(text.Slice(pendingStart, position - pendingStart));
            if (!pendingStatus.IsOk()) {
                return pendingStatus;
            }
        }
        Base::Status matchStatus = Base::Status::Ok();
        if (addressMatch && fullRedact) {
            matchStatus = buffer.Append(text.Slice(position, schemeEnd - position + 3));
            if (matchStatus.IsOk()) {
                matchStatus = buffer.Append(Base::TextView::FromCString(REDACTED_MARK));
            }
        } else if (addressMatch) {
            matchStatus = AppendRedactedAddress(buffer, text, position, schemeEnd, addressSecret);
        } else {
            // 名字、分隔符和空格原样输出，只把值换成遮蔽文本
            if (matchValueStart > position) {
                matchStatus = buffer.Append(text.Slice(position, matchValueStart - position));
            }
            if (matchStatus.IsOk()) {
                matchStatus = buffer.Append(Base::TextView::FromCString(REDACTED_MARK));
            }
        }
        if (!matchStatus.IsOk()) {
            return matchStatus;
        }
        changed = true;
        position = matchEnd;
        pendingStart = matchEnd;
    }
    if (!changed) {
        result = text;
        return Base::Status::Ok();
    }
    if (text.length > pendingStart) {
        Base::Status tailStatus = buffer.Append(text.Slice(pendingStart, text.length - pendingStart));
        if (!tailStatus.IsOk()) {
            return tailStatus;
        }
    }
    result = buffer.View();
    return Base::Status::Ok();
}

Base::Status RedactNamedValue(Base::Arena& arena, Base::TextView name, Base::TextView value,
    Base::TextView& result)
{
    if (IsSecretName(name) && value.length > 0) {
        result = Base::TextView::FromCString(REDACTED_MARK);
        return Base::Status::Ok();
    }
    return RedactText(arena, value, result);
}

// 判断参数是否包含 "用户名:密码"；第一个 ':' 之后有内容且不是 "//" 时返回 true
bool FindUserPassword(Base::TextView value, size_t& start)
{
    for (size_t index = 0; index < value.length; ++index) {
        if (value.data[index] == ':') {
            if (index + 1 >= value.length) {
                return false;
            }
            if (index + 2 < value.length && value.data[index + 1] == '/' && value.data[index + 2] == '/') {
                return false;
            }
            start = index + 1;
            return true;
        }
    }
    return false;
}

// 是否是单独的账号密码选项
bool IsUserPasswordOption(Base::TextView argument)
{
    return argument.Equals(Base::TextView::FromCString("-u"))
        || argument.Equals(Base::TextView::FromCString("-U"))
        || argument.Equals(Base::TextView::FromCString("--user"))
        || argument.Equals(Base::TextView::FromCString("--proxy-user"));
}

// 判断命令行第一个参数的文件名是否是 "curl"
bool IsCurlProgram(Base::TextView program)
{
    size_t slashIndex = 0;
    bool hasSlash = false;
    for (size_t index = program.length; index > 0; --index) {
        if (program.data[index - 1] == '/') {
            slashIndex = index;
            hasSlash = true;
            break;
        }
    }
    Base::TextView baseName = hasSlash ? program.Slice(slashIndex, program.length - slashIndex) : program;
    return baseName.Equals(Base::TextView::FromCString("curl"));
}

// 检查是否是内联账号密码选项，返回选项前缀长度，不匹配返回 0
size_t InlineUserOptionLength(Base::TextView argument, bool isCurl)
{
    Base::TextView userPrefix = Base::TextView::FromCString("--user=");
    if (argument.StartsWith(userPrefix)) {
        return userPrefix.length;
    }
    Base::TextView proxyUserPrefix = Base::TextView::FromCString("--proxy-user=");
    if (argument.StartsWith(proxyUserPrefix)) {
        return proxyUserPrefix.length;
    }
    Base::TextView shortUserPrefix = Base::TextView::FromCString("-u");
    if (isCurl && argument.StartsWith(shortUserPrefix) && argument.length > 2
        && argument.data[2] != '-' && argument.data[2] != '=') {
        return shortUserPrefix.length;
    }
    return 0;
}

Base::Status RedactCommandLine(Base::Arena& arena, const Base::Array<Base::TextView>& arguments, size_t maxBytes,
    Base::TextView& result)
{
    // 先留出足够空间拼出完整命令行，最后再截短，避免从中间截断多字节字符
    size_t totalBytes = 0;
    size_t count = arguments.Count();
    for (size_t index = 0; index < count; ++index) {
        Base::TextView argument = arguments.At(index);
        if (argument.length > SIZE_MAX - totalBytes) {
            return Base::Status::Fail(Base::StatusCode::TOO_LARGE, "command line is too large");
        }
        totalBytes += argument.length;
        if (index > 0) {
            if (totalBytes == SIZE_MAX) {
                return Base::Status::Fail(Base::StatusCode::TOO_LARGE, "command line is too large");
            }
            totalBytes += 1;
        }
    }
    // 每个参数遮蔽后最多可能比原文多出 count 个 "***"
    if (totalBytes > (SIZE_MAX - TEXT_BUFFER_EXTRA_BYTES) / 3) {
        return Base::Status::Fail(Base::StatusCode::TOO_LARGE, "command line is too large");
    }
    size_t bufferLimit = totalBytes * 3 + TEXT_BUFFER_EXTRA_BYTES;
    if (count > (SIZE_MAX - bufferLimit) / 3) {
        return Base::Status::Fail(Base::StatusCode::TOO_LARGE, "command line is too large");
    }
    bufferLimit += count * 3;
    Base::TextBuffer buffer(arena, bufferLimit);
    bool isCurl = count > 0 && IsCurlProgram(arguments.At(0));
    bool secretNext = false;
    bool userNext = false;
    bool first = true;
    for (size_t index = 0; index < count; ++index) {
        Base::TextView argument = arguments.At(index);
        // 上一个参数是密码选项时，这个参数整个换成遮蔽文本
        bool hideWhole = secretNext;
        bool checkUserPassword = userNext;
        secretNext = false;
        userNext = false;
        size_t inlineOptionLength = 0;
        if (!hideWhole) {
            if (IsShortSecretOption(argument) && index + 1 < count) {
                Base::TextView follower = arguments.At(index + 1);
                if (follower.length > 0 && follower.data[0] != '-' && !IsAllDigits(follower)) {
                    secretNext = true;
                }
            } else if (!checkUserPassword && IsUserPasswordOption(argument)) {
                userNext = true;
            } else if (!checkUserPassword && InlineUserOptionLength(argument, isCurl) > 0) {
                inlineOptionLength = InlineUserOptionLength(argument, isCurl);
            } else if (IsSecretOption(argument)) {
                secretNext = true;
            }
        }
        if (!first) {
            Base::Status spaceStatus = buffer.Append(Base::TextView::FromCString(SPACE_TEXT));
            if (!spaceStatus.IsOk()) {
                result = buffer.View();
                return spaceStatus;
            }
        }
        first = false;
        bool appendOk = false;
        if (hideWhole) {
            WriteControlFree(buffer, Base::TextView::FromCString(REDACTED_MARK), appendOk);
        } else if (checkUserPassword || inlineOptionLength > 0) {
            Base::TextView valuePart = argument.Slice(inlineOptionLength, argument.length - inlineOptionLength);
            size_t passwordStart = 0;
            if (FindUserPassword(valuePart, passwordStart)) {
                Base::TextView prefix = argument.Slice(0, inlineOptionLength + passwordStart);
                WriteControlFree(buffer, prefix, appendOk);
                if (appendOk) {
                    WriteControlFree(buffer, Base::TextView::FromCString(REDACTED_MARK), appendOk);
                }
            } else {
                Base::TextView piece;
                Base::Status redactStatus = RedactText(arena, argument, piece);
                if (!redactStatus.IsOk()) {
                    result = buffer.View();
                    return redactStatus;
                }
                WriteControlFree(buffer, piece, appendOk);
            }
        } else {
            Base::TextView piece;
            Base::Status redactStatus = RedactText(arena, argument, piece);
            if (!redactStatus.IsOk()) {
                result = buffer.View();
                return redactStatus;
            }
            // 控制字符换成空格
            WriteControlFree(buffer, piece, appendOk);
        }
        if (!appendOk) {
            result = buffer.View();
            return Base::Status::Fail(Base::StatusCode::TOO_LARGE, "command line is too large");
        }
    }
    result = TruncateCommandLine(buffer.View(), maxBytes);
    return Base::Status::Ok();
}

}
