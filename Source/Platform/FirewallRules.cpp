// 防火墙规则解析实现：按行解析 nft 规则集与 iptables-save -c 输出，并调用外部程序读取本机规则。
// SPDX-License-Identifier: GPL-3.0-only

#include "Platform/FirewallRules.h"

#include "Base/TextBuffer.h"
#include "System/Clock.h"
#include "System/ProcessRunner.h"

#include <fcntl.h>
#include <stddef.h>
#include <stdint.h>
#include <string.h>
#include <unistd.h>

namespace Platform {

namespace {
// 后端名称
const char* const NFT_BACKEND = "nft";
const char* const IPTABLES_BACKEND = "iptables";
const char* const IP6TABLES_BACKEND = "ip6tables";

// 规则集里链与规则的数量上限
const size_t MAX_CHAIN_COUNT = 2048;
const size_t MAX_RULE_COUNT = 8192;

// 单条 nft 规则跨行拼接时的最长字节数
const size_t MAX_RULE_LENGTH = 8192;

// 读取规则时每个程序的剩余时间上限（毫秒）
const int64_t LOAD_TIMEOUT_MS = 15000;

// 读取规则时输出缓冲的块大小与总量上限，以及标准输出与标准错误的字节上限
const size_t LOAD_ARENA_CHUNK_BYTES = 65536;
const size_t LOAD_ARENA_MAX_BYTES = 16777216;
const size_t MAX_STANDARD_OUTPUT_BYTES = 4194304;
const size_t MAX_STANDARD_ERROR_BYTES = 4096;

// 读取 iptables 内核模块列表的路径
const char* const IPTABLES_NAMES_PATH = "/proc/net/ip_tables_names";
const char* const IP6TABLES_NAMES_PATH = "/proc/net/ip6_tables_names";

// 外部程序的候选路径，以空指针结尾
const char* const NFT_PATHS[] = {
    "/usr/sbin/nft",
    "/sbin/nft",
    "/usr/bin/nft",
    nullptr,
};

const char* const IPTABLES_SAVE_PATHS[] = {
    "/usr/sbin/iptables-save",
    "/sbin/iptables-save",
    nullptr,
};

const char* const IP6TABLES_SAVE_PATHS[] = {
    "/usr/sbin/ip6tables-save",
    "/sbin/ip6tables-save",
    nullptr,
};

// 解析时用到的关键字
const Base::TextView TABLE_PREFIX = Base::TextView::FromCString("*");
const Base::TextView CHAIN_PREFIX = Base::TextView::FromCString(":");
const Base::TextView RULE_PREFIX = Base::TextView::FromCString("-A ");
const Base::TextView COMMIT_TEXT = Base::TextView::FromCString("COMMIT");
const Base::TextView OPEN_BRACE = Base::TextView::FromCString("{");
const Base::TextView CLOSE_BRACE = Base::TextView::FromCString("}");
const Base::TextView OPEN_BRACKET = Base::TextView::FromCString("[");
const Base::TextView CLOSE_BRACKET = Base::TextView::FromCString("]");
const Base::TextView NFT_TABLE_PREFIX = Base::TextView::FromCString("table ");
const Base::TextView NFT_CHAIN_PREFIX = Base::TextView::FromCString("chain ");
const Base::TextView NFT_TYPE_PREFIX = Base::TextView::FromCString("type ");
const Base::TextView NFT_POLICY_NEEDLE = Base::TextView::FromCString("policy ");
const Base::TextView NFT_COUNTER_NEEDLE = Base::TextView::FromCString(" counter ");
const Base::TextView IP_FAMILY = Base::TextView::FromCString("ip");
const Base::TextView IP6_FAMILY = Base::TextView::FromCString("ip6");

// 失败时的英文说明
const char* const INVALID_BACKEND_MESSAGE = "invalid backend";
const char* const OUT_OF_MEMORY_MESSAGE = "out of request memory";
const char* const NO_PROGRAM_MESSAGE = "no firewall program found";
const char* const READ_FAILED_MESSAGE = "cannot read firewall rules";
const char* const TIMED_OUT_MESSAGE = "program timed out";

// 空视图
Base::TextView EmptyView()
{
    Base::TextView view;
    view.data = nullptr;
    view.length = 0;
    return view;
}

// 把文本复制到 Arena，结果以 0 结尾；空文本返回空视图，内存不足返回 false
bool CopyText(Base::Arena& arena, Base::TextView text, Base::TextView& copy)
{
    if (text.length == 0) {
        copy = EmptyView();
        return true;
    }
    if (text.length == SIZE_MAX) {
        return false;
    }
    char* block = static_cast<char*>(arena.Allocate(text.length + 1, 1));
    if (block == nullptr) {
        return false;
    }
    memcpy(block, text.data, text.length);
    block[text.length] = '\0';
    copy.data = block;
    copy.length = text.length;
    return true;
}

// 追加一条链；超过数量上限时设 isTruncated 并忽略，内存不足返回 false
bool PushChain(Base::Arena& arena, FirewallRuleset& ruleset, const FirewallChain& chain)
{
    if (ruleset.chains.Count() >= MAX_CHAIN_COUNT) {
        ruleset.isTruncated = true;
        return true;
    }
    FirewallChain stored = chain;
    if (!CopyText(arena, chain.family, stored.family) || !CopyText(arena, chain.table, stored.table) ||
        !CopyText(arena, chain.name, stored.name) || !CopyText(arena, chain.definition, stored.definition) ||
        !CopyText(arena, chain.policy, stored.policy)) {
        return false;
    }
    return ruleset.chains.Push(stored).IsOk();
}

// 追加一条规则；超过数量上限时设 isTruncated 并忽略，内存不足返回 false
bool PushRule(Base::Arena& arena, FirewallRuleset& ruleset, const FirewallRule& rule)
{
    if (ruleset.rules.Count() >= MAX_RULE_COUNT) {
        ruleset.isTruncated = true;
        return true;
    }
    FirewallRule stored = rule;
    // 空的链名与空的源文本保持为空；后端名称是常量字符串，不需要复制
    if (!CopyText(arena, rule.family, stored.family) || !CopyText(arena, rule.table, stored.table) ||
        !CopyText(arena, rule.chain, stored.chain) || !CopyText(arena, rule.text, stored.text)) {
        return false;
    }
    return ruleset.rules.Push(stored).IsOk();
}

// 计算一行里的花括号差值：遇到 { 加 1，遇到 } 减 1，双引号之间的内容不算
int CountBraceDelta(Base::TextView line)
{
    int delta = 0;
    bool inQuotes = false;
    size_t position = 0;
    while (position < line.length) {
        char current = line.data[position];
        if (inQuotes) {
            if (current == '"') {
                inQuotes = false;
            }
        } else if (current == '"') {
            inQuotes = true;
        } else if (current == '{') {
            delta += 1;
        } else if (current == '}') {
            delta -= 1;
        }
        ++position;
    }
    return delta;
}

// 判断字符是否是空白
bool IsSpace(char value)
{
    return value == ' ' || value == '\t';
}

// 跳过空白
size_t SkipSpaces(Base::TextView text, size_t position)
{
    size_t current = position;
    while (current < text.length && IsSpace(text.data[current])) {
        ++current;
    }
    return current;
}

// 读出下一个由空白、花括号或分号分隔的词，返回它的结束位置
size_t ReadWordEnd(Base::TextView text, size_t start)
{
    size_t end = start;
    while (end < text.length && !IsSpace(text.data[end]) && text.data[end] != '{' && text.data[end] != '}' &&
        text.data[end] != ';') {
        ++end;
    }
    return end;
}

// 去掉文本结尾的空白与左花括号，"table <family> <name> {" 与 "chain <name> {" 的行以 '{' 结尾
size_t TrimTrailingBrace(Base::TextView text)
{
    size_t end = text.length;
    while (end > 0 && (IsSpace(text.data[end - 1]) || text.data[end - 1] == '{')) {
        --end;
    }
    return end;
}

// 取出 "table <family> <name> {" 里的 family 和 name，格式不符时返回 false
bool ParseNftTableHeader(Base::TextView line, Base::TextView& family, Base::TextView& tableName)
{
    if (!line.StartsWith(NFT_TABLE_PREFIX)) {
        return false;
    }
    size_t end = TrimTrailingBrace(line);
    size_t familyStart = SkipSpaces(line, NFT_TABLE_PREFIX.length);
    size_t familyEnd = ReadWordEnd(line, familyStart);
    if (familyEnd == familyStart || familyEnd >= end) {
        return false;
    }
    size_t nameStart = SkipSpaces(line, familyEnd);
    size_t nameEnd = end;
    while (nameEnd > nameStart && IsSpace(line.data[nameEnd - 1])) {
        --nameEnd;
    }
    if (nameEnd <= nameStart) {
        return false;
    }
    family = line.Slice(familyStart, familyEnd - familyStart);
    tableName = line.Slice(nameStart, nameEnd - nameStart);
    return true;
}

// 从 "chain <name> {" 里取出链名，格式不符时返回空视图
Base::TextView ParseNftChainName(Base::TextView line)
{
    if (!line.StartsWith(NFT_CHAIN_PREFIX)) {
        return EmptyView();
    }
    size_t end = TrimTrailingBrace(line);
    size_t nameStart = SkipSpaces(line, NFT_CHAIN_PREFIX.length);
    if (end <= nameStart) {
        return EmptyView();
    }
    return line.Slice(nameStart, end - nameStart);
}

// 查找第一个分号的位置，没有时返回 text.length
size_t FindSemicolon(Base::TextView text, size_t start)
{
    size_t position = start;
    while (position < text.length) {
        if (text.data[position] == ';') {
            return position;
        }
        ++position;
    }
    return text.length;
}

// 解析链定义行，写入 definition 与 policy；不是 "type " 开头时返回 false
bool ParseNftChainDefinition(Base::TextView line, Base::TextView& definition, Base::TextView& policy)
{
    if (!line.StartsWith(NFT_TYPE_PREFIX)) {
        return false;
    }
    size_t firstSemicolon = FindSemicolon(line, 0);
    definition = line.Slice(0, firstSemicolon).Trim();
    policy = EmptyView();
    size_t policyStart = firstSemicolon < line.length ? firstSemicolon + 1 : line.length;
    size_t policyEnd = FindSemicolon(line, policyStart);
    Base::TextView policyPart = line.Slice(policyStart, policyEnd - policyStart).Trim();
    if (policyPart.StartsWith(NFT_POLICY_NEEDLE)) {
        policy = policyPart.Slice(NFT_POLICY_NEEDLE.length, policyPart.length - NFT_POLICY_NEEDLE.length).Trim();
    }
    return true;
}

// 读取一个十进制无符号整数；输入不合法时返回 false
bool ReadUint64(Base::TextView text, size_t& position, uint64_t& value)
{
    size_t start = position;
    while (position < text.length && text.data[position] >= '0' && text.data[position] <= '9') {
        ++position;
    }
    if (position == start) {
        return false;
    }
    return text.Slice(start, position - start).ParseUint64(value);
}

// 从规则文本里取出 "counter packets <数字> bytes <数字>" 的计数；找不到时返回 false
bool ParseNftCounters(Base::TextView text, uint64_t& packets, uint64_t& bytes)
{
    size_t position = 0;
    if (!text.Find(NFT_COUNTER_NEEDLE, position)) {
        return false;
    }
    Base::TextView rest = text.Slice(position + NFT_COUNTER_NEEDLE.length, text.length - position - NFT_COUNTER_NEEDLE.length);
    const char* packetsKeyword = "packets ";
    const char* bytesKeyword = "bytes ";
    const size_t packetsLength = strlen(packetsKeyword);
    const size_t bytesLength = strlen(bytesKeyword);
    if (rest.length < packetsLength + bytesLength || memcmp(rest.data, packetsKeyword, packetsLength) != 0) {
        return false;
    }
    size_t cursor = packetsLength;
    uint64_t packetCount = 0;
    if (!ReadUint64(rest, cursor, packetCount) || cursor >= rest.length || rest.data[cursor] != ' ') {
        return false;
    }
    ++cursor;
    if (rest.length - cursor < bytesLength || memcmp(rest.data + cursor, bytesKeyword, bytesLength) != 0) {
        return false;
    }
    cursor += bytesLength;
    uint64_t byteCount = 0;
    if (!ReadUint64(rest, cursor, byteCount)) {
        return false;
    }
    packets = packetCount;
    bytes = byteCount;
    return true;
}

// 去掉行尾的换行与回车
Base::TextView StripLineEnd(Base::TextView line)
{
    size_t length = line.length;
    while (length > 0 && (line.data[length - 1] == '\n' || line.data[length - 1] == '\r')) {
        --length;
    }
    return line.Slice(0, length);
}

// 按行切分文本并交给回调处理
template <typename Handler>
void ForEachLine(Base::TextView text, Handler&& handler)
{
    size_t start = 0;
    while (start < text.length) {
        size_t newline = start;
        while (newline < text.length && text.data[newline] != '\n') {
            ++newline;
        }
        bool hasNewline = newline < text.length;
        handler(StripLineEnd(text.Slice(start, newline - start)));
        if (!hasNewline) {
            break;
        }
        start = newline + 1;
    }
}

// 规则文本缓冲：block 是 Arena 里最长 MAX_RULE_LENGTH 字节的块，used 是已写入的字节数
struct RuleBuffer {
    // 缓冲内容
    char* block;
    // 已经写入的字节数
    size_t used;
};

// 把字符追加到规则缓冲；超出长度上限时返回 false
bool AppendRuleChar(RuleBuffer& buffer, char value)
{
    if (buffer.block == nullptr || buffer.used >= MAX_RULE_LENGTH - 1) {
        return false;
    }
    buffer.block[buffer.used] = value;
    ++buffer.used;
    return true;
}

// 把文本追加到规则缓冲，超出长度上限时返回 false
bool AppendRuleText(RuleBuffer& buffer, Base::TextView text)
{
    for (size_t position = 0; position < text.length; ++position) {
        if (!AppendRuleChar(buffer, text.data[position])) {
            return false;
        }
    }
    return true;
}

// 写一条 nft 规则
bool EmitNftRule(Base::Arena& arena, FirewallRuleset& ruleset, Base::TextView family, Base::TextView tableName,
    Base::TextView chainName, Base::TextView ruleText)
{
    FirewallRule rule;
    rule.backend = NFT_BACKEND;
    rule.family = family;
    rule.table = tableName;
    rule.chain = chainName;
    rule.text = ruleText;
    rule.hasCounters = ParseNftCounters(ruleText, rule.packets, rule.bytes);
    if (!rule.hasCounters) {
        rule.packets = 0;
        rule.bytes = 0;
    }
    return PushRule(arena, ruleset, rule);
}

// 结束当前规则：内容没被截断时才写入规则集；链已满时不写入，只清空规则状态
bool FinishNftRule(Base::Arena& arena, FirewallRuleset& ruleset, const RuleBuffer& ruleBuffer, bool ruleOverflow,
    bool chainFull, Base::TextView family, Base::TextView tableName, Base::TextView chainName)
{
    if (chainFull || ruleBuffer.block == nullptr) {
        return true;
    }
    if (ruleOverflow) {
        // 超出长度上限的部分已丢弃，仍写入已经收集的部分
        ruleset.isTruncated = true;
    }
    ruleBuffer.block[ruleBuffer.used] = '\0';
    Base::TextView ruleText;
    ruleText.data = ruleBuffer.block;
    ruleText.length = ruleBuffer.used;
    return EmitNftRule(arena, ruleset, family, tableName, chainName, ruleText);
}

// 解析 nft 规则集
Base::Status ParseNftText(Base::Arena& arena, Base::TextView text, FirewallRuleset& ruleset)
{
    bool inTable = false;
    bool inChain = false;
    bool skipping = false;
    int skipDepth = 0;
    int ruleDepth = 0;
    bool ruleActive = false;
    bool ruleOverflow = false;
    bool chainFull = false;
    Base::TextView family = EmptyView();
    Base::TextView tableName = EmptyView();
    Base::TextView currentChainName = EmptyView();
    RuleBuffer ruleBuffer{nullptr, 0};
    // 整个解析过程只分配一次规则缓冲（最长 MAX_RULE_LENGTH 字节，含结尾 0），每条规则复用
    void* storage = arena.Allocate(MAX_RULE_LENGTH, alignof(char));
    if (storage == nullptr) {
        return Base::Status::Fail(Base::StatusCode::UNAVAILABLE, OUT_OF_MEMORY_MESSAGE);
    }
    ruleBuffer.block = static_cast<char*>(storage);
    Base::Status status = Base::Status::Ok();

    ForEachLine(text, [&](Base::TextView rawLine) {
        if (!status.IsOk()) {
            return;
        }
        Base::TextView line = rawLine.Trim();
        int lineDelta = CountBraceDelta(rawLine);
        // 规则还没结束时，后面的行接到规则后面，中间加一个空格
        if (ruleActive) {
            if (line.length > 0) {
                if (!ruleOverflow && !AppendRuleChar(ruleBuffer, ' ')) {
                    ruleOverflow = true;
                }
                if (!ruleOverflow && !AppendRuleText(ruleBuffer, line)) {
                    ruleOverflow = true;
                }
                if (ruleOverflow) {
                    ruleset.isTruncated = true;
                }
            }
            ruleDepth += lineDelta;
            if (ruleDepth <= 0) {
                if (!FinishNftRule(arena, ruleset, ruleBuffer, ruleOverflow, chainFull, family, tableName, currentChainName)) {
                    status = Base::Status::Fail(Base::StatusCode::UNAVAILABLE, OUT_OF_MEMORY_MESSAGE);
                    return;
                }
                ruleActive = false;
                ruleDepth = 0;
                ruleOverflow = false;
                ruleBuffer.used = 0;
            }
            return;
        }
        if (skipping) {
            skipDepth += lineDelta;
            if (skipDepth <= 0) {
                skipDepth = 0;
                skipping = false;
            }
            return;
        }
        if (!inTable) {
            if (line.length == 0 || line.data[0] == '#' || !line.EndsWith(OPEN_BRACE)) {
                return;
            }
            Base::TextView headerFamily = EmptyView();
            Base::TextView headerName = EmptyView();
            if (ParseNftTableHeader(line, headerFamily, headerName) && lineDelta > 0) {
                family = headerFamily;
                tableName = headerName;
                inTable = true;
                inChain = false;
            }
            return;
        }
        if (!inChain) {
            if (line.Equals(CLOSE_BRACE)) {
                inTable = false;
                family = EmptyView();
                tableName = EmptyView();
                return;
            }
            if (line.length == 0 || line.data[0] == '#') {
                return;
            }
            if (line.StartsWith(NFT_CHAIN_PREFIX) && line.EndsWith(OPEN_BRACE)) {
                Base::TextView chainName = ParseNftChainName(line);
                if (chainName.length == 0) {
                    return;
                }
                FirewallChain chain;
                chain.backend = NFT_BACKEND;
                chain.family = family;
                chain.table = tableName;
                chain.name = chainName;
                chain.definition = EmptyView();
                chain.policy = EmptyView();
                size_t before = ruleset.chains.Count();
                if (!PushChain(arena, ruleset, chain)) {
                    status = Base::Status::Fail(Base::StatusCode::UNAVAILABLE, OUT_OF_MEMORY_MESSAGE);
                    return;
                }
                // 链已满时后续规则直接忽略
                chainFull = ruleset.chains.Count() == before;
                currentChainName = chainFull ? EmptyView() : ruleset.chains.At(before).name;
                inChain = true;
                return;
            }
            // set、map、flowtable、counter 等多行块整体跳过
            if (lineDelta > 0) {
                skipping = true;
                skipDepth = lineDelta;
            }
            return;
        }
        // 链内：单独的 "}" 退出链
        if (line.length == 0 || line.data[0] == '#') {
            return;
        }
        if (line.Equals(CLOSE_BRACE)) {
            inChain = false;
            return;
        }
        if (line.StartsWith(NFT_TYPE_PREFIX)) {
            if (!chainFull) {
                Base::TextView definition = EmptyView();
                Base::TextView policy = EmptyView();
                (void)ParseNftChainDefinition(line, definition, policy);
                FirewallChain& chain = ruleset.chains.At(ruleset.chains.Count() - 1);
                if (!CopyText(arena, definition, chain.definition) || !CopyText(arena, policy, chain.policy)) {
                    status = Base::Status::Fail(Base::StatusCode::UNAVAILABLE, OUT_OF_MEMORY_MESSAGE);
                }
            }
            return;
        }
        // 普通规则：复用规则缓冲，跨行时继续往后接
        ruleActive = true;
        ruleDepth = lineDelta;
        ruleOverflow = false;
        ruleBuffer.used = 0;
        if (!chainFull && !AppendRuleText(ruleBuffer, line)) {
            ruleOverflow = true;
            ruleset.isTruncated = true;
        }
        if (lineDelta <= 0) {
            if (!FinishNftRule(arena, ruleset, ruleBuffer, ruleOverflow, chainFull, family, tableName, currentChainName)) {
                status = Base::Status::Fail(Base::StatusCode::UNAVAILABLE, OUT_OF_MEMORY_MESSAGE);
                return;
            }
            ruleActive = false;
            ruleDepth = 0;
            ruleOverflow = false;
            ruleBuffer.used = 0;
        }
    });
    return status;
}

// 读取一个十进制无符号整数，后面必须跟着指定字符；不满足时返回 false
bool ReadUint64Before(Base::TextView text, size_t& position, char terminator, uint64_t& value)
{
    uint64_t parsed = 0;
    size_t cursor = position;
    if (!ReadUint64(text, cursor, parsed)) {
        // 读取失败时不改位置
        return false;
    }
    if (cursor >= text.length || text.data[cursor] != terminator) {
        return false;
    }
    position = cursor + 1;
    value = parsed;
    return true;
}

// 解析 iptables-save 文本里的方括号计数 "[packets:bytes]"
bool ParseIptablesCounters(Base::TextView bracket, uint64_t& packets, uint64_t& bytes)
{
    if (!bracket.StartsWith(OPEN_BRACKET) || !bracket.EndsWith(CLOSE_BRACKET) || bracket.length < 2) {
        return false;
    }
    Base::TextView inner = bracket.Slice(1, bracket.length - 2);
    size_t cursor = 0;
    uint64_t packetCount = 0;
    if (!ReadUint64Before(inner, cursor, ':', packetCount)) {
        return false;
    }
    uint64_t byteCount = 0;
    if (!ReadUint64(inner, cursor, byteCount) || cursor != inner.length) {
        return false;
    }
    packets = packetCount;
    bytes = byteCount;
    return true;
}

// 解析 iptables-save 文本
Base::Status ParseIptablesText(Base::Arena& arena, const char* backend, Base::TextView text, FirewallRuleset& ruleset)
{
    Base::TextView family = strcmp(backend, IP6TABLES_BACKEND) == 0 ? IP6_FAMILY : IP_FAMILY;
    Base::TextView currentTable = EmptyView();
    Base::Status status = Base::Status::Ok();

    ForEachLine(text, [&](Base::TextView rawLine) {
        if (!status.IsOk()) {
            return;
        }
        Base::TextView line = rawLine.Trim();
        if (line.length == 0 || line.data[0] == '#') {
            return;
        }
        if (line.StartsWith(TABLE_PREFIX)) {
            currentTable = line.Slice(1, line.length - 1).Trim();
            return;
        }
        if (line.Equals(COMMIT_TEXT)) {
            currentTable = EmptyView();
            return;
        }
        if (line.StartsWith(CHAIN_PREFIX)) {
            Base::TextView rest = line.Slice(1, line.length - 1).Trim();
            size_t nameEnd = ReadWordEnd(rest, 0);
            Base::TextView chainName = rest.Slice(0, nameEnd);
            if (chainName.length == 0) {
                return;
            }
            // 方括号前面是 policy，自定义链的 "-" 当作空
            Base::TextView policy = EmptyView();
            size_t bracketPosition = 0;
            size_t policyEnd = rest.Find(OPEN_BRACKET, bracketPosition) ? bracketPosition : rest.length;
            size_t policyStart = SkipSpaces(rest, nameEnd);
            Base::TextView policyText = policyEnd > policyStart ? rest.Slice(policyStart, policyEnd - policyStart).Trim() : EmptyView();
            if (policyText.length > 0 && !(policyText.length == 1 && policyText.data[0] == '-')) {
                policy = policyText;
            }
            FirewallChain chain;
            chain.backend = backend;
            chain.family = family;
            chain.table = currentTable;
            chain.name = chainName;
            chain.definition = EmptyView();
            chain.policy = policy;
            if (!PushChain(arena, ruleset, chain)) {
                status = Base::Status::Fail(Base::StatusCode::UNAVAILABLE, OUT_OF_MEMORY_MESSAGE);
            }
            return;
        }
        // 规则行：[12:3456] -A PREROUTING ... 或 -A PREROUTING ...
        bool hasCounters = false;
        uint64_t packets = 0;
        uint64_t bytes = 0;
        Base::TextView rulePart = line;
        if (line.StartsWith(OPEN_BRACKET)) {
            size_t close = line.length;
            size_t cursor = 0;
            while (cursor < line.length) {
                if (line.data[cursor] == ']') {
                    close = cursor;
                    break;
                }
                ++cursor;
            }
            if (close >= line.length) {
                return;
            }
            hasCounters = ParseIptablesCounters(line.Slice(0, close + 1), packets, bytes);
            rulePart = line.Slice(close + 1, line.length - close - 1).Trim();
        }
        if (!rulePart.StartsWith(RULE_PREFIX)) {
            return;
        }
        Base::TextView chainPart = rulePart.Slice(RULE_PREFIX.length, rulePart.length - RULE_PREFIX.length);
        Base::TextView chainName = chainPart.Slice(0, ReadWordEnd(chainPart, 0));
        if (chainName.length == 0) {
            return;
        }
        FirewallRule rule;
        rule.backend = backend;
        rule.family = family;
        rule.table = currentTable;
        rule.chain = chainName;
        rule.text = rulePart;
        rule.hasCounters = hasCounters;
        rule.packets = packets;
        rule.bytes = bytes;
        if (!PushRule(arena, ruleset, rule)) {
            status = Base::Status::Fail(Base::StatusCode::UNAVAILABLE, OUT_OF_MEMORY_MESSAGE);
        }
    });
    return status;
}

// 找第一个可执行的候选程序；都不存在时返回 nullptr
const char* FindProgram(const char* const* paths)
{
    for (size_t index = 0; paths[index] != nullptr; ++index) {
        if (access(paths[index], X_OK) == 0) {
            return paths[index];
        }
    }
    return nullptr;
}

// 读取 /proc/net 下的模块列表，内容不为空时返回 true；读不到或全是空白当作空
bool HasKernelModuleEntry(const char* path)
{
    int descriptor = open(path, O_RDONLY | O_CLOEXEC);
    if (descriptor < 0) {
        return false;
    }
    char buffer[256];
    ssize_t count = read(descriptor, buffer, sizeof(buffer));
    close(descriptor);
    if (count <= 0) {
        return false;
    }
    Base::TextView content;
    content.data = buffer;
    content.length = static_cast<size_t>(count);
    for (size_t position = 0; position < content.length; ++position) {
        char current = content.data[position];
        if (current != ' ' && current != '\t' && current != '\n' && current != '\r') {
            return true;
        }
    }
    return false;
}

// 运行一个程序并解析它的输出：failureStatus 写入失败原因，succeeded 表示是否成功
void RunProgram(Base::Arena& arena, const char* const* arguments, int64_t deadlineMs, FirewallRuleset& ruleset,
    const char* backend, bool isNft, Base::Status& failureStatus, bool& succeeded)
{
    succeeded = false;
    failureStatus = Base::Status::Ok();
    // 每个程序使用独立的局部 Arena，避免多个程序的输出互相挤占
    Base::Arena outputArena(LOAD_ARENA_CHUNK_BYTES, LOAD_ARENA_MAX_BYTES);
    Base::TextBuffer standardOutput(outputArena, MAX_STANDARD_OUTPUT_BYTES);
    Base::TextBuffer standardError(outputArena, MAX_STANDARD_ERROR_BYTES);
    System::ProcessResult processResult{false, 0, 0, false};
    const int64_t now = System::MonotonicMs();
    int64_t programDeadline = deadlineMs;
    if (now <= INT64_MAX - LOAD_TIMEOUT_MS) {
        const int64_t nowPlusTimeout = now + LOAD_TIMEOUT_MS;
        if (programDeadline > nowPlusTimeout) {
            programDeadline = nowPlusTimeout;
        }
    }
    Base::Status runStatus = System::RunProcess(arguments, programDeadline, standardOutput, standardError, processResult);
    failureStatus = runStatus;
    if (!runStatus.IsOk()) {
        return;
    }
    if (!processResult.exited || processResult.exitCode != 0) {
        failureStatus = processResult.timedOut ? Base::Status::Fail(Base::StatusCode::TIMED_OUT, TIMED_OUT_MESSAGE)
                                               : Base::Status::Fail(Base::StatusCode::UNAVAILABLE, READ_FAILED_MESSAGE);
        return;
    }
    const bool outputTruncated = standardOutput.IsTruncated();
    Base::Status parseStatus = isNft ? ParseNftRuleset(arena, standardOutput.View(), ruleset)
                                     : ParseIptablesSave(arena, backend, standardOutput.View(), ruleset);
    if (!parseStatus.IsOk()) {
        failureStatus = parseStatus;
        return;
    }
    if (outputTruncated) {
        ruleset.isTruncated = true;
    }
    if (isNft) {
        ruleset.hasNft = true;
    } else if (strcmp(backend, IP6TABLES_BACKEND) == 0) {
        ruleset.hasIp6tables = true;
    } else {
        ruleset.hasIptables = true;
    }
    succeeded = true;
}

}

FirewallRuleset::FirewallRuleset(Base::Arena& arena)
    : chains(arena)
    , rules(arena)
    , hasNft(false)
    , hasIptables(false)
    , hasIp6tables(false)
    , isTruncated(false)
{
}

Base::Status ParseNftRuleset(Base::Arena& arena, Base::TextView text, FirewallRuleset& ruleset)
{
    return ParseNftText(arena, text, ruleset);
}

Base::Status ParseIptablesSave(Base::Arena& arena, const char* backend, Base::TextView text, FirewallRuleset& ruleset)
{
    if (backend == nullptr) {
        return Base::Status::Fail(Base::StatusCode::INVALID_ARGUMENT, INVALID_BACKEND_MESSAGE);
    }
    return ParseIptablesText(arena, backend, text, ruleset);
}

bool HasFirewallProgram()
{
    return FindProgram(NFT_PATHS) != nullptr || FindProgram(IPTABLES_SAVE_PATHS) != nullptr ||
        FindProgram(IP6TABLES_SAVE_PATHS) != nullptr;
}

Base::Status LoadFirewall(Base::Arena& arena, int64_t deadlineMs, FirewallRuleset& ruleset)
{
    const char* nftProgram = FindProgram(NFT_PATHS);
    const char* iptablesProgram = FindProgram(IPTABLES_SAVE_PATHS);
    const char* ip6tablesProgram = FindProgram(IP6TABLES_SAVE_PATHS);
    if (nftProgram == nullptr && iptablesProgram == nullptr && ip6tablesProgram == nullptr) {
        return Base::Status::Fail(Base::StatusCode::UNAVAILABLE, NO_PROGRAM_MESSAGE);
    }
    // 没有成功时返回最后一个错误；至少有一个成功时返回成功
    Base::Status lastError = Base::Status::Fail(Base::StatusCode::UNAVAILABLE, NO_PROGRAM_MESSAGE);
    bool anySucceeded = false;
    bool nftSucceeded = false;

    if (nftProgram != nullptr) {
        const char* arguments[] = {nftProgram, "-t", "list", "ruleset", nullptr};
        Base::Status failure = Base::Status::Ok();
        RunProgram(arena, arguments, deadlineMs, ruleset, NFT_BACKEND, true, failure, nftSucceeded);
        if (nftSucceeded) {
            anySucceeded = true;
        } else {
            lastError = failure;
        }
    }
    // 内核模块列表非空、没有 nft 程序或 nft 失败时读取 iptables
    if (iptablesProgram != nullptr && (nftProgram == nullptr || !nftSucceeded || HasKernelModuleEntry(IPTABLES_NAMES_PATH))) {
        const char* arguments[] = {iptablesProgram, "-c", nullptr};
        Base::Status failure = Base::Status::Ok();
        bool succeeded = false;
        RunProgram(arena, arguments, deadlineMs, ruleset, IPTABLES_BACKEND, false, failure, succeeded);
        if (succeeded) {
            anySucceeded = true;
        } else {
            lastError = failure;
        }
    }
    if (ip6tablesProgram != nullptr && (nftProgram == nullptr || !nftSucceeded || HasKernelModuleEntry(IP6TABLES_NAMES_PATH))) {
        const char* arguments[] = {ip6tablesProgram, "-c", nullptr};
        Base::Status failure = Base::Status::Ok();
        bool succeeded = false;
        RunProgram(arena, arguments, deadlineMs, ruleset, IP6TABLES_BACKEND, false, failure, succeeded);
        if (succeeded) {
            anySucceeded = true;
        } else {
            lastError = failure;
        }
    }
    if (!anySucceeded) {
        return lastError;
    }
    return Base::Status::Ok();
}

}
