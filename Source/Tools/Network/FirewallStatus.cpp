// firewall_status 工具：读取 nftables 与 iptables 的链和规则。
// SPDX-License-Identifier: GPL-3.0-only

#include "Tools/Tool.h"

#include "Base/Arena.h"
#include "Base/Array.h"
#include "Base/Status.h"
#include "Base/TextView.h"
#include "Json/JsonValue.h"
#include "Json/JsonWriter.h"
#include "Platform/FirewallRules.h"
#include "Policy/Redactor.h"
#include "Tools/ToolSupport.h"

#include <stddef.h>
#include <stdint.h>

namespace Tools::FirewallStatus {

namespace {
// 允许的参数个数
const size_t ALLOWED_ARGUMENT_COUNT = 5;

// 参数名
const char* const TABLE_ARGUMENT = "table";
const char* const CHAIN_ARGUMENT = "chain";
const char* const BACKEND_ARGUMENT = "backend";
const char* const LIMIT_ARGUMENT = "limit";
const char* const OFFSET_ARGUMENT = "offset";

// 参数长度上限
const size_t MAX_FILTER_BYTES = 128;

// 规则数量与偏移的范围和默认值
const int64_t MIN_RULE_LIMIT = 1;
const int64_t MAX_RULE_LIMIT = 1000;
const int64_t DEFAULT_RULE_LIMIT = 200;
const int64_t MIN_RULE_OFFSET = 0;
const int64_t MAX_RULE_OFFSET = 100000;
const int64_t DEFAULT_RULE_OFFSET = 0;

// backend 的固定选项
const char* const BACKEND_CHOICES[] = {"all", "nft", "iptables", "ip6tables"};
const size_t BACKEND_CHOICE_COUNT = sizeof(BACKEND_CHOICES) / sizeof(BACKEND_CHOICES[0]);

// 可选的后端名称，按 hasNft、hasIptables、hasIp6tables 的顺序
const char* const AVAILABLE_BACKEND_NAMES[] = {"nft", "iptables", "ip6tables"};
const size_t AVAILABLE_BACKEND_COUNT = sizeof(AVAILABLE_BACKEND_NAMES) / sizeof(AVAILABLE_BACKEND_NAMES[0]);

// 写出的链数量上限
const size_t MAX_CHAIN_COUNT = 500;

// 文本字节上限：链与规则合计 180000，其中链最多占 60000
const size_t MAX_TOTAL_TEXT_BYTES = 180000;
const size_t MAX_CHAIN_TEXT_BYTES = 60000;

// 单条规则原文的字节上限
const size_t MAX_RULE_TEXT_BYTES = 2048;

// 每条链和每条规则的 JSON 结构开销，计入文本额度
const size_t ITEM_OVERHEAD_BYTES = 100;

// 规则读取用的局部内存池：块大小与总量上限
const size_t REQUEST_CHUNK_BYTES = 65536;
const size_t REQUEST_MAX_BYTES = 33554432;

// 遮蔽失败时的替换文本与内存不足的英文说明
const char* const REDACT_FAILED_TEXT = "***";
const char* const OUT_OF_MEMORY_MESSAGE = "out of request memory";

// 空文本
Base::TextView EmptyView()
{
    return Base::TextView::FromCString("");
}

// 把 ASCII 大写字母折叠成小写字母，其余字节不变
char FoldAsciiCase(char value)
{
    if (value >= 'A' && value <= 'Z') {
        return static_cast<char>(value - 'A' + 'a');
    }
    return value;
}

// 后端名是否等于 name，忽略大小写；backend 为空指针时返回 false
bool BackendEquals(const char* backend, Base::TextView name)
{
    if (backend == nullptr) {
        return false;
    }
    const Base::TextView backendText = Base::TextView::FromCString(backend);
    if (backendText.length != name.length) {
        return false;
    }
    for (size_t index = 0; index < name.length; ++index) {
        if (FoldAsciiCase(backendText.data[index]) != FoldAsciiCase(name.data[index])) {
            return false;
        }
    }
    return true;
}

// 后端是否被选中：backendChoice 是选项下标，0 表示全部
bool BackendSelected(const char* backend, size_t backendChoice)
{
    if (backendChoice == 0) {
        return true;
    }
    return BackendEquals(backend, Base::TextView::FromCString(BACKEND_CHOICES[backendChoice]));
}

// 一条链是否满足筛选条件
bool ChainMatches(const Platform::FirewallChain& chain, Base::TextView table, bool hasTable, Base::TextView chainName,
    bool hasChain, size_t backendChoice)
{
    if (!BackendSelected(chain.backend, backendChoice)) {
        return false;
    }
    if (hasTable && !chain.table.Equals(table)) {
        return false;
    }
    if (hasChain && !chain.name.Equals(chainName)) {
        return false;
    }
    return true;
}

// 一条规则是否满足筛选条件
bool RuleMatches(const Platform::FirewallRule& rule, Base::TextView table, bool hasTable, Base::TextView chainName,
    bool hasChain, size_t backendChoice)
{
    if (!BackendSelected(rule.backend, backendChoice)) {
        return false;
    }
    if (hasTable && !rule.table.Equals(table)) {
        return false;
    }
    if (hasChain && !rule.chain.Equals(chainName)) {
        return false;
    }
    return true;
}

// 算出不超过 limit 的 UTF-8 字符边界；不在多字节字符中间断开
size_t CutUtf8Length(Base::TextView text, size_t limit)
{
    if (limit >= text.length) {
        return text.length;
    }
    // 往前找这个字符的首字节
    size_t sequenceStart = limit;
    while (sequenceStart > 0 && (static_cast<unsigned char>(text.data[sequenceStart - 1]) & 0xC0U) == 0x80U) {
        --sequenceStart;
    }
    if (sequenceStart == 0) {
        // 找不到首字节时按原长度截短
        return limit;
    }
    const unsigned char lead = static_cast<unsigned char>(text.data[sequenceStart - 1]);
    size_t sequenceLength = 1;
    if ((lead & 0xE0U) == 0xC0U) {
        sequenceLength = 2;
    } else if ((lead & 0xF0U) == 0xE0U) {
        sequenceLength = 3;
    } else if ((lead & 0xF8U) == 0xF0U) {
        sequenceLength = 4;
    }
    // 最后这个字符完整时保留它，否则截到它的首字节之前
    if (sequenceStart - 1 + sequenceLength <= limit) {
        return sequenceStart - 1 + sequenceLength;
    }
    return sequenceStart - 1;
}

// 遮蔽一段文本；遮蔽失败时返回 "***"
Base::TextView RedactOrFallback(Base::Arena& arena, Base::TextView text)
{
    Base::TextView redacted = EmptyView();
    if (!Policy::RedactText(arena, text, redacted).IsOk() || redacted.data == nullptr) {
        return Base::TextView::FromCString(REDACT_FAILED_TEXT);
    }
    return redacted;
}

// 累计文本字节数
void AddTextBytes(size_t& textBytes, size_t count)
{
    if (count > SIZE_MAX - textBytes) {
        textBytes = SIZE_MAX;
    } else {
        textBytes += count;
    }
}

// 写一个链对象，返回这条链写入的文本字节数
size_t WriteChain(Json::JsonWriter& writer, Base::Arena& arena, const Platform::FirewallChain& chain)
{
    size_t chainBytes = ITEM_OVERHEAD_BYTES;
    writer.BeginObject();
    writer.Key("backend");
    writer.Text(chain.backend != nullptr ? Base::TextView::FromCString(chain.backend) : EmptyView());
    if (chain.family.length > 0) {
        const Base::TextView family = RedactOrFallback(arena, chain.family);
        writer.Key("family");
        writer.Text(family);
        AddTextBytes(chainBytes, family.length);
    }
    const Base::TextView tableText = RedactOrFallback(arena, chain.table);
    writer.Key("table");
    writer.Text(tableText);
    AddTextBytes(chainBytes, tableText.length);
    const Base::TextView chainText = RedactOrFallback(arena, chain.name);
    writer.Key("chain");
    writer.Text(chainText);
    AddTextBytes(chainBytes, chainText.length);
    if (chain.definition.length > 0) {
        const Base::TextView definitionText = RedactOrFallback(arena, chain.definition);
        writer.Key("definition");
        writer.Text(definitionText);
        AddTextBytes(chainBytes, definitionText.length);
    }
    if (chain.policy.length > 0) {
        const Base::TextView policyText = RedactOrFallback(arena, chain.policy);
        writer.Key("policy");
        writer.Text(policyText);
        AddTextBytes(chainBytes, policyText.length);
    }
    writer.EndObject();
    return chainBytes;
}

// 写一条规则对象，返回这条规则写入的文本字节数
size_t WriteRule(Json::JsonWriter& writer, Base::Arena& arena, const Platform::FirewallRule& rule)
{
    size_t ruleBytes = ITEM_OVERHEAD_BYTES;
    writer.BeginObject();
    writer.Key("backend");
    writer.Text(rule.backend != nullptr ? Base::TextView::FromCString(rule.backend) : EmptyView());
    if (rule.family.length > 0) {
        const Base::TextView family = RedactOrFallback(arena, rule.family);
        writer.Key("family");
        writer.Text(family);
        AddTextBytes(ruleBytes, family.length);
    }
    if (rule.table.length > 0) {
        const Base::TextView tableText = RedactOrFallback(arena, rule.table);
        writer.Key("table");
        writer.Text(tableText);
        AddTextBytes(ruleBytes, tableText.length);
    }
    if (rule.chain.length > 0) {
        const Base::TextView chainText = RedactOrFallback(arena, rule.chain);
        writer.Key("chain");
        writer.Text(chainText);
        AddTextBytes(ruleBytes, chainText.length);
    }
    Base::TextView ruleText = RedactOrFallback(arena, rule.text);
    const bool ruleTruncated = ruleText.length > MAX_RULE_TEXT_BYTES;
    if (ruleTruncated) {
        ruleText = ruleText.Slice(0, CutUtf8Length(ruleText, MAX_RULE_TEXT_BYTES));
    }
    writer.Key("rule");
    writer.Text(ruleText);
    AddTextBytes(ruleBytes, ruleText.length);
    if (ruleTruncated) {
        writer.Key("ruleTruncated");
        writer.Bool(true);
    }
    if (rule.hasCounters) {
        writer.Key("packets");
        writer.Uint64(rule.packets);
        writer.Key("bytes");
        writer.Uint64(rule.bytes);
    }
    writer.EndObject();
    return ruleBytes;
}

// 估算一条链的文本字节数，用于判断链预算是否还够
size_t EstimateChainBytes(const Platform::FirewallChain& chain)
{
    return ITEM_OVERHEAD_BYTES + chain.family.length + chain.table.length + chain.name.length +
        chain.definition.length + chain.policy.length;
}

// 可用性检查：至少有一个可以读取防火墙规则的程序
bool IsAvailable()
{
    return Platform::HasFirewallProgram();
}

// 工具处理函数：检查参数，读取防火墙规则并写出链与规则
Base::Status HandleFirewallStatus(ToolContext& context, const Json::JsonValue& arguments, Json::JsonWriter& result)
{
    Tools::ToolArguments parser(context.arena, arguments);
    const char* const allowedNames[ALLOWED_ARGUMENT_COUNT] = {TABLE_ARGUMENT, CHAIN_ARGUMENT, BACKEND_ARGUMENT,
        LIMIT_ARGUMENT, OFFSET_ARGUMENT};
    Base::Status status = parser.AllowOnly(allowedNames, ALLOWED_ARGUMENT_COUNT);
    if (!status.IsOk()) {
        return status;
    }
    Base::TextView tableFilter = EmptyView();
    status = parser.ReadText(TABLE_ARGUMENT, MAX_FILTER_BYTES, tableFilter);
    if (!status.IsOk()) {
        return status;
    }
    Base::TextView chainFilter = EmptyView();
    status = parser.ReadText(CHAIN_ARGUMENT, MAX_FILTER_BYTES, chainFilter);
    if (!status.IsOk()) {
        return status;
    }
    size_t backendChoice = 0;
    status = parser.ReadChoice(BACKEND_ARGUMENT, BACKEND_CHOICES, BACKEND_CHOICE_COUNT, backendChoice);
    if (!status.IsOk()) {
        return status;
    }
    int64_t limitValue = DEFAULT_RULE_LIMIT;
    status = parser.ReadInt64(LIMIT_ARGUMENT, MIN_RULE_LIMIT, MAX_RULE_LIMIT, limitValue);
    if (!status.IsOk()) {
        return status;
    }
    int64_t offsetValue = DEFAULT_RULE_OFFSET;
    status = parser.ReadInt64(OFFSET_ARGUMENT, MIN_RULE_OFFSET, MAX_RULE_OFFSET, offsetValue);
    if (!status.IsOk()) {
        return status;
    }
    const bool hasTable = tableFilter.length > 0;
    const bool hasChain = chainFilter.length > 0;
    const size_t ruleLimit = static_cast<size_t>(limitValue);
    const size_t ruleOffset = static_cast<size_t>(offsetValue);

    // 读取规则使用局部内存池
    Base::Arena loadArena(REQUEST_CHUNK_BYTES, REQUEST_MAX_BYTES);
    Platform::FirewallRuleset ruleset(loadArena);
    status = Platform::LoadFirewall(loadArena, context.deadlineMs, ruleset);
    if (!status.IsOk()) {
        return status;
    }

    // 筛选后的链与规则
    Base::Arena workArena(REQUEST_CHUNK_BYTES, REQUEST_MAX_BYTES);
    Base::Array<Platform::FirewallChain> chains(workArena);
    Base::Array<Platform::FirewallRule> rules(workArena);
    const size_t chainCount = ruleset.chains.Count();
    for (size_t index = 0; index < chainCount; ++index) {
        const Platform::FirewallChain& chain = ruleset.chains.At(index);
        if (!ChainMatches(chain, tableFilter, hasTable, chainFilter, hasChain, backendChoice)) {
            continue;
        }
        if (!chains.Push(chain).IsOk()) {
            return Base::Status::Fail(Base::StatusCode::UNAVAILABLE, OUT_OF_MEMORY_MESSAGE);
        }
    }
    const size_t ruleCount = ruleset.rules.Count();
    for (size_t index = 0; index < ruleCount; ++index) {
        const Platform::FirewallRule& rule = ruleset.rules.At(index);
        if (!RuleMatches(rule, tableFilter, hasTable, chainFilter, hasChain, backendChoice)) {
            continue;
        }
        if (!rules.Push(rule).IsOk()) {
            return Base::Status::Fail(Base::StatusCode::UNAVAILABLE, OUT_OF_MEMORY_MESSAGE);
        }
    }

    // 开始写结果，之后不再返回错误
    bool truncated = ruleset.isTruncated || chains.Count() > MAX_CHAIN_COUNT;
    Base::Arena outputArena(REQUEST_CHUNK_BYTES, REQUEST_MAX_BYTES);
    result.BeginObject();
    result.Key("backends");
    result.BeginArray();
    const bool backendFlags[AVAILABLE_BACKEND_COUNT] = {ruleset.hasNft, ruleset.hasIptables, ruleset.hasIp6tables};
    for (size_t index = 0; index < AVAILABLE_BACKEND_COUNT; ++index) {
        if (backendFlags[index]) {
            result.Text(Base::TextView::FromCString(AVAILABLE_BACKEND_NAMES[index]));
        }
    }
    result.EndArray();
    result.Key("chainTotal");
    result.Uint64(chains.Count());
    result.Key("ruleTotal");
    result.Uint64(rules.Count());

    // 先写链，链的文本最多占 60000 字节
    size_t totalTextBytes = 0;
    size_t chainTextBytes = 0;
    result.Key("chains");
    result.BeginArray();
    const size_t chainWriteLimit = chains.Count() < MAX_CHAIN_COUNT ? chains.Count() : MAX_CHAIN_COUNT;
    for (size_t index = 0; index < chainWriteLimit; ++index) {
        const Platform::FirewallChain& chain = chains.At(index);
        // 预算判断用估算值；遮蔽后文本只会变长，因此写完后再按实际字节数计入
        const size_t estimate = EstimateChainBytes(chain);
        if (estimate > MAX_CHAIN_TEXT_BYTES || chainTextBytes > MAX_CHAIN_TEXT_BYTES - estimate) {
            truncated = true;
            break;
        }
        const size_t written = WriteChain(result, outputArena, chain);
        chainTextBytes += written;
        AddTextBytes(totalTextBytes, written);
    }
    result.EndArray();

    // 再写规则，链与规则合计的文本以 180000 字节为上限
    result.Key("rules");
    result.BeginArray();
    size_t ruleIndex = ruleOffset;
    size_t writtenRules = 0;
    for (; ruleIndex < rules.Count() && writtenRules < ruleLimit; ++ruleIndex) {
        if (totalTextBytes >= MAX_TOTAL_TEXT_BYTES) {
            break;
        }
        const size_t written = WriteRule(result, outputArena, rules.At(ruleIndex));
        AddTextBytes(totalTextBytes, written);
        ++writtenRules;
    }
    result.EndArray();

    // 还有规则没有写出时，nextOffset 指向第一条没有写出的规则
    const bool hasMoreRules = ruleIndex < rules.Count();
    if (hasMoreRules) {
        truncated = true;
        result.Key("nextOffset");
        result.Uint64(ruleIndex);
    }
    result.Key("truncated");
    result.Bool(truncated);
    Tools::WriteDataNotice(result);
    result.EndObject();
    return result.Finish();
}

}

extern const ToolSpec SPEC;
const ToolSpec SPEC = {
    "firewall_status",
    "Firewall status",
    "Read the active firewall chains and rules from nftables and iptables. Set elements are not listed. Use table and chain to narrow the result.",
    "{\"type\":\"object\",\"additionalProperties\":false,\"properties\":{\"table\":{\"type\":\"string\",\"description\":\"Firewall table name to match exactly.\",\"maxLength\":128},\"chain\":{\"type\":\"string\",\"description\":\"Chain name to match exactly.\",\"maxLength\":128},\"backend\":{\"type\":\"string\",\"description\":\"Firewall backend to read.\",\"enum\":[\"all\",\"nft\",\"iptables\",\"ip6tables\"],\"default\":\"all\"},\"limit\":{\"type\":\"integer\",\"description\":\"Maximum number of rules to return.\",\"minimum\":1,\"maximum\":1000,\"default\":200},\"offset\":{\"type\":\"integer\",\"description\":\"Number of matching rules to skip.\",\"minimum\":0,\"maximum\":100000,\"default\":0}}}",
    RiskLevel::READ_ONLY,
    &IsAvailable,
    &HandleFirewallStatus,
};

}
