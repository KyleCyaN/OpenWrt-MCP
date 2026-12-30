// 外网暴露推断实现：先按 UCI 里 wan 区域的 rule、redirect 和默认动作判断，再用已加载的规则补充放行情况。
// SPDX-License-Identifier: GPL-3.0-only
// 链名依据：firewall4 生成 input_<区域>，firewall3 生成 zone_<区域>_input；未设置协议的规则按 tcp 和 udp 处理。

#include "Platform/ExposureReport.h"

#include "Policy/Redactor.h"

#include <string.h>

namespace Platform {

namespace {
const size_t MAX_ENTRIES = 256;
const size_t TEXT_BYTES_LIMIT = 120000;
const size_t MAX_WAN_ZONES = 8;
const uint64_t MAX_PORT = 65535;

// 地址族位
const unsigned FAMILY_IPV4 = 1U;
const unsigned FAMILY_IPV6 = 2U;
const unsigned FAMILY_BOTH = 3U;

const char* const LIMITATION_TEXT = "Inferred from inside the device only. No connection from outside was tried; an upstream router or the internet provider may add other restrictions.";
const char* const HIDDEN_TEXT = "***";

// 规则和端口转发里不改变匹配范围的选项；出现别的选项就当作带条件
const char* const PLAIN_RULE_OPTIONS[] = {"name", "src", "proto", "dest_port", "target", "enabled", "family"};
const char* const PLAIN_REDIRECT_OPTIONS[] = {
    "name", "src", "dest", "proto", "src_dport", "dest_ip", "dest_port", "target", "enabled", "family",
    "reflection", "reflection_src", "reflection_zone",
};

const char* const REASON_LOOPBACK = "bound to a loopback address";
const char* const REASON_LINK_LOCAL = "bound to a link-local address, which is not routed";
const char* const REASON_NO_CONFIG = "the firewall configuration could not be read";
const char* const REASON_NO_RULES = "the loaded firewall rules could not be read";
const char* const REASON_NO_ZONE = "no wan zone in the firewall configuration";
const char* const REASON_ZONE_NOT_LOADED = "the wan zone is not present in the loaded rules";
const char* const REASON_RULE_ACCEPT = "a firewall rule accepts this port from wan";
const char* const REASON_RULE_REJECT = "a firewall rule rejects this port from wan";
const char* const REASON_POLICY_ACCEPT = "the wan zone accepts input by default";
const char* const REASON_POLICY_REJECT = "the wan zone rejects input by default and no rule accepts this port";
const char* const REASON_POLICY_UNKNOWN = "the wan input policy is not set or not understood";
const char* const REASON_CONDITIONAL = "a rule with extra conditions may accept this port from wan";
const char* const REASON_LOADED_ACCEPT = "the loaded rules accept this port on the input path";
const char* const REASON_SPECIFIC_ADDRESS = "bound to one address and not checked against the wan address";
const char* const REASON_REDIRECT = "a port forward from wan is configured";
const char* const REASON_REDIRECT_CONDITIONAL = "a port forward from wan has conditions that are not evaluated";

// 从小到大表示越可能暴露
enum class Exposure { UNLIKELY, UNKNOWN, LIKELY };

struct Verdict {
    Exposure exposure;
    const char* reason;
};

// 端口范围匹配结果
enum class PortMatch { NO, YES, UNCERTAIN };

// wan 区域名
struct WanZones {
    Base::TextView names[MAX_WAN_ZONES];
    Base::TextView inputPolicies[MAX_WAN_ZONES];
    size_t count;
};

// 一条输出记录；port 为 0 时不写端口
struct Entry {
    uint16_t port;
    uint16_t portEnd;
    const char* protocol;
    Base::TextView address;
    bool isRedirect;
    Verdict verdict;
    Base::TextView ruleName;
};

// 输出计数
struct Progress {
    size_t total;
    size_t written;
    size_t textBytes;
    bool isTruncated;
};

Base::TextView Text(const char* value)
{
    return Base::TextView::FromCString(value);
}

bool IsType(const UciSection& section, const char* type)
{
    return section.type.Equals(Text(type));
}

const UciOption* FindOption(const UciSection& section, const char* name)
{
    for (size_t index = 0; index < section.optionCount; ++index) {
        if (section.options[index].name.Equals(Text(name))) {
            return &section.options[index];
        }
    }
    return nullptr;
}

// 取选项全部值里按空格分开的下一个词；valueIndex 与 position 从 0 开始
bool NextWord(const UciOption& option, size_t& valueIndex, size_t& position, Base::TextView& word)
{
    while (valueIndex < option.valueCount) {
        const Base::TextView value = option.values[valueIndex];
        while (position < value.length && (value.data[position] == ' ' || value.data[position] == '\t')) {
            ++position;
        }
        const size_t start = position;
        while (position < value.length && value.data[position] != ' ' && value.data[position] != '\t') {
            ++position;
        }
        if (position > start) {
            word = value.Slice(start, position - start);
            return true;
        }
        ++valueIndex;
        position = 0;
    }
    return false;
}

// 解析 "80"、"1000-2000" 或 "1000:2000"
bool ParsePortRange(Base::TextView word, uint64_t& first, uint64_t& last)
{
    size_t separator = 0;
    while (separator < word.length && word.data[separator] != '-' && word.data[separator] != ':') {
        ++separator;
    }
    if (!word.Slice(0, separator).ParseUint64(first)) {
        return false;
    }
    last = first;
    if (separator < word.length && !word.Slice(separator + 1, word.length - separator - 1).ParseUint64(last)) {
        return false;
    }
    return first > 0 && first <= last && last <= MAX_PORT;
}

// 规则的 dest_port 是否覆盖端口；没有这个选项表示全部端口
PortMatch MatchPortOption(const UciSection& section, uint16_t port)
{
    const UciOption* option = FindOption(section, "dest_port");
    if (option == nullptr) {
        return PortMatch::YES;
    }
    PortMatch match = PortMatch::NO;
    size_t valueIndex = 0;
    size_t position = 0;
    Base::TextView word = Text("");
    while (NextWord(*option, valueIndex, position, word)) {
        uint64_t first = 0;
        uint64_t last = 0;
        if (!ParsePortRange(word, first, last)) {
            match = PortMatch::UNCERTAIN;
        } else if (port >= first && port <= last) {
            return PortMatch::YES;
        }
    }
    return match;
}

// 规则或端口转发的协议是否包含 tcp 或 udp；没有设置表示两者
bool MatchProtocol(const UciSection& section, bool isTcp)
{
    const UciOption* option = FindOption(section, "proto");
    if (option == nullptr) {
        return true;
    }
    size_t valueIndex = 0;
    size_t position = 0;
    Base::TextView word = Text("");
    while (NextWord(*option, valueIndex, position, word)) {
        if (word.EqualsIgnoreCase(Text("all")) || word.EqualsIgnoreCase(Text("any")) || word.EqualsIgnoreCase(Text("tcpudp"))
            || word.EqualsIgnoreCase(Text(isTcp ? "tcp" : "udp")) || word.Equals(Text(isTcp ? "6" : "17"))) {
            return true;
        }
        // 取反的协议无法确定，按可能匹配处理
        if (word.StartsWith(Text("!"))) {
            return true;
        }
    }
    return false;
}

// 节里是否有 allowed 以外的选项
bool HasOtherOptions(const UciSection& section, const char* const* allowed, size_t allowedCount)
{
    for (size_t index = 0; index < section.optionCount; ++index) {
        bool isAllowed = false;
        for (size_t allowedIndex = 0; allowedIndex < allowedCount; ++allowedIndex) {
            isAllowed = isAllowed || section.options[index].name.Equals(Text(allowed[allowedIndex]));
        }
        if (!isAllowed) {
            return true;
        }
    }
    return false;
}

unsigned RuleFamily(const UciSection& section)
{
    const Base::TextView family = FindUciValue(section, "family");
    if (family.EqualsIgnoreCase(Text("ipv4")) || family.EqualsIgnoreCase(Text("inet"))) {
        return FAMILY_IPV4;
    }
    return family.EqualsIgnoreCase(Text("ipv6")) || family.EqualsIgnoreCase(Text("inet6")) ? FAMILY_IPV6 : FAMILY_BOTH;
}

// 区域是否连着 wan：名字是 wan、wan6，或 network 里有它们
bool IsWanZone(const UciSection& section)
{
    const Base::TextView name = FindUciValue(section, "name");
    if (name.Equals(Text("wan")) || name.Equals(Text("wan6"))) {
        return true;
    }
    const UciOption* network = FindOption(section, "network");
    if (network == nullptr) {
        return false;
    }
    size_t valueIndex = 0;
    size_t position = 0;
    Base::TextView word = Text("");
    while (NextWord(*network, valueIndex, position, word)) {
        if (word.Equals(Text("wan")) || word.Equals(Text("wan6"))) {
            return true;
        }
    }
    return false;
}

WanZones FindWanZones(const UciPackage& firewall)
{
    WanZones zones = {};
    Base::TextView defaultInput = Text("");
    for (size_t index = 0; index < firewall.sectionCount; ++index) {
        if (IsType(firewall.sections[index], "defaults")) {
            defaultInput = FindUciValue(firewall.sections[index], "input");
        }
    }
    for (size_t index = 0; index < firewall.sectionCount; ++index) {
        const UciSection& section = firewall.sections[index];
        const Base::TextView name = FindUciValue(section, "name");
        if (!IsType(section, "zone") || name.length == 0 || !IsWanZone(section) || zones.count >= MAX_WAN_ZONES) {
            continue;
        }
        const Base::TextView input = FindUciValue(section, "input");
        zones.names[zones.count] = name;
        zones.inputPolicies[zones.count] = input.length > 0 ? input : defaultInput;
        ++zones.count;
    }
    return zones;
}

bool IsZoneName(const WanZones& zones, Base::TextView name)
{
    for (size_t index = 0; index < zones.count; ++index) {
        if (zones.names[index].Equals(name)) {
            return true;
        }
    }
    return false;
}

// 链名是否是某个 wan 区域的输入链
bool IsZoneInputChain(const WanZones& zones, Base::TextView chain)
{
    for (size_t index = 0; index < zones.count; ++index) {
        const Base::TextView zone = zones.names[index];
        // firewall4：input_<区域>
        if (chain.StartsWith(Text("input_")) && chain.Slice(6, chain.length - 6).Equals(zone)) {
            return true;
        }
        // firewall3：zone_<区域>_input
        if (chain.StartsWith(Text("zone_")) && chain.EndsWith(Text("_input")) && chain.length == zone.length + 11
            && chain.Slice(5, zone.length).Equals(zone)) {
            return true;
        }
    }
    return false;
}

bool HasZoneChain(const FirewallRuleset& ruleset, const WanZones& zones)
{
    for (size_t index = 0; index < ruleset.chains.Count(); ++index) {
        if (IsZoneInputChain(zones, ruleset.chains.At(index).name)) {
            return true;
        }
    }
    return false;
}

// 只按 UCI 判断一个区域对本机端口的处理
Verdict EvaluateZone(const UciPackage& firewall, Base::TextView zone, Base::TextView inputPolicy, bool isTcp, uint16_t port, unsigned family)
{
    bool mayAccept = false;
    for (size_t index = 0; index < firewall.sectionCount; ++index) {
        const UciSection& section = firewall.sections[index];
        const Base::TextView source = FindUciValue(section, "src");
        // 有 dest 的是转发规则，不影响本机端口
        if (!IsType(section, "rule") || FindUciValue(section, "enabled").Equals(Text("0")) || FindOption(section, "dest") != nullptr
            || (!source.Equals(zone) && !source.Equals(Text("*")))) {
            continue;
        }
        const unsigned ruleFamily = RuleFamily(section);
        const PortMatch match = MatchPortOption(section, port);
        if ((ruleFamily & family) == 0 || !MatchProtocol(section, isTcp) || match == PortMatch::NO) {
            continue;
        }
        const Base::TextView target = FindUciValue(section, "target");
        const bool accepts = target.EqualsIgnoreCase(Text("ACCEPT"));
        const bool rejects = target.EqualsIgnoreCase(Text("DROP")) || target.EqualsIgnoreCase(Text("REJECT"));
        const bool isConditional = match == PortMatch::UNCERTAIN || HasOtherOptions(section, PLAIN_RULE_OPTIONS, sizeof(PLAIN_RULE_OPTIONS) / sizeof(PLAIN_RULE_OPTIONS[0]));
        if (isConditional) {
            mayAccept = mayAccept || accepts;
        } else if (accepts) {
            return {Exposure::LIKELY, REASON_RULE_ACCEPT};
        } else if (rejects && (family & ~ruleFamily) == 0) {
            return mayAccept ? Verdict{Exposure::UNKNOWN, REASON_CONDITIONAL} : Verdict{Exposure::UNLIKELY, REASON_RULE_REJECT};
        }
    }
    if (inputPolicy.EqualsIgnoreCase(Text("ACCEPT"))) {
        return {Exposure::LIKELY, REASON_POLICY_ACCEPT};
    }
    if (!inputPolicy.EqualsIgnoreCase(Text("DROP")) && !inputPolicy.EqualsIgnoreCase(Text("REJECT"))) {
        return {Exposure::UNKNOWN, REASON_POLICY_UNKNOWN};
    }
    return mayAccept ? Verdict{Exposure::UNKNOWN, REASON_CONDITIONAL} : Verdict{Exposure::UNLIKELY, REASON_POLICY_REJECT};
}

// 取规则文本里下一个词，空格、逗号和花括号都是分隔符
bool NextRuleWord(Base::TextView text, size_t& position, Base::TextView& word)
{
    while (position < text.length && strchr(" \t,{}", text.data[position]) != nullptr) {
        ++position;
    }
    const size_t start = position;
    while (position < text.length && strchr(" \t,{}", text.data[position]) == nullptr) {
        ++position;
    }
    word = text.Slice(start, position - start);
    return position > start;
}

// 已加载的一条规则是否按目的端口放行；返回 LIKELY、UNKNOWN（带地址条件）或 UNLIKELY（不相关）
Exposure MatchLoadedRule(Base::TextView text, bool isTcp, uint16_t port)
{
    bool hasProtocol = false;
    bool hasPort = false;
    bool accepts = false;
    bool hasCondition = false;
    bool readingPorts = false;
    Base::TextView previous = Text("");
    size_t position = 0;
    Base::TextView word = Text("");
    while (NextRuleWord(text, position, word)) {
        if (readingPorts) {
            uint64_t first = 0;
            uint64_t last = 0;
            if (ParsePortRange(word, first, last)) {
                hasPort = hasPort || (port >= first && port <= last);
                previous = word;
                continue;
            }
            readingPorts = false;
        }
        if (word.Equals(Text("dport")) || word.Equals(Text("--dport")) || word.Equals(Text("--dports"))) {
            readingPorts = !previous.Equals(Text("!"));
        }
        hasProtocol = hasProtocol || word.Equals(Text(isTcp ? "tcp" : "udp"));
        accepts = accepts || word.Equals(Text("accept")) || word.Equals(Text("ACCEPT"));
        hasCondition = hasCondition || word.Equals(Text("saddr")) || word.Equals(Text("daddr")) || word.Equals(Text("-s")) || word.Equals(Text("-d"));
        previous = word;
    }
    if (!hasProtocol || !hasPort || !accepts) {
        return Exposure::UNLIKELY;
    }
    return hasCondition ? Exposure::UNKNOWN : Exposure::LIKELY;
}

// 综合 UCI 与已加载规则判断一个监听所有地址的端口
Verdict EvaluatePort(const ExposureInputs& inputs, const WanZones& zones, bool isTcp, uint16_t port, unsigned family)
{
    Verdict verdict = {Exposure::UNLIKELY, REASON_POLICY_REJECT};
    for (size_t index = 0; index < zones.count; ++index) {
        const Verdict zoneVerdict = EvaluateZone(*inputs.firewall, zones.names[index], zones.inputPolicies[index], isTcp, port, family);
        if (index == 0 || zoneVerdict.exposure > verdict.exposure) {
            verdict = zoneVerdict;
        }
    }
    for (size_t index = 0; index < inputs.ruleset->rules.Count(); ++index) {
        const FirewallRule& rule = inputs.ruleset->rules.At(index);
        // 除区域链外，还检查基础输入链里用户自己加的规则
        if (!IsZoneInputChain(zones, rule.chain) && !rule.chain.Equals(Text("input")) && !rule.chain.Equals(Text("INPUT"))) {
            continue;
        }
        const Exposure loaded = MatchLoadedRule(rule.text, isTcp, port);
        if (loaded > verdict.exposure) {
            verdict = {loaded, loaded == Exposure::LIKELY ? REASON_LOADED_ACCEPT : REASON_CONDITIONAL};
        }
    }
    return verdict;
}

// 缺少判断依据时返回原因，数据齐全时返回 nullptr
const char* MissingReason(const ExposureInputs& inputs, const WanZones& zones)
{
    if (inputs.firewall == nullptr) {
        return REASON_NO_CONFIG;
    }
    if (inputs.ruleset == nullptr) {
        return REASON_NO_RULES;
    }
    if (zones.count == 0) {
        return REASON_NO_ZONE;
    }
    return HasZoneChain(*inputs.ruleset, zones) ? nullptr : REASON_ZONE_NOT_LOADED;
}

Verdict EvaluateSocket(const ExposureInputs& inputs, const WanZones& zones, const ExposureSocket& socket)
{
    const Base::TextView address = socket.address;
    if (address.StartsWith(Text("127.")) || address.Equals(Text("::1")) || address.StartsWith(Text("::ffff:127."))) {
        return {Exposure::UNLIKELY, REASON_LOOPBACK};
    }
    if (address.StartsWith(Text("fe80:")) || address.StartsWith(Text("169.254."))) {
        return {Exposure::UNLIKELY, REASON_LINK_LOCAL};
    }
    const char* missing = MissingReason(inputs, zones);
    if (missing != nullptr) {
        return {Exposure::UNKNOWN, missing};
    }
    const bool isTcp = socket.protocol[0] == 't';
    const bool isSix = socket.protocol[strlen(socket.protocol) - 1] == '6';
    unsigned family = isSix ? FAMILY_IPV6 : FAMILY_IPV4;
    if (address.StartsWith(Text("::ffff:"))) {
        family = FAMILY_IPV4;
    } else if (address.Equals(Text("::"))) {
        // 监听 :: 的套接字通常同时接受 IPv4
        family = FAMILY_BOTH;
    }
    Verdict verdict = EvaluatePort(inputs, zones, isTcp, socket.port, family);
    const bool isWildcard = address.Equals(Text("0.0.0.0")) || address.Equals(Text("::"));
    if (!isWildcard && verdict.exposure == Exposure::LIKELY) {
        verdict = {Exposure::UNKNOWN, REASON_SPECIFIC_ADDRESS};
    }
    return verdict;
}

void WriteEntry(Base::Arena& arena, Json::JsonWriter& writer, const Entry& entry, Progress& progress)
{
    ++progress.total;
    if (progress.written >= MAX_ENTRIES || progress.textBytes >= TEXT_BYTES_LIMIT) {
        progress.isTruncated = true;
        return;
    }
    ++progress.written;
    writer.BeginObject();
    writer.Key("kind");
    writer.Text(Text(entry.isRedirect ? "redirect" : "listener"));
    if (entry.port != 0) {
        writer.Key("port");
        writer.Uint64(entry.port);
        if (entry.portEnd != entry.port) {
            writer.Key("portEnd");
            writer.Uint64(entry.portEnd);
        }
    }
    writer.Key("protocol");
    writer.Text(Text(entry.protocol));
    // 地址来自 /proc 或配置；配置里的值要脱敏
    Base::TextView address = Text("");
    if (!Policy::RedactText(arena, entry.address, address).IsOk()) {
        address = Text(HIDDEN_TEXT);
    }
    writer.Key("address");
    writer.Text(address);
    progress.textBytes += address.length;
    writer.Key("exposure");
    writer.Text(Text(entry.verdict.exposure == Exposure::LIKELY ? "likely" : (entry.verdict.exposure == Exposure::UNLIKELY ? "unlikely" : "unknown")));
    writer.Key("reason");
    writer.Text(Text(entry.verdict.reason));
    if (entry.ruleName.length > 0) {
        Base::TextView name = Text("");
        if (!Policy::RedactText(arena, entry.ruleName, name).IsOk()) {
            name = Text(HIDDEN_TEXT);
        }
        writer.Key("name");
        writer.Text(name);
        progress.textBytes += name.length;
    }
    writer.EndObject();
}

// 写一条端口转发；tcp 和 udp 各一条记录
void WriteRedirect(Base::Arena& arena, const ExposureInputs& inputs, const WanZones& zones, const UciSection& section, Json::JsonWriter& writer, Progress& progress)
{
    const Base::TextView target = FindUciValue(section, "target");
    if (!IsType(section, "redirect") || FindUciValue(section, "enabled").Equals(Text("0"))
        || (target.length > 0 && !target.EqualsIgnoreCase(Text("DNAT"))) || !IsZoneName(zones, FindUciValue(section, "src"))) {
        return;
    }
    const Base::TextView sourcePort = FindUciValue(section, "src_dport");
    // 没有 src_dport 表示转发全部端口
    uint64_t first = 1;
    uint64_t last = MAX_PORT;
    const bool isPortKnown = sourcePort.length == 0 || ParsePortRange(sourcePort, first, last);
    Verdict verdict = {Exposure::LIKELY, REASON_REDIRECT};
    const char* missing = MissingReason(inputs, zones);
    if (missing != nullptr) {
        verdict = {Exposure::UNKNOWN, missing};
    } else if (!isPortKnown || HasOtherOptions(section, PLAIN_REDIRECT_OPTIONS, sizeof(PLAIN_REDIRECT_OPTIONS) / sizeof(PLAIN_REDIRECT_OPTIONS[0]))) {
        verdict = {Exposure::UNKNOWN, REASON_REDIRECT_CONDITIONAL};
    }
    for (int round = 0; round < 2; ++round) {
        const bool isTcp = round == 0;
        if (!MatchProtocol(section, isTcp)) {
            continue;
        }
        Entry entry = {};
        entry.port = isPortKnown ? static_cast<uint16_t>(first) : static_cast<uint16_t>(0);
        entry.portEnd = isPortKnown ? static_cast<uint16_t>(last) : static_cast<uint16_t>(0);
        entry.protocol = isTcp ? "tcp" : "udp";
        entry.address = FindUciValue(section, "dest_ip");
        entry.isRedirect = true;
        entry.verdict = verdict;
        entry.ruleName = FindUciValue(section, "name");
        WriteEntry(arena, writer, entry, progress);
    }
}

// 前面是否已经有相同的监听记录
bool IsRepeated(const ExposureInputs& inputs, size_t position)
{
    const ExposureSocket& current = inputs.sockets[position];
    for (size_t index = 0; index < position; ++index) {
        const ExposureSocket& earlier = inputs.sockets[index];
        if (earlier.port == current.port && strcmp(earlier.protocol, current.protocol) == 0 && earlier.address.Equals(current.address)) {
            return true;
        }
    }
    return false;
}

void WriteFlag(Json::JsonWriter& writer, const char* key, bool value)
{
    writer.Key(key);
    writer.Bool(value);
}
}

void WriteExposureReport(Base::Arena& arena, const ExposureInputs& inputs, Json::JsonWriter& writer)
{
    writer.Key("limitation");
    writer.Text(Text(LIMITATION_TEXT));
    WriteFlag(writer, "listenersRead", inputs.socketsRead);
    WriteFlag(writer, "firewallConfigRead", inputs.firewall != nullptr);
    WriteFlag(writer, "firewallRulesRead", inputs.ruleset != nullptr);
    const WanZones zones = inputs.firewall != nullptr ? FindWanZones(*inputs.firewall) : WanZones{};
    Progress progress = {0, 0, 0, inputs.ruleset != nullptr && inputs.ruleset->isTruncated};
    writer.Key("entries");
    writer.BeginArray();
    // 端口转发放在前面，数量少且最重要
    if (inputs.firewall != nullptr) {
        for (size_t index = 0; index < inputs.firewall->sectionCount; ++index) {
            WriteRedirect(arena, inputs, zones, inputs.firewall->sections[index], writer, progress);
        }
    }
    for (size_t index = 0; index < inputs.socketCount; ++index) {
        if (inputs.sockets[index].port == 0 || IsRepeated(inputs, index)) {
            continue;
        }
        const ExposureSocket& socket = inputs.sockets[index];
        Entry entry = {};
        entry.port = socket.port;
        entry.portEnd = socket.port;
        entry.protocol = socket.protocol;
        entry.address = socket.address;
        entry.verdict = EvaluateSocket(inputs, zones, socket);
        WriteEntry(arena, writer, entry, progress);
    }
    writer.EndArray();
    writer.Key("totalCount");
    writer.Uint64(progress.total);
    WriteFlag(writer, "truncated", progress.isTruncated);
}

}
