// QoS 信息实现：tc 输出的两种解析，以及 QoS 配置的报告。
// SPDX-License-Identifier: GPL-3.0-only
// JSON 字段依据 iproute2 的 tc/tc_qdisc.c、tc/tc_util.c、tc/q_cake.c；配置项依据各软件包的默认配置文件。

#include "Platform/QosReport.h"

#include "Json/JsonValue.h"
#include "Json/JsonWriter.h"
#include "Policy/Redactor.h"

#include <string.h>

namespace Platform {

namespace {
// 写入配置时的数量与文本上限
const size_t MAX_CONFIG_ENTRIES = 128;
const size_t MAX_LIST_VALUES = 32;
const size_t TEXT_BUDGET_BYTES = 120000;

const char* const NOT_JSON_MESSAGE = "tc output is not a JSON array";
const char* const NO_QDISC_MESSAGE = "tc output has no qdisc lines";
const char* const OUT_OF_MEMORY_MESSAGE = "out of request memory";
const char* const MASKED_TEXT = "***";

// 一种 QoS 软件包；rateUnit 为 nullptr 表示单位写在选项值里
struct ConfigKind { const char* name; const char* rateUnit; };

const ConfigKind CONFIG_KINDS[] = {
    {"sqm", "kbit/s"},
    {"qos", "kbit/s"},
    {"qosify", nullptr},
    {"nft-qos", nullptr},
    {"eqos", "Mbit/s"},
};

// 只输出这些类型的节
const char* const SECTION_TYPES[] = {"queue", "interface", "device", "default", "download", "upload", "client", "eqos"};

// 只输出这些与限速有关的选项
const char* const OPTION_NAMES[] = {
    "enabled", "disabled", "interface", "name", "download", "upload", "qdisc", "script", "linklayer",
    "overhead", "bandwidth", "bandwidth_up", "bandwidth_down", "mode", "ip", "ipaddr", "macaddr", "hostname",
    "rate", "unit", "drate", "urate", "drunit", "urunit", "limit_enable", "limit_type", "limit_mac_enable",
    "priority_enable", "static_rate_dl", "static_rate_ul", "static_unit_dl", "static_unit_ul",
    "dynamic_bw_up", "dynamic_bw_down",
};

Base::TextView View(const char* text)
{
    return Base::TextView::FromCString(text);
}

// 复制文本到 arena；空文本得到空视图，内存不足返回 false
bool Copy(Base::Arena& arena, Base::TextView text, Base::TextView& copied)
{
    copied = View("");
    if (text.length == 0) {
        return true;
    }
    char* target = static_cast<char*>(arena.Allocate(text.length, 1));
    if (target == nullptr) {
        return false;
    }
    memcpy(target, text.data, text.length);
    copied.data = target;
    copied.length = text.length;
    return true;
}

QdiscInfo EmptyQdisc()
{
    QdiscInfo info = {};
    info.device = View("");
    info.kind = View("");
    info.handle = View("");
    info.parent = View("");
    info.bandwidthText = View("");
    return info;
}

// 取非负整数成员
bool ReadCounter(const Json::JsonValue& object, const char* name, uint64_t& value)
{
    Json::JsonValue member;
    int64_t number = 0;
    if (!object.FindMember(name, member) || !member.GetInt64(number) || number < 0) {
        return false;
    }
    value = static_cast<uint64_t>(number);
    return true;
}

// 取文本成员并复制；成员缺失时保持原值，内存不足返回 false
bool ReadMemberText(Base::Arena& arena, const Json::JsonValue& object, const char* name, Base::TextView& value)
{
    Json::JsonValue member;
    Base::TextView text;
    if (!object.FindMember(name, member) || !member.GetText(text)) {
        return true;
    }
    return Copy(arena, text, value);
}

// 把一个 JSON 对象转成 qdisc；内存不足返回 false
bool ReadJsonQdisc(Base::Arena& arena, const Json::JsonValue& object, QdiscInfo& info)
{
    if (!ReadMemberText(arena, object, "dev", info.device) || !ReadMemberText(arena, object, "kind", info.kind)
        || !ReadMemberText(arena, object, "handle", info.handle) || !ReadMemberText(arena, object, "parent", info.parent)) {
        return false;
    }
    Json::JsonValue member;
    bool isRoot = false;
    if (object.FindMember("root", member) && member.GetBool(isRoot)) {
        info.isRoot = isRoot;
    }
    info.hasStats = ReadCounter(object, "bytes", info.bytes) && ReadCounter(object, "packets", info.packets);
    // 这三项缺失时保持 0
    (void)ReadCounter(object, "drops", info.drops);
    (void)ReadCounter(object, "overlimits", info.overlimits);
    (void)ReadCounter(object, "requeues", info.requeues);
    Json::JsonValue options;
    if (object.FindMember("options", options)) {
        info.hasBandwidthBytes = ReadCounter(options, "bandwidth", info.bandwidthBytesPerSecond);
        if (!ReadMemberText(arena, options, "bandwidth", info.bandwidthText)) {
            return false;
        }
    }
    return true;
}

// 从 rest 开头取下一个以空白分隔的词；没有时返回长度 0 的视图
Base::TextView NextWord(Base::TextView& rest)
{
    size_t start = 0;
    while (start < rest.length && (rest.data[start] == ' ' || rest.data[start] == '\t')) {
        ++start;
    }
    size_t end = start;
    while (end < rest.length && rest.data[end] != ' ' && rest.data[end] != '\t') {
        ++end;
    }
    const Base::TextView word = rest.Slice(start, end - start);
    rest = rest.Slice(end, rest.length - end);
    return word;
}

// 去掉结尾的 ',' 和 ')' 后解析数字
bool ParseCounterWord(Base::TextView word, uint64_t& value)
{
    while (word.length > 0 && (word.data[word.length - 1] == ',' || word.data[word.length - 1] == ')')) {
        --word.length;
    }
    return word.ParseUint64(value);
}

// 解析 "qdisc KIND HANDLE [dev X] root|parent P ..." 一行（已去掉 "qdisc"）
bool ReadTextHeader(Base::Arena& arena, Base::TextView rest, QdiscInfo& info)
{
    if (!Copy(arena, NextWord(rest), info.kind) || !Copy(arena, NextWord(rest), info.handle)) {
        return false;
    }
    for (Base::TextView word = NextWord(rest); word.length > 0; word = NextWord(rest)) {
        if (word.Equals(View("dev"))) {
            if (!Copy(arena, NextWord(rest), info.device)) {
                return false;
            }
        } else if (word.Equals(View("root"))) {
            info.isRoot = true;
        } else if (word.Equals(View("parent"))) {
            if (!Copy(arena, NextWord(rest), info.parent)) {
                return false;
            }
        } else if (word.Equals(View("bandwidth"))) {
            if (!Copy(arena, NextWord(rest), info.bandwidthText)) {
                return false;
            }
        } else if (word.Equals(View("unlimited"))) {
            info.bandwidthText = View("unlimited");
        }
    }
    return true;
}

// 解析 "Sent B bytes P pkt (dropped D, overlimits O requeues R)"（已去掉 "Sent"）
void ReadTextStats(Base::TextView rest, QdiscInfo& info)
{
    if (!ParseCounterWord(NextWord(rest), info.bytes) || !NextWord(rest).Equals(View("bytes"))
        || !ParseCounterWord(NextWord(rest), info.packets)) {
        return;
    }
    info.hasStats = true;
    for (Base::TextView word = NextWord(rest); word.length > 0; word = NextWord(rest)) {
        uint64_t* target = nullptr;
        if (word.Equals(View("(dropped"))) {
            target = &info.drops;
        } else if (word.Equals(View("overlimits"))) {
            target = &info.overlimits;
        } else if (word.Equals(View("requeues"))) {
            target = &info.requeues;
        }
        if (target != nullptr) {
            // 解析失败时保持 0
            (void)ParseCounterWord(NextWord(rest), *target);
        }
    }
}

bool IsTrueText(Base::TextView value)
{
    return value.Equals(View("1")) || value.Equals(View("yes")) || value.Equals(View("on"))
        || value.Equals(View("true")) || value.Equals(View("enabled"));
}

bool IsListed(Base::TextView text, const char* const* list, size_t count)
{
    for (size_t index = 0; index < count; ++index) {
        if (text.Equals(View(list[index]))) {
            return true;
        }
    }
    return false;
}

bool IsWantedSection(const UciSection& section)
{
    return IsListed(section.type, SECTION_TYPES, sizeof(SECTION_TYPES) / sizeof(SECTION_TYPES[0]));
}

// 判断节是否启用；这种节没有启用开关时返回 false
bool ReadSectionEnabled(const ConfigKind& kind, const UciSection& section, bool& enabled)
{
    const Base::TextView kindName = View(kind.name);
    if (kindName.Equals(View("qosify"))) {
        if (!section.type.Equals(View("interface")) && !section.type.Equals(View("device"))) {
            return false;
        }
        enabled = !IsTrueText(FindUciValue(section, "disabled"));
        return true;
    }
    if (kindName.Equals(View("nft-qos"))) {
        if (!section.type.Equals(View("default"))) {
            return false;
        }
        enabled = IsTrueText(FindUciValue(section, "limit_enable")) || IsTrueText(FindUciValue(section, "limit_mac_enable"))
            || IsTrueText(FindUciValue(section, "priority_enable"));
        return true;
    }
    const bool hasSwitch = (kindName.Equals(View("sqm")) && section.type.Equals(View("queue")))
        || (kindName.Equals(View("qos")) && section.type.Equals(View("interface")))
        || (kindName.Equals(View("eqos")) && section.type.Equals(View("eqos")));
    if (!hasSwitch) {
        return false;
    }
    enabled = IsTrueText(FindUciValue(section, "enabled"));
    return true;
}

// 脱敏后写一个来自设备的文本
void WriteDeviceText(Base::Arena& arena, Json::JsonWriter& result, Base::TextView name, Base::TextView value, size_t& textBytes)
{
    Base::TextView safe;
    if (!Policy::RedactNamedValue(arena, name, value, safe).IsOk()) {
        safe = View(MASKED_TEXT);
    }
    result.Text(safe);
    textBytes += safe.length;
}

void WriteOptions(Base::Arena& arena, const UciSection& section, Json::JsonWriter& result, size_t& textBytes, bool& truncated)
{
    result.Key("options");
    result.BeginObject();
    for (size_t index = 0; index < section.optionCount; ++index) {
        const UciOption& option = section.options[index];
        // 只有与固定名单相同的名字才能作为成员名
        for (size_t known = 0; known < sizeof(OPTION_NAMES) / sizeof(OPTION_NAMES[0]); ++known) {
            if (!option.name.Equals(View(OPTION_NAMES[known]))) {
                continue;
            }
            result.Key(OPTION_NAMES[known]);
            if (option.isList) {
                result.BeginArray();
                for (size_t item = 0; item < option.valueCount; ++item) {
                    if (item >= MAX_LIST_VALUES || textBytes >= TEXT_BUDGET_BYTES) {
                        truncated = true;
                        break;
                    }
                    WriteDeviceText(arena, result, option.name, option.values[item], textBytes);
                }
                result.EndArray();
            } else {
                WriteDeviceText(arena, result, option.name, option.valueCount > 0 ? option.values[0] : View(""), textBytes);
            }
            break;
        }
    }
    result.EndObject();
}

void WritePackage(Base::Arena& arena, const ConfigKind& kind, const UciPackage& package, Json::JsonWriter& result,
    size_t& entryCount, size_t& totalEntries, size_t& textBytes, bool& truncated)
{
    bool packageEnabled = false;
    for (size_t index = 0; index < package.sectionCount; ++index) {
        bool enabled = false;
        if (ReadSectionEnabled(kind, package.sections[index], enabled) && enabled) {
            packageEnabled = true;
        }
    }
    result.Key("readable");
    result.Bool(true);
    result.Key("enabled");
    result.Bool(packageEnabled);
    if (kind.rateUnit != nullptr) {
        result.Key("rateUnit");
        result.Text(View(kind.rateUnit));
    }
    result.Key("entries");
    result.BeginArray();
    for (size_t index = 0; index < package.sectionCount; ++index) {
        const UciSection& section = package.sections[index];
        if (!IsWantedSection(section)) {
            continue;
        }
        ++totalEntries;
        if (entryCount >= MAX_CONFIG_ENTRIES || textBytes >= TEXT_BUDGET_BYTES) {
            truncated = true;
            continue;
        }
        ++entryCount;
        result.BeginObject();
        result.Key("section");
        WriteDeviceText(arena, result, View("section"), section.name, textBytes);
        result.Key("type");
        WriteDeviceText(arena, result, View("type"), section.type, textBytes);
        bool enabled = false;
        if (ReadSectionEnabled(kind, section, enabled)) {
            result.Key("enabled");
            result.Bool(enabled);
        }
        WriteOptions(arena, section, result, textBytes, truncated);
        result.EndObject();
    }
    result.EndArray();
}
}

Base::Status ParseQdiscJson(Base::Arena& arena, Base::TextView text, Base::Array<QdiscInfo>& qdiscs)
{
    Json::JsonDocument document;
    if (!document.Parse(text.Trim()).IsOk() || document.Root().Type() != Json::JsonType::ARRAY) {
        return Base::Status::Fail(Base::StatusCode::INVALID_ARGUMENT, NOT_JSON_MESSAGE);
    }
    const Json::JsonValue root = document.Root();
    for (size_t index = 0; index < root.ItemCount(); ++index) {
        Json::JsonValue item;
        if (!root.ItemAt(index, item) || item.Type() != Json::JsonType::OBJECT) {
            continue;
        }
        QdiscInfo info = EmptyQdisc();
        if (!ReadJsonQdisc(arena, item, info)) {
            return Base::Status::Fail(Base::StatusCode::UNAVAILABLE, OUT_OF_MEMORY_MESSAGE);
        }
        if (info.kind.length == 0) {
            continue;
        }
        const Base::Status status = qdiscs.Push(info);
        if (!status.IsOk()) {
            return status;
        }
    }
    return Base::Status::Ok();
}

Base::Status ParseQdiscText(Base::Arena& arena, Base::TextView text, Base::Array<QdiscInfo>& qdiscs)
{
    Base::TextView rest = text;
    QdiscInfo current = EmptyQdisc();
    bool hasCurrent = false;
    while (rest.length > 0) {
        size_t newline = 0;
        const bool found = rest.Find(View("\n"), newline);
        Base::TextView line = rest.Slice(0, found ? newline : rest.length).Trim();
        rest = rest.Slice(found ? newline + 1 : rest.length, rest.length);
        const Base::TextView first = NextWord(line);
        if (first.Equals(View("qdisc"))) {
            if (hasCurrent) {
                const Base::Status status = qdiscs.Push(current);
                if (!status.IsOk()) {
                    return status;
                }
            }
            current = EmptyQdisc();
            if (!ReadTextHeader(arena, line, current)) {
                return Base::Status::Fail(Base::StatusCode::UNAVAILABLE, OUT_OF_MEMORY_MESSAGE);
            }
            hasCurrent = current.kind.length > 0;
        } else if (hasCurrent && first.Equals(View("Sent"))) {
            ReadTextStats(line, current);
        }
    }
    if (hasCurrent) {
        const Base::Status status = qdiscs.Push(current);
        if (!status.IsOk()) {
            return status;
        }
    }
    if (qdiscs.Count() == 0 && text.Trim().length > 0) {
        return Base::Status::Fail(Base::StatusCode::INVALID_ARGUMENT, NO_QDISC_MESSAGE);
    }
    return Base::Status::Ok();
}

void WriteQosConfigs(Base::Arena& arena, const UciDirectories& directories, Json::JsonWriter& result, size_t& textBytes, bool& truncated)
{
    size_t entryCount = 0;
    size_t totalEntries = 0;
    result.Key("configs");
    result.BeginArray();
    for (size_t index = 0; index < sizeof(CONFIG_KINDS) / sizeof(CONFIG_KINDS[0]); ++index) {
        const ConfigKind& kind = CONFIG_KINDS[index];
        UciPackage package = {};
        const Base::Status status = ReadUciPackage(arena, directories, View(kind.name), false, package);
        // 没有这个配置文件时不列出
        if (status.code == Base::StatusCode::NOT_FOUND) {
            continue;
        }
        result.BeginObject();
        result.Key("name");
        result.Text(View(kind.name));
        if (status.IsOk()) {
            WritePackage(arena, kind, package, result, entryCount, totalEntries, textBytes, truncated);
        } else {
            result.Key("readable");
            result.Bool(false);
        }
        result.EndObject();
    }
    result.EndArray();
    result.Key("totalConfigEntries");
    result.Uint64(totalEntries);
}

}
