// 多线路状态实现。回复字段依据 openwrt/packages 的 net/mwan3：
// SPDX-License-Identifier: GPL-3.0-only
// 23.05、24.10 的 files/usr/libexec/rpcd/mwan3 和较新版本的 files/usr/share/rpcd/ucode/mwan3。

#include "Platform/MultiwanReport.h"

#include "Json/JsonValue.h"
#include "Json/JsonWriter.h"
#include "Policy/Redactor.h"

#include <stddef.h>
#include <stdint.h>

namespace Platform {

namespace {
// 数量与文本上限
const size_t MAX_INTERFACES = 64;
const size_t MAX_TRACK_TARGETS = 16;
const size_t MAX_POLICIES = 64;
const size_t MAX_MEMBERS = 32;
const size_t TEXT_BUDGET_BYTES = 120000;

const char* const BAD_REPLY_MESSAGE = "unexpected mwan3 status reply";
const char* const MASKED_TEXT = "***";

// 回复里的成员名与报告里的成员名
struct FieldName { const char* source; const char* target; };

const FieldName INTERFACE_TEXTS[] = {{"status", "status"}, {"tracking", "tracking"}};
const FieldName INTERFACE_FLAGS[] = {{"enabled", "enabled"}, {"up", "up"}, {"running", "running"}};
const FieldName INTERFACE_NUMBERS[] = {
    {"online", "onlineSeconds"}, {"offline", "offlineSeconds"}, {"uptime", "uptimeSeconds"},
    {"age", "ageSeconds"}, {"score", "score"}, {"lost", "lost"}, {"turn", "turn"},
};
const FieldName TARGET_TEXTS[] = {{"ip", "ip"}, {"status", "status"}};
const FieldName TARGET_NUMBERS[] = {{"latency", "latencyMs"}, {"packetloss", "packetLossPercent"}};

const char* const FAMILIES[] = {"ipv4", "ipv6"};

// 写入过程中累计的状态
struct WriteState {
    Base::Arena& arena;
    Json::JsonWriter& result;
    size_t textBytes;
    bool truncated;
};

Base::TextView View(const char* text)
{
    return Base::TextView::FromCString(text);
}

// 脱敏后写一个来自设备的文本
void WriteDeviceText(WriteState& state, Base::TextView value)
{
    Base::TextView safe;
    if (!Policy::RedactText(state.arena, value, safe).IsOk()) {
        safe = View(MASKED_TEXT);
    }
    state.result.Text(safe);
    state.textBytes += safe.length;
}

void WriteTexts(WriteState& state, const Json::JsonValue& object, const FieldName* fields, size_t fieldCount)
{
    for (size_t index = 0; index < fieldCount; ++index) {
        Json::JsonValue member;
        Base::TextView text;
        if (object.FindMember(fields[index].source, member) && member.GetText(text)) {
            state.result.Key(fields[index].target);
            WriteDeviceText(state, text);
        }
    }
}

void WriteNumbers(WriteState& state, const Json::JsonValue& object, const FieldName* fields, size_t fieldCount)
{
    for (size_t index = 0; index < fieldCount; ++index) {
        Json::JsonValue member;
        int64_t number = 0;
        if (object.FindMember(fields[index].source, member) && member.GetInt64(number)) {
            state.result.Key(fields[index].target);
            state.result.Int64(number);
        }
    }
}

void WriteTargets(WriteState& state, const Json::JsonValue& interfaceObject)
{
    Json::JsonValue targets;
    if (!interfaceObject.FindMember("track_ip", targets) || targets.Type() != Json::JsonType::ARRAY) {
        return;
    }
    state.result.Key("trackTargets");
    state.result.BeginArray();
    size_t written = 0;
    for (size_t index = 0; index < targets.ItemCount(); ++index) {
        Json::JsonValue target;
        if (!targets.ItemAt(index, target) || target.Type() != Json::JsonType::OBJECT) {
            continue;
        }
        if (written >= MAX_TRACK_TARGETS || state.textBytes >= TEXT_BUDGET_BYTES) {
            state.truncated = true;
            break;
        }
        ++written;
        state.result.BeginObject();
        WriteTexts(state, target, TARGET_TEXTS, sizeof(TARGET_TEXTS) / sizeof(TARGET_TEXTS[0]));
        WriteNumbers(state, target, TARGET_NUMBERS, sizeof(TARGET_NUMBERS) / sizeof(TARGET_NUMBERS[0]));
        state.result.EndObject();
    }
    state.result.EndArray();
}

void WriteInterface(WriteState& state, Base::TextView name, const Json::JsonValue& object)
{
    state.result.BeginObject();
    state.result.Key("name");
    WriteDeviceText(state, name);
    WriteTexts(state, object, INTERFACE_TEXTS, sizeof(INTERFACE_TEXTS) / sizeof(INTERFACE_TEXTS[0]));
    for (size_t index = 0; index < sizeof(INTERFACE_FLAGS) / sizeof(INTERFACE_FLAGS[0]); ++index) {
        Json::JsonValue member;
        bool flag = false;
        if (object.FindMember(INTERFACE_FLAGS[index].source, member) && member.GetBool(flag)) {
            state.result.Key(INTERFACE_FLAGS[index].target);
            state.result.Bool(flag);
        }
    }
    WriteNumbers(state, object, INTERFACE_NUMBERS, sizeof(INTERFACE_NUMBERS) / sizeof(INTERFACE_NUMBERS[0]));
    WriteTargets(state, object);
    state.result.EndObject();
}

// 写一个策略的成员列表
void WriteMembers(WriteState& state, const Json::JsonValue& members)
{
    state.result.Key("members");
    state.result.BeginArray();
    size_t written = 0;
    for (size_t index = 0; index < members.ItemCount(); ++index) {
        Json::JsonValue member;
        if (!members.ItemAt(index, member) || member.Type() != Json::JsonType::OBJECT) {
            continue;
        }
        if (written >= MAX_MEMBERS || state.textBytes >= TEXT_BUDGET_BYTES) {
            state.truncated = true;
            break;
        }
        ++written;
        state.result.BeginObject();
        Json::JsonValue value;
        Base::TextView text;
        if (member.FindMember("interface", value) && value.GetText(text)) {
            state.result.Key("interface");
            WriteDeviceText(state, text);
        }
        // 比例在新版本里可能是小数，只接受数字
        if (member.FindMember("percent", value)
            && (value.Type() == Json::JsonType::INTEGER || value.Type() == Json::JsonType::NUMBER)) {
            state.result.Key("percent");
            // 数字写入的错误由 writer 保存
            (void)value.WriteTo(state.result);
        }
        state.result.EndObject();
    }
    state.result.EndArray();
}

// 写出两个地址族的策略，返回策略总数
size_t WritePolicies(WriteState& state, const Json::JsonValue& policies)
{
    size_t total = 0;
    size_t written = 0;
    for (size_t index = 0; index < sizeof(FAMILIES) / sizeof(FAMILIES[0]); ++index) {
        Json::JsonValue family;
        if (!policies.FindMember(FAMILIES[index], family)) {
            continue;
        }
        Json::JsonMemberCursor cursor(family);
        Base::TextView name;
        Json::JsonValue members;
        while (cursor.Next(name, members)) {
            ++total;
            if (written >= MAX_POLICIES || state.textBytes >= TEXT_BUDGET_BYTES) {
                state.truncated = true;
                continue;
            }
            ++written;
            state.result.BeginObject();
            state.result.Key("name");
            WriteDeviceText(state, name);
            state.result.Key("family");
            state.result.Text(View(FAMILIES[index]));
            WriteMembers(state, members);
            state.result.EndObject();
        }
    }
    return total;
}
}

Base::Status WriteMultiwanStatus(Base::Arena& arena, Base::TextView interfacesReply, Base::TextView policiesReply,
    Json::JsonWriter& result)
{
    Json::JsonDocument interfacesDocument;
    Json::JsonValue interfaces;
    if (!interfacesDocument.Parse(interfacesReply).IsOk() || !interfacesDocument.Root().FindMember("interfaces", interfaces)
        || interfaces.Type() != Json::JsonType::OBJECT) {
        return Base::Status::Fail(Base::StatusCode::UNAVAILABLE, BAD_REPLY_MESSAGE);
    }
    Json::JsonDocument policiesDocument;
    Json::JsonValue policies;
    const bool hasPolicies = policiesDocument.Parse(policiesReply).IsOk()
        && policiesDocument.Root().FindMember("policies", policies) && policies.Type() == Json::JsonType::OBJECT;

    WriteState state = {arena, result, 0, false};
    size_t total = 0;
    size_t written = 0;
    result.Key("interfaces");
    result.BeginArray();
    Json::JsonMemberCursor cursor(interfaces);
    Base::TextView name;
    Json::JsonValue object;
    while (cursor.Next(name, object)) {
        ++total;
        if (written >= MAX_INTERFACES || state.textBytes >= TEXT_BUDGET_BYTES) {
            state.truncated = true;
            continue;
        }
        ++written;
        WriteInterface(state, name, object);
    }
    result.EndArray();
    result.Key("totalInterfaces");
    result.Uint64(total);

    result.Key("policiesAvailable");
    result.Bool(hasPolicies);
    result.Key("policies");
    result.BeginArray();
    const size_t totalPolicies = hasPolicies ? WritePolicies(state, policies) : 0;
    result.EndArray();
    result.Key("totalPolicies");
    result.Uint64(totalPolicies);
    result.Key("truncated");
    result.Bool(state.truncated);
    return Base::Status::Ok();
}

}
