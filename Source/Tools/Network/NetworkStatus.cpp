// network_status 工具：读取网络接口状态、地址、路由、DNS 与设备流量计数。
// SPDX-License-Identifier: GPL-3.0-only

#include "Tools/Tool.h"

#include "Base/Arena.h"
#include "Base/Array.h"
#include "Base/Status.h"
#include "Base/TextBuffer.h"
#include "Base/TextView.h"
#include "Json/JsonValue.h"
#include "Json/JsonWriter.h"
#include "Platform/UbusClient.h"
#include "Policy/Redactor.h"
#include "Tools/ToolSupport.h"

#include <stddef.h>
#include <stdint.h>
#include <string.h>

namespace Tools::NetworkStatus {

namespace {
// 允许的参数个数
const size_t ALLOWED_ARGUMENT_COUNT = 1;

// 参数长度上限
const size_t MAX_INTERFACE_NAME_BYTES = 64;

// 接口与设备数量上限
const size_t MAX_INTERFACE_COUNT = 128;
const size_t MAX_DEVICE_COUNT = 256;
const size_t MAX_ROUTE_COUNT = 64;
const size_t MAX_BRIDGE_MEMBER_COUNT = 64;

// 设备文本的字节上限
const size_t MAX_TEXT_BYTES = 120000;

// 大块数据的局部内存池：块大小与总量上限
const size_t REQUEST_CHUNK_BYTES = 65536;
const size_t REQUEST_MAX_BYTES = 8388608;

// 可用性检查用的内存池：块大小与总量上限
const size_t AVAILABILITY_CHUNK_BYTES = 16384;
const size_t AVAILABILITY_MAX_BYTES = 2097152;

// ubus 单次调用的超时上限与回复长度上限
const int UBUS_TIMEOUT_MS = 5000;
const size_t REPLY_LIMIT = 1048576;

// ubus 对象与方法
const char* const UBUS_INTERFACE_OBJECT = "network.interface";
const char* const UBUS_INTERFACE_METHOD = "dump";
const char* const UBUS_DEVICE_OBJECT = "network.device";
const char* const UBUS_DEVICE_METHOD = "status";

// 允许的参数名
const char* const INTERFACE_ARGUMENT = "interface";

// 失败时的英文说明
const char* const DEADLINE_REACHED_MESSAGE = "deadline reached";
const char* const INTERFACE_NOT_FOUND_MESSAGE = "interface not found";
const char* const UNEXPECTED_REPLY_MESSAGE = "unexpected network interface reply";
const char* const OUT_OF_MEMORY_MESSAGE = "out of request memory";
const char* const REDACT_FAILED_TEXT = "***";

// 设备流量计数的成员名：回复里的名字与输出里的名字
struct StatisticsField {
    const char* jsonName;
    const char* outputName;
};

const StatisticsField STATISTICS_FIELDS[] = {
    {"rx_bytes", "rxBytes"},
    {"rx_packets", "rxPackets"},
    {"rx_errors", "rxErrors"},
    {"rx_dropped", "rxDropped"},
    {"tx_bytes", "txBytes"},
    {"tx_packets", "txPackets"},
    {"tx_errors", "txErrors"},
    {"tx_dropped", "txDropped"},
    {"collisions", "collisions"},
    {"rx_crc_errors", "rxCrcErrors"},
};

const size_t STATISTICS_FIELD_COUNT = sizeof(STATISTICS_FIELDS) / sizeof(STATISTICS_FIELDS[0]);

// 地址数组的成员名
const char* const ADDRESS_ARRAY_NAMES[] = {"ipv4-address", "ipv6-address"};
const size_t ADDRESS_ARRAY_COUNT = sizeof(ADDRESS_ARRAY_NAMES) / sizeof(ADDRESS_ARRAY_NAMES[0]);

// 空文本
Base::TextView EmptyView()
{
    return Base::TextView::FromCString("");
}

// 单次 ubus 调用的剩余超时；期限已到时返回 0
int RemainingTimeoutMs(int64_t deadlineMs)
{
    return Tools::RemainingTimeoutMs(deadlineMs, UBUS_TIMEOUT_MS);
}

// 从 JSON 对象里取文本成员；成员不存在或不是文本时返回 false
bool FindTextMember(const Json::JsonValue& object, const char* name, Base::TextView& value)
{
    Json::JsonValue member;
    if (!object.FindMember(name, member)) {
        return false;
    }
    return member.GetText(value);
}

// 从 JSON 对象里取整数成员；成员不存在或不是整数时返回 false
bool FindIntMember(const Json::JsonValue& object, const char* name, int64_t& value)
{
    Json::JsonValue member;
    if (!object.FindMember(name, member)) {
        return false;
    }
    return member.GetInt64(value);
}

// 从 JSON 对象里取布尔成员；成员不存在或不是布尔时返回 false
bool FindBoolMember(const Json::JsonValue& object, const char* name, bool& value)
{
    Json::JsonValue member;
    if (!object.FindMember(name, member)) {
        return false;
    }
    return member.GetBool(value);
}

// 从 JSON 对象里取数组成员；成员不存在或不是数组时返回 false
bool FindArrayMember(const Json::JsonValue& object, const char* name, Json::JsonValue& value)
{
    if (!object.FindMember(name, value)) {
        return false;
    }
    return value.Type() == Json::JsonType::ARRAY;
}

// 累计设备文本字节数，溢出时记为 SIZE_MAX
void AddTextBytes(size_t& textBytes, size_t count)
{
    if (count > SIZE_MAX - textBytes) {
        textBytes = SIZE_MAX;
    } else {
        textBytes += count;
    }
}

// 写一段设备文本的值：先遮蔽，遮蔽失败时写 "***"；文本字节数已到上限时不写并返回 false
bool WriteDeviceTextValue(Json::JsonWriter& writer, Base::Arena& arena, Base::TextView text, size_t& textBytes)
{
    if (textBytes >= MAX_TEXT_BYTES) {
        return false;
    }
    Base::TextView redacted;
    if (!Policy::RedactText(arena, text, redacted).IsOk() || redacted.data == nullptr) {
        redacted = Base::TextView::FromCString(REDACT_FAILED_TEXT);
    }
    writer.Text(redacted);
    AddTextBytes(textBytes, redacted.length);
    return true;
}

// 写一个设备文本成员；文本字节数已到上限时不写并返回 false
bool WriteDeviceTextMember(Json::JsonWriter& writer, Base::Arena& arena, const char* key, Base::TextView text,
    size_t& textBytes)
{
    if (textBytes >= MAX_TEXT_BYTES) {
        return false;
    }
    writer.Key(key);
    (void)WriteDeviceTextValue(writer, arena, text, textBytes);
    return true;
}

// 写一个纯文本成员（名字、固定选项、MAC 或 IP），不经过遮蔽
void WritePlainMember(Json::JsonWriter& writer, const char* key, Base::TextView text)
{
    writer.Key(key);
    writer.Text(text);
}

// 写一个可选整数成员；成员不存在时省略
void WriteOptionalIntMember(Json::JsonWriter& writer, const char* key, const Json::JsonValue& object,
    const char* name)
{
    int64_t value = 0;
    if (FindIntMember(object, name, value)) {
        writer.Key(key);
        writer.Int64(value);
    }
}

// 写一个可选布尔成员；成员不存在时省略
void WriteOptionalBoolMember(Json::JsonWriter& writer, const char* key, const Json::JsonValue& object,
    const char* name)
{
    bool value = false;
    if (FindBoolMember(object, name, value)) {
        writer.Key(key);
        writer.Bool(value);
    }
}

// 把 "地址" 与掩码（或掩码长度）拼成 "地址/掩码"，写入 arena；失败返回 false
bool JoinAddressPrefix(Base::Arena& arena, Base::TextView address, Base::TextView suffix, Base::TextView& joined)
{
    if (address.data == nullptr || suffix.data == nullptr) {
        return false;
    }
    if (address.length > SIZE_MAX - 1 - suffix.length) {
        return false;
    }
    const size_t totalLength = address.length + 1 + suffix.length;
    char* block = static_cast<char*>(arena.Allocate(totalLength + 1, 1));
    if (block == nullptr) {
        return false;
    }
    memcpy(block, address.data, address.length);
    block[address.length] = '/';
    memcpy(block + address.length + 1, suffix.data, suffix.length);
    block[totalLength] = '\0';
    joined.data = block;
    joined.length = totalLength;
    return true;
}

// 把整数写成文本放在 arena 里；内存不足返回 false
bool IntToText(Base::Arena& arena, int64_t value, Base::TextView& text)
{
    Base::TextBuffer buffer(arena, 32);
    if (!buffer.AppendInt64(value).IsOk()) {
        return false;
    }
    text = buffer.View();
    return true;
}

// 把 "地址" 与整数掩码拼成 "地址/掩码"；失败返回 false
bool JoinAddressAndMask(Base::Arena& arena, Base::TextView address, int64_t mask, Base::TextView& joined)
{
    Base::TextView maskText;
    if (!IntToText(arena, mask, maskText)) {
        return false;
    }
    return JoinAddressPrefix(arena, address, maskText, joined);
}

// 把文本数组里的文本项加入列表，最多 maximumCount 个
bool CollectTextItems(const Json::JsonValue& array, Base::Array<Base::TextView>& items, size_t maximumCount)
{
    const size_t itemCount = array.ItemCount();
    for (size_t index = 0; index < itemCount && items.Count() < maximumCount; ++index) {
        Json::JsonValue item;
        Base::TextView text;
        if (!array.ItemAt(index, item) || !item.GetText(text)) {
            continue;
        }
        if (!items.Push(text).IsOk()) {
            return false;
        }
    }
    return true;
}

// 把文本列表写成遮蔽后的 JSON 文本数组；没有内容或文本字节数已到上限时返回 false
bool WriteTextListMember(Json::JsonWriter& writer, Base::Arena& arena, const char* key,
    const Base::Array<Base::TextView>& items, size_t& textBytes)
{
    if (items.Count() == 0 || textBytes >= MAX_TEXT_BYTES) {
        return false;
    }
    writer.Key(key);
    writer.BeginArray();
    for (size_t index = 0; index < items.Count(); ++index) {
        if (!WriteDeviceTextValue(writer, arena, items.At(index), textBytes)) {
            break;
        }
    }
    writer.EndArray();
    return true;
}

// 写 "addresses" 成员：ipv4-address、ipv6-address 与 ipv6-prefix-assignment 的本地地址
void WriteAddressesMember(Json::JsonWriter& writer, Base::Arena& arena, const Json::JsonValue& interface,
    size_t& textBytes)
{
    if (textBytes >= MAX_TEXT_BYTES) {
        return;
    }
    Base::Array<Base::TextView> addresses(arena);
    for (size_t nameIndex = 0; nameIndex < ADDRESS_ARRAY_COUNT; ++nameIndex) {
        Json::JsonValue array;
        if (!FindArrayMember(interface, ADDRESS_ARRAY_NAMES[nameIndex], array)) {
            continue;
        }
        const size_t itemCount = array.ItemCount();
        for (size_t index = 0; index < itemCount; ++index) {
            Json::JsonValue item;
            Base::TextView address;
            int64_t mask = 0;
            if (!array.ItemAt(index, item) || !FindTextMember(item, "address", address) ||
                !FindIntMember(item, "mask", mask)) {
                continue;
            }
            Base::TextView joined;
            if (!JoinAddressAndMask(arena, address, mask, joined)) {
                return;
            }
            if (!addresses.Push(joined).IsOk()) {
                return;
            }
        }
    }
    Json::JsonValue assignmentArray;
    if (FindArrayMember(interface, "ipv6-prefix-assignment", assignmentArray)) {
        const size_t itemCount = assignmentArray.ItemCount();
        for (size_t index = 0; index < itemCount; ++index) {
            Json::JsonValue item;
            Json::JsonValue localAddress;
            if (!assignmentArray.ItemAt(index, item) || !item.FindMember("local-address", localAddress)) {
                continue;
            }
            Base::TextView address;
            int64_t mask = 0;
            if (!FindTextMember(localAddress, "address", address) || !FindIntMember(localAddress, "mask", mask)) {
                continue;
            }
            Base::TextView joined;
            if (!JoinAddressAndMask(arena, address, mask, joined)) {
                return;
            }
            if (!addresses.Push(joined).IsOk()) {
                return;
            }
        }
    }
    (void)WriteTextListMember(writer, arena, "addresses", addresses, textBytes);
}

// 写 "prefixes" 成员：ipv6-prefix 的 "地址/mask"
void WritePrefixesMember(Json::JsonWriter& writer, Base::Arena& arena, const Json::JsonValue& interface,
    size_t& textBytes)
{
    if (textBytes >= MAX_TEXT_BYTES) {
        return;
    }
    Json::JsonValue array;
    if (!FindArrayMember(interface, "ipv6-prefix", array)) {
        return;
    }
    Base::Array<Base::TextView> prefixes(arena);
    const size_t itemCount = array.ItemCount();
    for (size_t index = 0; index < itemCount; ++index) {
        Json::JsonValue item;
        Base::TextView address;
        int64_t mask = 0;
        if (!array.ItemAt(index, item) || !FindTextMember(item, "address", address) ||
            !FindIntMember(item, "mask", mask)) {
            continue;
        }
        Base::TextView joined;
        if (!JoinAddressAndMask(arena, address, mask, joined)) {
            return;
        }
        if (!prefixes.Push(joined).IsOk()) {
            return;
        }
    }
    (void)WriteTextListMember(writer, arena, "prefixes", prefixes, textBytes);
}

// 写出 "routes" 成员，最多 64 条
void WriteRoutesMember(Json::JsonWriter& writer, Base::Arena& arena, const Json::JsonValue& interface,
    size_t& textBytes)
{
    if (textBytes >= MAX_TEXT_BYTES) {
        return;
    }
    Json::JsonValue array;
    if (!FindArrayMember(interface, "route", array) || array.ItemCount() == 0) {
        return;
    }
    writer.Key("routes");
    writer.BeginArray();
    size_t written = 0;
    const size_t itemCount = array.ItemCount();
    for (size_t index = 0; index < itemCount && written < MAX_ROUTE_COUNT && textBytes < MAX_TEXT_BYTES; ++index) {
        Json::JsonValue item;
        if (!array.ItemAt(index, item)) {
            continue;
        }
        Base::TextView targetText = EmptyView();
        Base::TextView target;
        int64_t mask = 0;
        if (FindTextMember(item, "target", target) && FindIntMember(item, "mask", mask)) {
            if (!JoinAddressAndMask(arena, target, mask, targetText)) {
                break;
            }
        }
        writer.BeginObject();
        if (targetText.length > 0) {
            (void)WriteDeviceTextMember(writer, arena, "target", targetText, textBytes);
        }
        Base::TextView nextHop;
        if (FindTextMember(item, "nexthop", nextHop)) {
            (void)WriteDeviceTextMember(writer, arena, "nextHop", nextHop, textBytes);
        }
        WriteOptionalIntMember(writer, "metric", item, "metric");
        writer.EndObject();
        ++written;
    }
    writer.EndArray();
}

// 写 "errors" 成员：每项 {"subsystem","code"}
void WriteErrorsMember(Json::JsonWriter& writer, Base::Arena& arena, const Json::JsonValue& interface,
    size_t& textBytes)
{
    if (textBytes >= MAX_TEXT_BYTES) {
        return;
    }
    Json::JsonValue array;
    if (!FindArrayMember(interface, "errors", array) || array.ItemCount() == 0) {
        return;
    }
    writer.Key("errors");
    writer.BeginArray();
    const size_t itemCount = array.ItemCount();
    for (size_t index = 0; index < itemCount; ++index) {
        Json::JsonValue item;
        if (!array.ItemAt(index, item)) {
            continue;
        }
        writer.BeginObject();
        Base::TextView subsystem;
        if (FindTextMember(item, "subsystem", subsystem)) {
            (void)WriteDeviceTextMember(writer, arena, "subsystem", subsystem, textBytes);
        }
        WriteOptionalIntMember(writer, "code", item, "code");
        writer.EndObject();
    }
    writer.EndArray();
}

// 写一个接口对象；接口内的文本字节数单独计算
void WriteInterface(Json::JsonWriter& writer, Base::Arena& arena, const Json::JsonValue& interface)
{
    size_t textBytes = 0;
    writer.BeginObject();
    Base::TextView name;
    if (FindTextMember(interface, "interface", name)) {
        (void)WriteDeviceTextMember(writer, arena, "name", name, textBytes);
    }
    WriteOptionalBoolMember(writer, "up", interface, "up");
    WriteOptionalBoolMember(writer, "pending", interface, "pending");
    WriteOptionalBoolMember(writer, "available", interface, "available");
    WriteOptionalBoolMember(writer, "autostart", interface, "autostart");
    Base::TextView protocol;
    if (FindTextMember(interface, "proto", protocol)) {
        (void)WriteDeviceTextMember(writer, arena, "protocol", protocol, textBytes);
    }
    Base::TextView device;
    if (FindTextMember(interface, "device", device)) {
        (void)WriteDeviceTextMember(writer, arena, "device", device, textBytes);
    }
    Base::TextView layer3Device;
    if (FindTextMember(interface, "l3_device", layer3Device)) {
        (void)WriteDeviceTextMember(writer, arena, "layer3Device", layer3Device, textBytes);
    }
    WriteOptionalIntMember(writer, "uptimeSeconds", interface, "uptime");
    WriteOptionalIntMember(writer, "metric", interface, "metric");

    WriteAddressesMember(writer, arena, interface, textBytes);
    WritePrefixesMember(writer, arena, interface, textBytes);
    WriteRoutesMember(writer, arena, interface, textBytes);

    // dns-server 与 dns-search 是文本数组
    Json::JsonValue array;
    if (FindArrayMember(interface, "dns-server", array)) {
        Base::Array<Base::TextView> servers(arena);
        (void)CollectTextItems(array, servers, SIZE_MAX);
        (void)WriteTextListMember(writer, arena, "dnsServers", servers, textBytes);
    }
    if (FindArrayMember(interface, "dns-search", array)) {
        Base::Array<Base::TextView> search(arena);
        (void)CollectTextItems(array, search, SIZE_MAX);
        (void)WriteTextListMember(writer, arena, "dnsSearch", search, textBytes);
    }
    WriteErrorsMember(writer, arena, interface, textBytes);
    writer.EndObject();
}

// 写设备的统计计数；没有成员时仍写空对象
void WriteStatistics(Json::JsonWriter& writer, const Json::JsonValue& device)
{
    writer.Key("statistics");
    writer.BeginObject();
    for (size_t index = 0; index < STATISTICS_FIELD_COUNT; ++index) {
        WriteOptionalIntMember(writer, STATISTICS_FIELDS[index].outputName, device,
            STATISTICS_FIELDS[index].jsonName);
    }
    writer.EndObject();
}

// 写一个设备对象
void WriteDevice(Json::JsonWriter& writer, Base::Arena& arena, Base::TextView name, const Json::JsonValue& device,
    size_t& textBytes)
{
    writer.BeginObject();
    (void)WriteDeviceTextMember(writer, arena, "name", name, textBytes);
    Base::TextView type;
    if (FindTextMember(device, "type", type)) {
        (void)WriteDeviceTextMember(writer, arena, "type", type, textBytes);
    }
    WriteOptionalBoolMember(writer, "up", device, "up");
    WriteOptionalBoolMember(writer, "carrier", device, "carrier");
    WriteOptionalIntMember(writer, "speed", device, "speed");
    WriteOptionalIntMember(writer, "mtu", device, "mtu");
    Base::TextView macAddress;
    if (FindTextMember(device, "macaddr", macAddress)) {
        WritePlainMember(writer, "macAddress", macAddress);
    }
    Json::JsonValue members;
    if (FindArrayMember(device, "bridge-members", members)) {
        Base::Array<Base::TextView> memberNames(arena);
        (void)CollectTextItems(members, memberNames, MAX_BRIDGE_MEMBER_COUNT);
        (void)WriteTextListMember(writer, arena, "bridgeMembers", memberNames, textBytes);
    }
    WriteStatistics(writer, device);
    writer.EndObject();
}

// 判断名字是否在名单里
bool IsListed(Base::TextView name, const Base::Array<Base::TextView>& names)
{
    for (size_t index = 0; index < names.Count(); ++index) {
        if (names.At(index).Equals(name)) {
            return true;
        }
    }
    return false;
}

// 把名字加入名单，空名字与重复名字不加入
bool AddUnique(Base::TextView name, Base::Array<Base::TextView>& names)
{
    if (name.length == 0 || IsListed(name, names)) {
        return true;
    }
    return names.Push(name).IsOk();
}

// 可用性检查：ubus 能连接，并且 network.interface 的 dump 调用成功
bool IsAvailable()
{
    Platform::UbusClient client;
    if (!client.Connect().IsOk()) {
        return false;
    }
    Base::Arena arena(AVAILABILITY_CHUNK_BYTES, AVAILABILITY_MAX_BYTES);
    Base::TextBuffer reply(arena, REPLY_LIMIT);
    return client.Call(UBUS_INTERFACE_OBJECT, UBUS_INTERFACE_METHOD, nullptr, UBUS_TIMEOUT_MS, reply).IsOk();
}

// 工具处理函数：检查参数，调用 ubus 并写出网络状态
Base::Status HandleNetworkStatus(ToolContext& context, const Json::JsonValue& arguments, Json::JsonWriter& result)
{
    Tools::ToolArguments parser(context.arena, arguments);
    const char* const allowedNames[ALLOWED_ARGUMENT_COUNT] = {INTERFACE_ARGUMENT};
    Base::Status status = parser.AllowOnly(allowedNames, ALLOWED_ARGUMENT_COUNT);
    if (!status.IsOk()) {
        return status;
    }
    Base::TextView interfaceFilter = EmptyView();
    status = parser.ReadText(INTERFACE_ARGUMENT, MAX_INTERFACE_NAME_BYTES, interfaceFilter);
    if (!status.IsOk()) {
        return status;
    }
    const bool hasFilter = interfaceFilter.length > 0;

    if (RemainingTimeoutMs(context.deadlineMs) == 0) {
        return Base::Status::Fail(Base::StatusCode::TIMED_OUT, DEADLINE_REACHED_MESSAGE);
    }
    Platform::UbusClient client;
    status = client.Connect();
    if (!status.IsOk()) {
        return status;
    }

    // 接口回复与设备回复各用一个局部内存池
    Base::Arena dumpArena(REQUEST_CHUNK_BYTES, REQUEST_MAX_BYTES);
    Base::Arena deviceArena(REQUEST_CHUNK_BYTES, REQUEST_MAX_BYTES);
    Base::TextBuffer dumpReply(dumpArena, REPLY_LIMIT);
    Base::TextBuffer deviceReply(deviceArena, REPLY_LIMIT);

    const int dumpTimeoutMs = RemainingTimeoutMs(context.deadlineMs);
    if (dumpTimeoutMs == 0) {
        return Base::Status::Fail(Base::StatusCode::TIMED_OUT, DEADLINE_REACHED_MESSAGE);
    }
    status = client.Call(UBUS_INTERFACE_OBJECT, UBUS_INTERFACE_METHOD, nullptr, dumpTimeoutMs, dumpReply);
    if (!status.IsOk()) {
        return status;
    }
    const int deviceTimeoutMs = RemainingTimeoutMs(context.deadlineMs);
    if (deviceTimeoutMs == 0) {
        return Base::Status::Fail(Base::StatusCode::TIMED_OUT, DEADLINE_REACHED_MESSAGE);
    }
    // 设备回复失败时设备列表写空数组
    const Base::Status deviceStatus =
        client.Call(UBUS_DEVICE_OBJECT, UBUS_DEVICE_METHOD, nullptr, deviceTimeoutMs, deviceReply);

    Json::JsonDocument dumpDocument;
    const Base::Status parseStatus = dumpDocument.Parse(dumpReply.View());
    if (!parseStatus.IsOk()) {
        return parseStatus;
    }
    Json::JsonValue dumpRoot = dumpDocument.Root();
    if (dumpRoot.Type() != Json::JsonType::OBJECT) {
        return Base::Status::Fail(Base::StatusCode::UNAVAILABLE, UNEXPECTED_REPLY_MESSAGE);
    }

    // 收集匹配的接口与设备名时要用的内存
    Base::Arena workArena(REQUEST_CHUNK_BYTES, REQUEST_MAX_BYTES);
    Base::Array<Json::JsonValue> matched(workArena);
    Base::Array<Base::TextView> deviceNames(workArena);
    Json::JsonValue interfaceArray;
    if (FindArrayMember(dumpRoot, "interface", interfaceArray)) {
        const size_t itemCount = interfaceArray.ItemCount();
        for (size_t index = 0; index < itemCount; ++index) {
            Json::JsonValue item;
            if (!interfaceArray.ItemAt(index, item)) {
                continue;
            }
            if (hasFilter) {
                Base::TextView name;
                if (!FindTextMember(item, "interface", name) || !name.Equals(interfaceFilter)) {
                    continue;
                }
            }
            if (!matched.Push(item).IsOk()) {
                return Base::Status::Fail(Base::StatusCode::UNAVAILABLE, OUT_OF_MEMORY_MESSAGE);
            }
        }
    }
    if (hasFilter && matched.Count() == 0) {
        return Base::Status::Fail(Base::StatusCode::NOT_FOUND, INTERFACE_NOT_FOUND_MESSAGE);
    }

    for (size_t index = 0; index < matched.Count(); ++index) {
        const Json::JsonValue& item = matched.At(index);
        Base::TextView device;
        if (FindTextMember(item, "device", device) && !AddUnique(device, deviceNames)) {
            return Base::Status::Fail(Base::StatusCode::UNAVAILABLE, OUT_OF_MEMORY_MESSAGE);
        }
        Base::TextView layer3Device;
        if (FindTextMember(item, "l3_device", layer3Device) && !AddUnique(layer3Device, deviceNames)) {
            return Base::Status::Fail(Base::StatusCode::UNAVAILABLE, OUT_OF_MEMORY_MESSAGE);
        }
    }

    Json::JsonDocument deviceDocument;
    Json::JsonValue deviceRoot;
    bool hasDeviceStatus = false;
    if (deviceStatus.IsOk() && deviceDocument.Parse(deviceReply.View()).IsOk()) {
        deviceRoot = deviceDocument.Root();
        hasDeviceStatus = deviceRoot.Type() == Json::JsonType::OBJECT;
    }
    if (hasFilter && hasDeviceStatus) {
        // 匹配接口的设备所带 bridge-members 也要列出
        Json::JsonMemberCursor cursor(deviceRoot);
        Base::TextView name;
        Json::JsonValue deviceValue;
        while (cursor.Next(name, deviceValue)) {
            Json::JsonValue members;
            if (!IsListed(name, deviceNames) || deviceValue.Type() != Json::JsonType::OBJECT ||
                !FindArrayMember(deviceValue, "bridge-members", members)) {
                continue;
            }
            const size_t memberCount = members.ItemCount();
            for (size_t index = 0; index < memberCount; ++index) {
                Json::JsonValue memberItem;
                Base::TextView memberName;
                if (members.ItemAt(index, memberItem) && memberItem.GetText(memberName) &&
                    !AddUnique(memberName, deviceNames)) {
                    return Base::Status::Fail(Base::StatusCode::UNAVAILABLE, OUT_OF_MEMORY_MESSAGE);
                }
            }
        }
    }

    // 选出要列出的设备：没有筛选时最多 256 个；给了 interface 时只列匹配接口的设备
    Base::Array<Base::TextView> selectedNames(workArena);
    Base::Array<Json::JsonValue> selectedDevices(workArena);
    size_t deviceTotal = 0;
    if (hasDeviceStatus) {
        Json::JsonMemberCursor cursor(deviceRoot);
        Base::TextView name;
        Json::JsonValue deviceValue;
        while (cursor.Next(name, deviceValue)) {
            if (hasFilter) {
                if (!IsListed(name, deviceNames)) {
                    continue;
                }
            } else if (selectedNames.Count() >= MAX_DEVICE_COUNT) {
                ++deviceTotal;
                continue;
            }
            ++deviceTotal;
            if (!selectedNames.Push(name).IsOk() || !selectedDevices.Push(deviceValue).IsOk()) {
                return Base::Status::Fail(Base::StatusCode::UNAVAILABLE, OUT_OF_MEMORY_MESSAGE);
            }
        }
    }

    // 开始写结果，之后不再返回错误
    bool truncated = matched.Count() > MAX_INTERFACE_COUNT || deviceTotal > MAX_DEVICE_COUNT;
    result.BeginObject();
    result.Key("total");
    result.Uint64(matched.Count());

    Base::Arena outputArena(REQUEST_CHUNK_BYTES, REQUEST_MAX_BYTES);
    result.Key("interfaces");
    result.BeginArray();
    const size_t interfaceCount = matched.Count() < MAX_INTERFACE_COUNT ? matched.Count() : MAX_INTERFACE_COUNT;
    for (size_t index = 0; index < interfaceCount; ++index) {
        WriteInterface(result, outputArena, matched.At(index));
    }
    result.EndArray();

    size_t deviceTextBytes = 0;
    result.Key("devices");
    result.BeginArray();
    for (size_t index = 0; index < selectedNames.Count(); ++index) {
        if (deviceTextBytes >= MAX_TEXT_BYTES) {
            truncated = true;
            break;
        }
        WriteDevice(result, outputArena, selectedNames.At(index), selectedDevices.At(index), deviceTextBytes);
    }
    result.EndArray();
    result.Key("truncated");
    result.Bool(truncated);
    Tools::WriteDataNotice(result);
    result.EndObject();
    return result.Finish();
}

}

extern const ToolSpec SPEC;
const ToolSpec SPEC = {
    "network_status",
    "Network status",
    "Read network interfaces with their state, addresses, routes, DNS servers and device traffic and error counters.",
    "{\"type\":\"object\",\"additionalProperties\":false,\"properties\":{\"interface\":{\"type\":\"string\",\"description\":\"UCI interface name to match exactly, such as \\\"wan\\\".\",\"maxLength\":64}}}",
    RiskLevel::READ_ONLY,
    &IsAvailable,
    &HandleNetworkStatus,
};

}
