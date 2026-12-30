// 网络客户端数据解析实现：按行切分租约与邻居文本，按 JSON 解析 iwinfo 的回复。
// SPDX-License-Identifier: GPL-3.0-only

#include "Platform/NetworkClients.h"

#include "Json/JsonValue.h"

#include <stddef.h>
#include <stdint.h>
#include <string.h>

namespace Platform {

namespace {
// 每个解析函数最多放入的项数，超出的忽略
const size_t MAX_ITEM_COUNT = 4096;

// 失败时的英文说明
const char* const OUT_OF_MEMORY_MESSAGE = "out of request memory";
const char* const UNEXPECTED_REPLY_MESSAGE = "unexpected iwinfo reply";

// 空缓冲的静态内容，保证空视图的 data 不为空
const char EMPTY_TEXT[] = "";

// 全零 MAC，/proc/net/arp 里表示没有 MAC
const char* const EMPTY_MAC_TEXT = "00:00:00:00:00:00";

// 主机名 "*" 表示没有主机名
const char* const NO_HOST_NAME_TEXT = "*";

// MAC 地址的字节数与显示长度
const size_t MAC_BYTES = 6;
const size_t MAC_TEXT_LENGTH = 17;

// 从缓冲取出文本视图
Base::TextView MakeText(const char* data, size_t length)
{
    Base::TextView view;
    view.data = data;
    view.length = length;
    return view;
}

// 把文本复制到 arena；空文本返回指向静态空串的视图；内存不足返回 false
bool CopyIntoArena(Base::Arena& arena, Base::TextView source, Base::TextView& copy)
{
    if (source.length == 0) {
        copy = MakeText(EMPTY_TEXT, 0);
        return true;
    }
    if (source.data == nullptr || source.length == SIZE_MAX) {
        return false;
    }
    char* block = static_cast<char*>(arena.Allocate(source.length + 1, 1));
    if (block == nullptr) {
        return false;
    }
    memcpy(block, source.data, source.length);
    block[source.length] = '\0';
    copy = MakeText(block, source.length);
    return true;
}

// 把大写字母折叠成小写字母，其余字节不变
char ToLowerAscii(char value)
{
    if (value >= 'A' && value <= 'Z') {
        return static_cast<char>(value - 'A' + 'a');
    }
    return value;
}

// 把 MAC 文本复制成小写形式放入 arena；失败返回 false
bool CopyLowerMac(Base::Arena& arena, Base::TextView macText, Base::TextView& copy)
{
    if (macText.length == 0) {
        copy = MakeText(EMPTY_TEXT, 0);
        return true;
    }
    if (macText.data == nullptr || macText.length == SIZE_MAX) {
        return false;
    }
    char* block = static_cast<char*>(arena.Allocate(macText.length + 1, 1));
    if (block == nullptr) {
        return false;
    }
    for (size_t index = 0; index < macText.length; ++index) {
        block[index] = ToLowerAscii(macText.data[index]);
    }
    block[macText.length] = '\0';
    copy = MakeText(block, macText.length);
    return true;
}

// 把十六进制字符换算成数值；不是十六进制字符时返回 false
bool HexDigitValue(char value, unsigned int& digit)
{
    if (value >= '0' && value <= '9') {
        digit = static_cast<unsigned int>(value - '0');
        return true;
    }
    if (value >= 'a' && value <= 'f') {
        digit = static_cast<unsigned int>(value - 'a') + 10;
        return true;
    }
    if (value >= 'A' && value <= 'F') {
        digit = static_cast<unsigned int>(value - 'A') + 10;
        return true;
    }
    return false;
}

// 从 position 开始读出下一个由空格和制表符分隔的字段；返回是否读到了字段
bool NextField(Base::TextView text, size_t& position, Base::TextView& field)
{
    size_t current = position;
    while (current < text.length && (text.data[current] == ' ' || text.data[current] == '\t')) {
        ++current;
    }
    if (current >= text.length) {
        position = current;
        return false;
    }
    const size_t start = current;
    while (current < text.length && text.data[current] != ' ' && text.data[current] != '\t') {
        ++current;
    }
    field = text.Slice(start, current - start);
    position = current;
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

// 按行切分文本并交给回调处理；没有换行时最后一段也交给回调
template <typename Handler>
void ForEachLine(Base::TextView text, Handler&& handler)
{
    if (text.data == nullptr) {
        return;
    }
    size_t start = 0;
    while (start < text.length) {
        size_t newline = start;
        while (newline < text.length && text.data[newline] != '\n') {
            ++newline;
        }
        const bool hasNewline = newline < text.length;
        handler(StripLineEnd(text.Slice(start, newline - start)));
        if (!hasNewline) {
            break;
        }
        start = newline + 1;
    }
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

// 从 JSON 对象的 rate 子对象里取整数成员；子对象不是对象时返回 false
bool FindRateMember(const Json::JsonValue& object, const char* subObjectName, const char* rateName, int64_t& value)
{
    Json::JsonValue subObject;
    if (!object.FindMember(subObjectName, subObject)) {
        return false;
    }
    if (subObject.Type() != Json::JsonType::OBJECT) {
        return false;
    }
    return FindIntMember(subObject, rateName, value);
}

// 解析一行 dnsmasq 租约并加入数组；格式不对的行跳过
void ParseLeaseLine(Base::Arena& arena, Base::TextView line, Base::Array<DhcpLease>& leases)
{
    if (leases.Count() >= MAX_ITEM_COUNT) {
        return;
    }
    size_t position = 0;
    Base::TextView expiryField;
    Base::TextView macField;
    Base::TextView addressField;
    Base::TextView hostNameField;
    if (!NextField(line, position, expiryField) || !NextField(line, position, macField) ||
        !NextField(line, position, addressField) || !NextField(line, position, hostNameField)) {
        return;
    }
    // 到期时间不是十进制整数时跳过
    uint64_t expiry = 0;
    if (!expiryField.ParseUint64(expiry)) {
        return;
    }
    if (expiry > static_cast<uint64_t>(INT64_MAX)) {
        return;
    }
    // 第 2 个字段不是 MAC 时跳过，dnsmasq 的 IPv6 租约与 "duid ..." 行都属于这种
    if (!IsMacAddress(macField)) {
        return;
    }
    // 主机名 "*" 表示没有主机名
    const Base::TextView hostSource =
        hostNameField.Equals(Base::TextView::FromCString(NO_HOST_NAME_TEXT)) ? MakeText(EMPTY_TEXT, 0) : hostNameField;
    DhcpLease lease;
    lease.expiresAt = static_cast<int64_t>(expiry);
    if (!CopyLowerMac(arena, macField, lease.macAddress) || !CopyIntoArena(arena, addressField, lease.address) ||
        !CopyIntoArena(arena, hostSource, lease.hostName)) {
        // 内存不足时放弃这一行，已有内容不变
        return;
    }
    (void)leases.Push(lease);
}

// 解析一行 ip neigh show 的输出并加入数组；没有 dev 的行跳过
void ParseNeighbourLine(Base::Arena& arena, Base::TextView line, Base::Array<Neighbour>& neighbours)
{
    if (neighbours.Count() >= MAX_ITEM_COUNT) {
        return;
    }
    size_t position = 0;
    Base::TextView addressField;
    if (!NextField(line, position, addressField)) {
        return;
    }
    Base::TextView deviceField = MakeText(EMPTY_TEXT, 0);
    Base::TextView macField = MakeText(EMPTY_TEXT, 0);
    Base::TextView lastField = addressField;
    bool hasDevice = false;
    Base::TextView field;
    while (NextField(line, position, field)) {
        lastField = field;
        if (field.Equals(Base::TextView::FromCString("dev"))) {
            Base::TextView deviceName;
            if (NextField(line, position, deviceName)) {
                deviceField = deviceName;
                lastField = deviceName;
                hasDevice = true;
            }
        } else if (field.Equals(Base::TextView::FromCString("lladdr"))) {
            Base::TextView macText;
            if (NextField(line, position, macText)) {
                // 不是 MAC 时当作没有
                if (IsMacAddress(macText)) {
                    macField = macText;
                }
                lastField = macText;
            }
        }
    }
    if (!hasDevice) {
        return;
    }
    Neighbour neighbour;
    if (!CopyIntoArena(arena, addressField, neighbour.address) || !CopyIntoArena(arena, deviceField, neighbour.device)) {
        return;
    }
    if (!CopyLowerMac(arena, macField, neighbour.macAddress)) {
        return;
    }
    // 状态转成小写
    if (lastField.length == 0 || lastField.data == nullptr || lastField.length == SIZE_MAX) {
        return;
    }
    char* stateBlock = static_cast<char*>(arena.Allocate(lastField.length + 1, 1));
    if (stateBlock == nullptr) {
        return;
    }
    for (size_t index = 0; index < lastField.length; ++index) {
        stateBlock[index] = ToLowerAscii(lastField.data[index]);
    }
    stateBlock[lastField.length] = '\0';
    neighbour.state = MakeText(stateBlock, lastField.length);
    (void)neighbours.Push(neighbour);
}

// 解析一行 /proc/net/arp 并加入数组
void ParseArpLine(Base::Arena& arena, Base::TextView line, Base::Array<Neighbour>& neighbours)
{
    if (neighbours.Count() >= MAX_ITEM_COUNT) {
        return;
    }
    size_t position = 0;
    Base::TextView addressField;
    Base::TextView hardwareTypeField;
    Base::TextView flagsField;
    Base::TextView macField;
    Base::TextView maskField;
    Base::TextView deviceField;
    if (!NextField(line, position, addressField) || !NextField(line, position, hardwareTypeField) ||
        !NextField(line, position, flagsField) || !NextField(line, position, macField) ||
        !NextField(line, position, maskField) || !NextField(line, position, deviceField)) {
        return;
    }
    Neighbour neighbour;
    if (!CopyIntoArena(arena, addressField, neighbour.address) || !CopyIntoArena(arena, deviceField, neighbour.device)) {
        return;
    }
    // 全零 MAC 当作没有
    if (IsMacAddress(macField) && !macField.Equals(Base::TextView::FromCString(EMPTY_MAC_TEXT))) {
        if (!CopyLowerMac(arena, macField, neighbour.macAddress)) {
            return;
        }
    } else {
        neighbour.macAddress = MakeText(EMPTY_TEXT, 0);
    }
    neighbour.state = MakeText(EMPTY_TEXT, 0);
    (void)neighbours.Push(neighbour);
}

// 解析 ubus iwinfo devices 的回复
Base::Status ParseDevicesReply(Base::Arena& arena, Base::TextView replyJson, Base::Array<Base::TextView>& devices)
{
    Json::JsonDocument document;
    const Base::Status parseStatus = document.Parse(replyJson);
    if (!parseStatus.IsOk()) {
        return Base::Status::Fail(Base::StatusCode::UNAVAILABLE, UNEXPECTED_REPLY_MESSAGE);
    }
    Json::JsonValue root;
    if (!document.Root().FindMember("devices", root) || root.Type() != Json::JsonType::ARRAY) {
        return Base::Status::Fail(Base::StatusCode::UNAVAILABLE, UNEXPECTED_REPLY_MESSAGE);
    }
    const size_t itemCount = root.ItemCount();
    for (size_t index = 0; index < itemCount && devices.Count() < MAX_ITEM_COUNT; ++index) {
        Json::JsonValue item;
        if (!root.ItemAt(index, item)) {
            continue;
        }
        Base::TextView name;
        if (!item.GetText(name)) {
            continue;
        }
        Base::TextView copy;
        if (!CopyIntoArena(arena, name, copy)) {
            return Base::Status::Fail(Base::StatusCode::UNAVAILABLE, OUT_OF_MEMORY_MESSAGE);
        }
        const Base::Status pushStatus = devices.Push(copy);
        if (!pushStatus.IsOk()) {
            return pushStatus;
        }
    }
    return Base::Status::Ok();
}

// 解析 ubus iwinfo assoclist 的回复
Base::Status ParseStationsReply(Base::Arena& arena, Base::TextView replyJson, Base::Array<WirelessStation>& stations)
{
    Json::JsonDocument document;
    const Base::Status parseStatus = document.Parse(replyJson);
    if (!parseStatus.IsOk()) {
        return Base::Status::Fail(Base::StatusCode::UNAVAILABLE, UNEXPECTED_REPLY_MESSAGE);
    }
    Json::JsonValue root;
    if (!document.Root().FindMember("results", root) || root.Type() != Json::JsonType::ARRAY) {
        return Base::Status::Fail(Base::StatusCode::UNAVAILABLE, UNEXPECTED_REPLY_MESSAGE);
    }
    const size_t itemCount = root.ItemCount();
    for (size_t index = 0; index < itemCount && stations.Count() < MAX_ITEM_COUNT; ++index) {
        Json::JsonValue item;
        if (!root.ItemAt(index, item)) {
            continue;
        }
        Base::TextView macText;
        if (!FindTextMember(item, "mac", macText) || !IsMacAddress(macText)) {
            continue;
        }
        WirelessStation station;
        station.macAddress = MakeText(EMPTY_TEXT, 0);
        if (!CopyLowerMac(arena, macText, station.macAddress)) {
            return Base::Status::Fail(Base::StatusCode::UNAVAILABLE, OUT_OF_MEMORY_MESSAGE);
        }
        station.signal = 0;
        station.noise = 0;
        station.inactiveMs = 0;
        station.receiveRate = 0;
        station.transmitRate = 0;
        (void)FindIntMember(item, "signal", station.signal);
        (void)FindIntMember(item, "noise", station.noise);
        (void)FindIntMember(item, "inactive", station.inactiveMs);
        (void)FindRateMember(item, "rx", "rate", station.receiveRate);
        (void)FindRateMember(item, "tx", "rate", station.transmitRate);
        const Base::Status pushStatus = stations.Push(station);
        if (!pushStatus.IsOk()) {
            return pushStatus;
        }
    }
    return Base::Status::Ok();
}

}

bool IsMacAddress(Base::TextView text)
{
    if (text.data == nullptr || text.length != MAC_TEXT_LENGTH) {
        return false;
    }
    size_t position = 0;
    for (size_t byteIndex = 0; byteIndex < MAC_BYTES; ++byteIndex) {
        unsigned int high = 0;
        unsigned int low = 0;
        if (!HexDigitValue(text.data[position], high) || !HexDigitValue(text.data[position + 1], low)) {
            return false;
        }
        position += 2;
        if (byteIndex + 1 < MAC_BYTES) {
            if (text.data[position] != ':') {
                return false;
            }
            ++position;
        }
    }
    return true;
}

Base::Status ParseDhcpLeases(Base::Arena& arena, Base::TextView text, Base::Array<DhcpLease>& leases)
{
    ForEachLine(text, [&](Base::TextView line) { ParseLeaseLine(arena, line, leases); });
    return Base::Status::Ok();
}

Base::Status ParseIpNeighbours(Base::Arena& arena, Base::TextView text, Base::Array<Neighbour>& neighbours)
{
    ForEachLine(text, [&](Base::TextView line) { ParseNeighbourLine(arena, line, neighbours); });
    return Base::Status::Ok();
}

Base::Status ParseArpTable(Base::Arena& arena, Base::TextView text, Base::Array<Neighbour>& neighbours)
{
    // 第一行是表头，跳过
    bool isFirstLine = true;
    ForEachLine(text, [&](Base::TextView line) {
        if (isFirstLine) {
            isFirstLine = false;
            return;
        }
        ParseArpLine(arena, line, neighbours);
    });
    return Base::Status::Ok();
}

Base::Status ParseWirelessDevices(Base::Arena& arena, Base::TextView replyJson, Base::Array<Base::TextView>& devices)
{
    return ParseDevicesReply(arena, replyJson, devices);
}

Base::Status ParseWirelessStations(Base::Arena& arena, Base::TextView replyJson, Base::Array<WirelessStation>& stations)
{
    return ParseStationsReply(arena, replyJson, stations);
}

}
