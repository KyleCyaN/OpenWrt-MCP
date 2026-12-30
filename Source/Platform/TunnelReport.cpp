// 隧道状态报告实现：按行解析 wg、ipsec、swanctl 的输出，解析 ZeroTier 的 JSON，并整理 UCI 里的 OpenVPN 与 frp 配置。
// SPDX-License-Identifier: GPL-3.0-only
// 输出格式依据：wireguard-tools 的 show.c、strongSwan 的 stroke_list.c 与 list_sas.c、OpenWrt packages 的 frp 脚本。

#include "Platform/TunnelReport.h"

#include "Json/JsonValue.h"
#include "Policy/Redactor.h"

#include <stdint.h>

namespace Platform {

namespace {
// 各数组的数量上限与设备文本字节上限
const size_t MAX_INTERFACES = 64;
const size_t MAX_PEERS = 256;
const size_t MAX_NETWORKS = 128;
const size_t MAX_ASSOCIATIONS = 128;
const size_t MAX_INSTANCES = 128;
const size_t MAX_PROXIES = 128;
const size_t MAX_ADDRESSES = 16;
const size_t TEXT_BYTES_LIMIT = 120000;

// wg 行的字段数与公钥保留的字符数
const size_t DEVICE_FIELDS = 5;
const size_t PEER_FIELDS = 9;
const size_t KEY_PREFIX_LENGTH = 8;
// 分割一行时最多保留的字段数
const size_t MAX_FIELDS = 10;

const uint64_t MAX_PORT = 65535;

// 脱敏失败时写入的文本
const char* const HIDDEN_TEXT = "***";

// strongSwan 的 IKE_SA 与 CHILD_SA 状态名
const char* const IKE_STATES[] = {
    "CREATED", "CONNECTING", "ESTABLISHED", "PASSIVE", "REKEYING", "REKEYED", "DELETING", "DESTROYING",
};
const char* const CHILD_STATES[] = {
    "CREATED", "ROUTED", "INSTALLING", "INSTALLED", "UPDATING", "REKEYING", "REKEYED", "RETRYING",
    "DELETING", "DELETED", "DESTROYING",
};

// 一条 IPsec 连接记录，各视图指向输入文本
struct Association {
    Base::TextView name;
    Base::TextView id;
    Base::TextView state;
    Base::TextView remoteAddress;
    bool isChild;
};

Base::TextView Text(const char* value)
{
    return Base::TextView::FromCString(value);
}

// 取下一行并推进 position；没有更多内容时返回 false
bool NextLine(Base::TextView text, size_t& position, Base::TextView& line)
{
    if (position >= text.length) {
        return false;
    }
    size_t end = position;
    while (end < text.length && text.data[end] != '\n') {
        ++end;
    }
    line = text.Slice(position, end - position);
    if (line.length > 0 && line.data[line.length - 1] == '\r') {
        --line.length;
    }
    position = end + 1;
    return true;
}

// 按制表符分割，返回字段总数（超过 MAX_FIELDS 的只计数）
size_t SplitTabs(Base::TextView line, Base::TextView (&fields)[MAX_FIELDS])
{
    size_t count = 0;
    size_t start = 0;
    for (size_t index = 0; index <= line.length; ++index) {
        if (index == line.length || line.data[index] == '\t') {
            if (count < MAX_FIELDS) {
                fields[count] = line.Slice(start, index - start);
            }
            ++count;
            start = index + 1;
        }
    }
    return count;
}

// 在数组里写一个新元素前检查数量与字节上限
bool HasRoom(TunnelBudget& budget, size_t written, size_t maximum)
{
    if (written >= maximum || budget.textBytes >= TEXT_BYTES_LIMIT) {
        budget.isTruncated = true;
        return false;
    }
    return true;
}

// 写脱敏后的文本成员，并累计字节数
void WriteSafeText(Base::Arena& arena, Json::JsonWriter& writer, const char* key, Base::TextView value, TunnelBudget& budget)
{
    Base::TextView safe = Text("");
    if (!Policy::RedactText(arena, value, safe).IsOk()) {
        safe = Text(HIDDEN_TEXT);
    }
    writer.Key(key);
    writer.Text(safe);
    budget.textBytes += safe.length;
}

// 地址端点只允许地址和主机名会用到的字符
bool IsAddressText(Base::TextView value)
{
    if (value.length == 0 || value.length > 255) {
        return false;
    }
    for (size_t index = 0; index < value.length; ++index) {
        const char current = value.data[index];
        const bool isLetterOrDigit = (current >= '0' && current <= '9') || (current >= 'a' && current <= 'z') || (current >= 'A' && current <= 'Z');
        if (!isLetterOrDigit && current != '.' && current != ':' && current != '[' && current != ']' && current != '%' && current != '-' && current != '_') {
            return false;
        }
    }
    return true;
}

// 写一个无符号数成员，文本不是数字时省略
void WriteNumberField(Json::JsonWriter& writer, const char* key, Base::TextView value)
{
    uint64_t number = 0;
    if (value.ParseUint64(number)) {
        writer.Key(key);
        writer.Uint64(number);
    }
}

// 写一个端口成员，不是 1 到 65535 时省略
void WritePortField(Json::JsonWriter& writer, const char* key, Base::TextView value)
{
    uint64_t port = 0;
    if (value.ParseUint64(port) && port > 0 && port <= MAX_PORT) {
        writer.Key(key);
        writer.Uint64(port);
    }
}

// 结束当前 WireGuard 接口对象
void CloseInterface(Json::JsonWriter& writer, size_t peerCount)
{
    writer.EndArray();
    writer.Key("peerCount");
    writer.Uint64(peerCount);
    writer.EndObject();
}

// 写一个对端；公钥只保留前几个字符，预共享密钥（第 3 列）不读取
void WritePeer(Json::JsonWriter& writer, const Base::TextView (&fields)[MAX_FIELDS], TunnelBudget& budget)
{
    writer.BeginObject();
    writer.Key("publicKeyPrefix");
    writer.Text(fields[1].Slice(0, KEY_PREFIX_LENGTH));
    if (IsAddressText(fields[3])) {
        writer.Key("endpoint");
        writer.Text(fields[3]);
        budget.textBytes += fields[3].length;
    }
    // 0 表示从未握手
    WriteNumberField(writer, "latestHandshake", fields[5]);
    WriteNumberField(writer, "receivedBytes", fields[6]);
    WriteNumberField(writer, "sentBytes", fields[7]);
    writer.EndObject();
}

// 取对象里的文本成员，没有或类型不对时返回空文本
Base::TextView MemberText(const Json::JsonValue& object, const char* name)
{
    Json::JsonValue member;
    Base::TextView value = Text("");
    if (object.FindMember(name, member)) {
        (void)member.GetText(value); // 类型不对时保持空文本
    }
    return value;
}

// 对象里有非空文本成员时脱敏后写出
void CopyMember(Base::Arena& arena, Json::JsonWriter& writer, const char* key, const Json::JsonValue& object, const char* name, TunnelBudget& budget)
{
    const Base::TextView value = MemberText(object, name);
    if (value.length > 0) {
        WriteSafeText(arena, writer, key, value, budget);
    }
}

// 写 ZeroTier 节点信息
void WriteNode(Base::Arena& arena, Base::TextView infoJson, Json::JsonWriter& writer, TunnelBudget& budget)
{
    Json::JsonDocument document;
    const bool isParsed = document.Parse(infoJson).IsOk() && document.Root().Type() == Json::JsonType::OBJECT;
    writer.Key("nodeParsed");
    writer.Bool(isParsed);
    if (!isParsed) {
        return;
    }
    const Json::JsonValue root = document.Root();
    writer.Key("node");
    writer.BeginObject();
    CopyMember(arena, writer, "address", root, "address", budget);
    CopyMember(arena, writer, "version", root, "version", budget);
    Json::JsonValue online;
    bool isOnline = false;
    if (root.FindMember("online", online) && online.GetBool(isOnline)) {
        writer.Key("online");
        writer.Bool(isOnline);
    }
    writer.EndObject();
}

// 写一个 ZeroTier 网络
void WriteNetwork(Base::Arena& arena, const Json::JsonValue& network, Json::JsonWriter& writer, TunnelBudget& budget)
{
    writer.BeginObject();
    Json::JsonValue identifier;
    const char* identifierName = network.FindMember("nwid", identifier) ? "nwid" : "id";
    CopyMember(arena, writer, "id", network, identifierName, budget);
    CopyMember(arena, writer, "name", network, "name", budget);
    CopyMember(arena, writer, "status", network, "status", budget);
    CopyMember(arena, writer, "type", network, "type", budget);
    CopyMember(arena, writer, "device", network, "portDeviceName", budget);
    writer.Key("addresses");
    writer.BeginArray();
    Json::JsonValue addresses;
    if (network.FindMember("assignedAddresses", addresses)) {
        for (size_t index = 0; index < addresses.ItemCount(); ++index) {
            Json::JsonValue item;
            Base::TextView address = Text("");
            if (index >= MAX_ADDRESSES) {
                budget.isTruncated = true;
                break;
            }
            if (addresses.ItemAt(index, item) && item.GetText(address)) {
                Base::TextView safe = Text("");
                if (!Policy::RedactText(arena, address, safe).IsOk()) {
                    safe = Text(HIDDEN_TEXT);
                }
                writer.Text(safe);
                budget.textBytes += safe.length;
            }
        }
    }
    writer.EndArray();
    writer.EndObject();
}

// 从 position 起读出 [数字] 或 {数字}，并要求后面紧跟冒号
bool ReadBracketId(Base::TextView line, size_t position, Base::TextView& id, size_t& after)
{
    const char closing = line.data[position] == '[' ? ']' : '}';
    size_t end = position + 1;
    while (end < line.length && line.data[end] >= '0' && line.data[end] <= '9') {
        ++end;
    }
    if (end == position + 1 || end + 1 >= line.length || line.data[end] != closing || line.data[end + 1] != ':') {
        return false;
    }
    id = line.Slice(position + 1, end - position - 1);
    after = end + 2;
    return true;
}

// 取开头由大写字母组成的词
Base::TextView LeadingWord(Base::TextView text)
{
    size_t end = 0;
    while (end < text.length && text.data[end] >= 'A' && text.data[end] <= 'Z') {
        ++end;
    }
    if (end < text.length && text.data[end] != ' ' && text.data[end] != ',') {
        return text.Slice(0, 0);
    }
    return text.Slice(0, end);
}

// 词是否在状态表里
bool IsListedState(Base::TextView word, const char* const* states, size_t stateCount)
{
    for (size_t index = 0; index < stateCount; ++index) {
        if (word.Equals(Text(states[index]))) {
            return true;
        }
    }
    return false;
}

// 从 IKE_SA 行里取 "..." 之后、'[' 之前的对端地址
Base::TextView StatusAllRemote(Base::TextView line)
{
    size_t position = 0;
    if (!line.Find(Text("..."), position)) {
        return Text("");
    }
    const Base::TextView rest = line.Slice(position + 3, line.length - position - 3);
    size_t end = 0;
    while (end < rest.length && rest.data[end] != '[') {
        ++end;
    }
    return rest.Slice(0, end).Trim();
}

// 解析 ipsec statusall 的一行，是连接状态行时返回 true
bool ParseStatusAllLine(Base::TextView rawLine, Association& association)
{
    const Base::TextView line = rawLine.Trim();
    size_t position = 0;
    while (position < line.length && line.data[position] != '[' && line.data[position] != '{' && line.data[position] != ' ') {
        ++position;
    }
    if (position == 0 || position >= line.length || line.data[position] == ' ') {
        return false;
    }
    size_t after = 0;
    if (!ReadBracketId(line, position, association.id, after)) {
        return false;
    }
    association.isChild = line.data[position] == '{';
    association.name = line.Slice(0, position);
    const Base::TextView rest = line.Slice(after, line.length - after).Trim();
    association.state = LeadingWord(rest);
    const bool isState = association.isChild
        ? IsListedState(association.state, CHILD_STATES, sizeof(CHILD_STATES) / sizeof(CHILD_STATES[0]))
        : IsListedState(association.state, IKE_STATES, sizeof(IKE_STATES) / sizeof(IKE_STATES[0]));
    association.remoteAddress = association.isChild ? Text("") : StatusAllRemote(rest);
    return isState;
}

// 解析 swanctl 的连接头行 "name: #1, ..."，name 前的空格表示 CHILD_SA
bool ParseSwanctlHeader(Base::TextView line, Association& association)
{
    size_t marker = 0;
    if (!line.Find(Text(": #"), marker)) {
        return false;
    }
    association.isChild = line.length > 0 && line.data[0] == ' ';
    association.name = line.Slice(0, marker).Trim();
    size_t position = marker + 3;
    size_t end = position;
    while (end < line.length && line.data[end] >= '0' && line.data[end] <= '9') {
        ++end;
    }
    if (association.name.length == 0 || end == position || end >= line.length || line.data[end] != ',') {
        return false;
    }
    association.id = line.Slice(position, end - position);
    association.remoteAddress = Text("");
    const char* const* states = association.isChild ? CHILD_STATES : IKE_STATES;
    const size_t stateCount = association.isChild ? sizeof(CHILD_STATES) / sizeof(CHILD_STATES[0]) : sizeof(IKE_STATES) / sizeof(IKE_STATES[0]);
    // 在后面的逗号分隔字段里找第一个状态名
    position = end + 1;
    while (position < line.length) {
        size_t comma = position;
        while (comma < line.length && line.data[comma] != ',') {
            ++comma;
        }
        const Base::TextView field = line.Slice(position, comma - position).Trim();
        if (IsListedState(field, states, stateCount)) {
            association.state = field;
            return true;
        }
        position = comma + 1;
    }
    return false;
}

// 从 swanctl 的 "remote '身份' @ 地址[端口]" 行取地址；身份不返回
bool ParseSwanctlRemote(Base::TextView rawLine, Base::TextView& address)
{
    const Base::TextView line = rawLine.Trim();
    if (!line.StartsWith(Text("remote "))) {
        return false;
    }
    // 身份里可能出现 " @ "，取最后一处
    size_t found = line.length;
    for (size_t index = 0; index + 3 <= line.length; ++index) {
        if (line.Slice(index, 3).Equals(Text(" @ "))) {
            found = index + 3;
        }
    }
    size_t end = found;
    while (end < line.length && line.data[end] != '[') {
        ++end;
    }
    if (end >= line.length) {
        return false;
    }
    address = line.Slice(found, end - found);
    return true;
}

// 写一条连接记录，超过上限时只计数
void WriteAssociation(Base::Arena& arena, Json::JsonWriter& writer, const Association& association, size_t& total, size_t& written, TunnelBudget& budget)
{
    ++total;
    if (!HasRoom(budget, written, MAX_ASSOCIATIONS)) {
        return;
    }
    ++written;
    writer.BeginObject();
    WriteSafeText(arena, writer, "name", association.name, budget);
    writer.Key("id");
    writer.Text(association.id);
    writer.Key("kind");
    writer.Text(Text(association.isChild ? "child" : "ike"));
    writer.Key("state");
    writer.Text(association.state);
    if (IsAddressText(association.remoteAddress)) {
        writer.Key("remoteAddress");
        writer.Text(association.remoteAddress);
        budget.textBytes += association.remoteAddress.length;
    }
    writer.EndObject();
}

// 结束连接数组并写总数
void CloseAssociations(Json::JsonWriter& writer, size_t total)
{
    writer.EndArray();
    writer.Key("associationCount");
    writer.Uint64(total);
}
}

void WriteWireguardDump(Base::Arena& arena, Base::TextView dump, Json::JsonWriter& writer, TunnelBudget& budget)
{
    writer.Key("interfaces");
    writer.BeginArray();
    size_t interfaceTotal = 0;
    size_t interfaceWritten = 0;
    size_t peerTotal = 0;
    size_t peerWritten = 0;
    bool isOpen = false;
    Base::TextView currentName = Text("");
    size_t position = 0;
    Base::TextView line = Text("");
    Base::TextView fields[MAX_FIELDS];
    while (NextLine(dump, position, line)) {
        const size_t fieldCount = SplitTabs(line, fields);
        if (fieldCount == DEVICE_FIELDS) {
            // 接口行：私钥在第 2 列，不读取
            if (isOpen) {
                CloseInterface(writer, peerTotal);
                isOpen = false;
            }
            ++interfaceTotal;
            currentName = fields[0];
            peerTotal = 0;
            if (HasRoom(budget, interfaceWritten, MAX_INTERFACES)) {
                ++interfaceWritten;
                writer.BeginObject();
                WriteSafeText(arena, writer, "name", fields[0], budget);
                WritePortField(writer, "listenPort", fields[3]);
                writer.Key("peers");
                writer.BeginArray();
                isOpen = true;
            }
        } else if (fieldCount == PEER_FIELDS && isOpen && fields[0].Equals(currentName)) {
            ++peerTotal;
            if (HasRoom(budget, peerWritten, MAX_PEERS)) {
                ++peerWritten;
                WritePeer(writer, fields, budget);
            }
        }
    }
    if (isOpen) {
        CloseInterface(writer, peerTotal);
    }
    writer.EndArray();
    writer.Key("interfaceCount");
    writer.Uint64(interfaceTotal);
}

void WriteZerotierReport(Base::Arena& arena, Base::TextView infoJson, Base::TextView networksJson, Json::JsonWriter& writer, TunnelBudget& budget)
{
    WriteNode(arena, infoJson, writer, budget);
    Json::JsonDocument document;
    const bool isParsed = document.Parse(networksJson).IsOk() && document.Root().Type() == Json::JsonType::ARRAY;
    writer.Key("networksParsed");
    writer.Bool(isParsed);
    if (!isParsed) {
        return;
    }
    const Json::JsonValue root = document.Root();
    writer.Key("networks");
    writer.BeginArray();
    size_t written = 0;
    for (size_t index = 0; index < root.ItemCount(); ++index) {
        Json::JsonValue network;
        if (!root.ItemAt(index, network) || network.Type() != Json::JsonType::OBJECT) {
            continue;
        }
        if (!HasRoom(budget, written, MAX_NETWORKS)) {
            break;
        }
        ++written;
        WriteNetwork(arena, network, writer, budget);
    }
    writer.EndArray();
    writer.Key("networkCount");
    writer.Uint64(root.ItemCount());
}

void WriteIpsecStatusAll(Base::Arena& arena, Base::TextView text, Json::JsonWriter& writer, TunnelBudget& budget)
{
    writer.Key("securityAssociations");
    writer.BeginArray();
    size_t total = 0;
    size_t written = 0;
    size_t position = 0;
    Base::TextView line = Text("");
    while (NextLine(text, position, line)) {
        Association association = {Text(""), Text(""), Text(""), Text(""), false};
        if (ParseStatusAllLine(line, association)) {
            WriteAssociation(arena, writer, association, total, written, budget);
        }
    }
    CloseAssociations(writer, total);
}

void WriteSwanctlSas(Base::Arena& arena, Base::TextView text, Json::JsonWriter& writer, TunnelBudget& budget)
{
    writer.Key("securityAssociations");
    writer.BeginArray();
    size_t total = 0;
    size_t written = 0;
    size_t position = 0;
    Base::TextView line = Text("");
    // IKE_SA 的对端地址在头行之后，所以先暂存，遇到下一个头行或结尾时写出
    Association pending = {Text(""), Text(""), Text(""), Text(""), false};
    bool hasPending = false;
    while (NextLine(text, position, line)) {
        Association association = {Text(""), Text(""), Text(""), Text(""), false};
        if (ParseSwanctlHeader(line, association)) {
            if (hasPending) {
                WriteAssociation(arena, writer, pending, total, written, budget);
            }
            pending = association;
            hasPending = true;
        } else if (hasPending && !pending.isChild) {
            Base::TextView address = Text("");
            if (ParseSwanctlRemote(line, address)) {
                pending.remoteAddress = address;
            }
        }
    }
    if (hasPending) {
        WriteAssociation(arena, writer, pending, total, written, budget);
    }
    CloseAssociations(writer, total);
}

void WriteOpenvpnInstances(Base::Arena& arena, const UciPackage& package, Json::JsonWriter& writer, TunnelBudget& budget)
{
    writer.Key("instances");
    writer.BeginArray();
    size_t total = 0;
    size_t written = 0;
    for (size_t index = 0; index < package.sectionCount; ++index) {
        const UciSection& section = package.sections[index];
        if (!section.type.Equals(Text("openvpn"))) {
            continue;
        }
        ++total;
        if (!HasRoom(budget, written, MAX_INSTANCES)) {
            continue;
        }
        ++written;
        writer.BeginObject();
        WriteSafeText(arena, writer, "name", section.name, budget);
        writer.Key("enabled");
        writer.Bool(FindUciValue(section, "enabled").Equals(Text("1")));
        const Base::TextView device = FindUciValue(section, "dev");
        if (device.length > 0) {
            WriteSafeText(arena, writer, "device", device, budget);
        }
        const Base::TextView protocol = FindUciValue(section, "proto");
        if (protocol.length > 0) {
            WriteSafeText(arena, writer, "proto", protocol, budget);
        }
        WritePortField(writer, "port", FindUciValue(section, "port"));
        // 用外部配置文件时角色写在文件里，这里不读取文件
        const bool hasConfigFile = FindUciValue(section, "config").length > 0;
        writer.Key("usesConfigFile");
        writer.Bool(hasConfigFile);
        if (!hasConfigFile) {
            writer.Key("role");
            writer.Text(Text(FindUciValue(section, "client").Equals(Text("1")) ? "client" : "server"));
        }
        writer.EndObject();
    }
    writer.EndArray();
    writer.Key("instanceCount");
    writer.Uint64(total);
}

void WriteFrpcProxies(Base::Arena& arena, const UciPackage& package, Json::JsonWriter& writer, TunnelBudget& budget)
{
    writer.Key("proxies");
    writer.BeginArray();
    size_t total = 0;
    size_t written = 0;
    for (size_t index = 0; index < package.sectionCount; ++index) {
        const UciSection& section = package.sections[index];
        // 名为 common 的节是全局设置，含令牌，整节跳过
        if (!section.type.Equals(Text("conf")) || section.name.Equals(Text("common"))) {
            continue;
        }
        ++total;
        if (!HasRoom(budget, written, MAX_PROXIES)) {
            continue;
        }
        ++written;
        const bool isVisitor = FindUciValue(section, "role").Equals(Text("visitor"));
        Base::TextView name = FindUciValue(section, "name");
        if (name.length == 0) {
            name = section.name;
        }
        Base::TextView type = FindUciValue(section, "type");
        if (type.length == 0) {
            type = Text(isVisitor ? "stcp" : "tcp");
        }
        writer.BeginObject();
        WriteSafeText(arena, writer, "name", name, budget);
        WriteSafeText(arena, writer, "type", type, budget);
        writer.Key("role");
        writer.Text(Text(isVisitor ? "visitor" : "proxy"));
        writer.Key("enabled");
        writer.Bool(!FindUciValue(section, "enabled").Equals(Text("0")));
        WritePortField(writer, "localPort", FindUciValue(section, "local_port"));
        WritePortField(writer, "remotePort", FindUciValue(section, "remote_port"));
        WritePortField(writer, "bindPort", FindUciValue(section, "bind_port"));
        writer.EndObject();
    }
    writer.EndArray();
    writer.Key("proxyCount");
    writer.Uint64(total);
}

void WriteFrpsPorts(const UciPackage& package, Json::JsonWriter& writer)
{
    writer.Key("server");
    writer.BeginObject();
    for (size_t index = 0; index < package.sectionCount; ++index) {
        const UciSection& section = package.sections[index];
        if (section.type.Equals(Text("conf")) && section.name.Equals(Text("common"))) {
            WritePortField(writer, "bindPort", FindUciValue(section, "bind_port"));
            break;
        }
    }
    writer.EndObject();
}

}
