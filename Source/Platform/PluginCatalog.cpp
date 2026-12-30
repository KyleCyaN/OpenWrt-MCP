// 插件目录实现：解析插件描述 JSON，检查必填成员与端口，按 id 升序排列。
// SPDX-License-Identifier: GPL-3.0-only

#include "Platform/PluginCatalog.h"

#include "Base/Runtime.h"
#include "Json/JsonValue.h"

#include <string.h>

namespace Platform {

namespace {
// 端口的上限
const uint64_t MAX_PORT = 65535;

// JSON 成员名
const char* const PLUGINS_KEY = "plugins";
const char* const ID_KEY = "id";
const char* const TITLE_KEY = "title";
const char* const CATEGORY_KEY = "category";
const char* const VERIFIED_KEY = "verified";
const char* const SERVICES_KEY = "services";
const char* const CONFIGS_KEY = "configs";
const char* const PACKAGES_KEY = "packages";
const char* const PROCESSES_KEY = "processes";
const char* const COMMAND_MARKERS_KEY = "commandMarkers";
const char* const LOG_FILES_KEY = "logFiles";
const char* const PORTS_KEY = "ports";
const char* const PORT_KEY = "port";
const char* const PROTOCOL_KEY = "protocol";
const char* const PURPOSE_KEY = "purpose";

// 端口的协议取值
const char* const PROTOCOL_TCP = "tcp";
const char* const PROTOCOL_UDP = "udp";
const char* const PROTOCOL_BOTH = "both";

// 失败说明
const char* const INVALID_DOCUMENT_MESSAGE = "invalid plugin document";
const char* const DUPLICATE_ID_MESSAGE = "duplicate plugin id";
const char* const OUT_OF_MEMORY_MESSAGE = "out of request memory";

// 空文本使用的静态内容，保证空文本的 data 不为空
const char EMPTY_TEXT[] = "";

// 空文本的视图
Base::TextView EmptyText()
{
    Base::TextView view;
    view.data = EMPTY_TEXT;
    view.length = 0;
    return view;
}

// 复制文本到 Arena；内存不足时返回 data 为空视图；空文本返回静态空串
Base::TextView CopyText(Base::Arena& arena, Base::TextView text)
{
    if (text.length == 0) {
        return EmptyText();
    }
    char* copy = static_cast<char*>(arena.Allocate(text.length, 1));
    if (copy == nullptr) {
        Base::TextView failed;
        failed.data = nullptr;
        failed.length = 0;
        return failed;
    }
    memcpy(copy, text.data, text.length);
    Base::TextView result;
    result.data = copy;
    result.length = text.length;
    return result;
}

// 读取一个必填的文本成员；不是文本或内存不足时返回 false
bool ReadRequiredText(Base::Arena& arena, const Json::JsonValue& object, const char* memberName, Base::TextView& value)
{
    Json::JsonValue member;
    if (!object.FindMember(memberName, member)) {
        return false;
    }
    Base::TextView text;
    if (!member.GetText(text)) {
        return false;
    }
    value = CopyText(arena, text);
    return value.data != nullptr;
}

// 读取一个文本数组成员并追加到 array；成员不存在时什么也不做
bool ReadTextArray(Base::Arena& arena, const Json::JsonValue& object, const char* memberName,
    Base::Array<Base::TextView>& array)
{
    Json::JsonValue member;
    if (!object.FindMember(memberName, member)) {
        return true;
    }
    if (member.Type() != Json::JsonType::ARRAY) {
        return false;
    }
    const size_t itemCount = member.ItemCount();
    for (size_t index = 0; index < itemCount; ++index) {
        Json::JsonValue item;
        if (!member.ItemAt(index, item)) {
            return false;
        }
        Base::TextView text;
        if (!item.GetText(text)) {
            return false;
        }
        Base::TextView copied = CopyText(arena, text);
        if (copied.data == nullptr) {
            return false;
        }
        const Base::Status pushStatus = array.Push(copied);
        if (!pushStatus.IsOk()) {
            return false;
        }
    }
    return true;
}

// 读取一个端口对象
bool ReadPort(Base::Arena& arena, const Json::JsonValue& value, PluginPort& port)
{
    if (value.Type() != Json::JsonType::OBJECT) {
        return false;
    }
    Json::JsonValue portMember;
    if (!value.FindMember(PORT_KEY, portMember)) {
        return false;
    }
    int64_t portNumber = 0;
    if (!portMember.GetInt64(portNumber) || portNumber < 1
        || static_cast<uint64_t>(portNumber) > MAX_PORT) {
        return false;
    }
    Json::JsonValue protocolMember;
    if (!value.FindMember(PROTOCOL_KEY, protocolMember)) {
        return false;
    }
    Base::TextView protocolText;
    if (!protocolMember.GetText(protocolText)) {
        return false;
    }
    const Base::TextView tcpName = Base::TextView::FromCString(PROTOCOL_TCP);
    const Base::TextView udpName = Base::TextView::FromCString(PROTOCOL_UDP);
    const Base::TextView bothName = Base::TextView::FromCString(PROTOCOL_BOTH);
    if (!protocolText.Equals(tcpName) && !protocolText.Equals(udpName) && !protocolText.Equals(bothName)) {
        return false;
    }
    Json::JsonValue purposeMember;
    if (!value.FindMember(PURPOSE_KEY, purposeMember)) {
        return false;
    }
    Base::TextView purposeText;
    if (!purposeMember.GetText(purposeText)) {
        return false;
    }
    port.port = static_cast<uint16_t>(portNumber);
    port.protocol = CopyText(arena, protocolText);
    if (port.protocol.data == nullptr) {
        return false;
    }
    port.purpose = CopyText(arena, purposeText);
    if (port.purpose.data == nullptr) {
        return false;
    }
    return true;
}

// 读取 ports 数组；成员不存在时什么也不做
bool ReadPorts(Base::Arena& arena, const Json::JsonValue& object, Base::Array<PluginPort>& ports)
{
    Json::JsonValue member;
    if (!object.FindMember(PORTS_KEY, member)) {
        return true;
    }
    if (member.Type() != Json::JsonType::ARRAY) {
        return false;
    }
    const size_t itemCount = member.ItemCount();
    for (size_t index = 0; index < itemCount; ++index) {
        Json::JsonValue item;
        if (!member.ItemAt(index, item)) {
            return false;
        }
        PluginPort port;
        port.port = 0;
        port.protocol = EmptyText();
        port.purpose = EmptyText();
        if (!ReadPort(arena, item, port)) {
            return false;
        }
        const Base::Status pushStatus = ports.Push(port);
        if (!pushStatus.IsOk()) {
            return false;
        }
    }
    return true;
}

// 解析一个插件对象；成功时 descriptor 指向 Arena 里新建的描述。
// 解析失败或内存不足都返回 INVALID_ARGUMENT。
Base::Status ReadDescriptor(Base::Arena& arena, const Json::JsonValue& value, PluginDescriptor*& descriptor)
{
    if (value.Type() != Json::JsonType::OBJECT) {
        return Base::Status::Fail(Base::StatusCode::INVALID_ARGUMENT, INVALID_DOCUMENT_MESSAGE);
    }
    void* storage = arena.Allocate(sizeof(PluginDescriptor), alignof(PluginDescriptor));
    if (storage == nullptr) {
        return Base::Status::Fail(Base::StatusCode::UNAVAILABLE, OUT_OF_MEMORY_MESSAGE);
    }
    PluginDescriptor* created = new (storage) PluginDescriptor(arena);
    if (!ReadRequiredText(arena, value, ID_KEY, created->id)
        || !ReadRequiredText(arena, value, TITLE_KEY, created->title)
        || !ReadRequiredText(arena, value, CATEGORY_KEY, created->category)) {
        return Base::Status::Fail(Base::StatusCode::INVALID_ARGUMENT, INVALID_DOCUMENT_MESSAGE);
    }
    Json::JsonValue verifiedMember;
    if (!value.FindMember(VERIFIED_KEY, verifiedMember)) {
        return Base::Status::Fail(Base::StatusCode::INVALID_ARGUMENT, INVALID_DOCUMENT_MESSAGE);
    }
    bool isVerified = false;
    if (!verifiedMember.GetBool(isVerified)) {
        return Base::Status::Fail(Base::StatusCode::INVALID_ARGUMENT, INVALID_DOCUMENT_MESSAGE);
    }
    created->isVerified = isVerified;
    if (!ReadTextArray(arena, value, SERVICES_KEY, created->services)
        || !ReadTextArray(arena, value, CONFIGS_KEY, created->configs)
        || !ReadTextArray(arena, value, PACKAGES_KEY, created->packages)
        || !ReadTextArray(arena, value, PROCESSES_KEY, created->processes)
        || !ReadTextArray(arena, value, COMMAND_MARKERS_KEY, created->commandMarkers)
        || !ReadTextArray(arena, value, LOG_FILES_KEY, created->logFiles)
        || !ReadPorts(arena, value, created->ports)) {
        return Base::Status::Fail(Base::StatusCode::INVALID_ARGUMENT, INVALID_DOCUMENT_MESSAGE);
    }
    descriptor = created;
    return Base::Status::Ok();
}

// 按字节比较两个 id，id 小于 other 时返回负数
int CompareIds(Base::TextView id, Base::TextView other)
{
    const size_t common = id.length < other.length ? id.length : other.length;
    const int order = common == 0 ? 0 : memcmp(id.data, other.data, common);
    if (order != 0) {
        return order;
    }
    if (id.length < other.length) {
        return -1;
    }
    if (id.length > other.length) {
        return 1;
    }
    return 0;
}
}

PluginDescriptor::PluginDescriptor(Base::Arena& arena)
    : services(arena), configs(arena), packages(arena), processes(arena), commandMarkers(arena), logFiles(arena),
      ports(arena)
{
    id = EmptyText();
    title = EmptyText();
    category = EmptyText();
    isVerified = false;
}

Base::Status ParsePluginDocument(Base::Arena& arena, Base::TextView documentJson, Base::Array<PluginDescriptor*>& plugins)
{
    const Base::Status invalid = Base::Status::Fail(Base::StatusCode::INTERNAL, INVALID_DOCUMENT_MESSAGE);
    Json::JsonDocument document;
    const Base::Status parseStatus = document.Parse(documentJson);
    if (!parseStatus.IsOk()) {
        return invalid;
    }
    Json::JsonValue root = document.Root();
    if (root.Type() != Json::JsonType::OBJECT) {
        return invalid;
    }
    Json::JsonValue pluginsValue;
    if (!root.FindMember(PLUGINS_KEY, pluginsValue) || pluginsValue.Type() != Json::JsonType::ARRAY) {
        return invalid;
    }
    const size_t itemCount = pluginsValue.ItemCount();
    for (size_t index = 0; index < itemCount; ++index) {
        Json::JsonValue item;
        if (!pluginsValue.ItemAt(index, item)) {
            return invalid;
        }
        PluginDescriptor* descriptor = nullptr;
        const Base::Status readStatus = ReadDescriptor(arena, item, descriptor);
        if (readStatus.code == Base::StatusCode::INVALID_ARGUMENT) {
            return invalid;
        }
        if (!readStatus.IsOk()) {
            return readStatus;
        }
        const Base::Status pushStatus = plugins.Push(descriptor);
        if (!pushStatus.IsOk()) {
            return pushStatus;
        }
    }
    return Base::Status::Ok();
}

Base::Status LoadPluginCatalog(Base::Arena& arena, Base::Array<PluginDescriptor*>& plugins)
{
    for (size_t index = 0; index < PLUGIN_DOCUMENT_COUNT; ++index) {
        const char* documentText = PLUGIN_DOCUMENTS[index];
        if (documentText == nullptr) {
            continue;
        }
        const Base::Status parseStatus =
            ParsePluginDocument(arena, Base::TextView::FromCString(documentText), plugins);
        if (!parseStatus.IsOk()) {
            return parseStatus;
        }
    }
    // 插入排序：按 id 升序
    for (size_t index = 1; index < plugins.Count(); ++index) {
        PluginDescriptor* current = plugins.At(index);
        size_t position = index;
        while (position > 0 && CompareIds(plugins.At(position - 1)->id, current->id) > 0) {
            plugins.At(position) = plugins.At(position - 1);
            --position;
        }
        plugins.At(position) = current;
    }
    // 排好序后，重复的 id 一定相邻
    for (size_t index = 1; index < plugins.Count(); ++index) {
        if (CompareIds(plugins.At(index - 1)->id, plugins.At(index)->id) == 0) {
            return Base::Status::Fail(Base::StatusCode::INTERNAL, DUPLICATE_ID_MESSAGE);
        }
    }
    return Base::Status::Ok();
}

}
