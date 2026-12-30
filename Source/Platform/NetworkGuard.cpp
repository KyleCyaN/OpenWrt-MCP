// 网络接口保护实现：解析连接地址与 netifd 接口列表，判断连接承载在哪个接口上。
// SPDX-License-Identifier: GPL-3.0-only

#include "Platform/NetworkGuard.h"

#include "Base/TextBuffer.h"
#include "Json/JsonValue.h"
#include "Platform/UbusClient.h"
#include "System/Clock.h"

#include <arpa/inet.h>
#include <dirent.h>
#include <netinet/in.h>
#include <stddef.h>
#include <stdint.h>
#include <stdlib.h>
#include <string.h>
#include <sys/socket.h>
#include <unistd.h>

namespace Platform {

namespace {
// 环境变量里保存连接信息的变量名
const char* const SSH_CONNECTION_NAME = "SSH_CONNECTION";

// 查看本进程套接字时读取的目录，以及最多查看的目录项个数
const char* const DESCRIPTOR_DIRECTORY_PATH = "/proc/self/fd";
const size_t MAX_DESCRIPTOR_COUNT = 1024;

// 一次网络接口读取的相关上限
const size_t MAX_INTERFACE_COUNT = 256;
const int MAX_UBUS_TIMEOUT_MS = 5000;
const size_t UBUS_REPLY_BYTES = 1048576;
const size_t UBUS_ARENA_CHUNK_BYTES = 16384;
const size_t UBUS_ARENA_MAX_BYTES = 2097152;

// 地址文本缓冲大小：IPv4 最长 15 字节，IPv6 最长 45 字节，各留出结尾的 0
const size_t ADDRESS_TEXT_BYTES = 46;

// ubus 对象与调用的方法
const char* const UBUS_NETWORK_OBJECT = "network.interface";
const char* const UBUS_DUMP_METHOD = "dump";

// 失败时的英文说明
const char* const TIMED_OUT_MESSAGE = "ubus call timed out";
const char* const UNEXPECTED_REPLY_MESSAGE = "unexpected netifd reply";
const char* const TOO_MANY_INTERFACES_MESSAGE = "too many network interfaces";
const char* const OUT_OF_MEMORY_MESSAGE = "out of request memory";
const char* const LOOPBACK_MESSAGE = "the loopback interface cannot be stopped";
const char* const NOT_FOUND_MESSAGE = "interface not found";
const char* const UNKNOWN_MESSAGE = "cannot tell which interface carries this connection";
const char* const CARRIES_MESSAGE = "this interface carries the current connection";

// 回环接口的名字
const Base::TextView LOOPBACK_NAME = Base::TextView::FromCString("loopback");

// 解析后的地址：按 IPv4 或 IPv6 的 4 或 16 字节保存，全部按字节比较
struct ParsedAddress {
    // 地址字节是否有效
    bool isValid;
    // 是否为 IPv6 地址；是时用 ipv6Bytes，否则用 ipv4Bytes
    bool isIpv6;
    // IPv4 地址的 4 个字节
    unsigned char ipv4Bytes[4];
    // IPv6 地址的 16 个字节
    unsigned char ipv6Bytes[16];
};

// 一个接口的临时解析结果
struct InterfaceEntry {
    // 接口名
    Base::TextView name;
    // device 字段的原文，可能带 '@' 前缀
    Base::TextView rawDevice;
    // l3_device 字段的原文，可能带 '@' 前缀
    Base::TextView rawL3Device;
    // 这个接口是否拥有当前连接的本地地址
    bool ownsLocalAddress;
};

// 空视图
Base::TextView EmptyView()
{
    Base::TextView view;
    view.data = nullptr;
    view.length = 0;
    return view;
}

// 把文本复制到 Arena，结果以 0 结尾；空文本得到空视图，内存不足返回 false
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

// 判断指定字节是否全为 0
bool AllZero(const unsigned char* data, size_t length)
{
    for (size_t index = 0; index < length; ++index) {
        if (data[index] != 0) {
            return false;
        }
    }
    return true;
}

// 判断解析后的地址是否为回环地址：127.0.0.0/8 或 ::1
bool IsLoopbackAddress(const ParsedAddress& address)
{
    if (!address.isValid) {
        return false;
    }
    if (!address.isIpv6) {
        return address.ipv4Bytes[0] == 127;
    }
    return AllZero(address.ipv6Bytes, 15) && address.ipv6Bytes[15] == 1;
}

// 判断两个解析后的地址的字节是否相同
bool AddressEquals(const ParsedAddress& first, const ParsedAddress& second)
{
    if (!first.isValid || !second.isValid || first.isIpv6 != second.isIpv6) {
        return false;
    }
    if (first.isIpv6) {
        return memcmp(first.ipv6Bytes, second.ipv6Bytes, sizeof(first.ipv6Bytes)) == 0;
    }
    return memcmp(first.ipv4Bytes, second.ipv4Bytes, sizeof(first.ipv4Bytes)) == 0;
}

// 去掉 '%' 及其后面的接口名
Base::TextView StripZone(Base::TextView text)
{
    for (size_t index = 0; index < text.length; ++index) {
        if (text.data[index] == '%') {
            return text.Slice(0, index);
        }
    }
    return text;
}

// 把 IPv6 的 16 个字节写进地址：::ffff:a.b.c.d 是 IPv4 映射地址，取后 4 字节当作 IPv4
void AssignIpv6Bytes(const unsigned char* bytes, ParsedAddress& address)
{
    memset(address.ipv4Bytes, 0, sizeof(address.ipv4Bytes));
    memset(address.ipv6Bytes, 0, sizeof(address.ipv6Bytes));
    // ::ffff:a.b.c.d 的前 10 个字节为 0，接着是 2 个 0xFF
    if (AllZero(bytes, 10) && bytes[10] == 0xFF && bytes[11] == 0xFF) {
        memcpy(address.ipv4Bytes, bytes + 12, sizeof(address.ipv4Bytes));
        address.isIpv6 = false;
        return;
    }
    memcpy(address.ipv6Bytes, bytes, sizeof(address.ipv6Bytes));
    address.isIpv6 = true;
}

// 解析地址文本：去掉接口名，::ffff:a.b.c.d 当作 IPv4，用 inet_pton 解析后返回字节
ParsedAddress ParseAddress(Base::TextView text)
{
    ParsedAddress parsed;
    parsed.isValid = false;
    parsed.isIpv6 = false;
    memset(parsed.ipv4Bytes, 0, sizeof(parsed.ipv4Bytes));
    memset(parsed.ipv6Bytes, 0, sizeof(parsed.ipv6Bytes));
    const Base::TextView addressText = StripZone(text);
    if (addressText.length == 0 || addressText.length >= ADDRESS_TEXT_BYTES) {
        return parsed;
    }
    char addressBuffer[ADDRESS_TEXT_BYTES];
    memcpy(addressBuffer, addressText.data, addressText.length);
    addressBuffer[addressText.length] = '\0';

    struct in_addr ipv4Address;
    memset(&ipv4Address, 0, sizeof(ipv4Address));
    if (inet_pton(AF_INET, addressBuffer, &ipv4Address) == 1) {
        memcpy(parsed.ipv4Bytes, &ipv4Address.s_addr, sizeof(parsed.ipv4Bytes));
        parsed.isValid = true;
        return parsed;
    }

    struct in6_addr ipv6Address;
    memset(&ipv6Address, 0, sizeof(ipv6Address));
    if (inet_pton(AF_INET6, addressBuffer, &ipv6Address) == 1) {
        AssignIpv6Bytes(ipv6Address.s6_addr, parsed);
        parsed.isValid = true;
    }
    return parsed;
}

// 用 inet_ntop 把解析后的地址写成规范文本并复制到 Arena；无法写出时得到空视图
Base::TextView FormatAddress(Base::Arena& arena, const ParsedAddress& address)
{
    if (!address.isValid) {
        return EmptyView();
    }
    char text[ADDRESS_TEXT_BYTES];
    memset(text, 0, sizeof(text));
    const char* formatted = nullptr;
    if (address.isIpv6) {
        unsigned char bytes[16];
        memcpy(bytes, address.ipv6Bytes, sizeof(bytes));
        formatted = inet_ntop(AF_INET6, bytes, text, sizeof(text));
    } else {
        unsigned char bytes[4];
        memcpy(bytes, address.ipv4Bytes, sizeof(bytes));
        formatted = inet_ntop(AF_INET, bytes, text, sizeof(text));
    }
    if (formatted == nullptr) {
        return EmptyView();
    }
    Base::TextView copy = EmptyView();
    if (!CopyText(arena, Base::TextView::FromCString(text), copy)) {
        return EmptyView();
    }
    return copy;
}

// 判断两个地址文本是否指向同一个地址；任一无法解析时返回 false
bool SameAddress(Base::TextView first, Base::TextView second)
{
    const ParsedAddress firstParsed = ParseAddress(first);
    const ParsedAddress secondParsed = ParseAddress(second);
    return AddressEquals(firstParsed, secondParsed);
}

// 解析一个 1 到 65535 之间的十进制端口
bool ParsePort(Base::TextView text, uint64_t& port)
{
    uint64_t value = 0;
    if (!text.ParseUint64(value)) {
        return false;
    }
    if (value < 1 || value > 65535) {
        return false;
    }
    port = value;
    return true;
}

// 取对象的某个文本成员，缺失或不是文本时得到空视图
Base::TextView MemberText(const Json::JsonValue& object, const char* name)
{
    Json::JsonValue member;
    if (!object.FindMember(name, member)) {
        return EmptyView();
    }
    Base::TextView text = EmptyView();
    if (!member.GetText(text)) {
        return EmptyView();
    }
    return text;
}

// 取对象的某个布尔成员，缺失或不是布尔时得到 false
bool MemberBool(const Json::JsonValue& object, const char* name)
{
    Json::JsonValue member;
    if (!object.FindMember(name, member)) {
        return false;
    }
    bool value = false;
    if (!member.GetBool(value)) {
        return false;
    }
    return value;
}

// 遍历数组字段，把每一项的 address 字段交给回调
template <typename Handler>
void ForEachAddressItem(const Json::JsonValue& object, const char* arrayName, Handler&& handler)
{
    Json::JsonValue items;
    if (!object.FindMember(arrayName, items)) {
        return;
    }
    const size_t itemCount = items.ItemCount();
    for (size_t index = 0; index < itemCount; ++index) {
        Json::JsonValue item;
        if (!items.ItemAt(index, item)) {
            continue;
        }
        handler(MemberText(item, "address"));
    }
}

// 判断接口是否拥有指定的本地地址：ipv4-address、ipv6-address 或 ipv6-prefix-assignment 的 local-address
bool InterfaceOwnsAddress(const Json::JsonValue& item, Base::TextView localAddress)
{
    bool owns = false;
    ForEachAddressItem(item, "ipv4-address", [&](Base::TextView itemAddress) {
        if (!owns && SameAddress(itemAddress, localAddress)) {
            owns = true;
        }
    });
    ForEachAddressItem(item, "ipv6-address", [&](Base::TextView itemAddress) {
        if (!owns && SameAddress(itemAddress, localAddress)) {
            owns = true;
        }
    });
    Json::JsonValue prefixes;
    if (!owns && item.FindMember("ipv6-prefix-assignment", prefixes)) {
        const size_t prefixCount = prefixes.ItemCount();
        for (size_t prefixIndex = 0; prefixIndex < prefixCount && !owns; ++prefixIndex) {
            Json::JsonValue prefix;
            if (!prefixes.ItemAt(prefixIndex, prefix)) {
                continue;
            }
            Json::JsonValue prefixLocal;
            if (!prefix.FindMember("local-address", prefixLocal)) {
                continue;
            }
            if (SameAddress(MemberText(prefixLocal, "address"), localAddress)) {
                owns = true;
            }
        }
    }
    return owns;
}

// 去掉设备名开头的 '@'，没有时原样返回
Base::TextView StripLeadingAt(Base::TextView text)
{
    if (text.length > 0 && text.data[0] == '@') {
        return text.Slice(1, text.length - 1);
    }
    return text;
}

// 判断两个设备名是否指同一个设备：相等，或去掉 '@' 后相等
bool SameDeviceOrAlias(Base::TextView first, Base::TextView second)
{
    if (first.length == 0 || second.length == 0) {
        return false;
    }
    return first.Equals(second) || StripLeadingAt(first).Equals(StripLeadingAt(second));
}

// 判断一个接口是否与某个拥有本地地址的接口使用同一个设备、通过 @ 引用它，或是同一个接口
bool SharesDeviceWithOwner(const InterfaceEntry& entry, const InterfaceEntry& owner)
{
    if (SameDeviceOrAlias(entry.rawDevice, owner.rawDevice) || SameDeviceOrAlias(entry.rawDevice, owner.rawL3Device) ||
        SameDeviceOrAlias(entry.rawL3Device, owner.rawDevice) || SameDeviceOrAlias(entry.rawL3Device, owner.rawL3Device)) {
        return true;
    }
    // device 以 '@' 开头时，'@' 后面的接口名与已标出的接口相同也算
    if (owner.name.length > 0 && StripLeadingAt(entry.rawDevice).Equals(owner.name)) {
        return true;
    }
    return entry.name.Equals(owner.name);
}

// 把接口追加到结果；超过数量上限或内存不足时返回 false
bool PushInterface(Base::Arena& arena, Base::Array<GuardedInterface>& interfaces, const InterfaceEntry& entry,
    Base::TextView device, bool isUp, bool carriesConnection)
{
    if (interfaces.Count() >= MAX_INTERFACE_COUNT) {
        return false;
    }
    GuardedInterface stored;
    stored.name = EmptyView();
    stored.device = EmptyView();
    stored.isUp = isUp;
    stored.carriesConnection = carriesConnection;
    if (!CopyText(arena, entry.name, stored.name) || !CopyText(arena, device, stored.device)) {
        return false;
    }
    return interfaces.Push(stored).IsOk();
}

// 把一个 sockaddr 里的地址字节取出；不是 IPv4 或 IPv6 时返回 false
bool ReadSocketAddress(const struct sockaddr_storage& storage, ParsedAddress& address)
{
    address.isValid = false;
    address.isIpv6 = false;
    memset(address.ipv4Bytes, 0, sizeof(address.ipv4Bytes));
    memset(address.ipv6Bytes, 0, sizeof(address.ipv6Bytes));
    if (storage.ss_family == AF_INET) {
        const struct sockaddr_in* ipv4 = reinterpret_cast<const struct sockaddr_in*>(&storage);
        memcpy(address.ipv4Bytes, &ipv4->sin_addr.s_addr, sizeof(address.ipv4Bytes));
        address.isValid = true;
        return true;
    }
    if (storage.ss_family == AF_INET6) {
        const struct sockaddr_in6* ipv6 = reinterpret_cast<const struct sockaddr_in6*>(&storage);
        AssignIpv6Bytes(ipv6->sin6_addr.s6_addr, address);
        address.isValid = true;
        return true;
    }
    return false;
}

// 从 /proc/self/fd 里找出唯一一个已经连接的 TCP 套接字，用它的本机地址与对端地址填充结果
bool FindConnectedSocketAddress(Base::Arena& arena, ConnectionAddress& address)
{
    address.isKnown = false;
    address.localAddress = EmptyView();
    address.remoteAddress = EmptyView();

    DIR* directory = opendir(DESCRIPTOR_DIRECTORY_PATH);
    if (directory == nullptr) {
        return false;
    }
    const int directoryDescriptor = dirfd(directory);
    size_t foundCount = 0;
    ParsedAddress foundLocal;
    ParsedAddress foundRemote;
    memset(&foundLocal, 0, sizeof(foundLocal));
    memset(&foundRemote, 0, sizeof(foundRemote));
    foundLocal.isValid = false;
    foundLocal.isIpv6 = false;
    foundRemote.isValid = false;
    foundRemote.isIpv6 = false;

    size_t examined = 0;
    while (examined < MAX_DESCRIPTOR_COUNT) {
        struct dirent* entry = readdir(directory);
        if (entry == nullptr) {
            break;
        }
        if (strcmp(entry->d_name, ".") == 0 || strcmp(entry->d_name, "..") == 0) {
            continue;
        }
        ++examined;
        uint64_t parsedDescriptor = 0;
        if (!Base::TextView::FromCString(entry->d_name).ParseUint64(parsedDescriptor)) {
            continue;
        }
        if (parsedDescriptor > static_cast<uint64_t>(INT32_MAX)) {
            continue;
        }
        const int descriptor = static_cast<int>(parsedDescriptor);
        if (descriptor < 0 || descriptor == directoryDescriptor) {
            continue;
        }

        int socketType = 0;
        socklen_t optionBytes = static_cast<socklen_t>(sizeof(socketType));
        if (getsockopt(descriptor, SOL_SOCKET, SO_TYPE, &socketType, &optionBytes) != 0) {
            continue;
        }
        if (socketType != SOCK_STREAM) {
            continue;
        }
        int acceptConnection = 0;
        optionBytes = static_cast<socklen_t>(sizeof(acceptConnection));
        if (getsockopt(descriptor, SOL_SOCKET, SO_ACCEPTCONN, &acceptConnection, &optionBytes) != 0) {
            continue;
        }
        if (acceptConnection != 0) {
            continue;
        }

        struct sockaddr_storage localStorage;
        struct sockaddr_storage peerStorage;
        memset(&localStorage, 0, sizeof(localStorage));
        memset(&peerStorage, 0, sizeof(peerStorage));
        socklen_t localLength = static_cast<socklen_t>(sizeof(localStorage));
        socklen_t peerLength = static_cast<socklen_t>(sizeof(peerStorage));
        if (getpeername(descriptor, reinterpret_cast<struct sockaddr*>(&peerStorage), &peerLength) != 0) {
            continue;
        }
        if (getsockname(descriptor, reinterpret_cast<struct sockaddr*>(&localStorage), &localLength) != 0) {
            continue;
        }

        ParsedAddress socketLocal;
        ParsedAddress socketRemote;
        if (!ReadSocketAddress(localStorage, socketLocal) || !ReadSocketAddress(peerStorage, socketRemote)) {
            continue;
        }
        ++foundCount;
        if (foundCount == 1) {
            foundLocal = socketLocal;
            foundRemote = socketRemote;
        }
    }
    closedir(directory);

    if (foundCount != 1) {
        return false;
    }
    if (IsLoopbackAddress(foundLocal)) {
        return false;
    }
    const Base::TextView localText = FormatAddress(arena, foundLocal);
    const Base::TextView remoteText = FormatAddress(arena, foundRemote);
    if (localText.length == 0 || remoteText.length == 0) {
        return false;
    }
    address.isKnown = true;
    address.localAddress = localText;
    address.remoteAddress = remoteText;
    return true;
}

}

bool ParseSshConnection(Base::Arena& arena, Base::TextView text, ConnectionAddress& address)
{
    address.isKnown = false;
    address.localAddress = EmptyView();
    address.remoteAddress = EmptyView();

    const Base::TextView trimmed = text.Trim();
    // 按空格切成四段，要求正好四段且没有空段
    Base::TextView parts[4];
    memset(parts, 0, sizeof(parts));
    size_t partCount = 0;
    size_t partStart = 0;
    for (size_t position = 0; position <= trimmed.length; ++position) {
        const bool atEnd = position == trimmed.length;
        if (!atEnd && trimmed.data[position] != ' ') {
            continue;
        }
        const Base::TextView part = trimmed.Slice(partStart, position - partStart);
        if (partCount >= 4 || part.length == 0) {
            return false;
        }
        parts[partCount] = part;
        ++partCount;
        partStart = position + 1;
    }
    if (partCount != 4) {
        return false;
    }

    uint64_t remotePort = 0;
    uint64_t localPort = 0;
    if (!ParsePort(parts[1], remotePort) || !ParsePort(parts[3], localPort)) {
        return false;
    }
    const ParsedAddress remoteParsed = ParseAddress(parts[0]);
    const ParsedAddress localParsed = ParseAddress(parts[2]);
    if (!remoteParsed.isValid || !localParsed.isValid) {
        return false;
    }
    const Base::TextView remoteText = FormatAddress(arena, remoteParsed);
    const Base::TextView localText = FormatAddress(arena, localParsed);
    if (remoteText.length == 0 || localText.length == 0) {
        return false;
    }
    address.isKnown = true;
    address.localAddress = localText;
    address.remoteAddress = remoteText;
    return true;
}

Base::Status FindConnectionAddress(Base::Arena& arena, ConnectionAddress& address)
{
    address.isKnown = false;
    address.localAddress = EmptyView();
    address.remoteAddress = EmptyView();

    const char* sshConnection = getenv(SSH_CONNECTION_NAME);
    if (sshConnection != nullptr && sshConnection[0] != '\0') {
        // 环境变量存在时只认它，解析失败也不再去找本进程的套接字
        if (ParseSshConnection(arena, Base::TextView::FromCString(sshConnection), address)) {
            const ParsedAddress localParsed = ParseAddress(address.localAddress);
            if (IsLoopbackAddress(localParsed)) {
                address.isKnown = false;
                address.localAddress = EmptyView();
                address.remoteAddress = EmptyView();
            }
        }
        return Base::Status::Ok();
    }
    // 没有环境变量时看本进程已连接的 TCP 套接字，找不到或不止一个都算不知道
    (void)FindConnectedSocketAddress(arena, address);
    return Base::Status::Ok();
}

Base::Status ParseGuardedInterfaces(Base::Arena& arena, Base::TextView dumpJson, const ConnectionAddress& address,
    Base::Array<GuardedInterface>& interfaces)
{
    Json::JsonDocument document;
    if (!document.Parse(dumpJson).IsOk()) {
        return Base::Status::Fail(Base::StatusCode::INTERNAL, UNEXPECTED_REPLY_MESSAGE);
    }
    const Json::JsonValue root = document.Root();
    Json::JsonValue interfaceItems;
    if (!root.FindMember("interface", interfaceItems) || interfaceItems.Type() != Json::JsonType::ARRAY) {
        return Base::Status::Fail(Base::StatusCode::INTERNAL, UNEXPECTED_REPLY_MESSAGE);
    }
    const size_t itemCount = interfaceItems.ItemCount();
    if (itemCount > MAX_INTERFACE_COUNT) {
        return Base::Status::Fail(Base::StatusCode::TOO_LARGE, TOO_MANY_INTERFACES_MESSAGE);
    }

    // 每个接口的关键字段与是否拥有本地地址；条目在 Arena 里分配，数量不超过接口上限
    const size_t slotCount = itemCount == 0 ? 1 : itemCount;
    if (slotCount > SIZE_MAX / sizeof(InterfaceEntry)) {
        return Base::Status::Fail(Base::StatusCode::UNAVAILABLE, OUT_OF_MEMORY_MESSAGE);
    }
    InterfaceEntry* entries = static_cast<InterfaceEntry*>(
        arena.Allocate(slotCount * sizeof(InterfaceEntry), alignof(InterfaceEntry)));
    if (entries == nullptr) {
        return Base::Status::Fail(Base::StatusCode::UNAVAILABLE, OUT_OF_MEMORY_MESSAGE);
    }
    size_t entryCount = 0;
    for (size_t index = 0; index < itemCount; ++index) {
        Json::JsonValue item;
        if (!interfaceItems.ItemAt(index, item)) {
            continue;
        }
        InterfaceEntry entry;
        entry.name = MemberText(item, "interface");
        entry.rawDevice = MemberText(item, "device");
        entry.rawL3Device = MemberText(item, "l3_device");
        entry.ownsLocalAddress = false;
        // 第一遍：找出拥有当前连接本地地址的接口
        if (address.isKnown && address.localAddress.length > 0) {
            entry.ownsLocalAddress = InterfaceOwnsAddress(item, address.localAddress);
        }
        entries[entryCount] = entry;
        ++entryCount;
    }

    bool anyOwner = false;
    for (size_t index = 0; index < entryCount; ++index) {
        if (entries[index].ownsLocalAddress) {
            anyOwner = true;
        }
    }

    // 第二遍：把拥有本地地址的接口，以及与它们使用同一个设备或通过 @ 引用它们的接口都标出来
    for (size_t index = 0; index < itemCount; ++index) {
        Json::JsonValue item;
        if (!interfaceItems.ItemAt(index, item)) {
            continue;
        }
        const InterfaceEntry& entry = entries[index];
        bool carries = entry.ownsLocalAddress;
        if (!carries && anyOwner) {
            for (size_t ownerIndex = 0; ownerIndex < entryCount && !carries; ++ownerIndex) {
                if (entries[ownerIndex].ownsLocalAddress && SharesDeviceWithOwner(entry, entries[ownerIndex])) {
                    carries = true;
                }
            }
        }
        const Base::TextView rawL3Device = entry.rawL3Device;
        const Base::TextView device = rawL3Device.length > 0 ? rawL3Device : entry.rawDevice;
        const bool isUp = MemberBool(item, "up");
        // 接口数量上限前面已经检查过，失败只可能是内存不足
        if (!PushInterface(arena, interfaces, entry, device, isUp, carries)) {
            return Base::Status::Fail(Base::StatusCode::UNAVAILABLE, OUT_OF_MEMORY_MESSAGE);
        }
    }
    return Base::Status::Ok();
}

Base::Status LoadGuardedInterfaces(Base::Arena& arena, int64_t deadlineMs, ConnectionAddress& address,
    Base::Array<GuardedInterface>& interfaces)
{
    const Base::Status addressStatus = FindConnectionAddress(arena, address);
    if (!addressStatus.IsOk()) {
        return addressStatus;
    }
    const int64_t remainingMs = deadlineMs - System::MonotonicMs();
    if (remainingMs <= 0) {
        return Base::Status::Fail(Base::StatusCode::TIMED_OUT, TIMED_OUT_MESSAGE);
    }
    const int timeoutMs = remainingMs < static_cast<int64_t>(MAX_UBUS_TIMEOUT_MS)
        ? static_cast<int>(remainingMs)
        : MAX_UBUS_TIMEOUT_MS;
    if (timeoutMs <= 0) {
        return Base::Status::Fail(Base::StatusCode::TIMED_OUT, TIMED_OUT_MESSAGE);
    }

    Base::Arena replyArena(UBUS_ARENA_CHUNK_BYTES, UBUS_ARENA_MAX_BYTES);
    Base::TextBuffer reply(replyArena, UBUS_REPLY_BYTES);
    UbusClient client;
    const Base::Status connectStatus = client.Connect();
    if (!connectStatus.IsOk()) {
        return connectStatus;
    }
    const Base::Status callStatus = client.Call(UBUS_NETWORK_OBJECT, UBUS_DUMP_METHOD, nullptr, timeoutMs, reply);
    if (!callStatus.IsOk()) {
        return callStatus;
    }
    return ParseGuardedInterfaces(arena, reply.View(), address, interfaces);
}

Base::Status CheckInterfaceStop(const ConnectionAddress& address, const Base::Array<GuardedInterface>& interfaces,
    Base::TextView name)
{
    if (name.Equals(LOOPBACK_NAME)) {
        return Base::Status::Fail(Base::StatusCode::PERMISSION_DENIED, LOOPBACK_MESSAGE);
    }
    bool found = false;
    bool anyCarries = false;
    for (size_t index = 0; index < interfaces.Count(); ++index) {
        const GuardedInterface& item = interfaces.At(index);
        if (item.carriesConnection) {
            anyCarries = true;
        }
        if (item.name.Equals(name)) {
            found = true;
        }
    }
    if (!found) {
        return Base::Status::Fail(Base::StatusCode::NOT_FOUND, NOT_FOUND_MESSAGE);
    }
    if (!address.isKnown || !anyCarries) {
        return Base::Status::Fail(Base::StatusCode::PERMISSION_DENIED, UNKNOWN_MESSAGE);
    }
    for (size_t index = 0; index < interfaces.Count(); ++index) {
        const GuardedInterface& item = interfaces.At(index);
        if (item.name.Equals(name) && item.carriesConnection) {
            return Base::Status::Fail(Base::StatusCode::PERMISSION_DENIED, CARRIES_MESSAGE);
        }
    }
    return Base::Status::Ok();
}

}
