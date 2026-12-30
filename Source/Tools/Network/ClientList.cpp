// client_list 工具：从 DHCP 租约、邻居表与无线关联信息列出局域网里的客户端。
// SPDX-License-Identifier: GPL-3.0-only

#include "Tools/Tool.h"

#include "Base/Arena.h"
#include "Base/Array.h"
#include "Base/Status.h"
#include "Base/TextBuffer.h"
#include "Base/TextView.h"
#include "Json/JsonValue.h"
#include "Json/JsonWriter.h"
#include "Platform/NetworkClients.h"
#include "Platform/UbusClient.h"
#include "Platform/UciStore.h"
#include "Policy/Redactor.h"
#include "System/Clock.h"
#include "System/FileReader.h"
#include "System/ProcessRunner.h"
#include "Tools/ToolSupport.h"

#include <dirent.h>
#include <stddef.h>
#include <stdint.h>
#include <stdio.h>
#include <string.h>
#include <sys/stat.h>
#include <time.h>

namespace Tools::ClientList {

namespace {
// 允许的参数个数
const size_t ALLOWED_ARGUMENT_COUNT = 2;

// 参数名与查询长度上限
const char* const QUERY_ARGUMENT = "query";
const char* const LIMIT_ARGUMENT = "limit";
const size_t MAX_QUERY_BYTES = 128;

// 客户端数量的范围与默认值
const int64_t MIN_CLIENT_LIMIT = 1;
const int64_t MAX_CLIENT_LIMIT = 1000;
const int64_t DEFAULT_CLIENT_LIMIT = 200;

// 数据来源名称
const char* const SOURCE_DHCP = "dhcp";
const char* const SOURCE_NEIGHBOURS = "neighbours";
const char* const SOURCE_WIRELESS = "wireless";

// 数量上限
const size_t MAX_LEASE_FILE_COUNT = 8;
const size_t MAX_WIRELESS_DEVICE_COUNT = 32;
const size_t MAX_CLIENT_COUNT = 2048;
const size_t MAX_ADDRESS_COUNT = 16;
const size_t MAX_TEXT_BYTES = 200000;

// 每个客户端的 JSON 结构开销，计入文本额度
const size_t CLIENT_OVERHEAD_BYTES = 200;

// 连接方式的固定文本
const char* const CONNECTION_WIRELESS = "wireless";
const char* const CONNECTION_WIRED = "wired";
const char* const CONNECTION_UNKNOWN = "unknown";

// 邻居过滤用到的文本
const char* const NO_ARP_STATE = "noarp";
const char* const PERMANENT_STATE = "permanent";
const char* const BROADCAST_PREFIX = "ff";
const char* const MULTICAST_PREFIX = "224.";
const char* const MULTICAST_PREFIX_2 = "239.";
const char* const BROADCAST_ADDRESS = "255.255.255.255";

// 文件与程序位置
const char* const DEFAULT_LEASE_FILE = "/tmp/dhcp.leases";
const char* const ARP_TABLE_PATH = "/proc/net/arp";
const char* const WIRELESS_SYSTEM_DIRECTORY = "/sys/class/ieee80211";
const char* const IP_NEIGH_ARGUMENT = "neigh";
const char* const IP_SHOW_ARGUMENT = "show";
const char* const IP_PATHS[] = {"/sbin/ip", "/usr/sbin/ip", "/usr/libexec/ip-full", "/bin/ip", nullptr};

// ubus 对象与方法
const char* const UBUS_IWINFO_OBJECT = "iwinfo";
const char* const UBUS_DEVICES_METHOD = "devices";
const char* const UBUS_ASSOCLIST_METHOD = "assoclist";

// 散列表容量，必须是 2 的幂
const size_t HASH_TABLE_CAPACITY = 4096;

// 读取文件与命令输出的上限
const size_t FILE_LIMIT = 1048576;
const size_t COMMAND_OUTPUT_LIMIT = 1048576;
const size_t COMMAND_ERROR_LIMIT = 4096;
const int NEIGH_TIMEOUT_MS = 3000;
const int WIRELESS_TIMEOUT_MS = 2000;

// 局部内存池：块大小与总量上限
const size_t REQUEST_CHUNK_BYTES = 65536;
const size_t REQUEST_MAX_BYTES = 8388608;
const size_t SMALL_CHUNK_BYTES = 1024;

// 遮蔽失败时的替换文本与内存不足的英文说明
const char* const REDACT_FAILED_TEXT = "***";
const char* const OUT_OF_MEMORY_MESSAGE = "out of request memory";

// 空的散列槽标记
const size_t EMPTY_SLOT = SIZE_MAX;

// 空文本
Base::TextView EmptyView()
{
    return Base::TextView::FromCString("");
}

// 把文本复制到 arena；空文本返回静态空串；内存不足返回 false
bool CopyTextToArena(Base::Arena& arena, Base::TextView source, Base::TextView& copy)
{
    if (source.length == 0) {
        copy = EmptyView();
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
    copy.data = block;
    copy.length = source.length;
    return true;
}

// 一个客户端的记录
struct ClientRecord {
    // MAC 的 48 位整数形式
    uint64_t macValue;
    // MAC 的小写文本
    Base::TextView macAddress;
    // 主机名
    Base::TextView hostName;
    // 邻居表里的接口
    Base::TextView device;
    // 邻居状态
    Base::TextView neighbourState;
    // 是否有租约
    bool hasLease;
    // 租约是否永久
    bool leasePermanent;
    // 租约到期时间
    int64_t leaseExpiresAt;
    // 是否出现在无线关联列表里
    bool isWireless;
    // 无线信号
    int64_t signalDbm;
    // 地址数量与地址
    size_t addressCount;
    Base::TextView addresses[MAX_ADDRESS_COUNT];
};

// 客户端的集合：按 MAC 合并，散列表查找
struct ClientCollection {
    // 指定客户端列表使用的内存池
    explicit ClientCollection(Base::Arena& arena) : clients(arena) {}

    // 客户端列表，按首次出现的顺序
    Base::Array<ClientRecord> clients;
    // 散列槽：存客户端下标，空槽为 EMPTY_SLOT
    size_t* slots;
};

// 候选的租约文件
struct LeaseFiles {
    // 文件路径
    Base::TextView paths[MAX_LEASE_FILE_COUNT];
    // 数量
    size_t count;
};

// 写出客户端时判断 connection 需要的环境信息
struct ClientContext {
    // 是否出现无线来源
    bool hasWirelessSource;
    // 系统里是否有无线设备
    bool hasWirelessSystemEntry;
};

// 把 MAC 文本换算成 48 位整数
uint64_t MacToValue(Base::TextView mac)
{
    uint64_t value = 0;
    for (size_t index = 0; index < mac.length; ++index) {
        const char current = mac.data[index];
        if (current == ':') {
            continue;
        }
        unsigned int digit = 0;
        if (current >= '0' && current <= '9') {
            digit = static_cast<unsigned int>(current - '0');
        } else if (current >= 'a' && current <= 'f') {
            digit = static_cast<unsigned int>(current - 'a') + 10;
        } else if (current >= 'A' && current <= 'F') {
            digit = static_cast<unsigned int>(current - 'A') + 10;
        }
        value = (value << 4) | static_cast<uint64_t>(digit);
    }
    return value;
}

// 计算散列下标
size_t HashMac(uint64_t value)
{
    uint64_t mixed = value * 0x9E3779B97F4A7C15ULL;
    mixed ^= mixed >> 29;
    uint64_t high = mixed >> 32;
    uint64_t low = mixed & 0xFFFFFFFFULL;
    return static_cast<size_t>((low ^ high) & static_cast<uint64_t>(HASH_TABLE_CAPACITY - 1));
}

// 在散列表中查找 MAC，返回客户端下标；没有时返回 SIZE_MAX
size_t FindClientIndex(const ClientCollection& collection, uint64_t macValue)
{
    size_t slot = HashMac(macValue);
    for (size_t probe = 0; probe < HASH_TABLE_CAPACITY; ++probe) {
        const size_t stored = collection.slots[slot];
        if (stored == EMPTY_SLOT) {
            return SIZE_MAX;
        }
        if (collection.clients.At(stored).macValue == macValue) {
            return stored;
        }
        slot = (slot + 1) & (HASH_TABLE_CAPACITY - 1);
    }
    return SIZE_MAX;
}

// 取一个客户端记录，没有时新建；达到数量上限或内存不足时返回 nullptr
ClientRecord* GetOrCreateClient(Base::Arena& arena, ClientCollection& collection, Base::TextView macText)
{
    const uint64_t macValue = MacToValue(macText);
    const size_t existing = FindClientIndex(collection, macValue);
    if (existing != SIZE_MAX) {
        return &collection.clients.At(existing);
    }
    if (collection.clients.Count() >= MAX_CLIENT_COUNT) {
        return nullptr;
    }
    ClientRecord record;
    record.macValue = macValue;
    record.macAddress = EmptyView();
    record.hostName = EmptyView();
    record.device = EmptyView();
    record.neighbourState = EmptyView();
    record.hasLease = false;
    record.leasePermanent = false;
    record.leaseExpiresAt = 0;
    record.isWireless = false;
    record.signalDbm = 0;
    record.addressCount = 0;
    if (!CopyTextToArena(arena, macText, record.macAddress)) {
        return nullptr;
    }
    if (!collection.clients.Push(record).IsOk()) {
        return nullptr;
    }
    const size_t newIndex = collection.clients.Count() - 1;
    size_t slot = HashMac(macValue);
    while (collection.slots[slot] != EMPTY_SLOT) {
        slot = (slot + 1) & (HASH_TABLE_CAPACITY - 1);
    }
    collection.slots[slot] = newIndex;
    return &collection.clients.At(newIndex);
}

// 把地址加入一个客户端，重复时不加入
void AddAddress(ClientRecord& record, Base::TextView address)
{
    if (address.length == 0 || record.addressCount >= MAX_ADDRESS_COUNT) {
        return;
    }
    for (size_t index = 0; index < record.addressCount; ++index) {
        if (record.addresses[index].Equals(address)) {
            return;
        }
    }
    record.addresses[record.addressCount] = address;
    ++record.addressCount;
}

// 检查地址是否以 prefix 开头（忽略大小写）
bool HasPrefix(Base::TextView address, const char* prefix)
{
    const Base::TextView prefixView = Base::TextView::FromCString(prefix);
    if (address.length < prefixView.length) {
        return false;
    }
    return address.Slice(0, prefixView.length).EqualsIgnoreCase(prefixView);
}

// 邻居是否属于局域网一侧
bool KeepNeighbour(const Platform::Neighbour& neighbour)
{
    if (neighbour.macAddress.length == 0) {
        return false;
    }
    if (neighbour.state.EqualsIgnoreCase(Base::TextView::FromCString(NO_ARP_STATE)) ||
        neighbour.state.EqualsIgnoreCase(Base::TextView::FromCString(PERMANENT_STATE))) {
        return false;
    }
    if (HasPrefix(neighbour.address, BROADCAST_PREFIX) || HasPrefix(neighbour.address, MULTICAST_PREFIX) ||
        HasPrefix(neighbour.address, MULTICAST_PREFIX_2) ||
        neighbour.address.Equals(Base::TextView::FromCString(BROADCAST_ADDRESS))) {
        return false;
    }
    return true;
}

// 把租约加入客户端
void MergeLease(Base::Arena& arena, ClientCollection& collection, const Platform::DhcpLease& lease)
{
    ClientRecord* record = GetOrCreateClient(arena, collection, lease.macAddress);
    if (record == nullptr) {
        return;
    }
    Base::TextView address = EmptyView();
    if (CopyTextToArena(arena, lease.address, address)) {
        AddAddress(*record, address);
    }
    // 同一客户端有多条租约时保留较早的到期时间
    if (!record->hasLease || (!record->leasePermanent && lease.expiresAt < record->leaseExpiresAt)) {
        Base::TextView hostName = EmptyView();
        if (CopyTextToArena(arena, lease.hostName, hostName)) {
            record->hostName = hostName;
        }
        record->leaseExpiresAt = lease.expiresAt;
        record->leasePermanent = lease.expiresAt == 0;
        record->hasLease = true;
    }
}

// 把邻居加入客户端
void MergeNeighbour(Base::Arena& arena, ClientCollection& collection, const Platform::Neighbour& neighbour)
{
    if (!KeepNeighbour(neighbour)) {
        return;
    }
    ClientRecord* record = GetOrCreateClient(arena, collection, neighbour.macAddress);
    if (record == nullptr) {
        return;
    }
    Base::TextView address = EmptyView();
    if (CopyTextToArena(arena, neighbour.address, address)) {
        AddAddress(*record, address);
    }
    if (record->device.length == 0) {
        Base::TextView device = EmptyView();
        if (CopyTextToArena(arena, neighbour.device, device)) {
            record->device = device;
        }
    }
    if (record->neighbourState.length == 0) {
        Base::TextView state = EmptyView();
        if (CopyTextToArena(arena, neighbour.state, state)) {
            record->neighbourState = state;
        }
    }
}

// 把无线客户端加入集合
void MergeWirelessStation(Base::Arena& arena, ClientCollection& collection, const Platform::WirelessStation& station)
{
    ClientRecord* record = GetOrCreateClient(arena, collection, station.macAddress);
    if (record == nullptr) {
        return;
    }
    if (!record->isWireless) {
        record->signalDbm = station.signal;
    } else if (station.signal > record->signalDbm) {
        // 同一客户端在多条接口上出现时取较强的信号
        record->signalDbm = station.signal;
    }
    record->isWireless = true;
}

// 判断 /sys/class/ieee80211 是否存在且里面有条目
bool HasWirelessSystemEntry()
{
    struct stat directoryStatus;
    if (stat(WIRELESS_SYSTEM_DIRECTORY, &directoryStatus) != 0 || !S_ISDIR(directoryStatus.st_mode)) {
        return false;
    }
    DIR* directory = opendir(WIRELESS_SYSTEM_DIRECTORY);
    if (directory == nullptr) {
        return false;
    }
    bool found = false;
    struct dirent* entry = nullptr;
    while ((entry = readdir(directory)) != nullptr) {
        const char* name = entry->d_name;
        if (strcmp(name, ".") == 0 || strcmp(name, "..") == 0) {
            continue;
        }
        found = true;
        break;
    }
    closedir(directory);
    return found;
}

// 列出 DHCP 租约文件：取类型 dnsmasq 的节的 leasefile，最多 8 个，不重复，以 '/' 开头
void ListLeaseFiles(Base::Arena& arena, LeaseFiles& leaseFiles)
{
    leaseFiles.count = 0;
    Base::Arena uciArena(SMALL_CHUNK_BYTES, REQUEST_MAX_BYTES);
    Platform::UciPackage package;
    const Base::Status readStatus = Platform::ReadUciPackage(uciArena, Platform::SYSTEM_UCI_DIRECTORIES,
        Base::TextView::FromCString("dhcp"), false, package);
    if (!readStatus.IsOk()) {
        return;
    }
    for (size_t index = 0; index < package.sectionCount && leaseFiles.count < MAX_LEASE_FILE_COUNT; ++index) {
        const Platform::UciSection& section = package.sections[index];
        if (!section.type.Equals(Base::TextView::FromCString("dnsmasq"))) {
            continue;
        }
        const Base::TextView leaseFile = Platform::FindUciValue(section, "leasefile");
        if (leaseFile.length == 0 || leaseFile.data == nullptr || leaseFile.data[0] != '/') {
            continue;
        }
        bool duplicate = false;
        for (size_t existing = 0; existing < leaseFiles.count; ++existing) {
            if (leaseFiles.paths[existing].Equals(leaseFile)) {
                duplicate = true;
                break;
            }
        }
        if (duplicate) {
            continue;
        }
        Base::TextView copy = EmptyView();
        if (!CopyTextToArena(arena, leaseFile, copy)) {
            return;
        }
        leaseFiles.paths[leaseFiles.count] = copy;
        ++leaseFiles.count;
    }
}

// 读取所有租约文件并把租约加入集合；至少读到一个文件时返回 true
bool ReadLeases(Base::Arena& arena, ClientCollection& collection)
{
    LeaseFiles leaseFiles;
    ListLeaseFiles(arena, leaseFiles);
    if (leaseFiles.count == 0) {
        Base::TextView copy = EmptyView();
        if (CopyTextToArena(arena, Base::TextView::FromCString(DEFAULT_LEASE_FILE), copy)) {
            leaseFiles.paths[0] = copy;
            leaseFiles.count = 1;
        }
    }
    bool anyRead = false;
    for (size_t index = 0; index < leaseFiles.count; ++index) {
        const char* path = Tools::CopyCString(arena, leaseFiles.paths[index]);
        if (path == nullptr) {
            continue;
        }
        Base::Arena fileArena(SMALL_CHUNK_BYTES, REQUEST_MAX_BYTES);
        Base::TextBuffer content(fileArena, FILE_LIMIT);
        if (!System::ReadFile(path, content).IsOk()) {
            continue;
        }
        anyRead = true;
        Base::Array<Platform::DhcpLease> leases(fileArena);
        if (!Platform::ParseDhcpLeases(fileArena, content.View(), leases).IsOk()) {
            continue;
        }
        const size_t leaseCount = leases.Count();
        for (size_t leaseIndex = 0; leaseIndex < leaseCount; ++leaseIndex) {
            MergeLease(arena, collection, leases.At(leaseIndex));
        }
    }
    return anyRead;
}

// 用一份邻居列表更新集合
void MergeNeighbours(Base::Arena& arena, ClientCollection& collection, const Base::Array<Platform::Neighbour>& neighbours)
{
    const size_t count = neighbours.Count();
    for (size_t index = 0; index < count; ++index) {
        MergeNeighbour(arena, collection, neighbours.At(index));
    }
}

// 读取邻居表：优先用 ip neigh show，失败时读 /proc/net/arp
bool ReadNeighbours(Base::Arena& arena, ClientCollection& collection, int64_t deadlineMs)
{
    const char* ipPath = Tools::FindExecutable(IP_PATHS);
    if (ipPath != nullptr) {
        Base::Arena commandArena(SMALL_CHUNK_BYTES, REQUEST_MAX_BYTES);
        Base::TextBuffer standardOutput(commandArena, COMMAND_OUTPUT_LIMIT);
        Base::TextBuffer standardError(commandArena, COMMAND_ERROR_LIMIT);
        const char* const arguments[] = {ipPath, IP_NEIGH_ARGUMENT, IP_SHOW_ARGUMENT, nullptr};
        const int64_t now = System::MonotonicMs();
        int64_t commandDeadline = deadlineMs;
        if (now <= INT64_MAX - NEIGH_TIMEOUT_MS && commandDeadline > now + NEIGH_TIMEOUT_MS) {
            commandDeadline = now + NEIGH_TIMEOUT_MS;
        }
        System::ProcessResult processResult{false, 0, 0, false};
        const Base::Status runStatus =
            System::RunProcess(arguments, commandDeadline, standardOutput, standardError, processResult);
        if (runStatus.IsOk() && processResult.exited && processResult.exitCode == 0) {
            Base::Array<Platform::Neighbour> neighbours(commandArena);
            if (Platform::ParseIpNeighbours(commandArena, standardOutput.View(), neighbours).IsOk()) {
                MergeNeighbours(arena, collection, neighbours);
                return true;
            }
        }
    }
    // 退回 /proc/net/arp
    Base::Arena arpArena(SMALL_CHUNK_BYTES, REQUEST_MAX_BYTES);
    Base::TextBuffer content(arpArena, FILE_LIMIT);
    if (!System::ReadFile(ARP_TABLE_PATH, content).IsOk()) {
        return false;
    }
    Base::Array<Platform::Neighbour> neighbours(arpArena);
    if (!Platform::ParseArpTable(arpArena, content.View(), neighbours).IsOk()) {
        return false;
    }
    MergeNeighbours(arena, collection, neighbours);
    return true;
}

// 读取无线关联信息；devices 成功时返回 true
bool ReadWireless(Base::Arena& arena, ClientCollection& collection, int64_t deadlineMs)
{
    Platform::UbusClient client;
    if (!client.Connect().IsOk()) {
        return false;
    }
    const int devicesTimeoutMs = Tools::RemainingTimeoutMs(deadlineMs, WIRELESS_TIMEOUT_MS);
    if (devicesTimeoutMs == 0) {
        return false;
    }
    Base::Arena devicesArena(SMALL_CHUNK_BYTES, REQUEST_MAX_BYTES);
    Base::TextBuffer devicesReply(devicesArena, 262144);
    if (!client.Call(UBUS_IWINFO_OBJECT, UBUS_DEVICES_METHOD, nullptr, devicesTimeoutMs, devicesReply).IsOk()) {
        return false;
    }
    Base::Array<Base::TextView> deviceNames(devicesArena);
    if (!Platform::ParseWirelessDevices(devicesArena, devicesReply.View(), deviceNames).IsOk()) {
        return false;
    }
    const size_t deviceCount =
        deviceNames.Count() < MAX_WIRELESS_DEVICE_COUNT ? deviceNames.Count() : MAX_WIRELESS_DEVICE_COUNT;
    for (size_t index = 0; index < deviceCount; ++index) {
        const int timeoutMs = Tools::RemainingTimeoutMs(deadlineMs, WIRELESS_TIMEOUT_MS);
        if (timeoutMs == 0) {
            break;
        }
        Base::Arena callArena(SMALL_CHUNK_BYTES, REQUEST_MAX_BYTES);
        Base::TextBuffer argumentsText(callArena, 128);
        Json::JsonWriter argumentsWriter(argumentsText);
        argumentsWriter.BeginObject();
        argumentsWriter.Key("device");
        argumentsWriter.Text(deviceNames.At(index));
        argumentsWriter.EndObject();
        if (!argumentsWriter.Finish().IsOk()) {
            continue;
        }
        const char* argumentsJson = Tools::CopyCString(callArena, argumentsText.View());
        if (argumentsJson == nullptr) {
            continue;
        }
        Base::TextBuffer assocReply(callArena, 262144);
        if (!client.Call(UBUS_IWINFO_OBJECT, UBUS_ASSOCLIST_METHOD, argumentsJson, timeoutMs, assocReply).IsOk()) {
            continue;
        }
        Base::Array<Platform::WirelessStation> stations(callArena);
        if (!Platform::ParseWirelessStations(callArena, assocReply.View(), stations).IsOk()) {
            continue;
        }
        const size_t stationCount = stations.Count();
        for (size_t stationIndex = 0; stationIndex < stationCount; ++stationIndex) {
            MergeWirelessStation(arena, collection, stations.At(stationIndex));
        }
    }
    return true;
}

// 判断客户端是否满足查询条件：在主机名、IP 与 MAC 里找
bool QueryMatches(const ClientRecord& record, Base::TextView query)
{
    if (query.length == 0) {
        return true;
    }
    if (record.hostName.length > 0 && Tools::ContainsIgnoreCase(record.hostName, query)) {
        return true;
    }
    if (Tools::ContainsIgnoreCase(record.macAddress, query)) {
        return true;
    }
    for (size_t index = 0; index < record.addressCount; ++index) {
        if (Tools::ContainsIgnoreCase(record.addresses[index], query)) {
            return true;
        }
    }
    return false;
}

// 把 UTC 秒数写成 "YYYY-MM-DDTHH:MM:SSZ"；超出范围返回 false
bool FormatUtcTime(int64_t seconds, char* output, size_t outputBytes)
{
    if (seconds < 0) {
        return false;
    }
    const time_t value = static_cast<time_t>(seconds);
    if (static_cast<int64_t>(value) != seconds) {
        return false;
    }
    struct tm parts;
    memset(&parts, 0, sizeof(parts));
    if (gmtime_r(&value, &parts) == nullptr) {
        return false;
    }
    const int written = snprintf(output, outputBytes, "%04d-%02d-%02dT%02d:%02d:%02dZ", parts.tm_year + 1900,
        parts.tm_mon + 1, parts.tm_mday, parts.tm_hour, parts.tm_min, parts.tm_sec);
    if (written < 0 || static_cast<size_t>(written) >= outputBytes) {
        return false;
    }
    return true;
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

// 累加文本字节数，溢出时记为 SIZE_MAX
void AddWrappedTextBytes(size_t& textBytes, size_t count)
{
    if (count > SIZE_MAX - textBytes) {
        textBytes = SIZE_MAX;
    } else {
        textBytes += count;
    }
}

// 写一个客户端对象
void WriteClient(Json::JsonWriter& writer, Base::Arena& arena, const ClientRecord& record,
    const ClientContext& context, size_t& textBytes)
{
    AddWrappedTextBytes(textBytes, CLIENT_OVERHEAD_BYTES);
    writer.BeginObject();
    if (record.hostName.length > 0 && textBytes < MAX_TEXT_BYTES) {
        const Base::TextView hostName = RedactOrFallback(arena, record.hostName);
        writer.Key("hostName");
        writer.Text(hostName);
        AddWrappedTextBytes(textBytes, hostName.length);
    }
    writer.Key("macAddress");
    writer.Text(record.macAddress);
    if (record.addressCount > 0) {
        writer.Key("addresses");
        writer.BeginArray();
        for (size_t index = 0; index < record.addressCount; ++index) {
            writer.Text(record.addresses[index]);
        }
        writer.EndArray();
    }
    if (record.hasLease && !record.leasePermanent) {
        char timeText[32];
        if (FormatUtcTime(record.leaseExpiresAt, timeText, sizeof(timeText))) {
            writer.Key("leaseExpiresAt");
            writer.Text(Base::TextView::FromCString(timeText));
        }
    }
    if (record.leasePermanent) {
        writer.Key("leasePermanent");
        writer.Bool(true);
    }
    if (record.device.length > 0 && textBytes < MAX_TEXT_BYTES) {
        const Base::TextView device = RedactOrFallback(arena, record.device);
        writer.Key("device");
        writer.Text(device);
        AddWrappedTextBytes(textBytes, device.length);
    }
    if (record.neighbourState.length > 0 && textBytes < MAX_TEXT_BYTES) {
        writer.Key("neighbourState");
        writer.Text(record.neighbourState);
        AddWrappedTextBytes(textBytes, record.neighbourState.length);
    }

    // 连接方式
    const char* connection = CONNECTION_UNKNOWN;
    if (record.isWireless) {
        connection = CONNECTION_WIRELESS;
    } else if (!context.hasWirelessSystemEntry || context.hasWirelessSource) {
        connection = CONNECTION_WIRED;
    }
    writer.Key("connection");
    writer.Text(Base::TextView::FromCString(connection));
    if (record.isWireless) {
        writer.Key("signalDbm");
        writer.Int64(record.signalDbm);
    }
    writer.EndObject();
}

// 源列表是否包含 wireless
bool HasSource(const Base::Array<Base::TextView>& sources, const char* name)
{
    const Base::TextView needle = Base::TextView::FromCString(name);
    for (size_t index = 0; index < sources.Count(); ++index) {
        if (sources.At(index).Equals(needle)) {
            return true;
        }
    }
    return false;
}

// 工具处理函数：检查参数，收集各来源的客户端并写出列表
Base::Status HandleClientList(ToolContext& context, const Json::JsonValue& arguments, Json::JsonWriter& result)
{
    Tools::ToolArguments parser(context.arena, arguments);
    const char* const allowedNames[ALLOWED_ARGUMENT_COUNT] = {QUERY_ARGUMENT, LIMIT_ARGUMENT};
    Base::Status status = parser.AllowOnly(allowedNames, ALLOWED_ARGUMENT_COUNT);
    if (!status.IsOk()) {
        return status;
    }
    Base::TextView query = EmptyView();
    status = parser.ReadText(QUERY_ARGUMENT, MAX_QUERY_BYTES, query);
    if (!status.IsOk()) {
        return status;
    }
    int64_t limitValue = DEFAULT_CLIENT_LIMIT;
    status = parser.ReadInt64(LIMIT_ARGUMENT, MIN_CLIENT_LIMIT, MAX_CLIENT_LIMIT, limitValue);
    if (!status.IsOk()) {
        return status;
    }
    const size_t limit = static_cast<size_t>(limitValue);

    // 工作内存：客户端记录与地址都保存在这里
    Base::Arena workArena(REQUEST_CHUNK_BYTES, REQUEST_MAX_BYTES);
    ClientCollection collection(workArena);
    collection.slots = nullptr;
    void* slotStorage = workArena.Allocate(HASH_TABLE_CAPACITY * sizeof(size_t), alignof(size_t));
    if (slotStorage == nullptr) {
        return Base::Status::Fail(Base::StatusCode::UNAVAILABLE, OUT_OF_MEMORY_MESSAGE);
    }
    collection.slots = static_cast<size_t*>(slotStorage);
    for (size_t index = 0; index < HASH_TABLE_CAPACITY; ++index) {
        collection.slots[index] = EMPTY_SLOT;
    }

    // 收集三个来源
    Base::Array<Base::TextView> sources(workArena);
    if (ReadLeases(workArena, collection) && !sources.Push(Base::TextView::FromCString(SOURCE_DHCP)).IsOk()) {
        return Base::Status::Fail(Base::StatusCode::UNAVAILABLE, OUT_OF_MEMORY_MESSAGE);
    }
    if (ReadNeighbours(workArena, collection, context.deadlineMs) &&
        !sources.Push(Base::TextView::FromCString(SOURCE_NEIGHBOURS)).IsOk()) {
        return Base::Status::Fail(Base::StatusCode::UNAVAILABLE, OUT_OF_MEMORY_MESSAGE);
    }
    if (ReadWireless(workArena, collection, context.deadlineMs) &&
        !sources.Push(Base::TextView::FromCString(SOURCE_WIRELESS)).IsOk()) {
        return Base::Status::Fail(Base::StatusCode::UNAVAILABLE, OUT_OF_MEMORY_MESSAGE);
    }

    // 过滤与分页
    ClientContext clientContext;
    clientContext.hasWirelessSource = HasSource(sources, SOURCE_WIRELESS);
    clientContext.hasWirelessSystemEntry = HasWirelessSystemEntry();
    Base::Array<ClientRecord> matched(workArena);
    const size_t clientCount = collection.clients.Count();
    for (size_t index = 0; index < clientCount; ++index) {
        const ClientRecord& record = collection.clients.At(index);
        if (!QueryMatches(record, query)) {
            continue;
        }
        if (!matched.Push(record).IsOk()) {
            return Base::Status::Fail(Base::StatusCode::UNAVAILABLE, OUT_OF_MEMORY_MESSAGE);
        }
    }
    bool truncated = matched.Count() > limit;

    // 开始写结果
    Base::Arena outputArena(REQUEST_CHUNK_BYTES, REQUEST_MAX_BYTES);
    result.BeginObject();
    result.Key("sources");
    result.BeginArray();
    for (size_t index = 0; index < sources.Count(); ++index) {
        result.Text(sources.At(index));
    }
    result.EndArray();
    result.Key("total");
    result.Uint64(matched.Count());
    result.Key("clients");
    result.BeginArray();
    size_t textBytes = 0;
    const size_t writeCount = matched.Count() < limit ? matched.Count() : limit;
    for (size_t index = 0; index < writeCount; ++index) {
        if (textBytes >= MAX_TEXT_BYTES) {
            truncated = true;
            break;
        }
        WriteClient(result, outputArena, matched.At(index), clientContext, textBytes);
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
    "client_list",
    "List network clients",
    "List devices seen on the local network from DHCP leases, the neighbour table and wireless associations.",
    "{\"type\":\"object\",\"additionalProperties\":false,\"properties\":{\"query\":{\"type\":\"string\",\"description\":\"Case-insensitive text to find in host name, IP address or MAC address.\",\"maxLength\":128},\"limit\":{\"type\":\"integer\",\"description\":\"Maximum number of clients to return.\",\"minimum\":1,\"maximum\":1000,\"default\":200}}}",
    RiskLevel::READ_ONLY,
    nullptr,
    &HandleClientList,
};

}
