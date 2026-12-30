// 抓包文件读取与摘要实现：按 pcap 格式逐个读出包，解析各层头部并按协议和会话统计。
// SPDX-License-Identifier: GPL-3.0-only

#include "System/PcapFile.h"

#include "Base/ByteOrder.h"

#include <arpa/inet.h>
#include <errno.h>
#include <fcntl.h>
#include <netinet/in.h>
#include <stddef.h>
#include <stdint.h>
#include <stdlib.h>
#include <string.h>
#include <sys/stat.h>
#include <unistd.h>

namespace System {

namespace {
// pcap 文件头长度
const size_t FILE_HEADER_BYTES = 24;

// 每个包的头长度
const size_t PACKET_HEADER_BYTES = 16;

// 单个包允许的最大捕获长度，也是读取缓冲的大小
const size_t MAX_CAPTURED_BYTES = 262144;

// 字节序标记：微秒与纳秒两种精度
const uint32_t MAGIC_MICROSECONDS = 0xA1B2C3D4;
const uint32_t MAGIC_NANOSECONDS = 0xA1B23C4D;

// 链路类型掩码，只取低 28 位
const uint32_t LINK_TYPE_MASK = 0x0FFFFFFF;

// 以太网类型
const uint16_t ETHER_TYPE_IPV4 = 0x0800;
const uint16_t ETHER_TYPE_IPV6 = 0x86DD;
const uint16_t ETHER_TYPE_ARP = 0x0806;
const uint16_t ETHER_TYPE_VLAN = 0x8100;
const uint16_t ETHER_TYPE_VLAN_QINQ = 0x88A8;

// 协议号
const uint8_t PROTOCOL_ICMP = 1;
const uint8_t PROTOCOL_IGMP = 2;
const uint8_t PROTOCOL_TCP = 6;
const uint8_t PROTOCOL_UDP = 17;
const uint8_t PROTOCOL_GRE = 47;
const uint8_t PROTOCOL_ESP = 50;
const uint8_t PROTOCOL_ICMPV6 = 58;
const uint8_t PROTOCOL_SCTP = 132;

// IPv6 扩展头类型
const uint8_t NEXT_HEADER_HOP_BY_HOP = 0;
const uint8_t NEXT_HEADER_ROUTING = 43;
const uint8_t NEXT_HEADER_FRAGMENT = 44;
const uint8_t NEXT_HEADER_AUTH = 51;
const uint8_t NEXT_HEADER_DESTINATION = 60;

// IPv6 最多跳过的扩展头数量
const size_t MAX_EXTENSION_HEADERS = 8;

// IPv4 与 IPv6 的最短头部长度
const size_t IPV4_MIN_HEADER_BYTES = 20;
const size_t IPV6_HEADER_BYTES = 40;

// 各链路层的头部长度
const size_t ETHERNET_HEADER_BYTES = 14;
const size_t VLAN_TAG_BYTES = 4;
const size_t MAX_VLAN_LAYERS = 2;
const size_t LINUX_COOKED_HEADER_BYTES = 16;
const size_t LINUX_COOKED_V2_HEADER_BYTES = 20;
const size_t NULL_HEADER_BYTES = 4;

// 链路类型编号
const uint32_t LINK_TYPE_NULL = 0;
const uint32_t LINK_TYPE_ETHERNET = 1;
const uint32_t LINK_TYPE_RAW = 12;
const uint32_t LINK_TYPE_RAW_ALT = 14;
const uint32_t LINK_TYPE_RAW_ALT2 = 101;
const uint32_t LINK_TYPE_LINUX_COOKED = 113;
const uint32_t LINK_TYPE_LINUX_COOKED_V2 = 276;

// 分片偏移掩码
const uint16_t IPV4_FRAGMENT_OFFSET_MASK = 0x1FFF;
const uint16_t IPV6_FRAGMENT_OFFSET_MASK = 0xFFF8;

// 传输层端口长度与 TCP 标志所在偏移
const size_t TRANSPORT_PORT_BYTES = 4;
const size_t TCP_FLAGS_OFFSET = 13;

// 纳秒到微秒的换算
const uint32_t NANOSECONDS_PER_MICROSECOND = 1000;

// 地址文本缓冲长度，足够容纳 IPv6 文本与结尾的 0
const size_t ADDRESS_TEXT_BYTES = 46;

// 会话散列表的位置数、最多会话数与局部内存池参数
const size_t CONVERSATION_SLOTS = 8192;
const size_t MAX_CONVERSATIONS = 4096;
const size_t LOCAL_ARENA_CHUNK_BYTES = 4096;
const size_t LOCAL_ARENA_MAX_BYTES = 1048576;

// 协议种类数（与 PacketProtocolName 的取值一一对应）
const size_t PROTOCOL_NAME_COUNT = 10;

// 协议名
const char* const PROTOCOL_TCP_NAME = "tcp";
const char* const PROTOCOL_UDP_NAME = "udp";
const char* const PROTOCOL_ICMP_NAME = "icmp";
const char* const PROTOCOL_ICMPV6_NAME = "icmpv6";
const char* const PROTOCOL_ARP_NAME = "arp";
const char* const PROTOCOL_IGMP_NAME = "igmp";
const char* const PROTOCOL_GRE_NAME = "gre";
const char* const PROTOCOL_ESP_NAME = "esp";
const char* const PROTOCOL_SCTP_NAME = "sctp";
const char* const PROTOCOL_OTHER_NAME = "other";

// 失败的英文说明
const char* const NOT_PCAP_MESSAGE = "not a pcap file";
const char* const READER_OPEN_MESSAGE = "reader is already open";
const char* const OUT_OF_MEMORY_MESSAGE = "out of memory";
const char* const NOT_REGULAR_FILE_MESSAGE = "not a regular file";
const char* const FILE_NOT_FOUND_MESSAGE = "file not found";
const char* const PERMISSION_DENIED_MESSAGE = "permission denied";
const char* const CANNOT_READ_FILE_MESSAGE = "cannot read file";

// 把 errno 映射成打开文件失败的英文说明
Base::Status OpenFailureStatus(int errorNumber)
{
    if (errorNumber == ENOENT || errorNumber == ENOTDIR) {
        return Base::Status::Fail(Base::StatusCode::NOT_FOUND, FILE_NOT_FOUND_MESSAGE);
    }
    if (errorNumber == EACCES || errorNumber == EPERM) {
        return Base::Status::Fail(Base::StatusCode::PERMISSION_DENIED, PERMISSION_DENIED_MESSAGE);
    }
    return Base::Status::Fail(Base::StatusCode::UNAVAILABLE, CANNOT_READ_FILE_MESSAGE);
}

// 校验 pcap 文件头，成功时写入字节序、时间精度和链路类型
bool ParseFileHeader(const unsigned char* header, bool& headerLittleEndian, bool& headerNanosecond, uint32_t& headerLinkType)
{
    const uint32_t littleMagic = Base::LoadLe32(header);
    const uint32_t bigMagic = Base::LoadBe32(header);
    if (littleMagic == MAGIC_MICROSECONDS) {
        headerLittleEndian = true;
        headerNanosecond = false;
    } else if (littleMagic == MAGIC_NANOSECONDS) {
        headerLittleEndian = true;
        headerNanosecond = true;
    } else if (bigMagic == MAGIC_MICROSECONDS) {
        headerLittleEndian = false;
        headerNanosecond = false;
    } else if (bigMagic == MAGIC_NANOSECONDS) {
        headerLittleEndian = false;
        headerNanosecond = true;
    } else {
        return false;
    }
    const uint32_t rawLinkType = headerLittleEndian ? Base::LoadLe32(header + 20) : Base::LoadBe32(header + 20);
    headerLinkType = rawLinkType & LINK_TYPE_MASK;
    return true;
}

// 按记录的字节序读 16 位
uint16_t LoadOrder16(const unsigned char* data, bool isLittleEndian)
{
    return isLittleEndian ? Base::LoadLe16(data) : Base::LoadBe16(data);
}

// 按记录的字节序读 32 位
uint32_t LoadOrder32(const unsigned char* data, bool isLittleEndian)
{
    return isLittleEndian ? Base::LoadLe32(data) : Base::LoadBe32(data);
}

// 按第一个字节的高 4 位判断原始 IP 的版本
bool DetectRawIpVersion(const unsigned char* data, size_t length, uint16_t& etherType)
{
    if (length < 1) {
        return false;
    }
    const unsigned char version = static_cast<unsigned char>(data[0] >> 4);
    if (version == 4) {
        etherType = ETHER_TYPE_IPV4;
        return true;
    }
    if (version == 6) {
        etherType = ETHER_TYPE_IPV6;
        return true;
    }
    return false;
}

// 按链路类型取出网络层起始位置与以太网类型；无法识别时返回 false
bool ParseLinkLayer(uint32_t linkTypeValue, const unsigned char* data, size_t length, size_t& networkOffset, uint16_t& etherType)
{
    networkOffset = 0;
    etherType = 0;
    if (linkTypeValue == LINK_TYPE_ETHERNET) {
        if (length < ETHERNET_HEADER_BYTES) {
            return false;
        }
        networkOffset = ETHERNET_HEADER_BYTES;
        etherType = LoadOrder16(data + 12, false);
        // 最多剥掉两层 VLAN 标签
        size_t vlanLayers = 0;
        while ((etherType == ETHER_TYPE_VLAN || etherType == ETHER_TYPE_VLAN_QINQ) && vlanLayers < MAX_VLAN_LAYERS) {
            if (length - networkOffset < VLAN_TAG_BYTES) {
                return true;
            }
            etherType = LoadOrder16(data + networkOffset + 2, false);
            networkOffset += VLAN_TAG_BYTES;
            ++vlanLayers;
        }
        return true;
    }
    if (linkTypeValue == LINK_TYPE_LINUX_COOKED) {
        if (length < LINUX_COOKED_HEADER_BYTES) {
            return false;
        }
        networkOffset = LINUX_COOKED_HEADER_BYTES;
        etherType = LoadOrder16(data + 14, false);
        return true;
    }
    if (linkTypeValue == LINK_TYPE_LINUX_COOKED_V2) {
        if (length < LINUX_COOKED_V2_HEADER_BYTES) {
            return false;
        }
        networkOffset = LINUX_COOKED_V2_HEADER_BYTES;
        etherType = LoadOrder16(data, false);
        return true;
    }
    if (linkTypeValue == LINK_TYPE_RAW || linkTypeValue == LINK_TYPE_RAW_ALT || linkTypeValue == LINK_TYPE_RAW_ALT2) {
        return DetectRawIpVersion(data, length, etherType);
    }
    if (linkTypeValue == LINK_TYPE_NULL) {
        if (length < NULL_HEADER_BYTES) {
            return false;
        }
        networkOffset = NULL_HEADER_BYTES;
        return DetectRawIpVersion(data + networkOffset, length - networkOffset, etherType);
    }
    return false;
}

// 解析 IPv4 头部，返回是否允许继续解析传输层
bool ParseIpv4Header(const unsigned char* data, size_t length, PacketInfo& info, size_t& transportOffset)
{
    if (length < IPV4_MIN_HEADER_BYTES) {
        return false;
    }
    const size_t headerBytes = static_cast<size_t>(data[0] & 0x0F) * 4;
    if (headerBytes < IPV4_MIN_HEADER_BYTES || headerBytes > length) {
        return false;
    }
    info.family = 4;
    info.protocol = data[9];
    memcpy(info.source, data + 12, 4);
    memcpy(info.destination, data + 16, 4);
    // 分片偏移不为 0 时不是第一个分片，不解析端口
    const uint16_t fragmentField = LoadOrder16(data + 6, false);
    if ((fragmentField & IPV4_FRAGMENT_OFFSET_MASK) != 0) {
        return false;
    }
    transportOffset = headerBytes;
    return true;
}

// 解析 IPv6 头部并跳过扩展头，返回是否允许继续解析传输层
bool ParseIpv6Header(const unsigned char* data, size_t length, PacketInfo& info, size_t& transportOffset)
{
    if (length < IPV6_HEADER_BYTES) {
        return false;
    }
    info.family = 6;
    info.protocol = data[6];
    memcpy(info.source, data + 8, 16);
    memcpy(info.destination, data + 24, 16);
    size_t offset = IPV6_HEADER_BYTES;
    size_t extensionCount = 0;
    while (extensionCount < MAX_EXTENSION_HEADERS) {
        if (info.protocol == NEXT_HEADER_HOP_BY_HOP || info.protocol == NEXT_HEADER_ROUTING
            || info.protocol == NEXT_HEADER_DESTINATION) {
            if (length - offset < 2) {
                return false;
            }
            const size_t headerBytes = (static_cast<size_t>(data[offset + 1]) + 1) * 8;
            if (headerBytes > length - offset) {
                return false;
            }
            info.protocol = data[offset];
            offset += headerBytes;
        } else if (info.protocol == NEXT_HEADER_FRAGMENT) {
            if (length - offset < 8) {
                return false;
            }
            const uint16_t fragmentField = LoadOrder16(data + offset + 2, false);
            info.protocol = data[offset];
            offset += 8;
            if ((fragmentField & IPV6_FRAGMENT_OFFSET_MASK) != 0) {
                // 不是第一个分片，不解析端口
                return false;
            }
        } else if (info.protocol == NEXT_HEADER_AUTH) {
            if (length - offset < 2) {
                return false;
            }
            const size_t headerBytes = (static_cast<size_t>(data[offset + 1]) + 2) * 4;
            if (headerBytes > length - offset) {
                return false;
            }
            info.protocol = data[offset];
            offset += headerBytes;
        } else {
            break;
        }
        ++extensionCount;
    }
    transportOffset = offset;
    return true;
}

// 解析传输层端口；tcpFlags 只在协议为 TCP 时填写
void ParseTransport(const unsigned char* data, size_t length, size_t transportOffset, PacketInfo& info)
{
    const bool hasPorts = info.protocol == PROTOCOL_TCP || info.protocol == PROTOCOL_UDP || info.protocol == PROTOCOL_SCTP;
    if (!hasPorts) {
        return;
    }
    if (transportOffset > length || length - transportOffset < TRANSPORT_PORT_BYTES) {
        return;
    }
    info.sourcePort = LoadOrder16(data + transportOffset, false);
    info.destinationPort = LoadOrder16(data + transportOffset + 2, false);
    if (info.protocol == PROTOCOL_TCP && length - transportOffset > TCP_FLAGS_OFFSET) {
        info.tcpFlags = data[transportOffset + TCP_FLAGS_OFFSET];
    }
}

// 散列表里的一格：空格的 family 为 0
struct ConversationEntry {
    int family;
    uint8_t protocol;
    uint16_t sourcePort;
    uint16_t destinationPort;
    unsigned char source[16];
    unsigned char destination[16];
    uint64_t packets;
    uint64_t bytes;
};

// 按会话的键比较：family、协议、两个地址和端口，两个方向视为同一个键
bool EntryMatches(const ConversationEntry& entry, const PacketInfo& info)
{
    if (entry.family != info.family || entry.protocol != info.protocol) {
        return false;
    }
    const size_t addressBytes = (entry.family == 6) ? 16 : 4;
    const bool sameDirection = memcmp(entry.source, info.source, addressBytes) == 0
        && memcmp(entry.destination, info.destination, addressBytes) == 0
        && entry.sourcePort == info.sourcePort && entry.destinationPort == info.destinationPort;
    if (sameDirection) {
        return true;
    }
    return memcmp(entry.source, info.destination, addressBytes) == 0
        && memcmp(entry.destination, info.source, addressBytes) == 0
        && entry.sourcePort == info.destinationPort && entry.destinationPort == info.sourcePort;
}

// FNV-1a 散列：把 data 的每个字节依次加入 hash
uint64_t HashBytes(uint64_t hash, const unsigned char* data, size_t length)
{
    for (size_t index = 0; index < length; ++index) {
        hash ^= static_cast<uint64_t>(data[index]);
        hash *= 1099511628211ULL;
    }
    return hash;
}

// 计算会话所在的位置下标：分别算两个端点的散列再相加，加法与顺序无关，两个方向得到相同的下标
size_t ConversationHash(int family, uint8_t protocol, const unsigned char* source, const unsigned char* destination,
    uint16_t sourcePort, uint16_t destinationPort)
{
    const size_t addressBytes = (family == 6) ? 16 : 4;
    const unsigned char sourcePortBytes[2] = {static_cast<unsigned char>((sourcePort >> 8) & 0xFF),
        static_cast<unsigned char>(sourcePort & 0xFF)};
    const unsigned char destinationPortBytes[2] = {static_cast<unsigned char>((destinationPort >> 8) & 0xFF),
        static_cast<unsigned char>(destinationPort & 0xFF)};
    uint64_t sourceHash = HashBytes(1469598103934665603ULL, source, addressBytes);
    sourceHash = HashBytes(sourceHash, sourcePortBytes, 2);
    uint64_t destinationHash = HashBytes(1469598103934665603ULL, destination, addressBytes);
    destinationHash = HashBytes(destinationHash, destinationPortBytes, 2);
    uint64_t hash = sourceHash + destinationHash;
    const unsigned char familyByte = static_cast<unsigned char>(family);
    const unsigned char protocolByte = protocol;
    hash = HashBytes(hash, &familyByte, 1);
    hash = HashBytes(hash, &protocolByte, 1);
    return static_cast<size_t>(hash % CONVERSATION_SLOTS);
}

// 把地址写成文本并复制到 arena；内存不足时返回 false
bool FormatAddress(Base::Arena& arena, int family, const unsigned char* address, Base::TextView& text)
{
    char buffer[ADDRESS_TEXT_BYTES];
    int addressFamily = AF_INET;
    if (family == 6) {
        addressFamily = AF_INET6;
    }
    if (inet_ntop(addressFamily, address, buffer, sizeof(buffer)) == nullptr) {
        return false;
    }
    const size_t textLength = strlen(buffer);
    if (textLength + 1 > ADDRESS_TEXT_BYTES) {
        return false;
    }
    char* stored = static_cast<char*>(arena.Allocate(textLength + 1, 1));
    if (stored == nullptr) {
        return false;
    }
    memcpy(stored, buffer, textLength + 1);
    text.data = stored;
    text.length = textLength;
    return true;
}

// 比较两个协议计数：字节数从多到少，字节数相同时按名字升序
bool ProtocolCountLess(const PacketProtocolCount& first, const PacketProtocolCount& second)
{
    if (first.bytes != second.bytes) {
        return first.bytes > second.bytes;
    }
    return strcmp(first.name, second.name) < 0;
}

// 比较两个会话：字节数从多到少，再依次按 family、protocol、地址和端口升序
bool ConversationLess(const ConversationEntry* const& first, const ConversationEntry* const& second)
{
    if (first->bytes != second->bytes) {
        return first->bytes > second->bytes;
    }
    if (first->family != second->family) {
        return first->family < second->family;
    }
    if (first->protocol != second->protocol) {
        return first->protocol < second->protocol;
    }
    const int sourceOrder = memcmp(first->source, second->source, 16);
    if (sourceOrder != 0) {
        return sourceOrder < 0;
    }
    if (first->sourcePort != second->sourcePort) {
        return first->sourcePort < second->sourcePort;
    }
    const int destinationOrder = memcmp(first->destination, second->destination, 16);
    if (destinationOrder != 0) {
        return destinationOrder < 0;
    }
    return first->destinationPort < second->destinationPort;
}

// 部分选择排序：选出前 count 个最小的元素，按比较函数从小到大放好
template <typename T, typename Less>
void PartialSort(T* items, size_t count, size_t total, Less less)
{
    for (size_t index = 0; index < count; ++index) {
        size_t smallestIndex = index;
        for (size_t candidate = index + 1; candidate < total; ++candidate) {
            if (less(items[candidate], items[smallestIndex])) {
                smallestIndex = candidate;
            }
        }
        if (smallestIndex != index) {
            const T swapItem = items[index];
            items[index] = items[smallestIndex];
            items[smallestIndex] = swapItem;
        }
    }
}

// 所有协议名，顺序与统计用的种类下标一致
const char* const PROTOCOL_NAMES[PROTOCOL_NAME_COUNT] = {PROTOCOL_TCP_NAME, PROTOCOL_UDP_NAME, PROTOCOL_ICMP_NAME,
    PROTOCOL_ICMPV6_NAME, PROTOCOL_ARP_NAME, PROTOCOL_IGMP_NAME, PROTOCOL_GRE_NAME, PROTOCOL_ESP_NAME,
    PROTOCOL_SCTP_NAME, PROTOCOL_OTHER_NAME};

// 把协议名映射到统计用的种类下标
size_t ProtocolNameIndex(const char* name)
{
    for (size_t index = 0; index < PROTOCOL_NAME_COUNT; ++index) {
        if (strcmp(name, PROTOCOL_NAMES[index]) == 0) {
            return index;
        }
    }
    return PROTOCOL_NAME_COUNT - 1;
}
}

PcapReader::PcapReader()
{
    descriptor = -1;
    memoryData = nullptr;
    memoryLength = 0;
    memoryPosition = 0;
    isLittleEndian = true;
    isNanosecond = false;
    isOpen = false;
    cut = false;
    linkType = 0;
    packetBuffer = nullptr;
}

PcapReader::~PcapReader()
{
    if (descriptor >= 0) {
        close(descriptor);
        descriptor = -1;
    }
    if (packetBuffer != nullptr) {
        free(packetBuffer);
        packetBuffer = nullptr;
    }
}

Base::Status PcapReader::Open(const char* path)
{
    if (isOpen) {
        return Base::Status::Fail(Base::StatusCode::INTERNAL, READER_OPEN_MESSAGE);
    }
    if (path == nullptr) {
        return Base::Status::Fail(Base::StatusCode::INVALID_ARGUMENT, FILE_NOT_FOUND_MESSAGE);
    }
    const int openedDescriptor = open(path, O_RDONLY | O_NOFOLLOW | O_NONBLOCK | O_CLOEXEC);
    if (openedDescriptor < 0) {
        return OpenFailureStatus(errno);
    }
    struct stat fileStatus;
    if (fstat(openedDescriptor, &fileStatus) != 0) {
        const int errorNumber = errno;
        close(openedDescriptor);
        return OpenFailureStatus(errorNumber);
    }
    if (!S_ISREG(fileStatus.st_mode)) {
        close(openedDescriptor);
        return Base::Status::Fail(Base::StatusCode::INVALID_ARGUMENT, NOT_REGULAR_FILE_MESSAGE);
    }
    unsigned char* buffer = static_cast<unsigned char*>(malloc(MAX_CAPTURED_BYTES));
    if (buffer == nullptr) {
        close(openedDescriptor);
        return Base::Status::Fail(Base::StatusCode::UNAVAILABLE, OUT_OF_MEMORY_MESSAGE);
    }
    // 打开成功后才替换状态，失败时旧状态不受影响
    descriptor = openedDescriptor;
    memoryData = nullptr;
    memoryLength = 0;
    memoryPosition = 0;
    if (packetBuffer != nullptr) {
        free(packetBuffer);
    }
    packetBuffer = buffer;

    unsigned char header[FILE_HEADER_BYTES];
    size_t received = 0;
    const bool headerRead = ReadBytes(header, FILE_HEADER_BYTES, received);
    (void)received;
    if (!headerRead) {
        close(descriptor);
        descriptor = -1;
        free(packetBuffer);
        packetBuffer = nullptr;
        return Base::Status::Fail(Base::StatusCode::INVALID_ARGUMENT, NOT_PCAP_MESSAGE);
    }

    bool headerLittleEndian = true;
    bool headerNanosecond = false;
    uint32_t headerLinkType = 0;
    if (!ParseFileHeader(header, headerLittleEndian, headerNanosecond, headerLinkType)) {
        close(descriptor);
        descriptor = -1;
        free(packetBuffer);
        packetBuffer = nullptr;
        return Base::Status::Fail(Base::StatusCode::INVALID_ARGUMENT, NOT_PCAP_MESSAGE);
    }

    isLittleEndian = headerLittleEndian;
    isNanosecond = headerNanosecond;
    isOpen = true;
    cut = false;
    linkType = headerLinkType;
    return Base::Status::Ok();
}

Base::Status PcapReader::OpenMemory(const unsigned char* memory, size_t length)
{
    if (isOpen) {
        return Base::Status::Fail(Base::StatusCode::INTERNAL, READER_OPEN_MESSAGE);
    }
    if (memory == nullptr || length < FILE_HEADER_BYTES) {
        return Base::Status::Fail(Base::StatusCode::INVALID_ARGUMENT, NOT_PCAP_MESSAGE);
    }
    bool headerLittleEndian = true;
    bool headerNanosecond = false;
    uint32_t headerLinkType = 0;
    if (!ParseFileHeader(memory, headerLittleEndian, headerNanosecond, headerLinkType)) {
        return Base::Status::Fail(Base::StatusCode::INVALID_ARGUMENT, NOT_PCAP_MESSAGE);
    }
    memoryData = memory;
    memoryLength = length;
    memoryPosition = FILE_HEADER_BYTES;
    isLittleEndian = headerLittleEndian;
    isNanosecond = headerNanosecond;
    isOpen = true;
    cut = false;
    linkType = headerLinkType;
    return Base::Status::Ok();
}

bool PcapReader::ReadBytes(unsigned char* output, size_t length, size_t& received)
{
    received = 0;
    if (length == 0) {
        return true;
    }
    if (memoryData != nullptr) {
        const size_t available = memoryLength - memoryPosition;
        if (available < length) {
            // 内存模式下把能读到的部分也算作收到，调用方据此判断是正常结束还是截断
            received = available;
            return false;
        }
        memcpy(output, memoryData + memoryPosition, length);
        memoryPosition += length;
        received = length;
        return true;
    }
    while (received < length) {
        const ssize_t result = read(descriptor, output + received, length - received);
        if (result < 0) {
            if (errno == EINTR) {
                continue;
            }
            return false;
        }
        if (result == 0) {
            return false;
        }
        received += static_cast<size_t>(result);
    }
    return true;
}

bool PcapReader::Next(PcapPacket& packet)
{
    if (!isOpen) {
        return false;
    }
    cut = false;
    unsigned char header[PACKET_HEADER_BYTES];
    size_t received = 0;
    if (!ReadBytes(header, PACKET_HEADER_BYTES, received)) {
        // 正好在包头之前结束是正常结束；包头不完整时标记为截断
        if (received != 0) {
            cut = true;
        }
        return false;
    }
    const uint32_t seconds = LoadOrder32(header, isLittleEndian);
    const uint32_t fraction = LoadOrder32(header + 4, isLittleEndian);
    const uint32_t capturedBytes = LoadOrder32(header + 8, isLittleEndian);
    const uint32_t originalBytes = LoadOrder32(header + 12, isLittleEndian);
    if (capturedBytes > MAX_CAPTURED_BYTES) {
        cut = true;
        return false;
    }
    const unsigned char* payload = nullptr;
    if (packetBuffer != nullptr) {
        if (capturedBytes > 0 && !ReadBytes(packetBuffer, capturedBytes, received)) {
            cut = true;
            return false;
        }
        payload = packetBuffer;
    } else {
        if (memoryLength - memoryPosition < capturedBytes) {
            cut = true;
            return false;
        }
        payload = memoryData + memoryPosition;
        memoryPosition += capturedBytes;
    }
    packet.seconds = static_cast<int64_t>(seconds);
    packet.microseconds = isNanosecond ? fraction / NANOSECONDS_PER_MICROSECOND : fraction;
    packet.capturedBytes = capturedBytes;
    packet.originalBytes = originalBytes;
    packet.data = payload;
    return true;
}

bool PcapReader::WasCut() const
{
    return cut;
}

uint32_t PcapReader::LinkType() const
{
    return linkType;
}

void ParsePacket(uint32_t linkTypeValue, const unsigned char* data, size_t length, PacketInfo& info)
{
    memset(&info, 0, sizeof(info));
    if (data == nullptr) {
        return;
    }
    size_t networkOffset = 0;
    uint16_t etherType = 0;
    if (!ParseLinkLayer(linkTypeValue, data, length, networkOffset, etherType)) {
        return;
    }
    info.etherType = etherType;
    if (etherType != ETHER_TYPE_IPV4 && etherType != ETHER_TYPE_IPV6) {
        return;
    }
    const size_t networkLength = length - networkOffset;
    const unsigned char* networkData = data + networkOffset;
    size_t transportOffset = 0;
    bool canParseTransport = false;
    if (etherType == ETHER_TYPE_IPV4) {
        canParseTransport = ParseIpv4Header(networkData, networkLength, info, transportOffset);
    } else {
        canParseTransport = ParseIpv6Header(networkData, networkLength, info, transportOffset);
    }
    if (canParseTransport) {
        ParseTransport(networkData, networkLength, transportOffset, info);
    }
}

const char* PacketProtocolName(const PacketInfo& info)
{
    if (info.family == 0) {
        if (info.etherType == ETHER_TYPE_ARP) {
            return PROTOCOL_ARP_NAME;
        }
        return PROTOCOL_OTHER_NAME;
    }
    switch (info.protocol) {
    case PROTOCOL_TCP:
        return PROTOCOL_TCP_NAME;
    case PROTOCOL_UDP:
        return PROTOCOL_UDP_NAME;
    case PROTOCOL_ICMP:
        return PROTOCOL_ICMP_NAME;
    case PROTOCOL_ICMPV6:
        return PROTOCOL_ICMPV6_NAME;
    case PROTOCOL_IGMP:
        return PROTOCOL_IGMP_NAME;
    case PROTOCOL_GRE:
        return PROTOCOL_GRE_NAME;
    case PROTOCOL_ESP:
        return PROTOCOL_ESP_NAME;
    case PROTOCOL_SCTP:
        return PROTOCOL_SCTP_NAME;
    default:
        return PROTOCOL_OTHER_NAME;
    }
}

PcapSummary::PcapSummary(Base::Arena& arena)
    : packets(0)
    , bytes(0)
    , firstSeconds(0)
    , lastSeconds(0)
    , isIncomplete(false)
    , hasMoreConversations(false)
    , protocols(arena)
    , conversations(arena)
{
}

Base::Status SummarizePcap(Base::Arena& arena, PcapReader& reader, size_t maximumConversations, PcapSummary& summary)
{
    summary.isIncomplete = false;
    summary.hasMoreConversations = false;
    summary.packets = 0;
    summary.bytes = 0;
    summary.firstSeconds = 0;
    summary.lastSeconds = 0;

    Base::Arena localArena(LOCAL_ARENA_CHUNK_BYTES, LOCAL_ARENA_MAX_BYTES);
    ConversationEntry* table = static_cast<ConversationEntry*>(
        localArena.Allocate(CONVERSATION_SLOTS * sizeof(ConversationEntry), alignof(ConversationEntry)));
    if (table == nullptr) {
        return Base::Status::Fail(Base::StatusCode::UNAVAILABLE, OUT_OF_MEMORY_MESSAGE);
    }
    memset(table, 0, CONVERSATION_SLOTS * sizeof(ConversationEntry));
    size_t entryCount = 0;

    uint64_t protocolPackets[PROTOCOL_NAME_COUNT] = {};
    uint64_t protocolBytes[PROTOCOL_NAME_COUNT] = {};

    PcapPacket packet;
    while (reader.Next(packet)) {
        if (summary.packets == 0) {
            summary.firstSeconds = packet.seconds;
            summary.lastSeconds = packet.seconds;
        } else {
            if (packet.seconds < summary.firstSeconds) {
                summary.firstSeconds = packet.seconds;
            }
            if (packet.seconds > summary.lastSeconds) {
                summary.lastSeconds = packet.seconds;
            }
        }
        ++summary.packets;
        summary.bytes += packet.originalBytes;

        PacketInfo info;
        ParsePacket(reader.LinkType(), packet.data, packet.capturedBytes, info);
        const size_t nameIndex = ProtocolNameIndex(PacketProtocolName(info));
        ++protocolPackets[nameIndex];
        protocolBytes[nameIndex] += packet.originalBytes;

        if (info.family == 0) {
            continue;
        }
        const size_t hashSlot = ConversationHash(info.family, info.protocol, info.source, info.destination,
            info.sourcePort, info.destinationPort);
        ConversationEntry* foundEntry = nullptr;
        size_t emptySlot = CONVERSATION_SLOTS;
        for (size_t step = 0; step < CONVERSATION_SLOTS; ++step) {
            const size_t slot = (hashSlot + step) % CONVERSATION_SLOTS;
            ConversationEntry& entry = table[slot];
            if (entry.family == 0) {
                emptySlot = slot;
                break;
            }
            if (EntryMatches(entry, info)) {
                foundEntry = &entry;
                break;
            }
        }
        if (foundEntry != nullptr) {
            ++foundEntry->packets;
            foundEntry->bytes += packet.originalBytes;
            continue;
        }
        // 新的会话：满了以后不再加入，只标记还有更多
        if (emptySlot == CONVERSATION_SLOTS || entryCount >= MAX_CONVERSATIONS) {
            summary.hasMoreConversations = true;
            continue;
        }
        ConversationEntry& entry = table[emptySlot];
        entry.family = info.family;
        entry.protocol = info.protocol;
        entry.sourcePort = info.sourcePort;
        entry.destinationPort = info.destinationPort;
        memcpy(entry.source, info.source, 16);
        memcpy(entry.destination, info.destination, 16);
        entry.packets = 1;
        entry.bytes = packet.originalBytes;
        ++entryCount;
    }

    summary.isIncomplete = reader.WasCut();

    // 协议统计按字节数从多到少，字节数相同按名字升序
    for (size_t index = 0; index < PROTOCOL_NAME_COUNT; ++index) {
        if (protocolPackets[index] == 0) {
            continue;
        }
        PacketProtocolCount count;
        count.name = PROTOCOL_NAMES[index];
        count.packets = protocolPackets[index];
        count.bytes = protocolBytes[index];
        const Base::Status pushStatus = summary.protocols.Push(count);
        if (!pushStatus.IsOk()) {
            return pushStatus;
        }
    }
    const size_t protocolCount = summary.protocols.Count();
    if (protocolCount > 1) {
        PartialSort(&summary.protocols.At(0), protocolCount, protocolCount, ProtocolCountLess);
    }

    // 把散列表里的会话收集成指针数组并选出前 maximumConversations 个
    if (entryCount > 0) {
        ConversationEntry** collected = static_cast<ConversationEntry**>(
            localArena.Allocate(entryCount * sizeof(ConversationEntry*), alignof(ConversationEntry*)));
        if (collected == nullptr) {
            return Base::Status::Fail(Base::StatusCode::UNAVAILABLE, OUT_OF_MEMORY_MESSAGE);
        }
        size_t collectedCount = 0;
        for (size_t slot = 0; slot < CONVERSATION_SLOTS; ++slot) {
            if (table[slot].family != 0) {
                collected[collectedCount] = &table[slot];
                ++collectedCount;
            }
        }
        const size_t selectedCount = (maximumConversations < collectedCount) ? maximumConversations : collectedCount;
        PartialSort(collected, selectedCount, collectedCount, ConversationLess);
        if (selectedCount < collectedCount) {
            summary.hasMoreConversations = true;
        }
        // 只为选出的会话写地址文本并加入摘要
        for (size_t index = 0; index < selectedCount; ++index) {
            const ConversationEntry* entry = collected[index];
            PacketConversation conversation;
            conversation.family = entry->family;
            conversation.protocol = entry->protocol;
            conversation.sourcePort = entry->sourcePort;
            conversation.destinationPort = entry->destinationPort;
            conversation.packets = entry->packets;
            conversation.bytes = entry->bytes;
            if (!FormatAddress(arena, entry->family, entry->source, conversation.source)
                || !FormatAddress(arena, entry->family, entry->destination, conversation.destination)) {
                return Base::Status::Fail(Base::StatusCode::UNAVAILABLE, OUT_OF_MEMORY_MESSAGE);
            }
            const Base::Status pushStatus = summary.conversations.Push(conversation);
            if (!pushStatus.IsOk()) {
                return pushStatus;
            }
        }
    }
    return Base::Status::Ok();
}

}
