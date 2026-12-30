// 抓包文件读取与摘要：逐个读出 pcap 格式的包，解析链路层、网络层和传输层头部，并按协议和会话统计。
// SPDX-License-Identifier: GPL-3.0-only
#pragma once

#include "Base/Arena.h"
#include "Base/Array.h"
#include "Base/Status.h"
#include "Base/TextView.h"

#include <stddef.h>
#include <stdint.h>

namespace System {

// 抓包文件里的一个包；data 在下一次 Next 之前有效
struct PcapPacket {
    int64_t seconds;
    uint32_t microseconds;
    uint32_t capturedBytes;
    uint32_t originalBytes;
    const unsigned char* data;
};

// 逐个读取 pcap 格式（不是 pcapng）的文件，支持两种字节序和微秒、纳秒两种时间
class PcapReader {
public:
    PcapReader();
    ~PcapReader();
    PcapReader(const PcapReader&) = delete;
    PcapReader& operator=(const PcapReader&) = delete;
    // 打开文件；不是 pcap 返回 INVALID_ARGUMENT。path 必须是普通文件，不跟随符号链接
    [[nodiscard]] Base::Status Open(const char* path);
    // 从内存读取，用于测试；memory 必须一直有效
    [[nodiscard]] Base::Status OpenMemory(const unsigned char* memory, size_t length);
    // 读取下一个包；没有更多或文件损坏时返回 false
    bool Next(PcapPacket& packet);
    // 结尾不完整或内容损坏
    bool WasCut() const;
    // 链路类型
    uint32_t LinkType() const;
private:
    bool ReadBytes(unsigned char* output, size_t length, size_t& received);
    int descriptor;
    const unsigned char* memoryData;
    size_t memoryLength;
    size_t memoryPosition;
    bool isLittleEndian;
    bool isNanosecond;
    bool isOpen;
    bool cut;
    uint32_t linkType;
    unsigned char* packetBuffer;
};

// 一个包的地址和协议；family 为 4、6，或 0 表示不是 IP；没有端口时为 0
struct PacketInfo {
    int family;
    uint16_t etherType;
    uint8_t protocol;
    unsigned char source[16];
    unsigned char destination[16];
    uint16_t sourcePort;
    uint16_t destinationPort;
    uint8_t tcpFlags;
};

// 解析链路层、网络层和传输层的头部；内容太短时只填能确定的部分
void ParsePacket(uint32_t linkType, const unsigned char* data, size_t length, PacketInfo& info);

// 协议名：tcp、udp、icmp、icmpv6、arp、igmp、gre、esp、sctp、other
const char* PacketProtocolName(const PacketInfo& info);

// 一种协议或一个会话的数量
struct PacketProtocolCount {
    const char* name;
    uint64_t packets;
    uint64_t bytes;
};

// 一个会话：一对地址和端口之间的包，不分方向
struct PacketConversation {
    int family;
    uint8_t protocol;
    Base::TextView source;
    uint16_t sourcePort;
    Base::TextView destination;
    uint16_t destinationPort;
    uint64_t packets;
    uint64_t bytes;
};

// 抓包文件的摘要；会话不分方向，source 是第一个包的来源
struct PcapSummary {
    uint64_t packets;
    uint64_t bytes;
    int64_t firstSeconds;
    int64_t lastSeconds;
    bool isIncomplete;
    bool hasMoreConversations;
    Base::Array<PacketProtocolCount> protocols;
    Base::Array<PacketConversation> conversations;
    explicit PcapSummary(Base::Arena& arena);
};

// 读完 reader 并生成摘要；会话按字节数从多到少，最多 maximumConversations 个
[[nodiscard]] Base::Status SummarizePcap(Base::Arena& arena, PcapReader& reader, size_t maximumConversations, PcapSummary& summary);

}
