// 抓包文件读取与摘要的单元测试：字节序与时间精度、链路层与扩展头、截断与非法文件、会话上限、文件读取与模糊修改。
// SPDX-License-Identifier: GPL-3.0-only

#include "Support/TestFramework.h"

#include "Base/Arena.h"
#include "Base/Array.h"
#include "Base/Status.h"
#include "Base/TextView.h"
#include "System/PcapFile.h"

#include <fcntl.h>
#include <stddef.h>
#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/stat.h>
#include <unistd.h>

using Base::Arena;
using Base::Status;
using Base::StatusCode;
using Base::TextView;
using System::PacketConversation;
using System::PacketInfo;
using System::PcapPacket;
using System::PcapReader;
using System::PcapSummary;

namespace {
// 写入缓冲的初始容量：要能放下 5000 个包（每个 16 字节包头加 42 字节内容，再加文件头）
const size_t BUFFER_CAPACITY = 400000;

// pcap 格式常量
const uint32_t MAGIC_MICROSECONDS = 0xA1B2C3D4;
const uint32_t MAGIC_NANOSECONDS = 0xA1B23C4D;
const uint16_t LINK_TYPE_ETHERNET = 1;
const uint16_t LINK_TYPE_RAW = 101;
const uint16_t LINK_TYPE_LINUX_COOKED = 113;
const uint16_t LINK_TYPE_LINUX_COOKED_V2 = 276;

// 测试用时间戳
const uint32_t FIRST_SECONDS = 1700000000;
const uint32_t SECOND_SECONDS = 1700000002;
const uint32_t THIRD_SECONDS = 1700000005;

// 测试用摘要上限
const size_t SUMMARY_MAX_CONVERSATIONS = 20;

// 由常量文本构造视图的简写
TextView View(const char* text)
{
    return TextView::FromCString(text);
}

// 测试用字节缓冲：按追加方式写入 pcap 内容，写不下时置失败标志
class ByteBuffer {
public:
    ByteBuffer()
    {
        data = static_cast<unsigned char*>(malloc(BUFFER_CAPACITY));
        capacity = (data == nullptr) ? 0 : BUFFER_CAPACITY;
        length = 0;
        failed = false;
    }
    ~ByteBuffer() { free(data); }
    ByteBuffer(const ByteBuffer&) = delete;
    ByteBuffer& operator=(const ByteBuffer&) = delete;

    // 追加一个字节；超出容量时置失败标志
    void PutByte(unsigned char value)
    {
        if (length < capacity) {
            data[length] = value;
        } else {
            failed = true;
        }
        ++length;
    }

    // 按指定字节序追加 2 字节
    void Put16(uint16_t value, bool littleEndian)
    {
        if (littleEndian) {
            PutByte(static_cast<unsigned char>(value & 0xFF));
            PutByte(static_cast<unsigned char>((value >> 8) & 0xFF));
        } else {
            PutByte(static_cast<unsigned char>((value >> 8) & 0xFF));
            PutByte(static_cast<unsigned char>(value & 0xFF));
        }
    }

    // 按指定字节序追加 4 字节
    void Put32(uint32_t value, bool littleEndian)
    {
        if (littleEndian) {
            PutByte(static_cast<unsigned char>(value & 0xFF));
            PutByte(static_cast<unsigned char>((value >> 8) & 0xFF));
            PutByte(static_cast<unsigned char>((value >> 16) & 0xFF));
            PutByte(static_cast<unsigned char>((value >> 24) & 0xFF));
        } else {
            PutByte(static_cast<unsigned char>((value >> 24) & 0xFF));
            PutByte(static_cast<unsigned char>((value >> 16) & 0xFF));
            PutByte(static_cast<unsigned char>((value >> 8) & 0xFF));
            PutByte(static_cast<unsigned char>(value & 0xFF));
        }
    }

    // 追加一段字节
    void PutBytes(const unsigned char* bytes, size_t count)
    {
        for (size_t index = 0; index < count; ++index) {
            PutByte(bytes[index]);
        }
    }

    // 内容与长度
    const unsigned char* Data() const { return data; }
    size_t Length() const { return length; }

    // 是否因为有内容写不下而失败
    bool Failed() const { return failed; }

private:
    unsigned char* data;
    size_t capacity;
    size_t length;
    bool failed;
};

// 测试用 pcap 生成器
class PcapBuilder {
public:
    // 写入 24 字节文件头，链路类型取低 16 位
    PcapBuilder(bool littleEndian, bool nanosecond, uint16_t linkType)
        : littleEndianOrder(littleEndian)
    {
        const uint32_t magic = nanosecond ? MAGIC_NANOSECONDS : MAGIC_MICROSECONDS;
        bytes.Put32(magic, littleEndian);
        bytes.Put16(2, littleEndian);
        bytes.Put16(4, littleEndian);
        bytes.Put32(0, littleEndian);
        bytes.Put32(0, littleEndian);
        bytes.Put32(65535, littleEndian);
        bytes.Put32(linkType, littleEndian);
    }

    // 追加一个包：包头 16 字节加内容
    void AddPacket(uint32_t seconds, uint32_t microseconds, const unsigned char* payload, uint32_t payloadBytes,
        uint32_t originalBytes)
    {
        bytes.Put32(seconds, littleEndianOrder);
        bytes.Put32(microseconds, littleEndianOrder);
        bytes.Put32(payloadBytes, littleEndianOrder);
        bytes.Put32(originalBytes, littleEndianOrder);
        bytes.PutBytes(payload, payloadBytes);
    }

    // 只追加包头的 16 字节
    void AddHeaderOnly(uint32_t seconds, uint32_t microseconds, uint32_t capturedBytes, uint32_t originalBytes)
    {
        bytes.Put32(seconds, littleEndianOrder);
        bytes.Put32(microseconds, littleEndianOrder);
        bytes.Put32(capturedBytes, littleEndianOrder);
        bytes.Put32(originalBytes, littleEndianOrder);
    }

    // 内容与长度
    const unsigned char* Data() const { return bytes.Data(); }
    size_t Length() const { return bytes.Length(); }

    // 是否因为内容写不下而失败
    bool Failed() const { return bytes.Failed(); }

private:
    bool littleEndianOrder;
    ByteBuffer bytes;
};

// 生成以太网 IPv4 UDP 包
void BuildEthernetIpv4Udp(const unsigned char destinationAddress[4], uint16_t sourcePort, uint16_t destinationPort,
    const unsigned char sourceAddress[4], unsigned char* output, size_t& outputLength)
{
    memset(output, 0, 42);
    for (size_t index = 0; index < 6; ++index) {
        output[index] = 0x02;
        output[6 + index] = 0x02;
    }
    output[12] = 0x08;
    output[13] = 0x00;
    output[14] = 0x45;
    output[14 + 3] = 28;
    output[14 + 9] = 17;
    memcpy(output + 14 + 12, sourceAddress, 4);
    memcpy(output + 14 + 16, destinationAddress, 4);
    output[34] = static_cast<unsigned char>((sourcePort >> 8) & 0xFF);
    output[35] = static_cast<unsigned char>(sourcePort & 0xFF);
    output[36] = static_cast<unsigned char>((destinationPort >> 8) & 0xFF);
    output[37] = static_cast<unsigned char>(destinationPort & 0xFF);
    output[38] = 0;
    output[39] = 8;
    outputLength = 42;
}

// 生成以太网 IPv4 TCP 包
void BuildEthernetIpv4Tcp(const unsigned char destinationAddress[4], uint16_t sourcePort, uint16_t destinationPort,
    const unsigned char sourceAddress[4], unsigned char payloadByte, unsigned char* output, size_t& outputLength)
{
    memset(output, 0, 64);
    // 以太网头 14 字节
    for (size_t index = 0; index < 6; ++index) {
        output[index] = 0x02;
        output[6 + index] = 0x02;
    }
    output[12] = 0x08;
    output[13] = 0x00;
    // IPv4 头 20 字节，协议 6，首部长度 5
    output[14] = 0x45;
    output[14 + 3] = 45;
    output[14 + 9] = 6;
    memcpy(output + 14 + 12, sourceAddress, 4);
    memcpy(output + 14 + 16, destinationAddress, 4);
    // TCP 头 20 字节
    output[34] = static_cast<unsigned char>((sourcePort >> 8) & 0xFF);
    output[35] = static_cast<unsigned char>(sourcePort & 0xFF);
    output[36] = static_cast<unsigned char>((destinationPort >> 8) & 0xFF);
    output[37] = static_cast<unsigned char>(destinationPort & 0xFF);
    output[34 + 12] = 0x50;
    output[34 + 13] = 0x02;
    output[54] = payloadByte;
    outputLength = 64;
}

// 生成以太网 IPv6 UDP 包
void BuildEthernetIpv6Udp(const unsigned char destinationAddress[16], uint16_t sourcePort, uint16_t destinationPort,
    const unsigned char sourceAddress[16], unsigned char* output, size_t& outputLength)
{
    memset(output, 0, 74);
    for (size_t index = 0; index < 6; ++index) {
        output[index] = 0x02;
        output[6 + index] = 0x02;
    }
    output[12] = 0x86;
    output[13] = 0xDD;
    // IPv6 头 40 字节：版本 6，下一个头 17（UDP）
    output[14] = 0x60;
    output[14 + 6] = 17;
    output[14 + 7] = 64;
    memcpy(output + 14 + 8, sourceAddress, 16);
    memcpy(output + 14 + 24, destinationAddress, 16);
    // UDP 头 8 字节
    const size_t udpOffset = 14 + 40;
    output[udpOffset] = static_cast<unsigned char>((sourcePort >> 8) & 0xFF);
    output[udpOffset + 1] = static_cast<unsigned char>(sourcePort & 0xFF);
    output[udpOffset + 2] = static_cast<unsigned char>((destinationPort >> 8) & 0xFF);
    output[udpOffset + 3] = static_cast<unsigned char>(destinationPort & 0xFF);
    output[udpOffset + 4] = 0;
    output[udpOffset + 5] = 8;
    outputLength = 74;
}

// 生成以太网 ARP 包 42 字节
void BuildEthernetArp(unsigned char* output, size_t& outputLength)
{
    memset(output, 0, 42);
    for (size_t index = 0; index < 6; ++index) {
        output[index] = 0xFF;
    }
    output[12] = 0x08;
    output[13] = 0x06;
    output[14] = 0x00;
    output[15] = 0x01;
    output[16] = 0x08;
    output[17] = 0x00;
    outputLength = 42;
}

// 生成以太网 VLAN 单标签的 IPv4 UDP 包
void BuildEthernetVlanUdp(const unsigned char destinationAddress[4], uint16_t sourcePort, uint16_t destinationPort,
    const unsigned char sourceAddress[4], unsigned char* output, size_t& outputLength)
{
    memset(output, 0, 60);
    for (size_t index = 0; index < 6; ++index) {
        output[index] = 0x02;
        output[6 + index] = 0x02;
    }
    output[12] = 0x81;
    output[13] = 0x00;
    output[16] = 0x08;
    output[17] = 0x00;
    const size_t ipOffset = 18;
    output[ipOffset] = 0x45;
    output[ipOffset + 9] = 17;
    memcpy(output + ipOffset + 12, sourceAddress, 4);
    memcpy(output + ipOffset + 16, destinationAddress, 4);
    const size_t udpOffset = ipOffset + 20;
    output[udpOffset] = static_cast<unsigned char>((sourcePort >> 8) & 0xFF);
    output[udpOffset + 1] = static_cast<unsigned char>(sourcePort & 0xFF);
    output[udpOffset + 2] = static_cast<unsigned char>((destinationPort >> 8) & 0xFF);
    output[udpOffset + 3] = static_cast<unsigned char>(destinationPort & 0xFF);
    output[udpOffset + 4] = 0;
    output[udpOffset + 5] = 8;
    outputLength = 60;
}

// 生成 Linux cooked 链路的 IPv4 UDP 包
void BuildLinuxCookedUdp(const unsigned char destinationAddress[4], uint16_t sourcePort, uint16_t destinationPort,
    const unsigned char sourceAddress[4], unsigned char* output, size_t& outputLength)
{
    memset(output, 0, 58);
    output[14] = 0x08;
    output[15] = 0x00;
    const size_t ipOffset = 16;
    output[ipOffset] = 0x45;
    output[ipOffset + 9] = 17;
    memcpy(output + ipOffset + 12, sourceAddress, 4);
    memcpy(output + ipOffset + 16, destinationAddress, 4);
    const size_t udpOffset = ipOffset + 20;
    output[udpOffset] = static_cast<unsigned char>((sourcePort >> 8) & 0xFF);
    output[udpOffset + 1] = static_cast<unsigned char>(sourcePort & 0xFF);
    output[udpOffset + 2] = static_cast<unsigned char>((destinationPort >> 8) & 0xFF);
    output[udpOffset + 3] = static_cast<unsigned char>(destinationPort & 0xFF);
    output[udpOffset + 4] = 0;
    output[udpOffset + 5] = 8;
    outputLength = 58;
}

// 生成 Linux cooked v2 链路的 IPv4 UDP 包
void BuildLinuxCookedV2Udp(const unsigned char destinationAddress[4], uint16_t sourcePort, uint16_t destinationPort,
    const unsigned char sourceAddress[4], unsigned char* output, size_t& outputLength)
{
    memset(output, 0, 62);
    output[0] = 0x08;
    output[1] = 0x00;
    const size_t ipOffset = 20;
    output[ipOffset] = 0x45;
    output[ipOffset + 9] = 17;
    memcpy(output + ipOffset + 12, sourceAddress, 4);
    memcpy(output + ipOffset + 16, destinationAddress, 4);
    const size_t udpOffset = ipOffset + 20;
    output[udpOffset] = static_cast<unsigned char>((sourcePort >> 8) & 0xFF);
    output[udpOffset + 1] = static_cast<unsigned char>(sourcePort & 0xFF);
    output[udpOffset + 2] = static_cast<unsigned char>((destinationPort >> 8) & 0xFF);
    output[udpOffset + 3] = static_cast<unsigned char>(destinationPort & 0xFF);
    output[udpOffset + 4] = 0;
    output[udpOffset + 5] = 8;
    outputLength = 62;
}

// 生成原始 IP 链路的 IPv4 UDP 包
void BuildRawIpv4Udp(const unsigned char destinationAddress[4], uint16_t sourcePort, uint16_t destinationPort,
    const unsigned char sourceAddress[4], unsigned char* output, size_t& outputLength)
{
    memset(output, 0, 28);
    output[0] = 0x45;
    output[9] = 17;
    memcpy(output + 12, sourceAddress, 4);
    memcpy(output + 16, destinationAddress, 4);
    output[20] = static_cast<unsigned char>((sourcePort >> 8) & 0xFF);
    output[21] = static_cast<unsigned char>(sourcePort & 0xFF);
    output[22] = static_cast<unsigned char>((destinationPort >> 8) & 0xFF);
    output[23] = static_cast<unsigned char>(destinationPort & 0xFF);
    outputLength = 28;
}

// 生成 IPv4 后续分片的 UDP 包，分片偏移非 0
void BuildEthernetIpv4Fragment(const unsigned char* payload, size_t payloadLength, unsigned char* output,
    size_t& outputLength)
{
    memset(output, 0, 64);
    for (size_t index = 0; index < 6; ++index) {
        output[index] = 0x02;
        output[6 + index] = 0x02;
    }
    output[12] = 0x08;
    output[13] = 0x00;
    output[14] = 0x45;
    output[14 + 6] = 0x20;
    output[14 + 7] = 0x01;
    output[14 + 9] = 17;
    output[14 + 12] = 192;
    output[14 + 13] = 168;
    output[14 + 14] = 1;
    output[14 + 15] = 2;
    output[14 + 16] = 192;
    output[14 + 17] = 168;
    output[14 + 18] = 1;
    output[14 + 19] = 1;
    memcpy(output + 34, payload, payloadLength);
    outputLength = 34 + payloadLength;
}

// 生成带逐跳扩展头的 IPv6 UDP 包
void BuildEthernetIpv6HopByHopUdp(const unsigned char destinationAddress[16], uint16_t sourcePort,
    uint16_t destinationPort, const unsigned char sourceAddress[16], unsigned char* output, size_t& outputLength)
{
    memset(output, 0, 82);
    for (size_t index = 0; index < 6; ++index) {
        output[index] = 0x02;
        output[6 + index] = 0x02;
    }
    output[12] = 0x86;
    output[13] = 0xDD;
    // IPv6 头：下一个头 0（逐跳）
    output[14] = 0x60;
    output[14 + 6] = 0;
    output[14 + 7] = 64;
    memcpy(output + 14 + 8, sourceAddress, 16);
    memcpy(output + 14 + 24, destinationAddress, 16);
    // 逐跳扩展头 8 字节：下一个头 17（UDP），长度字段 0 表示 8 字节
    const size_t extensionOffset = 14 + 40;
    output[extensionOffset] = 17;
    output[extensionOffset + 1] = 0;
    const size_t udpOffset = extensionOffset + 8;
    output[udpOffset] = static_cast<unsigned char>((sourcePort >> 8) & 0xFF);
    output[udpOffset + 1] = static_cast<unsigned char>(sourcePort & 0xFF);
    output[udpOffset + 2] = static_cast<unsigned char>((destinationPort >> 8) & 0xFF);
    output[udpOffset + 3] = static_cast<unsigned char>(destinationPort & 0xFF);
    output[udpOffset + 4] = 0;
    output[udpOffset + 5] = 8;
    outputLength = 82;
}

// 生成内容相同的 5 个包：3 个 IPv4 TCP 包、1 个 IPv6 UDP 包、1 个 ARP 包
class SamplePcap {
public:
    // littleEndian 指定字节序，nanosecond 指定时间精度
    SamplePcap(bool littleEndian, bool nanosecond)
        : builder(littleEndian, nanosecond, LINK_TYPE_ETHERNET)
    {
        const unsigned char server[4] = {192, 168, 1, 1};
        const unsigned char client[4] = {192, 168, 1, 2};
        const unsigned char multicast[16] = {0xFF, 0x02, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0xFB};
        const unsigned char host[16] = {0xFD, 0x00, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0x02};
        unsigned char packet[128];
        size_t packetLength = 0;

        BuildEthernetIpv4Tcp(server, 1234, 22, client, 0x10, packet, packetLength);
        builder.AddPacket(FIRST_SECONDS, 1, packet, static_cast<uint32_t>(packetLength),
            static_cast<uint32_t>(packetLength));
        BuildEthernetIpv4Tcp(client, 22, 1234, server, 0x11, packet, packetLength);
        builder.AddPacket(SECOND_SECONDS, 2, packet, static_cast<uint32_t>(packetLength),
            static_cast<uint32_t>(packetLength));
        BuildEthernetIpv4Tcp(server, 1234, 22, client, 0x12, packet, packetLength);
        builder.AddPacket(FIRST_SECONDS, 3, packet, static_cast<uint32_t>(packetLength),
            static_cast<uint32_t>(packetLength));
        BuildEthernetIpv6Udp(multicast, 5353, 5353, host, packet, packetLength);
        builder.AddPacket(SECOND_SECONDS, 4, packet, static_cast<uint32_t>(packetLength),
            static_cast<uint32_t>(packetLength));
        BuildEthernetArp(packet, packetLength);
        builder.AddPacket(THIRD_SECONDS, 5, packet, static_cast<uint32_t>(packetLength),
            static_cast<uint32_t>(packetLength));
    }

    // 内容与长度
    const unsigned char* Data() const { return builder.Data(); }
    size_t Length() const { return builder.Length(); }

private:
    PcapBuilder builder;
};

// 读入样本并生成摘要，返回摘要是否成功
bool SummarizeSample(const unsigned char* data, size_t length, PcapSummary& summary, Arena& arena, size_t maximumConversations)
{
    PcapReader reader;
    const Status openStatus = reader.OpenMemory(data, length);
    if (!openStatus.IsOk()) {
        return false;
    }
    return System::SummarizePcap(arena, reader, maximumConversations, summary).IsOk();
}

// 摘要里指定协议名的包数，找不到返回 0
uint64_t ProtocolPackets(const PcapSummary& summary, const char* name)
{
    for (size_t index = 0; index < summary.protocols.Count(); ++index) {
        if (strcmp(summary.protocols.At(index).name, name) == 0) {
            return summary.protocols.At(index).packets;
        }
    }
    return 0;
}

// 测试用临时目录：在 /tmp 下创建，析构时删除其中文件与目录
class TempDirectory {
public:
    TempDirectory() { path[0] = '\0'; }
    ~TempDirectory() { Remove(); }

    // 创建目录，失败返回 false
    bool Create()
    {
        const char* const pattern = "/tmp/openwrt-mcp-pcap-XXXXXX";
        const size_t patternLength = strlen(pattern);
        if (patternLength >= sizeof(path)) {
            return false;
        }
        memcpy(path, pattern, patternLength + 1);
        return mkdtemp(path) != nullptr;
    }

    // 拼出目录下某个文件的路径
    bool FilePath(char* output, size_t outputBytes, const char* fileName) const
    {
        const int written = snprintf(output, outputBytes, "%s/%s", path, fileName);
        return written >= 0 && static_cast<size_t>(written) < outputBytes;
    }

    // 写入文件，失败返回 false
    bool WriteFile(const char* filePath, const unsigned char* content, size_t length)
    {
        const int fileDescriptor = open(filePath, O_WRONLY | O_CREAT | O_TRUNC, 0600);
        if (fileDescriptor < 0) {
            return false;
        }
        size_t written = 0;
        while (written < length) {
            const ssize_t result = write(fileDescriptor, content + written, length - written);
            if (result <= 0) {
                break;
            }
            written += static_cast<size_t>(result);
        }
        close(fileDescriptor);
        return written == length;
    }

    // 删除临时文件和目录
    void Remove()
    {
        if (path[0] == '\0') {
            return;
        }
        char filePath[512];
        if (FilePath(filePath, sizeof(filePath), "sample.pcap")) {
            unlink(filePath);
        }
        if (FilePath(filePath, sizeof(filePath), "link.pcap")) {
            unlink(filePath);
        }
        rmdir(path);
        path[0] = '\0';
    }

private:
    char path[512];
};
}

TEST_CASE(PcapFileSummarySameForLittleEndianMicrosecondsAndBigEndianNanoseconds)
{
    SamplePcap littleSample(true, false);
    SamplePcap bigSample(false, true);
    CHECK(littleSample.Length() == bigSample.Length());

    Arena littleArena(4096, 1048576);
    PcapSummary littleSummary(littleArena);
    CHECK(SummarizeSample(littleSample.Data(), littleSample.Length(), littleSummary, littleArena,
        SUMMARY_MAX_CONVERSATIONS));

    Arena bigArena(4096, 1048576);
    PcapSummary bigSummary(bigArena);
    CHECK(SummarizeSample(bigSample.Data(), bigSample.Length(), bigSummary, bigArena, SUMMARY_MAX_CONVERSATIONS));

    CHECK_UINT(5, littleSummary.packets);
    CHECK_UINT(5, bigSummary.packets);
    CHECK(littleSummary.bytes == bigSummary.bytes);
    // 3 个 64 字节的 TCP 包、1 个 74 字节的 UDP 包、1 个 42 字节的 ARP 包
    CHECK_UINT(308, littleSummary.bytes);
    CHECK_INT(FIRST_SECONDS, littleSummary.firstSeconds);
    CHECK_INT(THIRD_SECONDS, littleSummary.lastSeconds);
    CHECK_INT(FIRST_SECONDS, bigSummary.firstSeconds);
    CHECK_INT(THIRD_SECONDS, bigSummary.lastSeconds);
    CHECK(!littleSummary.isIncomplete);
    CHECK(!bigSummary.isIncomplete);

    // 协议按字节数从多到少：tcp 3 个包（192 字节）、udp 1 个包（74 字节）、arp 1 个包（42 字节）
    CHECK_UINT(3, littleSummary.protocols.Count());
    CHECK_UINT(3, bigSummary.protocols.Count());
    CHECK_TEXT("tcp", littleSummary.protocols.At(0).name);
    CHECK_UINT(3, littleSummary.protocols.At(0).packets);
    CHECK_UINT(192, littleSummary.protocols.At(0).bytes);
    CHECK_TEXT("udp", littleSummary.protocols.At(1).name);
    CHECK_UINT(1, littleSummary.protocols.At(1).packets);
    CHECK_UINT(74, littleSummary.protocols.At(1).bytes);
    CHECK_TEXT("arp", littleSummary.protocols.At(2).name);
    CHECK_UINT(1, littleSummary.protocols.At(2).packets);
    CHECK_UINT(42, littleSummary.protocols.At(2).bytes);
    CHECK_UINT(3, ProtocolPackets(littleSummary, "tcp"));
    CHECK_UINT(1, ProtocolPackets(littleSummary, "udp"));
    CHECK_UINT(1, ProtocolPackets(bigSummary, "arp"));

    // 会话不分方向：TCP 会话 3 个包，source 是第一个包的来源
    const size_t littleCount = littleSummary.conversations.Count();
    const size_t bigCount = bigSummary.conversations.Count();
    CHECK_UINT(2, littleCount);
    CHECK_UINT(2, bigCount);
    const PacketConversation& tcp = littleSummary.conversations.At(0);
    CHECK_INT(4, tcp.family);
    CHECK_UINT(6, tcp.protocol);
    CHECK(tcp.source.Equals(View("192.168.1.2")));
    CHECK_UINT(1234, tcp.sourcePort);
    CHECK(tcp.destination.Equals(View("192.168.1.1")));
    CHECK_UINT(22, tcp.destinationPort);
    CHECK_UINT(3, tcp.packets);
    CHECK_UINT(192, tcp.bytes);
    const PacketConversation& udp = littleSummary.conversations.At(1);
    CHECK_INT(6, udp.family);
    CHECK(udp.source.Equals(View("fd00::2")));
    CHECK_UINT(5353, udp.sourcePort);
    CHECK(udp.destination.Equals(View("ff02::fb")));
    CHECK_UINT(5353, udp.destinationPort);
    CHECK_UINT(1, udp.packets);

    // 两种文件得到相同摘要
    CHECK_UINT(littleCount, bigCount);
    for (size_t index = 0; index < littleCount; ++index) {
        const PacketConversation& first = littleSummary.conversations.At(index);
        const PacketConversation& second = bigSummary.conversations.At(index);
        CHECK_INT(first.family, second.family);
        CHECK_UINT(first.protocol, second.protocol);
        CHECK(first.source.Equals(second.source));
        CHECK(first.destination.Equals(second.destination));
        CHECK_UINT(first.sourcePort, second.sourcePort);
        CHECK_UINT(first.destinationPort, second.destinationPort);
        CHECK_UINT(first.packets, second.packets);
        CHECK_UINT(first.bytes, second.bytes);
    }
    for (size_t index = 0; index < littleSummary.protocols.Count(); ++index) {
        CHECK_TEXT(littleSummary.protocols.At(index).name, bigSummary.protocols.At(index).name);
        CHECK_UINT(littleSummary.protocols.At(index).packets, bigSummary.protocols.At(index).packets);
        CHECK_UINT(littleSummary.protocols.At(index).bytes, bigSummary.protocols.At(index).bytes);
    }
}

TEST_CASE(PcapFileLinkTypesParseUdpPorts)
{
    const unsigned char server[4] = {10, 0, 0, 1};
    const unsigned char client[4] = {10, 0, 0, 2};
    unsigned char packet[128];
    size_t packetLength = 0;
    PacketInfo info;

    BuildEthernetVlanUdp(server, 1000, 2000, client, packet, packetLength);
    System::ParsePacket(LINK_TYPE_ETHERNET, packet, packetLength, info);
    CHECK_INT(4, info.family);
    CHECK_UINT(17, info.protocol);
    CHECK_UINT(1000, info.sourcePort);
    CHECK_UINT(2000, info.destinationPort);

    BuildLinuxCookedUdp(server, 1001, 2001, client, packet, packetLength);
    System::ParsePacket(LINK_TYPE_LINUX_COOKED, packet, packetLength, info);
    CHECK_INT(4, info.family);
    CHECK_UINT(1001, info.sourcePort);
    CHECK_UINT(2001, info.destinationPort);

    BuildLinuxCookedV2Udp(server, 1002, 2002, client, packet, packetLength);
    System::ParsePacket(LINK_TYPE_LINUX_COOKED_V2, packet, packetLength, info);
    CHECK_INT(4, info.family);
    CHECK_UINT(1002, info.sourcePort);
    CHECK_UINT(2002, info.destinationPort);

    BuildRawIpv4Udp(server, 1003, 2003, client, packet, packetLength);
    System::ParsePacket(LINK_TYPE_RAW, packet, packetLength, info);
    CHECK_INT(4, info.family);
    CHECK_UINT(1003, info.sourcePort);
    CHECK_UINT(2003, info.destinationPort);
}

TEST_CASE(PcapFileFragmentHasNoPortsAndIpv6ExtensionParsesUdp)
{
    const unsigned char fragmentPayload[8] = {0x04, 0xD2, 0x07, 0xD0, 0, 0, 0, 0};
    unsigned char packet[128];
    size_t packetLength = 0;
    PacketInfo info;

    BuildEthernetIpv4Fragment(fragmentPayload, sizeof(fragmentPayload), packet, packetLength);
    System::ParsePacket(LINK_TYPE_ETHERNET, packet, packetLength, info);
    CHECK_INT(4, info.family);
    CHECK_UINT(17, info.protocol);
    CHECK_UINT(0, info.sourcePort);
    CHECK_UINT(0, info.destinationPort);

    const unsigned char multicast[16] = {0xFF, 0x02, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0xFB};
    const unsigned char host[16] = {0xFD, 0x00, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0x02};
    BuildEthernetIpv6HopByHopUdp(multicast, 5353, 5354, host, packet, packetLength);
    System::ParsePacket(LINK_TYPE_ETHERNET, packet, packetLength, info);
    CHECK_INT(6, info.family);
    CHECK_UINT(17, info.protocol);
    CHECK_UINT(5353, info.sourcePort);
    CHECK_UINT(5354, info.destinationPort);
}

TEST_CASE(PcapFileShortIpHeader)
{
    // 以太网类型 0x0800 但 IPv4 头只有 10 字节：family 为 0，协议名 other
    unsigned char packet[14 + 10];
    memset(packet, 0, sizeof(packet));
    for (size_t index = 0; index < 6; ++index) {
        packet[index] = 0x02;
        packet[6 + index] = 0x02;
    }
    packet[12] = 0x08;
    packet[13] = 0x00;
    // IPv4 头前 10 字节，首部长度 5，协议 17
    packet[14] = 0x45;
    packet[14 + 9] = 17;
    PacketInfo info;
    System::ParsePacket(LINK_TYPE_ETHERNET, packet, sizeof(packet), info);
    CHECK_INT(0, info.family);
    CHECK_UINT(0x0800, info.etherType);
    CHECK_TEXT("other", System::PacketProtocolName(info));
}

TEST_CASE(PcapFileTruncatedAndInvalidMemory)
{
    // 捕获长度超过上限：Next 返回 false 且标记为截断
    PcapBuilder bigCapture(true, false, LINK_TYPE_ETHERNET);
    bigCapture.AddHeaderOnly(FIRST_SECONDS, 0, 0xFFFFFFFFU, 0xFFFFFFFFU);
    PcapReader reader;
    CHECK(reader.OpenMemory(bigCapture.Data(), bigCapture.Length()).IsOk());
    PcapPacket packet;
    CHECK(!reader.Next(packet));
    CHECK(reader.WasCut());

    // 包头截断：14 字节包头的后半部分缺失
    PcapBuilder cutHeader(true, false, LINK_TYPE_ETHERNET);
    cutHeader.AddHeaderOnly(FIRST_SECONDS, 0, 0, 0);
    PcapReader headerReader;
    CHECK(headerReader.OpenMemory(cutHeader.Data(), cutHeader.Length() - 6).IsOk());
    CHECK(!headerReader.Next(packet));
    CHECK(headerReader.WasCut());

    // 内容截断：完整的 64 字节包只留下前 10 字节
    unsigned char fullPayload[64];
    for (size_t index = 0; index < sizeof(fullPayload); ++index) {
        fullPayload[index] = static_cast<unsigned char>(index);
    }
    PcapBuilder cutContent(true, false, LINK_TYPE_ETHERNET);
    cutContent.AddPacket(FIRST_SECONDS, 0, fullPayload, 64, 64);
    PcapReader contentReader;
    CHECK(contentReader.OpenMemory(cutContent.Data(), cutContent.Length() - 54).IsOk());
    CHECK(!contentReader.Next(packet));
    CHECK(contentReader.WasCut());

    // 空文件和 23 字节文件都不是 pcap
    PcapReader emptyReader;
    Status status = emptyReader.OpenMemory(fullPayload, 0);
    CHECK(status.code == StatusCode::INVALID_ARGUMENT);
    CHECK_TEXT("not a pcap file", status.message);
    PcapReader shortReader;
    status = shortReader.OpenMemory(fullPayload, 23);
    CHECK(status.code == StatusCode::INVALID_ARGUMENT);
    CHECK_TEXT("not a pcap file", status.message);

    // pcapng 开头的 0A0D0D0A 不是 pcap
    unsigned char pcapngHeader[24];
    memset(pcapngHeader, 0, sizeof(pcapngHeader));
    pcapngHeader[0] = 0x0A;
    pcapngHeader[1] = 0x0D;
    pcapngHeader[2] = 0x0D;
    pcapngHeader[3] = 0x0A;
    PcapReader pcapngReader;
    status = pcapngReader.OpenMemory(pcapngHeader, sizeof(pcapngHeader));
    CHECK(status.code == StatusCode::INVALID_ARGUMENT);
    CHECK_TEXT("not a pcap file", status.message);
}

TEST_CASE(PcapFileConversationLimitSelectsTwenty)
{
    // 5000 个不同端口的 UDP 包，超过 4096 个会话后不再加入新会话
    PcapBuilder builder(true, false, LINK_TYPE_ETHERNET);
    const unsigned char server[4] = {192, 168, 1, 1};
    const unsigned char client[4] = {192, 168, 1, 2};
    unsigned char packet[128];
    size_t packetLength = 0;
    const size_t packetCount = 5000;
    for (size_t index = 0; index < packetCount; ++index) {
        BuildEthernetIpv4Udp(server, static_cast<uint16_t>(index + 1000), 53, client, packet, packetLength);
        builder.AddPacket(FIRST_SECONDS, static_cast<uint32_t>(index), packet, static_cast<uint32_t>(packetLength),
            static_cast<uint32_t>(packetLength));
    }
    // 缓冲必须能放下全部包
    CHECK(!builder.Failed());
    Arena arena(4096, 4194304);
    PcapSummary summary(arena);
    CHECK(SummarizeSample(builder.Data(), builder.Length(), summary, arena, SUMMARY_MAX_CONVERSATIONS));
    CHECK(summary.hasMoreConversations);
    CHECK_UINT(20, summary.conversations.Count());
    CHECK_UINT(packetCount, summary.packets);
}

TEST_CASE(PcapFileReadsFromFileMatchesMemory)
{
    SamplePcap sample(true, false);
    TempDirectory directory;
    if (!directory.Create()) {
        CHECK(false);
        return;
    }
    char filePath[512];
    if (!directory.FilePath(filePath, sizeof(filePath), "sample.pcap")) {
        CHECK(false);
        return;
    }
    CHECK(directory.WriteFile(filePath, sample.Data(), sample.Length()));

    // 文件读取与内存读取结果相同
    PcapReader fileReader;
    CHECK(fileReader.Open(filePath).IsOk());
    CHECK_UINT(LINK_TYPE_ETHERNET, fileReader.LinkType());
    Arena fileArena(4096, 1048576);
    PcapSummary fileSummary(fileArena);
    CHECK(System::SummarizePcap(fileArena, fileReader, SUMMARY_MAX_CONVERSATIONS, fileSummary).IsOk());

    PcapReader memoryReader;
    CHECK(memoryReader.OpenMemory(sample.Data(), sample.Length()).IsOk());
    Arena memoryArena(4096, 1048576);
    PcapSummary memorySummary(memoryArena);
    CHECK(System::SummarizePcap(memoryArena, memoryReader, SUMMARY_MAX_CONVERSATIONS, memorySummary).IsOk());

    CHECK_UINT(memorySummary.packets, fileSummary.packets);
    CHECK_UINT(memorySummary.bytes, fileSummary.bytes);
    CHECK_INT(memorySummary.firstSeconds, fileSummary.firstSeconds);
    CHECK_INT(memorySummary.lastSeconds, fileSummary.lastSeconds);
    CHECK_UINT(memorySummary.protocols.Count(), fileSummary.protocols.Count());
    CHECK_UINT(memorySummary.conversations.Count(), fileSummary.conversations.Count());
    for (size_t index = 0; index < fileSummary.conversations.Count(); ++index) {
        const PacketConversation& first = memorySummary.conversations.At(index);
        const PacketConversation& second = fileSummary.conversations.At(index);
        CHECK(first.source.Equals(second.source));
        CHECK(first.destination.Equals(second.destination));
        CHECK_UINT(first.sourcePort, second.sourcePort);
        CHECK_UINT(first.destinationPort, second.destinationPort);
        CHECK_UINT(first.packets, second.packets);
        CHECK_UINT(first.bytes, second.bytes);
    }

    // 符号链接不跟随，打开失败
    char linkPath[512];
    if (!directory.FilePath(linkPath, sizeof(linkPath), "link.pcap")) {
        CHECK(false);
        return;
    }
    CHECK(symlink(filePath, linkPath) == 0);
    PcapReader linkReader;
    const Status linkStatus = linkReader.Open(linkPath);
    CHECK(!linkStatus.IsOk());
    CHECK(linkStatus.code == StatusCode::NOT_FOUND || linkStatus.code == StatusCode::UNAVAILABLE);
}

TEST_CASE(PcapFileFlipsEveryByteWithoutCrashing)
{
    SamplePcap sample(true, false);
    const size_t totalLength = sample.Length();
    unsigned char* mutated = static_cast<unsigned char*>(malloc(totalLength));
    if (mutated == nullptr) {
        CHECK(false);
        return;
    }
    for (size_t position = 0; position < totalLength; ++position) {
        memcpy(mutated, sample.Data(), totalLength);
        mutated[position] = 0xFF;
        PcapReader reader;
        if (!reader.OpenMemory(mutated, totalLength).IsOk()) {
            continue;
        }
        PcapPacket packet;
        while (reader.Next(packet)) {
            PacketInfo info;
            System::ParsePacket(reader.LinkType(), packet.data, packet.capturedBytes, info);
            const char* protocolName = System::PacketProtocolName(info);
            CHECK(protocolName != nullptr);
        }
    }
    free(mutated);
}
