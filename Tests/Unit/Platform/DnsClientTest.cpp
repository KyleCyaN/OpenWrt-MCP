// DNS 客户端的单元测试：查询报文编码、回答报文解析，以及 UDP/TCP 查询。
// SPDX-License-Identifier: GPL-3.0-only

#include "Support/TestFramework.h"

#include "Base/Arena.h"
#include "Base/Status.h"
#include "Base/TextView.h"
#include "Platform/DnsClient.h"
#include "System/Clock.h"

#include <arpa/inet.h>
#include <errno.h>
#include <netinet/in.h>
#include <poll.h>
#include <signal.h>
#include <stddef.h>
#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/socket.h>
#include <sys/wait.h>
#include <unistd.h>

using Base::Arena;
using Base::Status;
using Base::StatusCode;
using Base::TextView;
using Platform::DnsAnswer;
using Platform::DnsRecordType;
using Platform::DnsReply;

namespace {
// 默认内存池的块大小与总量上限
const size_t DEFAULT_CHUNK_BYTES = 4096;
const size_t DEFAULT_MAX_BYTES = 1048576;

// 查询缓冲长度
const size_t QUERY_BUFFER_BYTES = 512;

// 查询使用的编号
const uint16_t TEST_TRANSACTION_ID = 0x1234;

// 等待回答的期限（毫秒）
const int64_t NO_REPLY_TIMEOUT_MS = 200;
const int64_t NORMAL_TIMEOUT_MS = 2000;

// 服务器子进程最多处理的查询次数
const int SERVER_QUERY_LIMIT = 8;

// 绑定 UDP 与同号 TCP 端口的最大尝试次数
const int MAX_BIND_ATTEMPTS = 20;

// 服务器模式
enum ServerMode {
    // 先回错误编号，再回正确编号
    MODE_WRONG_ID_FIRST = 0,
    // UDP 回答带 TC 位，TCP 回答完整
    MODE_TRUNCATED = 1,
    // 不回答
    MODE_SILENT = 2,
    // 第一次不回答，第二次才回答
    MODE_ANSWER_SECOND = 3,
};

// 由常量文本构造视图的简写
TextView View(const char* text)
{
    return TextView::FromCString(text);
}

// 手工拼接 DNS 报文
struct PacketBuilder {
    unsigned char* data;
    size_t capacity;
    size_t length;

    PacketBuilder(unsigned char* buffer, size_t bufferBytes)
    {
        data = buffer;
        capacity = bufferBytes;
        length = 0;
    }

    // 追加一个字节
    void AppendByte(uint8_t value)
    {
        if (length < capacity) {
            data[length] = value;
            ++length;
        }
    }

    // 追加大端 16 位
    void AppendBe16(uint16_t value)
    {
        AppendByte(static_cast<uint8_t>((value >> 8) & 0xFF));
        AppendByte(static_cast<uint8_t>(value & 0xFF));
    }

    // 追加大端 32 位
    void AppendBe32(uint32_t value)
    {
        AppendByte(static_cast<uint8_t>((value >> 24) & 0xFF));
        AppendByte(static_cast<uint8_t>((value >> 16) & 0xFF));
        AppendByte(static_cast<uint8_t>((value >> 8) & 0xFF));
        AppendByte(static_cast<uint8_t>(value & 0xFF));
    }

    // 追加字节数组
    void AppendBytes(const unsigned char* bytes, size_t count)
    {
        for (size_t index = 0; index < count; ++index) {
            AppendByte(bytes[index]);
        }
    }

    // 追加点分文本名字的标签序列
    void AppendName(const char* name)
    {
        const size_t nameLength = strlen(name);
        size_t start = 0;
        while (start < nameLength) {
            size_t end = start;
            while (end < nameLength && name[end] != '.') {
                ++end;
            }
            const size_t labelBytes = end - start;
            AppendByte(static_cast<uint8_t>(labelBytes));
            AppendBytes(reinterpret_cast<const unsigned char*>(name + start), labelBytes);
            start = end + 1;
        }
        AppendByte(0);
    }

    // 写入 12 字节报文头
    void AppendHeader(uint16_t transactionId, uint16_t flags, uint16_t questionCount, uint16_t answerCount)
    {
        AppendBe16(transactionId);
        AppendBe16(flags);
        AppendBe16(questionCount);
        AppendBe16(answerCount);
        AppendBe16(0);
        AppendBe16(0);
    }

    // 写入 example.com 的问题，类型由 typeValue 指定
    void AppendExampleQuestion(uint16_t typeValue)
    {
        AppendName("example.com");
        AppendBe16(typeValue);
        AppendBe16(1);
    }

    // 写入一条名字为压缩指针 0xC00C 的回答
    void AppendAnswer(uint16_t typeValue, uint16_t classValue, uint32_t timeToLive, const unsigned char* rdata, size_t rdataBytes)
    {
        AppendBe16(0xC00C);
        AppendBe16(typeValue);
        AppendBe16(classValue);
        AppendBe32(timeToLive);
        AppendBe16(static_cast<uint16_t>(rdataBytes));
        AppendBytes(rdata, rdataBytes);
    }
};

// 拼一份正常回答：CNAME 加两个 A，名字都用压缩指针
size_t BuildNormalAnswer(unsigned char* buffer, size_t bufferBytes, uint16_t transactionId)
{
    PacketBuilder builder(buffer, bufferBytes);
    builder.AppendHeader(transactionId, 0x8180, 1, 3);
    builder.AppendExampleQuestion(1);
    // 回答名用 0xC00C 指回问题名 example.com
    const unsigned char cnameRdata[] = {7, 'e', 'x', 'a', 'm', 'p', 'l', 'e', 3, 'c', 'o', 'm', 0};
    builder.AppendAnswer(5, 1, 300, cnameRdata, sizeof(cnameRdata));
    const unsigned char firstAddress[] = {192, 0, 2, 1};
    builder.AppendAnswer(1, 1, 60, firstAddress, sizeof(firstAddress));
    const unsigned char secondAddress[] = {198, 51, 100, 7};
    builder.AppendAnswer(1, 1, 120, secondAddress, sizeof(secondAddress));
    return builder.length;
}

// 拼一份 NXDOMAIN 回答：只有问题，没有回答
size_t BuildNxdomainAnswer(unsigned char* buffer, size_t bufferBytes, uint16_t transactionId)
{
    PacketBuilder builder(buffer, bufferBytes);
    builder.AppendHeader(transactionId, 0x8183, 1, 0);
    builder.AppendExampleQuestion(1);
    return builder.length;
}

// 拼一份编号不同的回答
size_t BuildWrongIdAnswer(unsigned char* buffer, size_t bufferBytes, uint16_t transactionId)
{
    PacketBuilder builder(buffer, bufferBytes);
    builder.AppendHeader(static_cast<uint16_t>(transactionId + 1), 0x8180, 1, 0);
    builder.AppendExampleQuestion(1);
    return builder.length;
}

// 拼一份问题名自己指向自己的回答
size_t BuildSelfPointerAnswer(unsigned char* buffer, size_t bufferBytes, uint16_t transactionId)
{
    PacketBuilder builder(buffer, bufferBytes);
    builder.AppendHeader(transactionId, 0x8180, 1, 0);
    // 偏移 12 处的压缩指针指向偏移 12 自身
    builder.AppendBe16(0xC00C);
    builder.AppendBe16(1);
    builder.AppendBe16(1);
    return builder.length;
}

// 拼一份 A 数据长度超出内容的回答：数据长度写 100，实际只有 4 字节
size_t BuildOverlongAnswer(unsigned char* buffer, size_t bufferBytes, uint16_t transactionId)
{
    PacketBuilder builder(buffer, bufferBytes);
    builder.AppendHeader(transactionId, 0x8180, 1, 1);
    builder.AppendExampleQuestion(1);
    builder.AppendBe16(0xC00C);
    builder.AppendBe16(1);
    builder.AppendBe16(1);
    builder.AppendBe32(60);
    builder.AppendBe16(100);
    const unsigned char address[] = {192, 0, 2, 1};
    builder.AppendBytes(address, sizeof(address));
    return builder.length;
}

// 拼一份 TC 位被置上的简短 UDP 回答
size_t BuildTruncatedAnswer(unsigned char* buffer, size_t bufferBytes, uint16_t transactionId)
{
    PacketBuilder builder(buffer, bufferBytes);
    builder.AppendHeader(transactionId, 0x8380, 1, 1);
    builder.AppendExampleQuestion(1);
    const unsigned char address[] = {192, 0, 2, 9};
    builder.AppendAnswer(1, 1, 60, address, sizeof(address));
    return builder.length;
}

// 拼一份完整的 TCP 回答：两条 A 记录
size_t BuildTcpAnswer(unsigned char* buffer, size_t bufferBytes, uint16_t transactionId)
{
    PacketBuilder builder(buffer, bufferBytes);
    builder.AppendHeader(transactionId, 0x8180, 1, 2);
    builder.AppendExampleQuestion(1);
    const unsigned char firstAddress[] = {192, 0, 2, 10};
    builder.AppendAnswer(1, 1, 60, firstAddress, sizeof(firstAddress));
    const unsigned char secondAddress[] = {192, 0, 2, 11};
    builder.AppendAnswer(1, 1, 120, secondAddress, sizeof(secondAddress));
    return builder.length;
}

// 解析一份回答并检查结果
Status ParseAnswer(Arena& arena, const unsigned char* query, size_t queryLength, const unsigned char* answer, size_t answerLength, bool& truncated, DnsReply& reply)
{
    return Platform::ParseDnsReply(arena, query, queryLength, answer, answerLength, truncated, reply);
}

// 判断回答里是否有指定的 A 地址
bool HasAddress(const DnsReply& reply, const char* address)
{
    for (size_t index = 0; index < reply.answers.Count(); ++index) {
        const DnsAnswer& answer = reply.answers.At(index);
        if (answer.type == DnsRecordType::A && answer.value.Equals(View(address))) {
            return true;
        }
    }
    return false;
}

// 监听 127.0.0.1 的 UDP 套接字，端口写入 port；失败返回 -1
int BindUdp(unsigned short& port)
{
    const int descriptor = socket(AF_INET, SOCK_DGRAM | SOCK_CLOEXEC, 0);
    if (descriptor < 0) {
        return -1;
    }
    struct sockaddr_in address;
    memset(&address, 0, sizeof(address));
    address.sin_family = AF_INET;
    address.sin_port = 0;
    if (inet_pton(AF_INET, "127.0.0.1", &address.sin_addr) != 1) {
        close(descriptor);
        return -1;
    }
    if (bind(descriptor, reinterpret_cast<const struct sockaddr*>(&address), sizeof(address)) != 0) {
        close(descriptor);
        return -1;
    }
    socklen_t addressBytes = sizeof(address);
    if (getsockname(descriptor, reinterpret_cast<struct sockaddr*>(&address), &addressBytes) != 0) {
        close(descriptor);
        return -1;
    }
    port = ntohs(address.sin_port);
    return descriptor;
}

// 在同一端口上监听 TCP 连接；失败返回 -1
int BindTcp(unsigned short port)
{
    const int descriptor = socket(AF_INET, SOCK_STREAM | SOCK_CLOEXEC, 0);
    if (descriptor < 0) {
        return -1;
    }
    const int enable = 1;
    setsockopt(descriptor, SOL_SOCKET, SO_REUSEADDR, &enable, sizeof(enable));
    struct sockaddr_in address;
    memset(&address, 0, sizeof(address));
    address.sin_family = AF_INET;
    address.sin_port = htons(port);
    if (inet_pton(AF_INET, "127.0.0.1", &address.sin_addr) != 1) {
        close(descriptor);
        return -1;
    }
    if (bind(descriptor, reinterpret_cast<const struct sockaddr*>(&address), sizeof(address)) != 0) {
        close(descriptor);
        return -1;
    }
    if (listen(descriptor, 4) != 0) {
        close(descriptor);
        return -1;
    }
    return descriptor;
}

// 从 UDP 套接字收一份查询，返回字节数；超时返回 0
size_t ReceiveUdpQuery(int descriptor, unsigned char* buffer, size_t bufferBytes, struct sockaddr_in& clientAddress)
{
    struct pollfd entry;
    entry.fd = descriptor;
    entry.events = POLLIN;
    entry.revents = 0;
    if (poll(&entry, 1, 3000) <= 0) {
        return 0;
    }
    socklen_t clientBytes = sizeof(clientAddress);
    const ssize_t count = recvfrom(descriptor, buffer, bufferBytes, 0, reinterpret_cast<struct sockaddr*>(&clientAddress), &clientBytes);
    if (count <= 0) {
        return 0;
    }
    return static_cast<size_t>(count);
}

// 从 TCP 连接读取指定字节数；失败返回 false
bool ReadExact(int descriptor, unsigned char* buffer, size_t bytes)
{
    size_t received = 0;
    while (received < bytes) {
        const ssize_t result = recv(descriptor, buffer + received, bytes - received, 0);
        if (result <= 0) {
            return false;
        }
        received += static_cast<size_t>(result);
    }
    return true;
}

// 读取 TCP 连接里的 2 字节长度加报文，返回报文长度；失败返回 0
size_t ReceiveTcpQuery(int connection, unsigned char* buffer, size_t bufferBytes)
{
    unsigned char lengthBytes[2];
    if (!ReadExact(connection, lengthBytes, sizeof(lengthBytes))) {
        return 0;
    }
    const size_t messageBytes = static_cast<size_t>((static_cast<size_t>(lengthBytes[0]) << 8) | lengthBytes[1]);
    if (messageBytes == 0 || messageBytes > bufferBytes) {
        return 0;
    }
    if (!ReadExact(connection, buffer, messageBytes)) {
        return 0;
    }
    return messageBytes;
}

// 子进程里运行 DNS 服务器
void RunServer(int udpDescriptor, int tcpDescriptor, int mode)
{
    unsigned char query[512];
    unsigned char answer[512];
    for (int index = 0; index < SERVER_QUERY_LIMIT; ++index) {
        struct sockaddr_in clientAddress;
        memset(&clientAddress, 0, sizeof(clientAddress));
        const size_t queryBytes = ReceiveUdpQuery(udpDescriptor, query, sizeof(query), clientAddress);
        if (queryBytes == 0) {
            return;
        }
        if (queryBytes < 12) {
            continue;
        }
        const uint16_t transactionId = static_cast<uint16_t>((static_cast<uint16_t>(query[0]) << 8) | query[1]);
        const socklen_t clientBytes = sizeof(clientAddress);
        if (mode == MODE_SILENT) {
            continue;
        }
        if (mode == MODE_ANSWER_SECOND) {
            // 第一次查询不回答，等第二次再回
            if (index == 0) {
                continue;
            }
            const size_t replyLength = BuildNormalAnswer(answer, sizeof(answer), transactionId);
            sendto(udpDescriptor, answer, replyLength, 0, reinterpret_cast<const struct sockaddr*>(&clientAddress), clientBytes);
            continue;
        }
        if (mode == MODE_WRONG_ID_FIRST) {
            const size_t wrongLength = BuildWrongIdAnswer(answer, sizeof(answer), transactionId);
            sendto(udpDescriptor, answer, wrongLength, 0, reinterpret_cast<const struct sockaddr*>(&clientAddress), clientBytes);
            const size_t rightLength = BuildNormalAnswer(answer, sizeof(answer), transactionId);
            sendto(udpDescriptor, answer, rightLength, 0, reinterpret_cast<const struct sockaddr*>(&clientAddress), clientBytes);
            continue;
        }
        // MODE_TRUNCATED：先发带 TC 位的 UDP 回答
        const size_t shortLength = BuildTruncatedAnswer(answer, sizeof(answer), transactionId);
        sendto(udpDescriptor, answer, shortLength, 0, reinterpret_cast<const struct sockaddr*>(&clientAddress), clientBytes);
        struct pollfd entry;
        entry.fd = tcpDescriptor;
        entry.events = POLLIN;
        entry.revents = 0;
        if (poll(&entry, 1, 3000) <= 0) {
            continue;
        }
        const int connection = accept(tcpDescriptor, nullptr, nullptr);
        if (connection < 0) {
            continue;
        }
        if (ReceiveTcpQuery(connection, query, sizeof(query)) > 0) {
            const size_t tcpLength = BuildTcpAnswer(answer, sizeof(answer), transactionId);
            unsigned char prefix[2];
            prefix[0] = static_cast<unsigned char>((tcpLength >> 8) & 0xFF);
            prefix[1] = static_cast<unsigned char>(tcpLength & 0xFF);
            send(connection, prefix, sizeof(prefix), MSG_NOSIGNAL);
            send(connection, answer, tcpLength, MSG_NOSIGNAL);
        }
        close(connection);
    }
}

// 一个测试用服务器：子进程与端口
struct TestDnsServer {
    int udpDescriptor;
    int tcpDescriptor;
    pid_t processId;
    unsigned short port;

    TestDnsServer()
        : udpDescriptor(-1)
        , tcpDescriptor(-1)
        , processId(-1)
        , port(0)
    {
    }
};

// 启动一个 DNS 服务器子进程
bool StartDnsServer(TestDnsServer& server, int mode)
{
    int udpDescriptor = -1;
    int tcpDescriptor = -1;
    for (int attempt = 0; attempt < MAX_BIND_ATTEMPTS; ++attempt) {
        server.port = 0;
        udpDescriptor = BindUdp(server.port);
        if (udpDescriptor < 0) {
            return false;
        }
        tcpDescriptor = BindTcp(server.port);
        if (tcpDescriptor >= 0) {
            break;
        }
        close(udpDescriptor);
        udpDescriptor = -1;
    }
    if (udpDescriptor < 0 || tcpDescriptor < 0) {
        return false;
    }
    const pid_t childPid = fork();
    if (childPid < 0) {
        close(udpDescriptor);
        close(tcpDescriptor);
        return false;
    }
    if (childPid == 0) {
        RunServer(udpDescriptor, tcpDescriptor, mode);
        _exit(0);
    }
    server.udpDescriptor = udpDescriptor;
    server.tcpDescriptor = tcpDescriptor;
    server.processId = childPid;
    return true;
}

// 结束服务器子进程：发 SIGKILL 并回收
void StopDnsServer(TestDnsServer& server)
{
    if (server.udpDescriptor >= 0) {
        close(server.udpDescriptor);
        server.udpDescriptor = -1;
    }
    if (server.tcpDescriptor >= 0) {
        close(server.tcpDescriptor);
        server.tcpDescriptor = -1;
    }
    if (server.processId > 0) {
        kill(server.processId, SIGKILL);
        int status = 0;
        while (waitpid(server.processId, &status, 0) < 0 && errno == EINTR) {
        }
        server.processId = -1;
    }
}
}

TEST_CASE(DnsClientBuildQueryBytes)
{
    unsigned char query[QUERY_BUFFER_BYTES];
    size_t length = 0;
    Status status = Platform::BuildDnsQuery(TEST_TRANSACTION_ID, View("example.com"), DnsRecordType::A, query, sizeof(query), length);
    CHECK(status.IsOk());
    CHECK_UINT(40, length);
    // 编号
    CHECK_UINT(0x12, query[0]);
    CHECK_UINT(0x34, query[1]);
    // 标志与问题数
    CHECK_UINT(0x01, query[2]);
    CHECK_UINT(0x00, query[3]);
    CHECK_UINT(0x00, query[4]);
    CHECK_UINT(0x01, query[5]);
    // 回答数、权威记录数、附加记录数
    CHECK_UINT(0x00, query[6]);
    CHECK_UINT(0x00, query[7]);
    CHECK_UINT(0x00, query[8]);
    CHECK_UINT(0x00, query[9]);
    CHECK_UINT(0x00, query[10]);
    CHECK_UINT(0x01, query[11]);
    // 标签
    CHECK_UINT(7, query[12]);
    CHECK_INT(0, memcmp(query + 13, "example", 7));
    CHECK_UINT(3, query[20]);
    CHECK_INT(0, memcmp(query + 21, "com", 3));
    CHECK_UINT(0, query[24]);
    // 类型 A、类别 IN
    CHECK_UINT(0x00, query[25]);
    CHECK_UINT(0x01, query[26]);
    CHECK_UINT(0x00, query[27]);
    CHECK_UINT(0x01, query[28]);
    // EDNS0 的 OPT 记录，最后 11 字节
    const unsigned char opt[] = {0x00, 0x00, 0x29, 0x04, 0xD0, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00};
    CHECK_INT(0, memcmp(query + 29, opt, sizeof(opt)));
}

TEST_CASE(DnsClientBuildQueryRejectsInvalidNames)
{
    unsigned char query[QUERY_BUFFER_BYTES];
    size_t length = 0;
    const char* const badNames[] = {"a..b", "", " "};
    for (size_t index = 0; index < sizeof(badNames) / sizeof(badNames[0]); ++index) {
        Status status = Platform::BuildDnsQuery(TEST_TRANSACTION_ID, View(badNames[index]), DnsRecordType::A, query, sizeof(query), length);
        CHECK(status.code == StatusCode::INVALID_ARGUMENT);
    }
    // 64 字节的标签
    char longLabel[128];
    memset(longLabel, 'a', 64);
    longLabel[64] = '\0';
    Status labelStatus = Platform::BuildDnsQuery(TEST_TRANSACTION_ID, View(longLabel), DnsRecordType::A, query, sizeof(query), length);
    CHECK(labelStatus.code == StatusCode::INVALID_ARGUMENT);
    // 名字里带空格
    Status spaceStatus = Platform::BuildDnsQuery(TEST_TRANSACTION_ID, View("exa mple.com"), DnsRecordType::A, query, sizeof(query), length);
    CHECK(spaceStatus.code == StatusCode::INVALID_ARGUMENT);
    // 合法名字
    CHECK(Platform::IsValidDomainName(View("example.com")));
    CHECK(Platform::IsValidDomainName(View("example.com.")));
    CHECK(!Platform::IsValidDomainName(View("")));
    CHECK(!Platform::IsValidDomainName(View("a..b")));
    // 结尾一个 '.' 合法，但单独的 '.' 和两个 '.' 不合法
    CHECK(Platform::IsValidDomainName(View("example.com.")));
    CHECK(!Platform::IsValidDomainName(View(".")));
    CHECK(!Platform::IsValidDomainName(View("example.com..")));
    // 带结尾 '.' 的查询编码与没有 '.' 时相同
    unsigned char firstQuery[QUERY_BUFFER_BYTES];
    unsigned char secondQuery[QUERY_BUFFER_BYTES];
    size_t firstLength = 0;
    size_t secondLength = 0;
    Status firstStatus = Platform::BuildDnsQuery(TEST_TRANSACTION_ID, View("example.com"), DnsRecordType::A, firstQuery, sizeof(firstQuery), firstLength);
    Status secondStatus = Platform::BuildDnsQuery(TEST_TRANSACTION_ID, View("example.com."), DnsRecordType::A, secondQuery, sizeof(secondQuery), secondLength);
    CHECK(firstStatus.IsOk());
    CHECK(secondStatus.IsOk());
    CHECK_UINT(firstLength, secondLength);
    CHECK_INT(0, memcmp(firstQuery, secondQuery, firstLength));
}

TEST_CASE(DnsClientParseCnameAndAddresses)
{
    unsigned char query[QUERY_BUFFER_BYTES];
    size_t queryLength = 0;
    Status buildStatus = Platform::BuildDnsQuery(TEST_TRANSACTION_ID, View("example.com"), DnsRecordType::A, query, sizeof(query), queryLength);
    CHECK(buildStatus.IsOk());
    unsigned char answerBuffer[512];
    const size_t answerLength = BuildNormalAnswer(answerBuffer, sizeof(answerBuffer), TEST_TRANSACTION_ID);
    Arena arena(DEFAULT_CHUNK_BYTES, DEFAULT_MAX_BYTES);
    DnsReply reply(arena);
    bool truncated = false;
    Status status = ParseAnswer(arena, query, queryLength, answerBuffer, answerLength, truncated, reply);
    CHECK(status.IsOk());
    CHECK(reply.hasReply);
    CHECK_INT(0, reply.responseCode);
    CHECK(!truncated);
    CHECK_UINT(3, reply.answers.Count());
    CHECK(reply.answers.At(0).type == DnsRecordType::CNAME);
    CHECK(reply.answers.At(0).value.Equals(View("example.com")));
    CHECK_UINT(300, reply.answers.At(0).timeToLive);
    CHECK(reply.answers.At(1).type == DnsRecordType::A);
    CHECK(reply.answers.At(1).value.Equals(View("192.0.2.1")));
    CHECK_UINT(60, reply.answers.At(1).timeToLive);
    CHECK(reply.answers.At(2).type == DnsRecordType::A);
    CHECK(reply.answers.At(2).value.Equals(View("198.51.100.7")));
    CHECK_UINT(120, reply.answers.At(2).timeToLive);
}

TEST_CASE(DnsClientParseNxdomain)
{
    unsigned char query[QUERY_BUFFER_BYTES];
    size_t queryLength = 0;
    Status buildStatus = Platform::BuildDnsQuery(TEST_TRANSACTION_ID, View("example.com"), DnsRecordType::A, query, sizeof(query), queryLength);
    CHECK(buildStatus.IsOk());
    unsigned char answerBuffer[512];
    const size_t answerLength = BuildNxdomainAnswer(answerBuffer, sizeof(answerBuffer), TEST_TRANSACTION_ID);
    Arena arena(DEFAULT_CHUNK_BYTES, DEFAULT_MAX_BYTES);
    DnsReply reply(arena);
    bool truncated = false;
    Status status = ParseAnswer(arena, query, queryLength, answerBuffer, answerLength, truncated, reply);
    CHECK(status.IsOk());
    CHECK(reply.hasReply);
    CHECK_INT(3, reply.responseCode);
    CHECK_UINT(0, reply.answers.Count());
    CHECK(!truncated);
}

TEST_CASE(DnsClientParseWrongTransactionId)
{
    unsigned char query[QUERY_BUFFER_BYTES];
    size_t queryLength = 0;
    Status buildStatus = Platform::BuildDnsQuery(TEST_TRANSACTION_ID, View("example.com"), DnsRecordType::A, query, sizeof(query), queryLength);
    CHECK(buildStatus.IsOk());
    unsigned char answerBuffer[512];
    const size_t answerLength = BuildWrongIdAnswer(answerBuffer, sizeof(answerBuffer), TEST_TRANSACTION_ID);
    Arena arena(DEFAULT_CHUNK_BYTES, DEFAULT_MAX_BYTES);
    DnsReply reply(arena);
    bool truncated = false;
    Status status = ParseAnswer(arena, query, queryLength, answerBuffer, answerLength, truncated, reply);
    CHECK(status.code == StatusCode::INVALID_ARGUMENT);
    CHECK_TEXT("unexpected reply", status.message);
}

TEST_CASE(DnsClientParseRejectsSelfPointer)
{
    unsigned char query[QUERY_BUFFER_BYTES];
    size_t queryLength = 0;
    Status buildStatus = Platform::BuildDnsQuery(TEST_TRANSACTION_ID, View("example.com"), DnsRecordType::A, query, sizeof(query), queryLength);
    CHECK(buildStatus.IsOk());
    unsigned char answerBuffer[512];
    const size_t answerLength = BuildSelfPointerAnswer(answerBuffer, sizeof(answerBuffer), TEST_TRANSACTION_ID);
    Arena arena(DEFAULT_CHUNK_BYTES, DEFAULT_MAX_BYTES);
    DnsReply reply(arena);
    bool truncated = false;
    Status status = ParseAnswer(arena, query, queryLength, answerBuffer, answerLength, truncated, reply);
    CHECK(status.code == StatusCode::INVALID_ARGUMENT);
}

TEST_CASE(DnsClientParseOverlongRdata)
{
    unsigned char query[QUERY_BUFFER_BYTES];
    size_t queryLength = 0;
    Status buildStatus = Platform::BuildDnsQuery(TEST_TRANSACTION_ID, View("example.com"), DnsRecordType::A, query, sizeof(query), queryLength);
    CHECK(buildStatus.IsOk());
    unsigned char answerBuffer[512];
    const size_t answerLength = BuildOverlongAnswer(answerBuffer, sizeof(answerBuffer), TEST_TRANSACTION_ID);
    Arena arena(DEFAULT_CHUNK_BYTES, DEFAULT_MAX_BYTES);
    DnsReply reply(arena);
    bool truncated = false;
    // 数据长度超出内容时记录损坏，但头部信息仍然有效
    Status status = ParseAnswer(arena, query, queryLength, answerBuffer, answerLength, truncated, reply);
    CHECK(status.IsOk());
    CHECK(reply.hasReply);
    CHECK_UINT(0, reply.answers.Count());
}

TEST_CASE(DnsClientParseMutatedReplies)
{
    unsigned char query[QUERY_BUFFER_BYTES];
    size_t queryLength = 0;
    Status buildStatus = Platform::BuildDnsQuery(TEST_TRANSACTION_ID, View("example.com"), DnsRecordType::A, query, sizeof(query), queryLength);
    CHECK(buildStatus.IsOk());
    unsigned char answerBuffer[512];
    const size_t answerLength = BuildNormalAnswer(answerBuffer, sizeof(answerBuffer), TEST_TRANSACTION_ID);
    // 对正常回答的每个字节改成 0xFF 再解析，不能崩溃
    for (size_t position = 0; position < answerLength; ++position) {
        unsigned char mutated[512];
        memcpy(mutated, answerBuffer, answerLength);
        mutated[position] = 0xFF;
        Arena arena(DEFAULT_CHUNK_BYTES, DEFAULT_MAX_BYTES);
        DnsReply reply(arena);
        bool truncated = false;
        (void)ParseAnswer(arena, query, queryLength, mutated, answerLength, truncated, reply);
    }
    // 从 0 到完整长度的每一种截断都不能出错
    for (size_t length = 0; length <= answerLength; ++length) {
        Arena arena(DEFAULT_CHUNK_BYTES, DEFAULT_MAX_BYTES);
        DnsReply reply(arena);
        bool truncated = false;
        (void)ParseAnswer(arena, query, queryLength, answerBuffer, length, truncated, reply);
    }
}

TEST_CASE(DnsClientQueryWrongIdThenRight)
{
    TestDnsServer server;
    if (!StartDnsServer(server, MODE_WRONG_ID_FIRST)) {
        CHECK(false);
        return;
    }
    Arena arena(DEFAULT_CHUNK_BYTES, DEFAULT_MAX_BYTES);
    DnsReply reply(arena);
    const int64_t deadlineMs = System::MonotonicMs() + NORMAL_TIMEOUT_MS;
    Status status = Platform::QueryDns(arena, View("127.0.0.1"), server.port, View("example.com"), DnsRecordType::A, deadlineMs, reply);
    CHECK(status.IsOk());
    CHECK(reply.hasReply);
    CHECK_INT(0, reply.responseCode);
    CHECK_UINT(3, reply.answers.Count());
    CHECK(HasAddress(reply, "192.0.2.1"));
    CHECK(!reply.usedTcp);
    StopDnsServer(server);
}

TEST_CASE(DnsClientQueryTruncatedUsesTcp)
{
    TestDnsServer server;
    if (!StartDnsServer(server, MODE_TRUNCATED)) {
        CHECK(false);
        return;
    }
    Arena arena(DEFAULT_CHUNK_BYTES, DEFAULT_MAX_BYTES);
    DnsReply reply(arena);
    const int64_t deadlineMs = System::MonotonicMs() + NORMAL_TIMEOUT_MS;
    Status status = Platform::QueryDns(arena, View("127.0.0.1"), server.port, View("example.com"), DnsRecordType::A, deadlineMs, reply);
    CHECK(status.IsOk());
    CHECK(reply.hasReply);
    CHECK(reply.usedTcp);
    CHECK_UINT(2, reply.answers.Count());
    CHECK(HasAddress(reply, "192.0.2.10"));
    CHECK(HasAddress(reply, "192.0.2.11"));
    StopDnsServer(server);
}

TEST_CASE(DnsClientQueryTimeout)
{
    TestDnsServer server;
    if (!StartDnsServer(server, MODE_SILENT)) {
        CHECK(false);
        return;
    }
    Arena arena(DEFAULT_CHUNK_BYTES, DEFAULT_MAX_BYTES);
    DnsReply reply(arena);
    const int64_t deadlineMs = System::MonotonicMs() + NO_REPLY_TIMEOUT_MS;
    Status status = Platform::QueryDns(arena, View("127.0.0.1"), server.port, View("example.com"), DnsRecordType::A, deadlineMs, reply);
    CHECK(status.IsOk());
    CHECK(!reply.hasReply);
    StopDnsServer(server);
}

TEST_CASE(DnsClientQueryResendsAfterFirstQuery)
{
    TestDnsServer server;
    if (!StartDnsServer(server, MODE_ANSWER_SECOND)) {
        CHECK(false);
        return;
    }
    Arena arena(DEFAULT_CHUNK_BYTES, DEFAULT_MAX_BYTES);
    DnsReply reply(arena);
    const int64_t deadlineMs = System::MonotonicMs() + 1000;
    Status status = Platform::QueryDns(arena, View("127.0.0.1"), server.port, View("example.com"), DnsRecordType::A, deadlineMs, reply);
    CHECK(status.IsOk());
    CHECK(reply.hasReply);
    CHECK_UINT(3, reply.answers.Count());
    StopDnsServer(server);
}

TEST_CASE(DnsClientQueryNoListener)
{
    // 绑定一个 UDP 端口后立刻关闭，保证这个端口上没有监听
    unsigned short port = 0;
    const int probe = BindUdp(port);
    CHECK(probe >= 0);
    if (probe >= 0) {
        close(probe);
    }
    Arena arena(DEFAULT_CHUNK_BYTES, DEFAULT_MAX_BYTES);
    DnsReply reply(arena);
    const int64_t deadlineMs = System::MonotonicMs() + NO_REPLY_TIMEOUT_MS;
    Status status = Platform::QueryDns(arena, View("127.0.0.1"), port, View("example.com"), DnsRecordType::A, deadlineMs, reply);
    CHECK(status.code == StatusCode::UNAVAILABLE || (status.IsOk() && !reply.hasReply));
}

TEST_CASE(DnsClientQueryInvalidAddress)
{
    Arena arena(DEFAULT_CHUNK_BYTES, DEFAULT_MAX_BYTES);
    DnsReply reply(arena);
    const int64_t deadlineMs = System::MonotonicMs() + NO_REPLY_TIMEOUT_MS;
    Status status = Platform::QueryDns(arena, View("abc"), 53, View("example.com"), DnsRecordType::A, deadlineMs, reply);
    CHECK(status.code == StatusCode::INVALID_ARGUMENT);
    CHECK_TEXT("invalid server address", status.message);
}
