// DNS 查询客户端实现：编码查询报文，解析回答报文，并用 UDP 与 TCP 与服务器通信。
// SPDX-License-Identifier: GPL-3.0-only

#include "Platform/DnsClient.h"

#include "Base/ByteOrder.h"
#include "Base/Random.h"
#include "System/Clock.h"

#include <arpa/inet.h>
#include <errno.h>
#include <net/if.h>
#include <netinet/in.h>
#include <poll.h>
#include <stdint.h>
#include <string.h>
#include <sys/socket.h>
#include <unistd.h>

namespace Platform {

namespace {
// DNS 报文头部长度
const size_t HEADER_BYTES = 12;
// 问题里类型与类别各占的字节数
const size_t QUESTION_TAIL_BYTES = 4;
// 编码后的域名最长字节数
const size_t MAX_DOMAIN_BYTES = 253;
// 单个标签的最长字节数
const size_t MAX_LABEL_BYTES = 63;
// 一个 IPv6 地址的字节数
const size_t IPV6_ADDRESS_BYTES = 16;
// 解码后的名字缓冲最多容纳的字节数
const size_t MAX_TEXT_BYTES = 255;
// 压缩指针最多跟随的次数
const int MAX_POINTER_FOLLOW = 32;
// 回答记录最多解析的条数
const size_t MAX_ANSWER_COUNT = 64;

// DNS 报文头里的字段位置
const size_t FLAG_OFFSET = 2;
const size_t QUESTION_COUNT_OFFSET = 4;
const size_t ANSWER_COUNT_OFFSET = 6;
const size_t ADDITIONAL_COUNT_OFFSET = 10;
// 标准查询、递归期望
const uint16_t QUERY_FLAG_RECURSION = 0x0100;
// 回答被截断的标志与掩码
const uint16_t FLAG_TRUNCATED = 0x0200;
// 权威回答的标志与掩码
const uint16_t FLAG_AUTHORITATIVE = 0x0400;
// 低 4 位是响应码
const uint16_t FLAG_RCODE_MASK = 0x000F;
// 回答报文里 QR 位的掩码
const uint16_t FLAG_QUERY_RESPONSE = 0x8000;

// 资源记录的类型与类别
const uint16_t TYPE_OPT = 41;
const uint16_t TYPE_A = 1;
const uint16_t TYPE_CNAME = 5;
const uint16_t TYPE_AAAA = 28;
const uint16_t CLASS_IN = 1;

// EDNS0 记录里声明的 UDP 负载大小与数据长度
const uint16_t EDNS_UDP_SIZE = 1232;
const uint16_t EDNS_DATA_LENGTH = 0;
// EDNS0 的 OPT 记录的总字节数
const size_t EDNS_RECORD_BYTES = 11;

// 域名允许的字符
const char DOT_CHAR = '.';
const char HYPHEN_CHAR = '-';
const char UNDERSCORE_CHAR = '_';

// 服务器地址缓冲长度
const size_t ADDRESS_BUFFER_BYTES = 64;

// UDP 接收缓冲长度与 TCP 报文长度上限
const size_t UDP_RECEIVE_BYTES = 4096;
const size_t TCP_MAX_MESSAGE_BYTES = 65535;
// TCP 接收用内存池的块大小与总量上限
const size_t TCP_ARENA_CHUNK_BYTES = 4096;
const size_t TCP_ARENA_MAX_BYTES = 131072;

// 套接字使用的协议编号
const int PROTOCOL_NUMBER = 0;

// 失败时使用的英文文本
const char* const INVALID_DOMAIN_MESSAGE = "invalid domain name";
const char* const QUERY_BUFFER_TOO_SMALL_MESSAGE = "query buffer too small";
const char* const UNEXPECTED_REPLY_MESSAGE = "unexpected reply";
const char* const INVALID_SERVER_ADDRESS_MESSAGE = "invalid server address";
const char* const SERVER_REFUSED_MESSAGE = "the server refused the query";
const char* const CANNOT_REACH_SERVER_MESSAGE = "cannot reach the server";
const char* const OUT_OF_MEMORY_MESSAGE = "out of request memory";

// 空视图
Base::TextView EmptyView()
{
    Base::TextView view;
    view.data = nullptr;
    view.length = 0;
    return view;
}

// 按字节写出大端 16 位整数，不依赖本机字节序
void StoreBe16(unsigned char* output, uint16_t value)
{
    output[0] = static_cast<unsigned char>((value >> 8) & 0xFF);
    output[1] = static_cast<unsigned char>(value & 0xFF);
}

// 域名允许的字符：字母、数字、'-'、'_'
bool IsDomainChar(char value)
{
    return (value >= 'a' && value <= 'z') || (value >= 'A' && value <= 'Z') || (value >= '0' && value <= '9') ||
        value == HYPHEN_CHAR || value == UNDERSCORE_CHAR;
}

// 域名是否合法：总长 1 到 253，每段 1 到 63 个允许的字符，结尾可以有一个 '.'
bool ValidDomainLabels(Base::TextView name)
{
    if (name.length == 0 || name.data == nullptr) {
        return false;
    }
    // 先去掉结尾的一个 '.'，剩下的长度为 1 到 253
    size_t checkLength = name.length;
    if (name.data[checkLength - 1] == DOT_CHAR) {
        --checkLength;
    }
    if (checkLength == 0 || checkLength > MAX_DOMAIN_BYTES) {
        return false;
    }
    size_t labelBytes = 0;
    size_t index = 0;
    while (index < checkLength) {
        const char current = name.data[index];
        if (current == DOT_CHAR) {
            if (labelBytes == 0 || labelBytes > MAX_LABEL_BYTES) {
                return false;
            }
            labelBytes = 0;
        } else if (IsDomainChar(current)) {
            ++labelBytes;
            if (labelBytes > MAX_LABEL_BYTES) {
                return false;
            }
        } else {
            return false;
        }
        ++index;
    }
    // 结尾不能为空的一段
    return labelBytes > 0;
}

// 把域名编码成标签序列，返回写入的字节数；写不下时返回 false
bool EncodeDomain(Base::TextView name, unsigned char* output, size_t outputBytes, size_t& written)
{
    written = 0;
    size_t labelStart = 0;
    while (labelStart < name.length) {
        size_t labelEnd = labelStart;
        while (labelEnd < name.length && name.data[labelEnd] != DOT_CHAR) {
            ++labelEnd;
        }
        const size_t labelBytes = labelEnd - labelStart;
        if (labelBytes == 0 || labelBytes > MAX_LABEL_BYTES) {
            return false;
        }
        if (written >= outputBytes || outputBytes - written < labelBytes + 1) {
            return false;
        }
        output[written] = static_cast<unsigned char>(labelBytes);
        ++written;
        memcpy(output + written, name.data + labelStart, labelBytes);
        written += labelBytes;
        // 结尾的点不编码
        labelStart = labelEnd + 1;
    }
    if (written >= outputBytes) {
        return false;
    }
    output[written] = 0;
    ++written;
    return true;
}

// 由缓冲与长度构造视图
Base::TextView MakeTextView(const char* buffer, size_t length)
{
    Base::TextView view;
    view.data = buffer;
    view.length = length;
    return view;
}

// 一个数据包里读取出来的字段：名字后的类型、类别、TTL 与数据
struct RecordTail {
    uint16_t type;
    uint16_t recordClass;
    uint32_t timeToLive;
    size_t dataOffset;
    size_t dataLength;
};

// 取大端 16 位，越界时返回 false
bool ReadBe16(const unsigned char* data, size_t length, size_t& position, uint16_t& value)
{
    if (position > length || length - position < 2) {
        return false;
    }
    value = Base::LoadBe16(data + position);
    position += 2;
    return true;
}

// 取大端 32 位，越界时返回 false
bool ReadBe32(const unsigned char* data, size_t length, size_t& position, uint32_t& value)
{
    if (position > length || length - position < 4) {
        return false;
    }
    value = Base::LoadBe32(data + position);
    position += 4;
    return true;
}

// 把解码出来的字节变成点分文本里的字符：可打印 ASCII 且不是 '.' 或 '\\' 时原样保留，否则写成 '?'
char PrintableNameChar(uint8_t value)
{
    if (value < 0x21 || value > 0x7E || value == static_cast<uint8_t>(DOT_CHAR) || value == static_cast<uint8_t>('\\')) {
        return '?';
    }
    return static_cast<char>(value);
}

// 把一段标签追加到名字缓冲；放不下时返回 false
bool AppendLabel(const unsigned char* label, size_t labelBytes, char* output, size_t& outputLength)
{
    if (outputLength > 0) {
        if (outputLength >= MAX_TEXT_BYTES - 1) {
            return false;
        }
        output[outputLength] = DOT_CHAR;
        ++outputLength;
    }
    for (size_t index = 0; index < labelBytes; ++index) {
        if (outputLength >= MAX_TEXT_BYTES - 1) {
            return false;
        }
        output[outputLength] = PrintableNameChar(label[index]);
        ++outputLength;
    }
    return true;
}

// 解码一个名字，写入以 0 结尾的点分文本，结束位置写到 endOffset；任何越界返回 false
bool DecodeName(const unsigned char* data, size_t length, size_t startOffset, char* output, size_t& outputLength, size_t& endOffset)
{
    outputLength = 0;
    size_t position = startOffset;
    bool jumped = false;
    int followCount = 0;
    for (;;) {
        if (position >= length) {
            return false;
        }
        const uint8_t label = data[position];
        if (label == 0) {
            if (!jumped) {
                endOffset = position + 1;
            }
            break;
        }
        if ((label & 0xC0) == 0xC0) {
            // 压缩指针必须指向比当前位置更小的偏移，最多跟随 MAX_POINTER_FOLLOW 次
            if (length - position < 2) {
                return false;
            }
            const size_t pointer = (static_cast<size_t>(label & 0x3F) << 8) | static_cast<size_t>(data[position + 1]);
            if (pointer >= position) {
                return false;
            }
            if (followCount >= MAX_POINTER_FOLLOW) {
                return false;
            }
            ++followCount;
            if (!jumped) {
                endOffset = position + 2;
                jumped = true;
            }
            position = pointer;
            continue;
        }
        if ((label & 0xC0) != 0) {
            // 0x40 与 0x80 是保留的标签类型
            return false;
        }
        const size_t labelBytes = static_cast<size_t>(label);
        const size_t labelOffset = position + 1;
        if (labelOffset > length || length - labelOffset < labelBytes) {
            return false;
        }
        if (!AppendLabel(data + labelOffset, labelBytes, output, outputLength)) {
            return false;
        }
        position = labelOffset + labelBytes;
    }
    if (outputLength >= MAX_TEXT_BYTES) {
        return false;
    }
    output[outputLength] = '\0';
    return true;
}

// 把文本复制到 Arena，结果以 0 结尾；失败返回 false
bool CopyToArena(Base::Arena& arena, Base::TextView text, Base::TextView& copy)
{
    if (text.length == SIZE_MAX) {
        return false;
    }
    char* block = static_cast<char*>(arena.Allocate(text.length + 1, 1));
    if (block == nullptr) {
        return false;
    }
    if (text.length > 0) {
        memcpy(block, text.data, text.length);
    }
    block[text.length] = '\0';
    copy.data = block;
    copy.length = text.length;
    return true;
}

// 解析名字后面的记录字段；越界返回 false
bool ReadRecordTail(const unsigned char* data, size_t length, size_t& position, RecordTail& tail)
{
    uint16_t type = 0;
    uint16_t recordClass = 0;
    uint32_t timeToLive = 0;
    uint16_t dataLength = 0;
    if (!ReadBe16(data, length, position, type) || !ReadBe16(data, length, position, recordClass) ||
        !ReadBe32(data, length, position, timeToLive) || !ReadBe16(data, length, position, dataLength)) {
        return false;
    }
    if (position > length || static_cast<size_t>(dataLength) > length - position) {
        return false;
    }
    tail.type = type;
    tail.recordClass = recordClass;
    tail.timeToLive = timeToLive;
    tail.dataOffset = position;
    tail.dataLength = static_cast<size_t>(dataLength);
    position += tail.dataLength;
    return true;
}

// 在当前时刻基础上加上毫秒数，结果不超过 deadline；加法溢出不提前时返回 deadline
int64_t LimitedDeadline(int64_t now, int64_t extraMs, int64_t deadline)
{
    if (extraMs <= 0) {
        return deadline;
    }
    if (now > INT64_MAX - extraMs) {
        return deadline;
    }
    const int64_t limit = now + extraMs;
    return limit < deadline ? limit : deadline;
}

// 等待 poll 事件：可等待时返回 1，超时返回 0，出错返回 -1
int PollUntil(int descriptor, short events, int64_t deadlineMs)
{
    for (;;) {
        const int64_t now = System::MonotonicMs();
        if (now >= deadlineMs) {
            return 0;
        }
        int64_t remaining = deadlineMs - now;
        if (remaining > INT32_MAX) {
            remaining = INT32_MAX;
        }
        struct pollfd entry;
        entry.fd = descriptor;
        entry.events = events;
        entry.revents = 0;
        const int result = poll(&entry, 1, static_cast<int>(remaining));
        if (result < 0) {
            if (errno == EINTR) {
                continue;
            }
            return -1;
        }
        if (result > 0) {
            return 1;
        }
        // 超时后回到循环顶部检查期限
    }
}

// 发送报文；失败时返回 false 并把 errno 留给调用者
bool SendAll(int descriptor, const unsigned char* data, size_t length, int flags, short events, int64_t deadlineMs)
{
    size_t sent = 0;
    while (sent < length) {
        const ssize_t result = send(descriptor, data + sent, length - sent, flags);
        if (result > 0) {
            sent += static_cast<size_t>(result);
            continue;
        }
        if (result < 0 && errno == EINTR) {
            continue;
        }
        if (result < 0 && (errno == EAGAIN || errno == EWOULDBLOCK)) {
            // 非阻塞发送暂时写不进去，等描述符可写
            if (PollUntil(descriptor, events, deadlineMs) <= 0) {
                return false;
            }
            continue;
        }
        return false;
    }
    return true;
}

// 把地址文本填进局部缓冲并按 IPv4 或 IPv6 解析；失败返回 false
bool ParseServerAddress(Base::TextView serverAddress, uint16_t port, struct sockaddr_in& address4, struct sockaddr_in6& address6, bool& isIpv4)
{
    if (serverAddress.length == 0 || serverAddress.length >= ADDRESS_BUFFER_BYTES || serverAddress.data == nullptr) {
        return false;
    }
    char buffer[ADDRESS_BUFFER_BYTES];
    memcpy(buffer, serverAddress.data, serverAddress.length);
    buffer[serverAddress.length] = '\0';
    memset(&address4, 0, sizeof(address4));
    memset(&address6, 0, sizeof(address6));
    address4.sin_family = AF_INET;
    address4.sin_port = htons(port);
    if (inet_pton(AF_INET, buffer, &address4.sin_addr) == 1) {
        isIpv4 = true;
        return true;
    }
    // IPv6 可以带 "%接口名"
    size_t copyLength = serverAddress.length;
    for (size_t index = 0; index < serverAddress.length; ++index) {
        if (buffer[index] == '%') {
            copyLength = index;
            break;
        }
    }
    char addressPart[ADDRESS_BUFFER_BYTES];
    memcpy(addressPart, buffer, copyLength);
    addressPart[copyLength] = '\0';
    if (copyLength == 0) {
        return false;
    }
    address6.sin6_family = AF_INET6;
    address6.sin6_port = htons(port);
    if (inet_pton(AF_INET6, addressPart, &address6.sin6_addr) != 1) {
        return false;
    }
    if (copyLength < serverAddress.length) {
        const unsigned int scope = if_nametoindex(buffer + copyLength + 1);
        if (scope == 0) {
            return false;
        }
        address6.sin6_scope_id = static_cast<uint32_t>(scope);
    }
    isIpv4 = false;
    return true;
}

// 创建一个与服务器连接的 UDP 套接字并发送查询；成功时把套接字写入 descriptor
bool SendUdpQuery(const struct sockaddr* serverAddress, socklen_t addressBytes, const unsigned char* query, size_t queryLength, int64_t deadlineMs, int& descriptor)
{
    const int socketDescriptor = socket(serverAddress->sa_family, SOCK_DGRAM | SOCK_CLOEXEC | SOCK_NONBLOCK, PROTOCOL_NUMBER);
    if (socketDescriptor < 0) {
        return false;
    }
    if (connect(socketDescriptor, serverAddress, addressBytes) != 0) {
        close(socketDescriptor);
        return false;
    }
    if (!SendAll(socketDescriptor, query, queryLength, MSG_NOSIGNAL, POLLOUT, deadlineMs)) {
        close(socketDescriptor);
        return false;
    }
    descriptor = socketDescriptor;
    return true;
}

// 非阻塞 TCP 连接并发送带 2 字节长度的查询；成功返回套接字，失败返回 -1
int ConnectTcp(const struct sockaddr* serverAddress, socklen_t addressBytes, const unsigned char* query, size_t queryLength, int64_t deadlineMs)
{
    if (queryLength > TCP_MAX_MESSAGE_BYTES) {
        return -1;
    }
    const int socketDescriptor = socket(serverAddress->sa_family, SOCK_STREAM | SOCK_CLOEXEC | SOCK_NONBLOCK, PROTOCOL_NUMBER);
    if (socketDescriptor < 0) {
        return -1;
    }
    if (connect(socketDescriptor, serverAddress, addressBytes) != 0) {
        if (errno != EINPROGRESS) {
            close(socketDescriptor);
            return -1;
        }
        if (PollUntil(socketDescriptor, POLLOUT, deadlineMs) <= 0) {
            close(socketDescriptor);
            return -1;
        }
        int socketError = 0;
        socklen_t errorBytes = sizeof(socketError);
        if (getsockopt(socketDescriptor, SOL_SOCKET, SO_ERROR, &socketError, &errorBytes) != 0 || socketError != 0) {
            close(socketDescriptor);
            return -1;
        }
    }
    unsigned char header[2];
    StoreBe16(header, static_cast<uint16_t>(queryLength));
    if (!SendAll(socketDescriptor, header, sizeof(header), MSG_NOSIGNAL, POLLOUT, deadlineMs) ||
        !SendAll(socketDescriptor, query, queryLength, MSG_NOSIGNAL, POLLOUT, deadlineMs)) {
        close(socketDescriptor);
        return -1;
    }
    return socketDescriptor;
}

// 从 TCP 连接读取指定的字节数；失败返回 false
bool ReceiveAll(int descriptor, unsigned char* buffer, size_t bytes, int64_t deadlineMs)
{
    size_t received = 0;
    while (received < bytes) {
        const ssize_t result = recv(descriptor, buffer + received, bytes - received, 0);
        if (result > 0) {
            received += static_cast<size_t>(result);
            continue;
        }
        if (result < 0 && errno == EINTR) {
            continue;
        }
        if (result < 0 && (errno == EAGAIN || errno == EWOULDBLOCK)) {
            // 数据还没到，等描述符可读
            if (PollUntil(descriptor, POLLIN, deadlineMs) <= 0) {
                return false;
            }
            continue;
        }
        // 对方关闭连接或出错
        return false;
    }
    return true;
}

// 接收一个 TCP 回答；成功时 data 指向 tcpBuffer，长度写入 length
bool ReceiveTcpReply(int descriptor, int64_t deadlineMs, unsigned char* tcpBuffer, const unsigned char*& data, size_t& length)
{
    unsigned char lengthBytes[2];
    if (!ReceiveAll(descriptor, lengthBytes, sizeof(lengthBytes), deadlineMs)) {
        return false;
    }
    const size_t messageBytes = Base::LoadBe16(lengthBytes);
    if (messageBytes == 0) {
        return false;
    }
    if (!ReceiveAll(descriptor, tcpBuffer, messageBytes, deadlineMs)) {
        return false;
    }
    data = tcpBuffer;
    length = messageBytes;
    return true;
}

// 用 UDP 等待回答：成功时把回答复制到 reply 并返回 true；网络错误时返回 false 并写入 failure
bool ReceiveUdpReply(int descriptor, const unsigned char* query, size_t queryLength, int64_t startTime, int64_t deadlineMs, Base::Arena& arena, Base::Status& failure, bool& hasFailure, bool& truncated, DnsReply& reply)
{
    hasFailure = false;
    const int64_t resendTime = LimitedDeadline(startTime, (deadlineMs - startTime) / 2, deadlineMs);
    bool resent = false;
    unsigned char buffer[UDP_RECEIVE_BYTES];
    for (;;) {
        const int64_t waitUntil = resent ? deadlineMs : resendTime;
        const int pollResult = PollUntil(descriptor, POLLIN, waitUntil);
        if (pollResult < 0) {
            failure = Base::Status::Fail(Base::StatusCode::UNAVAILABLE, CANNOT_REACH_SERVER_MESSAGE);
            hasFailure = true;
            return false;
        }
        if (pollResult == 0) {
            // 剩余时间过半还没有收到时重发一次；已经重发或期限已到则结束
            if (!resent && System::MonotonicMs() < deadlineMs) {
                resent = true;
                // 重发失败只影响这一份，继续等到期限为止
                (void)SendAll(descriptor, query, queryLength, MSG_NOSIGNAL, POLLOUT, deadlineMs);
                continue;
            }
            return false;
        }
        const ssize_t count = recv(descriptor, buffer, sizeof(buffer), 0);
        if (count < 0) {
            if (errno == EINTR || errno == EAGAIN || errno == EWOULDBLOCK) {
                continue;
            }
            if (errno == ECONNREFUSED) {
                failure = Base::Status::Fail(Base::StatusCode::UNAVAILABLE, SERVER_REFUSED_MESSAGE);
            } else {
                failure = Base::Status::Fail(Base::StatusCode::UNAVAILABLE, CANNOT_REACH_SERVER_MESSAGE);
            }
            hasFailure = true;
            return false;
        }
        if (count == 0) {
            continue;
        }
        DnsReply candidate(arena);
        Base::Status parseStatus = ParseDnsReply(arena, query, queryLength, buffer, static_cast<size_t>(count), truncated, candidate);
        if (parseStatus.code == Base::StatusCode::INVALID_ARGUMENT) {
            // 不匹配的回答或损坏的报文，忽略这一份继续等待
            continue;
        }
        if (!parseStatus.IsOk()) {
            failure = parseStatus;
            hasFailure = true;
            return false;
        }
        reply = candidate;
        return true;
    }
}

// 把一条回答复制到给定内存池
Base::Status CopyAnswer(Base::Arena& arena, const DnsAnswer& answer, DnsAnswer& stored)
{
    stored = answer;
    if (!CopyToArena(arena, answer.value, stored.value)) {
        return Base::Status::Fail(Base::StatusCode::UNAVAILABLE, OUT_OF_MEMORY_MESSAGE);
    }
    return Base::Status::Ok();
}

// 把记录的内容转成文本并复制到调用者的内存池：A 和 AAAA 用 inet_ntop，CNAME 解码名字；
// 记录内容损坏时返回 INVALID_ARGUMENT，不返回的记录把 supported 置为 false
Base::Status ConvertRecordValue(Base::Arena& arena, const unsigned char* data, size_t length, const RecordTail& tail, bool& supported, Base::TextView& value)
{
    supported = true;
    value = EmptyView();
    char text[64];
    if (tail.type == TYPE_A && tail.dataLength == 4) {
        if (inet_ntop(AF_INET, data + tail.dataOffset, text, sizeof(text)) == nullptr) {
            return Base::Status::Fail(Base::StatusCode::INVALID_ARGUMENT, UNEXPECTED_REPLY_MESSAGE);
        }
        if (!CopyToArena(arena, MakeTextView(text, strlen(text)), value)) {
            return Base::Status::Fail(Base::StatusCode::UNAVAILABLE, OUT_OF_MEMORY_MESSAGE);
        }
        return Base::Status::Ok();
    }
    if (tail.type == TYPE_AAAA && tail.dataLength == IPV6_ADDRESS_BYTES) {
        if (inet_ntop(AF_INET6, data + tail.dataOffset, text, sizeof(text)) == nullptr) {
            return Base::Status::Fail(Base::StatusCode::INVALID_ARGUMENT, UNEXPECTED_REPLY_MESSAGE);
        }
        if (!CopyToArena(arena, MakeTextView(text, strlen(text)), value)) {
            return Base::Status::Fail(Base::StatusCode::UNAVAILABLE, OUT_OF_MEMORY_MESSAGE);
        }
        return Base::Status::Ok();
    }
    if (tail.type == TYPE_CNAME) {
        char nameBuffer[MAX_TEXT_BYTES];
        size_t decodedLength = 0;
        size_t decodedEnd = 0;
        if (!DecodeName(data, length, tail.dataOffset, nameBuffer, decodedLength, decodedEnd)) {
            return Base::Status::Fail(Base::StatusCode::INVALID_ARGUMENT, UNEXPECTED_REPLY_MESSAGE);
        }
        if (!CopyToArena(arena, MakeTextView(nameBuffer, decodedLength), value)) {
            return Base::Status::Fail(Base::StatusCode::UNAVAILABLE, OUT_OF_MEMORY_MESSAGE);
        }
        return Base::Status::Ok();
    }
    // 其他类型，或 A、AAAA 的长度不对的记录不返回
    supported = false;
    return Base::Status::Ok();
}

// 把 source 的回答逐条复制到 target 所在的另一个内存池
Base::Status CopyReplyAnswers(Base::Arena& arena, DnsReply& source, DnsReply& target)
{
    for (size_t index = 0; index < source.answers.Count(); ++index) {
        DnsAnswer stored;
        Base::Status copyStatus = CopyAnswer(arena, source.answers.At(index), stored);
        if (!copyStatus.IsOk()) {
            return copyStatus;
        }
        Base::Status pushStatus = target.answers.Push(stored);
        if (!pushStatus.IsOk()) {
            return pushStatus;
        }
    }
    target.hasReply = source.hasReply;
    target.responseCode = source.responseCode;
    target.isAuthoritative = source.isAuthoritative;
    target.usedTcp = source.usedTcp;
    target.elapsedMs = source.elapsedMs;
    return Base::Status::Ok();
}

// 解析回答报文的实现
Base::Status ParseReplyData(Base::Arena& arena, const unsigned char* query, size_t queryLength, const unsigned char* data, size_t length, bool& truncated, DnsReply& reply);

// 用 TCP 重发查询：成功时把 reply 换成 TCP 的回答并设 usedTcp，失败时保留 UDP 的部分回答
void QueryTcp(const struct sockaddr* serverAddress, socklen_t addressBytes, const unsigned char* query, size_t queryLength, int64_t startTime, int64_t deadlineMs, Base::Arena& arena, DnsReply& reply)
{
    const int tcpDescriptor = ConnectTcp(serverAddress, addressBytes, query, queryLength, deadlineMs);
    if (tcpDescriptor < 0) {
        return;
    }
    // TCP 回答先放进局部内存池解析，再复制到调用者的内存池，避免局部内容留在结果里
    Base::Arena tcpArena(TCP_ARENA_CHUNK_BYTES, TCP_ARENA_MAX_BYTES);
    unsigned char* tcpBuffer = static_cast<unsigned char*>(tcpArena.Allocate(TCP_MAX_MESSAGE_BYTES, alignof(unsigned char)));
    const unsigned char* tcpData = nullptr;
    size_t tcpLength = 0;
    if (tcpBuffer != nullptr && ReceiveTcpReply(tcpDescriptor, deadlineMs, tcpBuffer, tcpData, tcpLength)) {
        DnsReply tcpReply(tcpArena);
        bool tcpTruncated = false;
        Base::Status parseStatus = ParseReplyData(tcpArena, query, queryLength, tcpData, tcpLength, tcpTruncated, tcpReply);
        if (parseStatus.IsOk()) {
            tcpReply.usedTcp = true;
            tcpReply.elapsedMs = System::MonotonicMs() - startTime;
            DnsReply combined(arena);
            Base::Status copyStatus = CopyReplyAnswers(arena, tcpReply, combined);
            if (copyStatus.IsOk()) {
                reply = combined;
            }
        }
    }
    close(tcpDescriptor);
}

// 解析回答报文；如果编号、问题与查询不符或报文损坏则返回 INVALID_ARGUMENT
Base::Status ParseReplyData(Base::Arena& arena, const unsigned char* query, size_t queryLength, const unsigned char* data, size_t length, bool& truncated, DnsReply& reply)
{
    if (query == nullptr || queryLength < HEADER_BYTES || data == nullptr || length < HEADER_BYTES) {
        return Base::Status::Fail(Base::StatusCode::INVALID_ARGUMENT, UNEXPECTED_REPLY_MESSAGE);
    }
    char queryNameText[MAX_TEXT_BYTES];
    size_t queryNameLength = 0;
    size_t queryNameEnd = 0;
    if (!DecodeName(query, queryLength, HEADER_BYTES, queryNameText, queryNameLength, queryNameEnd)) {
        return Base::Status::Fail(Base::StatusCode::INVALID_ARGUMENT, UNEXPECTED_REPLY_MESSAGE);
    }
    uint16_t queryType = 0;
    uint16_t queryClass = 0;
    size_t queryTail = queryNameEnd;
    if (!ReadBe16(query, queryLength, queryTail, queryType) || !ReadBe16(query, queryLength, queryTail, queryClass)) {
        return Base::Status::Fail(Base::StatusCode::INVALID_ARGUMENT, UNEXPECTED_REPLY_MESSAGE);
    }
    // 编号、QR 位、问题数必须与查询相符
    if (Base::LoadBe16(data) != Base::LoadBe16(query)) {
        return Base::Status::Fail(Base::StatusCode::INVALID_ARGUMENT, UNEXPECTED_REPLY_MESSAGE);
    }
    const uint16_t flags = Base::LoadBe16(data + FLAG_OFFSET);
    if ((flags & FLAG_QUERY_RESPONSE) == 0) {
        return Base::Status::Fail(Base::StatusCode::INVALID_ARGUMENT, UNEXPECTED_REPLY_MESSAGE);
    }
    if (Base::LoadBe16(data + QUESTION_COUNT_OFFSET) != 1) {
        return Base::Status::Fail(Base::StatusCode::INVALID_ARGUMENT, UNEXPECTED_REPLY_MESSAGE);
    }
    char replyNameText[MAX_TEXT_BYTES];
    size_t replyNameLength = 0;
    size_t questionEnd = 0;
    if (!DecodeName(data, length, HEADER_BYTES, replyNameText, replyNameLength, questionEnd)) {
        return Base::Status::Fail(Base::StatusCode::INVALID_ARGUMENT, UNEXPECTED_REPLY_MESSAGE);
    }
    uint16_t replyType = 0;
    uint16_t replyClass = 0;
    size_t position = questionEnd;
    if (!ReadBe16(data, length, position, replyType) || !ReadBe16(data, length, position, replyClass)) {
        return Base::Status::Fail(Base::StatusCode::INVALID_ARGUMENT, UNEXPECTED_REPLY_MESSAGE);
    }
    const Base::TextView queryName = MakeTextView(queryNameText, queryNameLength);
    const Base::TextView replyName = MakeTextView(replyNameText, replyNameLength);
    if (!queryName.EqualsIgnoreCase(replyName) || replyType != queryType) {
        return Base::Status::Fail(Base::StatusCode::INVALID_ARGUMENT, UNEXPECTED_REPLY_MESSAGE);
    }
    // 写入头部信息；answers 之前可能有内容，先清空再重新追加
    reply.hasReply = false;
    reply.usedTcp = false;
    reply.elapsedMs = 0;
    reply.responseCode = static_cast<int>(flags & FLAG_RCODE_MASK);
    reply.isAuthoritative = (flags & FLAG_AUTHORITATIVE) != 0;
    truncated = (flags & FLAG_TRUNCATED) != 0;
    reply.answers = Base::Array<DnsAnswer>(arena);
    const uint16_t answerCount = Base::LoadBe16(data + ANSWER_COUNT_OFFSET);
    size_t recordPosition = position;
    for (size_t index = 0; index < MAX_ANSWER_COUNT && index < answerCount; ++index) {
        char recordNameText[MAX_TEXT_BYTES];
        size_t recordNameLength = 0;
        size_t recordNameEnd = 0;
        if (!DecodeName(data, length, recordPosition, recordNameText, recordNameLength, recordNameEnd)) {
            break;
        }
        recordPosition = recordNameEnd;
        RecordTail tail;
        if (!ReadRecordTail(data, length, recordPosition, tail)) {
            break;
        }
        if (tail.recordClass != CLASS_IN) {
            continue;
        }
        bool supported = false;
        Base::TextView value = EmptyView();
        Base::Status convertStatus = ConvertRecordValue(arena, data, length, tail, supported, value);
        if (!convertStatus.IsOk()) {
            if (convertStatus.code == Base::StatusCode::INVALID_ARGUMENT) {
                // 记录内容损坏，停止解析，保留已解析的部分
                break;
            }
            return convertStatus;
        }
        if (!supported) {
            continue;
        }
        DnsAnswer answer;
        answer.type = static_cast<DnsRecordType>(tail.type);
        answer.timeToLive = tail.timeToLive;
        answer.value = value;
        Base::Status pushStatus = reply.answers.Push(answer);
        if (!pushStatus.IsOk()) {
            return pushStatus;
        }
    }
    reply.hasReply = true;
    return Base::Status::Ok();
}

}

DnsReply::DnsReply(Base::Arena& arena)
    : hasReply(false)
    , responseCode(0)
    , isAuthoritative(false)
    , usedTcp(false)
    , elapsedMs(0)
    , answers(arena)
{
}

bool IsValidDomainName(Base::TextView name)
{
    return ValidDomainLabels(name);
}

Base::Status BuildDnsQuery(uint16_t transactionId, Base::TextView name, DnsRecordType type, unsigned char* output, size_t outputBytes, size_t& length)
{
    if (!IsValidDomainName(name)) {
        return Base::Status::Fail(Base::StatusCode::INVALID_ARGUMENT, INVALID_DOMAIN_MESSAGE);
    }
    if (output == nullptr || outputBytes < HEADER_BYTES) {
        return Base::Status::Fail(Base::StatusCode::TOO_LARGE, QUERY_BUFFER_TOO_SMALL_MESSAGE);
    }
    memset(output, 0, HEADER_BYTES);
    StoreBe16(output, transactionId);
    StoreBe16(output + FLAG_OFFSET, QUERY_FLAG_RECURSION);
    StoreBe16(output + QUESTION_COUNT_OFFSET, 1);
    StoreBe16(output + ADDITIONAL_COUNT_OFFSET, 1);
    size_t written = 0;
    if (!EncodeDomain(name, output + HEADER_BYTES, outputBytes - HEADER_BYTES, written)) {
        return Base::Status::Fail(Base::StatusCode::TOO_LARGE, QUERY_BUFFER_TOO_SMALL_MESSAGE);
    }
    size_t position = HEADER_BYTES + written;
    // EDNS0 的 OPT 记录固定 11 字节：名字 1 + 类型 2 + UDP 大小 2 + TTL 4 + 数据长度 2
    if (outputBytes - position < QUESTION_TAIL_BYTES + EDNS_RECORD_BYTES) {
        return Base::Status::Fail(Base::StatusCode::TOO_LARGE, QUERY_BUFFER_TOO_SMALL_MESSAGE);
    }
    StoreBe16(output + position, static_cast<uint16_t>(type));
    position += 2;
    StoreBe16(output + position, CLASS_IN);
    position += 2;
    // EDNS0 的 OPT 记录：名字 0、类型 41、UDP 大小 1232、TTL 4 字节全 0、数据长度 0
    output[position] = 0;
    ++position;
    StoreBe16(output + position, TYPE_OPT);
    position += 2;
    StoreBe16(output + position, EDNS_UDP_SIZE);
    position += 2;
    StoreBe16(output + position, 0);
    position += 2;
    StoreBe16(output + position, 0);
    position += 2;
    StoreBe16(output + position, EDNS_DATA_LENGTH);
    position += 2;
    length = position;
    return Base::Status::Ok();
}

Base::Status ParseDnsReply(Base::Arena& arena, const unsigned char* query, size_t queryLength, const unsigned char* data, size_t length, bool& truncated, DnsReply& reply)
{
    return ParseReplyData(arena, query, queryLength, data, length, truncated, reply);
}

Base::Status QueryDns(Base::Arena& arena, Base::TextView serverAddress, uint16_t port, Base::TextView name, DnsRecordType type, int64_t deadlineMs, DnsReply& reply)
{
    struct sockaddr_in address4;
    struct sockaddr_in6 address6;
    bool isIpv4 = true;
    if (!ParseServerAddress(serverAddress, port, address4, address6, isIpv4)) {
        return Base::Status::Fail(Base::StatusCode::INVALID_ARGUMENT, INVALID_SERVER_ADDRESS_MESSAGE);
    }
    uint8_t transactionBytes[2];
    Base::Status randomStatus = Base::FillRandom(transactionBytes, sizeof(transactionBytes));
    if (!randomStatus.IsOk()) {
        return randomStatus;
    }
    const uint16_t transactionId = static_cast<uint16_t>((static_cast<uint16_t>(transactionBytes[0]) << 8) | static_cast<uint16_t>(transactionBytes[1]));
    unsigned char query[512];
    size_t queryLength = 0;
    Base::Status buildStatus = BuildDnsQuery(transactionId, name, type, query, sizeof(query), queryLength);
    if (!buildStatus.IsOk()) {
        return buildStatus;
    }
    const struct sockaddr* serverAddressRaw =
        isIpv4 ? reinterpret_cast<const struct sockaddr*>(&address4) : reinterpret_cast<const struct sockaddr*>(&address6);
    const socklen_t addressBytes = isIpv4 ? static_cast<socklen_t>(sizeof(address4)) : static_cast<socklen_t>(sizeof(address6));
    const int64_t startTime = System::MonotonicMs();
    int udpDescriptor = -1;
    if (!SendUdpQuery(serverAddressRaw, addressBytes, query, queryLength, deadlineMs, udpDescriptor)) {
        return Base::Status::Fail(Base::StatusCode::UNAVAILABLE, CANNOT_REACH_SERVER_MESSAGE);
    }
    bool udpTruncated = false;
    Base::Status udpFailure = Base::Status::Ok();
    bool hasUdpFailure = false;
    // 先解析到局部结果，再复制到调用者的 reply，保证回答里的文本都在 caller 的 arena 里
    DnsReply localReply(arena);
    const bool gotReply = ReceiveUdpReply(udpDescriptor, query, queryLength, startTime, deadlineMs, arena, udpFailure, hasUdpFailure, udpTruncated, localReply);
    close(udpDescriptor);
    if (hasUdpFailure) {
        return udpFailure;
    }
    if (!gotReply) {
        reply.hasReply = false;
        return Base::Status::Ok();
    }
    localReply.elapsedMs = System::MonotonicMs() - startTime;
    if (udpTruncated) {
        // 回答被截断时改用 TCP；TCP 失败时保留 UDP 的部分回答
        QueryTcp(serverAddressRaw, addressBytes, query, queryLength, startTime, deadlineMs, arena, localReply);
    }
    // 把局部结果复制到调用者的 reply
    DnsReply copied(arena);
    Base::Status copyStatus = CopyReplyAnswers(arena, localReply, copied);
    if (!copyStatus.IsOk()) {
        return copyStatus;
    }
    reply = copied;
    return Base::Status::Ok();
}

}
