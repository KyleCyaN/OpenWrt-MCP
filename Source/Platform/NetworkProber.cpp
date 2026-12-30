// 网络探测原语实现：非阻塞 TCP connect 与 ICMP/ICMPv6 回显探测。
// SPDX-License-Identifier: GPL-3.0-only
#include "Platform/NetworkProber.h"
#include "System/Clock.h"

#include <arpa/inet.h>
#include <errno.h>
#include <netinet/in.h>
#include <poll.h>
#include <stddef.h>
#include <string.h>
#include <sys/socket.h>
#include <time.h>
#include <unistd.h>

namespace Platform {

namespace {

int64_t MonotonicMicroseconds()
{
    struct timespec ts;
    if (clock_gettime(CLOCK_MONOTONIC, &ts) != 0) {
        return 0;
    }
    return static_cast<int64_t>(ts.tv_sec) * 1000000LL + static_cast<int64_t>(ts.tv_nsec) / 1000LL;
}

const char* MapSocketError(int errorNumber)
{
    if (errorNumber == ECONNREFUSED) {
        return "refused";
    }
    if (errorNumber == ETIMEDOUT) {
        return "timeout";
    }
    if (errorNumber == ENETUNREACH || errorNumber == EHOSTUNREACH) {
        return "unreachable";
    }
    return "failed";
}

bool FillSockAddr(const ProbeAddress& address, uint16_t port, struct sockaddr_storage& storage, socklen_t& addrLen)
{
    memset(&storage, 0, sizeof(storage));
    if (address.family == 4) {
        struct sockaddr_in* addr4 = reinterpret_cast<struct sockaddr_in*>(&storage);
        addr4->sin_family = AF_INET;
        addr4->sin_port = htons(port);
        memcpy(&addr4->sin_addr, address.bytes, 4);
        addrLen = static_cast<socklen_t>(sizeof(struct sockaddr_in));
        return true;
    }
    if (address.family == 6) {
        struct sockaddr_in6* addr6 = reinterpret_cast<struct sockaddr_in6*>(&storage);
        addr6->sin6_family = AF_INET6;
        addr6->sin6_port = htons(port);
        addr6->sin6_scope_id = address.scopeId;
        memcpy(&addr6->sin6_addr, address.bytes, 16);
        addrLen = static_cast<socklen_t>(sizeof(struct sockaddr_in6));
        return true;
    }
    return false;
}

uint16_t ComputeIcmpChecksum(const unsigned char* data, size_t length)
{
    uint32_t sum = 0;
    size_t index = 0;
    while (index + 1 < length) {
        uint16_t word = static_cast<uint16_t>((static_cast<uint16_t>(data[index]) << 8U) |
                                              static_cast<uint16_t>(data[index + 1]));
        sum += word;
        ++index;
        ++index;
    }
    if (index < length) {
        sum += static_cast<uint32_t>(data[index]) << 8U;
    }
    while ((sum >> 16U) != 0) {
        sum = (sum & 0xFFFFU) + (sum >> 16U);
    }
    return static_cast<uint16_t>(~sum & 0xFFFFU);
}

bool MatchesSourceAddress(const ProbeAddress& expected, const struct sockaddr_storage& fromAddr)
{
    if (expected.family == 4 && fromAddr.ss_family == AF_INET) {
        const struct sockaddr_in* addr4 = reinterpret_cast<const struct sockaddr_in*>(&fromAddr);
        return memcmp(&addr4->sin_addr, expected.bytes, 4) == 0;
    }
    if (expected.family == 6 && fromAddr.ss_family == AF_INET6) {
        const struct sockaddr_in6* addr6 = reinterpret_cast<const struct sockaddr_in6*>(&fromAddr);
        return memcmp(&addr6->sin6_addr, expected.bytes, 16) == 0;
    }
    return false;
}

}

ProbeAttempt ProbeTcp(const ProbeAddress& address, uint16_t port, int64_t deadlineMs)
{
    if (System::MonotonicMs() >= deadlineMs) {
        return {false, -1, "timeout"};
    }

    struct sockaddr_storage targetAddr;
    socklen_t addrLen = 0;
    if (!FillSockAddr(address, port, targetAddr, addrLen)) {
        return {false, -1, "failed"};
    }

    int domain = address.family == 4 ? AF_INET : AF_INET6;
    int sock = socket(domain, SOCK_STREAM | SOCK_NONBLOCK | SOCK_CLOEXEC, 0);
    if (sock < 0) {
        return {false, -1, "failed"};
    }

    int64_t startUs = MonotonicMicroseconds();
    int connectResult = connect(sock, reinterpret_cast<const struct sockaddr*>(&targetAddr), addrLen);
    if (connectResult == 0) {
        int64_t elapsedUs = MonotonicMicroseconds() - startUs;
        if (elapsedUs < 0) {
            elapsedUs = 0;
        }
        close(sock);
        return {true, elapsedUs, ""};
    }

    if (errno != EINPROGRESS) {
        const char* errText = MapSocketError(errno);
        close(sock);
        return {false, -1, errText};
    }

    while (true) {
        int64_t nowMs = System::MonotonicMs();
        int64_t remainingMs = deadlineMs - nowMs;
        if (remainingMs <= 0) {
            close(sock);
            return {false, -1, "timeout"};
        }
        int timeoutInt = remainingMs > 2147483647LL ? 2147483647 : static_cast<int>(remainingMs);

        struct pollfd pfd;
        pfd.fd = sock;
        pfd.events = POLLOUT;
        pfd.revents = 0;

        int pollResult = poll(&pfd, 1, timeoutInt);
        if (pollResult < 0) {
            if (errno == EINTR) {
                continue;
            }
            close(sock);
            return {false, -1, "failed"};
        }
        if (pollResult == 0) {
            close(sock);
            return {false, -1, "timeout"};
        }

        int soError = 0;
        socklen_t optLen = static_cast<socklen_t>(sizeof(soError));
        if (getsockopt(sock, SOL_SOCKET, SO_ERROR, &soError, &optLen) != 0) {
            close(sock);
            return {false, -1, "failed"};
        }
        if (soError == 0) {
            int64_t elapsedUs = MonotonicMicroseconds() - startUs;
            if (elapsedUs < 0) {
                elapsedUs = 0;
            }
            close(sock);
            return {true, elapsedUs, ""};
        }
        const char* errText = MapSocketError(soError);
        close(sock);
        return {false, -1, errText};
    }
}

ProbeAttempt ProbeEcho(const ProbeAddress& address, uint16_t identifier, uint16_t sequence, int64_t deadlineMs)
{
    if (System::MonotonicMs() >= deadlineMs) {
        return {false, -1, "timeout"};
    }

    struct sockaddr_storage targetAddr;
    socklen_t addrLen = 0;
    if (!FillSockAddr(address, 0, targetAddr, addrLen)) {
        return {false, -1, "failed"};
    }

    int domain = address.family == 4 ? AF_INET : AF_INET6;
    int protocol = address.family == 4 ? static_cast<int>(IPPROTO_ICMP) : static_cast<int>(IPPROTO_ICMPV6);
    bool isRaw = false;

    int sock = socket(domain, SOCK_DGRAM | SOCK_NONBLOCK | SOCK_CLOEXEC, protocol);
    if (sock < 0) {
        if (errno == EACCES || errno == EPERM || errno == EPROTONOSUPPORT) {
            isRaw = true;
            sock = socket(domain, SOCK_RAW | SOCK_NONBLOCK | SOCK_CLOEXEC, protocol);
        }
    }
    if (sock < 0) {
        return {false, -1, "failed"};
    }

    unsigned char packet[40];
    memset(packet, 0, sizeof(packet));
    packet[0] = address.family == 4 ? 8 : 128;
    packet[1] = 0;
    packet[4] = static_cast<unsigned char>((identifier >> 8U) & 0xFFU);
    packet[5] = static_cast<unsigned char>(identifier & 0xFFU);
    packet[6] = static_cast<unsigned char>((sequence >> 8U) & 0xFFU);
    packet[7] = static_cast<unsigned char>(sequence & 0xFFU);
    for (size_t index = 0; index < 32; ++index) {
        packet[8 + index] = static_cast<unsigned char>('a' + (index % 26));
    }

    if (address.family == 4) {
        uint16_t checksum = ComputeIcmpChecksum(packet, sizeof(packet));
        packet[2] = static_cast<unsigned char>((checksum >> 8U) & 0xFFU);
        packet[3] = static_cast<unsigned char>(checksum & 0xFFU);
    }

    int64_t startUs = MonotonicMicroseconds();
    ssize_t sent = sendto(sock, packet, sizeof(packet), 0, reinterpret_cast<const struct sockaddr*>(&targetAddr), addrLen);
    if (sent < 0 || static_cast<size_t>(sent) != sizeof(packet)) {
        close(sock);
        return {false, -1, "failed"};
    }

    unsigned char expectedType = address.family == 4 ? 0 : 129;

    while (true) {
        int64_t nowMs = System::MonotonicMs();
        int64_t remainingMs = deadlineMs - nowMs;
        if (remainingMs <= 0) {
            close(sock);
            return {false, -1, "timeout"};
        }
        int timeoutInt = remainingMs > 2147483647LL ? 2147483647 : static_cast<int>(remainingMs);

        struct pollfd pfd;
        pfd.fd = sock;
        pfd.events = POLLIN;
        pfd.revents = 0;

        int pollResult = poll(&pfd, 1, timeoutInt);
        if (pollResult < 0) {
            if (errno == EINTR) {
                continue;
            }
            close(sock);
            return {false, -1, "failed"};
        }
        if (pollResult == 0) {
            close(sock);
            return {false, -1, "timeout"};
        }

        unsigned char recvBuffer[512];
        struct sockaddr_storage fromAddr;
        socklen_t fromLen = static_cast<socklen_t>(sizeof(fromAddr));
        ssize_t received = recvfrom(sock, recvBuffer, sizeof(recvBuffer), 0,
                                    reinterpret_cast<struct sockaddr*>(&fromAddr), &fromLen);
        if (received < 0) {
            if (errno == EINTR || errno == EAGAIN || errno == EWOULDBLOCK) {
                continue;
            }
            close(sock);
            return {false, -1, "failed"};
        }

        size_t offset = 0;
        if (isRaw && address.family == 4) {
            if (received < 20) {
                continue;
            }
            size_t ipHeaderLen = static_cast<size_t>(recvBuffer[0] & 0x0FU) * 4U;
            if (ipHeaderLen < 20 || static_cast<size_t>(received) < ipHeaderLen + 8U) {
                continue;
            }
            offset = ipHeaderLen;
        } else {
            if (static_cast<size_t>(received) < 8U) {
                continue;
            }
        }

        if (recvBuffer[offset] != expectedType) {
            continue;
        }
        uint16_t replySequence = static_cast<uint16_t>((static_cast<uint16_t>(recvBuffer[offset + 6]) << 8U) |
                                                       static_cast<uint16_t>(recvBuffer[offset + 7]));
        if (replySequence != sequence) {
            continue;
        }
        if (isRaw) {
            uint16_t replyIdentifier = static_cast<uint16_t>((static_cast<uint16_t>(recvBuffer[offset + 4]) << 8U) |
                                                             static_cast<uint16_t>(recvBuffer[offset + 5]));
            if (replyIdentifier != identifier) {
                continue;
            }
            if (!MatchesSourceAddress(address, fromAddr)) {
                continue;
            }
        }

        int64_t elapsedUs = MonotonicMicroseconds() - startUs;
        if (elapsedUs < 0) {
            elapsedUs = 0;
        }
        close(sock);
        return {true, elapsedUs, ""};
    }
}

}
