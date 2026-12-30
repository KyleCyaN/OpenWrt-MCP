// NetworkProber 单元测试：验证本机 TCP 连接探测与回显探测行为。
// SPDX-License-Identifier: GPL-3.0-only
#include "Base/TextView.h"
#include "Platform/NetworkProber.h"
#include "Platform/ProbeTarget.h"
#include "Support/TestFramework.h"
#include "System/Clock.h"

#include <arpa/inet.h>
#include <netinet/in.h>
#include <stdint.h>
#include <string.h>
#include <sys/socket.h>
#include <unistd.h>

TEST_CASE(NetworkProber_TcpListeningPortSucceeds)
{
    int listenSock = socket(AF_INET, SOCK_STREAM | SOCK_CLOEXEC, 0);
    CHECK(listenSock >= 0);
    if (listenSock < 0) {
        return;
    }

    struct sockaddr_in bindAddr;
    memset(&bindAddr, 0, sizeof(bindAddr));
    bindAddr.sin_family = AF_INET;
    bindAddr.sin_addr.s_addr = htonl(INADDR_LOOPBACK);
    bindAddr.sin_port = 0;

    CHECK(bind(listenSock, reinterpret_cast<const struct sockaddr*>(&bindAddr), sizeof(bindAddr)) == 0);
    CHECK(listen(listenSock, 1) == 0);

    struct sockaddr_in actualAddr;
    socklen_t addrLen = static_cast<socklen_t>(sizeof(actualAddr));
    CHECK(getsockname(listenSock, reinterpret_cast<struct sockaddr*>(&actualAddr), &addrLen) == 0);
    uint16_t port = ntohs(actualAddr.sin_port);

    Platform::ProbeAddress target;
    CHECK(Platform::ParseProbeAddress(Base::TextView::FromCString("127.0.0.1"), target));

    Platform::ProbeAttempt attempt = Platform::ProbeTcp(target, port, System::MonotonicMs() + 2000);
    CHECK(attempt.isSuccess);
    CHECK(attempt.elapsedMicroseconds >= 0);
    CHECK_TEXT("", attempt.error);

    close(listenSock);
}

TEST_CASE(NetworkProber_TcpClosedPortRefused)
{
    int tempSock = socket(AF_INET, SOCK_STREAM | SOCK_CLOEXEC, 0);
    CHECK(tempSock >= 0);
    if (tempSock < 0) {
        return;
    }

    struct sockaddr_in bindAddr;
    memset(&bindAddr, 0, sizeof(bindAddr));
    bindAddr.sin_family = AF_INET;
    bindAddr.sin_addr.s_addr = htonl(INADDR_LOOPBACK);
    bindAddr.sin_port = 0;

    CHECK(bind(tempSock, reinterpret_cast<const struct sockaddr*>(&bindAddr), sizeof(bindAddr)) == 0);
    struct sockaddr_in actualAddr;
    socklen_t addrLen = static_cast<socklen_t>(sizeof(actualAddr));
    CHECK(getsockname(tempSock, reinterpret_cast<struct sockaddr*>(&actualAddr), &addrLen) == 0);
    uint16_t closedPort = ntohs(actualAddr.sin_port);
    close(tempSock);

    Platform::ProbeAddress target;
    CHECK(Platform::ParseProbeAddress(Base::TextView::FromCString("127.0.0.1"), target));

    Platform::ProbeAttempt attempt = Platform::ProbeTcp(target, closedPort, System::MonotonicMs() + 2000);
    CHECK(!attempt.isSuccess);
    CHECK_INT(-1, attempt.elapsedMicroseconds);
    CHECK_TEXT("refused", attempt.error);
}

TEST_CASE(NetworkProber_TcpExpiredDeadlineReturnsTimeout)
{
    Platform::ProbeAddress target;
    CHECK(Platform::ParseProbeAddress(Base::TextView::FromCString("127.0.0.1"), target));

    Platform::ProbeAttempt attempt = Platform::ProbeTcp(target, 80, System::MonotonicMs() - 10);
    CHECK(!attempt.isSuccess);
    CHECK_INT(-1, attempt.elapsedMicroseconds);
    CHECK_TEXT("timeout", attempt.error);
}

TEST_CASE(NetworkProber_EchoLoopbackReturnsWithinDeadline)
{
    Platform::ProbeAddress target;
    CHECK(Platform::ParseProbeAddress(Base::TextView::FromCString("127.0.0.1"), target));

    int64_t deadlineMs = System::MonotonicMs() + 1000;
    Platform::ProbeAttempt attempt = Platform::ProbeEcho(target, 1234, 1, deadlineMs);
    CHECK(System::MonotonicMs() <= deadlineMs + 500);
    if (attempt.isSuccess) {
        CHECK(attempt.elapsedMicroseconds >= 0);
        CHECK_TEXT("", attempt.error);
    } else {
        CHECK_INT(-1, attempt.elapsedMicroseconds);
        CHECK(attempt.error != nullptr);
    }
}
