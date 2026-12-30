// 网络接口保护的单元测试：SSH_CONNECTION 解析、netifd 接口解析、停用判断与连接地址查找。
// SPDX-License-Identifier: GPL-3.0-only

#include "Support/TestFramework.h"

#include "Base/Arena.h"
#include "Base/Array.h"
#include "Base/Status.h"
#include "Base/TextView.h"
#include "Platform/NetworkGuard.h"
#include "System/Clock.h"

#include <netinet/in.h>
#include <stddef.h>
#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/socket.h>
#include <unistd.h>

using Base::Arena;
using Base::Array;
using Base::Status;
using Base::StatusCode;
using Base::TextView;
using Platform::CheckInterfaceStop;
using Platform::ConnectionAddress;
using Platform::FindConnectionAddress;
using Platform::GuardedInterface;
using Platform::LoadGuardedInterfaces;
using Platform::ParseGuardedInterfaces;
using Platform::ParseSshConnection;

namespace {
// 默认内存池的块大小与总量上限
const size_t DEFAULT_CHUNK_BYTES = 1024;
const size_t DEFAULT_MAX_BYTES = 1048576;

// 环境变量名
const char* const SSH_CONNECTION_NAME = "SSH_CONNECTION";

// 手写的 netifd 接口回复：loopback 用 lo，lan 用 br-lan 并拥有 192.168.1.1 与 fd00::1，
// lan6 的 device 是 "@lan"，wan 与 wan6 用 eth1，guest 用 br-guest。
const char* const DUMP_JSON =
    "{\"interface\":["
    "{\"interface\":\"loopback\",\"up\":true,\"device\":\"lo\","
    "\"ipv4-address\":[{\"address\":\"127.0.0.1\",\"mask\":8}]},"
    "{\"interface\":\"lan\",\"up\":true,\"device\":\"eth0\",\"l3_device\":\"br-lan\","
    "\"ipv4-address\":[{\"address\":\"192.168.1.1\",\"mask\":24}],"
    "\"ipv6-address\":[{\"address\":\"fd00::1\",\"mask\":60}]},"
    "{\"interface\":\"lan6\",\"up\":true,\"device\":\"@lan\",\"l3_device\":\"br-lan\"},"
    "{\"interface\":\"wan\",\"up\":true,\"device\":\"eth1\",\"l3_device\":\"eth1\","
    "\"ipv4-address\":[{\"address\":\"10.0.0.2\",\"mask\":24}]},"
    "{\"interface\":\"wan6\",\"up\":false,\"device\":\"eth1\",\"l3_device\":\"eth1\"},"
    "{\"interface\":\"guest\",\"up\":true,\"device\":\"br-guest\"}"
    "]}";

// 文本视图
TextView View(const char* text)
{
    return TextView::FromCString(text);
}

// 按名字取接口，找不到返回 nullptr
const GuardedInterface* FindInterface(const Array<GuardedInterface>& interfaces, const char* name)
{
    for (size_t index = 0; index < interfaces.Count(); ++index) {
        const GuardedInterface& item = interfaces.At(index);
        if (item.name.Equals(View(name))) {
            return &item;
        }
    }
    return nullptr;
}

// 已知的连接地址，本地与对端地址都是给定的文本
ConnectionAddress MakeAddress(const char* localText, const char* remoteText)
{
    ConnectionAddress address;
    address.isKnown = true;
    address.localAddress = View(localText);
    address.remoteAddress = View(remoteText);
    return address;
}

// 连接地址未知时用的结果
ConnectionAddress UnknownAddress()
{
    ConnectionAddress address;
    address.isKnown = false;
    address.localAddress = View("");
    address.remoteAddress = View("");
    return address;
}

// 用这段 dump 和给定的本地地址解析接口列表
Status ParseDump(Arena& arena, const char* localText, Array<GuardedInterface>& interfaces)
{
    return ParseGuardedInterfaces(arena, View(DUMP_JSON), MakeAddress(localText, "198.51.100.7"), interfaces);
}

// 建立一对连通的回环 TCP 套接字：client 与 server 都已连接，listener 处于监听状态
bool MakeLoopbackSocketPair(int& clientDescriptor, int& serverDescriptor, int& listenerDescriptor)
{
    clientDescriptor = -1;
    serverDescriptor = -1;
    listenerDescriptor = socket(AF_INET, SOCK_STREAM, 0);
    if (listenerDescriptor < 0) {
        return false;
    }
    struct sockaddr_in address;
    memset(&address, 0, sizeof(address));
    address.sin_family = AF_INET;
    address.sin_addr.s_addr = htonl(INADDR_LOOPBACK);
    address.sin_port = 0;
    if (bind(listenerDescriptor, reinterpret_cast<const struct sockaddr*>(&address), sizeof(address)) != 0) {
        return false;
    }
    if (listen(listenerDescriptor, 1) != 0) {
        return false;
    }
    socklen_t addressLength = static_cast<socklen_t>(sizeof(address));
    if (getsockname(listenerDescriptor, reinterpret_cast<struct sockaddr*>(&address), &addressLength) != 0) {
        return false;
    }
    clientDescriptor = socket(AF_INET, SOCK_STREAM, 0);
    if (clientDescriptor < 0) {
        return false;
    }
    if (connect(clientDescriptor, reinterpret_cast<const struct sockaddr*>(&address), sizeof(address)) != 0) {
        return false;
    }
    serverDescriptor = accept(listenerDescriptor, nullptr, nullptr);
    return serverDescriptor >= 0;
}

// 关闭可能已经打开的几个描述符
void ClosePair(int& clientDescriptor, int& serverDescriptor, int& listenerDescriptor)
{
    if (clientDescriptor >= 0) {
        close(clientDescriptor);
        clientDescriptor = -1;
    }
    if (serverDescriptor >= 0) {
        close(serverDescriptor);
        serverDescriptor = -1;
    }
    if (listenerDescriptor >= 0) {
        close(listenerDescriptor);
        listenerDescriptor = -1;
    }
}
}

TEST_CASE(NetworkGuardParseSshConnectionValid)
{
    Arena arena(DEFAULT_CHUNK_BYTES, DEFAULT_MAX_BYTES);
    ConnectionAddress address;
    CHECK(ParseSshConnection(arena, View("198.51.100.7 52341 192.168.1.1 22"), address));
    CHECK(address.isKnown);
    CHECK(address.localAddress.Equals(View("192.168.1.1")));
    CHECK(address.remoteAddress.Equals(View("198.51.100.7")));

    // 带接口名的 IPv6 地址要去掉 '%' 及后面的接口名
    CHECK(ParseSshConnection(arena, View("2001:db8::9 40000 fd00::1%br-lan 2222"), address));
    CHECK(address.isKnown);
    CHECK(address.localAddress.Equals(View("fd00::1")));
    CHECK(address.remoteAddress.Equals(View("2001:db8::9")));

    // IPv4 映射的 IPv6 地址换成 IPv4 文本
    CHECK(ParseSshConnection(arena, View("203.0.113.5 40000 ::ffff:192.168.1.1 22"), address));
    CHECK(address.isKnown);
    CHECK(address.localAddress.Equals(View("192.168.1.1")));
    CHECK(address.remoteAddress.Equals(View("203.0.113.5")));

    // 两端都去掉空白与接口名
    CHECK(ParseSshConnection(arena, View(" 198.51.100.7 52341 192.168.1.1 22 "), address));
    CHECK(address.isKnown);
    CHECK(address.localAddress.Equals(View("192.168.1.1")));
}

TEST_CASE(NetworkGuardParseSshConnectionInvalid)
{
    const char* const invalidInputs[] = {
        "",
        "198.51.100.7 52341 192.168.1.1",
        "198.51.100.7 52341 192.168.1.1 22 extra",
        "198.51.100.7  52341 192.168.1.1 22",
        "198.51.100.7 0 192.168.1.1 22",
        "198.51.100.7 65536 192.168.1.1 22",
        "198.51.100.7 52341 192.168.1.1 0",
        "198.51.100.7 52341 192.168.1.1 65536",
        "198.51.100.7 abc 192.168.1.1 22",
        "not-an-address 52341 192.168.1.1 22",
        "198.51.100.7 52341 not-an-address 22",
        "198.51.100.7 52341 192.168.1.300 22",
    };
    const size_t inputCount = sizeof(invalidInputs) / sizeof(invalidInputs[0]);
    for (size_t index = 0; index < inputCount; ++index) {
        Arena arena(DEFAULT_CHUNK_BYTES, DEFAULT_MAX_BYTES);
        ConnectionAddress address;
        address.isKnown = true;
        address.localAddress = View("192.168.1.1");
        address.remoteAddress = View("198.51.100.7");
        const bool parsed = ParseSshConnection(arena, View(invalidInputs[index]), address);
        CHECK(!parsed);
        CHECK(!address.isKnown);
        CHECK_UINT(0, address.localAddress.length);
    }
}

TEST_CASE(NetworkGuardInterfaceLocalAddress)
{
    // 本机地址是 lan 的地址时 lan 和 lan6 不能停，wan、wan6 与 guest 可以停
    Arena arena(DEFAULT_CHUNK_BYTES, DEFAULT_MAX_BYTES);
    Array<GuardedInterface> interfaces(arena);
    const Status status = ParseDump(arena, "192.168.1.1", interfaces);
    CHECK(status.IsOk());
    CHECK_UINT(6, interfaces.Count());

    const GuardedInterface* loopback = FindInterface(interfaces, "loopback");
    const GuardedInterface* lan = FindInterface(interfaces, "lan");
    const GuardedInterface* lan6 = FindInterface(interfaces, "lan6");
    const GuardedInterface* wan = FindInterface(interfaces, "wan");
    const GuardedInterface* wan6 = FindInterface(interfaces, "wan6");
    const GuardedInterface* guest = FindInterface(interfaces, "guest");
    CHECK(loopback != nullptr && lan != nullptr && lan6 != nullptr && wan != nullptr && wan6 != nullptr && guest != nullptr);
    if (loopback == nullptr || lan == nullptr || lan6 == nullptr || wan == nullptr || wan6 == nullptr || guest == nullptr) {
        return;
    }
    CHECK(loopback->device.Equals(View("lo")));
    CHECK(loopback->isUp);
    CHECK(!loopback->carriesConnection);
    // device 取 l3_device
    CHECK(lan->device.Equals(View("br-lan")));
    CHECK(lan->carriesConnection);
    CHECK(lan6->device.Equals(View("br-lan")));
    CHECK(lan6->carriesConnection);
    CHECK(wan->device.Equals(View("eth1")));
    CHECK(!wan->carriesConnection);
    CHECK(!wan6->isUp);
    CHECK(!wan6->carriesConnection);
    CHECK(!guest->carriesConnection);

    const ConnectionAddress address = MakeAddress("192.168.1.1", "198.51.100.7");
    const Status loopbackStatus = CheckInterfaceStop(address, interfaces, View("loopback"));
    CHECK(loopbackStatus.code == StatusCode::PERMISSION_DENIED);
    CHECK_TEXT("the loopback interface cannot be stopped", loopbackStatus.message);
    const Status missingStatus = CheckInterfaceStop(address, interfaces, View("missing"));
    CHECK(missingStatus.code == StatusCode::NOT_FOUND);
    CHECK_TEXT("interface not found", missingStatus.message);
    const Status lanStatus = CheckInterfaceStop(address, interfaces, View("lan"));
    CHECK(lanStatus.code == StatusCode::PERMISSION_DENIED);
    CHECK_TEXT("this interface carries the current connection", lanStatus.message);
    const Status lan6Status = CheckInterfaceStop(address, interfaces, View("lan6"));
    CHECK(lan6Status.code == StatusCode::PERMISSION_DENIED);
    CHECK_TEXT("this interface carries the current connection", lan6Status.message);
    CHECK(CheckInterfaceStop(address, interfaces, View("wan")).IsOk());
    CHECK(CheckInterfaceStop(address, interfaces, View("wan6")).IsOk());
    CHECK(CheckInterfaceStop(address, interfaces, View("guest")).IsOk());
}

TEST_CASE(NetworkGuardInterfaceIpv6Address)
{
    Arena arena(DEFAULT_CHUNK_BYTES, DEFAULT_MAX_BYTES);
    Array<GuardedInterface> interfaces(arena);
    CHECK(ParseDump(arena, "fd00::1", interfaces).IsOk());
    const GuardedInterface* lan = FindInterface(interfaces, "lan");
    const GuardedInterface* lan6 = FindInterface(interfaces, "lan6");
    const GuardedInterface* wan = FindInterface(interfaces, "wan");
    const GuardedInterface* guest = FindInterface(interfaces, "guest");
    CHECK(lan != nullptr && lan6 != nullptr && wan != nullptr && guest != nullptr);
    if (lan == nullptr || lan6 == nullptr || wan == nullptr || guest == nullptr) {
        return;
    }
    CHECK(lan->carriesConnection);
    CHECK(lan6->carriesConnection);
    CHECK(!wan->carriesConnection);
    CHECK(!guest->carriesConnection);
}

TEST_CASE(NetworkGuardInterfaceMappedAddress)
{
    // ::ffff:192.168.1.1 与 192.168.1.1 是同一个地址
    Arena arena(DEFAULT_CHUNK_BYTES, DEFAULT_MAX_BYTES);
    Array<GuardedInterface> interfaces(arena);
    CHECK(ParseDump(arena, "::ffff:192.168.1.1", interfaces).IsOk());
    const GuardedInterface* lan = FindInterface(interfaces, "lan");
    const GuardedInterface* lan6 = FindInterface(interfaces, "lan6");
    const GuardedInterface* wan = FindInterface(interfaces, "wan");
    const GuardedInterface* guest = FindInterface(interfaces, "guest");
    CHECK(lan != nullptr && lan6 != nullptr && wan != nullptr && guest != nullptr);
    if (lan == nullptr || lan6 == nullptr || wan == nullptr || guest == nullptr) {
        return;
    }
    CHECK(lan->carriesConnection);
    CHECK(lan6->carriesConnection);
    CHECK(!wan->carriesConnection);
    CHECK(!guest->carriesConnection);
}

TEST_CASE(NetworkGuardInterfaceWanAddress)
{
    // 本机地址是 wan 的地址时，wan 与 wan6 不能停而 lan 可以
    Arena arena(DEFAULT_CHUNK_BYTES, DEFAULT_MAX_BYTES);
    Array<GuardedInterface> interfaces(arena);
    CHECK(ParseDump(arena, "10.0.0.2", interfaces).IsOk());
    const GuardedInterface* lan = FindInterface(interfaces, "lan");
    const GuardedInterface* wan = FindInterface(interfaces, "wan");
    const GuardedInterface* wan6 = FindInterface(interfaces, "wan6");
    CHECK(lan != nullptr && wan != nullptr && wan6 != nullptr);
    if (lan == nullptr || wan == nullptr || wan6 == nullptr) {
        return;
    }
    CHECK(!lan->carriesConnection);
    CHECK(wan->carriesConnection);
    CHECK(wan6->carriesConnection);

    const ConnectionAddress address = MakeAddress("10.0.0.2", "198.51.100.7");
    const Status wanStatus = CheckInterfaceStop(address, interfaces, View("wan"));
    CHECK(wanStatus.code == StatusCode::PERMISSION_DENIED);
    CHECK_TEXT("this interface carries the current connection", wanStatus.message);
    CHECK(CheckInterfaceStop(address, interfaces, View("wan6")).code == StatusCode::PERMISSION_DENIED);
    CHECK(CheckInterfaceStop(address, interfaces, View("lan")).IsOk());
    CHECK(CheckInterfaceStop(address, interfaces, View("guest")).IsOk());
}

TEST_CASE(NetworkGuardInterfaceAddressNotOwned)
{
    // 地址不属于任何接口时全部拒绝停用
    Arena arena(DEFAULT_CHUNK_BYTES, DEFAULT_MAX_BYTES);
    Array<GuardedInterface> interfaces(arena);
    CHECK(ParseDump(arena, "203.0.113.9", interfaces).IsOk());
    CHECK_UINT(6, interfaces.Count());
    for (size_t index = 0; index < interfaces.Count(); ++index) {
        CHECK(!interfaces.At(index).carriesConnection);
    }
    const ConnectionAddress address = MakeAddress("203.0.113.9", "198.51.100.7");
    const char* const names[] = {"lan", "lan6", "wan", "wan6", "guest"};
    const size_t nameCount = sizeof(names) / sizeof(names[0]);
    for (size_t index = 0; index < nameCount; ++index) {
        const Status status = CheckInterfaceStop(address, interfaces, View(names[index]));
        CHECK(status.code == StatusCode::PERMISSION_DENIED);
        CHECK_TEXT("cannot tell which interface carries this connection", status.message);
    }
    // loopback 永远是 PERMISSION_DENIED，说明不同
    CHECK(CheckInterfaceStop(address, interfaces, View("loopback")).code == StatusCode::PERMISSION_DENIED);
}

TEST_CASE(NetworkGuardInterfaceUnknownAddress)
{
    // 连接地址未知时没有接口被标出，所有非回环接口都拒绝停用
    Arena arena(DEFAULT_CHUNK_BYTES, DEFAULT_MAX_BYTES);
    Array<GuardedInterface> interfaces(arena);
    CHECK(ParseGuardedInterfaces(arena, View(DUMP_JSON), UnknownAddress(), interfaces).IsOk());
    for (size_t index = 0; index < interfaces.Count(); ++index) {
        CHECK(!interfaces.At(index).carriesConnection);
    }
    const Status lanStatus = CheckInterfaceStop(UnknownAddress(), interfaces, View("lan"));
    CHECK(lanStatus.code == StatusCode::PERMISSION_DENIED);
    CHECK_TEXT("cannot tell which interface carries this connection", lanStatus.message);
    CHECK(CheckInterfaceStop(UnknownAddress(), interfaces, View("wan")).code == StatusCode::PERMISSION_DENIED);

    // 地址已知但没有接口承载时同样拒绝停用
    Arena secondArena(DEFAULT_CHUNK_BYTES, DEFAULT_MAX_BYTES);
    Array<GuardedInterface> secondInterfaces(secondArena);
    const ConnectionAddress secondAddress = MakeAddress("203.0.113.9", "198.51.100.7");
    CHECK(ParseGuardedInterfaces(secondArena, View(DUMP_JSON), secondAddress, secondInterfaces).IsOk());
    const Status secondLanStatus = CheckInterfaceStop(secondAddress, secondInterfaces, View("lan"));
    CHECK(secondLanStatus.code == StatusCode::PERMISSION_DENIED);
    CHECK_TEXT("cannot tell which interface carries this connection", secondLanStatus.message);
}

TEST_CASE(NetworkGuardInterfaceReplyErrors)
{
    Arena arena(DEFAULT_CHUNK_BYTES, DEFAULT_MAX_BYTES);
    Array<GuardedInterface> interfaces(arena);
    const ConnectionAddress address = MakeAddress("192.168.1.1", "198.51.100.7");
    Status status = ParseGuardedInterfaces(arena, View("{\"interfaces\":[]}"), address, interfaces);
    CHECK(status.code == StatusCode::INTERNAL);
    CHECK_TEXT("unexpected netifd reply", status.message);
    status = ParseGuardedInterfaces(arena, View("not json"), address, interfaces);
    CHECK(status.code == StatusCode::INTERNAL);
    CHECK_TEXT("unexpected netifd reply", status.message);
    status = ParseGuardedInterfaces(arena, View("{\"interface\":{}}"), address, interfaces);
    CHECK(status.code == StatusCode::INTERNAL);
    CHECK_TEXT("unexpected netifd reply", status.message);
    CHECK_UINT(0, interfaces.Count());
}

TEST_CASE(NetworkGuardFindConnectionAddressEnvironment)
{
    // 保存并恢复原来的 SSH_CONNECTION
    const char* const previous = getenv(SSH_CONNECTION_NAME);
    char savedText[1024];
    bool hadPrevious = false;
    savedText[0] = '\0';
    if (previous != nullptr) {
        const size_t savedLength = strlen(previous);
        if (savedLength < sizeof(savedText)) {
            memcpy(savedText, previous, savedLength + 1);
            hadPrevious = true;
        }
    }

    Arena arena(DEFAULT_CHUNK_BYTES, DEFAULT_MAX_BYTES);
    ConnectionAddress address;
    CHECK(setenv(SSH_CONNECTION_NAME, "198.51.100.7 52341 192.168.1.1 22", 1) == 0);
    Status status = FindConnectionAddress(arena, address);
    CHECK(status.IsOk());
    CHECK(address.isKnown);
    CHECK(address.localAddress.Equals(View("192.168.1.1")));
    CHECK(address.remoteAddress.Equals(View("198.51.100.7")));

    arena.Reset();
    CHECK(setenv(SSH_CONNECTION_NAME, "198.51.100.7 52341 fd00::1 22", 1) == 0);
    status = FindConnectionAddress(arena, address);
    CHECK(status.IsOk());
    CHECK(address.isKnown);
    CHECK(address.localAddress.Equals(View("fd00::1")));

    arena.Reset();
    CHECK(setenv(SSH_CONNECTION_NAME, "198.51.100.7 52341 ::ffff:192.168.1.1 22", 1) == 0);
    status = FindConnectionAddress(arena, address);
    CHECK(status.IsOk());
    CHECK(address.isKnown);
    CHECK(address.localAddress.Equals(View("192.168.1.1")));

    // 格式错误时不继续去找套接字
    arena.Reset();
    CHECK(setenv(SSH_CONNECTION_NAME, "garbage", 1) == 0);
    status = FindConnectionAddress(arena, address);
    CHECK(status.IsOk());
    CHECK(!address.isKnown);

    arena.Reset();
    CHECK(setenv(SSH_CONNECTION_NAME, "198.51.100.7 0 192.168.1.1 22", 1) == 0);
    status = FindConnectionAddress(arena, address);
    CHECK(status.IsOk());
    CHECK(!address.isKnown);

    if (hadPrevious) {
        CHECK(setenv(SSH_CONNECTION_NAME, savedText, 1) == 0);
    } else {
        CHECK(unsetenv(SSH_CONNECTION_NAME) == 0);
    }
}

TEST_CASE(NetworkGuardFindConnectionAddressLoopbackSocket)
{
    // 没有环境变量时，本进程的回环 TCP 连接算作不知道
    const char* const previous = getenv(SSH_CONNECTION_NAME);
    if (previous != nullptr && previous[0] != '\0') {
        printf("SSH_CONNECTION is set; skipped the socket check\n");
        return;
    }
    CHECK(unsetenv(SSH_CONNECTION_NAME) == 0);

    int clientDescriptor = -1;
    int serverDescriptor = -1;
    int listenerDescriptor = -1;
    if (!MakeLoopbackSocketPair(clientDescriptor, serverDescriptor, listenerDescriptor)) {
        ClosePair(clientDescriptor, serverDescriptor, listenerDescriptor);
        printf("cannot create loopback sockets; skipped the socket check\n");
        return;
    }

    Arena arena(DEFAULT_CHUNK_BYTES, DEFAULT_MAX_BYTES);
    ConnectionAddress address;
    const Status status = FindConnectionAddress(arena, address);
    CHECK(status.IsOk());
    CHECK(!address.isKnown);
    CHECK_UINT(0, address.localAddress.length);

    ClosePair(clientDescriptor, serverDescriptor, listenerDescriptor);
}

TEST_CASE(NetworkGuardLoadFindsConnection)
{
    // 保存并恢复原来的 SSH_CONNECTION
    const char* const previous = getenv(SSH_CONNECTION_NAME);
    char savedText[1024];
    bool hadPrevious = false;
    savedText[0] = '\0';
    if (previous != nullptr) {
        const size_t savedLength = strlen(previous);
        if (savedLength < sizeof(savedText)) {
            memcpy(savedText, previous, savedLength + 1);
            hadPrevious = true;
        }
    }

    Arena arena(DEFAULT_CHUNK_BYTES, DEFAULT_MAX_BYTES);
    Array<GuardedInterface> interfaces(arena);
    ConnectionAddress address = UnknownAddress();
    CHECK(setenv(SSH_CONNECTION_NAME, "192.168.1.9 50000 192.168.1.1 22", 1) == 0);
    const int64_t deadlineMs = System::MonotonicMs() + 1000;
    // 有没有 ubus 都要先取出连接地址
    (void)LoadGuardedInterfaces(arena, deadlineMs, address, interfaces);
    CHECK(address.isKnown);
    CHECK(address.localAddress.Equals(View("192.168.1.1")));

    if (hadPrevious) {
        CHECK(setenv(SSH_CONNECTION_NAME, savedText, 1) == 0);
    } else {
        CHECK(unsetenv(SSH_CONNECTION_NAME) == 0);
    }
}
