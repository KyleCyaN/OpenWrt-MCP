// 连接失败说明单元测试：覆盖 8 种失败分支、端口差异、控制字符替换与无换行保证。
// SPDX-License-Identifier: GPL-3.0-only
#include "Server/ConnectionError.h"

#include "Base/Arena.h"
#include "Base/TextBuffer.h"
#include "Support/TestFramework.h"

namespace {

// 构造默认失败结构
Server::ConnectionFailure MakeFailure(const char* errorText, uint16_t port)
{
    Server::ConnectionFailure failure{};
    failure.errorText = Base::TextView::FromCString(errorText);
    failure.reason = Base::TextView{nullptr, 0};
    failure.hasExitCode = false;
    failure.exitCode = 0;
    failure.wasOnline = false;
    failure.target = Base::TextView::FromCString("root@192.168.1.1");
    failure.host = Base::TextView::FromCString("192.168.1.1");
    failure.port = port;
    return failure;
}

// 检查文本不含换行符
void CheckNoNewlines(Base::TextView text)
{
    for (size_t index = 0; index < text.length; ++index) {
        CHECK(text.data[index] != '\n');
        CHECK(text.data[index] != '\r');
    }
}

// 生成说明并返回 C 字符串
const char* Describe(Base::Arena& arena, const Server::ConnectionFailure& failure)
{
    Base::TextBuffer buffer(arena, 4096);
    Server::DescribeConnectionFailure(failure, buffer);
    CheckNoNewlines(buffer.View());
    const char* text = nullptr;
    CHECK(buffer.ToCString(text).IsOk());
    return text;
}

}

TEST_CASE(ConnectionError_AllEightBranches)
{
    Base::Arena arena(64 * 1024, 1024 * 1024);

    // 1. reason 不为空
    Server::ConnectionFailure f1 = MakeFailure("Permission denied", 22);
    f1.reason = Base::TextView::FromCString("router connection timed out waiting for hello");
    CHECK_TEXT("router connection timed out waiting for hello", Describe(arena, f1));

    // 2. 主机密钥变化（端口 22 与 2222）
    const char* hostKeyWarning =
        "@@@@@@@@@@@@@@@@@@@@@@@@@@@@@@@@@@@@@@@@@@@@@@@@@@@@@@@@@@@\n"
        "@    WARNING: REMOTE HOST IDENTIFICATION HAS CHANGED!     @\n"
        "@@@@@@@@@@@@@@@@@@@@@@@@@@@@@@@@@@@@@@@@@@@@@@@@@@@@@@@@@@@\n"
        "Host key verification failed.\n";
    CHECK_TEXT(
        "the router's identity (SSH host key) is not the one remembered from the first connection, "
        "so the connection was refused. This is expected after a reinstall or factory reset, "
        "or if another device now uses this address; otherwise it may be an attack. "
        "Ask the user to confirm it is the right device, and then to run: ssh-keygen -R 192.168.1.1",
        Describe(arena, MakeFailure(hostKeyWarning, 22)));
    CHECK_TEXT(
        "the router's identity (SSH host key) is not the one remembered from the first connection, "
        "so the connection was refused. This is expected after a reinstall or factory reset, "
        "or if another device now uses this address; otherwise it may be an attack. "
        "Ask the user to confirm it is the right device, and then to run: ssh-keygen -R \"[192.168.1.1]:2222\"",
        Describe(arena, MakeFailure("Host key verification failed.", 2222)));

    // 3. 认证失败（端口 22 与 2222）
    CHECK_TEXT(
        "SSH key login is not set up for root@192.168.1.1. Ask the user to add this computer's SSH public key "
        "on the router (LuCI: System > Administration > SSH Keys), and to check that 'ssh root@192.168.1.1' "
        "works without a password. Do not ask for the password.",
        Describe(arena, MakeFailure("root@192.168.1.1: Permission denied (publickey,password).", 22)));
    CHECK_TEXT(
        "SSH key login is not set up for root@192.168.1.1. Ask the user to add this computer's SSH public key "
        "on the router (LuCI: System > Administration > SSH Keys), and to check that 'ssh -p 2222 root@192.168.1.1' "
        "works without a password. Do not ask for the password.",
        Describe(arena, MakeFailure("Too many authentication failures", 2222)));

    // 4. Connection refused
    CHECK_TEXT(
        "the device answered but refused SSH on port 2222. Check that the SSH server is running there and that the port is right.",
        Describe(arena, MakeFailure("ssh: connect to host 192.168.1.1 port 2222: Connection refused", 2222)));

    // 5. 网络不可达 / 超时
    CHECK_TEXT(
        "the device did not answer. Check that the address is right, the device is on, and this computer is on the same network.",
        Describe(arena, MakeFailure("ssh: connect to host 192.168.1.1 port 22: Connection timed out", 22)));
    CHECK_TEXT(
        "the device did not answer. Check that the address is right, the device is on, and this computer is on the same network.",
        Describe(arena, MakeFailure("ssh: connect to host 192.168.1.1 port 22: No route to host", 22)));

    // 6. openwrt-mcp 未安装
    Server::ConnectionFailure f6 = MakeFailure("", 22);
    f6.hasExitCode = true;
    f6.exitCode = 127;
    CHECK_TEXT(
        "the device accepted the SSH login, but openwrt-mcp is not installed on it. "
        "Install the openwrt-mcp package on the router first.",
        Describe(arena, f6));
    CHECK_TEXT(
        "the device accepted the SSH login, but openwrt-mcp is not installed on it. "
        "Install the openwrt-mcp package on the router first.",
        Describe(arena, MakeFailure("ash: openwrt-mcp: not found", 22)));

    // 7. ssh 客户端过旧
    CHECK_TEXT(
        "the ssh client on this computer is too old. OpenSSH 7.6 or newer is needed.",
        Describe(arena, MakeFailure("command-line: line 0: Bad configuration option: strictHostKeyChecking", 22)));

    // 8. 其他未知错误、空输出、跳过 ** 行与控制字符替换
    CHECK_TEXT(
        "the SSH connection closed unexpectedly.",
        Describe(arena, MakeFailure("", 22)));
    CHECK_TEXT(
        "the SSH connection closed unexpectedly: kex_exchange_identification: banner?line.",
        Describe(arena, MakeFailure("kex_exchange_identification: banner\x01line\n** debug info\n", 22)));
}
