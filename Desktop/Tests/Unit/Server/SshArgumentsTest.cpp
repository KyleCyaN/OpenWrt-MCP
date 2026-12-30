// ssh 命令行参数单元测试：核对完整参数列表、端口、IPv6 目标与非法输入。
// SPDX-License-Identifier: GPL-3.0-only
#include "Server/SshArguments.h"

#include "Base/Arena.h"
#include "Base/Array.h"
#include "Base/TextBuffer.h"
#include "Support/TestFramework.h"

namespace {

// 核对第 index 个参数等于 expected
void CheckArgument(const Base::Array<Base::TextView>& arguments, size_t index, const char* expected)
{
    CHECK(index < arguments.Count());
    if (index >= arguments.Count()) {
        return;
    }
    CHECK(arguments.At(index).Equals(Base::TextView::FromCString(expected)));
}

}

TEST_CASE(SshArguments_Port22AndPort2222)
{
    Base::Arena arena(16 * 1024, 1024 * 1024);
    Base::Array<Base::TextView> args22(arena);
    const Base::Status status22 = Server::BuildSshArguments(
        arena,
        Base::TextView::FromCString("ssh"),
        Base::TextView::FromCString("root@192.168.1.1"),
        22,
        args22);
    CHECK(status22.IsOk());
    CHECK_UINT(30, args22.Count());
    CheckArgument(args22, 0, "ssh");
    CheckArgument(args22, 1, "-T");
    CheckArgument(args22, 2, "-o");
    CheckArgument(args22, 3, "BatchMode=yes");
    CheckArgument(args22, 4, "-o");
    CheckArgument(args22, 5, "StrictHostKeyChecking=accept-new");
    CheckArgument(args22, 6, "-o");
    CheckArgument(args22, 7, "ConnectTimeout=5");
    CheckArgument(args22, 8, "-o");
    CheckArgument(args22, 9, "ServerAliveInterval=15");
    CheckArgument(args22, 10, "-o");
    CheckArgument(args22, 11, "ServerAliveCountMax=2");
    CheckArgument(args22, 12, "-o");
    CheckArgument(args22, 13, "ClearAllForwardings=yes");
    CheckArgument(args22, 14, "-o");
    CheckArgument(args22, 15, "ForwardAgent=no");
    CheckArgument(args22, 16, "-o");
    CheckArgument(args22, 17, "ForwardX11=no");
    CheckArgument(args22, 18, "-o");
    CheckArgument(args22, 19, "PermitLocalCommand=no");
    CheckArgument(args22, 20, "-o");
    CheckArgument(args22, 21, "ControlMaster=no");
    CheckArgument(args22, 22, "-o");
    CheckArgument(args22, 23, "ControlPath=none");
    CheckArgument(args22, 24, "-p");
    CheckArgument(args22, 25, "22");
    CheckArgument(args22, 26, "--");
    CheckArgument(args22, 27, "root@192.168.1.1");
    CheckArgument(args22, 28, "openwrt-mcp");
    CheckArgument(args22, 29, "stdio");

    Base::Array<Base::TextView> args2222(arena);
    const Base::Status status2222 = Server::BuildSshArguments(
        arena,
        Base::TextView::FromCString("/usr/bin/ssh"),
        Base::TextView::FromCString("admin@2001:db8::1"),
        2222,
        args2222);
    CHECK(status2222.IsOk());
    CHECK_UINT(30, args2222.Count());
    CheckArgument(args2222, 0, "/usr/bin/ssh");
    CheckArgument(args2222, 25, "2222");
    CheckArgument(args2222, 27, "admin@2001:db8::1");
}

TEST_CASE(SshArguments_InvalidInputs)
{
    Base::Arena arena(16 * 1024, 1024 * 1024);
    Base::Array<Base::TextView> args(arena);

    const Base::Status dashStatus = Server::BuildSshArguments(
        arena,
        Base::TextView::FromCString("ssh"),
        Base::TextView::FromCString("-oProxyCommand=bad"),
        22,
        args);
    CHECK(!dashStatus.IsOk());
    CHECK_INT(static_cast<int64_t>(Base::StatusCode::INVALID_ARGUMENT), static_cast<int64_t>(dashStatus.code));
    CHECK_TEXT("invalid router target", dashStatus.message);

    const Base::Status zeroPortStatus = Server::BuildSshArguments(
        arena,
        Base::TextView::FromCString("ssh"),
        Base::TextView::FromCString("root@router.lan"),
        0,
        args);
    CHECK(!zeroPortStatus.IsOk());
    CHECK_INT(static_cast<int64_t>(Base::StatusCode::INVALID_ARGUMENT), static_cast<int64_t>(zeroPortStatus.code));

    const Base::Status emptyTargetStatus = Server::BuildSshArguments(
        arena,
        Base::TextView::FromCString("ssh"),
        Base::TextView{nullptr, 0},
        22,
        args);
    CHECK(!emptyTargetStatus.IsOk());
    CHECK_INT(static_cast<int64_t>(Base::StatusCode::INVALID_ARGUMENT), static_cast<int64_t>(emptyTargetStatus.code));
}
