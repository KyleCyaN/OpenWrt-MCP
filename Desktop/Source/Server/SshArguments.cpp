// ssh 命令行参数构造：生成连接单台路由器并启动 openwrt-mcp stdio 的参数数组。
// SPDX-License-Identifier: GPL-3.0-only
#include "Server/SshArguments.h"

#include "Base/TextBuffer.h"

namespace Server {

namespace {

// 固定的 ssh -o 选项列表
const char* const SSH_OPTIONS[] = {
    "BatchMode=yes",
    "StrictHostKeyChecking=accept-new",
    "ConnectTimeout=5",
    "ServerAliveInterval=15",
    "ServerAliveCountMax=2",
    "ClearAllForwardings=yes",
    "ForwardAgent=no",
    "ForwardX11=no",
    "PermitLocalCommand=no",
    "ControlMaster=no",
    "ControlPath=none",
};

// 追加 C 字符串参数到数组
Base::Status PushCString(Base::Array<Base::TextView>& arguments, const char* text)
{
    return arguments.Push(Base::TextView::FromCString(text));
}

}

Base::Status BuildSshArguments(
    Base::Arena& arena,
    Base::TextView sshProgram,
    Base::TextView target,
    uint16_t port,
    Base::Array<Base::TextView>& arguments)
{
    if (target.length == 0 || target.data == nullptr || target.data[0] == '-' || port == 0) {
        return Base::Status::Fail(Base::StatusCode::INVALID_ARGUMENT, "invalid router target");
    }

    Base::Status status = arguments.Push(sshProgram);
    if (!status.IsOk()) {
        return status;
    }
    status = PushCString(arguments, "-T");
    if (!status.IsOk()) {
        return status;
    }

    const size_t optionCount = sizeof(SSH_OPTIONS) / sizeof(SSH_OPTIONS[0]);
    for (size_t index = 0; index < optionCount; ++index) {
        status = PushCString(arguments, "-o");
        if (!status.IsOk()) {
            return status;
        }
        status = PushCString(arguments, SSH_OPTIONS[index]);
        if (!status.IsOk()) {
            return status;
        }
    }

    Base::TextBuffer portBuffer(arena, 16);
    status = portBuffer.AppendUint64(static_cast<uint64_t>(port));
    if (!status.IsOk()) {
        return status;
    }

    status = PushCString(arguments, "-p");
    if (!status.IsOk()) {
        return status;
    }
    status = arguments.Push(portBuffer.View());
    if (!status.IsOk()) {
        return status;
    }
    status = PushCString(arguments, "--");
    if (!status.IsOk()) {
        return status;
    }
    status = arguments.Push(target);
    if (!status.IsOk()) {
        return status;
    }
    status = PushCString(arguments, "openwrt-mcp");
    if (!status.IsOk()) {
        return status;
    }
    return PushCString(arguments, "stdio");
}

}
