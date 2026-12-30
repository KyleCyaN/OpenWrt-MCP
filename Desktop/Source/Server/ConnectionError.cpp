// 连接失败说明：把 ssh 错误输出和退出码翻译成给 AI 和用户看的英文提示。
// SPDX-License-Identifier: GPL-3.0-only
#include "Server/ConnectionError.h"

namespace Server {

namespace {

// 未知错误附带原文的最大字节数
const size_t MAX_ERROR_LINE_BYTES = 300;

// 判断 errorText 是否包含指定子串（区分大小写）
bool Contains(Base::TextView text, const char* needle)
{
    size_t position = 0;
    return text.Find(Base::TextView::FromCString(needle), position);
}

// 追加经过可见 ASCII 过滤的文本，不可见字符或非 ASCII 替换为 ?
void AppendSanitized(Base::TextBuffer& message, Base::TextView text, size_t maxBytes)
{
    const size_t limit = text.length < maxBytes ? text.length : maxBytes;
    for (size_t index = 0; index < limit; ++index) {
        const unsigned char byte = static_cast<unsigned char>(text.data[index]);
        if (byte >= 0x20 && byte <= 0x7E) {
            const char singleChar = static_cast<char>(byte);
            (void)message.Append(Base::TextView{&singleChar, 1});
        } else {
            (void)message.Append(Base::TextView::FromCString("?"));
        }
    }
}

// 提取最后一个非空且不以 ** 开头的行
Base::TextView FindLastUsefulLine(Base::TextView errorText)
{
    Base::TextView lastLine{nullptr, 0};
    size_t start = 0;
    for (size_t index = 0; index <= errorText.length; ++index) {
        if (index == errorText.length || errorText.data[index] == '\n' || errorText.data[index] == '\r') {
            if (index > start) {
                Base::TextView line = errorText.Slice(start, index - start).Trim();
                if (line.length > 0 && !line.StartsWith(Base::TextView::FromCString("**"))) {
                    lastLine = line;
                }
            }
            start = index + 1;
        }
    }
    return lastLine;
}

}

void DescribeConnectionFailure(const ConnectionFailure& failure, Base::TextBuffer& message)
{
    if (failure.reason.length > 0) {
        AppendSanitized(message, failure.reason, failure.reason.length);
        return;
    }

    if (Contains(failure.errorText, "REMOTE HOST IDENTIFICATION HAS CHANGED") ||
        Contains(failure.errorText, "Host key verification failed")) {
        (void)message.Append(Base::TextView::FromCString(
            "the router's identity (SSH host key) is not the one remembered from the first connection, "
            "so the connection was refused. This is expected after a reinstall or factory reset, "
            "or if another device now uses this address; otherwise it may be an attack. "
            "Ask the user to confirm it is the right device, and then to run: ssh-keygen -R "));
        if (failure.port == 22) {
            (void)message.Append(failure.host);
        } else {
            (void)message.Append(Base::TextView::FromCString("\"["));
            (void)message.Append(failure.host);
            (void)message.Append(Base::TextView::FromCString("]:"));
            (void)message.AppendUint64(static_cast<uint64_t>(failure.port));
            (void)message.Append(Base::TextView::FromCString("\""));
        }
        return;
    }

    if (Contains(failure.errorText, "Permission denied") ||
        Contains(failure.errorText, "Too many authentication failures")) {
        (void)message.Append(Base::TextView::FromCString("SSH key login is not set up for "));
        (void)message.Append(failure.target);
        (void)message.Append(Base::TextView::FromCString(
            ". Ask the user to add this computer's SSH public key on the router "
            "(LuCI: System > Administration > SSH Keys), and to check that 'ssh "));
        if (failure.port != 22) {
            (void)message.Append(Base::TextView::FromCString("-p "));
            (void)message.AppendUint64(static_cast<uint64_t>(failure.port));
            (void)message.Append(Base::TextView::FromCString(" "));
        }
        (void)message.Append(failure.target);
        (void)message.Append(Base::TextView::FromCString("' works without a password. Do not ask for the password."));
        return;
    }

    if (Contains(failure.errorText, "Connection refused")) {
        (void)message.Append(Base::TextView::FromCString("the device answered but refused SSH on port "));
        (void)message.AppendUint64(static_cast<uint64_t>(failure.port));
        (void)message.Append(Base::TextView::FromCString(
            ". Check that the SSH server is running there and that the port is right."));
        return;
    }

    if (Contains(failure.errorText, "timed out") ||
        Contains(failure.errorText, "No route to host") ||
        Contains(failure.errorText, "Network is unreachable") ||
        Contains(failure.errorText, "Host is down")) {
        (void)message.Append(Base::TextView::FromCString(
            "the device did not answer. Check that the address is right, "
            "the device is on, and this computer is on the same network."));
        return;
    }

    if ((failure.hasExitCode && failure.exitCode == 127) ||
        Contains(failure.errorText, "openwrt-mcp: not found") ||
        Contains(failure.errorText, "openwrt-mcp: command not found") ||
        Contains(failure.errorText, "openwrt-mcp: No such file")) {
        (void)message.Append(Base::TextView::FromCString(
            "the device accepted the SSH login, but openwrt-mcp is not installed on it. "
            "Install the openwrt-mcp package on the router first."));
        return;
    }

    if (Contains(failure.errorText, "Bad configuration option") ||
        Contains(failure.errorText, "unsupported option")) {
        (void)message.Append(Base::TextView::FromCString(
            "the ssh client on this computer is too old. OpenSSH 7.6 or newer is needed."));
        return;
    }

    (void)message.Append(Base::TextView::FromCString("the SSH connection closed unexpectedly"));
    const Base::TextView lastLine = FindLastUsefulLine(failure.errorText);
    if (lastLine.length > 0) {
        (void)message.Append(Base::TextView::FromCString(": "));
        AppendSanitized(message, lastLine, MAX_ERROR_LINE_BYTES);
    }
    (void)message.Append(Base::TextView::FromCString("."));
}

}
