// 电脑端主程序：解析命令行参数，分发 version 与 stdio 子命令并启动按需连接的 MCP 服务。
// SPDX-License-Identifier: GPL-3.0-only
#include "Base/Arena.h"
#include "Base/Array.h"
#include "Base/Status.h"
#include "Base/TextBuffer.h"
#include "Base/TextView.h"
#include "Platform/Host.h"
#include "Platform/Stream.h"
#include "Server/LinkTable.h"
#include "Server/McpServer.h"

#include <stddef.h>
#include <stdint.h>

#ifndef OPENWRT_MCP_VERSION
#define OPENWRT_MCP_VERSION "0.1.0"
#endif

namespace {

const char* const USAGE_TEXT =
    "Usage: openwrt-mcp [OPTIONS] COMMAND\n"
    "\n"
    "Commands:\n"
    "  stdio               Run the MCP server for a local client\n"
    "  version             Show the version\n"
    "\n"
    "Options (before the command):\n"
    "  --allow-public      Also allow routers outside the local network\n"
    "  --ssh PROGRAM       Use this ssh program instead of the system one (full path)\n"
    "  --timeout SECONDS   How long to wait for one call, 5 to 3600 (default 120)\n";

const int EXIT_USAGE = 64;
const int EXIT_UNAVAILABLE = 69;

const uint32_t DEFAULT_TIMEOUT_SECONDS = 120;
const uint32_t MIN_TIMEOUT_SECONDS = 5;
const uint32_t MAX_TIMEOUT_SECONDS = 3600;
const uint64_t MIN_IDLE_MS = 1;
const uint64_t MAX_IDLE_MS = 600000;

// 向指定流写入文本
void WriteText(Platform::Stream stream, Base::TextView text)
{
    if (text.length > 0 && text.data != nullptr) {
        (void)Platform::WriteStream(stream, text.data, text.length);
    }
}

// 向标准错误输出错误原因和用法，返回 64
int PrintUsageError(Base::TextView reason)
{
    Platform::Stream err = Platform::StandardError();
    WriteText(err, Base::TextView::FromCString("openwrt-mcp: "));
    WriteText(err, reason);
    WriteText(err, Base::TextView::FromCString("\n"));
    WriteText(err, Base::TextView::FromCString(USAGE_TEXT));
    return EXIT_USAGE;
}

}

int main(int argumentCount, char** argumentValues)
{
    Base::Arena arena(8192, 262144);
    Base::Array<Base::TextView> arguments(arena);
    if (!Platform::ReadArguments(arena, argumentCount, argumentValues, arguments).IsOk()) {
        return PrintUsageError(Base::TextView::FromCString("cannot read arguments"));
    }

    if (arguments.Count() == 0) {
        return PrintUsageError(Base::TextView::FromCString("missing command"));
    }

    bool allowPublic = false;
    bool seenAllowPublic = false;
    bool seenSsh = false;
    bool seenTimeout = false;
    bool seenIdleMs = false;
    Base::TextView sshProgram{nullptr, 0};
    uint32_t timeoutSeconds = DEFAULT_TIMEOUT_SECONDS;
    uint64_t idleCloseMs = Server::IDLE_CLOSE_MS;

    size_t index = 0;
    while (index < arguments.Count()) {
        Base::TextView arg = arguments.At(index);
        if (!arg.StartsWith(Base::TextView::FromCString("--"))) {
            break;
        }
        if (arg.Equals(Base::TextView::FromCString("--allow-public"))) {
            if (seenAllowPublic) {
                return PrintUsageError(Base::TextView::FromCString("duplicate option: --allow-public"));
            }
            seenAllowPublic = true;
            allowPublic = true;
            index += 1;
        } else if (arg.Equals(Base::TextView::FromCString("--ssh"))) {
            if (seenSsh) {
                return PrintUsageError(Base::TextView::FromCString("duplicate option: --ssh"));
            }
            if (index + 1 >= arguments.Count()) {
                return PrintUsageError(Base::TextView::FromCString("--ssh requires a value"));
            }
            seenSsh = true;
            sshProgram = arguments.At(index + 1);
            if (sshProgram.length == 0) {
                return PrintUsageError(Base::TextView::FromCString("--ssh value cannot be empty"));
            }
            index += 2;
        } else if (arg.Equals(Base::TextView::FromCString("--timeout"))) {
            if (seenTimeout) {
                return PrintUsageError(Base::TextView::FromCString("duplicate option: --timeout"));
            }
            if (index + 1 >= arguments.Count()) {
                return PrintUsageError(Base::TextView::FromCString("--timeout requires a value"));
            }
            seenTimeout = true;
            uint64_t parsed = 0;
            if (!arguments.At(index + 1).ParseUint64(parsed) ||
                parsed < MIN_TIMEOUT_SECONDS || parsed > MAX_TIMEOUT_SECONDS) {
                return PrintUsageError(Base::TextView::FromCString("--timeout must be between 5 and 3600"));
            }
            timeoutSeconds = static_cast<uint32_t>(parsed);
            index += 2;
        } else if (arg.Equals(Base::TextView::FromCString("--idle-ms"))) {
            // 隐藏选项：仅用于测试空闲连接回收
            if (seenIdleMs) {
                return PrintUsageError(Base::TextView::FromCString("duplicate option: --idle-ms"));
            }
            if (index + 1 >= arguments.Count()) {
                return PrintUsageError(Base::TextView::FromCString("--idle-ms requires a value"));
            }
            seenIdleMs = true;
            uint64_t parsed = 0;
            if (!arguments.At(index + 1).ParseUint64(parsed) ||
                parsed < MIN_IDLE_MS || parsed > MAX_IDLE_MS) {
                return PrintUsageError(Base::TextView::FromCString("--idle-ms must be between 1 and 600000"));
            }
            idleCloseMs = parsed;
            index += 2;
        } else {
            Base::TextBuffer msg(arena, 256);
            (void)msg.Append(Base::TextView::FromCString("unknown option: "));
            (void)msg.Append(arg);
            return PrintUsageError(msg.View());
        }
    }

    if (index >= arguments.Count()) {
        return PrintUsageError(Base::TextView::FromCString("missing command"));
    }

    Base::TextView command = arguments.At(index);
    index += 1;

    if (index < arguments.Count()) {
        return PrintUsageError(Base::TextView::FromCString("unexpected extra argument"));
    }

    if (command.Equals(Base::TextView::FromCString("version"))) {
        Base::TextBuffer out(arena, 256);
        (void)out.Append(Base::TextView::FromCString("openwrt-mcp "));
        (void)out.Append(Base::TextView::FromCString(OPENWRT_MCP_VERSION));
        (void)out.Append(Base::TextView::FromCString("\n"));
        WriteText(Platform::StandardOutput(), out.View());
        return 0;
    }

    if (!command.Equals(Base::TextView::FromCString("stdio"))) {
        Base::TextBuffer msg(arena, 256);
        (void)msg.Append(Base::TextView::FromCString("unknown command: "));
        (void)msg.Append(command);
        return PrintUsageError(msg.View());
    }

    if (seenSsh) {
        if (!Platform::IsProgramFile(arena, sshProgram)) {
            WriteText(Platform::StandardError(), Base::TextView::FromCString("ssh program not found\n"));
            return EXIT_UNAVAILABLE;
        }
    } else {
        if (!Platform::FindSystemSsh(arena, sshProgram).IsOk()) {
            WriteText(Platform::StandardError(), Base::TextView::FromCString("ssh client not found. Install the OpenSSH client.\n"));
            return EXIT_UNAVAILABLE;
        }
    }

    Server::ServerSettings serverSettings{};
    serverSettings.sshProgram = sshProgram;
    serverSettings.version = OPENWRT_MCP_VERSION;
    serverSettings.allowPublic = allowPublic;
    serverSettings.callTimeoutSeconds = timeoutSeconds;
    serverSettings.idleCloseMs = idleCloseMs;

    Server::McpServer server(serverSettings, Platform::StandardInput(), Platform::StandardOutput());
    return server.Run();
}
