// 程序入口：初始化信号与系统日志，解析命令行并分派到对应的子命令。
// SPDX-License-Identifier: GPL-3.0-only

#include "Application/Commands.h"
#include "Application/Version.h"

#include <signal.h>
#include <stddef.h>
#include <stdio.h>
#include <sys/types.h>
#include <syslog.h>
#include <unistd.h>

namespace {
// 服务进程的配置所有者
const uid_t REQUIRED_OWNER = 0;

// 标准输入与标准输出描述符
const int STDIN_DESCRIPTOR = 0;
const int STDOUT_DESCRIPTOR = 1;

// 向 stdout 输出程序版本与一个换行符
int PrintVersion()
{
    char versionText[64];
    int written = snprintf(versionText, sizeof(versionText), "%s\n", Application::PROGRAM_VERSION);
    if (written < 0 || static_cast<size_t>(written) >= sizeof(versionText)) {
        return Application::EXIT_IO_FAILURE;
    }
    if (fwrite(versionText, 1, static_cast<size_t>(written), stdout) != static_cast<size_t>(written)) {
        return Application::EXIT_IO_FAILURE;
    }
    if (fflush(stdout) != 0) {
        return Application::EXIT_IO_FAILURE;
    }
    return 0;
}
}

int main(int argumentCount, char** arguments)
{
    // 忽略 SIGPIPE，避免对端关闭时进程被终止
    (void)signal(SIGPIPE, SIG_IGN);
    // 审计日志与运行信息统一写入系统日志，openlog 由主程序负责
    openlog("openwrt-mcp", LOG_PID, LOG_DAEMON);

    const Application::CommandLine commandLine =
        Application::ParseCommandLine(argumentCount, const_cast<const char* const*>(arguments));
    int exitCode = 0;
    switch (commandLine.kind) {
    case Application::CommandKind::STDIO:
        exitCode = Application::RunStdio(commandLine, REQUIRED_OWNER, STDIN_DESCRIPTOR, STDOUT_DESCRIPTOR);
        break;
    case Application::CommandKind::HTTP:
        exitCode = Application::RunHttp(commandLine, REQUIRED_OWNER);
        break;
    case Application::CommandKind::TOKEN:
        exitCode = Application::RunToken(commandLine, REQUIRED_OWNER);
        break;
    case Application::CommandKind::VERSION:
        exitCode = PrintVersion();
        break;
    case Application::CommandKind::INVALID:
    default:
        Application::PrintUsage();
        exitCode = Application::EXIT_USAGE;
        break;
    }
    closelog();
    return exitCode;
}
