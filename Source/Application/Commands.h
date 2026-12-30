// 主程序命令：解析命令行，并把各层组装成 stdio、http、token 与 version 四个子命令。
// SPDX-License-Identifier: GPL-3.0-only
#pragma once

#include "Base/Status.h"
#include "Base/TextBuffer.h"
#include "Policy/PolicyStore.h"

#include <sys/types.h>

namespace Application {

// 子命令种类：INVALID 表示命令行用法错误
enum class CommandKind { STDIO, HTTP, TOKEN, VERSION, INVALID };

// 解析后的命令行
struct CommandLine {
    CommandKind kind;
    const char* configDirectory;
    const char* bindAddress;
};

// 命令行用法错误的退出码
static const int EXIT_USAGE = 64;
// 读写失败的退出码
static const int EXIT_IO_FAILURE = 74;
// 配置错误或拒绝启动的退出码
static const int EXIT_CONFIG_FAILURE = 78;

// 解析命令行：arguments[0] 是程序名，arguments[1] 是子命令；用法错误时 kind 为 INVALID
CommandLine ParseCommandLine(int argumentCount, const char* const* arguments);

// 生成新令牌：64 个小写十六进制字符写入 tokenText，摘要写入配置；失败时调用者不得输出令牌
[[nodiscard]] Base::Status CreateToken(Policy::PolicyStore& store, Base::TextBuffer& tokenText);

// stdio 子命令：从 inputFd 读取、向 outputFd 写出，返回进程退出码
int RunStdio(const CommandLine& commandLine, uid_t requiredOwner, int inputFd, int outputFd);

// http 子命令：加载配置并启动 HTTP 服务，返回进程退出码
int RunHttp(const CommandLine& commandLine, uid_t requiredOwner);

// token 子命令：在交互终端中生成令牌并只输出一次，返回进程退出码
int RunToken(const CommandLine& commandLine, uid_t requiredOwner);

// 向 stderr 输出四个子命令与选项的用法
void PrintUsage();

}
