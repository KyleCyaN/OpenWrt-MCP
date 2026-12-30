// 主程序命令实现：命令行解析、令牌生成以及 stdio、http、token 三个子命令的组装。
// SPDX-License-Identifier: GPL-3.0-only

#include "Application/Commands.h"

#include "Application/Version.h"
#include "Base/Arena.h"
#include "Base/Random.h"
#include "Base/Sha256.h"
#include "Base/Status.h"
#include "Base/TextBuffer.h"
#include "Base/TextView.h"
#include "Policy/AuditLog.h"
#include "Policy/Policy.h"
#include "Policy/PolicyStore.h"
#include "Protocol/Dispatcher.h"
#include "Tools/Tool.h"
#include "Transport/Http/HttpServer.h"
#include "Transport/Stdio/StdioServer.h"

#include <errno.h>
#include <stddef.h>
#include <stdint.h>
#include <stdio.h>
#include <string.h>
#include <syslog.h>
#include <unistd.h>

namespace Application {

namespace {
// 保存配置的内存池参数
const size_t CONFIG_ARENA_CHUNK_BYTES = 4096;
const size_t CONFIG_ARENA_MAX_BYTES = 1048576;

// 默认配置目录
const char* const DEFAULT_CONFIG_DIRECTORY = "/etc/config";

// 令牌随机字节数：十六进制后正好是 64 个字符
const size_t TOKEN_RANDOM_BYTES = 32;

// 令牌文本的上限：64 个小写十六进制字符
const size_t TOKEN_TEXT_MAX_BYTES = 64;

// 程序名，用于 stderr 中的提示
const char* const PROGRAM_NAME = "openwrt-mcp";

// 子命令名
const char* const STDIO_COMMAND = "stdio";
const char* const HTTP_COMMAND = "http";
const char* const TOKEN_COMMAND = "token";
const char* const VERSION_COMMAND = "version";

// 选项名
const char* const CONFIG_DIR_OPTION = "--config-dir";
const char* const BIND_OPTION = "--bind";

// HTTP 服务启动失败的退出码
const int EXIT_START_FAILURE = 71;

// 提示文本
const char* const HTTP_DISABLED_MESSAGE = "the HTTP service is disabled; set openwrt-mcp.main.enabled to 1";
const char* const TERMINAL_REQUIRED_MESSAGE = "run this command in an interactive terminal";
const char* const TOKEN_SHOWN_ONCE_MESSAGE =
    "This token is shown only once. Any previous token no longer works.\n"
    "Restart the service to apply it: /etc/init.d/openwrt-mcp restart\n";

// 由常量文本构造视图的简写
Base::TextView View(const char* text)
{
    return Base::TextView::FromCString(text);
}

// 向 stderr 写出 "<程序名>: <message>\n"
void PrintFailure(const char* message)
{
    fprintf(stderr, "%s: %s\n", PROGRAM_NAME, message == nullptr ? "" : message);
}

// 把文本全部写到描述符；失败返回 false
bool WriteAll(int fd, const char* data, size_t length)
{
    size_t writtenBytes = 0;
    while (writtenBytes < length) {
        ssize_t result = write(fd, data + writtenBytes, length - writtenBytes);
        if (result > 0) {
            writtenBytes += static_cast<size_t>(result);
            continue;
        }
        if (result < 0 && errno == EINTR) {
            continue;
        }
        return false;
    }
    return true;
}

// 打印用法的一行
void PrintUsageLine(const char* text)
{
    fprintf(stderr, "%s\n", text);
}
}

CommandLine ParseCommandLine(int argumentCount, const char* const* arguments)
{
    CommandLine commandLine;
    commandLine.kind = CommandKind::INVALID;
    commandLine.configDirectory = DEFAULT_CONFIG_DIRECTORY;
    commandLine.bindAddress = nullptr;
    if (argumentCount < 2 || arguments == nullptr) {
        return commandLine;
    }
    const char* command = arguments[1];
    if (command == nullptr) {
        return commandLine;
    }
    if (strcmp(command, STDIO_COMMAND) == 0) {
        commandLine.kind = CommandKind::STDIO;
    } else if (strcmp(command, HTTP_COMMAND) == 0) {
        commandLine.kind = CommandKind::HTTP;
    } else if (strcmp(command, TOKEN_COMMAND) == 0) {
        commandLine.kind = CommandKind::TOKEN;
    } else if (strcmp(command, VERSION_COMMAND) == 0) {
        commandLine.kind = CommandKind::VERSION;
    } else {
        return commandLine;
    }

    // 选项位于子命令之后，顺序不限，各最多一次；每个选项带一个值，占两个参数
    bool configDirectorySeen = false;
    bool bindAddressSeen = false;
    for (int index = 2; index < argumentCount; index += 2) {
        const char* option = arguments[index];
        if (option == nullptr) {
            commandLine.kind = CommandKind::INVALID;
            return commandLine;
        }
        const bool isConfigOption = strcmp(option, CONFIG_DIR_OPTION) == 0;
        const bool isBindOption = strcmp(option, BIND_OPTION) == 0;
        if (!isConfigOption && !isBindOption) {
            // 未知参数
            commandLine.kind = CommandKind::INVALID;
            return commandLine;
        }
        if (isBindOption && commandLine.kind != CommandKind::HTTP) {
            // 子命令不支持 --bind
            commandLine.kind = CommandKind::INVALID;
            return commandLine;
        }
        if (isConfigOption && commandLine.kind == CommandKind::VERSION) {
            // version 不支持任何选项
            commandLine.kind = CommandKind::INVALID;
            return commandLine;
        }
        if (index + 1 >= argumentCount || arguments[index + 1] == nullptr) {
            // 缺少值
            commandLine.kind = CommandKind::INVALID;
            return commandLine;
        }
        const char* value = arguments[index + 1];
        if (value[0] == '\0') {
            // 值为空
            commandLine.kind = CommandKind::INVALID;
            return commandLine;
        }
        if (isConfigOption) {
            if (configDirectorySeen) {
                // 重复的选项
                commandLine.kind = CommandKind::INVALID;
                return commandLine;
            }
            configDirectorySeen = true;
            commandLine.configDirectory = value;
        } else {
            if (bindAddressSeen) {
                // 重复的选项
                commandLine.kind = CommandKind::INVALID;
                return commandLine;
            }
            bindAddressSeen = true;
            commandLine.bindAddress = value;
        }
    }
    return commandLine;
}

Base::Status CreateToken(Policy::PolicyStore& store, Base::TextBuffer& tokenText)
{
    // 取 32 字节随机数，转成 64 个小写十六进制字符作为令牌
    uint8_t randomBytes[TOKEN_RANDOM_BYTES];
    Base::Status status = Base::FillRandom(randomBytes, sizeof(randomBytes));
    if (!status.IsOk()) {
        // 随机源不可用：随机字节与令牌都在返回前清零
        explicit_bzero(randomBytes, sizeof(randomBytes));
        return status;
    }
    status = Base::AppendHex(tokenText, randomBytes, sizeof(randomBytes));
    explicit_bzero(randomBytes, sizeof(randomBytes));
    if (!status.IsOk()) {
        return status;
    }
    const Base::TextView token = tokenText.View();
    if (token.length != TOKEN_TEXT_MAX_BYTES) {
        return Base::Status::Fail(Base::StatusCode::INTERNAL, "token text is not 64 hex characters");
    }

    // 对 64 个字符的令牌文本计算摘要，不是对 32 字节原始数据
    uint8_t tokenHash[Base::SHA256_BYTES];
    Base::Sha256 hasher;
    hasher.Update(token.data, token.length);
    hasher.Finish(tokenHash);
    status = store.SaveTokenHash(tokenHash);
    memset(tokenHash, 0, sizeof(tokenHash));
    return status;
}

int RunStdio(const CommandLine& commandLine, uid_t requiredOwner, int inputFd, int outputFd)
{
    // 保存配置的内存池必须比策略存储活得久
    Base::Arena arena(CONFIG_ARENA_CHUNK_BYTES, CONFIG_ARENA_MAX_BYTES);
    Policy::AuditLog auditLog(Policy::WriteToSyslog, nullptr);
    Policy::PolicyStore store(commandLine.configDirectory, requiredOwner, auditLog);
    const Base::Status loadStatus = store.Load(arena);
    if (!loadStatus.IsOk()) {
        // 加载失败时向 stderr 写出原因
        PrintFailure(loadStatus.message);
        return EXIT_CONFIG_FAILURE;
    }
    // SSH 登录本身就是身份验证：stdio 不看 enabled 与令牌，但仍受授权白名单限制并写审计日志
    Protocol::Dispatcher dispatcher(store, Tools::TOOL_CATALOG, Tools::TOOL_COUNT, PROGRAM_VERSION);
    Transport::StdioServer server(inputFd, outputFd, dispatcher);
    return server.Run();
}

int RunHttp(const CommandLine& commandLine, uid_t requiredOwner)
{
    Base::Arena arena(CONFIG_ARENA_CHUNK_BYTES, CONFIG_ARENA_MAX_BYTES);
    Policy::AuditLog auditLog(Policy::WriteToSyslog, nullptr);
    Policy::PolicyStore store(commandLine.configDirectory, requiredOwner, auditLog);
    const Base::Status loadStatus = store.Load(arena);
    if (!loadStatus.IsOk()) {
        PrintFailure(loadStatus.message);
        return EXIT_CONFIG_FAILURE;
    }
    // 复制一份配置，给了 --bind 就替换监听地址
    Policy::ServerConfig serverConfig = store.Config();
    if (commandLine.bindAddress != nullptr) {
        serverConfig.bindAddress = View(commandLine.bindAddress);
    }
    if (!serverConfig.enabled) {
        PrintFailure(HTTP_DISABLED_MESSAGE);
        return EXIT_CONFIG_FAILURE;
    }
    Protocol::Dispatcher dispatcher(store, Tools::TOOL_CATALOG, Tools::TOOL_COUNT, PROGRAM_VERSION);
    Transport::HttpServer server(serverConfig, dispatcher);
    const Base::Status startStatus = server.Start();
    if (!startStatus.IsOk()) {
        PrintFailure(startStatus.message);
        if (startStatus.code == Base::StatusCode::PERMISSION_DENIED
            || startStatus.code == Base::StatusCode::INVALID_ARGUMENT) {
            return EXIT_CONFIG_FAILURE;
        }
        return EXIT_START_FAILURE;
    }
    // 实际监听的地址取最终使用的绑定地址，端口取实际端口
    const Base::TextView bindAddress = serverConfig.bindAddress;
    char addressText[64];
    size_t addressLength = bindAddress.length;
    if (addressLength >= sizeof(addressText)) {
        addressLength = sizeof(addressText) - 1;
    }
    if (addressLength > 0 && bindAddress.data != nullptr) {
        memcpy(addressText, bindAddress.data, addressLength);
    }
    addressText[addressLength] = '\0';
    char listeningMessage[128];
    snprintf(listeningMessage, sizeof(listeningMessage), "listening on %s port %u", addressText,
        static_cast<unsigned int>(server.BoundPort()));
    syslog(LOG_INFO, "%s", listeningMessage);
    return server.Run();
}

int RunToken(const CommandLine& commandLine, uid_t requiredOwner)
{
    // stdout 不是终端时不加载配置，也不生成令牌
    if (isatty(STDOUT_FILENO) == 0) {
        PrintFailure(TERMINAL_REQUIRED_MESSAGE);
        return EXIT_USAGE;
    }
    // 令牌文本放在内存池里，随机字节与令牌在返回前清零
    Base::Arena arena(CONFIG_ARENA_CHUNK_BYTES, CONFIG_ARENA_MAX_BYTES);
    Policy::AuditLog auditLog(Policy::WriteToSyslog, nullptr);
    Policy::PolicyStore store(commandLine.configDirectory, requiredOwner, auditLog);
    const Base::Status loadStatus = store.Load(arena);
    if (!loadStatus.IsOk()) {
        PrintFailure(loadStatus.message);
        return EXIT_CONFIG_FAILURE;
    }
    Base::TextBuffer tokenText(arena, TOKEN_TEXT_MAX_BYTES);
    const Base::Status createStatus = CreateToken(store, tokenText);
    if (!createStatus.IsOk()) {
        // 失败时不输出令牌
        PrintFailure(createStatus.message);
        // TextBuffer 的内容存放在内存池里，View().data 指向池内内存；
        // 为了不让令牌残留在内存池中被复用或转储，这里去掉 const 后清零。
        const Base::TextView token = tokenText.View();
        if (token.data != nullptr && token.length > 0) {
            explicit_bzero(const_cast<char*>(token.data), token.length);
        }
        return EXIT_IO_FAILURE;
    }
    // stdout 只输出令牌与一个换行符，其余提示写到 stderr
    const Base::TextView token = tokenText.View();
    const bool written = WriteAll(STDOUT_FILENO, token.data, token.length) && WriteAll(STDOUT_FILENO, "\n", 1);
    if (!written) {
        PrintFailure("cannot write the token to the terminal");
    } else {
        (void)fputs(TOKEN_SHOWN_ONCE_MESSAGE, stderr);
    }
    // 返回前清零内存池里的令牌文本
    if (token.data != nullptr && token.length > 0) {
        explicit_bzero(const_cast<char*>(token.data), token.length);
    }
    return written ? 0 : EXIT_IO_FAILURE;
}

void PrintUsage()
{
    PrintUsageLine("usage: openwrt-mcp <command> [options]");
    PrintUsageLine("commands:");
    PrintUsageLine("  stdio    read MCP messages from stdin and write responses to stdout");
    PrintUsageLine("  http     run the HTTP service on the configured address and port");
    PrintUsageLine("  token    generate a new access token and print it once");
    PrintUsageLine("  version  print the program version");
    PrintUsageLine("options:");
    PrintUsageLine("  --config-dir <directory>  configuration directory, default /etc/config (stdio, http, token)");
    PrintUsageLine("  --bind <address>          bind address, overrides the configured address (http only)");
}

}
