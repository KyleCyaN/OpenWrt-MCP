// 主程序命令的单元测试：命令行解析、令牌生成、stdio 全链路与 http、token 的失败路径。
// SPDX-License-Identifier: GPL-3.0-only

#include "Support/TestFramework.h"

#include "Application/Commands.h"
#include "Base/Arena.h"
#include "Base/Sha256.h"
#include "Base/Status.h"
#include "Base/TextBuffer.h"
#include "Base/TextView.h"
#include "Json/JsonValue.h"
#include "Policy/AuditLog.h"
#include "Policy/PolicyStore.h"

#include <errno.h>
#include <fcntl.h>
#include <poll.h>
#include <signal.h>
#include <stddef.h>
#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/stat.h>
#include <sys/types.h>
#include <sys/wait.h>
#include <time.h>
#include <unistd.h>

using Application::CommandKind;
using Application::CommandLine;
using Base::Arena;
using Base::Status;
using Base::StatusCode;
using Base::TextBuffer;
using Base::TextView;
using Json::JsonDocument;
using Json::JsonType;
using Json::JsonValue;
using Policy::AuditLog;
using Policy::PolicyStore;

namespace {
// 内存池参数，与主程序一致
const size_t CONFIG_ARENA_CHUNK_BYTES = 4096;
const size_t CONFIG_ARENA_MAX_BYTES = 1048576;

// 保存令牌文本的上限：64 个小写十六进制字符
const size_t TOKEN_TEXT_MAX_BYTES = 64;

// 配置文件权限
const mode_t CONFIG_FILE_MODE = 0600;

// 子进程读写缓冲与响应的上限
const size_t IO_BUFFER_BYTES = 4096;
const size_t MAX_RESPONSE_BYTES = 4194304;

// 等待子进程响应的时间
const int RESPONSE_WAIT_MS = 15000;

// 只有版本号的配置文本
const char* const BASE_CONFIG =
    "config server 'main'\n"
    "    option config_version '1'\n";

// 启用 HTTP 的配置文本
const char* const HTTP_ENABLED_CONFIG =
    "config server 'main'\n"
    "    option config_version '1'\n"
    "    option enabled '1'\n";

// 由常量文本构造视图的简写
TextView View(const char* text)
{
    return TextView::FromCString(text);
}

// 当前单调时刻（毫秒）
int64_t NowMs()
{
    struct timespec now;
    clock_gettime(CLOCK_MONOTONIC, &now);
    return static_cast<int64_t>(now.tv_sec) * 1000 + static_cast<int64_t>(now.tv_nsec / 1000000);
}

// 临时目录：在 /tmp 下创建，析构时删除配置文件与目录
class TempDirectory {
public:
    TempDirectory() { path[0] = '\0'; }
    ~TempDirectory() { Remove(); }

    // 创建目录，失败返回 false
    bool Create()
    {
        char buffer[256];
        memset(buffer, 0, sizeof(buffer));
        snprintf(buffer, sizeof(buffer), "/tmp/openwrt-mcp-commands-XXXXXX");
        char* created = mkdtemp(buffer);
        if (created == nullptr) {
            return false;
        }
        snprintf(path, sizeof(path), "%s", created);
        return true;
    }

    // 拼出配置文件的路径
    void ConfigPath(char* output, size_t outputBytes) const
    {
        snprintf(output, outputBytes, "%s/%s", path, "openwrt-mcp");
    }

    // 写入配置文件并设权限，失败返回 false
    bool WriteConfig(const char* content, mode_t mode)
    {
        char configPath[512];
        ConfigPath(configPath, sizeof(configPath));
        unlink(configPath);
        int descriptor = open(configPath, O_WRONLY | O_CREAT | O_TRUNC, mode);
        if (descriptor < 0) {
            return false;
        }
        size_t length = strlen(content);
        ssize_t written = write(descriptor, content, length);
        close(descriptor);
        if (written < 0 || static_cast<size_t>(written) != length) {
            return false;
        }
        return chmod(configPath, mode) == 0;
    }

    // 读取配置文件内容到 buffer；返回读到的字节数，失败返回 0
    size_t ReadConfig(char* buffer, size_t capacity) const
    {
        char configPath[512];
        ConfigPath(configPath, sizeof(configPath));
        FILE* file = fopen(configPath, "rb");
        if (file == nullptr) {
            return 0;
        }
        size_t total = fread(buffer, 1, capacity - 1, file);
        fclose(file);
        buffer[total] = '\0';
        return total;
    }

    // 删除临时目录及其中的配置文件
    void Remove()
    {
        if (path[0] == '\0') {
            return;
        }
        char configPath[512];
        ConfigPath(configPath, sizeof(configPath));
        unlink(configPath);
        rmdir(path);
        path[0] = '\0';
    }

    const char* Path() const { return path; }

private:
    char path[256];
};

// 命令行解析的简写：argv 以程序名开头
CommandLine Parse(const char* const* arguments, int argumentCount)
{
    return Application::ParseCommandLine(argumentCount, arguments);
}

// 等待描述符可读；返回 false 表示超时或出错
bool WaitReadable(int fd, int timeoutMs)
{
    int64_t deadlineMs = NowMs() + timeoutMs;
    for (;;) {
        int64_t remaining = deadlineMs - NowMs();
        if (remaining <= 0) {
            return false;
        }
        struct pollfd descriptor;
        descriptor.fd = fd;
        descriptor.events = POLLIN;
        descriptor.revents = 0;
        int ready = poll(&descriptor, 1, static_cast<int>(remaining));
        if (ready > 0) {
            return true;
        }
        if (ready < 0 && errno != EINTR) {
            return false;
        }
    }
}

// 把全部字节写到描述符
bool SendAll(int fd, const char* data, size_t length)
{
    size_t sent = 0;
    while (sent < length) {
        ssize_t written = write(fd, data + sent, length - sent);
        if (written > 0) {
            sent += static_cast<size_t>(written);
            continue;
        }
        if (written < 0 && errno == EINTR) {
            continue;
        }
        return false;
    }
    return true;
}

// 读取一行（到换行符为止，不含换行符）；超时或输入结束返回 false
bool ReadLine(int fd, char* buffer, size_t capacity, int timeoutMs)
{
    size_t length = 0;
    int64_t deadlineMs = NowMs() + timeoutMs;
    while (length + 1 < capacity) {
        int64_t remaining = deadlineMs - NowMs();
        if (remaining <= 0) {
            return false;
        }
        if (!WaitReadable(fd, static_cast<int>(remaining))) {
            continue;
        }
        char received = 0;
        ssize_t result = read(fd, &received, 1);
        if (result == 0) {
            return false;
        }
        if (result < 0) {
            if (errno == EINTR) {
                continue;
            }
            return false;
        }
        if (received == '\n') {
            buffer[length] = '\0';
            return true;
        }
        buffer[length] = received;
        ++length;
    }
    buffer[length] = '\0';
    return false;
}

// 读取到输入结束为止的全部字节；返回字节数
size_t ReadUntilEnd(int fd, char* buffer, size_t capacity, int timeoutMs)
{
    int64_t deadlineMs = NowMs() + timeoutMs;
    size_t total = 0;
    while (total + 1 < capacity) {
        int64_t remaining = deadlineMs - NowMs();
        if (remaining <= 0) {
            break;
        }
        if (!WaitReadable(fd, static_cast<int>(remaining))) {
            continue;
        }
        ssize_t received = read(fd, buffer + total, capacity - 1 - total);
        if (received <= 0) {
            if (received < 0 && errno == EINTR) {
                continue;
            }
            break;
        }
        total += static_cast<size_t>(received);
    }
    buffer[total] = '\0';
    return total;
}

// 回收子进程并返回退出码；被信号结束返回 -1，回收失败返回 -2，超时返回 -3
// 每 10 毫秒查询一次，最长等待 RESPONSE_WAIT_MS 毫秒；超时时结束并回收子进程
int WaitChildExit(pid_t childPid)
{
    int status = 0;
    int64_t deadlineMs = NowMs() + RESPONSE_WAIT_MS;
    for (;;) {
        pid_t reaped = waitpid(childPid, &status, WNOHANG);
        if (reaped == childPid) {
            if (!WIFEXITED(status)) {
                return -1;
            }
            return WEXITSTATUS(status);
        }
        if (reaped < 0 && errno != EINTR) {
            return -2;
        }
        if (NowMs() >= deadlineMs) {
            // 到时限仍未结束：结束并回收子进程
            kill(childPid, SIGKILL);
            for (;;) {
                reaped = waitpid(childPid, &status, 0);
                if (reaped >= 0 || errno != EINTR) {
                    break;
                }
            }
            return -3;
        }
        struct timespec waitTime;
        waitTime.tv_sec = 0;
        waitTime.tv_nsec = 10 * 1000000;
        nanosleep(&waitTime, nullptr);
    }
}

// 在子进程中运行一个命令函数，返回子进程号；失败返回 -1
// parentInputFd 与 parentOutputFd 是父进程持有的管道端，子进程在运行前关闭，避免父进程读不到输入结束
pid_t RunInChild(int (*runFunction)(const char* configDirectory, int inputFd, int outputFd), const char* configDirectory, int inputFd, int outputFd,
    int parentInputFd, int parentOutputFd)
{
    pid_t childPid = fork();
    if (childPid < 0) {
        return -1;
    }
    if (childPid == 0) {
        signal(SIGPIPE, SIG_IGN);
        if (parentInputFd >= 0) {
            close(parentInputFd);
        }
        if (parentOutputFd >= 0) {
            close(parentOutputFd);
        }
        _exit(runFunction(configDirectory, inputFd, outputFd));
    }
    return childPid;
}

// 子进程中运行的 RunStdio：返回 RunStdio 的结果
int RunStdioInChild(const char* configDirectory, int inputFd, int outputFd)
{
    CommandLine commandLine;
    commandLine.kind = CommandKind::STDIO;
    commandLine.configDirectory = configDirectory;
    commandLine.bindAddress = nullptr;
    return Application::RunStdio(commandLine, getuid(), inputFd, outputFd);
}

// 子进程中运行的 RunHttp：返回 RunHttp 的结果
int RunHttpInChild(const char* configDirectory, int inputFd, int outputFd)
{
    (void)inputFd;
    (void)outputFd;
    CommandLine commandLine;
    commandLine.kind = CommandKind::HTTP;
    commandLine.configDirectory = configDirectory;
    commandLine.bindAddress = nullptr;
    return Application::RunHttp(commandLine, getuid());
}

// 子进程中运行的带 --bind 的 RunHttp：监听地址固定为 0.0.0.0
int RunHttpWildcardInChild(const char* configDirectory, int inputFd, int outputFd)
{
    (void)inputFd;
    (void)outputFd;
    CommandLine commandLine;
    commandLine.kind = CommandKind::HTTP;
    commandLine.configDirectory = configDirectory;
    commandLine.bindAddress = "0.0.0.0";
    return Application::RunHttp(commandLine, getuid());
}

// 子进程中运行的 RunToken：stdout 换成输出管道，不是终端
int RunTokenInChild(const char* configDirectory, int inputFd, int outputFd)
{
    (void)inputFd;
    if (dup2(outputFd, STDOUT_FILENO) < 0) {
        return 1;
    }
    CommandLine commandLine;
    commandLine.kind = CommandKind::TOKEN;
    commandLine.configDirectory = configDirectory;
    commandLine.bindAddress = nullptr;
    return Application::RunToken(commandLine, getuid());
}

// 读取 JSON 成员的文本；取不到返回 false
bool GetTextMember(const JsonValue& object, const char* name, TextView& value)
{
    JsonValue member;
    if (!object.FindMember(name, member)) {
        return false;
    }
    return member.GetText(value);
}

// 读取 JSON 成员的布尔值；取不到返回 false
bool GetBoolMember(const JsonValue& object, const char* name, bool& value)
{
    JsonValue member;
    if (!object.FindMember(name, member)) {
        return false;
    }
    return member.GetBool(value);
}

// 在 buffer 末尾追加一段文本；放不下时返回 false
bool AppendTextTo(char* buffer, size_t capacity, size_t& used, const char* text)
{
    size_t length = strlen(text);
    if (used + length + 1 > capacity) {
        return false;
    }
    memcpy(buffer + used, text, length);
    used += length;
    buffer[used] = '\0';
    return true;
}

// 追加一条新版请求行：带完整 _meta 与可选的额外参数
bool AppendNewRequest(char* buffer, size_t capacity, size_t& used, const char* idText, const char* method, const char* extraParams,
    const char* extraMeta)
{
    char head[1024];
    snprintf(head, sizeof(head),
        "{\"jsonrpc\":\"2.0\",\"id\":%s,\"method\":\"%s\",\"params\":{\"_meta\":{"
        "\"io.modelcontextprotocol/protocolVersion\":\"2026-07-28\","
        "\"io.modelcontextprotocol/clientCapabilities\":{},"
        "\"io.modelcontextprotocol/clientInfo\":{\"name\":\"commands-test\"}%s}%s}}\n",
        idText, method, extraMeta == nullptr ? "" : extraMeta, extraParams == nullptr ? "" : extraParams);
    return AppendTextTo(buffer, capacity, used, head);
}
}

TEST_CASE(CommandsParseSubcommands)
{
    // 四个子命令与默认选项
    const char* const stdioArguments[] = {"openwrt-mcp", "stdio"};
    CommandLine stdioLine = Parse(stdioArguments, 2);
    CHECK(stdioLine.kind == CommandKind::STDIO);
    CHECK_TEXT("/etc/config", stdioLine.configDirectory);
    CHECK(stdioLine.bindAddress == nullptr);

    const char* const httpArguments[] = {"openwrt-mcp", "http"};
    CommandLine httpLine = Parse(httpArguments, 2);
    CHECK(httpLine.kind == CommandKind::HTTP);
    CHECK_TEXT("/etc/config", httpLine.configDirectory);
    CHECK(httpLine.bindAddress == nullptr);

    const char* const tokenArguments[] = {"openwrt-mcp", "token"};
    CommandLine tokenLine = Parse(tokenArguments, 2);
    CHECK(tokenLine.kind == CommandKind::TOKEN);
    CHECK_TEXT("/etc/config", tokenLine.configDirectory);
    CHECK(tokenLine.bindAddress == nullptr);

    const char* const versionArguments[] = {"openwrt-mcp", "version"};
    CommandLine versionLine = Parse(versionArguments, 2);
    CHECK(versionLine.kind == CommandKind::VERSION);
    CHECK_TEXT("/etc/config", versionLine.configDirectory);
    CHECK(versionLine.bindAddress == nullptr);

    // http 两个选项的两种顺序
    const char* const bindFirst[] = {"openwrt-mcp", "http", "--bind", "192.168.1.1", "--config-dir", "/tmp/x"};
    CommandLine bindFirstLine = Parse(bindFirst, 6);
    CHECK(bindFirstLine.kind == CommandKind::HTTP);
    CHECK_TEXT("/tmp/x", bindFirstLine.configDirectory);
    CHECK_TEXT("192.168.1.1", bindFirstLine.bindAddress);

    const char* const configFirst[] = {"openwrt-mcp", "http", "--config-dir", "/tmp/x", "--bind", "192.168.1.1"};
    CommandLine configFirstLine = Parse(configFirst, 6);
    CHECK(configFirstLine.kind == CommandKind::HTTP);
    CHECK_TEXT("/tmp/x", configFirstLine.configDirectory);
    CHECK_TEXT("192.168.1.1", configFirstLine.bindAddress);

    // 其他子命令只接受 --config-dir
    const char* const stdioConfig[] = {"openwrt-mcp", "stdio", "--config-dir", "/tmp/x"};
    CommandLine stdioConfigLine = Parse(stdioConfig, 4);
    CHECK(stdioConfigLine.kind == CommandKind::STDIO);
    CHECK_TEXT("/tmp/x", stdioConfigLine.configDirectory);

    const char* const tokenConfig[] = {"openwrt-mcp", "token", "--config-dir", "/tmp/x"};
    CommandLine tokenConfigLine = Parse(tokenConfig, 4);
    CHECK(tokenConfigLine.kind == CommandKind::TOKEN);
    CHECK_TEXT("/tmp/x", tokenConfigLine.configDirectory);
}

TEST_CASE(CommandsParseInvalid)
{
    // 没有参数
    const char* const noArguments[] = {"openwrt-mcp"};
    CHECK(Parse(noArguments, 1).kind == CommandKind::INVALID);

    // 未知参数
    const char* const unknown[] = {"openwrt-mcp", "unknown"};
    CHECK(Parse(unknown, 2).kind == CommandKind::INVALID);

    // 非 http 子命令带 --bind
    const char* const stdioBind[] = {"openwrt-mcp", "stdio", "--bind", "x"};
    CHECK(Parse(stdioBind, 4).kind == CommandKind::INVALID);
    const char* const tokenBind[] = {"openwrt-mcp", "token", "--bind", "x"};
    CHECK(Parse(tokenBind, 4).kind == CommandKind::INVALID);
    const char* const versionBind[] = {"openwrt-mcp", "version", "--bind", "x"};
    CHECK(Parse(versionBind, 4).kind == CommandKind::INVALID);

    // 缺少值
    const char* const bindMissing[] = {"openwrt-mcp", "http", "--bind"};
    CHECK(Parse(bindMissing, 3).kind == CommandKind::INVALID);
    const char* const configMissing[] = {"openwrt-mcp", "stdio", "--config-dir"};
    CHECK(Parse(configMissing, 3).kind == CommandKind::INVALID);

    // 值为空
    const char* const bindEmpty[] = {"openwrt-mcp", "http", "--bind", ""};
    CHECK(Parse(bindEmpty, 4).kind == CommandKind::INVALID);
    const char* const configEmpty[] = {"openwrt-mcp", "stdio", "--config-dir", ""};
    CHECK(Parse(configEmpty, 4).kind == CommandKind::INVALID);

    // 重复的选项
    const char* const duplicateBind[] = {"openwrt-mcp", "http", "--bind", "1.2.3.4", "--bind", "5.6.7.8"};
    CHECK(Parse(duplicateBind, 6).kind == CommandKind::INVALID);
    const char* const duplicateConfig[] = {"openwrt-mcp", "stdio", "--config-dir", "/tmp/a", "--config-dir", "/tmp/b"};
    CHECK(Parse(duplicateConfig, 6).kind == CommandKind::INVALID);

    // version 不支持选项
    const char* const versionConfig[] = {"openwrt-mcp", "version", "--config-dir", "x"};
    CHECK(Parse(versionConfig, 4).kind == CommandKind::INVALID);

    // 多出的位置参数
    const char* const stdioExtra[] = {"openwrt-mcp", "stdio", "extra"};
    CHECK(Parse(stdioExtra, 3).kind == CommandKind::INVALID);
}

TEST_CASE(CommandsCreateToken)
{
    TempDirectory directory;
    CHECK(directory.Create());
    CHECK(directory.WriteConfig(BASE_CONFIG, CONFIG_FILE_MODE));

    AuditLog auditLog(Policy::WriteToSyslog, nullptr);
    PolicyStore store(directory.Path(), getuid(), auditLog);
    Arena arena(CONFIG_ARENA_CHUNK_BYTES, CONFIG_ARENA_MAX_BYTES);
    CHECK(store.Load(arena).IsOk());

    // 第一次生成令牌：64 个小写十六进制字符
    Arena tokenArena(CONFIG_ARENA_CHUNK_BYTES, CONFIG_ARENA_MAX_BYTES);
    TextBuffer firstToken(tokenArena, TOKEN_TEXT_MAX_BYTES);
    CHECK(Application::CreateToken(store, firstToken).IsOk());
    const TextView firstText = firstToken.View();
    CHECK_UINT(64, firstText.length);
    bool allHex = firstText.length == 64;
    for (size_t index = 0; index < firstText.length; ++index) {
        const char character = firstText.data[index];
        const bool isDigit = character >= '0' && character <= '9';
        const bool isLowerHex = character >= 'a' && character <= 'f';
        if (!isDigit && !isLowerHex) {
            allHex = false;
        }
    }
    CHECK(allHex);

    // 摘要等于对这 64 个字符计算的 SHA-256
    uint8_t expectedHash[Base::SHA256_BYTES];
    Base::Sha256 hasher;
    hasher.Update(firstText.data, firstText.length);
    hasher.Finish(expectedHash);
    CHECK(store.Load(arena).IsOk());
    CHECK(store.Config().hasToken);
    CHECK(memcmp(expectedHash, store.Config().tokenHash, Base::SHA256_BYTES) == 0);

    // 配置文件里找不到令牌原文
    char* configContent = static_cast<char*>(malloc(8192));
    CHECK(configContent != nullptr);
    if (configContent != nullptr) {
        size_t contentLength = directory.ReadConfig(configContent, 8192);
        CHECK(contentLength > 0);
        char tokenText[65];
        memcpy(tokenText, firstText.data, 64);
        tokenText[64] = '\0';
        CHECK(strstr(configContent, tokenText) == nullptr);
        free(configContent);
    }

    // 两次生成的令牌不同
    TextBuffer secondToken(tokenArena, TOKEN_TEXT_MAX_BYTES);
    CHECK(Application::CreateToken(store, secondToken).IsOk());
    const TextView secondText = secondToken.View();
    CHECK_UINT(64, secondText.length);
    CHECK(!secondText.Equals(firstText));
}

TEST_CASE(CommandsRunStdioFullChain)
{
    TempDirectory directory;
    CHECK(directory.Create());
    CHECK(directory.WriteConfig(BASE_CONFIG, CONFIG_FILE_MODE));

    int inputPipe[2];
    int outputPipe[2];
    CHECK(pipe(inputPipe) == 0);
    CHECK(pipe(outputPipe) == 0);
    pid_t childPid = RunInChild(RunStdioInChild, directory.Path(), inputPipe[0], outputPipe[1],
        inputPipe[1], outputPipe[0]);
    CHECK(childPid > 0);
    if (childPid > 0) {
        close(inputPipe[0]);
        close(outputPipe[1]);

        // 三行请求：新版 server/discover、旧版 initialize、新版 tools/call system_info
        char* requestLines = static_cast<char*>(malloc(MAX_RESPONSE_BYTES));
        CHECK(requestLines != nullptr);
        if (requestLines != nullptr) {
            size_t requestLength = 0;
            requestLines[0] = '\0';
            CHECK(AppendNewRequest(requestLines, MAX_RESPONSE_BYTES, requestLength, "1", "server/discover", nullptr, nullptr));
            CHECK(AppendTextTo(requestLines, MAX_RESPONSE_BYTES, requestLength,
                "{\"jsonrpc\":\"2.0\",\"id\":2,\"method\":\"initialize\",\"params\":{\"protocolVersion\":\"2025-06-18\","
                "\"clientInfo\":{\"name\":\"commands-test\"}}}\n"));
            CHECK(AppendNewRequest(requestLines, MAX_RESPONSE_BYTES, requestLength, "3", "tools/call",
                ",\"name\":\"system_info\",\"arguments\":{}", nullptr));
            CHECK(SendAll(inputPipe[1], requestLines, requestLength));
            free(requestLines);
        }
        CHECK(close(inputPipe[1]) == 0);

        char* response = static_cast<char*>(malloc(MAX_RESPONSE_BYTES));
        CHECK(response != nullptr);
        if (response != nullptr) {
            // 第一行：新版 server/discover 的结果含 supportedVersions
            bool received = ReadLine(outputPipe[0], response, MAX_RESPONSE_BYTES, RESPONSE_WAIT_MS);
            CHECK(received);
            if (received) {
                JsonDocument document;
                CHECK(document.Parse(View(response)).IsOk());
                JsonValue result;
                CHECK(document.Root().FindMember("result", result));
                JsonValue supportedVersions;
                CHECK(result.FindMember("supportedVersions", supportedVersions));
                CHECK(supportedVersions.Type() == JsonType::ARRAY);
            }

            // 第二行：旧版 initialize 返回 2025-11-25
            received = ReadLine(outputPipe[0], response, MAX_RESPONSE_BYTES, RESPONSE_WAIT_MS);
            CHECK(received);
            if (received) {
                JsonDocument document;
                CHECK(document.Parse(View(response)).IsOk());
                JsonValue result;
                CHECK(document.Root().FindMember("result", result));
                TextView protocolVersion = View("");
                CHECK(GetTextMember(result, "protocolVersion", protocolVersion));
                CHECK(protocolVersion.Equals(View("2025-11-25")));
            }

            // 第三行：新版 tools/call system_info 的结果含 byteOrder 且 isError 为 false
            received = ReadLine(outputPipe[0], response, MAX_RESPONSE_BYTES, RESPONSE_WAIT_MS);
            CHECK(received);
            if (received) {
                JsonDocument document;
                CHECK(document.Parse(View(response)).IsOk());
                JsonValue result;
                CHECK(document.Root().FindMember("result", result));
                bool isError = true;
                CHECK(GetBoolMember(result, "isError", isError));
                CHECK(!isError);
                JsonValue structuredContent;
                CHECK(result.FindMember("structuredContent", structuredContent));
                CHECK(structuredContent.Type() == JsonType::OBJECT);
                TextView byteOrder = View("");
                CHECK(GetTextMember(structuredContent, "byteOrder", byteOrder));
                CHECK(byteOrder.length > 0);
            }
            free(response);
        }
        close(outputPipe[0]);
        CHECK_INT(0, WaitChildExit(childPid));
    }
}

TEST_CASE(CommandsRunStdioMissingConfig)
{
    TempDirectory directory;
    CHECK(directory.Create());
    // 配置文件不存在
    int inputPipe[2];
    int outputPipe[2];
    CHECK(pipe(inputPipe) == 0);
    CHECK(pipe(outputPipe) == 0);
    pid_t childPid = RunInChild(RunStdioInChild, directory.Path(), inputPipe[0], outputPipe[1],
        inputPipe[1], outputPipe[0]);
    CHECK(childPid > 0);
    if (childPid > 0) {
        close(inputPipe[0]);
        close(outputPipe[1]);
        CHECK(close(inputPipe[1]) == 0);
        char* output = static_cast<char*>(malloc(IO_BUFFER_BYTES));
        CHECK(output != nullptr);
        if (output != nullptr) {
            size_t total = ReadUntilEnd(outputPipe[0], output, IO_BUFFER_BYTES, RESPONSE_WAIT_MS);
            // stdout 没有任何输出
            CHECK_UINT(0, total);
            free(output);
        }
        close(outputPipe[0]);
        CHECK_INT(78, WaitChildExit(childPid));
    }
}

TEST_CASE(CommandsRunHttpRejectsBadConfig)
{
    // enabled 为 0
    {
        TempDirectory directory;
        CHECK(directory.Create());
        CHECK(directory.WriteConfig(BASE_CONFIG, CONFIG_FILE_MODE));
        int outputPipe[2];
        CHECK(pipe(outputPipe) == 0);
        pid_t childPid = RunInChild(RunHttpInChild, directory.Path(), -1, outputPipe[1], -1, outputPipe[0]);
        CHECK(childPid > 0);
        close(outputPipe[1]);
        CHECK_INT(78, WaitChildExit(childPid));
        close(outputPipe[0]);
    }

    // enabled 为 1 但没有令牌
    {
        TempDirectory directory;
        CHECK(directory.Create());
        CHECK(directory.WriteConfig(HTTP_ENABLED_CONFIG, CONFIG_FILE_MODE));
        int outputPipe[2];
        CHECK(pipe(outputPipe) == 0);
        pid_t childPid = RunInChild(RunHttpInChild, directory.Path(), -1, outputPipe[1], -1, outputPipe[0]);
        CHECK(childPid > 0);
        close(outputPipe[1]);
        CHECK_INT(78, WaitChildExit(childPid));
        close(outputPipe[0]);
    }

    // 有令牌但 --bind 0.0.0.0
    {
        TempDirectory directory;
        CHECK(directory.Create());
        CHECK(directory.WriteConfig(
            "config server 'main'\n"
            "    option config_version '1'\n"
            "    option enabled '1'\n"
            "    option token_sha256 '0123456789abcdef0123456789abcdef0123456789abcdef0123456789abcdef'\n",
            CONFIG_FILE_MODE));
        int outputPipe[2];
        CHECK(pipe(outputPipe) == 0);
        pid_t childPid = RunInChild(RunHttpWildcardInChild, directory.Path(), -1, outputPipe[1], -1, outputPipe[0]);
        CHECK(childPid > 0);
        close(outputPipe[1]);
        CHECK_INT(78, WaitChildExit(childPid));
        close(outputPipe[0]);
    }
}

TEST_CASE(CommandsRunTokenRequiresTerminal)
{
    TempDirectory directory;
    CHECK(directory.Create());
    CHECK(directory.WriteConfig(BASE_CONFIG, CONFIG_FILE_MODE));
    char before[512];
    memset(before, 0, sizeof(before));
    CHECK(directory.ReadConfig(before, sizeof(before)) > 0);

    // stdout 指向管道而不是终端
    int outputPipe[2];
    CHECK(pipe(outputPipe) == 0);
    pid_t childPid = RunInChild(RunTokenInChild, directory.Path(), -1, outputPipe[1], -1, outputPipe[0]);
    CHECK(childPid > 0);
    if (childPid > 0) {
        close(outputPipe[1]);
        char* output = static_cast<char*>(malloc(IO_BUFFER_BYTES));
        CHECK(output != nullptr);
        if (output != nullptr) {
            size_t total = ReadUntilEnd(outputPipe[0], output, IO_BUFFER_BYTES, RESPONSE_WAIT_MS);
            // 不生成令牌，stdout 没有任何输出
            CHECK_UINT(0, total);
            free(output);
        }
        close(outputPipe[0]);
        CHECK_INT(64, WaitChildExit(childPid));
    }

    // 配置文件内容不变
    char after[512];
    memset(after, 0, sizeof(after));
    CHECK(directory.ReadConfig(after, sizeof(after)) > 0);
    CHECK_TEXT(before, after);
}
