// 调试会话的单元测试：启动、列表、停止、失败路径、端口冲突、过期清理、过期状态与到期。
// SPDX-License-Identifier: GPL-3.0-only

#include "Support/TestFramework.h"

#include "Base/Arena.h"
#include "Base/Array.h"
#include "Base/Status.h"
#include "Base/TextBuffer.h"
#include "Base/TextView.h"
#include "Platform/DebugSession.h"
#include "System/Clock.h"
#include "System/ProcFs.h"
#include "System/StateFile.h"

#include <arpa/inet.h>
#include <dirent.h>
#include <errno.h>
#include <fcntl.h>
#include <netinet/in.h>
#include <poll.h>
#include <signal.h>
#include <stddef.h>
#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/socket.h>
#include <sys/stat.h>
#include <sys/types.h>
#include <sys/wait.h>
#include <unistd.h>

using Base::Arena;
using Base::Array;
using Base::Status;
using Base::StatusCode;
using Base::TextBuffer;
using Base::TextView;
using Platform::DebugRequest;
using Platform::DebugSession;
using Platform::DebugStopResult;
using Platform::ListDebugSessions;
using Platform::StartDebugSession;
using Platform::StartDebugSessionUntil;
using Platform::StopDebugSession;
using System::MonotonicMs;

namespace {
// 内存池参数
const size_t DEFAULT_CHUNK_BYTES = 4096;
const size_t DEFAULT_MAX_BYTES = 1048576;

// 临时目录模板，名字以 openwrt-mcp- 开头
const char* const TEMP_DIRECTORY_TEMPLATE = "/tmp/openwrt-mcp-debug-XXXXXX";

// 调试服务的替代程序与它的参数，参数数组以空指针结尾
const char* const SLEEP_PROGRAM = "/bin/sleep";
const char* const SLEEP_ARGUMENT = "600";
const char* const BUSYBOX_PROGRAM = "/bin/busybox";
const char* const SLEEP_ARGUMENTS[] = { SLEEP_PROGRAM, SLEEP_ARGUMENT, nullptr };
const char* const BUSYBOX_ARGUMENTS[] = { BUSYBOX_PROGRAM, "sleep", SLEEP_ARGUMENT, nullptr };
const char* const FALSE_PROGRAM = "/bin/false";
const char* const MISSING_PROGRAM = "/nonexistent/gdbserver";

// 启动与停止的超时
const int64_t START_DEADLINE_MS = 6000;
const int64_t STOP_DEADLINE_MS = 5000;

// 端口号的起始值
const uint16_t FIRST_PORT = 40000;

// 上一次选到的端口；同一个测试里不要选到已经用过的端口
uint16_t lastPort = 0;

// 选端口最多尝试的次数
const int PORT_PICK_ATTEMPTS = 16;

// 会话编号的十六进制字符数
const size_t SESSION_ID_LENGTH = 16;

// 轮询与等待时间
const int64_t POLL_INTERVAL_MS = 20;
const int64_t EXPIRY_WAIT_MS = 3000;
const int64_t ALIVE_WAIT_MS = 1000;

// 路径缓冲
const size_t PATH_BYTES = 512;

// 会话存活秒数
const int SESSION_LIFETIME_SECONDS = 600;

// 到期测试里的存活毫秒数
const int64_t SHORT_LIFETIME_MS = 1000;

// 手工状态文件里用的假开始时间
const uint64_t FAKE_START_TICKS = 1;

// 检查进程是否不存在：读不到或者已经是僵尸、正在消失时都算已经结束
bool IsProcessGone(int processId)
{
    Arena arena(DEFAULT_CHUNK_BYTES, DEFAULT_MAX_BYTES);
    System::ProcessInfo info;
    const Status readStatus = System::ReadProcess(arena, System::PROC_ROOT, processId, info);
    if (!readStatus.IsOk()) {
        return true;
    }
    return info.state == 'Z' || info.state == 'X';
}

// 检查状态文件是否还存在
bool StateFileExists(const char* directory, const char* name)
{
    Arena arena(DEFAULT_CHUNK_BYTES, DEFAULT_MAX_BYTES);
    TextBuffer content(arena, 4096);
    const Status readStatus = System::ReadStateFile(directory, name, content);
    return readStatus.code != StatusCode::NOT_FOUND;
}

// 用 stat 检查路径是否存在
bool PathExists(const char* path)
{
    struct stat fileStatus;
    return stat(path, &fileStatus) == 0;
}

// 用 mkdtemp 建立临时目录
bool MakeTempDirectory(char (&path)[64])
{
    const size_t templateLength = strlen(TEMP_DIRECTORY_TEMPLATE);
    if (templateLength + 1 > sizeof(path)) {
        return false;
    }
    memcpy(path, TEMP_DIRECTORY_TEMPLATE, templateLength + 1);
    const char* created = mkdtemp(path);
    return created != nullptr;
}

// 拼接出目录里的文件路径，放不下返回 false
bool MakePath(char* path, size_t pathBytes, const char* directory, const char* name)
{
    const int written = snprintf(path, pathBytes, "%s/%s", directory, name);
    return written >= 0 && static_cast<size_t>(written) < pathBytes;
}

// 删除目录里的全部文件后删除目录本身
void RemoveDirectoryTree(const char* directory)
{
    DIR* directoryStream = opendir(directory);
    if (directoryStream != nullptr) {
        for (;;) {
            const struct dirent* entry = readdir(directoryStream);
            if (entry == nullptr) {
                break;
            }
            if (strcmp(entry->d_name, ".") == 0 || strcmp(entry->d_name, "..") == 0) {
                continue;
            }
            char entryPath[PATH_BYTES];
            if (MakePath(entryPath, sizeof(entryPath), directory, entry->d_name)) {
                unlink(entryPath);
            }
        }
        closedir(directoryStream);
    }
    rmdir(directory);
}

// 停止一个会话，不关心结果时使用
void StopQuietly(const char* directory, TextView id)
{
    DebugStopResult result = DebugStopResult::STOPPED;
    const Status stopStatus = StopDebugSession(directory, id, MonotonicMs() + STOP_DEADLINE_MS, result);
    (void)stopStatus;
}

// 等待进程消失，超时返回 false
bool WaitForProcessGone(int processId, int64_t waitMs)
{
    const int64_t deadlineMs = MonotonicMs() + waitMs;
    while (MonotonicMs() < deadlineMs) {
        if (IsProcessGone(processId)) {
            return true;
        }
        usleep(static_cast<useconds_t>(POLL_INTERVAL_MS) * 1000);
    }
    return IsProcessGone(processId);
}

// 列出会话并返回个数；列出失败返回 SIZE_MAX
size_t ListCount(const char* directory)
{
    Arena arena(DEFAULT_CHUNK_BYTES, DEFAULT_MAX_BYTES);
    Array<DebugSession> sessions(arena);
    const Status listStatus = ListDebugSessions(arena, directory, sessions);
    if (!listStatus.IsOk()) {
        return SIZE_MAX;
    }
    return sessions.Count();
}

// 在列表里按编号查找会话；找到的会话里的文本只在本次调用内有效
bool FindSession(const char* directory, TextView id, DebugSession& found)
{
    Arena arena(DEFAULT_CHUNK_BYTES, DEFAULT_MAX_BYTES);
    Array<DebugSession> sessions(arena);
    const Status listStatus = ListDebugSessions(arena, directory, sessions);
    if (!listStatus.IsOk()) {
        return false;
    }
    for (size_t index = 0; index < sessions.Count(); ++index) {
        const DebugSession& current = sessions.At(index);
        if (current.id.Equals(id)) {
            found = current;
            return true;
        }
    }
    return false;
}

// 启动一个会话，存活秒数固定为 600
Status StartOne(Arena& arena, const char* directory, const char* const* arguments, uint16_t port, DebugSession& session)
{
    DebugRequest request;
    request.arguments = arguments;
    request.port = port;
    request.lifetimeSeconds = SESSION_LIFETIME_SECONDS;
    return StartDebugSession(arena, directory, request, MonotonicMs() + START_DEADLINE_MS, session);
}

// 选出替代 gdbserver 的睡眠程序：优先 /bin/sleep，没有时用 /bin/busybox sleep；
// 返回的参数数组以空指针结尾，并一直有效
const char* const* MakeSleepArguments()
{
    if (PathExists(SLEEP_PROGRAM)) {
        return SLEEP_ARGUMENTS;
    }
    if (PathExists(BUSYBOX_PROGRAM)) {
        return BUSYBOX_ARGUMENTS;
    }
    return nullptr;
}

// 找一个当前空闲的端口：先绑定 0 端口再关闭，内核给出的端口与上次相同或太小时重试
uint16_t PickFreePort()
{
    uint16_t port = FIRST_PORT;
    for (int attempt = 0; attempt < PORT_PICK_ATTEMPTS; ++attempt) {
        const int socketDescriptor = socket(AF_INET, SOCK_STREAM, 0);
        if (socketDescriptor < 0) {
            return FIRST_PORT;
        }
        struct sockaddr_in address;
        memset(&address, 0, sizeof(address));
        address.sin_family = static_cast<sa_family_t>(AF_INET);
        address.sin_port = 0;
        const int parseResult = inet_pton(AF_INET, "127.0.0.1", &address.sin_addr);
        if (parseResult != 1) {
            close(socketDescriptor);
            return FIRST_PORT;
        }
        uint16_t boundPort = 0;
        if (bind(socketDescriptor, reinterpret_cast<const struct sockaddr*>(&address), static_cast<socklen_t>(sizeof(address))) == 0) {
            struct sockaddr_in bound;
            socklen_t boundLength = static_cast<socklen_t>(sizeof(bound));
            memset(&bound, 0, sizeof(bound));
            if (getsockname(socketDescriptor, reinterpret_cast<struct sockaddr*>(&bound), &boundLength) == 0) {
                boundPort = ntohs(bound.sin_port);
            }
        }
        close(socketDescriptor);
        if (boundPort >= FIRST_PORT && boundPort != lastPort) {
            port = boundPort;
            lastPort = boundPort;
            return port;
        }
    }
    return port;
}

// 用监听套接字占用端口，返回描述符，失败返回 -1
int ListenOnPort(uint16_t port)
{
    const int socketDescriptor = socket(AF_INET, SOCK_STREAM, 0);
    if (socketDescriptor < 0) {
        return -1;
    }
    int reuseOption = 1;
    const int reuseResult = setsockopt(socketDescriptor, SOL_SOCKET, SO_REUSEADDR, &reuseOption, sizeof(reuseOption));
    (void)reuseResult;
    struct sockaddr_in address;
    memset(&address, 0, sizeof(address));
    address.sin_family = static_cast<sa_family_t>(AF_INET);
    address.sin_port = htons(port);
    const int parseResult = inet_pton(AF_INET, "127.0.0.1", &address.sin_addr);
    if (parseResult != 1) {
        close(socketDescriptor);
        return -1;
    }
    if (bind(socketDescriptor, reinterpret_cast<const struct sockaddr*>(&address), static_cast<socklen_t>(sizeof(address))) != 0) {
        close(socketDescriptor);
        return -1;
    }
    if (listen(socketDescriptor, 1) != 0) {
        close(socketDescriptor);
        return -1;
    }
    return socketDescriptor;
}

// 连接到 127.0.0.1 的指定端口，返回连接好的描述符，失败返回 -1
int ConnectLoopback(uint16_t port)
{
    const int socketDescriptor = socket(AF_INET, SOCK_STREAM | SOCK_CLOEXEC, 0);
    if (socketDescriptor < 0) {
        return -1;
    }
    struct sockaddr_in address;
    memset(&address, 0, sizeof(address));
    address.sin_family = static_cast<sa_family_t>(AF_INET);
    address.sin_port = htons(port);
    if (inet_pton(AF_INET, "127.0.0.1", &address.sin_addr) != 1) {
        close(socketDescriptor);
        return -1;
    }
    if (connect(socketDescriptor, reinterpret_cast<const struct sockaddr*>(&address), static_cast<socklen_t>(sizeof(address))) != 0) {
        close(socketDescriptor);
        return -1;
    }
    return socketDescriptor;
}

// 从 TextView 拼出状态名 "debug-<编号>"
bool MakeDebugName(char* name, size_t nameBytes, TextView id)
{
    if (id.length > SESSION_ID_LENGTH) {
        return false;
    }
    const int written = snprintf(name, nameBytes, "debug-%.*s", static_cast<int>(id.length), id.data);
    return written >= 0 && static_cast<size_t>(written) < nameBytes;
}

// 手工写一份格式正确但监督进程开始时间不同的状态文件；
// 文本缓冲按顺序写入，追加失败时直接放弃
void WriteStaleState(const char* directory, const char* id, int supervisorId, uint64_t fakeStart, int serverId, uint16_t port)
{
    char name[64];
    const int nameWritten = snprintf(name, sizeof(name), "debug-%s", id);
    if (nameWritten < 0 || static_cast<size_t>(nameWritten) >= sizeof(name)) {
        return;
    }

    Arena arena(DEFAULT_CHUNK_BYTES, DEFAULT_MAX_BYTES);
    TextBuffer content(arena, 4096);
    (void)content.Append(TextView::FromCString("{\"supervisorId\":"));
    (void)content.AppendInt64(supervisorId);
    (void)content.Append(TextView::FromCString(",\"supervisorStart\":"));
    (void)content.AppendUint64(fakeStart);
    (void)content.Append(TextView::FromCString(",\"serverId\":"));
    (void)content.AppendInt64(serverId);
    (void)content.Append(TextView::FromCString(",\"serverStart\":"));
    (void)content.AppendUint64(fakeStart);
    (void)content.Append(TextView::FromCString(",\"port\":"));
    (void)content.AppendUint64(static_cast<uint64_t>(port));
    (void)content.Append(TextView::FromCString(",\"expiresAtMs\":"));
    (void)content.AppendInt64(MonotonicMs() + static_cast<int64_t>(SESSION_LIFETIME_SECONDS) * 1000);
    (void)content.Append(TextView::FromCString("}"));

    const Status writeStatus = System::WriteStateFile(directory, name, content.View());
    (void)writeStatus;
}
}

TEST_CASE(DebugSessionStartListStop)
{
    if (getenv("OPENWRT_MCP_TEST_EMULATED") != nullptr) {
        printf("未测：DebugSessionStartListStop：QEMU 用户模式下 /proc/self/stat 为伪造数据\n");
        return;
    }
    char directory[64];
    if (!MakeTempDirectory(directory)) {
        CHECK(false);
        return;
    }

    const char* const* arguments = MakeSleepArguments();
    CHECK(arguments != nullptr);
    if (arguments == nullptr) {
        RemoveDirectoryTree(directory);
        return;
    }
    Arena startArena(DEFAULT_CHUNK_BYTES, DEFAULT_MAX_BYTES);
    DebugSession session;
    const uint16_t port = PickFreePort();
    const Status startStatus = StartOne(startArena, directory, arguments, port, session);
    CHECK(startStatus.IsOk());
    if (!startStatus.IsOk()) {
        RemoveDirectoryTree(directory);
        return;
    }

    // 进程存在，且与测试进程不同
    CHECK(session.processId > 0);
    CHECK(session.processId != static_cast<int>(getpid()));
    CHECK_UINT(SESSION_ID_LENGTH, session.id.length);
    CHECK(!IsProcessGone(session.processId));
    CHECK(session.expiresAtMs > MonotonicMs());
    CHECK_UINT(port, session.port);

    // 列表里有它
    DebugSession found;
    const bool listed = FindSession(directory, session.id, found);
    CHECK(listed);
    if (listed) {
        CHECK_INT(session.processId, found.processId);
        CHECK_UINT(session.port, found.port);
        CHECK_INT(session.expiresAtMs, found.expiresAtMs);
    }

    // 停止后进程不存在，状态文件消失
    DebugStopResult stopResult = DebugStopResult::ALREADY_ENDED;
    const Status stopStatus = StopDebugSession(directory, session.id, MonotonicMs() + STOP_DEADLINE_MS, stopResult);
    CHECK(stopStatus.IsOk());
    CHECK(stopResult == DebugStopResult::STOPPED);
    CHECK(WaitForProcessGone(session.processId, ALIVE_WAIT_MS));
    char stateName[64];
    const bool nameOk = MakeDebugName(stateName, sizeof(stateName), session.id);
    CHECK(nameOk);
    if (nameOk) {
        CHECK(!StateFileExists(directory, stateName));
    }
    CHECK_UINT(0, ListCount(directory));

    // 再次停止返回 NOT_FOUND
    DebugStopResult secondResult = DebugStopResult::STOPPED;
    const Status secondStatus = StopDebugSession(directory, session.id, MonotonicMs() + STOP_DEADLINE_MS, secondResult);
    CHECK(secondStatus.code == StatusCode::NOT_FOUND);
    CHECK_TEXT("no debug session with this id", secondStatus.message);

    // 非法编号
    DebugStopResult invalidResult = DebugStopResult::STOPPED;
    const Status invalidStatus = StopDebugSession(directory, TextView::FromCString("XYZ"), MonotonicMs() + STOP_DEADLINE_MS, invalidResult);
    CHECK(invalidStatus.code == StatusCode::INVALID_ARGUMENT);
    CHECK_TEXT("invalid session id", invalidStatus.message);

    RemoveDirectoryTree(directory);
}

TEST_CASE(DebugSessionListensOnLoopbackOnly)
{
    char directory[64];
    if (!MakeTempDirectory(directory)) {
        CHECK(false);
        return;
    }

    const char* const* arguments = MakeSleepArguments();
    CHECK(arguments != nullptr);
    if (arguments == nullptr) {
        RemoveDirectoryTree(directory);
        return;
    }

    Arena arena(DEFAULT_CHUNK_BYTES, DEFAULT_MAX_BYTES);
    DebugSession session;
    const uint16_t port = PickFreePort();
    const Status startStatus = StartOne(arena, directory, arguments, port, session);
    CHECK(startStatus.IsOk());
    if (!startStatus.IsOk()) {
        RemoveDirectoryTree(directory);
        return;
    }

    const int procDescriptor = open("/proc/net/tcp", O_RDONLY | O_CLOEXEC);
    CHECK(procDescriptor >= 0);
    if (procDescriptor >= 0) {
        TextBuffer procContent(arena, 65536);
        char chunk[1024];
        for (;;) {
            const ssize_t bytesRead = read(procDescriptor, chunk, sizeof(chunk));
            if (bytesRead > 0) {
                const Status appendStatus = procContent.Append(TextView{ chunk, static_cast<size_t>(bytesRead) });
                CHECK(appendStatus.IsOk());
                if (!appendStatus.IsOk()) {
                    break;
                }
                continue;
            }
            if (bytesRead == 0) {
                break;
            }
            if (errno == EINTR) {
                continue;
            }
            CHECK(false);
            break;
        }
        close(procDescriptor);

        const char* procText = nullptr;
        const Status textStatus = procContent.ToCString(procText);
        CHECK(textStatus.IsOk());
        if (textStatus.IsOk() && procText != nullptr) {
            char loopbackEntry[32];
            const int loopbackWritten = snprintf(loopbackEntry, sizeof(loopbackEntry), " 0100007F:%04X ", static_cast<unsigned int>(port));
            CHECK(loopbackWritten > 0 && static_cast<size_t>(loopbackWritten) < sizeof(loopbackEntry));

            char anyEntry[32];
            const int anyWritten = snprintf(anyEntry, sizeof(anyEntry), " 00000000:%04X ", static_cast<unsigned int>(port));
            CHECK(anyWritten > 0 && static_cast<size_t>(anyWritten) < sizeof(anyEntry));

            if (loopbackWritten > 0 && static_cast<size_t>(loopbackWritten) < sizeof(loopbackEntry)
                && anyWritten > 0 && static_cast<size_t>(anyWritten) < sizeof(anyEntry)) {
                CHECK(strstr(procText, loopbackEntry) != nullptr);
                CHECK(strstr(procText, anyEntry) == nullptr);
            }
        }
    }

    StopQuietly(directory, session.id);
    CHECK(WaitForProcessGone(session.processId, ALIVE_WAIT_MS));
    RemoveDirectoryTree(directory);
}

TEST_CASE(DebugSessionConnectsStandardStreams)
{
    char directory[64];
    if (!MakeTempDirectory(directory)) {
        CHECK(false);
        return;
    }

    const char* const arguments[] = { "/bin/cat", nullptr };
    Arena arena(DEFAULT_CHUNK_BYTES, DEFAULT_MAX_BYTES);
    DebugSession session;
    const uint16_t port = PickFreePort();
    const Status startStatus = StartOne(arena, directory, arguments, port, session);
    CHECK(startStatus.IsOk());
    if (!startStatus.IsOk()) {
        RemoveDirectoryTree(directory);
        return;
    }

    const int connection = ConnectLoopback(port);
    CHECK(connection >= 0);
    if (connection >= 0) {
        const char payload[] = "ping";
        const ssize_t bytesWritten = write(connection, payload, sizeof(payload) - 1);
        CHECK_INT(static_cast<int64_t>(sizeof(payload) - 1), static_cast<int64_t>(bytesWritten));

        struct pollfd pollEntry;
        pollEntry.fd = connection;
        pollEntry.events = POLLIN;
        pollEntry.revents = 0;
        const int pollResult = poll(&pollEntry, 1, 3000);
        CHECK(pollResult > 0);
        if (pollResult > 0) {
            char reply[16];
            const ssize_t bytesRead = read(connection, reply, sizeof(reply));
            CHECK_INT(static_cast<int64_t>(sizeof(payload) - 1), static_cast<int64_t>(bytesRead));
            if (bytesRead == static_cast<ssize_t>(sizeof(payload) - 1)) {
                CHECK(memcmp(reply, payload, sizeof(payload) - 1) == 0);
            }
        }

        const int secondConnection = ConnectLoopback(port);
        CHECK_INT(-1, secondConnection);
        if (secondConnection >= 0) {
            close(secondConnection);
        }

        close(connection);
        CHECK(WaitForProcessGone(session.processId, ALIVE_WAIT_MS));
    } else {
        StopQuietly(directory, session.id);
    }

    RemoveDirectoryTree(directory);
}

TEST_CASE(DebugSessionStartFailures)
{
    char directory[64];
    if (!MakeTempDirectory(directory)) {
        CHECK(false);
        return;
    }

    // /bin/false 连接到来之后才退出
    {
        const char* const arguments[] = { FALSE_PROGRAM, nullptr };
        Arena arena(DEFAULT_CHUNK_BYTES, DEFAULT_MAX_BYTES);
        DebugSession session;
        const uint16_t port = PickFreePort();
        const Status startStatus = StartOne(arena, directory, arguments, port, session);
        CHECK(startStatus.IsOk());
        if (startStatus.IsOk()) {
            const int connection = ConnectLoopback(port);
            CHECK(connection >= 0);
            CHECK(WaitForProcessGone(session.processId, ALIVE_WAIT_MS));
            if (connection >= 0) {
                close(connection);
            }
        }
    }

    // 不存在的程序
    {
        const char* const arguments[] = { MISSING_PROGRAM, nullptr };
        Arena arena(DEFAULT_CHUNK_BYTES, DEFAULT_MAX_BYTES);
        DebugSession session;
        const Status startStatus = StartOne(arena, directory, arguments, PickFreePort(), session);
        CHECK(startStatus.code == StatusCode::UNAVAILABLE);
        CHECK_TEXT("the debug server did not start", startStatus.message);
    }

    // 参数不合法
    {
        const char* const arguments[] = { SLEEP_PROGRAM, SLEEP_ARGUMENT, nullptr };
        Arena arena(DEFAULT_CHUNK_BYTES, DEFAULT_MAX_BYTES);
        DebugSession session;
        DebugRequest request;
        request.arguments = arguments;
        request.port = 1023;
        request.lifetimeSeconds = SESSION_LIFETIME_SECONDS;
        const Status badPort = StartDebugSession(arena, directory, request, MonotonicMs() + START_DEADLINE_MS, session);
        CHECK(badPort.code == StatusCode::INVALID_ARGUMENT);
        request.port = FIRST_PORT;
        request.lifetimeSeconds = 30;
        const Status badLifetime = StartDebugSession(arena, directory, request, MonotonicMs() + START_DEADLINE_MS, session);
        CHECK(badLifetime.code == StatusCode::INVALID_ARGUMENT);
    }

    RemoveDirectoryTree(directory);
}

TEST_CASE(DebugSessionPortInUse)
{
    char directory[64];
    if (!MakeTempDirectory(directory)) {
        CHECK(false);
        return;
    }

    const uint16_t port = PickFreePort();
    const int listener = ListenOnPort(port);
    CHECK(listener >= 0);
    if (listener >= 0) {
        const char* const* arguments = MakeSleepArguments();
        CHECK(arguments != nullptr);
        if (arguments != nullptr) {
            Arena arena(DEFAULT_CHUNK_BYTES, DEFAULT_MAX_BYTES);
            DebugSession session;
            const Status startStatus = StartOne(arena, directory, arguments, port, session);
            CHECK(startStatus.code == StatusCode::UNAVAILABLE);
            CHECK_TEXT("the port is in use", startStatus.message);
        }
        close(listener);
    }

    RemoveDirectoryTree(directory);
}

TEST_CASE(DebugSessionLimit)
{
    if (getenv("OPENWRT_MCP_TEST_EMULATED") != nullptr) {
        printf("未测：DebugSessionLimit：QEMU 用户模式下 /proc/self/stat 为伪造数据\n");
        return;
    }
    char directory[64];
    if (!MakeTempDirectory(directory)) {
        CHECK(false);
        return;
    }

    const char* const* arguments = MakeSleepArguments();
    CHECK(arguments != nullptr);
    if (arguments == nullptr) {
        RemoveDirectoryTree(directory);
        return;
    }
    // 4 个会话能启动，第 5 个不行；编号复制到 keepArena，供最后停止
    Arena keepArena(DEFAULT_CHUNK_BYTES, DEFAULT_MAX_BYTES);
    Array<DebugSession> started(keepArena);
    int startedCount = 0;
    for (int index = 0; index < 5; ++index) {
        Arena arena(DEFAULT_CHUNK_BYTES, DEFAULT_MAX_BYTES);
        DebugSession session;
        const Status startStatus = StartOne(arena, directory, arguments, PickFreePort(), session);
        if (index < 4) {
            CHECK(startStatus.IsOk());
            if (!startStatus.IsOk()) {
                CHECK_TEXT("", startStatus.message);
                continue;
            }
            ++startedCount;
            char* idCopy = static_cast<char*>(keepArena.Allocate(session.id.length + 1, 1));
            CHECK(idCopy != nullptr);
            if (idCopy != nullptr) {
                memcpy(idCopy, session.id.data, session.id.length);
                idCopy[session.id.length] = '\0';
                DebugSession stored = session;
                stored.id.data = idCopy;
                const Status pushStatus = started.Push(stored);
                CHECK(pushStatus.IsOk());
            }
        } else {
            CHECK(startStatus.code == StatusCode::UNAVAILABLE);
            CHECK_TEXT("too many debug sessions", startStatus.message);
        }
    }
    CHECK_INT(4, startedCount);
    CHECK_UINT(4, ListCount(directory));

    // 测试结束停止全部会话
    for (size_t index = 0; index < started.Count(); ++index) {
        const DebugSession& current = started.At(index);
        StopQuietly(directory, current.id);
        CHECK(WaitForProcessGone(current.processId, ALIVE_WAIT_MS));
    }
    CHECK_UINT(0, ListCount(directory));

    RemoveDirectoryTree(directory);
}

TEST_CASE(DebugSessionStaleState)
{
    char directory[64];
    if (!MakeTempDirectory(directory)) {
        CHECK(false);
        return;
    }

    // 测试自己 fork 的子进程，状态文件里的开始时间与它不同，不应该被结束
    const pid_t childPid = fork();
    if (childPid == 0) {
        const int sleepSeconds = 600;
        for (int second = 0; second < sleepSeconds; ++second) {
            sleep(1);
        }
        _exit(0);
    }
    CHECK(childPid > 0);
    if (childPid > 0) {
        const char* const id = "0123456789abcdef";
        WriteStaleState(directory, id, static_cast<int>(childPid), FAKE_START_TICKS, static_cast<int>(childPid), FIRST_PORT);

        DebugStopResult stopResult = DebugStopResult::STOPPED;
        const Status stopStatus = StopDebugSession(directory, TextView::FromCString(id), MonotonicMs() + STOP_DEADLINE_MS, stopResult);
        CHECK(stopStatus.IsOk());
        CHECK(stopResult == DebugStopResult::ALREADY_ENDED);

        // 子进程还在，因为开始时间不同不会被结束
        CHECK(!IsProcessGone(static_cast<int>(childPid)));
        const int killResult = kill(childPid, SIGKILL);
        (void)killResult;
        int childStatus = 0;
        const pid_t waitResult = waitpid(childPid, &childStatus, 0);
        (void)waitResult;

        char stateName[64];
        const int nameWritten = snprintf(stateName, sizeof(stateName), "debug-%s", id);
        CHECK(nameWritten > 0 && static_cast<size_t>(nameWritten) < sizeof(stateName));
        if (nameWritten > 0 && static_cast<size_t>(nameWritten) < sizeof(stateName)) {
            CHECK(!StateFileExists(directory, stateName));
        }
    }

    RemoveDirectoryTree(directory);
}

TEST_CASE(DebugSessionExpires)
{
    char directory[64];
    if (!MakeTempDirectory(directory)) {
        CHECK(false);
        return;
    }

    const char* const* arguments = MakeSleepArguments();
    CHECK(arguments != nullptr);
    if (arguments == nullptr) {
        RemoveDirectoryTree(directory);
        return;
    }
    Arena arena(DEFAULT_CHUNK_BYTES, DEFAULT_MAX_BYTES);
    DebugSession session;
    DebugRequest request;
    request.arguments = arguments;
    request.port = PickFreePort();
    request.lifetimeSeconds = SESSION_LIFETIME_SECONDS;
    const Status startStatus = StartDebugSessionUntil(arena, directory, request, MonotonicMs() + SHORT_LIFETIME_MS, MonotonicMs() + START_DEADLINE_MS, session);
    CHECK(startStatus.IsOk());
    if (startStatus.IsOk()) {
        // 1 秒后到期，3 秒内进程消失
        CHECK(session.processId > 0);
        CHECK(WaitForProcessGone(session.processId, EXPIRY_WAIT_MS));
        // 到期后清理状态文件
        const int64_t deadlineMs = MonotonicMs() + ALIVE_WAIT_MS;
        while (MonotonicMs() < deadlineMs && ListCount(directory) != 0) {
            usleep(static_cast<useconds_t>(POLL_INTERVAL_MS) * 1000);
        }
        CHECK_UINT(0, ListCount(directory));
    }

    RemoveDirectoryTree(directory);
}

TEST_CASE(DebugSessionBadSessionNameCleaned)
{
    char directory[64];
    if (!MakeTempDirectory(directory)) {
        CHECK(false);
        return;
    }

    // 格式不对的状态文件在列举时被删除
    char path[PATH_BYTES];
    const bool pathOk = MakePath(path, sizeof(path), directory, "debug-notjson");
    CHECK(pathOk);
    if (pathOk) {
        const int fileDescriptor = open(path, O_CREAT | O_WRONLY | O_TRUNC | O_CLOEXEC, 0600);
        CHECK(fileDescriptor >= 0);
        if (fileDescriptor >= 0) {
            const char* content = "not json";
            const ssize_t written = write(fileDescriptor, content, strlen(content));
            CHECK(written > 0);
            close(fileDescriptor);
        }
    }
    CHECK_UINT(0, ListCount(directory));
    if (pathOk) {
        CHECK(!PathExists(path));
    }

    RemoveDirectoryTree(directory);
}
