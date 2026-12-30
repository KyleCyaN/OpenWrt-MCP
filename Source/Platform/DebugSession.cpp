// 调试会话实现：由独立进程里的监督者持有 gdbserver，到点结束，状态文件记录两端进程与开始时间。
// SPDX-License-Identifier: GPL-3.0-only

#include "Platform/DebugSession.h"

#include "Base/Random.h"
#include "Base/Status.h"
#include "Base/TextBuffer.h"
#include "Base/TextView.h"
#include "Json/JsonValue.h"
#include "Json/JsonWriter.h"
#include "System/Clock.h"
#include "System/DetachedProcess.h"
#include "System/ProcFs.h"
#include "System/StateFile.h"

#include <arpa/inet.h>
#include <errno.h>
#include <fcntl.h>
#include <netinet/in.h>
#include <netinet/tcp.h>
#include <signal.h>
#include <stddef.h>
#include <stdint.h>
#include <stdio.h>
#include <string.h>
#include <sys/prctl.h>
#include <sys/socket.h>
#include <sys/types.h>
#include <sys/wait.h>
#include <time.h>
#include <unistd.h>

namespace Platform {

namespace {
// 同时允许的调试会话个数上限
const size_t MAX_SESSION_COUNT = 4;

// 会话存活秒数的范围
const int MIN_LIFETIME_SECONDS = 60;
const int MAX_LIFETIME_SECONDS = 7200;

// 调试端口的下限
const uint16_t MIN_DEBUG_PORT = 1024;

// 会话编号的随机字节数与十六进制字符数：每个字节写成两个小写十六进制字符
const size_t SESSION_ID_RANDOM_BYTES = 8;
const size_t SESSION_ID_LENGTH = 16;

// 状态文件名：会话 "debug-<编号>"，启动失败标记 "debug-failed-<编号>"
const char* const SESSION_NAME_PREFIX = "debug-";
const char* const FAILED_NAME_PREFIX = "debug-failed-";

// 拼状态文件名与文件路径时的缓冲大小
const size_t SESSION_NAME_BYTES = 64;
const size_t PATH_BYTES = 4096;

// 读取状态文件内容时的内存池参数与内容上限
const size_t CONTENT_ARENA_CHUNK_BYTES = 4096;
const size_t CONTENT_ARENA_MAX_BYTES = 65536;
const size_t CONTENT_BUFFER_BYTES = 4096;

// 互斥锁名字
const char* const LOCK_NAME = "debug";

// 等待状态文件出现的上限与轮询间隔
const int64_t START_WAIT_MS = 3000;
const int64_t POLL_INTERVAL_MS = 20;

// 监督者等待调试服务就绪的时间与结束调试服务时先等的时间
const int64_t READY_WAIT_MS = 300;
const int64_t TERMINATE_WAIT_MS = 2000;

// 监督者单次等待的上限：1 小时
const int64_t LONGEST_WAIT_MS = 3600000;

// 毫秒换算成纳秒与秒时的除数
const int64_t NANOSECONDS_PER_MS = 1000000;
const int64_t MILLISECONDS_PER_SECOND = 1000;

// 进程号与端口号的最大值
const int64_t MAX_PROCESS_ID_VALUE = 2147483647LL;
const int64_t MAX_PORT_VALUE = 65535;

// 随机编号的最大尝试次数
const int MAX_ID_ATTEMPTS = 8;

// 小写十六进制字符表
const char HEX_DIGITS[] = "0123456789abcdef";

// 监听地址
const char* const LOOPBACK_ADDRESS = "127.0.0.1";

// 状态文件 JSON 的成员名
const char* const SUPERVISOR_ID_KEY = "supervisorId";
const char* const SUPERVISOR_START_KEY = "supervisorStart";
const char* const SERVER_ID_KEY = "serverId";
const char* const SERVER_START_KEY = "serverStart";
const char* const PORT_KEY = "port";
const char* const EXPIRES_AT_KEY = "expiresAtMs";

// 失败说明
const char* const INVALID_REQUEST_MESSAGE = "invalid debug request";
const char* const TOO_MANY_SESSIONS_MESSAGE = "too many debug sessions";
const char* const PORT_IN_USE_MESSAGE = "the port is in use";
const char* const SERVER_NOT_STARTED_MESSAGE = "the debug server did not start";
const char* const START_TIMED_OUT_MESSAGE = "timed out waiting for the debug server";
const char* const CANNOT_START_MESSAGE = "cannot start the debug session";
const char* const INVALID_SESSION_ID_MESSAGE = "invalid session id";
const char* const SESSION_NOT_FOUND_MESSAGE = "no debug session with this id";
const char* const STOP_TIMED_OUT_MESSAGE = "timed out waiting for the debug session to stop";
const char* const LIST_FAILED_MESSAGE = "cannot list debug sessions";
const char* const INVALID_SESSION_STATE_MESSAGE = "invalid debug session state";

// 状态文件里的一份会话记录
struct SessionRecord {
    // 监督者进程号
    int supervisorId;
    // 监督者进程开始时间
    uint64_t supervisorStart;
    // 调试服务进程号
    int serverId;
    // 调试服务进程开始时间
    uint64_t serverStart;
    // 调试服务端口
    uint16_t port;
    // 到期时刻
    int64_t expiresAtMs;
};

// 传给监督者的上下文；建立独立进程之后的 fork 得到的是内存副本，可以直接使用；
// 字段里的指针都指向调用者保存的缓冲，在建立独立进程期间有效
struct SupervisorContext {
    // 调试服务的程序与参数，以空指针结尾
    const char* const* arguments;
    // 16 个十六进制字符的编号
    const char* id;
    // 状态目录
    const char* stateDirectory;
    // 到期时刻
    int64_t expiresAtMs;
    // 端口
    uint16_t port;
};

// sigtimedwait 的结果
enum class SigWaitResult { TIMED_OUT, SIGNAL, FAILED };

// 取得互斥锁；析构时释放
class DebugLockGuard {
public:
    DebugLockGuard() = default;
    ~DebugLockGuard();
    DebugLockGuard(const DebugLockGuard&) = delete;
    DebugLockGuard& operator=(const DebugLockGuard&) = delete;

    // 取得互斥锁，最多等到 deadlineMs
    [[nodiscard]] Base::Status Acquire(const char* stateDirectory, int64_t deadlineMs);

private:
    // 互斥锁本身
    System::StateLock lock;
};

DebugLockGuard::~DebugLockGuard() = default;

Base::Status DebugLockGuard::Acquire(const char* stateDirectory, int64_t deadlineMs)
{
    return lock.Acquire(stateDirectory, LOCK_NAME, deadlineMs);
}

// 取得互斥锁；deadlineMs 已经过期时直接用当前时刻，避免死等
Base::Status AcquireDebugLock(DebugLockGuard& guard, const char* stateDirectory, int64_t deadlineMs)
{
    const int64_t nowMs = System::MonotonicMs();
    const int64_t lockDeadlineMs = deadlineMs > nowMs ? deadlineMs : nowMs;
    return guard.Acquire(stateDirectory, lockDeadlineMs);
}

// 按编号拼出状态文件名，放不下返回 false
bool MakeSessionName(char* output, size_t outputBytes, const char* prefix, const char* id)
{
    const int written = snprintf(output, outputBytes, "%s%s", prefix, id);
    return written >= 0 && static_cast<size_t>(written) < outputBytes;
}

// 拼出状态目录下的文件路径，放不下返回 false
bool MakeFilePath(char* output, size_t outputBytes, const char* stateDirectory, const char* name)
{
    const int written = snprintf(output, outputBytes, "%s/%s", stateDirectory, name);
    return written >= 0 && static_cast<size_t>(written) < outputBytes;
}

// 毫秒换算成 timespec；负数按 0 处理
struct timespec MakeTimespec(int64_t milliseconds)
{
    struct timespec value;
    if (milliseconds <= 0) {
        value.tv_sec = 0;
        value.tv_nsec = 0;
        return value;
    }
    value.tv_sec = static_cast<time_t>(milliseconds / MILLISECONDS_PER_SECOND);
    value.tv_nsec = static_cast<long>((milliseconds % MILLISECONDS_PER_SECOND) * NANOSECONDS_PER_MS);
    return value;
}

// 等待一小段时间
void SleepMilliseconds(int64_t milliseconds)
{
    const struct timespec duration = MakeTimespec(milliseconds);
    const int sleepResult = nanosleep(&duration, nullptr);
    (void)sleepResult;
}

// 编号必须是 16 个小写十六进制字符
bool IsValidSessionId(Base::TextView id)
{
    if (id.data == nullptr || id.length != SESSION_ID_LENGTH) {
        return false;
    }
    for (size_t index = 0; index < id.length; ++index) {
        const char current = id.data[index];
        const bool isDigit = current >= '0' && current <= '9';
        const bool isLowerHex = current >= 'a' && current <= 'f';
        if (!isDigit && !isLowerHex) {
            return false;
        }
    }
    return true;
}

// 把编号复制到 Arena 并补一个 0，供返回结果使用
bool CopySessionId(Base::Arena& arena, Base::TextView id, Base::TextView& copy)
{
    if (id.length == 0 || id.length == SIZE_MAX) {
        return false;
    }
    char* block = static_cast<char*>(arena.Allocate(id.length + 1, 1));
    if (block == nullptr) {
        return false;
    }
    memcpy(block, id.data, id.length);
    block[id.length] = '\0';
    copy.data = block;
    copy.length = id.length;
    return true;
}

// 生成 16 个十六进制字符的随机编号，写入文本视图和以 0 结尾的缓冲
Base::Status GenerateSessionId(Base::TextView& id, char (&idText)[SESSION_ID_LENGTH + 1])
{
    uint8_t randomBytes[SESSION_ID_RANDOM_BYTES];
    const Base::Status randomStatus = Base::FillRandom(randomBytes, sizeof(randomBytes));
    if (!randomStatus.IsOk()) {
        return randomStatus;
    }
    for (size_t index = 0; index < sizeof(randomBytes); ++index) {
        const uint8_t randomByte = randomBytes[index];
        idText[index * 2] = HEX_DIGITS[randomByte >> 4];
        idText[index * 2 + 1] = HEX_DIGITS[randomByte & 0x0f];
    }
    idText[SESSION_ID_LENGTH] = '\0';
    id.data = idText;
    id.length = SESSION_ID_LENGTH;
    return Base::Status::Ok();
}

// 按名字取出 "debug-" 后面的编号；名字不符合返回 false
bool ExtractSessionId(const char* name, Base::TextView& id)
{
    if (name == nullptr) {
        return false;
    }
    const size_t prefixLength = strlen(SESSION_NAME_PREFIX);
    const size_t nameLength = strlen(name);
    if (nameLength <= prefixLength || memcmp(name, SESSION_NAME_PREFIX, prefixLength) != 0) {
        return false;
    }
    id.data = name + prefixLength;
    id.length = nameLength - prefixLength;
    return true;
}

// 端口是否被 loopback 上的 TCP 套接字占用
bool IsPortInUse(uint16_t port)
{
    const int socketDescriptor = socket(AF_INET, SOCK_STREAM, 0);
    if (socketDescriptor < 0) {
        // 无法建立套接字时按被占用处理，宁可拒绝启动也不盲目启动
        return true;
    }
    int reuseOption = 1;
    const int reuseResult = setsockopt(socketDescriptor, SOL_SOCKET, SO_REUSEADDR, &reuseOption, sizeof(reuseOption));
    (void)reuseResult;

    struct sockaddr_in address;
    memset(&address, 0, sizeof(address));
    address.sin_family = static_cast<sa_family_t>(AF_INET);
    address.sin_port = htons(port);
    const int parseResult = inet_pton(AF_INET, LOOPBACK_ADDRESS, &address.sin_addr);
    if (parseResult != 1) {
        close(socketDescriptor);
        return true;
    }
    const int bindResult = bind(socketDescriptor, reinterpret_cast<const struct sockaddr*>(&address), static_cast<socklen_t>(sizeof(address)));
    close(socketDescriptor);
    return bindResult != 0;
}

// 读取并校验一份会话状态文件内容
Base::Status ReadSessionRecord(const char* stateDirectory, const char* stateName, SessionRecord& record)
{
    Base::Arena arena(CONTENT_ARENA_CHUNK_BYTES, CONTENT_ARENA_MAX_BYTES);
    Base::TextBuffer content(arena, CONTENT_BUFFER_BYTES);
    const Base::Status readStatus = System::ReadStateFile(stateDirectory, stateName, content);
    if (!readStatus.IsOk()) {
        return readStatus;
    }

    Json::JsonDocument document;
    const Base::Status parseStatus = document.Parse(content.View());
    if (!parseStatus.IsOk()) {
        return Base::Status::Fail(Base::StatusCode::UNAVAILABLE, INVALID_SESSION_STATE_MESSAGE);
    }
    const Json::JsonValue root = document.Root();

    int64_t supervisorId = 0;
    int64_t supervisorStart = 0;
    int64_t serverId = 0;
    int64_t serverStart = 0;
    int64_t port = 0;
    int64_t expiresAtMs = 0;
    Json::JsonValue value;

    bool valid = root.FindMember(SUPERVISOR_ID_KEY, value) && value.GetInt64(supervisorId)
        && supervisorId > 0 && supervisorId <= MAX_PROCESS_ID_VALUE;
    valid = valid && root.FindMember(SUPERVISOR_START_KEY, value) && value.GetInt64(supervisorStart) && supervisorStart >= 0;
    valid = valid && root.FindMember(SERVER_ID_KEY, value) && value.GetInt64(serverId)
        && serverId > 0 && serverId <= MAX_PROCESS_ID_VALUE;
    valid = valid && root.FindMember(SERVER_START_KEY, value) && value.GetInt64(serverStart) && serverStart >= 0;
    valid = valid && root.FindMember(PORT_KEY, value) && value.GetInt64(port) && port >= 0 && port <= MAX_PORT_VALUE;
    valid = valid && root.FindMember(EXPIRES_AT_KEY, value) && value.GetInt64(expiresAtMs);
    if (!valid) {
        return Base::Status::Fail(Base::StatusCode::UNAVAILABLE, INVALID_SESSION_STATE_MESSAGE);
    }

    record.supervisorId = static_cast<int>(supervisorId);
    record.supervisorStart = static_cast<uint64_t>(supervisorStart);
    record.serverId = static_cast<int>(serverId);
    record.serverStart = static_cast<uint64_t>(serverStart);
    record.port = static_cast<uint16_t>(port);
    record.expiresAtMs = expiresAtMs;
    return Base::Status::Ok();
}

// 进程是否还在并且开始时间相同；读不到或已经结束（僵尸、正在消失）时按不在处理
bool IsProcessAlive(int processId, uint64_t expectedStartTicks)
{
    if (processId <= 0) {
        return false;
    }
    Base::Arena arena(CONTENT_ARENA_CHUNK_BYTES, CONTENT_ARENA_MAX_BYTES);
    System::ProcessInfo process;
    const Base::Status readStatus = System::ReadProcess(arena, System::PROC_ROOT, processId, process);
    if (!readStatus.IsOk()) {
        return false;
    }
    return process.startTicks == expectedStartTicks && process.state != 'Z' && process.state != 'X';
}

// 进程是否还在并且开始时间相同；在的时候结束它的整个进程组
bool KillProcessGroupIfAlive(int processId, uint64_t expectedStartTicks)
{
    if (!IsProcessAlive(processId, expectedStartTicks)) {
        return false;
    }
    const int killResult = kill(-processId, SIGKILL);
    return killResult == 0;
}

// 清理已经结束的会话：监督者不在时删掉状态文件，并在调试服务还在时结束它的进程组；
// 返回这次是否删掉了状态文件
bool CleanupSessionRecord(const char* stateDirectory, const char* stateName, const SessionRecord& record)
{
    if (IsProcessAlive(record.supervisorId, record.supervisorStart)) {
        return false;
    }
    const bool removed = System::RemoveStateFile(stateDirectory, stateName);
    const bool killed = KillProcessGroupIfAlive(record.serverId, record.serverStart);
    (void)killed;
    return removed;
}

// 把会话记录写成 JSON 文本并原子写入状态文件
Base::Status WriteSessionState(const char* stateDirectory, const char* stateName, const SessionRecord& record)
{
    Base::Arena arena(CONTENT_ARENA_CHUNK_BYTES, CONTENT_ARENA_MAX_BYTES);
    Base::TextBuffer content(arena, CONTENT_BUFFER_BYTES);
    Json::JsonWriter writer(content);
    writer.BeginObject();
    writer.Key(SUPERVISOR_ID_KEY);
    writer.Int64(static_cast<int64_t>(record.supervisorId));
    writer.Key(SUPERVISOR_START_KEY);
    writer.Int64(static_cast<int64_t>(record.supervisorStart));
    writer.Key(SERVER_ID_KEY);
    writer.Int64(static_cast<int64_t>(record.serverId));
    writer.Key(SERVER_START_KEY);
    writer.Int64(static_cast<int64_t>(record.serverStart));
    writer.Key(PORT_KEY);
    writer.Int64(static_cast<int64_t>(record.port));
    writer.Key(EXPIRES_AT_KEY);
    writer.Int64(record.expiresAtMs);
    writer.EndObject();
    const Base::Status finishStatus = writer.Finish();
    if (!finishStatus.IsOk()) {
        return finishStatus;
    }
    return System::WriteStateFile(stateDirectory, stateName, content.View());
}

// 列出还在运行的会话并清理已经结束的记录；清理时遇到格式不对的文件同样删除
Base::Status ListSessionsLocked(Base::Arena& arena, const char* stateDirectory, Base::Array<DebugSession>& sessions)
{
    Base::Array<const char*> names(arena);
    const Base::Status listStatus = System::ListStateFiles(arena, stateDirectory, SESSION_NAME_PREFIX, names);
    if (!listStatus.IsOk()) {
        return Base::Status::Fail(Base::StatusCode::UNAVAILABLE, LIST_FAILED_MESSAGE);
    }

    const size_t failedPrefixLength = strlen(FAILED_NAME_PREFIX);
    for (size_t index = 0; index < names.Count(); ++index) {
        const char* stateName = names.At(index);
        if (stateName == nullptr) {
            continue;
        }
        // 启动失败标记不是会话记录，跳过
        if (strncmp(stateName, FAILED_NAME_PREFIX, failedPrefixLength) == 0) {
            continue;
        }
        Base::TextView id;
        if (!ExtractSessionId(stateName, id)) {
            continue;
        }
        SessionRecord record;
        const Base::Status readStatus = ReadSessionRecord(stateDirectory, stateName, record);
        if (!readStatus.IsOk()) {
            // 记录内容不对时删除这个文件
            const bool removed = System::RemoveStateFile(stateDirectory, stateName);
            (void)removed;
            continue;
        }
        if (CleanupSessionRecord(stateDirectory, stateName, record)) {
            continue;
        }
        if (!IsProcessAlive(record.supervisorId, record.supervisorStart)) {
            continue;
        }
        DebugSession listed;
        if (!CopySessionId(arena, id, listed.id)) {
            return Base::Status::Fail(Base::StatusCode::UNAVAILABLE, LIST_FAILED_MESSAGE);
        }
        listed.processId = record.serverId;
        listed.port = record.port;
        listed.expiresAtMs = record.expiresAtMs;
        const Base::Status pushStatus = sessions.Push(listed);
        if (!pushStatus.IsOk()) {
            return pushStatus;
        }
    }
    return Base::Status::Ok();
}

// 在屏蔽信号的情况下等待指定集合里的信号，最多等 waitMs；单次最多等 1 小时。
// stopRequested 进入时设为 false，取到 SIGTERM、SIGINT、SIGHUP 之一时设为 true
SigWaitResult WaitForSignal(const sigset_t& signalSet, int64_t waitMs, bool& stopRequested)
{
    stopRequested = false;
    int64_t remainingMs = waitMs > LONGEST_WAIT_MS ? LONGEST_WAIT_MS : waitMs;
    for (;;) {
        const struct timespec waitTime = MakeTimespec(remainingMs);
        const int signalNumber = sigtimedwait(&signalSet, nullptr, &waitTime);
        if (signalNumber >= 0) {
            stopRequested = signalNumber == SIGTERM || signalNumber == SIGINT || signalNumber == SIGHUP;
            return SigWaitResult::SIGNAL;
        }
        if (errno == EAGAIN) {
            return SigWaitResult::TIMED_OUT;
        }
        if (errno != EINTR) {
            return SigWaitResult::FAILED;
        }
    }
}

// 取出已经到达的结束信号和 SIGCHLD，看到结束信号时返回 true；
// 一直取到没有待处理信号为止，避免漏掉随后到达的结束信号
bool DrainStopSignals(const sigset_t& signalSet)
{
    struct timespec noWait;
    noWait.tv_sec = 0;
    noWait.tv_nsec = 0;
    bool stopRequested = false;
    for (;;) {
        const int signalNumber = sigtimedwait(&signalSet, nullptr, &noWait);
        if (signalNumber < 0) {
            if (errno == EINTR) {
                continue;
            }
            break;
        }
        if (signalNumber == SIGTERM || signalNumber == SIGINT || signalNumber == SIGHUP) {
            stopRequested = true;
        }
    }
    return stopRequested;
}

// 回收已经结束的子进程；成功回收返回 true
bool ReapServerProcess(pid_t serverProcessId)
{
    int childStatus = 0;
    for (;;) {
        const pid_t waitResult = waitpid(serverProcessId, &childStatus, WNOHANG);
        if (waitResult == serverProcessId) {
            return true;
        }
        if (waitResult == 0) {
            return false;
        }
        if (errno == EINTR) {
            continue;
        }
        // 子进程已经不在，按已经结束处理
        return true;
    }
}

// 结束调试服务：先对它的进程组发 SIGTERM，最多等 terminateMs，仍未结束时发 SIGKILL，最后回收
void StopServerProcess(pid_t serverProcessId, int64_t terminateMs)
{
    const int terminateResult = kill(-serverProcessId, SIGTERM);
    (void)terminateResult;

    bool reaped = false;
    const int64_t terminateDeadlineMs = System::MonotonicMs() + terminateMs;
    for (;;) {
        if (ReapServerProcess(serverProcessId)) {
            reaped = true;
            break;
        }
        const int64_t remainingMs = terminateDeadlineMs - System::MonotonicMs();
        if (remainingMs <= 0) {
            break;
        }
        SleepMilliseconds(remainingMs > POLL_INTERVAL_MS ? POLL_INTERVAL_MS : remainingMs);
    }
    if (!reaped) {
        const int killResult = kill(-serverProcessId, SIGKILL);
        (void)killResult;
        for (;;) {
            int childStatus = 0;
            const pid_t waitResult = waitpid(serverProcessId, &childStatus, 0);
            if (waitResult >= 0) {
                break;
            }
            if (errno == EINTR) {
                continue;
            }
            break;
        }
    }
}

// 在 127.0.0.1 上监听，失败返回 -1
int OpenLoopbackListener(uint16_t port)
{
    const int listener = socket(AF_INET, SOCK_STREAM | SOCK_CLOEXEC, 0);
    if (listener < 0) {
        return -1;
    }
    int reuseOption = 1;
    if (setsockopt(listener, SOL_SOCKET, SO_REUSEADDR, &reuseOption, sizeof(reuseOption)) != 0) {
        close(listener);
        return -1;
    }
    struct sockaddr_in address;
    memset(&address, 0, sizeof(address));
    address.sin_family = static_cast<sa_family_t>(AF_INET);
    address.sin_port = htons(port);
    if (inet_pton(AF_INET, LOOPBACK_ADDRESS, &address.sin_addr) != 1) {
        close(listener);
        return -1;
    }
    if (bind(listener, reinterpret_cast<const struct sockaddr*>(&address), static_cast<socklen_t>(sizeof(address))) != 0) {
        close(listener);
        return -1;
    }
    if (listen(listener, 1) != 0) {
        close(listener);
        return -1;
    }
    return listener;
}

// 等待一个连接并接到标准输入输出；成功返回 true
bool AcceptDebugConnection(int listener)
{
    int connection = -1;
    for (;;) {
        connection = accept4(listener, nullptr, nullptr, SOCK_CLOEXEC);
        if (connection >= 0) {
            break;
        }
        if (errno == EINTR || errno == ECONNABORTED) {
            continue;
        }
        close(listener);
        return false;
    }
    close(listener);

    int noDelayOption = 1;
    const int noDelayResult = setsockopt(connection, IPPROTO_TCP, TCP_NODELAY, &noDelayOption, sizeof(noDelayOption));
    (void)noDelayResult;

    if (dup2(connection, STDIN_FILENO) < 0 || dup2(connection, STDOUT_FILENO) < 0) {
        if (connection > STDERR_FILENO) {
            close(connection);
        }
        return false;
    }
    if (connection > STDERR_FILENO) {
        close(connection);
    }
    return true;
}

// 监督进程的主体：屏蔽信号后启动调试服务，写入状态文件，等待结束或到期，清理后退出
int RunSupervisor(void* context)
{
    const SupervisorContext* supervisor = static_cast<const SupervisorContext*>(context);

    // 启动失败标记的文件名与路径
    char failedName[SESSION_NAME_BYTES];
    char failedPath[PATH_BYTES];
    const bool failedNameOk = MakeSessionName(failedName, sizeof(failedName), FAILED_NAME_PREFIX, supervisor->id);
    const bool failedPathOk = MakeFilePath(failedPath, sizeof(failedPath), supervisor->stateDirectory, failedName);
    // 写失败标记；父进程读取后删除它
    const auto writeFailedMarker = [&]() {
        if (!failedNameOk || !failedPathOk) {
            return;
        }
        const int markerDescriptor = open(failedPath, O_CREAT | O_WRONLY | O_TRUNC | O_CLOEXEC, 0600);
        if (markerDescriptor >= 0) {
            close(markerDescriptor);
        }
    };

    // 屏蔽需要等待的信号；整个等待过程靠 sigtimedwait 取信号，从不恢复屏蔽，
    // 避免被信号直接结束而跳过清理；调试服务的子进程解除屏蔽后 execv
    sigset_t blockedSignals;
    sigemptyset(&blockedSignals);
    sigaddset(&blockedSignals, SIGTERM);
    sigaddset(&blockedSignals, SIGINT);
    sigaddset(&blockedSignals, SIGHUP);
    sigaddset(&blockedSignals, SIGCHLD);
    const int maskResult = sigprocmask(SIG_BLOCK, &blockedSignals, nullptr);
    if (maskResult != 0) {
        writeFailedMarker();
        return 1;
    }

    // 启动调试服务：子进程进入自己的进程组，监督者结束时由内核对它发 SIGKILL
    const pid_t serverProcessId = fork();
    if (serverProcessId < 0) {
        writeFailedMarker();
        return 1;
    }
    if (serverProcessId == 0) {
        const pid_t groupResult = setpgid(0, 0);
        (void)groupResult;
        // 设置失败无法保证监督者死时自己也结束，直接退出
        if (prctl(PR_SET_PDEATHSIG, SIGKILL) != 0) {
            _exit(127);
        }
        const int restoreResult = sigprocmask(SIG_UNBLOCK, &blockedSignals, nullptr);
        (void)restoreResult;
        if (supervisor->arguments == nullptr || supervisor->arguments[0] == nullptr) {
            _exit(127);
        }
        if (access(supervisor->arguments[0], X_OK) != 0) {
            _exit(127);
        }
        const int listener = OpenLoopbackListener(supervisor->port);
        if (listener < 0 || !AcceptDebugConnection(listener)) {
            _exit(127);
        }
        execv(supervisor->arguments[0], const_cast<char* const*>(supervisor->arguments));
        _exit(127);
    }
    const pid_t groupResult = setpgid(serverProcessId, serverProcessId);
    (void)groupResult;

    // 等 300 毫秒，看调试服务是否立刻退出
    bool stopAfterReady = false;
    bool stopRequested = false;
    const SigWaitResult readyResult = WaitForSignal(blockedSignals, READY_WAIT_MS, stopRequested);
    if (readyResult == SigWaitResult::FAILED) {
        writeFailedMarker();
        StopServerProcess(serverProcessId, TERMINATE_WAIT_MS);
        return 1;
    }
    if (readyResult == SigWaitResult::SIGNAL) {
        if (ReapServerProcess(serverProcessId)) {
            writeFailedMarker();
            return 1;
        }
        // 调试服务还在：取出已经到达的结束信号，记着它稍后直接结束
        const bool drained = DrainStopSignals(blockedSignals);
        // 清信号期间调试服务可能刚好退出，它的 SIGCHLD 已经被丢弃，这里再检查一次
        if (ReapServerProcess(serverProcessId)) {
            writeFailedMarker();
            return 1;
        }
        stopAfterReady = stopRequested || drained;
    }

    // 调试服务已经跑起来了：写状态文件
    Base::Arena arena(CONTENT_ARENA_CHUNK_BYTES, CONTENT_ARENA_MAX_BYTES);
    System::ProcessInfo serverInfo;
    const Base::Status serverStatus = System::ReadProcess(arena, System::PROC_ROOT, static_cast<int>(serverProcessId), serverInfo);
    System::ProcessInfo selfInfo;
    const Base::Status selfStatus = System::ReadProcess(arena, System::PROC_ROOT, static_cast<int>(getpid()), selfInfo);
    if (!serverStatus.IsOk() || !selfStatus.IsOk()) {
        writeFailedMarker();
        StopServerProcess(serverProcessId, TERMINATE_WAIT_MS);
        return 1;
    }

    SessionRecord record;
    record.supervisorId = static_cast<int>(getpid());
    record.supervisorStart = selfInfo.startTicks;
    record.serverId = static_cast<int>(serverProcessId);
    record.serverStart = serverInfo.startTicks;
    record.port = supervisor->port;
    record.expiresAtMs = supervisor->expiresAtMs;

    char stateName[SESSION_NAME_BYTES];
    if (!MakeSessionName(stateName, sizeof(stateName), SESSION_NAME_PREFIX, supervisor->id)
        || !WriteSessionState(supervisor->stateDirectory, stateName, record).IsOk()) {
        writeFailedMarker();
        StopServerProcess(serverProcessId, TERMINATE_WAIT_MS);
        return 1;
    }

    // 等待：用 sigtimedwait 等调试服务退出；收到结束信号时结束调度
    // 每次最多等 1 小时，到期时刻按 CLOCK_MONOTONIC 计算
    const int64_t waitDeadlineMs = supervisor->expiresAtMs;
    bool finished = false;
    for (;;) {
        if (stopAfterReady) {
            break;
        }
        const int64_t remainingMs = waitDeadlineMs - System::MonotonicMs();
        if (remainingMs <= 0) {
            break;
        }
        bool waitStopRequested = false;
        const SigWaitResult waitResult = WaitForSignal(blockedSignals, remainingMs, waitStopRequested);
        if (waitResult == SigWaitResult::FAILED) {
            break;
        }
        if (ReapServerProcess(serverProcessId)) {
            finished = true;
            break;
        }
        // 取出已经到达的结束信号，同时丢弃已经到达的 SIGCHLD
        const bool drained = DrainStopSignals(blockedSignals);
        if (waitStopRequested || drained) {
            break;
        }
        // 清信号期间调试服务可能刚好退出，它的 SIGCHLD 已经被丢弃，这里再检查一次
        if (ReapServerProcess(serverProcessId)) {
            finished = true;
            break;
        }
        // 到期检查在下一轮循环开始
    }
    if (!finished) {
        StopServerProcess(serverProcessId, TERMINATE_WAIT_MS);
    }
    const bool removed = System::RemoveStateFile(supervisor->stateDirectory, stateName);
    (void)removed;
    return 0;
}
}

Base::Status StartDebugSession(Base::Arena& arena, const char* stateDirectory, const DebugRequest& request, int64_t deadlineMs, DebugSession& session)
{
    if (request.lifetimeSeconds < MIN_LIFETIME_SECONDS || request.lifetimeSeconds > MAX_LIFETIME_SECONDS) {
        return Base::Status::Fail(Base::StatusCode::INVALID_ARGUMENT, INVALID_REQUEST_MESSAGE);
    }
    const int64_t lifetimeMs = static_cast<int64_t>(request.lifetimeSeconds) * MILLISECONDS_PER_SECOND;
    const int64_t expiresAtMs = System::MonotonicMs() + lifetimeMs;
    return StartDebugSessionUntil(arena, stateDirectory, request, expiresAtMs, deadlineMs, session);
}

Base::Status StartDebugSessionUntil(Base::Arena& arena, const char* stateDirectory, const DebugRequest& request, int64_t expiresAtMs, int64_t deadlineMs, DebugSession& session)
{
    if (stateDirectory == nullptr || request.arguments == nullptr || request.arguments[0] == nullptr
        || request.port < MIN_DEBUG_PORT || expiresAtMs < 0) {
        return Base::Status::Fail(Base::StatusCode::INVALID_ARGUMENT, INVALID_REQUEST_MESSAGE);
    }

    DebugLockGuard lockGuard;
    const Base::Status lockStatus = AcquireDebugLock(lockGuard, stateDirectory, deadlineMs);
    if (!lockStatus.IsOk()) {
        return lockStatus;
    }

    // 先列出还在运行的会话：检查数量与端口是否冲突
    Base::Array<DebugSession> sessions(arena);
    const Base::Status listStatus = ListSessionsLocked(arena, stateDirectory, sessions);
    if (!listStatus.IsOk()) {
        return listStatus;
    }
    if (sessions.Count() >= MAX_SESSION_COUNT) {
        return Base::Status::Fail(Base::StatusCode::UNAVAILABLE, TOO_MANY_SESSIONS_MESSAGE);
    }
    for (size_t index = 0; index < sessions.Count(); ++index) {
        if (sessions.At(index).port == request.port) {
            return Base::Status::Fail(Base::StatusCode::UNAVAILABLE, PORT_IN_USE_MESSAGE);
        }
    }
    if (IsPortInUse(request.port)) {
        return Base::Status::Fail(Base::StatusCode::UNAVAILABLE, PORT_IN_USE_MESSAGE);
    }

    // 随机编号，避开已经存在的状态文件
    Base::TextView id;
    char idText[SESSION_ID_LENGTH + 1];
    bool idFound = false;
    for (int attempt = 0; attempt < MAX_ID_ATTEMPTS; ++attempt) {
        const Base::Status randomStatus = GenerateSessionId(id, idText);
        if (!randomStatus.IsOk()) {
            return randomStatus;
        }
        char stateName[SESSION_NAME_BYTES];
        if (!MakeSessionName(stateName, sizeof(stateName), SESSION_NAME_PREFIX, idText)) {
            return Base::Status::Fail(Base::StatusCode::UNAVAILABLE, CANNOT_START_MESSAGE);
        }
        Base::Arena probeArena(CONTENT_ARENA_CHUNK_BYTES, CONTENT_ARENA_MAX_BYTES);
        Base::TextBuffer probeContent(probeArena, CONTENT_BUFFER_BYTES);
        const Base::Status probeStatus = System::ReadStateFile(stateDirectory, stateName, probeContent);
        if (probeStatus.code == Base::StatusCode::NOT_FOUND) {
            idFound = true;
            break;
        }
    }
    if (!idFound) {
        return Base::Status::Fail(Base::StatusCode::UNAVAILABLE, CANNOT_START_MESSAGE);
    }

    // 交给监督者的上下文；字段里的指针都指向本函数里保存的缓冲，建立独立进程期间有效
    SupervisorContext supervisor;
    supervisor.arguments = request.arguments;
    supervisor.id = idText;
    supervisor.stateDirectory = stateDirectory;
    supervisor.expiresAtMs = expiresAtMs;
    supervisor.port = request.port;

    pid_t supervisorPid = 0;
    const Base::Status detachedStatus = System::StartDetached(RunSupervisor, &supervisor, supervisorPid);
    if (!detachedStatus.IsOk()) {
        return Base::Status::Fail(Base::StatusCode::UNAVAILABLE, CANNOT_START_MESSAGE);
    }

    char stateName[SESSION_NAME_BYTES];
    char failedName[SESSION_NAME_BYTES];
    if (!MakeSessionName(stateName, sizeof(stateName), SESSION_NAME_PREFIX, idText)
        || !MakeSessionName(failedName, sizeof(failedName), FAILED_NAME_PREFIX, idText)) {
        const int killResult = kill(supervisorPid, SIGTERM);
        (void)killResult;
        return Base::Status::Fail(Base::StatusCode::UNAVAILABLE, CANNOT_START_MESSAGE);
    }

    // 最多等 3 秒（受 deadlineMs 限制），每 20 毫秒检查一次
    int64_t waitDeadlineMs = System::MonotonicMs() + START_WAIT_MS;
    if (deadlineMs < waitDeadlineMs) {
        waitDeadlineMs = deadlineMs;
    }
    for (;;) {
        SessionRecord record;
        const Base::Status readStatus = ReadSessionRecord(stateDirectory, stateName, record);
        if (readStatus.IsOk()) {
            Base::TextView copiedId;
            if (!CopySessionId(arena, id, copiedId)) {
                const int killResult = kill(supervisorPid, SIGTERM);
                (void)killResult;
                return Base::Status::Fail(Base::StatusCode::UNAVAILABLE, CANNOT_START_MESSAGE);
            }
            session.id = copiedId;
            session.processId = record.serverId;
            session.port = record.port;
            session.expiresAtMs = record.expiresAtMs;
            return Base::Status::Ok();
        }
        {
            Base::Arena failedArena(CONTENT_ARENA_CHUNK_BYTES, CONTENT_ARENA_MAX_BYTES);
            Base::TextBuffer failedContent(failedArena, CONTENT_BUFFER_BYTES);
            const Base::Status failedStatus = System::ReadStateFile(stateDirectory, failedName, failedContent);
            if (failedStatus.IsOk()) {
                const bool removed = System::RemoveStateFile(stateDirectory, failedName);
                (void)removed;
                return Base::Status::Fail(Base::StatusCode::UNAVAILABLE, SERVER_NOT_STARTED_MESSAGE);
            }
        }
        if (System::MonotonicMs() >= waitDeadlineMs) {
            const int killResult = kill(supervisorPid, SIGTERM);
            (void)killResult;
            return Base::Status::Fail(Base::StatusCode::TIMED_OUT, START_TIMED_OUT_MESSAGE);
        }
        SleepMilliseconds(POLL_INTERVAL_MS);
    }
}

Base::Status ListDebugSessions(Base::Arena& arena, const char* stateDirectory, Base::Array<DebugSession>& sessions)
{
    if (stateDirectory == nullptr) {
        return Base::Status::Fail(Base::StatusCode::INVALID_ARGUMENT, INVALID_REQUEST_MESSAGE);
    }
    DebugLockGuard lockGuard;
    const Base::Status lockStatus = AcquireDebugLock(lockGuard, stateDirectory, System::MonotonicMs());
    if (!lockStatus.IsOk()) {
        return lockStatus;
    }
    return ListSessionsLocked(arena, stateDirectory, sessions);
}

Base::Status StopDebugSession(const char* stateDirectory, Base::TextView id, int64_t deadlineMs, DebugStopResult& result)
{
    result = DebugStopResult::ALREADY_ENDED;
    if (stateDirectory == nullptr || !IsValidSessionId(id)) {
        return Base::Status::Fail(Base::StatusCode::INVALID_ARGUMENT, INVALID_SESSION_ID_MESSAGE);
    }

    DebugLockGuard lockGuard;
    const Base::Status lockStatus = AcquireDebugLock(lockGuard, stateDirectory, deadlineMs);
    if (!lockStatus.IsOk()) {
        return lockStatus;
    }

    // 编号里只有小写十六进制字符，可以直接拼成状态名
    char idText[SESSION_ID_LENGTH + 1];
    memcpy(idText, id.data, SESSION_ID_LENGTH);
    idText[SESSION_ID_LENGTH] = '\0';
    char stateName[SESSION_NAME_BYTES];
    if (!MakeSessionName(stateName, sizeof(stateName), SESSION_NAME_PREFIX, idText)) {
        return Base::Status::Fail(Base::StatusCode::INVALID_ARGUMENT, INVALID_SESSION_ID_MESSAGE);
    }

    SessionRecord record;
    const Base::Status readStatus = ReadSessionRecord(stateDirectory, stateName, record);
    if (readStatus.code == Base::StatusCode::NOT_FOUND) {
        return Base::Status::Fail(Base::StatusCode::NOT_FOUND, SESSION_NOT_FOUND_MESSAGE);
    }
    if (!readStatus.IsOk()) {
        // 记录内容不对：删除文件并按之前已经结束处理
        const bool removed = System::RemoveStateFile(stateDirectory, stateName);
        (void)removed;
        return Base::Status::Ok();
    }
    if (!IsProcessAlive(record.supervisorId, record.supervisorStart)) {
        // 监督进程不在：顺便清理，按之前已经结束处理
        const bool removed = CleanupSessionRecord(stateDirectory, stateName, record);
        (void)removed;
        return Base::Status::Ok();
    }

    // 监督进程还在：通知它结束，每 20 毫秒检查状态文件是否消失，直到消失或期限到
    const int killResult = kill(record.supervisorId, SIGTERM);
    (void)killResult;
    for (;;) {
        Base::Arena probeArena(CONTENT_ARENA_CHUNK_BYTES, CONTENT_ARENA_MAX_BYTES);
        Base::TextBuffer probeContent(probeArena, CONTENT_BUFFER_BYTES);
        const Base::Status probeStatus = System::ReadStateFile(stateDirectory, stateName, probeContent);
        if (probeStatus.code == Base::StatusCode::NOT_FOUND) {
            result = DebugStopResult::STOPPED;
            return Base::Status::Ok();
        }
        if (System::MonotonicMs() >= deadlineMs) {
            return Base::Status::Fail(Base::StatusCode::TIMED_OUT, STOP_TIMED_OUT_MESSAGE);
        }
        SleepMilliseconds(POLL_INTERVAL_MS);
    }
}

}
