// 进程执行实现：fork 出子进程并 execve，父进程用 poll 同时收集两个输出管道。
// SPDX-License-Identifier: GPL-3.0-only

#include "System/ProcessRunner.h"

#include "Base/TextView.h"
#include "System/Clock.h"

#include <errno.h>
#include <fcntl.h>
#include <poll.h>
#include <signal.h>
#include <stddef.h>
#include <sys/prctl.h>
#include <sys/types.h>
#include <sys/wait.h>
#include <unistd.h>

namespace System {

namespace {
// 调用失败的英文说明
const char* const INVALID_PROGRAM_MESSAGE = "program must be an absolute path";
const char* const PROGRAM_NOT_FOUND_MESSAGE = "program not found";
const char* const PERMISSION_DENIED_MESSAGE = "permission denied";
const char* const CANNOT_START_PROGRAM_MESSAGE = "cannot start program";
const char* const PROGRAM_TIMED_OUT_MESSAGE = "program timed out";
const char* const CANNOT_CREATE_PIPE_MESSAGE = "cannot create pipe";

// 等待子进程时 poll 的最长毫秒数
const int POLL_INTERVAL_MS = 50;

// 子进程关闭描述符时保留的最大编号
const int MAX_CLOSE_FD = 1023;

// 单次读取的字节数
const size_t CHUNK_BYTES = 4096;

// 子进程结束后最多再读的轮数：每轮每个管道 4096 字节，足够读完 64 KiB 的管道缓冲
const int MAX_DRAIN_ROUNDS = 64;

// 子进程恢复默认处理的信号
const int DEFAULT_SIGNALS[] = {
    SIGPIPE, SIGCHLD, SIGINT, SIGTERM, SIGQUIT, SIGHUP,
    SIGUSR1, SIGUSR2, SIGALRM, SIGTSTP, SIGTTIN, SIGTTOU, SIGCONT,
};

// 一条输出管道及其对应的输出缓冲
struct OutputChannel {
    // 管道描述符，关闭后为 -1
    int descriptor;
    // 输出缓冲，不拥有
    Base::TextBuffer* buffer;
};

// 在子进程里把信号的处置与掩码恢复成默认值
void ResetChildSignals()
{
    for (size_t index = 0; index < sizeof(DEFAULT_SIGNALS) / sizeof(DEFAULT_SIGNALS[0]); ++index) {
        struct sigaction defaultAction;
        defaultAction.sa_handler = SIG_DFL;
        sigemptyset(&defaultAction.sa_mask);
        defaultAction.sa_flags = 0;
        sigaction(DEFAULT_SIGNALS[index], &defaultAction, nullptr);
    }
    sigset_t emptyMask;
    sigemptyset(&emptyMask);
    sigprocmask(SIG_SETMASK, &emptyMask, nullptr);
}

// 在子进程里执行 execve；失败时把 errno 写入执行结果管道再退出，不返回
[[noreturn]] void RunChild(const char* const* arguments, int resultDescriptor)
{
    static char pathEntry[] = "PATH=/usr/sbin:/usr/bin:/sbin:/bin";
    static char languageEntry[] = "LANG=C";
    char* environment[] = {
        pathEntry,
        languageEntry,
        nullptr,
    };
    execve(arguments[0], const_cast<char* const*>(arguments), environment);
    const int errorNumber = errno;
    const ssize_t written = write(resultDescriptor, &errorNumber, sizeof(errorNumber));
    (void)written;
    _exit(127);
}

// fork 出子进程并 execve，返回子进程号；出错时返回 -1，失败原因由 errno 给出
pid_t StartChild(const char* const* arguments, int stdoutDescriptor, int stderrDescriptor, int resultDescriptor)
{
    const pid_t childPid = fork();
    if (childPid != 0) {
        return childPid;
    }

    // 下面是子进程：先建立自己的进程组，父进程退出时自己也跟着被杀
    setpgid(0, 0);
    const int deathSignalResult = prctl(PR_SET_PDEATHSIG, SIGKILL);
    (void)deathSignalResult;
    ResetChildSignals();

    // stdin 接到 /dev/null，stdout 和 stderr 接到各自的管道
    const int devNullDescriptor = open("/dev/null", O_RDONLY);
    if (devNullDescriptor < 0) {
        const int errorNumber = errno;
        const ssize_t written = write(resultDescriptor, &errorNumber, sizeof(errorNumber));
        (void)written;
        _exit(127);
    }
    if (dup2(devNullDescriptor, STDIN_FILENO) < 0
        || dup2(stdoutDescriptor, STDOUT_FILENO) < 0
        || dup2(stderrDescriptor, STDERR_FILENO) < 0) {
        const int errorNumber = errno;
        const ssize_t written = write(resultDescriptor, &errorNumber, sizeof(errorNumber));
        (void)written;
        _exit(127);
    }
    // 关闭除执行结果管道以外的全部描述符，目标已经被 dup2 复制到 0、1、2
    for (int descriptor = 3; descriptor <= MAX_CLOSE_FD; ++descriptor) {
        if (descriptor != resultDescriptor) {
            close(descriptor);
        }
    }

    RunChild(arguments, resultDescriptor);
}

// 从一个非阻塞管道里读一次数据并追加到输出缓冲，写满后继续读取并丢弃
void DrainChannel(OutputChannel& channel)
{
    char chunk[CHUNK_BYTES];
    const ssize_t received = read(channel.descriptor, chunk, sizeof(chunk));
    if (received < 0) {
        if (errno == EINTR || errno == EAGAIN || errno == EWOULDBLOCK) {
            return;
        }
        // 读取错误按管道结束处理
        close(channel.descriptor);
        channel.descriptor = -1;
        return;
    }
    if (received == 0) {
        close(channel.descriptor);
        channel.descriptor = -1;
        return;
    }
    Base::TextView piece;
    piece.data = chunk;
    piece.length = static_cast<size_t>(received);
    // 写满后 Append 会失败，这里照常丢弃，由调用者用 IsTruncated 判断
    (void)channel.buffer->Append(piece);
}

// 构造 pollfd 并等待两个输出管道，对就绪的管道读一次数据，返回 poll 的返回值
int PollChannels(OutputChannel& standardOutputChannel, OutputChannel& standardErrorChannel, int waitMs)
{
    struct pollfd pollDescriptors[2];
    nfds_t pollCount = 0;
    if (standardOutputChannel.descriptor >= 0) {
        pollDescriptors[pollCount].fd = standardOutputChannel.descriptor;
        pollDescriptors[pollCount].events = POLLIN;
        pollDescriptors[pollCount].revents = 0;
        ++pollCount;
    }
    if (standardErrorChannel.descriptor >= 0) {
        pollDescriptors[pollCount].fd = standardErrorChannel.descriptor;
        pollDescriptors[pollCount].events = POLLIN;
        pollDescriptors[pollCount].revents = 0;
        ++pollCount;
    }
    const int pollResult = poll(pollDescriptors, pollCount, waitMs);
    if (pollResult > 0) {
        for (nfds_t index = 0; index < pollCount; ++index) {
            if ((pollDescriptors[index].revents & (POLLIN | POLLHUP | POLLERR)) == 0) {
                continue;
            }
            if (pollDescriptors[index].fd == standardOutputChannel.descriptor) {
                DrainChannel(standardOutputChannel);
            } else if (pollDescriptors[index].fd == standardErrorChannel.descriptor) {
                DrainChannel(standardErrorChannel);
            }
        }
    }
    return pollResult;
}

// 关闭两个输出管道，避免描述符泄漏
void CloseChannels(OutputChannel& standardOutputChannel, OutputChannel& standardErrorChannel)
{
    if (standardOutputChannel.descriptor >= 0) {
        close(standardOutputChannel.descriptor);
        standardOutputChannel.descriptor = -1;
    }
    if (standardErrorChannel.descriptor >= 0) {
        close(standardErrorChannel.descriptor);
        standardErrorChannel.descriptor = -1;
    }
}

// 把描述符设成非阻塞，失败时保持原状
void SetNonBlocking(int descriptor)
{
    const int flags = fcntl(descriptor, F_GETFL);
    if (flags < 0) {
        return;
    }
    const int result = fcntl(descriptor, F_SETFL, flags | O_NONBLOCK);
    (void)result;
}

// 从一个已经结束的子进程的执行结果管道里读出 execve 失败时的 errno
int ReadExecError(int resultDescriptor)
{
    int errorNumber = 0;
    ssize_t received = 0;
    do {
        received = read(resultDescriptor, &errorNumber, sizeof(errorNumber));
    } while (received < 0 && errno == EINTR);
    if (received != static_cast<ssize_t>(sizeof(errorNumber))) {
        return 0;
    }
    return errorNumber;
}

// 把 execve 失败的 errno 映射成结果
Base::Status ExecFailureStatus(int errorNumber)
{
    if (errorNumber == ENOENT) {
        return Base::Status::Fail(Base::StatusCode::NOT_FOUND, PROGRAM_NOT_FOUND_MESSAGE);
    }
    if (errorNumber == EACCES) {
        return Base::Status::Fail(Base::StatusCode::PERMISSION_DENIED, PERMISSION_DENIED_MESSAGE);
    }
    return Base::Status::Fail(Base::StatusCode::UNAVAILABLE, CANNOT_START_PROGRAM_MESSAGE);
}
}

Base::Status RunProcess(const char* const* arguments, int64_t deadlineMs, Base::TextBuffer& standardOutput, Base::TextBuffer& standardError, ProcessResult& result)
{
    result.exited = false;
    result.exitCode = 0;
    result.signalNumber = 0;
    result.timedOut = false;

    if (arguments == nullptr || arguments[0] == nullptr || arguments[0][0] != '/') {
        return Base::Status::Fail(Base::StatusCode::INVALID_ARGUMENT, INVALID_PROGRAM_MESSAGE);
    }

    // 三条管道：标准输出、标准错误与执行结果
    int stdoutPipe[2] = {-1, -1};
    int stderrPipe[2] = {-1, -1};
    int resultPipe[2] = {-1, -1};
    if (pipe2(stdoutPipe, O_CLOEXEC) != 0 || pipe2(stderrPipe, O_CLOEXEC) != 0 || pipe2(resultPipe, O_CLOEXEC) != 0) {
        if (stdoutPipe[0] >= 0) {
            close(stdoutPipe[0]);
        }
        if (stdoutPipe[1] >= 0) {
            close(stdoutPipe[1]);
        }
        if (stderrPipe[0] >= 0) {
            close(stderrPipe[0]);
        }
        if (stderrPipe[1] >= 0) {
            close(stderrPipe[1]);
        }
        if (resultPipe[0] >= 0) {
            close(resultPipe[0]);
        }
        if (resultPipe[1] >= 0) {
            close(resultPipe[1]);
        }
        return Base::Status::Fail(Base::StatusCode::UNAVAILABLE, CANNOT_CREATE_PIPE_MESSAGE);
    }

    const pid_t childPid = StartChild(arguments, stdoutPipe[1], stderrPipe[1], resultPipe[1]);
    if (childPid < 0) {
        const int errorNumber = errno;
        close(stdoutPipe[0]);
        close(stdoutPipe[1]);
        close(stderrPipe[0]);
        close(stderrPipe[1]);
        close(resultPipe[0]);
        close(resultPipe[1]);
        return ExecFailureStatus(errorNumber);
    }
    // 父进程也设置一次进程组，避免和子进程里的 setpgid 竞争
    const int parentGroupResult = setpgid(childPid, childPid);
    (void)parentGroupResult;

    // 父进程不保留写端，这样读端读到 0 就说明写端已经全部关闭
    close(stdoutPipe[1]);
    close(stderrPipe[1]);
    close(resultPipe[1]);

    OutputChannel stdoutChannel;
    stdoutChannel.descriptor = stdoutPipe[0];
    stdoutChannel.buffer = &standardOutput;
    OutputChannel stderrChannel;
    stderrChannel.descriptor = stderrPipe[0];
    stderrChannel.buffer = &standardError;

    // 输出管道都设成非阻塞，读空后不会卡住
    SetNonBlocking(stdoutChannel.descriptor);
    SetNonBlocking(stderrChannel.descriptor);

    bool childExited = false;
    int childStatus = 0;
    bool timedOut = false;
    while (!childExited) {
        const int64_t remainingMs = deadlineMs - MonotonicMs();
        if (remainingMs <= 0) {
            timedOut = true;
            break;
        }
        int waitMs = POLL_INTERVAL_MS;
        if (remainingMs < static_cast<int64_t>(POLL_INTERVAL_MS)) {
            waitMs = static_cast<int>(remainingMs);
        }
        PollChannels(stdoutChannel, stderrChannel, waitMs);

        const pid_t waitResult = waitpid(childPid, &childStatus, WNOHANG);
        if (waitResult == childPid) {
            childExited = true;
        } else if (waitResult < 0 && errno != EINTR) {
            // 子进程已经无法等待，按已经结束处理
            childExited = true;
        }
    }

    // 子进程结束后清理它可能留下的孙进程，下面读数据时不会因为它们占着写端而等待
    kill(-childPid, SIGKILL);
    if (timedOut) {
        int killedStatus = 0;
        while (waitpid(childPid, &killedStatus, 0) < 0 && errno == EINTR) {
        }
    }

    // 读出 execve 失败时写入的 errno；子进程正常退出时管道里没有数据
    const int execErrorNumber = ReadExecError(resultPipe[0]);
    close(resultPipe[0]);

    // 读完管道里已有的数据：最多读固定轮数，免得脱离进程组的孙进程把这里拖住
    for (int round = 0; round < MAX_DRAIN_ROUNDS; ++round) {
        if (stdoutChannel.descriptor < 0 && stderrChannel.descriptor < 0) {
            break;
        }
        if (PollChannels(stdoutChannel, stderrChannel, 0) <= 0) {
            break;
        }
    }
    CloseChannels(stdoutChannel, stderrChannel);

    if (timedOut) {
        result.timedOut = true;
        return Base::Status::Fail(Base::StatusCode::TIMED_OUT, PROGRAM_TIMED_OUT_MESSAGE);
    }
    if (execErrorNumber != 0) {
        return ExecFailureStatus(execErrorNumber);
    }

    if (WIFEXITED(childStatus)) {
        result.exited = true;
        result.exitCode = WEXITSTATUS(childStatus);
        result.signalNumber = 0;
        return Base::Status::Ok();
    }
    if (WIFSIGNALED(childStatus)) {
        result.exited = false;
        result.exitCode = 0;
        result.signalNumber = WTERMSIG(childStatus);
        return Base::Status::Ok();
    }
    // 其他结束方式按非正常退出处理
    result.exited = false;
    result.exitCode = 0;
    result.signalNumber = 0;
    return Base::Status::Ok();
}

}
