// Posix 子进程实现：使用 pipe2、fork、execv 与进程组管理子进程生命周期。
// SPDX-License-Identifier: GPL-3.0-only
#include "Platform/ChildProcess.h"

#include "Base/Arena.h"
#include "Base/Runtime.h"
#include "Platform/Thread.h"

#include <errno.h>
#include <fcntl.h>
#include <signal.h>
#include <string.h>
#include <sys/types.h>
#include <sys/wait.h>
#include <unistd.h>

namespace Platform {

namespace {

// 安全关闭文件描述符并置为 -1
void CloseFdIfValid(int& fd)
{
    if (fd >= 0) {
        close(fd);
    }
    fd = -1;
}

// 把落在 0..2 的描述符挪到 >= 3，避免和标准流冲突
bool MoveAboveStandardFds(int& fd)
{
    if (fd < 0 || fd >= 3) {
        return true;
    }
    int moved = fcntl(fd, F_DUPFD_CLOEXEC, 3);
    if (moved < 0) {
        return false;
    }
    close(fd);
    fd = moved;
    return true;
}

// 创建带 O_CLOEXEC 的管道并避开 0..2
bool CreateSafePipe(int pipeFds[2])
{
    pipeFds[0] = -1;
    pipeFds[1] = -1;
    if (pipe2(pipeFds, O_CLOEXEC) != 0) {
        return false;
    }
    if (!MoveAboveStandardFds(pipeFds[0]) || !MoveAboveStandardFds(pipeFds[1])) {
        CloseFdIfValid(pipeFds[0]);
        CloseFdIfValid(pipeFds[1]);
        return false;
    }
    return true;
}

// Posix 子进程内部状态
struct ChildProcessState {
    Mutex lock;
    pid_t processId = -1;
    bool running = false;
    bool reaped = false;
    int cachedExitCode = 0;
    int inputWriteFd = -1;
    int outputReadFd = -1;
    int errorReadFd = -1;
};

}

// 构造子进程对象
ChildProcess::ChildProcess()
{
    static_assert(sizeof(ChildProcessState) <= sizeof(storage), "ChildProcess storage too small");
    static_assert(alignof(ChildProcessState) <= 16, "ChildProcess storage alignment too small");
    new (storage) ChildProcessState();
}

// 析构子进程对象
ChildProcess::~ChildProcess()
{
    Close();
    ChildProcessState* state = reinterpret_cast<ChildProcessState*>(storage);
    state->~ChildProcessState();
}

// 启动；arguments[0] 是程序的完整路径，不经过 shell
Base::Status ChildProcess::Start(const Base::Array<Base::TextView>& arguments)
{
    ChildProcessState* state = reinterpret_cast<ChildProcessState*>(storage);
    {
        MutexLock guard(state->lock);
        if (state->running) {
            return Base::Status::Fail(Base::StatusCode::INTERNAL, "child process already running");
        }
    }

    if (arguments.Count() == 0 || arguments.At(0).length == 0 || arguments.At(0).data[0] != '/') {
        return Base::Status::Fail(Base::StatusCode::INVALID_ARGUMENT, "invalid program arguments");
    }

    Base::Arena arena(4096, 262144);
    char** argv = static_cast<char**>(arena.Allocate((arguments.Count() + 1) * sizeof(char*), alignof(char*)));
    if (argv == nullptr) {
        return Base::Status::Fail(Base::StatusCode::UNAVAILABLE, "cannot start the program");
    }

    for (size_t index = 0; index < arguments.Count(); ++index) {
        Base::TextView arg = arguments.At(index);
        for (size_t charIndex = 0; charIndex < arg.length; ++charIndex) {
            if (arg.data[charIndex] == '\0') {
                return Base::Status::Fail(Base::StatusCode::INVALID_ARGUMENT, "invalid program arguments");
            }
        }
        char* copy = static_cast<char*>(arena.Allocate(arg.length + 1, 1));
        if (copy == nullptr) {
            return Base::Status::Fail(Base::StatusCode::UNAVAILABLE, "cannot start the program");
        }
        if (arg.length > 0) {
            memcpy(copy, arg.data, arg.length);
        }
        copy[arg.length] = '\0';
        argv[index] = copy;
    }
    argv[arguments.Count()] = nullptr;

    int inputPipe[2] = {-1, -1};
    int outputPipe[2] = {-1, -1};
    int errorPipe[2] = {-1, -1};
    int execPipe[2] = {-1, -1};

    if (!CreateSafePipe(inputPipe) ||
        !CreateSafePipe(outputPipe) ||
        !CreateSafePipe(errorPipe) ||
        !CreateSafePipe(execPipe)) {
        CloseFdIfValid(inputPipe[0]);
        CloseFdIfValid(inputPipe[1]);
        CloseFdIfValid(outputPipe[0]);
        CloseFdIfValid(outputPipe[1]);
        CloseFdIfValid(errorPipe[0]);
        CloseFdIfValid(errorPipe[1]);
        CloseFdIfValid(execPipe[0]);
        CloseFdIfValid(execPipe[1]);
        return Base::Status::Fail(Base::StatusCode::UNAVAILABLE, "cannot start the program");
    }

    pid_t childPid = fork();
    if (childPid < 0) {
        CloseFdIfValid(inputPipe[0]);
        CloseFdIfValid(inputPipe[1]);
        CloseFdIfValid(outputPipe[0]);
        CloseFdIfValid(outputPipe[1]);
        CloseFdIfValid(errorPipe[0]);
        CloseFdIfValid(errorPipe[1]);
        CloseFdIfValid(execPipe[0]);
        CloseFdIfValid(execPipe[1]);
        return Base::Status::Fail(Base::StatusCode::UNAVAILABLE, "cannot start the program");
    }

    if (childPid == 0) {
        setpgid(0, 0);

        sigset_t emptyMask;
        sigemptyset(&emptyMask);
        sigprocmask(SIG_SETMASK, &emptyMask, nullptr);
        signal(SIGPIPE, SIG_DFL);
        signal(SIGINT, SIG_DFL);
        signal(SIGTERM, SIG_DFL);
        signal(SIGHUP, SIG_DFL);

        if (dup2(inputPipe[0], STDIN_FILENO) < 0 ||
            dup2(outputPipe[1], STDOUT_FILENO) < 0 ||
            dup2(errorPipe[1], STDERR_FILENO) < 0) {
            int errorValue = errno;
            ssize_t ignored = write(execPipe[1], &errorValue, sizeof(errorValue));
            (void)ignored;
            _exit(127);
        }

        CloseFdIfValid(inputPipe[0]);
        CloseFdIfValid(inputPipe[1]);
        CloseFdIfValid(outputPipe[0]);
        CloseFdIfValid(outputPipe[1]);
        CloseFdIfValid(errorPipe[0]);
        CloseFdIfValid(errorPipe[1]);
        CloseFdIfValid(execPipe[0]);

        execv(argv[0], argv);
        int errorValue = errno;
        ssize_t ignored = write(execPipe[1], &errorValue, sizeof(errorValue));
        (void)ignored;
        _exit(127);
    }

    setpgid(childPid, childPid);
    CloseFdIfValid(inputPipe[0]);
    CloseFdIfValid(outputPipe[1]);
    CloseFdIfValid(errorPipe[1]);
    CloseFdIfValid(execPipe[1]);

    int childErrno = 0;
    ssize_t execRead = 0;
    for (;;) {
        execRead = read(execPipe[0], &childErrno, sizeof(childErrno));
        if (execRead < 0 && errno == EINTR) {
            continue;
        }
        break;
    }
    CloseFdIfValid(execPipe[0]);

    if (execRead > 0) {
        int status = 0;
        waitpid(childPid, &status, 0);
        CloseFdIfValid(inputPipe[1]);
        CloseFdIfValid(outputPipe[0]);
        CloseFdIfValid(errorPipe[0]);
        return Base::Status::Fail(Base::StatusCode::UNAVAILABLE, "cannot start the program");
    }

    MutexLock guard(state->lock);
    state->processId = childPid;
    state->running = true;
    state->reaped = false;
    state->cachedExitCode = 0;
    state->inputWriteFd = inputPipe[1];
    state->outputReadFd = outputPipe[0];
    state->errorReadFd = errorPipe[0];
    return Base::Status::Ok();
}

// 写一行并加换行
Base::Status ChildProcess::WriteLine(Base::TextView line)
{
    ChildProcessState* state = reinterpret_cast<ChildProcessState*>(storage);
    int writeFd = -1;
    {
        MutexLock guard(state->lock);
        if (!state->running || state->inputWriteFd < 0) {
            return Base::Status::Fail(Base::StatusCode::UNAVAILABLE, "connection closed");
        }
        writeFd = state->inputWriteFd;
    }

    size_t newlinePosition = 0;
    if (line.Find(Base::TextView{"\n", 1}, newlinePosition)) {
        return Base::Status::Fail(Base::StatusCode::INVALID_ARGUMENT, "line contains a newline");
    }

    Stream inputStream = static_cast<Stream>(writeFd);
    if (!WriteStream(inputStream, line.data, line.length) || !WriteStream(inputStream, "\n", 1)) {
        return Base::Status::Fail(Base::StatusCode::UNAVAILABLE, "connection closed");
    }
    return Base::Status::Ok();
}

// Close 之前有效
Stream ChildProcess::OutputStream() const
{
    const ChildProcessState* state = reinterpret_cast<const ChildProcessState*>(storage);
    if (state->outputReadFd < 0) {
        return INVALID_STREAM;
    }
    return static_cast<Stream>(state->outputReadFd);
}

// Close 之前有效
Stream ChildProcess::ErrorStream() const
{
    const ChildProcessState* state = reinterpret_cast<const ChildProcessState*>(storage);
    if (state->errorReadFd < 0) {
        return INVALID_STREAM;
    }
    return static_cast<Stream>(state->errorReadFd);
}

// 结束整个进程组；可以在别的线程读管道时调用，读取会随之结束
void ChildProcess::Terminate()
{
    ChildProcessState* state = reinterpret_cast<ChildProcessState*>(storage);
    MutexLock guard(state->lock);
    if (state->running && !state->reaped && state->processId > 0) {
        kill(-state->processId, SIGKILL);
    }
}

// 等进程退出，超时返回 false；可以重复调用，结果一样
bool ChildProcess::WaitForExit(uint32_t timeoutMs, int& exitCode)
{
    ChildProcessState* state = reinterpret_cast<ChildProcessState*>(storage);
    uint64_t startMs = NowMs();

    for (;;) {
        {
            MutexLock guard(state->lock);
            if (state->reaped) {
                exitCode = state->cachedExitCode;
                return true;
            }
            if (!state->running || state->processId <= 0) {
                return false;
            }
            int status = 0;
            pid_t waitResult = waitpid(state->processId, &status, WNOHANG);
            if (waitResult == state->processId) {
                int code = 1;
                if (WIFEXITED(status)) {
                    code = WEXITSTATUS(status);
                } else if (WIFSIGNALED(status)) {
                    code = 128 + WTERMSIG(status);
                }
                state->cachedExitCode = code;
                state->reaped = true;
                exitCode = code;
                return true;
            }
            if (waitResult < 0 && errno != EINTR) {
                return false;
            }
        }

        if (timeoutMs != WAIT_FOREVER) {
            uint64_t elapsed = NowMs() - startMs;
            if (elapsed >= static_cast<uint64_t>(timeoutMs)) {
                return false;
            }
        }
        usleep(10000);
    }
}

// 结束进程、回收并关闭全部句柄；调用前读管道的线程必须已经停下
void ChildProcess::Close()
{
    ChildProcessState* state = reinterpret_cast<ChildProcessState*>(storage);
    {
        MutexLock guard(state->lock);
        if (!state->running && state->inputWriteFd < 0 && state->outputReadFd < 0 && state->errorReadFd < 0) {
            return;
        }
    }

    Terminate();
    int unusedExitCode = 0;
    (void)WaitForExit(WAIT_FOREVER, unusedExitCode);

    MutexLock guard(state->lock);
    CloseFdIfValid(state->inputWriteFd);
    CloseFdIfValid(state->outputReadFd);
    CloseFdIfValid(state->errorReadFd);
    state->processId = -1;
    state->running = false;
    state->reaped = false;
    state->cachedExitCode = 0;
}

}
