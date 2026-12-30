// 独立进程实现：两次 fork 加 setsid 建立新会话，改写标准输入输出并关闭其余描述符后执行任务。
// SPDX-License-Identifier: GPL-3.0-only

#include "System/DetachedProcess.h"

#include "Base/Status.h"

#include <dirent.h>
#include <errno.h>
#include <fcntl.h>
#include <signal.h>
#include <stddef.h>
#include <string.h>
#include <sys/stat.h>
#include <sys/types.h>
#include <sys/wait.h>
#include <unistd.h>

namespace System {

namespace {
// 失败的英文说明
const char* const CANNOT_START_MESSAGE = "cannot start a background process";

// 每轮从 /proc/self/fd 收集的描述符个数上限
const size_t MAX_FD_BATCH = 256;

// /proc 打不开时从 3 关闭到 sysconf(_SC_OPEN_MAX) 的最大编号
const int MAX_CONFIGURED_FD = 65536;

// /proc/self/fd 的路径
const char* const FD_DIRECTORY_PATH = "/proc/self/fd";

// 恢复默认处理时要遍历的最高信号编号
const int MAX_SIGNAL_NUMBER = 64;

// 逐字节解析十进制描述符号，只接受纯数字且不超过上限
bool ParseDescriptor(const char* text, int& descriptor, int maximum)
{
    if (text == nullptr || text[0] == '\0') {
        return false;
    }
    int value = 0;
    for (size_t index = 0; text[index] != '\0'; ++index) {
        const char current = text[index];
        if (current < '0' || current > '9') {
            return false;
        }
        const int digit = current - '0';
        if (value > (maximum - digit) / 10) {
            return false;
        }
        value = value * 10 + digit;
    }
    descriptor = value;
    return true;
}

// 通过 /proc/self/fd 关闭 3 以上的全部描述符；打不开 /proc 时按配置的最大编号逐个关闭
void CloseOtherDescriptors()
{
    int maxConfigured = static_cast<int>(sysconf(_SC_OPEN_MAX));
    if (maxConfigured < 0 || maxConfigured > MAX_CONFIGURED_FD) {
        maxConfigured = MAX_CONFIGURED_FD;
    }

    for (;;) {
        const int directoryDescriptor = open(FD_DIRECTORY_PATH, O_RDONLY | O_DIRECTORY | O_CLOEXEC);
        if (directoryDescriptor < 0) {
            // 没有 /proc 时退回逐个关闭
            for (int descriptor = 3; descriptor < maxConfigured; ++descriptor) {
                close(descriptor);
            }
            return;
        }
        DIR* directoryStream = fdopendir(directoryDescriptor);
        if (directoryStream == nullptr) {
            close(directoryDescriptor);
            for (int descriptor = 3; descriptor < maxConfigured; ++descriptor) {
                close(descriptor);
            }
            return;
        }

        int collected[MAX_FD_BATCH];
        size_t collectedCount = 0;
        for (;;) {
            const struct dirent* entry = readdir(directoryStream);
            if (entry == nullptr) {
                break;
            }
            if (strcmp(entry->d_name, ".") == 0 || strcmp(entry->d_name, "..") == 0) {
                continue;
            }
            int descriptor = -1;
            if (!ParseDescriptor(entry->d_name, descriptor, maxConfigured)) {
                continue;
            }
            // 跳过自己、标准输入输出以及已经收集满的批次
            if (descriptor < 3 || descriptor == directoryDescriptor || collectedCount >= MAX_FD_BATCH) {
                continue;
            }
            collected[collectedCount] = descriptor;
            ++collectedCount;
        }
        closedir(directoryStream);
        if (collectedCount == 0) {
            return;
        }
        for (size_t index = 0; index < collectedCount; ++index) {
            close(collected[index]);
        }
    }
}

// 把 1 到 64 的信号恢复成默认处理，SIGKILL 与 SIGSTOP 无法设置所以跳过
void ResetSignalsToDefault()
{
    for (int signalNumber = 1; signalNumber <= MAX_SIGNAL_NUMBER; ++signalNumber) {
        if (signalNumber == SIGKILL || signalNumber == SIGSTOP) {
            continue;
        }
        struct sigaction defaultAction;
        defaultAction.sa_handler = SIG_DFL;
        sigemptyset(&defaultAction.sa_mask);
        defaultAction.sa_flags = 0;
        // 设置失败的信号忽略
        sigaction(signalNumber, &defaultAction, nullptr);
    }
    // 写管道和标准输出时被关闭的管道不应该杀掉进程
    struct sigaction ignoreAction;
    ignoreAction.sa_handler = SIG_IGN;
    sigemptyset(&ignoreAction.sa_mask);
    ignoreAction.sa_flags = 0;
    sigaction(SIGPIPE, &ignoreAction, nullptr);

    sigset_t emptyMask;
    sigemptyset(&emptyMask);
    sigprocmask(SIG_SETMASK, &emptyMask, nullptr);
}

// 在孙进程里完成全部准备工作后执行任务并退出，不返回
[[noreturn]] void RunDetachedTask(DetachedTask task, void* context, int notifyDescriptor)
{
    const pid_t ownPid = getpid();
    // 把进程号写给父进程，写失败时父进程收不到进程号就会报告启动失败
    size_t written = 0;
    while (written < sizeof(ownPid)) {
        const ssize_t result = write(notifyDescriptor, reinterpret_cast<const char*>(&ownPid) + written, sizeof(ownPid) - written);
        if (result < 0) {
            if (errno == EINTR) {
                continue;
            }
            break;
        }
        if (result == 0) {
            break;
        }
        written += static_cast<size_t>(result);
    }
    close(notifyDescriptor);

    const int chdirResult = chdir("/");
    (void)chdirResult;
    umask(077);

    // 标准输入输出接到 /dev/null，dup2 失败时进程无法正常运行，直接退出
    const int devNullDescriptor = open("/dev/null", O_RDWR);
    if (devNullDescriptor < 0) {
        _exit(127);
    }
    if (dup2(devNullDescriptor, STDIN_FILENO) < 0
        || dup2(devNullDescriptor, STDOUT_FILENO) < 0
        || dup2(devNullDescriptor, STDERR_FILENO) < 0) {
        close(devNullDescriptor);
        _exit(127);
    }
    if (devNullDescriptor > STDERR_FILENO) {
        close(devNullDescriptor);
    }

    // 描述符和信号先恢复干净再交给任务
    CloseOtherDescriptors();
    ResetSignalsToDefault();
    // 任务的返回值作为退出码交给内核截断
    _exit(task(context));
}

// 关闭管道两端里还没有关闭的那一端
void ClosePipe(int pipeDescriptors[2])
{
    if (pipeDescriptors[0] >= 0) {
        close(pipeDescriptors[0]);
        pipeDescriptors[0] = -1;
    }
    if (pipeDescriptors[1] >= 0) {
        close(pipeDescriptors[1]);
        pipeDescriptors[1] = -1;
    }
}

// 从管道里读满一个进程号，读不到或读错返回 false
bool ReadProcessId(int descriptor, pid_t& processId)
{
    char buffer[sizeof(pid_t)];
    size_t receivedTotal = 0;
    while (receivedTotal < sizeof(buffer)) {
        const ssize_t result = read(descriptor, buffer + receivedTotal, sizeof(buffer) - receivedTotal);
        if (result < 0) {
            if (errno == EINTR) {
                continue;
            }
            return false;
        }
        if (result == 0) {
            break;
        }
        receivedTotal += static_cast<size_t>(result);
    }
    if (receivedTotal != sizeof(buffer)) {
        return false;
    }
    memcpy(&processId, buffer, sizeof(processId));
    return processId > 0;
}

// 等待第一个子进程退出，被信号打断时重试，失败时返回 false
bool WaitForFirstChild(pid_t childPid)
{
    int childStatus = 0;
    for (;;) {
        const pid_t waitResult = waitpid(childPid, &childStatus, 0);
        if (waitResult == childPid) {
            return true;
        }
        if (waitResult < 0 && errno == EINTR) {
            continue;
        }
        return false;
    }
}
}

Base::Status StartDetached(DetachedTask task, void* context, pid_t& processId)
{
    processId = 0;
    if (task == nullptr) {
        return Base::Status::Fail(Base::StatusCode::INVALID_ARGUMENT, CANNOT_START_MESSAGE);
    }

    int pipeDescriptors[2] = {-1, -1};
    if (pipe2(pipeDescriptors, O_CLOEXEC) != 0) {
        return Base::Status::Fail(Base::StatusCode::UNAVAILABLE, CANNOT_START_MESSAGE);
    }

    const pid_t firstChildPid = fork();
    if (firstChildPid < 0) {
        ClosePipe(pipeDescriptors);
        return Base::Status::Fail(Base::StatusCode::UNAVAILABLE, CANNOT_START_MESSAGE);
    }
    if (firstChildPid == 0) {
        // 第一个子进程：建立新会话后再 fork，自己立即退出，让孙进程不由当前进程直接管理
        close(pipeDescriptors[0]);
        if (setsid() < 0) {
            _exit(1);
        }
        const pid_t secondChildPid = fork();
        if (secondChildPid < 0) {
            _exit(1);
        }
        if (secondChildPid == 0) {
            RunDetachedTask(task, context, pipeDescriptors[1]);
        }
        _exit(0);
    }

    // 父进程只保留读端，读完进程号后管道关闭
    close(pipeDescriptors[1]);
    pipeDescriptors[1] = -1;

    pid_t detachedPid = 0;
    const bool readSuccess = ReadProcessId(pipeDescriptors[0], detachedPid);
    ClosePipe(pipeDescriptors);
    const bool waitSuccess = WaitForFirstChild(firstChildPid);
    if (!readSuccess || !waitSuccess) {
        return Base::Status::Fail(Base::StatusCode::UNAVAILABLE, CANNOT_START_MESSAGE);
    }
    processId = detachedPid;
    return Base::Status::Ok();
}

}
