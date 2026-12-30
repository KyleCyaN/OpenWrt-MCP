// Windows 子进程实现：使用句柄白名单、作业对象与无窗口模式创建子进程。
// SPDX-License-Identifier: GPL-3.0-only
#include "Platform/ChildProcess.h"

#include "Base/Arena.h"
#include "Base/Runtime.h"
#include "Platform/Thread.h"
#include "Process/CommandLine.h"
#include "Text/WideText.h"

#include <windows.h>
#include <stddef.h>
#include <stdlib.h>
#include <string.h>

namespace Platform {

namespace {

// 标准输入和标准输出管道缓冲区大小（2 MiB）
const DWORD STANDARD_PIPE_BUFFER_BYTES = 2 * 1024 * 1024;
// 标准错误管道缓冲区大小（64 KiB）
const DWORD ERROR_PIPE_BUFFER_BYTES = 64 * 1024;

// 安全关闭非空句柄并置空
void CloseHandleIfValid(HANDLE& handle)
{
    if (handle != nullptr && handle != INVALID_HANDLE_VALUE) {
        CloseHandle(handle);
    }
    handle = nullptr;
}

// 子进程三条管道的六个句柄
struct PipeHandles {
    HANDLE inputRead = nullptr;
    HANDLE inputWrite = nullptr;
    HANDLE outputRead = nullptr;
    HANDLE outputWrite = nullptr;
    HANDLE errorRead = nullptr;
    HANDLE errorWrite = nullptr;
};

// 关闭管道结构里的全部有效句柄
void ClosePipes(PipeHandles& pipes)
{
    CloseHandleIfValid(pipes.inputRead);
    CloseHandleIfValid(pipes.inputWrite);
    CloseHandleIfValid(pipes.outputRead);
    CloseHandleIfValid(pipes.outputWrite);
    CloseHandleIfValid(pipes.errorRead);
    CloseHandleIfValid(pipes.errorWrite);
}

// 创建一对管道，并取消父进程一端的继承属性
bool CreatePipePair(HANDLE& readHandle, HANDLE& writeHandle, DWORD bufferBytes, bool parentReads)
{
    SECURITY_ATTRIBUTES securityAttributes;
    securityAttributes.nLength = sizeof(SECURITY_ATTRIBUTES);
    securityAttributes.lpSecurityDescriptor = nullptr;
    securityAttributes.bInheritHandle = TRUE;

    if (!CreatePipe(&readHandle, &writeHandle, &securityAttributes, bufferBytes)) {
        readHandle = nullptr;
        writeHandle = nullptr;
        return false;
    }

    HANDLE parentHandle = parentReads ? readHandle : writeHandle;
    if (!SetHandleInformation(parentHandle, HANDLE_FLAG_INHERIT, 0)) {
        CloseHandleIfValid(readHandle);
        CloseHandleIfValid(writeHandle);
        return false;
    }
    return true;
}

// Windows 子进程内部状态
struct ChildProcessState {
    HANDLE jobHandle = nullptr;
    HANDLE processHandle = nullptr;
    HANDLE inputWriteHandle = nullptr;
    HANDLE outputReadHandle = nullptr;
    HANDLE errorReadHandle = nullptr;
    bool running = false;
    bool exited = false;
    int cachedExitCode = 0;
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
}

// 启动；arguments[0] 是程序的完整路径，不经过 shell
Base::Status ChildProcess::Start(const Base::Array<Base::TextView>& arguments)
{
    ChildProcessState* state = reinterpret_cast<ChildProcessState*>(storage);
    if (state->running) {
        return Base::Status::Fail(Base::StatusCode::INTERNAL, "child process already running");
    }
    if (arguments.Count() == 0) {
        return Base::Status::Fail(Base::StatusCode::INVALID_ARGUMENT, "invalid program arguments");
    }

    Base::Arena arena(4096, 262144);
    wchar_t* programWide = nullptr;
    if (!Text::ToWide(arena, arguments.At(0), programWide).IsOk()) {
        return Base::Status::Fail(Base::StatusCode::UNAVAILABLE, "cannot start the program");
    }

    wchar_t* commandLine = nullptr;
    if (!Process::BuildCommandLine(arena, arguments, commandLine).IsOk()) {
        return Base::Status::Fail(Base::StatusCode::UNAVAILABLE, "cannot start the program");
    }

    PipeHandles pipes;
    HANDLE job = nullptr;
    PROCESS_INFORMATION processInfo;
    memset(&processInfo, 0, sizeof(processInfo));
    LPPROC_THREAD_ATTRIBUTE_LIST attributeList = nullptr;

    if (!CreatePipePair(pipes.inputRead, pipes.inputWrite, STANDARD_PIPE_BUFFER_BYTES, false) ||
        !CreatePipePair(pipes.outputRead, pipes.outputWrite, STANDARD_PIPE_BUFFER_BYTES, true) ||
        !CreatePipePair(pipes.errorRead, pipes.errorWrite, ERROR_PIPE_BUFFER_BYTES, true)) {
        ClosePipes(pipes);
        return Base::Status::Fail(Base::StatusCode::UNAVAILABLE, "cannot start the program");
    }

    SIZE_T attributeListSize = 0;
    InitializeProcThreadAttributeList(nullptr, 1, 0, &attributeListSize);
    if (attributeListSize == 0) {
        ClosePipes(pipes);
        return Base::Status::Fail(Base::StatusCode::UNAVAILABLE, "cannot start the program");
    }

    attributeList = static_cast<LPPROC_THREAD_ATTRIBUTE_LIST>(malloc(attributeListSize));
    if (attributeList == nullptr) {
        ClosePipes(pipes);
        return Base::Status::Fail(Base::StatusCode::UNAVAILABLE, "cannot start the program");
    }

    if (!InitializeProcThreadAttributeList(attributeList, 1, 0, &attributeListSize)) {
        free(attributeList);
        ClosePipes(pipes);
        return Base::Status::Fail(Base::StatusCode::UNAVAILABLE, "cannot start the program");
    }

    HANDLE inheritHandles[3] = {pipes.inputRead, pipes.outputWrite, pipes.errorWrite};
    if (!UpdateProcThreadAttribute(attributeList, 0, PROC_THREAD_ATTRIBUTE_HANDLE_LIST, inheritHandles, sizeof(inheritHandles), nullptr, nullptr)) {
        DeleteProcThreadAttributeList(attributeList);
        free(attributeList);
        ClosePipes(pipes);
        return Base::Status::Fail(Base::StatusCode::UNAVAILABLE, "cannot start the program");
    }

    STARTUPINFOEXW startupInfo;
    memset(&startupInfo, 0, sizeof(startupInfo));
    startupInfo.StartupInfo.cb = sizeof(STARTUPINFOEXW);
    startupInfo.StartupInfo.dwFlags = STARTF_USESTDHANDLES;
    startupInfo.StartupInfo.hStdInput = pipes.inputRead;
    startupInfo.StartupInfo.hStdOutput = pipes.outputWrite;
    startupInfo.StartupInfo.hStdError = pipes.errorWrite;
    startupInfo.lpAttributeList = attributeList;

    DWORD creationFlags = CREATE_SUSPENDED | CREATE_NO_WINDOW | EXTENDED_STARTUPINFO_PRESENT | CREATE_UNICODE_ENVIRONMENT;
    BOOL created = CreateProcessW(programWide, commandLine, nullptr, nullptr, TRUE, creationFlags, nullptr, nullptr, &startupInfo.StartupInfo, &processInfo);

    DeleteProcThreadAttributeList(attributeList);
    free(attributeList);

    CloseHandleIfValid(pipes.inputRead);
    CloseHandleIfValid(pipes.outputWrite);
    CloseHandleIfValid(pipes.errorWrite);

    if (!created) {
        ClosePipes(pipes);
        return Base::Status::Fail(Base::StatusCode::UNAVAILABLE, "cannot start the program");
    }

    job = CreateJobObjectW(nullptr, nullptr);
    if (job == nullptr) {
        TerminateProcess(processInfo.hProcess, 1);
        CloseHandleIfValid(processInfo.hThread);
        CloseHandleIfValid(processInfo.hProcess);
        ClosePipes(pipes);
        return Base::Status::Fail(Base::StatusCode::UNAVAILABLE, "cannot start the program");
    }

    JOBOBJECT_EXTENDED_LIMIT_INFORMATION limitInfo;
    memset(&limitInfo, 0, sizeof(limitInfo));
    limitInfo.BasicLimitInformation.LimitFlags = JOB_OBJECT_LIMIT_KILL_ON_JOB_CLOSE;
    if (!SetInformationJobObject(job, JobObjectExtendedLimitInformation, &limitInfo, sizeof(limitInfo)) ||
        !AssignProcessToJobObject(job, processInfo.hProcess)) {
        TerminateProcess(processInfo.hProcess, 1);
        CloseHandleIfValid(job);
        CloseHandleIfValid(processInfo.hThread);
        CloseHandleIfValid(processInfo.hProcess);
        ClosePipes(pipes);
        return Base::Status::Fail(Base::StatusCode::UNAVAILABLE, "cannot start the program");
    }

    if (ResumeThread(processInfo.hThread) == static_cast<DWORD>(-1)) {
        TerminateJobObject(job, 1);
        CloseHandleIfValid(job);
        CloseHandleIfValid(processInfo.hThread);
        CloseHandleIfValid(processInfo.hProcess);
        ClosePipes(pipes);
        return Base::Status::Fail(Base::StatusCode::UNAVAILABLE, "cannot start the program");
    }

    CloseHandleIfValid(processInfo.hThread);

    state->jobHandle = job;
    state->processHandle = processInfo.hProcess;
    state->inputWriteHandle = pipes.inputWrite;
    state->outputReadHandle = pipes.outputRead;
    state->errorReadHandle = pipes.errorRead;
    state->running = true;
    state->exited = false;
    state->cachedExitCode = 0;
    return Base::Status::Ok();
}

// 写一行并加换行
Base::Status ChildProcess::WriteLine(Base::TextView line)
{
    ChildProcessState* state = reinterpret_cast<ChildProcessState*>(storage);
    if (!state->running || state->inputWriteHandle == nullptr) {
        return Base::Status::Fail(Base::StatusCode::UNAVAILABLE, "connection closed");
    }

    size_t newlinePosition = 0;
    if (line.Find(Base::TextView{"\n", 1}, newlinePosition)) {
        return Base::Status::Fail(Base::StatusCode::INVALID_ARGUMENT, "line contains a newline");
    }

    Stream inputStream = reinterpret_cast<Stream>(state->inputWriteHandle);
    if (!WriteStream(inputStream, line.data, line.length) || !WriteStream(inputStream, "\n", 1)) {
        return Base::Status::Fail(Base::StatusCode::UNAVAILABLE, "connection closed");
    }
    return Base::Status::Ok();
}

// Close 之前有效
Stream ChildProcess::OutputStream() const
{
    const ChildProcessState* state = reinterpret_cast<const ChildProcessState*>(storage);
    if (state->outputReadHandle == nullptr) {
        return INVALID_STREAM;
    }
    return reinterpret_cast<Stream>(state->outputReadHandle);
}

// Close 之前有效
Stream ChildProcess::ErrorStream() const
{
    const ChildProcessState* state = reinterpret_cast<const ChildProcessState*>(storage);
    if (state->errorReadHandle == nullptr) {
        return INVALID_STREAM;
    }
    return reinterpret_cast<Stream>(state->errorReadHandle);
}

// 结束整个进程组；可以在别的线程读管道时调用，读取会随之结束
void ChildProcess::Terminate()
{
    ChildProcessState* state = reinterpret_cast<ChildProcessState*>(storage);
    if (state->jobHandle != nullptr) {
        TerminateJobObject(state->jobHandle, 1);
    }
}

// 等进程退出，超时返回 false；可以重复调用，结果一样
bool ChildProcess::WaitForExit(uint32_t timeoutMs, int& exitCode)
{
    ChildProcessState* state = reinterpret_cast<ChildProcessState*>(storage);
    if (state->exited) {
        exitCode = state->cachedExitCode;
        return true;
    }
    if (state->processHandle == nullptr) {
        return false;
    }
    DWORD waitMs = timeoutMs == WAIT_FOREVER ? INFINITE : static_cast<DWORD>(timeoutMs);
    if (WaitForSingleObject(state->processHandle, waitMs) != WAIT_OBJECT_0) {
        return false;
    }
    DWORD rawCode = 0;
    if (!GetExitCodeProcess(state->processHandle, &rawCode)) {
        return false;
    }
    state->cachedExitCode = static_cast<int>(rawCode);
    state->exited = true;
    exitCode = state->cachedExitCode;
    return true;
}

// 结束进程、回收并关闭全部句柄；调用前读管道的线程必须已经停下
void ChildProcess::Close()
{
    ChildProcessState* state = reinterpret_cast<ChildProcessState*>(storage);
    if (!state->running && state->processHandle == nullptr && state->jobHandle == nullptr) {
        return;
    }
    Terminate();
    if (state->processHandle != nullptr) {
        WaitForSingleObject(state->processHandle, INFINITE);
    }
    CloseHandleIfValid(state->jobHandle);
    CloseHandleIfValid(state->processHandle);
    CloseHandleIfValid(state->inputWriteHandle);
    CloseHandleIfValid(state->outputReadHandle);
    CloseHandleIfValid(state->errorReadHandle);
    state->running = false;
    state->exited = false;
    state->cachedExitCode = 0;
}

}
