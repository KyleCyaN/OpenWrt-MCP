// Posix 主机环境实现：使用 getent 子进程解析主机、定位 ssh 与读取参数。
// SPDX-License-Identifier: GPL-3.0-only
#include "Platform/Host.h"

#include "Platform/ChildProcess.h"
#include "Platform/LineReader.h"
#include "Platform/Thread.h"

#include <string.h>
#include <sys/stat.h>
#include <unistd.h>

namespace Platform {

namespace {

// 最多保留的解析地址数量
const size_t MAX_RESOLVED_ADDRESSES = 16;
// 主机名解析超时时间（毫秒）
const uint32_t RESOLVE_TIMEOUT_MS = 10000;

// 检查地址是否已在列表中
bool ContainsAddress(const Base::Array<Base::TextView>& addresses, Base::TextView candidate)
{
    for (size_t index = 0; index < addresses.Count(); ++index) {
        if (addresses.At(index).Equals(candidate)) {
            return true;
        }
    }
    return false;
}

// 复制 TextView 到 Arena 并加结尾 0
const char* CopyToCString(Base::Arena& arena, Base::TextView text)
{
    char* copy = static_cast<char*>(arena.Allocate(text.length + 1, 1));
    if (copy == nullptr) {
        return nullptr;
    }
    if (text.length > 0) {
        memcpy(copy, text.data, text.length);
    }
    copy[text.length] = '\0';
    return copy;
}

// 解析超时监控上下文
struct ResolveTimeoutContext {
    Event cancelEvent;
    ChildProcess* process;

    // 构造超时上下文
    ResolveTimeoutContext(ChildProcess* targetProcess) : cancelEvent(true), process(targetProcess)
    {
    }
};

// 超时监控线程：10 秒内未取消则终止 getent
void ResolveTimeoutEntry(void* parameter)
{
    ResolveTimeoutContext* context = static_cast<ResolveTimeoutContext*>(parameter);
    if (!context->cancelEvent.Wait(RESOLVE_TIMEOUT_MS)) {
        context->process->Terminate();
    }
}

}

// 把主机名解析成 IP 文本，保持系统给的顺序，去掉重复，最多 16 个
// 程序静态链接，不能用 glibc 的 getaddrinfo，改用 getent 子进程解析
Base::Status ResolveHost(Base::Arena& arena, Base::TextView host, Base::Array<Base::TextView>& addresses)
{
    if (host.length == 0 || host.data[0] == '-') {
        return Base::Status::Fail(Base::StatusCode::NOT_FOUND, "host name not found");
    }

    const char* getentCandidates[] = {"/usr/bin/getent", "/bin/getent"};
    const char* getentPath = nullptr;
    for (size_t index = 0; index < 2; ++index) {
        if (access(getentCandidates[index], X_OK) == 0) {
            getentPath = getentCandidates[index];
            break;
        }
    }
    if (getentPath == nullptr) {
        return Base::Status::Fail(Base::StatusCode::NOT_FOUND, "host name not found");
    }

    Base::Array<Base::TextView> args(arena);
    if (!args.Push(Base::TextView::FromCString(getentPath)).IsOk() ||
        !args.Push(Base::TextView{"ahosts", 6}).IsOk() ||
        !args.Push(host).IsOk()) {
        return Base::Status::Fail(Base::StatusCode::TOO_LARGE, "out of memory");
    }

    ChildProcess process;
    if (!process.Start(args).IsOk()) {
        return Base::Status::Fail(Base::StatusCode::NOT_FOUND, "host name not found");
    }

    ResolveTimeoutContext timeoutContext(&process);
    Thread timeoutThread;
    Base::Status threadStatus = timeoutThread.Start(ResolveTimeoutEntry, &timeoutContext);

    LineReader reader(process.OutputStream(), 1024);
    Base::TextView line;
    while (reader.ReadLine(line) == ReadResult::LINE) {
        if (addresses.Count() >= MAX_RESOLVED_ADDRESSES) {
            continue;
        }
        size_t fieldEnd = 0;
        while (fieldEnd < line.length && line.data[fieldEnd] != ' ' && line.data[fieldEnd] != '\t') {
            ++fieldEnd;
        }
        if (fieldEnd == 0) {
            continue;
        }
        Base::TextView address = line.Slice(0, fieldEnd);
        if (!ContainsAddress(addresses, address)) {
            char* stored = static_cast<char*>(arena.Allocate(address.length, 1));
            if (stored == nullptr) {
                break;
            }
            memcpy(stored, address.data, address.length);
            Base::TextView owned{stored, address.length};
            if (!addresses.Push(owned).IsOk()) {
                break;
            }
        }
    }

    timeoutContext.cancelEvent.Set();
    if (threadStatus.IsOk()) {
        (void)timeoutThread.Join(WAIT_FOREVER);
    }
    process.Close();

    if (addresses.Count() == 0) {
        return Base::Status::Fail(Base::StatusCode::NOT_FOUND, "host name not found");
    }
    return Base::Status::Ok();
}

// 系统 ssh 程序的完整路径；没有返回 NOT_FOUND "ssh client not found"
Base::Status FindSystemSsh(Base::Arena& arena, Base::TextView& program)
{
    (void)arena;
    const char* candidates[] = {"/usr/bin/ssh", "/usr/local/bin/ssh", "/bin/ssh"};
    for (size_t index = 0; index < 3; ++index) {
        if (access(candidates[index], X_OK) == 0) {
            program = Base::TextView::FromCString(candidates[index]);
            return Base::Status::Ok();
        }
    }
    return Base::Status::Fail(Base::StatusCode::NOT_FOUND, "ssh client not found");
}

// 取本进程的命令行参数（不含程序自己），转成 UTF-8
Base::Status ReadArguments(Base::Arena& arena, int argumentCount, char** argumentValues, Base::Array<Base::TextView>& arguments)
{
    if (argumentValues == nullptr || argumentCount <= 1) {
        return Base::Status::Ok();
    }
    for (int index = 1; index < argumentCount; ++index) {
        Base::TextView view = Base::TextView::FromCString(argumentValues[index]);
        char* copy = static_cast<char*>(arena.Allocate(view.length, 1));
        if (copy == nullptr && view.length > 0) {
            return Base::Status::Fail(Base::StatusCode::TOO_LARGE, "out of memory");
        }
        if (view.length > 0) {
            memcpy(copy, view.data, view.length);
        }
        Base::Status status = arguments.Push(Base::TextView{copy, view.length});
        if (!status.IsOk()) {
            return status;
        }
    }
    return Base::Status::Ok();
}

// 路径是不是绝对路径并且文件存在（不是文件夹）
bool IsProgramFile(Base::Arena& arena, Base::TextView path)
{
    if (path.length == 0 || path.data[0] != '/') {
        return false;
    }
    const char* cstr = CopyToCString(arena, path);
    if (cstr == nullptr) {
        return false;
    }
    struct stat fileStat;
    if (stat(cstr, &fileStat) != 0) {
        return false;
    }
    return S_ISREG(fileStat.st_mode) && access(cstr, X_OK) == 0;
}

}
