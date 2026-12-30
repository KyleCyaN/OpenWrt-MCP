// 服务动作控制：校验服务名、检查脚本权限并执行 init 脚本。
// SPDX-License-Identifier: GPL-3.0-only
#include "Platform/ServiceAction.h"

#include "Base/Arena.h"
#include "System/ProcessRunner.h"

#include <errno.h>
#include <fcntl.h>
#include <stdio.h>
#include <sys/stat.h>
#include <unistd.h>

namespace Platform {

namespace {

// 服务名最大长度
const size_t MAX_SERVICE_NAME_LENGTH = 64;

// 脚本路径缓冲大小
const size_t SCRIPT_PATH_BUFFER_BYTES = 4096;

// 单个流（标准输出或标准错误）的局部缓冲上限
const size_t PROCESS_OUTPUT_LIMIT = 16384;

// 局部内存池大小
const size_t LOCAL_ARENA_CHUNK_BYTES = 16384;
const size_t LOCAL_ARENA_MAX_BYTES = 65536;

// 信号退出码基准
const int SIGNAL_EXIT_BASE = 128;

// 任何情况下都不能由工具操作的服务名单
const char* const FORBIDDEN_SERVICES[] = {
    "openwrt-mcp",
    "rpcd",
    "ubus",
    "boot",
    "done",
    "umount",
    "sysctl",
    "system",
};

// 会断开连接、需要用户在 allow_service 里放开的服务名单
const char* const SENSITIVE_SERVICES[] = {
    "network",
    "firewall",
    "dropbear",
    "sshd",
    "uhttpd",
    "nginx",
    "wpad",
    "netifd",
};

// 检查字符是否允许出现在服务名中
bool IsAllowedServiceChar(char character)
{
    if (character >= 'a' && character <= 'z') {
        return true;
    }
    if (character >= 'A' && character <= 'Z') {
        return true;
    }
    if (character >= '0' && character <= '9') {
        return true;
    }
    return character == '_' || character == '-' || character == '.';
}

// 检查服务名是否在给定名单中
bool IsInServiceList(Base::TextView name, const char* const* list, size_t count)
{
    for (size_t index = 0; index < count; ++index) {
        if (name.Equals(Base::TextView::FromCString(list[index]))) {
            return true;
        }
    }
    return false;
}

// 带 EINTR 重试的 open
int OpenWithRetry(const char* path, int flags)
{
    while (true) {
        const int descriptor = open(path, flags);
        if (descriptor >= 0 || errno != EINTR) {
            return descriptor;
        }
    }
}

// 核对脚本是否为安全的可执行普通文件
bool IsSafeExecutableScript(const struct stat& fileStat)
{
    if (!S_ISREG(fileStat.st_mode)) {
        return false;
    }
    const uid_t effectiveUid = geteuid();
    if (fileStat.st_uid != 0 && fileStat.st_uid != effectiveUid) {
        return false;
    }
    if ((fileStat.st_mode & (S_IWGRP | S_IWOTH)) != 0) {
        return false;
    }
    if ((fileStat.st_mode & (S_IXUSR | S_IXGRP | S_IXOTH)) == 0) {
        return false;
    }
    return true;
}

} // namespace

const char* ServiceActionName(ServiceAction action)
{
    switch (action) {
        case ServiceAction::START:
            return "start";
        case ServiceAction::STOP:
            return "stop";
        case ServiceAction::RESTART:
            return "restart";
        case ServiceAction::RELOAD:
            return "reload";
        case ServiceAction::ENABLE:
            return "enable";
        case ServiceAction::DISABLE:
            return "disable";
    }
    return "start";
}

bool IsValidServiceName(Base::TextView name)
{
    if (name.length == 0 || name.length > MAX_SERVICE_NAME_LENGTH || name.data == nullptr) {
        return false;
    }
    if (name.data[0] == '.' || name.data[0] == '-') {
        return false;
    }
    for (size_t index = 0; index < name.length; ++index) {
        if (!IsAllowedServiceChar(name.data[index])) {
            return false;
        }
    }
    return true;
}

bool IsForbiddenService(Base::TextView name)
{
    return IsInServiceList(name, FORBIDDEN_SERVICES, sizeof(FORBIDDEN_SERVICES) / sizeof(FORBIDDEN_SERVICES[0]));
}

bool IsSensitiveService(Base::TextView name)
{
    return IsInServiceList(name, SENSITIVE_SERVICES, sizeof(SENSITIVE_SERVICES) / sizeof(SENSITIVE_SERVICES[0]));
}

Base::Status RunServiceAction(const char* scriptDirectory, Base::TextView name, ServiceAction action, int64_t deadlineMs, Base::TextBuffer& output, int& exitCode)
{
    if (!IsValidServiceName(name)) {
        return Base::Status::Fail(Base::StatusCode::INVALID_ARGUMENT, "invalid service name");
    }
    if (IsForbiddenService(name)) {
        return Base::Status::Fail(Base::StatusCode::PERMISSION_DENIED, "this service cannot be controlled");
    }
    if (scriptDirectory == nullptr || scriptDirectory[0] == '\0') {
        return Base::Status::Fail(Base::StatusCode::INVALID_ARGUMENT, "invalid script directory");
    }

    char nameBuffer[MAX_SERVICE_NAME_LENGTH + 1];
    for (size_t index = 0; index < name.length; ++index) {
        nameBuffer[index] = name.data[index];
    }
    nameBuffer[name.length] = '\0';

    const int directoryDescriptor = OpenWithRetry(scriptDirectory, O_RDONLY | O_DIRECTORY | O_CLOEXEC);
    if (directoryDescriptor < 0) {
        return Base::Status::Fail(Base::StatusCode::NOT_FOUND, "service not found");
    }

    struct stat fileStat = {};
    const int statResult = fstatat(directoryDescriptor, nameBuffer, &fileStat, AT_SYMLINK_NOFOLLOW);
    close(directoryDescriptor);
    if (statResult != 0) {
        return Base::Status::Fail(Base::StatusCode::NOT_FOUND, "service not found");
    }

    if (!IsSafeExecutableScript(fileStat)) {
        return Base::Status::Fail(Base::StatusCode::PERMISSION_DENIED, "service script is not safe");
    }

    char pathBuffer[SCRIPT_PATH_BUFFER_BYTES];
    const int written = snprintf(pathBuffer, sizeof(pathBuffer), "%s/%s", scriptDirectory, nameBuffer);
    if (written < 0 || static_cast<size_t>(written) >= sizeof(pathBuffer)) {
        return Base::Status::Fail(Base::StatusCode::INVALID_ARGUMENT, "service script path is too long");
    }

    const char* const arguments[] = {pathBuffer, ServiceActionName(action), nullptr};
    Base::Arena localArena(LOCAL_ARENA_CHUNK_BYTES, LOCAL_ARENA_MAX_BYTES);
    Base::TextBuffer standardOutput(localArena, PROCESS_OUTPUT_LIMIT);
    Base::TextBuffer standardError(localArena, PROCESS_OUTPUT_LIMIT);
    System::ProcessResult processResult = {};

    const Base::Status runStatus = System::RunProcess(arguments, deadlineMs, standardOutput, standardError, processResult);
    if (!runStatus.IsOk()) {
        return runStatus;
    }

    // 合并标准输出与标准错误；若调用者提供的 output 已满则截断
    (void)output.Append(standardOutput.View());
    (void)output.Append(standardError.View());

    if (processResult.exited) {
        exitCode = processResult.exitCode;
    } else if (processResult.signalNumber > 0) {
        exitCode = SIGNAL_EXIT_BASE + processResult.signalNumber;
    } else {
        exitCode = -1;
    }

    return Base::Status::Ok();
}

}
