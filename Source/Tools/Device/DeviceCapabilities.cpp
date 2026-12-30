// device_capabilities 工具：列出设备上安装的调试程序、内核调试特性与服务器可提供的工具。
// SPDX-License-Identifier: GPL-3.0-only

#include "Tools/Tool.h"
#include "Tools/ToolSupport.h"

#include "Base/Arena.h"
#include "Base/Status.h"
#include "Base/TextBuffer.h"
#include "Base/TextView.h"
#include "Json/JsonValue.h"
#include "Json/JsonWriter.h"
#include "Policy/Redactor.h"
#include "System/FileReader.h"

#include <stddef.h>
#include <stdint.h>
#include <stdio.h>
#include <string.h>
#include <sys/stat.h>
#include <sys/types.h>
#include <unistd.h>

namespace Tools::DeviceCapabilities {

namespace {
// 允许的参数名：没有参数
const char* const ARGUMENT_NAMES[] = {nullptr};
const size_t ARGUMENT_NAME_COUNT = 0;

// 程序查找目录
const char* const PROGRAM_DIRECTORIES[] = {"/usr/sbin", "/usr/bin", "/sbin", "/bin"};
const size_t PROGRAM_DIRECTORY_COUNT = sizeof(PROGRAM_DIRECTORIES) / sizeof(PROGRAM_DIRECTORIES[0]);

// 要查找的程序名，按输出顺序
const char* const PROGRAM_NAMES[] = {
    "strace", "ltrace", "gdb", "gdbserver", "perf", "valgrind", "bpftool", "bpftrace", "trace-cmd", "tcpdump",
    "ethtool", "ip", "tc", "ss", "nft", "iptables", "iptables-save", "ip6tables-save", "iw", "iwinfo", "ubus",
    "uci", "logread", "apk", "opkg", "lsof", "htop", "openssl", "curl", "python3", "lua", "jq",
};
const size_t PROGRAM_COUNT = sizeof(PROGRAM_NAMES) / sizeof(PROGRAM_NAMES[0]);

// 内核特性检查用的路径
const char* const KERNEL_CONFIG_PATH = "/proc/config.gz";
const char* const KERNEL_BTF_PATH = "/sys/kernel/btf/vmlinux";
const char* const KERNEL_MOUNTS_PATH = "/proc/mounts";
const char* const KERNEL_KALLSYMS_PATH = "/proc/kallsyms";
const char* const KERNEL_PSTORE_PATH = "/sys/fs/pstore";
const char* const KERNEL_CORE_PATTERN_PATH = "/proc/sys/kernel/core_pattern";
const char* const KERNEL_PERF_PARANOID_PATH = "/proc/sys/kernel/perf_event_paranoid";
const char* const KERNEL_KPTR_RESTRICT_PATH = "/proc/sys/kernel/kptr_restrict";
const char* const KERNEL_DMESG_RESTRICT_PATH = "/proc/sys/kernel/dmesg_restrict";
const char* const KERNEL_PTRACE_SCOPE_PATH = "/proc/sys/kernel/yama/ptrace_scope";

// /proc/mounts 里的文件系统类型名
const char* const DEBUGFS_TYPE = "debugfs";
const char* const TRACEFS_TYPE = "tracefs";
const char* const CGROUP2_TYPE = "cgroup2";

// /proc/mounts 读取上限与内存池
const size_t MOUNTS_LIMIT = 65536;
const size_t MOUNTS_ARENA_CHUNK_BYTES = 4096;
const size_t MOUNTS_ARENA_MAX_BYTES = 262144;

// /proc/sys 文件读取上限与内存池
const size_t SYS_READ_LIMIT = 256;
const size_t SYS_ARENA_CHUNK_BYTES = 1024;
const size_t SYS_ARENA_MAX_BYTES = 8192;

// 脱敏失败时使用的遮蔽文本
const char* const REDACTED_FALLBACK = "***";

// 输出字段名
const char* const KEY_PROGRAMS = "programs";
const char* const KEY_NAME = "name";
const char* const KEY_PATH = "path";
const char* const KEY_MISSING_PROGRAMS = "missingPrograms";
const char* const KEY_KERNEL = "kernel";
const char* const KEY_CONFIG_AVAILABLE = "configAvailable";
const char* const KEY_BTF = "btf";
const char* const KEY_DEBUGFS_MOUNTED = "debugfsMounted";
const char* const KEY_TRACEFS_MOUNTED = "tracefsMounted";
const char* const KEY_KALLSYMS = "kallsyms";
const char* const KEY_PSTORE = "pstore";
const char* const KEY_CGROUP2 = "cgroup2";
const char* const KEY_CORE_PATTERN = "corePattern";
const char* const KEY_PERF_EVENT_PARANOID = "perfEventParanoid";
const char* const KEY_KPTR_RESTRICT = "kptrRestrict";
const char* const KEY_DMESG_RESTRICT = "dmesgRestrict";
const char* const KEY_PTRACE_SCOPE = "ptraceScope";
const char* const KEY_TOOLS = "tools";
const char* const KEY_AVAILABLE = "available";
const char* const KEY_TRUNCATED = "truncated";

// 路径缓冲的字节数
const size_t PATH_BUFFER_BYTES = 512;

// 检查路径是否存在（任意文件类型）
bool PathExists(const char* path)
{
    struct stat fileStatus;
    return stat(path, &fileStatus) == 0;
}

// 检查路径是否存在且是目录
bool DirectoryExists(const char* path)
{
    struct stat fileStatus;
    return stat(path, &fileStatus) == 0 && S_ISDIR(fileStatus.st_mode);
}

// 在程序目录里找一个可执行的普通文件；找到时把路径复制到 arena 写入 path 并返回 true
bool FindProgram(Base::Arena& arena, const char* programName, Base::TextView& path)
{
    for (size_t index = 0; index < PROGRAM_DIRECTORY_COUNT; ++index) {
        char candidatePath[PATH_BUFFER_BYTES];
        const int written = snprintf(candidatePath, sizeof(candidatePath), "%s/%s", PROGRAM_DIRECTORIES[index], programName);
        if (written < 0 || static_cast<size_t>(written) >= sizeof(candidatePath)) {
            continue;
        }
        struct stat fileStatus;
        if (stat(candidatePath, &fileStatus) != 0) {
            continue;
        }
        if (!S_ISREG(fileStatus.st_mode)) {
            continue;
        }
        if (access(candidatePath, X_OK) != 0) {
            continue;
        }
        Base::TextView candidate;
        candidate.data = candidatePath;
        candidate.length = static_cast<size_t>(written);
        path = Tools::CopyText(arena, candidate);
        return path.data != nullptr;
    }
    return false;
}

// 在 /proc/mounts 里检查是否有某个文件系统类型；读取失败返回 false
bool CheckMountedFileSystem(const char* fileSystemType)
{
    Base::Arena fileArena(MOUNTS_ARENA_CHUNK_BYTES, MOUNTS_ARENA_MAX_BYTES);
    Base::TextBuffer content(fileArena, MOUNTS_LIMIT);
    const Base::Status readStatus = System::ReadFile(KERNEL_MOUNTS_PATH, content);
    if (!readStatus.IsOk()) {
        return false;
    }
    const Base::TextView mounts = content.View();
    const size_t typeLength = strlen(fileSystemType);
    size_t position = 0;
    while (position < mounts.length) {
        size_t lineEnd = position;
        while (lineEnd < mounts.length && mounts.data[lineEnd] != '\n') {
            ++lineEnd;
        }
        const Base::TextView line = mounts.Slice(position, lineEnd - position);
        // 按空白分隔字段，第 3 个字段是文件系统类型
        size_t cursor = 0;
        int fieldIndex = 0;
        while (cursor < line.length) {
            while (cursor < line.length && line.data[cursor] == ' ') {
                ++cursor;
            }
            size_t fieldEnd = cursor;
            while (fieldEnd < line.length && line.data[fieldEnd] != ' ') {
                ++fieldEnd;
            }
            if (fieldEnd > cursor) {
                const Base::TextView field = line.Slice(cursor, fieldEnd - cursor);
                ++fieldIndex;
                if (fieldIndex == 3 && field.length == typeLength
                    && memcmp(field.data, fileSystemType, typeLength) == 0) {
                    return true;
                }
                if (fieldIndex == 3) {
                    break;
                }
            }
            cursor = fieldEnd;
        }
        position = lineEnd + 1;
    }
    return false;
}

// 读取 /proc/sys 下的一个整数；读不到返回 false
bool ReadSysInteger(const char* path, int64_t& value)
{
    Base::Arena fileArena(SYS_ARENA_CHUNK_BYTES, SYS_ARENA_MAX_BYTES);
    Base::TextBuffer content(fileArena, SYS_READ_LIMIT);
    const Base::Status readStatus = System::ReadFile(path, content);
    if (!readStatus.IsOk()) {
        return false;
    }
    return content.View().Trim().ParseInt64(value);
}

// 读取 /proc/sys/kernel/core_pattern 并脱敏，复制到 arena；读不到返回 false
bool ReadCorePattern(Base::Arena& arena, Base::TextView& result)
{
    Base::Arena fileArena(SYS_ARENA_CHUNK_BYTES, SYS_ARENA_MAX_BYTES);
    Base::TextBuffer content(fileArena, SYS_READ_LIMIT);
    const Base::Status readStatus = System::ReadFile(KERNEL_CORE_PATTERN_PATH, content);
    if (!readStatus.IsOk()) {
        return false;
    }
    Base::TextView text = content.View();
    while (text.length > 0 && (text.data[text.length - 1] == '\n' || text.data[text.length - 1] == '\r')) {
        --text.length;
    }
    Base::TextView redacted;
    const Base::Status redactStatus = Policy::RedactText(arena, text, redacted);
    if (!redactStatus.IsOk()) {
        redacted = Base::TextView::FromCString(REDACTED_FALLBACK);
    }
    result = Tools::CopyText(arena, redacted);
    return result.data != nullptr;
}

// 工具处理函数：检查参数，收集程序、内核特性与工具列表，最后写结果
Base::Status HandleDeviceCapabilities(ToolContext& context, const Json::JsonValue& arguments, Json::JsonWriter& result)
{
    Tools::ToolArguments argumentReader(context.arena, arguments);
    const Base::Status allowStatus = argumentReader.AllowOnly(ARGUMENT_NAMES, ARGUMENT_NAME_COUNT);
    if (!allowStatus.IsOk()) {
        return allowStatus;
    }

    // 程序与缺失程序
    Base::Arena localArena(65536, 8388608);
    Base::Array<Base::TextView> foundNames(localArena);
    Base::Array<Base::TextView> foundPaths(localArena);
    Base::Array<Base::TextView> missingNames(localArena);
    for (size_t index = 0; index < PROGRAM_COUNT; ++index) {
        Base::TextView programPath;
        if (FindProgram(localArena, PROGRAM_NAMES[index], programPath)) {
            const Base::Status nameStatus = foundNames.Push(Base::TextView::FromCString(PROGRAM_NAMES[index]));
            if (!nameStatus.IsOk()) {
                break;
            }
            const Base::Status pathStatus = foundPaths.Push(Tools::CopyText(localArena, programPath));
            if (!pathStatus.IsOk()) {
                break;
            }
        } else {
            const Base::Status missingStatus = missingNames.Push(Base::TextView::FromCString(PROGRAM_NAMES[index]));
            if (!missingStatus.IsOk()) {
                break;
            }
        }
    }

    // 内核特性
    const bool configAvailable = PathExists(KERNEL_CONFIG_PATH);
    const bool btf = PathExists(KERNEL_BTF_PATH);
    const bool debugfsMounted = CheckMountedFileSystem(DEBUGFS_TYPE);
    const bool tracefsMounted = CheckMountedFileSystem(TRACEFS_TYPE);
    const bool kallsyms = PathExists(KERNEL_KALLSYMS_PATH);
    const bool pstore = DirectoryExists(KERNEL_PSTORE_PATH);
    const bool cgroup2 = CheckMountedFileSystem(CGROUP2_TYPE);
    Base::TextView corePattern;
    const bool hasCorePattern = ReadCorePattern(localArena, corePattern);
    int64_t perfEventParanoid = 0;
    const bool hasPerfEventParanoid = ReadSysInteger(KERNEL_PERF_PARANOID_PATH, perfEventParanoid);
    int64_t kptrRestrict = 0;
    const bool hasKptrRestrict = ReadSysInteger(KERNEL_KPTR_RESTRICT_PATH, kptrRestrict);
    int64_t dmesgRestrict = 0;
    const bool hasDmesgRestrict = ReadSysInteger(KERNEL_DMESG_RESTRICT_PATH, dmesgRestrict);
    int64_t ptraceScope = 0;
    const bool hasPtraceScope = ReadSysInteger(KERNEL_PTRACE_SCOPE_PATH, ptraceScope);

    result.BeginObject();
    result.Key(KEY_PROGRAMS);
    result.BeginArray();
    for (size_t index = 0; index < foundNames.Count(); ++index) {
        result.BeginObject();
        result.Key(KEY_NAME);
        result.Text(foundNames.At(index));
        result.Key(KEY_PATH);
        result.Text(foundPaths.At(index));
        result.EndObject();
    }
    result.EndArray();

    result.Key(KEY_MISSING_PROGRAMS);
    result.BeginArray();
    for (size_t index = 0; index < missingNames.Count(); ++index) {
        result.Text(missingNames.At(index));
    }
    result.EndArray();

    result.Key(KEY_KERNEL);
    result.BeginObject();
    result.Key(KEY_CONFIG_AVAILABLE);
    result.Bool(configAvailable);
    result.Key(KEY_BTF);
    result.Bool(btf);
    result.Key(KEY_DEBUGFS_MOUNTED);
    result.Bool(debugfsMounted);
    result.Key(KEY_TRACEFS_MOUNTED);
    result.Bool(tracefsMounted);
    result.Key(KEY_KALLSYMS);
    result.Bool(kallsyms);
    result.Key(KEY_PSTORE);
    result.Bool(pstore);
    result.Key(KEY_CGROUP2);
    result.Bool(cgroup2);
    if (hasCorePattern) {
        result.Key(KEY_CORE_PATTERN);
        result.Text(corePattern);
    }
    if (hasPerfEventParanoid) {
        result.Key(KEY_PERF_EVENT_PARANOID);
        result.Int64(perfEventParanoid);
    }
    if (hasKptrRestrict) {
        result.Key(KEY_KPTR_RESTRICT);
        result.Int64(kptrRestrict);
    }
    if (hasDmesgRestrict) {
        result.Key(KEY_DMESG_RESTRICT);
        result.Int64(dmesgRestrict);
    }
    if (hasPtraceScope) {
        result.Key(KEY_PTRACE_SCOPE);
        result.Int64(ptraceScope);
    }
    result.EndObject();

    result.Key(KEY_TOOLS);
    result.BeginArray();
    for (size_t index = 0; index < Tools::TOOL_COUNT; ++index) {
        const ToolSpec* tool = Tools::TOOL_CATALOG[index];
        if (tool == nullptr || tool->name == nullptr || tool->risk != RiskLevel::READ_ONLY) {
            continue;
        }
        const bool available = tool->isAvailable == nullptr || tool->isAvailable();
        result.BeginObject();
        result.Key(KEY_NAME);
        result.Text(Base::TextView::FromCString(tool->name));
        result.Key(KEY_AVAILABLE);
        result.Bool(available);
        result.EndObject();
    }
    result.EndArray();

    result.Key(KEY_TRUNCATED);
    result.Bool(false);
    Tools::WriteDataNotice(result);
    result.EndObject();
    return Base::Status::Ok();
}
}

extern const ToolSpec SPEC;
const ToolSpec SPEC = {
    "device_capabilities",
    "Device capabilities",
    "List installed debugging programs, kernel debugging features and the tools this server can offer on this device.",
    "{\"type\":\"object\",\"additionalProperties\":false}",
    RiskLevel::READ_ONLY,
    nullptr,
    &HandleDeviceCapabilities,
};

}
