// 路径检查实现：识别受保护路径，并用 O_PATH 打开后核对真实路径、设备号和 inode。
// SPDX-License-Identifier: GPL-3.0-only

#include "Policy/PathGuard.h"

#include "Base/TextView.h"

#include <errno.h>
#include <fcntl.h>
#include <stddef.h>
#include <stdio.h>
#include <string.h>
#include <sys/stat.h>
#include <sys/types.h>
#include <unistd.h>

namespace Policy {

namespace {
// 路径长度上限与链接目标缓冲大小
const size_t PATH_MAX_BYTES = 4096;
const size_t LINK_BUFFER_BYTES = 4097;
const size_t FD_PATH_BYTES = 64;
const char FD_PATH_FORMAT[] = "/proc/self/fd/%d";

// 失败说明
const char* const INVALID_PATH_MESSAGE = "path must be an absolute path";
const char* const FILE_NOT_FOUND_MESSAGE = "file not found";
const char* const PERMISSION_DENIED_MESSAGE = "permission denied";
const char* const CANNOT_OPEN_FILE_MESSAGE = "cannot open file";
const char* const NOT_REGULAR_FILE_MESSAGE = "not a regular file";
const char* const NOT_DIRECTORY_MESSAGE = "not a directory";
const char* const PROTECTED_PATH_MESSAGE = "this path is protected";
const char* const FILE_CHANGED_MESSAGE = "file changed while opening";
const char* const OUT_OF_MEMORY_MESSAGE = "out of request memory";

// 以这些文字结尾就受保护：结尾比较同时盖住 /overlay/upper、/rom 和镜像里的副本
const char* const PROTECTED_SUFFIXES[] = {
    "/etc/shadow", "/etc/shadow-", "/etc/gshadow", "/etc/gshadow-", "/etc/config/openwrt-mcp", "/.uci/openwrt-mcp",
    "/etc/ppp/chap-secrets", "/etc/ppp/pap-secrets", "/etc/ipsec.secrets",
};
const size_t PROTECTED_SUFFIX_COUNT = sizeof(PROTECTED_SUFFIXES) / sizeof(PROTECTED_SUFFIXES[0]);

// 以这些文字结尾或包含这些文字加 '/' 就受保护
const char* const PROTECTED_DIRECTORIES[] = {
    "/etc/dropbear", "/etc/openwrt-mcp", "/etc/ssl/private", "/etc/acme", "/etc/wireguard", "/etc/swanctl/private",
    "/etc/swanctl/rsa", "/etc/swanctl/ecdsa", "/etc/swanctl/pkcs8",
};
const size_t PROTECTED_DIRECTORY_COUNT = sizeof(PROTECTED_DIRECTORIES) / sizeof(PROTECTED_DIRECTORIES[0]);

// 任何一段正好是这些名字的路径受保护
const char* const PROTECTED_SEGMENTS[] = { ".ssh", ".gnupg", "private" };
const size_t PROTECTED_SEGMENT_COUNT = sizeof(PROTECTED_SEGMENTS) / sizeof(PROTECTED_SEGMENTS[0]);

// 最后一段的小写扩展名，命中即受保护
const char* const PROTECTED_KEY_SUFFIXES[] = { ".key", ".p12", ".pfx", ".jks", ".ppk", "_host_key" };
const size_t PROTECTED_KEY_SUFFIX_COUNT = sizeof(PROTECTED_KEY_SUFFIXES) / sizeof(PROTECTED_KEY_SUFFIXES[0]);

// 最后一段以这些名字开头的私钥文件受保护，但 .pub 是公钥
const char* const PROTECTED_KEY_PREFIXES[] = { "id_rsa", "id_dsa", "id_ecdsa", "id_ed25519" };
const size_t PROTECTED_KEY_PREFIX_COUNT = sizeof(PROTECTED_KEY_PREFIXES) / sizeof(PROTECTED_KEY_PREFIXES[0]);
const char PUBLIC_KEY_SUFFIX[] = ".pub";

// /proc 下受保护的条目
const char* const PROTECTED_PROC_ENTRIES[] = {
    "kmsg", "kcore", "kpagecount", "kpageflags", "kpagecgroup", "sysrq-trigger", "acpi",
};
const size_t PROTECTED_PROC_ENTRY_COUNT = sizeof(PROTECTED_PROC_ENTRIES) / sizeof(PROTECTED_PROC_ENTRIES[0]);

// /proc、进程目录下唯一放行的条目
const char* const PROC_ROOT_PATH = "/proc";
const char* const PROC_NET_ENTRY = "net";
const char* const PROC_SELF_ENTRY = "self";
const char* const PROC_THREAD_SELF_ENTRY = "thread-self";

// 受保护的内核目录
const char* const KERNEL_DEBUG_PATH = "/sys/kernel/debug";
const char* const KERNEL_TRACING_PATH = "/sys/kernel/tracing";

// 删除标记
const char* const DELETED_SUFFIX = " (deleted)";

// 硬链接和绑定挂载检查用的路径
const char* const HARD_LINK_PATHS[] = {
    "/etc/shadow", "/etc/gshadow", "/etc/config/openwrt-mcp", "/etc/ppp/chap-secrets", "/etc/ppp/pap-secrets",
    "/etc/ipsec.secrets", "/etc/uhttpd.key",
};
const size_t HARD_LINK_PATH_COUNT = sizeof(HARD_LINK_PATHS) / sizeof(HARD_LINK_PATHS[0]);

// 最后一段做小写转换时的缓冲
const size_t NAME_BUFFER_BYTES = 256;

// ASCII 小写转换
char ToLower(char value)
{
    if (value >= 'A' && value <= 'Z') {
        return static_cast<char>(value - 'A' + 'a');
    }
    return value;
}

// 文本是否以文本常量结尾
bool EndsWithText(Base::TextView text, const char* suffix)
{
    size_t suffixLength = strlen(suffix);
    if (text.length < suffixLength) {
        return false;
    }
    return memcmp(text.data + text.length - suffixLength, suffix, suffixLength) == 0;
}

// 文本是否以文本常量开头
bool StartsWithText(Base::TextView text, const char* prefix)
{
    size_t prefixLength = strlen(prefix);
    if (text.length < prefixLength) {
        return false;
    }
    return memcmp(text.data, prefix, prefixLength) == 0;
}

// 文本是否包含以 directory 加 '/' 开头的部分
bool ContainsDirectoryText(Base::TextView text, const char* directory)
{
    size_t directoryLength = strlen(directory);
    if (directoryLength == 0 || text.length < directoryLength + 1) {
        return false;
    }
    for (size_t index = 0; index + directoryLength + 1 <= text.length; ++index) {
        if (memcmp(text.data + index, directory, directoryLength) == 0
            && text.data[index + directoryLength] == '/') {
            return true;
        }
    }
    return false;
}

// 文本是否等于常量
bool EqualsText(Base::TextView text, const char* constant)
{
    size_t constantLength = strlen(constant);
    if (text.length != constantLength) {
        return false;
    }
    return memcmp(text.data, constant, constantLength) == 0;
}

// 文本是否全是 ASCII 数字而且非空
bool IsAllDigits(Base::TextView text)
{
    if (text.length == 0) {
        return false;
    }
    for (size_t index = 0; index < text.length; ++index) {
        if (text.data[index] < '0' || text.data[index] > '9') {
            return false;
        }
    }
    return true;
}

// 路径的段遍历结果：按 '/' 拆出非空段
struct SegmentRange {
    // 段是否存在
    bool exists;
    // 段的起止位置
    size_t start;
    size_t end;
};

// 取路径第 wanted 段（0 起算，忽略空段）
SegmentRange FindSegment(Base::TextView path, size_t wanted)
{
    SegmentRange range;
    range.exists = false;
    range.start = 0;
    range.end = 0;
    size_t segmentIndex = 0;
    size_t index = 0;
    size_t start = 0;
    while (index <= path.length) {
        if (index == path.length || path.data[index] == '/') {
            if (index > start) {
                if (segmentIndex == wanted) {
                    range.exists = true;
                    range.start = start;
                    range.end = index;
                    return range;
                }
                ++segmentIndex;
            }
            start = index + 1;
        }
        ++index;
    }
    return range;
}

// 第 wanted 段的文本（不存在时为空范围）
Base::TextView SegmentText(Base::TextView path, const SegmentRange& range)
{
    return path.Slice(range.start, range.end - range.start);
}

// 路径里是否有一段正好是 name
bool HasPathSegment(Base::TextView path, const char* name)
{
    size_t index = 0;
    size_t start = 0;
    while (index <= path.length) {
        if (index == path.length || path.data[index] == '/') {
            if (index > start && EqualsText(path.Slice(start, index - start), name)) {
                return true;
            }
            start = index + 1;
        }
        ++index;
    }
    return false;
}

// 取路径最后一段
Base::TextView LastSegment(Base::TextView path)
{
    size_t start = path.length;
    while (start > 0 && path.data[start - 1] != '/') {
        --start;
    }
    return path.Slice(start, path.length - start);
}

// 路径是否正好是 directory 或在它下面
bool IsUnderDirectory(Base::TextView path, const char* directory)
{
    size_t directoryLength = strlen(directory);
    if (path.length < directoryLength || memcmp(path.data, directory, directoryLength) != 0) {
        return false;
    }
    if (path.length == directoryLength) {
        return true;
    }
    return path.data[directoryLength] == '/';
}

// 最后一段的名称是否像私钥文件：忽略大小写后按后缀和前缀判断
bool IsProtectedKeyName(Base::TextView name)
{
    if (EndsWithText(name, PUBLIC_KEY_SUFFIX)) {
        return false;
    }
    char lowered[NAME_BUFFER_BYTES];
    size_t length = name.length < NAME_BUFFER_BYTES ? name.length : NAME_BUFFER_BYTES;
    for (size_t index = 0; index < length; ++index) {
        lowered[index] = ToLower(name.data[index]);
    }
    Base::TextView loweredText;
    loweredText.data = lowered;
    loweredText.length = length;
    for (size_t index = 0; index < PROTECTED_KEY_SUFFIX_COUNT; ++index) {
        if (EndsWithText(loweredText, PROTECTED_KEY_SUFFIXES[index])) {
            return true;
        }
    }
    for (size_t index = 0; index < PROTECTED_KEY_PREFIX_COUNT; ++index) {
        if (StartsWithText(loweredText, PROTECTED_KEY_PREFIXES[index])) {
            return true;
        }
    }
    return false;
}

// 判断 /proc 下的路径是否受保护
bool IsProtectedProcPath(Base::TextView path)
{
    if (!IsUnderDirectory(path, PROC_ROOT_PATH)) {
        return false;
    }
    SegmentRange secondRange = FindSegment(path, 1);
    if (!secondRange.exists) {
        // /proc 本身放行
        return false;
    }
    Base::TextView second = SegmentText(path, secondRange);
    bool perProcess = IsAllDigits(second) || EqualsText(second, PROC_SELF_ENTRY)
        || EqualsText(second, PROC_THREAD_SELF_ENTRY);
    if (perProcess) {
        SegmentRange thirdRange = FindSegment(path, 2);
        // 只有第三段是 net 才放行，其他一律保护
        return !(thirdRange.exists && EqualsText(SegmentText(path, thirdRange), PROC_NET_ENTRY));
    }
    for (size_t index = 0; index < PROTECTED_PROC_ENTRY_COUNT; ++index) {
        if (EqualsText(second, PROTECTED_PROC_ENTRIES[index])) {
            return true;
        }
    }
    return false;
}

// 是否需要按当前文件的设备号和 inode 匹配到受保护的硬链接路径
bool MatchesHardLinkTarget(const struct stat& fileStatus)
{
    for (size_t index = 0; index < HARD_LINK_PATH_COUNT; ++index) {
        struct stat targetStatus;
        if (stat(HARD_LINK_PATHS[index], &targetStatus) != 0) {
            continue;
        }
        if (targetStatus.st_dev == fileStatus.st_dev && targetStatus.st_ino == fileStatus.st_ino) {
            return true;
        }
    }
    return false;
}

// 把打开失败的错误码换成状态
Base::Status MapOpenError(int errorCode)
{
    if (errorCode == ENOENT || errorCode == ENOTDIR) {
        return Base::Status::Fail(Base::StatusCode::NOT_FOUND, FILE_NOT_FOUND_MESSAGE);
    }
    if (errorCode == EACCES || errorCode == EPERM) {
        return Base::Status::Fail(Base::StatusCode::PERMISSION_DENIED, PERMISSION_DENIED_MESSAGE);
    }
    return Base::Status::Fail(Base::StatusCode::UNAVAILABLE, CANNOT_OPEN_FILE_MESSAGE);
}

// 把文本复制到 arena 并以 0 结尾；内存不足返回 nullptr
char* CopyText(Base::Arena& arena, Base::TextView text)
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

// 打开文件或目录的共用实现
Base::Status OpenGuardedEntry(Base::Arena& arena, Base::TextView path, int& fileDescriptor,
    Base::TextView& realPath, bool wantDirectory)
{
    fileDescriptor = -1;
    realPath.data = nullptr;
    realPath.length = 0;

    // 参数检查：必须是绝对路径、不为空、不超过 4095 字节、不含 0 字节
    if (path.data == nullptr || path.length == 0 || path.length > PATH_MAX_BYTES - 1 || path.data[0] != '/') {
        return Base::Status::Fail(Base::StatusCode::INVALID_ARGUMENT, INVALID_PATH_MESSAGE);
    }
    for (size_t index = 0; index < path.length; ++index) {
        if (path.data[index] == '\0') {
            return Base::Status::Fail(Base::StatusCode::INVALID_ARGUMENT, INVALID_PATH_MESSAGE);
        }
    }

    // 先以 O_PATH 打开，不会阻塞
    int openFlags = O_PATH | O_CLOEXEC;
    if (wantDirectory) {
        openFlags |= O_DIRECTORY;
    }
    char pathText[PATH_MAX_BYTES];
    memcpy(pathText, path.data, path.length);
    pathText[path.length] = '\0';
    int pathDescriptor = open(pathText, openFlags);
    if (pathDescriptor < 0) {
        return MapOpenError(errno);
    }
    struct stat pathStatus;
    if (fstat(pathDescriptor, &pathStatus) != 0) {
        close(pathDescriptor);
        return Base::Status::Fail(Base::StatusCode::UNAVAILABLE, CANNOT_OPEN_FILE_MESSAGE);
    }
    if (wantDirectory) {
        if (!S_ISDIR(pathStatus.st_mode)) {
            close(pathDescriptor);
            return Base::Status::Fail(Base::StatusCode::INVALID_ARGUMENT, NOT_DIRECTORY_MESSAGE);
        }
    } else if (!S_ISREG(pathStatus.st_mode)) {
        close(pathDescriptor);
        return Base::Status::Fail(Base::StatusCode::INVALID_ARGUMENT, NOT_REGULAR_FILE_MESSAGE);
    }

    // 通过 /proc/self/fd 读出跟随符号链接后的真实路径
    char fdPath[FD_PATH_BYTES];
    int written = snprintf(fdPath, sizeof(fdPath), FD_PATH_FORMAT, pathDescriptor);
    if (written < 0 || static_cast<size_t>(written) >= sizeof(fdPath)) {
        close(pathDescriptor);
        return Base::Status::Fail(Base::StatusCode::UNAVAILABLE, CANNOT_OPEN_FILE_MESSAGE);
    }
    char linkBuffer[LINK_BUFFER_BYTES];
    ssize_t linkLength = readlink(fdPath, linkBuffer, LINK_BUFFER_BYTES - 1);
    if (linkLength < 0 || static_cast<size_t>(linkLength) >= LINK_BUFFER_BYTES) {
        close(pathDescriptor);
        return Base::Status::Fail(Base::StatusCode::UNAVAILABLE, CANNOT_OPEN_FILE_MESSAGE);
    }
    linkBuffer[linkLength] = '\0';
    Base::TextView resolved;
    resolved.data = linkBuffer;
    resolved.length = static_cast<size_t>(linkLength);
    if (IsProtectedPath(resolved)) {
        close(pathDescriptor);
        return Base::Status::Fail(Base::StatusCode::PERMISSION_DENIED, PROTECTED_PATH_MESSAGE);
    }

    // 防止硬链接和绑定挂载绕过；目录没有这项检查
    if (!wantDirectory && MatchesHardLinkTarget(pathStatus)) {
        close(pathDescriptor);
        return Base::Status::Fail(Base::StatusCode::PERMISSION_DENIED, PROTECTED_PATH_MESSAGE);
    }

    // 用安全标志重新打开，并核对还是同一个文件
    int finalFlags = O_RDONLY | O_CLOEXEC;
    if (wantDirectory) {
        finalFlags |= O_DIRECTORY;
    } else {
        finalFlags |= O_NONBLOCK;
    }
    int finalDescriptor = open(fdPath, finalFlags);
    if (finalDescriptor < 0) {
        close(pathDescriptor);
        return Base::Status::Fail(Base::StatusCode::UNAVAILABLE, CANNOT_OPEN_FILE_MESSAGE);
    }
    struct stat finalStatus;
    if (fstat(finalDescriptor, &finalStatus) != 0) {
        close(finalDescriptor);
        close(pathDescriptor);
        return Base::Status::Fail(Base::StatusCode::UNAVAILABLE, CANNOT_OPEN_FILE_MESSAGE);
    }
    bool sameType = wantDirectory ? S_ISDIR(finalStatus.st_mode) : S_ISREG(finalStatus.st_mode);
    if (!sameType || finalStatus.st_dev != pathStatus.st_dev || finalStatus.st_ino != pathStatus.st_ino) {
        close(finalDescriptor);
        close(pathDescriptor);
        return Base::Status::Fail(Base::StatusCode::UNAVAILABLE, FILE_CHANGED_MESSAGE);
    }
    close(pathDescriptor);

    // 真实路径复制到 arena
    char* copy = CopyText(arena, resolved);
    if (copy == nullptr) {
        close(finalDescriptor);
        return Base::Status::Fail(Base::StatusCode::UNAVAILABLE, OUT_OF_MEMORY_MESSAGE);
    }
    realPath.data = copy;
    realPath.length = resolved.length;
    fileDescriptor = finalDescriptor;
    return Base::Status::Ok();
}
}

bool IsProtectedPath(Base::TextView realPath)
{
    if (realPath.data == nullptr || realPath.length == 0) {
        return true;
    }
    // 不以 '/' 开头或带有删除标记的路径一律保护
    if (realPath.data[0] != '/' || EndsWithText(realPath, DELETED_SUFFIX)) {
        return true;
    }
    for (size_t index = 0; index < PROTECTED_SUFFIX_COUNT; ++index) {
        if (EndsWithText(realPath, PROTECTED_SUFFIXES[index])) {
            return true;
        }
    }
    for (size_t index = 0; index < PROTECTED_DIRECTORY_COUNT; ++index) {
        if (EndsWithText(realPath, PROTECTED_DIRECTORIES[index])
            || ContainsDirectoryText(realPath, PROTECTED_DIRECTORIES[index])) {
            return true;
        }
    }
    for (size_t index = 0; index < PROTECTED_SEGMENT_COUNT; ++index) {
        if (HasPathSegment(realPath, PROTECTED_SEGMENTS[index])) {
            return true;
        }
    }
    if (IsProtectedKeyName(LastSegment(realPath))) {
        return true;
    }
    if (IsProtectedProcPath(realPath)) {
        return true;
    }
    if (IsUnderDirectory(realPath, KERNEL_DEBUG_PATH) || IsUnderDirectory(realPath, KERNEL_TRACING_PATH)) {
        return true;
    }
    return false;
}

Base::Status OpenGuardedFile(Base::Arena& arena, Base::TextView path, int& fileDescriptor, Base::TextView& realPath)
{
    return OpenGuardedEntry(arena, path, fileDescriptor, realPath, false);
}

Base::Status OpenGuardedDirectory(Base::Arena& arena, Base::TextView path, int& fileDescriptor,
    Base::TextView& realPath)
{
    return OpenGuardedEntry(arena, path, fileDescriptor, realPath, true);
}

}
