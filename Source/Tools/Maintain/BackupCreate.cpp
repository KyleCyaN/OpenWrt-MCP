// backup_create 工具：使用 sysupgrade -b 创建配置备份，并保留最近 3 份。
// SPDX-License-Identifier: GPL-3.0-only

#include "Base/Arena.h"
#include "Base/Array.h"
#include "Base/Random.h"
#include "Base/Sha256.h"
#include "Base/Status.h"
#include "Base/TextBuffer.h"
#include "Base/TextView.h"
#include "Json/JsonValue.h"
#include "Json/JsonWriter.h"
#include "System/Clock.h"
#include "System/ProcessRunner.h"
#include "System/SafeWriter.h"
#include "Tools/GuardSupport.h"
#include "Tools/Tool.h"
#include "Tools/ToolSupport.h"

#include <dirent.h>
#include <errno.h>
#include <fcntl.h>
#include <limits.h>
#include <stddef.h>
#include <stdint.h>
#include <stdio.h>
#include <string.h>
#include <sys/stat.h>
#include <sys/types.h>
#include <time.h>
#include <unistd.h>

namespace Tools::BackupCreate {

// 前向声明
Base::Status CreateBackup(ToolContext& context, const Json::JsonValue& arguments, const char* sysupgradePath, const char* backupDirectory, Json::JsonWriter& result);

namespace {

// 固定路径与限制常量
const char* const DEFAULT_SYSUPGRADE_PATH = "/sbin/sysupgrade";
const char* const DEFAULT_BACKUP_DIRECTORY = "/tmp/openwrt-mcp-backup";
const uint64_t MIN_FREE_SPACE_BYTES = 8388608ULL;
const size_t MAX_EXISTING_TO_KEEP = 2;
const int64_t SYSUPGRADE_DEADLINE_MARGIN_MS = 3000;
const size_t PROCESS_OUTPUT_LIMIT = 65536;
const size_t LOCAL_ARENA_CHUNK_BYTES = 65536;
const size_t LOCAL_ARENA_MAX_BYTES = 8388608;
const size_t RANDOM_SUFFIX_BYTES = 4;
const char HEX_DIGITS[] = "0123456789abcdef";

// 备份文件信息，用于按时间排序并清理旧备份
struct BackupEntry {
    char name[64];
};

// 判断字符是否为十进制数字
bool IsDigit(char character)
{
    return character >= '0' && character <= '9';
}

// 判断字符是否为小写十六进制数字
bool IsLowerHex(char character)
{
    return (character >= '0' && character <= '9') || (character >= 'a' && character <= 'f');
}

// 判断文件名是否符合 "backup-YYYYMMDD-HHMMSS-<8位十六进制>.tar.gz"
bool IsBackupFileName(const char* name)
{
    if (name == nullptr) {
        return false;
    }
    const size_t length = strlen(name);
    // "backup-"(7) + YYYYMMDD(8) + "-"(1) + HHMMSS(6) + "-"(1) + hex(8) + ".tar.gz"(7) = 38
    if (length != 38) {
        return false;
    }
    if (memcmp(name, "backup-", 7) != 0) {
        return false;
    }
    for (size_t index = 7; index < 15; ++index) {
        if (!IsDigit(name[index])) {
            return false;
        }
    }
    if (name[15] != '-') {
        return false;
    }
    for (size_t index = 16; index < 22; ++index) {
        if (!IsDigit(name[index])) {
            return false;
        }
    }
    if (name[22] != '-') {
        return false;
    }
    for (size_t index = 23; index < 31; ++index) {
        if (!IsLowerHex(name[index])) {
            return false;
        }
    }
    return memcmp(name + 31, ".tar.gz", 7) == 0;
}

// 按文件名降序排列（时间戳越新排越前）
void SortEntriesDescending(Base::Array<BackupEntry>& entries)
{
    const size_t count = entries.Count();
    for (size_t outer = 0; outer < count; ++outer) {
        for (size_t inner = outer + 1; inner < count; ++inner) {
            if (strcmp(entries.At(inner).name, entries.At(outer).name) > 0) {
                const BackupEntry temporary = entries.At(outer);
                entries.At(outer) = entries.At(inner);
                entries.At(inner) = temporary;
            }
        }
    }
}

// 准备备份目录：创建 0700 目录并用 lstat 核对属主与权限
Base::Status PrepareBackupDirectory(const char* directory)
{
    if (directory == nullptr || directory[0] == '\0') {
        return Base::Status::Fail(Base::StatusCode::INVALID_ARGUMENT, "backupDirectory: required");
    }

    if (mkdir(directory, 0700) != 0 && errno != EEXIST) {
        return Base::Status::Fail(Base::StatusCode::UNAVAILABLE, "failed to create backup directory");
    }

    struct stat directoryStat;
    if (lstat(directory, &directoryStat) != 0) {
        return Base::Status::Fail(Base::StatusCode::UNAVAILABLE, "failed to inspect backup directory");
    }
    if (!S_ISDIR(directoryStat.st_mode)) {
        return Base::Status::Fail(Base::StatusCode::PERMISSION_DENIED, "backup directory is not a directory");
    }
    if (directoryStat.st_uid != geteuid()) {
        return Base::Status::Fail(Base::StatusCode::PERMISSION_DENIED, "backup directory has unexpected owner");
    }
    if ((directoryStat.st_mode & (S_IWGRP | S_IWOTH)) != 0) {
        return Base::Status::Fail(Base::StatusCode::PERMISSION_DENIED, "backup directory is writable by group or others");
    }
    return Base::Status::Ok();
}

// 清理旧备份，只保留最近 2 份符合本工具格式的文件
Base::Status PruneOldBackups(Base::Arena& arena, const char* directory)
{
    DIR* dirHandle = opendir(directory);
    if (dirHandle == nullptr) {
        return Base::Status::Fail(Base::StatusCode::UNAVAILABLE, "failed to open backup directory");
    }

    Base::Array<BackupEntry> entries(arena);
    while (true) {
        errno = 0;
        struct dirent* entry = readdir(dirHandle);
        if (entry == nullptr) {
            if (errno != 0) {
                closedir(dirHandle);
                return Base::Status::Fail(Base::StatusCode::UNAVAILABLE, "failed to read backup directory");
            }
            break;
        }
        if (IsBackupFileName(entry->d_name)) {
            BackupEntry item;
            memset(&item, 0, sizeof(item));
            const int written = snprintf(item.name, sizeof(item.name), "%s", entry->d_name);
            if (written < 0 || static_cast<size_t>(written) >= sizeof(item.name)) {
                continue;
            }
            const Base::Status pushStatus = entries.Push(item);
            if (!pushStatus.IsOk()) {
                closedir(dirHandle);
                return pushStatus;
            }
        }
    }
    closedir(dirHandle);

    SortEntriesDescending(entries);
    for (size_t index = MAX_EXISTING_TO_KEEP; index < entries.Count(); ++index) {
        char fullPath[PATH_MAX];
        const int written = snprintf(fullPath, sizeof(fullPath), "%s/%s", directory, entries.At(index).name);
        if (written > 0 && static_cast<size_t>(written) < sizeof(fullPath)) {
            (void)unlink(fullPath); // 清理旧备份失败不阻塞本次备份
        }
    }
    return Base::Status::Ok();
}

// 格式化 UTC 时间戳 "YYYYMMDD-HHMMSS" 与 ISO 8601 时间 "YYYY-MM-DDTHH:MM:SSZ"
Base::Status FormatUtcTimestamps(char* fileStamp, size_t fileStampBytes, char* isoStamp, size_t isoStampBytes)
{
    const time_t now = time(nullptr);
    struct tm utcTime;
    if (gmtime_r(&now, &utcTime) == nullptr) {
        return Base::Status::Fail(Base::StatusCode::INTERNAL, "failed to format UTC time");
    }

    const int fileWritten = snprintf(
        fileStamp,
        fileStampBytes,
        "%04d%02d%02d-%02d%02d%02d",
        utcTime.tm_year + 1900,
        utcTime.tm_mon + 1,
        utcTime.tm_mday,
        utcTime.tm_hour,
        utcTime.tm_min,
        utcTime.tm_sec);
    if (fileWritten < 0 || static_cast<size_t>(fileWritten) >= fileStampBytes) {
        return Base::Status::Fail(Base::StatusCode::INTERNAL, "failed to format file timestamp");
    }

    const int isoWritten = snprintf(
        isoStamp,
        isoStampBytes,
        "%04d-%02d-%02dT%02d:%02d:%02dZ",
        utcTime.tm_year + 1900,
        utcTime.tm_mon + 1,
        utcTime.tm_mday,
        utcTime.tm_hour,
        utcTime.tm_min,
        utcTime.tm_sec);
    if (isoWritten < 0 || static_cast<size_t>(isoWritten) >= isoStampBytes) {
        return Base::Status::Fail(Base::StatusCode::INTERNAL, "failed to format ISO timestamp");
    }
    return Base::Status::Ok();
}

// 关闭文件描述符，处理 EINTR
void CloseDescriptor(int descriptor)
{
    if (descriptor < 0) {
        return;
    }
    while (close(descriptor) != 0 && errno == EINTR) {
    }
}

// 判断 /sbin/sysupgrade 是否可执行
bool IsAvailable()
{
    const char* const candidates[] = {DEFAULT_SYSUPGRADE_PATH, nullptr};
    return Tools::FindExecutable(candidates) != nullptr;
}

// 工具入口
Base::Status Handle(ToolContext& context, const Json::JsonValue& arguments, Json::JsonWriter& result)
{
    return CreateBackup(context, arguments, DEFAULT_SYSUPGRADE_PATH, DEFAULT_BACKUP_DIRECTORY, result);
}

} // namespace

Base::Status CreateBackup(ToolContext& context, const Json::JsonValue& arguments, const char* sysupgradePath, const char* backupDirectory, Json::JsonWriter& result)
{
    const Tools::ToolArguments parser(context.arena, arguments);
    const Base::Status allowStatus = parser.AllowOnly(nullptr, 0);
    if (!allowStatus.IsOk()) {
        return allowStatus;
    }

    Policy::ToolGuard* guard = nullptr;
    const Base::Status guardStatus = Tools::RequireGuard(context, guard);
    if (!guardStatus.IsOk()) {
        return guardStatus;
    }

    if (sysupgradePath == nullptr || sysupgradePath[0] == '\0') {
        return Base::Status::Fail(Base::StatusCode::UNAVAILABLE, "sysupgrade is not available");
    }

    Tools::RecordChange(context, "backup_create", Base::TextView::FromCString("create backup"));

    const Base::Status dirStatus = PrepareBackupDirectory(backupDirectory);
    if (!dirStatus.IsOk()) {
        return dirStatus;
    }

    Base::Arena localArena(LOCAL_ARENA_CHUNK_BYTES, LOCAL_ARENA_MAX_BYTES);
    const Base::Status pruneStatus = PruneOldBackups(localArena, backupDirectory);
    if (!pruneStatus.IsOk()) {
        return pruneStatus;
    }

    uint64_t freeBytes = 0;
    const Base::Status spaceStatus = System::ReadFreeSpace(backupDirectory, freeBytes);
    if (!spaceStatus.IsOk()) {
        return spaceStatus;
    }
    if (freeBytes < MIN_FREE_SPACE_BYTES) {
        return Base::Status::Fail(Base::StatusCode::UNAVAILABLE, "not enough space in /tmp");
    }

    char fileStamp[32];
    char isoStamp[32];
    const Base::Status timeStatus = FormatUtcTimestamps(fileStamp, sizeof(fileStamp), isoStamp, sizeof(isoStamp));
    if (!timeStatus.IsOk()) {
        return timeStatus;
    }

    uint8_t randomBytes[RANDOM_SUFFIX_BYTES];
    const Base::Status randomStatus = Base::FillRandom(randomBytes, sizeof(randomBytes));
    if (!randomStatus.IsOk()) {
        return randomStatus;
    }
    char hexSuffix[RANDOM_SUFFIX_BYTES * 2 + 1];
    for (size_t index = 0; index < RANDOM_SUFFIX_BYTES; ++index) {
        hexSuffix[index * 2] = HEX_DIGITS[(randomBytes[index] >> 4) & 0x0f];
        hexSuffix[index * 2 + 1] = HEX_DIGITS[randomBytes[index] & 0x0f];
    }
    hexSuffix[RANDOM_SUFFIX_BYTES * 2] = '\0';

    char backupPath[PATH_MAX];
    const int pathWritten = snprintf(backupPath, sizeof(backupPath), "%s/backup-%s-%s.tar.gz", backupDirectory, fileStamp, hexSuffix);
    if (pathWritten < 0 || static_cast<size_t>(pathWritten) >= sizeof(backupPath)) {
        return Base::Status::Fail(Base::StatusCode::INTERNAL, "backup path is too long");
    }

    int createFd = -1;
    while (true) {
        createFd = open(backupPath, O_WRONLY | O_CREAT | O_EXCL | O_NOFOLLOW | O_CLOEXEC, 0600);
        if (createFd >= 0 || errno != EINTR) {
            break;
        }
    }
    if (createFd < 0) {
        return Base::Status::Fail(Base::StatusCode::UNAVAILABLE, "failed to create backup file");
    }
    CloseDescriptor(createFd);

    const int64_t nowMs = System::MonotonicMs();
    int64_t processDeadlineMs = context.deadlineMs - SYSUPGRADE_DEADLINE_MARGIN_MS;
    if (processDeadlineMs <= nowMs) {
        (void)unlink(backupPath);
        return Base::Status::Fail(Base::StatusCode::TIMED_OUT, "deadline reached");
    }

    const char* const processArgs[] = {sysupgradePath, "-b", backupPath, nullptr};
    Base::TextBuffer standardOutput(localArena, PROCESS_OUTPUT_LIMIT);
    Base::TextBuffer standardError(localArena, PROCESS_OUTPUT_LIMIT);
    System::ProcessResult processResult;
    const Base::Status runStatus = System::RunProcess(processArgs, processDeadlineMs, standardOutput, standardError, processResult);
    if (!runStatus.IsOk()) {
        (void)unlink(backupPath);
        return runStatus;
    }
    if (!processResult.exited || processResult.exitCode != 0) {
        (void)unlink(backupPath);
        return Base::Status::Fail(Base::StatusCode::UNAVAILABLE, "sysupgrade failed");
    }

    int readFd = -1;
    while (true) {
        readFd = open(backupPath, O_RDONLY | O_NOFOLLOW | O_CLOEXEC);
        if (readFd >= 0 || errno != EINTR) {
            break;
        }
    }
    if (readFd < 0) {
        (void)unlink(backupPath);
        return Base::Status::Fail(Base::StatusCode::UNAVAILABLE, "failed to open backup file");
    }

    if (fchmod(readFd, 0600) != 0) {
        CloseDescriptor(readFd);
        (void)unlink(backupPath);
        return Base::Status::Fail(Base::StatusCode::UNAVAILABLE, "failed to set backup file permissions");
    }

    struct stat fileStat;
    if (fstat(readFd, &fileStat) != 0 || !S_ISREG(fileStat.st_mode) || fileStat.st_size <= 0) {
        CloseDescriptor(readFd);
        (void)unlink(backupPath);
        return Base::Status::Fail(Base::StatusCode::UNAVAILABLE, "backup file is invalid or empty");
    }

    uint8_t digest[Base::SHA256_BYTES];
    uint64_t totalBytes = 0;
    const Base::Status hashStatus = System::HashDescriptor(readFd, digest, totalBytes);
    CloseDescriptor(readFd);
    if (!hashStatus.IsOk()) {
        (void)unlink(backupPath);
        return hashStatus;
    }

    Base::TextBuffer shaBuffer(localArena, Base::SHA256_BYTES * 2 + 1);
    const Base::Status hexStatus = Base::AppendHex(shaBuffer, digest, Base::SHA256_BYTES);
    if (!hexStatus.IsOk()) {
        (void)unlink(backupPath);
        return hexStatus;
    }

    result.BeginObject();
    result.Key("path");
    result.Text(Base::TextView::FromCString(backupPath));
    result.Key("sizeBytes");
    result.Uint64(totalBytes);
    result.Key("sha256");
    result.Text(shaBuffer.View());
    result.Key("createdAt");
    result.Text(Base::TextView::FromCString(isoStamp));
    result.Key("warning");
    result.Text(Base::TextView::FromCString("The archive contains passwords and private keys. It is stored in memory and is lost after a reboot."));
    Tools::WriteDataNotice(result);
    result.EndObject();
    return Base::Status::Ok();
}

extern const ToolSpec SPEC;
const ToolSpec SPEC = {
    "backup_create",
    "Create a configuration backup",
    "Create a configuration backup with sysupgrade -b. The archive contains passwords and keys, so it stays on the device and only root can read it.",
    "{\"type\":\"object\",\"additionalProperties\":false,\"properties\":{}}",
    RiskLevel::RECOVERABLE,
    IsAvailable,
    Handle
};

}
