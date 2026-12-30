// backup_restore 工具：校验并恢复同型号设备的配置备份，跳过受保护文件、脚本与设备标识，支持预览确认与失败回滚。
// SPDX-License-Identifier: GPL-3.0-only

#include "Base/Arena.h"
#include "Base/Array.h"
#include "Base/Sha256.h"
#include "Base/Status.h"
#include "Base/TextBuffer.h"
#include "Base/TextView.h"
#include "Json/JsonValue.h"
#include "Json/JsonWriter.h"
#include "Platform/BackupArchive.h"
#include "Platform/ConfigSnapshot.h"
#include "Platform/UbusClient.h"
#include "Platform/UciRollback.h"
#include "Policy/Redactor.h"
#include "Policy/ToolGuard.h"
#include "System/Clock.h"
#include "System/ProcessRunner.h"
#include "System/SafeWriter.h"
#include "System/StateFile.h"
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
#include <stdlib.h>
#include <string.h>
#include <sys/stat.h>
#include <sys/statvfs.h>
#include <time.h>
#include <unistd.h>

using Base::Arena;
using Base::Array;
using Base::Sha256;
using Base::Status;
using Base::StatusCode;
using Base::TextBuffer;
using Base::TextView;
using Json::JsonDocument;
using Json::JsonValue;
using Json::JsonWriter;
using Platform::BackupEntry;
using Platform::ParseBackupList;
using Platform::UbusCall;
using Platform::UbusClient;
using Policy::RedactText;
using Policy::ToolGuard;
using System::CopyToNewFile;
using System::FileAttributes;
using System::HashDescriptor;
using System::ProcessResult;
using System::ReplaceFile;
using System::RunProcess;
using Tools::CheckConfirmation;
using Tools::Confirmation;
using Tools::CopyCString;
using Tools::FindExecutable;
using Tools::RecordChange;
using Tools::RemainingTimeoutMs;
using Tools::RequireGuard;
using Tools::ToolArguments;
using Tools::ToolContext;
using Tools::ToolSpec;
using Tools::WriteConfirmationRequest;
using Tools::WriteDataNotice;

namespace {

// 工具名称、标题、说明与参数模式
const char* const TOOL_NAME = "backup_restore";
const char* const TOOL_TITLE = "Restore a configuration backup";
const char* const TOOL_DESCRIPTION =
    "Restore configuration files from a backup made by backup_create on this same device. "
    "openwrt-mcp settings, passwords, SSH keys and scripts are never restored. "
    "The first call only returns the file list and a one-time confirm code. A reboot is needed afterwards.";
const char* const INPUT_SCHEMA =
    "{\"type\":\"object\",\"additionalProperties\":false,\"required\":[\"path\",\"sha256\",\"board\"],"
    "\"properties\":{"
    "\"path\":{\"type\":\"string\",\"description\":\"Absolute path to the backup archive.\"},"
    "\"sha256\":{\"type\":\"string\",\"description\":\"Expected SHA-256 hex digest of the backup archive.\"},"
    "\"board\":{\"type\":\"string\",\"minLength\":1,\"maxLength\":128,\"description\":\"Board name of the device that created the backup.\"},"
    "\"confirm_code\":{\"type\":\"string\",\"maxLength\":10,\"description\":\"One-time confirmation code from the preview response.\"}"
    "}}";

// 允许的参数名
const char* const ALLOWED_PARAMETERS[] = {"path", "sha256", "board", "confirm_code"};

// tar 可执行文件候选路径
const char* const TAR_CANDIDATES[] = {"/bin/tar", "/usr/bin/tar", nullptr};

// 默认备份目录
const char* const DEFAULT_BACKUP_DIRECTORY = "/tmp/openwrt-mcp-backup";

// 局部内存池大小
const size_t LOCAL_ARENA_CHUNK = 65536;
const size_t LOCAL_ARENA_MAX = 8388608;

// 限制常量
const size_t MAX_PATH_BYTES = 4096;
const size_t SHA256_HEX_LENGTH = 64;
const size_t MAX_BOARD_BYTES = 128;
const size_t MAX_CONFIRM_CODE_BYTES = 10;
const uint64_t MIN_ARCHIVE_BYTES = 1;
const uint64_t MAX_ARCHIVE_BYTES = 16777216;
const uint64_t MAX_RESTORE_FILE_BYTES = 4194304;
const size_t MAX_TAR_LIST_OUTPUT = 1048576;
const size_t MAX_TAR_ERROR_OUTPUT = 16384;
const int TAR_LIST_TIMEOUT_MS = 10000;
const int TAR_EXTRACT_TIMEOUT_MS = 20000;
const int UBUS_TIMEOUT_MS = 5000;
const size_t MAX_PREVIEW_ITEMS = 200;
const size_t MAX_PREVIEW_TEXT_BYTES = 120000;
const size_t MAX_BOUND_TEXT_BYTES = 4096;
const uint64_t MAX_UNPACKED_BYTES = 67108864;
const size_t MIN_GZIP_BYTES = 18;
const size_t FILE_ARENA_CHUNK = 65536;
const size_t FILE_ARENA_MAX = 5242880;
const size_t MAX_SNAPSHOT_CONFIGS = 64;
const int64_t UCI_PENDING_GRACE_MS = 5000;
const mode_t NEW_FILE_MODE = 0600;

// 已写入目标文件的回滚记录
struct RestoredFile {
    const char* targetPath;
    const char* oldBackupPath;
    bool existed;
    mode_t oldMode;
    uid_t oldUid;
    gid_t oldGid;
};

// 工具可用性检查
bool IsTarAvailable()
{
    return FindExecutable(TAR_CANDIDATES) != nullptr;
}

// 检查是否为合法的 64 位十六进制摘要，并转为小写
bool NormalizeSha256Hex(TextView input, char (&lowerHex)[SHA256_HEX_LENGTH + 1])
{
    if (input.length != SHA256_HEX_LENGTH) {
        return false;
    }
    for (size_t index = 0; index < SHA256_HEX_LENGTH; ++index) {
        const char ch = input.data[index];
        if (ch >= '0' && ch <= '9') {
            lowerHex[index] = ch;
        } else if (ch >= 'a' && ch <= 'f') {
            lowerHex[index] = ch;
        } else if (ch >= 'A' && ch <= 'F') {
            lowerHex[index] = static_cast<char>(ch - 'A' + 'a');
        } else {
            return false;
        }
    }
    lowerHex[SHA256_HEX_LENGTH] = '\0';
    return true;
}

// 检查文件名是否合法：只含字母、数字、'-'、'.'，不以 '.' 开头，以 ".tar.gz" 结尾
bool IsValidBackupFileName(TextView fileName)
{
    if (fileName.length <= 7 || fileName.data[0] == '.') {
        return false;
    }
    if (!fileName.EndsWith(TextView::FromCString(".tar.gz"))) {
        return false;
    }
    for (size_t index = 0; index < fileName.length; ++index) {
        const char ch = fileName.data[index];
        const bool isAlphaNum = (ch >= 'a' && ch <= 'z') || (ch >= 'A' && ch <= 'Z') || (ch >= '0' && ch <= '9');
        if (!isAlphaNum && ch != '-' && ch != '.') {
            return false;
        }
    }
    return true;
}

// 检查路径是否直接位于 backupDirectory 下，并提取文件名
bool ExtractBackupFileName(TextView fullPath, const char* backupDirectory, TextView& fileName)
{
    const TextView dirView = TextView::FromCString(backupDirectory);
    if (dirView.length == 0 || fullPath.length <= dirView.length + 1) {
        return false;
    }
    if (!fullPath.StartsWith(dirView)) {
        return false;
    }
    if (fullPath.data[dirView.length] != '/') {
        return false;
    }
    const TextView candidate = fullPath.Slice(dirView.length + 1, fullPath.length - dirView.length - 1);
    if (!IsValidBackupFileName(candidate)) {
        return false;
    }
    fileName = candidate;
    return true;
}

// 检查 gzip 展开后的大小与可用空间
Status CheckUnpackedSize(const char* backupDirectory, int fileDescriptor)
{
    struct stat fileStat;
    if (fstat(fileDescriptor, &fileStat) != 0 || fileStat.st_size < static_cast<off_t>(MIN_GZIP_BYTES)) {
        return Status::Fail(StatusCode::INVALID_ARGUMENT, "the backup is too large when unpacked");
    }

    uint8_t isizeBytes[4];
    const off_t offset = fileStat.st_size - 4;
    ssize_t bytesRead = -1;
    do {
        bytesRead = pread(fileDescriptor, isizeBytes, sizeof(isizeBytes), offset);
    } while (bytesRead < 0 && errno == EINTR);
    if (bytesRead != 4) {
        return Status::Fail(StatusCode::INVALID_ARGUMENT, "the backup is too large when unpacked");
    }

    const uint32_t unpackedSize =
        static_cast<uint32_t>(isizeBytes[0]) |
        (static_cast<uint32_t>(isizeBytes[1]) << 8) |
        (static_cast<uint32_t>(isizeBytes[2]) << 16) |
        (static_cast<uint32_t>(isizeBytes[3]) << 24);
    if (static_cast<uint64_t>(unpackedSize) > MAX_UNPACKED_BYTES) {
        return Status::Fail(StatusCode::INVALID_ARGUMENT, "the backup is too large when unpacked");
    }

    struct statvfs vfs;
    if (statvfs(backupDirectory, &vfs) != 0) {
        return Status::Fail(StatusCode::UNAVAILABLE, "not enough free space to unpack the backup");
    }
    const uint64_t freeBytes = static_cast<uint64_t>(vfs.f_bavail) * static_cast<uint64_t>(vfs.f_frsize);
    const uint64_t requiredBytes = static_cast<uint64_t>(unpackedSize) * 2;
    if (freeBytes < requiredBytes) {
        return Status::Fail(StatusCode::UNAVAILABLE, "not enough free space to unpack the backup");
    }
    return Status::Ok();
}

// 检查是否有未过期的 uci-pending 状态文件
bool IsConfigChangeWaiting(Arena& arena, const char* stateDirectory)
{
    TextBuffer content(arena, 4096);
    const Status readStatus = System::ReadStateFile(stateDirectory, "uci-pending", content);
    if (!readStatus.IsOk()) {
        return false;
    }
    JsonDocument document;
    if (!document.Parse(content.View()).IsOk()) {
        return false;
    }
    JsonValue expiresValue;
    if (!document.Root().FindMember("expiresAtMs", expiresValue)) {
        return false;
    }
    int64_t expiresAtMs = 0;
    if (!expiresValue.GetInt64(expiresAtMs)) {
        return false;
    }
    return System::MonotonicMs() < expiresAtMs + UCI_PENDING_GRACE_MS;
}

// 安全打开并校验备份目录与备份文件，计算并核对 SHA-256
Status OpenAndVerifyBackupFile(
    Arena& arena,
    const char* backupDirectory,
    const char* fileName,
    const char* expectedLowerHex,
    bool checkUnpackedSpace)
{
    const int dirFd = open(backupDirectory, O_RDONLY | O_DIRECTORY | O_NOFOLLOW | O_CLOEXEC);
    if (dirFd < 0) {
        return Status::Fail(StatusCode::PERMISSION_DENIED, "backup directory is not accessible");
    }

    struct stat dirStat;
    if (fstat(dirFd, &dirStat) != 0 || !S_ISDIR(dirStat.st_mode)) {
        close(dirFd);
        return Status::Fail(StatusCode::PERMISSION_DENIED, "backup directory is invalid");
    }
    const uid_t currentUid = geteuid();
    if (dirStat.st_uid != currentUid || (dirStat.st_mode & (S_IWGRP | S_IWOTH)) != 0) {
        close(dirFd);
        return Status::Fail(StatusCode::PERMISSION_DENIED, "backup directory permissions are unsafe");
    }

    const int fileFd = openat(dirFd, fileName, O_RDONLY | O_NOFOLLOW | O_NONBLOCK | O_CLOEXEC);
    close(dirFd);
    if (fileFd < 0) {
        return Status::Fail(StatusCode::NOT_FOUND, "backup file not found");
    }

    struct stat fileStat;
    if (fstat(fileFd, &fileStat) != 0 || !S_ISREG(fileStat.st_mode) || fileStat.st_nlink != 1) {
        close(fileFd);
        return Status::Fail(StatusCode::PERMISSION_DENIED, "backup file must be a regular file");
    }
    if (fileStat.st_uid != currentUid || (fileStat.st_mode & (S_IWGRP | S_IWOTH)) != 0) {
        close(fileFd);
        return Status::Fail(StatusCode::PERMISSION_DENIED, "backup file permissions are unsafe");
    }
    if (fileStat.st_size < static_cast<off_t>(MIN_ARCHIVE_BYTES) ||
        static_cast<uint64_t>(fileStat.st_size) > MAX_ARCHIVE_BYTES) {
        close(fileFd);
        return Status::Fail(StatusCode::INVALID_ARGUMENT, "backup file size is out of range");
    }

    uint8_t digest[Base::SHA256_BYTES];
    uint64_t hashedBytes = 0;
    const Status hashStatus = HashDescriptor(fileFd, digest, hashedBytes);
    if (!hashStatus.IsOk()) {
        close(fileFd);
        return hashStatus;
    }

    TextBuffer hexBuffer(arena, SHA256_HEX_LENGTH);
    const Status hexStatus = Base::AppendHex(hexBuffer, digest, Base::SHA256_BYTES);
    if (!hexStatus.IsOk()) {
        close(fileFd);
        return hexStatus;
    }
    if (!hexBuffer.View().Equals(TextView::FromCString(expectedLowerHex))) {
        close(fileFd);
        return Status::Fail(StatusCode::INVALID_ARGUMENT, "sha256: does not match the file");
    }

    if (checkUnpackedSpace) {
        const Status unpackedStatus = CheckUnpackedSize(backupDirectory, fileFd);
        close(fileFd);
        return unpackedStatus;
    }

    close(fileFd);
    return Status::Ok();
}

// 读取当前设备的 board_name
Status ReadCurrentBoardName(
    Arena& arena,
    UbusCall ubusCall,
    void* ubusContext,
    int64_t deadlineMs,
    TextView& boardName)
{
    const int timeoutMs = RemainingTimeoutMs(deadlineMs, UBUS_TIMEOUT_MS);
    if (timeoutMs == 0) {
        return Status::Fail(StatusCode::TIMED_OUT, "deadline reached");
    }

    TextBuffer reply(arena, 65536);
    Status callStatus = Status::Ok();
    if (ubusCall != nullptr) {
        callStatus = ubusCall(ubusContext, "system", "board", "{}", timeoutMs, reply);
    } else {
        UbusClient client;
        callStatus = client.Connect();
        if (callStatus.IsOk()) {
            callStatus = client.Call("system", "board", "{}", timeoutMs, reply);
        }
    }
    if (!callStatus.IsOk()) {
        return Status::Fail(StatusCode::UNAVAILABLE, "unable to read board name");
    }

    JsonDocument document;
    if (!document.Parse(reply.View()).IsOk()) {
        return Status::Fail(StatusCode::UNAVAILABLE, "unable to read board name");
    }
    JsonValue boardValue;
    if (!document.Root().FindMember("board_name", boardValue)) {
        return Status::Fail(StatusCode::UNAVAILABLE, "unable to read board name");
    }
    TextView rawBoard;
    if (!boardValue.GetText(rawBoard) || rawBoard.length == 0) {
        return Status::Fail(StatusCode::UNAVAILABLE, "unable to read board name");
    }
    boardName = Tools::CopyText(arena, rawBoard);
    if (boardName.data == nullptr) {
        return Status::Fail(StatusCode::UNAVAILABLE, "out of request memory");
    }
    return Status::Ok();
}

// 从 rootFd 逐段用 openat + O_NOFOLLOW 打开相对路径
int OpenRelativeNoFollow(int rootFd, TextView relativePath, int& openErrno)
{
    int currentFd = dup(rootFd);
    if (currentFd < 0) {
        openErrno = errno;
        return -1;
    }

    size_t segmentStart = 0;
    for (size_t index = 0; index <= relativePath.length; ++index) {
        const bool isLast = (index == relativePath.length);
        if (!isLast && relativePath.data[index] != '/') {
            continue;
        }
        const size_t segmentLength = index - segmentStart;
        char segment[516];
        if (segmentLength == 0 || segmentLength >= sizeof(segment)) {
            close(currentFd);
            openErrno = EINVAL;
            return -1;
        }
        memcpy(segment, relativePath.data + segmentStart, segmentLength);
        segment[segmentLength] = '\0';

        const int flags = isLast
            ? (O_RDONLY | O_NOFOLLOW | O_NONBLOCK | O_CLOEXEC)
            : (O_RDONLY | O_DIRECTORY | O_NOFOLLOW | O_CLOEXEC);
        const int nextFd = openat(currentFd, segment, flags);
        close(currentFd);
        if (nextFd < 0) {
            openErrno = errno;
            return -1;
        }
        currentFd = nextFd;
        segmentStart = index + 1;
    }

    openErrno = 0;
    return currentFd;
}

// 读取描述符全部内容到 arena，不超过 maxBytes
Status ReadDescriptorToArena(Arena& arena, int descriptor, uint64_t maxBytes, TextView& content)
{
    if (lseek(descriptor, 0, SEEK_SET) < 0) {
        return Status::Fail(StatusCode::INTERNAL, "failed to seek file");
    }
    struct stat fileStat;
    if (fstat(descriptor, &fileStat) != 0 || fileStat.st_size < 0 ||
        static_cast<uint64_t>(fileStat.st_size) > maxBytes) {
        return Status::Fail(StatusCode::TOO_LARGE, "file is too large");
    }
    const size_t size = static_cast<size_t>(fileStat.st_size);
    if (size == 0) {
        content = TextView{"", 0};
        return Status::Ok();
    }
    char* buffer = static_cast<char*>(arena.Allocate(size, 1));
    if (buffer == nullptr) {
        return Status::Fail(StatusCode::UNAVAILABLE, "out of request memory");
    }
    size_t totalRead = 0;
    while (totalRead < size) {
        const ssize_t bytesRead = read(descriptor, buffer + totalRead, size - totalRead);
        if (bytesRead < 0) {
            if (errno == EINTR) {
                continue;
            }
            return Status::Fail(StatusCode::INTERNAL, "failed to read file");
        }
        if (bytesRead == 0) {
            break;
        }
        totalRead += static_cast<size_t>(bytesRead);
    }
    if (totalRead < size) {
        return Status::Fail(StatusCode::INTERNAL, "failed to read file");
    }
    content = TextView{buffer, totalRead};
    return Status::Ok();
}

// 递归删除目录
void RemoveDirectoryRecursive(const char* path)
{
    DIR* directory = opendir(path);
    if (directory == nullptr) {
        rmdir(path);
        return;
    }
    struct dirent* entry = readdir(directory);
    while (entry != nullptr) {
        if (strcmp(entry->d_name, ".") != 0 && strcmp(entry->d_name, "..") != 0) {
            char childPath[PATH_MAX];
            const int written = snprintf(childPath, sizeof(childPath), "%s/%s", path, entry->d_name);
            if (written > 0 && static_cast<size_t>(written) < sizeof(childPath)) {
                struct stat childStat;
                if (lstat(childPath, &childStat) == 0 && S_ISDIR(childStat.st_mode)) {
                    RemoveDirectoryRecursive(childPath);
                } else {
                    unlink(childPath);
                }
            }
        }
        entry = readdir(directory);
    }
    closedir(directory);
    rmdir(path);
}

// 从 targetRoot 逐级打开目标父目录，不允许任何中间目录为符号链接
bool CheckTargetParentNoFollow(const char* targetRoot, TextView entryPath)
{
    const char* rootPath = (targetRoot != nullptr && targetRoot[0] != '\0') ? targetRoot : "/";
    int currentFd = open(rootPath, O_RDONLY | O_DIRECTORY | O_NOFOLLOW | O_CLOEXEC);
    if (currentFd < 0) {
        return false;
    }

    size_t lastSlash = entryPath.length;
    for (size_t index = entryPath.length; index > 0; --index) {
        if (entryPath.data[index - 1] == '/') {
            lastSlash = index - 1;
            break;
        }
    }
    if (lastSlash == entryPath.length) {
        close(currentFd);
        return true;
    }

    size_t segmentStart = 0;
    for (size_t index = 0; index <= lastSlash; ++index) {
        if (index < lastSlash && entryPath.data[index] != '/') {
            continue;
        }
        const size_t segmentLength = index - segmentStart;
        char segment[516];
        if (segmentLength == 0 || segmentLength >= sizeof(segment)) {
            close(currentFd);
            return false;
        }
        memcpy(segment, entryPath.data + segmentStart, segmentLength);
        segment[segmentLength] = '\0';

        const int nextFd = openat(currentFd, segment, O_RDONLY | O_DIRECTORY | O_NOFOLLOW | O_CLOEXEC);
        close(currentFd);
        if (nextFd < 0) {
            return false;
        }
        currentFd = nextFd;
        segmentStart = index + 1;
    }

    close(currentFd);
    return true;
}

// 脱敏写入路径文本
void WriteRedactedPath(Arena& arena, JsonWriter& writer, TextView path)
{
    TextView redacted;
    if (RedactText(arena, path, redacted).IsOk()) {
        writer.Text(redacted);
    } else {
        writer.Text(TextView::FromCString("***"));
    }
}

// 写入确认前预览
Status WritePreviewResponse(
    Arena& arena,
    JsonWriter& writer,
    TextView path,
    TextView board,
    const Array<BackupEntry>& entries,
    size_t allowedCount,
    const Confirmation& confirmation)
{
    writer.BeginObject();
    writer.Key("path");
    WriteRedactedPath(arena, writer, path);
    writer.Key("board");
    writer.Text(board);

    size_t totalTextBytes = 0;
    size_t writtenAllowed = 0;
    writer.Key("filesToRestore");
    writer.BeginArray();
    for (size_t index = 0; index < entries.Count(); ++index) {
        const BackupEntry& entry = entries.At(index);
        if (!entry.isAllowed) {
            continue;
        }
        if (writtenAllowed >= MAX_PREVIEW_ITEMS || totalTextBytes + entry.path.length > MAX_PREVIEW_TEXT_BYTES) {
            break;
        }
        WriteRedactedPath(arena, writer, entry.path);
        totalTextBytes += entry.path.length;
        ++writtenAllowed;
    }
    writer.EndArray();
    writer.Key("filesToRestoreCount");
    writer.Uint64(static_cast<uint64_t>(allowedCount));

    size_t skippedCount = entries.Count() - allowedCount;
    size_t writtenSkipped = 0;
    writer.Key("skipped");
    writer.BeginArray();
    for (size_t index = 0; index < entries.Count(); ++index) {
        const BackupEntry& entry = entries.At(index);
        if (entry.isAllowed) {
            continue;
        }
        if (writtenSkipped >= MAX_PREVIEW_ITEMS || totalTextBytes + entry.path.length > MAX_PREVIEW_TEXT_BYTES) {
            break;
        }
        writer.BeginObject();
        writer.Key("path");
        WriteRedactedPath(arena, writer, entry.path);
        writer.Key("reason");
        writer.Text(TextView::FromCString(entry.reason != nullptr ? entry.reason : "protected"));
        writer.EndObject();
        totalTextBytes += entry.path.length;
        ++writtenSkipped;
    }
    writer.EndArray();
    writer.Key("skippedCount");
    writer.Uint64(static_cast<uint64_t>(skippedCount));

    writer.Key("needsReboot");
    writer.Bool(true);
    WriteConfirmationRequest(writer, confirmation);
    WriteDataNotice(writer);
    writer.EndObject();
    return Status::Ok();
}

// 执行回滚
bool RollbackRestoredFiles(const Array<RestoredFile>& restoredFiles)
{
    bool allRestored = true;
    for (size_t index = restoredFiles.Count(); index > 0; --index) {
        const RestoredFile& record = restoredFiles.At(index - 1);
        if (!record.existed) {
            if (unlink(record.targetPath) != 0 && errno != ENOENT) {
                allRestored = false;
            }
            continue;
        }
        const int oldFd = open(record.oldBackupPath, O_RDONLY | O_NOFOLLOW | O_NONBLOCK | O_CLOEXEC);
        if (oldFd < 0) {
            allRestored = false;
            continue;
        }
        Arena fileArena(FILE_ARENA_CHUNK, FILE_ARENA_MAX);
        TextView oldContent;
        const Status readStatus = ReadDescriptorToArena(fileArena, oldFd, MAX_RESTORE_FILE_BYTES, oldContent);
        close(oldFd);
        if (!readStatus.IsOk()) {
            allRestored = false;
            continue;
        }
        const FileAttributes attributes = {record.oldMode, record.oldUid, record.oldGid};
        if (!ReplaceFile(record.targetPath, oldContent, attributes).IsOk()) {
            // 替换失败的那个文件本来就没有被改动
            const int currentFd = open(record.targetPath, O_RDONLY | O_NOFOLLOW | O_NONBLOCK | O_CLOEXEC);
            if (currentFd < 0) {
                allRestored = false;
                continue;
            }
            Arena currentArena(FILE_ARENA_CHUNK, FILE_ARENA_MAX);
            TextView currentContent;
            const Status currentReadStatus = ReadDescriptorToArena(currentArena, currentFd, MAX_RESTORE_FILE_BYTES, currentContent);
            close(currentFd);
            if (!currentReadStatus.IsOk() || !currentContent.Equals(oldContent)) {
                allRestored = false;
            }
        }
    }
    return allRestored;
}

// 写回阶段失败时的统一处理：尝试回滚，成功则清理并返回错误，失败则保留 old 目录并输出 unknown
Status FinishFailedRestore(
    JsonWriter& result,
    const Array<RestoredFile>& restoredFiles,
    const char* temporaryDirectory,
    size_t restoredCount,
    size_t skippedCount)
{
    if (RollbackRestoredFiles(restoredFiles)) {
        RemoveDirectoryRecursive(temporaryDirectory);
        return Status::Fail(StatusCode::UNAVAILABLE, "restore failed; all files were put back");
    }

    char newDir[PATH_MAX];
    const int newWritten = snprintf(newDir, sizeof(newDir), "%s/new", temporaryDirectory);
    if (newWritten > 0 && static_cast<size_t>(newWritten) < sizeof(newDir)) {
        RemoveDirectoryRecursive(newDir);
    }

    char oldDir[PATH_MAX];
    const int oldWritten = snprintf(oldDir, sizeof(oldDir), "%s/old", temporaryDirectory);
    const char* oldPathText = (oldWritten > 0 && static_cast<size_t>(oldWritten) < sizeof(oldDir))
        ? oldDir
        : temporaryDirectory;

    result.BeginObject();
    result.Key("applied");
    result.Bool(true);
    result.Key("restoredCount");
    result.Uint64(static_cast<uint64_t>(restoredCount));
    result.Key("skippedCount");
    result.Uint64(static_cast<uint64_t>(skippedCount));
    result.Key("needsReboot");
    result.Bool(true);
    result.Key("outcome");
    result.Text(TextView::FromCString("unknown"));
    result.Key("oldFilesDirectory");
    result.Text(TextView::FromCString(oldPathText));
    WriteDataNotice(result);
    result.EndObject();
    return Status::Ok();
}

}

namespace Tools::BackupRestore {

struct RestoreEnvironment {
    const char* tarPath;
    const char* backupDirectory;
    const char* targetRoot;
    const char* snapshotRoot;
    Platform::UbusCall ubusCall;
    void* ubusContext;
};

Status RestoreBackup(
    ToolContext& context,
    const JsonValue& arguments,
    const RestoreEnvironment& environment,
    JsonWriter& result)
{
    ToolArguments reader(context.arena, arguments);
    Status status = reader.AllowOnly(ALLOWED_PARAMETERS, sizeof(ALLOWED_PARAMETERS) / sizeof(ALLOWED_PARAMETERS[0]));
    if (!status.IsOk()) {
        return status;
    }

    TextView path{nullptr, 0};
    TextView sha256{nullptr, 0};
    TextView board{nullptr, 0};
    TextView confirmCode{nullptr, 0};

    status = reader.ReadText("path", MAX_PATH_BYTES, path);
    if (!status.IsOk()) {
        return status;
    }
    if (path.data == nullptr) {
        return Status::Fail(StatusCode::INVALID_ARGUMENT, "path: required");
    }

    status = reader.ReadText("sha256", SHA256_HEX_LENGTH, sha256);
    if (!status.IsOk()) {
        return status;
    }
    if (sha256.data == nullptr) {
        return Status::Fail(StatusCode::INVALID_ARGUMENT, "sha256: required");
    }
    char lowerSha256[SHA256_HEX_LENGTH + 1];
    if (!NormalizeSha256Hex(sha256, lowerSha256)) {
        return Status::Fail(StatusCode::INVALID_ARGUMENT, "sha256: must be 64 hex characters");
    }

    status = reader.ReadText("board", MAX_BOARD_BYTES, board);
    if (!status.IsOk()) {
        return status;
    }
    if (board.data == nullptr) {
        return Status::Fail(StatusCode::INVALID_ARGUMENT, "board: required");
    }
    if (board.length == 0) {
        return Status::Fail(StatusCode::INVALID_ARGUMENT, "board: must not be empty");
    }

    status = reader.ReadText("confirm_code", MAX_CONFIRM_CODE_BYTES, confirmCode);
    if (!status.IsOk()) {
        return status;
    }

    ToolGuard* guard = nullptr;
    status = RequireGuard(context, guard);
    if (!status.IsOk()) {
        return status;
    }

    if (environment.tarPath == nullptr || environment.backupDirectory == nullptr || environment.targetRoot == nullptr) {
        return Status::Fail(StatusCode::UNAVAILABLE, "tar is not available");
    }

    TextView fileName{nullptr, 0};
    if (!ExtractBackupFileName(path, environment.backupDirectory, fileName)) {
        return Status::Fail(StatusCode::PERMISSION_DENIED, "path: only files in /tmp/openwrt-mcp-backup can be restored");
    }

    Arena localArena(LOCAL_ARENA_CHUNK, LOCAL_ARENA_MAX);
    const char* fileNameCstr = CopyCString(localArena, fileName);
    const char* pathCstr = CopyCString(localArena, path);
    if (fileNameCstr == nullptr || pathCstr == nullptr) {
        return Status::Fail(StatusCode::UNAVAILABLE, "out of request memory");
    }

    status = OpenAndVerifyBackupFile(localArena, environment.backupDirectory, fileNameCstr, lowerSha256, false);
    if (!status.IsOk()) {
        return status;
    }

    TextView currentBoard{nullptr, 0};
    status = ReadCurrentBoardName(localArena, environment.ubusCall, environment.ubusContext, context.deadlineMs, currentBoard);
    if (!status.IsOk()) {
        return status;
    }
    if (!currentBoard.Equals(board)) {
        return Status::Fail(StatusCode::INVALID_ARGUMENT, "board: the backup belongs to a different device model");
    }

    if (IsConfigChangeWaiting(localArena, guard->StateDirectory())) {
        return Status::Fail(StatusCode::UNAVAILABLE, "a configuration change is waiting for confirmation");
    }

    const int listTimeoutMs = RemainingTimeoutMs(context.deadlineMs, TAR_LIST_TIMEOUT_MS);
    if (listTimeoutMs == 0) {
        return Status::Fail(StatusCode::TIMED_OUT, "deadline reached");
    }
    const char* const listArgs[] = {environment.tarPath, "-tzf", pathCstr, nullptr};
    TextBuffer listOutput(localArena, MAX_TAR_LIST_OUTPUT);
    TextBuffer listError(localArena, MAX_TAR_ERROR_OUTPUT);
    ProcessResult listResult{};
    status = RunProcess(listArgs, System::MonotonicMs() + listTimeoutMs, listOutput, listError, listResult);
    if (!status.IsOk()) {
        return status;
    }
    if (!listResult.exited || listResult.exitCode != 0 || listOutput.IsTruncated()) {
        return Status::Fail(StatusCode::INVALID_ARGUMENT, "failed to list backup archive");
    }

    Array<BackupEntry> entries(localArena);
    status = ParseBackupList(localArena, listOutput.View(), entries);
    if (!status.IsOk()) {
        return status;
    }

    size_t allowedCount = 0;
    for (size_t index = 0; index < entries.Count(); ++index) {
        if (entries.At(index).isAllowed) {
            ++allowedCount;
        }
    }
    if (allowedCount == 0) {
        return Status::Fail(StatusCode::INVALID_ARGUMENT, "nothing in the backup can be restored");
    }

    TextBuffer boundBuffer(localArena, MAX_BOUND_TEXT_BYTES);
    JsonWriter boundWriter(boundBuffer);
    boundWriter.BeginObject();
    boundWriter.Key("path");
    boundWriter.Text(path);
    boundWriter.Key("sha256");
    boundWriter.Text(TextView::FromCString(lowerSha256));
    boundWriter.Key("board");
    boundWriter.Text(board);
    boundWriter.Key("files");
    boundWriter.Uint64(static_cast<uint64_t>(allowedCount));
    boundWriter.EndObject();
    status = boundWriter.Finish();
    if (!status.IsOk()) {
        return status;
    }

    Confirmation confirmation{};
    status = CheckConfirmation(context, TOOL_NAME, boundBuffer.View(), confirmCode, confirmation);
    if (!status.IsOk()) {
        return status;
    }
    if (!confirmation.isConfirmed) {
        return WritePreviewResponse(localArena, result, path, board, entries, allowedCount, confirmation);
    }

    // 确认后再次核对文件、摘要、展开大小与 uci-pending 状态
    if (IsConfigChangeWaiting(localArena, guard->StateDirectory())) {
        return Status::Fail(StatusCode::UNAVAILABLE, "a configuration change is waiting for confirmation");
    }
    status = OpenAndVerifyBackupFile(localArena, environment.backupDirectory, fileNameCstr, lowerSha256, true);
    if (!status.IsOk()) {
        return status;
    }

    char auditDetail[256];
    const int auditWritten = snprintf(
        auditDetail,
        sizeof(auditDetail),
        "restore %zu files from %s",
        allowedCount,
        fileNameCstr);
    if (auditWritten > 0 && static_cast<size_t>(auditWritten) < sizeof(auditDetail)) {
        RecordChange(context, TOOL_NAME, TextView::FromCString(auditDetail));
    } else {
        RecordChange(context, TOOL_NAME, TextView::FromCString("restore backup"));
    }

    char tempDir[PATH_MAX];
    const int tempWritten = snprintf(tempDir, sizeof(tempDir), "%s/restore-XXXXXX", environment.backupDirectory);
    if (tempWritten < 0 || static_cast<size_t>(tempWritten) >= sizeof(tempDir)) {
        return Status::Fail(StatusCode::INTERNAL, "temporary directory path is too long");
    }
    if (mkdtemp(tempDir) == nullptr) {
        return Status::Fail(StatusCode::UNAVAILABLE, "failed to create temporary directory");
    }

    char newDir[PATH_MAX];
    const int newDirWritten = snprintf(newDir, sizeof(newDir), "%s/new", tempDir);
    if (newDirWritten < 0 || static_cast<size_t>(newDirWritten) >= sizeof(newDir) || mkdir(newDir, 0700) != 0) {
        RemoveDirectoryRecursive(tempDir);
        return Status::Fail(StatusCode::UNAVAILABLE, "failed to create extraction directory");
    }

    const int extractTimeoutMs = RemainingTimeoutMs(context.deadlineMs, TAR_EXTRACT_TIMEOUT_MS);
    if (extractTimeoutMs == 0) {
        RemoveDirectoryRecursive(tempDir);
        return Status::Fail(StatusCode::TIMED_OUT, "deadline reached");
    }
    const char* const extractArgs[] = {environment.tarPath, "-xzf", pathCstr, "-C", newDir, nullptr};
    TextBuffer extractOutput(localArena, MAX_TAR_ERROR_OUTPUT);
    TextBuffer extractError(localArena, MAX_TAR_ERROR_OUTPUT);
    ProcessResult extractResult{};
    status = RunProcess(extractArgs, System::MonotonicMs() + extractTimeoutMs, extractOutput, extractError, extractResult);
    if (!status.IsOk() || !extractResult.exited || extractResult.exitCode != 0) {
        RemoveDirectoryRecursive(tempDir);
        return Status::Fail(StatusCode::UNAVAILABLE, "failed to extract backup archive");
    }

    const int tempDirFd = open(newDir, O_RDONLY | O_DIRECTORY | O_NOFOLLOW | O_CLOEXEC);
    if (tempDirFd < 0) {
        RemoveDirectoryRecursive(tempDir);
        return Status::Fail(StatusCode::UNAVAILABLE, "failed to open temporary directory");
    }

    // 第 9 步：先检查再写
    for (size_t index = 0; index < entries.Count(); ++index) {
        BackupEntry& entry = entries.At(index);
        if (!entry.isAllowed) {
            continue;
        }
        int openErrno = 0;
        const int entryFd = OpenRelativeNoFollow(tempDirFd, entry.path, openErrno);
        if (entryFd < 0) {
            if (openErrno == ELOOP) {
                entry.isAllowed = false;
                entry.reason = "not a regular file";
                continue;
            }
            close(tempDirFd);
            RemoveDirectoryRecursive(tempDir);
            return Status::Fail(StatusCode::INVALID_ARGUMENT, "backup entry is not a valid regular file");
        }
        struct stat entryStat;
        if (fstat(entryFd, &entryStat) != 0) {
            close(entryFd);
            close(tempDirFd);
            RemoveDirectoryRecursive(tempDir);
            return Status::Fail(StatusCode::INVALID_ARGUMENT, "backup entry is not a valid regular file");
        }
        if (S_ISLNK(entryStat.st_mode)) {
            close(entryFd);
            entry.isAllowed = false;
            entry.reason = "not a regular file";
            continue;
        }
        if (!S_ISREG(entryStat.st_mode) || entryStat.st_nlink != 1 ||
            entryStat.st_size < 0 || static_cast<uint64_t>(entryStat.st_size) > MAX_RESTORE_FILE_BYTES) {
            close(entryFd);
            close(tempDirFd);
            RemoveDirectoryRecursive(tempDir);
            return Status::Fail(StatusCode::INVALID_ARGUMENT, "backup entry is not a valid regular file");
        }
        char shebang[2] = {0, 0};
        ssize_t shebangRead = -1;
        do {
            shebangRead = pread(entryFd, shebang, sizeof(shebang), 0);
        } while (shebangRead < 0 && errno == EINTR);
        close(entryFd);
        if (shebangRead == 2 && shebang[0] == '#' && shebang[1] == '!') {
            entry.isAllowed = false;
            entry.reason = "runs commands";
            continue;
        }
    }

    // 第 8 项：写回前为 etc/config/<名字> 建立配置快照
    Array<TextView> configNames(localArena);
    for (size_t index = 0; index < entries.Count(); ++index) {
        const BackupEntry& entry = entries.At(index);
        if (!entry.isAllowed) {
            continue;
        }
        const TextView prefix = TextView::FromCString("etc/config/");
        if (!entry.path.StartsWith(prefix)) {
            continue;
        }
        const TextView name = entry.path.Slice(prefix.length, entry.path.length - prefix.length);
        size_t slashPos = 0;
        if (name.length == 0 || name.Find(TextView::FromCString("/"), slashPos)) {
            continue;
        }
        if (configNames.Count() >= MAX_SNAPSHOT_CONFIGS) {
            close(tempDirFd);
            RemoveDirectoryRecursive(tempDir);
            return Status::Fail(StatusCode::INVALID_ARGUMENT, "too many configuration files in the backup");
        }
        const Status pushNameStatus = configNames.Push(name);
        if (!pushNameStatus.IsOk()) {
            close(tempDirFd);
            RemoveDirectoryRecursive(tempDir);
            return pushNameStatus;
        }
    }

    Platform::ConfigSnapshot snapshot{};
    bool hasSnapshot = false;
    if (configNames.Count() > 0 && environment.snapshotRoot != nullptr) {
        char configDir[PATH_MAX];
        const int configWritten = snprintf(configDir, sizeof(configDir), "%s/etc/config", environment.targetRoot);
        if (configWritten < 0 || static_cast<size_t>(configWritten) >= sizeof(configDir)) {
            close(tempDirFd);
            RemoveDirectoryRecursive(tempDir);
            return Status::Fail(StatusCode::INTERNAL, "config directory path is too long");
        }
        const Status snapStatus = Platform::CreateConfigSnapshot(
            localArena,
            environment.snapshotRoot,
            configDir,
            configNames,
            static_cast<int64_t>(time(nullptr)),
            snapshot);
        if (!snapStatus.IsOk()) {
            close(tempDirFd);
            RemoveDirectoryRecursive(tempDir);
            return snapStatus;
        }
        hasSnapshot = true;
    }

    char oldDir[PATH_MAX];
    const int oldDirWritten = snprintf(oldDir, sizeof(oldDir), "%s/old", tempDir);
    if (oldDirWritten < 0 || static_cast<size_t>(oldDirWritten) >= sizeof(oldDir) || mkdir(oldDir, 0700) != 0) {
        close(tempDirFd);
        RemoveDirectoryRecursive(tempDir);
        return Status::Fail(StatusCode::UNAVAILABLE, "failed to prepare rollback directory");
    }

    // 第 10 步：逐个写回
    Array<RestoredFile> restoredFiles(localArena);
    size_t restoredCount = 0;
    size_t skippedCount = 0;
    for (size_t index = 0; index < entries.Count(); ++index) {
        BackupEntry& entry = entries.At(index);
        if (!entry.isAllowed) {
            ++skippedCount;
            continue;
        }

        char targetPath[PATH_MAX];
        const int targetWritten = snprintf(
            targetPath,
            sizeof(targetPath),
            "%s/%.*s",
            environment.targetRoot,
            static_cast<int>(entry.path.length),
            entry.path.data);
        if (targetWritten < 0 || static_cast<size_t>(targetWritten) >= sizeof(targetPath)) {
            ++skippedCount;
            continue;
        }

        if (!CheckTargetParentNoFollow(environment.targetRoot, entry.path)) {
            entry.isAllowed = false;
            entry.reason = "directory missing";
            ++skippedCount;
            continue;
        }

        int openErrno = 0;
        const int sourceFd = OpenRelativeNoFollow(tempDirFd, entry.path, openErrno);
        if (sourceFd < 0) {
            close(tempDirFd);
            return FinishFailedRestore(result, restoredFiles, tempDir, restoredCount, skippedCount);
        }

        Arena fileArena(FILE_ARENA_CHUNK, FILE_ARENA_MAX);
        TextView newContent;
        const Status readNewStatus = ReadDescriptorToArena(fileArena, sourceFd, MAX_RESTORE_FILE_BYTES, newContent);
        close(sourceFd);
        if (!readNewStatus.IsOk()) {
            close(tempDirFd);
            return FinishFailedRestore(result, restoredFiles, tempDir, restoredCount, skippedCount);
        }

        RestoredFile record{};
        record.targetPath = CopyCString(localArena, TextView::FromCString(targetPath));
        record.existed = false;
        record.oldMode = NEW_FILE_MODE;
        record.oldUid = geteuid();
        record.oldGid = getegid();

        struct stat targetStat;
        if (lstat(targetPath, &targetStat) == 0) {
            if (S_ISLNK(targetStat.st_mode)) {
                entry.isAllowed = false;
                entry.reason = "not a regular file";
                ++skippedCount;
                continue;
            }
            if (!S_ISREG(targetStat.st_mode)) {
                close(tempDirFd);
                return FinishFailedRestore(result, restoredFiles, tempDir, restoredCount, skippedCount);
            }
            char oldBackupPath[PATH_MAX];
            const int oldWritten = snprintf(oldBackupPath, sizeof(oldBackupPath), "%s/%zu", oldDir, restoredFiles.Count());
            if (oldWritten < 0 || static_cast<size_t>(oldWritten) >= sizeof(oldBackupPath)) {
                close(tempDirFd);
                return FinishFailedRestore(result, restoredFiles, tempDir, restoredCount, skippedCount);
            }
            const int existingFd = open(targetPath, O_RDONLY | O_NOFOLLOW | O_NONBLOCK | O_CLOEXEC);
            if (existingFd < 0) {
                close(tempDirFd);
                return FinishFailedRestore(result, restoredFiles, tempDir, restoredCount, skippedCount);
            }
            uint64_t copiedBytes = 0;
            const FileAttributes oldAttr = {0600, geteuid(), getegid()};
            const Status copyOldStatus = CopyToNewFile(existingFd, oldBackupPath, oldAttr, MAX_RESTORE_FILE_BYTES, copiedBytes);
            close(existingFd);
            if (!copyOldStatus.IsOk()) {
                close(tempDirFd);
                return FinishFailedRestore(result, restoredFiles, tempDir, restoredCount, skippedCount);
            }
            record.existed = true;
            record.oldBackupPath = CopyCString(localArena, TextView::FromCString(oldBackupPath));
            record.oldMode = targetStat.st_mode & 07777;
            record.oldUid = targetStat.st_uid;
            record.oldGid = targetStat.st_gid;
        }

        if (record.targetPath == nullptr || (record.existed && record.oldBackupPath == nullptr) ||
            !restoredFiles.Push(record).IsOk()) {
            close(tempDirFd);
            return FinishFailedRestore(result, restoredFiles, tempDir, restoredCount, skippedCount);
        }

        const FileAttributes writeAttr = {record.oldMode, record.oldUid, record.oldGid};
        const Status replaceStatus = ReplaceFile(targetPath, newContent, writeAttr);
        if (!replaceStatus.IsOk()) {
            close(tempDirFd);
            return FinishFailedRestore(result, restoredFiles, tempDir, restoredCount, skippedCount);
        }
        ++restoredCount;
    }

    close(tempDirFd);
    RemoveDirectoryRecursive(tempDir);

    if (restoredCount == 0) {
        return Status::Fail(StatusCode::UNAVAILABLE, "nothing was restored");
    }

    result.BeginObject();
    result.Key("applied");
    result.Bool(true);
    result.Key("restoredCount");
    result.Uint64(static_cast<uint64_t>(restoredCount));
    result.Key("skippedCount");
    result.Uint64(static_cast<uint64_t>(skippedCount));
    if (hasSnapshot) {
        result.Key("snapshotId");
        result.Text(snapshot.id);
    }
    result.Key("needsReboot");
    result.Bool(true);
    result.Key("outcome");
    result.Text(TextView::FromCString("completed"));
    WriteDataNotice(result);
    result.EndObject();
    return Status::Ok();
}

static Status Handle(ToolContext& context, const JsonValue& arguments, JsonWriter& result)
{
    const RestoreEnvironment environment = {
        FindExecutable(TAR_CANDIDATES),
        DEFAULT_BACKUP_DIRECTORY,
        "",
        Platform::SNAPSHOT_ROOT,
        nullptr,
        nullptr
    };
    return RestoreBackup(context, arguments, environment, result);
}

extern const ToolSpec SPEC;
const ToolSpec SPEC = {
    TOOL_NAME,
    TOOL_TITLE,
    TOOL_DESCRIPTION,
    INPUT_SCHEMA,
    RiskLevel::DANGEROUS,
    IsTarAvailable,
    Handle
};

}
