// 工具 file_write：在授权目录内安全创建或原子替换文本文件，并在替换前保留备份。
// SPDX-License-Identifier: GPL-3.0-only
#include "Tools/Tool.h"

#include "Base/Arena.h"
#include "Base/Sha256.h"
#include "Base/Status.h"
#include "Base/TextBuffer.h"
#include "Base/TextView.h"
#include "Json/JsonValue.h"
#include "Json/JsonWriter.h"
#include "Policy/ToolGuard.h"
#include "System/SafeWriter.h"
#include "Tools/GuardSupport.h"
#include "Tools/ToolSupport.h"

#include <errno.h>
#include <fcntl.h>
#include <limits.h>
#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <sys/stat.h>
#include <time.h>
#include <unistd.h>

namespace {

constexpr size_t MAX_PATH_BYTES = 4095;
constexpr size_t MAX_CONTENT_BYTES = 262144;
constexpr size_t SHA256_HEX_BYTES = 64;
constexpr uint64_t SPACE_RESERVE_BYTES = 65536;
constexpr size_t LOCAL_ARENA_CHUNK = 65536;
constexpr size_t LOCAL_ARENA_MAX = 1048576;

const char* const ALLOWED_ARGUMENTS[] = { "path", "content", "expected_sha256" };

// 打开只读普通文件，不跟随符号链接
int OpenExistingRegularFile(const char* path, struct stat& fileStat, Base::Status& status)
{
    int descriptor = -1;
    do {
        descriptor = open(path, O_RDONLY | O_NOFOLLOW | O_NONBLOCK | O_CLOEXEC);
    } while (descriptor < 0 && errno == EINTR);

    if (descriptor < 0) {
        if (errno == ELOOP) {
            status = Base::Status::Fail(Base::StatusCode::INVALID_ARGUMENT, "target must not be a symbolic link");
        } else if (errno == ENOENT) {
            status = Base::Status::Ok();
        } else {
            status = Base::Status::Fail(Base::StatusCode::UNAVAILABLE, "cannot open target file");
        }
        return -1;
    }

    if (fstat(descriptor, &fileStat) != 0) {
        close(descriptor);
        status = Base::Status::Fail(Base::StatusCode::UNAVAILABLE, "cannot stat target file");
        return -1;
    }
    if (!S_ISREG(fileStat.st_mode)) {
        close(descriptor);
        status = Base::Status::Fail(Base::StatusCode::INVALID_ARGUMENT, "target is not a regular file");
        return -1;
    }
    status = Base::Status::Ok();
    return descriptor;
}

// 构造备份文件路径：<path>.bak-<UTC YYYYMMDDHHMMSS>
const char* BuildBackupPath(Base::Arena& arena, Base::TextView path)
{
    time_t now = time(nullptr);
    struct tm utcTime;
    if (gmtime_r(&now, &utcTime) == nullptr) {
        return nullptr;
    }
    char timestamp[32];
    const int written = snprintf(
        timestamp,
        sizeof(timestamp),
        ".bak-%04d%02d%02d%02d%02d%02d",
        utcTime.tm_year + 1900,
        utcTime.tm_mon + 1,
        utcTime.tm_mday,
        utcTime.tm_hour,
        utcTime.tm_min,
        utcTime.tm_sec);
    if (written < 0 || static_cast<size_t>(written) >= sizeof(timestamp)) {
        return nullptr;
    }

    Base::TextBuffer buffer(arena, MAX_PATH_BYTES + 64);
    if (!buffer.Append(path).IsOk() || !buffer.Append(Base::TextView::FromCString(timestamp)).IsOk()) {
        return nullptr;
    }
    const char* result = nullptr;
    if (!buffer.ToCString(result).IsOk()) {
        return nullptr;
    }
    return result;
}

// 计算内存内容的 SHA-256 十六进制字符串
Base::TextView HashContentHex(Base::Arena& arena, Base::TextView content)
{
    Base::Sha256 hasher;
    hasher.Update(content.data, content.length);
    uint8_t digest[Base::SHA256_BYTES];
    hasher.Finish(digest);

    Base::TextBuffer hexBuffer(arena, SHA256_HEX_BYTES);
    if (!Base::AppendHex(hexBuffer, digest, Base::SHA256_BYTES).IsOk()) {
        return Base::TextView{ nullptr, 0 };
    }
    return hexBuffer.View();
}

Base::Status Handle(Tools::ToolContext& context, const Json::JsonValue& arguments, Json::JsonWriter& result)
{
    Tools::ToolArguments args(context.arena, arguments);
    Base::Status status = args.AllowOnly(ALLOWED_ARGUMENTS, sizeof(ALLOWED_ARGUMENTS) / sizeof(ALLOWED_ARGUMENTS[0]));
    if (!status.IsOk()) {
        return status;
    }

    Base::TextView path = { nullptr, 0 };
    Base::TextView content = { nullptr, 0 };
    Base::TextView expectedSha256 = { nullptr, 0 };

    status = args.ReadText("path", MAX_PATH_BYTES, path);
    if (!status.IsOk()) {
        return status;
    }
    if (path.length == 0) {
        return Base::Status::Fail(Base::StatusCode::INVALID_ARGUMENT, "path: required");
    }

    Json::JsonValue contentMember;
    if (!arguments.FindMember("content", contentMember) || contentMember.Type() == Json::JsonType::NONE) {
        return Base::Status::Fail(Base::StatusCode::INVALID_ARGUMENT, "content: required");
    }
    status = args.ReadText("content", MAX_CONTENT_BYTES, content);
    if (!status.IsOk()) {
        return status;
    }

    status = args.ReadText("expected_sha256", SHA256_HEX_BYTES, expectedSha256);
    if (!status.IsOk()) {
        return status;
    }

    if (!Policy::IsNormalizedPath(path)) {
        return Base::Status::Fail(Base::StatusCode::INVALID_ARGUMENT, "path must be a normalized absolute path");
    }

    Policy::ToolGuard* guard = nullptr;
    status = Tools::RequireGuard(context, guard);
    if (!status.IsOk()) {
        return status;
    }

    if (path.StartsWith(Base::TextView::FromCString("/etc/config/")) ||
        path.Equals(Base::TextView::FromCString("/etc/config"))) {
        return Base::Status::Fail(Base::StatusCode::PERMISSION_DENIED, "use uci_apply for UCI configuration");
    }

    if (Policy::IsImmutablePath(path)) {
        return Base::Status::Fail(Base::StatusCode::PERMISSION_DENIED, "this path is protected and cannot be changed by any tool");
    }
    if (!Policy::IsUnderGrantedPath(guard->Grants().writePaths, path)) {
        return Base::Status::Fail(Base::StatusCode::PERMISSION_DENIED, "the path is not in a directory allowed by write_path");
    }

    Base::Arena localArena(LOCAL_ARENA_CHUNK, LOCAL_ARENA_MAX);
    const char* pathCString = Tools::CopyCString(localArena, path);
    if (pathCString == nullptr) {
        return Base::Status::Fail(Base::StatusCode::UNAVAILABLE, "out of request memory");
    }

    size_t lastSlash = 0;
    for (size_t index = path.length; index > 0; --index) {
        if (path.data[index - 1] == '/') {
            lastSlash = index - 1;
            break;
        }
    }
    Base::TextView parentView = (lastSlash == 0) ? Base::TextView::FromCString("/") : path.Slice(0, lastSlash);
    const char* parentCString = Tools::CopyCString(localArena, parentView);
    if (parentCString == nullptr) {
        return Base::Status::Fail(Base::StatusCode::UNAVAILABLE, "out of request memory");
    }

    char resolvedParent[PATH_MAX];
    if (realpath(parentCString, resolvedParent) == nullptr ||
        !Base::TextView::FromCString(resolvedParent).Equals(parentView)) {
        return Base::Status::Fail(Base::StatusCode::PERMISSION_DENIED, "parent directory is not a real path");
    }

    struct stat oldStat;
    int oldDescriptor = OpenExistingRegularFile(pathCString, oldStat, status);
    if (!status.IsOk()) {
        return status;
    }

    uint64_t oldBytes = 0;
    if (oldDescriptor >= 0) {
        if (oldStat.st_nlink > 1) {
            close(oldDescriptor);
            return Base::Status::Fail(Base::StatusCode::PERMISSION_DENIED, "files with hard links cannot be replaced");
        }
        if (expectedSha256.length == 0) {
            close(oldDescriptor);
            return Base::Status::Fail(Base::StatusCode::INVALID_ARGUMENT, "expected_sha256 is required for an existing file");
        }
        uint8_t oldDigest[Base::SHA256_BYTES];
        status = System::HashDescriptor(oldDescriptor, oldDigest, oldBytes);
        if (!status.IsOk()) {
            close(oldDescriptor);
            return status;
        }
        Base::TextBuffer oldHex(localArena, SHA256_HEX_BYTES);
        status = Base::AppendHex(oldHex, oldDigest, Base::SHA256_BYTES);
        if (!status.IsOk()) {
            close(oldDescriptor);
            return status;
        }
        if (!oldHex.View().EqualsIgnoreCase(expectedSha256)) {
            close(oldDescriptor);
            return Base::Status::Fail(Base::StatusCode::INVALID_ARGUMENT, "the file has changed");
        }
    } else if (expectedSha256.length > 0) {
        return Base::Status::Fail(Base::StatusCode::INVALID_ARGUMENT, "expected_sha256 cannot be given for a new file");
    }

    uint64_t freeBytes = 0;
    status = System::ReadFreeSpace(parentCString, freeBytes);
    if (!status.IsOk()) {
        if (oldDescriptor >= 0) {
            close(oldDescriptor);
        }
        return status;
    }
    const uint64_t contentSize = static_cast<uint64_t>(content.length);
    if (contentSize > UINT64_MAX - oldBytes || contentSize + oldBytes > UINT64_MAX - SPACE_RESERVE_BYTES ||
        freeBytes < contentSize + oldBytes + SPACE_RESERVE_BYTES) {
        if (oldDescriptor >= 0) {
            close(oldDescriptor);
        }
        return Base::Status::Fail(Base::StatusCode::UNAVAILABLE, "insufficient disk space");
    }

    Base::TextBuffer auditBuffer(localArena, MAX_PATH_BYTES + 64);
    status = auditBuffer.Append(Base::TextView::FromCString("write "));
    if (status.IsOk()) {
        status = auditBuffer.Append(path);
    }
    if (status.IsOk()) {
        status = auditBuffer.Append(Base::TextView::FromCString(" bytes="));
    }
    if (status.IsOk()) {
        status = auditBuffer.AppendUint64(contentSize);
    }
    if (!status.IsOk()) {
        if (oldDescriptor >= 0) {
            close(oldDescriptor);
        }
        return status;
    }
    Tools::RecordChange(context, "file_write", auditBuffer.View());

    const char* backupPath = nullptr;
    const bool created = (oldDescriptor < 0);
    if (oldDescriptor >= 0) {
        backupPath = BuildBackupPath(localArena, path);
        if (backupPath == nullptr) {
            close(oldDescriptor);
            return Base::Status::Fail(Base::StatusCode::UNAVAILABLE, "cannot build backup path");
        }
        System::FileAttributes attrs;
        attrs.mode = oldStat.st_mode & 07777;
        attrs.userId = oldStat.st_uid;
        attrs.groupId = oldStat.st_gid;

        uint64_t copiedBytes = 0;
        status = System::CopyToNewFile(oldDescriptor, backupPath, attrs, oldBytes, copiedBytes);
        if (!status.IsOk()) {
            close(oldDescriptor);
            return status;
        }

        struct stat currentStat;
        if (lstat(pathCString, &currentStat) != 0 || !S_ISREG(currentStat.st_mode) ||
            currentStat.st_dev != oldStat.st_dev || currentStat.st_ino != oldStat.st_ino) {
            close(oldDescriptor);
            return Base::Status::Fail(Base::StatusCode::INVALID_ARGUMENT, "the file has changed");
        }
        close(oldDescriptor);
        oldDescriptor = -1;

        status = System::ReplaceFile(pathCString, content, attrs);
        if (!status.IsOk()) {
            return status;
        }
    } else {
        System::FileAttributes attrs;
        attrs.mode = 0644;
        attrs.userId = geteuid();
        attrs.groupId = getegid();
        status = System::ReplaceFile(pathCString, content, attrs);
        if (!status.IsOk()) {
            return status;
        }
    }

    Base::TextView expectedWrittenHex = HashContentHex(localArena, content);
    Base::TextView actualWrittenHex = { nullptr, 0 };
    bool outcomeUnknown = false;

    struct stat verifyStat;
    Base::Status verifyStatus = Base::Status::Ok();
    int verifyDescriptor = OpenExistingRegularFile(pathCString, verifyStat, verifyStatus);
    if (verifyDescriptor >= 0) {
        uint8_t writtenDigest[Base::SHA256_BYTES];
        uint64_t writtenBytes = 0;
        if (System::HashDescriptor(verifyDescriptor, writtenDigest, writtenBytes).IsOk()) {
            Base::TextBuffer writtenHex(localArena, SHA256_HEX_BYTES);
            if (Base::AppendHex(writtenHex, writtenDigest, Base::SHA256_BYTES).IsOk()) {
                actualWrittenHex = writtenHex.View();
            }
        }
        close(verifyDescriptor);
    }
    if (actualWrittenHex.length == 0 || !actualWrittenHex.Equals(expectedWrittenHex)) {
        outcomeUnknown = true;
    }

    result.BeginObject();
    result.Key("path");
    result.Text(path);
    result.Key("created");
    result.Bool(created);
    result.Key("sizeBytes");
    result.Uint64(contentSize);
    result.Key("sha256");
    result.Text(actualWrittenHex.length > 0 ? actualWrittenHex : expectedWrittenHex);
    if (backupPath != nullptr) {
        result.Key("backupPath");
        result.Text(Base::TextView::FromCString(backupPath));
    }
    if (outcomeUnknown) {
        result.Key("outcome");
        result.Text(Base::TextView::FromCString("unknown"));
    }
    Tools::WriteDataNotice(result);
    result.EndObject();
    return Base::Status::Ok();
}

}

namespace Tools::FileWrite {

extern const ToolSpec SPEC;
const ToolSpec SPEC = {
    "file_write",
    "Write a file",
    "Replace or create a text file in a directory the user allowed with write_path. To change an existing file, pass the sha256 of its current content. The old file is kept as a backup.",
    "{\"type\":\"object\",\"additionalProperties\":false,\"required\":[\"path\",\"content\"],\"properties\":{\"path\":{\"type\":\"string\",\"maxLength\":4095,\"description\":\"Normalized absolute path inside an allowed write_path directory.\"},\"content\":{\"type\":\"string\",\"maxLength\":262144,\"description\":\"Text content to write.\"},\"expected_sha256\":{\"type\":\"string\",\"maxLength\":64,\"description\":\"SHA-256 hex digest of the existing file content, required when replacing an existing file.\"}}}",
    RiskLevel::NEEDS_GRANT,
    nullptr,
    Handle
};

}
