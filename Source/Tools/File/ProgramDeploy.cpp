// program_deploy 工具：校验 SHA-256、ELF 架构与磁盘空间，备份旧版本并原子替换目标程序。
// SPDX-License-Identifier: GPL-3.0-only

#include "Base/Arena.h"
#include "Base/Sha256.h"
#include "Base/Status.h"
#include "Base/TextBuffer.h"
#include "Base/TextView.h"
#include "Json/JsonValue.h"
#include "Json/JsonWriter.h"
#include "Platform/ServiceAction.h"
#include "Policy/ToolGuard.h"
#include "System/ElfFile.h"
#include "System/SafeWriter.h"
#include "Tools/GuardSupport.h"
#include "Tools/Tool.h"
#include "Tools/ToolSupport.h"

#include <errno.h>
#include <fcntl.h>
#include <limits.h>
#include <stddef.h>
#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/stat.h>
#include <time.h>
#include <unistd.h>

namespace {

const char* const TOOL_NAME = "program_deploy";
const char* const TOOL_TITLE = "Deploy a program";
const char* const TOOL_DESCRIPTION =
    "Install an uploaded program: checks SHA-256, ELF architecture and free space, "
    "keeps the previous version, and replaces the target atomically. "
    "The target directory must be allowed by the user with write_path.";
const char* const TOOL_SCHEMA =
    "{\"type\":\"object\",\"additionalProperties\":false,"
    "\"required\":[\"stagedPath\",\"sha256\",\"targetPath\"],"
    "\"properties\":{"
    "\"stagedPath\":{\"type\":\"string\",\"minLength\":2,\"maxLength\":4095,"
    "\"description\":\"Normalized absolute path to the uploaded program file.\"},"
    "\"sha256\":{\"type\":\"string\",\"minLength\":64,\"maxLength\":64,"
    "\"description\":\"Expected SHA-256 digest as 64 hexadecimal characters.\"},"
    "\"targetPath\":{\"type\":\"string\",\"minLength\":2,\"maxLength\":4095,"
    "\"description\":\"Normalized absolute destination path under an allowed write_path.\"},"
    "\"service\":{\"type\":\"string\",\"minLength\":1,\"maxLength\":64,"
    "\"description\":\"Optional init.d service name to restart after deployment.\"}"
    "}}";

const char* const ALLOWED_ARGUMENTS[] = {"stagedPath", "sha256", "targetPath", "service"};
const size_t ALLOWED_ARGUMENT_COUNT = sizeof(ALLOWED_ARGUMENTS) / sizeof(ALLOWED_ARGUMENTS[0]);

const uint64_t MAX_PROGRAM_BYTES = 268435456ULL;
const uint64_t MIN_EXTRA_FREE_BYTES = 1048576ULL;
const size_t LOCAL_ARENA_CHUNK_BYTES = 65536;
const size_t LOCAL_ARENA_MAX_BYTES = 8388608;
const size_t SERVICE_OUTPUT_LIMIT = 4096;
const int64_t SERVICE_DEADLINE_MARGIN_MS = 3000;

// 解析单个十六进制字符
bool ParseHexNibble(char ch, uint8_t& nibble)
{
    if (ch >= '0' && ch <= '9') {
        nibble = static_cast<uint8_t>(ch - '0');
        return true;
    }
    if (ch >= 'a' && ch <= 'f') {
        nibble = static_cast<uint8_t>(10 + (ch - 'a'));
        return true;
    }
    if (ch >= 'A' && ch <= 'F') {
        nibble = static_cast<uint8_t>(10 + (ch - 'A'));
        return true;
    }
    return false;
}

// 解析 64 个十六进制字符的 SHA-256 摘要
bool ParseSha256Hex(Base::TextView hexText, uint8_t (&digest)[Base::SHA256_BYTES])
{
    if (hexText.length != Base::SHA256_BYTES * 2) {
        return false;
    }
    for (size_t index = 0; index < Base::SHA256_BYTES; ++index) {
        uint8_t high = 0;
        uint8_t low = 0;
        if (!ParseHexNibble(hexText.data[index * 2], high) ||
            !ParseHexNibble(hexText.data[index * 2 + 1], low)) {
            return false;
        }
        digest[index] = static_cast<uint8_t>((high << 4) | low);
    }
    return true;
}

// 重试 EINTR 的 open
int OpenNoFollow(const char* path, int flags)
{
    for (;;) {
        const int descriptor = open(path, flags);
        if (descriptor >= 0 || errno != EINTR) {
            return descriptor;
        }
    }
}

// 取得规范路径的父目录视图
Base::TextView ParentDirectoryView(Base::TextView normalizedPath)
{
    size_t lastSlash = 0;
    for (size_t index = 0; index < normalizedPath.length; ++index) {
        if (normalizedPath.data[index] == '/') {
            lastSlash = index;
        }
    }
    if (lastSlash == 0) {
        return Base::TextView::FromCString("/");
    }
    return normalizedPath.Slice(0, lastSlash);
}

// 构造 "<base><suffix>" 格式的路径文本
const char* BuildSuffixedPath(Base::Arena& arena, Base::TextView basePath, const char* suffix)
{
    Base::TextBuffer buffer(arena, 4096);
    if (!buffer.Append(basePath).IsOk() ||
        !buffer.Append(Base::TextView::FromCString(suffix)).IsOk()) {
        return nullptr;
    }
    const char* result = nullptr;
    if (!buffer.ToCString(result).IsOk()) {
        return nullptr;
    }
    return result;
}

// 读取参考程序的 ELF 信息
Base::Status ReadReferenceElf(Base::Arena& arena, const char* referenceProgram, System::ElfInfo& info)
{
    const int refDescriptor = OpenNoFollow(referenceProgram, O_RDONLY | O_CLOEXEC);
    if (refDescriptor < 0) {
        return Base::Status::Fail(Base::StatusCode::UNAVAILABLE, "failed to open reference program");
    }
    struct stat refStat;
    if (fstat(refDescriptor, &refStat) != 0 || !S_ISREG(refStat.st_mode) || refStat.st_size <= 0) {
        close(refDescriptor);
        return Base::Status::Fail(Base::StatusCode::UNAVAILABLE, "failed to stat reference program");
    }
    const System::ElfSource source = {refDescriptor, nullptr, static_cast<uint64_t>(refStat.st_size)};
    const Base::Status status = System::ReadElf(arena, source, info);
    close(refDescriptor);
    return status;
}

// 检查两个 ELF 信息是否架构兼容
bool IsElfCompatible(const System::ElfInfo& stagedElf, const System::ElfInfo& referenceElf)
{
    if (stagedElf.is64Bit != referenceElf.is64Bit ||
        stagedElf.isLittleEndian != referenceElf.isLittleEndian ||
        stagedElf.machine != referenceElf.machine) {
        return false;
    }
    if (stagedElf.floatAbi != nullptr && stagedElf.floatAbi[0] != '\0' &&
        referenceElf.floatAbi != nullptr && referenceElf.floatAbi[0] != '\0') {
        if (strcmp(stagedElf.floatAbi, referenceElf.floatAbi) != 0) {
            return false;
        }
    }
    return true;
}

// 同步父目录，确保 rename 持久化
void SyncDirectory(const char* directoryPath)
{
    const int dirDescriptor = OpenNoFollow(directoryPath, O_RDONLY | O_DIRECTORY | O_CLOEXEC);
    if (dirDescriptor >= 0) {
        (void)fsync(dirDescriptor);
        close(dirDescriptor);
    }
}

}  // namespace

namespace Tools::ProgramDeploy {

Base::Status DeployProgram(ToolContext& context, const Json::JsonValue& arguments, const char* serviceDirectory, const char* referenceProgram, Json::JsonWriter& result)
{
    ToolArguments reader(context.arena, arguments);
    Base::Status status = reader.AllowOnly(ALLOWED_ARGUMENTS, ALLOWED_ARGUMENT_COUNT);
    if (!status.IsOk()) {
        return status;
    }

    Base::TextView stagedPath = {nullptr, 0};
    status = reader.ReadText("stagedPath", 4095, stagedPath);
    if (!status.IsOk()) {
        return status;
    }
    if (stagedPath.length == 0) {
        return Base::Status::Fail(Base::StatusCode::INVALID_ARGUMENT, "stagedPath: required");
    }

    Base::TextView sha256Text = {nullptr, 0};
    status = reader.ReadText("sha256", 64, sha256Text);
    if (!status.IsOk()) {
        return status;
    }
    if (sha256Text.length == 0) {
        return Base::Status::Fail(Base::StatusCode::INVALID_ARGUMENT, "sha256: required");
    }

    uint8_t expectedDigest[Base::SHA256_BYTES];
    if (!ParseSha256Hex(sha256Text, expectedDigest)) {
        return Base::Status::Fail(Base::StatusCode::INVALID_ARGUMENT, "sha256: must be 64 hex characters");
    }

    Base::TextView targetPath = {nullptr, 0};
    status = reader.ReadText("targetPath", 4095, targetPath);
    if (!status.IsOk()) {
        return status;
    }
    if (targetPath.length == 0) {
        return Base::Status::Fail(Base::StatusCode::INVALID_ARGUMENT, "targetPath: required");
    }

    Base::TextView serviceName = {nullptr, 0};
    status = reader.ReadText("service", 64, serviceName);
    if (!status.IsOk()) {
        return status;
    }

    if (!Policy::IsNormalizedPath(stagedPath) || !Policy::IsNormalizedPath(targetPath)) {
        return Base::Status::Fail(Base::StatusCode::INVALID_ARGUMENT, "paths must be normalized absolute paths");
    }
    if (stagedPath.Equals(targetPath)) {
        return Base::Status::Fail(Base::StatusCode::INVALID_ARGUMENT, "stagedPath and targetPath must differ");
    }

    Policy::ToolGuard* guard = nullptr;
    status = RequireGuard(context, guard);
    if (!status.IsOk()) {
        return status;
    }
    const Policy::ToolGrants& grants = guard->Grants();

    if (Policy::IsImmutablePath(targetPath)) {
        return Base::Status::Fail(Base::StatusCode::PERMISSION_DENIED, "this path is protected and cannot be changed by any tool");
    }
    if (!Policy::IsUnderGrantedPath(grants.writePaths, targetPath)) {
        return Base::Status::Fail(Base::StatusCode::PERMISSION_DENIED, "the target is not in a directory allowed by write_path");
    }

    Base::Arena localArena(LOCAL_ARENA_CHUNK_BYTES, LOCAL_ARENA_MAX_BYTES);
    const Base::TextView targetParentView = ParentDirectoryView(targetPath);
    const char* targetParentCString = CopyCString(localArena, targetParentView);
    const char* targetCString = CopyCString(localArena, targetPath);
    const char* stagedCString = CopyCString(localArena, stagedPath);
    if (targetParentCString == nullptr || targetCString == nullptr || stagedCString == nullptr) {
        return Base::Status::Fail(Base::StatusCode::UNAVAILABLE, "out of memory");
    }

    char resolvedParent[PATH_MAX];
    if (realpath(targetParentCString, resolvedParent) == nullptr ||
        !Base::TextView::FromCString(resolvedParent).Equals(targetParentView)) {
        return Base::Status::Fail(Base::StatusCode::PERMISSION_DENIED, "symbolic links are not allowed");
    }

    const bool stagedInTmp = stagedPath.StartsWith(Base::TextView::FromCString("/tmp/"));
    if ((!stagedInTmp && !Policy::IsUnderGrantedPath(grants.writePaths, stagedPath)) ||
        Policy::IsImmutablePath(stagedPath)) {
        return Base::Status::Fail(Base::StatusCode::PERMISSION_DENIED, "stagedPath is not in an allowed directory");
    }

    const int stagedDescriptor = OpenNoFollow(stagedCString, O_RDONLY | O_NOFOLLOW | O_CLOEXEC | O_NONBLOCK);
    if (stagedDescriptor < 0) {
        return Base::Status::Fail(Base::StatusCode::INVALID_ARGUMENT, "failed to open stagedPath");
    }

    struct stat stagedStat;
    if (fstat(stagedDescriptor, &stagedStat) != 0 || !S_ISREG(stagedStat.st_mode) ||
        stagedStat.st_size < 1 || static_cast<uint64_t>(stagedStat.st_size) > MAX_PROGRAM_BYTES) {
        close(stagedDescriptor);
        return Base::Status::Fail(Base::StatusCode::INVALID_ARGUMENT, "stagedPath must be a regular file between 1 and 268435456 bytes");
    }

    uint8_t actualDigest[Base::SHA256_BYTES];
    uint64_t stagedSize = 0;
    status = System::HashDescriptor(stagedDescriptor, actualDigest, stagedSize);
    if (!status.IsOk()) {
        close(stagedDescriptor);
        return status;
    }
    if (!Base::ConstantTimeEquals(actualDigest, expectedDigest, Base::SHA256_BYTES)) {
        close(stagedDescriptor);
        return Base::Status::Fail(Base::StatusCode::INVALID_ARGUMENT, "sha256 does not match");
    }

    System::ElfInfo stagedElf;
    const System::ElfSource stagedSource = {stagedDescriptor, nullptr, stagedSize};
    status = System::ReadElf(localArena, stagedSource, stagedElf);
    if (!status.IsOk()) {
        close(stagedDescriptor);
        return Base::Status::Fail(Base::StatusCode::INVALID_ARGUMENT, "not an ELF program");
    }

    System::ElfInfo referenceElf;
    status = ReadReferenceElf(localArena, referenceProgram, referenceElf);
    if (!status.IsOk()) {
        close(stagedDescriptor);
        return status;
    }
    if (!IsElfCompatible(stagedElf, referenceElf)) {
        close(stagedDescriptor);
        return Base::Status::Fail(Base::StatusCode::INVALID_ARGUMENT, "the program is built for another architecture");
    }

    if (stagedElf.interpreter.length > 0) {
        const char* interpreterCString = CopyCString(localArena, stagedElf.interpreter);
        if (interpreterCString == nullptr || access(interpreterCString, F_OK) != 0) {
            close(stagedDescriptor);
            return Base::Status::Fail(Base::StatusCode::INVALID_ARGUMENT, "the program needs a dynamic linker that is not installed");
        }
    }

    struct stat targetStat;
    bool hasExistingTarget = false;
    if (lstat(targetCString, &targetStat) == 0) {
        if (!S_ISREG(targetStat.st_mode)) {
            close(stagedDescriptor);
            return Base::Status::Fail(Base::StatusCode::INVALID_ARGUMENT, "targetPath is not a regular file");
        }
        hasExistingTarget = true;
    } else if (errno != ENOENT) {
        close(stagedDescriptor);
        return Base::Status::Fail(Base::StatusCode::UNAVAILABLE, "failed to inspect targetPath");
    }

    if (serviceName.length > 0) {
        if (!Platform::IsValidServiceName(serviceName)) {
            close(stagedDescriptor);
            return Base::Status::Fail(Base::StatusCode::INVALID_ARGUMENT, "service: invalid service name");
        }
        if (Platform::IsForbiddenService(serviceName)) {
            close(stagedDescriptor);
            return Base::Status::Fail(Base::StatusCode::PERMISSION_DENIED, "service is forbidden");
        }
        if (Platform::IsSensitiveService(serviceName) && !Policy::HasGrant(grants.services, serviceName)) {
            close(stagedDescriptor);
            return Base::Status::Fail(Base::StatusCode::PERMISSION_DENIED, "service requires allow_service");
        }
    }

    uint64_t freeBytes = 0;
    status = System::ReadFreeSpace(targetParentCString, freeBytes);
    if (!status.IsOk()) {
        close(stagedDescriptor);
        return status;
    }
    const uint64_t existingSize = hasExistingTarget ? static_cast<uint64_t>(targetStat.st_size) : 0;
    if (existingSize > UINT64_MAX - stagedSize - MIN_EXTRA_FREE_BYTES ||
        freeBytes < stagedSize + existingSize + MIN_EXTRA_FREE_BYTES) {
        close(stagedDescriptor);
        return Base::Status::Fail(Base::StatusCode::UNAVAILABLE, "not enough space");
    }

    Base::TextBuffer shaHexBuffer(localArena, Base::SHA256_BYTES * 2);
    if (!Base::AppendHex(shaHexBuffer, actualDigest, Base::SHA256_BYTES).IsOk()) {
        close(stagedDescriptor);
        return Base::Status::Fail(Base::StatusCode::UNAVAILABLE, "out of memory");
    }
    const Base::TextView shaHexView = shaHexBuffer.View();

    Base::TextBuffer auditBuffer(localArena, 4600);
    if (!auditBuffer.Append(Base::TextView::FromCString("deploy ")).IsOk() ||
        !auditBuffer.Append(targetPath).IsOk() ||
        !auditBuffer.Append(Base::TextView::FromCString(" sha256=")).IsOk() ||
        !auditBuffer.Append(shaHexView.Slice(0, 16)).IsOk()) {
        close(stagedDescriptor);
        return Base::Status::Fail(Base::StatusCode::UNAVAILABLE, "out of memory");
    }
    RecordChange(context, TOOL_NAME, auditBuffer.View());

    const char* backupPathCString = nullptr;
    if (hasExistingTarget) {
        const time_t now = time(nullptr);
        struct tm utcTime;
        if (gmtime_r(&now, &utcTime) == nullptr) {
            close(stagedDescriptor);
            return Base::Status::Fail(Base::StatusCode::INTERNAL, "failed to format backup timestamp");
        }
        char timeSuffix[32];
        const int written = snprintf(
            timeSuffix, sizeof(timeSuffix), ".bak-%04d%02d%02d%02d%02d%02d",
            utcTime.tm_year + 1900, utcTime.tm_mon + 1, utcTime.tm_mday,
            utcTime.tm_hour, utcTime.tm_min, utcTime.tm_sec);
        if (written < 0 || static_cast<size_t>(written) >= sizeof(timeSuffix)) {
            close(stagedDescriptor);
            return Base::Status::Fail(Base::StatusCode::INTERNAL, "failed to format backup timestamp");
        }
        backupPathCString = BuildSuffixedPath(localArena, targetPath, timeSuffix);
        if (backupPathCString == nullptr) {
            close(stagedDescriptor);
            return Base::Status::Fail(Base::StatusCode::UNAVAILABLE, "out of memory");
        }
        const int existingDescriptor = OpenNoFollow(targetCString, O_RDONLY | O_NOFOLLOW | O_CLOEXEC);
        if (existingDescriptor < 0) {
            close(stagedDescriptor);
            return Base::Status::Fail(Base::StatusCode::UNAVAILABLE, "failed to open existing target");
        }
        const System::FileAttributes oldAttributes = {
            targetStat.st_mode & 07777,
            targetStat.st_uid,
            targetStat.st_gid
        };
        uint64_t backupCopiedBytes = 0;
        status = System::CopyToNewFile(existingDescriptor, backupPathCString, oldAttributes, existingSize, backupCopiedBytes);
        close(existingDescriptor);
        if (!status.IsOk()) {
            close(stagedDescriptor);
            return Base::Status::Fail(Base::StatusCode::UNAVAILABLE, "failed to create backup");
        }
    }

    char newSuffix[32];
    const int pidWritten = snprintf(newSuffix, sizeof(newSuffix), ".new-%ld", static_cast<long>(getpid()));
    if (pidWritten < 0 || static_cast<size_t>(pidWritten) >= sizeof(newSuffix)) {
        close(stagedDescriptor);
        return Base::Status::Fail(Base::StatusCode::INTERNAL, "failed to format temporary path");
    }
    const char* newPathCString = BuildSuffixedPath(localArena, targetPath, newSuffix);
    if (newPathCString == nullptr) {
        close(stagedDescriptor);
        return Base::Status::Fail(Base::StatusCode::UNAVAILABLE, "out of memory");
    }

    const uid_t effectiveUid = geteuid();
    const System::FileAttributes newAttributes = hasExistingTarget
        ? System::FileAttributes{targetStat.st_mode & 07777, targetStat.st_uid, targetStat.st_gid}
        : System::FileAttributes{0755, effectiveUid == 0 ? 0 : effectiveUid, effectiveUid == 0 ? 0 : getegid()};

    uint64_t copiedBytes = 0;
    status = System::CopyToNewFile(stagedDescriptor, newPathCString, newAttributes, MAX_PROGRAM_BYTES, copiedBytes);
    close(stagedDescriptor);
    if (!status.IsOk()) {
        (void)unlink(newPathCString);
        return status;
    }

    const int newDescriptor = OpenNoFollow(newPathCString, O_RDONLY | O_NOFOLLOW | O_CLOEXEC);
    if (newDescriptor < 0) {
        (void)unlink(newPathCString);
        return Base::Status::Fail(Base::StatusCode::UNAVAILABLE, "failed to verify staged copy");
    }
    uint8_t newDigest[Base::SHA256_BYTES];
    uint64_t newSize = 0;
    status = System::HashDescriptor(newDescriptor, newDigest, newSize);
    close(newDescriptor);
    if (!status.IsOk() || newSize != stagedSize ||
        !Base::ConstantTimeEquals(newDigest, expectedDigest, Base::SHA256_BYTES)) {
        (void)unlink(newPathCString);
        return Base::Status::Fail(Base::StatusCode::INTERNAL, "copied file verification failed");
    }

    if (rename(newPathCString, targetCString) != 0) {
        (void)unlink(newPathCString);
        return Base::Status::Fail(Base::StatusCode::UNAVAILABLE, "failed to replace target");
    }
    SyncDirectory(targetParentCString);

    int serviceExitCode = -1;
    const char* serviceOutcome = nullptr;
    if (serviceName.length > 0) {
        Base::TextBuffer serviceOutput(localArena, SERVICE_OUTPUT_LIMIT);
        int64_t serviceDeadlineMs = context.deadlineMs - SERVICE_DEADLINE_MARGIN_MS;
        if (serviceDeadlineMs < 0) {
            serviceDeadlineMs = 0;
        }
        const Base::Status serviceStatus = Platform::RunServiceAction(
            serviceDirectory, serviceName, Platform::ServiceAction::RESTART,
            serviceDeadlineMs, serviceOutput, serviceExitCode);
        if (serviceStatus.IsOk() && serviceExitCode == 0) {
            serviceOutcome = "completed";
        } else if (serviceStatus.code == Base::StatusCode::TIMED_OUT) {
            serviceOutcome = "unknown";
        } else {
            serviceOutcome = "failed";
        }
    }

    result.BeginObject();
    result.Key("targetPath");
    result.Text(targetPath);
    result.Key("sizeBytes");
    result.Uint64(stagedSize);
    result.Key("sha256");
    result.Text(shaHexView);
    if (backupPathCString != nullptr) {
        result.Key("backupPath");
        result.Text(Base::TextView::FromCString(backupPathCString));
    }
    if (serviceOutcome != nullptr) {
        result.Key("service");
        result.BeginObject();
        result.Key("name");
        result.Text(serviceName);
        result.Key("exitCode");
        result.Int64(serviceExitCode);
        result.Key("outcome");
        result.Text(Base::TextView::FromCString(serviceOutcome));
        result.EndObject();
    }
    if (backupPathCString != nullptr) {
        result.Key("rollbackHint");
        result.Text(Base::TextView::FromCString("To restore the previous version, deploy backupPath to targetPath."));
    }
    WriteDataNotice(result);
    result.EndObject();
    return Base::Status::Ok();
}

static Base::Status Handle(ToolContext& context, const Json::JsonValue& arguments, Json::JsonWriter& result)
{
    return DeployProgram(context, arguments, "/etc/init.d", "/proc/self/exe", result);
}

extern const ToolSpec SPEC;
const ToolSpec SPEC = {
    TOOL_NAME,
    TOOL_TITLE,
    TOOL_DESCRIPTION,
    TOOL_SCHEMA,
    RiskLevel::NEEDS_GRANT,
    nullptr,
    Handle
};

}  // namespace Tools::ProgramDeploy
