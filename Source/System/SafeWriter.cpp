// 安全写入实现：临时文件加改名替换、按块复制到新文件、从头计算摘要与读取可用空间。
// SPDX-License-Identifier: GPL-3.0-only

#include "System/SafeWriter.h"

#include "Base/Arena.h"
#include "Base/Random.h"
#include "Base/Sha256.h"
#include "Base/TextView.h"

#include <errno.h>
#include <fcntl.h>
#include <stddef.h>
#include <stdio.h>
#include <string.h>
#include <sys/stat.h>
#include <sys/statvfs.h>
#include <sys/types.h>
#include <unistd.h>

namespace System {

namespace {

// 失败的英文说明
const char* const INVALID_PATH_MESSAGE = "path must be an absolute file path";
const char* const NOT_REGULAR_FILE_MESSAGE = "target is not a regular file";
const char* const NOT_ENOUGH_SPACE_MESSAGE = "not enough space";
const char* const CANNOT_WRITE_FILE_MESSAGE = "cannot write the file";
const char* const TARGET_ALREADY_EXISTS_MESSAGE = "target already exists";
const char* const FILE_TOO_LARGE_MESSAGE = "file is too large";
const char* const CANNOT_READ_FILE_MESSAGE = "cannot read the file";
const char* const CANNOT_READ_SPACE_MESSAGE = "cannot read free space";
const char* const SPACE_OVERFLOW_MESSAGE = "free space is too large";
const char* const OUT_OF_MEMORY_MESSAGE = "out of request memory";

// 临时文件名的前缀、随机字节数与完整长度：前缀 13 字节、16 个十六进制字符、结尾 0
const char* const TEMP_NAME_PREFIX = ".openwrt-mcp-";
const size_t TEMP_RANDOM_BYTES = 8;
const size_t TEMP_NAME_BYTES = 30;

// 复制与摘要时每次读取的字节数
const size_t IO_CHUNK_BYTES = 65536;

// 读取缓冲用的局部内存池参数：只要一块，够放下一个分块以及块头
const size_t BUFFER_ARENA_CHUNK_BYTES = IO_CHUNK_BYTES;
const size_t BUFFER_ARENA_MAX_BYTES = IO_CHUNK_BYTES + 64;

// 小写十六进制字符表
const char HEX_DIGITS[] = "0123456789abcdef";

// 检查路径以 '/' 开头且最后一段不是空、"." 或 ".."，同时给出目录部分的长度
bool SplitAbsolutePath(const char* path, size_t& directoryLength)
{
    if (path == nullptr || path[0] != '/') {
        return false;
    }
    const size_t pathLength = strlen(path);
    const char* separator = path + pathLength;
    while (separator > path && separator[-1] != '/') {
        --separator;
    }
    const size_t nameLength = static_cast<size_t>(path + pathLength - separator);
    if (nameLength == 0) {
        return false;
    }
    if (nameLength == 1 && separator[0] == '.') {
        return false;
    }
    if (nameLength == 2 && separator[0] == '.' && separator[1] == '.') {
        return false;
    }
    directoryLength = static_cast<size_t>(separator - path);
    if (directoryLength == 0) {
        // 根目录下的文件：目录部分取 "/"
        directoryLength = 1;
    }
    return true;
}

// 从绝对路径里取出目录部分，结果不含末尾的 '/'（根目录除外）
void CopyDirectoryPart(const char* path, size_t directoryLength, char* directory)
{
    memcpy(directory, path, directoryLength);
    directory[directoryLength] = '\0';
    size_t trimmedLength = directoryLength;
    while (trimmedLength > 1 && directory[trimmedLength - 1] == '/') {
        --trimmedLength;
    }
    directory[trimmedLength] = '\0';
}

// 用随机字节拼出临时文件名，末尾补 0
Base::Status MakeTempName(char (&tempName)[TEMP_NAME_BYTES])
{
    uint8_t randomBytes[TEMP_RANDOM_BYTES];
    const Base::Status randomStatus = Base::FillRandom(randomBytes, sizeof(randomBytes));
    if (!randomStatus.IsOk()) {
        return randomStatus;
    }
    const size_t prefixLength = strlen(TEMP_NAME_PREFIX);
    memcpy(tempName, TEMP_NAME_PREFIX, prefixLength);
    for (size_t index = 0; index < sizeof(randomBytes); ++index) {
        const uint8_t randomByte = randomBytes[index];
        tempName[prefixLength + index * 2] = HEX_DIGITS[randomByte >> 4];
        tempName[prefixLength + index * 2 + 1] = HEX_DIGITS[randomByte & 0x0f];
    }
    tempName[TEMP_NAME_BYTES - 1] = '\0';
    return Base::Status::Ok();
}

// 循环写入全部内容，处理 EINTR 和部分写入
bool WriteAll(int descriptor, const char* data, size_t length)
{
    size_t written = 0;
    while (written < length) {
        const ssize_t result = write(descriptor, data + written, length - written);
        if (result < 0) {
            if (errno == EINTR) {
                continue;
            }
            return false;
        }
        if (result == 0) {
            return false;
        }
        written += static_cast<size_t>(result);
    }
    return true;
}

// 把已经写入内容的描述符设置成指定的属主和权限并同步到磁盘；
// 保存失败时的 errno，成功返回 true
bool FinishAttributes(int descriptor, const FileAttributes& attributes)
{
    struct stat fileStatus;
    if (fstat(descriptor, &fileStatus) != 0) {
        return false;
    }
    // 只有属主不同才改属主，避免非特权用户调用 fchown 时失败
    if (fileStatus.st_uid != attributes.userId || fileStatus.st_gid != attributes.groupId) {
        if (fchown(descriptor, attributes.userId, attributes.groupId) != 0) {
            return false;
        }
    }
    if (fchmod(descriptor, static_cast<mode_t>(attributes.mode & 07777)) != 0) {
        return false;
    }
    if (fsync(descriptor) != 0) {
        return false;
    }
    return true;
}

// 写入失败时按 errno 生成结果，ENOSPC 与 ENOSPC 之外的错误分别说明
Base::Status WriteFailureStatus(int errorNumber)
{
    if (errorNumber == ENOSPC) {
        return Base::Status::Fail(Base::StatusCode::UNAVAILABLE, NOT_ENOUGH_SPACE_MESSAGE);
    }
    return Base::Status::Fail(Base::StatusCode::UNAVAILABLE, CANNOT_WRITE_FILE_MESSAGE);
}

// 用 pread 从指定偏移读一个分块，不改变文件位置，处理 EINTR；
// 读不到内容返回 0，出错返回 -1
ssize_t ReadChunk(int fileDescriptor, uint8_t* buffer, size_t bufferBytes, uint64_t offset)
{
    for (;;) {
        const ssize_t received = pread(fileDescriptor, buffer, bufferBytes, static_cast<off_t>(offset));
        if (received < 0) {
            if (errno == EINTR) {
                continue;
            }
            return -1;
        }
        return received;
    }
}

}

Base::Status ReplaceFile(const char* path, Base::TextView content, const FileAttributes& attributes)
{
    size_t directoryLength = 0;
    if (!SplitAbsolutePath(path, directoryLength)) {
        return Base::Status::Fail(Base::StatusCode::INVALID_ARGUMENT, INVALID_PATH_MESSAGE);
    }

    char directory[4096];
    if (directoryLength >= sizeof(directory)) {
        return Base::Status::Fail(Base::StatusCode::INVALID_ARGUMENT, INVALID_PATH_MESSAGE);
    }
    CopyDirectoryPart(path, directoryLength, directory);
    const char* fileName = path + directoryLength;
    // 目录部分末尾可能还带着 '/'，跳过它们取出文件名
    while (*fileName == '/') {
        ++fileName;
    }

    const int directoryDescriptor = open(directory, O_RDONLY | O_DIRECTORY | O_NOFOLLOW | O_CLOEXEC);
    if (directoryDescriptor < 0) {
        return Base::Status::Fail(Base::StatusCode::UNAVAILABLE, CANNOT_WRITE_FILE_MESSAGE);
    }

    // 目标已经存在时必须是普通文件，符号链接和目录都不接受
    struct stat targetStatus;
    if (fstatat(directoryDescriptor, fileName, &targetStatus, AT_SYMLINK_NOFOLLOW) == 0) {
        if (!S_ISREG(targetStatus.st_mode)) {
            close(directoryDescriptor);
            return Base::Status::Fail(Base::StatusCode::INVALID_ARGUMENT, NOT_REGULAR_FILE_MESSAGE);
        }
    } else if (errno != ENOENT) {
        close(directoryDescriptor);
        return Base::Status::Fail(Base::StatusCode::UNAVAILABLE, CANNOT_WRITE_FILE_MESSAGE);
    }

    char tempName[TEMP_NAME_BYTES];
    const Base::Status tempNameStatus = MakeTempName(tempName);
    if (!tempNameStatus.IsOk()) {
        close(directoryDescriptor);
        return Base::Status::Fail(Base::StatusCode::UNAVAILABLE, CANNOT_WRITE_FILE_MESSAGE);
    }

    const int tempDescriptor = openat(directoryDescriptor, tempName, O_CREAT | O_EXCL | O_WRONLY | O_NOFOLLOW | O_CLOEXEC, 0600);
    if (tempDescriptor < 0) {
        const int errorNumber = errno;
        close(directoryDescriptor);
        return WriteFailureStatus(errorNumber);
    }

    if (!WriteAll(tempDescriptor, content.data, content.length)) {
        const int errorNumber = errno;
        close(tempDescriptor);
        unlinkat(directoryDescriptor, tempName, 0);
        close(directoryDescriptor);
        return WriteFailureStatus(errorNumber);
    }
    if (!FinishAttributes(tempDescriptor, attributes)) {
        const int errorNumber = errno;
        close(tempDescriptor);
        unlinkat(directoryDescriptor, tempName, 0);
        close(directoryDescriptor);
        return WriteFailureStatus(errorNumber);
    }
    if (close(tempDescriptor) != 0) {
        const int errorNumber = errno;
        unlinkat(directoryDescriptor, tempName, 0);
        close(directoryDescriptor);
        return WriteFailureStatus(errorNumber);
    }
    if (renameat(directoryDescriptor, tempName, directoryDescriptor, fileName) != 0) {
        const int errorNumber = errno;
        unlinkat(directoryDescriptor, tempName, 0);
        close(directoryDescriptor);
        return WriteFailureStatus(errorNumber);
    }
    // 同步目录让改名落盘；失败时文件已经写好，这里忽略结果
    const int syncResult = fsync(directoryDescriptor);
    (void)syncResult;
    close(directoryDescriptor);
    return Base::Status::Ok();
}

Base::Status CopyToNewFile(int sourceDescriptor, const char* path, const FileAttributes& attributes, uint64_t maximumBytes, uint64_t& copiedBytes)
{
    copiedBytes = 0;
    if (path == nullptr || path[0] != '/' || path[1] == '\0' || sourceDescriptor < 0) {
        return Base::Status::Fail(Base::StatusCode::INVALID_ARGUMENT, INVALID_PATH_MESSAGE);
    }

    const int targetDescriptor = open(path, O_CREAT | O_EXCL | O_WRONLY | O_NOFOLLOW | O_CLOEXEC, 0600);
    if (targetDescriptor < 0) {
        if (errno == EEXIST) {
            return Base::Status::Fail(Base::StatusCode::INVALID_ARGUMENT, TARGET_ALREADY_EXISTS_MESSAGE);
        }
        return Base::Status::Fail(Base::StatusCode::UNAVAILABLE, CANNOT_WRITE_FILE_MESSAGE);
    }

    // 读缓冲放在局部内存池里，不使用栈空间
    Base::Arena bufferArena(BUFFER_ARENA_CHUNK_BYTES, BUFFER_ARENA_MAX_BYTES);
    uint8_t* buffer = static_cast<uint8_t*>(bufferArena.Allocate(IO_CHUNK_BYTES, 1));
    if (buffer == nullptr) {
        close(targetDescriptor);
        unlink(path);
        return Base::Status::Fail(Base::StatusCode::UNAVAILABLE, OUT_OF_MEMORY_MESSAGE);
    }

    uint64_t offset = 0;
    uint64_t totalBytes = 0;
    for (;;) {
        const ssize_t received = ReadChunk(sourceDescriptor, buffer, IO_CHUNK_BYTES, offset);
        if (received < 0) {
            close(targetDescriptor);
            unlink(path);
            return Base::Status::Fail(Base::StatusCode::UNAVAILABLE, CANNOT_READ_FILE_MESSAGE);
        }
        if (received == 0) {
            break;
        }
        const uint64_t chunkBytes = static_cast<uint64_t>(received);
        // 先检查长度上限，超出时不写入这一块
        if (chunkBytes > maximumBytes - offset) {
            close(targetDescriptor);
            unlink(path);
            return Base::Status::Fail(Base::StatusCode::TOO_LARGE, FILE_TOO_LARGE_MESSAGE);
        }
        if (!WriteAll(targetDescriptor, reinterpret_cast<const char*>(buffer), static_cast<size_t>(chunkBytes))) {
            const int errorNumber = errno;
            close(targetDescriptor);
            unlink(path);
            return WriteFailureStatus(errorNumber);
        }
        offset += chunkBytes;
    }
    totalBytes = offset;

    if (!FinishAttributes(targetDescriptor, attributes)) {
        const int errorNumber = errno;
        close(targetDescriptor);
        unlink(path);
        return WriteFailureStatus(errorNumber);
    }
    if (close(targetDescriptor) != 0) {
        const int errorNumber = errno;
        unlink(path);
        return WriteFailureStatus(errorNumber);
    }
    // 成功时报告一共复制的字节数，失败时保持 0
    copiedBytes = totalBytes;
    return Base::Status::Ok();
}

Base::Status HashDescriptor(int descriptor, uint8_t (&digest)[Base::SHA256_BYTES], uint64_t& totalBytes)
{
    totalBytes = 0;
    if (descriptor < 0) {
        return Base::Status::Fail(Base::StatusCode::INVALID_ARGUMENT, CANNOT_READ_FILE_MESSAGE);
    }

    // 读缓冲放在局部内存池里，不使用栈空间
    Base::Arena bufferArena(BUFFER_ARENA_CHUNK_BYTES, BUFFER_ARENA_MAX_BYTES);
    uint8_t* buffer = static_cast<uint8_t*>(bufferArena.Allocate(IO_CHUNK_BYTES, 1));
    if (buffer == nullptr) {
        return Base::Status::Fail(Base::StatusCode::UNAVAILABLE, OUT_OF_MEMORY_MESSAGE);
    }

    Base::Sha256 hasher;
    uint64_t offset = 0;
    for (;;) {
        const ssize_t received = ReadChunk(descriptor, buffer, IO_CHUNK_BYTES, offset);
        if (received < 0) {
            return Base::Status::Fail(Base::StatusCode::UNAVAILABLE, CANNOT_READ_FILE_MESSAGE);
        }
        if (received == 0) {
            break;
        }
        const size_t chunkBytes = static_cast<size_t>(received);
        hasher.Update(buffer, chunkBytes);
        offset += static_cast<uint64_t>(chunkBytes);
    }
    hasher.Finish(digest);
    totalBytes = offset;
    return Base::Status::Ok();
}

Base::Status ReadFreeSpace(const char* path, uint64_t& freeBytes)
{
    freeBytes = 0;
    if (path == nullptr || path[0] == '\0') {
        return Base::Status::Fail(Base::StatusCode::INVALID_ARGUMENT, INVALID_PATH_MESSAGE);
    }

    struct statvfs fileSystemStatus;
    if (statvfs(path, &fileSystemStatus) != 0) {
        return Base::Status::Fail(Base::StatusCode::UNAVAILABLE, CANNOT_READ_SPACE_MESSAGE);
    }
    const uint64_t availableBlocks = static_cast<uint64_t>(fileSystemStatus.f_bavail);
    const uint64_t blockBytes = static_cast<uint64_t>(fileSystemStatus.f_frsize);
    // 乘法前检查溢出
    if (blockBytes != 0 && availableBlocks > UINT64_MAX / blockBytes) {
        return Base::Status::Fail(Base::StatusCode::TOO_LARGE, SPACE_OVERFLOW_MESSAGE);
    }
    freeBytes = availableBlocks * blockBytes;
    return Base::Status::Ok();
}

}
