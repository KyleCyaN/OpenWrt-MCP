// 安全写入的单元测试：替换文件、权限与属主、符号链接目标、复制新文件、摘要与可用空间。
// SPDX-License-Identifier: GPL-3.0-only

#include "Support/TestFramework.h"

#include "Base/Sha256.h"
#include "Base/Status.h"
#include "Base/TextView.h"
#include "System/SafeWriter.h"

#include <dirent.h>
#include <fcntl.h>
#include <stddef.h>
#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/stat.h>
#include <sys/types.h>
#include <unistd.h>

using Base::Status;
using Base::StatusCode;
using Base::TextView;
using System::CopyToNewFile;
using System::FileAttributes;
using System::HashDescriptor;
using System::ReadFreeSpace;
using System::ReplaceFile;

namespace {
// 临时目录模板，名字以 openwrt-mcp- 开头
const char* const TEMP_DIRECTORY_TEMPLATE = "/tmp/openwrt-mcp-writer-XXXXXX";

// 复制测试中源文件的临时路径模板
const char* const SOURCE_FILE_TEMPLATE = "/tmp/openwrt-mcp-source-XXXXXX";

// 临时文件名的前缀
const char* const TEMP_NAME_PREFIX = ".openwrt-mcp-";

// 复制用的源文件字节数、上限与读取分块大小
const size_t COPY_BYTES = 200000;
const uint64_t COPY_LIMIT = 400000;
const uint64_t SMALL_LIMIT = 100;
const size_t IO_CHUNK_BYTES = 65536;

// 摘要测试的内容与期望的十六进制摘要
const char* const HASH_CONTENT = "abc";
const char* const HASH_TEXT = "ba7816bf8f01cfea414140de5dae2223b00361a396177a9cb410ff61f20015ad";

// 新建文件的权限：测试保留 0640
const mode_t TEST_FILE_MODE = 0640;

// 摘要文本缓冲长度：每个摘要字节两个十六进制字符，再加结尾的 0
const size_t DIGEST_TEXT_BYTES = Base::SHA256_BYTES * 2 + 1;

// 用 mkdtemp 建立临时目录，路径写入 path
bool MakeTempDirectory(char (&path)[64])
{
    const size_t templateLength = strlen(TEMP_DIRECTORY_TEMPLATE);
    if (templateLength + 1 > sizeof(path)) {
        return false;
    }
    memcpy(path, TEMP_DIRECTORY_TEMPLATE, templateLength + 1);
    return mkdtemp(path) != nullptr;
}

// 拼接出目录里的文件路径，返回 false 表示放不下
bool MakePath(char (&path)[128], const char* directory, const char* name)
{
    const int written = snprintf(path, sizeof(path), "%s/%s", directory, name);
    return written >= 0 && static_cast<size_t>(written) < sizeof(path);
}

// 删除目录里的全部普通文件后删除目录本身
void RemoveDirectoryTree(const char* directory)
{
    DIR* directoryStream = opendir(directory);
    if (directoryStream != nullptr) {
        for (;;) {
            const struct dirent* entry = readdir(directoryStream);
            if (entry == nullptr) {
                break;
            }
            if (strcmp(entry->d_name, ".") == 0 || strcmp(entry->d_name, "..") == 0) {
                continue;
            }
            char entryPath[128];
            if (MakePath(entryPath, directory, entry->d_name)) {
                unlink(entryPath);
            }
        }
        closedir(directoryStream);
    }
    rmdir(directory);
}

// 统计目录里以临时文件名前缀开头的文件个数，失败返回 -1
int CountTempFiles(const char* directory)
{
    DIR* directoryStream = opendir(directory);
    if (directoryStream == nullptr) {
        return -1;
    }
    int count = 0;
    const size_t prefixLength = strlen(TEMP_NAME_PREFIX);
    for (;;) {
        const struct dirent* entry = readdir(directoryStream);
        if (entry == nullptr) {
            break;
        }
        if (strncmp(entry->d_name, TEMP_NAME_PREFIX, prefixLength) == 0) {
            ++count;
        }
    }
    closedir(directoryStream);
    return count;
}

// 把整段文本写进一个已经存在的路径，用于准备测试数据
bool WriteTextFile(const char* path, const char* content)
{
    const int fileDescriptor = open(path, O_CREAT | O_WRONLY | O_TRUNC | O_CLOEXEC, 0600);
    if (fileDescriptor < 0) {
        return false;
    }
    const size_t length = strlen(content);
    size_t written = 0;
    while (written < length) {
        const ssize_t result = write(fileDescriptor, content + written, length - written);
        if (result <= 0) {
            break;
        }
        written += static_cast<size_t>(result);
    }
    close(fileDescriptor);
    return written == length;
}

// 读取一个文件的前若干个字节并补 0，读不到时返回空文本
void ReadSmallText(const char* path, char (&buffer)[32])
{
    buffer[0] = '\0';
    const int fileDescriptor = open(path, O_RDONLY | O_CLOEXEC);
    if (fileDescriptor < 0) {
        return;
    }
    const ssize_t received = read(fileDescriptor, buffer, sizeof(buffer) - 1);
    close(fileDescriptor);
    if (received <= 0) {
        buffer[0] = '\0';
        return;
    }
    buffer[static_cast<size_t>(received)] = '\0';
}

// 生成一个指定大小的源文件，返回文件描述符，失败返回 -1
int MakeSourceFile(size_t totalBytes, uint8_t seed)
{
    char path[64];
    const size_t templateLength = strlen(SOURCE_FILE_TEMPLATE);
    if (templateLength + 1 > sizeof(path)) {
        return -1;
    }
    memcpy(path, SOURCE_FILE_TEMPLATE, templateLength + 1);
    const int fileDescriptor = mkstemp(path);
    if (fileDescriptor < 0) {
        return -1;
    }
    // 文件已经建立，删掉名字后仅靠描述符访问
    unlink(path);

    uint8_t chunk[IO_CHUNK_BYTES];
    size_t offset = 0;
    while (offset < totalBytes) {
        size_t chunkBytes = totalBytes - offset;
        if (chunkBytes > sizeof(chunk)) {
            chunkBytes = sizeof(chunk);
        }
        for (size_t index = 0; index < chunkBytes; ++index) {
            const uint8_t byteValue = static_cast<uint8_t>((seed + offset + index) & 0xff);
            chunk[index] = byteValue;
        }
        size_t written = 0;
        while (written < chunkBytes) {
            const ssize_t result = write(fileDescriptor, chunk + written, chunkBytes - written);
            if (result <= 0) {
                close(fileDescriptor);
                return -1;
            }
            written += static_cast<size_t>(result);
        }
        offset += chunkBytes;
    }
    return fileDescriptor;
}

// 默认的属主和权限：当前用户、0640
FileAttributes DefaultAttributes()
{
    FileAttributes attributes;
    attributes.mode = TEST_FILE_MODE;
    attributes.userId = geteuid();
    attributes.groupId = getegid();
    return attributes;
}

// 把摘要转成小写十六进制文本，写入 output
void FormatDigest(const uint8_t (&digest)[Base::SHA256_BYTES], char (&output)[DIGEST_TEXT_BYTES])
{
    const char* const hexDigits = "0123456789abcdef";
    for (size_t index = 0; index < Base::SHA256_BYTES; ++index) {
        const uint8_t digestByte = digest[index];
        output[index * 2] = hexDigits[digestByte >> 4];
        output[index * 2 + 1] = hexDigits[digestByte & 0x0f];
    }
    output[DIGEST_TEXT_BYTES - 1] = '\0';
}
}

TEST_CASE(SafeWriterReplaceNewFile)
{
    char directory[64];
    if (!MakeTempDirectory(directory)) {
        CHECK(false);
        return;
    }
    char targetPath[128];
    CHECK(MakePath(targetPath, directory, "target"));

    const Status replaceStatus = ReplaceFile(targetPath, TextView::FromCString("hello"), DefaultAttributes());
    CHECK(replaceStatus.IsOk());

    struct stat fileStatus;
    CHECK(stat(targetPath, &fileStatus) == 0);
    CHECK_UINT(static_cast<uint64_t>(TEST_FILE_MODE), static_cast<uint64_t>(fileStatus.st_mode & 07777));
    CHECK_INT(5, static_cast<int64_t>(fileStatus.st_size));
    CHECK_INT(0, CountTempFiles(directory));

    // 覆盖写后内容更新
    const Status secondStatus = ReplaceFile(targetPath, TextView::FromCString("new content"), DefaultAttributes());
    CHECK(secondStatus.IsOk());
    CHECK(stat(targetPath, &fileStatus) == 0);
    CHECK_INT(11, static_cast<int64_t>(fileStatus.st_size));
    CHECK_INT(0, CountTempFiles(directory));

    RemoveDirectoryTree(directory);
}

TEST_CASE(SafeWriterRejectsSymlinkTarget)
{
    char directory[64];
    if (!MakeTempDirectory(directory)) {
        CHECK(false);
        return;
    }
    char realPath[128];
    char linkPath[128];
    CHECK(MakePath(realPath, directory, "real"));
    CHECK(MakePath(linkPath, directory, "link"));
    CHECK(WriteTextFile(realPath, "original"));

    // 符号链接指向真实文件，路径本身是符号链接
    CHECK(symlink("real", linkPath) == 0);
    const Status linkStatus = ReplaceFile(linkPath, TextView::FromCString("replaced"), DefaultAttributes());
    CHECK(linkStatus.code == StatusCode::INVALID_ARGUMENT);
    CHECK_TEXT("target is not a regular file", linkStatus.message);

    // 链接指向的真实文件没有被改动
    char text[32];
    ReadSmallText(realPath, text);
    CHECK_TEXT("original", text);
    RemoveDirectoryTree(directory);
}

TEST_CASE(SafeWriterMissingDirectory)
{
    char directory[64];
    if (!MakeTempDirectory(directory)) {
        CHECK(false);
        return;
    }
    char missingPath[128];
    CHECK(MakePath(missingPath, directory, "missing/target"));
    const Status replaceStatus = ReplaceFile(missingPath, TextView::FromCString("x"), DefaultAttributes());
    CHECK(!replaceStatus.IsOk());
    // 失败后目录里没有临时文件残留
    CHECK_INT(0, CountTempFiles(directory));
    RemoveDirectoryTree(directory);
}

TEST_CASE(SafeWriterCopyToNewFile)
{
    char directory[64];
    if (!MakeTempDirectory(directory)) {
        CHECK(false);
        return;
    }
    const int sourceDescriptor = MakeSourceFile(COPY_BYTES, 7);
    if (sourceDescriptor < 0) {
        CHECK(false);
        RemoveDirectoryTree(directory);
        return;
    }
    char targetPath[128];
    CHECK(MakePath(targetPath, directory, "copy.bin"));

    uint64_t copiedBytes = 0;
    const Status copyStatus = CopyToNewFile(sourceDescriptor, targetPath, DefaultAttributes(), COPY_LIMIT, copiedBytes);
    CHECK(copyStatus.IsOk());
    CHECK_UINT(static_cast<uint64_t>(COPY_BYTES), copiedBytes);
    struct stat fileStatus;
    CHECK(stat(targetPath, &fileStatus) == 0);
    CHECK_INT(static_cast<int64_t>(COPY_BYTES), static_cast<int64_t>(fileStatus.st_size));
    CHECK_UINT(static_cast<uint64_t>(TEST_FILE_MODE), static_cast<uint64_t>(fileStatus.st_mode & 07777));

    // 目标已经存在时失败且内容不变
    uint64_t secondCopied = 0;
    const Status existsStatus = CopyToNewFile(sourceDescriptor, targetPath, DefaultAttributes(), COPY_LIMIT, secondCopied);
    CHECK(existsStatus.code == StatusCode::INVALID_ARGUMENT);
    CHECK_TEXT("target already exists", existsStatus.message);
    CHECK(stat(targetPath, &fileStatus) == 0);
    CHECK_INT(static_cast<int64_t>(COPY_BYTES), static_cast<int64_t>(fileStatus.st_size));

    // 超过上限时失败并删除未写完的文件
    char smallPath[128];
    CHECK(MakePath(smallPath, directory, "small.bin"));
    uint64_t smallCopied = 0;
    const Status largeStatus = CopyToNewFile(sourceDescriptor, smallPath, DefaultAttributes(), SMALL_LIMIT, smallCopied);
    CHECK(largeStatus.code == StatusCode::TOO_LARGE);
    CHECK_TEXT("file is too large", largeStatus.message);
    CHECK(access(smallPath, F_OK) != 0);

    // 空路径直接拒绝，不创建任何文件
    uint64_t emptyCopied = 0;
    const Status emptyStatus = CopyToNewFile(sourceDescriptor, "", DefaultAttributes(), COPY_LIMIT, emptyCopied);
    CHECK(emptyStatus.code == StatusCode::INVALID_ARGUMENT);

    close(sourceDescriptor);
    RemoveDirectoryTree(directory);
}

TEST_CASE(SafeWriterHashDescriptor)
{
    char directory[64];
    if (!MakeTempDirectory(directory)) {
        CHECK(false);
        return;
    }
    char targetPath[128];
    CHECK(MakePath(targetPath, directory, "hash.txt"));
    CHECK(WriteTextFile(targetPath, HASH_CONTENT));

    const int fileDescriptor = open(targetPath, O_RDONLY | O_CLOEXEC);
    CHECK(fileDescriptor >= 0);
    if (fileDescriptor >= 0) {
        // 先读一个字节，确认 HashDescriptor 不改变文件位置
        char first = '\0';
        CHECK(read(fileDescriptor, &first, 1) == 1);

        uint8_t digest[Base::SHA256_BYTES];
        uint64_t totalBytes = 0;
        const Status hashStatus = HashDescriptor(fileDescriptor, digest, totalBytes);
        CHECK(hashStatus.IsOk());
        CHECK_UINT(3, totalBytes);

        char digestText[DIGEST_TEXT_BYTES];
        FormatDigest(digest, digestText);
        CHECK_TEXT(HASH_TEXT, digestText);

        const off_t position = lseek(fileDescriptor, 0, SEEK_CUR);
        CHECK_INT(1, static_cast<int64_t>(position));
        close(fileDescriptor);
    }
    RemoveDirectoryTree(directory);
}

TEST_CASE(SafeWriterFreeSpace)
{
    uint64_t freeBytes = 0;
    const Status spaceStatus = ReadFreeSpace("/tmp", freeBytes);
    CHECK(spaceStatus.IsOk());
    CHECK(freeBytes > 0);
}
