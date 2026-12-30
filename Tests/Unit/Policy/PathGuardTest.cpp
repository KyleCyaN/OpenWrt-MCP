// 路径检查的单元测试：受保护路径判断与安全打开文件、目录。
// SPDX-License-Identifier: GPL-3.0-only

#include "Support/TestFramework.h"

#include "Base/Arena.h"
#include "Base/Status.h"
#include "Base/TextView.h"
#include "Policy/PathGuard.h"
#include "System/Clock.h"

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

using Base::Arena;
using Base::Status;
using Base::StatusCode;
using Base::TextView;
using Policy::IsProtectedPath;
using Policy::OpenGuardedDirectory;
using Policy::OpenGuardedFile;

namespace {
// 测试用内存池的块大小与总量上限
const size_t ARENA_CHUNK_BYTES = 4096;
const size_t ARENA_MAX_BYTES = 1048576;

// 失败次数阈值与调用次数
const size_t REPEAT_COUNT = 50;

// 耗时上限
const int64_t TIME_LIMIT_MS = 1000;

// 临时目录里会被删除的文件与子目录（子项先删，目录后删）
const char* const TEMP_ENTRIES[] = {
    "a", "inner", "plain.txt", "x.key", "sub", "fifo", "link.key", "dir/link", "dir",
};
const size_t TEMP_ENTRY_COUNT = sizeof(TEMP_ENTRIES) / sizeof(TEMP_ENTRIES[0]);

// 统计 /proc/self/fd 里的条目数
size_t CountOpenDescriptors()
{
    DIR* directory = opendir("/proc/self/fd");
    if (directory == nullptr) {
        return 0;
    }
    size_t count = 0;
    struct dirent* entry = readdir(directory);
    while (entry != nullptr) {
        if (strcmp(entry->d_name, ".") != 0 && strcmp(entry->d_name, "..") != 0) {
            ++count;
        }
        entry = readdir(directory);
    }
    closedir(directory);
    return count;
}

// 测试用临时目录：在 /tmp 下创建，析构时删除
class TempDirectory {
public:
    TempDirectory() { path[0] = '\0'; }
    ~TempDirectory() { Remove(); }

    // 创建 /tmp 下的临时目录，失败返回 false
    bool Create()
    {
        char pattern[64];
        memset(pattern, 0, sizeof(pattern));
        snprintf(pattern, sizeof(pattern), "/tmp/openwrt-mcp-guard-XXXXXX");
        char* created = mkdtemp(pattern);
        if (created == nullptr) {
            return false;
        }
        memset(path, 0, sizeof(path));
        snprintf(path, sizeof(path), "%s", created);
        return true;
    }

    // 拼出目录下某个条目的路径
    void EntryPath(char* output, size_t outputBytes, const char* entryName) const
    {
        snprintf(output, outputBytes, "%s/%s", path, entryName);
    }

    // 写入一个文件，失败返回 false
    bool WriteFile(const char* entryName, const char* content)
    {
        char filePath[512];
        EntryPath(filePath, sizeof(filePath), entryName);
        int descriptor = open(filePath, O_WRONLY | O_CREAT | O_TRUNC, 0600);
        if (descriptor < 0) {
            return false;
        }
        size_t length = strlen(content);
        ssize_t written = write(descriptor, content, length);
        close(descriptor);
        return written >= 0 && static_cast<size_t>(written) == length;
    }

    // 建立子目录，失败返回 false
    bool MakeDirectory(const char* entryName)
    {
        char directoryPath[512];
        EntryPath(directoryPath, sizeof(directoryPath), entryName);
        return mkdir(directoryPath, 0700) == 0;
    }

    // 建立符号链接，失败返回 false
    bool MakeSymlink(const char* target, const char* entryName)
    {
        char linkPath[512];
        EntryPath(linkPath, sizeof(linkPath), entryName);
        return symlink(target, linkPath) == 0;
    }

    // 建立 FIFO，失败返回 false
    bool MakeFifo(const char* entryName)
    {
        char fifoPath[512];
        EntryPath(fifoPath, sizeof(fifoPath), entryName);
        return mkfifo(fifoPath, 0600) == 0;
    }

    // 删除临时目录里的测试文件与目录
    void Remove()
    {
        if (path[0] == '\0') {
            return;
        }
        for (size_t index = 0; index < TEMP_ENTRY_COUNT; ++index) {
            char entryPath[512];
            EntryPath(entryPath, sizeof(entryPath), TEMP_ENTRIES[index]);
            unlink(entryPath);
            rmdir(entryPath);
        }
        rmdir(path);
        path[0] = '\0';
    }

    const char* Path() const { return path; }

private:
    char path[256];
};

// 读出打开的文件内容
bool ReadDescriptor(int fileDescriptor, char* buffer, size_t bufferBytes)
{
    if (bufferBytes == 0) {
        return false;
    }
    ssize_t count = read(fileDescriptor, buffer, bufferBytes - 1);
    if (count < 0) {
        return false;
    }
    buffer[static_cast<size_t>(count)] = '\0';
    return true;
}
}

TEST_CASE(PathGuardProtectedPath)
{
    // 受保护的路径
    CHECK(IsProtectedPath(TextView::FromCString("/overlay/upper/etc/shadow")));
    CHECK(IsProtectedPath(TextView::FromCString("/rom/etc/shadow")));
    CHECK(IsProtectedPath(TextView::FromCString("/root/.ssh/config")));
    CHECK(IsProtectedPath(TextView::FromCString("/etc/dropbear")));
    CHECK(IsProtectedPath(TextView::FromCString("/etc/dropbear/authorized_keys")));
    CHECK(IsProtectedPath(TextView::FromCString("/etc/uhttpd.key")));
    CHECK(IsProtectedPath(TextView::FromCString("/a/id_rsa")));
    CHECK(IsProtectedPath(TextView::FromCString("/proc/1/environ")));
    CHECK(IsProtectedPath(TextView::FromCString("/proc/self/maps")));
    CHECK(IsProtectedPath(TextView::FromCString("/proc/kmsg")));
    CHECK(IsProtectedPath(TextView::FromCString("/proc/1")));

    // 其余路径的放行情况
    CHECK(!IsProtectedPath(TextView::FromCString("/etc/passwd")));
    CHECK(!IsProtectedPath(TextView::FromCString("/etc/config/network")));
    CHECK(!IsProtectedPath(TextView::FromCString("/etc/dropbear2/a")));
    CHECK(!IsProtectedPath(TextView::FromCString("/a/id_rsa.pub")));
    CHECK(!IsProtectedPath(TextView::FromCString("/proc/1/net/tcp")));
    CHECK(!IsProtectedPath(TextView::FromCString("/proc/cpuinfo")));
    CHECK(!IsProtectedPath(TextView::FromCString("/proc/sys/kernel/ostype")));
    CHECK(!IsProtectedPath(TextView::FromCString("/a/monkey")));

    // 空文本和其他不以 '/' 开头的路径都要保护
    CHECK(IsProtectedPath(TextView::FromCString("")));
}

TEST_CASE(PathGuardOpenRegularFile)
{
    TempDirectory directory;
    CHECK(directory.Create());
    CHECK(directory.WriteFile("plain.txt", "hello"));

    Arena arena(ARENA_CHUNK_BYTES, ARENA_MAX_BYTES);
    char entryPath[512];
    directory.EntryPath(entryPath, sizeof(entryPath), "plain.txt");

    int fileDescriptor = -1;
    TextView realPath;
    CHECK(OpenGuardedFile(arena, TextView::FromCString(entryPath), fileDescriptor, realPath).IsOk());
    CHECK(fileDescriptor >= 0);
    char buffer[64];
    memset(buffer, 0, sizeof(buffer));
    CHECK(ReadDescriptor(fileDescriptor, buffer, sizeof(buffer)));
    CHECK_TEXT("hello", buffer);
    if (fileDescriptor >= 0) {
        close(fileDescriptor);
    }

    // realPath 与 realpath 的结果一致
    char resolved[4097];
    memset(resolved, 0, sizeof(resolved));
    CHECK(realpath(entryPath, resolved) != nullptr);
    CHECK_UINT(strlen(resolved), realPath.length);
    if (realPath.length == strlen(resolved)) {
        CHECK(memcmp(realPath.data, resolved, realPath.length) == 0);
    }

    // 经过 a/../ 的路径得到规范后的 realPath
    CHECK(directory.MakeDirectory("a"));
    char messyPath[512];
    memset(messyPath, 0, sizeof(messyPath));
    snprintf(messyPath, sizeof(messyPath), "%s/a/../plain.txt", directory.Path());
    int messyDescriptor = -1;
    TextView messyRealPath;
    CHECK(OpenGuardedFile(arena, TextView::FromCString(messyPath), messyDescriptor, messyRealPath).IsOk());
    if (messyDescriptor >= 0) {
        close(messyDescriptor);
    }
    CHECK_UINT(strlen(resolved), messyRealPath.length);
    if (messyRealPath.length == strlen(resolved)) {
        CHECK(memcmp(messyRealPath.data, resolved, messyRealPath.length) == 0);
    }

    directory.Remove();
}

TEST_CASE(PathGuardRejectsSymlinksToProtectedFiles)
{
    TempDirectory directory;
    CHECK(directory.Create());
    CHECK(directory.WriteFile("x.key", "secret"));
    CHECK(directory.MakeSymlink("x.key", "link.key"));

    Arena arena(ARENA_CHUNK_BYTES, ARENA_MAX_BYTES);
    char linkPath[512];
    directory.EntryPath(linkPath, sizeof(linkPath), "link.key");
    int fileDescriptor = -1;
    TextView realPath;
    Status status = OpenGuardedFile(arena, TextView::FromCString(linkPath), fileDescriptor, realPath);
    CHECK(status.code == StatusCode::PERMISSION_DENIED);
    CHECK(fileDescriptor == -1);
    if (fileDescriptor >= 0) {
        close(fileDescriptor);
    }

    directory.Remove();
}

TEST_CASE(PathGuardDirectorySymlinkCannotEscape)
{
    TempDirectory directory;
    CHECK(directory.Create());
    CHECK(directory.MakeDirectory("inner"));
    CHECK(directory.WriteFile("x.key", "secret"));
    CHECK(directory.MakeSymlink("inner", "dir"));

    Arena arena(ARENA_CHUNK_BYTES, ARENA_MAX_BYTES);
    // 目录链接加 .. 不能绕过检查
    char escapePath[512];
    memset(escapePath, 0, sizeof(escapePath));
    snprintf(escapePath, sizeof(escapePath), "%s/dir/../x.key", directory.Path());
    int fileDescriptor = -1;
    TextView realPath;
    Status status = OpenGuardedFile(arena, TextView::FromCString(escapePath), fileDescriptor, realPath);
    CHECK(status.code == StatusCode::PERMISSION_DENIED);
    CHECK(fileDescriptor == -1);
    if (fileDescriptor >= 0) {
        close(fileDescriptor);
    }

    directory.Remove();
}

TEST_CASE(PathGuardRejectsBadPaths)
{
    TempDirectory directory;
    CHECK(directory.Create());
    Arena arena(ARENA_CHUNK_BYTES, ARENA_MAX_BYTES);

    int fileDescriptor = -1;
    TextView realPath;
    Status relativeStatus = OpenGuardedFile(arena, TextView::FromCString("plain.txt"), fileDescriptor, realPath);
    CHECK(relativeStatus.code == StatusCode::INVALID_ARGUMENT);
    CHECK_TEXT("path must be an absolute path", relativeStatus.message);

    Status emptyStatus = OpenGuardedFile(arena, TextView::FromCString(""), fileDescriptor, realPath);
    CHECK(emptyStatus.code == StatusCode::INVALID_ARGUMENT);

    // 含 0 字节的路径
    char zeroText[] = "/tmp/a";
    zeroText[5] = '\0';
    TextView zeroPath;
    zeroPath.data = zeroText;
    zeroPath.length = sizeof(zeroText) - 1;
    Status zeroStatus = OpenGuardedFile(arena, zeroPath, fileDescriptor, realPath);
    CHECK(zeroStatus.code == StatusCode::INVALID_ARGUMENT);

    // 不存在的文件
    char missingPath[512];
    directory.EntryPath(missingPath, sizeof(missingPath), "missing.txt");
    Status missingStatus = OpenGuardedFile(arena, TextView::FromCString(missingPath), fileDescriptor, realPath);
    CHECK(missingStatus.code == StatusCode::NOT_FOUND);
    CHECK_TEXT("file not found", missingStatus.message);

    // 对目录调用 OpenGuardedFile
    int directoryDescriptor = -1;
    TextView directoryRealPath;
    Status directoryStatus = OpenGuardedFile(arena, TextView::FromCString(directory.Path()), directoryDescriptor,
        directoryRealPath);
    CHECK(directoryStatus.code == StatusCode::INVALID_ARGUMENT);
    if (directoryDescriptor >= 0) {
        close(directoryDescriptor);
    }

    // 对文件调用 OpenGuardedDirectory
    CHECK(directory.WriteFile("plain.txt", "hello"));
    char filePath[512];
    directory.EntryPath(filePath, sizeof(filePath), "plain.txt");
    int fileAsDirectory = -1;
    TextView fileAsDirectoryRealPath;
    Status fileAsDirectoryStatus = OpenGuardedDirectory(arena, TextView::FromCString(filePath), fileAsDirectory,
        fileAsDirectoryRealPath);
    CHECK(!fileAsDirectoryStatus.IsOk());
    if (fileAsDirectory >= 0) {
        close(fileAsDirectory);
    }

    // 打开目录本身成功
    int okDirectory = -1;
    TextView okDirectoryRealPath;
    CHECK(OpenGuardedDirectory(arena, TextView::FromCString(directory.Path()), okDirectory,
        okDirectoryRealPath).IsOk());
    if (okDirectory >= 0) {
        close(okDirectory);
    }

    directory.Remove();
}

TEST_CASE(PathGuardRejectsFifoAndDevNull)
{
    TempDirectory directory;
    CHECK(directory.Create());
    CHECK(directory.MakeFifo("fifo"));

    Arena arena(ARENA_CHUNK_BYTES, ARENA_MAX_BYTES);
    char fifoPath[512];
    directory.EntryPath(fifoPath, sizeof(fifoPath), "fifo");
    int fileDescriptor = -1;
    TextView realPath;
    int64_t startMs = System::MonotonicMs();
    Status fifoStatus = OpenGuardedFile(arena, TextView::FromCString(fifoPath), fileDescriptor, realPath);
    int64_t elapsedMs = System::MonotonicMs() - startMs;
    CHECK(fifoStatus.code == StatusCode::INVALID_ARGUMENT);
    CHECK(elapsedMs < TIME_LIMIT_MS);
    if (fileDescriptor >= 0) {
        close(fileDescriptor);
    }

    int nullDescriptor = -1;
    TextView nullRealPath;
    Status nullStatus = OpenGuardedFile(arena, TextView::FromCString("/dev/null"), nullDescriptor, nullRealPath);
    CHECK(nullStatus.code == StatusCode::INVALID_ARGUMENT);
    if (nullDescriptor >= 0) {
        close(nullDescriptor);
    }

    directory.Remove();
}

TEST_CASE(PathGuardProcEntries)
{
    Arena arena(ARENA_CHUNK_BYTES, ARENA_MAX_BYTES);
    int fileDescriptor = -1;
    TextView realPath;
    Status status = OpenGuardedFile(arena, TextView::FromCString("/proc/self/environ"), fileDescriptor, realPath);
    CHECK(status.code == StatusCode::PERMISSION_DENIED);
    if (fileDescriptor >= 0) {
        close(fileDescriptor);
    }

    // /proc/self/root/etc/passwd 只要求不崩溃；成功时真实路径必须是 /etc/passwd
    int rootDescriptor = -1;
    TextView rootRealPath;
    Status rootStatus = OpenGuardedFile(arena, TextView::FromCString("/proc/self/root/etc/passwd"), rootDescriptor,
        rootRealPath);
    if (rootStatus.IsOk()) {
        CHECK(rootRealPath.length == strlen("/etc/passwd"));
        if (rootRealPath.length == strlen("/etc/passwd")) {
            CHECK(memcmp(rootRealPath.data, "/etc/passwd", rootRealPath.length) == 0);
        }
    }
    if (rootDescriptor >= 0) {
        close(rootDescriptor);
    }
}

TEST_CASE(PathGuardDescriptorsNotLeaked)
{
    TempDirectory directory;
    CHECK(directory.Create());
    CHECK(directory.WriteFile("plain.txt", "hello"));
    CHECK(directory.MakeFifo("fifo"));
    Arena arena(ARENA_CHUNK_BYTES, ARENA_MAX_BYTES);

    char entryPath[512];
    directory.EntryPath(entryPath, sizeof(entryPath), "plain.txt");
    char fifoPath[512];
    directory.EntryPath(fifoPath, sizeof(fifoPath), "fifo");

    // 先失败再成功各若干次，确认描述符不泄漏
    size_t beforeCount = CountOpenDescriptors();
    for (size_t index = 0; index < REPEAT_COUNT; ++index) {
        int fileDescriptor = -1;
        TextView realPath;
        Status status = OpenGuardedFile(arena, TextView::FromCString(fifoPath), fileDescriptor, realPath);
        CHECK(status.code == StatusCode::INVALID_ARGUMENT);
        if (fileDescriptor >= 0) {
            close(fileDescriptor);
        }
        int okDescriptor = -1;
        TextView okRealPath;
        CHECK(OpenGuardedFile(arena, TextView::FromCString(entryPath), okDescriptor, okRealPath).IsOk());
        if (okDescriptor >= 0) {
            close(okDescriptor);
        }
    }
    size_t afterCount = CountOpenDescriptors();
    CHECK_UINT(beforeCount, afterCount);

    directory.Remove();
}
