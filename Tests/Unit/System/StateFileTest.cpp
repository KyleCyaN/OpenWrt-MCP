// 状态文件的单元测试：目录核对、原子写入、互斥建立、读取、删除、列举与跨进程锁。
// SPDX-License-Identifier: GPL-3.0-only

#include "Support/TestFramework.h"

#include "Base/Arena.h"
#include "Base/Array.h"
#include "Base/Status.h"
#include "Base/TextBuffer.h"
#include "Base/TextView.h"
#include "System/Clock.h"
#include "System/StateFile.h"

#include <dirent.h>
#include <errno.h>
#include <fcntl.h>
#include <stddef.h>
#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/stat.h>
#include <sys/types.h>
#include <sys/wait.h>
#include <unistd.h>

using Base::Arena;
using Base::Array;
using Base::Status;
using Base::StatusCode;
using Base::TextBuffer;
using Base::TextView;
using System::CreateStateFile;
using System::IsValidStateName;
using System::ListStateFiles;
using System::MonotonicMs;
using System::PrepareStateDirectory;
using System::ReadStateFile;
using System::RemoveStateFile;
using System::STATE_DIRECTORY;
using System::StateLock;
using System::WriteStateFile;

namespace {
// 默认内存池的块大小与总量上限
const size_t DEFAULT_CHUNK_BYTES = 4096;
const size_t DEFAULT_MAX_BYTES = 4 * 1048576;

// 临时目录模板，名字以 openwrt-mcp- 开头
const char* const TEMP_DIRECTORY_TEMPLATE = "/tmp/openwrt-mcp-state-XXXXXX";

// 测试用的状态名与内容
const char* const SAMPLE_NAME = "state-1";
const char* const SAMPLE_CONTENT = "first content";
const char* const SECOND_CONTENT = "second content";

// 同时删除同一个文件与等待锁的子进程个数
const int FORK_COUNT = 8;
const int LOCK_WAIT_MS = 100;
const int CHILD_SLEEP_SECONDS = 1;

// 列出期望的名字个数
const size_t EXPECTED_LIST_COUNT = 3;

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

// 用 fork 出的子进程统计只被一个子进程删掉时，返回成功子进程数
int CountSuccessfulRemovals(const char* directory, const char* name)
{
    pid_t childPids[FORK_COUNT];
    for (int index = 0; index < FORK_COUNT; ++index) {
        const pid_t childPid = fork();
        if (childPid == 0) {
            _exit(RemoveStateFile(directory, name) ? 0 : 1);
        }
        childPids[index] = childPid;
    }

    int successCount = 0;
    for (int index = 0; index < FORK_COUNT; ++index) {
        if (childPids[index] <= 0) {
            continue;
        }
        int childStatus = 0;
        while (waitpid(childPids[index], &childStatus, 0) < 0 && errno == EINTR) {
        }
        if (WIFEXITED(childStatus) && WEXITSTATUS(childStatus) == 0) {
            ++successCount;
        }
    }
    return successCount;
}
}

TEST_CASE(StateFileWriteAndRead)
{
    CHECK_TEXT(STATE_DIRECTORY, "/var/run/openwrt-mcp");

    char directory[64];
    if (!MakeTempDirectory(directory)) {
        CHECK(false);
        return;
    }
    const Status directoryStatus = PrepareStateDirectory(directory);
    CHECK(directoryStatus.IsOk());

    const Status writeStatus = WriteStateFile(directory, SAMPLE_NAME, TextView::FromCString(SAMPLE_CONTENT));
    CHECK(writeStatus.IsOk());

    struct stat directoryStatusInfo;
    CHECK(lstat(directory, &directoryStatusInfo) == 0);
    CHECK_UINT(0700, static_cast<uint64_t>(directoryStatusInfo.st_mode & 0777));

    Arena arena(DEFAULT_CHUNK_BYTES, DEFAULT_MAX_BYTES);
    TextBuffer content(arena, 4096);
    const Status readStatus = ReadStateFile(directory, SAMPLE_NAME, content);
    CHECK(readStatus.IsOk());
    CHECK(content.View().Equals(TextView::FromCString(SAMPLE_CONTENT)));

    // 覆盖写后读到新内容
    const Status overwriteStatus = WriteStateFile(directory, SAMPLE_NAME, TextView::FromCString(SECOND_CONTENT));
    CHECK(overwriteStatus.IsOk());
    TextBuffer overwritten(arena, 4096);
    const Status overwriteReadStatus = ReadStateFile(directory, SAMPLE_NAME, overwritten);
    CHECK(overwriteReadStatus.IsOk());
    CHECK(overwritten.View().Equals(TextView::FromCString(SECOND_CONTENT)));

    RemoveDirectoryTree(directory);
}

TEST_CASE(StateFileFileMode)
{
    char directory[64];
    if (!MakeTempDirectory(directory)) {
        CHECK(false);
        return;
    }
    CHECK(WriteStateFile(directory, SAMPLE_NAME, TextView::FromCString(SAMPLE_CONTENT)).IsOk());

    char path[128];
    CHECK(MakePath(path, directory, SAMPLE_NAME));
    struct stat fileStatus;
    CHECK(lstat(path, &fileStatus) == 0);
    CHECK_UINT(0600, static_cast<uint64_t>(fileStatus.st_mode & 0777));

    RemoveDirectoryTree(directory);
}

TEST_CASE(StateFileCreateOnce)
{
    char directory[64];
    if (!MakeTempDirectory(directory)) {
        CHECK(false);
        return;
    }
    const Status firstStatus = CreateStateFile(directory, SAMPLE_NAME, TextView::FromCString(SAMPLE_CONTENT));
    CHECK(firstStatus.IsOk());
    const Status secondStatus = CreateStateFile(directory, SAMPLE_NAME, TextView::FromCString(SECOND_CONTENT));
    CHECK(secondStatus.code == StatusCode::INVALID_ARGUMENT);
    CHECK_TEXT("state already exists", secondStatus.message);

    RemoveDirectoryTree(directory);
}

TEST_CASE(StateFileMissing)
{
    char directory[64];
    if (!MakeTempDirectory(directory)) {
        CHECK(false);
        return;
    }
    Arena arena(DEFAULT_CHUNK_BYTES, DEFAULT_MAX_BYTES);
    TextBuffer content(arena, 4096);
    const Status missingStatus = ReadStateFile(directory, "no-such", content);
    CHECK(missingStatus.code == StatusCode::NOT_FOUND);
    CHECK(!RemoveStateFile(directory, "no-such"));

    RemoveDirectoryTree(directory);
}

TEST_CASE(StateFileNameValidation)
{
    CHECK(!IsValidStateName("../x"));
    CHECK(!IsValidStateName("A"));
    CHECK(!IsValidStateName(""));
    CHECK(!IsValidStateName(".x"));
    CHECK(IsValidStateName("state-1"));
    CHECK(IsValidStateName("a.b"));
    CHECK(!IsValidStateName("has/slash"));
    CHECK(!IsValidStateName("has space"));
    CHECK(!IsValidStateName(nullptr));
}

TEST_CASE(StateFileRejectsSymlink)
{
    char directory[64];
    if (!MakeTempDirectory(directory)) {
        CHECK(false);
        return;
    }
    char targetPath[128];
    char linkPath[128];
    CHECK(MakePath(targetPath, directory, "target"));
    CHECK(MakePath(linkPath, directory, "link"));
    const int targetDescriptor = open(targetPath, O_CREAT | O_WRONLY | O_CLOEXEC, 0600);
    CHECK(targetDescriptor >= 0);
    if (targetDescriptor >= 0) {
        close(targetDescriptor);
    }
    CHECK(symlink("target", linkPath) == 0);

    Arena arena(DEFAULT_CHUNK_BYTES, DEFAULT_MAX_BYTES);
    TextBuffer content(arena, 4096);
    const Status linkStatus = ReadStateFile(directory, "link", content);
    CHECK(!linkStatus.IsOk());

    RemoveDirectoryTree(directory);
}

TEST_CASE(StateFileUnsafeDirectory)
{
    char directory[64];
    if (!MakeTempDirectory(directory)) {
        CHECK(false);
        return;
    }
    CHECK(chmod(directory, 0777) == 0);
    const Status unsafeStatus = PrepareStateDirectory(directory);
    CHECK(unsafeStatus.code == StatusCode::PERMISSION_DENIED);
    CHECK_TEXT("state directory is not safe", unsafeStatus.message);
    CHECK(chmod(directory, 0700) == 0);
    CHECK(PrepareStateDirectory(directory).IsOk());

    RemoveDirectoryTree(directory);
}

TEST_CASE(StateFileConcurrentRemoval)
{
    char directory[64];
    if (!MakeTempDirectory(directory)) {
        CHECK(false);
        return;
    }
    CHECK(WriteStateFile(directory, SAMPLE_NAME, TextView::FromCString(SAMPLE_CONTENT)).IsOk());
    const int successCount = CountSuccessfulRemovals(directory, SAMPLE_NAME);
    CHECK_INT(1, successCount);

    RemoveDirectoryTree(directory);
}

TEST_CASE(StateFileListByPrefix)
{
    char directory[64];
    if (!MakeTempDirectory(directory)) {
        CHECK(false);
        return;
    }
    CHECK(WriteStateFile(directory, "job-c", TextView::FromCString("c")).IsOk());
    CHECK(WriteStateFile(directory, "job-a", TextView::FromCString("a")).IsOk());
    CHECK(WriteStateFile(directory, "job-b", TextView::FromCString("b")).IsOk());
    CHECK(WriteStateFile(directory, "other", TextView::FromCString("o")).IsOk());

    Arena arena(DEFAULT_CHUNK_BYTES, DEFAULT_MAX_BYTES);
    Array<const char*> names(arena);
    const Status listStatus = ListStateFiles(arena, directory, "job-", names);
    CHECK(listStatus.IsOk());
    CHECK_UINT(EXPECTED_LIST_COUNT, names.Count());
    if (names.Count() == EXPECTED_LIST_COUNT) {
        CHECK_TEXT("job-a", names.At(0));
        CHECK_TEXT("job-b", names.At(1));
        CHECK_TEXT("job-c", names.At(2));
    }

    RemoveDirectoryTree(directory);
}

TEST_CASE(StateFileLockExcludes)
{
    char directory[64];
    if (!MakeTempDirectory(directory)) {
        CHECK(false);
        return;
    }
    int readyPipe[2] = {-1, -1};
    CHECK(pipe2(readyPipe, O_CLOEXEC) == 0);
    if (readyPipe[0] < 0) {
        RemoveDirectoryTree(directory);
        return;
    }

    const pid_t childPid = fork();
    if (childPid == 0) {
        close(readyPipe[0]);
        StateLock childLock;
        const Status childStatus = childLock.Acquire(directory, "job", MonotonicMs() + 5000);
        const char ready = childStatus.IsOk() ? 'R' : 'F';
        const ssize_t written = write(readyPipe[1], &ready, 1);
        (void)written;
        sleep(CHILD_SLEEP_SECONDS);
        _exit(0);
    }
    close(readyPipe[1]);

    char readyByte = 'F';
    const ssize_t received = read(readyPipe[0], &readyByte, 1);
    close(readyPipe[0]);
    CHECK(received == 1);
    CHECK(readyByte == 'R');

    StateLock parentLock;
    const Status busyStatus = parentLock.Acquire(directory, "job", MonotonicMs() + LOCK_WAIT_MS);
    CHECK(busyStatus.code == StatusCode::TIMED_OUT);
    CHECK_TEXT("another operation is in progress", busyStatus.message);

    int childStatus = 0;
    while (waitpid(childPid, &childStatus, 0) < 0 && errno == EINTR) {
    }
    const Status freeStatus = parentLock.Acquire(directory, "job", MonotonicMs() + 2000);
    CHECK(freeStatus.IsOk());
    // 已经持有锁时再次 Acquire 失败
    const Status againStatus = parentLock.Acquire(directory, "job", MonotonicMs() + 2000);
    CHECK(againStatus.code == StatusCode::INTERNAL);
    CHECK_TEXT("lock is already held", againStatus.message);

    RemoveDirectoryTree(directory);
}
