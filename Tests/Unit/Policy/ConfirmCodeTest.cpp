// 一次性确认码的单元测试：生成、核对、一次性、绑定内容、过期、数量上限与多进程同时使用。
// SPDX-License-Identifier: GPL-3.0-only

#include "Support/TestFramework.h"

#include "Base/Arena.h"
#include "Base/Array.h"
#include "Base/Status.h"
#include "Base/TextView.h"
#include "Policy/ConfirmCode.h"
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
using Base::TextView;
using Policy::ConfirmCodeStore;
using Policy::CONFIRM_CODE_LENGTH;
using Policy::CONFIRM_LIFETIME_MS;

namespace {
// 测试用内存池的块大小与总量上限
const size_t ARENA_CHUNK_BYTES = 4096;
const size_t ARENA_MAX_BYTES = 65536;

// 测试用的确认码时刻
const int64_t BASE_NOW_MS = 1000000;

// 状态文件名前缀
const char* const CONFIRM_PREFIX = "confirm-";

// 确认码的字符表
const char* const CODE_ALPHABET = "ABCDEFGHJKLMNPQRSTUVWXYZ23456789";
const size_t CODE_ALPHABET_SIZE = 32;

// 连续生成确认码的次数与最多保留的个数
const size_t ISSUE_COUNT = 40;
const size_t MAX_KEPT_CODES = 32;

// 同时使用同一个确认码的子进程个数
const size_t CHILD_COUNT = 8;

// 工具名与绑定文本
const char* const TOOL_NAME = "setup_thing";
const char* const BOUND_TEXT = "key=a,value=b,state=c";

// 由常量文本构造视图
TextView View(const char* text)
{
    return TextView::FromCString(text);
}

// 测试用临时状态目录：在 /tmp 下创建，析构时删除
class TempDirectory {
public:
    TempDirectory() { path[0] = '\0'; }
    ~TempDirectory() { Remove(); }

    // 创建目录，失败返回 false
    bool Create()
    {
        memset(pathBuffer, 0, sizeof(pathBuffer));
        const int written = snprintf(pathBuffer, sizeof(pathBuffer), "/tmp/openwrt-mcp-confirm-XXXXXX");
        if (written < 0 || static_cast<size_t>(written) >= sizeof(pathBuffer)) {
            return false;
        }
        char* created = mkdtemp(pathBuffer);
        if (created == nullptr) {
            return false;
        }
        memset(path, 0, sizeof(path));
        const int copied = snprintf(path, sizeof(path), "%s", created);
        if (copied < 0 || static_cast<size_t>(copied) >= sizeof(path)) {
            return false;
        }
        return true;
    }

    const char* Path() const { return path; }

    // 删除目录以及其中的确认码文件
    void Remove()
    {
        if (path[0] == '\0') {
            return;
        }
        DIR* directory = opendir(path);
        if (directory != nullptr) {
            struct dirent* entry = readdir(directory);
            while (entry != nullptr) {
                if (strcmp(entry->d_name, ".") != 0 && strcmp(entry->d_name, "..") != 0) {
                    char filePath[512];
                    const int written = snprintf(filePath, sizeof(filePath), "%s/%s", path, entry->d_name);
                    if (written > 0 && static_cast<size_t>(written) < sizeof(filePath)) {
                        unlink(filePath);
                    }
                }
                entry = readdir(directory);
            }
            closedir(directory);
        }
        rmdir(path);
        path[0] = '\0';
    }

private:
    char pathBuffer[256];
    char path[256];
};

// 统计状态目录里以 confirm- 开头的文件个数
size_t CountConfirmFiles(const char* directory)
{
    DIR* handle = opendir(directory);
    if (handle == nullptr) {
        return 0;
    }
    size_t count = 0;
    const size_t prefixLength = strlen(CONFIRM_PREFIX);
    struct dirent* entry = readdir(handle);
    while (entry != nullptr) {
        if (strncmp(entry->d_name, CONFIRM_PREFIX, prefixLength) == 0) {
            ++count;
        }
        entry = readdir(handle);
    }
    closedir(handle);
    return count;
}

// 统计一个文件里有多少个字节；打不开时返回 -1
int CountFileBytes(const char* filePath)
{
    int descriptor = open(filePath, O_RDONLY);
    if (descriptor < 0) {
        return -1;
    }
    char buffer[64];
    int total = 0;
    for (;;) {
        ssize_t count = read(descriptor, buffer, sizeof(buffer));
        if (count < 0 && errno == EINTR) {
            continue;
        }
        if (count <= 0) {
            break;
        }
        total += static_cast<int>(count);
    }
    close(descriptor);
    return total;
}

// 生成一个确认码，失败时记录失败
void IssueCode(ConfirmCodeStore& store, const char* toolName, const char* boundText, int64_t nowMs,
    char (&code)[CONFIRM_CODE_LENGTH + 1])
{
    code[0] = '\0';
    Status status = store.Issue(toolName, TextView::FromCString(boundText), nowMs, code);
    CHECK(status.IsOk());
    CHECK_UINT(CONFIRM_CODE_LENGTH, strlen(code));
}

// 把 code 的第 index 个字符换成一个不同的合法字符
void ChangeCodeCharacter(const char* code, size_t index, char (&changed)[CONFIRM_CODE_LENGTH + 1])
{
    memcpy(changed, code, CONFIRM_CODE_LENGTH + 1);
    char original = changed[index];
    char replacement = original;
    for (size_t position = 0; position < CODE_ALPHABET_SIZE; ++position) {
        if (CODE_ALPHABET[position] != original) {
            replacement = CODE_ALPHABET[position];
            break;
        }
    }
    changed[index] = replacement;
}
}

TEST_CASE(ConfirmCodeIssueCreatesOneStateFile)
{
    TempDirectory directory;
    CHECK(directory.Create());
    ConfirmCodeStore store(directory.Path());

    char code[CONFIRM_CODE_LENGTH + 1];
    IssueCode(store, TOOL_NAME, BOUND_TEXT, BASE_NOW_MS, code);

    // 生成确认码后状态目录里正好有一个确认码文件，文件名是 confirm- 加 32 个十六进制字符，共 40 个字符
    Arena arena(ARENA_CHUNK_BYTES, ARENA_MAX_BYTES);
    Array<const char*> names(arena);
    CHECK(System::ListStateFiles(arena, directory.Path(), "confirm-", names).IsOk());
    CHECK_UINT(1, names.Count());
    if (names.Count() == 1) {
        CHECK_UINT(40, strlen(names.At(0)));
    }

    directory.Remove();
}

TEST_CASE(ConfirmCodeIssueAndConsumeOnce)
{
    TempDirectory directory;
    CHECK(directory.Create());
    ConfirmCodeStore store(directory.Path());

    char code[CONFIRM_CODE_LENGTH + 1];
    IssueCode(store, TOOL_NAME, BOUND_TEXT, BASE_NOW_MS, code);
    // 确认码只能用一次
    CHECK(store.Consume(TOOL_NAME, View(BOUND_TEXT), View(code), BASE_NOW_MS + 1000).IsOk());
    Status secondStatus = store.Consume(TOOL_NAME, View(BOUND_TEXT), View(code), BASE_NOW_MS + 1000);
    CHECK(secondStatus.code == StatusCode::PERMISSION_DENIED);
    CHECK_TEXT("invalid or expired confirm code", secondStatus.message);
    CHECK_UINT(0, CountConfirmFiles(directory.Path()));

    directory.Remove();
}

TEST_CASE(ConfirmCodeContentMustMatch)
{
    TempDirectory directory;
    CHECK(directory.Create());
    ConfirmCodeStore store(directory.Path());

    // 工具名不同：失败并且确认码作废，之后用正确的内容也无法使用
    char code[CONFIRM_CODE_LENGTH + 1];
    IssueCode(store, TOOL_NAME, BOUND_TEXT, BASE_NOW_MS, code);
    Status wrongTool = store.Consume("other_tool", View(BOUND_TEXT), View(code), BASE_NOW_MS + 1);
    CHECK(wrongTool.code == StatusCode::PERMISSION_DENIED);
    CHECK_TEXT("the arguments or the device state changed; request a new confirm code", wrongTool.message);
    CHECK(store.Consume(TOOL_NAME, View(BOUND_TEXT), View(code), BASE_NOW_MS + 1).code == StatusCode::PERMISSION_DENIED);

    // 绑定文本差一个字节
    IssueCode(store, TOOL_NAME, BOUND_TEXT, BASE_NOW_MS, code);
    char changedBound[64];
    const int boundWritten = snprintf(changedBound, sizeof(changedBound), "%s", BOUND_TEXT);
    CHECK(boundWritten > 0 && static_cast<size_t>(boundWritten) < sizeof(changedBound));
    size_t lastIndex = strlen(changedBound) - 1;
    changedBound[lastIndex] = changedBound[lastIndex] == 'c' ? 'd' : 'c';
    Status wrongBound = store.Consume(TOOL_NAME, View(changedBound), View(code), BASE_NOW_MS + 1);
    CHECK(wrongBound.code == StatusCode::PERMISSION_DENIED);
    CHECK_TEXT("the arguments or the device state changed; request a new confirm code", wrongBound.message);
    CHECK(store.Consume(TOOL_NAME, View(BOUND_TEXT), View(code), BASE_NOW_MS + 1).code == StatusCode::PERMISSION_DENIED);

    // 确认码改一个字符：改过的用不了，原来的确认码仍然可用
    IssueCode(store, TOOL_NAME, BOUND_TEXT, BASE_NOW_MS, code);
    char changedCode[CONFIRM_CODE_LENGTH + 1];
    ChangeCodeCharacter(code, 0, changedCode);
    Status wrongCode = store.Consume(TOOL_NAME, View(BOUND_TEXT), View(changedCode), BASE_NOW_MS + 1);
    CHECK(wrongCode.code == StatusCode::PERMISSION_DENIED);
    CHECK_TEXT("invalid or expired confirm code", wrongCode.message);
    CHECK(store.Consume(TOOL_NAME, View(BOUND_TEXT), View(code), BASE_NOW_MS + 1).IsOk());

    // 长度不对的确认码与字符表之外的字符
    CHECK(store.Consume(TOOL_NAME, View(BOUND_TEXT), View("SHORT"), BASE_NOW_MS).code == StatusCode::PERMISSION_DENIED);
    CHECK(store.Consume(TOOL_NAME, View(BOUND_TEXT), View(""), BASE_NOW_MS).code == StatusCode::PERMISSION_DENIED);
    CHECK(store.Consume(TOOL_NAME, View(BOUND_TEXT), View("ABCDEFGHJ0"), BASE_NOW_MS).code == StatusCode::PERMISSION_DENIED);

    directory.Remove();
}

TEST_CASE(ConfirmCodeAcceptsLowercase)
{
    TempDirectory directory;
    CHECK(directory.Create());
    ConfirmCodeStore store(directory.Path());

    char code[CONFIRM_CODE_LENGTH + 1];
    IssueCode(store, TOOL_NAME, BOUND_TEXT, BASE_NOW_MS, code);
    char lowered[CONFIRM_CODE_LENGTH + 1];
    for (size_t index = 0; index < CONFIRM_CODE_LENGTH; ++index) {
        char value = code[index];
        if (value >= 'A' && value <= 'Z') {
            value = static_cast<char>(value - 'A' + 'a');
        }
        lowered[index] = value;
    }
    lowered[CONFIRM_CODE_LENGTH] = '\0';
    CHECK(store.Consume(TOOL_NAME, View(BOUND_TEXT), View(lowered), BASE_NOW_MS + 1).IsOk());

    directory.Remove();
}

TEST_CASE(ConfirmCodeExpires)
{
    TempDirectory directory;
    CHECK(directory.Create());
    ConfirmCodeStore store(directory.Path());

    char code[CONFIRM_CODE_LENGTH + 1];
    IssueCode(store, TOOL_NAME, BOUND_TEXT, BASE_NOW_MS, code);
    // 到期之后不可用，并且确认码作废
    Status expiredStatus = store.Consume(TOOL_NAME, View(BOUND_TEXT), View(code),
        BASE_NOW_MS + CONFIRM_LIFETIME_MS + 1);
    CHECK(expiredStatus.code == StatusCode::PERMISSION_DENIED);
    CHECK_TEXT("invalid or expired confirm code", expiredStatus.message);
    CHECK(store.Consume(TOOL_NAME, View(BOUND_TEXT), View(code), BASE_NOW_MS).code == StatusCode::PERMISSION_DENIED);

    // 有效期内的最后一刻仍然可用
    IssueCode(store, TOOL_NAME, BOUND_TEXT, BASE_NOW_MS, code);
    CHECK(store.Consume(TOOL_NAME, View(BOUND_TEXT), View(code), BASE_NOW_MS + CONFIRM_LIFETIME_MS).IsOk());

    directory.Remove();
}

TEST_CASE(ConfirmCodeKeepsAtMost32)
{
    TempDirectory directory;
    CHECK(directory.Create());
    ConfirmCodeStore store(directory.Path());

    char lastCode[CONFIRM_CODE_LENGTH + 1];
    lastCode[0] = '\0';
    char lastBound[64];
    lastBound[0] = '\0';
    char buffer[64];
    for (size_t index = 0; index < ISSUE_COUNT; ++index) {
        const int written = snprintf(buffer, sizeof(buffer), "call=%u", static_cast<unsigned int>(index));
        CHECK(written > 0 && static_cast<size_t>(written) < sizeof(buffer));
        char code[CONFIRM_CODE_LENGTH + 1];
        IssueCode(store, TOOL_NAME, buffer, BASE_NOW_MS + static_cast<int64_t>(index) * 10, code);
        if (index + 1 == ISSUE_COUNT) {
            memcpy(lastCode, code, sizeof(lastCode));
            const int boundWritten = snprintf(lastBound, sizeof(lastBound), "%s", buffer);
            CHECK(boundWritten > 0 && static_cast<size_t>(boundWritten) < sizeof(lastBound));
        }
    }
    // 最多保留 32 个确认码文件，最后一个仍然可用
    CHECK(CountConfirmFiles(directory.Path()) <= MAX_KEPT_CODES);
    CHECK(store.Consume(TOOL_NAME, View(lastBound), View(lastCode), BASE_NOW_MS + 1000).IsOk());
    CHECK(CountConfirmFiles(directory.Path()) <= MAX_KEPT_CODES);

    directory.Remove();
}

TEST_CASE(ConfirmCodeConcurrentConsumeSucceedsOnce)
{
    TempDirectory directory;
    CHECK(directory.Create());
    ConfirmCodeStore store(directory.Path());

    char code[CONFIRM_CODE_LENGTH + 1];
    IssueCode(store, TOOL_NAME, BOUND_TEXT, BASE_NOW_MS, code);

    // 清除上一次留下的结果文件
    char resultPath[512];
    const int resultWritten = snprintf(resultPath, sizeof(resultPath), "%s/result", directory.Path());
    CHECK(resultWritten > 0 && static_cast<size_t>(resultWritten) < sizeof(resultPath));
    (void)unlink(resultPath);

    // 每个子进程都完整执行一次 Consume，成功时往结果文件末尾写一个字节
    const char* directoryPath = directory.Path();
    pid_t children[CHILD_COUNT];
    for (size_t index = 0; index < CHILD_COUNT; ++index) {
        fflush(stdout);
        fflush(stderr);
        pid_t child = fork();
        if (child < 0) {
            children[index] = -1;
            continue;
        }
        if (child == 0) {
            ConfirmCodeStore childStore(directoryPath);
            Status consumeStatus = childStore.Consume(TOOL_NAME, TextView::FromCString(BOUND_TEXT),
                TextView::FromCString(code), BASE_NOW_MS + 1000);
            if (consumeStatus.IsOk()) {
                int appendDescriptor = open(resultPath, O_WRONLY | O_CREAT | O_APPEND, 0600);
                if (appendDescriptor >= 0) {
                    ssize_t writtenBytes = write(appendDescriptor, "x", 1);
                    (void)writtenBytes;
                    close(appendDescriptor);
                }
            }
            _exit(0);
        }
        children[index] = child;
    }
    for (size_t index = 0; index < CHILD_COUNT; ++index) {
        if (children[index] > 0) {
            int waitStatus = 0;
            while (waitpid(children[index], &waitStatus, 0) < 0 && errno == EINTR) {
            }
        }
    }

    // 正好一个子进程使用成功
    CHECK_INT(1, CountFileBytes(resultPath));
    // 确认码文件已经被用掉
    CHECK_UINT(0, CountConfirmFiles(directory.Path()));

    directory.Remove();
}
