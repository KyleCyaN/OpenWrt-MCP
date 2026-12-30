// 独立进程的单元测试：新会话、进程号、标准输入输出与描述符全部剥离。
// SPDX-License-Identifier: GPL-3.0-only

#include "Support/TestFramework.h"

#include "Base/Status.h"
#include "Base/TextView.h"
#include "System/Clock.h"
#include "System/DetachedProcess.h"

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
#include <unistd.h>

using Base::Status;
using Base::TextView;
using System::MonotonicMs;
using System::StartDetached;

namespace {
// 临时目录模板，名字以 openwrt-mcp- 开头
const char* const TEMP_DIRECTORY_TEMPLATE = "/tmp/openwrt-mcp-detached-XXXXXX";

// 等待结果文件的最长时间与轮询间隔
const int64_t WAIT_LIMIT_MS = 5000;
const int POLL_INTERVAL_MS = 10;

// 任务写出的结果文件名与临时文件名
const char* const RESULT_NAME = "report.txt";
const char* const TEMP_NAME = "report.tmp";

// 结果文本的缓冲长度
const size_t REPORT_BYTES = 256;

// 描述符个数上限：0、1、2 与读取目录用的那个
const int MAX_DESCRIPTOR_COUNT = 4;

// 删除目录里的全部文件后删除目录本身
void RemoveDirectoryTree(const char* directory)
{
    char entryPath[128];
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
            const int written = snprintf(entryPath, sizeof(entryPath), "%s/%s", directory, entry->d_name);
            if (written >= 0 && static_cast<size_t>(written) < sizeof(entryPath)) {
                unlink(entryPath);
            }
        }
        closedir(directoryStream);
    }
    rmdir(directory);
}

// 向文件描述符写入全部内容，成功返回 true
bool WriteAllText(int descriptor, const char* data, size_t length)
{
    size_t written = 0;
    while (written < length) {
        const ssize_t result = write(descriptor, data + written, length - written);
        if (result <= 0) {
            if (result < 0 && errno == EINTR) {
                continue;
            }
            return false;
        }
        written += static_cast<size_t>(result);
    }
    return true;
}

// 统计 /proc/self/fd 里的条目数，不包括 "." 与 ".."，打不开时返回 -1
int CountDescriptors()
{
    DIR* directoryStream = opendir("/proc/self/fd");
    if (directoryStream == nullptr) {
        return -1;
    }
    int count = 0;
    for (;;) {
        const struct dirent* entry = readdir(directoryStream);
        if (entry == nullptr) {
            break;
        }
        if (strcmp(entry->d_name, ".") == 0 || strcmp(entry->d_name, "..") == 0) {
            continue;
        }
        ++count;
    }
    closedir(directoryStream);
    return count;
}

// 任务函数：把进程号、会话号、描述符数量和父进程打开的标记文件是否泄漏写出
int WriteReportTask(void* context)
{
    const char* directory = static_cast<const char*>(context);

    // 父进程把标记描述符的编号写到目录里的 markernumber 文件，任务重新读出来检查
    int leakedDescriptor = 0;
    char numberPath[128];
    const int numberWritten = snprintf(numberPath, sizeof(numberPath), "%s/markernumber", directory);
    if (numberWritten > 0 && static_cast<size_t>(numberWritten) < sizeof(numberPath)) {
        const int numberDescriptor = open(numberPath, O_RDONLY | O_CLOEXEC);
        if (numberDescriptor >= 0) {
            char numberText[32];
            const ssize_t received = read(numberDescriptor, numberText, sizeof(numberText) - 1);
            close(numberDescriptor);
            if (received > 0) {
                numberText[static_cast<size_t>(received)] = '\0';
                int markerDescriptor = 0;
                bool parsed = numberText[0] != '\0';
                for (size_t index = 0; parsed && numberText[index] != '\0'; ++index) {
                    const char current = numberText[index];
                    if (current < '0' || current > '9' || markerDescriptor > 9999999) {
                        parsed = false;
                        break;
                    }
                    markerDescriptor = markerDescriptor * 10 + (current - '0');
                }
                // 编号还能访问到说明父进程的描述符泄漏到了子进程
                if (parsed && fcntl(markerDescriptor, F_GETFD) >= 0) {
                    leakedDescriptor = 1;
                }
            }
        }
    }

    char report[REPORT_BYTES];
    const int written = snprintf(report, sizeof(report), "pid=%ld\nsid=%ld\ndescriptors=%d\nleaked=%d\n",
        static_cast<long>(getpid()), static_cast<long>(getsid(0)), CountDescriptors(), leakedDescriptor);
    if (written < 0 || static_cast<size_t>(written) >= sizeof(report)) {
        return 1;
    }

    // 先写临时文件再改名，父进程读到的总是完整内容
    char tempPath[128];
    char resultPath[128];
    const int tempWritten = snprintf(tempPath, sizeof(tempPath), "%s/%s", directory, TEMP_NAME);
    const int resultWritten = snprintf(resultPath, sizeof(resultPath), "%s/%s", directory, RESULT_NAME);
    if (tempWritten < 0 || static_cast<size_t>(tempWritten) >= sizeof(tempPath)
        || resultWritten < 0 || static_cast<size_t>(resultWritten) >= sizeof(resultPath)) {
        return 1;
    }
    const int fileDescriptor = open(tempPath, O_CREAT | O_WRONLY | O_TRUNC | O_CLOEXEC, 0600);
    if (fileDescriptor < 0) {
        return 1;
    }
    if (!WriteAllText(fileDescriptor, report, static_cast<size_t>(written))) {
        close(fileDescriptor);
        return 1;
    }
    if (close(fileDescriptor) != 0) {
        return 1;
    }
    if (rename(tempPath, resultPath) != 0) {
        return 1;
    }
    return 0;
}

// 从报告文本里按 "key=value" 找出一行并解析成整数
bool FindReportValue(TextView report, const char* key, int64_t& value)
{
    const size_t keyLength = strlen(key);
    size_t position = 0;
    while (position < report.length) {
        size_t lineEnd = position;
        while (lineEnd < report.length && report.data[lineEnd] != '\n') {
            ++lineEnd;
        }
        const TextView line = report.Slice(position, lineEnd - position);
        if (line.length > keyLength + 1 && memcmp(line.data, key, keyLength) == 0 && line.data[keyLength] == '=') {
            const TextView numberText = line.Slice(keyLength + 1, line.length - keyLength - 1);
            return numberText.ParseInt64(value);
        }
        position = lineEnd + 1;
    }
    return false;
}

// 读取整个文本文件并补 0，成功返回 true
bool ReadWholeFile(const char* path, char (&buffer)[REPORT_BYTES], size_t& length)
{
    length = 0;
    const int fileDescriptor = open(path, O_RDONLY | O_CLOEXEC);
    if (fileDescriptor < 0) {
        return false;
    }
    const ssize_t received = read(fileDescriptor, buffer, sizeof(buffer) - 1);
    close(fileDescriptor);
    if (received <= 0) {
        return false;
    }
    length = static_cast<size_t>(received);
    buffer[length] = '\0';
    return true;
}

// 拼接目录里的文件路径，放不下返回 false
bool MakePath(char (&path)[128], const char* directory, const char* name)
{
    const int written = snprintf(path, sizeof(path), "%s/%s", directory, name);
    return written >= 0 && static_cast<size_t>(written) < sizeof(path);
}

// 把标记描述符的编号写入 markernumber 文件，成功返回 true
bool WriteMarkerNumber(const char* directory, int markerDescriptor)
{
    char numberPath[128];
    if (!MakePath(numberPath, directory, "markernumber")) {
        return false;
    }
    char markerText[32];
    const int markerWritten = snprintf(markerText, sizeof(markerText), "%d", markerDescriptor);
    if (markerWritten < 0 || static_cast<size_t>(markerWritten) >= sizeof(markerText)) {
        return false;
    }
    const int numberDescriptor = open(numberPath, O_CREAT | O_WRONLY | O_TRUNC | O_CLOEXEC, 0600);
    if (numberDescriptor < 0) {
        return false;
    }
    const bool written = WriteAllText(numberDescriptor, markerText, static_cast<size_t>(markerWritten));
    close(numberDescriptor);
    return written;
}
}

TEST_CASE(DetachedProcessStartsNewSession)
{
    char directory[64];
    const size_t templateLength = strlen(TEMP_DIRECTORY_TEMPLATE);
    if (templateLength + 1 > sizeof(directory)) {
        CHECK(false);
        return;
    }
    memcpy(directory, TEMP_DIRECTORY_TEMPLATE, templateLength + 1);
    if (mkdtemp(directory) == nullptr) {
        CHECK(false);
        return;
    }

    // 父进程打开一个标记文件，子进程里不应该还能访问到它
    char markerPath[128];
    char resultPath[128];
    if (!MakePath(markerPath, directory, "marker") || !MakePath(resultPath, directory, RESULT_NAME)) {
        CHECK(false);
        RemoveDirectoryTree(directory);
        return;
    }
    const int markerDescriptor = open(markerPath, O_CREAT | O_WRONLY | O_CLOEXEC, 0600);
    CHECK(markerDescriptor >= 0);

    // 把标记描述符的编号交给任务
    if (markerDescriptor >= 0) {
        CHECK(WriteMarkerNumber(directory, markerDescriptor));
    }

    pid_t processId = 0;
    const Status startStatus = StartDetached(WriteReportTask, directory, processId);
    CHECK(startStatus.IsOk());
    if (!startStatus.IsOk()) {
        if (markerDescriptor >= 0) {
            close(markerDescriptor);
        }
        RemoveDirectoryTree(directory);
        return;
    }

    // 最多等 5 秒读到结果文件
    const int64_t deadlineMs = MonotonicMs() + WAIT_LIMIT_MS;
    char report[REPORT_BYTES];
    size_t reportLength = 0;
    bool reportReady = false;
    while (MonotonicMs() < deadlineMs) {
        if (ReadWholeFile(resultPath, report, reportLength)) {
            reportReady = true;
            break;
        }
        const int sleepResult = usleep(static_cast<useconds_t>(POLL_INTERVAL_MS) * 1000);
        (void)sleepResult;
    }
    CHECK(reportReady);
    if (!reportReady) {
        if (markerDescriptor >= 0) {
            close(markerDescriptor);
        }
        RemoveDirectoryTree(directory);
        return;
    }

    TextView reportView;
    reportView.data = report;
    reportView.length = reportLength;

    int64_t reportedPid = 0;
    int64_t reportedSession = 0;
    int64_t reportedDescriptors = 0;
    int64_t reportedLeaked = 1;
    CHECK(FindReportValue(reportView, "pid", reportedPid));
    CHECK(FindReportValue(reportView, "sid", reportedSession));
    CHECK(FindReportValue(reportView, "descriptors", reportedDescriptors));
    CHECK(FindReportValue(reportView, "leaked", reportedLeaked));

    CHECK_INT(static_cast<int64_t>(processId), reportedPid);
    const int64_t parentSession = static_cast<int64_t>(getsid(0));
    CHECK(reportedSession != parentSession);
    CHECK(reportedDescriptors <= MAX_DESCRIPTOR_COUNT);
    CHECK_INT(0, reportedLeaked);

    if (markerDescriptor >= 0) {
        close(markerDescriptor);
    }
    RemoveDirectoryTree(directory);
}
