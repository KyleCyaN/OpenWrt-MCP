// 测试框架实现：注册表、断言与运行入口。
// SPDX-License-Identifier: GPL-3.0-only

#include "Support/TestFramework.h"

#include <inttypes.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>

namespace TestSupport {

namespace {
// 注册表容量
const int MAX_TEST_COUNT = 4096;

// 单条测试登记项
struct TestEntry {
    const char* name;
    TestFunction function;
};

// 函数内静态注册表，避免静态初始化顺序问题
TestEntry* GetTestEntries()
{
    static TestEntry entries[MAX_TEST_COUNT];
    return entries;
}

int* GetTestCount()
{
    static int testCount = 0;
    return &testCount;
}

// 当前测试的失败计数
int* GetCurrentFailureCount()
{
    static int failureCount = 0;
    return &failureCount;
}

// 输出失败信息并累加当前测试的失败数
void ReportFailure(const char* file, int line, const char* what,
                   const char* expected, const char* actual)
{
    fprintf(stderr, "%s:%d: 失败: %s，期望 %s，实际 %s\n",
        file, line, what, expected, actual);
    ++(*GetCurrentFailureCount());
}

// 把文本转成可比较、可打印的字符串，空指针按 (null) 处理
const char* TextOrNullLiteral(const char* text)
{
    return text != nullptr ? text : "(null)";
}
}

TestRegistrar::TestRegistrar(const char* testName, TestFunction testFunction)
{
    int* testCount = GetTestCount();
    if (*testCount >= MAX_TEST_COUNT) {
        fprintf(stderr, "测试数量超过上限 %d\n", MAX_TEST_COUNT);
        abort();
    }
    TestEntry* entries = GetTestEntries();
    entries[*testCount].name = testName;
    entries[*testCount].function = testFunction;
    ++(*testCount);
}

void CheckCondition(bool passed, const char* expression, const char* file, int line)
{
    if (!passed) {
        ReportFailure(file, line, expression, "true", "false");
    }
}

void CheckInt(int64_t expected, int64_t actual, const char* file, int line)
{
    if (expected != actual) {
        char expectedText[32];
        char actualText[32];
        snprintf(expectedText, sizeof(expectedText), "%" PRId64, expected);
        snprintf(actualText, sizeof(actualText), "%" PRId64, actual);
        ReportFailure(file, line, "整数值相等", expectedText, actualText);
    }
}

void CheckUint(uint64_t expected, uint64_t actual, const char* file, int line)
{
    if (expected != actual) {
        char expectedText[32];
        char actualText[32];
        snprintf(expectedText, sizeof(expectedText), "%" PRIu64, expected);
        snprintf(actualText, sizeof(actualText), "%" PRIu64, actual);
        ReportFailure(file, line, "无符号整数值相等", expectedText, actualText);
    }
}

void CheckText(const char* expected, const char* actual, const char* file, int line)
{
    const char* expectedText = TextOrNullLiteral(expected);
    const char* actualText = TextOrNullLiteral(actual);
    if (strcmp(expectedText, actualText) != 0) {
        ReportFailure(file, line, "文本相等", expectedText, actualText);
    }
}

int RunAllTests(const char* nameFilter)
{
    TestEntry* entries = GetTestEntries();
    const int testCount = *GetTestCount();
    int totalRun = 0;
    int totalFailed = 0;

    for (int i = 0; i < testCount; ++i) {
        if (nameFilter != nullptr && strstr(entries[i].name, nameFilter) == nullptr) {
            continue;
        }
        *GetCurrentFailureCount() = 0;
        entries[i].function();
        ++totalRun;
        if (*GetCurrentFailureCount() > 0) {
            ++totalFailed;
            printf("失败 %s\n", entries[i].name);
        } else {
            printf("通过 %s\n", entries[i].name);
        }
    }

    printf("共运行 %d 个测试，失败 %d 个\n", totalRun, totalFailed);
    if (totalRun == 0) {
        return 2;
    }
    return totalFailed > 0 ? 1 : 0;
}
}
