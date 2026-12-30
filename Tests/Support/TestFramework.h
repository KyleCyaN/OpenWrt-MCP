#pragma once
// SPDX-License-Identifier: GPL-3.0-only
#include <stdint.h>

namespace TestSupport {
// 测试函数签名
using TestFunction = void (*)();

// 测试注册器：构造时登记测试
class TestRegistrar {
public:
    TestRegistrar(const char* testName, TestFunction testFunction);
};

// 断言失败时向 stderr 输出 “文件:行号: 失败: 说明，期望 <值>，实际 <值>”
void CheckCondition(bool passed, const char* expression, const char* file, int line);
void CheckInt(int64_t expected, int64_t actual, const char* file, int line);
void CheckUint(uint64_t expected, uint64_t actual, const char* file, int line);
void CheckText(const char* expected, const char* actual, const char* file, int line);

// 运行全部测试：nameFilter 为 nullptr 时全跑，否则只跑名字包含该文本的测试。
// 全部通过返回 0；有失败返回 1；没有任何测试被运行返回 2。
int RunAllTests(const char* nameFilter);
}

// 定义测试用例
#define TEST_CASE(testName) \
    static void testName(); \
    static TestSupport::TestRegistrar registrar##testName(#testName, testName); \
    static void testName()

// 断言宏
#define CHECK(condition) TestSupport::CheckCondition((condition), #condition, __FILE__, __LINE__)
#define CHECK_INT(expected, actual) TestSupport::CheckInt((expected), (actual), __FILE__, __LINE__)
#define CHECK_UINT(expected, actual) TestSupport::CheckUint((expected), (actual), __FILE__, __LINE__)
#define CHECK_TEXT(expected, actual) TestSupport::CheckText((expected), (actual), __FILE__, __LINE__)
