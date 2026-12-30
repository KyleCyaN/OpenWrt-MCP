// 测试入口：第一个参数作为测试名过滤条件。
// SPDX-License-Identifier: GPL-3.0-only

#include "Support/TestFramework.h"

int main(int argc, char** argv)
{
    const char* nameFilter = nullptr;
    if (argc > 1) {
        nameFilter = argv[1];
    }
    return TestSupport::RunAllTests(nameFilter);
}
