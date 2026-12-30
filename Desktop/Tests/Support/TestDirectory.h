// 测试临时目录与环境变量辅助接口：屏蔽 Windows 与 Linux 的系统差异。
// SPDX-License-Identifier: GPL-3.0-only
#pragma once

#include <stddef.h>

namespace Support {

// 在系统临时目录下创建唯一测试目录，成功返回 true 并写入 path
bool CreateTestDirectory(char* path, size_t capacity);
// 递归删除测试目录及其下所有文件
void RemoveTestDirectory(const char* path);
// 设置当前进程环境变量
void SetTestEnvironment(const char* name, const char* value);

}
