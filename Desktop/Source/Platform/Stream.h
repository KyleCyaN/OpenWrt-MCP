// 跨平台流接口：统一标准输入输出与管道句柄的读写操作。
// SPDX-License-Identifier: GPL-3.0-only
#pragma once

#include <stddef.h>
#include <stdint.h>

namespace Platform {

// 管道或文件的不透明句柄：Windows 是 HANDLE，Linux 是文件描述符
using Stream = intptr_t;
// 无效流句柄常量
const Stream INVALID_STREAM = -1;

// 流读取状态
enum class ReadStatus { DATA, END, FAILED };

// 获取标准输入流
Stream StandardInput();
// 获取标准输出流
Stream StandardOutput();
// 获取标准错误流
Stream StandardError();
// 读一段；对方关闭返回 END
ReadStatus ReadStream(Stream stream, char* buffer, size_t capacity, size_t& bytesRead);
// 写完全部内容才返回 true
bool WriteStream(Stream stream, const char* data, size_t length);

}
