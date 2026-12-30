// 跨平台子进程管理：创建带标准流管道的子进程并支持进程组终止。
// SPDX-License-Identifier: GPL-3.0-only
#pragma once

#include "Base/Array.h"
#include "Base/Status.h"
#include "Base/TextView.h"
#include "Platform/Stream.h"

#include <stdint.h>

namespace Platform {

// 子进程：标准输入、输出、错误都接到管道；它启动的进程会一起结束
class ChildProcess {
public:
    // 构造子进程对象
    ChildProcess();
    // 析构子进程对象
    ~ChildProcess();
    ChildProcess(const ChildProcess&) = delete;
    ChildProcess& operator=(const ChildProcess&) = delete;
    // 启动；arguments[0] 是程序的完整路径，不经过 shell。已经在运行时返回 INTERNAL "child process already running"，启动不了返回 UNAVAILABLE "cannot start the program"
    [[nodiscard]] Base::Status Start(const Base::Array<Base::TextView>& arguments);
    // 写一行并加换行；内容含换行返回 INVALID_ARGUMENT "line contains a newline"，管道断开返回 UNAVAILABLE "connection closed"
    [[nodiscard]] Base::Status WriteLine(Base::TextView line);
    // Close 之前有效
    Stream OutputStream() const;
    // Close 之前有效
    Stream ErrorStream() const;
    // 结束整个进程组；可以在别的线程读管道时调用，读取会随之结束
    void Terminate();
    // 等进程退出，超时返回 false；可以重复调用，结果一样
    bool WaitForExit(uint32_t timeoutMs, int& exitCode);
    // 结束进程、回收并关闭全部句柄；调用前读管道的线程必须已经停下
    void Close();
private:
    alignas(16) unsigned char storage[256];
};

}
