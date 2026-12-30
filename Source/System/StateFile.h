// 状态文件：在内存盘上的固定目录里管理带权限保护的小文件，
// SPDX-License-Identifier: GPL-3.0-only
// 写入采用临时文件加改名保证原子性，并提供跨进程互斥锁。
#pragma once

#include "Base/Arena.h"
#include "Base/Array.h"
#include "Base/Status.h"
#include "Base/TextBuffer.h"
#include "Base/TextView.h"

#include <stdint.h>

namespace System {

// 本程序的状态目录 /var/run/openwrt-mcp，在内存盘上，重启后清空
extern const char* const STATE_DIRECTORY;

// 建立状态目录（0700）；已存在时核对：是目录、不是符号链接、属于当前用户、组和其他人不可写
[[nodiscard]] Base::Status PrepareStateDirectory(const char* directory);

// 状态文件名是否合法：1 到 100 个小写字母、数字、'-'、'.'，不以 '.' 开头
bool IsValidStateName(const char* name);

// 原子地写入一个状态文件，权限 0600；目录不存在时先建立
[[nodiscard]] Base::Status WriteStateFile(const char* directory, const char* name, Base::TextView content);

// 只在文件不存在时建立；已存在返回 INVALID_ARGUMENT
[[nodiscard]] Base::Status CreateStateFile(const char* directory, const char* name, Base::TextView content);

// 读取状态文件并追加到 content；不存在返回 NOT_FOUND；不是属于当前用户的普通文件返回 PERMISSION_DENIED
[[nodiscard]] Base::Status ReadStateFile(const char* directory, const char* name, Base::TextBuffer& content);

// 删除状态文件；只有真正由这次调用删除时返回 true，可以用来保证只使用一次
bool RemoveStateFile(const char* directory, const char* name);

// 按名字升序列出以 prefix 开头的状态文件，名字以 0 结尾；目录不存在时为空
[[nodiscard]] Base::Status ListStateFiles(Base::Arena& arena, const char* directory, const char* prefix, Base::Array<const char*>& names);

// 跨进程的互斥锁，析构时释放
class StateLock {
public:
    StateLock();
    ~StateLock();
    StateLock(const StateLock&) = delete;
    StateLock& operator=(const StateLock&) = delete;

    // 取得锁，最多等到 deadlineMs；到期返回 TIMED_OUT "another operation is in progress"
    [[nodiscard]] Base::Status Acquire(const char* directory, const char* name, int64_t deadlineMs);

private:
    int descriptor;
};

}
