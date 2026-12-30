// proc 文件系统读取：进程信息、内存、CPU、负载、开机时间、监听端口与打开的描述符。
// SPDX-License-Identifier: GPL-3.0-only
#pragma once

#include "Base/Arena.h"
#include "Base/Array.h"
#include "Base/Status.h"
#include "Base/TextView.h"

#include <stddef.h>
#include <stdint.h>

namespace System {

// 一个进程；cpuTicks 为用户态加内核态时间，startTicks 为开机后的启动时间，单位都是 sysconf(_SC_CLK_TCK)
struct ProcessInfo {
    int processId;
    int parentId;
    Base::TextView name;
    char state;
    int64_t threadCount;
    uint64_t residentBytes;
    uint64_t virtualBytes;
    uint64_t cpuTicks;
    uint64_t startTicks;
};

// 内存，单位字节；没有的字段为 0
struct MemoryInfo {
    uint64_t totalBytes;
    uint64_t freeBytes;
    uint64_t availableBytes;
    uint64_t bufferBytes;
    uint64_t cachedBytes;
    uint64_t swapTotalBytes;
    uint64_t swapFreeBytes;
};

// CPU 累计时间；idleTicks 含 iowait
struct CpuTimes {
    uint64_t totalTicks;
    uint64_t idleTicks;
    int coreCount;
};

// 负载，单位百分之一
struct LoadInfo {
    int64_t oneMinute;
    int64_t fiveMinutes;
    int64_t fifteenMinutes;
};

// 一个监听的 TCP 套接字或已绑定的 UDP 套接字；protocol 为 tcp、tcp6、udp、udp6；inode 用来对应进程
struct ListeningSocket {
    const char* protocol;
    Base::TextView address;
    uint16_t port;
    uint64_t inode;
};

// 一个已打开的描述符；target 是链接内容
struct OpenDescriptor {
    int number;
    Base::TextView target;
};

// proc 文件系统的根目录
extern const char* const PROC_ROOT;

// 读取一个进程的信息；进程不存在返回 NOT_FOUND
[[nodiscard]] Base::Status ReadProcess(Base::Arena& arena, const char* procRoot, int processId, ProcessInfo& process);

// 按进程号升序列出全部进程；读取过程中消失的进程跳过
[[nodiscard]] Base::Status ListProcesses(Base::Arena& arena, const char* procRoot, Base::Array<ProcessInfo>& processes);

// 读取命令行参数，未遮蔽；内核线程没有参数。最多读取 8192 字节
[[nodiscard]] Base::Status ReadCommandLine(Base::Arena& arena, const char* procRoot, int processId, Base::Array<Base::TextView>& arguments);

// 读取内存信息，单位字节
[[nodiscard]] Base::Status ReadMemoryInfo(const char* procRoot, MemoryInfo& memory);

// 读取 CPU 累计时间
[[nodiscard]] Base::Status ReadCpuTimes(const char* procRoot, CpuTimes& times);

// 读取负载，单位百分之一
[[nodiscard]] Base::Status ReadLoad(const char* procRoot, LoadInfo& load);

// 开机后的毫秒数
[[nodiscard]] Base::Status ReadUptimeMs(const char* procRoot, int64_t& uptimeMs);

// 列出监听端口；四个文件里不存在的跳过
[[nodiscard]] Base::Status ListListeningSockets(Base::Arena& arena, const char* procRoot, Base::Array<ListeningSocket>& sockets);

// 按编号升序列出一个进程打开的描述符，最多 maximumCount 个，totalCount 为总数
[[nodiscard]] Base::Status ListDescriptors(Base::Arena& arena, const char* procRoot, int processId, size_t maximumCount, Base::Array<OpenDescriptor>& descriptors, size_t& totalCount);

// 描述符目标是 "socket:[数字]" 时取出数字
bool ParseSocketInode(Base::TextView target, uint64_t& inode);

}
