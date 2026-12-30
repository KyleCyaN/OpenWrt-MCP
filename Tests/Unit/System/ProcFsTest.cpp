// proc 文件系统读取的单元测试：假目录与真实 /proc。
// SPDX-License-Identifier: GPL-3.0-only

#include "Support/TestFramework.h"

#include "Base/Arena.h"
#include "Base/Array.h"
#include "Base/Status.h"
#include "Base/TextView.h"
#include "System/ProcFs.h"

#include <arpa/inet.h>
#include <dirent.h>
#include <netinet/in.h>
#include <stddef.h>
#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/socket.h>
#include <sys/stat.h>
#include <sys/types.h>
#include <unistd.h>

using Base::Arena;
using Base::Array;
using Base::Status;
using Base::StatusCode;
using Base::TextView;
using System::CpuTimes;
using System::ListDescriptors;
using System::ListListeningSockets;
using System::ListeningSocket;
using System::ListProcesses;
using System::LoadInfo;
using System::MemoryInfo;
using System::OpenDescriptor;
using System::ParseSocketInode;
using System::ProcessInfo;
using System::ReadCommandLine;
using System::ReadCpuTimes;
using System::ReadLoad;
using System::ReadMemoryInfo;
using System::ReadProcess;
using System::ReadUptimeMs;

namespace {
// 内存池参数
const size_t ARENA_CHUNK_BYTES = 4096;
const size_t ARENA_MAX_BYTES = 1048576;

// 路径缓冲
const size_t PATH_BYTES = 512;

// 由常量文本构造视图的简写
TextView View(const char* text)
{
    return TextView::FromCString(text);
}

// 把文本写入文件，失败返回 false
bool WriteText(const char* path, const char* content)
{
    FILE* file = fopen(path, "wb");
    if (file == nullptr) {
        return false;
    }
    const size_t length = strlen(content);
    const size_t written = fwrite(content, 1, length, file);
    fclose(file);
    return written == length;
}

// 写入指定长度的字节内容
bool WriteBytesFile(const char* path, const char* content, size_t length)
{
    FILE* file = fopen(path, "wb");
    if (file == nullptr) {
        return false;
    }
    const size_t written = fwrite(content, 1, length, file);
    fclose(file);
    return written == length;
}

// 递归删除目录树
void RemoveTree(const char* path);

// 删除单个目录项，目录时递归删除
void RemoveEntry(const char* path)
{
    if (unlink(path) != 0) {
        RemoveTree(path);
    }
}

// 递归删除目录树
void RemoveTree(const char* path)
{
    DIR* directory = opendir(path);
    if (directory == nullptr) {
        return;
    }
    struct dirent* entry = readdir(directory);
    while (entry != nullptr) {
        if (strcmp(entry->d_name, ".") != 0 && strcmp(entry->d_name, "..") != 0) {
            char child[PATH_BYTES];
            const int written = snprintf(child, sizeof(child), "%s/%s", path, entry->d_name);
            if (written < 0 || static_cast<size_t>(written) >= sizeof(child)) {
                child[0] = '\0';
            }
            RemoveEntry(child);
        }
        entry = readdir(directory);
    }
    closedir(directory);
    rmdir(path);
}

// 测试用临时目录：在 /tmp 下创建，析构时删除
class TempDirectory {
public:
    TempDirectory() { path[0] = '\0'; }
    ~TempDirectory() { Remove(); }

    // 创建临时目录
    bool Create()
    {
        char pattern[64];
        memset(pattern, 0, sizeof(pattern));
        const int patternWritten = snprintf(pattern, sizeof(pattern), "/tmp/openwrt-mcp-procfs-XXXXXX");
        if (patternWritten < 0 || static_cast<size_t>(patternWritten) >= sizeof(pattern)) {
            return false;
        }
        char* created = mkdtemp(pattern);
        if (created == nullptr) {
            return false;
        }
        const int pathWritten = snprintf(path, sizeof(path), "%s", created);
        if (pathWritten < 0 || static_cast<size_t>(pathWritten) >= sizeof(path)) {
            path[0] = '\0';
            return false;
        }
        return true;
    }

    // 拼出子路径
    void Child(char* output, size_t outputBytes, const char* name) const
    {
        const int written = snprintf(output, outputBytes, "%s/%s", path, name);
        if (written < 0 || static_cast<size_t>(written) >= outputBytes) {
            output[0] = '\0';
        }
    }

    // 建立子目录
    bool MakeDirectory(const char* name) const
    {
        char child[PATH_BYTES];
        Child(child, sizeof(child), name);
        return mkdir(child, 0700) == 0;
    }

    // 写子文件，父目录必须存在
    bool Write(const char* name, const char* content)
    {
        char child[PATH_BYTES];
        Child(child, sizeof(child), name);
        return WriteText(child, content);
    }

    // 写指定长度的子文件
    bool WriteBytes(const char* name, const char* content, size_t length)
    {
        char child[PATH_BYTES];
        Child(child, sizeof(child), name);
        return WriteBytesFile(child, content, length);
    }

    // 删除临时目录
    void Remove()
    {
        if (path[0] != '\0') {
            RemoveTree(path);
            path[0] = '\0';
        }
    }

    // 路径
    const char* Path() const { return path; }

private:
    char path[PATH_BYTES];
};

// 完整 stat 内容
const char* const PROCESS_42_STAT = "42 (my (odd) name) S 1 42 42 0 -1 4194304 100 0 0 0 250 50 0 0 20 0 3 0 1000 8192000 200 18446744073709551615 0 0\n";
const char* const PROCESS_7_STAT = "7 (init) S 0 7 7 0 -1 4194304 0 0 0 0 11 22 0 0 20 0 1 0 5 4096 3 0\n";
}

TEST_CASE(ProcFsReadProcessFake)
{
    TempDirectory directory;
    if (!directory.Create()) {
        CHECK(false);
        return;
    }
    CHECK(directory.MakeDirectory("42"));
    CHECK(directory.Write("42/stat", PROCESS_42_STAT));

    Arena arena(ARENA_CHUNK_BYTES, ARENA_MAX_BYTES);
    ProcessInfo process;
    memset(&process, 0, sizeof(process));
    const Status status = ReadProcess(arena, directory.Path(), 42, process);
    CHECK(status.IsOk());
    CHECK_TEXT("my (odd) name", process.name.data);
    CHECK(process.name.Equals(View("my (odd) name")));
    CHECK_INT('S', process.state);
    CHECK_INT(1, process.parentId);
    CHECK_INT(3, process.threadCount);
    CHECK_UINT(300, process.cpuTicks);
    CHECK_UINT(1000, process.startTicks);
    CHECK_UINT(8192000, process.virtualBytes);
    CHECK_UINT(200ULL * static_cast<uint64_t>(sysconf(_SC_PAGESIZE)), process.residentBytes);
    directory.Remove();
}

TEST_CASE(ProcFsReadCommandLineFake)
{
    TempDirectory directory;
    if (!directory.Create()) {
        CHECK(false);
        return;
    }
    CHECK(directory.MakeDirectory("42"));
    const char content[] = "/usr/sbin/x\0-f\0\0last\0";
    CHECK(directory.WriteBytes("42/cmdline", content, sizeof(content) - 1));

    Arena arena(ARENA_CHUNK_BYTES, ARENA_MAX_BYTES);
    Array<TextView> arguments(arena);
    const Status status = ReadCommandLine(arena, directory.Path(), 42, arguments);
    CHECK(status.IsOk());
    CHECK_UINT(4, arguments.Count());
    if (arguments.Count() == 4) {
        CHECK(arguments.At(0).Equals(View("/usr/sbin/x")));
        CHECK(arguments.At(1).Equals(View("-f")));
        CHECK_UINT(0, arguments.At(2).length);
        CHECK(arguments.At(3).Equals(View("last")));
    }
    directory.Remove();
}

TEST_CASE(ProcFsListProcessesFake)
{
    TempDirectory directory;
    if (!directory.Create()) {
        CHECK(false);
        return;
    }
    CHECK(directory.MakeDirectory("42"));
    CHECK(directory.Write("42/stat", PROCESS_42_STAT));
    CHECK(directory.MakeDirectory("7"));
    CHECK(directory.Write("7/stat", PROCESS_7_STAT));
    CHECK(directory.MakeDirectory("abc"));

    Arena arena(ARENA_CHUNK_BYTES, ARENA_MAX_BYTES);
    Array<ProcessInfo> processes(arena);
    const Status status = ListProcesses(arena, directory.Path(), processes);
    CHECK(status.IsOk());
    CHECK_UINT(2, processes.Count());
    if (processes.Count() == 2) {
        // 按进程号升序
        CHECK_INT(7, processes.At(0).processId);
        CHECK_INT(42, processes.At(1).processId);
        CHECK(processes.At(0).name.Equals(View("init")));
        CHECK_UINT(33, processes.At(0).cpuTicks);
    }
    directory.Remove();
}

TEST_CASE(ProcFsMemoryFake)
{
    TempDirectory directory;
    if (!directory.Create()) {
        CHECK(false);
        return;
    }
    const char content[] =
        "MemTotal:       1000 kB\n"
        "MemFree:         200 kB\n"
        "MemAvailable:    300 kB\n"
        "Buffers:          10 kB\n"
        "Cached:           20 kB\n"
        "SwapTotal:        40 kB\n"
        "SwapFree:         50 kB\n";
    CHECK(directory.Write("meminfo", content));

    MemoryInfo memory;
    memset(&memory, 0, sizeof(memory));
    const Status status = ReadMemoryInfo(directory.Path(), memory);
    CHECK(status.IsOk());
    CHECK_UINT(1000ULL * 1024, memory.totalBytes);
    CHECK_UINT(200ULL * 1024, memory.freeBytes);
    CHECK_UINT(300ULL * 1024, memory.availableBytes);
    CHECK_UINT(10ULL * 1024, memory.bufferBytes);
    CHECK_UINT(20ULL * 1024, memory.cachedBytes);
    CHECK_UINT(40ULL * 1024, memory.swapTotalBytes);
    CHECK_UINT(50ULL * 1024, memory.swapFreeBytes);
    directory.Remove();
}

TEST_CASE(ProcFsMemoryWithoutAvailable)
{
    TempDirectory directory;
    if (!directory.Create()) {
        CHECK(false);
        return;
    }
    const char content[] =
        "MemTotal:       1000 kB\n"
        "MemFree:         200 kB\n"
        "Buffers:          10 kB\n"
        "Cached:           20 kB\n";
    CHECK(directory.Write("meminfo", content));

    MemoryInfo memory;
    memset(&memory, 0, sizeof(memory));
    const Status status = ReadMemoryInfo(directory.Path(), memory);
    CHECK(status.IsOk());
    CHECK_UINT(230ULL * 1024, memory.availableBytes);
    directory.Remove();
}

TEST_CASE(ProcFsCpuTimesFake)
{
    TempDirectory directory;
    if (!directory.Create()) {
        CHECK(false);
        return;
    }
    const char content[] =
        "cpu  1 2 3 4 5 6 7 8 9 10\n"
        "cpu0 1 2 3 4 5 6 7 8\n"
        "cpu1 1 2 3 4 5 6 7 8\n"
        "intr 1 2 3\n";
    CHECK(directory.Write("stat", content));

    CpuTimes times;
    memset(&times, 0, sizeof(times));
    const Status status = ReadCpuTimes(directory.Path(), times);
    CHECK(status.IsOk());
    // 前 8 个数相加为 totalTicks，guest 不加
    CHECK_UINT(1 + 2 + 3 + 4 + 5 + 6 + 7 + 8, times.totalTicks);
    // 第 4 与第 5 个之和为 idleTicks
    CHECK_UINT(4 + 5, times.idleTicks);
    CHECK_INT(2, times.coreCount);
    directory.Remove();
}

TEST_CASE(ProcFsLoadAndUptimeFake)
{
    TempDirectory directory;
    if (!directory.Create()) {
        CHECK(false);
        return;
    }
    CHECK(directory.Write("loadavg", "0.05 1.20 12.34 1/100 999\n"));
    CHECK(directory.Write("uptime", "12345.67 1.0\n"));

    LoadInfo load;
    memset(&load, 0, sizeof(load));
    CHECK(ReadLoad(directory.Path(), load).IsOk());
    CHECK_INT(5, load.oneMinute);
    CHECK_INT(120, load.fiveMinutes);
    CHECK_INT(1234, load.fifteenMinutes);

    int64_t uptimeMs = 0;
    CHECK(ReadUptimeMs(directory.Path(), uptimeMs).IsOk());
    CHECK_INT(12345670, uptimeMs);
    directory.Remove();
}

TEST_CASE(ProcFsListeningSocketsFake)
{
    TempDirectory directory;
    if (!directory.Create()) {
        CHECK(false);
        return;
    }
    CHECK(directory.MakeDirectory("net"));

    // 用本机字节序写出 127.0.0.1 的十六进制
    char localHex[32];
    uint32_t localAddress = 0;
    if (inet_pton(AF_INET, "127.0.0.1", &localAddress) != 1) {
        CHECK(false);
        directory.Remove();
        return;
    }
    const int hexWritten = snprintf(localHex, sizeof(localHex), "%08X", localAddress);
    if (hexWritten < 0 || static_cast<size_t>(hexWritten) >= sizeof(localHex)) {
        CHECK(false);
        directory.Remove();
        return;
    }
    char tcpLine[1024];
    const int tcpWritten = snprintf(tcpLine, sizeof(tcpLine),
        "sl  local_address rem_address   st tx_queue rx_queue tr tm->when retrnsmt   uid  timeout inode\n"
        "   0: %s:0016 00000000:0000 0A 00000000:00000000 00:00000000 00000000     0        0 12345 1\n"
        "   1: %s:0017 00000000:0000 01 00000000:00000000 00:00000000 00000000     0        0 12346 1\n",
        localHex, localHex);
    if (tcpWritten < 0 || static_cast<size_t>(tcpWritten) >= sizeof(tcpLine)) {
        CHECK(false);
        directory.Remove();
        return;
    }
    CHECK(directory.Write("net/tcp", tcpLine));

    // IPv6 的 ::1 是 4 组十六进制
    char tcp6Line[1024];
    const int tcp6Written = snprintf(tcp6Line, sizeof(tcp6Line),
        "sl  local_address rem_address   st tx_queue rx_queue tr tm->when retrnsmt   uid  timeout inode\n"
        "   0: 00000000000000000000000001000000:0018 00000000000000000000000000000000:0000 0A 00000000:00000000 00:00000000 00000000     0        0 12347 1\n");
    if (tcp6Written < 0 || static_cast<size_t>(tcp6Written) >= sizeof(tcp6Line)) {
        CHECK(false);
        directory.Remove();
        return;
    }
    CHECK(directory.Write("net/tcp6", tcp6Line));

    char udpLine[1024];
    const int udpWritten = snprintf(udpLine, sizeof(udpLine),
        "sl  local_address rem_address   st tx_queue rx_queue tr tm->when retrnsmt   uid  timeout inode ref pointer drops\n"
        "   0: %s:0019 00000000:0000 07 00000000:00000000 00:00000000 00000000     0        0 12348 2 0 0\n",
        localHex);
    if (udpWritten < 0 || static_cast<size_t>(udpWritten) >= sizeof(udpLine)) {
        CHECK(false);
        directory.Remove();
        return;
    }
    CHECK(directory.Write("net/udp", udpLine));

    Arena arena(ARENA_CHUNK_BYTES, ARENA_MAX_BYTES);
    Array<ListeningSocket> sockets(arena);
    const Status status = ListListeningSockets(arena, directory.Path(), sockets);
    CHECK(status.IsOk());

    bool foundTcp = false;
    bool foundTcp6 = false;
    bool foundUdp = false;
    bool foundIgnored = false;
    for (size_t index = 0; index < sockets.Count(); ++index) {
        const ListeningSocket& socket = sockets.At(index);
        if (strcmp(socket.protocol, "tcp") == 0 && socket.port == 22) {
            foundTcp = true;
            CHECK_UINT(12345, socket.inode);
            CHECK(socket.address.Equals(View("127.0.0.1")));
        }
        if (strcmp(socket.protocol, "tcp6") == 0 && socket.port == 24) {
            foundTcp6 = true;
            CHECK_UINT(12347, socket.inode);
        }
        if (strcmp(socket.protocol, "udp") == 0 && socket.port == 25) {
            foundUdp = true;
            CHECK_UINT(12348, socket.inode);
        }
        if (socket.port == 23) {
            foundIgnored = true;
        }
    }
    CHECK(foundTcp);
    CHECK(foundTcp6);
    CHECK(foundUdp);
    // 状态 01 的行被忽略
    CHECK(!foundIgnored);
    directory.Remove();
}

TEST_CASE(ProcFsRealProcess)
{
    Arena arena(ARENA_CHUNK_BYTES, ARENA_MAX_BYTES);
    const int selfProcessId = static_cast<int>(getpid());
    ProcessInfo process;
    memset(&process, 0, sizeof(process));
    const Status status = ReadProcess(arena, System::PROC_ROOT, selfProcessId, process);
    CHECK(status.IsOk());
    CHECK_INT(selfProcessId, process.processId);
    CHECK(process.name.length > 0);
    CHECK_INT('R', process.state);
}

TEST_CASE(ProcFsRealCommandLine)
{
    Arena arena(ARENA_CHUNK_BYTES, ARENA_MAX_BYTES);
    const int selfProcessId = static_cast<int>(getpid());
    Array<TextView> arguments(arena);
    const Status status = ReadCommandLine(arena, System::PROC_ROOT, selfProcessId, arguments);
    CHECK(status.IsOk());
    CHECK(arguments.Count() >= 1);
}

TEST_CASE(ProcFsRealMemoryAndSockets)
{
    MemoryInfo memory;
    memset(&memory, 0, sizeof(memory));
    CHECK(ReadMemoryInfo(System::PROC_ROOT, memory).IsOk());
    CHECK(memory.totalBytes > 0);

    // 在 127.0.0.1 的随机端口上建立监听套接字
    const int listenFd = socket(AF_INET, SOCK_STREAM | SOCK_CLOEXEC, 0);
    if (listenFd < 0) {
        CHECK(false);
        return;
    }
    struct sockaddr_in address;
    memset(&address, 0, sizeof(address));
    address.sin_family = AF_INET;
    address.sin_port = htons(0);
    if (inet_pton(AF_INET, "127.0.0.1", &address.sin_addr) != 1) {
        close(listenFd);
        CHECK(false);
        return;
    }
    if (bind(listenFd, reinterpret_cast<const struct sockaddr*>(&address), sizeof(address)) != 0) {
        close(listenFd);
        CHECK(false);
        return;
    }
    if (listen(listenFd, 1) != 0) {
        close(listenFd);
        CHECK(false);
        return;
    }
    struct sockaddr_in boundAddress;
    socklen_t boundLength = sizeof(boundAddress);
    memset(&boundAddress, 0, sizeof(boundAddress));
    if (getsockname(listenFd, reinterpret_cast<struct sockaddr*>(&boundAddress), &boundLength) != 0) {
        close(listenFd);
        CHECK(false);
        return;
    }
    const uint16_t listenPort = ntohs(boundAddress.sin_port);

    Arena arena(ARENA_CHUNK_BYTES, ARENA_MAX_BYTES);
    Array<ListeningSocket> sockets(arena);
    CHECK(ListListeningSockets(arena, System::PROC_ROOT, sockets).IsOk());
    uint64_t listenInode = 0;
    bool foundPort = false;
    for (size_t index = 0; index < sockets.Count(); ++index) {
        const ListeningSocket& socket = sockets.At(index);
        if (socket.port == listenPort && strcmp(socket.protocol, "tcp") == 0) {
            foundPort = true;
            listenInode = socket.inode;
        }
    }
    CHECK(foundPort);

    // 自己的描述符里能找到这个 inode
    const int selfProcessId = static_cast<int>(getpid());
    Array<OpenDescriptor> descriptors(arena);
    size_t totalCount = 0;
    CHECK(ListDescriptors(arena, System::PROC_ROOT, selfProcessId, 256, descriptors, totalCount).IsOk());
    bool foundDescriptorZero = false;
    bool foundListenInode = false;
    for (size_t index = 0; index < descriptors.Count(); ++index) {
        const OpenDescriptor& descriptor = descriptors.At(index);
        if (descriptor.number >= 0) {
            foundDescriptorZero = true;
        }
        uint64_t inode = 0;
        if (ParseSocketInode(descriptor.target, inode) && inode == listenInode && foundPort) {
            foundListenInode = true;
        }
    }
    CHECK(foundDescriptorZero);
    CHECK(foundListenInode);

    close(listenFd);
}

TEST_CASE(ProcFsMissingAndInvalidProcess)
{
    Arena arena(ARENA_CHUNK_BYTES, ARENA_MAX_BYTES);
    ProcessInfo process;
    memset(&process, 0, sizeof(process));
    const Status missing = ReadProcess(arena, "/proc", 999999, process);
    CHECK(missing.code == StatusCode::NOT_FOUND);
    CHECK_TEXT("process not found", missing.message);

    const Status invalid = ReadProcess(arena, System::PROC_ROOT, 0, process);
    CHECK(invalid.code == StatusCode::INVALID_ARGUMENT);
    CHECK_TEXT("invalid process id", invalid.message);
}

TEST_CASE(ProcFsParseSocketInode)
{
    uint64_t inode = 0;
    CHECK(ParseSocketInode(View("socket:[12345]"), inode));
    CHECK_UINT(12345, inode);
    CHECK(!ParseSocketInode(View("pipe:[1]"), inode));
    CHECK(!ParseSocketInode(View("socket:[]"), inode));
    CHECK(!ParseSocketInode(View("socket:[1x]"), inode));
}

TEST_CASE(ProcFsRepeatedCalls)
{
    TempDirectory directory;
    if (!directory.Create()) {
        CHECK(false);
        return;
    }
    CHECK(directory.MakeDirectory("42"));
    CHECK(directory.Write("42/stat", PROCESS_42_STAT));
    CHECK(directory.Write("meminfo",
        "MemTotal:       1000 kB\n"
        "MemFree:         200 kB\n"
        "MemAvailable:    300 kB\n"
        "Buffers:          10 kB\n"
        "Cached:           20 kB\n"));
    CHECK(directory.Write("stat",
        "cpu  1 2 3 4 5 6 7 8\n"
        "cpu0 1 2 3 4 5 6 7 8\n"
        "cpu1 1 2 3 4 5 6 7 8\n"));
    CHECK(directory.Write("loadavg", "0.05 1.20 12.34 1/100 999\n"));

    // 各接口连续调用 50 次，结果必须保持一致且内容正确
    for (size_t round = 0; round < 50; ++round) {
        Arena arena(ARENA_CHUNK_BYTES, ARENA_MAX_BYTES);
        ProcessInfo process;
        memset(&process, 0, sizeof(process));
        CHECK(ReadProcess(arena, directory.Path(), 42, process).IsOk());
        CHECK(process.name.Equals(View("my (odd) name")));
        CHECK_INT('S', process.state);
        CHECK_INT(1, process.parentId);
        CHECK_INT(3, process.threadCount);
        CHECK_UINT(300, process.cpuTicks);
        CHECK_UINT(1000, process.startTicks);
        CHECK_UINT(8192000, process.virtualBytes);
        CHECK_UINT(200ULL * static_cast<uint64_t>(sysconf(_SC_PAGESIZE)), process.residentBytes);

        MemoryInfo memory;
        memset(&memory, 0, sizeof(memory));
        CHECK(ReadMemoryInfo(directory.Path(), memory).IsOk());
        CHECK_UINT(1000ULL * 1024, memory.totalBytes);
        CHECK_UINT(300ULL * 1024, memory.availableBytes);

        CpuTimes times;
        memset(&times, 0, sizeof(times));
        CHECK(ReadCpuTimes(directory.Path(), times).IsOk());
        CHECK_UINT(1 + 2 + 3 + 4 + 5 + 6 + 7 + 8, times.totalTicks);
        CHECK_UINT(4 + 5, times.idleTicks);
        CHECK_INT(2, times.coreCount);

        LoadInfo load;
        memset(&load, 0, sizeof(load));
        CHECK(ReadLoad(directory.Path(), load).IsOk());
        CHECK_INT(5, load.oneMinute);
        CHECK_INT(120, load.fiveMinutes);
        CHECK_INT(1234, load.fifteenMinutes);
    }
    directory.Remove();
}
