// process_list 工具：列出进程的命令行、状态、内存与采样期间的 CPU 占用，命令行里的密码先遮蔽。
// SPDX-License-Identifier: GPL-3.0-only

#include "Tools/ToolSupport.h"
#include "Tools/Tool.h"

#include "Base/Arena.h"
#include "Base/Array.h"
#include "Base/Status.h"
#include "Base/TextView.h"
#include "Json/JsonValue.h"
#include "Json/JsonWriter.h"
#include "Policy/Redactor.h"
#include "System/ProcFs.h"

#include <errno.h>
#include <stddef.h>
#include <stdint.h>
#include <stdio.h>
#include <string.h>
#include <time.h>

namespace Tools::ProcessList {

namespace {
// 允许的参数名
const char* const NAME_ARGUMENT = "name";
const char* const SORT_ARGUMENT = "sort";
const char* const LIMIT_ARGUMENT = "limit";
const char* const SAMPLE_MS_ARGUMENT = "sampleMs";
const char* const INCLUDE_KERNEL_THREADS_ARGUMENT = "includeKernelThreads";
const char* const ARGUMENT_NAMES[] = {
    NAME_ARGUMENT, SORT_ARGUMENT, LIMIT_ARGUMENT, SAMPLE_MS_ARGUMENT, INCLUDE_KERNEL_THREADS_ARGUMENT,
};
const size_t ARGUMENT_NAME_COUNT = sizeof(ARGUMENT_NAMES) / sizeof(ARGUMENT_NAMES[0]);

// 参数范围与默认值
const size_t NAME_ARGUMENT_MAX_BYTES = 128;
const int64_t MIN_LIMIT = 1;
const int64_t MAX_LIMIT = 500;
const int64_t DEFAULT_LIMIT = 50;
const int64_t MIN_SAMPLE_MS = 0;
const int64_t MAX_SAMPLE_MS = 5000;
const int64_t DEFAULT_SAMPLE_MS = 500;

// 排序选项名与下标：pid 时列表本来就是升序
const char* const SORT_CHOICES[] = {"cpu", "memory", "pid"};
const size_t SORT_CHOICE_COUNT = sizeof(SORT_CHOICES) / sizeof(SORT_CHOICES[0]);
const size_t SORT_CPU = 0;
const size_t SORT_MEMORY = 1;
const size_t SORT_PID = 2;

// 每次列进程用的内存池
const size_t LIST_CHUNK_BYTES = 65536;
const size_t LIST_MAX_BYTES = 4194304;

// 单条命令行的最多字节数
const size_t COMMAND_LINE_LIMIT = 512;

// 累计设备文本字节数的上限
const size_t MAX_DEVICE_TEXT_BYTES = 120000;

// 毫秒换算成纳秒的倍数
const int64_t NANOSECONDS_PER_MILLISECOND = 1000000LL;

// 计算 CPU 百分比时的缩放倍数（百分之一）
const uint32_t CPU_PERCENT_SCALE = 10000;
// CPU 百分比文本的缓冲大小与格式
const size_t CPU_TEXT_BYTES = 32;
const char CPU_PERCENT_FORMAT[] = "%llu.%02llu";

// 脱敏失败时写入的遮蔽文本
const char* const REDACTED_FALLBACK = "***";

// 错误说明
const char* const DEADLINE_REACHED_MESSAGE = "deadline reached";
const char* const CANNOT_LIST_MESSAGE = "cannot list processes";
const char* const CANNOT_READ_CPU_MESSAGE = "cannot read cpu times";
const char* const OUT_OF_MEMORY_MESSAGE = "out of request memory";

// 输出字段名
const char* const KEY_TOTAL = "total";
const char* const KEY_MATCHED = "matched";
const char* const KEY_TRUNCATED = "truncated";
const char* const KEY_PROCESSES = "processes";
const char* const KEY_PID = "pid";
const char* const KEY_PPID = "ppid";
const char* const KEY_NAME = "name";
const char* const KEY_COMMAND = "command";
const char* const KEY_STATE = "state";
const char* const KEY_THREADS = "threads";
const char* const KEY_RESIDENT_BYTES = "residentBytes";
const char* const KEY_VIRTUAL_BYTES = "virtualBytes";
const char* const KEY_CPU_PERCENT = "cpuPercent";

// 空文本使用的静态内容，保证空文本的 data 不为空
const char EMPTY_TEXT[] = "";
// 僵尸进程的状态
const char ZOMBIE_STATE = 'Z';

// 待输出的一行进程信息，只收集，等筛选、排序完再写结果
struct ProcessRow {
    // 进程号
    int processId;
    // 父进程号
    int parentId;
    // 进程名
    Base::TextView name;
    // 脱敏后的命令行，空时长度为 0
    Base::TextView command;
    // 进程状态字母
    char state;
    // 线程数
    int64_t threadCount;
    // 常驻内存
    uint64_t residentBytes;
    // 虚拟内存
    uint64_t virtualBytes;
    // 采样期间的 CPU 百分比，单位为百分之一
    uint64_t cpuPercentHundredths;
    // 是否测了 CPU
    bool hasCpuPercent;
};

// 处理过程中的共用状态
struct ListState {
    // 累计写入的设备文本字节数
    size_t textBytes;
    // 是否因上限少写了内容
    bool truncated;
};

// 读取一个进程的命令行并脱敏成命令行文本；读不到时当作空命令行
void ReadRedactedCommand(Base::Arena& requestArena, const System::ProcessInfo& process, Base::TextView& command)
{
    command = Base::TextView::FromCString(EMPTY_TEXT);
    Base::Array<Base::TextView> arguments(requestArena);
    const Base::Status readStatus
        = System::ReadCommandLine(requestArena, System::PROC_ROOT, process.processId, arguments);
    if (!readStatus.IsOk()) {
        return;
    }
    Base::TextView redacted;
    const Base::Status redactStatus = Policy::RedactCommandLine(requestArena, arguments, COMMAND_LINE_LIMIT, redacted);
    if (!redactStatus.IsOk()) {
        redacted = Base::TextView::FromCString(REDACTED_FALLBACK);
    }
    command = redacted;
}

// 一次进程列表同时读 CPU 时间；读取失败时返回错误
Base::Status CollectProcesses(Base::Arena& arena, Base::Array<System::ProcessInfo>& processes,
    System::CpuTimes& cpuTimes)
{
    const Base::Status listStatus = System::ListProcesses(arena, System::PROC_ROOT, processes);
    if (!listStatus.IsOk()) {
        if (listStatus.code == Base::StatusCode::UNAVAILABLE) {
            return Base::Status::Fail(Base::StatusCode::UNAVAILABLE, CANNOT_LIST_MESSAGE);
        }
        return listStatus;
    }
    const Base::Status cpuStatus = System::ReadCpuTimes(System::PROC_ROOT, cpuTimes);
    if (!cpuStatus.IsOk()) {
        return Base::Status::Fail(Base::StatusCode::UNAVAILABLE, CANNOT_READ_CPU_MESSAGE);
    }
    return Base::Status::Ok();
}

// 等待采样时间；被信号打断时继续睡，等待量不超过剩余期限
void WaitForSample(int64_t deadlineMs, int64_t sampleMs)
{
    const int waitMs = Tools::RemainingTimeoutMs(deadlineMs, static_cast<int>(sampleMs));
    if (waitMs <= 0) {
        return;
    }
    struct timespec request;
    const int64_t totalNanos = static_cast<int64_t>(waitMs) * NANOSECONDS_PER_MILLISECOND;
    request.tv_sec = static_cast<time_t>(totalNanos / 1000000000LL);
    request.tv_nsec = static_cast<long>(totalNanos % 1000000000LL);
    while (nanosleep(&request, &request) != 0 && errno == EINTR) {
        // 被信号打断后继续睡剩余时间
    }
}

// 按 CPU 差值、总差值、核数计算百分比，单位为百分之一；总差为 0 或差为负时为 0
uint64_t CpuPercentHundredths(const System::ProcessInfo& first, const System::ProcessInfo& second,
    const System::CpuTimes& firstCpu, const System::CpuTimes& secondCpu)
{
    if (second.cpuTicks <= first.cpuTicks || secondCpu.totalTicks <= firstCpu.totalTicks) {
        return 0;
    }
    const uint64_t processDelta = second.cpuTicks - first.cpuTicks;
    const uint64_t totalDelta = secondCpu.totalTicks - firstCpu.totalTicks;
    const uint64_t coreCount = firstCpu.coreCount > 0 ? static_cast<uint64_t>(firstCpu.coreCount) : 1;
    // 先乘后除：10000 * 进程差 * 核数 / 总差，每次乘法前检查溢出
    if (processDelta > UINT64_MAX / coreCount) {
        return processDelta;
    }
    const uint64_t processCores = processDelta * coreCount;
    if (processCores > UINT64_MAX / CPU_PERCENT_SCALE) {
        return processDelta;
    }
    const uint64_t numerator = processCores * CPU_PERCENT_SCALE;
    return numerator / totalDelta;
}

// 在第二次列表里找同一进程的下标；两个列表都按进程号升序，用游标同时前进，不回头查找
bool FindSameProcess(const Base::Array<System::ProcessInfo>& secondList, const System::ProcessInfo& process,
    size_t& cursor, size_t& matchedIndex)
{
    const size_t count = secondList.Count();
    while (cursor < count && secondList.At(cursor).processId < process.processId) {
        ++cursor;
    }
    if (cursor >= count) {
        return false;
    }
    const System::ProcessInfo& candidate = secondList.At(cursor);
    if (candidate.processId != process.processId) {
        return false;
    }
    // 进程号相同，再核对启动时间是否相同，防止进程号被复用后误配
    if (candidate.startTicks != process.startTicks) {
        return false;
    }
    matchedIndex = cursor;
    ++cursor;
    return true;
}

// 把 CPU 百分比写成 "12.34" 这样的文本
void FormatCpuPercent(uint64_t hundredths, char (&text)[CPU_TEXT_BYTES])
{
    const uint64_t whole = hundredths / 100;
    const uint64_t fraction = hundredths % 100;
    const int written = snprintf(text, CPU_TEXT_BYTES, CPU_PERCENT_FORMAT, static_cast<unsigned long long>(whole),
        static_cast<unsigned long long>(fraction));
    if (written < 0 || static_cast<size_t>(written) >= CPU_TEXT_BYTES) {
        text[0] = '0';
        text[1] = '\0';
    }
}

// 排序用的比较：负数表示 first 排在 second 前面
int CompareRows(const ProcessRow& first, const ProcessRow& second, size_t sortChoice)
{
    if (sortChoice == SORT_CPU) {
        if (first.cpuPercentHundredths != second.cpuPercentHundredths) {
            return first.cpuPercentHundredths > second.cpuPercentHundredths ? -1 : 1;
        }
    } else if (sortChoice == SORT_MEMORY) {
        if (first.residentBytes != second.residentBytes) {
            return first.residentBytes > second.residentBytes ? -1 : 1;
        }
    }
    if (first.processId != second.processId) {
        return first.processId < second.processId ? -1 : 1;
    }
    return 0;
}

// 归并排序的合并步骤：把 [start, middle) 和 [middle, end) 合并成排好的顺序
void MergeRows(Base::Array<ProcessRow>& rows, Base::Array<ProcessRow>& scratch, size_t start, size_t middle,
    size_t end, size_t sortChoice)
{
    size_t left = start;
    size_t right = middle;
    size_t output = start;
    while (left < middle && right < end) {
        if (CompareRows(rows.At(left), rows.At(right), sortChoice) <= 0) {
            scratch.At(output) = rows.At(left);
            ++left;
        } else {
            scratch.At(output) = rows.At(right);
            ++right;
        }
        ++output;
    }
    while (left < middle) {
        scratch.At(output) = rows.At(left);
        ++left;
        ++output;
    }
    while (right < end) {
        scratch.At(output) = rows.At(right);
        ++right;
        ++output;
    }
    for (size_t index = start; index < end; ++index) {
        rows.At(index) = scratch.At(index);
    }
}

// 归并排序：把行按选定的顺序排好
void SortRows(Base::Array<ProcessRow>& rows, Base::Array<ProcessRow>& scratch, size_t start, size_t end,
    size_t sortChoice)
{
    if (end - start < 2) {
        return;
    }
    const size_t middle = start + (end - start) / 2;
    SortRows(rows, scratch, start, middle, sortChoice);
    SortRows(rows, scratch, middle, end, sortChoice);
    MergeRows(rows, scratch, start, middle, end, sortChoice);
}

// 工具处理函数：检查参数，采样进程，筛选排序后写结果
Base::Status HandleProcessList(ToolContext& context, const Json::JsonValue& arguments, Json::JsonWriter& result)
{
    Tools::ToolArguments argumentReader(context.arena, arguments);
    const Base::Status allowStatus = argumentReader.AllowOnly(ARGUMENT_NAMES, ARGUMENT_NAME_COUNT);
    if (!allowStatus.IsOk()) {
        return allowStatus;
    }

    Base::TextView name = Base::TextView::FromCString("");
    const Base::Status nameStatus = argumentReader.ReadText(NAME_ARGUMENT, NAME_ARGUMENT_MAX_BYTES, name);
    if (!nameStatus.IsOk()) {
        return nameStatus;
    }

    size_t sortChoice = SORT_MEMORY;
    const Base::Status sortStatus = argumentReader.ReadChoice(SORT_ARGUMENT, SORT_CHOICES, SORT_CHOICE_COUNT, sortChoice);
    if (!sortStatus.IsOk()) {
        return sortStatus;
    }

    int64_t limit = DEFAULT_LIMIT;
    const Base::Status limitStatus = argumentReader.ReadInt64(LIMIT_ARGUMENT, MIN_LIMIT, MAX_LIMIT, limit);
    if (!limitStatus.IsOk()) {
        return limitStatus;
    }

    int64_t sampleMs = DEFAULT_SAMPLE_MS;
    const Base::Status sampleStatus = argumentReader.ReadInt64(SAMPLE_MS_ARGUMENT, MIN_SAMPLE_MS, MAX_SAMPLE_MS, sampleMs);
    if (!sampleStatus.IsOk()) {
        return sampleStatus;
    }

    bool includeKernelThreads = false;
    const Base::Status kernelStatus = argumentReader.ReadBool(INCLUDE_KERNEL_THREADS_ARGUMENT, includeKernelThreads);
    if (!kernelStatus.IsOk()) {
        return kernelStatus;
    }

    // 开始前先看期限，已到期直接返回
    if (Tools::RemainingTimeoutMs(context.deadlineMs, 1000) == 0) {
        return Base::Status::Fail(Base::StatusCode::TIMED_OUT, DEADLINE_REACHED_MESSAGE);
    }

    // 采样过程的临时数据放在局部内存池，不占用 context.arena
    Base::Arena localArena(LIST_CHUNK_BYTES, LIST_MAX_BYTES);

    System::CpuTimes firstCpu;
    memset(&firstCpu, 0, sizeof(firstCpu));
    System::CpuTimes secondCpu;
    memset(&secondCpu, 0, sizeof(secondCpu));

    // 不测 CPU 时只列一次
    const bool measureCpu = sampleMs > 0;
    Base::Array<System::ProcessInfo> firstList(localArena);
    const Base::Status firstStatus = CollectProcesses(localArena, firstList, firstCpu);
    if (!firstStatus.IsOk()) {
        return firstStatus;
    }
    Base::Array<System::ProcessInfo> secondList(localArena);
    if (measureCpu) {
        WaitForSample(context.deadlineMs, sampleMs);
        const Base::Status secondStatus = CollectProcesses(localArena, secondList, secondCpu);
        if (!secondStatus.IsOk()) {
            return secondStatus;
        }
    }

    // 收集筛选后的行，同时累计设备文本字节数
    ListState state = {0, false};
    Base::Array<ProcessRow> rows(localArena);
    size_t cursor = 0;
    const size_t firstCount = firstList.Count();
    for (size_t index = 0; index < firstCount; ++index) {
        const System::ProcessInfo& process = firstList.At(index);
        Base::TextView command;
        ReadRedactedCommand(localArena, process, command);
        const bool hasCommand = command.length > 0;

        // 先按进程号推进游标，把两次列表里同一个进程对应起来；即使这行被筛掉，游标也要前进
        uint64_t cpuPercentHundredths = 0;
        if (measureCpu) {
            size_t matchedIndex = 0;
            if (FindSameProcess(secondList, process, cursor, matchedIndex)) {
                const System::ProcessInfo& other = secondList.At(matchedIndex);
                cpuPercentHundredths = CpuPercentHundredths(process, other, firstCpu, secondCpu);
            }
        }

        // 默认不含内核线程和命令行为空的进程，状态为 Z 的总是保留
        if (!includeKernelThreads && !hasCommand && process.state != ZOMBIE_STATE) {
            continue;
        }

        // 按名字筛选：忽略大小写，在进程名和脱敏后的命令行里找
        if (name.length > 0) {
            const bool nameMatched = Tools::ContainsIgnoreCase(process.name, name);
            const bool commandMatched = hasCommand && Tools::ContainsIgnoreCase(command, name);
            if (!nameMatched && !commandMatched) {
                continue;
            }
        }

        ProcessRow row;
        memset(&row, 0, sizeof(row));
        row.processId = process.processId;
        row.parentId = process.parentId;
        row.name = process.name;
        row.command = command;
        row.state = process.state;
        row.threadCount = process.threadCount;
        row.residentBytes = process.residentBytes;
        row.virtualBytes = process.virtualBytes;
        row.hasCpuPercent = measureCpu;
        row.cpuPercentHundredths = cpuPercentHundredths;

        // 超过设备文本上限时停止加入，标记为截断
        if (state.textBytes > MAX_DEVICE_TEXT_BYTES
            || row.name.length > MAX_DEVICE_TEXT_BYTES - state.textBytes) {
            state.truncated = true;
            break;
        }
        state.textBytes += row.name.length;
        if (row.command.length > MAX_DEVICE_TEXT_BYTES - state.textBytes) {
            state.truncated = true;
            break;
        }
        state.textBytes += row.command.length;

        const Base::Status pushStatus = rows.Push(row);
        if (!pushStatus.IsOk()) {
            return Base::Status::Fail(Base::StatusCode::UNAVAILABLE, OUT_OF_MEMORY_MESSAGE);
        }
    }

    const size_t total = firstCount;
    const size_t matched = rows.Count();
    const size_t limitCount = static_cast<size_t>(limit);
    const size_t takeCount = matched < limitCount ? matched : limitCount;
    if (matched > takeCount) {
        state.truncated = true;
    }

    // 按选定的顺序排序；pid 时第一次列表已经是升序
    if (sortChoice != SORT_PID && matched > 1) {
        Base::Array<ProcessRow> scratch(localArena);
        for (size_t index = 0; index < matched; ++index) {
            const Base::Status pushStatus = scratch.Push(rows.At(index));
            if (!pushStatus.IsOk()) {
                return Base::Status::Fail(Base::StatusCode::UNAVAILABLE, OUT_OF_MEMORY_MESSAGE);
            }
        }
        SortRows(rows, scratch, 0, matched, sortChoice);
    }

    result.BeginObject();
    result.Key(KEY_TOTAL);
    result.Uint64(static_cast<uint64_t>(total));
    result.Key(KEY_MATCHED);
    result.Uint64(static_cast<uint64_t>(matched));
    result.Key(KEY_TRUNCATED);
    result.Bool(state.truncated);
    result.Key(KEY_PROCESSES);
    result.BeginArray();
    for (size_t index = 0; index < takeCount; ++index) {
        const ProcessRow& row = rows.At(index);
        result.BeginObject();
        result.Key(KEY_PID);
        result.Int64(static_cast<int64_t>(row.processId));
        result.Key(KEY_PPID);
        result.Int64(static_cast<int64_t>(row.parentId));
        result.Key(KEY_NAME);
        result.Text(row.name);
        if (row.command.length > 0) {
            result.Key(KEY_COMMAND);
            result.Text(row.command);
        }
        result.Key(KEY_STATE);
        const char stateText[2] = {row.state == 0 ? '?' : row.state, '\0'};
        result.Text(Base::TextView::FromCString(stateText));
        result.Key(KEY_THREADS);
        result.Int64(row.threadCount);
        result.Key(KEY_RESIDENT_BYTES);
        result.Uint64(row.residentBytes);
        result.Key(KEY_VIRTUAL_BYTES);
        result.Uint64(row.virtualBytes);
        if (row.hasCpuPercent) {
            char cpuText[CPU_TEXT_BYTES];
            FormatCpuPercent(row.cpuPercentHundredths, cpuText);
            result.Key(KEY_CPU_PERCENT);
            result.Text(Base::TextView::FromCString(cpuText));
        }
        result.EndObject();
    }
    result.EndArray();
    Tools::WriteDataNotice(result);
    result.EndObject();
    return Base::Status::Ok();
}
}

extern const ToolSpec SPEC;
const ToolSpec SPEC = {
    "process_list",
    "List processes",
    "List running processes with command line, state, memory and CPU usage. CPU usage is measured during sampleMs. Passwords in command lines are masked.",
    "{\"type\":\"object\",\"additionalProperties\":false,\"properties\":{\"name\":{\"type\":\"string\",\"description\":\"Only list processes whose name or masked command line contains this text, ignoring case\"},\"sort\":{\"type\":\"string\",\"enum\":[\"cpu\",\"memory\",\"pid\"],\"description\":\"Sort order of the returned processes\"},\"limit\":{\"type\":\"integer\",\"minimum\":1,\"maximum\":500,\"description\":\"Maximum number of processes to return\"},\"sampleMs\":{\"type\":\"integer\",\"minimum\":0,\"maximum\":5000,\"description\":\"Milliseconds to sample CPU usage; 0 skips CPU measurement\"},\"includeKernelThreads\":{\"type\":\"boolean\",\"description\":\"Include kernel threads and processes with an empty command line\"}}}",
    RiskLevel::READ_ONLY,
    nullptr,
    &HandleProcessList,
};

}
