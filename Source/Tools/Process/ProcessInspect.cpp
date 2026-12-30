// process_inspect 工具：读取一个进程的内存映射、打开的文件描述符、线程和资源限制，不返回环境变量。
// SPDX-License-Identifier: GPL-3.0-only

#include "Tools/ToolSupport.h"
#include "Tools/Tool.h"

#include "Base/Arena.h"
#include "Base/Array.h"
#include "Base/Status.h"
#include "Base/TextBuffer.h"
#include "Base/TextView.h"
#include "Json/JsonValue.h"
#include "Json/JsonWriter.h"
#include "Policy/Redactor.h"
#include "System/FileReader.h"
#include "System/LineReader.h"
#include "System/ProcFs.h"

#include <dirent.h>
#include <errno.h>
#include <stddef.h>
#include <stdint.h>
#include <stdio.h>
#include <string.h>
#include <unistd.h>

namespace Tools::ProcessInspect {

namespace {
// 允许的参数名
const char* const PID_ARGUMENT = "pid";
const char* const SECTIONS_ARGUMENT = "sections";
const char* const ARGUMENT_NAMES[] = {PID_ARGUMENT, SECTIONS_ARGUMENT};
const size_t ARGUMENT_NAME_COUNT = sizeof(ARGUMENT_NAMES) / sizeof(ARGUMENT_NAMES[0]);

// 参数范围
const int64_t MIN_PID = 1;
const int64_t MAX_PID = 4194304;

// 可选部分的名称与下标
const char* const SECTION_CHOICES[] = {"maps", "descriptors", "threads", "limits"};
const size_t SECTION_CHOICE_COUNT = sizeof(SECTION_CHOICES) / sizeof(SECTION_CHOICES[0]);
const size_t SECTION_MAPS = 0;
const size_t SECTION_DESCRIPTORS = 1;
const size_t SECTION_THREADS = 2;
const size_t SECTION_LIMITS = 3;

// 命令行的最多字节数
const size_t COMMAND_LINE_LIMIT = 2048;
// 每个列表最多保留的条目数
const size_t MAX_ENTRIES = 200;
// 累计设备文本字节数的上限
const size_t MAX_DEVICE_TEXT_BYTES = 120000;

// 局部内存池的块大小与总量上限
const size_t LOCAL_CHUNK_BYTES = 65536;
const size_t LOCAL_MAX_BYTES = 8388608;

// 小文件读取的上限
const size_t SMALL_LIMIT = 32768;

// 路径缓冲与链接目标缓冲
const size_t PATH_BYTES = 1024;
const size_t LINK_TARGET_BYTES = 4097;

// 分隔符与制表符
const char FIELD_SEPARATOR = ' ';
const char TAB_BYTE = '\t';
const char NEWLINE_BYTE = '\n';

// 错误的英文说明
const char* const DEADLINE_REACHED_MESSAGE = "deadline reached";
const char* const PERMISSION_DENIED_MESSAGE = "permission denied";
const char* const PROCESS_EXITED_MESSAGE = "process exited";
const char* const PROCESS_NOT_FOUND_MESSAGE = "process not found";
const char* const SECTIONS_NOT_ALLOWED_MESSAGE = "sections: not one of the allowed values";
const char* const OUT_OF_MEMORY_MESSAGE = "out of request memory";
const char* const CANNOT_READ_MESSAGE = "cannot read";
const char* const READ_FAILED_MESSAGE = "cannot read process";
const char* const PID_REQUIRED_MESSAGE = "pid: required";

// 脱敏失败时使用的遮蔽文本
const char* const REDACTED_FALLBACK = "***";

// 空文本使用的静态内容，保证空文本的 data 不为空
const char EMPTY_TEXT[] = "";

// status 文件里的字段名
const char* const UID_KEY = "Uid:";
const char* const VMHWM_KEY = "VmHWM:";

// 输出字段名
const char* const KEY_PID = "pid";
const char* const KEY_PPID = "ppid";
const char* const KEY_NAME = "name";
const char* const KEY_COMMAND = "command";
const char* const KEY_STATE = "state";
const char* const KEY_RESIDENT_BYTES = "residentBytes";
const char* const KEY_VIRTUAL_BYTES = "virtualBytes";
const char* const KEY_EXECUTABLE = "executable";
const char* const KEY_USER_ID = "userId";
const char* const KEY_PEAK_RESIDENT_BYTES = "peakResidentBytes";
const char* const KEY_MAPS = "maps";
const char* const KEY_DESCRIPTORS = "descriptors";
const char* const KEY_THREADS = "threads";
const char* const KEY_LIMITS = "limits";
const char* const KEY_TOTAL_MAPPINGS = "totalMappings";
const char* const KEY_TOTAL = "total";
const char* const KEY_ENTRIES = "entries";
const char* const KEY_RANGE = "range";
const char* const KEY_PERMISSIONS = "permissions";
const char* const KEY_OFFSET = "offset";
const char* const KEY_PATH = "path";
const char* const KEY_FD = "fd";
const char* const KEY_TARGET = "target";
const char* const KEY_TID = "tid";
const char* const KEY_SOFT = "soft";
const char* const KEY_HARD = "hard";
const char* const KEY_UNIT = "unit";
const char* const KEY_TRUNCATED = "truncated";
const char* const KEY_ERROR = "error";

// 一个内存映射条目
struct MapEntry {
    // 地址范围
    Base::TextView range;
    // 权限
    Base::TextView permissions;
    // 偏移
    Base::TextView offset;
    // 脱敏后的路径，空时没有路径
    Base::TextView path;
};

// 一个描述符条目
struct DescriptorEntry {
    // 编号
    int number;
    // 脱敏后的目标
    Base::TextView target;
};

// 一个线程条目
struct ThreadEntry {
    // 线程号
    int threadId;
    // 脱敏后的线程名
    Base::TextView name;
    // 状态
    char state;
};

// 一条资源限制
struct LimitEntry {
    // 脱敏后的限制名
    Base::TextView name;
    // 软限制文本
    Base::TextView soft;
    // 硬限制文本
    Base::TextView hard;
    // 单位，空时没有单位
    Base::TextView unit;
};

// 某一部分的收集状态
struct PartState {
    // 这一部分的错误说明，空表示没有错误
    const char* error;
    // 这一部分统计到的总数
    size_t total;
    // 这一部分是否因上限少写了内容
    bool truncated;
};

// 整个收集过程的共用状态
struct CollectState {
    // 存放列表和文本的局部内存池
    Base::Arena& arena;
    // 累计的设备文本字节数
    size_t textBytes;
};

// 去掉首尾空白
Base::TextView TrimSpaces(Base::TextView text)
{
    size_t start = 0;
    size_t end = text.length;
    while (start < end && (text.data[start] == FIELD_SEPARATOR || text.data[start] == TAB_BYTE)) {
        ++start;
    }
    while (end > start && (text.data[end - 1] == FIELD_SEPARATOR || text.data[end - 1] == TAB_BYTE)) {
        --end;
    }
    return text.Slice(start, end - start);
}

// 从 rest 里取出第一段（到空白或结尾），rest 更新为剩余部分
Base::TextView NextToken(Base::TextView& rest)
{
    while (rest.length > 0 && (rest.data[0] == FIELD_SEPARATOR || rest.data[0] == TAB_BYTE)) {
        rest = rest.Slice(1, rest.length - 1);
    }
    size_t end = 0;
    while (end < rest.length && rest.data[end] != FIELD_SEPARATOR && rest.data[end] != TAB_BYTE) {
        ++end;
    }
    const Base::TextView token = rest.Slice(0, end);
    rest = rest.Slice(end, rest.length - end);
    return token;
}

// 累计设备文本字节数，超过上限时返回 false
bool AddTextBytes(CollectState& state, size_t bytes)
{
    if (bytes > MAX_DEVICE_TEXT_BYTES || state.textBytes > MAX_DEVICE_TEXT_BYTES - bytes) {
        return false;
    }
    state.textBytes += bytes;
    return true;
}

// 把文本复制到 arena 并脱敏；失败时得到遮蔽文本。内存不足返回 false
bool RedactCopy(Base::Arena& arena, Base::TextView text, Base::TextView& result)
{
    result = Base::TextView::FromCString(REDACTED_FALLBACK);
    if (text.length == 0) {
        result = Base::TextView::FromCString(EMPTY_TEXT);
        return true;
    }
    // 先复制到 arena，避免结果指向局部数组
    const Base::TextView copied = Tools::CopyText(arena, text);
    if (copied.data == nullptr) {
        return false;
    }
    Base::TextView redacted;
    if (!Policy::RedactText(arena, copied, redacted).IsOk()) {
        result = Base::TextView::FromCString(REDACTED_FALLBACK);
        return true;
    }
    result = redacted;
    return true;
}

// 把 errno 映射成部分的错误说明
const char* ErrorForErrno(int errorNumber)
{
    if (errorNumber == EACCES || errorNumber == EPERM) {
        return PERMISSION_DENIED_MESSAGE;
    }
    if (errorNumber == ENOENT || errorNumber == ESRCH || errorNumber == ENOTDIR) {
        return PROCESS_EXITED_MESSAGE;
    }
    return CANNOT_READ_MESSAGE;
}

// 把读取状态映射成部分的错误说明
const char* ErrorForStatus(const Base::Status& status)
{
    if (status.code == Base::StatusCode::PERMISSION_DENIED) {
        return PERMISSION_DENIED_MESSAGE;
    }
    if (status.code == Base::StatusCode::NOT_FOUND) {
        return PROCESS_EXITED_MESSAGE;
    }
    return CANNOT_READ_MESSAGE;
}

// 拼出 /proc/<pid>/<suffix> 路径；失败返回 false
bool BuildProcessPath(char* path, size_t pathBytes, int processId, const char* suffix)
{
    const int written = snprintf(path, pathBytes, "%s/%d/%s", System::PROC_ROOT, processId, suffix);
    return written > 0 && static_cast<size_t>(written) < pathBytes;
}

// 解析一行 maps：range permissions offset dev inode [path]
bool ParseMapLine(const Base::TextView& line, MapEntry& entry)
{
    Base::TextView rest = line;
    const Base::TextView range = NextToken(rest);
    const Base::TextView permissions = NextToken(rest);
    const Base::TextView offset = NextToken(rest);
    const Base::TextView device = NextToken(rest);
    const Base::TextView inode = NextToken(rest);
    if (range.length == 0 || permissions.length == 0 || offset.length == 0
        || device.length == 0 || inode.length == 0) {
        return false;
    }
    entry.range = range;
    entry.permissions = permissions;
    entry.offset = offset;
    entry.path = TrimSpaces(rest);
    return true;
}

// 读取 /proc/<pid>/maps；最多保留 MAX_ENTRIES 条
void CollectMaps(CollectState& common, PartState& state, int processId, Base::Array<MapEntry>& entries)
{
    char path[PATH_BYTES];
    if (!BuildProcessPath(path, sizeof(path), processId, "maps")) {
        state.error = CANNOT_READ_MESSAGE;
        return;
    }
    System::LineReader reader;
    const Base::Status openStatus = reader.Open(path);
    if (!openStatus.IsOk()) {
        state.error = ErrorForStatus(openStatus);
        return;
    }
    size_t total = 0;
    Base::TextView line;
    while (reader.Next(line)) {
        MapEntry entry;
        memset(&entry, 0, sizeof(entry));
        if (!ParseMapLine(line, entry)) {
            continue;
        }
        ++total;
        if (entries.Count() >= MAX_ENTRIES) {
            state.truncated = true;
            continue;
        }
        // 行内容下一次 Next 就失效，需要的文本先复制到 arena
        entry.range = Tools::CopyText(common.arena, entry.range);
        entry.permissions = Tools::CopyText(common.arena, entry.permissions);
        entry.offset = Tools::CopyText(common.arena, entry.offset);
        if (entry.range.data == nullptr || entry.permissions.data == nullptr || entry.offset.data == nullptr) {
            state.truncated = true;
            state.error = OUT_OF_MEMORY_MESSAGE;
            return;
        }
        Base::TextView pathCopy = Base::TextView::FromCString(EMPTY_TEXT);
        if (entry.path.length > 0) {
            if (!RedactCopy(common.arena, entry.path, pathCopy)) {
                state.truncated = true;
                state.error = OUT_OF_MEMORY_MESSAGE;
                return;
            }
            if (!AddTextBytes(common, pathCopy.length)) {
                // 设备文本累计到上限，停止加入
                state.truncated = true;
                break;
            }
        }
        if (!AddTextBytes(common, entry.range.length + entry.permissions.length + entry.offset.length)) {
            // 设备文本累计到上限，停止加入
            state.truncated = true;
            break;
        }
        entry.path = pathCopy;
        if (!entries.Push(entry).IsOk()) {
            state.truncated = true;
            state.error = OUT_OF_MEMORY_MESSAGE;
            return;
        }
    }
    state.total = total;
}

// 读取 /proc/<pid>/fd；用 ListDescriptors，最多保留 MAX_ENTRIES 个，目标脱敏
void CollectDescriptors(CollectState& common, PartState& state, int processId, Base::Array<DescriptorEntry>& entries)
{
    Base::Array<System::OpenDescriptor> descriptors(common.arena);
    size_t totalCount = 0;
    const Base::Status status = System::ListDescriptors(common.arena, System::PROC_ROOT, processId,
        MAX_ENTRIES, descriptors, totalCount);
    if (!status.IsOk()) {
        state.error = ErrorForStatus(status);
        return;
    }
    state.total = totalCount;
    if (totalCount > MAX_ENTRIES) {
        state.truncated = true;
    }
    for (size_t index = 0; index < descriptors.Count(); ++index) {
        const System::OpenDescriptor& descriptor = descriptors.At(index);
        Base::TextView target;
        if (!RedactCopy(common.arena, descriptor.target, target)) {
            state.truncated = true;
            state.error = OUT_OF_MEMORY_MESSAGE;
            return;
        }
        if (!AddTextBytes(common, target.length)) {
            state.truncated = true;
            return;
        }
        DescriptorEntry entry;
        entry.number = descriptor.number;
        entry.target = target;
        if (!entries.Push(entry).IsOk()) {
            state.truncated = true;
            state.error = OUT_OF_MEMORY_MESSAGE;
            return;
        }
    }
}

// 读取 /proc/<pid>/task 下的线程，最多保留 MAX_ENTRIES 个
void CollectThreads(CollectState& common, PartState& state, int processId, Base::Array<ThreadEntry>& entries)
{
    char directoryPath[PATH_BYTES];
    if (!BuildProcessPath(directoryPath, sizeof(directoryPath), processId, "task")) {
        state.error = CANNOT_READ_MESSAGE;
        return;
    }
    DIR* directory = opendir(directoryPath);
    if (directory == nullptr) {
        state.error = ErrorForErrno(errno);
        return;
    }
    size_t total = 0;
    for (;;) {
        errno = 0;
        const struct dirent* item = readdir(directory);
        if (item == nullptr) {
            break;
        }
        const char* itemName = item->d_name;
        if (strcmp(itemName, ".") == 0 || strcmp(itemName, "..") == 0) {
            continue;
        }
        // 线程号必须是数字
        bool digitsOnly = itemName[0] != '\0';
        for (size_t index = 0; itemName[index] != '\0'; ++index) {
            if (itemName[index] < '0' || itemName[index] > '9') {
                digitsOnly = false;
                break;
            }
        }
        if (!digitsOnly) {
            continue;
        }
        uint64_t threadNumber = 0;
        const Base::TextView itemView = Base::TextView::FromCString(itemName);
        if (!itemView.ParseUint64(threadNumber) || threadNumber > static_cast<uint64_t>(MAX_PID)) {
            continue;
        }
        const int threadId = static_cast<int>(threadNumber);
        ++total;
        if (entries.Count() >= MAX_ENTRIES) {
            state.truncated = true;
            continue;
        }
        // 线程目录下的 stat 与进程格式相同：把任务目录当成 procRoot，再按线程号拼出 stat 路径
        System::ProcessInfo threadInfo;
        memset(&threadInfo, 0, sizeof(threadInfo));
        if (!System::ReadProcess(common.arena, directoryPath, threadId, threadInfo).IsOk()) {
            // 线程可能已经退出，跳过
            continue;
        }
        ThreadEntry entry;
        entry.threadId = threadId;
        entry.state = threadInfo.state;
        Base::TextView redactedName;
        if (!RedactCopy(common.arena, threadInfo.name, redactedName)) {
            state.truncated = true;
            state.error = OUT_OF_MEMORY_MESSAGE;
            closedir(directory);
            return;
        }
        if (!AddTextBytes(common, redactedName.length)) {
            // 设备文本累计到上限，停止加入，仍要把目录关闭
            state.truncated = true;
            closedir(directory);
            return;
        }
        entry.name = redactedName;
        if (!entries.Push(entry).IsOk()) {
            state.truncated = true;
            state.error = OUT_OF_MEMORY_MESSAGE;
            closedir(directory);
            return;
        }
    }
    closedir(directory);
    state.total = total;
}

// 按两个及以上的连续空格把一行分成几列，返回分出的列数
size_t SplitByWideSpaces(const Base::TextView& line, Base::TextView columns[], size_t maxColumns)
{
    size_t count = 0;
    size_t position = 0;
    while (count < maxColumns && position < line.length) {
        // 跳过开头的空白
        while (position < line.length && (line.data[position] == FIELD_SEPARATOR || line.data[position] == TAB_BYTE)) {
            ++position;
        }
        if (position >= line.length) {
            break;
        }
        const size_t start = position;
        while (position < line.length) {
            if (line.data[position] == FIELD_SEPARATOR || line.data[position] == TAB_BYTE) {
                const size_t runStart = position;
                while (position < line.length
                    && (line.data[position] == FIELD_SEPARATOR || line.data[position] == TAB_BYTE)) {
                    ++position;
                }
                if (position - runStart >= 2) {
                    break;
                }
            } else {
                ++position;
            }
        }
        columns[count] = line.Slice(start, position - start);
        ++count;
    }
    return count;
}

// 读取 /proc/<pid>/limits；跳过标题行，每行按两个以上空格分列
void CollectLimits(CollectState& common, PartState& state, int processId, Base::Array<LimitEntry>& entries)
{
    char path[PATH_BYTES];
    if (!BuildProcessPath(path, sizeof(path), processId, "limits")) {
        state.error = CANNOT_READ_MESSAGE;
        return;
    }
    System::LineReader reader;
    const Base::Status openStatus = reader.Open(path);
    if (!openStatus.IsOk()) {
        state.error = ErrorForStatus(openStatus);
        return;
    }
    bool firstLine = true;
    size_t total = 0;
    Base::TextView line;
    while (reader.Next(line)) {
        if (firstLine) {
            // 第一行是标题
            firstLine = false;
            continue;
        }
        if (line.length == 0) {
            continue;
        }
        Base::TextView columns[4];
        const size_t fieldCount = SplitByWideSpaces(line, columns, 4);
        if (fieldCount < 3) {
            continue;
        }
        ++total;
        if (entries.Count() >= MAX_ENTRIES) {
            state.truncated = true;
            continue;
        }
        // 行内容下一次 Next 就失效，先复制到 arena
        Base::TextView nameCopy = Tools::CopyText(common.arena, columns[0]);
        Base::TextView softCopy = Tools::CopyText(common.arena, columns[1]);
        Base::TextView hardCopy = Tools::CopyText(common.arena, columns[2]);
        if (nameCopy.data == nullptr || softCopy.data == nullptr || hardCopy.data == nullptr) {
            state.truncated = true;
            state.error = OUT_OF_MEMORY_MESSAGE;
            return;
        }
        Base::TextView redactedName;
        if (!RedactCopy(common.arena, nameCopy, redactedName)) {
            state.truncated = true;
            state.error = OUT_OF_MEMORY_MESSAGE;
            return;
        }
        if (!AddTextBytes(common, redactedName.length)) {
            state.truncated = true;
            return;
        }
        LimitEntry entry;
        entry.name = redactedName;
        entry.soft = softCopy;
        entry.hard = hardCopy;
        entry.unit = Base::TextView::FromCString(EMPTY_TEXT);
        if (fieldCount >= 4) {
            Base::TextView unitCopy = Tools::CopyText(common.arena, columns[3]);
            if (unitCopy.data == nullptr) {
                state.truncated = true;
                state.error = OUT_OF_MEMORY_MESSAGE;
                return;
            }
            entry.unit = unitCopy;
        }
        if (!entries.Push(entry).IsOk()) {
            state.truncated = true;
            state.error = OUT_OF_MEMORY_MESSAGE;
            return;
        }
    }
    state.total = total;
}

// 读 /proc/<pid>/status 里的 Uid 第一列和 VmHWM
void ReadStatusFields(int processId, bool& hasUserId, uint64_t& userId, bool& hasPeak, uint64_t& peakBytes)
{
    hasUserId = false;
    userId = 0;
    hasPeak = false;
    peakBytes = 0;
    char path[PATH_BYTES];
    if (!BuildProcessPath(path, sizeof(path), processId, "status")) {
        return;
    }
    Base::Arena statusArena(LOCAL_CHUNK_BYTES, SMALL_LIMIT * 2);
    Base::TextBuffer buffer(statusArena, SMALL_LIMIT);
    if (!System::ReadFile(path, buffer).IsOk()) {
        return;
    }
    const Base::TextView content = buffer.View();
    Base::TextView remaining = content;
    while (remaining.length > 0) {
        size_t newlinePosition = remaining.length;
        for (size_t index = 0; index < remaining.length; ++index) {
            if (remaining.data[index] == NEWLINE_BYTE) {
                newlinePosition = index;
                break;
            }
        }
        const Base::TextView line = remaining.Slice(0, newlinePosition);
        remaining = remaining.Slice(newlinePosition + 1, remaining.length - newlinePosition - 1);
        Base::TextView rest = line;
        const Base::TextView key = NextToken(rest);
        if (key.Equals(Base::TextView::FromCString(UID_KEY))) {
            const Base::TextView value = NextToken(rest);
            uint64_t parsed = 0;
            if (value.ParseUint64(parsed)) {
                hasUserId = true;
                userId = parsed;
            }
        } else if (key.Equals(Base::TextView::FromCString(VMHWM_KEY))) {
            const Base::TextView value = NextToken(rest);
            uint64_t parsed = 0;
            if (value.ParseUint64(parsed) && parsed <= UINT64_MAX / 1024) {
                hasPeak = true;
                peakBytes = parsed * 1024;
            }
        }
    }
}

// 写一个部分的错误对象
void WriteErrorPart(Json::JsonWriter& result, const char* errorText)
{
    result.BeginObject();
    result.Key(KEY_ERROR);
    result.Text(Base::TextView::FromCString(errorText));
    result.EndObject();
}

// 工具处理函数：检查参数，收集各部分进程信息，最后写结果
Base::Status HandleProcessInspect(ToolContext& context, const Json::JsonValue& arguments, Json::JsonWriter& result)
{
    Tools::ToolArguments argumentReader(context.arena, arguments);
    const Base::Status allowStatus = argumentReader.AllowOnly(ARGUMENT_NAMES, ARGUMENT_NAME_COUNT);
    if (!allowStatus.IsOk()) {
        return allowStatus;
    }

    int64_t pid = 0;
    const Base::Status pidStatus = argumentReader.ReadInt64(PID_ARGUMENT, MIN_PID, MAX_PID, pid);
    if (!pidStatus.IsOk()) {
        return pidStatus;
    }
    if (pid == 0) {
        return Base::Status::Fail(Base::StatusCode::INVALID_ARGUMENT, PID_REQUIRED_MESSAGE);
    }

    // 读取可选的 sections 数组：1 到 4 个元素，每个都是允许的部分名
    bool selected[SECTION_CHOICE_COUNT] = {true, true, true, true};
    Json::JsonValue sectionsValue;
    if (arguments.FindMember(SECTIONS_ARGUMENT, sectionsValue) && sectionsValue.Type() != Json::JsonType::NONE) {
        if (sectionsValue.Type() != Json::JsonType::ARRAY) {
            return Base::Status::Fail(Base::StatusCode::INVALID_ARGUMENT, SECTIONS_NOT_ALLOWED_MESSAGE);
        }
        const size_t itemCount = sectionsValue.ItemCount();
        if (itemCount < 1 || itemCount > SECTION_CHOICE_COUNT) {
            return Base::Status::Fail(Base::StatusCode::INVALID_ARGUMENT, SECTIONS_NOT_ALLOWED_MESSAGE);
        }
        for (size_t index = 0; index < SECTION_CHOICE_COUNT; ++index) {
            selected[index] = false;
        }
        for (size_t index = 0; index < itemCount; ++index) {
            Json::JsonValue item;
            Base::TextView itemText = Base::TextView::FromCString(EMPTY_TEXT);
            if (!sectionsValue.ItemAt(index, item) || item.Type() != Json::JsonType::TEXT
                || !item.GetText(itemText)) {
                return Base::Status::Fail(Base::StatusCode::INVALID_ARGUMENT, SECTIONS_NOT_ALLOWED_MESSAGE);
            }
            bool known = false;
            for (size_t choice = 0; choice < SECTION_CHOICE_COUNT; ++choice) {
                if (itemText.Equals(Base::TextView::FromCString(SECTION_CHOICES[choice]))) {
                    selected[choice] = true;
                    known = true;
                    break;
                }
            }
            if (!known) {
                return Base::Status::Fail(Base::StatusCode::INVALID_ARGUMENT, SECTIONS_NOT_ALLOWED_MESSAGE);
            }
        }
    }

    if (Tools::RemainingTimeoutMs(context.deadlineMs, 1000) == 0) {
        return Base::Status::Fail(Base::StatusCode::TIMED_OUT, DEADLINE_REACHED_MESSAGE);
    }

    // 大块数据放在局部内存池，不占用 context.arena
    Base::Arena localArena(LOCAL_CHUNK_BYTES, LOCAL_MAX_BYTES);
    const int processId = static_cast<int>(pid);

    System::ProcessInfo process;
    memset(&process, 0, sizeof(process));
    const Base::Status processStatus = System::ReadProcess(localArena, System::PROC_ROOT, processId, process);
    if (!processStatus.IsOk()) {
        if (processStatus.code == Base::StatusCode::NOT_FOUND) {
            return Base::Status::Fail(Base::StatusCode::NOT_FOUND, PROCESS_NOT_FOUND_MESSAGE);
        }
        return Base::Status::Fail(Base::StatusCode::UNAVAILABLE, READ_FAILED_MESSAGE);
    }

    // 命令行先脱敏
    Base::TextView command = Base::TextView::FromCString(EMPTY_TEXT);
    Base::Array<Base::TextView> argumentList(localArena);
    if (System::ReadCommandLine(localArena, System::PROC_ROOT, processId, argumentList).IsOk()) {
        Base::TextView redactedCommand;
        if (!Policy::RedactCommandLine(localArena, argumentList, COMMAND_LINE_LIMIT, redactedCommand).IsOk()) {
            command = Base::TextView::FromCString(REDACTED_FALLBACK);
        } else {
            command = redactedCommand;
        }
    }

    // 进程名脱敏
    Base::TextView processName;
    if (!RedactCopy(localArena, process.name, processName)) {
        return Base::Status::Fail(Base::StatusCode::UNAVAILABLE, OUT_OF_MEMORY_MESSAGE);
    }

    // 可执行文件路径：readlink /proc/<pid>/exe，读不到时省略
    bool hasExecutable = false;
    Base::TextView executable = Base::TextView::FromCString(EMPTY_TEXT);
    char exePath[PATH_BYTES];
    if (BuildProcessPath(exePath, sizeof(exePath), processId, "exe")) {
        char linkTarget[LINK_TARGET_BYTES];
        const ssize_t linkLength = readlink(exePath, linkTarget, sizeof(linkTarget) - 1);
        if (linkLength > 0 && static_cast<size_t>(linkLength) < sizeof(linkTarget)) {
            linkTarget[static_cast<size_t>(linkLength)] = '\0';
            Base::TextView rawTarget;
            rawTarget.data = linkTarget;
            rawTarget.length = static_cast<size_t>(linkLength);
            if (RedactCopy(localArena, rawTarget, executable)) {
                hasExecutable = true;
            }
        }
    }

    // status 里的用户编号和峰值内存
    bool hasUserId = false;
    uint64_t userId = 0;
    bool hasPeak = false;
    uint64_t peakBytes = 0;
    ReadStatusFields(processId, hasUserId, userId, hasPeak, peakBytes);

    // 收集选中的部分
    CollectState common = {localArena, 0};
    PartState mapState = {nullptr, 0, false};
    Base::Array<MapEntry> mapEntries(localArena);
    if (selected[SECTION_MAPS]) {
        CollectMaps(common, mapState, processId, mapEntries);
    }
    PartState descriptorState = {nullptr, 0, false};
    Base::Array<DescriptorEntry> descriptorEntries(localArena);
    if (selected[SECTION_DESCRIPTORS]) {
        CollectDescriptors(common, descriptorState, processId, descriptorEntries);
    }
    PartState threadState = {nullptr, 0, false};
    Base::Array<ThreadEntry> threadEntries(localArena);
    if (selected[SECTION_THREADS]) {
        CollectThreads(common, threadState, processId, threadEntries);
    }
    PartState limitState = {nullptr, 0, false};
    Base::Array<LimitEntry> limitEntries(localArena);
    if (selected[SECTION_LIMITS]) {
        CollectLimits(common, limitState, processId, limitEntries);
    }

    const bool truncated
        = mapState.truncated || descriptorState.truncated || threadState.truncated || limitState.truncated;

    // 开始写结果后不再返回错误
    result.BeginObject();
    result.Key(KEY_PID);
    result.Int64(pid);
    result.Key(KEY_PPID);
    result.Int64(static_cast<int64_t>(process.parentId));
    result.Key(KEY_NAME);
    result.Text(processName);
    result.Key(KEY_COMMAND);
    result.Text(command);
    result.Key(KEY_STATE);
    const char stateText[2] = {process.state == 0 ? '?' : process.state, '\0'};
    result.Text(Base::TextView::FromCString(stateText));
    result.Key(KEY_RESIDENT_BYTES);
    result.Uint64(process.residentBytes);
    result.Key(KEY_VIRTUAL_BYTES);
    result.Uint64(process.virtualBytes);
    if (hasExecutable) {
        result.Key(KEY_EXECUTABLE);
        result.Text(executable);
    }
    if (hasUserId) {
        result.Key(KEY_USER_ID);
        result.Uint64(userId);
    }
    if (hasPeak) {
        result.Key(KEY_PEAK_RESIDENT_BYTES);
        result.Uint64(peakBytes);
    }

    if (selected[SECTION_MAPS]) {
        result.Key(KEY_MAPS);
        if (mapState.error != nullptr) {
            WriteErrorPart(result, mapState.error);
        } else {
            result.BeginObject();
            result.Key(KEY_TOTAL_MAPPINGS);
            result.Uint64(static_cast<uint64_t>(mapState.total));
            result.Key(KEY_TRUNCATED);
            result.Bool(mapState.truncated);
            result.Key(KEY_ENTRIES);
            result.BeginArray();
            for (size_t index = 0; index < mapEntries.Count(); ++index) {
                const MapEntry& entry = mapEntries.At(index);
                result.BeginObject();
                result.Key(KEY_RANGE);
                result.Text(entry.range);
                result.Key(KEY_PERMISSIONS);
                result.Text(entry.permissions);
                result.Key(KEY_OFFSET);
                result.Text(entry.offset);
                if (entry.path.length > 0) {
                    result.Key(KEY_PATH);
                    result.Text(entry.path);
                }
                result.EndObject();
            }
            result.EndArray();
            result.EndObject();
        }
    }

    if (selected[SECTION_DESCRIPTORS]) {
        result.Key(KEY_DESCRIPTORS);
        if (descriptorState.error != nullptr) {
            WriteErrorPart(result, descriptorState.error);
        } else {
            result.BeginObject();
            result.Key(KEY_TOTAL);
            result.Uint64(static_cast<uint64_t>(descriptorState.total));
            result.Key(KEY_TRUNCATED);
            result.Bool(descriptorState.truncated);
            result.Key(KEY_ENTRIES);
            result.BeginArray();
            for (size_t index = 0; index < descriptorEntries.Count(); ++index) {
                const DescriptorEntry& entry = descriptorEntries.At(index);
                result.BeginObject();
                result.Key(KEY_FD);
                result.Int64(static_cast<int64_t>(entry.number));
                result.Key(KEY_TARGET);
                result.Text(entry.target);
                result.EndObject();
            }
            result.EndArray();
            result.EndObject();
        }
    }

    if (selected[SECTION_THREADS]) {
        result.Key(KEY_THREADS);
        if (threadState.error != nullptr) {
            WriteErrorPart(result, threadState.error);
        } else {
            result.BeginObject();
            result.Key(KEY_TOTAL);
            result.Uint64(static_cast<uint64_t>(threadState.total));
            result.Key(KEY_TRUNCATED);
            result.Bool(threadState.truncated);
            result.Key(KEY_ENTRIES);
            result.BeginArray();
            for (size_t index = 0; index < threadEntries.Count(); ++index) {
                const ThreadEntry& entry = threadEntries.At(index);
                result.BeginObject();
                result.Key(KEY_TID);
                result.Int64(static_cast<int64_t>(entry.threadId));
                result.Key(KEY_NAME);
                result.Text(entry.name);
                result.Key(KEY_STATE);
                const char threadStateText[2] = {entry.state == 0 ? '?' : entry.state, '\0'};
                result.Text(Base::TextView::FromCString(threadStateText));
                result.EndObject();
            }
            result.EndArray();
            result.EndObject();
        }
    }

    if (selected[SECTION_LIMITS]) {
        result.Key(KEY_LIMITS);
        if (limitState.error != nullptr) {
            WriteErrorPart(result, limitState.error);
        } else {
            result.BeginArray();
            for (size_t index = 0; index < limitEntries.Count(); ++index) {
                const LimitEntry& entry = limitEntries.At(index);
                result.BeginObject();
                result.Key(KEY_NAME);
                result.Text(entry.name);
                result.Key(KEY_SOFT);
                result.Text(entry.soft);
                result.Key(KEY_HARD);
                result.Text(entry.hard);
                if (entry.unit.length > 0) {
                    result.Key(KEY_UNIT);
                    result.Text(entry.unit);
                }
                result.EndObject();
            }
            result.EndArray();
        }
    }

    result.Key(KEY_TRUNCATED);
    result.Bool(truncated);
    Tools::WriteDataNotice(result);
    result.EndObject();
    return Base::Status::Ok();
}
}

extern const ToolSpec SPEC;
const ToolSpec SPEC = {
    "process_inspect",
    "Inspect a process",
    "Read memory maps, open file descriptors, threads and limits of one process. Environment variables are never returned.",
    "{\"type\":\"object\",\"additionalProperties\":false,\"properties\":{\"pid\":{\"type\":\"integer\",\"minimum\":1,\"maximum\":4194304,\"description\":\"Process id to inspect\"},\"sections\":{\"type\":\"array\",\"items\":{\"type\":\"string\",\"enum\":[\"maps\",\"descriptors\",\"threads\",\"limits\"]},\"minItems\":1,\"maxItems\":4,\"description\":\"Which sections to return; defaults to all\"}},\"required\":[\"pid\"]}",
    RiskLevel::READ_ONLY,
    nullptr,
    &HandleProcessInspect,
};

}
