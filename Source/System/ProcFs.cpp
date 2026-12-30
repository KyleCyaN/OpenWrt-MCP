// proc 文件系统读取实现：小文件整体读入文本缓冲，端口表逐行读取，目录项按名字解析。
// SPDX-License-Identifier: GPL-3.0-only

#include "System/ProcFs.h"

#include "Base/TextBuffer.h"
#include "System/FileReader.h"
#include "System/LineReader.h"

#include <arpa/inet.h>
#include <dirent.h>
#include <errno.h>
#include <limits.h>
#include <stddef.h>
#include <stdint.h>
#include <stdio.h>
#include <string.h>
#include <unistd.h>

namespace System {

const char* const PROC_ROOT = "/proc";

namespace {
// 失败的英文说明
const char* const PROCESS_NOT_FOUND_MESSAGE = "process not found";
const char* const UNEXPECTED_FORMAT_MESSAGE = "unexpected /proc format";
const char* const OUT_OF_MEMORY_MESSAGE = "out of memory";
const char* const INVALID_PROCESS_ID_MESSAGE = "invalid process id";
const char* const PERMISSION_DENIED_MESSAGE = "permission denied";
const char* const CANNOT_READ_MESSAGE = "cannot read file";

// 小文件的内存池参数与内容上限
const size_t CONTENT_CHUNK_BYTES = 8192;
const size_t CONTENT_MAX_BYTES = 65536;
const size_t CONTENT_LIMIT = 32768;

// /proc/stat 的内存池参数与内容上限
const size_t STAT_CHUNK_BYTES = 65536;
const size_t STAT_MAX_BYTES = 1048576;
const size_t STAT_LIMIT = 524288;

// 命令行最多读取的字节数
const size_t COMMAND_LINE_LIMIT = 8192;

// 进程号最多 9 位数字
const size_t MAX_PROCESS_ID_DIGITS = 9;
// 允许的最大进程号
const uint64_t MAX_PROCESS_ID_VALUE = 999999999ULL;

// 路径缓冲，足够容纳 procRoot 加子路径
const size_t PATH_BYTES = 1024;

// stat 记录的字段编号：从 ')' 之后的第一个字段起算
const size_t STAT_FIELD_PAD = 64;
const size_t STAT_FIELD_STATE = 1;
const size_t STAT_FIELD_PARENT_ID = 2;
const size_t STAT_FIELD_USER_TICKS = 12;
const size_t STAT_FIELD_SYSTEM_TICKS = 13;
const size_t STAT_FIELD_THREAD_COUNT = 18;
const size_t STAT_FIELD_START_TICKS = 20;
const size_t STAT_FIELD_VIRTUAL_BYTES = 21;
const size_t STAT_FIELD_RESIDENT_PAGES = 22;

// /proc/stat 开头 cpu 行的字段数：user nice system idle iowait irq softirq steal
const size_t CPU_LINE_FIELD_COUNT = 8;
const size_t CPU_LINE_IDLE_FIELD = 4;
const size_t CPU_LINE_IOWAIT_FIELD = 5;

// 负载的小数部分只取前两位
const size_t LOAD_FRACTION_DIGITS = 2;

// 端口表里要读取的字段总数与用到的字段编号
const size_t SOCKET_FIELD_COUNT = 10;
const size_t SOCKET_FIELD_LOCAL = 2;
const size_t SOCKET_FIELD_REMOTE = 3;
const size_t SOCKET_FIELD_STATE = 4;
const size_t SOCKET_FIELD_INODE = 10;

// 端口表文件对应的协议名，顺序与 ListListeningSockets 的遍历一致
const char* const PROTOCOL_NAMES[4] = { "tcp", "tcp6", "udp", "udp6" };

// 需要的套接字状态：TCP 监听与 UDP 已绑定
const char* const TCP_LISTEN_STATE = "0A";
const char* const UDP_BOUND_STATE = "07";

// IPv4 地址是 32 位整数，写成 8 个十六进制数字；IPv6 是 4 组
const size_t IPV4_HEX_DIGITS = 8;
const size_t IPV6_GROUP_COUNT = 4;
const size_t IPV6_HEX_DIGITS = IPV6_GROUP_COUNT * IPV4_HEX_DIGITS;
const uint64_t HEX_GROUP_MASK = 0xFFFFFFFFULL;
const size_t IPV4_BYTES = 4;

// inet_ntop 输出文本的缓冲，足够 IPv6 与结尾的 0
const size_t ADDRESS_TEXT_BYTES = 48;

// 监听端口表的条目上限
const size_t MAX_LISTENING_SOCKETS = 4096;

// 链接目标缓冲
const size_t LINK_BUFFER_BYTES = 4096;

// 临时文本缓冲，用于数字转文本
const size_t TEMP_TEXT_BYTES = 512;

// 进程不存在
Base::Status ProcessNotFound()
{
    return Base::Status::Fail(Base::StatusCode::NOT_FOUND, PROCESS_NOT_FOUND_MESSAGE);
}

// 内容格式不对
Base::Status UnexpectedFormat()
{
    return Base::Status::Fail(Base::StatusCode::UNAVAILABLE, UNEXPECTED_FORMAT_MESSAGE);
}

// 内存不足
Base::Status OutOfMemory()
{
    return Base::Status::Fail(Base::StatusCode::UNAVAILABLE, OUT_OF_MEMORY_MESSAGE);
}

// 进程号不合法
Base::Status InvalidProcessId()
{
    return Base::Status::Fail(Base::StatusCode::INVALID_ARGUMENT, INVALID_PROCESS_ID_MESSAGE);
}

// 拼出 procRoot 下的子路径；放不下返回 false
bool BuildPath(char* output, size_t outputBytes, const char* procRoot, const char* first, const char* second)
{
    if (procRoot == nullptr) {
        return false;
    }
    const int written = second == nullptr
        ? snprintf(output, outputBytes, "%s/%s", procRoot, first)
        : snprintf(output, outputBytes, "%s/%s/%s", procRoot, first, second);
    return written >= 0 && static_cast<size_t>(written) < outputBytes;
}

// 从 content 开头切出下一个以空白分隔的字段；没有更多字段返回 false
bool NextField(Base::TextView& content, Base::TextView& field)
{
    size_t position = 0;
    while (position < content.length) {
        const char current = content.data[position];
        if (current != ' ' && current != '\t' && current != '\r') {
            break;
        }
        ++position;
    }
    if (position >= content.length) {
        return false;
    }
    const size_t start = position;
    while (position < content.length) {
        const char current = content.data[position];
        if (current == ' ' || current == '\t' || current == '\r') {
            break;
        }
        ++position;
    }
    field.data = content.data + start;
    field.length = position - start;
    content.data += position;
    content.length -= position;
    return true;
}

// 按换行符切出下一行，结果不含换行符；没有更多行返回 false
bool NextLine(Base::TextView& content, Base::TextView& line)
{
    if (content.length == 0) {
        return false;
    }
    size_t position = 0;
    while (position < content.length && content.data[position] != '\n') {
        ++position;
    }
    line.data = content.data;
    line.length = position;
    if (position < content.length) {
        // 跳过换行符
        ++position;
    }
    content.data += position;
    content.length -= position;
    return true;
}

// 复制文本到 arena 并补齐结尾的 0；内存不足返回 false
bool CopyText(Base::Arena& arena, Base::TextView text, Base::TextView& output)
{
    if (text.length == SIZE_MAX) {
        return false;
    }
    char* copy = static_cast<char*>(arena.Allocate(text.length + 1, 1));
    if (copy == nullptr) {
        return false;
    }
    if (text.length > 0) {
        memcpy(copy, text.data, text.length);
    }
    copy[text.length] = '\0';
    output.data = copy;
    output.length = text.length;
    return true;
}

// 读取文件到调用者的缓冲；超长时保留已读部分并当作成功
Base::Status ReadContent(const char* path, Base::TextBuffer& buffer)
{
    const Base::Status readStatus = ReadFile(path, buffer);
    if (!readStatus.IsOk() && readStatus.code != Base::StatusCode::TOO_LARGE) {
        return readStatus;
    }
    return Base::Status::Ok();
}

// stat 记录解析出来的字段
struct StatFields {
    char state;
    int parentId;
    int64_t threadCount;
    uint64_t userTicks;
    uint64_t systemTicks;
    uint64_t startTicks;
    uint64_t virtualBytes;
    int64_t residentPages;
};

// 取字段里指定位置的字符，越界时返回 fallback
char FieldCharacter(Base::TextView field, size_t position, char fallback)
{
    if (position >= field.length) {
        return fallback;
    }
    return field.data[position];
}

// 解析 ')' 之后的空格分隔字段；格式不对返回 false
bool ParseStatRemainder(Base::TextView rest, StatFields& fields)
{
    Base::TextView values[STAT_FIELD_PAD];
    memset(values, 0, sizeof(values));
    size_t fieldCount = 0;
    Base::TextView field;
    while (fieldCount < STAT_FIELD_PAD && NextField(rest, field)) {
        values[fieldCount] = field;
        ++fieldCount;
    }
    if (fieldCount < STAT_FIELD_STATE) {
        return false;
    }
    fields.state = FieldCharacter(values[STAT_FIELD_STATE - 1], 0, '?');

    int64_t parentId = 0;
    if (fieldCount >= STAT_FIELD_PARENT_ID) {
        if (!values[STAT_FIELD_PARENT_ID - 1].ParseInt64(parentId)) {
            return false;
        }
    }
    fields.parentId = static_cast<int>(parentId);

    fields.threadCount = 0;
    if (fieldCount >= STAT_FIELD_THREAD_COUNT) {
        if (!values[STAT_FIELD_THREAD_COUNT - 1].ParseInt64(fields.threadCount)) {
            return false;
        }
    }
    fields.userTicks = 0;
    if (fieldCount >= STAT_FIELD_USER_TICKS) {
        if (!values[STAT_FIELD_USER_TICKS - 1].ParseUint64(fields.userTicks)) {
            return false;
        }
    }
    fields.systemTicks = 0;
    if (fieldCount >= STAT_FIELD_SYSTEM_TICKS) {
        if (!values[STAT_FIELD_SYSTEM_TICKS - 1].ParseUint64(fields.systemTicks)) {
            return false;
        }
    }
    fields.startTicks = 0;
    if (fieldCount >= STAT_FIELD_START_TICKS) {
        if (!values[STAT_FIELD_START_TICKS - 1].ParseUint64(fields.startTicks)) {
            return false;
        }
    }
    fields.virtualBytes = 0;
    if (fieldCount >= STAT_FIELD_VIRTUAL_BYTES) {
        if (!values[STAT_FIELD_VIRTUAL_BYTES - 1].ParseUint64(fields.virtualBytes)) {
            return false;
        }
    }
    fields.residentPages = 0;
    if (fieldCount >= STAT_FIELD_RESIDENT_PAGES) {
        if (!values[STAT_FIELD_RESIDENT_PAGES - 1].ParseInt64(fields.residentPages)) {
            return false;
        }
    }
    return true;
}

// 读取一个进程的 stat 记录；outOfMemory 在结果内存不足时置 true
Base::Status ReadProcessStat(Base::Arena& arena, const char* procRoot, int processId, ProcessInfo& process, bool& outOfMemory)
{
    outOfMemory = false;
    char pidText[TEMP_TEXT_BYTES];
    const int pidWritten = snprintf(pidText, sizeof(pidText), "%d", processId);
    if (pidWritten <= 0 || static_cast<size_t>(pidWritten) >= sizeof(pidText)) {
        return UnexpectedFormat();
    }
    char path[PATH_BYTES];
    if (!BuildPath(path, sizeof(path), procRoot, pidText, "stat")) {
        return ProcessNotFound();
    }
    // 内容缓冲由本函数持有，在返回前一直有效
    Base::Arena contentArena(CONTENT_CHUNK_BYTES, CONTENT_MAX_BYTES);
    Base::TextBuffer contentBuffer(contentArena, CONTENT_LIMIT);
    const Base::Status readStatus = ReadContent(path, contentBuffer);
    if (!readStatus.IsOk()) {
        // 进程不存在，或进程刚退出时读取报错（ESRCH）都当作不存在
        if (readStatus.code == Base::StatusCode::NOT_FOUND
            || readStatus.code == Base::StatusCode::UNAVAILABLE) {
            return ProcessNotFound();
        }
        return readStatus;
    }
    const Base::TextView content = contentBuffer.View();

    // 进程名在第一个 '(' 和最后一个 ')' 之间，可以含空格和括号
    size_t openPosition = 0;
    bool foundOpen = false;
    for (size_t index = 0; index < content.length; ++index) {
        if (content.data[index] == '(') {
            openPosition = index;
            foundOpen = true;
            break;
        }
    }
    if (!foundOpen) {
        return UnexpectedFormat();
    }
    size_t closePosition = 0;
    bool foundClose = false;
    for (size_t index = openPosition; index < content.length; ++index) {
        if (content.data[index] == ')') {
            closePosition = index;
            foundClose = true;
        }
    }
    if (!foundClose || closePosition <= openPosition) {
        return UnexpectedFormat();
    }
    const size_t nameStart = openPosition + 1;
    Base::TextView nameText;
    nameText.data = content.data + nameStart;
    nameText.length = closePosition - nameStart;
    Base::TextView nameCopy;
    if (!CopyText(arena, nameText, nameCopy)) {
        outOfMemory = true;
        return OutOfMemory();
    }

    // ')' 之后紧跟空格，后面的字段按空格分隔
    Base::TextView rest;
    rest.data = content.data + closePosition + 1;
    rest.length = content.length - closePosition - 1;
    StatFields fields;
    memset(&fields, 0, sizeof(fields));
    if (!ParseStatRemainder(rest, fields)) {
        return UnexpectedFormat();
    }

    // 常驻内存按页数换算，负数当作 0
    uint64_t residentBytes = 0;
    if (fields.residentPages > 0) {
        const uint64_t residentPages = static_cast<uint64_t>(fields.residentPages);
        const uint64_t pageSize = static_cast<uint64_t>(sysconf(_SC_PAGESIZE));
        if (residentPages == 0 || pageSize <= UINT64_MAX / residentPages) {
            residentBytes = residentPages * pageSize;
        } else {
            residentBytes = UINT64_MAX;
        }
    }
    if (fields.userTicks > UINT64_MAX - fields.systemTicks) {
        return UnexpectedFormat();
    }

    process.processId = processId;
    process.parentId = fields.parentId;
    process.name = nameCopy;
    process.state = fields.state;
    process.threadCount = fields.threadCount;
    process.residentBytes = residentBytes;
    process.virtualBytes = fields.virtualBytes;
    process.cpuTicks = fields.userTicks + fields.systemTicks;
    process.startTicks = fields.startTicks;
    return Base::Status::Ok();
}

// 进程号排序用的比较函数，供 qsort 使用
int CompareProcessInfo(const void* left, const void* right)
{
    const ProcessInfo* leftInfo = static_cast<const ProcessInfo*>(left);
    const ProcessInfo* rightInfo = static_cast<const ProcessInfo*>(right);
    if (leftInfo->processId < rightInfo->processId) {
        return -1;
    }
    if (leftInfo->processId > rightInfo->processId) {
        return 1;
    }
    return 0;
}

// 描述符编号排序用的比较函数，供 qsort 使用
int CompareDescriptorNumber(const void* left, const void* right)
{
    const int leftNumber = *static_cast<const int*>(left);
    const int rightNumber = *static_cast<const int*>(right);
    if (leftNumber < rightNumber) {
        return -1;
    }
    if (leftNumber > rightNumber) {
        return 1;
    }
    return 0;
}

// 目录项名是否全是数字；是的话写出数值
bool ParseDirectoryItemNumber(const char* name, uint64_t& number)
{
    const size_t length = strlen(name);
    if (length == 0) {
        return false;
    }
    uint64_t value = 0;
    for (size_t index = 0; index < length; ++index) {
        const char current = name[index];
        if (current < '0' || current > '9') {
            return false;
        }
        value = value * 10 + static_cast<uint64_t>(current - '0');
    }
    number = value;
    return true;
}

// 解析十六进制数，不支持 0x 前缀
bool ParseHexValue(Base::TextView text, uint64_t& value)
{
    if (text.length == 0 || text.length > 16) {
        return false;
    }
    uint64_t result = 0;
    for (size_t index = 0; index < text.length; ++index) {
        const char current = text.data[index];
        uint64_t digit = 0;
        if (current >= '0' && current <= '9') {
            digit = static_cast<uint64_t>(current - '0');
        } else if (current >= 'a' && current <= 'f') {
            digit = static_cast<uint64_t>(current - 'a') + 10;
        } else if (current >= 'A' && current <= 'F') {
            digit = static_cast<uint64_t>(current - 'A') + 10;
        } else {
            return false;
        }
        result = (result << 4) | digit;
    }
    value = result;
    return true;
}

// 把主机字节序的 32 位地址按内存里的字节写成网络序
void SaveNetworkBytes(uint32_t hostValue, unsigned char* output)
{
    memcpy(output, &hostValue, IPV4_BYTES);
}

// 解析端口表里的 "地址:端口" 字段；地址为十六进制数字，端口为普通十六进制数
bool ParseSocketEndpoint(Base::TextView endpoint, bool isIPv6, unsigned char* addressBytes, uint16_t& port)
{
    size_t colonPosition = 0;
    bool foundColon = false;
    for (size_t index = 0; index < endpoint.length; ++index) {
        if (endpoint.data[index] == ':') {
            colonPosition = index;
            foundColon = true;
            break;
        }
    }
    if (!foundColon) {
        return false;
    }
    const Base::TextView addressText = endpoint.Slice(0, colonPosition);
    const Base::TextView portText = endpoint.Slice(colonPosition + 1, endpoint.length - colonPosition - 1);
    uint64_t portValue = 0;
    if (!ParseHexValue(portText, portValue) || portValue > 0xFFFFULL) {
        return false;
    }
    port = static_cast<uint16_t>(portValue);

    if (!isIPv6) {
        uint64_t addressValue = 0;
        if (addressText.length != IPV4_HEX_DIGITS || !ParseHexValue(addressText, addressValue)) {
            return false;
        }
        SaveNetworkBytes(static_cast<uint32_t>(addressValue), addressBytes);
        return true;
    }
    if (addressText.length != IPV6_HEX_DIGITS) {
        return false;
    }
    for (size_t group = 0; group < IPV6_GROUP_COUNT; ++group) {
        const Base::TextView groupText = addressText.Slice(group * IPV4_HEX_DIGITS, IPV4_HEX_DIGITS);
        uint64_t groupValue = 0;
        if (!ParseHexValue(groupText, groupValue) || groupValue > HEX_GROUP_MASK) {
            return false;
        }
        SaveNetworkBytes(static_cast<uint32_t>(groupValue), addressBytes + group * IPV4_BYTES);
    }
    return true;
}

// 只取端口字段，地址忽略
bool ParseSocketPort(Base::TextView endpoint, uint16_t& port)
{
    size_t colonPosition = 0;
    bool foundColon = false;
    for (size_t index = 0; index < endpoint.length; ++index) {
        if (endpoint.data[index] == ':') {
            colonPosition = index;
            foundColon = true;
            break;
        }
    }
    if (!foundColon) {
        return false;
    }
    const Base::TextView portText = endpoint.Slice(colonPosition + 1, endpoint.length - colonPosition - 1);
    uint64_t portValue = 0;
    if (!ParseHexValue(portText, portValue) || portValue > 0xFFFFULL) {
        return false;
    }
    port = static_cast<uint16_t>(portValue);
    return true;
}

// 读取一个端口表文件，把符合条件的套接字追加到数组
Base::Status ReadSocketTable(Base::Arena& arena, const char* procRoot, const char* protocol, bool isIPv6, bool requireZeroRemotePort, const char* wantedState, Base::Array<ListeningSocket>& sockets)
{
    char path[PATH_BYTES];
    if (!BuildPath(path, sizeof(path), procRoot, "net", protocol)) {
        return Base::Status::Ok();
    }
    LineReader reader;
    const Base::Status openStatus = reader.Open(path);
    if (!openStatus.IsOk()) {
        // 文件不存在时跳过
        if (openStatus.code == Base::StatusCode::NOT_FOUND) {
            return Base::Status::Ok();
        }
        return openStatus;
    }

    bool firstLine = true;
    Base::TextView line;
    while (reader.Next(line)) {
        if (firstLine) {
            // 第一行是标题
            firstLine = false;
            continue;
        }
        if (sockets.Count() >= MAX_LISTENING_SOCKETS) {
            break;
        }
        Base::TextView fields[SOCKET_FIELD_COUNT];
        memset(fields, 0, sizeof(fields));
        size_t fieldCount = 0;
        Base::TextView remaining = line;
        Base::TextView field;
        while (fieldCount < SOCKET_FIELD_COUNT && NextField(remaining, field)) {
            fields[fieldCount] = field;
            ++fieldCount;
        }
        if (fieldCount < SOCKET_FIELD_COUNT) {
            continue;
        }
        if (!fields[SOCKET_FIELD_STATE - 1].Equals(Base::TextView::FromCString(wantedState))) {
            continue;
        }
        if (requireZeroRemotePort) {
            uint16_t remotePort = 0;
            if (!ParseSocketPort(fields[SOCKET_FIELD_REMOTE - 1], remotePort)) {
                continue;
            }
            if (remotePort != 0) {
                continue;
            }
        }
        unsigned char addressBytes[16];
        uint16_t port = 0;
        if (!ParseSocketEndpoint(fields[SOCKET_FIELD_LOCAL - 1], isIPv6, addressBytes, port)) {
            continue;
        }
        uint64_t inode = 0;
        if (!fields[SOCKET_FIELD_INODE - 1].ParseUint64(inode)) {
            continue;
        }
        char addressText[ADDRESS_TEXT_BYTES];
        memset(addressText, 0, sizeof(addressText));
        const int addressFamily = isIPv6 ? AF_INET6 : AF_INET;
        if (inet_ntop(addressFamily, addressBytes, addressText, sizeof(addressText)) == nullptr) {
            continue;
        }
        Base::TextView addressCopy;
        if (!CopyText(arena, Base::TextView::FromCString(addressText), addressCopy)) {
            return OutOfMemory();
        }
        ListeningSocket socketEntry;
        socketEntry.protocol = protocol;
        socketEntry.address = addressCopy;
        socketEntry.port = port;
        socketEntry.inode = inode;
        const Base::Status pushStatus = sockets.Push(socketEntry);
        if (!pushStatus.IsOk()) {
            return OutOfMemory();
        }
    }
    return Base::Status::Ok();
}

// 把 kB 换算成字节，溢出时截到最大值
uint64_t KilobytesToBytes(uint64_t kilobytes)
{
    if (kilobytes > UINT64_MAX / 1024) {
        return UINT64_MAX;
    }
    return kilobytes * 1024;
}

// 解析负载里的一个小数，结果单位为百分之一
bool ParseLoadValue(Base::TextView field, int64_t& value)
{
    size_t dotPosition = 0;
    bool foundDot = false;
    for (size_t index = 0; index < field.length; ++index) {
        if (field.data[index] == '.') {
            dotPosition = index;
            foundDot = true;
            break;
        }
    }
    const Base::TextView wholeText = foundDot ? field.Slice(0, dotPosition) : field;
    uint64_t whole = 0;
    if (!wholeText.ParseUint64(whole) || whole > static_cast<uint64_t>(INT64_MAX) / 100) {
        return false;
    }
    uint64_t fraction = 0;
    if (foundDot) {
        for (size_t index = 0; index < LOAD_FRACTION_DIGITS; ++index) {
            const size_t position = dotPosition + 1 + index;
            char digit = '0';
            if (position < field.length) {
                const char current = field.data[position];
                if (current < '0' || current > '9') {
                    return false;
                }
                digit = current;
            }
            fraction = fraction * 10 + static_cast<uint64_t>(digit - '0');
        }
    }
    value = static_cast<int64_t>(whole * 100 + fraction);
    return true;
}

}

Base::Status ReadProcess(Base::Arena& arena, const char* procRoot, int processId, ProcessInfo& process)
{
    if (processId < 1) {
        return InvalidProcessId();
    }
    bool outOfMemory = false;
    return ReadProcessStat(arena, procRoot, processId, process, outOfMemory);
}

Base::Status ListProcesses(Base::Arena& arena, const char* procRoot, Base::Array<ProcessInfo>& processes)
{
    if (procRoot == nullptr) {
        return ProcessNotFound();
    }
    DIR* directory = opendir(procRoot);
    if (directory == nullptr) {
        return Base::Status::Fail(Base::StatusCode::UNAVAILABLE, CANNOT_READ_MESSAGE);
    }
    for (;;) {
        struct dirent* entry = readdir(directory);
        if (entry == nullptr) {
            break;
        }
        if (strcmp(entry->d_name, ".") == 0 || strcmp(entry->d_name, "..") == 0) {
            continue;
        }
        const size_t nameLength = strlen(entry->d_name);
        if (nameLength == 0 || nameLength > MAX_PROCESS_ID_DIGITS) {
            continue;
        }
        uint64_t number = 0;
        if (!ParseDirectoryItemNumber(entry->d_name, number) || number > MAX_PROCESS_ID_VALUE) {
            continue;
        }
        ProcessInfo process;
        memset(&process, 0, sizeof(process));
        bool outOfMemory = false;
        const Base::Status status = ReadProcessStat(arena, procRoot, static_cast<int>(number), process, outOfMemory);
        if (!status.IsOk()) {
            if (outOfMemory) {
                // 只有内存不足才让整个函数失败
                closedir(directory);
                return OutOfMemory();
            }
            // 读取过程中消失、无权限或内容不可读的进程都跳过
            continue;
        }
        const Base::Status pushStatus = processes.Push(process);
        if (!pushStatus.IsOk()) {
            closedir(directory);
            return OutOfMemory();
        }
    }
    closedir(directory);

    const size_t count = processes.Count();
    if (count > 1) {
        // 元素在内存池中连续存放，按下标取首地址后用 qsort 排序
        qsort(&processes.At(0), count, sizeof(ProcessInfo), CompareProcessInfo);
    }
    return Base::Status::Ok();
}

Base::Status ReadCommandLine(Base::Arena& arena, const char* procRoot, int processId, Base::Array<Base::TextView>& arguments)
{
    if (processId < 1) {
        return InvalidProcessId();
    }
    char pidText[TEMP_TEXT_BYTES];
    const int pidWritten = snprintf(pidText, sizeof(pidText), "%d", processId);
    if (pidWritten <= 0 || static_cast<size_t>(pidWritten) >= sizeof(pidText)) {
        return UnexpectedFormat();
    }
    char path[PATH_BYTES];
    if (!BuildPath(path, sizeof(path), procRoot, pidText, "cmdline")) {
        return ProcessNotFound();
    }
    // 命令行有自己的上限，内容缓冲由本函数持有
    Base::Arena contentArena(CONTENT_CHUNK_BYTES, CONTENT_MAX_BYTES);
    Base::TextBuffer contentBuffer(contentArena, COMMAND_LINE_LIMIT);
    const Base::Status readStatus = ReadContent(path, contentBuffer);
    if (!readStatus.IsOk()) {
        return readStatus;
    }
    const Base::TextView content = contentBuffer.View();
    if (content.length == 0) {
        // 内核线程没有参数
        return Base::Status::Ok();
    }

    size_t start = 0;
    for (size_t index = 0; index < content.length; ++index) {
        if (content.data[index] != '\0') {
            continue;
        }
        Base::TextView argument;
        argument.data = content.data + start;
        argument.length = index - start;
        Base::TextView argumentCopy;
        if (!CopyText(arena, argument, argumentCopy)) {
            return OutOfMemory();
        }
        const Base::Status pushStatus = arguments.Push(argumentCopy);
        if (!pushStatus.IsOk()) {
            return OutOfMemory();
        }
        start = index + 1;
    }
    // 结尾没有 0 字节时最后一段也是一个参数；末尾的 0 不产生空参数
    if (start < content.length) {
        Base::TextView argument;
        argument.data = content.data + start;
        argument.length = content.length - start;
        Base::TextView argumentCopy;
        if (!CopyText(arena, argument, argumentCopy)) {
            return OutOfMemory();
        }
        const Base::Status pushStatus = arguments.Push(argumentCopy);
        if (!pushStatus.IsOk()) {
            return OutOfMemory();
        }
    }
    return Base::Status::Ok();
}

Base::Status ReadMemoryInfo(const char* procRoot, MemoryInfo& memory)
{
    memset(&memory, 0, sizeof(memory));
    char path[PATH_BYTES];
    if (!BuildPath(path, sizeof(path), procRoot, "meminfo", nullptr)) {
        return ProcessNotFound();
    }
    // 内容缓冲由本函数持有
    Base::Arena contentArena(CONTENT_CHUNK_BYTES, CONTENT_MAX_BYTES);
    Base::TextBuffer contentBuffer(contentArena, CONTENT_LIMIT);
    const Base::Status readStatus = ReadContent(path, contentBuffer);
    if (!readStatus.IsOk()) {
        return readStatus;
    }
    const Base::TextView content = contentBuffer.View();

    bool hasTotal = false;
    bool hasAvailable = false;
    Base::TextView remaining = content;
    Base::TextView line;
    while (NextLine(remaining, line)) {
        Base::TextView key;
        Base::TextView rest = line;
        if (!NextField(rest, key) || key.length == 0 || key.data[key.length - 1] != ':') {
            continue;
        }
        const Base::TextView name = key.Slice(0, key.length - 1);
        Base::TextView valueText;
        if (!NextField(rest, valueText)) {
            continue;
        }
        uint64_t value = 0;
        if (!valueText.ParseUint64(value)) {
            continue;
        }
        const uint64_t bytes = KilobytesToBytes(value);
        if (name.Equals(Base::TextView::FromCString("MemTotal"))) {
            memory.totalBytes = bytes;
            hasTotal = true;
        } else if (name.Equals(Base::TextView::FromCString("MemFree"))) {
            memory.freeBytes = bytes;
        } else if (name.Equals(Base::TextView::FromCString("MemAvailable"))) {
            memory.availableBytes = bytes;
            hasAvailable = true;
        } else if (name.Equals(Base::TextView::FromCString("Buffers"))) {
            memory.bufferBytes = bytes;
        } else if (name.Equals(Base::TextView::FromCString("Cached"))) {
            memory.cachedBytes = bytes;
        } else if (name.Equals(Base::TextView::FromCString("SwapTotal"))) {
            memory.swapTotalBytes = bytes;
        } else if (name.Equals(Base::TextView::FromCString("SwapFree"))) {
            memory.swapFreeBytes = bytes;
        }
    }
    if (!hasTotal) {
        return UnexpectedFormat();
    }
    if (!hasAvailable) {
        // 没有 MemAvailable 时用空闲、缓冲与缓存之和估计
        uint64_t available = memory.freeBytes;
        if (available <= UINT64_MAX - memory.bufferBytes) {
            available += memory.bufferBytes;
        }
        if (available <= UINT64_MAX - memory.cachedBytes) {
            available += memory.cachedBytes;
        }
        memory.availableBytes = available;
    }
    return Base::Status::Ok();
}

Base::Status ReadCpuTimes(const char* procRoot, CpuTimes& times)
{
    memset(&times, 0, sizeof(times));
    char path[PATH_BYTES];
    if (!BuildPath(path, sizeof(path), procRoot, "stat", nullptr)) {
        return ProcessNotFound();
    }
    // /proc/stat 用更大的上限，内容缓冲由本函数持有
    Base::Arena contentArena(STAT_CHUNK_BYTES, STAT_MAX_BYTES);
    Base::TextBuffer contentBuffer(contentArena, STAT_LIMIT);
    const Base::Status readStatus = ReadContent(path, contentBuffer);
    if (!readStatus.IsOk()) {
        return readStatus;
    }
    const Base::TextView content = contentBuffer.View();

    bool hasSummary = false;
    int coreCount = 0;
    const Base::TextView cpuPrefix = Base::TextView::FromCString("cpu");
    Base::TextView remaining = content;
    Base::TextView line;
    while (NextLine(remaining, line)) {
        Base::TextView firstField;
        Base::TextView rest = line;
        if (!NextField(rest, firstField)) {
            continue;
        }
        if (!firstField.StartsWith(cpuPrefix)) {
            continue;
        }
        if (firstField.length == cpuPrefix.length) {
            // 汇总行 "cpu" 后跟各项累计时间
            if (hasSummary) {
                continue;
            }
            uint64_t fields[CPU_LINE_FIELD_COUNT];
            memset(fields, 0, sizeof(fields));
            size_t fieldCount = 0;
            Base::TextView field;
            while (fieldCount < CPU_LINE_FIELD_COUNT && NextField(rest, field)) {
                if (!field.ParseUint64(fields[fieldCount])) {
                    return UnexpectedFormat();
                }
                ++fieldCount;
            }
            if (fieldCount < CPU_LINE_FIELD_COUNT) {
                return UnexpectedFormat();
            }
            uint64_t total = 0;
            for (size_t index = 0; index < CPU_LINE_FIELD_COUNT; ++index) {
                if (total > UINT64_MAX - fields[index]) {
                    return UnexpectedFormat();
                }
                total += fields[index];
            }
            const uint64_t idleTick = fields[CPU_LINE_IDLE_FIELD - 1];
            const uint64_t ioWaitTick = fields[CPU_LINE_IOWAIT_FIELD - 1];
            if (idleTick > UINT64_MAX - ioWaitTick) {
                return UnexpectedFormat();
            }
            times.totalTicks = total;
            times.idleTicks = idleTick + ioWaitTick;
            hasSummary = true;
            continue;
        }
        // "cpu" 加数字的行是每个核的统计
        bool allDigits = true;
        for (size_t index = cpuPrefix.length; index < firstField.length; ++index) {
            const char current = firstField.data[index];
            if (current < '0' || current > '9') {
                allDigits = false;
                break;
            }
        }
        if (allDigits) {
            ++coreCount;
        }
    }
    if (!hasSummary) {
        return UnexpectedFormat();
    }
    if (coreCount < 1) {
        coreCount = 1;
    }
    times.coreCount = coreCount;
    return Base::Status::Ok();
}

Base::Status ReadLoad(const char* procRoot, LoadInfo& load)
{
    memset(&load, 0, sizeof(load));
    char path[PATH_BYTES];
    if (!BuildPath(path, sizeof(path), procRoot, "loadavg", nullptr)) {
        return ProcessNotFound();
    }
    // 内容缓冲由本函数持有
    Base::Arena contentArena(CONTENT_CHUNK_BYTES, CONTENT_MAX_BYTES);
    Base::TextBuffer contentBuffer(contentArena, CONTENT_LIMIT);
    const Base::Status readStatus = ReadContent(path, contentBuffer);
    if (!readStatus.IsOk()) {
        return readStatus;
    }
    const Base::TextView content = contentBuffer.View();
    Base::TextView remaining = content;
    Base::TextView fields[3];
    for (size_t index = 0; index < 3; ++index) {
        if (!NextField(remaining, fields[index])) {
            return UnexpectedFormat();
        }
    }
    int64_t values[3];
    for (size_t index = 0; index < 3; ++index) {
        if (!ParseLoadValue(fields[index], values[index])) {
            return UnexpectedFormat();
        }
    }
    load.oneMinute = values[0];
    load.fiveMinutes = values[1];
    load.fifteenMinutes = values[2];
    return Base::Status::Ok();
}

Base::Status ReadUptimeMs(const char* procRoot, int64_t& uptimeMs)
{
    uptimeMs = 0;
    char path[PATH_BYTES];
    if (!BuildPath(path, sizeof(path), procRoot, "uptime", nullptr)) {
        return ProcessNotFound();
    }
    // 内容缓冲由本函数持有
    Base::Arena contentArena(CONTENT_CHUNK_BYTES, CONTENT_MAX_BYTES);
    Base::TextBuffer contentBuffer(contentArena, CONTENT_LIMIT);
    const Base::Status readStatus = ReadContent(path, contentBuffer);
    if (!readStatus.IsOk()) {
        return readStatus;
    }
    const Base::TextView content = contentBuffer.View();
    Base::TextView remaining = content;
    Base::TextView secondsField;
    if (!NextField(remaining, secondsField)) {
        return UnexpectedFormat();
    }
    size_t dotPosition = 0;
    bool foundDot = false;
    for (size_t index = 0; index < secondsField.length; ++index) {
        if (secondsField.data[index] == '.') {
            dotPosition = index;
            foundDot = true;
            break;
        }
    }
    const Base::TextView wholeText = foundDot ? secondsField.Slice(0, dotPosition) : secondsField;
    uint64_t wholeSeconds = 0;
    if (!wholeText.ParseUint64(wholeSeconds)) {
        return UnexpectedFormat();
    }
    // 小数部分只取前三位毫秒
    uint64_t milliseconds = 0;
    if (foundDot) {
        for (size_t index = 0; index < 3; ++index) {
            const size_t position = dotPosition + 1 + index;
            char digit = '0';
            if (position < secondsField.length) {
                const char current = secondsField.data[position];
                if (current < '0' || current > '9') {
                    return UnexpectedFormat();
                }
                digit = current;
            }
            milliseconds = milliseconds * 10 + static_cast<uint64_t>(digit - '0');
        }
    }
    if (wholeSeconds > static_cast<uint64_t>(INT64_MAX) / 1000) {
        return UnexpectedFormat();
    }
    const uint64_t wholeMs = wholeSeconds * 1000;
    if (wholeMs > static_cast<uint64_t>(INT64_MAX) - milliseconds) {
        return UnexpectedFormat();
    }
    uptimeMs = static_cast<int64_t>(wholeMs + milliseconds);
    return Base::Status::Ok();
}

Base::Status ListListeningSockets(Base::Arena& arena, const char* procRoot, Base::Array<ListeningSocket>& sockets)
{
    for (size_t index = 0; index < 4; ++index) {
        const bool isIPv6 = index == 1 || index == 3;
        // tcp 与 tcp6 只看监听状态；udp 与 udp6 只看已绑定且对端端口为 0 的
        const bool isUdp = index >= 2;
        const char* const wantedState = isUdp ? UDP_BOUND_STATE : TCP_LISTEN_STATE;
        const Base::Status status = ReadSocketTable(arena, procRoot, PROTOCOL_NAMES[index], isIPv6, isUdp, wantedState, sockets);
        if (!status.IsOk()) {
            return status;
        }
    }
    return Base::Status::Ok();
}

Base::Status ListDescriptors(Base::Arena& arena, const char* procRoot, int processId, size_t maximumCount, Base::Array<OpenDescriptor>& descriptors, size_t& totalCount)
{
    totalCount = 0;
    if (processId < 1) {
        return InvalidProcessId();
    }
    char pidText[TEMP_TEXT_BYTES];
    const int pidWritten = snprintf(pidText, sizeof(pidText), "%d", processId);
    if (pidWritten <= 0 || static_cast<size_t>(pidWritten) >= sizeof(pidText)) {
        return UnexpectedFormat();
    }
    char directoryPath[PATH_BYTES];
    if (!BuildPath(directoryPath, sizeof(directoryPath), procRoot, pidText, "fd")) {
        return ProcessNotFound();
    }
    DIR* directory = opendir(directoryPath);
    if (directory == nullptr) {
        const int errorNumber = errno;
        if (errorNumber == ENOENT) {
            return ProcessNotFound();
        }
        if (errorNumber == EACCES) {
            return Base::Status::Fail(Base::StatusCode::PERMISSION_DENIED, PERMISSION_DENIED_MESSAGE);
        }
        return Base::Status::Fail(Base::StatusCode::UNAVAILABLE, CANNOT_READ_MESSAGE);
    }
    // 目录保持打开，用 readlinkat 按目录描述符读取链接目标
    const int directoryDescriptor = dirfd(directory);
    if (directoryDescriptor < 0) {
        closedir(directory);
        return Base::Status::Fail(Base::StatusCode::UNAVAILABLE, CANNOT_READ_MESSAGE);
    }

    // 先收集全部编号，按数值升序排序后再取前 maximumCount 个读取目标
    Base::Array<int> numbers(arena);
    for (;;) {
        struct dirent* entry = readdir(directory);
        if (entry == nullptr) {
            break;
        }
        if (strcmp(entry->d_name, ".") == 0 || strcmp(entry->d_name, "..") == 0) {
            continue;
        }
        uint64_t number = 0;
        if (!ParseDirectoryItemNumber(entry->d_name, number)) {
            continue;
        }
        if (number > static_cast<uint64_t>(INT32_MAX)) {
            continue;
        }
        const Base::Status pushStatus = numbers.Push(static_cast<int>(number));
        if (!pushStatus.IsOk()) {
            closedir(directory);
            return OutOfMemory();
        }
    }
    const size_t count = numbers.Count();
    if (count > 1) {
        qsort(&numbers.At(0), count, sizeof(int), CompareDescriptorNumber);
    }
    totalCount = count;

    const size_t limit = count < maximumCount ? count : maximumCount;
    for (size_t index = 0; index < limit; ++index) {
        const int number = numbers.At(index);
        char numberText[TEMP_TEXT_BYTES];
        const int numberWritten = snprintf(numberText, sizeof(numberText), "%d", number);
        if (numberWritten <= 0 || static_cast<size_t>(numberWritten) >= sizeof(numberText)) {
            continue;
        }
        char linkBuffer[LINK_BUFFER_BYTES];
        const ssize_t linkLength = readlinkat(directoryDescriptor, numberText, linkBuffer, sizeof(linkBuffer));
        // 链接读不到时跳过，例如进程已退出或没有权限
        if (linkLength <= 0 || static_cast<size_t>(linkLength) >= sizeof(linkBuffer)) {
            continue;
        }
        Base::TextView target;
        target.data = linkBuffer;
        target.length = static_cast<size_t>(linkLength);
        Base::TextView targetCopy;
        if (!CopyText(arena, target, targetCopy)) {
            closedir(directory);
            return OutOfMemory();
        }
        OpenDescriptor descriptor;
        descriptor.number = number;
        descriptor.target = targetCopy;
        const Base::Status pushStatus = descriptors.Push(descriptor);
        if (!pushStatus.IsOk()) {
            closedir(directory);
            return OutOfMemory();
        }
    }
    closedir(directory);
    return Base::Status::Ok();
}

bool ParseSocketInode(Base::TextView target, uint64_t& inode)
{
    const Base::TextView prefix = Base::TextView::FromCString("socket:[");
    if (!target.StartsWith(prefix)) {
        return false;
    }
    if (target.length < prefix.length + 2) {
        return false;
    }
    if (target.data[target.length - 1] != ']') {
        return false;
    }
    const Base::TextView digits = target.Slice(prefix.length, target.length - prefix.length - 1);
    if (digits.length == 0) {
        return false;
    }
    uint64_t value = 0;
    if (!digits.ParseUint64(value)) {
        return false;
    }
    inode = value;
    return true;
}

}
