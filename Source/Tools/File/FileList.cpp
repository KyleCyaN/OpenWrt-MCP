// file_list 工具：按层列出目录里的文件、子目录和链接，并标出受保护的位置。
// SPDX-License-Identifier: GPL-3.0-only

#include "Tools/ToolSupport.h"
#include "Tools/Tool.h"

#include "Base/Arena.h"
#include "Base/Array.h"
#include "Base/Status.h"
#include "Base/TextView.h"
#include "Json/JsonValue.h"
#include "Json/JsonWriter.h"
#include "Policy/PathGuard.h"
#include "Policy/Redactor.h"
#include "System/Clock.h"

#include <dirent.h>
#include <errno.h>
#include <fcntl.h>
#include <stddef.h>
#include <stdint.h>
#include <stdio.h>
#include <string.h>
#include <sys/stat.h>
#include <sys/types.h>
#include <time.h>
#include <unistd.h>

namespace Tools::FileList {

namespace {
// 允许的参数名
const char* const PATH_ARGUMENT = "path";
const char* const DEPTH_ARGUMENT = "depth";
const char* const LIMIT_ARGUMENT = "limit";
const char* const ARGUMENT_NAMES[] = {PATH_ARGUMENT, DEPTH_ARGUMENT, LIMIT_ARGUMENT};
const size_t ARGUMENT_NAME_COUNT = sizeof(ARGUMENT_NAMES) / sizeof(ARGUMENT_NAMES[0]);

// 参数范围与默认值
const size_t PATH_ARGUMENT_MAX_BYTES = 4095;
const int64_t MIN_DEPTH = 1;
const int64_t MAX_DEPTH = 4;
const int64_t DEFAULT_DEPTH = 1;
const int64_t MIN_LIMIT = 1;
const int64_t MAX_LIMIT = 1000;
const int64_t DEFAULT_LIMIT = 200;

// 遍历上限：每个目录最多收集的名字数、单条路径的最大字节数、检查期限的间隔
const size_t MAX_NAMES_PER_DIRECTORY = 5000;
const size_t MAX_PATH_BYTES_LIMIT = 4095;
const size_t DEADLINE_CHECK_INTERVAL = 256;

// 设备文本累计字节数的上限
const size_t MAX_DEVICE_TEXT_BYTES = 80000;

// 局部内存池的块大小与总量上限
const size_t LOCAL_CHUNK_BYTES = 65536;
const size_t LOCAL_MAX_BYTES = 8388608;

// 每个目录名字列表用的独立内存池的块大小与总量上限
const size_t NAME_CHUNK_BYTES = 16384;
const size_t NAME_MAX_BYTES = 2097152;

// 脱敏失败时写入的文本
const char* const REDACTED_FALLBACK = "***";

// 错误说明
const char* const DEADLINE_REACHED_MESSAGE = "deadline reached";
const char* const PATH_REQUIRED_MESSAGE = "path: required";
const char* const CANNOT_LIST_MESSAGE = "cannot list this directory";

// 符号链接目标的缓冲大小
const size_t LINK_TARGET_BYTES = MAX_PATH_BYTES_LIMIT + 1;

// UTC 时间文本的缓冲大小和格式；按最大的整数位数留足空间，另留结尾的 0
const size_t TIMESTAMP_BUFFER_BYTES = 72;
const char TIMESTAMP_FORMAT[] = "%04d-%02d-%02dT%02d:%02d:%02dZ";

// 时间换算上限
const int64_t MAX_TIMESTAMP_SECONDS = 32503680000;

// 八进制模式文本：4 位
const size_t MODE_TEXT_BYTES = 4;

// 条目类型名称
const char* const TYPE_FILE = "file";
const char* const TYPE_DIRECTORY = "directory";
const char* const TYPE_SYMLINK = "symlink";
const char* const TYPE_FIFO = "fifo";
const char* const TYPE_SOCKET = "socket";
const char* const TYPE_CHARACTER_DEVICE = "character_device";
const char* const TYPE_BLOCK_DEVICE = "block_device";
const char* const TYPE_UNKNOWN = "unknown";

// 输出字段名
const char* const KEY_PATH = "path";
const char* const KEY_PROTECTED = "protected";
const char* const KEY_MOUNT_POINT = "mountPoint";
const char* const KEY_COUNT = "count";
const char* const KEY_TRUNCATED = "truncated";
const char* const KEY_ENTRIES = "entries";
const char* const KEY_TYPE = "type";
const char* const KEY_SIZE_BYTES = "sizeBytes";
const char* const KEY_MODE = "mode";
const char* const KEY_USER_ID = "userId";
const char* const KEY_GROUP_ID = "groupId";
const char* const KEY_MODIFIED = "modified";
const char* const KEY_TARGET = "target";

// 待输出的条目：只收集，等全部遍历完再写结果
struct Entry {
    // 完整路径，普通条目已经脱敏
    Base::TextView path;
    // 条目类型名称
    const char* type;
    // 是否受保护：受保护时只写 path 和 protected
    bool isProtected;
    // file 才有大小
    bool hasSize;
    // 文件大小
    uint64_t sizeBytes;
    // 四位八进制模式文本
    char mode[MODE_TEXT_BYTES + 1];
    // 属主与属组
    uint64_t userId;
    uint64_t groupId;
    // 修改时间文本，换算不出来时不写
    bool hasModified;
    char modified[TIMESTAMP_BUFFER_BYTES];
    // 符号链接目标文本
    bool hasTarget;
    Base::TextView target;
    // 是否是其他挂载点
    bool isMountPoint;
};

// 遍历过程中的共用状态
struct WalkState {
    // 存放脱敏结果、路径拼接和条目列表的局部内存池
    Base::Arena& arena;
    // 收集到的条目数
    size_t count;
    // 条目数上限
    size_t limit;
    // 是否因上限或期限少写了内容
    bool truncated;
    // 累计的设备文本字节数
    size_t textBytes;
    // 起始目录的设备号，其他设备号视为其他挂载点
    dev_t rootDevice;
    // 处理过的条目总数
    size_t processed;
    // 期限时刻
    int64_t deadlineMs;
};

// 累计设备文本字节数，超过上限时返回 false
bool AddTextBytes(WalkState& state, size_t bytes)
{
    if (bytes > MAX_DEVICE_TEXT_BYTES || state.textBytes > MAX_DEVICE_TEXT_BYTES - bytes) {
        return false;
    }
    state.textBytes += bytes;
    return true;
}

// 检查期限，期限内返回 true
bool HasTimeLeft(const WalkState& state)
{
    return state.deadlineMs > System::MonotonicMs();
}

// 把 Unix 秒数换算成 UTC 文本 "YYYY-MM-DDTHH:MM:SSZ"；换算不出来返回 false
bool FormatTimestamp(time_t timestamp, char (&text)[TIMESTAMP_BUFFER_BYTES])
{
    const int64_t seconds = static_cast<int64_t>(timestamp);
    if (seconds < 0 || seconds > MAX_TIMESTAMP_SECONDS) {
        return false;
    }
    struct tm utcTime;
    memset(&utcTime, 0, sizeof(utcTime));
    if (gmtime_r(&timestamp, &utcTime) == nullptr) {
        return false;
    }
    const int written = snprintf(text, TIMESTAMP_BUFFER_BYTES, TIMESTAMP_FORMAT, utcTime.tm_year + 1900,
        utcTime.tm_mon + 1, utcTime.tm_mday, utcTime.tm_hour, utcTime.tm_min, utcTime.tm_sec);
    return written >= 0 && static_cast<size_t>(written) < TIMESTAMP_BUFFER_BYTES;
}

// 把模式格式化成四位八进制文本，如 "0755"；第一位是 setuid、setgid、sticky
void FormatMode(mode_t mode, char (&text)[MODE_TEXT_BYTES + 1])
{
    const unsigned int rawMode = static_cast<unsigned int>(mode) & 07777;
    text[0] = static_cast<char>('0' + static_cast<int>((rawMode >> 9) & 7));
    text[1] = static_cast<char>('0' + static_cast<int>((rawMode >> 6) & 7));
    text[2] = static_cast<char>('0' + static_cast<int>((rawMode >> 3) & 7));
    text[3] = static_cast<char>('0' + static_cast<int>(rawMode & 7));
    text[MODE_TEXT_BYTES] = '\0';
}

// 取条目类型名称
const char* TypeName(mode_t mode)
{
    if (S_ISREG(mode)) {
        return TYPE_FILE;
    }
    if (S_ISDIR(mode)) {
        return TYPE_DIRECTORY;
    }
    if (S_ISLNK(mode)) {
        return TYPE_SYMLINK;
    }
    if (S_ISFIFO(mode)) {
        return TYPE_FIFO;
    }
    if (S_ISSOCK(mode)) {
        return TYPE_SOCKET;
    }
    if (S_ISCHR(mode)) {
        return TYPE_CHARACTER_DEVICE;
    }
    if (S_ISBLK(mode)) {
        return TYPE_BLOCK_DEVICE;
    }
    return TYPE_UNKNOWN;
}

// 路径拼接：在目录路径后面接上名字；根目录时不重复 '/'。内存不足返回 false
bool JoinPath(Base::Arena& arena, Base::TextView directory, Base::TextView name, Base::TextView& result)
{
    const bool needsSeparator = directory.length > 0 && directory.data[directory.length - 1] != '/';
    const size_t separatorBytes = needsSeparator ? 1 : 0;
    if (separatorBytes > SIZE_MAX - directory.length) {
        return false;
    }
    const size_t prefixLength = directory.length + separatorBytes;
    if (prefixLength > SIZE_MAX - name.length || prefixLength + name.length == SIZE_MAX) {
        return false;
    }
    const size_t total = prefixLength + name.length;
    char* buffer = static_cast<char*>(arena.Allocate(total + 1, 1));
    if (buffer == nullptr) {
        return false;
    }
    if (directory.length > 0) {
        memcpy(buffer, directory.data, directory.length);
    }
    size_t position = directory.length;
    if (needsSeparator) {
        buffer[position] = '/';
        position += 1;
    }
    if (name.length > 0) {
        memcpy(buffer + position, name.data, name.length);
    }
    buffer[total] = '\0';
    result.data = buffer;
    result.length = total;
    return true;
}

// 读出符号链接目标并脱敏；读不出来时返回 false，目标过长时得到遮蔽文本
bool ReadLinkTarget(Base::Arena& arena, int directoryDescriptor, const char* nameText, Base::TextView& target)
{
    char linkTarget[LINK_TARGET_BYTES];
    const ssize_t linkLength = readlinkat(directoryDescriptor, nameText, linkTarget, LINK_TARGET_BYTES - 1);
    if (linkLength < 0) {
        return false;
    }
    const size_t length = static_cast<size_t>(linkLength);
    if (length >= LINK_TARGET_BYTES - 1) {
        // 目标达到缓冲上限，可能被截断，只保留遮蔽文本
        target = Base::TextView::FromCString(REDACTED_FALLBACK);
        return true;
    }
    linkTarget[length] = '\0';
    Base::TextView rawTarget;
    rawTarget.data = linkTarget;
    rawTarget.length = length;
    // 先复制到 arena，避免结果指向局部数组 linkTarget
    const Base::TextView copied = Tools::CopyText(arena, rawTarget);
    if (copied.data == nullptr) {
        target = Base::TextView::FromCString(REDACTED_FALLBACK);
        return true;
    }
    Base::TextView redacted;
    const Base::Status redactStatus = Policy::RedactText(arena, copied, redacted);
    if (!redactStatus.IsOk()) {
        target = Base::TextView::FromCString(REDACTED_FALLBACK);
        return true;
    }
    target = redacted;
    return true;
}

// 名字按字节升序比较：first 排在 second 前面时返回 true
bool NameBefore(const Base::TextView& first, const Base::TextView& second)
{
    const size_t commonLength = first.length < second.length ? first.length : second.length;
    if (commonLength > 0) {
        const int compareResult = memcmp(first.data, second.data, commonLength);
        if (compareResult != 0) {
            return compareResult < 0;
        }
    }
    return first.length <= second.length;
}

// 归并排序的合并步骤：把 [start, middle) 和 [middle, end) 合并成排好的顺序
void MergeSorted(Base::Array<Base::TextView>& names, Base::Array<Base::TextView>& scratch, size_t start,
    size_t middle, size_t end)
{
    size_t left = start;
    size_t right = middle;
    size_t output = start;
    while (left < middle && right < end) {
        if (NameBefore(names.At(left), names.At(right))) {
            scratch.At(output) = names.At(left);
            ++left;
        } else {
            scratch.At(output) = names.At(right);
            ++right;
        }
        ++output;
    }
    while (left < middle) {
        scratch.At(output) = names.At(left);
        ++left;
        ++output;
    }
    while (right < end) {
        scratch.At(output) = names.At(right);
        ++right;
        ++output;
    }
    for (size_t index = start; index < end; ++index) {
        names.At(index) = scratch.At(index);
    }
}

// 归并排序：把名字按字节升序排好
void SortNames(Base::Array<Base::TextView>& names, Base::Array<Base::TextView>& scratch, size_t start, size_t end)
{
    if (end - start < 2) {
        return;
    }
    const size_t middle = start + (end - start) / 2;
    SortNames(names, scratch, start, middle);
    SortNames(names, scratch, middle, end);
    MergeSorted(names, scratch, start, middle, end);
}

// 收集一个目录里的名字并排序；名字太多或内存不足时用已经收集到的名字并设 truncated
// 名字、名字的复制和 scratch 都放在这个目录独立的 nameArena 里
Base::Status CollectNames(WalkState& state, DIR* directory, Base::Arena& nameArena,
    Base::Array<Base::TextView>& names)
{
    while (true) {
        errno = 0;
        const struct dirent* entry = readdir(directory);
        if (entry == nullptr) {
            if (errno != 0) {
                // 读目录出错，当作内容不全
                state.truncated = true;
            }
            break;
        }
        const char* entryName = entry->d_name;
        if (strcmp(entryName, ".") == 0 || strcmp(entryName, "..") == 0) {
            continue;
        }
        if (names.Count() >= MAX_NAMES_PER_DIRECTORY) {
            state.truncated = true;
            break;
        }
        Base::TextView nameView;
        nameView.data = entryName;
        nameView.length = strlen(entryName);
        const Base::TextView copied = Tools::CopyText(nameArena, nameView);
        if (copied.data == nullptr) {
            // 名字表的内存不够，保留已经收集到的名字
            state.truncated = true;
            break;
        }
        const Base::Status pushStatus = names.Push(copied);
        if (!pushStatus.IsOk()) {
            state.truncated = true;
            break;
        }
    }
    Base::Array<Base::TextView> scratch(nameArena);
    for (size_t index = 0; index < names.Count(); ++index) {
        const Base::Status pushStatus = scratch.Push(names.At(index));
        if (!pushStatus.IsOk()) {
            return pushStatus;
        }
    }
    SortNames(names, scratch, 0, names.Count());
    return Base::Status::Ok();
}

// 生成一个普通条目的内容
void MakeEntry(const WalkState& state, int directoryDescriptor, const char* nameText, const Base::TextView& fullPath,
    const struct stat& entryStatus, bool isMounted, Entry& entry)
{
    memset(&entry, 0, sizeof(entry));
    entry.path = fullPath;
    entry.type = TypeName(entryStatus.st_mode);
    entry.hasSize = S_ISREG(entryStatus.st_mode);
    const int64_t sizeSigned = static_cast<int64_t>(entryStatus.st_size);
    entry.sizeBytes = sizeSigned > 0 ? static_cast<uint64_t>(sizeSigned) : 0;
    FormatMode(entryStatus.st_mode, entry.mode);
    entry.userId = static_cast<uint64_t>(entryStatus.st_uid);
    entry.groupId = static_cast<uint64_t>(entryStatus.st_gid);
    if (FormatTimestamp(entryStatus.st_mtime, entry.modified)) {
        entry.hasModified = true;
    }
    if (S_ISLNK(entryStatus.st_mode)) {
        Base::TextView target;
        if (ReadLinkTarget(state.arena, directoryDescriptor, nameText, target)) {
            entry.hasTarget = true;
            entry.target = target;
        }
    }
    entry.isMountPoint = isMounted;
}

// 写完一个目录的内容后关闭它的目录流
void FinishDirectory(DIR* directory)
{
    if (directory != nullptr) {
        closedir(directory);
    }
}

// 展开一个子目录：把描述符交给 fdopendir，名字排好后按顺序展开，结束后关闭描述符
Base::Status ExpandDirectory(WalkState& state, int directoryDescriptor, const Base::TextView& realPath,
    Base::Array<Entry>& entries, int64_t depth, int64_t layer);

// 按名字顺序展开一个目录；directoryDescriptor 用来取条目信息，结束时由调用者关闭。
// 名字和 nameText 用的是这个目录的 nameArena，条目内容放进 state.arena
Base::Status ExpandNames(WalkState& state, Base::Arena& nameArena, int directoryDescriptor,
    const Base::TextView& realPath, const Base::Array<Base::TextView>& names, Base::Array<Entry>& entries,
    int64_t depth, int64_t layer)
{
    Base::Status walkStatus = Base::Status::Ok();
    for (size_t index = 0; index < names.Count(); ++index) {
        if (state.count >= state.limit) {
            // 条目数到上限，剩下的不再收集
            state.truncated = true;
            break;
        }
        if (state.processed % DEADLINE_CHECK_INTERVAL == 0 && !HasTimeLeft(state)) {
            // 每 256 个条目检查一次期限，已到期时停止并设 truncated
            state.truncated = true;
            break;
        }
        ++state.processed;

        const Base::TextView name = names.At(index);
        const char* nameText = Tools::CopyCString(nameArena, name);
        if (nameText == nullptr) {
            // 名字表的内存不够，停止收集
            state.truncated = true;
            break;
        }
        Base::TextView fullPath;
        if (!JoinPath(state.arena, realPath, name, fullPath)) {
            state.truncated = true;
            break;
        }
        if (fullPath.length > MAX_PATH_BYTES_LIMIT) {
            // 完整路径超过 4095 字节，跳过并设 truncated
            state.truncated = true;
            continue;
        }

        struct stat entryStatus;
        if (fstatat(directoryDescriptor, nameText, &entryStatus, AT_SYMLINK_NOFOLLOW) != 0) {
            // 取不到信息的条目跳过
            state.truncated = true;
            continue;
        }

        if (Policy::IsProtectedPath(fullPath)) {
            // 受保护的位置只登记，不进入也不读取内容
            if (!AddTextBytes(state, fullPath.length)) {
                state.truncated = true;
                break;
            }
            Entry protectedEntry;
            memset(&protectedEntry, 0, sizeof(protectedEntry));
            protectedEntry.path = fullPath;
            protectedEntry.isProtected = true;
            const Base::Status pushStatus = entries.Push(protectedEntry);
            if (!pushStatus.IsOk()) {
                // 条目列表的内存不够，保留已经收集到的条目
                state.truncated = true;
                break;
            }
            ++state.count;
            continue;
        }

        // 路径是设备文本，写入前先脱敏；失败时写遮蔽文本
        Base::TextView redactedPath;
        const Base::Status redactStatus = Policy::RedactText(state.arena, fullPath, redactedPath);
        if (!redactStatus.IsOk()) {
            redactedPath = Base::TextView::FromCString(REDACTED_FALLBACK);
        }
        if (!AddTextBytes(state, redactedPath.length)) {
            // 设备文本累计到上限，停止加入
            state.truncated = true;
            break;
        }
        const bool isDirectory = S_ISDIR(entryStatus.st_mode);
        const bool isMountPoint = isDirectory && entryStatus.st_dev != state.rootDevice;
        Entry entry;
        MakeEntry(state, directoryDescriptor, nameText, redactedPath, entryStatus, isMountPoint, entry);
        if (entry.hasTarget) {
            if (!AddTextBytes(state, entry.target.length)) {
                entry.hasTarget = false;
            }
        }
        const Base::Status pushStatus = entries.Push(entry);
        if (!pushStatus.IsOk()) {
            // 条目列表的内存不够，保留已经收集到的条目
            state.truncated = true;
            break;
        }
        ++state.count;

        if (!isDirectory || isMountPoint || layer >= depth) {
            continue;
        }
        if (!HasTimeLeft(state)) {
            state.truncated = true;
            break;
        }
        // 不跟随符号链接打开子目录；打不开就跳过内容
        const int childDescriptor
            = openat(directoryDescriptor, nameText, O_RDONLY | O_DIRECTORY | O_NOFOLLOW | O_CLOEXEC);
        if (childDescriptor < 0) {
            state.truncated = true;
            continue;
        }
        const Base::Status childStatus = ExpandDirectory(state, childDescriptor, fullPath, entries, depth, layer + 1);
        if (!childStatus.IsOk()) {
            walkStatus = childStatus;
            break;
        }
    }
    return walkStatus;
}

// 展开一个子目录：把描述符交给 fdopendir，名字排好后按顺序展开，结束后关闭描述符
Base::Status ExpandDirectory(WalkState& state, int directoryDescriptor, const Base::TextView& realPath,
    Base::Array<Entry>& entries, int64_t depth, int64_t layer)
{
    DIR* directory = fdopendir(directoryDescriptor);
    if (directory == nullptr) {
        // fdopendir 失败时描述符仍归调用者，在这里关闭并当作内容不全
        close(directoryDescriptor);
        state.truncated = true;
        return Base::Status::Ok();
    }
    Base::Status walkStatus = Base::Status::Ok();
    {
        // 每个目录的名字放在各自的内存池里，目录一多也不会占用条目所在的内存池
        Base::Arena nameArena(NAME_CHUNK_BYTES, NAME_MAX_BYTES);
        Base::Array<Base::TextView> names(nameArena);
        const Base::Status collectStatus = CollectNames(state, directory, nameArena, names);
        if (!collectStatus.IsOk()) {
            walkStatus = collectStatus;
        } else {
            walkStatus = ExpandNames(state, nameArena, directoryDescriptor, realPath, names, entries, depth, layer);
        }
    }
    FinishDirectory(directory);
    return walkStatus;
}

// 把条目按约定的字段写成 JSON 对象
void WriteEntry(Json::JsonWriter& result, const Entry& entry)
{
    result.BeginObject();
    result.Key(KEY_PATH);
    result.Text(entry.path);
    if (entry.isProtected) {
        result.Key(KEY_PROTECTED);
        result.Bool(true);
        result.EndObject();
        return;
    }
    result.Key(KEY_TYPE);
    result.Text(Base::TextView::FromCString(entry.type));
    if (entry.hasSize) {
        result.Key(KEY_SIZE_BYTES);
        result.Uint64(entry.sizeBytes);
    }
    result.Key(KEY_MODE);
    result.Text(Base::TextView::FromCString(entry.mode));
    result.Key(KEY_USER_ID);
    result.Uint64(entry.userId);
    result.Key(KEY_GROUP_ID);
    result.Uint64(entry.groupId);
    if (entry.hasModified) {
        result.Key(KEY_MODIFIED);
        result.Text(Base::TextView::FromCString(entry.modified));
    }
    if (entry.hasTarget) {
        result.Key(KEY_TARGET);
        result.Text(entry.target);
    }
    if (entry.isMountPoint) {
        result.Key(KEY_MOUNT_POINT);
        result.Bool(true);
    }
    result.EndObject();
}

// 工具处理函数：检查参数，收集条目，最后写结果
Base::Status HandleFileList(ToolContext& context, const Json::JsonValue& arguments, Json::JsonWriter& result)
{
    Tools::ToolArguments argumentReader(context.arena, arguments);
    const Base::Status allowStatus = argumentReader.AllowOnly(ARGUMENT_NAMES, ARGUMENT_NAME_COUNT);
    if (!allowStatus.IsOk()) {
        return allowStatus;
    }

    Base::TextView path = Base::TextView::FromCString("");
    const Base::Status pathStatus = argumentReader.ReadText(PATH_ARGUMENT, PATH_ARGUMENT_MAX_BYTES, path);
    if (!pathStatus.IsOk()) {
        return pathStatus;
    }
    if (path.length == 0) {
        return Base::Status::Fail(Base::StatusCode::INVALID_ARGUMENT, PATH_REQUIRED_MESSAGE);
    }

    int64_t depth = DEFAULT_DEPTH;
    const Base::Status depthStatus = argumentReader.ReadInt64(DEPTH_ARGUMENT, MIN_DEPTH, MAX_DEPTH, depth);
    if (!depthStatus.IsOk()) {
        return depthStatus;
    }

    int64_t limit = DEFAULT_LIMIT;
    const Base::Status limitStatus = argumentReader.ReadInt64(LIMIT_ARGUMENT, MIN_LIMIT, MAX_LIMIT, limit);
    if (!limitStatus.IsOk()) {
        return limitStatus;
    }

    // 每次调用开始时先看期限，已到期直接返回
    if (Tools::RemainingTimeoutMs(context.deadlineMs, 1000) == 0) {
        return Base::Status::Fail(Base::StatusCode::TIMED_OUT, DEADLINE_REACHED_MESSAGE);
    }

    // 打开目录：错误原样返回
    int rootDescriptor = -1;
    Base::TextView realPath = Base::TextView::FromCString("");
    const Base::Status openStatus = Policy::OpenGuardedDirectory(context.arena, path, rootDescriptor, realPath);
    if (!openStatus.IsOk()) {
        return openStatus;
    }

    struct stat directoryStatus;
    if (fstat(rootDescriptor, &directoryStatus) != 0) {
        close(rootDescriptor);
        return Base::Status::Fail(Base::StatusCode::UNAVAILABLE, CANNOT_LIST_MESSAGE);
    }

    // 根的描述符先交给 fdopendir 接管，之后由这一层关闭
    DIR* rootDirectory = fdopendir(rootDescriptor);
    if (rootDirectory == nullptr) {
        close(rootDescriptor);
        return Base::Status::Fail(Base::StatusCode::UNAVAILABLE, CANNOT_LIST_MESSAGE);
    }

    // 大块的临时数据放在局部内存池，不占用 context.arena
    Base::Arena localArena(LOCAL_CHUNK_BYTES, LOCAL_MAX_BYTES);
    Base::Array<Entry> entries(localArena);
    WalkState state = {localArena, 0, static_cast<size_t>(limit), false, 0, directoryStatus.st_dev, 0,
        context.deadlineMs};
    Base::Status walkStatus = Base::Status::Ok();
    {
        // 根目录的名字放在自己的内存池里
        Base::Arena rootNameArena(NAME_CHUNK_BYTES, NAME_MAX_BYTES);
        Base::Array<Base::TextView> rootNames(rootNameArena);
        walkStatus = CollectNames(state, rootDirectory, rootNameArena, rootNames);
        if (walkStatus.IsOk()) {
            walkStatus = ExpandNames(state, rootNameArena, rootDescriptor, realPath, rootNames, entries, depth, 1);
        }
    }
    FinishDirectory(rootDirectory);
    if (!walkStatus.IsOk()) {
        // 名字表建立失败，不写结果
        return walkStatus;
    }

    result.BeginObject();
    result.Key(KEY_PATH);
    result.Text(realPath);
    result.Key(KEY_COUNT);
    result.Uint64(static_cast<uint64_t>(entries.Count()));
    result.Key(KEY_TRUNCATED);
    result.Bool(state.truncated);
    result.Key(KEY_ENTRIES);
    result.BeginArray();
    for (size_t index = 0; index < entries.Count(); ++index) {
        WriteEntry(result, entries.At(index));
    }
    result.EndArray();
    Tools::WriteDataNotice(result);
    result.EndObject();
    return Base::Status::Ok();
}
}

extern const ToolSpec SPEC;
const ToolSpec SPEC = {
    "file_list",
    "List files",
    "List a directory with size, permissions and modification time. Protected locations such as private keys are marked and never opened.",
    "{\"type\":\"object\",\"additionalProperties\":false,\"properties\":{\"path\":{\"type\":\"string\",\"description\":\"Directory path to list\"},\"depth\":{\"type\":\"integer\",\"minimum\":1,\"maximum\":4,\"default\":1,\"description\":\"How many directory levels to list\"},\"limit\":{\"type\":\"integer\",\"minimum\":1,\"maximum\":1000,\"default\":200,\"description\":\"Maximum number of entries to return\"}},\"required\":[\"path\"]}",
    RiskLevel::READ_ONLY,
    nullptr,
    &HandleFileList,
};

}
