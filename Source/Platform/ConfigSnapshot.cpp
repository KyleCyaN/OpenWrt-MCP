// 配置快照实现：逐级建立根目录、复制配置文件到新的快照目录，并清理过旧的快照。
// SPDX-License-Identifier: GPL-3.0-only

#include "Platform/ConfigSnapshot.h"

#include "Base/Random.h"
#include "Platform/UciStore.h"
#include "System/SafeWriter.h"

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

namespace Platform {

const char* const SNAPSHOT_ROOT = "/etc/openwrt-mcp/snapshots";

namespace {
// 快照最多保留的份数、配置数量下限与上限
const size_t MAX_SNAPSHOT_COUNT = 10;
const size_t MIN_CONFIG_NAME_COUNT = 1;
const size_t MAX_CONFIG_NAME_COUNT = 64;

// 单个快照文件的字节上限
const uint64_t MAX_SNAPSHOT_FILE_BYTES = 1048576;

// 根目录与快照目录的权限
const mode_t SNAPSHOT_DIRECTORY_MODE = 0700;

// 新快照文件的权限（CopyToNewFile 建立的临时文件强制为 0600）
const mode_t SNAPSHOT_FILE_MODE = 0600;

// 快照 id 的随机字节数、时间部分长度与完整长度；时间部分 "YYYYMMDD-HHMMSS-" 包含末尾的 '-'
const size_t SNAPSHOT_RANDOM_BYTES = 4;
const size_t SNAPSHOT_TIME_LENGTH = 16;
const size_t SNAPSHOT_ID_LENGTH = 24;

// 快照 id 的缓冲长度：完整长度加结尾 0
const size_t SNAPSHOT_ID_BUFFER_BYTES = 25;

// 解析与拼接路径用的缓冲长度
const size_t PATH_BUFFER_BYTES = 4096;

// 目录项名字复制缓冲的字节数
const size_t ENTRY_NAME_BUFFER_BYTES = 256;

// 禁止作为快照名的配置名
const char* const RESERVED_CONFIG_NAME = "openwrt-mcp";

// 失败时的英文说明
const char* const INVALID_CONFIG_NAME_MESSAGE = "invalid configuration name";
const char* const INVALID_CONFIG_LIST_MESSAGE = "invalid configuration list";
const char* const INVALID_SNAPSHOT_ROOT_MESSAGE = "invalid snapshot root";
const char* const INVALID_CONFIG_DIRECTORY_MESSAGE = "invalid configuration directory";
const char* const SNAPSHOT_DIRECTORY_UNSAFE_MESSAGE = "snapshot directory is not safe";
const char* const CANNOT_CREATE_SNAPSHOT_DIRECTORY_MESSAGE = "cannot create snapshot directory";
const char* const CANNOT_CREATE_SNAPSHOT_MESSAGE = "cannot create snapshot";
const char* const CANNOT_OPEN_CONFIG_MESSAGE = "cannot open configuration file";
const char* const NOT_REGULAR_FILE_MESSAGE = "configuration file is not a regular file";
const char* const CANNOT_STAT_CONFIG_MESSAGE = "cannot stat configuration file";
const char* const OUT_OF_MEMORY_MESSAGE = "out of request memory";

// 小写十六进制字符表
const char HEX_DIGITS[] = "0123456789abcdef";

// 失败时构造状态
Base::Status Fail(Base::StatusCode statusCode, const char* message)
{
    return Base::Status::Fail(statusCode, message);
}

// 空视图
Base::TextView EmptyView()
{
    Base::TextView view;
    view.data = nullptr;
    view.length = 0;
    return view;
}

// 判断路径是否可用：非空、以 '/' 开头，且不包含 "." 或 ".." 段
bool IsSuitablePath(const char* path)
{
    if (path == nullptr || path[0] != '/') {
        return false;
    }
    const size_t pathLength = strlen(path);
    size_t position = 0;
    while (position < pathLength) {
        while (position < pathLength && path[position] == '/') {
            ++position;
        }
        const size_t segmentStart = position;
        while (position < pathLength && path[position] != '/') {
            ++position;
        }
        const size_t segmentLength = position - segmentStart;
        if (segmentLength == 0) {
            continue;
        }
        if (segmentLength == 1 && path[segmentStart] == '.') {
            return false;
        }
        if (segmentLength == 2 && path[segmentStart] == '.' && path[segmentStart + 1] == '.') {
            return false;
        }
    }
    return true;
}

// 去掉路径末尾的分隔符（根目录 "/" 除外），输出结果长度；失败返回 false
bool TrimPathLength(const char* path, size_t& trimmedLength)
{
    const size_t pathLength = strlen(path);
    if (pathLength == 0 || pathLength >= PATH_BUFFER_BYTES) {
        return false;
    }
    size_t length = pathLength;
    while (length > 1 && path[length - 1] == '/') {
        --length;
    }
    trimmedLength = length;
    return true;
}

// 把前 length 字节复制到以 0 结尾的缓冲
void CopyPathText(const char* text, size_t length, char* output)
{
    memcpy(output, text, length);
    output[length] = '\0';
}

// 逐级建立目录：每级 mkdir，已存在的目录不改；遇到不是目录的路径返回 false
bool MakeDirectories(const char* path, size_t pathLength)
{
    char partial[PATH_BUFFER_BYTES];
    if (pathLength >= sizeof(partial)) {
        return false;
    }
    size_t position = 1;
    while (position < pathLength) {
        while (position < pathLength && path[position] == '/') {
            ++position;
        }
        if (position >= pathLength) {
            break;
        }
        size_t segmentEnd = position;
        while (segmentEnd < pathLength && path[segmentEnd] != '/') {
            ++segmentEnd;
        }
        CopyPathText(path, segmentEnd, partial);
        if (mkdir(partial, SNAPSHOT_DIRECTORY_MODE) != 0) {
            if (errno != EEXIST) {
                return false;
            }
            struct stat directoryStatus;
            if (lstat(partial, &directoryStatus) != 0) {
                return false;
            }
            if (!S_ISDIR(directoryStatus.st_mode)) {
                return false;
            }
        }
        position = segmentEnd;
        while (position < pathLength && path[position] == '/') {
            ++position;
        }
    }
    return true;
}

// 核对目录是普通目录、属于当前用户，且组和其他人不可写
bool IsSafeSnapshotDirectory(const char* path)
{
    struct stat directoryStatus;
    if (lstat(path, &directoryStatus) != 0) {
        return false;
    }
    if (!S_ISDIR(directoryStatus.st_mode)) {
        return false;
    }
    if (directoryStatus.st_uid != geteuid()) {
        return false;
    }
    const mode_t forbiddenMode = static_cast<mode_t>(S_IWGRP | S_IWOTH);
    if ((directoryStatus.st_mode & forbiddenMode) != 0) {
        return false;
    }
    return true;
}

// 拼接父路径与名字，结果以 0 结尾；过长时返回 false
bool JoinPath(const char* parent, Base::TextView name, char* output, size_t outputBytes)
{
    if (name.length > 255) {
        return false;
    }
    const int written = snprintf(output, outputBytes, "%s/%.*s", parent, static_cast<int>(name.length), name.data);
    if (written < 0 || static_cast<size_t>(written) >= outputBytes) {
        return false;
    }
    return true;
}

// 生成快照 id：YYYYMMDD-HHMMSS- 加 8 个十六进制随机字符
bool MakeSnapshotId(int64_t nowSeconds, char* output)
{
    const time_t timeValue = static_cast<time_t>(nowSeconds);
    struct tm utcTime;
    memset(&utcTime, 0, sizeof(utcTime));
    if (gmtime_r(&timeValue, &utcTime) == nullptr) {
        return false;
    }
    const int timeWritten = snprintf(output, SNAPSHOT_ID_BUFFER_BYTES, "%04d%02d%02d-%02d%02d%02d-",
        utcTime.tm_year + 1900, utcTime.tm_mon + 1, utcTime.tm_mday,
        utcTime.tm_hour, utcTime.tm_min, utcTime.tm_sec);
    if (timeWritten < 0 || static_cast<size_t>(timeWritten) != SNAPSHOT_TIME_LENGTH) {
        return false;
    }
    uint8_t randomBytes[SNAPSHOT_RANDOM_BYTES];
    const Base::Status randomStatus = Base::FillRandom(randomBytes, sizeof(randomBytes));
    if (!randomStatus.IsOk()) {
        return false;
    }
    for (size_t index = 0; index < sizeof(randomBytes); ++index) {
        const uint8_t randomByte = randomBytes[index];
        output[SNAPSHOT_TIME_LENGTH + index * 2] = HEX_DIGITS[randomByte >> 4];
        output[SNAPSHOT_TIME_LENGTH + index * 2 + 1] = HEX_DIGITS[randomByte & 0x0f];
    }
    output[SNAPSHOT_ID_LENGTH] = '\0';
    return true;
}

// 判断 ASCII 十六进制字符
bool IsHexDigit(char character)
{
    if (character >= '0' && character <= '9') {
        return true;
    }
    if (character >= 'a' && character <= 'f') {
        return true;
    }
    if (character >= 'A' && character <= 'F') {
        return true;
    }
    return false;
}

// 名字是否符合 "8 位数字-6 位数字-8 位十六进制"
bool IsSnapshotName(Base::TextView name)
{
    if (name.data == nullptr || name.length != SNAPSHOT_ID_LENGTH) {
        return false;
    }
    for (size_t index = 0; index < SNAPSHOT_ID_LENGTH; ++index) {
        const char character = name.data[index];
        if (index == 8 || index == 15) {
            if (character != '-') {
                return false;
            }
            continue;
        }
        if (index < 15) {
            if (character < '0' || character > '9') {
                return false;
            }
            continue;
        }
        if (!IsHexDigit(character)) {
            return false;
        }
    }
    return true;
}

// 删除一个快照目录：先删除其中的普通文件（不进入子目录），再删除目录本身；失败忽略
void RemoveSnapshotDirectory(const char* directoryPath)
{
    const int directoryDescriptor = open(directoryPath, O_RDONLY | O_DIRECTORY | O_CLOEXEC);
    if (directoryDescriptor < 0) {
        return;
    }
    DIR* listing = fdopendir(directoryDescriptor);
    if (listing == nullptr) {
        close(directoryDescriptor);
        return;
    }
    for (;;) {
        const struct dirent* entry = readdir(listing);
        if (entry == nullptr) {
            break;
        }
        const char* entryName = entry->d_name;
        const size_t nameLength = strlen(entryName);
        if (nameLength >= ENTRY_NAME_BUFFER_BYTES) {
            continue;
        }
        if (strcmp(entryName, ".") == 0 || strcmp(entryName, "..") == 0) {
            continue;
        }
        // 目录项缓冲会被下一次 readdir 复用，先复制名字
        char nameCopy[ENTRY_NAME_BUFFER_BYTES];
        CopyPathText(entryName, nameLength, nameCopy);
        struct stat entryStatus;
        if (fstatat(directoryDescriptor, nameCopy, &entryStatus, AT_SYMLINK_NOFOLLOW) != 0) {
            continue;
        }
        if (!S_ISREG(entryStatus.st_mode)) {
            continue;
        }
        // 删除普通文件，失败忽略
        const int unlinkResult = unlinkat(directoryDescriptor, nameCopy, 0);
        (void)unlinkResult;
    }
    closedir(listing);
    const int removeResult = rmdir(directoryPath);
    (void)removeResult;
}

// 比较两个名字的字节顺序
int CompareNames(Base::TextView left, Base::TextView right)
{
    const size_t smaller = left.length < right.length ? left.length : right.length;
    if (smaller > 0) {
        const int compared = memcmp(left.data, right.data, smaller);
        if (compared != 0) {
            return compared < 0 ? -1 : 1;
        }
    }
    if (left.length < right.length) {
        return -1;
    }
    if (left.length > right.length) {
        return 1;
    }
    return 0;
}

// 把快照名字按升序插入排序
void SortSnapshotNames(Base::Array<Base::TextView>& snapshotNames)
{
    const size_t count = snapshotNames.Count();
    for (size_t first = 1; first < count; ++first) {
        const Base::TextView item = snapshotNames.At(first);
        size_t position = first;
        while (position > 0 && CompareNames(snapshotNames.At(position - 1), item) > 0) {
            snapshotNames.At(position) = snapshotNames.At(position - 1);
            --position;
        }
        snapshotNames.At(position) = item;
    }
}

// 列出根目录下符合快照名格式的目录，按名字升序只保留最后 10 个，其余删除；
// 名字为 keepName 的刚建立快照跳过不删，继续删除下一个直到删够份数
void CleanOldSnapshots(Base::Arena& arena, const char* rootPath, Base::TextView keepName)
{
    const int directoryDescriptor = open(rootPath, O_RDONLY | O_DIRECTORY | O_CLOEXEC);
    if (directoryDescriptor < 0) {
        return;
    }
    DIR* listing = fdopendir(directoryDescriptor);
    if (listing == nullptr) {
        close(directoryDescriptor);
        return;
    }
    Base::Array<Base::TextView> snapshotNames(arena);
    for (;;) {
        const struct dirent* entry = readdir(listing);
        if (entry == nullptr) {
            break;
        }
        const char* entryName = entry->d_name;
        const size_t nameLength = strlen(entryName);
        if (nameLength != SNAPSHOT_ID_LENGTH) {
            continue;
        }
        Base::TextView nameView;
        nameView.data = entryName;
        nameView.length = nameLength;
        if (!IsSnapshotName(nameView)) {
            continue;
        }
        struct stat entryStatus;
        if (fstatat(directoryDescriptor, entryName, &entryStatus, AT_SYMLINK_NOFOLLOW) != 0) {
            continue;
        }
        if (!S_ISDIR(entryStatus.st_mode)) {
            continue;
        }
        char* copy = static_cast<char*>(arena.Allocate(nameLength + 1, 1));
        if (copy == nullptr) {
            break;
        }
        memcpy(copy, entryName, nameLength);
        copy[nameLength] = '\0';
        Base::TextView storedView;
        storedView.data = copy;
        storedView.length = nameLength;
        const Base::Status pushStatus = snapshotNames.Push(storedView);
        if (!pushStatus.IsOk()) {
            break;
        }
    }
    closedir(listing);

    SortSnapshotNames(snapshotNames);
    const size_t count = snapshotNames.Count();
    if (count <= MAX_SNAPSHOT_COUNT) {
        return;
    }
    const size_t removeTarget = count - MAX_SNAPSHOT_COUNT;
    size_t removedCount = 0;
    for (size_t index = 0; index < count && removedCount < removeTarget; ++index) {
        const Base::TextView candidate = snapshotNames.At(index);
        if (candidate.Equals(keepName)) {
            continue;
        }
        char oldPath[PATH_BUFFER_BYTES];
        if (!JoinPath(rootPath, candidate, oldPath, sizeof(oldPath))) {
            continue;
        }
        RemoveSnapshotDirectory(oldPath);
        ++removedCount;
    }
}

// 复制一个配置文件到快照目录；文件不存在时返回 NOT_FOUND，调用方跳过它
Base::Status CopyConfigFile(const char* configPath, const char* snapshotPath, Base::TextView name)
{
    char targetPath[PATH_BUFFER_BYTES];
    if (!JoinPath(snapshotPath, name, targetPath, sizeof(targetPath))) {
        return Fail(Base::StatusCode::INVALID_ARGUMENT, INVALID_CONFIG_DIRECTORY_MESSAGE);
    }
    const int configDescriptor = open(configPath, O_RDONLY | O_NOFOLLOW | O_NONBLOCK | O_CLOEXEC);
    if (configDescriptor < 0) {
        if (errno == ENOENT) {
            return Fail(Base::StatusCode::NOT_FOUND, CANNOT_OPEN_CONFIG_MESSAGE);
        }
        return Fail(Base::StatusCode::UNAVAILABLE, CANNOT_OPEN_CONFIG_MESSAGE);
    }
    struct stat fileStatus;
    if (fstat(configDescriptor, &fileStatus) != 0) {
        close(configDescriptor);
        return Fail(Base::StatusCode::UNAVAILABLE, CANNOT_STAT_CONFIG_MESSAGE);
    }
    if (!S_ISREG(fileStatus.st_mode)) {
        close(configDescriptor);
        return Fail(Base::StatusCode::INVALID_ARGUMENT, NOT_REGULAR_FILE_MESSAGE);
    }
    System::FileAttributes attributes;
    attributes.mode = SNAPSHOT_FILE_MODE;
    attributes.userId = geteuid();
    attributes.groupId = getegid();
    uint64_t copiedBytes = 0;
    const Base::Status copyStatus = System::CopyToNewFile(configDescriptor, targetPath, attributes, MAX_SNAPSHOT_FILE_BYTES, copiedBytes);
    close(configDescriptor);
    if (!copyStatus.IsOk()) {
        return copyStatus;
    }
    return Base::Status::Ok();
}

// 把快照的 id 与路径复制到 Arena；内存不足返回 nullptr
char* CopyToArena(Base::Arena& arena, const char* text, size_t length)
{
    char* copy = static_cast<char*>(arena.Allocate(length + 1, 1));
    if (copy == nullptr) {
        return nullptr;
    }
    memcpy(copy, text, length);
    copy[length] = '\0';
    return copy;
}

}

Base::Status CreateConfigSnapshot(Base::Arena& arena, const char* snapshotRoot, const char* configDirectory, const Base::Array<Base::TextView>& configNames, int64_t nowSeconds, ConfigSnapshot& snapshot)
{
    snapshot.id = EmptyView();
    snapshot.path = EmptyView();
    snapshot.fileCount = 0;

    if (configNames.Count() < MIN_CONFIG_NAME_COUNT || configNames.Count() > MAX_CONFIG_NAME_COUNT) {
        return Fail(Base::StatusCode::INVALID_ARGUMENT, INVALID_CONFIG_LIST_MESSAGE);
    }
    for (size_t index = 0; index < configNames.Count(); ++index) {
        const Base::TextView name = configNames.At(index);
        if (!IsValidUciName(name)) {
            return Fail(Base::StatusCode::INVALID_ARGUMENT, INVALID_CONFIG_NAME_MESSAGE);
        }
        if (name.Equals(Base::TextView::FromCString(RESERVED_CONFIG_NAME))) {
            return Fail(Base::StatusCode::INVALID_ARGUMENT, INVALID_CONFIG_NAME_MESSAGE);
        }
    }
    if (!IsSuitablePath(snapshotRoot)) {
        return Fail(Base::StatusCode::INVALID_ARGUMENT, INVALID_SNAPSHOT_ROOT_MESSAGE);
    }
    if (!IsSuitablePath(configDirectory)) {
        return Fail(Base::StatusCode::INVALID_ARGUMENT, INVALID_CONFIG_DIRECTORY_MESSAGE);
    }

    size_t rootLength = 0;
    if (!TrimPathLength(snapshotRoot, rootLength)) {
        return Fail(Base::StatusCode::INVALID_ARGUMENT, INVALID_SNAPSHOT_ROOT_MESSAGE);
    }
    char rootPath[PATH_BUFFER_BYTES];
    CopyPathText(snapshotRoot, rootLength, rootPath);
    if (!MakeDirectories(rootPath, rootLength)) {
        return Fail(Base::StatusCode::UNAVAILABLE, CANNOT_CREATE_SNAPSHOT_DIRECTORY_MESSAGE);
    }
    if (!IsSafeSnapshotDirectory(rootPath)) {
        return Fail(Base::StatusCode::PERMISSION_DENIED, SNAPSHOT_DIRECTORY_UNSAFE_MESSAGE);
    }

    char idText[SNAPSHOT_ID_BUFFER_BYTES];
    if (!MakeSnapshotId(nowSeconds, idText)) {
        return Fail(Base::StatusCode::UNAVAILABLE, CANNOT_CREATE_SNAPSHOT_MESSAGE);
    }
    Base::TextView idView;
    idView.data = idText;
    idView.length = SNAPSHOT_ID_LENGTH;

    char snapshotPath[PATH_BUFFER_BYTES];
    if (!JoinPath(rootPath, idView, snapshotPath, sizeof(snapshotPath))) {
        return Fail(Base::StatusCode::INVALID_ARGUMENT, INVALID_SNAPSHOT_ROOT_MESSAGE);
    }
    if (mkdir(snapshotPath, SNAPSHOT_DIRECTORY_MODE) != 0) {
        return Fail(Base::StatusCode::UNAVAILABLE, CANNOT_CREATE_SNAPSHOT_MESSAGE);
    }

    // 逐个复制配置，重复的名字只复制一次，不存在的配置跳过；任何一个失败时删除整份快照
    size_t copiedCount = 0;
    for (size_t index = 0; index < configNames.Count(); ++index) {
        const Base::TextView name = configNames.At(index);
        bool alreadyCopied = false;
        for (size_t seen = 0; seen < index; ++seen) {
            if (configNames.At(seen).Equals(name)) {
                alreadyCopied = true;
                break;
            }
        }
        if (alreadyCopied) {
            continue;
        }
        char configPath[PATH_BUFFER_BYTES];
        if (!JoinPath(configDirectory, name, configPath, sizeof(configPath))) {
            RemoveSnapshotDirectory(snapshotPath);
            return Fail(Base::StatusCode::INVALID_ARGUMENT, INVALID_CONFIG_DIRECTORY_MESSAGE);
        }
        const Base::Status copyStatus = CopyConfigFile(configPath, snapshotPath, name);
        if (!copyStatus.IsOk()) {
            if (copyStatus.code == Base::StatusCode::NOT_FOUND) {
                continue;
            }
            RemoveSnapshotDirectory(snapshotPath);
            return copyStatus;
        }
        ++copiedCount;
    }

    char* idCopy = CopyToArena(arena, idText, SNAPSHOT_ID_LENGTH);
    const size_t snapshotPathLength = strlen(snapshotPath);
    char* pathCopy = CopyToArena(arena, snapshotPath, snapshotPathLength);
    if (idCopy == nullptr || pathCopy == nullptr) {
        RemoveSnapshotDirectory(snapshotPath);
        return Fail(Base::StatusCode::UNAVAILABLE, OUT_OF_MEMORY_MESSAGE);
    }
    snapshot.id.data = idCopy;
    snapshot.id.length = SNAPSHOT_ID_LENGTH;
    snapshot.path.data = pathCopy;
    snapshot.path.length = snapshotPathLength;
    snapshot.fileCount = copiedCount;

    CleanOldSnapshots(arena, rootPath, idView);
    return Base::Status::Ok();
}

}
