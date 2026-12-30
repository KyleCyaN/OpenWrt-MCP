// 配置快照的单元测试：复制配置、跳过不存在的配置、拒绝非法名字与符号链接、保留最近 10 份。
// SPDX-License-Identifier: GPL-3.0-only

#include "Support/TestFramework.h"

#include "Base/Arena.h"
#include "Base/Array.h"
#include "Base/Status.h"
#include "Base/TextView.h"
#include "Platform/ConfigSnapshot.h"

#include <dirent.h>
#include <fcntl.h>
#include <stddef.h>
#include <stdint.h>
#include <stdio.h>
#include <string.h>
#include <sys/stat.h>
#include <time.h>
#include <unistd.h>

using Base::Arena;
using Base::Array;
using Base::Status;
using Base::StatusCode;
using Base::TextView;
using Platform::ConfigSnapshot;
using Platform::CreateConfigSnapshot;

namespace {
// 测试用内存池的块大小与总量上限
const size_t ARENA_CHUNK_BYTES = 4096;
const size_t ARENA_MAX_BYTES = 4194304;

// 测试用的配置名字
const char* const NETWORK_CONFIG = "network";
const char* const FIREWALL_CONFIG = "firewall";
const char* const WIRELESS_CONFIG = "wireless";
const char* const MISSING_CONFIG = "missing";
const char* const RESERVED_CONFIG = "openwrt-mcp";
const char* const INVALID_CONFIG = "../x";

// 测试用的配置内容
const char* const NETWORK_CONTENT = "config interface 'lan'\n\toption proto 'static'\n";
const char* const FIREWALL_CONTENT = "config zone\n\toption name 'lan'\n";
const char* const WIRELESS_CONTENT = "config wifi-device 'radio0'\n";

// 快照根目录里额外放置的普通文件与其它目录名
const char* const NOTES_NAME = "notes";
const char* const OTHER_DIRECTORY = "other";
const char* const NOTES_CONTENT = "keep me";

// 快照数量上限、连续建立的份数、名字个数上限与非法列表的名字个数
const size_t MAX_SNAPSHOT_COUNT = 10;
const size_t CREATED_SNAPSHOT_COUNT = 12;
const size_t TOO_MANY_CONFIG_COUNT = 65;

// 测试用的起始时间与每份快照的时间间隔（秒）
const int64_t BASE_TIME = 1767000000;
const int64_t TIME_STEP_SECONDS = 60;

// 快照目录名的长度与权限位掩码
const size_t SNAPSHOT_NAME_LENGTH = 24;
const size_t PERMISSION_MASK = 0777;
const mode_t PRIVATE_DIRECTORY_MODE = 0700;
const mode_t PRIVATE_FILE_MODE = 0600;

// 路径缓冲的字节数
const size_t PATH_BUFFER_BYTES = 512;

// 拼接 base 与 name 到以 0 结尾的缓冲，过长返回 false
bool JoinPath(const char* base, const char* name, char* output, size_t outputBytes)
{
    const int written = snprintf(output, outputBytes, "%s/%s", base, name);
    if (written < 0 || static_cast<size_t>(written) >= outputBytes) {
        return false;
    }
    return true;
}

// 判断路径是否存在（不跟随符号链接）
bool PathExists(const char* path)
{
    struct stat pathStatus;
    return lstat(path, &pathStatus) == 0;
}

// 在指定目录下建立内容为 content 的普通文件
bool WriteFile(const char* directory, const char* name, const char* content)
{
    char path[PATH_BUFFER_BYTES];
    if (!JoinPath(directory, name, path, sizeof(path))) {
        return false;
    }
    const int descriptor = open(path, O_WRONLY | O_CREAT | O_TRUNC, 0600);
    if (descriptor < 0) {
        return false;
    }
    const size_t length = strlen(content);
    const ssize_t result = write(descriptor, content, length);
    close(descriptor);
    return result >= 0 && static_cast<size_t>(result) == length;
}

// 读取文件内容到以 0 结尾的缓冲；失败返回 false
bool ReadFile(const char* path, char* output, size_t outputBytes)
{
    const int descriptor = open(path, O_RDONLY);
    if (descriptor < 0) {
        return false;
    }
    const ssize_t result = read(descriptor, output, outputBytes - 1);
    close(descriptor);
    if (result < 0) {
        return false;
    }
    output[static_cast<size_t>(result)] = '\0';
    return true;
}

// 把文本视图复制到以 0 结尾的缓冲；data 为空指针或内容过长时返回 false
bool CopyViewText(TextView view, char* output, size_t outputBytes)
{
    if (view.data == nullptr || view.length + 1 > outputBytes) {
        return false;
    }
    memcpy(output, view.data, view.length);
    output[view.length] = '\0';
    return true;
}

// 统计目录中的条目数量（不含 "." 与 ".."）
size_t CountEntries(const char* directory)
{
    DIR* listing = opendir(directory);
    if (listing == nullptr) {
        return 0;
    }
    size_t count = 0;
    for (;;) {
        const struct dirent* entry = readdir(listing);
        if (entry == nullptr) {
            break;
        }
        if (strcmp(entry->d_name, ".") == 0 || strcmp(entry->d_name, "..") == 0) {
            continue;
        }
        ++count;
    }
    closedir(listing);
    return count;
}

// 统计目录中符合快照名格式的目录个数，并判断指定前缀的快照名是否存在
size_t CountSnapshotDirectories(const char* directory, const char* firstPrefix, const char* secondPrefix, bool& prefixExists)
{
    DIR* listing = opendir(directory);
    if (listing == nullptr) {
        return 0;
    }
    size_t count = 0;
    bool firstFound = false;
    bool secondFound = false;
    for (;;) {
        const struct dirent* entry = readdir(listing);
        if (entry == nullptr) {
            break;
        }
        const size_t nameLength = strlen(entry->d_name);
        if (nameLength != SNAPSHOT_NAME_LENGTH) {
            continue;
        }
        char snapshotPath[PATH_BUFFER_BYTES];
        if (!JoinPath(directory, entry->d_name, snapshotPath, sizeof(snapshotPath))) {
            continue;
        }
        struct stat entryStatus;
        if (lstat(snapshotPath, &entryStatus) != 0 || !S_ISDIR(entryStatus.st_mode)) {
            continue;
        }
        ++count;
        if (strncmp(entry->d_name, firstPrefix, 15) == 0) {
            firstFound = true;
        }
        if (strncmp(entry->d_name, secondPrefix, 15) == 0) {
            secondFound = true;
        }
    }
    closedir(listing);
    prefixExists = firstFound || secondFound;
    return count;
}

// 用 gmtime_r 生成快照名里的时间前缀，形如 YYYYMMDD-HHMMSS
bool MakeTimePrefix(int64_t nowSeconds, char* output, size_t outputBytes)
{
    const time_t timeValue = static_cast<time_t>(nowSeconds);
    struct tm utcTime;
    memset(&utcTime, 0, sizeof(utcTime));
    if (gmtime_r(&timeValue, &utcTime) == nullptr) {
        return false;
    }
    const int written = snprintf(output, outputBytes, "%04d%02d%02d-%02d%02d%02d",
        utcTime.tm_year + 1900, utcTime.tm_mon + 1, utcTime.tm_mday,
        utcTime.tm_hour, utcTime.tm_min, utcTime.tm_sec);
    if (written < 0 || static_cast<size_t>(written) >= outputBytes) {
        return false;
    }
    return true;
}

// 判断目录中是否存在时间前缀为 prefix 的快照目录
bool SnapshotWithPrefixExists(const char* directory, const char* prefix)
{
    DIR* listing = opendir(directory);
    if (listing == nullptr) {
        return false;
    }
    bool found = false;
    for (;;) {
        const struct dirent* entry = readdir(listing);
        if (entry == nullptr) {
            break;
        }
        if (strlen(entry->d_name) != SNAPSHOT_NAME_LENGTH) {
            continue;
        }
        if (strncmp(entry->d_name, prefix, 15) != 0) {
            continue;
        }
        char snapshotPath[PATH_BUFFER_BYTES];
        if (!JoinPath(directory, entry->d_name, snapshotPath, sizeof(snapshotPath))) {
            continue;
        }
        struct stat entryStatus;
        if (lstat(snapshotPath, &entryStatus) != 0 || !S_ISDIR(entryStatus.st_mode)) {
            continue;
        }
        found = true;
        break;
    }
    closedir(listing);
    return found;
}

// 临时目录树：在 /tmp 下创建 openwrt-mcp- 开头的目录，析构时删除其中所有文件与目录
class TempSnapshotTree {
public:
    TempSnapshotTree()
    {
        rootPath[0] = '\0';
        configPath[0] = '\0';
        snapshotPath[0] = '\0';
    }

    ~TempSnapshotTree()
    {
        RemoveTree();
    }

    TempSnapshotTree(const TempSnapshotTree&) = delete;
    TempSnapshotTree& operator=(const TempSnapshotTree&) = delete;

    // 创建临时根目录以及配置目录、快照目录，失败返回 false
    bool Create()
    {
        char buffer[PATH_BUFFER_BYTES];
        memset(buffer, 0, sizeof(buffer));
        const int written = snprintf(buffer, sizeof(buffer), "/tmp/openwrt-mcp-snapshot-XXXXXX");
        if (written < 0 || static_cast<size_t>(written) >= sizeof(buffer) || mkdtemp(buffer) == nullptr) {
            return false;
        }
        const int copied = snprintf(rootPath, sizeof(rootPath), "%s", buffer);
        if (copied < 0 || static_cast<size_t>(copied) >= sizeof(rootPath)) {
            rootPath[0] = '\0';
            return false;
        }
        if (!JoinPath(rootPath, "config", configPath, sizeof(configPath))) {
            return false;
        }
        if (!JoinPath(rootPath, "snapshots", snapshotPath, sizeof(snapshotPath))) {
            return false;
        }
        if (mkdir(configPath, PRIVATE_DIRECTORY_MODE) != 0) {
            return false;
        }
        if (mkdir(snapshotPath, PRIVATE_DIRECTORY_MODE) != 0) {
            return false;
        }
        return true;
    }

    // 配置目录的路径
    const char* ConfigPath() const
    {
        return configPath;
    }

    // 快照根目录的路径
    const char* SnapshotPath() const
    {
        return snapshotPath;
    }

private:
    // 删除临时目录里所有文件与目录
    void RemoveTree()
    {
        if (rootPath[0] == '\0') {
            return;
        }
        RemoveContents(rootPath);
        rmdir(rootPath);
        rootPath[0] = '\0';
    }

    // 删除目录里的所有普通文件与子目录，然后删除目录本身
    void RemoveContents(const char* directory)
    {
        DIR* listing = opendir(directory);
        if (listing == nullptr) {
            return;
        }
        for (;;) {
            const struct dirent* entry = readdir(listing);
            if (entry == nullptr) {
                break;
            }
            if (strcmp(entry->d_name, ".") == 0 || strcmp(entry->d_name, "..") == 0) {
                continue;
            }
            char childPath[PATH_BUFFER_BYTES];
            if (!JoinPath(directory, entry->d_name, childPath, sizeof(childPath))) {
                continue;
            }
            struct stat childStatus;
            if (lstat(childPath, &childStatus) != 0) {
                continue;
            }
            if (S_ISDIR(childStatus.st_mode)) {
                RemoveContents(childPath);
                rmdir(childPath);
            } else {
                unlink(childPath);
            }
        }
        closedir(listing);
    }

    char rootPath[PATH_BUFFER_BYTES];
    char configPath[PATH_BUFFER_BYTES];
    char snapshotPath[PATH_BUFFER_BYTES];
};

}

TEST_CASE(ConfigSnapshotCopiesConfigs)
{
    TempSnapshotTree tree;
    CHECK(tree.Create());
    CHECK(WriteFile(tree.ConfigPath(), NETWORK_CONFIG, NETWORK_CONTENT));
    CHECK(WriteFile(tree.ConfigPath(), FIREWALL_CONFIG, FIREWALL_CONTENT));
    CHECK(WriteFile(tree.ConfigPath(), WIRELESS_CONFIG, WIRELESS_CONTENT));

    Arena arena(ARENA_CHUNK_BYTES, ARENA_MAX_BYTES);
    Array<TextView> names(arena);
    const char* const items[] = { NETWORK_CONFIG, FIREWALL_CONFIG, WIRELESS_CONFIG, MISSING_CONFIG, NETWORK_CONFIG };
    for (size_t index = 0; index < 5; ++index) {
        TextView name;
        name.data = items[index];
        name.length = strlen(items[index]);
        const Status pushStatus = names.Push(name);
        CHECK(pushStatus.IsOk());
    }

    ConfigSnapshot snapshot;
    const Status status = CreateConfigSnapshot(arena, tree.SnapshotPath(), tree.ConfigPath(), names, BASE_TIME, snapshot);
    CHECK(status.IsOk());
    CHECK_UINT(3, snapshot.fileCount);
    CHECK_UINT(SNAPSHOT_NAME_LENGTH, snapshot.id.length);

    struct stat rootStatus;
    CHECK(lstat(tree.SnapshotPath(), &rootStatus) == 0);
    CHECK(S_ISDIR(rootStatus.st_mode));
    CHECK_UINT(PRIVATE_DIRECTORY_MODE, rootStatus.st_mode & PERMISSION_MASK);

    char snapshotDirectory[PATH_BUFFER_BYTES];
    CHECK(CopyViewText(snapshot.path, snapshotDirectory, sizeof(snapshotDirectory)));
    struct stat snapshotStatus;
    CHECK(lstat(snapshotDirectory, &snapshotStatus) == 0);
    CHECK(S_ISDIR(snapshotStatus.st_mode));
    CHECK_UINT(PRIVATE_DIRECTORY_MODE, snapshotStatus.st_mode & PERMISSION_MASK);

    const char* const copiedNames[] = { NETWORK_CONFIG, FIREWALL_CONFIG, WIRELESS_CONFIG };
    const char* const copiedContents[] = { NETWORK_CONTENT, FIREWALL_CONTENT, WIRELESS_CONTENT };
    for (size_t index = 0; index < 3; ++index) {
        char filePath[PATH_BUFFER_BYTES];
        CHECK(JoinPath(snapshotDirectory, copiedNames[index], filePath, sizeof(filePath)));
        struct stat fileStatus;
        CHECK(lstat(filePath, &fileStatus) == 0);
        CHECK(S_ISREG(fileStatus.st_mode));
        CHECK_UINT(PRIVATE_FILE_MODE, fileStatus.st_mode & PERMISSION_MASK);
        char content[PATH_BUFFER_BYTES];
        CHECK(ReadFile(filePath, content, sizeof(content)));
        CHECK_TEXT(copiedContents[index], content);
    }

    char missingPath[PATH_BUFFER_BYTES];
    CHECK(JoinPath(snapshotDirectory, MISSING_CONFIG, missingPath, sizeof(missingPath)));
    CHECK(!PathExists(missingPath));
}

TEST_CASE(ConfigSnapshotRejectsInvalidNames)
{
    TempSnapshotTree tree;
    CHECK(tree.Create());
    CHECK(WriteFile(tree.ConfigPath(), NETWORK_CONFIG, NETWORK_CONTENT));

    Arena arena(ARENA_CHUNK_BYTES, ARENA_MAX_BYTES);
    ConfigSnapshot snapshot;

    // openwrt-mcp 这个名字不能用来建快照
    Array<TextView> reservedNames(arena);
    TextView reservedName;
    reservedName.data = RESERVED_CONFIG;
    reservedName.length = strlen(RESERVED_CONFIG);
    CHECK(reservedNames.Push(reservedName).IsOk());
    const Status reservedStatus = CreateConfigSnapshot(arena, tree.SnapshotPath(), tree.ConfigPath(), reservedNames, BASE_TIME, snapshot);
    CHECK(reservedStatus.code == StatusCode::INVALID_ARGUMENT);
    CHECK_TEXT("invalid configuration name", reservedStatus.message);

    // 带路径穿越的名字被拒绝
    Array<TextView> traversalNames(arena);
    TextView traversalName;
    traversalName.data = INVALID_CONFIG;
    traversalName.length = strlen(INVALID_CONFIG);
    CHECK(traversalNames.Push(traversalName).IsOk());
    const Status traversalStatus = CreateConfigSnapshot(arena, tree.SnapshotPath(), tree.ConfigPath(), traversalNames, BASE_TIME, snapshot);
    CHECK(traversalStatus.code == StatusCode::INVALID_ARGUMENT);
    CHECK_TEXT("invalid configuration name", traversalStatus.message);

    // 空列表返回 INVALID_ARGUMENT
    Array<TextView> emptyNames(arena);
    const Status emptyStatus = CreateConfigSnapshot(arena, tree.SnapshotPath(), tree.ConfigPath(), emptyNames, BASE_TIME, snapshot);
    CHECK(emptyStatus.code == StatusCode::INVALID_ARGUMENT);
    CHECK_TEXT("invalid configuration list", emptyStatus.message);

    // 超过 64 个名字返回 INVALID_ARGUMENT
    Array<TextView> tooManyNames(arena);
    for (size_t index = 0; index < TOO_MANY_CONFIG_COUNT; ++index) {
        char nameBuffer[32];
        memset(nameBuffer, 0, sizeof(nameBuffer));
        const int written = snprintf(nameBuffer, sizeof(nameBuffer), "config%zu", index);
        CHECK(written > 0 && static_cast<size_t>(written) < sizeof(nameBuffer));
        TextView name;
        name.data = nameBuffer;
        name.length = static_cast<size_t>(written);
        const Status pushStatus = tooManyNames.Push(name);
        CHECK(pushStatus.IsOk());
    }
    const Status manyStatus = CreateConfigSnapshot(arena, tree.SnapshotPath(), tree.ConfigPath(), tooManyNames, BASE_TIME, snapshot);
    CHECK(manyStatus.code == StatusCode::INVALID_ARGUMENT);
    CHECK_TEXT("invalid configuration list", manyStatus.message);

    // 以上失败都不留下快照目录
    CHECK_UINT(0, CountEntries(tree.SnapshotPath()));
}

TEST_CASE(ConfigSnapshotRejectsSymbolicLink)
{
    TempSnapshotTree tree;
    CHECK(tree.Create());
    CHECK(WriteFile(tree.ConfigPath(), NETWORK_CONFIG, NETWORK_CONTENT));

    char linkPath[PATH_BUFFER_BYTES];
    CHECK(JoinPath(tree.ConfigPath(), FIREWALL_CONFIG, linkPath, sizeof(linkPath)));
    CHECK(symlink(NETWORK_CONFIG, linkPath) == 0);

    Arena arena(ARENA_CHUNK_BYTES, ARENA_MAX_BYTES);
    Array<TextView> names(arena);
    const char* const items[] = { NETWORK_CONFIG, FIREWALL_CONFIG };
    for (size_t index = 0; index < 2; ++index) {
        TextView name;
        name.data = items[index];
        name.length = strlen(items[index]);
        const Status pushStatus = names.Push(name);
        CHECK(pushStatus.IsOk());
    }

    ConfigSnapshot snapshot;
    const Status status = CreateConfigSnapshot(arena, tree.SnapshotPath(), tree.ConfigPath(), names, BASE_TIME, snapshot);
    CHECK(!status.IsOk());
    CHECK(status.code == StatusCode::UNAVAILABLE);
    CHECK_UINT(0, snapshot.fileCount);

    // 失败时不能留下快照目录
    CHECK_UINT(0, CountEntries(tree.SnapshotPath()));
}

TEST_CASE(ConfigSnapshotKeepsNewestTen)
{
    TempSnapshotTree tree;
    CHECK(tree.Create());
    CHECK(WriteFile(tree.ConfigPath(), NETWORK_CONFIG, NETWORK_CONTENT));

    // 在根目录里额外放置一个普通文件与一个其它目录，清理时不能被动
    CHECK(WriteFile(tree.SnapshotPath(), NOTES_NAME, NOTES_CONTENT));
    char otherPath[PATH_BUFFER_BYTES];
    CHECK(JoinPath(tree.SnapshotPath(), OTHER_DIRECTORY, otherPath, sizeof(otherPath)));
    CHECK(mkdir(otherPath, PRIVATE_DIRECTORY_MODE) == 0);

    const char* const items[] = { NETWORK_CONFIG };
    for (size_t index = 0; index < CREATED_SNAPSHOT_COUNT; ++index) {
        // 每轮使用新的 Arena
        Arena roundArena(ARENA_CHUNK_BYTES, ARENA_MAX_BYTES);
        Array<TextView> roundNames(roundArena);
        TextView name;
        name.data = items[0];
        name.length = strlen(items[0]);
        const Status pushStatus = roundNames.Push(name);
        CHECK(pushStatus.IsOk());
        ConfigSnapshot snapshot;
        const int64_t nowSeconds = BASE_TIME + static_cast<int64_t>(index) * TIME_STEP_SECONDS;
        const Status status = CreateConfigSnapshot(roundArena, tree.SnapshotPath(), tree.ConfigPath(), roundNames, nowSeconds, snapshot);
        CHECK(status.IsOk());
        CHECK_UINT(1, snapshot.fileCount);
    }

    // 只剩最近 10 份，最早的两份（第一份与第二份）已经被删除
    char firstPrefix[16];
    char secondPrefix[16];
    memset(firstPrefix, 0, sizeof(firstPrefix));
    memset(secondPrefix, 0, sizeof(secondPrefix));
    CHECK(MakeTimePrefix(BASE_TIME, firstPrefix, sizeof(firstPrefix)));
    CHECK(MakeTimePrefix(BASE_TIME + TIME_STEP_SECONDS, secondPrefix, sizeof(secondPrefix)));
    bool oldestExists = false;
    const size_t remaining = CountSnapshotDirectories(tree.SnapshotPath(), firstPrefix, secondPrefix, oldestExists);
    CHECK_UINT(MAX_SNAPSHOT_COUNT, remaining);
    CHECK(!oldestExists);

    // 额外放置的文件与目录还在
    char notesPath[PATH_BUFFER_BYTES];
    CHECK(JoinPath(tree.SnapshotPath(), NOTES_NAME, notesPath, sizeof(notesPath)));
    CHECK(PathExists(notesPath));
    CHECK(PathExists(otherPath));
}

TEST_CASE(ConfigSnapshotKeepsNewestWhenClockGoesBack)
{
    TempSnapshotTree tree;
    CHECK(tree.Create());
    CHECK(WriteFile(tree.ConfigPath(), NETWORK_CONFIG, NETWORK_CONTENT));

    const char* const items[] = { NETWORK_CONFIG };
    for (size_t index = 0; index < MAX_SNAPSHOT_COUNT; ++index) {
        // 每轮使用新的 Arena
        Arena roundArena(ARENA_CHUNK_BYTES, ARENA_MAX_BYTES);
        Array<TextView> roundNames(roundArena);
        TextView name;
        name.data = items[0];
        name.length = strlen(items[0]);
        const Status pushStatus = roundNames.Push(name);
        CHECK(pushStatus.IsOk());
        ConfigSnapshot snapshot;
        // 时间从 BASE_TIME + 1 递增到 BASE_TIME + 10
        const int64_t nowSeconds = BASE_TIME + 1 + static_cast<int64_t>(index);
        const Status status = CreateConfigSnapshot(roundArena, tree.SnapshotPath(), tree.ConfigPath(), roundNames, nowSeconds, snapshot);
        CHECK(status.IsOk());
        CHECK_UINT(1, snapshot.fileCount);
    }

    // 时钟回退到 BASE_TIME - 86400 后再建一份，刚建立的一份不能被当成最旧的删掉
    Arena backArena(ARENA_CHUNK_BYTES, ARENA_MAX_BYTES);
    Array<TextView> backNames(backArena);
    TextView backName;
    backName.data = items[0];
    backName.length = strlen(items[0]);
    const Status backPushStatus = backNames.Push(backName);
    CHECK(backPushStatus.IsOk());
    ConfigSnapshot backSnapshot;
    const int64_t backSeconds = BASE_TIME - 86400;
    const Status backStatus = CreateConfigSnapshot(backArena, tree.SnapshotPath(), tree.ConfigPath(), backNames, backSeconds, backSnapshot);
    CHECK(backStatus.IsOk());
    CHECK_UINT(1, backSnapshot.fileCount);

    // 目录里仍然只有 10 份，第 11 份还在，BASE_TIME + 1 的那份已经被删除
    char backPrefix[16];
    char firstPrefix[16];
    memset(backPrefix, 0, sizeof(backPrefix));
    memset(firstPrefix, 0, sizeof(firstPrefix));
    CHECK(MakeTimePrefix(backSeconds, backPrefix, sizeof(backPrefix)));
    CHECK(MakeTimePrefix(BASE_TIME + 1, firstPrefix, sizeof(firstPrefix)));
    bool prefixExists = false;
    const size_t remaining = CountSnapshotDirectories(tree.SnapshotPath(), backPrefix, firstPrefix, prefixExists);
    CHECK_UINT(MAX_SNAPSHOT_COUNT, remaining);
    CHECK(SnapshotWithPrefixExists(tree.SnapshotPath(), backPrefix));
    CHECK(!SnapshotWithPrefixExists(tree.SnapshotPath(), firstPrefix));
}
