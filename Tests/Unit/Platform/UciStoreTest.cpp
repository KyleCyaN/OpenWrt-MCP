// UCI 配置读取的单元测试：读取配置、合并未提交改动、改动列表与配置名列表。
// SPDX-License-Identifier: GPL-3.0-only

#include "Support/TestFramework.h"

#include "Base/Arena.h"
#include "Base/Array.h"
#include "Base/Status.h"
#include "Base/TextView.h"
#include "Platform/UciStore.h"

#include <stddef.h>
#include <stdio.h>
#include <string.h>
#include <sys/stat.h>
#include <unistd.h>

using Base::Arena;
using Base::Array;
using Base::Status;
using Base::StatusCode;
using Base::TextView;
using Platform::FindUciValue;
using Platform::IsValidUciName;
using Platform::ListUciPackages;
using Platform::ReadUciChanges;
using Platform::ReadUciPackage;
using Platform::UciChange;
using Platform::UciDirectories;
using Platform::UciPackage;
using Platform::UciSection;

namespace {
// 测试用内存池的块大小与总量上限
const size_t ARENA_CHUNK_BYTES = 4096;
const size_t ARENA_MAX_BYTES = 1048576;

// 测试配置名与临时目录名
const char* const CONFIG_NAME = "openwrtmcptestone";
const char* const SECOND_CONFIG_NAME = "openwrtmcptesttwo";

// 测试用临时目录树：在 /tmp 下创建 config 与 pending 两个目录，析构时删除其中的文件与目录
class TempUciTree {
public:
    TempUciTree() { treePath[0] = '\0'; }

    ~TempUciTree()
    {
        RemoveFiles();
    }

    // 创建目录树，失败返回 false
    bool Create()
    {
        char rootBuffer[256];
        memset(rootBuffer, 0, sizeof(rootBuffer));
        const int rootWritten = snprintf(rootBuffer, sizeof(rootBuffer), "/tmp/openwrt-mcp-uci-XXXXXX");
        if (rootWritten < 0 || static_cast<size_t>(rootWritten) >= sizeof(rootBuffer)
            || mkdtemp(rootBuffer) == nullptr) {
            return false;
        }
        memset(treePath, 0, sizeof(treePath));
        const int pathWritten = snprintf(treePath, sizeof(treePath), "%s", rootBuffer);
        if (pathWritten < 0 || static_cast<size_t>(pathWritten) >= sizeof(treePath)) {
            treePath[0] = '\0';
            return false;
        }
        if (mkdir(ConfigPath(), 0700) != 0) {
            return false;
        }
        if (mkdir(PendingPath(), 0700) != 0) {
            return false;
        }
        return true;
    }

    // 配置目录的路径
    const char* ConfigPath()
    {
        const int written = snprintf(configPath, sizeof(configPath), "%s/config", treePath);
        if (written < 0 || static_cast<size_t>(written) >= sizeof(configPath)) {
            configPath[0] = '\0';
        }
        return configPath;
    }

    // 未提交改动目录的路径
    const char* PendingPath()
    {
        const int written = snprintf(pendingPath, sizeof(pendingPath), "%s/pending", treePath);
        if (written < 0 || static_cast<size_t>(written) >= sizeof(pendingPath)) {
            pendingPath[0] = '\0';
        }
        return pendingPath;
    }

    // 拼出目录下的文件路径；放不下时得到空字符串
    static void JoinPath(char* output, size_t outputBytes, const char* directory, const char* fileName)
    {
        const int written = snprintf(output, outputBytes, "%s/%s", directory, fileName);
        if (written < 0 || static_cast<size_t>(written) >= outputBytes) {
            output[0] = '\0';
        }
    }

    // 写入文件，失败返回 false
    static bool WriteText(const char* filePath, const char* content)
    {
        FILE* file = fopen(filePath, "wb");
        if (file == nullptr) {
            return false;
        }
        const size_t length = strlen(content);
        const size_t written = fwrite(content, 1, length, file);
        const int closeResult = fclose(file);
        return written == length && closeResult == 0;
    }

    // 读取文件内容到 output；失败返回 false
    static bool ReadText(const char* filePath, char* output, size_t outputBytes)
    {
        FILE* file = fopen(filePath, "rb");
        if (file == nullptr) {
            return false;
        }
        const size_t readBytes = fread(output, 1, outputBytes - 1, file);
        fclose(file);
        output[readBytes] = '\0';
        return true;
    }

    // 删除临时目录里的测试文件与目录
    void RemoveFiles()
    {
        if (treePath[0] == '\0') {
            return;
        }
        const char* names[] = { CONFIG_NAME, SECOND_CONFIG_NAME, "x.bak", "bad", "subdir" };
        for (size_t index = 0; index < 5; ++index) {
            char filePath[512];
            JoinPath(filePath, sizeof(filePath), ConfigPath(), names[index]);
            unlink(filePath);
            rmdir(filePath);
        }
        char pendingFile[512];
        JoinPath(pendingFile, sizeof(pendingFile), PendingPath(), CONFIG_NAME);
        unlink(pendingFile);
        rmdir(PendingPath());
        rmdir(ConfigPath());
        rmdir(treePath);
        treePath[0] = '\0';
    }

private:
    char treePath[256];
    char configPath[512];
    char pendingPath[512];
};

// 合法的配置文件内容
const char* const VALID_CONFIG =
    "config device 'one'\n"
    "\toption name 'eth0'\n"
    "\tlist ports 'a'\n"
    "\tlist ports 'b c'\n"
    "\n"
    "config rule\n"
    "\toption target 'ACCEPT'\n";

// 未提交的改动内容
const char* const PENDING_CHANGES =
    "openwrtmcptestone.one.name='eth1'\n"
    "-openwrtmcptestone.one.ports\n";
}

TEST_CASE(UciStoreReadPackage)
{
    TempUciTree tree;
    CHECK(tree.Create());
    char configFile[512];
    TempUciTree::JoinPath(configFile, sizeof(configFile), tree.ConfigPath(), CONFIG_NAME);
    CHECK(TempUciTree::WriteText(configFile, VALID_CONFIG));

    Arena arena(ARENA_CHUNK_BYTES, ARENA_MAX_BYTES);
    UciDirectories directories = { tree.ConfigPath(), tree.PendingPath() };
    UciPackage package;
    Status status = ReadUciPackage(arena, directories, TextView::FromCString(CONFIG_NAME), false, package);
    CHECK(status.IsOk());

    CHECK(package.name.Equals(TextView::FromCString(CONFIG_NAME)));
    CHECK_UINT(2, package.sectionCount);
    CHECK(package.sections != nullptr);

    const UciSection& device = package.sections[0];
    CHECK(device.name.Equals(TextView::FromCString("one")));
    CHECK(device.type.Equals(TextView::FromCString("device")));
    CHECK(!device.isAnonymous);
    CHECK_UINT(2, device.optionCount);
    CHECK(device.options != nullptr);
    CHECK(device.options[0].name.Equals(TextView::FromCString("name")));
    CHECK(!device.options[0].isList);
    CHECK_UINT(1, device.options[0].valueCount);
    CHECK(device.options[0].values[0].Equals(TextView::FromCString("eth0")));
    CHECK(device.options[1].name.Equals(TextView::FromCString("ports")));
    CHECK(device.options[1].isList);
    CHECK_UINT(2, device.options[1].valueCount);
    CHECK(device.options[1].values[0].Equals(TextView::FromCString("a")));
    CHECK(device.options[1].values[1].Equals(TextView::FromCString("b c")));

    const UciSection& rule = package.sections[1];
    CHECK(rule.type.Equals(TextView::FromCString("rule")));
    CHECK(rule.isAnonymous);
    CHECK(rule.name.length > 0);
    CHECK_UINT(1, rule.optionCount);
    CHECK(rule.options[0].name.Equals(TextView::FromCString("target")));
    CHECK(rule.options[0].values[0].Equals(TextView::FromCString("ACCEPT")));

    // FindUciValue 取第一个值
    TextView nameValue = FindUciValue(device, "name");
    CHECK(nameValue.Equals(TextView::FromCString("eth0")));
    CHECK_UINT(4, nameValue.length);
    TextView portsValue = FindUciValue(device, "ports");
    CHECK(portsValue.Equals(TextView::FromCString("a")));
    TextView missingValue = FindUciValue(device, "missing");
    CHECK(missingValue.data == nullptr);
    CHECK_UINT(0, missingValue.length);

    tree.RemoveFiles();
}

TEST_CASE(UciStorePendingChanges)
{
    TempUciTree tree;
    CHECK(tree.Create());
    char configFile[512];
    TempUciTree::JoinPath(configFile, sizeof(configFile), tree.ConfigPath(), CONFIG_NAME);
    CHECK(TempUciTree::WriteText(configFile, VALID_CONFIG));
    char pendingFile[512];
    TempUciTree::JoinPath(pendingFile, sizeof(pendingFile), tree.PendingPath(), CONFIG_NAME);
    CHECK(TempUciTree::WriteText(pendingFile, PENDING_CHANGES));

    Arena arena(ARENA_CHUNK_BYTES, ARENA_MAX_BYTES);
    UciDirectories directories = { tree.ConfigPath(), tree.PendingPath() };

    // 不合并未提交的改动
    UciPackage savedPackage;
    CHECK(ReadUciPackage(arena, directories, TextView::FromCString(CONFIG_NAME), false, savedPackage).IsOk());
    CHECK_UINT(2, savedPackage.sectionCount);
    CHECK(FindUciValue(savedPackage.sections[0], "name").Equals(TextView::FromCString("eth0")));
    CHECK(FindUciValue(savedPackage.sections[0], "ports").Equals(TextView::FromCString("a")));

    // 合并未提交的改动
    UciPackage mergedPackage;
    CHECK(ReadUciPackage(arena, directories, TextView::FromCString(CONFIG_NAME), true, mergedPackage).IsOk());
    CHECK_UINT(2, mergedPackage.sectionCount);
    CHECK(mergedPackage.sections[0].name.Equals(TextView::FromCString("one")));
    CHECK(FindUciValue(mergedPackage.sections[0], "name").Equals(TextView::FromCString("eth1")));
    CHECK(FindUciValue(mergedPackage.sections[0], "ports").data == nullptr);

    // 改动列表
    Array<UciChange> changes(arena);
    CHECK(ReadUciChanges(arena, directories, TextView::FromCString(CONFIG_NAME), changes).IsOk());
    CHECK_UINT(2, changes.Count());
    const UciChange& setName = changes.At(0);
    CHECK_TEXT("set", setName.operation);
    CHECK(setName.section.Equals(TextView::FromCString("one")));
    CHECK(setName.option.Equals(TextView::FromCString("name")));
    CHECK(setName.value.Equals(TextView::FromCString("eth1")));
    const UciChange& removePorts = changes.At(1);
    CHECK_TEXT("remove", removePorts.operation);
    CHECK(removePorts.section.Equals(TextView::FromCString("one")));
    CHECK(removePorts.option.Equals(TextView::FromCString("ports")));
    CHECK_UINT(0, removePorts.value.length);

    // 读取后配置文件与未提交的改动文件内容不变
    char savedConfig[1024];
    CHECK(TempUciTree::ReadText(configFile, savedConfig, sizeof(savedConfig)));
    CHECK_TEXT(VALID_CONFIG, savedConfig);
    char savedPending[1024];
    CHECK(TempUciTree::ReadText(pendingFile, savedPending, sizeof(savedPending)));
    CHECK_TEXT(PENDING_CHANGES, savedPending);

    tree.RemoveFiles();
}

TEST_CASE(UciStoreRejectsInvalidName)
{
    TempUciTree tree;
    CHECK(tree.Create());
    Arena arena(ARENA_CHUNK_BYTES, ARENA_MAX_BYTES);
    UciDirectories directories = { tree.ConfigPath(), tree.PendingPath() };

    char toolong[66];
    memset(toolong, 'a', 65);
    toolong[65] = '\0';

    const char* const badNames[] = { "../passwd", "", "a/b", toolong };
    for (size_t index = 0; index < 4; ++index) {
        UciPackage badPackage;
        Status status = ReadUciPackage(arena, directories, TextView::FromCString(badNames[index]), false, badPackage);
        CHECK(status.code == StatusCode::INVALID_ARGUMENT);
        CHECK_TEXT("invalid configuration name", status.message);
    }
    CHECK(!IsValidUciName(TextView::FromCString("../passwd")));
    CHECK(!IsValidUciName(TextView::FromCString("")));
    CHECK(!IsValidUciName(TextView::FromCString("a/b")));
    CHECK(!IsValidUciName(TextView::FromCString(toolong)));
    CHECK(IsValidUciName(TextView::FromCString("openwrtmcptest-one_2")));
    CHECK(!IsValidUciName(TextView::FromCString("a.b")));

    tree.RemoveFiles();
}

TEST_CASE(UciStoreRejectsMissingAndBadFile)
{
    TempUciTree tree;
    CHECK(tree.Create());
    Arena arena(ARENA_CHUNK_BYTES, ARENA_MAX_BYTES);
    UciDirectories directories = { tree.ConfigPath(), tree.PendingPath() };

    UciPackage missingPackage;
    Status missingStatus = ReadUciPackage(arena, directories, TextView::FromCString(CONFIG_NAME), false, missingPackage);
    CHECK(missingStatus.code == StatusCode::NOT_FOUND);
    CHECK_TEXT("configuration not found", missingStatus.message);

    char badFile[512];
    TempUciTree::JoinPath(badFile, sizeof(badFile), tree.ConfigPath(), "bad");
    CHECK(TempUciTree::WriteText(badFile, "config '\n"));
    UciPackage badPackage;
    Status badStatus = ReadUciPackage(arena, directories, TextView::FromCString("bad"), false, badPackage);
    CHECK(badStatus.code == StatusCode::UNAVAILABLE);
    CHECK_TEXT("cannot parse configuration", badStatus.message);

    Array<UciChange> changes(arena);
    Status missingChangeStatus = ReadUciChanges(arena, directories, TextView::FromCString(CONFIG_NAME), changes);
    CHECK(missingChangeStatus.code == StatusCode::NOT_FOUND);
    CHECK_UINT(0, changes.Count());

    tree.RemoveFiles();
}

TEST_CASE(UciStoreListPackages)
{
    TempUciTree tree;
    CHECK(tree.Create());
    char firstFile[512];
    TempUciTree::JoinPath(firstFile, sizeof(firstFile), tree.ConfigPath(), SECOND_CONFIG_NAME);
    CHECK(TempUciTree::WriteText(firstFile, VALID_CONFIG));
    char secondFile[512];
    TempUciTree::JoinPath(secondFile, sizeof(secondFile), tree.ConfigPath(), CONFIG_NAME);
    CHECK(TempUciTree::WriteText(secondFile, VALID_CONFIG));
    char backupFile[512];
    TempUciTree::JoinPath(backupFile, sizeof(backupFile), tree.ConfigPath(), "x.bak");
    CHECK(TempUciTree::WriteText(backupFile, VALID_CONFIG));
    char subdirectory[512];
    TempUciTree::JoinPath(subdirectory, sizeof(subdirectory), tree.ConfigPath(), "subdir");
    CHECK(mkdir(subdirectory, 0700) == 0);

    Arena arena(ARENA_CHUNK_BYTES, ARENA_MAX_BYTES);
    UciDirectories directories = { tree.ConfigPath(), tree.PendingPath() };
    Array<TextView> names(arena);
    CHECK(ListUciPackages(arena, directories, names).IsOk());
    CHECK_UINT(2, names.Count());
    CHECK(names.At(0).Equals(TextView::FromCString(CONFIG_NAME)));
    CHECK(names.At(1).Equals(TextView::FromCString(SECOND_CONFIG_NAME)));

    // 目录不存在
    UciDirectories missingDirectories = { "/tmp/openwrt-mcp-missing-directory", tree.PendingPath() };
    Array<TextView> missingNames(arena);
    Status missingStatus = ListUciPackages(arena, missingDirectories, missingNames);
    CHECK(missingStatus.code == StatusCode::NOT_FOUND);
    CHECK_TEXT("configuration directory not found", missingStatus.message);

    tree.RemoveFiles();
}
