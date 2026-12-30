// file_list 工具的单元测试：参数检查、目录遍历、受保护路径登记与描述符回收。
// SPDX-License-Identifier: GPL-3.0-only

#include "Support/TestFramework.h"

#include "Base/Arena.h"
#include "Base/Status.h"
#include "Base/TextBuffer.h"
#include "Base/TextView.h"
#include "Json/JsonValue.h"
#include "Json/JsonWriter.h"
#include "System/Clock.h"
#include "Tools/Tool.h"

#include <dirent.h>
#include <fcntl.h>
#include <stddef.h>
#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/stat.h>
#include <sys/types.h>
#include <unistd.h>

// 工具目录里声明的描述
namespace Tools::FileList {
extern const ToolSpec SPEC;
}

using Base::Arena;
using Base::Status;
using Base::StatusCode;
using Base::TextBuffer;
using Base::TextView;
using Json::JsonDocument;
using Json::JsonValue;
using Json::JsonWriter;
using System::MonotonicMs;
using Tools::RiskLevel;
using Tools::ToolContext;
using Tools::ToolSpec;

namespace {
// 测试用内存池的块大小与总量上限
const size_t ARENA_CHUNK_BYTES = 4096;
const size_t ARENA_MAX_BYTES = 4194304;

// 输出缓冲上限与期限
const size_t OUTPUT_LIMIT = 262144;
const int64_t TEST_TIMEOUT_MS = 10000;

// 临时目录里要删除的条目（子项先删，目录后删）
const char* const TEMP_ENTRIES[] = {
    "file.txt", "x.key", "sub/inner.txt", "sub", "link", "fifo", ".ssh/id.txt", ".ssh",
};
const size_t TEMP_ENTRY_COUNT = sizeof(TEMP_ENTRIES) / sizeof(TEMP_ENTRIES[0]);

// 由常量文本构造视图的简写
TextView View(const char* text)
{
    return TextView::FromCString(text);
}

// 统计 /proc/self/fd 里的条目数
size_t CountOpenDescriptors()
{
    DIR* directory = opendir("/proc/self/fd");
    if (directory == nullptr) {
        return 0;
    }
    size_t count = 0;
    struct dirent* entry = readdir(directory);
    while (entry != nullptr) {
        if (strcmp(entry->d_name, ".") != 0 && strcmp(entry->d_name, "..") != 0) {
            ++count;
        }
        entry = readdir(directory);
    }
    closedir(directory);
    return count;
}

// 测试用临时目录：在 /tmp 下创建，析构时删除
class TempDirectory {
public:
    TempDirectory() { path[0] = '\0'; }
    ~TempDirectory() { Remove(); }

    // 创建 /tmp 下的临时目录，失败返回 false
    bool Create()
    {
        char pattern[64];
        memset(pattern, 0, sizeof(pattern));
        if (snprintf(pattern, sizeof(pattern), "/tmp/openwrt-mcp-list-XXXXXX") < 0) {
            return false;
        }
        char* created = mkdtemp(pattern);
        if (created == nullptr) {
            return false;
        }
        memset(path, 0, sizeof(path));
        const int written = snprintf(path, sizeof(path), "%s", created);
        return written >= 0 && static_cast<size_t>(written) < sizeof(path);
    }

    // 拼出目录下某个条目的路径
    void EntryPath(char* output, size_t outputBytes, const char* entryName) const
    {
        (void)snprintf(output, outputBytes, "%s/%s", path, entryName);
    }

    // 写入一个文件，失败返回 false
    bool WriteFile(const char* entryName, const char* content)
    {
        char filePath[512];
        EntryPath(filePath, sizeof(filePath), entryName);
        int descriptor = open(filePath, O_WRONLY | O_CREAT | O_TRUNC, 0600);
        if (descriptor < 0) {
            return false;
        }
        const size_t length = strlen(content);
        const ssize_t written = write(descriptor, content, length);
        close(descriptor);
        return written >= 0 && static_cast<size_t>(written) == length;
    }

    // 建立子目录，失败返回 false
    bool MakeDirectory(const char* entryName)
    {
        char directoryPath[512];
        EntryPath(directoryPath, sizeof(directoryPath), entryName);
        return mkdir(directoryPath, 0700) == 0;
    }

    // 建立符号链接，失败返回 false
    bool MakeSymlink(const char* target, const char* entryName)
    {
        char linkPath[512];
        EntryPath(linkPath, sizeof(linkPath), entryName);
        return symlink(target, linkPath) == 0;
    }

    // 建立 FIFO，失败返回 false
    bool MakeFifo(const char* entryName)
    {
        char fifoPath[512];
        EntryPath(fifoPath, sizeof(fifoPath), entryName);
        return mkfifo(fifoPath, 0600) == 0;
    }

    // 删除临时目录里的测试文件与目录
    void Remove()
    {
        if (path[0] == '\0') {
            return;
        }
        for (size_t index = 0; index < TEMP_ENTRY_COUNT; ++index) {
            char entryPath[512];
            EntryPath(entryPath, sizeof(entryPath), TEMP_ENTRIES[index]);
            unlink(entryPath);
            rmdir(entryPath);
        }
        rmdir(path);
        path[0] = '\0';
    }

    const char* Path() const { return path; }

private:
    char path[256];
};

// 解析参数文本并调用 handler，输出写入 output
Status CallHandler(Arena& arena, TextBuffer& output, JsonDocument& argumentDocument, const char* argumentsJson)
{
    const Status parseStatus = argumentDocument.Parse(View(argumentsJson));
    CHECK(parseStatus.IsOk());
    ToolContext context = {arena, View("test-client"), MonotonicMs() + TEST_TIMEOUT_MS};
    JsonWriter writer(output);
    return Tools::FileList::SPEC.handler(context, argumentDocument.Root(), writer);
}

// 拼出 path 参数对应的 JSON 文本量
void BuildPathArguments(char* output, size_t outputBytes, const char* path)
{
    (void)snprintf(output, outputBytes, "{\"path\":\"%s\"}", path);
}

// 检查输出里有没有某个完整路径，并取出对应的条目对象
bool FindEntry(const JsonValue& entries, const char* fullPath, JsonValue& found)
{
    for (size_t index = 0; index < entries.ItemCount(); ++index) {
        JsonValue entry;
        if (!entries.ItemAt(index, entry)) {
            continue;
        }
        JsonValue pathValue;
        if (!entry.FindMember("path", pathValue)) {
            continue;
        }
        TextView entryPath = View("");
        if (!pathValue.GetText(entryPath)) {
            continue;
        }
        if (entryPath.Equals(View(fullPath))) {
            found = entry;
            return true;
        }
    }
    return false;
}

// 取布尔成员
bool GetBoolMember(const JsonValue& object, const char* name, bool& value)
{
    JsonValue member;
    if (!object.FindMember(name, member)) {
        return false;
    }
    return member.GetBool(value);
}

// 取文本成员
bool GetTextMember(const JsonValue& object, const char* name, TextView& value)
{
    JsonValue member;
    if (!object.FindMember(name, member)) {
        return false;
    }
    return member.GetText(value);
}
}

TEST_CASE(FileListListedInCatalog)
{
    bool found = false;
    for (size_t index = 0; index < Tools::TOOL_COUNT; ++index) {
        const ToolSpec* tool = Tools::TOOL_CATALOG[index];
        if (tool != nullptr && tool->name != nullptr && strcmp(tool->name, "file_list") == 0) {
            found = true;
            CHECK(tool->risk == RiskLevel::READ_ONLY);
            CHECK(tool->isAvailable == nullptr);
            CHECK(tool->handler != nullptr);
        }
    }
    CHECK(found);
}

TEST_CASE(FileListSchemaIsValidJson)
{
    JsonDocument document;
    CHECK(document.Parse(View(Tools::FileList::SPEC.inputSchema)).IsOk());
    JsonValue root = document.Root();
    CHECK(root.Type() == Json::JsonType::OBJECT);
}

TEST_CASE(FileListRejectsUnknownArgument)
{
    Arena arena(ARENA_CHUNK_BYTES, ARENA_MAX_BYTES);
    TextBuffer output(arena, OUTPUT_LIMIT);
    JsonDocument argumentDocument;
    const Status status = CallHandler(arena, output, argumentDocument, "{\"x\":1}");
    CHECK(status.code == StatusCode::INVALID_ARGUMENT);
    CHECK_TEXT("x: unknown argument", status.message);
}

TEST_CASE(FileListValidatesArguments)
{
    Arena arena(ARENA_CHUNK_BYTES, ARENA_MAX_BYTES);
    TextBuffer output(arena, OUTPUT_LIMIT);

    // 缺少必填的 path
    JsonDocument missingDocument;
    const Status missing = CallHandler(arena, output, missingDocument, "{}");
    CHECK(missing.code == StatusCode::INVALID_ARGUMENT);
    CHECK_TEXT("path: required", missing.message);

    // path 类型错误与超长
    JsonDocument wrongTypeDocument;
    const Status wrongType = CallHandler(arena, output, wrongTypeDocument, "{\"path\":5}");
    CHECK(wrongType.code == StatusCode::INVALID_ARGUMENT);
    CHECK_TEXT("path: wrong type", wrongType.message);

    char longPath[4200];
    memset(longPath, 'a', sizeof(longPath) - 1);
    longPath[sizeof(longPath) - 1] = '\0';
    char longArguments[4400];
    (void)snprintf(longArguments, sizeof(longArguments), "{\"path\":\"%s\"}", longPath);
    JsonDocument tooLongDocument;
    const Status tooLong = CallHandler(arena, output, tooLongDocument, longArguments);
    CHECK(tooLong.code == StatusCode::INVALID_ARGUMENT);
    CHECK_TEXT("path: too long", tooLong.message);

    // depth 越界与类型错误
    JsonDocument depthDocument;
    const Status depthLow = CallHandler(arena, output, depthDocument, "{\"path\":\"/tmp\",\"depth\":0}");
    CHECK(depthLow.code == StatusCode::INVALID_ARGUMENT);
    CHECK_TEXT("depth: out of range", depthLow.message);
    JsonDocument depthHighDocument;
    const Status depthHigh = CallHandler(arena, output, depthHighDocument, "{\"path\":\"/tmp\",\"depth\":5}");
    CHECK(depthHigh.code == StatusCode::INVALID_ARGUMENT);
    CHECK_TEXT("depth: out of range", depthHigh.message);
    JsonDocument depthTypeDocument;
    const Status depthType = CallHandler(arena, output, depthTypeDocument, "{\"path\":\"/tmp\",\"depth\":\"2\"}");
    CHECK(depthType.code == StatusCode::INVALID_ARGUMENT);
    CHECK_TEXT("depth: wrong type", depthType.message);

    // limit 越界与类型错误
    JsonDocument limitLowDocument;
    const Status limitLow = CallHandler(arena, output, limitLowDocument, "{\"path\":\"/tmp\",\"limit\":0}");
    CHECK(limitLow.code == StatusCode::INVALID_ARGUMENT);
    CHECK_TEXT("limit: out of range", limitLow.message);
    JsonDocument limitHighDocument;
    const Status limitHigh = CallHandler(arena, output, limitHighDocument, "{\"path\":\"/tmp\",\"limit\":1001}");
    CHECK(limitHigh.code == StatusCode::INVALID_ARGUMENT);
    CHECK_TEXT("limit: out of range", limitHigh.message);
    JsonDocument limitTypeDocument;
    const Status limitType = CallHandler(arena, output, limitTypeDocument, "{\"path\":\"/tmp\",\"limit\":\"2\"}");
    CHECK(limitType.code == StatusCode::INVALID_ARGUMENT);
    CHECK_TEXT("limit: wrong type", limitType.message);
}

TEST_CASE(FileListListsEntries)
{
    TempDirectory directory;
    CHECK(directory.Create());
    CHECK(directory.WriteFile("file.txt", "hello"));
    CHECK(directory.WriteFile("x.key", "private"));
    CHECK(directory.MakeDirectory("sub"));
    CHECK(directory.WriteFile("sub/inner.txt", "inner"));
    CHECK(directory.MakeDirectory(".ssh"));
    CHECK(directory.WriteFile(".ssh/id.txt", "secret"));
    CHECK(directory.MakeFifo("fifo"));
    CHECK(directory.MakeSymlink("sub", "link"));

    // 设定准确的权限位，核对 mode 输出
    char fullPath[512];
    directory.EntryPath(fullPath, sizeof(fullPath), "file.txt");
    CHECK(chmod(fullPath, 0640) == 0);
    directory.EntryPath(fullPath, sizeof(fullPath), "sub");
    CHECK(chmod(fullPath, 01755) == 0);

    Arena arena(ARENA_CHUNK_BYTES, ARENA_MAX_BYTES);
    TextBuffer output(arena, OUTPUT_LIMIT);
    JsonDocument argumentDocument;
    char arguments[512];
    BuildPathArguments(arguments, sizeof(arguments), directory.Path());
    const size_t before = CountOpenDescriptors();
    const Status status = CallHandler(arena, output, argumentDocument, arguments);
    const size_t after = CountOpenDescriptors();
    CHECK(status.IsOk());
    CHECK_UINT(before, after);

    JsonDocument document;
    CHECK(document.Parse(output.View()).IsOk());
    JsonValue root = document.Root();
    CHECK(root.Type() == Json::JsonType::OBJECT);

    // 结果字段
    TextView reportedPath = View("");
    CHECK(GetTextMember(root, "path", reportedPath));
    CHECK(reportedPath.Equals(View(directory.Path())));
    JsonValue countValue;
    CHECK(root.FindMember("count", countValue));
    int64_t count = 0;
    CHECK(countValue.GetInt64(count));
    CHECK_INT(6, count);
    bool truncated = true;
    CHECK(GetBoolMember(root, "truncated", truncated));
    CHECK(!truncated);
    JsonValue notice;
    CHECK(root.FindMember("notice", notice));

    JsonValue entries;
    CHECK(root.FindMember("entries", entries));
    CHECK(entries.Type() == Json::JsonType::ARRAY);
    CHECK_UINT(6, entries.ItemCount());

    // 普通文件
    directory.EntryPath(fullPath, sizeof(fullPath), "file.txt");
    {
        JsonValue fileEntry;
        CHECK(FindEntry(entries, fullPath, fileEntry));
        TextView typeText = View("");
        CHECK(GetTextMember(fileEntry, "type", typeText));
        CHECK(typeText.Equals(View("file")));
        JsonValue sizeValue;
        CHECK(fileEntry.FindMember("sizeBytes", sizeValue));
        int64_t sizeBytes = 0;
        CHECK(sizeValue.GetInt64(sizeBytes));
        CHECK_INT(5, sizeBytes);
        TextView modeText = View("");
        CHECK(GetTextMember(fileEntry, "mode", modeText));
        CHECK(modeText.Equals(View("0640")));
        bool flag = true;
        CHECK(!GetBoolMember(fileEntry, "protected", flag));
        CHECK(!GetBoolMember(fileEntry, "mountPoint", flag));
        TextView modifiedText = View("");
        CHECK(GetTextMember(fileEntry, "modified", modifiedText));
        CHECK_UINT(20, modifiedText.length);
        CHECK(modifiedText.length == 20 && modifiedText.data[4] == '-');
        CHECK(modifiedText.length == 20 && modifiedText.data[19] == 'Z');
    }

    // 子目录
    directory.EntryPath(fullPath, sizeof(fullPath), "sub");
    {
        JsonValue subEntry;
        CHECK(FindEntry(entries, fullPath, subEntry));
        TextView typeText = View("");
        CHECK(GetTextMember(subEntry, "type", typeText));
        CHECK(typeText.Equals(View("directory")));
        TextView modeText = View("");
        CHECK(GetTextMember(subEntry, "mode", modeText));
        CHECK(modeText.Equals(View("1755")));
    }

    // 深度为 1 时不进入子目录
    {
        char deepPath[512];
        directory.EntryPath(deepPath, sizeof(deepPath), "sub/inner.txt");
        JsonValue innerEntry;
        CHECK(!FindEntry(entries, deepPath, innerEntry));
    }

    // 受保护的条目只登记
    directory.EntryPath(fullPath, sizeof(fullPath), "x.key");
    {
        JsonValue keyEntry;
        CHECK(FindEntry(entries, fullPath, keyEntry));
        bool isProtected = false;
        CHECK(GetBoolMember(keyEntry, "protected", isProtected));
        CHECK(isProtected);
        TextView typeText = View("");
        CHECK(!GetTextMember(keyEntry, "type", typeText));
    }
    directory.EntryPath(fullPath, sizeof(fullPath), ".ssh");
    {
        JsonValue sshEntry;
        CHECK(FindEntry(entries, fullPath, sshEntry));
        bool isProtected = false;
        CHECK(GetBoolMember(sshEntry, "protected", isProtected));
        CHECK(isProtected);
    }
    {
        char sshInnerPath[512];
        directory.EntryPath(sshInnerPath, sizeof(sshInnerPath), ".ssh/id.txt");
        JsonValue sshInnerEntry;
        CHECK(!FindEntry(entries, sshInnerPath, sshInnerEntry));
    }

    // 符号链接不跟随
    directory.EntryPath(fullPath, sizeof(fullPath), "link");
    {
        JsonValue linkEntry;
        CHECK(FindEntry(entries, fullPath, linkEntry));
        TextView typeText = View("");
        CHECK(GetTextMember(linkEntry, "type", typeText));
        CHECK(typeText.Equals(View("symlink")));
        TextView targetText = View("");
        CHECK(GetTextMember(linkEntry, "target", targetText));
        CHECK(targetText.Equals(View("sub")));
    }

    // FIFO
    directory.EntryPath(fullPath, sizeof(fullPath), "fifo");
    {
        JsonValue fifoEntry;
        CHECK(FindEntry(entries, fullPath, fifoEntry));
        TextView typeText = View("");
        CHECK(GetTextMember(fifoEntry, "type", typeText));
        CHECK(typeText.Equals(View("fifo")));
    }

    // 深度为 2 时进入子目录
    char deepPath[512];
    directory.EntryPath(deepPath, sizeof(deepPath), "sub/inner.txt");
    TextBuffer deepOutput(arena, OUTPUT_LIMIT);
    JsonDocument deepArguments;
    char deepJson[512];
    (void)snprintf(deepJson, sizeof(deepJson), "{\"path\":\"%s\",\"depth\":2}", directory.Path());
    CHECK(CallHandler(arena, deepOutput, deepArguments, deepJson).IsOk());
    JsonDocument deepDocument;
    CHECK(deepDocument.Parse(deepOutput.View()).IsOk());
    JsonValue deepEntries;
    CHECK(deepDocument.Root().FindMember("entries", deepEntries));
    JsonValue foundInner;
    CHECK(FindEntry(deepEntries, deepPath, foundInner));
    CHECK_UINT(7, deepEntries.ItemCount());
}

TEST_CASE(FileListRespectsLimit)
{
    TempDirectory directory;
    CHECK(directory.Create());
    CHECK(directory.WriteFile("file.txt", "hello"));
    CHECK(directory.MakeDirectory("sub"));
    CHECK(directory.WriteFile("sub/inner.txt", "inner"));

    Arena arena(ARENA_CHUNK_BYTES, ARENA_MAX_BYTES);
    TextBuffer output(arena, OUTPUT_LIMIT);
    JsonDocument argumentDocument;
    char arguments[512];
    (void)snprintf(arguments, sizeof(arguments), "{\"path\":\"%s\",\"limit\":1}", directory.Path());
    CHECK(CallHandler(arena, output, argumentDocument, arguments).IsOk());

    JsonDocument document;
    CHECK(document.Parse(output.View()).IsOk());
    JsonValue root = document.Root();
    JsonValue countValue;
    CHECK(root.FindMember("count", countValue));
    int64_t count = 0;
    CHECK(countValue.GetInt64(count));
    CHECK_INT(1, count);
    bool truncated = false;
    CHECK(GetBoolMember(root, "truncated", truncated));
    CHECK(truncated);
}

TEST_CASE(FileListRejectsRegularFile)
{
    TempDirectory directory;
    CHECK(directory.Create());
    CHECK(directory.WriteFile("file.txt", "hello"));

    Arena arena(ARENA_CHUNK_BYTES, ARENA_MAX_BYTES);
    TextBuffer output(arena, OUTPUT_LIMIT);
    JsonDocument argumentDocument;
    char arguments[512];
    BuildPathArguments(arguments, sizeof(arguments), directory.Path());
    // 目录可以列
    CHECK(CallHandler(arena, output, argumentDocument, arguments).IsOk());

    // 普通文件返回错误
    TextBuffer fileOutput(arena, OUTPUT_LIMIT);
    JsonDocument fileArguments;
    char fileJson[512];
    directory.EntryPath(fileJson, sizeof(fileJson), "file.txt");
    char fileArgumentsJson[600];
    BuildPathArguments(fileArgumentsJson, sizeof(fileArgumentsJson), fileJson);
    const Status status = CallHandler(arena, fileOutput, fileArguments, fileArgumentsJson);
    CHECK(!status.IsOk());
}

TEST_CASE(FileListClosesDescriptorsOnError)
{
    TempDirectory directory;
    CHECK(directory.Create());
    CHECK(directory.WriteFile("file.txt", "hello"));

    Arena arena(ARENA_CHUNK_BYTES, ARENA_MAX_BYTES);
    TextBuffer output(arena, OUTPUT_LIMIT);
    JsonDocument argumentDocument;
    const size_t missingBefore = CountOpenDescriptors();
    const Status missing = CallHandler(arena, output, argumentDocument, "{\"path\":\"/no/such/directory\"}");
    const size_t missingAfter = CountOpenDescriptors();
    CHECK(!missing.IsOk());
    CHECK_UINT(missingBefore, missingAfter);

    // 文件不是目录，仍然不泄漏描述符
    char fileJson[512];
    directory.EntryPath(fileJson, sizeof(fileJson), "file.txt");
    char fileArgumentsJson[600];
    BuildPathArguments(fileArgumentsJson, sizeof(fileArgumentsJson), fileJson);
    TextBuffer fileOutput(arena, OUTPUT_LIMIT);
    JsonDocument fileArguments;
    const size_t before = CountOpenDescriptors();
    const Status fileStatus = CallHandler(arena, fileOutput, fileArguments, fileArgumentsJson);
    const size_t after = CountOpenDescriptors();
    CHECK(!fileStatus.IsOk());
    CHECK_UINT(before, after);
}
