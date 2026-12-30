// file_read 工具的单元测试：参数检查、文本与二进制读取、脱敏、窗口边界与受保护路径。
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
namespace Tools::FileRead {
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
const size_t ARENA_MAX_BYTES = 8388608;

// 输出缓冲上限与期限
const size_t OUTPUT_LIMIT = 262144;
const int64_t TEST_TIMEOUT_MS = 10000;

// 被遮蔽的示例文本
const char* const SECRET_LINE = "password=FakeSecretValue123\n";

// 临时目录里要删除的条目（子项先删，目录后删）
const char* const TEMP_ENTRIES[] = {
    "small.txt", "chinese.txt", "binary.txt", "secret.bin", "x.key", "link.key", "fifo", "large.log", "big.txt",
    "secret.log", "keyfile.log", "elf.bin", "lastline.log",
};
const size_t TEMP_ENTRY_COUNT = sizeof(TEMP_ENTRIES) / sizeof(TEMP_ENTRIES[0]);

// 由常量文本构造视图的简写
TextView View(const char* text)
{
    return TextView::FromCString(text);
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
        if (snprintf(pattern, sizeof(pattern), "/tmp/openwrt-mcp-read-XXXXXX") < 0) {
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

    // 写入一段按字节给出的内容，失败返回 false
    bool WriteBytes(const char* entryName, const char* content, size_t length)
    {
        char filePath[512];
        EntryPath(filePath, sizeof(filePath), entryName);
        int descriptor = open(filePath, O_WRONLY | O_CREAT | O_TRUNC, 0600);
        if (descriptor < 0) {
            return false;
        }
        size_t writtenTotal = 0;
        while (writtenTotal < length) {
            const ssize_t written = write(descriptor, content + writtenTotal, length - writtenTotal);
            if (written <= 0) {
                close(descriptor);
                return false;
            }
            writtenTotal += static_cast<size_t>(written);
        }
        close(descriptor);
        return true;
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
    return Tools::FileRead::SPEC.handler(context, argumentDocument.Root(), writer);
}

// 取文本成员；没有该成员时返回 false 且不改 value
bool GetTextMember(const JsonValue& object, const char* name, TextView& value)
{
    JsonValue member;
    if (!object.FindMember(name, member)) {
        return false;
    }
    return member.GetText(value);
}

// 取整数成员
bool GetInt64Member(const JsonValue& object, const char* name, int64_t& value)
{
    JsonValue member;
    if (!object.FindMember(name, member)) {
        return false;
    }
    return member.GetInt64(value);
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

// 文本里是否含某个片段
bool ContainsText(TextView text, const char* needle)
{
    const size_t needleLength = strlen(needle);
    if (needleLength == 0) {
        return true;
    }
    if (needleLength > text.length || text.data == nullptr) {
        return false;
    }
    for (size_t index = 0; index + needleLength <= text.length; ++index) {
        if (memcmp(text.data + index, needle, needleLength) == 0) {
            return true;
        }
    }
    return false;
}

// 把一整块内容一次写入文件，失败返回 false
bool WriteWholeFile(const char* filePath, const char* content, size_t length)
{
    int descriptor = open(filePath, O_WRONLY | O_CREAT | O_TRUNC, 0600);
    if (descriptor < 0) {
        return false;
    }
    size_t writtenTotal = 0;
    while (writtenTotal < length) {
        const ssize_t written = write(descriptor, content + writtenTotal, length - writtenTotal);
        if (written <= 0) {
            close(descriptor);
            return false;
        }
        writtenTotal += static_cast<size_t>(written);
    }
    close(descriptor);
    return true;
}

// 在缓冲区里写一行 "line N\n"，返回写入后的位置
size_t AppendLine(char* buffer, size_t position, size_t lineNumber)
{
    const int length = snprintf(buffer + position, 64, "line %zu\n", lineNumber);
    if (length <= 0) {
        return position;
    }
    return position + static_cast<size_t>(length);
}

// 用 malloc 的缓冲构造每行 "line N\n" 的大内容，失败返回 nullptr
char* BuildLineContent(size_t lines, size_t& totalBytes)
{
    const size_t capacity = lines * 32;
    char* content = static_cast<char*>(malloc(capacity));
    if (content == nullptr) {
        return nullptr;
    }
    size_t position = 0;
    for (size_t line = 0; line < lines; ++line) {
        position = AppendLine(content, position, line);
    }
    totalBytes = position;
    return content;
}
}

TEST_CASE(FileReadListedInCatalog)
{
    bool found = false;
    for (size_t index = 0; index < Tools::TOOL_COUNT; ++index) {
        const ToolSpec* tool = Tools::TOOL_CATALOG[index];
        if (tool != nullptr && tool->name != nullptr && strcmp(tool->name, "file_read") == 0) {
            found = true;
            CHECK(tool->risk == RiskLevel::READ_ONLY);
            CHECK(tool->isAvailable == nullptr);
            CHECK(tool->handler != nullptr);
        }
    }
    CHECK(found);
}

TEST_CASE(FileReadSchemaIsValidJson)
{
    JsonDocument document;
    CHECK(document.Parse(View(Tools::FileRead::SPEC.inputSchema)).IsOk());
    JsonValue root = document.Root();
    CHECK(root.Type() == Json::JsonType::OBJECT);
}

TEST_CASE(FileReadRejectsUnknownArgument)
{
    Arena arena(ARENA_CHUNK_BYTES, ARENA_MAX_BYTES);
    TextBuffer output(arena, OUTPUT_LIMIT);
    JsonDocument argumentDocument;
    const Status status = CallHandler(arena, output, argumentDocument, "{\"x\":1}");
    CHECK(status.code == StatusCode::INVALID_ARGUMENT);
    CHECK_TEXT("x: unknown argument", status.message);
}

TEST_CASE(FileReadValidatesArguments)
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

    // offset 越界与类型错误
    JsonDocument offsetLowDocument;
    const Status offsetLow = CallHandler(arena, output, offsetLowDocument, "{\"path\":\"/tmp\",\"offset\":-1}");
    CHECK(offsetLow.code == StatusCode::INVALID_ARGUMENT);
    CHECK_TEXT("offset: out of range", offsetLow.message);
    JsonDocument offsetHighDocument;
    const Status offsetHigh = CallHandler(arena, output, offsetHighDocument,
        "{\"path\":\"/tmp\",\"offset\":9007199254740992}");
    CHECK(offsetHigh.code == StatusCode::INVALID_ARGUMENT);
    CHECK_TEXT("offset: out of range", offsetHigh.message);
    JsonDocument offsetTypeDocument;
    const Status offsetType = CallHandler(arena, output, offsetTypeDocument, "{\"path\":\"/tmp\",\"offset\":\"0\"}");
    CHECK(offsetType.code == StatusCode::INVALID_ARGUMENT);
    CHECK_TEXT("offset: wrong type", offsetType.message);

    // length 越界与类型错误
    JsonDocument lengthLowDocument;
    const Status lengthLow = CallHandler(arena, output, lengthLowDocument, "{\"path\":\"/tmp\",\"length\":0}");
    CHECK(lengthLow.code == StatusCode::INVALID_ARGUMENT);
    CHECK_TEXT("length: out of range", lengthLow.message);
    JsonDocument lengthHighDocument;
    const Status lengthHigh = CallHandler(arena, output, lengthHighDocument, "{\"path\":\"/tmp\",\"length\":65537}");
    CHECK(lengthHigh.code == StatusCode::INVALID_ARGUMENT);
    CHECK_TEXT("length: out of range", lengthHigh.message);
    JsonDocument lengthTypeDocument;
    const Status lengthType = CallHandler(arena, output, lengthTypeDocument, "{\"path\":\"/tmp\",\"length\":\"16\"}");
    CHECK(lengthType.code == StatusCode::INVALID_ARGUMENT);
    CHECK_TEXT("length: wrong type", lengthType.message);
}

TEST_CASE(FileReadReadsSmallText)
{
    TempDirectory directory;
    CHECK(directory.Create());
    CHECK(directory.WriteFile("small.txt", "hello world"));

    Arena arena(ARENA_CHUNK_BYTES, ARENA_MAX_BYTES);
    char filePath[512];
    directory.EntryPath(filePath, sizeof(filePath), "small.txt");

    // 整份读取
    TextBuffer output(arena, OUTPUT_LIMIT);
    JsonDocument argumentDocument;
    char arguments[600];
    (void)snprintf(arguments, sizeof(arguments), "{\"path\":\"%s\"}", filePath);
    CHECK(CallHandler(arena, output, argumentDocument, arguments).IsOk());

    JsonDocument document;
    CHECK(document.Parse(output.View()).IsOk());
    JsonValue root = document.Root();
    TextView contentText = View("");
    CHECK(GetTextMember(root, "content", contentText));
    CHECK(contentText.Equals(View("hello world")));
    TextView encodingText = View("");
    CHECK(GetTextMember(root, "encoding", encodingText));
    CHECK(encodingText.Equals(View("text")));
    int64_t sizeBytes = 0;
    CHECK(GetInt64Member(root, "sizeBytes", sizeBytes));
    CHECK_INT(11, sizeBytes);
    int64_t offset = -1;
    CHECK(GetInt64Member(root, "offset", offset));
    CHECK_INT(0, offset);
    int64_t returnedBytes = 0;
    CHECK(GetInt64Member(root, "returnedBytes", returnedBytes));
    CHECK_INT(11, returnedBytes);
    bool flag = true;
    CHECK(GetBoolMember(root, "truncated", flag));
    CHECK(!flag);
    CHECK(GetBoolMember(root, "redacted", flag));
    CHECK(!flag);
    JsonValue notice;
    CHECK(root.FindMember("notice", notice));

    // 取一段
    TextBuffer partOutput(arena, OUTPUT_LIMIT);
    JsonDocument partDocument;
    char partArguments[600];
    (void)snprintf(partArguments, sizeof(partArguments), "{\"path\":\"%s\",\"offset\":6,\"length\":5}", filePath);
    CHECK(CallHandler(arena, partOutput, partDocument, partArguments).IsOk());
    JsonDocument partResult;
    CHECK(partResult.Parse(partOutput.View()).IsOk());
    JsonValue partRoot = partResult.Root();
    CHECK(GetTextMember(partRoot, "content", contentText));
    CHECK(contentText.Equals(View("world")));
    CHECK(GetInt64Member(partRoot, "offset", offset));
    CHECK_INT(6, offset);
    CHECK(GetInt64Member(partRoot, "returnedBytes", returnedBytes));
    CHECK_INT(5, returnedBytes);
    CHECK(GetBoolMember(partRoot, "truncated", flag));
    CHECK(!flag);

    // 偏移超出内容长度时返回空文本
    TextBuffer emptyOutput(arena, OUTPUT_LIMIT);
    JsonDocument emptyDocument;
    char emptyArguments[600];
    (void)snprintf(emptyArguments, sizeof(emptyArguments), "{\"path\":\"%s\",\"offset\":100}", filePath);
    CHECK(CallHandler(arena, emptyOutput, emptyDocument, emptyArguments).IsOk());
    JsonDocument emptyResult;
    CHECK(emptyResult.Parse(emptyOutput.View()).IsOk());
    JsonValue emptyRoot = emptyResult.Root();
    CHECK(GetTextMember(emptyRoot, "content", contentText));
    CHECK_UINT(0, contentText.length);
    CHECK(GetInt64Member(emptyRoot, "returnedBytes", returnedBytes));
    CHECK_INT(0, returnedBytes);
}

TEST_CASE(FileReadAlignsChineseText)
{
    TempDirectory directory;
    CHECK(directory.Create());
    // "中文字"：每个字 3 字节
    CHECK(directory.WriteFile("chinese.txt", "\xE4\xB8\xAD\xE6\x96\x87\xE5\xAD\x97"));

    Arena arena(ARENA_CHUNK_BYTES, ARENA_MAX_BYTES);
    char filePath[512];
    directory.EntryPath(filePath, sizeof(filePath), "chinese.txt");

    // 从第一个字的中间开始：起点向后调整到下一个字
    TextBuffer output(arena, OUTPUT_LIMIT);
    JsonDocument argumentDocument;
    char arguments[600];
    (void)snprintf(arguments, sizeof(arguments), "{\"path\":\"%s\",\"offset\":1,\"length\":3}", filePath);
    CHECK(CallHandler(arena, output, argumentDocument, arguments).IsOk());
    JsonDocument document;
    CHECK(document.Parse(output.View()).IsOk());
    JsonValue root = document.Root();
    TextView contentText = View("");
    CHECK(GetTextMember(root, "content", contentText));
    CHECK_UINT(3, contentText.length);
    CHECK(memcmp(contentText.data, "\xE6\x96\x87", 3) == 0);
    int64_t offset = -1;
    CHECK(GetInt64Member(root, "offset", offset));
    CHECK_INT(3, offset);

    // 长度在字的中间结束：终点向前调整
    TextBuffer endOutput(arena, OUTPUT_LIMIT);
    JsonDocument endDocument;
    char endArguments[600];
    (void)snprintf(endArguments, sizeof(endArguments), "{\"path\":\"%s\",\"offset\":0,\"length\":4}", filePath);
    CHECK(CallHandler(arena, endOutput, endDocument, endArguments).IsOk());
    JsonDocument endResult;
    CHECK(endResult.Parse(endOutput.View()).IsOk());
    CHECK(GetTextMember(endResult.Root(), "content", contentText));
    CHECK_UINT(3, contentText.length);
    CHECK(memcmp(contentText.data, "\xE4\xB8\xAD", 3) == 0);
}

TEST_CASE(FileReadMasksSecretsAtEveryOffset)
{
    TempDirectory directory;
    CHECK(directory.Create());
    CHECK(directory.WriteFile("small.txt", SECRET_LINE));

    Arena arena(ARENA_CHUNK_BYTES, ARENA_MAX_BYTES);
    char filePath[512];
    directory.EntryPath(filePath, sizeof(filePath), "small.txt");
    const size_t fileLength = strlen(SECRET_LINE);

    for (size_t offset = 0; offset <= fileLength; ++offset) {
        Arena loopArena(ARENA_CHUNK_BYTES, ARENA_MAX_BYTES);
        TextBuffer output(loopArena, OUTPUT_LIMIT);
        JsonDocument argumentDocument;
        char arguments[600];
        (void)snprintf(arguments, sizeof(arguments), "{\"path\":\"%s\",\"offset\":%zu,\"length\":65536}", filePath,
            offset);
        CHECK(CallHandler(loopArena, output, argumentDocument, arguments).IsOk());
        JsonDocument document;
        CHECK(document.Parse(output.View()).IsOk());
        JsonValue root = document.Root();
        TextView contentText = View("");
        CHECK(GetTextMember(root, "content", contentText));
        CHECK(!ContainsText(contentText, "FakeSecret"));
        CHECK(!ContainsText(contentText, "SecretValue"));
        CHECK(!ContainsText(contentText, "Value123"));
    }

    // 整份读取时有内容被遮蔽
    TextBuffer wholeOutput(arena, OUTPUT_LIMIT);
    JsonDocument wholeDocument;
    char wholeArguments[600];
    (void)snprintf(wholeArguments, sizeof(wholeArguments), "{\"path\":\"%s\"}", filePath);
    CHECK(CallHandler(arena, wholeOutput, wholeDocument, wholeArguments).IsOk());
    JsonDocument wholeResult;
    CHECK(wholeResult.Parse(wholeOutput.View()).IsOk());
    bool redacted = false;
    CHECK(GetBoolMember(wholeResult.Root(), "redacted", redacted));
    CHECK(redacted);
}

TEST_CASE(FileReadBinaryIsBase64)
{
    TempDirectory directory;
    CHECK(directory.Create());
    const char binaryContent[] = {'\0', '\x01', '\x02'};
    CHECK(directory.WriteBytes("binary.txt", binaryContent, sizeof(binaryContent)));

    Arena arena(ARENA_CHUNK_BYTES, ARENA_MAX_BYTES);
    char filePath[512];
    directory.EntryPath(filePath, sizeof(filePath), "binary.txt");
    TextBuffer output(arena, OUTPUT_LIMIT);
    JsonDocument argumentDocument;
    char arguments[600];
    (void)snprintf(arguments, sizeof(arguments), "{\"path\":\"%s\"}", filePath);
    CHECK(CallHandler(arena, output, argumentDocument, arguments).IsOk());

    JsonDocument document;
    CHECK(document.Parse(output.View()).IsOk());
    JsonValue root = document.Root();
    TextView contentText = View("");
    CHECK(GetTextMember(root, "content", contentText));
    CHECK(contentText.Equals(View("AAEC")));
    TextView encodingText = View("");
    CHECK(GetTextMember(root, "encoding", encodingText));
    CHECK(encodingText.Equals(View("base64")));
    int64_t returnedBytes = 0;
    CHECK(GetInt64Member(root, "returnedBytes", returnedBytes));
    CHECK_INT(3, returnedBytes);
}

TEST_CASE(FileReadBinarySecretIsRejected)
{
    TempDirectory directory;
    CHECK(directory.Create());
    const char binarySecret[] = {'\0', 'p', 'a', 's', 's', 'w', 'o', 'r', 'd', '=', 'F', 'a', 'k', 'e',
        'S', 'e', 'c', 'r', 'e', 't', 'V', 'a', 'l', 'u', 'e', '1', '2', '3'};
    CHECK(directory.WriteBytes("secret.bin", binarySecret, sizeof(binarySecret)));

    Arena arena(ARENA_CHUNK_BYTES, ARENA_MAX_BYTES);
    char filePath[512];
    directory.EntryPath(filePath, sizeof(filePath), "secret.bin");
    TextBuffer output(arena, OUTPUT_LIMIT);
    JsonDocument argumentDocument;
    char arguments[600];
    (void)snprintf(arguments, sizeof(arguments), "{\"path\":\"%s\"}", filePath);
    const Status status = CallHandler(arena, output, argumentDocument, arguments);
    CHECK(status.code == StatusCode::PERMISSION_DENIED);
    CHECK_TEXT("binary data contains text that looks like a secret", status.message);
}

TEST_CASE(FileReadRejectsProtectedPaths)
{
    TempDirectory directory;
    CHECK(directory.Create());
    CHECK(directory.WriteFile("x.key", "private key"));
    CHECK(directory.MakeSymlink("x.key", "link.key"));

    Arena arena(ARENA_CHUNK_BYTES, ARENA_MAX_BYTES);

    // 私钥文件
    char keyPath[512];
    directory.EntryPath(keyPath, sizeof(keyPath), "x.key");
    TextBuffer keyOutput(arena, OUTPUT_LIMIT);
    JsonDocument keyDocument;
    char keyArguments[600];
    (void)snprintf(keyArguments, sizeof(keyArguments), "{\"path\":\"%s\"}", keyPath);
    const Status keyStatus = CallHandler(arena, keyOutput, keyDocument, keyArguments);
    CHECK(keyStatus.code == StatusCode::PERMISSION_DENIED);

    // 指向私钥文件的符号链接
    char linkPath[512];
    directory.EntryPath(linkPath, sizeof(linkPath), "link.key");
    TextBuffer linkOutput(arena, OUTPUT_LIMIT);
    JsonDocument linkDocument;
    char linkArguments[600];
    (void)snprintf(linkArguments, sizeof(linkArguments), "{\"path\":\"%s\"}", linkPath);
    const Status linkStatus = CallHandler(arena, linkOutput, linkDocument, linkArguments);
    CHECK(linkStatus.code == StatusCode::PERMISSION_DENIED);

    // 进程的环境变量
    TextBuffer environOutput(arena, OUTPUT_LIMIT);
    JsonDocument environDocument;
    const Status environStatus
        = CallHandler(arena, environOutput, environDocument, "{\"path\":\"/proc/self/environ\"}");
    CHECK(environStatus.code == StatusCode::PERMISSION_DENIED);
}

TEST_CASE(FileReadRejectsFifo)
{
    TempDirectory directory;
    CHECK(directory.Create());
    CHECK(directory.MakeFifo("fifo"));

    Arena arena(ARENA_CHUNK_BYTES, ARENA_MAX_BYTES);
    char fifoPath[512];
    directory.EntryPath(fifoPath, sizeof(fifoPath), "fifo");
    TextBuffer output(arena, OUTPUT_LIMIT);
    JsonDocument argumentDocument;
    char arguments[600];
    (void)snprintf(arguments, sizeof(arguments), "{\"path\":\"%s\"}", fifoPath);
    const Status status = CallHandler(arena, output, argumentDocument, arguments);
    CHECK(status.code == StatusCode::INVALID_ARGUMENT);
}

TEST_CASE(FileReadReadsProcUptime)
{
    Arena arena(ARENA_CHUNK_BYTES, ARENA_MAX_BYTES);
    TextBuffer output(arena, OUTPUT_LIMIT);
    JsonDocument argumentDocument;
    const Status status = CallHandler(arena, output, argumentDocument, "{\"path\":\"/proc/uptime\"}");
    CHECK(status.IsOk());
    if (status.IsOk()) {
        JsonDocument document;
        CHECK(document.Parse(output.View()).IsOk());
        JsonValue root = document.Root();
        TextView encodingText = View("");
        CHECK(GetTextMember(root, "encoding", encodingText));
        CHECK(encodingText.Equals(View("text")));
        TextView contentText = View("");
        CHECK(GetTextMember(root, "content", contentText));
        CHECK(contentText.length > 0);
        int64_t returnedBytes = 0;
        CHECK(GetInt64Member(root, "returnedBytes", returnedBytes));
        CHECK(returnedBytes > 0);
        JsonValue notice;
        CHECK(root.FindMember("notice", notice));
    }
}

TEST_CASE(FileReadLargeLogFile)
{
    TempDirectory directory;
    CHECK(directory.Create());
    char logPath[512];
    directory.EntryPath(logPath, sizeof(logPath), "large.log");

    // 构造每行 "line N\n" 的大内容，N 到 250000
    size_t contentBytes = 0;
    char* content = BuildLineContent(250001, contentBytes);
    CHECK(content != nullptr);
    if (content == nullptr) {
        return;
    }
    CHECK(WriteWholeFile(logPath, content, contentBytes));

    char* readBuffer = static_cast<char*>(malloc(contentBytes + 64));
    CHECK(readBuffer != nullptr);
    if (readBuffer == nullptr) {
        free(content);
        return;
    }
    size_t collected = 0;
    size_t offset = 0;
    size_t rounds = 0;
    bool finished = false;
    while (rounds < 1000) {
        // 每一轮都用新的内存池，避免前面的输出占用耗尽内存
        Arena arena(ARENA_CHUNK_BYTES, ARENA_MAX_BYTES);
        TextBuffer output(arena, OUTPUT_LIMIT);
        JsonDocument argumentDocument;
        char arguments[600];
        (void)snprintf(arguments, sizeof(arguments), "{\"path\":\"%s\",\"offset\":%zu,\"length\":65536}", logPath,
            offset);
        const Status status = CallHandler(arena, output, argumentDocument, arguments);
        CHECK(status.IsOk());
        if (!status.IsOk()) {
            break;
        }
        JsonDocument document;
        CHECK(document.Parse(output.View()).IsOk());
        JsonValue root = document.Root();
        TextView contentText = View("");
        CHECK(GetTextMember(root, "content", contentText));
        if (collected + contentText.length > contentBytes + 64) {
            break;
        }
        if (contentText.length > 0) {
            memcpy(readBuffer + collected, contentText.data, contentText.length);
            collected += contentText.length;
        }
        bool truncated = false;
        CHECK(GetBoolMember(root, "truncated", truncated));
        if (!truncated) {
            finished = true;
            break;
        }
        int64_t nextOffset = -1;
        CHECK(GetInt64Member(root, "nextOffset", nextOffset));
        if (nextOffset <= static_cast<int64_t>(offset)) {
            // 不能原地踏步
            CHECK(nextOffset > static_cast<int64_t>(offset));
            break;
        }
        offset = static_cast<size_t>(nextOffset);
        ++rounds;
    }
    CHECK(finished);
    CHECK_UINT(contentBytes, collected);
    CHECK(collected == contentBytes && memcmp(readBuffer, content, contentBytes) == 0);
    free(readBuffer);
    free(content);
}

TEST_CASE(FileReadRejectsLineWithoutNewline)
{
    TempDirectory directory;
    CHECK(directory.Create());
    char bigPath[512];
    directory.EntryPath(bigPath, sizeof(bigPath), "big.txt");

    // 用 malloc 的缓冲一次写入 3 MB 没有换行符的 'a'
    const size_t target = 3000000;
    char* content = static_cast<char*>(malloc(target));
    CHECK(content != nullptr);
    if (content != nullptr) {
        memset(content, 'a', target);
        CHECK(WriteWholeFile(bigPath, content, target));
        free(content);
    }

    Arena arena(ARENA_CHUNK_BYTES, ARENA_MAX_BYTES);
    TextBuffer output(arena, OUTPUT_LIMIT);
    JsonDocument argumentDocument;
    char arguments[600];
    (void)snprintf(arguments, sizeof(arguments), "{\"path\":\"%s\",\"offset\":2000000}", bigPath);
    const Status status = CallHandler(arena, output, argumentDocument, arguments);
    CHECK(status.code == StatusCode::INVALID_ARGUMENT);
    CHECK_TEXT("cannot read this part of the file safely", status.message);
}

// 构造跨窗口的密码内容：先写 1048576 - 14 字节的 x 行，再写一行密码，再写 200000 字节普通行
char* BuildSecretAcrossWindowContent(size_t& totalBytes, size_t& secretOffset)
{
    const size_t prefixBytes = 1048576 - 14;
    const size_t secretBytes = strlen(SECRET_LINE);
    const size_t tailBytes = 200000;
    char* content = static_cast<char*>(malloc(prefixBytes + secretBytes + tailBytes + 128));
    if (content == nullptr) {
        return nullptr;
    }
    size_t position = 0;
    while (position + 64 <= prefixBytes) {
        memset(content + position, 'x', 63);
        content[position + 63] = '\n';
        position += 64;
    }
    const size_t remainder = prefixBytes - position;
    if (remainder >= 2) {
        memset(content + position, 'x', remainder - 1);
        content[position + remainder - 1] = '\n';
        position += remainder;
    }
    secretOffset = position;
    memcpy(content + position, SECRET_LINE, secretBytes);
    position += secretBytes;
    size_t tailPosition = 0;
    while (tailPosition + 64 <= tailBytes) {
        memcpy(content + position, "012345678901234567890123456789012345678901234567890123456789012\n", 64);
        position += 64;
        tailPosition += 64;
    }
    const size_t tailRemainder = tailBytes - tailPosition;
    if (tailRemainder >= 2) {
        memset(content + position, 'y', tailRemainder - 1);
        content[position + tailRemainder - 1] = '\n';
        position += tailRemainder;
    }
    totalBytes = position;
    return content;
}

TEST_CASE(FileReadSecretAcrossWindow)
{
    TempDirectory directory;
    CHECK(directory.Create());
    char secretPath[512];
    directory.EntryPath(secretPath, sizeof(secretPath), "secret.log");

    size_t contentBytes = 0;
    size_t secretOffset = 0;
    char* content = BuildSecretAcrossWindowContent(contentBytes, secretOffset);
    CHECK(content != nullptr);
    if (content == nullptr) {
        return;
    }
    // 密码行从 1048576 - 14 开始，跨在窗口边界上
    CHECK_UINT(1048576 - 14, secretOffset);
    CHECK(WriteWholeFile(secretPath, content, contentBytes));
    free(content);

    // 从 offset 0 用 nextOffset 一直读到结尾，任何一段都不能含密码
    size_t offset = 0;
    size_t rounds = 0;
    bool finished = false;
    while (rounds < 1000) {
        // 每一轮都用新的内存池，避免前面的输出占用耗尽内存
        Arena arena(ARENA_CHUNK_BYTES, ARENA_MAX_BYTES);
        TextBuffer output(arena, OUTPUT_LIMIT);
        JsonDocument argumentDocument;
        char arguments[600];
        (void)snprintf(arguments, sizeof(arguments), "{\"path\":\"%s\",\"offset\":%zu,\"length\":65536}", secretPath,
            offset);
        const Status status = CallHandler(arena, output, argumentDocument, arguments);
        CHECK(status.IsOk());
        if (!status.IsOk()) {
            break;
        }
        JsonDocument document;
        CHECK(document.Parse(output.View()).IsOk());
        JsonValue root = document.Root();
        TextView contentText = View("");
        CHECK(GetTextMember(root, "content", contentText));
        CHECK(!ContainsText(contentText, "FakeSecret"));
        CHECK(!ContainsText(contentText, "SecretValue"));
        CHECK(!ContainsText(contentText, "Value123"));
        bool truncated = false;
        CHECK(GetBoolMember(root, "truncated", truncated));
        if (!truncated) {
            finished = true;
            break;
        }
        int64_t nextOffset = -1;
        CHECK(GetInt64Member(root, "nextOffset", nextOffset));
        if (nextOffset <= static_cast<int64_t>(offset)) {
            CHECK(nextOffset > static_cast<int64_t>(offset));
            break;
        }
        offset = static_cast<size_t>(nextOffset);
        ++rounds;
    }
    CHECK(finished);

    // 对 1048576 到 1048606 的每个 offset 各读一次，结果也不含密码
    for (size_t probe = 1048576; probe <= 1048606; ++probe) {
        Arena arena(ARENA_CHUNK_BYTES, ARENA_MAX_BYTES);
        TextBuffer output(arena, OUTPUT_LIMIT);
        JsonDocument argumentDocument;
        char arguments[600];
        (void)snprintf(arguments, sizeof(arguments), "{\"path\":\"%s\",\"offset\":%zu,\"length\":65536}", secretPath,
            probe);
        const Status status = CallHandler(arena, output, argumentDocument, arguments);
        CHECK(status.IsOk());
        if (!status.IsOk()) {
            continue;
        }
        JsonDocument document;
        CHECK(document.Parse(output.View()).IsOk());
        TextView contentText = View("");
        CHECK(GetTextMember(document.Root(), "content", contentText));
        CHECK(!ContainsText(contentText, "FakeSecret"));
        CHECK(!ContainsText(contentText, "SecretValue"));
        CHECK(!ContainsText(contentText, "Value123"));
    }
}

// 构造跨窗口的私钥块内容：在 1048576 边界前 100 字节处开始写私钥块，后面是普通行
char* BuildPrivateKeyAcrossWindowContent(size_t& totalBytes)
{
    const char* const beginLine = "-----BEGIN PRIVATE KEY-----\n";
    const size_t keyLineBytes = 65;
    const char* const endLine = "-----END PRIVATE KEY-----\n";
    const size_t blockBytes = strlen(beginLine) + 10 * keyLineBytes + strlen(endLine);
    const size_t keyStart = 1048576 - 100;
    const size_t tailBytes = 200000;
    const size_t total = keyStart + blockBytes + tailBytes;
    char* content = static_cast<char*>(malloc(total + 64));
    if (content == nullptr) {
        return nullptr;
    }
    size_t position = 0;
    while (position + 64 <= keyStart) {
        memset(content + position, 'z', 63);
        content[position + 63] = '\n';
        position += 64;
    }
    const size_t prefixRemainder = keyStart - position;
    if (prefixRemainder >= 2) {
        memset(content + position, 'z', prefixRemainder - 1);
        content[position + prefixRemainder - 1] = '\n';
        position += prefixRemainder;
    }
    memcpy(content + position, beginLine, strlen(beginLine));
    position += strlen(beginLine);
    for (size_t line = 0; line < 10; ++line) {
        memset(content + position, 'K', 64);
        content[position + 64] = '\n';
        position += keyLineBytes;
    }
    memcpy(content + position, endLine, strlen(endLine));
    position += strlen(endLine);
    size_t tailPosition = 0;
    while (tailPosition + 64 <= tailBytes) {
        memcpy(content + position, "012345678901234567890123456789012345678901234567890123456789012\n", 64);
        position += 64;
        tailPosition += 64;
    }
    const size_t tailRemainder = tailBytes - tailPosition;
    if (tailRemainder >= 2) {
        memset(content + position, 'w', tailRemainder - 1);
        content[position + tailRemainder - 1] = '\n';
        position += tailRemainder;
    }
    totalBytes = position;
    return content;
}

TEST_CASE(FileReadPrivateKeyAcrossWindow)
{
    TempDirectory directory;
    CHECK(directory.Create());
    char keyPath[512];
    directory.EntryPath(keyPath, sizeof(keyPath), "keyfile.log");

    size_t contentBytes = 0;
    char* content = BuildPrivateKeyAcrossWindowContent(contentBytes);
    CHECK(content != nullptr);
    if (content == nullptr) {
        return;
    }
    CHECK(WriteWholeFile(keyPath, content, contentBytes));
    free(content);

    // 从 offset 0 用 nextOffset 读到结尾，结果都不含私钥内容
    size_t offset = 0;
    size_t rounds = 0;
    while (rounds < 1000) {
        // 每一轮都用新的内存池，避免前面的输出占用耗尽内存
        Arena arena(ARENA_CHUNK_BYTES, ARENA_MAX_BYTES);
        TextBuffer output(arena, OUTPUT_LIMIT);
        JsonDocument argumentDocument;
        char arguments[600];
        (void)snprintf(arguments, sizeof(arguments), "{\"path\":\"%s\",\"offset\":%zu,\"length\":65536}", keyPath,
            offset);
        const Status status = CallHandler(arena, output, argumentDocument, arguments);
        CHECK(status.IsOk());
        if (!status.IsOk()) {
            break;
        }
        JsonDocument document;
        CHECK(document.Parse(output.View()).IsOk());
        JsonValue root = document.Root();
        TextView contentText = View("");
        CHECK(GetTextMember(root, "content", contentText));
        CHECK(!ContainsText(contentText, "KKKKKKKK"));
        bool truncated = false;
        CHECK(GetBoolMember(root, "truncated", truncated));
        if (!truncated) {
            break;
        }
        int64_t nextOffset = -1;
        CHECK(GetInt64Member(root, "nextOffset", nextOffset));
        if (nextOffset <= static_cast<int64_t>(offset)) {
            CHECK(nextOffset > static_cast<int64_t>(offset));
            break;
        }
        offset = static_cast<size_t>(nextOffset);
        ++rounds;
    }

    // 从 1048576 读取也不含私钥内容
    Arena windowArena(ARENA_CHUNK_BYTES, ARENA_MAX_BYTES);
    TextBuffer windowOutput(windowArena, OUTPUT_LIMIT);
    JsonDocument windowDocument;
    char windowArguments[600];
    (void)snprintf(windowArguments, sizeof(windowArguments), "{\"path\":\"%s\",\"offset\":1048576}", keyPath);
    CHECK(CallHandler(windowArena, windowOutput, windowDocument, windowArguments).IsOk());
    JsonDocument windowResult;
    CHECK(windowResult.Parse(windowOutput.View()).IsOk());
    TextView windowContent = View("");
    CHECK(GetTextMember(windowResult.Root(), "content", windowContent));
    CHECK(!ContainsText(windowContent, "KKKKKKKK"));
}

TEST_CASE(FileReadSingleCharacterProgress)
{
    TempDirectory directory;
    CHECK(directory.Create());
    CHECK(directory.WriteFile("chinese.txt", "\xE4\xB8\xAD\xE6\x96\x87\xE5\xAD\x97"));

    char filePath[512];
    directory.EntryPath(filePath, sizeof(filePath), "chinese.txt");

    // 每次只取 1 字节，从 0 用 nextOffset 一直读到结尾，依次得到三个完整的字
    size_t offset = 0;
    size_t rounds = 0;
    size_t characterCount = 0;
    while (rounds < 10) {
        // 每一轮都用新的内存池，避免前面的输出占用耗尽内存
        Arena arena(ARENA_CHUNK_BYTES, ARENA_MAX_BYTES);
        TextBuffer output(arena, OUTPUT_LIMIT);
        JsonDocument argumentDocument;
        char arguments[600];
        (void)snprintf(arguments, sizeof(arguments), "{\"path\":\"%s\",\"offset\":%zu,\"length\":1}", filePath,
            offset);
        const Status status = CallHandler(arena, output, argumentDocument, arguments);
        CHECK(status.IsOk());
        if (!status.IsOk()) {
            break;
        }
        JsonDocument document;
        CHECK(document.Parse(output.View()).IsOk());
        JsonValue root = document.Root();
        TextView contentText = View("");
        CHECK(GetTextMember(root, "content", contentText));
        CHECK(contentText.length == 3);
        ++characterCount;
        bool truncated = false;
        CHECK(GetBoolMember(root, "truncated", truncated));
        if (!truncated) {
            break;
        }
        int64_t nextOffset = -1;
        CHECK(GetInt64Member(root, "nextOffset", nextOffset));
        if (nextOffset <= static_cast<int64_t>(offset)) {
            CHECK(nextOffset > static_cast<int64_t>(offset));
            break;
        }
        offset = static_cast<size_t>(nextOffset);
        ++rounds;
    }
    CHECK_UINT(3, characterCount);
}

// 构造 2500000 字节的 ELF 内容：开头 7F 45 4C 46，之后第 i 个字节为 i % 251
char* BuildElfContent(size_t totalBytes, size_t& contentBytes)
{
    char* content = static_cast<char*>(malloc(totalBytes));
    if (content == nullptr) {
        return nullptr;
    }
    content[0] = '\x7f';
    content[1] = 'E';
    content[2] = 'L';
    content[3] = 'F';
    for (size_t index = 4; index < totalBytes; ++index) {
        content[index] = static_cast<char>(index % 251);
    }
    contentBytes = totalBytes;
    return content;
}

TEST_CASE(FileReadLargeBinary)
{
    TempDirectory directory;
    CHECK(directory.Create());
    char elfPath[512];
    directory.EntryPath(elfPath, sizeof(elfPath), "elf.bin");

    const size_t elfBytes = 2500000;
    size_t contentBytes = 0;
    char* content = BuildElfContent(elfBytes, contentBytes);
    CHECK(content != nullptr);
    if (content == nullptr) {
        return;
    }
    CHECK(WriteWholeFile(elfPath, content, contentBytes));
    free(content);

    // 用 nextOffset 读到结尾，returnedBytes 的总和等于文件大小
    size_t offset = 0;
    size_t rounds = 0;
    size_t returnedTotal = 0;
    bool finished = false;
    while (rounds < 1000) {
        // 每一轮都用新的内存池，避免前面的输出占用耗尽内存
        Arena arena(ARENA_CHUNK_BYTES, ARENA_MAX_BYTES);
        TextBuffer output(arena, OUTPUT_LIMIT);
        JsonDocument argumentDocument;
        char arguments[600];
        (void)snprintf(arguments, sizeof(arguments), "{\"path\":\"%s\",\"offset\":%zu,\"length\":65536}", elfPath,
            offset);
        const Status status = CallHandler(arena, output, argumentDocument, arguments);
        CHECK(status.IsOk());
        if (!status.IsOk()) {
            break;
        }
        JsonDocument document;
        CHECK(document.Parse(output.View()).IsOk());
        JsonValue root = document.Root();
        TextView encodingText = View("");
        CHECK(GetTextMember(root, "encoding", encodingText));
        CHECK(encodingText.Equals(View("base64")));
        int64_t returnedBytes = 0;
        CHECK(GetInt64Member(root, "returnedBytes", returnedBytes));
        returnedTotal += static_cast<size_t>(returnedBytes);
        bool truncated = false;
        CHECK(GetBoolMember(root, "truncated", truncated));
        if (!truncated) {
            finished = true;
            break;
        }
        int64_t nextOffset = -1;
        CHECK(GetInt64Member(root, "nextOffset", nextOffset));
        if (nextOffset <= static_cast<int64_t>(offset)) {
            CHECK(nextOffset > static_cast<int64_t>(offset));
            break;
        }
        offset = static_cast<size_t>(nextOffset);
        ++rounds;
    }
    CHECK(finished);
    CHECK_UINT(elfBytes, returnedTotal);
}

// 构造最后一行跨过窗口边界的内容：前 1048576 - 5 字节是普通行，再接一段跨边界的内容
char* BuildLastLineContent(const char* suffix, size_t& totalBytes)
{
    const size_t prefixBytes = 1048576 - 5;
    const size_t suffixBytes = strlen(suffix);
    char* content = static_cast<char*>(malloc(prefixBytes + suffixBytes + 128));
    if (content == nullptr) {
        return nullptr;
    }
    size_t position = 0;
    while (position + 64 <= prefixBytes) {
        memset(content + position, 'q', 63);
        content[position + 63] = '\n';
        position += 64;
    }
    const size_t remainder = prefixBytes - position;
    if (remainder >= 2) {
        memset(content + position, 'q', remainder - 1);
        content[position + remainder - 1] = '\n';
        position += remainder;
    }
    memcpy(content + position, suffix, suffixBytes);
    position += suffixBytes;
    totalBytes = position;
    return content;
}

TEST_CASE(FileReadLastLineAcrossWindow)
{
    TempDirectory directory;
    CHECK(directory.Create());
    const char* const suffixes[] = {
        "0123456789\n", "0123456789", "0123456789\nend\n",
    };
    const size_t suffixCount = sizeof(suffixes) / sizeof(suffixes[0]);
    char lastPath[512];
    directory.EntryPath(lastPath, sizeof(lastPath), "lastline.log");
    for (size_t caseIndex = 0; caseIndex < suffixCount; ++caseIndex) {
        size_t contentBytes = 0;
        char* content = BuildLastLineContent(suffixes[caseIndex], contentBytes);
        CHECK(content != nullptr);
        if (content == nullptr) {
            continue;
        }
        CHECK(WriteWholeFile(lastPath, content, contentBytes));
        char* readBuffer = static_cast<char*>(malloc(contentBytes + 64));
        CHECK(readBuffer != nullptr);
        if (readBuffer == nullptr) {
            free(content);
            continue;
        }
        // 从 offset 0 用 nextOffset 读到结尾，拼起来与原文件完全相同
        size_t collected = 0;
        size_t offset = 0;
        size_t rounds = 0;
        bool finished = false;
        while (rounds < 100) {
            // 每一轮都用新的内存池，避免前面的输出占用耗尽内存
            Arena arena(ARENA_CHUNK_BYTES, ARENA_MAX_BYTES);
            TextBuffer output(arena, OUTPUT_LIMIT);
            JsonDocument argumentDocument;
            char arguments[600];
            (void)snprintf(arguments, sizeof(arguments),
                "{\"path\":\"%s\",\"offset\":%zu,\"length\":65536}", lastPath, offset);
            const Status status = CallHandler(arena, output, argumentDocument, arguments);
            CHECK(status.IsOk());
            if (!status.IsOk()) {
                break;
            }
            JsonDocument document;
            CHECK(document.Parse(output.View()).IsOk());
            JsonValue root = document.Root();
            TextView contentText = View("");
            CHECK(GetTextMember(root, "content", contentText));
            if (collected + contentText.length > contentBytes + 64) {
                break;
            }
            if (contentText.length > 0) {
                memcpy(readBuffer + collected, contentText.data, contentText.length);
                collected += contentText.length;
            }
            bool truncated = false;
            CHECK(GetBoolMember(root, "truncated", truncated));
            if (!truncated) {
                finished = true;
                break;
            }
            int64_t nextOffset = -1;
            CHECK(GetInt64Member(root, "nextOffset", nextOffset));
            if (nextOffset <= static_cast<int64_t>(offset)) {
                CHECK(nextOffset > static_cast<int64_t>(offset));
                break;
            }
            offset = static_cast<size_t>(nextOffset);
            ++rounds;
        }
        CHECK(finished);
        CHECK_UINT(contentBytes, collected);
        CHECK(collected == contentBytes && memcmp(readBuffer, content, contentBytes) == 0);

        // 直接从 offset 1048576 读取也返回 Ok
        Arena windowArena(ARENA_CHUNK_BYTES, ARENA_MAX_BYTES);
        TextBuffer windowOutput(windowArena, OUTPUT_LIMIT);
        JsonDocument windowDocument;
        char windowArguments[600];
        (void)snprintf(windowArguments, sizeof(windowArguments), "{\"path\":\"%s\",\"offset\":1048576}", lastPath);
        CHECK(CallHandler(windowArena, windowOutput, windowDocument, windowArguments).IsOk());
        JsonDocument windowResult;
        CHECK(windowResult.Parse(windowOutput.View()).IsOk());
        TextView windowText = View("");
        CHECK(GetTextMember(windowResult.Root(), "content", windowText));
        free(readBuffer);
        free(content);
    }
}
