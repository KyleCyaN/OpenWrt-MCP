// 逐行读取的单元测试：普通文件、空行、结尾无换行、超长行截短、空文件、打开失败与重复打开。
// SPDX-License-Identifier: GPL-3.0-only

#include "Support/TestFramework.h"

#include "Base/Status.h"
#include "Base/TextView.h"
#include "System/LineReader.h"

#include <stddef.h>
#include <stdint.h>
#include <stdlib.h>
#include <string.h>
#include <unistd.h>

using Base::Status;
using Base::StatusCode;
using Base::TextView;
using System::LineReader;

namespace {
// 临时文件的路径长度与路径模板
const size_t PATH_CAPACITY = 256;
const char* const TEMP_FILE_TEMPLATE = "/tmp/openwrt-mcp-linereader-XXXXXX";

// 超过一行的字节数，仍小于逐行读取的缓冲
const size_t LONG_LINE_BYTES = 9000;

// 由常量文本构造视图的简写
TextView View(const char* text)
{
    return TextView::FromCString(text);
}

// 测试用临时文件：在 /tmp 下创建，析构时删除
class TempFile {
public:
    TempFile() { path[0] = '\0'; }
    ~TempFile() { Remove(); }

    // 创建文件并写入指定字节数，成功返回 true
    bool Create(const char* content, size_t length)
    {
        char pathBuffer[PATH_CAPACITY];
        memset(pathBuffer, 0, sizeof(pathBuffer));
        memcpy(pathBuffer, TEMP_FILE_TEMPLATE, strlen(TEMP_FILE_TEMPLATE));
        const int fileDescriptor = mkstemp(pathBuffer);
        if (fileDescriptor < 0) {
            return false;
        }
        memcpy(path, pathBuffer, strlen(pathBuffer) + 1);
        size_t written = 0;
        while (written < length) {
            const ssize_t result = write(fileDescriptor, content + written, length - written);
            if (result <= 0) {
                break;
            }
            written += static_cast<size_t>(result);
        }
        close(fileDescriptor);
        return written == length;
    }

    // 删除临时文件
    void Remove()
    {
        if (path[0] != '\0') {
            unlink(path);
            path[0] = '\0';
        }
    }

    // 路径
    const char* Path() const { return path; }

private:
    char path[PATH_CAPACITY];
};
}

TEST_CASE(LineReaderReadsLines)
{
    const char* const content = "one\n\ntwo";
    TempFile file;
    if (!file.Create(content, strlen(content))) {
        CHECK(false);
        return;
    }
    LineReader reader;
    CHECK(reader.Open(file.Path()).IsOk());

    TextView line;
    CHECK(reader.Next(line));
    CHECK(line.Equals(View("one")));
    CHECK(!reader.WasCut());
    CHECK(reader.Next(line));
    CHECK_UINT(0, line.length);
    CHECK(line.data != nullptr);
    CHECK(!reader.WasCut());
    CHECK(reader.Next(line));
    CHECK(line.Equals(View("two")));
    CHECK(!reader.WasCut());
    CHECK(!reader.Next(line));
    CHECK(!reader.Next(line));
    file.Remove();
}

TEST_CASE(LineReaderLastLineWithoutNewline)
{
    const char* const content = "first\nsecond";
    TempFile file;
    if (!file.Create(content, strlen(content))) {
        CHECK(false);
        return;
    }
    LineReader reader;
    CHECK(reader.Open(file.Path()).IsOk());

    TextView line;
    CHECK(reader.Next(line));
    CHECK(line.Equals(View("first")));
    CHECK(reader.Next(line));
    CHECK(line.Equals(View("second")));
    CHECK(!reader.WasCut());
    CHECK(!reader.Next(line));
    file.Remove();
}

TEST_CASE(LineReaderTrailingNewlineNoExtraLine)
{
    const char* const content = "only\n";
    TempFile file;
    if (!file.Create(content, strlen(content))) {
        CHECK(false);
        return;
    }
    LineReader reader;
    CHECK(reader.Open(file.Path()).IsOk());

    TextView line;
    CHECK(reader.Next(line));
    CHECK(line.Equals(View("only")));
    CHECK(!reader.Next(line));
    file.Remove();
}

TEST_CASE(LineReaderEmptyFile)
{
    TempFile file;
    if (!file.Create("", 0)) {
        CHECK(false);
        return;
    }
    LineReader reader;
    CHECK(reader.Open(file.Path()).IsOk());

    TextView line;
    CHECK(!reader.Next(line));
    CHECK(!reader.Next(line));
    file.Remove();
}

TEST_CASE(LineReaderCutLongLine)
{
    const size_t contentLength = LONG_LINE_BYTES + 1 + 4;
    char* content = static_cast<char*>(malloc(contentLength));
    if (content == nullptr) {
        CHECK(false);
        return;
    }
    memset(content, 'a', LONG_LINE_BYTES);
    content[LONG_LINE_BYTES] = '\n';
    memcpy(content + LONG_LINE_BYTES + 1, "next", 4);
    TempFile file;
    if (!file.Create(content, contentLength)) {
        free(content);
        CHECK(false);
        return;
    }
    free(content);

    LineReader reader;
    CHECK(reader.Open(file.Path()).IsOk());

    TextView line;
    CHECK(reader.Next(line));
    CHECK_UINT(LineReader::MAX_LINE_BYTES, line.length);
    CHECK(reader.WasCut());
    CHECK(reader.Next(line));
    CHECK(line.Equals(View("next")));
    CHECK(!reader.WasCut());
    CHECK(!reader.Next(line));
    file.Remove();
}

TEST_CASE(LineReaderExactMaxLineNotCut)
{
    const size_t contentLength = LineReader::MAX_LINE_BYTES + 1;
    char* content = static_cast<char*>(malloc(contentLength));
    if (content == nullptr) {
        CHECK(false);
        return;
    }
    memset(content, 'b', LineReader::MAX_LINE_BYTES);
    content[LineReader::MAX_LINE_BYTES] = '\n';
    TempFile file;
    if (!file.Create(content, contentLength)) {
        free(content);
        CHECK(false);
        return;
    }
    free(content);

    LineReader reader;
    CHECK(reader.Open(file.Path()).IsOk());

    TextView line;
    CHECK(reader.Next(line));
    CHECK_UINT(LineReader::MAX_LINE_BYTES, line.length);
    CHECK(!reader.WasCut());
    CHECK(!reader.Next(line));
    file.Remove();
}

TEST_CASE(LineReaderMissingFile)
{
    LineReader reader;
    const Status status = reader.Open("/no/such/file");
    CHECK(status.code == StatusCode::NOT_FOUND);
    CHECK_TEXT("file not found", status.message);

    TextView line;
    CHECK(!reader.Next(line));
}

TEST_CASE(LineReaderDirectory)
{
    LineReader reader;
    const Status status = reader.Open("/tmp");
    CHECK(status.code == StatusCode::INVALID_ARGUMENT);
    CHECK_TEXT("not a regular file", status.message);

    TextView line;
    CHECK(!reader.Next(line));
}

TEST_CASE(LineReaderReopensAnotherFile)
{
    const char* const firstContent = "alpha\nbeta";
    const char* const secondContent = "gamma";
    TempFile first;
    TempFile second;
    if (!first.Create(firstContent, strlen(firstContent)) || !second.Create(secondContent, strlen(secondContent))) {
        CHECK(false);
        return;
    }
    LineReader reader;
    CHECK(reader.Open(first.Path()).IsOk());
    TextView line;
    CHECK(reader.Next(line));
    CHECK(line.Equals(View("alpha")));

    // 同一个对象改读另一个文件，从新文件的第一行开始
    CHECK(reader.Open(second.Path()).IsOk());
    CHECK(reader.Next(line));
    CHECK(line.Equals(View("gamma")));
    CHECK(!reader.WasCut());
    CHECK(!reader.Next(line));
    first.Remove();
    second.Remove();
}

TEST_CASE(LineReaderUnopenedReturnsFalse)
{
    LineReader reader;
    TextView line;
    CHECK(!reader.Next(line));
    CHECK(!reader.WasCut());
}

TEST_CASE(LineReaderProcStatus)
{
    LineReader reader;
    CHECK(reader.Open("/proc/self/status").IsOk());
    TextView line;
    CHECK(reader.Next(line));
    CHECK(line.StartsWith(View("Name:")));
}
