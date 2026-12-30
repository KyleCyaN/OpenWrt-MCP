// 文件读取的单元测试：普通文件、空文件、伪文件、不存在、目录与超出上限。
// SPDX-License-Identifier: GPL-3.0-only

#include "Support/TestFramework.h"

#include "Base/Arena.h"
#include "Base/Status.h"
#include "Base/TextBuffer.h"
#include "Base/TextView.h"
#include "System/FileReader.h"

#include <stddef.h>
#include <stdlib.h>
#include <string.h>
#include <unistd.h>

using Base::Arena;
using Base::Status;
using Base::StatusCode;
using Base::TextBuffer;
using Base::TextView;
using System::ReadFile;

namespace {
// 默认内存池的块大小与总量上限
const size_t DEFAULT_CHUNK_BYTES = 1024;
const size_t DEFAULT_MAX_BYTES = 1048576;

// 临时文件路径模板与待写入的样例内容
const char* const TEMP_FILE_PATH = "/tmp/OpenWrtMcpFileReaderTest.XXXXXX";
const char* const SAMPLE_CONTENT = "hello world";
const char* const BIG_CONTENT = "01234567890123456789";

// 创建临时文件并写入 content；成功返回 true
bool WriteTempFile(char (&path)[64], const char* content)
{
    memcpy(path, TEMP_FILE_PATH, strlen(TEMP_FILE_PATH) + 1);
    const int fileDescriptor = mkstemp(path);
    if (fileDescriptor < 0) {
        return false;
    }
    const size_t length = strlen(content);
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
}

TEST_CASE(FileReaderRegularFile)
{
    char path[64];
    if (!WriteTempFile(path, SAMPLE_CONTENT)) {
        CHECK(false);
        return;
    }
    Arena arena(DEFAULT_CHUNK_BYTES, DEFAULT_MAX_BYTES);
    TextBuffer content(arena, 4096);
    const Status status = ReadFile(path, content);
    unlink(path);
    CHECK(status.IsOk());
    CHECK(content.View().Equals(TextView::FromCString(SAMPLE_CONTENT)));
}

TEST_CASE(FileReaderEmptyFile)
{
    char path[64];
    if (!WriteTempFile(path, "")) {
        CHECK(false);
        return;
    }
    Arena arena(DEFAULT_CHUNK_BYTES, DEFAULT_MAX_BYTES);
    TextBuffer content(arena, 4096);
    const Status status = ReadFile(path, content);
    unlink(path);
    CHECK(status.IsOk());
    CHECK_UINT(0, content.View().length);
}

TEST_CASE(FileReaderProcStatus)
{
    Arena arena(DEFAULT_CHUNK_BYTES, DEFAULT_MAX_BYTES);
    TextBuffer content(arena, 65536);
    const Status status = ReadFile("/proc/self/status", content);
    CHECK(status.IsOk());
    size_t foundPosition = 0;
    CHECK(content.View().Find(TextView::FromCString("Name:"), foundPosition));
}

TEST_CASE(FileReaderMissingFile)
{
    Arena arena(DEFAULT_CHUNK_BYTES, DEFAULT_MAX_BYTES);
    TextBuffer content(arena, 4096);
    const Status status = ReadFile("/no/such/file", content);
    CHECK(status.code == StatusCode::NOT_FOUND);
    CHECK_TEXT("file not found", status.message);
}

TEST_CASE(FileReaderDirectory)
{
    Arena arena(DEFAULT_CHUNK_BYTES, DEFAULT_MAX_BYTES);
    TextBuffer content(arena, 4096);
    const Status status = ReadFile("/tmp", content);
    CHECK(status.code == StatusCode::INVALID_ARGUMENT);
    CHECK_TEXT("not a regular file", status.message);
}

TEST_CASE(FileReaderTooLarge)
{
    char path[64];
    if (!WriteTempFile(path, BIG_CONTENT)) {
        CHECK(false);
        return;
    }
    Arena arena(DEFAULT_CHUNK_BYTES, DEFAULT_MAX_BYTES);
    TextBuffer content(arena, 10);
    const Status status = ReadFile(path, content);
    unlink(path);
    CHECK(status.code == StatusCode::TOO_LARGE);
    CHECK(content.IsTruncated());
    CHECK(content.View().Equals(TextView::FromCString("0123456789")));
}
