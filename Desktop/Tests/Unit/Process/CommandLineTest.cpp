// 命令行构造单元测试：验证参数转义与 CommandLineToArgvW 一致性、错误检查及 ssh 参数生成。
// SPDX-License-Identifier: GPL-3.0-only
#include "Process/CommandLine.h"

#include "Base/Arena.h"
#include "Base/Array.h"
#include "Base/Status.h"
#include "Base/TextBuffer.h"
#include "Base/TextView.h"
#include "Support/TestFramework.h"
#include "Text/WideText.h"

#include <windows.h>
#include <shellapi.h>
#include <stddef.h>
#include <stdint.h>

namespace {

// 比较构造出的命令行经 CommandLineToArgvW 解析后与原始参数是否完全一致
void VerifyRoundTrip(const char* const* rawArguments, size_t argumentCount)
{
    Base::Arena arena(8192, 262144);
    Base::Array<Base::TextView> arguments(arena);
    for (size_t index = 0; index < argumentCount; ++index) {
        CHECK(arguments.Push(Base::TextView::FromCString(rawArguments[index])).IsOk());
    }

    wchar_t* commandLine = nullptr;
    Base::Status status = Process::BuildCommandLine(arena, arguments, commandLine);
    CHECK(status.IsOk());
    CHECK(commandLine != nullptr);
    if (commandLine == nullptr) {
        return;
    }

    int parsedCount = 0;
    LPWSTR* parsedArguments = CommandLineToArgvW(commandLine, &parsedCount);
    CHECK(parsedArguments != nullptr);
    if (parsedArguments == nullptr) {
        return;
    }

    CHECK_INT(static_cast<int64_t>(argumentCount), static_cast<int64_t>(parsedCount));
    if (static_cast<size_t>(parsedCount) == argumentCount) {
        for (size_t index = 0; index < argumentCount; ++index) {
            Base::TextView decoded;
            CHECK(Text::ToUtf8(arena, parsedArguments[index], decoded).IsOk());
            CHECK(decoded.Equals(Base::TextView::FromCString(rawArguments[index])));
        }
    }

    LocalFree(parsedArguments);
}

}

TEST_CASE(CommandLineRoundTripSpecialArguments)
{
    const char* arguments[] = {
        "C:\\Program Files\\OpenSSH\\ssh.exe",
        "",
        "a b",
        "a\"b",
        "a\\",
        "a b\\",
        "a\\\"b",
        "\\\\\\\\\"",
        "tab\there",
        "\xE4\xB8\xAD\xE6\x96\x87",
        "&|<>^%PATH%",
        "$(x)",
        "`tick`"
    };
    VerifyRoundTrip(arguments, sizeof(arguments) / sizeof(arguments[0]));
}

TEST_CASE(CommandLineRejectsInvalidInputs)
{
    Base::Arena arena(8192, 262144);

    // 无参数
    Base::Array<Base::TextView> emptyArguments(arena);
    wchar_t* commandLine = nullptr;
    Base::Status status = Process::BuildCommandLine(arena, emptyArguments, commandLine);
    CHECK(status.code == Base::StatusCode::INVALID_ARGUMENT);

    // 程序路径含双引号
    Base::Array<Base::TextView> quotedProgram(arena);
    CHECK(quotedProgram.Push(Base::TextView::FromCString("C:\\bad\"path\\ssh.exe")).IsOk());
    status = Process::BuildCommandLine(arena, quotedProgram, commandLine);
    CHECK(status.code == Base::StatusCode::INVALID_ARGUMENT);

    // 参数含控制字符
    Base::Array<Base::TextView> controlArgument(arena);
    CHECK(controlArgument.Push(Base::TextView::FromCString("ssh.exe")).IsOk());
    CHECK(controlArgument.Push(Base::TextView{"bad\x01arg", 7}).IsOk());
    status = Process::BuildCommandLine(arena, controlArgument, commandLine);
    CHECK(status.code == Base::StatusCode::INVALID_ARGUMENT);

    // 参数含 0 字节
    Base::Array<Base::TextView> nullByteArgument(arena);
    CHECK(nullByteArgument.Push(Base::TextView::FromCString("ssh.exe")).IsOk());
    CHECK(nullByteArgument.Push(Base::TextView{"a\0b", 3}).IsOk());
    status = Process::BuildCommandLine(arena, nullByteArgument, commandLine);
    CHECK(status.code == Base::StatusCode::INVALID_ARGUMENT);

    // 超长命令行
    Base::TextBuffer longBuffer(arena, 40000);
    for (size_t index = 0; index < 33000; ++index) {
        CHECK(longBuffer.Append(Base::TextView{"x", 1}).IsOk());
    }
    Base::Array<Base::TextView> longArguments(arena);
    CHECK(longArguments.Push(Base::TextView::FromCString("ssh.exe")).IsOk());
    CHECK(longArguments.Push(longBuffer.View()).IsOk());
    status = Process::BuildCommandLine(arena, longArguments, commandLine);
    CHECK(status.code == Base::StatusCode::TOO_LARGE);
}
