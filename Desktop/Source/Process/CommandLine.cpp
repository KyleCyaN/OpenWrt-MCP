// 命令行构造实现：处理参数引号转义并生成 Windows 宽字符命令行。
// SPDX-License-Identifier: GPL-3.0-only
#include "Process/CommandLine.h"

#include "Base/TextBuffer.h"
#include "Text/WideText.h"

#include <stddef.h>
#include <string.h>

namespace Process {

namespace {

// 命令行最大字符数
const size_t MAX_COMMAND_LINE_CHARS = 32000;

// 检查参数是否包含 0 字节或小于 0x20 的控制字符（制表符除外）
bool HasControlCharacter(Base::TextView argument)
{
    for (size_t index = 0; index < argument.length; ++index) {
        unsigned char character = static_cast<unsigned char>(argument.data[index]);
        if (character < 0x20 && character != '\t') {
            return true;
        }
    }
    return false;
}

// 判断普通参数是否需要加双引号
bool NeedsQuoting(Base::TextView argument)
{
    if (argument.length == 0) {
        return true;
    }
    for (size_t index = 0; index < argument.length; ++index) {
        char character = argument.data[index];
        if (character == ' ' || character == '\t' || character == '\n' || character == '\v' || character == '"') {
            return true;
        }
    }
    return false;
}

// 追加 n 个反斜杠到文本缓冲
[[nodiscard]] Base::Status AppendBackslashes(Base::TextBuffer& buffer, size_t count)
{
    for (size_t index = 0; index < count; ++index) {
        Base::Status status = buffer.Append(Base::TextView{"\\", 1});
        if (!status.IsOk()) {
            return status;
        }
    }
    return Base::Status::Ok();
}

// 按 CommandLineToArgvW 规则把单个普通参数追加到文本缓冲
[[nodiscard]] Base::Status AppendEscapedArgument(Base::TextBuffer& buffer, Base::TextView argument)
{
    if (!NeedsQuoting(argument)) {
        return buffer.Append(argument);
    }

    Base::Status status = buffer.Append(Base::TextView{"\"", 1});
    if (!status.IsOk()) {
        return status;
    }

    size_t backslashCount = 0;
    for (size_t index = 0; index < argument.length; ++index) {
        char character = argument.data[index];
        if (character == '\\') {
            ++backslashCount;
        } else if (character == '"') {
            status = AppendBackslashes(buffer, backslashCount * 2 + 1);
            if (!status.IsOk()) {
                return status;
            }
            status = buffer.Append(Base::TextView{"\"", 1});
            if (!status.IsOk()) {
                return status;
            }
            backslashCount = 0;
        } else {
            if (backslashCount > 0) {
                status = AppendBackslashes(buffer, backslashCount);
                if (!status.IsOk()) {
                    return status;
                }
                backslashCount = 0;
            }
            status = buffer.Append(Base::TextView{&character, 1});
            if (!status.IsOk()) {
                return status;
            }
        }
    }

    if (backslashCount > 0) {
        status = AppendBackslashes(buffer, backslashCount * 2);
        if (!status.IsOk()) {
            return status;
        }
    }

    return buffer.Append(Base::TextView{"\"", 1});
}

}

Base::Status BuildCommandLine(Base::Arena& arena, const Base::Array<Base::TextView>& arguments, wchar_t*& commandLine)
{
    commandLine = nullptr;
    if (arguments.Count() == 0) {
        return Base::Status::Fail(Base::StatusCode::INVALID_ARGUMENT, "no program");
    }

    for (size_t index = 0; index < arguments.Count(); ++index) {
        if (HasControlCharacter(arguments.At(index))) {
            return Base::Status::Fail(Base::StatusCode::INVALID_ARGUMENT, "argument contains a control character");
        }
    }

    Base::TextView program = arguments.At(0);
    size_t quotePosition = 0;
    if (program.Find(Base::TextView{"\"", 1}, quotePosition)) {
        return Base::Status::Fail(Base::StatusCode::INVALID_ARGUMENT, "program path contains a quote");
    }

    Base::TextBuffer buffer(arena, MAX_COMMAND_LINE_CHARS);
    Base::Status status = buffer.Append(Base::TextView{"\"", 1});
    if (!status.IsOk()) {
        return Base::Status::Fail(Base::StatusCode::TOO_LARGE, "command line too long");
    }
    status = buffer.Append(program);
    if (!status.IsOk()) {
        return Base::Status::Fail(Base::StatusCode::TOO_LARGE, "command line too long");
    }
    status = buffer.Append(Base::TextView{"\"", 1});
    if (!status.IsOk()) {
        return Base::Status::Fail(Base::StatusCode::TOO_LARGE, "command line too long");
    }

    for (size_t index = 1; index < arguments.Count(); ++index) {
        status = buffer.Append(Base::TextView{" ", 1});
        if (!status.IsOk()) {
            return Base::Status::Fail(Base::StatusCode::TOO_LARGE, "command line too long");
        }
        status = AppendEscapedArgument(buffer, arguments.At(index));
        if (!status.IsOk()) {
            if (status.code == Base::StatusCode::TOO_LARGE) {
                return Base::Status::Fail(Base::StatusCode::TOO_LARGE, "command line too long");
            }
            return status;
        }
    }

    wchar_t* wideCommandLine = nullptr;
    status = Text::ToWide(arena, buffer.View(), wideCommandLine);
    if (!status.IsOk()) {
        return status;
    }

    if (wcslen(wideCommandLine) > MAX_COMMAND_LINE_CHARS) {
        return Base::Status::Fail(Base::StatusCode::TOO_LARGE, "command line too long");
    }

    commandLine = wideCommandLine;
    return Base::Status::Ok();
}

}
