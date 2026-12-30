// 软件包安装器实现：构造 opkg 与 apk 的安装命令参数，并解析模拟输出。
// SPDX-License-Identifier: GPL-3.0-only
#include "Platform/PackageInstaller.h"

#include "Base/TextBuffer.h"

#include <stddef.h>
#include <string.h>

namespace Platform {

namespace {

constexpr size_t MAX_LINE_BYTES = 1024;
constexpr Base::TextView SELF_PACKAGE_NAME = { "openwrt-mcp", 11 };

// 复制视图到 arena 并以 0 结尾
const char* CopyCStringToArena(Base::Arena& arena, Base::TextView text)
{
    for (size_t index = 0; index < text.length; ++index) {
        if (text.data[index] == '\0') {
            return nullptr;
        }
    }
    char* buffer = static_cast<char*>(arena.Allocate(text.length + 1, 1));
    if (buffer == nullptr) {
        return nullptr;
    }
    if (text.length > 0) {
        memcpy(buffer, text.data, text.length);
    }
    buffer[text.length] = '\0';
    return buffer;
}

// 按空白字符分割下一个词
Base::TextView NextToken(Base::TextView& rest)
{
    rest = rest.Trim();
    size_t index = 0;
    while (index < rest.length && rest.data[index] != ' ' && rest.data[index] != '\t') {
        ++index;
    }
    Base::TextView token = rest.Slice(0, index);
    rest = rest.Slice(index, rest.length - index).Trim();
    return token;
}

// 去掉括号，例如 "(1.0)" -> "1.0"
Base::TextView StripParens(Base::TextView text)
{
    Base::TextView trimmed = text.Trim();
    if (trimmed.length >= 2 && trimmed.data[0] == '(' && trimmed.data[trimmed.length - 1] == ')') {
        return trimmed.Slice(1, trimmed.length - 2).Trim();
    }
    return trimmed;
}

// 追加一条变更记录到 plan
Base::Status AppendChange(Base::Arena& arena, InstallPlan& plan, const char* action, Base::TextView name, Base::TextView firstVersion, Base::TextView secondVersion)
{
    if (name.Equals(SELF_PACKAGE_NAME)) {
        plan.touchesSelf = true;
    }
    Base::TextBuffer buffer(arena, MAX_LINE_BYTES);
    Base::Status status = buffer.Append(Base::TextView::FromCString(action));
    if (!status.IsOk()) {
        return status;
    }
    status = buffer.Append(Base::TextView::FromCString(" "));
    if (!status.IsOk()) {
        return status;
    }
    status = buffer.Append(name);
    if (!status.IsOk()) {
        return status;
    }
    if (firstVersion.length > 0) {
        status = buffer.Append(Base::TextView::FromCString(" "));
        if (!status.IsOk()) {
            return status;
        }
        status = buffer.Append(firstVersion);
        if (!status.IsOk()) {
            return status;
        }
    }
    if (secondVersion.length > 0) {
        status = buffer.Append(Base::TextView::FromCString(" "));
        if (!status.IsOk()) {
            return status;
        }
        status = buffer.Append(secondVersion);
        if (!status.IsOk()) {
            return status;
        }
    }
    return plan.changes.Push(buffer.View());
}

// 解析单行 opkg 输出
Base::Status ParseOpkgLine(Base::Arena& arena, Base::TextView line, InstallPlan& plan)
{
    Base::TextView trimmed = line.Trim();
    if (trimmed.StartsWith(Base::TextView::FromCString("Installing "))) {
        Base::TextView rest = trimmed.Slice(11, trimmed.length - 11);
        Base::TextView name = NextToken(rest);
        size_t openParen = 0;
        size_t closeParen = 0;
        if (name.length > 0 && rest.Find(Base::TextView::FromCString("("), openParen) && rest.Find(Base::TextView::FromCString(")"), closeParen) && closeParen > openParen) {
            Base::TextView version = rest.Slice(openParen + 1, closeParen - openParen - 1).Trim();
            return AppendChange(arena, plan, "install", name, version, Base::TextView{ nullptr, 0 });
        }
    } else if (trimmed.StartsWith(Base::TextView::FromCString("Upgrading "))) {
        Base::TextView rest = trimmed.Slice(10, trimmed.length - 10);
        Base::TextView name = NextToken(rest);
        size_t fromPos = 0;
        if (name.length > 0 && rest.Find(Base::TextView::FromCString(" from "), fromPos)) {
            Base::TextView afterFrom = rest.Slice(fromPos + 6, rest.length - fromPos - 6);
            Base::TextView oldVersion = NextToken(afterFrom);
            Base::TextView toKeyword = NextToken(afterFrom);
            if (toKeyword.Equals(Base::TextView::FromCString("to"))) {
                Base::TextView newVersion = NextToken(afterFrom);
                while (newVersion.length > 0 && newVersion.data[newVersion.length - 1] == '.') {
                    newVersion = newVersion.Slice(0, newVersion.length - 1);
                }
                if (oldVersion.length > 0 && newVersion.length > 0) {
                    return AppendChange(arena, plan, "upgrade", name, oldVersion, newVersion);
                }
            }
        }
    } else if (trimmed.StartsWith(Base::TextView::FromCString("Removing "))) {
        Base::TextView rest = trimmed.Slice(9, trimmed.length - 9);
        if (rest.StartsWith(Base::TextView::FromCString("package "))) {
            rest = rest.Slice(8, rest.length - 8);
        }
        Base::TextView name = NextToken(rest);
        Base::TextView version = Base::TextView{ nullptr, 0 };
        size_t openParen = 0;
        size_t closeParen = 0;
        if (rest.Find(Base::TextView::FromCString("("), openParen) && rest.Find(Base::TextView::FromCString(")"), closeParen) && closeParen > openParen) {
            version = rest.Slice(openParen + 1, closeParen - openParen - 1).Trim();
        }
        if (name.length > 0) {
            return AppendChange(arena, plan, "remove", name, version, Base::TextView{ nullptr, 0 });
        }
    }
    return Base::Status::Ok();
}

// 解析单行 apk 输出
Base::Status ParseApkLine(Base::Arena& arena, Base::TextView line, InstallPlan& plan)
{
    Base::TextView trimmed = line.Trim();
    if (trimmed.StartsWith(Base::TextView::FromCString("("))) {
        size_t closePos = 0;
        if (!trimmed.Find(Base::TextView::FromCString(")"), closePos)) {
            return Base::Status::Ok();
        }
        trimmed = trimmed.Slice(closePos + 1, trimmed.length - closePos - 1).Trim();
    }

    const char* action = nullptr;
    Base::TextView rest = { nullptr, 0 };
    if (trimmed.StartsWith(Base::TextView::FromCString("Installing "))) {
        action = "install";
        rest = trimmed.Slice(11, trimmed.length - 11);
    } else if (trimmed.StartsWith(Base::TextView::FromCString("Upgrading ")) ||
               trimmed.StartsWith(Base::TextView::FromCString("Replacing ")) ||
               trimmed.StartsWith(Base::TextView::FromCString("Downgrading "))) {
        action = "upgrade";
        size_t spacePos = 0;
        if (trimmed.Find(Base::TextView::FromCString(" "), spacePos)) {
            rest = trimmed.Slice(spacePos + 1, trimmed.length - spacePos - 1);
        }
    } else if (trimmed.StartsWith(Base::TextView::FromCString("Purging "))) {
        action = "remove";
        rest = trimmed.Slice(8, trimmed.length - 8);
    } else {
        return Base::Status::Ok();
    }

    Base::TextView name = NextToken(rest);
    if (name.length == 0) {
        return Base::Status::Ok();
    }
    Base::TextView inside = StripParens(rest);
    size_t arrowPos = 0;
    if (inside.Find(Base::TextView::FromCString(" -> "), arrowPos)) {
        Base::TextView oldVersion = inside.Slice(0, arrowPos).Trim();
        Base::TextView newVersion = inside.Slice(arrowPos + 4, inside.length - arrowPos - 4).Trim();
        return AppendChange(arena, plan, action, name, oldVersion, newVersion);
    }
    return AppendChange(arena, plan, action, name, inside, Base::TextView{ nullptr, 0 });
}

}

Base::Status BuildInstallCommand(Base::Arena& arena, PackageFormat kind, const char* program, const InstallTarget& target, bool isSimulation, const char* const*& arguments)
{
    if (kind == PackageFormat::NONE) {
        return Base::Status::Fail(Base::StatusCode::INVALID_ARGUMENT, "no package manager");
    }
    if (program == nullptr || program[0] == '\0' || target.value.length == 0) {
        return Base::Status::Fail(Base::StatusCode::INVALID_ARGUMENT, "invalid install target");
    }

    const char* targetCString = CopyCStringToArena(arena, target.value);
    if (targetCString == nullptr) {
        return Base::Status::Fail(Base::StatusCode::UNAVAILABLE, "out of request memory");
    }

    const size_t argCount = isSimulation ? 5 : 4;
    const char** list = static_cast<const char**>(arena.Allocate(argCount * sizeof(const char*), alignof(const char*)));
    if (list == nullptr) {
        return Base::Status::Fail(Base::StatusCode::UNAVAILABLE, "out of request memory");
    }

    size_t index = 0;
    list[index++] = program;
    if (kind == PackageFormat::OPKG) {
        list[index++] = "install";
        if (isSimulation) {
            list[index++] = "--noaction";
        }
    } else {
        list[index++] = "add";
        if (isSimulation) {
            list[index++] = "--simulate";
        }
    }
    list[index++] = targetCString;
    list[index] = nullptr;

    arguments = list;
    return Base::Status::Ok();
}

Base::Status ParseInstallPlan(Base::Arena& arena, PackageFormat kind, Base::TextView output, InstallPlan& plan)
{
    if (kind == PackageFormat::NONE) {
        return Base::Status::Fail(Base::StatusCode::INVALID_ARGUMENT, "no package manager");
    }

    plan.requiredBytes = 0;
    plan.touchesSelf = false;

    size_t start = 0;
    while (start < output.length) {
        size_t end = start;
        while (end < output.length && output.data[end] != '\n' && output.data[end] != '\r') {
            ++end;
        }
        Base::TextView line = output.Slice(start, end - start);
        if (line.length > 0) {
            Base::Status status = (kind == PackageFormat::OPKG)
                ? ParseOpkgLine(arena, line, plan)
                : ParseApkLine(arena, line, plan);
            if (!status.IsOk()) {
                return status;
            }
        }
        start = end;
        while (start < output.length && (output.data[start] == '\n' || output.data[start] == '\r')) {
            ++start;
        }
    }

    return Base::Status::Ok();
}

}
