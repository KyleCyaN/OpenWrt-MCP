// module_list 工具：读取 /proc/modules 与 /sys/module 下的模块参数。
// SPDX-License-Identifier: GPL-3.0-only

#include "Tools/Tool.h"

#include "Base/Arena.h"
#include "Base/Array.h"
#include "Base/Runtime.h"
#include "Base/Status.h"
#include "Base/TextBuffer.h"
#include "Base/TextView.h"
#include "Json/JsonValue.h"
#include "Json/JsonWriter.h"
#include "Policy/Redactor.h"
#include "System/FileReader.h"
#include "Tools/ToolSupport.h"

#include <dirent.h>
#include <errno.h>
#include <fcntl.h>
#include <stddef.h>
#include <stdint.h>
#include <stdio.h>
#include <string.h>
#include <unistd.h>

namespace Tools::ModuleList {

Base::Status ListModules(
    ToolContext& context,
    const Json::JsonValue& arguments,
    const char* modulesFile,
    const char* sysModuleDirectory,
    Json::JsonWriter& result);

namespace {
// 内存池块大小与上限
const size_t LOCAL_CHUNK_BYTES = 65536;
const size_t LOCAL_MAX_BYTES = 8388608;
const size_t MODULES_READ_LIMIT = 4194304;

// 参数与输出限制
const size_t NAME_FILTER_MAX_BYTES = 64;
const int64_t LIMIT_MIN = 1;
const int64_t LIMIT_MAX = 500;
const int64_t LIMIT_DEFAULT = 200;
const size_t MAX_PARAMETER_FILES = 32;
const size_t MAX_PARAMETER_BYTES = 256;
const size_t MAX_DEVICE_TEXT_BYTES = 120000;
const size_t PATH_BUFFER_BYTES = 512;

// 脱敏失败时的占位文本
const char* const FALLBACK_REDACTED = "***";

// 允许的参数名
const char* const ALLOWED_ARGS[] = {"nameFilter", "includeParameters", "limit"};
const size_t ALLOWED_ARG_COUNT = sizeof(ALLOWED_ARGS) / sizeof(ALLOWED_ARGS[0]);

// 单个模块参数项
struct ModuleParameter {
    Base::TextView name;
    Base::TextView value;
};

// 解析后的单个内核模块信息
struct ModuleEntry {
    Base::TextView name;
    uint64_t sizeBytes;
    uint64_t referenceCount;
    Base::TextView usedByRaw;
    Base::TextView state;
    bool hasVersion;
    Base::TextView version;
    Base::Array<ModuleParameter>* parameters;
};

// 按字典序比较两段文本
int CompareText(Base::TextView left, Base::TextView right)
{
    const size_t minLength = left.length < right.length ? left.length : right.length;
    if (minLength > 0) {
        const int comparison = memcmp(left.data, right.data, minLength);
        if (comparison != 0) {
            return comparison;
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

// 跳过空白字符
size_t SkipSpaces(Base::TextView line, size_t index)
{
    while (index < line.length && (line.data[index] == ' ' || line.data[index] == '\t')) {
        ++index;
    }
    return index;
}

// 读取下一个空白分隔的字段
bool NextToken(Base::TextView line, size_t& index, Base::TextView& token)
{
    index = SkipSpaces(line, index);
    if (index >= line.length) {
        return false;
    }
    const size_t start = index;
    while (index < line.length && line.data[index] != ' ' && line.data[index] != '\t') {
        ++index;
    }
    token = line.Slice(start, index - start);
    return true;
}

// 脱敏文本，失败时返回 "***"
Base::TextView SafeRedactText(Base::Arena& arena, Base::TextView text)
{
    Base::TextView redacted = Base::TextView::FromCString("");
    if (Policy::RedactText(arena, text, redacted).IsOk()) {
        return redacted;
    }
    return Base::TextView::FromCString(FALLBACK_REDACTED);
}

// 脱敏带名字的值，失败时返回 "***"
Base::TextView SafeRedactNamedValue(Base::Arena& arena, Base::TextView name, Base::TextView value)
{
    Base::TextView redacted = Base::TextView::FromCString("");
    if (Policy::RedactNamedValue(arena, name, value, redacted).IsOk()) {
        return redacted;
    }
    return Base::TextView::FromCString(FALLBACK_REDACTED);
}

// 用 O_NOFOLLOW 读取最多 MAX_PARAMETER_BYTES 字节的小文件
bool ReadSmallFileNoFollow(Base::Arena& arena, const char* path, Base::TextView& content)
{
    const int fileDescriptor = open(path, O_RDONLY | O_NOFOLLOW | O_CLOEXEC | O_NONBLOCK);
    if (fileDescriptor < 0) {
        return false;
    }

    char buffer[MAX_PARAMETER_BYTES];
    size_t totalRead = 0;
    while (totalRead < sizeof(buffer)) {
        const ssize_t bytesRead = read(fileDescriptor, buffer + totalRead, sizeof(buffer) - totalRead);
        if (bytesRead < 0) {
            if (errno == EINTR) {
                continue;
            }
            close(fileDescriptor);
            return false;
        }
        if (bytesRead == 0) {
            break;
        }
        totalRead += static_cast<size_t>(bytesRead);
    }
    close(fileDescriptor);

    const Base::TextView rawView = Base::TextView{buffer, totalRead}.Trim();
    content = Tools::CopyText(arena, rawView);
    return content.data != nullptr || rawView.length == 0;
}

// 读取模块的 version 与 parameters 目录
void LoadModuleSysfsDetails(
    Base::Arena& arena,
    const char* sysModuleDirectory,
    ModuleEntry& entry)
{
    const char* moduleNameC = Tools::CopyCString(arena, entry.name);
    if (moduleNameC == nullptr) {
        return;
    }

    char versionPath[PATH_BUFFER_BYTES];
    const int versionWritten = snprintf(
        versionPath,
        sizeof(versionPath),
        "%s/%s/version",
        sysModuleDirectory,
        moduleNameC);
    if (versionWritten > 0 && static_cast<size_t>(versionWritten) < sizeof(versionPath)) {
        Base::TextView versionText = Base::TextView::FromCString("");
        if (ReadSmallFileNoFollow(arena, versionPath, versionText)) {
            entry.hasVersion = true;
            entry.version = SafeRedactText(arena, versionText);
        }
    }

    char paramsDirPath[PATH_BUFFER_BYTES];
    const int dirWritten = snprintf(
        paramsDirPath,
        sizeof(paramsDirPath),
        "%s/%s/parameters",
        sysModuleDirectory,
        moduleNameC);
    if (dirWritten <= 0 || static_cast<size_t>(dirWritten) >= sizeof(paramsDirPath)) {
        return;
    }

    DIR* directory = opendir(paramsDirPath);
    if (directory == nullptr) {
        return;
    }

    size_t paramCount = 0;
    struct dirent* dirEntry = nullptr;
    while (paramCount < MAX_PARAMETER_FILES && (dirEntry = readdir(directory)) != nullptr) {
        const Base::TextView entryName = Base::TextView::FromCString(dirEntry->d_name);
        if (entryName.Equals(Base::TextView::FromCString(".")) ||
            entryName.Equals(Base::TextView::FromCString(".."))) {
            continue;
        }

        char paramPath[PATH_BUFFER_BYTES];
        const int paramWritten = snprintf(
            paramPath,
            sizeof(paramPath),
            "%s/%s",
            paramsDirPath,
            dirEntry->d_name);
        if (paramWritten <= 0 || static_cast<size_t>(paramWritten) >= sizeof(paramPath)) {
            continue;
        }

        Base::TextView paramValue = Base::TextView::FromCString("");
        if (!ReadSmallFileNoFollow(arena, paramPath, paramValue)) {
            continue;
        }

        const Base::TextView copiedName = Tools::CopyText(arena, entryName);
        if (copiedName.data == nullptr && entryName.length > 0) {
            break;
        }

        ModuleParameter param;
        param.name = SafeRedactText(arena, copiedName);
        param.value = SafeRedactNamedValue(arena, copiedName, paramValue);
        if (!entry.parameters->Push(param).IsOk()) {
            break;
        }
        ++paramCount;
    }

    closedir(directory);
}

// 解析 /proc/modules 的一行，格式不对返回 false
bool ParseModuleLine(Base::TextView rawLine, ModuleEntry& entry)
{
    const Base::TextView line = rawLine.Trim();
    if (line.length == 0) {
        return false;
    }

    size_t index = 0;
    Base::TextView nameToken = Base::TextView::FromCString("");
    Base::TextView sizeToken = Base::TextView::FromCString("");
    Base::TextView refToken = Base::TextView::FromCString("");
    Base::TextView usedByToken = Base::TextView::FromCString("");
    Base::TextView stateToken = Base::TextView::FromCString("");

    if (!NextToken(line, index, nameToken) ||
        !NextToken(line, index, sizeToken) ||
        !NextToken(line, index, refToken) ||
        !NextToken(line, index, usedByToken) ||
        !NextToken(line, index, stateToken)) {
        return false;
    }

    uint64_t sizeBytes = 0;
    uint64_t referenceCount = 0;
    if (!sizeToken.ParseUint64(sizeBytes) || !refToken.ParseUint64(referenceCount)) {
        return false;
    }

    entry.name = nameToken;
    entry.sizeBytes = sizeBytes;
    entry.referenceCount = referenceCount;
    entry.usedByRaw = usedByToken;
    entry.state = stateToken;
    entry.hasVersion = false;
    entry.version = Base::TextView::FromCString("");
    entry.parameters = nullptr;
    return true;
}

// 按模块名升序插入排序
void SortModulesByName(Base::Array<ModuleEntry>& modules)
{
    const size_t count = modules.Count();
    for (size_t index = 1; index < count; ++index) {
        const ModuleEntry key = modules.At(index);
        size_t position = index;
        while (position > 0 && CompareText(modules.At(position - 1).name, key.name) > 0) {
            modules.At(position) = modules.At(position - 1);
            --position;
        }
        modules.At(position) = key;
    }
}

// 把单个模块的 usedBy 列表写入 JSON 数组，并累加设备文本字节数
void WriteUsedByArray(
    Base::Arena& arena,
    Base::TextView usedByRaw,
    Json::JsonWriter& result,
    size_t& deviceTextBytes)
{
    result.BeginArray();
    if (!usedByRaw.Equals(Base::TextView::FromCString("-"))) {
        size_t start = 0;
        while (start < usedByRaw.length) {
            size_t commaPos = usedByRaw.length;
            const Base::TextView rest = usedByRaw.Slice(start, usedByRaw.length - start);
            size_t relPos = 0;
            if (rest.Find(Base::TextView::FromCString(","), relPos)) {
                commaPos = start + relPos;
            }
            const Base::TextView item = usedByRaw.Slice(start, commaPos - start).Trim();
            if (item.length > 0) {
                const Base::TextView redacted = SafeRedactText(arena, item);
                result.Text(redacted);
                deviceTextBytes += redacted.length;
            }
            start = commaPos + 1;
        }
    }
    result.EndArray();
}

// 估算单个模块写入后新增的设备文本字节数
size_t EstimateModuleTextBytes(const ModuleEntry& entry)
{
    size_t total = entry.name.length + entry.state.length;
    if (!entry.usedByRaw.Equals(Base::TextView::FromCString("-"))) {
        total += entry.usedByRaw.length;
    }
    if (entry.hasVersion) {
        total += entry.version.length;
    }
    if (entry.parameters != nullptr) {
        for (size_t parameterIndex = 0; parameterIndex < entry.parameters->Count(); ++parameterIndex) {
            total += entry.parameters->At(parameterIndex).name.length;
            total += entry.parameters->At(parameterIndex).value.length;
        }
    }
    return total;
}

// 处理器入口
Base::Status HandleModuleList(
    ToolContext& context,
    const Json::JsonValue& arguments,
    Json::JsonWriter& result)
{
    return ListModules(context, arguments, "/proc/modules", "/sys/module", result);
}
}

Base::Status ListModules(
    ToolContext& context,
    const Json::JsonValue& arguments,
    const char* modulesFile,
    const char* sysModuleDirectory,
    Json::JsonWriter& result)
{
    Base::Arena localArena(LOCAL_CHUNK_BYTES, LOCAL_MAX_BYTES);

    ToolArguments args(context.arena, arguments);
    Base::Status status = args.AllowOnly(ALLOWED_ARGS, ALLOWED_ARG_COUNT);
    if (!status.IsOk()) {
        return status;
    }

    Base::TextView nameFilter = Base::TextView::FromCString("");
    status = args.ReadText("nameFilter", NAME_FILTER_MAX_BYTES, nameFilter);
    if (!status.IsOk()) {
        return status;
    }

    bool includeParameters = false;
    status = args.ReadBool("includeParameters", includeParameters);
    if (!status.IsOk()) {
        return status;
    }

    int64_t limit = LIMIT_DEFAULT;
    status = args.ReadInt64("limit", LIMIT_MIN, LIMIT_MAX, limit);
    if (!status.IsOk()) {
        return status;
    }

    Base::TextBuffer modulesBuffer(localArena, MODULES_READ_LIMIT);
    const Base::Status readStatus = System::ReadFile(modulesFile, modulesBuffer);
    if (!readStatus.IsOk() && readStatus.code != Base::StatusCode::TOO_LARGE) {
        if (readStatus.code == Base::StatusCode::NOT_FOUND) {
            return Base::Status::Fail(Base::StatusCode::UNAVAILABLE, "kernel modules are not supported");
        }
        return readStatus;
    }

    Base::Array<ModuleEntry> modules(localArena);
    const Base::TextView content = modulesBuffer.View();
    size_t lineStart = 0;
    while (lineStart < content.length) {
        size_t lineEnd = content.length;
        size_t relNewline = 0;
        const Base::TextView remaining = content.Slice(lineStart, content.length - lineStart);
        if (remaining.Find(Base::TextView::FromCString("\n"), relNewline)) {
            lineEnd = lineStart + relNewline;
        }
        const Base::TextView line = content.Slice(lineStart, lineEnd - lineStart);
        lineStart = lineEnd + 1;

        ModuleEntry entry;
        if (!ParseModuleLine(line, entry)) {
            continue;
        }
        if (nameFilter.length > 0 && !Tools::ContainsIgnoreCase(entry.name, nameFilter)) {
            continue;
        }
        if (!modules.Push(entry).IsOk()) {
            return Base::Status::Fail(Base::StatusCode::UNAVAILABLE, "out of request memory");
        }
    }

    SortModulesByName(modules);

    const size_t totalCount = modules.Count();
    const size_t maxCount = static_cast<size_t>(limit);
    bool truncated = false;
    size_t writtenCount = 0;
    size_t deviceTextBytes = 0;

    result.BeginObject();
    result.Key("modules");
    result.BeginArray();

    for (size_t moduleIndex = 0; moduleIndex < totalCount; ++moduleIndex) {
        if (writtenCount >= maxCount) {
            truncated = true;
            break;
        }

        ModuleEntry& entry = modules.At(moduleIndex);
        if (includeParameters) {
            void* paramArrayMem = localArena.Allocate(sizeof(Base::Array<ModuleParameter>), alignof(Base::Array<ModuleParameter>));
            if (paramArrayMem != nullptr) {
                entry.parameters = new (paramArrayMem) Base::Array<ModuleParameter>(localArena);
                LoadModuleSysfsDetails(localArena, sysModuleDirectory, entry);
            }
        }

        const size_t estimatedBytes = EstimateModuleTextBytes(entry);
        if (writtenCount > 0 && deviceTextBytes + estimatedBytes > MAX_DEVICE_TEXT_BYTES) {
            truncated = true;
            break;
        }

        result.BeginObject();
        result.Key("name");
        const Base::TextView redactedName = SafeRedactText(localArena, entry.name);
        result.Text(redactedName);
        deviceTextBytes += redactedName.length;

        result.Key("sizeBytes");
        result.Uint64(entry.sizeBytes);

        result.Key("referenceCount");
        result.Uint64(entry.referenceCount);

        result.Key("usedBy");
        WriteUsedByArray(localArena, entry.usedByRaw, result, deviceTextBytes);

        result.Key("state");
        const Base::TextView redactedState = SafeRedactText(localArena, entry.state);
        result.Text(redactedState);
        deviceTextBytes += redactedState.length;

        if (entry.hasVersion) {
            result.Key("version");
            result.Text(entry.version);
            deviceTextBytes += entry.version.length;
        }

        if (includeParameters) {
            result.Key("parameters");
            result.BeginObject();
            if (entry.parameters != nullptr) {
                for (size_t parameterIndex = 0; parameterIndex < entry.parameters->Count(); ++parameterIndex) {
                    const ModuleParameter& param = entry.parameters->At(parameterIndex);
                    const char* keyC = Tools::CopyCString(localArena, param.name);
                    if (keyC == nullptr) {
                        continue;
                    }
                    result.Key(keyC);
                    result.Text(param.value);
                    deviceTextBytes += param.name.length + param.value.length;
                }
            }
            result.EndObject();
        }

        result.EndObject();
        ++writtenCount;
    }

    result.EndArray();
    result.Key("totalCount");
    result.Uint64(static_cast<uint64_t>(totalCount));
    result.Key("truncated");
    result.Bool(truncated);
    Tools::WriteDataNotice(result);
    result.EndObject();

    return Base::Status::Ok();
}

extern const ToolSpec SPEC;
const ToolSpec SPEC = {
    "module_list",
    "List kernel modules",
    "List loaded kernel modules from /proc/modules and optionally read module parameters.",
    "{\"type\":\"object\",\"additionalProperties\":false,\"properties\":{\"nameFilter\":{\"type\":\"string\",\"maxLength\":64,\"description\":\"Optional substring filter for module name\"},\"includeParameters\":{\"type\":\"boolean\",\"default\":false,\"description\":\"Whether to read module parameters and version\"},\"limit\":{\"type\":\"integer\",\"minimum\":1,\"maximum\":500,\"default\":200,\"description\":\"Maximum number of modules to return\"}}}",
    RiskLevel::READ_ONLY,
    nullptr,
    HandleModuleList};

}
