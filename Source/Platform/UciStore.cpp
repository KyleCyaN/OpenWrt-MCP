// UCI 配置读取实现：通过 libuci 读取配置与未提交的改动，并把内容复制到 Arena。
// SPDX-License-Identifier: GPL-3.0-only

#include "Platform/UciStore.h"

#include <dirent.h>
#include <errno.h>
#include <stdint.h>
#include <stdio.h>
#include <string.h>
#include <sys/stat.h>
#include <unistd.h>

extern "C" {
#include <uci.h>
}

namespace Platform {

namespace {
// 配置路径缓冲的字节数
const size_t PATH_BUFFER_BYTES = 4096;

// 配置名长度上限
const size_t MAX_UCI_NAME_LENGTH = 64;

// 失败说明
const char* const INVALID_NAME_MESSAGE = "invalid configuration name";
const char* const NOT_FOUND_MESSAGE = "configuration not found";
const char* const DIRECTORY_NOT_FOUND_MESSAGE = "configuration directory not found";
const char* const PERMISSION_DENIED_MESSAGE = "permission denied";
const char* const PARSE_MESSAGE = "cannot parse configuration";
const char* const OUT_OF_MEMORY_MESSAGE = "out of memory";

// 空文本使用的静态内容，保证空文本的 data 不为空
const char EMPTY_TEXT[] = "";

// 改动操作的名称
const char* const ADD_OPERATION = "add";
const char* const REMOVE_OPERATION = "remove";
const char* const CHANGE_OPERATION = "set";
const char* const RENAME_OPERATION = "rename";
const char* const REORDER_OPERATION = "reorder";
const char* const LIST_ADD_OPERATION = "add_list";
const char* const LIST_DEL_OPERATION = "del_list";

// 把文本复制到 Arena，结果以 0 结尾；内存不足时返回 nullptr
char* CopyText(Base::Arena& arena, Base::TextView text)
{
    if (text.length == 0) {
        return nullptr;
    }
    char* copy = static_cast<char*>(arena.Allocate(text.length + 1, 1));
    if (copy == nullptr) {
        return nullptr;
    }
    memcpy(copy, text.data, text.length);
    copy[text.length] = '\0';
    return copy;
}

// 把文本复制到 Arena；内存不足时返回 data 为空视图；空文本返回静态空串
Base::TextView CopyTextView(Base::Arena& arena, Base::TextView text)
{
    Base::TextView result;
    if (text.length == 0) {
        result.data = EMPTY_TEXT;
        result.length = 0;
        return result;
    }
    char* copy = CopyText(arena, text);
    if (copy == nullptr) {
        result.data = nullptr;
        result.length = 0;
        return result;
    }
    result.data = copy;
    result.length = text.length;
    return result;
}

// 把以 0 结尾的文本复制到 Arena；空指针按空视图处理
Base::TextView CopyCStringTextView(Base::Arena& arena, const char* text, bool& success)
{
    if (text == nullptr) {
        Base::TextView empty;
        empty.data = EMPTY_TEXT;
        empty.length = 0;
        return empty;
    }
    Base::TextView view = Base::TextView::FromCString(text);
    Base::TextView copy = CopyTextView(arena, view);
    if (view.length > 0 && copy.data == nullptr) {
        success = false;
    }
    return copy;
}

// 计算 count 个元素共占的字节数，乘法溢出时返回 false
bool CheckedArrayBytes(size_t count, size_t elementBytes, size_t& total)
{
    if (count > SIZE_MAX / elementBytes) {
        return false;
    }
    total = count * elementBytes;
    return true;
}

// 组成"<config>/<name>"路径；放不下时返回 false
bool BuildConfigPath(char* buffer, size_t bufferBytes, const char* configDirectory, Base::TextView name)
{
    const int written = snprintf(buffer, bufferBytes, "%s/%.*s", configDirectory, static_cast<int>(name.length), name.data);
    if (written < 0 || static_cast<size_t>(written) >= bufferBytes) {
        return false;
    }
    return true;
}

// 把改动命令映射成操作名
const char* DeltaOperation(int cmd)
{
    switch (cmd) {
    case UCI_CMD_ADD:
        return ADD_OPERATION;
    case UCI_CMD_REMOVE:
        return REMOVE_OPERATION;
    case UCI_CMD_CHANGE:
        return CHANGE_OPERATION;
    case UCI_CMD_RENAME:
        return RENAME_OPERATION;
    case UCI_CMD_REORDER:
        return REORDER_OPERATION;
    case UCI_CMD_LIST_ADD:
        return LIST_ADD_OPERATION;
    case UCI_CMD_LIST_DEL:
        return LIST_DEL_OPERATION;
    default:
        break;
    }
    return CHANGE_OPERATION;
}

// 创建一个已设置好目录的 libuci 上下文；失败返回 nullptr
struct uci_context* CreateContext(const UciDirectories& directories)
{
    struct uci_context* context = uci_alloc_context();
    if (context == nullptr) {
        return nullptr;
    }
    if (uci_set_confdir(context, directories.config) != UCI_OK) {
        uci_free_context(context);
        return nullptr;
    }
    // 不读取 libuci 内置的 conf2 目录
    if (uci_set_conf2dir(context, "") != UCI_OK) {
        uci_free_context(context);
        return nullptr;
    }
    if (uci_set_savedir(context, directories.pending) != UCI_OK) {
        uci_free_context(context);
        return nullptr;
    }
    return context;
}

// 检查配置文件是否存在且可读，返回路径
Base::Status PrepareConfigPath(const UciDirectories& directories, Base::TextView name, char* path, size_t pathBytes)
{
    if (!IsValidUciName(name)) {
        return Base::Status::Fail(Base::StatusCode::INVALID_ARGUMENT, INVALID_NAME_MESSAGE);
    }
    if (!BuildConfigPath(path, pathBytes, directories.config, name)) {
        return Base::Status::Fail(Base::StatusCode::INVALID_ARGUMENT, INVALID_NAME_MESSAGE);
    }
    struct stat fileStatus;
    if (stat(path, &fileStatus) != 0) {
        return Base::Status::Fail(Base::StatusCode::NOT_FOUND, NOT_FOUND_MESSAGE);
    }
    if (!S_ISREG(fileStatus.st_mode)) {
        return Base::Status::Fail(Base::StatusCode::NOT_FOUND, NOT_FOUND_MESSAGE);
    }
    if (access(path, R_OK) != 0 && errno == EACCES) {
        return Base::Status::Fail(Base::StatusCode::PERMISSION_DENIED, PERMISSION_DENIED_MESSAGE);
    }
    return Base::Status::Ok();
}

// 统计一个节里的选项个数
size_t CountOptions(const struct uci_section* section)
{
    size_t count = 0;
    struct uci_element* element = nullptr;
    uci_foreach_element(&section->options, element) {
        ++count;
    }
    return count;
}

// 复制一个选项到 arena；成功返回 true，内存不足返回 false
bool CopyOption(Base::Arena& arena, const struct uci_option* option, UciOption& target)
{
    bool success = true;
    target.name = CopyCStringTextView(arena, option->e.name, success);
    target.values = nullptr;
    target.valueCount = 0;
    target.isList = false;
    if (!success) {
        return false;
    }
    if (option->type == UCI_TYPE_LIST) {
        size_t valueCount = 0;
        struct uci_element* element = nullptr;
        uci_foreach_element(&option->v.list, element) {
            ++valueCount;
        }
        target.isList = true;
        if (valueCount == 0) {
            return true;
        }
        size_t bytes = 0;
        if (!CheckedArrayBytes(valueCount, sizeof(Base::TextView), bytes)) {
            return false;
        }
        Base::TextView* values = static_cast<Base::TextView*>(arena.Allocate(bytes, alignof(Base::TextView)));
        if (values == nullptr) {
            return false;
        }
        size_t index = 0;
        bool valuesOk = true;
        uci_foreach_element(&option->v.list, element) {
            Base::TextView value = Base::TextView::FromCString(element->name);
            Base::TextView copied = CopyTextView(arena, value);
            if (value.length > 0 && copied.data == nullptr) {
                valuesOk = false;
                break;
            }
            values[index] = copied;
            ++index;
        }
        if (!valuesOk) {
            return false;
        }
        target.values = values;
        target.valueCount = valueCount;
        return true;
    }
    if (option->type == UCI_TYPE_STRING) {
        Base::TextView value = Base::TextView::FromCString(option->v.string);
        Base::TextView copied = CopyTextView(arena, value);
        if (value.length > 0 && copied.data == nullptr) {
            return false;
        }
        Base::TextView* values = static_cast<Base::TextView*>(arena.Allocate(sizeof(Base::TextView), alignof(Base::TextView)));
        if (values == nullptr) {
            return false;
        }
        values[0] = copied;
        target.values = values;
        target.valueCount = 1;
        return true;
    }
    return true;
}

// 复制一个节到 arena；成功返回 true，内存不足返回 false
bool CopySection(Base::Arena& arena, const struct uci_section* section, UciSection& target)
{
    bool success = true;
    target.name = CopyCStringTextView(arena, section->e.name, success);
    target.type = CopyCStringTextView(arena, section->type, success);
    target.isAnonymous = section->anonymous;
    target.options = nullptr;
    target.optionCount = 0;
    if (!success) {
        return false;
    }
    const size_t optionCount = CountOptions(section);
    if (optionCount == 0) {
        return true;
    }
    size_t bytes = 0;
    if (!CheckedArrayBytes(optionCount, sizeof(UciOption), bytes)) {
        return false;
    }
    UciOption* options = static_cast<UciOption*>(arena.Allocate(bytes, alignof(UciOption)));
    if (options == nullptr) {
        return false;
    }
    size_t index = 0;
    struct uci_element* element = nullptr;
    uci_foreach_element(&section->options, element) {
        const struct uci_option* option = uci_to_option(element);
        if (option == nullptr) {
            return false;
        }
        if (!CopyOption(arena, option, options[index])) {
            return false;
        }
        ++index;
    }
    target.options = options;
    target.optionCount = index;
    return true;
}
}

const UciDirectories SYSTEM_UCI_DIRECTORIES = { "/etc/config", "/tmp/.uci" };

bool IsValidUciName(Base::TextView name)
{
    if (name.length == 0 || name.length > MAX_UCI_NAME_LENGTH || name.data == nullptr) {
        return false;
    }
    for (size_t index = 0; index < name.length; ++index) {
        const char value = name.data[index];
        const bool isLetter = (value >= 'a' && value <= 'z') || (value >= 'A' && value <= 'Z');
        const bool isDigit = value >= '0' && value <= '9';
        if (!isLetter && !isDigit && value != '_' && value != '-') {
            return false;
        }
    }
    return true;
}

Base::Status ReadUciPackage(Base::Arena& arena, const UciDirectories& directories, Base::TextView name,
    bool includePending, UciPackage& package)
{
    char path[PATH_BUFFER_BYTES];
    Base::Status pathStatus = PrepareConfigPath(directories, name, path, sizeof(path));
    if (!pathStatus.IsOk()) {
        return pathStatus;
    }

    struct uci_context* context = CreateContext(directories);
    if (context == nullptr) {
        return Base::Status::Fail(Base::StatusCode::UNAVAILABLE, OUT_OF_MEMORY_MESSAGE);
    }
    struct uci_package* uciPackage = nullptr;
    char* packageName = CopyText(arena, name);
    if (packageName == nullptr) {
        uci_free_context(context);
        return Base::Status::Fail(Base::StatusCode::UNAVAILABLE, OUT_OF_MEMORY_MESSAGE);
    }
    // 合并未提交的改动时按名字加载，否则传绝对路径只读已保存的内容
    const int loadResult = includePending ? uci_load(context, packageName, &uciPackage)
                                          : uci_load(context, path, &uciPackage);
    if (loadResult != UCI_OK || uciPackage == nullptr) {
        uci_free_context(context);
        return Base::Status::Fail(Base::StatusCode::UNAVAILABLE, PARSE_MESSAGE);
    }

    size_t sectionCount = 0;
    struct uci_element* element = nullptr;
    uci_foreach_element(&uciPackage->sections, element) {
        ++sectionCount;
    }

    UciSection* sections = nullptr;
    size_t sectionBytes = 0;
    if (sectionCount > 0) {
        if (!CheckedArrayBytes(sectionCount, sizeof(UciSection), sectionBytes)) {
            uci_free_context(context);
            return Base::Status::Fail(Base::StatusCode::UNAVAILABLE, OUT_OF_MEMORY_MESSAGE);
        }
        sections = static_cast<UciSection*>(arena.Allocate(sectionBytes, alignof(UciSection)));
        if (sections == nullptr) {
            uci_free_context(context);
            return Base::Status::Fail(Base::StatusCode::UNAVAILABLE, OUT_OF_MEMORY_MESSAGE);
        }
        size_t index = 0;
        bool sectionsOk = true;
        uci_foreach_element(&uciPackage->sections, element) {
            const struct uci_section* section = uci_to_section(element);
            if (section == nullptr || !CopySection(arena, section, sections[index])) {
                sectionsOk = false;
                break;
            }
            ++index;
        }
        if (!sectionsOk) {
            uci_free_context(context);
            return Base::Status::Fail(Base::StatusCode::UNAVAILABLE, OUT_OF_MEMORY_MESSAGE);
        }
    }

    Base::TextView packageTextView;
    packageTextView.data = packageName;
    packageTextView.length = name.length;
    package.name = packageTextView;
    package.sections = sections;
    package.sectionCount = sectionCount;
    uci_free_context(context);
    return Base::Status::Ok();
}

Base::Status ListUciPackages(Base::Arena& arena, const UciDirectories& directories, Base::Array<Base::TextView>& names)
{
    if (directories.config == nullptr) {
        return Base::Status::Fail(Base::StatusCode::NOT_FOUND, DIRECTORY_NOT_FOUND_MESSAGE);
    }
    DIR* directory = opendir(directories.config);
    if (directory == nullptr) {
        return Base::Status::Fail(Base::StatusCode::NOT_FOUND, DIRECTORY_NOT_FOUND_MESSAGE);
    }
    Base::Status result = Base::Status::Ok();
    for (;;) {
        const struct dirent* entry = readdir(directory);
        if (entry == nullptr) {
            break;
        }
        Base::TextView entryName = Base::TextView::FromCString(entry->d_name);
        if (!IsValidUciName(entryName)) {
            continue;
        }
        char path[PATH_BUFFER_BYTES];
        if (!BuildConfigPath(path, sizeof(path), directories.config, entryName)) {
            continue;
        }
        struct stat fileStatus;
        if (stat(path, &fileStatus) != 0 || !S_ISREG(fileStatus.st_mode)) {
            continue;
        }
        Base::TextView copied = CopyTextView(arena, entryName);
        if (copied.data == nullptr) {
            result = Base::Status::Fail(Base::StatusCode::UNAVAILABLE, OUT_OF_MEMORY_MESSAGE);
            break;
        }
        result = names.Push(copied);
        if (!result.IsOk()) {
            break;
        }
    }
    closedir(directory);
    if (!result.IsOk()) {
        return result;
    }

    // 插入排序，按字节升序
    const size_t count = names.Count();
    for (size_t index = 1; index < count; ++index) {
        Base::TextView current = names.At(index);
        size_t position = index;
        while (position > 0) {
            const Base::TextView& previous = names.At(position - 1);
            const size_t commonLength = previous.length < current.length ? previous.length : current.length;
            const int order = memcmp(previous.data, current.data, commonLength);
            const bool greater = order > 0 || (order == 0 && previous.length > current.length);
            if (!greater) {
                break;
            }
            names.At(position) = previous;
            --position;
        }
        names.At(position) = current;
    }
    return Base::Status::Ok();
}

Base::Status ReadUciChanges(Base::Arena& arena, const UciDirectories& directories, Base::TextView name,
    Base::Array<UciChange>& changes)
{
    char path[PATH_BUFFER_BYTES];
    Base::Status pathStatus = PrepareConfigPath(directories, name, path, sizeof(path));
    if (!pathStatus.IsOk()) {
        return pathStatus;
    }

    struct uci_context* context = CreateContext(directories);
    if (context == nullptr) {
        return Base::Status::Fail(Base::StatusCode::UNAVAILABLE, OUT_OF_MEMORY_MESSAGE);
    }
    context->flags = static_cast<enum uci_flags>(context->flags | UCI_FLAG_SAVED_DELTA);
    struct uci_package* uciPackage = nullptr;
    char* packageName = CopyText(arena, name);
    if (packageName == nullptr) {
        uci_free_context(context);
        return Base::Status::Fail(Base::StatusCode::UNAVAILABLE, OUT_OF_MEMORY_MESSAGE);
    }
    if (uci_load(context, packageName, &uciPackage) != UCI_OK || uciPackage == nullptr) {
        uci_free_context(context);
        return Base::Status::Fail(Base::StatusCode::UNAVAILABLE, PARSE_MESSAGE);
    }

    struct uci_element* element = nullptr;
    uci_foreach_element(&uciPackage->saved_delta, element) {
        const struct uci_delta* delta = uci_to_delta(element);
        if (delta == nullptr) {
            continue;
        }
        UciChange change;
        change.operation = DeltaOperation(delta->cmd);
        bool success = true;
        change.section = CopyCStringTextView(arena, delta->section, success);
        change.option = CopyCStringTextView(arena, delta->e.name, success);
        change.value = CopyCStringTextView(arena, delta->value, success);
        if (!success) {
            uci_free_context(context);
            return Base::Status::Fail(Base::StatusCode::UNAVAILABLE, OUT_OF_MEMORY_MESSAGE);
        }
        Base::Status pushStatus = changes.Push(change);
        if (!pushStatus.IsOk()) {
            uci_free_context(context);
            return Base::Status::Fail(Base::StatusCode::UNAVAILABLE, OUT_OF_MEMORY_MESSAGE);
        }
    }
    uci_free_context(context);
    return Base::Status::Ok();
}

Base::TextView FindUciValue(const UciSection& section, const char* optionName)
{
    Base::TextView result;
    result.data = nullptr;
    result.length = 0;
    if (optionName == nullptr || section.options == nullptr) {
        return result;
    }
    Base::TextView wanted = Base::TextView::FromCString(optionName);
    for (size_t index = 0; index < section.optionCount; ++index) {
        const UciOption& option = section.options[index];
        if (!option.name.Equals(wanted)) {
            continue;
        }
        if (option.values != nullptr && option.valueCount > 0) {
            return option.values[0];
        }
        return result;
    }
    return result;
}

}
