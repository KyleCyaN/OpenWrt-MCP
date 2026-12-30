// package_query 工具：在本机软件包数据库里搜索已安装的包、查看单个包的依赖与文件，或查找文件属于哪个包。
// SPDX-License-Identifier: GPL-3.0-only

#include "Tools/Tool.h"

#include "Base/Arena.h"
#include "Base/Array.h"
#include "Base/Status.h"
#include "Base/TextView.h"
#include "Json/JsonValue.h"
#include "Json/JsonWriter.h"
#include "Platform/PackageManager.h"
#include "Policy/Redactor.h"
#include "Tools/ToolSupport.h"

#include <stddef.h>
#include <stdint.h>

namespace Tools::PackageQuery {

namespace {
// 收集软件包数据的内存池：块大小与总量上限
const size_t DATA_ARENA_CHUNK_BYTES = 65536;
const size_t DATA_ARENA_MAX_BYTES = 8388608;

// 参数长度上限
const size_t MAX_NAME_ARGUMENT_BYTES = 128;
const size_t MAX_SEARCH_ARGUMENT_BYTES = 128;
const size_t MAX_FILE_ARGUMENT_BYTES = 4095;

// limit 参数的范围与默认值
const int64_t MIN_LIMIT = 1;
const int64_t MAX_LIMIT = 1000;
const int64_t DEFAULT_LIMIT = 200;

// 设备文本累计的字节上限
const size_t MAX_DEVICE_TEXT_BYTES = 120000;

// 遮蔽失败时写入的文本
const char* const FALLBACK_REDACTED_TEXT = "***";

// 参数名
const char* const NAME_ARGUMENT = "name";
const char* const SEARCH_ARGUMENT = "search";
const char* const FILE_ARGUMENT = "file";
const char* const LIMIT_ARGUMENT = "limit";

// 软件包管理器的名字
const char* const APK_MANAGER = "apk";
const char* const OPKG_MANAGER = "opkg";

// 错误说明
const char* const INVALID_PACKAGE_NAME_MESSAGE = "name: invalid package name";
const char* const INVALID_FILE_MESSAGE = "file: must be an absolute path";
const char* const NO_DATABASE_MESSAGE = "no package database found";
const char* const DEADLINE_REACHED_MESSAGE = "deadline reached";
const char* const MANY_ARGUMENTS_MESSAGE = "use only one of name, search and file";

// 查询分支
enum class QueryMode { LIST, NAME, FILE };

// 空文本视图
Base::TextView EmptyView()
{
    return Base::TextView::FromCString("");
}

// 软件包数据库格式对应的管理器名字
const char* ManagerName(Platform::PackageFormat format)
{
    if (format == Platform::PackageFormat::APK) {
        return APK_MANAGER;
    }
    return OPKG_MANAGER;
}

// 可用性检查：本机有软件包数据库
bool IsPackageDatabaseAvailable()
{
    return Platform::DetectPackageSource().format != Platform::PackageFormat::NONE;
}

// 遮蔽软件包数据库里的文本；失败时写遮蔽标记
Base::TextView RedactDeviceText(Base::Arena& arena, Base::TextView text)
{
    if (text.length == 0) {
        return EmptyView();
    }
    Base::TextView redacted = EmptyView();
    if (!Policy::RedactText(arena, text, redacted).IsOk()) {
        return Base::TextView::FromCString(FALLBACK_REDACTED_TEXT);
    }
    return redacted;
}

// 包名是否像 PackageManager 接受的那样合法：1 到 128 个字母、数字、'.'、'_'、'+'、'-'，不以 '.' 开头
bool IsPackageNameText(Base::TextView name)
{
    if (name.length == 0 || name.length > MAX_NAME_ARGUMENT_BYTES || name.data == nullptr) {
        return false;
    }
    if (name.data[0] == '.') {
        return false;
    }
    for (size_t index = 0; index < name.length; ++index) {
        const char value = name.data[index];
        const bool isLetter = (value >= 'a' && value <= 'z') || (value >= 'A' && value <= 'Z');
        const bool isDigit = value >= '0' && value <= '9';
        if (!isLetter && !isDigit && value != '.' && value != '_' && value != '+' && value != '-') {
            return false;
        }
    }
    return true;
}

// 设备文本的字节额度：到达上限后不再加入设备文本
struct TextBudget {
    // 已经占用的字节数
    size_t usedBytes;
    // 是否已经达到上限
    bool exceeded;

    // 尝试占用 length 字节；放不下时标记已达到上限
    bool TryUse(size_t length)
    {
        if (exceeded) {
            return false;
        }
        if (length > MAX_DEVICE_TEXT_BYTES - usedBytes) {
            exceeded = true;
            return false;
        }
        usedBytes += length;
        return true;
    }
};

// 写列表结果：manager、total、truncated 与 packages
void WritePackageList(Json::JsonWriter& result, Base::Arena& arena, const Platform::PackageSource& source,
    const Base::Array<Platform::PackageInfo>& packages, size_t totalCount, size_t maximumCount)
{
    result.BeginObject();
    result.Key("manager");
    result.Text(Base::TextView::FromCString(ManagerName(source.format)));
    result.Key("total");
    result.Uint64(static_cast<uint64_t>(totalCount));
    // 数组字节数超出上限时不再加入，truncated 在写完数组后据实写出
    result.Key("packages");
    result.BeginArray();
    TextBudget budget = { 0, false };
    size_t writtenCount = 0;
    for (size_t index = 0; index < packages.Count() && writtenCount < maximumCount; ++index) {
        const Platform::PackageInfo& package = packages.At(index);
        if (package.name.length > MAX_DEVICE_TEXT_BYTES - package.version.length) {
            budget.exceeded = true;
            break;
        }
        if (!budget.TryUse(package.name.length + package.version.length)) {
            break;
        }
        result.BeginObject();
        result.Key("name");
        result.Text(RedactDeviceText(arena, package.name));
        if (package.version.length > 0) {
            result.Key("version");
            result.Text(RedactDeviceText(arena, package.version));
        }
        result.EndObject();
        ++writtenCount;
    }
    result.EndArray();
    result.Key("truncated");
    result.Bool(totalCount > maximumCount || budget.exceeded);
    Tools::WriteDataNotice(result);
    result.EndObject();
}

// 写单个软件包的结果：已安装时带详细信息与文件列表，未安装时只有名字
void WritePackageDetail(Json::JsonWriter& result, Base::Arena& arena, const Platform::PackageSource& source,
    Base::TextView name, const Platform::PackageInfo& package, const Base::Array<Base::TextView>& files,
    size_t fileCount, size_t maximumCount)
{
    result.BeginObject();
    result.Key("manager");
    result.Text(Base::TextView::FromCString(ManagerName(source.format)));
    result.Key("name");
    result.Text(RedactDeviceText(arena, name));
    result.Key("installed");
    result.Bool(true);
    if (package.version.length > 0) {
        result.Key("version");
        result.Text(RedactDeviceText(arena, package.version));
    }
    if (package.architecture.length > 0) {
        result.Key("architecture");
        result.Text(RedactDeviceText(arena, package.architecture));
    }
    if (package.description.length > 0) {
        result.Key("description");
        result.Text(RedactDeviceText(arena, package.description));
    }
    if (package.dependencies.length > 0) {
        result.Key("dependencies");
        result.Text(RedactDeviceText(arena, package.dependencies));
    }
    if (package.installedBytes >= 0) {
        result.Key("installedBytes");
        result.Int64(package.installedBytes);
    }
    result.Key("files");
    result.BeginArray();
    TextBudget budget = { 0, false };
    size_t writtenCount = 0;
    for (size_t index = 0; index < files.Count() && writtenCount < maximumCount; ++index) {
        const Base::TextView file = files.At(index);
        if (!budget.TryUse(file.length)) {
            break;
        }
        result.Text(RedactDeviceText(arena, file));
        ++writtenCount;
    }
    result.EndArray();
    result.Key("fileCount");
    result.Uint64(static_cast<uint64_t>(fileCount));
    result.Key("truncated");
    result.Bool(fileCount > maximumCount || budget.exceeded);
    Tools::WriteDataNotice(result);
    result.EndObject();
}

// 工具处理函数：检查参数，按 name、search、file 或全部查询
Base::Status HandlePackageQuery(ToolContext& context, const Json::JsonValue& arguments, Json::JsonWriter& result)
{
    // 1) 参数检查：错误说明要放进 context.arena，函数返回后仍然有效
    ToolArguments checker(context.arena, arguments);
    const char* const allowedNames[] = { NAME_ARGUMENT, SEARCH_ARGUMENT, FILE_ARGUMENT, LIMIT_ARGUMENT };
    Base::Status status = checker.AllowOnly(allowedNames, sizeof(allowedNames) / sizeof(allowedNames[0]));
    if (!status.IsOk()) {
        return status;
    }
    Base::TextView name = EmptyView();
    Base::TextView search = EmptyView();
    Base::TextView filePath = EmptyView();
    int64_t limit = DEFAULT_LIMIT;
    status = checker.ReadText(NAME_ARGUMENT, MAX_NAME_ARGUMENT_BYTES, name);
    if (!status.IsOk()) {
        return status;
    }
    status = checker.ReadText(SEARCH_ARGUMENT, MAX_SEARCH_ARGUMENT_BYTES, search);
    if (!status.IsOk()) {
        return status;
    }
    status = checker.ReadText(FILE_ARGUMENT, MAX_FILE_ARGUMENT_BYTES, filePath);
    if (!status.IsOk()) {
        return status;
    }
    status = checker.ReadInt64(LIMIT_ARGUMENT, MIN_LIMIT, MAX_LIMIT, limit);
    if (!status.IsOk()) {
        return status;
    }
    const bool hasName = name.length > 0;
    const bool hasSearch = search.length > 0;
    const bool hasFile = filePath.length > 0;
    int modeCount = 0;
    if (hasName) {
        ++modeCount;
    }
    if (hasSearch) {
        ++modeCount;
    }
    if (hasFile) {
        ++modeCount;
    }
    if (modeCount > 1) {
        return Base::Status::Fail(Base::StatusCode::INVALID_ARGUMENT, MANY_ARGUMENTS_MESSAGE);
    }
    if (hasName && !IsPackageNameText(name)) {
        return Base::Status::Fail(Base::StatusCode::INVALID_ARGUMENT, INVALID_PACKAGE_NAME_MESSAGE);
    }
    if (hasFile && filePath.data[0] != '/') {
        return Base::Status::Fail(Base::StatusCode::INVALID_ARGUMENT, INVALID_FILE_MESSAGE);
    }
    const size_t maximumCount = static_cast<size_t>(limit);

    // 2) 期限检查
    if (RemainingTimeoutMs(context.deadlineMs, 1) == 0) {
        return Base::Status::Fail(Base::StatusCode::TIMED_OUT, DEADLINE_REACHED_MESSAGE);
    }

    // 3) 选择本机数据库
    const Platform::PackageSource source = Platform::DetectPackageSource();
    if (source.format == Platform::PackageFormat::NONE) {
        return Base::Status::Fail(Base::StatusCode::UNAVAILABLE, NO_DATABASE_MESSAGE);
    }

    Base::Arena dataArena(DATA_ARENA_CHUNK_BYTES, DATA_ARENA_MAX_BYTES);
    if (hasName) {
        bool found = false;
        Platform::PackageInfo package;
        package.name = EmptyView();
        package.version = EmptyView();
        package.architecture = EmptyView();
        package.description = EmptyView();
        package.dependencies = EmptyView();
        package.installedBytes = -1;
        status = Platform::FindPackage(dataArena, source, name, found, package);
        if (!status.IsOk()) {
            return status;
        }
        if (!found) {
            result.BeginObject();
            result.Key("manager");
            result.Text(Base::TextView::FromCString(ManagerName(source.format)));
            result.Key("name");
            result.Text(RedactDeviceText(dataArena, name));
            result.Key("installed");
            result.Bool(false);
            Tools::WriteDataNotice(result);
            result.EndObject();
            return Base::Status::Ok();
        }
        Base::Array<Base::TextView> files(dataArena);
        size_t fileCount = 0;
        status = Platform::ListPackageFiles(dataArena, source, name, maximumCount, files, fileCount);
        if (!status.IsOk()) {
            return status;
        }
        WritePackageDetail(result, dataArena, source, name, package, files, fileCount, maximumCount);
        return Base::Status::Ok();
    }

    if (hasFile) {
        bool found = false;
        Base::TextView packageName = EmptyView();
        status = Platform::FindFileOwner(dataArena, source, filePath, found, packageName);
        if (!status.IsOk()) {
            return status;
        }
        result.BeginObject();
        result.Key("manager");
        result.Text(Base::TextView::FromCString(ManagerName(source.format)));
        result.Key("file");
        result.Text(RedactDeviceText(dataArena, filePath));
        result.Key("owner");
        if (found) {
            result.Text(RedactDeviceText(dataArena, packageName));
        } else {
            result.Null();
        }
        Tools::WriteDataNotice(result);
        result.EndObject();
        return Base::Status::Ok();
    }

    // 4) 列表：search 为过滤词，没有时列出全部
    Base::Array<Platform::PackageInfo> packages(dataArena);
    size_t totalCount = 0;
    status = Platform::ListPackages(dataArena, source, search, maximumCount, packages, totalCount);
    if (!status.IsOk()) {
        return status;
    }
    WritePackageList(result, dataArena, source, packages, totalCount, maximumCount);
    return Base::Status::Ok();
}
}

extern const ToolSpec SPEC;
const ToolSpec SPEC = {
    "package_query",
    "Query packages",
    "Search installed packages, show one package with its dependencies and files, or find the package that owns a file. Uses the local package database only and never goes online.",
    "{\"type\":\"object\",\"additionalProperties\":false,\"properties\":{\"name\":{\"type\":\"string\",\"maxLength\":128,\"description\":\"Exact name of an installed package to show.\"},\"search\":{\"type\":\"string\",\"maxLength\":128,\"description\":\"List packages whose names contain this text.\"},\"file\":{\"type\":\"string\",\"maxLength\":4095,\"description\":\"Absolute path to find the owning package of.\"},\"limit\":{\"type\":\"integer\",\"minimum\":1,\"maximum\":1000,\"default\":200,\"description\":\"Maximum number of packages or files to return.\"}}}",
    RiskLevel::READ_ONLY,
    &IsPackageDatabaseAvailable,
    &HandlePackageQuery,
};

}
