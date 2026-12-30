// 软件包数据库读取实现：逐行读取 opkg 与 apk 的数据库，不把整个数据库读进内存。
// SPDX-License-Identifier: GPL-3.0-only

#include "Platform/PackageManager.h"

#include "System/LineReader.h"
#include "System/SystemReport.h"

#include <dirent.h>
#include <stdint.h>
#include <stdio.h>
#include <string.h>
#include <sys/stat.h>
#include <unistd.h>

namespace Platform {

namespace {

// 数据库路径与目录
const char* const APK_DATABASE_PATH = "/lib/apk/db/installed";
const char* const APK_ALTERNATE_DATABASE_PATH = "/usr/lib/apk/db/installed";
const char* const OPKG_DATABASE_PATH = "/usr/lib/opkg/status";
const char* const OPKG_INFO_DIRECTORY = "/usr/lib/opkg/info";

// 空字符串
const char EMPTY_TEXT[] = "";

// 路径缓冲的字节数
const size_t PATH_BUFFER_BYTES = 4096;

// 软件包名上限
const size_t MAX_PACKAGE_NAME_LENGTH = 128;

// FindFileOwner 允许的路径长度上限
const size_t MAX_OWNER_PATH_LENGTH = 4095;

// 失败说明
const char* const NO_DATABASE_MESSAGE = "no package database found";
const char* const INVALID_NAME_MESSAGE = "invalid package name";
const char* const ABSOLUTE_PATH_MESSAGE = "path must be absolute";
const char* const NOT_INSTALLED_MESSAGE = "package is not installed";
const char* const OUT_OF_MEMORY_MESSAGE = "out of memory";
const char* const TOO_LARGE_MESSAGE = "database line is too long";

// 已安装状态与文件后缀
const char* const INSTALLED_STATUS = "installed";
const char* const FILE_LIST_SUFFIX = ".list";
const char* const CONTROL_SUFFIX = ".control";

// opkg 数据库里的字段名
const char* const PACKAGE_FIELD = "Package";
const char* const VERSION_FIELD = "Version";
const char* const DEPENDS_FIELD = "Depends";
const char* const ARCHITECTURE_FIELD = "Architecture";
const char* const STATUS_FIELD = "Status";
const char* const DESCRIPTION_FIELD = "Description";
const char* const INSTALLED_SIZE_FIELD = "Installed-Size";

// apk 数据库里的单字符字段名
const char APK_NAME_FIELD = 'P';
const char APK_VERSION_FIELD = 'V';
const char APK_ARCHITECTURE_FIELD = 'A';
const char APK_DESCRIPTION_FIELD = 'T';
const char APK_DEPENDENCIES_FIELD = 'D';
const char APK_INSTALLED_SIZE_FIELD = 'I';
const char APK_DIRECTORY_FIELD = 'F';
const char APK_FILE_FIELD = 'R';

// 空文本的视图，data 指向静态空串
Base::TextView EmptyText()
{
    Base::TextView view;
    view.data = EMPTY_TEXT;
    view.length = 0;
    return view;
}

// 复制文本；内存不足时返回 data 为空视图；空文本返回静态空串
Base::TextView CopyText(Base::Arena& arena, Base::TextView text)
{
    if (text.length == 0) {
        return EmptyText();
    }
    char* copy = static_cast<char*>(arena.Allocate(text.length, 1));
    if (copy == nullptr) {
        Base::TextView failed;
        failed.data = nullptr;
        failed.length = 0;
        return failed;
    }
    memcpy(copy, text.data, text.length);
    Base::TextView result;
    result.data = copy;
    result.length = text.length;
    return result;
}

// 把 ASCII 大写字母折叠成小写字母，其余字节不变
char FoldAsciiCase(char value)
{
    if (value >= 'A' && value <= 'Z') {
        return static_cast<char>(value - 'A' + 'a');
    }
    return value;
}

// 包名合法条件：1 到 128 个字母、数字、'.'、'_'、'+'、'-'，并且不以 '.' 开头
bool IsValidPackageName(Base::TextView name)
{
    if (name.length == 0 || name.length > MAX_PACKAGE_NAME_LENGTH || name.data == nullptr) {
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

// 名字是否包含忽略大小写的过滤词；过滤词为空时总是匹配
bool MatchesFilter(Base::TextView name, Base::TextView filter)
{
    if (filter.length == 0) {
        return true;
    }
    if (filter.length > name.length) {
        return false;
    }
    // 过滤词非空时两边的 data 都必须可用
    if (name.data == nullptr || filter.data == nullptr) {
        return false;
    }
    const size_t lastStart = name.length - filter.length;
    for (size_t start = 0; start <= lastStart; ++start) {
        bool matched = true;
        for (size_t offset = 0; offset < filter.length; ++offset) {
            if (FoldAsciiCase(name.data[start + offset]) != FoldAsciiCase(filter.data[offset])) {
                matched = false;
                break;
            }
        }
        if (matched) {
            return true;
        }
    }
    return false;
}

// 路径是否可读
bool IsReadable(const char* path)
{
    return access(path, R_OK) == 0;
}

// 格式为 NONE 时的错误
Base::Status NoDatabaseStatus()
{
    return Base::Status::Fail(Base::StatusCode::UNAVAILABLE, NO_DATABASE_MESSAGE);
}

// 把文本复制到 Arena，成功返回 true；空文本得到静态空串
bool CopyTextChecked(Base::Arena& arena, Base::TextView text, Base::TextView& target)
{
    target = CopyText(arena, text);
    if (text.length > 0 && target.data == nullptr) {
        return false;
    }
    return true;
}

// 解析 opkg 的 Status 字段：最后一个词是 installed 才算已安装
bool IsOpkgInstalled(Base::TextView status)
{
    Base::TextView remaining = status.Trim();
    Base::TextView lastWord;
    lastWord.data = remaining.data;
    lastWord.length = 0;
    while (remaining.length > 0) {
        size_t wordLength = 0;
        while (wordLength < remaining.length && remaining.data[wordLength] != ' '
            && remaining.data[wordLength] != '\t') {
            ++wordLength;
        }
        if (wordLength > 0) {
            lastWord.data = remaining.data;
            lastWord.length = wordLength;
        }
        remaining = remaining.Slice(wordLength, remaining.length - wordLength).Trim();
    }
    return lastWord.Equals(Base::TextView::FromCString(INSTALLED_STATUS));
}

// 解析安装大小：不是无符号十进制整数或超出 int64 时忽略
void ParseSizeField(Base::TextView value, int64_t& installedBytes)
{
    uint64_t parsed = 0;
    if (!value.Trim().ParseUint64(parsed)) {
        return;
    }
    if (parsed <= static_cast<uint64_t>(INT64_MAX)) {
        installedBytes = static_cast<int64_t>(parsed);
    }
}

// 把一行 opkg 记录的 "Key: value" 拆开；续行或不是这种格式时返回 false
bool SplitOpkgField(Base::TextView line, Base::TextView& key, Base::TextView& value)
{
    size_t colon = 0;
    if (line.length == 0 || line.data[0] == ' ' || line.data[0] == '\t') {
        return false;
    }
    if (!line.Find(Base::TextView::FromCString(":"), colon)) {
        return false;
    }
    key = line.Slice(0, colon);
    value = line.Slice(colon + 1, line.length - colon - 1).Trim();
    return key.length > 0;
}

// 收集中的一条 opkg 记录
struct OpkgRecord {
    // 是否正在收集当前这条记录
    bool active;
    // 当前记录是否已经安装
    bool installed;
    // 当前记录的信息
    PackageInfo info;
};

// 清空收集中的 opkg 记录
void ResetOpkgRecord(OpkgRecord& record)
{
    record.active = false;
    record.installed = false;
    record.info.name = EmptyText();
    record.info.version = EmptyText();
    record.info.architecture = EmptyText();
    record.info.description = EmptyText();
    record.info.dependencies = EmptyText();
    record.info.installedBytes = -1;
}

// 处理 opkg 记录里的一行字段；空行与新的包名行由调用方处理
Base::Status HandleOpkgLine(Base::Arena& arena, Base::TextView line, OpkgRecord& record)
{
    if (line.length == 0 || !record.active) {
        return Base::Status::Ok();
    }
    Base::TextView key;
    Base::TextView value;
    if (!SplitOpkgField(line, key, value)) {
        return Base::Status::Ok();
    }
    if (key.Equals(Base::TextView::FromCString(PACKAGE_FIELD))) {
        return Base::Status::Ok();
    }
    if (key.Equals(Base::TextView::FromCString(STATUS_FIELD))) {
        record.installed = IsOpkgInstalled(value);
    } else if (key.Equals(Base::TextView::FromCString(VERSION_FIELD))) {
        if (record.info.version.length == 0 && !CopyTextChecked(arena, value, record.info.version)) {
            return Base::Status::Fail(Base::StatusCode::UNAVAILABLE, OUT_OF_MEMORY_MESSAGE);
        }
    } else if (key.Equals(Base::TextView::FromCString(ARCHITECTURE_FIELD))) {
        if (record.info.architecture.length == 0 && !CopyTextChecked(arena, value, record.info.architecture)) {
            return Base::Status::Fail(Base::StatusCode::UNAVAILABLE, OUT_OF_MEMORY_MESSAGE);
        }
    } else if (key.Equals(Base::TextView::FromCString(DEPENDS_FIELD))) {
        if (record.info.dependencies.length == 0 && !CopyTextChecked(arena, value, record.info.dependencies)) {
            return Base::Status::Fail(Base::StatusCode::UNAVAILABLE, OUT_OF_MEMORY_MESSAGE);
        }
    } else if (key.Equals(Base::TextView::FromCString(DESCRIPTION_FIELD))) {
        if (record.info.description.length == 0 && !CopyTextChecked(arena, value, record.info.description)) {
            return Base::Status::Fail(Base::StatusCode::UNAVAILABLE, OUT_OF_MEMORY_MESSAGE);
        }
    } else if (key.Equals(Base::TextView::FromCString(INSTALLED_SIZE_FIELD))) {
        if (record.info.installedBytes < 0) {
            ParseSizeField(value, record.info.installedBytes);
        }
    }
    return Base::Status::Ok();
}

// 开始一条 opkg 记录：复制名字并开始收集
Base::Status StartOpkgRecord(Base::Arena& arena, Base::TextView name, OpkgRecord& record)
{
    ResetOpkgRecord(record);
    record.active = true;
    if (!CopyTextChecked(arena, name, record.info.name)) {
        return Base::Status::Fail(Base::StatusCode::UNAVAILABLE, OUT_OF_MEMORY_MESSAGE);
    }
    return Base::Status::Ok();
}

// 把 apk 数据库里的一行字段更新到记录；不认识的字段忽略；内存不足返回 false
bool ApplyApkField(Base::Arena& arena, char field, Base::TextView value, PackageInfo& info)
{
    switch (field) {
    case APK_VERSION_FIELD:
        return CopyTextChecked(arena, value, info.version);
    case APK_ARCHITECTURE_FIELD:
        return CopyTextChecked(arena, value, info.architecture);
    case APK_DESCRIPTION_FIELD:
        return CopyTextChecked(arena, value, info.description);
    case APK_DEPENDENCIES_FIELD:
        return CopyTextChecked(arena, value, info.dependencies);
    case APK_INSTALLED_SIZE_FIELD:
        ParseSizeField(value, info.installedBytes);
        return true;
    default:
        break;
    }
    return true;
}

// 清空一条 apk 记录：没有匹配时也把各字段复位
void ResetApkRecord(bool& matched, PackageInfo& info)
{
    matched = false;
    info.name = EmptyText();
    info.version = EmptyText();
    info.architecture = EmptyText();
    info.description = EmptyText();
    info.dependencies = EmptyText();
    info.installedBytes = -1;
}

// apk 数据库读取结果的处理方式
enum class ApkMode {
    // 收集所有名字匹配的记录
    LIST,
    // 只收集名字完全相同的记录，找到后停止
    FIND
};

// 读取 apk 数据库，按 mode 处理记录；matchedName 是 Find 模式的目标名字，filter 是 List 模式的过滤词
Base::Status ReadApkDatabase(Base::Arena& arena, const PackageSource& source, ApkMode mode, Base::TextView filter,
    Base::TextView matchedName, size_t maximumCount, Base::Array<PackageInfo>& packages, size_t& totalCount,
    bool& found, PackageInfo& package)
{
    found = false;
    totalCount = 0;
    System::LineReader reader;
    Base::Status openStatus = reader.Open(source.databasePath);
    if (!openStatus.IsOk()) {
        if (openStatus.code == Base::StatusCode::NOT_FOUND) {
            return Base::Status::Ok();
        }
        return openStatus;
    }
    // 每条记录由空行分开；真正的 apk 数据库把 P:名字 放在 C: 等行之后，记录里任何一行 P: 都开始收集
    bool recordMatched = false;
    // 是否还值得继续收集字段：达到数量上限后只计数或只等名字出现
    bool collectFields = false;
    PackageInfo recordInfo;
    ResetApkRecord(recordMatched, recordInfo);
    Base::TextView line;
    while (reader.Next(line)) {
        if (line.length == 0) {
            if (recordMatched) {
                if (mode == ApkMode::FIND) {
                    found = true;
                    package = recordInfo;
                    return Base::Status::Ok();
                }
                ++totalCount;
                if (totalCount <= maximumCount) {
                    Base::Status pushStatus = packages.Push(recordInfo);
                    if (!pushStatus.IsOk()) {
                        return pushStatus;
                    }
                }
            }
            ResetApkRecord(recordMatched, recordInfo);
            collectFields = false;
            continue;
        }
        if (line.length < 2 || line.data[1] != ':') {
            continue;
        }
        Base::TextView value = line.Slice(2, line.length - 2);
        if (line.data[0] == APK_NAME_FIELD) {
            // 新的 P: 行清空当前记录
            ResetApkRecord(recordMatched, recordInfo);
            collectFields = false;
            if (!IsValidPackageName(value)) {
                continue;
            }
            if (mode == ApkMode::FIND) {
                if (!value.Equals(matchedName)) {
                    continue;
                }
            } else {
                if (!MatchesFilter(value, filter)) {
                    continue;
                }
                // 超过上限的记录只计数，不再复制字段
                if (totalCount >= maximumCount) {
                    ++totalCount;
                    continue;
                }
            }
            if (!CopyTextChecked(arena, value, recordInfo.name)) {
                return Base::Status::Fail(Base::StatusCode::UNAVAILABLE, OUT_OF_MEMORY_MESSAGE);
            }
            recordMatched = true;
            collectFields = true;
            continue;
        }
        if (!recordMatched || !collectFields) {
            continue;
        }
        if (!ApplyApkField(arena, line.data[0], value, recordInfo)) {
            return Base::Status::Fail(Base::StatusCode::UNAVAILABLE, OUT_OF_MEMORY_MESSAGE);
        }
    }
    // 文件结束时最后一条记录也要处理
    if (!recordMatched) {
        return Base::Status::Ok();
    }
    if (mode == ApkMode::FIND) {
        found = true;
        package = recordInfo;
        return Base::Status::Ok();
    }
    ++totalCount;
    if (totalCount <= maximumCount) {
        return packages.Push(recordInfo);
    }
    return Base::Status::Ok();
}

// 读取 opkg 的 <infoDirectory>/<name>.control，取 Description 与安装大小；读不到不算错误
Base::Status ReadOpkgControl(const char* infoDirectory, Base::TextView name, Base::Arena& arena,
    Base::TextView& description, int64_t& installedBytes)
{
    if (infoDirectory == nullptr || infoDirectory[0] == '\0') {
        return Base::Status::Ok();
    }
    if (name.length > 0 && memchr(name.data, 0, name.length) != nullptr) {
        return Base::Status::Ok();
    }
    char path[PATH_BUFFER_BYTES];
    const int written = snprintf(path, sizeof(path), "%s/%.*s%s", infoDirectory, static_cast<int>(name.length),
        name.data, CONTROL_SUFFIX);
    if (written < 0 || static_cast<size_t>(written) >= sizeof(path)) {
        return Base::Status::Ok();
    }
    System::LineReader reader;
    Base::Status openStatus = reader.Open(path);
    if (!openStatus.IsOk()) {
        // 读不到不算错误
        return Base::Status::Ok();
    }
    Base::TextView line;
    while (reader.Next(line)) {
        Base::TextView key;
        Base::TextView value;
        if (!SplitOpkgField(line, key, value)) {
            continue;
        }
        if (key.Equals(Base::TextView::FromCString(DESCRIPTION_FIELD))) {
            if (description.length == 0) {
                description = CopyText(arena, value);
                if (value.length > 0 && description.data == nullptr) {
                    return Base::Status::Fail(Base::StatusCode::UNAVAILABLE, OUT_OF_MEMORY_MESSAGE);
                }
            }
        } else if (key.Equals(Base::TextView::FromCString(INSTALLED_SIZE_FIELD))) {
            ParseSizeField(value, installedBytes);
        }
    }
    return Base::Status::Ok();
}

// 在 opkg 数据库里查找一个已安装的包，得到它的信息
Base::Status FindOpkgPackage(Base::Arena& arena, const PackageSource& source, Base::TextView name, bool& found,
    PackageInfo& package)
{
    found = false;
    System::LineReader reader;
    Base::Status openStatus = reader.Open(source.databasePath);
    if (!openStatus.IsOk()) {
        if (openStatus.code == Base::StatusCode::NOT_FOUND) {
            return Base::Status::Ok();
        }
        return openStatus;
    }
    OpkgRecord record;
    ResetOpkgRecord(record);
    bool keep = false;
    Base::TextView line;
    bool isFirstLine = true;
    while (reader.Next(line)) {
        if (line.length == 0) {
            continue;
        }
        Base::TextView key;
        Base::TextView value;
        const bool isField = SplitOpkgField(line, key, value);
        if (isFirstLine) {
            isFirstLine = false;
            if (!isField) {
                continue;
            }
        }
        if (isField && key.Equals(Base::TextView::FromCString(PACKAGE_FIELD))) {
            // 新的包名行：上一条记录已经结束时提前退出
            if (record.active && record.installed) {
                keep = true;
                break;
            }
            ResetOpkgRecord(record);
            if (IsValidPackageName(name) && value.Equals(name)) {
                Base::Status startStatus = StartOpkgRecord(arena, value, record);
                if (!startStatus.IsOk()) {
                    return startStatus;
                }
            }
            continue;
        }
        Base::Status lineStatus = HandleOpkgLine(arena, line, record);
        if (!lineStatus.IsOk()) {
            return lineStatus;
        }
    }
    if (!keep && record.active && record.installed) {
        keep = true;
    }
    if (!keep) {
        return Base::Status::Ok();
    }
    found = true;
    package = record.info;
    return Base::Status::Ok();
}

// 判断一段文本与期望文本是否相等
bool SegmentEquals(const char* data, size_t length, Base::TextView expected)
{
    Base::TextView segment;
    segment.data = data;
    segment.length = length;
    return segment.Equals(expected);
}

}

PackageSource DetectPackageSource()
{
    PackageSource result;
    result.format = PackageFormat::NONE;
    result.databasePath = EMPTY_TEXT;
    result.infoDirectory = EMPTY_TEXT;

    const bool hasApk = IsReadable(APK_DATABASE_PATH) || IsReadable(APK_ALTERNATE_DATABASE_PATH);
    const bool hasOpkg = IsReadable(OPKG_DATABASE_PATH);
    if (!hasApk && !hasOpkg) {
        return result;
    }
    // 两种数据库都存在时看系统里装的是哪个包管理器
    const char* manager = System::DetectPackageManager();
    const bool preferApk = manager != nullptr && strcmp(manager, "apk") == 0;
    if (hasApk && (!hasOpkg || preferApk)) {
        result.format = PackageFormat::APK;
        result.databasePath = IsReadable(APK_DATABASE_PATH) ? APK_DATABASE_PATH : APK_ALTERNATE_DATABASE_PATH;
        result.infoDirectory = EMPTY_TEXT;
        return result;
    }
    result.format = PackageFormat::OPKG;
    result.databasePath = OPKG_DATABASE_PATH;
    result.infoDirectory = OPKG_INFO_DIRECTORY;
    return result;
}

Base::Status ListPackages(Base::Arena& arena, const PackageSource& source, Base::TextView nameFilter,
    size_t maximumCount, Base::Array<PackageInfo>& packages, size_t& totalCount)
{
    totalCount = 0;
    if (source.format == PackageFormat::NONE) {
        return NoDatabaseStatus();
    }
    if (source.format == PackageFormat::APK) {
        bool found = false;
        PackageInfo package;
        ResetApkRecord(found, package);
        return ReadApkDatabase(arena, source, ApkMode::LIST, nameFilter, EmptyText(), maximumCount, packages,
            totalCount, found, package);
    }

    System::LineReader reader;
    Base::Status openStatus = reader.Open(source.databasePath);
    if (!openStatus.IsOk()) {
        if (openStatus.code == Base::StatusCode::NOT_FOUND) {
            return Base::Status::Ok();
        }
        return openStatus;
    }
    // opkg 数据库：记录之间用空行分开，第一行是 Package
    OpkgRecord record;
    ResetOpkgRecord(record);
    bool isFirstLine = true;
    Base::TextView line;
    while (reader.Next(line)) {
        if (line.length == 0) {
            if (record.active && record.installed) {
                ++totalCount;
                if (totalCount <= maximumCount) {
                    Base::Status pushStatus = packages.Push(record.info);
                    if (!pushStatus.IsOk()) {
                        return pushStatus;
                    }
                }
            }
            ResetOpkgRecord(record);
            continue;
        }
        Base::TextView key;
        Base::TextView value;
        const bool isField = SplitOpkgField(line, key, value);
        if (isFirstLine) {
            isFirstLine = false;
            if (!isField) {
                continue;
            }
        }
        if (isField && key.Equals(Base::TextView::FromCString(PACKAGE_FIELD))) {
            // 新的包名行：先结束上一条记录，再按过滤词决定是否收集这一条
            if (record.active && record.installed) {
                ++totalCount;
                if (totalCount <= maximumCount) {
                    Base::Status pushStatus = packages.Push(record.info);
                    if (!pushStatus.IsOk()) {
                        return pushStatus;
                    }
                }
            }
            ResetOpkgRecord(record);
            if (IsValidPackageName(value) && MatchesFilter(value, nameFilter)) {
                Base::Status startStatus = StartOpkgRecord(arena, value, record);
                if (!startStatus.IsOk()) {
                    return startStatus;
                }
            }
            continue;
        }
        Base::Status lineStatus = HandleOpkgLine(arena, line, record);
        if (!lineStatus.IsOk()) {
            return lineStatus;
        }
    }
    // 文件结束时最后一条记录也要处理
    if (record.active && record.installed) {
        ++totalCount;
        if (totalCount <= maximumCount) {
            return packages.Push(record.info);
        }
    }
    return Base::Status::Ok();
}

Base::Status FindPackage(Base::Arena& arena, const PackageSource& source, Base::TextView name, bool& found,
    PackageInfo& package)
{
    found = false;
    if (source.format == PackageFormat::NONE) {
        return NoDatabaseStatus();
    }
    if (!IsValidPackageName(name)) {
        return Base::Status::Fail(Base::StatusCode::INVALID_ARGUMENT, INVALID_NAME_MESSAGE);
    }
    if (source.format == PackageFormat::APK) {
        Base::Array<PackageInfo> unusedPackages(arena);
        size_t totalCount = 0;
        return ReadApkDatabase(arena, source, ApkMode::FIND, EmptyText(), name, 0, unusedPackages, totalCount, found,
            package);
    }

    Base::Status findStatus = FindOpkgPackage(arena, source, name, found, package);
    if (!findStatus.IsOk() || !found) {
        return findStatus;
    }
    // 说明与安装大小优先从 control 文件取
    if (package.description.length == 0) {
        Base::TextView description = EmptyText();
        int64_t controlBytes = package.installedBytes;
        Base::Status controlStatus = ReadOpkgControl(source.infoDirectory, name, arena, description, controlBytes);
        if (!controlStatus.IsOk()) {
            return controlStatus;
        }
        package.description = description;
        if (controlBytes >= 0) {
            package.installedBytes = controlBytes;
        }
    }
    return Base::Status::Ok();
}

Base::Status ListPackageFiles(Base::Arena& arena, const PackageSource& source, Base::TextView name,
    size_t maximumCount, Base::Array<Base::TextView>& files, size_t& totalCount)
{
    totalCount = 0;
    if (source.format == PackageFormat::NONE) {
        return NoDatabaseStatus();
    }
    if (!IsValidPackageName(name)) {
        return Base::Status::Fail(Base::StatusCode::INVALID_ARGUMENT, INVALID_NAME_MESSAGE);
    }
    if (source.format == PackageFormat::OPKG) {
        bool found = false;
        PackageInfo package;
        package.name = EmptyText();
        package.version = EmptyText();
        package.architecture = EmptyText();
        package.description = EmptyText();
        package.dependencies = EmptyText();
        package.installedBytes = -1;
        Base::Status findStatus = FindOpkgPackage(arena, source, name, found, package);
        if (!findStatus.IsOk()) {
            return findStatus;
        }
        if (!found) {
            return Base::Status::Fail(Base::StatusCode::NOT_FOUND, NOT_INSTALLED_MESSAGE);
        }
        if (source.infoDirectory == nullptr || source.infoDirectory[0] == '\0') {
            return Base::Status::Ok();
        }
        if (memchr(name.data, 0, name.length) != nullptr) {
            return Base::Status::Ok();
        }
        char path[PATH_BUFFER_BYTES];
        const int written = snprintf(path, sizeof(path), "%s/%.*s%s", source.infoDirectory,
            static_cast<int>(name.length), name.data, FILE_LIST_SUFFIX);
        if (written < 0 || static_cast<size_t>(written) >= sizeof(path)) {
            return Base::Status::Ok();
        }
        System::LineReader reader;
        Base::Status openStatus = reader.Open(path);
        if (!openStatus.IsOk()) {
            if (openStatus.code == Base::StatusCode::NOT_FOUND) {
                return Base::Status::Ok();
            }
            return openStatus;
        }
        Base::TextView line;
        while (reader.Next(line)) {
            if (reader.WasCut()) {
                return Base::Status::Fail(Base::StatusCode::TOO_LARGE, TOO_LARGE_MESSAGE);
            }
            Base::TextView filePath = line;
            size_t tab = 0;
            if (line.Find(Base::TextView::FromCString("\t"), tab)) {
                filePath = line.Slice(0, tab);
            }
            filePath = filePath.Trim();
            if (filePath.length == 0) {
                continue;
            }
            ++totalCount;
            if (totalCount > maximumCount) {
                continue;
            }
            Base::TextView copied = CopyText(arena, filePath);
            if (copied.data == nullptr) {
                return Base::Status::Fail(Base::StatusCode::UNAVAILABLE, OUT_OF_MEMORY_MESSAGE);
            }
            Base::Status pushStatus = files.Push(copied);
            if (!pushStatus.IsOk()) {
                return pushStatus;
            }
        }
        return Base::Status::Ok();
    }

    // apk 数据库：F 为当前目录，R 为目录下的文件；行缓冲只在下一次读取前有效，所以复制到局部缓冲
    System::LineReader reader;
    Base::Status openStatus = reader.Open(source.databasePath);
    if (!openStatus.IsOk()) {
        if (openStatus.code == Base::StatusCode::NOT_FOUND) {
            return Base::Status::Ok();
        }
        return openStatus;
    }
    bool inPackage = false;
    bool matched = false;
    // 整份数据库里只要出现过匹配的包，读完后就返回成功
    bool packageFound = false;
    char directoryBuffer[MAX_OWNER_PATH_LENGTH + 1];
    size_t directoryLength = 0;
    Base::TextView line;
    while (reader.Next(line)) {
        if (line.length == 0) {
            // 已经读到匹配的记录并在空行处结束，不再往后读
            if (packageFound) {
                break;
            }
            inPackage = false;
            matched = false;
            directoryLength = 0;
            continue;
        }
        if (line.length < 2 || line.data[1] != ':') {
            continue;
        }
        const char field = line.data[0];
        Base::TextView value = line.Slice(2, line.length - 2);
        if (field == APK_NAME_FIELD) {
            inPackage = true;
            matched = value.Equals(name);
            if (matched) {
                packageFound = true;
            }
            directoryLength = 0;
            continue;
        }
        if (!inPackage || !matched) {
            continue;
        }
        if (field == APK_DIRECTORY_FIELD) {
            if (value.length > MAX_OWNER_PATH_LENGTH) {
                return Base::Status::Fail(Base::StatusCode::TOO_LARGE, TOO_LARGE_MESSAGE);
            }
            if (value.length > 0) {
                memcpy(directoryBuffer, value.data, value.length);
            }
            directoryLength = value.length;
            continue;
        }
        if (field != APK_FILE_FIELD) {
            continue;
        }
        Base::TextView currentDirectory;
        currentDirectory.data = directoryBuffer;
        currentDirectory.length = directoryLength;
        ++totalCount;
        if (totalCount > maximumCount) {
            continue;
        }
        // 完整路径为 "/" + F + "/" + R，F 为空时为 "/" + R
        const size_t prefixLength = directoryLength == 0 ? 1 : directoryLength + 2;
        if (value.length > SIZE_MAX - prefixLength) {
            return Base::Status::Fail(Base::StatusCode::UNAVAILABLE, OUT_OF_MEMORY_MESSAGE);
        }
        const size_t totalLength = prefixLength + value.length;
        char* buffer = static_cast<char*>(arena.Allocate(totalLength, 1));
        if (buffer == nullptr) {
            return Base::Status::Fail(Base::StatusCode::UNAVAILABLE, OUT_OF_MEMORY_MESSAGE);
        }
        size_t offset = 0;
        buffer[offset] = '/';
        ++offset;
        if (directoryLength > 0) {
            memcpy(buffer + offset, currentDirectory.data, directoryLength);
            offset += directoryLength;
            buffer[offset] = '/';
            ++offset;
        }
        if (value.length > 0) {
            memcpy(buffer + offset, value.data, value.length);
        }
        Base::TextView filePath;
        filePath.data = buffer;
        filePath.length = totalLength;
        Base::Status pushStatus = files.Push(filePath);
        if (!pushStatus.IsOk()) {
            return pushStatus;
        }
    }
    if (!packageFound) {
        return Base::Status::Fail(Base::StatusCode::NOT_FOUND, NOT_INSTALLED_MESSAGE);
    }
    return Base::Status::Ok();
}

Base::Status FindFileOwner(Base::Arena& arena, const PackageSource& source, Base::TextView path, bool& found,
    Base::TextView& packageName)
{
    found = false;
    if (source.format == PackageFormat::NONE) {
        return NoDatabaseStatus();
    }
    if (path.length == 0 || path.length > MAX_OWNER_PATH_LENGTH || path.data[0] != '/'
        || memchr(path.data, 0, path.length) != nullptr) {
        return Base::Status::Fail(Base::StatusCode::INVALID_ARGUMENT, ABSOLUTE_PATH_MESSAGE);
    }

    if (source.format == PackageFormat::OPKG) {
        if (source.infoDirectory == nullptr || source.infoDirectory[0] == '\0') {
            return Base::Status::Ok();
        }
        DIR* directory = opendir(source.infoDirectory);
        if (directory == nullptr) {
            return Base::Status::Ok();
        }
        Base::TextView suffix = Base::TextView::FromCString(FILE_LIST_SUFFIX);
        Base::Status result = Base::Status::Ok();
        for (;;) {
            const struct dirent* entry = readdir(directory);
            if (entry == nullptr) {
                break;
            }
            Base::TextView entryName = Base::TextView::FromCString(entry->d_name);
            if (!entryName.EndsWith(suffix) || entryName.length <= suffix.length) {
                continue;
            }
            char filePath[PATH_BUFFER_BYTES];
            const int written = snprintf(filePath, sizeof(filePath), "%s/%s", source.infoDirectory, entry->d_name);
            if (written < 0 || static_cast<size_t>(written) >= sizeof(filePath)) {
                continue;
            }
            struct stat fileStatus;
            if (stat(filePath, &fileStatus) != 0 || !S_ISREG(fileStatus.st_mode)) {
                continue;
            }
            System::LineReader reader;
            Base::Status listOpenStatus = reader.Open(filePath);
            if (!listOpenStatus.IsOk()) {
                continue;
            }
            Base::TextView line;
            bool owned = false;
            while (reader.Next(line)) {
                if (reader.WasCut()) {
                    result = Base::Status::Fail(Base::StatusCode::TOO_LARGE, TOO_LARGE_MESSAGE);
                    break;
                }
                Base::TextView listed = line;
                size_t tab = 0;
                if (line.Find(Base::TextView::FromCString("\t"), tab)) {
                    listed = line.Slice(0, tab);
                }
                listed = listed.Trim();
                if (listed.length == 0) {
                    continue;
                }
                if (listed.Equals(path)) {
                    owned = true;
                    break;
                }
            }
            if (!result.IsOk()) {
                break;
            }
            if (!owned) {
                continue;
            }
            // 包名是文件项名字去掉 .list 后缀
            Base::TextView owner = entryName.Slice(0, entryName.length - suffix.length);
            if (!IsValidPackageName(owner)) {
                continue;
            }
            packageName = CopyText(arena, owner);
            if (packageName.data == nullptr) {
                result = Base::Status::Fail(Base::StatusCode::UNAVAILABLE, OUT_OF_MEMORY_MESSAGE);
                break;
            }
            found = true;
            break;
        }
        closedir(directory);
        return result;
    }

    // apk 数据库：逐条扫描 F 与 R，分段比较不拼接；行缓冲只在下一次读取前有效，所以复制到局部缓冲
    Base::TextView pathText = path;
    System::LineReader reader;
    Base::Status apkOpenStatus = reader.Open(source.databasePath);
    if (!apkOpenStatus.IsOk()) {
        if (apkOpenStatus.code == Base::StatusCode::NOT_FOUND) {
            return Base::Status::Ok();
        }
        return apkOpenStatus;
    }
    bool inPackage = false;
    char packageBuffer[MAX_PACKAGE_NAME_LENGTH + 1];
    size_t packageLength = 0;
    char directoryBuffer[MAX_OWNER_PATH_LENGTH + 1];
    size_t directoryLength = 0;
    Base::TextView line;
    while (reader.Next(line)) {
        if (line.length == 0) {
            inPackage = false;
            packageLength = 0;
            directoryLength = 0;
            continue;
        }
        if (line.length < 2 || line.data[1] != ':') {
            continue;
        }
        const char field = line.data[0];
        Base::TextView value = line.Slice(2, line.length - 2);
        if (field == APK_NAME_FIELD) {
            inPackage = IsValidPackageName(value);
            directoryLength = 0;
            packageLength = 0;
            if (inPackage) {
                memcpy(packageBuffer, value.data, value.length);
                packageLength = value.length;
            }
            continue;
        }
        if (!inPackage) {
            continue;
        }
        if (field == APK_DIRECTORY_FIELD) {
            if (value.length > MAX_OWNER_PATH_LENGTH) {
                return Base::Status::Fail(Base::StatusCode::TOO_LARGE, TOO_LARGE_MESSAGE);
            }
            if (value.length > 0) {
                memcpy(directoryBuffer, value.data, value.length);
            }
            directoryLength = value.length;
            continue;
        }
        if (field != APK_FILE_FIELD) {
            continue;
        }
        Base::TextView currentDirectory;
        currentDirectory.data = directoryBuffer;
        currentDirectory.length = directoryLength;
        // 路径前缀为 "/" + F + "/"；F 为空时只比较 "/"
        const size_t prefixLength = directoryLength == 0 ? 1 : directoryLength + 2;
        if (value.length > SIZE_MAX - prefixLength) {
            continue;
        }
        if (pathText.length != prefixLength + value.length) {
            continue;
        }
        if (pathText.data[0] != '/') {
            continue;
        }
        if (directoryLength > 0) {
            if (!SegmentEquals(pathText.data + 1, directoryLength, currentDirectory)) {
                continue;
            }
            if (pathText.data[1 + directoryLength] != '/') {
                continue;
            }
        }
        if (!SegmentEquals(pathText.data + prefixLength, value.length, value)) {
            continue;
        }
        Base::TextView ownerPackage;
        ownerPackage.data = packageBuffer;
        ownerPackage.length = packageLength;
        packageName = CopyText(arena, ownerPackage);
        if (packageName.data == nullptr) {
            return Base::Status::Fail(Base::StatusCode::UNAVAILABLE, OUT_OF_MEMORY_MESSAGE);
        }
        found = true;
        return Base::Status::Ok();
    }
    return Base::Status::Ok();
}

}
