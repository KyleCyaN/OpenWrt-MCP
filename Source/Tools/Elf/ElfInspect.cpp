// elf_inspect 工具：读取 ELF 文件的架构、字节序、浮点 ABI、动态链接器和依赖库，并报告本机缺少的库。
// SPDX-License-Identifier: GPL-3.0-only

#include "Tools/ToolSupport.h"
#include "Tools/Tool.h"

#include "Base/Arena.h"
#include "Base/Array.h"
#include "Base/Status.h"
#include "Base/TextBuffer.h"
#include "Base/TextView.h"
#include "Json/JsonValue.h"
#include "Json/JsonWriter.h"
#include "Policy/PathGuard.h"
#include "Policy/Redactor.h"
#include "System/ElfFile.h"
#include "System/FileReader.h"

#include <fcntl.h>
#include <stddef.h>
#include <stdint.h>
#include <stdio.h>
#include <string.h>
#include <sys/stat.h>
#include <unistd.h>

namespace Tools::ElfInspect {

namespace {
// 允许的参数名
const char* const PATH_ARGUMENT = "path";
const char* const ARGUMENT_NAMES[] = {PATH_ARGUMENT};
const size_t ARGUMENT_NAME_COUNT = sizeof(ARGUMENT_NAMES) / sizeof(ARGUMENT_NAMES[0]);

// 参数长度上限
const size_t PATH_ARGUMENT_MAX_BYTES = 4095;

// 局部内存池的块大小与总量上限
const size_t LOCAL_CHUNK_BYTES = 65536;
const size_t LOCAL_MAX_BYTES = 8388608;

// 查找候选库和本机程序时用的独立小内存池
const size_t CANDIDATE_CHUNK_BYTES = 1024;
const size_t CANDIDATE_MAX_BYTES = 65536;

// 库查找目录上限
const size_t MAX_SEARCH_DIRECTORIES = 16;
// 默认查找目录
const char* const DEFAULT_SEARCH_DIRECTORIES[] = {"/lib", "/usr/lib", "/lib64", "/usr/lib64", "/usr/local/lib"};
const size_t DEFAULT_SEARCH_DIRECTORY_COUNT
    = sizeof(DEFAULT_SEARCH_DIRECTORIES) / sizeof(DEFAULT_SEARCH_DIRECTORIES[0]);

// musl 动态链接器与 libc 的固定名字
const char* const MUSL_LOADER_PREFIX = "ld-musl-";
const char* const MUSL_LOADER_SUFFIX = ".so.1";
const char* const MUSL_PATH_PREFIX = "/etc/ld-musl-";
const char* const MUSL_PATH_SUFFIX = ".path";
const char* const LIBC_NAME = "libc.so";

// 虚拟路径前缀
const char* const ORIGIN_PREFIX = "$ORIGIN";
const char* const ORIGIN_BRACED_PREFIX = "${ORIGIN}";

// 本机可执行文件的路径
const char* const SELF_EXECUTABLE_PATH = "/proc/self/exe";

// 动态链接器路径文本的读取上限
const size_t LOADER_PATH_LIMIT = 4096;

// 依赖库数量上限
const size_t MAX_NEEDED_LIBRARIES = 256;

// 输出字段名
const char* const KEY_PATH = "path";
const char* const KEY_SIZE_BYTES = "sizeBytes";
const char* const KEY_TYPE = "type";
const char* const KEY_MACHINE = "machine";
const char* const KEY_BITS = "bits";
const char* const KEY_BYTE_ORDER = "byteOrder";
const char* const KEY_FLOAT_ABI = "floatAbi";
const char* const KEY_IS_DYNAMIC = "isDynamic";
const char* const KEY_INTERPRETER = "interpreter";
const char* const KEY_INTERPRETER_EXISTS = "interpreterExists";
const char* const KEY_SONAME = "soname";
const char* const KEY_RUN_PATH = "runPath";
const char* const KEY_STRIPPED = "stripped";
const char* const KEY_HAS_DEBUG_INFO = "hasDebugInfo";
const char* const KEY_MATCHES_DEVICE = "matchesDevice";
const char* const KEY_LIBRARIES = "libraries";
const char* const KEY_MISSING_LIBRARIES = "missingLibraries";
const char* const KEY_INCOMPLETE = "incomplete";
const char* const KEY_TRUNCATED = "truncated";
const char* const KEY_NAME = "name";
const char* const KEY_FOUND = "found";

// 值的文本
const char* const BYTE_ORDER_LITTLE = "little";
const char* const BYTE_ORDER_BIG = "big";
const char* const EMPTY_TEXT = "";
const char* const UNKNOWN_TEXT = "unknown";

// 错误说明
const char* const DEADLINE_REACHED_MESSAGE = "deadline reached";
const char* const PATH_REQUIRED_MESSAGE = "path: required";
const char* const OUT_OF_MEMORY_MESSAGE = "out of request memory";
const char* const CANNOT_READ_MESSAGE = "cannot read file";

// 脱敏失败时写入的遮蔽文本
const char* const REDACTED_FALLBACK = "***";

// 去重后的查找目录表
struct SearchDirectories {
    // 目录文本
    Base::TextView directories[MAX_SEARCH_DIRECTORIES];
    // 目录个数
    size_t count;
};

// 一个依赖库的查找结果
struct LibraryResult {
    // 库名（设备文本，写入前脱敏）
    Base::TextView name;
    // 是否找到
    bool found;
    // 找到时的路径（设备文本，写入前脱敏）
    Base::TextView path;
};

// 文本是否以固定文本开头
bool StartsWithText(Base::TextView text, const char* prefix)
{
    return text.StartsWith(Base::TextView::FromCString(prefix));
}

// 取文本的父目录；绝对路径才有意义
Base::TextView ParentDirectory(Base::TextView realPath)
{
    if (realPath.length == 0) {
        return Base::TextView::FromCString("/");
    }
    size_t lastSlash = 0;
    for (size_t index = realPath.length; index > 0; --index) {
        if (realPath.data[index - 1] == '/') {
            lastSlash = index - 1;
            break;
        }
    }
    if (lastSlash == 0) {
        return Base::TextView::FromCString("/");
    }
    return realPath.Slice(0, lastSlash);
}

// 取文本的最后一段文件名
Base::TextView BaseName(Base::TextView text)
{
    size_t start = 0;
    for (size_t index = 0; index < text.length; ++index) {
        if (text.data[index] == '/') {
            start = index + 1;
        }
    }
    return text.Slice(start, text.length - start);
}

// 追加一个查找目录，已存在、不是绝对路径或超过上限时忽略
void AddSearchDirectory(Base::Arena& arena, SearchDirectories& table, Base::TextView directory)
{
    if (table.count >= MAX_SEARCH_DIRECTORIES || directory.length == 0 || directory.data[0] != '/') {
        return;
    }
    while (directory.length > 1 && directory.data[directory.length - 1] == '/') {
        directory = directory.Slice(0, directory.length - 1);
    }
    for (size_t index = 0; index < table.count; ++index) {
        if (table.directories[index].Equals(directory)) {
            return;
        }
    }
    // 目录文本可能指向已失效的缓冲，复制到 arena
    const Base::TextView copy = Tools::CopyText(arena, directory);
    if (copy.data == nullptr) {
        return;
    }
    table.directories[table.count] = copy;
    ++table.count;
}

// 把 $ORIGIN 或 ${ORIGIN} 开头的路径展开成 parentDirectory 加上后面的部分；不需要展开或展开失败时返回 false
bool ExpandOrigin(Base::Arena& arena, const Base::TextView& parentDirectory, const Base::TextView& piece,
    Base::TextView& expanded)
{
    const Base::TextView origin = Base::TextView::FromCString(ORIGIN_PREFIX);
    const Base::TextView originBraced = Base::TextView::FromCString(ORIGIN_BRACED_PREFIX);
    size_t prefixLength = 0;
    if (piece.StartsWith(originBraced)) {
        prefixLength = strlen(ORIGIN_BRACED_PREFIX);
    } else if (piece.StartsWith(origin)) {
        prefixLength = strlen(ORIGIN_PREFIX);
    } else {
        return false;
    }
    const Base::TextView tail = piece.Slice(prefixLength, piece.length - prefixLength);
    if (tail.length > 0 && tail.data[0] != '/') {
        return false;
    }
    // 去掉开头多余的一个 '/'
    const Base::TextView suffix = tail.length > 0 ? tail.Slice(1, tail.length - 1) : tail;
    if (parentDirectory.length == 1 && parentDirectory.data[0] == '/') {
        if (suffix.length == 0) {
            expanded = parentDirectory;
            return true;
        }
        const size_t total = 1 + suffix.length;
        char* buffer = static_cast<char*>(arena.Allocate(total + 1, 1));
        if (buffer == nullptr) {
            return false;
        }
        buffer[0] = '/';
        memcpy(buffer + 1, suffix.data, suffix.length);
        buffer[total] = '\0';
        expanded.data = buffer;
        expanded.length = total;
        return true;
    }
    if (suffix.length == 0) {
        expanded = parentDirectory;
        return true;
    }
    const size_t total = parentDirectory.length + 1 + suffix.length;
    char* buffer = static_cast<char*>(arena.Allocate(total + 1, 1));
    if (buffer == nullptr) {
        return false;
    }
    memcpy(buffer, parentDirectory.data, parentDirectory.length);
    buffer[parentDirectory.length] = '/';
    memcpy(buffer + parentDirectory.length + 1, suffix.data, suffix.length);
    buffer[total] = '\0';
    expanded.data = buffer;
    expanded.length = total;
    return true;
}

// 把 runPath 按 ':' 分开，展开 $ORIGIN 后加入查找表
void AddRunPathDirectories(Base::Arena& arena, SearchDirectories& table, const Base::TextView& runPath,
    const Base::TextView& parentDirectory)
{
    if (runPath.length == 0) {
        return;
    }
    size_t start = 0;
    for (size_t index = 0; index <= runPath.length; ++index) {
        const bool atEnd = index == runPath.length;
        if (!atEnd && runPath.data[index] != ':') {
            continue;
        }
        const Base::TextView piece = runPath.Slice(start, index - start);
        start = index + 1;
        if (piece.length == 0) {
            continue;
        }
        Base::TextView expanded = piece;
        if (StartsWithText(piece, ORIGIN_PREFIX) || StartsWithText(piece, ORIGIN_BRACED_PREFIX)) {
            if (!ExpandOrigin(arena, parentDirectory, piece, expanded)) {
                continue;
            }
        }
        AddSearchDirectory(arena, table, expanded);
    }
}

// 读 /etc/ld-musl-<架构>.path，按换行和 ':' 分开加入查找目录
void AddMuslSearchPaths(Base::Arena& arena, SearchDirectories& table, const Base::TextView& interpreter)
{
    const Base::TextView loaderName = BaseName(interpreter);
    if (!StartsWithText(loaderName, MUSL_LOADER_PREFIX) || !loaderName.EndsWith(Base::TextView::FromCString(MUSL_LOADER_SUFFIX))) {
        return;
    }
    // 架构文本位于 "ld-musl-" 和 ".so.1" 之间
    const size_t prefixLength = strlen(MUSL_LOADER_PREFIX);
    const size_t suffixLength = strlen(MUSL_LOADER_SUFFIX);
    if (loaderName.length <= prefixLength + suffixLength) {
        return;
    }
    const Base::TextView arch = loaderName.Slice(prefixLength, loaderName.length - prefixLength - suffixLength);
    const size_t pathBytes = arch.length + strlen(MUSL_PATH_PREFIX) + strlen(MUSL_PATH_SUFFIX) + 1;
    char* pathText = static_cast<char*>(arena.Allocate(pathBytes, 1));
    if (pathText == nullptr) {
        return;
    }
    const int written = snprintf(pathText, pathBytes, "%s%.*s%s", MUSL_PATH_PREFIX, static_cast<int>(arch.length),
        arch.data, MUSL_PATH_SUFFIX);
    if (written <= 0 || static_cast<size_t>(written) >= pathBytes) {
        return;
    }
    Base::TextBuffer content(arena, LOADER_PATH_LIMIT);
    if (!System::ReadFile(pathText, content).IsOk()) {
        return;
    }
    const Base::TextView text = content.View();
    size_t start = 0;
    for (size_t index = 0; index <= text.length; ++index) {
        const bool atEnd = index == text.length;
        if (!atEnd && text.data[index] != ':' && text.data[index] != '\n') {
            continue;
        }
        const Base::TextView piece = text.Slice(start, index - start);
        start = index + 1;
        if (piece.length > 0) {
            AddSearchDirectory(arena, table, piece);
        }
    }
}

// 检查一个已打开的描述符是不是与本机主文件同类的库（位数、字节序、机器类型一致）
bool LibraryMatches(int fileDescriptor, const System::ElfInfo& mainInfo)
{
    struct stat fileStatus;
    if (fstat(fileDescriptor, &fileStatus) != 0 || !S_ISREG(fileStatus.st_mode)) {
        return false;
    }
    const int64_t sizeSigned = static_cast<int64_t>(fileStatus.st_size);
    const uint64_t sizeBytes = sizeSigned > 0 ? static_cast<uint64_t>(sizeSigned) : 0;
    // 解析候选库的 ELF 头，使用独立的小内存池
    Base::Arena libraryArena(CANDIDATE_CHUNK_BYTES, CANDIDATE_MAX_BYTES);
    System::ElfSource source;
    source.fileDescriptor = fileDescriptor;
    source.memory = nullptr;
    source.size = sizeBytes;
    System::ElfInfo libraryInfo;
    memset(&libraryInfo, 0, sizeof(libraryInfo));
    if (!System::ReadElf(libraryArena, source, libraryInfo).IsOk()) {
        return false;
    }
    return libraryInfo.is64Bit == mainInfo.is64Bit
        && libraryInfo.isLittleEndian == mainInfo.isLittleEndian
        && libraryInfo.machine == mainInfo.machine;
}

// 在一个目录里按文件名查找库，找到时把路径复制到 arena
bool SearchDirectory(Base::Arena& arena, Base::TextView directory, Base::TextView name, const System::ElfInfo& mainInfo,
    Base::TextView& foundPath)
{
    const size_t totalBytes = directory.length + 1 + name.length + 1;
    char* candidate = static_cast<char*>(arena.Allocate(totalBytes, 1));
    if (candidate == nullptr) {
        return false;
    }
    const int written = snprintf(candidate, totalBytes, "%.*s/%.*s", static_cast<int>(directory.length), directory.data,
        static_cast<int>(name.length), name.data);
    if (written <= 0 || static_cast<size_t>(written) >= totalBytes) {
        return false;
    }
    const int fileDescriptor = open(candidate, O_RDONLY | O_CLOEXEC | O_NONBLOCK);
    if (fileDescriptor < 0) {
        return false;
    }
    const bool matches = LibraryMatches(fileDescriptor, mainInfo);
    close(fileDescriptor);
    if (!matches) {
        return false;
    }
    foundPath.data = candidate;
    foundPath.length = static_cast<size_t>(written);
    return true;
}

// 查找一个依赖库；名字为 libc.so 且解释器是 musl 时直接算找到
bool FindLibrary(Base::Arena& arena, const SearchDirectories& table, const Base::TextView& name,
    const System::ElfInfo& mainInfo, const bool hasInterpreter, const Base::TextView& interpreter,
    Base::TextView& foundPath)
{
    if (name.Equals(Base::TextView::FromCString(LIBC_NAME)) && hasInterpreter
        && StartsWithText(BaseName(interpreter), MUSL_LOADER_PREFIX)) {
        foundPath = interpreter;
        return true;
    }
    // 名字里有 '/' 时按路径检查
    for (size_t index = 0; index < name.length; ++index) {
        if (name.data[index] == '/') {
            const size_t copiedBytes = name.length + 1;
            char* pathText = static_cast<char*>(arena.Allocate(copiedBytes, 1));
            if (pathText == nullptr) {
                return false;
            }
            memcpy(pathText, name.data, name.length);
            pathText[name.length] = '\0';
            const int fileDescriptor = open(pathText, O_RDONLY | O_CLOEXEC | O_NONBLOCK);
            if (fileDescriptor < 0) {
                return false;
            }
            const bool matches = LibraryMatches(fileDescriptor, mainInfo);
            close(fileDescriptor);
            if (!matches) {
                return false;
            }
            foundPath.data = pathText;
            foundPath.length = name.length;
            return true;
        }
    }
    for (size_t index = 0; index < table.count; ++index) {
        if (SearchDirectory(arena, table.directories[index], name, mainInfo, foundPath)) {
            return true;
        }
    }
    return false;
}

// 读取 /proc/self/exe 的信息，用于比较是否与本机一致
bool ReadSelfExecutable(System::ElfInfo& selfInfo)
{
    const int fileDescriptor = open(SELF_EXECUTABLE_PATH, O_RDONLY | O_CLOEXEC | O_NONBLOCK);
    if (fileDescriptor < 0) {
        return false;
    }
    struct stat fileStatus;
    if (fstat(fileDescriptor, &fileStatus) != 0) {
        close(fileDescriptor);
        return false;
    }
    const int64_t sizeSigned = static_cast<int64_t>(fileStatus.st_size);
    const uint64_t sizeBytes = sizeSigned > 0 ? static_cast<uint64_t>(sizeSigned) : 0;
    Base::Arena selfArena(CANDIDATE_CHUNK_BYTES, CANDIDATE_MAX_BYTES);
    System::ElfSource source;
    source.fileDescriptor = fileDescriptor;
    source.memory = nullptr;
    source.size = sizeBytes;
    memset(&selfInfo, 0, sizeof(selfInfo));
    const Base::Status status = System::ReadElf(selfArena, source, selfInfo);
    close(fileDescriptor);
    return status.IsOk();
}

// 写脱敏后的文本，脱敏失败时写遮蔽文本
void WriteRedacted(Json::JsonWriter& result, Base::Arena& arena, Base::TextView text)
{
    Base::TextView redacted;
    if (!Policy::RedactText(arena, text, redacted).IsOk()) {
        redacted = Base::TextView::FromCString(REDACTED_FALLBACK);
    }
    result.Text(redacted);
}

// 工具处理函数：检查参数，打开文件解析 ELF，检查依赖库后写结果
Base::Status HandleElfInspect(ToolContext& context, const Json::JsonValue& arguments, Json::JsonWriter& result)
{
    Tools::ToolArguments argumentReader(context.arena, arguments);
    const Base::Status allowStatus = argumentReader.AllowOnly(ARGUMENT_NAMES, ARGUMENT_NAME_COUNT);
    if (!allowStatus.IsOk()) {
        return allowStatus;
    }

    Base::TextView path = Base::TextView::FromCString("");
    const Base::Status pathStatus = argumentReader.ReadText(PATH_ARGUMENT, PATH_ARGUMENT_MAX_BYTES, path);
    if (!pathStatus.IsOk()) {
        return pathStatus;
    }
    if (path.length == 0) {
        return Base::Status::Fail(Base::StatusCode::INVALID_ARGUMENT, PATH_REQUIRED_MESSAGE);
    }

    if (Tools::RemainingTimeoutMs(context.deadlineMs, 1000) == 0) {
        return Base::Status::Fail(Base::StatusCode::TIMED_OUT, DEADLINE_REACHED_MESSAGE);
    }

    // 打开文件：错误原样返回
    int fileDescriptor = -1;
    Base::TextView realPath = Base::TextView::FromCString("");
    const Base::Status openStatus = Policy::OpenGuardedFile(context.arena, path, fileDescriptor, realPath);
    if (!openStatus.IsOk()) {
        return openStatus;
    }

    struct stat fileStatus;
    if (fstat(fileDescriptor, &fileStatus) != 0) {
        close(fileDescriptor);
        return Base::Status::Fail(Base::StatusCode::UNAVAILABLE, CANNOT_READ_MESSAGE);
    }
    const int64_t sizeSigned = static_cast<int64_t>(fileStatus.st_size);
    const uint64_t sizeBytes = sizeSigned > 0 ? static_cast<uint64_t>(sizeSigned) : 0;

    // ELF 解析结果和查找表放在局部内存池，不占用 context.arena
    Base::Arena localArena(LOCAL_CHUNK_BYTES, LOCAL_MAX_BYTES);
    System::ElfSource source;
    source.fileDescriptor = fileDescriptor;
    source.memory = nullptr;
    source.size = sizeBytes;
    System::ElfInfo info;
    memset(&info, 0, sizeof(info));
    const Base::Status elfStatus = System::ReadElf(localArena, source, info);
    close(fileDescriptor);
    if (!elfStatus.IsOk()) {
        return elfStatus;
    }

    // 解释器是否存在：直接看文件是不是普通文件
    bool interpreterExists = false;
    const bool hasInterpreter = info.interpreter.length > 0;
    if (hasInterpreter) {
        const size_t pathBytes = info.interpreter.length + 1;
        char* interpreterPath = static_cast<char*>(localArena.Allocate(pathBytes, 1));
        if (interpreterPath != nullptr) {
            memcpy(interpreterPath, info.interpreter.data, info.interpreter.length);
            interpreterPath[info.interpreter.length] = '\0';
            struct stat interpreterStatus;
            if (stat(interpreterPath, &interpreterStatus) == 0 && S_ISREG(interpreterStatus.st_mode)) {
                interpreterExists = true;
            }
        }
    }

    // 先解析本机程序的信息
    System::ElfInfo selfInfo;
    memset(&selfInfo, 0, sizeof(selfInfo));
    const bool hasSelfInfo = ReadSelfExecutable(selfInfo);
    const bool matchesDevice = hasSelfInfo && selfInfo.machine == info.machine
        && selfInfo.is64Bit == info.is64Bit && selfInfo.isLittleEndian == info.isLittleEndian;

    // 查找目录：runPath、默认目录，再加 musl 的 .path 文件
    SearchDirectories table;
    table.count = 0;
    const Base::TextView parentDirectory = ParentDirectory(realPath);
    AddRunPathDirectories(localArena, table, info.runPath, parentDirectory);
    if (hasInterpreter) {
        AddMuslSearchPaths(localArena, table, info.interpreter);
    }
    for (size_t index = 0; index < DEFAULT_SEARCH_DIRECTORY_COUNT; ++index) {
        AddSearchDirectory(localArena, table, Base::TextView::FromCString(DEFAULT_SEARCH_DIRECTORIES[index]));
    }

    // 逐个查找依赖库
    const size_t neededCount = info.neededCount;
    Base::Array<LibraryResult> libraries(localArena);
    Base::Array<Base::TextView> missing(localArena);
    for (size_t index = 0; index < neededCount; ++index) {
        const Base::TextView name = info.neededLibraries[index];
        Base::TextView foundPath = Base::TextView::FromCString(EMPTY_TEXT);
        const bool found = FindLibrary(localArena, table, name, info, hasInterpreter, info.interpreter, foundPath);
        if (found && foundPath.length > 0) {
            // 找到的路径可能指向候选缓冲，复制到本地内存池
            foundPath = Tools::CopyText(localArena, foundPath);
            if (foundPath.data == nullptr) {
                return Base::Status::Fail(Base::StatusCode::UNAVAILABLE, OUT_OF_MEMORY_MESSAGE);
            }
        }
        LibraryResult library;
        library.name = name;
        library.found = found;
        library.path = found ? foundPath : Base::TextView::FromCString(EMPTY_TEXT);
        if (!libraries.Push(library).IsOk()) {
            return Base::Status::Fail(Base::StatusCode::UNAVAILABLE, OUT_OF_MEMORY_MESSAGE);
        }
        if (!found) {
            if (!missing.Push(name).IsOk()) {
                return Base::Status::Fail(Base::StatusCode::UNAVAILABLE, OUT_OF_MEMORY_MESSAGE);
            }
        }
    }

    // 开始写结果后不再返回错误
    result.BeginObject();
    result.Key(KEY_PATH);
    WriteRedacted(result, localArena, realPath);
    result.Key(KEY_SIZE_BYTES);
    result.Uint64(sizeBytes);
    result.Key(KEY_TYPE);
    result.Text(Base::TextView::FromCString(info.typeName != nullptr ? info.typeName : UNKNOWN_TEXT));
    result.Key(KEY_MACHINE);
    result.Text(Base::TextView::FromCString(info.machineName != nullptr ? info.machineName : UNKNOWN_TEXT));
    result.Key(KEY_BITS);
    result.Int64(info.is64Bit ? 64 : 32);
    result.Key(KEY_BYTE_ORDER);
    result.Text(Base::TextView::FromCString(info.isLittleEndian ? BYTE_ORDER_LITTLE : BYTE_ORDER_BIG));
    result.Key(KEY_FLOAT_ABI);
    result.Text(Base::TextView::FromCString(info.floatAbi != nullptr ? info.floatAbi : UNKNOWN_TEXT));
    result.Key(KEY_IS_DYNAMIC);
    result.Bool(info.isDynamic);
    if (hasInterpreter) {
        result.Key(KEY_INTERPRETER);
        WriteRedacted(result, localArena, info.interpreter);
        result.Key(KEY_INTERPRETER_EXISTS);
        result.Bool(interpreterExists);
    }
    result.Key(KEY_SONAME);
    if (info.sharedName.length > 0) {
        WriteRedacted(result, localArena, info.sharedName);
    } else {
        result.Text(Base::TextView::FromCString(EMPTY_TEXT));
    }
    if (info.runPath.length > 0) {
        result.Key(KEY_RUN_PATH);
        WriteRedacted(result, localArena, info.runPath);
    }
    result.Key(KEY_STRIPPED);
    result.Bool(!info.hasSymbols);
    result.Key(KEY_HAS_DEBUG_INFO);
    result.Bool(info.hasDebugInfo);
    result.Key(KEY_MATCHES_DEVICE);
    result.Bool(matchesDevice);
    result.Key(KEY_LIBRARIES);
    result.BeginArray();
    for (size_t index = 0; index < libraries.Count(); ++index) {
        const LibraryResult& library = libraries.At(index);
        result.BeginObject();
        result.Key(KEY_NAME);
        WriteRedacted(result, localArena, library.name);
        result.Key(KEY_FOUND);
        result.Bool(library.found);
        if (library.found && library.path.length > 0) {
            result.Key(KEY_PATH);
            WriteRedacted(result, localArena, library.path);
        }
        result.EndObject();
    }
    result.EndArray();
    result.Key(KEY_MISSING_LIBRARIES);
    result.BeginArray();
    for (size_t index = 0; index < missing.Count(); ++index) {
        WriteRedacted(result, localArena, missing.At(index));
    }
    result.EndArray();
    result.Key(KEY_INCOMPLETE);
    result.Bool(info.isIncomplete);
    result.Key(KEY_TRUNCATED);
    result.Bool(neededCount >= MAX_NEEDED_LIBRARIES);
    Tools::WriteDataNotice(result);
    result.EndObject();
    return Base::Status::Ok();
}
}

extern const ToolSpec SPEC;
const ToolSpec SPEC = {
    "elf_inspect",
    "Inspect an ELF file",
    "Read the architecture, byte order, float ABI, dynamic linker and required libraries of an ELF file, and report libraries that are missing on this device.",
    "{\"type\":\"object\",\"additionalProperties\":false,\"properties\":{\"path\":{\"type\":\"string\",\"description\":\"Path of the ELF file to inspect\"}},\"required\":[\"path\"]}",
    RiskLevel::READ_ONLY,
    nullptr,
    &HandleElfInspect,
};

}
