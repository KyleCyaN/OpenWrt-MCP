// 状态文件实现：目录核对、随机临时文件加改名原子写入、带属主核对的读取、
// SPDX-License-Identifier: GPL-3.0-only
// 互斥锁与按前缀列举。

#include "System/StateFile.h"

#include "Base/Random.h"
#include "Base/TextView.h"
#include "System/Clock.h"

#include <dirent.h>
#include <errno.h>
#include <fcntl.h>
#include <poll.h>
#include <stddef.h>
#include <stdio.h>
#include <string.h>
#include <sys/file.h>
#include <sys/stat.h>
#include <sys/types.h>
#include <unistd.h>

namespace System {

namespace {
// 状态目录的默认路径
const char* const DEFAULT_STATE_DIRECTORY = "/var/run/openwrt-mcp";

// 失败的英文说明
const char* const INVALID_STATE_NAME_MESSAGE = "invalid state name";
const char* const UNSAFE_STATE_DIRECTORY_MESSAGE = "state directory is not safe";
const char* const CANNOT_CREATE_DIRECTORY_MESSAGE = "cannot create the state directory";
const char* const STATE_TOO_LARGE_MESSAGE = "state is too large";
const char* const STATE_ALREADY_EXISTS_MESSAGE = "state already exists";
const char* const CANNOT_WRITE_STATE_MESSAGE = "cannot write the state file";
const char* const STATE_NOT_FOUND_MESSAGE = "state file not found";
const char* const STATE_NOT_OWNED_MESSAGE = "state file is not owned by the current user";
const char* const CANNOT_READ_STATE_MESSAGE = "cannot read the state file";
const char* const CANNOT_LIST_STATES_MESSAGE = "cannot list state files";
const char* const CANNOT_OPEN_LOCK_MESSAGE = "cannot open the lock file";
const char* const ANOTHER_OPERATION_MESSAGE = "another operation is in progress";
const char* const LOCK_ALREADY_HELD_MESSAGE = "lock is already held";
const char* const OUT_OF_MEMORY_MESSAGE = "out of request memory";

// 状态名的长度上限
const size_t MAX_STATE_NAME_BYTES = 100;

// 状态文件内容的字节上限，同时也是读取时的分块大小
const size_t MAX_STATE_BYTES = 65536;

// 列举得到的名字数量上限
const size_t MAX_LISTED_NAMES = 1024;

// 随机临时文件名的前缀与随机字节数，每个随机字节写成两个十六进制字符
const char* const TEMP_NAME_PREFIX = "tmp-";
const size_t TEMP_RANDOM_BYTES = 8;

// 临时文件名 "tmp-" 加 16 个十六进制字符再加结尾的 0
const size_t TEMP_NAME_BYTES = 21;

// 锁文件名 "lock-" 加最多 100 字节的状态名再加结尾的 0
const size_t LOCK_NAME_BYTES = 106;

// 等待锁时的轮询间隔毫秒数
const int LOCK_POLL_INTERVAL_MS = 20;

// 小写十六进制字符表
const char HEX_DIGITS[] = "0123456789abcdef";

// 检查目录以 '/' 开头
bool IsValidDirectory(const char* directory)
{
    return directory != nullptr && directory[0] == '/';
}

// 检查目录和状态名都合法
bool IsValidDirectoryAndName(const char* directory, const char* name)
{
    return IsValidDirectory(directory) && IsValidStateName(name);
}

// 用 O_DIRECTORY | O_NOFOLLOW | O_CLOEXEC 打开目录，失败返回 -1
int OpenStateDirectory(const char* directory)
{
    return open(directory, O_RDONLY | O_DIRECTORY | O_NOFOLLOW | O_CLOEXEC);
}

// 用随机字节拼出临时文件名，末尾补 0
Base::Status MakeTempName(char (&tempName)[TEMP_NAME_BYTES])
{
    uint8_t randomBytes[TEMP_RANDOM_BYTES];
    const Base::Status randomStatus = Base::FillRandom(randomBytes, sizeof(randomBytes));
    if (!randomStatus.IsOk()) {
        return randomStatus;
    }
    memcpy(tempName, TEMP_NAME_PREFIX, 4);
    for (size_t index = 0; index < sizeof(randomBytes); ++index) {
        const uint8_t randomByte = randomBytes[index];
        tempName[4 + index * 2] = HEX_DIGITS[randomByte >> 4];
        tempName[5 + index * 2] = HEX_DIGITS[randomByte & 0x0f];
    }
    tempName[TEMP_NAME_BYTES - 1] = '\0';
    return Base::Status::Ok();
}

// 循环写入全部内容，处理 EINTR 和部分写入
bool WriteAll(int descriptor, const char* data, size_t length)
{
    size_t written = 0;
    while (written < length) {
        const ssize_t result = write(descriptor, data + written, length - written);
        if (result < 0) {
            if (errno == EINTR) {
                continue;
            }
            return false;
        }
        if (result == 0) {
            return false;
        }
        written += static_cast<size_t>(result);
    }
    return true;
}

// 在已经打开的目录里写入临时文件，返回临时文件名给调用者继续改名或链接；
// 失败时返回 UNAVAILABLE，并确保临时文件已经删除
Base::Status WriteTempFile(int directoryDescriptor, char (&tempName)[TEMP_NAME_BYTES], Base::TextView content)
{
    const Base::Status tempNameStatus = MakeTempName(tempName);
    if (!tempNameStatus.IsOk()) {
        return Base::Status::Fail(Base::StatusCode::UNAVAILABLE, CANNOT_WRITE_STATE_MESSAGE);
    }
    const int tempDescriptor = openat(directoryDescriptor, tempName, O_CREAT | O_EXCL | O_WRONLY | O_NOFOLLOW | O_CLOEXEC, 0600);
    if (tempDescriptor < 0) {
        return Base::Status::Fail(Base::StatusCode::UNAVAILABLE, CANNOT_WRITE_STATE_MESSAGE);
    }
    if (!WriteAll(tempDescriptor, content.data, content.length)) {
        close(tempDescriptor);
        unlinkat(directoryDescriptor, tempName, 0);
        return Base::Status::Fail(Base::StatusCode::UNAVAILABLE, CANNOT_WRITE_STATE_MESSAGE);
    }
    if (close(tempDescriptor) != 0) {
        unlinkat(directoryDescriptor, tempName, 0);
        return Base::Status::Fail(Base::StatusCode::UNAVAILABLE, CANNOT_WRITE_STATE_MESSAGE);
    }
    return Base::Status::Ok();
}

// 目录描述符的所有权包装：离开作用域时关闭
struct DirectoryHandle {
    // 已经打开的目录描述符，失败时为 -1
    int descriptor;
    // 打开失败时的 errno，成功时为 0
    int openError;

    // 接管一个已经打开的目录描述符：失败时传入 -1 和对应的 errno
    DirectoryHandle(int openedDescriptor, int errorNumber) : descriptor(openedDescriptor), openError(errorNumber) {}

    // 析构时关闭已经打开的目录
    ~DirectoryHandle()
    {
        if (descriptor >= 0) {
            close(descriptor);
        }
    }

    DirectoryHandle(const DirectoryHandle&) = delete;
    DirectoryHandle& operator=(const DirectoryHandle&) = delete;
};

// 打开目录并把 errno 一起交给句柄，调用方在失败时可以按 errno 区分错误
DirectoryHandle OpenDirectoryHandle(const char* directory)
{
    const int openedDescriptor = OpenStateDirectory(directory);
    if (openedDescriptor >= 0) {
        return DirectoryHandle(openedDescriptor, 0);
    }
    return DirectoryHandle(-1, errno);
}
}

const char* const STATE_DIRECTORY = DEFAULT_STATE_DIRECTORY;

bool IsValidStateName(const char* name)
{
    if (name == nullptr) {
        return false;
    }
    const size_t length = strlen(name);
    if (length < 1 || length > MAX_STATE_NAME_BYTES) {
        return false;
    }
    if (name[0] == '.') {
        return false;
    }
    for (size_t index = 0; index < length; ++index) {
        const char current = name[index];
        const bool isLower = current >= 'a' && current <= 'z';
        const bool isDigit = current >= '0' && current <= '9';
        if (!isLower && !isDigit && current != '-' && current != '.') {
            return false;
        }
    }
    return true;
}

Base::Status PrepareStateDirectory(const char* directory)
{
    if (!IsValidDirectory(directory)) {
        return Base::Status::Fail(Base::StatusCode::INVALID_ARGUMENT, INVALID_STATE_NAME_MESSAGE);
    }
    if (mkdir(directory, 0700) != 0 && errno != EEXIST) {
        return Base::Status::Fail(Base::StatusCode::UNAVAILABLE, CANNOT_CREATE_DIRECTORY_MESSAGE);
    }

    struct stat directoryStatus;
    if (lstat(directory, &directoryStatus) != 0) {
        return Base::Status::Fail(Base::StatusCode::UNAVAILABLE, CANNOT_CREATE_DIRECTORY_MESSAGE);
    }
    // 必须是目录、不是符号链接、属于当前用户且组和其他人不可写
    const bool isDirectory = S_ISDIR(directoryStatus.st_mode);
    const bool isOwned = directoryStatus.st_uid == geteuid();
    const bool isPrivate = (directoryStatus.st_mode & 0022) == 0;
    if (!isDirectory || !isOwned || !isPrivate) {
        return Base::Status::Fail(Base::StatusCode::PERMISSION_DENIED, UNSAFE_STATE_DIRECTORY_MESSAGE);
    }
    return Base::Status::Ok();
}

Base::Status WriteStateFile(const char* directory, const char* name, Base::TextView content)
{
    if (!IsValidDirectoryAndName(directory, name)) {
        return Base::Status::Fail(Base::StatusCode::INVALID_ARGUMENT, INVALID_STATE_NAME_MESSAGE);
    }
    if (content.length > MAX_STATE_BYTES) {
        return Base::Status::Fail(Base::StatusCode::TOO_LARGE, STATE_TOO_LARGE_MESSAGE);
    }
    const Base::Status directoryStatus = PrepareStateDirectory(directory);
    if (!directoryStatus.IsOk()) {
        return directoryStatus;
    }

    const DirectoryHandle directoryHandle = OpenDirectoryHandle(directory);
    if (directoryHandle.descriptor < 0) {
        return Base::Status::Fail(Base::StatusCode::UNAVAILABLE, CANNOT_WRITE_STATE_MESSAGE);
    }

    char tempName[TEMP_NAME_BYTES];
    const Base::Status writeStatus = WriteTempFile(directoryHandle.descriptor, tempName, content);
    if (!writeStatus.IsOk()) {
        return writeStatus;
    }
    if (renameat(directoryHandle.descriptor, tempName, directoryHandle.descriptor, name) != 0) {
        unlinkat(directoryHandle.descriptor, tempName, 0);
        return Base::Status::Fail(Base::StatusCode::UNAVAILABLE, CANNOT_WRITE_STATE_MESSAGE);
    }
    return Base::Status::Ok();
}

Base::Status CreateStateFile(const char* directory, const char* name, Base::TextView content)
{
    if (!IsValidDirectoryAndName(directory, name)) {
        return Base::Status::Fail(Base::StatusCode::INVALID_ARGUMENT, INVALID_STATE_NAME_MESSAGE);
    }
    if (content.length > MAX_STATE_BYTES) {
        return Base::Status::Fail(Base::StatusCode::TOO_LARGE, STATE_TOO_LARGE_MESSAGE);
    }
    const Base::Status directoryStatus = PrepareStateDirectory(directory);
    if (!directoryStatus.IsOk()) {
        return directoryStatus;
    }

    const DirectoryHandle directoryHandle = OpenDirectoryHandle(directory);
    if (directoryHandle.descriptor < 0) {
        return Base::Status::Fail(Base::StatusCode::UNAVAILABLE, CANNOT_WRITE_STATE_MESSAGE);
    }

    char tempName[TEMP_NAME_BYTES];
    const Base::Status writeStatus = WriteTempFile(directoryHandle.descriptor, tempName, content);
    if (!writeStatus.IsOk()) {
        return writeStatus;
    }
    // linkat 不跟随符号链接，EEXIST 说明目标名已经被占用
    if (linkat(directoryHandle.descriptor, tempName, directoryHandle.descriptor, name, 0) != 0) {
        const int errorNumber = errno;
        unlinkat(directoryHandle.descriptor, tempName, 0);
        if (errorNumber == EEXIST) {
            return Base::Status::Fail(Base::StatusCode::INVALID_ARGUMENT, STATE_ALREADY_EXISTS_MESSAGE);
        }
        return Base::Status::Fail(Base::StatusCode::UNAVAILABLE, CANNOT_WRITE_STATE_MESSAGE);
    }
    if (unlinkat(directoryHandle.descriptor, tempName, 0) != 0) {
        return Base::Status::Fail(Base::StatusCode::UNAVAILABLE, CANNOT_WRITE_STATE_MESSAGE);
    }
    return Base::Status::Ok();
}

Base::Status ReadStateFile(const char* directory, const char* name, Base::TextBuffer& content)
{
    if (!IsValidDirectoryAndName(directory, name)) {
        return Base::Status::Fail(Base::StatusCode::INVALID_ARGUMENT, INVALID_STATE_NAME_MESSAGE);
    }

    const DirectoryHandle directoryHandle = OpenDirectoryHandle(directory);
    if (directoryHandle.descriptor < 0) {
        if (directoryHandle.openError == ENOENT || directoryHandle.openError == ENOTDIR) {
            return Base::Status::Fail(Base::StatusCode::NOT_FOUND, STATE_NOT_FOUND_MESSAGE);
        }
        return Base::Status::Fail(Base::StatusCode::UNAVAILABLE, CANNOT_READ_STATE_MESSAGE);
    }

    // O_NONBLOCK 避免读到被替换成管道等特殊文件时卡住
    const int fileDescriptor = openat(directoryHandle.descriptor, name, O_RDONLY | O_NOFOLLOW | O_CLOEXEC | O_NONBLOCK);
    if (fileDescriptor < 0) {
        const int errorNumber = errno;
        if (errorNumber == ENOENT || errorNumber == ENOTDIR) {
            return Base::Status::Fail(Base::StatusCode::NOT_FOUND, STATE_NOT_FOUND_MESSAGE);
        }
        if (errorNumber == ELOOP) {
            return Base::Status::Fail(Base::StatusCode::PERMISSION_DENIED, STATE_NOT_OWNED_MESSAGE);
        }
        return Base::Status::Fail(Base::StatusCode::UNAVAILABLE, CANNOT_READ_STATE_MESSAGE);
    }

    struct stat fileStatus;
    if (fstat(fileDescriptor, &fileStatus) != 0) {
        close(fileDescriptor);
        return Base::Status::Fail(Base::StatusCode::UNAVAILABLE, CANNOT_READ_STATE_MESSAGE);
    }
    if (!S_ISREG(fileStatus.st_mode) || fileStatus.st_uid != geteuid()) {
        close(fileDescriptor);
        return Base::Status::Fail(Base::StatusCode::PERMISSION_DENIED, STATE_NOT_OWNED_MESSAGE);
    }
    if (fileStatus.st_size < 0 || static_cast<uint64_t>(fileStatus.st_size) > MAX_STATE_BYTES) {
        close(fileDescriptor);
        return Base::Status::Fail(Base::StatusCode::TOO_LARGE, STATE_TOO_LARGE_MESSAGE);
    }

    char chunk[MAX_STATE_BYTES];
    size_t receivedTotal = 0;
    for (;;) {
        const ssize_t received = read(fileDescriptor, chunk, sizeof(chunk));
        if (received < 0) {
            if (errno == EINTR) {
                continue;
            }
            close(fileDescriptor);
            return Base::Status::Fail(Base::StatusCode::UNAVAILABLE, CANNOT_READ_STATE_MESSAGE);
        }
        if (received == 0) {
            break;
        }
        const size_t receivedBytes = static_cast<size_t>(received);
        // 文件在读取期间变大时同样按超出上限处理，避免无限读取
        if (receivedBytes > MAX_STATE_BYTES - receivedTotal) {
            close(fileDescriptor);
            return Base::Status::Fail(Base::StatusCode::TOO_LARGE, STATE_TOO_LARGE_MESSAGE);
        }
        Base::TextView piece;
        piece.data = chunk;
        piece.length = receivedBytes;
        const Base::Status appendStatus = content.Append(piece);
        if (!appendStatus.IsOk()) {
            close(fileDescriptor);
            return appendStatus;
        }
        receivedTotal += receivedBytes;
    }
    close(fileDescriptor);
    return Base::Status::Ok();
}

bool RemoveStateFile(const char* directory, const char* name)
{
    if (!IsValidDirectoryAndName(directory, name)) {
        return false;
    }

    const DirectoryHandle directoryHandle = OpenDirectoryHandle(directory);
    if (directoryHandle.descriptor < 0) {
        return false;
    }
    return unlinkat(directoryHandle.descriptor, name, 0) == 0;
}

Base::Status ListStateFiles(Base::Arena& arena, const char* directory, const char* prefix, Base::Array<const char*>& names)
{
    if (!IsValidDirectory(directory) || prefix == nullptr) {
        return Base::Status::Fail(Base::StatusCode::INVALID_ARGUMENT, INVALID_STATE_NAME_MESSAGE);
    }

    int directoryDescriptor = OpenStateDirectory(directory);
    if (directoryDescriptor < 0) {
        if (errno == ENOENT || errno == ENOTDIR) {
            return Base::Status::Ok();
        }
        return Base::Status::Fail(Base::StatusCode::UNAVAILABLE, CANNOT_LIST_STATES_MESSAGE);
    }

    // fdopendir 接管目录描述符，之后只由 closedir 关闭
    DIR* directoryStream = fdopendir(directoryDescriptor);
    if (directoryStream == nullptr) {
        close(directoryDescriptor);
        return Base::Status::Fail(Base::StatusCode::UNAVAILABLE, CANNOT_LIST_STATES_MESSAGE);
    }

    Base::Status listStatus = Base::Status::Ok();
    const size_t prefixLength = strlen(prefix);
    const size_t tempPrefixLength = strlen(TEMP_NAME_PREFIX);
    for (;;) {
        errno = 0;
        const struct dirent* entry = readdir(directoryStream);
        if (entry == nullptr) {
            if (errno != 0) {
                listStatus = Base::Status::Fail(Base::StatusCode::UNAVAILABLE, CANNOT_LIST_STATES_MESSAGE);
            }
            break;
        }
        const char* entryName = entry->d_name;
        const size_t entryLength = strlen(entryName);
        if (!IsValidStateName(entryName)) {
            continue;
        }
        if (entryLength < prefixLength || memcmp(entryName, prefix, prefixLength) != 0) {
            continue;
        }
        if (strncmp(entryName, TEMP_NAME_PREFIX, tempPrefixLength) == 0) {
            continue;
        }
        if (names.Count() >= MAX_LISTED_NAMES) {
            break;
        }

        // 名字复制到 arena 里，保证在调用者的数组里一直有效
        char* nameCopy = static_cast<char*>(arena.Allocate(entryLength + 1, 1));
        if (nameCopy == nullptr) {
            listStatus = Base::Status::Fail(Base::StatusCode::UNAVAILABLE, OUT_OF_MEMORY_MESSAGE);
            break;
        }
        memcpy(nameCopy, entryName, entryLength + 1);
        const Base::Status pushStatus = names.Push(nameCopy);
        if (!pushStatus.IsOk()) {
            listStatus = pushStatus;
            break;
        }

        // 插入排序：把刚追加的名字移到升序位置
        size_t position = names.Count() - 1;
        while (position > 0) {
            const char* previous = names.At(position - 1);
            const char* current = names.At(position);
            if (strcmp(current, previous) >= 0) {
                break;
            }
            names.At(position) = previous;
            names.At(position - 1) = current;
            --position;
        }
    }
    closedir(directoryStream);
    return listStatus;
}

StateLock::StateLock()
{
    descriptor = -1;
}

StateLock::~StateLock()
{
    if (descriptor >= 0) {
        // 关闭描述符时内核会自动释放 flock
        close(descriptor);
        descriptor = -1;
    }
}

Base::Status StateLock::Acquire(const char* directory, const char* name, int64_t deadlineMs)
{
    if (descriptor >= 0) {
        return Base::Status::Fail(Base::StatusCode::INTERNAL, LOCK_ALREADY_HELD_MESSAGE);
    }
    if (!IsValidDirectoryAndName(directory, name)) {
        return Base::Status::Fail(Base::StatusCode::INVALID_ARGUMENT, INVALID_STATE_NAME_MESSAGE);
    }
    const Base::Status directoryStatus = PrepareStateDirectory(directory);
    if (!directoryStatus.IsOk()) {
        return directoryStatus;
    }

    char lockName[LOCK_NAME_BYTES];
    const int written = snprintf(lockName, sizeof(lockName), "lock-%s", name);
    if (written < 0 || static_cast<size_t>(written) >= sizeof(lockName)) {
        return Base::Status::Fail(Base::StatusCode::INVALID_ARGUMENT, INVALID_STATE_NAME_MESSAGE);
    }

    const DirectoryHandle directoryHandle = OpenDirectoryHandle(directory);
    if (directoryHandle.descriptor < 0) {
        return Base::Status::Fail(Base::StatusCode::UNAVAILABLE, CANNOT_OPEN_LOCK_MESSAGE);
    }
    const int lockDescriptor = openat(directoryHandle.descriptor, lockName, O_CREAT | O_RDWR | O_NOFOLLOW | O_CLOEXEC, 0600);
    if (lockDescriptor < 0) {
        return Base::Status::Fail(Base::StatusCode::UNAVAILABLE, CANNOT_OPEN_LOCK_MESSAGE);
    }

    for (;;) {
        if (flock(lockDescriptor, LOCK_EX | LOCK_NB) == 0) {
            descriptor = lockDescriptor;
            return Base::Status::Ok();
        }
        if (errno != EWOULDBLOCK) {
            close(lockDescriptor);
            return Base::Status::Fail(Base::StatusCode::UNAVAILABLE, CANNOT_OPEN_LOCK_MESSAGE);
        }
        if (MonotonicMs() >= deadlineMs) {
            close(lockDescriptor);
            return Base::Status::Fail(Base::StatusCode::TIMED_OUT, ANOTHER_OPERATION_MESSAGE);
        }
        const int pollResult = poll(nullptr, 0, LOCK_POLL_INTERVAL_MS);
        (void)pollResult;
    }
}

}
