// 文件读取实现：非阻塞打开普通文件，循环读取直到结束，不依赖 st_size。
// SPDX-License-Identifier: GPL-3.0-only

#include "System/FileReader.h"

#include "Base/TextView.h"

#include <errno.h>
#include <fcntl.h>
#include <stddef.h>
#include <sys/stat.h>
#include <unistd.h>

namespace System {

namespace {
// 失败的英文说明
const char* const NOT_REGULAR_FILE_MESSAGE = "not a regular file";
const char* const FILE_NOT_FOUND_MESSAGE = "file not found";
const char* const PERMISSION_DENIED_MESSAGE = "permission denied";
const char* const CANNOT_READ_FILE_MESSAGE = "cannot read file";

// 单次读取的字节数
const size_t CHUNK_BYTES = 4096;

// 把 errno 映射成打开文件失败的英文说明
Base::Status OpenFailureStatus(int errorNumber)
{
    if (errorNumber == ENOENT || errorNumber == ENOTDIR) {
        return Base::Status::Fail(Base::StatusCode::NOT_FOUND, FILE_NOT_FOUND_MESSAGE);
    }
    if (errorNumber == EACCES || errorNumber == EPERM) {
        return Base::Status::Fail(Base::StatusCode::PERMISSION_DENIED, PERMISSION_DENIED_MESSAGE);
    }
    return Base::Status::Fail(Base::StatusCode::UNAVAILABLE, CANNOT_READ_FILE_MESSAGE);
}
}

Base::Status ReadFile(const char* path, Base::TextBuffer& content)
{
    if (path == nullptr) {
        return Base::Status::Fail(Base::StatusCode::INVALID_ARGUMENT, FILE_NOT_FOUND_MESSAGE);
    }
    const int fileDescriptor = open(path, O_RDONLY | O_CLOEXEC | O_NONBLOCK);
    if (fileDescriptor < 0) {
        return OpenFailureStatus(errno);
    }

    struct stat fileStatus;
    if (fstat(fileDescriptor, &fileStatus) != 0) {
        const int errorNumber = errno;
        close(fileDescriptor);
        return OpenFailureStatus(errorNumber);
    }
    if (!S_ISREG(fileStatus.st_mode)) {
        close(fileDescriptor);
        return Base::Status::Fail(Base::StatusCode::INVALID_ARGUMENT, NOT_REGULAR_FILE_MESSAGE);
    }

    char chunk[CHUNK_BYTES];
    for (;;) {
        const ssize_t received = read(fileDescriptor, chunk, sizeof(chunk));
        if (received < 0) {
            if (errno == EINTR) {
                continue;
            }
            close(fileDescriptor);
            return Base::Status::Fail(Base::StatusCode::UNAVAILABLE, CANNOT_READ_FILE_MESSAGE);
        }
        if (received == 0) {
            break;
        }
        Base::TextView piece;
        piece.data = chunk;
        piece.length = static_cast<size_t>(received);
        const Base::Status appendStatus = content.Append(piece);
        if (!appendStatus.IsOk()) {
            close(fileDescriptor);
            return appendStatus;
        }
    }

    close(fileDescriptor);
    return Base::Status::Ok();
}

}
