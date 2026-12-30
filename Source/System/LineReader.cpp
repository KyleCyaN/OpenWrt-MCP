// 逐行读取实现：非阻塞打开普通文件，固定大小的缓冲逐块读入并按行切分。
// SPDX-License-Identifier: GPL-3.0-only

#include "System/LineReader.h"

#include <errno.h>
#include <fcntl.h>
#include <stddef.h>
#include <sys/stat.h>
#include <unistd.h>

namespace System {

namespace {
// 失败的英文说明，与 ReadFile 相同
const char* const NOT_REGULAR_FILE_MESSAGE = "not a regular file";
const char* const FILE_NOT_FOUND_MESSAGE = "file not found";
const char* const PERMISSION_DENIED_MESSAGE = "permission denied";
const char* const CANNOT_READ_FILE_MESSAGE = "cannot read file";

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

LineReader::LineReader()
{
    fileDescriptor = -1;
    inputStart = 0;
    inputEnd = 0;
    cut = false;
    finished = false;
}

LineReader::~LineReader()
{
    if (fileDescriptor >= 0) {
        close(fileDescriptor);
        fileDescriptor = -1;
    }
}

Base::Status LineReader::Open(const char* path)
{
    // 已经打开过时先关闭旧的，新文件打开失败后不再指向旧文件
    if (fileDescriptor >= 0) {
        close(fileDescriptor);
        fileDescriptor = -1;
    }
    // 关闭旧文件后旧状态不再有效，先复位
    inputStart = 0;
    inputEnd = 0;
    cut = false;
    finished = false;

    if (path == nullptr) {
        return Base::Status::Fail(Base::StatusCode::INVALID_ARGUMENT, FILE_NOT_FOUND_MESSAGE);
    }
    const int openedDescriptor = open(path, O_RDONLY | O_CLOEXEC | O_NONBLOCK);
    if (openedDescriptor < 0) {
        return OpenFailureStatus(errno);
    }

    struct stat fileStatus;
    if (fstat(openedDescriptor, &fileStatus) != 0) {
        const int errorNumber = errno;
        close(openedDescriptor);
        return OpenFailureStatus(errorNumber);
    }
    if (!S_ISREG(fileStatus.st_mode)) {
        close(openedDescriptor);
        return Base::Status::Fail(Base::StatusCode::INVALID_ARGUMENT, NOT_REGULAR_FILE_MESSAGE);
    }

    fileDescriptor = openedDescriptor;
    return Base::Status::Ok();
}

bool LineReader::Next(Base::TextView& line)
{
    if (fileDescriptor < 0 || finished) {
        return false;
    }
    cut = false;

    size_t lineLength = 0;
    // 是否已经收到这一行的字节；整行只有换行符时 lineLength 为 0 也算
    bool hasBytes = false;
    // 行长超过上限后继续消费到换行符，用于丢弃剩余部分
    bool cutLine = false;

    for (;;) {
        if (inputStart >= inputEnd) {
            const ssize_t received = read(fileDescriptor, input, sizeof(input));
            if (received < 0) {
                if (errno == EINTR) {
                    continue;
                }
                // 读取出错时结束读取
                finished = true;
                if (!hasBytes && !cutLine) {
                    return false;
                }
                break;
            }
            if (received == 0) {
                // 到达文件结尾；最后一行没有换行符时也要返回
                finished = true;
                if (!hasBytes && !cutLine) {
                    return false;
                }
                break;
            }
            inputStart = 0;
            inputEnd = static_cast<size_t>(received);
        }

        const char current = input[inputStart];
        ++inputStart;
        if (current == '\n') {
            break;
        }
        if (cutLine) {
            // 已经记录截短，多出的字节丢弃
            continue;
        }
        hasBytes = true;
        if (lineLength < MAX_LINE_BYTES) {
            lineText[lineLength] = current;
            ++lineLength;
        } else {
            // 长度达到上限后多出的字节丢弃，整行标记为截短
            cutLine = true;
            cut = true;
        }
    }

    line.data = lineText;
    line.length = lineLength;
    return true;
}

bool LineReader::WasCut() const
{
    return cut;
}

}
