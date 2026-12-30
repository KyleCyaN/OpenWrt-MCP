// 随机填充实现：循环调用 getrandom，遇中断重试，每次最多取 256 字节。
// SPDX-License-Identifier: GPL-3.0-only

#include "Base/Random.h"

#include <errno.h>
#include <sys/random.h>

namespace Base {

namespace {
// 单次 getrandom 请求的最大字节数
const size_t MAX_REQUEST_BYTES = 256;
}

Status FillRandom(uint8_t* output, size_t length)
{
    if (length == 0) {
        return Status::Ok();
    }
    size_t filled = 0;
    while (filled < length) {
        size_t remaining = length - filled;
        size_t requestBytes = remaining < MAX_REQUEST_BYTES ? remaining : MAX_REQUEST_BYTES;
        ssize_t received = getrandom(output + filled, requestBytes, 0);
        if (received < 0) {
            if (errno == EINTR) {
                continue;
            }
            return Status::Fail(StatusCode::UNAVAILABLE, "random source unavailable");
        }
        if (received == 0) {
            return Status::Fail(StatusCode::UNAVAILABLE, "random source unavailable");
        }
        filled += static_cast<size_t>(received);
    }
    return Status::Ok();
}

}
