// 逐行读取：按行读出普通文件，内存固定，不受文件大小影响。
// SPDX-License-Identifier: GPL-3.0-only
#pragma once

#include "Base/Status.h"
#include "Base/TextView.h"

#include <stddef.h>

namespace System {

// 逐行读取普通文件，内存固定，不受文件大小影响
class LineReader {
public:
    // 一行最多保留的字节数，超出的部分丢弃
    static const size_t MAX_LINE_BYTES = 8192;
    LineReader();
    ~LineReader();
    LineReader(const LineReader&) = delete;
    LineReader& operator=(const LineReader&) = delete;
    // 打开文件；已经打开过时先关闭旧的。错误码和说明与 System::ReadFile 相同
    [[nodiscard]] Base::Status Open(const char* path);
    // 取下一行，不含换行符；line 只在下一次 Next 之前有效；到结尾或出错时返回 false
    bool Next(Base::TextView& line);
    // 最近一次 Next 返回的行是否被截短
    bool WasCut() const;
private:
    int fileDescriptor;
    char input[4096];
    size_t inputStart;
    size_t inputEnd;
    char lineText[MAX_LINE_BYTES];
    bool cut;
    bool finished;
};

}
