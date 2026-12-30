// 安全写入：用临时文件加改名原子替换文件，复制到新文件，计算文件摘要与可用空间。
// SPDX-License-Identifier: GPL-3.0-only
#pragma once

#include "Base/Sha256.h"
#include "Base/Status.h"
#include "Base/TextView.h"

#include <stdint.h>
#include <sys/types.h>

namespace System {

// 新文件的权限和属主
struct FileAttributes {
    // 权限位，按 07777 掩码生效
    mode_t mode;
    // 新文件的所有者
    uid_t userId;
    // 新文件的所属组
    gid_t groupId;
};

// 用新内容原子地替换文件：在同一目录建立临时文件，写完、同步后改名。不跟随符号链接：path 本身是符号链接时返回 INVALID_ARGUMENT
[[nodiscard]] Base::Status ReplaceFile(const char* path, Base::TextView content, const FileAttributes& attributes);

// 把 sourceDescriptor 从头开始的内容复制到新文件 path；path 已存在、内容超过 maximumBytes 时返回错误并删除未写完的文件
[[nodiscard]] Base::Status CopyToNewFile(int sourceDescriptor, const char* path, const FileAttributes& attributes, uint64_t maximumBytes, uint64_t& copiedBytes);

// 从头计算文件的 SHA-256 和长度，不改变文件位置
[[nodiscard]] Base::Status HashDescriptor(int descriptor, uint8_t (&digest)[Base::SHA256_BYTES], uint64_t& totalBytes);

// 可用空间字节数（非 root 用户可用的块）；path 是已存在的文件或目录
[[nodiscard]] Base::Status ReadFreeSpace(const char* path, uint64_t& freeBytes);

}
