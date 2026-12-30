// 备份归档解析与路径过滤实现。
// SPDX-License-Identifier: GPL-3.0-only
#include "Platform/BackupArchive.h"

#include "Policy/ToolGuard.h"

#include <stddef.h>
#include <stdint.h>
#include <string.h>

using Base::Arena;
using Base::Array;
using Base::Status;
using Base::StatusCode;
using Base::TextView;

namespace Platform {

namespace {

// 单个路径最大字节数与最大文件数
const size_t MAX_ENTRY_PATH_BYTES = 512;
const size_t MAX_ENTRY_COUNT = 4000;

// 复制文本到 arena
TextView CopyTextToArena(Arena& arena, TextView text)
{
    if (text.length == 0) {
        return TextView{"", 0};
    }
    char* copy = static_cast<char*>(arena.Allocate(text.length, 1));
    if (copy == nullptr) {
        return TextView{nullptr, 0};
    }
    memcpy(copy, text.data, text.length);
    return TextView{copy, text.length};
}

// 检查路径是否安全：无绝对路径、空段、"."、".."、控制字符，长度不超过 512
bool IsSafeArchivePath(TextView path)
{
    if (path.length == 0 || path.length > MAX_ENTRY_PATH_BYTES) {
        return false;
    }
    if (path.data[0] == '/') {
        return false;
    }

    size_t segmentStart = 0;
    for (size_t index = 0; index <= path.length; ++index) {
        const bool isEnd = (index == path.length);
        const char ch = isEnd ? '/' : path.data[index];
        if (!isEnd) {
            const unsigned char byte = static_cast<unsigned char>(ch);
            if (byte < 0x20 || byte == 0x7f) {
                return false;
            }
        }
        if (ch == '/') {
            const size_t segmentLength = index - segmentStart;
            if (segmentLength == 0) {
                return false;
            }
            const TextView segment = path.Slice(segmentStart, segmentLength);
            if (segment.Equals(TextView::FromCString(".")) ||
                segment.Equals(TextView::FromCString(".."))) {
                return false;
            }
            segmentStart = index + 1;
        }
    }
    return true;
}

}

bool IsRestorablePath(Arena& arena, TextView path, const char*& reason)
{
    if (path.length == 0 || path.length > MAX_ENTRY_PATH_BYTES) {
        reason = "outside /etc";
        return false;
    }

    char* fullPath = static_cast<char*>(arena.Allocate(path.length + 2, 1));
    if (fullPath == nullptr) {
        reason = "protected";
        return false;
    }
    fullPath[0] = '/';
    memcpy(fullPath + 1, path.data, path.length);
    fullPath[path.length + 1] = '\0';

    if (Policy::IsImmutablePath(TextView{fullPath, path.length + 1}) ||
        path.StartsWith(TextView::FromCString("etc/opkg/")) ||
        path.StartsWith(TextView::FromCString("etc/apk/"))) {
        reason = "protected";
        return false;
    }

    if (!path.StartsWith(TextView::FromCString("etc/"))) {
        reason = "outside /etc";
        return false;
    }

    if (path.Equals(TextView::FromCString("etc/rc.local")) ||
        path.StartsWith(TextView::FromCString("etc/crontabs/")) ||
        path.StartsWith(TextView::FromCString("etc/init.d/")) ||
        path.StartsWith(TextView::FromCString("etc/rc.button/")) ||
        path.StartsWith(TextView::FromCString("etc/hotplug.d/")) ||
        path.StartsWith(TextView::FromCString("etc/uci-defaults/")) ||
        path.Equals(TextView::FromCString("etc/profile")) ||
        path.StartsWith(TextView::FromCString("etc/profile.d/")) ||
        path.Equals(TextView::FromCString("etc/inittab")) ||
        path.Equals(TextView::FromCString("etc/preinit")) ||
        path.Equals(TextView::FromCString("etc/firewall.user")) ||
        path.Equals(TextView::FromCString("etc/udhcpc.user")) ||
        path.Equals(TextView::FromCString("etc/ld.so.preload")) ||
        path.Equals(TextView::FromCString("etc/sudoers")) ||
        path.StartsWith(TextView::FromCString("etc/sudoers.d/")) ||
        path.StartsWith(TextView::FromCString("etc/rc.d/")) ||
        path.StartsWith(TextView::FromCString("etc/ppp/"))) {
        reason = "runs commands";
        return false;
    }

    if (path.Equals(TextView::FromCString("etc/board.json")) ||
        path.Equals(TextView::FromCString("etc/openwrt_release")) ||
        path.Equals(TextView::FromCString("etc/openwrt_version")) ||
        path.Equals(TextView::FromCString("etc/os-release"))) {
        reason = "device identity";
        return false;
    }

    reason = nullptr;
    return true;
}

Status ParseBackupList(Arena& arena, TextView listing, Array<BackupEntry>& entries)
{
    size_t lineStart = 0;
    while (lineStart < listing.length) {
        size_t lineEnd = lineStart;
        while (lineEnd < listing.length && listing.data[lineEnd] != '\n') {
            ++lineEnd;
        }
        TextView line = listing.Slice(lineStart, lineEnd - lineStart);
        lineStart = lineEnd + 1;

        if (line.length == 0) {
            continue;
        }
        if (line.StartsWith(TextView::FromCString("./"))) {
            line = line.Slice(2, line.length - 2);
            if (line.length == 0) {
                continue;
            }
        }
        if (line.data[line.length - 1] == '/') {
            continue;
        }
        if (!IsSafeArchivePath(line)) {
            return Status::Fail(StatusCode::INVALID_ARGUMENT, "the backup contains an unsafe path");
        }
        if (entries.Count() >= MAX_ENTRY_COUNT) {
            return Status::Fail(StatusCode::INVALID_ARGUMENT, "the backup contains an unsafe path");
        }

        const TextView copiedPath = CopyTextToArena(arena, line);
        if (copiedPath.data == nullptr) {
            return Status::Fail(StatusCode::UNAVAILABLE, "out of request memory");
        }

        BackupEntry entry{};
        entry.path = copiedPath;
        entry.isAllowed = IsRestorablePath(arena, copiedPath, entry.reason);
        const Status pushStatus = entries.Push(entry);
        if (!pushStatus.IsOk()) {
            return pushStatus;
        }
    }

    return Status::Ok();
}

}
