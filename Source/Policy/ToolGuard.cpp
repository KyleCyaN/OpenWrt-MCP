// 授权范围实现：授权项匹配、授权目录判断，以及任何工具都不能改动的位置。
// SPDX-License-Identifier: GPL-3.0-only

#include "Policy/ToolGuard.h"

#include "Policy/PathGuard.h"

#include <stddef.h>
#include <string.h>

namespace Policy {

namespace {
// 规范路径的长度范围
const size_t MIN_PATH_LENGTH = 2;
const size_t MAX_PATH_LENGTH = 4095;

// 相对段名
const char CURRENT_DIRECTORY_SEGMENT[] = ".";
const char PARENT_DIRECTORY_SEGMENT[] = "..";

// 任何工具都不能改动的位置：这些位置本身以及它们下面的一切
const char* const IMMUTABLE_DIRECTORIES[] = {
    "/usr/sbin/openwrt-mcp",
    "/etc/config/openwrt-mcp",
    "/etc/init.d/openwrt-mcp",
    "/etc/openwrt-mcp",
    "/var/run/openwrt-mcp",
    "/tmp/run/openwrt-mcp",
    "/run/openwrt-mcp",
    "/etc/passwd",
    "/etc/shadow",
    "/etc/group",
    "/etc/dropbear",
    "/root/.ssh",
    "/etc/ssh",
    "/etc/config/rpcd",
    "/usr/share/rpcd",
    "/lib/upgrade/keep.d",
    "/etc/sysupgrade.conf",
    "/proc",
    "/sys",
    "/dev",
};
const size_t IMMUTABLE_DIRECTORY_COUNT = sizeof(IMMUTABLE_DIRECTORIES) / sizeof(IMMUTABLE_DIRECTORIES[0]);

// 任何一段是这个名字的路径都不能改动
const char* const SSH_SEGMENT = ".ssh";

// 启动脚本链接目录，名字里带本程序名字的也不能改动
const char* const INIT_LINK_DIRECTORY = "/etc/rc.d/";
const char* const PROGRAM_NAME_TEXT = "openwrt-mcp";

// 判断文本是否以给定的常量文本开头
bool TextStartsWith(Base::TextView text, const char* prefix)
{
    size_t prefixLength = strlen(prefix);
    if (text.length < prefixLength) {
        return false;
    }
    return memcmp(text.data, prefix, prefixLength) == 0;
}

// 判断文本是否含有给定的常量文本
bool TextContains(Base::TextView text, const char* needle)
{
    size_t needleLength = strlen(needle);
    if (needleLength == 0) {
        return true;
    }
    if (text.length < needleLength) {
        return false;
    }
    for (size_t index = 0; index + needleLength <= text.length; ++index) {
        if (memcmp(text.data + index, needle, needleLength) == 0) {
            return true;
        }
    }
    return false;
}

// 路径是否等于某个常量目录或在它下面
bool IsAtOrUnder(Base::TextView path, const char* directory)
{
    size_t directoryLength = strlen(directory);
    if (path.length < directoryLength || memcmp(path.data, directory, directoryLength) != 0) {
        return false;
    }
    if (path.length == directoryLength) {
        return true;
    }
    return path.data[directoryLength] == '/';
}

// 路径是否有一段正好是给定的段名
bool HasSegment(Base::TextView path, const char* segment)
{
    size_t segmentLength = strlen(segment);
    size_t index = 0;
    size_t start = 0;
    while (index <= path.length) {
        if (index == path.length || path.data[index] == '/') {
            if (index > start && path.Slice(start, index - start).Equals(Base::TextView{segment, segmentLength})) {
                return true;
            }
            start = index + 1;
        }
        ++index;
    }
    return false;
}

// 控制字符：低于空格的字节或 0x7F
bool IsControlByte(char value)
{
    unsigned char byte = static_cast<unsigned char>(value);
    return byte < 0x20 || byte == 0x7f;
}
}

bool HasGrant(const Base::Array<Base::TextView>* grants, Base::TextView value)
{
    if (grants == nullptr) {
        return false;
    }
    size_t grantCount = grants->Count();
    for (size_t index = 0; index < grantCount; ++index) {
        if (grants->At(index).Equals(value)) {
            return true;
        }
    }
    return false;
}

bool IsNormalizedPath(Base::TextView path)
{
    if (path.data == nullptr || path.length < MIN_PATH_LENGTH || path.length > MAX_PATH_LENGTH) {
        return false;
    }
    if (path.data[0] != '/' || path.data[path.length - 1] == '/') {
        return false;
    }
    Base::TextView currentSegment = Base::TextView::FromCString(CURRENT_DIRECTORY_SEGMENT);
    Base::TextView parentSegment = Base::TextView::FromCString(PARENT_DIRECTORY_SEGMENT);
    // 第一段从位置 1 开始，逐段检查空段和相对段
    size_t segmentStart = 1;
    size_t index = 1;
    while (index <= path.length) {
        if (index == path.length || path.data[index] == '/') {
            Base::TextView segment = path.Slice(segmentStart, index - segmentStart);
            if (segment.length == 0 || segment.Equals(currentSegment) || segment.Equals(parentSegment)) {
                return false;
            }
            segmentStart = index + 1;
        }
        ++index;
    }
    for (index = 0; index < path.length; ++index) {
        if (IsControlByte(path.data[index])) {
            return false;
        }
    }
    return true;
}

bool IsUnderGrantedPath(const Base::Array<Base::TextView>* paths, Base::TextView realPath)
{
    if (paths == nullptr || !IsNormalizedPath(realPath)) {
        return false;
    }
    size_t pathCount = paths->Count();
    for (size_t index = 0; index < pathCount; ++index) {
        Base::TextView granted = paths->At(index);
        // 授权目录本身必须是规范的绝对路径，"/" 和不规范的写法一律忽略
        if (!IsNormalizedPath(granted)) {
            continue;
        }
        // 目录本身不算，紧跟目录后面的 '/' 后面还必须还有内容
        if (realPath.length <= granted.length + 1) {
            continue;
        }
        if (memcmp(realPath.data, granted.data, granted.length) != 0) {
            continue;
        }
        if (realPath.data[granted.length] == '/') {
            return true;
        }
    }
    return false;
}

bool IsImmutablePath(Base::TextView realPath)
{
    if (IsProtectedPath(realPath)) {
        return true;
    }
    if (realPath.data == nullptr || realPath.length == 0 || realPath.data[0] != '/') {
        return false;
    }
    for (size_t index = 0; index < IMMUTABLE_DIRECTORY_COUNT; ++index) {
        if (IsAtOrUnder(realPath, IMMUTABLE_DIRECTORIES[index])) {
            return true;
        }
    }
    if (HasSegment(realPath, SSH_SEGMENT)) {
        return true;
    }
    if (TextStartsWith(realPath, INIT_LINK_DIRECTORY) && TextContains(realPath, PROGRAM_NAME_TEXT)) {
        return true;
    }
    return false;
}

}
