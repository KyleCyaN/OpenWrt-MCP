// 系统报告实现：解析 board 与 info 的 JSON，按固定顺序写出字段。
// SPDX-License-Identifier: GPL-3.0-only

#include "System/SystemReport.h"

#include "Base/TextView.h"
#include "Json/JsonValue.h"
#include "Json/JsonWriter.h"

#include <stddef.h>
#include <unistd.h>

namespace System {

namespace {
// 空值：没有取到文本时使用
Base::TextView MissingValue()
{
    Base::TextView view;
    view.data = nullptr;
    view.length = 0;
    return view;
}

// 判断是否为空值
bool IsMissingValue(Base::TextView view)
{
    return view.data == nullptr;
}

// 解析输入文本；失败时返回 false，调用方当作没有这份数据
bool ParseObject(Base::TextView text, Json::JsonDocument& document, Json::JsonValue& root)
{
    if (text.data == nullptr || text.length == 0) {
        return false;
    }
    if (!document.Parse(text).IsOk()) {
        return false;
    }
    root = document.Root();
    if (root.Type() != Json::JsonType::OBJECT) {
        return false;
    }
    return true;
}

// 从对象里取文本成员；不是对象、成员不存在或不是文本时返回 false
bool FindTextMember(const Json::JsonValue& object, const char* name, Base::TextView& value)
{
    Json::JsonValue member;
    if (!object.FindMember(name, member)) {
        return false;
    }
    return member.GetText(value);
}

// 从对象里取整数成员；不是对象、成员不存在或不是整数时返回 false
bool FindInt64Member(const Json::JsonValue& object, const char* name, int64_t& value)
{
    Json::JsonValue member;
    if (!object.FindMember(name, member)) {
        return false;
    }
    return member.GetInt64(value);
}

// 从对象里取子对象成员；成员不存在或不是对象时返回 false
bool FindObjectMember(const Json::JsonValue& object, const char* name, Json::JsonValue& value)
{
    if (!object.FindMember(name, value)) {
        return false;
    }
    return value.Type() == Json::JsonType::OBJECT;
}

// 找到一行的结尾，返回行的开头到结尾之间的长度
size_t FindLineLength(Base::TextView text, size_t start)
{
    size_t end = start;
    while (end < text.length && text.data[end] != '\n') {
        ++end;
    }
    return end - start;
}

// 本机字节序的名称，由编译器的 __BYTE_ORDER__ 决定
const char* ByteOrderName()
{
#if defined(__BYTE_ORDER__) && defined(__ORDER_LITTLE_ENDIAN__) && defined(__ORDER_BIG_ENDIAN__)
#if __BYTE_ORDER__ == __ORDER_LITTLE_ENDIAN__
    return "little";
#elif __BYTE_ORDER__ == __ORDER_BIG_ENDIAN__
    return "big";
#else
    return "little";
#endif
#else
    return "little";
#endif
}

// 去掉值两端的一对引号：值以同一个引号开头和结尾时去掉两端，否则原样返回
Base::TextView UnquoteValue(Base::TextView value)
{
    if (value.length < 2) {
        return value;
    }
    const char first = value.data[0];
    if (first != '\'' && first != '"') {
        return value;
    }
    if (value.data[value.length - 1] != first) {
        return value;
    }
    Base::TextView unquoted;
    unquoted.data = value.data + 1;
    unquoted.length = value.length - 2;
    return unquoted;
}
}

Base::TextView FindReleaseValue(Base::TextView openwrtRelease, const char* name)
{
    const Base::TextView missing = MissingValue();
    if (openwrtRelease.data == nullptr || openwrtRelease.length == 0 || name == nullptr) {
        return missing;
    }
    const Base::TextView nameView = Base::TextView::FromCString(name);
    if (nameView.length == 0) {
        return missing;
    }

    size_t position = 0;
    while (position < openwrtRelease.length) {
        const size_t lineLength = FindLineLength(openwrtRelease, position);
        Base::TextView line = openwrtRelease.Slice(position, lineLength);
        position += lineLength < openwrtRelease.length - position ? lineLength + 1 : lineLength;
        line = line.Trim();
        // 空行与注释行跳过
        if (line.length == 0 || line.data[0] == '#') {
            continue;
        }
        // 名字必须整段匹配，后面紧跟等号
        if (line.length < nameView.length || !line.Slice(0, nameView.length).Equals(nameView)) {
            continue;
        }
        if (line.length <= nameView.length || line.data[nameView.length] != '=') {
            continue;
        }
        const Base::TextView value = line.Slice(nameView.length + 1, line.length - nameView.length - 1).Trim();
        return UnquoteValue(value);
    }
    return missing;
}

const char* DetectPackageManager()
{
    if (access("/usr/bin/apk", X_OK) == 0 || access("/sbin/apk", X_OK) == 0) {
        return "apk";
    }
    if (access("/bin/opkg", X_OK) == 0 || access("/usr/bin/opkg", X_OK) == 0) {
        return "opkg";
    }
    return "none";
}

Base::Status WriteSystemReport(const SystemReportInputs& inputs, Json::JsonWriter& writer)
{
    Json::JsonDocument boardDocument;
    Json::JsonDocument infoDocument;
    Json::JsonValue board;
    Json::JsonValue info;
    const bool hasBoard = ParseObject(inputs.boardJson, boardDocument, board);
    const bool hasInfo = ParseObject(inputs.infoJson, infoDocument, info);
    if (!hasBoard) {
        board = Json::JsonValue();
    }
    if (!hasInfo) {
        info = Json::JsonValue();
    }

    // board 里的 release 子对象，取不到时为空值
    bool hasRelease = false;
    Json::JsonValue release;
    if (hasBoard) {
        hasRelease = FindObjectMember(board, "release", release);
    }
    if (!hasRelease) {
        release = Json::JsonValue();
    }

    // info 里的 memory 子对象，取不到时为空值
    bool hasMemory = false;
    Json::JsonValue memory;
    if (hasInfo) {
        hasMemory = FindObjectMember(info, "memory", memory);
    }
    if (!hasMemory) {
        memory = Json::JsonValue();
    }

    // 逐个取字段，取不到的字段省略；release 与 target 没有时退回 openwrt_release 文件
    Base::TextView hostname = MissingValue();
    if (hasBoard) {
        FindTextMember(board, "hostname", hostname);
    }
    Base::TextView model = MissingValue();
    if (hasBoard) {
        FindTextMember(board, "model", model);
    }
    Base::TextView boardName = MissingValue();
    if (hasBoard) {
        FindTextMember(board, "board_name", boardName);
    }
    Base::TextView releaseVersion = MissingValue();
    if (hasRelease) {
        FindTextMember(release, "version", releaseVersion);
    }
    if (IsMissingValue(releaseVersion)) {
        releaseVersion = FindReleaseValue(inputs.openwrtRelease, "DISTRIB_RELEASE");
    }
    Base::TextView releaseTarget = MissingValue();
    if (hasRelease) {
        FindTextMember(release, "target", releaseTarget);
    }
    if (IsMissingValue(releaseTarget)) {
        releaseTarget = FindReleaseValue(inputs.openwrtRelease, "DISTRIB_TARGET");
    }
    const Base::TextView packageArch = FindReleaseValue(inputs.openwrtRelease, "DISTRIB_ARCH");
    Base::TextView kernel = MissingValue();
    if (hasBoard) {
        FindTextMember(board, "kernel", kernel);
    }
    int64_t uptimeSeconds = 0;
    bool hasUptime = false;
    if (hasInfo) {
        hasUptime = FindInt64Member(info, "uptime", uptimeSeconds);
    }
    int64_t memoryTotalBytes = 0;
    bool hasMemoryTotal = false;
    if (hasMemory) {
        hasMemoryTotal = FindInt64Member(memory, "total", memoryTotalBytes);
    }
    int64_t memoryAvailableBytes = 0;
    bool hasMemoryAvailable = false;
    if (hasMemory) {
        hasMemoryAvailable = FindInt64Member(memory, "available", memoryAvailableBytes);
    }

    writer.BeginObject();
    if (!IsMissingValue(hostname)) {
        writer.Key("hostname");
        writer.Text(hostname);
    }
    if (!IsMissingValue(model)) {
        writer.Key("model");
        writer.Text(model);
    }
    if (!IsMissingValue(boardName)) {
        writer.Key("boardName");
        writer.Text(boardName);
    }
    if (!IsMissingValue(releaseVersion)) {
        writer.Key("release");
        writer.Text(releaseVersion);
    }
    if (!IsMissingValue(releaseTarget)) {
        writer.Key("target");
        writer.Text(releaseTarget);
    }
    if (!IsMissingValue(packageArch)) {
        writer.Key("packageArch");
        writer.Text(packageArch);
    }
    if (!IsMissingValue(kernel)) {
        writer.Key("kernel");
        writer.Text(kernel);
    }
    writer.Key("byteOrder");
    writer.Text(Base::TextView::FromCString(ByteOrderName()));
    writer.Key("pointerBits");
    writer.Int64(static_cast<int64_t>(sizeof(void*)) * 8);
    if (hasUptime) {
        writer.Key("uptimeSeconds");
        writer.Int64(uptimeSeconds);
    }
    if (hasMemoryTotal) {
        writer.Key("memoryTotalBytes");
        writer.Int64(memoryTotalBytes);
    }
    if (hasMemoryAvailable) {
        writer.Key("memoryAvailableBytes");
        writer.Int64(memoryAvailableBytes);
    }
    writer.Key("packageManager");
    writer.Text(inputs.packageManager != nullptr
        ? Base::TextView::FromCString(inputs.packageManager)
        : Base::TextView::FromCString("none"));
    writer.EndObject();
    return writer.Finish();
}

}
