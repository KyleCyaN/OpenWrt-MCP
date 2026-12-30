// 磁盘报告解析实现。
// SPDX-License-Identifier: GPL-3.0-only

#include "Platform/DiskReport.h"

#include "Json/JsonValue.h"
#include "Tools/ToolSupport.h"

namespace Platform {

namespace {
// 解析数量上限
const size_t MAX_MEMBERS = 32;
const size_t MAX_ARRAYS = 64;
const size_t MAX_MOUNTS = 256;
const size_t MAX_DISK_NAME_BYTES = 32;

// ATA SMART 属性编号
const int64_t REALLOCATED_ATTRIBUTE = 5;
const int64_t PENDING_ATTRIBUTE = 197;
const int64_t UNCORRECTABLE_ATTRIBUTE = 198;

// 错误说明
const char* const NOT_SMART_JSON_MESSAGE = "smartctl output is not a JSON object";
const char* const OUT_OF_MEMORY_MESSAGE = "out of request memory";

// 网络或用户态文件系统
const char* const NETWORK_FILE_SYSTEMS[] = {
    "nfs", "nfs4", "cifs", "smb3", "smbfs", "9p", "ceph", "glusterfs", "afs", "ncpfs", "davfs", "autofs",
    "virtiofs", "fuse", "fuseblk",
};

// 不算实体磁盘的设备名前缀
const char* const VIRTUAL_DISK_PREFIXES[] = {
    "loop", "ram", "zram", "mtdblock", "ubiblock", "md", "nbd", "fd", "dm-",
};

// 常量文本视图
Base::TextView Text(const char* value)
{
    return Base::TextView::FromCString(value);
}

// 取下一行（不含换行符），没有内容时返回 false
bool NextLine(Base::TextView& rest, Base::TextView& line)
{
    if (rest.length == 0) {
        return false;
    }
    size_t end = 0;
    if (rest.Find(Text("\n"), end)) {
        line = rest.Slice(0, end);
        rest = rest.Slice(end + 1, rest.length);
    } else {
        line = rest;
        rest = rest.Slice(rest.length, 0);
    }
    return true;
}

// 取下一个以空格或制表符分隔的单词，没有时返回 false
bool NextWord(Base::TextView& rest, Base::TextView& word)
{
    size_t start = 0;
    while (start < rest.length && (rest.data[start] == ' ' || rest.data[start] == '\t')) {
        ++start;
    }
    size_t end = start;
    while (end < rest.length && rest.data[end] != ' ' && rest.data[end] != '\t') {
        ++end;
    }
    if (end == start) {
        return false;
    }
    word = rest.Slice(start, end - start);
    rest = rest.Slice(end, rest.length);
    return true;
}

// 复制文本到 arena，内存不足时返回 false
bool Keep(Base::Arena& arena, Base::TextView source, Base::TextView& target)
{
    target = Tools::CopyText(arena, source);
    return target.data != nullptr;
}

// 读取对象里的整数成员
void ReadNumber(const Json::JsonValue& object, const char* name, SmartNumber& number)
{
    Json::JsonValue member;
    int64_t value = 0;
    if (object.FindMember(name, member) && member.GetInt64(value)) {
        number.present = true;
        number.value = value;
    }
}

// 读取 ATA 属性表里的三个关键原始值
void ReadAtaAttributes(const Json::JsonValue& root, SmartSummary& summary)
{
    Json::JsonValue attributes;
    Json::JsonValue table;
    if (!root.FindMember("ata_smart_attributes", attributes) || !attributes.FindMember("table", table)) {
        return;
    }
    const size_t count = table.ItemCount();
    for (size_t index = 0; index < count; ++index) {
        Json::JsonValue item;
        Json::JsonValue idValue;
        Json::JsonValue raw;
        int64_t id = 0;
        if (!table.ItemAt(index, item) || !item.FindMember("id", idValue) || !idValue.GetInt64(id)
            || !item.FindMember("raw", raw)) {
            continue;
        }
        if (id == REALLOCATED_ATTRIBUTE) {
            ReadNumber(raw, "value", summary.reallocatedSectors);
        } else if (id == PENDING_ATTRIBUTE) {
            ReadNumber(raw, "value", summary.pendingSectors);
        } else if (id == UNCORRECTABLE_ATTRIBUTE) {
            ReadNumber(raw, "value", summary.offlineUncorrectable);
        }
    }
}

// 判断 smartctl 的提示里是否说明磁盘在休眠
bool ReportsStandby(const Json::JsonValue& root)
{
    Json::JsonValue smartctl;
    Json::JsonValue messages;
    if (!root.FindMember("smartctl", smartctl) || !smartctl.FindMember("messages", messages)) {
        return false;
    }
    const size_t count = messages.ItemCount();
    for (size_t index = 0; index < count; ++index) {
        Json::JsonValue item;
        Json::JsonValue textValue;
        Base::TextView message;
        size_t position = 0;
        if (messages.ItemAt(index, item) && item.FindMember("string", textValue) && textValue.GetText(message)
            && message.StartsWith(Text("Device is in ")) && message.Find(Text("exit("), position)) {
            return true;
        }
    }
    return false;
}

// 处理阵列首行里的一个成员，形如 sda1[0](F)
bool AddMember(Base::Arena& arena, Base::TextView word, size_t bracket, Base::TextView* members, RaidArray& array)
{
    size_t position = 0;
    if (word.Find(Text("(F)"), position)) {
        ++array.failedMembers;
    }
    if (word.Find(Text("(S)"), position)) {
        ++array.spareMembers;
    }
    if (array.memberCount >= MAX_MEMBERS) {
        return true;
    }
    if (!Keep(arena, word.Slice(0, bracket), members[array.memberCount])) {
        return false;
    }
    ++array.memberCount;
    return true;
}

// 解析阵列首行：md0 : active raid1 sdb1[1] sda1[0]
bool ParseArrayHeader(Base::Arena& arena, Base::TextView line, RaidArray& array)
{
    Base::TextView rest = line;
    Base::TextView name;
    Base::TextView colon;
    Base::TextView state;
    if (!NextWord(rest, name) || !NextWord(rest, colon) || !colon.Equals(Text(":")) || !NextWord(rest, state)) {
        return false;
    }
    Base::TextView* members = static_cast<Base::TextView*>(
        arena.Allocate(sizeof(Base::TextView) * MAX_MEMBERS, alignof(Base::TextView)));
    if (members == nullptr || !Keep(arena, name, array.name) || !Keep(arena, state, array.state)) {
        return false;
    }
    array.members = members;
    Base::TextView word;
    while (NextWord(rest, word)) {
        size_t bracket = 0;
        if (word.StartsWith(Text("("))) {
            continue;
        }
        if (word.Find(Text("["), bracket)) {
            if (!AddMember(arena, word, bracket, members, array)) {
                return false;
            }
        } else if (array.level.length == 0 && !Keep(arena, word, array.level)) {
            return false;
        }
    }
    return true;
}

// 解析形如 [2/1] 的设备数
void ParseDeviceCounts(Base::TextView inner, RaidArray& array)
{
    size_t slash = 0;
    uint64_t total = 0;
    uint64_t working = 0;
    if (inner.Find(Text("/"), slash) && inner.Slice(0, slash).ParseUint64(total)
        && inner.Slice(slash + 1, inner.length).ParseUint64(working)) {
        array.hasDeviceCounts = true;
        array.raidDevices = total;
        array.workingDevices = working;
    }
}

// 是否全是 U 和下划线
bool IsMemberStatus(Base::TextView inner)
{
    for (size_t index = 0; index < inner.length; ++index) {
        if (inner.data[index] != 'U' && inner.data[index] != '_') {
            return false;
        }
    }
    return inner.length > 0;
}

// 解析同步进度：recovery = 12.6% 或 resync=DELAYED
bool ParseSyncWord(Base::Arena& arena, Base::TextView word, Base::TextView rest, RaidArray& array)
{
    const char* const actions[] = { "recovery", "resync", "check", "reshape" };
    for (const char* action : actions) {
        const Base::TextView actionText = Text(action);
        if (!word.StartsWith(actionText) || (word.length != actionText.length && word.data[actionText.length] != '=')) {
            continue;
        }
        if (!Keep(arena, actionText, array.syncAction)) {
            return false;
        }
        Base::TextView equals;
        Base::TextView percent;
        if (word.length == actionText.length && NextWord(rest, equals) && equals.Equals(Text("="))
            && NextWord(rest, percent) && percent.EndsWith(Text("%"))) {
            return Keep(arena, percent.Slice(0, percent.length - 1), array.syncPercent);
        }
        return true;
    }
    return true;
}

// 解析阵列的缩进详情行
bool ParseArrayDetail(Base::Arena& arena, Base::TextView line, RaidArray& array)
{
    Base::TextView rest = line;
    Base::TextView word;
    Base::TextView previous = Text("");
    while (NextWord(rest, word)) {
        if (word.Equals(Text("blocks")) && !array.hasSize) {
            array.hasSize = previous.ParseUint64(array.sizeKib);
        } else if (word.length >= 2 && word.data[0] == '[' && word.data[word.length - 1] == ']') {
            const Base::TextView inner = word.Slice(1, word.length - 2);
            if (IsMemberStatus(inner)) {
                if (!Keep(arena, inner, array.memberStatus)) {
                    return false;
                }
            } else {
                ParseDeviceCounts(inner, array);
            }
        } else if (!ParseSyncWord(arena, word, rest, array)) {
            return false;
        }
        previous = word;
    }
    return true;
}

// 把 mounts 里的八进制转义（如 \040）还原到 arena
bool Unescape(Base::Arena& arena, Base::TextView source, Base::TextView& target)
{
    if (source.length == 0) {
        return Keep(arena, source, target);
    }
    char* copied = static_cast<char*>(arena.Allocate(source.length, 1));
    if (copied == nullptr) {
        return false;
    }
    size_t length = 0;
    for (size_t index = 0; index < source.length; ++index) {
        char value = source.data[index];
        if (value == '\\' && index + 3 < source.length) {
            int code = 0;
            bool valid = true;
            for (size_t offset = 1; offset <= 3; ++offset) {
                const char digit = source.data[index + offset];
                if (digit < '0' || digit > '7') {
                    valid = false;
                    break;
                }
                code = code * 8 + (digit - '0');
            }
            if (valid && code > 0 && code <= 255) {
                value = static_cast<char>(code);
                index += 3;
            }
        }
        copied[length] = value;
        ++length;
    }
    target.data = copied;
    target.length = length;
    return true;
}

// 是否是网络或用户态文件系统
bool IsNetworkFileSystem(Base::TextView type)
{
    for (const char* name : NETWORK_FILE_SYSTEMS) {
        if (type.Equals(Text(name))) {
            return true;
        }
    }
    return type.StartsWith(Text("fuse."));
}

// path 是否位于目录 parent 之下
bool IsBelow(Base::TextView path, Base::TextView parent)
{
    if (!path.StartsWith(parent) || path.length <= parent.length) {
        return false;
    }
    return parent.Equals(Text("/")) || path.data[parent.length] == '/';
}
}

Base::Status ParseSmartReport(Base::TextView json, SmartSummary& summary)
{
    summary = {};
    Json::JsonDocument document;
    if (!document.Parse(json).IsOk() || document.Root().Type() != Json::JsonType::OBJECT) {
        return Base::Status::Fail(Base::StatusCode::INVALID_ARGUMENT, NOT_SMART_JSON_MESSAGE);
    }
    const Json::JsonValue root = document.Root();
    summary.inStandby = ReportsStandby(root);

    Json::JsonValue status;
    Json::JsonValue passed;
    if (root.FindMember("smart_status", status) && status.FindMember("passed", passed)) {
        summary.hasHealth = passed.GetBool(summary.passed);
    }
    Json::JsonValue section;
    if (root.FindMember("temperature", section)) {
        ReadNumber(section, "current", summary.temperatureC);
    }
    if (root.FindMember("power_on_time", section)) {
        ReadNumber(section, "hours", summary.powerOnHours);
    }
    ReadAtaAttributes(root, summary);
    if (root.FindMember("nvme_smart_health_information_log", section)) {
        ReadNumber(section, "percentage_used", summary.percentageUsed);
        ReadNumber(section, "media_errors", summary.mediaErrors);
        ReadNumber(section, "available_spare", summary.availableSparePercent);
        ReadNumber(section, "critical_warning", summary.criticalWarning);
    }
    return Base::Status::Ok();
}

Base::Status ParseMdstat(Base::Arena& arena, Base::TextView text, Base::Array<RaidArray>& arrays)
{
    Base::TextView rest = text;
    Base::TextView line;
    RaidArray current = {};
    bool hasCurrent = false;
    while (NextLine(rest, line)) {
        const bool isDetail = line.length > 0 && (line.data[0] == ' ' || line.data[0] == '\t');
        if (isDetail) {
            if (hasCurrent && !ParseArrayDetail(arena, line, current)) {
                return Base::Status::Fail(Base::StatusCode::UNAVAILABLE, OUT_OF_MEMORY_MESSAGE);
            }
            continue;
        }
        if (hasCurrent) {
            const Base::Status pushStatus = arrays.Push(current);
            if (!pushStatus.IsOk()) {
                return pushStatus;
            }
            hasCurrent = false;
        }
        if (line.StartsWith(Text("md")) && arrays.Count() < MAX_ARRAYS) {
            current = {};
            hasCurrent = ParseArrayHeader(arena, line, current);
        }
    }
    if (hasCurrent) {
        return arrays.Push(current);
    }
    return Base::Status::Ok();
}

Base::Status ParseMounts(Base::Arena& arena, Base::TextView text, Base::Array<MountEntry>& mounts)
{
    Base::Array<MountEntry> all(arena);
    Base::TextView rest = text;
    Base::TextView line;
    while (all.Count() < MAX_MOUNTS && NextLine(rest, line)) {
        Base::TextView fields = line;
        Base::TextView source;
        Base::TextView mountPoint;
        Base::TextView type;
        if (!NextWord(fields, source) || !NextWord(fields, mountPoint) || !NextWord(fields, type)) {
            continue;
        }
        MountEntry entry = {};
        if (!Unescape(arena, mountPoint, entry.mountPoint) || !Keep(arena, type, entry.fileSystem)) {
            return Base::Status::Fail(Base::StatusCode::UNAVAILABLE, OUT_OF_MEMORY_MESSAGE);
        }
        entry.isSkipped = IsNetworkFileSystem(entry.fileSystem);
        const Base::Status pushStatus = all.Push(entry);
        if (!pushStatus.IsOk()) {
            return pushStatus;
        }
    }
    const size_t count = all.Count();
    for (size_t index = 0; index < count; ++index) {
        MountEntry entry = all.At(index);
        bool hidden = false;
        for (size_t later = index + 1; later < count; ++later) {
            if (all.At(later).mountPoint.Equals(entry.mountPoint)) {
                hidden = true;
                break;
            }
        }
        if (hidden) {
            continue;
        }
        for (size_t other = 0; other < count; ++other) {
            if (IsNetworkFileSystem(all.At(other).fileSystem)
                && IsBelow(entry.mountPoint, all.At(other).mountPoint)) {
                entry.isSkipped = true;
            }
        }
        const Base::Status pushStatus = mounts.Push(entry);
        if (!pushStatus.IsOk()) {
            return pushStatus;
        }
    }
    return Base::Status::Ok();
}

bool IsValidDiskName(Base::TextView name)
{
    if (name.length == 0 || name.length > MAX_DISK_NAME_BYTES) {
        return false;
    }
    for (size_t index = 0; index < name.length; ++index) {
        const char value = name.data[index];
        const bool allowed = (value >= 'a' && value <= 'z') || (value >= 'A' && value <= 'Z')
            || (value >= '0' && value <= '9') || value == '_' || value == '-';
        if (!allowed) {
            return false;
        }
    }
    return true;
}

bool IsVirtualDiskName(Base::TextView name)
{
    for (const char* prefix : VIRTUAL_DISK_PREFIXES) {
        if (name.StartsWith(Text(prefix))) {
            return true;
        }
    }
    size_t position = 0;
    return name.StartsWith(Text("mmcblk")) && name.Find(Text("boot"), position);
}

bool IsSmartDiskName(Base::TextView name)
{
    return name.StartsWith(Text("sd")) || name.StartsWith(Text("hd")) || name.StartsWith(Text("nvme"));
}

}
