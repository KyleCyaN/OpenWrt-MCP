// disk_health 工具：读取磁盘、SMART 摘要、软阵列和挂载点空间。
// SPDX-License-Identifier: GPL-3.0-only

#include "Tools/Tool.h"

#include "Base/Arena.h"
#include "Base/Array.h"
#include "Base/Status.h"
#include "Base/TextBuffer.h"
#include "Base/TextView.h"
#include "Json/JsonValue.h"
#include "Json/JsonWriter.h"
#include "Platform/DiskReport.h"
#include "Policy/Redactor.h"
#include "System/Clock.h"
#include "System/FileReader.h"
#include "System/ProcessRunner.h"
#include "Tools/ToolSupport.h"

#include <dirent.h>
#include <stddef.h>
#include <stdint.h>
#include <stdio.h>
#include <string.h>
#include <sys/stat.h>
#include <sys/statvfs.h>

namespace Tools::DiskHealth {

namespace {
// 内存池和读取上限
const size_t ARENA_CHUNK_BYTES = 65536;
const size_t ARENA_MAX_BYTES = 8388608;
const size_t SYSFS_LIMIT = 4096;
const size_t MDSTAT_LIMIT = 65536;
const size_t MOUNTS_LIMIT = 262144;
const size_t SMART_ARENA_MAX_BYTES = 2097152;
const size_t SMART_OUTPUT_LIMIT = 262144;
const size_t SMART_ERROR_LIMIT = 4096;
const size_t PATH_BYTES = 128;

// 结果数量与设备文本字节上限
const size_t MAX_DISK_NAME_BYTES = 32;
const size_t MAX_DISKS = 16;
const size_t MAX_ARRAYS = 16;
const size_t MAX_MOUNTS = 64;
const size_t MAX_TEXT_BYTES = 120000;

// smartctl 单次调用的超时
const int SMART_TIMEOUT_MS = 10000;

// 扇区大小：/sys/block 下的 size 固定以 512 字节计
const uint64_t SECTOR_BYTES = 512;

const char* const SYS_BLOCK_PATH = "/sys/block";
const char* const MDSTAT_PATH = "/proc/mdstat";
const char* const MOUNTS_PATH = "/proc/self/mounts";
const char* const SMARTCTL_PATHS[] = { "/usr/sbin/smartctl", "/usr/bin/smartctl", nullptr };
const char* const ARGUMENT_NAMES[] = { "device" };

// SMART 查询结果
enum class SmartState { SKIPPED, OK, STANDBY, NO_DATA, TIMED_OUT, FAILED };

// 一个磁盘收集到的数据
struct DiskInfo {
    const char* name;
    Base::TextView model;
    bool hasSize;
    uint64_t sizeBytes;
    bool hasRemovable;
    bool removable;
    SmartState state;
    Platform::SmartSummary smart;
};

// 常量文本视图
Base::TextView Text(const char* value)
{
    return Base::TextView::FromCString(value);
}

// 读取 /sys/block/<磁盘>/<文件>，去掉两端空白；读不到时返回 false
bool ReadSysText(Base::Arena& arena, const char* disk, const char* file, Base::TextView& value)
{
    char path[PATH_BYTES];
    const int written = snprintf(path, sizeof(path), "%s/%s/%s", SYS_BLOCK_PATH, disk, file);
    if (written < 0 || static_cast<size_t>(written) >= sizeof(path)) {
        return false;
    }
    Base::TextBuffer buffer(arena, SYSFS_LIMIT);
    if (!System::ReadFile(path, buffer).IsOk()) {
        return false;
    }
    value = buffer.View().Trim();
    return value.length > 0;
}

// 收集磁盘的型号、容量和是否可移动
void ReadDiskFacts(Base::Arena& arena, DiskInfo& disk)
{
    Base::TextView text;
    if (ReadSysText(arena, disk.name, "device/model", text) || ReadSysText(arena, disk.name, "device/name", text)) {
        disk.model = CopyText(arena, text);
    }
    uint64_t sectors = 0;
    if (ReadSysText(arena, disk.name, "size", text) && text.ParseUint64(sectors)
        && sectors <= UINT64_MAX / SECTOR_BYTES) {
        disk.hasSize = true;
        disk.sizeBytes = sectors * SECTOR_BYTES;
    }
    if (ReadSysText(arena, disk.name, "removable", text)) {
        disk.hasRemovable = true;
        disk.removable = text.Equals(Text("1"));
    }
}

// 运行 smartctl 并解析；-n standby 保证不唤醒休眠的磁盘
void QuerySmart(const char* program, int timeoutMs, DiskInfo& disk)
{
    disk.state = SmartState::FAILED;
    char devicePath[PATH_BYTES];
    const int written = snprintf(devicePath, sizeof(devicePath), "/dev/%s", disk.name);
    if (written < 0 || static_cast<size_t>(written) >= sizeof(devicePath)) {
        return;
    }
    const char* const arguments[] = { program, "-j", "-H", "-A", "-i", "-n", "standby", devicePath, nullptr };
    Base::Arena arena(ARENA_CHUNK_BYTES, SMART_ARENA_MAX_BYTES);
    Base::TextBuffer output(arena, SMART_OUTPUT_LIMIT);
    Base::TextBuffer errors(arena, SMART_ERROR_LIMIT);
    System::ProcessResult result = {};
    const Base::Status runStatus = System::RunProcess(arguments, System::MonotonicMs() + timeoutMs, output, errors, result);
    if (runStatus.code == Base::StatusCode::TIMED_OUT) {
        disk.state = SmartState::TIMED_OUT;
        return;
    }
    // smartctl 的退出码是位标志，非 0 时输出仍然可能有效
    if (!runStatus.IsOk() || !result.exited || output.IsTruncated()
        || !Platform::ParseSmartReport(output.View(), disk.smart).IsOk()) {
        return;
    }
    const Platform::SmartSummary& smart = disk.smart;
    if (smart.inStandby) {
        disk.state = SmartState::STANDBY;
    } else if (smart.hasHealth || smart.temperatureC.present || smart.powerOnHours.present) {
        disk.state = SmartState::OK;
    } else {
        disk.state = SmartState::NO_DATA;
    }
}

// 列出 /sys/block 里的实体磁盘，按名字升序
Base::Status ListDisks(Base::Arena& arena, Base::Array<const char*>& names)
{
    DIR* directory = opendir(SYS_BLOCK_PATH);
    if (directory == nullptr) {
        return Base::Status::Ok();
    }
    Base::Status status = Base::Status::Ok();
    for (const dirent* entry = readdir(directory); entry != nullptr && status.IsOk(); entry = readdir(directory)) {
        const Base::TextView name = Text(entry->d_name);
        if (!Platform::IsValidDiskName(name) || Platform::IsVirtualDiskName(name)) {
            continue;
        }
        const char* copied = CopyCString(arena, name);
        if (copied == nullptr) {
            status = Base::Status::Fail(Base::StatusCode::UNAVAILABLE, "out of request memory");
            break;
        }
        status = names.Push(copied);
        // 插入排序，保持升序
        for (size_t index = names.Count(); status.IsOk() && index > 1; --index) {
            if (strcmp(names.At(index - 2), names.At(index - 1)) <= 0) {
                break;
            }
            const char* swapped = names.At(index - 2);
            names.At(index - 2) = names.At(index - 1);
            names.At(index - 1) = swapped;
        }
    }
    closedir(directory);
    return status;
}

// 脱敏后写入设备文本，并累计字节数
void WriteText(Json::JsonWriter& writer, Base::Arena& arena, const char* key, Base::TextView value, size_t& textBytes)
{
    Base::TextView safe = Text("");
    if (!Policy::RedactText(arena, value, safe).IsOk()) {
        safe = Text(Policy::REDACTED_TEXT);
    }
    writer.Key(key);
    writer.Text(safe);
    textBytes += safe.length;
}

// 写入可能缺失的整数
void WriteNumber(Json::JsonWriter& writer, const char* key, const Platform::SmartNumber& number)
{
    if (number.present) {
        writer.Key(key);
        writer.Int64(number.value);
    }
}

// SMART 状态的文字
const char* SmartStateName(SmartState state)
{
    switch (state) {
    case SmartState::OK:
        return "ok";
    case SmartState::STANDBY:
        return "standby";
    case SmartState::NO_DATA:
        return "noData";
    case SmartState::TIMED_OUT:
        return "timeout";
    case SmartState::SKIPPED:
    case SmartState::FAILED:
        break;
    }
    return "error";
}

// 写一个磁盘
void WriteDisk(Json::JsonWriter& writer, Base::Arena& arena, const DiskInfo& disk, size_t& textBytes)
{
    writer.BeginObject();
    WriteText(writer, arena, "name", Text(disk.name), textBytes);
    if (disk.model.length > 0) {
        WriteText(writer, arena, "model", disk.model, textBytes);
    }
    if (disk.hasSize) {
        writer.Key("sizeBytes");
        writer.Uint64(disk.sizeBytes);
    }
    if (disk.hasRemovable) {
        writer.Key("removable");
        writer.Bool(disk.removable);
    }
    if (disk.state != SmartState::SKIPPED) {
        const Platform::SmartSummary& smart = disk.smart;
        writer.Key("smart");
        writer.BeginObject();
        writer.Key("state");
        writer.Text(Text(SmartStateName(disk.state)));
        writer.Key("health");
        writer.Text(Text(!smart.hasHealth ? "unknown" : (smart.passed ? "passed" : "failed")));
        WriteNumber(writer, "temperatureC", smart.temperatureC);
        WriteNumber(writer, "powerOnHours", smart.powerOnHours);
        WriteNumber(writer, "reallocatedSectors", smart.reallocatedSectors);
        WriteNumber(writer, "pendingSectors", smart.pendingSectors);
        WriteNumber(writer, "offlineUncorrectable", smart.offlineUncorrectable);
        WriteNumber(writer, "percentageUsed", smart.percentageUsed);
        WriteNumber(writer, "mediaErrors", smart.mediaErrors);
        WriteNumber(writer, "availableSparePercent", smart.availableSparePercent);
        WriteNumber(writer, "criticalWarning", smart.criticalWarning);
        writer.EndObject();
    }
    writer.EndObject();
}

// 写一个软阵列
void WriteArray(Json::JsonWriter& writer, Base::Arena& arena, const Platform::RaidArray& array, size_t& textBytes)
{
    writer.BeginObject();
    WriteText(writer, arena, "name", array.name, textBytes);
    WriteText(writer, arena, "state", array.state, textBytes);
    if (array.level.length > 0) {
        WriteText(writer, arena, "level", array.level, textBytes);
    }
    writer.Key("members");
    writer.BeginArray();
    for (size_t index = 0; index < array.memberCount; ++index) {
        Base::TextView safe = Text("");
        if (!Policy::RedactText(arena, array.members[index], safe).IsOk()) {
            safe = Text(Policy::REDACTED_TEXT);
        }
        writer.Text(safe);
        textBytes += safe.length;
    }
    writer.EndArray();
    writer.Key("failedMembers");
    writer.Uint64(array.failedMembers);
    writer.Key("spareMembers");
    writer.Uint64(array.spareMembers);
    if (array.hasSize) {
        writer.Key("sizeKiB");
        writer.Uint64(array.sizeKib);
    }
    if (array.hasDeviceCounts) {
        writer.Key("raidDevices");
        writer.Uint64(array.raidDevices);
        writer.Key("workingDevices");
        writer.Uint64(array.workingDevices);
        writer.Key("degraded");
        writer.Bool(array.workingDevices < array.raidDevices);
    }
    if (array.memberStatus.length > 0) {
        WriteText(writer, arena, "memberStatus", array.memberStatus, textBytes);
    }
    if (array.syncAction.length > 0) {
        WriteText(writer, arena, "syncAction", array.syncAction, textBytes);
    }
    if (array.syncPercent.length > 0) {
        WriteText(writer, arena, "syncPercent", array.syncPercent, textBytes);
    }
    writer.EndObject();
}

// 写一个挂载点；总量为 0 的虚拟文件系统不写，返回值表示是否写了
bool WriteMount(Json::JsonWriter& writer, Base::Arena& arena, const Platform::MountEntry& mount, size_t& textBytes)
{
    struct statvfs space = {};
    bool hasSpace = false;
    if (!mount.isSkipped) {
        const char* path = CopyCString(arena, mount.mountPoint);
        hasSpace = path != nullptr && statvfs(path, &space) == 0;
        if (hasSpace && space.f_blocks == 0) {
            return false;
        }
    }
    writer.BeginObject();
    WriteText(writer, arena, "mountPoint", mount.mountPoint, textBytes);
    WriteText(writer, arena, "fileSystem", mount.fileSystem, textBytes);
    if (mount.isSkipped) {
        writer.Key("skipped");
        writer.Text(Text("network or user-space file system, space not queried"));
    }
    if (hasSpace) {
        writer.Key("totalBytes");
        writer.Uint64(static_cast<uint64_t>(space.f_blocks) * static_cast<uint64_t>(space.f_frsize));
        writer.Key("availableBytes");
        writer.Uint64(static_cast<uint64_t>(space.f_bavail) * static_cast<uint64_t>(space.f_frsize));
    }
    writer.EndObject();
    return true;
}

// 工具处理函数
Base::Status HandleDiskHealth(ToolContext& context, const Json::JsonValue& arguments, Json::JsonWriter& result)
{
    ToolArguments reader(context.arena, arguments);
    Base::Status status = reader.AllowOnly(ARGUMENT_NAMES, 1);
    if (!status.IsOk()) {
        return status;
    }
    Base::TextView device = { nullptr, 0 };
    status = reader.ReadText("device", MAX_DISK_NAME_BYTES, device);
    if (!status.IsOk()) {
        return status;
    }

    Base::Arena arena(ARENA_CHUNK_BYTES, ARENA_MAX_BYTES);
    Base::Array<const char*> names(arena);
    if (device.data != nullptr) {
        if (!Platform::IsValidDiskName(device)) {
            return Base::Status::Fail(Base::StatusCode::INVALID_ARGUMENT, "device: invalid name");
        }
        const char* name = CopyCString(arena, device);
        char path[PATH_BYTES];
        struct stat information;
        const int written = name == nullptr ? -1 : snprintf(path, sizeof(path), "%s/%s", SYS_BLOCK_PATH, name);
        if (written < 0 || static_cast<size_t>(written) >= sizeof(path) || stat(path, &information) != 0) {
            return Base::Status::Fail(Base::StatusCode::NOT_FOUND, "device: no such block device");
        }
        status = names.Push(name);
    } else {
        status = ListDisks(arena, names);
    }
    if (!status.IsOk()) {
        return status;
    }

    const char* smartctl = FindExecutable(SMARTCTL_PATHS);
    Base::Array<DiskInfo> disks(arena);
    for (size_t index = 0; index < names.Count() && index < MAX_DISKS; ++index) {
        DiskInfo disk = {};
        disk.name = names.At(index);
        disk.state = SmartState::SKIPPED;
        ReadDiskFacts(arena, disk);
        if (smartctl != nullptr && Platform::IsSmartDiskName(Text(disk.name))) {
            const int timeoutMs = RemainingTimeoutMs(context.deadlineMs, SMART_TIMEOUT_MS);
            if (timeoutMs == 0) {
                return Base::Status::Fail(Base::StatusCode::TIMED_OUT, "deadline reached");
            }
            QuerySmart(smartctl, timeoutMs, disk);
        }
        status = disks.Push(disk);
        if (!status.IsOk()) {
            return status;
        }
    }

    Base::Array<Platform::RaidArray> arrays(arena);
    Base::TextBuffer mdstat(arena, MDSTAT_LIMIT);
    bool cut = false;
    const Base::Status mdstatRead = System::ReadFile(MDSTAT_PATH, mdstat);
    // 没有软阵列支持时文件不存在，当作空
    if (mdstatRead.IsOk() || mdstatRead.code == Base::StatusCode::TOO_LARGE) {
        cut = mdstat.IsTruncated();
        status = Platform::ParseMdstat(arena, mdstat.View(), arrays);
        if (!status.IsOk()) {
            return status;
        }
    }

    Base::Array<Platform::MountEntry> mounts(arena);
    Base::TextBuffer mountText(arena, MOUNTS_LIMIT);
    const Base::Status mountRead = System::ReadFile(MOUNTS_PATH, mountText);
    if (mountRead.IsOk() || mountRead.code == Base::StatusCode::TOO_LARGE) {
        cut = cut || mountText.IsTruncated();
        status = Platform::ParseMounts(arena, mountText.View(), mounts);
        if (!status.IsOk()) {
            return status;
        }
    }

    size_t textBytes = 0;
    bool truncated = cut || names.Count() > disks.Count();
    result.BeginObject();
    result.Key("smartAvailable");
    result.Bool(smartctl != nullptr);

    result.Key("disks");
    result.BeginArray();
    for (size_t index = 0; index < disks.Count(); ++index) {
        if (textBytes >= MAX_TEXT_BYTES) {
            truncated = true;
            break;
        }
        WriteDisk(result, arena, disks.At(index), textBytes);
    }
    result.EndArray();
    result.Key("totalDisks");
    result.Uint64(names.Count());

    result.Key("arrays");
    result.BeginArray();
    for (size_t index = 0; index < arrays.Count(); ++index) {
        if (index >= MAX_ARRAYS || textBytes >= MAX_TEXT_BYTES) {
            truncated = true;
            break;
        }
        WriteArray(result, arena, arrays.At(index), textBytes);
    }
    result.EndArray();
    result.Key("totalArrays");
    result.Uint64(arrays.Count());

    result.Key("mounts");
    result.BeginArray();
    size_t writtenMounts = 0;
    for (size_t index = 0; index < mounts.Count(); ++index) {
        if (writtenMounts >= MAX_MOUNTS || textBytes >= MAX_TEXT_BYTES) {
            truncated = true;
            break;
        }
        if (WriteMount(result, arena, mounts.At(index), textBytes)) {
            ++writtenMounts;
        }
    }
    result.EndArray();
    result.Key("totalMounts");
    result.Uint64(mounts.Count());

    result.Key("truncated");
    result.Bool(truncated);
    WriteDataNotice(result);
    result.EndObject();
    return Base::Status::Ok();
}
}

extern const ToolSpec SPEC;
const ToolSpec SPEC = {
    "disk_health",
    "Disk health",
    "Read disks with a SMART health summary (needs smartctl; sleeping disks are not woken), software RAID arrays and mounted file system space.",
    "{\"type\":\"object\",\"additionalProperties\":false,\"properties\":{\"device\":{\"type\":\"string\",\"description\":\"Block device name under /sys/block, such as sda. Omit for all disks.\"}}}",
    RiskLevel::READ_ONLY,
    nullptr,
    &HandleDiskHealth,
};

}
