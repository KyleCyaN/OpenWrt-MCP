// 磁盘报告解析：smartctl 的 JSON 输出、/proc/mdstat、/proc/self/mounts，以及磁盘名检查。
// SPDX-License-Identifier: GPL-3.0-only

#pragma once

#include "Base/Arena.h"
#include "Base/Array.h"
#include "Base/Status.h"
#include "Base/TextView.h"

#include <stddef.h>
#include <stdint.h>

namespace Platform {

// 可能缺失的整数；present 为 false 时 value 没有意义
struct SmartNumber {
    bool present;
    int64_t value;
};

// 从 smartctl 输出里取出的关键摘要，不含序列号
struct SmartSummary {
    // 磁盘在休眠，smartctl 没有唤醒它
    bool inStandby;
    // hasHealth 为 true 时 passed 是总体健康结论
    bool hasHealth;
    bool passed;
    SmartNumber temperatureC;
    SmartNumber powerOnHours;
    // 以下三项来自 ATA 属性 5、197、198 的原始值
    SmartNumber reallocatedSectors;
    SmartNumber pendingSectors;
    SmartNumber offlineUncorrectable;
    // 以下四项来自 NVMe 健康日志
    SmartNumber percentageUsed;
    SmartNumber mediaErrors;
    SmartNumber availableSparePercent;
    SmartNumber criticalWarning;
};

// /proc/mdstat 里的一个阵列；没有的文本为空
struct RaidArray {
    Base::TextView name;
    // active 或 inactive
    Base::TextView state;
    Base::TextView level;
    // 成员设备名，最多 32 个
    const Base::TextView* members;
    size_t memberCount;
    size_t failedMembers;
    size_t spareMembers;
    // hasSize 为 true 时 sizeKib 是阵列容量
    bool hasSize;
    uint64_t sizeKib;
    // hasDeviceCounts 为 true 时下面两个数有效
    bool hasDeviceCounts;
    uint64_t raidDevices;
    uint64_t workingDevices;
    // 形如 UU_ 的成员状态
    Base::TextView memberStatus;
    // recovery、resync、check、reshape
    Base::TextView syncAction;
    // 形如 12.6 的百分数
    Base::TextView syncPercent;
};

// /proc/self/mounts 里的一个挂载点
struct MountEntry {
    Base::TextView mountPoint;
    Base::TextView fileSystem;
    // 网络文件系统，或位于网络文件系统之下，statvfs 可能卡住，不能查询
    bool isSkipped;
};

// 解析 smartctl -j 的输出；不是 JSON 对象时返回 INVALID_ARGUMENT
[[nodiscard]] Base::Status ParseSmartReport(Base::TextView json, SmartSummary& summary);

// 解析 /proc/mdstat 的内容，名字等复制到 arena
[[nodiscard]] Base::Status ParseMdstat(Base::Arena& arena, Base::TextView text, Base::Array<RaidArray>& arrays);

// 解析 /proc/self/mounts 的内容；同一挂载点只保留最后一项
[[nodiscard]] Base::Status ParseMounts(Base::Arena& arena, Base::TextView text, Base::Array<MountEntry>& mounts);

// 磁盘名是否只含字母、数字、下划线和减号，长度 1 到 32
bool IsValidDiskName(Base::TextView name);

// 是否是回环、内存盘、闪存分区、软阵列等不算实体磁盘的设备
bool IsVirtualDiskName(Base::TextView name);

// 是否是值得用 smartctl 查询的设备（sd、hd、nvme 开头）
bool IsSmartDiskName(Base::TextView name);

}
