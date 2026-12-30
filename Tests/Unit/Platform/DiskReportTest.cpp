// 磁盘报告解析的单元测试。
// SPDX-License-Identifier: GPL-3.0-only

#include "Support/TestFramework.h"

#include "Base/Arena.h"
#include "Base/Array.h"
#include "Base/TextView.h"
#include "Platform/DiskReport.h"

#include <stddef.h>

using Base::Arena;
using Base::Array;
using Base::TextView;
using Platform::MountEntry;
using Platform::RaidArray;
using Platform::SmartSummary;

namespace {
// 内存池的块大小与总量上限
const size_t CHUNK_BYTES = 4096;
const size_t MAX_BYTES = 1048576;

// 由常量文本构造视图的简写
TextView View(const char* text)
{
    return TextView::FromCString(text);
}
}

TEST_CASE(DiskReportParsesAtaSmart)
{
    SmartSummary summary;
    CHECK(Platform::ParseSmartReport(View(
        "{\"smart_status\":{\"passed\":true},\"temperature\":{\"current\":36},\"power_on_time\":{\"hours\":1234},"
        "\"serial_number\":\"SECRET\",\"ata_smart_attributes\":{\"table\":["
        "{\"id\":5,\"raw\":{\"value\":8}},{\"id\":197,\"raw\":{\"value\":2}},{\"id\":198,\"raw\":{\"value\":0}}]}}"),
        summary).IsOk());
    CHECK(summary.hasHealth);
    CHECK(summary.passed);
    CHECK(!summary.inStandby);
    CHECK_INT(36, summary.temperatureC.value);
    CHECK_INT(1234, summary.powerOnHours.value);
    CHECK_INT(8, summary.reallocatedSectors.value);
    CHECK_INT(2, summary.pendingSectors.value);
    CHECK(summary.offlineUncorrectable.present);
    CHECK(!summary.percentageUsed.present);
}

TEST_CASE(DiskReportParsesNvmeSmart)
{
    SmartSummary summary;
    CHECK(Platform::ParseSmartReport(View(
        "{\"smart_status\":{\"passed\":false},\"nvme_smart_health_information_log\":{\"critical_warning\":1,"
        "\"percentage_used\":12,\"media_errors\":3,\"available_spare\":99}}"),
        summary).IsOk());
    CHECK(summary.hasHealth);
    CHECK(!summary.passed);
    CHECK_INT(1, summary.criticalWarning.value);
    CHECK_INT(12, summary.percentageUsed.value);
    CHECK_INT(3, summary.mediaErrors.value);
    CHECK_INT(99, summary.availableSparePercent.value);
}

TEST_CASE(DiskReportParsesStandbyAndRejectsText)
{
    SmartSummary summary;
    CHECK(Platform::ParseSmartReport(View(
        "{\"smartctl\":{\"messages\":[{\"string\":\"Device is in STANDBY mode, exit(2)\",\"severity\":\"information\"}]}}"),
        summary).IsOk());
    CHECK(summary.inStandby);
    CHECK(!summary.hasHealth);
    CHECK(!Platform::ParseSmartReport(View("smartctl: not found"), summary).IsOk());
    CHECK(!Platform::ParseSmartReport(View("[1]"), summary).IsOk());
}

TEST_CASE(DiskReportParsesMdstat)
{
    Arena arena(CHUNK_BYTES, MAX_BYTES);
    Array<RaidArray> arrays(arena);
    CHECK(Platform::ParseMdstat(arena, View(
        "Personalities : [raid1] [raid6]\n"
        "md0 : active raid1 sdb1[1](F) sda1[0] sdc1[2](S)\n"
        "      976630336 blocks super 1.2 [2/1] [U_]\n"
        "      [==>..................]  recovery = 12.6% (123/976630336) finish=1.0min speed=1K/sec\n"
        "\n"
        "md1 : inactive sdd1[0]\n"
        "      100 blocks\n"
        "      \tresync=DELAYED\n"
        "unused devices: <none>\n"),
        arrays).IsOk());
    CHECK_UINT(2, arrays.Count());
    const RaidArray& first = arrays.At(0);
    CHECK(first.name.Equals(View("md0")));
    CHECK(first.state.Equals(View("active")));
    CHECK(first.level.Equals(View("raid1")));
    CHECK_UINT(3, first.memberCount);
    CHECK(first.members[0].Equals(View("sdb1")));
    CHECK_UINT(1, first.failedMembers);
    CHECK_UINT(1, first.spareMembers);
    CHECK_UINT(976630336, first.sizeKib);
    CHECK_UINT(2, first.raidDevices);
    CHECK_UINT(1, first.workingDevices);
    CHECK(first.memberStatus.Equals(View("U_")));
    CHECK(first.syncAction.Equals(View("recovery")));
    CHECK(first.syncPercent.Equals(View("12.6")));
    const RaidArray& second = arrays.At(1);
    CHECK(second.state.Equals(View("inactive")));
    CHECK_UINT(0, second.level.length);
    CHECK(second.syncAction.Equals(View("resync")));
    CHECK_UINT(0, second.syncPercent.length);
}

TEST_CASE(DiskReportParsesMounts)
{
    Arena arena(CHUNK_BYTES, MAX_BYTES);
    Array<MountEntry> mounts(arena);
    CHECK(Platform::ParseMounts(arena, View(
        "/dev/root / squashfs ro 0 0\n"
        "overlayfs:/overlay / overlay rw 0 0\n"
        "/dev/sda1 /mnt/my\\040disk ext4 rw 0 0\n"
        "server:/share /mnt/net nfs rw 0 0\n"
        "/dev/sdb1 /mnt/net/inner ext4 rw 0 0\n"
        "/dev/sdc1 /mnt/network ext4 rw 0 0\n"
        "sshfs /mnt/ssh fuse.sshfs rw 0 0\n"),
        mounts).IsOk());
    CHECK_UINT(6, mounts.Count());
    CHECK(mounts.At(0).fileSystem.Equals(View("overlay")));
    CHECK(mounts.At(1).mountPoint.Equals(View("/mnt/my disk")));
    CHECK(!mounts.At(1).isSkipped);
    CHECK(mounts.At(2).isSkipped);
    CHECK(mounts.At(3).isSkipped);
    CHECK(!mounts.At(4).isSkipped);
    CHECK(mounts.At(5).isSkipped);
}

TEST_CASE(DiskReportChecksNames)
{
    CHECK(Platform::IsValidDiskName(View("nvme0n1")));
    CHECK(!Platform::IsValidDiskName(View("")));
    CHECK(!Platform::IsValidDiskName(View("../sda")));
    CHECK(!Platform::IsValidDiskName(View("abcdefghijklmnopqrstuvwxyzabcdefg")));
    CHECK(Platform::IsVirtualDiskName(View("loop0")));
    CHECK(Platform::IsVirtualDiskName(View("mtdblock3")));
    CHECK(Platform::IsVirtualDiskName(View("mmcblk0boot0")));
    CHECK(!Platform::IsVirtualDiskName(View("mmcblk0")));
    CHECK(Platform::IsSmartDiskName(View("sda")));
    CHECK(!Platform::IsSmartDiskName(View("mmcblk0")));
}
