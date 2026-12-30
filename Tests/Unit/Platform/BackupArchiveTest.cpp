// 备份归档解析与路径过滤的单元测试。
// SPDX-License-Identifier: GPL-3.0-only

#include "Support/TestFramework.h"

#include "Base/Arena.h"
#include "Base/Array.h"
#include "Base/Status.h"
#include "Base/TextBuffer.h"
#include "Base/TextView.h"
#include "Platform/BackupArchive.h"

#include <stddef.h>

using Base::Arena;
using Base::Array;
using Base::Status;
using Base::StatusCode;
using Base::TextBuffer;
using Base::TextView;
using Platform::BackupEntry;
using Platform::ParseBackupList;

namespace {

const size_t ARENA_CHUNK = 4096;
const size_t ARENA_MAX = 1048576;

TextView View(const char* text)
{
    return TextView::FromCString(text);
}

}

TEST_CASE(BackupArchiveParsesAndFiltersEntries)
{
    Arena arena(ARENA_CHUNK, ARENA_MAX);
    Array<BackupEntry> entries(arena);
    const TextView listing = View(
        "./\n"
        "./etc/\n"
        "./etc/config/network\n"
        "etc/config/openwrt-mcp\n"
        "etc/shadow\n"
        "etc/dropbear/key\n"
        "etc/rc.local\n"
        "etc/board.json\n"
        "root/x\n");

    const Status status = ParseBackupList(arena, listing, entries);
    CHECK(status.IsOk());
    CHECK_UINT(7, entries.Count());

    CHECK(entries.At(0).path.Equals(View("etc/config/network")));
    CHECK(entries.At(0).isAllowed);
    CHECK(entries.At(0).reason == nullptr);

    CHECK(entries.At(1).path.Equals(View("etc/config/openwrt-mcp")));
    CHECK(!entries.At(1).isAllowed);
    CHECK_TEXT("protected", entries.At(1).reason);

    CHECK(entries.At(2).path.Equals(View("etc/shadow")));
    CHECK(!entries.At(2).isAllowed);
    CHECK_TEXT("protected", entries.At(2).reason);

    CHECK(entries.At(3).path.Equals(View("etc/dropbear/key")));
    CHECK(!entries.At(3).isAllowed);
    CHECK_TEXT("protected", entries.At(3).reason);

    CHECK(entries.At(4).path.Equals(View("etc/rc.local")));
    CHECK(!entries.At(4).isAllowed);
    CHECK_TEXT("runs commands", entries.At(4).reason);

    CHECK(entries.At(5).path.Equals(View("etc/board.json")));
    CHECK(!entries.At(5).isAllowed);
    CHECK_TEXT("device identity", entries.At(5).reason);

    CHECK(entries.At(6).path.Equals(View("root/x")));
    CHECK(!entries.At(6).isAllowed);
    CHECK_TEXT("outside /etc", entries.At(6).reason);
}

TEST_CASE(BackupArchiveRejectsAdditionalProtectedAndCommandPaths)
{
    Arena arena(ARENA_CHUNK, ARENA_MAX);
    Array<BackupEntry> entries(arena);
    const TextView listing = View(
        "etc/inittab\n"
        "etc/preinit\n"
        "etc/firewall.user\n"
        "etc/udhcpc.user\n"
        "etc/ld.so.preload\n"
        "etc/sudoers\n"
        "etc/sudoers.d/admin\n"
        "etc/rc.d/S99boot\n"
        "etc/ppp/ip-up\n"
        "etc/opkg/distfeeds.conf\n"
        "etc/apk/repositories\n");

    CHECK(ParseBackupList(arena, listing, entries).IsOk());
    CHECK_UINT(11, entries.Count());
    for (size_t index = 0; index < 9; ++index) {
        CHECK(!entries.At(index).isAllowed);
        CHECK_TEXT("runs commands", entries.At(index).reason);
    }
    for (size_t index = 9; index < 11; ++index) {
        CHECK(!entries.At(index).isAllowed);
        CHECK_TEXT("protected", entries.At(index).reason);
    }
}

TEST_CASE(BackupArchiveRejectsUnsafePaths)
{
    Arena arena(ARENA_CHUNK, ARENA_MAX);
    Array<BackupEntry> absEntries(arena);
    const Status absStatus = ParseBackupList(arena, View("/etc/passwd\n"), absEntries);
    CHECK(!absStatus.IsOk());
    CHECK(absStatus.code == StatusCode::INVALID_ARGUMENT);
    CHECK_TEXT("the backup contains an unsafe path", absStatus.message);

    Array<BackupEntry> dotDotEntries(arena);
    const Status dotDotStatus = ParseBackupList(arena, View("etc/../x\n"), dotDotEntries);
    CHECK(!dotDotStatus.IsOk());
    CHECK(dotDotStatus.code == StatusCode::INVALID_ARGUMENT);
    CHECK_TEXT("the backup contains an unsafe path", dotDotStatus.message);
}

TEST_CASE(BackupArchiveRejectsTooManyEntries)
{
    Arena arena(65536, 4194304);
    TextBuffer listing(arena, 262144);
    for (size_t index = 0; index < 4001; ++index) {
        CHECK(listing.Append(View("etc/config/f")).IsOk());
        CHECK(listing.AppendUint64(index).IsOk());
        CHECK(listing.Append(View("\n")).IsOk());
    }

    Array<BackupEntry> entries(arena);
    const Status status = ParseBackupList(arena, listing.View(), entries);
    CHECK(!status.IsOk());
    CHECK(status.code == StatusCode::INVALID_ARGUMENT);
    CHECK_TEXT("the backup contains an unsafe path", status.message);
}
