// 系统报告的单元测试：完整样本、全部为空、退回 release 文件与 FindReleaseValue。
// SPDX-License-Identifier: GPL-3.0-only

#include "Support/TestFramework.h"

#include "Base/Arena.h"
#include "Base/Status.h"
#include "Base/TextBuffer.h"
#include "Base/TextView.h"
#include "Json/JsonValue.h"
#include "Json/JsonWriter.h"
#include "System/SystemReport.h"

#include <stddef.h>
#include <stdint.h>

using Base::Arena;
using Base::Status;
using Base::TextBuffer;
using Base::TextView;
using Json::JsonDocument;
using Json::JsonValue;
using Json::JsonWriter;
using System::DetectPackageManager;
using System::FindReleaseValue;
using System::SystemReportInputs;
using System::WriteSystemReport;

namespace {
// 默认内存池的块大小、总量上限与输出缓冲上限
const size_t DEFAULT_CHUNK_BYTES = 1024;
const size_t DEFAULT_MAX_BYTES = 1048576;
const size_t OUTPUT_LIMIT = 8192;

// 完整的 board.json 样本
const char* const FULL_BOARD_JSON =
    "{\"kernel\":\"6.12.94\",\"hostname\":\"OpenWrt\",\"system\":\"Test CPU\","
    "\"model\":\"Test Board\",\"board_name\":\"test,board\",\"rootfs_type\":\"squashfs\","
    "\"release\":{\"distribution\":\"OpenWrt\",\"version\":\"25.12.7\",\"revision\":\"r1-test\","
    "\"target\":\"x86/64\",\"description\":\"OpenWrt 25.12.7\"}}";

// 完整的 info 样本
const char* const FULL_INFO_JSON =
    "{\"localtime\":1790000000,\"uptime\":3600,\"load\":[1,2,3],"
    "\"memory\":{\"total\":8589934592,\"free\":1,\"shared\":2,\"buffered\":3,"
    "\"available\":6442450944,\"cached\":4}}";

// 完整的 openwrt_release 样本
const char* const FULL_RELEASE_TEXT =
    "DISTRIB_ID='OpenWrt'\n"
    "DISTRIB_RELEASE='25.12.7'\n"
    "DISTRIB_TARGET='x86/64'\n"
    "DISTRIB_ARCH='x86_64'\n";

// 没有 release 子对象的 board.json 样本
const char* const BOARD_WITHOUT_RELEASE_JSON =
    "{\"kernel\":\"6.12.94\",\"hostname\":\"OpenWrt\",\"model\":\"Test Board\","
    "\"board_name\":\"test,board\"}";

// 只有 release 文件时的样本
const char* const RELEASE_ONLY_TEXT =
    "DISTRIB_RELEASE='25.12.7'\n"
    "DISTRIB_TARGET='x86/64'\n"
    "DISTRIB_ARCH='x86_64'\n";

// 本机字节序的名称，测试按编译器的 __BYTE_ORDER__ 得到期望值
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

// 由常量文本构造视图的简写
TextView View(const char* text)
{
    return TextView::FromCString(text);
}

// 核对成员是否存在
bool HasMember(const JsonValue& object, const char* name)
{
    JsonValue value;
    return object.FindMember(name, value);
}

// 核对文本成员
void CheckMemberText(const JsonValue& object, const char* name, const char* expected)
{
    JsonValue value;
    CHECK(object.FindMember(name, value));
    TextView text = View("");
    CHECK(value.GetText(text));
    CHECK(text.Equals(View(expected)));
}

// 核对整数成员
void CheckMemberInt(const JsonValue& object, const char* name, int64_t expected)
{
    JsonValue value;
    CHECK(object.FindMember(name, value));
    int64_t number = 0;
    CHECK(value.GetInt64(number));
    CHECK_INT(expected, number);
}
}

TEST_CASE(SystemReportFullSample)
{
    Arena arena(DEFAULT_CHUNK_BYTES, DEFAULT_MAX_BYTES);
    TextBuffer output(arena, OUTPUT_LIMIT);
    JsonWriter writer(output);

    SystemReportInputs inputs;
    inputs.boardJson = View(FULL_BOARD_JSON);
    inputs.infoJson = View(FULL_INFO_JSON);
    inputs.openwrtRelease = View(FULL_RELEASE_TEXT);
    inputs.packageManager = "opkg";

    const Status status = WriteSystemReport(inputs, writer);
    CHECK(status.IsOk());

    JsonDocument document;
    CHECK(document.Parse(output.View()).IsOk());
    JsonValue root = document.Root();
    CHECK(root.Type() == Json::JsonType::OBJECT);

    // 按规范逐个核对 13 个字段
    CheckMemberText(root, "hostname", "OpenWrt");
    CheckMemberText(root, "model", "Test Board");
    CheckMemberText(root, "boardName", "test,board");
    CheckMemberText(root, "release", "25.12.7");
    CheckMemberText(root, "target", "x86/64");
    CheckMemberText(root, "packageArch", "x86_64");
    CheckMemberText(root, "kernel", "6.12.94");
    CheckMemberText(root, "byteOrder", ByteOrderName());
    CheckMemberInt(root, "pointerBits", static_cast<int64_t>(sizeof(void*)) * 8);
    CheckMemberInt(root, "uptimeSeconds", 3600);
    CheckMemberInt(root, "memoryTotalBytes", INT64_C(8589934592));
    CheckMemberInt(root, "memoryAvailableBytes", INT64_C(6442450944));
    CheckMemberText(root, "packageManager", "opkg");
}

TEST_CASE(SystemReportAllEmpty)
{
    Arena arena(DEFAULT_CHUNK_BYTES, DEFAULT_MAX_BYTES);
    TextBuffer output(arena, OUTPUT_LIMIT);
    JsonWriter writer(output);

    SystemReportInputs inputs;
    inputs.boardJson = View("");
    inputs.infoJson = View("");
    inputs.openwrtRelease = View("");
    inputs.packageManager = "none";

    const Status status = WriteSystemReport(inputs, writer);
    CHECK(status.IsOk());

    JsonDocument document;
    CHECK(document.Parse(output.View()).IsOk());
    JsonValue root = document.Root();
    CHECK(root.Type() == Json::JsonType::OBJECT);

    // 只有 byteOrder、pointerBits、packageManager 三个字段
    CheckMemberText(root, "byteOrder", ByteOrderName());
    CheckMemberInt(root, "pointerBits", static_cast<int64_t>(sizeof(void*)) * 8);
    CheckMemberText(root, "packageManager", "none");
    CHECK(!HasMember(root, "hostname"));
    CHECK(!HasMember(root, "model"));
    CHECK(!HasMember(root, "boardName"));
    CHECK(!HasMember(root, "release"));
    CHECK(!HasMember(root, "target"));
    CHECK(!HasMember(root, "packageArch"));
    CHECK(!HasMember(root, "kernel"));
    CHECK(!HasMember(root, "uptimeSeconds"));
    CHECK(!HasMember(root, "memoryTotalBytes"));
    CHECK(!HasMember(root, "memoryAvailableBytes"));
}

TEST_CASE(SystemReportWithoutRelease)
{
    Arena arena(DEFAULT_CHUNK_BYTES, DEFAULT_MAX_BYTES);
    TextBuffer output(arena, OUTPUT_LIMIT);
    JsonWriter writer(output);

    SystemReportInputs inputs;
    inputs.boardJson = View(BOARD_WITHOUT_RELEASE_JSON);
    inputs.infoJson = View("");
    inputs.openwrtRelease = View(RELEASE_ONLY_TEXT);
    inputs.packageManager = "apk";

    const Status status = WriteSystemReport(inputs, writer);
    CHECK(status.IsOk());

    JsonDocument document;
    CHECK(document.Parse(output.View()).IsOk());
    JsonValue root = document.Root();
    CheckMemberText(root, "hostname", "OpenWrt");
    CheckMemberText(root, "release", "25.12.7");
    CheckMemberText(root, "target", "x86/64");
    CheckMemberText(root, "packageArch", "x86_64");
    CheckMemberText(root, "packageManager", "apk");
    CHECK(!HasMember(root, "uptimeSeconds"));
    CHECK(!HasMember(root, "memoryTotalBytes"));
}

TEST_CASE(SystemReportFindReleaseValue)
{
    // 单引号、双引号与没有引号
    const char* const text = "DISTRIB_ID='OpenWrt'\nDISTRIB_RELEASE=\"25.12.7\"\nDISTRIB_ARCH=x86_64\n";
    TextView value = FindReleaseValue(View(text), "DISTRIB_ID");
    CHECK(value.Equals(View("OpenWrt")));
    value = FindReleaseValue(View(text), "DISTRIB_RELEASE");
    CHECK(value.Equals(View("25.12.7")));
    value = FindReleaseValue(View(text), "DISTRIB_ARCH");
    CHECK(value.Equals(View("x86_64")));

    // 最后一行没有换行符
    const char* const noNewline = "DISTRIB_RELEASE='25.12.7'\nDISTRIB_ARCH=x86_64";
    value = FindReleaseValue(View(noNewline), "DISTRIB_ARCH");
    CHECK(value.Equals(View("x86_64")));

    // 名字只有部分相同：XDISTRIB_ARCH 与 DISTRIB_ARCH_EXTRA 都不能匹配 DISTRIB_ARCH
    const char* const partial = "XDISTRIB_ARCH='wrong'\nDISTRIB_ARCH_EXTRA='wrong'\n";
    value = FindReleaseValue(View(partial), "DISTRIB_ARCH");
    CHECK(value.data == nullptr);
    CHECK_UINT(0, value.length);

    // 找不到与空文本
    value = FindReleaseValue(View(text), "DISTRIB_MISSING");
    CHECK(value.data == nullptr);
    CHECK_UINT(0, value.length);
    value = FindReleaseValue(View(""), "DISTRIB_RELEASE");
    CHECK(value.data == nullptr);
    CHECK_UINT(0, value.length);
}

TEST_CASE(SystemReportDetectPackageManager)
{
    const TextView detected = View(DetectPackageManager());
    const bool isKnown = detected.Equals(View("apk"))
        || detected.Equals(View("opkg"))
        || detected.Equals(View("none"));
    CHECK(isKnown);
}
