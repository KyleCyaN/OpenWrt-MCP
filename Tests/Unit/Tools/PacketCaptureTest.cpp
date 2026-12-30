// packet_capture 工具单元测试：参数校验、权限检查、模拟抓包、失败清理与超时停止。
// SPDX-License-Identifier: GPL-3.0-only
#include "Support/TestFramework.h"

#include "Base/Arena.h"
#include "Base/Array.h"
#include "Base/Status.h"
#include "Base/TextBuffer.h"
#include "Base/TextView.h"
#include "Json/JsonValue.h"
#include "Json/JsonWriter.h"
#include "Policy/ToolGuard.h"
#include "System/Clock.h"
#include "System/StateFile.h"
#include "Tools/Tool.h"

#include <dirent.h>
#include <fcntl.h>
#include <stddef.h>
#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/stat.h>
#include <unistd.h>

namespace Tools::PacketCapture {
extern const ToolSpec SPEC;
Base::Status CapturePackets(
    ToolContext& context,
    const Json::JsonValue& arguments,
    const char* captureProgram,
    const char* interfaceDirectory,
    const char* captureDirectory,
    Json::JsonWriter& result);
}

using Base::Arena;
using Base::Array;
using Base::Status;
using Base::StatusCode;
using Base::TextBuffer;
using Base::TextView;
using Json::JsonDocument;
using Json::JsonValue;
using Json::JsonWriter;
using Policy::ToolGrants;
using Policy::ToolGuard;
using System::MonotonicMs;
using Tools::RiskLevel;
using Tools::TOOL_CATALOG;
using Tools::TOOL_COUNT;
using Tools::ToolContext;
using Tools::ToolSpec;

namespace {

const size_t TEST_CHUNK_BYTES = 4096;
const size_t TEST_MAX_BYTES = 2097152;
const size_t OUTPUT_LIMIT = 262144;
const int64_t TEST_TIMEOUT_MS = 10000;

TextView View(const char* text)
{
    return TextView::FromCString(text);
}

class MockGuard final : public ToolGuard {
public:
    explicit MockGuard(const char* stateDir)
        : stateDirectory(stateDir)
    {
        grants = {nullptr, nullptr, nullptr, nullptr, nullptr};
    }

    const ToolGrants& Grants() const override
    {
        return grants;
    }

    const char* StateDirectory() const override
    {
        return stateDirectory;
    }

    void RecordDetail(const char* toolName, TextView clientName, TextView detail) override
    {
        (void)toolName;
        (void)clientName;
        (void)detail;
    }

private:
    const char* stateDirectory;
    ToolGrants grants;
};

void RemoveDirectoryRecursive(const char* path)
{
    DIR* dirHandle = opendir(path);
    if (dirHandle != nullptr) {
        struct dirent* entry = nullptr;
        while ((entry = readdir(dirHandle)) != nullptr) {
            if (strcmp(entry->d_name, ".") == 0 || strcmp(entry->d_name, "..") == 0) {
                continue;
            }
            char child[512];
            const int written = snprintf(child, sizeof(child), "%s/%s", path, entry->d_name);
            if (written > 0 && static_cast<size_t>(written) < sizeof(child)) {
                struct stat info;
                if (lstat(child, &info) == 0 && S_ISDIR(info.st_mode)) {
                    RemoveDirectoryRecursive(child);
                } else {
                    (void)unlink(child);
                }
            }
        }
        closedir(dirHandle);
    }
    (void)rmdir(path);
}

bool WriteFileContent(const char* path, const unsigned char* data, size_t length, mode_t mode)
{
    const int descriptor = open(path, O_CREAT | O_WRONLY | O_TRUNC | O_CLOEXEC, mode);
    if (descriptor < 0) {
        return false;
    }
    size_t offset = 0;
    while (offset < length) {
        const ssize_t written = write(descriptor, data + offset, length - offset);
        if (written <= 0) {
            close(descriptor);
            return false;
        }
        offset += static_cast<size_t>(written);
    }
    close(descriptor);
    return true;
}

size_t CountFilesInDirectory(const char* path)
{
    DIR* dirHandle = opendir(path);
    if (dirHandle == nullptr) {
        return 0;
    }
    size_t count = 0;
    struct dirent* entry = nullptr;
    while ((entry = readdir(dirHandle)) != nullptr) {
        if (strcmp(entry->d_name, ".") == 0 || strcmp(entry->d_name, "..") == 0) {
            continue;
        }
        ++count;
    }
    closedir(dirHandle);
    return count;
}

// 构造一个包含 1 个以太网+IPv4+TCP 包的最小合法 pcap（小端）
const unsigned char SAMPLE_PCAP[] = {
    // Global header (24 bytes)
    0xd4, 0xc3, 0xb2, 0xa1, 0x02, 0x00, 0x04, 0x00,
    0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00,
    0xff, 0xff, 0x00, 0x00, 0x01, 0x00, 0x00, 0x00,
    // Packet header (16 bytes): ts_sec=1700000000, ts_usec=0, incl_len=54, orig_len=54
    0x00, 0x3b, 0x55, 0x65, 0x00, 0x00, 0x00, 0x00,
    0x36, 0x00, 0x00, 0x00, 0x36, 0x00, 0x00, 0x00,
    // Ethernet header (14 bytes)
    0x00, 0x11, 0x22, 0x33, 0x44, 0x55, 0x66, 0x77, 0x88, 0x99, 0xaa, 0xbb, 0x08, 0x00,
    // IPv4 header (20 bytes)
    0x45, 0x00, 0x00, 0x28, 0x00, 0x01, 0x00, 0x00, 0x40, 0x06, 0x00, 0x00,
    0xc0, 0xa8, 0x01, 0x0a, 0xc0, 0xa8, 0x01, 0x01,
    // TCP header (20 bytes)
    0x30, 0x39, 0x00, 0x50, 0x00, 0x00, 0x00, 0x01, 0x00, 0x00, 0x00, 0x00,
    0x50, 0x02, 0x20, 0x00, 0x00, 0x00, 0x00, 0x00
};

}

TEST_CASE(PacketCaptureCatalogAndSchema)
{
    const ToolSpec* found = nullptr;
    for (size_t index = 0; index < TOOL_COUNT; ++index) {
        if (strcmp(TOOL_CATALOG[index]->name, "packet_capture") == 0) {
            found = TOOL_CATALOG[index];
            break;
        }
    }
    CHECK(found != nullptr);
    if (found == nullptr) {
        return;
    }
    CHECK(found->risk == RiskLevel::NEEDS_GRANT);

    JsonDocument schemaDoc;
    CHECK(schemaDoc.Parse(View(found->inputSchema)).IsOk());
    CHECK(schemaDoc.Root().Type() == Json::JsonType::OBJECT);
}

TEST_CASE(PacketCaptureParameterAndGuardValidation)
{
    char tempDir[] = "/tmp/openwrt-mcp-pcap-XXXXXX";
    CHECK(mkdtemp(tempDir) != nullptr);

    char netDir[512];
    char ethDir[512];
    char stateDir[512];
    char capDir[512];
    char scriptPath[512];
    CHECK(snprintf(netDir, sizeof(netDir), "%s/net", tempDir) > 0);
    CHECK(snprintf(ethDir, sizeof(ethDir), "%s/eth0", netDir) > 0);
    CHECK(snprintf(stateDir, sizeof(stateDir), "%s/state", tempDir) > 0);
    CHECK(snprintf(capDir, sizeof(capDir), "%s/cap", tempDir) > 0);
    CHECK(snprintf(scriptPath, sizeof(scriptPath), "%s/mock_tcpdump.sh", tempDir) > 0);

    CHECK(mkdir(netDir, 0700) == 0);
    CHECK(mkdir(ethDir, 0700) == 0);
    CHECK(mkdir(stateDir, 0700) == 0);
    const char* scriptBody = "#!/bin/sh\nexit 0\n";
    CHECK(WriteFileContent(scriptPath, reinterpret_cast<const unsigned char*>(scriptBody), strlen(scriptBody), 0700));

    MockGuard guard(stateDir);

    // 未知参数
    {
        Arena arena(TEST_CHUNK_BYTES, TEST_MAX_BYTES);
        TextBuffer output(arena, OUTPUT_LIMIT);
        JsonDocument argDoc;
        CHECK(argDoc.Parse(View("{\"interface\":\"eth0\",\"x\":1}")).IsOk());
        ToolContext context = {arena, View("test"), MonotonicMs() + TEST_TIMEOUT_MS, &guard};
        JsonWriter writer(output);
        CHECK(Tools::PacketCapture::CapturePackets(context, argDoc.Root(), scriptPath, netDir, capDir, writer).code == StatusCode::INVALID_ARGUMENT);
    }

    // 缺少 guard
    {
        Arena arena(TEST_CHUNK_BYTES, TEST_MAX_BYTES);
        TextBuffer output(arena, OUTPUT_LIMIT);
        JsonDocument argDoc;
        CHECK(argDoc.Parse(View("{\"interface\":\"eth0\"}")).IsOk());
        ToolContext context = {arena, View("test"), MonotonicMs() + TEST_TIMEOUT_MS, nullptr};
        JsonWriter writer(output);
        CHECK(Tools::PacketCapture::CapturePackets(context, argDoc.Root(), scriptPath, netDir, capDir, writer).code == StatusCode::PERMISSION_DENIED);
    }

    // 非法接口名: any, ../x, 不存在的接口
    const char* const badArgs[] = {
        "{\"interface\":\"any\"}",
        "{\"interface\":\"..\"}",
        "{\"interface\":\"../x\"}",
        "{\"interface\":\"eth99\"}",
        "{\"interface\":\"eth0\",\"seconds\":0}",
        "{\"interface\":\"eth0\",\"packets\":10001}"
    };
    for (size_t index = 0; index < sizeof(badArgs) / sizeof(badArgs[0]); ++index) {
        Arena arena(TEST_CHUNK_BYTES, TEST_MAX_BYTES);
        TextBuffer output(arena, OUTPUT_LIMIT);
        JsonDocument argDoc;
        CHECK(argDoc.Parse(View(badArgs[index])).IsOk());
        ToolContext context = {arena, View("test"), MonotonicMs() + TEST_TIMEOUT_MS, &guard};
        JsonWriter writer(output);
        CHECK(Tools::PacketCapture::CapturePackets(context, argDoc.Root(), scriptPath, netDir, capDir, writer).code == StatusCode::INVALID_ARGUMENT);
    }

    RemoveDirectoryRecursive(tempDir);
}

TEST_CASE(PacketCaptureSuccessAndPermissions)
{
    char tempDir[] = "/tmp/openwrt-mcp-pcap-XXXXXX";
    CHECK(mkdtemp(tempDir) != nullptr);

    char netDir[512];
    char ethDir[512];
    char stateDir[512];
    char capDir[512];
    char samplePath[512];
    char scriptPath[512];
    CHECK(snprintf(netDir, sizeof(netDir), "%s/net", tempDir) > 0);
    CHECK(snprintf(ethDir, sizeof(ethDir), "%s/eth0", netDir) > 0);
    CHECK(snprintf(stateDir, sizeof(stateDir), "%s/state", tempDir) > 0);
    CHECK(snprintf(capDir, sizeof(capDir), "%s/cap", tempDir) > 0);
    CHECK(snprintf(samplePath, sizeof(samplePath), "%s/sample.pcap", tempDir) > 0);
    CHECK(snprintf(scriptPath, sizeof(scriptPath), "%s/mock_tcpdump.sh", tempDir) > 0);

    CHECK(mkdir(netDir, 0700) == 0);
    CHECK(mkdir(ethDir, 0700) == 0);
    CHECK(mkdir(stateDir, 0700) == 0);
    CHECK(WriteFileContent(samplePath, SAMPLE_PCAP, sizeof(SAMPLE_PCAP), 0600));

    char scriptBody[1024];
    const int scriptLen = snprintf(
        scriptBody,
        sizeof(scriptBody),
        "#!/bin/sh\n"
        "OUT=\"\"\n"
        "while [ $# -gt 0 ]; do\n"
        "  if [ \"$1\" = \"-w\" ]; then\n"
        "    OUT=\"$2\"\n"
        "    shift 2\n"
        "  else\n"
        "    shift\n"
        "  fi\n"
        "done\n"
        "cp \"%s\" \"$OUT\"\n",
        samplePath);
    CHECK(scriptLen > 0 && static_cast<size_t>(scriptLen) < sizeof(scriptBody));
    CHECK(WriteFileContent(scriptPath, reinterpret_cast<const unsigned char*>(scriptBody), static_cast<size_t>(scriptLen), 0700));

    MockGuard guard(stateDir);
    Arena arena(TEST_CHUNK_BYTES, TEST_MAX_BYTES);
    TextBuffer output(arena, OUTPUT_LIMIT);
    JsonDocument argDoc;
    CHECK(argDoc.Parse(View("{\"interface\":\"eth0\",\"includeSsh\":true}")).IsOk());
    ToolContext context = {arena, View("test"), MonotonicMs() + TEST_TIMEOUT_MS, &guard};
    JsonWriter writer(output);

    const Status status = Tools::PacketCapture::CapturePackets(context, argDoc.Root(), scriptPath, netDir, capDir, writer);
    CHECK(status.IsOk());
    CHECK(writer.Finish().IsOk());

    JsonDocument outDoc;
    CHECK(outDoc.Parse(output.View()).IsOk());
    JsonValue root = outDoc.Root();
    CHECK(root.Type() == Json::JsonType::OBJECT);

    JsonValue packetsVal;
    CHECK(root.FindMember("packets", packetsVal));
    int64_t packetCount = 0;
    CHECK(packetsVal.GetInt64(packetCount));
    CHECK_INT(1, packetCount);

    JsonValue stoppedByVal;
    CHECK(root.FindMember("stoppedBy", stoppedByVal));
    TextView stoppedByText = View("");
    CHECK(stoppedByVal.GetText(stoppedByText));
    CHECK(stoppedByText.Equals(View("count")));

    JsonValue noticeVal;
    CHECK(root.FindMember("notice", noticeVal));

    JsonValue pathVal;
    CHECK(root.FindMember("path", pathVal));
    TextView pathText = View("");
    CHECK(pathVal.GetText(pathText));
    char pathBuf[512];
    CHECK(pathText.length < sizeof(pathBuf));
    memcpy(pathBuf, pathText.data, pathText.length);
    pathBuf[pathText.length] = '\0';

    struct stat fileInfo;
    CHECK(lstat(pathBuf, &fileInfo) == 0);
    CHECK_UINT(0600, static_cast<uint64_t>(fileInfo.st_mode & 0777));

    RemoveDirectoryRecursive(tempDir);
}

TEST_CASE(PacketCaptureFailureCleansUpFile)
{
    char tempDir[] = "/tmp/openwrt-mcp-pcap-XXXXXX";
    CHECK(mkdtemp(tempDir) != nullptr);

    char netDir[512];
    char ethDir[512];
    char stateDir[512];
    char capDir[512];
    char scriptPath[512];
    CHECK(snprintf(netDir, sizeof(netDir), "%s/net", tempDir) > 0);
    CHECK(snprintf(ethDir, sizeof(ethDir), "%s/eth0", netDir) > 0);
    CHECK(snprintf(stateDir, sizeof(stateDir), "%s/state", tempDir) > 0);
    CHECK(snprintf(capDir, sizeof(capDir), "%s/cap", tempDir) > 0);
    CHECK(snprintf(scriptPath, sizeof(scriptPath), "%s/fail_tcpdump.sh", tempDir) > 0);

    CHECK(mkdir(netDir, 0700) == 0);
    CHECK(mkdir(ethDir, 0700) == 0);
    CHECK(mkdir(stateDir, 0700) == 0);
    const char* scriptBody = "#!/bin/sh\necho 'permission error' >&2\nexit 1\n";
    CHECK(WriteFileContent(scriptPath, reinterpret_cast<const unsigned char*>(scriptBody), strlen(scriptBody), 0700));

    MockGuard guard(stateDir);
    Arena arena(TEST_CHUNK_BYTES, TEST_MAX_BYTES);
    TextBuffer output(arena, OUTPUT_LIMIT);
    JsonDocument argDoc;
    CHECK(argDoc.Parse(View("{\"interface\":\"eth0\",\"includeSsh\":true}")).IsOk());
    ToolContext context = {arena, View("test"), MonotonicMs() + TEST_TIMEOUT_MS, &guard};
    JsonWriter writer(output);

    const Status status = Tools::PacketCapture::CapturePackets(context, argDoc.Root(), scriptPath, netDir, capDir, writer);
    CHECK(status.code == StatusCode::UNAVAILABLE);
    CHECK_UINT(0, CountFilesInDirectory(capDir));

    RemoveDirectoryRecursive(tempDir);
}

TEST_CASE(PacketCaptureTimeoutStopsByTime)
{
    char tempDir[] = "/tmp/openwrt-mcp-pcap-XXXXXX";
    CHECK(mkdtemp(tempDir) != nullptr);

    char netDir[512];
    char ethDir[512];
    char stateDir[512];
    char capDir[512];
    char scriptPath[512];
    CHECK(snprintf(netDir, sizeof(netDir), "%s/net", tempDir) > 0);
    CHECK(snprintf(ethDir, sizeof(ethDir), "%s/eth0", netDir) > 0);
    CHECK(snprintf(stateDir, sizeof(stateDir), "%s/state", tempDir) > 0);
    CHECK(snprintf(capDir, sizeof(capDir), "%s/cap", tempDir) > 0);
    CHECK(snprintf(scriptPath, sizeof(scriptPath), "%s/sleep_tcpdump.sh", tempDir) > 0);

    CHECK(mkdir(netDir, 0700) == 0);
    CHECK(mkdir(ethDir, 0700) == 0);
    CHECK(mkdir(stateDir, 0700) == 0);
    const char* scriptBody = "#!/bin/sh\nsleep 10\n";
    CHECK(WriteFileContent(scriptPath, reinterpret_cast<const unsigned char*>(scriptBody), strlen(scriptBody), 0700));

    MockGuard guard(stateDir);
    Arena arena(TEST_CHUNK_BYTES, TEST_MAX_BYTES);
    TextBuffer output(arena, OUTPUT_LIMIT);
    JsonDocument argDoc;
    CHECK(argDoc.Parse(View("{\"interface\":\"eth0\",\"seconds\":1,\"includeSsh\":true}")).IsOk());
    const int64_t startMs = MonotonicMs();
    ToolContext context = {arena, View("test"), startMs + TEST_TIMEOUT_MS, &guard};
    JsonWriter writer(output);

    const Status status = Tools::PacketCapture::CapturePackets(context, argDoc.Root(), scriptPath, netDir, capDir, writer);
    const int64_t elapsedMs = MonotonicMs() - startMs;
    CHECK(status.IsOk());
    CHECK(elapsedMs < 4000);
    CHECK(writer.Finish().IsOk());

    JsonDocument outDoc;
    CHECK(outDoc.Parse(output.View()).IsOk());
    JsonValue stoppedByVal;
    CHECK(outDoc.Root().FindMember("stoppedBy", stoppedByVal));
    TextView stoppedByText = View("");
    CHECK(stoppedByVal.GetText(stoppedByText));
    CHECK(stoppedByText.Equals(View("time")));

    RemoveDirectoryRecursive(tempDir);
}

TEST_CASE(PacketCaptureExcludesSshConnection)
{
    char tempDir[] = "/tmp/openwrt-mcp-pcap-XXXXXX";
    CHECK(mkdtemp(tempDir) != nullptr);

    char netDir[512];
    char ethDir[512];
    char stateDir[512];
    char capDir[512];
    char argsLogPath[512];
    char scriptPath[512];
    CHECK(snprintf(netDir, sizeof(netDir), "%s/net", tempDir) > 0);
    CHECK(snprintf(ethDir, sizeof(ethDir), "%s/eth0", netDir) > 0);
    CHECK(snprintf(stateDir, sizeof(stateDir), "%s/state", tempDir) > 0);
    CHECK(snprintf(capDir, sizeof(capDir), "%s/cap", tempDir) > 0);
    CHECK(snprintf(argsLogPath, sizeof(argsLogPath), "%s/args.txt", tempDir) > 0);
    CHECK(snprintf(scriptPath, sizeof(scriptPath), "%s/args_tcpdump.sh", tempDir) > 0);

    CHECK(mkdir(netDir, 0700) == 0);
    CHECK(mkdir(ethDir, 0700) == 0);
    CHECK(mkdir(stateDir, 0700) == 0);

    char scriptBody[1024];
    const int scriptLen = snprintf(
        scriptBody,
        sizeof(scriptBody),
        "#!/bin/sh\n"
        "printf '%%s\\n' \"$@\" > \"%s\"\n",
        argsLogPath);
    CHECK(scriptLen > 0 && static_cast<size_t>(scriptLen) < sizeof(scriptBody));
    CHECK(WriteFileContent(scriptPath, reinterpret_cast<const unsigned char*>(scriptBody), static_cast<size_t>(scriptLen), 0700));

    CHECK(setenv("SSH_CONNECTION", "fe80::1%br-lan 50000 fe80::2%br-lan 22", 1) == 0);

    MockGuard guard(stateDir);
    Arena arena(TEST_CHUNK_BYTES, TEST_MAX_BYTES);
    TextBuffer output(arena, OUTPUT_LIMIT);
    JsonDocument argDoc;
    CHECK(argDoc.Parse(View("{\"interface\":\"eth0\"}")).IsOk());
    ToolContext context = {arena, View("test"), MonotonicMs() + TEST_TIMEOUT_MS, &guard};
    JsonWriter writer(output);

    const Status status = Tools::PacketCapture::CapturePackets(context, argDoc.Root(), scriptPath, netDir, capDir, writer);
    unsetenv("SSH_CONNECTION");
    CHECK(status.IsOk());
    CHECK(writer.Finish().IsOk());

    JsonDocument outDoc;
    CHECK(outDoc.Parse(output.View()).IsOk());
    JsonValue sshExcludedVal;
    CHECK(outDoc.Root().FindMember("sshExcluded", sshExcludedVal));
    bool sshExcluded = false;
    CHECK(sshExcludedVal.GetBool(sshExcluded));
    CHECK(sshExcluded);

    const int logFd = open(argsLogPath, O_RDONLY | O_CLOEXEC);
    CHECK(logFd >= 0);
    if (logFd >= 0) {
        char logBuf[1024];
        const ssize_t bytesRead = read(logFd, logBuf, sizeof(logBuf) - 1);
        close(logFd);
        CHECK(bytesRead > 0);
        if (bytesRead > 0) {
            logBuf[bytesRead] = '\0';
            CHECK(strstr(logBuf, "not\n(\nhost\nfe80::1\nand\nport\n22\n)\n") != nullptr);
        }
    }

    RemoveDirectoryRecursive(tempDir);
}

TEST_CASE(PacketCaptureLockContentionReturnsUnavailable)
{
    char tempDir[] = "/tmp/openwrt-mcp-pcap-XXXXXX";
    CHECK(mkdtemp(tempDir) != nullptr);

    char netDir[512];
    char ethDir[512];
    char stateDir[512];
    char capDir[512];
    char scriptPath[512];
    CHECK(snprintf(netDir, sizeof(netDir), "%s/net", tempDir) > 0);
    CHECK(snprintf(ethDir, sizeof(ethDir), "%s/eth0", netDir) > 0);
    CHECK(snprintf(stateDir, sizeof(stateDir), "%s/state", tempDir) > 0);
    CHECK(snprintf(capDir, sizeof(capDir), "%s/cap", tempDir) > 0);
    CHECK(snprintf(scriptPath, sizeof(scriptPath), "%s/mock_tcpdump.sh", tempDir) > 0);

    CHECK(mkdir(netDir, 0700) == 0);
    CHECK(mkdir(ethDir, 0700) == 0);
    CHECK(mkdir(stateDir, 0700) == 0);
    const char* scriptBody = "#!/bin/sh\nexit 0\n";
    CHECK(WriteFileContent(scriptPath, reinterpret_cast<const unsigned char*>(scriptBody), strlen(scriptBody), 0700));

    System::StateLock holder;
    CHECK(holder.Acquire(stateDir, "capture", MonotonicMs() + TEST_TIMEOUT_MS).IsOk());

    MockGuard guard(stateDir);
    Arena arena(TEST_CHUNK_BYTES, TEST_MAX_BYTES);
    TextBuffer output(arena, OUTPUT_LIMIT);
    JsonDocument argDoc;
    CHECK(argDoc.Parse(View("{\"interface\":\"eth0\"}")).IsOk());
    const int64_t startMs = MonotonicMs();
    ToolContext context = {arena, View("test"), startMs + TEST_TIMEOUT_MS, &guard};
    JsonWriter writer(output);

    const Status status = Tools::PacketCapture::CapturePackets(context, argDoc.Root(), scriptPath, netDir, capDir, writer);
    const int64_t elapsedMs = MonotonicMs() - startMs;
    CHECK(status.code == StatusCode::UNAVAILABLE);
    CHECK(elapsedMs < 2000);
    CHECK_UINT(0, CountFilesInDirectory(capDir));

    RemoveDirectoryRecursive(tempDir);
}
