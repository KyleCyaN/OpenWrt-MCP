// backup_restore 工具的单元测试：参数校验、权限检查、预览确认、脱敏、符号链接防护与失败回滚。
// SPDX-License-Identifier: GPL-3.0-only

#include "Support/TestFramework.h"

#include "Base/Arena.h"
#include "Base/Sha256.h"
#include "Base/Status.h"
#include "Base/TextBuffer.h"
#include "Base/TextView.h"
#include "Json/JsonValue.h"
#include "Json/JsonWriter.h"
#include "Platform/UciRollback.h"
#include "Policy/ToolGuard.h"
#include "System/Clock.h"
#include "System/ProcessRunner.h"
#include "System/SafeWriter.h"
#include "Tools/Tool.h"
#include "Tools/ToolSupport.h"

#include <dirent.h>
#include <fcntl.h>
#include <limits.h>
#include <stddef.h>
#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/stat.h>
#include <unistd.h>

namespace Tools::BackupRestore {

struct RestoreEnvironment {
    const char* tarPath;
    const char* backupDirectory;
    const char* targetRoot;
    const char* snapshotRoot;
    Platform::UbusCall ubusCall;
    void* ubusContext;
};

Base::Status RestoreBackup(
    Tools::ToolContext& context,
    const Json::JsonValue& arguments,
    const RestoreEnvironment& environment,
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
using System::ProcessResult;
using System::RunProcess;
using Tools::BackupRestore::RestoreBackup;
using Tools::BackupRestore::RestoreEnvironment;
using Tools::FindExecutable;
using Tools::RiskLevel;
using Tools::TOOL_CATALOG;
using Tools::TOOL_COUNT;
using Tools::ToolContext;
using Tools::ToolSpec;

namespace {

const size_t ARENA_CHUNK = 8192;
const size_t ARENA_MAX = 2097152;
const size_t OUTPUT_LIMIT = 262144;
const int64_t TEST_TIMEOUT_MS = 10000;
const char* const TAR_CANDIDATES[] = {"/bin/tar", "/usr/bin/tar", nullptr};
const char* const FAKE_SECRET = "FakeSecretValue123";

TextView View(const char* text)
{
    return TextView::FromCString(text);
}

void JoinPath(char* out, size_t outBytes, const char* base, const char* suffix)
{
    const int written = snprintf(out, outBytes, "%s%s", base, suffix);
    CHECK(written > 0 && static_cast<size_t>(written) < outBytes);
}

void RemoveDirectoryRecursive(const char* path)
{
    DIR* directory = opendir(path);
    if (directory == nullptr) {
        rmdir(path);
        return;
    }
    struct dirent* entry = readdir(directory);
    while (entry != nullptr) {
        if (strcmp(entry->d_name, ".") != 0 && strcmp(entry->d_name, "..") != 0) {
            char childPath[PATH_MAX];
            const int written = snprintf(childPath, sizeof(childPath), "%s/%s", path, entry->d_name);
            if (written > 0 && static_cast<size_t>(written) < sizeof(childPath)) {
                struct stat childStat;
                if (lstat(childPath, &childStat) == 0 && S_ISDIR(childStat.st_mode)) {
                    RemoveDirectoryRecursive(childPath);
                } else {
                    unlink(childPath);
                }
            }
        }
        entry = readdir(directory);
    }
    closedir(directory);
    rmdir(path);
}

class TempDirectory {
public:
    TempDirectory() { path[0] = '\0'; }
    ~TempDirectory()
    {
        if (path[0] != '\0') {
            RemoveDirectoryRecursive(path);
        }
    }

    bool Create(const char* prefix)
    {
        char buffer[PATH_MAX];
        const int written = snprintf(buffer, sizeof(buffer), "/tmp/openwrt-mcp-%s-XXXXXX", prefix);
        if (written < 0 || static_cast<size_t>(written) >= sizeof(buffer)) {
            return false;
        }
        if (mkdtemp(buffer) == nullptr) {
            return false;
        }
        memcpy(path, buffer, strlen(buffer) + 1);
        return true;
    }

    const char* Path() const { return path; }

private:
    char path[PATH_MAX];
};

class FakeGuard : public ToolGuard {
public:
    FakeGuard(Arena& arena, const char* stateDir)
        : writePaths(arena), runPaths(arena), services(arena), ubusMethods(arena), probeTargets(arena),
          stateDirectory(stateDir), auditBuffer(arena, 8192)
    {
        grants.writePaths = &writePaths;
        grants.runPaths = &runPaths;
        grants.services = &services;
        grants.ubusMethods = &ubusMethods;
        grants.probeTargets = &probeTargets;
    }

    const ToolGrants& Grants() const override { return grants; }
    const char* StateDirectory() const override { return stateDirectory; }
    void RecordDetail(const char* toolName, TextView clientName, TextView detail) override
    {
        (void)toolName;
        (void)clientName;
        (void)auditBuffer.Append(detail);
        (void)auditBuffer.Append(View("\n"));
    }

    TextView AuditText() const { return auditBuffer.View(); }

private:
    Array<TextView> writePaths;
    Array<TextView> runPaths;
    Array<TextView> services;
    Array<TextView> ubusMethods;
    Array<TextView> probeTargets;
    ToolGrants grants;
    const char* stateDirectory;
    TextBuffer auditBuffer;
};

Status FakeBoardUbus(
    void* context,
    const char* objectName,
    const char* methodName,
    const char* argumentsJson,
    int timeoutMs,
    TextBuffer& reply)
{
    (void)argumentsJson;
    (void)timeoutMs;
    const char* boardName = static_cast<const char*>(context);
    if (strcmp(objectName, "system") == 0 && strcmp(methodName, "board") == 0) {
        CHECK(reply.Append(View("{\"board_name\":\"")).IsOk());
        CHECK(reply.Append(View(boardName)).IsOk());
        CHECK(reply.Append(View("\"}")).IsOk());
        return Status::Ok();
    }
    return Status::Fail(StatusCode::NOT_FOUND, "not found");
}

bool WriteTextFile(const char* path, const char* content)
{
    const int fd = open(path, O_WRONLY | O_CREAT | O_TRUNC | O_CLOEXEC, 0600);
    if (fd < 0) {
        return false;
    }
    const size_t length = strlen(content);
    const ssize_t written = write(fd, content, length);
    close(fd);
    return written == static_cast<ssize_t>(length);
}

bool ReadTextFile(const char* path, char* buffer, size_t bufferBytes)
{
    const int fd = open(path, O_RDONLY | O_CLOEXEC);
    if (fd < 0) {
        return false;
    }
    const ssize_t bytesRead = read(fd, buffer, bufferBytes - 1);
    close(fd);
    if (bytesRead < 0) {
        return false;
    }
    buffer[bytesRead] = '\0';
    return true;
}

bool ComputeFileSha256Hex(Arena& arena, const char* path, char (&hexOut)[65])
{
    const int fd = open(path, O_RDONLY | O_CLOEXEC);
    if (fd < 0) {
        return false;
    }
    uint8_t digest[Base::SHA256_BYTES];
    uint64_t totalBytes = 0;
    const Status status = System::HashDescriptor(fd, digest, totalBytes);
    close(fd);
    if (!status.IsOk()) {
        return false;
    }
    TextBuffer hexBuffer(arena, 64);
    if (!Base::AppendHex(hexBuffer, digest, Base::SHA256_BYTES).IsOk()) {
        return false;
    }
    memcpy(hexOut, hexBuffer.View().data, 64);
    hexOut[64] = '\0';
    return true;
}

bool CreateTarArchive(Arena& arena, const char* tarPath, const char* sourceDir, const char* archivePath)
{
    const char* const args[] = {tarPath, "-czf", archivePath, "-C", sourceDir, ".", nullptr};
    TextBuffer out(arena, 4096);
    TextBuffer err(arena, 4096);
    ProcessResult result{};
    const Status status = RunProcess(args, MonotonicMs() + TEST_TIMEOUT_MS, out, err, result);
    return status.IsOk() && result.exited && result.exitCode == 0;
}

const ToolSpec* FindBackupRestoreSpec()
{
    for (size_t index = 0; index < TOOL_COUNT; ++index) {
        if (strcmp(TOOL_CATALOG[index]->name, "backup_restore") == 0) {
            return TOOL_CATALOG[index];
        }
    }
    return nullptr;
}

}

TEST_CASE(BackupRestoreCatalogAndSchema)
{
    const ToolSpec* spec = FindBackupRestoreSpec();
    CHECK(spec != nullptr);
    if (spec == nullptr) {
        return;
    }
    CHECK(spec->risk == RiskLevel::DANGEROUS);

    Arena arena(ARENA_CHUNK, ARENA_MAX);
    JsonDocument schemaDoc;
    CHECK(schemaDoc.Parse(View(spec->inputSchema)).IsOk());
    CHECK(schemaDoc.Root().Type() == Json::JsonType::OBJECT);

    TextBuffer output(arena, OUTPUT_LIMIT);
    JsonWriter writer(output);
    JsonDocument argDoc;
    CHECK(argDoc.Parse(View("{\"x\":1}")).IsOk());
    ToolContext context = {arena, View("test"), MonotonicMs() + TEST_TIMEOUT_MS, nullptr};
    const Status unknownStatus = spec->handler(context, argDoc.Root(), writer);
    CHECK(unknownStatus.code == StatusCode::INVALID_ARGUMENT);
}

TEST_CASE(BackupRestoreRequiresGuard)
{
    const ToolSpec* spec = FindBackupRestoreSpec();
    CHECK(spec != nullptr);
    if (spec == nullptr) {
        return;
    }

    Arena arena(ARENA_CHUNK, ARENA_MAX);
    TextBuffer output(arena, OUTPUT_LIMIT);
    JsonWriter writer(output);
    JsonDocument argDoc;
    CHECK(argDoc.Parse(View(
        "{\"path\":\"/tmp/openwrt-mcp-backup/a.tar.gz\","
        "\"sha256\":\"0123456789abcdef0123456789abcdef0123456789abcdef0123456789abcdef\","
        "\"board\":\"test-board\"}")).IsOk());
    ToolContext context = {arena, View("test"), MonotonicMs() + TEST_TIMEOUT_MS, nullptr};
    const Status status = spec->handler(context, argDoc.Root(), writer);
    CHECK(status.code == StatusCode::PERMISSION_DENIED);
}

TEST_CASE(BackupRestorePreviewConfirmAndRejectReuse)
{
    const char* tarPath = FindExecutable(TAR_CANDIDATES);
    CHECK(tarPath != nullptr);
    if (tarPath == nullptr) {
        return;
    }

    TempDirectory backupDir;
    TempDirectory srcDir;
    TempDirectory targetRoot;
    TempDirectory stateDir;
    CHECK(backupDir.Create("bkp"));
    CHECK(srcDir.Create("src"));
    CHECK(targetRoot.Create("tgt"));
    CHECK(stateDir.Create("st"));

    char srcEtcConfig[PATH_MAX];
    char srcEtcDropbear[PATH_MAX];
    char tgtEtcConfig[PATH_MAX];
    JoinPath(srcEtcConfig, sizeof(srcEtcConfig), srcDir.Path(), "/etc");
    mkdir(srcEtcConfig, 0755);
    JoinPath(srcEtcConfig, sizeof(srcEtcConfig), srcDir.Path(), "/etc/config");
    mkdir(srcEtcConfig, 0755);
    JoinPath(srcEtcDropbear, sizeof(srcEtcDropbear), srcDir.Path(), "/etc/dropbear");
    mkdir(srcEtcDropbear, 0755);

    JoinPath(tgtEtcConfig, sizeof(tgtEtcConfig), targetRoot.Path(), "/etc");
    mkdir(tgtEtcConfig, 0755);
    JoinPath(tgtEtcConfig, sizeof(tgtEtcConfig), targetRoot.Path(), "/etc/config");
    mkdir(tgtEtcConfig, 0755);

    char srcNetwork[PATH_MAX];
    char srcMcp[PATH_MAX];
    char srcShadow[PATH_MAX];
    JoinPath(srcNetwork, sizeof(srcNetwork), srcDir.Path(), "/etc/config/network");
    JoinPath(srcMcp, sizeof(srcMcp), srcDir.Path(), "/etc/config/openwrt-mcp");
    JoinPath(srcShadow, sizeof(srcShadow), srcDir.Path(), "/etc/shadow");
    CHECK(WriteTextFile(srcNetwork, "config interface lan\n"));
    CHECK(WriteTextFile(srcMcp, "option token FakeSecretValue123\n"));
    CHECK(WriteTextFile(srcShadow, "root:FakeSecretValue123:0:0:99999:7:::\n"));

    char tgtNetwork[PATH_MAX];
    char tgtMcp[PATH_MAX];
    char tgtShadow[PATH_MAX];
    JoinPath(tgtNetwork, sizeof(tgtNetwork), targetRoot.Path(), "/etc/config/network");
    JoinPath(tgtMcp, sizeof(tgtMcp), targetRoot.Path(), "/etc/config/openwrt-mcp");
    JoinPath(tgtShadow, sizeof(tgtShadow), targetRoot.Path(), "/etc/shadow");
    CHECK(WriteTextFile(tgtNetwork, "old network\n"));
    CHECK(WriteTextFile(tgtMcp, "original mcp\n"));
    CHECK(WriteTextFile(tgtShadow, "original shadow\n"));

    char archivePath[PATH_MAX];
    JoinPath(archivePath, sizeof(archivePath), backupDir.Path(), "/backup-1.tar.gz");

    Arena arena(ARENA_CHUNK, ARENA_MAX);
    CHECK(CreateTarArchive(arena, tarPath, srcDir.Path(), archivePath));
    char shaHex[65];
    CHECK(ComputeFileSha256Hex(arena, archivePath, shaHex));

    FakeGuard guard(arena, stateDir.Path());
    const RestoreEnvironment env = {tarPath, backupDir.Path(), targetRoot.Path(), nullptr, FakeBoardUbus, const_cast<char*>("glinet,mt3000")};

    char argsJson[PATH_MAX + 256];
    snprintf(argsJson, sizeof(argsJson), "{\"path\":\"%s\",\"sha256\":\"%s\",\"board\":\"glinet,mt3000\"}", archivePath, shaHex);

    // 第一次调用：只返回预览
    TextBuffer previewOut(arena, OUTPUT_LIMIT);
    JsonWriter previewWriter(previewOut);
    JsonDocument previewArgDoc;
    CHECK(previewArgDoc.Parse(View(argsJson)).IsOk());
    ToolContext ctx1 = {arena, View("test"), MonotonicMs() + TEST_TIMEOUT_MS, &guard};
    CHECK(RestoreBackup(ctx1, previewArgDoc.Root(), env, previewWriter).IsOk());
    CHECK(previewWriter.Finish().IsOk());

    char fileBuf[256];
    CHECK(ReadTextFile(tgtNetwork, fileBuf, sizeof(fileBuf)));
    CHECK_TEXT("old network\n", fileBuf);

    JsonDocument previewDoc;
    CHECK(previewDoc.Parse(previewOut.View()).IsOk());
    JsonValue appliedVal;
    CHECK(previewDoc.Root().FindMember("applied", appliedVal));
    bool applied = true;
    CHECK(appliedVal.GetBool(applied) && !applied);
    JsonValue codeVal;
    CHECK(previewDoc.Root().FindMember("confirmCode", codeVal));
    TextView confirmCode;
    CHECK(codeVal.GetText(confirmCode));
    CHECK(!Tools::ContainsIgnoreCase(previewOut.View(), View(FAKE_SECRET)));

    // 第二次调用：带确认码执行恢复
    char confirmArgs[PATH_MAX + 320];
    snprintf(confirmArgs, sizeof(confirmArgs), "{\"path\":\"%s\",\"sha256\":\"%s\",\"board\":\"glinet,mt3000\",\"confirm_code\":\"%.*s\"}",
        archivePath, shaHex, static_cast<int>(confirmCode.length), confirmCode.data);

    Arena arena2(ARENA_CHUNK, ARENA_MAX);
    TextBuffer applyOut(arena2, OUTPUT_LIMIT);
    JsonWriter applyWriter(applyOut);
    JsonDocument applyArgDoc;
    CHECK(applyArgDoc.Parse(View(confirmArgs)).IsOk());
    ToolContext ctx2 = {arena2, View("test"), MonotonicMs() + TEST_TIMEOUT_MS, &guard};
    CHECK(RestoreBackup(ctx2, applyArgDoc.Root(), env, applyWriter).IsOk());
    CHECK(applyWriter.Finish().IsOk());

    CHECK(ReadTextFile(tgtNetwork, fileBuf, sizeof(fileBuf)));
    CHECK_TEXT("config interface lan\n", fileBuf);
    CHECK(ReadTextFile(tgtMcp, fileBuf, sizeof(fileBuf)));
    CHECK_TEXT("original mcp\n", fileBuf);
    CHECK(ReadTextFile(tgtShadow, fileBuf, sizeof(fileBuf)));
    CHECK_TEXT("original shadow\n", fileBuf);
    CHECK(!Tools::ContainsIgnoreCase(applyOut.View(), View(FAKE_SECRET)));
    CHECK(!Tools::ContainsIgnoreCase(guard.AuditText(), View(FAKE_SECRET)));

    // 第三次调用：同一个确认码第二次无效
    Arena arena3(ARENA_CHUNK, ARENA_MAX);
    TextBuffer reuseOut(arena3, OUTPUT_LIMIT);
    JsonWriter reuseWriter(reuseOut);
    JsonDocument reuseArgDoc;
    CHECK(reuseArgDoc.Parse(View(confirmArgs)).IsOk());
    ToolContext ctx3 = {arena3, View("test"), MonotonicMs() + TEST_TIMEOUT_MS, &guard};
    const Status reuseStatus = RestoreBackup(ctx3, reuseArgDoc.Root(), env, reuseWriter);
    CHECK(!reuseStatus.IsOk());
}

TEST_CASE(BackupRestoreRejectsMismatchAndSwappedFile)
{
    const char* tarPath = FindExecutable(TAR_CANDIDATES);
    CHECK(tarPath != nullptr);
    if (tarPath == nullptr) {
        return;
    }

    TempDirectory backupDir;
    TempDirectory srcDir;
    TempDirectory targetRoot;
    TempDirectory stateDir;
    CHECK(backupDir.Create("bkp2"));
    CHECK(srcDir.Create("src2"));
    CHECK(targetRoot.Create("tgt2"));
    CHECK(stateDir.Create("st2"));

    char srcEtcConfig[PATH_MAX];
    JoinPath(srcEtcConfig, sizeof(srcEtcConfig), srcDir.Path(), "/etc");
    mkdir(srcEtcConfig, 0755);
    JoinPath(srcEtcConfig, sizeof(srcEtcConfig), srcDir.Path(), "/etc/config");
    mkdir(srcEtcConfig, 0755);
    char srcNetwork[PATH_MAX];
    JoinPath(srcNetwork, sizeof(srcNetwork), srcDir.Path(), "/etc/config/network");
    CHECK(WriteTextFile(srcNetwork, "network v1\n"));

    char archivePath[PATH_MAX];
    JoinPath(archivePath, sizeof(archivePath), backupDir.Path(), "/backup-2.tar.gz");
    Arena arena(ARENA_CHUNK, ARENA_MAX);
    CHECK(CreateTarArchive(arena, tarPath, srcDir.Path(), archivePath));
    char shaHex[65];
    CHECK(ComputeFileSha256Hex(arena, archivePath, shaHex));

    FakeGuard guard(arena, stateDir.Path());
    const RestoreEnvironment env = {tarPath, backupDir.Path(), targetRoot.Path(), nullptr, FakeBoardUbus, const_cast<char*>("glinet,mt3000")};

    // sha256 错误
    char badShaArgs[PATH_MAX + 256];
    snprintf(badShaArgs, sizeof(badShaArgs),
        "{\"path\":\"%s\",\"sha256\":\"0000000000000000000000000000000000000000000000000000000000000000\",\"board\":\"glinet,mt3000\"}",
        archivePath);
    TextBuffer badShaOut(arena, OUTPUT_LIMIT);
    JsonWriter badShaWriter(badShaOut);
    JsonDocument badShaDoc;
    CHECK(badShaDoc.Parse(View(badShaArgs)).IsOk());
    ToolContext ctxBadSha = {arena, View("test"), MonotonicMs() + TEST_TIMEOUT_MS, &guard};
    CHECK(RestoreBackup(ctxBadSha, badShaDoc.Root(), env, badShaWriter).code == StatusCode::INVALID_ARGUMENT);

    // board 不同
    char badBoardArgs[PATH_MAX + 256];
    snprintf(badBoardArgs, sizeof(badBoardArgs),
        "{\"path\":\"%s\",\"sha256\":\"%s\",\"board\":\"other-board\"}",
        archivePath, shaHex);
    TextBuffer badBoardOut(arena, OUTPUT_LIMIT);
    JsonWriter badBoardWriter(badBoardOut);
    JsonDocument badBoardDoc;
    CHECK(badBoardDoc.Parse(View(badBoardArgs)).IsOk());
    ToolContext ctxBadBoard = {arena, View("test"), MonotonicMs() + TEST_TIMEOUT_MS, &guard};
    CHECK(RestoreBackup(ctxBadBoard, badBoardDoc.Root(), env, badBoardWriter).code == StatusCode::INVALID_ARGUMENT);

    // 预览后替换备份文件再确认，应拒绝
    char goodArgs[PATH_MAX + 256];
    snprintf(goodArgs, sizeof(goodArgs), "{\"path\":\"%s\",\"sha256\":\"%s\",\"board\":\"glinet,mt3000\"}", archivePath, shaHex);
    TextBuffer previewOut(arena, OUTPUT_LIMIT);
    JsonWriter previewWriter(previewOut);
    JsonDocument previewDoc;
    CHECK(previewDoc.Parse(View(goodArgs)).IsOk());
    ToolContext ctxPrev = {arena, View("test"), MonotonicMs() + TEST_TIMEOUT_MS, &guard};
    CHECK(RestoreBackup(ctxPrev, previewDoc.Root(), env, previewWriter).IsOk());
    CHECK(previewWriter.Finish().IsOk());

    JsonDocument parsedPreview;
    CHECK(parsedPreview.Parse(previewOut.View()).IsOk());
    JsonValue codeVal;
    CHECK(parsedPreview.Root().FindMember("confirmCode", codeVal));
    TextView confirmCode;
    CHECK(codeVal.GetText(confirmCode));

    CHECK(WriteTextFile(srcNetwork, "network v2\n"));
    CHECK(CreateTarArchive(arena, tarPath, srcDir.Path(), archivePath));

    char confirmArgs[PATH_MAX + 320];
    snprintf(confirmArgs, sizeof(confirmArgs),
        "{\"path\":\"%s\",\"sha256\":\"%s\",\"board\":\"glinet,mt3000\",\"confirm_code\":\"%.*s\"}",
        archivePath, shaHex, static_cast<int>(confirmCode.length), confirmCode.data);
    TextBuffer swapOut(arena, OUTPUT_LIMIT);
    JsonWriter swapWriter(swapOut);
    JsonDocument swapDoc;
    CHECK(swapDoc.Parse(View(confirmArgs)).IsOk());
    ToolContext ctxSwap = {arena, View("test"), MonotonicMs() + TEST_TIMEOUT_MS, &guard};
    CHECK(RestoreBackup(ctxSwap, swapDoc.Root(), env, swapWriter).code == StatusCode::INVALID_ARGUMENT);
}

TEST_CASE(BackupRestoreSkipsSymlinksAndRollsBackOnWriteFailure)
{
    const char* tarPath = FindExecutable(TAR_CANDIDATES);
    CHECK(tarPath != nullptr);
    if (tarPath == nullptr) {
        return;
    }

    TempDirectory backupDir;
    TempDirectory srcDir;
    TempDirectory targetRoot;
    TempDirectory stateDir;
    TempDirectory outsideDir;
    CHECK(backupDir.Create("bkp3"));
    CHECK(srcDir.Create("src3"));
    CHECK(targetRoot.Create("tgt3"));
    CHECK(stateDir.Create("st3"));
    CHECK(outsideDir.Create("out3"));

    char outsideFile[PATH_MAX];
    JoinPath(outsideFile, sizeof(outsideFile), outsideDir.Path(), "/outside.txt");
    CHECK(WriteTextFile(outsideFile, "untouched\n"));

    char srcEtcConfig[PATH_MAX];
    JoinPath(srcEtcConfig, sizeof(srcEtcConfig), srcDir.Path(), "/etc");
    mkdir(srcEtcConfig, 0755);
    JoinPath(srcEtcConfig, sizeof(srcEtcConfig), srcDir.Path(), "/etc/config");
    mkdir(srcEtcConfig, 0755);

    char srcA[PATH_MAX];
    char srcB[PATH_MAX];
    char srcLink[PATH_MAX];
    JoinPath(srcA, sizeof(srcA), srcDir.Path(), "/etc/config/a");
    JoinPath(srcB, sizeof(srcB), srcDir.Path(), "/etc/config/b");
    JoinPath(srcLink, sizeof(srcLink), srcDir.Path(), "/etc/config/link");
    CHECK(WriteTextFile(srcA, "new a\n"));
    CHECK(WriteTextFile(srcB, "new b\n"));
    CHECK(symlink(outsideFile, srcLink) == 0);

    char tgtEtcConfig[PATH_MAX];
    JoinPath(tgtEtcConfig, sizeof(tgtEtcConfig), targetRoot.Path(), "/etc");
    mkdir(tgtEtcConfig, 0755);
    JoinPath(tgtEtcConfig, sizeof(tgtEtcConfig), targetRoot.Path(), "/etc/config");
    mkdir(tgtEtcConfig, 0755);

    char tgtA[PATH_MAX];
    char tgtBDir[PATH_MAX];
    JoinPath(tgtA, sizeof(tgtA), targetRoot.Path(), "/etc/config/a");
    JoinPath(tgtBDir, sizeof(tgtBDir), targetRoot.Path(), "/etc/config/b");
    CHECK(WriteTextFile(tgtA, "original a\n"));
    // 用同名目录作为第二个目标，使写入必然失败从而触发回滚
    CHECK(mkdir(tgtBDir, 0755) == 0);

    char archivePath[PATH_MAX];
    JoinPath(archivePath, sizeof(archivePath), backupDir.Path(), "/backup-3.tar.gz");
    Arena arena(ARENA_CHUNK, ARENA_MAX);
    CHECK(CreateTarArchive(arena, tarPath, srcDir.Path(), archivePath));
    char shaHex[65];
    CHECK(ComputeFileSha256Hex(arena, archivePath, shaHex));

    FakeGuard guard(arena, stateDir.Path());
    const RestoreEnvironment env = {tarPath, backupDir.Path(), targetRoot.Path(), nullptr, FakeBoardUbus, const_cast<char*>("glinet,mt3000")};

    char argsJson[PATH_MAX + 256];
    snprintf(argsJson, sizeof(argsJson), "{\"path\":\"%s\",\"sha256\":\"%s\",\"board\":\"glinet,mt3000\"}", archivePath, shaHex);
    TextBuffer previewOut(arena, OUTPUT_LIMIT);
    JsonWriter previewWriter(previewOut);
    JsonDocument previewDoc;
    CHECK(previewDoc.Parse(View(argsJson)).IsOk());
    ToolContext ctx1 = {arena, View("test"), MonotonicMs() + TEST_TIMEOUT_MS, &guard};
    CHECK(RestoreBackup(ctx1, previewDoc.Root(), env, previewWriter).IsOk());
    CHECK(previewWriter.Finish().IsOk());

    JsonDocument parsedPreview;
    CHECK(parsedPreview.Parse(previewOut.View()).IsOk());
    JsonValue codeVal;
    CHECK(parsedPreview.Root().FindMember("confirmCode", codeVal));
    TextView confirmCode;
    CHECK(codeVal.GetText(confirmCode));

    char confirmArgs[PATH_MAX + 320];
    snprintf(confirmArgs, sizeof(confirmArgs),
        "{\"path\":\"%s\",\"sha256\":\"%s\",\"board\":\"glinet,mt3000\",\"confirm_code\":\"%.*s\"}",
        archivePath, shaHex, static_cast<int>(confirmCode.length), confirmCode.data);

    Arena arena2(ARENA_CHUNK, ARENA_MAX);
    TextBuffer applyOut(arena2, OUTPUT_LIMIT);
    JsonWriter applyWriter(applyOut);
    JsonDocument applyDoc;
    CHECK(applyDoc.Parse(View(confirmArgs)).IsOk());
    ToolContext ctx2 = {arena2, View("test"), MonotonicMs() + TEST_TIMEOUT_MS, &guard};
    const Status applyStatus = RestoreBackup(ctx2, applyDoc.Root(), env, applyWriter);
    CHECK(applyStatus.code == StatusCode::UNAVAILABLE);

    char buf[64];
    CHECK(ReadTextFile(tgtA, buf, sizeof(buf)));
    CHECK_TEXT("original a\n", buf);
    CHECK(ReadTextFile(outsideFile, buf, sizeof(buf)));
    CHECK_TEXT("untouched\n", buf);
}

TEST_CASE(BackupRestoreRejectsFifoSkipsShebangAndSymlinkParent)
{
    const char* tarPath = FindExecutable(TAR_CANDIDATES);
    CHECK(tarPath != nullptr);
    if (tarPath == nullptr) {
        return;
    }

    TempDirectory backupDir;
    TempDirectory srcDir;
    TempDirectory targetRoot;
    TempDirectory stateDir;
    TempDirectory outsideDir;
    CHECK(backupDir.Create("bkp4"));
    CHECK(srcDir.Create("src4"));
    CHECK(targetRoot.Create("tgt4"));
    CHECK(stateDir.Create("st4"));
    CHECK(outsideDir.Create("out4"));

    char outsideFile[PATH_MAX];
    JoinPath(outsideFile, sizeof(outsideFile), outsideDir.Path(), "/secret.txt");
    CHECK(WriteTextFile(outsideFile, "untouched\n"));

    char srcEtc[PATH_MAX];
    JoinPath(srcEtc, sizeof(srcEtc), srcDir.Path(), "/etc");
    mkdir(srcEtc, 0755);
    char srcEtcSub[PATH_MAX];
    JoinPath(srcEtcSub, sizeof(srcEtcSub), srcDir.Path(), "/etc/sub");
    mkdir(srcEtcSub, 0755);

    char srcFifo[PATH_MAX];
    JoinPath(srcFifo, sizeof(srcFifo), srcDir.Path(), "/etc/myfifo");
    CHECK(mkfifo(srcFifo, 0600) == 0);

    char srcFoo[PATH_MAX];
    JoinPath(srcFoo, sizeof(srcFoo), srcDir.Path(), "/etc/foo");
    CHECK(WriteTextFile(srcFoo, "#!/bin/sh\necho hi\n"));

    char srcSubFile[PATH_MAX];
    JoinPath(srcSubFile, sizeof(srcSubFile), srcDir.Path(), "/etc/sub/secret.txt");
    CHECK(WriteTextFile(srcSubFile, "overwritten\n"));

    char tgtEtc[PATH_MAX];
    JoinPath(tgtEtc, sizeof(tgtEtc), targetRoot.Path(), "/etc");
    mkdir(tgtEtc, 0755);
    char tgtSubLink[PATH_MAX];
    JoinPath(tgtSubLink, sizeof(tgtSubLink), targetRoot.Path(), "/etc/sub");
    CHECK(symlink(outsideDir.Path(), tgtSubLink) == 0);

    char archivePath[PATH_MAX];
    JoinPath(archivePath, sizeof(archivePath), backupDir.Path(), "/backup-4.tar.gz");
    Arena arena(ARENA_CHUNK, ARENA_MAX);
    CHECK(CreateTarArchive(arena, tarPath, srcDir.Path(), archivePath));
    char shaHex[65];
    CHECK(ComputeFileSha256Hex(arena, archivePath, shaHex));

    FakeGuard guard(arena, stateDir.Path());
    const RestoreEnvironment env = {tarPath, backupDir.Path(), targetRoot.Path(), nullptr, FakeBoardUbus, const_cast<char*>("glinet,mt3000")};

    char argsJson[PATH_MAX + 256];
    snprintf(argsJson, sizeof(argsJson), "{\"path\":\"%s\",\"sha256\":\"%s\",\"board\":\"glinet,mt3000\"}", archivePath, shaHex);
    TextBuffer previewOut(arena, OUTPUT_LIMIT);
    JsonWriter previewWriter(previewOut);
    JsonDocument previewDoc;
    CHECK(previewDoc.Parse(View(argsJson)).IsOk());
    ToolContext ctx1 = {arena, View("test"), MonotonicMs() + TEST_TIMEOUT_MS, &guard};
    CHECK(RestoreBackup(ctx1, previewDoc.Root(), env, previewWriter).IsOk());
    CHECK(previewWriter.Finish().IsOk());

    JsonDocument parsedPreview;
    CHECK(parsedPreview.Parse(previewOut.View()).IsOk());
    JsonValue codeVal;
    CHECK(parsedPreview.Root().FindMember("confirmCode", codeVal));
    TextView confirmCode;
    CHECK(codeVal.GetText(confirmCode));

    char confirmArgs[PATH_MAX + 320];
    snprintf(confirmArgs, sizeof(confirmArgs),
        "{\"path\":\"%s\",\"sha256\":\"%s\",\"board\":\"glinet,mt3000\",\"confirm_code\":\"%.*s\"}",
        archivePath, shaHex, static_cast<int>(confirmCode.length), confirmCode.data);

    Arena arena2(ARENA_CHUNK, ARENA_MAX);
    TextBuffer applyOut(arena2, OUTPUT_LIMIT);
    JsonWriter applyWriter(applyOut);
    JsonDocument applyDoc;
    CHECK(applyDoc.Parse(View(confirmArgs)).IsOk());
    ToolContext ctx2 = {arena2, View("test"), MonotonicMs() + TEST_TIMEOUT_MS, &guard};
    const Status applyStatus = RestoreBackup(ctx2, applyDoc.Root(), env, applyWriter);
    CHECK(applyStatus.code == StatusCode::INVALID_ARGUMENT);

    char buf[64];
    CHECK(ReadTextFile(outsideFile, buf, sizeof(buf)));
    CHECK_TEXT("untouched\n", buf);
}

TEST_CASE(BackupRestoreChecksUciPendingAndCreatesSnapshot)
{
    const char* tarPath = FindExecutable(TAR_CANDIDATES);
    CHECK(tarPath != nullptr);
    if (tarPath == nullptr) {
        return;
    }

    TempDirectory backupDir;
    TempDirectory srcDir;
    TempDirectory targetRoot;
    TempDirectory stateDir;
    TempDirectory snapDir;
    CHECK(backupDir.Create("bkp5"));
    CHECK(srcDir.Create("src5"));
    CHECK(targetRoot.Create("tgt5"));
    CHECK(stateDir.Create("st5"));
    CHECK(snapDir.Create("snp5"));

    char srcEtc[PATH_MAX];
    JoinPath(srcEtc, sizeof(srcEtc), srcDir.Path(), "/etc");
    mkdir(srcEtc, 0755);
    JoinPath(srcEtc, sizeof(srcEtc), srcDir.Path(), "/etc/config");
    mkdir(srcEtc, 0755);
    char srcNetwork[PATH_MAX];
    JoinPath(srcNetwork, sizeof(srcNetwork), srcDir.Path(), "/etc/config/network");
    CHECK(WriteTextFile(srcNetwork, "new network\n"));

    char tgtEtc[PATH_MAX];
    JoinPath(tgtEtc, sizeof(tgtEtc), targetRoot.Path(), "/etc");
    mkdir(tgtEtc, 0755);
    JoinPath(tgtEtc, sizeof(tgtEtc), targetRoot.Path(), "/etc/config");
    mkdir(tgtEtc, 0755);
    char tgtNetwork[PATH_MAX];
    JoinPath(tgtNetwork, sizeof(tgtNetwork), targetRoot.Path(), "/etc/config/network");
    CHECK(WriteTextFile(tgtNetwork, "old network\n"));

    char archivePath[PATH_MAX];
    JoinPath(archivePath, sizeof(archivePath), backupDir.Path(), "/backup-5.tar.gz");
    Arena arena(ARENA_CHUNK, ARENA_MAX);
    CHECK(CreateTarArchive(arena, tarPath, srcDir.Path(), archivePath));
    char shaHex[65];
    CHECK(ComputeFileSha256Hex(arena, archivePath, shaHex));

    FakeGuard guard(arena, stateDir.Path());
    const RestoreEnvironment env = {tarPath, backupDir.Path(), targetRoot.Path(), snapDir.Path(), FakeBoardUbus, const_cast<char*>("glinet,mt3000")};

    // 未过期的 uci-pending 应拒绝
    char pendingPath[PATH_MAX];
    JoinPath(pendingPath, sizeof(pendingPath), stateDir.Path(), "/uci-pending");
    char pendingJson[128];
    snprintf(pendingJson, sizeof(pendingJson), "{\"expiresAtMs\":%lld}", static_cast<long long>(MonotonicMs() + 60000));
    CHECK(WriteTextFile(pendingPath, pendingJson));

    char argsJson[PATH_MAX + 256];
    snprintf(argsJson, sizeof(argsJson), "{\"path\":\"%s\",\"sha256\":\"%s\",\"board\":\"glinet,mt3000\"}", archivePath, shaHex);
    TextBuffer blockedOut(arena, OUTPUT_LIMIT);
    JsonWriter blockedWriter(blockedOut);
    JsonDocument blockedDoc;
    CHECK(blockedDoc.Parse(View(argsJson)).IsOk());
    ToolContext ctxBlocked = {arena, View("test"), MonotonicMs() + TEST_TIMEOUT_MS, &guard};
    CHECK(RestoreBackup(ctxBlocked, blockedDoc.Root(), env, blockedWriter).code == StatusCode::UNAVAILABLE);

    // 过期的 uci-pending 应允许
    snprintf(pendingJson, sizeof(pendingJson), "{\"expiresAtMs\":%lld}", static_cast<long long>(MonotonicMs() - 60000));
    CHECK(WriteTextFile(pendingPath, pendingJson));

    TextBuffer previewOut(arena, OUTPUT_LIMIT);
    JsonWriter previewWriter(previewOut);
    JsonDocument previewDoc;
    CHECK(previewDoc.Parse(View(argsJson)).IsOk());
    ToolContext ctxPrev = {arena, View("test"), MonotonicMs() + TEST_TIMEOUT_MS, &guard};
    CHECK(RestoreBackup(ctxPrev, previewDoc.Root(), env, previewWriter).IsOk());
    CHECK(previewWriter.Finish().IsOk());

    JsonDocument parsedPreview;
    CHECK(parsedPreview.Parse(previewOut.View()).IsOk());
    JsonValue codeVal;
    CHECK(parsedPreview.Root().FindMember("confirmCode", codeVal));
    TextView confirmCode;
    CHECK(codeVal.GetText(confirmCode));

    char confirmArgs[PATH_MAX + 320];
    snprintf(confirmArgs, sizeof(confirmArgs),
        "{\"path\":\"%s\",\"sha256\":\"%s\",\"board\":\"glinet,mt3000\",\"confirm_code\":\"%.*s\"}",
        archivePath, shaHex, static_cast<int>(confirmCode.length), confirmCode.data);

    Arena arena2(ARENA_CHUNK, ARENA_MAX);
    TextBuffer applyOut(arena2, OUTPUT_LIMIT);
    JsonWriter applyWriter(applyOut);
    JsonDocument applyDoc;
    CHECK(applyDoc.Parse(View(confirmArgs)).IsOk());
    ToolContext ctxApply = {arena2, View("test"), MonotonicMs() + TEST_TIMEOUT_MS, &guard};
    CHECK(RestoreBackup(ctxApply, applyDoc.Root(), env, applyWriter).IsOk());
    CHECK(applyWriter.Finish().IsOk());

    JsonDocument applyRes;
    CHECK(applyRes.Parse(applyOut.View()).IsOk());
    JsonValue snapIdVal;
    CHECK(applyRes.Root().FindMember("snapshotId", snapIdVal));
    TextView snapId;
    CHECK(snapIdVal.GetText(snapId));

    char snapNetwork[PATH_MAX];
    const int snapWritten = snprintf(snapNetwork, sizeof(snapNetwork), "%s/%.*s/network", snapDir.Path(), static_cast<int>(snapId.length), snapId.data);
    CHECK(snapWritten > 0 && static_cast<size_t>(snapWritten) < sizeof(snapNetwork));
    char buf[64];
    CHECK(ReadTextFile(snapNetwork, buf, sizeof(buf)));
    CHECK_TEXT("old network\n", buf);
}

TEST_CASE(BackupRestoreHandlesMoreThanEightMegabytesTotal)
{
    const char* tarPath = FindExecutable(TAR_CANDIDATES);
    CHECK(tarPath != nullptr);
    if (tarPath == nullptr) {
        return;
    }

    TempDirectory backupDir;
    TempDirectory srcDir;
    TempDirectory targetRoot;
    TempDirectory stateDir;
    CHECK(backupDir.Create("bkp6"));
    CHECK(srcDir.Create("src6"));
    CHECK(targetRoot.Create("tgt6"));
    CHECK(stateDir.Create("st6"));

    char srcEtc[PATH_MAX];
    JoinPath(srcEtc, sizeof(srcEtc), srcDir.Path(), "/etc");
    mkdir(srcEtc, 0755);
    char tgtEtc[PATH_MAX];
    JoinPath(tgtEtc, sizeof(tgtEtc), targetRoot.Path(), "/etc");
    mkdir(tgtEtc, 0755);

    const size_t threeMb = 3 * 1024 * 1024;
    char* bigBuf = static_cast<char*>(malloc(threeMb));
    CHECK(bigBuf != nullptr);
    if (bigBuf == nullptr) {
        return;
    }
    memset(bigBuf, 'A', threeMb);

    for (int fileIndex = 0; fileIndex < 4; ++fileIndex) {
        char filePath[PATH_MAX];
        const int fileWritten = snprintf(filePath, sizeof(filePath), "%s/etc/big%d", srcDir.Path(), fileIndex);
        CHECK(fileWritten > 0 && static_cast<size_t>(fileWritten) < sizeof(filePath));
        const int fd = open(filePath, O_WRONLY | O_CREAT | O_TRUNC | O_CLOEXEC, 0600);
        CHECK(fd >= 0);
        if (fd >= 0) {
            const ssize_t written = write(fd, bigBuf, threeMb);
            CHECK(written == static_cast<ssize_t>(threeMb));
            close(fd);
        }
    }
    free(bigBuf);

    char archivePath[PATH_MAX];
    JoinPath(archivePath, sizeof(archivePath), backupDir.Path(), "/backup-6.tar.gz");
    Arena arena(ARENA_CHUNK, ARENA_MAX);
    CHECK(CreateTarArchive(arena, tarPath, srcDir.Path(), archivePath));
    char shaHex[65];
    CHECK(ComputeFileSha256Hex(arena, archivePath, shaHex));

    FakeGuard guard(arena, stateDir.Path());
    const RestoreEnvironment env = {tarPath, backupDir.Path(), targetRoot.Path(), nullptr, FakeBoardUbus, const_cast<char*>("glinet,mt3000")};

    char argsJson[PATH_MAX + 256];
    snprintf(argsJson, sizeof(argsJson), "{\"path\":\"%s\",\"sha256\":\"%s\",\"board\":\"glinet,mt3000\"}", archivePath, shaHex);
    TextBuffer previewOut(arena, OUTPUT_LIMIT);
    JsonWriter previewWriter(previewOut);
    JsonDocument previewDoc;
    CHECK(previewDoc.Parse(View(argsJson)).IsOk());
    ToolContext ctxPrev = {arena, View("test"), MonotonicMs() + TEST_TIMEOUT_MS, &guard};
    CHECK(RestoreBackup(ctxPrev, previewDoc.Root(), env, previewWriter).IsOk());
    CHECK(previewWriter.Finish().IsOk());

    JsonDocument parsedPreview;
    CHECK(parsedPreview.Parse(previewOut.View()).IsOk());
    JsonValue codeVal;
    CHECK(parsedPreview.Root().FindMember("confirmCode", codeVal));
    TextView confirmCode;
    CHECK(codeVal.GetText(confirmCode));

    char confirmArgs[PATH_MAX + 320];
    snprintf(confirmArgs, sizeof(confirmArgs),
        "{\"path\":\"%s\",\"sha256\":\"%s\",\"board\":\"glinet,mt3000\",\"confirm_code\":\"%.*s\"}",
        archivePath, shaHex, static_cast<int>(confirmCode.length), confirmCode.data);

    Arena arena2(ARENA_CHUNK, ARENA_MAX);
    TextBuffer applyOut(arena2, OUTPUT_LIMIT);
    JsonWriter applyWriter(applyOut);
    JsonDocument applyDoc;
    CHECK(applyDoc.Parse(View(confirmArgs)).IsOk());
    ToolContext ctxApply = {arena2, View("test"), MonotonicMs() + TEST_TIMEOUT_MS, &guard};
    CHECK(RestoreBackup(ctxApply, applyDoc.Root(), env, applyWriter).IsOk());
    CHECK(applyWriter.Finish().IsOk());

    JsonDocument applyRes;
    CHECK(applyRes.Parse(applyOut.View()).IsOk());
    JsonValue restoredVal;
    CHECK(applyRes.Root().FindMember("restoredCount", restoredVal));
    int64_t restoredCount = 0;
    CHECK(restoredVal.GetInt64(restoredCount));
    CHECK_INT(4, restoredCount);
}
