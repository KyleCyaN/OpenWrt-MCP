// backup_create 工具的单元测试。
// SPDX-License-Identifier: GPL-3.0-only

#include "Support/TestFramework.h"

#include "Base/Arena.h"
#include "Base/Sha256.h"
#include "Base/Status.h"
#include "Base/TextBuffer.h"
#include "Base/TextView.h"
#include "Json/JsonValue.h"
#include "Json/JsonWriter.h"
#include "Policy/ToolGuard.h"
#include "System/Clock.h"
#include "Tools/Tool.h"

#include <dirent.h>
#include <errno.h>
#include <fcntl.h>
#include <limits.h>
#include <stddef.h>
#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/stat.h>
#include <unistd.h>

namespace Tools::BackupCreate {
extern const Tools::ToolSpec SPEC;
Base::Status CreateBackup(Tools::ToolContext& context, const Json::JsonValue& arguments, const char* sysupgradePath, const char* backupDirectory, Json::JsonWriter& result);
}

using Base::Arena;
using Base::Status;
using Base::StatusCode;
using Base::TextBuffer;
using Base::TextView;
using Json::JsonDocument;
using Json::JsonValue;
using Json::JsonWriter;
using System::MonotonicMs;
using Tools::RiskLevel;
using Tools::ToolContext;
using Tools::ToolSpec;

namespace {

const size_t DEFAULT_CHUNK_BYTES = 1024;
const size_t DEFAULT_MAX_BYTES = 1048576;
const size_t OUTPUT_LIMIT = 262144;
const int64_t TEST_TIMEOUT_MS = 10000;

class FakeGuard final : public Policy::ToolGuard {
public:
    explicit FakeGuard(const char* stateDir)
    {
        stateDirectory = stateDir;
        grants = {nullptr, nullptr, nullptr, nullptr, nullptr};
        auditText[0] = '\0';
    }

    const Policy::ToolGrants& Grants() const override
    {
        return grants;
    }

    const char* StateDirectory() const override
    {
        return stateDirectory;
    }

    void RecordDetail(const char* /*toolName*/, TextView /*clientName*/, TextView detail) override
    {
        const size_t copyLen = detail.length < sizeof(auditText) - 1 ? detail.length : sizeof(auditText) - 1;
        if (copyLen > 0) {
            memcpy(auditText, detail.data, copyLen);
        }
        auditText[copyLen] = '\0';
    }

private:
    const char* stateDirectory;
    Policy::ToolGrants grants;
    char auditText[256];
};

TextView View(const char* text)
{
    return TextView::FromCString(text);
}

const ToolSpec* FindSpecByName(const char* name)
{
    for (size_t index = 0; index < Tools::TOOL_COUNT; ++index) {
        if (strcmp(Tools::TOOL_CATALOG[index]->name, name) == 0) {
            return Tools::TOOL_CATALOG[index];
        }
    }
    return nullptr;
}

void RemoveDirectoryRecursive(const char* path)
{
    DIR* dirHandle = opendir(path);
    if (dirHandle != nullptr) {
        while (true) {
            struct dirent* entry = readdir(dirHandle);
            if (entry == nullptr) {
                break;
            }
            if (strcmp(entry->d_name, ".") == 0 || strcmp(entry->d_name, "..") == 0) {
                continue;
            }
            char child[PATH_MAX];
            const int written = snprintf(child, sizeof(child), "%s/%s", path, entry->d_name);
            if (written > 0 && static_cast<size_t>(written) < sizeof(child)) {
                struct stat childStat;
                if (lstat(child, &childStat) == 0 && S_ISDIR(childStat.st_mode)) {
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

bool WriteExecutableScript(const char* path, const char* content)
{
    const int fd = open(path, O_WRONLY | O_CREAT | O_TRUNC | O_CLOEXEC, 0700);
    if (fd < 0) {
        return false;
    }
    const size_t length = strlen(content);
    const ssize_t written = write(fd, content, length);
    close(fd);
    return written == static_cast<ssize_t>(length);
}

size_t CountFilesInDirectory(const char* directory)
{
    DIR* dirHandle = opendir(directory);
    if (dirHandle == nullptr) {
        return 0;
    }
    size_t count = 0;
    while (true) {
        struct dirent* entry = readdir(dirHandle);
        if (entry == nullptr) {
            break;
        }
        if (strcmp(entry->d_name, ".") == 0 || strcmp(entry->d_name, "..") == 0) {
            continue;
        }
        ++count;
    }
    closedir(dirHandle);
    return count;
}

} // namespace

TEST_CASE(BackupCreateCatalogAndSchema)
{
    const ToolSpec* spec = FindSpecByName("backup_create");
    CHECK(spec != nullptr);
    if (spec == nullptr) {
        return;
    }
    CHECK(spec->risk == RiskLevel::RECOVERABLE);

    JsonDocument schemaDoc;
    CHECK(schemaDoc.Parse(View(spec->inputSchema)).IsOk());
    CHECK(schemaDoc.Root().Type() == Json::JsonType::OBJECT);
}

TEST_CASE(BackupCreateRejectsUnknownArgumentAndMissingGuard)
{
    Arena arena(DEFAULT_CHUNK_BYTES, DEFAULT_MAX_BYTES);
    TextBuffer output(arena, OUTPUT_LIMIT);
    JsonDocument argDoc;
    CHECK(argDoc.Parse(View("{\"x\":1}")).IsOk());
    ToolContext noGuardContext = {arena, View("test-client"), MonotonicMs() + TEST_TIMEOUT_MS, nullptr};
    JsonWriter writer(output);
    const Status unknownStatus = Tools::BackupCreate::SPEC.handler(noGuardContext, argDoc.Root(), writer);
    CHECK(unknownStatus.code == StatusCode::INVALID_ARGUMENT);

    JsonDocument emptyDoc;
    CHECK(emptyDoc.Parse(View("{}")).IsOk());
    TextBuffer output2(arena, OUTPUT_LIMIT);
    JsonWriter writer2(output2);
    const Status noGuardStatus = Tools::BackupCreate::SPEC.handler(noGuardContext, emptyDoc.Root(), writer2);
    CHECK(noGuardStatus.code == StatusCode::PERMISSION_DENIED);
}

TEST_CASE(BackupCreateCreatesVerifiedArchive)
{
    char tempDir[] = "/tmp/openwrt-mcp-backup-test-XXXXXX";
    CHECK(mkdtemp(tempDir) != nullptr);

    char scriptPath[PATH_MAX];
    const int scriptWritten = snprintf(scriptPath, sizeof(scriptPath), "%s/fake-sysupgrade.sh", tempDir);
    CHECK(scriptWritten > 0 && static_cast<size_t>(scriptWritten) < sizeof(scriptPath));
    CHECK(WriteExecutableScript(scriptPath, "#!/bin/sh\nprintf 'backup-payload' > \"$2\"\n"));

    char backupDir[PATH_MAX];
    const int dirWritten = snprintf(backupDir, sizeof(backupDir), "%s/backups", tempDir);
    CHECK(dirWritten > 0 && static_cast<size_t>(dirWritten) < sizeof(backupDir));

    Arena arena(DEFAULT_CHUNK_BYTES, DEFAULT_MAX_BYTES);
    TextBuffer output(arena, OUTPUT_LIMIT);
    JsonDocument argDoc;
    CHECK(argDoc.Parse(View("{}")).IsOk());
    FakeGuard guard(tempDir);
    ToolContext context = {arena, View("test-client"), MonotonicMs() + TEST_TIMEOUT_MS, &guard};
    JsonWriter writer(output);

    const Status status = Tools::BackupCreate::CreateBackup(context, argDoc.Root(), scriptPath, backupDir, writer);
    CHECK(status.IsOk());
    CHECK(writer.Finish().IsOk());

    JsonDocument resultDoc;
    CHECK(resultDoc.Parse(output.View()).IsOk());
    JsonValue root = resultDoc.Root();
    JsonValue pathVal;
    JsonValue sizeVal;
    JsonValue shaVal;
    JsonValue noticeVal;
    CHECK(root.FindMember("path", pathVal));
    CHECK(root.FindMember("sizeBytes", sizeVal));
    CHECK(root.FindMember("sha256", shaVal));
    CHECK(root.FindMember("notice", noticeVal));

    int64_t sizeBytes = 0;
    CHECK(sizeVal.GetInt64(sizeBytes));
    CHECK_INT(14, sizeBytes);

    TextView pathView = View("");
    CHECK(pathVal.GetText(pathView));
    char pathBuf[PATH_MAX];
    CHECK(pathView.length < sizeof(pathBuf));
    memcpy(pathBuf, pathView.data, pathView.length);
    pathBuf[pathView.length] = '\0';

    struct stat fileStat;
    CHECK(lstat(pathBuf, &fileStat) == 0);
    CHECK_UINT(0600, static_cast<uint64_t>(fileStat.st_mode & 0777));

    Base::Sha256 hasher;
    hasher.Update("backup-payload", 14);
    uint8_t digest[Base::SHA256_BYTES];
    hasher.Finish(digest);
    TextBuffer expectedHex(arena, Base::SHA256_BYTES * 2 + 1);
    CHECK(Base::AppendHex(expectedHex, digest, Base::SHA256_BYTES).IsOk());

    TextView shaView = View("");
    CHECK(shaVal.GetText(shaView));
    CHECK(shaView.Equals(expectedHex.View()));

    RemoveDirectoryRecursive(tempDir);
}

TEST_CASE(BackupCreateCleansUpOnFailureAndRejectsBadDir)
{
    char tempDir[] = "/tmp/openwrt-mcp-backup-fail-XXXXXX";
    CHECK(mkdtemp(tempDir) != nullptr);

    char failScript[PATH_MAX];
    const int scriptWritten = snprintf(failScript, sizeof(failScript), "%s/fail-sysupgrade.sh", tempDir);
    CHECK(scriptWritten > 0 && static_cast<size_t>(scriptWritten) < sizeof(failScript));
    CHECK(WriteExecutableScript(failScript, "#!/bin/sh\nexit 1\n"));

    char backupDir[PATH_MAX];
    const int dirWritten = snprintf(backupDir, sizeof(backupDir), "%s/backups", tempDir);
    CHECK(dirWritten > 0 && static_cast<size_t>(dirWritten) < sizeof(backupDir));

    Arena arena(DEFAULT_CHUNK_BYTES, DEFAULT_MAX_BYTES);
    TextBuffer output(arena, OUTPUT_LIMIT);
    JsonDocument argDoc;
    CHECK(argDoc.Parse(View("{}")).IsOk());
    FakeGuard guard(tempDir);
    ToolContext context = {arena, View("test-client"), MonotonicMs() + TEST_TIMEOUT_MS, &guard};
    JsonWriter writer(output);

    const Status failStatus = Tools::BackupCreate::CreateBackup(context, argDoc.Root(), failScript, backupDir, writer);
    CHECK(failStatus.code == StatusCode::UNAVAILABLE);
    CHECK_UINT(0, CountFilesInDirectory(backupDir));

    CHECK(chmod(backupDir, 0777) == 0);
    TextBuffer output2(arena, OUTPUT_LIMIT);
    JsonWriter writer2(output2);
    const Status badDirStatus = Tools::BackupCreate::CreateBackup(context, argDoc.Root(), failScript, backupDir, writer2);
    CHECK(badDirStatus.code == StatusCode::PERMISSION_DENIED);

    RemoveDirectoryRecursive(tempDir);
}

TEST_CASE(BackupCreatePrunesOldBackupsAndKeepsUnrelatedFiles)
{
    char tempDir[] = "/tmp/openwrt-mcp-backup-prune-XXXXXX";
    CHECK(mkdtemp(tempDir) != nullptr);

    char scriptPath[PATH_MAX];
    const int scriptWritten = snprintf(scriptPath, sizeof(scriptPath), "%s/ok-sysupgrade.sh", tempDir);
    CHECK(scriptWritten > 0 && static_cast<size_t>(scriptWritten) < sizeof(scriptPath));
    CHECK(WriteExecutableScript(scriptPath, "#!/bin/sh\nprintf 'data' > \"$2\"\n"));

    char backupDir[PATH_MAX];
    const int dirWritten = snprintf(backupDir, sizeof(backupDir), "%s/backups", tempDir);
    CHECK(dirWritten > 0 && static_cast<size_t>(dirWritten) < sizeof(backupDir));
    CHECK(mkdir(backupDir, 0700) == 0);

    char unrelatedFile[PATH_MAX];
    const int unrelatedWritten = snprintf(unrelatedFile, sizeof(unrelatedFile), "%s/keep-me.txt", backupDir);
    CHECK(unrelatedWritten > 0 && static_cast<size_t>(unrelatedWritten) < sizeof(unrelatedFile));
    const int unrelatedFd = open(unrelatedFile, O_WRONLY | O_CREAT | O_CLOEXEC, 0600);
    CHECK(unrelatedFd >= 0);
    close(unrelatedFd);

    FakeGuard guard(tempDir);
    for (size_t round = 0; round < 4; ++round) {
        Arena arena(DEFAULT_CHUNK_BYTES, DEFAULT_MAX_BYTES);
        TextBuffer output(arena, OUTPUT_LIMIT);
        JsonDocument argDoc;
        CHECK(argDoc.Parse(View("{}")).IsOk());
        ToolContext context = {arena, View("test-client"), MonotonicMs() + TEST_TIMEOUT_MS, &guard};
        JsonWriter writer(output);
        const Status status = Tools::BackupCreate::CreateBackup(context, argDoc.Root(), scriptPath, backupDir, writer);
        CHECK(status.IsOk());
        CHECK(writer.Finish().IsOk());
    }

    // 3 份备份 + 1 份无关文件 = 4
    CHECK_UINT(4, CountFilesInDirectory(backupDir));
    struct stat unrelatedStat;
    CHECK(lstat(unrelatedFile, &unrelatedStat) == 0);

    RemoveDirectoryRecursive(tempDir);
}
