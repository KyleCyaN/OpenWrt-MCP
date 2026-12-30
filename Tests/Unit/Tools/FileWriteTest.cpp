// file_write 工具单元测试：覆盖新建、替换备份、权限保留、哈希校验、符号链接、硬链接与授权边界。
// SPDX-License-Identifier: GPL-3.0-only
#include "Tools/Tool.h"

#include "Base/Arena.h"
#include "Base/Array.h"
#include "Base/Sha256.h"
#include "Base/Status.h"
#include "Base/TextBuffer.h"
#include "Base/TextView.h"
#include "Json/JsonValue.h"
#include "Json/JsonWriter.h"
#include "Policy/ToolGuard.h"
#include "Support/TestFramework.h"
#include "System/Clock.h"

#include <dirent.h>
#include <fcntl.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/stat.h>
#include <unistd.h>

namespace {

constexpr size_t OUTPUT_BUFFER_BYTES = 262144;

class TestGuard final : public Policy::ToolGuard {
public:
    TestGuard(Base::Arena& arena, const char* stateDir, Base::TextView allowedDir)
        : writePaths(arena), runPaths(arena), services(arena), ubusMethods(arena), probeTargets(arena),
          auditLog(arena, 8192), stateDirectory(stateDir)
    {
        (void)writePaths.Push(allowedDir);
        grants.writePaths = &writePaths;
        grants.runPaths = &runPaths;
        grants.services = &services;
        grants.ubusMethods = &ubusMethods;
        grants.probeTargets = &probeTargets;
    }

    const Policy::ToolGrants& Grants() const override { return grants; }
    const char* StateDirectory() const override { return stateDirectory; }

    void RecordDetail(const char* toolName, Base::TextView clientName, Base::TextView detail) override
    {
        (void)toolName;
        (void)clientName;
        (void)auditLog.Append(detail);
        (void)auditLog.Append(Base::TextView::FromCString("\n"));
    }

    Base::TextView AuditText() const { return auditLog.View(); }

private:
    Base::Array<Base::TextView> writePaths;
    Base::Array<Base::TextView> runPaths;
    Base::Array<Base::TextView> services;
    Base::Array<Base::TextView> ubusMethods;
    Base::Array<Base::TextView> probeTargets;
    Policy::ToolGrants grants;
    Base::TextBuffer auditLog;
    const char* stateDirectory;
};

const Tools::ToolSpec* FindToolSpec(const char* name)
{
    for (size_t index = 0; index < Tools::TOOL_COUNT; ++index) {
        if (strcmp(Tools::TOOL_CATALOG[index]->name, name) == 0) {
            return Tools::TOOL_CATALOG[index];
        }
    }
    return nullptr;
}

void RemoveDirectoryTree(const char* path)
{
    DIR* dir = opendir(path);
    if (dir == nullptr) {
        unlink(path);
        return;
    }
    struct dirent* entry = nullptr;
    while ((entry = readdir(dir)) != nullptr) {
        if (strcmp(entry->d_name, ".") == 0 || strcmp(entry->d_name, "..") == 0) {
            continue;
        }
        char child[512];
        const int written = snprintf(child, sizeof(child), "%s/%s", path, entry->d_name);
        if (written > 0 && static_cast<size_t>(written) < sizeof(child)) {
            struct stat st;
            if (lstat(child, &st) == 0 && S_ISDIR(st.st_mode)) {
                RemoveDirectoryTree(child);
            } else {
                unlink(child);
            }
        }
    }
    closedir(dir);
    rmdir(path);
}

Base::Status InvokeFileWrite(
    const Tools::ToolSpec* spec,
    Tools::ToolContext& context,
    const char* jsonArgs,
    Base::TextBuffer& outBuffer)
{
    Json::JsonDocument doc;
    Base::Status status = doc.Parse(Base::TextView::FromCString(jsonArgs));
    if (!status.IsOk()) {
        return status;
    }
    Json::JsonWriter writer(outBuffer);
    status = spec->handler(context, doc.Root(), writer);
    if (status.IsOk()) {
        return writer.Finish();
    }
    return status;
}

}

TEST_CASE(FileWrite_SpecAndValidation)
{
    const Tools::ToolSpec* spec = FindToolSpec("file_write");
    CHECK(spec != nullptr);
    if (spec == nullptr) {
        return;
    }
    CHECK_INT(static_cast<int64_t>(Tools::RiskLevel::NEEDS_GRANT), static_cast<int64_t>(spec->risk));

    Json::JsonDocument schemaDoc;
    CHECK(schemaDoc.Parse(Base::TextView::FromCString(spec->inputSchema)).IsOk());

    Base::Arena arena(65536, 1048576);
    Tools::ToolContext noGuardCtx{ arena, Base::TextView::FromCString("test"), System::MonotonicMs() + 5000, nullptr };
    Base::TextBuffer out(arena, OUTPUT_BUFFER_BYTES);

    Base::Status status = InvokeFileWrite(spec, noGuardCtx, "{\"x\":1}", out);
    CHECK_INT(static_cast<int64_t>(Base::StatusCode::INVALID_ARGUMENT), static_cast<int64_t>(status.code));

    status = InvokeFileWrite(spec, noGuardCtx, "{\"path\":\"/tmp/a\",\"content\":\"hi\"}", out);
    CHECK_INT(static_cast<int64_t>(Base::StatusCode::PERMISSION_DENIED), static_cast<int64_t>(status.code));
}

TEST_CASE(FileWrite_CreateReplaceBackupAndSecurityChecks)
{
    const Tools::ToolSpec* spec = FindToolSpec("file_write");
    CHECK(spec != nullptr);
    if (spec == nullptr) {
        return;
    }

    char tempDir[] = "/tmp/openwrt-mcp-fw-XXXXXX";
    char* createdDir = mkdtemp(tempDir);
    CHECK(createdDir != nullptr);
    if (createdDir == nullptr) {
        return;
    }

    char stateDir[512];
    const int stateWritten = snprintf(stateDir, sizeof(stateDir), "%s/state", createdDir);
    CHECK(stateWritten > 0 && static_cast<size_t>(stateWritten) < sizeof(stateDir));
    mkdir(stateDir, 0700);

    Base::Arena arena(65536, 2097152);
    TestGuard guard(arena, stateDir, Base::TextView::FromCString(createdDir));
    Tools::ToolContext ctx{ arena, Base::TextView::FromCString("test"), System::MonotonicMs() + 10000, &guard };

    // 1. 新建文件，检查审计日志不含文件内容
    char targetPath[512];
    const int targetWritten = snprintf(targetPath, sizeof(targetPath), "%s/hello.txt", createdDir);
    CHECK(targetWritten > 0 && static_cast<size_t>(targetWritten) < sizeof(targetPath));

    char argsBuf[1024];
    const int argsWritten = snprintf(argsBuf, sizeof(argsBuf), "{\"path\":\"%s\",\"content\":\"FakeSecretValue123\"}", targetPath);
    CHECK(argsWritten > 0 && static_cast<size_t>(argsWritten) < sizeof(argsBuf));

    Base::TextBuffer out1(arena, OUTPUT_BUFFER_BYTES);
    Base::Status status = InvokeFileWrite(spec, ctx, argsBuf, out1);
    CHECK(status.IsOk());
    size_t secretPos = 0;
    CHECK(!guard.AuditText().Find(Base::TextView::FromCString("FakeSecretValue123"), secretPos));

    Json::JsonDocument resDoc1;
    CHECK(resDoc1.Parse(out1.View()).IsOk());
    Json::JsonValue shaVal;
    Base::TextView shaView = { nullptr, 0 };
    CHECK(resDoc1.Root().FindMember("sha256", shaVal) && shaVal.GetText(shaView));
    CHECK(chmod(targetPath, 0600) == 0);

    // 2. 替换文件：没给哈希 -> INVALID_ARGUMENT
    Base::TextBuffer outNoHash(arena, OUTPUT_BUFFER_BYTES);
    status = InvokeFileWrite(spec, ctx, argsBuf, outNoHash);
    CHECK_INT(static_cast<int64_t>(Base::StatusCode::INVALID_ARGUMENT), static_cast<int64_t>(status.code));

    // 3. 替换文件：错误哈希 -> INVALID_ARGUMENT
    const int wrongHashWritten = snprintf(
        argsBuf,
        sizeof(argsBuf),
        "{\"path\":\"%s\",\"content\":\"new\",\"expected_sha256\":\"0000000000000000000000000000000000000000000000000000000000000000\"}",
        targetPath);
    CHECK(wrongHashWritten > 0 && static_cast<size_t>(wrongHashWritten) < sizeof(argsBuf));
    Base::TextBuffer outWrongHash(arena, OUTPUT_BUFFER_BYTES);
    status = InvokeFileWrite(spec, ctx, argsBuf, outWrongHash);
    CHECK_INT(static_cast<int64_t>(Base::StatusCode::INVALID_ARGUMENT), static_cast<int64_t>(status.code));

    // 4. 正确哈希替换：生成备份且保留 0600 权限
    char shaCString[65];
    memcpy(shaCString, shaView.data, 64);
    shaCString[64] = '\0';
    const int replaceWritten = snprintf(
        argsBuf,
        sizeof(argsBuf),
        "{\"path\":\"%s\",\"content\":\"updated\",\"expected_sha256\":\"%s\"}",
        targetPath,
        shaCString);
    CHECK(replaceWritten > 0 && static_cast<size_t>(replaceWritten) < sizeof(argsBuf));
    Base::TextBuffer out2(arena, OUTPUT_BUFFER_BYTES);
    status = InvokeFileWrite(spec, ctx, argsBuf, out2);
    CHECK(status.IsOk());
    struct stat st;
    CHECK(stat(targetPath, &st) == 0);
    CHECK_UINT(0600, st.st_mode & 0777);

    // 验证 backupPath 存在、权限 0600、内容等于旧内容，且目标内容等于新内容
    Json::JsonDocument resDoc2;
    CHECK(resDoc2.Parse(out2.View()).IsOk());
    Json::JsonValue backupVal;
    Base::TextView backupView = { nullptr, 0 };
    CHECK(resDoc2.Root().FindMember("backupPath", backupVal) && backupVal.GetText(backupView));
    char backupCString[512];
    CHECK(backupView.length < sizeof(backupCString));
    memcpy(backupCString, backupView.data, backupView.length);
    backupCString[backupView.length] = '\0';
    struct stat backupStat;
    CHECK(stat(backupCString, &backupStat) == 0);
    CHECK_UINT(0600, backupStat.st_mode & 0777);

    FILE* backupFile = fopen(backupCString, "r");
    CHECK(backupFile != nullptr);
    if (backupFile != nullptr) {
        char buf[64];
        const size_t n = fread(buf, 1, sizeof(buf) - 1, backupFile);
        buf[n] = '\0';
        fclose(backupFile);
        CHECK_TEXT("FakeSecretValue123", buf);
    }

    FILE* updatedFile = fopen(targetPath, "r");
    CHECK(updatedFile != nullptr);
    if (updatedFile != nullptr) {
        char buf[64];
        const size_t n = fread(buf, 1, sizeof(buf) - 1, updatedFile);
        buf[n] = '\0';
        fclose(updatedFile);
        CHECK_TEXT("updated", buf);
    }

    // 5. 符号链接目标 -> INVALID_ARGUMENT
    char symPath[512];
    const int symWritten = snprintf(symPath, sizeof(symPath), "%s/sym.txt", createdDir);
    CHECK(symWritten > 0 && static_cast<size_t>(symWritten) < sizeof(symPath));
    CHECK(symlink(targetPath, symPath) == 0);
    const int symArgsWritten = snprintf(argsBuf, sizeof(argsBuf), "{\"path\":\"%s\",\"content\":\"x\"}", symPath);
    CHECK(symArgsWritten > 0 && static_cast<size_t>(symArgsWritten) < sizeof(argsBuf));
    Base::TextBuffer outSym(arena, OUTPUT_BUFFER_BYTES);
    status = InvokeFileWrite(spec, ctx, argsBuf, outSym);
    CHECK_INT(static_cast<int64_t>(Base::StatusCode::INVALID_ARGUMENT), static_cast<int64_t>(status.code));

    // 6. 硬链接目标 -> PERMISSION_DENIED
    char hardPath[512];
    const int hardWritten = snprintf(hardPath, sizeof(hardPath), "%s/hard.txt", createdDir);
    CHECK(hardWritten > 0 && static_cast<size_t>(hardWritten) < sizeof(hardPath));
    CHECK(link(targetPath, hardPath) == 0);
    const int hardArgsWritten = snprintf(argsBuf, sizeof(argsBuf), "{\"path\":\"%s\",\"content\":\"x\"}", hardPath);
    CHECK(hardArgsWritten > 0 && static_cast<size_t>(hardArgsWritten) < sizeof(argsBuf));
    Base::TextBuffer outHard(arena, OUTPUT_BUFFER_BYTES);
    status = InvokeFileWrite(spec, ctx, argsBuf, outHard);
    CHECK_INT(static_cast<int64_t>(Base::StatusCode::PERMISSION_DENIED), static_cast<int64_t>(status.code));

    // 7. 父目录是符号链接 -> PERMISSION_DENIED
    char linkDir[512];
    const int linkDirWritten = snprintf(linkDir, sizeof(linkDir), "%s/linkdir", createdDir);
    CHECK(linkDirWritten > 0 && static_cast<size_t>(linkDirWritten) < sizeof(linkDir));
    CHECK(symlink(createdDir, linkDir) == 0);
    char underLink[512];
    const int underWritten = snprintf(underLink, sizeof(underLink), "%s/new.txt", linkDir);
    CHECK(underWritten > 0 && static_cast<size_t>(underWritten) < sizeof(underLink));
    const int underArgsWritten = snprintf(argsBuf, sizeof(argsBuf), "{\"path\":\"%s\",\"content\":\"x\"}", underLink);
    CHECK(underArgsWritten > 0 && static_cast<size_t>(underArgsWritten) < sizeof(argsBuf));
    Base::TextBuffer outLinkDir(arena, OUTPUT_BUFFER_BYTES);
    status = InvokeFileWrite(spec, ctx, argsBuf, outLinkDir);
    CHECK_INT(static_cast<int64_t>(Base::StatusCode::PERMISSION_DENIED), static_cast<int64_t>(status.code));

    // 8. 授权目录外 -> PERMISSION_DENIED
    Base::TextBuffer outOutside(arena, OUTPUT_BUFFER_BYTES);
    status = InvokeFileWrite(spec, ctx, "{\"path\":\"/tmp/outside-openwrt-mcp.txt\",\"content\":\"x\"}", outOutside);
    CHECK_INT(static_cast<int64_t>(Base::StatusCode::PERMISSION_DENIED), static_cast<int64_t>(status.code));
    CHECK_TEXT("the path is not in a directory allowed by write_path", status.message);

    // 9. /etc/config/network 即使授权 /etc 也拒绝
    TestGuard etcGuard(arena, stateDir, Base::TextView::FromCString("/etc"));
    Tools::ToolContext etcCtx{ arena, Base::TextView::FromCString("test"), System::MonotonicMs() + 5000, &etcGuard };
    Base::TextBuffer outEtc(arena, OUTPUT_BUFFER_BYTES);
    status = InvokeFileWrite(spec, etcCtx, "{\"path\":\"/etc/config/network\",\"content\":\"x\"}", outEtc);
    CHECK_INT(static_cast<int64_t>(Base::StatusCode::PERMISSION_DENIED), static_cast<int64_t>(status.code));
    CHECK_TEXT("use uci_apply for UCI configuration", status.message);

    Base::TextBuffer outShadow(arena, OUTPUT_BUFFER_BYTES);
    status = InvokeFileWrite(spec, etcCtx, "{\"path\":\"/etc/shadow\",\"content\":\"x\"}", outShadow);
    CHECK_INT(static_cast<int64_t>(Base::StatusCode::PERMISSION_DENIED), static_cast<int64_t>(status.code));
    CHECK_TEXT("this path is protected and cannot be changed by any tool", status.message);

    Base::TextBuffer outSelf(arena, OUTPUT_BUFFER_BYTES);
    status = InvokeFileWrite(spec, etcCtx, "{\"path\":\"/etc/init.d/openwrt-mcp\",\"content\":\"x\"}", outSelf);
    CHECK_INT(static_cast<int64_t>(Base::StatusCode::PERMISSION_DENIED), static_cast<int64_t>(status.code));
    CHECK_TEXT("this path is protected and cannot be changed by any tool", status.message);

    Base::TextBuffer outShadowNoGrant(arena, OUTPUT_BUFFER_BYTES);
    status = InvokeFileWrite(spec, ctx, "{\"path\":\"/etc/shadow\",\"content\":\"x\"}", outShadowNoGrant);
    CHECK_INT(static_cast<int64_t>(Base::StatusCode::PERMISSION_DENIED), static_cast<int64_t>(status.code));
    CHECK_TEXT("this path is protected and cannot be changed by any tool", status.message);

    // 10. 262145 字节 -> INVALID_ARGUMENT
    Base::TextBuffer bigArgs(arena, 270000);
    CHECK(bigArgs.Append(Base::TextView::FromCString("{\"path\":\"")).IsOk());
    CHECK(bigArgs.Append(Base::TextView::FromCString(targetPath)).IsOk());
    CHECK(bigArgs.Append(Base::TextView::FromCString("\",\"content\":\"")).IsOk());
    char chunk[1024];
    memset(chunk, 'a', sizeof(chunk));
    for (size_t count = 0; count < 256; ++count) {
        CHECK(bigArgs.Append(Base::TextView{ chunk, sizeof(chunk) }).IsOk());
    }
    CHECK(bigArgs.Append(Base::TextView::FromCString("a\"}")).IsOk());
    Json::JsonDocument bigDoc;
    CHECK(bigDoc.Parse(bigArgs.View()).IsOk());
    Base::TextBuffer outBig(arena, OUTPUT_BUFFER_BYTES);
    Json::JsonWriter bigWriter(outBig);
    status = spec->handler(ctx, bigDoc.Root(), bigWriter);
    CHECK_INT(static_cast<int64_t>(Base::StatusCode::INVALID_ARGUMENT), static_cast<int64_t>(status.code));

    RemoveDirectoryTree(createdDir);
}
