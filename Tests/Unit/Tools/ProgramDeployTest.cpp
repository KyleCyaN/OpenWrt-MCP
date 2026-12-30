// program_deploy 工具的单元测试：校验参数、权限、哈希、ELF 架构、备份与原子替换、服务重启。
// SPDX-License-Identifier: GPL-3.0-only

#include "Support/TestFramework.h"

#include "Base/Arena.h"
#include "Base/Array.h"
#include "Base/Sha256.h"
#include "Base/Status.h"
#include "Base/TextBuffer.h"
#include "Base/TextView.h"
#include "Json/JsonValue.h"
#include "Json/JsonWriter.h"
#include "Policy/ToolGuard.h"
#include "System/Clock.h"
#include "System/SafeWriter.h"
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

namespace Tools::ProgramDeploy {
extern const ToolSpec SPEC;
Base::Status DeployProgram(
    Tools::ToolContext& context,
    const Json::JsonValue& arguments,
    const char* serviceDirectory,
    const char* referenceProgram,
    Json::JsonWriter& result);
}

using Base::Arena;
using Base::Array;
using Base::Status;
using Base::StatusCode;
using Base::TextBuffer;
using Base::TextView;
using Json::JsonDocument;
using Json::JsonType;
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

const size_t DEFAULT_CHUNK_BYTES = 4096;
const size_t DEFAULT_MAX_BYTES = 2097152;
const size_t OUTPUT_LIMIT = 262144;
const int64_t TEST_TIMEOUT_MS = 10000;

TextView View(const char* text)
{
    return TextView::FromCString(text);
}

class FakeGuard : public ToolGuard {
public:
    FakeGuard(Arena& arena, const char* stateDir)
        : writePaths(arena), runPaths(arena), services(arena), ubusMethods(arena), probeTargets(arena),
          stateDirectory(stateDir), auditLog(arena, 8192)
    {
        grants.writePaths = &writePaths;
        grants.runPaths = &runPaths;
        grants.services = &services;
        grants.ubusMethods = &ubusMethods;
        grants.probeTargets = &probeTargets;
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
        (void)auditLog.Append(detail);
        (void)auditLog.Append(View("\n"));
    }

    Array<TextView> writePaths;
    Array<TextView> runPaths;
    Array<TextView> services;
    Array<TextView> ubusMethods;
    Array<TextView> probeTargets;
    ToolGrants grants;
    const char* stateDirectory;
    TextBuffer auditLog;
};

void RemoveDirectoryRecursive(const char* path)
{
    DIR* dir = opendir(path);
    if (dir == nullptr) {
        (void)unlink(path);
        return;
    }
    struct dirent* entry = nullptr;
    while ((entry = readdir(dir)) != nullptr) {
        if (strcmp(entry->d_name, ".") == 0 || strcmp(entry->d_name, "..") == 0) {
            continue;
        }
        char childPath[4096];
        const int written = snprintf(childPath, sizeof(childPath), "%s/%s", path, entry->d_name);
        if (written < 0 || static_cast<size_t>(written) >= sizeof(childPath)) {
            continue;
        }
        struct stat childStat;
        if (lstat(childPath, &childStat) == 0 && S_ISDIR(childStat.st_mode)) {
            RemoveDirectoryRecursive(childPath);
        } else {
            (void)unlink(childPath);
        }
    }
    closedir(dir);
    (void)rmdir(path);
}

bool CopySelfExe(const char* destinationPath)
{
    const int srcFd = open("/proc/self/exe", O_RDONLY | O_CLOEXEC);
    if (srcFd < 0) {
        return false;
    }
    const System::FileAttributes attrs = {0755, geteuid(), getegid()};
    uint64_t copied = 0;
    const Status status = System::CopyToNewFile(srcFd, destinationPath, attrs, 268435456ULL, copied);
    close(srcFd);
    return status.IsOk();
}

bool ComputeFileSha256Hex(Arena& arena, const char* filePath, TextView& hexOut)
{
    const int fd = open(filePath, O_RDONLY | O_CLOEXEC);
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
    TextBuffer hexBuf(arena, Base::SHA256_BYTES * 2);
    if (!Base::AppendHex(hexBuf, digest, Base::SHA256_BYTES).IsOk()) {
        return false;
    }
    hexOut = hexBuf.View();
    return true;
}

bool WriteSimpleFile(const char* path, const char* content, mode_t mode)
{
    const int fd = open(path, O_WRONLY | O_CREAT | O_TRUNC | O_CLOEXEC, mode);
    if (fd < 0) {
        return false;
    }
    const size_t len = strlen(content);
    const ssize_t written = write(fd, content, len);
    close(fd);
    return written >= 0 && static_cast<size_t>(written) == len;
}

Status CallDeploy(
    Arena& arena,
    ToolGuard* guard,
    const char* serviceDir,
    const char* argsJson,
    TextBuffer& output)
{
    JsonDocument doc;
    CHECK(doc.Parse(View(argsJson)).IsOk());
    ToolContext context = {arena, View("test-client"), MonotonicMs() + TEST_TIMEOUT_MS, guard};
    JsonWriter writer(output);
    return Tools::ProgramDeploy::DeployProgram(context, doc.Root(), serviceDir, "/proc/self/exe", writer);
}

}  // namespace

TEST_CASE(ProgramDeployCatalogAndSchema)
{
    const ToolSpec* found = nullptr;
    for (size_t index = 0; index < TOOL_COUNT; ++index) {
        if (strcmp(TOOL_CATALOG[index]->name, "program_deploy") == 0) {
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
    CHECK(schemaDoc.Root().Type() == JsonType::OBJECT);
}

TEST_CASE(ProgramDeployArgumentAndGuardValidation)
{
    Arena arena(DEFAULT_CHUNK_BYTES, DEFAULT_MAX_BYTES);
    TextBuffer output1(arena, OUTPUT_LIMIT);
    JsonDocument doc1;
    CHECK(doc1.Parse(View("{\"x\":1}")).IsOk());
    ToolContext ctx1 = {arena, View("test-client"), MonotonicMs() + TEST_TIMEOUT_MS, nullptr};
    JsonWriter writer1(output1);
    CHECK(Tools::ProgramDeploy::SPEC.handler(ctx1, doc1.Root(), writer1).code == StatusCode::INVALID_ARGUMENT);

    TextBuffer output2(arena, OUTPUT_LIMIT);
    const char* validArgs =
        "{\"stagedPath\":\"/tmp/a\",\"sha256\":\"0123456789abcdef0123456789abcdef0123456789abcdef0123456789abcdef\","
        "\"targetPath\":\"/tmp/b\"}";
    CHECK(CallDeploy(arena, nullptr, "/etc/init.d", validArgs, output2).code == StatusCode::PERMISSION_DENIED);
}

TEST_CASE(ProgramDeploySuccessAndBackupAndServiceFailure)
{
    char tempDir[] = "/tmp/openwrt-mcp-deploy-XXXXXX";
    CHECK(mkdtemp(tempDir) != nullptr);

    Arena arena(DEFAULT_CHUNK_BYTES, DEFAULT_MAX_BYTES);
    FakeGuard guard(arena, tempDir);

    char writeDir[4096];
    char serviceDir[4096];
    char stagedPath[4096];
    char targetPath[4096];
    char serviceScript[4096];
    CHECK(snprintf(writeDir, sizeof(writeDir), "%s/bin", tempDir) > 0);
    CHECK(snprintf(serviceDir, sizeof(serviceDir), "%s/init.d", tempDir) > 0);
    CHECK(snprintf(stagedPath, sizeof(stagedPath), "%s/staged.bin", tempDir) > 0);
    CHECK(snprintf(targetPath, sizeof(targetPath), "%s/app", writeDir) > 0);
    CHECK(snprintf(serviceScript, sizeof(serviceScript), "%s/myapp", serviceDir) > 0);

    CHECK(mkdir(writeDir, 0755) == 0);
    CHECK(mkdir(serviceDir, 0755) == 0);
    CHECK(guard.writePaths.Push(View(writeDir)).IsOk());
    CHECK(CopySelfExe(stagedPath));

    TextView shaHex = {nullptr, 0};
    CHECK(ComputeFileSha256Hex(arena, stagedPath, shaHex));
    char shaBuf[65];
    memcpy(shaBuf, shaHex.data, 64);
    shaBuf[64] = '\0';

    char argsJson[8192];
    CHECK(snprintf(argsJson, sizeof(argsJson),
        "{\"stagedPath\":\"%s\",\"sha256\":\"%s\",\"targetPath\":\"%s\"}",
        stagedPath, shaBuf, targetPath) > 0);

    TextBuffer output1(arena, OUTPUT_LIMIT);
    const Status status1 = CallDeploy(arena, &guard, serviceDir, argsJson, output1);
    CHECK(status1.IsOk());
    JsonDocument res1;
    CHECK(res1.Parse(output1.View()).IsOk());
    JsonValue backupVal;
    CHECK(!res1.Root().FindMember("backupPath", backupVal));
    JsonValue rollbackVal;
    CHECK(!res1.Root().FindMember("rollbackHint", rollbackVal));
    JsonValue noticeVal;
    CHECK(res1.Root().FindMember("notice", noticeVal));

    CHECK(WriteSimpleFile(serviceScript, "#!/bin/sh\nexit 3\n", 0755));
    char argsJson2[8192];
    CHECK(snprintf(argsJson2, sizeof(argsJson2),
        "{\"stagedPath\":\"%s\",\"sha256\":\"%s\",\"targetPath\":\"%s\",\"service\":\"myapp\"}",
        stagedPath, shaBuf, targetPath) > 0);
    TextBuffer output2(arena, OUTPUT_LIMIT);
    const Status status2 = CallDeploy(arena, &guard, serviceDir, argsJson2, output2);
    CHECK(status2.IsOk());
    JsonDocument res2;
    CHECK(res2.Parse(output2.View()).IsOk());
    CHECK(res2.Root().FindMember("backupPath", backupVal));
    CHECK(res2.Root().FindMember("rollbackHint", rollbackVal));
    JsonValue svcObj;
    CHECK(res2.Root().FindMember("service", svcObj));
    JsonValue outcomeVal;
    CHECK(svcObj.FindMember("outcome", outcomeVal));
    TextView outcomeText = {nullptr, 0};
    CHECK(outcomeVal.GetText(outcomeText));
    CHECK(outcomeText.Equals(View("failed")));

    RemoveDirectoryRecursive(tempDir);
}

TEST_CASE(ProgramDeployRejectsBadHashElfSymlinksAndPaths)
{
    char tempDir[] = "/tmp/openwrt-mcp-deploy-bad-XXXXXX";
    CHECK(mkdtemp(tempDir) != nullptr);

    Arena arena(DEFAULT_CHUNK_BYTES, DEFAULT_MAX_BYTES);
    FakeGuard guard(arena, tempDir);

    char writeDir[4096];
    char linkDir[4096];
    char targetPath[4096];
    char targetInLinkDir[4096];
    char targetSymlink[4096];
    char nonElfPath[4096];
    char wrongArchPath[4096];
    CHECK(snprintf(writeDir, sizeof(writeDir), "%s/bin", tempDir) > 0);
    CHECK(snprintf(linkDir, sizeof(linkDir), "%s/linkbin", tempDir) > 0);
    CHECK(snprintf(targetPath, sizeof(targetPath), "%s/app", writeDir) > 0);
    CHECK(snprintf(targetInLinkDir, sizeof(targetInLinkDir), "%s/app", linkDir) > 0);
    CHECK(snprintf(targetSymlink, sizeof(targetSymlink), "%s/symapp", writeDir) > 0);
    CHECK(snprintf(nonElfPath, sizeof(nonElfPath), "%s/nonelf", tempDir) > 0);
    CHECK(snprintf(wrongArchPath, sizeof(wrongArchPath), "%s/wrongarch", tempDir) > 0);

    CHECK(mkdir(writeDir, 0755) == 0);
    CHECK(symlink(writeDir, linkDir) == 0);
    CHECK(guard.writePaths.Push(View(writeDir)).IsOk());
    CHECK(guard.writePaths.Push(View(linkDir)).IsOk());
    CHECK(WriteSimpleFile(targetPath, "original", 0755));
    CHECK(symlink(targetPath, targetSymlink) == 0);

    // 1. 哈希错误
    CHECK(CopySelfExe(wrongArchPath));
    char argsBadHash[8192];
    CHECK(snprintf(argsBadHash, sizeof(argsBadHash),
        "{\"stagedPath\":\"%s\",\"sha256\":\"0000000000000000000000000000000000000000000000000000000000000000\",\"targetPath\":\"%s\"}",
        wrongArchPath, targetPath) > 0);
    TextBuffer out1(arena, OUTPUT_LIMIT);
    CHECK(CallDeploy(arena, &guard, "/etc/init.d", argsBadHash, out1).code == StatusCode::INVALID_ARGUMENT);

    // 2. 非 ELF
    CHECK(WriteSimpleFile(nonElfPath, "not an elf file", 0644));
    TextView nonElfSha = {nullptr, 0};
    CHECK(ComputeFileSha256Hex(arena, nonElfPath, nonElfSha));
    char nonElfShaBuf[65];
    memcpy(nonElfShaBuf, nonElfSha.data, 64);
    nonElfShaBuf[64] = '\0';
    char argsNonElf[8192];
    CHECK(snprintf(argsNonElf, sizeof(argsNonElf),
        "{\"stagedPath\":\"%s\",\"sha256\":\"%s\",\"targetPath\":\"%s\"}",
        nonElfPath, nonElfShaBuf, targetPath) > 0);
    TextBuffer out2(arena, OUTPUT_LIMIT);
    CHECK(CallDeploy(arena, &guard, "/etc/init.d", argsNonElf, out2).code == StatusCode::INVALID_ARGUMENT);

    // 3. 修改 ELF machine
    const int modFd = open(wrongArchPath, O_RDWR | O_CLOEXEC);
    CHECK(modFd >= 0);
    if (modFd >= 0) {
        uint8_t badMachine[2] = {0xFF, 0xFE};
        CHECK(lseek(modFd, 18, SEEK_SET) == 18);
        CHECK(write(modFd, badMachine, 2) == 2);
        close(modFd);
    }
    TextView wrongArchSha = {nullptr, 0};
    CHECK(ComputeFileSha256Hex(arena, wrongArchPath, wrongArchSha));
    char wrongArchShaBuf[65];
    memcpy(wrongArchShaBuf, wrongArchSha.data, 64);
    wrongArchShaBuf[64] = '\0';
    char argsWrongArch[8192];
    CHECK(snprintf(argsWrongArch, sizeof(argsWrongArch),
        "{\"stagedPath\":\"%s\",\"sha256\":\"%s\",\"targetPath\":\"%s\"}",
        wrongArchPath, wrongArchShaBuf, targetPath) > 0);
    TextBuffer out3(arena, OUTPUT_LIMIT);
    CHECK(CallDeploy(arena, &guard, "/etc/init.d", argsWrongArch, out3).code == StatusCode::INVALID_ARGUMENT);

    // 4. 目标是符号链接、父目录是符号链接、未授权目录、不可变路径
    TextView selfSha = {nullptr, 0};
    char selfCopy[4096];
    CHECK(snprintf(selfCopy, sizeof(selfCopy), "%s/selfcopy", tempDir) > 0);
    CHECK(CopySelfExe(selfCopy));
    CHECK(ComputeFileSha256Hex(arena, selfCopy, selfSha));
    char selfShaBuf[65];
    memcpy(selfShaBuf, selfSha.data, 64);
    selfShaBuf[64] = '\0';

    char argsSymTarget[8192];
    CHECK(snprintf(argsSymTarget, sizeof(argsSymTarget),
        "{\"stagedPath\":\"%s\",\"sha256\":\"%s\",\"targetPath\":\"%s\"}",
        selfCopy, selfShaBuf, targetSymlink) > 0);
    TextBuffer out4(arena, OUTPUT_LIMIT);
    CHECK(CallDeploy(arena, &guard, "/etc/init.d", argsSymTarget, out4).code == StatusCode::INVALID_ARGUMENT);

    char argsSymParent[8192];
    CHECK(snprintf(argsSymParent, sizeof(argsSymParent),
        "{\"stagedPath\":\"%s\",\"sha256\":\"%s\",\"targetPath\":\"%s\"}",
        selfCopy, selfShaBuf, targetInLinkDir) > 0);
    TextBuffer out5(arena, OUTPUT_LIMIT);
    CHECK(CallDeploy(arena, &guard, "/etc/init.d", argsSymParent, out5).code == StatusCode::PERMISSION_DENIED);

    char argsUnauthorized[8192];
    CHECK(snprintf(argsUnauthorized, sizeof(argsUnauthorized),
        "{\"stagedPath\":\"%s\",\"sha256\":\"%s\",\"targetPath\":\"%s/unauth\"}",
        selfCopy, selfShaBuf, tempDir) > 0);
    TextBuffer out6(arena, OUTPUT_LIMIT);
    const Status unauthorizedStatus = CallDeploy(arena, &guard, "/etc/init.d", argsUnauthorized, out6);
    CHECK(unauthorizedStatus.code == StatusCode::PERMISSION_DENIED);
    CHECK_TEXT("the target is not in a directory allowed by write_path", unauthorizedStatus.message);

    char argsImmutable[8192];
    CHECK(snprintf(argsImmutable, sizeof(argsImmutable),
        "{\"stagedPath\":\"%s\",\"sha256\":\"%s\",\"targetPath\":\"/etc/config/openwrt-mcp\"}",
        selfCopy, selfShaBuf) > 0);
    TextBuffer out7(arena, OUTPUT_LIMIT);
    const Status immutableStatus = CallDeploy(arena, &guard, "/etc/init.d", argsImmutable, out7);
    CHECK(immutableStatus.code == StatusCode::PERMISSION_DENIED);
    CHECK_TEXT("this path is protected and cannot be changed by any tool", immutableStatus.message);

    RemoveDirectoryRecursive(tempDir);
}
