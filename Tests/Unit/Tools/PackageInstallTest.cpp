// package_install 工具单元测试：覆盖参数校验、模拟预览、确认码安装、禁止自身与敏感信息脱敏。
// SPDX-License-Identifier: GPL-3.0-only
#include "Tools/Tool.h"

#include "Base/Arena.h"
#include "Base/Array.h"
#include "Base/Status.h"
#include "Base/TextBuffer.h"
#include "Base/TextView.h"
#include "Json/JsonValue.h"
#include "Json/JsonWriter.h"
#include "Platform/PackageManager.h"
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

namespace Tools::PackageInstall {
Base::Status InstallPackage(ToolContext& context, const Json::JsonValue& arguments, Platform::PackageFormat kind, const char* program, Json::JsonWriter& result);
}

namespace {

constexpr size_t OUTPUT_BUFFER_BYTES = 262144;

class TestGuard final : public Policy::ToolGuard {
public:
    TestGuard(Base::Arena& arena, const char* stateDir)
        : writePaths(arena), runPaths(arena), services(arena), ubusMethods(arena), probeTargets(arena),
          stateDirectory(stateDir)
    {
        grants.writePaths = &writePaths;
        grants.runPaths = &runPaths;
        grants.services = &services;
        grants.ubusMethods = &ubusMethods;
        grants.probeTargets = &probeTargets;
    }

    const Policy::ToolGrants& Grants() const override { return grants; }
    const char* StateDirectory() const override { return stateDirectory; }
    void RecordDetail(const char*, Base::TextView, Base::TextView) override {}

private:
    Base::Array<Base::TextView> writePaths;
    Base::Array<Base::TextView> runPaths;
    Base::Array<Base::TextView> services;
    Base::Array<Base::TextView> ubusMethods;
    Base::Array<Base::TextView> probeTargets;
    Policy::ToolGrants grants;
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

bool WriteExecutableScript(const char* path, const char* content)
{
    FILE* file = fopen(path, "w");
    if (file == nullptr) {
        return false;
    }
    fputs(content, file);
    fclose(file);
    return chmod(path, 0755) == 0;
}

Base::Status InvokeInstall(
    Tools::ToolContext& context,
    const char* jsonArgs,
    const char* program,
    Base::TextBuffer& outBuffer)
{
    Json::JsonDocument doc;
    Base::Status status = doc.Parse(Base::TextView::FromCString(jsonArgs));
    if (!status.IsOk()) {
        return status;
    }
    Json::JsonWriter writer(outBuffer);
    status = Tools::PackageInstall::InstallPackage(context, doc.Root(), Platform::PackageFormat::OPKG, program, writer);
    if (status.IsOk()) {
        return writer.Finish();
    }
    return status;
}

}

TEST_CASE(PackageInstall_SpecAndValidation)
{
    const Tools::ToolSpec* spec = FindToolSpec("package_install");
    CHECK(spec != nullptr);
    if (spec == nullptr) {
        return;
    }
    CHECK_INT(static_cast<int64_t>(Tools::RiskLevel::DANGEROUS), static_cast<int64_t>(spec->risk));

    Json::JsonDocument schemaDoc;
    CHECK(schemaDoc.Parse(Base::TextView::FromCString(spec->inputSchema)).IsOk());

    Base::Arena arena(65536, 1048576);
    TestGuard guard(arena, "/tmp");
    Tools::ToolContext noGuardCtx{ arena, Base::TextView::FromCString("test"), System::MonotonicMs() + 10000, nullptr };
    Tools::ToolContext ctx{ arena, Base::TextView::FromCString("test"), System::MonotonicMs() + 10000, &guard };

    Base::TextBuffer out(arena, OUTPUT_BUFFER_BYTES);
    Base::Status status = InvokeInstall(ctx, "{\"x\":1}", "/bin/true", out);
    CHECK_INT(static_cast<int64_t>(Base::StatusCode::INVALID_ARGUMENT), static_cast<int64_t>(status.code));

    status = InvokeInstall(noGuardCtx, "{\"package\":\"foo\"}", "/bin/true", out);
    CHECK_INT(static_cast<int64_t>(Base::StatusCode::PERMISSION_DENIED), static_cast<int64_t>(status.code));

    status = InvokeInstall(ctx, "{\"package\":\"--force-depends\"}", "/bin/true", out);
    CHECK_INT(static_cast<int64_t>(Base::StatusCode::INVALID_ARGUMENT), static_cast<int64_t>(status.code));

    status = InvokeInstall(ctx, "{\"package\":\"a;b\"}", "/bin/true", out);
    CHECK_INT(static_cast<int64_t>(Base::StatusCode::INVALID_ARGUMENT), static_cast<int64_t>(status.code));

    status = InvokeInstall(ctx, "{\"package\":\"openwrt-mcp\"}", "/bin/true", out);
    CHECK_INT(static_cast<int64_t>(Base::StatusCode::PERMISSION_DENIED), static_cast<int64_t>(status.code));
}

TEST_CASE(PackageInstall_SimulateConfirmAndRedactFailure)
{
    char tempDir[] = "/tmp/openwrt-mcp-pi-XXXXXX";
    char* createdDir = mkdtemp(tempDir);
    CHECK(createdDir != nullptr);
    if (createdDir == nullptr) {
        return;
    }

    char stateDir[512];
    const int stateWritten = snprintf(stateDir, sizeof(stateDir), "%s/state", createdDir);
    CHECK(stateWritten > 0 && static_cast<size_t>(stateWritten) < sizeof(stateDir));
    mkdir(stateDir, 0700);

    char logPath[512];
    const int logWritten = snprintf(logPath, sizeof(logPath), "%s/opkg.log", createdDir);
    CHECK(logWritten > 0 && static_cast<size_t>(logWritten) < sizeof(logPath));

    char scriptPath[512];
    const int scriptWritten = snprintf(scriptPath, sizeof(scriptPath), "%s/fake-opkg.sh", createdDir);
    CHECK(scriptWritten > 0 && static_cast<size_t>(scriptWritten) < sizeof(scriptPath));

    char scriptBody[1024];
    const int bodyWritten = snprintf(
        scriptBody,
        sizeof(scriptBody),
        "#!/bin/sh\n"
        "echo \"$*\" >> \"%s\"\n"
        "if [ \"$2\" = \"--noaction\" ]; then\n"
        "  echo \"Installing foo (1.0) to root...\"\n"
        "fi\n"
        "exit 0\n",
        logPath);
    CHECK(bodyWritten > 0 && static_cast<size_t>(bodyWritten) < sizeof(scriptBody));
    CHECK(WriteExecutableScript(scriptPath, scriptBody));

    Base::Arena arena(65536, 2097152);
    TestGuard guard(arena, stateDir);
    Tools::ToolContext ctx{ arena, Base::TextView::FromCString("test"), System::MonotonicMs() + 15000, &guard };

    // 1. 第一次调用只模拟
    Base::TextBuffer out1(arena, OUTPUT_BUFFER_BYTES);
    Base::Status status = InvokeInstall(ctx, "{\"package\":\"foo\"}", scriptPath, out1);
    CHECK(status.IsOk());

    // 检查日志文件：每行都含 --noaction
    FILE* logFile1 = fopen(logPath, "r");
    CHECK(logFile1 != nullptr);
    if (logFile1 != nullptr) {
        char line[512];
        size_t lineCount1 = 0;
        while (fgets(line, sizeof(line), logFile1) != nullptr) {
            ++lineCount1;
            CHECK(strstr(line, "--noaction") != nullptr);
        }
        fclose(logFile1);
        CHECK(lineCount1 > 0);
    }

    Json::JsonDocument doc1;
    CHECK(doc1.Parse(out1.View()).IsOk());
    Json::JsonValue appliedVal;
    bool applied = true;
    CHECK(doc1.Root().FindMember("applied", appliedVal) && appliedVal.GetBool(applied) && !applied);

    Json::JsonValue codeVal;
    Base::TextView codeView = { nullptr, 0 };
    CHECK(doc1.Root().FindMember("confirmCode", codeVal) && codeVal.GetText(codeView));

    // 写入旧的 install-result，确认后应被忽略
    char oldResultPath[512];
    const int oldResWritten = snprintf(oldResultPath, sizeof(oldResultPath), "%s/install-result", stateDir);
    CHECK(oldResWritten > 0 && static_cast<size_t>(oldResWritten) < sizeof(oldResultPath));
    FILE* oldResFile = fopen(oldResultPath, "w");
    CHECK(oldResFile != nullptr);
    if (oldResFile != nullptr) {
        fputs("{\"package\":\"bar\",\"exitCode\":9,\"output\":\"old\"}", oldResFile);
        fclose(oldResFile);
    }

    // 2. 第二次带确认码执行安装
    char codeCString[16];
    CHECK(codeView.length < sizeof(codeCString));
    memcpy(codeCString, codeView.data, codeView.length);
    codeCString[codeView.length] = '\0';

    char confirmArgs[128];
    const int confirmWritten = snprintf(confirmArgs, sizeof(confirmArgs), "{\"package\":\"foo\",\"confirm_code\":\"%s\"}", codeCString);
    CHECK(confirmWritten > 0 && static_cast<size_t>(confirmWritten) < sizeof(confirmArgs));

    Base::TextBuffer out2(arena, OUTPUT_BUFFER_BYTES);
    status = InvokeInstall(ctx, confirmArgs, scriptPath, out2);
    CHECK(status.IsOk());

    Json::JsonDocument doc2;
    CHECK(doc2.Parse(out2.View()).IsOk());
    Json::JsonValue outcomeVal;
    Base::TextView outcomeView = { nullptr, 0 };
    CHECK(doc2.Root().FindMember("outcome", outcomeVal) && outcomeVal.GetText(outcomeView));
    CHECK(outcomeView.Equals(Base::TextView::FromCString("completed")));
    Json::JsonValue exitVal;
    int64_t exitCode = -1;
    CHECK(doc2.Root().FindMember("exitCode", exitVal) && exitVal.GetInt64(exitCode) && exitCode == 0);

    // 确认之后出现一行不含 --noaction
    size_t nonSimCount = 0;
    FILE* logFile2 = fopen(logPath, "r");
    CHECK(logFile2 != nullptr);
    if (logFile2 != nullptr) {
        char line[512];
        while (fgets(line, sizeof(line), logFile2) != nullptr) {
            if (strstr(line, "--noaction") == nullptr) {
                ++nonSimCount;
            }
        }
        fclose(logFile2);
    }
    CHECK_UINT(1, nonSimCount);

    // 同一个确认码再用一次返回 PERMISSION_DENIED，日志里没有新的安装记录
    Base::TextBuffer outReuse(arena, OUTPUT_BUFFER_BYTES);
    status = InvokeInstall(ctx, confirmArgs, scriptPath, outReuse);
    CHECK_INT(static_cast<int64_t>(Base::StatusCode::PERMISSION_DENIED), static_cast<int64_t>(status.code));

    size_t nonSimCountAfterReuse = 0;
    FILE* logFile3 = fopen(logPath, "r");
    CHECK(logFile3 != nullptr);
    if (logFile3 != nullptr) {
        char line[512];
        while (fgets(line, sizeof(line), logFile3) != nullptr) {
            if (strstr(line, "--noaction") == nullptr) {
                ++nonSimCountAfterReuse;
            }
        }
        fclose(logFile3);
    }
    CHECK_UINT(1, nonSimCountAfterReuse);

    // 状态目录里有 install-running（当前进程号）：带确认码调用返回 UNAVAILABLE，没有安装记录
    char runningPath[512];
    const int runningWritten = snprintf(runningPath, sizeof(runningPath), "%s/install-running", stateDir);
    CHECK(runningWritten > 0 && static_cast<size_t>(runningWritten) < sizeof(runningPath));
    FILE* runningFile = fopen(runningPath, "w");
    CHECK(runningFile != nullptr);
    if (runningFile != nullptr) {
        fprintf(runningFile, "%lld", static_cast<long long>(getpid()));
        fclose(runningFile);
    }
    Base::TextBuffer outRunning(arena, OUTPUT_BUFFER_BYTES);
    status = InvokeInstall(ctx, confirmArgs, scriptPath, outRunning);
    CHECK_INT(static_cast<int64_t>(Base::StatusCode::UNAVAILABLE), static_cast<int64_t>(status.code));
    unlink(runningPath);

    // 3. 模拟失败时输出包含脱敏后的文本
    char failScriptPath[512];
    const int failWritten = snprintf(failScriptPath, sizeof(failScriptPath), "%s/fail-opkg.sh", createdDir);
    CHECK(failWritten > 0 && static_cast<size_t>(failWritten) < sizeof(failScriptPath));
    CHECK(WriteExecutableScript(failScriptPath, "#!/bin/sh\necho \"error password=FakeSecretValue123\" >&2\nexit 1\n"));

    Base::TextBuffer outFail(arena, OUTPUT_BUFFER_BYTES);
    status = InvokeInstall(ctx, "{\"package\":\"foo\"}", failScriptPath, outFail);
    CHECK_INT(static_cast<int64_t>(Base::StatusCode::UNAVAILABLE), static_cast<int64_t>(status.code));
    size_t secretPos = 0;
    CHECK(!Base::TextView::FromCString(status.message).Find(Base::TextView::FromCString("FakeSecretValue123"), secretPos));

    // 4. 模拟时输出超过 65536 字节，返回 UNAVAILABLE，没有确认码
    char bigScriptPath[512];
    const int bigWritten = snprintf(bigScriptPath, sizeof(bigScriptPath), "%s/big-opkg.sh", createdDir);
    CHECK(bigWritten > 0 && static_cast<size_t>(bigWritten) < sizeof(bigScriptPath));
    CHECK(WriteExecutableScript(bigScriptPath, "#!/bin/sh\ni=0\nwhile [ $i -lt 3000 ]; do\n  echo \"Installing pkg$i (1.0) to root...\"\n  i=$((i+1))\ndone\nexit 0\n"));

    Base::TextBuffer outBigSim(arena, OUTPUT_BUFFER_BYTES);
    status = InvokeInstall(ctx, "{\"package\":\"foo\"}", bigScriptPath, outBigSim);
    CHECK_INT(static_cast<int64_t>(Base::StatusCode::UNAVAILABLE), static_cast<int64_t>(status.code));
    CHECK_UINT(0, outBigSim.View().length);

    RemoveDirectoryTree(createdDir);
}
