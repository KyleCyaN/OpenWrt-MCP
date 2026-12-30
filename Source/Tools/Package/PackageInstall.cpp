// 工具 package_install：按包名或本地包文件安装软件包，先模拟并要求一次性确认码。
// SPDX-License-Identifier: GPL-3.0-only
#include "Tools/Tool.h"

#include "Base/Arena.h"
#include "Base/Sha256.h"
#include "Base/Status.h"
#include "Base/TextBuffer.h"
#include "Base/TextView.h"
#include "Json/JsonValue.h"
#include "Json/JsonWriter.h"
#include "Platform/PackageInstaller.h"
#include "Platform/PackageManager.h"
#include "Policy/Redactor.h"
#include "Policy/ToolGuard.h"
#include "System/Clock.h"
#include "System/DetachedProcess.h"
#include "System/ProcessRunner.h"
#include "System/SafeWriter.h"
#include "System/StateFile.h"
#include "Tools/GuardSupport.h"
#include "Tools/ToolSupport.h"

#include <errno.h>
#include <fcntl.h>
#include <limits.h>
#include <signal.h>
#include <stdint.h>
#include <stdlib.h>
#include <string.h>
#include <sys/stat.h>
#include <time.h>
#include <unistd.h>

namespace Tools::PackageInstall {
Base::Status InstallPackage(ToolContext& context, const Json::JsonValue& arguments, Platform::PackageFormat kind, const char* program, Json::JsonWriter& result);
}

namespace {

constexpr size_t MAX_PACKAGE_BYTES = 4095;
constexpr size_t MAX_CONFIRM_CODE_BYTES = 10;
constexpr size_t MAX_PACKAGE_NAME_BYTES = 128;
constexpr uint64_t MAX_LOCAL_PACKAGE_BYTES = 134217728;
constexpr size_t SHA256_HEX_BYTES = 64;
constexpr int64_t SIMULATE_TIMEOUT_MS = 25000;
constexpr int64_t INSTALL_TIMEOUT_MS = 600000;
constexpr int64_t WAIT_MARGIN_MS = 3000;
constexpr size_t MAX_REFUSAL_OUTPUT_BYTES = 2048;
constexpr size_t MAX_INSTALL_OUTPUT_BYTES = 4096;
constexpr size_t LOCAL_ARENA_CHUNK = 65536;
constexpr size_t LOCAL_ARENA_MAX = 8388608;

const char* const ALLOWED_ARGUMENTS[] = { "package", "confirm_code" };
const char* const OPKG_CANDIDATES[] = { "/bin/opkg", "/usr/bin/opkg", nullptr };
const char* const APK_CANDIDATES[] = { "/sbin/apk", "/usr/bin/apk", nullptr };
const char* const STATE_RUNNING = "install-running";
const char* const STATE_RESULT = "install-result";

struct DetachedInstallContext {
    const char* stateDirectory;
    const char* packageText;
    const char* const* arguments;
};

// 检测可用的包管理器
void DetectInstaller(Platform::PackageFormat& kind, const char*& program)
{
    const char* opkg = Tools::FindExecutable(OPKG_CANDIDATES);
    if (opkg != nullptr) {
        kind = Platform::PackageFormat::OPKG;
        program = opkg;
        return;
    }
    const char* apk = Tools::FindExecutable(APK_CANDIDATES);
    if (apk != nullptr) {
        kind = Platform::PackageFormat::APK;
        program = apk;
        return;
    }
    kind = Platform::PackageFormat::NONE;
    program = nullptr;
}

bool IsAvailable()
{
    Platform::PackageFormat kind = Platform::PackageFormat::NONE;
    const char* program = nullptr;
    DetectInstaller(kind, program);
    return kind != Platform::PackageFormat::NONE;
}

// 检查包名是否合法：1 到 128 个字母、数字、'+'、'-'、'.'、'_'，首字符为字母或数字
bool IsValidPackageName(Base::TextView name)
{
    if (name.length == 0 || name.length > MAX_PACKAGE_NAME_BYTES) {
        return false;
    }
    const char first = name.data[0];
    const bool firstOk = (first >= 'a' && first <= 'z') || (first >= 'A' && first <= 'Z') || (first >= '0' && first <= '9');
    if (!firstOk) {
        return false;
    }
    for (size_t index = 1; index < name.length; ++index) {
        const char ch = name.data[index];
        const bool ok = (ch >= 'a' && ch <= 'z') || (ch >= 'A' && ch <= 'Z') || (ch >= '0' && ch <= '9') ||
            ch == '+' || ch == '-' || ch == '.' || ch == '_';
        if (!ok) {
            return false;
        }
    }
    return true;
}

// 打开本地包文件并计算 SHA-256
Base::Status HashLocalPackage(Base::Arena& arena, const char* path, Base::TextView& sha256Hex)
{
    int descriptor = -1;
    do {
        descriptor = open(path, O_RDONLY | O_NOFOLLOW | O_NONBLOCK | O_CLOEXEC);
    } while (descriptor < 0 && errno == EINTR);

    if (descriptor < 0) {
        if (errno == ELOOP) {
            return Base::Status::Fail(Base::StatusCode::INVALID_ARGUMENT, "package file must not be a symbolic link");
        }
        return Base::Status::Fail(Base::StatusCode::NOT_FOUND, "package file not found");
    }

    struct stat fileStat;
    if (fstat(descriptor, &fileStat) != 0 || !S_ISREG(fileStat.st_mode)) {
        close(descriptor);
        return Base::Status::Fail(Base::StatusCode::INVALID_ARGUMENT, "package path is not a regular file");
    }
    if (static_cast<uint64_t>(fileStat.st_size) > MAX_LOCAL_PACKAGE_BYTES) {
        close(descriptor);
        return Base::Status::Fail(Base::StatusCode::TOO_LARGE, "package file exceeds 134217728 bytes");
    }

    uint8_t digest[Base::SHA256_BYTES];
    uint64_t totalBytes = 0;
    Base::Status status = System::HashDescriptor(descriptor, digest, totalBytes);
    close(descriptor);
    if (!status.IsOk()) {
        return status;
    }
    if (totalBytes > MAX_LOCAL_PACKAGE_BYTES) {
        return Base::Status::Fail(Base::StatusCode::TOO_LARGE, "package file exceeds 134217728 bytes");
    }

    Base::TextBuffer hexBuffer(arena, SHA256_HEX_BYTES);
    status = Base::AppendHex(hexBuffer, digest, Base::SHA256_BYTES);
    if (!status.IsOk()) {
        return status;
    }
    sha256Hex = hexBuffer.View();
    return Base::Status::Ok();
}

// 后台独立进程执行安装并写入结果状态文件
int DetachedInstallTask(void* rawContext)
{
    const DetachedInstallContext* taskContext = static_cast<const DetachedInstallContext*>(rawContext);
    Base::Arena taskArena(LOCAL_ARENA_CHUNK, LOCAL_ARENA_MAX);
    Base::TextBuffer selfPidBuffer(taskArena, 32);
    if (selfPidBuffer.AppendInt64(static_cast<int64_t>(getpid())).IsOk()) {
        (void)System::WriteStateFile(taskContext->stateDirectory, STATE_RUNNING, selfPidBuffer.View());
    }
    Base::TextBuffer stdoutBuffer(taskArena, 65536);
    Base::TextBuffer stderrBuffer(taskArena, 65536);
    System::ProcessResult procResult;

    Base::Status runStatus = System::RunProcess(
        taskContext->arguments,
        System::MonotonicMs() + INSTALL_TIMEOUT_MS,
        stdoutBuffer,
        stderrBuffer,
        procResult);

    Base::TextView rawOutput = stdoutBuffer.View();
    if (stderrBuffer.View().length > 0) {
        rawOutput = stderrBuffer.View();
    }
    if (rawOutput.length > MAX_INSTALL_OUTPUT_BYTES) {
        rawOutput = rawOutput.Slice(rawOutput.length - MAX_INSTALL_OUTPUT_BYTES, MAX_INSTALL_OUTPUT_BYTES);
    }

    Base::TextView redacted = { nullptr, 0 };
    if (!Policy::RedactText(taskArena, rawOutput, redacted).IsOk()) {
        redacted = Base::TextView::FromCString("***");
    }

    const int exitCode = (runStatus.IsOk() && procResult.exited) ? procResult.exitCode : 1;

    Base::TextBuffer jsonBuffer(taskArena, 16384);
    Json::JsonWriter writer(jsonBuffer);
    writer.BeginObject();
    writer.Key("package");
    writer.Text(Base::TextView::FromCString(taskContext->packageText));
    writer.Key("exitCode");
    writer.Int64(exitCode);
    writer.Key("output");
    writer.Text(redacted);
    writer.EndObject();
    if (writer.Finish().IsOk()) {
        (void)System::WriteStateFile(taskContext->stateDirectory, STATE_RESULT, jsonBuffer.View());
    }
    (void)System::RemoveStateFile(taskContext->stateDirectory, STATE_RUNNING);
    return exitCode;
}

// 写入 changes 与 warnings 数组
void WritePlanArrays(Json::JsonWriter& writer, const Platform::InstallPlan& plan, bool hasRemoveWarning)
{
    writer.Key("changes");
    writer.BeginArray();
    for (size_t index = 0; index < plan.changes.Count(); ++index) {
        writer.Text(plan.changes.At(index));
    }
    writer.EndArray();

    writer.Key("warnings");
    writer.BeginArray();
    if (hasRemoveWarning) {
        writer.Text(Base::TextView::FromCString("Some packages will be removed."));
    }
    writer.EndArray();
}

Base::Status Handle(Tools::ToolContext& context, const Json::JsonValue& arguments, Json::JsonWriter& result)
{
    Platform::PackageFormat kind = Platform::PackageFormat::NONE;
    const char* program = nullptr;
    DetectInstaller(kind, program);
    return Tools::PackageInstall::InstallPackage(context, arguments, kind, program, result);
}

}

namespace Tools::PackageInstall {

Base::Status InstallPackage(ToolContext& context, const Json::JsonValue& arguments, Platform::PackageFormat kind, const char* program, Json::JsonWriter& result)
{
    if (kind == Platform::PackageFormat::NONE || program == nullptr) {
        return Base::Status::Fail(Base::StatusCode::UNAVAILABLE, "no package manager");
    }

    Tools::ToolArguments args(context.arena, arguments);
    Base::Status status = args.AllowOnly(ALLOWED_ARGUMENTS, sizeof(ALLOWED_ARGUMENTS) / sizeof(ALLOWED_ARGUMENTS[0]));
    if (!status.IsOk()) {
        return status;
    }

    Base::TextView package = { nullptr, 0 };
    Base::TextView confirmCode = { nullptr, 0 };

    status = args.ReadText("package", MAX_PACKAGE_BYTES, package);
    if (!status.IsOk()) {
        return status;
    }
    if (package.length == 0) {
        return Base::Status::Fail(Base::StatusCode::INVALID_ARGUMENT, "package: required");
    }

    status = args.ReadText("confirm_code", MAX_CONFIRM_CODE_BYTES, confirmCode);
    if (!status.IsOk()) {
        return status;
    }

    Policy::ToolGuard* guard = nullptr;
    status = Tools::RequireGuard(context, guard);
    if (!status.IsOk()) {
        return status;
    }

    Base::Arena localArena(LOCAL_ARENA_CHUNK, LOCAL_ARENA_MAX);
    const bool isFile = (package.data[0] == '/');
    Base::TextView localSha256 = { nullptr, 0 };
    const char* packageCString = Tools::CopyCString(localArena, package);
    if (packageCString == nullptr) {
        return Base::Status::Fail(Base::StatusCode::UNAVAILABLE, "out of request memory");
    }

    if (isFile) {
        if (!Policy::IsNormalizedPath(package)) {
            return Base::Status::Fail(Base::StatusCode::INVALID_ARGUMENT, "package file path must be normalized");
        }
        if (!package.StartsWith(Base::TextView::FromCString("/tmp/"))) {
            return Base::Status::Fail(Base::StatusCode::PERMISSION_DENIED, "local package file must be under /tmp/");
        }
        const Base::TextView expectedSuffix = (kind == Platform::PackageFormat::OPKG)
            ? Base::TextView::FromCString(".ipk")
            : Base::TextView::FromCString(".apk");
        if (!package.EndsWith(expectedSuffix)) {
            return Base::Status::Fail(Base::StatusCode::INVALID_ARGUMENT, "invalid local package file extension");
        }
        size_t lastSlash = 0;
        for (size_t index = package.length; index > 0; --index) {
            if (package.data[index - 1] == '/') {
                lastSlash = index - 1;
                break;
            }
        }
        Base::TextView parentView = (lastSlash == 0) ? Base::TextView::FromCString("/") : package.Slice(0, lastSlash);
        const char* parentCString = Tools::CopyCString(localArena, parentView);
        if (parentCString == nullptr) {
            return Base::Status::Fail(Base::StatusCode::UNAVAILABLE, "out of request memory");
        }
        char resolvedParent[PATH_MAX];
        if (realpath(parentCString, resolvedParent) == nullptr ||
            !Base::TextView::FromCString(resolvedParent).Equals(parentView)) {
            return Base::Status::Fail(Base::StatusCode::PERMISSION_DENIED, "parent directory is not a real path");
        }
        status = HashLocalPackage(localArena, packageCString, localSha256);
        if (!status.IsOk()) {
            return status;
        }
    } else {
        if (!IsValidPackageName(package)) {
            return Base::Status::Fail(Base::StatusCode::INVALID_ARGUMENT, "invalid package name");
        }
        if (package.Equals(Base::TextView::FromCString("openwrt-mcp"))) {
            return Base::Status::Fail(Base::StatusCode::PERMISSION_DENIED, "this server cannot change its own package");
        }
    }

    // 检查是否有上一次同包名的异步安装结果
    Json::JsonDocument previousDoc;
    bool hasPreviousResult = false;
    if (confirmCode.length == 0) {
        Base::TextBuffer prevBuffer(localArena, 16384);
        if (System::ReadStateFile(guard->StateDirectory(), STATE_RESULT, prevBuffer).IsOk()) {
            if (previousDoc.Parse(prevBuffer.View()).IsOk()) {
                Json::JsonValue prevPkg;
                Base::TextView prevPkgText = { nullptr, 0 };
                if (previousDoc.Root().FindMember("package", prevPkg) &&
                    prevPkg.GetText(prevPkgText) &&
                    prevPkgText.Equals(package)) {
                    hasPreviousResult = true;
                    (void)System::RemoveStateFile(guard->StateDirectory(), STATE_RESULT);
                }
            }
        }
    }

    Platform::InstallTarget target{ isFile, package };
    const char* const* simArgs = nullptr;
    status = Platform::BuildInstallCommand(localArena, kind, program, target, true, simArgs);
    if (!status.IsOk()) {
        return status;
    }

    Base::TextBuffer simOut(localArena, 65536);
    Base::TextBuffer simErr(localArena, 65536);
    System::ProcessResult simRes;
    const int64_t nowMs = System::MonotonicMs();
    const int64_t simLimitA = nowMs + SIMULATE_TIMEOUT_MS;
    const int64_t simLimitB = context.deadlineMs - 5000;
    const int64_t simDeadline = (simLimitA < simLimitB) ? simLimitA : simLimitB;
    status = System::RunProcess(simArgs, simDeadline, simOut, simErr, simRes);
    if (!status.IsOk()) {
        return status;
    }
    if (!simRes.exited || simRes.exitCode != 0) {
        Base::TextView errView = simErr.View().length > 0 ? simErr.View() : simOut.View();
        if (errView.length > MAX_REFUSAL_OUTPUT_BYTES) {
            errView = errView.Slice(0, MAX_REFUSAL_OUTPUT_BYTES);
        }
        Base::TextView redacted = { nullptr, 0 };
        if (!Policy::RedactText(localArena, errView, redacted).IsOk()) {
            redacted = Base::TextView::FromCString("***");
        }
        Base::TextBuffer msgBuffer(context.arena, MAX_REFUSAL_OUTPUT_BYTES + 64);
        if (!msgBuffer.Append(Base::TextView::FromCString("the package manager refused the package: ")).IsOk() ||
            !msgBuffer.Append(redacted).IsOk()) {
            return Base::Status::Fail(Base::StatusCode::UNAVAILABLE, "the package manager refused the package");
        }
        const char* msgCString = nullptr;
        if (!msgBuffer.ToCString(msgCString).IsOk()) {
            return Base::Status::Fail(Base::StatusCode::UNAVAILABLE, "the package manager refused the package");
        }
        return Base::Status::Fail(Base::StatusCode::UNAVAILABLE, msgCString);
    }

    if (simOut.IsTruncated()) {
        return Base::Status::Fail(Base::StatusCode::UNAVAILABLE, "the simulated change list is too long");
    }

    Platform::InstallPlan plan(localArena);
    status = Platform::ParseInstallPlan(localArena, kind, simOut.View(), plan);
    if (!status.IsOk()) {
        return status;
    }
    if (plan.touchesSelf) {
        return Base::Status::Fail(Base::StatusCode::PERMISSION_DENIED, "this server cannot change its own package");
    }
    if (plan.changes.Count() == 0) {
        result.BeginObject();
        result.Key("applied");
        result.Bool(false);
        result.Key("changes");
        result.BeginArray();
        result.EndArray();
        result.Key("message");
        result.Text(Base::TextView::FromCString("Nothing to do."));
        if (hasPreviousResult) {
            result.Key("previousResult");
            (void)previousDoc.Root().WriteTo(result);
        }
        Tools::WriteDataNotice(result);
        result.EndObject();
        return Base::Status::Ok();
    }

    bool hasRemoveWarning = false;
    for (size_t index = 0; index < plan.changes.Count(); ++index) {
        if (plan.changes.At(index).StartsWith(Base::TextView::FromCString("remove "))) {
            hasRemoveWarning = true;
            break;
        }
    }

    Base::TextBuffer boundBuffer(localArena, 65536);
    Json::JsonWriter boundWriter(boundBuffer);
    boundWriter.BeginObject();
    boundWriter.Key("package");
    boundWriter.Text(package);
    if (isFile) {
        boundWriter.Key("sha256");
        boundWriter.Text(localSha256);
    }
    boundWriter.Key("changes");
    boundWriter.BeginArray();
    for (size_t index = 0; index < plan.changes.Count(); ++index) {
        boundWriter.Text(plan.changes.At(index));
    }
    boundWriter.EndArray();
    boundWriter.EndObject();
    status = boundWriter.Finish();
    if (!status.IsOk()) {
        return status;
    }

    if (confirmCode.length > 0) {
        Base::TextBuffer runningBuffer(localArena, 64);
        if (System::ReadStateFile(guard->StateDirectory(), STATE_RUNNING, runningBuffer).IsOk()) {
            int64_t runningPid = 0;
            if (runningBuffer.View().Trim().ParseInt64(runningPid) && runningPid > 0) {
                if (kill(static_cast<pid_t>(runningPid), 0) == 0 || errno == EPERM) {
                    return Base::Status::Fail(Base::StatusCode::UNAVAILABLE, "another installation is running");
                }
            }
            (void)System::RemoveStateFile(guard->StateDirectory(), STATE_RUNNING);
        }
    }

    Tools::Confirmation confirmation;
    status = Tools::CheckConfirmation(context, "package_install", boundBuffer.View(), confirmCode, confirmation);
    if (!status.IsOk()) {
        return status;
    }
    if (!confirmation.isConfirmed) {
        result.BeginObject();
        Tools::WriteConfirmationRequest(result, confirmation);
        WritePlanArrays(result, plan, hasRemoveWarning);
        if (hasPreviousResult) {
            result.Key("previousResult");
            (void)previousDoc.Root().WriteTo(result);
        }
        Tools::WriteDataNotice(result);
        result.EndObject();
        return Base::Status::Ok();
    }

    if (isFile) {
        Base::TextView currentSha256 = { nullptr, 0 };
        status = HashLocalPackage(localArena, packageCString, currentSha256);
        if (!status.IsOk()) {
            return status;
        }
        if (!currentSha256.Equals(localSha256)) {
            return Base::Status::Fail(Base::StatusCode::INVALID_ARGUMENT, "the file has changed");
        }
    }

    Base::TextBuffer auditBuffer(localArena, MAX_PACKAGE_BYTES + 32);
    if (!auditBuffer.Append(Base::TextView::FromCString("install ")).IsOk() ||
        !auditBuffer.Append(package).IsOk()) {
        return Base::Status::Fail(Base::StatusCode::UNAVAILABLE, "out of request memory");
    }
    Tools::RecordChange(context, "package_install", auditBuffer.View());

    Base::TextBuffer pidBuffer(localArena, 32);
    if (!pidBuffer.AppendInt64(static_cast<int64_t>(getpid())).IsOk() ||
        !System::CreateStateFile(guard->StateDirectory(), STATE_RUNNING, pidBuffer.View()).IsOk()) {
        return Base::Status::Fail(Base::StatusCode::UNAVAILABLE, "another installation is running");
    }

    (void)System::RemoveStateFile(guard->StateDirectory(), STATE_RESULT);

    uint64_t freeBytesBefore = 0;
    (void)System::ReadFreeSpace("/", freeBytesBefore);

    const char* const* installArgs = nullptr;
    status = Platform::BuildInstallCommand(localArena, kind, program, target, false, installArgs);
    if (!status.IsOk()) {
        (void)System::RemoveStateFile(guard->StateDirectory(), STATE_RUNNING);
        return status;
    }

    DetachedInstallContext taskContext;
    taskContext.stateDirectory = guard->StateDirectory();
    taskContext.packageText = packageCString;
    taskContext.arguments = installArgs;

    pid_t childPid = 0;
    status = System::StartDetached(DetachedInstallTask, &taskContext, childPid);
    if (!status.IsOk()) {
        (void)System::RemoveStateFile(guard->StateDirectory(), STATE_RUNNING);
        return status;
    }

    const int64_t waitDeadline = context.deadlineMs - WAIT_MARGIN_MS;
    Json::JsonDocument resultDoc;
    bool resultReady = false;
    while (System::MonotonicMs() < waitDeadline) {
        Base::Arena pollArena(16384, 65536);
        Base::TextBuffer resBuffer(pollArena, 16384);
        if (System::ReadStateFile(guard->StateDirectory(), STATE_RESULT, resBuffer).IsOk()) {
            if (resultDoc.Parse(resBuffer.View()).IsOk()) {
                Json::JsonValue resPkg;
                Base::TextView resPkgText = { nullptr, 0 };
                if (resultDoc.Root().FindMember("package", resPkg) &&
                    resPkg.GetText(resPkgText) &&
                    resPkgText.Equals(package)) {
                    resultReady = true;
                    (void)System::RemoveStateFile(guard->StateDirectory(), STATE_RESULT);
                    break;
                }
            }
        }
        struct timespec sleepTime;
        sleepTime.tv_sec = 0;
        sleepTime.tv_nsec = 50000000;
        nanosleep(&sleepTime, nullptr);
    }

    result.BeginObject();
    result.Key("applied");
    result.Bool(true);
    if (resultReady) {
        uint64_t freeBytesAfter = 0;
        (void)System::ReadFreeSpace("/", freeBytesAfter);

        int64_t exitCode = 1;
        Json::JsonValue exitVal;
        if (resultDoc.Root().FindMember("exitCode", exitVal)) {
            (void)exitVal.GetInt64(exitCode);
        }
        Base::TextView outputText = { nullptr, 0 };
        Json::JsonValue outVal;
        if (resultDoc.Root().FindMember("output", outVal)) {
            (void)outVal.GetText(outputText);
        }

        result.Key("outcome");
        result.Text(Base::TextView::FromCString(exitCode == 0 ? "completed" : "failed"));
        result.Key("exitCode");
        result.Int64(exitCode);
        result.Key("output");
        result.Text(outputText);
        result.Key("freeBytesBefore");
        result.Uint64(freeBytesBefore);
        result.Key("freeBytesAfter");
        result.Uint64(freeBytesAfter);
    } else {
        result.Key("outcome");
        result.Text(Base::TextView::FromCString("running"));
        result.Key("message");
        result.Text(Base::TextView::FromCString("Call package_install again with the same package to see the result."));
    }
    WritePlanArrays(result, plan, hasRemoveWarning);
    Tools::WriteDataNotice(result);
    result.EndObject();
    return Base::Status::Ok();
}

extern const ToolSpec SPEC;
const ToolSpec SPEC = {
    "package_install",
    "Install a package",
    "Install one package by name or from a local package file. The first call only simulates and returns a one-time confirm code. Package feeds are not updated.",
    "{\"type\":\"object\",\"additionalProperties\":false,\"required\":[\"package\"],\"properties\":{\"package\":{\"type\":\"string\",\"maxLength\":4095,\"description\":\"Package name or local package file path under /tmp/.\"},\"confirm_code\":{\"type\":\"string\",\"maxLength\":10,\"description\":\"One-time confirmation code returned by the preview call.\"}}}",
    RiskLevel::DANGEROUS,
    IsAvailable,
    Handle
};

}
