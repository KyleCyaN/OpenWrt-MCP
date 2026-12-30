// 启动 gdbserver 调试会话工具。
// SPDX-License-Identifier: GPL-3.0-only
#include "Base/Arena.h"
#include "Base/Array.h"
#include "Base/Status.h"
#include "Base/TextBuffer.h"
#include "Base/TextView.h"
#include "Json/JsonValue.h"
#include "Json/JsonWriter.h"
#include "Platform/DebugSession.h"
#include "Policy/ToolGuard.h"
#include "System/ProcFs.h"
#include "Tools/GuardSupport.h"
#include "Tools/ProcessGuard.h"
#include "Tools/Tool.h"
#include "Tools/ToolSupport.h"

#include <limits.h>
#include <stdio.h>
#include <stdlib.h>
#include <sys/stat.h>
#include <unistd.h>

namespace {

const char* const GDBSERVER_PATHS[] = {
    "/usr/bin/gdbserver",
    "/usr/sbin/gdbserver",
    "/bin/gdbserver",
    nullptr,
};

const char* const ALLOWED_ARGUMENTS[] = {
    "processId",
    "program",
    "arguments",
    "port",
    "lifetimeSeconds",
};

const size_t MAX_PROGRAM_ARGUMENTS = 32;
const size_t MAX_ARGUMENT_BYTES = 4096;
const size_t LOCAL_ARENA_CHUNK = 65536;
const size_t LOCAL_ARENA_MAX = 1048576;

bool IsAvailable()
{
    return Tools::FindExecutable(GDBSERVER_PATHS) != nullptr;
}

}  // namespace

namespace Tools::DebugServerStart {

Base::Status BuildDebugArguments(Base::Arena& arena, const char* gdbServer, int processId, Base::TextView program, const Base::Array<Base::TextView>& programArguments, const char* const*& arguments)
{
    if (gdbServer == nullptr) {
        return Base::Status::Fail(Base::StatusCode::INVALID_ARGUMENT, "gdbServer: required");
    }

    if (processId > 0) {
        char pidBuffer[32];
        int pidWritten = snprintf(pidBuffer, sizeof(pidBuffer), "%d", processId);
        if (pidWritten < 0 || static_cast<size_t>(pidWritten) >= sizeof(pidBuffer)) {
            return Base::Status::Fail(Base::StatusCode::INTERNAL, "failed to format processId");
        }
        const char* pidArg = Tools::CopyCString(arena, Base::TextView::FromCString(pidBuffer));
        if (pidArg == nullptr) {
            return Base::Status::Fail(Base::StatusCode::UNAVAILABLE, "out of memory");
        }

        const char** argv = static_cast<const char**>(arena.Allocate(sizeof(const char*) * 6, alignof(const char*)));
        if (argv == nullptr) {
            return Base::Status::Fail(Base::StatusCode::UNAVAILABLE, "out of memory");
        }
        argv[0] = gdbServer;
        argv[1] = "--once";
        argv[2] = "--attach";
        argv[3] = "-";
        argv[4] = pidArg;
        argv[5] = nullptr;
        arguments = argv;
        return Base::Status::Ok();
    }

    const char* programArg = Tools::CopyCString(arena, program);
    if (programArg == nullptr) {
        return Base::Status::Fail(Base::StatusCode::INVALID_ARGUMENT, "program: invalid string");
    }

    size_t totalCount = 4 + programArguments.Count() + 1;
    const char** argv = static_cast<const char**>(arena.Allocate(sizeof(const char*) * totalCount, alignof(const char*)));
    if (argv == nullptr) {
        return Base::Status::Fail(Base::StatusCode::UNAVAILABLE, "out of memory");
    }
    argv[0] = gdbServer;
    argv[1] = "--once";
    argv[2] = "-";
    argv[3] = programArg;
    for (size_t index = 0; index < programArguments.Count(); ++index) {
        const char* copiedArg = Tools::CopyCString(arena, programArguments.At(index));
        if (copiedArg == nullptr) {
            return Base::Status::Fail(Base::StatusCode::INVALID_ARGUMENT, "arguments: invalid string");
        }
        argv[4 + index] = copiedArg;
    }
    argv[4 + programArguments.Count()] = nullptr;
    arguments = argv;
    return Base::Status::Ok();
}

static Base::Status Handle(ToolContext& context, const Json::JsonValue& arguments, Json::JsonWriter& result)
{
    Tools::ToolArguments parser(context.arena, arguments);
    Base::Status status = parser.AllowOnly(ALLOWED_ARGUMENTS, sizeof(ALLOWED_ARGUMENTS) / sizeof(ALLOWED_ARGUMENTS[0]));
    if (!status.IsOk()) {
        return status;
    }

    int64_t processId = -1;
    status = parser.ReadInt64("processId", 1, 4194304, processId);
    if (!status.IsOk()) {
        return status;
    }

    Base::TextView program = {nullptr, 0};
    status = parser.ReadText("program", 4095, program);
    if (!status.IsOk()) {
        return status;
    }

    int64_t port = 2345;
    status = parser.ReadInt64("port", 1024, 65535, port);
    if (!status.IsOk()) {
        return status;
    }

    int64_t lifetimeSeconds = 600;
    status = parser.ReadInt64("lifetimeSeconds", 60, 3600, lifetimeSeconds);
    if (!status.IsOk()) {
        return status;
    }

    Base::Arena localArena(LOCAL_ARENA_CHUNK, LOCAL_ARENA_MAX);
    Base::Array<Base::TextView> programArguments(localArena);
    bool hasProgramArguments = false;
    Json::JsonValue argsValue;
    if (arguments.FindMember("arguments", argsValue) && argsValue.Type() != Json::JsonType::NONE) {
        if (argsValue.Type() != Json::JsonType::ARRAY) {
            return Base::Status::Fail(Base::StatusCode::INVALID_ARGUMENT, "arguments: must be an array");
        }
        size_t count = argsValue.ItemCount();
        if (count > MAX_PROGRAM_ARGUMENTS) {
            return Base::Status::Fail(Base::StatusCode::INVALID_ARGUMENT, "arguments: too many items");
        }
        hasProgramArguments = true;
        for (size_t index = 0; index < count; ++index) {
            Json::JsonValue item;
            Base::TextView itemText = {nullptr, 0};
            if (!argsValue.ItemAt(index, item) || !item.GetText(itemText)) {
                return Base::Status::Fail(Base::StatusCode::INVALID_ARGUMENT, "arguments: items must be strings");
            }
            if (itemText.length > MAX_ARGUMENT_BYTES) {
                return Base::Status::Fail(Base::StatusCode::INVALID_ARGUMENT, "arguments: item too long");
            }
            status = programArguments.Push(itemText);
            if (!status.IsOk()) {
                return status;
            }
        }
    }

    bool hasProcessId = processId > 0;
    bool hasProgram = program.length > 0;
    if (hasProcessId == hasProgram) {
        return Base::Status::Fail(Base::StatusCode::INVALID_ARGUMENT, "provide exactly one of processId or program");
    }
    if (hasProcessId && hasProgramArguments) {
        return Base::Status::Fail(Base::StatusCode::INVALID_ARGUMENT, "arguments: only allowed with program");
    }

    Policy::ToolGuard* guard = nullptr;
    status = Tools::RequireGuard(context, guard);
    if (!status.IsOk()) {
        return status;
    }

    const char* gdbServer = Tools::FindExecutable(GDBSERVER_PATHS);
    if (gdbServer == nullptr) {
        return Base::Status::Fail(Base::StatusCode::UNAVAILABLE, "gdbserver is not available");
    }

    if (hasProcessId) {
        status = Tools::CheckProcessTarget(localArena, System::PROC_ROOT, static_cast<int>(processId), static_cast<int>(getpid()));
        if (!status.IsOk()) {
            return status;
        }
    } else {
        if (!Policy::IsNormalizedPath(program)) {
            return Base::Status::Fail(Base::StatusCode::INVALID_ARGUMENT, "program: must be a normalized absolute path");
        }
        if (!Policy::IsUnderGrantedPath(guard->Grants().runPaths, program)) {
            return Base::Status::Fail(Base::StatusCode::PERMISSION_DENIED, "program: not in run_path");
        }
        if (Policy::IsImmutablePath(program)) {
            return Base::Status::Fail(Base::StatusCode::PERMISSION_DENIED, "program: path is immutable");
        }
        const char* programPath = Tools::CopyCString(localArena, program);
        if (programPath == nullptr) {
            return Base::Status::Fail(Base::StatusCode::INVALID_ARGUMENT, "program: invalid path");
        }
        char resolvedPath[PATH_MAX];
        if (realpath(programPath, resolvedPath) == nullptr) {
            return Base::Status::Fail(Base::StatusCode::PERMISSION_DENIED, "program: cannot resolve path");
        }
        if (!Base::TextView::FromCString(resolvedPath).Equals(program)) {
            return Base::Status::Fail(Base::StatusCode::PERMISSION_DENIED, "program: must not be a symlink");
        }
        struct stat fileStat = {};
        if (lstat(resolvedPath, &fileStat) != 0 || !S_ISREG(fileStat.st_mode)) {
            return Base::Status::Fail(Base::StatusCode::PERMISSION_DENIED, "program: must be a regular file");
        }
        if (access(resolvedPath, X_OK) != 0) {
            return Base::Status::Fail(Base::StatusCode::PERMISSION_DENIED, "program: must be executable");
        }
        if ((fileStat.st_mode & (S_IWGRP | S_IWOTH)) != 0) {
            return Base::Status::Fail(Base::StatusCode::PERMISSION_DENIED, "program: must not be writable by group or others");
        }
    }

    const char* const* debugArguments = nullptr;
    status = BuildDebugArguments(localArena, gdbServer, static_cast<int>(processId), program, programArguments, debugArguments);
    if (!status.IsOk()) {
        return status;
    }

    Base::TextBuffer detailBuffer(localArena, 4096);
    if (hasProcessId) {
        char detailText[128];
        int written = snprintf(detailText, sizeof(detailText), "gdbserver port=%d pid=%d", static_cast<int>(port), static_cast<int>(processId));
        if (written > 0 && static_cast<size_t>(written) < sizeof(detailText)) {
            (void)detailBuffer.Append(Base::TextView::FromCString(detailText));
        }
    } else {
        char prefixText[64];
        int written = snprintf(prefixText, sizeof(prefixText), "gdbserver port=%d program=", static_cast<int>(port));
        if (written > 0 && static_cast<size_t>(written) < sizeof(prefixText)) {
            (void)detailBuffer.Append(Base::TextView::FromCString(prefixText));
            (void)detailBuffer.Append(program);
        }
    }
    Tools::RecordChange(context, "debug_server_start", detailBuffer.View());

    Platform::DebugRequest request = {};
    request.arguments = debugArguments;
    request.port = static_cast<uint16_t>(port);
    request.lifetimeSeconds = static_cast<int>(lifetimeSeconds);

    Platform::DebugSession session = {};
    status = Platform::StartDebugSession(context.arena, guard->StateDirectory(), request, context.deadlineMs, session);
    if (!status.IsOk()) {
        return status;
    }

    char sshForward[128];
    int sshWritten = snprintf(sshForward, sizeof(sshForward), "ssh -L %d:127.0.0.1:%d root@<device>", static_cast<int>(session.port), static_cast<int>(session.port));
    if (sshWritten < 0 || static_cast<size_t>(sshWritten) >= sizeof(sshForward)) {
        return Base::Status::Fail(Base::StatusCode::INTERNAL, "failed to format sshForward");
    }

    char gdbCommand[64];
    int gdbWritten = snprintf(gdbCommand, sizeof(gdbCommand), "target remote 127.0.0.1:%d", static_cast<int>(session.port));
    if (gdbWritten < 0 || static_cast<size_t>(gdbWritten) >= sizeof(gdbCommand)) {
        return Base::Status::Fail(Base::StatusCode::INTERNAL, "failed to format gdbCommand");
    }

    result.BeginObject();
    result.Key("sessionId");
    result.Text(session.id);
    result.Key("port");
    result.Int64(static_cast<int64_t>(session.port));
    result.Key("processId");
    result.Int64(static_cast<int64_t>(session.processId));
    result.Key("expiresInSeconds");
    result.Int64(lifetimeSeconds);
    result.Key("sshForward");
    result.Text(Base::TextView::FromCString(sshForward));
    result.Key("gdbCommand");
    result.Text(Base::TextView::FromCString(gdbCommand));
    Tools::WriteDataNotice(result);
    result.EndObject();
    return Base::Status::Ok();
}

extern const ToolSpec SPEC;
const ToolSpec SPEC = {
    "debug_server_start",
    "Start a debug server",
    "Start gdbserver for a running process or a program. It only listens on 127.0.0.1 of the device; forward the port over SSH. The target is attached when the debugger connects. It ends automatically at the time limit.",
    "{\"type\":\"object\",\"additionalProperties\":false,\"properties\":{\"processId\":{\"type\":\"integer\",\"description\":\"Running process ID to attach to\",\"minimum\":1,\"maximum\":4194304},\"program\":{\"type\":\"string\",\"description\":\"Normalized absolute path to program to run\"},\"arguments\":{\"type\":\"array\",\"description\":\"Program arguments (only with program)\",\"items\":{\"type\":\"string\"}},\"port\":{\"type\":\"integer\",\"description\":\"TCP port on 127.0.0.1\",\"minimum\":1024,\"maximum\":65535,\"default\":2345},\"lifetimeSeconds\":{\"type\":\"integer\",\"description\":\"Session lifetime in seconds\",\"minimum\":60,\"maximum\":3600,\"default\":600}}}",
    RiskLevel::NEEDS_GRANT,
    IsAvailable,
    Handle,
};

}  // namespace Tools::DebugServerStart
