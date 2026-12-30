// plugin_inspect 工具：查看单个插件的服务、进程、内存、监听端口、配置名和最近日志。
// SPDX-License-Identifier: GPL-3.0-only

#include "Tools/Tool.h"

#include "Base/Arena.h"
#include "Base/Array.h"
#include "Base/Status.h"
#include "Base/TextBuffer.h"
#include "Base/TextView.h"
#include "Json/JsonValue.h"
#include "Json/JsonWriter.h"
#include "Platform/LogRecords.h"
#include "Platform/PluginCatalog.h"
#include "Platform/PluginConflicts.h"
#include "Platform/PluginState.h"
#include "Platform/ServiceManager.h"
#include "Policy/PathGuard.h"
#include "Policy/Redactor.h"
#include "System/ProcFs.h"
#include "Tools/ToolSupport.h"

#include <errno.h>
#include <stddef.h>
#include <stdint.h>
#include <sys/stat.h>
#include <unistd.h>

namespace Tools::PluginInspect {

namespace {

const size_t LOCAL_ARENA_CHUNK_BYTES = 65536;
const size_t LOCAL_ARENA_MAX_BYTES = 33554432;
const int PLUGIN_ENV_TIMEOUT_MS = 5000;
const int SYSLOG_TIMEOUT_MS = 3000;

const size_t MAX_ID_BYTES = 128;
const int64_t DEFAULT_LOG_LINES = 30;
const int64_t MAX_LOG_LINES = 200;
const size_t MAX_PROCESSES = 64;
const size_t MAX_PORTS = 128;
const size_t MAX_LOG_FILE_TAIL_BYTES = 65536;
const int MAX_SYSLOG_READ = 2000;
const size_t MAX_LOG_LINE_BYTES = 1024;
const size_t MAX_DEVICE_TEXT_BYTES = 120000;

const char* const ALLOWED_ARGUMENTS[] = {"id", "logLines"};
const size_t ALLOWED_ARGUMENT_COUNT = sizeof(ALLOWED_ARGUMENTS) / sizeof(ALLOWED_ARGUMENTS[0]);

const char* const DEADLINE_REACHED_MESSAGE = "deadline reached";
const char* const NOT_INSTALLED_MESSAGE = "plugin is not installed";
const char* const REDACTED_FALLBACK = "***";

void WriteRedactedText(Base::Arena& arena, Base::TextView raw, Json::JsonWriter& writer, size_t& writtenBytes)
{
    Base::TextView redacted = Base::TextView::FromCString("");
    if (!Policy::RedactText(arena, raw, redacted).IsOk()) {
        redacted = Base::TextView::FromCString(REDACTED_FALLBACK);
    }
    writtenBytes += redacted.length;
    writer.Text(redacted);
}

bool HasScriptInEnvironment(Base::TextView serviceName, const Platform::PluginEnvironment& env)
{
    for (size_t index = 0; index < env.services.Count(); ++index) {
        const Platform::ServiceInfo& svc = env.services.At(index);
        if (svc.hasScript && svc.name.Equals(serviceName)) {
            return true;
        }
    }
    return false;
}

bool HasConfigInEnvironment(Base::TextView configName, const Platform::PluginEnvironment& env)
{
    for (size_t index = 0; index < env.configurations.Count(); ++index) {
        if (env.configurations.At(index).Equals(configName)) {
            return true;
        }
    }
    return false;
}

bool ContainsInt(const Base::Array<int>& list, int value)
{
    for (size_t index = 0; index < list.Count(); ++index) {
        if (list.At(index) == value) {
            return true;
        }
    }
    return false;
}

bool ContainsText(const Base::Array<Base::TextView>& list, Base::TextView value)
{
    for (size_t index = 0; index < list.Count(); ++index) {
        if (list.At(index).Equals(value)) {
            return true;
        }
    }
    return false;
}

bool IsProcessInDescriptor(Base::TextView processName, const Platform::PluginDescriptor& desc)
{
    return ContainsText(desc.processes, processName) || ContainsText(desc.services, processName);
}

// 把非合法 UTF-8 字节替换成 '?'，并限制最大字节数且不在 UTF-8 字符中间截断
Base::TextView SanitizeUtf8AndTruncate(Base::Arena& arena, Base::TextView input, size_t maxBytes)
{
    Base::TextBuffer buffer(arena, maxBytes);
    size_t index = 0;
    while (index < input.length && buffer.View().length < maxBytes) {
        const uint8_t byte0 = static_cast<uint8_t>(input.data[index]);
        size_t seqLen = 1;
        bool valid = false;

        if (byte0 < 0x80U) {
            seqLen = 1;
            valid = true;
        } else if ((byte0 & 0xE0U) == 0xC0U && index + 1 < input.length) {
            const uint8_t byte1 = static_cast<uint8_t>(input.data[index + 1]);
            if (byte0 >= 0xC2U && (byte1 & 0xC0U) == 0x80U) {
                seqLen = 2;
                valid = true;
            }
        } else if ((byte0 & 0xF0U) == 0xE0U && index + 2 < input.length) {
            const uint8_t byte1 = static_cast<uint8_t>(input.data[index + 1]);
            const uint8_t byte2 = static_cast<uint8_t>(input.data[index + 2]);
            if ((byte1 & 0xC0U) == 0x80U && (byte2 & 0xC0U) == 0x80U) {
                seqLen = 3;
                valid = true;
            }
        } else if ((byte0 & 0xF8U) == 0xF0U && index + 3 < input.length) {
            const uint8_t byte1 = static_cast<uint8_t>(input.data[index + 1]);
            const uint8_t byte2 = static_cast<uint8_t>(input.data[index + 2]);
            const uint8_t byte3 = static_cast<uint8_t>(input.data[index + 3]);
            if (byte0 <= 0xF4U && (byte1 & 0xC0U) == 0x80U &&
                (byte2 & 0xC0U) == 0x80U && (byte3 & 0xC0U) == 0x80U) {
                seqLen = 4;
                valid = true;
            }
        }

        if (valid) {
            if (buffer.View().length + seqLen > maxBytes) {
                break;
            }
            (void)buffer.Append(input.Slice(index, seqLen));
            index += seqLen;
        } else {
            if (buffer.View().length + 1 > maxBytes) {
                break;
            }
            (void)buffer.Append(Base::TextView::FromCString("?"));
            ++index;
        }
    }
    return buffer.View();
}

// 匹配默认端口用途
Base::TextView FindPortPurpose(const Platform::PluginDescriptor& desc, uint16_t port, const char* protocol)
{
    if (protocol == nullptr) {
        return Base::TextView::FromCString("");
    }
    const Base::TextView protoView = Base::TextView::FromCString(protocol);
    const bool isTcp = protoView.Equals(Base::TextView::FromCString("tcp")) ||
                       protoView.Equals(Base::TextView::FromCString("tcp6"));
    const bool isUdp = protoView.Equals(Base::TextView::FromCString("udp")) ||
                       protoView.Equals(Base::TextView::FromCString("udp6"));

    for (size_t index = 0; index < desc.ports.Count(); ++index) {
        const Platform::PluginPort& defPort = desc.ports.At(index);
        if (defPort.port != port) {
            continue;
        }
        if (defPort.protocol.Equals(Base::TextView::FromCString("both")) ||
            (isTcp && defPort.protocol.Equals(Base::TextView::FromCString("tcp"))) ||
            (isUdp && defPort.protocol.Equals(Base::TextView::FromCString("udp")))) {
            return defPort.purpose;
        }
    }
    return Base::TextView::FromCString("");
}

// 读取文件末尾最多 65536 字节，并按行脱敏放入 lines
void ReadLogFileTail(Base::Arena& arena, Base::TextView path, bool isProxy,
                     Base::Array<Base::TextView>& lines, uint64_t& hiddenLines, bool& opened)
{
    opened = false;
    int fileDescriptor = -1;
    Base::TextView realPath = Base::TextView::FromCString("");
    if (!Policy::OpenGuardedFile(arena, path, fileDescriptor, realPath).IsOk()) {
        return;
    }

    struct stat fileStat;
    if (fstat(fileDescriptor, &fileStat) != 0 || fileStat.st_size < 0) {
        close(fileDescriptor);
        return;
    }
    opened = true;

    const uint64_t fileSize = static_cast<uint64_t>(fileStat.st_size);
    const uint64_t offset = fileSize > MAX_LOG_FILE_TAIL_BYTES
        ? (fileSize - MAX_LOG_FILE_TAIL_BYTES)
        : 0;
    const size_t toRead = static_cast<size_t>(fileSize - offset);
    if (toRead == 0) {
        close(fileDescriptor);
        return;
    }

    char* rawBuffer = static_cast<char*>(arena.Allocate(toRead, 1));
    if (rawBuffer == nullptr) {
        close(fileDescriptor);
        return;
    }

    size_t totalRead = 0;
    while (totalRead < toRead) {
        const ssize_t bytesRead = pread(
            fileDescriptor,
            rawBuffer + totalRead,
            toRead - totalRead,
            static_cast<off_t>(offset + totalRead));
        if (bytesRead < 0) {
            if (errno == EINTR) {
                continue;
            }
            break;
        }
        if (bytesRead == 0) {
            break;
        }
        totalRead += static_cast<size_t>(bytesRead);
    }
    close(fileDescriptor);

    Base::TextView content = {rawBuffer, totalRead};
    if (offset > 0) {
        size_t firstNewline = 0;
        if (!content.Find(Base::TextView::FromCString("\n"), firstNewline)) {
            return;
        }
        content = content.Slice(firstNewline + 1, content.length - firstNewline - 1);
    }

    size_t lineStart = 0;
    for (size_t index = 0; index <= content.length; ++index) {
        if (index == content.length || content.data[index] == '\n') {
            Base::TextView line = content.Slice(lineStart, index - lineStart);
            if (line.length > 0 && line.data[line.length - 1] == '\r') {
                line = line.Slice(0, line.length - 1);
            }
            lineStart = index + 1;
            if (line.length == 0) {
                continue;
            }
            Base::TextView masked = Base::TextView::FromCString("");
            bool keep = false;
            if (isProxy) {
                keep = Platform::MaskProxyLogLine(arena, line, masked);
            } else {
                keep = Policy::RedactText(arena, line, masked).IsOk();
            }
            if (!keep) {
                ++hiddenLines;
                continue;
            }
            const Base::TextView clean = SanitizeUtf8AndTruncate(arena, masked, MAX_LOG_LINE_BYTES);
            (void)lines.Push(clean);
        }
    }
}

Base::Status HandlePluginInspect(ToolContext& context, const Json::JsonValue& arguments, Json::JsonWriter& result)
{
    Tools::ToolArguments args(context.arena, arguments);
    Base::Status status = args.AllowOnly(ALLOWED_ARGUMENTS, ALLOWED_ARGUMENT_COUNT);
    if (!status.IsOk()) {
        return status;
    }

    Base::TextView id = Base::TextView::FromCString("");
    status = args.ReadText("id", MAX_ID_BYTES, id);
    if (!status.IsOk()) {
        return status;
    }
    if (id.length == 0) {
        return Base::Status::Fail(Base::StatusCode::INVALID_ARGUMENT, "id: required");
    }

    int64_t logLines = DEFAULT_LOG_LINES;
    status = args.ReadInt64("logLines", 0, MAX_LOG_LINES, logLines);
    if (!status.IsOk()) {
        return status;
    }

    const int envTimeoutMs = Tools::RemainingTimeoutMs(context.deadlineMs, PLUGIN_ENV_TIMEOUT_MS);
    if (envTimeoutMs == 0) {
        return Base::Status::Fail(Base::StatusCode::TIMED_OUT, DEADLINE_REACHED_MESSAGE);
    }

    Base::Arena localArena(LOCAL_ARENA_CHUNK_BYTES, LOCAL_ARENA_MAX_BYTES);
    Base::Array<Platform::PluginDescriptor*> catalog(localArena);
    status = Platform::LoadPluginCatalog(localArena, catalog);
    if (!status.IsOk()) {
        return status;
    }

    Platform::PluginEnvironment env(localArena);
    status = Platform::LoadPluginEnvironment(localArena, context.deadlineMs, env);
    if (!status.IsOk()) {
        return status;
    }

    const Platform::PluginDescriptor* matchedDesc = nullptr;
    for (size_t index = 0; index < catalog.Count(); ++index) {
        if (catalog.At(index)->id.Equals(id)) {
            matchedDesc = catalog.At(index);
            break;
        }
    }
    if (matchedDesc == nullptr) {
        for (size_t index = 0; index < catalog.Count(); ++index) {
            if (ContainsText(catalog.At(index)->services, id)) {
                matchedDesc = catalog.At(index);
                break;
            }
        }
    }

    const Platform::ServiceInfo* unknownService = nullptr;
    if (matchedDesc == nullptr) {
        for (size_t index = 0; index < env.services.Count(); ++index) {
            const Platform::ServiceInfo& svc = env.services.At(index);
            if (svc.hasScript && svc.name.Equals(id)) {
                unknownService = &svc;
                break;
            }
        }
        if (unknownService == nullptr) {
            return Base::Status::Fail(Base::StatusCode::NOT_FOUND, NOT_INSTALLED_MESSAGE);
        }
    }

    if (matchedDesc != nullptr) {
        Platform::PluginState state(localArena);
        status = Platform::EvaluatePlugin(localArena, *matchedDesc, env, state);
        if (!status.IsOk()) {
            return status;
        }
        if (!state.isInstalled) {
            return Base::Status::Fail(Base::StatusCode::NOT_FOUND, NOT_INSTALLED_MESSAGE);
        }

        Base::Array<Platform::PortOwner> portOwners(localArena);
        (void)Platform::LoadPortOwners(localArena, System::PROC_ROOT, portOwners);

        const bool isProxy = matchedDesc->category.Equals(Base::TextView::FromCString("proxy"));
        Base::Array<Base::TextView> logSources(localArena);
        Base::Array<Base::TextView> fileLogLines(localArena);
        Base::Array<Base::TextView> sysLogLines(localArena);
        uint64_t hiddenLogLines = 0;

        if (logLines > 0) {
            for (size_t index = 0; index < matchedDesc->logFiles.Count(); ++index) {
                const Base::TextView logPath = matchedDesc->logFiles.At(index);
                bool opened = false;
                ReadLogFileTail(localArena, logPath, isProxy, fileLogLines, hiddenLogLines, opened);
                if (opened) {
                    (void)logSources.Push(logPath);
                }
            }

            const int syslogTimeoutMs = Tools::RemainingTimeoutMs(context.deadlineMs, SYSLOG_TIMEOUT_MS);
            if (syslogTimeoutMs > 0) {
                Base::Array<Platform::LogRecord> sysRecords(localArena);
                if (Platform::ReadSystemLog(localArena, context.deadlineMs, MAX_SYSLOG_READ, sysRecords).IsOk()) {
                    bool anySyslog = false;
                    for (size_t index = 0; index < sysRecords.Count(); ++index) {
                        const Platform::LogRecord& rec = sysRecords.At(index);
                        if (!IsProcessInDescriptor(rec.process, *matchedDesc)) {
                            continue;
                        }
                        anySyslog = true;
                        Base::TextBuffer combined(localArena, MAX_LOG_LINE_BYTES * 2);
                        (void)combined.Append(rec.process);
                        (void)combined.Append(Base::TextView::FromCString(": "));
                        (void)combined.Append(rec.message);

                        Base::TextView masked = Base::TextView::FromCString("");
                        bool keep = false;
                        if (isProxy) {
                            keep = Platform::MaskProxyLogLine(localArena, combined.View(), masked);
                        } else {
                            keep = Policy::RedactText(localArena, combined.View(), masked).IsOk();
                        }
                        if (!keep) {
                            ++hiddenLogLines;
                            continue;
                        }
                        const Base::TextView clean = SanitizeUtf8AndTruncate(localArena, masked, MAX_LOG_LINE_BYTES);
                        (void)sysLogLines.Push(clean);
                    }
                    if (anySyslog) {
                        (void)logSources.Push(Base::TextView::FromCString("system log"));
                    }
                }
            }
        }

        // 计算文件日志和系统日志各自输出的行数
        const size_t maxLogTotal = static_cast<size_t>(logLines);
        size_t sysTake = 0;
        size_t fileTake = 0;
        if (maxLogTotal > 0) {
            const size_t reservedSys = sysLogLines.Count() > 0 ? (maxLogTotal / 3) : 0;
            const size_t maxFile = maxLogTotal - reservedSys;
            fileTake = fileLogLines.Count() < maxFile ? fileLogLines.Count() : maxFile;
            const size_t remaining = maxLogTotal - fileTake;
            sysTake = sysLogLines.Count() < remaining ? sysLogLines.Count() : remaining;
        }
        const size_t fileStart = fileLogLines.Count() - fileTake;
        const size_t sysStart = sysLogLines.Count() - sysTake;

        size_t writtenTextBytes = 0;
        bool truncated = false;

        result.BeginObject();
        result.Key("id");
        result.Text(matchedDesc->id);
        result.Key("title");
        result.Text(matchedDesc->title);
        result.Key("category");
        result.Text(matchedDesc->category);
        result.Key("described");
        result.Bool(true);
        result.Key("verified");
        result.Bool(matchedDesc->isVerified);
        if (state.packageName.length > 0) {
            result.Key("package");
            WriteRedactedText(localArena, state.packageName, result, writtenTextBytes);
        }
        if (state.version.length > 0) {
            result.Key("version");
            WriteRedactedText(localArena, state.version, result, writtenTextBytes);
        }
        result.Key("services");
        result.BeginArray();
        for (size_t index = 0; index < matchedDesc->services.Count(); ++index) {
            const Base::TextView svcName = matchedDesc->services.At(index);
            if (HasScriptInEnvironment(svcName, env)) {
                WriteRedactedText(localArena, svcName, result, writtenTextBytes);
            }
        }
        result.EndArray();
        result.Key("configs");
        result.BeginArray();
        for (size_t index = 0; index < matchedDesc->configs.Count(); ++index) {
            const Base::TextView cfgName = matchedDesc->configs.At(index);
            if (HasConfigInEnvironment(cfgName, env)) {
                WriteRedactedText(localArena, cfgName, result, writtenTextBytes);
            }
        }
        result.EndArray();
        result.Key("runState");
        result.Text(Base::TextView::FromCString(Platform::PluginRunStateName(state.runState)));
        result.Key("enabled");
        result.Bool(state.isEnabled);

        uint64_t residentTotal = 0;
        size_t procWritten = 0;
        result.Key("processes");
        result.BeginArray();
        for (size_t index = 0; index < env.processes.Count(); ++index) {
            const System::ProcessInfo& proc = env.processes.At(index);
            if (!ContainsInt(state.processIds, proc.processId)) {
                continue;
            }
            residentTotal += proc.residentBytes;
            if (procWritten >= MAX_PROCESSES || writtenTextBytes >= MAX_DEVICE_TEXT_BYTES) {
                truncated = true;
                continue;
            }
            result.BeginObject();
            result.Key("pid");
            result.Int64(static_cast<int64_t>(proc.processId));
            result.Key("name");
            WriteRedactedText(localArena, proc.name, result, writtenTextBytes);
            result.Key("residentBytes");
            result.Uint64(proc.residentBytes);
            result.Key("cpuTicks");
            result.Uint64(proc.cpuTicks);
            result.Key("threads");
            result.Int64(proc.threadCount);
            result.EndObject();
            ++procWritten;
        }
        result.EndArray();

        result.Key("residentBytesTotal");
        result.Uint64(residentTotal);

        size_t portWritten = 0;
        result.Key("ports");
        result.BeginArray();
        for (size_t index = 0; index < portOwners.Count(); ++index) {
            const Platform::PortOwner& owner = portOwners.At(index);
            if (!ContainsInt(state.processIds, owner.processId)) {
                continue;
            }
            if (portWritten >= MAX_PORTS || writtenTextBytes >= MAX_DEVICE_TEXT_BYTES) {
                truncated = true;
                break;
            }
            result.BeginObject();
            result.Key("protocol");
            result.Text(Base::TextView::FromCString(owner.socket.protocol));
            result.Key("address");
            result.Text(owner.socket.address);
            result.Key("port");
            result.Uint64(static_cast<uint64_t>(owner.socket.port));
            const Base::TextView purpose = FindPortPurpose(*matchedDesc, owner.socket.port, owner.socket.protocol);
            if (purpose.length > 0) {
                result.Key("purpose");
                result.Text(purpose);
            }
            result.EndObject();
            ++portWritten;
        }
        result.EndArray();

        result.Key("defaultPorts");
        result.BeginArray();
        for (size_t index = 0; index < matchedDesc->ports.Count(); ++index) {
            const Platform::PluginPort& defPort = matchedDesc->ports.At(index);
            result.BeginObject();
            result.Key("port");
            result.Uint64(static_cast<uint64_t>(defPort.port));
            result.Key("protocol");
            result.Text(defPort.protocol);
            result.Key("purpose");
            result.Text(defPort.purpose);
            result.EndObject();
        }
        result.EndArray();

        result.Key("configurations");
        result.BeginArray();
        for (size_t index = 0; index < matchedDesc->configs.Count(); ++index) {
            const Base::TextView cfgName = matchedDesc->configs.At(index);
            if (HasConfigInEnvironment(cfgName, env)) {
                WriteRedactedText(localArena, cfgName, result, writtenTextBytes);
            }
        }
        result.EndArray();

        result.Key("logSources");
        result.BeginArray();
        for (size_t index = 0; index < logSources.Count(); ++index) {
            result.Text(logSources.At(index));
        }
        result.EndArray();

        result.Key("log");
        result.BeginArray();
        for (size_t index = fileStart; index < fileLogLines.Count(); ++index) {
            if (writtenTextBytes >= MAX_DEVICE_TEXT_BYTES) {
                truncated = true;
                break;
            }
            const Base::TextView line = fileLogLines.At(index);
            writtenTextBytes += line.length;
            result.Text(line);
        }
        for (size_t index = sysStart; index < sysLogLines.Count(); ++index) {
            if (writtenTextBytes >= MAX_DEVICE_TEXT_BYTES) {
                truncated = true;
                break;
            }
            const Base::TextView line = sysLogLines.At(index);
            writtenTextBytes += line.length;
            result.Text(line);
        }
        result.EndArray();

        result.Key("hiddenLogLines");
        result.Uint64(hiddenLogLines);
        result.Key("truncated");
        result.Bool(truncated);
        Tools::WriteDataNotice(result);
        result.EndObject();
        return Base::Status::Ok();
    }

    // 没有描述文件的服务：只输出基本信息
    Platform::PluginRunState runState = Platform::PluginRunState::UNKNOWN;
    if (unknownService->isRunning) {
        runState = Platform::PluginRunState::RUNNING;
    } else if (unknownService->isRegistered && env.hasRunState) {
        runState = Platform::PluginRunState::STOPPED;
    }

    size_t writtenTextBytes = 0;
    result.BeginObject();
    result.Key("id");
    WriteRedactedText(localArena, unknownService->name, result, writtenTextBytes);
    result.Key("title");
    WriteRedactedText(localArena, unknownService->name, result, writtenTextBytes);
    result.Key("category");
    result.Text(Base::TextView::FromCString("unknown"));
    result.Key("described");
    result.Bool(false);
    result.Key("services");
    result.BeginArray();
    WriteRedactedText(localArena, unknownService->name, result, writtenTextBytes);
    result.EndArray();
    result.Key("runState");
    result.Text(Base::TextView::FromCString(Platform::PluginRunStateName(runState)));
    result.Key("enabled");
    result.Bool(unknownService->isEnabled);
    result.Key("processes");
    result.BeginArray();
    for (size_t index = 0; index < unknownService->instanceCount; ++index) {
        const Platform::ServiceInstance& inst = unknownService->instances[index];
        result.BeginObject();
        result.Key("name");
        WriteRedactedText(localArena, inst.name, result, writtenTextBytes);
        result.Key("isRunning");
        result.Bool(inst.isRunning);
        result.Key("pid");
        result.Int64(inst.pid);
        result.EndObject();
    }
    result.EndArray();
    result.Key("note2");
    result.Text(Base::TextView::FromCString("no built-in description; only basic information is available"));
    Tools::WriteDataNotice(result);
    result.EndObject();
    return Base::Status::Ok();
}

} // namespace

extern const ToolSpec SPEC;
const ToolSpec SPEC = {
    "plugin_inspect",
    "Inspect a plugin",
    "Show one plugin's services, processes, memory, listening ports, configuration names and recent log lines. Nodes, subscriptions, passwords and keys are never returned.",
    "{\"type\":\"object\",\"additionalProperties\":false,\"required\":[\"id\"],\"properties\":{\"id\":{\"type\":\"string\",\"description\":\"Plugin id or service name\"},\"logLines\":{\"type\":\"integer\",\"description\":\"Maximum number of log lines to return\",\"minimum\":0,\"maximum\":200,\"default\":30}}}",
    RiskLevel::READ_ONLY,
    nullptr,
    HandlePluginInspect
};

}
