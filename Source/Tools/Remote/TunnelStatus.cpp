// tunnel_status 工具：读取 WireGuard、ZeroTier、IPsec、OpenVPN 和 frp 的状态，不返回密钥、令牌和密码。
// SPDX-License-Identifier: GPL-3.0-only

#include "Tools/Tool.h"

#include "Base/Arena.h"
#include "Base/Array.h"
#include "Base/Status.h"
#include "Base/TextBuffer.h"
#include "Base/TextView.h"
#include "Json/JsonValue.h"
#include "Json/JsonWriter.h"
#include "Platform/ServiceManager.h"
#include "Platform/TunnelReport.h"
#include "Platform/UciStore.h"
#include "System/Clock.h"
#include "System/ProcFs.h"
#include "System/ProcessRunner.h"
#include "Tools/ToolSupport.h"

#include <stddef.h>
#include <stdint.h>
#include <string.h>

namespace Tools::TunnelStatus {

namespace {
// 隧道类型，下标与 TYPE_ 常量对应
const char* const TYPE_CHOICES[] = {"wireguard", "zerotier", "ipsec", "openvpn", "frp"};
const size_t TYPE_COUNT = sizeof(TYPE_CHOICES) / sizeof(TYPE_CHOICES[0]);
const size_t TYPE_WIREGUARD = 0;
const size_t TYPE_ZEROTIER = 1;
const size_t TYPE_IPSEC = 2;
const size_t TYPE_OPENVPN = 3;
const size_t TYPE_FRP = 4;

const char* const ARGUMENT_NAMES[] = {"type"};

// 单个外部命令的超时上限
const int COMMAND_TIMEOUT_MS = 5000;

// 内存与输出上限
const size_t ARENA_CHUNK_BYTES = 65536;
const size_t ARENA_MAX_BYTES = 8388608;
const size_t OUTPUT_LIMIT = 262144;
const size_t ERROR_LIMIT = 4096;
// wg 的输出含私钥：单独的内存池，一个块装得下缓冲倍增的全部副本，用完整块清零
const size_t SECRET_CHUNK_BYTES = 262144;
const size_t SECRET_OUTPUT_LIMIT = 65536;

const char* const DEADLINE_REACHED_MESSAGE = "deadline reached";

// 程序路径，以空指针结尾
const char* const WG_PATHS[] = {"/usr/bin/wg", "/usr/sbin/wg", nullptr};
const char* const ZEROTIER_PATHS[] = {"/usr/bin/zerotier-cli", "/usr/sbin/zerotier-cli", nullptr};
const char* const SWANCTL_PATHS[] = {"/usr/sbin/swanctl", "/usr/bin/swanctl", nullptr};
const char* const IPSEC_PATHS[] = {"/usr/sbin/ipsec", "/usr/bin/ipsec", nullptr};
const char* const OPENVPN_PATHS[] = {"/usr/sbin/openvpn", "/usr/bin/openvpn", nullptr};
const char* const FRPC_PATHS[] = {"/usr/bin/frpc", "/usr/sbin/frpc", nullptr};
const char* const FRPS_PATHS[] = {"/usr/bin/frps", "/usr/sbin/frps", nullptr};

// 存放含私钥的命令输出，析构时清零
struct SecretOutput {
    Base::Arena arena;
    char* start;
    Base::TextBuffer buffer;

    SecretOutput()
        : arena(SECRET_CHUNK_BYTES, SECRET_CHUNK_BYTES)
        , start(static_cast<char*>(arena.Allocate(1, 1)))
        , buffer(arena, SECRET_OUTPUT_LIMIT)
    {
    }

    ~SecretOutput()
    {
        // 前后两次分配在同一个块里，之间就是缓冲用过的全部内存
        char* finish = static_cast<char*>(arena.Allocate(1, 1));
        if (start != nullptr && finish != nullptr) {
            explicit_bzero(start, static_cast<size_t>(finish - start));
        }
    }

    SecretOutput(const SecretOutput&) = delete;
    SecretOutput& operator=(const SecretOutput&) = delete;
};

// 一个命令的结果
struct CommandOutput {
    bool succeeded;
    bool truncated;
};

// 某个程序的进程与服务状态
struct DaemonState {
    bool hasProcessCount;
    size_t processCount;
    bool hasService;
    bool isEnabled;
    bool hasRunState;
    bool isRunning;
};

Base::TextView Text(const char* value)
{
    return Base::TextView::FromCString(value);
}

// 运行命令，标准输出写入 output；期限已到时返回 TIMED_OUT，命令失败只记在 command 里
Base::Status RunCommand(Base::Arena& arena, const char* const* arguments, int64_t deadlineMs, Base::TextBuffer& output, CommandOutput& command)
{
    const int timeoutMs = RemainingTimeoutMs(deadlineMs, COMMAND_TIMEOUT_MS);
    if (timeoutMs == 0) {
        return Base::Status::Fail(Base::StatusCode::TIMED_OUT, DEADLINE_REACHED_MESSAGE);
    }
    Base::TextBuffer errorOutput(arena, ERROR_LIMIT);
    System::ProcessResult processResult = {};
    const Base::Status status = System::RunProcess(arguments, System::MonotonicMs() + timeoutMs, output, errorOutput, processResult);
    command.succeeded = status.IsOk() && processResult.exited && processResult.exitCode == 0;
    command.truncated = output.IsTruncated();
    return Base::Status::Ok();
}

// 统计指定名字的进程，并查同名服务
DaemonState ReadDaemonState(const Base::Array<System::ProcessInfo>& processes, bool hasProcesses, const Base::Array<Platform::ServiceInfo>& services, bool hasRunState, const char* processName, const char* serviceName)
{
    DaemonState state = {};
    state.hasProcessCount = hasProcesses;
    for (size_t index = 0; index < processes.Count(); ++index) {
        if (processes.At(index).name.Equals(Text(processName))) {
            ++state.processCount;
        }
    }
    for (size_t index = 0; index < services.Count(); ++index) {
        const Platform::ServiceInfo& service = services.At(index);
        if (service.name.Equals(Text(serviceName))) {
            state.hasService = true;
            state.isEnabled = service.isEnabled;
            state.hasRunState = hasRunState;
            state.isRunning = service.isRunning;
        }
    }
    return state;
}

void WriteDaemonState(Json::JsonWriter& writer, const DaemonState& state)
{
    if (state.hasProcessCount) {
        writer.Key("processCount");
        writer.Uint64(state.processCount);
    }
    if (state.hasService) {
        writer.Key("serviceEnabled");
        writer.Bool(state.isEnabled);
        if (state.hasRunState) {
            writer.Key("serviceRunning");
            writer.Bool(state.isRunning);
        }
    }
}

void WriteFlag(Json::JsonWriter& writer, const char* key, bool value)
{
    writer.Key(key);
    writer.Bool(value);
}

// 读取 UCI 配置，失败时返回 false
bool ReadConfig(Base::Arena& arena, const char* name, Platform::UciPackage& package)
{
    return Platform::ReadUciPackage(arena, Platform::SYSTEM_UCI_DIRECTORIES, Text(name), false, package).IsOk();
}

Base::Status HandleTunnelStatus(ToolContext& context, const Json::JsonValue& arguments, Json::JsonWriter& result)
{
    const ToolArguments toolArguments(context.arena, arguments);
    Base::Status status = toolArguments.AllowOnly(ARGUMENT_NAMES, sizeof(ARGUMENT_NAMES) / sizeof(ARGUMENT_NAMES[0]));
    if (!status.IsOk()) {
        return status;
    }
    // TYPE_COUNT 表示全部类型
    size_t selected = TYPE_COUNT;
    status = toolArguments.ReadChoice("type", TYPE_CHOICES, TYPE_COUNT, selected);
    if (!status.IsOk()) {
        return status;
    }
    bool wanted[TYPE_COUNT];
    for (size_t index = 0; index < TYPE_COUNT; ++index) {
        wanted[index] = selected == TYPE_COUNT || selected == index;
    }

    Base::Arena arena(ARENA_CHUNK_BYTES, ARENA_MAX_BYTES);
    const int64_t deadlineMs = context.deadlineMs;
    if (RemainingTimeoutMs(deadlineMs, COMMAND_TIMEOUT_MS) == 0) {
        return Base::Status::Fail(Base::StatusCode::TIMED_OUT, DEADLINE_REACHED_MESSAGE);
    }

    // WireGuard
    SecretOutput wireguardOutput;
    CommandOutput wireguard = {};
    const char* const wgPath = wanted[TYPE_WIREGUARD] ? FindExecutable(WG_PATHS) : nullptr;
    if (wgPath != nullptr) {
        const char* const command[] = {wgPath, "show", "all", "dump", nullptr};
        status = RunCommand(arena, command, deadlineMs, wireguardOutput.buffer, wireguard);
        if (!status.IsOk()) {
            return status;
        }
    }

    // ZeroTier
    Base::TextBuffer zerotierInfo(arena, OUTPUT_LIMIT);
    Base::TextBuffer zerotierNetworks(arena, OUTPUT_LIMIT);
    CommandOutput info = {};
    CommandOutput networks = {};
    const char* const zerotierPath = wanted[TYPE_ZEROTIER] ? FindExecutable(ZEROTIER_PATHS) : nullptr;
    if (zerotierPath != nullptr) {
        const char* const infoCommand[] = {zerotierPath, "-j", "info", nullptr};
        status = RunCommand(arena, infoCommand, deadlineMs, zerotierInfo, info);
        if (!status.IsOk()) {
            return status;
        }
        const char* const networkCommand[] = {zerotierPath, "-j", "listnetworks", nullptr};
        status = RunCommand(arena, networkCommand, deadlineMs, zerotierNetworks, networks);
        if (!status.IsOk()) {
            return status;
        }
    }

    // IPsec：优先 swanctl
    Base::TextBuffer ipsecOutput(arena, OUTPUT_LIMIT);
    CommandOutput ipsec = {};
    const char* const swanctlPath = wanted[TYPE_IPSEC] ? FindExecutable(SWANCTL_PATHS) : nullptr;
    const char* const ipsecPath = wanted[TYPE_IPSEC] ? FindExecutable(IPSEC_PATHS) : nullptr;
    if (swanctlPath != nullptr) {
        const char* const command[] = {swanctlPath, "--list-sas", nullptr};
        status = RunCommand(arena, command, deadlineMs, ipsecOutput, ipsec);
    } else if (ipsecPath != nullptr) {
        const char* const command[] = {ipsecPath, "statusall", nullptr};
        status = RunCommand(arena, command, deadlineMs, ipsecOutput, ipsec);
    }
    if (!status.IsOk()) {
        return status;
    }

    // OpenVPN 与 frp：进程、服务和 UCI
    const bool hasOpenvpn = wanted[TYPE_OPENVPN] && FindExecutable(OPENVPN_PATHS) != nullptr;
    const bool hasFrpc = wanted[TYPE_FRP] && FindExecutable(FRPC_PATHS) != nullptr;
    const bool hasFrps = wanted[TYPE_FRP] && FindExecutable(FRPS_PATHS) != nullptr;
    Base::Array<System::ProcessInfo> processes(arena);
    Base::Array<Platform::ServiceInfo> services(arena);
    bool hasProcesses = false;
    bool hasRunState = false;
    if (hasOpenvpn || hasFrpc || hasFrps) {
        hasProcesses = System::ListProcesses(arena, System::PROC_ROOT, processes).IsOk();
        // 读取服务失败时只是没有服务状态
        (void)Platform::LoadServices(arena, deadlineMs, services, hasRunState);
    }
    Platform::UciPackage openvpnPackage = {};
    Platform::UciPackage frpcPackage = {};
    Platform::UciPackage frpsPackage = {};
    const bool hasOpenvpnConfig = hasOpenvpn && ReadConfig(arena, "openvpn", openvpnPackage);
    const bool hasFrpcConfig = hasFrpc && ReadConfig(arena, "frpc", frpcPackage);
    const bool hasFrpsConfig = hasFrps && ReadConfig(arena, "frps", frpsPackage);

    Platform::TunnelBudget budget = {0, false};
    result.BeginObject();
    if (wanted[TYPE_WIREGUARD]) {
        result.Key("wireguard");
        result.BeginObject();
        WriteFlag(result, "installed", wgPath != nullptr);
        if (wgPath != nullptr) {
            WriteFlag(result, "readable", wireguard.succeeded);
            if (wireguard.succeeded) {
                budget.isTruncated = budget.isTruncated || wireguard.truncated;
                Platform::WriteWireguardDump(arena, wireguardOutput.buffer.View(), result, budget);
            }
        }
        result.EndObject();
    }
    if (wanted[TYPE_ZEROTIER]) {
        result.Key("zerotier");
        result.BeginObject();
        WriteFlag(result, "installed", zerotierPath != nullptr);
        if (zerotierPath != nullptr) {
            WriteFlag(result, "readable", info.succeeded || networks.succeeded);
            if (info.succeeded || networks.succeeded) {
                Platform::WriteZerotierReport(arena, zerotierInfo.View(), zerotierNetworks.View(), result, budget);
            }
        }
        result.EndObject();
    }
    if (wanted[TYPE_IPSEC]) {
        result.Key("ipsec");
        result.BeginObject();
        WriteFlag(result, "installed", swanctlPath != nullptr || ipsecPath != nullptr);
        if (swanctlPath != nullptr || ipsecPath != nullptr) {
            WriteFlag(result, "readable", ipsec.succeeded);
            if (ipsec.succeeded) {
                budget.isTruncated = budget.isTruncated || ipsec.truncated;
                if (swanctlPath != nullptr) {
                    Platform::WriteSwanctlSas(arena, ipsecOutput.View(), result, budget);
                } else {
                    Platform::WriteIpsecStatusAll(arena, ipsecOutput.View(), result, budget);
                }
            }
        }
        result.EndObject();
    }
    if (wanted[TYPE_OPENVPN]) {
        result.Key("openvpn");
        result.BeginObject();
        WriteFlag(result, "installed", hasOpenvpn);
        if (hasOpenvpn) {
            WriteDaemonState(result, ReadDaemonState(processes, hasProcesses, services, hasRunState, "openvpn", "openvpn"));
            WriteFlag(result, "configReadable", hasOpenvpnConfig);
            if (hasOpenvpnConfig) {
                Platform::WriteOpenvpnInstances(arena, openvpnPackage, result, budget);
            }
        }
        result.EndObject();
    }
    if (wanted[TYPE_FRP]) {
        result.Key("frp");
        result.BeginObject();
        WriteFlag(result, "installed", hasFrpc || hasFrps);
        if (hasFrpc) {
            result.Key("client");
            result.BeginObject();
            WriteDaemonState(result, ReadDaemonState(processes, hasProcesses, services, hasRunState, "frpc", "frpc"));
            WriteFlag(result, "configReadable", hasFrpcConfig);
            if (hasFrpcConfig) {
                Platform::WriteFrpcProxies(arena, frpcPackage, result, budget);
            }
            result.EndObject();
        }
        if (hasFrps) {
            result.Key("serverStatus");
            result.BeginObject();
            WriteDaemonState(result, ReadDaemonState(processes, hasProcesses, services, hasRunState, "frps", "frps"));
            WriteFlag(result, "configReadable", hasFrpsConfig);
            if (hasFrpsConfig) {
                Platform::WriteFrpsPorts(frpsPackage, result);
            }
            result.EndObject();
        }
        result.EndObject();
    }
    WriteFlag(result, "truncated", budget.isTruncated);
    WriteDataNotice(result);
    result.EndObject();
    return Base::Status::Ok();
}
}

extern const ToolSpec SPEC;
const ToolSpec SPEC = {
    "tunnel_status",
    "Tunnel status",
    "Read the status of WireGuard, ZeroTier, IPsec, OpenVPN and frp tunnels. Keys, tokens and passwords are never returned. A type whose program is missing is reported with installed false.",
    "{\"type\":\"object\",\"additionalProperties\":false,\"properties\":{\"type\":{\"type\":\"string\",\"description\":\"Only report this tunnel type; all types when omitted.\",\"enum\":[\"wireguard\",\"zerotier\",\"ipsec\",\"openvpn\",\"frp\"]}}}",
    RiskLevel::READ_ONLY,
    nullptr,
    &HandleTunnelStatus,
};

}
