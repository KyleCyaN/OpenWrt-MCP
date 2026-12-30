// proxy_status 工具：报告已安装的代理插件状态、开关、运行状态与核心进程，不返回节点或服务器地址。
// SPDX-License-Identifier: GPL-3.0-only

#include "Tools/Tool.h"

#include "Base/Arena.h"
#include "Base/Array.h"
#include "Base/Runtime.h"
#include "Base/Status.h"
#include "Base/TextBuffer.h"
#include "Base/TextView.h"
#include "Json/JsonValue.h"
#include "Json/JsonWriter.h"
#include "Platform/PluginCatalog.h"
#include "Platform/PluginState.h"
#include "Platform/ProxyAdapter.h"
#include "Platform/UciStore.h"
#include "Policy/Redactor.h"
#include "System/ProcFs.h"
#include "System/StateFile.h"
#include "Tools/ToolSupport.h"

#include <stddef.h>
#include <stdint.h>

namespace Tools::ProxyStatus {

// 测试时可替换的代理状态收集环境
struct ProxyEnvironment {
    const Platform::UciDirectories* directories;
    const char* stateDirectory;
    const Platform::PluginEnvironment* plugins;
};

// 收集并输出代理插件状态报告
Base::Status ReportProxyStatus(ToolContext& context, const ProxyEnvironment& environment, Json::JsonWriter& result);

namespace {
// 局部内存池与超时上限
const size_t LOCAL_CHUNK_BYTES = 65536;
const size_t LOCAL_MAX_BYTES = 8388608;
const int DEFAULT_TIMEOUT_MS = 10000;
const size_t MAX_PROCESSES_PER_PLUGIN = 16;
const size_t NOTE_BUFFER_LIMIT = 256;

const char* const DEADLINE_REACHED_MESSAGE = "deadline reached";
const char* const MULTIPLE_RUNNING_NOTE = "more than one proxy plugin is running";
const char* const REDACTED_FALLBACK = "***";

// 单个已安装代理插件的汇总信息
struct ProxyPluginReport {
    Base::TextView id;
    Base::TextView title;
    bool switchedOn;
    Base::TextView mode;
    const char* runState;
    bool enabledAtBoot;
    bool canEnable;
    Base::Array<int> processIds;
    Base::Array<Base::TextView> processNames;
};

// 在插件目录中按 id 查找描述
const Platform::PluginDescriptor* FindDescriptorById(const Base::Array<Platform::PluginDescriptor*>& catalog, const char* pluginId)
{
    const Base::TextView target = Base::TextView::FromCString(pluginId);
    for (size_t index = 0; index < catalog.Count(); ++index) {
        const Platform::PluginDescriptor* descriptor = catalog.At(index);
        if (descriptor != nullptr && descriptor->id.Equals(target)) {
            return descriptor;
        }
    }
    return nullptr;
}

// 在进程列表里按进程号查找进程名
Base::TextView FindProcessName(const Base::Array<System::ProcessInfo>& processes, int processId)
{
    for (size_t index = 0; index < processes.Count(); ++index) {
        if (processes.At(index).processId == processId) {
            return processes.At(index).name;
        }
    }
    return Base::TextView::FromCString("");
}

// 遮蔽设备文本，失败时返回 "***"
Base::TextView SafeRedact(Base::Arena& arena, Base::TextView text)
{
    Base::TextView redacted = Base::TextView::FromCString("");
    if (!Policy::RedactText(arena, text, redacted).IsOk()) {
        return Base::TextView::FromCString(REDACTED_FALLBACK);
    }
    return redacted;
}

// 工具入口：校验无参数后调用 ReportProxyStatus
Base::Status HandleProxyStatus(ToolContext& context, const Json::JsonValue& arguments, Json::JsonWriter& result)
{
    ToolArguments checker(context.arena, arguments);
    const Base::Status allowStatus = checker.AllowOnly(nullptr, 0);
    if (!allowStatus.IsOk()) {
        return allowStatus;
    }

    const ProxyEnvironment environment = {nullptr, nullptr, nullptr};
    return ReportProxyStatus(context, environment, result);
}
}

Base::Status ReportProxyStatus(ToolContext& context, const ProxyEnvironment& environment, Json::JsonWriter& result)
{
    if (Tools::RemainingTimeoutMs(context.deadlineMs, DEFAULT_TIMEOUT_MS) == 0) {
        return Base::Status::Fail(Base::StatusCode::TIMED_OUT, DEADLINE_REACHED_MESSAGE);
    }

    Base::Arena localArena(LOCAL_CHUNK_BYTES, LOCAL_MAX_BYTES);

    const Platform::UciDirectories uciDirectories =
        environment.directories != nullptr ? *environment.directories : Platform::SYSTEM_UCI_DIRECTORIES;
    const char* stateDirectory =
        environment.stateDirectory != nullptr ? environment.stateDirectory : System::STATE_DIRECTORY;

    const Platform::PluginEnvironment* pluginEnvironment = environment.plugins;
    Platform::PluginEnvironment* loadedEnvironment = nullptr;
    if (pluginEnvironment == nullptr) {
        void* memory = localArena.Allocate(sizeof(Platform::PluginEnvironment), alignof(Platform::PluginEnvironment));
        if (memory == nullptr) {
            return Base::Status::Fail(Base::StatusCode::UNAVAILABLE, "out of request memory");
        }
        loadedEnvironment = new (memory) Platform::PluginEnvironment(localArena);
        const Base::Status loadStatus = Platform::LoadPluginEnvironment(localArena, context.deadlineMs, *loadedEnvironment);
        if (!loadStatus.IsOk()) {
            return loadStatus;
        }
        pluginEnvironment = loadedEnvironment;
    }

    Base::Array<Platform::PluginDescriptor*> catalog(localArena);
    const Base::Status catalogStatus = Platform::LoadPluginCatalog(localArena, catalog);
    if (!catalogStatus.IsOk()) {
        return catalogStatus;
    }

    Base::Array<ProxyPluginReport> reports(localArena);
    Base::Array<Base::TextView> notes(localArena);
    size_t runningCount = 0;

    for (size_t index = 0; index < Platform::PROXY_PLUGIN_COUNT; ++index) {
        const Platform::ProxyPlugin& plugin = Platform::PROXY_PLUGINS[index];
        const Platform::PluginDescriptor* descriptor = FindDescriptorById(catalog, plugin.pluginId);
        if (descriptor == nullptr) {
            continue;
        }

        Platform::PluginState pluginState(localArena);
        const Base::Status evalStatus = Platform::EvaluatePlugin(localArena, *descriptor, *pluginEnvironment, pluginState);
        if (!evalStatus.IsOk()) {
            return evalStatus;
        }
        if (!pluginState.isInstalled) {
            continue;
        }

        Platform::ProxyConfigState configState = {};
        const Base::Status configStatus =
            Platform::ReadProxyConfig(localArena, uciDirectories, stateDirectory, plugin, configState);
        if (!configStatus.IsOk()) {
            return configStatus;
        }

        const bool switchedOn = configState.hasConfig ? configState.isEnabled : false;
        const bool isRunning = pluginState.runState == Platform::PluginRunState::RUNNING;
        if (isRunning) {
            ++runningCount;
        } else if (switchedOn) {
            Base::TextBuffer noteBuffer(localArena, NOTE_BUFFER_LIMIT);
            if (noteBuffer.Append(descriptor->id).IsOk() &&
                noteBuffer.Append(Base::TextView::FromCString(" is switched on but not running")).IsOk()) {
                const Base::Status pushNote = notes.Push(noteBuffer.View());
                if (!pushNote.IsOk()) {
                    return pushNote;
                }
            }
        }

        ProxyPluginReport report = {
            descriptor->id,
            SafeRedact(localArena, descriptor->title),
            switchedOn,
            configState.mode,
            Platform::PluginRunStateName(pluginState.runState),
            pluginState.isEnabled,
            configState.hasConfig ? configState.canEnable : false,
            Base::Array<int>(localArena),
            Base::Array<Base::TextView>(localArena)
        };

        const size_t processLimit =
            pluginState.processIds.Count() < MAX_PROCESSES_PER_PLUGIN ? pluginState.processIds.Count() : MAX_PROCESSES_PER_PLUGIN;
        for (size_t procIndex = 0; procIndex < processLimit; ++procIndex) {
            const int pid = pluginState.processIds.At(procIndex);
            const Base::TextView rawName = FindProcessName(pluginEnvironment->processes, pid);
            const Base::Status pushId = report.processIds.Push(pid);
            if (!pushId.IsOk()) {
                return pushId;
            }
            const Base::Status pushName = report.processNames.Push(SafeRedact(localArena, rawName));
            if (!pushName.IsOk()) {
                return pushName;
            }
        }

        const Base::Status pushReport = reports.Push(report);
        if (!pushReport.IsOk()) {
            return pushReport;
        }
    }

    if (runningCount >= 2) {
        const Base::Status pushMulti = notes.Push(Base::TextView::FromCString(MULTIPLE_RUNNING_NOTE));
        if (!pushMulti.IsOk()) {
            return pushMulti;
        }
    }

    result.BeginObject();
    result.Key("plugins");
    result.BeginArray();
    for (size_t index = 0; index < reports.Count(); ++index) {
        const ProxyPluginReport& report = reports.At(index);
        result.BeginObject();
        result.Key("id");
        result.Text(report.id);
        result.Key("title");
        result.Text(report.title);
        result.Key("switchedOn");
        result.Bool(report.switchedOn);
        if (report.mode.length > 0) {
            result.Key("mode");
            result.Text(report.mode);
        }
        result.Key("runState");
        result.Text(Base::TextView::FromCString(report.runState));
        result.Key("enabledAtBoot");
        result.Bool(report.enabledAtBoot);
        result.Key("canEnable");
        result.Bool(report.canEnable);
        result.Key("processes");
        result.BeginArray();
        for (size_t procIndex = 0; procIndex < report.processIds.Count(); ++procIndex) {
            result.BeginObject();
            result.Key("processId");
            result.Int64(static_cast<int64_t>(report.processIds.At(procIndex)));
            result.Key("name");
            result.Text(report.processNames.At(procIndex));
            result.EndObject();
        }
        result.EndArray();
        result.EndObject();
    }
    result.EndArray();

    result.Key("runningCount");
    result.Uint64(static_cast<uint64_t>(runningCount));

    result.Key("notes");
    result.BeginArray();
    for (size_t index = 0; index < notes.Count(); ++index) {
        result.Text(notes.At(index));
    }
    result.EndArray();

    Tools::WriteDataNotice(result);
    result.EndObject();
    return Base::Status::Ok();
}

extern const ToolSpec SPEC;
const ToolSpec SPEC = {
    "proxy_status",
    "Proxy plugin status",
    "Show which proxy plugins are installed, switched on and running, with their mode and core programs. Nodes, subscriptions and server addresses are never returned.",
    "{\"type\":\"object\",\"additionalProperties\":false,\"properties\":{}}",
    RiskLevel::READ_ONLY,
    nullptr,
    HandleProxyStatus
};

}
