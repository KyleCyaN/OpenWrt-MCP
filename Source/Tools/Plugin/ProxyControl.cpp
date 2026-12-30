// proxy_control 工具：切换启用的代理插件或全部关闭，先停旧插件再启新插件，失败时自动恢复。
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
#include "Platform/ConfigSnapshot.h"
#include "Platform/PluginCatalog.h"
#include "Platform/PluginState.h"
#include "Platform/ProxyAdapter.h"
#include "Platform/ServiceAction.h"
#include "Platform/UbusClient.h"
#include "Platform/UciRollback.h"
#include "Platform/UciStore.h"
#include "Policy/ToolGuard.h"
#include "System/Clock.h"
#include "System/StateFile.h"
#include "Tools/GuardSupport.h"
#include "Tools/ToolSupport.h"

#include <errno.h>
#include <stddef.h>
#include <stdint.h>
#include <stdio.h>
#include <sys/stat.h>
#include <time.h>

namespace Tools::ProxyControl {

// 写单个 UCI 改动的回调函数类型
using WriteSwitch = Base::Status (*)(void* context, const Platform::UciEdit& edit);

// 测试时可替换的控制环境
struct ControlEnvironment {
    const Platform::UciDirectories* directories;
    const char* stateDirectory;
    const char* snapshotRoot;
    const char* scriptDirectory;
    Platform::UbusCall ubusCall;
    void* ubusContext;
    WriteSwitch writeSwitch;
    void* writeContext;
    bool (*isRunning)(void* context, const Platform::ProxyPlugin& plugin);
    void* runningContext;
    bool (*isInstalled)(void* context, const Platform::ProxyPlugin& plugin);
    void* installedContext;
    int64_t waitMs;
};

// 执行代理切换或返回预览
Base::Status SwitchProxy(ToolContext& context, const Json::JsonValue& arguments, const ControlEnvironment& environment, Json::JsonWriter& result);

namespace {
const size_t LOCAL_CHUNK_BYTES = 65536;
const size_t LOCAL_MAX_BYTES = 8388608;
const size_t SMALL_BUFFER_LIMIT = 4096;
const int DEFAULT_TIMEOUT_MS = 30000;
const int UBUS_CALL_TIMEOUT_MS = 5000;
const int64_t POLL_INTERVAL_MS = 500;
const int64_t START_WAIT_MS = 20000;
const int64_t RESTORE_WAIT_MS = 10000;
const int64_t DEADLINE_RESERVE_MS = 15000;
const int64_t RESULT_RESERVE_MS = 2000;
const int64_t MIN_ACTION_REMAINING_MS = DEADLINE_RESERVE_MS + 5000;
const int64_t PENDING_GRACE_MS = 5000;

const char* const INIT_SCRIPT_DIRECTORY = "/etc/init.d";
const char* const UCI_PENDING_STATE_NAME = "uci-pending";

const char* const TARGET_CHOICES[] = {"passwall", "passwall2", "openclash", "ssr-plus", "off"};
const size_t TARGET_CHOICE_COUNT = 5;
const size_t TARGET_OFF_INDEX = 4;

const char* const ALLOWED_ARGUMENTS[] = {"target", "confirm_code"};
const size_t ALLOWED_ARGUMENT_COUNT = 2;

const char* const REASON_WRITE_FAILED = "could not write the configuration";
const char* const REASON_STOP_FAILED = "could not stop the previous plugin";
const char* const REASON_START_FAILED = "the target did not start";

// 单个已安装代理插件的当前状态
struct InstalledProxy {
    const Platform::ProxyPlugin* plugin;
    bool switchedOn;
    bool running;
    bool canEnable;
};

// 默认 ubus 调用上下文
struct DefaultWriteContext {
    Platform::UbusCall ubusCall;
    void* ubusContext;
    int64_t deadlineMs;
};

// 切换状态检查结果
enum class SwitchCheck { MATCHED, PREVIOUS_RUNNING, TARGET_STOPPED, UNREADABLE };

// 休眠指定毫秒数，被信号中断时继续
void SleepMs(int64_t milliseconds)
{
    if (milliseconds <= 0) {
        return;
    }
    struct timespec request = {};
    request.tv_sec = static_cast<time_t>(milliseconds / 1000);
    request.tv_nsec = static_cast<long>((milliseconds % 1000) * 1000000L);
    while (nanosleep(&request, &request) == -1 && errno == EINTR) {
    }
}

// 默认 ubus 调用实现
Base::Status DefaultUbusCall(void*, const char* objectName, const char* methodName, const char* argumentsJson, int timeoutMs, Base::TextBuffer& reply)
{
    Platform::UbusClient client;
    const Base::Status connectStatus = client.Connect();
    if (!connectStatus.IsOk()) {
        return connectStatus;
    }
    return client.Call(objectName, methodName, argumentsJson, timeoutMs, reply);
}

// 用 JsonWriter 构造 ubus uci set 参数并调用 set/commit，失败时 revert
Base::Status DefaultWriteSwitch(void* context, const Platform::UciEdit& edit)
{
    const DefaultWriteContext* writeContext = static_cast<const DefaultWriteContext*>(context);
    Base::Arena callArena(4096, 65536);
    Base::TextBuffer setArgs(callArena, SMALL_BUFFER_LIMIT);
    Json::JsonWriter setWriter(setArgs);
    setWriter.BeginObject();
    setWriter.Key("config");
    setWriter.Text(edit.config);
    setWriter.Key("section");
    setWriter.Text(edit.section);
    setWriter.Key("values");
    setWriter.BeginObject();
    for (size_t index = 0; index < edit.optionCount; ++index) {
        const Platform::UciOption& option = edit.options[index];
        const char* keyName = Tools::CopyCString(callArena, option.name);
        if (keyName == nullptr) {
            return Base::Status::Fail(Base::StatusCode::UNAVAILABLE, "out of request memory");
        }
        setWriter.Key(keyName);
        if (option.valueCount > 0) {
            setWriter.Text(option.values[0]);
        } else {
            setWriter.Text(Base::TextView::FromCString(""));
        }
    }
    setWriter.EndObject();
    setWriter.EndObject();
    const Base::Status finishSet = setWriter.Finish();
    if (!finishSet.IsOk()) {
        return finishSet;
    }
    const char* setArgsText = nullptr;
    const Base::Status cstrSet = setArgs.ToCString(setArgsText);
    if (!cstrSet.IsOk()) {
        return cstrSet;
    }

    Base::TextBuffer commitArgs(callArena, SMALL_BUFFER_LIMIT);
    Json::JsonWriter commitWriter(commitArgs);
    commitWriter.BeginObject();
    commitWriter.Key("config");
    commitWriter.Text(edit.config);
    commitWriter.EndObject();
    const Base::Status finishCommit = commitWriter.Finish();
    if (!finishCommit.IsOk()) {
        return finishCommit;
    }
    const char* commitArgsText = nullptr;
    const Base::Status cstrCommit = commitArgs.ToCString(commitArgsText);
    if (!cstrCommit.IsOk()) {
        return cstrCommit;
    }

    const int timeoutMs = Tools::RemainingTimeoutMs(writeContext->deadlineMs, UBUS_CALL_TIMEOUT_MS);
    if (timeoutMs == 0) {
        return Base::Status::Fail(Base::StatusCode::TIMED_OUT, "deadline reached");
    }

    Base::TextBuffer reply(callArena, SMALL_BUFFER_LIMIT);
    const Base::Status setStatus =
        writeContext->ubusCall(writeContext->ubusContext, "uci", "set", setArgsText, timeoutMs, reply);
    if (!setStatus.IsOk()) {
        (void)writeContext->ubusCall(writeContext->ubusContext, "uci", "revert", commitArgsText, timeoutMs, reply);
        return setStatus;
    }

    const Base::Status commitStatus =
        writeContext->ubusCall(writeContext->ubusContext, "uci", "commit", commitArgsText, timeoutMs, reply);
    if (!commitStatus.IsOk()) {
        (void)writeContext->ubusCall(writeContext->ubusContext, "uci", "revert", commitArgsText, timeoutMs, reply);
        return commitStatus;
    }
    return Base::Status::Ok();
}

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

// 收集所有已安装代理插件的开关和运行状态
Base::Status CollectInstalledProxies(
    Base::Arena& arena,
    const ControlEnvironment& environment,
    const Platform::UciDirectories& uciDirectories,
    const char* stateDirectory,
    int64_t deadlineMs,
    Base::Array<InstalledProxy>& proxies)
{
    Platform::PluginEnvironment* loadedEnvironment = nullptr;
    Base::Array<Platform::PluginDescriptor*> catalog(arena);
    if (environment.isInstalled == nullptr || environment.isRunning == nullptr) {
        void* memory = arena.Allocate(sizeof(Platform::PluginEnvironment), alignof(Platform::PluginEnvironment));
        if (memory == nullptr) {
            return Base::Status::Fail(Base::StatusCode::UNAVAILABLE, "out of request memory");
        }
        loadedEnvironment = new (memory) Platform::PluginEnvironment(arena);
        const Base::Status loadStatus = Platform::LoadPluginEnvironment(arena, deadlineMs, *loadedEnvironment);
        if (!loadStatus.IsOk()) {
            return loadStatus;
        }
        const Base::Status catalogStatus = Platform::LoadPluginCatalog(arena, catalog);
        if (!catalogStatus.IsOk()) {
            return catalogStatus;
        }
    }

    for (size_t index = 0; index < Platform::PROXY_PLUGIN_COUNT; ++index) {
        const Platform::ProxyPlugin& plugin = Platform::PROXY_PLUGINS[index];
        bool installed = false;
        bool running = false;

        if (environment.isInstalled != nullptr && environment.isRunning != nullptr) {
            installed = environment.isInstalled(environment.installedContext, plugin);
            if (installed) {
                running = environment.isRunning(environment.runningContext, plugin);
            }
        } else {
            const Platform::PluginDescriptor* descriptor = FindDescriptorById(catalog, plugin.pluginId);
            if (descriptor == nullptr) {
                continue;
            }
            Platform::PluginState pluginState(arena);
            const Base::Status evalStatus = Platform::EvaluatePlugin(arena, *descriptor, *loadedEnvironment, pluginState);
            if (!evalStatus.IsOk()) {
                return evalStatus;
            }
            installed = environment.isInstalled != nullptr
                            ? environment.isInstalled(environment.installedContext, plugin)
                            : pluginState.isInstalled;
            if (installed) {
                running = environment.isRunning != nullptr
                              ? environment.isRunning(environment.runningContext, plugin)
                              : (pluginState.runState == Platform::PluginRunState::RUNNING);
            }
        }

        if (!installed) {
            continue;
        }

        Platform::ProxyConfigState configState = {};
        const Base::Status configStatus =
            Platform::ReadProxyConfig(arena, uciDirectories, stateDirectory, plugin, configState);
        if (!configStatus.IsOk()) {
            return configStatus;
        }

        const InstalledProxy item = {
            &plugin,
            configState.hasConfig ? configState.isEnabled : false,
            running,
            configState.hasConfig ? configState.canEnable : false
        };
        const Base::Status pushStatus = proxies.Push(item);
        if (!pushStatus.IsOk()) {
            return pushStatus;
        }
    }
    return Base::Status::Ok();
}

// 写入状态数组 [{"id","switchedOn","running"}]
void WritePluginStatesArray(Json::JsonWriter& writer, const Base::Array<InstalledProxy>& proxies)
{
    writer.BeginArray();
    for (size_t index = 0; index < proxies.Count(); ++index) {
        const InstalledProxy& item = proxies.At(index);
        writer.BeginObject();
        writer.Key("id");
        writer.Text(Base::TextView::FromCString(item.plugin->pluginId));
        writer.Key("switchedOn");
        writer.Bool(item.switchedOn);
        writer.Key("running");
        writer.Bool(item.running);
        writer.EndObject();
    }
    writer.EndArray();
}

// 构造确认码绑定文本
Base::Status BuildBindingText(
    Base::TextView target,
    const Base::Array<InstalledProxy>& proxies,
    Base::TextBuffer& boundBuffer)
{
    Json::JsonWriter writer(boundBuffer);
    writer.BeginObject();
    writer.Key("target");
    writer.Text(target);
    writer.Key("plugins");
    WritePluginStatesArray(writer, proxies);
    writer.EndObject();
    return writer.Finish();
}

// 应用单个插件的开关改动
Base::Status ApplyPluginSwitch(
    Base::Arena& arena,
    const Platform::UciDirectories& uciDirectories,
    const char* stateDirectory,
    const Platform::ProxyPlugin& plugin,
    bool enable,
    WriteSwitch writeSwitch,
    void* writeContext)
{
    Base::Array<Platform::UciEdit> edits(arena);
    const Base::Status buildStatus =
        Platform::BuildProxySwitch(arena, uciDirectories, stateDirectory, plugin, enable, edits);
    if (!buildStatus.IsOk()) {
        return buildStatus;
    }
    for (size_t index = 0; index < edits.Count(); ++index) {
        const Base::Status writeStatus = writeSwitch(writeContext, edits.At(index));
        if (!writeStatus.IsOk()) {
            return writeStatus;
        }
    }
    return Base::Status::Ok();
}

// 检查是否有尚未过期的 uci-pending 改动
bool IsConfigChangeWaiting(const char* stateDirectory)
{
    Base::Arena pendingArena(4096, 65536);
    Base::TextBuffer pendingBuffer(pendingArena, SMALL_BUFFER_LIMIT);
    if (!System::ReadStateFile(stateDirectory, UCI_PENDING_STATE_NAME, pendingBuffer).IsOk()) {
        return false;
    }
    Json::JsonDocument document;
    if (!document.Parse(pendingBuffer.View()).IsOk()) {
        return false;
    }
    Json::JsonValue expiresValue;
    int64_t expiresAtMs = 0;
    if (!document.Root().FindMember("expiresAtMs", expiresValue) || !expiresValue.GetInt64(expiresAtMs)) {
        return false;
    }
    return System::MonotonicMs() < expiresAtMs + PENDING_GRACE_MS;
}

// 检查 pending 目录下是否有未提交的非空配置改动
bool HasUncommittedChanges(const Platform::UciDirectories& uciDirectories, const Base::Array<Base::TextView>& configNames)
{
    if (uciDirectories.pending == nullptr) {
        return false;
    }
    for (size_t index = 0; index < configNames.Count(); ++index) {
        const Base::TextView name = configNames.At(index);
        if (name.data == nullptr || name.length == 0 || name.length >= 128) {
            continue;
        }
        char nameBuf[128];
        memcpy(nameBuf, name.data, name.length);
        nameBuf[name.length] = '\0';
        char path[512];
        const int written = snprintf(path, sizeof(path), "%s/%s", uciDirectories.pending, nameBuf);
        if (written > 0 && static_cast<size_t>(written) < sizeof(path)) {
            struct stat info = {};
            if (lstat(path, &info) == 0 && info.st_size > 0) {
                return true;
            }
        }
    }
    return false;
}

// 读取当前运行状态并核对 mustStop 与 mustRun
SwitchCheck CheckSwitchState(
    const ControlEnvironment& environment,
    const Platform::UciDirectories& uciDirectories,
    const char* stateDirectory,
    int64_t deadlineMs,
    const Base::Array<const Platform::ProxyPlugin*>& mustStop,
    const Base::Array<const Platform::ProxyPlugin*>& mustRun)
{
    Base::Arena checkArena(LOCAL_CHUNK_BYTES, LOCAL_MAX_BYTES);
    Base::Array<InstalledProxy> current(checkArena);
    if (!CollectInstalledProxies(checkArena, environment, uciDirectories, stateDirectory, deadlineMs, current).IsOk()) {
        return SwitchCheck::UNREADABLE;
    }
    for (size_t index = 0; index < mustStop.Count(); ++index) {
        const Platform::ProxyPlugin* target = mustStop.At(index);
        for (size_t curIndex = 0; curIndex < current.Count(); ++curIndex) {
            if (current.At(curIndex).plugin == target && current.At(curIndex).running) {
                return SwitchCheck::PREVIOUS_RUNNING;
            }
        }
    }
    for (size_t index = 0; index < mustRun.Count(); ++index) {
        const Platform::ProxyPlugin* target = mustRun.At(index);
        bool foundRunning = false;
        for (size_t curIndex = 0; curIndex < current.Count(); ++curIndex) {
            if (current.At(curIndex).plugin == target && current.At(curIndex).running) {
                foundRunning = true;
                break;
            }
        }
        if (!foundRunning) {
            return SwitchCheck::TARGET_STOPPED;
        }
    }
    return SwitchCheck::MATCHED;
}

// 工具入口：校验参数后调用 SwitchProxy
Base::Status HandleProxyControl(ToolContext& context, const Json::JsonValue& arguments, Json::JsonWriter& result)
{
    const ControlEnvironment environment = {
        nullptr, nullptr, nullptr, nullptr, nullptr, nullptr, nullptr, nullptr, nullptr, nullptr, nullptr, nullptr, 0
    };
    return SwitchProxy(context, arguments, environment, result);
}
}

Base::Status SwitchProxy(ToolContext& context, const Json::JsonValue& arguments, const ControlEnvironment& environment, Json::JsonWriter& result)
{
    ToolArguments checker(context.arena, arguments);
    const Base::Status allowStatus = checker.AllowOnly(ALLOWED_ARGUMENTS, ALLOWED_ARGUMENT_COUNT);
    if (!allowStatus.IsOk()) {
        return allowStatus;
    }
    size_t targetIndex = TARGET_CHOICE_COUNT;
    const Base::Status targetStatus = checker.ReadChoice("target", TARGET_CHOICES, TARGET_CHOICE_COUNT, targetIndex);
    if (!targetStatus.IsOk()) {
        return targetStatus;
    }
    if (targetIndex == TARGET_CHOICE_COUNT) {
        return Base::Status::Fail(Base::StatusCode::INVALID_ARGUMENT, "target: required");
    }
    Base::TextView confirmCode = Base::TextView::FromCString("");
    const Base::Status codeStatus = checker.ReadText("confirm_code", 10, confirmCode);
    if (!codeStatus.IsOk()) {
        return codeStatus;
    }

    Policy::ToolGuard* guard = nullptr;
    const Base::Status guardStatus = Tools::RequireGuard(context, guard);
    if (!guardStatus.IsOk()) {
        return guardStatus;
    }

    const char* stateDirectory =
        environment.stateDirectory != nullptr ? environment.stateDirectory : guard->StateDirectory();
    const Platform::UciDirectories uciDirectories =
        environment.directories != nullptr ? *environment.directories : Platform::SYSTEM_UCI_DIRECTORIES;
    const char* snapshotRoot =
        environment.snapshotRoot != nullptr ? environment.snapshotRoot : Platform::SNAPSHOT_ROOT;
    const char* scriptDirectory =
        environment.scriptDirectory != nullptr ? environment.scriptDirectory : INIT_SCRIPT_DIRECTORY;

    Base::Arena localArena(LOCAL_CHUNK_BYTES, LOCAL_MAX_BYTES);

    if (IsConfigChangeWaiting(stateDirectory)) {
        return Base::Status::Fail(Base::StatusCode::UNAVAILABLE, "a configuration change is waiting for confirmation");
    }

    if (Tools::RemainingTimeoutMs(context.deadlineMs, DEFAULT_TIMEOUT_MS) == 0) {
        return Base::Status::Fail(Base::StatusCode::TIMED_OUT, "deadline reached");
    }

    Base::Array<InstalledProxy> beforeProxies(localArena);
    const Base::Status collectStatus =
        CollectInstalledProxies(localArena, environment, uciDirectories, stateDirectory, context.deadlineMs, beforeProxies);
    if (!collectStatus.IsOk()) {
        return collectStatus;
    }

    const Base::TextView targetView = Base::TextView::FromCString(TARGET_CHOICES[targetIndex]);
    const bool isOffTarget = (targetIndex == TARGET_OFF_INDEX);
    const InstalledProxy* targetProxy = nullptr;
    if (!isOffTarget) {
        for (size_t index = 0; index < beforeProxies.Count(); ++index) {
            if (Base::TextView::FromCString(beforeProxies.At(index).plugin->pluginId).Equals(targetView)) {
                targetProxy = &beforeProxies.At(index);
                break;
            }
        }
        if (targetProxy == nullptr) {
            return Base::Status::Fail(Base::StatusCode::NOT_FOUND, "target: this plugin is not installed");
        }
        if (!targetProxy->canEnable) {
            return Base::Status::Fail(Base::StatusCode::UNAVAILABLE, "choose a server in LuCI first");
        }
    }

    Base::Array<const Platform::ProxyPlugin*> toStop(localArena);
    Base::Array<size_t> toStopIndices(localArena);
    const Platform::ProxyPlugin* toStart = nullptr;
    size_t toStartIndex = 0;
    const Platform::ProxyPlugin* targetPluginPtr = nullptr;
    bool alreadyDesired = true;
    for (size_t index = 0; index < beforeProxies.Count(); ++index) {
        const InstalledProxy& item = beforeProxies.At(index);
        const bool isTarget = !isOffTarget && Base::TextView::FromCString(item.plugin->pluginId).Equals(targetView);
        if (isTarget) {
            targetPluginPtr = item.plugin;
            if (!item.switchedOn || !item.running) {
                alreadyDesired = false;
                toStart = item.plugin;
                toStartIndex = index;
            }
        } else {
            if (item.switchedOn || item.running) {
                alreadyDesired = false;
                const Base::Status pushStop = toStop.Push(item.plugin);
                if (!pushStop.IsOk()) {
                    return pushStop;
                }
                const Base::Status pushIdx = toStopIndices.Push(index);
                if (!pushIdx.IsOk()) {
                    return pushIdx;
                }
            }
        }
    }

    if (alreadyDesired) {
        result.BeginObject();
        result.Key("changed");
        result.Bool(false);
        result.Key("target");
        result.Text(targetView);
        Tools::WriteDataNotice(result);
        result.EndObject();
        return Base::Status::Ok();
    }

    Base::Array<Base::TextView> configNames(localArena);
    for (size_t index = 0; index < toStop.Count(); ++index) {
        const Base::Status pushConfig = configNames.Push(Base::TextView::FromCString(toStop.At(index)->configName));
        if (!pushConfig.IsOk()) {
            return pushConfig;
        }
    }
    if (toStart != nullptr) {
        const Base::Status pushConfig = configNames.Push(Base::TextView::FromCString(toStart->configName));
        if (!pushConfig.IsOk()) {
            return pushConfig;
        }
    }

    if (HasUncommittedChanges(uciDirectories, configNames)) {
        return Base::Status::Fail(Base::StatusCode::UNAVAILABLE, "a proxy configuration has uncommitted changes");
    }

    Base::TextBuffer boundBuffer(localArena, SMALL_BUFFER_LIMIT);
    const Base::Status boundStatus = BuildBindingText(targetView, beforeProxies, boundBuffer);
    if (!boundStatus.IsOk()) {
        return boundStatus;
    }

    Tools::Confirmation confirmation = {};
    const Base::Status confirmStatus =
        Tools::CheckConfirmation(context, "proxy_control", boundBuffer.View(), confirmCode, confirmation);
    if (!confirmStatus.IsOk()) {
        return confirmStatus;
    }

    if (!confirmation.isConfirmed) {
        result.BeginObject();
        result.Key("target");
        result.Text(targetView);
        result.Key("toStop");
        result.BeginArray();
        for (size_t index = 0; index < toStop.Count(); ++index) {
            result.Text(Base::TextView::FromCString(toStop.At(index)->pluginId));
        }
        result.EndArray();
        result.Key("toStart");
        result.BeginArray();
        if (toStart != nullptr) {
            result.Text(Base::TextView::FromCString(toStart->pluginId));
        }
        result.EndArray();
        result.Key("before");
        WritePluginStatesArray(result, beforeProxies);
        Tools::WriteConfirmationRequest(result, confirmation);
        Tools::WriteDataNotice(result);
        result.EndObject();
        return Base::Status::Ok();
    }

    if (HasUncommittedChanges(uciDirectories, configNames)) {
        return Base::Status::Fail(Base::StatusCode::UNAVAILABLE, "a proxy configuration has uncommitted changes");
    }

    if (context.deadlineMs - System::MonotonicMs() < MIN_ACTION_REMAINING_MS) {
        return Base::Status::Fail(Base::StatusCode::TIMED_OUT, "deadline reached");
    }

    Platform::ConfigSnapshot snapshot = {};
    const Base::Status snapshotStatus = Platform::CreateConfigSnapshot(
        localArena, snapshotRoot, uciDirectories.config, configNames, static_cast<int64_t>(time(nullptr)), snapshot);
    if (!snapshotStatus.IsOk()) {
        return snapshotStatus;
    }

    Base::TextBuffer detailBuffer(localArena, 128);
    (void)detailBuffer.Append(Base::TextView::FromCString("proxy switch to "));
    (void)detailBuffer.Append(targetView);
    Tools::RecordChange(context, "proxy_control", detailBuffer.View());

    DefaultWriteContext defaultWrite = {
        environment.ubusCall != nullptr ? environment.ubusCall : DefaultUbusCall,
        environment.ubusContext,
        context.deadlineMs
    };
    WriteSwitch writeSwitch = environment.writeSwitch != nullptr ? environment.writeSwitch : DefaultWriteSwitch;
    void* writeContext = environment.writeSwitch != nullptr ? environment.writeContext : &defaultWrite;

    const int64_t actionDeadlineMs = context.deadlineMs - DEADLINE_RESERVE_MS;
    Base::Array<size_t> touchedIndices(localArena);
    bool targetTouched = false;

    const char* failureReason = nullptr;
    for (size_t index = 0; index < toStop.Count(); ++index) {
        const Platform::ProxyPlugin* plugin = toStop.At(index);
        (void)touchedIndices.Push(toStopIndices.At(index));
        if (!ApplyPluginSwitch(localArena, uciDirectories, stateDirectory, *plugin, false, writeSwitch, writeContext).IsOk()) {
            failureReason = REASON_WRITE_FAILED;
            break;
        }
        Base::TextBuffer serviceOutput(localArena, SMALL_BUFFER_LIMIT);
        int exitCode = 0;
        const Base::Status stopStatus = Platform::RunServiceAction(
            scriptDirectory, Base::TextView::FromCString(plugin->serviceName), Platform::ServiceAction::STOP,
            actionDeadlineMs, serviceOutput, exitCode);
        if (!stopStatus.IsOk() || exitCode != 0) {
            failureReason = REASON_STOP_FAILED;
            break;
        }
    }

    if (failureReason == nullptr && toStart != nullptr) {
        targetTouched = true;
        (void)touchedIndices.Push(toStartIndex);
        if (!ApplyPluginSwitch(localArena, uciDirectories, stateDirectory, *toStart, true, writeSwitch, writeContext).IsOk()) {
            failureReason = REASON_WRITE_FAILED;
        } else {
            Base::TextBuffer serviceOutput(localArena, SMALL_BUFFER_LIMIT);
            int exitCode = 0;
            const Base::Status startStatus = Platform::RunServiceAction(
                scriptDirectory, Base::TextView::FromCString(toStart->serviceName), Platform::ServiceAction::RESTART,
                actionDeadlineMs, serviceOutput, exitCode);
            if (!startStatus.IsOk() || exitCode != 0) {
                failureReason = REASON_START_FAILED;
            }
        }
    }

    if (failureReason == nullptr) {
        Base::Array<const Platform::ProxyPlugin*> mustRun(localArena);
        if (targetPluginPtr != nullptr) {
            (void)mustRun.Push(targetPluginPtr);
        }

        const int64_t maxWaitMs = environment.waitMs > 0 ? environment.waitMs : START_WAIT_MS;
        const int64_t byWait = System::MonotonicMs() + maxWaitMs;
        const int64_t waitUntil = actionDeadlineMs < byWait ? actionDeadlineMs : byWait;

        for (;;) {
            const SwitchCheck checkResult =
                CheckSwitchState(environment, uciDirectories, stateDirectory, actionDeadlineMs, toStop, mustRun);
            if (checkResult == SwitchCheck::MATCHED) {
                break;
            }
            const int64_t nowMs = System::MonotonicMs();
            if (nowMs >= waitUntil) {
                failureReason = (checkResult == SwitchCheck::PREVIOUS_RUNNING) ? REASON_STOP_FAILED : REASON_START_FAILED;
                break;
            }
            const int64_t remaining = waitUntil - nowMs;
            SleepMs(remaining < POLL_INTERVAL_MS ? remaining : POLL_INTERVAL_MS);
        }
    }

    if (failureReason != nullptr) {
        const int64_t restoreDeadlineMs = context.deadlineMs - RESULT_RESERVE_MS;
        bool restoredOk = true;
        for (size_t index = 0; index < touchedIndices.Count(); ++index) {
            const InstalledProxy& item = beforeProxies.At(touchedIndices.At(index));
            if (!ApplyPluginSwitch(localArena, uciDirectories, stateDirectory, *item.plugin, item.switchedOn, writeSwitch, writeContext).IsOk()) {
                restoredOk = false;
            }
        }
        if (targetTouched && toStart != nullptr) {
            Base::TextBuffer serviceOutput(localArena, SMALL_BUFFER_LIMIT);
            int exitCode = 0;
            if (!Platform::RunServiceAction(
                    scriptDirectory, Base::TextView::FromCString(toStart->serviceName), Platform::ServiceAction::STOP,
                    restoreDeadlineMs, serviceOutput, exitCode).IsOk()) {
                restoredOk = false;
            }
        }
        Base::Array<const Platform::ProxyPlugin*> restoreMustRun(localArena);
        Base::Array<const Platform::ProxyPlugin*> restoreMustStop(localArena);
        for (size_t index = 0; index < beforeProxies.Count(); ++index) {
            const InstalledProxy& item = beforeProxies.At(index);
            if (item.running) {
                (void)restoreMustRun.Push(item.plugin);
                Base::TextBuffer serviceOutput(localArena, SMALL_BUFFER_LIMIT);
                int exitCode = 0;
                const Base::Status restartStatus = Platform::RunServiceAction(
                    scriptDirectory, Base::TextView::FromCString(item.plugin->serviceName), Platform::ServiceAction::RESTART,
                    restoreDeadlineMs, serviceOutput, exitCode);
                if (!restartStatus.IsOk() || exitCode != 0) {
                    restoredOk = false;
                }
            } else {
                (void)restoreMustStop.Push(item.plugin);
            }
        }

        if (restoredOk) {
            const int64_t maxWaitMs = environment.waitMs > 0 ? environment.waitMs : RESTORE_WAIT_MS;
            const int64_t byWait = System::MonotonicMs() + maxWaitMs;
            const int64_t waitUntil = restoreDeadlineMs < byWait ? restoreDeadlineMs : byWait;
            for (;;) {
                const SwitchCheck checkResult = CheckSwitchState(
                    environment, uciDirectories, stateDirectory, restoreDeadlineMs, restoreMustStop, restoreMustRun);
                if (checkResult == SwitchCheck::MATCHED) {
                    break;
                }
                const int64_t nowMs = System::MonotonicMs();
                if (nowMs >= waitUntil) {
                    restoredOk = false;
                    break;
                }
                const int64_t remaining = waitUntil - nowMs;
                SleepMs(remaining < POLL_INTERVAL_MS ? remaining : POLL_INTERVAL_MS);
            }
        }

        result.BeginObject();
        result.Key("changed");
        result.Bool(false);
        result.Key("outcome");
        result.Text(Base::TextView::FromCString(restoredOk ? "restored" : "unknown"));
        result.Key("reason");
        result.Text(Base::TextView::FromCString(failureReason));
        Tools::WriteDataNotice(result);
        result.EndObject();
        return Base::Status::Ok();
    }

    Base::Array<InstalledProxy> afterProxies(localArena);
    (void)CollectInstalledProxies(localArena, environment, uciDirectories, stateDirectory, context.deadlineMs, afterProxies);

    result.BeginObject();
    result.Key("changed");
    result.Bool(true);
    result.Key("outcome");
    result.Text(Base::TextView::FromCString("completed"));
    result.Key("target");
    result.Text(targetView);
    result.Key("before");
    WritePluginStatesArray(result, beforeProxies);
    result.Key("after");
    WritePluginStatesArray(result, afterProxies);
    result.Key("snapshotId");
    result.Text(snapshot.id);
    Tools::WriteDataNotice(result);
    result.EndObject();
    return Base::Status::Ok();
}

extern const ToolSpec SPEC;
const ToolSpec SPEC = {
    "proxy_control",
    "Switch the proxy plugin",
    "Switch to one proxy plugin, or turn all of them off. The others are stopped first. If the target does not start, the previous state is restored. The first call only returns a preview and a one-time confirm code.",
    "{\"type\":\"object\",\"additionalProperties\":false,\"properties\":{\"target\":{\"type\":\"string\",\"enum\":[\"passwall\",\"passwall2\",\"openclash\",\"ssr-plus\",\"off\"],\"description\":\"Proxy plugin id to enable, or off to disable all\"},\"confirm_code\":{\"type\":\"string\",\"maxLength\":10,\"description\":\"One-time confirmation code from the preview response\"}},\"required\":[\"target\"]}",
    RiskLevel::DANGEROUS,
    nullptr,
    HandleProxyControl
};

}
