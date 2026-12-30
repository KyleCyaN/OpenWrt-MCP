// plugin_list 工具：列出已安装插件的用途、版本、服务、运行状态与自启状态。
// SPDX-License-Identifier: GPL-3.0-only

#include "Tools/Tool.h"

#include "Base/Arena.h"
#include "Base/Array.h"
#include "Base/Status.h"
#include "Base/TextView.h"
#include "Json/JsonValue.h"
#include "Json/JsonWriter.h"
#include "Platform/PluginCatalog.h"
#include "Platform/PluginState.h"
#include "Platform/ServiceManager.h"
#include "Policy/Redactor.h"
#include "Tools/ToolSupport.h"

#include <stddef.h>
#include <stdint.h>

namespace Tools::PluginList {

namespace {

const size_t LOCAL_ARENA_CHUNK_BYTES = 65536;
const size_t LOCAL_ARENA_MAX_BYTES = 33554432;
const int PLUGIN_ENV_TIMEOUT_MS = 5000;
const size_t MAX_PLUGINS = 300;
const size_t MAX_DEVICE_TEXT_BYTES = 120000;

const char* const ALLOWED_ARGUMENTS[] = {"category", "running", "includeUnknown"};
const size_t ALLOWED_ARGUMENT_COUNT = sizeof(ALLOWED_ARGUMENTS) / sizeof(ALLOWED_ARGUMENTS[0]);

const char* const VALID_CATEGORIES[] = {
    "proxy", "dns", "adblock", "qos", "monitor", "multiwan",
    "vpn", "tunnel", "ddns", "container", "download", "share"
};
const size_t VALID_CATEGORY_COUNT = sizeof(VALID_CATEGORIES) / sizeof(VALID_CATEGORIES[0]);

const char* const DEADLINE_REACHED_MESSAGE = "deadline reached";
const char* const REDACTED_FALLBACK = "***";

// 写入脱敏后的文本，同时累计设备文本字节数
void WriteRedactedText(Base::Arena& arena, Base::TextView raw, Json::JsonWriter& writer, size_t& writtenBytes)
{
    Base::TextView redacted = Base::TextView::FromCString("");
    if (!Policy::RedactText(arena, raw, redacted).IsOk()) {
        redacted = Base::TextView::FromCString(REDACTED_FALLBACK);
    }
    writtenBytes += redacted.length;
    writer.Text(redacted);
}

// 检查服务名是否属于某个已知插件描述
bool IsServiceInAnyDescriptor(Base::TextView serviceName, const Base::Array<Platform::PluginDescriptor*>& catalog)
{
    for (size_t index = 0; index < catalog.Count(); ++index) {
        const Platform::PluginDescriptor* desc = catalog.At(index);
        for (size_t svcIndex = 0; svcIndex < desc->services.Count(); ++svcIndex) {
            if (desc->services.At(svcIndex).Equals(serviceName)) {
                return true;
            }
        }
    }
    return false;
}

// 检查服务名是否在环境中存在启动脚本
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

// 检查配置名是否存在于环境中
bool HasConfigInEnvironment(Base::TextView configName, const Platform::PluginEnvironment& env)
{
    for (size_t index = 0; index < env.configurations.Count(); ++index) {
        if (env.configurations.At(index).Equals(configName)) {
            return true;
        }
    }
    return false;
}

Base::Status HandlePluginList(ToolContext& context, const Json::JsonValue& arguments, Json::JsonWriter& result)
{
    Tools::ToolArguments args(context.arena, arguments);
    Base::Status status = args.AllowOnly(ALLOWED_ARGUMENTS, ALLOWED_ARGUMENT_COUNT);
    if (!status.IsOk()) {
        return status;
    }

    size_t categoryIndex = VALID_CATEGORY_COUNT;
    status = args.ReadChoice("category", VALID_CATEGORIES, VALID_CATEGORY_COUNT, categoryIndex);
    if (!status.IsOk()) {
        return status;
    }
    const bool hasCategoryFilter = categoryIndex < VALID_CATEGORY_COUNT;
    const Base::TextView categoryFilter = hasCategoryFilter
        ? Base::TextView::FromCString(VALID_CATEGORIES[categoryIndex])
        : Base::TextView::FromCString("");

    bool runningFilter = false;
    Json::JsonValue runningVal;
    const bool hasRunningFilter = arguments.FindMember("running", runningVal) &&
                                  runningVal.Type() != Json::JsonType::NONE;
    status = args.ReadBool("running", runningFilter);
    if (!status.IsOk()) {
        return status;
    }

    bool includeUnknown = false;
    status = args.ReadBool("includeUnknown", includeUnknown);
    if (!status.IsOk()) {
        return status;
    }

    const int timeoutMs = Tools::RemainingTimeoutMs(context.deadlineMs, PLUGIN_ENV_TIMEOUT_MS);
    if (timeoutMs == 0) {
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

    // 用轻量级结构体保存匹配结果（可平凡复制）
    struct ListedItem {
        bool described;
        const Platform::PluginDescriptor* descriptor;
        const Platform::ServiceInfo* unknownService;
        Platform::PluginRunState runState;
        bool isEnabled;
        Base::TextView packageName;
        Base::TextView version;
    };

    Base::Array<ListedItem> items(localArena);
    for (size_t index = 0; index < catalog.Count(); ++index) {
        const Platform::PluginDescriptor* desc = catalog.At(index);
        if (hasCategoryFilter && !desc->category.Equals(categoryFilter)) {
            continue;
        }
        Platform::PluginState state(localArena);
        status = Platform::EvaluatePlugin(localArena, *desc, env, state);
        if (!status.IsOk()) {
            return status;
        }
        if (!state.isInstalled) {
            continue;
        }
        if (hasRunningFilter) {
            if (state.runState == Platform::PluginRunState::UNKNOWN) {
                continue;
            }
            const bool isRunning = (state.runState == Platform::PluginRunState::RUNNING);
            if (isRunning != runningFilter) {
                continue;
            }
        }
        const ListedItem item = {
            true,
            desc,
            nullptr,
            state.runState,
            state.isEnabled,
            state.packageName,
            state.version
        };
        status = items.Push(item);
        if (!status.IsOk()) {
            return status;
        }
    }

    if (includeUnknown && !hasCategoryFilter) {
        for (size_t index = 0; index < env.services.Count(); ++index) {
            const Platform::ServiceInfo& svc = env.services.At(index);
            if (!svc.hasScript) {
                continue;
            }
            if (IsServiceInAnyDescriptor(svc.name, catalog)) {
                continue;
            }
            Platform::PluginRunState runState = Platform::PluginRunState::UNKNOWN;
            if (svc.isRunning) {
                runState = Platform::PluginRunState::RUNNING;
            } else if (svc.isRegistered && env.hasRunState) {
                runState = Platform::PluginRunState::STOPPED;
            }
            if (hasRunningFilter) {
                if (runState == Platform::PluginRunState::UNKNOWN) {
                    continue;
                }
                const bool isRunning = (runState == Platform::PluginRunState::RUNNING);
                if (isRunning != runningFilter) {
                    continue;
                }
            }
            const ListedItem item = {
                false,
                nullptr,
                &svc,
                runState,
                svc.isEnabled,
                Base::TextView::FromCString(""),
                Base::TextView::FromCString("")
            };
            status = items.Push(item);
            if (!status.IsOk()) {
                return status;
            }
        }
    }

    result.BeginObject();
    result.Key("total");
    result.Uint64(static_cast<uint64_t>(items.Count()));

    bool truncated = false;
    size_t writtenTextBytes = 0;
    size_t writtenCount = 0;

    result.Key("plugins");
    result.BeginArray();
    for (size_t index = 0; index < items.Count(); ++index) {
        if (writtenCount >= MAX_PLUGINS || writtenTextBytes >= MAX_DEVICE_TEXT_BYTES) {
            truncated = true;
            break;
        }
        const ListedItem& item = items.At(index);
        result.BeginObject();
        if (item.described) {
            const Platform::PluginDescriptor* desc = item.descriptor;
            result.Key("id");
            result.Text(desc->id);
            result.Key("title");
            result.Text(desc->title);
            result.Key("category");
            result.Text(desc->category);
            result.Key("described");
            result.Bool(true);
            result.Key("verified");
            result.Bool(desc->isVerified);
            if (item.packageName.length > 0) {
                result.Key("package");
                WriteRedactedText(localArena, item.packageName, result, writtenTextBytes);
            }
            if (item.version.length > 0) {
                result.Key("version");
                WriteRedactedText(localArena, item.version, result, writtenTextBytes);
            }
            result.Key("services");
            result.BeginArray();
            for (size_t svcIndex = 0; svcIndex < desc->services.Count(); ++svcIndex) {
                const Base::TextView svcName = desc->services.At(svcIndex);
                if (HasScriptInEnvironment(svcName, env)) {
                    WriteRedactedText(localArena, svcName, result, writtenTextBytes);
                }
            }
            result.EndArray();
            result.Key("configs");
            result.BeginArray();
            for (size_t cfgIndex = 0; cfgIndex < desc->configs.Count(); ++cfgIndex) {
                const Base::TextView cfgName = desc->configs.At(cfgIndex);
                if (HasConfigInEnvironment(cfgName, env)) {
                    WriteRedactedText(localArena, cfgName, result, writtenTextBytes);
                }
            }
            result.EndArray();
        } else {
            const Platform::ServiceInfo* svc = item.unknownService;
            result.Key("id");
            WriteRedactedText(localArena, svc->name, result, writtenTextBytes);
            result.Key("title");
            WriteRedactedText(localArena, svc->name, result, writtenTextBytes);
            result.Key("category");
            result.Text(Base::TextView::FromCString("unknown"));
            result.Key("described");
            result.Bool(false);
            result.Key("services");
            result.BeginArray();
            WriteRedactedText(localArena, svc->name, result, writtenTextBytes);
            result.EndArray();
        }
        result.Key("runState");
        result.Text(Base::TextView::FromCString(Platform::PluginRunStateName(item.runState)));
        result.Key("enabled");
        result.Bool(item.isEnabled);
        result.EndObject();
        ++writtenCount;
    }
    result.EndArray();

    result.Key("truncated");
    result.Bool(truncated);
    Tools::WriteDataNotice(result);
    result.EndObject();
    return Base::Status::Ok();
}

} // namespace

extern const ToolSpec SPEC;
const ToolSpec SPEC = {
    "plugin_list",
    "List plugins",
    "List installed plugins with purpose, version, services, running state and start at boot. Services without a built-in description are listed only on request.",
    "{\"type\":\"object\",\"additionalProperties\":false,\"properties\":{\"category\":{\"type\":\"string\",\"description\":\"Filter by plugin category\",\"enum\":[\"proxy\",\"dns\",\"adblock\",\"qos\",\"monitor\",\"multiwan\",\"vpn\",\"tunnel\",\"ddns\",\"container\",\"download\",\"share\"]},\"running\":{\"type\":\"boolean\",\"description\":\"Filter by running state\"},\"includeUnknown\":{\"type\":\"boolean\",\"description\":\"Include init.d services without a built-in description\"}}}",
    RiskLevel::READ_ONLY,
    nullptr,
    HandlePluginList
};

}
