#include "Platform/ProxyAdapter.h"
// SPDX-License-Identifier: GPL-3.0-only

#include "Base/TextBuffer.h"
#include "System/StateFile.h"

namespace Platform {

namespace {

const char* const SSR_PLUS_PLUGIN_ID = "ssr-plus";
const char* const SSR_PLUS_STATE_FILE = "proxy-shadowsocksr";
const size_t MAX_MODE_BYTES = 32;

// 判断插件是否为 ssr-plus
bool IsSsrPlus(const ProxyPlugin& plugin)
{
    return Base::TextView::FromCString(plugin.pluginId).Equals(Base::TextView::FromCString(SSR_PLUS_PLUGIN_ID));
}

// 在配置里按名字或类型查找目标节
const UciSection* FindTargetSection(const UciPackage& package, const ProxyPlugin& plugin)
{
    if (plugin.sectionName != nullptr) {
        const Base::TextView targetName = Base::TextView::FromCString(plugin.sectionName);
        for (size_t index = 0; index < package.sectionCount; ++index) {
            if (package.sections[index].name.Equals(targetName)) {
                return &package.sections[index];
            }
        }
        return nullptr;
    }
    if (plugin.sectionType != nullptr) {
        const Base::TextView targetType = Base::TextView::FromCString(plugin.sectionType);
        for (size_t index = 0; index < package.sectionCount; ++index) {
            if (package.sections[index].type.Equals(targetType)) {
                return &package.sections[index];
            }
        }
        return nullptr;
    }
    return nullptr;
}

// 判断配置里是否存在指定名字的节
bool HasSectionNamed(const UciPackage& package, Base::TextView sectionName)
{
    for (size_t index = 0; index < package.sectionCount; ++index) {
        if (package.sections[index].name.Equals(sectionName)) {
            return true;
        }
    }
    return false;
}

// 判断 mode 值是否合法：1 到 32 字节，只含小写字母、数字、'-'、'_'
bool IsValidModeValue(Base::TextView value)
{
    if (value.length == 0 || value.length > MAX_MODE_BYTES) {
        return false;
    }
    for (size_t index = 0; index < value.length; ++index) {
        const char ch = value.data[index];
        const bool isLower = (ch >= 'a' && ch <= 'z');
        const bool isDigit = (ch >= '0' && ch <= '9');
        if (!isLower && !isDigit && ch != '-' && ch != '_') {
            return false;
        }
    }
    return true;
}

// 判断开关选项当前是否处于打开状态
bool IsSwitchEnabled(const ProxyPlugin& plugin, Base::TextView switchValue)
{
    if (IsSsrPlus(plugin)) {
        return switchValue.length > 0 && !switchValue.Equals(Base::TextView::FromCString(plugin.offValue));
    }
    return switchValue.Equals(Base::TextView::FromCString("1"));
}

// 从状态文件读取 ssr-plus 保存的节点节名并校验其是否在当前配置中存在
Base::Status ReadSavedSsrServer(Base::Arena& arena, const char* stateDirectory, const UciPackage& package, Base::TextView& serverName)
{
    if (stateDirectory == nullptr) {
        return Base::Status::Fail(Base::StatusCode::UNAVAILABLE, "choose a server in LuCI first");
    }
    Base::TextBuffer savedBuffer(arena, 128);
    const Base::Status readStatus = System::ReadStateFile(stateDirectory, SSR_PLUS_STATE_FILE, savedBuffer);
    if (!readStatus.IsOk()) {
        if (readStatus.code == Base::StatusCode::NOT_FOUND) {
            return Base::Status::Fail(Base::StatusCode::UNAVAILABLE, "choose a server in LuCI first");
        }
        return readStatus;
    }
    const Base::TextView candidate = savedBuffer.View().Trim();
    if (!IsValidUciName(candidate) || !HasSectionNamed(package, candidate)) {
        return Base::Status::Fail(Base::StatusCode::UNAVAILABLE, "choose a server in LuCI first");
    }
    serverName = candidate;
    return Base::Status::Ok();
}

}

const ProxyPlugin PROXY_PLUGINS[] = {
    {"passwall", "passwall", "passwall", "global", nullptr, "enabled", "0", "tcp_proxy_mode"},
    {"passwall2", "passwall2", "passwall2", "global", nullptr, "enabled", "0", nullptr},
    {"openclash", "openclash", "openclash", nullptr, "config", "enable", "0", "en_mode"},
    {"ssr-plus", "shadowsocksr", "shadowsocksr", "global", nullptr, "global_server", "nil", "run_mode"}
};

const size_t PROXY_PLUGIN_COUNT = sizeof(PROXY_PLUGINS) / sizeof(PROXY_PLUGINS[0]);

const ProxyPlugin* FindProxyPlugin(Base::TextView pluginId)
{
    for (size_t index = 0; index < PROXY_PLUGIN_COUNT; ++index) {
        if (Base::TextView::FromCString(PROXY_PLUGINS[index].pluginId).Equals(pluginId)) {
            return &PROXY_PLUGINS[index];
        }
    }
    return nullptr;
}

Base::Status ReadProxyConfig(Base::Arena& arena, const UciDirectories& directories, const char* stateDirectory, const ProxyPlugin& plugin, ProxyConfigState& state)
{
    state.hasConfig = false;
    state.isEnabled = false;
    state.canEnable = false;
    state.mode = {nullptr, 0};
    state.section = {nullptr, 0};

    UciPackage package = {};
    const Base::Status readStatus = ReadUciPackage(arena, directories, Base::TextView::FromCString(plugin.configName), false, package);
    if (!readStatus.IsOk()) {
        if (readStatus.code == Base::StatusCode::NOT_FOUND) {
            return Base::Status::Ok();
        }
        return readStatus;
    }

    state.hasConfig = true;
    const UciSection* targetSection = FindTargetSection(package, plugin);
    if (targetSection == nullptr) {
        return Base::Status::Ok();
    }

    state.section = targetSection->name;
    const Base::TextView switchValue = FindUciValue(*targetSection, plugin.switchOption);
    state.isEnabled = IsSwitchEnabled(plugin, switchValue);

    if (IsSsrPlus(plugin)) {
        if (state.isEnabled) {
            state.canEnable = true;
        } else {
            Base::TextView savedServer = {nullptr, 0};
            const Base::Status savedStatus = ReadSavedSsrServer(arena, stateDirectory, package, savedServer);
            state.canEnable = savedStatus.IsOk();
        }
    } else {
        state.canEnable = true;
    }

    if (plugin.modeOption != nullptr) {
        const Base::TextView rawMode = FindUciValue(*targetSection, plugin.modeOption);
        if (IsValidModeValue(rawMode)) {
            state.mode = rawMode;
        }
    }

    return Base::Status::Ok();
}

Base::Status BuildProxySwitch(Base::Arena& arena, const UciDirectories& directories, const char* stateDirectory, const ProxyPlugin& plugin, bool enable, Base::Array<UciEdit>& edits)
{
    UciPackage package = {};
    const Base::Status readStatus = ReadUciPackage(arena, directories, Base::TextView::FromCString(plugin.configName), false, package);
    if (!readStatus.IsOk()) {
        return readStatus;
    }

    const UciSection* targetSection = FindTargetSection(package, plugin);
    if (targetSection == nullptr) {
        return Base::Status::Fail(Base::StatusCode::NOT_FOUND, "proxy config section not found");
    }

    const Base::TextView switchValue = FindUciValue(*targetSection, plugin.switchOption);
    const bool isEnabled = IsSwitchEnabled(plugin, switchValue);
    if (isEnabled == enable) {
        return Base::Status::Ok();
    }

    Base::TextView targetValue = {nullptr, 0};
    if (IsSsrPlus(plugin)) {
        if (enable) {
            const Base::Status savedStatus = ReadSavedSsrServer(arena, stateDirectory, package, targetValue);
            if (!savedStatus.IsOk()) {
                return savedStatus;
            }
        } else {
            if (stateDirectory == nullptr) {
                return Base::Status::Fail(Base::StatusCode::INVALID_ARGUMENT, "missing state directory");
            }
            const Base::Status writeStatus = System::WriteStateFile(stateDirectory, SSR_PLUS_STATE_FILE, switchValue);
            if (!writeStatus.IsOk()) {
                return writeStatus;
            }
            targetValue = Base::TextView::FromCString(plugin.offValue);
        }
    } else {
        targetValue = enable ? Base::TextView::FromCString("1") : Base::TextView::FromCString(plugin.offValue);
    }

    Base::TextView* valueStorage = static_cast<Base::TextView*>(arena.Allocate(sizeof(Base::TextView), alignof(Base::TextView)));
    if (valueStorage == nullptr) {
        return Base::Status::Fail(Base::StatusCode::UNAVAILABLE, "out of request memory");
    }
    *valueStorage = targetValue;

    UciOption* optionStorage = static_cast<UciOption*>(arena.Allocate(sizeof(UciOption), alignof(UciOption)));
    if (optionStorage == nullptr) {
        return Base::Status::Fail(Base::StatusCode::UNAVAILABLE, "out of request memory");
    }
    optionStorage->name = Base::TextView::FromCString(plugin.switchOption);
    optionStorage->values = valueStorage;
    optionStorage->valueCount = 1;
    optionStorage->isList = false;

    UciEdit edit = {};
    edit.kind = UciEditKind::SET;
    edit.config = Base::TextView::FromCString(plugin.configName);
    edit.section = targetSection->name;
    edit.type = {nullptr, 0};
    edit.options = optionStorage;
    edit.optionCount = 1;
    return edits.Push(edit);
}

}
