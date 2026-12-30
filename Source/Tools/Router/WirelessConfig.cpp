// wireless_config 工具：修改现有无线电台或无线网络配置，支持预览、确认码与自动回滚。
// SPDX-License-Identifier: GPL-3.0-only

#include "Base/Arena.h"
#include "Base/Array.h"
#include "Base/Status.h"
#include "Base/TextBuffer.h"
#include "Base/TextView.h"
#include "Json/JsonValue.h"
#include "Json/JsonWriter.h"
#include "Platform/UciRollback.h"
#include "Platform/UciStore.h"
#include "Policy/ToolGuard.h"
#include "Tools/ConfigChange.h"
#include "Tools/GuardSupport.h"
#include "Tools/Tool.h"
#include "Tools/ToolSupport.h"

#include <stddef.h>
#include <stdint.h>
#include <stdio.h>
#include <unistd.h>

namespace Tools::WirelessConfig {
Base::Status ChangeWireless(
    ToolContext& context,
    const Json::JsonValue& arguments,
    const ConfigChangeEnvironment* environment,
    Json::JsonWriter& result);
}

namespace {

// 局部内存池大小与上限
const size_t LOCAL_CHUNK_BYTES = 65536;
const size_t LOCAL_MAX_BYTES = 8388608;

// 允许的参数名列表
const char* const ALLOWED_ARGUMENTS[] = {
    "section",
    "rollback_seconds",
    "confirm_code",
    "channel",
    "htmode",
    "country",
    "txpower",
    "disabled",
    "ssid",
    "encryption",
    "password",
    "hidden",
    "isolate"
};

// 允许的 htmode 值
const char* const HTMODE_CHOICES[] = {
    "HT20", "HT40", "HT40+", "HT40-",
    "VHT20", "VHT40", "VHT80", "VHT160",
    "HE20", "HE40", "HE80", "HE160",
    "EHT20", "EHT40", "EHT80", "EHT160", "EHT320"
};

// 允许的 encryption 值
const char* const ENCRYPTION_CHOICES[] = {
    "none", "owe", "psk2", "psk2+ccmp", "psk-mixed", "sae", "sae-mixed"
};

// 构造视图的简写
Base::TextView View(const char* text)
{
    return Base::TextView::FromCString(text);
}

// 检查参数对象中是否存在非 null 的指定成员
bool HasArgument(const Json::JsonValue& arguments, const char* name)
{
    Json::JsonValue member;
    return arguments.FindMember(name, member) && member.Type() != Json::JsonType::NONE;
}

// 构造不暴露参数值的参数错误
Base::Status InvalidArgument(Base::Arena& arena, const char* name, const char* detail)
{
    Base::TextBuffer buffer(arena, 256);
    if (!buffer.Append(View(name)).IsOk() || !buffer.Append(View(": ")).IsOk() || !buffer.Append(View(detail)).IsOk()) {
        return Base::Status::Fail(Base::StatusCode::INVALID_ARGUMENT, detail);
    }
    const char* message = nullptr;
    if (!buffer.ToCString(message).IsOk()) {
        return Base::Status::Fail(Base::StatusCode::INVALID_ARGUMENT, detail);
    }
    return Base::Status::Fail(Base::StatusCode::INVALID_ARGUMENT, message);
}

// 校验 channel：auto 或 1..233 的十进制数字
bool IsValidChannel(Base::TextView channel)
{
    if (channel.Equals(View("auto"))) {
        return true;
    }
    if (channel.length == 0 || channel.length > 3 || channel.data[0] == '0') {
        return false;
    }
    for (size_t index = 0; index < channel.length; ++index) {
        const char ch = channel.data[index];
        if (ch < '0' || ch > '9') {
            return false;
        }
    }
    uint64_t value = 0;
    if (!channel.ParseUint64(value)) {
        return false;
    }
    return value >= 1 && value <= 233;
}

// 校验 country：两个大写 ASCII 字母
bool IsValidCountry(Base::TextView country)
{
    if (country.length != 2) {
        return false;
    }
    return country.data[0] >= 'A' && country.data[0] <= 'Z' &&
           country.data[1] >= 'A' && country.data[1] <= 'Z';
}

// 校验 ssid：1 到 32 字节，不含控制字符
bool IsValidSsid(Base::TextView ssid)
{
    if (ssid.length < 1 || ssid.length > 32) {
        return false;
    }
    for (size_t index = 0; index < ssid.length; ++index) {
        const unsigned char byte = static_cast<unsigned char>(ssid.data[index]);
        if (byte < 0x20 || byte == 0x7f) {
            return false;
        }
    }
    return true;
}

// 判断是否为十六进制字符
bool IsHexDigit(char ch)
{
    return (ch >= '0' && ch <= '9') || (ch >= 'a' && ch <= 'f') || (ch >= 'A' && ch <= 'F');
}

// 校验 password：8 到 63 个可打印 ASCII 字符，或 64 个十六进制字符
bool IsValidPassword(Base::TextView password)
{
    if (password.length >= 8 && password.length <= 63) {
        for (size_t index = 0; index < password.length; ++index) {
            const unsigned char byte = static_cast<unsigned char>(password.data[index]);
            if (byte < 0x20 || byte > 0x7e) {
                return false;
            }
        }
        return true;
    }
    if (password.length == 64) {
        for (size_t index = 0; index < password.length; ++index) {
            if (!IsHexDigit(password.data[index])) {
                return false;
            }
        }
        return true;
    }
    return false;
}

// 判断加密方式是否需要密码
bool EncryptionRequiresPassword(Base::TextView encryption)
{
    return encryption.Equals(View("psk2")) ||
           encryption.Equals(View("psk2+ccmp")) ||
           encryption.Equals(View("psk-mixed")) ||
           encryption.Equals(View("sae")) ||
           encryption.Equals(View("sae-mixed"));
}

// 在配置中查找指定名字的节
const Platform::UciSection* FindSection(const Platform::UciPackage& package, Base::TextView name)
{
    for (size_t index = 0; index < package.sectionCount; ++index) {
        if (package.sections[index].name.Equals(name)) {
            return &package.sections[index];
        }
    }
    return nullptr;
}

// 向选项数组追加单个标量选项
Base::Status AppendScalarOption(
    Base::Arena& arena,
    Base::Array<Platform::UciOption>& options,
    const char* name,
    Base::TextView value)
{
    Base::TextView* storedValue = static_cast<Base::TextView*>(arena.Allocate(sizeof(Base::TextView), alignof(Base::TextView)));
    if (storedValue == nullptr) {
        return Base::Status::Fail(Base::StatusCode::UNAVAILABLE, "out of request memory");
    }
    *storedValue = value;
    Platform::UciOption option = {View(name), storedValue, 1, false};
    return options.Push(option);
}

// 把整数格式化为十进制文本并存入 arena
Base::Status FormatInt64ToArena(Base::Arena& arena, int64_t value, Base::TextView& out)
{
    char buffer[32];
    const int written = snprintf(buffer, sizeof(buffer), "%lld", static_cast<long long>(value));
    if (written < 0 || static_cast<size_t>(written) >= sizeof(buffer)) {
        return Base::Status::Fail(Base::StatusCode::INTERNAL, "failed to format integer");
    }
    out = Tools::CopyText(arena, Base::TextView{buffer, static_cast<size_t>(written)});
    if (out.data == nullptr) {
        return Base::Status::Fail(Base::StatusCode::UNAVAILABLE, "out of request memory");
    }
    return Base::Status::Ok();
}

// 工具可用性检查
bool IsWirelessConfigAvailable()
{
    return Tools::IsConfigChangeAvailable() && access("/etc/config/wireless", F_OK) == 0;
}

// 工具入口：委托给两层实现
Base::Status Handle(Tools::ToolContext& context, const Json::JsonValue& arguments, Json::JsonWriter& result)
{
    return Tools::WirelessConfig::ChangeWireless(context, arguments, nullptr, result);
}

}  // namespace

namespace Tools::WirelessConfig {

Base::Status ChangeWireless(
    ToolContext& context,
    const Json::JsonValue& arguments,
    const ConfigChangeEnvironment* environment,
    Json::JsonWriter& result)
{
    ToolArguments args(context.arena, arguments);
    Base::Status status = args.AllowOnly(ALLOWED_ARGUMENTS, sizeof(ALLOWED_ARGUMENTS) / sizeof(ALLOWED_ARGUMENTS[0]));
    if (!status.IsOk()) {
        return status;
    }

    Base::TextView section = {nullptr, 0};
    status = args.ReadText("section", 64, section);
    if (!status.IsOk()) {
        return status;
    }
    if (section.length == 0) {
        return Base::Status::Fail(Base::StatusCode::INVALID_ARGUMENT, "section: required");
    }

    int rollbackSeconds = 60;
    Base::TextView confirmCode = {nullptr, 0};
    status = ReadConfigChangeArguments(args, rollbackSeconds, confirmCode);
    if (!status.IsOk()) {
        return status;
    }

    const bool hasChannel = HasArgument(arguments, "channel");
    const bool hasHtmode = HasArgument(arguments, "htmode");
    const bool hasCountry = HasArgument(arguments, "country");
    const bool hasTxpower = HasArgument(arguments, "txpower");
    const bool hasDisabled = HasArgument(arguments, "disabled");
    const bool hasSsid = HasArgument(arguments, "ssid");
    const bool hasEncryption = HasArgument(arguments, "encryption");
    const bool hasPassword = HasArgument(arguments, "password");
    const bool hasHidden = HasArgument(arguments, "hidden");
    const bool hasIsolate = HasArgument(arguments, "isolate");

    if (!hasChannel && !hasHtmode && !hasCountry && !hasTxpower && !hasDisabled &&
        !hasSsid && !hasEncryption && !hasPassword && !hasHidden && !hasIsolate) {
        return Base::Status::Fail(Base::StatusCode::INVALID_ARGUMENT, "at least one setting must be provided");
    }

    Base::TextView channel = {nullptr, 0};
    status = args.ReadText("channel", 16, channel);
    if (!status.IsOk()) {
        return status;
    }
    if (hasChannel && !IsValidChannel(channel)) {
        return InvalidArgument(context.arena, "channel", "must be auto or 1 to 233");
    }

    size_t htmodeIndex = 0;
    status = args.ReadChoice("htmode", HTMODE_CHOICES, sizeof(HTMODE_CHOICES) / sizeof(HTMODE_CHOICES[0]), htmodeIndex);
    if (!status.IsOk()) {
        return status;
    }

    Base::TextView country = {nullptr, 0};
    status = args.ReadText("country", 2, country);
    if (!status.IsOk()) {
        return status;
    }
    if (hasCountry && !IsValidCountry(country)) {
        return InvalidArgument(context.arena, "country", "must be two uppercase letters");
    }

    int64_t txpower = 0;
    status = args.ReadInt64("txpower", 0, 30, txpower);
    if (!status.IsOk()) {
        return status;
    }

    bool disabled = false;
    status = args.ReadBool("disabled", disabled);
    if (!status.IsOk()) {
        return status;
    }

    Base::TextView ssid = {nullptr, 0};
    status = args.ReadText("ssid", 32, ssid);
    if (!status.IsOk()) {
        return status;
    }
    if (hasSsid && !IsValidSsid(ssid)) {
        return InvalidArgument(context.arena, "ssid", "must be 1 to 32 bytes without control characters");
    }

    size_t encryptionIndex = 0;
    status = args.ReadChoice("encryption", ENCRYPTION_CHOICES, sizeof(ENCRYPTION_CHOICES) / sizeof(ENCRYPTION_CHOICES[0]), encryptionIndex);
    if (!status.IsOk()) {
        return status;
    }

    Base::TextView password = {nullptr, 0};
    status = args.ReadText("password", 64, password);
    if (!status.IsOk()) {
        return status;
    }
    if (hasPassword && !IsValidPassword(password)) {
        return InvalidArgument(context.arena, "password", "must be 8 to 63 printable ASCII or 64 hex characters");
    }

    bool hidden = false;
    status = args.ReadBool("hidden", hidden);
    if (!status.IsOk()) {
        return status;
    }

    bool isolate = false;
    status = args.ReadBool("isolate", isolate);
    if (!status.IsOk()) {
        return status;
    }

    Policy::ToolGuard* guard = nullptr;
    status = RequireGuard(context, guard);
    if (!status.IsOk()) {
        return status;
    }

    Base::Arena localArena(LOCAL_CHUNK_BYTES, LOCAL_MAX_BYTES);
    const Platform::UciDirectories& directories =
        (environment != nullptr && environment->directories != nullptr)
            ? *environment->directories
            : Platform::SYSTEM_UCI_DIRECTORIES;

    Platform::UciPackage package = {};
    status = Platform::ReadUciPackage(localArena, directories, View("wireless"), false, package);
    if (!status.IsOk()) {
        return status;
    }

    const Platform::UciSection* targetSection = FindSection(package, section);
    if (targetSection == nullptr) {
        return Base::Status::Fail(Base::StatusCode::NOT_FOUND, "section not found");
    }

    const bool isDevice = targetSection->type.Equals(View("wifi-device"));
    const bool isIface = targetSection->type.Equals(View("wifi-iface"));
    if (!isDevice && !isIface) {
        return Base::Status::Fail(Base::StatusCode::INVALID_ARGUMENT, "section is not wifi-device or wifi-iface");
    }

    if (isDevice) {
        if (hasSsid) {
            return InvalidArgument(context.arena, "ssid", "not valid for this section");
        }
        if (hasEncryption) {
            return InvalidArgument(context.arena, "encryption", "not valid for this section");
        }
        if (hasPassword) {
            return InvalidArgument(context.arena, "password", "not valid for this section");
        }
        if (hasHidden) {
            return InvalidArgument(context.arena, "hidden", "not valid for this section");
        }
        if (hasIsolate) {
            return InvalidArgument(context.arena, "isolate", "not valid for this section");
        }
    } else {
        if (hasChannel) {
            return InvalidArgument(context.arena, "channel", "not valid for this section");
        }
        if (hasHtmode) {
            return InvalidArgument(context.arena, "htmode", "not valid for this section");
        }
        if (hasCountry) {
            return InvalidArgument(context.arena, "country", "not valid for this section");
        }
        if (hasTxpower) {
            return InvalidArgument(context.arena, "txpower", "not valid for this section");
        }
    }

    bool removeKey = false;
    Base::TextView encryptionValue = {nullptr, 0};
    if (hasEncryption) {
        encryptionValue = View(ENCRYPTION_CHOICES[encryptionIndex]);
    }

    if (isIface) {
        const Base::TextView effectiveEncryption = hasEncryption
            ? encryptionValue
            : Platform::FindUciValue(*targetSection, "encryption");
        const Base::TextView existingKey = Platform::FindUciValue(*targetSection, "key");

        if (hasPassword && !hasEncryption &&
            (effectiveEncryption.length == 0 ||
             effectiveEncryption.Equals(View("none")) ||
             effectiveEncryption.Equals(View("owe")))) {
            return InvalidArgument(context.arena, "password", "set encryption together with the password");
        }
        if (EncryptionRequiresPassword(effectiveEncryption)) {
            if (!hasPassword && existingKey.length == 0) {
                return Base::Status::Fail(Base::StatusCode::INVALID_ARGUMENT, "password is required for this encryption");
            }
        }
        if (hasEncryption && (encryptionValue.Equals(View("none")) || encryptionValue.Equals(View("owe")))) {
            if (hasPassword) {
                return InvalidArgument(context.arena, "password", "not valid for this encryption");
            }
            if (existingKey.length > 0) {
                removeKey = true;
            }
        }
    }

    Base::Array<Platform::UciOption> setOptions(localArena);
    if (hasChannel) {
        status = AppendScalarOption(localArena, setOptions, "channel", channel);
        if (!status.IsOk()) {
            return status;
        }
    }
    if (hasHtmode) {
        status = AppendScalarOption(localArena, setOptions, "htmode", View(HTMODE_CHOICES[htmodeIndex]));
        if (!status.IsOk()) {
            return status;
        }
    }
    if (hasCountry) {
        status = AppendScalarOption(localArena, setOptions, "country", country);
        if (!status.IsOk()) {
            return status;
        }
    }
    if (hasTxpower) {
        Base::TextView txpowerText = {nullptr, 0};
        status = FormatInt64ToArena(localArena, txpower, txpowerText);
        if (!status.IsOk()) {
            return status;
        }
        status = AppendScalarOption(localArena, setOptions, "txpower", txpowerText);
        if (!status.IsOk()) {
            return status;
        }
    }
    if (hasSsid) {
        status = AppendScalarOption(localArena, setOptions, "ssid", ssid);
        if (!status.IsOk()) {
            return status;
        }
    }
    if (hasEncryption) {
        status = AppendScalarOption(localArena, setOptions, "encryption", encryptionValue);
        if (!status.IsOk()) {
            return status;
        }
    }
    if (hasPassword) {
        status = AppendScalarOption(localArena, setOptions, "key", password);
        if (!status.IsOk()) {
            return status;
        }
    }
    if (hasHidden) {
        status = AppendScalarOption(localArena, setOptions, "hidden", View(hidden ? "1" : "0"));
        if (!status.IsOk()) {
            return status;
        }
    }
    if (hasIsolate) {
        status = AppendScalarOption(localArena, setOptions, "isolate", View(isolate ? "1" : "0"));
        if (!status.IsOk()) {
            return status;
        }
    }
    if (hasDisabled) {
        status = AppendScalarOption(localArena, setOptions, "disabled", View(disabled ? "1" : "0"));
        if (!status.IsOk()) {
            return status;
        }
    }

    Platform::UciOption* setOptionItems = nullptr;
    if (setOptions.Count() > 0) {
        setOptionItems = static_cast<Platform::UciOption*>(
            localArena.Allocate(setOptions.Count() * sizeof(Platform::UciOption), alignof(Platform::UciOption)));
        if (setOptionItems == nullptr) {
            return Base::Status::Fail(Base::StatusCode::UNAVAILABLE, "out of request memory");
        }
        for (size_t index = 0; index < setOptions.Count(); ++index) {
            setOptionItems[index] = setOptions.At(index);
        }
    }

    Base::Array<Platform::UciEdit> edits(localArena);
    if (setOptions.Count() > 0) {
        Platform::UciEdit setEdit = {
            Platform::UciEditKind::SET,
            View("wireless"),
            section,
            {nullptr, 0},
            setOptionItems,
            setOptions.Count()
        };
        status = edits.Push(setEdit);
        if (!status.IsOk()) {
            return status;
        }
    }
    if (removeKey) {
        Platform::UciOption* keyOption = static_cast<Platform::UciOption*>(
            localArena.Allocate(sizeof(Platform::UciOption), alignof(Platform::UciOption)));
        if (keyOption == nullptr) {
            return Base::Status::Fail(Base::StatusCode::UNAVAILABLE, "out of request memory");
        }
        *keyOption = {View("key"), nullptr, 0, false};
        Platform::UciEdit removeEdit = {
            Platform::UciEditKind::REMOVE,
            View("wireless"),
            section,
            {nullptr, 0},
            keyOption,
            1
        };
        status = edits.Push(removeEdit);
        if (!status.IsOk()) {
            return status;
        }
    }

    Base::Array<Base::TextView> warnings(localArena);
    if (hasEncryption && encryptionValue.Equals(View("none"))) {
        status = warnings.Push(View("This wireless network will be open to anyone nearby."));
        if (!status.IsOk()) {
            return status;
        }
    }
    if (hasDisabled && disabled) {
        status = warnings.Push(View("Clients of this radio or network will be disconnected."));
        if (!status.IsOk()) {
            return status;
        }
    }
    status = warnings.Push(View("Wireless clients reconnect after the change; confirm it with uci_confirm from a working connection."));
    if (!status.IsOk()) {
        return status;
    }

    ConfigChangeRequest request = {
        "wireless_config",
        &edits,
        &warnings,
        rollbackSeconds,
        confirmCode,
        environment
    };
    return RunConfigChange(context, request, result);
}

extern const ToolSpec SPEC;
const ToolSpec SPEC = {
    "wireless_config",
    "Change wireless settings",
    "Change settings of an existing radio or wireless network, with preview, confirm code and automatic rollback. Passwords can be set but are never returned.",
    "{\"type\":\"object\",\"additionalProperties\":false,\"required\":[\"section\"],\"properties\":{\"section\":{\"type\":\"string\",\"minLength\":1,\"maxLength\":64,\"description\":\"Existing wifi-device or wifi-iface section name\"},\"rollback_seconds\":{\"type\":\"integer\",\"minimum\":30,\"maximum\":600,\"default\":60,\"description\":\"Seconds before automatic rollback if not confirmed\"},\"confirm_code\":{\"type\":\"string\",\"maxLength\":10,\"description\":\"Confirmation code from preview\"},\"channel\":{\"type\":\"string\",\"description\":\"Radio channel: auto or 1 to 233\"},\"htmode\":{\"type\":\"string\",\"enum\":[\"HT20\",\"HT40\",\"HT40+\",\"HT40-\",\"VHT20\",\"VHT40\",\"VHT80\",\"VHT160\",\"HE20\",\"HE40\",\"HE80\",\"HE160\",\"EHT20\",\"EHT40\",\"EHT80\",\"EHT160\",\"EHT320\"],\"description\":\"Channel width mode\"},\"country\":{\"type\":\"string\",\"minLength\":2,\"maxLength\":2,\"description\":\"Two-letter uppercase country code\"},\"txpower\":{\"type\":\"integer\",\"minimum\":0,\"maximum\":30,\"description\":\"Transmit power in dBm\"},\"disabled\":{\"type\":\"boolean\",\"description\":\"Disable the radio or wireless network\"},\"ssid\":{\"type\":\"string\",\"minLength\":1,\"maxLength\":32,\"description\":\"Wireless network SSID\"},\"encryption\":{\"type\":\"string\",\"enum\":[\"none\",\"owe\",\"psk2\",\"psk2+ccmp\",\"psk-mixed\",\"sae\",\"sae-mixed\"],\"description\":\"Wireless encryption mode\"},\"password\":{\"type\":\"string\",\"minLength\":8,\"maxLength\":64,\"description\":\"Wireless passphrase or 64-character hex key\"},\"hidden\":{\"type\":\"boolean\",\"description\":\"Hide the wireless network SSID\"},\"isolate\":{\"type\":\"boolean\",\"description\":\"Isolate wireless clients from each other\"}}}",
    RiskLevel::DANGEROUS,
    IsWirelessConfigAvailable,
    Handle
};

}  // namespace Tools::WirelessConfig
