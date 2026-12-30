// wireless_status 工具：读取无线接口的信道、信号、速率、加密与已连接客户端。
// SPDX-License-Identifier: GPL-3.0-only

#include "Tools/Tool.h"

#include "Base/Arena.h"
#include "Base/Array.h"
#include "Base/Status.h"
#include "Base/TextBuffer.h"
#include "Base/TextView.h"
#include "Json/JsonValue.h"
#include "Json/JsonWriter.h"
#include "Platform/NetworkClients.h"
#include "Platform/UbusClient.h"
#include "Policy/Redactor.h"
#include "Tools/ToolSupport.h"

#include <stddef.h>
#include <stdint.h>

namespace Tools::WirelessStatus {

namespace {
// 允许的参数个数
const size_t ALLOWED_ARGUMENT_COUNT = 1;

// 参数名与长度上限
const char* const DEVICE_ARGUMENT = "device";
const size_t MAX_DEVICE_NAME_BYTES = 32;

// 接口数量上限与每个接口的客户端数量上限
const size_t MAX_DEVICE_COUNT = 32;
const size_t MAX_CLIENT_COUNT = 128;

// 接口文本的字节上限
const size_t MAX_TEXT_BYTES = 200000;

// 每个客户端的 JSON 结构开销，计入文本额度
const size_t CLIENT_OVERHEAD_BYTES = 200;

// 局部内存池：块大小与总量上限
const size_t REQUEST_CHUNK_BYTES = 65536;
const size_t REQUEST_MAX_BYTES = 8388608;

// 可用性检查用的内存池：块大小与总量上限
const size_t AVAILABILITY_CHUNK_BYTES = 16384;
const size_t AVAILABILITY_MAX_BYTES = 1048576;

// ubus 调用的超时上限与回复长度上限
const int DEVICES_TIMEOUT_MS = 2000;
const int CALL_TIMEOUT_MS = 3000;
const size_t REPLY_LIMIT = 262144;

// ubus 对象与方法
const char* const UBUS_IWINFO_OBJECT = "iwinfo";
const char* const UBUS_DEVICES_METHOD = "devices";
const char* const UBUS_INFO_METHOD = "info";
const char* const UBUS_ASSOCLIST_METHOD = "assoclist";

// 失败时的英文说明
const char* const DEADLINE_REACHED_MESSAGE = "deadline reached";
const char* const NOT_AVAILABLE_MESSAGE = "iwinfo is not available";
const char* const DEVICE_NOT_FOUND_MESSAGE = "wireless device not found";
const char* const INVALID_NAME_MESSAGE = "device: invalid name";
const char* const CANNOT_READ_MESSAGE = "cannot read wireless information";
const char* const OUT_OF_MEMORY_MESSAGE = "out of request memory";
const char* const REDACT_FAILED_TEXT = "***";

// 空文本
Base::TextView EmptyView()
{
    return Base::TextView::FromCString("");
}

// 设备名是否只包含字母、数字、'.'、'_'、'-'，并且不为空
bool IsValidDeviceName(Base::TextView name)
{
    if (name.length == 0 || name.data == nullptr) {
        return false;
    }
    for (size_t index = 0; index < name.length; ++index) {
        const char value = name.data[index];
        const bool isLetter = (value >= 'a' && value <= 'z') || (value >= 'A' && value <= 'Z');
        const bool isDigit = value >= '0' && value <= '9';
        const bool isPunctuation = value == '.' || value == '_' || value == '-';
        if (!isLetter && !isDigit && !isPunctuation) {
            return false;
        }
    }
    return true;
}

// 从 JSON 对象里取文本成员；成员不存在或不是文本时返回 false
bool FindTextMember(const Json::JsonValue& object, const char* name, Base::TextView& value)
{
    Json::JsonValue member;
    if (!object.FindMember(name, member)) {
        return false;
    }
    return member.GetText(value);
}

// 从 JSON 对象里取整数成员；成员不存在或不是整数时返回 false
bool FindIntMember(const Json::JsonValue& object, const char* name, int64_t& value)
{
    Json::JsonValue member;
    if (!object.FindMember(name, member)) {
        return false;
    }
    return member.GetInt64(value);
}

// 从 JSON 对象里取布尔成员；成员不存在或不是布尔时返回 false
bool FindBoolMember(const Json::JsonValue& object, const char* name, bool& value)
{
    Json::JsonValue member;
    if (!object.FindMember(name, member)) {
        return false;
    }
    return member.GetBool(value);
}

// 从 JSON 对象里取数组成员；成员不存在或不是数组时返回 false
bool FindArrayMember(const Json::JsonValue& object, const char* name, Json::JsonValue& value)
{
    if (!object.FindMember(name, value)) {
        return false;
    }
    return value.Type() == Json::JsonType::ARRAY;
}

// 累计接口文本字节数，溢出时记为 SIZE_MAX
void AddTextBytes(size_t& textBytes, size_t count)
{
    if (count > SIZE_MAX - textBytes) {
        textBytes = SIZE_MAX;
    } else {
        textBytes += count;
    }
}

// 遮蔽一段设备文本；遮蔽失败时返回 "***"
Base::TextView RedactOrFallback(Base::Arena& arena, Base::TextView text)
{
    Base::TextView redacted = EmptyView();
    if (!Policy::RedactText(arena, text, redacted).IsOk() || redacted.data == nullptr) {
        return Base::TextView::FromCString(REDACT_FAILED_TEXT);
    }
    return redacted;
}

// 写一个遮蔽后的文本成员；文本字节数已到上限时不写并返回 false
bool WriteRedactedMember(Json::JsonWriter& writer, Base::Arena& arena, const char* key, Base::TextView text,
    size_t& textBytes)
{
    if (textBytes >= MAX_TEXT_BYTES) {
        return false;
    }
    const Base::TextView redacted = RedactOrFallback(arena, text);
    writer.Key(key);
    writer.Text(redacted);
    AddTextBytes(textBytes, redacted.length);
    return true;
}

// 写一个纯文本成员（名称、固定选项、MAC 等），不经过遮蔽
void WritePlainMember(Json::JsonWriter& writer, const char* key, Base::TextView text)
{
    writer.Key(key);
    writer.Text(text);
}

// 写一个可选整数成员；成员不存在时省略
void WriteOptionalIntMember(Json::JsonWriter& writer, const char* key, const Json::JsonValue& object,
    const char* name)
{
    int64_t value = 0;
    if (FindIntMember(object, name, value)) {
        writer.Key(key);
        writer.Int64(value);
    }
}

// 写一个可选布尔成员；成员不存在时省略
void WriteOptionalBoolMember(Json::JsonWriter& writer, const char* key, const Json::JsonValue& object,
    const char* name)
{
    bool value = false;
    if (FindBoolMember(object, name, value)) {
        writer.Key(key);
        writer.Bool(value);
    }
}

// 写一个客户端对象
void WriteClient(Json::JsonWriter& writer, const Platform::WirelessStation& station, size_t& textBytes)
{
    AddTextBytes(textBytes, CLIENT_OVERHEAD_BYTES);
    writer.BeginObject();
    WritePlainMember(writer, "macAddress", station.macAddress);
    if (station.signal != 0) {
        writer.Key("signalDbm");
        writer.Int64(station.signal);
    }
    if (station.noise != 0) {
        writer.Key("noiseDbm");
        writer.Int64(station.noise);
    }
    if (station.inactiveMs != 0) {
        writer.Key("inactiveMs");
        writer.Int64(station.inactiveMs);
    }
    if (station.receiveRate != 0) {
        writer.Key("receiveRateKbps");
        writer.Int64(station.receiveRate);
    }
    if (station.transmitRate != 0) {
        writer.Key("transmitRateKbps");
        writer.Int64(station.transmitRate);
    }
    writer.EndObject();
}

// 写一个无线接口对象
void WriteDevice(Json::JsonWriter& writer, Base::Arena& arena, Base::TextView name, const Json::JsonValue& info,
    const Base::Array<Platform::WirelessStation>& stations, size_t& textBytes, bool& truncated)
{
    writer.BeginObject();
    WritePlainMember(writer, "name", name);
    Base::TextView phy;
    if (FindTextMember(info, "phy", phy)) {
        WritePlainMember(writer, "phy", phy);
    }
    Base::TextView ssid;
    if (FindTextMember(info, "ssid", ssid)) {
        (void)WriteRedactedMember(writer, arena, "ssid", ssid, textBytes);
    }
    Base::TextView bssid;
    if (FindTextMember(info, "bssid", bssid)) {
        WritePlainMember(writer, "bssid", bssid);
    }
    Base::TextView mode;
    if (FindTextMember(info, "mode", mode)) {
        (void)WriteRedactedMember(writer, arena, "mode", mode, textBytes);
    }
    WriteOptionalIntMember(writer, "channel", info, "channel");
    WriteOptionalIntMember(writer, "frequencyMhz", info, "frequency");
    WriteOptionalIntMember(writer, "txPowerDbm", info, "txpower");
    int64_t quality = 0;
    int64_t qualityMax = 0;
    if (FindIntMember(info, "quality", quality) && FindIntMember(info, "quality_max", qualityMax) && qualityMax > 0) {
        // 先除后乘避免 quality * 100 溢出
        const int64_t scaled = quality > INT64_MAX / 100 ? (quality / qualityMax) * 100 : quality * 100;
        writer.Key("qualityPercent");
        writer.Int64(scaled / qualityMax);
    }
    WriteOptionalIntMember(writer, "signalDbm", info, "signal");
    WriteOptionalIntMember(writer, "noiseDbm", info, "noise");
    WriteOptionalIntMember(writer, "bitRateKbps", info, "bitrate");

    Json::JsonValue modes;
    if (FindArrayMember(info, "hwmodes", modes) && modes.ItemCount() > 0) {
        Base::Array<Base::TextView> modeTexts(arena);
        const size_t modeCount = modes.ItemCount();
        for (size_t index = 0; index < modeCount; ++index) {
            Json::JsonValue item;
            Base::TextView modeText;
            if (!modes.ItemAt(index, item) || !item.GetText(modeText)) {
                continue;
            }
            const Base::TextView redacted = RedactOrFallback(arena, modeText);
            if (!modeTexts.Push(redacted).IsOk()) {
                break;
            }
        }
        if (modeTexts.Count() > 0 && textBytes < MAX_TEXT_BYTES) {
            writer.Key("hardwareModes");
            writer.BeginArray();
            for (size_t index = 0; index < modeTexts.Count(); ++index) {
                if (textBytes >= MAX_TEXT_BYTES) {
                    break;
                }
                writer.Text(modeTexts.At(index));
                AddTextBytes(textBytes, modeTexts.At(index).length);
            }
            writer.EndArray();
        }
    }

    Base::TextView channelWidth;
    if (FindTextMember(info, "htmode", channelWidth)) {
        (void)WriteRedactedMember(writer, arena, "channelWidth", channelWidth, textBytes);
    }
    Base::TextView country;
    if (FindTextMember(info, "country", country)) {
        (void)WriteRedactedMember(writer, arena, "country", country, textBytes);
    }
    Json::JsonValue encryption;
    if (info.FindMember("encryption", encryption) && encryption.Type() == Json::JsonType::OBJECT) {
        WriteOptionalBoolMember(writer, "encryptionEnabled", encryption, "enabled");
    }

    // 客户端列表
    writer.Key("clientCount");
    writer.Uint64(stations.Count());
    if (stations.Count() > MAX_CLIENT_COUNT) {
        truncated = true;
    }
    const size_t clientCount = stations.Count() < MAX_CLIENT_COUNT ? stations.Count() : MAX_CLIENT_COUNT;
    if (clientCount > 0) {
        writer.Key("clients");
        writer.BeginArray();
        for (size_t index = 0; index < clientCount; ++index) {
            if (textBytes >= MAX_TEXT_BYTES) {
                truncated = true;
                break;
            }
            WriteClient(writer, stations.At(index), textBytes);
        }
        writer.EndArray();
    }
    writer.EndObject();
}

// 写出一个无法读取信息的接口
void WriteFailedDevice(Json::JsonWriter& writer, Base::TextView name)
{
    writer.BeginObject();
    WritePlainMember(writer, "name", name);
    writer.Key("error");
    writer.Text(Base::TextView::FromCString(CANNOT_READ_MESSAGE));
    writer.EndObject();
}

// 一个接口的读取结果
struct ReadResult {
    // 接口名
    Base::TextView name;
    // info 的回复文本
    Base::TextView infoResponse;
    // assoclist 的回复文本
    Base::TextView assocResponse;
    // info 是否成功取得回复
    bool readable;
};

// 把 {"device":"<名字>"} 写成 JSON 文本并复制到 arena；失败返回 nullptr
const char* BuildDeviceArguments(Base::Arena& arena, Base::TextView name)
{
    Base::TextBuffer argumentsText(arena, 128);
    Json::JsonWriter argumentsWriter(argumentsText);
    argumentsWriter.BeginObject();
    argumentsWriter.Key("device");
    argumentsWriter.Text(name);
    argumentsWriter.EndObject();
    if (!argumentsWriter.Finish().IsOk()) {
        return nullptr;
    }
    return Tools::CopyCString(arena, argumentsText.View());
}

// 可用性检查：ubus 能连接，并且 iwinfo 的 devices 调用成功
bool IsAvailable()
{
    Platform::UbusClient client;
    if (!client.Connect().IsOk()) {
        return false;
    }
    Base::Arena arena(AVAILABILITY_CHUNK_BYTES, AVAILABILITY_MAX_BYTES);
    Base::TextBuffer reply(arena, REPLY_LIMIT);
    return client.Call(UBUS_IWINFO_OBJECT, UBUS_DEVICES_METHOD, nullptr, DEVICES_TIMEOUT_MS, reply).IsOk();
}

// 工具处理函数：检查参数，调用 iwinfo 并写出无线接口状态
Base::Status HandleWirelessStatus(ToolContext& context, const Json::JsonValue& arguments, Json::JsonWriter& result)
{
    Tools::ToolArguments parser(context.arena, arguments);
    const char* const allowedNames[ALLOWED_ARGUMENT_COUNT] = {DEVICE_ARGUMENT};
    Base::Status status = parser.AllowOnly(allowedNames, ALLOWED_ARGUMENT_COUNT);
    if (!status.IsOk()) {
        return status;
    }
    Base::TextView deviceFilter = EmptyView();
    status = parser.ReadText(DEVICE_ARGUMENT, MAX_DEVICE_NAME_BYTES, deviceFilter);
    if (!status.IsOk()) {
        return status;
    }
    if (deviceFilter.length > 0 && !IsValidDeviceName(deviceFilter)) {
        return Base::Status::Fail(Base::StatusCode::INVALID_ARGUMENT, INVALID_NAME_MESSAGE);
    }
    const bool hasFilter = deviceFilter.length > 0;

    const int devicesTimeoutMs = Tools::RemainingTimeoutMs(context.deadlineMs, DEVICES_TIMEOUT_MS);
    if (devicesTimeoutMs == 0) {
        return Base::Status::Fail(Base::StatusCode::TIMED_OUT, DEADLINE_REACHED_MESSAGE);
    }
    Platform::UbusClient client;
    if (!client.Connect().IsOk()) {
        return Base::Status::Fail(Base::StatusCode::UNAVAILABLE, NOT_AVAILABLE_MESSAGE);
    }

    // 接口列表
    Base::Arena devicesArena(REQUEST_CHUNK_BYTES, REQUEST_MAX_BYTES);
    Base::TextBuffer devicesReply(devicesArena, REPLY_LIMIT);
    if (!client.Call(UBUS_IWINFO_OBJECT, UBUS_DEVICES_METHOD, nullptr, devicesTimeoutMs, devicesReply).IsOk()) {
        return Base::Status::Fail(Base::StatusCode::UNAVAILABLE, NOT_AVAILABLE_MESSAGE);
    }
    Base::Array<Base::TextView> deviceNames(devicesArena);
    if (!Platform::ParseWirelessDevices(devicesArena, devicesReply.View(), deviceNames).IsOk()) {
        return Base::Status::Fail(Base::StatusCode::UNAVAILABLE, NOT_AVAILABLE_MESSAGE);
    }
    if (hasFilter) {
        bool found = false;
        for (size_t index = 0; index < deviceNames.Count(); ++index) {
            if (deviceNames.At(index).Equals(deviceFilter)) {
                found = true;
                break;
            }
        }
        if (!found) {
            return Base::Status::Fail(Base::StatusCode::NOT_FOUND, DEVICE_NOT_FOUND_MESSAGE);
        }
    }

    // 逐个接口调用 iwinfo 的 info 与 assoclist，回复留在 readArena 里
    Base::Arena readArena(REQUEST_CHUNK_BYTES, REQUEST_MAX_BYTES);
    Base::Array<ReadResult> readResults(readArena);
    const size_t deviceCount = deviceNames.Count() < MAX_DEVICE_COUNT ? deviceNames.Count() : MAX_DEVICE_COUNT;
    for (size_t index = 0; index < deviceCount; ++index) {
        ReadResult readResult;
        readResult.name = deviceNames.At(index);
        readResult.infoResponse = EmptyView();
        readResult.assocResponse = EmptyView();
        readResult.readable = false;
        const int infoTimeoutMs = Tools::RemainingTimeoutMs(context.deadlineMs, CALL_TIMEOUT_MS);
        const int assocTimeoutMs = Tools::RemainingTimeoutMs(context.deadlineMs, CALL_TIMEOUT_MS);
        if (infoTimeoutMs > 0 && assocTimeoutMs > 0) {
            const char* argumentsJson = BuildDeviceArguments(readArena, readResult.name);
            if (argumentsJson != nullptr) {
                Base::TextBuffer infoBuffer(readArena, REPLY_LIMIT);
                if (client.Call(UBUS_IWINFO_OBJECT, UBUS_INFO_METHOD, argumentsJson, infoTimeoutMs, infoBuffer)
                        .IsOk()) {
                    readResult.infoResponse = infoBuffer.View();
                    Base::TextBuffer assocBuffer(readArena, REPLY_LIMIT);
                    if (client.Call(UBUS_IWINFO_OBJECT, UBUS_ASSOCLIST_METHOD, argumentsJson, assocTimeoutMs,
                            assocBuffer)
                            .IsOk()) {
                        readResult.assocResponse = assocBuffer.View();
                    }
                    readResult.readable = true;
                }
            }
        }
        if (!readResults.Push(readResult).IsOk()) {
            return Base::Status::Fail(Base::StatusCode::UNAVAILABLE, OUT_OF_MEMORY_MESSAGE);
        }
    }

    // 开始写结果，之后不再返回错误
    bool truncated = deviceNames.Count() > MAX_DEVICE_COUNT;
    Base::Arena outputArena(REQUEST_CHUNK_BYTES, REQUEST_MAX_BYTES);
    result.BeginObject();
    result.Key("total");
    result.Uint64(deviceNames.Count());
    result.Key("devices");
    result.BeginArray();
    size_t textBytes = 0;
    for (size_t index = 0; index < readResults.Count(); ++index) {
        const ReadResult& readResult = readResults.At(index);
        if (textBytes >= MAX_TEXT_BYTES) {
            truncated = true;
            break;
        }
        if (!readResult.readable) {
            WriteFailedDevice(result, readResult.name);
            continue;
        }
        Base::Arena parseArena(REQUEST_CHUNK_BYTES, REQUEST_MAX_BYTES);
        Json::JsonDocument infoDocument;
        Json::JsonValue infoRoot;
        bool infoValid = false;
        if (infoDocument.Parse(readResult.infoResponse).IsOk()) {
            infoRoot = infoDocument.Root();
            infoValid = infoRoot.Type() == Json::JsonType::OBJECT;
        }
        if (!infoValid) {
            WriteFailedDevice(result, readResult.name);
            continue;
        }
        Base::Array<Platform::WirelessStation> stations(parseArena);
        const Base::Status stationStatus =
            Platform::ParseWirelessStations(parseArena, readResult.assocResponse, stations);
        if (!stationStatus.IsOk()) {
            // assoclist 回复异常时当作没有客户端
            stations = Base::Array<Platform::WirelessStation>(parseArena);
        }
        WriteDevice(result, outputArena, readResult.name, infoRoot, stations, textBytes, truncated);
    }
    result.EndArray();
    result.Key("truncated");
    result.Bool(truncated);
    Tools::WriteDataNotice(result);
    result.EndObject();
    return result.Finish();
}

}

extern const ToolSpec SPEC;
const ToolSpec SPEC = {
    "wireless_status",
    "Wireless status",
    "Read wireless interfaces with channel, signal, bit rate, encryption and connected clients.",
    "{\"type\":\"object\",\"additionalProperties\":false,\"properties\":{\"device\":{\"type\":\"string\",\"description\":\"Wireless device name to read, such as wlan0.\",\"maxLength\":32}}}",
    RiskLevel::READ_ONLY,
    &IsAvailable,
    &HandleWirelessStatus,
};

}
