// resource_snapshot 工具：在 sampleMs 毫秒内测量 CPU 使用率，并读取负载、内存、存储空间与温度。
// SPDX-License-Identifier: GPL-3.0-only

#include "Tools/Tool.h"
#include "Tools/ToolSupport.h"

#include "Base/Arena.h"
#include "Base/Status.h"
#include "Base/TextBuffer.h"
#include "Base/TextView.h"
#include "Json/JsonValue.h"
#include "Json/JsonWriter.h"
#include "System/Clock.h"
#include "System/FileReader.h"
#include "System/ProcFs.h"

#include <dirent.h>
#include <errno.h>
#include <stddef.h>
#include <stdint.h>
#include <stdio.h>
#include <string.h>
#include <sys/stat.h>
#include <sys/statvfs.h>
#include <time.h>

namespace Tools::ResourceSnapshot {

namespace {
// 允许的参数名
const char* const SAMPLE_MS_ARGUMENT = "sampleMs";
const char* const ARGUMENT_NAMES[] = {SAMPLE_MS_ARGUMENT};
const size_t ARGUMENT_NAME_COUNT = sizeof(ARGUMENT_NAMES) / sizeof(ARGUMENT_NAMES[0]);

// 参数范围与默认值
const int64_t MIN_SAMPLE_MS = 100;
const int64_t MAX_SAMPLE_MS = 5000;
const int64_t DEFAULT_SAMPLE_MS = 500;

// 采样等待时留给剩余期限的余量
const int64_t DEADLINE_MARGIN_MS = 500;

// 输出字段名
const char* const KEY_SAMPLE_MS = "sampleMs";
const char* const KEY_CPU = "cpu";
const char* const KEY_CORES = "cores";
const char* const KEY_USAGE_PERCENT = "usagePercent";
const char* const KEY_LOAD = "load";
const char* const KEY_ONE = "one";
const char* const KEY_FIVE = "five";
const char* const KEY_FIFTEEN = "fifteen";
const char* const KEY_UPTIME_SECONDS = "uptimeSeconds";
const char* const KEY_MEMORY = "memory";
const char* const KEY_TOTAL_BYTES = "totalBytes";
const char* const KEY_AVAILABLE_BYTES = "availableBytes";
const char* const KEY_FREE_BYTES = "freeBytes";
const char* const KEY_CACHED_BYTES = "cachedBytes";
const char* const KEY_BUFFER_BYTES = "bufferBytes";
const char* const KEY_SWAP_TOTAL_BYTES = "swapTotalBytes";
const char* const KEY_SWAP_FREE_BYTES = "swapFreeBytes";
const char* const KEY_STORAGE = "storage";
const char* const KEY_PATH = "path";
const char* const KEY_USED_PERCENT = "usedPercent";
const char* const KEY_TEMPERATURES = "temperatures";
const char* const KEY_NAME = "name";
const char* const KEY_MILLI_CELSIUS = "milliCelsius";
const char* const KEY_TEMPERATURE_STATUS = "temperatureStatus";
const char* const KEY_TRUNCATED = "truncated";

// 温度状态的文本
const char* const TEMPERATURE_STATUS_OK = "ok";
const char* const TEMPERATURE_STATUS_NONE = "no temperature sensor is exposed by the kernel";

// 失败说明
const char* const DEADLINE_REACHED_MESSAGE = "deadline reached";

// 存储路径
const char* const STORAGE_PATHS[] = {"/", "/overlay", "/tmp"};
const size_t STORAGE_PATH_COUNT = sizeof(STORAGE_PATHS) / sizeof(STORAGE_PATHS[0]);

// 温度目录与文件
const char* const THERMAL_DIRECTORY = "/sys/class/thermal";
const char* const THERMAL_ZONE_PREFIX = "thermal_zone";
const char* const THERMAL_TYPE_FILE = "type";
const char* const THERMAL_TEMP_FILE = "temp";
const char* const HWMON_DIRECTORY = "/sys/class/hwmon";
const char* const HWMON_PREFIX = "hwmon";
const char* const HWMON_NAME_FILE = "name";

// 温度范围、数量上限与 sys 文件读取上限
const int64_t MIN_MILLI_CELSIUS = -100000;
const int64_t MAX_MILLI_CELSIUS = 250000;
const size_t MAX_TEMPERATURE_COUNT = 64;
const size_t SYS_READ_LIMIT = 256;

// sys 文件读取用内存池的块大小与总量上限
const size_t SYS_ARENA_CHUNK_BYTES = 1024;
const size_t SYS_ARENA_MAX_BYTES = 8192;

// 路径缓冲的字节数
const size_t PATH_BUFFER_BYTES = 512;

// 文件名是否能加上前缀并解析成非负数字
bool HasNumberSuffix(const char* name, const char* prefixName)
{
    const size_t prefixLength = strlen(prefixName);
    if (strncmp(name, prefixName, prefixLength) != 0) {
        return false;
    }
    const size_t length = strlen(name);
    if (length <= prefixLength) {
        return false;
    }
    uint64_t number = 0;
    Base::TextView digits;
    digits.data = name + prefixLength;
    digits.length = length - prefixLength;
    return digits.ParseUint64(number);
}

// 把百分之一格式化成两位小数的文本；负号保留在开头
bool FormatHundredths(int64_t hundredths, char* output, size_t outputBytes)
{
    const bool negative = hundredths < 0;
    const uint64_t magnitude = negative ? static_cast<uint64_t>(-(hundredths + 1)) + 1
                                        : static_cast<uint64_t>(hundredths);
    const int written = snprintf(output, outputBytes, "%s%llu.%02llu",
        negative ? "-" : "", static_cast<unsigned long long>(magnitude / 100),
        static_cast<unsigned long long>(magnitude % 100));
    return written >= 0 && static_cast<size_t>(written) < outputBytes;
}

// 按剩余时间等待 sampleMs 毫秒；小于 1 毫秒时不等待；actualSampleMs 为实际等待的毫秒数
void SampleDelay(int64_t sampleMs, int64_t deadlineMs, int64_t& actualSampleMs)
{
    const int64_t remainingMs = deadlineMs - System::MonotonicMs();
    int64_t waitMs = sampleMs;
    if (remainingMs - DEADLINE_MARGIN_MS < waitMs) {
        waitMs = remainingMs - DEADLINE_MARGIN_MS;
    }
    if (waitMs < 1) {
        waitMs = 0;
    }
    actualSampleMs = waitMs;
    if (waitMs == 0) {
        return;
    }
    // 剩余等待时间，单位纳秒；EINTR 时按 pauseRemaining 继续等
    int64_t remainingNs = waitMs * 1000000;
    while (remainingNs > 0) {
        struct timespec pauseRequest;
        pauseRequest.tv_sec = static_cast<time_t>(remainingNs / 1000000000);
        pauseRequest.tv_nsec = static_cast<long>(remainingNs % 1000000000);
        struct timespec pauseRemaining;
        if (nanosleep(&pauseRequest, &pauseRemaining) == 0) {
            return;
        }
        if (errno != EINTR) {
            return;
        }
        remainingNs = static_cast<int64_t>(pauseRemaining.tv_sec) * 1000000000
            + static_cast<int64_t>(pauseRemaining.tv_nsec);
    }
}

// 读取一个 sys 文件并把内容去掉末尾换行后复制到 arena；读取或复制失败返回 false
bool ReadSysText(Base::Arena& arena, const char* path, Base::TextView& result)
{
    Base::Arena fileArena(SYS_ARENA_CHUNK_BYTES, SYS_ARENA_MAX_BYTES);
    Base::TextBuffer content(fileArena, SYS_READ_LIMIT);
    const Base::Status readStatus = System::ReadFile(path, content);
    if (!readStatus.IsOk()) {
        return false;
    }
    Base::TextView text = content.View();
    while (text.length > 0 && (text.data[text.length - 1] == '\n' || text.data[text.length - 1] == '\r')) {
        --text.length;
    }
    result = Tools::CopyText(arena, text);
    return result.data != nullptr;
}

// 读取 sys 文件里的整数
bool ReadSysInt64(const char* path, int64_t& value)
{
    Base::Arena fileArena(SYS_ARENA_CHUNK_BYTES, SYS_ARENA_MAX_BYTES);
    Base::TextBuffer content(fileArena, SYS_READ_LIMIT);
    const Base::Status readStatus = System::ReadFile(path, content);
    if (!readStatus.IsOk()) {
        return false;
    }
    return content.View().Trim().ParseInt64(value);
}

// 温度收集状态：名字与数值数组，以及是否因超过上限而截断
struct TemperatureState {
    Base::Arena* arena;
    Base::Array<Base::TextView>* names;
    Base::Array<int64_t>* values;
    bool truncated;
};

// 记录一个温度值；超出范围忽略，超过上限时标记截断
void AddTemperature(TemperatureState& state, Base::TextView name, int64_t milliCelsius)
{
    if (milliCelsius < MIN_MILLI_CELSIUS || milliCelsius > MAX_MILLI_CELSIUS) {
        return;
    }
    if (state.names->Count() >= MAX_TEMPERATURE_COUNT) {
        state.truncated = true;
        return;
    }
    const Base::Status nameStatus = state.names->Push(name);
    if (!nameStatus.IsOk()) {
        state.truncated = true;
        return;
    }
    const Base::Status valueStatus = state.values->Push(milliCelsius);
    if (!valueStatus.IsOk()) {
        state.truncated = true;
    }
}

// 遍历一个温度目录：prefixName 是条目名前缀，nameFile 是名字文件；
// numbered 为 true 时按 temp1_input 到 temp16_input 逐个尝试，否则读 tempFile
void CollectTemperatures(TemperatureState& state, const char* directoryPath, const char* prefixName,
    const char* nameFile, const char* tempFile, bool numbered)
{
    DIR* directory = opendir(directoryPath);
    if (directory == nullptr) {
        return;
    }
    for (;;) {
        struct dirent* entry = readdir(directory);
        if (entry == nullptr) {
            break;
        }
        if (!HasNumberSuffix(entry->d_name, prefixName)) {
            continue;
        }
        char namePath[PATH_BUFFER_BYTES];
        int written = snprintf(namePath, sizeof(namePath), "%s/%s/%s", directoryPath, entry->d_name, nameFile);
        if (written < 0 || static_cast<size_t>(written) >= sizeof(namePath)) {
            continue;
        }
        Base::TextView sensorName;
        if (!ReadSysText(*state.arena, namePath, sensorName)) {
            continue;
        }
        if (numbered) {
            for (size_t index = 1; index <= 16; ++index) {
                char tempPath[PATH_BUFFER_BYTES];
                written = snprintf(tempPath, sizeof(tempPath), "%s/%s/temp%zu_input", directoryPath,
                    entry->d_name, index);
                if (written < 0 || static_cast<size_t>(written) >= sizeof(tempPath)) {
                    continue;
                }
                int64_t milliCelsius = 0;
                if (ReadSysInt64(tempPath, milliCelsius)) {
                    AddTemperature(state, sensorName, milliCelsius);
                }
            }
        } else {
            char tempPath[PATH_BUFFER_BYTES];
            written = snprintf(tempPath, sizeof(tempPath), "%s/%s/%s", directoryPath, entry->d_name, tempFile);
            if (written < 0 || static_cast<size_t>(written) >= sizeof(tempPath)) {
                continue;
            }
            int64_t milliCelsius = 0;
            if (ReadSysInt64(tempPath, milliCelsius)) {
                AddTemperature(state, sensorName, milliCelsius);
            }
        }
    }
    closedir(directory);
}

// 工具处理函数：检查参数，采样 CPU 时间与其他系统数据，最后写结果
Base::Status HandleResourceSnapshot(ToolContext& context, const Json::JsonValue& arguments, Json::JsonWriter& result)
{
    Tools::ToolArguments argumentReader(context.arena, arguments);
    const Base::Status allowStatus = argumentReader.AllowOnly(ARGUMENT_NAMES, ARGUMENT_NAME_COUNT);
    if (!allowStatus.IsOk()) {
        return allowStatus;
    }
    int64_t sampleMs = DEFAULT_SAMPLE_MS;
    const Base::Status sampleStatus = argumentReader.ReadInt64(SAMPLE_MS_ARGUMENT, MIN_SAMPLE_MS, MAX_SAMPLE_MS, sampleMs);
    if (!sampleStatus.IsOk()) {
        return sampleStatus;
    }
    if (Tools::RemainingTimeoutMs(context.deadlineMs, 1000) == 0) {
        return Base::Status::Fail(Base::StatusCode::TIMED_OUT, DEADLINE_REACHED_MESSAGE);
    }

    // 两次读取 CPU 时间，中间按 min(sampleMs, 剩余期限 - 500) 等待
    System::CpuTimes cpuBefore;
    System::CpuTimes cpuAfter;
    const bool hasCpuBefore = System::ReadCpuTimes(System::PROC_ROOT, cpuBefore).IsOk();
    int64_t actualSampleMs = 0;
    SampleDelay(sampleMs, context.deadlineMs, actualSampleMs);
    const bool hasCpuAfter = System::ReadCpuTimes(System::PROC_ROOT, cpuAfter).IsOk();

    System::LoadInfo load;
    const bool hasLoad = System::ReadLoad(System::PROC_ROOT, load).IsOk();
    System::MemoryInfo memory;
    const bool hasMemory = System::ReadMemoryInfo(System::PROC_ROOT, memory).IsOk();
    int64_t uptimeMs = 0;
    const bool hasUptime = System::ReadUptimeMs(System::PROC_ROOT, uptimeMs).IsOk();

    // 本地内存池：温度名字与结果文本都放在这里，不占用 context.arena
    Base::Arena localArena(65536, 8388608);

    Base::Array<Base::TextView> temperatureNames(localArena);
    Base::Array<int64_t> temperatureValues(localArena);
    TemperatureState temperatureState;
    temperatureState.arena = &localArena;
    temperatureState.names = &temperatureNames;
    temperatureState.values = &temperatureValues;
    temperatureState.truncated = false;
    CollectTemperatures(temperatureState, THERMAL_DIRECTORY, THERMAL_ZONE_PREFIX, THERMAL_TYPE_FILE,
        THERMAL_TEMP_FILE, false);
    CollectTemperatures(temperatureState, HWMON_DIRECTORY, HWMON_PREFIX, HWMON_NAME_FILE, nullptr, true);

    result.BeginObject();
    result.Key(KEY_SAMPLE_MS);
    result.Int64(actualSampleMs);

    uint64_t usagePercent = 0;
    int coreCount = 0;
    if (hasCpuBefore && hasCpuAfter) {
        const uint64_t totalDelta = cpuAfter.totalTicks >= cpuBefore.totalTicks
            ? cpuAfter.totalTicks - cpuBefore.totalTicks : 0;
        const uint64_t idleDelta = cpuAfter.idleTicks >= cpuBefore.idleTicks
            ? cpuAfter.idleTicks - cpuBefore.idleTicks : 0;
        if (totalDelta > 0 && idleDelta <= totalDelta) {
            usagePercent = (totalDelta - idleDelta) * 100 / totalDelta;
        }
        coreCount = cpuAfter.coreCount;
        result.Key(KEY_CPU);
        result.BeginObject();
        result.Key(KEY_CORES);
        result.Int64(coreCount);
        result.Key(KEY_USAGE_PERCENT);
        result.Uint64(usagePercent);
        result.EndObject();
    }

    if (hasLoad) {
        char oneText[64];
        char fiveText[64];
        char fifteenText[64];
        const bool oneOk = FormatHundredths(load.oneMinute, oneText, sizeof(oneText));
        const bool fiveOk = FormatHundredths(load.fiveMinutes, fiveText, sizeof(fiveText));
        const bool fifteenOk = FormatHundredths(load.fifteenMinutes, fifteenText, sizeof(fifteenText));
        result.Key(KEY_LOAD);
        result.BeginObject();
        result.Key(KEY_ONE);
        result.Text(Base::TextView::FromCString(oneOk ? oneText : ""));
        result.Key(KEY_FIVE);
        result.Text(Base::TextView::FromCString(fiveOk ? fiveText : ""));
        result.Key(KEY_FIFTEEN);
        result.Text(Base::TextView::FromCString(fifteenOk ? fifteenText : ""));
        result.EndObject();
    }

    if (hasUptime) {
        result.Key(KEY_UPTIME_SECONDS);
        result.Int64(uptimeMs / 1000);
    }

    if (hasMemory) {
        result.Key(KEY_MEMORY);
        result.BeginObject();
        result.Key(KEY_TOTAL_BYTES);
        result.Uint64(memory.totalBytes);
        result.Key(KEY_AVAILABLE_BYTES);
        result.Uint64(memory.availableBytes);
        result.Key(KEY_FREE_BYTES);
        result.Uint64(memory.freeBytes);
        result.Key(KEY_CACHED_BYTES);
        result.Uint64(memory.cachedBytes);
        result.Key(KEY_BUFFER_BYTES);
        result.Uint64(memory.bufferBytes);
        result.Key(KEY_SWAP_TOTAL_BYTES);
        result.Uint64(memory.swapTotalBytes);
        result.Key(KEY_SWAP_FREE_BYTES);
        result.Uint64(memory.swapFreeBytes);
        result.EndObject();
    }

    result.Key(KEY_STORAGE);
    result.BeginArray();
    for (size_t index = 0; index < STORAGE_PATH_COUNT; ++index) {
        const char* storagePath = STORAGE_PATHS[index];
        struct statvfs fileSystemStatus;
        if (statvfs(storagePath, &fileSystemStatus) != 0) {
            continue;
        }
        const uint64_t fragmentSize = static_cast<uint64_t>(fileSystemStatus.f_frsize);
        const uint64_t totalBytes = static_cast<uint64_t>(fileSystemStatus.f_blocks) * fragmentSize;
        const uint64_t freeBytes = static_cast<uint64_t>(fileSystemStatus.f_bfree) * fragmentSize;
        uint64_t usedPercent = 0;
        if (totalBytes > 0 && freeBytes <= totalBytes) {
            usedPercent = (totalBytes - freeBytes) * 100 / totalBytes;
        }
        result.BeginObject();
        result.Key(KEY_PATH);
        result.Text(Base::TextView::FromCString(storagePath));
        result.Key(KEY_TOTAL_BYTES);
        result.Uint64(totalBytes);
        result.Key(KEY_AVAILABLE_BYTES);
        result.Uint64(freeBytes);
        result.Key(KEY_USED_PERCENT);
        result.Uint64(usedPercent);
        result.EndObject();
    }
    result.EndArray();

    result.Key(KEY_TEMPERATURES);
    result.BeginArray();
    for (size_t index = 0; index < temperatureNames.Count(); ++index) {
        result.BeginObject();
        result.Key(KEY_NAME);
        result.Text(temperatureNames.At(index));
        result.Key(KEY_MILLI_CELSIUS);
        result.Int64(temperatureValues.At(index));
        result.EndObject();
    }
    result.EndArray();

    result.Key(KEY_TEMPERATURE_STATUS);
    const char* temperatureStatus = temperatureNames.Count() > 0 ? TEMPERATURE_STATUS_OK : TEMPERATURE_STATUS_NONE;
    result.Text(Base::TextView::FromCString(temperatureStatus));
    result.Key(KEY_TRUNCATED);
    result.Bool(temperatureState.truncated);
    Tools::WriteDataNotice(result);
    result.EndObject();
    return Base::Status::Ok();
}
}

extern const ToolSpec SPEC;
const ToolSpec SPEC = {
    "resource_snapshot",
    "Resource snapshot",
    "Read CPU usage, load, memory, storage space and temperatures. CPU usage is measured during sampleMs.",
    "{\"type\":\"object\",\"additionalProperties\":false,\"properties\":{\"sampleMs\":{\"type\":\"integer\",\"minimum\":100,\"maximum\":5000,\"default\":500,\"description\":\"How long CPU usage is sampled, in milliseconds\"}}}",
    RiskLevel::READ_ONLY,
    nullptr,
    &HandleResourceSnapshot,
};

}
