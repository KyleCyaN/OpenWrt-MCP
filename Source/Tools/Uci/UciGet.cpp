// uci_get 工具：把 UCI 配置读成 JSON，包含未提交的改动；不带 config 时列出配置名。
// SPDX-License-Identifier: GPL-3.0-only
// 密码、密钥与代理订阅地址在输出前遮蔽。

#include "Tools/Tool.h"

#include "Base/Arena.h"
#include "Base/Array.h"
#include "Base/Status.h"
#include "Base/TextView.h"
#include "Json/JsonValue.h"
#include "Json/JsonWriter.h"
#include "Platform/UciStore.h"
#include "Policy/PathGuard.h"
#include "Policy/Redactor.h"
#include "Tools/ToolSupport.h"

#include <stddef.h>
#include <stdint.h>
#include <string.h>
#include <sys/stat.h>

namespace Tools::UciGet {

namespace {
// 读取配置内容的内存池：块大小与总量上限
const size_t DATA_ARENA_CHUNK_BYTES = 65536;
const size_t DATA_ARENA_MAX_BYTES = 16777216;

// 参数长度上限
const size_t MAX_CONFIG_ARGUMENT_BYTES = 64;
const size_t MAX_SECTION_ARGUMENT_BYTES = 128;
const size_t MAX_OPTION_ARGUMENT_BYTES = 128;

// 输出上限：设备文本的总字节数，以及各类数量上限
const size_t MAX_DEVICE_TEXT_BYTES = 200000;
const size_t MAX_CONFIG_OUTPUT_COUNT = 1000;
const size_t MAX_SECTION_OUTPUT_COUNT = 1000;
const size_t MAX_PENDING_COUNT = 200;

// 单个脱敏值的字节上限，超出时截短并加省略号
const size_t MAX_VALUE_BYTES = 4096;

// 估算字节数时的固定开销：每节 64 字节，每个选项、每个值、每条改动的每个字段各 8 字节
const uint64_t SECTION_OVERHEAD_BYTES = 64;
const uint64_t FIELD_OVERHEAD_BYTES = 8;
const size_t PENDING_FIELD_COUNT = 4;

// 路径缓冲的字节数
const size_t PATH_BUFFER_BYTES = 4096;

// 参数名
const char* const CONFIG_ARGUMENT = "config";
const char* const SECTION_ARGUMENT = "section";
const char* const OPTION_ARGUMENT = "option";

// 错误说明
const char* const INVALID_CONFIG_MESSAGE = "config: invalid name";
const char* const PROTECTED_CONFIG_MESSAGE = "this configuration is protected";
const char* const SECTION_REQUIRED_MESSAGE = "section: config is required";
const char* const OPTION_REQUIRED_MESSAGE = "option: section is required";
const char* const SECTION_SYNTAX_MESSAGE = "section: invalid syntax";
const char* const SECTION_NOT_FOUND_MESSAGE = "section not found";
const char* const OPTION_NOT_FOUND_MESSAGE = "option not found";
const char* const DEADLINE_REACHED_MESSAGE = "deadline reached";

// 掩码文本与截短用的省略号
const char* const MASK_TEXT = "***";
const char* const ELLIPSIS_TEXT = "...";

// 空文本
const char EMPTY_TEXT[] = "";

// 本程序自己的配置名与配置路径前缀
const char* const PROTECTED_CONFIG_NAME = "openwrt-mcp";
const char CONFIG_PATH_PREFIX[] = "/etc/config/";

// rename 操作名：值是新名字，不需要遮蔽
const char* const RENAME_OPERATION = "rename";

// 代理类配置名包含的关键字
const char* const PROXY_CONFIG_PARTS[] = {
    "passwall", "openclash", "shadowsocksr", "vssr", "v2ray", "xray", "homeproxy", "nikki", "mihomo", "clash", "sing",
    "bypass", "trojan", "hysteria", "neko",
};
const size_t PROXY_CONFIG_PART_COUNT = sizeof(PROXY_CONFIG_PARTS) / sizeof(PROXY_CONFIG_PARTS[0]);

// 代理类配置里选项名包含这些片段时遮蔽
const char* const PROXY_OPTION_PARTS[] = { "url", "link", "subscribe", "subscription" };
const size_t PROXY_OPTION_PART_COUNT = sizeof(PROXY_OPTION_PARTS) / sizeof(PROXY_OPTION_PARTS[0]);

// 代理类配置里选项名等于这些名字时遮蔽
const char* const PROXY_OPTION_EQUALS[] = {
    "address", "server", "server_host", "host", "username", "user", "ip", "sni", "tls_host", "ws_host", "ws_path",
    "password",
};
const size_t PROXY_OPTION_EQUAL_COUNT = sizeof(PROXY_OPTION_EQUALS) / sizeof(PROXY_OPTION_EQUALS[0]);

// 空文本视图
Base::TextView EmptyView()
{
    return Base::TextView::FromCString(EMPTY_TEXT);
}

// 是否 ASCII 字母或数字
bool IsAsciiAlphanumeric(char value)
{
    if (value >= 'a' && value <= 'z') {
        return true;
    }
    if (value >= 'A' && value <= 'Z') {
        return true;
    }
    return value >= '0' && value <= '9';
}

// 转成小写；不是字母时保持不变
char LowerAscii(char value)
{
    if (value >= 'A' && value <= 'Z') {
        return static_cast<char>(value - 'A' + 'a');
    }
    return value;
}

// 忽略大小写判断文本是否包含文本常量
bool ContainsIgnoreCaseLiteral(Base::TextView text, const char* literal)
{
    const size_t literalLength = strlen(literal);
    if (literalLength == 0) {
        return true;
    }
    if (text.data == nullptr || text.length < literalLength) {
        return false;
    }
    for (size_t start = 0; start + literalLength <= text.length; ++start) {
        bool matched = true;
        for (size_t offset = 0; offset < literalLength; ++offset) {
            if (LowerAscii(text.data[start + offset]) != LowerAscii(literal[offset])) {
                matched = false;
                break;
            }
        }
        if (matched) {
            return true;
        }
    }
    return false;
}

// 忽略大小写判断文本是否等于文本常量
bool EqualsIgnoreCaseLiteral(Base::TextView text, const char* literal)
{
    const size_t literalLength = strlen(literal);
    if (text.data == nullptr || text.length != literalLength) {
        return false;
    }
    for (size_t index = 0; index < literalLength; ++index) {
        if (LowerAscii(text.data[index]) != LowerAscii(literal[index])) {
            return false;
        }
    }
    return true;
}

// 配置名是否属于代理类配置
bool IsProxyConfig(Base::TextView config)
{
    for (size_t index = 0; index < PROXY_CONFIG_PART_COUNT; ++index) {
        if (ContainsIgnoreCaseLiteral(config, PROXY_CONFIG_PARTS[index])) {
            return true;
        }
    }
    return false;
}

// 代理类配置里这个选项名的值是否要整段遮蔽
bool IsProxySecretOption(Base::TextView option)
{
    for (size_t index = 0; index < PROXY_OPTION_PART_COUNT; ++index) {
        if (ContainsIgnoreCaseLiteral(option, PROXY_OPTION_PARTS[index])) {
            return true;
        }
    }
    for (size_t index = 0; index < PROXY_OPTION_EQUAL_COUNT; ++index) {
        if (EqualsIgnoreCaseLiteral(option, PROXY_OPTION_EQUALS[index])) {
            return true;
        }
    }
    return false;
}

// 把值截短到不超过 limit 字节，末尾加省略号，不在 UTF-8 字符中间截断；内存不足时 success 为 false
Base::TextView TruncateValue(Base::Arena& arena, Base::TextView value, size_t limit, bool& success)
{
    success = true;
    if (value.length <= limit) {
        return value;
    }
    const size_t ellipsisLength = strlen(ELLIPSIS_TEXT);
    if (limit < ellipsisLength + 2) {
        // 放不下至少一个字节的内容加省略号时返回空文本
        return EmptyView();
    }
    size_t cutLength = limit - ellipsisLength;
    // 退到不是 UTF-8 续字节的位置
    while (cutLength > 0 && (static_cast<unsigned char>(value.data[cutLength]) & 0xC0) == 0x80) {
        --cutLength;
    }
    char* buffer = static_cast<char*>(arena.Allocate(cutLength + ellipsisLength, 1));
    if (buffer == nullptr) {
        success = false;
        return EmptyView();
    }
    if (cutLength > 0) {
        memcpy(buffer, value.data, cutLength);
    }
    memcpy(buffer + cutLength, ELLIPSIS_TEXT, ellipsisLength);
    Base::TextView result;
    result.data = buffer;
    result.length = cutLength + ellipsisLength;
    return result;
}

// 写一个配置值之前先遮蔽：先按选项名遮蔽，再按代理类配置的规则整段遮蔽，最后限制长度；
// 失败时一律返回掩码，原文不会写进结果
Base::TextView MaskUciValue(Base::Arena& arena, Base::TextView config, Base::TextView option, Base::TextView value,
    size_t limit)
{
    if (value.length == 0) {
        return EmptyView();
    }
    Base::TextView redacted = EmptyView();
    if (!Policy::RedactNamedValue(arena, option, value, redacted).IsOk()) {
        return Base::TextView::FromCString(MASK_TEXT);
    }
    if (IsProxyConfig(config) && IsProxySecretOption(option)) {
        return Base::TextView::FromCString(MASK_TEXT);
    }
    bool truncateSuccess = true;
    const Base::TextView result = TruncateValue(arena, redacted, limit, truncateSuccess);
    if (!truncateSuccess) {
        return Base::TextView::FromCString(MASK_TEXT);
    }
    return result;
}

// 配置名是否指向受保护的配置：本程序自己的配置或 PathGuard 判定为受保护的路径
bool IsProtectedConfig(Base::TextView config)
{
    if (config.Equals(Base::TextView::FromCString(PROTECTED_CONFIG_NAME))) {
        return true;
    }
    const size_t prefixLength = sizeof(CONFIG_PATH_PREFIX) - 1;
    if (config.length > PATH_BUFFER_BYTES - prefixLength - 1) {
        // 路径放不进缓冲时按受保护处理
        return true;
    }
    char path[PATH_BUFFER_BYTES];
    memcpy(path, CONFIG_PATH_PREFIX, prefixLength);
    memcpy(path + prefixLength, config.data, config.length);
    path[prefixLength + config.length] = '\0';
    return Policy::IsProtectedPath(Base::TextView::FromCString(path));
}

// 可用性检查：/etc/config 存在且是目录
bool IsUciAvailable()
{
    struct stat directoryStatus;
    if (stat("/etc/config", &directoryStatus) != 0) {
        return false;
    }
    return S_ISDIR(directoryStatus.st_mode);
}

// @type[index] 的解析结果
struct SectionQuery {
    // 节类型
    Base::TextView type;
    // 序号，负数从末尾数
    int64_t index;
};

// 解析 @type[index]；格式不对返回 false
bool ParseSectionQuery(Base::TextView section, SectionQuery& query)
{
    if (section.length < 4 || section.data[0] != '@') {
        return false;
    }
    // 最后一个字节是 ']'，在此之前要有 '['，且 '[' 不在开头
    size_t openBracket = 0;
    bool hasOpen = false;
    for (size_t index = 2; index + 1 < section.length; ++index) {
        if (section.data[index] == '[') {
            openBracket = index;
            hasOpen = true;
            break;
        }
    }
    if (!hasOpen || section.data[section.length - 1] != ']') {
        return false;
    }
    const Base::TextView type = section.Slice(1, openBracket - 1);
    if (type.length == 0) {
        return false;
    }
    for (size_t index = 0; index < type.length; ++index) {
        if (!IsAsciiAlphanumeric(type.data[index]) && type.data[index] != '_') {
            return false;
        }
    }
    const Base::TextView indexText = section.Slice(openBracket + 1, section.length - openBracket - 2);
    int64_t parsedIndex = 0;
    if (indexText.length == 0 || indexText.ParseInt64(parsedIndex) == false) {
        return false;
    }
    query.type = type;
    query.index = parsedIndex;
    return true;
}

// 统计某个类型的节个数
size_t CountSectionsOfType(const Platform::UciPackage& package, Base::TextView type)
{
    size_t count = 0;
    for (size_t index = 0; index < package.sectionCount; ++index) {
        if (package.sections[index].type.Equals(type)) {
            ++count;
        }
    }
    return count;
}

// 按 @type[index] 找到节的真实名字；找不到返回 false
bool FindIndexedSectionName(const Platform::UciPackage& package, const SectionQuery& query, Base::TextView& sectionName)
{
    const size_t typeCount = CountSectionsOfType(package, query.type);
    int64_t wanted = query.index;
    if (wanted < 0) {
        wanted += static_cast<int64_t>(typeCount);
    }
    if (wanted < 0 || static_cast<uint64_t>(wanted) >= static_cast<uint64_t>(typeCount)) {
        return false;
    }
    size_t seen = 0;
    for (size_t index = 0; index < package.sectionCount; ++index) {
        const Platform::UciSection& current = package.sections[index];
        if (!current.type.Equals(query.type)) {
            continue;
        }
        if (seen == static_cast<size_t>(wanted)) {
            sectionName = current.name;
            return true;
        }
        ++seen;
    }
    return false;
}

// 请求的节与选项：筛选条件
struct SectionFilter {
    // 是否按节筛选
    bool enabled;
    // 节名；@type[index] 用找到的节的真实名字
    Base::TextView name;
    // 选项名，空表示不按选项筛选
    Base::TextView option;
};

// 改动是否符合请求的节与选项
bool ChangeMatches(const Platform::UciChange& change, const SectionFilter& filter)
{
    if (!filter.enabled) {
        return true;
    }
    if (!change.section.Equals(filter.name)) {
        return false;
    }
    if (filter.option.length == 0) {
        return true;
    }
    return change.option.Equals(filter.option);
}

// 设备文本的字节额度：sections 与 pendingChanges 共用同一个实例
struct TextBudget {
    // 已经占用的字节数
    size_t usedBytes;
    // 是否已经达到上限
    bool exceeded;
};

// 把若干长度相加，溢出时返回 uint64 的最大值，保证不会回绕
uint64_t AddLengths(uint64_t total, uint64_t length)
{
    if (length > UINT64_MAX - total) {
        return UINT64_MAX;
    }
    return total + length;
}

// 单个值实际会写出的最大字节数：遮蔽后超过上限时截短到上限
uint64_t ValueTextBytes(Base::TextView value)
{
    return value.length > MAX_VALUE_BYTES ? static_cast<uint64_t>(MAX_VALUE_BYTES) : static_cast<uint64_t>(value.length);
}

// 估算一个节写进结果占用的字节数：节名、类型、每个选项名和每个值，再加每节与每个选项、每个值的开销
uint64_t EstimateSectionBytes(const Platform::UciSection& section)
{
    uint64_t bytes = AddLengths(static_cast<uint64_t>(section.name.length), static_cast<uint64_t>(section.type.length));
    bytes = AddLengths(bytes, SECTION_OVERHEAD_BYTES);
    if (section.optionCount > 0 && section.options != nullptr) {
        for (size_t index = 0; index < section.optionCount; ++index) {
            const Platform::UciOption& option = section.options[index];
            bytes = AddLengths(bytes, AddLengths(static_cast<uint64_t>(option.name.length), FIELD_OVERHEAD_BYTES));
            if (option.isList) {
                for (size_t valueIndex = 0; valueIndex < option.valueCount; ++valueIndex) {
                    bytes = AddLengths(bytes, AddLengths(ValueTextBytes(option.values[valueIndex]), FIELD_OVERHEAD_BYTES));
                }
            } else if (option.valueCount > 0) {
                bytes = AddLengths(bytes, AddLengths(ValueTextBytes(option.values[0]), FIELD_OVERHEAD_BYTES));
            }
        }
    }
    return bytes;
}

// 估算一条改动写进结果占用的字节数：节名、选项名、值的长度再加每个字段的开销；rename 的值是新名字
uint64_t EstimateChangeBytes(const Platform::UciChange& change)
{
    const bool isRename = change.operation != nullptr && strcmp(change.operation, RENAME_OPERATION) == 0;
    uint64_t bytes = AddLengths(static_cast<uint64_t>(change.section.length), static_cast<uint64_t>(change.option.length));
    if (!isRename && change.value.length > 0) {
        bytes = AddLengths(bytes, ValueTextBytes(change.value));
    }
    // 操作名、节名、选项名、值各一个字段的开销
    for (size_t index = 0; index < PENDING_FIELD_COUNT; ++index) {
        bytes = AddLengths(bytes, FIELD_OVERHEAD_BYTES);
    }
    return bytes;
}

// 写一个选项的值：列表写成数组，单个值写成文本
void WriteOptionValue(Json::JsonWriter& writer, Base::Arena& arena, Base::TextView config, const Platform::UciOption& option)
{
    if (option.isList) {
        writer.BeginArray();
        for (size_t index = 0; index < option.valueCount; ++index) {
            writer.Text(MaskUciValue(arena, config, option.name, option.values[index], MAX_VALUE_BYTES));
        }
        writer.EndArray();
        return;
    }
    if (option.valueCount == 0) {
        writer.Text(EmptyView());
        return;
    }
    writer.Text(MaskUciValue(arena, config, option.name, option.values[0], MAX_VALUE_BYTES));
}

// 写一个节对象
void WriteSection(Json::JsonWriter& writer, Base::Arena& arena, Base::TextView config, const Platform::UciSection& section)
{
    writer.BeginObject();
    writer.Key("name");
    writer.Text(section.name);
    writer.Key("type");
    writer.Text(section.type);
    writer.Key("anonymous");
    writer.Bool(section.isAnonymous);
    if (section.optionCount > 0 && section.options != nullptr) {
        writer.Key("options");
        writer.BeginObject();
        for (size_t index = 0; index < section.optionCount; ++index) {
            const Platform::UciOption& option = section.options[index];
            const char* key = CopyCString(arena, option.name);
            if (key == nullptr) {
                // 选项名复制失败时跳过这个选项，不写不完整的键
                continue;
            }
            writer.Key(key);
            WriteOptionValue(writer, arena, config, option);
        }
        writer.EndObject();
    }
    writer.EndObject();
}

// 写 pendingChanges 数组：只列和请求的节、选项有关的改动；与 sections 共用 budget，
// 放不下下一条改动时停止并把 budget 标为已达到上限
void WritePendingChanges(Json::JsonWriter& writer, Base::Arena& arena, Base::TextView config,
    const Base::Array<Platform::UciChange>& changes, const SectionFilter& filter, TextBudget& budget)
{
    writer.Key("pendingChanges");
    writer.BeginArray();
    size_t written = 0;
    const size_t changeCount = changes.Count();
    for (size_t index = 0; index < changeCount && written < MAX_PENDING_COUNT; ++index) {
        const Platform::UciChange& change = changes.At(index);
        if (ChangeMatches(change, filter) == false) {
            continue;
        }
        // 先按估算的字节数占用额度，放不下就不写这一条并停止
        const uint64_t changeBytes = EstimateChangeBytes(change);
        if (changeBytes > static_cast<uint64_t>(MAX_DEVICE_TEXT_BYTES - budget.usedBytes)) {
            budget.exceeded = true;
            break;
        }
        budget.usedBytes += static_cast<size_t>(changeBytes);
        // rename 的值是新名字，不遮蔽；remove 没有值
        const bool isRename = change.operation != nullptr && strcmp(change.operation, RENAME_OPERATION) == 0;
        Base::TextView value = EmptyView();
        if (!isRename && change.value.length > 0) {
            value = MaskUciValue(arena, config, change.option, change.value, MAX_VALUE_BYTES);
        }
        writer.BeginObject();
        writer.Key("operation");
        writer.Text(change.operation != nullptr ? Base::TextView::FromCString(change.operation) : EmptyView());
        writer.Key("section");
        writer.Text(change.section);
        if (change.option.length > 0) {
            writer.Key("option");
            writer.Text(change.option);
        }
        if (value.length > 0) {
            writer.Key("value");
            writer.Text(value);
        }
        writer.EndObject();
        ++written;
    }
    writer.EndArray();
}

// 写没有 config 时的结果：配置名列表
void WriteConfigList(Json::JsonWriter& result, const Base::Array<Base::TextView>& names)
{
    const Base::TextView protectedName = Base::TextView::FromCString(PROTECTED_CONFIG_NAME);
    const size_t nameCount = names.Count();
    size_t matchedCount = 0;
    for (size_t index = 0; index < nameCount; ++index) {
        if (!names.At(index).Equals(protectedName)) {
            ++matchedCount;
        }
    }
    result.BeginObject();
    result.Key("configs");
    result.BeginArray();
    size_t written = 0;
    size_t deviceBytes = 0;
    bool truncated = false;
    for (size_t index = 0; index < nameCount; ++index) {
        const Base::TextView name = names.At(index);
        if (name.Equals(protectedName)) {
            continue;
        }
        if (written >= MAX_CONFIG_OUTPUT_COUNT) {
            truncated = true;
            break;
        }
        if (name.length > MAX_DEVICE_TEXT_BYTES - deviceBytes) {
            truncated = true;
            break;
        }
        deviceBytes += name.length;
        result.Text(name);
        ++written;
    }
    result.EndArray();
    result.Key("total");
    result.Uint64(static_cast<uint64_t>(matchedCount));
    result.Key("truncated");
    result.Bool(truncated);
    Tools::WriteDataNotice(result);
    result.EndObject();
}

// 读取一个配置并写出结果
Base::Status WriteConfiguration(const Platform::UciDirectories& directories, Base::TextView config,
    Base::TextView section, Base::TextView option, Json::JsonWriter& result)
{
    // 1) 读取配置与未提交的改动
    Base::Arena dataArena(DATA_ARENA_CHUNK_BYTES, DATA_ARENA_MAX_BYTES);
    Platform::UciPackage package;
    package.name = EmptyView();
    package.sections = nullptr;
    package.sectionCount = 0;
    Base::Status status = Platform::ReadUciPackage(dataArena, directories, config, true, package);
    if (!status.IsOk()) {
        return status;
    }
    Base::Array<Platform::UciChange> changes(dataArena);
    status = Platform::ReadUciChanges(dataArena, directories, config, changes);
    if (!status.IsOk()) {
        return status;
    }

    // 2) 找节：先按名字完全相同，再按 @type[index]
    const size_t sectionCount = package.sectionCount;
    SectionFilter filter;
    filter.enabled = section.length > 0;
    filter.name = EmptyView();
    filter.option = option;
    if (filter.enabled) {
        bool found = false;
        for (size_t index = 0; index < sectionCount; ++index) {
            if (package.sections[index].name.Equals(section)) {
                filter.name = section;
                found = true;
                break;
            }
        }
        if (!found) {
            if (section.data[0] != '@') {
                return Base::Status::Fail(Base::StatusCode::NOT_FOUND, SECTION_NOT_FOUND_MESSAGE);
            }
            SectionQuery query;
            if (ParseSectionQuery(section, query) == false) {
                return Base::Status::Fail(Base::StatusCode::INVALID_ARGUMENT, SECTION_SYNTAX_MESSAGE);
            }
            if (FindIndexedSectionName(package, query, filter.name) == false) {
                return Base::Status::Fail(Base::StatusCode::NOT_FOUND, SECTION_NOT_FOUND_MESSAGE);
            }
        }
    }

    // 3) 统计匹配的节数，并确认请求的选项存在
    size_t matchedCount = 0;
    bool optionFound = filter.option.length == 0;
    for (size_t index = 0; index < sectionCount; ++index) {
        const Platform::UciSection& current = package.sections[index];
        if (filter.enabled && !current.name.Equals(filter.name)) {
            continue;
        }
        ++matchedCount;
        if (optionFound || current.options == nullptr) {
            continue;
        }
        for (size_t optionIndex = 0; optionIndex < current.optionCount; ++optionIndex) {
            if (current.options[optionIndex].name.Equals(filter.option)) {
                optionFound = true;
                break;
            }
        }
    }
    if (!optionFound) {
        return Base::Status::Fail(Base::StatusCode::NOT_FOUND, OPTION_NOT_FOUND_MESSAGE);
    }

    // 4) 写结果：写入以后不再返回错误
    result.BeginObject();
    result.Key("config");
    result.Text(config);
    result.Key("sectionCount");
    result.Uint64(static_cast<uint64_t>(matchedCount));
    result.Key("sections");
    result.BeginArray();
    TextBudget budget = { 0, false };
    size_t written = 0;
    for (size_t index = 0; index < sectionCount; ++index) {
        const Platform::UciSection& current = package.sections[index];
        if (filter.enabled && !current.name.Equals(filter.name)) {
            continue;
        }
        if (written >= MAX_SECTION_OUTPUT_COUNT) {
            break;
        }
        // 先按这一节估算的字节数占用额度，放不下就不写这一节并停止
        const uint64_t sectionBytes = EstimateSectionBytes(current);
        if (sectionBytes > static_cast<uint64_t>(MAX_DEVICE_TEXT_BYTES - budget.usedBytes)) {
            budget.exceeded = true;
            break;
        }
        budget.usedBytes += static_cast<size_t>(sectionBytes);
        WriteSection(result, dataArena, config, current);
        ++written;
    }
    // 还有匹配的节没写完就是被上限截断了
    bool truncated = written < matchedCount || budget.exceeded;
    result.EndArray();
    WritePendingChanges(result, dataArena, config, changes, filter, budget);
    if (budget.exceeded) {
        truncated = true;
    }
    result.Key("truncated");
    result.Bool(truncated);
    Tools::WriteDataNotice(result);
    result.EndObject();
    return Base::Status::Ok();
}

// 读取配置：先检查参数组合、配置名和保护规则，没有 config 时列出配置名
Base::Status ReadConfiguration(ToolContext& context, const Platform::UciDirectories& directories, Base::TextView config,
    Base::TextView section, Base::TextView option, Json::JsonWriter& result)
{
    if (section.length > 0 && config.length == 0) {
        return Base::Status::Fail(Base::StatusCode::INVALID_ARGUMENT, SECTION_REQUIRED_MESSAGE);
    }
    if (option.length > 0 && section.length == 0) {
        return Base::Status::Fail(Base::StatusCode::INVALID_ARGUMENT, OPTION_REQUIRED_MESSAGE);
    }

    // 没有 config：列出配置名
    if (config.length == 0) {
        Base::Arena listArena(DATA_ARENA_CHUNK_BYTES, DATA_ARENA_MAX_BYTES);
        Base::Array<Base::TextView> names(listArena);
        const Base::Status listStatus = Platform::ListUciPackages(listArena, directories, names);
        if (!listStatus.IsOk()) {
            return listStatus;
        }
        WriteConfigList(result, names);
        return Base::Status::Ok();
    }

    if (!Platform::IsValidUciName(config)) {
        return Base::Status::Fail(Base::StatusCode::INVALID_ARGUMENT, INVALID_CONFIG_MESSAGE);
    }
    // 保护检查必须在读取之前，没有 /etc/config 的环境里也要先得到这个错误
    if (IsProtectedConfig(config)) {
        return Base::Status::Fail(Base::StatusCode::PERMISSION_DENIED, PROTECTED_CONFIG_MESSAGE);
    }
    if (RemainingTimeoutMs(context.deadlineMs, 1) == 0) {
        return Base::Status::Fail(Base::StatusCode::TIMED_OUT, DEADLINE_REACHED_MESSAGE);
    }
    return WriteConfiguration(directories, config, section, option, result);
}

// 工具处理函数：检查参数，读取配置
Base::Status HandleUciGet(ToolContext& context, const Json::JsonValue& arguments, Json::JsonWriter& result)
{
    // 参数检查：错误说明要放进 context.arena，函数返回后仍然有效
    ToolArguments checker(context.arena, arguments);
    const char* const allowedNames[] = { CONFIG_ARGUMENT, SECTION_ARGUMENT, OPTION_ARGUMENT };
    Base::Status status = checker.AllowOnly(allowedNames, sizeof(allowedNames) / sizeof(allowedNames[0]));
    if (!status.IsOk()) {
        return status;
    }
    Base::TextView config = EmptyView();
    Base::TextView section = EmptyView();
    Base::TextView option = EmptyView();
    status = checker.ReadText(CONFIG_ARGUMENT, MAX_CONFIG_ARGUMENT_BYTES, config);
    if (!status.IsOk()) {
        return status;
    }
    status = checker.ReadText(SECTION_ARGUMENT, MAX_SECTION_ARGUMENT_BYTES, section);
    if (!status.IsOk()) {
        return status;
    }
    status = checker.ReadText(OPTION_ARGUMENT, MAX_OPTION_ARGUMENT_BYTES, option);
    if (!status.IsOk()) {
        return status;
    }
    return ReadConfiguration(context, Platform::SYSTEM_UCI_DIRECTORIES, config, section, option, result);
}
}

extern const ToolSpec SPEC;
const ToolSpec SPEC = {
    "uci_get",
    "Read UCI configuration",
    "Read a UCI configuration as JSON, including uncommitted changes. Without config it lists configuration names. Passwords, keys and proxy subscription addresses are masked.",
    "{\"type\":\"object\",\"additionalProperties\":false,\"properties\":{\"config\":{\"type\":\"string\",\"maxLength\":64,\"description\":\"Configuration name in /etc/config.\"},\"section\":{\"type\":\"string\",\"maxLength\":128,\"description\":\"Section name, or @type[index] where a negative index counts from the end.\"},\"option\":{\"type\":\"string\",\"maxLength\":128,\"description\":\"Option name; requires section.\"}}}",
    RiskLevel::READ_ONLY,
    &IsUciAvailable,
    &HandleUciGet,
};

}
