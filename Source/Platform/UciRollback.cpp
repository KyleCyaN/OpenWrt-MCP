// UCI 改动实现：校验每一条改动、生成遮蔽后的前后对比、生成确认码绑定的摘要，
// SPDX-License-Identifier: GPL-3.0-only
// 并通过 rpcd 的 uci 对象应用改动，在超时后自动回滚。

#include "Platform/UciRollback.h"

#include "Base/Random.h"
#include "Base/Sha256.h"
#include "Base/TextBuffer.h"
#include "Json/JsonValue.h"
#include "Json/JsonWriter.h"
#include "Platform/UbusClient.h"
#include "Policy/Redactor.h"
#include "System/Clock.h"
#include "System/StateFile.h"

#include <errno.h>
#include <fcntl.h>
#include <stddef.h>
#include <stdint.h>
#include <stdio.h>
#include <string.h>
#include <sys/stat.h>
#include <unistd.h>

namespace Platform {

namespace {
// 每次改动允许的条数范围
const size_t MIN_EDIT_COUNT = 1;
const size_t MAX_EDIT_COUNT = 200;

// section、type、选项名的长度上限，以及选项值的长度上限
const size_t MAX_IDENTIFIER_BYTES = 64;
const size_t MAX_VALUE_BYTES = 4096;

// 列表选项允许的值个数范围
const size_t MIN_LIST_VALUE_COUNT = 1;
const size_t MAX_LIST_VALUE_COUNT = 64;

// 不允许改动的配置名
const char* const MCP_CONFIG_NAME = "openwrt-mcp";
const char* const RPCD_CONFIG_NAME = "rpcd";

// 总是要遮蔽的配置名与选项名：wireless 的 key、network 的 private_key 和 preshared_key，以及名字含 psk 的选项
const char* const KEY_OPTION_NAME = "key";
const char* const WIRELESS_CONFIG_NAME = "wireless";
const char* const NETWORK_CONFIG_NAME = "network";
const char* const NETWORK_PRIVATE_KEY = "private_key";
const char* const NETWORK_PRESHARED_KEY = "preshared_key";
const char* const PSK_NAME_PART = "psk";

// 匿名新节的 section 占位文本的前后缀，以及新旧值都被遮蔽且原值不同时的新值文本
const char* const NEW_SECTION_PREFIX = "(new ";
const char* const NEW_SECTION_SUFFIX = ")";
const char* const REDACTED_CHANGED_TEXT = "*** (changed)";
const char* const REDACTED_FALLBACK_TEXT = "***";

// 确认码句柄的随机字节数与十六进制字符数
const size_t HANDLE_RANDOM_BYTES = 8;
const size_t HANDLE_HEX_LENGTH = 16;

// rpcd 会话编号的十六进制字符数
const size_t SESSION_HEX_LENGTH = 32;

// 回滚时间的允许范围（秒）
const int MIN_ROLLBACK_SECONDS = 30;
const int MAX_ROLLBACK_SECONDS = 600;

// 创建会话时在回滚时间之外多留的秒数
const int SESSION_TIMEOUT_EXTRA_SECONDS = 600;

// 每次 ubus 调用的超时上限；清理调用（revert、destroy）的固定超时
const int MAX_CALL_TIMEOUT_MS = 10000;
const int CLEANUP_TIMEOUT_MS = 3000;

// 已过期状态文件仍被当成等待中时的余量
const int64_t EXPIRY_GRACE_MS = 5000;

// 状态文件内容的字节数上限
const size_t STATE_CONTENT_BYTES = 16384;

// 确认码绑定文本的字节数上限
const size_t BOUND_TEXT_BYTES = 8 * 1024 * 1024;

// 单条改动 JSON 的字节数上限：列表最多 64 个值，每个值最多 4096 字节
const size_t EDIT_JSON_BYTES = 524288;

// 检查 ubus 对象时最多写入的个数；rpcd 可执行文件路径
const size_t MAX_LISTED_OBJECTS = 1;
const char* const RPCD_PATH = "/sbin/rpcd";

// 配置路径缓冲的字节数；读取配置文件的分块大小与上限
const size_t PATH_BUFFER_BYTES = 4096;
const size_t FILE_CHUNK_BYTES = 4096;
const uint64_t MAX_CONFIG_FILE_BYTES = 64 * 1024 * 1024;

// 改动种类的名称
const char* const ADD_KIND_NAME = "add";
const char* const SET_KIND_NAME = "set";
const char* const REMOVE_KIND_NAME = "remove";

// rpcd 对象与方法名
const char* const UBUS_UCI_OBJECT = "uci";
const char* const UBUS_SESSION_OBJECT = "session";
const char* const UC_ADD_METHOD = "add";
const char* const UC_SET_METHOD = "set";
const char* const UC_DELETE_METHOD = "delete";
const char* const UC_REVERT_METHOD = "revert";
const char* const UC_APPLY_METHOD = "apply";
const char* const UC_CONFIRM_METHOD = "confirm";
const char* const UC_ROLLBACK_METHOD = "rollback";
const char* const SESSION_CREATE_METHOD = "create";
const char* const SESSION_GRANT_METHOD = "grant";
const char* const SESSION_DESTROY_METHOD = "destroy";
const char* const SCOPE_UCI = "uci";
const char* const PERMISSION_READ = "read";
const char* const PERMISSION_WRITE = "write";

// JSON 成员名
const char* const KIND_KEY = "kind";
const char* const CONFIG_KEY = "config";
const char* const SECTION_KEY = "section";
const char* const TYPE_KEY = "type";
const char* const NAME_KEY = "name";
const char* const VALUES_KEY = "values";
const char* const OPTION_KEY = "option";
const char* const OPTIONS_KEY = "options";
const char* const SESSION_KEY = "ubus_rpc_session";
const char* const TIMEOUT_KEY = "timeout";
const char* const SCOPE_KEY = "scope";
const char* const OBJECTS_KEY = "objects";
const char* const ROLLBACK_KEY = "rollback";
const char* const HANDLE_KEY = "handle";
const char* const EXPIRES_AT_KEY = "expiresAtMs";

// 状态文件名与互斥锁名
const char* const PENDING_STATE_NAME = "uci-pending";
const char* const LOCK_NAME = "uci";

// 状态名
const char* const CONFIRMED_STATE_NAME = "confirmed";
const char* const ROLLED_BACK_STATE_NAME = "rolled_back";
const char* const EXPIRED_STATE_NAME = "expired";

// 不存在的配置文件的摘要文本
const char* const BINDING_NONE_TEXT = "none";

// 小写十六进制字符表
const char HEX_DIGITS[] = "0123456789abcdef";

// 英文错误说明
const char* const EDIT_COUNT_MESSAGE = "between 1 and 200 changes are allowed";
const char* const CONFIG_FORBIDDEN_MESSAGE = "this configuration cannot be changed";
const char* const INVALID_IDENTIFIER_MESSAGE = "invalid section, type or option name";
const char* const INVALID_VALUE_MESSAGE = "invalid option value";
const char* const SECTION_NOT_FOUND_MESSAGE = "section not found";
const char* const SECTION_EXISTS_MESSAGE = "section already exists";
const char* const ANOTHER_CHANGE_MESSAGE = "another change is waiting for confirmation";
const char* const ROLLBACK_SECONDS_MESSAGE = "rollback_seconds: out of range";
const char* const UNEXPECTED_REPLY_MESSAGE = "unexpected rpcd reply";
const char* const REFUSED_CHANGE_MESSAGE = "rpcd refused the change";
const char* const REFUSED_CONFIRMATION_MESSAGE = "rpcd refused the confirmation";
const char* const REFUSED_ROLLBACK_MESSAGE = "rpcd refused the rollback";
const char* const DEADLINE_REACHED_MESSAGE = "deadline reached";
const char* const NO_PENDING_CHANGE_MESSAGE = "no change with this handle is waiting";
const char* const OUT_OF_MEMORY_MESSAGE = "out of request memory";
const char* const CANNOT_READ_CONFIG_MESSAGE = "cannot read configuration";
const char* const CONFIG_TOO_LARGE_MESSAGE = "configuration is too large";
const char* const CHANGE_TOO_LARGE_MESSAGE = "the change is too large";

// 空视图
Base::TextView EmptyView()
{
    Base::TextView view;
    view.data = nullptr;
    view.length = 0;
    return view;
}

// 把文本复制到 Arena 并追加结尾的 0；空文本得到一字节的空串，内存不足返回 nullptr
char* CopyCString(Base::Arena& arena, Base::TextView text)
{
    if (text.length == SIZE_MAX) {
        return nullptr;
    }
    char* copy = static_cast<char*>(arena.Allocate(text.length + 1, 1));
    if (copy == nullptr) {
        return nullptr;
    }
    if (text.length > 0) {
        memcpy(copy, text.data, text.length);
    }
    copy[text.length] = '\0';
    return copy;
}

// 把文本复制到 Arena；内存不足返回 false
bool CopyTextViewToArena(Base::Arena& arena, Base::TextView text, Base::TextView& copy)
{
    char* block = CopyCString(arena, text);
    if (block == nullptr) {
        return false;
    }
    copy.data = block;
    copy.length = text.length;
    return true;
}

// 文本是否等于常量字符串
bool EqualsConstant(Base::TextView text, const char* constant)
{
    return text.Equals(Base::TextView::FromCString(constant));
}

// 文本是否包含某个 ASCII 子串，忽略大小写
bool ContainsIgnoreCaseText(Base::TextView text, const char* part)
{
    const size_t partLength = strlen(part);
    if (partLength == 0 || text.data == nullptr || text.length < partLength) {
        return false;
    }
    const Base::TextView partView = Base::TextView::FromCString(part);
    for (size_t index = 0; index + partLength <= text.length; ++index) {
        if (text.Slice(index, partLength).EqualsIgnoreCase(partView)) {
            return true;
        }
    }
    return false;
}

// 一条标识符（section、type、选项名）是否合法：1 到 64 个字母、数字、'_'、'-'
bool IsValidIdentifier(Base::TextView name)
{
    if (name.data == nullptr || name.length == 0 || name.length > MAX_IDENTIFIER_BYTES) {
        return false;
    }
    for (size_t index = 0; index < name.length; ++index) {
        const char value = name.data[index];
        const bool isLetter = (value >= 'a' && value <= 'z') || (value >= 'A' && value <= 'Z');
        const bool isDigit = value >= '0' && value <= '9';
        if (!isLetter && !isDigit && value != '_' && value != '-') {
            return false;
        }
    }
    return true;
}

// 值是否不含控制字符（制表符也不行）并且不超过 4096 字节；空视图按空文本处理
bool IsValidOptionValue(Base::TextView value)
{
    if (value.length > MAX_VALUE_BYTES) {
        return false;
    }
    if (value.data == nullptr) {
        return value.length == 0;
    }
    for (size_t index = 0; index < value.length; ++index) {
        const unsigned char byte = static_cast<unsigned char>(value.data[index]);
        if (byte < 0x20 || byte == 0x7f) {
            return false;
        }
    }
    return true;
}

// 选项的值是否符合规则：普通选项正好一个值，列表 1 到 64 个
bool IsValidOptionValues(const UciOption& option)
{
    if (option.valueCount > 0 && option.values == nullptr) {
        return false;
    }
    if (option.isList) {
        if (option.valueCount < MIN_LIST_VALUE_COUNT || option.valueCount > MAX_LIST_VALUE_COUNT) {
            return false;
        }
    } else if (option.valueCount != 1) {
        return false;
    }
    for (size_t index = 0; index < option.valueCount; ++index) {
        if (!IsValidOptionValue(option.values[index])) {
            return false;
        }
    }
    return true;
}

// 这条配置名与选项名是否总要把值遮蔽，不依赖 RedactNamedValue 的结果
bool IsAlwaysSecretOption(Base::TextView config, Base::TextView optionName)
{
    if (EqualsConstant(config, WIRELESS_CONFIG_NAME) && EqualsConstant(optionName, KEY_OPTION_NAME)) {
        return true;
    }
    if (EqualsConstant(config, NETWORK_CONFIG_NAME)
        && (EqualsConstant(optionName, NETWORK_PRIVATE_KEY) || EqualsConstant(optionName, NETWORK_PRESHARED_KEY))) {
        return true;
    }
    return ContainsIgnoreCaseText(optionName, PSK_NAME_PART);
}

// 十六进制字符转成 0 到 15，不是十六进制时返回 -1
int HexValue(char value)
{
    if (value >= '0' && value <= '9') {
        return value - '0';
    }
    if (value >= 'a' && value <= 'f') {
        return value - 'a' + 10;
    }
    if (value >= 'A' && value <= 'F') {
        return value - 'A' + 10;
    }
    return -1;
}

// 是否恰好 length 个十六进制字符
bool IsHexOfLength(Base::TextView text, size_t length)
{
    if (text.data == nullptr || text.length != length) {
        return false;
    }
    for (size_t index = 0; index < length; ++index) {
        if (HexValue(text.data[index]) < 0) {
            return false;
        }
    }
    return true;
}

// 当前时间加上毫秒数，溢出时取最大值
int64_t AddMilliseconds(int64_t nowMs, int64_t milliseconds)
{
    if (milliseconds > 0 && nowMs > INT64_MAX - milliseconds) {
        return INT64_MAX;
    }
    return nowMs + milliseconds;
}

// 一次 ubus 调用的超时：min(10000, 剩余时间)，剩余时间不足 1 毫秒时返回 0
int CallTimeout(int64_t deadlineMs)
{
    const int64_t nowMs = System::MonotonicMs();
    if (nowMs >= deadlineMs) {
        return 0;
    }
    const int64_t remaining = deadlineMs - nowMs;
    if (remaining > MAX_CALL_TIMEOUT_MS) {
        return MAX_CALL_TIMEOUT_MS;
    }
    return static_cast<int>(remaining);
}

// 默认的 ubus 调用：每次建立连接再调用，超时为 0 时直接返回超时
Base::Status DefaultUbusCall(void* context, const char* objectName, const char* methodName, const char* argumentsJson,
    int timeoutMs, Base::TextBuffer& reply)
{
    (void)context;
    if (timeoutMs <= 0) {
        return Base::Status::Fail(Base::StatusCode::TIMED_OUT, DEADLINE_REACHED_MESSAGE);
    }
    UbusClient client;
    const Base::Status connectStatus = client.Connect();
    if (!connectStatus.IsOk()) {
        return connectStatus;
    }
    return client.Call(objectName, methodName, argumentsJson, timeoutMs, reply);
}

// 执行一次调用，超时按期限计算；超时为 0 时不调用，直接返回 TIMED_OUT
Base::Status CallTimed(UbusCall call, void* context, const char* objectName, const char* methodName,
    const char* argumentsJson, int64_t deadlineMs, Base::TextBuffer& reply)
{
    const int timeout = CallTimeout(deadlineMs);
    if (timeout <= 0) {
        return Base::Status::Fail(Base::StatusCode::TIMED_OUT, DEADLINE_REACHED_MESSAGE);
    }
    return call(context, objectName, methodName, argumentsJson, timeout, reply);
}

// 写 values 对象里的一个选项：列表写成数组，普通选项写成一个文本
void WriteOptionValue(Json::JsonWriter& writer, const UciOption& option)
{
    if (option.isList) {
        writer.BeginArray();
        for (size_t index = 0; index < option.valueCount; ++index) {
            writer.Text(option.values[index]);
        }
        writer.EndArray();
        return;
    }
    writer.Text(option.valueCount > 0 ? option.values[0] : EmptyView());
}

// 把 values 对象写进 writer：每个选项一个成员；写之前先检查全部选项名都合法，一个也不写
Base::Status WriteValuesObject(Json::JsonWriter& writer, const UciEdit& edit)
{
    for (size_t index = 0; index < edit.optionCount; ++index) {
        if (!IsValidIdentifier(edit.options[index].name)) {
            return Base::Status::Fail(Base::StatusCode::INVALID_ARGUMENT, INVALID_IDENTIFIER_MESSAGE);
        }
    }
    writer.BeginObject();
    for (size_t index = 0; index < edit.optionCount; ++index) {
        const UciOption& option = edit.options[index];
        char key[MAX_IDENTIFIER_BYTES + 1];
        memcpy(key, option.name.data, option.name.length);
        key[option.name.length] = '\0';
        writer.Key(key);
        WriteOptionValue(writer, option);
    }
    writer.EndObject();
    return Base::Status::Ok();
}

// 本次改动涉及的配置与其状态：已有的节、前面新增的有名字的节、已经删除整节的节
struct ConfigState {
    // 建立空状态，数组都挂在这个 arena 上
    explicit ConfigState(Base::Arena& arena)
        : sections(arena), addedSections(arena), removedSections(arena)
    {
    }

    // 配置名
    Base::TextView name;
    // 配置里已有的节
    Base::Array<UciSection> sections;
    // 前面 ADD 新增的有名字的节
    Base::Array<Base::TextView> addedSections;
    // 前面 REMOVE 删除整节的节
    Base::Array<Base::TextView> removedSections;
};

// 在节数组里找节
bool ContainsSection(const Base::Array<UciSection>& sections, Base::TextView name)
{
    const size_t count = sections.Count();
    for (size_t index = 0; index < count; ++index) {
        if (sections.At(index).name.Equals(name)) {
            return true;
        }
    }
    return false;
}

// 在文本数组里找文本
bool ContainsText(const Base::Array<Base::TextView>& items, Base::TextView text)
{
    const size_t count = items.Count();
    for (size_t index = 0; index < count; ++index) {
        if (items.At(index).Equals(text)) {
            return true;
        }
    }
    return false;
}

// 复制一份节，并用新的选项数组替换它的选项
UciSection SectionWithOptions(const UciSection& section, const UciOption* options, size_t optionCount)
{
    UciSection copy = section;
    copy.options = options;
    copy.optionCount = optionCount;
    return copy;
}

// 找配置的状态；没有时读取配置并追加到末尾，返回状态的下标；读取失败时返回错误
Base::Status FindOrLoadConfig(Base::Arena& arena, const UciDirectories& directories, Base::Array<ConfigState>& configs,
    Base::TextView configName, size_t& configIndex)
{
    const size_t count = configs.Count();
    for (size_t index = 0; index < count; ++index) {
        if (configs.At(index).name.Equals(configName)) {
            configIndex = index;
            return Base::Status::Ok();
        }
    }
    UciPackage package;
    const Base::Status readStatus = ReadUciPackage(arena, directories, configName, false, package);
    if (!readStatus.IsOk()) {
        return readStatus;
    }
    ConfigState state(arena);
    state.name = configName;
    for (size_t index = 0; index < package.sectionCount; ++index) {
        const Base::Status pushStatus = state.sections.Push(package.sections[index]);
        if (!pushStatus.IsOk()) {
            return Base::Status::Fail(Base::StatusCode::UNAVAILABLE, OUT_OF_MEMORY_MESSAGE);
        }
    }
    const Base::Status pushStatus = configs.Push(state);
    if (!pushStatus.IsOk()) {
        return Base::Status::Fail(Base::StatusCode::UNAVAILABLE, OUT_OF_MEMORY_MESSAGE);
    }
    configIndex = configs.Count() - 1;
    return Base::Status::Ok();
}

// 在配置的已有节里把一条 SET 的选项合并进去
Base::Status ApplySetToSections(Base::Arena& arena, Base::Array<UciSection>& sections, Base::TextView sectionName,
    const UciOption& option)
{
    const size_t sectionCount = sections.Count();
    for (size_t sectionIndex = 0; sectionIndex < sectionCount; ++sectionIndex) {
        if (!sections.At(sectionIndex).name.Equals(sectionName)) {
            continue;
        }
        const UciSection& section = sections.At(sectionIndex);
        for (size_t optionIndex = 0; optionIndex < section.optionCount; ++optionIndex) {
            if (!section.options[optionIndex].name.Equals(option.name)) {
                continue;
            }
            UciOption* options = static_cast<UciOption*>(
                arena.Allocate(section.optionCount * sizeof(UciOption), alignof(UciOption)));
            if (options == nullptr) {
                return Base::Status::Fail(Base::StatusCode::UNAVAILABLE, OUT_OF_MEMORY_MESSAGE);
            }
            memcpy(options, section.options, section.optionCount * sizeof(UciOption));
            options[optionIndex] = option;
            sections.At(sectionIndex) = SectionWithOptions(section, options, section.optionCount);
            return Base::Status::Ok();
        }
        // 新选项追加到末尾
        if (section.optionCount >= SIZE_MAX / sizeof(UciOption) - 1) {
            return Base::Status::Fail(Base::StatusCode::TOO_LARGE, INVALID_VALUE_MESSAGE);
        }
        UciOption* options = static_cast<UciOption*>(
            arena.Allocate((section.optionCount + 1) * sizeof(UciOption), alignof(UciOption)));
        if (options == nullptr) {
            return Base::Status::Fail(Base::StatusCode::UNAVAILABLE, OUT_OF_MEMORY_MESSAGE);
        }
        if (section.optionCount > 0) {
            memcpy(options, section.options, section.optionCount * sizeof(UciOption));
        }
        options[section.optionCount] = option;
        sections.At(sectionIndex) = SectionWithOptions(section, options, section.optionCount + 1);
        return Base::Status::Ok();
    }
    return Base::Status::Ok();
}

// 从配置的已有节里删掉一个选项
Base::Status ApplyRemoveToSections(Base::Arena& arena, Base::Array<UciSection>& sections, Base::TextView sectionName,
    Base::TextView optionName)
{
    const size_t sectionCount = sections.Count();
    for (size_t sectionIndex = 0; sectionIndex < sectionCount; ++sectionIndex) {
        if (!sections.At(sectionIndex).name.Equals(sectionName)) {
            continue;
        }
        const UciSection& section = sections.At(sectionIndex);
        for (size_t optionIndex = 0; optionIndex < section.optionCount; ++optionIndex) {
            if (!section.options[optionIndex].name.Equals(optionName)) {
                continue;
            }
            const size_t remaining = section.optionCount - 1;
            if (remaining == 0) {
                sections.At(sectionIndex) = SectionWithOptions(section, nullptr, 0);
                return Base::Status::Ok();
            }
            UciOption* options = static_cast<UciOption*>(
                arena.Allocate(remaining * sizeof(UciOption), alignof(UciOption)));
            if (options == nullptr) {
                return Base::Status::Fail(Base::StatusCode::UNAVAILABLE, OUT_OF_MEMORY_MESSAGE);
            }
            for (size_t move = 0; move < optionIndex; ++move) {
                options[move] = section.options[move];
            }
            for (size_t move = optionIndex; move + 1 < section.optionCount; ++move) {
                options[move] = section.options[move + 1];
            }
            sections.At(sectionIndex) = SectionWithOptions(section, options, remaining);
            return Base::Status::Ok();
        }
        return Base::Status::Ok();
    }
    return Base::Status::Ok();
}

// 从配置的已有节里删掉整个节
Base::Status ApplyRemoveSection(Base::Arena& arena, Base::Array<UciSection>& sections, Base::TextView sectionName)
{
    const size_t sectionCount = sections.Count();
    for (size_t index = 0; index < sectionCount; ++index) {
        if (!sections.At(index).name.Equals(sectionName)) {
            continue;
        }
        Base::Array<UciSection> rebuilt(arena);
        for (size_t move = 0; move < sectionCount; ++move) {
            if (move == index) {
                continue;
            }
            const Base::Status pushStatus = rebuilt.Push(sections.At(move));
            if (!pushStatus.IsOk()) {
                return Base::Status::Fail(Base::StatusCode::UNAVAILABLE, OUT_OF_MEMORY_MESSAGE);
            }
        }
        sections = rebuilt;
        return Base::Status::Ok();
    }
    return Base::Status::Ok();
}

// 检查一条改动的选项名是否合法、是否重复；根据 requireValues 还要检查值
Base::Status CheckOptions(const UciEdit& edit, bool requireNames, bool requireValues)
{
    for (size_t index = 0; index < edit.optionCount; ++index) {
        const UciOption& option = edit.options[index];
        if (requireNames && !IsValidIdentifier(option.name)) {
            return Base::Status::Fail(Base::StatusCode::INVALID_ARGUMENT, INVALID_IDENTIFIER_MESSAGE);
        }
        for (size_t earlier = 0; earlier < index; ++earlier) {
            if (edit.options[earlier].name.Equals(option.name)) {
                return Base::Status::Fail(Base::StatusCode::INVALID_ARGUMENT, INVALID_VALUE_MESSAGE);
            }
        }
        if (requireValues && !IsValidOptionValues(option)) {
            return Base::Status::Fail(Base::StatusCode::INVALID_ARGUMENT, INVALID_VALUE_MESSAGE);
        }
    }
    return Base::Status::Ok();
}

// 校验一条改动并更新配置的状态（前面的变更会影响后面的判断）
Base::Status ValidateOneEdit(Base::Arena& arena, const UciDirectories& directories, Base::Array<ConfigState>& configs,
    const UciEdit& edit)
{
    if (!IsValidUciName(edit.config)) {
        return Base::Status::Fail(Base::StatusCode::INVALID_ARGUMENT, INVALID_IDENTIFIER_MESSAGE);
    }
    if (EqualsConstant(edit.config, MCP_CONFIG_NAME) || EqualsConstant(edit.config, RPCD_CONFIG_NAME)) {
        return Base::Status::Fail(Base::StatusCode::PERMISSION_DENIED, CONFIG_FORBIDDEN_MESSAGE);
    }
    const bool hasSectionName = edit.section.length > 0;
    if (hasSectionName && !IsValidIdentifier(edit.section)) {
        return Base::Status::Fail(Base::StatusCode::INVALID_ARGUMENT, INVALID_IDENTIFIER_MESSAGE);
    }
    if (edit.optionCount > 0 && edit.options == nullptr) {
        return Base::Status::Fail(Base::StatusCode::INVALID_ARGUMENT, INVALID_VALUE_MESSAGE);
    }
    if (edit.kind == UciEditKind::ADD) {
        if (!IsValidIdentifier(edit.type)) {
            return Base::Status::Fail(Base::StatusCode::INVALID_ARGUMENT, INVALID_IDENTIFIER_MESSAGE);
        }
        const Base::Status optionStatus = CheckOptions(edit, true, true);
        if (!optionStatus.IsOk()) {
            return optionStatus;
        }
    } else if (edit.kind == UciEditKind::SET) {
        if (edit.optionCount == 0) {
            return Base::Status::Fail(Base::StatusCode::INVALID_ARGUMENT, INVALID_VALUE_MESSAGE);
        }
        const Base::Status optionStatus = CheckOptions(edit, true, true);
        if (!optionStatus.IsOk()) {
            return optionStatus;
        }
    } else {
        const Base::Status optionStatus = CheckOptions(edit, true, false);
        if (!optionStatus.IsOk()) {
            return optionStatus;
        }
    }

    size_t configIndex = 0;
    const Base::Status loadStatus = FindOrLoadConfig(arena, directories, configs, edit.config, configIndex);
    if (!loadStatus.IsOk()) {
        return loadStatus;
    }
    ConfigState& state = configs.At(configIndex);
    const bool exists = ContainsSection(state.sections, edit.section);
    const bool added = hasSectionName && ContainsText(state.addedSections, edit.section);
    const bool removed = hasSectionName && ContainsText(state.removedSections, edit.section);

    if (edit.kind == UciEditKind::ADD) {
        if (hasSectionName && (exists || added || removed)) {
            return Base::Status::Fail(Base::StatusCode::INVALID_ARGUMENT, SECTION_EXISTS_MESSAGE);
        }
        if (hasSectionName) {
            Base::TextView stored;
            if (!CopyTextViewToArena(arena, edit.section, stored)) {
                return Base::Status::Fail(Base::StatusCode::UNAVAILABLE, OUT_OF_MEMORY_MESSAGE);
            }
            const Base::Status pushStatus = state.addedSections.Push(stored);
            if (!pushStatus.IsOk()) {
                return Base::Status::Fail(Base::StatusCode::UNAVAILABLE, OUT_OF_MEMORY_MESSAGE);
            }
        }
        return Base::Status::Ok();
    }

    // SET 和 REMOVE：节必须在已有配置里，或是前面 ADD 新增且没有被删掉的
    if (!added && (!exists || removed)) {
        return Base::Status::Fail(Base::StatusCode::NOT_FOUND, SECTION_NOT_FOUND_MESSAGE);
    }
    if (edit.kind == UciEditKind::SET) {
        if (exists && !removed) {
            for (size_t index = 0; index < edit.optionCount; ++index) {
                const Base::Status mergeStatus = ApplySetToSections(arena, state.sections, edit.section,
                    edit.options[index]);
                if (!mergeStatus.IsOk()) {
                    return mergeStatus;
                }
            }
        }
        return Base::Status::Ok();
    }
    // REMOVE
    if (edit.optionCount == 0) {
        if (exists) {
            const Base::Status removeStatus = ApplyRemoveSection(arena, state.sections, edit.section);
            if (!removeStatus.IsOk()) {
                return removeStatus;
            }
        }
        if (added) {
            // 前面新增的节被删掉后不能再使用
            Base::Array<Base::TextView> rebuilt(arena);
            for (size_t index = 0; index < state.addedSections.Count(); ++index) {
                if (state.addedSections.At(index).Equals(edit.section)) {
                    continue;
                }
                const Base::Status pushStatus = rebuilt.Push(state.addedSections.At(index));
                if (!pushStatus.IsOk()) {
                    return Base::Status::Fail(Base::StatusCode::UNAVAILABLE, OUT_OF_MEMORY_MESSAGE);
                }
            }
            state.addedSections = rebuilt;
        }
        Base::TextView stored;
        if (!CopyTextViewToArena(arena, edit.section, stored)) {
            return Base::Status::Fail(Base::StatusCode::UNAVAILABLE, OUT_OF_MEMORY_MESSAGE);
        }
        const Base::Status pushStatus = state.removedSections.Push(stored);
        if (!pushStatus.IsOk()) {
            return Base::Status::Fail(Base::StatusCode::UNAVAILABLE, OUT_OF_MEMORY_MESSAGE);
        }
        return Base::Status::Ok();
    }
    if (exists && !removed) {
        for (size_t index = 0; index < edit.optionCount; ++index) {
            const Base::Status removeStatus = ApplyRemoveToSections(arena, state.sections, edit.section,
                edit.options[index].name);
            if (!removeStatus.IsOk()) {
                return removeStatus;
            }
        }
    }
    return Base::Status::Ok();
}

// 一条选项的处理记录：对比与绑定共用
struct OptionRecord {
    // 选项所在的配置名
    Base::TextView config;
    // 选项所在的节名；空表示匿名新节占位
    Base::TextView section;
    // 节是否由 ADD 新建
    bool sectionIsNew;
    // 节类型；sectionIsNew 时用它组成 "(new <type>)"
    Base::TextView sectionType;
    // 选项名
    Base::TextView option;
    // 改动前的值；hasOld 为 false 表示原来没有
    bool hasOld;
    Base::TextView oldValue;
    // 改动后的值；hasNew 为 false 表示被删除
    bool hasNew;
    Base::TextView newValue;
};

// 跟踪的选项状态：最近一次的值
struct TrackedOption {
    // 选项名
    Base::TextView name;
    // 最近一次的值
    Base::TextView value;
    // 是否有值
    bool hasValue;
};

// 跟踪一个节：节的身份、本节的选项
struct TrackedSection {
    // 建立空节，选项数组挂在 arena 上
    explicit TrackedSection(Base::Arena& arena)
        : isNew(false), options(arena)
    {
    }

    // 配置名
    Base::TextView config;
    // 节名；新匿名节为空
    Base::TextView section;
    // 节类型
    Base::TextView type;
    // 节是否由 ADD 新建
    bool isNew;
    // 判定是否同一节的键：有名字用节名，匿名新节用流水号
    Base::TextView key;
    // 选项最近的值
    Base::Array<TrackedOption> options;
};

// 把选项的全部值用空格连接，结果复制到 arena
Base::Status JoinOptionValues(Base::Arena& arena, const UciOption& option, Base::TextView& joined)
{
    if (option.valueCount == 0) {
        joined = EmptyView();
        return Base::Status::Ok();
    }
    if (option.valueCount == 1) {
        return CopyTextViewToArena(arena, option.values[0], joined)
            ? Base::Status::Ok()
            : Base::Status::Fail(Base::StatusCode::UNAVAILABLE, OUT_OF_MEMORY_MESSAGE);
    }
    size_t total = 0;
    for (size_t index = 0; index < option.valueCount; ++index) {
        const size_t valueLength = option.values[index].length;
        if (total > SIZE_MAX - valueLength) {
            return Base::Status::Fail(Base::StatusCode::INVALID_ARGUMENT, INVALID_VALUE_MESSAGE);
        }
        total += valueLength;
        if (total == SIZE_MAX) {
            return Base::Status::Fail(Base::StatusCode::INVALID_ARGUMENT, INVALID_VALUE_MESSAGE);
        }
        if (index > 0) {
            total += 1;
        }
    }
    char* block = static_cast<char*>(arena.Allocate(total + 1, 1));
    if (block == nullptr) {
        return Base::Status::Fail(Base::StatusCode::UNAVAILABLE, OUT_OF_MEMORY_MESSAGE);
    }
    size_t offset = 0;
    for (size_t index = 0; index < option.valueCount; ++index) {
        if (index > 0) {
            block[offset] = ' ';
            ++offset;
        }
        if (option.values[index].length > 0) {
            memcpy(block + offset, option.values[index].data, option.values[index].length);
            offset += option.values[index].length;
        }
    }
    block[offset] = '\0';
    joined.data = block;
    joined.length = offset;
    return Base::Status::Ok();
}

// 在跟踪的节里找键相同的节，找不到返回 nullptr
TrackedSection* FindTrackedSection(Base::Array<TrackedSection>& tracked, Base::TextView config, Base::TextView key)
{
    const size_t count = tracked.Count();
    for (size_t index = 0; index < count; ++index) {
        TrackedSection& candidate = tracked.At(index);
        if (candidate.key.Equals(key) && candidate.config.Equals(config)) {
            return &candidate;
        }
    }
    return nullptr;
}

// 在跟踪的选项里找同名选项，找不到返回选项个数
size_t IndexOfTrackedOption(const Base::Array<TrackedOption>& options, Base::TextView name)
{
    const size_t count = options.Count();
    for (size_t index = 0; index < count; ++index) {
        if (options.At(index).name.Equals(name)) {
            return index;
        }
    }
    return count;
}

// 更新跟踪状态里某个选项的值
Base::Status SetTrackedOption(Base::Array<TrackedOption>& options, Base::TextView name, Base::TextView value,
    bool hasValue)
{
    const size_t existing = IndexOfTrackedOption(options, name);
    if (existing < options.Count()) {
        options.At(existing).value = hasValue ? value : EmptyView();
        options.At(existing).hasValue = hasValue;
        return Base::Status::Ok();
    }
    TrackedOption trackedOption;
    trackedOption.name = name;
    trackedOption.value = hasValue ? value : EmptyView();
    trackedOption.hasValue = hasValue;
    const Base::Status pushStatus = options.Push(trackedOption);
    if (!pushStatus.IsOk()) {
        return Base::Status::Fail(Base::StatusCode::UNAVAILABLE, OUT_OF_MEMORY_MESSAGE);
    }
    return Base::Status::Ok();
}

// 从跟踪状态里取选项的旧值；没有旧值时 hasOld 为 false
void GetTrackedOption(const Base::Array<TrackedOption>& options, Base::TextView name, bool& hasOld, Base::TextView& value)
{
    const size_t existing = IndexOfTrackedOption(options, name);
    if (existing < options.Count() && options.At(existing).hasValue) {
        hasOld = true;
        value = options.At(existing).value;
        return;
    }
    hasOld = false;
    value = EmptyView();
}

// 把一条记录追加到记录数组
Base::Status PushRecord(Base::Array<OptionRecord>& records, const OptionRecord& record)
{
    const Base::Status pushStatus = records.Push(record);
    if (!pushStatus.IsOk()) {
        return Base::Status::Fail(Base::StatusCode::UNAVAILABLE, OUT_OF_MEMORY_MESSAGE);
    }
    return Base::Status::Ok();
}

// 把选项的值按名称遮蔽；名字本身是密码或遮蔽失败时用 "***" 代替
Base::TextView RedactOptionValue(Base::Arena& arena, Base::TextView config, Base::TextView optionName,
    Base::TextView value)
{
    const Base::TextView mark = Base::TextView::FromCString(REDACTED_FALLBACK_TEXT);
    if (IsAlwaysSecretOption(config, optionName)) {
        return mark;
    }
    Base::TextView redacted;
    const Base::Status redactStatus = Policy::RedactNamedValue(arena, optionName, value, redacted);
    if (!redactStatus.IsOk()) {
        return mark;
    }
    return redacted;
}

// 把两个需要遮蔽的值合起来处理：两边都被遮蔽并且原值不同时，新值写 "*** (changed)"
void RedactPair(Base::Arena& arena, Base::TextView config, Base::TextView optionName, Base::TextView oldValue,
    bool oldPresent, Base::TextView newValue, bool newPresent, Base::TextView& resultOld, Base::TextView& resultNew)
{
    const Base::TextView mark = Base::TextView::FromCString(REDACTED_FALLBACK_TEXT);
    resultOld = oldPresent ? RedactOptionValue(arena, config, optionName, oldValue) : mark;
    resultNew = newPresent ? RedactOptionValue(arena, config, optionName, newValue) : mark;
    const bool oldMasked = oldPresent && resultOld.Equals(mark);
    const bool newMasked = newPresent && resultNew.Equals(mark);
    if (oldMasked && newMasked && !oldValue.Equals(newValue)) {
        resultNew = Base::TextView::FromCString(REDACTED_CHANGED_TEXT);
    }
}

// 把一条选项记录转成遮蔽后的对比；匿名新节的 section 写成 "(new <type>)"
Base::Status ConvertRecordToDifference(Base::Arena& arena, const OptionRecord& record, UciDifference& difference)
{
    difference.config = record.config;
    difference.section = record.section;
    if (record.sectionIsNew && record.section.length == 0) {
        Base::TextBuffer joined(arena, 256);
        const Base::Status prefixStatus = joined.Append(Base::TextView::FromCString(NEW_SECTION_PREFIX));
        if (!prefixStatus.IsOk()) {
            return prefixStatus;
        }
        const Base::Status typeStatus = joined.Append(record.sectionType);
        if (!typeStatus.IsOk()) {
            return typeStatus;
        }
        const Base::Status suffixStatus = joined.Append(Base::TextView::FromCString(NEW_SECTION_SUFFIX));
        if (!suffixStatus.IsOk()) {
            return suffixStatus;
        }
        Base::TextView stored;
        if (!CopyTextViewToArena(arena, joined.View(), stored)) {
            return Base::Status::Fail(Base::StatusCode::UNAVAILABLE, OUT_OF_MEMORY_MESSAGE);
        }
        difference.section = stored;
    }
    difference.option = record.option;
    difference.hasOld = record.hasOld;
    difference.hasNew = record.hasNew;
    if (record.hasOld || record.hasNew) {
        Base::TextView maskedOld;
        Base::TextView maskedNew;
        RedactPair(arena, record.config, record.option, record.oldValue, record.hasOld, record.newValue,
            record.hasNew, maskedOld, maskedNew);
        difference.oldValue = record.hasOld ? maskedOld : Base::TextView::FromCString("");
        difference.newValue = record.hasNew ? maskedNew : Base::TextView::FromCString("");
    } else {
        difference.oldValue = Base::TextView::FromCString("");
        difference.newValue = Base::TextView::FromCString("");
    }
    return Base::Status::Ok();
}

// 读取配置文件的原始字节并计算摘要，追加 " <十六进制>"；文件不存在时不追加并置 missing 为 true
Base::Status AppendFileDigest(const UciDirectories& directories, Base::TextView config, Base::TextBuffer& output,
    bool& missing)
{
    missing = false;
    char path[PATH_BUFFER_BYTES];
    const int written = snprintf(path, sizeof(path), "%s/%.*s", directories.config,
        static_cast<int>(config.length), config.data);
    if (written < 0 || static_cast<size_t>(written) >= sizeof(path)) {
        return Base::Status::Fail(Base::StatusCode::INVALID_ARGUMENT, INVALID_IDENTIFIER_MESSAGE);
    }
    const int descriptor = open(path, O_RDONLY | O_NOFOLLOW | O_NONBLOCK | O_CLOEXEC);
    if (descriptor < 0) {
        // 只有文件不存在才写 none；其他错误按读不了处理
        if (errno != ENOENT) {
            return Base::Status::Fail(Base::StatusCode::UNAVAILABLE, CANNOT_READ_CONFIG_MESSAGE);
        }
        missing = true;
        return Base::Status::Ok();
    }
    struct stat fileStatus;
    if (fstat(descriptor, &fileStatus) != 0 || !S_ISREG(fileStatus.st_mode)) {
        close(descriptor);
        return Base::Status::Fail(Base::StatusCode::UNAVAILABLE, CANNOT_READ_CONFIG_MESSAGE);
    }
    if (fileStatus.st_size < 0 || static_cast<uint64_t>(fileStatus.st_size) > MAX_CONFIG_FILE_BYTES) {
        close(descriptor);
        return Base::Status::Fail(Base::StatusCode::TOO_LARGE, CONFIG_TOO_LARGE_MESSAGE);
    }
    Base::Sha256 hash;
    char chunk[FILE_CHUNK_BYTES];
    uint64_t totalBytes = 0;
    for (;;) {
        const ssize_t received = read(descriptor, chunk, sizeof(chunk));
        if (received < 0) {
            if (errno == EINTR) {
                continue;
            }
            close(descriptor);
            return Base::Status::Fail(Base::StatusCode::UNAVAILABLE, CANNOT_READ_CONFIG_MESSAGE);
        }
        if (received == 0) {
            break;
        }
        const uint64_t receivedBytes = static_cast<uint64_t>(received);
        if (receivedBytes > MAX_CONFIG_FILE_BYTES - totalBytes) {
            close(descriptor);
            return Base::Status::Fail(Base::StatusCode::TOO_LARGE, CONFIG_TOO_LARGE_MESSAGE);
        }
        totalBytes += receivedBytes;
        hash.Update(chunk, static_cast<size_t>(received));
    }
    close(descriptor);
    uint8_t digest[Base::SHA256_BYTES];
    hash.Finish(digest);
    const Base::Status spaceStatus = output.Append(Base::TextView::FromCString(" "));
    if (!spaceStatus.IsOk()) {
        return spaceStatus;
    }
    return Base::AppendHex(output, digest, sizeof(digest));
}

// 把一条改动写成一行 JSON 并追加到 boundText
Base::Status AppendEditLine(Base::Arena& arena, const UciEdit& edit, Base::TextBuffer& boundText)
{
    Base::TextBuffer line(arena, EDIT_JSON_BYTES);
    Json::JsonWriter writer(line);
    writer.BeginObject();
    writer.Key(KIND_KEY);
    const char* kindName = ADD_KIND_NAME;
    if (edit.kind == UciEditKind::SET) {
        kindName = SET_KIND_NAME;
    } else if (edit.kind == UciEditKind::REMOVE) {
        kindName = REMOVE_KIND_NAME;
    }
    writer.Text(Base::TextView::FromCString(kindName));
    writer.Key(CONFIG_KEY);
    writer.Text(edit.config);
    writer.Key(SECTION_KEY);
    writer.Text(edit.section);
    writer.Key(TYPE_KEY);
    writer.Text(edit.type);
    writer.Key(OPTIONS_KEY);
    writer.BeginArray();
    for (size_t index = 0; index < edit.optionCount; ++index) {
        const UciOption& option = edit.options[index];
        writer.BeginObject();
        writer.Key(NAME_KEY);
        writer.Text(option.name);
        writer.Key(VALUES_KEY);
        writer.BeginArray();
        for (size_t valueIndex = 0; valueIndex < option.valueCount; ++valueIndex) {
            writer.Text(option.values[valueIndex]);
        }
        writer.EndArray();
        writer.EndObject();
    }
    writer.EndArray();
    writer.EndObject();
    const Base::Status finishStatus = writer.Finish();
    if (!finishStatus.IsOk()) {
        return Base::Status::Fail(Base::StatusCode::TOO_LARGE, CHANGE_TOO_LARGE_MESSAGE);
    }
    const Base::Status appendStatus = boundText.Append(line.View());
    if (!appendStatus.IsOk()) {
        return appendStatus;
    }
    return boundText.Append(Base::TextView::FromCString("\n"));
}

// 状态文件的内容
struct PendingState {
    // 确认码句柄，16 个十六进制字符
    char handle[HANDLE_HEX_LENGTH + 1];
    // rpcd 会话编号，32 个十六进制字符
    char session[SESSION_HEX_LENGTH + 1];
    // 过期时刻
    int64_t expiresAtMs;
};

// 初始化状态结构，所有缓冲清零
void InitPendingState(PendingState& state)
{
    explicit_bzero(state.handle, sizeof(state.handle));
    explicit_bzero(state.session, sizeof(state.session));
    state.expiresAtMs = 0;
}

// 把会话编号清零
void ClearSession(PendingState& state)
{
    explicit_bzero(state.session, sizeof(state.session));
}

// 生成一个随机句柄并写进 state
Base::Status MakeHandle(PendingState& state)
{
    uint8_t randomBytes[HANDLE_RANDOM_BYTES];
    const Base::Status randomStatus = Base::FillRandom(randomBytes, sizeof(randomBytes));
    if (!randomStatus.IsOk()) {
        return randomStatus;
    }
    for (size_t index = 0; index < HANDLE_RANDOM_BYTES; ++index) {
        const uint8_t randomByte = randomBytes[index];
        state.handle[index * 2] = HEX_DIGITS[randomByte >> 4];
        state.handle[index * 2 + 1] = HEX_DIGITS[randomByte & 0x0f];
    }
    state.handle[HANDLE_HEX_LENGTH] = '\0';
    return Base::Status::Ok();
}

// 读取并解析状态文件；文件不存在返回 NOT_FOUND，成功时设置 exists
Base::Status ReadPendingState(Base::Arena& arena, const char* directory, PendingState& state, bool& exists)
{
    exists = false;
    InitPendingState(state);
    Base::TextBuffer content(arena, STATE_CONTENT_BYTES);
    const Base::Status readStatus = System::ReadStateFile(directory, PENDING_STATE_NAME, content);
    if (!readStatus.IsOk()) {
        return readStatus;
    }
    Json::JsonDocument document;
    const Base::Status parseStatus = document.Parse(content.View());
    if (!parseStatus.IsOk()) {
        return Base::Status::Fail(Base::StatusCode::INTERNAL, UNEXPECTED_REPLY_MESSAGE);
    }
    const Json::JsonValue root = document.Root();
    Json::JsonValue handleValue;
    Json::JsonValue sessionValue;
    Json::JsonValue expiresValue;
    Base::TextView handleText;
    Base::TextView sessionText;
    int64_t expiresAtMs = 0;
    if (!root.FindMember(HANDLE_KEY, handleValue) || !handleValue.GetText(handleText)
        || !IsHexOfLength(handleText, HANDLE_HEX_LENGTH)) {
        return Base::Status::Fail(Base::StatusCode::INTERNAL, UNEXPECTED_REPLY_MESSAGE);
    }
    if (!root.FindMember(SESSION_KEY, sessionValue) || !sessionValue.GetText(sessionText)
        || !IsHexOfLength(sessionText, SESSION_HEX_LENGTH)) {
        return Base::Status::Fail(Base::StatusCode::INTERNAL, UNEXPECTED_REPLY_MESSAGE);
    }
    if (!root.FindMember(EXPIRES_AT_KEY, expiresValue) || !expiresValue.GetInt64(expiresAtMs)) {
        return Base::Status::Fail(Base::StatusCode::INTERNAL, UNEXPECTED_REPLY_MESSAGE);
    }
    memcpy(state.handle, handleText.data, HANDLE_HEX_LENGTH);
    state.handle[HANDLE_HEX_LENGTH] = '\0';
    memcpy(state.session, sessionText.data, SESSION_HEX_LENGTH);
    state.session[SESSION_HEX_LENGTH] = '\0';
    state.expiresAtMs = expiresAtMs;
    exists = true;
    return Base::Status::Ok();
}

// 把状态写成 JSON 文本
Base::Status FormatPendingState(Base::Arena& arena, const PendingState& state, Base::TextView& content)
{
    Base::TextBuffer buffer(arena, STATE_CONTENT_BYTES);
    Json::JsonWriter writer(buffer);
    writer.BeginObject();
    writer.Key(HANDLE_KEY);
    writer.Text(Base::TextView::FromCString(state.handle));
    writer.Key(SESSION_KEY);
    writer.Text(Base::TextView::FromCString(state.session));
    writer.Key(EXPIRES_AT_KEY);
    writer.Int64(state.expiresAtMs);
    writer.EndObject();
    const Base::Status finishStatus = writer.Finish();
    if (!finishStatus.IsOk()) {
        return finishStatus;
    }
    content = buffer.View();
    return Base::Status::Ok();
}

// 从回复里取会话编号；格式不对时返回 false
bool SessionFromReply(const Base::TextBuffer& reply, char (&output)[SESSION_HEX_LENGTH + 1])
{
    Json::JsonDocument document;
    if (!document.Parse(reply.View()).IsOk()) {
        return false;
    }
    Json::JsonValue value;
    Base::TextView text;
    if (!document.Root().FindMember(SESSION_KEY, value) || !value.GetText(text)) {
        return false;
    }
    if (!IsHexOfLength(text, SESSION_HEX_LENGTH)) {
        return false;
    }
    memcpy(output, text.data, SESSION_HEX_LENGTH);
    output[SESSION_HEX_LENGTH] = '\0';
    return true;
}

// 把会话编号写进 JSON 对象的 ubus_rpc_session 成员，输出以 0 结尾的文本
Base::Status BuildSessionArguments(Base::Arena& arena, const char* session, const char*& text)
{
    Base::TextBuffer arguments(arena, STATE_CONTENT_BYTES);
    Json::JsonWriter writer(arguments);
    writer.BeginObject();
    writer.Key(SESSION_KEY);
    writer.Text(Base::TextView::FromCString(session));
    writer.EndObject();
    const Base::Status finishStatus = writer.Finish();
    if (!finishStatus.IsOk()) {
        return finishStatus;
    }
    return arguments.ToCString(text);
}

// 销毁 rpcd 会话，忽略错误；清理调用的超时固定 3000 毫秒
void DestroySession(UbusCall call, void* context, const char* session)
{
    Base::Arena arena(1024 * 16, 1024 * 128);
    const char* text = nullptr;
    if (!BuildSessionArguments(arena, session, text).IsOk()) {
        return;
    }
    Base::TextBuffer reply(arena, STATE_CONTENT_BYTES);
    // 清理用调用固定超时，不看期限；错误忽略
    (void)call(context, UBUS_SESSION_OBJECT, SESSION_DESTROY_METHOD, text, CLEANUP_TIMEOUT_MS, reply);
}

// 对每个配置调用 uci revert，忽略错误；带上会话编号只撤销本次会话的暂存改动
void RevertConfigs(UbusCall call, void* context, const Base::Array<Base::TextView>& configs, const char* session)
{
    Base::Arena arena(1024 * 16, 1024 * 128);
    for (size_t index = 0; index < configs.Count(); ++index) {
        const Base::TextView config = configs.At(index);
        Base::TextBuffer arguments(arena, STATE_CONTENT_BYTES);
        Json::JsonWriter writer(arguments);
        writer.BeginObject();
        writer.Key(CONFIG_KEY);
        writer.Text(config);
        writer.Key(SESSION_KEY);
        writer.Text(Base::TextView::FromCString(session));
        writer.EndObject();
        const Base::Status finishStatus = writer.Finish();
        if (!finishStatus.IsOk()) {
            continue;
        }
        const char* text = nullptr;
        if (!arguments.ToCString(text).IsOk()) {
            continue;
        }
        Base::TextBuffer reply(arena, STATE_CONTENT_BYTES);
        (void)call(context, UBUS_UCI_OBJECT, UC_REVERT_METHOD, text, CLEANUP_TIMEOUT_MS, reply);
    }
}

// 把涉及的配置按名字升序去重后写入 configs
Base::Status CollectConfigs(Base::Arena& arena, const Base::Array<UciEdit>& edits, Base::Array<Base::TextView>& configs)
{
    for (size_t index = 0; index < edits.Count(); ++index) {
        const Base::TextView config = edits.At(index).config;
        if (ContainsText(configs, config)) {
            continue;
        }
        Base::TextView stored;
        if (!CopyTextViewToArena(arena, config, stored)) {
            return Base::Status::Fail(Base::StatusCode::UNAVAILABLE, OUT_OF_MEMORY_MESSAGE);
        }
        const Base::Status pushStatus = configs.Push(stored);
        if (!pushStatus.IsOk()) {
            return Base::Status::Fail(Base::StatusCode::UNAVAILABLE, OUT_OF_MEMORY_MESSAGE);
        }
        // 插入排序：把刚追加的配置移到升序位置
        size_t position = configs.Count() - 1;
        while (position > 0) {
            const Base::TextView previous = configs.At(position - 1);
            const Base::TextView current = configs.At(position);
            const size_t commonLength = previous.length < current.length ? previous.length : current.length;
            int order = memcmp(previous.data, current.data, commonLength);
            if (order == 0) {
                order = previous.length < current.length ? -1 : (previous.length > current.length ? 1 : 0);
            }
            if (order <= 0) {
                break;
            }
            configs.At(position) = previous;
            configs.At(position - 1) = current;
            --position;
        }
    }
    return Base::Status::Ok();
}

// 执行一条改动对应的 rpcd 调用
Base::Status ExecuteOneEdit(Base::Arena& arena, UbusCall call, void* context, const UciEdit& edit,
    const char* session, int64_t deadlineMs)
{
    if (edit.kind == UciEditKind::ADD) {
        Base::TextBuffer arguments(arena, EDIT_JSON_BYTES);
        Json::JsonWriter writer(arguments);
        writer.BeginObject();
        writer.Key(CONFIG_KEY);
        writer.Text(edit.config);
        writer.Key(TYPE_KEY);
        writer.Text(edit.type);
        if (edit.section.length > 0) {
            writer.Key(NAME_KEY);
            writer.Text(edit.section);
        }
        writer.Key(VALUES_KEY);
        Base::Status result = WriteValuesObject(writer, edit);
        if (!result.IsOk()) {
            return result;
        }
        writer.Key(SESSION_KEY);
        writer.Text(Base::TextView::FromCString(session));
        writer.EndObject();
        result = writer.Finish();
        if (!result.IsOk()) {
            return Base::Status::Fail(Base::StatusCode::TOO_LARGE, CHANGE_TOO_LARGE_MESSAGE);
        }
        const char* text = nullptr;
        result = arguments.ToCString(text);
        if (!result.IsOk()) {
            return result;
        }
        Base::TextBuffer reply(arena, STATE_CONTENT_BYTES);
        return CallTimed(call, context, UBUS_UCI_OBJECT, UC_ADD_METHOD, text, deadlineMs, reply);
    }
    if (edit.kind == UciEditKind::SET) {
        Base::TextBuffer arguments(arena, EDIT_JSON_BYTES);
        Json::JsonWriter writer(arguments);
        writer.BeginObject();
        writer.Key(CONFIG_KEY);
        writer.Text(edit.config);
        writer.Key(SECTION_KEY);
        writer.Text(edit.section);
        writer.Key(VALUES_KEY);
        Base::Status result = WriteValuesObject(writer, edit);
        if (!result.IsOk()) {
            return result;
        }
        writer.Key(SESSION_KEY);
        writer.Text(Base::TextView::FromCString(session));
        writer.EndObject();
        result = writer.Finish();
        if (!result.IsOk()) {
            return Base::Status::Fail(Base::StatusCode::TOO_LARGE, CHANGE_TOO_LARGE_MESSAGE);
        }
        const char* text = nullptr;
        result = arguments.ToCString(text);
        if (!result.IsOk()) {
            return result;
        }
        Base::TextBuffer reply(arena, STATE_CONTENT_BYTES);
        return CallTimed(call, context, UBUS_UCI_OBJECT, UC_SET_METHOD, text, deadlineMs, reply);
    }
    // REMOVE：optionCount 为 0 时删除整节，否则每个选项调用一次 delete
    const size_t deleteCount = edit.optionCount == 0 ? 1 : edit.optionCount;
    for (size_t index = 0; index < deleteCount; ++index) {
        Base::TextBuffer arguments(arena, EDIT_JSON_BYTES);
        Json::JsonWriter writer(arguments);
        writer.BeginObject();
        writer.Key(CONFIG_KEY);
        writer.Text(edit.config);
        writer.Key(SECTION_KEY);
        writer.Text(edit.section);
        if (edit.optionCount > 0) {
            writer.Key(OPTION_KEY);
            writer.Text(edit.options[index].name);
        }
        writer.Key(SESSION_KEY);
        writer.Text(Base::TextView::FromCString(session));
        writer.EndObject();
        Base::Status result = writer.Finish();
        if (!result.IsOk()) {
            return Base::Status::Fail(Base::StatusCode::TOO_LARGE, CHANGE_TOO_LARGE_MESSAGE);
        }
        const char* text = nullptr;
        result = arguments.ToCString(text);
        if (!result.IsOk()) {
            return result;
        }
        Base::TextBuffer reply(arena, STATE_CONTENT_BYTES);
        result = CallTimed(call, context, UBUS_UCI_OBJECT, UC_DELETE_METHOD, text, deadlineMs, reply);
        if (!result.IsOk()) {
            return result;
        }
    }
    return Base::Status::Ok();
}

// 获取互斥锁
Base::Status AcquireUciLock(const char* directory, int64_t deadlineMs, System::StateLock& lock)
{
    return lock.Acquire(directory, LOCK_NAME, deadlineMs);
}

// 读取状态文件并核对句柄；句柄不符返回 NOT_FOUND；成功时 pending 持有会话编号
Base::Status LoadPendingByHandle(Base::Arena& arena, const char* directory, Base::TextView handle,
    PendingState& pending)
{
    if (!IsHexOfLength(handle, HANDLE_HEX_LENGTH)) {
        return Base::Status::Fail(Base::StatusCode::NOT_FOUND, NO_PENDING_CHANGE_MESSAGE);
    }
    bool exists = false;
    const Base::Status readStatus = ReadPendingState(arena, directory, pending, exists);
    if (readStatus.code == Base::StatusCode::NOT_FOUND) {
        return Base::Status::Fail(Base::StatusCode::NOT_FOUND, NO_PENDING_CHANGE_MESSAGE);
    }
    if (!readStatus.IsOk()) {
        return readStatus;
    }
    const bool same = Base::ConstantTimeEquals(reinterpret_cast<const uint8_t*>(handle.data),
        reinterpret_cast<const uint8_t*>(pending.handle), HANDLE_HEX_LENGTH);
    if (!same) {
        ClearSession(pending);
        return Base::Status::Fail(Base::StatusCode::NOT_FOUND, NO_PENDING_CHANGE_MESSAGE);
    }
    return Base::Status::Ok();
}

// 把状态文件删除并销毁会话
void FinishPending(const char* directory, UbusCall call, void* context, PendingState& pending)
{
    (void)System::RemoveStateFile(directory, PENDING_STATE_NAME);
    DestroySession(call, context, pending.session);
    ClearSession(pending);
}

// 处理 confirm 或 rollback：返回状态与结果码
Base::Status RunSessionMethod(Base::Arena& arena, UbusCall call, void* context, const char* methodName,
    const char* refusedMessage, UciChangeState successState, int64_t deadlineMs, const char* directory,
    PendingState& pending, UciChangeState& state)
{
    const int timeout = CallTimeout(deadlineMs);
    if (timeout <= 0) {
        ClearSession(pending);
        return Base::Status::Fail(Base::StatusCode::TIMED_OUT, DEADLINE_REACHED_MESSAGE);
    }
    const char* text = nullptr;
    const Base::Status argumentsStatus = BuildSessionArguments(arena, pending.session, text);
    if (!argumentsStatus.IsOk()) {
        ClearSession(pending);
        return argumentsStatus;
    }
    Base::TextBuffer reply(arena, STATE_CONTENT_BYTES);
    const Base::Status callStatus = call(context, UBUS_UCI_OBJECT, methodName, text, timeout, reply);
    if (callStatus.IsOk()) {
        state = successState;
    } else if (callStatus.code == Base::StatusCode::NOT_FOUND || callStatus.code == Base::StatusCode::UNAVAILABLE) {
        // 没有等待的改动
        state = UciChangeState::EXPIRED;
    } else if (callStatus.code == Base::StatusCode::PERMISSION_DENIED) {
        // 权限错误：不删除状态文件
        ClearSession(pending);
        return Base::Status::Fail(Base::StatusCode::UNAVAILABLE, refusedMessage);
    } else {
        // 超时或其他失败：不删除状态文件，可以再试
        ClearSession(pending);
        return callStatus;
    }
    FinishPending(directory, call, context, pending);
    return Base::Status::Ok();
}
}

const char* UciChangeStateName(UciChangeState state)
{
    switch (state) {
    case UciChangeState::CONFIRMED:
        return CONFIRMED_STATE_NAME;
    case UciChangeState::ROLLED_BACK:
        return ROLLED_BACK_STATE_NAME;
    case UciChangeState::EXPIRED:
    default:
        break;
    }
    return EXPIRED_STATE_NAME;
}

Base::Status ValidateUciEdits(Base::Arena& arena, const UciDirectories& directories, const Base::Array<UciEdit>& edits)
{
    const size_t editCount = edits.Count();
    if (editCount < MIN_EDIT_COUNT || editCount > MAX_EDIT_COUNT) {
        return Base::Status::Fail(Base::StatusCode::INVALID_ARGUMENT, EDIT_COUNT_MESSAGE);
    }
    Base::Array<ConfigState> configs(arena);
    for (size_t index = 0; index < editCount; ++index) {
        const Base::Status editStatus = ValidateOneEdit(arena, directories, configs, edits.At(index));
        if (!editStatus.IsOk()) {
            return editStatus;
        }
    }
    return Base::Status::Ok();
}

Base::Status CompareUciEdits(Base::Arena& arena, const UciDirectories& directories, const Base::Array<UciEdit>& edits,
    Base::Array<UciDifference>& differences)
{
    // 先校验，保证后面读到的节是前面改动修正过的形态
    const Base::Status validateStatus = ValidateUciEdits(arena, directories, edits);
    if (!validateStatus.IsOk()) {
        return validateStatus;
    }
    Base::Array<TrackedSection> tracked(arena);
    Base::Array<OptionRecord> records(arena);
    uint64_t anonymousCounter = 0;
    for (size_t editIndex = 0; editIndex < edits.Count(); ++editIndex) {
        const UciEdit& edit = edits.At(editIndex);
        TrackedSection* section = nullptr;
        Base::TextView key = EmptyView();
        if (edit.kind == UciEditKind::ADD) {
            anonymousCounter += 1;
            if (edit.section.length > 0) {
                key = edit.section;
                section = FindTrackedSection(tracked, edit.config, key);
            } else {
                // 匿名新节用配置名、类型和流水号做键
                Base::TextBuffer keyBuffer(arena, 512);
                const Base::Status appendConfig = keyBuffer.Append(edit.config);
                const Base::Status appendSlash = appendConfig.IsOk()
                    ? keyBuffer.Append(Base::TextView::FromCString("/")) : appendConfig;
                const Base::Status appendType = appendSlash.IsOk()
                    ? keyBuffer.Append(edit.type) : appendSlash;
                const Base::Status appendHash = appendType.IsOk()
                    ? keyBuffer.Append(Base::TextView::FromCString("#")) : appendType;
                const Base::Status appendIndex = appendHash.IsOk()
                    ? keyBuffer.AppendUint64(anonymousCounter) : appendHash;
                if (!appendIndex.IsOk()) {
                    return appendIndex;
                }
                Base::TextView storedKey;
                if (!CopyTextViewToArena(arena, keyBuffer.View(), storedKey)) {
                    return Base::Status::Fail(Base::StatusCode::UNAVAILABLE, OUT_OF_MEMORY_MESSAGE);
                }
                key = storedKey;
            }
            if (section == nullptr) {
                TrackedSection created(arena);
                created.config = edit.config;
                created.section = edit.section;
                created.type = edit.type;
                created.isNew = true;
                created.key = key;
                const Base::Status pushStatus = tracked.Push(created);
                if (!pushStatus.IsOk()) {
                    return Base::Status::Fail(Base::StatusCode::UNAVAILABLE, OUT_OF_MEMORY_MESSAGE);
                }
                section = &tracked.At(tracked.Count() - 1);
            }
            // 新节的初始选项：原来没有值
            OptionRecord templateRecord;
            templateRecord.config = edit.config;
            templateRecord.section = edit.section;
            templateRecord.sectionIsNew = true;
            templateRecord.sectionType = edit.type;
            templateRecord.hasOld = false;
            templateRecord.oldValue = EmptyView();
            templateRecord.hasNew = true;
            if (edit.optionCount == 0) {
                templateRecord.option = EmptyView();
                templateRecord.newValue = EmptyView();
                const Base::Status pushStatus = PushRecord(records, templateRecord);
                if (!pushStatus.IsOk()) {
                    return pushStatus;
                }
                continue;
            }
            for (size_t optionIndex = 0; optionIndex < edit.optionCount; ++optionIndex) {
                const UciOption& option = edit.options[optionIndex];
                Base::TextView joined;
                const Base::Status joinStatus = JoinOptionValues(arena, option, joined);
                if (!joinStatus.IsOk()) {
                    return joinStatus;
                }
                const Base::Status setStatus = SetTrackedOption(section->options, option.name, joined, true);
                if (!setStatus.IsOk()) {
                    return setStatus;
                }
                OptionRecord record = templateRecord;
                record.option = option.name;
                record.newValue = joined;
                const Base::Status pushStatus = PushRecord(records, record);
                if (!pushStatus.IsOk()) {
                    return pushStatus;
                }
            }
            continue;
        }
        // SET 和 REMOVE：先找跟踪的节，没有就从配置里读
        key = edit.section;
        section = FindTrackedSection(tracked, edit.config, key);
        if (section == nullptr) {
            UciPackage package;
            const Base::Status readStatus = ReadUciPackage(arena, directories, edit.config, false, package);
            if (!readStatus.IsOk()) {
                return readStatus;
            }
            const UciSection* source = nullptr;
            for (size_t sectionIndex = 0; sectionIndex < package.sectionCount; ++sectionIndex) {
                if (package.sections[sectionIndex].name.Equals(edit.section)) {
                    source = &package.sections[sectionIndex];
                    break;
                }
            }
            if (source == nullptr) {
                // 前面整节删除后又使用的节已经不存在
                return Base::Status::Fail(Base::StatusCode::NOT_FOUND, SECTION_NOT_FOUND_MESSAGE);
            }
            TrackedSection created(arena);
            created.config = edit.config;
            created.section = edit.section;
            created.type = source->type;
            created.isNew = false;
            created.key = key;
            for (size_t optionIndex = 0; optionIndex < source->optionCount; ++optionIndex) {
                const UciOption& option = source->options[optionIndex];
                Base::TextView joined;
                const Base::Status joinStatus = JoinOptionValues(arena, option, joined);
                if (!joinStatus.IsOk()) {
                    return joinStatus;
                }
                const Base::Status setStatus = SetTrackedOption(created.options, option.name, joined, true);
                if (!setStatus.IsOk()) {
                    return setStatus;
                }
            }
            const Base::Status pushStatus = tracked.Push(created);
            if (!pushStatus.IsOk()) {
                return Base::Status::Fail(Base::StatusCode::UNAVAILABLE, OUT_OF_MEMORY_MESSAGE);
            }
            section = &tracked.At(tracked.Count() - 1);
        }
        OptionRecord templateRecord;
        templateRecord.config = edit.config;
        templateRecord.section = edit.section;
        templateRecord.sectionIsNew = section->isNew;
        templateRecord.sectionType = section->type;
        if (edit.kind == UciEditKind::SET) {
            for (size_t optionIndex = 0; optionIndex < edit.optionCount; ++optionIndex) {
                const UciOption& option = edit.options[optionIndex];
                Base::TextView joined;
                const Base::Status joinStatus = JoinOptionValues(arena, option, joined);
                if (!joinStatus.IsOk()) {
                    return joinStatus;
                }
                OptionRecord record = templateRecord;
                record.option = option.name;
                GetTrackedOption(section->options, option.name, record.hasOld, record.oldValue);
                record.hasNew = true;
                record.newValue = joined;
                const Base::Status setStatus = SetTrackedOption(section->options, option.name, joined, true);
                if (!setStatus.IsOk()) {
                    return setStatus;
                }
                const Base::Status pushStatus = PushRecord(records, record);
                if (!pushStatus.IsOk()) {
                    return pushStatus;
                }
            }
            continue;
        }
        // REMOVE：optionCount 为 0 时整节删除，每个选项一条，没有选项时一条空记录
        if (edit.optionCount == 0) {
            if (section->options.Count() == 0) {
                OptionRecord record = templateRecord;
                record.option = EmptyView();
                record.hasOld = true;
                record.oldValue = EmptyView();
                record.hasNew = false;
                record.newValue = EmptyView();
                const Base::Status pushStatus = PushRecord(records, record);
                if (!pushStatus.IsOk()) {
                    return pushStatus;
                }
            } else {
                for (size_t optionIndex = 0; optionIndex < section->options.Count(); ++optionIndex) {
                    const TrackedOption& old = section->options.At(optionIndex);
                    OptionRecord record = templateRecord;
                    record.option = old.name;
                    record.hasOld = old.hasValue;
                    record.oldValue = old.value;
                    record.hasNew = false;
                    record.newValue = EmptyView();
                    const Base::Status pushStatus = PushRecord(records, record);
                    if (!pushStatus.IsOk()) {
                        return pushStatus;
                    }
                }
            }
            section->options = Base::Array<TrackedOption>(arena);
            continue;
        }
        for (size_t optionIndex = 0; optionIndex < edit.optionCount; ++optionIndex) {
            const UciOption& option = edit.options[optionIndex];
            OptionRecord record = templateRecord;
            record.option = option.name;
            GetTrackedOption(section->options, option.name, record.hasOld, record.oldValue);
            record.hasNew = false;
            record.newValue = EmptyView();
            const Base::Status setStatus = SetTrackedOption(section->options, option.name, EmptyView(), false);
            if (!setStatus.IsOk()) {
                return setStatus;
            }
            const Base::Status pushStatus = PushRecord(records, record);
            if (!pushStatus.IsOk()) {
                return pushStatus;
            }
        }
    }
    for (size_t index = 0; index < records.Count(); ++index) {
        UciDifference difference;
        const Base::Status convertStatus = ConvertRecordToDifference(arena, records.At(index), difference);
        if (!convertStatus.IsOk()) {
            return convertStatus;
        }
        const Base::Status pushStatus = differences.Push(difference);
        if (!pushStatus.IsOk()) {
            return Base::Status::Fail(Base::StatusCode::UNAVAILABLE, OUT_OF_MEMORY_MESSAGE);
        }
    }
    return Base::Status::Ok();
}

Base::Status AppendUciBinding(const UciDirectories& directories, const Base::Array<UciEdit>& edits,
    Base::TextBuffer& boundText)
{
    Base::Arena arena(1024 * 64, BOUND_TEXT_BYTES);
    Base::Array<Base::TextView> configs(arena);
    const Base::Status configStatus = CollectConfigs(arena, edits, configs);
    if (!configStatus.IsOk()) {
        return configStatus;
    }
    for (size_t index = 0; index < edits.Count(); ++index) {
        const Base::Status lineStatus = AppendEditLine(arena, edits.At(index), boundText);
        if (!lineStatus.IsOk()) {
            return lineStatus;
        }
    }
    for (size_t index = 0; index < configs.Count(); ++index) {
        const Base::TextView config = configs.At(index);
        const Base::Status nameStatus = boundText.Append(config);
        if (!nameStatus.IsOk()) {
            return nameStatus;
        }
        bool missing = false;
        Base::TextBuffer digestLine(arena, STATE_CONTENT_BYTES);
        const Base::Status digestStatus = AppendFileDigest(directories, config, digestLine, missing);
        if (!digestStatus.IsOk()) {
            return digestStatus;
        }
        if (missing) {
            const Base::Status spaceStatus = boundText.Append(Base::TextView::FromCString(" "));
            if (!spaceStatus.IsOk()) {
                return spaceStatus;
            }
            const Base::Status noneStatus = boundText.Append(Base::TextView::FromCString(BINDING_NONE_TEXT));
            if (!noneStatus.IsOk()) {
                return noneStatus;
            }
        } else {
            const Base::Status digestAppend = boundText.Append(digestLine.View());
            if (!digestAppend.IsOk()) {
                return digestAppend;
            }
        }
        const Base::Status newlineStatus = boundText.Append(Base::TextView::FromCString("\n"));
        if (!newlineStatus.IsOk()) {
            return newlineStatus;
        }
    }
    return Base::Status::Ok();
}

UciRollback::UciRollback(const char* stateDirectory, UbusCall call, void* callContext)
{
    directory = stateDirectory;
    ubusCall = call;
    ubusContext = callContext;
}

bool UciRollback::IsAvailable()
{
    if (access(RPCD_PATH, X_OK) != 0) {
        return false;
    }
    Base::Arena arena(1024 * 16, 1024 * 256);
    UbusClient client;
    const Base::Status connectStatus = client.Connect();
    if (!connectStatus.IsOk()) {
        return false;
    }
    // 分别按名字查 uci 和 session 两个对象，各只取第一个
    Base::TextBuffer uciOutput(arena, STATE_CONTENT_BYTES);
    Json::JsonWriter uciWriter(uciOutput);
    size_t uciCount = 0;
    const Base::Status uciStatus = client.List(UBUS_UCI_OBJECT, MAX_LISTED_OBJECTS, uciWriter, uciCount);
    Base::TextBuffer sessionOutput(arena, STATE_CONTENT_BYTES);
    Json::JsonWriter sessionWriter(sessionOutput);
    size_t sessionCount = 0;
    const Base::Status sessionStatus = client.List(UBUS_SESSION_OBJECT, MAX_LISTED_OBJECTS, sessionWriter,
        sessionCount);
    if (!uciStatus.IsOk() || !sessionStatus.IsOk()) {
        return false;
    }
    return uciCount > 0 && sessionCount > 0;
}

Base::Status UciRollback::Apply(Base::Arena& arena, const Base::Array<UciEdit>& edits, int rollbackSeconds,
    int64_t deadlineMs, PendingUciChange& change)
{
    change.handle = EmptyView();
    change.expiresAtMs = 0;
    if (rollbackSeconds < MIN_ROLLBACK_SECONDS || rollbackSeconds > MAX_ROLLBACK_SECONDS) {
        return Base::Status::Fail(Base::StatusCode::INVALID_ARGUMENT, ROLLBACK_SECONDS_MESSAGE);
    }
    System::StateLock lock;
    const Base::Status lockStatus = AcquireUciLock(directory, deadlineMs, lock);
    if (!lockStatus.IsOk()) {
        return lockStatus;
    }
    const UbusCall call = ubusCall != nullptr ? ubusCall : DefaultUbusCall;
    // 读取状态文件：有等待确认的改动时拒绝，已过期的先清理
    {
        Base::Arena readArena(1024 * 16, 1024 * 128);
        PendingState existing;
        bool exists = false;
        const Base::Status readStatus = ReadPendingState(readArena, directory, existing, exists);
        if (readStatus.IsOk() && exists) {
            const int64_t nowMs = System::MonotonicMs();
            if (nowMs < AddMilliseconds(existing.expiresAtMs, EXPIRY_GRACE_MS)) {
                ClearSession(existing);
                return Base::Status::Fail(Base::StatusCode::UNAVAILABLE, ANOTHER_CHANGE_MESSAGE);
            }
            DestroySession(call, ubusContext, existing.session);
            ClearSession(existing);
            (void)System::RemoveStateFile(directory, PENDING_STATE_NAME);
        } else if (readStatus.code != Base::StatusCode::NOT_FOUND) {
            // 状态文件损坏时按不存在处理，避免永久阻塞
            (void)System::RemoveStateFile(directory, PENDING_STATE_NAME);
        }
    }
    // 创建会话
    Base::TextBuffer createArguments(arena, STATE_CONTENT_BYTES);
    {
        Json::JsonWriter createWriter(createArguments);
        createWriter.BeginObject();
        createWriter.Key(TIMEOUT_KEY);
        createWriter.Int64(static_cast<int64_t>(rollbackSeconds) + SESSION_TIMEOUT_EXTRA_SECONDS);
        createWriter.EndObject();
        const Base::Status writerStatus = createWriter.Finish();
        if (!writerStatus.IsOk()) {
            return writerStatus;
        }
    }
    const char* createText = nullptr;
    const Base::Status createCString = createArguments.ToCString(createText);
    if (!createCString.IsOk()) {
        return createCString;
    }
    Base::TextBuffer createReply(arena, STATE_CONTENT_BYTES);
    Base::Status result = CallTimed(call, ubusContext, UBUS_SESSION_OBJECT, SESSION_CREATE_METHOD, createText,
        deadlineMs, createReply);
    if (!result.IsOk()) {
        return result;
    }
    PendingState pending;
    InitPendingState(pending);
    if (!SessionFromReply(createReply, pending.session)) {
        ClearSession(pending);
        return Base::Status::Fail(Base::StatusCode::INTERNAL, UNEXPECTED_REPLY_MESSAGE);
    }
    // 生成确认码句柄
    result = MakeHandle(pending);
    if (!result.IsOk()) {
        DestroySession(call, ubusContext, pending.session);
        ClearSession(pending);
        return result;
    }
    // 涉及的配置
    Base::Array<Base::TextView> configs(arena);
    result = CollectConfigs(arena, edits, configs);

    // 授予涉及的每个配置的读写权限
    if (result.IsOk()) {
        Base::TextBuffer grantArguments(arena, STATE_CONTENT_BYTES);
        {
            Json::JsonWriter grantWriter(grantArguments);
            grantWriter.BeginObject();
            grantWriter.Key(SESSION_KEY);
            grantWriter.Text(Base::TextView::FromCString(pending.session));
            grantWriter.Key(SCOPE_KEY);
            grantWriter.Text(Base::TextView::FromCString(SCOPE_UCI));
            grantWriter.Key(OBJECTS_KEY);
            grantWriter.BeginArray();
            for (size_t index = 0; index < configs.Count(); ++index) {
                grantWriter.BeginArray();
                grantWriter.Text(configs.At(index));
                grantWriter.Text(Base::TextView::FromCString(PERMISSION_READ));
                grantWriter.EndArray();
                grantWriter.BeginArray();
                grantWriter.Text(configs.At(index));
                grantWriter.Text(Base::TextView::FromCString(PERMISSION_WRITE));
                grantWriter.EndArray();
            }
            grantWriter.EndArray();
            grantWriter.EndObject();
            result = grantWriter.Finish();
        }
        const char* grantText = nullptr;
        if (result.IsOk()) {
            result = grantArguments.ToCString(grantText);
        }
        if (result.IsOk()) {
            Base::TextBuffer grantReply(arena, STATE_CONTENT_BYTES);
            result = CallTimed(call, ubusContext, UBUS_SESSION_OBJECT, SESSION_GRANT_METHOD, grantText, deadlineMs,
                grantReply);
        }
    }
    // 依次执行每个改动
    for (size_t index = 0; index < edits.Count() && result.IsOk(); ++index) {
        result = ExecuteOneEdit(arena, call, ubusContext, edits.At(index), pending.session, deadlineMs);
    }
    // 先写状态文件，再调用 apply；apply 之后连接可能断开
    if (result.IsOk()) {
        pending.expiresAtMs = AddMilliseconds(System::MonotonicMs(), static_cast<int64_t>(rollbackSeconds) * 1000);
        Base::TextView content;
        result = FormatPendingState(arena, pending, content);
        if (result.IsOk()) {
            result = System::WriteStateFile(directory, PENDING_STATE_NAME, content);
        }
    }
    if (result.IsOk()) {
        const int applyTimeout = CallTimeout(deadlineMs);
        if (applyTimeout <= 0) {
            // 期限已到：不调用 apply，删除状态文件并走清理
            (void)System::RemoveStateFile(directory, PENDING_STATE_NAME);
            result = Base::Status::Fail(Base::StatusCode::TIMED_OUT, DEADLINE_REACHED_MESSAGE);
        } else {
            Base::TextBuffer applyArguments(arena, STATE_CONTENT_BYTES);
            {
                Json::JsonWriter applyWriter(applyArguments);
                applyWriter.BeginObject();
                applyWriter.Key(SESSION_KEY);
                applyWriter.Text(Base::TextView::FromCString(pending.session));
                applyWriter.Key(ROLLBACK_KEY);
                applyWriter.Bool(true);
                applyWriter.Key(TIMEOUT_KEY);
                applyWriter.Int64(static_cast<int64_t>(rollbackSeconds));
                applyWriter.EndObject();
                result = applyWriter.Finish();
            }
            const char* applyText = nullptr;
            if (result.IsOk()) {
                result = applyArguments.ToCString(applyText);
            }
            if (result.IsOk()) {
                Base::TextBuffer applyReply(arena, STATE_CONTENT_BYTES);
                result = call(ubusContext, UBUS_UCI_OBJECT, UC_APPLY_METHOD, applyText, applyTimeout, applyReply);
            }
            if (result.IsOk() || result.code == Base::StatusCode::TIMED_OUT) {
                // 成功或超时：超时也保留状态文件，因为改动可能已经生效
                Base::TextView copied;
                const bool copiedOk = CopyTextViewToArena(arena, Base::TextView::FromCString(pending.handle), copied);
                const int64_t expiresAtMs = pending.expiresAtMs;
                ClearSession(pending);
                if (!copiedOk) {
                    return Base::Status::Fail(Base::StatusCode::UNAVAILABLE, OUT_OF_MEMORY_MESSAGE);
                }
                change.handle = copied;
                change.expiresAtMs = expiresAtMs;
                return Base::Status::Ok();
            }
            // 其他失败：删除状态文件，继续清理
            (void)System::RemoveStateFile(directory, PENDING_STATE_NAME);
            if (result.code == Base::StatusCode::PERMISSION_DENIED) {
                // rpcd 拒绝：已经有别的等待确认的改动
                result = Base::Status::Fail(Base::StatusCode::UNAVAILABLE, ANOTHER_CHANGE_MESSAGE);
            } else {
                result = Base::Status::Fail(result.code, REFUSED_CHANGE_MESSAGE);
            }
        }
    }
    // 第 3 步之后的任何失败：对每个配置 revert，再销毁会话，返回原来的错误
    RevertConfigs(call, ubusContext, configs, pending.session);
    DestroySession(call, ubusContext, pending.session);
    ClearSession(pending);
    return result;
}

Base::Status UciRollback::Confirm(Base::TextView handle, int64_t deadlineMs, UciChangeState& state)
{
    state = UciChangeState::EXPIRED;
    System::StateLock lock;
    const Base::Status lockStatus = AcquireUciLock(directory, deadlineMs, lock);
    if (!lockStatus.IsOk()) {
        return lockStatus;
    }
    Base::Arena arena(1024 * 16, 1024 * 256);
    PendingState pending;
    InitPendingState(pending);
    const Base::Status loadStatus = LoadPendingByHandle(arena, directory, handle, pending);
    if (!loadStatus.IsOk()) {
        ClearSession(pending);
        return loadStatus;
    }
    const UbusCall call = ubusCall != nullptr ? ubusCall : DefaultUbusCall;
    const int64_t nowMs = System::MonotonicMs();
    if (nowMs >= pending.expiresAtMs) {
        // 已经过期：不调用 confirm，删除状态文件并销毁会话
        state = UciChangeState::EXPIRED;
        FinishPending(directory, call, ubusContext, pending);
        return Base::Status::Ok();
    }
    return RunSessionMethod(arena, call, ubusContext, UC_CONFIRM_METHOD, REFUSED_CONFIRMATION_MESSAGE,
        UciChangeState::CONFIRMED, deadlineMs, directory, pending, state);
}

Base::Status UciRollback::Rollback(Base::TextView handle, int64_t deadlineMs, UciChangeState& state)
{
    state = UciChangeState::EXPIRED;
    System::StateLock lock;
    const Base::Status lockStatus = AcquireUciLock(directory, deadlineMs, lock);
    if (!lockStatus.IsOk()) {
        return lockStatus;
    }
    Base::Arena arena(1024 * 16, 1024 * 256);
    PendingState pending;
    InitPendingState(pending);
    const Base::Status loadStatus = LoadPendingByHandle(arena, directory, handle, pending);
    if (!loadStatus.IsOk()) {
        ClearSession(pending);
        return loadStatus;
    }
    const UbusCall call = ubusCall != nullptr ? ubusCall : DefaultUbusCall;
    const int64_t nowMs = System::MonotonicMs();
    if (nowMs >= pending.expiresAtMs) {
        // 已经过期：不调用 rollback，删除状态文件并销毁会话
        state = UciChangeState::EXPIRED;
        FinishPending(directory, call, ubusContext, pending);
        return Base::Status::Ok();
    }
    return RunSessionMethod(arena, call, ubusContext, UC_ROLLBACK_METHOD, REFUSED_ROLLBACK_MESSAGE,
        UciChangeState::ROLLED_BACK, deadlineMs, directory, pending, state);
}

}
