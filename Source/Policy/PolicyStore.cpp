// 策略存储实现：配置来自 <configDirectory>/openwrt-mcp，通过 libuci 读取。
// SPDX-License-Identifier: GPL-3.0-only

#include "Policy/PolicyStore.h"

#include "Base/Runtime.h"
#include "System/StateFile.h"

#include <stdio.h>
#include <string.h>
#include <sys/stat.h>

extern "C" {
#include <uci.h>
}

namespace Policy {

namespace {
// 配置文件名与节名
const char* const CONFIG_FILE_NAME = "openwrt-mcp";
const char* const SECTION_NAME = "main";
const char* const SECTION_TYPE = "server";

// 默认端口
const uint16_t DEFAULT_PORT = 8765;

// 令牌摘要的十六进制文本长度
const size_t TOKEN_HASH_HEX_LENGTH = 64;

// 失败说明
const char* const OUT_OF_MEMORY_MESSAGE = "out of request memory";
const char* const CONFIG_DIRECTORY_MESSAGE = "configuration directory must be an absolute path";
const char* const CONFIG_PATH_MESSAGE = "configuration path is too long";
const char* const CONFIG_FILE_NOT_FOUND_MESSAGE = "configuration file not found";
const char* const CONFIG_FILE_UNTRUSTED_MESSAGE = "configuration file is not owned by root or is writable by others";
const char* const CONFIG_FILE_UNPARSABLE_MESSAGE = "configuration file cannot be parsed";
const char* const CONFIG_VERSION_MESSAGE =
    "configuration is not for this version of openwrt-mcp; it may belong to an older program with the same name";
const char* const INVALID_PORT_MESSAGE = "invalid port";
const char* const INVALID_TOKEN_MESSAGE = "invalid token_sha256";
const char* const NOT_ALLOWED_MESSAGE = "tool is not allowed on this device";
const char* const NOT_LOADED_MESSAGE = "configuration is not loaded";
const char* const SAVE_TOKEN_MESSAGE = "cannot save the token";

// 选项名
const char* const CONFIG_VERSION_OPTION = "config_version";
const char* const ENABLED_OPTION = "enabled";
const char* const PORT_OPTION = "port";
const char* const BIND_ADDRESS_OPTION = "bind_address";
const char* const TOKEN_SHA256_OPTION = "token_sha256";
const char* const ALLOWED_ORIGIN_OPTION = "allowed_origin";
const char* const ALLOWED_HOST_OPTION = "allowed_host";
const char* const ALLOW_TOOL_OPTION = "allow_tool";
const char* const WRITE_PATH_OPTION = "write_path";
const char* const RUN_PATH_OPTION = "run_path";
const char* const ALLOW_SERVICE_OPTION = "allow_service";
const char* const ALLOW_UBUS_OPTION = "allow_ubus";
const char* const PROBE_TARGET_OPTION = "probe_target";

// 十六进制数字文本
const char HEX_DIGITS[] = "0123456789abcdef";

// 把文本复制到 Arena，结果以 0 结尾；内存不足时返回 nullptr
char* CopyText(Base::Arena& arena, Base::TextView text)
{
    if (text.length == 0) {
        return nullptr;
    }
    char* copy = static_cast<char*>(arena.Allocate(text.length + 1, 1));
    if (copy == nullptr) {
        return nullptr;
    }
    memcpy(copy, text.data, text.length);
    copy[text.length] = '\0';
    return copy;
}

// 解析十六进制的一位数，不是十六进制时返回 -1
int HexDigitValue(char value)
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

// 把 64 位十六进制文本解析成 32 字节摘要，格式不对返回 false
bool ParseTokenHash(Base::TextView text, uint8_t (&digest)[Base::SHA256_BYTES])
{
    if (text.length != TOKEN_HASH_HEX_LENGTH) {
        return false;
    }
    for (size_t index = 0; index < Base::SHA256_BYTES; ++index) {
        int high = HexDigitValue(text.data[index * 2]);
        int low = HexDigitValue(text.data[index * 2 + 1]);
        if (high < 0 || low < 0) {
            return false;
        }
        digest[index] = static_cast<uint8_t>((high << 4) | low);
    }
    return true;
}

// 取文本选项的值，不存在时返回 nullptr
const char* FindOptionValue(struct uci_section* section, const char* optionName)
{
    const struct uci_option* option = uci_lookup_option(section->package->ctx, section, optionName);
    if (option == nullptr || option->type != UCI_TYPE_STRING) {
        return nullptr;
    }
    return option->v.string;
}

// 取名为 main、类型为 server 的节，找不到返回 nullptr
struct uci_section* FindMainSection(struct uci_context* context, struct uci_package* package)
{
    struct uci_section* section = uci_lookup_section(context, package, SECTION_NAME);
    if (section == nullptr || strcmp(section->type, SECTION_TYPE) != 0) {
        return nullptr;
    }
    return section;
}

// 把一项列表内容复制进数组，空文本忽略
bool AppendListText(Base::Arena& arena, Base::Array<Base::TextView>& items, Base::TextView text)
{
    if (text.length == 0) {
        return true;
    }
    char* copy = CopyText(arena, text);
    if (copy == nullptr) {
        return false;
    }
    Base::TextView view;
    view.data = copy;
    view.length = text.length;
    return items.Push(view).IsOk();
}

// 把一个 UCI 选项的内容复制进数组：列表类型逐项复制，文本类型复制一次，空文本忽略
bool AppendListOption(Base::Arena& arena, Base::Array<Base::TextView>& items, const struct uci_option* option)
{
    if (option == nullptr) {
        return true;
    }
    if (option->type == UCI_TYPE_LIST) {
        struct uci_element* element = nullptr;
        uci_foreach_element(&option->v.list, element) {
            if (!AppendListText(arena, items, Base::TextView::FromCString(element->name))) {
                return false;
            }
        }
        return true;
    }
    if (option->type == UCI_TYPE_STRING) {
        return AppendListText(arena, items, Base::TextView::FromCString(option->v.string));
    }
    return true;
}

// 在 Arena 上构造数组并载入一个列表选项；内存不足返回 nullptr
const Base::Array<Base::TextView>* LoadListOption(Base::Arena& arena, struct uci_section* section,
    const char* optionName)
{
    void* storage = arena.Allocate(sizeof(Base::Array<Base::TextView>), alignof(Base::Array<Base::TextView>));
    if (storage == nullptr) {
        return nullptr;
    }
    Base::Array<Base::TextView>* items = new (storage) Base::Array<Base::TextView>(arena);
    const struct uci_option* option = uci_lookup_option(section->package->ctx, section, optionName);
    if (!AppendListOption(arena, *items, option)) {
        return nullptr;
    }
    return items;
}
}

PolicyStore::PolicyStore(const char* configDirectory, uid_t requiredOwner, AuditLog& auditLog)
    : log(auditLog)
{
    directory = configDirectory;
    owner = requiredOwner;
    allowedTools = nullptr;
    loaded = false;
    Clear();
}

void PolicyStore::Clear()
{
    loaded = false;
    serverConfig.enabled = false;
    serverConfig.port = DEFAULT_PORT;
    serverConfig.bindAddress.data = nullptr;
    serverConfig.bindAddress.length = 0;
    serverConfig.hasToken = false;
    memset(serverConfig.tokenHash, 0, sizeof(serverConfig.tokenHash));
    serverConfig.allowedOrigins = nullptr;
    serverConfig.allowedHosts = nullptr;
    allowedTools = nullptr;
    toolGrants.writePaths = nullptr;
    toolGrants.runPaths = nullptr;
    toolGrants.services = nullptr;
    toolGrants.ubusMethods = nullptr;
    toolGrants.probeTargets = nullptr;
}

Base::Status PolicyStore::CheckFile(char* filePath, size_t filePathBytes) const
{
    if (directory == nullptr || directory[0] != '/') {
        return Base::Status::Fail(Base::StatusCode::INVALID_ARGUMENT, CONFIG_DIRECTORY_MESSAGE);
    }
    int written = snprintf(filePath, filePathBytes, "%s/%s", directory, CONFIG_FILE_NAME);
    if (written < 0 || static_cast<size_t>(written) >= filePathBytes) {
        return Base::Status::Fail(Base::StatusCode::INVALID_ARGUMENT, CONFIG_PATH_MESSAGE);
    }
    struct stat fileStatus;
    if (lstat(filePath, &fileStatus) != 0) {
        return Base::Status::Fail(Base::StatusCode::NOT_FOUND, CONFIG_FILE_NOT_FOUND_MESSAGE);
    }
    // 符号链接不是普通文件，别人可写或所有者不对的文件一律不信任
    if (!S_ISREG(fileStatus.st_mode) || fileStatus.st_uid != owner
        || (fileStatus.st_mode & S_IWGRP) != 0 || (fileStatus.st_mode & S_IWOTH) != 0) {
        return Base::Status::Fail(Base::StatusCode::PERMISSION_DENIED, CONFIG_FILE_UNTRUSTED_MESSAGE);
    }
    return Base::Status::Ok();
}

Base::Status PolicyStore::Load(Base::Arena& arena)
{
    Clear();
    char filePath[4096];
    Base::Status fileStatus = CheckFile(filePath, sizeof(filePath));
    if (!fileStatus.IsOk()) {
        return fileStatus;
    }

    struct uci_context* context = uci_alloc_context();
    if (context == nullptr) {
        return Base::Status::Fail(Base::StatusCode::UNAVAILABLE, CONFIG_FILE_UNPARSABLE_MESSAGE);
    }
    if (uci_set_confdir(context, directory) != UCI_OK) {
        uci_free_context(context);
        return Base::Status::Fail(Base::StatusCode::INVALID_ARGUMENT, CONFIG_FILE_UNPARSABLE_MESSAGE);
    }
    struct uci_package* package = nullptr;
    // 必须传绝对路径，这样 libuci 不会读取 /tmp/.uci 里还没提交的改动
    if (uci_load(context, filePath, &package) != UCI_OK || package == nullptr) {
        uci_free_context(context);
        return Base::Status::Fail(Base::StatusCode::INVALID_ARGUMENT, CONFIG_FILE_UNPARSABLE_MESSAGE);
    }
    struct uci_section* section = FindMainSection(context, package);
    if (section == nullptr) {
        uci_free_context(context);
        return Base::Status::Fail(Base::StatusCode::INVALID_ARGUMENT, CONFIG_VERSION_MESSAGE);
    }

    // 先核对版本，再逐个读取选项
    const char* versionText = FindOptionValue(section, CONFIG_VERSION_OPTION);
    if (versionText == nullptr || strcmp(versionText, "1") != 0) {
        uci_free_context(context);
        return Base::Status::Fail(Base::StatusCode::INVALID_ARGUMENT, CONFIG_VERSION_MESSAGE);
    }

    // 先解析全部选项，全部成功后再写进配置
    ServerConfig newConfig;
    newConfig.enabled = false;
    newConfig.port = DEFAULT_PORT;
    newConfig.bindAddress.data = nullptr;
    newConfig.bindAddress.length = 0;
    newConfig.hasToken = false;
    memset(newConfig.tokenHash, 0, sizeof(newConfig.tokenHash));
    newConfig.allowedOrigins = nullptr;
    newConfig.allowedHosts = nullptr;

    const char* enabledText = FindOptionValue(section, ENABLED_OPTION);
    newConfig.enabled = enabledText != nullptr && strcmp(enabledText, "1") == 0;

    const char* portText = FindOptionValue(section, PORT_OPTION);
    if (portText != nullptr) {
        uint64_t portValue = 0;
        if (!Base::TextView::FromCString(portText).ParseUint64(portValue) || portValue < 1 || portValue > 65535) {
            uci_free_context(context);
            return Base::Status::Fail(Base::StatusCode::INVALID_ARGUMENT, INVALID_PORT_MESSAGE);
        }
        newConfig.port = static_cast<uint16_t>(portValue);
    }

    const char* bindText = FindOptionValue(section, BIND_ADDRESS_OPTION);
    if (bindText != nullptr) {
        Base::TextView bindView = Base::TextView::FromCString(bindText);
        char* bindCopy = CopyText(arena, bindView);
        if (bindCopy == nullptr && bindView.length != 0) {
            uci_free_context(context);
            return Base::Status::Fail(Base::StatusCode::UNAVAILABLE, OUT_OF_MEMORY_MESSAGE);
        }
        newConfig.bindAddress.data = bindCopy;
        newConfig.bindAddress.length = bindView.length;
    }

    const char* tokenText = FindOptionValue(section, TOKEN_SHA256_OPTION);
    if (tokenText != nullptr && tokenText[0] != '\0') {
        if (!ParseTokenHash(Base::TextView::FromCString(tokenText), newConfig.tokenHash)) {
            uci_free_context(context);
            return Base::Status::Fail(Base::StatusCode::INVALID_ARGUMENT, INVALID_TOKEN_MESSAGE);
        }
        newConfig.hasToken = true;
    }

    const Base::Array<Base::TextView>* origins = LoadListOption(arena, section, ALLOWED_ORIGIN_OPTION);
    const Base::Array<Base::TextView>* hosts = nullptr;
    const Base::Array<Base::TextView>* tools = nullptr;
    if (origins != nullptr) {
        hosts = LoadListOption(arena, section, ALLOWED_HOST_OPTION);
    }
    if (hosts != nullptr) {
        tools = LoadListOption(arena, section, ALLOW_TOOL_OPTION);
    }
    if (origins == nullptr || hosts == nullptr || tools == nullptr) {
        uci_free_context(context);
        return Base::Status::Fail(Base::StatusCode::UNAVAILABLE, OUT_OF_MEMORY_MESSAGE);
    }

    newConfig.allowedOrigins = origins;
    newConfig.allowedHosts = hosts;

    // 改动类工具的授权范围：五个列表，任何一个读不出来都按内存不足处理
    ToolGrants newGrants;
    newGrants.writePaths = LoadListOption(arena, section, WRITE_PATH_OPTION);
    newGrants.runPaths = LoadListOption(arena, section, RUN_PATH_OPTION);
    newGrants.services = LoadListOption(arena, section, ALLOW_SERVICE_OPTION);
    newGrants.ubusMethods = LoadListOption(arena, section, ALLOW_UBUS_OPTION);
    newGrants.probeTargets = LoadListOption(arena, section, PROBE_TARGET_OPTION);
    if (newGrants.writePaths == nullptr || newGrants.runPaths == nullptr || newGrants.services == nullptr
        || newGrants.ubusMethods == nullptr || newGrants.probeTargets == nullptr) {
        uci_free_context(context);
        return Base::Status::Fail(Base::StatusCode::UNAVAILABLE, OUT_OF_MEMORY_MESSAGE);
    }

    // 全部成功后才生效
    serverConfig = newConfig;
    allowedTools = tools;
    toolGrants = newGrants;
    loaded = true;
    uci_free_context(context);
    return Base::Status::Ok();
}

const ServerConfig& PolicyStore::Config() const
{
    return serverConfig;
}

Base::Status PolicyStore::SaveTokenHash(const uint8_t* tokenHash)
{
    if (!loaded) {
        return Base::Status::Fail(Base::StatusCode::PERMISSION_DENIED, NOT_LOADED_MESSAGE);
    }
    if (tokenHash == nullptr) {
        return Base::Status::Fail(Base::StatusCode::INVALID_ARGUMENT, "token hash is missing");
    }
    char filePath[4096];
    Base::Status fileStatus = CheckFile(filePath, sizeof(filePath));
    if (!fileStatus.IsOk()) {
        return fileStatus;
    }
    struct uci_context* context = uci_alloc_context();
    if (context == nullptr) {
        return Base::Status::Fail(Base::StatusCode::UNAVAILABLE, SAVE_TOKEN_MESSAGE);
    }
    if (uci_set_confdir(context, directory) != UCI_OK) {
        uci_free_context(context);
        return Base::Status::Fail(Base::StatusCode::UNAVAILABLE, SAVE_TOKEN_MESSAGE);
    }
    struct uci_package* package = nullptr;
    // 与 Load 一样必须传绝对路径，避免读取未提交的改动
    if (uci_load(context, filePath, &package) != UCI_OK || package == nullptr) {
        uci_free_context(context);
        return Base::Status::Fail(Base::StatusCode::UNAVAILABLE, SAVE_TOKEN_MESSAGE);
    }
    struct uci_section* section = FindMainSection(context, package);
    if (section == nullptr) {
        uci_free_context(context);
        return Base::Status::Fail(Base::StatusCode::UNAVAILABLE, SAVE_TOKEN_MESSAGE);
    }
    const char* versionText = FindOptionValue(section, CONFIG_VERSION_OPTION);
    if (versionText == nullptr || strcmp(versionText, "1") != 0) {
        uci_free_context(context);
        return Base::Status::Fail(Base::StatusCode::UNAVAILABLE, SAVE_TOKEN_MESSAGE);
    }

    // 摘要写成 64 位小写十六进制文本
    char tokenText[TOKEN_HASH_HEX_LENGTH + 1];
    for (size_t index = 0; index < Base::SHA256_BYTES; ++index) {
        tokenText[index * 2] = HEX_DIGITS[tokenHash[index] >> 4];
        tokenText[index * 2 + 1] = HEX_DIGITS[tokenHash[index] & 0x0f];
    }
    tokenText[TOKEN_HASH_HEX_LENGTH] = '\0';

    // 先清理成零，再填写需要改动的字段
    struct uci_ptr pointer;
    memset(&pointer, 0, sizeof(pointer));
    pointer.p = package;
    pointer.s = section;
    pointer.package = CONFIG_FILE_NAME;
    pointer.section = SECTION_NAME;
    pointer.option = TOKEN_SHA256_OPTION;
    pointer.value = tokenText;
    // libuci 会先写临时文件再改名，原文件权限保持不变；文件里的注释会丢失
    if (uci_set(context, &pointer) != UCI_OK) {
        uci_free_context(context);
        return Base::Status::Fail(Base::StatusCode::UNAVAILABLE, SAVE_TOKEN_MESSAGE);
    }
    if (uci_commit(context, &package, false) != UCI_OK) {
        uci_free_context(context);
        return Base::Status::Fail(Base::StatusCode::UNAVAILABLE, SAVE_TOKEN_MESSAGE);
    }
    uci_free_context(context);

    memcpy(serverConfig.tokenHash, tokenHash, Base::SHA256_BYTES);
    serverConfig.hasToken = true;
    return Base::Status::Ok();
}

bool PolicyStore::IsAllowed(const Tools::ToolSpec& tool) const
{
    if (!loaded) {
        return false;
    }
    if (tool.risk == Tools::RiskLevel::READ_ONLY) {
        return true;
    }
    if (allowedTools == nullptr || tool.name == nullptr) {
        return false;
    }
    // 只做整串比较，不支持通配符，星号只是普通文本
    Base::TextView toolName = Base::TextView::FromCString(tool.name);
    size_t allowedCount = allowedTools->Count();
    for (size_t index = 0; index < allowedCount; ++index) {
        if (allowedTools->At(index).Equals(toolName)) {
            return true;
        }
    }
    return false;
}

bool PolicyStore::IsVisible(const Tools::ToolSpec& tool)
{
    return IsAllowed(tool);
}

Base::Status PolicyStore::CheckCall(const Tools::ToolSpec& tool)
{
    if (!IsAllowed(tool)) {
        return Base::Status::Fail(Base::StatusCode::PERMISSION_DENIED, NOT_ALLOWED_MESSAGE);
    }
    return Base::Status::Ok();
}

void PolicyStore::RecordCall(const Tools::ToolSpec& tool, Base::TextView clientName, Base::Status outcome,
    int64_t durationMs)
{
    log.Record(tool.name, clientName, outcome.code, durationMs);
}

ToolGuard* PolicyStore::Guard()
{
    if (!loaded) {
        return nullptr;
    }
    return this;
}

const ToolGrants& PolicyStore::Grants() const
{
    return toolGrants;
}

const char* PolicyStore::StateDirectory() const
{
    return System::STATE_DIRECTORY;
}

void PolicyStore::RecordDetail(const char* toolName, Base::TextView clientName, Base::TextView detail)
{
    log.RecordDetail(toolName, clientName, detail);
}

}
