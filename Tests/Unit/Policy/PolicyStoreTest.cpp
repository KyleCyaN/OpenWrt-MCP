// 策略存储的单元测试：UCI 配置加载、授权判断、令牌保存与审计记录。
// SPDX-License-Identifier: GPL-3.0-only

#include "Support/TestFramework.h"

#include "Base/Arena.h"
#include "Base/Array.h"
#include "Base/Status.h"
#include "Base/TextView.h"
#include "Policy/AuditLog.h"
#include "Policy/Policy.h"
#include "Policy/PolicyStore.h"
#include "Policy/ToolGuard.h"
#include "System/StateFile.h"
#include "Tools/Tool.h"

#include <fcntl.h>
#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/stat.h>
#include <sys/types.h>
#include <unistd.h>

using Base::Arena;
using Base::Array;
using Base::Status;
using Base::StatusCode;
using Base::TextView;
using Policy::AuditLog;
using Policy::PolicyStore;
using Policy::ServerConfig;
using Tools::RiskLevel;
using Tools::ToolSpec;

namespace {
// 测试用内存池的块大小与总量上限
const size_t ARENA_CHUNK_BYTES = 4096;
const size_t ARENA_MAX_BYTES = 1048576;

// 配置文件权限
const mode_t CONFIG_FILE_MODE = 0600;

// 测试用临时目录：在 /tmp 下创建，析构时删除
class TempDirectory {
public:
    TempDirectory() { path[0] = '\0'; }
    ~TempDirectory() { Remove(); }

    // 创建目录，失败返回 false
    bool Create()
    {
        memset(pathBuffer, 0, sizeof(pathBuffer));
        snprintf(pathBuffer, sizeof(pathBuffer), "/tmp/openwrt-mcp-policy-XXXXXX");
        char* created = mkdtemp(pathBuffer);
        if (created == nullptr) {
            return false;
        }
        memset(path, 0, sizeof(path));
        snprintf(path, sizeof(path), "%s", created);
        return true;
    }

    // 拼出目录下某个文件的路径
    void ConfigPath(char* output, size_t outputBytes, const char* fileName) const
    {
        snprintf(output, outputBytes, "%s/%s", path, fileName);
    }

    // 写入配置文件并设权限，失败返回 false；符号链接存在时先删掉它
    bool WriteConfig(const char* content, mode_t mode)
    {
        char configPath[512];
        ConfigPath(configPath, sizeof(configPath), "openwrt-mcp");
        unlink(configPath);
        return WriteFile(configPath, content, mode);
    }

    // 写入指定文件并设权限，失败返回 false
    bool WriteFile(const char* filePath, const char* content, mode_t mode)
    {
        int descriptor = open(filePath, O_WRONLY | O_CREAT | O_TRUNC, mode);
        if (descriptor < 0) {
            return false;
        }
        size_t length = strlen(content);
        ssize_t written = write(descriptor, content, length);
        close(descriptor);
        if (written < 0 || static_cast<size_t>(written) != length) {
            return false;
        }
        return chmod(filePath, mode) == 0;
    }

    // 删除临时目录及其中的配置文件
    void Remove()
    {
        if (path[0] == '\0') {
            return;
        }
        char configPath[512];
        ConfigPath(configPath, sizeof(configPath), "openwrt-mcp");
        char secretPath[512];
        ConfigPath(secretPath, sizeof(secretPath), "secret");
        unlink(configPath);
        unlink(secretPath);
        rmdir(path);
        path[0] = '\0';
    }

    const char* Path() const { return path; }

private:
    char pathBuffer[256];
    char path[256];
};

// 审计捕获上下文
struct AuditCapture {
    char line[512];
    int count;
};

// 记录审计行的写入函数
void CaptureAuditWriter(void* writerContext, const char* line)
{
    AuditCapture* capture = static_cast<AuditCapture*>(writerContext);
    memset(capture->line, 0, sizeof(capture->line));
    if (line != nullptr) {
        size_t length = strlen(line);
        if (length >= sizeof(capture->line)) {
            length = sizeof(capture->line) - 1;
        }
        memcpy(capture->line, line, length);
    }
    ++capture->count;
}

// 准备审计捕获
void ClearCapture(AuditCapture& capture)
{
    capture.count = 0;
    memset(capture.line, 0, sizeof(capture.line));
}

// 测试用工具
const ToolSpec READ_ONLY_SPEC = {
    "system_info", "System Info", "Read only tool", "{\"type\":\"object\"}", RiskLevel::READ_ONLY, nullptr, nullptr,
};
const ToolSpec RECOVERABLE_SPEC = {
    "uci_set", "UCI Set", "Recoverable tool", "{\"type\":\"object\"}", RiskLevel::RECOVERABLE, nullptr, nullptr,
};
const ToolSpec NEEDS_GRANT_SPEC = {
    "service_restart", "Service Restart", "Needs grant tool", "{\"type\":\"object\"}", RiskLevel::NEEDS_GRANT,
    nullptr, nullptr,
};
const ToolSpec DANGEROUS_SPEC = {
    "factory_reset", "Factory Reset", "Dangerous tool", "{\"type\":\"object\"}", RiskLevel::DANGEROUS, nullptr,
    nullptr,
};

// 完整配置文本
const char* const COMPLETE_CONFIG =
    "config server 'main'\n"
    "    option config_version '1'\n"
    "    option enabled '1'\n"
    "    option port '18765'\n"
    "    option bind_address '127.0.0.1'\n"
    "    option token_sha256 '0123456789abcdef0123456789abcdef0123456789abcdef0123456789abcdef'\n"
    "    list allowed_origin 'http://localhost:8080'\n"
    "    list allowed_origin 'https://example.com'\n"
    "    list allowed_host 'localhost'\n"
    "    list allowed_host 'router.local'\n"
    "    list allow_tool 'uci_set'\n"
    "    list allow_tool 'service_restart'\n";

// 只有版本号的配置文本
const char* const MINIMAL_CONFIG =
    "config server 'main'\n"
    "    option config_version '1'\n";

// 带 allow_tool 的配置文本
const char* const ALLOW_TOOL_CONFIG =
    "config server 'main'\n"
    "    option config_version '1'\n"
    "    list allow_tool 'uci_set'\n";
}

TEST_CASE(PolicyLoadCompleteConfig)
{
    TempDirectory directory;
    CHECK(directory.Create());
    CHECK(directory.WriteConfig(COMPLETE_CONFIG, CONFIG_FILE_MODE));

    AuditCapture capture;
    ClearCapture(capture);
    AuditLog log(CaptureAuditWriter, &capture);
    PolicyStore store(directory.Path(), getuid(), log);
    Arena arena(ARENA_CHUNK_BYTES, ARENA_MAX_BYTES);

    CHECK(store.Load(arena).IsOk());

    const ServerConfig& config = store.Config();
    CHECK(config.enabled);
    CHECK_UINT(18765, config.port);
    CHECK_UINT(9, config.bindAddress.length);
    CHECK_TEXT("127.0.0.1", config.bindAddress.data);
    CHECK(config.hasToken);
    CHECK_UINT(0x01, config.tokenHash[0]);
    CHECK_UINT(0x23, config.tokenHash[1]);
    CHECK_UINT(0xef, config.tokenHash[31]);

    CHECK(config.allowedOrigins != nullptr);
    CHECK_UINT(2, config.allowedOrigins->Count());
    CHECK_UINT(21, config.allowedOrigins->At(0).length);
    CHECK_TEXT("http://localhost:8080", config.allowedOrigins->At(0).data);
    CHECK_UINT(19, config.allowedOrigins->At(1).length);
    CHECK_TEXT("https://example.com", config.allowedOrigins->At(1).data);

    CHECK(config.allowedHosts != nullptr);
    CHECK_UINT(2, config.allowedHosts->Count());
    CHECK_UINT(9, config.allowedHosts->At(0).length);
    CHECK_TEXT("localhost", config.allowedHosts->At(0).data);
    CHECK_UINT(12, config.allowedHosts->At(1).length);
    CHECK_TEXT("router.local", config.allowedHosts->At(1).data);

    CHECK(store.IsVisible(READ_ONLY_SPEC));
    CHECK(store.IsVisible(RECOVERABLE_SPEC));
    CHECK(store.IsVisible(NEEDS_GRANT_SPEC));
    CHECK(!store.IsVisible(DANGEROUS_SPEC));

    directory.Remove();
}

TEST_CASE(PolicyLoadDefaults)
{
    TempDirectory directory;
    CHECK(directory.Create());
    CHECK(directory.WriteConfig(MINIMAL_CONFIG, CONFIG_FILE_MODE));

    AuditCapture capture;
    ClearCapture(capture);
    AuditLog log(CaptureAuditWriter, &capture);
    PolicyStore store(directory.Path(), getuid(), log);
    Arena arena(ARENA_CHUNK_BYTES, ARENA_MAX_BYTES);

    CHECK(store.Load(arena).IsOk());

    const ServerConfig& config = store.Config();
    CHECK(!config.enabled);
    CHECK_UINT(8765, config.port);
    CHECK(!config.hasToken);
    CHECK_UINT(0, config.bindAddress.length);
    CHECK(config.allowedOrigins != nullptr);
    CHECK_UINT(0, config.allowedOrigins->Count());
    CHECK(config.allowedHosts != nullptr);
    CHECK_UINT(0, config.allowedHosts->Count());
    CHECK(store.IsVisible(READ_ONLY_SPEC));
    CHECK(!store.IsVisible(RECOVERABLE_SPEC));

    directory.Remove();
}

TEST_CASE(PolicyLoadRejectsRelativeDirectory)
{
    AuditCapture capture;
    ClearCapture(capture);
    AuditLog log(CaptureAuditWriter, &capture);
    PolicyStore store(".", getuid(), log);
    Arena arena(ARENA_CHUNK_BYTES, ARENA_MAX_BYTES);

    Status loadStatus = store.Load(arena);
    CHECK(loadStatus.code == StatusCode::INVALID_ARGUMENT);
    CHECK_TEXT("configuration directory must be an absolute path", loadStatus.message);
    CHECK(!store.IsVisible(READ_ONLY_SPEC));
    CHECK(!store.Config().enabled);
    CHECK_UINT(8765, store.Config().port);
    CHECK(!store.Config().hasToken);
}

TEST_CASE(PolicyLoadRejectsMissingFile)
{
    TempDirectory directory;
    CHECK(directory.Create());

    AuditCapture capture;
    ClearCapture(capture);
    AuditLog log(CaptureAuditWriter, &capture);
    PolicyStore store(directory.Path(), getuid(), log);
    Arena arena(ARENA_CHUNK_BYTES, ARENA_MAX_BYTES);

    Status loadStatus = store.Load(arena);
    CHECK(loadStatus.code == StatusCode::NOT_FOUND);
    CHECK_TEXT("configuration file not found", loadStatus.message);
    CHECK(!store.IsVisible(READ_ONLY_SPEC));

    directory.Remove();
}

TEST_CASE(PolicyLoadRejectsSyntaxError)
{
    TempDirectory directory;
    CHECK(directory.Create());
    CHECK(directory.WriteConfig("config \"bad\n", CONFIG_FILE_MODE));

    AuditCapture capture;
    ClearCapture(capture);
    AuditLog log(CaptureAuditWriter, &capture);
    PolicyStore store(directory.Path(), getuid(), log);
    Arena arena(ARENA_CHUNK_BYTES, ARENA_MAX_BYTES);

    Status loadStatus = store.Load(arena);
    CHECK(loadStatus.code == StatusCode::INVALID_ARGUMENT);
    CHECK_TEXT("configuration file cannot be parsed", loadStatus.message);
    CHECK(!store.IsVisible(READ_ONLY_SPEC));

    directory.Remove();
}

TEST_CASE(PolicyLoadRejectsWrongVersion)
{
    // 没有 config_version
    {
        TempDirectory directory;
        CHECK(directory.Create());
        CHECK(directory.WriteConfig("config server 'main'\n    option enabled '1'\n", CONFIG_FILE_MODE));

        AuditCapture capture;
        ClearCapture(capture);
        AuditLog log(CaptureAuditWriter, &capture);
        PolicyStore store(directory.Path(), getuid(), log);
        Arena arena(ARENA_CHUNK_BYTES, ARENA_MAX_BYTES);

        Status loadStatus = store.Load(arena);
        CHECK(loadStatus.code == StatusCode::INVALID_ARGUMENT);
        CHECK(!store.IsVisible(READ_ONLY_SPEC));
        CHECK(!store.Config().enabled);
        directory.Remove();
    }

    // config_version 为 2
    {
        TempDirectory directory;
        CHECK(directory.Create());
        CHECK(directory.WriteConfig("config server 'main'\n    option config_version '2'\n", CONFIG_FILE_MODE));

        AuditCapture capture;
        ClearCapture(capture);
        AuditLog log(CaptureAuditWriter, &capture);
        PolicyStore store(directory.Path(), getuid(), log);
        Arena arena(ARENA_CHUNK_BYTES, ARENA_MAX_BYTES);

        Status loadStatus = store.Load(arena);
        CHECK(loadStatus.code == StatusCode::INVALID_ARGUMENT);
        CHECK(!store.IsVisible(READ_ONLY_SPEC));
        directory.Remove();
    }

    // 没有 main 节
    {
        TempDirectory directory;
        CHECK(directory.Create());
        CHECK(directory.WriteConfig("config server 'other'\n    option config_version '1'\n", CONFIG_FILE_MODE));

        AuditCapture capture;
        ClearCapture(capture);
        AuditLog log(CaptureAuditWriter, &capture);
        PolicyStore store(directory.Path(), getuid(), log);
        Arena arena(ARENA_CHUNK_BYTES, ARENA_MAX_BYTES);

        Status loadStatus = store.Load(arena);
        CHECK(loadStatus.code == StatusCode::INVALID_ARGUMENT);
        CHECK(!store.IsVisible(READ_ONLY_SPEC));
        directory.Remove();
    }
}

TEST_CASE(PolicyLoadRejectsInvalidPort)
{
    const char* const ports[5] = { "0", "65536", "abc", "+80", " 80" };
    for (size_t index = 0; index < 5; ++index) {
        TempDirectory directory;
        CHECK(directory.Create());
        char content[256];
        memset(content, 0, sizeof(content));
        snprintf(content, sizeof(content),
            "config server 'main'\n    option config_version '1'\n    option port '%s'\n", ports[index]);
        CHECK(directory.WriteConfig(content, CONFIG_FILE_MODE));

        AuditCapture capture;
        ClearCapture(capture);
        AuditLog log(CaptureAuditWriter, &capture);
        PolicyStore store(directory.Path(), getuid(), log);
        Arena arena(ARENA_CHUNK_BYTES, ARENA_MAX_BYTES);

        Status loadStatus = store.Load(arena);
        CHECK(loadStatus.code == StatusCode::INVALID_ARGUMENT);
        CHECK_TEXT("invalid port", loadStatus.message);
        CHECK(!store.IsVisible(READ_ONLY_SPEC));
        CHECK_UINT(8765, store.Config().port);
        directory.Remove();
    }
}

TEST_CASE(PolicyLoadRejectsInvalidToken)
{
    TempDirectory directory;
    CHECK(directory.Create());
    CHECK(directory.WriteConfig(
        "config server 'main'\n    option config_version '1'\n"
        "    option token_sha256 '0123456789abcdef0123456789abcdef0123456789abcdef0123456789abcde'\n",
        CONFIG_FILE_MODE));

    AuditCapture capture;
    ClearCapture(capture);
    AuditLog log(CaptureAuditWriter, &capture);
    PolicyStore store(directory.Path(), getuid(), log);
    Arena arena(ARENA_CHUNK_BYTES, ARENA_MAX_BYTES);

    Status loadStatus = store.Load(arena);
    CHECK(loadStatus.code == StatusCode::INVALID_ARGUMENT);
    CHECK_TEXT("invalid token_sha256", loadStatus.message);
    CHECK(!store.Config().hasToken);
    CHECK(!store.IsVisible(READ_ONLY_SPEC));

    directory.Remove();
}

TEST_CASE(PolicyLoadRejectsUntrustedFile)
{
    // 权限 0620
    {
        TempDirectory directory;
        CHECK(directory.Create());
        CHECK(directory.WriteConfig(MINIMAL_CONFIG, 0620));

        AuditCapture capture;
        ClearCapture(capture);
        AuditLog log(CaptureAuditWriter, &capture);
        PolicyStore store(directory.Path(), getuid(), log);
        Arena arena(ARENA_CHUNK_BYTES, ARENA_MAX_BYTES);

        Status loadStatus = store.Load(arena);
        CHECK(loadStatus.code == StatusCode::PERMISSION_DENIED);
        CHECK_TEXT("configuration file is not owned by root or is writable by others", loadStatus.message);
        CHECK(!store.IsVisible(READ_ONLY_SPEC));
        directory.Remove();
    }

    // 权限 0602
    {
        TempDirectory directory;
        CHECK(directory.Create());
        CHECK(directory.WriteConfig(MINIMAL_CONFIG, 0602));

        AuditCapture capture;
        ClearCapture(capture);
        AuditLog log(CaptureAuditWriter, &capture);
        PolicyStore store(directory.Path(), getuid(), log);
        Arena arena(ARENA_CHUNK_BYTES, ARENA_MAX_BYTES);

        Status loadStatus = store.Load(arena);
        CHECK(loadStatus.code == StatusCode::PERMISSION_DENIED);
        CHECK(!store.IsVisible(READ_ONLY_SPEC));
        directory.Remove();
    }

    // 所有者为 requiredOwner + 1
    {
        TempDirectory directory;
        CHECK(directory.Create());
        CHECK(directory.WriteConfig(MINIMAL_CONFIG, CONFIG_FILE_MODE));

        AuditCapture capture;
        ClearCapture(capture);
        AuditLog log(CaptureAuditWriter, &capture);
        PolicyStore store(directory.Path(), getuid() + 1, log);
        Arena arena(ARENA_CHUNK_BYTES, ARENA_MAX_BYTES);

        Status loadStatus = store.Load(arena);
        CHECK(loadStatus.code == StatusCode::PERMISSION_DENIED);
        CHECK(!store.IsVisible(READ_ONLY_SPEC));
        directory.Remove();
    }
}

TEST_CASE(PolicyLoadRejectsSymlink)
{
    TempDirectory directory;
    CHECK(directory.Create());
    char secretPath[512];
    directory.ConfigPath(secretPath, sizeof(secretPath), "secret");
    CHECK(directory.WriteFile(secretPath, MINIMAL_CONFIG, CONFIG_FILE_MODE));

    // 配置文件本身是一个指向普通文件的符号链接
    char configPath[512];
    directory.ConfigPath(configPath, sizeof(configPath), "openwrt-mcp");
    CHECK(symlink(secretPath, configPath) == 0);

    AuditCapture capture;
    ClearCapture(capture);
    AuditLog log(CaptureAuditWriter, &capture);
    PolicyStore store(directory.Path(), getuid(), log);
    Arena arena(ARENA_CHUNK_BYTES, ARENA_MAX_BYTES);

    Status loadStatus = store.Load(arena);
    CHECK(loadStatus.code == StatusCode::PERMISSION_DENIED);
    CHECK(!store.IsVisible(READ_ONLY_SPEC));

    directory.Remove();
}

TEST_CASE(PolicyReloadAfterCorruptionDeniesEverything)
{
    TempDirectory directory;
    CHECK(directory.Create());
    CHECK(directory.WriteConfig(COMPLETE_CONFIG, CONFIG_FILE_MODE));

    AuditCapture capture;
    ClearCapture(capture);
    AuditLog log(CaptureAuditWriter, &capture);
    PolicyStore store(directory.Path(), getuid(), log);
    Arena arena(ARENA_CHUNK_BYTES, ARENA_MAX_BYTES);
    CHECK(store.Load(arena).IsOk());
    CHECK(store.Config().hasToken);
    CHECK(store.IsVisible(RECOVERABLE_SPEC));

    CHECK(directory.WriteConfig("config \"bad\n", CONFIG_FILE_MODE));
    Status reloadStatus = store.Load(arena);
    CHECK(reloadStatus.code == StatusCode::INVALID_ARGUMENT);
    CHECK(!store.Config().hasToken);
    CHECK(!store.Config().enabled);
    CHECK_UINT(8765, store.Config().port);
    CHECK(!store.IsVisible(READ_ONLY_SPEC));
    CHECK(!store.IsVisible(RECOVERABLE_SPEC));
    CHECK(!store.IsVisible(NEEDS_GRANT_SPEC));
    CHECK(!store.IsVisible(DANGEROUS_SPEC));

    directory.Remove();
}

TEST_CASE(PolicyToolAuthorization)
{
    TempDirectory directory;
    CHECK(directory.Create());
    CHECK(directory.WriteConfig(MINIMAL_CONFIG, CONFIG_FILE_MODE));

    AuditCapture capture;
    ClearCapture(capture);
    AuditLog log(CaptureAuditWriter, &capture);
    PolicyStore store(directory.Path(), getuid(), log);
    Arena arena(ARENA_CHUNK_BYTES, ARENA_MAX_BYTES);
    CHECK(store.Load(arena).IsOk());

    // 没有 allow_tool：只有只读工具可用
    CHECK(store.IsVisible(READ_ONLY_SPEC));
    CHECK(!store.IsVisible(RECOVERABLE_SPEC));
    CHECK(!store.IsVisible(NEEDS_GRANT_SPEC));
    CHECK(!store.IsVisible(DANGEROUS_SPEC));
    Status deniedStatus = store.CheckCall(RECOVERABLE_SPEC);
    CHECK(deniedStatus.code == StatusCode::PERMISSION_DENIED);
    CHECK_TEXT("tool is not allowed on this device", deniedStatus.message);
    CHECK(store.CheckCall(READ_ONLY_SPEC).IsOk());

    // 写入 uci_set 后只有这个工具额外被允许
    CHECK(directory.WriteConfig(ALLOW_TOOL_CONFIG, CONFIG_FILE_MODE));
    CHECK(store.Load(arena).IsOk());
    CHECK(store.IsVisible(READ_ONLY_SPEC));
    CHECK(store.IsVisible(RECOVERABLE_SPEC));
    CHECK(!store.IsVisible(NEEDS_GRANT_SPEC));
    CHECK(!store.IsVisible(DANGEROUS_SPEC));
    CHECK(store.CheckCall(RECOVERABLE_SPEC).IsOk());
    CHECK(store.CheckCall(NEEDS_GRANT_SPEC).code == StatusCode::PERMISSION_DENIED);

    // 星号只是普通文本，不会让任何工具通过
    CHECK(directory.WriteConfig(
        "config server 'main'\n    option config_version '1'\n"
        "    list allow_tool '*'\n",
        CONFIG_FILE_MODE));
    CHECK(store.Load(arena).IsOk());
    CHECK(store.IsVisible(READ_ONLY_SPEC));
    CHECK(!store.IsVisible(RECOVERABLE_SPEC));
    CHECK(!store.IsVisible(NEEDS_GRANT_SPEC));
    CHECK(!store.IsVisible(DANGEROUS_SPEC));

    // 大小写不同的名字不匹配
    CHECK(directory.WriteConfig(
        "config server 'main'\n    option config_version '1'\n"
        "    list allow_tool 'Uci_Set'\n",
        CONFIG_FILE_MODE));
    CHECK(store.Load(arena).IsOk());
    CHECK(store.IsVisible(READ_ONLY_SPEC));
    CHECK(!store.IsVisible(RECOVERABLE_SPEC));

    // 单个文本选项形式也有效
    CHECK(directory.WriteConfig(
        "config server 'main'\n    option config_version '1'\n"
        "    option allow_tool 'uci_set'\n",
        CONFIG_FILE_MODE));
    CHECK(store.Load(arena).IsOk());
    CHECK(store.IsVisible(RECOVERABLE_SPEC));
    CHECK(!store.IsVisible(NEEDS_GRANT_SPEC));

    directory.Remove();
}

TEST_CASE(PolicySaveTokenHash)
{
    TempDirectory directory;
    CHECK(directory.Create());
    CHECK(directory.WriteConfig(COMPLETE_CONFIG, CONFIG_FILE_MODE));
    char configPath[512];
    directory.ConfigPath(configPath, sizeof(configPath), "openwrt-mcp");

    AuditCapture capture;
    ClearCapture(capture);
    AuditLog log(CaptureAuditWriter, &capture);
    PolicyStore store(directory.Path(), getuid(), log);
    Arena arena(ARENA_CHUNK_BYTES, ARENA_MAX_BYTES);

    // 还没有加载时拒绝保存
    uint8_t newHash[Base::SHA256_BYTES];
    for (size_t index = 0; index < Base::SHA256_BYTES; ++index) {
        newHash[index] = static_cast<uint8_t>(0xff - index);
    }
    Status notLoadedStatus = store.SaveTokenHash(newHash);
    CHECK(notLoadedStatus.code == StatusCode::PERMISSION_DENIED);
    CHECK_TEXT("configuration is not loaded", notLoadedStatus.message);

    CHECK(store.Load(arena).IsOk());
    struct stat beforeStatus;
    CHECK(lstat(configPath, &beforeStatus) == 0);
    CHECK_UINT(static_cast<uint64_t>(CONFIG_FILE_MODE), static_cast<uint64_t>(beforeStatus.st_mode & 0777));

    CHECK(store.SaveTokenHash(newHash).IsOk());
    CHECK(store.Config().hasToken);
    CHECK_UINT(0xff, store.Config().tokenHash[0]);
    CHECK_UINT(0xfe, store.Config().tokenHash[1]);

    // 重新加载后摘要一致，其他选项不变，权限仍是 0600
    CHECK(store.Load(arena).IsOk());
    CHECK(store.Config().hasToken);
    CHECK(memcmp(newHash, store.Config().tokenHash, Base::SHA256_BYTES) == 0);
    CHECK(store.Config().enabled);
    CHECK_UINT(18765, store.Config().port);
    CHECK(store.Config().allowedOrigins != nullptr);
    CHECK_UINT(2, store.Config().allowedOrigins->Count());
    CHECK_TEXT("https://example.com", store.Config().allowedOrigins->At(1).data);
    CHECK(store.IsVisible(RECOVERABLE_SPEC));
    struct stat afterStatus;
    CHECK(lstat(configPath, &afterStatus) == 0);
    CHECK_UINT(static_cast<uint64_t>(CONFIG_FILE_MODE), static_cast<uint64_t>(afterStatus.st_mode & 0777));

    directory.Remove();
}

TEST_CASE(PolicyRecordCallWritesOneLine)
{
    TempDirectory directory;
    CHECK(directory.Create());
    CHECK(directory.WriteConfig(MINIMAL_CONFIG, CONFIG_FILE_MODE));

    AuditCapture capture;
    ClearCapture(capture);
    AuditLog log(CaptureAuditWriter, &capture);
    PolicyStore store(directory.Path(), getuid(), log);
    Arena arena(ARENA_CHUNK_BYTES, ARENA_MAX_BYTES);
    CHECK(store.Load(arena).IsOk());

    store.RecordCall(READ_ONLY_SPEC, TextView::FromCString("client-a"), Status::Ok(), 5);
    CHECK_INT(1, capture.count);
    CHECK_TEXT("tool=system_info client=\"client-a\" result=OK duration_ms=5", capture.line);

    Status deniedStatus = store.CheckCall(DANGEROUS_SPEC);
    store.RecordCall(DANGEROUS_SPEC, TextView::FromCString("client-b"), deniedStatus, 1);
    CHECK_INT(2, capture.count);
    CHECK_TEXT("tool=factory_reset client=\"client-b\" result=PERMISSION_DENIED duration_ms=1", capture.line);

    directory.Remove();
}

TEST_CASE(PolicyGrantsFromConfig)
{
    TempDirectory directory;
    CHECK(directory.Create());
    CHECK(directory.WriteConfig(
        "config server 'main'\n"
        "    option config_version '1'\n"
        "    list write_path '/root/dev'\n"
        "    list write_path '/tmp/work'\n"
        "    list run_path '/usr/local/bin'\n"
        "    list allow_service 'dnsmasq'\n"
        "    list allow_service 'dropbear'\n"
        "    list allow_ubus 'system board'\n"
        "    list probe_target 'example.com'\n"
        "    list probe_target '*'\n",
        CONFIG_FILE_MODE));

    AuditCapture capture;
    ClearCapture(capture);
    AuditLog log(CaptureAuditWriter, &capture);
    PolicyStore store(directory.Path(), getuid(), log);
    Arena arena(ARENA_CHUNK_BYTES, ARENA_MAX_BYTES);
    CHECK(store.Load(arena).IsOk());

    // 授权列表的内容与配置一致
    const Policy::ToolGrants& grants = store.Grants();
    CHECK(grants.writePaths != nullptr);
    CHECK_UINT(2, grants.writePaths->Count());
    CHECK_TEXT("/root/dev", grants.writePaths->At(0).data);
    CHECK_TEXT("/tmp/work", grants.writePaths->At(1).data);
    CHECK(grants.runPaths != nullptr);
    CHECK_UINT(1, grants.runPaths->Count());
    CHECK_TEXT("/usr/local/bin", grants.runPaths->At(0).data);
    CHECK(grants.services != nullptr);
    CHECK_UINT(2, grants.services->Count());
    CHECK_TEXT("dnsmasq", grants.services->At(0).data);
    CHECK_TEXT("dropbear", grants.services->At(1).data);
    CHECK(grants.ubusMethods != nullptr);
    CHECK_UINT(1, grants.ubusMethods->Count());
    CHECK_TEXT("system board", grants.ubusMethods->At(0).data);
    CHECK(grants.probeTargets != nullptr);
    CHECK_UINT(2, grants.probeTargets->Count());
    CHECK_TEXT("example.com", grants.probeTargets->At(0).data);
    CHECK_TEXT("*", grants.probeTargets->At(1).data);

    // 已加载时 Guard 返回这个对象本身
    CHECK(store.Guard() == static_cast<Policy::ToolGuard*>(&store));
    CHECK(store.StateDirectory() != nullptr);
    CHECK_TEXT(System::STATE_DIRECTORY, store.StateDirectory());

    // 改动内容写进审计日志
    store.RecordDetail("uci_set", TextView::FromCString("client-a"), TextView::FromCString("network.lan.ipaddr=10.0.0.1"));
    CHECK_INT(1, capture.count);
    CHECK_TEXT("tool=uci_set client=\"client-a\" change=\"network.lan.ipaddr=10.0.0.1\"", capture.line);

    directory.Remove();
}

TEST_CASE(PolicyGrantsEmptyWhenNotConfigured)
{
    TempDirectory directory;
    CHECK(directory.Create());
    CHECK(directory.WriteConfig(MINIMAL_CONFIG, CONFIG_FILE_MODE));

    AuditCapture capture;
    ClearCapture(capture);
    AuditLog log(CaptureAuditWriter, &capture);
    PolicyStore store(directory.Path(), getuid(), log);
    Arena arena(ARENA_CHUNK_BYTES, ARENA_MAX_BYTES);

    // 没有加载时 Guard 为空指针，授权数组为空
    CHECK(store.Guard() == nullptr);
    CHECK(store.Grants().writePaths == nullptr);
    CHECK(store.Grants().runPaths == nullptr);
    CHECK(store.Grants().services == nullptr);
    CHECK(store.Grants().ubusMethods == nullptr);
    CHECK(store.Grants().probeTargets == nullptr);

    CHECK(store.Load(arena).IsOk());
    // 配置里没有写五种列表时都是空数组
    const Policy::ToolGrants& grants = store.Grants();
    CHECK(grants.writePaths != nullptr);
    CHECK_UINT(0, grants.writePaths->Count());
    CHECK(grants.runPaths != nullptr);
    CHECK_UINT(0, grants.runPaths->Count());
    CHECK(grants.services != nullptr);
    CHECK_UINT(0, grants.services->Count());
    CHECK(grants.ubusMethods != nullptr);
    CHECK_UINT(0, grants.ubusMethods->Count());
    CHECK(grants.probeTargets != nullptr);
    CHECK_UINT(0, grants.probeTargets->Count());
    CHECK(store.Guard() != nullptr);

    directory.Remove();
}
