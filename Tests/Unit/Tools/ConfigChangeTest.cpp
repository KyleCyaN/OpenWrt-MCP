#include "Support/TestFramework.h"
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
#include "System/Clock.h"
#include "Tools/ConfigChange.h"
#include "Tools/Tool.h"
#include "Tools/ToolSupport.h"

#include <dirent.h>
#include <errno.h>
#include <fcntl.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/stat.h>
#include <unistd.h>

namespace {

const size_t TEST_ARENA_CHUNK_BYTES = 16384;
const size_t TEST_ARENA_MAX_BYTES = 1048576;
const size_t PATH_BUFFER_BYTES = 512;

class TestToolGuard : public Policy::ToolGuard {
public:
    explicit TestToolGuard(const char* stateDirectory)
        : stateDir(stateDirectory)
    {
        grants.writePaths = nullptr;
        grants.runPaths = nullptr;
        grants.services = nullptr;
        grants.ubusMethods = nullptr;
        grants.probeTargets = nullptr;
        lastDetailLength = 0;
        lastDetail[0] = '\0';
        recordCount = 0;
    }

    const Policy::ToolGrants& Grants() const override
    {
        return grants;
    }

    const char* StateDirectory() const override
    {
        return stateDir;
    }

    void RecordDetail(const char* toolName, Base::TextView clientName, Base::TextView detail) override
    {
        (void)toolName;
        (void)clientName;
        ++recordCount;
        size_t copyLength = detail.length;
        if (copyLength >= sizeof(lastDetail)) {
            copyLength = sizeof(lastDetail) - 1;
        }
        if (copyLength > 0 && detail.data != nullptr) {
            memcpy(lastDetail, detail.data, copyLength);
        }
        lastDetail[copyLength] = '\0';
        lastDetailLength = copyLength;
    }

    Base::TextView LastDetail() const
    {
        return Base::TextView{lastDetail, lastDetailLength};
    }

    size_t RecordCount() const
    {
        return recordCount;
    }

private:
    Policy::ToolGrants grants;
    const char* stateDir;
    char lastDetail[1024];
    size_t lastDetailLength;
    size_t recordCount;
};

struct FakeUbusState {
    size_t callCount;
    char lastObject[64];
    char lastMethod[64];
};

Base::Status FakeUbusCall(
    void* context,
    const char* objectName,
    const char* methodName,
    const char* argumentsJson,
    int timeoutMs,
    Base::TextBuffer& reply)
{
    (void)argumentsJson;
    (void)timeoutMs;
    FakeUbusState* state = static_cast<FakeUbusState*>(context);
    if (state != nullptr) {
        ++state->callCount;
        snprintf(state->lastObject, sizeof(state->lastObject), "%s", objectName != nullptr ? objectName : "");
        snprintf(state->lastMethod, sizeof(state->lastMethod), "%s", methodName != nullptr ? methodName : "");
    }
    if (objectName != nullptr && strcmp(objectName, "session") == 0 &&
        methodName != nullptr && strcmp(methodName, "create") == 0) {
        return reply.Append(Base::TextView::FromCString("{\"ubus_rpc_session\":\"0123456789abcdef0123456789abcdef\"}"));
    }
    return reply.Append(Base::TextView::FromCString("{}"));
}

bool CreateTempDirectory(char (&path)[PATH_BUFFER_BYTES])
{
    const int written = snprintf(path, sizeof(path), "/tmp/openwrt-mcp-XXXXXX");
    if (written < 0 || static_cast<size_t>(written) >= sizeof(path)) {
        return false;
    }
    return mkdtemp(path) != nullptr;
}

bool JoinPath(char (&output)[PATH_BUFFER_BYTES], const char* base, const char* child)
{
    const int written = snprintf(output, sizeof(output), "%s/%s", base, child);
    return written >= 0 && static_cast<size_t>(written) < sizeof(output);
}

bool WriteTextFile(const char* path, const char* content)
{
    int fileDescriptor = open(path, O_WRONLY | O_CREAT | O_TRUNC | O_CLOEXEC, 0644);
    if (fileDescriptor < 0) {
        return false;
    }
    const size_t length = strlen(content);
    size_t offset = 0;
    while (offset < length) {
        const ssize_t written = write(fileDescriptor, content + offset, length - offset);
        if (written < 0) {
            if (errno == EINTR) {
                continue;
            }
            close(fileDescriptor);
            return false;
        }
        offset += static_cast<size_t>(written);
    }
    close(fileDescriptor);
    return true;
}

void RemoveDirectoryTree(const char* path)
{
    DIR* directory = opendir(path);
    if (directory == nullptr) {
        unlink(path);
        return;
    }
    struct dirent* entry = nullptr;
    while ((entry = readdir(directory)) != nullptr) {
        if (strcmp(entry->d_name, ".") == 0 || strcmp(entry->d_name, "..") == 0) {
            continue;
        }
        char childPath[PATH_BUFFER_BYTES];
        if (!JoinPath(childPath, path, entry->d_name)) {
            continue;
        }
        struct stat entryStat;
        if (lstat(childPath, &entryStat) == 0 && S_ISDIR(entryStat.st_mode)) {
            RemoveDirectoryTree(childPath);
        } else {
            unlink(childPath);
        }
    }
    closedir(directory);
    rmdir(path);
}

bool IsDirectoryEmpty(const char* path)
{
    DIR* directory = opendir(path);
    if (directory == nullptr) {
        return false;
    }
    bool empty = true;
    struct dirent* entry = nullptr;
    while ((entry = readdir(directory)) != nullptr) {
        if (strcmp(entry->d_name, ".") != 0 && strcmp(entry->d_name, "..") != 0) {
            empty = false;
            break;
        }
    }
    closedir(directory);
    return empty;
}

bool HasSnapshotFile(const char* snapshotPath, const char* fileName)
{
    char filePath[PATH_BUFFER_BYTES];
    if (!JoinPath(filePath, snapshotPath, fileName)) {
        return false;
    }
    struct stat fileStat;
    return stat(filePath, &fileStat) == 0 && S_ISREG(fileStat.st_mode);
}

struct TestSandbox {
    char root[PATH_BUFFER_BYTES];
    char configDir[PATH_BUFFER_BYTES];
    char pendingDir[PATH_BUFFER_BYTES];
    char snapshotDir[PATH_BUFFER_BYTES];
    char stateDir[PATH_BUFFER_BYTES];
    Platform::UciDirectories directories;

    bool Init()
    {
        if (!CreateTempDirectory(root)) {
            return false;
        }
        if (!JoinPath(configDir, root, "config") ||
            !JoinPath(pendingDir, root, "pending") ||
            !JoinPath(snapshotDir, root, "snapshots") ||
            !JoinPath(stateDir, root, "state")) {
            return false;
        }
        if (mkdir(configDir, 0755) != 0 ||
            mkdir(pendingDir, 0755) != 0 ||
            mkdir(snapshotDir, 0755) != 0 ||
            mkdir(stateDir, 0755) != 0) {
            return false;
        }
        directories.config = configDir;
        directories.pending = pendingDir;
        return true;
    }

    void Cleanup()
    {
        RemoveDirectoryTree(root);
    }
};

}

TEST_CASE(ConfigChangeNullGuardFails)
{
    Base::Arena arena(TEST_ARENA_CHUNK_BYTES, TEST_ARENA_MAX_BYTES);
    Tools::ToolContext context = {arena, Base::TextView::FromCString("test-client"), System::MonotonicMs() + 60000, nullptr};

    Base::Array<Platform::UciEdit> edits(arena);
    Tools::ConfigChangeRequest request = {
        "uci_set",
        &edits,
        nullptr,
        60,
        {nullptr, 0},
        nullptr
    };

    Base::TextBuffer output(arena, 65536);
    Json::JsonWriter writer(output);
    Base::Status status = Tools::RunConfigChange(context, request, writer);
    CHECK(!status.IsOk());
    CHECK_INT(static_cast<int64_t>(Base::StatusCode::PERMISSION_DENIED), static_cast<int64_t>(status.code));
}

TEST_CASE(ConfigChangePreviewReturnsConfirmCodeWithoutSideEffects)
{
    TestSandbox sandbox;
    CHECK(sandbox.Init());

    char wirelessPath[PATH_BUFFER_BYTES];
    CHECK(JoinPath(wirelessPath, sandbox.configDir, "wireless"));
    CHECK(WriteTextFile(wirelessPath, "config wifi-iface 'wifinet0'\n\toption ssid 'OldNet'\n"));

    Base::Arena arena(TEST_ARENA_CHUNK_BYTES, TEST_ARENA_MAX_BYTES);
    TestToolGuard guard(sandbox.stateDir);
    Tools::ToolContext context = {arena, Base::TextView::FromCString("test-client"), System::MonotonicMs() + 60000, &guard};

    Platform::UciOption option = {};
    option.name = Base::TextView::FromCString("ssid");
    Base::TextView newSsid = Base::TextView::FromCString("NewNet");
    option.values = &newSsid;
    option.valueCount = 1;
    option.isList = false;

    Platform::UciEdit edit = {};
    edit.kind = Platform::UciEditKind::SET;
    edit.config = Base::TextView::FromCString("wireless");
    edit.section = Base::TextView::FromCString("wifinet0");
    edit.options = &option;
    edit.optionCount = 1;

    Base::Array<Platform::UciEdit> edits(arena);
    CHECK(edits.Push(edit).IsOk());

    FakeUbusState ubusState = {};
    Tools::ConfigChangeEnvironment env = {&sandbox.directories, sandbox.snapshotDir, FakeUbusCall, &ubusState};
    Tools::ConfigChangeRequest request = {"uci_set", &edits, nullptr, 60, {nullptr, 0}, &env};

    Base::TextBuffer output(arena, 65536);
    Json::JsonWriter writer(output);
    Base::Status status = Tools::RunConfigChange(context, request, writer);
    CHECK(status.IsOk());
    CHECK(writer.Finish().IsOk());

    CHECK_UINT(0, ubusState.callCount);
    CHECK(IsDirectoryEmpty(sandbox.snapshotDir));
    CHECK_UINT(0, guard.RecordCount());

    Json::JsonDocument doc;
    CHECK(doc.Parse(output.View()).IsOk());
    Json::JsonValue root = doc.Root();
    bool applied = true;
    Json::JsonValue appliedVal;
    CHECK(root.FindMember("applied", appliedVal));
    CHECK(appliedVal.GetBool(applied));
    CHECK(!applied);

    Json::JsonValue confirmCodeVal;
    Base::TextView confirmCode = {nullptr, 0};
    CHECK(root.FindMember("confirmCode", confirmCodeVal));
    CHECK(confirmCodeVal.GetText(confirmCode));
    CHECK(confirmCode.length > 0);

    Json::JsonValue changesVal;
    CHECK(root.FindMember("changes", changesVal));
    CHECK_UINT(1, changesVal.ItemCount());

    sandbox.Cleanup();
}

TEST_CASE(ConfigChangeConfirmedAppliesAndCreatesSnapshot)
{
    TestSandbox sandbox;
    CHECK(sandbox.Init());

    char wirelessPath[PATH_BUFFER_BYTES];
    CHECK(JoinPath(wirelessPath, sandbox.configDir, "wireless"));
    CHECK(WriteTextFile(wirelessPath, "config wifi-iface 'wifinet0'\n\toption ssid 'OldNet'\n"));

    Base::Arena arena(TEST_ARENA_CHUNK_BYTES, TEST_ARENA_MAX_BYTES);
    TestToolGuard guard(sandbox.stateDir);

    Platform::UciOption option = {};
    option.name = Base::TextView::FromCString("ssid");
    Base::TextView newSsid = Base::TextView::FromCString("NewNet");
    option.values = &newSsid;
    option.valueCount = 1;
    option.isList = false;

    Platform::UciEdit edit = {};
    edit.kind = Platform::UciEditKind::SET;
    edit.config = Base::TextView::FromCString("wireless");
    edit.section = Base::TextView::FromCString("wifinet0");
    edit.options = &option;
    edit.optionCount = 1;

    Base::Array<Platform::UciEdit> edits(arena);
    CHECK(edits.Push(edit).IsOk());

    FakeUbusState ubusState = {};
    Tools::ConfigChangeEnvironment env = {&sandbox.directories, sandbox.snapshotDir, FakeUbusCall, &ubusState};

    Tools::ToolContext context1 = {arena, Base::TextView::FromCString("test-client"), System::MonotonicMs() + 60000, &guard};
    Tools::ConfigChangeRequest request1 = {"uci_set", &edits, nullptr, 60, {nullptr, 0}, &env};
    Base::TextBuffer output1(arena, 65536);
    Json::JsonWriter writer1(output1);
    CHECK(Tools::RunConfigChange(context1, request1, writer1).IsOk());
    CHECK(writer1.Finish().IsOk());

    Json::JsonDocument doc1;
    CHECK(doc1.Parse(output1.View()).IsOk());
    Json::JsonValue confirmCodeVal;
    Base::TextView confirmCode = {nullptr, 0};
    CHECK(doc1.Root().FindMember("confirmCode", confirmCodeVal));
    CHECK(confirmCodeVal.GetText(confirmCode));

    Tools::ToolContext context2 = {arena, Base::TextView::FromCString("test-client"), System::MonotonicMs() + 60000, &guard};
    Tools::ConfigChangeRequest request2 = {"uci_set", &edits, nullptr, 60, confirmCode, &env};
    Base::TextBuffer output2(arena, 65536);
    Json::JsonWriter writer2(output2);
    CHECK(Tools::RunConfigChange(context2, request2, writer2).IsOk());
    CHECK(writer2.Finish().IsOk());

    CHECK(ubusState.callCount > 0);
    CHECK_UINT(1, guard.RecordCount());

    Json::JsonDocument doc2;
    CHECK(doc2.Parse(output2.View()).IsOk());
    Json::JsonValue root2 = doc2.Root();

    bool applied = false;
    Json::JsonValue appliedVal;
    CHECK(root2.FindMember("applied", appliedVal));
    CHECK(appliedVal.GetBool(applied));
    CHECK(applied);

    Base::TextView handle = {nullptr, 0};
    Json::JsonValue handleVal;
    CHECK(root2.FindMember("handle", handleVal));
    CHECK(handleVal.GetText(handle));
    CHECK(handle.length > 0);

    Base::TextView snapshotPath = {nullptr, 0};
    Json::JsonValue snapshotVal;
    CHECK(root2.FindMember("snapshot", snapshotVal));
    CHECK(snapshotVal.GetText(snapshotPath));
    CHECK(snapshotPath.length > 0);

    const char* snapshotCString = Tools::CopyCString(arena, snapshotPath);
    CHECK(snapshotCString != nullptr);
    if (snapshotCString == nullptr) {
        sandbox.Cleanup();
        return;
    }
    CHECK(HasSnapshotFile(snapshotCString, "wireless"));

    sandbox.Cleanup();
}

TEST_CASE(ConfigChangeReusingConfirmCodeFails)
{
    TestSandbox sandbox;
    CHECK(sandbox.Init());

    char wirelessPath[PATH_BUFFER_BYTES];
    CHECK(JoinPath(wirelessPath, sandbox.configDir, "wireless"));
    CHECK(WriteTextFile(wirelessPath, "config wifi-iface 'wifinet0'\n\toption ssid 'OldNet'\n"));

    Base::Arena arena(TEST_ARENA_CHUNK_BYTES, TEST_ARENA_MAX_BYTES);
    TestToolGuard guard(sandbox.stateDir);

    Platform::UciOption option = {};
    option.name = Base::TextView::FromCString("ssid");
    Base::TextView newSsid = Base::TextView::FromCString("NewNet");
    option.values = &newSsid;
    option.valueCount = 1;
    option.isList = false;

    Platform::UciEdit edit = {};
    edit.kind = Platform::UciEditKind::SET;
    edit.config = Base::TextView::FromCString("wireless");
    edit.section = Base::TextView::FromCString("wifinet0");
    edit.options = &option;
    edit.optionCount = 1;

    Base::Array<Platform::UciEdit> edits(arena);
    CHECK(edits.Push(edit).IsOk());

    FakeUbusState ubusState = {};
    Tools::ConfigChangeEnvironment env = {&sandbox.directories, sandbox.snapshotDir, FakeUbusCall, &ubusState};

    Tools::ToolContext context1 = {arena, Base::TextView::FromCString("test-client"), System::MonotonicMs() + 60000, &guard};
    Tools::ConfigChangeRequest request1 = {"uci_set", &edits, nullptr, 60, {nullptr, 0}, &env};
    Base::TextBuffer output1(arena, 65536);
    Json::JsonWriter writer1(output1);
    CHECK(Tools::RunConfigChange(context1, request1, writer1).IsOk());
    CHECK(writer1.Finish().IsOk());

    Json::JsonDocument doc1;
    CHECK(doc1.Parse(output1.View()).IsOk());
    Json::JsonValue confirmCodeVal;
    Base::TextView confirmCode = {nullptr, 0};
    CHECK(doc1.Root().FindMember("confirmCode", confirmCodeVal));
    CHECK(confirmCodeVal.GetText(confirmCode));

    Tools::ToolContext context2 = {arena, Base::TextView::FromCString("test-client"), System::MonotonicMs() + 60000, &guard};
    Tools::ConfigChangeRequest request2 = {"uci_set", &edits, nullptr, 60, confirmCode, &env};
    Base::TextBuffer output2(arena, 65536);
    Json::JsonWriter writer2(output2);
    CHECK(Tools::RunConfigChange(context2, request2, writer2).IsOk());
    CHECK(writer2.Finish().IsOk());

    Tools::ToolContext context3 = {arena, Base::TextView::FromCString("test-client"), System::MonotonicMs() + 60000, &guard};
    Tools::ConfigChangeRequest request3 = {"uci_set", &edits, nullptr, 60, confirmCode, &env};
    Base::TextBuffer output3(arena, 65536);
    Json::JsonWriter writer3(output3);
    Base::Status status3 = Tools::RunConfigChange(context3, request3, writer3);
    CHECK(!status3.IsOk());
    CHECK_INT(static_cast<int64_t>(Base::StatusCode::PERMISSION_DENIED), static_cast<int64_t>(status3.code));

    sandbox.Cleanup();
}

TEST_CASE(ConfigChangeDifferentRollbackSecondsFails)
{
    TestSandbox sandbox;
    CHECK(sandbox.Init());

    char wirelessPath[PATH_BUFFER_BYTES];
    CHECK(JoinPath(wirelessPath, sandbox.configDir, "wireless"));
    CHECK(WriteTextFile(wirelessPath, "config wifi-iface 'wifinet0'\n\toption ssid 'OldNet'\n"));

    Base::Arena arena(TEST_ARENA_CHUNK_BYTES, TEST_ARENA_MAX_BYTES);
    TestToolGuard guard(sandbox.stateDir);

    Platform::UciOption option = {};
    option.name = Base::TextView::FromCString("ssid");
    Base::TextView newSsid = Base::TextView::FromCString("NewNet");
    option.values = &newSsid;
    option.valueCount = 1;
    option.isList = false;

    Platform::UciEdit edit = {};
    edit.kind = Platform::UciEditKind::SET;
    edit.config = Base::TextView::FromCString("wireless");
    edit.section = Base::TextView::FromCString("wifinet0");
    edit.options = &option;
    edit.optionCount = 1;

    Base::Array<Platform::UciEdit> edits(arena);
    CHECK(edits.Push(edit).IsOk());

    FakeUbusState ubusState = {};
    Tools::ConfigChangeEnvironment env = {&sandbox.directories, sandbox.snapshotDir, FakeUbusCall, &ubusState};

    Tools::ToolContext context1 = {arena, Base::TextView::FromCString("test-client"), System::MonotonicMs() + 60000, &guard};
    Tools::ConfigChangeRequest request1 = {"uci_set", &edits, nullptr, 60, {nullptr, 0}, &env};
    Base::TextBuffer output1(arena, 65536);
    Json::JsonWriter writer1(output1);
    CHECK(Tools::RunConfigChange(context1, request1, writer1).IsOk());
    CHECK(writer1.Finish().IsOk());

    Json::JsonDocument doc1;
    CHECK(doc1.Parse(output1.View()).IsOk());
    Json::JsonValue confirmCodeVal;
    Base::TextView confirmCode = {nullptr, 0};
    CHECK(doc1.Root().FindMember("confirmCode", confirmCodeVal));
    CHECK(confirmCodeVal.GetText(confirmCode));

    Tools::ToolContext context2 = {arena, Base::TextView::FromCString("test-client"), System::MonotonicMs() + 60000, &guard};
    Tools::ConfigChangeRequest request2 = {"uci_set", &edits, nullptr, 90, confirmCode, &env};
    Base::TextBuffer output2(arena, 65536);
    Json::JsonWriter writer2(output2);
    Base::Status status2 = Tools::RunConfigChange(context2, request2, writer2);
    CHECK(!status2.IsOk());
    CHECK_INT(static_cast<int64_t>(Base::StatusCode::PERMISSION_DENIED), static_cast<int64_t>(status2.code));
    CHECK_UINT(0, ubusState.callCount);

    sandbox.Cleanup();
}

TEST_CASE(ConfigChangeModifiedConfigBetweenCallsFails)
{
    TestSandbox sandbox;
    CHECK(sandbox.Init());

    char wirelessPath[PATH_BUFFER_BYTES];
    CHECK(JoinPath(wirelessPath, sandbox.configDir, "wireless"));
    CHECK(WriteTextFile(wirelessPath, "config wifi-iface 'wifinet0'\n\toption ssid 'OldNet'\n"));

    Base::Arena arena(TEST_ARENA_CHUNK_BYTES, TEST_ARENA_MAX_BYTES);
    TestToolGuard guard(sandbox.stateDir);

    Platform::UciOption option = {};
    option.name = Base::TextView::FromCString("ssid");
    Base::TextView newSsid = Base::TextView::FromCString("NewNet");
    option.values = &newSsid;
    option.valueCount = 1;
    option.isList = false;

    Platform::UciEdit edit = {};
    edit.kind = Platform::UciEditKind::SET;
    edit.config = Base::TextView::FromCString("wireless");
    edit.section = Base::TextView::FromCString("wifinet0");
    edit.options = &option;
    edit.optionCount = 1;

    Base::Array<Platform::UciEdit> edits(arena);
    CHECK(edits.Push(edit).IsOk());

    FakeUbusState ubusState = {};
    Tools::ConfigChangeEnvironment env = {&sandbox.directories, sandbox.snapshotDir, FakeUbusCall, &ubusState};

    Tools::ToolContext context1 = {arena, Base::TextView::FromCString("test-client"), System::MonotonicMs() + 60000, &guard};
    Tools::ConfigChangeRequest request1 = {"uci_set", &edits, nullptr, 60, {nullptr, 0}, &env};
    Base::TextBuffer output1(arena, 65536);
    Json::JsonWriter writer1(output1);
    CHECK(Tools::RunConfigChange(context1, request1, writer1).IsOk());
    CHECK(writer1.Finish().IsOk());

    Json::JsonDocument doc1;
    CHECK(doc1.Parse(output1.View()).IsOk());
    Json::JsonValue confirmCodeVal;
    Base::TextView confirmCode = {nullptr, 0};
    CHECK(doc1.Root().FindMember("confirmCode", confirmCodeVal));
    CHECK(confirmCodeVal.GetText(confirmCode));

    CHECK(WriteTextFile(wirelessPath, "config wifi-iface 'wifinet0'\n\toption ssid 'ChangedNet'\n"));

    Tools::ToolContext context2 = {arena, Base::TextView::FromCString("test-client"), System::MonotonicMs() + 60000, &guard};
    Tools::ConfigChangeRequest request2 = {"uci_set", &edits, nullptr, 60, confirmCode, &env};
    Base::TextBuffer output2(arena, 65536);
    Json::JsonWriter writer2(output2);
    Base::Status status2 = Tools::RunConfigChange(context2, request2, writer2);
    CHECK(!status2.IsOk());
    CHECK_INT(static_cast<int64_t>(Base::StatusCode::PERMISSION_DENIED), static_cast<int64_t>(status2.code));
    CHECK_UINT(0, ubusState.callCount);

    sandbox.Cleanup();
}

TEST_CASE(ConfigChangeSnapshotFailureSkipsUbus)
{
    TestSandbox sandbox;
    CHECK(sandbox.Init());

    char wirelessPath[PATH_BUFFER_BYTES];
    CHECK(JoinPath(wirelessPath, sandbox.configDir, "wireless"));
    CHECK(WriteTextFile(wirelessPath, "config wifi-iface 'wifinet0'\n\toption ssid 'OldNet'\n"));

    char badSnapshotFile[PATH_BUFFER_BYTES];
    CHECK(JoinPath(badSnapshotFile, sandbox.root, "not-a-directory"));
    CHECK(WriteTextFile(badSnapshotFile, "file"));

    Base::Arena arena(TEST_ARENA_CHUNK_BYTES, TEST_ARENA_MAX_BYTES);
    TestToolGuard guard(sandbox.stateDir);

    Platform::UciOption option = {};
    option.name = Base::TextView::FromCString("ssid");
    Base::TextView newSsid = Base::TextView::FromCString("NewNet");
    option.values = &newSsid;
    option.valueCount = 1;
    option.isList = false;

    Platform::UciEdit edit = {};
    edit.kind = Platform::UciEditKind::SET;
    edit.config = Base::TextView::FromCString("wireless");
    edit.section = Base::TextView::FromCString("wifinet0");
    edit.options = &option;
    edit.optionCount = 1;

    Base::Array<Platform::UciEdit> edits(arena);
    CHECK(edits.Push(edit).IsOk());

    FakeUbusState ubusState = {};
    Tools::ConfigChangeEnvironment env = {&sandbox.directories, badSnapshotFile, FakeUbusCall, &ubusState};

    Tools::ToolContext context1 = {arena, Base::TextView::FromCString("test-client"), System::MonotonicMs() + 60000, &guard};
    Tools::ConfigChangeRequest request1 = {"uci_set", &edits, nullptr, 60, {nullptr, 0}, &env};
    Base::TextBuffer output1(arena, 65536);
    Json::JsonWriter writer1(output1);
    CHECK(Tools::RunConfigChange(context1, request1, writer1).IsOk());
    CHECK(writer1.Finish().IsOk());

    Json::JsonDocument doc1;
    CHECK(doc1.Parse(output1.View()).IsOk());
    Json::JsonValue confirmCodeVal;
    Base::TextView confirmCode = {nullptr, 0};
    CHECK(doc1.Root().FindMember("confirmCode", confirmCodeVal));
    CHECK(confirmCodeVal.GetText(confirmCode));

    Tools::ToolContext context2 = {arena, Base::TextView::FromCString("test-client"), System::MonotonicMs() + 60000, &guard};
    Tools::ConfigChangeRequest request2 = {"uci_set", &edits, nullptr, 60, confirmCode, &env};
    Base::TextBuffer output2(arena, 65536);
    Json::JsonWriter writer2(output2);
    Base::Status status2 = Tools::RunConfigChange(context2, request2, writer2);
    CHECK(!status2.IsOk());
    CHECK_UINT(0, ubusState.callCount);

    sandbox.Cleanup();
}

TEST_CASE(ConfigChangeRedactsSecretKeyInResultAndAudit)
{
    TestSandbox sandbox;
    CHECK(sandbox.Init());

    char wirelessPath[PATH_BUFFER_BYTES];
    CHECK(JoinPath(wirelessPath, sandbox.configDir, "wireless"));
    CHECK(WriteTextFile(wirelessPath, "config wifi-iface 'wifinet0'\n\toption key 'OldSecretValue123'\n"));

    Base::Arena arena(TEST_ARENA_CHUNK_BYTES, TEST_ARENA_MAX_BYTES);
    TestToolGuard guard(sandbox.stateDir);

    Platform::UciOption option = {};
    option.name = Base::TextView::FromCString("key");
    Base::TextView newKey = Base::TextView::FromCString("FakeSecretValue456");
    option.values = &newKey;
    option.valueCount = 1;
    option.isList = false;

    Platform::UciEdit edit = {};
    edit.kind = Platform::UciEditKind::SET;
    edit.config = Base::TextView::FromCString("wireless");
    edit.section = Base::TextView::FromCString("wifinet0");
    edit.options = &option;
    edit.optionCount = 1;

    Base::Array<Platform::UciEdit> edits(arena);
    CHECK(edits.Push(edit).IsOk());

    FakeUbusState ubusState = {};
    Tools::ConfigChangeEnvironment env = {&sandbox.directories, sandbox.snapshotDir, FakeUbusCall, &ubusState};

    Tools::ToolContext context1 = {arena, Base::TextView::FromCString("test-client"), System::MonotonicMs() + 60000, &guard};
    Tools::ConfigChangeRequest request1 = {"uci_set", &edits, nullptr, 60, {nullptr, 0}, &env};
    Base::TextBuffer output1(arena, 65536);
    Json::JsonWriter writer1(output1);
    CHECK(Tools::RunConfigChange(context1, request1, writer1).IsOk());
    CHECK(writer1.Finish().IsOk());

    size_t foundPos = 0;
    Base::TextView secretView = Base::TextView::FromCString("FakeSecretValue456");
    CHECK(!output1.View().Find(secretView, foundPos));

    Json::JsonDocument doc1;
    CHECK(doc1.Parse(output1.View()).IsOk());
    Json::JsonValue confirmCodeVal;
    Base::TextView confirmCode = {nullptr, 0};
    CHECK(doc1.Root().FindMember("confirmCode", confirmCodeVal));
    CHECK(confirmCodeVal.GetText(confirmCode));

    Tools::ToolContext context2 = {arena, Base::TextView::FromCString("test-client"), System::MonotonicMs() + 60000, &guard};
    Tools::ConfigChangeRequest request2 = {"uci_set", &edits, nullptr, 60, confirmCode, &env};
    Base::TextBuffer output2(arena, 65536);
    Json::JsonWriter writer2(output2);
    CHECK(Tools::RunConfigChange(context2, request2, writer2).IsOk());
    CHECK(writer2.Finish().IsOk());

    CHECK(!output2.View().Find(secretView, foundPos));
    CHECK(!guard.LastDetail().Find(secretView, foundPos));

    sandbox.Cleanup();
}

TEST_CASE(ConfigChangeReadArgumentsValidation)
{
    Base::Arena arena(TEST_ARENA_CHUNK_BYTES, TEST_ARENA_MAX_BYTES);

    {
        Json::JsonDocument doc;
        CHECK(doc.Parse(Base::TextView::FromCString("{}")).IsOk());
        Tools::ToolArguments args(arena, doc.Root());
        int rollbackSeconds = 0;
        Base::TextView confirmCode = {nullptr, 0};
        CHECK(Tools::ReadConfigChangeArguments(args, rollbackSeconds, confirmCode).IsOk());
        CHECK_INT(60, rollbackSeconds);
        CHECK_UINT(0, confirmCode.length);
    }

    {
        Json::JsonDocument doc;
        CHECK(doc.Parse(Base::TextView::FromCString("{\"rollback_seconds\":29}")).IsOk());
        Tools::ToolArguments args(arena, doc.Root());
        int rollbackSeconds = 0;
        Base::TextView confirmCode = {nullptr, 0};
        Base::Status status = Tools::ReadConfigChangeArguments(args, rollbackSeconds, confirmCode);
        CHECK(!status.IsOk());
        CHECK_INT(static_cast<int64_t>(Base::StatusCode::INVALID_ARGUMENT), static_cast<int64_t>(status.code));
    }

    {
        Json::JsonDocument doc;
        CHECK(doc.Parse(Base::TextView::FromCString("{\"rollback_seconds\":601}")).IsOk());
        Tools::ToolArguments args(arena, doc.Root());
        int rollbackSeconds = 0;
        Base::TextView confirmCode = {nullptr, 0};
        Base::Status status = Tools::ReadConfigChangeArguments(args, rollbackSeconds, confirmCode);
        CHECK(!status.IsOk());
        CHECK_INT(static_cast<int64_t>(Base::StatusCode::INVALID_ARGUMENT), static_cast<int64_t>(status.code));
    }
}
