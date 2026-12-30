// UciRollback 单元测试：改动校验、前后对比、确认码绑定摘要，以及用假的 ubus 调用测试应用与回滚。
// SPDX-License-Identifier: GPL-3.0-only

#include "Support/TestFramework.h"

#include "Base/Arena.h"
#include "Base/Array.h"
#include "Base/Status.h"
#include "Base/TextBuffer.h"
#include "Base/TextView.h"
#include "Platform/UciRollback.h"
#include "Platform/UciStore.h"
#include "System/Clock.h"
#include "System/StateFile.h"

#include <dirent.h>
#include <fcntl.h>
#include <inttypes.h>
#include <stddef.h>
#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/stat.h>
#include <unistd.h>

namespace {

// 假 ubus 预设的失败条数上限
const size_t MAX_FAKE_FAILURES = 8;

// 预设的一次失败：第 callIndex 次调用返回 code
struct FakeFailure {
    // 从 0 开始的调用序号
    size_t callIndex;
    // 返回的错误码
    Base::StatusCode code;
};

// 假 ubus 的状态，测试是单线程的，放在匿名命名空间的全局变量里
struct FakeUbusState {
    // 调用记录
    Base::TextBuffer* log;
    // 预设的失败列表
    FakeFailure failures[MAX_FAKE_FAILURES];
    // 预设的失败个数
    size_t failureCount;
    // 已调用的次数
    size_t callCount;
    // create 返回的会话编号
    char session[33];
    // 第几次调用时睡眠到期限之后，小于 0 表示不睡
    int sleepCallIndex;
    // 睡眠到的单调时刻
    int64_t sleepUntilMs;
};

// 假 ubus 状态
FakeUbusState fakeUbus;

// 假 ubus 的调用函数：记录每次调用，按需要返回错误或会话编号
Base::Status FakeCall(void* context, const char* objectName, const char* methodName, const char* argumentsJson,
    int timeoutMs, Base::TextBuffer& reply)
{
    (void)context;
    (void)timeoutMs;
    const size_t index = fakeUbus.callCount;
    fakeUbus.callCount += 1;
    if (fakeUbus.log != nullptr) {
        // 记录失败不影响测试结果
        (void)fakeUbus.log->Append(Base::TextView::FromCString(objectName));
        (void)fakeUbus.log->Append(Base::TextView::FromCString(" "));
        (void)fakeUbus.log->Append(Base::TextView::FromCString(methodName));
        (void)fakeUbus.log->Append(Base::TextView::FromCString(" "));
        if (argumentsJson != nullptr) {
            (void)fakeUbus.log->Append(Base::TextView::FromCString(argumentsJson));
        }
        (void)fakeUbus.log->Append(Base::TextView::FromCString("\n"));
    }
    for (size_t failure = 0; failure < fakeUbus.failureCount; ++failure) {
        if (fakeUbus.failures[failure].callIndex == index) {
            return Base::Status::Fail(fakeUbus.failures[failure].code, "fake failure");
        }
    }
    if (fakeUbus.sleepCallIndex >= 0 && static_cast<size_t>(fakeUbus.sleepCallIndex) == index) {
        // 睡到指定时刻之后再返回，模拟这次调用用完期限
        while (System::MonotonicMs() < fakeUbus.sleepUntilMs) {
            usleep(2000);
        }
    }
    if (strcmp(objectName, "session") == 0 && strcmp(methodName, "create") == 0) {
        char text[128];
        const int written = snprintf(text, sizeof(text), "{\"ubus_rpc_session\":\"%s\"}", fakeUbus.session);
        if (written > 0 && static_cast<size_t>(written) < sizeof(text)) {
            (void)reply.Append(Base::TextView::FromCString(text));
        }
    }
    return Base::Status::Ok();
}

// 重置假状态
void ResetFake()
{
    fakeUbus.log = nullptr;
    fakeUbus.failureCount = 0;
    fakeUbus.callCount = 0;
    memcpy(fakeUbus.session, "0123456789abcdef0123456789abcdef", 33);
    fakeUbus.sleepCallIndex = -1;
    fakeUbus.sleepUntilMs = 0;
}

// 让指定序号的调用失败
void FailCall(size_t callIndex, Base::StatusCode code)
{
    if (fakeUbus.failureCount < MAX_FAKE_FAILURES) {
        fakeUbus.failures[fakeUbus.failureCount].callIndex = callIndex;
        fakeUbus.failures[fakeUbus.failureCount].code = code;
        fakeUbus.failureCount += 1;
    }
}

// 建一个以 /tmp/openwrt-mcp- 开头的临时目录
bool MakeTempDirectory(char* output, size_t outputBytes)
{
    char templatePath[] = "/tmp/openwrt-mcp-XXXXXX";
    char* created = mkdtemp(templatePath);
    if (created == nullptr) {
        return false;
    }
    const int written = snprintf(output, outputBytes, "%s", created);
    return written > 0 && static_cast<size_t>(written) < outputBytes;
}

// 写一个文件，覆盖原内容
bool WriteFile(const char* path, const char* content)
{
    const int descriptor = open(path, O_CREAT | O_WRONLY | O_TRUNC, 0600);
    if (descriptor < 0) {
        return false;
    }
    const size_t length = strlen(content);
    const ssize_t written = write(descriptor, content, length);
    close(descriptor);
    return written == static_cast<ssize_t>(length);
}

// 拼 "目录/文件名" 路径
bool BuildPath(char* output, size_t outputBytes, const char* directory, const char* name)
{
    const int written = snprintf(output, outputBytes, "%s/%s", directory, name);
    return written > 0 && static_cast<size_t>(written) < outputBytes;
}

// 文本视图是否等于给定的常量
bool ViewEquals(Base::TextView view, const char* text)
{
    return view.Equals(Base::TextView::FromCString(text));
}

// 递归删除目录及其中全部内容
void RemoveDirectory(const char* directory)
{
    DIR* stream = opendir(directory);
    if (stream != nullptr) {
        struct dirent* entry = nullptr;
        while ((entry = readdir(stream)) != nullptr) {
            if (strcmp(entry->d_name, ".") == 0 || strcmp(entry->d_name, "..") == 0) {
                continue;
            }
            char child[1024];
            if (!BuildPath(child, sizeof(child), directory, entry->d_name)) {
                continue;
            }
            struct stat childStatus;
            if (lstat(child, &childStatus) == 0 && S_ISDIR(childStatus.st_mode)) {
                RemoveDirectory(child);
            } else {
                unlink(child);
            }
        }
        closedir(stream);
    }
    rmdir(directory);
}

// 文本是否出现在日志里；log 为空时返回 false
bool LogWasCalled(Base::TextBuffer* log, const char* objectName, const char* methodName)
{
    if (log == nullptr || log->View().data == nullptr) {
        return false;
    }
    const Base::TextView view = log->View();
    size_t position = 0;
    while (position < view.length) {
        size_t lineEnd = position;
        while (lineEnd < view.length && view.data[lineEnd] != '\n') {
            ++lineEnd;
        }
        const Base::TextView line = view.Slice(position, lineEnd - position);
        if (line.StartsWith(Base::TextView::FromCString(objectName)) && line.length > strlen(objectName)
            && line.data[strlen(objectName)] == ' '
            && line.Slice(strlen(objectName) + 1, strlen(methodName))
                .Equals(Base::TextView::FromCString(methodName))) {
            return true;
        }
        position = lineEnd + 1;
    }
    return false;
}

// 日志里每次 objectName methodName 调用的参数是否都含有 session 文本；没有这样的调用时返回 false
bool EveryCallHasSession(Base::TextBuffer* log, const char* objectName, const char* methodName, const char* session)
{
    if (log == nullptr || log->View().data == nullptr) {
        return false;
    }
    const Base::TextView view = log->View();
    const size_t objectLength = strlen(objectName);
    const size_t methodLength = strlen(methodName);
    const Base::TextView sessionView = Base::TextView::FromCString(session);
    size_t position = 0;
    size_t matched = 0;
    while (position < view.length) {
        size_t lineEnd = position;
        while (lineEnd < view.length && view.data[lineEnd] != '\n') {
            ++lineEnd;
        }
        const Base::TextView line = view.Slice(position, lineEnd - position);
        if (line.StartsWith(Base::TextView::FromCString(objectName)) && line.length > objectLength
            && line.data[objectLength] == ' '
            && line.Slice(objectLength + 1, methodLength).Equals(Base::TextView::FromCString(methodName))) {
            matched += 1;
            size_t found = 0;
            if (!line.Find(sessionView, found)) {
                return false;
            }
        }
        position = lineEnd + 1;
    }
    return matched > 0;
}

// 一个改动使用的选项缓冲：名字和值数组都放在这里，调用者用完保持有效
struct EditBuffers {
    // 最多两个选项
    Base::TextView names[2];
    Base::TextView values[4];
    // 选项数组
    Platform::UciOption options[2];
};

// 构造一条 SET 单个普通选项的改动
Platform::UciEdit MakeSetEdit(EditBuffers& buffers, const char* config, const char* section, const char* option,
    const char* value)
{
    buffers.names[0] = Base::TextView::FromCString(option);
    buffers.values[0] = Base::TextView::FromCString(value);
    buffers.options[0].name = buffers.names[0];
    buffers.options[0].values = &buffers.values[0];
    buffers.options[0].valueCount = 1;
    buffers.options[0].isList = false;
    Platform::UciEdit edit;
    edit.kind = Platform::UciEditKind::SET;
    edit.config = Base::TextView::FromCString(config);
    edit.section = Base::TextView::FromCString(section);
    edit.type = Base::TextView::FromCString("");
    edit.options = buffers.options;
    edit.optionCount = 1;
    return edit;
}

// 构造一条删除整节的改动：optionCount 为 0
Platform::UciEdit MakeRemoveSectionEdit(const char* config, const char* section)
{
    Platform::UciEdit edit;
    edit.kind = Platform::UciEditKind::REMOVE;
    edit.config = Base::TextView::FromCString(config);
    edit.section = Base::TextView::FromCString(section);
    edit.type = Base::TextView::FromCString("");
    edit.options = nullptr;
    edit.optionCount = 0;
    return edit;
}

// 构造一条新增节的改动
Platform::UciEdit MakeAddEdit(const char* config, const char* section, const char* type, const Platform::UciOption* options,
    size_t optionCount)
{
    Platform::UciEdit edit;
    edit.kind = Platform::UciEditKind::ADD;
    edit.config = Base::TextView::FromCString(config);
    edit.section = Base::TextView::FromCString(section);
    edit.type = Base::TextView::FromCString(type);
    edit.options = options;
    edit.optionCount = optionCount;
    return edit;
}

// 给一个临时目录准备 network 配置文件
bool WriteNetworkConfig(const char* configDir)
{
    char path[512];
    if (!BuildPath(path, sizeof(path), configDir, "network")) {
        return false;
    }
    return WriteFile(path, "config interface 'lan'\n\toption proto 'static'\n");
}

}

TEST_CASE(UciRollbackValidateRules)
{
    char configDir[256];
    char pendingDir[256];
    CHECK(MakeTempDirectory(configDir, sizeof(configDir)));
    CHECK(MakeTempDirectory(pendingDir, sizeof(pendingDir)));
    const Platform::UciDirectories directories = { configDir, pendingDir };
    CHECK(WriteNetworkConfig(configDir));

    Base::Arena arena(1024 * 64, 1024 * 1024);
    EditBuffers buffers;

    // 0 条改动
    {
        Base::Array<Platform::UciEdit> edits(arena);
        const Base::Status status = Platform::ValidateUciEdits(arena, directories, edits);
        CHECK(status.code == Base::StatusCode::INVALID_ARGUMENT);
        CHECK_TEXT("between 1 and 200 changes are allowed", status.message);
    }
    // 超过 200 条改动
    {
        Base::Array<Platform::UciEdit> edits(arena);
        const Platform::UciEdit edit = MakeSetEdit(buffers, "network", "lan", "proto", "dhcp");
        for (size_t index = 0; index < 201; ++index) {
            (void)edits.Push(edit);
        }
        const Base::Status status = Platform::ValidateUciEdits(arena, directories, edits);
        CHECK(status.code == Base::StatusCode::INVALID_ARGUMENT);
        CHECK_TEXT("between 1 and 200 changes are allowed", status.message);
    }
    // 一条合法改动
    {
        Base::Array<Platform::UciEdit> edits(arena);
        (void)edits.Push(MakeSetEdit(buffers, "network", "lan", "proto", "dhcp"));
        const Base::Status status = Platform::ValidateUciEdits(arena, directories, edits);
        CHECK(status.IsOk());
    }
    // openwrt-mcp 不允许改
    {
        Base::Array<Platform::UciEdit> edits(arena);
        (void)edits.Push(MakeSetEdit(buffers, "openwrt-mcp", "lan", "proto", "dhcp"));
        const Base::Status status = Platform::ValidateUciEdits(arena, directories, edits);
        CHECK(status.code == Base::StatusCode::PERMISSION_DENIED);
        CHECK_TEXT("this configuration cannot be changed", status.message);
    }
    // rpcd 不允许改
    {
        Base::Array<Platform::UciEdit> edits(arena);
        (void)edits.Push(MakeSetEdit(buffers, "rpcd", "lan", "proto", "dhcp"));
        const Base::Status status = Platform::ValidateUciEdits(arena, directories, edits);
        CHECK(status.code == Base::StatusCode::PERMISSION_DENIED);
        CHECK_TEXT("this configuration cannot be changed", status.message);
    }
    // 节不存在
    {
        Base::Array<Platform::UciEdit> edits(arena);
        (void)edits.Push(MakeSetEdit(buffers, "network", "missing", "proto", "dhcp"));
        const Base::Status status = Platform::ValidateUciEdits(arena, directories, edits);
        CHECK(status.code == Base::StatusCode::NOT_FOUND);
        CHECK_TEXT("section not found", status.message);
    }
    // 名字非法
    {
        Base::Array<Platform::UciEdit> edits(arena);
        Platform::UciEdit edit = MakeSetEdit(buffers, "network", "lan", "proto", "dhcp");
        edit.section = Base::TextView::FromCString("bad name");
        (void)edits.Push(edit);
        const Base::Status status = Platform::ValidateUciEdits(arena, directories, edits);
        CHECK(status.code == Base::StatusCode::INVALID_ARGUMENT);
        CHECK_TEXT("invalid section, type or option name", status.message);
    }
    // 值里有换行
    {
        Base::Array<Platform::UciEdit> edits(arena);
        (void)edits.Push(MakeSetEdit(buffers, "network", "lan", "proto", "a\nb"));
        const Base::Status status = Platform::ValidateUciEdits(arena, directories, edits);
        CHECK(status.code == Base::StatusCode::INVALID_ARGUMENT);
        CHECK_TEXT("invalid option value", status.message);
    }
    // 值里有制表符
    {
        Base::Array<Platform::UciEdit> edits(arena);
        (void)edits.Push(MakeSetEdit(buffers, "network", "lan", "proto", "a\tb"));
        const Base::Status status = Platform::ValidateUciEdits(arena, directories, edits);
        CHECK(status.code == Base::StatusCode::INVALID_ARGUMENT);
        CHECK_TEXT("invalid option value", status.message);
    }
    // 新增的节已经存在
    {
        Base::Array<Platform::UciEdit> edits(arena);
        (void)edits.Push(MakeAddEdit("network", "lan", "interface", nullptr, 0));
        const Base::Status status = Platform::ValidateUciEdits(arena, directories, edits);
        CHECK(status.code == Base::StatusCode::INVALID_ARGUMENT);
        CHECK_TEXT("section already exists", status.message);
    }
    // 先 ADD 有名字的节再 SET 它
    {
        Base::Array<Platform::UciEdit> edits(arena);
        (void)edits.Push(MakeAddEdit("network", "guest", "interface", nullptr, 0));
        (void)edits.Push(MakeSetEdit(buffers, "network", "guest", "proto", "dhcp"));
        const Base::Status status = Platform::ValidateUciEdits(arena, directories, edits);
        CHECK(status.IsOk());
    }
    // ADD 的选项名为 65 个字母时校验失败
    {
        char longName[66];
        for (size_t index = 0; index < 65; ++index) {
            longName[index] = 'a';
        }
        longName[65] = '\0';
        EditBuffers addBuffers;
        addBuffers.names[0] = Base::TextView::FromCString(longName);
        addBuffers.values[0] = Base::TextView::FromCString("dhcp");
        addBuffers.options[0].name = addBuffers.names[0];
        addBuffers.options[0].values = &addBuffers.values[0];
        addBuffers.options[0].valueCount = 1;
        addBuffers.options[0].isList = false;
        const Platform::UciEdit add = MakeAddEdit("network", "guest2", "interface", addBuffers.options, 1);
        Base::Array<Platform::UciEdit> addEdits(arena);
        (void)addEdits.Push(add);
        const Base::Status status = Platform::ValidateUciEdits(arena, directories, addEdits);
        CHECK(status.code == Base::StatusCode::INVALID_ARGUMENT);
        CHECK_TEXT("invalid section, type or option name", status.message);
    }
    // 前面整节删除的节不能再用
    {
        Base::Array<Platform::UciEdit> edits(arena);
        (void)edits.Push(MakeRemoveSectionEdit("network", "lan"));
        (void)edits.Push(MakeSetEdit(buffers, "network", "lan", "proto", "dhcp"));
        const Base::Status status = Platform::ValidateUciEdits(arena, directories, edits);
        CHECK(status.code == Base::StatusCode::NOT_FOUND);
        CHECK_TEXT("section not found", status.message);
    }
    // 配置不存在时原样返回 NOT_FOUND
    {
        Base::Array<Platform::UciEdit> edits(arena);
        (void)edits.Push(MakeSetEdit(buffers, "nosuchconfig", "lan", "proto", "dhcp"));
        const Base::Status status = Platform::ValidateUciEdits(arena, directories, edits);
        CHECK(status.code == Base::StatusCode::NOT_FOUND);
    }
    RemoveDirectory(configDir);
    RemoveDirectory(pendingDir);
}

TEST_CASE(UciRollbackCompareAndBinding)
{
    char configDir[256];
    char pendingDir[256];
    CHECK(MakeTempDirectory(configDir, sizeof(configDir)));
    CHECK(MakeTempDirectory(pendingDir, sizeof(pendingDir)));
    const Platform::UciDirectories directories = { configDir, pendingDir };
    CHECK(WriteNetworkConfig(configDir));
    char wirelessPath[512];
    CHECK(BuildPath(wirelessPath, sizeof(wirelessPath), configDir, "wireless"));
    CHECK(WriteFile(wirelessPath, "config wifi-iface 'radio'\n\toption key 'FakeSecretValue123'\n"));

    Base::Arena arena(1024 * 64, 1024 * 1024);
    EditBuffers buffers;
    Base::Array<Platform::UciEdit> edits(arena);
    (void)edits.Push(MakeSetEdit(buffers, "wireless", "radio", "key", "FakeSecretValue456"));

    // 改一个选项：wireless 的 key 两边都是遮蔽文本，新值是 "*** (changed)"
    Base::Array<Platform::UciDifference> differences(arena);
    const Base::Status compareStatus = Platform::CompareUciEdits(arena, directories, edits, differences);
    CHECK(compareStatus.IsOk());
    CHECK_UINT(1, differences.Count());
    if (differences.Count() == 1) {
        const Platform::UciDifference& difference = differences.At(0);
        CHECK(ViewEquals(difference.config, "wireless"));
        CHECK(ViewEquals(difference.section, "radio"));
        CHECK(ViewEquals(difference.option, "key"));
        CHECK(difference.hasOld);
        CHECK(difference.hasNew);
        CHECK(ViewEquals(difference.oldValue, "***"));
        CHECK(ViewEquals(difference.newValue, "*** (changed)"));
    }

    // 新增匿名节：section 是 "(new <type>)"，每个选项一条
    {
        Base::Arena addArena(1024 * 64, 1024 * 1024);
        EditBuffers addBuffers;
        const Platform::UciEdit setEdit = MakeSetEdit(addBuffers, "network", "x", "proto", "dhcp");
        const Platform::UciEdit addEdit = MakeAddEdit("network", "", "interface", setEdit.options, 1);
        Base::Array<Platform::UciEdit> addEdits(addArena);
        (void)addEdits.Push(addEdit);
        Base::Array<Platform::UciDifference> addDifferences(addArena);
        const Base::Status status = Platform::CompareUciEdits(addArena, directories, addEdits, addDifferences);
        CHECK(status.IsOk());
        CHECK_UINT(1, addDifferences.Count());
        if (addDifferences.Count() == 1) {
            CHECK(ViewEquals(addDifferences.At(0).section, "(new interface)"));
            CHECK(!addDifferences.At(0).hasOld);
            CHECK(addDifferences.At(0).hasNew);
            CHECK(ViewEquals(addDifferences.At(0).newValue, "dhcp"));
        }
    }
    // 删除整节：每个选项一条
    {
        Base::Arena removeArena(1024 * 64, 1024 * 1024);
        Base::Array<Platform::UciEdit> removeEdits(removeArena);
        (void)removeEdits.Push(MakeRemoveSectionEdit("network", "lan"));
        Base::Array<Platform::UciDifference> removeDifferences(removeArena);
        const Base::Status status = Platform::CompareUciEdits(removeArena, directories, removeEdits,
            removeDifferences);
        CHECK(status.IsOk());
        CHECK_UINT(1, removeDifferences.Count());
        if (removeDifferences.Count() == 1) {
            CHECK(removeDifferences.At(0).hasOld);
            CHECK(!removeDifferences.At(0).hasNew);
            CHECK(ViewEquals(removeDifferences.At(0).oldValue, "static"));
        }
    }

    // 同样的改动结果相同
    {
        Base::Arena firstArena(1024 * 16, 1024 * 256);
        Base::Arena secondArena(1024 * 16, 1024 * 256);
        Base::TextBuffer first(firstArena, 8192);
        Base::TextBuffer second(secondArena, 8192);
        CHECK(Platform::AppendUciBinding(directories, edits, first).IsOk());
        CHECK(Platform::AppendUciBinding(directories, edits, second).IsOk());
        CHECK(first.View().Equals(second.View()));
    }
    // 配置文件改一个字节后不同
    {
        Base::Arena firstArena(1024 * 16, 1024 * 256);
        Base::Arena secondArena(1024 * 16, 1024 * 256);
        Base::TextBuffer first(firstArena, 8192);
        Base::TextBuffer second(secondArena, 8192);
        CHECK(Platform::AppendUciBinding(directories, edits, first).IsOk());
        CHECK(WriteFile(wirelessPath, "config wifi-iface 'radio'\n\toption key 'FakeSecretValue124'\n"));
        CHECK(Platform::AppendUciBinding(directories, edits, second).IsOk());
        CHECK(!first.View().Equals(second.View()));
    }
    RemoveDirectory(configDir);
    RemoveDirectory(pendingDir);
}

TEST_CASE(UciRollbackApplySuccessAndConfirm)
{
    ResetFake();
    char configDir[256];
    char stateDir[256];
    CHECK(MakeTempDirectory(configDir, sizeof(configDir)));
    CHECK(MakeTempDirectory(stateDir, sizeof(stateDir)));
    CHECK(WriteNetworkConfig(configDir));

    Base::Arena arena(1024 * 64, 1024 * 1024 * 4);
    Base::TextBuffer log(arena, 65536);
    fakeUbus.log = &log;
    EditBuffers buffers;
    Base::Array<Platform::UciEdit> edits(arena);
    (void)edits.Push(MakeSetEdit(buffers, "network", "lan", "proto", "dhcp"));

    Platform::UciRollback rollback(stateDir, FakeCall, nullptr);
    Platform::PendingUciChange change;
    const Base::Status applyStatus = rollback.Apply(arena, edits, 60, System::MonotonicMs() + 60000, change);
    CHECK(applyStatus.IsOk());
    CHECK_UINT(16, change.handle.length);
    CHECK_UINT(4, fakeUbus.callCount);
    // 调用顺序为 create、grant、set、apply
    CHECK(LogWasCalled(&log, "session", "create"));
    CHECK(LogWasCalled(&log, "session", "grant"));
    CHECK(LogWasCalled(&log, "uci", "set"));
    CHECK(LogWasCalled(&log, "uci", "apply"));
    if (log.View().data != nullptr) {
        const char* createAt = strstr(log.View().data, "session create");
        const char* grantAt = strstr(log.View().data, "session grant");
        const char* setAt = strstr(log.View().data, "uci set");
        const char* applyAt = strstr(log.View().data, "uci apply");
        CHECK(createAt != nullptr);
        CHECK(grantAt != nullptr && createAt != nullptr && grantAt > createAt);
        CHECK(setAt != nullptr && grantAt != nullptr && setAt > grantAt);
        CHECK(applyAt != nullptr && setAt != nullptr && applyAt > setAt);
        CHECK(strstr(log.View().data, "\"rollback\":true") != nullptr);
        CHECK(strstr(log.View().data, "\"timeout\":60") != nullptr);
    }
    // 状态文件存在，权限 0600
    char statePath[512];
    CHECK(BuildPath(statePath, sizeof(statePath), stateDir, "uci-pending"));
    struct stat stateStatus;
    CHECK(stat(statePath, &stateStatus) == 0);
    CHECK((stateStatus.st_mode & 0777) == 0600);

    // 第二次 Apply 返回 UNAVAILABLE 并且没有新的 ubus 调用
    const size_t callsBefore = fakeUbus.callCount;
    Platform::PendingUciChange change2;
    const Base::Status secondStatus = rollback.Apply(arena, edits, 60, System::MonotonicMs() + 60000, change2);
    CHECK(secondStatus.code == Base::StatusCode::UNAVAILABLE);
    CHECK_TEXT("another change is waiting for confirmation", secondStatus.message);
    CHECK_UINT(callsBefore, fakeUbus.callCount);

    // 新建另一个 UciRollback 后 Confirm 成功，状态文件删除
    {
        Base::Arena confirmArena(1024 * 64, 1024 * 1024);
        Base::TextBuffer confirmLog(confirmArena, 16384);
        fakeUbus.log = &confirmLog;
        Platform::UciRollback other(stateDir, FakeCall, nullptr);
        Platform::UciChangeState state = Platform::UciChangeState::EXPIRED;
        const Base::Status confirmStatus = other.Confirm(change.handle, System::MonotonicMs() + 60000, state);
        CHECK(confirmStatus.IsOk());
        CHECK(state == Platform::UciChangeState::CONFIRMED);
        CHECK(stat(statePath, &stateStatus) != 0);
        CHECK(LogWasCalled(&confirmLog, "uci", "confirm"));
        CHECK(LogWasCalled(&confirmLog, "session", "destroy"));
        if (confirmLog.View().data != nullptr) {
            const char* confirmAt = strstr(confirmLog.View().data, "uci confirm");
            const char* destroyAt = strstr(confirmLog.View().data, "session destroy");
            CHECK(confirmAt != nullptr);
            CHECK(destroyAt != nullptr && confirmAt != nullptr && destroyAt > confirmAt);
        }
        // 句柄不对返回 NOT_FOUND
        Platform::UciChangeState wrongState = Platform::UciChangeState::CONFIRMED;
        const Base::Status wrongStatus = other.Confirm(Base::TextView::FromCString("ffffffffffffffff"),
            System::MonotonicMs() + 60000, wrongState);
        CHECK(wrongStatus.code == Base::StatusCode::NOT_FOUND);
        CHECK_TEXT("no change with this handle is waiting", wrongStatus.message);
        CHECK(strstr(wrongStatus.message, fakeUbus.session) == nullptr);
    }

    // 手工写入已过期的状态文件，Confirm 得到 EXPIRED 且没有调用 confirm
    {
        Base::TextBuffer expired(arena, 4096);
        CHECK(expired.Append(Base::TextView::FromCString(
            "{\"handle\":\"1111111111111111\",\"ubus_rpc_session\":\"0123456789abcdef0123456789abcdef\",\"expiresAtMs\":1}")).IsOk());
        CHECK(System::WriteStateFile(stateDir, "uci-pending", expired.View()).IsOk());
        Base::Arena expiredArena(1024 * 64, 1024 * 1024);
        Base::TextBuffer expiredLog(expiredArena, 16384);
        fakeUbus.log = &expiredLog;
        Platform::UciRollback other(stateDir, FakeCall, nullptr);
        Platform::UciChangeState expiredState = Platform::UciChangeState::CONFIRMED;
        const Base::Status expiredStatus = other.Confirm(Base::TextView::FromCString("1111111111111111"),
            System::MonotonicMs() + 60000, expiredState);
        CHECK(expiredStatus.IsOk());
        CHECK(expiredState == Platform::UciChangeState::EXPIRED);
        CHECK(!LogWasCalled(&expiredLog, "uci", "confirm"));
        CHECK(stat(statePath, &stateStatus) != 0);
    }

    // Rollback 得到 ROLLED_BACK
    {
        Base::TextBuffer fresh(arena, 4096);
        char freshText[512];
        const int freshWritten = snprintf(freshText, sizeof(freshText),
            "{\"handle\":\"2222222222222222\",\"ubus_rpc_session\":\"0123456789abcdef0123456789abcdef\","
            "\"expiresAtMs\":%" PRId64 "}",
            System::MonotonicMs() + 60000);
        CHECK(freshWritten > 0 && static_cast<size_t>(freshWritten) < sizeof(freshText));
        CHECK(fresh.Append(Base::TextView::FromCString(freshText)).IsOk());
        CHECK(System::WriteStateFile(stateDir, "uci-pending", fresh.View()).IsOk());
        Base::Arena rollbackArena(1024 * 64, 1024 * 1024);
        Base::TextBuffer rollbackLog(rollbackArena, 16384);
        fakeUbus.log = &rollbackLog;
        Platform::UciRollback other(stateDir, FakeCall, nullptr);
        Platform::UciChangeState rolledState = Platform::UciChangeState::EXPIRED;
        const Base::Status rolledStatus = other.Rollback(Base::TextView::FromCString("2222222222222222"),
            System::MonotonicMs() + 60000, rolledState);
        CHECK(rolledStatus.IsOk());
        CHECK(rolledState == Platform::UciChangeState::ROLLED_BACK);
        CHECK(LogWasCalled(&rollbackLog, "uci", "rollback"));
        CHECK(stat(statePath, &stateStatus) != 0);
    }
    RemoveDirectory(configDir);
    RemoveDirectory(stateDir);
}

TEST_CASE(UciRollbackApplyFailureCleanup)
{
    char configDir[256];
    char stateDir[256];
    CHECK(MakeTempDirectory(configDir, sizeof(configDir)));
    CHECK(MakeTempDirectory(stateDir, sizeof(stateDir)));
    CHECK(WriteNetworkConfig(configDir));
    char statePath[512];
    CHECK(BuildPath(statePath, sizeof(statePath), stateDir, "uci-pending"));

    Base::Arena arena(1024 * 64, 1024 * 1024 * 4);
    EditBuffers buffers;

    // set 失败：之后有 revert 和 destroy，没有状态文件
    {
        Base::TextBuffer sectionLog(arena, 65536);
        ResetFake();
        fakeUbus.log = &sectionLog;
        FailCall(2, Base::StatusCode::UNAVAILABLE);
        Base::Array<Platform::UciEdit> edits(arena);
        (void)edits.Push(MakeSetEdit(buffers, "network", "lan", "proto", "dhcp"));
        Platform::UciRollback rollback(stateDir, FakeCall, nullptr);
        Platform::PendingUciChange change;
        const Base::Status status = rollback.Apply(arena, edits, 60, System::MonotonicMs() + 60000, change);
        CHECK(status.code == Base::StatusCode::UNAVAILABLE);
        CHECK_TEXT("fake failure", status.message);
        CHECK(LogWasCalled(&sectionLog, "uci", "revert"));
        CHECK(LogWasCalled(&sectionLog, "session", "destroy"));
        // 每个 revert 调用的参数里都带有会话编号
        CHECK(EveryCallHasSession(&sectionLog, "uci", "revert", fakeUbus.session));
        struct stat stateStatus;
        CHECK(stat(statePath, &stateStatus) != 0);
        CHECK(strstr(status.message, fakeUbus.session) == nullptr);
    }
    // apply 失败：同样清理，没有状态文件
    {
        Base::TextBuffer sectionLog(arena, 65536);
        ResetFake();
        fakeUbus.log = &sectionLog;
        FailCall(3, Base::StatusCode::UNAVAILABLE);
        Base::Array<Platform::UciEdit> edits(arena);
        (void)edits.Push(MakeSetEdit(buffers, "network", "lan", "proto", "dhcp"));
        Platform::UciRollback rollback(stateDir, FakeCall, nullptr);
        Platform::PendingUciChange change;
        const Base::Status status = rollback.Apply(arena, edits, 60, System::MonotonicMs() + 60000, change);
        CHECK(status.code == Base::StatusCode::UNAVAILABLE);
        CHECK_TEXT("rpcd refused the change", status.message);
        CHECK(LogWasCalled(&sectionLog, "uci", "revert"));
        CHECK(LogWasCalled(&sectionLog, "session", "destroy"));
        struct stat stateStatus;
        CHECK(stat(statePath, &stateStatus) != 0);
    }
    // apply 返回权限错误：说明改成已经有别的等待确认的改动，同样清理
    {
        Base::TextBuffer sectionLog(arena, 65536);
        ResetFake();
        fakeUbus.log = &sectionLog;
        FailCall(3, Base::StatusCode::PERMISSION_DENIED);
        Base::Array<Platform::UciEdit> edits(arena);
        (void)edits.Push(MakeSetEdit(buffers, "network", "lan", "proto", "dhcp"));
        Platform::UciRollback rollback(stateDir, FakeCall, nullptr);
        Platform::PendingUciChange change;
        const Base::Status status = rollback.Apply(arena, edits, 60, System::MonotonicMs() + 60000, change);
        CHECK(status.code == Base::StatusCode::UNAVAILABLE);
        CHECK_TEXT("another change is waiting for confirmation", status.message);
        CHECK(LogWasCalled(&sectionLog, "uci", "revert"));
        CHECK(LogWasCalled(&sectionLog, "session", "destroy"));
        struct stat stateStatus;
        CHECK(stat(statePath, &stateStatus) != 0);
    }
    // apply 超时：返回 Ok，状态文件还在
    {
        Base::TextBuffer sectionLog(arena, 65536);
        ResetFake();
        fakeUbus.log = &sectionLog;
        FailCall(3, Base::StatusCode::TIMED_OUT);
        Base::Array<Platform::UciEdit> edits(arena);
        (void)edits.Push(MakeSetEdit(buffers, "network", "lan", "proto", "dhcp"));
        Platform::UciRollback rollback(stateDir, FakeCall, nullptr);
        Platform::PendingUciChange change;
        const Base::Status status = rollback.Apply(arena, edits, 60, System::MonotonicMs() + 60000, change);
        CHECK(status.IsOk());
        CHECK_UINT(16, change.handle.length);
        struct stat stateStatus;
        CHECK(stat(statePath, &stateStatus) == 0);
        (void)unlink(statePath);
    }
    // 期限在 set 之后用完：不调用 apply，返回 TIMED_OUT，没有状态文件，有 revert 和 destroy
    {
        Base::TextBuffer sectionLog(arena, 65536);
        ResetFake();
        fakeUbus.log = &sectionLog;
        const int64_t deadlineMs = System::MonotonicMs() + 500;
        fakeUbus.sleepCallIndex = 2;
        fakeUbus.sleepUntilMs = deadlineMs + 20;
        Base::Array<Platform::UciEdit> edits(arena);
        (void)edits.Push(MakeSetEdit(buffers, "network", "lan", "proto", "dhcp"));
        Platform::UciRollback rollback(stateDir, FakeCall, nullptr);
        Platform::PendingUciChange change;
        const Base::Status status = rollback.Apply(arena, edits, 60, deadlineMs, change);
        CHECK(status.code == Base::StatusCode::TIMED_OUT);
        CHECK(!LogWasCalled(&sectionLog, "uci", "apply"));
        CHECK(LogWasCalled(&sectionLog, "uci", "revert"));
        CHECK(LogWasCalled(&sectionLog, "session", "destroy"));
        struct stat stateStatus;
        CHECK(stat(statePath, &stateStatus) != 0);
    }
    RemoveDirectory(configDir);
    RemoveDirectory(stateDir);
}
