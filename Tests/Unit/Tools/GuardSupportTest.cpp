// 改动类工具共用支持的单元测试：授权闸门检查、确认码核对、确认请求写入与改动审计。
// SPDX-License-Identifier: GPL-3.0-only

#include "Support/TestFramework.h"

#include "Base/Arena.h"
#include "Base/Status.h"
#include "Base/TextBuffer.h"
#include "Base/TextView.h"
#include "Json/JsonValue.h"
#include "Json/JsonWriter.h"
#include "Policy/ConfirmCode.h"
#include "Policy/ToolGuard.h"
#include "Tools/GuardSupport.h"
#include "Tools/Tool.h"

#include <dirent.h>
#include <stddef.h>
#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <unistd.h>

using Base::Arena;
using Base::Status;
using Base::StatusCode;
using Base::TextBuffer;
using Base::TextView;
using Json::JsonDocument;
using Json::JsonValue;
using Json::JsonWriter;
using Policy::ToolGrants;
using Policy::ToolGuard;
using Tools::CheckConfirmation;
using Tools::Confirmation;
using Tools::RecordChange;
using Tools::RequireGuard;
using Tools::ToolContext;
using Tools::WriteConfirmationRequest;

namespace {
// 测试用内存池的块大小与总量上限
const size_t ARENA_CHUNK_BYTES = 4096;
const size_t ARENA_MAX_BYTES = 1048576;

// 输出缓冲上限
const size_t OUTPUT_LIMIT = 8192;

// 测试用的确认码绑定内容与工具名
const char* const TEST_TOOL_NAME = "setup_thing";
const char* const TEST_BOUND_TEXT = "{\"key\":\"value\"}";

// 测试用密文
const char* const FAKE_SECRET = "FakeSecretValue123";

// 由常量文本构造视图
TextView View(const char* text)
{
    return TextView::FromCString(text);
}

// 测试用临时状态目录：在 /tmp 下创建，析构时删除
class TempDirectory {
public:
    TempDirectory() { path[0] = '\0'; }
    ~TempDirectory() { Remove(); }

    // 创建目录，失败返回 false
    bool Create()
    {
        memset(pathBuffer, 0, sizeof(pathBuffer));
        const int written = snprintf(pathBuffer, sizeof(pathBuffer), "/tmp/openwrt-mcp-guard-XXXXXX");
        if (written < 0 || static_cast<size_t>(written) >= sizeof(pathBuffer)) {
            return false;
        }
        char* created = mkdtemp(pathBuffer);
        if (created == nullptr) {
            return false;
        }
        memset(path, 0, sizeof(path));
        const int copied = snprintf(path, sizeof(path), "%s", created);
        if (copied < 0 || static_cast<size_t>(copied) >= sizeof(path)) {
            return false;
        }
        return true;
    }

    const char* Path() const { return path; }

    // 删除目录以及其中的状态文件
    void Remove()
    {
        if (path[0] == '\0') {
            return;
        }
        DIR* directory = opendir(path);
        if (directory != nullptr) {
            struct dirent* entry = readdir(directory);
            while (entry != nullptr) {
                if (strcmp(entry->d_name, ".") != 0 && strcmp(entry->d_name, "..") != 0) {
                    char filePath[512];
                    const int written = snprintf(filePath, sizeof(filePath), "%s/%s", path, entry->d_name);
                    if (written > 0 && static_cast<size_t>(written) < sizeof(filePath)) {
                        unlink(filePath);
                    }
                }
                entry = readdir(directory);
            }
            closedir(directory);
        }
        rmdir(path);
        path[0] = '\0';
    }

private:
    char pathBuffer[256];
    char path[256];
};

// 测试用的授权闸门：状态目录是临时目录，记录最后一次写入的改动内容
class TestGuard : public ToolGuard {
public:
    explicit TestGuard(const char* stateDirectory)
    {
        statePath = stateDirectory;
        grants.writePaths = nullptr;
        grants.runPaths = nullptr;
        grants.services = nullptr;
        grants.ubusMethods = nullptr;
        grants.probeTargets = nullptr;
        detailCount = 0;
        lastToolName = nullptr;
        memset(lastDetail, 0, sizeof(lastDetail));
    }

    const ToolGrants& Grants() const override
    {
        return grants;
    }

    const char* StateDirectory() const override
    {
        return statePath;
    }

    void RecordDetail(const char* toolName, Base::TextView clientName, Base::TextView detail) override
    {
        (void)clientName;
        lastToolName = toolName;
        memset(lastDetail, 0, sizeof(lastDetail));
        size_t length = detail.length;
        if (length >= sizeof(lastDetail)) {
            length = sizeof(lastDetail) - 1;
        }
        if (detail.data != nullptr && length > 0) {
            memcpy(lastDetail, detail.data, length);
        }
        ++detailCount;
    }

    // 记录到的改动内容是否含有某个文本
    bool DetailContains(const char* text) const
    {
        return strstr(lastDetail, text) != nullptr;
    }

    ToolGrants grants;
    const char* statePath;
    int detailCount;
    const char* lastToolName;
    char lastDetail[1024];
};
}

TEST_CASE(GuardSupportRequireGuard)
{
    Arena arena(ARENA_CHUNK_BYTES, ARENA_MAX_BYTES);

    // 上下文里没有 guard：只读工具与未授权时都不能用
    ToolContext noGuardContext = {arena, View("client-a"), 0};
    CHECK(noGuardContext.guard == nullptr);
    ToolGuard* guard = nullptr;
    Status noGuardStatus = RequireGuard(noGuardContext, guard);
    CHECK(noGuardStatus.code == StatusCode::PERMISSION_DENIED);
    CHECK_TEXT("this tool is not allowed on this device", noGuardStatus.message);
    CHECK(guard == nullptr);

    // 有 guard 时返回同一个指针
    TempDirectory directory;
    CHECK(directory.Create());
    TestGuard testGuard(directory.Path());
    ToolContext guardContext = {arena, View("client-a"), 0, &testGuard};
    guard = nullptr;
    CHECK(RequireGuard(guardContext, guard).IsOk());
    CHECK(guard == &testGuard);

    directory.Remove();
}

TEST_CASE(GuardSupportCheckConfirmation)
{
    TempDirectory directory;
    CHECK(directory.Create());
    TestGuard testGuard(directory.Path());
    Arena arena(ARENA_CHUNK_BYTES, ARENA_MAX_BYTES);
    ToolContext context = {arena, View("client-a"), 0, &testGuard};

    // 没有 guard：拒绝
    ToolContext noGuardContext = {arena, View("client-a"), 0};
    Confirmation noGuardConfirmation;
    Status noGuardStatus = CheckConfirmation(noGuardContext, TEST_TOOL_NAME, View(TEST_BOUND_TEXT), View(""),
        noGuardConfirmation);
    CHECK(noGuardStatus.code == StatusCode::PERMISSION_DENIED);
    CHECK_TEXT("this tool is not allowed on this device", noGuardStatus.message);

    // 第一次调用不带确认码：得到确认码，只是预览
    Confirmation firstConfirmation;
    firstConfirmation.isConfirmed = true;
    firstConfirmation.code[0] = 'x';
    CHECK(CheckConfirmation(context, TEST_TOOL_NAME, View(TEST_BOUND_TEXT), View(""), firstConfirmation).IsOk());
    CHECK(!firstConfirmation.isConfirmed);
    CHECK_UINT(Policy::CONFIRM_CODE_LENGTH, strlen(firstConfirmation.code));

    // 带上确认码和完全相同的参数：isConfirmed 为 true
    Confirmation confirmed;
    CHECK(CheckConfirmation(context, TEST_TOOL_NAME, View(TEST_BOUND_TEXT), View(firstConfirmation.code), confirmed).IsOk());
    CHECK(confirmed.isConfirmed);

    // 同一个确认码不能再用第二次
    Confirmation reused;
    Status reusedStatus = CheckConfirmation(context, TEST_TOOL_NAME, View(TEST_BOUND_TEXT), View(firstConfirmation.code), reused);
    CHECK(reusedStatus.code == StatusCode::PERMISSION_DENIED);
    CHECK_TEXT("invalid or expired confirm code", reusedStatus.message);
    CHECK(!reused.isConfirmed);

    // 参数变化后旧的确认码无效
    Confirmation preview;
    CHECK(CheckConfirmation(context, TEST_TOOL_NAME, View(TEST_BOUND_TEXT), View(""), preview).IsOk());
    CHECK(!preview.isConfirmed);
    Confirmation changed;
    Status changedStatus = CheckConfirmation(context, TEST_TOOL_NAME, View("{\"key\":\"other\"}"), View(preview.code), changed);
    CHECK(changedStatus.code == StatusCode::PERMISSION_DENIED);
    CHECK_TEXT("the arguments or the device state changed; request a new confirm code", changedStatus.message);
    CHECK(!changed.isConfirmed);

    // 绑定内容太长时拒绝
    char* largeText = static_cast<char*>(arena.Allocate(262145, 1));
    CHECK(largeText != nullptr);
    if (largeText != nullptr) {
        memset(largeText, 'a', 262145);
        TextView largeView;
        largeView.data = largeText;
        largeView.length = 262145;
        Confirmation tooLarge;
        Status tooLargeStatus = CheckConfirmation(context, TEST_TOOL_NAME, largeView, View(""), tooLarge);
        CHECK(tooLargeStatus.code == StatusCode::TOO_LARGE);
        CHECK_TEXT("too many changes in one call", tooLargeStatus.message);
    }

    directory.Remove();
}

TEST_CASE(GuardSupportWriteConfirmationRequest)
{
    TempDirectory directory;
    CHECK(directory.Create());
    TestGuard testGuard(directory.Path());
    Arena arena(ARENA_CHUNK_BYTES, ARENA_MAX_BYTES);
    ToolContext context = {arena, View("client-a"), 0, &testGuard};

    Confirmation confirmation;
    CHECK(CheckConfirmation(context, TEST_TOOL_NAME, View(TEST_BOUND_TEXT), View(""), confirmation).IsOk());
    CHECK(!confirmation.isConfirmed);

    // 把确认请求写进一个结果对象，结果必须是合法 JSON
    TextBuffer buffer(arena, OUTPUT_LIMIT);
    JsonWriter writer(buffer);
    writer.BeginObject();
    WriteConfirmationRequest(writer, confirmation);
    writer.EndObject();
    CHECK(writer.Finish().IsOk());

    JsonDocument document;
    CHECK(document.Parse(buffer.View()).IsOk());
    const JsonValue root = document.Root();
    JsonValue appliedValue;
    CHECK(root.FindMember("applied", appliedValue));
    bool applied = true;
    CHECK(appliedValue.GetBool(applied));
    CHECK(!applied);

    JsonValue codeValue;
    CHECK(root.FindMember("confirmCode", codeValue));
    TextView codeText;
    CHECK(codeValue.GetText(codeText));
    CHECK(codeText.Equals(View(confirmation.code)));

    JsonValue expiresValue;
    CHECK(root.FindMember("confirmExpiresInSeconds", expiresValue));
    int64_t expiresSeconds = 0;
    CHECK(expiresValue.GetInt64(expiresSeconds));
    CHECK_INT(300, expiresSeconds);

    JsonValue nextStepValue;
    CHECK(root.FindMember("nextStep", nextStepValue));
    TextView nextStepText;
    CHECK(nextStepValue.GetText(nextStepText));
    CHECK(nextStepText.Equals(View(
        "Nothing was changed. Show this preview to the user. Only after the user agrees, call this tool again with exactly the same arguments plus confirm_code.")));

    directory.Remove();
}

TEST_CASE(GuardSupportRecordChange)
{
    TempDirectory directory;
    CHECK(directory.Create());
    TestGuard testGuard(directory.Path());
    Arena arena(ARENA_CHUNK_BYTES, ARENA_MAX_BYTES);
    ToolContext context = {arena, View("client-a"), 0, &testGuard};

    // 改动内容里的密文必须先遮蔽再写进审计日志
    char detailText[128];
    const int written = snprintf(detailText, sizeof(detailText), "password=%s", FAKE_SECRET);
    CHECK(written > 0 && static_cast<size_t>(written) < sizeof(detailText));
    RecordChange(context, TEST_TOOL_NAME, View(detailText));
    CHECK_INT(1, testGuard.detailCount);
    CHECK_TEXT(TEST_TOOL_NAME, testGuard.lastToolName);
    CHECK(!testGuard.DetailContains(FAKE_SECRET));
    // 密文被遮蔽后换成固定文本
    CHECK(testGuard.DetailContains("***"));

    // 普通内容原样记录
    RecordChange(context, TEST_TOOL_NAME, View("uci set network.lan.ipaddr"));
    CHECK_INT(2, testGuard.detailCount);
    CHECK(testGuard.DetailContains("uci set network.lan.ipaddr"));

    // 没有 guard 时什么也不做
    ToolContext noGuardContext = {arena, View("client-a"), 0};
    RecordChange(noGuardContext, TEST_TOOL_NAME, View(detailText));
    CHECK_INT(2, testGuard.detailCount);

    directory.Remove();
}
