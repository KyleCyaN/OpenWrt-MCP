// 脱敏的单元测试：密文识别、文本遮蔽、命名值遮蔽和命令行遮蔽。
// SPDX-License-Identifier: GPL-3.0-only

#include "Support/TestFramework.h"

#include "Base/Arena.h"
#include "Base/Array.h"
#include "Base/Status.h"
#include "Base/TextView.h"
#include "Policy/Redactor.h"
#include "System/Clock.h"

#include <stddef.h>
#include <stdint.h>
#include <stdio.h>
#include <string.h>

using Base::Arena;
using Base::Array;
using Base::Status;
using Base::TextView;
using Policy::IsSecretName;
using Policy::REDACTED_TEXT;
using Policy::RedactCommandLine;
using Policy::RedactNamedValue;
using Policy::RedactText;

namespace {
// 测试用内存池的块大小与总量上限
const size_t ARENA_CHUNK_BYTES = 4096;
const size_t ARENA_MAX_BYTES = 4194304;

// 大文本测试的字节数
const size_t LARGE_TEXT_BYTES = 1048576;
const size_t REPEATED_TEXT_BYTES = 65536;

// 耗时上限
const int64_t TIME_LIMIT_MS = 1000;

// 假密钥：每个用例都要检查结果里没有它
const char* const FAKE_SECRET = "FakeSecretValue123";

// 判断文本里是否出现假密钥
bool ContainsFakeSecret(TextView text)
{
    size_t secretLength = strlen(FAKE_SECRET);
    if (text.length < secretLength) {
        return false;
    }
    for (size_t index = 0; index + secretLength <= text.length; ++index) {
        if (memcmp(text.data + index, FAKE_SECRET, secretLength) == 0) {
            return true;
        }
    }
    return false;
}

// 遮蔽一段文本，返回结果视图放在文本缓冲里
TextView RedactOnce(Arena& arena, const char* input)
{
    TextView result;
    Status status = RedactText(arena, TextView::FromCString(input), result);
    CHECK(status.IsOk());
    return result;
}

// 比较结果与预期文本
void CheckRedacted(Arena& arena, const char* input, const char* expected)
{
    TextView result = RedactOnce(arena, input);
    CHECK(!ContainsFakeSecret(result));
    CHECK_UINT(strlen(expected), result.length);
    if (result.length == strlen(expected)) {
        CHECK(memcmp(result.data, expected, result.length) == 0);
    }
}

// 造一段全是某个字符的文本
void FillText(char* buffer, size_t length, char value)
{
    for (size_t index = 0; index < length; ++index) {
        buffer[index] = value;
    }
}
}

TEST_CASE(RedactorSecretName)
{
    CHECK_TEXT("***", REDACTED_TEXT);
    CHECK(IsSecretName(TextView::FromCString("password")));
    CHECK(IsSecretName(TextView::FromCString("wpa_passphrase")));
    CHECK(IsSecretName(TextView::FromCString("network.wg0.private_key")));
    CHECK(IsSecretName(TextView::FromCString("--api-key")));
    CHECK(IsSecretName(TextView::FromCString("key")));
    CHECK(IsSecretName(TextView::FromCString("KEY2")));
    CHECK(IsSecretName(TextView::FromCString("token_sha256")));
    CHECK(IsSecretName(TextView::FromCString("uuid")));

    CHECK(!IsSecretName(TextView::FromCString("public_key")));
    CHECK(!IsSecretName(TextView::FromCString("keyboard")));
    CHECK(!IsSecretName(TextView::FromCString("key_mgmt")));
    CHECK(!IsSecretName(TextView::FromCString("monkey")));
    CHECK(!IsSecretName(TextView::FromCString("token_type")));
    CHECK(!IsSecretName(TextView::FromCString("password_file")));
    CHECK(!IsSecretName(TextView::FromCString("hostname")));
}

TEST_CASE(RedactorNameAndValue)
{
    Arena arena(ARENA_CHUNK_BYTES, ARENA_MAX_BYTES);
    CheckRedacted(arena, "option key 'FakeSecretValue123'", "option key '***'");
    CheckRedacted(arena, "password=FakeSecretValue123 user=bob", "password=*** user=bob");
    CheckRedacted(arena, "{\"password\": \"FakeSecretValue123\",\"a\":1}", "{\"password\": \"***\",\"a\":1}");
    CheckRedacted(arena, "--token FakeSecretValue123 --port 80", "--token *** --port 80");
    CheckRedacted(arena, "password=\"Fake\\\"SecretValue123\"", "password=\"***\"");

    // 数组里的值整个遮蔽，对象里逐个名字判断
    CheckRedacted(arena, "\"tokens\": [\"FakeSecretValue123\", \"FakeSecretValue123\"], \"b\": 2",
        "\"tokens\": [***], \"b\": 2");
    CheckRedacted(arena, "{\"auth\": {\"user\": \"bob\", \"password\": \"FakeSecretValue123\"}}",
        "{\"auth\": {\"user\": \"bob\", \"password\": \"***\"}}");
}

TEST_CASE(RedactorAddress)
{
    Arena arena(ARENA_CHUNK_BYTES, ARENA_MAX_BYTES);
    CheckRedacted(arena, "http://bob:FakeSecretValue123@example.com/a", "http://***@example.com/a");
    CheckRedacted(arena, "https://example.com/api?token=FakeSecretValue123&x=1",
        "https://example.com/api?token=***&x=1");
    CheckRedacted(arena, "https://example.com/link/FakeSecretValue1234567890?x=1",
        "https://example.com/link/***?x=1");
    CheckRedacted(arena, "vmess://FakeSecretValue123", "vmess://***");
    CheckRedacted(arena, "https://example.com/?key=FakeSecretValue123&password=FakeSecretValue123&x=1",
        "https://example.com/?key=***&password=***&x=1");
    CheckRedacted(arena, "https://example.com/FakeSecretValue1234567890/a/FakeSecretValue1234567890",
        "https://example.com/***/a/***");
    CheckRedacted(arena, "https://example.com/a?token=FakeSecretValue123#top",
        "https://example.com/a?token=***#top");

    // 不需要遮蔽的地址原样返回，而且不复制
    const char* plainText = "http://example.com/index.html";
    TextView source = TextView::FromCString(plainText);
    TextView result;
    CHECK(RedactText(arena, source, result).IsOk());
    CHECK(result.data == source.data);
    CHECK(result.length == source.length);
    CHECK(memcmp(result.data, plainText, source.length) == 0);
    CHECK(!ContainsFakeSecret(result));
}

TEST_CASE(RedactorAuthHeader)
{
    Arena arena(ARENA_CHUNK_BYTES, ARENA_MAX_BYTES);
    // Authorization 是密码类名字，值以 Bearer 开头时整个值被换成遮蔽文本
    CheckRedacted(arena, "Authorization: Bearer FakeSecretValue123", "Authorization: ***");
    CheckRedacted(arena, "Bearer FakeSecretValue123", "Bearer ***");
}

TEST_CASE(RedactorPrivateKeyBlock)
{
    Arena arena(ARENA_CHUNK_BYTES, ARENA_MAX_BYTES);
    const char* block = "before\n-----BEGIN RSA PRIVATE KEY-----\nFakeSecretValue123\n-----END RSA PRIVATE KEY-----\nafter\n";
    CheckRedacted(arena, block, "before\n***\nafter\n");

    // 没有 END 时后面全部丢弃
    const char* unclosed = "before\n-----BEGIN RSA PRIVATE KEY-----\nFakeSecretValue123\nafter\n";
    CheckRedacted(arena, unclosed, "before\n***");

    // 私钥块不在单词边界上也要被遮蔽
    const char* embedded =
        "x-----BEGIN RSA PRIVATE KEY-----\nFakeSecretValue123\n-----END RSA PRIVATE KEY-----";
    CheckRedacted(arena, embedded, "x***");
}

TEST_CASE(RedactorHashesAndKeys)
{
    Arena arena(ARENA_CHUNK_BYTES, ARENA_MAX_BYTES);
    CheckRedacted(arena, "root:$6$abc$FakeSecretValue123:19000:0", "root:***:19000:0");

    // 44 字节的 WireGuard 密钥被遮蔽，40 位十六进制提交号不变
    // 内容正好是 43 个 [A-Za-z0-9+/] 加一个 '='
    const char* wireguardKey = "FakeSecretValue1234567890abcdefghijklmnopqr=";
    CHECK_UINT(44, strlen(wireguardKey));
    char input[128];
    memset(input, 0, sizeof(input));
    snprintf(input, sizeof(input), "key %s", wireguardKey);
    TextView result;
    CHECK(RedactText(arena, TextView::FromCString(input), result).IsOk());
    CHECK(!ContainsFakeSecret(result));
    CHECK_UINT(7, result.length);
    if (result.length == 7) {
        CHECK(memcmp(result.data, "key ***", 7) == 0);
    }

    const char* commit = "0123456789abcdef0123456789abcdef01234567";
    TextView commitView = TextView::FromCString(commit);
    TextView commitResult;
    CHECK(RedactText(arena, commitView, commitResult).IsOk());
    CHECK(commitResult.data == commitView.data);
    CHECK(commitResult.length == commitView.length);
    CHECK(!ContainsFakeSecret(commitResult));
}

TEST_CASE(RedactorLeavesPlainTextAlone)
{
    Arena arena(ARENA_CHUNK_BYTES, ARENA_MAX_BYTES);
    CheckRedacted(arena, "password is required", "password is required");
    CheckRedacted(arena, "key: true", "key: true");
    CheckRedacted(arena, "token expired", "token expired");
}

TEST_CASE(RedactorNamedValue)
{
    Arena arena(ARENA_CHUNK_BYTES, ARENA_MAX_BYTES);
    TextView result;
    CHECK(RedactNamedValue(arena, TextView::FromCString("password"), TextView::FromCString(FAKE_SECRET), result).IsOk());
    CHECK(!ContainsFakeSecret(result));
    CHECK_UINT(3, result.length);
    CHECK_TEXT("***", result.data);

    // 空值保持为空
    TextView emptyValue = TextView::FromCString("");
    CHECK(RedactNamedValue(arena, TextView::FromCString("password"), emptyValue, result).IsOk());
    CHECK_UINT(0, result.length);
    CHECK(result.data == emptyValue.data);

    // 不是密码的名字原样保留
    TextView hostname = TextView::FromCString("router");
    CHECK(RedactNamedValue(arena, TextView::FromCString("hostname"), hostname, result).IsOk());
    CHECK(result.data == hostname.data);
    CHECK_UINT(hostname.length, result.length);
    CHECK(!ContainsFakeSecret(result));
}

TEST_CASE(RedactorCommandLine)
{
    Arena arena(ARENA_CHUNK_BYTES, ARENA_MAX_BYTES);
    Array<TextView> arguments(arena);
    CHECK(arguments.Push(TextView::FromCString("/usr/bin/app")).IsOk());
    CHECK(arguments.Push(TextView::FromCString("--password")).IsOk());
    CHECK(arguments.Push(TextView::FromCString(FAKE_SECRET)).IsOk());
    CHECK(arguments.Push(TextView::FromCString("-p")).IsOk());
    CHECK(arguments.Push(TextView::FromCString(FAKE_SECRET)).IsOk());
    CHECK(arguments.Push(TextView::FromCString("-p")).IsOk());
    CHECK(arguments.Push(TextView::FromCString("8080")).IsOk());

    TextView result;
    CHECK(RedactCommandLine(arena, arguments, 4096, result).IsOk());
    CHECK(!ContainsFakeSecret(result));
    CHECK_UINT(strlen("/usr/bin/app --password *** -p *** -p 8080"), result.length);
    if (result.length == strlen("/usr/bin/app --password *** -p *** -p 8080")) {
        CHECK(memcmp(result.data, "/usr/bin/app --password *** -p *** -p 8080", result.length) == 0);
    }

    TextView shortResult;
    CHECK(RedactCommandLine(arena, arguments, 10, shortResult).IsOk());
    CHECK(!ContainsFakeSecret(shortResult));
    CHECK(shortResult.length <= 10);

    // 单个 -p 参数后面的值会被遮蔽
    Array<TextView> simple(arena);
    CHECK(simple.Push(TextView::FromCString("-p")).IsOk());
    CHECK(simple.Push(TextView::FromCString("a")).IsOk());
    TextView simpleResult;
    CHECK(RedactCommandLine(arena, simple, 4096, simpleResult).IsOk());
    CHECK_UINT(strlen("-p ***"), simpleResult.length);
    if (simpleResult.length == strlen("-p ***")) {
        CHECK(memcmp(simpleResult.data, "-p ***", simpleResult.length) == 0);
    }

    // 截短时不在 UTF-8 多字节里断开
    Array<TextView> chinese(arena);
    CHECK(chinese.Push(TextView::FromCString("\xE4\xB8\xAD\xE6\x96\x87")).IsOk());
    TextView limitFour;
    CHECK(RedactCommandLine(arena, chinese, 4, limitFour).IsOk());
    CHECK_UINT(3, limitFour.length);
    TextView limitThree;
    CHECK(RedactCommandLine(arena, chinese, 3, limitThree).IsOk());
    CHECK_UINT(3, limitThree.length);
}

TEST_CASE(RedactorLargeText)
{
    Arena arena(ARENA_CHUNK_BYTES, ARENA_MAX_BYTES * 2);
    char* largeText = static_cast<char*>(arena.Allocate(LARGE_TEXT_BYTES, 1));
    CHECK(largeText != nullptr);
    if (largeText == nullptr) {
        return;
    }
    FillText(largeText, LARGE_TEXT_BYTES, 'a');
    TextView largeView;
    largeView.data = largeText;
    largeView.length = LARGE_TEXT_BYTES;
    TextView largeResult;
    CHECK(RedactText(arena, largeView, largeResult).IsOk());
    CHECK(largeResult.length == LARGE_TEXT_BYTES);
    CHECK(largeResult.data == largeText);
    CHECK(!ContainsFakeSecret(largeResult));

    // 全是引号或减号时也要很快完成
    char* quoteText = static_cast<char*>(arena.Allocate(REPEATED_TEXT_BYTES, 1));
    char* minusText = static_cast<char*>(arena.Allocate(REPEATED_TEXT_BYTES, 1));
    CHECK(quoteText != nullptr);
    CHECK(minusText != nullptr);
    if (quoteText == nullptr || minusText == nullptr) {
        return;
    }
    FillText(quoteText, REPEATED_TEXT_BYTES, '"');
    FillText(minusText, REPEATED_TEXT_BYTES, '-');
    int64_t startMs = System::MonotonicMs();
    TextView quoteView;
    quoteView.data = quoteText;
    quoteView.length = REPEATED_TEXT_BYTES;
    TextView quoteResult;
    CHECK(RedactText(arena, quoteView, quoteResult).IsOk());
    TextView minusView;
    minusView.data = minusText;
    minusView.length = REPEATED_TEXT_BYTES;
    TextView minusResult;
    CHECK(RedactText(arena, minusView, minusResult).IsOk());
    int64_t elapsedMs = System::MonotonicMs() - startMs;
    CHECK(elapsedMs < TIME_LIMIT_MS);
}

TEST_CASE(RedactorRepeatedPatterns)
{
    Arena arena(ARENA_CHUNK_BYTES, ARENA_MAX_BYTES * 2);
    // a+a+a+... 和 a://a://... 都不能变成平方级耗时
    char* plusText = static_cast<char*>(arena.Allocate(REPEATED_TEXT_BYTES, 1));
    char* schemeText = static_cast<char*>(arena.Allocate(REPEATED_TEXT_BYTES, 1));
    CHECK(plusText != nullptr);
    CHECK(schemeText != nullptr);
    if (plusText == nullptr || schemeText == nullptr) {
        return;
    }
    for (size_t index = 0; index + 1 < REPEATED_TEXT_BYTES; index += 2) {
        plusText[index] = 'a';
        plusText[index + 1] = '+';
    }
    plusText[REPEATED_TEXT_BYTES - 1] = 'a';
    const char schemeUnit[] = "a://";
    size_t unitLength = strlen(schemeUnit);
    for (size_t index = 0; index < REPEATED_TEXT_BYTES; ++index) {
        schemeText[index] = schemeUnit[index % unitLength];
    }
    int64_t startMs = System::MonotonicMs();
    TextView plusView;
    plusView.data = plusText;
    plusView.length = REPEATED_TEXT_BYTES;
    TextView plusResult;
    CHECK(RedactText(arena, plusView, plusResult).IsOk());
    TextView schemeView;
    schemeView.data = schemeText;
    schemeView.length = REPEATED_TEXT_BYTES;
    TextView schemeResult;
    CHECK(RedactText(arena, schemeView, schemeResult).IsOk());
    int64_t elapsedMs = System::MonotonicMs() - startMs;
    CHECK(elapsedMs < TIME_LIMIT_MS);
}

TEST_CASE(RedactorCommandLineUserPasswordOptions)
{
    Arena arena(ARENA_CHUNK_BYTES, ARENA_MAX_BYTES);

    {
        Array<TextView> arguments(arena);
        CHECK(arguments.Push(TextView::FromCString("curl")).IsOk());
        CHECK(arguments.Push(TextView::FromCString("-u")).IsOk());
        CHECK(arguments.Push(TextView::FromCString("admin:FakeSecretValue123")).IsOk());
        CHECK(arguments.Push(TextView::FromCString("http://x/")).IsOk());
        TextView result;
        CHECK(RedactCommandLine(arena, arguments, 256, result).IsOk());
        CHECK(!ContainsFakeSecret(result));
        CHECK(result.Equals(TextView::FromCString("curl -u admin:*** http://x/")));
    }
    {
        Array<TextView> arguments(arena);
        CHECK(arguments.Push(TextView::FromCString("/usr/bin/curl")).IsOk());
        CHECK(arguments.Push(TextView::FromCString("-uadmin:FakeSecretValue123")).IsOk());
        TextView result;
        CHECK(RedactCommandLine(arena, arguments, 256, result).IsOk());
        CHECK(!ContainsFakeSecret(result));
        CHECK(result.Equals(TextView::FromCString("/usr/bin/curl -uadmin:***")));
    }
    {
        Array<TextView> arguments(arena);
        CHECK(arguments.Push(TextView::FromCString("curl")).IsOk());
        CHECK(arguments.Push(TextView::FromCString("--user=admin:FakeSecretValue123")).IsOk());
        TextView result;
        CHECK(RedactCommandLine(arena, arguments, 256, result).IsOk());
        CHECK(!ContainsFakeSecret(result));
        CHECK(result.Equals(TextView::FromCString("curl --user=admin:***")));
    }
    {
        Array<TextView> arguments(arena);
        CHECK(arguments.Push(TextView::FromCString("curl")).IsOk());
        CHECK(arguments.Push(TextView::FromCString("--proxy-user")).IsOk());
        CHECK(arguments.Push(TextView::FromCString("a:FakeSecretValue123")).IsOk());
        TextView result;
        CHECK(RedactCommandLine(arena, arguments, 256, result).IsOk());
        CHECK(!ContainsFakeSecret(result));
        CHECK(result.Equals(TextView::FromCString("curl --proxy-user a:***")));
    }
    {
        Array<TextView> arguments(arena);
        CHECK(arguments.Push(TextView::FromCString("ps")).IsOk());
        CHECK(arguments.Push(TextView::FromCString("-u")).IsOk());
        CHECK(arguments.Push(TextView::FromCString("root")).IsOk());
        TextView result;
        CHECK(RedactCommandLine(arena, arguments, 256, result).IsOk());
        CHECK(result.Equals(TextView::FromCString("ps -u root")));
    }
    {
        Array<TextView> arguments(arena);
        CHECK(arguments.Push(TextView::FromCString("sort")).IsOk());
        CHECK(arguments.Push(TextView::FromCString("-u")).IsOk());
        CHECK(arguments.Push(TextView::FromCString("file")).IsOk());
        TextView result;
        CHECK(RedactCommandLine(arena, arguments, 256, result).IsOk());
        CHECK(result.Equals(TextView::FromCString("sort -u file")));
    }
    {
        Array<TextView> arguments(arena);
        CHECK(arguments.Push(TextView::FromCString("curl")).IsOk());
        CHECK(arguments.Push(TextView::FromCString("-u")).IsOk());
        CHECK(arguments.Push(TextView::FromCString("admin")).IsOk());
        TextView result;
        CHECK(RedactCommandLine(arena, arguments, 256, result).IsOk());
        CHECK(result.Equals(TextView::FromCString("curl -u admin")));
    }
    {
        Array<TextView> arguments(arena);
        CHECK(arguments.Push(TextView::FromCString("prog")).IsOk());
        CHECK(arguments.Push(TextView::FromCString("-ufoo:bar")).IsOk());
        TextView result;
        CHECK(RedactCommandLine(arena, arguments, 256, result).IsOk());
        CHECK(result.Equals(TextView::FromCString("prog -ufoo:bar")));
    }
}
