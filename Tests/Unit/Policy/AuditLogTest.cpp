// 审计日志的单元测试：行格式、客户端名称清洗与状态码名字。
// SPDX-License-Identifier: GPL-3.0-only

#include "Support/TestFramework.h"

#include "Base/Status.h"
#include "Base/TextView.h"
#include "Policy/AuditLog.h"

#include <stdint.h>
#include <stdio.h>
#include <string.h>

using Base::Status;
using Base::StatusCode;
using Base::TextView;
using Policy::AuditLog;

namespace {
// 记录写入内容的上下文
struct CaptureContext {
    char line[1024];
    int count;
};

// 把写入的一行复制进上下文
void CaptureWriter(void* writerContext, const char* line)
{
    CaptureContext* context = static_cast<CaptureContext*>(writerContext);
    memset(context->line, 0, sizeof(context->line));
    if (line != nullptr) {
        size_t length = strlen(line);
        if (length >= sizeof(context->line)) {
            length = sizeof(context->line) - 1;
        }
        memcpy(context->line, line, length);
    }
    ++context->count;
}

// 新建一份捕获上下文
void ResetCapture(CaptureContext& context)
{
    memset(context.line, 0, sizeof(context.line));
    context.count = 0;
}

// 文本里是否含有换行或回车
bool ContainsLineBreak(const char* text)
{
    size_t length = strlen(text);
    for (size_t index = 0; index < length; ++index) {
        if (text[index] == '\n' || text[index] == '\r') {
            return true;
        }
    }
    return false;
}
}

TEST_CASE(AuditLogPlainRecord)
{
    CaptureContext context;
    ResetCapture(context);
    AuditLog log(CaptureWriter, &context);

    log.Record("uci_get", TextView::FromCString("client-a"), StatusCode::OK, 12);

    CHECK_INT(1, context.count);
    CHECK_TEXT("tool=uci_get client=\"client-a\" result=OK duration_ms=12", context.line);
}

TEST_CASE(AuditLogSanitizesClientName)
{
    CaptureContext context;
    ResetCapture(context);
    AuditLog log(CaptureWriter, &context);

    log.Record("uci_get", TextView::FromCString("a\nb\"c\\d"), StatusCode::PERMISSION_DENIED, 7);

    CHECK_INT(1, context.count);
    CHECK_TEXT("tool=uci_get client=\"a?b?c?d\" result=PERMISSION_DENIED duration_ms=7", context.line);
    CHECK(!ContainsLineBreak(context.line));
}

TEST_CASE(AuditLogTruncatesClientName)
{
    CaptureContext context;
    ResetCapture(context);
    AuditLog log(CaptureWriter, &context);

    // 100 个字母的名称只保留前 64 个
    char longName[101];
    memset(longName, 0, sizeof(longName));
    for (int index = 0; index < 100; ++index) {
        longName[index] = 'a';
    }
    log.Record("uci_get", TextView::FromCString(longName), StatusCode::OK, 3);

    char kept[65];
    memset(kept, 'a', 64);
    kept[64] = '\0';
    char expected[256];
    memset(expected, 0, sizeof(expected));
    snprintf(expected, sizeof(expected), "tool=uci_get client=\"%s\" result=OK duration_ms=3", kept);
    CHECK_INT(1, context.count);
    CHECK_TEXT(expected, context.line);
}

TEST_CASE(AuditLogEmptyClientNameIsUnknown)
{
    CaptureContext context;
    ResetCapture(context);
    AuditLog log(CaptureWriter, &context);

    log.Record("uci_get", TextView::FromCString(""), StatusCode::TIMED_OUT, 0);

    CHECK_INT(1, context.count);
    CHECK_TEXT("tool=uci_get client=\"unknown\" result=TIMED_OUT duration_ms=0", context.line);
}

TEST_CASE(AuditLogStatusCodeNames)
{
    CHECK_TEXT("OK", Policy::StatusCodeName(StatusCode::OK));
    CHECK_TEXT("INVALID_ARGUMENT", Policy::StatusCodeName(StatusCode::INVALID_ARGUMENT));
    CHECK_TEXT("NOT_FOUND", Policy::StatusCodeName(StatusCode::NOT_FOUND));
    CHECK_TEXT("PERMISSION_DENIED", Policy::StatusCodeName(StatusCode::PERMISSION_DENIED));
    CHECK_TEXT("TIMED_OUT", Policy::StatusCodeName(StatusCode::TIMED_OUT));
    CHECK_TEXT("TOO_LARGE", Policy::StatusCodeName(StatusCode::TOO_LARGE));
    CHECK_TEXT("UNAVAILABLE", Policy::StatusCodeName(StatusCode::UNAVAILABLE));
    CHECK_TEXT("INTERNAL", Policy::StatusCodeName(StatusCode::INTERNAL));
}

TEST_CASE(AuditLogRecordsEachCallOnce)
{
    CaptureContext context;
    ResetCapture(context);
    AuditLog log(CaptureWriter, &context);

    log.Record("uci_set", TextView::FromCString("client-b"), Status::Ok().code, 1);
    log.Record("uci_commit", TextView::FromCString("client-c"), Status::Fail(StatusCode::INTERNAL, "x").code, 2);

    CHECK_INT(2, context.count);
    CHECK_TEXT("tool=uci_commit client=\"client-c\" result=INTERNAL duration_ms=2", context.line);
}

TEST_CASE(AuditLogRecordDetailLine)
{
    CaptureContext context;
    ResetCapture(context);
    AuditLog log(CaptureWriter, &context);

    log.RecordDetail("uci_set", TextView::FromCString("client-a"), TextView::FromCString("network.lan.ipaddr=10.0.0.1"));

    CHECK_INT(1, context.count);
    CHECK_TEXT("tool=uci_set client=\"client-a\" change=\"network.lan.ipaddr=10.0.0.1\"", context.line);
}

TEST_CASE(AuditLogRecordDetailSanitizesSpecialCharacters)
{
    CaptureContext context;
    ResetCapture(context);
    AuditLog log(CaptureWriter, &context);

    // 换行、双引号、反斜杠和控制字符都换成问号
    log.RecordDetail("uci_set", TextView::FromCString("client-a"), TextView::FromCString("a\nb\"c\\d\x01\x7f"));

    CHECK_INT(1, context.count);
    CHECK_TEXT("tool=uci_set client=\"client-a\" change=\"a?b?c?d??\"", context.line);
    CHECK(!ContainsLineBreak(context.line));

    // 回车同样换成问号
    log.RecordDetail("uci_set", TextView::FromCString("client-a"), TextView::FromCString("line1\rline2"));
    CHECK_INT(2, context.count);
    CHECK_TEXT("tool=uci_set client=\"client-a\" change=\"line1?line2\"", context.line);
    CHECK(!ContainsLineBreak(context.line));

    // 非 ASCII 字节同样换成问号
    char highText[4];
    memset(highText, 0, sizeof(highText));
    highText[0] = 'x';
    highText[1] = static_cast<char>(0xc3);
    highText[2] = static_cast<char>(0xa9);
    highText[3] = '\0';
    log.RecordDetail("uci_set", TextView::FromCString("client-a"), TextView::FromCString(highText));
    CHECK_INT(3, context.count);
    CHECK_TEXT("tool=uci_set client=\"client-a\" change=\"x??\"", context.line);
}

TEST_CASE(AuditLogRecordDetailTruncatesTo512)
{
    CaptureContext context;
    ResetCapture(context);
    AuditLog log(CaptureWriter, &context);

    // 1000 字节的改动内容只保留前 512 字节
    char longDetail[1001];
    memset(longDetail, 'b', 1000);
    longDetail[1000] = '\0';
    log.RecordDetail("uci_set", TextView::FromCString("client-a"), TextView::FromCString(longDetail));

    CHECK_INT(1, context.count);
    char kept[513];
    memset(kept, 'b', 512);
    kept[512] = '\0';
    char expected[768];
    memset(expected, 0, sizeof(expected));
    const int written = snprintf(expected, sizeof(expected), "tool=uci_set client=\"client-a\" change=\"%s\"", kept);
    CHECK(written > 0 && static_cast<size_t>(written) < sizeof(expected));
    CHECK_TEXT(expected, context.line);
    CHECK_UINT(strlen(expected), strlen(context.line));
}
