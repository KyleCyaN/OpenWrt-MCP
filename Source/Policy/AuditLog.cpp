// 审计日志实现：在固定大小的局部缓冲里拼出一行，不依赖 Arena。
// SPDX-License-Identifier: GPL-3.0-only

#include "Policy/AuditLog.h"

#include <stddef.h>
#include <stdio.h>
#include <string.h>
#include <syslog.h>

namespace Policy {

namespace {
// 客户端名称最多保留的字节数
const size_t MAX_CLIENT_BYTES = 64;

// 改动内容最多保留的字节数
const size_t MAX_DETAIL_BYTES = 512;

// 整行文本的缓冲大小：标签、64 字节名称、状态码名、64 位毫秒数与结尾的 0 都装得下
const size_t AUDIT_LINE_BYTES = 256;

// 改动详情行的缓冲大小：工具名、64 字节名称、512 字节改动内容与结尾的 0 都装得下
const size_t DETAIL_LINE_BYTES = 768;

// 客户端名称为空时使用的文本
const char* const UNKNOWN_CLIENT = "unknown";

// 把不可信的字节换成问号：控制字符、0x7F、非 ASCII 字节、双引号和反斜杠
char SanitizeClientByte(char value)
{
    unsigned char byte = static_cast<unsigned char>(value);
    if (byte < 0x20 || byte == 0x7f || byte >= 0x80) {
        return '?';
    }
    if (value == '"' || value == '\\') {
        return '?';
    }
    return value;
}

// 把客户端名称清洗到 output，最多 MAX_CLIENT_BYTES 字节，并补上结尾的 0；空名称写成 unknown
void FormatClientName(Base::TextView clientName, char (&output)[MAX_CLIENT_BYTES + 1])
{
    if (clientName.length == 0 || clientName.data == nullptr) {
        size_t unknownLength = strlen(UNKNOWN_CLIENT);
        memcpy(output, UNKNOWN_CLIENT, unknownLength);
        output[unknownLength] = '\0';
        return;
    }
    size_t length = clientName.length;
    if (length > MAX_CLIENT_BYTES) {
        length = MAX_CLIENT_BYTES;
    }
    for (size_t index = 0; index < length; ++index) {
        output[index] = SanitizeClientByte(clientName.data[index]);
    }
    output[length] = '\0';
}

// 把改动内容清洗到 output，最多 MAX_DETAIL_BYTES 字节，并补上结尾的 0
void FormatDetail(Base::TextView detail, char (&output)[MAX_DETAIL_BYTES + 1])
{
    if (detail.data == nullptr) {
        output[0] = '\0';
        return;
    }
    size_t length = detail.length;
    if (length > MAX_DETAIL_BYTES) {
        length = MAX_DETAIL_BYTES;
    }
    for (size_t index = 0; index < length; ++index) {
        output[index] = SanitizeClientByte(detail.data[index]);
    }
    output[length] = '\0';
}
}

void WriteToSyslog(void* writerContext, const char* line)
{
    (void)writerContext;
    syslog(LOG_DAEMON | LOG_NOTICE, "%s", line);
}

AuditLog::AuditLog(AuditWriter auditWriter, void* auditContext)
{
    writer = auditWriter;
    writerContext = auditContext;
}

void AuditLog::Record(const char* toolName, Base::TextView clientName, Base::StatusCode outcome, int64_t durationMs)
{
    if (writer == nullptr) {
        return;
    }
    char clientText[MAX_CLIENT_BYTES + 1];
    FormatClientName(clientName, clientText);
    char line[AUDIT_LINE_BYTES];
    const char* toolText = toolName == nullptr ? "" : toolName;
    snprintf(line, sizeof(line), "tool=%s client=\"%s\" result=%s duration_ms=%lld", toolText, clientText,
        StatusCodeName(outcome), static_cast<long long>(durationMs));
    writer(writerContext, line);
}

void AuditLog::RecordDetail(const char* toolName, Base::TextView clientName, Base::TextView detail)
{
    if (writer == nullptr) {
        return;
    }
    char clientText[MAX_CLIENT_BYTES + 1];
    FormatClientName(clientName, clientText);
    char detailText[MAX_DETAIL_BYTES + 1];
    FormatDetail(detail, detailText);
    char line[DETAIL_LINE_BYTES];
    const char* toolText = toolName == nullptr ? "" : toolName;
    snprintf(line, sizeof(line), "tool=%s client=\"%s\" change=\"%s\"", toolText, clientText, detailText);
    writer(writerContext, line);
}

const char* StatusCodeName(Base::StatusCode code)
{
    switch (code) {
    case Base::StatusCode::OK:
        return "OK";
    case Base::StatusCode::INVALID_ARGUMENT:
        return "INVALID_ARGUMENT";
    case Base::StatusCode::NOT_FOUND:
        return "NOT_FOUND";
    case Base::StatusCode::PERMISSION_DENIED:
        return "PERMISSION_DENIED";
    case Base::StatusCode::TIMED_OUT:
        return "TIMED_OUT";
    case Base::StatusCode::TOO_LARGE:
        return "TOO_LARGE";
    case Base::StatusCode::UNAVAILABLE:
        return "UNAVAILABLE";
    case Base::StatusCode::INTERNAL:
        return "INTERNAL";
    }
    return "UNKNOWN";
}

}
