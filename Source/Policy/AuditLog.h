// 审计日志：每次工具调用写一行文本，内容不含参数值与令牌。
// SPDX-License-Identifier: GPL-3.0-only
#pragma once

#include "Base/Status.h"
#include "Base/TextView.h"

#include <stdint.h>

namespace Policy {

// 审计行写入函数：writerContext 由调用者传入，line 是以 0 结尾的单行文本
using AuditWriter = void (*)(void* writerContext, const char* line);

// 把一行写入系统日志；openlog 由主程序负责
void WriteToSyslog(void* writerContext, const char* line);

// 审计日志：负责把工具调用整理成一行并交给写入函数
class AuditLog {
public:
    AuditLog(AuditWriter auditWriter, void* auditContext);

    // 记录一次工具调用：toolName 是工具名，clientName 来自客户端不可信
    void Record(const char* toolName, Base::TextView clientName, Base::StatusCode outcome, int64_t durationMs);

    // 记录一次改动的内容：detail 必须已经遮蔽，最多保留 512 字节
    void RecordDetail(const char* toolName, Base::TextView clientName, Base::TextView detail);

private:
    AuditWriter writer;
    void* writerContext;
};

// 取状态码的名字，与枚举成员同名
const char* StatusCodeName(Base::StatusCode code);

}
