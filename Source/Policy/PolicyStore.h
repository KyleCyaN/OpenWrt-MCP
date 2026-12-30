// 策略存储：从 UCI 配置读取授权，默认只开放只读工具。
// SPDX-License-Identifier: GPL-3.0-only
#pragma once

#include "Base/Arena.h"
#include "Base/Array.h"
#include "Base/Status.h"
#include "Base/TextView.h"
#include "Policy/AuditLog.h"
#include "Policy/Policy.h"
#include "Policy/ToolGuard.h"
#include "Tools/Tool.h"

#include <stddef.h>
#include <stdint.h>
#include <sys/types.h>

namespace Policy {

// 策略存储：加载 UCI 配置，按配置判断工具是否可用，并把每次调用写入审计日志
class PolicyStore : public PolicyGate, public ToolGuard {
public:
    PolicyStore(const char* configDirectory, uid_t requiredOwner, AuditLog& auditLog);

    // 读取配置；任何一步失败时保持清空后的状态
    [[nodiscard]] Base::Status Load(Base::Arena& arena);

    // 当前配置，未加载时为清空后的状态
    const ServerConfig& Config() const;

    // 把令牌摘要写入配置文件并更新内存
    [[nodiscard]] Base::Status SaveTokenHash(const uint8_t* tokenHash);

    bool IsVisible(const Tools::ToolSpec& tool) override;

    [[nodiscard]] Base::Status CheckCall(const Tools::ToolSpec& tool) override;

    void RecordCall(const Tools::ToolSpec& tool, Base::TextView clientName, Base::Status outcome, int64_t durationMs) override;

    // 改动类工具使用的授权范围；已加载时返回本对象，没有加载时返回空指针
    ToolGuard* Guard() override;

    // 用户在配置文件里写下的授权范围，未加载时数组为空
    const ToolGrants& Grants() const override;

    // 确认码等状态文件的目录
    const char* StateDirectory() const override;

    // 把一次改动的内容写进审计日志
    void RecordDetail(const char* toolName, Base::TextView clientName, Base::TextView detail) override;

private:
    // 核对配置文件的存在、类型、所有者与权限
    [[nodiscard]] Base::Status CheckFile(char* filePath, size_t filePathBytes) const;

    // 工具是否被授权
    bool IsAllowed(const Tools::ToolSpec& tool) const;

    // 恢复到未加载状态
    void Clear();

    const char* directory;
    uid_t owner;
    AuditLog& log;
    ServerConfig serverConfig;
    const Base::Array<Base::TextView>* allowedTools;
    ToolGrants toolGrants;
    bool loaded;
};

}
