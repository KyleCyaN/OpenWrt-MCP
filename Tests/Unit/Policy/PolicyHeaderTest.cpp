// 策略接口头文件的单元测试：通过基类引用核对 CheckCall 与 RecordCall。
// SPDX-License-Identifier: GPL-3.0-only
#include "Policy/Policy.h"

#include "Support/TestFramework.h"

using Base::Status;
using Base::StatusCode;
using Base::TextView;
using Policy::PolicyGate;
using Tools::RiskLevel;
using Tools::ToolSpec;

namespace {
// 测试用策略闸门：只允许 READ_ONLY，记录每次调用
class CountingGate : public PolicyGate {
public:
    CountingGate() : recordedCount(0) {}

    bool IsVisible(const Tools::ToolSpec& tool) override
    {
        return tool.risk == RiskLevel::READ_ONLY;
    }

    [[nodiscard]] Status CheckCall(const Tools::ToolSpec& tool) override
    {
        if (tool.risk == RiskLevel::READ_ONLY) {
            return Status::Ok();
        }
        return Status::Fail(StatusCode::PERMISSION_DENIED, "tool requires permission");
    }

    void RecordCall(const Tools::ToolSpec& tool, Base::TextView clientName, Base::Status outcome, int64_t durationMs) override
    {
        (void)tool;
        (void)clientName;
        (void)outcome;
        (void)durationMs;
        ++recordedCount;
    }

    int recordedCount;
};

// 只读工具
const ToolSpec READ_ONLY_SPEC = {
    "read_tool", "Read Tool", "Read only tool", "{\"type\":\"object\"}", RiskLevel::READ_ONLY, nullptr, nullptr,
};

// 危险工具
const ToolSpec DANGEROUS_SPEC = {
    "dangerous_tool", "Dangerous Tool", "Dangerous tool", "{\"type\":\"object\"}", RiskLevel::DANGEROUS, nullptr, nullptr,
};
}

TEST_CASE(PolicyGateCheckCall)
{
    CountingGate gate;
    PolicyGate& gateReference = gate;

    CHECK(gateReference.IsVisible(READ_ONLY_SPEC));
    CHECK(!gateReference.IsVisible(DANGEROUS_SPEC));

    Status readStatus = gateReference.CheckCall(READ_ONLY_SPEC);
    CHECK(readStatus.IsOk());
    CHECK(readStatus.code == StatusCode::OK);
    gateReference.RecordCall(READ_ONLY_SPEC, TextView::FromCString("client-a"), readStatus, 1);

    Status dangerousStatus = gateReference.CheckCall(DANGEROUS_SPEC);
    CHECK(!dangerousStatus.IsOk());
    CHECK(dangerousStatus.code == StatusCode::PERMISSION_DENIED);
    gateReference.RecordCall(DANGEROUS_SPEC, TextView::FromCString("client-b"), dangerousStatus, 2);

    CHECK_INT(2, gate.recordedCount);
}
