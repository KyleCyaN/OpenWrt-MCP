// UCI 改动校验、对比与确认码摘要，以及通过 rpcd 应用改动并在超时后自动回滚。
// SPDX-License-Identifier: GPL-3.0-only
#pragma once

#include "Base/Arena.h"
#include "Base/Array.h"
#include "Base/Status.h"
#include "Base/TextBuffer.h"
#include "Base/TextView.h"
#include "Platform/UciStore.h"

#include <stddef.h>
#include <stdint.h>

namespace Platform {

// 改动的种类：新增一节、设置选项、删除选项或整节
enum class UciEditKind { ADD, SET, REMOVE };

// 一个改动。ADD：type 必填，section 可以为空（匿名节），options 是初始选项；SET：section 必须存在，options 至少一项；
// REMOVE：options 只看 name，optionCount 为 0 时删除整节
struct UciEdit { UciEditKind kind; Base::TextView config; Base::TextView section; Base::TextView type; const UciOption* options; size_t optionCount; };

// 一条对比：改动前后的值；没有值时 hasOld 或 hasNew 为 false；密码已经遮蔽，列表用空格连接
struct UciDifference { Base::TextView config; Base::TextView section; Base::TextView option; bool hasOld; Base::TextView oldValue; bool hasNew; Base::TextView newValue; };

// 等待确认的改动；expiresAtMs 是 CLOCK_MONOTONIC 的毫秒时刻
struct PendingUciChange { Base::TextView handle; int64_t expiresAtMs; };

// 确认或撤销的结果
enum class UciChangeState { CONFIRMED, ROLLED_BACK, EXPIRED };

// 调用 ubus 的函数；测试时可以换成假的
using UbusCall = Base::Status (*)(void* context, const char* objectName, const char* methodName, const char* argumentsJson, int timeoutMs, Base::TextBuffer& reply);

// 检查改动：名字、数量、值的内容、节是否存在；openwrt-mcp 和 rpcd 两个配置不允许改
[[nodiscard]] Base::Status ValidateUciEdits(Base::Arena& arena, const UciDirectories& directories, const Base::Array<UciEdit>& edits);

// 改动前后的对比
[[nodiscard]] Base::Status CompareUciEdits(Base::Arena& arena, const UciDirectories& directories, const Base::Array<UciEdit>& edits, Base::Array<UciDifference>& differences);

// 把全部改动和相关配置当前内容的摘要写成规范文本，作为确认码绑定的内容；文本含有未遮蔽的值，不能写进结果或日志
[[nodiscard]] Base::Status AppendUciBinding(const UciDirectories& directories, const Base::Array<UciEdit>& edits, Base::TextBuffer& boundText);

// 通过 rpcd 应用改动：在 rollbackSeconds 内没有确认就由 rpcd 自动恢复
class UciRollback {
public:
    // call 为 nullptr 时使用真正的 ubus
    UciRollback(const char* stateDirectory, UbusCall call, void* callContext);

    // 本机的 rpcd 是否提供需要的方法
    static bool IsAvailable();

    // 应用；已经有等待确认的改动时返回 UNAVAILABLE "another change is waiting for confirmation"
    [[nodiscard]] Base::Status Apply(Base::Arena& arena, const Base::Array<UciEdit>& edits, int rollbackSeconds, int64_t deadlineMs, PendingUciChange& change);

    // 确认；已经过期时 state 为 EXPIRED；句柄不对返回 NOT_FOUND
    [[nodiscard]] Base::Status Confirm(Base::TextView handle, int64_t deadlineMs, UciChangeState& state);

    // 立即撤销
    [[nodiscard]] Base::Status Rollback(Base::TextView handle, int64_t deadlineMs, UciChangeState& state);

private:
    const char* directory;
    UbusCall ubusCall;
    void* ubusContext;
};

// 状态名：confirmed、rolled_back、expired
const char* UciChangeStateName(UciChangeState state);

}
