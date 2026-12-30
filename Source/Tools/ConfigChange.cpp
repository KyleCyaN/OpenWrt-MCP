// 配置改动的共同流程实现：校验、对比、确认码、快照、审计与带自动回滚的应用。
// SPDX-License-Identifier: GPL-3.0-only
#include "Tools/ConfigChange.h"

#include "Base/Arena.h"
#include "Base/TextBuffer.h"
#include "Json/JsonWriter.h"
#include "Platform/ConfigSnapshot.h"
#include "Policy/ConfirmCode.h"
#include "Policy/ToolGuard.h"
#include "System/Clock.h"
#include "Tools/GuardSupport.h"

#include <stddef.h>
#include <stdint.h>
#include <time.h>

namespace Tools {

namespace {

// 局部内存池的块大小与总上限
const size_t LOCAL_ARENA_CHUNK_BYTES = 65536;
const size_t LOCAL_ARENA_MAX_BYTES = 16777216;
// 确认码绑定文本的缓冲上限
const size_t BINDING_BUFFER_MAX_BYTES = 262144;
// 返回结果中最多包含的改动条数与文本字节上限
const size_t MAX_RESULT_CHANGES = 200;
const size_t MAX_RESULT_CHANGE_BYTES = 120000;
// 审计日志详情的最大字节数
const size_t MAX_AUDIT_DETAIL_BYTES = 512;
// 自动回滚超时的允许范围与默认值（秒）
const int MIN_ROLLBACK_SECONDS = 30;
const int MAX_ROLLBACK_SECONDS = 600;
const int DEFAULT_ROLLBACK_SECONDS = 60;
// 应用成功后的下一步提示文本
const char* const NEXT_STEP_APPLIED =
    "The change is active but will be rolled back automatically. Check that the device still works, then call uci_confirm with this handle before the deadline.";

void WriteDifferences(Json::JsonWriter& result, const Base::Array<Platform::UciDifference>& differences)
{
    result.Key("changes");
    result.BeginArray();
    size_t totalBytes = 0;
    size_t writtenCount = 0;
    bool truncated = false;
    for (size_t index = 0; index < differences.Count(); ++index) {
        if (writtenCount >= MAX_RESULT_CHANGES || totalBytes >= MAX_RESULT_CHANGE_BYTES) {
            truncated = true;
            break;
        }
        const Platform::UciDifference& diff = differences.At(index);
        result.BeginObject();
        result.Key("config");
        result.Text(diff.config);
        result.Key("section");
        result.Text(diff.section);
        if (diff.option.length > 0) {
            result.Key("option");
            result.Text(diff.option);
        }
        if (diff.hasOld) {
            result.Key("old");
            result.Text(diff.oldValue);
        }
        if (diff.hasNew) {
            result.Key("new");
            result.Text(diff.newValue);
        }
        result.EndObject();

        totalBytes += diff.config.length + diff.section.length + diff.option.length;
        if (diff.hasOld) {
            totalBytes += diff.oldValue.length;
        }
        if (diff.hasNew) {
            totalBytes += diff.newValue.length;
        }
        ++writtenCount;
    }
    result.EndArray();
    result.Key("changeCount");
    result.Uint64(static_cast<uint64_t>(differences.Count()));
    result.Key("truncated");
    result.Bool(truncated);
}

void WriteWarnings(Json::JsonWriter& result, const Base::Array<Base::TextView>* warnings)
{
    result.Key("warnings");
    result.BeginArray();
    if (warnings != nullptr) {
        for (size_t index = 0; index < warnings->Count(); ++index) {
            result.Text(warnings->At(index));
        }
    }
    result.EndArray();
}

Base::TextView BuildAuditDetail(Base::Arena& arena, const Base::Array<Platform::UciEdit>& edits)
{
    Base::TextBuffer buffer(arena, MAX_AUDIT_DETAIL_BYTES);
    // 审计日志只记录配置项名称，超出 512 字节时截断即可
    (void)buffer.Append(Base::TextView::FromCString("uci: "));
    bool firstItem = true;
    for (size_t index = 0; index < edits.Count(); ++index) {
        const Platform::UciEdit& edit = edits.At(index);
        if (edit.options != nullptr && edit.optionCount > 0) {
            for (size_t optionIndex = 0; optionIndex < edit.optionCount; ++optionIndex) {
                if (!firstItem) {
                    (void)buffer.Append(Base::TextView::FromCString(", "));
                }
                firstItem = false;
                (void)buffer.Append(edit.config);
                (void)buffer.Append(Base::TextView::FromCString("."));
                (void)buffer.Append(edit.section);
                (void)buffer.Append(Base::TextView::FromCString("."));
                (void)buffer.Append(edit.options[optionIndex].name);
            }
        } else {
            if (!firstItem) {
                (void)buffer.Append(Base::TextView::FromCString(", "));
            }
            firstItem = false;
            (void)buffer.Append(edit.config);
            (void)buffer.Append(Base::TextView::FromCString("."));
            (void)buffer.Append(edit.section);
        }
    }
    return buffer.View();
}

Base::Status CollectUniqueConfigs(const Base::Array<Platform::UciEdit>& edits, Base::Array<Base::TextView>& configNames)
{
    for (size_t index = 0; index < edits.Count(); ++index) {
        Base::TextView config = edits.At(index).config;
        bool exists = false;
        for (size_t existingIndex = 0; existingIndex < configNames.Count(); ++existingIndex) {
            if (configNames.At(existingIndex).Equals(config)) {
                exists = true;
                break;
            }
        }
        if (!exists) {
            Base::Status status = configNames.Push(config);
            if (!status.IsOk()) {
                return status;
            }
        }
    }
    return Base::Status::Ok();
}

}

Base::Status RunConfigChange(ToolContext& context, const ConfigChangeRequest& request, Json::JsonWriter& result)
{
    Policy::ToolGuard* guard = nullptr;
    Base::Status status = RequireGuard(context, guard);
    if (!status.IsOk()) {
        return status;
    }
    if (request.edits == nullptr) {
        return Base::Status::Fail(Base::StatusCode::INTERNAL, "no changes");
    }

    const Platform::UciDirectories* directories = &Platform::SYSTEM_UCI_DIRECTORIES;
    const char* snapshotRoot = Platform::SNAPSHOT_ROOT;
    Platform::UbusCall ubusCall = nullptr;
    void* ubusContext = nullptr;
    if (request.environment != nullptr) {
        if (request.environment->directories != nullptr) {
            directories = request.environment->directories;
        }
        if (request.environment->snapshotRoot != nullptr) {
            snapshotRoot = request.environment->snapshotRoot;
        }
        ubusCall = request.environment->ubusCall;
        ubusContext = request.environment->ubusContext;
    }

    Base::Arena localArena(LOCAL_ARENA_CHUNK_BYTES, LOCAL_ARENA_MAX_BYTES);
    status = Platform::ValidateUciEdits(localArena, *directories, *request.edits);
    if (!status.IsOk()) {
        return status;
    }

    Base::Array<Platform::UciDifference> differences(localArena);
    status = Platform::CompareUciEdits(localArena, *directories, *request.edits, differences);
    if (!status.IsOk()) {
        return status;
    }

    Base::TextBuffer boundText(localArena, BINDING_BUFFER_MAX_BYTES);
    // 截断状态在写入结束后统一检查
    (void)boundText.Append(Base::TextView::FromCString("rollback="));
    (void)boundText.AppendInt64(static_cast<int64_t>(request.rollbackSeconds));
    (void)boundText.Append(Base::TextView::FromCString("\n"));

    status = Platform::AppendUciBinding(*directories, *request.edits, boundText);
    if (!status.IsOk()) {
        return status;
    }
    if (request.warnings != nullptr) {
        for (size_t index = 0; index < request.warnings->Count(); ++index) {
            (void)boundText.Append(request.warnings->At(index));
            (void)boundText.Append(Base::TextView::FromCString("\n"));
        }
    }
    if (boundText.IsTruncated()) {
        return Base::Status::Fail(Base::StatusCode::TOO_LARGE, "too many changes in one call");
    }

    Confirmation confirmation = {};
    status = CheckConfirmation(context, request.toolName, boundText.View(), request.confirmCode, confirmation);
    if (!status.IsOk()) {
        return status;
    }

    if (!confirmation.isConfirmed) {
        result.BeginObject();
        WriteDifferences(result, differences);
        WriteWarnings(result, request.warnings);
        result.Key("rollbackSeconds");
        result.Int64(static_cast<int64_t>(request.rollbackSeconds));
        WriteConfirmationRequest(result, confirmation);
        WriteDataNotice(result);
        result.EndObject();
        return Base::Status::Ok();
    }

    Base::TextView auditDetail = BuildAuditDetail(localArena, *request.edits);
    RecordChange(context, request.toolName, auditDetail);

    Base::Array<Base::TextView> configNames(localArena);
    status = CollectUniqueConfigs(*request.edits, configNames);
    if (!status.IsOk()) {
        return status;
    }

    Platform::ConfigSnapshot snapshot = {};
    const int64_t nowSeconds = static_cast<int64_t>(time(nullptr));
    status = Platform::CreateConfigSnapshot(localArena, snapshotRoot, directories->config, configNames, nowSeconds, snapshot);
    if (!status.IsOk()) {
        return status;
    }

    Platform::UciRollback rollback(guard->StateDirectory(), ubusCall, ubusContext);
    Platform::PendingUciChange pending = {};
    status = rollback.Apply(localArena, *request.edits, request.rollbackSeconds, context.deadlineMs, pending);
    if (!status.IsOk()) {
        return status;
    }

    const int64_t nowMs = System::MonotonicMs();
    int64_t confirmWithinSeconds = (pending.expiresAtMs - nowMs) / 1000;
    if (confirmWithinSeconds < 0) {
        confirmWithinSeconds = 0;
    }

    result.BeginObject();
    result.Key("applied");
    result.Bool(true);
    WriteDifferences(result, differences);
    WriteWarnings(result, request.warnings);
    result.Key("handle");
    result.Text(pending.handle);
    result.Key("confirmWithinSeconds");
    result.Int64(confirmWithinSeconds);
    result.Key("snapshot");
    result.Text(snapshot.path);
    result.Key("nextStep");
    result.Text(Base::TextView::FromCString(NEXT_STEP_APPLIED));
    WriteDataNotice(result);
    result.EndObject();
    return Base::Status::Ok();
}

Base::Status ReadConfigChangeArguments(const ToolArguments& arguments, int& rollbackSeconds, Base::TextView& confirmCode)
{
    rollbackSeconds = DEFAULT_ROLLBACK_SECONDS;
    confirmCode = {nullptr, 0};

    int64_t rollbackValue = static_cast<int64_t>(DEFAULT_ROLLBACK_SECONDS);
    Base::Status status = arguments.ReadInt64(
        "rollback_seconds",
        static_cast<int64_t>(MIN_ROLLBACK_SECONDS),
        static_cast<int64_t>(MAX_ROLLBACK_SECONDS),
        rollbackValue);
    if (!status.IsOk()) {
        return status;
    }
    rollbackSeconds = static_cast<int>(rollbackValue);

    return arguments.ReadText("confirm_code", Policy::CONFIRM_CODE_LENGTH, confirmCode);
}

bool IsConfigChangeAvailable()
{
    return Platform::UciRollback::IsAvailable();
}

}
