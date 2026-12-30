// uci_apply 工具：预览并应用 UCI 配置改动，支持自动回滚与一次性确认码。
// SPDX-License-Identifier: GPL-3.0-only

#include "Base/Arena.h"
#include "Base/Array.h"
#include "Base/Status.h"
#include "Base/TextBuffer.h"
#include "Base/TextView.h"
#include "Json/JsonValue.h"
#include "Json/JsonWriter.h"
#include "Platform/UciRollback.h"
#include "Platform/UciStore.h"
#include "Tools/ConfigChange.h"
#include "Tools/Tool.h"
#include "Tools/ToolSupport.h"

#include <stddef.h>

namespace Tools::UciApply {
Base::Status ApplyUciChanges(
    ToolContext& context,
    const Json::JsonValue& arguments,
    const ConfigChangeEnvironment* environment,
    Json::JsonWriter& result);
}

namespace {

using Base::Arena;
using Base::Array;
using Base::Status;
using Base::StatusCode;
using Base::TextBuffer;
using Base::TextView;
using Json::JsonMemberCursor;
using Json::JsonType;
using Json::JsonValue;
using Json::JsonWriter;
using Platform::UciEdit;
using Platform::UciEditKind;
using Platform::UciOption;
using Tools::ConfigChangeEnvironment;
using Tools::ConfigChangeRequest;
using Tools::CopyText;
using Tools::ReadConfigChangeArguments;
using Tools::RiskLevel;
using Tools::RunConfigChange;
using Tools::ToolArguments;
using Tools::ToolContext;
using Tools::ToolSpec;

const char* const ALLOWED_TOP_ARGUMENTS[] = {"changes", "rollback_seconds", "confirm_code"};
const size_t MAX_CHANGES = 200;
const size_t LOCAL_ARENA_CHUNK_BYTES = 65536;
const size_t LOCAL_ARENA_MAX_BYTES = 16777216;
const size_t MAX_ERROR_BYTES = 256;

Status MakeChangeError(Arena& arena, size_t index, const char* problem)
{
    TextBuffer buffer(arena, MAX_ERROR_BYTES);
    if (!buffer.Append(TextView::FromCString("changes[")).IsOk() ||
        !buffer.AppendUint64(static_cast<uint64_t>(index)).IsOk() ||
        !buffer.Append(TextView::FromCString("]: ")).IsOk() ||
        !buffer.Append(TextView::FromCString(problem)).IsOk()) {
        return Status::Fail(StatusCode::INVALID_ARGUMENT, "changes: invalid");
    }
    const char* message = nullptr;
    if (!buffer.ToCString(message).IsOk()) {
        return Status::Fail(StatusCode::INVALID_ARGUMENT, "changes: invalid");
    }
    return Status::Fail(StatusCode::INVALID_ARGUMENT, message);
}

bool IsAllowedItemMember(TextView name)
{
    return name.Equals(TextView::FromCString("action")) ||
           name.Equals(TextView::FromCString("config")) ||
           name.Equals(TextView::FromCString("section")) ||
           name.Equals(TextView::FromCString("type")) ||
           name.Equals(TextView::FromCString("option")) ||
           name.Equals(TextView::FromCString("value")) ||
           name.Equals(TextView::FromCString("values")) ||
           name.Equals(TextView::FromCString("options"));
}

Status ParseTextArray(
    Arena& localArena,
    Arena& errorArena,
    size_t index,
    const char* fieldName,
    const JsonValue& arrayValue,
    const TextView*& outValues,
    size_t& outCount)
{
    if (arrayValue.Type() != JsonType::ARRAY) {
        return MakeChangeError(errorArena, index, fieldName);
    }
    const size_t count = arrayValue.ItemCount();
    if (count == 0) {
        outValues = nullptr;
        outCount = 0;
        return Status::Ok();
    }
    TextView* items = static_cast<TextView*>(localArena.Allocate(count * sizeof(TextView), alignof(TextView)));
    if (items == nullptr) {
        return Status::Fail(StatusCode::UNAVAILABLE, "out of request memory");
    }
    for (size_t itemIndex = 0; itemIndex < count; ++itemIndex) {
        JsonValue element;
        if (!arrayValue.ItemAt(itemIndex, element)) {
            return MakeChangeError(errorArena, index, fieldName);
        }
        TextView text = {nullptr, 0};
        if (!element.GetText(text)) {
            return MakeChangeError(errorArena, index, fieldName);
        }
        const TextView copied = CopyText(localArena, text);
        if (text.length > 0 && copied.data == nullptr) {
            return Status::Fail(StatusCode::UNAVAILABLE, "out of request memory");
        }
        items[itemIndex] = copied;
    }
    outValues = items;
    outCount = count;
    return Status::Ok();
}

Status ParseSingleValue(
    Arena& localArena,
    Arena& errorArena,
    size_t index,
    const char* fieldName,
    const JsonValue& valueNode,
    const TextView*& outValues,
    size_t& outCount)
{
    TextView text = {nullptr, 0};
    if (!valueNode.GetText(text)) {
        return MakeChangeError(errorArena, index, fieldName);
    }
    TextView* single = static_cast<TextView*>(localArena.Allocate(sizeof(TextView), alignof(TextView)));
    if (single == nullptr) {
        return Status::Fail(StatusCode::UNAVAILABLE, "out of request memory");
    }
    const TextView copied = CopyText(localArena, text);
    if (text.length > 0 && copied.data == nullptr) {
        return Status::Fail(StatusCode::UNAVAILABLE, "out of request memory");
    }
    *single = copied;
    outValues = single;
    outCount = 1;
    return Status::Ok();
}

Status ParseAddOptions(
    Arena& localArena,
    Arena& errorArena,
    size_t index,
    const JsonValue& optionsNode,
    const UciOption*& outOptions,
    size_t& outCount)
{
    if (optionsNode.Type() != JsonType::OBJECT) {
        return MakeChangeError(errorArena, index, "options must be an object");
    }
    size_t memberCount = 0;
    {
        JsonMemberCursor countCursor(optionsNode);
        TextView memberName = {nullptr, 0};
        JsonValue memberValue;
        while (countCursor.Next(memberName, memberValue)) {
            ++memberCount;
        }
    }
    if (memberCount == 0) {
        outOptions = nullptr;
        outCount = 0;
        return Status::Ok();
    }
    UciOption* options = static_cast<UciOption*>(localArena.Allocate(memberCount * sizeof(UciOption), alignof(UciOption)));
    if (options == nullptr) {
        return Status::Fail(StatusCode::UNAVAILABLE, "out of request memory");
    }
    JsonMemberCursor cursor(optionsNode);
    TextView memberName = {nullptr, 0};
    JsonValue memberValue;
    size_t optionIndex = 0;
    while (cursor.Next(memberName, memberValue)) {
        const TextView copiedName = CopyText(localArena, memberName);
        if (memberName.length > 0 && copiedName.data == nullptr) {
            return Status::Fail(StatusCode::UNAVAILABLE, "out of request memory");
        }
        const TextView* values = nullptr;
        size_t valueCount = 0;
        bool isList = false;
        if (memberValue.Type() == JsonType::TEXT) {
            const Status valueStatus = ParseSingleValue(localArena, errorArena, index, "options value must be text or text array", memberValue, values, valueCount);
            if (!valueStatus.IsOk()) {
                return valueStatus;
            }
            isList = false;
        } else if (memberValue.Type() == JsonType::ARRAY) {
            const Status arrayStatus = ParseTextArray(localArena, errorArena, index, "options value must be text or text array", memberValue, values, valueCount);
            if (!arrayStatus.IsOk()) {
                return arrayStatus;
            }
            isList = true;
        } else {
            return MakeChangeError(errorArena, index, "options value must be text or text array");
        }
        options[optionIndex] = {copiedName, values, valueCount, isList};
        ++optionIndex;
    }
    outOptions = options;
    outCount = memberCount;
    return Status::Ok();
}

Status ParseSingleChange(
    Arena& localArena,
    Arena& errorArena,
    size_t index,
    const JsonValue& item,
    UciEdit& edit)
{
    if (item.Type() != JsonType::OBJECT) {
        return MakeChangeError(errorArena, index, "must be an object");
    }
    JsonMemberCursor cursor(item);
    TextView memberName = {nullptr, 0};
    JsonValue memberValue;
    while (cursor.Next(memberName, memberValue)) {
        if (!IsAllowedItemMember(memberName)) {
            return MakeChangeError(errorArena, index, "unknown member");
        }
    }

    JsonValue actionNode;
    TextView actionText = {nullptr, 0};
    if (!item.FindMember("action", actionNode) || !actionNode.GetText(actionText)) {
        return MakeChangeError(errorArena, index, "action is required");
    }
    UciEditKind kind = UciEditKind::ADD;
    if (actionText.Equals(TextView::FromCString("add"))) {
        kind = UciEditKind::ADD;
    } else if (actionText.Equals(TextView::FromCString("set"))) {
        kind = UciEditKind::SET;
    } else if (actionText.Equals(TextView::FromCString("remove"))) {
        kind = UciEditKind::REMOVE;
    } else {
        return MakeChangeError(errorArena, index, "action must be add, set, or remove");
    }

    JsonValue configNode;
    TextView configText = {nullptr, 0};
    if (!item.FindMember("config", configNode) || !configNode.GetText(configText) || configText.length == 0) {
        return MakeChangeError(errorArena, index, "config is required");
    }
    const TextView copiedConfig = CopyText(localArena, configText);
    if (copiedConfig.data == nullptr) {
        return Status::Fail(StatusCode::UNAVAILABLE, "out of request memory");
    }

    JsonValue sectionNode;
    const bool hasSection = item.FindMember("section", sectionNode) && sectionNode.Type() != JsonType::NONE;
    TextView sectionText = {nullptr, 0};
    if (hasSection) {
        if (!sectionNode.GetText(sectionText)) {
            return MakeChangeError(errorArena, index, "section must be text");
        }
        sectionText = CopyText(localArena, sectionText);
        if (sectionNode.Type() == JsonType::TEXT && sectionText.data == nullptr) {
            return Status::Fail(StatusCode::UNAVAILABLE, "out of request memory");
        }
    }

    JsonValue typeNode;
    const bool hasType = item.FindMember("type", typeNode) && typeNode.Type() != JsonType::NONE;
    JsonValue optionNode;
    const bool hasOption = item.FindMember("option", optionNode) && optionNode.Type() != JsonType::NONE;
    JsonValue valueNode;
    const bool hasValue = item.FindMember("value", valueNode) && valueNode.Type() != JsonType::NONE;
    JsonValue valuesNode;
    const bool hasValues = item.FindMember("values", valuesNode) && valuesNode.Type() != JsonType::NONE;
    JsonValue optionsNode;
    const bool hasOptions = item.FindMember("options", optionsNode) && optionsNode.Type() != JsonType::NONE;

    if (kind == UciEditKind::ADD) {
        if (hasOption || hasValue || hasValues) {
            return MakeChangeError(errorArena, index, "add does not allow option, value, or values");
        }
        TextView typeText = {nullptr, 0};
        if (!hasType || !typeNode.GetText(typeText) || typeText.length == 0) {
            return MakeChangeError(errorArena, index, "type is required");
        }
        const TextView copiedType = CopyText(localArena, typeText);
        if (copiedType.data == nullptr) {
            return Status::Fail(StatusCode::UNAVAILABLE, "out of request memory");
        }
        const UciOption* options = nullptr;
        size_t optionCount = 0;
        if (hasOptions) {
            const Status optionsStatus = ParseAddOptions(localArena, errorArena, index, optionsNode, options, optionCount);
            if (!optionsStatus.IsOk()) {
                return optionsStatus;
            }
        }
        edit = {UciEditKind::ADD, copiedConfig, sectionText, copiedType, options, optionCount};
        return Status::Ok();
    }

    if (kind == UciEditKind::SET) {
        if (hasType || hasOptions) {
            return MakeChangeError(errorArena, index, "set does not allow type or options");
        }
        if (!hasSection || sectionText.length == 0) {
            return MakeChangeError(errorArena, index, "section is required");
        }
        TextView optionText = {nullptr, 0};
        if (!hasOption || !optionNode.GetText(optionText) || optionText.length == 0) {
            return MakeChangeError(errorArena, index, "option is required");
        }
        const TextView copiedOption = CopyText(localArena, optionText);
        if (copiedOption.data == nullptr) {
            return Status::Fail(StatusCode::UNAVAILABLE, "out of request memory");
        }
        if (hasValue == hasValues) {
            return MakeChangeError(errorArena, index, "set requires exactly one of value or values");
        }
        const TextView* values = nullptr;
        size_t valueCount = 0;
        bool isList = false;
        if (hasValue) {
            const Status valueStatus = ParseSingleValue(localArena, errorArena, index, "value must be text", valueNode, values, valueCount);
            if (!valueStatus.IsOk()) {
                return valueStatus;
            }
            isList = false;
        } else {
            const Status arrayStatus = ParseTextArray(localArena, errorArena, index, "values must be text array", valuesNode, values, valueCount);
            if (!arrayStatus.IsOk()) {
                return arrayStatus;
            }
            isList = true;
        }
        UciOption* singleOption = static_cast<UciOption*>(localArena.Allocate(sizeof(UciOption), alignof(UciOption)));
        if (singleOption == nullptr) {
            return Status::Fail(StatusCode::UNAVAILABLE, "out of request memory");
        }
        *singleOption = {copiedOption, values, valueCount, isList};
        edit = {UciEditKind::SET, copiedConfig, sectionText, {nullptr, 0}, singleOption, 1};
        return Status::Ok();
    }

    // UciEditKind::REMOVE
    if (hasType || hasValue || hasValues || hasOptions) {
        return MakeChangeError(errorArena, index, "remove does not allow type, value, values, or options");
    }
    if (!hasSection || sectionText.length == 0) {
        return MakeChangeError(errorArena, index, "section is required");
    }
    if (hasOption) {
        TextView optionText = {nullptr, 0};
        if (!optionNode.GetText(optionText) || optionText.length == 0) {
            return MakeChangeError(errorArena, index, "option must be non-empty text");
        }
        const TextView copiedOption = CopyText(localArena, optionText);
        if (copiedOption.data == nullptr) {
            return Status::Fail(StatusCode::UNAVAILABLE, "out of request memory");
        }
        UciOption* singleOption = static_cast<UciOption*>(localArena.Allocate(sizeof(UciOption), alignof(UciOption)));
        if (singleOption == nullptr) {
            return Status::Fail(StatusCode::UNAVAILABLE, "out of request memory");
        }
        *singleOption = {copiedOption, nullptr, 0, false};
        edit = {UciEditKind::REMOVE, copiedConfig, sectionText, {nullptr, 0}, singleOption, 1};
        return Status::Ok();
    }
    edit = {UciEditKind::REMOVE, copiedConfig, sectionText, {nullptr, 0}, nullptr, 0};
    return Status::Ok();
}

Status Handle(ToolContext& context, const JsonValue& arguments, JsonWriter& result)
{
    return Tools::UciApply::ApplyUciChanges(context, arguments, nullptr, result);
}

}

namespace Tools::UciApply {

Status ApplyUciChanges(
    ToolContext& context,
    const JsonValue& arguments,
    const ConfigChangeEnvironment* environment,
    JsonWriter& result)
{
    const ToolArguments parser(context.arena, arguments);
    const Status allowStatus = parser.AllowOnly(ALLOWED_TOP_ARGUMENTS, sizeof(ALLOWED_TOP_ARGUMENTS) / sizeof(ALLOWED_TOP_ARGUMENTS[0]));
    if (!allowStatus.IsOk()) {
        return allowStatus;
    }

    int rollbackSeconds = 60;
    TextView confirmCode = {nullptr, 0};
    const Status commonStatus = ReadConfigChangeArguments(parser, rollbackSeconds, confirmCode);
    if (!commonStatus.IsOk()) {
        return commonStatus;
    }

    JsonValue changesNode;
    if (!arguments.FindMember("changes", changesNode) || changesNode.Type() == JsonType::NONE) {
        return Status::Fail(StatusCode::INVALID_ARGUMENT, "changes: required");
    }
    if (changesNode.Type() != JsonType::ARRAY) {
        return Status::Fail(StatusCode::INVALID_ARGUMENT, "changes: must be an array");
    }
    const size_t changeCount = changesNode.ItemCount();
    if (changeCount == 0 || changeCount > MAX_CHANGES) {
        return Status::Fail(StatusCode::INVALID_ARGUMENT, "changes: must contain 1 to 200 items");
    }

    Arena localArena(LOCAL_ARENA_CHUNK_BYTES, LOCAL_ARENA_MAX_BYTES);
    Array<UciEdit> edits(localArena);
    for (size_t index = 0; index < changeCount; ++index) {
        JsonValue item;
        if (!changesNode.ItemAt(index, item)) {
            return MakeChangeError(context.arena, index, "invalid item");
        }
        UciEdit edit = {};
        const Status parseStatus = ParseSingleChange(localArena, context.arena, index, item, edit);
        if (!parseStatus.IsOk()) {
            return parseStatus;
        }
        const Status pushStatus = edits.Push(edit);
        if (!pushStatus.IsOk()) {
            return pushStatus;
        }
    }

    const ConfigChangeRequest request = {
        "uci_apply",
        &edits,
        nullptr,
        rollbackSeconds,
        confirmCode,
        environment
    };
    return RunConfigChange(context, request, result);
}

extern const ToolSpec SPEC;
const ToolSpec SPEC = {
    "uci_apply",
    "Apply UCI changes",
    "Preview and apply UCI configuration changes with automatic rollback. The first call only returns a diff and a one-time confirm code. After applying, call uci_confirm before the deadline or the device restores the old configuration.",
    "{\"type\":\"object\",\"additionalProperties\":false,\"required\":[\"changes\"],\"properties\":{\"changes\":{\"type\":\"array\",\"minItems\":1,\"maxItems\":200,\"description\":\"Ordered list of UCI edits to apply.\",\"items\":{\"type\":\"object\",\"additionalProperties\":false,\"required\":[\"action\",\"config\"],\"properties\":{\"action\":{\"type\":\"string\",\"enum\":[\"add\",\"set\",\"remove\"],\"description\":\"Edit action.\"},\"config\":{\"type\":\"string\",\"description\":\"UCI package name.\"},\"section\":{\"type\":\"string\",\"description\":\"Section name.\"},\"type\":{\"type\":\"string\",\"description\":\"Section type (required for add).\"},\"option\":{\"type\":\"string\",\"description\":\"Option name.\"},\"value\":{\"type\":\"string\",\"description\":\"Single option value (for set).\"},\"values\":{\"type\":\"array\",\"items\":{\"type\":\"string\"},\"description\":\"List option values (for set).\"},\"options\":{\"type\":\"object\",\"additionalProperties\":{\"oneOf\":[{\"type\":\"string\"},{\"type\":\"array\",\"items\":{\"type\":\"string\"}}]},\"description\":\"Initial options (for add).\"}}}},\"rollback_seconds\":{\"type\":\"integer\",\"minimum\":30,\"maximum\":600,\"default\":60,\"description\":\"Seconds before automatic rollback if not confirmed.\"},\"confirm_code\":{\"type\":\"string\",\"maxLength\":10,\"description\":\"One-time confirmation code from the preview.\"}}} ",
    RiskLevel::DANGEROUS,
    Tools::IsConfigChangeAvailable,
    Handle
};

}
