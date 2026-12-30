// 内置工具清单：加载设备端工具列表并改写为带 router 参数的电脑端工具定义。
// SPDX-License-Identifier: GPL-3.0-only
#include "Catalog/BuiltinTools.h"

namespace Catalog {

namespace {

// 临时缓冲区的最大字节数
const size_t MAX_BUILTIN_BUFFER_BYTES = 4 * 1024 * 1024;

// router 参数的固定 Schema 定义
const char* const ROUTER_PROPERTY_SCHEMA =
    "{\"type\":\"string\",\"minLength\":1,\"maxLength\":320,\"description\":"
    "\"Router to use: an IP address or host name, optionally with a user and port, "
    "for example 192.168.1.1, root@192.168.1.1:22 or [fe80::1%eth0]:22. "
    "The default user is root and the default port is 22. "
    "Use the address the user gave; ask if it is not known.\"}";

// 追加文本到缓冲
Base::Status AppendText(Base::TextBuffer& buffer, Base::TextView text)
{
    return buffer.Append(text);
}

// 追加 C 字符串到缓冲
Base::Status AppendCString(Base::TextBuffer& buffer, const char* text)
{
    return buffer.Append(Base::TextView::FromCString(text));
}

// 把改写后的 properties 对象追加到缓冲
Base::Status AppendModifiedProperties(Base::TextBuffer& buffer, const Text::JsonNode* propertiesNode)
{
    Base::Status status = AppendCString(buffer, "{\"");
    if (!status.IsOk()) {
        return status;
    }
    status = AppendCString(buffer, ROUTER_PARAMETER);
    if (!status.IsOk()) {
        return status;
    }
    status = AppendCString(buffer, "\":");
    if (!status.IsOk()) {
        return status;
    }
    status = AppendCString(buffer, ROUTER_PROPERTY_SCHEMA);
    if (!status.IsOk()) {
        return status;
    }
    if (propertiesNode != nullptr) {
        for (const Text::JsonNode* property = propertiesNode->firstChild; property != nullptr; property = property->next) {
            status = AppendCString(buffer, ",");
            if (!status.IsOk()) {
                return status;
            }
            status = AppendText(buffer, property->rawName);
            if (!status.IsOk()) {
                return status;
            }
            status = AppendCString(buffer, ":");
            if (!status.IsOk()) {
                return status;
            }
            status = AppendText(buffer, property->raw);
            if (!status.IsOk()) {
                return status;
            }
        }
    }
    return AppendCString(buffer, "}");
}

// 把改写后的 required 数组追加到缓冲
Base::Status AppendModifiedRequired(Base::TextBuffer& buffer, const Text::JsonNode* requiredNode)
{
    Base::Status status = AppendCString(buffer, "[\"");
    if (!status.IsOk()) {
        return status;
    }
    status = AppendCString(buffer, ROUTER_PARAMETER);
    if (!status.IsOk()) {
        return status;
    }
    status = AppendCString(buffer, "\"");
    if (!status.IsOk()) {
        return status;
    }
    if (requiredNode != nullptr) {
        for (const Text::JsonNode* item = requiredNode->firstChild; item != nullptr; item = item->next) {
            status = AppendCString(buffer, ",");
            if (!status.IsOk()) {
                return status;
            }
            status = AppendText(buffer, item->raw);
            if (!status.IsOk()) {
                return status;
            }
        }
    }
    return AppendCString(buffer, "]");
}

// 把改写后的 inputSchema 对象追加到缓冲
Base::Status AppendModifiedInputSchema(Base::TextBuffer& buffer, const Text::JsonNode& inputSchema)
{
    const Base::TextView propertiesKey = Base::TextView::FromCString("properties");
    const Base::TextView requiredKey = Base::TextView::FromCString("required");

    Base::Status status = AppendCString(buffer, "{");
    if (!status.IsOk()) {
        return status;
    }

    bool wroteMember = false;
    bool wroteProperties = false;
    bool wroteRequired = false;

    for (const Text::JsonNode* member = inputSchema.firstChild; member != nullptr; member = member->next) {
        if (wroteMember) {
            status = AppendCString(buffer, ",");
            if (!status.IsOk()) {
                return status;
            }
        }
        wroteMember = true;

        if (member->name.Equals(propertiesKey)) {
            wroteProperties = true;
            status = AppendText(buffer, member->rawName);
            if (!status.IsOk()) {
                return status;
            }
            status = AppendCString(buffer, ":");
            if (!status.IsOk()) {
                return status;
            }
            status = AppendModifiedProperties(buffer, member);
            if (!status.IsOk()) {
                return status;
            }
        } else if (member->name.Equals(requiredKey)) {
            wroteRequired = true;
            status = AppendText(buffer, member->rawName);
            if (!status.IsOk()) {
                return status;
            }
            status = AppendCString(buffer, ":");
            if (!status.IsOk()) {
                return status;
            }
            status = AppendModifiedRequired(buffer, member);
            if (!status.IsOk()) {
                return status;
            }
        } else {
            status = AppendText(buffer, member->rawName);
            if (!status.IsOk()) {
                return status;
            }
            status = AppendCString(buffer, ":");
            if (!status.IsOk()) {
                return status;
            }
            status = AppendText(buffer, member->raw);
            if (!status.IsOk()) {
                return status;
            }
        }
    }

    if (!wroteProperties) {
        if (wroteMember) {
            status = AppendCString(buffer, ",");
            if (!status.IsOk()) {
                return status;
            }
        }
        wroteMember = true;
        status = AppendCString(buffer, "\"properties\":");
        if (!status.IsOk()) {
            return status;
        }
        status = AppendModifiedProperties(buffer, nullptr);
        if (!status.IsOk()) {
            return status;
        }
    }

    if (!wroteRequired) {
        if (wroteMember) {
            status = AppendCString(buffer, ",");
            if (!status.IsOk()) {
                return status;
            }
        }
        status = AppendCString(buffer, "\"required\":");
        if (!status.IsOk()) {
            return status;
        }
        status = AppendModifiedRequired(buffer, nullptr);
        if (!status.IsOk()) {
            return status;
        }
    }

    return AppendCString(buffer, "}");
}

// 改写单个工具对象并写入 writer
Base::Status WriteModifiedTool(Base::Arena& arena, const Text::JsonNode& tool, Json::JsonWriter& writer)
{
    if (tool.type != Text::NodeType::OBJECT) {
        return Base::Status::Fail(Base::StatusCode::INVALID_ARGUMENT, "tool must be an object");
    }
    const Text::JsonNode* inputSchema = tool.Find("inputSchema");
    if (inputSchema == nullptr || inputSchema->type != Text::NodeType::OBJECT) {
        return Base::Status::Fail(Base::StatusCode::INVALID_ARGUMENT, "tool inputSchema must be an object");
    }
    const Text::JsonNode* properties = inputSchema->Find("properties");
    if (properties != nullptr) {
        if (properties->type != Text::NodeType::OBJECT) {
            return Base::Status::Fail(Base::StatusCode::INVALID_ARGUMENT, "tool properties must be an object");
        }
        if (properties->Find(ROUTER_PARAMETER) != nullptr) {
            return Base::Status::Fail(Base::StatusCode::INTERNAL, "tool already has a router parameter");
        }
    }
    const Text::JsonNode* required = inputSchema->Find("required");
    if (required != nullptr && required->type != Text::NodeType::ARRAY) {
        return Base::Status::Fail(Base::StatusCode::INVALID_ARGUMENT, "tool required must be an array");
    }

    Base::TextBuffer buffer(arena, MAX_BUILTIN_BUFFER_BYTES);
    Base::Status status = AppendCString(buffer, "{");
    if (!status.IsOk()) {
        return status;
    }

    const Base::TextView inputSchemaKey = Base::TextView::FromCString("inputSchema");
    bool wroteMember = false;
    for (const Text::JsonNode* member = tool.firstChild; member != nullptr; member = member->next) {
        if (wroteMember) {
            status = AppendCString(buffer, ",");
            if (!status.IsOk()) {
                return status;
            }
        }
        wroteMember = true;

        status = AppendText(buffer, member->rawName);
        if (!status.IsOk()) {
            return status;
        }
        status = AppendCString(buffer, ":");
        if (!status.IsOk()) {
            return status;
        }
        if (member->name.Equals(inputSchemaKey)) {
            status = AppendModifiedInputSchema(buffer, *member);
        } else {
            status = AppendText(buffer, member->raw);
        }
        if (!status.IsOk()) {
            return status;
        }
    }

    status = AppendCString(buffer, "}");
    if (!status.IsOk()) {
        return status;
    }

    writer.Raw(buffer.View());
    return Base::Status::Ok();
}

}

Base::Status LoadBuiltinTools(Base::Arena& arena, const Text::JsonNode*& tools)
{
    tools = nullptr;
    const Base::TextView dataView{reinterpret_cast<const char*>(BUILTIN_TOOLS_DATA), BUILTIN_TOOLS_LENGTH};
    const Text::JsonNode* root = nullptr;
    Base::Status status = Text::ParseJson(arena, dataView, root);
    if (!status.IsOk()) {
        return status;
    }
    if (root == nullptr || root->type != Text::NodeType::ARRAY) {
        return Base::Status::Fail(Base::StatusCode::INTERNAL, "builtin tools manifest must be an array");
    }
    tools = root;
    return Base::Status::Ok();
}

const Text::JsonNode* FindToolByName(const Text::JsonNode* tools, Base::TextView toolName)
{
    if (tools == nullptr || tools->type != Text::NodeType::ARRAY || toolName.length == 0) {
        return nullptr;
    }
    for (const Text::JsonNode* node = tools->firstChild; node != nullptr; node = node->next) {
        if (node->type != Text::NodeType::OBJECT) {
            continue;
        }
        const Text::JsonNode* nameNode = node->Find("name");
        if (nameNode != nullptr && nameNode->type == Text::NodeType::TEXT && nameNode->text.Equals(toolName)) {
            return node;
        }
    }
    return nullptr;
}

bool IsReadOnlyTool(const Text::JsonNode& tool)
{
    if (tool.type != Text::NodeType::OBJECT) {
        return false;
    }
    const Text::JsonNode* annotations = tool.Find("annotations");
    if (annotations == nullptr || annotations->type != Text::NodeType::OBJECT) {
        return false;
    }
    const Text::JsonNode* readOnlyHint = annotations->Find("readOnlyHint");
    return readOnlyHint != nullptr && readOnlyHint->type == Text::NodeType::BOOLEAN && readOnlyHint->boolean;
}

Base::Status WriteBuiltinTools(Base::Arena& arena, const Text::JsonNode& tools, Json::JsonWriter& writer)
{
    if (tools.type != Text::NodeType::ARRAY) {
        return Base::Status::Fail(Base::StatusCode::INVALID_ARGUMENT, "tools must be an array");
    }
    for (const Text::JsonNode* tool = tools.firstChild; tool != nullptr; tool = tool->next) {
        Base::Status status = WriteModifiedTool(arena, *tool, writer);
        if (!status.IsOk()) {
            return status;
        }
    }
    return Base::Status::Ok();
}

Base::Status RemoveRouterParameter(Base::Arena& arena, const Text::JsonNode* arguments, Base::TextView& argumentsJson)
{
    if (arguments == nullptr || arguments->type == Text::NodeType::NONE) {
        argumentsJson = Base::TextView::FromCString("{}");
        return Base::Status::Ok();
    }
    if (arguments->type != Text::NodeType::OBJECT) {
        return Base::Status::Fail(Base::StatusCode::INVALID_ARGUMENT, "arguments must be an object");
    }

    Base::TextBuffer buffer(arena, MAX_BUILTIN_BUFFER_BYTES);
    Base::Status status = AppendCString(buffer, "{");
    if (!status.IsOk()) {
        return status;
    }

    const Base::TextView routerKey = Base::TextView::FromCString(ROUTER_PARAMETER);
    bool wroteMember = false;
    for (const Text::JsonNode* member = arguments->firstChild; member != nullptr; member = member->next) {
        if (member->name.Equals(routerKey)) {
            continue;
        }
        if (wroteMember) {
            status = AppendCString(buffer, ",");
            if (!status.IsOk()) {
                return status;
            }
        }
        wroteMember = true;
        status = AppendText(buffer, member->rawName);
        if (!status.IsOk()) {
            return status;
        }
        status = AppendCString(buffer, ":");
        if (!status.IsOk()) {
            return status;
        }
        status = AppendText(buffer, member->raw);
        if (!status.IsOk()) {
            return status;
        }
    }

    status = AppendCString(buffer, "}");
    if (!status.IsOk()) {
        return status;
    }

    argumentsJson = buffer.View();
    return Base::Status::Ok();
}

}
