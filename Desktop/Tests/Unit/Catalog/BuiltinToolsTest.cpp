// 内置工具清单单元测试：验证清单加载、查找、只读判断、router 参数注入与移除。
// SPDX-License-Identifier: GPL-3.0-only
#include "Catalog/BuiltinTools.h"

#include "Base/Arena.h"
#include "Base/TextBuffer.h"
#include "Json/JsonWriter.h"
#include "Support/TestFramework.h"
#include "Text/JsonTree.h"

#include <string.h>

namespace {

// 比较两个 TextView 的字典序，返回负数、0 或正数
int CompareTextView(Base::TextView left, Base::TextView right)
{
    const size_t minLength = left.length < right.length ? left.length : right.length;
    if (minLength > 0) {
        const int cmp = memcmp(left.data, right.data, minLength);
        if (cmp != 0) {
            return cmp;
        }
    }
    if (left.length < right.length) {
        return -1;
    }
    if (left.length > right.length) {
        return 1;
    }
    return 0;
}

}

TEST_CASE(BuiltinTools_LoadAndOrder)
{
    Base::Arena arena(64 * 1024, 4 * 1024 * 1024);
    const Text::JsonNode* tools = nullptr;
    const Base::Status status = Catalog::LoadBuiltinTools(arena, tools);
    CHECK(status.IsOk());
    CHECK(tools != nullptr);
    if (tools == nullptr) {
        return;
    }
    CHECK(tools->type == Text::NodeType::ARRAY);

    size_t count = 0;
    Base::TextView previousName{nullptr, 0};
    for (const Text::JsonNode* tool = tools->firstChild; tool != nullptr; tool = tool->next) {
        CHECK(tool->type == Text::NodeType::OBJECT);
        const Text::JsonNode* nameNode = tool->Find("name");
        CHECK(nameNode != nullptr);
        if (nameNode == nullptr) {
            return;
        }
        CHECK(nameNode->type == Text::NodeType::TEXT);
        CHECK(nameNode->text.length > 0);
        if (count > 0) {
            CHECK(CompareTextView(previousName, nameNode->text) < 0);
        }
        previousName = nameNode->text;
        ++count;
    }
    CHECK(count >= 60);

    const Text::JsonNode* systemInfo = Catalog::FindToolByName(tools, Base::TextView::FromCString("system_info"));
    CHECK(systemInfo != nullptr);
    if (systemInfo == nullptr) {
        return;
    }
    CHECK(Catalog::IsReadOnlyTool(*systemInfo));

    const Text::JsonNode* systemReboot = Catalog::FindToolByName(tools, Base::TextView::FromCString("system_reboot"));
    CHECK(systemReboot != nullptr);
    if (systemReboot == nullptr) {
        return;
    }
    CHECK(!Catalog::IsReadOnlyTool(*systemReboot));
    CHECK(Catalog::FindToolByName(tools, Base::TextView::FromCString("non_existent_tool")) == nullptr);
    CHECK(Catalog::FindToolByName(nullptr, Base::TextView::FromCString("system_info")) == nullptr);
}

TEST_CASE(BuiltinTools_WriteAllPreservesAndInjectsRouter)
{
    Base::Arena arena(64 * 1024, 8 * 1024 * 1024);
    const Text::JsonNode* originalTools = nullptr;
    CHECK(Catalog::LoadBuiltinTools(arena, originalTools).IsOk());
    CHECK(originalTools != nullptr);
    if (originalTools == nullptr) {
        return;
    }

    Base::TextBuffer outputBuffer(arena, 4 * 1024 * 1024);
    Json::JsonWriter writer(outputBuffer);
    writer.BeginArray();
    CHECK(Catalog::WriteBuiltinTools(arena, *originalTools, writer).IsOk());
    writer.EndArray();
    CHECK(writer.Finish().IsOk());

    const Text::JsonNode* writtenTools = nullptr;
    CHECK(Text::ParseJson(arena, outputBuffer.View(), writtenTools).IsOk());
    CHECK(writtenTools != nullptr);
    if (writtenTools == nullptr) {
        return;
    }
    CHECK(writtenTools->type == Text::NodeType::ARRAY);

    const Text::JsonNode* origTool = originalTools->firstChild;
    const Text::JsonNode* newTool = writtenTools->firstChild;
    while (origTool != nullptr && newTool != nullptr) {
        const Text::JsonNode* origDesc = origTool->Find("description");
        const Text::JsonNode* newDesc = newTool->Find("description");
        if (origDesc != nullptr) {
            CHECK(newDesc != nullptr);
            if (newDesc != nullptr) {
                CHECK(origDesc->raw.Equals(newDesc->raw));
            }
        }
        const Text::JsonNode* origAnn = origTool->Find("annotations");
        const Text::JsonNode* newAnn = newTool->Find("annotations");
        if (origAnn != nullptr) {
            CHECK(newAnn != nullptr);
            if (newAnn != nullptr) {
                CHECK(origAnn->raw.Equals(newAnn->raw));
            }
        }

        const Text::JsonNode* newSchema = newTool->Find("inputSchema");
        CHECK(newSchema != nullptr);
        if (newSchema == nullptr) {
            return;
        }
        const Text::JsonNode* newProps = newSchema->Find("properties");
        CHECK(newProps != nullptr);
        if (newProps == nullptr) {
            return;
        }
        CHECK(newProps->firstChild != nullptr);
        if (newProps->firstChild == nullptr) {
            return;
        }
        CHECK(newProps->firstChild->name.Equals(Base::TextView::FromCString("router")));

        const Text::JsonNode* newReq = newSchema->Find("required");
        CHECK(newReq != nullptr);
        if (newReq == nullptr) {
            return;
        }
        CHECK(newReq->firstChild != nullptr);
        if (newReq->firstChild == nullptr) {
            return;
        }
        CHECK(newReq->firstChild->text.Equals(Base::TextView::FromCString("router")));

        const Text::JsonNode* origSchema = origTool->Find("inputSchema");
        const Text::JsonNode* origProps = origSchema != nullptr ? origSchema->Find("properties") : nullptr;
        const Text::JsonNode* origProp = origProps != nullptr ? origProps->firstChild : nullptr;
        const Text::JsonNode* newProp = newProps->firstChild->next;
        while (origProp != nullptr && newProp != nullptr) {
            CHECK(origProp->rawName.Equals(newProp->rawName));
            CHECK(origProp->raw.Equals(newProp->raw));
            origProp = origProp->next;
            newProp = newProp->next;
        }
        CHECK(origProp == nullptr && newProp == nullptr);

        const Text::JsonNode* origReq = origSchema != nullptr ? origSchema->Find("required") : nullptr;
        const Text::JsonNode* origReqItem = origReq != nullptr ? origReq->firstChild : nullptr;
        const Text::JsonNode* newReqItem = newReq->firstChild->next;
        while (origReqItem != nullptr && newReqItem != nullptr) {
            CHECK(origReqItem->raw.Equals(newReqItem->raw));
            origReqItem = origReqItem->next;
            newReqItem = newReqItem->next;
        }
        CHECK(origReqItem == nullptr && newReqItem == nullptr);

        origTool = origTool->next;
        newTool = newTool->next;
    }
    CHECK(origTool == nullptr && newTool == nullptr);
}

TEST_CASE(BuiltinTools_WriteEdgeCases)
{
    Base::Arena arena(64 * 1024, 1024 * 1024);

    // 没有 required 和没有 properties 的情况
    const char* inputJson =
        "[{\"name\":\"t1\",\"inputSchema\":{\"type\":\"object\",\"properties\":{\"a\":{\"type\":\"string\"}}}},"
        "{\"name\":\"t2\",\"inputSchema\":{\"type\":\"object\"}}]";
    const Text::JsonNode* tools = nullptr;
    CHECK(Text::ParseJson(arena, Base::TextView::FromCString(inputJson), tools).IsOk());
    CHECK(tools != nullptr);
    if (tools == nullptr) {
        return;
    }

    Base::TextBuffer output(arena, 64 * 1024);
    Json::JsonWriter writer(output);
    writer.BeginArray();
    CHECK(Catalog::WriteBuiltinTools(arena, *tools, writer).IsOk());
    writer.EndArray();
    CHECK(writer.Finish().IsOk());

    const Text::JsonNode* parsed = nullptr;
    CHECK(Text::ParseJson(arena, output.View(), parsed).IsOk());
    CHECK(parsed != nullptr && parsed->firstChild != nullptr && parsed->firstChild->next != nullptr);
    if (parsed == nullptr || parsed->firstChild == nullptr || parsed->firstChild->next == nullptr) {
        return;
    }
    const Text::JsonNode* t2Schema = parsed->firstChild->next->Find("inputSchema");
    CHECK(t2Schema != nullptr);
    if (t2Schema == nullptr) {
        return;
    }
    CHECK(t2Schema->Find("properties") != nullptr);
    CHECK(t2Schema->Find("required") != nullptr);

    // 已有 router 参数时返回 INTERNAL
    const char* conflictJson =
        "[{\"name\":\"bad\",\"inputSchema\":{\"type\":\"object\",\"properties\":{\"router\":{\"type\":\"string\"}}}}]";
    const Text::JsonNode* conflictTools = nullptr;
    CHECK(Text::ParseJson(arena, Base::TextView::FromCString(conflictJson), conflictTools).IsOk());
    CHECK(conflictTools != nullptr);
    if (conflictTools == nullptr) {
        return;
    }
    Base::TextBuffer conflictOut(arena, 64 * 1024);
    Json::JsonWriter conflictWriter(conflictOut);
    conflictWriter.BeginArray();
    const Base::Status conflictStatus = Catalog::WriteBuiltinTools(arena, *conflictTools, conflictWriter);
    CHECK(!conflictStatus.IsOk());
    CHECK_INT(static_cast<int64_t>(Base::StatusCode::INTERNAL), static_cast<int64_t>(conflictStatus.code));
    CHECK_TEXT("tool already has a router parameter", conflictStatus.message);
}

TEST_CASE(BuiltinTools_RemoveRouterParameter)
{
    Base::Arena arena(64 * 1024, 1024 * 1024);
    Base::TextView result{nullptr, 0};

    CHECK(Catalog::RemoveRouterParameter(arena, nullptr, result).IsOk());
    CHECK(result.Equals(Base::TextView::FromCString("{}")));

    const Text::JsonNode* nullNode = nullptr;
    CHECK(Text::ParseJson(arena, Base::TextView::FromCString("null"), nullNode).IsOk());
    CHECK(Catalog::RemoveRouterParameter(arena, nullNode, result).IsOk());
    CHECK(result.Equals(Base::TextView::FromCString("{}")));

    const Text::JsonNode* onlyRouter = nullptr;
    CHECK(Text::ParseJson(arena, Base::TextView::FromCString("{\"router\":\"192.168.1.1\"}"), onlyRouter).IsOk());
    CHECK(Catalog::RemoveRouterParameter(arena, onlyRouter, result).IsOk());
    CHECK(result.Equals(Base::TextView::FromCString("{}")));

    const Text::JsonNode* middleRouter = nullptr;
    CHECK(Text::ParseJson(
        arena,
        Base::TextView::FromCString("{\"a\":1,\"router\":\"router.lan\",\"b\":\"x\"}"),
        middleRouter).IsOk());
    CHECK(Catalog::RemoveRouterParameter(arena, middleRouter, result).IsOk());
    CHECK(result.Equals(Base::TextView::FromCString("{\"a\":1,\"b\":\"x\"}")));

    const Text::JsonNode* escapedRouter = nullptr;
    CHECK(Text::ParseJson(
        arena,
        Base::TextView::FromCString("{\"rout\\u0065r\":\"192.168.1.1\",\"keep\":true}"),
        escapedRouter).IsOk());
    CHECK(Catalog::RemoveRouterParameter(arena, escapedRouter, result).IsOk());
    CHECK(result.Equals(Base::TextView::FromCString("{\"keep\":true}")));
}
