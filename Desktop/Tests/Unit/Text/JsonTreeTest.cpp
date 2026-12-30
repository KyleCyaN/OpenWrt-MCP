// JSON 树形解析器单元测试：覆盖语法、转义、UTF-8 校验、整数提取与嵌套深度限制。
// SPDX-License-Identifier: GPL-3.0-only
#include "Text/JsonTree.h"

#include "Base/Arena.h"
#include "Base/TextBuffer.h"
#include "Support/TestFramework.h"

namespace {

// 辅助函数：把 TextView 复制为以 0 结尾的字符串以便 CHECK_TEXT
const char* CopyCString(Base::Arena& arena, Base::TextView view)
{
    Base::TextBuffer buffer(arena, 4096);
    if (!buffer.Append(view).IsOk()) {
        return "";
    }
    const char* text = nullptr;
    if (!buffer.ToCString(text).IsOk()) {
        return "";
    }
    return text;
}

// 辅助函数：断言给定文本解析失败
void ExpectInvalidJson(const char* input)
{
    Base::Arena arena(4096, 65536);
    const Text::JsonNode* root = nullptr;
    Base::Status status = Text::ParseJson(arena, Base::TextView::FromCString(input), root);
    CHECK(!status.IsOk());
    CHECK(status.code == Base::StatusCode::INVALID_ARGUMENT);
    CHECK(root == nullptr);
}

}

TEST_CASE(JsonTreeObjectOrderAndRaw)
{
    Base::Arena arena(4096, 65536);
    const char* input = " { \"a\" : 1 , \"b\":[true,null,\"x\"]} ";
    const Text::JsonNode* root = nullptr;
    Base::Status status = Text::ParseJson(arena, Base::TextView::FromCString(input), root);
    CHECK(status.IsOk());
    CHECK(root != nullptr);
    if (root == nullptr) {
        return;
    }
    CHECK(root->type == Text::NodeType::OBJECT);

    const Text::JsonNode* first = root->firstChild;
    CHECK(first != nullptr);
    if (first == nullptr) {
        return;
    }
    CHECK_TEXT("a", CopyCString(arena, first->name));
    CHECK_TEXT("1", CopyCString(arena, first->raw));

    const Text::JsonNode* second = first->next;
    CHECK(second != nullptr);
    if (second == nullptr) {
        return;
    }
    CHECK_TEXT("b", CopyCString(arena, second->name));
    CHECK_TEXT("[true,null,\"x\"]", CopyCString(arena, second->raw));
    CHECK(second->next == nullptr);

    const Text::JsonNode* foundB = root->Find("b");
    CHECK(foundB == second);
    CHECK(foundB->type == Text::NodeType::ARRAY);
    const Text::JsonNode* elem0 = foundB->firstChild;
    CHECK(elem0 != nullptr);
    if (elem0 == nullptr) {
        return;
    }
    CHECK(elem0->type == Text::NodeType::BOOLEAN);
    CHECK(elem0->boolean);
    const Text::JsonNode* elem1 = elem0->next;
    CHECK(elem1 != nullptr);
    if (elem1 == nullptr) {
        return;
    }
    CHECK(elem1->type == Text::NodeType::NONE);
    const Text::JsonNode* elem2 = elem1->next;
    CHECK(elem2 != nullptr);
    if (elem2 == nullptr) {
        return;
    }
    CHECK(elem2->type == Text::NodeType::TEXT);
    CHECK_TEXT("x", CopyCString(arena, elem2->text));
}

TEST_CASE(JsonTreeEscapeDecodingAndChinese)
{
    Base::Arena arena(4096, 65536);
    const char* input = "\"\\u4e2d\\ud83d\\ude00\\n\\/\"";
    const Text::JsonNode* root = nullptr;
    Base::Status status = Text::ParseJson(arena, Base::TextView::FromCString(input), root);
    CHECK(status.IsOk());
    CHECK(root != nullptr);
    if (root == nullptr) {
        return;
    }
    CHECK(root->type == Text::NodeType::TEXT);
    CHECK_TEXT("\xE4\xB8\xAD\xF0\x9F\x98\x80\n/", CopyCString(arena, root->text));

    const char* chineseInput = "\"中文路由\"";
    const Text::JsonNode* chineseRoot = nullptr;
    CHECK(Text::ParseJson(arena, Base::TextView::FromCString(chineseInput), chineseRoot).IsOk());
    CHECK(chineseRoot != nullptr);
    if (chineseRoot == nullptr) {
        return;
    }
    CHECK_TEXT("中文路由", CopyCString(arena, chineseRoot->text));
}

TEST_CASE(JsonTreeEscapedMemberNameAndDuplicate)
{
    Base::Arena arena(4096, 65536);
    const char* input = "{\"rou\\u0074er\":\"first\",\"router\":\"last\"}";
    const Text::JsonNode* root = nullptr;
    Base::Status status = Text::ParseJson(arena, Base::TextView::FromCString(input), root);
    CHECK(status.IsOk());
    CHECK(root != nullptr);
    if (root == nullptr) {
        return;
    }
    const Text::JsonNode* first = root->firstChild;
    CHECK(first != nullptr);
    if (first == nullptr) {
        return;
    }
    CHECK_TEXT("\"rou\\u0074er\"", CopyCString(arena, first->rawName));
    CHECK_TEXT("router", CopyCString(arena, first->name));

    const Text::JsonNode* found = root->Find("router");
    CHECK(found != nullptr);
    if (found == nullptr) {
        return;
    }
    CHECK_TEXT("last", CopyCString(arena, found->text));
}

TEST_CASE(JsonTreeInt64AndLargeNumbers)
{
    Base::Arena arena(4096, 65536);
    const char* validCases[] = {"0", "-5", "9223372036854775807", "-9223372036854775808"};
    const int64_t expectedValues[] = {0, -5, 9223372036854775807LL, (-9223372036854775807LL - 1)};
    for (size_t index = 0; index < 4; ++index) {
        const Text::JsonNode* root = nullptr;
        CHECK(Text::ParseJson(arena, Base::TextView::FromCString(validCases[index]), root).IsOk());
        CHECK(root != nullptr);
        if (root == nullptr) {
            return;
        }
        int64_t value = 0;
        CHECK(root->GetInt64(value));
        CHECK_INT(expectedValues[index], value);
    }

    const char* invalidIntCases[] = {"1.0", "1e3", "9223372036854775808", "\"5\""};
    for (size_t index = 0; index < 4; ++index) {
        const Text::JsonNode* root = nullptr;
        CHECK(Text::ParseJson(arena, Base::TextView::FromCString(invalidIntCases[index]), root).IsOk());
        CHECK(root != nullptr);
        if (root == nullptr) {
            return;
        }
        int64_t value = 0;
        CHECK(!root->GetInt64(value));
    }

    const char* decimalText = "1.10";
    const Text::JsonNode* decimalNode = nullptr;
    CHECK(Text::ParseJson(arena, Base::TextView::FromCString(decimalText), decimalNode).IsOk());
    CHECK(decimalNode != nullptr);
    if (decimalNode == nullptr) {
        return;
    }
    CHECK_TEXT("1.10", CopyCString(arena, decimalNode->raw));

    const char* bigText = "123456789012345678901234567890";
    const Text::JsonNode* bigNode = nullptr;
    CHECK(Text::ParseJson(arena, Base::TextView::FromCString(bigText), bigNode).IsOk());
    CHECK(bigNode != nullptr);
    if (bigNode == nullptr) {
        return;
    }
    CHECK_TEXT(bigText, CopyCString(arena, bigNode->raw));
}

TEST_CASE(JsonTreeInvalidSyntaxAndUtf8)
{
    const char* invalidInputs[] = {
        "",
        "{",
        "{\"a\":1,}",
        "[1,]",
        "01",
        "+1",
        ".5",
        "1.",
        "nul",
        "'a'",
        "\"\\x\"",
        "\"\\ud800\"",
        "\"\\udc00\"",
        "\"line1\nline2\"",
        "1 2",
        "{\"a\" 1}",
        "{a:1}",
        "\"\xC0\x80\"",
        "\"\xED\xA0\x80\"",
        "\"\xF5\x80\x80\x80\"",
        "\"\xE4\xB8\""
    };
    for (size_t index = 0; index < sizeof(invalidInputs) / sizeof(invalidInputs[0]); ++index) {
        ExpectInvalidJson(invalidInputs[index]);
    }
}

TEST_CASE(JsonTreeNestingLimit)
{
    Base::Arena arena(8192, 131072);
    char depth64[130];
    for (size_t index = 0; index < 64; ++index) {
        depth64[index] = '[';
        depth64[127 - index] = ']';
    }
    depth64[128] = '\0';

    const Text::JsonNode* root64 = nullptr;
    Base::Status okStatus = Text::ParseJson(arena, Base::TextView::FromCString(depth64), root64);
    CHECK(okStatus.IsOk());
    CHECK(root64 != nullptr);

    char depth65[132];
    for (size_t index = 0; index < 65; ++index) {
        depth65[index] = '[';
        depth65[129 - index] = ']';
    }
    depth65[130] = '\0';

    const Text::JsonNode* root65 = nullptr;
    Base::Status failStatus = Text::ParseJson(arena, Base::TextView::FromCString(depth65), root65);
    CHECK(!failStatus.IsOk());
    CHECK(failStatus.code == Base::StatusCode::INVALID_ARGUMENT);
    CHECK_TEXT("JSON nested too deeply", failStatus.message);
    CHECK(root65 == nullptr);
}
