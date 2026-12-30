// 宽字符编码转换单元测试：覆盖中英文与 emoji 往返、空文本及非法 UTF-8 拒绝。
// SPDX-License-Identifier: GPL-3.0-only
#include "Text/WideText.h"

#include "Base/Arena.h"
#include "Support/TestFramework.h"

TEST_CASE(WideTextRoundTripChineseAndEmoji)
{
    Base::Arena arena(4096, 65536);
    const char* original = "路由器OpenWrt\xF0\x9F\x9A\x80";
    wchar_t* wideText = nullptr;
    Base::Status toWideStatus = Text::ToWide(arena, Base::TextView::FromCString(original), wideText);
    CHECK(toWideStatus.IsOk());
    CHECK(wideText != nullptr);
    if (wideText == nullptr) {
        return;
    }

    Base::TextView roundTrip{nullptr, 0};
    Base::Status toUtf8Status = Text::ToUtf8(arena, wideText, roundTrip);
    CHECK(toUtf8Status.IsOk());
    CHECK(roundTrip.data != nullptr);
    if (roundTrip.data == nullptr) {
        return;
    }
    CHECK(roundTrip.Equals(Base::TextView::FromCString(original)));
    CHECK(roundTrip.data[roundTrip.length] == '\0');
}

TEST_CASE(WideTextEmptyText)
{
    Base::Arena arena(4096, 65536);
    wchar_t* wideText = nullptr;
    Base::Status toWideStatus = Text::ToWide(arena, Base::TextView{nullptr, 0}, wideText);
    CHECK(toWideStatus.IsOk());
    CHECK(wideText != nullptr);
    if (wideText == nullptr) {
        return;
    }
    CHECK(wideText[0] == L'\0');

    Base::TextView utf8Text{nullptr, 0};
    Base::Status toUtf8Status = Text::ToUtf8(arena, L"", utf8Text);
    CHECK(toUtf8Status.IsOk());
    CHECK_UINT(0, utf8Text.length);
    CHECK(utf8Text.data != nullptr);
    if (utf8Text.data != nullptr) {
        CHECK(utf8Text.data[0] == '\0');
    }
}

TEST_CASE(WideTextInvalidUtf8AndEmbeddedNull)
{
    Base::Arena arena(4096, 65536);
    wchar_t* wideText = nullptr;
    const char invalidUtf8[] = {'\xC0', '\x80'};
    Base::Status invalidStatus = Text::ToWide(arena, Base::TextView{invalidUtf8, 2}, wideText);
    CHECK(!invalidStatus.IsOk());
    CHECK(invalidStatus.code == Base::StatusCode::INVALID_ARGUMENT);
    CHECK(wideText == nullptr);

    const char embeddedNull[] = {'a', '\0', 'b'};
    Base::Status nullStatus = Text::ToWide(arena, Base::TextView{embeddedNull, 3}, wideText);
    CHECK(!nullStatus.IsOk());
    CHECK(nullStatus.code == Base::StatusCode::INVALID_ARGUMENT);
    CHECK(wideText == nullptr);
}
