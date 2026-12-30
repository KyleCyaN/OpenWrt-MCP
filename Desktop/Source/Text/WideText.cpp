// 宽字符编码转换实现：调用 Windows API 进行严格校验的 UTF-8 与 UTF-16 互转。
// SPDX-License-Identifier: GPL-3.0-only
#include "Text/WideText.h"

#include <limits.h>
#include <windows.h>

namespace Text {

// UTF-8 转 UTF-16，结果以 0 结尾；不合法的 UTF-8 或含 0 字节返回 INVALID_ARGUMENT "invalid UTF-8 text"
Base::Status ToWide(Base::Arena& arena, Base::TextView text, wchar_t*& wideText)
{
    wideText = nullptr;
    if (text.length == 0) {
        wchar_t* empty = static_cast<wchar_t*>(arena.Allocate(sizeof(wchar_t), alignof(wchar_t)));
        if (empty == nullptr) {
            return Base::Status::Fail(Base::StatusCode::UNAVAILABLE, "out of memory");
        }
        empty[0] = L'\0';
        wideText = empty;
        return Base::Status::Ok();
    }
    if (text.data == nullptr) {
        return Base::Status::Fail(Base::StatusCode::INVALID_ARGUMENT, "invalid UTF-8 text");
    }
    if (text.length > static_cast<size_t>(INT_MAX)) {
        return Base::Status::Fail(Base::StatusCode::TOO_LARGE, "text too long");
    }
    for (size_t index = 0; index < text.length; ++index) {
        if (text.data[index] == '\0') {
            return Base::Status::Fail(Base::StatusCode::INVALID_ARGUMENT, "invalid UTF-8 text");
        }
    }

    int inputLength = static_cast<int>(text.length);
    int requiredChars = MultiByteToWideChar(CP_UTF8, MB_ERR_INVALID_CHARS, text.data, inputLength, nullptr, 0);
    if (requiredChars <= 0) {
        return Base::Status::Fail(Base::StatusCode::INVALID_ARGUMENT, "invalid UTF-8 text");
    }

    size_t allocBytes = (static_cast<size_t>(requiredChars) + 1) * sizeof(wchar_t);
    wchar_t* output = static_cast<wchar_t*>(arena.Allocate(allocBytes, alignof(wchar_t)));
    if (output == nullptr) {
        return Base::Status::Fail(Base::StatusCode::UNAVAILABLE, "out of memory");
    }

    int converted = MultiByteToWideChar(CP_UTF8, MB_ERR_INVALID_CHARS, text.data, inputLength, output, requiredChars);
    if (converted != requiredChars) {
        return Base::Status::Fail(Base::StatusCode::INVALID_ARGUMENT, "invalid UTF-8 text");
    }
    output[requiredChars] = L'\0';
    wideText = output;
    return Base::Status::Ok();
}

// UTF-16（以 0 结尾）转 UTF-8；不合法时返回 INVALID_ARGUMENT "invalid UTF-16 text"
Base::Status ToUtf8(Base::Arena& arena, const wchar_t* wideText, Base::TextView& text)
{
    text = {nullptr, 0};
    if (wideText == nullptr) {
        return Base::Status::Fail(Base::StatusCode::INVALID_ARGUMENT, "invalid UTF-16 text");
    }
    size_t wideLength = wcslen(wideText);
    if (wideLength == 0) {
        char* empty = static_cast<char*>(arena.Allocate(1, 1));
        if (empty == nullptr) {
            return Base::Status::Fail(Base::StatusCode::UNAVAILABLE, "out of memory");
        }
        empty[0] = '\0';
        text = {empty, 0};
        return Base::Status::Ok();
    }
    if (wideLength > static_cast<size_t>(INT_MAX)) {
        return Base::Status::Fail(Base::StatusCode::TOO_LARGE, "text too long");
    }

    int inputLength = static_cast<int>(wideLength);
    int requiredBytes = WideCharToMultiByte(
        CP_UTF8, WC_ERR_INVALID_CHARS, wideText, inputLength, nullptr, 0, nullptr, nullptr);
    if (requiredBytes <= 0) {
        return Base::Status::Fail(Base::StatusCode::INVALID_ARGUMENT, "invalid UTF-16 text");
    }

    char* output = static_cast<char*>(arena.Allocate(static_cast<size_t>(requiredBytes) + 1, 1));
    if (output == nullptr) {
        return Base::Status::Fail(Base::StatusCode::UNAVAILABLE, "out of memory");
    }

    int converted = WideCharToMultiByte(
        CP_UTF8, WC_ERR_INVALID_CHARS, wideText, inputLength, output, requiredBytes, nullptr, nullptr);
    if (converted != requiredBytes) {
        return Base::Status::Fail(Base::StatusCode::INVALID_ARGUMENT, "invalid UTF-16 text");
    }
    output[requiredBytes] = '\0';
    text = {output, static_cast<size_t>(requiredBytes)};
    return Base::Status::Ok();
}

}
