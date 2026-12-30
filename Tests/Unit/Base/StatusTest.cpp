// 状态结果的单元测试。
// SPDX-License-Identifier: GPL-3.0-only

#include "Support/TestFramework.h"

#include "Base/Status.h"

using Base::Status;
using Base::StatusCode;

TEST_CASE(StatusOk)
{
    Status status = Status::Ok();
    CHECK(status.IsOk());
    CHECK(status.code == StatusCode::OK);
    CHECK_TEXT("", status.message);
}

TEST_CASE(StatusFail)
{
    Status status = Status::Fail(StatusCode::NOT_FOUND, "missing item");
    CHECK(!status.IsOk());
    CHECK(status.code == StatusCode::NOT_FOUND);
    CHECK_TEXT("missing item", status.message);
}

TEST_CASE(StatusFailNullMessage)
{
    Status status = Status::Fail(StatusCode::INTERNAL, nullptr);
    CHECK(!status.IsOk());
    CHECK(status.code == StatusCode::INTERNAL);
    CHECK_TEXT("", status.message);
}
