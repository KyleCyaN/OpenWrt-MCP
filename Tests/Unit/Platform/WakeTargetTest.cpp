// Platform/WakeTarget 单元测试。
// SPDX-License-Identifier: GPL-3.0-only
#include "Base/TextView.h"
#include "Platform/WakeTarget.h"
#include "Support/TestFramework.h"

#include <stddef.h>

TEST_CASE(WakeTargetBuildsExactMagicPacket)
{
    unsigned char address[6] = {};
    CHECK(Platform::ParseWakeAddress(Base::TextView::FromCString("AA:bb:CC:dd:EE:ff"), address));

    const unsigned char expectedAddress[6] = {0xAA, 0xBB, 0xCC, 0xDD, 0xEE, 0xFF};
    for (size_t index = 0; index < 6; ++index) {
        CHECK_UINT(expectedAddress[index], address[index]);
    }

    unsigned char packet[Platform::WAKE_PACKET_BYTES] = {};
    Platform::BuildWakePacket(address, packet);

    for (size_t index = 0; index < 6; ++index) {
        CHECK_UINT(0xFFU, packet[index]);
    }
    for (size_t repeatIndex = 0; repeatIndex < 16; ++repeatIndex) {
        for (size_t byteIndex = 0; byteIndex < 6; ++byteIndex) {
            CHECK_UINT(expectedAddress[byteIndex], packet[6 + repeatIndex * 6 + byteIndex]);
        }
    }
}

TEST_CASE(WakeTargetRejectsInvalidAndNonUnicastAddresses)
{
    unsigned char address[6] = {};
    CHECK(!Platform::ParseWakeAddress(Base::TextView::FromCString("01:00:5e:00:00:01"), address));
    CHECK(!Platform::ParseWakeAddress(Base::TextView::FromCString("ff:ff:ff:ff:ff:ff"), address));
    CHECK(!Platform::ParseWakeAddress(Base::TextView::FromCString("00:00:00:00:00:00"), address));
    CHECK(!Platform::ParseWakeAddress(Base::TextView::FromCString("aa:bb:cc:dd:ee"), address));
    CHECK(!Platform::ParseWakeAddress(Base::TextView::FromCString("aa:bb:cc:dd:ee:gg"), address));
    CHECK(!Platform::ParseWakeAddress(Base::TextView::FromCString("aa:bb-cc:dd:ee:ff"), address));
    CHECK(Platform::ParseWakeAddress(Base::TextView::FromCString("02-11-22-33-44-55"), address));
}

TEST_CASE(WakeTargetFindsEthersWithCommentsAndCase)
{
    const char* ethersText =
        "# comment line\n"
        "00:00:00:00:00:00 zero-host\n"
        "02:11:22:33:44:55 WorkStation\n";

    unsigned char address[6] = {};
    CHECK(Platform::FindEthersAddress(
        Base::TextView::FromCString(ethersText),
        Base::TextView::FromCString("workstation"),
        address));
    CHECK_UINT(0x02U, address[0]);
    CHECK_UINT(0x55U, address[5]);

    CHECK(!Platform::FindEthersAddress(
        Base::TextView::FromCString(ethersText),
        Base::TextView::FromCString("zero-host"),
        address));
}

TEST_CASE(WakeTargetSkipsWildcardLeaseNames)
{
    const char* leasesText =
        "1700000000 02:aa:bb:cc:dd:01 192.168.1.10 * *\n"
        "1700000000 02:aa:bb:cc:dd:02 192.168.1.11 nas 01:02:aa:bb:cc:dd:02\n";

    unsigned char address[6] = {};
    CHECK(!Platform::FindLeaseAddress(
        Base::TextView::FromCString(leasesText),
        Base::TextView::FromCString("*"),
        address));
    CHECK(Platform::FindLeaseAddress(
        Base::TextView::FromCString(leasesText),
        Base::TextView::FromCString("NAS"),
        address));
    CHECK_UINT(0x02U, address[0]);
    CHECK_UINT(0x02U, address[5]);
}
