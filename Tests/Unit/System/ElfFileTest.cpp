// ELF 解析的单元测试：生成器、四种位数与字节序组合、截断与改字节、自身可执行文件。
// SPDX-License-Identifier: GPL-3.0-only

#include "Support/TestFramework.h"

#include "Base/Arena.h"
#include "Base/Status.h"
#include "Base/TextView.h"
#include "System/ElfFile.h"

#include <fcntl.h>
#include <stddef.h>
#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/stat.h>
#include <unistd.h>

using Base::Arena;
using Base::Status;
using Base::StatusCode;
using Base::TextView;
using System::ElfInfo;
using System::ElfSource;
using System::ReadElf;

namespace {
// 内存池参数
const size_t ARENA_CHUNK_BYTES = 4096;
const size_t ARENA_MAX_BYTES = 1048576;

// 生成器用到的常量
const size_t MAX_IMAGE_BYTES = 4096;
const uint64_t LOAD_VADDR = 0x10000;
const uint16_t MACHINE_X86_64 = 62;
const uint16_t MACHINE_ARM = 40;
const uint16_t ELF_TYPE_SHARED = 3;

// 字符串表内容：两个依赖库、共享库名与运行路径
const char* const STRING_TABLE = "\0libc.so\0libgcc_s.so.1\0libself.so\0/opt/lib\0";
const uint32_t OFFSET_LIBC = 1;
const uint32_t OFFSET_LIBGCC = 9;
const uint32_t OFFSET_SELF = 23;
const uint32_t OFFSET_RUNPATH = 34;
const size_t STRING_TABLE_BYTES = 43;

// 解释器文本
const char* const INTERPRETER = "/lib/ld-test.so.1";
const size_t INTERPRETER_BYTES = 18;

// 动态段标记
const uint32_t DT_NULL = 0;
const uint32_t DT_NEEDED = 1;
const uint32_t DT_STRTAB = 5;
const uint32_t DT_STRSZ = 10;
const uint32_t DT_SONAME = 14;
const uint32_t DT_RUNPATH = 29;

// 生成器布局：文件头、程序头、动态段、解释器、字符串表
const size_t HEADER_BYTES = 64;
const size_t PROGRAM_COUNT = 3;
const size_t PROGRAM_ENTRY_BYTES = 56;
const size_t DYNAMIC_OFFSET = 0x100;
const size_t DYNAMIC_ENTRY_COUNT = 7;
const size_t INTERP_OFFSET = 0x200;
const size_t STRINGS_OFFSET = 0x240;
const size_t IMAGE_BYTES = STRINGS_OFFSET + STRING_TABLE_BYTES;

// 程序头类型
const uint32_t PT_LOAD = 1;
const uint32_t PT_DYNAMIC = 2;
const uint32_t PT_INTERP = 3;

// 把 16 位整数按字节序写入
void Put16(unsigned char* image, size_t offset, uint16_t value, bool isLittleEndian)
{
    if (isLittleEndian) {
        image[offset] = static_cast<unsigned char>(value & 0xFF);
        image[offset + 1] = static_cast<unsigned char>((value >> 8) & 0xFF);
    } else {
        image[offset] = static_cast<unsigned char>((value >> 8) & 0xFF);
        image[offset + 1] = static_cast<unsigned char>(value & 0xFF);
    }
}

// 把 32 位整数按字节序写入
void Put32(unsigned char* image, size_t offset, uint32_t value, bool isLittleEndian)
{
    if (isLittleEndian) {
        image[offset] = static_cast<unsigned char>(value & 0xFF);
        image[offset + 1] = static_cast<unsigned char>((value >> 8) & 0xFF);
        image[offset + 2] = static_cast<unsigned char>((value >> 16) & 0xFF);
        image[offset + 3] = static_cast<unsigned char>((value >> 24) & 0xFF);
    } else {
        image[offset] = static_cast<unsigned char>((value >> 24) & 0xFF);
        image[offset + 1] = static_cast<unsigned char>((value >> 16) & 0xFF);
        image[offset + 2] = static_cast<unsigned char>((value >> 8) & 0xFF);
        image[offset + 3] = static_cast<unsigned char>(value & 0xFF);
    }
}

// 把 64 位整数按字节序写入
void Put64(unsigned char* image, size_t offset, uint64_t value, bool isLittleEndian)
{
    for (size_t index = 0; index < 8; ++index) {
        const size_t shift = isLittleEndian ? (index * 8) : ((7 - index) * 8);
        image[offset + index] = static_cast<unsigned char>((value >> shift) & 0xFF);
    }
}

// 按地址宽度写入字段
void PutAddress(unsigned char* image, size_t offset, uint64_t value, bool is64Bit, bool isLittleEndian)
{
    if (is64Bit) {
        Put64(image, offset, value, isLittleEndian);
    } else {
        Put32(image, offset, static_cast<uint32_t>(value), isLittleEndian);
    }
}

// 写入一条程序头
void PutProgramHeader(unsigned char* image, size_t index, uint32_t type, uint64_t offset, uint64_t vaddr, uint64_t filesz, bool is64Bit, bool isLittleEndian)
{
    const size_t entrySize = is64Bit ? 56 : 32;
    // 32 位文件头 52 字节，64 位文件头 64 字节，程序头紧跟在文件头之后
    const size_t base = (is64Bit ? 64 : 52) + index * entrySize;
    Put32(image, base, type, isLittleEndian);
    if (is64Bit) {
        Put64(image, base + 8, offset, isLittleEndian);
        Put64(image, base + 16, vaddr, isLittleEndian);
        Put64(image, base + 32, filesz, isLittleEndian);
    } else {
        Put32(image, base + 4, static_cast<uint32_t>(offset), isLittleEndian);
        Put32(image, base + 8, static_cast<uint32_t>(vaddr), isLittleEndian);
        Put32(image, base + 16, static_cast<uint32_t>(filesz), isLittleEndian);
    }
}

// 写入一条动态段记录
void PutDynamic(unsigned char* image, size_t index, uint32_t tag, uint64_t value, bool is64Bit, bool isLittleEndian)
{
    const size_t entrySize = is64Bit ? 16 : 8;
    const size_t base = DYNAMIC_OFFSET + index * entrySize;
    // 64 位时标记也占 8 字节，大端文件的高 32 位在前
    PutAddress(image, base, tag, is64Bit, isLittleEndian);
    PutAddress(image, base + (is64Bit ? 8 : 4), value, is64Bit, isLittleEndian);
}

// 生成最小动态 ELF 的镜像，返回长度
size_t BuildImage(unsigned char* image, bool is64Bit, bool isLittleEndian, uint16_t machine, uint32_t flags)
{
    memset(image, 0, MAX_IMAGE_BYTES);
    image[0] = 0x7F;
    image[1] = 'E';
    image[2] = 'L';
    image[3] = 'F';
    image[4] = is64Bit ? 2 : 1;
    image[5] = isLittleEndian ? 1 : 2;
    image[6] = 1;

    // 文件头
    const size_t headerBytes = is64Bit ? 64 : 52;
    Put16(image, 16, ELF_TYPE_SHARED, isLittleEndian);
    Put16(image, 18, machine, isLittleEndian);
    if (is64Bit) {
        Put64(image, 32, headerBytes, isLittleEndian);
        Put32(image, 48, flags, isLittleEndian);
        Put16(image, 54, PROGRAM_ENTRY_BYTES, isLittleEndian);
        Put16(image, 56, PROGRAM_COUNT, isLittleEndian);
        Put16(image, 58, 64, isLittleEndian);
        Put16(image, 60, 0, isLittleEndian);
        Put16(image, 62, 0, isLittleEndian);
    } else {
        Put32(image, 28, static_cast<uint32_t>(headerBytes), isLittleEndian);
        Put32(image, 36, flags, isLittleEndian);
        Put16(image, 42, 32, isLittleEndian);
        Put16(image, 44, PROGRAM_COUNT, isLittleEndian);
        Put16(image, 46, 40, isLittleEndian);
        Put16(image, 48, 0, isLittleEndian);
        Put16(image, 50, 0, isLittleEndian);
    }

    // 三个程序头：覆盖整个文件的 LOAD、INTERP、DYNAMIC
    PutProgramHeader(image, 0, PT_LOAD, 0, LOAD_VADDR, IMAGE_BYTES, is64Bit, isLittleEndian);
    PutProgramHeader(image, 1, PT_INTERP, INTERP_OFFSET, LOAD_VADDR + INTERP_OFFSET, INTERPRETER_BYTES, is64Bit, isLittleEndian);
    PutProgramHeader(image, 2, PT_DYNAMIC, DYNAMIC_OFFSET, LOAD_VADDR + DYNAMIC_OFFSET, DYNAMIC_ENTRY_COUNT * (is64Bit ? 16 : 8), is64Bit, isLittleEndian);

    // 解释器文本
    // INTERPRETER_BYTES 已经包含结尾的 0
    memcpy(image + INTERP_OFFSET, INTERPRETER, INTERPRETER_BYTES);

    // 字符串表
    memcpy(image + STRINGS_OFFSET, STRING_TABLE, STRING_TABLE_BYTES);

    // 动态段：两个 NEEDED、SONAME、RUNPATH、STRTAB、STRSZ、NULL
    PutDynamic(image, 0, DT_NEEDED, OFFSET_LIBC, is64Bit, isLittleEndian);
    PutDynamic(image, 1, DT_NEEDED, OFFSET_LIBGCC, is64Bit, isLittleEndian);
    PutDynamic(image, 2, DT_SONAME, OFFSET_SELF, is64Bit, isLittleEndian);
    PutDynamic(image, 3, DT_RUNPATH, OFFSET_RUNPATH, is64Bit, isLittleEndian);
    PutDynamic(image, 4, DT_STRTAB, LOAD_VADDR + STRINGS_OFFSET, is64Bit, isLittleEndian);
    PutDynamic(image, 5, DT_STRSZ, STRING_TABLE_BYTES, is64Bit, isLittleEndian);
    PutDynamic(image, 6, DT_NULL, 0, is64Bit, isLittleEndian);
    return IMAGE_BYTES;
}

// 由内存镜像解析
Status ParseImage(Arena& arena, const unsigned char* image, size_t size, ElfInfo& info)
{
    ElfSource source;
    source.fileDescriptor = -1;
    source.memory = image;
    source.size = static_cast<uint64_t>(size);
    return ReadElf(arena, source, info);
}

// 解析一个完整镜像并核对公共字段
void CheckGeneratedImage(bool is64Bit, bool isLittleEndian)
{
    unsigned char image[MAX_IMAGE_BYTES];
    const size_t size = BuildImage(image, is64Bit, isLittleEndian, MACHINE_X86_64, 0);
    Arena arena(ARENA_CHUNK_BYTES, ARENA_MAX_BYTES);
    ElfInfo info;
    memset(&info, 0, sizeof(info));
    const Status status = ParseImage(arena, image, size, info);
    CHECK(status.IsOk());
    CHECK(!info.isIncomplete);
    CHECK(info.is64Bit == is64Bit);
    CHECK(info.isLittleEndian == isLittleEndian);
    CHECK_INT(ELF_TYPE_SHARED, info.fileType);
    CHECK_INT(MACHINE_X86_64, info.machine);
    CHECK_TEXT("shared", info.typeName);
    CHECK_TEXT("x86_64", info.machineName);
    CHECK(info.isDynamic);
    CHECK(info.interpreter.Equals(TextView::FromCString(INTERPRETER)));
    CHECK(info.sharedName.Equals(TextView::FromCString("libself.so")));
    CHECK(info.runPath.Equals(TextView::FromCString("/opt/lib")));
    CHECK_UINT(2, info.neededCount);
    if (info.neededCount == 2) {
        CHECK(info.neededLibraries[0].Equals(TextView::FromCString("libc.so")));
        CHECK(info.neededLibraries[1].Equals(TextView::FromCString("libgcc_s.so.1")));
    }
    CHECK(!info.hasSymbols);
    CHECK(!info.hasDebugInfo);
}
}

TEST_CASE(ElfFileGeneratedImages)
{
    CheckGeneratedImage(false, true);
    CheckGeneratedImage(false, false);
    CheckGeneratedImage(true, true);
    CheckGeneratedImage(true, false);
}

TEST_CASE(ElfFileArmFloatAbi)
{
    unsigned char image[MAX_IMAGE_BYTES];
    const size_t size = BuildImage(image, true, true, MACHINE_ARM, 0x05000400U);
    Arena arena(ARENA_CHUNK_BYTES, ARENA_MAX_BYTES);
    ElfInfo info;
    memset(&info, 0, sizeof(info));
    CHECK(ParseImage(arena, image, size, info).IsOk());
    CHECK_TEXT("hard", info.floatAbi);
    CHECK_TEXT("arm", info.machineName);

    // 改成 soft 标记后重新解析
    BuildImage(image, true, true, MACHINE_ARM, 0x05000200U);
    memset(&info, 0, sizeof(info));
    CHECK(ParseImage(arena, image, size, info).IsOk());
    CHECK_TEXT("soft", info.floatAbi);
}

TEST_CASE(ElfFileTruncatedAndMutated)
{
    unsigned char image[MAX_IMAGE_BYTES];
    const size_t size = BuildImage(image, true, true, MACHINE_X86_64, 0);

    // 长度从 0 到完整长度逐字节截断，都不崩溃
    for (size_t length = 0; length <= size; ++length) {
        Arena arena(ARENA_CHUNK_BYTES, ARENA_MAX_BYTES);
        ElfInfo info;
        memset(&info, 0, sizeof(info));
        const Status status = ParseImage(arena, image, length, info);
        if (status.IsOk()) {
            CHECK(length >= 16);
        }
    }

    // 每个字节分别改成 0xFF 后解析，都不崩溃；内存按正好的长度分配
    for (size_t index = 0; index < size; ++index) {
        unsigned char* buffer = static_cast<unsigned char*>(malloc(size));
        if (buffer == nullptr) {
            CHECK(false);
            return;
        }
        memcpy(buffer, image, size);
        buffer[index] = 0xFF;
        Arena arena(ARENA_CHUNK_BYTES, ARENA_MAX_BYTES);
        ElfInfo info;
        memset(&info, 0, sizeof(info));
        const Status status = ParseImage(arena, buffer, size, info);
        CHECK(status.IsOk() || status.code == StatusCode::INVALID_ARGUMENT);
        free(buffer);
    }
}

TEST_CASE(ElfFileNotAnElf)
{
    Arena arena(ARENA_CHUNK_BYTES, ARENA_MAX_BYTES);
    ElfInfo info;
    memset(&info, 0, sizeof(info));
    const Status helloStatus = ParseImage(arena, reinterpret_cast<const unsigned char*>("hello"), 5, info);
    CHECK(helloStatus.code == StatusCode::INVALID_ARGUMENT);
    CHECK_TEXT("not an ELF file", helloStatus.message);

    memset(&info, 0, sizeof(info));
    const Status emptyStatus = ParseImage(arena, nullptr, 0, info);
    CHECK(emptyStatus.code == StatusCode::INVALID_ARGUMENT);
}

TEST_CASE(ElfFileSelfExecutable)
{
    if (getenv("OPENWRT_MCP_TEST_LOADER") != nullptr) {
        printf("未测：ElfFileSelfExecutable：通过加载器启动时 /proc/self/exe 指向加载器\n");
        return;
    }
    const int fileDescriptor = open("/proc/self/exe", O_RDONLY | O_CLOEXEC);
    if (fileDescriptor < 0) {
        CHECK(false);
        return;
    }
    struct stat fileStatus;
    if (fstat(fileDescriptor, &fileStatus) != 0) {
        close(fileDescriptor);
        CHECK(false);
        return;
    }
    const uint64_t size = static_cast<uint64_t>(fileStatus.st_size);

    Arena arena(ARENA_CHUNK_BYTES, ARENA_MAX_BYTES);
    ElfInfo info;
    memset(&info, 0, sizeof(info));
    ElfSource source;
    source.fileDescriptor = fileDescriptor;
    source.memory = nullptr;
    source.size = size;
    const Status status = ReadElf(arena, source, info);
    close(fileDescriptor);
    CHECK(status.IsOk());
    CHECK(info.is64Bit == (sizeof(void*) == 8));
#if __BYTE_ORDER__ == __ORDER_LITTLE_ENDIAN__
    const bool hostLittleEndian = true;
#else
    const bool hostLittleEndian = false;
#endif
    CHECK(info.isLittleEndian == hostLittleEndian);
    CHECK(info.neededCount > 0);
}

TEST_CASE(ElfFileBigEntrySizes)
{
    // 文件长约 200000 字节，e_phentsize 与 e_shentsize 都写成 65535，不能越界
    const size_t bigSize = 200000;
    unsigned char* bigImage = static_cast<unsigned char*>(malloc(bigSize));
    if (bigImage == nullptr) {
        CHECK(false);
        return;
    }
    memset(bigImage, 0, bigSize);
    // 用 64 位小端文件头
    bigImage[0] = 0x7F;
    bigImage[1] = 'E';
    bigImage[2] = 'L';
    bigImage[3] = 'F';
    bigImage[4] = 2;
    bigImage[5] = 1;
    bigImage[6] = 1;
    Put16(bigImage, 16, ELF_TYPE_SHARED, true);
    Put16(bigImage, 18, MACHINE_X86_64, true);
    Put64(bigImage, 32, 64, true);
    Put16(bigImage, 54, 65535, true);
    Put16(bigImage, 56, 300, true);
    Put64(bigImage, 40, 1000, true);
    Put16(bigImage, 58, 65535, true);
    Put16(bigImage, 60, 300, true);
    Put16(bigImage, 62, 0, true);

    Arena arena(ARENA_CHUNK_BYTES, ARENA_MAX_BYTES);
    ElfInfo info;
    memset(&info, 0, sizeof(info));
    const Status status = ParseImage(arena, bigImage, bigSize, info);
    // 条目长度过大说明格式不对，但不能越界读
    CHECK(status.IsOk() || status.code == StatusCode::INVALID_ARGUMENT);
    free(bigImage);
}

TEST_CASE(ElfFileLargerProgramEntry)
{
    // e_phentsize 比标准大 8 字节，条目之间的间隔按文件给出的 64 计算
    unsigned char image[MAX_IMAGE_BYTES];
    const size_t originalSize = BuildImage(image, true, true, MACHINE_X86_64, 0);
    // 新的程序头表放在原镜像之后的对齐位置，不再与动态段重叠
    const size_t tableOffset = (originalSize + 7) / 8 * 8;
    const size_t newImageSize = tableOffset + PROGRAM_COUNT * 64;
    if (newImageSize > MAX_IMAGE_BYTES || newImageSize > sizeof(image)) {
        CHECK(false);
        return;
    }
    for (size_t index = 0; index < PROGRAM_COUNT; ++index) {
        memcpy(image + tableOffset + index * 64, image + HEADER_BYTES + index * PROGRAM_ENTRY_BYTES, PROGRAM_ENTRY_BYTES);
    }
    memset(image + HEADER_BYTES, 0, PROGRAM_COUNT * PROGRAM_ENTRY_BYTES);
    Put64(image, 32, tableOffset, true);
    Put16(image, 54, 64, true);

    Arena arena(ARENA_CHUNK_BYTES, ARENA_MAX_BYTES);
    ElfInfo info;
    memset(&info, 0, sizeof(info));
    const Status status = ParseImage(arena, image, newImageSize, info);
    CHECK(status.IsOk());
    CHECK(!info.isIncomplete);
    CHECK(info.isDynamic);
    CHECK(info.interpreter.Equals(TextView::FromCString(INTERPRETER)));
    CHECK(info.sharedName.Equals(TextView::FromCString("libself.so")));
    CHECK(info.runPath.Equals(TextView::FromCString("/opt/lib")));
    CHECK_UINT(2, info.neededCount);
    if (info.neededCount == 2) {
        CHECK(info.neededLibraries[0].Equals(TextView::FromCString("libc.so")));
        CHECK(info.neededLibraries[1].Equals(TextView::FromCString("libgcc_s.so.1")));
    }
}

TEST_CASE(ElfFileBigEndianDynamic)
{
    // 64 位大端文件的动态段标记与值必须正确读出
    unsigned char image[MAX_IMAGE_BYTES];
    const size_t size = BuildImage(image, true, false, MACHINE_X86_64, 0);
    Arena arena(ARENA_CHUNK_BYTES, ARENA_MAX_BYTES);
    ElfInfo info;
    memset(&info, 0, sizeof(info));
    const Status status = ParseImage(arena, image, size, info);
    CHECK(status.IsOk());
    CHECK(!info.isIncomplete);
    CHECK(info.isDynamic);
    CHECK(!info.isLittleEndian);
    CHECK(info.sharedName.Equals(TextView::FromCString("libself.so")));
    CHECK_UINT(2, info.neededCount);
    if (info.neededCount == 2) {
        CHECK(info.neededLibraries[0].Equals(TextView::FromCString("libc.so")));
        CHECK(info.neededLibraries[1].Equals(TextView::FromCString("libgcc_s.so.1")));
    }
}
