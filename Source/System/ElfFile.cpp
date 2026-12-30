// ELF 文件解析实现：从内存或文件描述符读取文件头、程序头、动态段与节头。
// SPDX-License-Identifier: GPL-3.0-only

#include "System/ElfFile.h"

#include "Base/ByteOrder.h"

#include <errno.h>
#include <limits.h>
#include <stddef.h>
#include <stdint.h>
#include <string.h>
#include <sys/types.h>
#include <unistd.h>

namespace System {

namespace {
// 失败与结构说明的英文文本
const char* const NOT_AN_ELF_MESSAGE = "not an ELF file";
const char* const INVALID_ELF_HEADER_MESSAGE = "invalid ELF header";
const char* const OUT_OF_MEMORY_MESSAGE = "out of memory";

// ELF 标识
const size_t ELF_MAGIC_BYTES = 4;
const unsigned char ELF_MAGIC[ELF_MAGIC_BYTES] = { 0x7F, 0x45, 0x4C, 0x46 };
const size_t IDENT_BYTES = 16;
const size_t IDENT_CLASS_OFFSET = 4;
const size_t IDENT_DATA_OFFSET = 5;
const size_t IDENT_VERSION_OFFSET = 6;
const unsigned char ELFCLASS32 = 1;
const unsigned char ELFCLASS64 = 2;
const unsigned char ELFDATA2LSB = 1;
const unsigned char ELFDATA2MSB = 2;
const unsigned char EV_CURRENT = 1;

// 文件头长度
const size_t ELF_HEADER_BYTES_32 = 52;
const size_t ELF_HEADER_BYTES_64 = 64;

// 32 位文件头的字段偏移
const size_t HEADER32_TYPE_OFFSET = 16;
const size_t HEADER32_MACHINE_OFFSET = 18;
const size_t HEADER32_PHDR_OFFSET = 28;
const size_t HEADER32_SHDR_OFFSET = 32;
const size_t HEADER32_FLAGS_OFFSET = 36;
const size_t HEADER32_PHENTSIZE_OFFSET = 42;
const size_t HEADER32_PHNUM_OFFSET = 44;
const size_t HEADER32_SHENTSIZE_OFFSET = 46;
const size_t HEADER32_SHNUM_OFFSET = 48;
const size_t HEADER32_SHSTRNDX_OFFSET = 50;

// 64 位文件头的字段偏移
const size_t HEADER64_TYPE_OFFSET = 16;
const size_t HEADER64_MACHINE_OFFSET = 18;
const size_t HEADER64_PHDR_OFFSET = 32;
const size_t HEADER64_SHDR_OFFSET = 40;
const size_t HEADER64_FLAGS_OFFSET = 48;
const size_t HEADER64_PHENTSIZE_OFFSET = 54;
const size_t HEADER64_PHNUM_OFFSET = 56;
const size_t HEADER64_SHENTSIZE_OFFSET = 58;
const size_t HEADER64_SHNUM_OFFSET = 60;
const size_t HEADER64_SHSTRNDX_OFFSET = 62;

// 程序头的最小长度与最多处理的数量
const size_t PROGRAM_HEADER_BYTES_32 = 32;
const size_t PROGRAM_HEADER_BYTES_64 = 56;
const size_t MAX_PROGRAM_HEADERS = 256;

// 程序头的字段偏移
const size_t PHDR_TYPE_OFFSET = 0;
const size_t PHDR32_OFFSET_OFFSET = 4;
const size_t PHDR32_VADDR_OFFSET = 8;
const size_t PHDR32_FILESZ_OFFSET = 16;
const size_t PHDR64_OFFSET_OFFSET = 8;
const size_t PHDR64_VADDR_OFFSET = 16;
const size_t PHDR64_FILESZ_OFFSET = 32;

// 程序头类型
const uint32_t PT_LOAD = 1;
const uint32_t PT_DYNAMIC = 2;
const uint32_t PT_INTERP = 3;
const uint32_t PT_MIPS_ABIFLAGS = 0x70000003U;

// PT_LOAD 段最多记录的数量
const size_t MAX_LOAD_SEGMENTS = 64;

// 解释器文本最多读取的字节数
const size_t MAX_INTERPRETER_BYTES = 4096;

// 动态段每项长度与最多项数
const size_t DYNAMIC_ENTRY_BYTES_32 = 8;
const size_t DYNAMIC_ENTRY_BYTES_64 = 16;
const size_t MAX_DYNAMIC_ENTRIES = 4096;

// 动态段标记
const uint64_t DT_NULL = 0;
const uint64_t DT_NEEDED = 1;
const uint64_t DT_STRTAB = 5;
const uint64_t DT_STRSZ = 10;
const uint64_t DT_SONAME = 14;
const uint64_t DT_RPATH = 15;
const uint64_t DT_RUNPATH = 29;

// 动态字符串文本最多读取的字节数、每次读取的块大小与依赖库数量上限
const size_t MAX_DYNAMIC_TEXT_BYTES = 4096;
const size_t TEXT_READ_BLOCK_BYTES = 128;
const size_t MAX_NEEDED_LIBRARIES = 256;

// 节头的最小长度与最多处理的数量
const size_t SECTION_HEADER_BYTES_32 = 40;
const size_t SECTION_HEADER_BYTES_64 = 64;
const size_t MAX_SECTION_HEADERS = 4096;

// 节头的字段偏移
const size_t SHDR_NAME_OFFSET = 0;
const size_t SHDR_TYPE_OFFSET = 4;
const size_t SHDR32_OFFSET_OFFSET = 16;
const size_t SHDR32_SIZE_OFFSET = 20;
const size_t SHDR64_OFFSET_OFFSET = 24;
const size_t SHDR64_SIZE_OFFSET = 32;

// 节头类型与调试节名称；节名比较用的局部数组大小
const uint32_t SHT_SYMTAB = 2;
const char* const DEBUG_INFO_SECTION = ".debug_info";
const char* const COMPRESSED_DEBUG_INFO_SECTION = ".zdebug_info";
const size_t SECTION_NAME_BYTES = 16;

// 文件头类型名称
const char* const TYPE_RELOCATABLE = "relocatable";
const char* const TYPE_EXECUTABLE = "executable";
const char* const TYPE_SHARED = "shared";
const char* const TYPE_CORE = "core";
const char* const TYPE_UNKNOWN = "unknown";

// 机器名称
const char* const MACHINE_I386 = "i386";
const char* const MACHINE_MIPS = "mips";
const char* const MACHINE_POWERPC = "powerpc";
const char* const MACHINE_POWERPC64 = "powerpc64";
const char* const MACHINE_S390 = "s390";
const char* const MACHINE_ARM = "arm";
const char* const MACHINE_SH = "sh";
const char* const MACHINE_SPARC64 = "sparc64";
const char* const MACHINE_X86_64 = "x86_64";
const char* const MACHINE_ARC = "arc";
const char* const MACHINE_AARCH64 = "aarch64";
const char* const MACHINE_ARCV2 = "arcv2";
const char* const MACHINE_RISCV = "riscv";
const char* const MACHINE_LOONGARCH = "loongarch";
const char* const MACHINE_UNKNOWN = "unknown";

// 浮点 ABI 名称
const char* const ABI_HARD = "hard";
const char* const ABI_SOFT = "soft";
const char* const ABI_HARD_DOUBLE = "hard-double";
const char* const ABI_HARD_SINGLE = "hard-single";
const char* const ABI_HARD_XX = "hard-xx";
const char* const ABI_HARD_64 = "hard-64";
const char* const ABI_SINGLE = "single";
const char* const ABI_DOUBLE = "double";
const char* const ABI_QUAD = "quad";
const char* const ABI_UNKNOWN = "unknown";

// 机器编号
const uint16_t EM_386 = 3;
const uint16_t EM_MIPS = 8;
const uint16_t EM_PPC = 20;
const uint16_t EM_PPC64 = 21;
const uint16_t EM_S390 = 22;
const uint16_t EM_ARM = 40;
const uint16_t EM_SH = 42;
const uint16_t EM_SPARCV9 = 43;
const uint16_t EM_X86_64 = 62;
const uint16_t EM_ARC = 93;
const uint16_t EM_AARCH64 = 183;
const uint16_t EM_ARC_COMPACT2 = 195;
const uint16_t EM_RISCV = 243;
const uint16_t EM_LOONGARCH = 258;

// ARM、RISC-V 与 LoongArch 的浮点 ABI 标记位
const uint32_t EF_ARM_ABI_FLOAT_SOFT = 0x200U;
const uint32_t EF_ARM_ABI_FLOAT_HARD = 0x400U;
const uint32_t EF_RISCV_FLOAT_ABI = 6U;
const uint32_t EF_RISCV_FLOAT_ABI_SINGLE = 2U;
const uint32_t EF_RISCV_FLOAT_ABI_DOUBLE = 4U;
const uint32_t EF_RISCV_FLOAT_ABI_QUAD = 6U;
const uint32_t EF_LOONGARCH_ABI_MASK = 7U;
const uint32_t EF_LOONGARCH_ABI_SOFT = 1U;
const uint32_t EF_LOONGARCH_ABI_SINGLE = 2U;
const uint32_t EF_LOONGARCH_ABI_DOUBLE = 3U;

// PT_MIPS_ABIFLAGS 内容里表示浮点 ABI 的字节位置与取值
const size_t MIPS_ABIFLAGS_FP_ABI_OFFSET = 7;
const size_t MIPS_ABIFLAGS_BYTES = 8;
const unsigned char MIPS_FP_ABI_NONE = 0;
const unsigned char MIPS_FP_ABI_DOUBLE = 1;
const unsigned char MIPS_FP_ABI_SINGLE = 2;
const unsigned char MIPS_FP_ABI_SOFT = 3;
const unsigned char MIPS_FP_ABI_XX = 5;
const unsigned char MIPS_FP_ABI_64 = 6;
const unsigned char MIPS_FP_ABI_64_ALT = 7;

// 一段 PT_LOAD 的内容
struct LoadSegment {
    uint64_t offset;
    uint64_t vaddr;
    uint64_t filesz;
};

// 动态段第一遍收集到的信息
struct DynamicInfo {
    uint64_t strtabAddress;
    uint64_t strsz;
    uint64_t soname;
    uint64_t rpath;
    uint64_t runpath;
    bool hasStrtab;
    bool hasStrsz;
    bool hasSoname;
    bool hasRpath;
    bool hasRunpath;
    size_t neededCount;
    uint64_t neededOffsets[MAX_NEEDED_LIBRARIES];
};

// 按字节序取出 16 位无符号整数
uint16_t Read16(const unsigned char* source, bool isLittleEndian)
{
    if (isLittleEndian) {
        return Base::LoadLe16(source);
    }
    return Base::LoadBe16(source);
}

// 按字节序取出 32 位无符号整数
uint32_t Read32(const unsigned char* source, bool isLittleEndian)
{
    if (isLittleEndian) {
        return Base::LoadLe32(source);
    }
    return Base::LoadBe32(source);
}

// 按字节序取出 64 位无符号整数
uint64_t Read64(const unsigned char* source, bool isLittleEndian)
{
    if (isLittleEndian) {
        return Base::LoadLe64(source);
    }
    return Base::LoadBe64(source);
}

// 按地址宽度取出地址或长度字段
uint64_t ReadAddress(const unsigned char* source, bool is64Bit, bool isLittleEndian)
{
    if (is64Bit) {
        return Read64(source, isLittleEndian);
    }
    return static_cast<uint64_t>(Read32(source, isLittleEndian));
}

// 计算 base + index * size，溢出时返回 false
bool ComputeOffset(uint64_t base, uint64_t index, uint64_t size, uint64_t& offset)
{
    if (size == 0 || index > UINT64_MAX / size) {
        return false;
    }
    const uint64_t inner = index * size;
    if (base > UINT64_MAX - inner) {
        return false;
    }
    offset = base + inner;
    return true;
}

// 从数据来源读取指定范围的字节
bool ReadAt(const ElfSource& source, uint64_t offset, unsigned char* output, size_t length)
{
    if (offset > source.size) {
        return false;
    }
    if (static_cast<uint64_t>(length) > source.size - offset) {
        return false;
    }
    if (source.memory != nullptr) {
        if (length > 0) {
            memcpy(output, source.memory + offset, length);
        }
        return true;
    }
    if (offset > static_cast<uint64_t>(INT64_MAX)) {
        return false;
    }
    size_t done = 0;
    while (done < length) {
        const uint64_t position = offset + static_cast<uint64_t>(done);
        if (position > static_cast<uint64_t>(INT64_MAX)) {
            return false;
        }
        const ssize_t received = pread(source.fileDescriptor, output + done, length - done, static_cast<off_t>(position));
        if (received < 0) {
            if (errno == EINTR) {
                continue;
            }
            return false;
        }
        if (received == 0) {
            return false;
        }
        done += static_cast<size_t>(received);
    }
    return true;
}

// 返回文件头类型的名称
const char* TypeNameOf(uint16_t fileType)
{
    if (fileType == 1) {
        return TYPE_RELOCATABLE;
    }
    if (fileType == 2) {
        return TYPE_EXECUTABLE;
    }
    if (fileType == 3) {
        return TYPE_SHARED;
    }
    if (fileType == 4) {
        return TYPE_CORE;
    }
    return TYPE_UNKNOWN;
}

// 返回机器编号的名称
const char* MachineNameOf(uint16_t machine)
{
    switch (machine) {
    case EM_386:
        return MACHINE_I386;
    case EM_MIPS:
        return MACHINE_MIPS;
    case EM_PPC:
        return MACHINE_POWERPC;
    case EM_PPC64:
        return MACHINE_POWERPC64;
    case EM_S390:
        return MACHINE_S390;
    case EM_ARM:
        return MACHINE_ARM;
    case EM_SH:
        return MACHINE_SH;
    case EM_SPARCV9:
        return MACHINE_SPARC64;
    case EM_X86_64:
        return MACHINE_X86_64;
    case EM_ARC:
        return MACHINE_ARC;
    case EM_AARCH64:
        return MACHINE_AARCH64;
    case EM_ARC_COMPACT2:
        return MACHINE_ARCV2;
    case EM_RISCV:
        return MACHINE_RISCV;
    case EM_LOONGARCH:
        return MACHINE_LOONGARCH;
    default:
        return MACHINE_UNKNOWN;
    }
}

// 由机器编号、标记与 MIPS 浮点 ABI 字节确定浮点 ABI
const char* FloatAbiOf(uint16_t machine, uint32_t flags, unsigned char mipsFpAbi)
{
    if (machine == EM_ARM) {
        if ((flags & EF_ARM_ABI_FLOAT_HARD) != 0) {
            return ABI_HARD;
        }
        if ((flags & EF_ARM_ABI_FLOAT_SOFT) != 0) {
            return ABI_SOFT;
        }
        return ABI_UNKNOWN;
    }
    if (machine == EM_RISCV) {
        const uint32_t value = flags & EF_RISCV_FLOAT_ABI;
        if (value == 0) {
            return ABI_SOFT;
        }
        if (value == EF_RISCV_FLOAT_ABI_SINGLE) {
            return ABI_SINGLE;
        }
        if (value == EF_RISCV_FLOAT_ABI_DOUBLE) {
            return ABI_DOUBLE;
        }
        if (value == EF_RISCV_FLOAT_ABI_QUAD) {
            return ABI_QUAD;
        }
        return ABI_UNKNOWN;
    }
    if (machine == EM_LOONGARCH) {
        const uint32_t value = flags & EF_LOONGARCH_ABI_MASK;
        if (value == EF_LOONGARCH_ABI_SOFT) {
            return ABI_SOFT;
        }
        if (value == EF_LOONGARCH_ABI_SINGLE) {
            return ABI_SINGLE;
        }
        if (value == EF_LOONGARCH_ABI_DOUBLE) {
            return ABI_DOUBLE;
        }
        return ABI_UNKNOWN;
    }
    if (machine == EM_MIPS) {
        if (mipsFpAbi == MIPS_FP_ABI_DOUBLE) {
            return ABI_HARD_DOUBLE;
        }
        if (mipsFpAbi == MIPS_FP_ABI_SINGLE) {
            return ABI_HARD_SINGLE;
        }
        if (mipsFpAbi == MIPS_FP_ABI_SOFT) {
            return ABI_SOFT;
        }
        if (mipsFpAbi == MIPS_FP_ABI_XX) {
            return ABI_HARD_XX;
        }
        if (mipsFpAbi == MIPS_FP_ABI_64 || mipsFpAbi == MIPS_FP_ABI_64_ALT) {
            return ABI_HARD_64;
        }
        return ABI_UNKNOWN;
    }
    if (machine == EM_X86_64 || machine == EM_AARCH64 || machine == EM_386) {
        return ABI_HARD;
    }
    return ABI_UNKNOWN;
}

// 把虚拟地址换算成文件偏移
bool VirtualAddressToOffset(const LoadSegment* loads, size_t loadCount, uint64_t address, uint64_t& offset)
{
    for (size_t index = 0; index < loadCount; ++index) {
        const LoadSegment& segment = loads[index];
        if (address < segment.vaddr) {
            continue;
        }
        const uint64_t delta = address - segment.vaddr;
        if (delta >= segment.filesz) {
            continue;
        }
        if (segment.offset > UINT64_MAX - delta) {
            return false;
        }
        offset = segment.offset + delta;
        return true;
    }
    return false;
}

// 从字符串表里读取一个以 0 结尾的文本并复制到 arena
bool ReadStringText(Base::Arena& arena, const ElfSource& source, uint64_t tableOffset, uint64_t tableSize, uint64_t textOffset, Base::TextView& output)
{
    if (textOffset >= tableSize) {
        return false;
    }
    if (tableOffset > UINT64_MAX - textOffset) {
        return false;
    }
    const uint64_t startOffset = tableOffset + textOffset;
    if (startOffset > source.size) {
        return false;
    }
    uint64_t remaining = tableSize - textOffset;
    if (remaining > static_cast<uint64_t>(MAX_DYNAMIC_TEXT_BYTES)) {
        remaining = static_cast<uint64_t>(MAX_DYNAMIC_TEXT_BYTES);
    }
    // 不能超出文件本身
    const uint64_t available = source.size - startOffset;
    if (remaining > available) {
        remaining = available;
    }
    const size_t limit = static_cast<size_t>(remaining);
    if (limit == 0) {
        return false;
    }

    unsigned char block[TEXT_READ_BLOCK_BYTES];
    size_t length = 0;
    bool foundTerminator = false;
    while (length < limit) {
        size_t blockBytes = limit - length;
        if (blockBytes > TEXT_READ_BLOCK_BYTES) {
            blockBytes = TEXT_READ_BLOCK_BYTES;
        }
        if (!ReadAt(source, startOffset + static_cast<uint64_t>(length), block, blockBytes)) {
            return false;
        }
        bool foundInBlock = false;
        for (size_t index = 0; index < blockBytes; ++index) {
            if (block[index] == 0) {
                length += index;
                foundInBlock = true;
                break;
            }
        }
        if (foundInBlock) {
            foundTerminator = true;
            break;
        }
        length += blockBytes;
    }
    if (!foundTerminator) {
        return false;
    }
    char* copy = static_cast<char*>(arena.Allocate(length + 1, 1));
    if (copy == nullptr) {
        return false;
    }
    if (length > 0) {
        if (!ReadAt(source, startOffset, reinterpret_cast<unsigned char*>(copy), length)) {
            return false;
        }
    }
    copy[length] = '\0';
    output.data = copy;
    output.length = length;
    return true;
}

// 比较字符串表里一个以 0 结尾的节名是否等于 expected；节名不分配内存，越界时返回 false
bool SectionNameEquals(const ElfSource& source, uint64_t tableOffset, uint64_t tableSize, uint64_t nameOffset, const char* expected)
{
    const size_t expectedLength = strlen(expected);
    // 需要读 expected 加上结尾的 0
    if (expectedLength >= SECTION_NAME_BYTES) {
        return false;
    }
    if (nameOffset >= tableSize) {
        return false;
    }
    if (tableOffset > UINT64_MAX - nameOffset) {
        return false;
    }
    const uint64_t nameStart = tableOffset + nameOffset;
    if (nameStart > source.size) {
        return false;
    }
    unsigned char nameBytes[SECTION_NAME_BYTES];
    memset(nameBytes, 0, sizeof(nameBytes));
    if (!ReadAt(source, nameStart, nameBytes, expectedLength + 1)) {
        return false;
    }
    return memcmp(nameBytes, expected, expectedLength + 1) == 0;
}

}

Base::Status ReadElf(Base::Arena& arena, const ElfSource& source, ElfInfo& info)
{
    memset(&info, 0, sizeof(info));
    info.typeName = TYPE_UNKNOWN;
    info.machineName = MACHINE_UNKNOWN;
    info.floatAbi = ABI_UNKNOWN;

    // 前 16 字节必须包含合法的 ELF 标识
    unsigned char ident[IDENT_BYTES];
    if (source.size < IDENT_BYTES || !ReadAt(source, 0, ident, IDENT_BYTES)) {
        return Base::Status::Fail(Base::StatusCode::INVALID_ARGUMENT, NOT_AN_ELF_MESSAGE);
    }
    for (size_t index = 0; index < ELF_MAGIC_BYTES; ++index) {
        if (ident[index] != ELF_MAGIC[index]) {
            return Base::Status::Fail(Base::StatusCode::INVALID_ARGUMENT, NOT_AN_ELF_MESSAGE);
        }
    }
    const unsigned char elfClass = ident[IDENT_CLASS_OFFSET];
    const unsigned char elfData = ident[IDENT_DATA_OFFSET];
    const unsigned char elfVersion = ident[IDENT_VERSION_OFFSET];
    if ((elfClass != ELFCLASS32 && elfClass != ELFCLASS64)
        || (elfData != ELFDATA2LSB && elfData != ELFDATA2MSB)
        || elfVersion != EV_CURRENT) {
        return Base::Status::Fail(Base::StatusCode::INVALID_ARGUMENT, INVALID_ELF_HEADER_MESSAGE);
    }
    const bool is64Bit = elfClass == ELFCLASS64;
    const bool isLittleEndian = elfData == ELFDATA2LSB;

    // 读出完整文件头
    const size_t headerBytes = is64Bit ? ELF_HEADER_BYTES_64 : ELF_HEADER_BYTES_32;
    unsigned char header[ELF_HEADER_BYTES_64];
    if (source.size < headerBytes || !ReadAt(source, 0, header, headerBytes)) {
        return Base::Status::Fail(Base::StatusCode::INVALID_ARGUMENT, INVALID_ELF_HEADER_MESSAGE);
    }
    info.is64Bit = is64Bit;
    info.isLittleEndian = isLittleEndian;
    if (is64Bit) {
        info.fileType = Read16(header + HEADER64_TYPE_OFFSET, isLittleEndian);
        info.machine = Read16(header + HEADER64_MACHINE_OFFSET, isLittleEndian);
        info.flags = Read32(header + HEADER64_FLAGS_OFFSET, isLittleEndian);
    } else {
        info.fileType = Read16(header + HEADER32_TYPE_OFFSET, isLittleEndian);
        info.machine = Read16(header + HEADER32_MACHINE_OFFSET, isLittleEndian);
        info.flags = Read32(header + HEADER32_FLAGS_OFFSET, isLittleEndian);
    }
    const uint64_t programOffset = is64Bit
        ? Read64(header + HEADER64_PHDR_OFFSET, isLittleEndian)
        : static_cast<uint64_t>(Read32(header + HEADER32_PHDR_OFFSET, isLittleEndian));
    const uint64_t sectionOffset = is64Bit
        ? Read64(header + HEADER64_SHDR_OFFSET, isLittleEndian)
        : static_cast<uint64_t>(Read32(header + HEADER32_SHDR_OFFSET, isLittleEndian));
    const uint16_t programEntryBytes = is64Bit
        ? Read16(header + HEADER64_PHENTSIZE_OFFSET, isLittleEndian)
        : Read16(header + HEADER32_PHENTSIZE_OFFSET, isLittleEndian);
    const uint16_t programCount = is64Bit
        ? Read16(header + HEADER64_PHNUM_OFFSET, isLittleEndian)
        : Read16(header + HEADER32_PHNUM_OFFSET, isLittleEndian);
    const uint16_t sectionEntryBytes = is64Bit
        ? Read16(header + HEADER64_SHENTSIZE_OFFSET, isLittleEndian)
        : Read16(header + HEADER32_SHENTSIZE_OFFSET, isLittleEndian);
    const uint16_t sectionCount = is64Bit
        ? Read16(header + HEADER64_SHNUM_OFFSET, isLittleEndian)
        : Read16(header + HEADER32_SHNUM_OFFSET, isLittleEndian);
    const uint16_t sectionStringIndex = is64Bit
        ? Read16(header + HEADER64_SHSTRNDX_OFFSET, isLittleEndian)
        : Read16(header + HEADER32_SHSTRNDX_OFFSET, isLittleEndian);

    info.typeName = TypeNameOf(info.fileType);
    info.machineName = MachineNameOf(info.machine);

    // 程序头
    const size_t minimumProgramEntry = is64Bit ? PROGRAM_HEADER_BYTES_64 : PROGRAM_HEADER_BYTES_32;
    LoadSegment loads[MAX_LOAD_SEGMENTS];
    memset(loads, 0, sizeof(loads));
    size_t loadCount = 0;
    uint64_t dynamicOffset = 0;
    uint64_t dynamicSize = 0;
    bool hasDynamic = false;
    uint64_t interpOffset = 0;
    uint64_t interpSize = 0;
    bool hasInterp = false;
    uint64_t mipsAbiOffset = 0;
    bool hasMipsAbi = false;
    bool programIncomplete = false;

    if (programCount > 0) {
        if (programEntryBytes < minimumProgramEntry) {
            programIncomplete = true;
        } else {
            size_t toProcess = programCount;
            if (toProcess > MAX_PROGRAM_HEADERS) {
                toProcess = MAX_PROGRAM_HEADERS;
                info.isIncomplete = true;
            }
            for (size_t index = 0; index < toProcess; ++index) {
                uint64_t entryOffset = 0;
                if (!ComputeOffset(programOffset, static_cast<uint64_t>(index), static_cast<uint64_t>(programEntryBytes), entryOffset)) {
                    info.isIncomplete = true;
                    break;
                }
                unsigned char raw[PROGRAM_HEADER_BYTES_64];
                if (!ReadAt(source, entryOffset, raw, minimumProgramEntry)) {
                    info.isIncomplete = true;
                    break;
                }
                const uint32_t type = Read32(raw + PHDR_TYPE_OFFSET, isLittleEndian);
                if (type == PT_LOAD) {
                    if (loadCount < MAX_LOAD_SEGMENTS) {
                        loads[loadCount].offset = ReadAddress(raw + (is64Bit ? PHDR64_OFFSET_OFFSET : PHDR32_OFFSET_OFFSET), is64Bit, isLittleEndian);
                        loads[loadCount].vaddr = ReadAddress(raw + (is64Bit ? PHDR64_VADDR_OFFSET : PHDR32_VADDR_OFFSET), is64Bit, isLittleEndian);
                        loads[loadCount].filesz = ReadAddress(raw + (is64Bit ? PHDR64_FILESZ_OFFSET : PHDR32_FILESZ_OFFSET), is64Bit, isLittleEndian);
                        ++loadCount;
                    }
                } else if (type == PT_DYNAMIC) {
                    dynamicOffset = ReadAddress(raw + (is64Bit ? PHDR64_OFFSET_OFFSET : PHDR32_OFFSET_OFFSET), is64Bit, isLittleEndian);
                    dynamicSize = ReadAddress(raw + (is64Bit ? PHDR64_FILESZ_OFFSET : PHDR32_FILESZ_OFFSET), is64Bit, isLittleEndian);
                    hasDynamic = true;
                } else if (type == PT_INTERP) {
                    interpOffset = ReadAddress(raw + (is64Bit ? PHDR64_OFFSET_OFFSET : PHDR32_OFFSET_OFFSET), is64Bit, isLittleEndian);
                    interpSize = ReadAddress(raw + (is64Bit ? PHDR64_FILESZ_OFFSET : PHDR32_FILESZ_OFFSET), is64Bit, isLittleEndian);
                    hasInterp = true;
                } else if (type == PT_MIPS_ABIFLAGS) {
                    mipsAbiOffset = ReadAddress(raw + (is64Bit ? PHDR64_OFFSET_OFFSET : PHDR32_OFFSET_OFFSET), is64Bit, isLittleEndian);
                    hasMipsAbi = true;
                }
            }
        }
    }
    if (programIncomplete) {
        info.isIncomplete = true;
    }

    // 解释器文本
    if (hasInterp) {
        if (interpSize == 0 || interpSize > static_cast<uint64_t>(MAX_INTERPRETER_BYTES)) {
            info.isIncomplete = true;
        } else {
            unsigned char interpBytes[MAX_INTERPRETER_BYTES];
            const size_t interpLength = static_cast<size_t>(interpSize);
            if (!ReadAt(source, interpOffset, interpBytes, interpLength)) {
                info.isIncomplete = true;
            } else {
                size_t textLength = interpLength;
                for (size_t index = 0; index < interpLength; ++index) {
                    if (interpBytes[index] == 0) {
                        textLength = index;
                        break;
                    }
                }
                char* copy = static_cast<char*>(arena.Allocate(textLength + 1, 1));
                if (copy == nullptr) {
                    return Base::Status::Fail(Base::StatusCode::UNAVAILABLE, OUT_OF_MEMORY_MESSAGE);
                }
                if (textLength > 0) {
                    memcpy(copy, interpBytes, textLength);
                }
                copy[textLength] = '\0';
                info.interpreter.data = copy;
                info.interpreter.length = textLength;
            }
        }
    }

    // MIPS 浮点 ABI 字节
    unsigned char mipsFpAbi = MIPS_FP_ABI_NONE;
    if (hasMipsAbi) {
        unsigned char abiBytes[MIPS_ABIFLAGS_BYTES];
        if (ReadAt(source, mipsAbiOffset, abiBytes, MIPS_ABIFLAGS_BYTES)) {
            mipsFpAbi = abiBytes[MIPS_ABIFLAGS_FP_ABI_OFFSET];
        }
    }
    info.floatAbi = FloatAbiOf(info.machine, info.flags, mipsFpAbi);

    // 动态段
    if (hasDynamic) {
        info.isDynamic = true;
        const size_t entryBytes = is64Bit ? DYNAMIC_ENTRY_BYTES_64 : DYNAMIC_ENTRY_BYTES_32;
        DynamicInfo dynamic;
        memset(&dynamic, 0, sizeof(dynamic));
        for (size_t index = 0; index < MAX_DYNAMIC_ENTRIES; ++index) {
            uint64_t entryOffset = 0;
            if (!ComputeOffset(dynamicOffset, static_cast<uint64_t>(index), static_cast<uint64_t>(entryBytes), entryOffset)) {
                info.isIncomplete = true;
                break;
            }
            // 段长度内已经读完仍没有结束项时，同样视为截断
            if (dynamicSize != 0 && static_cast<uint64_t>(index) * static_cast<uint64_t>(entryBytes) >= dynamicSize) {
                info.isIncomplete = true;
                break;
            }
            unsigned char raw[DYNAMIC_ENTRY_BYTES_64];
            if (!ReadAt(source, entryOffset, raw, entryBytes)) {
                info.isIncomplete = true;
                break;
            }
            // 64 位项的标记也是 8 字节，大端时高 32 位在前
            const uint64_t tag = ReadAddress(raw, is64Bit, isLittleEndian);
            const uint64_t value = is64Bit
                ? Read64(raw + 8, isLittleEndian)
                : static_cast<uint64_t>(Read32(raw + 4, isLittleEndian));
            if (tag == DT_NULL) {
                break;
            }
            if (tag == DT_STRTAB) {
                dynamic.strtabAddress = value;
                dynamic.hasStrtab = true;
            } else if (tag == DT_STRSZ) {
                dynamic.strsz = value;
                dynamic.hasStrsz = true;
            } else if (tag == DT_SONAME) {
                dynamic.soname = value;
                dynamic.hasSoname = true;
            } else if (tag == DT_RPATH) {
                if (!dynamic.hasRunpath) {
                    dynamic.rpath = value;
                    dynamic.hasRpath = true;
                }
            } else if (tag == DT_RUNPATH) {
                dynamic.runpath = value;
                dynamic.hasRunpath = true;
            } else if (tag == DT_NEEDED) {
                if (dynamic.neededCount < MAX_NEEDED_LIBRARIES) {
                    dynamic.neededOffsets[dynamic.neededCount] = value;
                    ++dynamic.neededCount;
                }
            }
            if (index == MAX_DYNAMIC_ENTRIES - 1) {
                // 达到项数上限仍未遇到结束项，视为内容被截断
                info.isIncomplete = true;
            }
        }

        // 把字符串表地址换算成文件偏移
        uint64_t strtabOffset = 0;
        bool hasStringTable = false;
        if (dynamic.hasStrtab && dynamic.hasStrsz) {
            if (VirtualAddressToOffset(loads, loadCount, dynamic.strtabAddress, strtabOffset)) {
                hasStringTable = true;
            }
        }
        if (!hasStringTable) {
            // 找不到字符串表时所有文本为空
            info.isIncomplete = true;
        } else {
            bool textIncomplete = false;
            Base::TextView runPathText;
            Base::TextView rpathText;
            bool runPathOk = true;
            bool rpathOk = true;
            if (dynamic.hasRunpath) {
                runPathOk = ReadStringText(arena, source, strtabOffset, dynamic.strsz, dynamic.runpath, runPathText);
            }
            if (dynamic.hasRpath) {
                rpathOk = ReadStringText(arena, source, strtabOffset, dynamic.strsz, dynamic.rpath, rpathText);
            }
            if ((dynamic.hasRunpath && !runPathOk) || (dynamic.hasRpath && !rpathOk)) {
                textIncomplete = true;
            }
            // RUNPATH 优先于 RPATH
            if (dynamic.hasRunpath && runPathOk) {
                info.runPath = runPathText;
            } else if (dynamic.hasRpath && rpathOk) {
                info.runPath = rpathText;
            }
            if (dynamic.hasSoname) {
                Base::TextView sonameText;
                if (ReadStringText(arena, source, strtabOffset, dynamic.strsz, dynamic.soname, sonameText)) {
                    info.sharedName = sonameText;
                } else {
                    textIncomplete = true;
                }
            }

            // 读取 DT_NEEDED 的文本
            if (dynamic.neededCount > 0) {
                if (dynamic.neededCount > SIZE_MAX / sizeof(Base::TextView)) {
                    return Base::Status::Fail(Base::StatusCode::UNAVAILABLE, OUT_OF_MEMORY_MESSAGE);
                }
                Base::TextView* needed = static_cast<Base::TextView*>(arena.Allocate(dynamic.neededCount * sizeof(Base::TextView), alignof(Base::TextView)));
                if (needed == nullptr) {
                    return Base::Status::Fail(Base::StatusCode::UNAVAILABLE, OUT_OF_MEMORY_MESSAGE);
                }
                memset(needed, 0, dynamic.neededCount * sizeof(Base::TextView));
                size_t filled = 0;
                for (size_t index = 0; index < dynamic.neededCount; ++index) {
                    Base::TextView neededText;
                    if (!ReadStringText(arena, source, strtabOffset, dynamic.strsz, dynamic.neededOffsets[index], neededText)) {
                        textIncomplete = true;
                        continue;
                    }
                    needed[filled] = neededText;
                    ++filled;
                }
                info.neededLibraries = needed;
                info.neededCount = filled;
            }
            if (textIncomplete) {
                info.isIncomplete = true;
            }
        }
    }

    // 节头；e_shoff 为 0 表示没有节头，不算截断
    if (sectionCount > 0 && sectionOffset != 0) {
        const size_t minimumSectionEntry = is64Bit ? SECTION_HEADER_BYTES_64 : SECTION_HEADER_BYTES_32;
        if (sectionEntryBytes < minimumSectionEntry) {
            info.isIncomplete = true;
        } else {
            size_t toProcess = sectionCount;
            if (toProcess > MAX_SECTION_HEADERS) {
                toProcess = MAX_SECTION_HEADERS;
                info.isIncomplete = true;
            }
            // 先取节名表
            bool hasStringTable = false;
            uint64_t stringTableOffset = 0;
            uint64_t stringTableSize = 0;
            if (sectionStringIndex < sectionCount) {
                uint64_t entryOffset = 0;
                if (ComputeOffset(sectionOffset, static_cast<uint64_t>(sectionStringIndex), static_cast<uint64_t>(sectionEntryBytes), entryOffset)) {
                    unsigned char raw[SECTION_HEADER_BYTES_64];
                    if (ReadAt(source, entryOffset, raw, minimumSectionEntry)) {
                        stringTableOffset = ReadAddress(raw + (is64Bit ? SHDR64_OFFSET_OFFSET : SHDR32_OFFSET_OFFSET), is64Bit, isLittleEndian);
                        stringTableSize = ReadAddress(raw + (is64Bit ? SHDR64_SIZE_OFFSET : SHDR32_SIZE_OFFSET), is64Bit, isLittleEndian);
                        hasStringTable = true;
                    }
                }
            }
            for (size_t index = 0; index < toProcess; ++index) {
                uint64_t entryOffset = 0;
                if (!ComputeOffset(sectionOffset, static_cast<uint64_t>(index), static_cast<uint64_t>(sectionEntryBytes), entryOffset)) {
                    info.isIncomplete = true;
                    break;
                }
                unsigned char raw[SECTION_HEADER_BYTES_64];
                if (!ReadAt(source, entryOffset, raw, minimumSectionEntry)) {
                    info.isIncomplete = true;
                    break;
                }
                const uint32_t type = Read32(raw + SHDR_TYPE_OFFSET, isLittleEndian);
                if (type == SHT_SYMTAB) {
                    info.hasSymbols = true;
                }
                if (!hasStringTable) {
                    continue;
                }
                const uint64_t nameOffset = static_cast<uint64_t>(Read32(raw + SHDR_NAME_OFFSET, isLittleEndian));
                // 节名读不到时不影响结果，也不算截断
                if (SectionNameEquals(source, stringTableOffset, stringTableSize, nameOffset, DEBUG_INFO_SECTION)
                    || SectionNameEquals(source, stringTableOffset, stringTableSize, nameOffset, COMPRESSED_DEBUG_INFO_SECTION)) {
                    info.hasDebugInfo = true;
                }
            }
        }
    }

    return Base::Status::Ok();
}

}
