#!/usr/bin/env bash
# 在 openwrt-mcp-build 容器里运行：对每个架构用 QEMU 运行单元测试程序和 version 子命令。
# SPDX-License-Identifier: GPL-3.0-only
# 用法：bash Scripts/RunQemu.sh --input BuildSdk 的输出目录 [--arch 架构]...

set -euo pipefail

scriptDir="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
archFile="${scriptDir}/Architectures.txt"
packageMakefile="${scriptDir}/../Package/OpenWrtMcp/Makefile"

inputDirectory=""
requestedArchs=()
timeoutSeconds="600"
jobsCount="4"

# 打印用法
PrintUsage() {
    cat >&2 <<'EOF'
用法：bash Scripts/RunQemu.sh --input BuildSdk 的输出目录 [--arch 架构]... [--jobs 数量]
  --input 目录  BuildSdk.sh 的输出目录
  --arch 架构   只运行指定架构，可重复；默认运行 Architectures.txt 的全部架构
  --jobs 数量   并行运行的架构数，1 到 8，默认 4
EOF
}

# 解析参数
while [ $# -gt 0 ]; do
    case "$1" in
        --input)
            if [ $# -lt 2 ]; then
                PrintUsage
                exit 64
            fi
            inputDirectory="$2"
            shift 2
            ;;
        --arch)
            if [ $# -lt 2 ]; then
                PrintUsage
                exit 64
            fi
            requestedArchs+=("$2")
            shift 2
            ;;
        --jobs)
            if [ $# -lt 2 ]; then
                PrintUsage
                exit 64
            fi
            jobsCount="$2"
            shift 2
            ;;
        *)
            PrintUsage
            exit 64
            ;;
    esac
done
if [ -z "${inputDirectory}" ]; then
    PrintUsage
    exit 64
fi
if ! [[ "${jobsCount}" =~ ^[0-9]+$ ]] || [ "${jobsCount}" -lt 1 ] || [ "${jobsCount}" -gt 8 ]; then
    PrintUsage
    exit 64
fi
if [ ! -d "${inputDirectory}" ]; then
    echo "输入目录不存在：${inputDirectory}" >&2
    exit 64
fi
inputDirectory="$(cd "${inputDirectory}" && pwd)"

# 读取架构列表：每行三列，架构名、QEMU 程序、QEMU CPU
allArchs=()
archQemu=()
archCpu=()
while read -r archName qemuProgram qemuCpu; do
    if [ -z "${archName:-}" ] || [[ "${archName}" == \#* ]]; then
        continue
    fi
    if [ -z "${qemuProgram:-}" ] || [ -z "${qemuCpu:-}" ]; then
        echo "架构列表格式错误：${archName}" >&2
        exit 64
    fi
    allArchs+=("${archName}")
    archQemu+=("${qemuProgram}")
    archCpu+=("${qemuCpu}")
done < "${archFile}"

# 把架构名转换到在列表中的下标
FindArchIndex() {
    local wantedArch="$1"
    local index
    for index in "${!allArchs[@]}"; do
        if [ "${allArchs[index]}" = "${wantedArch}" ]; then
            echo "${index}"
            return 0
        fi
    done
    return 1
}

# 从 Package/OpenWrtMcp/Makefile 读取 PKG_VERSION
programVersion="$(sed -nE 's/^[[:space:]]*PKG_VERSION:=(.*)$/\1/p' "${packageMakefile}" | head -n 1 | tr -d '[:space:]')"
if [ -z "${programVersion}" ]; then
    echo "无法从 ${packageMakefile} 读取 PKG_VERSION" >&2
    exit 1
fi

if [ "${#requestedArchs[@]}" -eq 0 ]; then
    buildArchs=("${allArchs[@]}")
else
    buildArchs=()
    for requestedArch in "${requestedArchs[@]}"; do
        if ! FindArchIndex "${requestedArch}" > /dev/null; then
            echo "未知架构：${requestedArch}" >&2
            exit 64
        fi
        alreadyAdded="0"
        for existingArch in "${buildArchs[@]}"; do
            if [ "${existingArch}" = "${requestedArch}" ]; then
                alreadyAdded="1"
            fi
        done
        if [ "${alreadyAdded}" = "0" ]; then
            buildArchs+=("${requestedArch}")
        fi
    done
fi

qemuDirectory="${inputDirectory}/Qemu"
mkdir -p "${qemuDirectory}"
summaryFile="${qemuDirectory}/Summary.txt"
: > "${summaryFile}"
# 开始运行前先删掉旧的结果文件，避免读到上一次的结果
for arch in "${buildArchs[@]}"; do
    rm -f "${qemuDirectory}/${arch}.result"
    rm -rf "${qemuDirectory:?}/${arch}.lib"
done

# QEMU 8.2 给大端 ARM 提供的 vDSO 会崩溃。复制一份库，改掉副本里 musl 查找的 vDSO 函数名，
# 让它改用普通系统调用。只用于 QEMU 测试，不改软件包和 BuildSdk.sh 的输出。
PrepareArmebLibraries() {
    local sourceLibraries="$1"
    local targetLibraries="$2"
    mkdir -p "${targetLibraries}"
    cp "${sourceLibraries}"/* "${targetLibraries}/"
    sed -i 's/__vdso_clock_gettime/__xdso_clock_gettime/g' "${targetLibraries}"/ld-musl-*.so.1
}

# 按架构执行一次程序：第一个参数是架构，第二个参数是输出文件路径，其余是程序与参数
RunProgramInArch() {
    local arch="$1"
    local logFile="$2"
    shift 2
    local resultDirectory="${inputDirectory}/${arch}-apk"
    local libraryDirectory="${resultDirectory}/lib"
    local archPosition
    archPosition="$(FindArchIndex "${arch}")"
    local qemuProgram="${archQemu[archPosition]}"
    local qemuCpu="${archCpu[archPosition]}"
    local loaderProgram=""

    if [ ! -d "${libraryDirectory}" ]; then
        echo "缺少库目录：${libraryDirectory}" >> "${logFile}"
        return 1
    fi
    # armeb 使用处理过的库副本，见 PrepareArmebLibraries
    if [ "${qemuProgram}" = "qemu-armeb-static" ]; then
        libraryDirectory="${qemuDirectory}/${arch}.lib"
        if [ ! -d "${libraryDirectory}" ]; then
            PrepareArmebLibraries "${resultDirectory}/lib" "${libraryDirectory}"
            echo "[${arch}] 说明：QEMU 的 vDSO 在大端 ARM 上会崩溃，测试使用不走 vDSO 的 musl 副本"
        fi
    fi
    for candidateLoader in "${libraryDirectory}"/ld-musl-*.so.1; do
        if [ -f "${candidateLoader}" ]; then
            loaderProgram="${candidateLoader}"
            break
        fi
    done
    if [ -z "${loaderProgram}" ]; then
        echo "缺少加载器：${libraryDirectory}/ld-musl-*.so.1" >> "${logFile}"
        return 1
    fi

    if [ "${qemuProgram}" = "native" ]; then
        timeout "${timeoutSeconds}" \
            env OPENWRT_MCP_TEST_LOADER=1 "${loaderProgram}" --library-path "${libraryDirectory}" "$@" >> "${logFile}" 2>&1
    else
        if ! command -v "${qemuProgram}" > /dev/null 2>&1; then
            echo "缺少 QEMU 程序：${qemuProgram}" >> "${logFile}"
            return 1
        fi
        # 32 位架构要指定客户机地址的起点，否则 QEMU 8.2 在有些内核上找不到可用的地址
        local qemuArguments=()
        case "${qemuProgram}" in
            qemu-arm-static|qemu-armeb-static|qemu-i386-static|qemu-mips-static|qemu-mipsel-static|qemu-ppc-static)
                qemuArguments+=(-B 0x100000000)
                ;;
        esac
        if [ "${qemuCpu}" != "-" ]; then
            qemuArguments+=(-cpu "${qemuCpu}")
        fi
        timeout "${timeoutSeconds}" \
            env OPENWRT_MCP_TEST_LOADER=1 OPENWRT_MCP_TEST_EMULATED=1 "${qemuProgram}" "${qemuArguments[@]}" "${loaderProgram}" --library-path "${libraryDirectory}" "$@" >> "${logFile}" 2>&1
    fi
}

# 运行一个架构的单元测试与 version 子命令
RunArch() {
    local arch="$1"
    local logFile="${qemuDirectory}/${arch}.log"
    local resultFile="${qemuDirectory}/${arch}.result"
    local resultDirectory="${inputDirectory}/${arch}-apk"
    local testsProgram="${resultDirectory}/OpenWrtMcpTests"
    local programFile="${resultDirectory}/openwrt-mcp"
    local passCount="0"
    local failCount="0"
    local skipCount="0"
    local archPassed="1"
    local testsExit="0"
    local versionPassed="0"

    : > "${logFile}"
    echo "==== 架构 ${arch} ====" >> "${logFile}"

    if [ ! -f "${testsProgram}" ]; then
        echo "缺少测试程序：${testsProgram}" >> "${logFile}"
        archPassed="0"
    else
        RunProgramInArch "${arch}" "${logFile}" "${testsProgram}" || testsExit="$?"
        if [ "${testsExit}" -ne 0 ]; then
            echo "测试程序返回失败" >> "${logFile}"
            archPassed="0"
        fi
        # 测试数量取自测试程序输出的最后一行汇总
        local countLine=""
        countLine="$(grep -E '^共运行 [0-9]+ 个测试，失败 [0-9]+ 个' "${logFile}" | tail -n 1 || true)"
        local totalTests="0"
        local failedTests="0"
        if [[ "${countLine}" =~ ^共运行\ ([0-9]+)\ 个测试，失败\ ([0-9]+)\ 个 ]]; then
            totalTests="${BASH_REMATCH[1]}"
            failedTests="${BASH_REMATCH[2]}"
            skipCount="$(grep -c '未测：' "${logFile}" || true)"
            passCount=$((totalTests - failedTests - skipCount))
            failCount="${failedTests}"
            if [ "${totalTests}" -le 0 ] || [ "${failedTests}" -ne 0 ]; then
                archPassed="0"
            fi
        else
            echo "没有得到测试汇总" >> "${logFile}"
            passCount="0"
            failCount="0"
            archPassed="0"
        fi
    fi

    local versionLogFile="${qemuDirectory}/${arch}.version.log"
    if [ ! -f "${programFile}" ]; then
        echo "缺少程序：${programFile}" >> "${logFile}"
    else
        : > "${versionLogFile}"
        if RunProgramInArch "${arch}" "${versionLogFile}" "${programFile}" version; then
            local actualVersion
            actualVersion="$(tr -d ' \t\r' < "${versionLogFile}" | head -n 1)"
            if [ "${actualVersion}" = "${programVersion}" ]; then
                versionPassed="1"
            else
                echo "version 输出不是 ${programVersion}：${actualVersion}" >> "${logFile}"
            fi
        else
            echo "version 子命令返回失败" >> "${logFile}"
            cat "${versionLogFile}" >> "${logFile}"
        fi
        rm -f "${versionLogFile}"
    fi
    if [ "${versionPassed}" != "1" ]; then
        archPassed="0"
    fi

    if [ "${archPassed}" = "1" ]; then
        printf '%s 通过 %s %s %s\n' "${arch}" "${passCount}" "${failCount}" "${skipCount}" > "${resultFile}"
        echo "$(date -u +%T) [${arch}] 通过，通过 ${passCount}，失败 ${failCount}，未测 ${skipCount}"
    else
        printf '%s 失败 %s %s %s\n' "${arch}" "${passCount}" "${failCount}" "${skipCount}" > "${resultFile}"
        echo "$(date -u +%T) [${arch}] 失败，通过 ${passCount}，失败 ${failCount}，未测 ${skipCount}"
    fi
}

# 运行一个架构并忽略它的返回码，后台任务失败不影响等待与汇总
RunArchIgnoringFailure() {
    RunArch "$1" || true
}

# 按并行数运行全部架构，每个架构把结果写到自己的 .result 文件
nextIndex=0
activeCount=0
while [ "${nextIndex}" -lt "${#buildArchs[@]}" ] || [ "${activeCount}" -gt 0 ]; do
    while [ "${nextIndex}" -lt "${#buildArchs[@]}" ] && [ "${activeCount}" -lt "${jobsCount}" ]; do
        RunArchIgnoringFailure "${buildArchs[nextIndex]}" &
        activeCount=$((activeCount + 1))
        nextIndex=$((nextIndex + 1))
    done
    if [ "${activeCount}" -gt 0 ]; then
        wait -n || true
        activeCount=$((activeCount - 1))
    fi
done
wait || true

# 按 buildArchs 的顺序读出结果写入 Summary.txt，读完删掉 .result 文件
summaryFailed="0"
for arch in "${buildArchs[@]}"; do
    resultFile="${qemuDirectory}/${arch}.result"
    resultLine=""
    if [ -f "${resultFile}" ]; then
        resultLine="$(cat "${resultFile}")"
    else
        resultLine="${arch} 失败 0 0 0"
    fi
    printf '%s\n' "${resultLine}" >> "${summaryFile}"
    rm -f "${resultFile}"
    rm -rf "${qemuDirectory:?}/${arch}.lib"
    if [ "$(printf '%s\n' "${resultLine}" | awk '{print $2}')" != "通过" ]; then
        summaryFailed="1"
    fi
done

# 有任何架构失败就返回 1
if [ "${summaryFailed}" = "1" ]; then
    exit 1
fi
exit 0
