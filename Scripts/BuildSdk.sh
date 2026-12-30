#!/usr/bin/env bash
# 在虚拟机本机运行：按架构编译官方 OpenWrt SDK 容器，产出软件包并写汇总。
# SPDX-License-Identifier: GPL-3.0-only
# 用法：bash Scripts/BuildSdk.sh [--arch 架构]... [--format apk|ipk] [--jobs 数量] [--keep-images] [--tests] --output 目录

set -euo pipefail

scriptDir="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
archFile="${scriptDir}/Architectures.txt"

sdkVersion="25.12.7"
sdkRepository="openwrt/sdk"
jsonCCommit="9b2171e9c4934faed2e074f9075c26686b55b505"
jsonCUrl="https://github.com/openwrt/openwrt"
jsonCArchiveName="json-c-0.18-nodoc.tar.gz"
jsonCPackageDirectory="package/libs/libjson-c"

# 允许的 NEEDED 列表
allowedLibraries=("libjson-c.so.5" "libgcc_s.so.1" "libc.so")

requestedArchs=()
packageFormat="apk"
jobsCount="2"
keepImages="0"
buildTests="0"
outputDirectory=""

# 打印用法
PrintUsage() {
    cat >&2 <<'EOF'
用法：bash Scripts/BuildSdk.sh [--arch 架构]... [--format apk|ipk] [--jobs 数量] [--keep-images] [--tests] --output 目录
  --arch 架构     要编译的架构，可重复；默认编译 Architectures.txt 的全部架构
  --format 格式   软件包格式 apk 或 ipk，默认 apk；ipk 只能与 --arch x86_64 一起使用
  --jobs 数量     并行编译的架构数，1 到 4，默认 2
  --keep-images   编译后保留本次拉取的 SDK 镜像
  --tests         同时编译单元测试程序
  --output 目录   输出目录，必须是绝对路径，不能在仓库里
EOF
}

# 解析参数
while [ $# -gt 0 ]; do
    case "$1" in
        --arch)
            if [ $# -lt 2 ]; then
                PrintUsage
                exit 64
            fi
            requestedArchs+=("$2")
            shift 2
            ;;
        --format)
            if [ $# -lt 2 ]; then
                PrintUsage
                exit 64
            fi
            packageFormat="$2"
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
        --keep-images)
            keepImages="1"
            shift
            ;;
        --tests)
            buildTests="1"
            shift
            ;;
        --output)
            if [ $# -lt 2 ]; then
                PrintUsage
                exit 64
            fi
            outputDirectory="$2"
            shift 2
            ;;
        *)
            PrintUsage
            exit 64
            ;;
    esac
done

if [ "${packageFormat}" != "apk" ] && [ "${packageFormat}" != "ipk" ]; then
    PrintUsage
    exit 64
fi
if ! [[ "${jobsCount}" =~ ^[0-9]+$ ]] || [ "${jobsCount}" -lt 1 ] || [ "${jobsCount}" -gt 4 ]; then
    PrintUsage
    exit 64
fi
if [ -z "${outputDirectory}" ]; then
    PrintUsage
    exit 64
fi
if [[ "${outputDirectory}" != /* ]]; then
    echo "输出目录必须是绝对路径：${outputDirectory}" >&2
    exit 64
fi
if [ "${packageFormat}" = "ipk" ]; then
    if [ "${#requestedArchs[@]}" -ne 1 ] || [ "${requestedArchs[0]}" != "x86_64" ]; then
        echo "ipk 只能和 --arch x86_64 一起使用" >&2
        exit 64
    fi
fi

missingCommands=()
for requiredCommand in docker git; do
    if ! command -v "${requiredCommand}" > /dev/null 2>&1; then
        missingCommands+=("${requiredCommand}")
    fi
done
if [ "${#missingCommands[@]}" -gt 0 ]; then
    echo "缺少依赖命令：" >&2
    for missingCommand in "${missingCommands[@]}"; do
        echo "  - ${missingCommand}" >&2
    done
    exit 69
fi

# 读取架构列表：每行三列，架构名、QEMU 程序、QEMU CPU
allArchs=()
while read -r archName qemuProgram qemuCpu; do
    if [ -z "${archName:-}" ] || [[ "${archName}" == \#* ]]; then
        continue
    fi
    if [ -z "${qemuProgram:-}" ] || [ -z "${qemuCpu:-}" ]; then
        echo "架构列表格式错误：${archName}" >&2
        exit 64
    fi
    allArchs+=("${archName}")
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

# 1) 输出目录：不能落在仓库里；结果目录已存在时改名保留
repoRoot="$(cd "${scriptDir}/.." && pwd -P)"
mkdir -p "${outputDirectory}"
resolvedOutput="$(cd "${outputDirectory}" && pwd -P)"
if [ "${resolvedOutput}" = "${repoRoot}" ] || [[ "${resolvedOutput}" == "${repoRoot}/"* ]]; then
    echo "输出目录不能在仓库里：${resolvedOutput}" >&2
    exit 64
fi
outputDirectory="${resolvedOutput}"
downloadDirectory="${outputDirectory}/Downloads"
mkdir -p "${downloadDirectory}"
chmod 0777 "${downloadDirectory}"
jsonCDirectory="${outputDirectory}/JsonC"

# 2) 取得 libjson-c 软件包目录，存在且提交正确时直接使用
PrepareJsonC() {
    if [ -d "${jsonCDirectory}/${jsonCPackageDirectory}" ] \
        && [ "$(git -C "${jsonCDirectory}" rev-parse HEAD 2> /dev/null || true)" = "${jsonCCommit}" ]; then
        return 0
    fi
    if [ -e "${jsonCDirectory}" ]; then
        mv "${jsonCDirectory}" "${jsonCDirectory}.$(date +%Y%m%d%H%M%S)"
    fi
    mkdir -p "${jsonCDirectory}"
    git -C "${jsonCDirectory}" init -q
    git -C "${jsonCDirectory}" remote add origin "${jsonCUrl}"
    git -C "${jsonCDirectory}" config core.sparseCheckout true
    printf '%s/\n' "${jsonCPackageDirectory}" > "${jsonCDirectory}/.git/info/sparse-checkout"
    git -C "${jsonCDirectory}" fetch --depth 1 --filter=blob:none origin "${jsonCCommit}"
    git -C "${jsonCDirectory}" checkout -q FETCH_HEAD
    local actualCommit
    actualCommit="$(git -C "${jsonCDirectory}" rev-parse HEAD || true)"
    if [ "${actualCommit}" != "${jsonCCommit}" ]; then
        echo "libjson-c 提交号不一致：期望 ${jsonCCommit}，实际 ${actualCommit}" >&2
        exit 1
    fi
    if [ ! -d "${jsonCDirectory}/${jsonCPackageDirectory}" ]; then
        echo "libjson-c 软件包目录不存在：${jsonCPackageDirectory}" >&2
        exit 1
    fi
}

PrepareJsonC

# 仓库路径只读挂载到容器的 /source
sourceDirectory="$(cd "${scriptDir}/.." && pwd)"

# 4) 下载缓存里缺少依赖时，先单独编译第一个架构，避免并行下载同一个文件
downloadsReady="1"
if [ ! -f "${downloadDirectory}/${jsonCArchiveName}" ]; then
    downloadsReady="0"
fi
for thirdPartyName in libubox ubus uci; do
    if ! compgen -G "${downloadDirectory}/${thirdPartyName}-*.tar.zst" > /dev/null; then
        downloadsReady="0"
    fi
done

# 把架构的编译结果写到它的结果目录，供汇总读取
WriteResult() {
    printf '%s %s %s\n' "$2" "$3" "$4" > "$1/Result.txt"
}

# 检查 NEEDED 是否只包含允许的库
NeededIsAllowed() {
    local libraryName="$1"
    local allowedLibrary
    for allowedLibrary in "${allowedLibraries[@]}"; do
        if [ "${libraryName}" = "${allowedLibrary}" ]; then
            return 0
        fi
    done
    return 1
}

# 3) 编译一个架构
CompileArch() {
    local arch="$1"
    local resultDirectory="${outputDirectory}/${arch}-${packageFormat}"
    local imageName="${sdkRepository}:${arch}-v${sdkVersion}"
    local imageExisted="0"
    local imagePulled="0"
    local compileExit="0"

    if [ -d "${resultDirectory}" ]; then
        mv "${resultDirectory}" "${resultDirectory}.$(date +%Y%m%d%H%M%S)"
    fi
    mkdir -p "${resultDirectory}"
    chmod 0777 "${resultDirectory}"
    WriteResult "${resultDirectory}" "失败" 0 ""

    if docker image inspect "${imageName}" > /dev/null 2>&1; then
        imageExisted="1"
        echo "[${arch}] 使用已有镜像 ${imageName}"
    fi
    if [ "${imageExisted}" = "0" ]; then
        echo "[${arch}] 拉取镜像 ${imageName}"
        if ! docker pull "${imageName}"; then
            echo "[${arch}] 拉取镜像失败：${imageName}" >&2
            return 0
        fi
        imagePulled="1"
    fi

    docker run --rm \
        -e "packageFormat=${packageFormat}" \
        -e "buildTests=${buildTests}" \
        -v "${sourceDirectory}:/source:ro" \
        -v "${jsonCDirectory}/${jsonCPackageDirectory}:/jsonc:ro" \
        -v "${downloadDirectory}:/builder/dl" \
        -v "${resultDirectory}:/output" \
        "${imageName}" \
        bash /source/Scripts/SdkCompile.sh || compileExit="$?"

    if [ "${imagePulled}" = "1" ] && [ "${keepImages}" = "0" ]; then
        if [[ "${imageName}" == openwrt/sdk:* ]]; then
            docker image rm "${imageName}" > /dev/null 2>&1 || true
        fi
    fi
    if [ "${imagePulled}" = "1" ] && [ "${keepImages}" = "1" ]; then
        echo "[${arch}] 按 --keep-images 保留镜像 ${imageName}"
    fi

    if [ "${compileExit}" -ne 0 ]; then
        echo "[${arch}] 编译失败，返回码 ${compileExit}"
        return 0
    fi

    local programPath="${resultDirectory}/openwrt-mcp"
    if [ ! -f "${programPath}" ]; then
        echo "[${arch}] 缺少程序文件：${programPath}"
        return 0
    fi
    local programBytes
    programBytes="$(stat -c '%s' "${programPath}")"

    local neededPath="${resultDirectory}/needed.txt"
    if [ ! -f "${neededPath}" ]; then
        echo "[${arch}] 缺少 NEEDED 文件：${neededPath}"
        return 0
    fi
    local neededList=""
    local neededOk="1"
    local libraryLine
    local libraryText
    while IFS= read -r libraryLine; do
        if [ -z "${libraryLine}" ]; then
            continue
        fi
        libraryText="${libraryLine##*/}"
        if [ -n "${neededList}" ]; then
            neededList="${neededList} ${libraryText}"
        else
            neededList="${libraryText}"
        fi
        if ! NeededIsAllowed "${libraryText}"; then
            echo "[${arch}] 不允许的依赖库：${libraryText}"
            neededOk="0"
        fi
    done < "${neededPath}"

    local finalStatus="失败"
    if [ "${neededOk}" = "1" ] && [ -n "${neededList}" ]; then
        finalStatus="成功"
    fi
    WriteResult "${resultDirectory}" "${finalStatus}" "${programBytes}" "${neededList}"
    echo "[${arch}] ${finalStatus}，程序 ${programBytes} 字节"
}

# 编译一个架构并忽略它的返回码，后台任务失败不影响等待与汇总
CompileArchIgnoringFailure() {
    CompileArch "$1" || true
}

# 4) 先单独编译第一个架构，再按并行数编译其余架构
nextIndex=0
if [ "${downloadsReady}" = "0" ] && [ "${#buildArchs[@]}" -gt 0 ]; then
    CompileArchIgnoringFailure "${buildArchs[0]}"
    nextIndex=1
fi

activeCount=0
while [ "${nextIndex}" -lt "${#buildArchs[@]}" ] || [ "${activeCount}" -gt 0 ]; do
    while [ "${nextIndex}" -lt "${#buildArchs[@]}" ] && [ "${activeCount}" -lt "${jobsCount}" ]; do
        CompileArchIgnoringFailure "${buildArchs[nextIndex]}" &
        activeCount=$((activeCount + 1))
        nextIndex=$((nextIndex + 1))
    done
    if [ "${activeCount}" -gt 0 ]; then
        wait -n || true
        activeCount=$((activeCount - 1))
    fi
done
wait || true

# 6) 写汇总：每个架构的结果从它的 Result.txt 读取
summaryFile="${outputDirectory}/Summary-${packageFormat}.txt"
summaryFailed="0"
: > "${summaryFile}"
for arch in "${buildArchs[@]}"; do
    resultLine="$(cat "${outputDirectory}/${arch}-${packageFormat}/Result.txt" 2> /dev/null || echo "失败 0")"
    printf '%s %s\n' "${arch}" "${resultLine}" >> "${summaryFile}"
    if [[ "${resultLine}" != "成功 "* ]]; then
        summaryFailed="1"
    fi
done
echo "汇总写入 ${summaryFile}"
if [ "${summaryFailed}" = "1" ]; then
    exit 1
fi
exit 0
