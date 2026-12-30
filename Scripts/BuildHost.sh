#!/usr/bin/env bash
# 开发机构建脚本：拉取依赖、配置、构建并运行测试与规则检查。
# SPDX-License-Identifier: GPL-3.0-only
# 用法：bash Scripts/BuildHost.sh Debug|Release [--fuzz | --build-only]

set -euo pipefail

scriptDir="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
repoRoot="$(cd "${scriptDir}/.." && pwd)"

buildType=""
enableFuzz="OFF"
buildOnly="OFF"

PrintUsage() {
    cat >&2 <<'EOF'
用法：bash Scripts/BuildHost.sh Debug|Release [--fuzz | --build-only]
  Debug|Release  构建类型，--fuzz 只能与 Debug 一起使用
  --fuzz         构建 libFuzzer 目标，需要 clang 编译器
  --build-only  只编译，不运行测试和规则检查
EOF
}

# 解析参数
if [ $# -lt 1 ]; then
    PrintUsage
    exit 64
fi
case "$1" in
    Debug|Release)
        buildType="$1"
        shift
        ;;
    *)
        PrintUsage
        exit 64
        ;;
esac
while [ $# -gt 0 ]; do
    case "$1" in
        --fuzz)
            enableFuzz="ON"
            shift
            ;;
        --build-only)
            buildOnly="ON"
            shift
            ;;
        *)
            PrintUsage
            exit 64
            ;;
    esac
done
if [ "${enableFuzz}" = "ON" ] && [ "${buildType}" != "Debug" ]; then
    PrintUsage
    exit 64
fi
if [ "${enableFuzz}" = "ON" ] && [ "${buildOnly}" = "ON" ]; then
    PrintUsage
    exit 64
fi

# 1) 检查依赖命令与 json-c
missingItems=()
for requiredCommand in cmake ninja gcc g++ git pkg-config readelf; do
    if ! command -v "${requiredCommand}" > /dev/null 2>&1; then
        missingItems+=("${requiredCommand}")
    fi
done
if command -v pkg-config > /dev/null 2>&1; then
    if ! pkg-config --exists json-c; then
        missingItems+=("json-c (pkg-config --exists json-c 失败)")
    fi
fi
if [ "${enableFuzz}" = "ON" ]; then
    for fuzzCommand in clang clang++; do
        if ! command -v "${fuzzCommand}" > /dev/null 2>&1; then
            missingItems+=("${fuzzCommand}")
        fi
    done
fi
if [ "${#missingItems[@]}" -gt 0 ]; then
    echo "缺少依赖：" >&2
    for missingItem in "${missingItems[@]}"; do
        echo "  - ${missingItem}" >&2
    done
    exit 69
fi

# 2) 构建根目录
buildRoot="${OPENWRT_MCP_BUILD_ROOT:-$HOME/.cache/openwrt-mcp}"
dependencyRoot="${buildRoot}/Dependencies"
mkdir -p "${dependencyRoot}"

# 拉取第三方源码，只把最终路径打印到 stdout
FetchSource() {
    local sourceName="$1"
    local commitId="$2"
    local shortCommit="${commitId:0:12}"
    local targetDir="${dependencyRoot}/${sourceName}-${shortCommit}"

    if [ -d "${targetDir}" ] && [ "$(git -C "${targetDir}" rev-parse HEAD 2> /dev/null || true)" = "${commitId}" ]; then
        echo "${targetDir}"
        return 0
    fi

    local tempDir
    tempDir="$(mktemp -d "${dependencyRoot}/.fetch-${sourceName}-XXXXXX")" || return 1
    if [ -z "${tempDir}" ]; then
        echo "无法建立临时目录：${dependencyRoot}" >&2
        return 1
    fi
    echo "获取 ${sourceName} ${shortCommit}" >&2
    if ! git -C "${tempDir}" init >&2 \
        || ! git -C "${tempDir}" fetch --depth 1 "https://github.com/openwrt/${sourceName}" "${commitId}" >&2 \
        || ! git -C "${tempDir}" checkout FETCH_HEAD >&2; then
        echo "获取失败：${sourceName} ${commitId}" >&2
        rm -rf "${tempDir}"
        return 1
    fi

    local actualCommit
    actualCommit="$(git -C "${tempDir}" rev-parse HEAD)" || actualCommit=""
    if [ "${actualCommit}" != "${commitId}" ]; then
        echo "提交号不一致：${sourceName} 期望 ${commitId}，实际 ${actualCommit}" >&2
        rm -rf "${tempDir}"
        return 1
    fi

    rm -rf "${targetDir}" || return 1
    mv "${tempDir}" "${targetDir}" >&2 || return 1
    echo "${targetDir}"
}

# 从 Cmake/ThirdPartyVersions.cmake 读取提交号，格式必须是 40 位十六进制
ReadCommitVersion() {
    local variableName="$1"
    local versionFile="${repoRoot}/Cmake/ThirdPartyVersions.cmake"
    local commitValue=""
    if [ -f "${versionFile}" ]; then
        commitValue="$(sed -nE "s/^[[:space:]]*set\\(${variableName}[[:space:]]+([0-9a-fA-F]+)[[:space:]]*\\)[[:space:]]*$/\1/p" "${versionFile}" | head -n 1)"
    fi
    if ! [[ "${commitValue}" =~ ^[0-9a-fA-F]{40}$ ]]; then
        echo "读取提交号失败：${versionFile} 中的 ${variableName}" >&2
        return 1
    fi
    echo "${commitValue}"
}

libuboxCommit="$(ReadCommitVersion LIBUBOX_COMMIT)" || exit 1
ubusCommit="$(ReadCommitVersion UBUS_COMMIT)" || exit 1
uciCommit="$(ReadCommitVersion UCI_COMMIT)" || exit 1

if [ -n "${LIBUBOX_SOURCE_DIR:-}" ]; then
    resolvedLibuboxDir="${LIBUBOX_SOURCE_DIR}"
else
    resolvedLibuboxDir="$(FetchSource libubox "${libuboxCommit}")"
fi
if [ -n "${UBUS_SOURCE_DIR:-}" ]; then
    resolvedUbusDir="${UBUS_SOURCE_DIR}"
else
    resolvedUbusDir="$(FetchSource ubus "${ubusCommit}")"
fi
if [ -n "${UCI_SOURCE_DIR:-}" ]; then
    resolvedUciDir="${UCI_SOURCE_DIR}"
else
    resolvedUciDir="$(FetchSource uci "${uciCommit}")"
fi

# 3) 配置构建
if [ "${enableFuzz}" = "ON" ]; then
    buildDir="${buildRoot}/Fuzz"
else
    buildDir="${buildRoot}/${buildType}"
fi
cmakeArguments=(
    -G Ninja
    -S "${repoRoot}"
    -B "${buildDir}"
    "-DLIBUBOX_SOURCE_DIR=${resolvedLibuboxDir}"
    "-DUBUS_SOURCE_DIR=${resolvedUbusDir}"
    "-DUCI_SOURCE_DIR=${resolvedUciDir}"
)

if [ "${enableFuzz}" = "ON" ]; then
    cmakeArguments+=(
        -DCMAKE_C_COMPILER=clang
        -DCMAKE_CXX_COMPILER=clang++
        -DCMAKE_BUILD_TYPE=Debug
        -DENABLE_FUZZ=ON
        -DENABLE_SANITIZERS=OFF
        "-DCMAKE_C_FLAGS_DEBUG=-O1 -g3"
        "-DCMAKE_CXX_FLAGS_DEBUG=-O1 -g3"
    )
elif [ "${buildType}" = "Debug" ]; then
    cmakeArguments+=(
        -DCMAKE_BUILD_TYPE=Debug
        -DENABLE_SANITIZERS=ON
        "-DCMAKE_C_FLAGS_DEBUG=-O1 -g3"
        "-DCMAKE_CXX_FLAGS_DEBUG=-O1 -g3"
    )
else
    cmakeArguments+=(
        -DCMAKE_BUILD_TYPE=Release
        -DCMAKE_INTERPROCEDURAL_OPTIMIZATION=ON
        "-DCMAKE_C_FLAGS_RELEASE=-Os -DNDEBUG -ffunction-sections -fdata-sections"
        "-DCMAKE_CXX_FLAGS_RELEASE=-Os -DNDEBUG -ffunction-sections -fdata-sections"
        "-DCMAKE_EXE_LINKER_FLAGS=-Wl,--gc-sections"
    )
fi

cmake "${cmakeArguments[@]}"

# 4) 构建并运行测试
cmake --build "${buildDir}"
if [ "${buildOnly}" = "ON" ]; then
    exit 0
fi
ctest --test-dir "${buildDir}" --output-on-failure

# 5) 可执行文件大小与依赖检查
programPath="${buildDir}/openwrt-mcp"
if [ -f "${programPath}" ]; then
    stat -c '%s' "${programPath}"
    bash "${repoRoot}/Scripts/CheckRules.sh" --root "${repoRoot}" --binary "${programPath}"
fi

# 6) 规则检查；Debug（含 --fuzz）附带命名检查
if [ "${buildType}" = "Debug" ]; then
    if command -v clang-tidy > /dev/null 2>&1; then
        bash "${repoRoot}/Scripts/CheckRules.sh" --root "${repoRoot}" --build-dir "${buildDir}"
    else
        echo "跳过命名检查：没有 clang-tidy"
    fi
else
    bash "${repoRoot}/Scripts/CheckRules.sh" --root "${repoRoot}"
fi
