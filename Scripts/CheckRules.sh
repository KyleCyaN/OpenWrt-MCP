#!/usr/bin/env bash
# 规则检查脚本：收集全部违规后统一返回。
# SPDX-License-Identifier: GPL-3.0-only
# 用法：bash Scripts/CheckRules.sh [--root 目录] [--build-dir 目录] [--binary 文件]

set -euo pipefail

scriptDir="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
rootDir="$(cd "${scriptDir}/.." && pwd)"
buildDir=""
binaryFile=""
violationCount=0

PrintUsage() {
    cat >&2 <<'EOF'
用法：bash Scripts/CheckRules.sh [--root 目录] [--build-dir 目录] [--binary 文件]
  --root 目录       仓库根目录，默认为脚本所在目录的上一级
  --build-dir 目录  编译数据库所在目录，用于 clang-tidy 命名检查
  --binary 文件     检查该可执行文件是否依赖 libstdc++
EOF
}

# 输出一条违规并累加计数
RecordViolation() {
    local ruleName="$1"
    local detail="$2"
    echo "违规: ${ruleName}: ${detail}"
    violationCount=$((violationCount + 1))
}

# 判断路径是否属于命名检查的例外
IsNameException() {
    local relativePath="$1"
    case "${relativePath}" in
        Tests/Fixtures/*) return 0 ;;
        Package/files|Package/files/*|Package/*/files|Package/*/files/*) return 0 ;;
    esac
    return 1
}

# 解析参数
while [ $# -gt 0 ]; do
    case "$1" in
        --root)
            if [ $# -lt 2 ]; then
                PrintUsage
                exit 64
            fi
            rootDir="$2"
            shift 2
            ;;
        --build-dir)
            if [ $# -lt 2 ]; then
                PrintUsage
                exit 64
            fi
            buildDir="$2"
            shift 2
            ;;
        --binary)
            if [ $# -lt 2 ]; then
                PrintUsage
                exit 64
            fi
            binaryFile="$2"
            shift 2
            ;;
        *)
            PrintUsage
            exit 64
            ;;
    esac
done

# 规则 1：文件夹名
CheckDirectoryNames() {
    local topDir
    for topDir in Source Tests Cmake Scripts Package Plugins; do
        local topPath="${rootDir}/${topDir}"
        if [ ! -d "${topPath}" ]; then
            continue
        fi
        local dirListFile
        dirListFile="$(mktemp)"
        find "${topPath}" -type d -print > "${dirListFile}"
        while IFS= read -r dirPath; do
            local relativePath="${dirPath#"${rootDir}"/}"
            if IsNameException "${relativePath}"; then
                continue
            fi
            if ! [[ "$(basename "${dirPath}")" =~ ^[A-Z][A-Za-z0-9]*$ ]]; then
                RecordViolation "文件夹名" "${dirPath}"
            fi
        done < "${dirListFile}"
        rm -f "${dirListFile}"
    done
}

# 规则 2：文件名
CheckFileNames() {
    local topDir
    for topDir in Source Tests; do
        local topPath="${rootDir}/${topDir}"
        if [ ! -d "${topPath}" ]; then
            continue
        fi
        local fileListFile
        fileListFile="$(mktemp)"
        find "${topPath}" -type f \( -name '*.h' -o -name '*.cpp' -o -name '*.cmake' -o -name '*.sh' \) -print > "${fileListFile}"
        while IFS= read -r filePath; do
            local relativePath="${filePath#"${rootDir}"/}"
            if [[ "${relativePath}" == Tests/Fixtures/* ]]; then
                continue
            fi
            local fileName
            fileName="$(basename "${filePath}")"
            if [ "${fileName}" = "CMakeLists.txt" ]; then
                continue
            fi
            if ! [[ "${fileName}" =~ ^[A-Z][A-Za-z0-9]*\.(h|cpp|cmake|sh)$ ]]; then
                RecordViolation "文件名" "${filePath}"
            fi
        done < "${fileListFile}"
        rm -f "${fileListFile}"
    done

    local scriptDir
    for scriptDir in Cmake Scripts; do
        local scriptPath="${rootDir}/${scriptDir}"
        if [ ! -d "${scriptPath}" ]; then
            continue
        fi
        local fileListFile
        fileListFile="$(mktemp)"
        find "${scriptPath}" -type f -print > "${fileListFile}"
        while IFS= read -r filePath; do
            local fileName
            fileName="$(basename "${filePath}")"
            if [ "${fileName}" = "CMakeLists.txt" ]; then
                continue
            fi
            if [ "${scriptDir}" = "Scripts" ] && [[ "${fileName}" =~ ^[A-Z][A-Za-z0-9]*\.txt$ ]]; then
                continue
            fi
            if ! [[ "${fileName}" =~ ^[A-Z][A-Za-z0-9]*\.(h|cpp|cmake|sh)$ ]]; then
                RecordViolation "文件名" "${filePath}"
            fi
        done < "${fileListFile}"
        rm -f "${fileListFile}"
    done
}

# 规则 3：Source 和 Tests 下的 .h/.cpp 不得出现 std::
CheckStdPrefix() {
    local topDir
    for topDir in Source Tests; do
        local topPath="${rootDir}/${topDir}"
        if [ ! -d "${topPath}" ]; then
            continue
        fi
        local fileListFile
        fileListFile="$(mktemp)"
        find "${topPath}" -type f \( -name '*.h' -o -name '*.cpp' \) -print > "${fileListFile}"
        while IFS= read -r filePath; do
            if grep -qF 'std::' "${filePath}"; then
                RecordViolation "禁止 std::" "${filePath}"
            fi
        done < "${fileListFile}"
        rm -f "${fileListFile}"
    done
}

# 规则 4：Source 和 Tests 下的 .h/.cpp 中，尖括号包含的头文件必须以 .h 结尾
CheckAngleIncludes() {
    local topDir
    for topDir in Source Tests; do
        local topPath="${rootDir}/${topDir}"
        if [ ! -d "${topPath}" ]; then
            continue
        fi
        local fileListFile
        fileListFile="$(mktemp)"
        find "${topPath}" -type f \( -name '*.h' -o -name '*.cpp' \) -print > "${fileListFile}"
        while IFS= read -r filePath; do
            local headerName
            while IFS= read -r headerName; do
                if [[ "${headerName}" != *.h ]]; then
                    RecordViolation "头文件后缀" "${filePath}: <${headerName}>"
                fi
            done < <(sed -nE 's/^[[:space:]]*#[[:space:]]*include[[:space:]]*<([^>]*)>.*$/\1/p' "${filePath}")
        done < "${fileListFile}"
        rm -f "${fileListFile}"
    done
}

# 规则 5：可执行文件不得依赖 libstdc++
CheckBinaryNeeded() {
    if [ ! -f "${binaryFile}" ]; then
        RecordViolation "二进制依赖" "文件不存在：${binaryFile}"
        return
    fi
    local dynamicText
    if ! dynamicText="$(readelf -d "${binaryFile}" 2>&1)"; then
        RecordViolation "二进制依赖" "readelf 无法读取：${binaryFile}"
        return
    fi
    if [[ "${dynamicText}" == *NEEDED*libstdc++* ]]; then
        RecordViolation "二进制依赖" "${binaryFile} 依赖 libstdc++"
    fi
}

# 规则 6：clang-tidy 命名检查
CheckNamingWithClangTidy() {
    local compileDb="${buildDir}/compile_commands.json"
    if [ ! -f "${compileDb}" ]; then
        RecordViolation "编译数据库" "缺少 ${compileDb}"
        return
    fi

    local cppListFile
    cppListFile="$(mktemp)"
    local topDir
    for topDir in Source Tests; do
        local topPath="${rootDir}/${topDir}"
        if [ ! -d "${topPath}" ]; then
            continue
        fi
        find "${topPath}" -type f -name '*.cpp' -print >> "${cppListFile}"
    done

    if [ ! -s "${cppListFile}" ]; then
        rm -f "${cppListFile}"
        return
    fi

    while IFS= read -r cppPath; do
        local relativePath="${cppPath#"${rootDir}"/}"
        if [[ "${relativePath}" == Tests/Fuzz/* ]]; then
            continue
        fi
        local tidyOutput
        if ! tidyOutput="$(clang-tidy --quiet -p "${buildDir}" --extra-arg=-Wno-unknown-warning-option "${cppPath}" 2>&1)"; then
            RecordViolation "命名检查" "${cppPath}"
            printf '%s\n' "${tidyOutput}"
        fi
    done < "${cppListFile}"
    rm -f "${cppListFile}"
}

CheckDirectoryNames
CheckFileNames
CheckStdPrefix
CheckAngleIncludes
if [ -n "${binaryFile}" ]; then
    CheckBinaryNeeded
fi
if [ -n "${buildDir}" ]; then
    CheckNamingWithClangTidy
fi

if [ "${violationCount}" -gt 0 ]; then
    exit 1
fi
echo "规则检查通过"
exit 0
