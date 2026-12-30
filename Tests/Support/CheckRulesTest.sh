#!/usr/bin/env bash
# 规则检查脚本自测：逐项构造最小样例并核对返回值。
# SPDX-License-Identifier: GPL-3.0-only
# 用法：bash Tests/Support/CheckRulesTest.sh <仓库根目录>

set -euo pipefail

repoRoot="$1"
checkRulesScript="${repoRoot}/Scripts/CheckRules.sh"
workDir="$(mktemp -d)"
trap 'rm -rf "${workDir}"' EXIT

failedCount=0

# 运行一次规则检查并核对返回值
ExpectExitCode() {
    local caseName="$1"
    local expectedCode="$2"
    shift 2
    local actualCode=0
    bash "${checkRulesScript}" "$@" || actualCode=$?
    if [ "${actualCode}" -ne "${expectedCode}" ]; then
        echo "用例失败: ${caseName}，期望返回 ${expectedCode}，实际返回 ${actualCode}"
        failedCount=$((failedCount + 1))
    else
        echo "用例通过: ${caseName}"
    fi
}

# 建立一个新的样例仓库目录
MakeSampleRoot() {
    local sampleName="$1"
    local sampleRoot="${workDir}/${sampleName}"
    mkdir -p "${sampleRoot}"
    echo "${sampleRoot}"
}

sampleRoot="$(MakeSampleRoot Good)"
mkdir -p "${sampleRoot}/Source/Base"
printf '#include <string.h>\n' > "${sampleRoot}/Source/Base/Good.h"
ExpectExitCode "合规样例" 0 --root "${sampleRoot}"

sampleRoot="$(MakeSampleRoot StdPrefix)"
mkdir -p "${sampleRoot}/Source"
printf 'int Value() { return std::max(1, 2); }\n' > "${sampleRoot}/Source/Bad.cpp"
ExpectExitCode "禁用 std::" 1 --root "${sampleRoot}"

sampleRoot="$(MakeSampleRoot AngleInclude)"
mkdir -p "${sampleRoot}/Source"
printf '#include <vector>\n' > "${sampleRoot}/Source/Bad.h"
ExpectExitCode "尖括号头文件后缀" 1 --root "${sampleRoot}"

sampleRoot="$(MakeSampleRoot BadFileName)"
mkdir -p "${sampleRoot}/Source"
printf 'int Value() { return 0; }\n' > "${sampleRoot}/Source/bad.cpp"
ExpectExitCode "文件名" 1 --root "${sampleRoot}"

sampleRoot="$(MakeSampleRoot BadDirName)"
mkdir -p "${sampleRoot}/Source/badDir"
ExpectExitCode "文件夹名" 1 --root "${sampleRoot}"

sampleRoot="$(MakeSampleRoot FixtureException)"
mkdir -p "${sampleRoot}/Tests/Fixtures"
printf '样例文本\n' > "${sampleRoot}/Tests/Fixtures/any_name.txt"
ExpectExitCode "Tests/Fixtures 例外" 0 --root "${sampleRoot}"

ExpectExitCode "未知参数" 64 --unknown

if [ "${failedCount}" -gt 0 ]; then
    exit 1
fi
exit 0
