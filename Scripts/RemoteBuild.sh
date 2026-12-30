#!/usr/bin/env bash
# 虚拟机上的远程构建脚本：解压源码，在 Docker 容器里编译，输出换成 IDE 能点开的路径。
# SPDX-License-Identifier: GPL-3.0-only
# 用法：bash RemoteBuild.sh 远程目录 镜像 构建类型 模式 显示路径

set -euo pipefail

# 1) 检查参数
if [ $# -ne 5 ]; then
    echo "用法：bash RemoteBuild.sh 远程目录 镜像 Debug|Release build|test 显示路径" >&2
    exit 64
fi
remoteDirectory="$1"
image="$2"
buildType="$3"
mode="$4"
displayPath="$5"

if [ "${#remoteDirectory}" -le 5 ] || [[ "${remoteDirectory}" != /* ]] || [[ "${remoteDirectory}" == *..* ]]; then
    echo "远程目录必须是长度大于 5、以 / 开头且不含 .. 的绝对路径：${remoteDirectory}" >&2
    exit 64
fi
case "${buildType}" in
    Debug|Release) ;;
    *)
        echo "构建类型必须是 Debug 或 Release：${buildType}" >&2
        exit 64
        ;;
esac
case "${mode}" in
    build|test) ;;
    *)
        echo "模式必须是 build 或 test：${mode}" >&2
        exit 64
        ;;
esac
if [ -n "${displayPath}" ] && ! [[ "${displayPath}" =~ ^[A-Za-z0-9_./:\ -]+$ ]]; then
    echo "显示路径含非法字符：${displayPath}" >&2
    exit 64
fi

mkdir -p "${remoteDirectory}/Build"

# 2) 加锁，防止两次构建同时进行
exec 9> "${remoteDirectory}/Build.lock"
if ! flock -w 600 9; then
    echo "等待其他构建结束超时：${remoteDirectory}/Build.lock" >&2
    exit 1
fi

# 3) 解压到新目录，全部成功后再替换 Source
sourceDir="${remoteDirectory}/Source"
newSourceDir="${remoteDirectory}/Source.new"
rm -rf "${newSourceDir}"
mkdir -p "${newSourceDir}"
tar -xf "${remoteDirectory}/Incoming/Source.tar" -C "${newSourceDir}" --no-same-owner

# 4) 去掉 Windows 编辑器可能写成的 CRLF 行尾
while IFS= read -r -d '' textFile; do
    if grep -q $'\r' "${textFile}"; then
        sed 's/\r$//' "${textFile}" > "${textFile}.lf"
        touch -r "${textFile}" "${textFile}.lf"
        mv "${textFile}.lf" "${textFile}"
    fi
done < <(find "${newSourceDir}" -type f \( -name '*.sh' -o -name '*.h' -o -name '*.cpp' -o -name '*.cmake' -o -name 'CMakeLists.txt' \) -print0)

rm -rf "${sourceDir}"
mv "${newSourceDir}" "${sourceDir}"

# 5) 在容器里编译；只读挂载源码，不加特权
hostArguments=(--build-only)
if [ "${mode}" = "test" ]; then
    hostArguments=()
fi
dockerArguments=(
    --rm
    -v "${sourceDir}:/source:ro"
    -v "${remoteDirectory}/Build:/build"
    -w /source
    -e OPENWRT_MCP_BUILD_ROOT=/build
    "${image}"
    bash Scripts/BuildHost.sh "${buildType}" "${hostArguments[@]}"
)

# 6) 输出里的 /source/ 换成 IDE 上的路径；返回值必须是 docker 的返回值
dockerStatus=0
if [ -n "${displayPath}" ]; then
    set +e
    docker run "${dockerArguments[@]}" 2>&1 | sed -u "s|/source/|${displayPath}/|g"
    dockerStatus="${PIPESTATUS[0]}"
    set -e
else
    set +e
    docker run "${dockerArguments[@]}" 2>&1
    dockerStatus=$?
    set -e
fi
exit "${dockerStatus}"
