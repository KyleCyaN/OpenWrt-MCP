#!/usr/bin/env bash
# 安装用例：在官方 x86_64 rootfs 容器里测试软件包安装、配置保留、卸载与安装前检查。
# SPDX-License-Identifier: GPL-3.0-only
# 用法：bash Tests/Integration/Protocol/InstallCases.sh --package x86_64 的 apk 文件

set -euo pipefail

scriptDir="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"

rootfsImage="openwrt/rootfs:x86_64-v25.12.7"
packageFile=""
getRandomShim="${getRandomShim:-}"

# 打印用法
PrintUsage() {
    cat >&2 <<'EOF'
用法：bash Tests/Integration/Protocol/InstallCases.sh --package apk 文件
  --package 文件  要测试的 x86_64 apk 软件包
EOF
}

while [ $# -gt 0 ]; do
    case "$1" in
        --package)
            if [ $# -lt 2 ]; then
                PrintUsage
                exit 64
            fi
            packageFile="$2"
            shift 2
            ;;
        *)
            PrintUsage
            exit 64
            ;;
    esac
done
if [ -z "${packageFile}" ]; then
    PrintUsage
    exit 64
fi
if [ ! -f "${packageFile}" ]; then
    echo "软件包文件不存在：${packageFile}" >&2
    exit 64
fi
packageDirectory="$(cd "$(dirname "${packageFile}")" && pwd)"
packageName="$(basename "${packageFile}")"

# 检查依赖命令
for requiredCommand in docker; do
    if ! command -v "${requiredCommand}" > /dev/null 2>&1; then
        echo "缺少依赖命令：${requiredCommand}" >&2
        exit 69
    fi
done

containerName=""
passCount=0
failCount=0

# 启动一个新的容器；容器名写到第一个参数指定的变量里
StartContainer() {
    local nameVariable="$1"
    local newName="openwrt-mcp-test-$$-install-${2}"
    printf -v "${nameVariable}" '%s' "${newName}"
    local containerName="${newName}"
    local shimArguments=()
    if [ -n "${getRandomShim}" ]; then
        shimArguments=(-e LD_PRELOAD=/GetRandomShim.so -v "${getRandomShim}:/GetRandomShim.so:ro")
    fi
    docker run -d \
        --name "${containerName}" \
        "${shimArguments[@]}" \
        -v "${packageDirectory}:/packages:ro" \
        "${rootfsImage}" /sbin/init > /dev/null

    local waitedSeconds=0
    while [ "${waitedSeconds}" -lt 60 ]; do
        if docker exec "${containerName}" ubus call system board > /dev/null 2>&1; then
            return 0
        fi
        sleep 1
        waitedSeconds=$((waitedSeconds + 1))
    done
    echo "容器 ${containerName} 在 60 秒内没有就绪" >&2
    return 1
}

# 只删除自己建立的容器
StopContainer() {
    local currentName
    for currentName in "$@"; do
        if [ -n "${currentName}" ]; then
            docker rm -f "${currentName}" > /dev/null 2>&1 || true
        fi
    done
}

# 输出一条用例结果
RecordCase() {
    local caseName="$1"
    local caseResult="$2"
    if [ "${caseResult}" = "通过" ]; then
        passCount=$((passCount + 1))
    else
        failCount=$((failCount + 1))
    fi
    echo "${caseResult}：${caseName}"
}

containerOne=""
containerTwo=""
trap 'StopContainer "${containerOne}" "${containerTwo}"' EXIT

# 1) 全新容器：安装成功，配置权限 600，服务启用但没有进程监听 8765
StartContainer containerOne one
installExit=0
installOutput=""
installOutput="$(docker exec "${containerOne}" sh -c "apk add --allow-untrusted --no-network /packages/${packageName}" 2>&1)" \
    || installExit="$?"
configMode="$(docker exec "${containerOne}" ls -l /etc/config/openwrt-mcp 2> /dev/null | cut -c1-10 || true)"
listenCount="$(docker exec "${containerOne}" sh -c 'grep -c ":223D [0-9A-F]*:[0-9A-F]* 0A " /proc/net/tcp || true' | tr -d '\r' || true)"
listenCount="${listenCount:-0}"
if docker exec "${containerOne}" /etc/init.d/openwrt-mcp enabled > /dev/null 2>&1; then
    enabledStatus="enabled"
else
    enabledStatus="disabled"
fi
if docker exec "${containerOne}" pidof openwrt-mcp > /dev/null 2>&1; then
    serviceNotListening="running"
else
    serviceNotListening="idle"
fi
if [ "${installExit}" = "0" ] && [ "${configMode}" = "-rw-------" ] && [ "${listenCount}" = "0" ] \
    && [ "${serviceNotListening}" = "idle" ] && [ "${enabledStatus}" = "enabled" ]; then
    RecordCase "全新容器安装，配置权限 600，服务未监听 8765" "通过"
else
    echo "installExit=${installExit} configMode=${configMode} listenCount=${listenCount} enabledStatus=${enabledStatus} serviceNotListening=${serviceNotListening}" >&2
    printf '%s\n' "${installOutput}" >&2
    RecordCase "全新容器安装，配置权限 600，服务未监听 8765" "失败"
fi

# 2) 改过的配置：加入 option port '9999' 后重装，设置仍在
portKept="失败"
docker exec "${containerOne}" sh -c "sed -i \"s/option port '8765'/option port '9999'/\" /etc/config/openwrt-mcp" > /dev/null 2>&1 || true
reinstallExit=0
reinstallOutput=""
reinstallOutput="$(docker exec "${containerOne}" sh -c "apk add --allow-untrusted --no-network --force-reinstall /packages/${packageName}" 2>&1)" \
    || reinstallExit="$?"
portKeptCheck="$(docker exec "${containerOne}" sh -c "grep -q \"option port '9999'\" /etc/config/openwrt-mcp && echo kept || echo changed" | tr -d '\r' || true)"
if [ "${reinstallExit}" = "0" ] && [ "${portKeptCheck}" = "kept" ]; then
    portKept="通过"
else
    echo "reinstallExit=${reinstallExit} portKeptCheck=${portKeptCheck}" >&2
    printf '%s\n' "${reinstallOutput}" >&2
fi
RecordCase "重装后改过的配置仍在" "${portKept}"

# 3) 卸载后程序与 init 脚本都不存在
docker exec "${containerOne}" sh -c "apk del openwrt-mcp" > /dev/null 2>&1 || true
removedCheck="$(docker exec "${containerOne}" sh -c 'test ! -e /usr/sbin/openwrt-mcp && test ! -e /etc/init.d/openwrt-mcp && echo removed || echo present' | tr -d '\r' || true)"
if [ "${removedCheck}" = "removed" ]; then
    RecordCase "卸载后程序与 init 脚本不存在" "通过"
else
    RecordCase "卸载后程序与 init 脚本不存在" "失败"
fi
StopContainer "${containerOne}"
containerOne=""

# 4) 另一个新容器：先写入旧文件，安装失败且旧文件不变
StartContainer containerTwo two
docker exec "${containerTwo}" sh -c "printf '#!/bin/sh\nexit 0\n' > /etc/init.d/openwrt-mcp && chmod 755 /etc/init.d/openwrt-mcp" > /dev/null 2>&1 || true
docker exec "${containerTwo}" sh -c "printf 'old\n' > /etc/config/openwrt-mcp" > /dev/null 2>&1 || true
docker exec "${containerTwo}" sh -c "printf 'old-program\n' > /usr/sbin/openwrt-mcp" > /dev/null 2>&1 || true
oldInstallExit=0
docker exec "${containerTwo}" sh -c "apk add --allow-untrusted --no-network /packages/${packageName}" \
    > /dev/null 2>&1 || oldInstallExit="$?"
scriptUnchanged="$(docker exec "${containerTwo}" sh -c 'printf "#!/bin/sh\nexit 0\n" | cmp -s - /etc/init.d/openwrt-mcp && echo same || echo changed' | tr -d '\r' || true)"
configUnchanged="$(docker exec "${containerTwo}" sh -c 'printf "old\n" | cmp -s - /etc/config/openwrt-mcp && echo same || echo changed' | tr -d '\r' || true)"
backupContent="$(docker exec "${containerTwo}" sh -c 'cat /root/openwrt-mcp.before-package 2> /dev/null || true' | tr -d '\r' || true)"
if [ "${oldInstallExit}" != "0" ] && [ "${scriptUnchanged}" = "same" ] \
    && [ "${configUnchanged}" = "same" ] && [ "${backupContent}" = "old-program" ]; then
    RecordCase "旧文件存在时安装失败、旧文件不变并备份旧程序" "通过"
else
    echo "oldInstallExit=${oldInstallExit} scriptUnchanged=${scriptUnchanged} configUnchanged=${configUnchanged} backupContent=${backupContent}" >&2
    RecordCase "旧文件存在时安装失败、旧文件不变并备份旧程序" "失败"
fi
StopContainer "${containerTwo}"
containerTwo=""

echo "安装用例：通过 ${passCount}，失败 ${failCount}，总数 $((passCount + failCount))"
if [ "${failCount}" -gt 0 ]; then
    exit 1
fi
exit 0
