#!/usr/bin/env bash
# 在虚拟机本机运行：用官方 x86_64 rootfs 容器运行安装、HTTP 与 stdio 集成测试。
# SPDX-License-Identifier: GPL-3.0-only
# 用法：bash Scripts/RunIntegration.sh --package x86_64 的 apk 文件

set -euo pipefail

scriptDir="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
repoRoot="$(cd "${scriptDir}/.." && pwd)"
caseScriptDir="${repoRoot}/Tests/Integration/Protocol"

rootfsImage="openwrt/rootfs:x86_64-v25.12.7"
packageFile=""
httpContainer=""
policyContainer=""
rollbackContainer=""
routerContainer=""
actionContainer=""
extraContainer=""
shimDirectory=""
selectedCases=()
export getRandomShim=""

# 打印用法
PrintUsage() {
    cat >&2 <<'EOF'
用法：bash Scripts/RunIntegration.sh --package apk 文件 [--only 用例名]...
  --package 文件  要测试的 x86_64 apk 软件包
  --only 用例名   只运行指定用例，可重复；可选：InstallCases、HttpCases、StdioCases、ToolCases、PolicyCases、RollbackCases、RouterCases、ActionCases、ExtraCases
EOF
}

# 判断指定用例是否被选中；未传 --only 时全部选中
IsSelected() {
    local targetCase="$1"
    if [ "${#selectedCases[@]}" -eq 0 ]; then
        return 0
    fi
    local selectedCase=""
    for selectedCase in "${selectedCases[@]}"; do
        if [ "${selectedCase}" = "${targetCase}" ]; then
            return 0
        fi
    done
    return 1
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
        --only)
            if [ $# -lt 2 ]; then
                PrintUsage
                exit 64
            fi
            case "$2" in
                InstallCases|HttpCases|StdioCases|ToolCases|PolicyCases|RollbackCases|RouterCases|ActionCases|ExtraCases)
                    selectedCases+=("$2")
                    ;;
                *)
                    PrintUsage
                    exit 64
                    ;;
            esac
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
packageDirectory="$(cd "$(dirname "${packageFile}")" && pwd -P)"
packageName="$(basename "${packageFile}")"

# 检查依赖命令
missingCommands=()
for requiredCommand in docker curl; do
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

# 退出时只删除自己建立的容器与临时目录
Cleanup() {
    if [ -n "${httpContainer}" ]; then
        docker rm -f "${httpContainer}" > /dev/null 2>&1 || true
    fi
    if [ -n "${policyContainer}" ]; then
        docker rm -f "${policyContainer}" > /dev/null 2>&1 || true
    fi
    if [ -n "${rollbackContainer}" ]; then
        docker rm -f "${rollbackContainer}" > /dev/null 2>&1 || true
    fi
    if [ -n "${routerContainer}" ]; then
        docker rm -f "${routerContainer}" > /dev/null 2>&1 || true
    fi
    if [ -n "${actionContainer}" ]; then
        docker rm -f "${actionContainer}" > /dev/null 2>&1 || true
    fi
    if [ -n "${extraContainer}" ]; then
        docker rm -f "${extraContainer}" > /dev/null 2>&1 || true
    fi
    if [ -n "${shimDirectory}" ]; then
        rm -rf "${shimDirectory}"
    fi
}
trap Cleanup EXIT

# OpenWrt 25.12.7 的 ubusd 用到 GRND_INSECURE（Linux 5.6 加入），内核更旧时它会拒绝全部连接。
# 这时编译一个只供测试的替换库，去掉这个标志；它只在测试容器里使用，不进入软件包。
kernelVersion="$(uname -r)"
kernelMajor="${kernelVersion%%.*}"
kernelRest="${kernelVersion#*.}"
kernelMinor="${kernelRest%%.*}"
if [ "${kernelMajor}" -lt 5 ] || { [ "${kernelMajor}" -eq 5 ] && [ "${kernelMinor}" -lt 6 ]; }; then
    echo "内核 ${kernelVersion}，使用了测试用的 getrandom 替换库"
    shimDirectory="$(mktemp -d)"
    chmod 755 "${shimDirectory}"
    cat > "${shimDirectory}/GetRandomShim.c" <<'EOF'
#include <stddef.h>
long syscall(long number, ...);
long getrandom(void* buffer, size_t length, unsigned int flags)
{
    /* 318 是 x86_64 的 getrandom；0x4 是 GRND_INSECURE */
    return syscall(318L, buffer, length, flags & ~0x4u);
}
EOF
    docker run --rm -v "${shimDirectory}:/shim" openwrt-mcp-build \
        gcc -O2 -fPIC -shared -nostdlib -o /shim/GetRandomShim.so /shim/GetRandomShim.c
    getRandomShim="${shimDirectory}/GetRandomShim.so"
fi

# 容器没有网络管理权限时，用测试替身代替 netifd 的 network.interface
InstallNetworkStandIn() {
    local containerName="$1"
    if docker exec "${containerName}" ubus -t 3 call network.interface dump > /dev/null 2>&1; then
        return 0
    fi
    echo "netifd 在容器里不可用，使用测试替身"
    docker exec "${containerName}" mkdir -p /usr/libexec/rpcd
    docker exec "${containerName}" /etc/init.d/network stop > /dev/null 2>&1 || true
    docker exec "${containerName}" sh -c 'killall -9 netifd 2>/dev/null; true'
    docker exec -i "${containerName}" sh -c 'cat > /usr/libexec/rpcd/network.interface' <<'EOF'
#!/bin/sh
# 测试替身：代替 netifd 的 network.interface
upState=true
[ -f /tmp/StandInTestlanDown ] && upState=false
case "$1" in
list) echo '{"dump":{}}' ;;
call) cat > /dev/null; echo '{"interface":[{"interface":"loopback","up":true,"pending":false,"available":true,"autostart":true,"dynamic":false,"uptime":100,"l3_device":"lo","proto":"static","device":"lo","ipv4-address":[{"address":"127.0.0.1","mask":8}],"ipv6-address":[],"route":[]},{"interface":"lan","up":true,"pending":false,"available":true,"autostart":true,"dynamic":false,"uptime":100,"l3_device":"br-lan","proto":"static","device":"br-lan","ipv4-address":[{"address":"192.168.1.1","mask":24}],"ipv6-address":[],"route":[]},{"interface":"testlan","up":'"$upState"',"pending":false,"available":true,"autostart":true,"dynamic":false,"uptime":100,"l3_device":"dummy-test","proto":"static","device":"dummy-test","ipv4-address":[{"address":"10.99.0.1","mask":24}],"ipv6-address":[],"route":[]}]}' ;;
esac
EOF
    docker exec -i "${containerName}" sh -c 'cat > /usr/libexec/rpcd/network.interface.testlan' <<'EOF'
#!/bin/sh
# 测试替身：代替 netifd 的 network.interface.testlan
case "$1" in
list) echo '{"up":{},"down":{}}' ;;
call)
    cat > /dev/null
    case "$2" in
    up) rm -f /tmp/StandInTestlanDown ;;
    down) touch /tmp/StandInTestlanDown ;;
    esac
    echo '{}'
    ;;
esac
EOF
    docker exec "${containerName}" chmod 0755 /usr/libexec/rpcd/network.interface /usr/libexec/rpcd/network.interface.testlan
    docker exec "${containerName}" /etc/init.d/rpcd restart > /dev/null 2>&1
    local waitedSeconds=0
    while [ "${waitedSeconds}" -lt 20 ]; do
        if docker exec "${containerName}" ubus -t 3 call network.interface dump > /dev/null 2>&1; then
            return 0
        fi
        sleep 1
        waitedSeconds=$((waitedSeconds + 1))
    done
    echo "在 ${containerName} 里启动 network.interface 测试替身失败" >&2
    exit 1
}

# 启动一个新的已安装容器并等待就绪；容器名写到第一个参数指定的变量里
StartInstalledContainer() {
    local nameVariable="$1"
    local newName="openwrt-mcp-test-$$-${2}"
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

    local ready="0"
    local waitedSeconds=0
    while [ "${waitedSeconds}" -lt 60 ]; do
        if docker exec "${containerName}" ubus call system board > /dev/null 2>&1; then
            ready="1"
            break
        fi
        sleep 1
        waitedSeconds=$((waitedSeconds + 1))
    done
    if [ "${ready}" != "1" ]; then
        echo "容器 ${containerName} 在 60 秒内没有就绪" >&2
        exit 1
    fi
    InstallNetworkStandIn "${containerName}"
    local installExit=0
    local installOutput=""
    installOutput="$(docker exec "${containerName}" sh -c "apk add --allow-untrusted --no-network /packages/${packageName}" 2>&1)" || installExit="$?"
    if [ "${installExit}" -ne 0 ]; then
        echo "在 ${containerName} 里安装软件包失败：" >&2
        printf '%s\n' "${installOutput}" >&2
        exit 1
    fi
}

# 依次运行安装、HTTP 与 stdio 用例；安装用例自己建立容器，另外两个用例共用一个新建的已安装容器
overallFailed="0"

if IsSelected InstallCases; then
    echo "==== InstallCases ===="
    if ! bash "${caseScriptDir}/InstallCases.sh" --package "${packageFile}"; then
        overallFailed="1"
    fi
fi

if IsSelected HttpCases || IsSelected StdioCases || IsSelected ToolCases; then
    StartInstalledContainer httpContainer http
fi

if IsSelected HttpCases; then
    echo "==== HttpCases ===="
    if ! bash "${caseScriptDir}/HttpCases.sh" --container "${httpContainer}"; then
        overallFailed="1"
    fi
fi

if IsSelected StdioCases; then
    echo "==== StdioCases ===="
    if ! bash "${caseScriptDir}/StdioCases.sh" --container "${httpContainer}"; then
        overallFailed="1"
    fi
fi

if IsSelected ToolCases; then
    echo "==== ToolCases ===="
    if ! bash "${caseScriptDir}/ToolCases.sh" --container "${httpContainer}"; then
        overallFailed="1"
    fi
fi

if IsSelected PolicyCases; then
    echo "==== PolicyCases ===="
    StartInstalledContainer policyContainer policy
    if ! bash "${repoRoot}/Tests/Integration/Policy/PolicyCases.sh" --container "${policyContainer}"; then
        overallFailed="1"
    fi
fi

if IsSelected RollbackCases; then
    echo "==== RollbackCases ===="
    StartInstalledContainer rollbackContainer rollback
    if ! bash "${repoRoot}/Tests/Integration/Rollback/RollbackCases.sh" --container "${rollbackContainer}"; then
        overallFailed="1"
    fi
fi

if IsSelected RouterCases; then
    echo "==== RouterCases ===="
    StartInstalledContainer routerContainer router
    if ! bash "${repoRoot}/Tests/Integration/Router/RouterCases.sh" --container "${routerContainer}"; then
        overallFailed="1"
    fi
fi

if IsSelected ActionCases; then
    echo "==== ActionCases ===="
    StartInstalledContainer actionContainer action
    if ! bash "${repoRoot}/Tests/Integration/Action/ActionCases.sh" --container "${actionContainer}"; then
        overallFailed="1"
    fi
fi

if IsSelected ExtraCases; then
    echo "==== ExtraCases ===="
    StartInstalledContainer extraContainer extra
    if ! bash "${repoRoot}/Tests/Integration/Extra/ExtraCases.sh" --container "${extraContainer}"; then
        overallFailed="1"
    fi
fi

if [ "${overallFailed}" != "0" ]; then
    if [ -n "${getRandomShim}" ]; then
        echo "内核 ${kernelVersion}，使用了测试用的 getrandom 替换库"
    fi
    echo "集成测试失败"
    exit 1
fi
if [ -n "${getRandomShim}" ]; then
    echo "内核 ${kernelVersion}，使用了测试用的 getrandom 替换库"
fi
echo "集成测试全部通过"
exit 0
