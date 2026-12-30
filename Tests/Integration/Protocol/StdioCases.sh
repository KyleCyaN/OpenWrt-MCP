#!/usr/bin/env bash
# stdio 用例：用 docker exec -i 运行 openwrt-mcp stdio，代替 SSH，测试新版、旧版与配置版本检查。
# SPDX-License-Identifier: GPL-3.0-only
# 用法：bash Tests/Integration/Protocol/StdioCases.sh --container 容器名

set -euo pipefail

modernVersion="2026-07-28"

containerName=""
passCount=0
failCount=0

# 打印用法
PrintUsage() {
    cat >&2 <<'EOF'
用法：bash Tests/Integration/Protocol/StdioCases.sh --container 容器名
  --container 容器名  已安装软件包的官方 x86_64 rootfs 容器
EOF
}

while [ $# -gt 0 ]; do
    case "$1" in
        --container)
            if [ $# -lt 2 ]; then
                PrintUsage
                exit 64
            fi
            containerName="$2"
            shift 2
            ;;
        *)
            PrintUsage
            exit 64
            ;;
    esac
done
if [ -z "${containerName}" ]; then
    PrintUsage
    exit 64
fi

if ! command -v docker > /dev/null 2>&1; then
    echo "缺少依赖命令：docker" >&2
    exit 69
fi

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

# 判断实际文本里是否包含期望文本
ContainsText() {
    local expectedText="$1"
    local actualText="$2"
    if [[ "${actualText}" == *"${expectedText}"* ]]; then
        return 0
    fi
    return 1
}

# 新版请求的正文
MakeModernLine() {
    local requestId="$1"
    local requestMethod="$2"
    local requestParams="$3"
    printf '{"jsonrpc":"2.0","id":%s,"method":"%s","params":{"_meta":{"io.modelcontextprotocol/protocolVersion":"%s","io.modelcontextprotocol/clientCapabilities":{},"io.modelcontextprotocol/clientInfo":{"name":"integration-test","version":"1.0.0"}}%s}}' \
        "${requestId}" "${requestMethod}" "${modernVersion}" "${requestParams}"
}

# 运行一次 stdio，输入三行请求，输出放到 stdioOutput，退出码放到 stdioExit
RunStdio() {
    local inputText="$1"
    local outputFile
    outputFile="$(mktemp)"
    stdioExit=0
    printf '%s' "${inputText}" | docker exec -i -e LD_PRELOAD= "${containerName}" openwrt-mcp stdio > "${outputFile}" 2> /dev/null || stdioExit="$?"
    stdioOutput="$(tr -d '\r' < "${outputFile}")"
    rm -f "${outputFile}"
}

# 1) 一次写入新版 server/discover、旧版 initialize、旧版 tools/call system_info 三行
discoverLine="$(MakeModernLine 1 "server/discover" '')"
initializeLine='{"jsonrpc":"2.0","id":2,"method":"initialize","params":{"protocolVersion":"2025-11-25","capabilities":{},"clientInfo":{"name":"integration-test","version":"1.0.0"}}}'
callLine='{"jsonrpc":"2.0","id":3,"method":"tools/call","params":{"name":"system_info","arguments":{}}}'
RunStdio "${discoverLine}"$'\n'"${initializeLine}"$'\n'"${callLine}"$'\n'
lineCount="$(printf '%s\n' "${stdioOutput}" | wc -l | tr -d ' ')"
lineOne="$(printf '%s\n' "${stdioOutput}" | sed -n '1p')"
lineTwo="$(printf '%s\n' "${stdioOutput}" | sed -n '2p')"
lineThree="$(printf '%s\n' "${stdioOutput}" | sed -n '3p')"
if [ "${stdioExit}" = "0" ] && [ "${lineCount}" = "3" ] \
    && ContainsText '"supportedVersions"' "${lineOne}" \
    && ContainsText '"protocolVersion":"2025-11-25"' "${lineTwo}" \
    && ContainsText '"packageArch":"x86_64"' "${lineThree}" \
    && ContainsText '"isError":false' "${lineThree}" \
    && ! ContainsText '"error"' "${lineThree}"; then
    RecordCase "三行请求得到三行正确输出且退出码为 0" "通过"
else
    echo "stdioExit=${stdioExit}" >&2
    printf '%s\n' "${stdioOutput}" >&2
    RecordCase "三行请求得到三行正确输出且退出码为 0" "失败"
fi

# 2) 服务停用（enabled 为 0）时 stdio 仍可用
docker exec "${containerName}" sh -c "uci set openwrt-mcp.main.enabled='0' && uci commit openwrt-mcp" > /dev/null
RunStdio "${callLine}"$'\n'
if [ "${stdioExit}" = "0" ] && ContainsText '"packageArch":"x86_64"' "${stdioOutput}" \
    && ContainsText '"isError":false' "${stdioOutput}"; then
    RecordCase "enabled 为 0 时 stdio 仍可用" "通过"
else
    echo "stdioExit=${stdioExit}" >&2
    printf '%s\n' "${stdioOutput}" >&2
    RecordCase "enabled 为 0 时 stdio 仍可用" "失败"
fi
docker exec "${containerName}" sh -c "uci set openwrt-mcp.main.enabled='1' && uci commit openwrt-mcp" > /dev/null

# 3) config_version 改为 2 后 stdio 返回 78 且 stdout 为空，测试后改回 1
docker exec "${containerName}" sh -c "uci set openwrt-mcp.main.config_version='2' && uci commit openwrt-mcp" > /dev/null
RunStdio "${callLine}"$'\n'
versionExit="${stdioExit}"
versionOutput="${stdioOutput}"
docker exec "${containerName}" sh -c "uci set openwrt-mcp.main.config_version='1' && uci commit openwrt-mcp" > /dev/null
if [ "${versionExit}" = "78" ] && [ -z "${versionOutput}" ]; then
    RecordCase "config_version 为 2 时 stdio 返回 78 且 stdout 为空" "通过"
else
    echo "stdioExit=${versionExit}" >&2
    printf '%s\n' "${versionOutput}" >&2
    RecordCase "config_version 为 2 时 stdio 返回 78 且 stdout 为空" "失败"
fi

# 4) stdio 中文客户端名能正常调用
zhClientCallLine="$(printf '{"jsonrpc":"2.0","id":10,"method":"tools/call","params":{"_meta":{"io.modelcontextprotocol/protocolVersion":"%s","io.modelcontextprotocol/clientCapabilities":{},"io.modelcontextprotocol/clientInfo":{"name":"测试客户端","version":"1.0.0"}},"name":"system_info","arguments":{}}}' "${modernVersion}")"
RunStdio "${zhClientCallLine}"$'\n'
if [ "${stdioExit}" = "0" ] \
    && ContainsText '"isError":false' "${stdioOutput}" \
    && ! ContainsText 'Parse error' "${stdioOutput}"; then
    RecordCase "stdio 中文客户端名能正常调用" "通过"
else
    echo "stdioExit=${stdioExit}" >&2
    printf '%s\n' "${stdioOutput:0:400}" >&2
    RecordCase "stdio 中文客户端名能正常调用" "失败"
fi

# 5) stdio 中文参数能查到中文日志
docker exec "${containerName}" logger -t zhcase 中文标记内容
sleep 1
zhLogCallLine="$(printf '{"jsonrpc":"2.0","id":11,"method":"tools/call","params":{"_meta":{"io.modelcontextprotocol/protocolVersion":"%s","io.modelcontextprotocol/clientCapabilities":{},"io.modelcontextprotocol/clientInfo":{"name":"测试客户端","version":"1.0.0"}},"name":"log_read","arguments":{"keyword":"中文标记"}}}' "${modernVersion}")"
RunStdio "${zhLogCallLine}"$'\n'
if [ "${stdioExit}" = "0" ] \
    && ContainsText '"isError":false' "${stdioOutput}" \
    && ContainsText '中文标记内容' "${stdioOutput}" \
    && ! ContainsText 'Parse error' "${stdioOutput}"; then
    RecordCase "stdio 中文参数能查到中文日志" "通过"
else
    echo "stdioExit=${stdioExit}" >&2
    printf '%s\n' "${stdioOutput:0:400}" >&2
    RecordCase "stdio 中文参数能查到中文日志" "失败"
fi

echo "stdio 用例：通过 ${passCount}，失败 ${failCount}，总数 $((passCount + failCount))"
if [ "${failCount}" -gt 0 ]; then
    exit 1
fi
exit 0
