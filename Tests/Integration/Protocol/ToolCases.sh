#!/usr/bin/env bash
# 只读工具集成测试：通过 docker exec -i 运行 openwrt-mcp stdio，覆盖全部只读工具。
# SPDX-License-Identifier: GPL-3.0-only
# 用法：bash Tests/Integration/Protocol/ToolCases.sh --container 容器名

set -euo pipefail

modernVersion="2026-07-28"

containerName=""
passCount=0
failCount=0
allRepliesFile="$(mktemp)"
trap 'rm -f "${allRepliesFile}"' EXIT

# 打印用法
PrintUsage() {
    cat >&2 <<'EOF'
用法：bash Tests/Integration/Protocol/ToolCases.sh --container 容器名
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

# 判断回复是否成功且包含期望文本
IsSuccessReply() {
    local reply="$1"
    local expectedText="$2"
    if ContainsText '"isError":false' "${reply}" \
        && { [ -z "${expectedText}" ] || ContainsText "${expectedText}" "${reply}"; }; then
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

# 发送单条 JSON-RPC 请求并返回整行回复
SendRequest() {
    local requestLine="$1"
    local outputFile
    local reply
    outputFile="$(mktemp)"
    printf '%s\n' "${requestLine}" | docker exec -i -e LD_PRELOAD= "${containerName}" openwrt-mcp stdio > "${outputFile}" 2> /dev/null || true
    reply="$(tr -d '\r' < "${outputFile}" | head -n 1)"
    rm -f "${outputFile}"
    printf '%s\n' "${reply}" >> "${allRepliesFile}"
    printf '%s' "${reply}"
}

# 调用指定工具并返回整行回复
CallTool() {
    local toolName="$1"
    local argumentsJson="$2"
    local requestLine
    requestLine="$(MakeModernLine 1 "tools/call" ",\"name\":\"${toolName}\",\"arguments\":${argumentsJson}")"
    SendRequest "${requestLine}"
}

# 断言工具调用成功且包含期望文本
ExpectOk() {
    local toolName="$1"
    local argumentsJson="$2"
    local expectedText="$3"
    local reply
    reply="$(CallTool "${toolName}" "${argumentsJson}")"
    if IsSuccessReply "${reply}" "${expectedText}"; then
        RecordCase "${toolName} 成功" "通过"
    else
        echo "失败工具：${toolName}，返回前500字节：${reply:0:500}" >&2
        RecordCase "${toolName} 成功" "失败"
    fi
}

# 断言工具调用返回错误且包含期望文本
ExpectError() {
    local toolName="$1"
    local argumentsJson="$2"
    local expectedText="$3"
    local reply
    reply="$(CallTool "${toolName}" "${argumentsJson}")"
    if [ -n "${reply}" ] \
        && { ContainsText '"isError":true' "${reply}" || ContainsText '"error":{' "${reply}"; } \
        && { [ -z "${expectedText}" ] || ContainsText "${expectedText}" "${reply}"; }; then
        RecordCase "${toolName} 返回错误" "通过"
    else
        echo "失败工具：${toolName}，返回前500字节：${reply:0:500}" >&2
        RecordCase "${toolName} 返回错误" "失败"
    fi
}

# 检查依赖命令不存在时，工具不出现在 tools/list 中
ExpectHiddenWithout() {
    local toolName="$1"
    local checkCommand="$2"
    if docker exec "${containerName}" sh -c "${checkCommand}" > /dev/null 2>&1; then
        echo "跳过：${toolName}"
        return
    fi
    if ! ContainsText "\"${toolName}\"" "${listReply}"; then
        RecordCase "无依赖时 tools/list 不含 ${toolName}" "通过"
    else
        echo "失败工具：${toolName}，返回前500字节：${listReply:0:500}" >&2
        RecordCase "无依赖时 tools/list 不含 ${toolName}" "失败"
    fi
}

# 在容器内准备测试数据
docker exec "${containerName}" sh -c "cat > /etc/config/testsecret <<'EOF'
config item 'one'
	option password 'FakeSecretValue123'
	option name 'visible'
EOF
printf 'tool-cases-marker\n' > /tmp/ToolCases.txt
logger 'password=FakeSecretValue123 marker-tool-cases'"

# 1. tools/list 检查
listRequest="$(MakeModernLine 1 "tools/list" '')"
listReply="$(SendRequest "${listRequest}")"
readOnlyTools=(
    system_info device_capabilities resource_snapshot process_list process_inspect
    disk_health log_read crash_list service_list cron_list uci_get ubus_list
    network_status client_list socket_list dns_chain port_exposure tunnel_status
    qos_status file_list file_read elf_inspect package_query plugin_list
    plugin_inspect plugin_conflict_check module_list
)
listOk="1"
for toolName in "${readOnlyTools[@]}"; do
    if ! ContainsText "\"${toolName}\"" "${listReply}"; then
        echo "tools/list 缺少工具：${toolName}" >&2
        listOk="0"
    fi
done
for disabledTool in system_reboot file_write service_control package_install program_deploy program_run ubus_call interface_control network_config backup_create; do
    if ContainsText "\"${disabledTool}\"" "${listReply}"; then
        echo "tools/list 不应包含默认关闭的工具：${disabledTool}" >&2
        listOk="0"
    fi
done
if [ "${listOk}" = "1" ]; then
    RecordCase "tools/list 包含全部只读工具且不含默认关闭工具" "通过"
else
    echo "tools/list 返回前500字节：${listReply:0:500}" >&2
    RecordCase "tools/list 包含全部只读工具且不含默认关闭工具" "失败"
fi

# 2. 逐个测试只读工具
ExpectOk "system_info" "{}" "x86_64"
ExpectOk "device_capabilities" "{}" ""
ExpectOk "resource_snapshot" "{}" ""
ExpectOk "process_list" "{}" "procd"
ExpectOk "process_inspect" '{"pid":1}' "procd"
ExpectOk "disk_health" "{}" "mounts"

logReply="$(CallTool "log_read" "{}")"
if IsSuccessReply "${logReply}" "marker-tool-cases" \
    && ! ContainsText "FakeSecretValue123" "${logReply}"; then
    RecordCase "log_read 含 marker-tool-cases 且已脱敏" "通过"
else
    echo "失败工具：log_read，返回前500字节：${logReply:0:500}" >&2
    RecordCase "log_read 含 marker-tool-cases 且已脱敏" "失败"
fi

ExpectOk "crash_list" "{}" ""
ExpectOk "service_list" '{"name":"network"}' "network"
ExpectOk "cron_list" "{}" ""

uciSecretReply="$(CallTool "uci_get" '{"config":"testsecret"}')"
if IsSuccessReply "${uciSecretReply}" "visible" \
    && ! ContainsText "FakeSecretValue123" "${uciSecretReply}"; then
    RecordCase "uci_get testsecret 含 visible 且已脱敏" "通过"
else
    echo "失败工具：uci_get，返回前500字节：${uciSecretReply:0:500}" >&2
    RecordCase "uci_get testsecret 含 visible 且已脱敏" "失败"
fi

ExpectError "uci_get" '{"config":"openwrt-mcp"}' ""
ExpectOk "ubus_list" "{}" "network"
ExpectOk "network_status" "{}" "loopback"
ExpectOk "client_list" "{}" ""
ExpectOk "socket_list" "{}" ""
ExpectOk "dns_chain" '{"name":"localhost"}' ""
ExpectOk "port_exposure" "{}" ""
ExpectOk "tunnel_status" "{}" ""
ExpectOk "qos_status" "{}" ""
ExpectOk "file_list" '{"path":"/tmp"}' "ToolCases.txt"
ExpectOk "file_read" '{"path":"/tmp/ToolCases.txt"}' "tool-cases-marker"
ExpectError "file_read" '{"path":"/etc/shadow"}' ""
ExpectOk "elf_inspect" '{"path":"/bin/busybox"}' ""
ExpectOk "package_query" '{"search":"openwrt-mcp"}' "openwrt-mcp"
ExpectOk "plugin_list" "{}" ""
ExpectOk "plugin_inspect" '{"id":"network"}' "network"
ExpectOk "plugin_conflict_check" "{}" ""
ExpectOk "module_list" "{}" ""

# 3. 条件工具检查
ExpectHiddenWithout "wireless_status" "ubus list iwinfo"
ExpectHiddenWithout "container_list" "command -v docker || command -v lxc-ls"
ExpectHiddenWithout "container_logs" "command -v docker || command -v lxc-ls"
ExpectHiddenWithout "traffic_stats" "command -v nlbw"
ExpectHiddenWithout "multiwan_status" "command -v mwan3"
ExpectHiddenWithout "ddns_status" "test -e /etc/config/ddns"

if ContainsText '"firewall_status"' "${listReply}"; then
    if docker exec "${containerName}" nft list ruleset > /dev/null 2>&1; then
        ExpectOk "firewall_status" "{}" ""
    else
        echo "没有实测：firewall_status（容器没有网络管理权限）"
    fi
else
    echo "跳过：firewall_status"
fi

# 4. 全局脱敏检查
if [ -s "${allRepliesFile}" ] && ! grep -qF "FakeSecretValue123" "${allRepliesFile}"; then
    RecordCase "全部回复合在一起不含 FakeSecretValue123" "通过"
else
    echo "发现未脱敏内容 FakeSecretValue123 或回复为空" >&2
    RecordCase "全部回复合在一起不含 FakeSecretValue123" "失败"
fi

echo "通过 ${passCount}，失败 ${failCount}"
if [ "${failCount}" -gt 0 ]; then
    exit 1
fi
exit 0
