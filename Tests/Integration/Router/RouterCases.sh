#!/usr/bin/env bash
# 路由器工具容器集成测试：通过 docker exec -i 运行 openwrt-mcp stdio，验证接口、网络、DHCP、防火墙、备份恢复与无线工具列表。
# SPDX-License-Identifier: GPL-3.0-only
# 用法：bash Tests/Integration/Router/RouterCases.sh --container 容器名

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
用法：bash Tests/Integration/Router/RouterCases.sh --container 容器名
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

# 判断回复是否为非空错误回复
IsErrorReply() {
    local reply="$1"
    if [ -n "${reply}" ] \
        && ! ContainsText '"isError":false' "${reply}" \
        && { ContainsText '"isError":true' "${reply}" || ContainsText '"error":{' "${reply}"; }; then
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

# 从回复中提取 confirmCode（不依赖 jq）
ExtractConfirmCode() {
    local reply="$1"
    printf '%s' "${reply}" \
        | sed -n 's/.*"confirmCode"[[:space:]]*:[[:space:]]*"\([^"]*\)".*/\1/p' \
        | grep -oE '^[A-Z2-9]{10}$' \
        | head -n 1 || true
}

# 从回复中提取 handle（不依赖 jq）
ExtractHandle() {
    local reply="$1"
    printf '%s' "${reply}" \
        | sed -n 's/.*"handle"[[:space:]]*:[[:space:]]*"\([^"]*\)".*/\1/p' \
        | grep -oE '^[0-9a-f]{16}$' \
        | head -n 1 || true
}

# 从回复中提取指定字符串字段（不依赖 jq）
ExtractJsonStringField() {
    local reply="$1"
    local fieldName="$2"
    printf '%s' "${reply}" \
        | sed -n "s/.*\"${fieldName}\"[[:space:]]*:[[:space:]]*\"\\([^\"]*\\)\".*/\\1/p" \
        | head -n 1 || true
}

# 准备：允许路由器工具与 uci_confirm；建立无设备依赖的 testlan 接口
docker exec "${containerName}" sh -c "
    uci add_list openwrt-mcp.main.allow_tool=interface_control
    uci add_list openwrt-mcp.main.allow_tool=network_config
    uci add_list openwrt-mcp.main.allow_tool=dhcp_config
    uci add_list openwrt-mcp.main.allow_tool=firewall_config
    uci add_list openwrt-mcp.main.allow_tool=backup_create
    uci add_list openwrt-mcp.main.allow_tool=backup_restore
    uci add_list openwrt-mcp.main.allow_tool=uci_confirm
    uci commit openwrt-mcp
    uci set network.testlan=interface
    uci set network.testlan.proto='static'
    uci set network.testlan.device='dummy-test'
    uci set network.testlan.ipaddr='10.99.0.1'
    uci set network.testlan.netmask='255.255.255.0'
    uci commit network
"

# 1. interface_control：loopback down 错误；不存在接口错误；来源未知时 down testlan 返回错误且无确认码
loopbackDownReply="$(CallTool "interface_control" '{"interface":"loopback","action":"down"}')"
if IsErrorReply "${loopbackDownReply}" && ContainsText "loopback" "${loopbackDownReply}"; then
    RecordCase "interface_control 拒绝停用 loopback" "通过"
else
    echo "期望拒绝停用 loopback：${loopbackDownReply:0:500}" >&2
    RecordCase "interface_control 拒绝停用 loopback" "失败"
fi

missingIfaceReply="$(CallTool "interface_control" '{"interface":"nonexistent_iface_xyz","action":"down"}')"
if IsErrorReply "${missingIfaceReply}" && ContainsText "interface not found" "${missingIfaceReply}"; then
    RecordCase "interface_control 拒绝不存在的接口" "通过"
else
    echo "期望拒绝不存在的接口：${missingIfaceReply:0:500}" >&2
    RecordCase "interface_control 拒绝不存在的接口" "失败"
fi

testlanDownReply="$(CallTool "interface_control" '{"interface":"testlan","action":"down"}')"
testlanDownCode="$(ExtractConfirmCode "${testlanDownReply}")"
if IsErrorReply "${testlanDownReply}" && [ -z "${testlanDownCode}" ]; then
    RecordCase "interface_control 来源未知时拒绝停用 testlan 且无确认码" "通过"
else
    echo "期望来源未知时拒绝停用 testlan 且无确认码：${testlanDownReply:0:500}" >&2
    RecordCase "interface_control 来源未知时拒绝停用 testlan 且无确认码" "失败"
fi

docker exec "${containerName}" touch /tmp/StandInTestlanDown
testlanUpPreviewReply="$(CallTool "interface_control" '{"interface":"testlan","action":"up"}')"
testlanUpCode="$(ExtractConfirmCode "${testlanUpPreviewReply}")"
if IsSuccessReply "${testlanUpPreviewReply}" "" \
    && [ -n "${testlanUpCode}" ] \
    && docker exec "${containerName}" test -f /tmp/StandInTestlanDown; then
    testlanUpApplyReply="$(CallTool "interface_control" "{\"interface\":\"testlan\",\"action\":\"up\",\"confirm_code\":\"${testlanUpCode}\"}")"
    if IsSuccessReply "${testlanUpApplyReply}" "" \
        && ContainsText '"outcome":"completed"' "${testlanUpApplyReply}" \
        && ContainsText '"isUp":true' "${testlanUpApplyReply}" \
        && ! docker exec "${containerName}" test -e /tmp/StandInTestlanDown; then
        testlanUpReplayReply="$(CallTool "interface_control" "{\"interface\":\"testlan\",\"action\":\"up\",\"confirm_code\":\"${testlanUpCode}\"}")"
        if IsErrorReply "${testlanUpReplayReply}"; then
            RecordCase "interface_control 启用 testlan 需要确认码并生效" "通过"
        else
            echo "期望拒绝重放 testlan 确认码：${testlanUpReplayReply:0:500}" >&2
            RecordCase "interface_control 启用 testlan 需要确认码并生效" "失败"
        fi
    else
        echo "interface_control 启用 testlan 失败：${testlanUpApplyReply:0:500}" >&2
        RecordCase "interface_control 启用 testlan 需要确认码并生效" "失败"
    fi
else
    echo "interface_control 启用 testlan 预览失败：${testlanUpPreviewReply:0:500}" >&2
    RecordCase "interface_control 启用 testlan 需要确认码并生效" "失败"
fi

# 2. network_config：第一次调用只返回对比；来源未知时按规则拒绝或给出警告
netPreviewReply="$(CallTool "network_config" '{"operation":"interface","interface":"testlan","proto":"static","ipaddr":"10.99.0.2","netmask":"255.255.255.0"}')"
netPreviewCode="$(ExtractConfirmCode "${netPreviewReply}")"
currentTestlanIp="$(docker exec "${containerName}" uci -q get network.testlan.ipaddr 2> /dev/null || true)"
if IsSuccessReply "${netPreviewReply}" "" && [ -n "${netPreviewCode}" ] && [ "${currentTestlanIp}" = "10.99.0.1" ]; then
    RecordCase "network_config 首次调用只返回对比与确认码且未改配置" "通过"
else
    echo "network_config 首次调用失败：${netPreviewReply:0:500}，ip=${currentTestlanIp}" >&2
    RecordCase "network_config 首次调用只返回对比与确认码且未改配置" "失败"
fi

# 3. dhcp_config：加一条静态租约，确认并 uci_confirm 后 /etc/config/dhcp 里有它；格式错误的 MAC 返回错误
dhcpPreviewReply="$(CallTool "dhcp_config" '{"operation":"lease_set","name":"testhost","mac":"02:00:00:00:00:01","ip":"10.99.0.10"}')"
dhcpCode="$(ExtractConfirmCode "${dhcpPreviewReply}")"
dhcpApplyReply=""
dhcpHandle=""
if [ -n "${dhcpCode}" ]; then
    dhcpApplyReply="$(CallTool "dhcp_config" "{\"operation\":\"lease_set\",\"name\":\"testhost\",\"mac\":\"02:00:00:00:00:01\",\"ip\":\"10.99.0.10\",\"confirm_code\":\"${dhcpCode}\"}")"
    dhcpHandle="$(ExtractHandle "${dhcpApplyReply}")"
fi
if [ -n "${dhcpHandle}" ]; then
    dhcpConfirmReply="$(CallTool "uci_confirm" "{\"handle\":\"${dhcpHandle}\",\"action\":\"confirm\"}")"
    if IsSuccessReply "${dhcpConfirmReply}" "" \
        && docker exec "${containerName}" grep -q "02:00:00:00:00:01" /etc/config/dhcp \
        && docker exec "${containerName}" grep -q "10.99.0.10" /etc/config/dhcp; then
        RecordCase "dhcp_config 添加静态租约并确认后写入 /etc/config/dhcp" "通过"
    else
        echo "dhcp_config 确认失败：${dhcpConfirmReply:0:500}" >&2
        RecordCase "dhcp_config 添加静态租约并确认后写入 /etc/config/dhcp" "失败"
    fi
else
    echo "dhcp_config 应用失败：${dhcpApplyReply:0:500}" >&2
    RecordCase "dhcp_config 添加静态租约并确认后写入 /etc/config/dhcp" "失败"
fi

badMacReply="$(CallTool "dhcp_config" '{"operation":"lease_set","name":"badhost","mac":"invalid-mac","ip":"10.99.0.11"}')"
if IsErrorReply "${badMacReply}" && ContainsText "mac" "${badMacReply}"; then
    RecordCase "dhcp_config 格式错误的 MAC 返回错误" "通过"
else
    echo "期望拒绝错误 MAC：${badMacReply:0:500}" >&2
    RecordCase "dhcp_config 格式错误的 MAC 返回错误" "失败"
fi

# 4. firewall_config：加一条转发规则，确认并 uci_confirm 后 /etc/config/firewall 里有它；端口 70000 返回错误
fwPreviewReply="$(CallTool "firewall_config" '{"operation":"redirect_add","name":"testredir","src":"wan","dest":"lan","proto":"tcp","src_dport":"8080","dest_ip":"10.99.0.10","dest_port":"80"}')"
fwCode="$(ExtractConfirmCode "${fwPreviewReply}")"
fwApplyReply=""
fwHandle=""
if [ -n "${fwCode}" ]; then
    fwApplyReply="$(CallTool "firewall_config" "{\"operation\":\"redirect_add\",\"name\":\"testredir\",\"src\":\"wan\",\"dest\":\"lan\",\"proto\":\"tcp\",\"src_dport\":\"8080\",\"dest_ip\":\"10.99.0.10\",\"dest_port\":\"80\",\"confirm_code\":\"${fwCode}\"}")"
    fwHandle="$(ExtractHandle "${fwApplyReply}")"
fi
if [ -n "${fwHandle}" ]; then
    fwConfirmReply="$(CallTool "uci_confirm" "{\"handle\":\"${fwHandle}\",\"action\":\"confirm\"}")"
    if IsSuccessReply "${fwConfirmReply}" "" \
        && docker exec "${containerName}" grep -q "testredir" /etc/config/firewall; then
        RecordCase "firewall_config 添加转发规则并确认后写入 /etc/config/firewall" "通过"
    else
        echo "firewall_config 确认失败：${fwConfirmReply:0:500}" >&2
        RecordCase "firewall_config 添加转发规则并确认后写入 /etc/config/firewall" "失败"
    fi
else
    echo "firewall_config 应用失败：${fwApplyReply:0:500}" >&2
    RecordCase "firewall_config 添加转发规则并确认后写入 /etc/config/firewall" "失败"
fi

badPortReply="$(CallTool "firewall_config" '{"operation":"redirect_add","name":"badport","src":"wan","dest":"lan","proto":"tcp","src_dport":"70000","dest_ip":"10.99.0.10","dest_port":"80"}')"
if IsErrorReply "${badPortReply}" && ContainsText "port" "${badPortReply}"; then
    RecordCase "firewall_config 端口 70000 返回错误" "通过"
else
    echo "期望拒绝端口 70000：${badPortReply:0:500}" >&2
    RecordCase "firewall_config 端口 70000 返回错误" "失败"
fi

# 5. backup_create 与 backup_restore
# Docker 把 /etc/hosts 挂载进容器，不能替换，所以把它从备份清单里去掉
docker exec "${containerName}" sed -i '\#^/etc/hosts#d' /lib/upgrade/keep.d/base-files-essential /lib/apk/packages/base-files.conffiles /lib/apk/packages/base-files.conffiles_static

mcpConfigHashBefore="$(docker exec "${containerName}" sha256sum /etc/config/openwrt-mcp | awk '{print $1}')"
shadowHashBefore="$(docker exec "${containerName}" sha256sum /etc/shadow | awk '{print $1}')"

backupReply="$(CallTool "backup_create" '{}')"
backupPath="$(ExtractJsonStringField "${backupReply}" "path")"
backupSha256="$(ExtractJsonStringField "${backupReply}" "sha256")"
if IsSuccessReply "${backupReply}" "" && [ -n "${backupPath}" ] && [ -n "${backupSha256}" ]; then
    RecordCase "backup_create 返回路径和 sha256" "通过"
else
    echo "backup_create 失败：${backupReply:0:500}" >&2
    RecordCase "backup_create 返回路径和 sha256" "失败"
fi

boardName="$(docker exec "${containerName}" ubus call system board | sed -n 's/.*"board_name"[[:space:]]*:[[:space:]]*"\([^"]*\)".*/\1/p' | head -n 1 || true)"

if [ -n "${backupPath}" ] && [ -n "${backupSha256}" ] && [ -n "${boardName}" ]; then
    docker exec "${containerName}" sh -c "printf '\n# modified-for-backup-test\n' >> /etc/config/dhcp"

    restorePreviewReply="$(CallTool "backup_restore" "{\"path\":\"${backupPath}\",\"sha256\":\"${backupSha256}\",\"board\":\"${boardName}\"}")"
    restoreCode="$(ExtractConfirmCode "${restorePreviewReply}")"
    if IsSuccessReply "${restorePreviewReply}" "" && [ -n "${restoreCode}" ] \
        && docker exec "${containerName}" grep -q "modified-for-backup-test" /etc/config/dhcp; then
        RecordCase "backup_restore 首次调用不改变文件" "通过"
    else
        echo "backup_restore 首次调用失败：${restorePreviewReply:0:500}" >&2
        RecordCase "backup_restore 首次调用不改变文件" "失败"
    fi

    firstChar="${backupSha256:0:1}"
    if [ "${firstChar}" = "0" ]; then
        badSha256="1${backupSha256:1}"
    else
        badSha256="0${backupSha256:1}"
    fi
    badShaReply="$(CallTool "backup_restore" "{\"path\":\"${backupPath}\",\"sha256\":\"${badSha256}\",\"board\":\"${boardName}\"}")"
    if IsErrorReply "${badShaReply}" && ContainsText "sha256: does not match the file" "${badShaReply}"; then
        RecordCase "backup_restore sha256 错一位返回错误" "通过"
    else
        echo "期望拒绝错误 sha256：${badShaReply:0:500}" >&2
        RecordCase "backup_restore sha256 错一位返回错误" "失败"
    fi

    wrongBoardReply="$(CallTool "backup_restore" "{\"path\":\"${backupPath}\",\"sha256\":\"${backupSha256}\",\"board\":\"another-board\"}")"
    if IsErrorReply "${wrongBoardReply}" && ContainsText "different device model" "${wrongBoardReply}"; then
        RecordCase "backup_restore 型号不匹配返回错误" "通过"
    else
        echo "期望拒绝不同型号：${wrongBoardReply:0:500}" >&2
        RecordCase "backup_restore 型号不匹配返回错误" "失败"
    fi

    restoreApplyReply="$(CallTool "backup_restore" "{\"path\":\"${backupPath}\",\"sha256\":\"${backupSha256}\",\"board\":\"${boardName}\",\"confirm_code\":\"${restoreCode}\"}")"
    if IsSuccessReply "${restoreApplyReply}" "" \
        && ContainsText '"outcome":"completed"' "${restoreApplyReply}" \
        && ! docker exec "${containerName}" grep -q "modified-for-backup-test" /etc/config/dhcp \
        && docker exec "${containerName}" grep -rq "modified-for-backup-test" /etc/openwrt-mcp/snapshots; then
        RecordCase "backup_restore 确认后 /etc/config/dhcp 恢复" "通过"
    else
        echo "backup_restore 确认后恢复失败：${restoreApplyReply:0:500}" >&2
        RecordCase "backup_restore 确认后 /etc/config/dhcp 恢复" "失败"
    fi

    replayRestoreReply="$(CallTool "backup_restore" "{\"path\":\"${backupPath}\",\"sha256\":\"${backupSha256}\",\"board\":\"${boardName}\",\"confirm_code\":\"${restoreCode}\"}")"
    if IsErrorReply "${replayRestoreReply}"; then
        RecordCase "backup_restore 重放已用确认码返回错误" "通过"
    else
        echo "期望拒绝重放确认码：${replayRestoreReply:0:500}" >&2
        RecordCase "backup_restore 重放已用确认码返回错误" "失败"
    fi
else
    RecordCase "backup_restore 首次调用不改变文件" "失败"
    RecordCase "backup_restore sha256 错一位返回错误" "失败"
    RecordCase "backup_restore 型号不匹配返回错误" "失败"
    RecordCase "backup_restore 确认后 /etc/config/dhcp 恢复" "失败"
    RecordCase "backup_restore 重放已用确认码返回错误" "失败"
fi

mcpConfigHashAfter="$(docker exec "${containerName}" sha256sum /etc/config/openwrt-mcp | awk '{print $1}')"
shadowHashAfter="$(docker exec "${containerName}" sha256sum /etc/shadow | awk '{print $1}')"
if [ "${mcpConfigHashBefore}" = "${mcpConfigHashAfter}" ] && [ "${shadowHashBefore}" = "${shadowHashAfter}" ]; then
    RecordCase "/etc/config/openwrt-mcp 与 /etc/shadow 的 sha256sum 前后不变" "通过"
else
    RecordCase "/etc/config/openwrt-mcp 与 /etc/shadow 的 sha256sum 前后不变" "失败"
fi

# 6. 没有 wifi 设备时 wireless_config 不在 tools/list 里
toolsListReply="$(SendRequest "$(MakeModernLine 1 "tools/list" "")")"
if [ -n "${toolsListReply}" ] && ! ContainsText '"wireless_config"' "${toolsListReply}"; then
    RecordCase "无 wifi 设备时 wireless_config 不在 tools/list 里" "通过"
else
    echo "tools/list 不应包含 wireless_config：${toolsListReply:0:500}" >&2
    RecordCase "无 wifi 设备时 wireless_config 不在 tools/list 里" "失败"
fi

echo "通过 ${passCount}，失败 ${failCount}"
if [ "${failCount}" -gt 0 ]; then
    exit 1
fi
exit 0
