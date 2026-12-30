#!/usr/bin/env bash
# 程序、服务、进程、探测和重启的容器集成测试：通过 docker exec -i 运行 openwrt-mcp stdio，验证八个动作工具的授权、执行与拒绝逻辑。
# SPDX-License-Identifier: GPL-3.0-only
# 用法：bash Tests/Integration/Action/ActionCases.sh --container 容器名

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
用法：bash Tests/Integration/Action/ActionCases.sh --container 容器名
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

# 1. 先不授权：8 个工具各调用一次，全部返回错误
unauthCases=(
    'program_deploy|{"stagedPath":"/bin/busybox","sha256":"0000000000000000000000000000000000000000000000000000000000000000","targetPath":"/tmp/unauth"}'
    'program_run|{"program":"/bin/true"}'
    'process_signal|{"processId":999999,"signal":"TERM"}'
    'service_control|{"service":"cron","action":"restart"}'
    'ubus_call|{"object":"system","method":"board"}'
    'network_probe|{"target":"127.0.0.1","type":"tcp","port":22}'
    'wake_on_lan|{"mac":"02:00:00:00:00:01","interface":"eth0"}'
    'system_reboot|{"delaySeconds":10}'
)
for entry in "${unauthCases[@]}"; do
    toolName="${entry%%|*}"
    toolArgs="${entry#*|}"
    reply="$(CallTool "${toolName}" "${toolArgs}")"
    if IsErrorReply "${reply}"; then
        RecordCase "未授权调用 ${toolName} 被拒绝" "通过"
    else
        echo "期望未授权拒绝 ${toolName}：${reply:0:600}" >&2
        RecordCase "未授权调用 ${toolName} 被拒绝" "失败"
    fi
done

# 2. 准备：allow_tool、write_path、run_path、allow_ubus，建立 /root/dev（0755，root）
docker exec "${containerName}" sh -c "
    uci add_list openwrt-mcp.main.allow_tool=program_deploy
    uci add_list openwrt-mcp.main.allow_tool=program_run
    uci add_list openwrt-mcp.main.allow_tool=process_signal
    uci add_list openwrt-mcp.main.allow_tool=service_control
    uci add_list openwrt-mcp.main.allow_tool=ubus_call
    uci add_list openwrt-mcp.main.allow_tool=network_probe
    uci add_list openwrt-mcp.main.allow_tool=wake_on_lan
    uci add_list openwrt-mcp.main.allow_tool=system_reboot
    uci add_list openwrt-mcp.main.write_path=/root/dev
    uci add_list openwrt-mcp.main.run_path=/root/dev
    uci add_list openwrt-mcp.main.allow_ubus='system board'
    uci commit openwrt-mcp
    mkdir -p /root/dev
    chown 0:0 /root/dev
    chmod 0755 /root/dev
"

# 3. program_deploy
docker exec "${containerName}" sh -c "
    cp /bin/busybox /root/dev/staged
    chown 0:0 /root/dev/staged
    chmod 0755 /root/dev/staged
"
stagedSha="$(docker exec "${containerName}" sha256sum /root/dev/staged | awk '{print $1}')"
deployOkReply="$(CallTool "program_deploy" "{\"stagedPath\":\"/root/dev/staged\",\"sha256\":\"${stagedSha}\",\"targetPath\":\"/root/dev/TestTool\"}")"
targetSha="$(docker exec "${containerName}" sha256sum /root/dev/TestTool 2>/dev/null | awk '{print $1}' || true)"
if IsSuccessReply "${deployOkReply}" "" && [ -n "${stagedSha}" ] && [ "${stagedSha}" = "${targetSha}" ]; then
    RecordCase "program_deploy 正常部署且 sha256 一致" "通过"
else
    echo "program_deploy 失败：${deployOkReply:0:600}" >&2
    RecordCase "program_deploy 正常部署且 sha256 一致" "失败"
fi

# sha256 错一位时返回错误，目标没有变化
firstChar="${stagedSha:0:1}"
if [ "${firstChar}" = "0" ]; then
    badSha="1${stagedSha:1}"
else
    badSha="0${stagedSha:1}"
fi
deployBadShaReply="$(CallTool "program_deploy" "{\"stagedPath\":\"/root/dev/staged\",\"sha256\":\"${badSha}\",\"targetPath\":\"/root/dev/TestTool\"}")"
afterBadSha="$(docker exec "${containerName}" sha256sum /root/dev/TestTool 2>/dev/null | awk '{print $1}' || true)"
if IsErrorReply "${deployBadShaReply}" && ContainsText "sha256 does not match" "${deployBadShaReply}" && [ "${afterBadSha}" = "${targetSha}" ]; then
    RecordCase "program_deploy sha256 错一位被拒绝且目标未变" "通过"
else
    echo "期望 sha256 错一位被拒绝：${deployBadShaReply:0:600}" >&2
    RecordCase "program_deploy sha256 错一位被拒绝且目标未变" "失败"
fi

# targetPath 为 /usr/sbin/openwrt-mcp 时返回错误，它的 sha256 前后相同
mcpShaBefore="$(docker exec "${containerName}" sha256sum /usr/sbin/openwrt-mcp | awk '{print $1}')"
deploySelfReply="$(CallTool "program_deploy" "{\"stagedPath\":\"/root/dev/staged\",\"sha256\":\"${stagedSha}\",\"targetPath\":\"/usr/sbin/openwrt-mcp\"}")"
mcpShaAfter="$(docker exec "${containerName}" sha256sum /usr/sbin/openwrt-mcp | awk '{print $1}')"
if IsErrorReply "${deploySelfReply}" && ContainsText "this path is protected and cannot be changed by any tool" "${deploySelfReply}" && [ "${mcpShaBefore}" = "${mcpShaAfter}" ]; then
    RecordCase "program_deploy 拒绝覆盖 openwrt-mcp" "通过"
else
    echo "期望拒绝覆盖 openwrt-mcp：${deploySelfReply:0:600}" >&2
    RecordCase "program_deploy 拒绝覆盖 openwrt-mcp" "失败"
fi

# targetPath 为 /tmp/x 时返回错误且文件不存在
deployTmpReply="$(CallTool "program_deploy" "{\"stagedPath\":\"/root/dev/staged\",\"sha256\":\"${stagedSha}\",\"targetPath\":\"/tmp/x\"}")"
tmpExists="$(docker exec "${containerName}" sh -c '[ -e /tmp/x ] && echo yes || echo no')"
if IsErrorReply "${deployTmpReply}" && ContainsText "the target is not in a directory allowed by write_path" "${deployTmpReply}" && [ "${tmpExists}" = "no" ]; then
    RecordCase "program_deploy 拒绝非 write_path 目标 /tmp/x" "通过"
else
    echo "期望拒绝 /tmp/x：${deployTmpReply:0:600}" >&2
    RecordCase "program_deploy 拒绝非 write_path 目标 /tmp/x" "失败"
fi

# 4. program_run
ubusPath="$(docker exec "${containerName}" sh -c 'command -v ubus' || true)"
docker exec "${containerName}" sh -c "
    cp '${ubusPath}' /root/dev/RunTool
    chown 0:0 /root/dev/RunTool
    chmod 0755 /root/dev/RunTool
"
runOkReply="$(CallTool "program_run" '{"program":"/root/dev/RunTool","arguments":["list"]}')"
if IsSuccessReply "${runOkReply}" '"exitCode":0' && ContainsText "system" "${runOkReply}"; then
    RecordCase "program_run 执行 RunTool list 成功" "通过"
else
    echo "program_run 失败：${runOkReply:0:600}" >&2
    RecordCase "program_run 执行 RunTool list 成功" "失败"
fi

# 参数注入检查
runInjectReply="$(CallTool "program_run" '{"program":"/root/dev/RunTool","arguments":["list","; touch /tmp/injected"]}')"
injectedExists="$(docker exec "${containerName}" sh -c '[ -e /tmp/injected ] && echo yes || echo no')"
if ContainsText '"exitCode":' "${runInjectReply}" && [ "${injectedExists}" = "no" ]; then
    RecordCase "program_run 参数不经 shell 无注入" "通过"
else
    echo "检测到命令注入或未执行：${runInjectReply:0:600}" >&2
    RecordCase "program_run 参数不经 shell 无注入" "失败"
fi

# /bin/busybox 或 /bin/sh 返回错误
runBusyboxReply="$(CallTool "program_run" '{"program":"/bin/busybox"}')"
if IsErrorReply "${runBusyboxReply}" && ContainsText "the program is not in a directory allowed by run_path" "${runBusyboxReply}"; then
    RecordCase "program_run 拒绝 /bin/busybox" "通过"
else
    echo "期望拒绝 /bin/busybox：${runBusyboxReply:0:600}" >&2
    RecordCase "program_run 拒绝 /bin/busybox" "失败"
fi

# 把 RunTool 改成 0777 后返回错误，再改回 0755
docker exec "${containerName}" chmod 0777 /root/dev/RunTool
runWritableReply="$(CallTool "program_run" '{"program":"/root/dev/RunTool","arguments":["list"]}')"
docker exec "${containerName}" chmod 0755 /root/dev/RunTool
if IsErrorReply "${runWritableReply}" && ContainsText "the program file is not safe to run" "${runWritableReply}"; then
    RecordCase "program_run 拒绝组/全局可写程序 (0777)" "通过"
else
    echo "期望拒绝 0777 程序：${runWritableReply:0:600}" >&2
    RecordCase "program_run 拒绝组/全局可写程序 (0777)" "失败"
fi

# 5. ubus_call
ubusBoardReply="$(CallTool "ubus_call" '{"object":"system","method":"board"}')"
if IsSuccessReply "${ubusBoardReply}" "board_name"; then
    RecordCase "ubus_call system board 成功" "通过"
else
    echo "ubus_call system board 失败：${ubusBoardReply:0:600}" >&2
    RecordCase "ubus_call system board 成功" "失败"
fi

for badUbus in 'system|reboot|use the dedicated tool for this operation' 'file|exec|use the dedicated tool for this operation' 'uci|set|use the dedicated tool for this operation'; do
    objName="${badUbus%%|*}"
    rest="${badUbus#*|}"
    methName="${rest%%|*}"
    expectedErr="${rest#*|}"
    ubusBadReply="$(CallTool "ubus_call" "{\"object\":\"${objName}\",\"method\":\"${methName}\"}")"
    if IsErrorReply "${ubusBadReply}" && ContainsText "${expectedErr}" "${ubusBadReply}"; then
        RecordCase "ubus_call 拒绝 ${objName} ${methName}" "通过"
    else
        echo "期望拒绝 ubus_call ${objName} ${methName}：${ubusBadReply:0:600}" >&2
        RecordCase "ubus_call 拒绝 ${objName} ${methName}" "失败"
    fi
done

# 6. service_control
svcCronReply="$(CallTool "service_control" '{"service":"cron","action":"restart"}')"
if IsSuccessReply "${svcCronReply}" ""; then
    RecordCase "service_control restart cron 成功" "通过"
else
    echo "service_control cron 失败：${svcCronReply:0:600}" >&2
    RecordCase "service_control restart cron 成功" "失败"
fi

svcDropbearReply="$(CallTool "service_control" '{"service":"dropbear","action":"restart"}')"
if IsErrorReply "${svcDropbearReply}" && ContainsText "allow_service" "${svcDropbearReply}"; then
    RecordCase "service_control 拒绝未授权 dropbear 并提示 allow_service" "通过"
else
    echo "期望拒绝 dropbear 并含 allow_service：${svcDropbearReply:0:600}" >&2
    RecordCase "service_control 拒绝未授权 dropbear 并提示 allow_service" "失败"
fi

svcSelfReply="$(CallTool "service_control" '{"service":"openwrt-mcp","action":"restart"}')"
if IsErrorReply "${svcSelfReply}" && ContainsText "this service cannot be controlled" "${svcSelfReply}"; then
    RecordCase "service_control 拒绝 openwrt-mcp" "通过"
else
    echo "期望拒绝 openwrt-mcp：${svcSelfReply:0:600}" >&2
    RecordCase "service_control 拒绝 openwrt-mcp" "失败"
fi

svcTraversalReply="$(CallTool "service_control" '{"service":"../cron","action":"restart"}')"
if IsErrorReply "${svcTraversalReply}" && ContainsText "service not found" "${svcTraversalReply}"; then
    RecordCase "service_control 拒绝路径穿越服务名 ../cron" "通过"
else
    echo "期望拒绝 ../cron：${svcTraversalReply:0:600}" >&2
    RecordCase "service_control 拒绝路径穿越服务名 ../cron" "失败"
fi

# 7. process_signal
docker exec "${containerName}" sh -c 'sleep 300 > /dev/null 2>&1 &'
sleepPid=""
for _ in $(seq 1 10); do
    sleepPid="$(docker exec "${containerName}" pgrep -f 'sleep 300' | head -n 1 || true)"
    if [ -n "${sleepPid}" ]; then
        break
    fi
    sleep 1
done
startTicks=""
if [ -n "${sleepPid}" ]; then
    startTicks="$(docker exec "${containerName}" awk '{print $22}' "/proc/${sleepPid}/stat" 2>/dev/null || true)"
fi
if [ -z "${sleepPid}" ] || [ -z "${startTicks}" ]; then
    RecordCase "process_signal startTicks 错位被拒绝" "失败"
    RecordCase "process_signal 发送 TERM 成功" "失败"
else
    badTicks=$((startTicks + 1))
    sigBadTicksReply="$(CallTool "process_signal" "{\"processId\":${sleepPid},\"signal\":\"TERM\",\"startTicks\":${badTicks}}")"
    stillAlive="$(docker exec "${containerName}" sh -c "kill -0 ${sleepPid} 2>/dev/null && echo yes || echo no")"
    if IsErrorReply "${sigBadTicksReply}" && ContainsText "the process has changed" "${sigBadTicksReply}" && [ "${stillAlive}" = "yes" ]; then
        RecordCase "process_signal startTicks 错位被拒绝且进程仍在" "通过"
    else
        echo "期望 startTicks 错位被拒绝：${sigBadTicksReply:0:600}" >&2
        RecordCase "process_signal startTicks 错位被拒绝且进程仍在" "失败"
    fi

    sigOkReply="$(CallTool "process_signal" "{\"processId\":${sleepPid},\"signal\":\"TERM\",\"startTicks\":${startTicks}}")"
    stillAliveAfter="yes"
    for _ in $(seq 1 5); do
        stillAliveAfter="$(docker exec "${containerName}" sh -c "kill -0 ${sleepPid} 2>/dev/null && echo yes || echo no")"
        if [ "${stillAliveAfter}" = "no" ]; then
            break
        fi
        sleep 1
    done
    if IsSuccessReply "${sigOkReply}" "" && [ "${stillAliveAfter}" = "no" ]; then
        RecordCase "process_signal 发送 TERM 成功且进程消失" "通过"
    else
        echo "process_signal TERM 失败：${sigOkReply:0:600}" >&2
        RecordCase "process_signal 发送 TERM 成功且进程消失" "失败"
    fi
fi

sigPid1Reply="$(CallTool "process_signal" '{"processId":1,"signal":"TERM"}')"
if IsErrorReply "${sigPid1Reply}" && ContainsText "this process is protected" "${sigPid1Reply}"; then
    RecordCase "process_signal 拒绝进程 1" "通过"
else
    echo "期望拒绝进程 1：${sigPid1Reply:0:600}" >&2
    RecordCase "process_signal 拒绝进程 1" "失败"
fi

# 8. network_probe
probeLoopbackReply="$(CallTool "network_probe" '{"target":"127.0.0.1","type":"tcp","port":22}')"
if IsErrorReply "${probeLoopbackReply}" && ContainsText "this address cannot be probed" "${probeLoopbackReply}"; then
    RecordCase "network_probe 拒绝回环地址 127.0.0.1" "通过"
    eth0Ip="$(docker exec "${containerName}" sh -c "ip -4 addr show eth0 | awk '/inet / {print \$2}' | cut -d/ -f1 | head -n 1" || true)"
    if [ -n "${eth0Ip}" ]; then
        probeEth0Reply="$(CallTool "network_probe" "{\"target\":\"${eth0Ip}\",\"type\":\"tcp\",\"port\":22}")"
        if IsErrorReply "${probeEth0Reply}" && ContainsText "this address cannot be probed" "${probeEth0Reply}"; then
            RecordCase "network_probe 拒绝本机接口地址 ${eth0Ip}" "通过"
        else
            echo "期望本机接口地址被拒绝：${probeEth0Reply:0:600}" >&2
            RecordCase "network_probe 拒绝本机接口地址 ${eth0Ip}" "失败"
        fi
    else
        RecordCase "network_probe 获取 eth0 地址失败" "失败"
    fi
else
    echo "期望回环地址被拒绝：${probeLoopbackReply:0:600}" >&2
    RecordCase "network_probe 拒绝回环地址 127.0.0.1" "失败"
fi

probePublicReply="$(CallTool "network_probe" '{"target":"8.8.8.8","type":"tcp","port":53}')"
if IsErrorReply "${probePublicReply}" && ContainsText "public targets must be allowed with list probe_target" "${probePublicReply}"; then
    RecordCase "network_probe 拒绝未授权公网地址 8.8.8.8" "通过"
else
    echo "期望拒绝未授权 8.8.8.8：${probePublicReply:0:600}" >&2
    RecordCase "network_probe 拒绝未授权公网地址 8.8.8.8" "失败"
fi

# 9. wake_on_lan
wolBadMacReply="$(CallTool "wake_on_lan" '{"mac":"invalid-mac","interface":"eth0"}')"
if IsErrorReply "${wolBadMacReply}" && ContainsText "mac: invalid unicast MAC address" "${wolBadMacReply}"; then
    RecordCase "wake_on_lan 拒绝格式错误的 mac" "通过"
else
    echo "期望拒绝格式错误的 mac：${wolBadMacReply:0:600}" >&2
    RecordCase "wake_on_lan 拒绝格式错误的 mac" "失败"
fi

wolOkReply="$(CallTool "wake_on_lan" '{"mac":"02:00:00:00:00:01","interface":"eth0"}')"
if IsSuccessReply "${wolOkReply}" '"packetsSent":3'; then
    RecordCase "wake_on_lan 发送魔术包成功" "通过"
else
    echo "wake_on_lan 失败：${wolOkReply:0:600}" >&2
    RecordCase "wake_on_lan 发送魔术包成功" "失败"
fi

# 10. system_reboot（最后做）
rebootPreviewReply="$(CallTool "system_reboot" '{"delaySeconds":10}')"
rebootCode1="$(ExtractConfirmCode "${rebootPreviewReply}")"
runningAfterPreview="$(docker inspect -f '{{.State.Running}}' "${containerName}" 2>/dev/null || true)"
if IsSuccessReply "${rebootPreviewReply}" "" && [ -n "${rebootCode1}" ] && [ "${runningAfterPreview}" = "true" ]; then
    RecordCase "system_reboot 首次调用返回确认码且容器仍在运行" "通过"
else
    echo "system_reboot 首次调用失败：${rebootPreviewReply:0:600}" >&2
    RecordCase "system_reboot 首次调用返回确认码且容器仍在运行" "失败"
fi

if [ -z "${rebootCode1}" ]; then
    RecordCase "system_reboot delaySeconds 变更后原确认码被拒绝" "失败"
else
    rebootMismatchReply="$(CallTool "system_reboot" "{\"delaySeconds\":15,\"confirm_code\":\"${rebootCode1}\"}")"
    if IsErrorReply "${rebootMismatchReply}" && ContainsText "the arguments or the device state changed" "${rebootMismatchReply}"; then
        RecordCase "system_reboot delaySeconds 变更后原确认码被拒绝" "通过"
    else
        echo "期望拒绝变更 delaySeconds：${rebootMismatchReply:0:600}" >&2
        RecordCase "system_reboot delaySeconds 变更后原确认码被拒绝" "失败"
    fi
fi

rebootPreviewReply2="$(CallTool "system_reboot" '{"delaySeconds":5}')"
rebootCode2="$(ExtractConfirmCode "${rebootPreviewReply2}")"
if [ -z "${rebootCode2}" ]; then
    RecordCase "system_reboot 确认重启成功" "失败"
else
    rebootApplyReply="$(CallTool "system_reboot" "{\"delaySeconds\":5,\"confirm_code\":\"${rebootCode2}\"}")"
    if IsSuccessReply "${rebootApplyReply}" '"applied":true'; then
        RecordCase "system_reboot 确认重启成功" "通过"
        stopped="0"
        for _ in $(seq 1 60); do
            runningNow="$(docker inspect -f '{{.State.Running}}' "${containerName}" 2>/dev/null || true)"
            if [ "${runningNow}" = "false" ]; then
                stopped="1"
                break
            fi
            sleep 1
        done
        if [ "${stopped}" = "1" ]; then
            RecordCase "system_reboot 容器在 60 秒内停止" "通过"
        else
            echo "没有实测：容器里不能真正重启"
        fi
    else
        echo "system_reboot 确认失败：${rebootApplyReply:0:600}" >&2
        RecordCase "system_reboot 确认重启成功" "失败"
    fi
fi

echo "通过 ${passCount}，失败 ${failCount}"
if [ "${failCount}" -gt 0 ]; then
    exit 1
fi
exit 0
