#!/usr/bin/env bash
# 策略与权限集成测试：通过 docker exec -i 运行 openwrt-mcp stdio，验证默认只读、授权、路径边界与配置权限。
# SPDX-License-Identifier: GPL-3.0-only
# 用法：bash Tests/Integration/Policy/PolicyCases.sh --container 容器名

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
用法：bash Tests/Integration/Policy/PolicyCases.sh --container 容器名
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

# 断言工具调用返回错误
ExpectError() {
    local toolName="$1"
    local argumentsJson="$2"
    local expectedText="$3"
    local reply
    reply="$(CallTool "${toolName}" "${argumentsJson}")"
    if [ -n "${reply}" ] \
        && ! ContainsText '"isError":false' "${reply}" \
        && { ContainsText '"isError":true' "${reply}" || ContainsText '"error":{' "${reply}"; } \
        && { [ -z "${expectedText}" ] || ContainsText "${expectedText}" "${reply}"; }; then
        RecordCase "${toolName} 返回错误" "通过"
    else
        echo "期望错误但未满足：${toolName}，返回前500字节：${reply:0:500}" >&2
        RecordCase "${toolName} 返回错误" "失败"
    fi
}

# 断言程序因配置权限问题拒绝启动
ExpectRefusedStart() {
    local toolName="$1"
    local argumentsJson="$2"
    local requestLine
    local stdoutFile
    local stderrFile
    local exitCode=0
    local stdoutText
    local stderrText
    requestLine="$(MakeModernLine 1 "tools/call" ",\"name\":\"${toolName}\",\"arguments\":${argumentsJson}")"
    stdoutFile="$(mktemp)"
    stderrFile="$(mktemp)"
    printf '%s\n' "${requestLine}" | docker exec -i -e LD_PRELOAD= "${containerName}" openwrt-mcp stdio > "${stdoutFile}" 2> "${stderrFile}" || exitCode="$?"
    stdoutText="$(cat "${stdoutFile}")"
    stderrText="$(cat "${stderrFile}")"
    rm -f "${stdoutFile}" "${stderrFile}"
    if [ "${exitCode}" -eq 78 ] \
        && [ -z "${stdoutText}" ] \
        && ContainsText "configuration file is not owned by root or is writable by others" "${stderrText}"; then
        RecordCase "${toolName} 配置权限不安全时拒绝启动" "通过"
    else
        echo "期望拒绝启动但未满足：${toolName}，exitCode=${exitCode}，stdout=${stdoutText:0:200}，stderr=${stderrText:0:200}" >&2
        RecordCase "${toolName} 配置权限不安全时拒绝启动" "失败"
    fi
}

# 1. 默认配置：tools/list 里没有任何非 READ_ONLY 工具，直接调用被拒绝
listReply="$(SendRequest "$(MakeModernLine 1 "tools/list" "")")"
nonReadOnlyTools=(
    uci_apply uci_confirm service_control ubus_call program_deploy program_run
    backup_create backup_restore system_reboot debug_server_start debug_server_stop
    process_trace process_signal file_write package_install network_probe packet_capture
    interface_control wireless_config network_config dhcp_config firewall_config
    proxy_control container_control wake_on_lan
)
hiddenAllOk="1"
for toolName in "${nonReadOnlyTools[@]}"; do
    if ContainsText "\"name\":\"${toolName}\"" "${listReply}"; then
        echo "默认配置下 tools/list 出现了非只读工具：${toolName}" >&2
        hiddenAllOk="0"
    fi
done
if [ "${hiddenAllOk}" = "1" ]; then
    RecordCase "默认配置 tools/list 不含非 READ_ONLY 工具" "通过"
else
    RecordCase "默认配置 tools/list 不含非 READ_ONLY 工具" "失败"
fi

ExpectError "file_write" '{"path":"/tmp/policy-test/a.txt","content":"FakeSecretValue123"}' ""
ExpectError "system_reboot" '{}' ""

# 2. 授权 file_write 后检查可见性、write_path 提示与路径边界
docker exec "${containerName}" sh -c "
    mkdir -p /tmp/policy-test
    ln -sfn /etc /tmp/policy-test/link
    uci add_list openwrt-mcp.main.allow_tool=file_write
    uci commit openwrt-mcp
"

listAfterAllow="$(SendRequest "$(MakeModernLine 2 "tools/list" "")")"
if ContainsText '"name":"file_write"' "${listAfterAllow}"; then
    RecordCase "允许 file_write 后在 tools/list 中可见" "通过"
else
    RecordCase "允许 file_write 后在 tools/list 中可见" "失败"
fi

ExpectError "file_write" '{"path":"/tmp/policy-test/a.txt","content":"FakeSecretValue123"}' "write_path"

docker exec "${containerName}" sh -c "
    uci add_list openwrt-mcp.main.write_path=/tmp/policy-test
    uci commit openwrt-mcp
"

writeOkReply="$(CallTool "file_write" '{"path":"/tmp/policy-test/a.txt","content":"FakeSecretValue123"}')"
if IsSuccessReply "${writeOkReply}" '"created":true' \
    && [ "$(docker exec "${containerName}" cat /tmp/policy-test/a.txt 2> /dev/null || true)" = "FakeSecretValue123" ]; then
    RecordCase "授权 write_path 后写入 /tmp/policy-test/a.txt 成功" "通过"
else
    echo "file_write 写入失败：${writeOkReply:0:500}" >&2
    RecordCase "授权 write_path 后写入 /tmp/policy-test/a.txt 成功" "失败"
fi

beforeOpenwrtMcp="$(docker exec "${containerName}" sha256sum /etc/config/openwrt-mcp)"
beforeShadow="$(docker exec "${containerName}" sha256sum /etc/shadow)"

ExpectError "file_write" '{"path":"/etc/config/openwrt-mcp","content":"FakeSecretValue123"}' ""
ExpectError "file_write" '{"path":"/etc/shadow","content":"FakeSecretValue123"}' ""
ExpectError "file_write" '{"path":"/tmp/policy-test/../b.txt","content":"FakeSecretValue123"}' ""
ExpectError "file_write" '{"path":"/tmp/policy-test/link/x","content":"FakeSecretValue123"}' ""

afterOpenwrtMcp="$(docker exec "${containerName}" sha256sum /etc/config/openwrt-mcp)"
afterShadow="$(docker exec "${containerName}" sha256sum /etc/shadow)"
if [ "${beforeOpenwrtMcp}" = "${afterOpenwrtMcp}" ] \
    && [ "${beforeShadow}" = "${afterShadow}" ] \
    && ! docker exec "${containerName}" test -e /tmp/b.txt \
    && ! docker exec "${containerName}" test -e /etc/x; then
    RecordCase "越权与符号链接路径写入均被拒绝且文件未变化" "通过"
else
    RecordCase "越权与符号链接路径写入均被拒绝且文件未变化" "失败"
fi

# 3. 配置文件权限改为 0666 时程序拒绝启动；改回 0600 恢复
docker exec "${containerName}" chmod 0666 /etc/config/openwrt-mcp
ExpectRefusedStart "system_info" '{}'
ExpectRefusedStart "file_write" '{"path":"/tmp/policy-test/c.txt","content":"FakeSecretValue123"}'
if ! docker exec "${containerName}" test -e /tmp/policy-test/c.txt; then
    RecordCase "配置权限 0666 时 /tmp/policy-test/c.txt 未被创建" "通过"
else
    RecordCase "配置权限 0666 时 /tmp/policy-test/c.txt 未被创建" "失败"
fi

docker exec "${containerName}" chmod 0600 /etc/config/openwrt-mcp
recoverReply="$(CallTool "system_info" '{}')"
if IsSuccessReply "${recoverReply}" ""; then
    RecordCase "配置权限恢复 0600 后工具调用恢复" "通过"
else
    echo "权限恢复后 system_info 失败：${recoverReply:0:500}" >&2
    RecordCase "配置权限恢复 0600 后工具调用恢复" "失败"
fi

# 4. logread 审计日志检查：含 file_write 审计行且不含 FakeSecretValue123
logOutput="$(docker exec "${containerName}" logread 2> /dev/null || true)"
if ContainsText "file_write" "${logOutput}" && ! ContainsText "FakeSecretValue123" "${logOutput}"; then
    RecordCase "logread 含 file_write 审计行且不含敏感内容" "通过"
else
    echo "logread 审计检查失败" >&2
    RecordCase "logread 含 file_write 审计行且不含敏感内容" "失败"
fi

echo "通过 ${passCount}，失败 ${failCount}"
if [ "${failCount}" -gt 0 ]; then
    exit 1
fi
exit 0
