// plugin_conflict_check 工具：检查端口冲突、DNS 重定向冲突、同类插件共存与流量整形配置。
// SPDX-License-Identifier: GPL-3.0-only

#include "Tools/Tool.h"

#include "Base/Arena.h"
#include "Base/Array.h"
#include "Base/Status.h"
#include "Base/TextBuffer.h"
#include "Base/TextView.h"
#include "Json/JsonValue.h"
#include "Json/JsonWriter.h"
#include "Platform/FirewallRules.h"
#include "Platform/PluginCatalog.h"
#include "Platform/PluginConflicts.h"
#include "Platform/PluginState.h"
#include "Policy/Redactor.h"
#include "System/Clock.h"
#include "System/ProcFs.h"
#include "System/ProcessRunner.h"
#include "Tools/ToolSupport.h"

#include <stddef.h>
#include <stdint.h>

namespace Tools::PluginConflictCheck {

namespace {

const size_t LOCAL_ARENA_CHUNK_BYTES = 65536;
const size_t LOCAL_ARENA_MAX_BYTES = 33554432;
const int PLUGIN_ENV_TIMEOUT_MS = 5000;
const int64_t TC_TIMEOUT_MS = 3000;
const size_t TC_OUTPUT_LIMIT = 262144;
const size_t MAX_FINDINGS = 100;
const size_t MAX_DNS_RULE_SAMPLES = 20;
const size_t MAX_RULE_TEXT_BYTES = 512;
const size_t MAX_DEVICE_TEXT_BYTES = 120000;

const char* const TC_CANDIDATES[] = {
    "/sbin/tc", "/usr/sbin/tc", "/usr/libexec/tc-full", "/usr/libexec/tc-tiny", nullptr
};

const char* const SHAPING_QDISCS[] = {"cake", "htb", "hfsc", "tbf"};
const size_t SHAPING_QDISC_COUNT = sizeof(SHAPING_QDISCS) / sizeof(SHAPING_QDISCS[0]);

const char* const DEADLINE_REACHED_MESSAGE = "deadline reached";
const char* const REDACTED_FALLBACK = "***";

void WriteRedactedText(Base::Arena& arena, Base::TextView raw, Json::JsonWriter& writer, size_t& writtenBytes)
{
    Base::TextView redacted = Base::TextView::FromCString("");
    if (!Policy::RedactText(arena, raw, redacted).IsOk()) {
        redacted = Base::TextView::FromCString(REDACTED_FALLBACK);
    }
    writtenBytes += redacted.length;
    writer.Text(redacted);
}

bool IsServerHelperPlugin(Base::TextView id)
{
    return id.Equals(Base::TextView::FromCString("passwall-server")) ||
           id.Equals(Base::TextView::FromCString("passwall2-server")) ||
           id.Equals(Base::TextView::FromCString("v2ray-server"));
}

Base::TextView StripProtocol6(const char* protocol)
{
    if (protocol == nullptr) {
        return Base::TextView::FromCString("");
    }
    const Base::TextView view = Base::TextView::FromCString(protocol);
    if (view.Equals(Base::TextView::FromCString("tcp6"))) {
        return Base::TextView::FromCString("tcp");
    }
    if (view.Equals(Base::TextView::FromCString("udp6"))) {
        return Base::TextView::FromCString("udp");
    }
    return view;
}

bool ProtocolsMatch(const char* socketProto, Base::TextView defProto)
{
    const Base::TextView stripped = StripProtocol6(socketProto);
    if (defProto.Equals(Base::TextView::FromCString("both"))) {
        return stripped.Equals(Base::TextView::FromCString("tcp")) ||
               stripped.Equals(Base::TextView::FromCString("udp"));
    }
    return stripped.Equals(defProto);
}

bool IsIpv6Redirect(const Platform::FirewallRule& rule)
{
    if (rule.backend != nullptr &&
        Base::TextView::FromCString(rule.backend).Equals(Base::TextView::FromCString("ip6tables"))) {
        return true;
    }
    return rule.family.Equals(Base::TextView::FromCString("ip6"));
}

bool ContainsUint16(const Base::Array<uint16_t>& list, uint16_t value)
{
    for (size_t index = 0; index < list.Count(); ++index) {
        if (list.At(index) == value) {
            return true;
        }
    }
    return false;
}

bool ContainsText(const Base::Array<Base::TextView>& list, Base::TextView value)
{
    for (size_t index = 0; index < list.Count(); ++index) {
        if (list.At(index).Equals(value)) {
            return true;
        }
    }
    return false;
}

bool IsShapingQdisc(Base::TextView qdisc)
{
    for (size_t index = 0; index < SHAPING_QDISC_COUNT; ++index) {
        if (qdisc.Equals(Base::TextView::FromCString(SHAPING_QDISCS[index]))) {
            return true;
        }
    }
    return false;
}

bool NextSpaceToken(Base::TextView line, size_t& cursor, Base::TextView& token)
{
    while (cursor < line.length && (line.data[cursor] == ' ' || line.data[cursor] == '\t')) {
        ++cursor;
    }
    if (cursor >= line.length) {
        return false;
    }
    const size_t start = cursor;
    while (cursor < line.length && line.data[cursor] != ' ' && line.data[cursor] != '\t') {
        ++cursor;
    }
    token = line.Slice(start, cursor - start);
    return true;
}

Base::Status HandlePluginConflictCheck(ToolContext& context, const Json::JsonValue& arguments, Json::JsonWriter& result)
{
    Tools::ToolArguments args(context.arena, arguments);
    Base::Status status = args.AllowOnly(nullptr, 0);
    if (!status.IsOk()) {
        return status;
    }

    const int envTimeoutMs = Tools::RemainingTimeoutMs(context.deadlineMs, PLUGIN_ENV_TIMEOUT_MS);
    if (envTimeoutMs == 0) {
        return Base::Status::Fail(Base::StatusCode::TIMED_OUT, DEADLINE_REACHED_MESSAGE);
    }

    Base::Arena localArena(LOCAL_ARENA_CHUNK_BYTES, LOCAL_ARENA_MAX_BYTES);
    Base::Array<Platform::PluginDescriptor*> catalog(localArena);
    status = Platform::LoadPluginCatalog(localArena, catalog);
    if (!status.IsOk()) {
        return status;
    }

    Platform::PluginEnvironment env(localArena);
    status = Platform::LoadPluginEnvironment(localArena, context.deadlineMs, env);
    if (!status.IsOk()) {
        return status;
    }

    // 轻量级状态摘要（可平凡复制）
    struct PluginSummary {
        const Platform::PluginDescriptor* descriptor;
        Platform::PluginRunState runState;
        bool isEnabled;
        int processIds[64];
        size_t processIdCount;
    };

    Base::Array<PluginSummary> installedPlugins(localArena);
    Base::Array<Base::TextView> runningPluginIds(localArena);

    for (size_t index = 0; index < catalog.Count(); ++index) {
        const Platform::PluginDescriptor* desc = catalog.At(index);
        Platform::PluginState state(localArena);
        status = Platform::EvaluatePlugin(localArena, *desc, env, state);
        if (!status.IsOk()) {
            return status;
        }
        if (!state.isInstalled) {
            continue;
        }
        PluginSummary summary;
        summary.descriptor = desc;
        summary.runState = state.runState;
        summary.isEnabled = state.isEnabled;
        summary.processIdCount = state.processIds.Count() < 64 ? state.processIds.Count() : 64;
        for (size_t pidIdx = 0; pidIdx < summary.processIdCount; ++pidIdx) {
            summary.processIds[pidIdx] = state.processIds.At(pidIdx);
        }
        status = installedPlugins.Push(summary);
        if (!status.IsOk()) {
            return status;
        }
        if (state.runState == Platform::PluginRunState::RUNNING) {
            (void)runningPluginIds.Push(desc->id);
        }
    }

    Base::Array<Platform::PortOwner> portOwners(localArena);
    const bool portsChecked = Platform::LoadPortOwners(localArena, System::PROC_ROOT, portOwners).IsOk();

    bool firewallChecked = false;
    Platform::FirewallRuleset ruleset(localArena);
    if (Platform::HasFirewallProgram()) {
        firewallChecked = Platform::LoadFirewall(localArena, context.deadlineMs, ruleset).IsOk();
    }

    bool trafficControlChecked = false;
    Base::TextView tcOutput = Base::TextView::FromCString("");
    Base::TextBuffer tcBuffer(localArena, TC_OUTPUT_LIMIT);
    Base::TextBuffer tcError(localArena, 4096);
    const char* tcPath = Tools::FindExecutable(TC_CANDIDATES);
    if (tcPath != nullptr) {
        const int64_t nowMs = System::MonotonicMs();
        const int64_t tcDeadline = (nowMs + TC_TIMEOUT_MS < context.deadlineMs) ? (nowMs + TC_TIMEOUT_MS) : context.deadlineMs;
        if (tcDeadline > nowMs) {
            const char* const tcArgs[] = {tcPath, "qdisc", "show", nullptr};
            System::ProcessResult tcRes;
            if (System::RunProcess(tcArgs, tcDeadline, tcBuffer, tcError, tcRes).IsOk() &&
                tcRes.exited && tcRes.exitCode == 0) {
                trafficControlChecked = true;
                tcOutput = tcBuffer.View();
            }
        }
    }

    // 收集 findings（用两层：先 warning，再 info）
    enum class FindingKind {
        SHARED_PORT,
        DEFAULT_PORT_TAKEN,
        SEVERAL_DNS_REDIRECTS,
        SEVERAL_CATEGORY,
        SHAPING_ON_DEVICE
    };

    struct FindingItem {
        FindingKind kind;
        bool isWarning;
        const char* typeName;
        const char* message;
        // SHARED_PORT / DEFAULT_PORT_TAKEN
        uint16_t port;
        Base::TextView protocol;
        Base::TextView process1;
        Base::TextView process2;
        Base::TextView pluginId1;
        // SEVERAL_DNS_REDIRECTS
        bool isIpv6Dns;
        // SEVERAL_CATEGORY
        size_t categoryIndex; // 0=proxy, 1=adblock, 2=qos
        // SHAPING_ON_DEVICE
        Base::TextView device;
        Base::TextView qdisc;
    };

    Base::Array<FindingItem> findings(localArena);

    // 1. shared_port
    if (portsChecked) {
        Base::Array<Platform::SharedPort> sharedPorts(localArena);
        if (Platform::FindSharedPorts(portOwners, sharedPorts).IsOk()) {
            for (size_t index = 0; index < sharedPorts.Count(); ++index) {
                const Platform::SharedPort& sp = sharedPorts.At(index);
                const Platform::PortOwner& left = portOwners.At(sp.first);
                const Platform::PortOwner& right = portOwners.At(sp.second);
                FindingItem item = {};
                item.kind = FindingKind::SHARED_PORT;
                item.isWarning = true;
                item.typeName = "shared_port";
                item.message = "two programs listen on the same port";
                item.port = left.socket.port;
                item.protocol = StripProtocol6(left.socket.protocol);
                item.process1 = left.processName;
                item.process2 = right.processName;
                (void)findings.Push(item);
            }
        }

        // 2. default_port_taken
        for (size_t pIdx = 0; pIdx < installedPlugins.Count(); ++pIdx) {
            const PluginSummary& plugin = installedPlugins.At(pIdx);
            if (!plugin.isEnabled || plugin.runState == Platform::PluginRunState::RUNNING) {
                continue;
            }
            for (size_t dIdx = 0; dIdx < plugin.descriptor->ports.Count(); ++dIdx) {
                const Platform::PluginPort& defPort = plugin.descriptor->ports.At(dIdx);
                for (size_t oIdx = 0; oIdx < portOwners.Count(); ++oIdx) {
                    const Platform::PortOwner& owner = portOwners.At(oIdx);
                    if (owner.socket.port != defPort.port || owner.processId <= 0) {
                        continue;
                    }
                    if (!ProtocolsMatch(owner.socket.protocol, defPort.protocol)) {
                        continue;
                    }
                    bool belongsToPlugin = false;
                    for (size_t pidIdx = 0; pidIdx < plugin.processIdCount; ++pidIdx) {
                        if (plugin.processIds[pidIdx] == owner.processId) {
                            belongsToPlugin = true;
                            break;
                        }
                    }
                    if (!belongsToPlugin) {
                        FindingItem item = {};
                        item.kind = FindingKind::DEFAULT_PORT_TAKEN;
                        item.isWarning = false;
                        item.typeName = "default_port_taken";
                        item.message = "the default port of an enabled plugin is used by another program";
                        item.port = defPort.port;
                        item.protocol = StripProtocol6(owner.socket.protocol);
                        item.process1 = owner.processName;
                        item.pluginId1 = plugin.descriptor->id;
                        (void)findings.Push(item);
                        break;
                    }
                }
            }
        }
    }

    // 3. several_dns_redirects
    Base::Array<Platform::DnsRedirect> dnsRedirects(localArena);
    Base::Array<uint16_t> v4Ports(localArena);
    Base::Array<uint16_t> v6Ports(localArena);
    if (firewallChecked && Platform::FindDnsRedirects(ruleset, dnsRedirects).IsOk()) {
        for (size_t index = 0; index < dnsRedirects.Count(); ++index) {
            const Platform::DnsRedirect& redir = dnsRedirects.At(index);
            if (IsIpv6Redirect(*redir.rule)) {
                if (!ContainsUint16(v6Ports, redir.targetPort)) {
                    (void)v6Ports.Push(redir.targetPort);
                }
            } else {
                if (!ContainsUint16(v4Ports, redir.targetPort)) {
                    (void)v4Ports.Push(redir.targetPort);
                }
            }
        }
        if (v4Ports.Count() >= 2) {
            FindingItem item = {};
            item.kind = FindingKind::SEVERAL_DNS_REDIRECTS;
            item.isWarning = true;
            item.typeName = "several_dns_redirects";
            item.message = "DNS queries are redirected to more than one port";
            item.isIpv6Dns = false;
            (void)findings.Push(item);
        }
        if (v6Ports.Count() >= 2) {
            FindingItem item = {};
            item.kind = FindingKind::SEVERAL_DNS_REDIRECTS;
            item.isWarning = true;
            item.typeName = "several_dns_redirects";
            item.message = "DNS queries are redirected to more than one port";
            item.isIpv6Dns = true;
            (void)findings.Push(item);
        }
    }

    // 4. several_proxies / several_ad_filters / several_traffic_shapers
    const char* const catNames[] = {"proxy", "adblock", "qos"};
    const char* const catFindingTypes[] = {"several_proxies", "several_ad_filters", "several_traffic_shapers"};
    for (size_t catIdx = 0; catIdx < 3; ++catIdx) {
        size_t runningCount = 0;
        size_t maybeCount = 0;
        for (size_t pIdx = 0; pIdx < installedPlugins.Count(); ++pIdx) {
            const PluginSummary& plugin = installedPlugins.At(pIdx);
            if (!plugin.descriptor->category.Equals(Base::TextView::FromCString(catNames[catIdx]))) {
                continue;
            }
            if (IsServerHelperPlugin(plugin.descriptor->id)) {
                continue;
            }
            if (plugin.runState == Platform::PluginRunState::RUNNING) {
                ++runningCount;
                ++maybeCount;
            } else if (plugin.runState == Platform::PluginRunState::UNKNOWN && plugin.isEnabled) {
                ++maybeCount;
            }
        }
        if (runningCount >= 2) {
            FindingItem item = {};
            item.kind = FindingKind::SEVERAL_CATEGORY;
            item.isWarning = true;
            item.typeName = catFindingTypes[catIdx];
            item.message = "more than one plugin of this kind is running";
            item.categoryIndex = catIdx;
            (void)findings.Push(item);
        } else if (maybeCount >= 2) {
            FindingItem item = {};
            item.kind = FindingKind::SEVERAL_CATEGORY;
            item.isWarning = false;
            item.typeName = catFindingTypes[catIdx];
            item.message = "more than one plugin of this kind may be running";
            item.categoryIndex = catIdx;
            (void)findings.Push(item);
        }
    }

    // 5. shaping_on_device
    if (trafficControlChecked && tcOutput.length > 0) {
        Base::Array<Base::TextView> seenDevices(localArena);
        size_t lineStart = 0;
        for (size_t index = 0; index <= tcOutput.length; ++index) {
            if (index == tcOutput.length || tcOutput.data[index] == '\n') {
                const Base::TextView line = tcOutput.Slice(lineStart, index - lineStart);
                lineStart = index + 1;
                size_t cursor = 0;
                Base::TextView tok0 = Base::TextView::FromCString("");
                Base::TextView qdisc = Base::TextView::FromCString("");
                if (!NextSpaceToken(line, cursor, tok0) ||
                    !tok0.Equals(Base::TextView::FromCString("qdisc")) ||
                    !NextSpaceToken(line, cursor, qdisc) ||
                    !IsShapingQdisc(qdisc)) {
                    continue;
                }
                Base::TextView tok = Base::TextView::FromCString("");
                Base::TextView devName = Base::TextView::FromCString("");
                bool hasRoot = false;
                while (NextSpaceToken(line, cursor, tok)) {
                    if (tok.Equals(Base::TextView::FromCString("dev"))) {
                        (void)NextSpaceToken(line, cursor, devName);
                    } else if (tok.Equals(Base::TextView::FromCString("root"))) {
                        hasRoot = true;
                    }
                }
                if (hasRoot && devName.length > 0 && !ContainsText(seenDevices, devName)) {
                    (void)seenDevices.Push(devName);
                    FindingItem item = {};
                    item.kind = FindingKind::SHAPING_ON_DEVICE;
                    item.isWarning = false;
                    item.typeName = "shaping_on_device";
                    item.message = "traffic shaping is active on this device";
                    item.device = devName;
                    item.qdisc = qdisc;
                    (void)findings.Push(item);
                }
            }
        }
    }

    // 输出结果
    result.BeginObject();
    result.Key("checked");
    result.BeginObject();
    result.Key("ports");
    result.Bool(portsChecked);
    result.Key("firewall");
    result.Bool(firewallChecked);
    result.Key("trafficControl");
    result.Bool(trafficControlChecked);
    result.EndObject();

    result.Key("installedPluginCount");
    result.Uint64(static_cast<uint64_t>(installedPlugins.Count()));

    result.Key("runningPlugins");
    result.BeginArray();
    for (size_t index = 0; index < runningPluginIds.Count(); ++index) {
        result.Text(runningPluginIds.At(index));
    }
    result.EndArray();

    result.Key("total");
    result.Uint64(static_cast<uint64_t>(findings.Count()));

    bool truncated = false;
    size_t writtenTextBytes = 0;
    size_t writtenCount = 0;

    result.Key("findings");
    result.BeginArray();
    // 两遍：先 warning，再 info
    for (int pass = 0; pass < 2; ++pass) {
        const bool wantWarning = (pass == 0);
        for (size_t index = 0; index < findings.Count(); ++index) {
            const FindingItem& item = findings.At(index);
            if (item.isWarning != wantWarning) {
                continue;
            }
            if (writtenCount >= MAX_FINDINGS || writtenTextBytes >= MAX_DEVICE_TEXT_BYTES) {
                truncated = true;
                break;
            }
            result.BeginObject();
            result.Key("type");
            result.Text(Base::TextView::FromCString(item.typeName));
            result.Key("severity");
            result.Text(Base::TextView::FromCString(item.isWarning ? "warning" : "info"));
            result.Key("message");
            result.Text(Base::TextView::FromCString(item.message));

            if (item.kind == FindingKind::SHARED_PORT) {
                result.Key("port");
                result.Uint64(static_cast<uint64_t>(item.port));
                result.Key("protocol");
                result.Text(item.protocol);
                result.Key("processes");
                result.BeginArray();
                WriteRedactedText(localArena, item.process1, result, writtenTextBytes);
                WriteRedactedText(localArena, item.process2, result, writtenTextBytes);
                result.EndArray();
            } else if (item.kind == FindingKind::DEFAULT_PORT_TAKEN) {
                result.Key("plugins");
                result.BeginArray();
                result.Text(item.pluginId1);
                result.EndArray();
                result.Key("port");
                result.Uint64(static_cast<uint64_t>(item.port));
                result.Key("protocol");
                result.Text(item.protocol);
                result.Key("processes");
                result.BeginArray();
                WriteRedactedText(localArena, item.process1, result, writtenTextBytes);
                result.EndArray();
            } else if (item.kind == FindingKind::SEVERAL_DNS_REDIRECTS) {
                const Base::Array<uint16_t>& portsList = item.isIpv6Dns ? v6Ports : v4Ports;
                result.Key("targetPorts");
                result.BeginArray();
                for (size_t pIdx = 0; pIdx < portsList.Count(); ++pIdx) {
                    result.Uint64(static_cast<uint64_t>(portsList.At(pIdx)));
                }
                result.EndArray();
                result.Key("rules");
                result.BeginArray();
                size_t ruleCount = 0;
                for (size_t rIdx = 0; rIdx < dnsRedirects.Count() && ruleCount < MAX_DNS_RULE_SAMPLES; ++rIdx) {
                    const Platform::FirewallRule* rule = dnsRedirects.At(rIdx).rule;
                    if (IsIpv6Redirect(*rule) != item.isIpv6Dns) {
                        continue;
                    }
                    result.BeginObject();
                    result.Key("backend");
                    result.Text(Base::TextView::FromCString(rule->backend));
                    result.Key("table");
                    WriteRedactedText(localArena, rule->table, result, writtenTextBytes);
                    result.Key("chain");
                    WriteRedactedText(localArena, rule->chain, result, writtenTextBytes);
                    result.Key("rule");
                    const Base::TextView ruleSlice = rule->text.Slice(0, MAX_RULE_TEXT_BYTES);
                    WriteRedactedText(localArena, ruleSlice, result, writtenTextBytes);
                    result.EndObject();
                    ++ruleCount;
                }
                result.EndArray();
            } else if (item.kind == FindingKind::SEVERAL_CATEGORY) {
                result.Key("plugins");
                result.BeginArray();
                for (size_t pIdx = 0; pIdx < installedPlugins.Count(); ++pIdx) {
                    const PluginSummary& plugin = installedPlugins.At(pIdx);
                    if (!plugin.descriptor->category.Equals(Base::TextView::FromCString(catNames[item.categoryIndex])) ||
                        IsServerHelperPlugin(plugin.descriptor->id)) {
                        continue;
                    }
                    if (plugin.runState == Platform::PluginRunState::RUNNING ||
                        (!item.isWarning && plugin.runState == Platform::PluginRunState::UNKNOWN && plugin.isEnabled)) {
                        result.Text(plugin.descriptor->id);
                    }
                }
                result.EndArray();
            } else if (item.kind == FindingKind::SHAPING_ON_DEVICE) {
                result.Key("device");
                WriteRedactedText(localArena, item.device, result, writtenTextBytes);
                result.Key("qdisc");
                result.Text(item.qdisc);
            }

            result.EndObject();
            ++writtenCount;
        }
        if (truncated) {
            break;
        }
    }
    result.EndArray();

    result.Key("truncated");
    result.Bool(truncated);
    result.Key("limitations");
    result.Text(Base::TextView::FromCString(
        "This check uses built-in plugin descriptions, listening ports, firewall rules and traffic control. It can miss conflicts and may report harmless combinations."));
    Tools::WriteDataNotice(result);
    result.EndObject();
    return Base::Status::Ok();
}

} // namespace

extern const ToolSpec SPEC;
const ToolSpec SPEC = {
    "plugin_conflict_check",
    "Check plugin conflicts",
    "Look for ports used by more than one program, several DNS redirections, and several proxy, ad filter or traffic shaping plugins running together. The check may miss conflicts.",
    "{\"type\":\"object\",\"additionalProperties\":false,\"properties\":{}}",
    RiskLevel::READ_ONLY,
    nullptr,
    HandlePluginConflictCheck
};

}
