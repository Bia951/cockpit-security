/* SPDX-License-Identifier: LGPL-2.1-or-later */

import cockpit from "cockpit";

import {
    isPermissionError,
    parsePortSpec,
} from "./system";
import {
    formatPersistDetail,
    parsePersistenceReport,
    permissionResult,
    type FirewallBackend,
    type FirewallContext,
    type FirewallNotice,
    type FirewallPersistInfo,
    type FirewallReadSuccess,
    type FirewallRuleRow,
} from "./firewall-types";

const _ = cockpit.gettext;

export interface ParsedIptablesRule {
    chain: string;
    tokens: string[];
    target: string;
    protocol: string;
    source: string;
    destination: string;
    ports: string;
    spec: string;
}

export function splitIptablesSpec(spec: string): string[] {
    // `iptables -S` quotes arguments such as comments; preserve quoted values so
    // `-D <chain> <tokens...>` replays verbatim.
    const tokens: string[] = [];
    const pattern = /"([^"]*)"|'([^']*)'|(\S+)/g;
    let match: RegExpExecArray | null;
    while ((match = pattern.exec(spec)) !== null) {
        if (match[1] !== undefined)
            tokens.push(match[1]);
        else if (match[2] !== undefined)
            tokens.push(match[2]);
        else
            tokens.push(match[3]);
    }
    return tokens;
}

export function describeIptablesRule(tokens: string[]): Omit<ParsedIptablesRule, "chain" | "tokens"> {
    const description = {
        target: "",
        protocol: "",
        source: "",
        destination: "",
        ports: "",
        spec: tokens.join(" "),
    };

    for (let index = 0; index < tokens.length; index++) {
        const token = tokens[index];
        const next = tokens[index + 1];
        switch (token) {
        case "-j":
        case "-g":
        case "--jump":
        case "--goto":
            description.target = next || "";
            index++;
            break;
        case "-p":
        case "--protocol":
            description.protocol = next || "";
            index++;
            break;
        case "-s":
        case "--source":
            description.source = next || "";
            index++;
            break;
        case "-d":
        case "--destination":
            description.destination = next || "";
            index++;
            break;
        case "--dport":
        case "--destination-port":
        case "--dports":
            description.ports = next || "";
            index++;
            break;
        default:
            break;
        }
    }

    return description;
}

export function parseIptablesRuleset(
    output: string,
    persist: FirewallPersistInfo,
    options: { manager?: string; versionInfo?: string } = {}
): FirewallReadSuccess {
    const policies: Record<string, string> = {};
    const chains: string[] = [];
    const rules: ParsedIptablesRule[] = [];

    String(output || "").split(/\r?\n/).forEach(line => {
        const trimmed = line.trim();
        if (!trimmed)
            return;

        const policyMatch = trimmed.match(/^-P\s+(\S+)\s+(\S+)$/);
        if (policyMatch) {
            policies[policyMatch[1]] = policyMatch[2];
            if (!chains.includes(policyMatch[1]))
                chains.push(policyMatch[1]);
            return;
        }

        const chainMatch = trimmed.match(/^-N\s+(\S+)$/);
        if (chainMatch) {
            if (!chains.includes(chainMatch[1]))
                chains.push(chainMatch[1]);
            return;
        }

        const ruleMatch = trimmed.match(/^-A\s+(\S+)\s+(.*)$/);
        if (!ruleMatch)
            return;

        const tokens = splitIptablesSpec(ruleMatch[2].trim());
        if (!tokens.length)
            return;
        if (!chains.includes(ruleMatch[1]))
            chains.push(ruleMatch[1]);
        rules.push({ chain: ruleMatch[1], tokens, ...describeIptablesRule(tokens) });
    });

    const manager = options.manager || "";
    const inputPolicy = policies.INPUT || _("Undefined");
    const policySummary = Object.keys(policies).length
        ? Object.entries(policies).map(([chain, policy]) => `${chain} ${policy}`).join(", ")
        : _("Not available");

    const unpersisted = persist.state === "pending" || persist.state === "missing";
    const hasInputRules = rules.some(rule => rule.chain === "INPUT");
    const inputFiltered = inputPolicy === "DROP" || inputPolicy === "REJECT" || hasInputRules;
    const dockerChains = chains.filter(chain => chain.startsWith("DOCKER"));

    const notices: FirewallNotice[] = [];
    if (manager) {
        notices.push({
            id: "iptables-manager",
            variant: "warning",
            title: cockpit.format(_("Rules are managed by $0."), manager),
            detail: _("Direct changes in iptables may be overwritten when the firewall manager reloads."),
        });
    }
    if (!inputFiltered) {
        notices.push({
            id: "iptables-unfiltered",
            variant: "warning",
            title: _("No inbound filtering is configured on the INPUT chain."),
            detail: _("The INPUT policy is ACCEPT and no INPUT rules exist; all inbound traffic is accepted."),
        });
    }
    if (unpersisted) {
        if (persist.loadedAtBoot) {
            notices.push({
                id: "iptables-unsaved",
                variant: "warning",
                title: persist.state === "missing"
                    ? cockpit.format(_("Saved rules file not found ($0)."), persist.file || "/etc/iptables/rules.v4")
                    : cockpit.format(_("Runtime rules differ from the saved rules file ($0)."), persist.file || "/etc/iptables/rules.v4"),
                detail: _("Unsaved runtime changes will be lost on reboot."),
                action: "persist",
                actionLabel: _("Save rules"),
            });
        } else {
            notices.push({
                id: "iptables-no-boot-loader",
                variant: "warning",
                title: _("Rules are not configured to reload automatically at boot."),
                detail: _("Neither netfilter-persistent.service nor iptables.service is enabled. Saving a rules file alone will not survive a reboot."),
            });
        }
    }
    if (dockerChains.length) {
        // Docker chains are reported in Overview details and tagged per-row with a Docker badge
        // to avoid stacking non-actionable info alerts above real firewall warnings.
    }

    const finalPersist: FirewallPersistInfo = manager ? { ...persist, manager } : persist;

    const rows: FirewallRuleRow[] = rules.map((rule, index) => {
        const isDocker = rule.chain.startsWith("DOCKER");
        const protocolLabel = rule.protocol || _("any");
        const sourceLabel = rule.source || _("any");
        return {
            id: `ipt-${index}-${rule.chain}-${rule.spec}`,
            category: rule.chain,
            filterText: `${rule.chain} ${rule.target} ${protocolLabel} ${sourceLabel} ${rule.destination} ${rule.ports} ${rule.spec}`.toLowerCase(),
            cells: [
                {
                    text: rule.chain,
                    kind: "mono",
                    sortKey: rule.chain,
                    badge: isDocker ? "Docker" : undefined,
                },
                { text: rule.target || "—", kind: rule.target ? "action" : "text", sortKey: rule.target },
                { text: protocolLabel, kind: "mono", sortKey: rule.protocol || "any" },
                { text: sourceLabel, kind: "mono", sortKey: rule.source || "any" },
                { text: rule.ports || "—", kind: "mono", sortKey: rule.ports },
                { text: rule.spec, kind: "mono", sortKey: rule.spec },
            ],
            expandedDetails: [
                [_("Chain"), rule.chain],
                [_("Full rule specification"), `-A ${rule.chain} ${rule.spec}`],
                ...(rule.destination ? [[_("Destination"), rule.destination] as [string, string]] : []),
                ...(isDocker ? [[_("Management"), _("Managed by Docker")] as [string, string]] : []),
            ],
            deleteSpec: {
                kind: "iptables",
                chain: rule.chain,
                tokens: rule.tokens,
                value: rule.spec,
                description: cockpit.format(_("iptables rule in chain $0"), rule.chain),
                label: _("Delete"),
                disabled: isDocker,
                disabledReason: isDocker ? _("Managed by Docker") : undefined,
            },
        };
    });

    const details: [string, string][] = [
        [_("Default policies"), policySummary],
        [_("Rules"), String(rules.length)],
        [_("Chains"), chains.join(", ") || _("None")],
        ...(options.versionInfo ? [[_("Implementation"), options.versionInfo] as [string, string]] : []),
        ...(dockerChains.length ? [[_("Docker chains"), dockerChains.join(", ")] as [string, string]] : []),
        formatPersistDetail(finalPersist),
    ];

    const nonDockerChains = chains.filter(c => !c.startsWith("DOCKER"));
    const orderedChains = [
        ...["INPUT", "FORWARD", "OUTPUT"].filter(c => nonDockerChains.includes(c)),
        ...nonDockerChains.filter(c => !["INPUT", "FORWARD", "OUTPUT"].includes(c)),
    ];

    return {
        kind: "ok",
        active: inputFiltered,
        statusText: !inputFiltered ? _("No inbound filtering") : cockpit.format(_("INPUT $0"), inputPolicy),
        tone: !inputFiltered || unpersisted ? "warning" : "success",
        summary: cockpit.format(
            cockpit.ngettext(
                "INPUT policy is $0 with $1 rule.",
                "INPUT policy is $0 with $1 rules.",
                rules.length
            ),
            inputPolicy,
            rules.length
        ),
        policySummary,
        details,
        notices,
        columns: [
            { title: _("Chain"), header: true, sortable: true, width: 15 },
            { title: _("Target"), sortable: true, width: 15 },
            { title: _("Protocol"), sortable: true, width: 10 },
            { title: _("Source"), sortable: true, width: 15 },
            { title: _("Port"), sortable: true, width: 10 },
            { title: _("Rule"), width: 35 },
        ],
        rows,
        categories: chains.map(chain => ({ value: chain, label: chain })),
        categoryFilterLabel: _("All chains"),
        chains: orderedChains.map(chain => ({
            value: chain,
            label: chain,
            family: "ip" as const,
        })),
        persist: finalPersist,
        readOnly: false,
        manager,
        emptyText: _("No iptables rules configured."),
        serviceUnit: persist.mechanism === "netfilter-persistent" ? "netfilter-persistent.service" : "iptables.service",
    };
}

async function detectIptablesManager(ctx: FirewallContext): Promise<string> {
    const script = [
        "if systemctl is-active --quiet firewalld 2>/dev/null; then echo firewalld; exit 0; fi",
        "if systemctl is-active --quiet ufw 2>/dev/null; then echo ufw; exit 0; fi",
        "if [ -f /etc/ufw/ufw.conf ] && grep -q '^ENABLED=yes' /etc/ufw/ufw.conf 2>/dev/null; then echo ufw; exit 0; fi",
        "exit 0",
    ].join("\n");

    const result = await ctx.read(["sh", "-c", script]);
    if (!result.ok)
        return "";
    return result.output.trim().split(/\s+/).filter(Boolean)[0] || "";
}

async function readIptablesPersistence(ctx: FirewallContext): Promise<FirewallPersistInfo> {
    const script = [
        "mech=iptables-save",
        "file=/etc/iptables/rules.v4",
        "if command -v netfilter-persistent >/dev/null 2>&1; then mech=netfilter-persistent; fi",
        "if [ -e /etc/sysconfig/iptables ]; then file=/etc/sysconfig/iptables; fi",
        "printf 'MECHANISM=%s\\n' \"$mech\"",
        "printf 'FILE=%s\\n' \"$file\"",
        "if ! command -v iptables-save >/dev/null 2>&1; then printf 'SAVE=unsupported\\n';",
        "elif [ ! -e \"$file\" ]; then printf 'SAVE=missing\\n';",
        "elif [ ! -r \"$file\" ]; then printf 'SAVE=unreadable\\n';",
        "else",
        "  current=$(iptables-save 2>/dev/null | grep -v '^#' | grep -v '^[[:space:]]*$')",
        "  saved=$(grep -v '^#' \"$file\" 2>/dev/null | grep -v '^[[:space:]]*$')",
        "  if [ -z \"$current\" ]; then printf 'SAVE=unknown\\n';",
        "  elif [ \"$current\" = \"$saved\" ]; then printf 'SAVE=saved\\n';",
        "  else printf 'SAVE=pending\\n'; fi",
        "fi",
        "if systemctl is-enabled netfilter-persistent.service >/dev/null 2>&1; then printf 'BOOT=enabled\\n';",
        "elif systemctl is-enabled iptables.service >/dev/null 2>&1; then printf 'BOOT=enabled\\n';",
        "else printf 'BOOT=disabled\\n'; fi",
        "if iptables -S 2>/dev/null | grep -qE '^-N DOCKER'; then printf 'FOREIGN=docker\\n'; else printf 'FOREIGN=none\\n'; fi",
    ].join("\n");

    const result = await ctx.read(["sh", "-c", script]);
    return parsePersistenceReport(result.ok ? result.output : "", {
        mechanism: "iptables-save",
        file: "/etc/iptables/rules.v4",
    });
}

export function buildIptablesPersistSteps(mechanism: string, file: string) {
    if (mechanism === "netfilter-persistent")
        return [{ args: ["netfilter-persistent", "save"], label: _("Save iptables rules") }];

    const target = file || "/etc/iptables/rules.v4";
    return [{
        args: ["sh", "-c", 'mkdir -p "$(dirname "$1")" && umask 077 && iptables-save > "$1"', "--", target],
        label: cockpit.format(_("Save iptables rules to $0"), target),
    }];
}

export const iptablesBackend: FirewallBackend = {
    id: "iptables",
    label: "iptables",
    toolId: "iptables",
    serviceUnit: "iptables.service",
    addRuleLabel: () => _("Insert rule"),
    dialogTitle: () => _("Insert iptables rule"),
    dialogHint: () => _("The rule is inserted at the top of the selected chain and takes effect immediately. Use Save rules to persist across reboots."),
    fields: ["chain", "action", "port", "protocol", "source"],
    actionOptions: [
        { value: "ACCEPT", label: "ACCEPT" },
        { value: "DROP", label: "DROP" },
        { value: "REJECT", label: "REJECT" },
    ],
    capabilities: ["addRule", "deleteRule", "persist"],
    fallbackChains: ["INPUT", "FORWARD", "OUTPUT"],

    async read(ctx) {
        const tool = ctx.tool("iptables");
        const [rules, persist, manager, version] = await Promise.all([
            ctx.read([tool, "-S"]),
            readIptablesPersistence(ctx),
            detectIptablesManager(ctx),
            ctx.read([tool, "--version"]),
        ]);

        if (!rules.ok) {
            if (isPermissionError(rules.output)) {
                const perm = await permissionResult(
                    "iptables",
                    rules.output,
                    ["iptables.service", "netfilter-persistent.service"],
                    "iptables.service"
                );
                perm.persist = persist;
                return perm;
            }
            return { kind: "error", message: rules.output, serviceUnit: "iptables.service" };
        }

        const versionInfo = version.ok ? version.output.split(/\r?\n/)[0]?.trim() || "" : "";
        return parseIptablesRuleset(rules.output, persist, { manager, versionInfo });
    },

    buildAddRule(ctx, values) {
        const parsedPort = parsePortSpec(values.port || "");
        if (!parsedPort.valid || !values.chain)
            return null;

        const protocol = values.protocol || "tcp";
        const args = [ctx.tool("iptables"), "-I", values.chain, "-p", protocol];
        if (values.source?.trim())
            args.push("-s", values.source.trim());
        args.push("--dport", parsedPort.colonForm, "-j", values.action);
        return {
            steps: [{
                args,
                label: cockpit.format(_("Insert iptables rule into $0"), values.chain),
            }],
        };
    },

    buildDeleteRule(ctx, rule) {
        if (!rule.chain || !rule.tokens?.length)
            return null;
        return {
            steps: [{
                args: [ctx.tool("iptables"), "-D", rule.chain, ...rule.tokens],
                label: cockpit.format(_("Delete iptables rule from $0"), rule.chain),
            }],
        };
    },

    quickActions(_ctx, persist) {
        const info = persist || { mechanism: "iptables-save", file: "/etc/iptables/rules.v4", state: "unknown" };
        const managerWarning = info.manager
            ? " " + cockpit.format(_("Note: rules are currently managed by $0, and saving directly may conflict with it."), info.manager)
            : "";

        return {
            persist: {
                label: _("Save rules"),
                steps: buildIptablesPersistSteps(info.mechanism, info.file),
                confirmTitle: _("Save iptables rules?"),
                confirmMessage: _("Write the current runtime iptables ruleset to the persistence file so it can be restored after reboot.") + managerWarning,
                confirmLabel: _("Save rules"),
            },
        };
    },
};
