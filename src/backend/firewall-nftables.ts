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

interface ParsedNftChain {
    type: "chain";
    family: string;
    table: string;
    name: string;
    policy: string;
    hook: string;
    kind: string;
    foreign: string;
    docker: boolean;
}

interface ParsedNftRule {
    family: string;
    table: string;
    chain: string;
    handle: string;
    spec: string;
}

export function parseNftablesChainValue(value: string): { family: string; table: string; name: string } | null {
    const match = String(value || "").match(/^(\S+)\s+(\S+)\/(\S+)$/);
    return match ? { family: match[1], table: match[2], name: match[3] } : null;
}

function chainSortKey(chain: ParsedNftChain): number {
    if (chain.kind === "filter" && chain.hook === "input")
        return 0;
    if (chain.kind === "filter" && chain.hook)
        return 1;
    if (chain.hook)
        return 2;
    return 3;
}

function summarizeNftablesPolicies(hookChains: ParsedNftChain[]): string {
    const filterChains = hookChains.filter(
        chain => chain.kind === "filter" && ["input", "forward", "output"].includes(chain.hook)
    );
    const groups = new Map<string, string[]>();
    filterChains.forEach(chain => {
        const key = `${chain.family} ${chain.table}`;
        if (!groups.has(key))
            groups.set(key, []);
        groups.get(key)!.push(`${chain.hook} ${chain.policy || _("none")}`);
    });

    if (!groups.size)
        return _("No filter hook chains detected");

    return [...groups.entries()].map(([table, policies]) => `${table}: ${policies.join(", ")}`).join("; ");
}

function extractNftVerdict(spec: string): string {
    const match = spec.match(/\b(accept|drop|reject|return|masquerade|snat|dnat|redirect|jump\s+\S+|goto\s+\S+)\b/i);
    return match ? match[1] : "";
}

export function parseNftablesRuleset(output: string, persist: FirewallPersistInfo): FirewallReadSuccess {
    const chains: ParsedNftChain[] = [];
    const rules: ParsedNftRule[] = [];
    const stack: Array<{ type: "table"; family: string; table: string } | ParsedNftChain | { type: "other" }> = [];
    const foreignTables = new Map<string, string>();
    const dormantTables = new Set<string>();

    String(output || "").split(/\r?\n/).forEach(line => {
        const trimmed = line.trim();
        if (!trimmed)
            return;

        const foreignMatch = trimmed.match(/^#\s*Warning: table\s+(\S+)\s+(\S+)\s+is managed by\s+([^,\s]+)/i);
        if (foreignMatch) {
            foreignTables.set(`${foreignMatch[1]} ${foreignMatch[2]}`, foreignMatch[3]);
            return;
        }

        // A table or chain comment may contain braces or look like a declaration.
        if (trimmed.startsWith("#") || /^comment\s+".*";?$/.test(trimmed))
            return;

        const current = stack[stack.length - 1];
        if (current?.type === "table" && /^flags\s+[^;#]*\bdormant\b/.test(trimmed))
            dormantTables.add(`${current.family} ${current.table}`);
        if (current && current.type === "chain") {
            const handleMatch = trimmed.match(/^(.*?)#\s*handle\s+(\d+)\s*$/);
            if (handleMatch) {
                rules.push({
                    family: current.family,
                    table: current.table,
                    chain: current.name,
                    handle: handleMatch[2],
                    spec: handleMatch[1].trim().replace(/;$/, ""),
                });
                return;
            }

            const declaration = trimmed.match(/^type\s+(\S+)\s+hook\s+(\S+)/);
            if (declaration) {
                current.kind = declaration[1];
                current.hook = declaration[2];
            }
            const policy = trimmed.match(/^(?:type\s+[^;]+;\s*)?policy\s+([^;\s]+)\s*(?:;|$)/);
            if (policy)
                current.policy = policy[1];
        }

        const opensBlock = trimmed.includes("{");
        const closesBlock = trimmed.includes("}");

        if (opensBlock && !closesBlock) {
            const tableMatch = trimmed.match(/^table\s+(\S+)\s+(\S+)/);
            const chainMatch = trimmed.match(/^chain\s+(\S+)/);
            if (tableMatch) {
                stack.push({ type: "table", family: tableMatch[1], table: tableMatch[2] });
            } else if (chainMatch) {
                const table = [...stack].reverse().find(
                    (entry): entry is { type: "table"; family: string; table: string } => entry.type === "table"
                );
                if (!table) {
                    stack.push({ type: "other" });
                    return;
                }
                const foreign = foreignTables.get(`${table.family} ${table.table}`) || "";
                const chain: ParsedNftChain = {
                    type: "chain",
                    family: table.family,
                    table: table.table,
                    name: chainMatch[1],
                    policy: "",
                    hook: "",
                    kind: "",
                    foreign,
                    docker: /^DOCKER/i.test(chainMatch[1]),
                };
                stack.push(chain);
                chains.push(chain);
            } else {
                stack.push({ type: "other" });
            }
            return;
        }

        if (closesBlock && !opensBlock)
            stack.pop();
    });

    const serviceManaged = persist.loadedAtBoot === true;
    const declaredTables = persist.declaredTables || [];
    const isDeclared = (chain: ParsedNftChain) => declaredTables.includes(`${chain.family} ${chain.table}`);

    // Only allow editing tables explicitly declared by the host's nftables config when nftables.service is enabled.
    const editableChains = serviceManaged
        ? chains.filter(chain => isDeclared(chain) && !chain.foreign && !chain.docker)
        : [];
    const editableKeySet = new Set(editableChains.map(c => `${c.family} ${c.table}/${c.name}`));

    const hookChains = chains.filter(c => c.hook && !dormantTables.has(`${c.family} ${c.table}`));
    const policySummary = summarizeNftablesPolicies(hookChains);
    const unpersisted = persist.state === "pending" || persist.state === "missing";

    const inputChains = hookChains.filter(chain =>
        chain.hook === "input" && chain.kind === "filter" && ["inet", "ip", "ip6"].includes(chain.family)
    );
    const ipv4 = inputDefault(inputChains, "ip");
    const ipv6 = inputDefault(inputChains, "ip6");
    const inputFiltered = ipv4 === "DROP" && ipv6 === "DROP";
    const dockerChains = chains
        .filter(chain => chain.docker && !chain.foreign)
        .map(chain => `${chain.family} ${chain.table}/${chain.name}`);
    const foreignNames = [...foreignTables.keys()];
    const readOnly = editableChains.length === 0;
    const orderedChains = [...editableChains].sort((left, right) => chainSortKey(left) - chainSortKey(right));
    const undeclaredTables = [...new Set(
        chains.filter(chain => !chain.foreign && !isDeclared(chain)).map(chain => `${chain.family} ${chain.table}`)
    )];

    const notices: FirewallNotice[] = [];
    if (!serviceManaged) {
        notices.push({
            id: "nft-service-disabled",
            variant: "warning",
            title: _("nftables.service is not enabled."),
            detail: _("Rules are shown read-only because nftables.service does not manage the host firewall. Use the iptables backend or enable nftables.service first."),
        });
    }
    if (foreignNames.length) {
        const foreignTool = foreignTables.values().next().value || "iptables-nft";
        notices.push({
            id: "nft-foreign-tables",
            variant: "warning",
            title: cockpit.format(_("Tables managed by $0 detected ($1)."), foreignTool, foreignNames.join(", ")),
            detail: _("Foreign tables are shown read-only and saving is disabled to prevent duplicating iptables or Docker rules into /etc/nftables.conf."),
        });
    }
    if (persist.flushesEverything && (foreignNames.length || chains.length)) {
        notices.push({
            id: "nft-flush-ruleset",
            variant: "warning",
            title: cockpit.format(_("$0 contains \"flush ruleset\"."), persist.file || "/etc/nftables.conf"),
            detail: _("Starting or reloading nftables.service will clear all live rules, including tables created by iptables or Docker."),
        });
    }
    if (serviceManaged && undeclaredTables.length) {
        notices.push({
            id: "nft-undeclared",
            variant: "info",
            title: cockpit.format(_("Tables not declared in $0 are read-only."), persist.file || "/etc/nftables.conf"),
            detail: undeclaredTables.join(", "),
        });
    }
    const statusText = cockpit.format(
        _("Input defaults: IPv4 $0, IPv6 $1"), ipv4 ?? _("unknown"), ipv6 ?? _("unknown")
    );
    if (inputChains.length === 0) {
        notices.push({
            id: "nft-no-input-hook",
            variant: "warning",
            title: _("No active IPv4 or IPv6 nftables input filter chain was detected."),
            detail: _("Verify that incoming traffic is protected by another firewall mechanism."),
        });
    } else if (!inputFiltered) {
        notices.push({
            id: "nft-input-policy",
            variant: "warning",
            title: statusText,
            detail: _("These are base-chain defaults. Individual rules may still filter incoming traffic."),
        });
    }
    if (dockerChains.length) {
        notices.push({
            id: "nft-docker-chains",
            variant: "info",
            title: cockpit.format(_("Docker chains detected ($0)."), dockerChains.join(", ")),
            detail: _("Docker-managed chains are read-only."),
        });
    }
    if (!readOnly && !foreignNames.length && unpersisted) {
        notices.push({
            id: "nft-unsaved",
            variant: "warning",
            title: cockpit.format(_("Runtime rules differ from $0."), persist.file || "/etc/nftables.conf"),
            detail: _("Save rules to persist your changes across reboots."),
            action: "persist",
            actionLabel: _("Save rules"),
        });
    }

    const finalPersist: FirewallPersistInfo = foreignNames.length
        ? {
            ...persist,
            blocked: true,
            blockedReason: cockpit.format(
                _("$0 is managed externally; saving nftables would overwrite or duplicate external rules."),
                foreignNames.join(", ")
            ),
        }
        : persist;

    const chainMap = new Map(chains.map(c => [`${c.family} ${c.table}/${c.name}`, c]));
    let dormantRuleCount = 0;
    const rows: FirewallRuleRow[] = rules.map(rule => {
        const key = `${rule.family} ${rule.table}/${rule.chain}`;
        const chainInfo = chainMap.get(key);
        const editable = editableKeySet.has(key);
        const verdict = extractNftVerdict(rule.spec);
        let badge: string | undefined;
        let disabledReason: string | undefined;

        if (chainInfo?.foreign) {
            badge = chainInfo.foreign;
            disabledReason = cockpit.format(_("Managed by $0"), chainInfo.foreign);
        } else if (chainInfo?.docker) {
            badge = "Docker";
            disabledReason = _("Managed by Docker");
        } else if (!editable) {
            badge = _("Read-only");
            disabledReason = _("Table is not managed by nftables.service");
        }

        if (dormantTables.has(`${rule.family} ${rule.table}`)) {
            dormantRuleCount++;
            badge = [badge, _("Dormant")].filter(Boolean).join(" · ");
        }

        return {
            id: `nft-${rule.family}-${rule.table}-${rule.chain}-${rule.handle}`,
            category: key,
            filterText: `${key} ${rule.spec} ${rule.handle} ${badge || ""}`.toLowerCase(),
            cells: [
                { text: key, kind: "mono", sortKey: key, badge },
                { text: verdict || "—", kind: verdict ? "action" : "text", sortKey: verdict },
                { text: rule.spec, kind: "mono", sortKey: rule.spec },
                { text: rule.handle, kind: "mono", sortKey: rule.handle.padStart(8, "0") },
            ],
            expandedDetails: [
                [_("Table"), `${rule.family} ${rule.table}`],
                [_("Chain"), rule.chain],
                [_("Handle"), rule.handle],
                [_("Expression"), rule.spec],
                ...(disabledReason ? [[_("Access"), disabledReason] as [string, string]] : []),
            ],
            deleteSpec: {
                kind: "nftables",
                family: rule.family,
                table: rule.table,
                chain: rule.chain,
                handle: rule.handle,
                value: rule.handle,
                description: cockpit.format(_("nftables rule #$0 in $1"), rule.handle, key),
                label: _("Delete"),
                disabled: !editable,
                disabledReason,
            },
        };
    });

    const categories = [...new Set(rules.map(r => `${r.family} ${r.table}/${r.chain}`))].map(key => ({
        value: key,
        label: key,
    }));

    return {
        kind: "ok",
        active: serviceManaged && inputFiltered,
        statusText,
        tone: inputFiltered && !readOnly && !unpersisted ? "success" : "warning",
        summary: cockpit.format(
            readOnly
                ? _("Rules (read-only): $0 total · $1 in active tables · $2 in dormant tables")
                : _("Rules: $0 total · $1 in active tables · $2 in dormant tables"),
            rules.length, rules.length - dormantRuleCount, dormantRuleCount
        ),
        policySummary,
        details: [
            [_("Rules"), String(rules.length)],
            [_("Default policies"), policySummary],
            [
                _("Chains"),
                chains
                    .map(c => `${c.family} ${c.table}/${c.name}${c.hook ? ` (${c.hook})` : ""}${c.foreign ? ` [${c.foreign}]` : ""}`)
                    .join(", ") || _("None"),
            ],
            ...(foreignNames.length ? [[_("External tables"), foreignNames.join(", ")] as [string, string]] : []),
            ...(dormantTables.size ? [[_("Dormant tables"), [...dormantTables].join(", ")] as [string, string]] : []),
            formatPersistDetail(finalPersist),
        ],
        notices,
        columns: [
            { title: _("Table / Chain"), header: true, sortable: true, width: 25 },
            { title: _("Verdict"), sortable: true, width: 15 },
            { title: _("Rule"), width: 50 },
            { title: _("Handle"), sortable: true, width: 10 },
        ],
        rows,
        categories,
        categoryFilterLabel: _("All chains"),
        chains: orderedChains.map(chain => {
            const chainName = `${chain.family} ${chain.table}/${chain.name}`;
            const label = chain.hook ? cockpit.format(_("$0 (hook $1)"), chainName, chain.hook) : chainName;
            return {
                value: chainName,
                label: dormantTables.has(`${chain.family} ${chain.table}`) ? cockpit.format(_("$0 (dormant)"), label) : label,
                family: (chain.family === "ip" || chain.family === "ip6" || chain.family === "inet" ? chain.family : "any"),
            };
        }),
        persist: finalPersist,
        readOnly,
        manager: foreignNames.length ? (foreignTables.values().next().value || "") : "",
        emptyText: _("No nftables rules configured."),
        serviceUnit: "nftables.service",
    };
}

// Summarize base-chain defaults only. A later chain can still drop traffic
// accepted by an earlier one. Individual rules also affect the verdict.
function inputDefault(chains: ParsedNftChain[], family: "ip" | "ip6"): "DROP" | "ACCEPT" | null {
    const applicable = chains.filter(chain => chain.family === "inet" || chain.family === family);
    if (applicable.some(chain => chain.policy === "drop"))
        return "DROP";
    if (applicable.length && applicable.every(chain => chain.policy === "accept"))
        return "ACCEPT";
    return null;
}

async function readNftablesPersistence(ctx: FirewallContext): Promise<FirewallPersistInfo> {
    const script = [
        "file=/etc/nftables.conf",
        "printf 'MECHANISM=%s\\n' nftables.service",
        "printf 'FILE=%s\\n' \"$file\"",
        "if ! command -v nft >/dev/null 2>&1; then printf 'SAVE=unsupported\\n';",
        "elif ! systemctl cat nftables.service >/dev/null 2>&1; then printf 'SAVE=unsupported\\n';",
        "elif [ ! -e \"$file\" ]; then printf 'SAVE=missing\\n';",
        "elif [ ! -r \"$file\" ]; then printf 'SAVE=unreadable\\n';",
        "else",
        "  current=$(nft list ruleset 2>/dev/null | grep -v '^#' | grep -v '^[[:space:]]*$')",
        "  saved=$(grep -v '^#' \"$file\" 2>/dev/null | grep -v '^[[:space:]]*$' | grep -v '^flush ruleset')",
        "  if [ -z \"$current\" ]; then printf 'SAVE=unknown\\n';",
        "  elif [ \"$current\" = \"$saved\" ]; then printf 'SAVE=saved\\n';",
        "  else printf 'SAVE=pending\\n'; fi",
        "fi",
        "if systemctl is-enabled nftables.service >/dev/null 2>&1; then printf 'BOOT=enabled\\n'; else printf 'BOOT=disabled\\n'; fi",
        "if [ -r \"$file\" ]; then",
        "  grep -qE '^[[:space:]]*flush[[:space:]]+ruleset' \"$file\" && printf 'FLUSH=ruleset\\n' || printf 'FLUSH=none\\n';",
        "  declared=$(grep -oE '^[[:space:]]*table[[:space:]]+[A-Za-z0-9_]+[[:space:]]+[A-Za-z0-9_-]+' \"$file\" 2>/dev/null | awk '{print $2\" \"$3}' | sort -u | tr '\\n' ',');",
        "  printf 'TABLES=%s\\n' \"$declared\";",
        "fi",
    ].join("\n");

    const result = await ctx.read(["sh", "-c", script]);
    return parsePersistenceReport(result.ok ? result.output : "", {
        mechanism: "nftables.service",
        file: "/etc/nftables.conf",
    });
}

export function buildNftablesPersistSteps(file: string) {
    const target = file || "/etc/nftables.conf";
    return [{
        args: ["sh", "-c", 'umask 077 && nft list ruleset > "$1" && systemctl enable nftables.service', "--", target],
        label: cockpit.format(_("Save nftables rules to $0"), target),
    }];
}

export const nftablesBackend: FirewallBackend = {
    id: "nftables",
    label: "nftables",
    toolId: "nftables",
    serviceUnit: "nftables.service",
    addRuleLabel: () => _("Add rule"),
    dialogTitle: () => _("Add nftables rule"),
    dialogHint: () => _("The rule is appended to the selected chain immediately. Use Save rules to persist into /etc/nftables.conf."),
    fields: ["chain", "action", "port", "protocol", "source"],
    actionOptions: [
        { value: "accept", label: "accept" },
        { value: "drop", label: "drop" },
        { value: "reject", label: "reject" },
    ],
    capabilities: ["addRule", "deleteRule", "persist"],

    async read(ctx) {
        const tool = ctx.tool("nftables");
        const [ruleset, persist] = await Promise.all([
            ctx.read([tool, "-a", "list", "ruleset"]),
            readNftablesPersistence(ctx),
        ]);

        if (!ruleset.ok) {
            if (isPermissionError(ruleset.output))
                return permissionResult("nftables", ruleset.output, ["nftables.service"], "nftables.service");
            return { kind: "error", message: ruleset.output, serviceUnit: "nftables.service" };
        }

        return parseNftablesRuleset(ruleset.output, persist);
    },

    buildAddRule(ctx, values) {
        const chain = parseNftablesChainValue(values.chain || "");
        const parsedPort = parsePortSpec(values.port || "");
        if (!chain || !parsedPort.valid)
            return null;

        const protocol = values.protocol || "tcp";
        const args = [ctx.tool("nftables"), "add", "rule", chain.family, chain.table, chain.name];
        const source = (values.source || "").trim();
        if (source) {
            const addrFamily = source.includes(":") ? "ip6" : "ip";
            args.push(addrFamily, "saddr", source);
        }
        args.push(protocol, "dport", parsedPort.dashForm, values.action);
        return {
            steps: [{
                args,
                label: cockpit.format(_("Add nftables rule to $0"), `${chain.family} ${chain.table}/${chain.name}`),
            }],
        };
    },

    buildDeleteRule(ctx, rule) {
        if (!rule.family || !rule.table || !rule.chain || !rule.handle)
            return null;
        return {
            steps: [{
                args: [
                    ctx.tool("nftables"),
                    "delete",
                    "rule",
                    rule.family,
                    rule.table,
                    rule.chain,
                    "handle",
                    String(rule.handle),
                ],
                label: cockpit.format(_("Delete nftables rule #$0"), rule.handle),
            }],
        };
    },

    quickActions(_ctx, persist) {
        const file = persist?.file || "/etc/nftables.conf";
        return {
            persist: {
                label: _("Save rules"),
                steps: buildNftablesPersistSteps(file),
                confirmTitle: _("Save nftables rules?"),
                confirmMessage: cockpit.format(
                    _("Write the current runtime ruleset to $0 and enable nftables.service at boot."),
                    file
                ),
                confirmLabel: _("Save rules"),
            },
        };
    },
};
