/* SPDX-License-Identifier: LGPL-2.1-or-later */

import cockpit from "cockpit";

import {
    isPermissionError,
    parsePortSpec,
    translateUnitState,
} from "./system";
import {
    permissionResult,
    type FirewallBackend,
    type FirewallNotice,
    type FirewallReadSuccess,
    type FirewallRuleRow,
} from "./firewall-types";

const _ = cockpit.gettext;

export interface ParsedUfwRule {
    number: string;
    to: string;
    action: string;
    direction: string;
    from: string;
    comment: string;
    isIpv6: boolean;
}

export function parseUfwNumberedLine(line: string): ParsedUfwRule | null {
    // Examples:
    // [ 1] 22/tcp                     ALLOW IN    Anywhere
    // [ 2] 80,443/tcp                 ALLOW IN    192.168.1.0/24            # web
    // [ 3] 22/tcp (v6)                ALLOW IN    Anywhere (v6)
    // [ 4] Anywhere                   DENY        203.0.113.5
    // [ 5] 53                         LIMIT IN    Anywhere                  # rate limit
    const numMatch = line.match(/^\[\s*(\d+)\]\s+(.+)$/);
    if (!numMatch)
        return null;

    const number = numMatch[1];
    let rest = numMatch[2];
    let comment = "";
    const commentMatch = rest.match(/\s+#\s*(.+)$/);
    if (commentMatch) {
        comment = commentMatch[1].trim();
        rest = rest.slice(0, commentMatch.index).trimEnd();
    }

    const actionMatch = rest.match(/^(.+?)\s{2,}(ALLOW|DENY|REJECT|LIMIT)(?:\s+(IN|OUT|FWD))?\s+(.+)$/i);
    if (!actionMatch)
        return null;

    const to = actionMatch[1].trim();
    const action = actionMatch[2].toUpperCase();
    const direction = (actionMatch[3] || "IN").toUpperCase();
    const from = actionMatch[4].trim();
    const isIpv6 = /\(v6\)/i.test(to) || /\(v6\)/i.test(from);

    return { number, to, action, direction, from, comment, isIpv6 };
}

export function parseUfwStatus(numberedOutput: string, verboseOutput: string): FirewallReadSuccess {
    const rules: ParsedUfwRule[] = [];
    String(numberedOutput || "").split(/\r?\n/).forEach(line => {
        const parsed = parseUfwNumberedLine(line);
        if (parsed)
            rules.push(parsed);
    });

    const sourceText = verboseOutput || numberedOutput || "";
    const status = sourceText.match(/Status:\s*(.+)/i)?.[1]?.trim() || "unknown";
    const defaults = sourceText.match(/Default:\s*(.+)/i)?.[1]?.trim() || "";
    const logging = sourceText.match(/Logging:\s*(.+)/i)?.[1]?.trim() || "";
    const isActive = status.toLowerCase() === "active";

    const notices: FirewallNotice[] = [];
    if (!isActive) {
        notices.push({
            id: "ufw-inactive",
            variant: "warning",
            title: _("UFW is currently disabled."),
            detail: _("No UFW rules are actively filtering traffic until the firewall is enabled."),
        });
    } else if (/allow\s*\(incoming\)/i.test(defaults)) {
        notices.push({
            id: "ufw-default-allow",
            variant: "warning",
            title: _("Incoming traffic is allowed by default."),
            detail: _("The default incoming policy is set to allow."),
        });
    }

    const actionsSeen = [...new Set(rules.map(r => r.action))];
    const rows: FirewallRuleRow[] = rules.map(rule => ({
        id: `ufw-${rule.number}`,
        category: rule.action,
        filterText: `${rule.number} ${rule.to} ${rule.action} ${rule.direction} ${rule.from} ${rule.comment}`.toLowerCase(),
        cells: [
            { text: rule.number, kind: "mono", sortKey: rule.number.padStart(6, "0") },
            { text: rule.to, kind: "mono", sortKey: rule.to },
            { text: rule.action, kind: "action", sortKey: rule.action },
            { text: rule.direction, kind: "text", sortKey: rule.direction },
            { text: rule.from, kind: "mono", sortKey: rule.from },
        ],
        expandedDetails: rule.comment
            ? [
                [_("Comment"), rule.comment],
                [_("IP family"), rule.isIpv6 ? "IPv6" : "IPv4"],
            ]
            : undefined,
        deleteSpec: {
            kind: "ufw",
            value: rule.number,
            description: cockpit.format(_("UFW rule #$0 ($1 $2)"), rule.number, rule.action, rule.to),
            label: _("Delete"),
        },
    }));

    return {
        kind: "ok",
        active: isActive,
        statusText: isActive ? _("Active") : translateUnitState(status),
        tone: isActive ? "success" : "warning",
        summary: isActive
            ? cockpit.format(
                cockpit.ngettext("UFW is active with $0 rule.", "UFW is active with $0 rules.", rules.length),
                rules.length
            )
            : _("UFW is disabled."),
        policySummary: defaults || _("Not available"),
        details: [
            [_("Status"), isActive ? _("Active") : translateUnitState(status)],
            ...(defaults ? [[_("Default policy"), defaults] as [string, string]] : []),
            ...(logging ? [[_("Logging"), logging] as [string, string]] : []),
            [_("Rules"), String(rules.length)],
            [_("Persistence"), _("Managed by UFW (/etc/ufw)")],
        ],
        notices,
        columns: [
            { title: _("#"), header: true, sortable: true, width: 10 },
            { title: _("To"), sortable: true, width: 30 },
            { title: _("Action"), sortable: true, width: 15 },
            { title: _("Direction"), sortable: true, width: 15 },
            { title: _("From"), sortable: true, width: 30 },
        ],
        rows,
        categories: actionsSeen.map(action => ({ value: action, label: action })),
        categoryFilterLabel: _("All actions"),
        chains: [],
        persist: { state: "managed", mechanism: "ufw", file: "/etc/ufw" },
        readOnly: false,
        manager: "",
        emptyText: isActive ? _("No UFW rules configured.") : _("Enable UFW to view and manage active rules."),
        serviceUnit: "ufw.service",
    };
}

export const ufwBackend: FirewallBackend = {
    id: "ufw",
    label: "UFW",
    toolId: "ufw",
    serviceUnit: "ufw.service",
    addRuleLabel: () => _("Add rule"),
    dialogTitle: () => _("Add UFW rule"),
    dialogHint: () => _("Rules take effect immediately and are saved automatically by UFW."),
    fields: ["action", "direction", "port", "protocol", "source", "comment"],
    actionOptions: [
        { value: "allow", label: "allow" },
        { value: "deny", label: "deny" },
        { value: "reject", label: "reject" },
        { value: "limit", label: "limit" },
    ],
    capabilities: ["enable", "disable", "reload", "addRule", "deleteRule"],

    async read(ctx) {
        const ufw = ctx.tool("ufw");
        const [verbose, numbered] = await Promise.all([
            ctx.read([ufw, "status", "verbose"]),
            ctx.read([ufw, "status", "numbered"]),
        ]);

        if (!verbose.ok && !numbered.ok) {
            if (isPermissionError(numbered.output) || isPermissionError(verbose.output))
                return permissionResult("UFW", numbered.output || verbose.output, ["ufw.service"], "ufw.service");
            return { kind: "error", message: numbered.output || verbose.output, serviceUnit: "ufw.service" };
        }

        return parseUfwStatus(numbered.output, verbose.output);
    },

    buildAddRule(ctx, values) {
        const ufw = ctx.tool("ufw");
        const parsedPort = parsePortSpec(values.port || "");
        if (!parsedPort.valid)
            return null;

        const proto = values.protocol && values.protocol !== "any" ? values.protocol : "";
        const direction = values.direction === "out" ? "out" : "in";
        const source = (values.source || "").trim();
        const comment = (values.comment || "").trim();

        const args: string[] = [ufw, values.action];
        if (direction === "out")
            args.push("out");

        if (source) {
            args.push("from", source, "to", "any", "port", parsedPort.colonForm);
            if (proto)
                args.push("proto", proto);
        } else if (proto) {
            args.push(`${parsedPort.colonForm}/${proto}`);
        } else if (parsedPort.isRange) {
            // UFW requires explicit protocol for port ranges; default to tcp if user picked any
            args.push(`${parsedPort.colonForm}/tcp`);
        } else {
            args.push(parsedPort.colonForm);
        }

        if (comment)
            args.push("comment", comment);

        const labelTarget = proto ? `${parsedPort.colonForm}/${proto}` : parsedPort.colonForm;
        return {
            steps: [{ args, label: cockpit.format(_("UFW $0 $1"), values.action, labelTarget) }],
        };
    },

    buildDeleteRule(ctx, rule) {
        return {
            steps: [{
                args: [ctx.tool("ufw"), "--force", "delete", rule.value],
                label: cockpit.format(_("Delete UFW rule #$0"), rule.value),
            }],
        };
    },

    quickActions(ctx) {
        const ufw = ctx.tool("ufw");
        return {
            enable: {
                label: _("Enable UFW"),
                steps: [{ args: [ufw, "--force", "enable"], label: _("Enable UFW") }],
                confirmTitle: _("Enable UFW firewall?"),
                confirmMessage: _("Enabling UFW immediately applies its rules. Make sure your SSH and Cockpit web console ports are allowed before enabling to avoid losing remote access."),
                confirmLabel: _("Enable"),
            },
            disable: {
                label: _("Disable UFW"),
                steps: [{ args: [ufw, "disable"], label: _("Disable UFW") }],
                confirmTitle: _("Disable UFW firewall?"),
                confirmMessage: _("Disabling UFW stops all UFW packet filtering immediately. Inbound traffic will no longer be blocked by UFW."),
                confirmLabel: _("Disable"),
                danger: true,
            },
            reload: {
                label: _("Reload UFW"),
                steps: [{ args: [ufw, "reload"], label: _("Reload UFW") }],
            },
        };
    },
};
