/* SPDX-License-Identifier: LGPL-2.1-or-later */

import cockpit from "cockpit";

import { normalizeWhitespace } from "./system";

const _ = cockpit.gettext;

export type SecurityLogSourceId = "all" | "ufw" | "iptables" | "firewalld" | "fail2ban";
export type SecurityLogPriority = "debug" | "info" | "notice" | "warning" | "err" | "crit" | "alert" | "emerg";

export interface SecurityLogSource {
    id: SecurityLogSourceId;
    label: () => string;
    units: string[];
    kernelScope?: "firewall" | "ufw" | "iptables";
}

export const SECURITY_LOG_SOURCES: SecurityLogSource[] = [
    {
        id: "all",
        label: () => _("All services"),
        units: [
            "ufw.service",
            "iptables.service",
            "ip6tables.service",
            "netfilter-persistent.service",
            "nftables.service",
            "firewalld.service",
            "fail2ban.service",
            "fail2ban-server.service",
        ],
        kernelScope: "firewall",
    },
    {
        id: "ufw",
        label: () => "UFW",
        units: ["ufw.service"],
        kernelScope: "ufw",
    },
    {
        id: "iptables",
        label: () => "iptables / nftables",
        units: ["iptables.service", "ip6tables.service", "netfilter-persistent.service", "nftables.service"],
        kernelScope: "iptables",
    },
    {
        id: "firewalld",
        label: () => "firewalld",
        units: ["firewalld.service"],
    },
    {
        id: "fail2ban",
        label: () => "Fail2Ban",
        units: ["fail2ban.service", "fail2ban-server.service"],
    },
];

export const SECURITY_LOG_PRIORITIES: Array<{ value: SecurityLogPriority; label: () => string }> = [
    { value: "emerg", label: () => _("Only emergency") },
    { value: "alert", label: () => _("Alert and above") },
    { value: "crit", label: () => _("Critical and above") },
    { value: "err", label: () => _("Error and above") },
    { value: "warning", label: () => _("Warning and above") },
    { value: "notice", label: () => _("Notice and above") },
    { value: "info", label: () => _("Info and above") },
    { value: "debug", label: () => _("Debug and above") },
];

export interface JournalEntry {
    __CURSOR?: string;
    __REALTIME_TIMESTAMP?: string | number;
    _BOOT_ID?: string;
    _SYSTEMD_UNIT?: string;
    _TRANSPORT?: string;
    SYSLOG_IDENTIFIER?: string;
    _COMM?: string;
    PRIORITY?: string | number;
    MESSAGE?: string | number[];
}

export function getSecurityLogSource(id: SecurityLogSourceId): SecurityLogSource {
    return SECURITY_LOG_SOURCES.find(source => source.id === id) || SECURITY_LOG_SOURCES[0];
}

export function buildJournalMatches(source: SecurityLogSource): string[] {
    const matches: string[] = [];
    source.units.forEach(unit => {
        if (matches.length)
            matches.push("+");
        matches.push(`_SYSTEMD_UNIT=${unit}`);
    });
    if (source.kernelScope) {
        if (matches.length)
            matches.push("+");
        matches.push("_TRANSPORT=kernel");
    }
    return matches;
}

export function getSystemLogsSearchOptions(
    source: SecurityLogSource,
    priority: SecurityLogPriority = "debug"
): Record<string, string> {
    const options: Record<string, string> = { prio: priority };
    if (source.units.length)
        options._SYSTEMD_UNIT = source.units.join(",");
    if (source.kernelScope)
        options._TRANSPORT = "kernel";
    return options;
}

export function getSystemLogsUrl(
    source: SecurityLogSource,
    priority: SecurityLogPriority = "debug"
): string {
    const params = new URLSearchParams(getSystemLogsSearchOptions(source, priority));
    return `/system/logs/#/?${params.toString()}`;
}

export function isKernelJournalEntry(entry: JournalEntry): boolean {
    return entry._TRANSPORT === "kernel" || entry.SYSLOG_IDENTIFIER === "kernel" || entry._COMM === "kernel";
}

export function extractJournalMessage(entry: JournalEntry): string {
    const raw = entry.MESSAGE;
    if (typeof raw === "string")
        return raw.trim();
    if (Array.isArray(raw) && raw.length <= 1000)
        return new TextDecoder().decode(new Uint8Array(raw)).trim();
    return "";
}

export function isUfwKernelMessage(message: string): boolean {
    return /\bUFW\b|\[UFW\s+/i.test(message);
}

export function isFirewallKernelMessage(message: string): boolean {
    const normalized = normalizeWhitespace(message);
    return (
        isUfwKernelMessage(normalized) ||
        /\b(?:IN|OUT|MAC|SRC|DST|LEN|TOS|PREC|TTL|ID|PROTO|SPT|DPT|WINDOW|RES|UID|GID)=/i.test(normalized) ||
        /\b(?:iptables|ip6tables|nftables|netfilter)\b/i.test(normalized)
    );
}

export function entryMatchesSecurityLogSource(entry: JournalEntry, source: SecurityLogSource): boolean {
    if (entry._SYSTEMD_UNIT && source.units.includes(entry._SYSTEMD_UNIT))
        return true;

    if (!source.kernelScope || !isKernelJournalEntry(entry))
        return false;

    const message = extractJournalMessage(entry);
    if (source.kernelScope === "ufw")
        return isUfwKernelMessage(message);
    if (source.kernelScope === "iptables")
        return isFirewallKernelMessage(message) && !isUfwKernelMessage(message);

    return isFirewallKernelMessage(message);
}
