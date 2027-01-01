/* SPDX-License-Identifier: LGPL-2.1-or-later */

import cockpit from "cockpit";

const _ = cockpit.gettext;

export const SYSTEM_COMMAND_PATH = "/usr/local/sbin:/usr/local/bin:/usr/sbin:/usr/bin:/sbin:/bin";

export type ToolId = "ufw" | "iptables" | "nftables" | "firewalld" | "fail2ban";

export interface ToolDefinition {
    id: ToolId;
    label: string;
    command: string;
    commands: string[];
    paths: string[];
    packages: string[];
    packageCandidates: string[][];
    serviceUnit?: string;
    installDescription: () => string;
}

export const REQUIRED_TOOLS: Record<ToolId, ToolDefinition> = {
    ufw: {
        id: "ufw",
        label: "UFW",
        command: "ufw",
        commands: ["ufw"],
        paths: ["/usr/sbin/ufw", "/sbin/ufw"],
        packages: ["ufw"],
        packageCandidates: [["ufw"]],
        serviceUnit: "ufw.service",
        installDescription: () => _("Install UFW to view and manage Uncomplicated Firewall rules."),
    },
    iptables: {
        id: "iptables",
        label: "iptables",
        command: "iptables",
        commands: ["iptables", "iptables-nft", "iptables-legacy"],
        paths: [
            "/usr/sbin/iptables",
            "/sbin/iptables",
            "/usr/bin/iptables",
            "/usr/sbin/iptables-nft",
            "/usr/sbin/iptables-legacy",
        ],
        packages: ["iptables"],
        packageCandidates: [["iptables"], ["iptables-nft"], ["iptables-services"]],
        serviceUnit: "iptables.service",
        installDescription: () => _("Install iptables to inspect and manage netfilter chains and rules."),
    },
    nftables: {
        id: "nftables",
        label: "nftables",
        command: "nft",
        commands: ["nft"],
        paths: ["/usr/sbin/nft", "/sbin/nft", "/usr/bin/nft", "/bin/nft"],
        packages: ["nftables"],
        packageCandidates: [["nftables"]],
        serviceUnit: "nftables.service",
        installDescription: () => _("Install nftables to view and manage nftables tables, chains, and rules."),
    },
    firewalld: {
        id: "firewalld",
        label: "firewalld",
        command: "firewall-cmd",
        commands: ["firewall-cmd"],
        paths: ["/usr/bin/firewall-cmd", "/usr/sbin/firewall-cmd", "/bin/firewall-cmd", "/sbin/firewall-cmd"],
        packages: ["firewalld"],
        packageCandidates: [["firewalld"]],
        serviceUnit: "firewalld.service",
        installDescription: () => _("Install firewalld to manage zones, services, ports, and rich rules."),
    },
    fail2ban: {
        id: "fail2ban",
        label: "Fail2Ban",
        command: "fail2ban-client",
        commands: ["fail2ban-client"],
        paths: ["/usr/bin/fail2ban-client", "/usr/sbin/fail2ban-client"],
        packages: ["fail2ban"],
        packageCandidates: [["fail2ban"], ["fail2ban-server"]],
        serviceUnit: "fail2ban.service",
        installDescription: () => _("Install Fail2Ban to monitor jails and manage banned IP addresses."),
    },
};

export interface CommandResult {
    ok: boolean;
    output: string;
}

export interface CommandStep {
    args: string[];
    label: string;
}

const toolInstalledCache: Record<ToolId, boolean | null> = {
    ufw: null,
    iptables: null,
    nftables: null,
    firewalld: null,
    fail2ban: null,
};

const toolCommandCache: Record<ToolId, string> = {
    ufw: "ufw",
    iptables: "iptables",
    nftables: "nft",
    firewalld: "firewall-cmd",
    fail2ban: "fail2ban-client",
};

const PERMISSION_ERROR_PATTERN =
    /permission denied|must be root|not permitted|access denied|authentication is required|you must be root|operation not permitted|authorization failed|not authorized/i;

export function isPermissionError(text: unknown): boolean {
    return PERMISSION_ERROR_PATTERN.test(String(text || ""));
}

export function formatError(error: unknown): string {
    if (typeof error === "string")
        return error;

    if (error && typeof error === "object") {
        const err = error as { message?: string; problem?: string; exit_status?: number };
        if (err.message)
            return err.message;
        if (err.problem) {
            const problemText = typeof cockpit.message === "function"
                ? cockpit.message(err.problem)
                : err.problem;
            return err.exit_status
                ? cockpit.format(_("$0 (exit $1)"), problemText, err.exit_status)
                : problemText;
        }
    }

    try {
        return JSON.stringify(error);
    } catch {
        return _("Command execution failed.");
    }
}

export function summarizeOutput(text: unknown, ok = true): string {
    const lines = String(text || "")
        .split(/\r?\n/)
        .map(line => line.trim())
        .filter(Boolean);

    if (!lines.length)
        return ok ? _("Command completed.") : _("Command execution failed.");

    const combined = lines.join(" ");
    if (/permission denied to socket/i.test(combined))
        return _("Administrative access is required to communicate with the Fail2Ban socket.");
    if (/you must be root|must be root/i.test(combined))
        return _("Administrative access is required for this operation.");
    if (/not found|command not found|no such file/i.test(combined))
        return _("The required command or component was not found on this host.");

    return lines[0];
}

export function normalizeWhitespace(value: unknown): string {
    return String(value || "").replace(/\s+/g, " ").trim();
}

export function parseSystemdShow(output: string): Record<string, string> {
    const values: Record<string, string> = {};
    String(output || "").split(/\r?\n/).forEach(line => {
        const index = line.indexOf("=");
        if (index > 0)
            values[line.slice(0, index)] = line.slice(index + 1).trim();
    });
    return values;
}

export function translateUnitState(value: string): string {
    const normalized = String(value || "").trim().toLowerCase();
    switch (normalized) {
    case "active":
    case "running":
        return _("Running");
    case "reloading":
        return _("Reloading");
    case "activating":
    case "starting":
        return _("Starting");
    case "deactivating":
    case "stopping":
        return _("Stopping");
    case "inactive":
    case "stopped":
        return _("Not running");
    case "failed":
        return _("Failed");
    case "enabled":
    case "enabled-runtime":
        return _("Enabled");
    case "disabled":
        return _("Disabled");
    case "static":
        return _("Static");
    case "masked":
    case "masked-runtime":
        return _("Masked");
    case "loaded":
        return _("Loaded");
    case "unknown":
        return _("Unknown");
    default:
        return value || _("Unknown");
    }
}

export function spawnCommand(args: string[], superuser?: "try" | "require"): Promise<string> {
    return cockpit.spawn(args, {
        err: "out",
        environ: [`PATH=${SYSTEM_COMMAND_PATH}`, "LC_ALL=C"],
        ...(superuser ? { superuser } : {}),
    }).then(output => String(output || "").trim());
}

export function runPrivileged(args: string[]): Promise<string> {
    return spawnCommand(args, "require");
}

export function capturePrivileged(args: string[]): Promise<CommandResult> {
    return runPrivileged(args)
        .then(output => ({ ok: true, output }))
        .catch(error => ({ ok: false, output: formatError(error) }));
}

export function captureRead(args: string[]): Promise<CommandResult> {
    return spawnCommand(args, "try")
        .then(output => ({ ok: true, output }))
        .catch(error => ({ ok: false, output: formatError(error) }));
}

export function captureUnprivileged(args: string[]): Promise<CommandResult> {
    return spawnCommand(args)
        .then(output => ({ ok: true, output }))
        .catch(error => ({ ok: false, output: formatError(error) }));
}

export async function executeCommandSteps(steps: CommandStep[]): Promise<CommandResult> {
    const outputs: string[] = [];
    for (const step of steps) {
        const result = await capturePrivileged(step.args);
        if (result.output)
            outputs.push(result.output);
        if (!result.ok) {
            return {
                ok: false,
                output: result.output || cockpit.format(_("$0 failed."), step.label),
            };
        }
    }
    return { ok: true, output: outputs.join("\n") };
}

export function getToolCommand(toolId: ToolId): string {
    return toolCommandCache[toolId] || REQUIRED_TOOLS[toolId].command;
}

export function getCachedToolInstalled(toolId: ToolId): boolean | null {
    return toolInstalledCache[toolId];
}

export async function checkToolInstalled(toolId: ToolId, force = false): Promise<boolean> {
    const tool = REQUIRED_TOOLS[toolId];
    if (!force && toolInstalledCache[toolId] !== null)
        return Boolean(toolInstalledCache[toolId]);

    // Decide by printed path rather than exit status; avoid login shells leaking profile noise.
    const script = [
        `PATH=${SYSTEM_COMMAND_PATH}`,
        ...tool.commands.map(cmd => `command -v ${cmd} 2>/dev/null && exit 0`),
        ...tool.paths.map(p => `[ -x ${p} ] && echo ${p} && exit 0`),
        "exit 0",
    ].join("\n");

    const result = await captureUnprivileged(["sh", "-c", script]);
    const found = result.ok
        ? (result.output.split(/\r?\n/).map(line => line.trim()).find(Boolean) || "")
        : "";
    toolInstalledCache[toolId] = Boolean(found);
    if (found)
        toolCommandCache[toolId] = found;
    return Boolean(found);
}

export interface ParsedPortSpec {
    valid: boolean;
    start?: number;
    end?: number;
    isRange: boolean;
    colonForm: string;
    dashForm: string;
    error?: string;
}

export function parsePortSpec(raw: string): ParsedPortSpec {
    const trimmed = raw.trim();
    if (!trimmed) {
        return {
            valid: false,
            isRange: false,
            colonForm: "",
            dashForm: "",
            error: _("Port is required."),
        };
    }

    const match = trimmed.match(/^(\d+)(?:([:-])(\d+))?$/);
    if (!match) {
        return {
            valid: false,
            isRange: false,
            colonForm: "",
            dashForm: "",
            error: _("Enter a port number (e.g. 22) or range (e.g. 8000-8080 or 8000:8080)."),
        };
    }

    const start = Number(match[1]);
    const hasEnd = match[3] !== undefined;
    const end = hasEnd ? Number(match[3]) : start;

    if (!Number.isInteger(start) || start < 1 || start > 65535 || !Number.isInteger(end) || end < 1 || end > 65535) {
        return {
            valid: false,
            isRange: hasEnd,
            colonForm: "",
            dashForm: "",
            error: _("Port numbers must be between 1 and 65535."),
        };
    }

    if (hasEnd && start >= end) {
        return {
            valid: false,
            isRange: true,
            colonForm: "",
            dashForm: "",
            error: _("Range start port must be smaller than end port."),
        };
    }

    return {
        valid: true,
        start,
        end,
        isRange: hasEnd,
        colonForm: hasEnd ? `${start}:${end}` : String(start),
        dashForm: hasEnd ? `${start}-${end}` : String(start),
    };
}

export interface ParsedSourceAddress {
    valid: boolean;
    family?: "ipv4" | "ipv6";
    normalized: string;
    error?: string;
}

function isValidIpv4(ip: string): boolean {
    const parts = ip.split(".");
    if (parts.length !== 4)
        return false;
    return parts.every(part => /^\d{1,3}$/.test(part) && Number(part) >= 0 && Number(part) <= 255);
}

function isValidIpv6(ip: string): boolean {
    if (!ip.includes(":") || ip.includes(":::") || !/^[0-9a-fA-F:]+$/.test(ip))
        return false;
    const halves = ip.split("::");
    if (halves.length > 2)
        return false;
    const left = halves[0] ? halves[0].split(":") : [];
    const right = halves[1] ? halves[1].split(":") : [];
    const all = [...left, ...right];
    if (all.some(group => !/^[0-9a-fA-F]{1,4}$/.test(group)))
        return false;
    if (halves.length === 1)
        return left.length === 8;
    return left.length + right.length < 8;
}

export function validateSourceAddress(
    raw: string,
    expectedFamily: "any" | "ipv4" | "ipv6" = "any",
    allowCidr = true
): ParsedSourceAddress {
    const trimmed = raw.trim();
    if (!trimmed)
        return { valid: true, normalized: "" };

    const slashIndex = trimmed.indexOf("/");
    const ip = slashIndex >= 0 ? trimmed.slice(0, slashIndex) : trimmed;
    const prefixStr = slashIndex >= 0 ? trimmed.slice(slashIndex + 1) : null;

    if (prefixStr !== null && !allowCidr) {
        return {
            valid: false,
            normalized: trimmed,
            error: _("Enter a single IPv4 or IPv6 address without a CIDR prefix."),
        };
    }

    let family: "ipv4" | "ipv6" | undefined;
    if (isValidIpv4(ip))
        family = "ipv4";
    else if (isValidIpv6(ip))
        family = "ipv6";

    if (!family) {
        return {
            valid: false,
            normalized: trimmed,
            error: allowCidr
                ? _("Enter a valid IP address or CIDR range (e.g. 192.0.2.10 or 192.0.2.0/24).")
                : _("Enter a valid IPv4 or IPv6 address."),
        };
    }

    if (expectedFamily !== "any" && family !== expectedFamily) {
        return {
            valid: false,
            family,
            normalized: trimmed,
            error: expectedFamily === "ipv4"
                ? _("This chain requires an IPv4 address or CIDR range.")
                : _("This chain requires an IPv6 address or CIDR range."),
        };
    }

    if (prefixStr !== null) {
        const maxPrefix = family === "ipv4" ? 32 : 128;
        if (!/^\d{1,3}$/.test(prefixStr) || Number(prefixStr) < 0 || Number(prefixStr) > maxPrefix) {
            return {
                valid: false,
                family,
                normalized: trimmed,
                error: cockpit.format(_("CIDR prefix must be between 0 and $0."), maxPrefix),
            };
        }
    }

    return { valid: true, family, normalized: trimmed };
}

export async function resolveServiceUnit(candidates: string[], fallback: string): Promise<string> {
    for (const candidate of candidates) {
        const result = await captureRead(["systemctl", "show", candidate, "--property=LoadState", "--value"]);
        if (result.ok && result.output.trim() && result.output.trim() !== "not-found")
            return candidate;
    }
    return fallback;
}
