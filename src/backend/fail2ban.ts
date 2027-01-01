/* SPDX-License-Identifier: LGPL-2.1-or-later */

import cockpit from "cockpit";

import {
    capturePrivileged,
    captureRead,
    checkToolInstalled,
    getToolCommand,
    isPermissionError,
    resolveServiceUnit,
    summarizeOutput,
    type CommandResult,
} from "./system";

const _ = cockpit.gettext;

const FAIL2BAN_SERVICE_CANDIDATES = ["fail2ban.service", "fail2ban-server.service"];

export interface Fail2BanJailInfo {
    name: string;
    currentlyFailed: number;
    totalFailed: number;
    currentlyBanned: number;
    totalBanned: number;
    fileList: string[];
    bannedIps: string[];
    banTime?: string;
    findTime?: string;
    maxRetry?: string;
    error?: string;
}

export interface Fail2BanStatusResult {
    kind: "ok" | "permission" | "stopped" | "error";
    jailNames: string[];
    jails: Fail2BanJailInfo[];
    totalCurrentlyBanned: number;
    totalBanned: number;
    message?: string;
}

export function parseFail2BanStatusOutput(output: string): { jailCount: number; jailNames: string[] } {
    const jailCountMatch = output.match(/Number of jail:\s*(\d+)/i);
    const jailListMatch = output.match(/Jail list:\s*(.+)/i);
    const jailNames = jailListMatch
        ? jailListMatch[1].split(",").map(item => item.trim()).filter(Boolean)
        : [];
    const jailCount = jailCountMatch ? Number(jailCountMatch[1]) : jailNames.length;
    return { jailCount, jailNames };
}

export function parseFail2BanJailOutput(output: string, fallbackName: string): Fail2BanJailInfo {
    const detailMap: Record<string, string> = {};
    String(output || "").split(/\r?\n/).forEach(line => {
        const cleaned = line.replace(/^[\s|`-]+/, "").trim();
        const index = cleaned.indexOf(":");
        if (index <= 0)
            return;
        const key = cleaned.slice(0, index).trim();
        const value = cleaned.slice(index + 1).trim();
        if (key)
            detailMap[key] = value;
    });

    const name = output.match(/Status for the jail:\s*(.+)/i)?.[1]?.trim() || fallbackName;
    const bannedIps = (detailMap["Banned IP list"] || "")
        .split(/\s+/)
        .map(item => item.trim())
        .filter(Boolean);
    const fileList = (detailMap["File list"] || "")
        .split(/\s+/)
        .map(item => item.trim())
        .filter(Boolean);

    const toInt = (val?: string) => {
        const num = Number.parseInt(val || "0", 10);
        return Number.isFinite(num) ? num : 0;
    };

    return {
        name,
        currentlyFailed: toInt(detailMap["Currently failed"]),
        totalFailed: toInt(detailMap["Total failed"]),
        currentlyBanned: toInt(detailMap["Currently banned"]),
        totalBanned: toInt(detailMap["Total banned"]),
        fileList,
        bannedIps,
    };
}

export function formatDurationSeconds(raw: string): string {
    const trimmed = raw.trim();
    if (!trimmed)
        return "";
    if (!/^-?\d+$/.test(trimmed))
        return trimmed;
    const seconds = Number(trimmed);
    if (seconds < 0)
        return _("Permanent");
    if (seconds === 0)
        return cockpit.format(cockpit.ngettext("$0 second", "$0 seconds", 0), 0);
    if (seconds % 86400 === 0) {
        const days = seconds / 86400;
        return cockpit.format(cockpit.ngettext("$0 day", "$0 days", days), days);
    }
    if (seconds % 3600 === 0) {
        const hours = seconds / 3600;
        return cockpit.format(cockpit.ngettext("$0 hour", "$0 hours", hours), hours);
    }
    if (seconds % 60 === 0) {
        const minutes = seconds / 60;
        return cockpit.format(cockpit.ngettext("$0 minute", "$0 minutes", minutes), minutes);
    }
    return cockpit.format(cockpit.ngettext("$0 second", "$0 seconds", seconds), seconds);
}

export async function resolveFail2BanService(): Promise<string> {
    return resolveServiceUnit(FAIL2BAN_SERVICE_CANDIDATES, "fail2ban.service");
}

export async function isFail2BanInstalled(force = false): Promise<boolean> {
    return checkToolInstalled("fail2ban", force);
}

async function fetchJailDetails(tool: string, jailName: string): Promise<Fail2BanJailInfo> {
    const [statusResult, banTimeResult, findTimeResult, maxRetryResult] = await Promise.all([
        captureRead([tool, "status", jailName]),
        captureRead([tool, "get", jailName, "bantime"]),
        captureRead([tool, "get", jailName, "findtime"]),
        captureRead([tool, "get", jailName, "maxretry"]),
    ]);

    if (!statusResult.ok) {
        return {
            name: jailName,
            currentlyFailed: 0,
            totalFailed: 0,
            currentlyBanned: 0,
            totalBanned: 0,
            fileList: [],
            bannedIps: [],
            error: summarizeOutput(statusResult.output, false),
        };
    }

    const parsed = parseFail2BanJailOutput(statusResult.output, jailName);
    if (banTimeResult.ok && banTimeResult.output)
        parsed.banTime = formatDurationSeconds(banTimeResult.output.split(/\r?\n/)[0] || "");
    if (findTimeResult.ok && findTimeResult.output)
        parsed.findTime = formatDurationSeconds(findTimeResult.output.split(/\r?\n/)[0] || "");
    if (maxRetryResult.ok && maxRetryResult.output)
        parsed.maxRetry = (maxRetryResult.output.split(/\r?\n/)[0] || "").trim();

    return parsed;
}

export async function readFail2BanStatus(): Promise<Fail2BanStatusResult> {
    const tool = getToolCommand("fail2ban");
    const statusResult = await captureRead([tool, "status"]);

    if (!statusResult.ok) {
        if (isPermissionError(statusResult.output)) {
            return {
                kind: "permission",
                jailNames: [],
                jails: [],
                totalCurrentlyBanned: 0,
                totalBanned: 0,
                message: _("Administrative access is required to communicate with the Fail2Ban socket."),
            };
        }

        if (/failed to access socket|is fail2ban running|connection refused|no such file/i.test(statusResult.output)) {
            return {
                kind: "stopped",
                jailNames: [],
                jails: [],
                totalCurrentlyBanned: 0,
                totalBanned: 0,
                message: _("Fail2Ban daemon is not running."),
            };
        }

        return {
            kind: "error",
            jailNames: [],
            jails: [],
            totalCurrentlyBanned: 0,
            totalBanned: 0,
            message: summarizeOutput(statusResult.output, false),
        };
    }

    const { jailNames } = parseFail2BanStatusOutput(statusResult.output);
    const jails = await Promise.all(jailNames.map(name => fetchJailDetails(tool, name)));

    const totalCurrentlyBanned = jails.reduce((sum, jail) => sum + jail.currentlyBanned, 0);
    const totalBanned = jails.reduce((sum, jail) => sum + jail.totalBanned, 0);

    return {
        kind: "ok",
        jailNames,
        jails,
        totalCurrentlyBanned,
        totalBanned,
    };
}

export function reloadFail2Ban(): Promise<CommandResult> {
    return capturePrivileged([getToolCommand("fail2ban"), "reload"]);
}

export function reloadFail2BanJail(jail: string): Promise<CommandResult> {
    return capturePrivileged([getToolCommand("fail2ban"), "reload", jail]);
}

export function banIpInJail(jail: string, ip: string): Promise<CommandResult> {
    return capturePrivileged([getToolCommand("fail2ban"), "set", jail, "banip", ip]);
}

export function unbanIpInJail(jail: string, ip: string): Promise<CommandResult> {
    return capturePrivileged([getToolCommand("fail2ban"), "set", jail, "unbanip", ip]);
}

export async function unbanAllInJail(jail: string, bannedIps: string[]): Promise<CommandResult> {
    const tool = getToolCommand("fail2ban");
    const bulk = await capturePrivileged([tool, "set", jail, "unbanip", "--all"]);
    if (bulk.ok)
        return bulk;

    // Fallback for older Fail2Ban versions that do not support `unbanip --all`
    if (!bannedIps.length)
        return bulk;

    for (const ip of bannedIps) {
        const res = await capturePrivileged([tool, "set", jail, "unbanip", ip]);
        if (!res.ok)
            return res;
    }
    return { ok: true, output: "" };
}
