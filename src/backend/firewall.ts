/* SPDX-License-Identifier: LGPL-2.1-or-later */

import {
    captureRead,
    checkToolInstalled,
    getToolCommand,
} from "./system";
import type {
    FirewallBackend,
    FirewallBackendId,
    FirewallContext,
} from "./firewall-types";
import { ufwBackend } from "./firewall-ufw";
import { iptablesBackend } from "./firewall-iptables";
import { nftablesBackend } from "./firewall-nftables";
import { firewalldBackend } from "./firewall-firewalld";

export * from "./firewall-types";

export const FIREWALL_BACKEND_ORDER: FirewallBackendId[] = ["firewalld", "ufw", "nftables", "iptables"];
const FIREWALL_BACKEND_STORAGE_KEY = "cockpit-security:firewall-backend";

export const FIREWALL_CONTEXT: FirewallContext = {
    read: captureRead,
    tool: getToolCommand,
};

export const FIREWALL_BACKENDS: Record<FirewallBackendId, FirewallBackend> = {
    ufw: ufwBackend,
    iptables: iptablesBackend,
    nftables: nftablesBackend,
    firewalld: firewalldBackend,
};

export function getFirewallBackend(id: FirewallBackendId): FirewallBackend {
    return FIREWALL_BACKENDS[id] || FIREWALL_BACKENDS.ufw;
}

export function readRememberedFirewallBackend(): FirewallBackendId | "" {
    try {
        const value = window.localStorage.getItem(FIREWALL_BACKEND_STORAGE_KEY) || "";
        return (FIREWALL_BACKEND_ORDER as string[]).includes(value) ? (value as FirewallBackendId) : "";
    } catch {
        return "";
    }
}

export function rememberFirewallBackend(backend: FirewallBackendId): void {
    try {
        window.localStorage.setItem(FIREWALL_BACKEND_STORAGE_KEY, backend);
    } catch {
        // Ignore storage restrictions
    }
}

export async function detectAvailableFirewallBackends(force = false): Promise<FirewallBackendId[]> {
    const detected = await Promise.all(
        FIREWALL_BACKEND_ORDER.map(async id => {
            const installed = await checkToolInstalled(FIREWALL_BACKENDS[id].toolId, force);
            return installed ? id : null;
        })
    );
    return detected.filter((id): id is FirewallBackendId => id !== null);
}

export async function resolvePreferredFirewallBackend(available: FirewallBackendId[]): Promise<FirewallBackendId> {
    if (available.includes("firewalld")) {
        const result = await captureRead([getToolCommand("firewalld"), "--state"]);
        if (result.ok && /running/i.test(result.output))
            return "firewalld";
    }

    if (available.includes("ufw")) {
        const result = await captureRead(["systemctl", "is-enabled", "ufw.service"]);
        if (result.ok && /enabled/i.test(result.output))
            return "ufw";
    }

    if (available.includes("nftables")) {
        const result = await captureRead(["systemctl", "is-enabled", "nftables.service"]);
        if (result.ok && /enabled/i.test(result.output))
            return "nftables";
    }

    if (available.includes("iptables"))
        return "iptables";

    return available[0] || "ufw";
}
