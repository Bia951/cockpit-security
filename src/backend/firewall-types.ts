/* SPDX-License-Identifier: LGPL-2.1-or-later */

import cockpit from "cockpit";

import {
    captureRead,
    parseSystemdShow,
    summarizeOutput,
    translateUnitState,
    type CommandResult,
    type CommandStep,
    type ToolId,
} from "./system";

const _ = cockpit.gettext;

export type FirewallBackendId = "firewalld" | "ufw" | "nftables" | "iptables";
export type FirewallCapability = "enable" | "disable" | "reload" | "addRule" | "deleteRule" | "persist";

export interface FirewallContext {
    read: (args: string[]) => Promise<CommandResult>;
    tool: (toolId: ToolId) => string;
}

export interface FirewallPersistInfo {
    state: "saved" | "managed" | "pending" | "missing" | "unreadable" | "unsupported" | "unknown";
    mechanism: string;
    file: string;
    boot?: string;
    loadedAtBoot?: boolean;
    foreign?: string;
    flushesEverything?: boolean;
    declaredTables?: string[];
    blocked?: boolean;
    blockedReason?: string;
    manager?: string;
}

export interface FirewallNotice {
    id: string;
    variant: "warning" | "info" | "danger";
    title: string;
    detail?: string;
    action?: "persist";
    actionLabel?: string;
}

export type FirewallCellKind = "text" | "mono" | "action" | "persistence" | "badge";

export interface FirewallCell {
    text: string;
    kind?: FirewallCellKind;
    sortKey?: string;
    badge?: string;
    persistenceScope?: "runtime" | "permanent" | "both";
}

export interface FirewallColumnDef {
    title: string;
    header?: boolean;
    sortable?: boolean;
    width?: 10 | 15 | 20 | 25 | 30 | 35 | 40 | 45 | 50;
}

export interface FirewallDeleteSpec {
    kind: FirewallBackendId;
    value: string;
    description: string;
    label?: string;
    disabled?: boolean;
    disabledReason?: string;
    chain?: string;
    tokens?: string[];
    family?: string;
    table?: string;
    handle?: string;
    type?: "service" | "port" | "rich";
    inRuntime?: boolean;
    inPermanent?: boolean;
    zone?: string;
}

export interface FirewallRuleRow {
    id: string;
    cells: FirewallCell[];
    category?: string;
    filterText: string;
    expandedDetails?: [string, string][];
    deleteSpec?: FirewallDeleteSpec;
}

export interface FirewallChainOption {
    value: string;
    label: string;
    family?: "ip" | "ip6" | "inet" | "any";
    disabled?: boolean;
}

export interface FirewallReadSuccess {
    kind: "ok";
    active: boolean | null;
    statusText: string;
    tone: "success" | "warning" | "danger" | "neutral";
    summary: string;
    policySummary: string;
    details: [string, string][];
    notices: FirewallNotice[];
    columns: FirewallColumnDef[];
    rows: FirewallRuleRow[];
    categories: { value: string; label: string }[];
    categoryFilterLabel?: string;
    chains: FirewallChainOption[];
    zones?: string[];
    activeZone?: string;
    persist: FirewallPersistInfo;
    readOnly: boolean;
    manager: string;
    emptyText: string;
    serviceUnit?: string;
}

export interface FirewallReadPermission {
    kind: "permission";
    summary: string;
    detail: string;
    details: [string, string][];
    persist?: FirewallPersistInfo;
    serviceUnit?: string;
}

export interface FirewallReadError {
    kind: "error";
    message: string;
    serviceUnit?: string;
}

export type FirewallReadResult = FirewallReadSuccess | FirewallReadPermission | FirewallReadError;

export interface FirewallRuleFormValues {
    mode?: "port" | "service" | "rich";
    chain?: string;
    action: string;
    direction?: "in" | "out";
    port?: string;
    protocol?: string;
    source?: string;
    comment?: string;
    services?: string[];
    zone?: string;
}

export interface FirewallQuickAction {
    label: string;
    steps: CommandStep[];
    confirmTitle?: string;
    confirmMessage?: string;
    confirmLabel?: string;
    danger?: boolean;
}

export interface FirewallBackend {
    id: FirewallBackendId;
    label: string;
    toolId: ToolId;
    serviceUnit?: string;
    addRuleLabel: () => string;
    dialogTitle: () => string;
    dialogHint?: () => string;
    fields: Array<"chain" | "action" | "direction" | "port" | "protocol" | "source" | "comment" | "firewalldMode">;
    actionOptions: { value: string; label: string }[];
    capabilities: FirewallCapability[];
    fallbackChains?: string[];
    read: (ctx: FirewallContext, options?: { zone?: string }) => Promise<FirewallReadResult>;
    buildAddRule: (ctx: FirewallContext, values: FirewallRuleFormValues) => { steps: CommandStep[] } | null;
    buildDeleteRule: (ctx: FirewallContext, rule: FirewallDeleteSpec) => { steps: CommandStep[] } | null;
    quickActions: (
        ctx: FirewallContext,
        persist: FirewallPersistInfo | null,
        options?: { zone?: string }
    ) => Partial<Record<"enable" | "disable" | "reload" | "persist", FirewallQuickAction>>;
}

export async function permissionResult(
    label: string,
    output: string,
    units: string[] = [],
    serviceUnit?: string
): Promise<FirewallReadPermission> {
    const details: [string, string][] = [[_("Access"), _("Administrative access is required to read rules.")]];
    for (const unit of units) {
        const result = await captureRead(["systemctl", "show", unit, "--property=ActiveState,UnitFileState,LoadState"]);
        if (!result.ok)
            continue;
        const values = parseSystemdShow(result.output);
        if (!values.LoadState || values.LoadState === "not-found")
            continue;
        details.push([
            unit,
            `${translateUnitState(values.ActiveState || "")} / ${translateUnitState(values.UnitFileState || "")}`,
        ]);
    }

    return {
        kind: "permission",
        summary: cockpit.format(_("Administrative access is required to read $0 rules."), label),
        detail: summarizeOutput(output, false),
        details,
        serviceUnit,
    };
}

export function formatPersistDetail(persist: FirewallPersistInfo | null): [string, string] {
    if (!persist)
        return [_("Persistence"), _("Unknown")];

    const stateLabels: Record<FirewallPersistInfo["state"], string> = {
        saved: _("Persisted"),
        managed: _("Managed by service"),
        pending: _("Unsaved runtime changes"),
        missing: _("No saved rules file"),
        unreadable: _("Unreadable (administrative access required)"),
        unsupported: _("No persistence mechanism detected"),
        unknown: _("Unable to verify"),
    };

    const where = persist.file ? ` (${persist.file})` : "";
    return [_("Persistence"), `${stateLabels[persist.state] || stateLabels.unknown}${where}`];
}

export function parsePersistenceReport(
    output: string,
    defaults: { mechanism?: string; file?: string } = {}
): FirewallPersistInfo {
    const values: Record<string, string> = {};
    String(output || "").split(/\r?\n/).forEach(line => {
        const index = line.indexOf("=");
        if (index > 0)
            values[line.slice(0, index).trim()] = line.slice(index + 1).trim();
    });

    const known: FirewallPersistInfo["state"][] = ["saved", "pending", "missing", "unreadable", "unsupported", "unknown"];
    const boot = values.BOOT || "";
    const foreign = values.FOREIGN && values.FOREIGN !== "none" ? values.FOREIGN : "";
    const rawState = values.SAVE as FirewallPersistInfo["state"];

    return {
        mechanism: values.MECHANISM || defaults.mechanism || "",
        file: values.FILE || defaults.file || "",
        boot,
        foreign,
        loadedAtBoot: boot === "enabled",
        flushesEverything: values.FLUSH === "ruleset",
        declaredTables: String(values.TABLES || "")
            .split(",")
            .map(item => item.trim())
            .filter(Boolean),
        state: known.includes(rawState) ? rawState : "unknown",
    };
}
