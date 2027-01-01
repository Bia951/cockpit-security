/* SPDX-License-Identifier: LGPL-2.1-or-later */

import cockpit from "cockpit";

import {
    captureRead,
    getToolCommand,
    isPermissionError,
    parsePortSpec,
    translateUnitState,
    type CommandStep,
} from "./system";
import {
    permissionResult,
    type FirewallBackend,
    type FirewallNotice,
    type FirewallReadSuccess,
    type FirewallRuleRow,
} from "./firewall-types";

const _ = cockpit.gettext;

export interface ParsedFirewalldZone {
    zone: string;
    active: boolean;
    items: Record<string, string>;
}

export function parseFirewalldListAll(output: string): ParsedFirewalldZone {
    const info: ParsedFirewalldZone = { zone: "", active: false, items: {} };
    let currentKey: string | null = null;

    String(output || "").split(/\r?\n/).forEach(line => {
        if (!line.trim())
            return;

        const zoneMatch = line.match(/^(\S+)(?:\s+\(([^)]+)\))?\s*$/);
        if (zoneMatch && !line.startsWith(" ")) {
            info.zone = zoneMatch[1];
            info.active = /active/i.test(zoneMatch[2] || "");
            currentKey = null;
            return;
        }

        const keyMatch = line.match(/^\s*([a-z][a-z0-9_ -]*?)\s*:\s*(.*)$/i);
        if (keyMatch) {
            currentKey = keyMatch[1];
            info.items[currentKey] = keyMatch[2].trim();
            return;
        }

        if (currentKey)
            info.items[currentKey] = [info.items[currentKey], line.trim()].filter(Boolean).join("\n");
    });

    return info;
}

function firewalldLines(info: ParsedFirewalldZone, key: string): string[] {
    return String(info.items[key] || "")
        .split(/\n/)
        .map(v => v.trim())
        .filter(Boolean);
}

function firewalldValues(info: ParsedFirewalldZone, key: string): string[] {
    return firewalldLines(info, key).flatMap(v => v.split(/\s+/)).filter(Boolean);
}

export function parseFirewalldStatus(params: {
    stateOutput: string;
    stateOk: boolean;
    defaultZone: string;
    selectedZone?: string;
    zones: string[];
    runtimeOutput: string;
    runtimeOk: boolean;
    permanentOutput: string;
    permanentOk: boolean;
}): FirewallReadSuccess {
    const runtimeInfo = parseFirewalldListAll(params.runtimeOk ? params.runtimeOutput : "");
    const permanentInfo = parseFirewalldListAll(params.permanentOk ? params.permanentOutput : "");
    const running = params.stateOk && /running/i.test(params.stateOutput);
    const zoneName = params.selectedZone || params.defaultZone || runtimeInfo.zone || permanentInfo.zone || "public";

    const permanentServices = new Set(firewalldValues(permanentInfo, "services"));
    const permanentPorts = new Set(firewalldValues(permanentInfo, "ports"));
    const permanentRich = new Set(firewalldLines(permanentInfo, "rich rules"));

    const rows: FirewallRuleRow[] = [];
    let runtimeOnlyCount = 0;
    let permanentOnlyCount = 0;

    const addEntries = (
        typeLabel: string,
        category: string,
        runtimeValues: Set<string>,
        permanentValues: Set<string>,
        type: "service" | "port" | "rich"
    ) => {
        const allValues = new Set([...runtimeValues, ...permanentValues]);
        [...allValues].sort().forEach(value => {
            const inRuntime = runtimeValues.has(value);
            const inPermanent = permanentValues.has(value);
            let scopeText: string;
            let persistenceScope: "runtime" | "permanent" | "both";
            if (inRuntime && inPermanent) {
                scopeText = _("Runtime + Permanent");
                persistenceScope = "both";
            } else if (inRuntime) {
                scopeText = _("Runtime only");
                persistenceScope = "runtime";
                runtimeOnlyCount++;
            } else {
                scopeText = _("Permanent only");
                persistenceScope = "permanent";
                permanentOnlyCount++;
            }

            rows.push({
                id: `fwd-${zoneName}-${type}-${value}`,
                category,
                filterText: `${typeLabel} ${value} ${scopeText}`.toLowerCase(),
                cells: [
                    { text: typeLabel, kind: "badge", sortKey: typeLabel },
                    { text: value, kind: "mono", sortKey: value },
                    { text: scopeText, kind: "persistence", sortKey: scopeText, persistenceScope },
                ],
                expandedDetails: type === "rich"
                    ? [
                        [_("Zone"), zoneName],
                        [_("Rich rule"), value],
                        [_("Configuration"), scopeText],
                    ]
                    : undefined,
                deleteSpec: {
                    kind: "firewalld",
                    type,
                    value,
                    zone: zoneName,
                    inRuntime,
                    inPermanent,
                    description: cockpit.format(_("firewalld $0 $1"), typeLabel, value),
                    label: _("Delete"),
                },
            });
        });
    };

    addEntries(_("Service"), "service", new Set(firewalldValues(runtimeInfo, "services")), permanentServices, "service");
    addEntries(_("Port"), "port", new Set(firewalldValues(runtimeInfo, "ports")), permanentPorts, "port");
    addEntries(_("Rich rule"), "rich", new Set(firewalldLines(runtimeInfo, "rich rules")), permanentRich, "rich");

    const extraKeys: Array<[string, string]> = [
        ["forward-ports", _("Forward port")],
        ["source-ports", _("Source port")],
        ["protocols", _("Protocol")],
        ["icmp-blocks", _("ICMP block")],
    ];
    extraKeys.forEach(([key, label]) => {
        firewalldValues(runtimeInfo, key).forEach(value => {
            rows.push({
                id: `fwd-${zoneName}-${key}-${value}`,
                category: "other",
                filterText: `${label} ${value}`.toLowerCase(),
                cells: [
                    { text: label, kind: "badge", sortKey: label },
                    { text: value, kind: "mono", sortKey: value },
                    { text: "—", kind: "text", sortKey: "" },
                ],
            });
        });
    });

    const notices: FirewallNotice[] = [];
    if (!running) {
        notices.push({
            id: "fwd-stopped",
            variant: "warning",
            title: _("firewalld is not running."),
            detail: _("Showing permanent configuration. Enable firewalld to activate packet filtering."),
        });
    }
    if (running && runtimeOnlyCount > 0) {
        notices.push({
            id: "fwd-runtime-only",
            variant: "warning",
            title: cockpit.format(
                cockpit.ngettext(
                    "$0 runtime-only entry has not been saved to permanent configuration.",
                    "$0 runtime-only entries have not been saved to permanent configuration.",
                    runtimeOnlyCount
                ),
                runtimeOnlyCount
            ),
            detail: _("Runtime-only entries will be lost on reload or reboot."),
            action: "persist",
            actionLabel: _("Save runtime to permanent"),
        });
    }
    if (running && permanentOnlyCount > 0) {
        notices.push({
            id: "fwd-permanent-only",
            variant: "info",
            title: cockpit.format(
                cockpit.ngettext(
                    "$0 permanent entry is not active in the current runtime configuration.",
                    "$0 permanent entries are not active in the current runtime configuration.",
                    permanentOnlyCount
                ),
                permanentOnlyCount
            ),
            detail: _("Reload firewalld to apply permanent-only changes."),
        });
    }

    const activeInfo = running ? runtimeInfo : permanentInfo;
    const isDefault = zoneName === params.defaultZone;
    const zoneDisplay = `${zoneName}${isDefault ? ` (${_("default")})` : ""}${activeInfo.active ? ` · ${_("active")}` : ""}`;

    const persistState = runtimeOnlyCount > 0 ? "pending" : "managed";

    return {
        kind: "ok",
        active: running,
        statusText: running ? _("Running") : translateUnitState(params.stateOutput || "inactive"),
        tone: running ? (runtimeOnlyCount > 0 ? "warning" : "success") : "warning",
        summary: running
            ? cockpit.format(
                cockpit.ngettext(
                    "Zone $0 has $1 entry.",
                    "Zone $0 has $1 entries.",
                    rows.length
                ),
                zoneName,
                rows.length
            )
            : cockpit.format(_("firewalld is stopped; showing permanent configuration for zone $0."), zoneName),
        policySummary: activeInfo.items.target
            ? cockpit.format(_("Zone $0 (target: $1)"), zoneName, activeInfo.items.target)
            : cockpit.format(_("Zone $0"), zoneName),
        details: [
            [_("Status"), running ? _("Running") : translateUnitState(params.stateOutput || "inactive")],
            [_("Zone"), zoneDisplay],
            ...(activeInfo.items.target ? [[_("Target"), activeInfo.items.target] as [string, string]] : []),
            ...(activeInfo.items.interfaces ? [[_("Interfaces"), activeInfo.items.interfaces] as [string, string]] : []),
            ...(activeInfo.items.sources ? [[_("Sources"), activeInfo.items.sources] as [string, string]] : []),
            ...(activeInfo.items.masquerade ? [[_("Masquerade"), activeInfo.items.masquerade] as [string, string]] : []),
            [_("Persistence"), _("Managed by firewalld (/etc/firewalld)")],
        ],
        notices,
        columns: [
            { title: _("Type"), header: true, sortable: true, width: 20 },
            { title: _("Service / Rule"), sortable: true, width: 55 as 50 },
            { title: _("Configuration"), sortable: true, width: 25 },
        ],
        rows,
        categories: [
            { value: "service", label: _("Service") },
            { value: "port", label: _("Port") },
            { value: "rich", label: _("Rich rule") },
            ...(rows.some(r => r.category === "other") ? [{ value: "other", label: _("Other") }] : []),
        ],
        categoryFilterLabel: _("All types"),
        chains: [],
        zones: params.zones.length ? params.zones : [zoneName],
        activeZone: zoneName,
        persist: { state: persistState, mechanism: "firewalld", file: "/etc/firewalld" },
        readOnly: false,
        manager: "",
        emptyText: cockpit.format(_("No services, ports, or rich rules configured in zone $0."), zoneName),
        serviceUnit: "firewalld.service",
    };
}

export async function listFirewalldServices(): Promise<string[]> {
    const tool = getToolCommand("firewalld");
    const result = await captureRead([tool, "--get-services"]);
    if (!result.ok)
        return [];
    return result.output.trim().split(/\s+/).filter(Boolean).sort();
}

export const firewalldBackend: FirewallBackend = {
    id: "firewalld",
    label: "firewalld",
    toolId: "firewalld",
    serviceUnit: "firewalld.service",
    addRuleLabel: () => _("Add rule"),
    dialogTitle: () => _("Add firewalld entry"),
    dialogHint: () => _("Changes are written to both runtime and permanent configuration for the selected zone."),
    fields: ["firewalldMode", "action", "port", "protocol", "source"],
    actionOptions: [
        { value: "accept", label: "accept" },
        { value: "drop", label: "drop" },
        { value: "reject", label: "reject" },
    ],
    capabilities: ["enable", "disable", "reload", "addRule", "deleteRule", "persist"],

    async read(ctx, options) {
        const tool = ctx.tool("firewalld");
        const zoneArgs = options?.zone ? [`--zone=${options.zone}`] : [];
        const [stateResult, defaultZoneResult, zonesResult, runtime, permanent] = await Promise.all([
            ctx.read([tool, "--state"]),
            ctx.read([tool, "--get-default-zone"]),
            ctx.read([tool, "--get-zones"]),
            ctx.read([tool, ...zoneArgs, "--list-all"]),
            ctx.read([tool, ...zoneArgs, "--list-all", "--permanent"]),
        ]);

        if (!runtime.ok && !permanent.ok) {
            if (isPermissionError(runtime.output) || isPermissionError(permanent.output))
                return permissionResult("firewalld", runtime.output || permanent.output, ["firewalld.service"], "firewalld.service");
            return { kind: "error", message: runtime.output || permanent.output, serviceUnit: "firewalld.service" };
        }

        const defaultZone = defaultZoneResult.ok ? defaultZoneResult.output.trim() : "";
        const zones = zonesResult.ok ? zonesResult.output.trim().split(/\s+/).filter(Boolean) : [];

        return parseFirewalldStatus({
            stateOutput: stateResult.output,
            stateOk: stateResult.ok,
            defaultZone,
            selectedZone: options?.zone,
            zones,
            runtimeOutput: runtime.output,
            runtimeOk: runtime.ok,
            permanentOutput: permanent.output,
            permanentOk: permanent.ok,
        });
    },

    buildAddRule(ctx, values) {
        const tool = ctx.tool("firewalld");
        const zoneFlag = values.zone ? [`--zone=${values.zone}`] : [];
        const steps: CommandStep[] = [];
        const mode = values.mode || (values.source?.trim() ? "rich" : "port");

        if (mode === "service") {
            const services = values.services || [];
            if (!services.length)
                return null;
            services.forEach(svc => {
                steps.push({
                    args: [tool, ...zoneFlag, `--add-service=${svc}`],
                    label: cockpit.format(_("Add service $0"), svc),
                });
                steps.push({
                    args: [tool, ...zoneFlag, "--permanent", `--add-service=${svc}`],
                    label: cockpit.format(_("Persist service $0"), svc),
                });
            });
            return { steps };
        }

        if (mode === "rich") {
            const source = (values.source || "").trim();
            if (!source)
                return null;
            const family = source.includes(":") ? "ipv6" : "ipv4";
            const action = values.action === "drop" ? "drop" : (values.action === "reject" ? "reject" : "accept");
            let portSegment = "";
            if (values.port?.trim()) {
                const parsedPort = parsePortSpec(values.port);
                if (!parsedPort.valid)
                    return null;
                portSegment = ` port port="${parsedPort.dashForm}" protocol="${values.protocol || "tcp"}"`;
            }
            const rule = `rule family="${family}" source address="${source}"${portSegment} ${action}`;
            steps.push({
                args: [tool, ...zoneFlag, `--add-rich-rule=${rule}`],
                label: _("Add firewalld rich rule"),
            });
            steps.push({
                args: [tool, ...zoneFlag, "--permanent", `--add-rich-rule=${rule}`],
                label: _("Persist firewalld rich rule"),
            });
            return { steps };
        }

        const parsedPort = parsePortSpec(values.port || "");
        if (!parsedPort.valid)
            return null;
        const spec = `${parsedPort.dashForm}/${values.protocol || "tcp"}`;
        steps.push({
            args: [tool, ...zoneFlag, `--add-port=${spec}`],
            label: cockpit.format(_("Allow port $0"), spec),
        });
        steps.push({
            args: [tool, ...zoneFlag, "--permanent", `--add-port=${spec}`],
            label: cockpit.format(_("Persist port $0"), spec),
        });
        return { steps };
    },

    buildDeleteRule(ctx, rule) {
        const tool = ctx.tool("firewalld");
        const zoneFlag = rule.zone ? [`--zone=${rule.zone}`] : [];
        const steps: CommandStep[] = [];
        const flag = `--remove-${rule.type === "rich" ? "rich-rule" : (rule.type || "port")}`;

        if (rule.inRuntime !== false) {
            steps.push({
                args: [tool, ...zoneFlag, `${flag}=${rule.value}`],
                label: cockpit.format(_("Remove runtime entry $0"), rule.value),
            });
        }
        if (rule.inPermanent) {
            steps.push({
                args: [tool, ...zoneFlag, "--permanent", `${flag}=${rule.value}`],
                label: cockpit.format(_("Remove permanent entry $0"), rule.value),
            });
        }
        return steps.length ? { steps } : null;
    },

    quickActions(ctx) {
        const tool = ctx.tool("firewalld");
        return {
            enable: {
                label: _("Enable firewalld"),
                steps: [{ args: ["systemctl", "enable", "--now", "firewalld.service"], label: _("Enable firewalld") }],
                confirmTitle: _("Enable firewalld?"),
                confirmMessage: _("Enabling firewalld starts and enables firewalld.service. Verify that SSH and Cockpit services are allowed in your active zone."),
                confirmLabel: _("Enable"),
            },
            disable: {
                label: _("Disable firewalld"),
                steps: [{ args: ["systemctl", "disable", "--now", "firewalld.service"], label: _("Disable firewalld") }],
                confirmTitle: _("Disable firewalld?"),
                confirmMessage: _("Disabling firewalld stops firewalld.service immediately. Inbound traffic will no longer be filtered by firewalld."),
                confirmLabel: _("Disable"),
                danger: true,
            },
            reload: {
                label: _("Reload firewalld"),
                steps: [{ args: [tool, "--reload"], label: _("Reload firewalld") }],
            },
            persist: {
                label: _("Save runtime to permanent"),
                steps: [{ args: [tool, "--runtime-to-permanent"], label: _("Save runtime configuration to permanent") }],
                confirmTitle: _("Save runtime configuration to permanent?"),
                confirmMessage: _("This writes the current runtime firewalld configuration to disk so it persists across reloads and reboots."),
                confirmLabel: _("Save"),
            },
        };
    },
};
