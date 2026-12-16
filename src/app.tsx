/* SPDX-License-Identifier: LGPL-2.1-or-later */

import cockpit from "cockpit";
import React, { useCallback, useEffect, useRef, useState } from "react";

import { Button } from "@patternfly/react-core/dist/esm/components/Button/index.js";
import { Flex, FlexItem } from "@patternfly/react-core/dist/esm/layouts/Flex/index.js";
import { Icon } from "@patternfly/react-core/dist/esm/components/Icon/index.js";
import { Nav, NavItem, NavList } from "@patternfly/react-core/dist/esm/components/Nav/index.js";
import { Page, PageSection } from "@patternfly/react-core/dist/esm/components/Page/index.js";
import { ToggleGroup, ToggleGroupItem } from "@patternfly/react-core/dist/esm/components/ToggleGroup/index.js";
import { ExclamationCircleIcon, ExclamationTriangleIcon } from "@patternfly/react-icons";

import { WithDialogs } from "dialogs.jsx";
import { useEvent, usePageLocation } from "hooks";
import * as service from "service";
import { superuser } from "superuser.js";

import {
    FIREWALL_BACKENDS,
    FIREWALL_CONTEXT,
    detectAvailableFirewallBackends,
    getFirewallBackend,
    readRememberedFirewallBackend,
    rememberFirewallBackend,
    resolvePreferredFirewallBackend,
    type FirewallBackendId,
    type FirewallReadResult,
} from "./backend/firewall";
import {
    isFail2BanInstalled,
    readFail2BanStatus,
    resolveFail2BanService,
    type Fail2BanStatusResult,
} from "./backend/fail2ban";
import type { ToolId } from "./backend/system";

import { Fail2BanPanel, type ServiceProxyLike } from "./components/fail2ban-panel";
import { FirewallPanel } from "./components/firewall-panel";
import { SecurityLogsPanel } from "./components/logs-panel";
import { SuperuserAlert } from "./components/superuser-alert";

const _ = cockpit.gettext;

type SecurityTab = "firewall" | "fail2ban" | "logs";
const AUTO_REFRESH_MS = 30000;

function parseTab(raw: unknown): SecurityTab {
    if (raw === "fail2ban" || raw === "logs")
        return raw;
    return "firewall";
}

export const SecurityApp: React.FC = () => {
    useEvent(superuser, "changed");
    const location = usePageLocation();
    const activeTab = parseTab(location.options?.tab);

    // Firewall state
    const [availableBackends, setAvailableBackends] = useState<FirewallBackendId[]>([]);
    const [backendsReady, setBackendsReady] = useState(false);
    const [backendId, setBackendId] = useState<FirewallBackendId>("ufw");
    const [selectedZone, setSelectedZone] = useState("");
    const [firewallLoading, setFirewallLoading] = useState(false);
    const [firewallResult, setFirewallResult] = useState<FirewallReadResult | null>(null);

    // Fail2Ban state
    const [fail2banInstalled, setFail2banInstalled] = useState<boolean | null>(null);
    const [fail2banUnit, setFail2banUnit] = useState("fail2ban.service");
    const [fail2banProxy, setFail2banProxy] = useState<ServiceProxyLike | null>(null);
    const [fail2banLoading, setFail2banLoading] = useState(false);
    const [fail2banStatus, setFail2banStatus] = useState<Fail2BanStatusResult | null>(null);
    const [, setProxyTick] = useState(0);

    const fwRefreshSeq = useRef(0);
    const f2bRefreshSeq = useRef(0);

    const navigateTab = (tab: SecurityTab) => {
        cockpit.location.go(location.path, { ...location.options, tab });
    };

    const refreshFirewall = useCallback(
        async (targetBackend: FirewallBackendId = backendId, targetZone: string = selectedZone) => {
            const seq = ++fwRefreshSeq.current;
            setFirewallLoading(true);
            try {
                const backend = getFirewallBackend(targetBackend);
                const result = await backend.read(
                    FIREWALL_CONTEXT,
                    targetBackend === "firewalld" && targetZone ? { zone: targetZone } : undefined
                );
                if (seq !== fwRefreshSeq.current)
                    return;
                setFirewallResult(result);
            } finally {
                if (seq === fwRefreshSeq.current)
                    setFirewallLoading(false);
            }
        },
        [backendId, selectedZone]
    );

    const refreshFail2Ban = useCallback(async (forceDetect = false) => {
        const seq = ++f2bRefreshSeq.current;
        setFail2banLoading(true);
        try {
            const installed = await isFail2BanInstalled(forceDetect);
            if (seq !== f2bRefreshSeq.current)
                return;
            setFail2banInstalled(installed);
            if (!installed) {
                setFail2banStatus(null);
                return;
            }
            const status = await readFail2BanStatus();
            if (seq !== f2bRefreshSeq.current)
                return;
            setFail2banStatus(status);
        } finally {
            if (seq === f2bRefreshSeq.current)
                setFail2banLoading(false);
        }
    }, []);

    // Initial detection of firewall backends and Fail2Ban unit
    useEffect(() => {
        let cancelled = false;

        async function init() {
            const [detected, unit] = await Promise.all([
                detectAvailableFirewallBackends(true),
                resolveFail2BanService(),
            ]);
            if (cancelled)
                return;

            setAvailableBackends(detected);
            setFail2banUnit(unit);

            const remembered = readRememberedFirewallBackend();
            const preferred = remembered && detected.includes(remembered)
                ? remembered
                : await resolvePreferredFirewallBackend(detected);

            if (cancelled)
                return;

            setBackendId(preferred);
            setBackendsReady(true);
        }

        init();
        return () => { cancelled = true; };
    }, []);

    // Connect reactive systemd D-Bus service proxy for Fail2Ban
    useEffect(() => {
        if (!fail2banUnit)
            return;
        const proxy = service.proxy(fail2banUnit) as unknown as ServiceProxyLike & cockpit.EventSource<cockpit.EventMap>;
        const onChanged = () => setProxyTick(n => n + 1);
        proxy.addEventListener("changed", onChanged);
        setFail2banProxy(proxy);
        return () => {
            proxy.removeEventListener("changed", onChanged);
        };
    }, [fail2banUnit]);

    // Trigger reads when backends are ready, backend/zone changes, or superuser access changes
    useEffect(() => {
        if (!backendsReady || superuser.allowed === null)
            return;
        if (availableBackends.includes(backendId))
            refreshFirewall(backendId, selectedZone);
        else
            setFirewallResult(null);
    }, [backendsReady, availableBackends, backendId, selectedZone, superuser.allowed, refreshFirewall]);

    useEffect(() => {
        if (superuser.allowed === null)
            return;
        refreshFail2Ban(false);
    }, [superuser.allowed, refreshFail2Ban]);

    // Refresh Fail2Ban jails automatically when systemd service transitions to/from running
    const f2bServiceState = fail2banProxy?.state;
    useEffect(() => {
        if (superuser.allowed === null || !fail2banInstalled || !f2bServiceState)
            return;
        refreshFail2Ban(false);
    }, [f2bServiceState, fail2banInstalled, refreshFail2Ban]);

    // Gentle periodic refresh when visible (D-Bus handles systemd state and journalctl streams logs)
    useEffect(() => {
        if (!backendsReady || superuser.allowed === null)
            return;

        const tick = () => {
            if (document.hidden)
                return;
            if (activeTab === "firewall" && availableBackends.includes(backendId))
                refreshFirewall(backendId, selectedZone);
            else if (activeTab === "fail2ban" && fail2banInstalled)
                refreshFail2Ban(false);
        };

        const timer = window.setInterval(tick, AUTO_REFRESH_MS);
        const onVis = () => { if (!document.hidden) tick(); };
        document.addEventListener("visibilitychange", onVis);

        return () => {
            window.clearInterval(timer);
            document.removeEventListener("visibilitychange", onVis);
        };
    }, [
        activeTab,
        availableBackends,
        backendId,
        backendsReady,
        fail2banInstalled,
        refreshFail2Ban,
        refreshFirewall,
        selectedZone,
    ]);

    const handleSwitchBackend = (nextId: FirewallBackendId) => {
        if (nextId === backendId)
            return;
        rememberFirewallBackend(nextId);
        setSelectedZone("");
        setFirewallResult(null);
        setBackendId(nextId);
    };

    const handleFirewallToolInstalled = async (toolId: ToolId) => {
        const detected = await detectAvailableFirewallBackends(true);
        setAvailableBackends(detected);
        if (toolId !== "fail2ban" && detected.includes(toolId)) {
            rememberFirewallBackend(toolId);
            setSelectedZone("");
            setBackendId(toolId);
            await refreshFirewall(toolId, "");
        }
    };

    const handleFail2BanInstalled = async () => {
        const unit = await resolveFail2BanService();
        setFail2banUnit(unit);
        await refreshFail2Ban(true);
    };

    // Subtle Cockpit-style status indicators on subnav tabs
    const firewallTabAlert =
        firewallResult?.kind === "error"
            ? "danger"
            : firewallResult?.kind === "ok" && firewallResult.tone === "warning"
                ? "warning"
                : null;
    const fail2banTabAlert =
        fail2banProxy?.state === "failed" || fail2banStatus?.kind === "error"
            ? "danger"
            : null;

    return (
        <WithDialogs>
            <Page className="pf-m-no-sidebar" id="security-page">
                <SuperuserAlert />
                <PageSection hasBodyWrapper={false} className="security-header">
                    <Flex
                        alignItems={{ default: "alignItemsCenter" }}
                        justifyContent={{ default: "justifyContentSpaceBetween" }}
                    >
                        <Nav
                            variant="horizontal-subnav"
                            id="security-sections-nav"
                            aria-label={_("Security sections")}
                            onSelect={(_ev, result) => navigateTab(parseTab(result.itemId))}
                        >
                            <NavList>
                                <NavItem itemId="firewall" isActive={activeTab === "firewall"} preventDefault>
                                    <Button variant="link" component="a">
                                        {_("Firewall")}
                                        {firewallTabAlert === "danger" && (
                                            <Icon status="danger" className="security-tab-icon">
                                                <ExclamationCircleIcon />
                                            </Icon>
                                        )}
                                        {firewallTabAlert === "warning" && (
                                            <Icon status="warning" className="security-tab-icon">
                                                <ExclamationTriangleIcon />
                                            </Icon>
                                        )}
                                    </Button>
                                </NavItem>
                                <NavItem itemId="fail2ban" isActive={activeTab === "fail2ban"} preventDefault>
                                    <Button variant="link" component="a">
                                        {_("Fail2Ban")}
                                        {fail2banTabAlert === "danger" && (
                                            <Icon status="danger" className="security-tab-icon">
                                                <ExclamationCircleIcon />
                                            </Icon>
                                        )}
                                    </Button>
                                </NavItem>
                                <NavItem itemId="logs" isActive={activeTab === "logs"} preventDefault>
                                    <Button variant="link" component="a">
                                        {_("Logs")}
                                    </Button>
                                </NavItem>
                            </NavList>
                        </Nav>

                        {activeTab === "firewall" && availableBackends.length > 1 && (
                            <FlexItem align={{ default: "alignRight" }}>
                                <ToggleGroup aria-label={_("Firewall backend")}>
                                    {availableBackends.map(id => (
                                        <ToggleGroupItem
                                            key={id}
                                            buttonId={`firewall-backend-${id}`}
                                            text={FIREWALL_BACKENDS[id].label}
                                            isSelected={backendId === id}
                                            onChange={() => handleSwitchBackend(id)}
                                        />
                                    ))}
                                </ToggleGroup>
                            </FlexItem>
                        )}
                    </Flex>
                </PageSection>

                <PageSection hasBodyWrapper={false} className="security-main-section">
                    {activeTab === "firewall" && (
                        <FirewallPanel
                            backendId={backendId}
                            availableBackends={availableBackends}
                            backendsReady={backendsReady}
                            loading={firewallLoading}
                            result={firewallResult}
                            selectedZone={selectedZone}
                            onSelectZone={zone => setSelectedZone(zone)}
                            onRefresh={() => refreshFirewall(backendId, selectedZone)}
                            onInstalled={handleFirewallToolInstalled}
                        />
                    )}

                    {activeTab === "fail2ban" && (
                        <Fail2BanPanel
                            installed={fail2banInstalled}
                            serviceUnit={fail2banUnit}
                            serviceProxy={fail2banProxy}
                            loading={fail2banLoading}
                            status={fail2banStatus}
                            onRefresh={() => refreshFail2Ban(false)}
                            onInstalled={handleFail2BanInstalled}
                        />
                    )}

                    {activeTab === "logs" && <SecurityLogsPanel />}
                </PageSection>
            </Page>
        </WithDialogs>
    );
};
