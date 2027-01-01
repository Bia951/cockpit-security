/* SPDX-License-Identifier: LGPL-2.1-or-later */

import cockpit from "cockpit";
import React, { useMemo, useState } from "react";

import { Alert } from "@patternfly/react-core/dist/esm/components/Alert/index.js";
import { Badge } from "@patternfly/react-core/dist/esm/components/Badge/index.js";
import { Button } from "@patternfly/react-core/dist/esm/components/Button/index.js";
import { Card, CardBody, CardHeader, CardTitle } from "@patternfly/react-core/dist/esm/components/Card/index.js";
import {
    DescriptionList,
    DescriptionListDescription,
    DescriptionListGroup,
    DescriptionListTerm,
} from "@patternfly/react-core/dist/esm/components/DescriptionList/index.js";
import { Divider } from "@patternfly/react-core/dist/esm/components/Divider/index.js";
import { DropdownItem } from "@patternfly/react-core/dist/esm/components/Dropdown/index.js";
import { Flex } from "@patternfly/react-core/dist/esm/layouts/Flex/index.js";
import { Icon } from "@patternfly/react-core/dist/esm/components/Icon/index.js";
import { Label, LabelGroup } from "@patternfly/react-core/dist/esm/components/Label/index.js";
import { SearchInput } from "@patternfly/react-core/dist/esm/components/SearchInput/index.js";
import { Spinner } from "@patternfly/react-core/dist/esm/components/Spinner/index.js";
import { Stack, StackItem } from "@patternfly/react-core/dist/esm/layouts/Stack/index.js";
import { Switch } from "@patternfly/react-core/dist/esm/components/Switch/index.js";
import { Toolbar, ToolbarContent, ToolbarItem } from "@patternfly/react-core/dist/esm/components/Toolbar/index.js";
import { Tooltip } from "@patternfly/react-core/dist/esm/components/Tooltip/index.js";
import {
    ErrorCircleOIcon,
    ExclamationCircleIcon,
    LockIcon,
    OffIcon,
    OkIcon,
    OnRunningIcon,
    SearchIcon,
} from "@patternfly/react-icons";
import { SortByDirection } from "@patternfly/react-table";

import { KebabDropdown } from "cockpit-components-dropdown";
import { EmptyStatePanel } from "cockpit-components-empty-state.jsx";
import { InlineNotification } from "cockpit-components-inline-notification.jsx";
import { ListingTable, type ListingTableColumnProps, type ListingTableRowProps } from "cockpit-components-table.jsx";
import { useDialogs } from "dialogs.jsx";
import { useEvent } from "hooks";
import { SuperuserButton } from "superuser-dialogs";
import { superuser } from "superuser.js";
import * as timeformat from "timeformat";

import {
    reloadFail2Ban,
    reloadFail2BanJail,
    unbanAllInJail,
    unbanIpInJail,
    type Fail2BanJailInfo,
    type Fail2BanStatusResult,
} from "../backend/fail2ban";
import { REQUIRED_TOOLS, formatError, summarizeOutput } from "../backend/system";
import { ConfirmActionDialog } from "./confirm-dialog";
import { Fail2BanIpModal } from "./fail2ban-modals";
import { ToolInstallDialog } from "./install-dialog";

const _ = cockpit.gettext;

export interface ServiceProxyLike {
    exists: boolean | null;
    state: string | null | undefined;
    enabled: boolean | null | undefined;
    unit?: {
        Id?: string;
        Description?: string;
        ActiveEnterTimestamp?: number;
        UnitFileState?: string;
        LoadState?: string;
    };
    start: () => Promise<void>;
    stop: () => Promise<void>;
    restart: () => Promise<void>;
    enable: () => Promise<void>;
    disable: () => Promise<void>;
}

interface ActionFeedback {
    variant: "success" | "danger" | "info";
    text: string;
    detail?: string;
}

export interface Fail2BanPanelProps {
    installed: boolean | null;
    serviceUnit: string;
    serviceProxy: ServiceProxyLike | null;
    loading: boolean;
    status: Fail2BanStatusResult | null;
    onRefresh: () => Promise<void>;
    onInstalled: () => Promise<void>;
}

export const Fail2BanPanel: React.FC<Fail2BanPanelProps> = ({
    installed,
    serviceUnit,
    serviceProxy,
    loading,
    status,
    onRefresh,
    onInstalled,
}) => {
    useEvent(superuser, "changed");
    const Dialogs = useDialogs();
    const writable = superuser.allowed === true;

    const [searchText, setSearchText] = useState("");
    const [serviceBusy, setServiceBusy] = useState(false);
    const [feedback, setFeedback] = useState<ActionFeedback | null>(null);

    const isRunning = serviceProxy?.state === "running" || serviceProxy?.state === "starting" || status?.kind === "ok";
    const isFailed = serviceProxy?.state === "failed";
    const isEnabled = serviceProxy?.enabled === true;

    const filteredJails = useMemo<Fail2BanJailInfo[]>(() => {
        if (status?.kind !== "ok")
            return [];
        const query = searchText.trim().toLowerCase();
        if (!query)
            return status.jails;
        return status.jails.filter(jail =>
            jail.name.toLowerCase().includes(query) ||
            jail.bannedIps.some(ip => ip.toLowerCase().includes(query)) ||
            jail.fileList.some(f => f.toLowerCase().includes(query))
        );
    }, [status, searchText]);

    const runServiceOperation = async (label: string, fn: () => Promise<void>) => {
        if (!writable)
            return;
        setServiceBusy(true);
        setFeedback(null);
        try {
            await fn();
            setFeedback({ variant: "success", text: label });
            await onRefresh();
        } catch (err) {
            const msg = formatError(err);
            setFeedback({
                variant: "danger",
                text: summarizeOutput(msg, false),
                detail: msg,
            });
        } finally {
            setServiceBusy(false);
        }
    };

    const handleServiceToggle = async (_ev: React.FormEvent, checked: boolean) => {
        if (!writable || !serviceProxy)
            return;
        if (checked) {
            await runServiceOperation(_("Fail2Ban enabled and started."), async () => {
                await serviceProxy.enable();
                if (serviceProxy.state !== "running")
                    await serviceProxy.start();
            });
        } else {
            Dialogs.show(
                <ConfirmActionDialog
                    id="fail2ban-disable-dialog"
                    title={_("Stop and disable Fail2Ban?")}
                    warning={_("Stopping Fail2Ban disables intrusion-prevention monitoring and lifts active bans managed by Fail2Ban.")}
                    confirmLabel={_("Stop and disable")}
                    variant="danger"
                    onConfirm={async () => {
                        if (serviceProxy.state === "running" || serviceProxy.state === "starting")
                            await serviceProxy.stop();
                        await serviceProxy.disable();
                        setFeedback({ variant: "success", text: _("Fail2Ban stopped and disabled.") });
                        await onRefresh();
                    }}
                />
            );
        }
    };

    const handleReloadService = async () => {
        await runServiceOperation(_("Fail2Ban configuration reloaded."), async () => {
            const res = await reloadFail2Ban();
            if (!res.ok)
                throw new Error(res.output);
        });
    };

    const handleReloadJail = async (jailName: string) => {
        await runServiceOperation(cockpit.format(_("Reloaded jail $0."), jailName), async () => {
            const res = await reloadFail2BanJail(jailName);
            if (!res.ok)
                throw new Error(res.output);
        });
    };

    const handleConfirmUnban = (jailName: string, ip: string) => {
        if (!writable)
            return;
        Dialogs.show(
            <ConfirmActionDialog
                id="fail2ban-unban-confirm-dialog"
                title={cockpit.format(_("Unban $0 from $1?"), ip, jailName)}
                body={<p>{cockpit.format(_("Traffic from $0 will be allowed again according to your firewall rules."), ip)}</p>}
                confirmLabel={_("Unban")}
                variant="primary"
                onConfirm={async () => {
                    const res = await unbanIpInJail(jailName, ip);
                    if (!res.ok)
                        throw new Error(res.output || _("Failed to unban IP address."));
                    setFeedback({
                        variant: "success",
                        text: cockpit.format(_("Unbanned $0 from jail $1."), ip, jailName),
                    });
                    await onRefresh();
                }}
            />
        );
    };

    const handleConfirmUnbanAll = (jail: Fail2BanJailInfo) => {
        if (!writable)
            return;
        Dialogs.show(
            <ConfirmActionDialog
                id="fail2ban-unban-all-dialog"
                title={cockpit.format(_("Unban all IP addresses in $0?"), jail.name)}
                warning={cockpit.format(
                    cockpit.ngettext(
                        "$0 banned IP address will be unbanned immediately.",
                        "$0 banned IP addresses will be unbanned immediately.",
                        jail.bannedIps.length
                    ),
                    jail.bannedIps.length
                )}
                confirmLabel={_("Unban all")}
                variant="danger"
                onConfirm={async () => {
                    const res = await unbanAllInJail(jail.name, jail.bannedIps);
                    if (!res.ok)
                        throw new Error(res.output || _("Failed to unban IP addresses."));
                    setFeedback({
                        variant: "success",
                        text: cockpit.format(_("Unbanned all IP addresses in jail $0."), jail.name),
                    });
                    await onRefresh();
                }}
            />
        );
    };

    const openIpModal = (mode: "ban" | "unban", defaultJail?: string) => {
        if (!writable || status?.kind !== "ok" || !status.jailNames.length)
            return;
        Dialogs.show(
            <Fail2BanIpModal
                mode={mode}
                jails={status.jailNames}
                defaultJail={defaultJail}
                onSuccess={async msg => {
                    setFeedback({ variant: "success", text: msg });
                    await onRefresh();
                }}
            />
        );
    };

    if (installed === null)
        return <EmptyStatePanel loading title={_("Checking Fail2Ban status...")} />;

    if (!installed) {
        const tool = REQUIRED_TOOLS.fail2ban;
        return (
            <Card isPlain className="ct-card">
                <CardBody>
                    <EmptyStatePanel
                        icon={ExclamationCircleIcon}
                        title={_("Fail2Ban is not installed")}
                        paragraph={tool.installDescription()}
                        action={
                            writable
                                ? (
                                    <Button
                                        variant="primary"
                                        onClick={() => Dialogs.show(
                                            <ToolInstallDialog tool={tool} onInstalled={onInstalled} />
                                        )}
                                    >
                                        {_("Install Fail2Ban")}
                                    </Button>
                                )
                                : (superuser.configured ? <SuperuserButton /> : undefined)
                        }
                    />
                </CardBody>
            </Card>
        );
    }

    const serviceKebabItems: React.ReactNode[] = [];
    if (writable && serviceProxy) {
        if (isRunning) {
            serviceKebabItems.push(
                <DropdownItem key="reload" isDisabled={serviceBusy} onClick={handleReloadService}>
                    {_("Reload configuration")}
                </DropdownItem>,
                <DropdownItem
                    key="restart"
                    isDisabled={serviceBusy}
                    onClick={() => runServiceOperation(_("Fail2Ban service restarted."), () => serviceProxy.restart())}
                >
                    {_("Restart")}
                </DropdownItem>,
                <DropdownItem
                    key="stop"
                    isDisabled={serviceBusy}
                    onClick={() => runServiceOperation(_("Fail2Ban service stopped."), () => serviceProxy.stop())}
                >
                    {_("Stop")}
                </DropdownItem>
            );
        } else {
            serviceKebabItems.push(
                <DropdownItem
                    key="start"
                    isDisabled={serviceBusy}
                    onClick={() => runServiceOperation(_("Fail2Ban service started."), () => serviceProxy.start())}
                >
                    {_("Start")}
                </DropdownItem>
            );
        }
        serviceKebabItems.push(<Divider key="div-1" />);
    }
    serviceKebabItems.push(
        <DropdownItem
            key="unit"
            onClick={() => cockpit.jump(`/system/services#/${serviceUnit}`, cockpit.transport.host)}
        >
            {_("View service details")}
        </DropdownItem>,
        <DropdownItem key="refresh" onClick={() => onRefresh()}>
            {_("Refresh")}
        </DropdownItem>
    );

    const activeSince = serviceProxy?.unit?.ActiveEnterTimestamp
        ? timeformat.dateTime(serviceProxy.unit.ActiveEnterTimestamp / 1000)
        : null;

    let statusNode: React.ReactNode;
    if (serviceBusy) {
        statusNode = (
            <span className="security-status-inline">
                <Spinner size="sm" />
                <span>{_("Updating status...")}</span>
            </span>
        );
    } else if (isFailed) {
        statusNode = (
            <Flex alignItems={{ default: "alignItemsCenter" }} spaceItems={{ default: "spaceItemsSm" }}>
                <span className="security-status-inline security-status-failed">
                    <Icon status="danger"><ErrorCircleOIcon /></Icon>
                    <span>{_("Failed to start")}</span>
                </span>
                {writable && serviceProxy && (
                    <Button
                        variant="secondary"
                        size="sm"
                        onClick={() => runServiceOperation(_("Fail2Ban service started."), () => serviceProxy.start())}
                    >
                        {_("Start service")}
                    </Button>
                )}
            </Flex>
        );
    } else if (isRunning) {
        statusNode = (
            <Flex
                alignItems={{ default: "alignItemsCenter" }}
                columnGap={{ default: "columnGapMd" }}
                rowGap={{ default: "rowGapXs" }}
            >
                <span className="security-status-inline">
                    <Icon status="success"><OnRunningIcon /></Icon>
                    <span>{_("Running")}</span>
                </span>
                {activeSince && (
                    <span className="security-side-note">
                        {cockpit.format(_("Active since $0"), activeSince)}
                    </span>
                )}
            </Flex>
        );
    } else {
        statusNode = (
            <span className="security-status-inline">
                <Icon><OffIcon /></Icon>
                <span>{_("Not running")}</span>
            </span>
        );
    }

    const switchControl = serviceProxy ? (
        writable ? (
            <Switch
                id="fail2ban-service-switch"
                isChecked={isRunning && isEnabled}
                isDisabled={serviceBusy}
                label={isRunning ? _("Enabled") : _("Disabled")}
                aria-label={isRunning ? _("Stop and disable Fail2Ban") : _("Start and enable Fail2Ban")}
                onChange={handleServiceToggle}
            />
        ) : (
            <Tooltip content={_("You are not authorized to manage services.")}>
                <Switch
                    id="fail2ban-service-switch"
                    isChecked={isRunning && isEnabled}
                    isDisabled
                    label={isRunning ? _("Enabled") : _("Disabled")}
                    aria-label={_("Not authorized to manage Fail2Ban")}
                />
            </Tooltip>
        )
    ) : null;

    const jailColumns: ListingTableColumnProps[] = [
        { title: _("Jail"), header: true, sortable: true, props: { width: 25 } },
        { title: _("Currently failed"), sortable: true, props: { width: 15 } },
        { title: _("Total failed"), sortable: true, props: { width: 15 } },
        { title: _("Currently banned"), sortable: true, props: { width: 20 } },
        { title: _("Total banned"), sortable: true, props: { width: 15 } },
        ...(writable ? [{ title: "", props: { screenReaderText: _("Actions"), className: "pf-v6-c-table__action" } }] : []),
    ];

    const queryLower = searchText.trim().toLowerCase();
    const jailRows: ListingTableRowProps[] = filteredJails.map(jail => {
        const matchingIps = queryLower
            ? jail.bannedIps.filter(ip => ip.toLowerCase().includes(queryLower))
            : jail.bannedIps;
        const ipsToDisplay = matchingIps.length > 0 ? matchingIps : jail.bannedIps;

        const columns: ListingTableRowProps["columns"] = [
            { title: <span className="pf-v6-u-font-family-monospace-vf">{jail.name}</span>, sortKey: jail.name },
            { title: String(jail.currentlyFailed), sortKey: String(jail.currentlyFailed).padStart(8, "0") },
            { title: String(jail.totalFailed), sortKey: String(jail.totalFailed).padStart(8, "0") },
            {
                title: jail.currentlyBanned > 0
                    ? <Label isCompact color="orange">{jail.currentlyBanned}</Label>
                    : <span className="security-subtle-text">0</span>,
                sortKey: String(jail.currentlyBanned).padStart(8, "0"),
            },
            { title: String(jail.totalBanned), sortKey: String(jail.totalBanned).padStart(8, "0") },
        ];

        if (writable) {
            columns.push({
                title: (
                    <KebabDropdown
                        dropdownItems={[
                            <DropdownItem key="ban" onClick={() => openIpModal("ban", jail.name)}>
                                {_("Ban IP address")}
                            </DropdownItem>,
                            <DropdownItem key="unban" onClick={() => openIpModal("unban", jail.name)}>
                                {_("Unban IP address")}
                            </DropdownItem>,
                            <DropdownItem key="reload" onClick={() => handleReloadJail(jail.name)}>
                                {_("Reload jail")}
                            </DropdownItem>,
                            ...(jail.bannedIps.length > 0
                                ? [
                                    <Divider key="div" />,
                                    <DropdownItem
                                        key="unban-all"
                                        className="pf-m-danger"
                                        onClick={() => handleConfirmUnbanAll(jail)}
                                    >
                                        {_("Unban all IP addresses")}
                                    </DropdownItem>,
                                ]
                                : []),
                        ]}
                    />
                ),
                props: { className: "pf-v6-c-table__action" },
            });
        }

        const expandedContent = (
            <Stack hasGutter>
                {jail.error && (
                    <StackItem>
                        <Alert variant="warning" isInline title={jail.error} />
                    </StackItem>
                )}
                <StackItem>
                    <DescriptionList isHorizontal isCompact columnModifier={{ default: "1Col", lg: "2Col" }}>
                        {jail.banTime && (
                            <DescriptionListGroup>
                                <DescriptionListTerm>{_("Ban time")}</DescriptionListTerm>
                                <DescriptionListDescription>{jail.banTime}</DescriptionListDescription>
                            </DescriptionListGroup>
                        )}
                        {jail.findTime && (
                            <DescriptionListGroup>
                                <DescriptionListTerm>{_("Find time")}</DescriptionListTerm>
                                <DescriptionListDescription>{jail.findTime}</DescriptionListDescription>
                            </DescriptionListGroup>
                        )}
                        {jail.maxRetry && (
                            <DescriptionListGroup>
                                <DescriptionListTerm>{_("Max retry")}</DescriptionListTerm>
                                <DescriptionListDescription>{jail.maxRetry}</DescriptionListDescription>
                            </DescriptionListGroup>
                        )}
                        {jail.fileList.length > 0 && (
                            <DescriptionListGroup>
                                <DescriptionListTerm>{_("Monitored logs")}</DescriptionListTerm>
                                <DescriptionListDescription>
                                    <span className="pf-v6-u-font-family-monospace-vf security-mono-cell">
                                        {jail.fileList.join(", ")}
                                    </span>
                                </DescriptionListDescription>
                            </DescriptionListGroup>
                        )}
                    </DescriptionList>
                </StackItem>
                <StackItem>
                    <div className="security-banned-ips">
                        <div className="security-banned-ips__label">{_("Banned IP addresses")}</div>
                        {ipsToDisplay.length === 0 ? (
                            <span className="security-subtle-text">{_("No IP addresses are currently banned in this jail.")}</span>
                        ) : (
                            <LabelGroup
                                numLabels={15}
                                aria-label={_("Banned IP addresses")}
                                expandedText={_("Show less")}
                                collapsedText={cockpit.format(_("$0 more"), "${remaining}")}
                            >
                                {ipsToDisplay.map(ip => (
                                    <Label
                                        key={ip}
                                        isCompact
                                        variant="outline"
                                        color="red"
                                        className="pf-v6-u-font-family-monospace-vf"
                                        closeBtnAriaLabel={cockpit.format(_("Unban $0"), ip)}
                                        onClose={writable ? () => handleConfirmUnban(jail.name, ip) : undefined}
                                    >
                                        {ip}
                                    </Label>
                                ))}
                            </LabelGroup>
                        )}
                    </div>
                </StackItem>
            </Stack>
        );

        return {
            props: { key: jail.name, "data-row-id": jail.name },
            columns,
            hasPadding: true,
            initiallyExpanded: filteredJails.length === 1 || Boolean(queryLower && matchingIps.length > 0),
            expandedContent,
        };
    });

    const jailsToolbar = (
        <Toolbar id="fail2ban-jails-toolbar">
            <ToolbarContent className="security-card-toolbar">
                {status?.kind === "ok" && status.jails.length > 0 && (
                    <ToolbarItem>
                        <SearchInput
                            id="fail2ban-jails-search"
                            aria-label={_("Filter jails or banned IPs")}
                            placeholder={_("Filter jails or banned IPs")}
                            resetButtonLabel={_("Clear")}
                            value={searchText}
                            onChange={(_ev, val) => setSearchText(val)}
                            onClear={() => setSearchText("")}
                        />
                    </ToolbarItem>
                )}
                {writable && status?.kind === "ok" && status.jails.length > 0 && (
                    <ToolbarItem>
                        <Button
                            id="fail2ban-ban-ip-button"
                            variant="primary"
                            onClick={() => openIpModal("ban")}
                        >
                            {_("Ban IP")}
                        </Button>
                    </ToolbarItem>
                )}
            </ToolbarContent>
        </Toolbar>
    );

    return (
        <Stack hasGutter>
            {feedback && (
                <StackItem>
                    <InlineNotification
                        type={feedback.variant}
                        text={feedback.text}
                        detail={feedback.detail}
                        onDismiss={() => setFeedback(null)}
                    />
                </StackItem>
            )}

            <StackItem>
                <Card isPlain className="ct-card" id="fail2ban-service-card">
                    <CardHeader
                        actions={{
                            actions: (
                                <Flex alignItems={{ default: "alignItemsCenter" }} spaceItems={{ default: "spaceItemsSm" }}>
                                    {loading && <Spinner size="md" aria-label={_("Loading...")} />}
                                    <KebabDropdown
                                        toggleButtonId="fail2ban-service-actions"
                                        dropdownItems={serviceKebabItems}
                                    />
                                </Flex>
                            ),
                        }}
                    >
                        <Flex alignItems={{ default: "alignItemsCenter" }} spaceItems={{ default: "spaceItemsMd" }}>
                            <CardTitle component="h2">{_("Fail2Ban")}</CardTitle>
                            {switchControl}
                        </Flex>
                    </CardHeader>
                    <CardBody>
                        <DescriptionList
                            isHorizontal
                            isCompact
                            columnModifier={{ default: "1Col", xl: "2Col" }}
                        >
                            <DescriptionListGroup>
                                <DescriptionListTerm>{_("Status")}</DescriptionListTerm>
                                <DescriptionListDescription>{statusNode}</DescriptionListDescription>
                            </DescriptionListGroup>
                            <DescriptionListGroup>
                                <DescriptionListTerm>{_("Automatic startup")}</DescriptionListTerm>
                                <DescriptionListDescription>
                                    {isEnabled ? (
                                        <span className="security-status-inline">
                                            <Icon status="success"><OkIcon /></Icon>
                                            <span>{_("Automatically starts")}</span>
                                        </span>
                                    ) : (
                                        <span className="security-status-inline">
                                            <Icon><OffIcon /></Icon>
                                            <span>{_("Disabled")}</span>
                                        </span>
                                    )}
                                </DescriptionListDescription>
                            </DescriptionListGroup>
                            <DescriptionListGroup>
                                <DescriptionListTerm>{_("Service unit")}</DescriptionListTerm>
                                <DescriptionListDescription>
                                    <Button
                                        variant="link"
                                        isInline
                                        onClick={() => cockpit.jump(`/system/services#/${serviceUnit}`, cockpit.transport.host)}
                                    >
                                        {serviceUnit}
                                    </Button>
                                </DescriptionListDescription>
                            </DescriptionListGroup>
                            <DescriptionListGroup>
                                <DescriptionListTerm>{_("Active jails")}</DescriptionListTerm>
                                <DescriptionListDescription>
                                    {status?.kind === "ok"
                                        ? String(status.jails.length)
                                        : status?.kind === "permission"
                                            ? <span className="security-subtle-text">{_("Administrative access required")}</span>
                                            : "—"}
                                </DescriptionListDescription>
                            </DescriptionListGroup>
                            <DescriptionListGroup>
                                <DescriptionListTerm>{_("Currently banned")}</DescriptionListTerm>
                                <DescriptionListDescription>
                                    {status?.kind === "ok"
                                        ? (status.totalCurrentlyBanned > 0
                                            ? <Label isCompact color="orange">{status.totalCurrentlyBanned}</Label>
                                            : "0")
                                        : "—"}
                                </DescriptionListDescription>
                            </DescriptionListGroup>
                        </DescriptionList>
                    </CardBody>
                </Card>
            </StackItem>

            <StackItem>
                <Card isPlain className="ct-card" id="fail2ban-jails-card">
                    <CardHeader actions={{ actions: jailsToolbar }}>
                        <Flex alignItems={{ default: "alignItemsCenter" }} spaceItems={{ default: "spaceItemsSm" }}>
                            <CardTitle component="h2">{_("Jails")}</CardTitle>
                            {status?.kind === "ok" && (
                                <Badge isRead>
                                    {searchText.trim()
                                        ? `${filteredJails.length} / ${status.jails.length}`
                                        : status.jails.length}
                                </Badge>
                            )}
                        </Flex>
                    </CardHeader>
                    <CardBody className="contains-list">
                        {!status && loading ? (
                            <EmptyStatePanel loading title={_("Loading jails...")} />
                        ) : status?.kind === "permission" ? (
                            <EmptyStatePanel
                                icon={LockIcon}
                                title={_("Administrative access required")}
                                paragraph={status.message || _("Administrative access is required to inspect Fail2Ban jails and manage banned IP addresses.")}
                                action={superuser.configured ? <SuperuserButton /> : undefined}
                            />
                        ) : status?.kind === "stopped" ? (
                            <EmptyStatePanel
                                icon={OffIcon}
                                title={_("Fail2Ban is not running")}
                                paragraph={_("Start the Fail2Ban service to monitor jails and manage banned IP addresses.")}
                                action={
                                    writable && serviceProxy
                                        ? (
                                            <Button
                                                variant="primary"
                                                isLoading={serviceBusy}
                                                onClick={() => runServiceOperation(_("Fail2Ban service started."), () => serviceProxy.start())}
                                            >
                                                {_("Start service")}
                                            </Button>
                                        )
                                        : undefined
                                }
                            />
                        ) : status?.kind === "error" ? (
                            <EmptyStatePanel
                                icon={ExclamationCircleIcon}
                                title={_("Unable to load Fail2Ban jails")}
                                paragraph={status.message}
                                action={_("Retry")}
                                onAction={() => onRefresh()}
                            />
                        ) : (
                            <div className="security-table-scroll">
                                <ListingTable
                                    id="fail2ban-jails-table"
                                    aria-label={_("Fail2Ban jails")}
                                    variant="compact"
                                    gridBreakPoint=""
                                    columns={jailColumns}
                                    rows={jailRows}
                                    sortBy={{ index: 0, direction: SortByDirection.asc }}
                                    emptyComponent={
                                        searchText.trim() ? (
                                            <EmptyStatePanel
                                                icon={SearchIcon}
                                                title={_("No matching jails")}
                                                paragraph={_("No jails or banned IP addresses match your search.")}
                                                action={_("Clear filter")}
                                                actionVariant="link"
                                                onAction={() => setSearchText("")}
                                            />
                                        ) : (
                                            <EmptyStatePanel
                                                title={_("No active jails")}
                                                paragraph={_("No Fail2Ban jails are currently enabled in your configuration.")}
                                            />
                                        )
                                    }
                                />
                            </div>
                        )}
                    </CardBody>
                </Card>
            </StackItem>
        </Stack>
    );
};
