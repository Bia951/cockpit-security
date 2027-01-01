/* SPDX-License-Identifier: LGPL-2.1-or-later */

import cockpit from "cockpit";
import React, { useMemo, useState } from "react";

import { Alert, AlertActionLink } from "@patternfly/react-core/dist/esm/components/Alert/index.js";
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
import { Flex, FlexItem } from "@patternfly/react-core/dist/esm/layouts/Flex/index.js";
import { Icon } from "@patternfly/react-core/dist/esm/components/Icon/index.js";
import { Label } from "@patternfly/react-core/dist/esm/components/Label/index.js";
import { Pagination, PaginationVariant } from "@patternfly/react-core/dist/esm/components/Pagination/index.js";
import { SearchInput } from "@patternfly/react-core/dist/esm/components/SearchInput/index.js";
import { Spinner } from "@patternfly/react-core/dist/esm/components/Spinner/index.js";
import { Stack, StackItem } from "@patternfly/react-core/dist/esm/layouts/Stack/index.js";
import { Switch } from "@patternfly/react-core/dist/esm/components/Switch/index.js";
import { Toolbar, ToolbarContent, ToolbarItem } from "@patternfly/react-core/dist/esm/components/Toolbar/index.js";
import { Tooltip } from "@patternfly/react-core/dist/esm/components/Tooltip/index.js";
import {
    ExclamationCircleIcon,
    ExclamationTriangleIcon,
    LockIcon,
    OffIcon,
    OnRunningIcon,
    SearchIcon,
} from "@patternfly/react-icons";
import { SortByDirection } from "@patternfly/react-table";

import { KebabDropdown } from "cockpit-components-dropdown";
import { EmptyStatePanel } from "cockpit-components-empty-state.jsx";
import { InlineNotification } from "cockpit-components-inline-notification.jsx";
import { SimpleSelect } from "cockpit-components-simple-select";
import { ListingTable, type ListingTableColumnProps, type ListingTableRowProps } from "cockpit-components-table.jsx";
import { useDialogs } from "dialogs.jsx";
import { SuperuserButton } from "superuser-dialogs";
import { superuser } from "superuser.js";
import { useEvent } from "hooks";
import { fmt_to_fragments } from "utils";

import {
    FIREWALL_BACKENDS,
    FIREWALL_BACKEND_ORDER,
    FIREWALL_CONTEXT,
    type FirewallBackendId,
    type FirewallCell,
    type FirewallDeleteSpec,
    type FirewallReadResult,
} from "../backend/firewall";
import {
    REQUIRED_TOOLS,
    executeCommandSteps,
    formatError,
    summarizeOutput,
    type ToolId,
} from "../backend/system";
import { ConfirmActionDialog } from "./confirm-dialog";
import { FirewallRuleModal } from "./firewall-rule-modal";
import { ToolInstallDialog } from "./install-dialog";

const _ = cockpit.gettext;

interface ActionFeedback {
    variant: "success" | "danger" | "info";
    text: string;
    detail?: string;
}

export interface FirewallPanelProps {
    backendId: FirewallBackendId;
    availableBackends: FirewallBackendId[];
    backendsReady: boolean;
    loading: boolean;
    result: FirewallReadResult | null;
    selectedZone: string;
    onSelectZone: (zone: string) => void;
    onRefresh: () => Promise<void>;
    onInstalled: (toolId: ToolId) => Promise<void>;
}

function getActionLabelColor(value: string): "green" | "red" | "orange" | "purple" | "grey" {
    const upper = value.trim().toUpperCase();
    if (upper === "ALLOW" || upper === "ACCEPT")
        return "green";
    if (upper === "DENY" || upper === "DROP")
        return "red";
    if (upper === "REJECT")
        return "orange";
    if (upper === "LIMIT")
        return "purple";
    return "grey";
}

function renderCellContent(cell: FirewallCell): React.ReactNode {
    if (cell.kind === "action") {
        return (
            <Label isCompact variant="outline" color={getActionLabelColor(cell.text)}>
                {cell.text}
            </Label>
        );
    }

    if (cell.kind === "persistence") {
        if (cell.persistenceScope === "runtime")
            return <Label isCompact variant="outline" color="orange">{cell.text}</Label>;
        if (cell.persistenceScope === "permanent")
            return <Label isCompact variant="outline" color="grey">{cell.text}</Label>;
        return <span className="security-subtle-text">{cell.text}</span>;
    }

    if (cell.kind === "badge") {
        return <Label isCompact variant="outline" color="blue">{cell.text}</Label>;
    }

    if (cell.kind === "mono") {
        return (
            <Flex spaceItems={{ default: "spaceItemsXs" }} alignItems={{ default: "alignItemsCenter" }} flexWrap={{ default: "wrap" }}>
                <FlexItem>
                    <span className="pf-v6-u-font-family-monospace-vf security-mono-cell">{cell.text}</span>
                </FlexItem>
                {cell.badge && (
                    <FlexItem>
                        <Label isCompact variant="outline" color="grey">{cell.badge}</Label>
                    </FlexItem>
                )}
            </Flex>
        );
    }

    return cell.text;
}

function renderStatusWithIcon(tone: "success" | "warning" | "danger" | "neutral", text: string): React.ReactNode {
    if (tone === "success") {
        return (
            <span className="security-status-inline">
                <Icon status="success"><OnRunningIcon /></Icon>
                <span>{text}</span>
            </span>
        );
    }
    if (tone === "warning") {
        return (
            <span className="security-status-inline">
                <Icon status="warning"><ExclamationTriangleIcon /></Icon>
                <span>{text}</span>
            </span>
        );
    }
    if (tone === "danger") {
        return (
            <span className="security-status-inline">
                <Icon status="danger"><ExclamationCircleIcon /></Icon>
                <span>{text}</span>
            </span>
        );
    }
    return (
        <span className="security-status-inline">
            <Icon><OffIcon /></Icon>
            <span>{text}</span>
        </span>
    );
}

export const FirewallPanel: React.FC<FirewallPanelProps> = ({
    backendId,
    availableBackends,
    backendsReady,
    loading,
    result,
    selectedZone,
    onSelectZone,
    onRefresh,
    onInstalled,
}) => {
    useEvent(superuser, "changed");
    const Dialogs = useDialogs();
    const backend = FIREWALL_BACKENDS[backendId];
    const writable = superuser.allowed === true;

    const [searchText, setSearchText] = useState("");
    const [categoryFilter, setCategoryFilter] = useState("all");
    const [page, setPage] = useState(1);
    const [perPage, setPerPage] = useState(15);
    const [busyAction, setBusyAction] = useState(false);
    const [feedback, setFeedback] = useState<ActionFeedback | null>(null);

    // Reset filter/pagination when backend changes
    const [lastBackendId, setLastBackendId] = useState(backendId);
    if (lastBackendId !== backendId) {
        setLastBackendId(backendId);
        setSearchText("");
        setCategoryFilter("all");
        setPage(1);
        setFeedback(null);
    }

    const okResult = result?.kind === "ok" ? result : null;

    const filteredRows = useMemo(() => {
        if (!okResult)
            return [];
        const query = searchText.trim().toLowerCase();
        return okResult.rows.filter(row => {
            if (categoryFilter !== "all" && row.category !== categoryFilter)
                return false;
            if (query && !row.filterText.includes(query))
                return false;
            return true;
        });
    }, [okResult, searchText, categoryFilter]);

    const totalPages = Math.max(1, Math.ceil(filteredRows.length / perPage));
    const currentPage = Math.min(page, totalPages);
    const pagedRows = useMemo(() => {
        const start = (currentPage - 1) * perPage;
        return filteredRows.slice(start, start + perPage);
    }, [filteredRows, currentPage, perPage]);

    const runQuickAction = async (actionKey: "enable" | "disable" | "reload" | "persist") => {
        if (!writable)
            return;
        const quick = backend.quickActions(
            FIREWALL_CONTEXT,
            okResult?.persist || null,
            { zone: okResult?.activeZone || selectedZone || undefined }
        )[actionKey];
        if (!quick)
            return;

        const perform = async () => {
            setBusyAction(true);
            try {
                const res = await executeCommandSteps(quick.steps);
                if (!res.ok)
                    throw new Error(res.output || cockpit.format(_("$0 failed."), quick.label));
                setFeedback({
                    variant: "success",
                    text: quick.label,
                    detail: res.output && res.output !== quick.label ? res.output : undefined,
                });
                await onRefresh();
            } finally {
                setBusyAction(false);
            }
        };

        if (quick.confirmMessage) {
            Dialogs.show(
                <ConfirmActionDialog
                    id={`firewall-confirm-${actionKey}`}
                    title={quick.confirmTitle || quick.label}
                    warning={quick.confirmMessage}
                    confirmLabel={quick.confirmLabel || _("Continue")}
                    variant={quick.danger ? "danger" : "primary"}
                    onConfirm={perform}
                />
            );
            return;
        }

        try {
            await perform();
        } catch (err) {
            const msg = formatError(err);
            setFeedback({
                variant: "danger",
                text: summarizeOutput(msg, false),
                detail: msg,
            });
        }
    };

    const handleDeleteRule = (deleteSpec: FirewallDeleteSpec) => {
        if (!writable || deleteSpec.disabled)
            return;
        const plan = backend.buildDeleteRule(FIREWALL_CONTEXT, deleteSpec);
        if (!plan)
            return;

        const managerWarning = okResult?.manager
            ? " " + cockpit.format(_("$0 currently manages host rules; direct edits may be overwritten on reload."), okResult.manager)
            : "";

        Dialogs.show(
            <ConfirmActionDialog
                id="firewall-delete-rule-dialog"
                title={cockpit.format(_("Delete $0?"), deleteSpec.description)}
                warning={_("This rule will be removed immediately and cannot be undone.") + managerWarning}
                confirmLabel={_("Delete")}
                variant="danger"
                onConfirm={async () => {
                    const res = await executeCommandSteps(plan.steps);
                    if (!res.ok)
                        throw new Error(res.output || _("Failed to delete rule."));
                    setFeedback({
                        variant: "success",
                        text: cockpit.format(_("Deleted $0."), deleteSpec.description),
                    });
                    await onRefresh();
                }}
            />
        );
    };

    const handleOpenAddModal = () => {
        if (!writable || okResult?.readOnly)
            return;

        const existingServices = backendId === "firewalld" && okResult
            ? okResult.rows.filter(r => r.category === "service").map(r => r.cells[1]?.text || "")
            : [];
        const managerWarning = okResult?.manager
            ? cockpit.format(_("$0 manages firewall rules on this host; direct edits may be overwritten when it reloads."), okResult.manager)
            : undefined;

        Dialogs.show(
            <FirewallRuleModal
                backend={backend}
                chains={okResult?.chains || []}
                activeZone={okResult?.activeZone}
                existingServices={existingServices}
                managerWarning={managerWarning}
                onSuccess={async msg => {
                    setFeedback({ variant: "success", text: msg });
                    await onRefresh();
                }}
            />
        );
    };

    const openInstallTool = (toolId: ToolId) => {
        if (!writable)
            return;
        Dialogs.show(
            <ToolInstallDialog
                tool={REQUIRED_TOOLS[toolId]}
                onInstalled={() => onInstalled(toolId)}
            />
        );
    };

    // Initial detection loading state
    if (!backendsReady) {
        return <EmptyStatePanel loading title={_("Detecting firewall backends...")} />;
    }

    // No firewall backend installed at all
    if (availableBackends.length === 0) {
        const defaultTool = REQUIRED_TOOLS.ufw;
        const otherTools = FIREWALL_BACKEND_ORDER.filter(id => id !== "ufw").map(id => REQUIRED_TOOLS[id]);
        return (
            <Card isPlain className="ct-card">
                <CardBody>
                    <EmptyStatePanel
                        icon={ExclamationCircleIcon}
                        title={_("No firewall backend is installed")}
                        paragraph={_("Install a firewall manager such as UFW, firewalld, nftables, or iptables to configure firewall rules.")}
                        action={
                            writable
                                ? (
                                    <Button variant="primary" onClick={() => openInstallTool(defaultTool.id)}>
                                        {cockpit.format(_("Install $0"), defaultTool.label)}
                                    </Button>
                                )
                                : (superuser.configured ? <SuperuserButton /> : undefined)
                        }
                        secondary={
                            writable
                                ? otherTools.map(tool => (
                                    <Button key={tool.id} variant="link" onClick={() => openInstallTool(tool.id)}>
                                        {cockpit.format(_("Install $0"), tool.label)}
                                    </Button>
                                ))
                                : undefined
                        }
                    />
                </CardBody>
            </Card>
        );
    }

    // Selected backend missing
    if (!availableBackends.includes(backendId)) {
        const tool = REQUIRED_TOOLS[backend.toolId];
        return (
            <Card isPlain className="ct-card">
                <CardBody>
                    <EmptyStatePanel
                        icon={ExclamationCircleIcon}
                        title={cockpit.format(_("$0 is not installed"), tool.label)}
                        paragraph={tool.installDescription()}
                        action={
                            writable
                                ? (
                                    <Button variant="primary" onClick={() => openInstallTool(tool.id)}>
                                        {cockpit.format(_("Install $0"), tool.label)}
                                    </Button>
                                )
                                : (superuser.configured ? <SuperuserButton /> : undefined)
                        }
                    />
                </CardBody>
            </Card>
        );
    }

    const canToggle = backend.capabilities.includes("enable") && backend.capabilities.includes("disable") && okResult !== null && okResult.active !== null;
    const canReload = writable && backend.capabilities.includes("reload") && !okResult?.readOnly;
    const canPersist = writable &&
        backend.capabilities.includes("persist") &&
        !okResult?.readOnly &&
        !okResult?.persist?.blocked &&
        okResult?.persist?.state !== "saved" &&
        okResult?.persist?.state !== "managed";
    const canAddRule = writable && backend.capabilities.includes("addRule") && !okResult?.readOnly;
    const canDeleteRule = writable && backend.capabilities.includes("deleteRule") && !okResult?.readOnly;

    const overviewKebabItems: React.ReactNode[] = [];
    if (canReload) {
        overviewKebabItems.push(
            <DropdownItem key="reload" isDisabled={busyAction} onClick={() => runQuickAction("reload")}>
                {_("Reload rules")}
            </DropdownItem>
        );
    }
    if (canPersist) {
        overviewKebabItems.push(
            <DropdownItem key="persist" isDisabled={busyAction} onClick={() => runQuickAction("persist")}>
                {backendId === "firewalld" ? _("Save runtime to permanent") : _("Save rules")}
            </DropdownItem>
        );
    }
    if (overviewKebabItems.length > 0)
        overviewKebabItems.push(<Divider key="div-1" />);
    if (okResult?.serviceUnit || result?.serviceUnit) {
        const unit = okResult?.serviceUnit || result?.serviceUnit;
        overviewKebabItems.push(
            <DropdownItem
                key="service"
                onClick={() => cockpit.jump(`/system/services#/${unit}`, cockpit.transport.host)}
            >
                {_("View service details")}
            </DropdownItem>
        );
    }
    overviewKebabItems.push(
        <DropdownItem key="refresh" onClick={() => onRefresh()}>
            {_("Refresh")}
        </DropdownItem>
    );

    const switchControl = canToggle && okResult ? (
        writable ? (
            <Switch
                id={`firewall-switch-${backendId}`}
                isChecked={Boolean(okResult.active)}
                isDisabled={busyAction}
                label={okResult.active ? _("Enabled") : _("Disabled")}
                aria-label={okResult.active ? _("Disable firewall") : _("Enable firewall")}
                onChange={(_ev, checked) => runQuickAction(checked ? "enable" : "disable")}
            />
        ) : (
            <Tooltip content={_("You are not authorized to modify the firewall.")}>
                <Switch
                    id={`firewall-switch-${backendId}`}
                    isChecked={Boolean(okResult.active)}
                    isDisabled
                    label={okResult.active ? _("Enabled") : _("Disabled")}
                    aria-label={_("Not authorized to modify the firewall")}
                />
            </Tooltip>
        )
    ) : null;

    const overviewActions = (
        <Flex alignItems={{ default: "alignItemsCenter" }} spaceItems={{ default: "spaceItemsSm" }}>
            {loading && <Spinner size="md" aria-label={_("Loading...")} />}
            {backendId === "firewalld" && okResult?.zones && okResult.zones.length > 1 && (
                <SimpleSelect
                    aria-label={_("Firewall zone")}
                    selected={okResult.activeZone || selectedZone}
                    onSelect={zone => onSelectZone(zone)}
                    toggleProps={{ id: "firewalld-zone-select" }}
                    options={okResult.zones.map(zone => ({
                        value: zone,
                        content: cockpit.format(_("Zone: $0"), zone),
                    }))}
                />
            )}
            {canPersist && (
                <Button
                    variant="secondary"
                    isDisabled={busyAction}
                    onClick={() => runQuickAction("persist")}
                >
                    {backendId === "firewalld" ? _("Save runtime to permanent") : _("Save rules")}
                </Button>
            )}
            <KebabDropdown
                toggleButtonId="firewall-overview-actions"
                dropdownItems={overviewKebabItems}
            />
        </Flex>
    );

    // Prepare table columns and rows
    const showRowActionsColumn = Boolean(okResult && okResult.rows.some(r => r.deleteSpec) && canDeleteRule);
    const tableColumns: ListingTableColumnProps[] = okResult
        ? [
            ...okResult.columns.map(col => ({
                title: col.title,
                header: col.header,
                sortable: col.sortable,
                props: col.width ? { width: col.width } : undefined,
            })),
            ...(showRowActionsColumn
                ? [{ title: "", props: { screenReaderText: _("Actions"), className: "pf-v6-c-table__action" } }]
                : []),
        ]
        : [];

    const tableRows: ListingTableRowProps[] = pagedRows.map(row => {
        const columns: ListingTableRowProps["columns"] = row.cells.map(cell => ({
            title: renderCellContent(cell),
            sortKey: cell.sortKey ?? cell.text,
        }));

        if (showRowActionsColumn) {
            let actionTitle: React.ReactNode = null;
            if (row.deleteSpec && !row.deleteSpec.disabled) {
                actionTitle = (
                    <KebabDropdown
                        dropdownItems={[
                            <DropdownItem
                                key="delete"
                                className="pf-m-danger"
                                onClick={() => handleDeleteRule(row.deleteSpec!)}
                            >
                                {row.deleteSpec.label || _("Delete")}
                            </DropdownItem>,
                        ]}
                    />
                );
            } else if (row.deleteSpec?.disabled) {
                actionTitle = (
                    <span className="security-subtle-text">
                        {row.deleteSpec.disabledReason || _("Managed externally")}
                    </span>
                );
            }

            columns.push({
                title: actionTitle,
                props: { className: "pf-v6-c-table__action" },
            });
        }

        return {
            props: { key: row.id, "data-row-id": row.id },
            columns,
            hasPadding: Boolean(row.expandedDetails),
            expandedContent: row.expandedDetails ? (
                <DescriptionList isHorizontal isCompact>
                    {row.expandedDetails.map(([term, desc]) => (
                        <DescriptionListGroup key={term}>
                            <DescriptionListTerm>{term}</DescriptionListTerm>
                            <DescriptionListDescription>
                                <span className="pf-v6-u-font-family-monospace-vf security-mono-cell">{desc}</span>
                            </DescriptionListDescription>
                        </DescriptionListGroup>
                    ))}
                </DescriptionList>
            ) : undefined,
        };
    });

    const hasActiveFilters = searchText.trim() !== "" || categoryFilter !== "all";
    const clearFilters = () => {
        setSearchText("");
        setCategoryFilter("all");
        setPage(1);
    };

    const rulesToolbar = (
        <Toolbar id="firewall-rules-toolbar">
            <ToolbarContent className="security-card-toolbar">
                {okResult && okResult.rows.length > 0 && (
                    <ToolbarItem>
                        <SearchInput
                            id="firewall-rules-search"
                            aria-label={_("Filter rules")}
                            placeholder={_("Filter rules")}
                            resetButtonLabel={_("Clear")}
                            value={searchText}
                            onChange={(_ev, val) => {
                                setSearchText(val);
                                setPage(1);
                            }}
                            onClear={() => {
                                setSearchText("");
                                setPage(1);
                            }}
                        />
                    </ToolbarItem>
                )}
                {okResult && okResult.categories.length > 1 && (
                    <ToolbarItem>
                        <SimpleSelect
                            aria-label={okResult.categoryFilterLabel || _("Filter category")}
                            selected={categoryFilter}
                            onSelect={val => {
                                setCategoryFilter(val);
                                setPage(1);
                            }}
                            toggleProps={{ id: "firewall-rules-category-filter" }}
                            options={[
                                { value: "all", content: okResult.categoryFilterLabel || _("All") },
                                ...okResult.categories.map(cat => ({ value: cat.value, content: cat.label })),
                            ]}
                        />
                    </ToolbarItem>
                )}
                {canAddRule && (
                    <ToolbarItem>
                        <Button
                            id="firewall-add-rule-button"
                            variant="primary"
                            isDisabled={busyAction}
                            onClick={handleOpenAddModal}
                        >
                            {backend.addRuleLabel()}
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

            {okResult?.notices.map(notice => (
                <StackItem key={notice.id}>
                    <Alert
                        isInline
                        variant={notice.variant}
                        title={notice.title}
                        actionLinks={
                            notice.action === "persist" && canPersist
                                ? (
                                    <AlertActionLink onClick={() => runQuickAction("persist")}>
                                        {notice.actionLabel || _("Save rules")}
                                    </AlertActionLink>
                                )
                                : undefined
                        }
                    >
                        {notice.detail && <p>{notice.detail}</p>}
                    </Alert>
                </StackItem>
            ))}

            <StackItem>
                <Card isPlain className="ct-card" id="firewall-overview-card">
                    <CardHeader actions={{ actions: overviewActions }}>
                        <Flex alignItems={{ default: "alignItemsCenter" }} spaceItems={{ default: "spaceItemsMd" }}>
                            <CardTitle component="h2">{backend.label}</CardTitle>
                            {switchControl}
                            {okResult?.readOnly && (
                                <Label isCompact color="grey" icon={<LockIcon />}>
                                    {_("Read-only")}
                                </Label>
                            )}
                        </Flex>
                    </CardHeader>
                    <CardBody>
                        {!result && loading ? (
                            <EmptyStatePanel loading title={_("Loading firewall status...")} />
                        ) : okResult ? (
                            <DescriptionList
                                isHorizontal
                                isCompact
                                columnModifier={{ default: "1Col", xl: "2Col" }}
                            >
                                <DescriptionListGroup>
                                    <DescriptionListTerm>{_("Status")}</DescriptionListTerm>
                                    <DescriptionListDescription>
                                        <Flex
                                            alignItems={{ default: "alignItemsCenter" }}
                                            columnGap={{ default: "columnGapMd" }}
                                            rowGap={{ default: "rowGapXs" }}
                                        >
                                            <FlexItem>{renderStatusWithIcon(okResult.tone, okResult.statusText)}</FlexItem>
                                            <FlexItem><span className="security-side-note">{okResult.summary}</span></FlexItem>
                                        </Flex>
                                    </DescriptionListDescription>
                                </DescriptionListGroup>
                                {okResult.details
                                    .filter(([term]) => term !== _("Status"))
                                    .map(([term, value]) => (
                                        <DescriptionListGroup key={term}>
                                            <DescriptionListTerm>{term}</DescriptionListTerm>
                                            <DescriptionListDescription>{value}</DescriptionListDescription>
                                        </DescriptionListGroup>
                                    ))}
                            </DescriptionList>
                        ) : result?.kind === "permission" ? (
                            <DescriptionList isHorizontal isCompact>
                                {result.details.map(([term, value]) => (
                                    <DescriptionListGroup key={term}>
                                        <DescriptionListTerm>{term}</DescriptionListTerm>
                                        <DescriptionListDescription>{value}</DescriptionListDescription>
                                    </DescriptionListGroup>
                                ))}
                            </DescriptionList>
                        ) : result?.kind === "error" ? (
                            <Alert
                                isInline
                                variant="danger"
                                title={_("Unable to load firewall status")}
                            >
                                <p>{summarizeOutput(result.message, false)}</p>
                            </Alert>
                        ) : null}
                    </CardBody>
                </Card>
            </StackItem>

            <StackItem>
                <Card isPlain className="ct-card" id="firewall-rules-card">
                    <CardHeader actions={{ actions: rulesToolbar }}>
                        <Flex alignItems={{ default: "alignItemsCenter" }} spaceItems={{ default: "spaceItemsSm" }}>
                            <CardTitle component="h2">
                                {backendId === "firewalld" ? _("Services and rules") : _("Rules")}
                            </CardTitle>
                            {okResult && (
                                <Badge isRead>
                                    {hasActiveFilters
                                        ? `${filteredRows.length} / ${okResult.rows.length}`
                                        : okResult.rows.length}
                                </Badge>
                            )}
                        </Flex>
                    </CardHeader>
                    <CardBody className="contains-list">
                        {!result && loading ? (
                            <EmptyStatePanel loading title={_("Loading rules...")} />
                        ) : result?.kind === "permission" ? (
                            <EmptyStatePanel
                                icon={LockIcon}
                                title={_("Administrative access required")}
                                paragraph={result.summary}
                                action={superuser.configured ? <SuperuserButton /> : undefined}
                            />
                        ) : result?.kind === "error" ? (
                            <EmptyStatePanel
                                icon={ExclamationCircleIcon}
                                title={_("Unable to load firewall rules")}
                                paragraph={summarizeOutput(result.message, false)}
                                action={_("Retry")}
                                onAction={() => onRefresh()}
                            />
                        ) : (
                            <>
                                <div className="security-table-scroll">
                                    <ListingTable
                                        id="firewall-rules-table"
                                        aria-label={_("Firewall rules")}
                                        variant="compact"
                                        gridBreakPoint=""
                                        columns={tableColumns}
                                        rows={tableRows}
                                        sortBy={{ index: 0, direction: SortByDirection.asc }}
                                        emptyComponent={
                                            hasActiveFilters ? (
                                                <EmptyStatePanel
                                                    icon={SearchIcon}
                                                    title={_("No matching rules")}
                                                    paragraph={_("No firewall rules match the current filter criteria.")}
                                                    action={_("Clear filter")}
                                                    actionVariant="link"
                                                    onAction={clearFilters}
                                                />
                                            ) : (
                                                <EmptyStatePanel
                                                    title={okResult?.emptyText || _("No firewall rules configured.")}
                                                    action={
                                                        canAddRule
                                                            ? (
                                                                <Button variant="primary" onClick={handleOpenAddModal}>
                                                                    {backend.addRuleLabel()}
                                                                </Button>
                                                            )
                                                            : undefined
                                                    }
                                                />
                                            )
                                        }
                                    />
                                </div>
                                {filteredRows.length > perPage && (
                                    <div className="security-table-pagination">
                                        <Pagination
                                            itemCount={filteredRows.length}
                                            perPage={perPage}
                                            page={currentPage}
                                            variant={PaginationVariant.bottom}
                                            isCompact
                                            titles={{
                                                itemsPerPage: _("Items per page"),
                                                perPageSuffix: _("per page"),
                                                ofWord: _("of"),
                                                optionsToggleAriaLabel: _("Items per page"),
                                                currPageAriaLabel: _("Current page"),
                                                paginationAriaLabel: _("Pagination"),
                                                toFirstPageAriaLabel: _("Go to first page"),
                                                toPreviousPageAriaLabel: _("Go to previous page"),
                                                toNextPageAriaLabel: _("Go to next page"),
                                                toLastPageAriaLabel: _("Go to last page"),
                                            }}
                                            toggleTemplate={({ firstIndex, lastIndex, itemCount }) =>
                                                fmt_to_fragments(
                                                    _("$0 of $1"),
                                                    <b>{`${firstIndex ?? 0} - ${lastIndex ?? 0}`}</b>,
                                                    <b>{itemCount ?? 0}</b>
                                                )
                                            }
                                            perPageOptions={[
                                                { title: "15", value: 15 },
                                                { title: "25", value: 25 },
                                                { title: "50", value: 50 },
                                                { title: "100", value: 100 },
                                            ]}
                                            onSetPage={(_ev, nextPage) => setPage(nextPage)}
                                            onPerPageSelect={(_ev, nextPerPage) => {
                                                setPerPage(nextPerPage);
                                                setPage(1);
                                            }}
                                        />
                                    </div>
                                )}
                            </>
                        )}
                    </CardBody>
                </Card>
            </StackItem>
        </Stack>
    );
};
