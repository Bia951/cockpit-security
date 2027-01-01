/* SPDX-License-Identifier: LGPL-2.1-or-later */

import cockpit from "cockpit";
import React, { useEffect, useMemo, useState } from "react";

import { Badge } from "@patternfly/react-core/dist/esm/components/Badge/index.js";
import { Button } from "@patternfly/react-core/dist/esm/components/Button/index.js";
import { Card, CardBody, CardHeader, CardTitle } from "@patternfly/react-core/dist/esm/components/Card/index.js";
import { SearchInput } from "@patternfly/react-core/dist/esm/components/SearchInput/index.js";
import { Toolbar, ToolbarContent, ToolbarItem } from "@patternfly/react-core/dist/esm/components/Toolbar/index.js";
import { ExclamationTriangleIcon, LockIcon, SearchIcon } from "@patternfly/react-icons";

import { EmptyStatePanel } from "cockpit-components-empty-state.jsx";
import { SimpleSelect } from "cockpit-components-simple-select";
import { journal } from "journal";
import { SuperuserButton } from "superuser-dialogs";
import { superuser } from "superuser.js";
import { useEvent } from "hooks";

import "journal.css";
import "cockpit-components-logs-panel.scss";

import {
    SECURITY_LOG_PRIORITIES,
    SECURITY_LOG_SOURCES,
    buildJournalMatches,
    entryMatchesSecurityLogSource,
    extractJournalMessage,
    getSecurityLogSource,
    getSystemLogsSearchOptions,
    getSystemLogsUrl,
    type JournalEntry,
    type SecurityLogPriority,
    type SecurityLogSourceId,
} from "../backend/logs";
import { formatError, isPermissionError } from "../backend/system";

const _ = cockpit.gettext;

const MAX_DISPLAY_ITEMS = 60;
const INITIAL_FETCH_COUNT = 250;

class SecurityJournalOutput {
    items: React.ReactNode[] = [];
    rebootKey = 0;
    searchOptions: Record<string, string>;

    constructor(searchOptions: Record<string, string>) {
        this.searchOptions = searchOptions;
    }

    onEntryOpen(ev: React.MouseEvent | React.KeyboardEvent, cursor: string | undefined, fullContent: string) {
        if (!cursor)
            return;

        if (ev.type === "click") {
            const mouseEvent = ev as React.MouseEvent;
            if (mouseEvent.button !== 0)
                return;
            const selection = window.getSelection()?.toString() || "";
            if (selection.length > 2 && fullContent.includes(selection))
                return;
        }

        if (ev.type === "keydown" && (ev as React.KeyboardEvent).key !== "Enter")
            return;

        cockpit.jump(
            `system/logs#/${cursor}?parent_options=${encodeURIComponent(JSON.stringify(this.searchOptions))}`
        );
    }

    render_line(
        ident: string | undefined,
        prio: string | number | undefined,
        message: string,
        count: number,
        time: string,
        entry: JournalEntry
    ): React.ReactNode {
        const warning = prio !== undefined && Number(prio) < 4;
        const serviceName = ident || entry._SYSTEMD_UNIT || "journal";
        const fullContent = [time, message, serviceName].join("\n");

        return (
            <div
                className="cockpit-logline"
                role="row"
                tabIndex={0}
                key={entry.__CURSOR || `${time}-${serviceName}-${message.slice(0, 24)}`}
                data-cursor={entry.__CURSOR}
                onClick={ev => this.onEntryOpen(ev, entry.__CURSOR, fullContent)}
                onKeyDown={ev => this.onEntryOpen(ev, entry.__CURSOR, fullContent)}
            >
                <div className="cockpit-log-warning" role="cell">
                    {warning ? <ExclamationTriangleIcon className="ct-icon-exclamation-triangle" /> : null}
                </div>
                <div className="cockpit-log-time" role="cell">{time}</div>
                <span className="cockpit-log-message" role="cell">{message}</span>
                {count > 1 ? (
                    <div className="cockpit-log-service-container" role="cell">
                        <div className="cockpit-log-service-reduced">{serviceName}</div>
                        <Badge screenReaderText={_("Occurrences")} isRead>{count}</Badge>
                    </div>
                ) : (
                    <div className="cockpit-log-service" role="cell">{serviceName}</div>
                )}
            </div>
        );
    }

    render_day_header(day: string): React.ReactNode {
        return <div className="panel-heading" key={`day-${day}`}>{day}</div>;
    }

    render_reboot_separator(): React.ReactNode {
        return (
            <div className="cockpit-logline" role="row" key={`reboot-${this.rebootKey++}`}>
                <div className="cockpit-log-warning" role="cell" />
                <span className="cockpit-log-message cockpit-logmsg-reboot" role="cell">{_("Reboot")}</span>
            </div>
        );
    }

    prepend(item: React.ReactNode) {
        this.items.unshift(item);
    }

    append(item: React.ReactNode) {
        this.items.push(item);
    }

    remove_first() {
        this.items.shift();
    }

    remove_last() {
        this.items.pop();
    }

    limit(max: number) {
        if (this.items.length > max)
            this.items = this.items.slice(0, max);
    }
}

export const SecurityLogsPanel: React.FC = () => {
    useEvent(superuser, "changed");

    const [sourceId, setSourceId] = useState<SecurityLogSourceId>("all");
    const [priority, setPriority] = useState<SecurityLogPriority>("debug");
    const [searchText, setSearchText] = useState("");
    const [rawEntries, setRawEntries] = useState<JournalEntry[]>([]);
    const [loading, setLoading] = useState(true);
    const [error, setError] = useState<{ permission: boolean; message: string } | null>(null);

    const source = useMemo(() => getSecurityLogSource(sourceId), [sourceId]);
    const searchOptions = useMemo(() => getSystemLogsSearchOptions(source, priority), [source, priority]);
    const viewAllUrl = useMemo(() => getSystemLogsUrl(source, priority), [source, priority]);

    useEffect(() => {
        let active = true;
        setLoading(true);
        setError(null);
        setRawEntries([]);

        const matches = buildJournalMatches(source);
        const proc = journal.journalctl(matches, {
            count: INITIAL_FETCH_COUNT,
            follow: true,
            priority: priority === "debug" ? undefined : priority,
        });

        let receivedAny = false;
        const doneTimer = window.setTimeout(() => {
            if (active && !receivedAny)
                setLoading(false);
        }, 1200);

        proc.stream((batch: JournalEntry[]) => {
            if (!active)
                return;
            receivedAny = true;
            setLoading(false);
            const matched = batch.filter(entry => entryMatchesSecurityLogSource(entry, source));
            if (!matched.length)
                return;
            setRawEntries(prev => {
                const combined = [...prev, ...matched];
                return combined.slice(-INITIAL_FETCH_COUNT);
            });
        });

        proc.done(() => {
            if (active)
                setLoading(false);
        });

        proc.fail((ex: unknown) => {
            if (!active)
                return;
            setLoading(false);
            const msg = formatError(ex);
            if (msg === "cancelled")
                return;
            setError({
                permission: isPermissionError(msg),
                message: msg,
            });
        });

        return () => {
            active = false;
            window.clearTimeout(doneTimer);
            proc.stop();
        };
    }, [source, priority, superuser.allowed]);

    const renderedLogs = useMemo(() => {
        const query = searchText.trim().toLowerCase();
        const filtered = query
            ? rawEntries.filter(entry => {
                const msg = extractJournalMessage(entry).toLowerCase();
                const ident = String(entry.SYSLOG_IDENTIFIER || entry._COMM || entry._SYSTEMD_UNIT || "").toLowerCase();
                return msg.includes(query) || ident.includes(query);
            })
            : rawEntries;

        const out = new SecurityJournalOutput(searchOptions);
        const renderer = journal.renderer(out);
        for (let i = 0; i < filtered.length; i++)
            renderer.prepend(filtered[i]);
        renderer.prepend_flush();
        out.limit(MAX_DISPLAY_ITEMS);
        return out.items;
    }, [rawEntries, searchOptions, searchText]);

    const toolbar = (
        <Toolbar id="security-logs-toolbar">
            <ToolbarContent className="security-card-toolbar">
                <ToolbarItem>
                    <SearchInput
                        id="security-logs-search"
                        aria-label={_("Filter logs")}
                        placeholder={_("Filter logs")}
                        resetButtonLabel={_("Clear")}
                        value={searchText}
                        onChange={(_ev, val) => setSearchText(val)}
                        onClear={() => setSearchText("")}
                    />
                </ToolbarItem>
                <ToolbarItem>
                    <SimpleSelect
                        aria-label={_("Log source")}
                        selected={sourceId}
                        onSelect={val => setSourceId(val)}
                        toggleProps={{ id: "security-log-source-select" }}
                        options={SECURITY_LOG_SOURCES.map(src => ({
                            value: src.id,
                            content: src.label(),
                        }))}
                    />
                </ToolbarItem>
                <ToolbarItem>
                    <SimpleSelect
                        aria-label={_("Log priority")}
                        selected={priority}
                        onSelect={val => setPriority(val)}
                        toggleProps={{ id: "security-log-priority-select" }}
                        options={SECURITY_LOG_PRIORITIES.map(p => ({
                            value: p.value,
                            content: p.label(),
                        }))}
                    />
                </ToolbarItem>
                <ToolbarItem>
                    <Button
                        id="security-logs-view-all"
                        variant="secondary"
                        onClick={() => cockpit.jump(viewAllUrl)}
                    >
                        {_("View all logs")}
                    </Button>
                </ToolbarItem>
            </ToolbarContent>
        </Toolbar>
    );

    return (
        <Card isPlain className="ct-card cockpit-log-panel" id="security-logs-card">
            <CardHeader actions={{ actions: toolbar }}>
                <CardTitle component="h2">{_("Security logs")}</CardTitle>
            </CardHeader>
            <CardBody className="contains-list">
                {loading && renderedLogs.length === 0 ? (
                    <EmptyStatePanel loading title={_("Loading security logs...")} />
                ) : error ? (
                    error.permission ? (
                        <EmptyStatePanel
                            icon={LockIcon}
                            title={_("Administrative access required")}
                            paragraph={_("Administrative access is required to read system journal logs.")}
                            action={superuser.configured ? <SuperuserButton /> : undefined}
                        />
                    ) : (
                        <EmptyStatePanel
                            title={_("Unable to load security logs")}
                            paragraph={error.message}
                        />
                    )
                ) : renderedLogs.length === 0 ? (
                    searchText.trim() ? (
                        <EmptyStatePanel
                            icon={SearchIcon}
                            title={_("No matching log entries")}
                            paragraph={_("No security log entries match the current search filter.")}
                            action={_("Clear filter")}
                            actionVariant="link"
                            onAction={() => setSearchText("")}
                        />
                    ) : (
                        <div className="empty-message">{_("No security log entries found.")}</div>
                    )
                ) : (
                    <div className="panel-body" role="table" aria-label={_("Security logs")}>
                        {renderedLogs}
                    </div>
                )}
            </CardBody>
        </Card>
    );
};
