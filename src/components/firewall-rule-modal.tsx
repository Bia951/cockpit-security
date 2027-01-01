/* SPDX-License-Identifier: LGPL-2.1-or-later */

import cockpit from "cockpit";
import React, { useEffect, useMemo, useState } from "react";

import { Alert } from "@patternfly/react-core/dist/esm/components/Alert/index.js";
import { Button } from "@patternfly/react-core/dist/esm/components/Button/index.js";
import {
    DataList,
    DataListCell,
    DataListCheck,
    DataListItem,
    DataListItemCells,
    DataListItemRow,
} from "@patternfly/react-core/dist/esm/components/DataList/index.js";
import { Form, FormGroup } from "@patternfly/react-core/dist/esm/components/Form/index.js";
import { FormSelect, FormSelectOption } from "@patternfly/react-core/dist/esm/components/FormSelect/index.js";
import {
    Modal,
    ModalBody,
    ModalFooter,
    ModalHeader,
} from "@patternfly/react-core/dist/esm/components/Modal/index.js";
import { Radio } from "@patternfly/react-core/dist/esm/components/Radio/index.js";
import { SearchInput } from "@patternfly/react-core/dist/esm/components/SearchInput/index.js";
import { Stack, StackItem } from "@patternfly/react-core/dist/esm/layouts/Stack/index.js";
import { TextInput } from "@patternfly/react-core/dist/esm/components/TextInput/index.js";

import { EmptyStatePanel } from "cockpit-components-empty-state.jsx";
import { FormHelper } from "cockpit-components-form-helper";
import { ModalError } from "cockpit-components-inline-notification.jsx";
import { useDialogs } from "dialogs.jsx";

import {
    FIREWALL_CONTEXT,
    type FirewallBackend,
    type FirewallChainOption,
    type FirewallRuleFormValues,
} from "../backend/firewall";
import { listFirewalldServices } from "../backend/firewall-firewalld";
import {
    executeCommandSteps,
    parsePortSpec,
    summarizeOutput,
    validateSourceAddress,
} from "../backend/system";

const _ = cockpit.gettext;

export interface FirewallRuleModalProps {
    backend: FirewallBackend;
    chains: FirewallChainOption[];
    activeZone?: string;
    existingServices?: string[];
    managerWarning?: string;
    onSuccess: (message: string) => void;
}

export const FirewallRuleModal: React.FC<FirewallRuleModalProps> = ({
    backend,
    chains,
    activeZone,
    existingServices = [],
    managerWarning,
    onSuccess,
}) => {
    const Dialogs = useDialogs();
    const isFirewalld = backend.id === "firewalld";
    const isUfw = backend.id === "ufw";

    const chainOptions = useMemo<FirewallChainOption[]>(() => {
        if (chains.length)
            return chains;
        return (backend.fallbackChains || []).map(c => ({ value: c, label: c, family: "any" }));
    }, [backend.fallbackChains, chains]);

    const [mode, setMode] = useState<"port" | "service" | "rich">("port");
    const [chain, setChain] = useState(chainOptions[0]?.value || "");
    const [action, setAction] = useState(backend.actionOptions[0]?.value || "allow");
    const [direction, setDirection] = useState<"in" | "out">("in");
    const [port, setPort] = useState("");
    const [protocol, setProtocol] = useState("tcp");
    const [source, setSource] = useState("");
    const [comment, setComment] = useState("");

    // firewalld service picker state
    const [availableServices, setAvailableServices] = useState<string[] | null>(null);
    const [serviceFilter, setServiceFilter] = useState("");
    const [selectedServices, setSelectedServices] = useState<Set<string>>(new Set());

    const [busy, setBusy] = useState(false);
    const [submitted, setSubmitted] = useState(false);
    const [dialogError, setDialogError] = useState<string | null>(null);
    const [dialogErrorDetail, setDialogErrorDetail] = useState<string | undefined>(undefined);

    useEffect(() => {
        if (!isFirewalld || mode !== "service" || availableServices !== null)
            return;
        let cancelled = false;
        listFirewalldServices().then(services => {
            if (!cancelled)
                setAvailableServices(services);
        });
        return () => { cancelled = true; };
    }, [isFirewalld, mode, availableServices]);

    const selectedChainMeta = useMemo(
        () => chainOptions.find(opt => opt.value === chain),
        [chainOptions, chain]
    );

    const expectedSourceFamily = useMemo<"any" | "ipv4" | "ipv6">(() => {
        if (backend.id === "iptables")
            return "ipv4";
        if (backend.id === "nftables") {
            if (selectedChainMeta?.family === "ip")
                return "ipv4";
            if (selectedChainMeta?.family === "ip6")
                return "ipv6";
        }
        return "any";
    }, [backend.id, selectedChainMeta]);

    const fieldErrors = useMemo(() => {
        const errors: Record<string, string> = {};

        if (isFirewalld && mode === "service") {
            if (selectedServices.size === 0)
                errors.services = _("Select at least one service.");
            return errors;
        }

        if (backend.fields.includes("chain") && !chain)
            errors.chain = _("Select a chain.");

        const portRequired = !(isFirewalld && mode === "rich");
        if (portRequired || port.trim()) {
            const parsedPort = parsePortSpec(port);
            if (!parsedPort.valid && parsedPort.error)
                errors.port = parsedPort.error;
        }

        if (isFirewalld && mode === "rich" && !source.trim()) {
            errors.source = _("Source IP address or CIDR is required for a rich rule.");
        } else if (source.trim()) {
            const parsedSource = validateSourceAddress(source, expectedSourceFamily, true);
            if (!parsedSource.valid && parsedSource.error)
                errors.source = parsedSource.error;
        }

        return errors;
    }, [backend.fields, chain, expectedSourceFamily, isFirewalld, mode, port, selectedServices.size, source]);

    const filteredServices = useMemo(() => {
        if (!availableServices)
            return [];
        const existingSet = new Set(existingServices);
        const query = serviceFilter.trim().toLowerCase();
        return availableServices
            .filter(svc => !existingSet.has(svc))
            .filter(svc => !query || svc.toLowerCase().includes(query));
    }, [availableServices, existingServices, serviceFilter]);

    const toggleService = (service: string, checked: boolean) => {
        setSelectedServices(prev => {
            const next = new Set(prev);
            if (checked)
                next.add(service);
            else
                next.delete(service);
            return next;
        });
    };

    const handleSubmit = async (event?: React.FormEvent) => {
        event?.preventDefault();
        setSubmitted(true);
        setDialogError(null);
        setDialogErrorDetail(undefined);

        if (Object.keys(fieldErrors).length > 0)
            return;

        const values: FirewallRuleFormValues = {
            mode: isFirewalld ? mode : undefined,
            chain,
            action,
            direction: isUfw ? direction : undefined,
            port: port.trim(),
            protocol,
            source: source.trim(),
            comment: comment.trim(),
            services: isFirewalld && mode === "service" ? [...selectedServices] : undefined,
            zone: activeZone,
        };

        const plan = backend.buildAddRule(FIREWALL_CONTEXT, values);
        if (!plan) {
            setDialogError(_("Unable to build firewall command for the provided inputs."));
            return;
        }

        setBusy(true);
        const result = await executeCommandSteps(plan.steps);
        if (!result.ok) {
            setBusy(false);
            setDialogError(summarizeOutput(result.output, false));
            setDialogErrorDetail(result.output);
            return;
        }

        Dialogs.close();
        onSuccess(plan.steps[0]?.label || _("Rule added."));
    };

    const showPortField = !isFirewalld || mode === "port" || mode === "rich";
    const showProtocolField = showPortField && (!isFirewalld || mode === "port" || Boolean(port.trim()));
    const showActionField = (!isFirewalld || mode === "rich") && backend.fields.includes("action");
    const showSourceField = (!isFirewalld || mode === "rich") && backend.fields.includes("source");

    const title = isFirewalld && activeZone
        ? cockpit.format(_("Add entry to zone $0"), activeZone)
        : backend.dialogTitle();

    return (
        <Modal
            id="firewall-rule-modal"
            position="top"
            variant="medium"
            isOpen
            onClose={() => { if (!busy) Dialogs.close(); }}
        >
            <ModalHeader title={title} />
            <ModalBody>
                <Stack hasGutter>
                    {dialogError && (
                        <ModalError
                            isExpandable={Boolean(dialogErrorDetail && dialogErrorDetail !== dialogError)}
                            dialogError={dialogError}
                            dialogErrorDetail={dialogErrorDetail !== dialogError ? dialogErrorDetail : undefined}
                        />
                    )}
                    {managerWarning && (
                        <Alert variant="warning" isInline title={managerWarning} />
                    )}
                    {backend.dialogHint && (
                        <StackItem>
                            <p className="security-dialog-hint">{backend.dialogHint()}</p>
                        </StackItem>
                    )}
                    <StackItem>
                        <Form isHorizontal id="firewall-rule-form" onSubmit={handleSubmit}>
                            {isFirewalld && (
                                <FormGroup label={_("Type")} isInline hasNoPaddingTop>
                                    <Radio
                                        id="fwd-mode-port"
                                        name="firewalld-mode"
                                        label={_("Port")}
                                        isChecked={mode === "port"}
                                        isDisabled={busy}
                                        onChange={() => setMode("port")}
                                    />
                                    <Radio
                                        id="fwd-mode-service"
                                        name="firewalld-mode"
                                        label={_("Service")}
                                        isChecked={mode === "service"}
                                        isDisabled={busy}
                                        onChange={() => setMode("service")}
                                    />
                                    <Radio
                                        id="fwd-mode-rich"
                                        name="firewalld-mode"
                                        label={_("Rich rule")}
                                        isChecked={mode === "rich"}
                                        isDisabled={busy}
                                        onChange={() => setMode("rich")}
                                    />
                                </FormGroup>
                            )}

                            {isFirewalld && mode === "service" && (
                                <div className="security-service-picker">
                                    {availableServices === null ? (
                                        <EmptyStatePanel loading title={_("Loading services...")} />
                                    ) : (
                                        <>
                                            <SearchInput
                                                id="firewalld-service-filter"
                                                aria-label={_("Filter services")}
                                                placeholder={_("Filter services")}
                                                resetButtonLabel={_("Clear")}
                                                value={serviceFilter}
                                                onChange={(_ev, val) => setServiceFilter(val)}
                                                onClear={() => setServiceFilter("")}
                                                className="security-service-picker__search"
                                            />
                                            <DataList
                                                aria-label={_("Available firewalld services")}
                                                isCompact
                                                className="security-service-picker__list"
                                            >
                                                {filteredServices.length === 0 ? (
                                                    <DataListItem aria-labelledby="no-services">
                                                        <DataListItemRow>
                                                            <DataListItemCells
                                                                dataListCells={[
                                                                    <DataListCell key="empty" id="no-services">
                                                                        {_("No matching services available.")}
                                                                    </DataListCell>,
                                                                ]}
                                                            />
                                                        </DataListItemRow>
                                                    </DataListItem>
                                                ) : (
                                                    filteredServices.map(svc => (
                                                        <DataListItem key={svc} aria-labelledby={`fwd-svc-${svc}`}>
                                                            <DataListItemRow>
                                                                <DataListCheck
                                                                    id={`fwd-svc-check-${svc}`}
                                                                    aria-labelledby={`fwd-svc-${svc}`}
                                                                    isChecked={selectedServices.has(svc)}
                                                                    isDisabled={busy}
                                                                    onChange={(_ev, checked) => toggleService(svc, checked)}
                                                                />
                                                                <DataListItemCells
                                                                    dataListCells={[
                                                                        <DataListCell key="name">
                                                                            <label htmlFor={`fwd-svc-check-${svc}`} id={`fwd-svc-${svc}`}>
                                                                                {svc}
                                                                            </label>
                                                                        </DataListCell>,
                                                                    ]}
                                                                />
                                                            </DataListItemRow>
                                                        </DataListItem>
                                                    ))
                                                )}
                                            </DataList>
                                            {submitted && fieldErrors.services && (
                                                <FormHelper helperTextInvalid={fieldErrors.services} />
                                            )}
                                        </>
                                    )}
                                </div>
                            )}

                            {backend.fields.includes("chain") && (
                                <FormGroup fieldId="firewall-rule-chain" label={_("Chain")} isRequired>
                                    <FormSelect
                                        id="firewall-rule-chain"
                                        value={chain}
                                        isDisabled={busy}
                                        onChange={(_ev, val) => setChain(val)}
                                    >
                                        {chainOptions.map(opt => (
                                            <FormSelectOption key={opt.value} value={opt.value} label={opt.label} />
                                        ))}
                                    </FormSelect>
                                    {submitted && fieldErrors.chain && (
                                        <FormHelper helperTextInvalid={fieldErrors.chain} />
                                    )}
                                </FormGroup>
                            )}

                            {showActionField && (
                                <FormGroup fieldId="firewall-rule-action" label={_("Action")} isRequired>
                                    <FormSelect
                                        id="firewall-rule-action"
                                        value={action}
                                        isDisabled={busy}
                                        onChange={(_ev, val) => setAction(val)}
                                    >
                                        {backend.actionOptions.map(opt => (
                                            <FormSelectOption key={opt.value} value={opt.value} label={opt.label} />
                                        ))}
                                    </FormSelect>
                                </FormGroup>
                            )}

                            {isUfw && (
                                <FormGroup fieldId="firewall-rule-direction" label={_("Direction")}>
                                    <FormSelect
                                        id="firewall-rule-direction"
                                        value={direction}
                                        isDisabled={busy}
                                        onChange={(_ev, val) => setDirection(val === "out" ? "out" : "in")}
                                    >
                                        <FormSelectOption value="in" label={_("Incoming")} />
                                        <FormSelectOption value="out" label={_("Outgoing")} />
                                    </FormSelect>
                                </FormGroup>
                            )}

                            {showPortField && (
                                <FormGroup
                                    fieldId="firewall-rule-port"
                                    label={_("Port")}
                                    isRequired={!(isFirewalld && mode === "rich")}
                                >
                                    <TextInput
                                        id="firewall-rule-port"
                                        value={port}
                                        isDisabled={busy}
                                        placeholder={isFirewalld && mode === "rich" ? _("Optional, e.g. 22 or 8000-8080") : _("e.g. 22 or 8000-8080")}
                                        validated={submitted && fieldErrors.port ? "error" : "default"}
                                        onChange={(_ev, val) => setPort(val)}
                                    />
                                    <FormHelper
                                        helperTextInvalid={submitted ? fieldErrors.port : undefined}
                                        helperText={_("Single port (1–65535) or range.")}
                                    />
                                </FormGroup>
                            )}

                            {showProtocolField && (
                                <FormGroup fieldId="firewall-rule-protocol" label={_("Protocol")}>
                                    <FormSelect
                                        id="firewall-rule-protocol"
                                        value={protocol}
                                        isDisabled={busy}
                                        onChange={(_ev, val) => setProtocol(val)}
                                    >
                                        <FormSelectOption value="tcp" label="TCP" />
                                        <FormSelectOption value="udp" label="UDP" />
                                        {isUfw && <FormSelectOption value="any" label={_("Any (TCP and UDP)")} />}
                                    </FormSelect>
                                </FormGroup>
                            )}

                            {showSourceField && (
                                <FormGroup
                                    fieldId="firewall-rule-source"
                                    label={_("Source address")}
                                    isRequired={isFirewalld && mode === "rich"}
                                >
                                    <TextInput
                                        id="firewall-rule-source"
                                        value={source}
                                        isDisabled={busy}
                                        placeholder={isFirewalld && mode === "rich" ? _("e.g. 192.0.2.0/24") : _("Leave empty for any source")}
                                        validated={submitted && fieldErrors.source ? "error" : "default"}
                                        onChange={(_ev, val) => setSource(val)}
                                    />
                                    <FormHelper
                                        helperTextInvalid={submitted ? fieldErrors.source : undefined}
                                        helperText={
                                            expectedSourceFamily === "ipv4"
                                                ? _("IPv4 address or CIDR range.")
                                                : expectedSourceFamily === "ipv6"
                                                    ? _("IPv6 address or CIDR range.")
                                                    : _("IPv4/IPv6 address or CIDR range.")
                                        }
                                    />
                                </FormGroup>
                            )}

                            {isUfw && (
                                <FormGroup fieldId="firewall-rule-comment" label={_("Comment")}>
                                    <TextInput
                                        id="firewall-rule-comment"
                                        value={comment}
                                        isDisabled={busy}
                                        placeholder={_("Optional description")}
                                        onChange={(_ev, val) => setComment(val)}
                                    />
                                </FormGroup>
                            )}
                        </Form>
                    </StackItem>
                </Stack>
            </ModalBody>
            <ModalFooter>
                <Button
                    variant="primary"
                    isLoading={busy}
                    isDisabled={busy || (isFirewalld && mode === "service" && selectedServices.size === 0)}
                    onClick={() => handleSubmit()}
                >
                    {isFirewalld && mode === "service"
                        ? _("Add services")
                        : backend.addRuleLabel()}
                </Button>
                <Button variant="link" className="btn-cancel" isDisabled={busy} onClick={Dialogs.close}>
                    {_("Cancel")}
                </Button>
            </ModalFooter>
        </Modal>
    );
};
