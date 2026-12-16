/* SPDX-License-Identifier: LGPL-2.1-or-later */

import cockpit from "cockpit";
import React, { useState } from "react";

import { Button } from "@patternfly/react-core/dist/esm/components/Button/index.js";
import { Form, FormGroup } from "@patternfly/react-core/dist/esm/components/Form/index.js";
import { FormSelect, FormSelectOption } from "@patternfly/react-core/dist/esm/components/FormSelect/index.js";
import {
    Modal,
    ModalBody,
    ModalFooter,
    ModalHeader,
} from "@patternfly/react-core/dist/esm/components/Modal/index.js";
import { Stack, StackItem } from "@patternfly/react-core/dist/esm/layouts/Stack/index.js";
import { TextInput } from "@patternfly/react-core/dist/esm/components/TextInput/index.js";

import { FormHelper } from "cockpit-components-form-helper";
import { ModalError } from "cockpit-components-inline-notification.jsx";
import { useDialogs } from "dialogs.jsx";

import { banIpInJail, unbanIpInJail } from "../backend/fail2ban";
import { summarizeOutput, validateSourceAddress } from "../backend/system";

const _ = cockpit.gettext;

export interface Fail2BanIpModalProps {
    mode: "ban" | "unban";
    jails: string[];
    defaultJail?: string;
    onSuccess: (message: string) => void;
}

export const Fail2BanIpModal: React.FC<Fail2BanIpModalProps> = ({
    mode,
    jails,
    defaultJail,
    onSuccess,
}) => {
    const Dialogs = useDialogs();
    const [jail, setJail] = useState(defaultJail || jails[0] || "");
    const [ip, setIp] = useState("");
    const [submitted, setSubmitted] = useState(false);
    const [busy, setBusy] = useState(false);
    const [error, setError] = useState<string | null>(null);
    const [errorDetail, setErrorDetail] = useState<string | undefined>(undefined);

    const ipValidation = validateSourceAddress(ip, "any", false);
    const ipError = !ip.trim()
        ? _("IP address is required.")
        : (!ipValidation.valid ? ipValidation.error : undefined);
    const jailError = !jail.trim() ? _("Select a jail.") : undefined;

    const handleSubmit = async (event?: React.FormEvent) => {
        event?.preventDefault();
        setSubmitted(true);
        setError(null);
        setErrorDetail(undefined);

        if (jailError || ipError)
            return;

        setBusy(true);
        const trimmedIp = ip.trim();
        const result = mode === "ban"
            ? await banIpInJail(jail, trimmedIp)
            : await unbanIpInJail(jail, trimmedIp);

        if (!result.ok) {
            setBusy(false);
            setError(summarizeOutput(result.output, false));
            setErrorDetail(result.output);
            return;
        }

        Dialogs.close();
        onSuccess(
            mode === "ban"
                ? cockpit.format(_("Banned $0 in jail $1."), trimmedIp, jail)
                : cockpit.format(_("Unbanned $0 from jail $1."), trimmedIp, jail)
        );
    };

    const isBan = mode === "ban";

    return (
        <Modal
            id={`fail2ban-${mode}-modal`}
            position="top"
            variant="small"
            isOpen
            onClose={() => { if (!busy) Dialogs.close(); }}
        >
            <ModalHeader title={isBan ? _("Ban IP address") : _("Unban IP address")} />
            <ModalBody>
                <Stack hasGutter>
                    {error && (
                        <ModalError
                            isExpandable={Boolean(errorDetail && errorDetail !== error)}
                            dialogError={error}
                            dialogErrorDetail={errorDetail !== error ? errorDetail : undefined}
                        />
                    )}
                    <StackItem>
                        <Form isHorizontal onSubmit={handleSubmit}>
                            <FormGroup fieldId="f2b-ip-jail" label={_("Jail")} isRequired>
                                <FormSelect
                                    id="f2b-ip-jail"
                                    value={jail}
                                    isDisabled={busy}
                                    onChange={(_ev, val) => setJail(val)}
                                >
                                    {jails.map(j => (
                                        <FormSelectOption key={j} value={j} label={j} />
                                    ))}
                                </FormSelect>
                                {submitted && jailError && <FormHelper helperTextInvalid={jailError} />}
                            </FormGroup>
                            <FormGroup fieldId="f2b-ip-address" label={_("IP address")} isRequired>
                                <TextInput
                                    id="f2b-ip-address"
                                    value={ip}
                                    isDisabled={busy}
                                    placeholder="203.0.113.5"
                                    validated={submitted && ipError ? "error" : "default"}
                                    onChange={(_ev, val) => setIp(val)}
                                />
                                <FormHelper
                                    helperTextInvalid={submitted ? ipError : undefined}
                                    helperText={_("Enter an IPv4 or IPv6 address.")}
                                />
                            </FormGroup>
                        </Form>
                    </StackItem>
                </Stack>
            </ModalBody>
            <ModalFooter>
                <Button
                    variant={isBan ? "danger" : "primary"}
                    isLoading={busy}
                    isDisabled={busy}
                    onClick={() => handleSubmit()}
                >
                    {isBan ? _("Ban IP") : _("Unban IP")}
                </Button>
                <Button variant="link" className="btn-cancel" isDisabled={busy} onClick={Dialogs.close}>
                    {_("Cancel")}
                </Button>
            </ModalFooter>
        </Modal>
    );
};
