/* SPDX-License-Identifier: LGPL-2.1-or-later */

import cockpit from "cockpit";
import React, { useState } from "react";

import { Alert } from "@patternfly/react-core/dist/esm/components/Alert/index.js";
import { Button } from "@patternfly/react-core/dist/esm/components/Button/index.js";
import {
    Modal,
    ModalBody,
    ModalFooter,
    ModalHeader,
} from "@patternfly/react-core/dist/esm/components/Modal/index.js";
import { Stack, StackItem } from "@patternfly/react-core/dist/esm/layouts/Stack/index.js";

import { ModalError } from "cockpit-components-inline-notification.jsx";
import { useDialogs } from "dialogs.jsx";

import { formatError } from "../backend/system";

const _ = cockpit.gettext;

export interface ConfirmActionDialogProps {
    id?: string;
    title: string;
    warning?: string;
    body?: React.ReactNode;
    confirmLabel: string;
    variant?: "primary" | "danger";
    onConfirm: () => Promise<void>;
}

export const ConfirmActionDialog: React.FC<ConfirmActionDialogProps> = ({
    id,
    title,
    warning,
    body,
    confirmLabel,
    variant = "danger",
    onConfirm,
}) => {
    const Dialogs = useDialogs();
    const [busy, setBusy] = useState(false);
    const [error, setError] = useState<string | null>(null);

    const handleConfirm = async () => {
        setBusy(true);
        setError(null);
        try {
            await onConfirm();
            Dialogs.close();
        } catch (err) {
            setError(formatError(err));
            setBusy(false);
        }
    };

    return (
        <Modal
            id={id || "security-confirm-dialog"}
            position="top"
            variant="small"
            isOpen
            onClose={() => { if (!busy) Dialogs.close(); }}
        >
            <ModalHeader
                title={title}
                titleIconVariant={variant === "danger" ? "warning" : undefined}
            />
            <ModalBody>
                <Stack hasGutter>
                    {error && <ModalError dialogError={error} />}
                    {warning && (
                        <StackItem>
                            <Alert variant="warning" isInline title={warning} />
                        </StackItem>
                    )}
                    {body && <StackItem>{body}</StackItem>}
                </Stack>
            </ModalBody>
            <ModalFooter>
                <Button
                    variant={variant}
                    isLoading={busy}
                    isDisabled={busy}
                    onClick={handleConfirm}
                >
                    {confirmLabel}
                </Button>
                <Button
                    variant="link"
                    className="btn-cancel"
                    isDisabled={busy}
                    onClick={Dialogs.close}
                >
                    {_("Cancel")}
                </Button>
            </ModalFooter>
        </Modal>
    );
};
