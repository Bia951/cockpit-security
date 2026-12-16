/* SPDX-License-Identifier: LGPL-2.1-or-later */

import cockpit from "cockpit";
import React, { useEffect, useRef, useState } from "react";

import { Alert } from "@patternfly/react-core/dist/esm/components/Alert/index.js";
import { Button } from "@patternfly/react-core/dist/esm/components/Button/index.js";
import { Flex } from "@patternfly/react-core/dist/esm/layouts/Flex/index.js";
import {
    Modal,
    ModalBody,
    ModalFooter,
    ModalHeader,
} from "@patternfly/react-core/dist/esm/components/Modal/index.js";
import { Spinner } from "@patternfly/react-core/dist/esm/components/Spinner/index.js";
import { Stack, StackItem } from "@patternfly/react-core/dist/esm/layouts/Stack/index.js";
import { WarningTriangleIcon } from "@patternfly/react-icons";

import { useDialogs } from "dialogs.jsx";
import { getPackageManager, InstallProgressType } from "packagemanager";
import type { MissingPackages, PackageManager } from "_internal/packagemanager-abstract";
import { fmt_to_fragments } from "utils";

import { formatError, type ToolDefinition } from "../backend/system";

const _ = cockpit.gettext;

function formatInstallError(error: unknown): string {
    const message = formatError(error);
    if (/ServiceUnknown|not-found|not supported|No package manager/i.test(message))
        return _("No supported package manager service (PackageKit or dnf5daemon) is available on this host.");
    if (/immutable|read-only/i.test(message))
        return _("Cockpit does not support installing additional packages on immutable operating systems.");
    return message;
}

export interface ToolInstallDialogProps {
    tool: ToolDefinition;
    onInstalled: () => void;
}

export const ToolInstallDialog: React.FC<ToolInstallDialogProps> = ({ tool, onInstalled }) => {
    const Dialogs = useDialogs();
    const cancelRef = useRef<(() => void) | null>(null);
    const managerRef = useRef<PackageManager | null>(null);
    const mountedRef = useRef(true);

    const [packageNames, setPackageNames] = useState<string[]>(tool.packages);
    const [data, setData] = useState<MissingPackages | null>(null);
    const [checking, setChecking] = useState(true);
    const [installing, setInstalling] = useState(false);
    const [progressMessage, setProgressMessage] = useState<React.ReactNode>(_("Checking installed software"));
    const [error, setError] = useState<string | null>(null);

    useEffect(() => {
        mountedRef.current = true;
        let aborted = false;

        async function resolvePackages() {
            try {
                const manager = await getPackageManager();
                managerRef.current = manager;
                const candidates = tool.packageCandidates.length ? tool.packageCandidates : [tool.packages];
                let lastResult: { names: string[]; missing: MissingPackages } | null = null;
                const unavailable = new Set<string>();

                for (const candidate of candidates) {
                    if (aborted)
                        return;
                    setPackageNames(candidate);
                    const missing = await manager.check_missing_packages(candidate, progress => {
                        if (aborted || !mountedRef.current)
                            return;
                        cancelRef.current = progress.cancel;
                        setProgressMessage(
                            progress.waiting
                                ? _("Waiting for other software management operations to finish")
                                : _("Checking installed software")
                        );
                    });
                    lastResult = { names: candidate, missing };
                    if (!missing.unavailable_names.length)
                        break;
                    missing.unavailable_names.forEach(name => unavailable.add(name));
                }

                if (aborted || !mountedRef.current)
                    return;

                cancelRef.current = null;
                setChecking(false);
                setProgressMessage(null);

                if (!lastResult || lastResult.missing.unavailable_names.length > 0) {
                    const firstUnavailable = lastResult?.missing.unavailable_names[0] || [...unavailable][0] || tool.packages[0];
                    setData(null);
                    setError(cockpit.format(_("$0 is not available from any repository."), firstUnavailable));
                } else {
                    setPackageNames(lastResult.names);
                    setData(lastResult.missing);
                }
            } catch (err) {
                if (aborted || !mountedRef.current)
                    return;
                const msg = formatError(err);
                if (msg === "cancelled") {
                    Dialogs.close();
                    return;
                }
                cancelRef.current = null;
                setChecking(false);
                setProgressMessage(null);
                setError(formatInstallError(err));
            }
        }

        resolvePackages();

        return () => {
            aborted = true;
            mountedRef.current = false;
            cancelRef.current?.();
            cancelRef.current = null;
        };
    }, [Dialogs, tool]);

    const handleCancel = () => {
        cancelRef.current?.();
        cancelRef.current = null;
        Dialogs.close();
    };

    const handleInstall = async () => {
        if (!data || !managerRef.current || installing)
            return;

        setInstalling(true);
        setError(null);
        setProgressMessage(_("Installing software"));

        try {
            await managerRef.current.install_missing_packages(data, progress => {
                if (!mountedRef.current)
                    return;
                cancelRef.current = progress.cancel;
                if (progress.waiting) {
                    setProgressMessage(_("Waiting for other software management operations to finish"));
                } else if (progress.package) {
                    let fmt = _("Installing $0");
                    if (progress.info === InstallProgressType.DOWNLOADING)
                        fmt = _("Downloading $0");
                    else if (progress.info === InstallProgressType.REMOVING)
                        fmt = _("Removing $0");
                    setProgressMessage(fmt_to_fragments(fmt, <strong>{progress.package}</strong>));
                }
            });

            if (!mountedRef.current)
                return;

            cancelRef.current = null;
            Dialogs.close();
            onInstalled();
        } catch (err) {
            if (!mountedRef.current)
                return;
            const msg = formatError(err);
            if (msg === "cancelled") {
                Dialogs.close();
                return;
            }
            cancelRef.current = null;
            setInstalling(false);
            setProgressMessage(null);
            setError(formatInstallError(err));
        }
    };

    let footerMessage: React.ReactNode = null;
    if (progressMessage) {
        footerMessage = (
            <div className="dialog-wait-ct">
                <Flex spaceItems={{ default: "spaceItemsSm" }} alignItems={{ default: "alignItemsCenter" }}>
                    <span>{progressMessage}</span>
                    <Spinner size="sm" />
                </Flex>
            </div>
        );
    } else if (data?.download_size) {
        footerMessage = (
            <div className="dialog-wait-ct">
                {fmt_to_fragments(_("Total size: $0"), <strong>{cockpit.format_bytes(data.download_size)}</strong>)}
            </div>
        );
    }

    return (
        <Modal
            id="security-install-dialog"
            position="top"
            variant="medium"
            isOpen
            onClose={handleCancel}
        >
            <ModalHeader title={_("Install software")} />
            <ModalBody>
                <Stack hasGutter>
                    {error && <Alert variant="danger" isInline title={error} />}
                    <StackItem>
                        <p>{fmt_to_fragments(_("$0 will be installed."), <strong>{packageNames.join(", ")}</strong>)}</p>
                    </StackItem>
                    {data && data.remove_names.length > 0 && (
                        <StackItem>
                            <div className="security-package-list">
                                <p>
                                    <WarningTriangleIcon className="ct-icon-exclamation-triangle" />{" "}
                                    {_("Removals:")}
                                </p>
                                <ul className="package-list-ct">
                                    {data.remove_names.map(name => <li key={name}>{name}</li>)}
                                </ul>
                            </div>
                        </StackItem>
                    )}
                    {data && data.extra_names.length > 0 && (
                        <StackItem>
                            <div className="security-package-list">
                                <p>{_("Additional packages:")}</p>
                                <ul className="package-list-ct">
                                    {data.extra_names.map(name => <li key={name}>{name}</li>)}
                                </ul>
                            </div>
                        </StackItem>
                    )}
                </Stack>
            </ModalBody>
            <ModalFooter>
                <Button
                    variant="primary"
                    isLoading={installing}
                    isDisabled={checking || installing || !data}
                    onClick={handleInstall}
                >
                    {_("Install")}
                </Button>
                <Button
                    variant="link"
                    className="btn-cancel"
                    isDisabled={installing && !cancelRef.current}
                    onClick={handleCancel}
                >
                    {_("Cancel")}
                </Button>
                {footerMessage}
            </ModalFooter>
        </Modal>
    );
};
