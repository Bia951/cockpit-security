/* SPDX-License-Identifier: LGPL-2.1-or-later */

import cockpit from "cockpit";
import React from "react";

import { Alert } from "@patternfly/react-core/dist/esm/components/Alert/index.js";
import { PageSection } from "@patternfly/react-core/dist/esm/components/Page/index.js";
import { LockIcon } from "@patternfly/react-icons";

import { SuperuserButton } from "superuser-dialogs";
import { superuser } from "superuser.js";
import { useEvent } from "hooks";

const _ = cockpit.gettext;

export const SuperuserAlert: React.FC = () => {
    useEvent(superuser, "changed");

    if (superuser.allowed !== false || !superuser.configured)
        return null;

    return (
        <PageSection hasBodyWrapper={false} className="security-limited-access-section">
            <Alert
                className="ct-limited-access-alert"
                variant="warning"
                isInline
                customIcon={<LockIcon />}
                actionClose={<SuperuserButton />}
                title={_("Web console is running in limited access mode.")}
            />
        </PageSection>
    );
};
