/* SPDX-License-Identifier: LGPL-2.1-or-later */

import "../pkg/lib/patternfly/patternfly-6-cockpit.scss";
import "cockpit-dark-theme"; // once per page

import cockpit from "cockpit";
import React from "react";
import { createRoot } from "react-dom/client";

import { SecurityApp } from "./app";
import "./app.scss";

document.addEventListener("DOMContentLoaded", () => {
    cockpit.translate();
    if (!document.documentElement.lang && cockpit.language)
        document.documentElement.lang = cockpit.language.replace("_", "-").toLowerCase();
    if (!document.documentElement.dir && cockpit.language_direction)
        document.documentElement.dir = cockpit.language_direction;
    const container = document.getElementById("app");
    if (container) {
        const root = createRoot(container);
        root.render(<SecurityApp />);
    }
});
