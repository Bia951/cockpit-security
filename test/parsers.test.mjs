/* SPDX-License-Identifier: LGPL-2.1-or-later */

import assert from "node:assert/strict";
import test from "node:test";
import esbuild from "esbuild";

// Bundle backend modules in-memory with a minimal Cockpit gettext/format mock
async function loadBackend() {
    const mockCockpitPlugin = {
        name: "mock-cockpit",
        setup(build) {
            build.onResolve({ filter: /^cockpit$/ }, () => ({
                path: "cockpit",
                namespace: "mock-cockpit",
            }));
            build.onLoad({ filter: /.*/, namespace: "mock-cockpit" }, () => ({
                contents: `
                    export default {
                        gettext: s => s,
                        ngettext: (s, p, n) => n === 1 ? s : p,
                        format: (fmt, ...args) => String(fmt).replace(/\\$(\\d+)/g, (_, i) => String(args[Number(i)] ?? "")),
                        spawn: () => Promise.reject(new Error("spawn not mocked")),
                    };
                `,
            }));
        },
    };

    const result = await esbuild.build({
        stdin: {
            contents: `
                export * from "./src/backend/system.ts";
                export * from "./src/backend/firewall-types.ts";
                export * from "./src/backend/firewall-ufw.ts";
                export * from "./src/backend/firewall-iptables.ts";
                export * from "./src/backend/firewall-nftables.ts";
                export * from "./src/backend/firewall-firewalld.ts";
                export * from "./src/backend/fail2ban.ts";
                export * from "./src/backend/logs.ts";
            `,
            resolveDir: process.cwd(),
            loader: "ts",
        },
        bundle: true,
        format: "esm",
        platform: "node",
        write: false,
        plugins: [mockCockpitPlugin],
    });

    const code = result.outputFiles[0].text;
    const dataUrl = `data:text/javascript;base64,${Buffer.from(code).toString("base64")}`;
    return import(dataUrl);
}

const backend = await loadBackend();

test("parsePortSpec validates single ports, ranges, and normalizes colon/dash forms", () => {
    const single = backend.parsePortSpec("22");
    assert.equal(single.valid, true);
    assert.equal(single.isRange, false);
    assert.equal(single.colonForm, "22");
    assert.equal(single.dashForm, "22");

    const rangeDash = backend.parsePortSpec("8000-8080");
    assert.equal(rangeDash.valid, true);
    assert.equal(rangeDash.isRange, true);
    assert.equal(rangeDash.colonForm, "8000:8080");
    assert.equal(rangeDash.dashForm, "8000-8080");

    const rangeColon = backend.parsePortSpec("6000:6010");
    assert.equal(rangeColon.valid, true);
    assert.equal(rangeColon.colonForm, "6000:6010");
    assert.equal(rangeColon.dashForm, "6000-6010");

    assert.equal(backend.parsePortSpec("0").valid, false);
    assert.equal(backend.parsePortSpec("65536").valid, false);
    assert.equal(backend.parsePortSpec("9000-8000").valid, false);
    assert.equal(backend.parsePortSpec("80-80").valid, false);
    assert.equal(backend.parsePortSpec("abc").valid, false);
});

test("validateSourceAddress checks IPv4, IPv6, CIDR bounds, and family restrictions", () => {
    assert.deepEqual(backend.validateSourceAddress("", "any"), { valid: true, normalized: "" });

    const v4 = backend.validateSourceAddress("192.0.2.0/24", "ipv4");
    assert.equal(v4.valid, true);
    assert.equal(v4.family, "ipv4");

    const v6 = backend.validateSourceAddress("2001:db8::/32", "ipv6");
    assert.equal(v6.valid, true);
    assert.equal(v6.family, "ipv6");

    // Family mismatch rejected
    assert.equal(backend.validateSourceAddress("2001:db8::1", "ipv4").valid, false);
    assert.equal(backend.validateSourceAddress("192.0.2.1", "ipv6").valid, false);

    // Invalid CIDR prefix rejected
    assert.equal(backend.validateSourceAddress("192.0.2.0/33", "any").valid, false);
    assert.equal(backend.validateSourceAddress("2001:db8::/129", "any").valid, false);

    // Single IP without CIDR (Fail2Ban)
    assert.equal(backend.validateSourceAddress("203.0.113.5", "any", false).valid, true);
    assert.equal(backend.validateSourceAddress("203.0.113.0/24", "any", false).valid, false);
});

test("UFW parser handles IPv4, IPv6, comments, LIMIT, and OUT rules", () => {
    const verbose = [
        "Status: active",
        "Logging: on (low)",
        "Default: deny (incoming), allow (outgoing), disabled (routed)",
        "New profiles: skip",
    ].join("\n");
    const numbered = [
        "Status: active",
        "",
        "     To                         Action      From",
        "     --                         ------      ----",
        "[ 1] 22/tcp                     LIMIT IN    Anywhere                   # SSH rate limit",
        "[ 2] 80,443/tcp                 ALLOW IN    192.168.1.0/24",
        "[ 3] 22/tcp (v6)                ALLOW IN    Anywhere (v6)",
        "[ 4] 25/tcp                     DENY OUT    Anywhere",
    ].join("\n");

    const parsed = backend.parseUfwStatus(numbered, verbose);
    assert.equal(parsed.active, true);
    assert.equal(parsed.tone, "success");
    assert.equal(parsed.rows.length, 4);
    assert.equal(parsed.rows[0].cells[2].text, "LIMIT");
    assert.equal(parsed.rows[0].expandedDetails[0][1], "SSH rate limit");
    assert.equal(parsed.rows[2].cells[1].text, "22/tcp (v6)");
    assert.equal(parsed.rows[3].cells[3].text, "OUT");

    // Port range normalized to colon form for UFW
    const ctx = { read: async () => ({ ok: true, output: "" }), tool: () => "/usr/sbin/ufw" };
    const plan = backend.ufwBackend.buildAddRule(ctx, {
        action: "allow",
        direction: "in",
        port: "8000-8080",
        protocol: "tcp",
        source: "10.0.0.0/8",
        comment: "app range",
    });
    assert.deepEqual(plan.steps[0].args, [
        "/usr/sbin/ufw", "allow", "from", "10.0.0.0/8", "to", "any",
        "port", "8000:8080", "proto", "tcp", "comment", "app range",
    ]);
});

test("iptables parser protects Docker chains, detects unfiltered INPUT, and splits quoted specs", () => {
    const output = [
        "-P INPUT ACCEPT",
        "-P FORWARD DROP",
        "-P OUTPUT ACCEPT",
        "-N DOCKER",
        '-A DOCKER -d 172.17.0.2/32 -p tcp -m comment --comment "web app" -m tcp --dport 80 -j ACCEPT',
    ].join("\n");

    const persist = backend.parsePersistenceReport(
        "MECHANISM=iptables-save\nFILE=/etc/iptables/rules.v4\nSAVE=pending\nBOOT=disabled\nFOREIGN=docker"
    );
    const parsed = backend.parseIptablesRuleset(output, persist, { manager: "ufw" });

    assert.equal(parsed.active, false);
    assert.equal(parsed.tone, "warning");
    assert.equal(parsed.manager, "ufw");
    assert.equal(parsed.rows.length, 1);
    assert.equal(parsed.rows[0].deleteSpec.disabled, true);
    assert.ok(parsed.rows[0].deleteSpec.tokens.includes("web app"));
    assert.ok(parsed.notices.some(n => n.id === "iptables-manager"));
    assert.ok(parsed.notices.some(n => n.id === "iptables-unfiltered"));
    assert.ok(parsed.notices.some(n => n.id === "iptables-no-boot-loader"));
    assert.ok(parsed.details.some(([label, val]) => label === "Docker chains" && val.includes("DOCKER")));
    // DOCKER chain excluded from insert options
    assert.equal(parsed.chains.some(c => c.value === "DOCKER"), false);
});

test("nftables parser blocks foreign tables and enforces declared-table + service safety", () => {
    const ruleset = [
        "# Warning: table ip filter is managed by iptables-nft, do not touch!",
        "table ip filter {",
        "\tchain INPUT {",
        "\t\ttype filter hook input priority filter; policy accept;",
        "\t\ttcp dport 22 accept # handle 4",
        "\t}",
        "}",
        "table inet custom {",
        "\tchain input {",
        "\t\ttype filter hook input priority 0; policy drop;",
        "\t\ttcp dport 443 accept # handle 9",
        "\t}",
        "}",
    ].join("\n");

    // Case 1: nftables.service disabled -> everything read-only
    const disabledPersist = backend.parsePersistenceReport(
        "MECHANISM=nftables.service\nFILE=/etc/nftables.conf\nSAVE=pending\nBOOT=disabled\nFLUSH=ruleset\nTABLES=inet custom,"
    );
    const ro = backend.parseNftablesRuleset(ruleset, disabledPersist);
    assert.equal(ro.readOnly, true);
    assert.equal(ro.persist.blocked, true);
    assert.ok(ro.rows.every(r => r.deleteSpec.disabled === true));
    assert.ok(ro.notices.some(n => n.id === "nft-flush-ruleset"));
    assert.ok(ro.notices.some(n => n.id === "nft-foreign-tables"));

    // Case 2: nftables.service enabled -> ONLY declared non-foreign table is editable, foreign table stays locked!
    const enabledPersist = backend.parsePersistenceReport(
        "MECHANISM=nftables.service\nFILE=/etc/nftables.conf\nSAVE=saved\nBOOT=enabled\nFLUSH=none\nTABLES=inet custom,"
    );
    const mixed = backend.parseNftablesRuleset(ruleset, enabledPersist);
    assert.equal(mixed.readOnly, false);
    assert.equal(mixed.statusText, "Input defaults: IPv4 DROP, IPv6 DROP");
    assert.equal(mixed.tone, "success");
    assert.equal(mixed.summary, "Rules: 2 total · 2 in active tables · 0 in dormant tables");
    assert.equal(mixed.chains.length, 1);
    assert.equal(mixed.chains[0].value, "inet custom/input");
    assert.equal(mixed.rows[0].deleteSpec.disabled, true);   // ip filter/INPUT (foreign)
    assert.equal(mixed.rows[1].deleteSpec.disabled, false);  // inet custom/input (declared)

    // Port range normalized to dash form for nftables
    const ctx = { read: async () => ({ ok: true, output: "" }), tool: () => "/usr/sbin/nft" };
    const plan = backend.nftablesBackend.buildAddRule(ctx, {
        chain: "inet custom/input",
        action: "accept",
        port: "8000:8080",
        protocol: "tcp",
        source: "2001:db8::/32",
    });
    assert.deepEqual(plan.steps[0].args, [
        "/usr/sbin/nft", "add", "rule", "inet", "custom", "input",
        "ip6", "saddr", "2001:db8::/32", "tcp", "dport", "8000-8080", "accept",
    ]);
});

function nftInputTable(table, policy, flags = "") {
    return [
        `table ${table} {`,
        ...(flags ? [`\tflags ${flags}`] : []),
        "\tchain inbound {",
        "\t\ttype filter hook input priority filter;" + (policy ? ` policy ${policy};` : ""),
        "\t}",
        "}",
    ].join("\n");
}

function parseNftInputs(...tables) {
    const persist = backend.parsePersistenceReport(
        "MECHANISM=nftables.service\nFILE=/etc/nftables.conf\nSAVE=saved\nBOOT=enabled\nFLUSH=none"
    );
    return backend.parseNftablesRuleset(tables.join("\n"), persist);
}

test("nftables reports separate IPv4 and IPv6 input defaults in either table order", () => {
    const v4 = nftInputTable("ip four", "drop");
    const v6 = nftInputTable("ip6 six", "accept");
    for (const tables of [[v4, v6], [v6, v4]]) {
        const parsed = parseNftInputs(...tables);
        assert.equal(parsed.statusText, "Input defaults: IPv4 DROP, IPv6 ACCEPT");
        assert.ok(parsed.notices.some(n => n.id === "nft-input-policy"));
    }
});

test("nftables applies inet to both families and DROP takes precedence per family", () => {
    const shared = nftInputTable("inet shared", "accept");
    const v6 = nftInputTable("ip6 six", "drop");
    assert.equal(parseNftInputs(shared, v6).statusText, "Input defaults: IPv4 ACCEPT, IPv6 DROP");
    assert.equal(parseNftInputs(v6, shared).statusText, "Input defaults: IPv4 ACCEPT, IPv6 DROP");

    const parsed = parseNftInputs(shared, nftInputTable("inet firewall", "drop"));
    assert.equal(parsed.statusText, "Input defaults: IPv4 DROP, IPv6 DROP");
    assert.equal(parsed.notices.some(n => n.id === "nft-input-policy"), false);
});

test("nftables combines input chains within a table without counting headers as rules", () => {
    const first = [
        "\tchain early { # handle 2",
        "\t\ttype filter hook input priority -10; policy accept;",
        "\t\ttcp dport 443 accept # handle 4",
        "\t}",
    ];
    const second = [
        "\tchain late { # handle 3",
        "\t\ttype filter hook input priority filter; policy drop;",
        "\t}",
    ];
    for (const chains of [[...first, ...second], [...second, ...first]]) {
        const parsed = parseNftInputs(["table inet shared { # handle 1", ...chains, "}"].join("\n"));
        assert.equal(parsed.statusText, "Input defaults: IPv4 DROP, IPv6 DROP");
        assert.equal(parsed.active, true);
        assert.equal(parsed.rows.length, 1);
        assert.equal(parsed.rows[0].deleteSpec.handle, "4");
    }
});

test("nftables distinguishes a missing family and an unknown policy from ACCEPT", () => {
    const v4 = nftInputTable("ip four", "accept");
    const v6 = nftInputTable("ip6 six", "drop");
    assert.equal(parseNftInputs(v6).statusText, "Input defaults: IPv4 unknown, IPv6 DROP");
    assert.equal(parseNftInputs(v6).active, false);
    assert.equal(parseNftInputs(v4).statusText, "Input defaults: IPv4 ACCEPT, IPv6 unknown");
    const shared = nftInputTable("inet shared", "accept");
    for (const policy of ["", "unexpected", "drop2"]) {
        const extra = nftInputTable("ip four", policy);
        assert.equal(parseNftInputs(shared, extra).statusText, "Input defaults: IPv4 unknown, IPv6 ACCEPT");
    }
});

test("nftables ignores other hooks, chain types and non-IP families for input defaults", () => {
    const output = nftInputTable("inet example", "drop");
    const parsed = parseNftInputs(
        output.replace("hook input", "hook forward"),
        nftInputTable("ip custom", "drop").replace("type filter", "type nat"),
        nftInputTable("bridge network", "drop")
    );
    assert.equal(parsed.statusText, "Input defaults: IPv4 unknown, IPv6 unknown");
    assert.ok(parsed.notices.some(n => n.id === "nft-no-input-hook"));
    assert.equal(parsed.summary, "Rules (read-only): 0 total · 0 in active tables · 0 in dormant tables");
});

test("nftables excludes dormant tables even when other flags are present", () => {
    const active = nftInputTable("ip four", "accept");
    for (const flags of ["dormant", "owner,dormant", "dormant, owner"]) {
        const inactive = nftInputTable("inet sleeping", "drop", flags);
        const parsed = parseNftInputs(inactive, active);
        assert.equal(parsed.statusText, "Input defaults: IPv4 ACCEPT, IPv6 unknown");
        assert.ok(parsed.notices.some(n => n.id === "nft-input-policy"));
    }
});

test("nftables ignores policy-like text in comments and lists dormant tables separately", () => {
    const active = [
        "table inet regular {",
        '\tcomment "}"',
        "\tchain inbound {",
        "\t\ttype filter hook input priority filter; policy accept;",
        '\t\tcomment "type filter hook input priority 0; policy drop;"',
        "\t}",
        "}",
    ].join("\n");
    const sleeping = nftInputTable("inet sleeping", "drop", "dormant");
    const result = parseNftInputs(sleeping, active);
    assert.equal(result.statusText, "Input defaults: IPv4 ACCEPT, IPv6 ACCEPT");
    assert.equal(result.active, false);
    assert.doesNotMatch(result.policySummary, /sleeping/);
    assert.equal(Object.fromEntries(result.details)["Dormant tables"], "inet sleeping");
});

test("nftables reports no active input filter when only a dormant table has rules", () => {
    const dormant = nftInputTable("inet custom", "drop", "dormant")
        .replace("policy drop;", "policy drop;\n\t\ttcp dport 443 accept # handle 9");
    const persist = backend.parsePersistenceReport(
        "MECHANISM=nftables.service\nSAVE=saved\nBOOT=enabled\nTABLES=inet custom,"
    );
    const parsed = backend.parseNftablesRuleset(dormant, persist);
    assert.equal(parsed.statusText, "Input defaults: IPv4 unknown, IPv6 unknown");
    assert.equal(parsed.active, false);
    assert.equal(parsed.tone, "warning");
    assert.ok(parsed.notices.some(n => n.id === "nft-no-input-hook"));
    assert.equal(parsed.summary, "Rules: 1 total · 0 in active tables · 1 in dormant tables");
    assert.equal(parsed.rows[0].cells[0].badge, "Dormant");
    assert.match(parsed.chains[0].label, /\(dormant\)$/);
    assert.equal(parsed.chains[0].value, "inet custom/inbound");
    assert.equal(parsed.rows.length, 1);
});

test("nftables counts rules by family and table while keeping read-only labels", () => {
    const active = nftInputTable("ip shared", "drop")
        .replace("policy drop;", "policy drop;\n\t\ttcp dport 443 accept # handle 3");
    const asleep = nftInputTable("ip6 shared", "drop", "dormant")
        .replace("policy drop;", "policy drop;\n\t\ttcp dport 22 accept # handle 7");
    const parsed = parseNftInputs(asleep, active);
    assert.equal(parsed.summary, "Rules (read-only): 2 total · 1 in active tables · 1 in dormant tables");
    assert.equal(parsed.rows[0].cells[0].badge, "Read-only · Dormant");
    assert.ok(parsed.rows[0].filterText.includes("dormant"));
    assert.equal(parsed.rows[1].cells[0].badge, "Read-only");
    assert.ok(parsed.rows.every(row => row.deleteSpec.disabled));
    assert.equal(parsed.statusText, "Input defaults: IPv4 DROP, IPv6 unknown");
});

test("firewalld parser distinguishes runtime-only, permanent-only, and runtime+permanent entries", () => {
    const runtimeOutput = [
        "public (active)",
        "  target: default",
        "  interfaces: eth0",
        "  services: cockpit dhcpv6-client ssh",
        "  ports: 8080/tcp",
        "  rich rules:",
        '    rule family="ipv4" source address="10.0.0.0/8" port port="5432" protocol="tcp" accept',
    ].join("\n");

    const permanentOutput = [
        "public",
        "  target: default",
        "  services: cockpit dhcpv6-client ssh https",
        "  ports:",
        "  rich rules:",
        '    rule family="ipv4" source address="10.0.0.0/8" port port="5432" protocol="tcp" accept',
    ].join("\n");

    const parsed = backend.parseFirewalldStatus({
        stateOutput: "running",
        stateOk: true,
        defaultZone: "public",
        zones: ["public", "dmz", "drop"],
        runtimeOutput,
        runtimeOk: true,
        permanentOutput,
        permanentOk: true,
    });

    assert.equal(parsed.active, true);
    assert.equal(parsed.persist.state, "pending");
    assert.ok(parsed.notices.some(n => n.id === "fwd-runtime-only"));
    assert.ok(parsed.notices.some(n => n.id === "fwd-permanent-only"));

    const portRow = parsed.rows.find(r => r.cells[1].text === "8080/tcp");
    assert.equal(portRow.cells[2].text, "Runtime only");
    assert.equal(portRow.cells[2].persistenceScope, "runtime");
    assert.equal(portRow.deleteSpec.inRuntime, true);
    assert.equal(portRow.deleteSpec.inPermanent, false);

    const httpsRow = parsed.rows.find(r => r.cells[1].text === "https");
    assert.equal(httpsRow.cells[2].text, "Permanent only");
    assert.equal(httpsRow.cells[2].persistenceScope, "permanent");
    assert.equal(httpsRow.deleteSpec.inRuntime, false);
    assert.equal(httpsRow.deleteSpec.inPermanent, true);

    // Port range normalized to dash form for firewalld
    const ctx = { read: async () => ({ ok: true, output: "" }), tool: () => "/usr/bin/firewall-cmd" };
    const plan = backend.firewalldBackend.buildAddRule(ctx, {
        mode: "port",
        action: "accept",
        port: "9000:9010",
        protocol: "udp",
        zone: "public",
    });
    assert.deepEqual(plan.steps[0].args, ["/usr/bin/firewall-cmd", "--zone=public", "--add-port=9000-9010/udp"]);
    assert.deepEqual(plan.steps[1].args, ["/usr/bin/firewall-cmd", "--zone=public", "--permanent", "--add-port=9000-9010/udp"]);
});

test("Fail2Ban parsers extract jails, counts, files, banned IPs, and durations", () => {
    const statusOut = "Status\n|- Number of jail:\t2\n`- Jail list:\tsshd, nginx-http-auth\n";
    assert.deepEqual(backend.parseFail2BanStatusOutput(statusOut), {
        jailCount: 2,
        jailNames: ["sshd", "nginx-http-auth"],
    });

    const jailOut = [
        "Status for the jail: sshd",
        "|- Filter",
        "|  |- Currently failed:\t4",
        "|  |- Total failed:\t128",
        "|  `- File list:\t/var/log/auth.log",
        "`- Actions",
        "   |- Currently banned:\t2",
        "   |- Total banned:\t19",
        "   `- Banned IP list:\t203.0.113.5 198.51.100.42",
    ].join("\n");

    const jail = backend.parseFail2BanJailOutput(jailOut, "sshd");
    assert.equal(jail.name, "sshd");
    assert.equal(jail.currentlyFailed, 4);
    assert.equal(jail.totalFailed, 128);
    assert.equal(jail.currentlyBanned, 2);
    assert.equal(jail.totalBanned, 19);
    assert.deepEqual(jail.fileList, ["/var/log/auth.log"]);
    assert.deepEqual(jail.bannedIps, ["203.0.113.5", "198.51.100.42"]);

    assert.equal(backend.formatDurationSeconds("0"), "0 seconds");
    assert.equal(backend.formatDurationSeconds("3600"), "1 hour");
    assert.equal(backend.formatDurationSeconds("600"), "10 minutes");
    assert.equal(backend.formatDurationSeconds("-1"), "Permanent");
});

test("Security log matcher accurately separates UFW, iptables, and non-firewall kernel messages", () => {
    const ufwSource = backend.getSecurityLogSource("ufw");
    const iptSource = backend.getSecurityLogSource("iptables");
    const allSource = backend.getSecurityLogSource("all");

    const ufwEntry = { _TRANSPORT: "kernel", MESSAGE: "[UFW BLOCK] IN=eth0 OUT= SRC=203.0.113.9 DST=10.0.0.2 PROTO=TCP DPT=22" };
    const iptEntry = { _TRANSPORT: "kernel", MESSAGE: "IN=eth0 OUT= SRC=198.51.100.7 DST=10.0.0.2 PROTO=TCP SPT=51234 DPT=443" };
    const usbEntry = { _TRANSPORT: "kernel", MESSAGE: "usb 1-1: new high-speed USB device number 2" };
    const f2bEntry = { _SYSTEMD_UNIT: "fail2ban.service", MESSAGE: "[sshd] Ban 203.0.113.5" };

    assert.equal(backend.entryMatchesSecurityLogSource(ufwEntry, ufwSource), true);
    assert.equal(backend.entryMatchesSecurityLogSource(ufwEntry, iptSource), false);
    assert.equal(backend.entryMatchesSecurityLogSource(iptEntry, iptSource), true);
    assert.equal(backend.entryMatchesSecurityLogSource(iptEntry, ufwSource), false);
    assert.equal(backend.entryMatchesSecurityLogSource(usbEntry, allSource), false);
    assert.equal(backend.entryMatchesSecurityLogSource(f2bEntry, allSource), true);
});
