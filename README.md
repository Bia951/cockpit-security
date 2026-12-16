# Cockpit Security

Security tooling for a [Cockpit](https://cockpit-project.org/) module, built with the same React 18, TypeScript, PatternFly 6, and Cockpit `pkg/lib` architecture as upstream Cockpit pages.

## Overview

Cockpit Security adds a **Security** (`安全`) menu entry in Cockpit organized into three sub-navigation views:

- **Firewall**
  - Detects installed firewall backends (`firewalld`, `UFW`, `nftables`, `iptables`), picks the active host backend automatically, remembers manual selection, and lets you switch backends via a top-right `ToggleGroup`.
  - **UFW**: enable/disable switch, reload, IPv4/IPv6 rules with comments, `allow`/`deny`/`reject`/`limit` actions, incoming/outgoing direction, and rule deletion.
  - **firewalld**: enable/disable switch, zone switcher, runtime vs. permanent inspection, predefined service picker, port & rich rule creation, reload, and saving runtime configuration to permanent (`--runtime-to-permanent`).
  - **iptables**: full ruleset inspection (`iptables -S`), backend implementation detection (`nf_tables` vs. `legacy`), per-chain rule insertion and verbatim deletion, persistence & boot-service checks (`netfilter-persistent` / `iptables-save`), external manager warnings (`ufw` / `firewalld`), and Docker chain read-only protection.
  - **nftables**: full ruleset inspection (`nft -a list ruleset`), handle-based deletion, declared-table & `nftables.service` safety guards, foreign `iptables-nft`/Docker table protection, and `flush ruleset` warnings.
  - Searchable, category-filterable, sortable `ListingTable` with PatternFly pagination and per-backend port range & IP family validation.
- **Fail2Ban**
  - Real-time systemd service state via Cockpit's D-Bus `service.proxy` (enable/disable switch, start/stop/restart, reload configuration, direct link to Cockpit Services).
  - Parallel inspection of all active jails in an expandable `ListingTable`, showing failure/ban counts, monitored log paths, `bantime`/`findtime`/`maxretry`, and one-click IP unbanning, bulk unbanning, or manual IP ban/unban modals.
- **Logs**
  - Real-time streaming `journalctl --follow` panel styled identically to Cockpit's system logs, with source filter (`All services`, `UFW`, `iptables / nftables`, `firewalld`, `Fail2Ban`), priority filter, search filter, repeat collapsing, and click-through to `/system/logs`.
- **Native Cockpit Integration**
  - Automatic light/dark theme sync (`cockpit-dark-theme`) and Cockpit Red Hat typography.
  - Limited-access banner (`SuperuserAlert`) with Cockpit's standard authentication dialog (`superuser-dialogs`); read-only commands degrade cleanly via `superuser: "try"`.
  - Native software installation dialog via PackageKit / `dnf5daemon` (`packagemanager.ts`) when a tool is not installed.
  - Full `gettext` / `po.<lang>.js` localization (`en`, `zh_CN`, `de`).

## Building

Requires Node.js >= 18 and `make`:

```sh
npm install
make build
```

For development with watch mode:

```sh
make watch
```

To type-check, run unit tests, and build:

```sh
make check
```

## Installing

For production installation into `/usr/local/share/cockpit/security/`:

```sh
make install
```

For local development straight out of the git tree:

```sh
make devel-install
```

To remove the local development link:

```sh
make devel-uninstall
```

## Project structure

```text
.
├── pkg/lib/           # Vendored upstream Cockpit shared components, styles & esbuild plugins
├── po/                # gettext translations (zh_CN.po, de.po)
├── src/
│   ├── app.scss
│   ├── app.tsx
│   ├── index.html
│   ├── manifest.json
│   ├── security.tsx
│   ├── backend/       # Firewall drivers, Fail2Ban client, journal log filters, validators
│   └── components/    # PatternFly 6 / Cockpit React views & modals
├── test/              # Unit tests for parsers, validators, and command builders
├── build.js
├── Makefile
├── package.json
└── tsconfig.json
```
