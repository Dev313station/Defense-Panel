# Security Policy

## Supported versions

| Version | Supported |
|---|---|
| 1.x | Yes |

## Reporting a vulnerability

Please do **not** open a public issue for security problems.
Use GitHub Security Advisories on this repository
(Security → Report a vulnerability), or contact the maintainer
**Dev.station.313** through the repository.

Include:

- affected version (`/api/health` or `defense-panel status`),
- exact reproduction steps,
- impact assessment,
- any suggested fix.

You can expect an acknowledgement within a few days.

## Scope

Defense Panel is a **local-only** dashboard:

- The API binds to `127.0.0.1:8787` and is token-protected.
- It never exposes itself to the network and never phones home.
- The only outbound request it makes is a read-only, opt-out
  (`DP_PANEL_UPDATE_CHECK=0`) check of this GitHub repository's latest release
  metadata; it sends no device data.

Reports that require an attacker to already control the local machine or the
`/etc/defense-panel/token` file are generally out of scope.

## Hardening notes

- The API token lives in `/etc/defense-panel/token` (mode `640`, group `seclog`).
- The frontend is served with a strict Content-Security-Policy.
- `/api/services/<id>/<action>` uses a fixed allow-list; no user input
  reaches a shell.
- `/api/scan` resolves symlinks and refuses `/`, `/proc`, `/sys`, `/dev`.
- CSV export escapes formula-injection prefixes.
