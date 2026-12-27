# Defense Panel — لوحة الرصد والدفاع

A local-first security monitoring and defense dashboard for a personal
Parrot OS / Debian 13 machine. Bilingual UI — Arabic (RTL, default) and
English (LTR) — with an in-app toggle, loopback-only API, no telemetry.

- **Version:** 1.1.0
- **Author:** Dev.station.313 (`Dev313station`)
- **License:** [MIT](LICENSE)
- **العربية:** [README.ar.md](README.ar.md)

## What it monitors

| Tool | Role | Data source for the panel |
|---|---|---|
| Falco (modern eBPF) | Behavioral process/file detection | `/var/log/defense-panel/falco/falco.json` |
| Suricata (IDS on `wlp3s0`) | Network signatures + ET Open | `/var/log/defense-panel/suricata/eve.json` |
| CrowdSec + nftables bouncer | Block malicious sources | `cscli decisions list -o json` |
| OpenSnitch (daemon only) | Outbound connection monitoring | `/var/log/defense-panel/opensnitch/opensnitchd.log` |
| osquery | Outbound socket inventory (`process_open_sockets`) | `osqueryi --json` |
| YARA-X (`yr`) | On-demand file/folder scanning | `/opt/defense-panel/yara-rules` |
| AIDE | Daily system file integrity (03:15) | `/var/log/defense-panel/aide/latest.txt` |

## Architecture

- **Backend** — Python 3.13 + FastAPI + SQLite (stdlib) + PyYAML.
  - `defense-panel-collector` (root): event collector and posture checks every 60 s.
  - `defense-panel-api`: serves the JSON API and the built React UI on
    `127.0.0.1:8787`, protected by a token in `/etc/defense-panel/token`.
  - `GET /api/health` returns `{ok, app, version, time}`.
- **Frontend** — React 18 + TypeScript + Vite 6 + Tailwind v4 + ECharts +
  TanStack Query. Bilingual AR/EN with a language switch at the bottom of the
  sidebar (stored in `localStorage.dp_lang`, switches `lang`/`dir` at runtime
  and sends `Accept-Language` to the API; Arabic remains the default and the
  fallback for untranslated content). Pages: Overview, Events (insight cards,
  copy-ready commands with a "danger" flag, JSON/CSV export respecting filters,
  explicit ack-all), Sources, Posture, Services (real `systemctl` state with
  start/stop/restart), Updates (tool packages + the panel's own release),
  Analyzer (paste scanner output → verdict and commands, deterministic rules
  only, no model and no network), File scan, Guide.
- **Security** — CSP, `X-Frame-Options`, `nosniff`, `Referrer-Policy` on every
  response; `/api/scan` resolves symlinks and refuses `/`, `/proc`, `/sys`,
  `/dev`; CSV export escapes spreadsheet formula injection; service actions
  use a fixed allow-list (no shell interpolation).
- **Storage** — `/var/lib/defense-panel/panel.db` (events with a unique
  fingerprint for dedupe, source status, posture) and
  `/var/lib/defense-panel/updates.json` (last update scan summary).

## Panel update notification

- The sidebar footer links to this repository and shows the installed version.
- The daily update watch (and `GET /api/updates`) checks the latest GitHub
  release of this repository **read-only** via `curl`; it sends no device data.
  Disable with `DP_PANEL_UPDATE_CHECK=0`.
- When a newer version exists: an orange install/header badge
  ("تحديث اللوحة متاح: vX.Y.Z"), a card on the Updates page with the installed
  version, latest release link and manual upgrade steps, plus a deduplicated
  `updates:panel_available` event with an Arabic insight card.
- Upgrading is always manual: `git pull`, then
  `sudo bash install/install.sh --phase 70`, `80`, and `90`.

## Install (needs sudo)

```bash
bash install/00-preflight.sh                      # preflight, no sudo
sudo bash install/install.sh --phase 10           # Falco
sudo bash install/install.sh --phase 20           # osquery
sudo bash install/install.sh --phase 30           # CrowdSec + bouncer
sudo bash install/install.sh --phase 40           # Suricata
sudo bash install/install.sh --phase 50           # OpenSnitch
sudo bash install/install.sh --phase 60           # YARA-X + AIDE
sudo bash install/install.sh --phase 70           # backend + venv + token + collector
sudo bash install/install.sh --phase 80           # built UI + API + CLI + KDE icon
sudo bash install/install.sh --phase 85           # daily update watch (alert only)
sudo bash install/install.sh --phase 90           # full live verification
# or all phases: sudo bash install/install.sh --all
```

- Token: `sudo cat /etc/defense-panel/token`, then open `http://127.0.0.1:8787`.
- Each phase records what it added in `install/manifests/<phase>.manifest`.
- After pulling code or UI changes, re-run phases 70 and 80 (they always
  `systemctl restart` so no unit keeps the old code in memory).

### Requirements for a fresh machine

- Parrot OS / Debian 13 (trixie) x86_64 with systemd and internet during install.
- `sudo` and a regular user (added to the `seclog` group automatically).
- Security tools are installed by the phase scripts: Falco, osquery,
  CrowdSec + bouncer, Suricata, OpenSnitch, YARA-X (`yr`), AIDE, `python3-venv`.
- Network interface is auto-detected (override with
  `IFACE=wlan0 sudo bash install/install.sh --phase 40`).

## CLI (Phase 80)

```bash
defense-panel open                # open http://127.0.0.1:8787
defense-panel status              # panel units + API + tools + update summary
sudo defense-panel restart        # restart collector and API units
defense-panel logs                # last 60 journal lines of the panel units
sudo defense-panel update-check   # run the update watch now
```

A KDE menu entry ("لوحة الرصد والدفاع") is installed at
`~/.local/share/applications/defense-panel.desktop`.

## Update watch (Phase 85 — alert only)

- `defense-panel-updates.timer` runs `defense-panel-updates.service` daily at
  09:00 (`Persistent=true`).
- It never upgrades and never `apt-mark hold`s anything: it refreshes apt
  metadata, reads `apt list --upgradable` for the panel's own tools only
  (falco, osquery, crowdsec, crowdsec-firewall-bouncer(-nftables), suricata,
  opensnitch, aide), checks the latest YARA-X release and the latest panel
  release on GitHub.
- Available tool update → `updates:available` event + one desktop notification
  per new event. Newer panel release → `updates:panel_available` event + in-UI
  badge. Installed-version change → `updates:version_changed` reminder to
  re-apply `--phase 70`, `80`, `90`. Scan failure → `state=degraded` and a
  once-per-day `updates:check_failed` event.
- Full upgrade steps: the "Safe updates" guide in the UI or
  `backend/guides/08-updates.md`.

## Development

```bash
cd backend
python3 -m venv .venv && .venv/bin/pip install -r requirements.txt
.venv/bin/python -m pytest -q

cd ../frontend
npm install
npm run build
```

Local smoke test without sudo: `bash install/smoke_local.sh`.

```bash
make test          # backend pytest (141 tests)
make lint-sh       # bash -n for every install/*.sh
make lint-i18n     # frontend i18n dictionary + Arabic-outside-t() check
make bundle        # dist/defense-panel-<date>-<sha>.tar.gz + .sha256 (includes frontend/dist)
make verify        # lint-sh + lint-i18n + test + bundle
```

See [CONTRIBUTING.md](CONTRIBUTING.md) and [SECURITY.md](SECURITY.md).

## Uninstall

```bash
sudo bash install/uninstall.sh                # stop services, remove added files and packages
KEEP_PKGS=1 sudo bash install/uninstall.sh    # keep apt-installed packages
```

## License

[MIT](LICENSE) © 2026 Dev313station
