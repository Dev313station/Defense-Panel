#!/usr/bin/env bash
# Phase 85: daily update watch for the panel's own tools (alert only, never upgrades).
# Installs defense-panel-updates.service (oneshot) + defense-panel-updates.timer (daily 09:00).
set -euo pipefail
. "$(dirname "$0")/lib.sh"
need_root "$@"

ensure_dirs

if [ ! -x "$OPT_DIR/venv/bin/python" ]; then
  fail "venv missing: run phase 70 first"
fi
if [ ! -f "$OPT_DIR/backend/app/updates.py" ]; then
  fail "updates module missing: run phase 70 first"
fi

install -m 0644 "$REPO_DIR/install/files/defense-panel-updates.service" /etc/systemd/system/defense-panel-updates.service
install -m 0644 "$REPO_DIR/install/files/defense-panel-updates.timer" /etc/systemd/system/defense-panel-updates.timer
manifest_add updates "/etc/systemd/system/defense-panel-updates.service"
manifest_add updates "/etc/systemd/system/defense-panel-updates.timer"

systemctl daemon-reload
systemctl enable --now defense-panel-updates.timer
ok "defense-panel-updates.timer enabled (daily 09:00)"

log "running the first update check now"
if timeout 300 systemctl start defense-panel-updates.service; then
  ok "first update check finished"
else
  warn "first update check failed; see: journalctl -u defense-panel-updates.service -n 30"
fi

STATE_FILE="$STATE_DIR/updates.json"
if [ -s "$STATE_FILE" ]; then
  python3 -c 'import json,sys; json.load(open(sys.argv[1])); print("  updates.json valid")' "$STATE_FILE" || warn "updates.json is not valid JSON"
else
  warn "updates.json was not written (check journalctl -u defense-panel-updates.service)"
fi
log "phase 85 done"
