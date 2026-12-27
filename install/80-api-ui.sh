#!/usr/bin/env bash
# Phase 80: built frontend + API service on 127.0.0.1:8787
set -euo pipefail
. "$(dirname "$0")/lib.sh"
need_root "$@"

ensure_dirs

if [ ! -f "$REPO_DIR/frontend/dist/index.html" ]; then
  fail "frontend not built: run (cd $REPO_DIR/frontend && npm install && npm run build) first"
fi
mkdir -p "$OPT_DIR/frontend"
rm -rf "$OPT_DIR/frontend/dist"
cp -a "$REPO_DIR/frontend/dist" "$OPT_DIR/frontend/dist"
ok "frontend copied to $OPT_DIR/frontend/dist"

install -m 0755 "$REPO_DIR/install/files/defense-panel" /usr/local/bin/defense-panel
manifest_add api "/usr/local/bin/defense-panel"

DESK_USER="${SUDO_USER:-$(id -un 1000 2>/dev/null || true)}"
if [ -n "$DESK_USER" ] && [ "$DESK_USER" != "root" ]; then
  DESK_HOME="$(getent passwd "$DESK_USER" | cut -d: -f6)"
  if [ -n "${DESK_HOME:-}" ] && [ -d "$DESK_HOME" ]; then
    install -d -m 0755 "$DESK_HOME/.local/share/applications"
    install -m 0644 "$REPO_DIR/install/files/defense-panel.desktop" "$DESK_HOME/.local/share/applications/defense-panel.desktop"
    chown "$DESK_USER:" "$DESK_HOME/.local/share/applications/defense-panel.desktop"
    manifest_add api "$DESK_HOME/.local/share/applications/defense-panel.desktop"
    ok "desktop entry + CLI installed (user $DESK_USER)"
  fi
fi

install -m 0644 "$REPO_DIR/install/files/defense-panel-api.service" /etc/systemd/system/defense-panel-api.service
manifest_add api "/etc/systemd/system/defense-panel-api.service"
systemctl daemon-reload
# enable --now keeps an already-running unit on the OLD code; always restart after updating the UI
systemctl enable defense-panel-api
systemctl restart defense-panel-api
for _ in $(seq 1 20); do
  systemctl is-active --quiet defense-panel-api && curl -fsS http://127.0.0.1:8787/api/health >/dev/null 2>&1 && break
  sleep 1
done
systemctl is-active --quiet defense-panel-api || { journalctl -u defense-panel-api -n 30 --no-pager || true; fail "defense-panel-api not active"; }
curl -fsS http://127.0.0.1:8787/api/health >/dev/null || fail "API health check failed"
ok "defense-panel-api active at http://127.0.0.1:8787"
log "phase 80 done"
