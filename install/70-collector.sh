#!/usr/bin/env bash
# Phase 70: deploy backend to /opt/defense-panel, venv, token, collector service
set -euo pipefail
. "$(dirname "$0")/lib.sh"
need_root "$@"

ensure_dirs
mkdir -p "$OPT_DIR/backend"

log "copying backend to $OPT_DIR/backend"
rm -rf "$OPT_DIR/backend/app" "$OPT_DIR/backend/guides" "$OPT_DIR/backend/insights"
cp -a "$REPO_DIR/backend/app" "$OPT_DIR/backend/app"
cp -a "$REPO_DIR/backend/guides" "$OPT_DIR/backend/guides"
cp -a "$REPO_DIR/backend/insights" "$OPT_DIR/backend/insights"
cp -a "$REPO_DIR/backend/requirements.txt" "$OPT_DIR/backend/requirements.txt"
find "$OPT_DIR/backend" -name '__pycache__' -type d -prune -exec rm -rf {} + 2>/dev/null || true

if [ ! -x "$OPT_DIR/venv/bin/python" ]; then
  log "creating venv"
  if ! python3 -m venv "$OPT_DIR/venv"; then
    DEBIAN_FRONTEND=noninteractive apt-get install -y python3-venv || fail "python3-venv install failed"
    python3 -m venv "$OPT_DIR/venv"
  fi
fi
log "installing python requirements"
"$OPT_DIR/venv/bin/pip" install --quiet --disable-pip-version-check --no-cache-dir -r "$OPT_DIR/backend/requirements.txt" || fail "pip install failed"

if [ ! -s "$CONF_DIR/token" ]; then
  log "generating API token"
  python3 "$REPO_DIR/install/patcher.py" token > "$CONF_DIR/token"
fi
chown root:"$SECLOG_GROUP" "$CONF_DIR/token"
chmod 0640 "$CONF_DIR/token"
manifest_add backend "$CONF_DIR/token"

install -m 0644 "$REPO_DIR/install/files/defense-panel-collector.service" /etc/systemd/system/defense-panel-collector.service
manifest_add backend "/etc/systemd/system/defense-panel-collector.service"
systemctl daemon-reload
# enable --now keeps an already-running unit on the OLD code; always restart after copying files
systemctl enable defense-panel-collector
systemctl restart defense-panel-collector
sleep 2
systemctl is-active --quiet defense-panel-collector || { journalctl -u defense-panel-collector -n 30 --no-pager || true; fail "collector not active"; }
ok "defense-panel-collector active"
log "phase 70 done"
