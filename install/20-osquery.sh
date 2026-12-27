#!/usr/bin/env bash
# Phase 20: osquery (daemon + osqueryi used by the collector)
set -euo pipefail
. "$(dirname "$0")/lib.sh"
need_root "$@"

backup_etc
ensure_dirs
mkdir -p "$LOG_DIR/osquery"

if ! have osqueryi; then
  log "adding osquery apt repo"
  add_apt_repo osquery "https://pkg.osquery.io/deb/pubkey.gpg" \
    "deb [signed-by=/etc/apt/keyrings/osquery.gpg] https://pkg.osquery.io/deb deb main"
  apt-get update -qq
  log "installing osquery"
  DEBIAN_FRONTEND=noninteractive apt-get install -y osquery
  manifest_add pkgs "osquery"
else
  ok "osquery already installed"
fi

mkdir -p /etc/osquery "$STATE_DIR"
cat > /etc/osquery/osquery.flags <<EOF
--pidfile=/run/osqueryd.pid
--database_path=$STATE_DIR/osquery.db
--logger_plugin=filesystem
--logger_path=$LOG_DIR/osquery
--disable_extensions=true
--disable_events=true
--disable_distributed=true
--schedule_splay_percent=10
EOF
manifest_add osquery "/etc/osquery/osquery.flags"

# the unit passes --config_path /etc/osquery/osquery.conf; without it osqueryd logs
# "config file does not exist" on every start.
cat > /etc/osquery/osquery.conf <<EOF
{
  "options": {
    "logger_plugin": "filesystem",
    "logger_path": "$LOG_DIR/osquery",
    "disable_events": "true",
    "disable_extensions": "true",
    "disable_distributed": "true",
    "schedule_splay_percent": "10"
  },
  "schedule": {
    "process_open_sockets": {
      "query": "SELECT * FROM process_open_sockets;",
      "interval": 300,
      "snapshot": false
    }
  }
}
EOF
manifest_add osquery "/etc/osquery/osquery.conf"

systemctl enable --now osqueryd
systemctl restart osqueryd
active="$(wait_active 'osqueryd' 20 || true)"
[ -n "${active:-}" ] || { journalctl -u osqueryd -n 30 --no-pager || true; fail "osqueryd did not become active"; }
ok "osqueryd active: $active"
osqueryi --version | head -1
log "phase 20 done"
