#!/usr/bin/env bash
# Phase 30: CrowdSec engine + nftables firewall bouncer + LAN whitelist
set -euo pipefail
. "$(dirname "$0")/lib.sh"
need_root "$@"

backup_etc
ensure_dirs

if ! have cscli; then
  log "adding CrowdSec apt repo (packagecloud)"
  add_apt_repo crowdsec "https://packagecloud.io/crowdsec/crowdsec/gpgkey" \
    "deb [signed-by=/etc/apt/keyrings/crowdsec.gpg] https://packagecloud.io/crowdsec/crowdsec/any/ any main"
  apt-get update -qq
  log "installing crowdsec"
  DEBIAN_FRONTEND=noninteractive apt-get install -y crowdsec || fail "crowdsec package install failed"
  manifest_add pkgs "crowdsec"
else
  ok "crowdsec already installed"
fi

# LAPI defaults to 127.0.0.1:8080, which Open WebUI already serves on this host.
# Move CrowdSec to a free loopback port and point the credentials/bouncer at it.
if [ -f /etc/crowdsec/config.yaml ]; then
  CUR_URI="$(python3 -c 'import yaml; c=yaml.safe_load(open("/etc/crowdsec/config.yaml")) or {}; print((c.get("api") or {}).get("server", {}).get("listen_uri", "") or "")' 2>/dev/null || true)"
  if [ -z "$CUR_URI" ] || [ "$CUR_URI" = "127.0.0.1:8080" ] || [ "$CUR_URI" = "0.0.0.0:8080" ]; then
    LAPI_PORT="$(python3 - <<'PY'
import socket
for p in range(8081, 8100):
    s = socket.socket()
    try:
        s.bind(("127.0.0.1", p))
    except OSError:
        continue
    finally:
        s.close()
    print(p)
    break
PY
)"
    [ -n "$LAPI_PORT" ] || fail "no free loopback port for CrowdSec LAPI"
    LAPI_URI="127.0.0.1:${LAPI_PORT}"
    log "patching /etc/crowdsec/config.yaml LAPI listen_uri -> $LAPI_URI (8080 busy)"
    python3 "$REPO_DIR/install/patcher.py" crowdsec /etc/crowdsec/config.yaml "$LAPI_URI"
    manifest_add crowdsec "/etc/crowdsec/config.yaml"
    manifest_add crowdsec "/etc/crowdsec/config.yaml.dp-orig"
  else
    LAPI_URI="$CUR_URI"
    ok "CrowdSec LAPI already on $LAPI_URI"
  fi
  LAPI_URL="http://${LAPI_URI}/"
  if [ -f /etc/crowdsec/local_api_credentials.yaml ]; then
    python3 "$REPO_DIR/install/patcher.py" crowdsec-creds /etc/crowdsec/local_api_credentials.yaml "${LAPI_URL%/}"
    manifest_add crowdsec "/etc/crowdsec/local_api_credentials.yaml"
    manifest_add crowdsec "/etc/crowdsec/local_api_credentials.yaml.dp-orig"
  fi
fi

systemctl enable --now crowdsec
for _ in $(seq 1 20); do systemctl is-active --quiet crowdsec && break; sleep 1; done
systemctl is-active --quiet crowdsec || { journalctl -u crowdsec -n 30 --no-pager || true; fail "crowdsec not active"; }

log "installing collections (linux, sshd)"
cscli collections install crowdsecurity/linux crowdsecurity/sshd >/dev/null 2>&1 || warn "collection install failed (network?)"

log "installing LAN/lab whitelist"
WL_DIR=/etc/crowdsec/parsers/s02-enrich
WLP="$WL_DIR/defense-panel-whitelist.yaml"
mkdir -p "$WL_DIR"
install -m 0644 "$REPO_DIR/install/files/crowdsec-whitelist.yaml" "$WLP"
manifest_add crowdsec "$WLP"
if ! cscli parsers list -o json >/dev/null 2>&1; then
  warn "cscli parsers list failed"
fi
if ! systemctl restart crowdsec; then
  warn "crowdsec failed to restart with whitelist; removing whitelist"
  rm -f "$WLP"
  systemctl restart crowdsec || fail "crowdsec cannot restart"
fi
sleep 2
systemctl is-active --quiet crowdsec || {
  warn "crowdsec unhealthy with whitelist; removing whitelist"
  rm -f "$WLP"
  systemctl restart crowdsec || fail "crowdsec cannot restart"
}
ok "crowdsec active with whitelist"

# The nftables bouncer postinst reads the bouncer config and starts the service;
# if that file still points at 8080 (Open WebUI) the postinst fails and dpkg stays
# half-configured. Patch the existing config BEFORE any apt/dpkg configure attempt.
BCFG=/etc/crowdsec/bouncers/crowdsec-firewall-bouncer.yaml
bouncer_patch_config() {
  log "registering bouncer key and pointing config at $LAPI_URL"
  cscli bouncers delete defense-panel-bouncer >/dev/null 2>&1 || true
  KEY="$(cscli bouncers add defense-panel-bouncer -o raw 2>/dev/null | head -1 | tr -d '[:space:]')"
  [ -n "$KEY" ] || fail "could not create crowdsec bouncer key"
  python3 "$REPO_DIR/install/patcher.py" bouncer "$BCFG" "$KEY" "${LAPI_URL}"
  manifest_add crowdsec "$BCFG"
  manifest_add crowdsec "$BCFG.dp-orig"
  if [ -x /usr/bin/crowdsec-firewall-bouncer ]; then
    /usr/bin/crowdsec-firewall-bouncer -c "$BCFG" -t >/dev/null || { cat "$BCFG" | sed -E 's/^( *api_key:).*/\1 <redacted>/'; fail "bouncer config test failed"; }
  fi
}

if [ -f "$BCFG" ]; then
  bouncer_patch_config
fi

log "installing/repairing nftables bouncer package"
DEBIAN_FRONTEND=noninteractive apt-get install -y crowdsec-firewall-bouncer-nftables >/dev/null 2>&1 \
  || warn "crowdsec-firewall-bouncer-nftables configure attempt returned non-zero (will retry after patching config)"
manifest_add pkgs "crowdsec-firewall-bouncer-nftables"
[ -f "$BCFG" ] || fail "bouncer config missing: $BCFG"

# the postinst may have rewritten defaults; enforce our config once more
if [ -z "${KEY:-}" ]; then
  bouncer_patch_config
else
  python3 "$REPO_DIR/install/patcher.py" bouncer "$BCFG" "$KEY" "${LAPI_URL}"
fi

if dpkg --audit 2>/dev/null | grep -q crowdsec-firewall-bouncer; then
  log "finishing half-configured dpkg state for the bouncer"
  DEBIAN_FRONTEND=noninteractive dpkg --configure -a || warn "dpkg --configure -a still reports errors"
fi

bunit=""
for u in crowdsec-firewall-bouncer.service crowdsec-firewall-bouncer-nftables.service; do
  if systemctl list-unit-files --no-legend "$u" 2>/dev/null | grep -q "$u"; then bunit="$u"; break; fi
done
[ -n "$bunit" ] || fail "crowdsec bouncer unit not found"
systemctl enable "$bunit" >/dev/null 2>&1 || true
systemctl restart "$bunit"
active="$(wait_active "$bunit" 20 || true)"
[ -n "${active:-}" ] || { journalctl -u "$bunit" -n 30 --no-pager || true; fail "crowdsec bouncer did not become active"; }
ok "bouncer active: $active"
log "phase 30 done"
