#!/usr/bin/env bash
# Uninstall defense-panel services, units, files, and (optionally) packages.
#   sudo bash install/uninstall.sh            # remove panel + configs, keep apt packages? no: purge them too
#   KEEP_PKGS=1 sudo bash install/uninstall.sh  # leave apt packages installed
set -uo pipefail
. "$(dirname "$0")/lib.sh"
need_root "$@"

log "stopping and disabling panel units"
for u in defense-panel-api defense-panel-collector defense-panel-aide.timer defense-panel-aide.service \
         defense-panel-updates.timer defense-panel-updates.service; do
  systemctl disable --now "$u" >/dev/null 2>&1 || true
done
for u in defense-panel-api.service defense-panel-collector.service defense-panel-aide.service defense-panel-aide.timer \
         defense-panel-updates.service defense-panel-updates.timer suricata.service; do
  rm -f "/etc/systemd/system/$u"
done
systemctl daemon-reload

log "restoring patched configs from .dp-orig backups"
for f in /etc/falco/falco.yaml.dp-orig /etc/suricata/suricata.yaml.dp-orig \
         /etc/crowdsec/config.yaml.dp-orig /etc/crowdsec/local_api_credentials.yaml.dp-orig \
         /etc/crowdsec/bouncers/crowdsec-firewall-bouncer.yaml.dp-orig /etc/opensnitchd/default-config.json.dp-orig; do
  if [ -f "$f" ]; then
    orig="${f%.dp-orig}"
    mv -f "$f" "$orig" && ok "restored $orig"
  fi
done

log "removing panel-specific config files"
rm -f /etc/falco/rules.d/99-defense-panel-selftest.yaml
rm -f /etc/crowdsec/parsers/s02-enrich/defense-panel-whitelist.yaml
rm -f /etc/suricata/rules/local.rules
rm -f /etc/defense-panel/aide.conf /etc/defense-panel/suricata.env /etc/defense-panel/token
rmdir /etc/defense-panel 2>/dev/null || true

log "removing CLI + desktop entry"
rm -f /usr/local/bin/defense-panel
for h in /home/*; do
  rm -f "$h/.local/share/applications/defense-panel.desktop"
done

log "removing /opt/defense-panel, state and logs"
rm -rf /opt/defense-panel /var/lib/defense-panel /var/log/defense-panel

if [ "${KEEP_PKGS:-0}" != "1" ]; then
  log "purging installed packages"
  for p in falco osquery crowdsec crowdsec-firewall-bouncer-nftables crowdsec-firewall-bouncer suricata opensnitch aide; do
    if dpkg -s "$p" >/dev/null 2>&1; then
      DEBIAN_FRONTEND=noninteractive apt-get purge -y "$p" >/dev/null 2>&1 || warn "purge failed: $p"
    fi
  done
  log "removing added apt repos"
  for r in falco osquery crowdsec; do
    rm -f "/etc/apt/sources.list.d/${r}.list" "/etc/apt/keyrings/${r}.gpg"
  done
  apt-get update -qq >/dev/null 2>&1 || true
fi

log "restarting remaining services"
systemctl try-restart crowdsec >/dev/null 2>&1 || true
log "uninstall done (user '$SERVICE_USER' and group '$SECLOG_GROUP' left in place)"
