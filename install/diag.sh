#!/usr/bin/env bash
# Collect diagnostics for the failed install phases. Run with sudo:
#   sudo bash install/diag.sh
# Writes install/diag.log (does not change the system).
set -u
HERE="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
OUT="$HERE/diag.log"
: > "$OUT"

section() { printf '\n===== %s =====\n' "$*" >> "$OUT"; }

section "date / kernel / memory"
date >> "$OUT" 2>&1
uname -a >> "$OUT" 2>&1
free -h >> "$OUT" 2>&1

section "dpkg audit"
dpkg --audit >> "$OUT" 2>&1

section "crowdsec unit + status"
systemctl status crowdsec --no-pager -n 40 -l >> "$OUT" 2>&1
journalctl -u crowdsec -n 80 --no-pager >> "$OUT" 2>&1
echo "--- ExecStartPre test:" >> "$OUT"
/usr/bin/crowdsec -c /etc/crowdsec/config.yaml -t >> "$OUT" 2>&1
echo "--- credential files:" >> "$OUT"
ls -la /etc/crowdsec/local_api_credentials.yaml /etc/crowdsec/online_api_credentials.yaml >> "$OUT" 2>&1

section "crowdsec bouncer"
systemctl status crowdsec-firewall-bouncer --no-pager -n 30 -l >> "$OUT" 2>&1
journalctl -u crowdsec-firewall-bouncer -n 60 --no-pager >> "$OUT" 2>&1
echo "--- bouncer related packages:" >> "$OUT"
dpkg -l 'crowdsec*' >> "$OUT" 2>&1
echo "--- bouncer config (secrets redacted):" >> "$OUT"
sed -E 's/^( *(api_key|password|login):).*/\1 <redacted>/' /etc/crowdsec/bouncers/crowdsec-firewall-bouncer.yaml >> "$OUT" 2>&1

section "falco"
systemctl status falco-modern-bpf --no-pager -n 40 -l >> "$OUT" 2>&1
journalctl -u falco-modern-bpf -n 120 --no-pager >> "$OUT" 2>&1
echo "--- falco.yaml relevant keys:" >> "$OUT"
grep -nE 'json_output|file_output|syslog_output|stdout_output|filename|engine|kind|modern_ebpf|grpc|grpc_output|time_format' /etc/falco/falco.yaml >> "$OUT" 2>&1
echo "--- falco rules.d:" >> "$OUT"
ls -la /etc/falco/rules.d/ >> "$OUT" 2>&1
cat /etc/falco/rules.d/99-defense-panel-selftest.yaml >> "$OUT" 2>&1
echo "--- falco direct run (10s):" >> "$OUT"
timeout 10 /usr/bin/falco -o engine.kind=modern_ebpf >> "$OUT" 2>&1
echo "exit=$?" >> "$OUT"

section "suricata / opensnitch / osquery"
systemctl status suricata --no-pager -n 20 -l >> "$OUT" 2>&1
systemctl status opensnitch --no-pager -n 20 -l >> "$OUT" 2>&1
systemctl status osqueryd --no-pager -n 20 -l >> "$OUT" 2>&1
ls -la /etc/osquery/ >> "$OUT" 2>&1
journalctl -u osqueryd -n 20 --no-pager >> "$OUT" 2>&1

section "dmesg tail (OOM / bpf)"
dmesg | tail -n 60 >> "$OUT" 2>&1

echo "diag written to $OUT"
