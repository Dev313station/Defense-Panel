#!/usr/bin/env bash
# Phase 60: YARA-X (yr) + rules, AIDE daily integrity check
set -euo pipefail
. "$(dirname "$0")/lib.sh"
need_root "$@"

backup_etc
ensure_dirs
mkdir -p "$LOG_DIR/aide" "$OPT_DIR"

# ---------- YARA-X ----------
YR_TAR="yara-x-v1.25.0-x86_64-unknown-linux-gnu.tar.gz"
YR_URL="https://github.com/VirusTotal/yara-x/releases/download/v1.25.0/${YR_TAR}"
if ! have yr && [ ! -x /usr/local/bin/yr ]; then
  log "downloading YARA-X v1.25.0"
  curl -fsSL "$YR_URL" -o "/tmp/$YR_TAR" || fail "download failed: $YR_URL"
  rm -rf "$OPT_DIR/yara-x"
  mkdir -p "$OPT_DIR/yara-x"
  # the release tarball contains a single `yr` binary at its root (no top-level dir)
  tar -xzf "/tmp/$YR_TAR" -C "$OPT_DIR/yara-x"
  rm -f "/tmp/$YR_TAR"
  YRBIN="$(find "$OPT_DIR/yara-x" -maxdepth 2 -type f -name 'yr' | head -1)"
  [ -n "$YRBIN" ] || fail "yr binary not found in tarball"
  chmod 0755 "$YRBIN"
  ln -sf "$YRBIN" /usr/local/bin/yr
  manifest_add yara "$OPT_DIR/yara-x"
  manifest_add yara "/usr/local/bin/yr"
else
  ok "yr already installed"
fi
yr --version | head -1

RULES_DIR="$OPT_DIR/yara-rules"
if [ ! -d "$RULES_DIR/.git" ] && [ ! -d "$RULES_DIR/malware" ]; then
  log "cloning Yara-Rules/rules (shallow)"
  rm -rf "$RULES_DIR"
  if git clone --depth 1 https://github.com/Yara-Rules/rules.git "$RULES_DIR"; then
    ok "rules cloned"
  else
    warn "rules clone failed; continuing with selftest rule only"
    mkdir -p "$RULES_DIR/local"
  fi
fi

# YARA-X cannot compile the whole upstream repo as-is: drop the plain `include`
# index files, the legacy-syntax folders, and the 4 malware rules that use syntax
# YARA-X rejects (verified: remaining folders compile with 0 errors).
if [ -d "$RULES_DIR/malware" ]; then
  find "$RULES_DIR" -maxdepth 1 -type f -name '*index*.yar' -delete 2>/dev/null || true
  rm -rf "$RULES_DIR/deprecated" "$RULES_DIR/webshells"
  rm -f "$RULES_DIR/malware/TOOLKIT_Mandibule.yar" "$RULES_DIR/malware/RAT_PlugX.yar" \
        "$RULES_DIR/malware/APT_CrashOverride.yar" "$RULES_DIR/malware/RAT_PoetRATPython.yar"
fi
mkdir -p "$RULES_DIR/local"
install -m 0644 "$REPO_DIR/install/files/yara-selftest.yar" "$RULES_DIR/local/defense-panel-selftest.yar"
manifest_add yara "$RULES_DIR"

# quick selftest: the isolated selftest rule must match the marker. Scan only $RULES_DIR/local:
# upstream rule files come and go and some of them do not compile with every YARA-X release,
# which must not make the selftest fail.
MARK="/tmp/defense-panel-yara-marker.txt"
printf 'x DP_YARA_SELFTEST_MARKER_7f3a9c y\n' > "$MARK"
if yr scan -w --output-format json "$RULES_DIR/local" "$MARK" >/tmp/dp-yr-selftest.json 2>/tmp/dp-yr-selftest.err; then
  if grep -q "DefensePanel_Selftest" /tmp/dp-yr-selftest.json; then
    ok "YARA-X selftest rule matched marker"
  else
    warn "YARA-X ran but selftest rule did not match (check $RULES_DIR/local)"
  fi
else
  warn "YARA-X selftest scan failed; see /tmp/dp-yr-selftest.err"
fi
# informational: report upstream rules that YARA-X rejects (scans ignore them, see scanner.py)
if ! yr scan -w --output-format json "$RULES_DIR" "$MARK" >/dev/null 2>/tmp/dp-yr-full.err; then
  warn "some upstream YARA rules do not compile with YARA-X; scans run with --ignore-invalid-rules (see /tmp/dp-yr-full.err)"
fi
rm -f "$MARK"

# ---------- AIDE ----------
if ! have aide; then
  log "installing aide"
  apt-get update -qq
  DEBIAN_FRONTEND=noninteractive apt-get install -y aide || fail "aide package install failed"
  manifest_add pkgs "aide"
else
  ok "aide already installed"
fi

python3 "$REPO_DIR/install/patcher.py" aide-conf /etc/defense-panel/aide.conf
manifest_add aide "/etc/defense-panel/aide.conf"

# Debian's own daily check duplicates ours
systemctl disable --now dailyaidecheck.timer >/dev/null 2>&1 || true
systemctl disable --now dailyaidecheck.service >/dev/null 2>&1 || true

if [ ! -s "$STATE_DIR/aide.db" ]; then
  log "initializing AIDE database"
  if aide --config /etc/defense-panel/aide.conf --init >/tmp/dp-aide-init.log 2>&1; then
    ok "AIDE db initialized"
  else
    warn "AIDE init returned non-zero; see /tmp/dp-aide-init.log"
  fi
  [ -s "$STATE_DIR/aide.db.new" ] && mv -f "$STATE_DIR/aide.db.new" "$STATE_DIR/aide.db"
fi

mkdir -p /var/log/defense-panel/aide
install -m 0644 "$REPO_DIR/install/files/defense-panel-aide.service" /etc/systemd/system/defense-panel-aide.service
install -m 0644 "$REPO_DIR/install/files/defense-panel-aide.timer" /etc/systemd/system/defense-panel-aide.timer
manifest_add aide "/etc/systemd/system/defense-panel-aide.service"
manifest_add aide "/etc/systemd/system/defense-panel-aide.timer"
systemctl daemon-reload
systemctl enable --now defense-panel-aide.timer
ok "AIDE timer enabled (daily 03:15)"

log "running first AIDE check (may take a minute)"
if timeout 600 systemctl start defense-panel-aide.service; then
  ok "first AIDE report written to $LOG_DIR/aide/latest.txt"
else
  warn "first AIDE check failed or timed out; check journalctl -u defense-panel-aide.service"
fi
log "phase 60 done"
