"""Regression tests for post-install findings (2026-12-30, Debian 13 fresh install).

- crowdsec whitelist YAML: CIDR ranges must live under `cidr:` (`ip:` only takes single addresses,
  otherwise CrowdSec's CompileWLs() fails and the daemon refuses to start)
- phase 30 must not claim the whitelist is active after rolling it back
- YARA-X selftest must scan the isolated `local` rule dir, not the full upstream ruleset
- the panel scanner must tolerate invalid upstream rules
"""
from __future__ import annotations

import ipaddress
import os
import pathlib
import subprocess

import yaml

REPO = pathlib.Path(__file__).resolve().parents[2]
INSTALL = REPO / "install"
LIB = INSTALL / "lib.sh"
WHITELIST = INSTALL / "files" / "crowdsec-whitelist.yaml"
PHASE30 = INSTALL / "30-crowdsec.sh"
PHASE60 = INSTALL / "60-yara-aide.sh"
VERIFY = INSTALL / "90-verify.sh"

RANGES = ("127.0.0.0/8", "192.168.0.0/16", "10.0.0.0/8", "172.16.0.0/12")


def test_crowdsec_whitelist_ranges_use_cidr_key():
    doc = yaml.safe_load(WHITELIST.read_text(encoding="utf-8"))
    wl = doc["whitelist"]
    for entry in wl.get("ip", []):
        ipaddress.ip_address(entry)  # raises on a CIDR string -> exactly what broke CrowdSec
    cidrs = wl.get("cidr", [])
    for net in RANGES:
        assert net in cidrs, f"{net} missing from whitelist.cidr"
    for net in cidrs:
        ipaddress.ip_network(net)


def _stub_env(tmp_path, systemctl_body: str, extra: dict | None = None) -> dict:
    bin_dir = tmp_path / "bin"
    bin_dir.mkdir(exist_ok=True)
    for name, body in (("systemctl", systemctl_body), ("sleep", "#!/bin/bash\nexit 0\n")):
        p = bin_dir / name
        p.write_text(body, encoding="utf-8")
        p.chmod(0o755)
    env = dict(os.environ)
    env["PATH"] = f"{bin_dir}:{env.get('PATH', '')}"
    env.update(extra or {})
    return env


def _run_helper(script: str, env: dict, *args: str) -> subprocess.CompletedProcess:
    return subprocess.run(
        ["bash", "-c", f'. "$1"; {script}', "_", str(LIB), *args],
        capture_output=True, text=True, env=env,
    )


FAIL_WHILE_PRESENT = """#!/bin/bash
if [ "$1" = restart ]; then
  [ -f "$STUB_WLP" ] && exit 1
  exit 0
fi
if [ "$1" = is-active ]; then exit 0; fi
exit 0
"""

INACTIVE_WHILE_PRESENT = """#!/bin/bash
if [ "$1" = is-active ]; then
  [ -f "$STUB_WLP" ] && exit 1
  exit 0
fi
exit 0
"""

FAIL_ON_NEW_CONTENT = """#!/bin/bash
if [ "$1" = restart ]; then
  grep -q 'defense-panel/lan-whitelist' "$STUB_WLP" 2>/dev/null && exit 1
  exit 0
fi
exit 0
"""

ALWAYS_OK = """#!/bin/bash
exit 0
"""


def test_apply_crowdsec_whitelist_rolls_back_when_restart_fails(tmp_path):
    src = tmp_path / "crowdsec-whitelist.yaml"
    src.write_text(WHITELIST.read_text(encoding="utf-8"), encoding="utf-8")
    dst = tmp_path / "s02-enrich" / "defense-panel-whitelist.yaml"
    env = _stub_env(tmp_path, FAIL_WHILE_PRESENT, {"STUB_WLP": str(dst)})
    res = _run_helper(
        'apply_crowdsec_whitelist "$2" "$3" crowdsec || echo "rc=$?"', env, str(src), str(dst),
    )
    assert "rc=1" in res.stdout, res.stdout + res.stderr
    assert not dst.exists(), "whitelist file must be removed when CrowdSec rejects it"
    assert "rolling back" in res.stdout


def test_apply_crowdsec_whitelist_rolls_back_when_unit_turns_inactive(tmp_path):
    src = tmp_path / "crowdsec-whitelist.yaml"
    src.write_text(WHITELIST.read_text(encoding="utf-8"), encoding="utf-8")
    dst = tmp_path / "s02-enrich" / "defense-panel-whitelist.yaml"
    env = _stub_env(tmp_path, INACTIVE_WHILE_PRESENT, {"STUB_WLP": str(dst)})
    res = _run_helper(
        'apply_crowdsec_whitelist "$2" "$3" crowdsec || echo "rc=$?"', env, str(src), str(dst),
    )
    assert "rc=1" in res.stdout, res.stdout + res.stderr
    assert not dst.exists()


def test_apply_crowdsec_whitelist_restores_previous_whitelist_on_rollback(tmp_path):
    src = tmp_path / "crowdsec-whitelist.yaml"
    src.write_text(WHITELIST.read_text(encoding="utf-8"), encoding="utf-8")
    dst = tmp_path / "s02-enrich" / "defense-panel-whitelist.yaml"
    dst.parent.mkdir(parents=True)
    dst.write_text("name: previous/valid\n", encoding="utf-8")
    env = _stub_env(tmp_path, FAIL_ON_NEW_CONTENT, {"STUB_WLP": str(dst)})
    res = _run_helper(
        'apply_crowdsec_whitelist "$2" "$3" crowdsec || echo "rc=$?"', env, str(src), str(dst),
    )
    assert "rc=1" in res.stdout, res.stdout + res.stderr
    assert dst.read_text(encoding="utf-8") == "name: previous/valid\n"
    assert not (dst.parent / (dst.name + ".dp-bak")).exists()


def test_apply_crowdsec_whitelist_keeps_file_on_success(tmp_path):
    src = tmp_path / "crowdsec-whitelist.yaml"
    src.write_text(WHITELIST.read_text(encoding="utf-8"), encoding="utf-8")
    dst = tmp_path / "s02-enrich" / "defense-panel-whitelist.yaml"
    env = _stub_env(tmp_path, ALWAYS_OK)
    res = _run_helper(
        'apply_crowdsec_whitelist "$2" "$3" crowdsec && echo "rc=0"', env, str(src), str(dst),
    )
    assert "rc=0" in res.stdout, res.stdout + res.stderr
    assert dst.exists()
    assert dst.read_text(encoding="utf-8") == src.read_text(encoding="utf-8")
    assert not (dst.parent / (dst.name + ".dp-bak")).exists()


def test_phase30_reports_whitelist_only_when_helper_succeeds():
    text = PHASE30.read_text(encoding="utf-8")
    assert "apply_crowdsec_whitelist" in text
    branch = text[text.index("if apply_crowdsec_whitelist"):]
    ok_part, _, rest = branch.partition("else")
    assert 'ok "crowdsec active with whitelist"' in ok_part
    assert "WITHOUT" in rest.split("fi", 1)[0]


def test_phase60_selftest_scans_isolated_local_rule_dir():
    text = PHASE60.read_text(encoding="utf-8")
    line = next(l for l in text.splitlines() if "DefensePanel_Selftest" in l or "dp-yr-selftest.json" in l)
    assert '"$RULES_DIR/local"' in line
    assert '"$RULES_DIR"' not in line.replace('"$RULES_DIR/local"', "")


def test_verify_yara_selftest_scans_isolated_local_rule_dir():
    text = VERIFY.read_text(encoding="utf-8")
    line = next(l for l in text.splitlines() if "yr scan finds marker" in l)
    assert "$OPT_DIR/yara-rules/local" in line


def test_verify_suricata_selftest_uses_detected_iface():
    text = VERIFY.read_text(encoding="utf-8")
    assert "DNS query on wlp3s0" not in text
    line = next(l for l in text.splitlines() if "Suricata live selftest" in l)
    assert "IFACE" in line


class CP:
    returncode = 0
    stdout = ""
    stderr = ""


def _fake_yr(monkeypatch, scanner, help_text: str, scan_output: str = '{"version":"1.25.0","matches":[]}'):
    captured: list[list[str]] = []

    def fake_run(cmd, **kwargs):
        if "--help" in cmd:
            return type("H", (CP,), {"stdout": help_text})()
        captured.append(list(cmd))
        return type("S", (CP,), {"stdout": scan_output})()

    scanner._supports_ignore_invalid_rules.cache_clear()
    monkeypatch.setattr(scanner, "yr_binary", lambda: "/usr/local/bin/yr")
    monkeypatch.setattr(scanner.subprocess, "run", fake_run)
    return captured


def test_scanner_ignores_invalid_rules(monkeypatch, tmp_path):
    from app import scanner

    target = tmp_path / "sample.bin"
    target.write_bytes(b"x")
    captured = _fake_yr(monkeypatch, scanner, "      --ignore-invalid-rules\n")
    res = scanner.scan_path(str(target), rules_dir=str(tmp_path))
    assert res["ok"] is True
    assert "--ignore-invalid-rules" in captured[0]


def test_scanner_falls_back_for_old_yr_without_flag(monkeypatch, tmp_path):
    from app import scanner

    target = tmp_path / "sample.bin"
    target.write_bytes(b"x")
    captured = _fake_yr(monkeypatch, scanner, "      -w, --disable-warnings\n")
    res = scanner.scan_path(str(target), rules_dir=str(tmp_path))
    assert res["ok"] is True
    assert "--ignore-invalid-rules" not in captured[0]
    assert captured[0][:2] == ["/usr/local/bin/yr", "scan"]


def test_insights_ar_and_en_yara_commands_use_rules_dir_and_ignore_flag():
    """Copy-ready UI commands must work even when the upstream ruleset has broken files."""
    for lang in ("ar", "en"):
        doc = yaml.safe_load((REPO / "backend" / "insights" / f"{lang}.yaml").read_text(encoding="utf-8"))
        cmds = [
            c["cmd"]
            for ins in doc["insights"]
            for c in ins.get("commands") or []
            if c.get("cmd", "").strip().startswith("yr scan")
        ]
        assert cmds, f"no yr scan command found in {lang}.yaml"
        for cmd in cmds:
            assert "yr scan {entity}" not in cmd
            assert "--ignore-invalid-rules" in cmd, (lang, cmd)
            assert "/opt/defense-panel/yara-rules" in cmd, (lang, cmd)


def test_guides_yara_terminal_command_uses_rules_dir_and_ignore_flag():
    for path in (REPO / "backend" / "guides" / "07-yara-aide.md",
                 REPO / "backend" / "guides" / "en" / "07-yara-aide.md"):
        text = path.read_text(encoding="utf-8")
        line = next(l for l in text.splitlines() if "yr scan" in l)
        assert "--ignore-invalid-rules" in line, path
        assert "/opt/defense-panel/yara-rules" in line, path
