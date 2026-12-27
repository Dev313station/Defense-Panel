"""Tests for IFACE auto-detection in install/lib.sh and 00-preflight.sh."""
import os
import pathlib
import subprocess

REPO = pathlib.Path(__file__).resolve().parents[2]
LIB = REPO / "install" / "lib.sh"
PREFLIGHT = REPO / "install" / "00-preflight.sh"

DEFAULT_ROUTE = "default via 192.168.1.1 dev enp3s0 proto dhcp src 192.168.1.50 metric 100\n"


def _fake_ip(tmp_path, payload: str):
    """A stub `ip` binary in a temp bin dir; returns the env for subprocesses."""
    bin_dir = tmp_path / "bin"
    bin_dir.mkdir(exist_ok=True)
    payload_file = tmp_path / "ip.out"
    payload_file.write_text(payload, encoding="utf-8")
    ip = bin_dir / "ip"
    ip.write_text(f"#!/bin/bash\ncat '{payload_file}'\n", encoding="utf-8")
    ip.chmod(0o755)
    env = dict(os.environ)
    env["PATH"] = f"{bin_dir}:{env.get('PATH', '')}"
    env.pop("IFACE", None)
    return env


def _source_lib(env):
    res = subprocess.run(
        ["bash", "-c", '. "$1"; printf "%s" "$IFACE"', "_", str(LIB)],
        capture_output=True, text=True, env=env,
    )
    assert res.returncode == 0, res.stderr
    return res.stdout.strip()


def test_detect_iface_from_default_route(tmp_path):
    assert _source_lib(_fake_ip(tmp_path, DEFAULT_ROUTE)) == "enp3s0"


def test_detect_iface_fallback_when_no_route(tmp_path):
    assert _source_lib(_fake_ip(tmp_path, "")) == "wlp3s0"


def test_explicit_iface_overrides_detection(tmp_path):
    env = _fake_ip(tmp_path, DEFAULT_ROUTE)
    env["IFACE"] = "eth9"
    assert _source_lib(env) == "eth9"


def test_preflight_uses_detection():
    text = PREFLIGHT.read_text(encoding="utf-8")
    assert "detect_iface" in text
    assert "ip -4 route show default" in text
    assert "IFACE:-wlp3s0" not in text
