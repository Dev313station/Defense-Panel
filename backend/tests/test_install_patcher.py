"""Tests for install/patcher.py (config patchers used by the install phases)."""
from __future__ import annotations

import importlib.util
import json
from pathlib import Path

import pytest
import yaml

ROOT = Path(__file__).resolve().parents[2]
PATCHER = ROOT / "install" / "patcher.py"


def _load_patcher():
    spec = importlib.util.spec_from_file_location("dp_patcher", PATCHER)
    mod = importlib.util.module_from_spec(spec)
    assert spec and spec.loader
    spec.loader.exec_module(mod)
    return mod


@pytest.fixture()
def patcher():
    return _load_patcher()


def test_falco_patch_sets_json_and_file_output(tmp_path, patcher):
    cfg = tmp_path / "falco.yaml"
    cfg.write_text(
        yaml.safe_dump({
            "json_output": False,
            "file_output": {"enabled": False, "keep_alive": True, "filename": "./events.txt"},
            "syslog_output": {"enabled": True},
            "stdout_output": {"enabled": True},
        }),
        encoding="utf-8",
    )
    patcher.falco(str(cfg), "/var/log/defense-panel/falco/falco.json")
    out = yaml.safe_load(cfg.read_text(encoding="utf-8"))
    assert out["json_output"] is True
    assert out["time_format_iso_8601"] is True
    assert out["file_output"] == {
        "enabled": True,
        "keep_alive": False,
        "filename": "/var/log/defense-panel/falco/falco.json",
    }
    assert out["syslog_output"]["enabled"] is False
    assert out["stdout_output"]["enabled"] is True
    assert out["engine"]["kind"] == "modern_ebpf"
    assert out["webserver"]["enabled"] is False
    orig = Path(str(cfg) + ".dp-orig")
    assert orig.exists()
    # second run must not overwrite the original backup
    patcher.falco(str(cfg), "/other/path.json")
    assert yaml.safe_load(orig.read_text(encoding="utf-8"))["json_output"] is False


def test_falco_patch_supports_outputs_map(tmp_path, patcher):
    cfg = tmp_path / "falco.yaml"
    cfg.write_text(yaml.safe_dump({"outputs": {"file": {"enabled": False}}}), encoding="utf-8")
    patcher.falco(str(cfg), "/var/log/dp/f.json")
    out = yaml.safe_load(cfg.read_text(encoding="utf-8"))
    assert out["outputs"]["file"]["enabled"] is True
    assert out["outputs"]["file"]["filename"] == "/var/log/dp/f.json"
    assert "file_output" not in out


def test_opensnitch_patch(tmp_path, patcher):
    cfg = tmp_path / "default-config.json"
    cfg.write_text(json.dumps({"Server": {"LogFile": "/var/log/opensnitchd.log"}, "DefaultAction": "deny"}), encoding="utf-8")
    patcher.opensnitch(str(cfg), "/var/log/defense-panel/opensnitch/opensnitchd.log")
    out = json.loads(cfg.read_text(encoding="utf-8"))
    assert out["Server"]["LogFile"] == "/var/log/defense-panel/opensnitch/opensnitchd.log"
    assert out["DefaultAction"] == "allow"
    assert out["InterceptUnknown"] is True
    assert out["Firewall"] == "nftables"
    assert out["ProcMonitorMethod"] == "ebpf"


def test_suricata_patch(tmp_path, patcher):
    cfg = tmp_path / "suricata.yaml"
    cfg.write_text(
        "%YAML 1.1\n---\n"
        + yaml.safe_dump({
            "vars": {"address-groups": {"HOME_NET": "any"}},
            "af-packet": [{"interface": "eth0", "cluster-id": 99}, {"interface": "default"}],
            "outputs": [{"eve-log": {"enabled": "yes", "filename": "eve.json", "types": [
                {"alert": {"payload": True}}, {"http": {}}, {"dns": {"query": True}}, {"tls": {}},
            ]}}],
            "default-rule-path": "/etc/suricata/rules",
            "rule-files": ["suricata.rules"],
        }),
        encoding="utf-8",
    )
    patcher.suricata(str(cfg), "/var/log/defense-panel/suricata/eve.json", "wlp3s0")
    text = cfg.read_text(encoding="utf-8")
    # Suricata refuses a config without the %YAML directive header
    assert text.startswith("%YAML 1.1\n---\n")
    out = yaml.safe_load(text)
    assert out["af-packet"][0]["interface"] == "wlp3s0"
    assert out["af-packet"][1]["interface"] == "default"
    assert "192.168.0.0/16" in out["vars"]["address-groups"]["HOME_NET"]
    eve = out["outputs"][0]["eve-log"]
    assert eve["filename"] == "/var/log/defense-panel/suricata/eve.json"
    types = eve["types"]
    assert types[0]["alert"] == {"payload": True}  # wanted type kept intact
    assert types[1]["http"] is False  # unwanted types disabled
    assert types[2]["dns"] == {"query": True}
    assert out["default-rule-path"] == "/var/lib/suricata/rules"
    assert out["rule-files"] == ["suricata.rules", "/etc/suricata/rules/local.rules"]


def test_bouncer_patch(tmp_path, patcher):
    cfg = tmp_path / "bouncer.yaml"
    cfg.write_text(yaml.safe_dump({"mode": "iptables", "api_key": ""}), encoding="utf-8")
    patcher.bouncer(str(cfg), "secret-key")
    out = yaml.safe_load(cfg.read_text(encoding="utf-8"))
    assert out["mode"] == "nftables"
    assert out["api_url"] == "http://127.0.0.1:8081/"
    assert out["api_key"] == "secret-key"
    assert out["nftables"]["ipv4"]["enabled"] is True
    assert out["nftables"]["ipv4"]["table"] == "crowdsec"
    assert out["nftables"]["ipv6"]["chain"] == "crowdsec6-chain"
    assert out["nftables_hooks"] == ["input", "forward"]
    # explicit api_url override is honored
    patcher.bouncer(str(cfg), "k2", "http://127.0.0.1:8090/")
    assert yaml.safe_load(cfg.read_text(encoding="utf-8"))["api_url"] == "http://127.0.0.1:8090/"


def test_bouncer_patch_repairs_mangled_families(tmp_path, patcher):
    cfg = tmp_path / "bouncer.yaml"
    cfg.write_text(yaml.safe_dump({"mode": "nftables", "nftables": {"ipv4": True, "ipv6": True}}), encoding="utf-8")
    patcher.bouncer(str(cfg), "k")
    out = yaml.safe_load(cfg.read_text(encoding="utf-8"))
    assert isinstance(out["nftables"]["ipv4"], dict)
    assert out["nftables"]["ipv4"]["enabled"] is True
    assert isinstance(out["nftables"]["ipv6"], dict)
    assert out["nftables"]["ipv6"]["table"] == "crowdsec6"


def test_crowdsec_config_patch_moves_lapi_port(tmp_path, patcher):
    cfg = tmp_path / "config.yaml"
    cfg.write_text(
        yaml.safe_dump({
            "api": {"server": {"listen_uri": "127.0.0.1:8080", "profiles_path": "/etc/crowdsec/profiles.yaml"}},
            "common": {"daemonize": True},
        }),
        encoding="utf-8",
    )
    patcher.crowdsec(str(cfg), "127.0.0.1:8081")
    out = yaml.safe_load(cfg.read_text(encoding="utf-8"))
    assert out["api"]["server"]["listen_uri"] == "127.0.0.1:8081"
    assert out["api"]["server"]["profiles_path"] == "/etc/crowdsec/profiles.yaml"
    assert out["common"]["daemonize"] is True


def test_crowdsec_creds_patch_keeps_credentials(tmp_path, patcher):
    creds = tmp_path / "local_api_credentials.yaml"
    creds.write_text("url: http://127.0.0.1:8080\nlogin: cs-local\npassword: s3cret\n", encoding="utf-8")
    patcher.crowdsec_creds(str(creds), "http://127.0.0.1:8081")
    text = creds.read_text(encoding="utf-8")
    assert "url: http://127.0.0.1:8081" in text
    assert "login: cs-local" in text and "password: s3cret" in text
    assert Path(str(creds) + ".dp-orig").read_text(encoding="utf-8").startswith("url: http://127.0.0.1:8080")


def test_aide_conf_and_token(tmp_path, patcher, capsys):
    conf = tmp_path / "aide.conf"
    patcher.aide_conf(str(conf))
    text = conf.read_text(encoding="utf-8")
    assert "database_in=file:/var/lib/defense-panel/aide.db" in text
    assert "/etc p+i+n+u+g+s+m+acl+sha256" in text
    assert "!/etc/defense-panel/token" in text
    patcher.token()
    tok = capsys.readouterr().out.strip()
    assert tok.startswith("dp-") and len(tok) > 30
