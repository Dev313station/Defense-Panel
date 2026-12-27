#!/usr/bin/env python3
"""Config patchers for defense-panel install phases.

Usage:
  patcher.py falco <falco.yaml> <falco.json path>
  patcher.py opensnitch <default-config.json> <opensnitchd.log path>
  patcher.py suricata <suricata.yaml> <eve.json path> [iface]
  patcher.py bouncer <crowdsec-firewall-bouncer.yaml> <api_key> [api_url]
  patcher.py crowdsec <crowdsec config.yaml> <listen_uri>
  patcher.py crowdsec-creds <local_api_credentials.yaml> <url>
  patcher.py aide-conf <out.conf>
  patcher.py token
"""
from __future__ import annotations

import json
import secrets
import shutil
import sys
from pathlib import Path

import yaml


def _load_yaml(path: str) -> dict:
    with open(path, encoding="utf-8") as fh:
        data = yaml.safe_load(fh)
    if not isinstance(data, dict):
        raise SystemExit(f"not a yaml mapping: {path}")
    return data


def _yaml_header(path: Path) -> str:
    """Suricata (libyaml) requires the file to start with `%YAML 1.1` + `---`."""
    for cand in (Path(str(path) + ".dp-orig"), path):
        try:
            lines = cand.read_text(encoding="utf-8", errors="ignore").splitlines()
        except OSError:
            continue
        if lines and lines[0].startswith("%YAML"):
            return lines[0] + "\n---\n"
    return ""


def _dump_yaml(path: str, data: dict) -> None:
    orig = Path(str(path) + ".dp-orig")
    if not orig.exists():
        shutil.copy2(path, orig)
    header = _yaml_header(Path(path))
    tmp = Path(str(path) + ".dp-tmp")
    with open(tmp, "w", encoding="utf-8") as fh:
        if header:
            fh.write(header)
        yaml.safe_dump(data, fh, sort_keys=False, allow_unicode=True)
    tmp.replace(path)


def falco(path: str, out: str) -> None:
    cfg = _load_yaml(path)
    cfg["json_output"] = True
    cfg["json_include_output_property"] = True
    cfg["json_include_output_fields_property"] = True
    cfg["time_format_iso_8601"] = True
    if isinstance(cfg.get("outputs"), dict):
        cfg["outputs"]["file"] = {"enabled": True, "keep_alive": False, "filename": out}
    else:
        fo = cfg.get("file_output") if isinstance(cfg.get("file_output"), dict) else {}
        fo.update({"enabled": True, "keep_alive": False, "filename": out})
        cfg["file_output"] = fo
    so = cfg.get("syslog_output") if isinstance(cfg.get("syslog_output"), dict) else {}
    so["enabled"] = False
    cfg["syslog_output"] = so
    eng = cfg.get("engine") if isinstance(cfg.get("engine"), dict) else {}
    eng["kind"] = "modern_ebpf"
    cfg["engine"] = eng
    # the health webserver defaults to 0.0.0.0:8765, which is already used by the
    # ai-tools governance proxy on this host -> Falco exits on startup
    ws = cfg.get("webserver") if isinstance(cfg.get("webserver"), dict) else {}
    ws["enabled"] = False
    cfg["webserver"] = ws
    _dump_yaml(path, cfg)


def opensnitch(path: str, log_path: str) -> None:
    cfg = json.loads(Path(path).read_text(encoding="utf-8"))
    server = cfg.setdefault("Server", {})
    server["LogFile"] = log_path
    cfg["DefaultAction"] = "allow"
    cfg["DefaultDuration"] = "once"
    cfg["InterceptUnknown"] = True
    cfg["LogUTC"] = True
    cfg["ProcMonitorMethod"] = "ebpf"
    cfg["Firewall"] = "nftables"
    cfg["LogLevel"] = 2
    orig = Path(path + ".dp-orig")
    if not orig.exists():
        shutil.copy2(path, orig)
    Path(path).write_text(json.dumps(cfg, indent=2) + "\n", encoding="utf-8")


def suricata(path: str, eve: str, iface: str | None = None) -> None:
    cfg = _load_yaml(path)
    ag = cfg.setdefault("vars", {}).setdefault("address-groups", {})
    ag["HOME_NET"] = "[192.168.0.0/16,10.0.0.0/8,172.16.0.0/12,127.0.0.0/8]"
    ag["EXTERNAL_NET"] = "!$HOME_NET"
    if iface:
        for item in cfg.get("af-packet") or []:
            if isinstance(item, dict) and item.get("interface") not in (None, "default"):
                item["interface"] = iface
    outputs = cfg.get("outputs")
    if isinstance(outputs, list):
        for item in outputs:
            if isinstance(item, dict) and isinstance(item.get("eve-log"), dict):
                ev = item["eve-log"]
                ev["enabled"] = True
                ev["filename"] = eve
                ev["community-id"] = True
                types = ev.get("types")
                wanted = ("alert", "dns", "tls")
                if isinstance(types, list):
                    for t in types:
                        if isinstance(t, dict):
                            for k in list(t):
                                if k not in wanted:
                                    t[k] = False
    # Debian's suricata-update writes ET Open rules to /var/lib/suricata/rules
    cfg["default-rule-path"] = "/var/lib/suricata/rules"
    rf = [r for r in (cfg.get("rule-files") or []) if r != "local.rules"]
    for name in ("suricata.rules", "/etc/suricata/rules/local.rules"):
        if name not in rf:
            rf.append(name)
    cfg["rule-files"] = rf
    _dump_yaml(path, cfg)


DEFAULT_LAPI = "http://127.0.0.1:8081/"


def _nft_family(nft: dict, fam: str) -> None:
    """The bouncer expects nftables.ipv4/ipv6 to be mappings (not booleans)."""
    cur = nft.get(fam)
    if not isinstance(cur, dict):
        cur = {}
    ipv4 = fam == "ipv4"
    cur["enabled"] = True
    cur.setdefault("set-only", False)
    cur.setdefault("table", "crowdsec" if ipv4 else "crowdsec6")
    cur.setdefault("chain", "crowdsec-chain" if ipv4 else "crowdsec6-chain")
    cur.setdefault("priority", -10)
    nft[fam] = cur


def bouncer(path: str, api_key: str, api_url: str = DEFAULT_LAPI) -> None:
    cfg = _load_yaml(path)
    cfg["mode"] = "nftables"
    cfg["api_url"] = api_url
    cfg["api_key"] = api_key
    cfg["disable_ipv6"] = False
    nft = cfg.get("nftables") if isinstance(cfg.get("nftables"), dict) else {}
    _nft_family(nft, "ipv4")
    _nft_family(nft, "ipv6")
    if not isinstance(cfg.get("nftables_hooks"), list) or not cfg["nftables_hooks"]:
        cfg["nftables_hooks"] = ["input", "forward"]
    cfg["nftables"] = nft
    _dump_yaml(path, cfg)


def crowdsec(path: str, listen_uri: str) -> None:
    """Move CrowdSec LAPI off 8080 (already used by Open WebUI on this host)."""
    cfg = _load_yaml(path)
    api = cfg.get("api") if isinstance(cfg.get("api"), dict) else {}
    server = api.get("server") if isinstance(api.get("server"), dict) else {}
    server["listen_uri"] = listen_uri
    api["server"] = server
    cfg["api"] = api
    _dump_yaml(path, cfg)


def crowdsec_creds(path: str, url: str) -> None:
    """Rewrite the `url:` line of local_api_credentials.yaml (keeps user/password)."""
    orig = Path(str(path) + ".dp-orig")
    if not orig.exists():
        shutil.copy2(path, orig)
    lines: list[str] = []
    replaced = False
    for line in Path(path).read_text(encoding="utf-8").splitlines():
        if line.strip().startswith("url:"):
            lines.append(f"url: {url}")
            replaced = True
        else:
            lines.append(line)
    if not replaced:
        lines.append(f"url: {url}")
    tmp = Path(str(path) + ".dp-tmp")
    tmp.write_text("\n".join(lines) + "\n", encoding="utf-8")
    tmp.replace(path)


AIDE_CONF = """# defense-panel AIDE config (minimal high-value coverage)
# AIDE 0.19 (Debian 13) renamed `database=` to `database_in=`
database_in=file:/var/lib/defense-panel/aide.db
database_out=file:/var/lib/defense-panel/aide.db.new
database_new=file:/var/lib/defense-panel/aide.db.new
gzip_dbout=no
report_url=file:/var/log/defense-panel/aide/latest.txt

/etc p+i+n+u+g+s+m+acl+sha256
/usr/bin p+i+n+u+g+s+m+acl+sha256
/usr/sbin p+i+n+u+g+s+m+acl+sha256
/usr/lib/systemd/system p+i+n+u+g+s+m+acl+sha256
/boot p+i+n+u+g+s+m+acl+sha256
!/var/lib/defense-panel
!/etc/defense-panel/token
"""


def aide_conf(out: str) -> None:
    Path(out).parent.mkdir(parents=True, exist_ok=True)
    Path(out).write_text(AIDE_CONF, encoding="utf-8")


def token() -> None:
    print("dp-" + secrets.token_urlsafe(32))


def main(argv: list[str]) -> int:
    if len(argv) < 2:
        print(__doc__)
        return 2
    cmd = argv[1]
    if cmd == "falco":
        falco(argv[2], argv[3])
    elif cmd == "opensnitch":
        opensnitch(argv[2], argv[3])
    elif cmd == "suricata":
        suricata(argv[2], argv[3], argv[4] if len(argv) > 4 else None)
    elif cmd == "bouncer":
        bouncer(argv[2], argv[3], argv[4] if len(argv) > 4 else DEFAULT_LAPI)
    elif cmd == "crowdsec":
        crowdsec(argv[2], argv[3])
    elif cmd == "crowdsec-creds":
        crowdsec_creds(argv[2], argv[3])
    elif cmd == "aide-conf":
        aide_conf(argv[2])
    elif cmd == "token":
        token()
    else:
        print(f"unknown command: {cmd}")
        return 2
    return 0


if __name__ == "__main__":
    raise SystemExit(main(sys.argv))
