import re
from pathlib import Path

from app.insights import InsightStore, store

_ARABIC = re.compile(r"[\u0600-\u06FF]")


def test_loads_yaml_and_matches_specific_first():
    assert len(store.all()) > 10
    k = store.match_key("falco", "falco:Terminal shell in container", "Terminal shell in container")
    assert k == "falco.shell_spawned"
    ins = store.get(k)
    assert ins["name"] and ins["what"] and ins["action"] and ins["false_positive"]


def test_generic_fallback_per_source():
    assert store.match_key("suricata", "suricata:1", "Some unknown signature") == "suricata.generic"
    assert store.match_key("falco", "falco:Unknown", "Unknown rule") == "falco.generic"
    assert store.match_key("nonexistent-source", "x", "y") is None


def test_every_source_has_generic_entry():
    for src in ("falco", "suricata", "crowdsec", "opensnitch", "osquery", "yara", "aide", "updates"):
        assert store.match_key(src) is not None, src


def test_enrich_attaches_insight():
    ev = {"source": "falco", "rule_id": "falco:Read sensitive file untrusted", "title": "Read sensitive file untrusted"}
    out = store.enrich(ev)
    assert out["insight"]["key"] == "falco.read_sensitive"
    assert out["insight_key"] == "falco.read_sensitive"


def test_guides_loaded():
    guides = store.guides()
    assert len(guides) >= 1
    assert all(g["title"] and g["body"] for g in guides)


def test_missing_file_recovers(tmp_path):
    s = InsightStore(tmp_path / "missing.yaml")
    assert s.all() == []
    assert s.match_key("falco") is None


def test_commands_render_with_event_values():
    ev = {
        "source": "osquery", "rule_id": "osquery:outbound_suspicious",
        "title": "outbound", "summary": "process=python3 pid=4242 remote=1.2.3.4:4444 cmd=python3 -c x",
        "entity": "python3(4242) -> 1.2.3.4:4444", "raw_parsed": {},
    }
    out = store.enrich(ev)
    ins = out["insight"]
    assert ins["key"] == "osquery.outbound_suspicious"
    cmds = ins["commands"]
    assert cmds and all(c["label"] and c["cmd"] for c in cmds)
    flat = " | ".join(c["cmd"] for c in cmds)
    assert "4242" in flat and "{pid}" not in flat
    danger = [c for c in cmds if c["danger"]]
    assert danger and any("kill" in c["cmd"] for c in danger)


def test_commands_strip_port_from_destination():
    ev = {
        "source": "osquery", "rule_id": "osquery:outbound_suspicious",
        "title": "x", "summary": "process=python3 pid=77 remote=203.0.113.5:4444 cmd=py",
        "entity": "python3(77) -> 203.0.113.5:4444", "raw_parsed": {},
    }
    cmds = [c["cmd"] for c in store.enrich(ev)["insight"]["commands"]]
    assert "ip route get 203.0.113.5" in cmds
    assert all(":4444" not in c for c in cmds)


def test_commands_include_precise_process_and_falco_journal():
    ev = {
        "source": "osquery", "rule_id": "osquery:outbound_suspicious",
        "title": "outbound", "summary": "process=python3 pid=4242 remote=1.2.3.4:4444 cmd=python3 x",
        "entity": "python3(4242) -> 1.2.3.4:4444", "raw_parsed": {},
    }
    cmds = store.enrich(ev)["insight"]["commands"]
    flat = " | ".join(c["cmd"] for c in cmds)
    assert "osqueryi" in flat and "FROM processes" in flat
    assert "journalctl -u falco-modern-bpf" in flat
    assert "4242" in flat and "<pid>" not in flat
    assert all(c["label"] and c["cmd"] for c in cmds)


def test_commands_missing_value_keeps_placeholder():
    ev = {"source": "osquery", "rule_id": "osquery:outbound_suspicious",
          "title": "x", "summary": "no pid here", "entity": "", "raw_parsed": {}}
    cmds = store.enrich(ev)["insight"]["commands"]
    assert any("<pid>" in c["cmd"] for c in cmds)


def test_commands_reject_option_like_values(tmp_path):
    ev = {
        "source": "falco", "rule_id": "x", "title": "shell spawned",
        "summary": "process=bash pid=-1 remote=1.2.3.4:4444",
        "entity": "bash(-1) -> 1.2.3.4:4444",
        "raw_parsed": {"pid": "-1", "cmdline": "bash"},
    }
    cmds = [c["cmd"] for c in store.enrich(ev)["insight"]["commands"]]
    assert any("<pid>" in c for c in cmds)
    assert all(" -1" not in c for c in cmds)

    p = tmp_path / "e.yaml"
    p.write_text(
        "insights:\n"
        "  - key: t\n"
        "    source: [falco]\n"
        "    match: {any: [\"x\"]}\n"
        "    name: n\n    what: w\n    why: y\n    false_positive: low\n    action: a\n"
        "    commands:\n"
        "      - {label: inspect, cmd: \"stat {entity}\"}\n",
        encoding="utf-8",
    )
    s = InsightStore(p)
    ev2 = {"source": "falco", "rule_id": "x", "title": "x",
           "entity": "-R", "summary": "", "raw_parsed": {}}
    assert s.enrich(ev2)["insight"]["commands"][0]["cmd"] == "stat <entity>"


def test_commands_strip_port_from_hostname_destination():
    ev = {
        "source": "osquery", "rule_id": "osquery:outbound_suspicious",
        "title": "x", "summary": "process=curl pid=88 remote=example.com:443 cmd=curl",
        "entity": "curl(88) -> example.com:443", "raw_parsed": {},
    }
    cmds = [c["cmd"] for c in store.enrich(ev)["insight"]["commands"]]
    assert "ip route get example.com" in cmds
    assert all(":443" not in c for c in cmds)


def test_commands_quote_untrusted_values(tmp_path):
    p = tmp_path / "x.yaml"
    p.write_text(
        "insights:\n"
        "  - key: t\n"
        "    source: [falco]\n"
        "    match: {any: [\"x\"]}\n"
        "    name: n\n    what: w\n    why: y\n    false_positive: low\n    action: a\n"
        "    commands:\n"
        "      - {label: inspect, cmd: \"stat {entity}\"}\n"
        "      - {label: plain, cmd: \"echo hi\"}\n",
        encoding="utf-8",
    )
    s = InsightStore(p)
    ev = {"source": "falco", "rule_id": "x", "title": "x",
          "entity": "/tmp/a; rm -rf ~", "summary": "", "raw_parsed": {}}
    cmds = s.enrich(ev)["insight"]["commands"]
    assert len(cmds) == 2
    assert cmds[0]["cmd"] == "stat '/tmp/a; rm -rf ~'"
    assert cmds[1] == {"label": "plain", "cmd": "echo hi", "danger": False}


def test_every_yaml_command_is_well_formed():
    for ins in store.all():
        for c in ins.get("commands") or []:
            assert isinstance(c, dict) and c.get("label") and c.get("cmd")
            assert "\n" not in c["cmd"]


KNOWN_PLACEHOLDERS = {
    "pid", "entity", "path", "cwd", "dst", "src", "proc", "cmdline",
    "pkg", "candidate", "unit", "left", "rule", "source",
}


def test_all_placeholders_are_known():
    import re

    for ins in store.all():
        for c in ins.get("commands") or []:
            names = set(re.findall(r"\{([a-z_]+)\}", c["cmd"] + " " + c["label"]))
            assert names <= KNOWN_PLACEHOLDERS, (ins["key"], names - KNOWN_PLACEHOLDERS)


def test_cards_include_deep_inspection_commands():
    expected = {
        "falco.shell_spawned": [
            "/proc/{pid}/exe", "lsof -p {pid}", "/proc/{pid}/environ", "pstree -aps {pid}",
        ],
        "falco.netcat": [
            "/proc/{pid}/exe", "lsof -p {pid}", "/proc/{pid}/environ",
            "pstree -aps {pid}", "/proc/{pid}/maps",
        ],
        "falco.read_sensitive": ["sudo sha256sum {entity}", "/proc/{pid}/maps"],
        "falco.write_below": [
            "sudo sha256sum {entity}", "systemctl list-timers --all",
            "ls -la ~/.ssh /etc/systemd/system", "sudo cat /etc/ld.so.preload",
        ],
        "osquery.outbound_suspicious": [
            "/proc/{pid}/exe", "lsof -p {pid}", "/proc/{pid}/environ",
            "pstree -aps {pid}", "/proc/{pid}/maps",
        ],
        "osquery.outbound_new": [
            "/proc/{pid}/exe", "lsof -p {pid}", "/proc/{pid}/environ", "pstree -aps {pid}",
        ],
        "yara.match": ["sudo sha256sum {entity}"],
    }
    for key, needles in expected.items():
        ins = store.get(key)
        assert ins and ins.get("commands"), key
        flat = " | ".join(c["cmd"] for c in ins["commands"])
        for n in needles:
            assert n in flat, (key, n)
    shell = " | ".join(c["cmd"] for c in store.get("falco.shell_spawned")["commands"])
    assert r"tr '\0' '\n'" in shell


def test_new_inspection_commands_stay_non_dangerous():
    from app.insights import command_is_dangerous, render_commands

    ev = {
        "source": "falco", "rule_id": "falco:Terminal shell in container",
        "title": "shell spawned", "summary": "process=bash pid=4242 remote=1.2.3.4:4444",
        "entity": "bash(4242)", "raw_parsed": {"pid": "4242"},
    }
    for key in ("falco.shell_spawned", "falco.netcat", "falco.write_below"):
        cmds = render_commands(store.get(key)["commands"], ev)
        assert cmds and all("{pid}" not in c["cmd"] for c in cmds), key
        for c in cmds:
            assert c["danger"] == command_is_dangerous(c["cmd"]), (key, c["cmd"])
        danger = [c["cmd"] for c in cmds if c["danger"]]
        assert danger == ["kill -9 4242"], (key, danger)


def _load_yaml(path: Path):
    import yaml

    return yaml.safe_load(path.read_text(encoding="utf-8"))["insights"]


def test_en_catalog_mirrors_ar_exactly():
    from app import config

    ar = _load_yaml(config.INSIGHTS_FILE)
    en = _load_yaml(config.INSIGHTS_FILE_EN)
    assert [e["key"] for e in ar] == [e["key"] for e in en]
    for a, e in zip(ar, en):
        assert a.get("source") == e.get("source"), a["key"]
        assert (a.get("match") or {}).get("any") == (e.get("match") or {}).get("any"), a["key"]
        assert a.get("risk") == e.get("risk"), a["key"]
        assert a.get("false_positive") == e.get("false_positive"), a["key"]
        assert [c["cmd"] for c in a.get("commands") or []] == [c["cmd"] for c in e.get("commands") or []], a["key"]
        for f in ("name", "what", "why", "action"):
            assert e.get(f) and not _ARABIC.search(str(e[f])), (a["key"], f)


def test_en_insight_lookup_and_fallback(tmp_path):
    ins = store.get("falco.shell_spawned", "en")
    assert ins["name"] == "Shell spawned in an unusual context"
    assert store.get("falco.shell_spawned")["name"] != ins["name"]
    from app import config

    ar_only = InsightStore(config.INSIGHTS_FILE, tmp_path / "missing-en.yaml")
    fb = ar_only.get("falco.shell_spawned", "en")
    assert fb["key"] == "falco.shell_spawned" and _ARABIC.search(fb["name"])
    ev = {"source": "falco", "rule_id": "falco:Read sensitive file untrusted", "title": "Read sensitive file untrusted"}
    fb_out = ar_only.enrich(dict(ev), "en")
    assert fb_out["insight"]["key"] == "falco.read_sensitive"
    assert _ARABIC.search(fb_out["insight"]["name"])
    out = store.enrich(dict(ev), "en")
    assert out["insight"]["key"] == "falco.read_sensitive"
    assert out["insight"]["name"] == "Sensitive file read (e.g. /etc/shadow)"


def test_en_all_insights_has_no_arabic():
    for ins in store.all("en"):
        for f in ("name", "what", "why", "action"):
            assert not _ARABIC.search(str(ins.get(f) or "")), (ins["key"], f)
        for c in ins.get("commands") or []:
            assert not _ARABIC.search(c["label"]), ins["key"]


def test_guides_english_match_arabic_slugs(monkeypatch):
    ar = store.guides()
    en = store.guides("en")
    assert [g["slug"] for g in en] == [g["slug"] for g in ar]
    for g in en:
        assert g["title"] and g["body"] and not _ARABIC.search(g["title"]), g["slug"]
        assert not _ARABIC.search(g["summary"]), g["slug"]
        assert not _ARABIC.search(g["body"]), g["slug"]
    from app import config

    monkeypatch.setattr(config, "GUIDES_EN_DIR", Path("/nonexistent/guides-en"))
    assert store.guides("en") == ar


def test_normalize_lang():
    from app.i18n import normalize_lang

    assert normalize_lang(None) == "ar" and normalize_lang("") == "ar"
    assert normalize_lang("en") == "en" and normalize_lang("en-US,en;q=0.9") == "en"
    assert normalize_lang("ar-EG") == "ar" and normalize_lang("fr-FR") == "ar"
    assert normalize_lang("fr-FR,en;q=0.5") == "en"


def test_api_language_header(token_headers):
    from fastapi.testclient import TestClient

    from app import db
    from app.main import app

    db.insert_event({
        "fp": "fp-i18n-1", "ts": "2026-12-27T10:00:00+00:00", "source": "falco", "severity": "high",
        "rule_id": "falco:Read sensitive file untrusted", "title": "Read sensitive file untrusted",
        "summary": "x", "entity": "/etc/shadow", "insight_key": "falco.read_sensitive", "raw": "{}",
    })
    client = TestClient(app)
    en_h = {**token_headers, "Accept-Language": "en-US,en;q=0.9"}
    ar_item = client.get("/api/events", headers=token_headers).json()["items"][0]
    en_item = client.get("/api/events", headers=en_h).json()["items"][0]
    assert _ARABIC.search(ar_item["insight"]["name"])
    assert en_item["insight"]["name"] == "Sensitive file read (e.g. /etc/shadow)"
    by_query = client.get("/api/events?lang=en", headers=token_headers).json()["items"][0]
    assert by_query["insight"]["name"] == en_item["insight"]["name"]
    detail = client.get(f"/api/events/{en_item['id']}", headers=en_h).json()
    assert detail["insight"]["name"] == en_item["insight"]["name"]
    insights = client.get("/api/insights", headers=en_h).json()["insights"]
    assert insights[0]["key"] == "falco.selftest" and not _ARABIC.search(insights[0]["name"])
    assert "How to read" in client.get("/api/guides", headers=en_h).json()["guides"][0]["title"]
    assert _ARABIC.search(client.get("/api/guides", headers=token_headers).json()["guides"][0]["title"])
