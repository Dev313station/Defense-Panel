import json

from app import config, db
from app.collectors import runs


def _write(source: str, lines: list[dict]) -> None:
    p = config.SOURCE_FILES[source]
    p.parent.mkdir(parents=True, exist_ok=True)
    with p.open("a", encoding="utf-8") as fh:
        for ln in lines:
            fh.write(json.dumps(ln) + "\n")


def test_poll_falco_and_suricata():
    _write("falco", [{"time": "2026-12-27T10:00:00Z", "rule": "Terminal shell in container", "priority": "Notice",
                      "output": "shell spawned", "output_fields": {"fd.name": "/tmp/x"}}])
    _write("suricata", [{"timestamp": "2026-12-27T10:00:01+0000", "event_type": "alert", "src_ip": "1.2.3.4", "src_port": 1,
                         "dest_ip": "192.168.1.70", "dest_port": 22, "proto": "TCP",
                         "alert": {"signature_id": 1, "signature": "ET SCAN test", "severity": 2, "category": "x"}}])
    runs.TAILERS["falco"] = runs.Tailer(config.SOURCE_FILES["falco"])
    runs.TAILERS["suricata"] = runs.Tailer(config.SOURCE_FILES["suricata"])
    counts = runs.run_tails()
    assert counts["falco"] == 1 and counts["suricata"] == 1
    _, items = db.list_events()
    assert len(items) == 2
    # idempotent second pass reads nothing new
    assert runs.run_tails() == {"falco": 0, "suricata": 0, "opensnitch": 0}
    statuses = {s["name"]: s for s in db.get_source_status()}
    assert statuses["falco"]["state"] == "ok"


def test_poll_falco_malformed_line_does_not_crash():
    p = config.SOURCE_FILES["falco"]
    p.parent.mkdir(parents=True, exist_ok=True)
    with p.open("a", encoding="utf-8") as fh:
        fh.write("not json at all\n{\"rule\": \"ok rule\", \"priority\": \"High\", \"time\": \"2026-12-27T10:00:00Z\", \"output\": \"x\"}\n")
    runs.TAILERS["falco"] = runs.Tailer(p)
    assert runs.poll_falco() == 1


def test_poll_crowdsec(monkeypatch):
    decisions = [{"id": 1, "type": "ban", "scope": "Ip", "value": "198.51.100.9", "duration": "3h",
                  "until": "2026-12-27T13:00:00Z", "scenario": "crowdsecurity/ssh-bf", "origin": "crowdsec", "simulated": False}]
    monkeypatch.setattr(runs, "_run", lambda *a, **k: (0, json.dumps(decisions), ""))
    assert runs.poll_crowdsec()[3] == 1
    assert runs.poll_crowdsec()[3] == 0  # stable fp -> no duplicates
    assert db.kv_get("crowdsec_decisions_count") == 1

    monkeypatch.setattr(runs, "_run", lambda *a, **k: (0, "null", ""))
    assert runs.poll_crowdsec()[0] == "ok"

    monkeypatch.setattr(runs, "_run", lambda *a, **k: (127, "", "cscli not found"))
    state, detail, _detail_en, _ = runs.poll_crowdsec()
    assert state == "down" and "cscli" in detail

    monkeypatch.setattr(runs, "_run", lambda *a, **k: (0, "not-json", ""))
    assert runs.poll_crowdsec()[0] == "degraded"


def test_poll_osquery_new_egress_only(monkeypatch):
    rows = [
        {"pid": "10", "name": "firefox", "cmdline": "firefox", "remote_address": "203.0.113.1", "remote_port": "443"},
        {"pid": "11", "name": "bash", "cmdline": "bash -i", "remote_address": "203.0.113.9", "remote_port": "4444"},
        {"pid": "12", "name": "sshd", "cmdline": "sshd", "remote_address": "192.168.1.5", "remote_port": "22"},
        {"pid": "13", "name": "python3", "cmdline": "/usr/bin/python3 /home/x/tool.py --serve",
         "remote_address": "203.0.113.44", "remote_port": "443"},
    ]
    monkeypatch.setattr(runs, "_osquery_outbound_rows", lambda: (0, rows, ""))
    state, _, _detail_en, n = runs.poll_osquery()
    assert state == "ok" and n == 3  # private address skipped
    state, _, _detail_en, n2 = runs.poll_osquery()
    assert n2 == 0  # already seen snapshot
    _, items = db.list_events(source="osquery")
    sev = {e["summary"].split()[0]: (e["severity"], e["rule_id"]) for e in items}
    assert any("bash" in k and v == ("high", "osquery:outbound_suspicious") for k, v in sev.items())
    py = [v for k, v in sev.items() if "python3" in k]
    assert py == [("low", "osquery:outbound_new")]

    monkeypatch.setattr(runs, "_osquery_outbound_rows", lambda: (1, [], "boom"))
    assert runs.poll_osquery()[0] == "down"


def test_poll_aide(monkeypatch, tmp_path):
    monkeypatch.setattr(config, "LOG_DIR", tmp_path)
    p = tmp_path / "aide" / "latest.txt"
    p.parent.mkdir(parents=True, exist_ok=True)
    p.write_text("AIDE found differences\nadded: /etc/evil\n", encoding="utf-8")
    state, detail, detail_en, n = runs.poll_aide()
    assert state == "ok" and n == 1 and detail_en
    assert runs.poll_aide()[3] == 0  # unchanged mtime
    p.write_text("no differences\n", encoding="utf-8")
    import os
    os.utime(p, (p.stat().st_atime, p.stat().st_mtime + 10))
    state, detail, detail_en, n = runs.poll_aide()
    assert state == "ok" and n == 0 and db.kv_get("aide_last_status") == "clean"


def test_poll_aide_019_report_format(monkeypatch, tmp_path):
    import os
    monkeypatch.setattr(config, "LOG_DIR", tmp_path)
    p = tmp_path / "aide" / "latest.txt"
    p.parent.mkdir(parents=True, exist_ok=True)
    report = (
        "AIDE found differences between database and filesystem!!\n"
        "Start timestamp: 2026-12-27 12:00:00 -0500 (AIDE 0.19.1)\n\n"
        "---------------------------------------------------\n"
        "Added entries:\n"
        " f++++++++++++++++++: /etc/new.conf\n"
        "Changed entries:\n"
        " f = ... . ..H.     : /etc/passwd\n"
    )
    p.write_text(report, encoding="utf-8")
    state, detail, detail_en, n = runs.poll_aide()
    assert state == "ok" and n == 1
    assert db.kv_get("aide_last_status") == "diff"
    _, items = db.list_events(source="aide")
    assert len(items) == 1
    assert "f++++++++++++++++++: /etc/new.conf" in items[0]["summary"]

    p.write_text("AIDE found NO differences between database and filesystem. Looks okay!!\n", encoding="utf-8")
    os.utime(p, (p.stat().st_atime, p.stat().st_mtime + 10))
    state, detail, detail_en, n = runs.poll_aide()
    assert state == "ok" and n == 0 and db.kv_get("aide_last_status") == "clean"

    # differences header with an unparsable body must not be reported as clean
    p.write_text("AIDE found differences between database and filesystem!!\n weird layout\n", encoding="utf-8")
    os.utime(p, (p.stat().st_atime, p.stat().st_mtime + 20))
    state, detail, detail_en, n = runs.poll_aide()
    assert state == "ok" and n == 1 and db.kv_get("aide_last_status") == "diff"
