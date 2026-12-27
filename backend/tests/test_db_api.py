import json
from datetime import datetime, timedelta, timezone

from fastapi.testclient import TestClient

from app import db, parsers
from app.main import app

client = TestClient(app)


def make_event(**over):
    ts = over.pop("ts", parsers.now_iso())
    ev = {
        "fp": over.pop("fp", parsers.fingerprint("t", ts, over.get("rule_id", "r"), over.get("entity", "e"), over.get("summary", "s"))),
        "ts": ts, "source": "falco", "severity": "high", "rule_id": "falco:Test", "title": "Test rule",
        "summary": "something happened", "entity": "/etc/shadow", "insight_key": "falco.read_sensitive",
        "raw": json.dumps({"k": "v"}),
    }
    ev.update(over)
    return ev


def test_insert_dedupe_and_filters():
    ev = make_event()
    assert db.insert_event(ev) is True
    assert db.insert_event(dict(ev)) is False
    db.insert_event(make_event(rule_id="falco:Other", severity="low", source="suricata", entity="/tmp/other"))
    total, items = db.list_events(source="falco")
    assert total == 1 and items[0]["rule_id"] == "falco:Test"
    total, items = db.list_events(q="shadow")
    assert total == 1
    total, _ = db.list_events(severity="low")
    assert total == 1


def test_ack_and_prune():
    db.insert_event(make_event())
    _, items = db.list_events()
    assert db.set_ack(items[0]["id"], True) is True
    _, items = db.list_events(ack="1")
    assert len(items) == 1
    old = (datetime.now(timezone.utc) - timedelta(days=40)).isoformat(timespec="seconds")
    db.insert_event(make_event(ts=old, rule_id="old"))
    assert db.prune(30) == 1
    _, items = db.list_events()
    assert len(items) == 1


def test_histogram_zero_filled():
    h = db.histogram(hours=6)
    assert len(h) == 6
    db.insert_event(make_event(severity="critical"))
    h2 = db.histogram(hours=6)
    assert sum(b["n"] for b in h2) == 1
    assert any(b["high"] == 1 for b in h2)


def test_api_requires_token():
    assert client.get("/api/health").status_code == 200
    assert client.get("/api/overview").status_code == 401
    assert client.get("/api/overview", headers={"Authorization": "Bearer wrong"}).status_code == 401


def test_api_overview_and_events(token_headers):
    db.insert_event(make_event())
    r = client.get("/api/overview", headers=token_headers)
    assert r.status_code == 200
    body = r.json()
    assert body["severities"]["high"] == 1
    assert body["recent"][0]["insight"]["key"] == "falco.read_sensitive"
    assert "score" in body and body["score"]["formula"]

    r = client.get("/api/events?source=falco", headers=token_headers)
    assert r.json()["total"] == 1
    eid = r.json()["items"][0]["id"]
    assert client.get(f"/api/events/{eid}", headers=token_headers).json()["raw_parsed"] == {"k": "v"}
    assert client.get("/api/events/99999", headers=token_headers).status_code == 404
    r = client.post(f"/api/events/{eid}/ack", json={"ack": True}, headers=token_headers)
    assert r.status_code == 200 and r.json()["ack"] is True


def test_counts_by_ack_and_overview_open_severities(token_headers):
    db.insert_event(make_event(rule_id="r1"))
    db.insert_event(make_event(rule_id="r2", severity="critical"))
    assert db.counts_by("severity")["high"] == 1
    assert db.counts_by("severity", ack=False)["critical"] == 1
    _, items = db.list_events(severity="high")
    db.set_ack(items[0]["id"], True)
    assert db.counts_by("severity", ack=False).get("high", 0) == 0
    assert db.counts_by("severity")["high"] == 1  # all-time count unchanged

    r = client.get("/api/overview", headers=token_headers)
    body = r.json()
    assert body["open_severities"]["critical"] == 1
    assert "high" not in body["open_severities"]
    assert body["severities"]["high"] == 1


def test_api_sources_posture_insights_guides(token_headers):
    db.set_source_status("falco", "ok", "fine", last_event_ts=parsers.now_iso())
    r = client.get("/api/sources", headers=token_headers).json()
    falco = [s for s in r["sources"] if s["name"] == "falco"][0]
    assert falco["state"] == "ok" and falco["label"] == "Falco"
    assert client.get("/api/posture", headers=token_headers).status_code == 200
    assert len(client.get("/api/insights", headers=token_headers).json()["insights"]) > 10
    assert len(client.get("/api/guides", headers=token_headers).json()["guides"]) >= 1


def test_api_scan_validation(token_headers):
    r = client.post("/api/scan", json={"path": "/"}, headers=token_headers)
    assert r.status_code == 422
    r = client.post("/api/scan", json={"path": "/does/not/exist"}, headers=token_headers)
    assert r.status_code == 200 and r.json()["ok"] is False
    r = client.post("/api/scan", json={}, headers=token_headers)
    assert r.status_code == 422


def test_api_scan_rejects_symlink_to_root_or_proc(token_headers, tmp_path):
    for name, target in (("rootlink", "/"), ("proclink", "/proc/self")):
        link = tmp_path / name
        link.symlink_to(target)
        r = client.post("/api/scan", json={"path": str(link)}, headers=token_headers)
        assert r.status_code == 422, (name, r.status_code, r.text)


def test_security_headers_on_health_and_api():
    for path in ("/api/health", "/api/overview"):
        r = client.get(path)
        assert r.headers.get("x-content-type-options") == "nosniff"
        assert r.headers.get("x-frame-options") == "DENY"
        assert r.headers.get("referrer-policy") == "no-referrer"
        csp = r.headers.get("content-security-policy") or ""
        assert "default-src 'self'" in csp and "frame-ancestors 'none'" in csp


def test_export_json_csv_and_ack_all(token_headers):
    db.insert_event(make_event(rule_id="r1", severity="critical", entity="=cmd|'/C calc'!A1"))
    db.insert_event(make_event(rule_id="r2", severity="low", entity="/tmp/x"))

    assert client.get("/api/events/export").status_code == 401
    assert client.get("/api/events/export?format=xml", headers=token_headers).status_code == 422

    r = client.get("/api/events/export?format=json", headers=token_headers)
    assert r.status_code == 200
    body = r.json()
    assert body["total"] == 2 and body["returned"] == 2 and body["capped"] is False
    assert body["items"][0]["insight"]["key"]

    r = client.get("/api/events/export?format=json&min_severity=high", headers=token_headers)
    assert r.json()["total"] == 1

    r = client.get("/api/events/export?format=csv", headers=token_headers)
    assert r.status_code == 200
    assert r.headers["content-type"].startswith("text/csv")
    assert "attachment; filename=" in r.headers["content-disposition"]
    lines = r.text.splitlines()
    assert lines[0].startswith("id,ts,severity,source,rule_id,title,summary,entity,ack,insight_key")
    assert len(lines) == 3
    # spreadsheet-formula injection is neutralised with a leading quote
    assert "'=cmd|'/C calc'!A1" in r.text

    assert client.post("/api/events/ack-all").status_code == 401
    r = client.post("/api/events/ack-all", json={"min_severity": "high"}, headers=token_headers)
    assert r.status_code == 200 and r.json()["updated"] == 1
    assert db.counts_by("severity", ack=False) == {"low": 1}
    r = client.post("/api/events/ack-all", json={}, headers=token_headers)
    assert r.json()["updated"] == 1
    assert db.counts_by("severity", ack=False) == {}
