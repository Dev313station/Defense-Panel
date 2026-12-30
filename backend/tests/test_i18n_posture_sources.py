"""English rendering of Sources and Posture text (no Arabic in the English UI)."""
import json
import re

from fastapi.testclient import TestClient

from app import config, posture, updates
from app.collectors import runs
from app.main import app

_ARABIC = re.compile(r"[\u0600-\u06FF]")
client = TestClient(app)


def test_posture_english_has_no_arabic(token_headers, monkeypatch):
    monkeypatch.setattr(posture, "unit_active", lambda pat: (True, "unit.service"))
    ar = client.get("/api/posture", headers=token_headers).json()
    assert ar["checks"]
    for c in ar["checks"]:
        assert _ARABIC.search(c["label"] + c["hint"]), c["id"]

    en_h = {**token_headers, "Accept-Language": "en"}
    en = client.get("/api/posture", headers=en_h).json()
    by_query = client.get("/api/posture?lang=en", headers=token_headers).json()
    assert len(en["checks"]) == len(ar["checks"]) == len(by_query["checks"])
    for c in en["checks"]:
        assert c["label"] and not _ARABIC.search(c["label"] + c["detail"] + c["hint"]), c["id"]
        assert set(c) == {"id", "label", "status", "detail", "hint"}
    assert en["score"] == ar["score"] and en["summary"] == ar["summary"]
    assert [c["id"] for c in en["checks"]] == [c["id"] for c in ar["checks"]]
    assert [c["status"] for c in en["checks"]] == [c["status"] for c in ar["checks"]]
    assert [c["label"] for c in by_query["checks"]] == [c["label"] for c in en["checks"]]
    for c in ar["checks"]:
        assert set(c) == {"id", "label", "status", "detail", "hint"}


def test_posture_localize_handles_legacy_cache():
    payload = {
        "checked_at": "2026-12-27T00:00:00+00:00",
        "checks": [{"id": "svc.falco", "label": "Falco", "status": "ok", "detail": "unit", "hint": "h"}],
        "summary": {"ok": 1, "warn": 0, "fail": 0},
        "score": 100.0,
    }
    en = posture.localize(payload, "en")
    assert en["checks"][0]["label"] == "Falco"
    assert en["score"] == 100.0


def test_poll_details_have_english_variant(monkeypatch):
    decisions = json.dumps([{"value": "198.51.100.9", "type": "ban", "scenario": "x", "simulated": True}])
    monkeypatch.setattr(runs, "_run", lambda *a, **k: (0, decisions, ""))
    state, detail_ar, detail_en, n = runs.poll_crowdsec()
    assert state == "ok" and n == 1
    assert _ARABIC.search(detail_ar) and not _ARABIC.search(detail_en)
    assert "1" in detail_en


def test_sources_english_details_have_no_arabic(token_headers, monkeypatch):
    monkeypatch.setattr(runs, "_run", lambda *a, **k: (0, "[]", ""))
    runs.run_crowdsec()

    monkeypatch.setattr(runs, "_osquery_outbound_rows", lambda: (0, [], ""))
    runs.run_osquery()
    runs.run_aide()

    falco = config.SOURCE_FILES["falco"]
    falco.parent.mkdir(parents=True, exist_ok=True)
    falco.write_text("", encoding="utf-8")
    runs.TAILERS["falco"] = runs.Tailer(falco)
    runs.run_tails()

    ar = {s["name"]: s for s in client.get("/api/sources", headers=token_headers).json()["sources"]}
    en_h = {**token_headers, "Accept-Language": "en"}
    en = {s["name"]: s for s in client.get("/api/sources", headers=en_h).json()["sources"]}
    for name in ("crowdsec", "osquery", "aide", "falco"):
        assert "detail_en" not in en[name]
        assert "detail_en" not in ar[name]
        assert ar[name]["detail"] and _ARABIC.search(ar[name]["detail"]), name
        assert en[name]["detail"] and not _ARABIC.search(en[name]["detail"] + en[name]["label"] + en[name]["purpose"]), name
    assert "0" in en["crowdsec"]["detail"]
    assert "watching" in en["falco"]["detail"]


def test_overview_english_statuses_and_posture(token_headers, monkeypatch):
    monkeypatch.setattr(runs, "_run", lambda *a, **k: (0, "[]", ""))
    runs.run_crowdsec()
    monkeypatch.setattr(posture, "unit_active", lambda pat: (True, "unit.service"))
    assert client.get("/api/posture", headers=token_headers).status_code == 200

    en_h = {**token_headers, "Accept-Language": "en"}
    ov = client.get("/api/overview", headers=en_h).json()
    for s in ov["statuses"]:
        assert "detail_en" not in s
        assert not _ARABIC.search(s["detail"] or ""), s["name"]
    for c in ov["posture"]["checks"]:
        assert set(c) == {"id", "label", "status", "detail", "hint"}
        assert not _ARABIC.search(c["label"] + c["detail"] + c["hint"]), c["id"]
    ar = client.get("/api/overview", headers=token_headers).json()
    crowd = next(s for s in ar["statuses"] if s["name"] == "crowdsec")
    assert _ARABIC.search(crowd["detail"]) and "detail_en" not in crowd
    assert any(_ARABIC.search(c["label"]) for c in ar["posture"]["checks"])


def test_source_status_migration_adds_detail_en(tmp_path, monkeypatch):
    import sqlite3

    from app import config, db

    old = tmp_path / "old.db"
    con = sqlite3.connect(old)
    con.executescript(
        "CREATE TABLE source_status (name TEXT PRIMARY KEY, state TEXT NOT NULL,"
        " detail TEXT NOT NULL DEFAULT '', last_poll TEXT, last_event_ts TEXT);"
    )
    con.commit()
    con.close()
    monkeypatch.setattr(config, "DB_FILE", old)
    db.init_db()
    db.set_source_status("falco", "ok", "عربي", detail_en="english")
    row = db.get_source_status()[0]
    assert row["detail_en"] == "english" and row["detail"] == "عربي"


def test_updates_english_detail(token_headers):
    from tests.test_updates import FakeRun, _now

    res = updates.check_updates(run=FakeRun(), notify=lambda t, b: None, now=_now())
    assert res["detail"] and _ARABIC.search(res["detail"])
    assert res["detail_en"] and not _ARABIC.search(res["detail_en"])

    en_h = {**token_headers, "Accept-Language": "en"}
    en = client.get("/api/updates", headers=en_h).json()
    assert "detail_en" not in en
    assert en["detail"] and not _ARABIC.search(en["detail"])
    ar = client.get("/api/updates", headers=token_headers).json()
    assert "detail_en" not in ar and _ARABIC.search(ar["detail"])

    en_src = {s["name"]: s for s in client.get("/api/sources", headers=en_h).json()["sources"]}
    if "updates" in en_src:
        assert not _ARABIC.search(en_src["updates"]["detail"])
