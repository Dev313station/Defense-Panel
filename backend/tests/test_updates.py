"""Tests for the read-only update watch (alert only, never upgrades)."""
import json
from datetime import datetime, timezone

from app import config, db, updates

APT_OUT = (
    "Listing...\n"
    "falco/unknown 0.46.0 amd64 [upgradable from: 0.45.2]\n"
    "opencode/parrot 2.6.7-0parrot3 amd64 [upgradable from: 2.6.1-0parrot3]\n"
    "suricata/parrot-security 1:7.0.11-1 amd64 [upgradable from: 1:7.0.10-1+deb13u4]\n"
)

DPKG_OUT = (
    "falco\t0.45.2\n"
    "osquery\t5.24.1-1.linux\n"
    "crowdsec\t1.4.6-10+b5\n"
    "crowdsec-firewall-bouncer\t0.0.25-5+b11\n"
    "crowdsec-firewall-bouncer-nftables\t0.0.38\n"
    "suricata\t1:7.0.10-1+deb13u4\n"
    "opensnitch\t1.8.0-1\n"
    "aide\t0.19.1-2+deb13u6\n"
)


class FakeRun:
    """Dispatch on argv[0] so each command can be scripted independently."""

    def __init__(self, *, apt_rc=0, apt_list_rc=0, dpkg=DPKG_OUT, yr="yara-x-cli 1.25.0\n",
                 apt_list=APT_OUT, curl=(1, "", ""), panel_curl=(1, "", "")):
        self.apt_rc = apt_rc
        self.apt_list_rc = apt_list_rc
        self.dpkg = dpkg
        self.yr = yr
        self.apt_list = apt_list
        self.curl = curl
        self.panel_curl = panel_curl
        self.calls: list[list[str]] = []

    def __call__(self, cmd, timeout=30):
        self.calls.append(list(cmd))
        head = cmd[0]
        if head == "dpkg-query":
            return 0, self.dpkg, ""
        if head == "yr":
            return 0, self.yr, ""
        if head == "apt-get":
            return self.apt_rc, "", "" if self.apt_rc == 0 else "E: Could not get lock"
        if head == "apt":
            return self.apt_list_rc, self.apt_list if self.apt_list_rc == 0 else "", ""
        if head == "curl":
            url = cmd[-1] if cmd else ""
            if "Defense-Panel" in url:
                return self.panel_curl
            return self.curl
        return 127, "", "unexpected command"


def _now(day=27):
    return datetime(2026, 12, day, 9, 0, tzinfo=timezone.utc)


def test_parse_apt_upgradable():
    rows = updates.parse_apt_upgradable(APT_OUT)
    assert [r["package"] for r in rows] == ["falco", "opencode", "suricata"]
    falco = rows[0]
    assert falco["candidate"] == "0.46.0" and falco["installed"] == "0.45.2"
    assert falco["security"] is False
    assert rows[2]["security"] is True
    assert updates.parse_apt_upgradable("garbage\n\nWARNING: apt does not have a stable CLI\n") == []


def test_tool_updates_only_panel_tools():
    out = updates.tool_updates(updates.parse_apt_upgradable(APT_OUT), {"falco": "0.45.2"})
    pkgs = [u["package"] for u in out]
    assert pkgs == ["falco", "suricata"]  # opencode is not a panel tool
    assert all(u["label"] for u in out)


def test_installed_versions_and_yara_latest():
    run = FakeRun(curl=(0, json.dumps({"tag_name": "v1.26.0"}), ""))
    v = updates.installed_versions(run)
    assert v["falco"] == "0.45.2" and v["yara-x"] == "1.25.0"
    assert updates.yara_latest(run) == "1.26.0"
    assert updates.yara_latest(FakeRun(curl=(22, "", "timeout"))) is None
    assert updates.yara_latest(FakeRun(curl=(0, "not-json", ""))) is None


def test_detect_changes():
    assert updates.detect_changes({}, {"falco": "1"}) == []
    ch = updates.detect_changes({"falco": "0.45.2", "yara-x": "1.25.0"},
                                {"falco": "0.46.0", "yara-x": "1.26.0", "aide": "1"})
    assert {c["package"] for c in ch} == {"falco", "yara-x"}
    assert all(c["from"] and c["to"] and c["label"] for c in ch)


def test_first_run_alerts_once_then_is_quiet():
    run = FakeRun()
    notes = []
    res = updates.check_updates(run=run, notify=lambda t, b: notes.append((t, b)), now=_now())
    assert res["state"] == "ok"
    assert {u["package"] for u in res["updates"]} == {"falco", "suricata"}
    assert res["new_events"] == 2 and len(notes) == 1
    assert db.kv_get("updates_versions_snapshot")["falco"] == "0.45.2"
    path = config.STATE_DIR / "updates.json"
    assert path.exists() and json.loads(path.read_text(encoding="utf-8"))["state"] == "ok"
    _, items = db.list_events(source="updates")
    assert {e["rule_id"] for e in items} == {"updates:available"}
    # apt-get update must be called, but never install/upgrade
    flat = [" ".join(c) for c in run.calls]
    assert any(c.startswith("apt-get update") for c in flat)
    assert not any(("install" in c or "upgrade" in c) for c in flat)

    # second run same day: deduped fingerprint -> no new events and no new notification
    res2 = updates.check_updates(run=run, notify=lambda t, b: notes.append((t, b)), now=_now())
    assert res2["new_events"] == 0 and len(notes) == 1


def test_version_change_after_manual_upgrade():
    run = FakeRun()
    updates.check_updates(run=run, notify=lambda t, b: None, now=_now())
    # user ran `sudo apt install --only-upgrade falco` -> falco now 0.46.0
    run2 = FakeRun(dpkg=DPKG_OUT.replace("falco\t0.45.2", "falco\t0.46.0"),
                   apt_list="Listing...\n")
    notes = []
    res = updates.check_updates(run=run2, notify=lambda t, b: notes.append((t, b)), now=_now())
    assert [c["package"] for c in res["changes"]] == ["falco"]
    assert res["new_events"] == 1 and len(notes) == 1
    assert "Falco" in notes[0][1] and "0.46.0" in notes[0][1]
    _, items = db.list_events(source="updates")
    assert any(e["rule_id"] == "updates:version_changed" for e in items)


def test_apt_failure_degrades_and_alerts_once_per_day():
    run = FakeRun(apt_rc=100)
    notes = []
    res = updates.check_updates(run=run, notify=lambda t, b: notes.append((t, b)), now=_now())
    assert res["state"] == "degraded" and "apt-get update" in res["detail"]
    failed = [e for e in db.list_events(source="updates")[1] if e["rule_id"] == "updates:check_failed"]
    assert len(failed) == 1
    res2 = updates.check_updates(run=run, notify=lambda t, b: notes.append((t, b)), now=_now())
    assert res2["state"] == "degraded"
    failed2 = [e for e in db.list_events(source="updates")[1] if e["rule_id"] == "updates:check_failed"]
    assert len(failed2) == 1  # same day -> deduped
    assert len(notes) == 1


def test_notify_failure_does_not_break_check():
    run = FakeRun()

    def boom(*_a):
        raise RuntimeError("no dbus")

    res = updates.check_updates(run=run, notify=boom, now=_now())
    assert res["state"] == "ok" and res["new_events"] == 2


def test_tool_rows_cover_installed_upgradable_and_missing():
    rows = updates.tool_rows({"falco": "0.45.2", "yara-x": "1.25.0"},
                             [{"package": "falco", "installed": "0.45.2", "candidate": "0.46.0", "security": False},
                              {"package": "yara-x", "installed": "1.25.0", "candidate": "1.26.0", "security": False}])
    by_pkg = {r["package"]: r for r in rows}
    assert by_pkg["falco"]["update_available"] is True
    assert by_pkg["falco"]["candidate"] == "0.46.0" and by_pkg["falco"]["label"] == "Falco"
    assert by_pkg["yara-x"]["label"] == "YARA-X"
    assert by_pkg["suricata"]["installed"] is None and by_pkg["suricata"]["update_available"] is False
    assert all(r["label"] and r["package"] for r in rows)


def test_current_state_without_file_is_never():
    st = updates.current_state()
    assert st["available"] is False and st["state"] == "never"
    assert st["updates"] == [] and st["changes"] == []
    assert st["tools"] and st["check_command"]


def test_current_state_reads_file_and_counts_open_events():
    run = FakeRun()
    updates.check_updates(run=run, notify=lambda t, b: None, now=_now())
    st = updates.current_state()
    assert st["available"] is True and st["state"] == "ok"
    assert st["checked_at"] and st["versions"]["falco"] == "0.45.2"
    assert [u["package"] for u in st["updates"]] == ["falco", "suricata"]
    assert st["open_events"] >= 1
    falco = next(t for t in st["tools"] if t["package"] == "falco")
    assert falco["update_available"] is True


def test_current_state_tolerates_corrupt_file():
    config.STATE_DIR.mkdir(parents=True, exist_ok=True)
    (config.STATE_DIR / "updates.json").write_text("{not json", encoding="utf-8")
    st = updates.current_state()
    assert st["available"] is False and st["state"] == "never"


def test_current_state_filters_malformed_entries():
    config.STATE_DIR.mkdir(parents=True, exist_ok=True)
    (config.STATE_DIR / "updates.json").write_text(json.dumps({
        "state": "ok", "checked_at": 123, "detail": None,
        "changes": [None, "x", {"package": "falco", "from": "1", "to": "2", "label": "Falco"}],
        "updates": [7, {"package": "falco", "candidate": "2"}],
        "versions": {"falco": "1"}, "yara_checked": "yes",
    }), encoding="utf-8")
    st = updates.current_state()
    assert [c["package"] for c in st["changes"]] == ["falco"]
    assert [u["package"] for u in st["updates"]] == ["falco"]
    assert st["checked_at"] is None and st["detail"] == ""
    assert st["state"] == "ok" and st["yara_checked"] is True


def test_api_updates(token_headers):
    from fastapi.testclient import TestClient
    from app.main import app

    c = TestClient(app)
    assert c.get("/api/updates").status_code == 401
    r = c.get("/api/updates", headers=token_headers)
    assert r.status_code == 200
    body = r.json()
    assert body["state"] == "never" and body["tools"]
    run = FakeRun()
    updates.check_updates(run=run, notify=lambda t, b: None, now=_now())
    body = c.get("/api/updates", headers=token_headers).json()
    assert body["available"] is True and body["state"] == "ok"
    assert any(t["update_available"] for t in body["tools"])


def test_panel_latest_and_version_compare(monkeypatch):
    panel_json = json.dumps({
        "tag_name": "v1.2.0", "html_url": "https://github.com/Dev313station/Defense-Panel/releases/tag/v1.2.0",
        "published_at": "2026-12-27T00:00:00Z",
    })
    run = FakeRun(panel_curl=(0, panel_json, ""))
    info = updates.panel_latest(run)
    assert info["latest"] == "1.2.0" and info["url"].endswith("v1.2.0")
    assert updates.panel_latest(FakeRun(panel_curl=(22, "", "timeout"))) is None
    assert updates.panel_latest(FakeRun(panel_curl=(0, "not-json", ""))) is None
    assert updates.panel_latest(FakeRun(panel_curl=(0, json.dumps({"tag_name": "nightly"}), ""))) is None
    assert updates._ver_tuple("1.2.0") > updates._ver_tuple("1.0.0")
    monkeypatch.setenv("DP_PANEL_UPDATE_CHECK", "0")
    st = updates.panel_state(run)
    assert st["checked"] is False and st["update_available"] is False


def test_panel_update_detected_and_deduped():
    panel_json = json.dumps({"tag_name": "v1.2.0", "html_url": "https://github.com/Dev313station/Defense-Panel/releases/tag/v1.2.0"})
    run = FakeRun(panel_curl=(0, panel_json, ""))
    notes = []
    res = updates.check_updates(run=run, notify=lambda t, b: notes.append((t, b)), now=_now())
    assert res["panel"]["current"] == updates.version.VERSION
    assert res["panel"]["latest"] == "1.2.0"
    assert res["panel"]["update_available"] is True and res["panel"]["checked"] is True
    _, items = db.list_events(source="updates")
    assert any(e["rule_id"] == "updates:panel_available" for e in items)
    assert res["new_events"] == 3
    st = updates.current_state()
    assert st["panel"]["latest"] == "1.2.0" and st["panel"]["update_available"] is True
    # second run: deduped fingerprint -> no extra event
    res2 = updates.check_updates(run=run, notify=lambda t, b: notes.append((t, b)), now=_now())
    assert res2["new_events"] == 0
    assert sum(1 for e in db.list_events(source="updates")[1] if e["rule_id"] == "updates:panel_available") == 1


def test_panel_same_version_no_update_event():
    cur = updates.version.VERSION
    panel_json = json.dumps({"tag_name": f"v{cur}", "html_url": f"https://github.com/Dev313station/Defense-Panel/releases/tag/v{cur}"})
    run = FakeRun(panel_curl=(0, panel_json, ""))
    res = updates.check_updates(run=run, notify=lambda t, b: None, now=_now())
    assert res["panel"]["checked"] is True and res["panel"]["update_available"] is False
    assert not any(e["rule_id"] == "updates:panel_available" for e in db.list_events(source="updates")[1])


def test_panel_state_defaults_and_sanitizing():
    st = updates.current_state()
    assert st["panel"]["current"] == updates.version.VERSION
    assert st["panel"]["latest"] is None and st["panel"]["update_available"] is False
    dirty = updates.sanitize_panel_state({"current": 5, "latest": "9.9", "url": "javascript:alert(1)",
                                          "update_available": "yes", "checked": 1})
    assert dirty["latest"] == "9.9" and dirty["url"].startswith("https://")
    assert dirty["update_available"] is True and dirty["checked"] is True
    assert dirty["current"] == updates.version.VERSION


def test_panel_update_insight_card_and_health_version(token_headers):
    from fastapi.testclient import TestClient
    from app.insights import store
    from app.main import app

    assert store.match_key("updates", "updates:panel_available", "x") == "updates.panel_available"
    body = TestClient(app).get("/api/health").json()
    assert body["ok"] is True and body["version"] == updates.version.VERSION


def test_run_updates_sets_source_status(monkeypatch):
    monkeypatch.setattr(updates, "_run", FakeRun(apt_list="Listing...\n"))
    res = updates.run_updates()
    assert res["state"] == "ok"
    st = {s["name"]: s for s in db.get_source_status()}
    assert st["updates"]["state"] == "ok"
    assert "تحديث" in st["updates"]["detail"]
