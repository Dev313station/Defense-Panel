"""Tests for the panel-managed service control (whitelist + systemctl wrapper)."""
import re

from fastapi.testclient import TestClient

from app import services
from app.main import app

client = TestClient(app)

SHOW_OK = "\n".join([
    "LoadState=loaded",
    "ActiveState=active",
    "SubState=running",
    "UnitFileState=enabled",
    "MainPID=123",
    "ActiveEnterTimestampMonotonic=1000000",
    "MemoryCurrent=2048000",
    "NRestarts=2",
])


def test_whitelist_shape():
    assert len(services.SERVICES) == 8
    ids = [s["id"] for s in services.SERVICES]
    assert len(set(ids)) == 8
    for s in services.SERVICES:
        assert re.match(r"^[a-z0-9][a-z0-9@._-]*\.service$", s["unit"]), s["unit"]
        assert s["label"] and s["purpose"] and s["id"] in services.BY_ID


def test_list_services_parses_systemctl(monkeypatch):
    calls = []

    def fake(*args, **kw):
        calls.append(args)
        return 0, SHOW_OK, ""

    monkeypatch.setattr(services, "_systemctl", fake)
    out = services.list_services()
    assert len(out) == 8
    falco = next(s for s in out if s["id"] == "falco")
    assert falco["unit"] == "falco-modern-bpf.service"
    assert falco["state"] == "running"
    assert falco["pid"] == 123 and falco["memory_bytes"] == 2048000
    assert falco["enabled"] is True and falco["restarts"] == 2
    assert calls and calls[0][0] == "show"


def test_not_installed_and_stopped_states(monkeypatch):
    def fake(*args, **kw):
        unit = args[-1]
        if unit == "osqueryd.service":
            return 0, "LoadState=not-found\nActiveState=inactive\n", ""
        return 0, "LoadState=loaded\nActiveState=inactive\nSubState=dead\nUnitFileState=disabled\nMainPID=0\n", ""

    monkeypatch.setattr(services, "_systemctl", fake)
    out = {s["id"]: s for s in services.list_services()}
    assert out["osquery"]["state"] == "not-installed"
    assert out["suricata"]["state"] == "stopped"
    assert out["suricata"]["enabled"] is False


def test_api_services_requires_token():
    assert client.get("/api/services").status_code == 401
    assert client.post("/api/services/falco/restart").status_code == 401


def test_api_services_get(token_headers, monkeypatch):
    monkeypatch.setattr(services, "_systemctl", lambda *a, **k: (0, SHOW_OK, ""))
    r = client.get("/api/services", headers=token_headers)
    assert r.status_code == 200
    body = r.json()
    assert len(body["services"]) == 8
    assert any(s["unit"] == "falco-modern-bpf.service" for s in body["services"])
    assert "restart" in body["actions"]


def test_api_services_unknown_id_and_action(token_headers, monkeypatch):
    monkeypatch.setattr(services, "_systemctl", lambda *a, **k: (0, SHOW_OK, ""))
    assert client.post("/api/services/nope/restart", headers=token_headers).status_code == 404
    assert client.post("/api/services/falco/explode", headers=token_headers).status_code == 422


def test_api_services_action_restart(token_headers, monkeypatch):
    seen = []

    def fake(*args, **kw):
        seen.append(args)
        if args[0] == "restart":
            return 0, "", ""
        return 0, SHOW_OK, ""

    monkeypatch.setattr(services, "_systemctl", fake)
    r = client.post("/api/services/suricata/restart", headers=token_headers)
    assert r.status_code == 200
    assert ("restart", "suricata.service") in seen
    assert r.json()["ok"] is True
    assert r.json()["service"]["state"] == "running"


def test_api_services_action_failure_is_409(token_headers, monkeypatch):
    def fake(*args, **kw):
        if args[0] == "stop":
            return 1, "", "Failed to stop unit: access denied"
        return 0, SHOW_OK, ""

    monkeypatch.setattr(services, "_systemctl", fake)
    r = client.post("/api/services/osquery/stop", headers=token_headers)
    assert r.status_code == 409
    assert "access denied" in r.json()["detail"]


def test_act_on_unknown_id_raises():
    try:
        services.act("nope", "restart")
    except KeyError:
        pass
    else:  # pragma: no cover
        raise AssertionError("expected KeyError")
