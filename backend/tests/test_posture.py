"""Tests for posture check helpers."""
from __future__ import annotations

from app import posture


def test_normalize_unit_pattern_adds_service_suffix():
    assert posture.normalize_unit_pattern("osqueryd") == "osqueryd.service"
    assert posture.normalize_unit_pattern("crowdsec") == "crowdsec.service"
    assert posture.normalize_unit_pattern("suricata") == "suricata.service"


def test_normalize_unit_pattern_keeps_globs_and_suffixes():
    assert posture.normalize_unit_pattern("falco*") == "falco*"
    assert posture.normalize_unit_pattern("opensnitch*.service") == "opensnitch*.service"
    assert posture.normalize_unit_pattern("osqueryd.service") == "osqueryd.service"
    assert posture.normalize_unit_pattern("defense-panel-aide.timer") == "defense-panel-aide.timer"


def test_services_patterns_are_valid_systemctl_patterns():
    for _cid, pat, _label in posture.SERVICES:
        if "*" in pat:
            assert pat.endswith(".service"), pat
        else:
            assert pat.endswith(".service"), pat


def test_unit_active_normalizes_pattern(monkeypatch):
    seen: list[tuple[str, ...]] = []

    def fake_systemctl(*args, timeout=8):
        seen.append(args)
        return 0, "osqueryd.service loaded active running osqueryd"

    monkeypatch.setattr(posture, "_systemctl", fake_systemctl)
    active, unit = posture.unit_active("osqueryd")
    assert active is True
    assert unit == "osqueryd.service"
    assert seen and seen[0][-1] == "osqueryd.service"
