"""Read and control panel-managed systemd services (fixed whitelist).

Only the units in SERVICES can be inspected or controlled; service ids from the
API are mapped through this table so no user input ever reaches the command line.
"""
from __future__ import annotations

import re
import subprocess
from pathlib import Path
from typing import Any

SERVICES: list[dict[str, str]] = [
    {"id": "defense-panel-collector", "unit": "defense-panel-collector.service",
     "label": "مجمّع الأحداث (اللوحة)", "purpose": "يقرأ سجلات الأدوات ويفحص التحصين كل 60 ثانية",
     "label_en": "Event collector (panel)", "purpose_en": "Reads tool logs and checks posture every 60 seconds"},
    {"id": "defense-panel-api", "unit": "defense-panel-api.service",
     "label": "واجهة اللوحة (API)", "purpose": "يخدم هذه الصفحة على 127.0.0.1:8787",
     "label_en": "Panel API", "purpose_en": "Serves this page on 127.0.0.1:8787"},
    {"id": "falco", "unit": "falco-modern-bpf.service",
     "label": "Falco", "purpose": "رصد سلوكي للعمليات والملفات عبر eBPF",
     "label_en": "Falco", "purpose_en": "Behavioral monitoring of processes and files via eBPF"},
    {"id": "osquery", "unit": "osqueryd.service",
     "label": "osquery", "purpose": "جرد الاتصالات الصادرة",
     "label_en": "osquery", "purpose_en": "Outbound connection inventory"},
    {"id": "crowdsec", "unit": "crowdsec.service",
     "label": "CrowdSec", "purpose": "محرك الحماية التفاعلي وقرارات الحظر",
     "label_en": "CrowdSec", "purpose_en": "Responsive protection engine and ban decisions"},
    {"id": "crowdsec-bouncer", "unit": "crowdsec-firewall-bouncer.service",
     "label": "CrowdSec bouncer", "purpose": "يطبّق قرارات الحظر عبر nftables",
     "label_en": "CrowdSec bouncer", "purpose_en": "Enforces ban decisions via nftables"},
    {"id": "suricata", "unit": "suricata.service",
     "label": "Suricata", "purpose": "رصد الشبكة بالتوقيعات (IDS سلبي لا يحجب)",
     "label_en": "Suricata", "purpose_en": "Signature-based network monitoring (passive IDS, no blocking)"},
    {"id": "opensnitch", "unit": "opensnitch.service",
     "label": "OpenSnitch", "purpose": "مراقبة الاتصالات الصادرة",
     "label_en": "OpenSnitch", "purpose_en": "Outbound connection monitoring"},
]

BY_ID: dict[str, dict[str, str]] = {s["id"]: s for s in SERVICES}
ACTIONS = ("start", "stop", "restart")
_UNIT_RE = re.compile(r"^[a-z0-9][a-z0-9@._-]*\.service$")

_PROPERTIES = (
    "LoadState", "ActiveState", "SubState", "UnitFileState",
    "MainPID", "ActiveEnterTimestampMonotonic", "MemoryCurrent", "NRestarts",
)


def _systemctl(*args: str, timeout: float = 20) -> tuple[int, str, str]:
    try:
        cp = subprocess.run(["systemctl", *args], capture_output=True, text=True, timeout=timeout, check=False)
        return cp.returncode, cp.stdout.strip(), cp.stderr.strip()
    except (OSError, subprocess.SubprocessError) as exc:
        return 127, "", str(exc)


def _uptime_seconds() -> float | None:
    try:
        return float(Path("/proc/uptime").read_text(encoding="utf-8").split()[0])
    except (OSError, ValueError, IndexError):
        return None


def _parse_props(text: str) -> dict[str, str]:
    props: dict[str, str] = {}
    for line in (text or "").splitlines():
        if "=" in line:
            k, _, v = line.partition("=")
            props[k.strip()] = v.strip()
    return props


def _opt_int(value: str | None) -> int | None:
    if not value or not value.isdigit():
        return None
    n = int(value)
    return n if n > 0 else None


def describe(spec: dict[str, str], lang: str = "ar") -> dict[str, Any]:
    unit = spec["unit"]
    if lang == "en":
        label = spec.get("label_en") or spec["label"]
        purpose = spec.get("purpose_en") or spec["purpose"]
    else:
        label, purpose = spec["label"], spec["purpose"]
    rc, out, err = _systemctl("show", *[f"--property={p}" for p in _PROPERTIES], unit)
    props = _parse_props(out)
    load_state = props.get("LoadState", "")
    active = props.get("ActiveState", "")
    sub_state = props.get("SubState", "")
    unit_file_state = props.get("UnitFileState", "")
    if load_state == "not-found":
        state = "not-installed"
    elif active == "active":
        state = "running"
    elif active == "failed":
        state = "failed"
    elif active in ("inactive", "deactivating"):
        state = "stopped"
    else:
        state = "unknown"

    uptime: int | None = None
    mono = _opt_int(props.get("ActiveEnterTimestampMonotonic"))
    if state == "running" and mono is not None:
        now_up = _uptime_seconds()
        if now_up is not None:
            delta = int(now_up - mono / 1_000_000)
            uptime = delta if delta >= 0 else None

    return {
        "id": spec["id"], "unit": unit, "label": label, "purpose": purpose,
        "state": state, "active": active or ("unknown" if rc != 0 else "inactive"),
        "sub_state": sub_state, "load_state": load_state,
        "enabled": unit_file_state == "enabled", "unit_file_state": unit_file_state,
        "pid": _opt_int(props.get("MainPID")), "uptime_seconds": uptime,
        "memory_bytes": _opt_int(props.get("MemoryCurrent")),
        "restarts": int(props.get("NRestarts") or 0) if (props.get("NRestarts") or "").isdigit() else 0,
        "error": err or None,
    }


def list_services(lang: str = "ar") -> list[dict[str, Any]]:
    return [describe(spec, lang) for spec in SERVICES]


def act(service_id: str, action: str, lang: str = "ar") -> dict[str, Any]:
    spec = BY_ID[service_id]
    if not _UNIT_RE.match(spec["unit"]):
        raise ValueError(f"bad unit: {spec['unit']}")
    rc, out, err = _systemctl(action, spec["unit"], timeout=30)
    detail = (err or out or "").strip()[:300]
    return {"ok": rc == 0, "action": action, "detail": detail, "service": describe(spec, lang)}
