"""Best-effort desktop notifications, shared by the update watch and the event collector."""
from __future__ import annotations

import os
import pwd
import subprocess
import time
from typing import Any, Callable

from . import db

_SEVERITY_RANK = {"critical": 4, "high": 3, "medium": 2, "low": 1, "info": 0}
NOTIFY_MIN_SEVERITY = "high"
_COOLDOWN_S = float(os.environ.get("DP_NOTIFY_COOLDOWN", "30"))
_DEDUPE_S = float(os.environ.get("DP_NOTIFY_DEDUPE", str(6 * 3600)))
_KV_KEY = "notify_events"
_SEEN_MAX = 200
_SEV_LABEL = {"critical": "حرج", "high": "خطير"}


def _run(cmd: list[str], timeout: float = 10) -> tuple[int, str, str]:
    try:
        cp = subprocess.run(cmd, capture_output=True, text=True, timeout=timeout, check=False)
        return cp.returncode, cp.stdout, cp.stderr
    except (OSError, subprocess.SubprocessError) as exc:
        return 127, "", str(exc)


def desktop_notify(title: str, body: str) -> bool:
    """Best-effort desktop notification as the logged-in user (uid 1000 by default)."""
    if os.environ.get("DP_NOTIFY_DISABLE") == "1":
        return False
    try:
        uid = int(os.environ.get("DP_NOTIFY_UID", "1000"))
        user = pwd.getpwuid(uid).pw_name
    except (OSError, KeyError, ValueError):
        return False
    bus = f"unix:path=/run/user/{uid}/bus"
    rc, _out, _err = _run(
        ["runuser", "-u", user, "--", "env", f"DBUS_SESSION_BUS_ADDRESS={bus}",
         "notify-send", "-a", "defense-panel", "-i", "security-high", title, body],
        timeout=10,
    )
    return rc == 0


def should_notify(severity: str) -> bool:
    return _SEVERITY_RANK.get(str(severity or ""), 0) >= _SEVERITY_RANK[NOTIFY_MIN_SEVERITY]


def _state() -> dict[str, Any]:
    st = db.kv_get(_KV_KEY, {})
    if not isinstance(st, dict):
        st = {}
    seen = st.get("seen") if isinstance(st.get("seen"), dict) else {}
    last = st.get("last") if isinstance(st.get("last"), (int, float)) else 0.0
    return {"last": float(last or 0.0), "seen": seen}


def notify_event(ev: dict[str, Any], *, now: float | None = None,
                 send: Callable[[str, str], bool] | None = None) -> bool:
    """Notify a new high/critical event on the desktop, rate-limited and deduped. Never raises."""
    try:
        if not should_notify(str(ev.get("severity") or "")):
            return False
        ts = time.time() if now is None else float(now)
        st = _state()
        fp = str(ev.get("fp") or "")
        if fp and fp in st["seen"] and ts - float(st["seen"].get(fp, 0) or 0) < _DEDUPE_S:
            return False
        if ts - st["last"] < _COOLDOWN_S:
            return False
        sev = str(ev.get("severity") or "")
        title = f"تنبيه {_SEV_LABEL.get(sev, sev)} · {ev.get('source') or 'defense-panel'}"
        bits = [str(ev.get("title") or "").strip(), str(ev.get("entity") or "").strip()]
        body = " — ".join(b for b in bits if b) or "حدث جديد في لوحة الرصد"
        ok = bool((send or desktop_notify)(title[:200], body[:400]))
        if not ok:
            return False
        seen = {k: v for k, v in st["seen"].items() if ts - float(v or 0) < _DEDUPE_S}
        if fp:
            seen[fp] = ts
        while len(seen) > _SEEN_MAX:
            oldest = min(seen, key=lambda k: float(seen[k] or 0))
            seen.pop(oldest, None)
        db.kv_set(_KV_KEY, {"last": ts, "seen": seen})
        return True
    except Exception:  # noqa: BLE001 - a notification must never break collection
        return False
