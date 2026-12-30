"""Collection runs: one function per source. Every function catches its own errors
so one broken tool never stops the others."""
from __future__ import annotations

import json
import re
import subprocess
from typing import Any

from .. import config, db, notify, parsers
from ..insights import store as insights
from .tail import Tailer

TAILERS: dict[str, Tailer] = {name: Tailer(p) for name, p in config.SOURCE_FILES.items()}


def _run(cmd: list[str], timeout: float = 10) -> tuple[int, str, str]:
    try:
        cp = subprocess.run(cmd, capture_output=True, text=True, timeout=timeout, check=False)
        return cp.returncode, cp.stdout, cp.stderr
    except (OSError, subprocess.SubprocessError) as exc:
        return 127, "", str(exc)


def _insert(ev: dict[str, Any] | None) -> bool:
    if not ev:
        return False
    key = insights.match_key(ev.get("source", ""), ev.get("rule_id", ""), ev.get("title", ""))
    ev["insight_key"] = key
    if not db.insert_event(ev):
        return False
    db.set_last_event_ts(str(ev.get("source") or ""), str(ev.get("ts") or ""))
    notify.notify_event(ev)
    return True


def poll_falco() -> int:
    n = 0
    for line in TAILERS["falco"].read_new():
        ev = parsers.normalize_falco(line)
        if ev and _insert(ev):
            n += 1
    return n


def poll_suricata() -> int:
    n = 0
    for line in TAILERS["suricata"].read_new():
        ev = parsers.normalize_suricata(line)
        if ev and _insert(ev):
            n += 1
    return n


def poll_opensnitch() -> int:
    n = 0
    for line in TAILERS["opensnitch"].read_new():
        ev = parsers.normalize_opensnitch(line)
        if ev and _insert(ev):
            n += 1
    return n


def poll_crowdsec() -> tuple[str, str, str, int]:
    rc, out, err = _run(["cscli", "decisions", "list", "-o", "json"], timeout=15)
    if rc != 0:
        msg = f"cscli failed rc={rc}: {(err or out).strip()[:160]}"
        return "down", msg, msg, 0
    try:
        data = json.loads(out or "[]") or []
    except ValueError:
        return "degraded", "cscli returned non-JSON output", "cscli returned non-JSON output", 0
    if not isinstance(data, list):
        data = []
    n = 0
    for d in data:
        ev = parsers.normalize_crowdsec_decision(d)
        if ev and _insert(ev):
            n += 1
    db.kv_set("crowdsec_decisions_count", len(data))
    return (
        "ok",
        f"{len(data)} قرار حظر فعّال",
        f"{len(data)} active ban decision{'s' if len(data) != 1 else ''}",
        n,
    )


def _osquery_outbound_rows() -> tuple[int, list[dict[str, Any]], str]:
    query = (
        "SELECT p.pid AS pid, p.name AS name, p.cmdline AS cmdline, "
        "s.remote_address AS remote_address, s.remote_port AS remote_port, s.state AS state "
        "FROM process_open_sockets s JOIN processes p ON s.pid = p.pid "
        "WHERE s.remote_address != '' AND s.remote_port != 0 AND s.state = 'ESTABLISHED';"
    )
    rc, out, err = _run(
        ["osqueryi", "--json", "--database_path=/tmp/dp-osqueryi.db", query], timeout=15
    )
    if rc != 0:
        return rc, [], (err or out).strip()[:160]
    try:
        rows = json.loads(out or "[]")
    except ValueError:
        return 1, [], "osqueryi non-JSON"
    return 0, rows if isinstance(rows, list) else [], ""


def _is_private(addr: str) -> bool:
    return addr.startswith(("10.", "192.168.", "127.", "172.16.", "172.17.", "172.18.", "172.19.",
                            "172.2", "172.30.", "172.31.", "169.254.", "::1", "fe80", "fc", "fd"))


def poll_osquery() -> tuple[str, str, str, int]:
    rc, rows, err = _osquery_outbound_rows()
    if rc != 0:
        msg = f"osqueryi: {err or 'failed'}"
        return "down", msg, msg, 0
    prev: list[str] = db.kv_get("osquery_outbound_snapshot", []) or []
    prev_set = set(prev)
    cur: list[str] = []
    n = 0
    for r in rows:
        if not isinstance(r, dict):
            continue
        key = f"{r.get('pid')}|{r.get('name')}|{r.get('remote_address')}|{r.get('remote_port')}"
        cur.append(key)
        if key in prev_set:
            continue
        remote = str(r.get("remote_address") or "")
        if _is_private(remote):
            continue  # ignore LAN chatter; focus on egress
        proc = str(r.get("name") or "").split("/")[-1].lower()
        suspicious = parsers.is_suspicious_egress(proc, str(r.get("cmdline") or ""))
        ev = parsers.normalize_osquery_outbound(r, suspicious=suspicious)
        if ev and _insert(ev):
            n += 1
    db.kv_set("osquery_outbound_snapshot", cur[:2000])
    if prev == [] and cur:
        return "ok", f"جمع أولي: {len(cur)} اتصال نشط", f"Initial snapshot: {len(cur)} active connection{'s' if len(cur) != 1 else ''}", n
    return "ok", f"{len(cur)} اتصال صادر نشط", f"{len(cur)} active outbound connection{'s' if len(cur) != 1 else ''}", n


def poll_aide() -> tuple[str, str, str, int]:
    path = config.LOG_DIR / "aide" / "latest.txt"
    try:
        st = path.stat()
    except OSError:
        return "degraded", "لا يوجد تقرير AIDE بعد", "No AIDE report yet", 0
    mtime = int(st.st_mtime)
    if db.kv_get("aide_last_mtime") == mtime:
        return "ok", "لم يتغيّر التقرير", "AIDE report unchanged", 0
    db.kv_set("aide_last_mtime", mtime)
    try:
        text = path.read_text(encoding="utf-8", errors="replace")
    except OSError as exc:
        msg = str(exc)[:120]
        return "degraded", msg, msg, 0
    diff_lines = parsers.aide_diff_entries(text)
    if not diff_lines and parsers.aide_report_has_diff(text):
        # Unknown/unparsed report layout: never claim "clean" while AIDE reports differences.
        header = next((ln.strip() for ln in text.splitlines() if "found" in ln.lower()), "AIDE found differences")
        diff_lines = [header]
    if not diff_lines:
        db.kv_set("aide_last_status", "clean")
        return "ok", "آخر فحص: لا اختلافات", "Last scan: no differences", 0
    db.kv_set("aide_last_status", "diff")
    ev = parsers.normalize_aide_report(str(path), "\n".join(diff_lines[:40]))
    return (
        "ok",
        f"{len(diff_lines)} ملف تغيّر في آخر فحص",
        f"{len(diff_lines)} file{'s' if len(diff_lines) != 1 else ''} changed in last scan",
        int(bool(ev and _insert(ev))),
    )


def run_tails() -> dict[str, int]:
    counts: dict[str, int] = {}
    for name, fn in (("falco", poll_falco), ("suricata", poll_suricata), ("opensnitch", poll_opensnitch)):
        try:
            n = fn()
            counts[name] = n
            path = config.SOURCE_FILES[name]
            if path.exists():
                db.set_source_status(name, "ok", f"يتابع {path.name}", detail_en=f"watching {path.name}")
        except Exception as exc:  # noqa: BLE001 - keep the loop alive
            counts[name] = -1
            msg = str(exc)[:160]
            db.set_source_status(name, "degraded", msg, detail_en=msg)
    return counts


def run_crowdsec() -> int:
    try:
        state, detail, detail_en, n = poll_crowdsec()
    except Exception as exc:  # noqa: BLE001
        msg = str(exc)[:160]
        state, detail, detail_en, n = "down", msg, msg, 0
    db.set_source_status("crowdsec", state, detail, detail_en=detail_en)
    return n


def run_osquery() -> int:
    try:
        state, detail, detail_en, n = poll_osquery()
    except Exception as exc:  # noqa: BLE001
        msg = str(exc)[:160]
        state, detail, detail_en, n = "down", msg, msg, 0
    db.set_source_status("osquery", state, detail, detail_en=detail_en)
    return n


def run_aide() -> int:
    try:
        state, detail, detail_en, n = poll_aide()
    except Exception as exc:  # noqa: BLE001
        msg = str(exc)[:160]
        state, detail, detail_en, n = "down", msg, msg, 0
    db.set_source_status("aide", state, detail, detail_en=detail_en)
    return n
