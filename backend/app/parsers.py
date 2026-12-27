"""Normalize heterogeneous tool outputs into one event shape.

Every normalize_* function returns None for irrelevant/malformed input and
never raises on bad data.
"""
from __future__ import annotations

import hashlib
import json
import re
from datetime import datetime, timezone
from typing import Any

SEVERITIES = ("critical", "high", "medium", "low", "info")

FALCO_PRIORITY = {
    "emergency": "critical", "alert": "critical", "critical": "critical",
    "error": "high", "warning": "medium", "notice": "low",
    "informational": "info", "debug": "info",
}

# Processes that should normally never open outbound sockets.
SUSPICIOUS_EGRESS_PROCS = {
    "bash", "sh", "dash", "zsh", "ksh", "python", "python3", "perl", "ruby",
    "php", "nc", "ncat", "netcat", "socat", "curl", "wget", "lua", "awk",
}

# Dedicated socket tools: the process name itself is already the indicator.
EGRESS_HARD_PROCS = {"nc", "ncat", "netcat", "socat"}

# A dual-use interpreter/shell/curl is only "high" when its command line carries
# a reverse-shell / staging indicator (otherwise it is normal developer activity).
EGRESS_INDICATORS = (
    "/tmp/", "/dev/shm", "/var/tmp", "/dev/tcp/", "base64", "| sh", "| bash",
    "|sh", "|bash", "bash -i", "sh -i", "dash -i", "zsh -i", "python -c",
    "python3 -c", "perl -e", "ruby -e", "php -r", "mkfifo", "chmod +x",
)


def is_suspicious_egress(proc: str, cmdline: str = "") -> bool:
    """Return True only for process+cmdline combinations that look like a reverse shell."""
    p = (proc or "").split("/")[-1].strip().lower()
    if p not in SUSPICIOUS_EGRESS_PROCS:
        return False
    if p in EGRESS_HARD_PROCS:
        return True
    cmd = (cmdline or "").lower()
    return any(ind in cmd for ind in EGRESS_INDICATORS)


def now_iso() -> str:
    return datetime.now(timezone.utc).isoformat(timespec="seconds")


def fingerprint(*parts: Any) -> str:
    h = hashlib.sha1("|".join("" if p is None else str(p) for p in parts).encode("utf-8", "replace"))
    return h.hexdigest()[:20]


def _iso(ts: Any) -> str:
    """Accept RFC3339 strings or epoch seconds/millis; fall back to now."""
    if isinstance(ts, (int, float)):
        v = float(ts)
        if v > 1e12:  # milliseconds
            v /= 1000.0
        try:
            return datetime.fromtimestamp(v, timezone.utc).isoformat(timespec="seconds")
        except (OverflowError, OSError, ValueError):
            return now_iso()
    if isinstance(ts, str) and ts:
        try:
            return datetime.fromisoformat(ts.replace("Z", "+00:00")).astimezone(timezone.utc).isoformat(timespec="seconds")
        except ValueError:
            return now_iso()
    return now_iso()


def _load(line: Any) -> dict[str, Any] | None:
    if isinstance(line, dict):
        return line
    if not isinstance(line, str):
        return None
    line = line.strip()
    if not line.startswith("{"):
        return None
    try:
        obj = json.loads(line)
    except ValueError:
        return None
    return obj if isinstance(obj, dict) else None


def normalize_falco(line: Any) -> dict[str, Any] | None:
    obj = _load(line)
    if not obj or "rule" not in obj:
        return None
    fields = obj.get("output_fields") or {}
    if not isinstance(fields, dict):
        fields = {}
    prio = str(obj.get("priority", "info")).strip().lower()
    rule = str(obj.get("rule", "")).strip() or "falco rule"
    output = str(obj.get("output", "")).strip()
    entity = (
        fields.get("fd.name") or fields.get("proc.cmdline") or fields.get("proc.name")
        or fields.get("user.name") or fields.get("container.name") or ""
    )
    ts = _iso(obj.get("time") or fields.get("evt.time"))
    ev = {
        "ts": ts, "source": "falco", "severity": FALCO_PRIORITY.get(prio, "info"),
        "rule_id": f"falco:{rule}", "title": rule, "summary": output[:600],
        "entity": str(entity)[:300], "raw": json.dumps(obj, ensure_ascii=False),
    }
    ev["fp"] = fingerprint(ev["source"], ts, ev["rule_id"], ev["entity"], ev["summary"][:120])
    return ev


def normalize_suricata(line: Any) -> dict[str, Any] | None:
    """Only alert events are stored as events; other eve types are ignored."""
    obj = _load(line)
    if not obj or obj.get("event_type") != "alert":
        return None
    alert = obj.get("alert") or {}
    if not isinstance(alert, dict):
        return None
    sev = alert.get("severity")
    severity = {1: "high", 2: "medium", 3: "low"}.get(sev if isinstance(sev, int) else -1, "low")
    sig_id = alert.get("signature_id", "0")
    signature = str(alert.get("signature", "suricata alert")).strip()
    ts = _iso(obj.get("timestamp"))
    src = f"{obj.get('src_ip', '?')}:{obj.get('src_port', '?')}"
    dst = f"{obj.get('dest_ip', '?')}:{obj.get('dest_port', '?')}"
    entity = f"{src} -> {dst}"
    summary = f"{alert.get('category', '')} [{alert.get('action', '')}] proto={obj.get('proto', '')}".strip()
    ev = {
        "ts": ts, "source": "suricata", "severity": severity,
        "rule_id": f"suricata:{sig_id}", "title": signature, "summary": summary,
        "entity": entity[:300], "raw": json.dumps(obj, ensure_ascii=False),
    }
    ev["fp"] = fingerprint(ev["source"], ts, ev["rule_id"], ev["entity"])
    return ev


_OSN_ACTION = re.compile(r"action[\"'\s:=]+(allow|deny|reject)", re.I)
_OSN_PROC = re.compile(r"process(?:_name|Name)?[\"'\s:=]+([^\s,}\"]+)", re.I)
_OSN_DST = re.compile(r"(?:dst|dest|host|hostname|remote)[\"'\s:=]+([^\s,}\"]+)", re.I)


def normalize_opensnitch(line: Any) -> dict[str, Any] | None:
    """Best-effort parser for opensnitchd log lines (JSON or text)."""
    obj = _load(line)
    if obj and ("process" in obj or "Process" in obj or "action" in obj or "Action" in obj):
        proc = obj.get("process") or obj.get("Process") or (obj.get("processPath") or "")
        proc = str(proc).split("/")[-1]
        dst = str(obj.get("dstHost") or obj.get("host") or obj.get("Host") or obj.get("dst") or "")
        port = obj.get("dstPort") or obj.get("port") or ""
        action = str(obj.get("action") or obj.get("Action") or "allow")
        ts = _iso(obj.get("time") or obj.get("timestamp"))
        if not proc and not dst:
            return None
        ev = {
            "ts": ts, "source": "opensnitch",
            "severity": "high" if action.lower() != "allow" else "info",
            "rule_id": "opensnitch:connection", "title": f"اتصال صادر جديد ({proc or '?'})",
            "title_en": f"New outbound connection ({proc or '?'})",
            "summary": f"action={action} process={proc or '?'} dst={dst or '?'}:{port}",
            "entity": f"{proc or '?'} -> {dst or '?'}:{port}"[:300], "raw": json.dumps(obj, ensure_ascii=False),
        }
        ev["fp"] = fingerprint(ev["source"], ev["ts"], ev["rule_id"], ev["entity"])
        return ev
    if not isinstance(line, str):
        return None
    s = line.strip()
    if not s or "{" in s or "connection" not in s.lower():
        return None
    ma = _OSN_ACTION.search(s)
    if not ma:
        return None
    mp = _OSN_PROC.search(s)
    md = _OSN_DST.search(s)
    if not mp and not md:
        return None
    action = ma.group(1).lower()
    proc = mp.group(1) if mp else "?"
    dst = md.group(1) if md else "?"
    ts = now_iso()
    ev = {
        "ts": ts, "source": "opensnitch",
        "severity": "high" if action != "allow" else "info",
        "rule_id": "opensnitch:connection", "title": f"اتصال صادر ({proc})",
        "title_en": f"Outbound connection ({proc})",
        "summary": f"action={action} process={proc} dst={dst}",
        "entity": f"{proc} -> {dst}"[:300], "raw": json.dumps({"line": s}, ensure_ascii=False),
    }
    ev["fp"] = fingerprint(ev["source"], ts, ev["rule_id"], ev["entity"])
    return ev


def normalize_crowdsec_decision(d: Any) -> dict[str, Any] | None:
    if not isinstance(d, dict) or not d.get("value"):
        return None
    value = str(d.get("value"))
    scenario = str(d.get("scenario") or "crowdsec")
    typ = str(d.get("type") or "ban")
    until = str(d.get("until") or "")
    ts = _iso(d.get("created_at") or d.get("updated_at") or now_iso())
    ev = {
        "ts": ts, "source": "crowdsec", "severity": "high",
        "rule_id": f"crowdsec:{scenario}",
        "title": f"CrowdSec {'محاكاة ' if d.get('simulated') else ''}{typ}: {value}",
        "title_en": f"CrowdSec {'simulated ' if d.get('simulated') else ''}{typ}: {value}",
        "summary": f"scenario={scenario} origin={d.get('origin', '?')} duration={d.get('duration', '?')} until={until}",
        "entity": value, "raw": json.dumps(d, ensure_ascii=False),
    }
    # Stable across polls: a decision is identified by its scenario/value/expiry, not by when we read it.
    ev["fp"] = fingerprint(ev["source"], typ, scenario, value, until, d.get("simulated"))
    return ev


def normalize_osquery_outbound(row: Any, *, suspicious: bool) -> dict[str, Any] | None:
    if not isinstance(row, dict) or not row.get("remote_address"):
        return None
    proc = str(row.get("name") or "?")
    pid = row.get("pid", "?")
    remote = f"{row.get('remote_address')}:{row.get('remote_port', '?')}"
    ts = now_iso()
    ev = {
        "ts": ts, "source": "osquery",
        "severity": "high" if suspicious else "low",
        "rule_id": "osquery:outbound_suspicious" if suspicious else "osquery:outbound_new",
        "title": ("اتصال صادر من عملية مفسّرة (مؤشر اختراق عكسي محتمل)" if suspicious
                  else f"اتصال صادر جديد من {proc}"),
        "title_en": ("Outbound connection from an interpreter process (possible reverse-shell indicator)" if suspicious
                     else f"New outbound connection from {proc}"),
        "summary": f"process={proc} pid={pid} remote={remote} cmd={row.get('cmdline', '')}",
        "entity": f"{proc}({pid}) -> {remote}"[:300],
        "raw": json.dumps(row, ensure_ascii=False),
    }
    # Bucket fingerprint per minute so a long-lived connection is not replayed every poll.
    minute = datetime.now(timezone.utc).strftime("%Y-%m-%dT%H:%M")
    ev["fp"] = fingerprint(ev["source"], minute, ev["rule_id"], ev["entity"])
    return ev


def normalize_yara_hit(hit: Any, path: str) -> dict[str, Any] | None:
    if not isinstance(hit, dict):
        return None
    rule = ""
    if isinstance(hit.get("rule"), dict):
        rule = hit["rule"].get("identifier") or hit["rule"].get("name") or ""
    rule = str(rule or hit.get("rule") or hit.get("identifier") or "yara").strip()
    # YARA-X ns/identifiers layout: {"rule": {"namespace":..,"identifier":..}}
    ts = now_iso()
    ev = {
        "ts": ts, "source": "yara", "severity": "high",
        "rule_id": f"yara:{rule}", "title": f"تطابق YARA: {rule}", "title_en": f"YARA match: {rule}",
        "summary": f"file={path} rule={rule}", "entity": path[:300],
        "raw": json.dumps({"file": path, "hit": hit}, ensure_ascii=False),
    }
    ev["fp"] = fingerprint(ev["source"], ts, ev["rule_id"], ev["entity"])
    return ev


# AIDE 0.19 entry lines: "f++++++++++++++++++: /path" (added), "f------------------: /path"
# (removed), "f = ... . ..H.     : /path" / "d > ... . .. .     : /path" (changed).
# Legacy AIDE used "added: /path", "removed: /path", "changed: /path".
_AIDE_ENTRY = re.compile(r"^(?:[fdlpsbc]\s*[+=\-<>].*?:\s+\S|(?:added|removed|changed):\s*\S)")
_AIDE_FOUND_DIFF = re.compile(r"found\s+differences", re.I)


def aide_diff_entries(text: str) -> list[str]:
    """Extract the per-file difference lines from an AIDE report (0.18 and 0.19 formats)."""
    out: list[str] = []
    for raw in (text or "").splitlines():
        ln = raw.strip()
        if _AIDE_ENTRY.match(ln):
            out.append(ln)
    return out


def aide_report_has_diff(text: str) -> bool:
    if _AIDE_FOUND_DIFF.search(text or ""):
        return True
    return bool(aide_diff_entries(text))


def normalize_aide_report(path: str, diff_summary: str) -> dict[str, Any] | None:
    """AIDE report text: extract only when it reports differences."""
    if not diff_summary:
        return None
    lines = [ln.strip() for ln in diff_summary.splitlines() if ln.strip()]
    interesting = [ln for ln in lines if _AIDE_ENTRY.match(ln) or " : " in ln]
    if not interesting:
        # Layout we cannot parse line by line: keep the AIDE "found differences" line.
        interesting = [ln for ln in lines if _AIDE_FOUND_DIFF.search(ln)]
    if not interesting:
        return None
    ts = now_iso()
    body = "\n".join(interesting[:40])[:1200]
    ev = {
        "ts": ts, "source": "aide", "severity": "medium",
        "rule_id": "aide:integrity_change", "title": "أداة AIDE: تغيّر في سلامة الملفات",
        "title_en": "AIDE: file integrity change",
        "summary": body, "entity": path[:300],
        "raw": json.dumps({"report": path, "diff": body}, ensure_ascii=False),
    }
    ev["fp"] = fingerprint(ev["source"], ts, ev["rule_id"], body[:120])
    return ev


def normalize_update_available(u: dict[str, Any]) -> dict[str, Any] | None:
    """One available upgrade for a panel tool (root update watch, alert only)."""
    pkg = str(u.get("package") or "").strip()
    cand = str(u.get("candidate") or "").strip()
    if not pkg or not cand:
        return None
    label = str(u.get("label") or u.get("tool") or pkg)
    inst = str(u.get("installed") or "?")
    sec = bool(u.get("security"))
    ts = now_iso()
    ev = {
        "ts": ts, "source": "updates", "severity": "medium" if sec else "low",
        "rule_id": "updates:available",
        "title": f"تحديث متاح: {label} {inst} ← {cand}" + (" (أمني)" if sec else ""),
        "title_en": f"Update available: {label} {inst} ← {cand}" + (" (security)" if sec else ""),
        "summary": f"package={pkg} installed={inst} candidate={cand} security={'yes' if sec else 'no'}",
        "entity": pkg[:300], "raw": json.dumps(u, ensure_ascii=False),
    }
    ev["fp"] = fingerprint("updates", "available", pkg, cand)
    return ev


def normalize_update_version_change(c: dict[str, Any]) -> dict[str, Any] | None:
    """Installed version changed since the last watch snapshot (manual or automatic upgrade)."""
    pkg = str(c.get("package") or "").strip()
    old, new = str(c.get("from") or "").strip(), str(c.get("to") or "").strip()
    if not pkg or not old or not new:
        return None
    label = str(c.get("label") or pkg)
    ts = now_iso()
    ev = {
        "ts": ts, "source": "updates", "severity": "medium",
        "rule_id": "updates:version_changed",
        "title": f"تغيّر إصدار أداة بعد تحديث: {label} {old} ← {new}",
        "title_en": f"Tool version changed after update: {label} {old} ← {new}",
        "summary": f"package={pkg} from={old} to={new} — أعد تطبيق ترقيع اللوحة ثم تحقّق (phase 90)",
        "summary_en": f"package={pkg} from={old} to={new} — re-apply panel patching then verify (phase 90)",
        "entity": pkg[:300], "raw": json.dumps(c, ensure_ascii=False),
    }
    ev["fp"] = fingerprint("updates", "changed", pkg, old, new)
    return ev


def normalize_panel_update(p: dict[str, Any]) -> dict[str, Any] | None:
    """A newer release of the panel itself exists in the GitHub repository."""
    latest = str(p.get("latest") or "").strip()
    cur = str(p.get("current") or "").strip()
    if not latest or not cur:
        return None
    url = str(p.get("url") or "")[:300]
    ts = now_iso()
    ev = {
        "ts": ts, "source": "updates", "severity": "low",
        "rule_id": "updates:panel_available",
        "title": f"إصدار أحدث من لوحة الرصد والدفاع متاح: v{latest}",
        "title_en": f"Newer Defense Panel release available: v{latest}",
        "summary": (
            f"panel={cur} latest={latest} — راجع صفحة الإصدارات ثم حدّث وأعد المراحل 70 و80 و90. {url}"
        ).strip(),
        "summary_en": (
            f"panel={cur} latest={latest} — check the releases page, update, and re-run phases 70, 80 and 90. {url}"
        ).strip(),
        "entity": f"defense-panel v{latest}"[:300],
        "raw": json.dumps(p, ensure_ascii=False),
    }
    ev["fp"] = fingerprint("updates", "panel", latest)
    return ev


def normalize_update_check_failed(detail: str, day: str) -> dict[str, Any] | None:
    """Update watch could not refresh apt metadata; one event per day."""
    ts = now_iso()
    msg = (detail or "فشل غير معروف")[:300]
    msg_en = (detail or "unknown failure")[:300]
    ev = {
        "ts": ts, "source": "updates", "severity": "low",
        "rule_id": "updates:check_failed",
        "title": "فشل فحص التحديثات",
        "title_en": "Update check failed",
        "summary": msg,
        "summary_en": msg_en,
        "entity": "updates", "raw": json.dumps({"detail": msg}, ensure_ascii=False),
    }
    ev["fp"] = fingerprint("updates", "failed", day, msg[:80])
    return ev
