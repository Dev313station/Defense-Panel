"""Read-only update watch for the tools monitored by defense-panel.

Alert-only by design: it never upgrades packages and never puts them on hold.
It refreshes apt metadata, lists available upgrades for the panel's own tools,
detects installed-version changes since the last run, records deduped events,
sends a best-effort desktop notification, and writes /var/lib/defense-panel/updates.json.

Run: python -m app.updates  (systemd timer defense-panel-updates.timer, daily 09:00)
"""
from __future__ import annotations

import json
import logging
import os
import re
import subprocess
import sys
from datetime import datetime, timezone
from pathlib import Path
from typing import Any

from . import config, db, parsers, version
from .insights import store as insights
from .notify import desktop_notify

log = logging.getLogger("updates")

# apt package -> (tool id, Arabic/Latin label)
TOOL_PACKAGES: dict[str, tuple[str, str]] = {
    "falco": ("falco", "Falco"),
    "osquery": ("osquery", "osquery"),
    "crowdsec": ("crowdsec", "CrowdSec"),
    "crowdsec-firewall-bouncer": ("crowdsec-bouncer", "CrowdSec bouncer"),
    "crowdsec-firewall-bouncer-nftables": ("crowdsec-bouncer", "CrowdSec bouncer"),
    "suricata": ("suricata", "Suricata"),
    "opensnitch": ("opensnitch", "OpenSnitch"),
    "aide": ("aide", "AIDE"),
}
YARA_PKG = "yara-x"
YARA_LABEL = "YARA-X"
YARA_LATEST_URL = "https://api.github.com/repos/VirusTotal/yara-x/releases/latest"
PANEL_LATEST_URL = f"https://api.github.com/repos/{version.REPO_SLUG}/releases/latest"

_APT_LINE = re.compile(r"^([^/\s]+)/(\S+)\s+(\S+)\s+(\S+)(?:\s+\[upgradable from:\s*([^\]]+)\])?")
_VER_RE = re.compile(r"(\d+\.\d+(?:\.\d+)?)")
_SEMVER_RE = re.compile(r"^\d+(?:\.\d+){0,3}$")


def _run(cmd: list[str], timeout: float = 30) -> tuple[int, str, str]:
    try:
        cp = subprocess.run(cmd, capture_output=True, text=True, timeout=timeout, check=False)
        return cp.returncode, cp.stdout, cp.stderr
    except (OSError, subprocess.SubprocessError) as exc:
        return 127, "", str(exc)


def state_path() -> Path:
    return config.STATE_DIR / "updates.json"


def parse_apt_upgradable(text: str) -> list[dict[str, Any]]:
    """Parse `apt list --upgradable` lines (garbage/headers are ignored)."""
    out: list[dict[str, Any]] = []
    for raw in (text or "").splitlines():
        m = _APT_LINE.match(raw.strip())
        if not m:
            continue
        pkg, repo, cand, _arch, inst = m.groups()
        out.append({
            "package": pkg, "repo": repo, "candidate": cand,
            "installed": (inst or "").strip(),
            "security": "security" in repo.lower(),
        })
    return out


def installed_versions(run) -> dict[str, str]:
    versions: dict[str, str] = {}
    pkgs = sorted(TOOL_PACKAGES)
    _rc, out, _err = run(["dpkg-query", "-W", "-f", "${Package}\t${Version}\n", *pkgs], timeout=15)
    for line in (out or "").splitlines():
        if "\t" in line:
            name, _, ver = line.partition("\t")
            name, ver = name.strip(), ver.strip()
            if name and ver:
                versions[name] = ver
    rc, out, _err = run(["yr", "--version"], timeout=10)
    m = _VER_RE.search(out or "")
    if rc == 0 and m:
        versions[YARA_PKG] = m.group(1)
    return versions


def yara_latest(run) -> str | None:
    rc, out, _err = run(
        ["curl", "-fsSL", "-m", "8", "-H", "Accept: application/vnd.github+json", YARA_LATEST_URL],
        timeout=12,
    )
    if rc != 0:
        return None
    try:
        tag = str(json.loads(out).get("tag_name") or "")
    except (ValueError, AttributeError):
        return None
    m = _VER_RE.search(tag)
    return m.group(1) if m else None


def _ver_tuple(v: str) -> tuple[int, ...]:
    parts = re.findall(r"\d+", v or "")[:4]
    return tuple(int(p) for p in parts)


def panel_check_enabled() -> bool:
    return os.environ.get("DP_PANEL_UPDATE_CHECK", "1") != "0"


def panel_defaults() -> dict[str, Any]:
    return {
        "current": version.VERSION, "latest": None, "url": version.RELEASES_URL,
        "update_available": False, "checked": False,
    }


def panel_latest(run) -> dict[str, Any] | None:
    """Latest GitHub release of the panel itself (read-only public metadata)."""
    rc, out, _err = run(
        ["curl", "-fsSL", "-m", "8", "-H", "Accept: application/vnd.github+json", PANEL_LATEST_URL],
        timeout=12,
    )
    if rc != 0:
        return None
    try:
        obj = json.loads(out)
    except (ValueError, TypeError):
        return None
    if not isinstance(obj, dict):
        return None
    tag = str(obj.get("tag_name") or "").strip()
    latest = tag.lstrip("vV")
    if not _SEMVER_RE.match(latest):
        return None
    return {
        "latest": latest, "tag": tag,
        "url": str(obj.get("html_url") or version.RELEASES_URL)[:300],
        "published_at": obj.get("published_at") if isinstance(obj.get("published_at"), str) else None,
    }


def panel_state(run, *, current: str | None = None) -> dict[str, Any]:
    state = panel_defaults()
    if current:
        state["current"] = current
    if not panel_check_enabled():
        return state
    info = panel_latest(run)
    if not info:
        return state
    state.update({"latest": info["latest"], "url": info["url"], "checked": True})
    state["update_available"] = _ver_tuple(info["latest"]) > _ver_tuple(state["current"])
    return state


def sanitize_panel_state(raw: Any) -> dict[str, Any]:
    out = panel_defaults()
    if isinstance(raw, dict):
        if isinstance(raw.get("current"), str) and raw["current"].strip():
            out["current"] = raw["current"].strip()
        if isinstance(raw.get("latest"), str) and raw["latest"].strip():
            out["latest"] = raw["latest"].strip()
        if isinstance(raw.get("url"), str) and raw["url"].startswith("https://"):
            out["url"] = raw["url"]
        out["update_available"] = bool(raw.get("update_available"))
        out["checked"] = bool(raw.get("checked"))
    return out


def tool_updates(apt_upgrades: list[dict[str, Any]], versions: dict[str, str]) -> list[dict[str, Any]]:
    out: list[dict[str, Any]] = []
    for u in apt_upgrades:
        pkg = u["package"]
        if pkg not in TOOL_PACKAGES:
            continue
        tool, label = TOOL_PACKAGES[pkg]
        out.append({
            "tool": tool, "label": label, "package": pkg,
            "installed": u.get("installed") or versions.get(pkg, "?"),
            "candidate": u["candidate"], "security": bool(u.get("security")),
        })
    out.sort(key=lambda x: x["package"])
    return out


def detect_changes(prev: dict[str, str], cur: dict[str, str]) -> list[dict[str, str]]:
    changes: list[dict[str, str]] = []
    for pkg, ver in sorted(cur.items()):
        old = prev.get(pkg)
        if old and old != ver:
            if pkg == YARA_PKG:
                tool, label = YARA_PKG, YARA_LABEL
            else:
                tool, label = TOOL_PACKAGES.get(pkg, (pkg, pkg))
            changes.append({"tool": tool, "label": label, "package": pkg, "from": old, "to": ver})
    return changes


def tool_rows(versions: dict[str, str], upgrades: list[dict[str, Any]]) -> list[dict[str, Any]]:
    """One row per panel tool: installed version, candidate version, update flag."""
    ups = {u["package"]: u for u in (upgrades or []) if isinstance(u, dict) and u.get("package")}
    known: dict[str, tuple[str, str]] = dict(TOOL_PACKAGES)
    known[YARA_PKG] = (YARA_PKG, YARA_LABEL)
    rows: list[dict[str, Any]] = []
    for pkg in sorted(known):
        tool, label = known[pkg]
        inst = versions.get(pkg)
        u = ups.get(pkg)
        if pkg == "crowdsec-firewall-bouncer-nftables" and inst is None and u is None:
            continue  # alias variant: hide when the other bouncer package is the one installed
        rows.append({
            "tool": tool, "label": label, "package": pkg,
            "installed": inst or (u or {}).get("installed"),
            "candidate": (u or {}).get("candidate"),
            "update_available": bool(u),
            "security": bool((u or {}).get("security")),
        })
    return rows


def current_state() -> dict[str, Any]:
    """Read the last updates.json (if any) for the API/UI. Never runs apt."""
    path = state_path()
    base: dict[str, Any] = {
        "available": False, "checked_at": None, "state": "never",
        "detail": "لم يُشغَّل فحص التحديثات بعد",
        "detail_en": "Update check has not run yet", "updates": [], "changes": [],
        "versions": {}, "yara_checked": False, "panel": panel_defaults(),
    }
    try:
        data = json.loads(path.read_text(encoding="utf-8"))
        if isinstance(data, dict):
            base.update({k: data.get(k, base[k]) for k in base})
            base["available"] = True
            if not base.get("state"):
                base["state"] = "ok"
    except (OSError, ValueError):
        pass
    base["versions"] = base["versions"] if isinstance(base["versions"], dict) else {}
    base["updates"] = (
        [u for u in base["updates"] if isinstance(u, dict) and u.get("package")]
        if isinstance(base["updates"], list) else []
    )
    base["changes"] = (
        [c for c in base["changes"] if isinstance(c, dict) and c.get("package")]
        if isinstance(base["changes"], list) else []
    )
    if not isinstance(base.get("checked_at"), str):
        base["checked_at"] = None
    if not isinstance(base.get("detail"), str):
        base["detail"] = ""
    if not isinstance(base.get("detail_en"), str):
        base["detail_en"] = ""
    if base.get("state") not in ("ok", "degraded"):
        base["state"] = "never" if not base.get("available") else "degraded"
    base["yara_checked"] = bool(base.get("yara_checked"))
    base["panel"] = sanitize_panel_state(base.get("panel"))
    base["tools"] = tool_rows(base["versions"], base["updates"])
    base["check_command"] = "sudo defense-panel update-check"
    try:
        base["open_events"] = db.list_events(source="updates", ack="0", limit=1)[0]
    except Exception:  # noqa: BLE001 - the API should still render if the DB is busy
        base["open_events"] = 0
    return base


def _insert(ev: dict[str, Any] | None) -> bool:
    if not ev:
        return False
    ev["insight_key"] = insights.match_key(ev.get("source", ""), ev.get("rule_id", ""), ev.get("title", ""))
    return db.insert_event(ev)


def _write_state(result: dict[str, Any]) -> None:
    try:
        path = state_path()
        path.parent.mkdir(parents=True, exist_ok=True)
        tmp = path.with_suffix(".json.tmp")
        tmp.write_text(json.dumps(result, ensure_ascii=False, indent=2), encoding="utf-8")
        tmp.replace(path)
    except OSError as exc:
        log.warning("could not write %s: %s", state_path(), exc)


def check_updates(*, run=None, notify=None, now: datetime | None = None) -> dict[str, Any]:
    run = run or _run
    notify = notify or desktop_notify
    now = now or datetime.now(timezone.utc)
    checked_at = now.isoformat(timespec="seconds")
    day = now.strftime("%Y-%m-%d")

    versions = installed_versions(run)
    prev = db.kv_get("updates_versions_snapshot", {}) or {}
    if not isinstance(prev, dict):
        prev = {}
    changes = detect_changes(prev, versions)
    if versions:
        db.kv_set("updates_versions_snapshot", versions)

    state, detail, detail_en = "ok", "", ""
    events_new = 0

    rc, _out, err = run(["apt-get", "update", "-qq"], timeout=180)
    if rc != 0:
        state = "degraded"
        tail = (err or "").strip()[:120]
        detail = f"apt-get update فشل (rc={rc}): {tail}"
        detail_en = f"apt-get update failed (rc={rc}): {tail}"
        if _insert(parsers.normalize_update_check_failed(detail, day)):
            events_new += 1

    upgrades: list[dict[str, Any]] = []
    rc2, out2, err2 = run(["apt", "list", "--upgradable"], timeout=60)
    if rc2 == 0:
        upgrades = tool_updates(parse_apt_upgradable(out2), versions)
    elif not detail:
        state = "degraded"
        tail2 = (err2 or "").strip()[:120]
        detail = f"apt list --upgradable فشل (rc={rc2}): {tail2}"
        detail_en = f"apt list --upgradable failed (rc={rc2}): {tail2}"
        if _insert(parsers.normalize_update_check_failed(detail, day)):
            events_new += 1

    yara_checked = False
    latest = yara_latest(run)
    if latest:
        yara_checked = True
        cur = versions.get(YARA_PKG)
        if cur and latest != cur:
            upgrades.append({
                "tool": YARA_PKG, "label": YARA_LABEL, "package": YARA_PKG,
                "installed": cur, "candidate": latest, "security": False,
            })

    panel = panel_state(run)
    if panel.get("update_available") and _insert(parsers.normalize_panel_update(panel)):
        events_new += 1

    for u in upgrades:
        if _insert(parsers.normalize_update_available(u)):
            events_new += 1
    for c in changes:
        if _insert(parsers.normalize_update_version_change(c)):
            events_new += 1

    if events_new:
        parts = [f"{u['label']}: {u['installed']} ← {u['candidate']}" for u in upgrades]
        parts += [f"إصدار تغيّر: {c['label']} {c['from']} ← {c['to']}" for c in changes]
        body = "؛ ".join(parts[:4]) or detail or "راجع صفحة التنبيهات"
        try:
            notify("تحديثات أدوات الرصد", body)
        except Exception:  # noqa: BLE001 - desktop notification must never break the check
            log.exception("notify failed")

    if state == "ok":
        if upgrades:
            detail = f"{len(upgrades)} تحديث متاح"
            detail_en = f"{len(upgrades)} update{'s' if len(upgrades) != 1 else ''} available"
        elif changes:
            detail = f"تغيّر إصدار {len(changes)} أداة — راجع التنبيهات"
            detail_en = f"{len(changes)} tool version{'s' if len(changes) != 1 else ''} changed — review Alerts"
        else:
            detail = "لا تحديثات متاحة لأدوات اللوحة"
            detail_en = "No panel tool updates available"
        if not yara_checked:
            detail += " (تعذّر فحص إصدار YARA-X)"
            detail_en += " (could not check the YARA-X version)"
        if panel.get("update_available"):
            detail += f" · إصدار أحدث من اللوحة متاح: v{panel['latest']}"
            detail_en += f" · newer panel release available: v{panel['latest']}"

    result = {
        "checked_at": checked_at, "state": state, "detail": detail, "detail_en": detail_en,
        "updates": upgrades, "changes": changes, "versions": versions,
        "yara_checked": yara_checked, "panel": panel, "new_events": events_new,
    }
    _write_state(result)
    return result


def run_updates() -> dict[str, Any]:
    try:
        res = check_updates()
    except Exception as exc:  # noqa: BLE001 - never kill the timer with a traceback
        detail = str(exc)[:160]
        day = datetime.now(timezone.utc).strftime("%Y-%m-%d")
        try:
            _insert(parsers.normalize_update_check_failed(detail, day))
        except Exception:  # noqa: BLE001
            pass
        res = {
            "checked_at": parsers.now_iso(), "state": "degraded", "detail": detail, "detail_en": detail,
            "updates": [], "changes": [], "versions": {}, "yara_checked": False,
            "panel": panel_defaults(), "new_events": 0,
        }
        _write_state(res)
    db.set_source_status(
        "updates", res.get("state", "degraded"), res.get("detail", ""),
        detail_en=res.get("detail_en") or res.get("detail", ""),
    )
    return res


def main() -> int:
    logging.basicConfig(level=logging.INFO, stream=sys.stdout, format="%(asctime)s %(levelname)s %(name)s: %(message)s")
    db.init_db()
    res = run_updates()
    print(json.dumps({
        "state": res["state"], "detail": res["detail"],
        "updates": len(res.get("updates", [])), "changes": len(res.get("changes", [])),
        "new_events": res.get("new_events", 0),
    }, ensure_ascii=False))
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
