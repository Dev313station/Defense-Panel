"""FastAPI app: serves the JSON API and the built React frontend."""
from __future__ import annotations

import csv
import io
import logging
import secrets
from contextlib import asynccontextmanager
from datetime import datetime, timedelta, timezone
from pathlib import Path
from typing import Any

from fastapi import Depends, FastAPI, Header, HTTPException, Query, Response
from fastapi.responses import FileResponse, JSONResponse
from fastapi.staticfiles import StaticFiles

from . import analyzer, config, db, i18n, notify, parsers, posture, scanner, services, updates, version
from .insights import store as insights

log = logging.getLogger("api")


@asynccontextmanager
async def lifespan(_app: FastAPI):
    db.init_db()
    yield


app = FastAPI(title="Defense Panel", docs_url=None, redoc_url=None, openapi_url=None, lifespan=lifespan)

FRONTEND_DIST = Path(__file__).resolve().parent.parent.parent / "frontend" / "dist"
EXPORT_CAP = 5000

_SECURITY_HEADERS = {
    "X-Content-Type-Options": "nosniff",
    "X-Frame-Options": "DENY",
    "Referrer-Policy": "no-referrer",
    "Permissions-Policy": "camera=(), microphone=(), geolocation=()",
    "Content-Security-Policy": (
        "default-src 'self'; script-src 'self'; style-src 'self' 'unsafe-inline'; "
        "img-src 'self' data:; font-src 'self'; connect-src 'self'; "
        "object-src 'none'; base-uri 'self'; form-action 'self'; frame-ancestors 'none'"
    ),
}


@app.middleware("http")
async def security_headers(request: Any, call_next: Any) -> Any:
    resp = await call_next(request)
    for key, value in _SECURITY_HEADERS.items():
        resp.headers.setdefault(key, value)
    return resp


def _csv_cell(value: Any) -> str:
    """Neutralise spreadsheet formula injection (cells starting with = + - @)."""
    s = "" if value is None else str(value)
    return "'" + s if s[:1] in ("=", "+", "-", "@", "\t", "\r") else s


def _read_token() -> str:
    try:
        return config.TOKEN_FILE.read_text(encoding="utf-8").strip()
    except OSError:
        return ""


def require_token(
    authorization: str | None = Header(default=None), x_dp_token: str | None = Header(default=None),
    lang: str = Depends(i18n.get_lang),
) -> None:
    expected = _read_token()
    if not expected:
        raise HTTPException(
            status_code=503,
            detail=("Server token is not configured (check /etc/defense-panel/token)" if lang == "en"
                    else "التوكن غير مهيأ على الخادم (تحقق من /etc/defense-panel/token)"),
        )
    given = ""
    if authorization and authorization.lower().startswith("bearer "):
        given = authorization[7:].strip()
    elif x_dp_token:
        given = x_dp_token.strip()
    if not given or not secrets.compare_digest(given, expected):
        raise HTTPException(status_code=401, detail="Invalid token" if lang == "en" else "توكن غير صالح")


def _enrich_many(items: list[dict[str, Any]], lang: str = "ar") -> list[dict[str, Any]]:
    return [insights.enrich(dict(e), lang) for e in items]


def _security_score(posture_payload: dict[str, Any] | None, lang: str = "ar") -> dict[str, Any]:
    base = float((posture_payload or {}).get("score", 0.0))
    since = (datetime.now(timezone.utc) - timedelta(hours=24)).isoformat(timespec="seconds")
    high_open = 0
    for e in db.iter_since("ts", since):
        if not e["ack"] and e["severity"] in ("critical", "high"):
            high_open += 1
    penalty = min(40, high_open * 4)
    score = max(0.0, round(base - penalty, 1))
    en = lang == "en"
    if score >= 85:
        band, label = "good", ("Good posture" if en else "وضع جيد")
    elif score >= 60:
        band, label = "warn", ("Needs attention" if en else "يحتاج انتباهاً")
    else:
        band, label = "bad", ("At risk" if en else "وضع خطر")
    formula = (
        "Posture score minus 4 for each unhandled critical/high alert in the last 24 hours (max 40)"
        if en else "درجة التحصين (posture) ناقص 4 لكل تنبيه خطير/حرج غير مُعالج خلال 24 ساعة (بحد أقصى 40)"
    )
    return {
        "score": score, "posture_score": base, "penalty": penalty,
        "open_high_24h": high_open, "band": band, "label": label,
        "formula": formula,
    }


@app.get("/api/health")
def health() -> dict[str, Any]:
    return {"ok": True, "app": "defense-panel", "version": version.VERSION, "time": parsers.now_iso()}


def _pick_detail(st: dict[str, Any], en: bool) -> dict[str, Any]:
    item = dict(st)
    detail_en = item.pop("detail_en", None)
    if en and detail_en:
        item["detail"] = detail_en
    return item


@app.get("/api/overview", dependencies=[Depends(require_token)])
def overview(lang: str = Depends(i18n.get_lang)) -> dict[str, Any]:
    post = db.get_posture()
    en = lang == "en"
    localized = posture.localize(post, lang) if post else {}
    return {
        "time": parsers.now_iso(),
        "score": _security_score(post, lang),
        "severities": db.counts_by("severity", hours=24 * 7),
        "open_severities": db.counts_by("severity", hours=24 * 7, ack=False),
        "sources": db.counts_by("source", hours=24 * 7),
        "histogram": db.histogram(hours=24),
        "recent": _enrich_many(db.recent_events(8), lang),
        "statuses": [_pick_detail(s, en) for s in db.get_source_status()],
        "posture": {"summary": localized.get("summary"), "checks": localized.get("checks", [])},
    }


@app.get("/api/events", dependencies=[Depends(require_token)])
def events(
    source: str | None = None, severity: str | None = None, q: str | None = None,
    ack: str | None = None, min_severity: str | None = None,
    limit: int = Query(50, ge=1, le=500), offset: int = Query(0, ge=0),
    lang: str = Depends(i18n.get_lang),
) -> dict[str, Any]:
    total, items = db.list_events(
        source=source, severity=severity, q=q, ack=ack, min_severity=min_severity,
        limit=limit, offset=offset,
    )
    return {"total": total, "limit": limit, "offset": offset, "items": _enrich_many(items, lang)}


@app.get("/api/events/export", dependencies=[Depends(require_token)])
def events_export(
    format: str = "json", source: str | None = None, severity: str | None = None,
    q: str | None = None, ack: str | None = None, min_severity: str | None = None,
    lang: str = Depends(i18n.get_lang),
) -> Any:
    fmt = (format or "json").lower()
    if fmt not in ("json", "csv"):
        raise HTTPException(status_code=422, detail="Supported formats: json or csv" if lang == "en" else "الصيغة المدعومة: json أو csv")
    total, items = db.list_events(
        source=source, severity=severity, q=q, ack=ack, min_severity=min_severity,
        limit=EXPORT_CAP, offset=0,
    )
    items = _enrich_many(items, lang)
    if fmt == "json":
        return {"total": total, "returned": len(items), "capped": total > len(items), "items": items}
    cols = ("id", "ts", "severity", "source", "rule_id", "title", "summary", "entity", "ack", "insight_key")
    buf = io.StringIO()
    writer = csv.writer(buf)
    writer.writerow(cols)
    for e in items:
        writer.writerow([int(bool(e.get("ack"))) if c == "ack" else _csv_cell(e.get(c)) for c in cols])
    stamp = datetime.now(timezone.utc).strftime("%Y%m%d-%H%M")
    return Response(
        content=buf.getvalue(),
        media_type="text/csv; charset=utf-8",
        headers={"Content-Disposition": f'attachment; filename="defense-panel-events-{stamp}.csv"'},
    )


@app.get("/api/events/{event_id}", dependencies=[Depends(require_token)])
def event_detail(event_id: int, lang: str = Depends(i18n.get_lang)) -> dict[str, Any]:
    ev = db.get_event(event_id)
    if not ev:
        raise HTTPException(status_code=404, detail="Event not found" if lang == "en" else "التنبيه غير موجود")
    return insights.enrich(ev, lang)


@app.post("/api/events/{event_id}/ack", dependencies=[Depends(require_token)])
def event_ack(event_id: int, payload: dict[str, Any], lang: str = Depends(i18n.get_lang)) -> dict[str, Any]:
    ok = db.set_ack(event_id, bool(payload.get("ack", True)))
    if not ok:
        raise HTTPException(status_code=404, detail="Event not found" if lang == "en" else "التنبيه غير موجود")
    return {"ok": True, "id": event_id, "ack": bool(payload.get("ack", True))}


@app.post("/api/events/ack-all", dependencies=[Depends(require_token)])
def events_ack_all(payload: dict[str, Any] | None = None) -> dict[str, Any]:
    p = payload or {}
    updated = db.ack_all(
        source=p.get("source") or None, severity=p.get("severity") or None,
        q=p.get("q") or None, min_severity=p.get("min_severity") or None,
    )
    return {"ok": True, "updated": updated}


@app.get("/api/sources", dependencies=[Depends(require_token)])
def sources(lang: str = Depends(i18n.get_lang)) -> dict[str, Any]:
    statuses = {s["name"]: s for s in db.get_source_status()}
    en = lang == "en"
    meta = [
        ("falco", "Falco", "Behavioral monitoring via eBPF" if en else "رصد سلوكي عبر eBPF", str(config.SOURCE_FILES["falco"])),
        ("suricata", "Suricata", "Network monitoring and signatures" if en else "رصد شبكي وتوقيعات", str(config.SOURCE_FILES["suricata"])),
        ("crowdsec", "CrowdSec", "Blocks malicious sources" if en else "حظر المصادر الخبيثة", "cscli decisions list"),
        ("opensnitch", "OpenSnitch", "Outbound connection monitoring" if en else "مراقبة الاتصالات الصادرة", str(config.SOURCE_FILES["opensnitch"])),
        ("osquery", "osquery", "Outbound connection inventory" if en else "جرد الاتصالات الصادرة", "osqueryi (process_open_sockets)"),
        ("aide", "AIDE", "System file integrity" if en else "سلامة ملفات النظام", str(config.SOURCE_FILES["aide"])),
        ("updates", "Updates" if en else "التحديثات",
         "Tracks panel tool package updates (alert only)" if en else "رصد تحديثات حزم أدوات اللوحة (تنبيه فقط)",
         "apt list --upgradable + yr --version"),
    ]
    out = []
    for name, label, purpose, feed in meta:
        st = _pick_detail(statuses.get(name, {
            "state": "down", "detail": "Not polled yet" if en else "لم يُستطلع بعد",
            "last_poll": None, "last_event_ts": None,
        }), en)
        out.append({"name": name, "label": label, "purpose": purpose, "feed": feed, **st})
    return {"sources": out}


@app.get("/api/services", dependencies=[Depends(require_token)])
def get_services(lang: str = Depends(i18n.get_lang)) -> dict[str, Any]:
    return {"services": services.list_services(lang), "actions": list(services.ACTIONS)}


@app.post("/api/services/{service_id}/{action}", dependencies=[Depends(require_token)])
def service_action(service_id: str, action: str, lang: str = Depends(i18n.get_lang)) -> dict[str, Any]:
    en = lang == "en"
    if service_id not in services.BY_ID:
        raise HTTPException(status_code=404, detail="Unknown service" if en else "خدمة غير معروفة")
    if action not in services.ACTIONS:
        raise HTTPException(
            status_code=422,
            detail="Action not allowed (start/stop/restart only)" if en else "إجراء غير مسموح (start/stop/restart فقط)",
        )
    res = services.act(service_id, action, lang)
    log.info("service action %s %s -> ok=%s", service_id, action, bool(res.get("ok")))
    if not res.get("ok"):
        raise HTTPException(status_code=409, detail=res.get("detail") or ("Command failed" if en else "فشل تنفيذ الأمر"))
    return res


@app.get("/api/updates", dependencies=[Depends(require_token)])
def get_updates(lang: str = Depends(i18n.get_lang)) -> dict[str, Any]:
    return _pick_detail(updates.current_state(), lang == "en")


@app.post("/api/analyze", dependencies=[Depends(require_token)])
def analyze_output(payload: dict[str, Any], lang: str = Depends(i18n.get_lang)) -> dict[str, Any]:
    en = lang == "en"
    raw = (payload or {}).get("text")
    if not isinstance(raw, str):
        raw = ""
    text = raw
    if not text.strip():
        raise HTTPException(status_code=422, detail="Paste the scan output first" if en else "الصق نتائج الفحص أولاً")
    if len(text) > analyzer.MAX_TEXT:
        raise HTTPException(
            status_code=422,
            detail=(f"Text is longer than {analyzer.MAX_TEXT} characters — keep only the relevant output" if en
                    else f"النص أطول من {analyzer.MAX_TEXT} حرف — اقتصر على المخرجات المهمة"),
        )
    return analyzer.analyze(text, lang)


@app.get("/api/posture", dependencies=[Depends(require_token)])
def get_posture(lang: str = Depends(i18n.get_lang)) -> dict[str, Any]:
    post = db.get_posture()
    if not post:
        post = posture.refresh()
    return posture.localize(post, lang)


@app.get("/api/insights", dependencies=[Depends(require_token)])
def all_insights(lang: str = Depends(i18n.get_lang)) -> dict[str, Any]:
    return {"insights": insights.all(lang)}


@app.get("/api/guides", dependencies=[Depends(require_token)])
def guides(lang: str = Depends(i18n.get_lang)) -> dict[str, Any]:
    return {"guides": insights.guides(lang)}


@app.post("/api/scan", dependencies=[Depends(require_token)])
def scan(payload: dict[str, Any], lang: str = Depends(i18n.get_lang)) -> dict[str, Any]:
    en = lang == "en"
    target = str((payload or {}).get("path", "")).strip()
    if not target:
        raise HTTPException(status_code=422, detail="Enter a file or folder path" if en else "أدخل مسار ملف أو مجلد")
    if target in ("/", "/*") or target.startswith(("/proc", "/sys", "/dev")):
        raise HTTPException(status_code=422, detail="Path not allowed for scanning" if en else "مسار غير مسموح للمسح")
    try:
        resolved = Path(target).expanduser().resolve()
    except OSError:
        resolved = Path(target)
    # Resolve symlinks before the guard so a link to / or /proc cannot smuggle a root-level scan.
    if resolved == Path("/") or (len(resolved.parts) > 1 and resolved.parts[1] in ("proc", "sys", "dev")):
        raise HTTPException(status_code=422, detail="Path not allowed for scanning" if en else "مسار غير مسموح للمسح")
    res = scanner.scan_path(str(resolved), lang=lang)
    inserted = 0
    for h in res.get("hits", []):
        ev = parsers.normalize_yara_hit({"rule": {"identifier": h["rule"]}}, h["path"])
        if ev:
            ev["insight_key"] = insights.match_key("yara", ev["rule_id"], ev["title"])
            if db.insert_event(ev):
                inserted += 1
                db.set_last_event_ts("yara", str(ev.get("ts") or ""))
                notify.notify_event(ev)
    return {**res, "inserted_events": inserted}


# ---- frontend (built assets) ----
if (FRONTEND_DIST / "assets").exists():
    app.mount("/assets", StaticFiles(directory=str(FRONTEND_DIST / "assets")), name="assets")


@app.get("/{full_path:path}")
def spa(full_path: str, lang: str = Depends(i18n.get_lang)) -> Any:
    if full_path.startswith("api/"):
        return JSONResponse({"detail": "not found"}, status_code=404)
    index = FRONTEND_DIST / "index.html"
    if index.exists():
        candidate = FRONTEND_DIST / full_path
        if full_path and candidate.is_file() and FRONTEND_DIST in candidate.resolve().parents:
            return FileResponse(candidate)
        return FileResponse(index)
    detail = "Frontend is not built yet (npm run build)" if lang == "en" else "الواجهة غير مبنية بعد (npm run build)"
    return JSONResponse({"detail": detail}, status_code=404)
