"""Host posture checks: services up, kernel capabilities, firewall, disk."""
from __future__ import annotations

import os
import shutil
import subprocess
from datetime import datetime, timezone
from pathlib import Path
from typing import Any

from . import config, db

SERVICES = [
    ("falco", "falco*.service", "Falco (رصد سلوكي عبر eBPF)"),
    ("osquery", "osqueryd.service", "osqueryd (جرد النظام)"),
    ("crowdsec", "crowdsec.service", "CrowdSec (محرك الحماية التفاعلية)"),
    ("crowdsec_bouncer", "crowdsec-firewall-bouncer*.service", "CrowdSec bouncer (nftables)"),
    ("suricata", "suricata.service", "Suricata (رصد الشبكة)"),
    ("opensnitch", "opensnitch*.service", "OpenSnitch (مراقبة الاتصالات الصادرة)"),
]

SERVICES_EN = {
    "falco": "Falco (behavioral monitoring via eBPF)",
    "osquery": "osqueryd (system inventory)",
    "crowdsec": "CrowdSec (behavioral protection engine)",
    "crowdsec_bouncer": "CrowdSec bouncer (nftables)",
    "suricata": "Suricata (network monitoring)",
    "opensnitch": "OpenSnitch (outbound connection monitoring)",
}

_UNIT_SUFFIXES = (".service", ".timer", ".socket", ".target", ".mount", ".path")


def normalize_unit_pattern(pattern: str) -> str:
    """systemctl list-units PATTERN only matches full unit names unless it has a glob."""
    if any(ch in pattern for ch in "*?["):
        return pattern
    if pattern.endswith(_UNIT_SUFFIXES):
        return pattern
    return f"{pattern}.service"


def _systemctl(*args: str, timeout: float = 8) -> tuple[int, str]:
    try:
        cp = subprocess.run(["systemctl", *args], capture_output=True, text=True, timeout=timeout, check=False)
        return cp.returncode, cp.stdout.strip()
    except (OSError, subprocess.SubprocessError):
        return 127, ""


def unit_active(pattern: str) -> tuple[bool, str]:
    pattern = normalize_unit_pattern(pattern)
    rc, out = _systemctl("list-units", "--type=service", "--state=active", "--plain", "--no-legend", pattern)
    if rc != 0 or not out:
        return False, ""
    first = out.splitlines()[0].split()
    return True, (first[0] if first else pattern)


def _check(
    cid: str, label: str, status: str, detail: str, hint: str,
    *, label_en: str, detail_en: str, hint_en: str,
) -> dict[str, Any]:
    return {
        "id": cid, "label": label, "status": status, "detail": detail, "hint": hint,
        "label_en": label_en, "detail_en": detail_en, "hint_en": hint_en,
    }


def localize(payload: dict[str, Any], lang: str) -> dict[str, Any]:
    """Return a copy of the posture payload with check text in `lang` (English falls back to Arabic)."""
    out = {k: v for k, v in payload.items() if k != "checks"}
    checks = []
    for c in payload.get("checks", []):
        item = {
            "id": c.get("id"), "label": c.get("label"), "status": c.get("status"),
            "detail": c.get("detail"), "hint": c.get("hint"),
        }
        if lang == "en":
            for field in ("label", "detail", "hint"):
                en = c.get(f"{field}_en")
                if en:
                    item[field] = en
        checks.append(item)
    out["checks"] = checks
    return out


def collect_checks() -> dict[str, Any]:
    checks: list[dict[str, Any]] = []

    for cid, pat, label in SERVICES:
        active, unit = unit_active(pat)
        check = _check(
            f"svc.{cid}", label, "ok" if active else "fail",
            unit if active else f"غير نشطة ({pat})",
            "إن كانت الخدمة متوقفة: sudo systemctl status <unit> وافحص journalctl -u <unit>، ثم أعد المحاولة.",
            label_en=SERVICES_EN.get(cid, label),
            detail_en=unit if active else f"inactive ({pat})",
            hint_en="If the service is stopped: run sudo systemctl status <unit> and journalctl -u <unit>, then retry.",
        )
        checks.append(check)

    btf = Path("/sys/kernel/btf/vmlinux")
    checks.append(_check(
        "kernel.btf", "دعم BTF في النواة (شرط eBPF الحديث)",
        "ok" if btf.exists() and btf.stat().st_size > 0 else "fail",
        f"kernel {os.uname().release}",
        "Falco modern eBPF يحتاج /sys/kernel/btf/vmlinux؛ إن غاب فالنواة لا تدعم BTF.",
        label_en="Kernel BTF support (modern eBPF requirement)",
        detail_en=f"kernel {os.uname().release}",
        hint_en="Falco modern eBPF needs /sys/kernel/btf/vmlinux; without it the kernel has no BTF support.",
    ))

    lsm = ""
    try:
        lsm = Path("/sys/kernel/security/lsm").read_text().strip()
    except OSError:
        pass
    checks.append(_check(
        "kernel.lsm", "وحدات LSM المفعّلة (AppArmor/Yama/BPF)",
        "ok" if "apparmor" in lsm or "bpf" in lsm else "warn",
        lsm or "غير معروف",
        "وجود apparmor و bpf يعني أن النواة تفرض سياسات أمان إضافية.",
        label_en="Enabled LSM modules (AppArmor/Yama/BPF)",
        detail_en=lsm or "unknown",
        hint_en="Having apparmor and bpf means the kernel enforces extra security policies.",
    ))

    nft_ok, nft_detail = False, "nft غير متاح"
    nft_detail_en = "nft not available"
    try:
        cp = subprocess.run(["nft", "list", "ruleset"], capture_output=True, text=True, timeout=6, check=False)
        if cp.returncode == 0:
            txt = cp.stdout
            nft_ok = "crowdsec" in txt
            yes_no = "نعم" if nft_ok else "لا"
            nft_detail = f"{len(txt.splitlines())} سطر قواعد، جدول crowdsec: {yes_no}"
            nft_detail_en = f"{len(txt.splitlines())} rule lines, crowdsec table: {'yes' if nft_ok else 'no'}"
        else:
            nft_detail = (cp.stderr or "").strip()[:120]
            nft_detail_en = nft_detail
    except (OSError, subprocess.SubprocessError) as exc:
        nft_detail = str(exc)[:120]
        nft_detail_en = nft_detail
    checks.append(_check(
        "fw.nftables", "جدار CrowdSec عبر nftables", "ok" if nft_ok else "warn", nft_detail,
        "إن لم يظهر جدول crowdsec فتأكد من خدمة crowdsec-firewall-bouncer وأنها بوضع nftables.",
        label_en="CrowdSec firewall via nftables",
        detail_en=nft_detail_en,
        hint_en="If no crowdsec table appears, check the crowdsec-firewall-bouncer service and that it runs in nftables mode.",
    ))

    decisions = db.kv_get("crowdsec_decisions_count", 0)
    checks.append(_check(
        "crowdsec.decisions", "قرارات الحظر الفعّالة", "ok", f"{decisions} قرار",
        "القرارات الفعّالة تُحدَّث كل 30 ثانية من cscli decisions list.",
        label_en="Active ban decisions",
        detail_en=f"{decisions} decision{'s' if decisions != 1 else ''}",
        hint_en="Active decisions are refreshed every 30 seconds from cscli decisions list.",
    ))

    try:
        usage = shutil.disk_usage("/")
        pct = round(100 * usage.used / usage.total, 1)
        free_gib = usage.free // 2**30
        checks.append(_check(
            "disk.root", "مساحة قرص /", "ok" if pct < 85 else "warn", f"مستخدم {pct}% ({free_gib} GiB حرة)",
            "امتلاء القرص يوقف السجلات وخدمة التجميع؛ نظّف السجلات القديمة أو وسّع القرص.",
            label_en="Root disk space (/)",
            detail_en=f"{pct}% used ({free_gib} GiB free)",
            hint_en="A full disk stops logs and collection; clean old logs or expand the disk.",
        ))
    except OSError:
        checks.append(_check(
            "disk.root", "مساحة قرص /", "warn", "تعذّر القياس", "تعذّر قراءة إحصاءات القرص.",
            label_en="Root disk space (/)",
            detail_en="Could not measure",
            hint_en="Could not read disk statistics.",
        ))

    yara_dir = Path("/opt/defense-panel/yara-rules")
    n_rules = len(list(yara_dir.rglob("*.yar*"))) if yara_dir.exists() else 0
    checks.append(_check(
        "yara.rules", "قواعد YARA-X المتاحة", "ok" if n_rules > 0 else "warn", f"{n_rules} ملف قواعد",
        "بدون قواعد لا يكتشف YARA-X شيئاً؛ نزّل حزمة قواعد إلى /opt/defense-panel/yara-rules.",
        label_en="Available YARA-X rules",
        detail_en=f"{n_rules} rule file{'s' if n_rules != 1 else ''}",
        hint_en="Without rules YARA-X detects nothing; download a rule pack into /opt/defense-panel/yara-rules.",
    ))

    aide_report = config.LOG_DIR / "aide" / "latest.txt"
    if aide_report.exists():
        age_h = (datetime.now(timezone.utc).timestamp() - aide_report.stat().st_mtime) / 3600
        st = db.kv_get("aide_last_status", "unknown")
        checks.append(_check(
            "aide.last", "آخر فحص سلامة ملفات (AIDE)",
            "ok" if age_h < 48 and st != "diff" else "warn",
            f"عمر التقرير {age_h:.1f} ساعة، الحالة: {st}",
            "AIDE يعمل يومياً 03:15؛ إن كان هناك اختلافات راجع /var/log/defense-panel/aide/latest.txt.",
            label_en="Last file integrity scan (AIDE)",
            detail_en=f"Report age {age_h:.1f} h, status: {st}",
            hint_en="AIDE runs daily at 03:15; if there are differences review /var/log/defense-panel/aide/latest.txt.",
        ))
    else:
        checks.append(_check(
            "aide.last", "آخر فحص سلامة ملفات (AIDE)", "warn", "لا تقرير بعد",
            "سيظهر التقرير بعد أول تشغيل ليلي أو شغّله يدوياً: sudo systemctl start defense-panel-aide.service",
            label_en="Last file integrity scan (AIDE)",
            detail_en="No report yet",
            hint_en="The report appears after the first nightly run, or run it now: sudo systemctl start defense-panel-aide.service",
        ))

    summary = {"ok": 0, "warn": 0, "fail": 0}
    for c in checks:
        summary[c["status"]] = summary.get(c["status"], 0) + 1
    total = sum(summary.values())
    score = round(100 * summary["ok"] / total, 1) if total else 0.0
    return {
        "checked_at": datetime.now(timezone.utc).isoformat(timespec="seconds"),
        "checks": checks,
        "summary": summary,
        "score": score,
    }


def refresh() -> dict[str, Any]:
    payload = collect_checks()
    db.set_posture(payload)
    return payload
