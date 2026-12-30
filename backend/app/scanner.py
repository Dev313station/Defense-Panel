"""On-demand YARA-X scanning used by the API (POST /api/scan)."""
from __future__ import annotations

import json
import os
import shutil
import subprocess
from functools import lru_cache
from typing import Any

from . import parsers

YRULES_DEFAULT = "/opt/defense-panel/yara-rules"


def yr_binary() -> str | None:
    return shutil.which("yr") or ("/usr/local/bin/yr" if os.path.exists("/usr/local/bin/yr") else None)


@lru_cache(maxsize=8)
def _supports_ignore_invalid_rules(binary: str) -> bool:
    """True when this yr supports --ignore-invalid-rules (YARA-X >= 1.20)."""
    try:
        cp = subprocess.run([binary, "scan", "--help"], capture_output=True, text=True, timeout=10, check=False)
    except (OSError, subprocess.TimeoutExpired):
        return False
    return "--ignore-invalid-rules" in (cp.stdout or "")


def _extract_hits(obj: Any) -> list[dict[str, str]]:
    """Tolerant extraction of {path, rule} pairs from YARA-X JSON output."""
    hits: list[dict[str, str]] = []

    def walk(o: Any) -> None:
        if isinstance(o, dict):
            path = o.get("path") or o.get("file") or o.get("target")
            rules = o.get("rules") if isinstance(o.get("rules"), list) else o.get("matches")
            if isinstance(path, str) and isinstance(rules, list):
                for r in rules:
                    name = ""
                    if isinstance(r, dict):
                        rl = r.get("rule") if isinstance(r.get("rule"), dict) else r
                        name = str(rl.get("identifier") or rl.get("name") or "")
                    elif isinstance(r, str):
                        name = r
                    if name:
                        hits.append({"path": path, "rule": name})
            for v in o.values():
                walk(v)
        elif isinstance(o, list):
            for v in o:
                walk(v)

    walk(obj)
    seen: set[tuple[str, str]] = set()
    uniq: list[dict[str, str]] = []
    for h in hits:
        k = (h["path"], h["rule"])
        if k not in seen:
            seen.add(k)
            uniq.append(h)
    return uniq


def scan_path(
    target: str, rules_dir: str | None = None, timeout: float = 90, lang: str = "ar",
) -> dict[str, Any]:
    """Run `yr scan` and normalize hits. Returns {ok, error?, hits, scanned_rules_path}."""
    en = lang == "en"
    binary = yr_binary()
    if not binary:
        return {"ok": False, "error": "yr tool is not installed" if en else "أداة yr غير مثبتة", "hits": []}
    if not target or not os.path.exists(target):
        return {"ok": False, "error": f"Path not found: {target}" if en else f"المسار غير موجود: {target}", "hits": []}
    rdir = rules_dir or os.environ.get("DP_YARA_RULES", YRULES_DEFAULT)
    if not os.path.isdir(rdir):
        return {"ok": False, "error": f"Rules directory not found: {rdir}" if en else f"مجلد القواعد غير موجود: {rdir}", "hits": []}
    # keep flags minimal: -w silences warnings; upstream rules that fail to compile are skipped
    # instead of breaking every scan (some Yara-Rules files are rejected by YARA-X releases)
    cmd = [binary, "scan", "-w"]
    if _supports_ignore_invalid_rules(binary):
        cmd.append("--ignore-invalid-rules")
    cmd += ["--output-format", "json", rdir, target]
    try:
        cp = subprocess.run(cmd, capture_output=True, text=True, timeout=timeout, check=False)
    except subprocess.TimeoutExpired:
        return {
            "ok": False,
            "error": (f"Timed out ({timeout:.0f}s) — narrow down to a smaller file or folder" if en
                      else f"انتهت المهلة ({timeout:.0f}s) — اقتصر على ملف أو مجلد أصغر"),
            "hits": [],
        }
    except OSError as exc:
        return {"ok": False, "error": str(exc)[:200], "hits": []}

    hits: list[dict[str, str]] = []
    out = (cp.stdout or "").strip()
    if out:
        parsed = None
        try:
            parsed = json.loads(out)
        except ValueError:
            parsed = []
            for line in out.splitlines():
                line = line.strip()
                if not line:
                    continue
                try:
                    parsed.append(json.loads(line))
                except ValueError:
                    continue
        hits = _extract_hits(parsed)
    if cp.returncode not in (0, 1) and not hits:
        return {"ok": False, "error": (cp.stderr or cp.stdout or f"rc={cp.returncode}").strip()[:300], "hits": []}
    return {"ok": True, "hits": hits, "rules_path": rdir, "target": target, "rc": cp.returncode}
