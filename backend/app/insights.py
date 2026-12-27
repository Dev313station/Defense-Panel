"""Insight engine: maps raw alerts to explanations and guidance (ar + en)."""
from __future__ import annotations

import re
import shlex
from pathlib import Path
from typing import Any

import yaml

from . import config

_PLACEHOLDER = re.compile(r"\{([a-z_]+)\}")
_SAFE_VALUE = re.compile(r"^[A-Za-z0-9_./:@+,=-]+$")
_DANGER = re.compile(
    r"(^|[;&|]\s*)(sudo\s+)?(kill|pkill|killall)\b"
    r"|\bsystemctl\s+(stop|restart|disable|mask)\b"
    r"|\bcscli\s+decisions\s+(add|delete)\b"
    r"|\bapt(-get)?\s+(install|remove|purge|upgrade|full-upgrade)\b"
    r"|\b(aideinit|rm|mv|chmod|chown)\b",
    re.I,
)


def _event_context(ev: dict[str, Any]) -> dict[str, str]:
    """Collect placeholder values from an event row without trusting its text."""
    ctx: dict[str, str] = {}
    raw = ev.get("raw_parsed")
    if isinstance(raw, dict):
        fields = raw.get("output_fields") if isinstance(raw.get("output_fields"), dict) else None
        if fields is None and isinstance(raw.get("alert"), dict):
            fields = raw["alert"]
        if isinstance(fields, dict):
            for key, name in (
                ("proc.pid", "pid"), ("proc.name", "proc"), ("proc.cmdline", "cmdline"),
                ("fd.name", "path"), ("proc.cwd", "cwd"),
            ):
                v = fields.get(key)
                if v not in (None, ""):
                    ctx[name] = str(v)
        for key, name in (
            ("package", "pkg"), ("candidate", "candidate"), ("src_ip", "src"),
            ("dest_ip", "dst"), ("remote_address", "dst"), ("name", "proc"),
            ("cmdline", "cmdline"), ("pid", "pid"), ("unit", "unit"),
        ):
            v = raw.get(key)
            if v not in (None, "") and name not in ctx:
                ctx[name] = str(v)
    summary = str(ev.get("summary") or "")
    m = re.search(r"process=(\S+)\s+pid=(\S+)\s+remote=(\S+)", summary)
    if m:
        ctx.setdefault("proc", m.group(1))
        ctx.setdefault("pid", m.group(2))
        ctx.setdefault("dst", m.group(3))
    m = re.search(r"\bpid[=:\s]+(\d+)", summary, re.I)
    if m:
        ctx.setdefault("pid", m.group(1))
    entity = str(ev.get("entity") or "").strip()
    if entity:
        ctx.setdefault("entity", entity)
        if ev.get("source") == "updates":
            ctx.setdefault("pkg", entity)
        if " -> " in entity:
            left, _, right = entity.partition(" -> ")
            ctx.setdefault("dst", right)
            ctx.setdefault("left", left)
            m = re.search(r"\((\d+)\)", left)
            if m:
                ctx.setdefault("pid", m.group(1))
            if re.fullmatch(r"(?:\d{1,3}\.){3}\d{1,3}", left.strip()):
                ctx.setdefault("src", left.strip())
    pid = ctx.get("pid")
    if pid is not None and not (re.fullmatch(r"\d{1,7}", pid) and int(pid) >= 2):
        ctx.pop("pid", None)
    if "dst" in ctx and ctx["dst"].count(":") == 1:
        ctx["dst"] = re.sub(r":\d{1,5}$", "", ctx["dst"])
    ctx.setdefault("rule", str(ev.get("rule_id") or ""))
    ctx.setdefault("source", str(ev.get("source") or ""))
    return ctx


def _safe_value(value: str | None, name: str) -> str:
    v = (value or "").replace("\n", " ").replace("\r", " ").strip()
    if not v or v.startswith("-"):
        return f"<{name}>"
    return v if _SAFE_VALUE.match(v) else shlex.quote(v)


def command_is_dangerous(cmd: str) -> bool:
    return bool(_DANGER.search(cmd or ""))


def render_commands(commands: Any, ev: dict[str, Any]) -> list[dict[str, Any]]:
    """Fill {pid}/{entity}/... placeholders from the event; unknown values stay as <name>."""
    ctx = _event_context(ev)
    out: list[dict[str, Any]] = []
    if not isinstance(commands, list):
        return out
    for c in commands:
        if isinstance(c, str):
            c = {"label": c, "cmd": c}
        if not isinstance(c, dict) or not str(c.get("cmd") or "").strip():
            continue
        cmd = _PLACEHOLDER.sub(lambda m: _safe_value(ctx.get(m.group(1)), m.group(1)), str(c["cmd"]).strip())
        label = _PLACEHOLDER.sub(lambda m: _safe_value(ctx.get(m.group(1)), m.group(1)), str(c.get("label") or cmd))
        out.append({
            "label": label,
            "cmd": cmd,
            "danger": bool(c.get("danger")) or command_is_dangerous(cmd),
        })
    return out


class InsightStore:
    def __init__(self, path: Path | None = None, en_path: Path | None = None):
        self.path = path or config.INSIGHTS_FILE
        if en_path is not None:
            self.en_path = en_path
        elif path is None:
            self.en_path = config.INSIGHTS_FILE_EN
        else:
            self.en_path = Path(self.path).parent / "en.yaml"
        self._entries: list[dict[str, Any]] = []
        self._by_key: dict[str, dict[str, Any]] = {}
        self._by_key_en: dict[str, dict[str, Any]] = {}
        self.reload()

    @staticmethod
    def _parse(path: Path) -> tuple[list[dict[str, Any]], dict[str, dict[str, Any]]]:
        if not path.exists():
            return [], {}
        try:
            data = yaml.safe_load(path.read_text(encoding="utf-8")) or {}
        except (OSError, yaml.YAMLError):
            return [], {}
        entries = data.get("insights") if isinstance(data, dict) else None
        clean: list[dict[str, Any]] = []
        for e in entries or []:
            if not isinstance(e, dict) or not e.get("key"):
                continue
            e.setdefault("source", "*")
            if isinstance(e["source"], str):
                e["source"] = [e["source"]]
            e.setdefault("match", {})
            cmds: list[dict[str, Any]] = []
            for c in e.get("commands") or []:
                if isinstance(c, str) and c.strip():
                    cmds.append({"label": c.strip(), "cmd": c.strip()})
                elif isinstance(c, dict) and str(c.get("cmd") or "").strip():
                    cmds.append({**c, "cmd": str(c["cmd"]).strip()})
            if cmds:
                e["commands"] = cmds
            else:
                e.pop("commands", None)
            clean.append(e)
        return clean, {e["key"]: e for e in clean}

    def reload(self) -> None:
        self._entries, self._by_key = self._parse(self.path)
        _en_entries, self._by_key_en = self._parse(self.en_path)

    def match_key(self, source: str, rule_id: str = "", title: str = "", tags: list[str] | None = None) -> str | None:
        hay = " ".join([rule_id or "", title or "", " ".join(tags or [])]).lower()
        for e in self._entries:
            if "*" not in e["source"] and source not in e["source"]:
                continue
            pats = [p.lower() for p in (e["match"].get("any") or [])]
            if not pats or any(p in hay for p in pats):
                return e["key"]
        return None

    def get(self, key: str | None, lang: str = "ar") -> dict[str, Any] | None:
        if not key:
            return None
        e = self._by_key_en.get(key) if lang == "en" else None
        if e is None:
            e = self._by_key.get(key)
        if not e:
            return None
        return {k: v for k, v in e.items() if k not in ("match", "key")} | {"key": key}

    def enrich(self, ev: dict[str, Any], lang: str = "ar") -> dict[str, Any]:
        key = ev.get("insight_key") or self.match_key(
            ev.get("source", ""), ev.get("rule_id", ""), ev.get("title", "")
        )
        ev["insight_key"] = key
        ins = self.get(key, lang)
        if ins and ins.get("commands"):
            ins["commands"] = render_commands(ins["commands"], ev)
        ev["insight"] = ins
        if lang == "en":
            # Rows stored before i18n have no English columns: keep the Arabic text as fallback.
            if ev.get("title_en"):
                ev["title"] = ev["title_en"]
            if ev.get("summary_en"):
                ev["summary"] = ev["summary_en"]
        return ev

    def all(self, lang: str = "ar") -> list[dict[str, Any]]:
        return [self.get(e["key"], lang) for e in self._entries]

    @staticmethod
    def _read_guide(p: Path) -> dict[str, Any]:
        text = p.read_text(encoding="utf-8")
        title = p.stem
        summary = ""
        body_lines: list[str] = []
        for line in text.splitlines():
            if line.startswith("# ") and title == p.stem:
                title = line[2:].strip()
            elif line.startswith("> ") and not summary:
                summary = line[2:].strip()
            else:
                body_lines.append(line)
        return {"slug": p.stem, "title": title, "summary": summary, "body": "\n".join(body_lines).strip()}

    def guides(self, lang: str = "ar") -> list[dict[str, Any]]:
        gdir = config.GUIDES_DIR
        if not gdir.exists():
            return []
        en: dict[str, dict[str, Any]] = {}
        if lang == "en" and config.GUIDES_EN_DIR.exists():
            for p in sorted(config.GUIDES_EN_DIR.glob("*.md")):
                en[p.stem] = self._read_guide(p)
        out: list[dict[str, Any]] = []
        for p in sorted(gdir.glob("*.md")):
            g = en.get(p.stem) or self._read_guide(p)
            g = dict(g, slug=p.stem)
            out.append(g)
        return out


store = InsightStore()
