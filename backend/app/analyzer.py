"""Deterministic analyzer for pasted scan/tool output.

Rules only: no model, no network, no subprocess. It explains what it sees in
Arabic (default) or English and suggests inspection/containment commands that
the user copies and runs manually (dangerous ones are flagged, never executed).
"""
from __future__ import annotations

import ipaddress
import json
import re
from typing import Any

from . import analyzer_en
from .insights import command_is_dangerous

MAX_TEXT = 20000
_MAX_EVIDENCE = 3
_SNIPPET = 200
_SEVERITY_RANK = {"info": 0, "low": 1, "medium": 2, "high": 3, "critical": 4}

RULES: list[dict[str, Any]] = [
    {
        "id": "reverse_shell",
        "title": "مؤشر صدفة عكسية (Reverse Shell)",
        "severity": "critical",
        "patterns": [
            r"/dev/(?:tcp|udp)/",
            r"\bbash\s+-i\b",
            r"\b(?:nc|ncat|netcat)\b[^\n]*\s-e\s",
            r"\bsocat\b[^\n]*\bexec:",
            r"pty\.spawn\s*\(",
            r"socket\.socket\s*\([^\n]*AF_INET",
            r"\bmkfifo\b[^\n]*\b(?:nc|ncat)\b",
            r"python[0-9.]*\s+-c\s+[^\n]*\bsocket\b",
            r"perl\s+-e\s+[^\n]*\bsocket\b",
        ],
        "why": "هذه أنماط تفتح صدفة تفاعلية بين جهازك وطرف آخر، أي تحكّماً بعيداً كاملاً بلا برنامج ظاهر.",
        "action": "اقتل العملية فوراً، اعزل الجهاز عن الشبكة، واحفظ سطر الأمر والوجهة كدليل قبل أي شيء آخر.",
    },
    {
        "id": "obfuscated_exec",
        "title": "تنفيذ مُشفَّر/مُبهم عبر الشبكة أو base64",
        "severity": "high",
        "patterns": [
            r"base64\s+(?:-d|--decode)\b[^\n]*\|\s*(?:ba)?sh",
            r"\bcurl\b[^\n]*\|\s*(?:ba)?sh",
            r"\bwget\b[^\n]*\|\s*(?:ba)?sh",
            r"\beval\s*\(?\s*\$\([^\n]*base64",
            r"\beval\s+[^\n]*\$\(\s*(?:curl|wget)\b",
        ],
        "why": "تشغيل كود قادم من الشبكة أو مفكوك من base64 مباشرة في صدفة يتجاوز المراجعة ويخفي ما ينفّذه.",
        "action": "لا تعِد تشغيل الأمر. افتح الرابط/الملف في بيئة معزولة، وافحص العملية التي نفّذته وسجلات الشبكة.",
    },
    {
        "id": "download_exec",
        "title": "تنزيل من الشبكة إلى مسار مؤقت أو تنفيذه بمفسّر",
        "severity": "high",
        "patterns": [
            r"\b(?:curl|wget)\b[^\n]*\|\s*(?:sudo\s+)?(?:python[0-9.]*|perl|ruby|php|node)\b",
            r"\b(?:curl|wget)\b[^\n]*\s-(?:o|O|O-)\s*\S*(?:/tmp|/dev/shm|/var/tmp)/",
            r"\b(?:curl|wget)\b[^\n]*\s-(?:o|O)\s*\S+\s*&&[^\n]*\b(?:chmod|sh|bash|\./)",
        ],
        "why": "تنزيل ملف من الشبكة ثم تنفيذه مباشرة يتجاوز المراجعة، والمسار المؤقت يخفي الملف عن أعين المستخدم.",
        "action": "لا تنفّذ الملف. احفظ رابطه وبصمته (sha256sum) ثم افحصه بـ YARA-X قبل أي خطوة.",
    },
    {
        "id": "chmod_temp_exec",
        "title": "منح صلاحية تنفيذ لملف في مسار مؤقت",
        "severity": "high",
        "patterns": [
            r"\bchmod\s+(?:[ugoa]*\+x|[0-7]{3,4})\s+[^\n]*(?:/tmp|/dev/shm|/var/tmp)/",
        ],
        "why": "الملفات في /tmp و/dev/shm تُكتب عادةً بلا صلاحية تنفيذ؛ منحها +x خطوة كلاسيكية قبل تشغيل أداة تنزيل.",
        "action": "افحص الملف وصاحبه ووقت إنشائه، ثم احذفه إن لم تعرف مصدره.",
    },
    {
        "id": "decode_exec",
        "title": "فك ترميز (base64/xxd) ثم تنفيذ عبر مفسّر",
        "severity": "high",
        "patterns": [
            r"\bbase64\s+(?:-d|--decode)\b[^\n]*\|\s*(?:sudo\s+)?(?:python[0-9.]*|perl|ruby|php|node)\b",
            r"\b(?:xxd\s+-r|uudecode|gzip\s+-d)\b[^\n]*\|\s*(?:ba)?sh\b",
            r"\b(?:python[23]?|perl|ruby|php)\b[^\n]*\bb64decode\b",
        ],
        "why": "فك ترميز نص قاعدة 64 ثم تنفيذه يخفي الأمر الحقيقي عن القراءة المباشرة.",
        "action": "أعد كتابة النص قبل التنفيذ (base64 -d دون أنبوب إلى صدفة) واقرأ ما يحتويه أولاً.",
    },
    {
        "id": "persistence",
        "title": "محاولة تثبيت استمرارية (Cron / مفاتيح SSH / LD_PRELOAD)",
        "severity": "high",
        "patterns": [
            r"crontab\s+(?!-l\b)\S+",
            r"/etc/cron(?:tab|\.d|\.daily|\.hourly)",
            r"authorized_keys",
            r"LD_PRELOAD\s*=",
            r"/etc/ld\.so\.preload",
            r"(?:>>?|tee\s+-a)\s*[^\n]*(?:\.bashrc|\.profile|/etc/rc\.local)",
            r"systemctl\s+enable\s+[^\n]*(?:/tmp|/dev/shm|/home)",
        ],
        "why": "هذه طرق شائعة ليضمن المهاجم عودة الوصول بعد إعادة التشغيل أو إعادة تسجيل الدخول.",
        "action": "راجع الملف المعدّل والمهمة المضافة، أزلها، ثم ابحث عن أصل إضافتها في السجلات.",
    },
    {
        "id": "user_change",
        "title": "تغيير حسابات المستخدمين أو صلاحيات sudo",
        "severity": "high",
        "patterns": [
            r"\b(?:useradd|userdel|usermod|adduser|deluser|chpasswd)\b",
            r"\bpasswd\b\s+\S+",
            r"\bvisudo\b",
            r"(?:>>?|\btee\b|\bsed\s+-i|\bcp\b)[^\n]*/etc/sudoers(?:\.d/|\b)",
        ],
        "why": "إضافة مستخدم أو منحه sudo بلا علمك يمنح المهاجم وصولاً دائماً حتى بعد إعادة التشغيل.",
        "action": "راجع /etc/passwd و/etc/sudoers و/etc/sudoers.d، واحذف أي مدخل لا تعرفه، ثم ابحث عن من أضافه.",
    },
    {
        "id": "firewall_defense_disable",
        "title": "تعطيل جدار الحماية أو أداة رصد",
        "severity": "high",
        "patterns": [
            r"\biptables\s+(?:-F|--flush)\b",
            r"\biptables\s+-P\s+\S+\s+ACCEPT\b",
            r"\bnft\s+flush\s+ruleset\b",
            r"\bufw\s+disable\b",
            r"\bsystemctl\s+(?:stop|disable|mask)\s+(?:falco|osqueryd|crowdsec|suricata|opensnitch|defense-panel|apparmor)\b",
            r"\baa-teardown\b|\bapparmor_parser\s+-R\b",
        ],
        "why": "الخطوة الأولى بعد الاختراق غالباً إسكات الرصد أو فتح الجدار، حتى يعمل المهاجم بلا اكتشاف.",
        "action": "أعد تشغيل الأدوات المتوقفة فوراً، وراجع من نفّذ الأمر (journalctl/_audit) قبل أي شيء.",
    },
    {
        "id": "sensitive_read",
        "title": "وصول إلى ملفات اعتماد/مفاتيح حساسة",
        "severity": "medium",
        "patterns": [
            r"/etc/(?:shadow|gshadow)\b",
            r"\.ssh/id_(?:rsa|dsa|ecdsa|ed25519)\b",
            r"\.aws/credentials\b",
            r"\.(?:netrc|git-credentials|pgpass)\b",
        ],
        "why": "هذه الملفات تحتوي كلمات مرور أو مفاتيح وصول؛ قراءتها بواسطة عملية غير معروفة مؤشر سرقة بيانات اعتماد.",
        "action": "حدّد العملية القارئة، وقارن توقيت القراءة بنشاطك المعتاد، وبدّل أي اعتماد تعتقد أنه تسرّب.",
    },
    {
        "id": "memfd_exec",
        "title": "تنفيذ من الذاكرة أو ملف محذوف من القرص",
        "severity": "high",
        "patterns": [
            r"\bmemfd:",
            r"/proc/\d+/exe[^\n]*\(deleted\)",
            r"/proc/\d+/maps[^\n]*memfd",
        ],
        "why": "التنفيذ بلا ملف دائم على القرص (memfd أو ملف محذوف) تقنية خفية شائعة للبرمجيات الخبيثة.",
        "action": "اعزل الجهاز إن كانت العملية غير معروفة، واحفظ مخرجات /proc/<pid>/maps قبل قتلها.",
    },
    {
        "id": "container_escape",
        "title": "محاولة هروب من حاوية أو صلاحيات غير محدودة",
        "severity": "medium",
        "patterns": [
            r"--privileged\b",
            r"/var/run/docker\.sock|/run/docker\.sock",
            r"\bnsenter\b",
            r"\bunshare\s+(?:-[a-zA-Z]*[rUm][a-zA-Z]*|--map-root-user|--mount)\b",
            r"\bCAP_SYS_ADMIN\b",
        ],
        "why": "حاوية بصلاحيات مطلقة أو وصول لمقبس Docker تتيح الهروب إلى المضيف، وهروب الحاوية يعطي صلاحيات النظام كاملة.",
        "action": "تحقق من الحاوية والجهة التي أنشأتها. إن لم تكن أنت فاعلاً فأوقفها وافحص صورتها.",
    },
    {
        "id": "kernel_module",
        "title": "تحميل وحدة نواة (kernel module)",
        "severity": "medium",
        "patterns": [
            r"\binsmod\b",
            r"\bmodprobe\s+-r\b",
            r"(?:>>?|\btee\b)[^\n]*/etc/modules(?:-load\.d/|\b)",
        ],
        "why": "تحميل وحدة نواة يمنح كوداً يعمل بأعلى صلاحية في النظام؛ نادر في الاستخدام اليومي.",
        "action": "راجع lsmod/أحدث وحدات محمّلة، وقارن اسم الوحدة بمسارات النظام المعروفة.",
    },
    {
        "id": "history_clear",
        "title": "محاولة محو سجل أوامر الصدفة",
        "severity": "low",
        "patterns": [
            r"\bhistory\s+-c\b",
            r"\b(?:rm|shred)\b[^\n]*\.bash_history\b",
            r"(?:^|:|[;&|]\s*)\s*>\s*~?[^\n]*\.bash_history\b",
        ],
        "why": "محو التاريخ يحرمك من أثر ما نُفّذ على الجهاز؛ يُستخدم لإخفاء الخطوات السابقة.",
        "action": "راجع سجل Falco/journalctl للفترة نفسها لتعويض ما مُحي.",
    },
    {
        "id": "temp_exec",
        "title": "تنفيذ من مسار مؤقت (/tmp أو /dev/shm)",
        "severity": "medium",
        "patterns": [
            r"(?:^|[\s'\"=(])(?:/tmp|/dev/shm|/var/tmp)/[^\s'\"]+\.(?:sh|py|pl|elf|bin)\b",
            r"^[-dl][rwxsStT-]{2}x[rwxsStT-]{2}x[rwxsStT-]{2}x[rwxsStT-]\s+[^\n]*\s(?:/tmp|/dev/shm|/var/tmp)/",
        ],
        "why": "المسارات المؤقتة تُمحى مع إعادة التشغيل، لذلك يستخدمها المهاجم لملفات لا تُلاحظ.",
        "action": "افحص الملف بـ YARA-X واحفظ بصمته (sha256sum) قبل حذفه، وتتبّع العملية التي أنشأته.",
    },
    {
        "id": "listen_public",
        "title": "منفذ يستمع على كل الواجهات (0.0.0.0)",
        "severity": "medium",
        "patterns": [
            r"(?:\[::\]|0\.0\.0\.0|\*):\d{1,5}\b",
            r"(?:^|\s):::\d{1,5}\b",
            r"\b0\.0\.0\.0:\d{1,5}\b[^\n]*\bLISTEN\b",
            r"\bLISTEN\b[^\n]*\b0\.0\.0\.0:\d{1,5}\b",
            r"\b0\.0\.0\.0:\d{1,5}\b",
        ],
        "why": "خدمة تستمع على كل الواجهات قد تكون مقصودة (مثل sshd) أو خلفية فتحها برنامج غير متوقع.",
        "action": "طابق المنفذ مع العملية المالكة (ss -tulpn): إن لم تعرفها فأوقفها.",
    },
    {
        "id": "suid",
        "title": "ملف SUID (صلاحيات رفع)",
        "severity": "medium",
        "patterns": [
            r"-rwsr-[xs]r-[xs]",
            r"\bSUID\b",
        ],
        "why": "ملفات SUID تمنح صلاحيات المستخدم الجذر؛ وجودها في /tmp أو مسار مستخدم مؤشر تصعيد صلاحيات.",
        "action": "تحقق من مالك الملف ومساره؛ أي SUID خارج مسارات النظام يجب فحصه وإزالته.",
    },
    {
        "id": "aide_diff",
        "title": "تقرير AIDE يذكر اختلافات في ملفات النظام",
        "severity": "medium",
        "patterns": [
            r"found\s+differences",
            r"^(?:[fdlpsbc]\s*[+=\-<>].*?:\s+\S|(?:added|removed|changed):\s*\S)",
        ],
        "why": "AIDE يقارن سلامة الملفات مع قاعدة مرجعية؛ أي تغيّر غير متوقع قد يكون تثبيتاً خفياً.",
        "action": "راجع الملفات المتغيّرة واحداً واحداً؛ إن كانت من تحديث حزم شرعي فأعد بناء القاعدة.",
    },
    {
        "id": "root_context",
        "title": "سياق صلاحيات الجذر",
        "severity": "low",
        "patterns": [
            r"\buid=0\(root\)",
            r"^root\s+\d+\s+\d+\s+",
            r"^\s*\d+\s+\d+\s+root\s+",
            r"^Uid:\s+0\s+0\s+0\s+0\b",
            r'"(?:uid|euid)"\s*:\s*"?0\b',
            r'"username"\s*:\s*"root"',
        ],
        "why": "أوامر تعمل بصلاحيات الجذر تكون أخطر إن كانت غير متوقعة؛ قراءتها في السياق تساعدك على التقييم.",
        "action": "قارن الأمر بأوامرك المعتادة (sudo)؛ أي أمر بصلاحيات الجذر لا تعرفه يستوجب تحقيقاً.",
    },
]

_PID_RE = re.compile(r"\bpid[=:\s]+(\d{1,7})\b", re.I)
_ESTAB_RE = re.compile(r"\bESTAB\b")
_IP_RE = re.compile(r"(?<![\d.])(?:\d{1,3}\.){3}\d{1,3}(?![\d.])")
_IPV6_CANDIDATE = re.compile(r"(?<![0-9A-Fa-f:])[0-9A-Fa-f:]{2,39}(?![0-9A-Fa-f:])")
_JSON_OBJ = re.compile(r"\{[^{}]*\}", re.S)
_TEMP_PATH = re.compile(r"(?:^|[\s'\"=(])(?:/tmp|/dev/shm|/var/tmp)/")

_VERDICT = {
    "malicious": "خطر — مؤشرات اختراق",
    "suspicious": "مشبوه — يحتاج تحقيقاً",
    "review": "يحتاج مراجعة",
    "clean": "لا مؤشرات واضحة",
}


# Findings that are not pattern rules in RULES (derived from facts/ESTAB lines).
_EXTRA_AR: dict[str, dict[str, str]] = {
    "external_conn": {
        "title": "اتصال قائم (ESTAB) بعنوان خارجي",
        "why": "اتصال مفتوح إلى عنوان عام؛ قد يكون متصفحك أو أداة معتادة، أو اتصال C2 خفي.",
        "action": "طابق العنوان والمنفذ مع العملية المالكة (ss -tnp) وتأكد أنه اتصال تتوقعه.",
    },
    "osquery_process": {
        "title": "بطاقة عملية من osquery (وقائع مستخرجة)",
        "why": "هذه الحقول (المستخدم، الوالد، المجلد، سطر الأمر) قُرئت من JSON الخاص بـosquery وتُقيَّم بها القواعد بدل التخمين من النص الحر.",
        "action": "قارن سطر الأمر والوالد والمجلد بما تعرفه؛ أي عنصر لا تعرفه يستوجب فحصاً أعمق بالأوامر أدناه.",
    },
}


def _rule_text(rule_id: str, lang: str, rule: dict[str, Any] | None = None) -> dict[str, str]:
    """Localized {title, why, action} for a rule; English falls back to Arabic."""
    if lang == "en":
        en = analyzer_en.RULES.get(rule_id)
        if en:
            return {"title": en["title"], "why": en["why"], "action": en["action"]}
    if rule is not None:
        return {"title": rule["title"], "why": rule["why"], "action": rule["action"]}
    if rule_id in _EXTRA_AR:
        return dict(_EXTRA_AR[rule_id])
    rule = next(r for r in RULES if r["id"] == rule_id)
    return {"title": rule["title"], "why": rule["why"], "action": rule["action"]}


def _evidence(lines: list[str], patterns: list[re.Pattern[str]]) -> list[str]:
    out: list[str] = []
    for raw in lines:
        ln = raw.strip()
        if not ln:
            continue
        if any(p.search(ln) for p in patterns):
            if ln[: _SNIPPET] not in out:
                out.append(ln[:_SNIPPET])
            if len(out) >= _MAX_EVIDENCE:
                break
    return out


_NON_PUBLIC = tuple(ipaddress.IPv4Network(n) for n in (
    "0.0.0.0/8", "10.0.0.0/8", "100.64.0.0/10", "127.0.0.0/8", "169.254.0.0/16",
    "172.16.0.0/12", "192.168.0.0/16", "224.0.0.0/4", "240.0.0.0/4",
))


def _is_public(ip: str) -> bool:
    try:
        addr = ipaddress.IPv4Address(ip)
    except ValueError:
        return False
    return not any(addr in net for net in _NON_PUBLIC)


def _public_ipv6(text: str) -> list[str]:
    """Public IPv6 addresses validated by ipaddress (times/MACs fail to parse)."""
    seen: list[str] = []
    for cand in _IPV6_CANDIDATE.findall(text):
        if cand.count(":") < 2:
            continue
        try:
            addr = ipaddress.IPv6Address(cand)
        except ValueError:
            continue
        if addr.is_global and str(addr) not in seen:
            seen.append(str(addr))
    return seen[:3]


def _external_ips(text: str) -> list[str]:
    seen: list[str] = []
    for ip in _IP_RE.findall(text):
        if _is_public(ip) and ip not in seen:
            seen.append(ip)
    return seen[:3]


def _external_targets(text: str) -> list[str]:
    out = _external_ips(text)
    for ip in _public_ipv6(text):
        if ip not in out:
            out.append(ip)
    return out[:3]


def _extract_pids(text: str) -> list[str]:
    seen: list[str] = []
    for pid in _PID_RE.findall(text):
        if pid not in seen:
            seen.append(pid)
    return seen[:3]


def _process_facts(text: str) -> list[dict[str, Any]]:
    """Read osquery `processes` rows from pasted JSON so rules work on fields, not guesses."""
    out: list[dict[str, Any]] = []
    seen: set[str] = set()
    for m in _JSON_OBJ.finditer(text):
        chunk = m.group(0)
        if '"pid"' not in chunk:
            continue
        try:
            row = json.loads(chunk)
        except ValueError:
            continue
        if not isinstance(row, dict):
            continue
        pid = str(row.get("pid", "")).strip()
        if not re.fullmatch(r"\d{1,7}", pid) or pid in seen:
            continue
        seen.add(pid)
        uid = str(row.get("uid", "") or "")
        euid = str(row.get("euid", "") or "")
        user = str(row.get("username", "") or "")
        out.append({
            "pid": pid,
            "parent": str(row.get("parent", "") or ""),
            "name": str(row.get("name", "") or ""),
            "path": str(row.get("path", "") or ""),
            "cmdline": str(row.get("cmdline", "") or ""),
            "user": user,
            "uid": uid,
            "euid": euid,
            "cwd": str(row.get("cwd", "") or ""),
            "is_root": uid == "0" or euid == "0" or user == "root",
        })
    return out[:5]


def _commands(
    findings: list[dict[str, Any]], text: str, facts: list[dict[str, Any]] | None = None, lang: str = "ar",
) -> list[dict[str, str | bool]]:
    ids = {f["id"] for f in findings}
    real = [f for f in findings if f["severity"] != "info"]
    cmds: list[dict[str, Any]] = []

    def L(ar: str, en: str) -> str:
        return en if lang == "en" else ar

    def add(label: str, cmd: str, danger: bool = False) -> None:
        if any(c["cmd"] == cmd for c in cmds):
            return
        cmds.append({"label": label, "cmd": cmd, "danger": bool(danger) or command_is_dangerous(cmd)})

    if not findings:
        return cmds

    pids = _extract_pids(text)
    for f in facts or []:
        if f["pid"] not in pids:
            pids.append(f["pid"])
    for pid in pids[:3]:
        add(L(f"تفاصيل العملية {pid}", f"Process details {pid}"), f"ps -o pid,ppid,user,etime,cmd -p {pid}")
        add(L(f"اتصالات العملية {pid}", f"Process connections {pid}"), f"sudo ss -tunap | grep -w {pid}")
        if real:
            add(L(f"إنهاء العملية {pid} (تحقّق أولاً)", f"Kill process {pid} (verify first)"), f"kill -9 {pid}", danger=True)

    if ids & {"reverse_shell", "obfuscated_exec", "download_exec", "decode_exec"}:
        add(L("كل الاتصالات القائمة", "All current connections"), "sudo ss -tunp | grep -E 'ESTAB|LISTEN'")
        add(L("آخر أحداث Falco", "Latest Falco events"), "sudo journalctl -u falco-modern-bpf -n 40 --no-pager")
    if "persistence" in ids:
        add(L("مهام cron للمستخدم", "User cron jobs"), "crontab -l")
        add(L("مهام cron للنظام", "System cron jobs"), "sudo cat /etc/crontab")
        add(L("مؤقّتات systemd", "systemd timers"), "systemctl list-timers --all")
        add(L("مفاتيح SSH المصرّح بها", "Authorized SSH keys"), "cat ~/.ssh/authorized_keys")
    if "user_change" in ids:
        add(L("آخر حسابات النظام", "Latest system accounts"), "getent passwd | tail -n 10")
        add(L("قواعد sudo", "sudo rules"), "sudo cat /etc/sudoers")
    if "firewall_defense_disable" in ids:
        add(L("قواعد الجدار الحالية", "Current firewall rules"), "sudo nft list ruleset")
        add(L("حالة خدمات الرصد", "Monitoring services status"), "defense-panel status")
    if "temp_exec" in ids or "chmod_temp_exec" in ids:
        add(L("قائمة الملفات المؤقتة", "Temp files listing"), "ls -la /tmp /dev/shm")
    if "listen_public" in ids:
        add(L("المنافذ المستمعة وعملياتها", "Listening ports and their processes"), "sudo ss -tulpn")
    if "suid" in ids:
        add(L("ملفات SUID في المسارات المؤقتة", "SUID files in temp paths"), "sudo find /tmp /dev/shm -perm -4000 -type f")
    if "memfd_exec" in ids or "kernel_module" in ids:
        add(L("الوحدات المحمّلة", "Loaded modules"), "lsmod")
    if "external_conn" in ids:
        add(L("الاتصالات القائمة مع العملية المالكة", "Established connections with owning process"), "sudo ss -tnp state established")
    if "aide_diff" in ids:
        add(L("أحدث تقرير AIDE", "Latest AIDE report"), "sudo cat /var/log/defense-panel/aide/latest.txt")
        add(L("إعادة فحص سلامة الملفات", "Re-scan file integrity"), "sudo aide --check")

    for ip in _external_targets(text):
        add(L(f"مسار الحزم إلى {ip}", f"Route to {ip}"), f"ip route get {ip}")
    return cmds


def _verdict(findings: list[dict[str, Any]]) -> tuple[str, str]:
    real = [f for f in findings if f["severity"] != "info"]
    if not real:
        return "clean", "info"
    risk = max((f["severity"] for f in real), key=lambda s: _SEVERITY_RANK.get(s, 0))
    if risk == "critical":
        return "malicious", risk
    if risk == "high":
        return "suspicious", risk
    return "review", risk


def _summary(
    verdict: str, findings: list[dict[str, Any]], text: str, facts: list[dict[str, Any]], lang: str = "ar",
) -> str:
    en = lang == "en"
    if verdict == "clean":
        if facts:
            if en:
                names = ", ".join(f"{f['name'] or 'process'} ({f['pid']})" for f in facts[:3])
                return (
                    f"The analyzer read an osquery process card: {names} — and none of its fields matched a known rule indicator. "
                    "This does not mean the machine is clean — check context and timing."
                )
            names = "، ".join(f"{f['name'] or 'عملية'} ({f['pid']})" for f in facts[:3])
            return (
                f"قرأ المحلّل بطاقة عملية من osquery: {names} — ولم تطابق حقولها أي مؤشر معروف في القواعد. "
                "هذا لا يعني السلامة الكاملة — راجع السياق والوقت."
            )
        if en:
            return "The output did not match any known indicator in the analyzer rules. This does not mean the machine is clean — check context and timing."
        return "لم تُطابق المخرجات أي مؤشر معروف في قواعد المحلّل. هذا لا يعني السلامة الكاملة — راجع السياق والوقت."
    real = [f for f in findings if f["severity"] != "info"]
    titles = (", " if en else "، ").join(f["title"] for f in real[:4])
    n_lines = len([ln for ln in text.splitlines() if ln.strip()])
    if en:
        return f"Detected {len(real)} indicators across {n_lines} lines: {titles}."
    return f"رُصدت {len(real)} مؤشرات في {n_lines} سطراً: {titles}."


def _next_steps(verdict: str, lang: str = "ar") -> list[str]:
    if lang == "en":
        return list(analyzer_en.NEXT_STEPS.get(verdict) or analyzer_en.NEXT_STEPS["clean"])
    if verdict == "malicious":
        return [
            "نفّذ أوامر الفحص أعلاه ثم أنهِ العملية المشبوهة — لا تشارك الأسطر التي تحتوي بيانات حسّاسة.",
            "احفظ النص الذي حلّلته كدليل قبل أي تنظيف.",
            "ابحث في صفحة التنبيهات بعنوان IP أو pid لربط الحدث بمصادره.",
        ]
    if verdict == "suspicious":
        return [
            "تحقّق من العملية والوجهة عبر الأوامر أعلاه قبل أي إجراء.",
            "قارن التوقيت والأمر بنشاطك المعتاد.",
            "إن بقي غامضاً فاعرض الملف المشتبه به على فحص YARA-X من صفحة «فحص الملفات».",
        ]
    if verdict == "review":
        return [
            "راجع العناصر المذكورة أعلاه وتأكد أنها متوقعة في جهازك.",
            "إن لم تعرف منفذاً أو ملفاً فافحصه بالأوامر المقترحة.",
        ]
    return [
        "لا إجراء عاجلاً. إن كنت تشك في ملف فافحصه بـ YARA-X من صفحة «فحص الملفات».",
        "أعد تشغيل التحليل بعد أي تغيير في النشاط.",
    ]


def analyze(text: str, lang: str = "ar") -> dict[str, Any]:
    body = text[:MAX_TEXT]
    lines = body.splitlines()
    findings: list[dict[str, Any]] = []
    for rule in RULES:
        compiled = [re.compile(p, re.I | re.M) for p in rule["patterns"]]
        ev = _evidence(lines, compiled)
        if ev:
            txt = _rule_text(rule["id"], lang, rule)
            findings.append({
                "id": rule["id"], "title": txt["title"], "severity": rule["severity"],
                "evidence": ev, "why": txt["why"], "action": txt["action"],
            })
    ext_lines = [
        ln.strip()[: _SNIPPET] for ln in lines
        if _ESTAB_RE.search(ln) and (
            any(_is_public(ip) for ip in _IP_RE.findall(ln)) or bool(_public_ipv6(ln))
        )
    ]
    if ext_lines:
        txt = _rule_text("external_conn", lang)
        findings.append({
            "id": "external_conn",
            "title": txt["title"],
            "severity": "low",
            "evidence": list(dict.fromkeys(ext_lines))[: _MAX_EVIDENCE],
            "why": txt["why"],
            "action": txt["action"],
        })
    facts = _process_facts(body)
    if facts:
        if not any(f["id"] == "temp_exec" for f in findings):
            for f in facts:
                if any(_TEMP_PATH.search(v) for v in (f["path"], f["cwd"], f["cmdline"]) if v):
                    rule = next(r for r in RULES if r["id"] == "temp_exec")
                    txt = _rule_text("temp_exec", lang, rule)
                    findings.append({
                        "id": "temp_exec", "title": txt["title"], "severity": rule["severity"],
                        "evidence": [f"pid {f['pid']} · {f['name']} · {f['path'] or f['cwd'] or f['cmdline']}"[:_SNIPPET]],
                        "why": txt["why"], "action": txt["action"],
                    })
                    break
        if not any(f["id"] == "memfd_exec" for f in findings):
            for f in facts:
                joined = " ".join(v for v in (f["path"], f["cmdline"]) if v)
                if "memfd:" in joined or "(deleted)" in joined:
                    rule = next(r for r in RULES if r["id"] == "memfd_exec")
                    txt = _rule_text("memfd_exec", lang, rule)
                    findings.append({
                        "id": "memfd_exec", "title": txt["title"], "severity": rule["severity"],
                        "evidence": [f"pid {f['pid']} · {f['name']} · {joined}"[:_SNIPPET]],
                        "why": txt["why"], "action": txt["action"],
                    })
                    break
        root_f = next((x for x in findings if x["id"] == "root_context"), None)
        if root_f is not None:
            root_lines = [
                f"pid {f['pid']} · {f['name']} · {f['user'] or 'root'} · uid {f['uid']} euid {f['euid']} · {f['cmdline']}".strip()[:_SNIPPET]
                for f in facts if f["is_root"]
            ]
            if root_lines:
                root_f["evidence"] = root_lines[:_MAX_EVIDENCE]
        fact_lines: list[str] = []
        unknown_user = "unknown user" if lang == "en" else "مستخدم غير معروف"
        for f in facts[:3]:
            who = f"{f['user']} (uid {f['uid']})" if (f["user"] or f["uid"]) else unknown_user
            fact_lines.append(f"pid {f['pid']} · {f['name'] or '?'} · {who} · parent {f['parent'] or '?'} · cwd {f['cwd'] or '-'}")
            if f["cmdline"]:
                fact_lines.append(f"cmdline: {f['cmdline'][:_SNIPPET]}")
        txt = _rule_text("osquery_process", lang)
        findings.append({
            "id": "osquery_process",
            "title": txt["title"],
            "severity": "info",
            "evidence": fact_lines[: _MAX_EVIDENCE + 2],
            "why": txt["why"],
            "action": txt["action"],
        })
    findings.sort(key=lambda f: -_SEVERITY_RANK.get(f["severity"], 0))
    verdict, risk = _verdict(findings)
    verdict_label = analyzer_en.VERDICT[verdict] if lang == "en" else _VERDICT[verdict]
    return {
        "verdict": verdict,
        "verdict_label": verdict_label,
        "risk": risk,
        "summary": _summary(verdict, findings, body, facts, lang),
        "findings": findings,
        "process_facts": facts,
        "commands": _commands(findings, body, facts, lang),
        "next_steps": _next_steps(verdict, lang),
        "chars": len(text),
    }
