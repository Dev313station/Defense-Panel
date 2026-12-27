# لوحة الرصد والدفاع — Defense Panel

منصة محلية لرصد ودفاع جهاز Parrot OS الشخصي، بواجهة ثنائية اللغة: العربية (RTL، الافتراضية) والإنجليزية (LTR) مع زر تبديل داخل اللوحة يُحفظ في المتصفح.
تطوير ونشر: **Dev.station.313** · الإصدار **1.1.0** · المستودع: [Dev313station/Defense-Panel](https://github.com/Dev313station/Defense-Panel) · الترخيص: MIT
· [English README](README.md)

| الأداة | الدور | مصدر البيانات للوحة |
|---|---|---|
| Falco (modern eBPF) | رصد سلوكي للعمليات والملفات | `/var/log/defense-panel/falco/falco.json` |
| Suricata (IDS على `wlp3s0`) | توقيعات شبكة + ET Open | `/var/log/defense-panel/suricata/eve.json` |
| CrowdSec + bouncer nftables | حظر مصادر خبيثة | `cscli decisions list -o json` |
| OpenSnitch (daemon فقط) | مراقبة الاتصالات الصادرة | `/var/log/defense-panel/opensnitch/opensnitchd.log` |
| osquery | جرد الاتصالات الصادرة (`process_open_sockets`) | `osqueryi --json` |
| YARA-X (`yr`) | فحص ملفات/مجلدات عند الطلب | `/opt/defense-panel/yara-rules` |
| AIDE | سلامة ملفات النظام يومياً 03:15 | `/var/log/defense-panel/aide/latest.txt` |

USBGuard مستبعد بقرار المستخدم.

## المعمارية

- **Backend**: Python 3.13 + FastAPI + SQLite (stdlib) + PyYAML. خدمتان:
  - `defense-panel-collector` (root، مجمّع الأحداث وفحوصات التحصين كل 60 ثانية).
  - `defense-panel-api` على `127.0.0.1:8787` (يخدم JSON API + واجهة React المبنية)، محمي بتوكن في `/etc/defense-panel/token`.
  - `GET /api/health` يعيد `{ok, app, version, time}`.
- **Frontend**: React 18 + TS + Vite 6 + Tailwind v4 + ECharts + TanStack Query، ثنائي اللغة (زر التبديل أسفل الشريط الجانبي يُحفظ في `localStorage.dp_lang` ويبدّل `lang`/`dir` ويرسل `Accept-Language` للـAPI؛ العربية افتراضية واحتياطية للنصوص غير المترجمة)، سمة موحّدة (أسود بنقاط + ليموني `#c8f31d` + خطوط أحادية)، صفحات: نظرة عامة، التنبيهات (بطاقة شرح عربية + أوامر جاهزة للنسخ مع وسم «خطِر» لأوامر القتل/الإيقاف + تلميح أن الأوامر لحظة الحدث، وأوامر `journalctl` و`osqueryi` و`/proc/<pid>/{exe,environ,maps}` و`lsof` و`pstree` و`sha256sum` وبطاقات الاستمرارية)، المصادر، التحصين، الخدمات، التحديثات (حالة حزم أدوات اللوحة + إصدار اللوحة نفسه)، المحلّل (لصق مخرجات فحص → حكم وتوصية وأوامر)، فحص الملفات، الدليل. وفي صفحة التنبيهات زرّا **تصدير JSON/CSV** (يحترمان الفلاتر الحالية) وزر **تأكيد الكل** (بتأكيد صريح، يعلّم المفتوحة المطابقة للفلاتر).
- **المحلّل**: `POST /api/analyze` بقواعد حتمية فقط (صدفة عكسية، تنفيذ مُبهم، تنزيل ثم تنفيذ، فك ترميز ثم تنفيذ، استمرارية، تغيير مستخدمين/sudo، تعطيل جدار أو أداة رصد، قراءة ملفات اعتماد، تنفيذ من الذاكرة/memfd، هروب حاوية، وحدة نواة، محو التاريخ، `/tmp` و`/dev/shm`، منافذ `0.0.0.0`، SUID، AIDE، اتصالات ESTAB خارجية عبر IPv4 و**IPv6 العامة**) — بلا نموذج ولا شبكة؛ يقرأ أيضاً بطاقات osquery JSON فيستخرج حقول العملية (المستخدم/uid، الأب، cwd، cmdline) ويعرضها كوقائع بدل التخمين ويبني عليها `root_context`/`temp_exec`/`memfd_exec`؛ حد 20000 حرف ونص فارغ → 422.
- **إشعارات مكتبية**: أحداث `high`/`critical` الجديدة ترسل إشعار سطح مكتب للمستخدم (مع تبريد 30 ثانية ومنع تكرار 6 ساعات لكل بصمة حدث؛ تعطيل بـ`DP_NOTIFY_DISABLE=1`)، وتُحدَّث `last_event_ts` لكل مصدر.
- **الأمان والصلابة**: رؤوس CSP و`X-Frame-Options` و`nosniff` و`Referrer-Policy` على كل الردود؛ `POST /api/scan` يحلّ الروابط الرمزية ويرفض ما يشير إلى `/` أو `/proc` أو `/sys` أو `/dev`؛ `GET /api/events/export?format=json|csv` (بحد 5000 صف، CSV محمي من حقن صيغ الجداول)؛ `POST /api/events/ack-all` (يعلّم المفتوحة المطابقة للفلاتر).
- **حالة الحزم**: `GET /api/updates` يقرأ `/var/lib/defense-panel/updates.json` ويعيد الأدوات مع المثبّت/المتاح وحالة التحديث (قراءة فقط، لا يشغّل apt) plus حالة إصدار اللوحة (`panel`).
- **عدّاد «خطير + حرج»**: يعرض غير المُعالجة خلال آخر 7 أيام فقط (`open_severities` في `/api/overview`)؛ الرابط `?min_severity=high&ack=0` يفتح غير المُعالجة كلها (بلا حد زمني) فقد يزيد عن العدّاد إن كانت هناك تنبيهات أقدم من 7 أيام.
- **الخدمات**: صفحة «الخدمات» تعرض الحالة الحقيقية من `systemctl` لكل وحدة (falco، osqueryd، crowdsec، bouncer، suricata، opensnitch + وحدتا اللوحة) مع أزرار تشغيل/إيقاف/إعادة تشغيل عبر `POST /api/services/<id>/<action>` (قائمة بيضاء ثابتة، لا يصل أي إدخال إلى سطر الأوامر).
- **التخزين**: `/var/lib/defense-panel/panel.db` (جدول `events` مع بصمة فريدة `fp` تمنع التكرار + حالة المصادر + التحصين)، و`/var/lib/defense-panel/updates.json` (ملخّص آخر فحص تحديثات).

## تطوير وتحديث اللوحة

- رابط المستودع ظاهر أسفل الشريط الجانبي مع رقم الإصدار المثبّت.
- يفحص الفحص اليومي (و`GET /api/updates`) آخر إصدار releases في مستودع GitHub **قراءة فقط** (`api.github.com/repos/Dev313station/Defense-Panel/releases/latest`) عبر `curl`؛ لا يُرسل أي بيانات جهاز. يمكن تعطيله بـ`DP_PANEL_UPDATE_CHECK=0`.
- عند وجود إصدار أحدث: شارة برتقالية في الشريط الجانبي والهيدر («تحديث اللوحة متاح: vX.Y.Z») + بطاقة في صفحة «التحديثات» تعرض المثبّت/الأحدث/رابط صفحة الإصدار/خطوات التحديث + حدث `updates:panel_available` (منع تكرار ببصمة الإصدار) + بطاقة شرح `updates.panel_available` في `ar.yaml`.
- التحديث يدوي دائماً: `git pull` داخل مجلد اللوحة ثم `sudo bash install/install.sh --phase 70` ثم `80` ثم `90`.

## التطوير المحلي

```bash
cd backend
python3 -m venv .venv && .venv/bin/pip install -r requirements.txt
.venv/bin/python -m pytest -q

cd ../frontend
npm install
npm run build
```

اختبار دخاني للواجهة+API بدون sudo: `bash install/smoke_local.sh`.

## التنصيب (يحتاج sudo — يشغّله المستخدم)

```bash
bash install/00-preflight.sh                      # فحص أولي بدون sudo
sudo bash install/install.sh --phase 10           # Falco
sudo bash install/install.sh --phase 20           # osquery
sudo bash install/install.sh --phase 30           # CrowdSec + bouncer
sudo bash install/install.sh --phase 40           # Suricata
sudo bash install/install.sh --phase 50           # OpenSnitch
sudo bash install/install.sh --phase 60           # YARA-X + AIDE
sudo bash install/install.sh --phase 70           # backend + venv + token + collector
sudo bash install/install.sh --phase 80           # واجهة مبنية + API + CLI وأيقونة KDE
sudo bash install/install.sh --phase 85           # مراقبة التحديثات اليومية (تنبيه فقط)
sudo bash install/install.sh --phase 90           # تحقق شامل حيّ
# أو الكل: sudo bash install/install.sh --all
```

- التوكن: `sudo cat /etc/defense-panel/token` ثم افتح `http://127.0.0.1:8787`.
- كل مرحلة تُسجّل ما أضافته في `install/manifests/<phase>.manifest`.
- بعد أي تحديث للكود أو الواجهة تُعاد المرحلتان 70 و80 (تستخدمان `systemctl restart` دائماً حتى لا تبقى الوحدة على الكود القديم في الذاكرة).

## CLI وأيقونة سطح المكتب (Phase 80)

```bash
defense-panel open            # يفتح http://127.0.0.1:8787 في المتصفح
defense-panel status          # حالة وحدات اللوحة + API + أدوات الرصد + ملخّص التحديثات
sudo defense-panel restart    # إعادة تشغيل defense-panel-collector و defense-panel-api
defense-panel logs            # آخر 60 سطراً من journal الوحدتين
sudo defense-panel update-check   # تشغيل فحص التحديثات الآن
```

وتُثبَّت أيقونة قائمة KDE باسم «لوحة الرصد والدفاع» في `~/.local/share/applications/defense-panel.desktop`.

## مراقبة التحديثات (Phase 85 — تنبيه فقط)

- المؤقّت `defense-panel-updates.timer` يشغّل `defense-panel-updates.service` **يومياً 09:00** (`Persistent=true` لتعويض إن كان الجهاز مطفأً).
- الفحص لا يرقّي ولا يضع أي حزمة على `apt-mark hold`: ينفّذ `apt-get update` ثم يقرأ `apt list --upgradable` ويقبل **حزم أدوات اللوحة فقط** (falco، osquery، crowdsec، crowdsec-firewall-bouncer(-nftables)، suricata، opensnitch، aide) + آخر إصدار YARA-X من GitHub + آخر إصدار للوحة نفسها من GitHub.
- عند توفّر تحديث: حدث في اللوحة بمصدر «التحديثات» (`updates:available`) + إشعار سطح مكتب مرة واحدة لكل حدث جديد.
- عند توفّر إصدار أحدث للوحة: حدث `updates:panel_available` + شارة داخل اللوحة.
- عند تغيّر إصدار مثبّت منذ آخر فحص: حدث `updates:version_changed` يذكّرك بإعادة تطبيق الترقيع (`--phase 70`, `--phase 80`, ثم `--phase 90`).
- عند فشل الفحص: `state=degraded` في `updates.json` + حدث `updates:check_failed` مرة واحدة يومياً.
- الخطوات الكاملة للترقية الآمنة أداةً بأداة: دليل «التحديثات الآمنة» في اللوحة أو `backend/guides/08-updates.md`.

### متطلبات جهاز جديد

الحزمة تحتوي كل شيفرة المشروع + الواجهة المبنية (`frontend/dist`) فلا حاجة إلى `npm` على الجهاز الهدف، لكن الأدوات الأمنية نفسها تُنصَّب من مستودعاتها، لذا يلزم:

- Parrot OS / Debian 13 (trixie) x86_64 مع systemd واتصال إنترنت أثناء التنصيب.
- `sudo` وحساب مستخدم عادي (يُضاف تلقائياً لمجموعة `seclog`).
- الحزم الأساسية تُنصَّب تلقائياً بواسطة السكربتات: Falco، osquery، CrowdSec + bouncer، Suricata، OpenSnitch، YARA-X (`yr`)، AIDE، `python3-venv`.
- أسماء بطاقة الشبكة تُكتشف تلقائياً (`IFACE=wlan0 sudo bash install/install.sh --phase 40` لتجاوزها).
- ملاحظة: التنصيب ليس أوفلاين بالكامل؛ يحتاج الإنترنت لجلب حزم apt وقواعد ET Open وقواعد YARA.

## التحزيم

```bash
make bundle        # dist/defense-panel-<date>-<sha>.tar.gz + .sha256 (تضمّن frontend/dist)
make test          # 141 اختبار pytest
make lint-sh       # bash -n لكل سكربتات install/
make lint-i18n     # فحص قاموس الترجمة وعدم وجود نص عربي خارج t()
make verify        # lint-sh + lint-i18n + test + bundle
```

على الجهاز الجديد:

```bash
sha256sum -c defense-panel-*.tar.gz.sha256
tar -xzf defense-panel-*.tar.gz && cd defense-panel-*
bash install/00-preflight.sh
sudo bash install/install.sh --all
```

## حالة التحقق

آخر تشغيل حيّ لـ`90-verify.sh`: **49 PASS / 0 FAIL** (2026-12-27) — الخدمات، الملفات، API، اختبارات Falco/Suricata/YARA الحيّة، cscli، osquery، حالة اللوحة، ومؤقّت التحديثات.

## الإلغاء

```bash
sudo bash install/uninstall.sh            # يوقف الخدمات ويحذف الملفات والحزم المضافة
KEEP_PKGS=1 sudo bash install/uninstall.sh   # يبقي الحزم المثبتة بـapt
```

## الترخيص

[MIT](LICENSE) © 2026 Dev313station
