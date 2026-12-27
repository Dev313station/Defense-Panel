import { createContext, createElement, useContext, useEffect, useMemo, useState, type ReactNode } from 'react'

export type Lang = 'ar' | 'en'

const STORAGE_KEY = 'dp_lang'

export const APP_NAME_KEY = 'لوحة الرصد والدفاع'
export const LANG_TOGGLE: Record<Lang, string> = { ar: 'English', en: 'العربية' }

/** English dictionary keyed by the Arabic source text; {var} placeholders are interpolated. */
const EN: Record<string, string> = {
  // Shared / app
  'لوحة الرصد والدفاع': "Defense Panel",
  'جارٍ التحميل…': "Loading…",
  'جارٍ التحقق من الجلسة…': "Verifying session…",
  'خطأ': "Error",
  'خطأ {status}': "Error {status}",
  'انتهت الجلسة أو التوكن غير صحيح': "Session expired or invalid token",
  'تطوير ونشر': "Built & published by",
  'تبديل اللغة': "Switch language",

  // Labels
  'حرج': "Critical",
  'عالي': "High",
  'متوسط': "Medium",
  'منخفض': "Low",
  'معلومات': "Info",
  'مرتفع': "High",
  'التحديثات': "Updates",
  'قبل {n} ثانية': "{n}s ago",
  'قبل {n} دقيقة': "{n}m ago",
  'قبل {n} ساعة': "{n}h ago",
  'قبل {n} يوم': "{n}d ago",
  '{n} ثانية': "{n}s",
  '{n} دقيقة': "{n}m",
  '{n} ساعة': "{n}h",
  '{n} يوم': "{n}d",

  // Badges
  'يعمل': "Running",
  'متدهور': "Degraded",
  'متوقف': "Stopped",
  'سليم': "OK",
  'تحذير': "Warning",
  'فشل': "Failed",

  // Commands
  'نسخ': "Copy",
  'نُسخ إلى الحافظة': "Copied to clipboard",
  'نسخ الأمر': "Copy command",
  'نُسخ': "Copied",
  'أوامر جاهزة': "Ready-to-run commands",
  '— انسخ ونفّذ في طرفيتك بنفسك': "— copy and run in your own terminal",
  'خطِر — نفّذها بنفسك': "Risky — run it yourself",

  // InsightCard
  'بُنيت هذه الأوامر لحظة رصد الحدث: اتصال قصير العمر قد لا يظهر في ss لاحقاً (grep الفارغ طبيعي ولا يعني خطأً). أمر journalctl يعرض آخر 200 سطر من سجل خدمة Falco ويصفّيها برقم الـpid (كل ما سجّلته Falco عن هذه العملية بصيغة JSON كاملة؛ إن كان الحدث من osquery فقط فسيكون فارغاً — سجل Falco يخص تنبيهات Falco)، وأمر osqueryi يجلب بطاقة العملية الدقيقة (المستخدم/uid، الأب، المجلد، سطر الأمر الكامل). انسخ مخرجات أي أمر وألصقها في صفحة «المحلّل» للحصول على حكم أدق.':
    "These commands were built at the moment the event was detected: a short-lived connection may not appear in ss later (an empty grep is normal, not an error). The journalctl command shows the last 200 lines of the Falco service log filtered by pid (everything Falco logged about this process as full JSON; if the event came from osquery only it will be empty — the Falco log is for Falco alerts), and osqueryi fetches the exact process card (user/uid, parent, cwd, full command line). Copy the output of any command and paste it into the Analyzer page for a more accurate verdict.",
  'لا يوجد شرح مضبوط لهذا التنبيه بعد.': "No curated explanation for this alert yet.",
  'احتمال إنذار كاذب: {fp}': "False-positive likelihood: {fp}",
  'ما حدث:': "What happened:",
  'لماذا يهم:': "Why it matters:",
  'ماذا تفعل:': "What to do:",
  'ماذا تفعل': "What to do",
  'احتمال كونه نشاطاً طبيعياً مرتفع: لا تتجاهل التنبيه دون التحقق من العملية والوقت.': "High chance this is normal activity: do not ignore the alert without verifying the process and timing.",

  // Layout / navigation
  'نظرة عامة': "Overview",
  'درجة الوضع وآخر الأحداث': "Posture score and latest events",
  'التنبيهات': "Alerts",
  'كل التنبيهات الموحّدة مع الشرح': "All unified alerts with explanations",
  'المصادر': "Sources",
  'حالة الأدوات الست': "Status of the monitoring tools",
  'التحصين': "Posture",
  'فحوصات الجهاز والخدمات': "Host and service checks",
  'الخدمات': "Services",
  'حالة الخدمات الحقيقية والتحكم بها': "Real service status and control",
  'حالة حزم أدوات اللوحة والتحديثات المتاحة': "Panel tool packages and available updates",
  'المحلّل': "Analyzer",
  'الصق نتائج فحص واحصل على حكم وتوصية وأوامر': "Paste scan output for a verdict, guidance, and commands",
  'فحص الملفات': "File scan",
  'YARA-X على أي مسار': "YARA-X on any path",
  'الدليل': "Guide",
  'شرح كامل لكل تنبيه وأداة': "Full explanation of every alert and tool",
  'المستودع على GitHub': "Repository on GitHub",
  'تحديث اللوحة متاح: v{latest}': "Panel update available: v{latest}",
  'تحديث اللوحة: v{latest}': "Panel update: v{latest}",
  'يعمل محلياً فقط': "Runs locally only",
  'لا يخرج أي شيء من جهازك. العنوان 127.0.0.1:8787.': "Nothing leaves your machine. Address 127.0.0.1:8787.",
  'خروج وإزالة التوكن المحلي': "Sign out and clear local token",
  'تحديث تلقائي': "Auto refresh",

  // Login
  'أدخل التوكن': "Enter the token",
  'التوكن غير صحيح. اقرأه على الجهاز: sudo cat /etc/defense-panel/token': "Invalid token. Read it on the host: sudo cat /etc/defense-panel/token",
  'تعذّر الاتصال بالخدمة المحلية (هل defense-panel-api يعمل؟)': "Could not reach the local service (is defense-panel-api running?)",
  'الوصول محلي ومحمي بتوكن': "Local access, protected by a token",
  'توكن الوصول': "Access token",
  'دخول': "Sign in",
  'تجد التوكن في': "The token is in",
  'اطلبه بأمر:': "Get it with:",

  // Overview
  'كل التنبيهات': "All alerts",
  'خطير/حرج': "High/Critical",
  'تعذّر جلب البيانات': "Could not fetch data",
  'درجة الوضع الأمني': "Security posture score",
  'تحصين الأدوات: {posture}، خصم: {penalty}، تنبيهات خطيرة غير معالجة (24س): {open}': "Tool posture: {posture}, penalty: {penalty}, unhandled high alerts (24h): {open}",
  'تنبيهات 7 أيام': "Alerts (7 days)",
  'كل الأحداث المطابقة': "All matching events",
  'خطير + حرج (غير مُعالج)': "High + Critical (unhandled)",
  'اضغط لعرضها': "Click to view",
  'حماية CrowdSec': "CrowdSec protection",
  'قرارات الحظر الحالية': "Current ban decisions",
  'مصادر تعمل': "Sources running",
  'من كل المصادر': "Out of all sources",
  'آخر تحديث: {rel}': "Last update: {rel}",
  'حزم الأدوات: {installed}/{total} مثبّت': "Tool packages: {installed}/{total} installed",
  '{n} تحديث متاح': "{n} update(s) available",
  'لا تحديثات متاحة': "No updates available",
  'حالة الحزم والتحديثات': "Package and update status",
  'الأرقام أعلاه هي عدّاد تنبيهات الأدوات.': "The numbers above are the tools' alert counter.",
  'لا يعني مخترقاً بالضرورة — افتح «التنبيهات» وستجد لكل تنبيه بطاقة شرح: ما حدث، لماذا يهم، وماذا تفعل.': "does not necessarily mean you are compromised — open Alerts and every alert has an explanation card: what happened, why it matters, and what to do.",
  'وضع خطر — ابدأ من هنا': "Danger state — start here",
  'يحتاج انتباهاً — ابدأ من هنا': "Needs attention — start here",
  'الدرجة {score} ({label}) · تنبيهات خطيرة/حرجة غير مُعالجة (24س): {open}': "Score {score} ({label}) · unhandled high/critical alerts (24h): {open}",
  ' · فحوصات تحصين فاشلة: {n}': " · failed posture checks: {n}",
  'التنبيهات الخطيرة غير المُعالجة ←': "Unhandled high alerts →",
  'فحوصات فاشلة ←': "Failed checks →",
  'حالة الحزم ←': "Package status →",
  'حالة الخدمات ←': "Service status →",
  'التفاصيل ←': "Details →",
  'كل التنبيهات ←': "All alerts →",
  'النشاط خلال 24 ساعة': "Activity over 24 hours",
  'كل ساعة: الخط الليموني = كل التنبيهات، الأعمدة الوردية = الحرجة/الخطيرة': "Per hour: lime line = all alerts, pink bars = critical/high",
  'حالة المصادر': "Source status",
  'كل أداة تراقب جانباً مختلفاً؛ إن توقف مصدر فستفقد رؤيته': "Each tool watches a different angle; if a source stops you lose that visibility",
  'لم تُستطلع المصادر بعد — شغّل خدمة التجميع (defense-panel-collector).': "Sources have not been polled yet — start the collector service (defense-panel-collector).",
  'آخر التنبيهات': "Latest alerts",
  'أحدث 8 أحداث موحّدة من كل الأدوات': "The 8 most recent unified events from all tools",
  'لا تنبيهات بعد. إن كانت الأدوات تعمل فهذا هدوء، وإن توقّف مصدر فسترى ذلك في «المصادر».': "No alerts yet. If the tools are running this is calm; if a source stops you will see it in Sources.",
  'كيف تقرأ هذه الصفحة؟': "How to read this page",
  'ثلاث قواعد سريعة تحوّل الأرقام إلى قرار': "Three quick rules to turn numbers into decisions",
  '1) درجة الوضع': "1) Posture score",
  'تبدأ من تحصين الأدوات (الخدمات التي تعمل كنسبة) وتُخصم 4 لكل تنبيه خطير/حرج غير مُعالج خلال 24 ساعة. عالج التنبيهات لترتفع الدرجة.': "It starts from tool posture (the share of services running) and subtracts 4 for each unhandled high/critical alert in 24 hours. Handle alerts to raise the score.",
  '2) الألوان': "2) Colors",
  'حرج (أحمر داكن) = تصرّف فوراً. عالي = تحقيق سريع. متوسط = راجع. منخفض/معلومات = سياق.': "Critical (dark red) = act immediately. High = investigate soon. Medium = review. Low/Info = context.",
  '3) الشرح': "3) Explanation",
  'لكل تنبيه بطاقة «ما حدث / لماذا يهم / ماذا تفعل» مع احتمال الإنذار الكاذب. اقرأها قبل التصرّف.': "Every alert has a What happened / Why it matters / What to do card with the false-positive likelihood. Read it before acting.",

  // Events
  'سيتم تعليم كل التنبيهات المفتوحة التي تطابق الفلاتر الحالية كمُعالجة. هل تريد المتابعة؟': "All open alerts matching the current filters will be marked handled. Continue?",
  'تعذّر تحديث التنبيهات': "Could not update alerts",
  'تم تعليم {n} تنبيه كمُعالج': "Marked {n} alert(s) as handled",
  'تعذّر التصدير': "Export failed",
  'تصفية': "Filter",
  'كل المصادر': "All sources",
  'كل الدرجات': "All severities",
  'كل الخطورة': "Any severity",
  'خطير + حرج فقط': "High + Critical only",
  'خطير + حرج': "High + Critical",
  'متوسط فأعلى': "Medium and above",
  'الكل': "All",
  'غير مُعالجة': "Unhandled",
  'مُعالجة': "Handled",
  'بحث: عنوان، عملية، عنوان IP، ملف…': "Search: title, process, IP, file…",
  'بحث': "Search",
  'تصدير JSON': "Export JSON",
  'تصدير CSV': "Export CSV",
  'تأكيد الكل': "Acknowledge all",
  'إجمالي': "Total",
  'تنبيه': "alerts",
  'في هذه الصفحة: {n} خطير/حرج غير مُعالج': "On this page: {n} unhandled high/critical",
  'الخطورة: {label}': "Severity: {label}",
  'إزالة': "Clear",
  'غير مُعالجة فقط': "Unhandled only",
  'الوقت': "Time",
  'الخطورة': "Severity",
  'المصدر': "Source",
  'التنبيه': "Alert",
  'الكيان': "Entity",
  'الحالة': "Status",
  '✓ معالَج': "✓ Handled",
  'مفتوح': "Open",
  'لا تنبيهات مطابقة. جرّب إزالة الفلاتر أو انتظر وصول الأحداث.': "No matching alerts. Try clearing the filters or wait for new events.",
  'السابق': "Previous",
  'التالي': "Next",
  '{from}–{to} من {total}': "{from}–{to} of {total}",
  'اضغط أي سطر لفتح بطاقة الشرح الكاملة:': "Click any row to open the full explanation card:",
  'ما حدث': "What happened",
  'لماذا يهم': "Why it matters",
  'احتمال الإنذار الكاذب': "False-positive likelihood",
  '، ': ", ",
  '، و': ", and ",
  '. بعد التحقق اضغط «تمّت المعالجة» لترتفع درجة وضعك.': ". After verifying, click “Handled” to raise your posture score.",
  'تمّت المعالجة': "Handled",
  'افتح المحلّل مع هذا الحدث (الصق نتائج الفحص واحصل على توصية)': "Open the Analyzer with this event (paste scan output for a recommendation)",
  'الملخّص': "Summary",
  'الحدث الخام (JSON)': "Raw event (JSON)",
  'أُضيف الفهرس: {time}': "Indexed at: {time}",
  'الحقول المهمّة': "Key fields",

  // Sources
  'تعذّر جلب حالة المصادر': "Could not fetch source status",
  'حالة الأدوات ({ok}/{total} تعمل)': "Tool status ({ok}/{total} running)",
  'كل مصدر يراقب زاوية مختلفة. «متدهور» يعني الملف موجود لكن لم تصل أحداث جديدة من مدة، و«متوقف» يعني الخدمة أو ملفها غائب.': "Each source watches a different angle. Degraded means the file exists but no new events have arrived for a while, and Stopped means the service or its file is missing.",
  'تحديث': "Refresh",
  'آخر استطلاع': "Last poll",
  'آخر حدث': "Last event",
  'إن كان مصدر': "If a source is",
  'متوقفاً': "stopped",
  ': تحقّق من خدمته على الجهاز (': ": check its service on the host (",
  ') ثم شاهد سجلّ المجمّع (': ") then check the collector log (",
  '). غياب التنبيهات من مصدر متوقف لا يعني الأمان — يعني فقدان الرؤية.': "). No alerts from a stopped source does not mean safety — it means lost visibility.",

  // Posture
  'تعذّر جلب فحوصات التحصين': "Could not fetch posture checks",
  'درجة التحصين': "Posture score",
  'آخر فحص: {time} — الدرجة = نسبة الفحوصات السليمة. الفحوصات «فشل» أولوية أولى للإصلاح.': "Last check: {time} — score = share of passing checks. Failed checks are the top fix priority.",
  'لا فحوصات مطابقة للفلتر.': "No checks match the filter.",
  'اللوحة': "The panel",
  'لا تُصلح': "never fixes",
  'شيئاً تلقائياً عمداً: كل فحص يعرض ما وجده وماذا تفعل. بعد الإصلاح أعد تشغيل خدمة المجمّع (': "anything automatically, on purpose: each check shows what it found and what to do. After fixing, restart the collector service (",
  ') ليتحدّث الملخّص.': ") so the summary updates.",

  // Services
  'غير مثبّت': "Not installed",
  'غير معروف': "Unknown",
  'تم تنفيذ «{action}» على {label}': "Ran {action} on {label}",
  'فشل «{action}» على {label}: {err}': "{action} failed on {label}: {err}",
  'إيقاف واجهة اللوحة سيقطع هذه الصفحة فوراً، ولن تستطيع إعادة تشغيلها من هنا. هل أنت متأكد؟': "Stopping the panel API will cut this page immediately, and you cannot restart it from here. Are you sure?",
  'إيقاف {label}؟ ستفقد رصد {purpose} حتى تعيد تشغيله.': "Stop {label}? You will lose {purpose} monitoring until you restart it.",
  'إعادة تشغيل {label}؟': "Restart {label}?",
  'تعذّر جلب الخدمات': "Could not fetch services",
  'خدمات أدوات الرصد': "Monitoring tool services",
  'الحالة الحقيقية من systemd مع أزرار التشغيل/الإيقاف/إعادة التشغيل — تُستعلم كل 5 ثوانٍ': "Real status from systemd with start/stop/restart buttons — polled every 5 seconds",
  'تعمل: {n}/{total}': "Running: {n}/{total}",
  'تحتاج تدخّلاً: {n}': "Needs attention: {n}",
  'المدّة': "Uptime",
  'الذاكرة': "Memory",
  'يبدأ تلقائياً': "Starts automatically",
  'نعم': "Yes",
  'لا': "No",
  'تشغيل': "Start",
  'إيقاف': "Stop",
  'إعادة تشغيل': "Restart",
  'أعيد تشغيله تلقائياً {n} مرة': "Restarted automatically {n} time(s)",
  'الأزرار تنفّذ': "The buttons run",
  'على قائمة بيضاء ثابتة من وحدات اللوحة فقط. إن أوقفت': "against a fixed allow-list of panel units only. If you stop",
  'مجمّع الأحداث': "the event collector",
  'أو': "or",
  'ستفقد الرصد حتى تعيد تشغيله؛ وإن أوقفت': "you lose monitoring until you restart it; and if you stop",
  'واجهة اللوحة': "the panel API",
  'ستنقطع الصفحة (أعدها من الطرفية:': "this page disconnects (restart it from a terminal:",
  ').': ").",

  // Updates
  'تعذّر جلب حالة التحديثات': "Could not fetch update status",
  'آخر نتيجة من فحص التحديث اليومي (09:00) — تنبيه فقط: لا ترقية تلقائية ولا apt-mark hold': "Last result of the daily update check (09:00) — alert only: no automatic upgrade and no apt-mark hold",
  'آخر فحص: {rel}': "Last check: {rel}",
  'مثبّت: {installed}/{total}': "Installed: {installed}/{total}",
  'تحديثات متاحة: {n}': "Updates available: {n}",
  'لا تحديثات متاحة لأدوات اللوحة': "No updates available for panel tools",
  'تنبيهات تحديثات مفتوحة: {n} ←': "Open update alerts: {n} →",
  'تعذّر فحص آخر إصدار YARA-X من GitHub في آخر فحص (شبكة؟).': "Could not check the latest YARA-X release on GitHub in the last check (network?).",
  'لتشغيل الفحص الآن يدوياً:': "To run the check manually now:",
  'إصدار لوحة الرصد والدفاع': "Defense Panel release",
  'فحص قراءة فقط لآخر إصدار منشور في مستودع GitHub — لا تنزيل ولا ترقية تلقائية': "Read-only check of the latest release published in the GitHub repository — no download and no automatic upgrade",
  'المستودع': "Repository",
  'المثبّت:': "Installed:",
  'إصدار أحدث متاح:': "Newer release available:",
  'هذه أحدث نسخة منشورة': "This is the latest published version",
  'لم يُفحص المستودع في آخر فحص (شبكة؟)': "Repository was not checked in the last run (network?)",
  'صفحة الإصدار على GitHub': "Release page on GitHub",
  'لتحديث اللوحة يدوياً:': "To update the panel manually:",
  'اقرأ ملاحظات الإصدار في صفحة الإصدار أعلاه.': "Read the release notes on the release page above.",
  'اسحب آخر نسخة من المستودع داخل مجلد اللوحة:': "Pull the latest version from the repository inside the panel folder:",
  'أعد المراحل:': "Re-run the phases:",
  'ثم': "then",
  'أدوات اللوحة وحزمها': "Panel tools and packages",
  'الإصدار المثبّت مقابل المتاح في المستودعات + إصدار YARA-X من GitHub': "Installed version vs available in repositories + YARA-X release from GitHub",
  'الأداة': "Tool",
  'الحزمة': "Package",
  'المثبّت': "Installed",
  'المتاح': "Available",
  'تغيّرات الإصدارات منذ آخر فحص': "Version changes since the last check",
  'أداة تغيّر إصدارها غالباً تحتاج إعادة تطبيق الترقيع (70 ثم 80 ثم 90)': "A tool whose version changes usually needs the patches re-applied (70 then 80 then 90)",
  'بعد أي ترقية أعد تطبيق المراحل:': "After any upgrade, re-apply the phases:",
  'كيف ترقّي بأمان؟': "How to upgrade safely",
  'أداة واحدة في كل مرة ثم تحقّق': "One tool at a time, then verify",
  'اقرأ دليل «التحديثات الآمنة» في تبويب الدليل (أو': "Read the “Safe updates” guide in the Guide tab (or",
  'رقِّ أداة واحدة فقط:': "Upgrade one tool only:",
  ' ثم أعد تشغيل خدمتها من صفحة «الخدمات».': " then restart its service from the Services page.",
  'أعد تطبيق المراحل 70 و80 ثم شغّل المرحلة 90 للتحقق الشامل — وإن انكسر شيء فارجع بالإصدار السابق من apt.': "Re-apply phases 70 and 80 then run phase 90 for full verification — if something breaks, roll back to the previous version from apt.",
  'هذه الصفحة تعرض': "This page shows",
  ' فقط (قراءة) دون تشغيل أي أمر. الفحص اليومي يكتب الملف ويضيف تنبيهاً عند توفّر تحديث أو تغيّر إصدار أو فشل الفحص.': " only (read-only) without running any command. The daily check writes the file and adds an alert when an update is available, a version changes, or the check fails.",
  'تحديث أمني متاح': "Security update available",
  'تحديث متاح': "Update available",
  'محدّث': "Up to date",

  // Analyzer
  'خطر': "Danger",
  'مشبوه': "Suspicious",
  'يحتاج مراجعة': "Needs review",
  'لا مؤشرات واضحة': "No clear indicators",
  'محلّل نتائج الفحص': "Scan output analyzer",
  'الصق أي مخرجات (osquery، ss، ps، nmap، تقرير AIDE، سجل Falco…) واحصل على حكم وتوصيات وأوامر جاهزة للنسخ — قواعد حتمية محلية بلا نموذج ولا إرسال خارج الجهاز': "Paste any output (osquery, ss, ps, nmap, AIDE report, Falco log…) and get a verdict, recommendations, and ready-to-copy commands — deterministic local rules, no model and nothing sent off the machine",
  'سياق الحدث: {src}': "Event context: {src}",
  'جارٍ تحميل سياق الحدث…': "Loading event context…",
  'تعذّر تحميل الحدث': "Could not load the event",
  'الصق هنا مخرجات الفحص…': "Paste scan output here…",
  '{n} / {max} حرف': "{n} / {max} characters",
  ' — اقتصر على المخرجات المهمة': " — keep only the important output",
  'تفريغ': "Clear",
  'جارٍ التحليل…': "Analyzing…",
  'حلّل النتائج': "Analyze output",
  'فشل التحليل': "Analysis failed",
  'المحلّل يطابق أنماطاً معروفة فقط (صدفة عكسية، تنفيذ مُبهم، استمرارية، منافذ عامة…) ويقرأ بطاقات osquery JSON فيستخرج منها حقول العملية (المستخدم/uid، الأب، المجلد، سطر الأمر) بدل التخمين من النص.': "The analyzer matches known patterns only (reverse shell, obfuscated execution, persistence, public ports…) and reads osquery JSON cards to extract process fields (user/uid, parent, cwd, command line) instead of guessing from free text.",
  'نتيجة «نظيفة» لا تعني السلامة الكاملة': "A “clean” result does not mean full safety",
  '، والأوامر تُنسخ وتُنفّذ بيدك — لا ينفّذ اللوحة شيء منها.': ", and commands are copied and run by you — the panel runs none of them.",
  'المؤشرات ({n})': "Indicators ({n})",
  'مرتبة من الأخطر إلى الأقل': "Sorted from most to least severe",
  'أوامر الفحص/الإنهاء': "Investigation/termination commands",
  'زر نسخ فقط — نفّذها في طرفيتك وتحقّق قبل أي أمر خطِر': "Copy button only — run them in your terminal and verify before any risky command",
  'أوامر مقترحة': "Suggested commands",
  'الخطوات التالية': "Next steps",

  // Scan
  'فحص ملفات أو مجلد بقواعد YARA-X': "Scan a file or folder with YARA-X rules",
  'يبحث عن أنماط برمجيات خبيثة معروفة (EICAR وغيرها) بالبصمات لا بالاسم': "Looks for known malware patterns (EICAR and others) by signature, not by name",
  'جارٍ الفحص…': "Scanning…",
  'افحص': "Scan",
  'فشل الفحص': "Scan failed",
  'نتيجة الفحص: {n} تطابق': "Scan result: {n} match(es)",
  'نتيجة الفحص: لا تطابقات': "Scan result: no matches",
  'الهدف: {target}': "Target: {target}",
  'لم تُطابق القواعد الحالية أي ملف في هذا المسار.': "The current rules matched no file at this path.",
  '«لا تطابق» لا يعني «آمن». الفحص يغطي القواعد المعروفة فقط؛ البرمجيات الجديدة أو المُعدّلة قد تمر دون كشف.': "“No match” does not mean “safe”. The scan covers known rules only; new or modified malware may pass undetected.",
  'أُضيف {n} تنبيه جديد إلى سجلّ التنبيهات.': "Added {n} new alert(s) to the alerts log.",
  'كل التطابقات كانت مسجّلة مسبقاً في سجلّ التنبيهات.': "All matches were already recorded in the alerts log.",
  'عند ظهور تطابق:': "On a match:",
  'لا تشغّل الملف': "do not run the file",
  '. انقله لمجلد معزول، ارفع بصمته إلى VirusTotal، وافحص كيف وصل إلى جهازك. فحص مجلد ضخم قد يستغرق وقتاً؛ ابدأ بملف أو مجلد صغير.': ". Move it to an isolated folder, upload its hash to VirusTotal, and investigate how it reached your machine. Scanning a huge folder can take a while; start with a small file or folder.",

  // Guide
  'تعذّر جلب الدليل': "Could not load the guide",
  'فصول الدليل': "Guide chapters",
  'شرح عربي مبسّط لكل أداة وكيف تقرأ تنبيهاتها': "A simple explanation of each tool and how to read its alerts",
  'لا ملفات دليل في backend/guides.': "No guide files in backend/guides.",
  'لا يوجد محتوى.': "No content.",
}

export const SEVERITY_KEYS: Record<string, string> = {
  critical: 'حرج',
  high: 'عالي',
  medium: 'متوسط',
  low: 'منخفض',
  info: 'معلومات',
}

export const SOURCE_KEYS: Record<string, string> = {
  falco: 'Falco',
  suricata: 'Suricata',
  crowdsec: 'CrowdSec',
  opensnitch: 'OpenSnitch',
  osquery: 'osquery',
  yara: 'YARA-X',
  aide: 'AIDE',
  updates: 'التحديثات',
}

export const FP_KEYS: Record<string, string> = {
  low: 'منخفض',
  medium: 'متوسط',
  high: 'مرتفع',
}

export const COMMANDS_NOTE =
  'بُنيت هذه الأوامر لحظة رصد الحدث: اتصال قصير العمر قد لا يظهر في ss لاحقاً (grep الفارغ طبيعي ولا يعني خطأً). أمر journalctl يعرض آخر 200 سطر من سجل خدمة Falco ويصفّيها برقم الـpid (كل ما سجّلته Falco عن هذه العملية بصيغة JSON كاملة؛ إن كان الحدث من osquery فقط فسيكون فارغاً — سجل Falco يخص تنبيهات Falco)، وأمر osqueryi يجلب بطاقة العملية الدقيقة (المستخدم/uid، الأب، المجلد، سطر الأمر الكامل). انسخ مخرجات أي أمر وألصقها في صفحة «المحلّل» للحصول على حكم أدق.'

export const EN_DICT: Record<string, string> = EN

function readLang(): Lang {
  try {
    return localStorage.getItem(STORAGE_KEY) === 'en' ? 'en' : 'ar'
  } catch {
    return 'ar'
  }
}

let activeLang: Lang = readLang()

export function currentLang(): Lang {
  return activeLang
}

export function locale(): string {
  return activeLang === 'en' ? 'en-US' : 'ar'
}

export function t(key: string, vars?: Record<string, string | number | null | undefined>): string {
  const raw = activeLang === 'en' ? EN[key] ?? key : key
  if (!vars) return raw
  return raw.replace(/\{(\w+)\}/g, (m, k: string) => (k in vars && vars[k] != null ? String(vars[k]) : m))
}

const LangCtx = createContext<{ lang: Lang; setLang: (l: Lang) => void }>({
  lang: activeLang,
  setLang: () => {},
})

export function I18nProvider({ children }: { children: ReactNode }) {
  const [lang, setLangState] = useState<Lang>(activeLang)
  const value = useMemo(
    () => ({
      lang,
      setLang: (l: Lang) => {
        activeLang = l
        try {
          localStorage.setItem(STORAGE_KEY, l)
        } catch {
          /* private mode */
        }
        setLangState(l)
      },
    }),
    [lang],
  )
  useEffect(() => {
    activeLang = lang
    const el = document.documentElement
    el.lang = lang
    el.dir = lang === 'ar' ? 'rtl' : 'ltr'
    document.title = t(APP_NAME_KEY)
  }, [lang])
  return createElement(LangCtx.Provider, { value }, children)
}

export function useT() {
  const ctx = useContext(LangCtx)
  return { lang: ctx.lang, setLang: ctx.setLang, t }
}
