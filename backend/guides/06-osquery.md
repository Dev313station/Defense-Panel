# osquery: جرد النظام بلغة SQL
> يحوّل حالة الجهاز (عمليات، اتصالات، مستخدمون، خدمات) إلى جداول SQL فتستطيع سؤالها.

## ما تجمعه اللوحة منه
- كل 15 ثانية: الاتصالات الصادرة النشطة (`process_open_sockets` ← `processes`).
- الاتصالات **الجديدة** إلى عناوين غير محلية تُسجّل كتنبيه؛ وإن كان البرنامج صدفة/مفسّر لغات (bash، python، nc…) ترتفع الخطورة إلى **عالي** لأنه نمط صدفة عكسية.
- تُهمل العناوين المحلية (LAN) لتقليل الضجيج.

## كيف تقرأ النتائج
- **اتصال صادر من عملية مفسّرة (high)**: bash/python تتصل بالإنترنت — نادراً ما يكون طبيعياً؛ افحص pid والأمر فوراً.
- **اتصال صادر جديد (low)**: معلومة؛ تعرفها أو تتجاهلها بعد التحقق.

## استعلامات مفيدة بنفسك
```
osqueryi "SELECT pid, name, cmdline FROM processes WHERE name IN ('bash','python3','nc');"
osqueryi "SELECT * FROM listening_ports;"
osqueryi "SELECT * FROM process_open_sockets WHERE remote_address != '';"
```
