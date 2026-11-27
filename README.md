# أداة مراقبة تسجيل الدخول لبوابة الضرائب العقارية (RTA Login Alert Tool - TaxOps Edition)

أداة احترافية تقوم بتجربة تسجيل الدخول الفعلي إلى `https://services.rta.gov.eg/` كل **30 ثانية** وفحص خدمات ما بعد الدخول (`config` & `getlookups`)، مع:
- **منع الإنذارات الكاذبة (Instant Retry):** إعادة الفحص بعد 5 ثوانٍ للتأكيد قبل إرسال أي تنبيه.
- **إنذار مبكر بالبطء (Slow Login Warning):** تنبيه على تليجرام إذا تجاوز زمن الدخول 25 ثانية مرتين متتاليتين.
- **تقرير SLA يومي:** ملخص يومي الساعة 9:00 صباحاً بنسبة الإتاحة `Uptime %` وسرعة الاستجابة.
- **أوامر تفاعلية لبوت تليجرام ودعم الجروبات:** `/status`, `/check`, `/report`, `/linkgroup`, `/chatid`, `/help`.
- **استمرارية تلقائية مدى الحياة (Auto Keep-Alive):** تجديد نشاط المستودع كل شهر تلقائياً على GitHub Actions.

---

## 1. ربط إشعارات تليجرام (الطريقة الأسهل والمجانية - خلال دقيقة واحدة)

1. افتح تطبيق تليجرام وابحث عن الحساب الرسمي الموثق **`@BotFather`**.
2. أرسل له الأمر `/newbot`، اختر اسماً للبوت واسم مستخدم ينتهي بـ `bot`، وانسخ الـ **Token** الذي سيظهر لك.
3. اضغط مرتين على ملف **`setup_telegram.bat`** (أو شغّل الأمر `python monitor.py --setup-telegram`).
4. الصق الـ Token، ثم افتح البوت في تليجرام واضغط **Start** — ستلتقط الأداة الـ `Chat ID` الخاص بك تلقائياً وتحفظه في ملف `.env` وترسل لك إشعاراً تجريبياً فوراً!

---

## 2. ربط إشعارات SMS المجانية (بديل أو إضافي بجانب تليجرام)

فعّل الـ SMS بوضع `SMS_ENABLED=true` وحدد رقمك (أو أكثر من رقم مفصولين بفاصلة) في `SMS_TO_NUMBER=+201000000000`.
تدعم الأداة **6 طرق للـ SMS** عبر المتغير `SMS_PROVIDER`:
- **`textbee` (مجاني ومستمر - 300 رسالة/شهر بدون كارت بنكي):** عبر `https://textbee.dev` بتحميل تطبيق TextBee الخفيف على أي هاتف أندرويد لإرسال SMS حقيقية من شريحتك المصرية (`TEXTBEE_API_KEY` و `TEXTBEE_DEVICE_ID`).
- **`smsgate` (مجاني 100% مفتوح المصدر بلا حدود):** عبر `https://sms-gate.app` (`SMSGATE_USERNAME` و `SMSGATE_PASSWORD`).
- **`vonage` (رصيد سحابي مجاني €2 بدون كارت بنكي):** عبر `https://dashboard.nexmo.com` بعد توثيق رقمك بكود التفعيل (`VONAGE_API_KEY` و `VONAGE_API_SECRET`).
- **`twilio` (رصيد سحابي تجريبي مجاني بدون كارت بنكي):** (`TWILIO_ACCOUNT_SID`, `TWILIO_AUTH_TOKEN`, `TWILIO_FROM_NUMBER`).
- **`smsmisr`:** لبوابة SMSMisr المصرية (`SMSMISR_USERNAME`, `SMSMISR_PASSWORD`, `SMSMISR_SENDER`).
- **`webhook`:** لإرسال طلب HTTP POST لأي مزود SMS آخر (`SMS_WEBHOOK_URL`).

لاختبار وصول الإشعار في أي وقت اضغط على **`test_alert.bat`** أو شغّل:
```powershell
python monitor.py --test-alert
```

---

## 3. تشغيل المراقبة كل 5 دقائق

لديك طريقتان للتشغيل:

### الطريقة الأولى: نافذة مراقبة مباشرة
اضغط مرتين على **`start_monitor.bat`** (أو شغّل `python monitor.py`). ستفحص البوابة فوراً ثم تكرر الفحص كل 5 دقائق وتعرض السجل أمامك وتحفظه في `logs/monitor.log`.

### الطريقة الثانية: العمل تلقائياً في خلفية الويندوز (Windows Task Scheduler)
افتح PowerShell داخل مجلد الأداة وشغّل:
```powershell
powershell -ExecutionPolicy Bypass -File .\install_scheduled_task.ps1
```
سيقوم الويندوز بتشغيل الفحص كل 5 دقائق في الخلفية تلقائياً بدون الحاجة لإبقاء أي نافذة مفتوحة.
