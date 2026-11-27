#!/usr/bin/env python3
"""
Lightweight Cloud Web Wrapper (Hugging Face Spaces / Render / Koyeb)
يشغّل أداة المراقبة في الخلفية كل 5 دقائق + يعرض صفحة حالة آمنة على المنفذ 7860
ليتمكن UptimeRobot أو cron-job.org من إبقاء السيرفر مستيقظاً 24/7 مجاناً.
"""

from datetime import datetime
from http.server import BaseHTTPRequestHandler, HTTPServer
import json
import os
import threading

from monitor import LOGS_DIR, STATE_PATH, load_state, run_monitor_loop, setup_logging


def read_tail_logs(lines_count: int = 12) -> list[str]:
    log_file = LOGS_DIR / "monitor.log"
    if not log_file.exists():
        return []
    try:
        all_lines = log_file.read_text(encoding="utf-8", errors="replace").splitlines()
        # Redact chat_id if present in public status page
        safe_lines = []
        for ln in all_lines[-lines_count:]:
            if "chat_id=" in ln or "Chat ID" in ln:
                continue
            safe_lines.append(ln)
        return safe_lines
    except Exception:
        return []


class HealthHandler(BaseHTTPRequestHandler):
    def do_GET(self) -> None:
        state = load_state() if STATE_PATH.exists() else {"status": "starting", "last_ok": None}
        if self.path.startswith("/health") or self.path.startswith("/api/status"):
            payload = {
                "service": "rta-login-monitor",
                "server_time": datetime.now().strftime("%Y-%m-%d %H:%M:%S"),
                "state": state,
            }
            body = json.dumps(payload, ensure_ascii=False).encode("utf-8")
            self.send_response(200)
            self.send_header("Content-Type", "application/json; charset=utf-8")
            self.send_header("Content-Length", str(len(body)))
            self.end_headers()
            self.wfile.write(body)
            return

        last_ok = state.get("last_ok")
        badge = (
            "🟢 يعمل بنجاح (آخر تسجيل دخول ناجح)"
            if last_ok is True
            else ("🔴 يوجد عطل في تسجيل الدخول" if last_ok is False else "⏳ جارٍ تنفيذ أول فحص...")
        )
        updated_at = state.get("updated_at", "لم يكتمل بعد")
        failures = state.get("consecutive_failures", 0)
        logs_html = "\n".join(read_tail_logs()) or "جارٍ بدء المتصفح وفحص البوابة..."

        html = f"""<!DOCTYPE html>
<html lang="ar" dir="rtl">
<head>
  <meta charset="utf-8">
  <meta http-equiv="refresh" content="30">
  <title>RTA Login Monitor - 24/7</title>
  <style>
    body {{ font-family: system-ui, sans-serif; background: #0f172a; color: #f8fafc; padding: 2rem; max-width: 760px; margin: auto; }}
    .card {{ background: #1e293b; border-radius: 12px; padding: 1.5rem; box-shadow: 0 4px 20px rgba(0,0,0,0.3); }}
    h1 {{ margin-top: 0; font-size: 1.4rem; }}
    .stat {{ margin: 0.6rem 0; font-size: 1.05rem; }}
    pre {{ background: #020617; padding: 1rem; border-radius: 8px; overflow-x: auto; direction: ltr; text-align: left; font-size: 0.85rem; color: #cbd5e1; }}
  </style>
</head>
<body>
  <div class="card">
    <h1>🛡️ أداة مراقبة بوابة الضرائب العقارية (24/7 Cloud Monitor)</h1>
    <div class="stat"><strong>الحالة الحالية:</strong> {badge}</div>
    <div class="stat"><strong>آخر تحديث:</strong> {updated_at}</div>
    <div class="stat"><strong>محاولات فاشلة متتالية:</strong> {failures}</div>
    <div class="stat"><strong>دورة الفحص:</strong> كل {int(os.getenv("CHECK_INTERVAL_SECONDS", "300")) // 60} دقائق + تنبيه فوري على تليجرام</div>
    <h3>آخر السجلات:</h3>
    <pre>{logs_html}</pre>
  </div>
</body>
</html>"""
        body = html.encode("utf-8")
        self.send_response(200)
        self.send_header("Content-Type", "text/html; charset=utf-8")
        self.send_header("Content-Length", str(len(body)))
        self.end_headers()
        self.wfile.write(body)

    def do_HEAD(self) -> None:
        self.send_response(200)
        self.send_header("Content-Type", "text/plain; charset=utf-8")
        self.end_headers()

    def log_message(self, format: str, *args: object) -> None:
        return


def main() -> None:
    logger = setup_logging()
    worker = threading.Thread(target=run_monitor_loop, args=(logger, False), daemon=True)
    worker.start()

    port = int(os.getenv("PORT", "7860"))
    logger.info("🌐 Cloud health endpoint listening on 0.0.0.0:%d", port)
    server = HTTPServer(("0.0.0.0", port), HealthHandler)
    server.serve_forever()


if __name__ == "__main__":
    main()
