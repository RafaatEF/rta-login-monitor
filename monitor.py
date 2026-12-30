#!/usr/bin/env python3
"""
RTA Portal Enterprise Login Monitor & Alert Tool (TaxOps Edition)
يراقب بوابة مصلحة الضرائب العقارية (https://services.rta.gov.eg/) كل 30 ثانية مع:
1. إعادة محاولة تأكيدية فورية (Instant Retry) لمنع الإنذارات الكاذبة
2. إنذار مبكر ببطء تسجيل الدخول (Slow Login Warning)
3. فحص سلامة خدمات ما بعد الدخول (Post-Login APIs: config & getlookups)
4. تقرير يومي صباحي بالإتاحة والـ SLA الساعة 9:00 صباحاً
5. أوامر تفاعلية لبوت تليجرام (/status, /check, /report, /chatid, /help) ودعم الجروبات
6. تنبيهات Telegram (مع لقطة شاشة) + SMS محمية الحصة
"""

from __future__ import annotations

import argparse
from concurrent.futures import ThreadPoolExecutor
import csv
from dataclasses import dataclass, field
from datetime import datetime, timezone
import hashlib
import io
import json
import logging
from logging.handlers import RotatingFileHandler
import os
from pathlib import Path
import socket
import ssl
import sys
import threading
import time
from typing import Any, Optional
from urllib.parse import quote_plus, urlparse
import uuid

import base64
import jwt

from dotenv import load_dotenv, set_key
from playwright.sync_api import (
    Browser,
    Playwright,
    Request,
    Response,
    TimeoutError as PlaywrightTimeoutError,
    sync_playwright,
)
import requests
from requests.adapters import HTTPAdapter

# Ensure UTF-8 output on Windows consoles
if hasattr(sys.stdout, "reconfigure"):
    sys.stdout.reconfigure(encoding="utf-8", errors="replace")
if hasattr(sys.stderr, "reconfigure"):
    sys.stderr.reconfigure(encoding="utf-8", errors="replace")

BASE_DIR = Path(__file__).resolve().parent
ENV_PATH = BASE_DIR / ".env"
LOGS_DIR = BASE_DIR / "logs"
SCREENSHOTS_DIR = LOGS_DIR / "screenshots"
STATE_PATH = LOGS_DIR / "state.json"
LOCK_PATH = LOGS_DIR / "monitor.lock"


class SystemSSLAdapter(HTTPAdapter):
    """Use the Windows / OS native certificate trust store instead of certifi."""

    def init_poolmanager(self, *args: Any, **kwargs: Any) -> Any:
        kwargs["ssl_context"] = ssl.create_default_context()
        return super().init_poolmanager(*args, **kwargs)


def create_http_session() -> requests.Session:
    session = requests.Session()
    session.mount("https://", SystemSSLAdapter())
    return session


HTTP = create_http_session()
# Mutex ensuring the 30s background loop and on-demand /check or /services never log in simultaneously
# on the same RETA account (which would invalidate the other thread's token with status_code=90).
ACCOUNT_SESSION_LOCK = threading.Lock()

# Coordinates calibrated for 1123x914 viewport on Flutter Web CanvasKit
VIEWPORT_WIDTH = 1123
VIEWPORT_HEIGHT = 914
PHONE_INPUT_COORDS = (560.0, 409.0)
PASSWORD_INPUT_COORDS = (560.0, 479.0)
LOGIN_BUTTON_COORDS = (561.5, 606.0)
SIDEBAR_HOME_COORDS = (958.0, 128.41)
SIDEBAR_DECLARATIONS_COORDS = (958.0, 188.25)
SIDEBAR_DEBTS_COORDS = (958.0, 248.09)
CARD_DEBT_UNITS_COORDS = (206.25, 274.0)
SIDEBAR_CLAIMS_COORDS = (958.0, 307.93)
SIDEBAR_LOGOUT_COORDS = (958.0, 726.81)

CORE_SERVICE_DEFS: dict[str, dict[str, str]] = {
    "declarations": {
        "label": "Tax Declarations (getuserdeclarations)",
        "spoken": "Tax Declarations Service",
        "endpoint": "/be/retaapp/getuserdeclarations",
    },
    "debts": {
        "label": "Debt Units Claims (getmydebtunitsclaims)",
        "spoken": "Debt Units Service",
        "endpoint": "/be/retaapp/getmydebtunitsclaims",
    },
    "claims": {
        "label": "User Claims & Payments (getclaimsuser)",
        "spoken": "User Claims Service",
        "endpoint": "/be/retaapp/getclaimsuser",
    },
}

DEFAULT_DYNAMIC_URLS: list[dict[str, Any]] = [
    {
        "id": "mapdata",
        "url": "https://services.rta.gov.eg/be/retaapp/getmapdata",
        "label": "GIS Map Data (getmapdata)",
        "spoken": "GIS Map Data Service",
        "payload": None,
    }
]


def is_reta_backend_url(raw_url: str) -> bool:
    return "/be/retaapp/" in (raw_url or "").lower()


def normalize_monitored_url(raw_url: str) -> Optional[str]:
    u = (raw_url or "").strip().strip("<>\"'")
    if not u:
        return None
    if u.startswith("/be/"):
        base_rta = (os.getenv("RTA_URL") or "https://services.rta.gov.eg").strip().rstrip("/")
        u = f"{base_rta}{u}"
    elif not u.lower().startswith(("http://", "https://")):
        u = f"https://{u}"
    parsed = urlparse(u)
    if parsed.scheme not in ("http", "https") or not parsed.hostname or "." not in parsed.hostname:
        return None
    if parsed.username or parsed.password:
        return None
    return u


def _default_label_and_spoken_for_url(clean_url: str, custom_label: str = "") -> tuple[str, str]:
    parsed = urlparse(clean_url)
    last_seg = (parsed.path or "").rstrip("/").rsplit("/", 1)[-1]
    if custom_label.strip():
        lbl = custom_label.strip()
        if last_seg and last_seg.lower() not in lbl.lower() and is_reta_backend_url(clean_url):
            lbl = f"{lbl} ({last_seg})"
        ascii_words = "".join(ch if (ch.isascii() and (ch.isalnum() or ch == " ")) else " " for ch in lbl).split()
        spoken = " ".join(ascii_words[:4]) + " Service" if ascii_words else f"RETA {last_seg or parsed.hostname} Service"
        return lbl, spoken
    if is_reta_backend_url(clean_url):
        known_titles = {
            "getmapdata": ("GIS Map Data (getmapdata)", "GIS Map Data Service"),
            "getlookups": ("Portal Lookups (getlookups)", "Portal Lookups Service"),
            "config": ("Attachment Config (config)", "Attachment Config Service"),
            "getmobileconfp": ("Crypto Mobile Config (getmobileconfp)", "Mobile Config Service"),
            "getunderpayment": ("Underpayment Inquiry (getunderpayment)", "Underpayment Service"),
            "getclaim": ("Claim Details (getclaim)", "Claim Details Service"),
            "getdeclarationdetails": ("Declaration Details (getdeclarationdetails)", "Declaration Details Service"),
        }
        if last_seg.lower() in known_titles:
            return known_titles[last_seg.lower()]
        return f"RETA API ({last_seg or 'endpoint'})", f"RETA {last_seg or 'API'} Service"
    short_path = (parsed.path or "/").rstrip("/") or "/"
    if len(short_path) > 28:
        short_path = "..." + short_path[-25:]
    disp = f"{parsed.hostname}{short_path if short_path != '/' else ''}"
    return f"URL ({disp})", f"Monitored URL {parsed.hostname}"


def get_custom_urls(state: Optional[dict[str, Any]]) -> list[dict[str, Any]]:
    if not isinstance(state, dict):
        return [dict(x) for x in DEFAULT_DYNAMIC_URLS]
    raw_list = state.get("custom_urls")
    if raw_list is None:
        return [dict(x) for x in DEFAULT_DYNAMIC_URLS]
    cleaned: list[dict[str, Any]] = []
    seen_ids: set[str] = set()
    for item in raw_list:
        if not isinstance(item, dict):
            continue
        u = normalize_monitored_url(str(item.get("url") or ""))
        if not u:
            continue
        cid = str(item.get("id") or "").strip()
        if not cid:
            cid = "url_" + hashlib.sha1(u.lower().encode("utf-8")).hexdigest()[:8]
        if cid in seen_ids or cid in CORE_SERVICE_DEFS:
            continue
        seen_ids.add(cid)
        lbl, spk = _default_label_and_spoken_for_url(u, str(item.get("label") or ""))
        cleaned.append(
            {
                "id": cid,
                "url": u,
                "label": str(item.get("label") or lbl),
                "spoken": str(item.get("spoken") or spk),
                "payload": item.get("payload"),
            }
        )
    return cleaned


def get_all_service_defs(state: Optional[dict[str, Any]] = None) -> dict[str, dict[str, str]]:
    merged: dict[str, dict[str, str]] = {k: dict(v) for k, v in CORE_SERVICE_DEFS.items()}
    for item in get_custom_urls(state):
        u = item["url"]
        parsed = urlparse(u)
        endpoint_disp = parsed.path if is_reta_backend_url(u) else u
        merged[item["id"]] = {
            "label": item["label"],
            "spoken": item["spoken"],
            "endpoint": endpoint_disp or u,
            "url": u,
            "is_custom": "true",
        }
    return merged


def _build_reta_api_payload_and_mode(
    endpoint_url: str,
    custom_payload: Optional[str],
    corr_id: str,
) -> tuple[str, str]:
    if custom_payload and custom_payload.strip():
        return custom_payload.strip(), "custom_json"
    ep_name = (urlparse(endpoint_url).path or "").rstrip("/").rsplit("/", 1)[-1].lower()
    if ep_name == "getmapdata":
        payload_obj = {
            "emcMapRequest": {
                "mapLayer": "9",
                "featureID": "0",
                "mapOperation": "5",
                "requestParameters": "30.0439503,31.2351815,30.0448497,31.2362185",
            }
        }
        return json.dumps(payload_obj, separators=(",", ":")), "emc_map"
    if ep_name == "config":
        return json.dumps({"correlation_id": corr_id}, separators=(",", ":")), "config"
    if ep_name == "getmobileconfp":
        return "{}", "mobileconfp"
    if ep_name in ("getunderpayment", "getclaim", "getdeunitdebit", "getdeclarationdetails"):
        return json.dumps({"declaration_id": "1", "page": 1, "pageSize": 10}, separators=(",", ":")), "reta_std"
    return "{}", "reta_std"


def _unwrap_json_value(val: Any, max_depth: int = 6) -> Any:
    """Unwrap JSON-encoded strings (matching RETA Flutter's A.a8m helper, e.g. featureData='[...]')."""
    cur = val
    for _ in range(max_depth):
        if not isinstance(cur, str):
            break
        s = cur.strip()
        if not ((s.startswith("{") and s.endswith("}")) or (s.startswith("[") and s.endswith("]"))):
            break
        try:
            cur = json.loads(s)
        except Exception:
            break
    return cur


def _extract_sibling_err_msg(d: dict[str, Any], root: Optional[dict[str, Any]] = None) -> str:
    msg_keys = (
        "status_message_en",
        "status_message_ar",
        "status_message",
        "responseMessage",
        "response_message",
        "errorMessage",
        "error_message",
        "errorDescription",
        "error_description",
        "faultString",
        "faultstring",
        "message_en",
        "message_ar",
        "message",
    )
    parts: list[str] = []
    for src in (d, root if isinstance(root, dict) else {}):
        for mk in msg_keys:
            val = src.get(mk)
            if isinstance(val, str):
                s = val.strip()
                if s and s.lower() not in ("ok", "success", "successful", "none", "null") and s not in parts:
                    parts.append(s)
        if parts:
            break
    return " | ".join(parts[:2])


def detect_json_payload_error(
    payload: Any,
    _root: Optional[dict[str, Any]] = None,
    _depth: int = 0,
    accepted_status_codes: Optional[set[str]] = None,
) -> Optional[str]:
    """
    Deeply inspect JSON API responses so that EVEN IF HTTP=200 and outer responseCode='200',
    any inner application error code (e.g. status_code='9999', errorCode='9999', General error,
    isError=true, success=false) is caught and reported.
    """
    payload = _unwrap_json_value(payload)
    if _depth > 5 or not isinstance(payload, dict):
        return None
    root = _root if _root is not None else payload

    # 1. Explicit status_code / responseCode / returnCode / errorCode fields on this object
    for k, v in payload.items():
        if v is None or isinstance(v, (dict, list)):
            continue
        k_norm = str(k).strip().lower().replace("-", "_")
        v_str = str(v).strip()
        v_low = v_str.lower()

        if k_norm in ("status_code", "statuscode"):
            # "0" / "200" / "" = OK; "90" is handled by manual-session preemption guard
            ok_codes = {"", "0", "00", "200"} | (accepted_status_codes or set())
            if v_str not in ok_codes and v_low not in ("ok", "success", "90"):
                msg = _extract_sibling_err_msg(payload, root)
                return f"{k}={v_str}" + (f" ({msg})" if msg else "")

        elif k_norm in ("response_code", "responsecode", "return_code", "returncode"):
            if v_str not in ("", "0", "00", "000", "200") and v_low not in ("ok", "success"):
                msg = _extract_sibling_err_msg(payload, root)
                return f"{k}={v_str}" + (f" ({msg})" if msg else "")

        elif k_norm in ("error_code", "errorcode", "err_code", "errcode", "fault_code", "faultcode"):
            if v_str not in ("", "0", "00", "200") and v_low not in ("none", "null", "false", "ok"):
                msg = _extract_sibling_err_msg(payload, root)
                return f"{k}={v_str}" + (f" ({msg})" if msg else "")

        elif k_norm in ("is_error", "iserror", "has_error", "haserror"):
            if v is True or v_low == "true":
                msg = _extract_sibling_err_msg(payload, root)
                return f"{k}=true" + (f" ({msg})" if msg else "")

        elif _depth == 0 and k_norm in ("success", "ok") and v is False:
            msg = _extract_sibling_err_msg(payload, root)
            return f"{k}=false" + (f" ({msg})" if msg else "")

        elif k_norm in ("error_message", "errormessage", "faultstring", "fault_string"):
            if v_str and v_low not in ("none", "null", "ok", "success"):
                return f"{k}: {v_str[:140]}"

    # 2. Recurse into envelope/metadata sub-objects (Message, Header, Data, emcMapOutput, status, error, etc.)
    skip_bulk_arrays = {"featuredata", "coordinates", "geometry", "items", "rows", "declarations", "claims", "units", "zoomextent"}
    for k, v in payload.items():
        if str(k).strip().lower() in skip_bulk_arrays:
            continue
        unwrapped_v = _unwrap_json_value(v) if isinstance(v, str) else v
        if isinstance(unwrapped_v, dict):
            nested_err = detect_json_payload_error(
                unwrapped_v,
                _root=root,
                _depth=_depth + 1,
                accepted_status_codes=accepted_status_codes,
            )
            if nested_err:
                return nested_err
    return None


def probe_external_http_url(entry: dict[str, Any]) -> dict[str, Any]:
    target_url = str(entry.get("url") or "").strip()
    parsed = urlparse(target_url)
    last_err = "Unreachable"
    lat = 0.0
    for attempt in range(2):
        t0 = time.monotonic()
        try:
            if parsed.scheme == "https":
                ssl_info = check_ssl_certificate(target_url)
                if int(ssl_info["days_left"]) < 0:
                    return {
                        "ok": False,
                        "latency_sec": round(time.monotonic() - t0, 2),
                        "error": f"SSL Certificate Expired ({ssl_info['expires_at']})",
                        "screenshot_path": None,
                    }
            resp = HTTP.get(
                target_url,
                headers={"User-Agent": "Mozilla/5.0 (Windows NT 10.0; Win64; x64) TaxOpsMonitor/1.0"},
                timeout=15,
            )
            lat = round(time.monotonic() - t0, 2)
            if (200 <= resp.status_code < 400) or resp.status_code in (401, 403, 405):
                # Even on HTTP 200, if the response is JSON containing an application error code (e.g. 9999), catch it!
                ct = (resp.headers.get("content-type") or "").lower()
                if "json" in ct or resp.text.lstrip().startswith("{"):
                    try:
                        j_ext = resp.json()
                        deep_err = detect_json_payload_error(j_ext)
                        if deep_err:
                            last_err = f"HTTP {resp.status_code} — {deep_err}"
                            if attempt == 0:
                                time.sleep(1.5)
                                continue
                            return {"ok": False, "latency_sec": lat, "error": last_err, "screenshot_path": None}
                    except Exception:
                        pass
                return {"ok": True, "latency_sec": lat, "error": "", "screenshot_path": None}
            last_err = f"HTTP {resp.status_code}"
        except Exception as exc:
            lat = round(time.monotonic() - t0, 2)
            last_err = f"{exc.__class__.__name__}: {str(exc)[:120]}"
        if attempt == 0:
            time.sleep(1.5)
    return {"ok": False, "latency_sec": lat, "error": last_err, "screenshot_path": None}


@dataclass
class CheckResult:
    success: bool
    reason: str
    duration_sec: float
    final_url: str = ""
    api_status_code: Optional[str] = None
    api_message: Optional[str] = None
    http_status: Optional[int] = None
    screenshot_path: Optional[Path] = None
    post_login_apis_ok: bool = True
    failure_layer: str = ""
    boot_sec: float = 0.0
    auth_sec: float = 0.0
    config_sec: float = 0.0
    core_services: dict[str, dict[str, Any]] = field(default_factory=dict)
    ocr_urls: list[str] = field(default_factory=list)


def setup_logging() -> logging.Logger:
    LOGS_DIR.mkdir(parents=True, exist_ok=True)
    SCREENSHOTS_DIR.mkdir(parents=True, exist_ok=True)

    logger = logging.getLogger("rta_monitor")
    logger.setLevel(logging.INFO)
    if logger.handlers:
        return logger

    fmt = logging.Formatter("%(asctime)s [%(levelname)s] %(message)s", datefmt="%Y-%m-%d %H:%M:%S")

    file_handler = RotatingFileHandler(
        LOGS_DIR / "monitor.log",
        maxBytes=5 * 1024 * 1024,
        backupCount=3,
        encoding="utf-8",
    )
    file_handler.setFormatter(fmt)
    logger.addHandler(file_handler)

    if sys.stdout is not None:
        console_handler = logging.StreamHandler(sys.stdout)
        console_handler.setFormatter(fmt)
        logger.addHandler(console_handler)
    return logger


def str_to_bool(val: Optional[str], default: bool = False) -> bool:
    if val is None or val.strip() == "":
        return default
    return val.strip().lower() in ("1", "true", "yes", "y", "on")


def prune_old_screenshots(keep: int = 20) -> None:
    try:
        files = sorted(SCREENSHOTS_DIR.glob("*.png"), key=lambda p: p.stat().st_mtime, reverse=True)
        for old_file in files[keep:]:
            old_file.unlink(missing_ok=True)
    except Exception:
        pass


def launch_browser(pw: Playwright, headless: bool, logger: logging.Logger) -> Browser:
    """Launch installed Google Chrome or Microsoft Edge first, falling back to bundled Chromium."""
    browser_args = [
        "--no-sandbox",
        "--disable-blink-features=AutomationControlled",
        "--disable-dev-shm-usage",
    ]
    for channel in ("chrome", "msedge", None):
        try:
            if channel:
                return pw.chromium.launch(channel=channel, headless=headless, args=browser_args)
            return pw.chromium.launch(headless=headless, args=browser_args)
        except Exception as exc:
            logger.debug("Could not launch browser channel=%s: %s", channel, exc)
    raise RuntimeError(
        "لم يتم العثور على متصفح Chrome أو Edge أو Chromium. شغّل: python -m playwright install chromium"
    )


def _run_check_with_browser(
    browser: Browser,
    url: str,
    username: str,
    password: str,
    timeout_sec: int,
    start_time: float,
    capture_success_screenshot: bool = False,
    check_core_services: bool = False,
    custom_urls: Optional[list[dict[str, Any]]] = None,
    logger: Optional[logging.Logger] = None,
) -> CheckResult:
    conf_state: dict[str, Any] = {"ok": False, "status": None}
    login_state: dict[str, Any] = {"received": False, "http_status": None, "body": None, "ts": None}
    post_login_state: dict[str, Any] = {
        "config_status": None,
        "config_ok": False,
        "lookups_status": None,
        "errors": [],
    }
    core_api_events: dict[str, dict[str, Any]] = {
        k: {"received": False, "http_status": None, "status_code": None, "msg": "", "ts": None}
        for k in ("declarations", "debts", "claims")
    }

    def handle_request_failed(req: Request) -> None:
        req_url = req.url
        if "/be/retaapp/" not in req_url:
            return
        err_txt = (req.failure or "network timeout/aborted")
        endpoint = req_url.rsplit("/", 1)[-1]
        if "/login" in req_url:
            login_state["received"] = True
            login_state["http_status"] = 0
            login_state["body"] = {"raw": f"Request failed: {err_txt}"}
        elif endpoint in ("config", "getlookups"):
            post_login_state["errors"].append(f"{endpoint} failed ({err_txt})")
        elif endpoint == "getuserdeclarations":
            core_api_events["declarations"] = {"received": True, "http_status": 0, "status_code": "ERR", "msg": str(err_txt), "ts": time.monotonic()}
        elif endpoint == "getmydebtunitsclaims":
            core_api_events["debts"] = {"received": True, "http_status": 0, "status_code": "ERR", "msg": str(err_txt), "ts": time.monotonic()}
        elif endpoint == "getclaimsuser":
            core_api_events["claims"] = {"received": True, "http_status": 0, "status_code": "ERR", "msg": str(err_txt), "ts": time.monotonic()}

    def _record_core_resp(key: str, resp: Response) -> None:
        st_code = ""
        st_msg = ""
        try:
            b = resp.json()
            st_code = str(b.get("status_code", ""))
            st_msg = str(b.get("status_message_ar") or b.get("status_message_en") or b.get("status_message") or "")
        except Exception:
            st_code = "INVALID_JSON"
            st_msg = resp.text()[:200]
        core_api_events[key] = {
            "received": True,
            "http_status": resp.status,
            "status_code": st_code,
            "msg": st_msg,
            "ts": time.monotonic(),
        }

    def handle_response(resp: Response) -> None:
        resp_url = resp.url
        try:
            if "/be/retaapp/" in resp_url:
                any_csrf = resp.headers.get("x-csrf-token", "")
                if any_csrf:
                    conf_state["latest_csrf"] = any_csrf
            if "/be/retaapp/getmobileconfp" in resp_url:
                conf_state["status"] = resp.status
                req_csrf = resp.headers.get("x-csrf-token", "")
                if req_csrf:
                    conf_state["csrf_token"] = req_csrf
                if resp.status == 200:
                    conf_state["ok"] = True
                    try:
                        mc_json = resp.json()
                        if mc_json.get("pk"):
                            conf_state["pk"] = str(mc_json["pk"])
                        discovered_ocr: list[str] = []

                        def _scan_ocr_keys(node: Any) -> None:
                            if isinstance(node, dict):
                                for k_o, v_o in node.items():
                                    if k_o in ("OCRBaseURL", "OCRNIDBaseURL", "OCRPassportBaseURL") or "ocr" in str(k_o).lower():
                                        val_u = str(v_o or "").strip()
                                        if val_u.startswith("http") and val_u not in discovered_ocr:
                                            discovered_ocr.append(val_u)
                                    elif isinstance(v_o, (dict, list)):
                                        _scan_ocr_keys(v_o)
                            elif isinstance(node, list):
                                for item_o in node:
                                    _scan_ocr_keys(item_o)

                        _scan_ocr_keys(mc_json)
                        if discovered_ocr:
                            conf_state["ocr_urls"] = discovered_ocr
                    except Exception:
                        pass
            elif "/be/retaapp/login" in resp_url:
                login_state["received"] = True
                login_state["http_status"] = resp.status
                login_state["ts"] = time.monotonic()
                try:
                    login_state["body"] = resp.json()
                except Exception:
                    login_state["body"] = {"raw": resp.text()[:500]}
            elif "/be/retaapp/config" in resp_url:
                post_login_state["config_status"] = resp.status
                if resp.status >= 400:
                    post_login_state["errors"].append(f"config HTTP {resp.status}")
                else:
                    try:
                        cfg_body = resp.json()
                        cfg_code = str(cfg_body.get("status_code", "0"))
                        deep_cfg_err = detect_json_payload_error(cfg_body)
                        if cfg_code not in ("0", ""):
                            post_login_state["errors"].append(f"config status_code={cfg_code}")
                        elif deep_cfg_err:
                            post_login_state["errors"].append(f"config {deep_cfg_err}")
                        elif "confResp" in cfg_body and cfg_body.get("confResp"):
                            post_login_state["config_ok"] = True
                        else:
                            post_login_state["config_ok"] = True
                    except Exception:
                        post_login_state["errors"].append("config invalid JSON")
            elif "/be/retaapp/getlookups" in resp_url:
                post_login_state["lookups_status"] = resp.status
                if resp.status >= 400:
                    post_login_state["errors"].append(f"getlookups HTTP {resp.status}")
                else:
                    try:
                        lk_body = resp.json()
                        lk_code = str(lk_body.get("status_code", "0"))
                        if lk_code not in ("0", ""):
                            post_login_state["errors"].append(f"getlookups status_code={lk_code}")
                    except Exception:
                        pass
            elif "/be/retaapp/getuserdeclarations" in resp_url:
                _record_core_resp("declarations", resp)
            elif "/be/retaapp/getmydebtunitsclaims" in resp_url:
                _record_core_resp("debts", resp)
            elif "/be/retaapp/getclaimsuser" in resp_url:
                _record_core_resp("claims", resp)
        except Exception:
            pass

    screenshot_path: Optional[Path] = None
    context = browser.new_context(
        viewport={"width": VIEWPORT_WIDTH, "height": VIEWPORT_HEIGHT},
        device_scale_factor=1,
        locale="ar-EG",
        timezone_id="Africa/Cairo",
    )
    page = context.new_page()
    page.on("response", handle_response)
    page.on("requestfailed", handle_request_failed)

    try:
        nav_resp = page.goto(url, wait_until="domcontentloaded", timeout=timeout_sec * 1000)
        if nav_resp and nav_resp.status >= 400:
            raise RuntimeError(f"الموقع أرجع كود خطأ HTTP {nav_resp.status} عند فتح الصفحة الرئيسية")

        # 1. Wait for Flutter SPA to redirect to /login and load mobile config
        boot_deadline = time.monotonic() + min(timeout_sec, 30)
        while time.monotonic() < boot_deadline:
            if "/login" in page.url and conf_state["ok"]:
                break
            page.wait_for_timeout(400)

        if "/login" not in page.url:
            raise RuntimeError(f"لم تفتح صفحة تسجيل الدخول (/login) في الوقت المحدد. الرابط الحالي: {page.url}")

        if conf_state["status"] is not None and conf_state["status"] != 200:
            raise RuntimeError(f"فشل تحميل إعدادات التشفير الأولية (getmobileconfp HTTP {conf_state['status']})")

        boot_done_t = time.monotonic()
        boot_sec = round(boot_done_t - start_time, 2)

        # 2. Click phone input on Flutter canvas until input#tel-national mounts in flt-text-editing-host
        phone_focused = False
        for _ in range(10):
            page.mouse.click(*PHONE_INPUT_COORDS)
            try:
                page.locator("flt-text-editing-host input").first.wait_for(state="attached", timeout=1200)
                phone_focused = True
                break
            except PlaywrightTimeoutError:
                page.wait_for_timeout(600)

        if not phone_focused:
            raise RuntimeError("تعذر تفعيل حقل رقم الهاتف داخل واجهة الموقع (Flutter Canvas)")

        page.keyboard.press("Control+A")
        page.keyboard.press("Backspace")
        page.keyboard.type(username, delay=35)

        # 3. Click password input on Flutter canvas and type password
        pwd_focused = False
        for _ in range(6):
            page.mouse.click(*PASSWORD_INPUT_COORDS)
            try:
                page.locator('flt-text-editing-host input[type="password"]').first.wait_for(
                    state="attached", timeout=1200
                )
                pwd_focused = True
                break
            except PlaywrightTimeoutError:
                page.wait_for_timeout(400)

        if not pwd_focused:
            raise RuntimeError("تعذر تفعيل حقل كلمة المرور داخل واجهة الموقع")

        page.keyboard.press("Control+A")
        page.keyboard.press("Backspace")
        page.keyboard.type(password, delay=35)

        # 4. Submit login and wait for /be/retaapp/login + /be/retaapp/config + /homePage navigation
        login_state["received"] = False
        login_state["http_status"] = None
        login_state["body"] = None
        login_state["ts"] = None
        post_login_state["config_status"] = None
        post_login_state["config_ok"] = False
        post_login_state["lookups_status"] = None
        post_login_state["errors"] = []

        submit_click_t = time.monotonic()
        page.mouse.click(*LOGIN_BUTTON_COORDS)

        submit_deadline = time.monotonic() + timeout_sec
        while time.monotonic() < submit_deadline:
            if "/homePage" in page.url:
                break
            if post_login_state["errors"]:
                page.wait_for_timeout(1000)
                break
            if login_state["received"]:
                body = login_state["body"] or {}
                status_code = str(body.get("status_code", ""))
                if login_state["http_status"] != 200 or (status_code and status_code != "0"):
                    page.wait_for_timeout(1000)
                    break
            page.wait_for_timeout(400)

        # Wait up to 20s for /be/retaapp/config (attachment settings) & route transition to /homePage
        if login_state["received"] and str((login_state["body"] or {}).get("status_code", "")) == "0":
            route_deadline = time.monotonic() + 20.0
            while "/homePage" not in page.url and time.monotonic() < route_deadline:
                if post_login_state["errors"]:
                    page.wait_for_timeout(800)
                    break
                page.wait_for_timeout(350)

        # 5. Post-login core API verification (config & getlookups) once on /homePage
        if "/homePage" in page.url and str_to_bool(os.getenv("VERIFY_POST_LOGIN_APIS"), default=True):
            post_deadline = time.monotonic() + 3.0
            while time.monotonic() < post_deadline:
                if post_login_state["config_status"] is not None and post_login_state["lookups_status"] is not None:
                    break
                page.wait_for_timeout(250)

        # 6. Enable Flutter semantics to detect error modals AND verify /homePage rendered (not stuck on blank/loading)
        ui_error_text = ""
        try:
            page.locator("flt-semantics-placeholder").press("Enter", timeout=1500)
            page.wait_for_timeout(450)
            sem_text = page.locator("flt-semantics-host").inner_text(timeout=1500)
            # If /homePage is still showing "جارٍ التحميل" or blank semantics, wait up to 4s for dashboard render
            if "/homePage" in page.url:
                spin_dl = time.monotonic() + 4.0
                while time.monotonic() < spin_dl:
                    if ("الإقرار" in sem_text or "مديونياتي" in sem_text or "تسجيل خروج" in sem_text) and "جارٍ التحميل" not in sem_text:
                        break
                    page.wait_for_timeout(400)
                    sem_text = page.locator("flt-semantics-host").inner_text(timeout=1500)

                has_dashboard_ui = any(
                    kw in sem_text for kw in ("الإقرار", "مديونياتي", "مدفوعاتي", "تسجيل خروج", "الرئيسية")
                )
                if "جارٍ التحميل" in sem_text and not has_dashboard_ui:
                    ui_error_text = "شاشة البوابة معلقة على 'جارٍ التحميل' دون فتح القوائم"
                elif sem_text.strip() == "":
                    ui_error_text = "شاشة بيضاء فارغة بعد الدخول (Blank Flutter Canvas)"

            for err_phrase in (
                "تعذر تحميل إعدادات المرفقات",
                "يرجى إعادة محاولة تسجيل الدخول",
                "تعذر تحميل",
                "حدث خطأ",
                "خدمة غير متاحة",
            ):
                if err_phrase in sem_text:
                    ui_error_text = err_phrase
                    break
        except Exception:
            pass

        end_check_t = time.monotonic()
        duration = round(max(0.1, end_check_t - start_time), 2)
        login_resp_t = login_state["ts"] or end_check_t
        auth_sec = round(max(0.0, login_resp_t - submit_click_t), 2)
        config_sec = round(max(0.0, end_check_t - login_resp_t), 2)

        final_url = page.url
        http_status = login_state["http_status"]
        body = login_state["body"] if isinstance(login_state["body"], dict) else {}
        api_code = str(body.get("status_code")) if "status_code" in body else None
        api_msg = (
            body.get("status_message_ar")
            or body.get("status_message")
            or body.get("message")
            or body.get("raw")
        )

        if ui_error_text:
            post_login_state["errors"].append(f"UI Error Dialog: {ui_error_text}")
        if (http_status == 200 and api_code == "0") and "/homePage" not in final_url and not post_login_state["errors"]:
            post_login_state["errors"].append(
                "لم ينتقل المتصفح إلى /homePage بعد قبول كلمة المرور (فشل تحميل إعدادات المرفقات أو البوابة)"
            )

        post_errors = post_login_state["errors"]
        # STRICT AND CHECK: Must BOTH receive login status_code=0 AND actually reach /homePage with zero UI/config errors!
        is_logged_in = (
            ("/homePage" in final_url)
            and (http_status == 200 and api_code == "0")
            and not post_errors
        )

        if is_logged_in:
            core_results: dict[str, dict[str, Any]] = {}

            if check_core_services:
                def _probe_service(svc_key: str, click_steps: Any, wait_limit: float = 18.0) -> dict[str, Any]:
                    for attempt in range(2):
                        if "/login" in page.url:
                            return {"ok": True, "preempted": True, "latency_sec": 0.0, "error": "", "screenshot_path": None}
                        if attempt == 1:
                            page.mouse.click(*SIDEBAR_HOME_COORDS)
                            page.wait_for_timeout(1200)
                        core_api_events[svc_key] = {
                            "received": False,
                            "http_status": None,
                            "status_code": None,
                            "msg": "",
                            "ts": None,
                        }
                        t_s = time.monotonic()
                        click_steps()
                        dl = t_s + wait_limit
                        while time.monotonic() < dl:
                            if core_api_events[svc_key]["received"] or "/login" in page.url:
                                break
                            page.wait_for_timeout(250)

                        ev = core_api_events[svc_key]
                        lat = round((ev["ts"] or time.monotonic()) - t_s, 2)
                        if ev["received"] and ev["http_status"] == 200 and ev["status_code"] == "0":
                            return {"ok": True, "latency_sec": lat, "error": "", "screenshot_path": None}

                        # Guard: status_code=90 (or redirect back to /login) means a human logged into the account manually
                        if "/login" in page.url or (
                            ev["received"] and (ev["status_code"] == "90" or "انتهت صلاحية الجلسة" in (ev["msg"] or ""))
                        ):
                            return {"ok": True, "preempted": True, "latency_sec": lat, "error": "", "screenshot_path": None}

                        if attempt == 0:
                            page.wait_for_timeout(1500)
                            continue

                        # Confirmed sub-service failure -> capture screenshot of that sub-service view
                        page.wait_for_timeout(500)
                        ts_s = datetime.now().strftime("%Y%m%d_%H%M%S")
                        shot_p = SCREENSHOTS_DIR / f"svc_{svc_key}_fail_{ts_s}.png"
                        try:
                            page.screenshot(path=str(shot_p), full_page=False)
                            prune_old_screenshots()
                        except Exception:
                            shot_p = None

                        if not ev["received"]:
                            err_desc = f"Timeout ({int(wait_limit)}s) waiting for {CORE_SERVICE_DEFS[svc_key]['endpoint']}"
                        elif ev["http_status"] != 200:
                            err_desc = f"HTTP {ev['http_status']} ({ev['msg'] or 'Server Error'})"
                        else:
                            err_desc = f"status_code={ev['status_code']} ({ev['msg'] or 'Backend Error'})"
                        return {"ok": False, "latency_sec": lat, "error": err_desc, "screenshot_path": shot_p}
                    return {"ok": False, "latency_sec": 0.0, "error": "Unknown error", "screenshot_path": None}

                # 1. getuserdeclarations (Sidebar -> الإقرار الضريبى)
                core_results["declarations"] = _probe_service(
                    "declarations",
                    lambda: page.mouse.click(*SIDEBAR_DECLARATIONS_COORDS),
                )
                # 2. getclaimsuser (Sidebar -> مدفوعاتي)
                core_results["claims"] = _probe_service(
                    "claims",
                    lambda: page.mouse.click(*SIDEBAR_CLAIMS_COORDS),
                )
                # 3. getmydebtunitsclaims (Sidebar -> مديونياتي -> Card مديونيات الوحدات)
                def _trigger_debts() -> None:
                    page.mouse.click(*SIDEBAR_DEBTS_COORDS)
                    page.wait_for_timeout(900)
                    page.mouse.click(*CARD_DEBT_UNITS_COORDS)

                core_results["debts"] = _probe_service("debts", _trigger_debts, wait_limit=20.0)

            urls_to_probe = custom_urls if custom_urls is not None else (DEFAULT_DYNAMIC_URLS if check_core_services else [])
            if urls_to_probe:
                # Allow any trailing Flutter XHR from the previous UI tab click to settle so rotating x-csrf-token is stable
                if check_core_services:
                    page.wait_for_timeout(450)
                tok_str = str(body.get("token") or "")
                corr_str = str(body.get("correlation_id") or "")

                def _probe_reta_api_entry(entry: dict[str, Any]) -> dict[str, Any]:
                    ep_url = str(entry["url"])
                    body_str, mode = _build_reta_api_payload_and_mode(ep_url, entry.get("payload"), corr_str)
                    sig_hex = hashlib.sha256(body_str.encode("utf-8")).hexdigest()
                    last_err_api = "Unknown API Error"
                    lat_api = 0.0
                    for attempt in range(2):
                        t_a0 = time.monotonic()
                        try:
                            ev_js = page.evaluate(
                                """async ({endpointUrl, bodyStr, sigHex, tok, corr, latestCsrf}) => {
                                    const ctrl = new AbortController();
                                    const timer = setTimeout(() => ctrl.abort(), 20000);
                                    try {
                                        let useTok = tok;
                                        let useCorr = corr;
                                        try {
                                            const rawSess = window.sessionStorage.getItem('reta.auth.session.v1');
                                            if (rawSess) {
                                                const parsedSess = JSON.parse(rawSess);
                                                const sObj = parsedSess.session || parsedSess;
                                                if (!useTok && sObj.token) useTok = sObj.token;
                                                if (!useCorr && sObj.correlation_id) useCorr = sObj.correlation_id;
                                            }
                                        } catch (e) {}
                                        const csrf = latestCsrf || window.sessionStorage.getItem('reta.transport.csrf.v1') || '';
                                        const resp = await fetch(endpointUrl, {
                                            method: 'POST',
                                            headers: {
                                                'Content-Type': 'application/json',
                                                'Accept': 'application/json',
                                                'correlation_id': useCorr,
                                                'authorizationbw': 'Bearer ' + useTok,
                                                'Authorization': 'Bearer ' + useTok,
                                                'x-csrf-token': csrf,
                                                'signature': sigHex,
                                            },
                                            body: bodyStr,
                                            signal: ctrl.signal,
                                        });
                                        const newCsrf = resp.headers.get('x-csrf-token') || '';
                                        const txt = await resp.text();
                                        let j = null;
                                        try { j = JSON.parse(txt); } catch (e) {}
                                        if (newCsrf && (!j || String(j.status_code) !== '90')) {
                                            window.sessionStorage.setItem('reta.transport.csrf.v1', newCsrf);
                                        }
                                        return {okFetch: true, httpStatus: resp.status, newCsrf, json: j, raw: txt.slice(0, 240)};
                                    } catch (err) {
                                        return {okFetch: false, error: String(err)};
                                    } finally {
                                        clearTimeout(timer);
                                    }
                                }""",
                                {
                                    "endpointUrl": ep_url,
                                    "bodyStr": body_str,
                                    "sigHex": sig_hex,
                                    "tok": tok_str,
                                    "corr": corr_str,
                                    "latestCsrf": conf_state.get("latest_csrf") or "",
                                },
                            )
                        except Exception as eval_exc:
                            ev_js = {"okFetch": False, "error": str(eval_exc)}
                        lat_api = round(time.monotonic() - t_a0, 2)

                        if not ev_js.get("okFetch"):
                            last_err_api = f"Request failed ({ev_js.get('error', 'timeout')[:120]})"
                        else:
                            h_st = int(ev_js.get("httpStatus") or 0)
                            j_obj = _unwrap_json_value(ev_js.get("json"))
                            if isinstance(j_obj, dict):
                                st_c = str(j_obj.get("status_code") or "")
                                st_m = str(
                                    j_obj.get("status_message_en")
                                    or j_obj.get("status_message_ar")
                                    or j_obj.get("status_message")
                                    or ""
                                )
                                # Only update latest_csrf when the response is NOT status_code=90 so a rejected response never poisons CSRF
                                if ev_js.get("newCsrf") and st_c != "90":
                                    conf_state["latest_csrf"] = ev_js["newCsrf"]

                                # status_code=91 is RETA's rotating CSRF retry signal -> retry immediately with newCsrf
                                if st_c == "91" and attempt == 0 and ev_js.get("newCsrf"):
                                    page.wait_for_timeout(250)
                                    continue

                                if st_c == "90" or "انتهت صلاحية الجلسة" in st_m:
                                    # If this endpoint threw code=90, verify once whether the session is actually dead
                                    # or if this endpoint alone is failing / returning a stale-CSRF error!
                                    if attempt == 0:
                                        page.wait_for_timeout(400)
                                        continue
                                    session_alive = False
                                    try:
                                        lk_url = f"{urlparse(ep_url).scheme}://{urlparse(ep_url).netloc}/be/retaapp/getlookups"
                                        lk_body = "{}"
                                        lk_sig = hashlib.sha256(lk_body.encode("utf-8")).hexdigest()
                                        lk_check = page.evaluate(
                                            """async ({endpointUrl, bodyStr, sigHex, tok, corr, latestCsrf}) => {
                                                try {
                                                    const csrf = latestCsrf || window.sessionStorage.getItem('reta.transport.csrf.v1') || '';
                                                    const resp = await fetch(endpointUrl, {
                                                        method: 'POST',
                                                        headers: {
                                                            'Content-Type': 'application/json',
                                                            'Accept': 'application/json',
                                                            'correlation_id': corr,
                                                            'authorizationbw': 'Bearer ' + tok,
                                                            'Authorization': 'Bearer ' + tok,
                                                            'x-csrf-token': csrf,
                                                            'signature': sigHex,
                                                        },
                                                        body: bodyStr,
                                                    });
                                                    const j = await resp.json().catch(() => null);
                                                    return {http: resp.status, sc: j ? String(j.status_code ?? '') : ''};
                                                } catch (e) {
                                                    return {http: 0, sc: ''};
                                                }
                                            }""",
                                            {
                                                "endpointUrl": lk_url,
                                                "bodyStr": lk_body,
                                                "sigHex": lk_sig,
                                                "tok": tok_str,
                                                "corr": corr_str,
                                                "latestCsrf": conf_state.get("latest_csrf") or "",
                                            },
                                        )
                                        if lk_check.get("http") == 200 and lk_check.get("sc") == "0":
                                            session_alive = True
                                    except Exception:
                                        session_alive = False

                                    if session_alive:
                                        last_err_api = f"HTTP {h_st} — status_code=90 ({st_m or 'Invalid Session'}) while session IS active!"
                                        break
                                    return {"ok": True, "preempted": True, "latency_sec": lat_api, "error": "", "screenshot_path": None}

                                ep_tail = (urlparse(ep_url).path or "").rstrip("/").rsplit("/", 1)[-1].lower()
                                accepted_codes = {"995"} if ep_tail == "editdeclaration" else set()
                                deep_err_api = detect_json_payload_error(j_obj, accepted_status_codes=accepted_codes)
                                if deep_err_api:
                                    last_err_api = f"HTTP {h_st} — {deep_err_api}"
                                elif mode == "emc_map":
                                    msg_u = _unwrap_json_value(j_obj.get("Message"))
                                    msg_env = msg_u if isinstance(msg_u, dict) else {}
                                    d_u = _unwrap_json_value(msg_env.get("Data"))
                                    d_env = d_u if isinstance(d_u, dict) else {}
                                    h_u = _unwrap_json_value(msg_env.get("Header"))
                                    h_env = h_u if isinstance(h_u, dict) else {}
                                    r_code = str(d_env.get("responseCode") or h_env.get("responseCode") or "")
                                    h_code = str(h_env.get("responseCode") or "200")
                                    emc_out = _unwrap_json_value(d_env.get("emcMapOutput"))
                                    feat_data = _unwrap_json_value(emc_out.get("featureData")) if isinstance(emc_out, dict) else None
                                    if (
                                        h_st == 200
                                        and r_code == "200"
                                        and h_code == "200"
                                        and isinstance(emc_out, dict)
                                        and isinstance(feat_data, list)
                                    ):
                                        return {"ok": True, "latency_sec": lat_api, "error": "", "screenshot_path": None}
                                    last_err_api = f"GIS/ESB responseCode={r_code or h_st} (Missing valid emcMapOutput.featureData)"
                                elif mode == "config":
                                    if h_st == 200 and (j_obj.get("confResp") or st_c == "0"):
                                        return {"ok": True, "latency_sec": lat_api, "error": "", "screenshot_path": None}
                                    last_err_api = f"HTTP {h_st} status_code={st_c}"
                                elif mode == "mobileconfp":
                                    if h_st == 200 and j_obj.get("pk"):
                                        return {"ok": True, "latency_sec": lat_api, "error": "", "screenshot_path": None}
                                    last_err_api = f"HTTP {h_st} (missing pk)"
                                else:
                                    msg_u = _unwrap_json_value(j_obj.get("Message"))
                                    msg_env = msg_u if isinstance(msg_u, dict) else None
                                    if h_st == 200 and msg_env is not None:
                                        d_u = _unwrap_json_value(msg_env.get("Data"))
                                        d_env = d_u if isinstance(d_u, dict) else {}
                                        h_u = _unwrap_json_value(msg_env.get("Header"))
                                        h_env = h_u if isinstance(h_u, dict) else {}
                                        r_code = str(d_env.get("responseCode") or h_env.get("responseCode") or "")
                                        h_code = str(h_env.get("responseCode") or "200")
                                        if r_code == "200" and h_code == "200":
                                            return {"ok": True, "latency_sec": lat_api, "error": "", "screenshot_path": None}
                                        last_err_api = f"ESB responseCode={r_code or h_code or 'ERR'}"
                                    elif h_st == 200 and st_c in ({"0"} | accepted_codes):
                                        return {"ok": True, "latency_sec": lat_api, "error": "", "screenshot_path": None}
                                    else:
                                        last_err_api = f"HTTP {h_st} status_code={st_c or '?'} ({st_m or 'Backend Error'})"
                            else:
                                last_err_api = f"HTTP {h_st} (Invalid JSON: {str(ev_js.get('raw') or '')[:80]})"

                        if attempt == 0:
                            page.wait_for_timeout(1500)

                    ts_s = datetime.now().strftime("%Y%m%d_%H%M%S")
                    shot_p = SCREENSHOTS_DIR / f"svc_{entry['id']}_fail_{ts_s}.png"
                    try:
                        page.screenshot(path=str(shot_p), full_page=False)
                        prune_old_screenshots()
                    except Exception:
                        shot_p = None
                    return {"ok": False, "latency_sec": lat_api, "error": last_err_api, "screenshot_path": shot_p}

                for u_entry in urls_to_probe:
                    if not isinstance(u_entry, dict) or not u_entry.get("id") or not u_entry.get("url"):
                        continue
                    uid = str(u_entry["id"])
                    if is_reta_backend_url(str(u_entry["url"])):
                        core_results[uid] = _probe_reta_api_entry(u_entry)
                    else:
                        core_results[uid] = probe_external_http_url(u_entry)

            if capture_success_screenshot:
                ts_str = datetime.now().strftime("%Y%m%d_%H%M%S")
                screenshot_path = SCREENSHOTS_DIR / f"live_{ts_str}.png"
                try:
                    page.wait_for_timeout(400)
                    page.screenshot(path=str(screenshot_path), full_page=False)
                    prune_old_screenshots()
                except Exception:
                    screenshot_path = None

            # Clean Session Logout so 2,880 daily checks never accumulate stale active sessions on RETA backend
            try:
                logout_btn = page.get_by_role("button", name="تسجيل خروج")
                if logout_btn.count() > 0:
                    logout_btn.first.click(timeout=1500)
                else:
                    page.mouse.click(*SIDEBAR_LOGOUT_COORDS)
                page.wait_for_timeout(350)
            except Exception:
                pass

            return CheckResult(
                success=True,
                reason="تم تسجيل الدخول وفحص خدمات البوابة بنجاح",
                duration_sec=duration,
                final_url=final_url,
                api_status_code=api_code,
                api_message=str(api_msg) if api_msg else "Login successful.",
                http_status=http_status,
                screenshot_path=screenshot_path,
                post_login_apis_ok=True,
                boot_sec=boot_sec,
                auth_sec=auth_sec,
                config_sec=config_sec,
                core_services=core_results,
                ocr_urls=conf_state.get("ocr_urls") or [],
            )

        # Capture failure screenshot before closing context
        ts_str = datetime.now().strftime("%Y%m%d_%H%M%S")
        screenshot_path = SCREENSHOTS_DIR / f"failure_{ts_str}.png"
        try:
            page.screenshot(path=str(screenshot_path), full_page=False)
            prune_old_screenshots()
        except Exception:
            screenshot_path = None

        if post_errors:
            fail_layer = "⚙️ Post-Login Core Services (/config or /getlookups)"
            fail_reason = f"نجح الدخول لكن فشلت خدمات البوابة الداخلية ({', '.join(post_errors)})"
        elif not login_state["received"]:
            fail_layer = "🔐 Auth Backend Timeout (/be/retaapp/login)"
            fail_reason = f"انتهت المهلة ({timeout_sec} ثانية) دون استجابة من خادم تسجيل الدخول (/be/retaapp/login)"
        elif http_status != 200:
            fail_layer = f"🔐 Auth Backend HTTP {http_status} (/be/retaapp/login)"
            fail_reason = f"خادم تسجيل الدخول أرجع خطأ HTTP {http_status}" + (f" ({api_msg})" if api_msg else "")
        else:
            fail_layer = f"🔐 Auth Login Rejected (code={api_code})"
            fail_reason = f"رفض تسجيل الدخول (status_code={api_code}): {api_msg or 'سبب غير معروف'}"

        return CheckResult(
            success=False,
            reason=fail_reason,
            duration_sec=duration,
            final_url=final_url,
            api_status_code=api_code,
            api_message=str(api_msg) if api_msg else None,
            http_status=http_status,
            screenshot_path=screenshot_path,
            post_login_apis_ok=not bool(post_errors),
            failure_layer=fail_layer,
            boot_sec=boot_sec,
            auth_sec=auth_sec,
            config_sec=config_sec,
        )

    except Exception as inner_exc:
        ts_str = datetime.now().strftime("%Y%m%d_%H%M%S")
        screenshot_path = SCREENSHOTS_DIR / f"failure_{ts_str}.png"
        try:
            page.screenshot(path=str(screenshot_path), full_page=False)
            prune_old_screenshots()
        except Exception:
            screenshot_path = None
        err_str = str(inner_exc)
        if "getmobileconfp" in err_str:
            layer = "🔑 Pre-Login Crypto Config (/getmobileconfp)"
        else:
            layer = "🌐 Frontend / Network / WAF Layer"
        return CheckResult(
            success=False,
            reason=err_str,
            duration_sec=round(time.monotonic() - start_time, 2),
            final_url=page.url if not page.is_closed() else "",
            http_status=login_state["http_status"],
            screenshot_path=screenshot_path,
            failure_layer=layer,
        )
    finally:
        try:
            context.close()
        except Exception:
            pass


def check_rta_login(
    logger: logging.Logger,
    shared_browser: Optional[Browser] = None,
    capture_success_screenshot: bool = False,
    check_core_services: bool = False,
    custom_urls: Optional[list[dict[str, Any]]] = None,
) -> CheckResult:
    load_dotenv(ENV_PATH, override=True)

    url = os.getenv("RTA_URL", "https://services.rta.gov.eg/").strip()
    username = os.getenv("RTA_USERNAME", "").strip()
    password = os.getenv("RTA_PASSWORD", "").strip()
    timeout_sec = int((os.getenv("LOGIN_TIMEOUT_SECONDS") or "45").strip() or "45")
    headless = str_to_bool(os.getenv("HEADLESS"), default=True)

    if not username or not password:
        return CheckResult(
            success=False,
            reason="بيانات الدخول (RTA_USERNAME أو RTA_PASSWORD) غير موجودة في الإعدادات",
            duration_sec=0.0,
        )

    with ACCOUNT_SESSION_LOCK:
        start_time = time.monotonic()
        try:
            if shared_browser is not None and shared_browser.is_connected():
                return _run_check_with_browser(
                    shared_browser,
                    url,
                    username,
                    password,
                    timeout_sec,
                    start_time,
                    capture_success_screenshot=capture_success_screenshot,
                    check_core_services=check_core_services,
                    custom_urls=custom_urls,
                    logger=logger,
                )

            with sync_playwright() as pw:
                browser = launch_browser(pw, headless=headless, logger=logger)
                try:
                    return _run_check_with_browser(
                        browser,
                        url,
                        username,
                        password,
                        timeout_sec,
                        start_time,
                        capture_success_screenshot=capture_success_screenshot,
                        check_core_services=check_core_services,
                        custom_urls=custom_urls,
                        logger=logger,
                    )
                finally:
                    try:
                        browser.close()
                    except Exception:
                        pass
        except Exception as exc:
            return CheckResult(
                success=False,
                reason=f"خطأ أثناء تشغيل المتصفح أو الاتصال بالموقع: {exc}",
                duration_sec=round(time.monotonic() - start_time, 2),
            )


def get_configured_chat_ids() -> list[str]:
    raw = (os.getenv("TELEGRAM_CHAT_ID") or "").strip()
    return [cid.strip() for cid in raw.split(",") if cid.strip()]


def auto_discover_telegram_chat_id(logger: logging.Logger, send_welcome: bool = True) -> Optional[str]:
    """Automatically detect TELEGRAM_CHAT_ID from getUpdates once the user presses Start on the bot."""
    load_dotenv(ENV_PATH, override=True)
    if not str_to_bool(os.getenv("TELEGRAM_ENABLED"), default=True):
        return None
    token = (os.getenv("TELEGRAM_BOT_TOKEN") or "").strip()
    existing_chat_id = (os.getenv("TELEGRAM_CHAT_ID") or "").strip()
    if existing_chat_id:
        return existing_chat_id
    if not token:
        return None

    try:
        resp = HTTP.get(f"https://api.telegram.org/bot{token}/getUpdates", params={"timeout": 2}, timeout=10)
        if not resp.ok:
            return None
        data = resp.json()
        results = data.get("result") or []
        for upd in reversed(results):
            msg = upd.get("message") or upd.get("channel_post") or upd.get("my_chat_member") or {}
            chat = msg.get("chat", {})
            if chat.get("id"):
                chat_id = str(chat["id"])
                chat_name = chat.get("first_name") or chat.get("title") or chat.get("username") or chat_id
                save_telegram_env(token, chat_id)
                load_dotenv(ENV_PATH, override=True)
                logger.info("🎉 تم التقاط وحفظ Telegram Chat ID تلقائياً: %s (%s)", chat_id, chat_name)
                if send_welcome:
                    send_test_notification(logger)
                return chat_id
    except Exception as exc:
        logger.debug("تعذر فحص getUpdates تلقائياً: %s", exc)
    return None


OUTAGE_INLINE_KEYBOARD: dict[str, Any] = {
    "inline_keyboard": [
        [
            {"text": "👷 Ack Outage", "callback_data": "act:ack"},
            {"text": "🔕 Mute 30m", "callback_data": "act:mute30"},
        ],
        [
            {"text": "🔄 Re-check Login", "callback_data": "act:check"},
            {"text": "🧩 Check Services", "callback_data": "act:services"},
        ],
    ]
}

PAUSE_INLINE_KEYBOARD: dict[str, Any] = {
    "inline_keyboard": [
        [
            {"text": "⏱️ 5m", "callback_data": "act:pause:5"},
            {"text": "⏱️ 10m", "callback_data": "act:pause:10"},
            {"text": "⏱️ 15m", "callback_data": "act:pause:15"},
            {"text": "⏱️ 30m", "callback_data": "act:pause:30"},
        ],
        [
            {"text": "➕ +5m", "callback_data": "act:pause:add5"},
            {"text": "▶️ Resume Checks Now", "callback_data": "act:resume"},
        ],
    ]
}

RESUME_INLINE_KEYBOARD: dict[str, Any] = {
    "inline_keyboard": [
        [
            {"text": "⏸️ Pause 5m", "callback_data": "act:pause:5"},
            {"text": "⏸️ Pause 15m", "callback_data": "act:pause:15"},
            {"text": "🔄 Live Check Now", "callback_data": "act:check"},
        ]
    ]
}


def _prune_migrated_extra_group(
    state: Optional[dict[str, Any]],
    old_chat_id: str,
    new_chat_id: str,
) -> None:
    if state is None:
        return
    configured = set(get_configured_chat_ids())
    extras = [str(g) for g in (state.get("extra_group_ids") or []) if str(g) and str(g) != old_chat_id]
    if new_chat_id and new_chat_id not in configured and new_chat_id not in extras:
        extras.append(new_chat_id)
    state["extra_group_ids"] = extras
    save_state_obj(state)


def send_telegram_to_chat(
    token: str,
    chat_id: str,
    message: str,
    screenshot_path: Optional[Path],
    logger: logging.Logger,
    include_action_buttons: bool = False,
    sent_chat_ids: Optional[set[str]] = None,
    state: Optional[dict[str, Any]] = None,
) -> bool:
    chat_id = str(chat_id).strip()
    if not chat_id:
        return False
    if sent_chat_ids is not None and chat_id in sent_chat_ids:
        return True

    try:
        if screenshot_path and screenshot_path.exists():
            data_payload: dict[str, Any] = {"chat_id": chat_id, "caption": message[:1024]}
            if include_action_buttons:
                data_payload["reply_markup"] = json.dumps(OUTAGE_INLINE_KEYBOARD)
            with screenshot_path.open("rb") as img_file:
                photo_resp = HTTP.post(
                    f"https://api.telegram.org/bot{token}/sendPhoto",
                    data=data_payload,
                    files={"photo": img_file},
                    timeout=25,
                )
            p_json = photo_resp.json() if photo_resp.headers.get("content-type", "").startswith("application/json") else {}
            migrated_id = (p_json.get("parameters") or {}).get("migrate_to_chat_id")
            if migrated_id:
                mig_str = str(migrated_id)
                _prune_migrated_extra_group(state, chat_id, mig_str)
                if sent_chat_ids is not None and mig_str in sent_chat_ids:
                    logger.info("تم تجاهل إرسال مكرر بعد ترقية الجروب (%s -> %s)", chat_id, mig_str)
                    return True
                return send_telegram_to_chat(
                    token, mig_str, message, screenshot_path, logger, include_action_buttons, sent_chat_ids, state
                )
            if photo_resp.status_code == 200 and p_json.get("ok"):
                if sent_chat_ids is not None:
                    sent_chat_ids.add(chat_id)
                logger.info("تم إرسال إشعار Telegram مع لقطة الشاشة بنجاح إلى chat_id=%s", chat_id)
                return True
            logger.warning("تعذر إرسال الصورة في Telegram، سيتم إرسال النص: %s", photo_resp.text)

        msg_json: dict[str, Any] = {
            "chat_id": chat_id,
            "text": message,
            "disable_web_page_preview": True,
        }
        if include_action_buttons:
            msg_json["reply_markup"] = OUTAGE_INLINE_KEYBOARD

        resp = HTTP.post(
            f"https://api.telegram.org/bot{token}/sendMessage",
            json=msg_json,
            timeout=15,
        )
        r_json = resp.json() if resp.headers.get("content-type", "").startswith("application/json") else {}
        migrated_id = (r_json.get("parameters") or {}).get("migrate_to_chat_id")
        if migrated_id:
            mig_str = str(migrated_id)
            _prune_migrated_extra_group(state, chat_id, mig_str)
            if sent_chat_ids is not None and mig_str in sent_chat_ids:
                logger.info("تم تجاهل إرسال مكرر بعد ترقية الجروب (%s -> %s)", chat_id, mig_str)
                return True
            return send_telegram_to_chat(
                token, mig_str, message, None, logger, include_action_buttons, sent_chat_ids, state
            )
        if resp.status_code == 200 and r_json.get("ok"):
            if sent_chat_ids is not None:
                sent_chat_ids.add(chat_id)
            logger.info("تم إرسال إشعار Telegram بنجاح إلى chat_id=%s", chat_id)
            return True
        logger.error("فشل إرسال رسالة Telegram إلى %s: %s", chat_id, resp.text)
    except Exception as exc:
        logger.error("خطأ أثناء الاتصال بـ Telegram API: %s", exc)
    return False


def send_telegram_alert(
    message: str,
    screenshot_path: Optional[Path],
    logger: logging.Logger,
    include_action_buttons: bool = False,
    sent_chat_ids: Optional[set[str]] = None,
    state: Optional[dict[str, Any]] = None,
) -> bool:
    token = (os.getenv("TELEGRAM_BOT_TOKEN") or "").strip()
    chat_ids = list(dict.fromkeys(get_configured_chat_ids()))

    if token and not chat_ids:
        discovered = auto_discover_telegram_chat_id(logger, send_welcome=False)
        if discovered:
            chat_ids = [discovered]

    if not token or not chat_ids:
        logger.warning("بانتظار الضغط على Start في بوت تليجرام لالتقاط TELEGRAM_CHAT_ID تلقائياً.")
        return False

    if sent_chat_ids is None:
        sent_chat_ids = set()

    any_sent = False
    for chat_id in chat_ids:
        any_sent = (
            send_telegram_to_chat(
                token, chat_id, message, screenshot_path, logger, include_action_buttons, sent_chat_ids, state
            )
            or any_sent
        )
    return any_sent


def send_sms_alert(message: str, logger: logging.Logger) -> bool:
    provider = (os.getenv("SMS_PROVIDER") or "").strip().lower() or "textbee"
    to_numbers_raw = (os.getenv("SMS_TO_NUMBER") or "").strip()
    recipients = [
        (num.strip() if num.strip().startswith("+") else f"+{num.strip()}")
        for num in to_numbers_raw.split(",")
        if num.strip()
    ]

    if not recipients and provider in ("textbee", "smsgate", "vonage", "twilio", "smsmisr"):
        logger.warning("لم يتم تحديد رقم الهاتف المستلم SMS_TO_NUMBER.")
        return False

    short_sms = message[:450]

    try:
        if provider == "textbee":
            api_key = (os.getenv("TEXTBEE_API_KEY") or "").strip()
            device_id = (os.getenv("TEXTBEE_DEVICE_ID") or "").strip()
            if not api_key:
                logger.warning("بيانات TextBee غير مكتملة (TEXTBEE_API_KEY مفقود).")
                return False

            headers = {"x-api-key": api_key, "Content-Type": "application/json"}
            payload: dict[str, Any] = {"recipients": recipients, "message": short_sms}
            url = (
                f"https://api.textbee.dev/api/v1/gateway/devices/{device_id}/send-sms"
                if device_id
                else "https://api.textbee.dev/api/v1/gateway/send-sms"
            )
            resp = HTTP.post(url, headers=headers, json=payload, timeout=20)
            if resp.status_code == 404 and device_id:
                payload["deviceId"] = device_id
                resp = HTTP.post(
                    "https://api.textbee.dev/api/v1/gateway/send-sms",
                    headers=headers,
                    json=payload,
                    timeout=20,
                )
            if resp.ok:
                logger.info("تم إرسال رسالة SMS مجانية عبر TextBee إلى %s", ",".join(recipients))
                return True
            logger.error("فشل إرسال SMS عبر TextBee (%d): %s", resp.status_code, resp.text)
            return False

        if provider == "smsgate":
            sg_user = (os.getenv("SMSGATE_USERNAME") or "").strip()
            sg_pass = (os.getenv("SMSGATE_PASSWORD") or "").strip()
            sg_url = (os.getenv("SMSGATE_API_URL") or "").strip() or "https://api.sms-gate.app/3rdparty/v1/message"
            if not (sg_user and sg_pass):
                logger.warning("بيانات SMSGate غير مكتملة (SMSGATE_USERNAME / SMSGATE_PASSWORD).")
                return False

            resp = HTTP.post(
                sg_url,
                auth=(sg_user, sg_pass),
                json={"phoneNumbers": recipients, "message": short_sms},
                timeout=20,
            )
            if resp.ok:
                logger.info("تم إرسال رسالة SMS مجانية عبر SMSGate إلى %s", ",".join(recipients))
                return True
            logger.error("فشل إرسال SMS عبر SMSGate (%d): %s", resp.status_code, resp.text)
            return False

        if provider == "vonage":
            v_key = (os.getenv("VONAGE_API_KEY") or "").strip()
            v_secret = (os.getenv("VONAGE_API_SECRET") or "").strip()
            v_from = (os.getenv("VONAGE_FROM") or "").strip() or "Vonage APIs"
            if not (v_key and v_secret):
                logger.warning("بيانات Vonage غير مكتملة (VONAGE_API_KEY / VONAGE_API_SECRET).")
                return False

            msg_type = "text" if short_sms.isascii() else "unicode"
            any_ok = False
            for rec in recipients:
                resp = HTTP.post(
                    "https://rest.nexmo.com/sms/json",
                    json={
                        "api_key": v_key,
                        "api_secret": v_secret,
                        "from": v_from,
                        "to": rec.lstrip("+"),
                        "text": short_sms,
                        "type": msg_type,
                    },
                    timeout=15,
                )
                data = resp.json() if resp.ok else {}
                msgs = data.get("messages") or [{}]
                if resp.ok and str(msgs[0].get("status")) == "0":
                    logger.info("تم إرسال SMS عبر Vonage إلى %s", rec)
                    any_ok = True
                else:
                    logger.error("فشل إرسال SMS عبر Vonage إلى %s: %s", rec, resp.text)
            return any_ok

        if provider == "twilio":
            sid = (os.getenv("TWILIO_ACCOUNT_SID") or "").strip()
            auth_token = (os.getenv("TWILIO_AUTH_TOKEN") or "").strip()
            from_number = (os.getenv("TWILIO_FROM_NUMBER") or "").strip()
            if not (sid and auth_token and from_number):
                logger.warning("بيانات Twilio غير مكتملة في الإعدادات.")
                return False

            any_ok = False
            for rec in recipients:
                resp = HTTP.post(
                    f"https://api.twilio.com/2010-04-01/Accounts/{sid}/Messages.json",
                    auth=(sid, auth_token),
                    data={"From": from_number, "To": rec, "Body": short_sms},
                    timeout=15,
                )
                if resp.status_code in (200, 201):
                    logger.info("تم إرسال رسالة SMS عبر Twilio إلى %s", rec)
                    any_ok = True
                else:
                    logger.error("فشل إرسال SMS عبر Twilio إلى %s: %s", rec, resp.text)
            return any_ok

        if provider == "smsmisr":
            env_mode = (os.getenv("SMSMISR_ENVIRONMENT") or "1").strip() or "1"
            sms_user = (os.getenv("SMSMISR_USERNAME") or "").strip()
            sms_pass = (os.getenv("SMSMISR_PASSWORD") or "").strip()
            sender = (os.getenv("SMSMISR_SENDER") or "").strip()
            if not (sms_user and sms_pass and sender):
                logger.warning("بيانات SMSMisr غير مكتملة في الإعدادات.")
                return False

            mobile_csv = ",".join(r.lstrip("+") for r in recipients)
            resp = HTTP.post(
                "https://smsmisr.com/api/SMS/",
                json={
                    "environment": int(env_mode),
                    "username": sms_user,
                    "password": sms_pass,
                    "sender": sender,
                    "mobile": mobile_csv,
                    "language": 1 if short_sms.isascii() else 2,
                    "message": short_sms,
                },
                timeout=15,
            )
            if resp.ok:
                logger.info("تم إرسال رسالة SMS عبر SMSMisr إلى %s: %s", mobile_csv, resp.text)
                return True
            logger.error("فشل إرسال SMS عبر SMSMisr: %s", resp.text)
            return False

        if provider == "webhook":
            webhook_url = (os.getenv("SMS_WEBHOOK_URL") or "").strip()
            if not webhook_url:
                logger.warning("لم يتم ضبط SMS_WEBHOOK_URL.")
                return False
            resp = HTTP.post(
                webhook_url,
                json={"to": recipients, "message": short_sms, "timestamp": datetime.now().isoformat()},
                timeout=15,
            )
            if resp.ok:
                logger.info("تم إرسال تنبيه عبر SMS Webhook بنجاح")
                return True
            logger.error("فشل إرسال SMS Webhook: %s", resp.text)
            return False

        logger.error("مزود SMS غير معروف: %s", provider)
        return False
    except Exception as exc:
        logger.error("خطأ أثناء إرسال SMS: %s", exc)
        return False


def send_telegram_voice_call(
    message: str,
    logger: logging.Logger,
    target_override: Optional[list[str]] = None,
) -> bool:
    """Ring Telegram app with an incoming voice call via CallMeBot (100% Free Unlimited)."""
    if target_override:
        users = list(dict.fromkeys(u.strip() for u in target_override if u.strip()))
    else:
        users_raw = (os.getenv("CALLMEBOT_TELEGRAM_USERS") or "").strip()
        if not users_raw:
            return False
        users = list(dict.fromkeys(u.strip() for u in users_raw.split(",") if u.strip()))
    if not users:
        return False
    voice_lang = (os.getenv("CALLMEBOT_VOICE_LANG") or "en-US-Standard-C").strip() or "en-US-Standard-C"

    def _dial_one(user: str) -> bool:
        target = user if (user.startswith("@") or user.startswith("+")) else (f"+2{user}" if user.startswith("01") else f"@{user}")
        local_http = create_http_session()
        try:
            call_url = (
                f"http://api.callmebot.com/start.php?user={target}"
                f"&text={quote_plus(message[:240])}&lang={quote_plus(voice_lang)}&rpt=2&cc=no&timeout=45"
            )
            resp = local_http.get(call_url, timeout=30)
            body_txt = resp.text[:350]
            if resp.ok and ("Autorization OK" in body_txt or "Call" in body_txt or "Queued" in body_txt):
                logger.info("📞 تم بدء مكالمة صوتية على تليجرام عبر CallMeBot إلى %s", target)
                return True
            if "not authorized" in body_txt.lower() or "authorize" in body_txt.lower():
                logger.warning("📞 حساب %s لم يفعّل تصريح CallMeBot بعد (https://api2.callmebot.com/txt/auth.php)", target)
                return False
            logger.info("📞 استجابة مكالمة تليجرام (%s): %s", target, body_txt.strip())
            return resp.ok
        except Exception as exc:
            logger.error("خطأ أثناء بدء مكالمة تليجرام لـ %s: %s", target, exc)
            return False

    # Dial all team members simultaneously in parallel so everyone rings at the exact same second
    with ThreadPoolExecutor(max_workers=max(1, len(users))) as pool:
        results = list(pool.map(_dial_one, users))
    return any(results)


def send_phone_voice_call(message: str, logger: logging.Logger) -> bool:
    """Place a real cellular TTS voice call via Vonage Voice API or Twilio Voice API."""
    provider = (os.getenv("VOICE_CALL_PROVIDER") or "vonage").strip().lower() or "vonage"
    to_numbers_raw = (os.getenv("VOICE_TO_NUMBER") or os.getenv("SMS_TO_NUMBER") or "").strip()
    recipients = [
        (num.strip() if num.strip().startswith("+") else f"+{num.strip()}")
        for num in to_numbers_raw.split(",")
        if num.strip()
    ]
    if not recipients:
        return False

    spoken_text = f"{message}. Repeating: {message}."

    try:
        if provider == "vonage":
            app_id = (os.getenv("VONAGE_APPLICATION_ID") or "").strip()
            priv_b64 = (os.getenv("VONAGE_PRIVATE_KEY_B64") or "").strip()
            if not (app_id and priv_b64):
                logger.warning("بيانات مكالمات Vonage الصوتية غير مكتملة (VONAGE_APPLICATION_ID / VONAGE_PRIVATE_KEY_B64).")
                return False

            priv_pem = base64.b64decode(priv_b64).decode("utf-8")
            now_int = int(time.time())
            token_jwt = jwt.encode(
                {
                    "application_id": app_id,
                    "iat": now_int,
                    "exp": now_int + 300,
                    "jti": str(uuid.uuid4()),
                },
                priv_pem,
                algorithm="RS256",
            )
            voice_from = (os.getenv("VONAGE_VOICE_FROM") or "").strip()
            headers = {"Authorization": f"Bearer {token_jwt}", "Content-Type": "application/json"}

            any_ok = False
            for rec in recipients:
                payload: dict[str, Any] = {
                    "to": [{"type": "phone", "number": rec.lstrip("+")}],
                    "ncco": [{"action": "talk", "text": spoken_text, "language": "en-US"}],
                }
                if voice_from:
                    payload["from"] = {"type": "phone", "number": voice_from.lstrip("+")}
                else:
                    payload["random_phone_number"] = True

                resp = HTTP.post("https://api.nexmo.com/v1/calls", headers=headers, json=payload, timeout=20)
                if resp.status_code >= 400 and not voice_from:
                    payload.pop("random_phone_number", None)
                    payload["from"] = {"type": "phone", "number": rec.lstrip("+")}
                    resp = HTTP.post("https://api.nexmo.com/v1/calls", headers=headers, json=payload, timeout=20)

                if resp.status_code in (200, 201):
                    logger.info("☎️ تم بدء مكالمة هاتفية حقيقية عبر Vonage إلى %s", rec)
                    any_ok = True
                else:
                    logger.error("فشل بدء مكالمة هاتفية عبر Vonage إلى %s (%d): %s", rec, resp.status_code, resp.text)
            return any_ok

        if provider == "twilio":
            sid = (os.getenv("TWILIO_ACCOUNT_SID") or "").strip()
            auth_token = (os.getenv("TWILIO_AUTH_TOKEN") or "").strip()
            from_number = (os.getenv("TWILIO_FROM_NUMBER") or "").strip()
            if not (sid and auth_token and from_number):
                return False

            any_ok = False
            twiml = f"<Response><Say language='en-US' loop='2'>{message}</Say></Response>"
            for rec in recipients:
                resp = HTTP.post(
                    f"https://api.twilio.com/2010-04-01/Accounts/{sid}/Calls.json",
                    auth=(sid, auth_token),
                    data={"From": from_number, "To": rec, "Twiml": twiml},
                    timeout=20,
                )
                if resp.status_code in (200, 201):
                    logger.info("☎️ تم بدء مكالمة هاتفية عبر Twilio إلى %s", rec)
                    any_ok = True
                else:
                    logger.error("فشل مكالمة Twilio إلى %s: %s", rec, resp.text)
            return any_ok
    except Exception as exc:
        logger.error("خطأ أثناء إجراء المكالمة الهاتفية: %s", exc)
    return False


def dispatch_notifications(
    message: str,
    screenshot_path: Optional[Path],
    logger: logging.Logger,
    sms_message: Optional[str] = None,
    include_sms: bool = True,
    tg_call_targets: Optional[list[str]] = None,
    include_action_buttons: bool = False,
    sent_chat_ids: Optional[set[str]] = None,
    state: Optional[dict[str, Any]] = None,
) -> bool:
    load_dotenv(ENV_PATH, override=True)
    tg_enabled = str_to_bool(os.getenv("TELEGRAM_ENABLED"), default=True)
    sms_enabled = str_to_bool(os.getenv("SMS_ENABLED"), default=False) and include_sms
    tg_call_enabled = str_to_bool(os.getenv("TELEGRAM_CALL_ENABLED"), default=False) and include_sms
    phone_call_enabled = str_to_bool(os.getenv("PHONE_CALL_ENABLED"), default=False) and include_sms

    sent_any = False
    if tg_enabled:
        sent_any = (
            send_telegram_alert(
                message, screenshot_path, logger, include_action_buttons, sent_chat_ids=sent_chat_ids, state=state
            )
            or sent_any
        )
    if sms_enabled:
        sent_any = send_sms_alert(sms_message or message, logger) or sent_any
    if tg_call_enabled:
        sent_any = send_telegram_voice_call(sms_message or message, logger, target_override=tg_call_targets) or sent_any
    if phone_call_enabled:
        sent_any = send_phone_voice_call(sms_message or message, logger) or sent_any

    if not (tg_enabled or sms_enabled or tg_call_enabled or phone_call_enabled):
        logger.warning("جميع قنوات الإشعارات معطلة في الإعدادات")
    return sent_any


def format_human_duration(seconds: float) -> str:
    sec = max(0, int(round(seconds)))
    if sec < 60:
        return f"{sec}s"
    mins, rem_s = divmod(sec, 60)
    if mins < 60:
        return f"{mins}m {rem_s}s"
    hrs, rem_m = divmod(mins, 60)
    return f"{hrs}h {rem_m}m {rem_s}s"


def check_ssl_certificate(target_url: str = "https://services.rta.gov.eg/") -> dict[str, Any]:
    """Inspect TLS/SSL certificate expiration and issuer for target_url."""
    parsed = urlparse(target_url)
    host = parsed.hostname or "services.rta.gov.eg"
    port = parsed.port or 443
    ctx = ssl.create_default_context()
    with socket.create_connection((host, port), timeout=10) as sock:
        with ctx.wrap_socket(sock, server_hostname=host) as ssock:
            cert = ssock.getpeercert()

    not_after_str = cert.get("notAfter", "")
    # Format e.g. 'Nov 15 23:59:59 2027 GMT'
    exp_dt = datetime.strptime(not_after_str, "%b %d %H:%M:%S %Y %Z")
    days_left = (exp_dt - datetime.now(timezone.utc).replace(tzinfo=None)).days
    issuer_parts = dict(x[0] for x in cert.get("issuer", []))
    issuer_name = issuer_parts.get("organizationName") or issuer_parts.get("commonName") or "Unknown CA"
    return {
        "host": host,
        "days_left": days_left,
        "expires_at": exp_dt.strftime("%Y-%m-%d"),
        "issuer": issuer_name,
    }


def maybe_check_ssl_expiry(state: dict[str, Any], logger: logging.Logger) -> None:
    stats = state.setdefault("stats", default_stats())
    today_str = datetime.now().strftime("%Y-%m-%d")
    if stats.get("last_ssl_check_date") == today_str and stats.get("ssl_days_left") is not None:
        return

    try:
        url = os.getenv("RTA_URL", "https://services.rta.gov.eg/").strip()
        info = check_ssl_certificate(url)
        days_left = int(info["days_left"])
        stats["ssl_days_left"] = days_left
        stats["ssl_expires_at"] = info["expires_at"]
        stats["ssl_issuer"] = info["issuer"]
        stats["last_ssl_check_date"] = today_str
        save_state_obj(state)

        warn_days = int((os.getenv("SSL_WARN_DAYS") or "14").strip() or "14")
        if days_left <= warn_days and stats.get("last_ssl_alert_date") != today_str:
            warn_msg = (
                f"Dear TaxOps Team, Warning: RETA SSL Certificate expires in {days_left} days "
                f"({info['expires_at']} | Issuer: {info['issuer']})!"
            )
            dispatch_all_targets(state, warn_msg, screenshot_path=None, logger=logger, include_sms=False)
            stats["last_ssl_alert_date"] = today_str
            save_state_obj(state)
    except Exception as exc:
        logger.debug("تعذر فحص شهادة SSL: %s", exc)


def maybe_check_ocr_dependencies(state: dict[str, Any], ocr_urls: list[str], logger: logging.Logger) -> None:
    """Check health & SSL certificate validity of external OCR servers linked in RETA getmobileconfp."""
    now_ts = time.time()
    ocr_state = state.setdefault("ocr_health", {"ok": None, "last_checked_ts": 0.0, "summary": "Pending", "ssl_min_days": None})
    if ocr_urls:
        ocr_state["urls"] = ocr_urls
    urls_to_check = ocr_state.get("urls") or []
    if not urls_to_check:
        return
    # Re-check every 60s when currently degraded so recovery is detected quickly, or every 600s when healthy
    recheck_interval = 60 if ocr_state.get("ok") is False else 600
    if (now_ts - float(ocr_state.get("last_checked_ts") or 0.0)) < recheck_interval and ocr_state.get("ok") is not None:
        return

    all_ok = True
    min_ssl_days: Optional[int] = None
    issues: list[str] = []
    checked_ssl_hosts: set[str] = set()

    for u in urls_to_check:
        parsed = urlparse(u)
        host = parsed.hostname or u
        ep_ok = False
        ep_issue = ""
        for attempt in range(2):
            try:
                if parsed.scheme == "https" and host not in checked_ssl_hosts:
                    ssl_info = check_ssl_certificate(u)
                    checked_ssl_hosts.add(host)
                    d_left = int(ssl_info["days_left"])
                    min_ssl_days = d_left if min_ssl_days is None else min(min_ssl_days, d_left)
                    if d_left <= 14:
                        issues.append(f"{host} SSL expires in {d_left}d")
                # HTTP reachability (2xx/3xx/401/403/404/405 all confirm the API server is alive; >=500 or timeout = server down)
                r = HTTP.get(u, timeout=15)
                if r.status_code < 500:
                    ep_ok = True
                    break
                ep_issue = f"{host} HTTP {r.status_code}"
            except Exception as exc:
                ep_issue = f"{host} unreachable ({exc.__class__.__name__})"
            if attempt == 0:
                time.sleep(2.5)
        if not ep_ok:
            all_ok = False
            issues.append(ep_issue)

    prev_ocr_ok = ocr_state.get("ok")
    now_str = datetime.now().strftime("%Y-%m-%d %H:%M:%S")
    ocr_state["ok"] = all_ok
    ocr_state["last_checked_ts"] = now_ts
    ocr_state["last_checked"] = now_str
    ocr_state["ssl_min_days"] = min_ssl_days
    ocr_state["summary"] = f"Healthy ({len(urls_to_check)} endpoints)" if all_ok and not issues else "; ".join(issues)

    if not all_ok:
        logger.warning("🆔 تحذير فحص خوادم OCR: %s", ocr_state["summary"])

    if not all_ok and prev_ocr_ok is not False:
        ocr_state["started_ts"] = now_ts
        incidents = state.setdefault("incidents", [])
        incidents.append(
            {
                "started_at": now_str,
                "ended_at": None,
                "duration_str": "Ongoing 🔴",
                "layer": "🆔 Linked OCR Servers",
                "acked_by": "",
            }
        )
        if len(incidents) > 50:
            state["incidents"] = incidents[-50:]
        if not is_alerts_muted(state):
            msg = f"Dear TaxOps Team, Warning: RETA Linked OCR Server Issue Detected ({ocr_state['summary']})"
            dispatch_all_targets(state, msg, screenshot_path=None, logger=logger, include_sms=False)
    elif all_ok:
        started_ts = ocr_state.get("started_ts")
        down_dur = format_human_duration(now_ts - float(started_ts)) if started_ts else "Recovered"
        ocr_state["started_ts"] = None
        closed_any_ocr = False
        for inc in reversed(state.get("incidents") or []):
            if inc.get("ended_at") is None and "OCR" in str(inc.get("layer") or ""):
                inc["ended_at"] = now_str
                inc["duration_str"] = down_dur
                closed_any_ocr = True
        if (prev_ocr_ok is False or closed_any_ocr) and not is_alerts_muted(state):
            dispatch_all_targets(
                state,
                f"Dear TaxOps Team, RETA Linked OCR Servers are Back Up (OK)\n⏱️ Downtime: {down_dur}",
                screenshot_path=None,
                logger=logger,
                include_sms=False,
            )

    save_state_obj(state)


def build_sla_csv_bytes(state: dict[str, Any]) -> bytes:
    """Generate an Excel-friendly UTF-8-BOM CSV file with SLA summary, service matrix, telemetry, and outage history."""
    buf = io.StringIO()
    writer = csv.writer(buf)
    stats = state.get("stats") or default_stats()
    w_checks = int(stats.get("window_checks", 0))
    w_ok = int(stats.get("window_ok", 0))
    uptime_pct = round((w_ok / w_checks) * 100, 2) if w_checks > 0 else 100.0
    avg_sec = round(float(stats.get("window_duration_sum", 0.0)) / w_ok, 2) if w_ok > 0 else 0.0

    writer.writerow(["RETA Citizen Portal — TaxOps SLA & Incident Report"])
    writer.writerow(["Generated At (Cairo)", datetime.now().strftime("%Y-%m-%d %H:%M:%S")])
    writer.writerow([])
    writer.writerow(["Metric", "Value"])
    writer.writerow(["Portal Login Status", "UP" if state.get("last_ok") else "DOWN"])
    writer.writerow(["Rolling Uptime SLA (%)", f"{uptime_pct}%"])
    writer.writerow(["Verified Checks", w_checks])
    writer.writerow(["Confirmed Outages", stats.get("window_outages", 0)])
    writer.writerow(["Latest Login Speed (s)", stats.get("last_duration_sec", 0.0)])
    writer.writerow(["Average Login Speed (s)", avg_sec])
    writer.writerow(["Max Login Speed (s)", stats.get("window_max_sec", 0.0)])
    writer.writerow(["Boot Step (s)", stats.get("last_boot_sec", 0.0)])
    writer.writerow(["Auth Step (s)", stats.get("last_auth_sec", 0.0)])
    writer.writerow(["Config/Home Step (s)", stats.get("last_config_sec", 0.0)])
    writer.writerow(["SSL Certificate Days Remaining", stats.get("ssl_days_left", "")])
    writer.writerow(["SSL Expiry Date", stats.get("ssl_expires_at", "")])
    ocr_h = state.get("ocr_health") or {}
    writer.writerow(["Linked OCR Servers", ocr_h.get("summary", "Pending")])

    writer.writerow([])
    writer.writerow(["Core Tax Microservice / Monitored URL", "Endpoint / URL", "Status", "Latency (s)", "Last Checked"])
    for sk, meta in get_all_service_defs(state).items():
        sv = (state.get("services") or {}).get(sk) or {}
        st_lbl = "UP" if sv.get("ok") is True else ("DOWN" if sv.get("ok") is False else "Pending")
        writer.writerow([meta["label"], meta["endpoint"], st_lbl, sv.get("latency_sec", 0.0), sv.get("last_checked", "")])

    writer.writerow([])
    writer.writerow(["Incident Started", "Incident Ended", "Total Duration", "Affected Layer", "Acknowledged By"])
    for inc in reversed(state.get("incidents") or []):
        writer.writerow([
            inc.get("started_at", ""),
            inc.get("ended_at") or "Ongoing",
            inc.get("duration_str", ""),
            inc.get("layer", ""),
            inc.get("acked_by", ""),
        ])

    writer.writerow([])
    writer.writerow(["Recent Check Time", "Result", "Total (s)", "Boot (s)", "Auth (s)", "Config/Home (s)"])
    for pt in reversed((state.get("latency_series") or [])[-60:]):
        writer.writerow([
            pt.get("t", ""),
            "OK" if pt.get("ok") else "FAIL",
            pt.get("total", 0.0),
            pt.get("boot", 0.0),
            pt.get("auth", 0.0),
            pt.get("config", 0.0),
        ])

    # UTF-8 with BOM so Microsoft Excel on Windows opens Arabic & English columns cleanly
    return buf.getvalue().encode("utf-8-sig")


def ping_deadman_heartbeat(logger: logging.Logger) -> None:
    ping_url = (os.getenv("HEARTBEAT_PING_URL") or "").strip()
    if not ping_url:
        return
    try:
        HTTP.get(ping_url, timeout=8)
    except Exception as exc:
        logger.debug("تعذر إرسال نبضة Heartbeat: %s", exc)


def _short_failure_reason(reason: str) -> str:
    txt = str(reason or "").split("Call log:")[0].strip()
    txt = " ".join(txt.splitlines()).strip()
    if len(txt) > 180:
        txt = txt[:177] + "..."
    return txt or "Portal did not respond"


def format_failure_alert(res: CheckResult, consecutive_failures: int) -> str:
    headline = (os.getenv("ALERT_MESSAGE") or "").strip() or "Dear TaxOps Team, RETA Down Please Check"
    layer = res.failure_layer or "🌐 Portal / Login Service"
    short_reason = _short_failure_reason(res.reason)
    return (
        f"{headline}\n"
        f"🔍 Layer: {layer}\n"
        f"❌ Reason: {short_reason}\n"
        "💡 Send /ack in group once handled to pause repeat calls."
    )


def format_sms_and_voice_alert() -> str:
    return (os.getenv("ALERT_MESSAGE") or "").strip() or "Dear TaxOps Team, RETA Down Please Check"


def format_recovery_alert(res: CheckResult, previous_failures: int, downtime_sec: Optional[float] = None) -> str:
    headline = (os.getenv("RECOVERY_MESSAGE") or "").strip() or "Dear TaxOps Team, RETA is Back Up (Login OK)"
    if downtime_sec is not None and downtime_sec > 0:
        return f"{headline}\n⏱️ Total Downtime: {format_human_duration(downtime_sec)}"
    return headline


def format_slow_warning(res: CheckResult, threshold_sec: float) -> str:
    custom = (os.getenv("SLOW_WARNING_MESSAGE") or "").strip()
    if custom:
        return custom
    return (
        f"Dear TaxOps Team, Warning: RETA Login is Slow ({res.duration_sec}s > {int(threshold_sec)}s)\n"
        f"⏱️ Breakdown: 🌐 Boot {res.boot_sec}s | 🔐 Auth {res.auth_sec}s | 📎 Config/Home {res.config_sec}s"
    )


def default_stats() -> dict[str, Any]:
    return {
        "window_checks": 0,
        "window_ok": 0,
        "window_outages": 0,
        "window_duration_sum": 0.0,
        "window_max_sec": 0.0,
        "last_duration_sec": 0.0,
        "last_boot_sec": 0.0,
        "last_auth_sec": 0.0,
        "last_config_sec": 0.0,
        "last_report_date": "",
        "ssl_days_left": None,
        "ssl_expires_at": "",
        "ssl_issuer": "",
        "last_ssl_check_date": "",
        "last_ssl_alert_date": "",
        "last_pages_sync_ts": 0.0,
    }


def default_services_state(state: Optional[dict[str, Any]] = None) -> dict[str, dict[str, Any]]:
    return {
        k: {
            "label": meta["label"],
            "endpoint": meta["endpoint"],
            "ok": None,
            "latency_sec": 0.0,
            "last_checked": "",
            "error": "",
            "consecutive_failures": 0,
            "started_ts": None,
            "last_call_ts": 0.0,
            "acked": False,
            "acked_by": "",
        }
        for k, meta in get_all_service_defs(state).items()
    }


def sync_services_state_with_defs(state: dict[str, Any]) -> dict[str, dict[str, Any]]:
    defs = get_all_service_defs(state)
    defaults = default_services_state(state)
    cur = state.get("services") if isinstance(state.get("services"), dict) else {}
    synced: dict[str, dict[str, Any]] = {}
    for sk, d_val in defaults.items():
        entry = dict(d_val)
        if sk in cur and isinstance(cur[sk], dict):
            entry.update(cur[sk])
        entry["label"] = defs[sk]["label"]
        entry["endpoint"] = defs[sk]["endpoint"]
        synced[sk] = entry
    state["services"] = synced
    return synced


def load_state() -> dict[str, Any]:
    base: dict[str, Any] = {
        "consecutive_failures": 0,
        "consecutive_slow": 0,
        "slow_alert_active": False,
        "incident_acked": False,
        "incident_acked_by": "",
        "outage_started_ts": None,
        "last_escalation_call_ts": 0.0,
        "last_services_check_ts": 0.0,
        "mute_until_ts": 0.0,
        "pause_until_ts": 0.0,
        "paused_by": "",
        "pause_active_notified": False,
        "primary_oncall": "all",
        "last_ok": None,
        "last_reason": "",
        "updated_at": "",
        "last_telegram_update_id": None,
        "extra_group_ids": [],
        "custom_urls": [dict(x) for x in DEFAULT_DYNAMIC_URLS],
        "custom_urls_rev": 0.0,
        "incidents": [],
        "latency_series": [],
        "services": {},
        "stats": default_stats(),
    }
    base["services"] = default_services_state(base)
    local_loaded = False
    try:
        if STATE_PATH.exists():
            loaded = json.loads(STATE_PATH.read_text(encoding="utf-8"))
            if isinstance(loaded, dict):
                local_loaded = True
                merged_stats = {**default_stats(), **(loaded.get("stats") or {})}
                raw_loaded_svcs = loaded.get("services") if isinstance(loaded.get("services"), dict) else {}
                base.update(loaded)
                base["custom_urls"] = get_custom_urls(base)
                base["stats"] = merged_stats
                base["services"] = raw_loaded_svcs
                sync_services_state_with_defs(base)
    except Exception:
        pass

    # Hydrate Ack / Mute / Custom URLs / Open Outage state from live GitHub Pages status.json across worker relays!
    repo_env = (os.getenv("GITHUB_REPOSITORY") or "").strip()
    if repo_env:
        try:
            rem: Optional[dict[str, Any]] = None
            gh_pat = (os.getenv("GH_PAT") or "").strip()
            if gh_pat:
                r_api = HTTP.get(
                    f"https://api.github.com/repos/{repo_env}/contents/status.json?ref=gh-pages",
                    headers={"Authorization": f"Bearer {gh_pat}", "Accept": "application/vnd.github+json"},
                    timeout=8,
                )
                if r_api.status_code == 200:
                    rem = json.loads(base64.b64decode(r_api.json().get("content", "")).decode("utf-8"))
            if rem is None:
                r_rem = HTTP.get(f"{get_dashboard_url().rstrip('/')}/status.json?t={int(time.time())}", timeout=8)
                if r_rem.status_code == 200:
                    rem = r_rem.json()
            if isinstance(rem, dict):
                rem_u_rev = float(rem.get("custom_urls_rev") or 0.0)
                if rem_u_rev > float(base.get("custom_urls_rev") or 0.0) and isinstance(rem.get("custom_urls"), list):
                    base["custom_urls"] = get_custom_urls({"custom_urls": rem["custom_urls"]})
                    base["custom_urls_rev"] = rem_u_rev
                    sync_services_state_with_defs(base)
                rem_mute = float(rem.get("mute_until_ts") or 0.0)
                if rem_mute > float(base.get("mute_until_ts") or 0.0):
                    base["mute_until_ts"] = rem_mute
                rem_pause = float(rem.get("pause_until_ts") or 0.0)
                if rem_pause > float(base.get("pause_until_ts") or 0.0):
                    base["pause_until_ts"] = rem_pause
                    base["paused_by"] = str(rem.get("paused_by") or base.get("paused_by") or "Telegram")
                    if rem_pause > time.time():
                        base["pause_active_notified"] = True
                if rem.get("incident_acked") and not base.get("incident_acked"):
                    base["incident_acked"] = True
                    base["incident_acked_by"] = str(rem.get("incident_acked_by") or "Acked")
                for sk, r_sv in (rem.get("services") or {}).items():
                    if sk in base["services"] and isinstance(r_sv, dict):
                        cur_sv = base["services"][sk]
                        if not local_loaded and r_sv.get("ok") is not None:
                            cur_sv["ok"] = r_sv.get("ok")
                            cur_sv["latency_sec"] = float(r_sv.get("latency_sec") or 0.0)
                            cur_sv["last_checked"] = str(r_sv.get("last_checked") or "")
                            if r_sv.get("ok") is False:
                                cur_sv["consecutive_failures"] = max(1, int(r_sv.get("consecutive_failures") or 1))
                        if r_sv.get("acked") and (cur_sv.get("ok") is False or r_sv.get("ok") is False):
                            cur_sv["ok"] = False
                            cur_sv["consecutive_failures"] = max(1, int(cur_sv.get("consecutive_failures") or 1))
                            cur_sv["acked"] = True
                            cur_sv["acked_by"] = str(r_sv.get("acked_by") or base.get("incident_acked_by") or "Acked")
                if not base.get("incidents") and rem.get("incidents"):
                    base["incidents"] = rem["incidents"][-50:]
        except Exception:
            pass
    sync_services_state_with_defs(base)
    return base


def get_dashboard_url() -> str:
    repo = (os.getenv("GITHUB_REPOSITORY") or "RafaatEF/rta-login-monitor").strip()
    if "/" in repo:
        owner, name = repo.split("/", 1)
        return f"https://{owner.lower()}.github.io/{name}/"
    return "https://rafaatef.github.io/rta-login-monitor/"


_GH_PAGES_SYNC_LOCK = threading.Lock()


def publish_status_to_gh_pages(state: dict[str, Any], logger: logging.Logger, force: bool = False) -> None:
    """Publish sanitized public metrics JSON to gh-pages branch for the live Web Status Dashboard."""
    gh_pat = (os.getenv("GH_PAT") or "").strip()
    repo = (os.getenv("GITHUB_REPOSITORY") or "").strip()
    if not (gh_pat and repo):
        return

    with _GH_PAGES_SYNC_LOCK:
        stats = state.setdefault("stats", default_stats())
        now_ts = time.time()
        if not force and (now_ts - float(stats.get("last_pages_sync_ts") or 0.0)) < 290:
            return

        w_checks = int(stats.get("window_checks", 0))
        w_ok = int(stats.get("window_ok", 0))
        uptime_pct = round((w_ok / w_checks) * 100, 2) if w_checks > 0 else 100.0
        avg_sec = round(float(stats.get("window_duration_sum", 0.0)) / w_ok, 2) if w_ok > 0 else 0.0

        sync_services_state_with_defs(state)
        public_svcs = {}
        for sk in get_all_service_defs(state):
            sv = (state.get("services") or {}).get(sk) or {}
            public_svcs[sk] = {
                "label": sv.get("label"),
                "endpoint": sv.get("endpoint"),
                "ok": sv.get("ok"),
                "latency_sec": sv.get("latency_sec", 0.0),
                "last_checked": sv.get("last_checked", ""),
                "error": "Service Error" if sv.get("ok") is False else "",
                "acked": bool(sv.get("acked")),
                "acked_by": "TaxOps Engineer" if sv.get("acked") or sv.get("acked_by") else "",
                "consecutive_failures": int(sv.get("consecutive_failures") or 0),
            }

        sanitized_incidents = []
        for inc in (state.get("incidents") or [])[-50:]:
            if not isinstance(inc, dict):
                continue
            inc_copy = dict(inc)
            if inc_copy.get("acked_by"):
                inc_copy["acked_by"] = "TaxOps Engineer"
            sanitized_incidents.append(inc_copy)

        ocr_h = state.get("ocr_health") or {}
        ocr_ok_val = ocr_h.get("ok")
        ocr_pub_summary = "Healthy" if ocr_ok_val is True else ("Degraded" if ocr_ok_val is False else "Pending")
        public_payload = {
            "updated_at": datetime.now().strftime("%Y-%m-%d %H:%M:%S"),
            "last_ok": state.get("last_ok"),
            "incident_acked": bool(state.get("incident_acked")),
            "incident_acked_by": "TaxOps Engineer" if (state.get("incident_acked") or state.get("incident_acked_by")) else "",
            "mute_until_ts": float(state.get("mute_until_ts") or 0.0),
            "pause_until_ts": float(state.get("pause_until_ts") or 0.0),
            "paused_by": "TaxOps Engineer" if state.get("paused_by") else "",
            "custom_urls": get_custom_urls(state),
            "custom_urls_rev": max(1.0, float(state.get("custom_urls_rev") or 1.0)),
            "uptime_pct": uptime_pct,
            "total_checks": w_checks,
            "outages": int(stats.get("window_outages", 0)),
            "last_duration_sec": float(stats.get("last_duration_sec", 0.0)),
            "last_boot_sec": float(stats.get("last_boot_sec", 0.0)),
            "last_auth_sec": float(stats.get("last_auth_sec", 0.0)),
            "last_config_sec": float(stats.get("last_config_sec", 0.0)),
            "avg_duration_sec": avg_sec,
            "max_duration_sec": float(stats.get("window_max_sec", 0.0)),
            "ssl_days_left": stats.get("ssl_days_left"),
            "ssl_expires_at": stats.get("ssl_expires_at"),
            "ocr_ok": ocr_ok_val,
            "ocr_summary": ocr_pub_summary,
            "services": public_svcs,
            "latency_series": (state.get("latency_series") or [])[-90:],
            "incidents": sanitized_incidents,
        }

        try:
            headers = {
                "Authorization": f"Bearer {gh_pat}",
                "Accept": "application/vnd.github+json",
                "X-GitHub-Api-Version": "2022-11-28",
            }
            api_url = f"https://api.github.com/repos/{repo}/contents/status.json"
            cur = HTTP.get(f"{api_url}?ref=gh-pages", headers=headers, timeout=12)
            body: dict[str, Any] = {
                "message": "chore: update live status telemetry [skip ci]",
                "content": base64.b64encode(json.dumps(public_payload, ensure_ascii=False, indent=2).encode("utf-8")).decode("ascii"),
                "branch": "gh-pages",
            }
            if cur.status_code == 200:
                body["sha"] = cur.json().get("sha")
            put_r = HTTP.put(api_url, headers=headers, json=body, timeout=15)
            if put_r.ok:
                stats["last_pages_sync_ts"] = now_ts
                save_state_obj(state)
        except Exception as exc:
            logger.debug("تعذر تحديث status.json على GitHub Pages: %s", exc)


def format_history_text(state: dict[str, Any]) -> str:
    incidents = state.get("incidents") or []
    if not incidents:
        return "📜 Incident History (TaxOps):\n✅ Zero outages recorded in the log so far!"

    lines = [f"📜 Recent RETA Outage History (Last {min(10, len(incidents))}):"]
    for inc in reversed(incidents[-10:]):
        st_at = inc.get("started_at", "?")
        dur = inc.get("duration_str", "Ongoing 🔴")
        layer = inc.get("layer", "Portal")
        ack_str = f" | Ack: {inc['acked_by']}" if inc.get("acked_by") else ""
        lines.append(f"• [{st_at}] Duration: {dur}\n  Layer: {layer}{ack_str}")
    return "\n".join(lines)


def _incident_matches_service(inc: dict[str, Any], svc_key: str, all_defs: dict[str, dict[str, str]]) -> bool:
    layer = str(inc.get("layer") or "")
    layer_low = layer.lower()
    if svc_key == "login":
        return (not layer.startswith("🧩 Partial:")) and ("ocr" not in layer_low)
    if svc_key == "ocr":
        return "ocr" in layer_low
    meta = all_defs.get(svc_key)
    if not meta:
        return svc_key.lower() in layer_low
    lbl = meta["label"].lower()
    ep = meta["endpoint"].lower()
    ep_seg = ep.rstrip("/").rsplit("/", 1)[-1]
    return (lbl in layer_low) or (ep in layer_low) or (bool(ep_seg) and ep_seg in layer_low)


def _resolve_logs_service_key(state: dict[str, Any], raw_query: str) -> Optional[str]:
    q = (raw_query or "").strip().lower()
    if not q or q in ("all", "الكل", "summary"):
        return "all"
    if q in ("login", "portal", "waf", "auth", "config", "دخول", "الدخول", "اللوجن"):
        return "login"
    if q in ("ocr", "id", "passport", "هوية", "البطاقة"):
        return "ocr"
    all_defs = get_all_service_defs(state)
    if q in all_defs:
        return q
    for sk, meta in all_defs.items():
        if q in sk.lower() or q in meta["label"].lower() or q in meta["endpoint"].lower():
            return sk
    return None


def build_service_logs_keyboard(state: dict[str, Any]) -> dict[str, Any]:
    all_defs = get_all_service_defs(state)
    buttons: list[dict[str, str]] = [
        {"text": "🔐 Login", "callback_data": "act:logs:login"},
        {"text": "🆔 OCR", "callback_data": "act:logs:ocr"},
    ]
    for sk, meta in all_defs.items():
        short_n = meta["label"].split(" (")[0]
        if sk not in CORE_SERVICE_DEFS:
            seg = meta["endpoint"].rstrip("/").rsplit("/", 1)[-1]
            short_n = seg if seg else short_n
        buttons.append({"text": f"🧩 {short_n[:18]}", "callback_data": f"act:logs:{sk}"[:64]})

    rows: list[list[dict[str, str]]] = []
    for i in range(0, len(buttons), 2):
        rows.append(buttons[i : i + 2])
    rows.append([{"text": "📋 ملخص اليوم لكل الخدمات", "callback_data": "act:logs:all"}])
    return {"inline_keyboard": rows}


def format_service_today_logs(state: dict[str, Any], raw_query: str = "") -> str:
    today_str = datetime.now().strftime("%Y-%m-%d")
    all_defs = get_all_service_defs(state)
    svcs_map = sync_services_state_with_defs(state)
    incidents_today = [
        inc
        for inc in (state.get("incidents") or [])
        if isinstance(inc, dict) and str(inc.get("started_at") or "").startswith(today_str)
    ]

    svc_key = _resolve_logs_service_key(state, raw_query)
    if svc_key is None:
        avail = ", ".join(["login", "ocr"] + list(all_defs.keys()))
        return f"⚠️ لم يتم العثور على خدمة باسم '{raw_query}'.\nالخدمات المتاحة: {avail}\nأو اختر الخدمة بضغطة زر بالأسفل:"

    if svc_key == "all":
        lines = [f"📋 سجل أعطال اليوم ({today_str} بتوقيت القاهرة) لكل الخدمات:"]
        # Summary per service
        summary_targets: list[tuple[str, str, Optional[bool]]] = [
            ("login", "🔐 Login & Portal", state.get("last_ok")),
        ]
        for sk, meta in all_defs.items():
            sv = svcs_map.get(sk) or {}
            short_l = meta["label"].split(" (")[0] if sk in CORE_SERVICE_DEFS else meta["label"]
            summary_targets.append((sk, f"🧩 {short_l}", sv.get("ok")))
        ocr_h = state.get("ocr_health") or {}
        summary_targets.append(("ocr", "🆔 Linked OCR Servers", ocr_h.get("ok")))

        for k_s, title_s, cur_ok in summary_targets:
            matched = [inc for inc in incidents_today if _incident_matches_service(inc, k_s, all_defs)]
            cur_ic = "🟢" if cur_ok is True else ("🔴" if cur_ok is False else "⏳")
            if not matched:
                lines.append(f"  {cur_ic} {title_s}: ✅ لا توجد مشاكل اليوم")
            else:
                ongoing = any(m.get("ended_at") is None for m in matched)
                tag = " (عطل مستمر الآن 🔴)" if ongoing else ""
                lines.append(f"  {cur_ic} {title_s}: ⚠️ {len(matched)} عطل اليوم{tag}")

        if incidents_today:
            lines.append("")
            lines.append(f"🕒 تفاصيل أحدث أعطال اليوم ({len(incidents_today)}):")
            for inc in reversed(incidents_today[-8:]):
                st_t = str(inc.get("started_at") or "").split(" ")[-1]
                en_t = str(inc.get("ended_at") or "الآن").split(" ")[-1] if inc.get("ended_at") else "مستمر 🔴"
                lines.append(f"  • [{st_t} → {en_t}] ({inc.get('duration_str', 'Ongoing')}) — {inc.get('layer', 'Portal')}")
        else:
            lines.append("\n✅ ممتاز! صفر أعطال مسجلة اليوم لجميع الخدمات.")
        lines.append("\n👇 اضغط على أي خدمة بالأسفل لفحص سجلها التفصيلي:")
        return "\n".join(lines)

    # Specific service detailed report
    matched_svc = [inc for inc in incidents_today if _incident_matches_service(inc, svc_key, all_defs)]
    if svc_key == "login":
        svc_title = "🔐 Login & Portal (تسجيل الدخول والبوابة)"
        cur_ok = state.get("last_ok")
        cur_lat = f"{(state.get('stats') or {}).get('last_duration_sec', 0.0)}s"
        last_chk = state.get("updated_at") or "—"
        cur_err = state.get("last_reason") if cur_ok is False else ""
    elif svc_key == "ocr":
        svc_title = "🆔 Linked OCR Servers (خوادم OCR)"
        ocr_h = state.get("ocr_health") or {}
        cur_ok = ocr_h.get("ok")
        cur_lat = ocr_h.get("summary", "Pending")
        last_chk = ocr_h.get("last_checked") or "—"
        cur_err = "" if cur_ok is not False else str(ocr_h.get("summary") or "OCR Issue")
    else:
        meta = all_defs[svc_key]
        sv = svcs_map.get(svc_key) or {}
        svc_title = f"🧩 {meta['label']}"
        cur_ok = sv.get("ok")
        cur_lat = f"{sv.get('latency_sec', 0.0)}s" if cur_ok is not None else "Pending"
        last_chk = sv.get("last_checked") or "—"
        cur_err = str(sv.get("error") or "") if cur_ok is False else ""

    status_lbl = "🟢 سليمة الآن" if cur_ok is True else ("🔴 بها عطل حالياً" if cur_ok is False else "⏳ قيد الفحص")
    out_lines = [
        f"🔍 فحص سجل اليوم ({today_str}) — {svc_title}",
        f"• الحالة الحالية: {status_lbl} ({cur_lat})",
        f"• آخر فحص: {last_chk}",
    ]
    if cur_err:
        out_lines.append(f"• الخطأ الحالي: {cur_err}")

    if not matched_svc:
        out_lines.append(f"\n✅ النتيجة: لم تُسجّل أي مشكلة أو عطل لهذه الخدمة اليوم ({today_str}) حتى الآن.")
    else:
        out_lines.append(f"\n⚠️ النتيجة: تم تسجيل {len(matched_svc)} مشكلة/عطل لهذه الخدمة اليوم:")
        for inc in reversed(matched_svc[-12:]):
            st_t = str(inc.get("started_at") or "").split(" ")[-1]
            en_t = str(inc.get("ended_at") or "").split(" ")[-1] if inc.get("ended_at") else "مستمر 🔴"
            dur_s = inc.get("duration_str", "Ongoing 🔴")
            ack_s = f" | Ack: {inc['acked_by']}" if inc.get("acked_by") else ""
            out_lines.append(f"  • [{st_t} → {en_t}] المدة: {dur_s}{ack_s}")

    return "\n".join(out_lines)


def save_state_obj(state: dict[str, Any]) -> None:
    try:
        LOGS_DIR.mkdir(parents=True, exist_ok=True)
        state["updated_at"] = datetime.now().isoformat(timespec="seconds")
        STATE_PATH.write_text(json.dumps(state, ensure_ascii=False, indent=2), encoding="utf-8")
    except Exception:
        pass


def acknowledge_active_incidents(
    state: dict[str, Any],
    who: str,
    logger: logging.Logger,
    context_text: str = "",
) -> str:
    ack_stamp = f"{who} at {datetime.now().strftime('%H:%M')}"
    svcs = sync_services_state_with_defs(state)
    all_defs = get_all_service_defs(state)
    defaults_map = default_services_state(state)
    any_svc_acked = False
    for sk, meta in all_defs.items():
        sv = svcs.setdefault(sk, defaults_map[sk])
        if sv.get("ok") is False or (meta["endpoint"] and meta["endpoint"] in context_text):
            sv["ok"] = False
            sv["consecutive_failures"] = max(1, int(sv.get("consecutive_failures") or 1))
            sv["acked"] = True
            sv["acked_by"] = ack_stamp
            any_svc_acked = True
    if int(state.get("consecutive_failures") or 0) > 0 or not any_svc_acked:
        state["incident_acked"] = True
        state["incident_acked_by"] = ack_stamp
    for inc in state.get("incidents") or []:
        if inc.get("ended_at") is None and not inc.get("acked_by"):
            inc["acked_by"] = who
    save_state_obj(state)
    threading.Thread(target=publish_status_to_gh_pages, args=(state, logger, True), daemon=True).start()
    return ack_stamp


def is_alerts_muted(state: dict[str, Any]) -> bool:
    return float(state.get("mute_until_ts") or 0.0) > time.time()


def is_checks_paused(state: dict[str, Any]) -> bool:
    return float(state.get("pause_until_ts") or 0.0) > time.time()


_DIGIT_TRANS = str.maketrans("٠١٢٣٤٥٦٧٨٩۰۱۲۳۴۵۶۷۸۹", "01234567890123456789")


def parse_pause_duration_minutes(raw_arg: str, default_mins: int = 5) -> Optional[int]:
    cleaned = (raw_arg or "").translate(_DIGIT_TRANS).strip().lower()
    if not cleaned:
        return default_mins
    mult = 1
    for h_sfx in ("hours", "hour", "hrs", "hr", "h", "ساعة", "ساعات", "س"):
        if cleaned.endswith(h_sfx):
            cleaned = cleaned[: -len(h_sfx)].strip()
            mult = 60
            break
    else:
        for m_sfx in ("minutes", "minute", "mins", "min", "m", "دقيقة", "دقائق", "د"):
            if cleaned.endswith(m_sfx):
                cleaned = cleaned[: -len(m_sfx)].strip()
                break
    try:
        val = float(cleaned)
    except ValueError:
        return None
    if val <= 0:
        return None
    return max(1, min(720, int(round(val * mult))))


def apply_checks_pause(
    state: dict[str, Any],
    mins: int,
    who: str,
    logger: logging.Logger,
    extend: bool = False,
) -> tuple[float, int]:
    now_ts = time.time()
    cur_until = float(state.get("pause_until_ts") or 0.0)
    if extend and cur_until > now_ts:
        target_ts = min(now_ts + (720 * 60), cur_until + (mins * 60))
    else:
        target_ts = now_ts + (mins * 60)
    state["pause_until_ts"] = target_ts
    state["paused_by"] = who
    state["pause_active_notified"] = True
    save_state_obj(state)
    threading.Thread(target=publish_status_to_gh_pages, args=(state, logger, True), daemon=True).start()
    total_rem_mins = max(1, int(round((target_ts - now_ts) / 60.0)))
    return target_ts, total_rem_mins


def clear_checks_pause(state: dict[str, Any], logger: logging.Logger) -> None:
    state["pause_until_ts"] = 0.0
    state["paused_by"] = ""
    state["pause_active_notified"] = False
    save_state_obj(state)
    threading.Thread(target=publish_status_to_gh_pages, args=(state, logger, True), daemon=True).start()


def format_urls_list_text(state: dict[str, Any]) -> str:
    svcs_map = sync_services_state_with_defs(state)
    custom_list = get_custom_urls(state)
    lines = [
        "🔗 قائمة الروابط والخدمات المراقبة دورياً (كل 3 دقائق):",
        "",
        "🏛️ خدمات البوابة الأساسية (ثابتة):",
    ]
    for sk, meta in CORE_SERVICE_DEFS.items():
        sv = svcs_map.get(sk) or {}
        s_ok = sv.get("ok")
        ic = "🟢" if s_ok is True else ("🔴" if s_ok is False else "⏳")
        lat = f" ({sv.get('latency_sec', 0.0)}s)" if s_ok is not None else ""
        lines.append(f"  • {ic} {meta['label']}{lat}")

    lines.append("")
    lines.append(f"🌐 الروابط الديناميكية القابلة للإضافة والحذف ({len(custom_list)}):")
    if not custom_list:
        lines.append("  ℹ️ لا توجد روابط ديناميكية مضافة حالياً.")
    else:
        for idx, item in enumerate(custom_list, 1):
            uid = item["id"]
            sv = svcs_map.get(uid) or {}
            s_ok = sv.get("ok")
            ic = "🟢" if s_ok is True else ("🔴" if s_ok is False else "⏳")
            lat = f" ({sv.get('latency_sec', 0.0)}s)" if s_ok is not None else " (Pending)"
            mode_tag = "🔐 RETA Auth API" if is_reta_backend_url(item["url"]) else "🌐 HTTP/SSL"
            err_ln = f"\n     ❌ {sv.get('error')}" if (s_ok is False and sv.get("error")) else ""
            lines.append(f"  #{idx} {ic} {item['label']}{lat}\n     [{mode_tag}] {item['url']}{err_ln}")

    lines.extend(
        [
            "",
            "💡 طريقة التحكم من تليجرام:",
            "➕ إضافة رابط: /addurl https://... [اسم اختياري]",
            "🗑️ حذف رابط: /delurl [رقم أو جزء من الرابط] (أو زر 🗑️ بالأسفل)",
        ]
    )
    return "\n".join(lines)


def build_urls_inline_keyboard(state: dict[str, Any]) -> dict[str, Any]:
    rows: list[list[dict[str, str]]] = []
    for idx, item in enumerate(get_custom_urls(state)[:10], 1):
        short_lbl = item["label"][:24]
        rows.append([{"text": f"🗑️ حذف #{idx}: {short_lbl}", "callback_data": f"act:delurl:{item['id']}"[:64]}])
    rows.append([{"text": "🔄 فحص كل الخدمات والروابط الآن", "callback_data": "act:services"}])
    return {"inline_keyboard": rows}


def add_monitored_url_entry(
    state: dict[str, Any],
    raw_tail: str,
    logger: logging.Logger,
) -> tuple[bool, str, Optional[dict[str, Any]]]:
    tail = (raw_tail or "").strip()
    if not tail:
        return (
            False,
            (
                "⚠️ يرجى كتابة الرابط بعد الأمر.\n"
                "أمثلة:\n"
                "• /addurl https://services.rta.gov.eg/be/retaapp/getmapdata\n"
                "• /addurl https://services.rta.gov.eg/be/retaapp/getlookups قوائم البوابة\n"
                "• /addurl https://www.rta.gov.eg/ الموقع الرسمي"
            ),
            None,
        )

    custom_payload: Optional[str] = None
    brace_idx = tail.find("{")
    if brace_idx > 0 and tail.rstrip().endswith("}"):
        candidate_json = tail[brace_idx:].strip()
        try:
            parsed_j = json.loads(candidate_json)
            if isinstance(parsed_j, dict):
                custom_payload = json.dumps(parsed_j, separators=(",", ":"))
                tail = tail[:brace_idx].strip()
        except Exception:
            return False, "❌ صيغة JSON الاختيارية غير صحيحة.", None

    tokens = tail.split(None, 1)
    raw_u = tokens[0]
    custom_name = tokens[1].strip() if len(tokens) > 1 else ""
    clean_u = normalize_monitored_url(raw_u)
    if not clean_u:
        return False, "❌ صيغة الرابط غير صحيحة! تأكد أنه يبدأ بـ https:// (وبدون بيانات سرية داخل الرابط).", None

    # Check if already covered by the 3 built-in core UI endpoints
    u_path_low = (urlparse(clean_u).path or "").rstrip("/").lower()
    for meta in CORE_SERVICE_DEFS.values():
        if is_reta_backend_url(clean_u) and u_path_low == meta["endpoint"].rstrip("/").lower():
            return False, f"ℹ️ الرابط ({meta['endpoint']}) مُفعّل بالفعل ضمن الخدمات الأساسية الثابتة!", None

    cur_list = get_custom_urls(state)
    for existing in cur_list:
        if existing["url"].rstrip("/").lower() == clean_u.rstrip("/").lower():
            return False, f"ℹ️ هذا الرابط مضاف بالفعل للمراقبة باسم: {existing['label']}", None

    if len(cur_list) >= 20:
        return False, "⚠️ وصلت للحد الأقصى للروابط المخصصة (20 رابطاً). احذف رابطاً قديماً عبر /urls أولاً.", None

    ep_seg = u_path_low.rsplit("/", 1)[-1]
    if ep_seg == "getmapdata" and not any(x["id"] == "mapdata" for x in cur_list):
        uid = "mapdata"
    else:
        uid = "url_" + hashlib.sha1(clean_u.lower().encode("utf-8")).hexdigest()[:8]

    lbl, spk = _default_label_and_spoken_for_url(clean_u, custom_name)
    new_item: dict[str, Any] = {
        "id": uid,
        "url": clean_u,
        "label": lbl,
        "spoken": spk,
        "payload": custom_payload,
    }
    cur_list.append(new_item)
    state["custom_urls"] = cur_list
    state["custom_urls_rev"] = time.time()
    sync_services_state_with_defs(state)
    save_state_obj(state)
    threading.Thread(target=publish_status_to_gh_pages, args=(state, logger, True), daemon=True).start()
    return True, f"✅ تمت إضافة الرابط للمراقبة الدورية:\n• الاسم: {lbl}\n• الرابط: {clean_u}", new_item


def delete_monitored_url_entry(
    state: dict[str, Any],
    selector: str,
    logger: logging.Logger,
) -> tuple[bool, str]:
    sel = (selector or "").translate(_DIGIT_TRANS).strip().lstrip("#")
    cur_list = get_custom_urls(state)
    if not cur_list:
        return False, "ℹ️ لا توجد روابط مخصصة حالياً لحذفها."
    if not sel:
        return False, "⚠️ حدد رقم الرابط من قائمة /urls (مثال: /delurl 1) أو اضغط زر 🗑️ مباشرة من /urls."

    target_idx: Optional[int] = None
    if sel.isdigit():
        idx_1 = int(sel)
        if 1 <= idx_1 <= len(cur_list):
            target_idx = idx_1 - 1
        else:
            return False, f"⚠️ الرقم #{idx_1} غير موجود (لديك {len(cur_list)} رابط في /urls)."
    else:
        sel_low = sel.lower().rstrip("/")
        for i, item in enumerate(cur_list):
            if (
                item["id"].lower() == sel_low
                or item["url"].lower().rstrip("/") == sel_low
                or sel_low in item["url"].lower()
                or sel_low in item["label"].lower()
            ):
                target_idx = i
                break

    if target_idx is None:
        return False, f"⚠️ لم يتم العثور على رابط يطابق '{selector}'. أرسل /urls لعرض القائمة وأزرار الحذف."

    removed = cur_list.pop(target_idx)
    state["custom_urls"] = cur_list
    state["custom_urls_rev"] = time.time()
    sync_services_state_with_defs(state)
    # Close any open incident for the deleted URL so it doesn't stay 'Ongoing'
    rem_ep = urlparse(removed["url"]).path if is_reta_backend_url(removed["url"]) else removed["url"]
    for inc in state.get("incidents") or []:
        if inc.get("ended_at") is None and (removed["label"] in (inc.get("layer") or "") or rem_ep in (inc.get("layer") or "")):
            inc["ended_at"] = datetime.now().strftime("%Y-%m-%d %H:%M:%S")
            inc["duration_str"] = "Removed"
    save_state_obj(state)
    threading.Thread(target=publish_status_to_gh_pages, args=(state, logger, True), daemon=True).start()
    return True, f"🗑️ تم حذف الرابط من المراقبة بنجاح:\n• {removed['label']}\n• {removed['url']}"


def build_status_report_text(state: dict[str, Any], header: str = "📊 RETA Portal Status (TaxOps)") -> str:
    stats = state.get("stats") or default_stats()
    w_checks = int(stats.get("window_checks", 0))
    w_ok = int(stats.get("window_ok", 0))
    w_outages = int(stats.get("window_outages", 0))
    w_sum = float(stats.get("window_duration_sum", 0.0))
    w_max = float(stats.get("window_max_sec", 0.0))
    last_dur = float(stats.get("last_duration_sec", 0.0))

    uptime_pct = round((w_ok / w_checks) * 100, 2) if w_checks > 0 else 100.0
    avg_sec = round(w_sum / w_ok, 2) if w_ok > 0 else 0.0
    last_ok = state.get("last_ok")
    status_str = "UP 🟢" if last_ok is True else ("DOWN 🔴" if last_ok is False else "STARTING ⏳")
    updated_at = state.get("updated_at") or datetime.now().strftime("%Y-%m-%d %H:%M:%S")

    lines = [
        header,
        f"• Login & Config: {status_str} ({last_dur}s | Avg {avg_sec}s)",
        (
            f"• Step Breakdown: 🌐 Boot {stats.get('last_boot_sec', 0.0)}s | "
            f"🔐 Auth {stats.get('last_auth_sec', 0.0)}s | "
            f"📎 Config/Home {stats.get('last_config_sec', 0.0)}s"
        ),
    ]
    all_defs = get_all_service_defs(state)
    svcs_map = sync_services_state_with_defs(state)
    if all_defs:
        lines.append("🧩 Core Services & Monitored URLs (3m cycle):")
        for sk, meta in all_defs.items():
            sv = svcs_map.get(sk) or {}
            s_ok = sv.get("ok")
            icon = "🟢" if s_ok is True else ("🔴" if s_ok is False else "⏳")
            lat_txt = f"{sv.get('latency_sec', 0.0)}s" if s_ok is not None else "Pending"
            ack_tag = f" (👷 Acked: {sv.get('acked_by')})" if (s_ok is False and sv.get("acked")) else ""
            short_lbl = meta["label"].split(" (")[0] if sk in CORE_SERVICE_DEFS else meta["label"]
            lines.append(f"  {icon} {short_lbl}: {lat_txt}{ack_tag}")
    ocr_h = state.get("ocr_health") or {}
    if ocr_h.get("ok") is not None:
        o_ic = "🟢" if ocr_h.get("ok") else "🔴"
        lines.append(f"  {o_ic} Linked OCR Servers: {ocr_h.get('summary', 'OK')}")
    lines.append(f"• Uptime (Window): {uptime_pct}% ({w_checks} checks | {w_outages} outages)")
    oncall_val = state.get("primary_oncall") or "all"
    lines.append(f"• Voice On-Call: {'All Team Members' if oncall_val == 'all' else f'{oncall_val} (Primary -> All)'}")
    ssl_days = stats.get("ssl_days_left")
    if ssl_days is not None:
        lines.append(f"• SSL Certificate: Valid ({ssl_days} days left, exp {stats.get('ssl_expires_at')})")
    if is_checks_paused(state):
        rem_sec_p = max(1.0, float(state["pause_until_ts"]) - time.time())
        until_p = datetime.fromtimestamp(float(state["pause_until_ts"])).strftime("%H:%M:%S")
        p_by = state.get("paused_by") or "Telegram"
        lines.append(f"• Login Checks: ⏸️ PAUSED ({format_human_duration(rem_sec_p)} left, until {until_p} by {p_by})")
    if is_alerts_muted(state):
        rem_m = max(1, int((float(state["mute_until_ts"]) - time.time()) // 60))
        lines.append(f"• Mute Mode: 🔕 Muted ({rem_m}m remaining)")
    elif state.get("incident_acked"):
        lines.append(f"• Incident Acked: 👷 Yes ({state.get('incident_acked_by')})")
    lines.append(f"• Live Dashboard: {get_dashboard_url()}")
    lines.append(f"• Last Check: {updated_at}")
    return "\n".join(lines)


def maybe_send_daily_digest(state: dict[str, Any], logger: logging.Logger) -> None:
    if not str_to_bool(os.getenv("DAILY_REPORT_ENABLED"), default=True):
        return
    report_hour = int((os.getenv("DAILY_REPORT_HOUR") or "9").strip() or "9")
    now = datetime.now()
    today_str = now.strftime("%Y-%m-%d")
    stats = state.setdefault("stats", default_stats())

    if now.hour >= report_hour and stats.get("last_report_date") != today_str and int(stats.get("window_checks", 0)) >= 5:
        digest = build_status_report_text(state, header=f"☀️ Daily TaxOps RETA Health Report ({today_str})")
        # Send to all configured chats + any dynamically linked TaxOps groups
        token = (os.getenv("TELEGRAM_BOT_TOKEN") or "").strip()
        targets = list(dict.fromkeys(get_configured_chat_ids() + [str(g) for g in state.get("extra_group_ids", [])]))
        if token and targets:
            sent_digest_ids: set[str] = set()
            for cid in list(targets):
                send_telegram_to_chat(token, cid, digest, None, logger, sent_chat_ids=sent_digest_ids, state=state)
        stats["last_report_date"] = today_str
        stats["window_checks"] = 0
        stats["window_ok"] = 0
        stats["window_outages"] = 0
        stats["window_duration_sum"] = 0.0
        stats["window_max_sec"] = 0.0
        save_state_obj(state)
        logger.info("📊 تم إرسال التقرير اليومي الصباحي بنجاح (%s)", today_str)


def start_telegram_bot_thread(
    state: dict[str, Any],
    stop_event: threading.Event,
    logger: logging.Logger,
) -> Optional[threading.Thread]:
    """Dedicated background long-polling thread so /status, /report, /check reply in <0.5s at all times."""
    if not str_to_bool(os.getenv("TELEGRAM_ENABLED"), default=True):
        return None
    token = (os.getenv("TELEGRAM_BOT_TOKEN") or "").strip()
    if not token:
        return None

    bot_http = create_http_session()

    def send_bot_reply(
        chat_id: str,
        text: str,
        photo_path: Optional[Path] = None,
        reply_to_message_id: Optional[int] = None,
        reply_markup: Optional[dict[str, Any]] = None,
    ) -> None:
        reply_http = create_http_session()
        try:
            if photo_path and photo_path.exists():
                for try_reply_id in ([reply_to_message_id, None] if reply_to_message_id else [None]):
                    data_payload: dict[str, Any] = {"chat_id": chat_id, "caption": text[:1024]}
                    if try_reply_id:
                        data_payload["reply_to_message_id"] = try_reply_id
                    if reply_markup:
                        data_payload["reply_markup"] = json.dumps(reply_markup)
                    try:
                        with photo_path.open("rb") as f:
                            pr = reply_http.post(
                                f"https://api.telegram.org/bot{token}/sendPhoto",
                                data=data_payload,
                                files={"photo": f},
                                timeout=25,
                            )
                        if pr.ok:
                            return
                        logger.warning("فشل sendPhoto للبوت (%d): %s", pr.status_code, pr.text[:200])
                    except Exception as photo_exc:
                        logger.warning("استثناء sendPhoto للبوت: %s", photo_exc)

            for try_reply_id in ([reply_to_message_id, None] if reply_to_message_id else [None]):
                json_payload: dict[str, Any] = {"chat_id": chat_id, "text": text[:4096], "disable_web_page_preview": True}
                if try_reply_id:
                    json_payload["reply_to_message_id"] = try_reply_id
                if reply_markup:
                    json_payload["reply_markup"] = reply_markup
                mr = reply_http.post(
                    f"https://api.telegram.org/bot{token}/sendMessage",
                    json=json_payload,
                    timeout=15,
                )
                if mr.ok:
                    return
                logger.warning("فشل sendMessage للبوت (%d): %s", mr.status_code, mr.text[:200])
        except Exception as exc:
            logger.warning("فشل إرسال رد فوري للبوت: %s", exc)
        finally:
            try:
                reply_http.close()
            except Exception:
                pass

    def poll_worker() -> None:
        # Auto-sync Telegram Bot Menu commands on worker boot
        try:
            bot_http.post(
                f"https://api.telegram.org/bot{token}/setMyCommands",
                json={
                    "commands": [
                        {"command": "status", "description": "Full status, all services & URLs, SSL & SLA"},
                        {"command": "logs", "description": "Check today's outages for any service (/logs ocr, /logs debts)"},
                        {"command": "urls", "description": "View & manage monitored URLs (with delete buttons)"},
                        {"command": "addurl", "description": "Add URL to checks (/addurl https://... [name])"},
                        {"command": "delurl", "description": "Remove URL from checks (/delurl 1 or URL)"},
                        {"command": "pause", "description": "Pause ALL logins & checks (/pause 5, /pause 15)"},
                        {"command": "resume", "description": "Resume 24/7 login checks immediately"},
                        {"command": "services", "description": "Live check of all Core Services & URLs now"},
                        {"command": "check", "description": "Run live login check + screenshot now"},
                        {"command": "export", "description": "Download Excel/CSV SLA & Incident Report"},
                        {"command": "dashboard", "description": "Open 24/7 Live Web Status Page"},
                        {"command": "history", "description": "View recent RETA outage log & durations"},
                        {"command": "ack", "description": "Acknowledge outage & stop repeat calls"},
                        {"command": "mute", "description": "Mute alerts only while checks continue (/mute 30)"},
                        {"command": "unmute", "description": "Resume alerts immediately"},
                        {"command": "oncall", "description": "Set tiered primary on-call shift"},
                        {"command": "ssl", "description": "Inspect RETA SSL certificate expiry"},
                        {"command": "simulate", "description": "Simulate outage (Telegram + TG Call ONLY)"},
                    ]
                },
                timeout=12,
            )
        except Exception:
            pass

        # Advance past stale updates older than 90s on cold boot so we don't spam old queued commands
        offset: Optional[int] = state.get("last_telegram_update_id")
        allowed_json = json.dumps(["message", "channel_post", "callback_query"])
        try:
            init_r = bot_http.get(
                f"https://api.telegram.org/bot{token}/getUpdates",
                params={"timeout": 0, "allowed_updates": allowed_json},
                timeout=10,
            )
            if init_r.ok:
                init_list = init_r.json().get("result") or []
                now_unix = int(time.time())
                # Keep recent commands (<90s old) so if user just typed /status during handoff, we still answer it!
                recent_found = False
                for u in init_list:
                    m = u.get("message") or u.get("channel_post") or (u.get("callback_query") or {}).get("message") or {}
                    if now_unix - int(m.get("date") or 0) <= 90:
                        offset = u["update_id"] - 1
                        recent_found = True
                        break
                if not recent_found and init_list:
                    offset = init_list[-1]["update_id"]
                if offset is not None:
                    state["last_telegram_update_id"] = offset
                    save_state_obj(state)
        except Exception:
            pass

        while not stop_event.is_set():
            try:
                params: dict[str, Any] = {"timeout": 8, "allowed_updates": allowed_json}
                if offset is not None:
                    params["offset"] = int(offset) + 1
                resp = bot_http.get(
                    f"https://api.telegram.org/bot{token}/getUpdates",
                    params=params,
                    timeout=15,
                )
                if not resp.ok:
                    stop_event.wait(2.0)
                    continue

                updates = resp.json().get("result") or []
                for upd in updates:
                    offset = upd["update_id"]
                    state["last_telegram_update_id"] = offset

                    # Handle One-Tap Inline Button taps (callback_query)
                    cb = upd.get("callback_query")
                    if cb:
                        cb_id = cb.get("id")
                        cb_data = str(cb.get("data") or "")
                        cb_from = cb.get("from") or {}
                        cb_msg = cb.get("message") or {}
                        cb_chat_id = str((cb_msg.get("chat") or {}).get("id") or "")
                        cb_sender_id = str(cb_from.get("id") or "")
                        allowed_ids = set(get_configured_chat_ids() + [str(g) for g in state.get("extra_group_ids", [])])
                        if (cb_chat_id not in allowed_ids) and (cb_sender_id not in allowed_ids):
                            continue

                        full_n = f"{cb_from.get('first_name', '')} {cb_from.get('last_name', '')}".strip()
                        u_tag = f" (@{cb_from['username']})" if cb_from.get("username") else ""
                        who_cb = f"{full_n}{u_tag}".strip() or "TaxOps Engineer"
                        try:
                            bot_http.post(
                                f"https://api.telegram.org/bot{token}/answerCallbackQuery",
                                json={"callback_query_id": cb_id, "text": "✅ Action received!"},
                                timeout=8,
                            )
                        except Exception:
                            pass

                        if cb_data == "act:ack":
                            msg_ctx = str(cb_msg.get("caption") or cb_msg.get("text") or "")
                            acknowledge_active_incidents(state, who_cb, logger, context_text=msg_ctx)
                            send_bot_reply(cb_chat_id, f"👷 Incident Acknowledged via button by {who_cb}! Repeat alerts & calls paused until recovery.")
                        elif cb_data == "act:mute30":
                            state["mute_until_ts"] = time.time() + 1800
                            save_state_obj(state)
                            threading.Thread(target=publish_status_to_gh_pages, args=(state, logger, True), daemon=True).start()
                            u_str = datetime.fromtimestamp(state["mute_until_ts"]).strftime("%H:%M")
                            send_bot_reply(cb_chat_id, f"🔕 Alerts Muted for 30m (until {u_str} Cairo) by {who_cb}.")
                        elif cb_data.startswith("act:pause:"):
                            sub_p = cb_data.split("act:pause:", 1)[1]
                            if sub_p == "add5":
                                target_ts_p, total_m_p = apply_checks_pause(state, 5, who_cb, logger, extend=True)
                                until_s_p = datetime.fromtimestamp(target_ts_p).strftime("%H:%M:%S")
                                send_bot_reply(
                                    cb_chat_id,
                                    (
                                        f"➕ تم تمديد إيقاف الفحص 5 دقائق إضافية (إجمالي المتبقي ~{total_m_p} دقيقة — حتى {until_s_p} بتوقيت القاهرة) بواسطة {who_cb}.\n"
                                        "🔓 لن تقوم الأداة بأي تسجيل دخول حتى ينتهي الوقت أو تضغط ▶️ بالأسفل."
                                    ),
                                    reply_markup=PAUSE_INLINE_KEYBOARD,
                                )
                            elif sub_p.isdigit():
                                p_mins = max(1, min(720, int(sub_p)))
                                target_ts_p, _ = apply_checks_pause(state, p_mins, who_cb, logger, extend=False)
                                until_s_p = datetime.fromtimestamp(target_ts_p).strftime("%H:%M:%S")
                                send_bot_reply(
                                    cb_chat_id,
                                    (
                                        f"⏸️ تم إيقاف الفحص وتسجيل الدخول التلقائي لمدة {p_mins} دقيقة (حتى {until_s_p} بتوقيت القاهرة) بواسطة {who_cb}.\n"
                                        "🔓 يمكنك الآن استخدام البوابة بحرية دون الخروج من الجلسة."
                                    ),
                                    reply_markup=PAUSE_INLINE_KEYBOARD,
                                )
                        elif cb_data == "act:resume":
                            clear_checks_pause(state, logger)
                            send_bot_reply(
                                cb_chat_id,
                                f"▶️ تم استئناف الفحص التلقائي فوراً بواسطة {who_cb}!\n🔄 ستبدأ دورة الفحص خلال ثوانٍ.",
                                reply_markup=RESUME_INLINE_KEYBOARD,
                            )
                        elif cb_data.startswith("act:delurl:"):
                            del_id = cb_data.split("act:delurl:", 1)[1].strip()
                            ok_d, msg_d = delete_monitored_url_entry(state, del_id, logger)
                            send_bot_reply(
                                cb_chat_id,
                                f"{msg_d}\n👤 بواسطة: {who_cb}\n\n{format_urls_list_text(state)}",
                                reply_markup=build_urls_inline_keyboard(state),
                            )
                        elif cb_data.startswith("act:logs:"):
                            log_target = cb_data.split("act:logs:", 1)[1].strip()
                            send_bot_reply(
                                cb_chat_id,
                                f"{format_service_today_logs(state, log_target)}\n👤 Requested by: {who_cb}",
                                reply_markup=build_service_logs_keyboard(state),
                            )
                        elif cb_data == "act:check":
                            send_bot_reply(cb_chat_id, f"⏳ Running live RETA login check... (by {who_cb})")

                            def _bg_cb_check(cid_t: str = cb_chat_id, who_t: str = who_cb) -> None:
                                try:
                                    lr = check_rta_login(logger, shared_browser=None, capture_success_screenshot=True)
                                    bl = f"\n⏱️ Breakdown: 🌐 Boot {lr.boot_sec}s | 🔐 Auth {lr.auth_sec}s | 📎 Config/Home {lr.config_sec}s"
                                    cp = (
                                        f"✅ RETA Live Check OK ({lr.duration_sec}s){bl}\n👤 Requested by: {who_t}"
                                        if lr.success
                                        else f"❌ RETA Live Check FAILED ({lr.duration_sec}s)\nReason: {lr.reason}{bl}\n👤 Requested by: {who_t}"
                                    )
                                    send_bot_reply(cid_t, cp, lr.screenshot_path)
                                except Exception as bg_exc:
                                    logger.error("خطأ أثناء تنفيذ فحص الدخول عبر الزر: %s", bg_exc)
                                    send_bot_reply(cid_t, f"❌ تعذر إتمام الفحص الفوري: {bg_exc}\n👤 Requested by: {who_t}")

                            threading.Thread(target=_bg_cb_check, daemon=True).start()
                        elif cb_data == "act:services":
                            all_defs_cb = get_all_service_defs(state)
                            send_bot_reply(cb_chat_id, f"⏳ Checking Login + all {len(all_defs_cb)} Monitored Services & URLs... (by {who_cb})")

                            def _bg_cb_services(cid_t: str = cb_chat_id, who_t: str = who_cb) -> None:
                                try:
                                    cur_urls_snap = get_custom_urls(state)
                                    sr_all = check_rta_login(
                                        logger,
                                        shared_browser=None,
                                        capture_success_screenshot=True,
                                        check_core_services=True,
                                        custom_urls=cur_urls_snap,
                                    )
                                    if not sr_all.success:
                                        send_bot_reply(cid_t, f"❌ Login Failed ({sr_all.duration_sec}s): {sr_all.reason}\n👤 Requested by: {who_t}", sr_all.screenshot_path)
                                    else:
                                        defs_now = get_all_service_defs(state)
                                        now_s = datetime.now().strftime("%Y-%m-%d %H:%M:%S")
                                        svcs_st = sync_services_state_with_defs(state)
                                        sl = [f"🧩 RETA Services & Monitored URLs (Login: {sr_all.duration_sec}s 🟢):"]
                                        chosen_cb_shot = sr_all.screenshot_path
                                        for sk, meta in defs_now.items():
                                            s_item = (sr_all.core_services or {}).get(sk) or {}
                                            s_ok_b = s_item.get("ok")
                                            if s_ok_b is not None and sk in svcs_st:
                                                svcs_st[sk]["ok"] = bool(s_ok_b)
                                                svcs_st[sk]["latency_sec"] = float(s_item.get("latency_sec") or 0.0)
                                                svcs_st[sk]["last_checked"] = now_s
                                                svcs_st[sk]["error"] = "" if s_ok_b else str(s_item.get("error") or "")
                                            err_t = f" — {s_item.get('error')}" if not s_ok_b else ""
                                            sl.append(f"• {meta['label']}: {'🟢 OK' if s_ok_b else '🔴 DOWN'} ({s_item.get('latency_sec', 0.0)}s){err_t}")
                                            if not s_ok_b and s_item.get("screenshot_path"):
                                                chosen_cb_shot = s_item["screenshot_path"]
                                        save_state_obj(state)
                                        threading.Thread(target=publish_status_to_gh_pages, args=(state, logger, True), daemon=True).start()
                                        sl.append(f"👤 Requested by: {who_t}")
                                        send_bot_reply(cid_t, "\n".join(sl), chosen_cb_shot)
                                except Exception as bg_exc:
                                    logger.error("خطأ أثناء تنفيذ فحص الخدمات عبر الزر: %s", bg_exc)
                                    send_bot_reply(cid_t, f"❌ تعذر إتمام الفحص الفوري للخدمات: {bg_exc}\n👤 Requested by: {who_t}")

                            threading.Thread(target=_bg_cb_services, daemon=True).start()
                        continue
                    msg = upd.get("message") or upd.get("channel_post") or {}
                    text = (msg.get("text") or "").strip()
                    chat = msg.get("chat") or {}
                    sender = msg.get("from") or {}
                    chat_id = str(chat.get("id") or "")
                    sender_id = str(sender.get("id") or "")

                    if not chat_id or not text.startswith("/"):
                        continue

                    cmd = text.split()[0].split("@")[0].lower()
                    if cmd == "/chatid":
                        send_bot_reply(chat_id, f"🆔 Chat ID: {chat_id}")
                        continue

                    allowed_ids = set(get_configured_chat_ids() + [str(g) for g in state.get("extra_group_ids", [])])
                    if (chat_id not in allowed_ids) and (sender_id not in allowed_ids):
                        continue

                    msg_id = msg.get("message_id")
                    if sender.get("username") == "GroupAnonymousBot":
                        who_display = "Anonymous Admin"
                    else:
                        full_n = f"{sender.get('first_name', '')} {sender.get('last_name', '')}".strip()
                        u_tag = f" (@{sender['username']})" if sender.get("username") else ""
                        who_display = f"{full_n}{u_tag}".strip() or "TaxOps Member"
                    by_footer = f"\n👤 Requested by: {who_display}" if chat_id.startswith("-") else ""

                    if cmd == "/linkgroup":
                        extra_groups = [str(g) for g in state.get("extra_group_ids", [])]
                        if chat_id not in extra_groups and chat_id not in get_configured_chat_ids():
                            extra_groups.append(chat_id)
                            state["extra_group_ids"] = extra_groups
                        send_bot_reply(
                            chat_id,
                            f"✅ TaxOps Group/Chat ({chat_id}) linked! Outage alerts & screenshots will be delivered here too.{by_footer}",
                            reply_to_message_id=msg_id,
                        )
                    elif cmd == "/status":
                        status_kb = PAUSE_INLINE_KEYBOARD if is_checks_paused(state) else RESUME_INLINE_KEYBOARD
                        send_bot_reply(
                            chat_id,
                            f"{build_status_report_text(state)}{by_footer}",
                            reply_to_message_id=msg_id,
                            reply_markup=status_kb,
                        )
                    elif cmd == "/report":
                        send_bot_reply(
                            chat_id,
                            f"{build_status_report_text(state, header='📈 RETA SLA & Uptime Summary (TaxOps)')}{by_footer}",
                            reply_to_message_id=msg_id,
                        )
                    elif cmd == "/check":
                        send_bot_reply(
                            chat_id,
                            f"⏳ Running live RETA login & post-login API check with screenshot...{by_footer}",
                            reply_to_message_id=msg_id,
                        )

                        def _bg_cmd_check(cid_t: str = chat_id, mid_t: Optional[int] = msg_id, bf_t: str = by_footer) -> None:
                            try:
                                live_res = check_rta_login(logger, shared_browser=None, capture_success_screenshot=True)
                                b_line = f"\n⏱️ Breakdown: 🌐 Boot {live_res.boot_sec}s | 🔐 Auth {live_res.auth_sec}s | 📎 Config/Home {live_res.config_sec}s"
                                if live_res.success:
                                    cap = f"✅ RETA Live Check OK ({live_res.duration_sec}s) — Login & Home APIs Healthy{b_line}{bf_t}"
                                else:
                                    cap = f"❌ RETA Live Check FAILED ({live_res.duration_sec}s)\nReason: {live_res.reason}{b_line}{bf_t}"
                                send_bot_reply(cid_t, cap, live_res.screenshot_path, reply_to_message_id=mid_t)
                            except Exception as bg_exc:
                                logger.error("خطأ أثناء تنفيذ /check في الخلفية: %s", bg_exc)
                                send_bot_reply(cid_t, f"❌ تعذر إتمام الفحص الفوري: {bg_exc}{bf_t}", reply_to_message_id=mid_t)

                        threading.Thread(target=_bg_cmd_check, daemon=True).start()
                    elif cmd == "/services":
                        all_defs_cmd = get_all_service_defs(state)
                        send_bot_reply(
                            chat_id,
                            f"⏳ Testing Login + all {len(all_defs_cmd)} Monitored Services & URLs...{by_footer}",
                            reply_to_message_id=msg_id,
                        )

                        def _bg_cmd_services(cid_t: str = chat_id, mid_t: Optional[int] = msg_id, bf_t: str = by_footer) -> None:
                            try:
                                svc_res = check_rta_login(
                                    logger,
                                    shared_browser=None,
                                    capture_success_screenshot=True,
                                    check_core_services=True,
                                    custom_urls=get_custom_urls(state),
                                )
                                if not svc_res.success:
                                    send_bot_reply(
                                        cid_t,
                                        f"❌ Login Failed before Core Services ({svc_res.duration_sec}s)\nReason: {svc_res.reason}{bf_t}",
                                        svc_res.screenshot_path,
                                        reply_to_message_id=mid_t,
                                    )
                                else:
                                    defs_now = get_all_service_defs(state)
                                    now_s = datetime.now().strftime("%Y-%m-%d %H:%M:%S")
                                    svcs_st = sync_services_state_with_defs(state)
                                    s_lines = [f"🧩 RETA Services & Monitored URLs Live Check (Login: {svc_res.duration_sec}s 🟢):"]
                                    chosen_shot = svc_res.screenshot_path
                                    for sk, meta in defs_now.items():
                                        sr = (svc_res.core_services or {}).get(sk) or {}
                                        ok_flag = sr.get("ok")
                                        if ok_flag is not None and sk in svcs_st:
                                            svcs_st[sk]["ok"] = bool(ok_flag)
                                            svcs_st[sk]["latency_sec"] = float(sr.get("latency_sec") or 0.0)
                                            svcs_st[sk]["last_checked"] = now_s
                                            svcs_st[sk]["error"] = "" if ok_flag else str(sr.get("error") or "")
                                        ic = "🟢 OK" if ok_flag else "🔴 DOWN"
                                        err_tail = f" — {sr.get('error')}" if not ok_flag else ""
                                        s_lines.append(f"• {meta['label']}: {ic} ({sr.get('latency_sec', 0.0)}s){err_tail}")
                                        if not ok_flag and sr.get("screenshot_path"):
                                            chosen_shot = sr["screenshot_path"]
                                    save_state_obj(state)
                                    threading.Thread(target=publish_status_to_gh_pages, args=(state, logger, True), daemon=True).start()
                                    send_bot_reply(
                                        cid_t,
                                        "\n".join(s_lines) + bf_t,
                                        chosen_shot,
                                        reply_to_message_id=mid_t,
                                    )
                            except Exception as bg_exc:
                                logger.error("خطأ أثناء تنفيذ /services في الخلفية: %s", bg_exc)
                                send_bot_reply(
                                    cid_t,
                                    f"❌ تعذر إتمام الفحص الفوري للخدمات: {bg_exc}{bf_t}",
                                    reply_to_message_id=mid_t,
                                )

                        threading.Thread(target=_bg_cmd_services, daemon=True).start()
                    elif cmd in ("/urls", "/listurls"):
                        send_bot_reply(
                            chat_id,
                            f"{format_urls_list_text(state)}{by_footer}",
                            reply_to_message_id=msg_id,
                            reply_markup=build_urls_inline_keyboard(state),
                        )
                    elif cmd == "/addurl":
                        raw_tail_u = text[len(text.split()[0]) :].strip()
                        ok_add, add_msg, added_item = add_monitored_url_entry(state, raw_tail_u, logger)
                        if not ok_add or added_item is None:
                            send_bot_reply(
                                chat_id,
                                f"{add_msg}{by_footer}",
                                reply_to_message_id=msg_id,
                                reply_markup=build_urls_inline_keyboard(state),
                            )
                        elif is_checks_paused(state) and is_reta_backend_url(added_item["url"]):
                            send_bot_reply(
                                chat_id,
                                f"{add_msg}\n⏸️ نظراً لتفعيل /pause حالياً، سيتم فحص الرابط تلقائياً فور استئناف المراقبة دون مقاطعة جلستك.{by_footer}",
                                reply_to_message_id=msg_id,
                                reply_markup=build_urls_inline_keyboard(state),
                            )
                        else:
                            send_bot_reply(
                                chat_id,
                                f"{add_msg}\n⏳ جارٍ إجراء فحص فوري للرابط المضاف للتحقق من سلامته...{by_footer}",
                                reply_to_message_id=msg_id,
                                reply_markup=build_urls_inline_keyboard(state),
                            )

                            def _bg_probe_added_url(
                                cid_t: str = chat_id,
                                mid_t: Optional[int] = msg_id,
                                bf_t: str = by_footer,
                                item_t: dict[str, Any] = added_item,
                            ) -> None:
                                uid_t = item_t["id"]
                                if is_reta_backend_url(item_t["url"]):
                                    pr_login = check_rta_login(
                                        logger,
                                        shared_browser=None,
                                        capture_success_screenshot=False,
                                        check_core_services=False,
                                        custom_urls=[item_t],
                                    )
                                    if not pr_login.success:
                                        send_bot_reply(
                                            cid_t,
                                            f"⚠️ تعذر إتمام الفحص الفوري للرابط ({item_t['label']}) بسبب فشل الدخول المؤقت: {pr_login.reason}{bf_t}",
                                            pr_login.screenshot_path,
                                            reply_to_message_id=mid_t,
                                        )
                                        return
                                    u_res = (pr_login.core_services or {}).get(uid_t) or {"ok": False, "latency_sec": 0.0, "error": "No result"}
                                else:
                                    u_res = probe_external_http_url(item_t)

                                svcs_st = sync_services_state_with_defs(state)
                                if uid_t in svcs_st:
                                    svcs_st[uid_t]["ok"] = bool(u_res.get("ok"))
                                    svcs_st[uid_t]["latency_sec"] = float(u_res.get("latency_sec") or 0.0)
                                    svcs_st[uid_t]["last_checked"] = datetime.now().strftime("%Y-%m-%d %H:%M:%S")
                                    svcs_st[uid_t]["error"] = "" if u_res.get("ok") else str(u_res.get("error") or "")
                                    save_state_obj(state)
                                    threading.Thread(target=publish_status_to_gh_pages, args=(state, logger, True), daemon=True).start()

                                if u_res.get("ok"):
                                    send_bot_reply(
                                        cid_t,
                                        f"🟢 نتيجة الفحص الفوري للرابط المضاف ({item_t['label']}): سليم ({u_res.get('latency_sec', 0.0)}s) ✅{bf_t}",
                                        reply_to_message_id=mid_t,
                                    )
                                else:
                                    send_bot_reply(
                                        cid_t,
                                        f"🔴 تنبيه: الرابط المضاف ({item_t['label']}) أرجع خطأ في الفحص الفوري ({u_res.get('latency_sec', 0.0)}s):\n❌ {u_res.get('error')}{bf_t}",
                                        u_res.get("screenshot_path"),
                                        reply_to_message_id=mid_t,
                                    )

                            threading.Thread(target=_bg_probe_added_url, daemon=True).start()
                    elif cmd in ("/delurl", "/removeurl", "/rmurl"):
                        raw_sel = text[len(text.split()[0]) :].strip()
                        _, del_msg = delete_monitored_url_entry(state, raw_sel, logger)
                        send_bot_reply(
                            chat_id,
                            f"{del_msg}\n\n{format_urls_list_text(state)}{by_footer}",
                            reply_to_message_id=msg_id,
                            reply_markup=build_urls_inline_keyboard(state),
                        )
                    elif cmd == "/export":
                        try:
                            csv_bytes = build_sla_csv_bytes(state)
                            fname = f"RETA_SLA_Report_{datetime.now().strftime('%Y%m%d_%H%M')}.csv"
                            doc_data: dict[str, Any] = {
                                "chat_id": chat_id,
                                "caption": f"📑 Official TaxOps RETA SLA & Incident Excel Report ({fname}){by_footer}",
                            }
                            if msg_id:
                                doc_data["reply_to_message_id"] = msg_id
                            bot_http.post(
                                f"https://api.telegram.org/bot{token}/sendDocument",
                                data=doc_data,
                                files={"document": (fname, csv_bytes, "text/csv")},
                                timeout=25,
                            )
                        except Exception as exp_exc:
                            send_bot_reply(chat_id, f"❌ Export Error: {exp_exc}", reply_to_message_id=msg_id)
                    elif cmd in ("/logs", "/log"):
                        raw_log_q = text[len(text.split()[0]) :].strip()
                        send_bot_reply(
                            chat_id,
                            f"{format_service_today_logs(state, raw_log_q)}{by_footer}",
                            reply_to_message_id=msg_id,
                            reply_markup=build_service_logs_keyboard(state),
                        )
                    elif cmd == "/history":
                        send_bot_reply(chat_id, f"{format_history_text(state)}{by_footer}", reply_to_message_id=msg_id)
                    elif cmd == "/dashboard":
                        send_bot_reply(
                            chat_id,
                            f"🌐 TaxOps RETA 24/7 Live Status Dashboard:\n{get_dashboard_url()}{by_footer}",
                            reply_to_message_id=msg_id,
                        )
                    elif cmd == "/oncall":
                        parts = text.split()
                        if len(parts) < 2:
                            cur_oc = state.get("primary_oncall") or "all"
                            send_bot_reply(
                                chat_id,
                                (
                                    f"📅 Current On-Call Mode: {cur_oc}\n"
                                    "Usage:\n"
                                    "• /oncall @username — Call primary engineer first, escalate to all if not /ack'd\n"
                                    "• /oncall all — Ring all team members simultaneously"
                                    f"{by_footer}"
                                ),
                                reply_to_message_id=msg_id,
                            )
                        else:
                            arg = parts[1].strip()
                            if arg.lower() == "all":
                                state["primary_oncall"] = "all"
                                save_state_obj(state)
                                send_bot_reply(
                                    chat_id,
                                    f"📞 On-Call set to ALL team members simultaneously.{by_footer}",
                                    reply_to_message_id=msg_id,
                                )
                            else:
                                target_u = arg if arg.startswith("@") else f"@{arg}"
                                state["primary_oncall"] = target_u
                                save_state_obj(state)
                                send_bot_reply(
                                    chat_id,
                                    f"📅 Primary On-Call set to {target_u}!\nInitial outage rings {target_u} first, then escalates to ALL if unacknowledged.{by_footer}",
                                    reply_to_message_id=msg_id,
                                )
                    elif cmd == "/ack":
                        acknowledge_active_incidents(state, who_display, logger)
                        send_bot_reply(
                            chat_id,
                            f"👷 Incident Acknowledged by {who_display}!\nRepeat failure alerts & auto-escalation calls are paused until RETA recovers.",
                            reply_to_message_id=msg_id,
                        )
                    elif cmd == "/pause":
                        raw_tail = text[len(text.split()[0]) :].strip()
                        p_mins_cmd = parse_pause_duration_minutes(raw_tail, default_mins=5)
                        if p_mins_cmd is None:
                            send_bot_reply(
                                chat_id,
                                (
                                    "⚠️ صيغة المدة غير صحيحة.\n"
                                    "أمثلة الاستخدام:\n"
                                    "• /pause — إيقاف 5 دقائق (افتراضي)\n"
                                    "• /pause 15 — إيقاف 15 دقيقة\n"
                                    "• /pause 1h — إيقاف ساعة كاملة\n"
                                    "أو اختر المدة بضغطة زر بالأسفل:"
                                    f"{by_footer}"
                                ),
                                reply_to_message_id=msg_id,
                                reply_markup=PAUSE_INLINE_KEYBOARD,
                            )
                        else:
                            t_until, _ = apply_checks_pause(state, p_mins_cmd, who_display, logger, extend=False)
                            until_clock = datetime.fromtimestamp(t_until).strftime("%H:%M:%S")
                            send_bot_reply(
                                chat_id,
                                (
                                    f"⏸️ تم إيقاف الفحص وتسجيل الدخول التلقائي لمدة {p_mins_cmd} دقيقة (حتى {until_clock} بتوقيت القاهرة) بواسطة {who_display}.\n"
                                    "🔓 يمكنك الآن استخدام حساب البوابة بحرية دون الخروج من الجلسة (إذا كان هناك فحص جارٍ في هذه اللحظة سينتهي خلال ثوانٍ ولن يتكرر).\n"
                                    "⏱️ سيعود الفحص التلقائي تلقائياً فور انتهاء الوقت، أو اضغط ▶️ بالأسفل للاستئناف في أي وقت."
                                ),
                                reply_to_message_id=msg_id,
                                reply_markup=PAUSE_INLINE_KEYBOARD,
                            )
                    elif cmd in ("/resume", "/unpause"):
                        was_paused = is_checks_paused(state)
                        clear_checks_pause(state, logger)
                        res_note = (
                            f"▶️ تم استئناف الفحص التلقائي على مدار الساعة فوراً بواسطة {who_display}!\n🔄 ستبدأ دورة الفحص خلال ثوانٍ."
                            if was_paused
                            else f"✅ الفحص التلقائي يعمل بالفعل (غير متوقف){by_footer}"
                        )
                        send_bot_reply(
                            chat_id,
                            res_note,
                            reply_to_message_id=msg_id,
                            reply_markup=RESUME_INLINE_KEYBOARD,
                        )
                    elif cmd == "/mute":
                        parts = text.split()
                        mins = 30
                        if len(parts) > 1:
                            raw_arg = parts[1].lower().rstrip("m")
                            if raw_arg.isdigit():
                                mins = max(1, min(720, int(raw_arg)))
                        state["mute_until_ts"] = time.time() + (mins * 60)
                        save_state_obj(state)
                        threading.Thread(target=publish_status_to_gh_pages, args=(state, logger, True), daemon=True).start()
                        until_str = datetime.fromtimestamp(state["mute_until_ts"]).strftime("%H:%M")
                        send_bot_reply(
                            chat_id,
                            f"🔕 Maintenance Mute Enabled for {mins} minutes (until {until_str} Cairo) by {who_display}.\nAlerts will automatically resume afterwards! (Send /unmute anytime).",
                            reply_to_message_id=msg_id,
                        )
                    elif cmd == "/unmute":
                        state["mute_until_ts"] = 0.0
                        state["incident_acked"] = False
                        state["incident_acked_by"] = ""
                        for sv_u in (state.get("services") or {}).values():
                            if isinstance(sv_u, dict):
                                sv_u["acked"] = False
                                sv_u["acked_by"] = ""
                        save_state_obj(state)
                        threading.Thread(target=publish_status_to_gh_pages, args=(state, logger, True), daemon=True).start()
                        send_bot_reply(
                            chat_id,
                            f"🔔 Alerts Unmuted by {who_display}! Full 24/7 notifications & voice calls are active.",
                            reply_to_message_id=msg_id,
                        )
                    elif cmd == "/ssl":
                        try:
                            info = check_ssl_certificate(os.getenv("RTA_URL", "https://services.rta.gov.eg/").strip())
                            send_bot_reply(
                                chat_id,
                                (
                                    f"🔐 SSL Certificate Status ({info['host']}):\n"
                                    f"• Status: {'Valid 🟢' if info['days_left'] > 14 else 'Expiring Soon ⚠️'}\n"
                                    f"• Days Remaining: {info['days_left']} days\n"
                                    f"• Expiry Date: {info['expires_at']}\n"
                                    f"• Issuer: {info['issuer']}{by_footer}"
                                ),
                                reply_to_message_id=msg_id,
                            )
                        except Exception as ssl_exc:
                            send_bot_reply(chat_id, f"❌ SSL Check Error: {ssl_exc}", reply_to_message_id=msg_id)
                    elif cmd == "/simulate":
                        send_bot_reply(
                            chat_id,
                            f"🧪 Running Telegram-only Outage Simulation (Screenshot + Telegram Voice Call | SMS & Vonage Call EXCLUDED)...{by_footer}",
                            reply_to_message_id=msg_id,
                        )
                        run_outage_simulation(logger, state=state)
                    elif cmd in ("/help", "/start"):
                        help_text = "\n".join(
                            [
                                "🛡️ TaxOps RETA Monitor Bot Commands:",
                                "/pause [mins] — Stop ALL logins & checks (e.g. /pause 10, /pause 1h)",
                                "/resume — Resume 24/7 login checks immediately",
                                "/urls — View & manage monitored URLs (with 🗑️ buttons)",
                                "/addurl <url> [name] — Add any RETA or external URL to checks",
                                "/delurl <#|url> — Remove a monitored URL anytime",
                                "/status — Full status, services/URLs matrix, SSL & SLA",
                                "/logs [service] — Check today's issues for any service (e.g. /logs ocr)",
                                "/services — Live check of all Core Services & URLs",
                                "/export — Download Excel/CSV SLA & Incident Report",
                                "/check — Run live login check + screenshot now",
                                "/history — View recent RETA outage log & durations",
                                "/oncall [@user|all] — Set tiered primary on-call shift",
                                "/dashboard — Open 24/7 Live Web Status Page",
                                "/ack — Acknowledge outage & stop repeat calls",
                                "/mute [mins] — Mute alerts only while checks continue (/mute 30)",
                                "/unmute — Resume alerts immediately",
                                "/ssl — Inspect RETA SSL certificate expiry",
                                "/simulate — Simulate outage (Telegram + TG Call ONLY)",
                            ]
                        )
                        send_bot_reply(chat_id, f"{help_text}{by_footer}", reply_to_message_id=msg_id)

                if updates:
                    save_state_obj(state)
            except Exception as exc:
                logger.debug("خطأ عابر في خيط أوامر تليجرام: %s", exc)
                stop_event.wait(2.0)

    t = threading.Thread(target=poll_worker, name="telegram-bot-poller", daemon=True)
    t.start()
    return t


def dispatch_all_targets(
    state: dict[str, Any],
    message: str,
    screenshot_path: Optional[Path],
    logger: logging.Logger,
    sms_message: Optional[str] = None,
    include_sms: bool = True,
    tg_call_targets: Optional[list[str]] = None,
    include_action_buttons: bool = False,
) -> bool:
    """Send notifications to primary TELEGRAM_CHAT_ID + any /linkgroup groups + SMS (strictly deduplicated)."""
    sent_chat_ids: set[str] = set()
    sent = dispatch_notifications(
        message,
        screenshot_path=screenshot_path,
        logger=logger,
        sms_message=sms_message,
        include_sms=include_sms,
        tg_call_targets=tg_call_targets,
        include_action_buttons=include_action_buttons,
        sent_chat_ids=sent_chat_ids,
        state=state,
    )
    token = (os.getenv("TELEGRAM_BOT_TOKEN") or "").strip()
    if token and str_to_bool(os.getenv("TELEGRAM_ENABLED"), default=True):
        primary = set(get_configured_chat_ids())
        for extra_cid in list(state.get("extra_group_ids", [])):
            cid_str = str(extra_cid)
            if cid_str and cid_str not in primary and cid_str not in sent_chat_ids:
                sent = (
                    send_telegram_to_chat(
                        token,
                        cid_str,
                        message,
                        screenshot_path,
                        logger,
                        include_action_buttons,
                        sent_chat_ids=sent_chat_ids,
                        state=state,
                    )
                    or sent
                )
    return sent


def interactive_telegram_setup(logger: logging.Logger) -> int:
    load_dotenv(ENV_PATH, override=True)
    print("\n=== إعداد ربط إشعارات تليجرام (Telegram Bot Setup) ===\n")
    existing_token = (os.getenv("TELEGRAM_BOT_TOKEN") or "").strip()

    if existing_token:
        print(f"تم العثور على Bot Token حالي في .env: {existing_token[:10]}...{existing_token[-5:]}")
        entered = input("اضغط Enter لاستخدامه، أو الصق Bot Token جديد من @BotFather: ").strip()
        token = entered or existing_token
    else:
        token = input("الصق TELEGRAM_BOT_TOKEN هنا: ").strip()

    if not token:
        print("❌ لم يتم إدخال التوكن.")
        return 1

    me_resp = HTTP.get(f"https://api.telegram.org/bot{token}/getMe", timeout=15)
    if not me_resp.ok or not me_resp.json().get("ok"):
        print(f"❌ التوكن غير صحيح! استجابة تليجرام: {me_resp.text}")
        return 1

    bot_username = me_resp.json()["result"].get("username", "")
    print(f"\n✅ تم التحقق من البوت بنجاح: @{bot_username} (https://t.me/{bot_username})")
    print(f"👉 افتح الرابط https://t.me/{bot_username} في تطبيق تليجرام واضغط Start...")

    offset = None
    init_updates = HTTP.get(f"https://api.telegram.org/bot{token}/getUpdates", timeout=15).json()
    if init_updates.get("ok") and init_updates.get("result"):
        last_upd = init_updates["result"][-1]
        msg = last_upd.get("message") or last_upd.get("channel_post") or {}
        existing_chat = msg.get("chat", {})
        if existing_chat.get("id"):
            chat_id = str(existing_chat["id"])
            chat_title = existing_chat.get("first_name") or existing_chat.get("title") or chat_id
            use_existing = input(
                f"\nوجدنا محادثة جاهزة مع '{chat_title}' (Chat ID: {chat_id}). هل تريد استخدامها؟ [Y/n]: "
            ).strip().lower()
            if use_existing in ("", "y", "yes"):
                save_telegram_env(token, chat_id)
                send_test_notification(logger)
                return 0
        offset = last_upd["update_id"] + 1

    deadline = time.monotonic() + 120
    while time.monotonic() < deadline:
        params: dict[str, Any] = {"timeout": 10}
        if offset is not None:
            params["offset"] = offset
        upd_resp = HTTP.get(f"https://api.telegram.org/bot{token}/getUpdates", params=params, timeout=20).json()
        for upd in upd_resp.get("result", []):
            offset = upd["update_id"] + 1
            msg = upd.get("message") or upd.get("channel_post") or {}
            chat = msg.get("chat", {})
            if chat.get("id"):
                chat_id = str(chat["id"])
                chat_name = chat.get("first_name") or chat.get("title") or chat_id
                print(f"\n🎉 تم التقاط الـ Chat ID بنجاح: {chat_id} ({chat_name})")
                save_telegram_env(token, chat_id)
                send_test_notification(logger)
                return 0
        time.sleep(1)

    print("\n⚠️ انتهت المهلة دون استلام رسالة على البوت.")
    return 1


def save_telegram_env(token: str, chat_id: str) -> None:
    if not ENV_PATH.exists():
        ENV_PATH.write_text("", encoding="utf-8")
    set_key(str(ENV_PATH), "TELEGRAM_ENABLED", "true", quote_mode="never")
    set_key(str(ENV_PATH), "TELEGRAM_BOT_TOKEN", token, quote_mode="never")
    set_key(str(ENV_PATH), "TELEGRAM_CHAT_ID", chat_id, quote_mode="never")
    if sys.stdout is not None:
        print(f"💾 تم حفظ إعدادات تليجرام في الملف: {ENV_PATH}")


def send_test_notification(logger: logging.Logger) -> int:
    load_dotenv(ENV_PATH, override=True)
    msg = format_failure_alert(CheckResult(success=False, reason="Test", duration_sec=0.0), 1)
    ok = dispatch_notifications(msg, screenshot_path=None, logger=logger, sms_message=msg, include_sms=True)
    if ok:
        logger.info("تم إرسال الإشعار التجريبي بنجاح!")
        return 0
    logger.error("لم يتم إرسال الإشعار التجريبي. تأكد من استكمال بيانات Telegram أو SMS")
    return 1


def acquire_single_instance_lock(logger: logging.Logger) -> Optional[Any]:
    """Prevent duplicate background daemon instances from running concurrently."""
    LOGS_DIR.mkdir(parents=True, exist_ok=True)
    lock_file = open(LOCK_PATH, "a+", encoding="utf-8")
    if os.name == "nt":
        import msvcrt

        try:
            lock_file.seek(0)
            msvcrt.locking(lock_file.fileno(), msvcrt.LK_NBLCK, 1)
        except OSError:
            logger.warning("توجد نسخة أخرى من أداة المراقبة تعمل بالفعل في الخلفية! سيتم الخروج لمنع التكرار.")
            lock_file.close()
            return None
    lock_file.seek(0)
    lock_file.truncate()
    lock_file.write(str(os.getpid()))
    lock_file.flush()
    return lock_file


def process_core_service_results(
    state: dict[str, Any],
    core_results: dict[str, dict[str, Any]],
    logger: logging.Logger,
) -> bool:
    """
    Evaluate per-service results (Declarations, Debts, Claims).
    Partial sub-service outages alert Telegram Group/Chat (+ screenshot) & ring Telegram Voice Call ONLY
    (strictly EXCLUDING Vonage SMS & Vonage Phone Call to preserve balance).
    Returns True if any service state changed (up <-> down).
    """
    if not core_results:
        return False

    all_defs = get_all_service_defs(state)
    svcs_state = sync_services_state_with_defs(state)
    defaults_map = default_services_state(state)
    now_str = datetime.now().strftime("%Y-%m-%d %H:%M:%S")
    escalation_interval = int((os.getenv("ESCALATION_INTERVAL_SECONDS") or "180").strip() or "180")
    primary_oc = (state.get("primary_oncall") or "all").strip()
    initial_targets = None if primary_oc.lower() == "all" else [primary_oc]
    any_transition = False

    for sk, res in core_results.items():
        if sk not in all_defs:
            continue
        meta = all_defs[sk]
        st = svcs_state.setdefault(sk, defaults_map[sk])
        prev_ok = st.get("ok")
        is_ok = bool(res.get("ok"))

        if is_ok:
            if res.get("preempted"):
                logger.info("  🧩 الخدمة الفرعية [%s]: ℹ️ تم تجاهل طرد الجلسة اليدوي (code=90 مؤكد)", meta["label"])
                if prev_ok is None:
                    st["ok"] = True
                # Preserve last real latency/timestamp & outage state when a human genuinely logged in manually
                continue

            st["latency_sec"] = float(res.get("latency_sec") or 0.0)
            st["last_checked"] = now_str
            logger.info("  🧩 الخدمة الفرعية [%s]: 🟢 سليمة (%ss)", meta["label"], st["latency_sec"])
            started_ts = st.get("started_ts")
            down_dur = format_human_duration(time.time() - float(started_ts)) if started_ts else ""
            # Close matching open incident(s) by either label or endpoint (even if previous worker restarted)
            closed_any_inc = False
            for inc in reversed(state.get("incidents") or []):
                inc_layer = str(inc.get("layer") or "")
                if inc.get("ended_at") is None and (meta["label"] in inc_layer or meta["endpoint"] in inc_layer):
                    inc["ended_at"] = now_str
                    inc["duration_str"] = down_dur or "Recovered"
                    closed_any_inc = True
            if closed_any_inc:
                any_transition = True
            if prev_ok is False:
                any_transition = True
                if not is_alerts_muted(state):
                    rec_txt = f"Dear TaxOps Team, RETA {meta['label']} is Back Up (OK)"
                    if down_dur:
                        rec_txt += f"\n⏱️ Service Downtime: {down_dur}"
                    dispatch_all_targets(state, rec_txt, screenshot_path=None, logger=logger, include_sms=False)

            st["ok"] = True
            st["error"] = ""
            st["consecutive_failures"] = 0
            st["started_ts"] = None
            st["last_call_ts"] = 0.0
            st["acked"] = False
            st["acked_by"] = ""
            if prev_ok is False:
                other_down = any(
                    isinstance(sv_o, dict) and sv_o.get("ok") is False
                    for k_o, sv_o in svcs_state.items()
                    if k_o != sk
                )
                if not other_down and int(state.get("consecutive_failures") or 0) == 0:
                    state["incident_acked"] = False
                    state["incident_acked_by"] = ""
        else:
            st["latency_sec"] = float(res.get("latency_sec") or 0.0)
            st["last_checked"] = now_str
            prev_err = str(st.get("error") or "")
            fails = int(st.get("consecutive_failures") or 0) + 1
            st["ok"] = False
            st["error"] = str(res.get("error") or "Service Error")
            if prev_err != st["error"]:
                any_transition = True
            st["consecutive_failures"] = fails
            logger.error("  🧩 الخدمة الفرعية [%s]: 🔴 عطل (#%d) — %s", meta["label"], fails, st["error"])

            if fails == 1:
                any_transition = True
                st["started_ts"] = time.time()
                incidents = state.setdefault("incidents", [])
                incidents.append(
                    {
                        "started_at": now_str,
                        "ended_at": None,
                        "duration_str": "Ongoing 🔴",
                        "layer": f"🧩 Partial: {meta['label']}",
                        "acked_by": "",
                    }
                )
                if len(incidents) > 50:
                    state["incidents"] = incidents[-50:]

            if is_alerts_muted(state) or st.get("acked"):
                logger.info(
                    "  👷 عطل الخدمة الفرعية [%s] مستلم بالفعل (%s) — تم إيقاف تكرار الرسائل والرن.",
                    meta["label"],
                    st.get("acked_by") or "Muted/Acked",
                )
                continue

            spoken_partial = f"Dear TaxOps Team, Partial Outage, RETA {meta['spoken']} is Down Please Check"
            tg_partial_msg = (
                f"Dear TaxOps Team, Partial Outage: RETA {meta['label']} is DOWN Please Check\n"
                f"🔍 Endpoint: {meta['endpoint']}\n"
                f"❌ Error: {st['error']}\n"
                "💡 Send /ack once handled to pause repeat calls."
            )

            if fails == 1:
                st["last_call_ts"] = time.time()
                # Telegram Group + Personal WITH screenshot + One-Tap Action Buttons (NO Vonage SMS, NO Vonage Phone Call)
                dispatch_all_targets(
                    state,
                    tg_partial_msg,
                    screenshot_path=res.get("screenshot_path"),
                    logger=logger,
                    include_sms=False,
                    include_action_buttons=True,
                )
                if str_to_bool(os.getenv("TELEGRAM_CALL_ENABLED"), default=False):
                    send_telegram_voice_call(spoken_partial, logger, target_override=initial_targets)
            else:
                since_call = time.time() - float(st.get("last_call_ts") or 0.0)
                if since_call >= escalation_interval:
                    st["last_call_ts"] = time.time()
                    dispatch_all_targets(
                        state,
                        f"{tg_partial_msg}\n🚨 Unacknowledged — Escalating Telegram Voice Call to ALL TaxOps!",
                        screenshot_path=res.get("screenshot_path"),
                        logger=logger,
                        include_sms=False,
                        include_action_buttons=True,
                    )
                    if str_to_bool(os.getenv("TELEGRAM_CALL_ENABLED"), default=False):
                        send_telegram_voice_call(spoken_partial, logger, target_override=None)

    save_state_obj(state)
    return any_transition


def run_monitor_loop(
    logger: logging.Logger,
    once: bool = False,
    max_duration_sec: Optional[int] = None,
    force_services_check: bool = False,
) -> int:
    lock_handle = None
    if not once:
        lock_handle = acquire_single_instance_lock(logger)
        if lock_handle is None:
            return 0
        logger.info("🚀 بدأت أداة المراقبة المتقدمة (PID=%d)", os.getpid())

    state = load_state()
    loop_deadline = (time.monotonic() + max_duration_sec) if max_duration_sec else None
    last_exit_code = 0
    stop_bot_event = threading.Event()
    bot_thread: Optional[threading.Thread] = None
    if not once:
        load_dotenv(ENV_PATH, override=True)
        if (os.getenv("TELEGRAM_CHAT_ID") or "").strip():
            bot_thread = start_telegram_bot_thread(state, stop_bot_event, logger)

    try:
        with sync_playwright() as pw:
            load_dotenv(ENV_PATH, override=True)
            headless = str_to_bool(os.getenv("HEADLESS"), default=True)
            shared_browser: Optional[Browser] = None

            while True:
                if not once and is_checks_paused(state):
                    if shared_browser is not None:
                        try:
                            shared_browser.close()
                        except Exception:
                            pass
                        shared_browser = None
                    until_log = datetime.fromtimestamp(float(state.get("pause_until_ts") or 0.0)).strftime("%H:%M:%S")
                    logger.info(
                        "⏸️ الفحص التلقائي متوقف مؤقتاً حتى %s بواسطة %s — لن يتم إجراء أي تسجيل دخول.",
                        until_log,
                        state.get("paused_by") or "Telegram",
                    )
                    last_pause_hb = 0.0
                    deadline_hit = False
                    while is_checks_paused(state):
                        if loop_deadline is not None and time.monotonic() >= (loop_deadline - 5.0):
                            save_state_obj(state)
                            publish_status_to_gh_pages(state, logger, force=True)
                            logger.info("انتهت دورة العامل السحابي أثناء الإيقاف المؤقت — سيتم تسليم حالة الإيقاف للعامل التالي.")
                            deadline_hit = True
                            break
                        if (time.monotonic() - last_pause_hb) >= 60.0:
                            ping_deadman_heartbeat(logger)
                            last_pause_hb = time.monotonic()
                        rem_wait = float(state.get("pause_until_ts") or 0.0) - time.time()
                        time.sleep(min(1.0, max(0.2, rem_wait)))
                    if deadline_hit:
                        break
                    continue

                just_auto_resumed = False
                if not once and state.get("pause_active_notified") and not is_checks_paused(state):
                    state["pause_active_notified"] = False
                    state["pause_until_ts"] = 0.0
                    state["paused_by"] = ""
                    save_state_obj(state)
                    just_auto_resumed = True
                    logger.info("▶️ انتهت مدة الإيقاف المؤقت — استئناف الفحص التلقائي الآن.")
                    dispatch_all_targets(
                        state,
                        (
                            "▶️ انتهت مدة الإيقاف المؤقت — عادت أداة المراقبة للفحص التلقائي كل 30 ثانية.\n"
                            "💡 لإيقاف الفحص مرة أخرى في أي وقت أرسل /pause [عدد الدقائق]"
                        ),
                        screenshot_path=None,
                        logger=logger,
                        include_sms=False,
                    )

                cycle_start = time.monotonic()
                load_dotenv(ENV_PATH, override=True)
                interval = int((os.getenv("CHECK_INTERVAL_SECONDS") or "30").strip() or "30")
                alert_on_recovery = str_to_bool(os.getenv("ALERT_ON_RECOVERY"), default=True)
                retry_delay = int((os.getenv("RETRY_ON_FAILURE_DELAY_SECONDS") or "5").strip() or "5")
                slow_threshold = float((os.getenv("SLOW_LOGIN_THRESHOLD_SECONDS") or "25").strip() or "25")
                slow_consecutive_limit = int((os.getenv("SLOW_LOGIN_CONSECUTIVE") or "2").strip() or "2")

                if not (os.getenv("TELEGRAM_CHAT_ID") or "").strip():
                    auto_discover_telegram_chat_id(logger, send_welcome=True)

                if shared_browser is None or not shared_browser.is_connected():
                    try:
                        shared_browser = launch_browser(pw, headless=headless, logger=logger)
                    except Exception as exc:
                        logger.warning("تعذر فتح المتصفح المشترك، سيتم المحاولة الفردية: %s", exc)
                        shared_browser = None

                services_interval = int((os.getenv("SERVICES_CHECK_INTERVAL_SECONDS") or "180").strip() or "180")
                last_svc_ts = float(state.get("last_services_check_ts") or 0.0)
                due_for_services = (
                    force_services_check
                    or ((time.time() - last_svc_ts) >= services_interval)
                )

                active_custom_urls = get_custom_urls(state)
                total_svc_count = len(CORE_SERVICE_DEFS) + len(active_custom_urls)
                logger.info(
                    "بدء فحص تسجيل الدخول على %s %s...",
                    os.getenv("RTA_URL", "https://services.rta.gov.eg/"),
                    f"(شامل {total_svc_count} خدمات وروابط)" if due_for_services else "(فحص سريع)",
                )
                result = check_rta_login(
                    logger,
                    shared_browser=shared_browser,
                    check_core_services=due_for_services,
                    custom_urls=active_custom_urls if due_for_services else [],
                )

                # Feature 1: Instant Confirmation Retry on first failure to eliminate false alarms
                consecutive_failures = int(state.get("consecutive_failures", 0))
                if not result.success and consecutive_failures == 0 and retry_delay > 0:
                    logger.warning(
                        "⚠️ فشل مبدئي (%s) — إعادة الفحص بعد %d ثوانٍ للتأكيد ومنع الإنذار الكاذب...",
                        result.reason,
                        retry_delay,
                    )
                    # Remove unconfirmed screenshot if retry succeeds
                    first_shot = result.screenshot_path
                    time.sleep(retry_delay)
                    if shared_browser is None or not shared_browser.is_connected():
                        try:
                            shared_browser = launch_browser(pw, headless=headless, logger=logger)
                        except Exception:
                            shared_browser = None
                    retry_res = check_rta_login(logger, shared_browser=shared_browser)
                    if retry_res.success:
                        logger.info("✅ نجحت إعادة المحاولة الفورية (%s ثانية) — تم تجنب إنذار كاذب!", retry_res.duration_sec)
                        if first_shot and first_shot.exists():
                            first_shot.unlink(missing_ok=True)
                        result = retry_res
                    else:
                        result = retry_res

                stats = state.setdefault("stats", default_stats())
                stats["window_checks"] = int(stats.get("window_checks", 0)) + 1
                series = state.setdefault("latency_series", [])
                series.append(
                    {
                        "t": datetime.now().strftime("%H:%M:%S"),
                        "ok": result.success,
                        "total": result.duration_sec,
                        "boot": result.boot_sec,
                        "auth": result.auth_sec,
                        "config": result.config_sec,
                    }
                )
                if len(series) > 120:
                    state["latency_series"] = series[-120:]

                prev_ok = state.get("last_ok")

                if result.success:
                    logger.info(
                        "✅ نجح تسجيل الدخول (%s ثانية [Boot %ss | Auth %ss | Config %ss]) -> %s",
                        result.duration_sec,
                        result.boot_sec,
                        result.auth_sec,
                        result.config_sec,
                        result.final_url,
                    )
                    stats["window_ok"] = int(stats.get("window_ok", 0)) + 1
                    stats["window_duration_sum"] = round(float(stats.get("window_duration_sum", 0.0)) + result.duration_sec, 2)
                    stats["window_max_sec"] = max(float(stats.get("window_max_sec", 0.0)), result.duration_sec)
                    stats["last_duration_sec"] = result.duration_sec
                    stats["last_boot_sec"] = result.boot_sec
                    stats["last_auth_sec"] = result.auth_sec
                    stats["last_config_sec"] = result.config_sec

                    if consecutive_failures > 0:
                        started_ts = state.get("outage_started_ts")
                        downtime_sec = (time.time() - float(started_ts)) if started_ts else None
                        incidents = state.setdefault("incidents", [])
                        for inc in reversed(incidents):
                            if inc.get("ended_at") is None and not str(inc.get("layer") or "").startswith("🧩 Partial:"):
                                inc["ended_at"] = datetime.now().strftime("%Y-%m-%d %H:%M:%S")
                                inc["duration_str"] = format_human_duration(downtime_sec or 0.0)
                                break
                        if alert_on_recovery and not is_alerts_muted(state):
                            recovery_msg = format_recovery_alert(result, consecutive_failures, downtime_sec=downtime_sec)
                            dispatch_all_targets(
                                state,
                                recovery_msg,
                                screenshot_path=None,
                                logger=logger,
                                include_sms=False,
                            )
                        any_svc_still_down = any(
                            isinstance(sv_c, dict) and sv_c.get("ok") is False
                            for sv_c in (state.get("services") or {}).values()
                        )
                        if not any_svc_still_down:
                            state["incident_acked"] = False
                            state["incident_acked_by"] = ""

                    # Feature 2: Slow Login Early Warning (Telegram only) with step breakdown + 30m cooldown
                    slow_cooldown = int((os.getenv("SLOW_ALERT_COOLDOWN_SECONDS") or "1800").strip() or "1800")
                    if result.duration_sec >= slow_threshold:
                        state["consecutive_slow"] = int(state.get("consecutive_slow", 0)) + 1
                        since_last_slow = time.time() - float(state.get("last_slow_alert_ts") or 0.0)
                        if (
                            state["consecutive_slow"] >= slow_consecutive_limit
                            and not state.get("slow_alert_active")
                            and since_last_slow >= slow_cooldown
                            and not is_alerts_muted(state)
                        ):
                            slow_msg = format_slow_warning(result, slow_threshold)
                            logger.warning("⏱️ بطء ملحوظ في تسجيل الدخول (%s ثانية)", result.duration_sec)
                            dispatch_all_targets(
                                state,
                                slow_msg,
                                screenshot_path=None,
                                logger=logger,
                                include_sms=False,
                            )
                            state["slow_alert_active"] = True
                            state["last_slow_alert_ts"] = time.time()
                    else:
                        state["consecutive_slow"] = 0
                        state["slow_alert_active"] = False

                    state["consecutive_failures"] = 0
                    state["outage_started_ts"] = None
                    state["last_escalation_call_ts"] = 0.0
                    state["last_ok"] = True
                    state["last_reason"] = result.reason
                    save_state_obj(state)
                    last_exit_code = 0

                    svc_changed = False
                    if due_for_services and result.core_services:
                        state["last_services_check_ts"] = time.time()
                        svc_changed = process_core_service_results(state, result.core_services, logger)

                    maybe_check_ssl_expiry(state, logger)
                    maybe_check_ocr_dependencies(state, result.ocr_urls, logger)
                    maybe_send_daily_digest(state, logger)
                    ping_deadman_heartbeat(logger)
                    publish_status_to_gh_pages(
                        state,
                        logger,
                        force=(prev_ok is False or svc_changed or last_svc_ts == 0.0 or just_auto_resumed),
                    )

                    if once:
                        break
                else:
                    consecutive_failures += 1
                    state["consecutive_failures"] = consecutive_failures
                    state["last_ok"] = False
                    state["last_reason"] = result.reason
                    if consecutive_failures == 1:
                        stats["window_outages"] = int(stats.get("window_outages", 0)) + 1
                        state["outage_started_ts"] = time.time()
                        state["incident_acked"] = False
                        state["incident_acked_by"] = ""
                        incidents = state.setdefault("incidents", [])
                        incidents.append(
                            {
                                "started_at": datetime.now().strftime("%Y-%m-%d %H:%M:%S"),
                                "ended_at": None,
                                "duration_str": "Ongoing 🔴",
                                "layer": result.failure_layer or "Portal",
                                "acked_by": "",
                            }
                        )
                        if len(incidents) > 20:
                            state["incidents"] = incidents[-20:]
                    save_state_obj(state)
                    last_exit_code = 1

                    logger.error(
                        "❌ فشل مؤكد في تسجيل الدخول (المحاولة #%d، %s ثانية): %s",
                        consecutive_failures,
                        result.duration_sec,
                        result.reason,
                    )

                    escalation_interval = int((os.getenv("ESCALATION_INTERVAL_SECONDS") or "180").strip() or "180")
                    short_voice_sms_msg = format_sms_and_voice_alert()
                    primary_oc = (state.get("primary_oncall") or "all").strip()
                    initial_call_targets = None if primary_oc.lower() == "all" else [primary_oc]

                    if is_alerts_muted(state):
                        logger.info("🔕 التنبيهات مكتومة مؤقتاً بسبب وضع الصيانة (/mute).")
                    elif state.get("incident_acked"):
                        logger.info("👷 العطل مستلم بالفعل (%s) — تم إيقاف تكرار التنبيه والرن.", state.get("incident_acked_by"))
                    elif consecutive_failures == 1:
                        alert_msg = format_failure_alert(result, consecutive_failures)
                        state["last_escalation_call_ts"] = time.time()
                        save_state_obj(state)
                        dispatch_all_targets(
                            state,
                            alert_msg,
                            screenshot_path=result.screenshot_path,
                            logger=logger,
                            sms_message=short_voice_sms_msg,
                            include_sms=True,
                            tg_call_targets=initial_call_targets,
                            include_action_buttons=True,
                        )
                    else:
                        since_last_call = time.time() - float(state.get("last_escalation_call_ts") or 0.0)
                        outage_elapsed = time.time() - float(state.get("outage_started_ts") or time.time())
                        if since_last_call >= escalation_interval:
                            esc_msg = (
                                f"{format_sms_and_voice_alert()}\n"
                                f"🔍 Layer: {result.failure_layer or 'Portal'}\n"
                                f"❌ Reason: {_short_failure_reason(result.reason)}\n"
                                f"🚨 Unacknowledged for {format_human_duration(outage_elapsed)} — Escalating Telegram calls to ALL TaxOps engineers! Send /ack to silence."
                            )
                            state["last_escalation_call_ts"] = time.time()
                            save_state_obj(state)
                            dispatch_all_targets(
                                state,
                                esc_msg,
                                screenshot_path=result.screenshot_path,
                                logger=logger,
                                include_sms=False,
                                include_action_buttons=True,
                            )
                            if str_to_bool(os.getenv("TELEGRAM_CALL_ENABLED"), default=False):
                                # Tier 2 Escalation always rings ALL configured engineers!
                                send_telegram_voice_call(short_voice_sms_msg, logger, target_override=None)

                    publish_status_to_gh_pages(
                        state,
                        logger,
                        force=(consecutive_failures == 1 or just_auto_resumed),
                    )
                    maybe_send_daily_digest(state, logger)
                    if once:
                        break

                next_run = max(time.monotonic() + 3.0, cycle_start + interval)
                if loop_deadline is not None and next_run >= loop_deadline:
                    logger.info("انتهت دورة التشغيل المحددة (%s ثانية) بنجاح.", max_duration_sec)
                    break

                wait_sec = round(next_run - time.monotonic(), 1)
                logger.info("الانتظار %s ثانية حتى الفحص القادم (كل %d ثانية)...", wait_sec, interval)
                while time.monotonic() < next_run:
                    if is_checks_paused(state):
                        break
                    load_dotenv(ENV_PATH, override=True)
                    if not (os.getenv("TELEGRAM_CHAT_ID") or "").strip():
                        if auto_discover_telegram_chat_id(logger, send_welcome=True) and bot_thread is None:
                            bot_thread = start_telegram_bot_thread(state, stop_bot_event, logger)
                    sleep_chunk = min(2.0, max(0.2, next_run - time.monotonic()))
                    time.sleep(sleep_chunk)

            if shared_browser is not None:
                try:
                    shared_browser.close()
                except Exception:
                    pass
        return last_exit_code
    except KeyboardInterrupt:
        logger.info("تم إيقاف أداة المراقبة بواسطة المستخدم.")
        return 0
    finally:
        stop_bot_event.set()
        if lock_handle is not None:
            try:
                lock_handle.close()
            except Exception:
                pass


def run_outage_simulation(logger: logging.Logger, state: Optional[dict[str, Any]] = None) -> int:
    """
    Simulate a real portal login failure using a safe dummy account (so production account is never locked),
    capture the failure screenshot, and trigger ONLY Telegram (message + screenshot) & Telegram Voice Call,
    strictly EXCLUDING SMS and Vonage phone calls.
    """
    load_dotenv(ENV_PATH, override=True)
    url = os.getenv("RTA_URL", "https://services.rta.gov.eg/").strip()
    timeout_sec = int((os.getenv("LOGIN_TIMEOUT_SECONDS") or "45").strip() or "45")
    headless = str_to_bool(os.getenv("HEADLESS"), default=True)

    logger.info("🧪 بدء محاكاة سقوط البوابة (Telegram + Telegram Voice Call فقط — بدون SMS أو مكالمة Vonage)...")
    start_t = time.monotonic()
    with sync_playwright() as pw:
        browser = launch_browser(pw, headless=headless, logger=logger)
        try:
            sim_res = _run_check_with_browser(
                browser=browser,
                url=url,
                username="1000000000",
                password="SimulatedOutageDrill@00",
                timeout_sec=timeout_sec,
                start_time=start_t,
            )
        finally:
            try:
                browser.close()
            except Exception:
                pass

    alert_msg = format_failure_alert(sim_res, 1)
    cur_state = state if state is not None else load_state()

    # 1. Send Telegram message + screenshot + One-Tap Action Buttons to all configured chats & groups (NO SMS, NO Vonage Call)
    sim_sent_ids: set[str] = set()
    tg_ok = send_telegram_alert(
        alert_msg, sim_res.screenshot_path, logger, include_action_buttons=True, sent_chat_ids=sim_sent_ids, state=cur_state
    )
    token = (os.getenv("TELEGRAM_BOT_TOKEN") or "").strip()
    if token:
        primary = set(get_configured_chat_ids())
        for extra_cid in list(cur_state.get("extra_group_ids", [])):
            cid_str = str(extra_cid)
            if cid_str and cid_str not in primary and cid_str not in sim_sent_ids:
                tg_ok = (
                    send_telegram_to_chat(
                        token,
                        cid_str,
                        alert_msg,
                        sim_res.screenshot_path,
                        logger,
                        include_action_buttons=True,
                        sent_chat_ids=sim_sent_ids,
                        state=cur_state,
                    )
                    or tg_ok
                )

    # 2. Trigger Telegram Voice Call ONLY (CallMeBot)
    tg_call_ok = send_telegram_voice_call(alert_msg, logger)
    logger.info(
        "🧪 اكتملت المحاكاة بنجاح! (Telegram Alert=%s | Telegram Call=%s | SMS=SKIPPED | Vonage Call=SKIPPED)",
        tg_ok,
        tg_call_ok,
    )
    return 0 if (tg_ok or tg_call_ok) else 1


def main() -> int:
    parser = argparse.ArgumentParser(description="RTA Portal Enterprise Login Health Monitor & Alert Tool")
    parser.add_argument("--once", action="store_true", help="تشغيل فحص واحد فقط ثم الخروج")
    parser.add_argument("--check-services", action="store_true", help="فحص الخدمات الـ 3 الداخلية مع الفحص")
    parser.add_argument(
        "--duration",
        type=int,
        default=None,
        help="تشغيل الفحص المتكرر (كل 30 ثانية) لمدة محددة بالثواني ثم الخروج",
    )
    parser.add_argument(
        "--simulate-outage",
        action="store_true",
        help="محاكاة عطل كاملة على تليجرام + مكالمة تليجرام فقط (مع استثناء SMS ومكالمات Vonage)",
    )
    parser.add_argument("--test-alert", action="store_true", help="إرسال إشعار تجريبي للتحقق من إعدادات Telegram / SMS")
    parser.add_argument("--setup-telegram", action="store_true", help="معالج تفاعلي لربط بوت تليجرام واستخراج Chat ID تلقائياً")
    args = parser.parse_args()

    logger = setup_logging()

    if args.setup_telegram:
        return interactive_telegram_setup(logger)
    if args.simulate_outage:
        return run_outage_simulation(logger)
    if args.test_alert:
        return send_test_notification(logger)

    return run_monitor_loop(
        logger,
        once=args.once,
        max_duration_sec=args.duration,
        force_services_check=args.check_services,
    )


if __name__ == "__main__":
    sys.exit(main())
