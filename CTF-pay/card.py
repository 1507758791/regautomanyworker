"""
Stripe Checkout 自动化支付脚本

⚠️ 仅限授权范围内使用（你拥有的系统 / 合法 CTF / 授权 bug bounty in-scope 资产 /
   安全研究）。运行本程序即视为同意仓库根目录 NOTICE 文件全部条款。AS IS 提供，
   无任何担保，一切后果使用者自负。

用法:
  python pay.py <session_id> [--card N] [--config path] [--token TOKEN]

示例:
  python pay.py cs_live_XXXXXXXXXXXXXXXXXXXXXXXXXXXXXXXXXXXXXXXXXXXXXXXXXXXXXXXXXX
"""

import argparse
import base64
import glob
import hashlib
import http.server
import json
import os
import random
import re
import signal
import shlex
import shutil
import socket
import socketserver
import string
import subprocess
import sys
import tempfile
import threading
import time
import urllib.parse
import urllib.request
import uuid
from contextlib import contextmanager
from datetime import datetime, timezone
from zoneinfo import ZoneInfo

import requests
_REPO_DIR_BOOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
if _REPO_DIR_BOOT not in sys.path:
    sys.path.insert(0, _REPO_DIR_BOOT)
from webui.backend.db import get_db
from webui.backend import manual_phone_otp
try:
    from curl_cffi.requests import Session as CurlCffiSession
    _HAS_CURL_CFFI = True
except Exception:
    CurlCffiSession = None
    _HAS_CURL_CFFI = False


_REPO_DIR = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
_OUTPUT_DIR = os.path.abspath(os.path.expanduser(
    os.environ.get("WEBUI_OUTPUT_DIR")
    or os.environ.get("WEBUI_DATA_DIR")
    or os.path.join(_REPO_DIR, "output")
))
os.makedirs(os.path.join(_OUTPUT_DIR, "logs"), exist_ok=True)
LOG_FILE = os.path.join(_OUTPUT_DIR, "logs", "card.log")
_CHECKOUT_POOL_LOCK = threading.Lock()
_FIREFOX_NETWORK_TRACE_SENSITIVE_KEYS = {
    "access_token",
    "api_key",
    "authorization",
    "card",
    "code",
    "cookie",
    "credential",
    "cvc",
    "cvv",
    "email",
    "otp",
    "pass",
    "password",
    "refresh_token",
    "session",
    "token",
}
_FIREFOX_NETWORK_TRACE_TYPES = {"xmlhttprequest", "fetch", "websocket", "ping", "beacon", "other"}

# 让 `from cf_kv_otp_provider import ...` 在 card.py 直接执行/被 pipeline 子进程
# 拉起时都能命中 `CTF-reg/` 下的实现。否则 RT / PayPal OTP 会在
# `python CTF-pay/card.py ...` 的默认 sys.path 里找不到该模块。
_CTF_REG_DIR = os.path.join(_REPO_DIR, "CTF-reg")
if os.path.isdir(_CTF_REG_DIR) and _CTF_REG_DIR not in sys.path:
    sys.path.insert(0, _CTF_REG_DIR)

def _init_log():
    """清空并初始化 log.txt"""
    with open(LOG_FILE, "w", encoding="utf-8") as f:
        f.write(f"{'='*80}\n")
        f.write(f"  Stripe 自动化支付 日志  —  {datetime.now().isoformat()}\n")
        f.write(f"{'='*80}\n\n")

def _log(msg: str):
    """追加一行到 log.txt 并同时 print"""
    ts = datetime.now().strftime("%H:%M:%S.%f")[:-3]
    line = f"[{ts}] {msg}"
    print(line)
    with open(LOG_FILE, "a", encoding="utf-8") as f:
        f.write(line + "\n")

def _log_raw(text: str):
    """追加原始文本到 log.txt（不 print）"""
    with open(LOG_FILE, "a", encoding="utf-8") as f:
        f.write(text + "\n")

def _log_request(method: str, url: str, data=None, params=None, tag: str = ""):
    """记录 HTTP 请求详情"""
    _log_raw(f"\n{'─'*70}")
    _log_raw(f">>> REQUEST  {tag}")
    _log_raw(f"    {method} {url}")
    if params:
        _log_raw(f"    PARAMS: {json.dumps(params, ensure_ascii=False, indent=6)}")
    if data:
        # 脱敏卡号
        safe = dict(data) if isinstance(data, dict) else {}
        if "card[number]" in safe:
            safe["card[number]"] = "****" + str(safe["card[number]"])[-4:]
        if "card[cvc]" in safe:
            safe["card[cvc]"] = "***"
        _log_raw(f"    BODY: {json.dumps(safe, ensure_ascii=False, indent=6)}")

def _log_response(resp: requests.Response, tag: str = ""):
    """记录 HTTP 响应详情"""
    _log_raw(f"<<< RESPONSE {tag}  status={resp.status_code}")
    try:
        body = resp.json()
        _log_raw(f"    BODY: {json.dumps(body, ensure_ascii=False, indent=6)}")
    except Exception:
        _log_raw(f"    BODY(raw): {resp.text[:2000]}")
    _log_raw(f"{'─'*70}\n")


def _firefox_network_trace_path(browser_cfg: dict) -> str:
    """Return the configured JSONL path for optional native Firefox network capture."""
    configured = str((browser_cfg or {}).get("firefox_network_trace_path") or "").strip()
    if configured:
        return os.path.abspath(os.path.expanduser(configured))
    return ""


def _firefox_trace_key_is_sensitive(key: str) -> bool:
    """Match token-like field names without depending on an exact vendor schema."""
    lowered = str(key or "").lower()
    return any(part in lowered for part in _FIREFOX_NETWORK_TRACE_SENSITIVE_KEYS)


def _firefox_trace_mask_scalar(value):
    """Keep interface logs useful while avoiding raw secrets in JSONL output."""
    if not isinstance(value, str):
        return value
    text = value.strip()
    if not text:
        return value
    if len(text) > 1200:
        return text[:1200] + f"...<truncated {len(text) - 1200} chars>"
    return value


def _firefox_trace_sanitize(value, key: str = ""):
    """Recursively redact sensitive request metadata before writing it to disk."""
    if _firefox_trace_key_is_sensitive(key):
        return "<redacted>"
    if isinstance(value, dict):
        return {str(k): _firefox_trace_sanitize(v, str(k)) for k, v in value.items()}
    if isinstance(value, list):
        return [_firefox_trace_sanitize(item, key) for item in value[:80]]
    return _firefox_trace_mask_scalar(value)


def _firefox_trace_sanitize_url(url: str) -> str:
    """Redact sensitive query parameters while preserving host/path for debugging."""
    parsed = urllib.parse.urlsplit(str(url or ""))
    if not parsed.query:
        return str(url or "")
    query = []
    for key, value in urllib.parse.parse_qsl(parsed.query, keep_blank_values=True):
        safe_value = "<redacted>" if _firefox_trace_key_is_sensitive(key) else _firefox_trace_mask_scalar(value)
        query.append((key, safe_value))
    return urllib.parse.urlunsplit(parsed._replace(query=urllib.parse.urlencode(query, doseq=True)))


def _firefox_trace_sanitize_headers(headers):
    """Normalize Firefox webRequest headers and redact cookie/auth values."""
    safe = []
    for item in headers or []:
        if not isinstance(item, dict):
            continue
        name = str(item.get("name") or "")
        value = item.get("value", "")
        safe.append({"name": name, "value": _firefox_trace_sanitize(value, name)})
    return safe


def _firefox_trace_sanitize_record(payload: dict) -> dict:
    """Build the compact JSONL record stored for each native Firefox API event."""
    record = dict(payload or {})
    record["ts"] = datetime.now().isoformat()
    if "url" in record:
        record["url"] = _firefox_trace_sanitize_url(str(record.get("url") or ""))
    for header_key in ("requestHeaders", "responseHeaders"):
        if header_key in record:
            record[header_key] = _firefox_trace_sanitize_headers(record.get(header_key))
    if "requestBody" in record:
        record["requestBody"] = _firefox_trace_sanitize(record.get("requestBody"))
    if "error" in record:
        record["error"] = str(record.get("error") or "")[:300]
    return record


def _append_firefox_network_trace(path: str, payload: dict) -> None:
    """Append one sanitized Firefox interface event to a JSONL trace file."""
    if not path:
        return
    os.makedirs(os.path.dirname(path) or ".", exist_ok=True)
    record = _firefox_trace_sanitize_record(payload)
    with open(path, "a", encoding="utf-8") as fh:
        fh.write(json.dumps(record, ensure_ascii=False, sort_keys=True) + "\n")


def _describe_challenge_artifact(name: str, value: str) -> str:
    value = str(value or "")
    prefix = value[:3] if len(value) >= 3 else value
    return f"{name}: prefix={prefix!r} len={len(value)}"


class ChallengeReconfirmRequired(RuntimeError):
    """当前 challenge 已失效或被拒，需要重新 confirm 获取新的 challenge。"""
    pass


class CheckoutSessionInactive(RuntimeError):
    """当前 Checkout Session 已失活，需要生成新的 session。"""
    pass


class FreshCheckoutAuthError(RuntimeError):
    """无法通过 ChatGPT 侧生成 fresh checkout。"""
    pass


def _is_paypal_security_challenge_blocked_text(value: str) -> bool:
    """Detect PayPal's terminal security-challenge block page in any browser flow."""
    text = str(value or "")
    low = text.lower()
    blocked = (
        "您已被阻止" in text
        or "you've been blocked" in low
        or "you have been blocked" in low
    )
    challenge_failed = (
        "无法加载安全挑战" in text
        or "unable to load security challenge" in low
        or "unable to load the security challenge" in low
        or "couldn't load the security challenge" in low
        or "could not load the security challenge" in low
    )
    return blocked and challenge_failed


def _paypal_security_challenge_blocked_page(page) -> bool:
    """Detect PayPal's blocked security challenge in the main page or DDC iframe."""
    texts: list[str] = []
    try:
        texts.append(page.inner_text("body", timeout=1000))
    except Exception:
        try:
            texts.append(page.content())
        except Exception:
            pass
    for frame in getattr(page, "frames", []) or []:
        frame_url = str(getattr(frame, "url", "") or "")
        page_url = str(getattr(page, "url", "") or "")
        if frame_url == page_url:
            continue
        if not ("ddc" in frame_url or "captcha" in frame_url or "datadome" in frame_url):
            continue
        try:
            texts.append(frame.inner_text("body", timeout=1000))
        except Exception:
            try:
                texts.append(frame.content())
            except Exception:
                pass
    return any(_is_paypal_security_challenge_blocked_text(text) for text in texts)


def _build_proxy_url_from_cfg(proxy_cfg) -> str:
    if not proxy_cfg:
        return ""

    if isinstance(proxy_cfg, str):
        return proxy_cfg.strip()

    if not isinstance(proxy_cfg, dict):
        return ""

    host = str(proxy_cfg.get("host") or "").strip()
    if not host:
        return ""
    port = proxy_cfg.get("port")
    user = str(proxy_cfg.get("user") or "").strip()
    pwd = str(proxy_cfg.get("pass") or "").strip()

    if port in (None, ""):
        return f"http://{host}"
    if user and pwd:
        return f"http://{user}:{pwd}@{host}:{port}"
    return f"http://{host}:{port}"


def _apply_proxy_to_http_session(session_obj, proxy_url: str):
    try:
        session_obj.trust_env = False
    except Exception:
        pass

    if not hasattr(session_obj, "proxies"):
        return

    if proxy_url:
        normalized_proxy = proxy_url
        if _HAS_CURL_CFFI and proxy_url.startswith("socks5://"):
            normalized_proxy = "socks5h://" + proxy_url[len("socks5://"):]
        session_obj.proxies = {"http": normalized_proxy, "https": normalized_proxy}
    else:
        session_obj.proxies = {"http": "", "https": ""}


_PROXY_OVERRIDE_SENTINEL = object()


def _resolve_proxy_cfg(cfg: dict, proxy_cfg_override=_PROXY_OVERRIDE_SENTINEL):
    if proxy_cfg_override is _PROXY_OVERRIDE_SENTINEL:
        return cfg.get("proxy")
    return proxy_cfg_override


def _create_chatgpt_http_session(
    cfg: dict,
    user_agent: str = "",
    proxy_cfg_override=_PROXY_OVERRIDE_SENTINEL,
) -> tuple[object, str]:
    proxy_url = _build_proxy_url_from_cfg(_resolve_proxy_cfg(cfg, proxy_cfg_override))

    if _HAS_CURL_CFFI:
        http = CurlCffiSession(impersonate="chrome136")
        _apply_proxy_to_http_session(http, proxy_url)
        if user_agent:
            http.headers.update({"user-agent": user_agent})
        return http, "curl_cffi(chrome136)"

    http = requests.Session()
    _apply_proxy_to_http_session(http, proxy_url)
    if user_agent:
        http.headers.update({"user-agent": user_agent})
    return http, "requests"


def _describe_proxy_cfg(proxy_cfg) -> str:
    proxy_url = _build_proxy_url_from_cfg(proxy_cfg)
    if not proxy_url:
        return "无 (直连)"

    try:
        parsed = urllib.parse.urlsplit(proxy_url)
        host = parsed.hostname or ""
        port = parsed.port
        user = urllib.parse.unquote(parsed.username or "")
        if host:
            desc = f"{host}:{port}" if port else host
            if user:
                desc += f" (user={user})"
            return desc
    except Exception:
        pass
    return proxy_url


def _resolve_stage_proxy_cfg(stage_proxy_cfg: dict | None, stage_name: str):
    if not isinstance(stage_proxy_cfg, dict) or stage_name not in stage_proxy_cfg:
        return _PROXY_OVERRIDE_SENTINEL
    return stage_proxy_cfg.get(stage_name)


@contextmanager
def _http_session_stage_proxy(session_obj, stage_proxy_cfg: dict | None, stage_name: str):
    proxy_cfg = _resolve_stage_proxy_cfg(stage_proxy_cfg, stage_name)
    if proxy_cfg is _PROXY_OVERRIDE_SENTINEL:
        yield
        return

    prev_proxies = dict(getattr(session_obj, "proxies", {}) or {})
    _apply_proxy_to_http_session(session_obj, _build_proxy_url_from_cfg(proxy_cfg))
    _log(f"      [proxy] stage={stage_name} → {_describe_proxy_cfg(proxy_cfg)}")
    try:
        yield
    finally:
        if hasattr(session_obj, "proxies"):
            session_obj.proxies = prev_proxies


def _extract_api_error(resp) -> tuple[str, str]:
    try:
        data = resp.json()
    except Exception:
        return "", ""

    if not isinstance(data, dict):
        return "", ""
    error = data.get("error")
    if not isinstance(error, dict):
        return "", ""
    code = str(error.get("code") or "").strip()
    message = str(error.get("message") or "").strip()
    return code, message


def _resolve_existing_path(path: str, candidates: list[str]) -> str:
    for candidate in candidates:
        if candidate and os.path.exists(candidate):
            return os.path.abspath(candidate)
    return os.path.abspath(path or candidates[0] or "")


def _persist_json(path: str, payload: dict):
    if not path:
        return
    os.makedirs(os.path.dirname(path), exist_ok=True)
    with open(path, "w", encoding="utf-8") as f:
        json.dump(payload, f, ensure_ascii=False, indent=2)
        f.write("\n")


def _build_cfg_with_fresh_auth(
    cfg: dict,
    provisioned_auth: dict,
    *,
    forced_mode: str = "access_token",
    mark_auto_register_used: bool = True,
) -> dict:
    cloned = json.loads(json.dumps(cfg))
    if cfg.get("_loaded_from"):
        cloned["_loaded_from"] = cfg["_loaded_from"]

    fresh_cfg = cloned.setdefault("fresh_checkout", {})
    auth_cfg = fresh_cfg.setdefault("auth", {})
    device_id = (
        provisioned_auth.get("device_id")
        or provisioned_auth.get("oai_device_id")
        or ""
    )
    cookie_header = provisioned_auth.get("cookie_header", "") or ""
    auth_cfg["access_token"] = provisioned_auth.get("access_token", "")
    auth_cfg["session_token"] = provisioned_auth.get("session_token", "")
    auth_cfg["device_id"] = device_id
    auth_cfg["oai_device_id"] = device_id
    auth_cfg["cookie_header"] = cookie_header
    if provisioned_auth.get("openai_sentinel_token"):
        auth_cfg["openai_sentinel_token"] = provisioned_auth.get("openai_sentinel_token", "")
    auth_cfg["mode"] = forced_mode
    auth_cfg["_auto_register_used"] = bool(mark_auto_register_used)
    if provisioned_auth.get("email"):
        auth_cfg["_last_registered_email"] = provisioned_auth["email"]
    return cloned


def _fresh_auth_snapshot(
    *,
    access_token: str = "",
    session_token: str = "",
    cookie_header: str = "",
    device_id: str = "",
) -> dict:
    return {
        "access_token": access_token or "",
        "session_token": session_token or "",
        "cookie_header": cookie_header or "",
        "device_id": device_id or "",
        "oai_device_id": device_id or "",
    }


def _manual_approval_auth(cfg: dict, fresh_info: dict | None = None) -> dict:
    fresh_auth = (fresh_info or {}).get("auth") if isinstance(fresh_info, dict) else {}
    if not isinstance(fresh_auth, dict):
        fresh_auth = {}
    auth_cfg = (cfg.get("fresh_checkout") or {}).get("auth") or {}
    if not isinstance(auth_cfg, dict):
        auth_cfg = {}
    device_id = (
        fresh_auth.get("oai_device_id")
        or fresh_auth.get("device_id")
        or auth_cfg.get("oai_device_id")
        or auth_cfg.get("device_id")
        or ""
    )
    return {
        "access_token": (fresh_auth.get("access_token") or auth_cfg.get("access_token") or "").strip(),
        "cookie_header": (fresh_auth.get("cookie_header") or auth_cfg.get("cookie_header") or "").strip(),
        "device_id": str(device_id or "").strip(),
    }


def _runtime_fresh_auth_overlay(cfg: dict, fresh_info: dict | None = None) -> dict:
    """Return static auth with runtime fresh-login credentials preferred."""
    auth_cfg = (cfg.get("fresh_checkout") or {}).get("auth") or {}
    if not isinstance(auth_cfg, dict):
        auth_cfg = {}
    merged = dict(auth_cfg)
    fresh_auth = (fresh_info or {}).get("auth") if isinstance(fresh_info, dict) else {}
    if not isinstance(fresh_auth, dict):
        return merged

    # Manual existing-account login obtains tokens at runtime, so GoPay must use
    # these fresh values before falling back to the static config file.
    for key in ("access_token", "session_token", "cookie_header", "device_id", "oai_device_id", "user_agent"):
        value = fresh_auth.get(key)
        if value:
            merged[key] = value
    return merged


def _load_existing_auth_from_local_bundle_config(cfg: dict, fresh_cfg: dict) -> dict:
    """从本地 CTF-reg 配置中读取现成登录态。

    目标：
    - 优先复用已经在本地 bundle 中拿到的 `session_token/access_token/device_id`
    - 仅当 bundle 中完全没有可用认证信息，或后续 fresh checkout 返回 401 时，
      再回退到真正的新注册流程
    """
    auth_cfg = fresh_cfg.get("auth") or {}
    auto_cfg = (auth_cfg.get("auto_register") or fresh_cfg.get("auto_register") or {})
    auth_bundle_dir = (
        auto_cfg.get("project_dir")
        or auto_cfg.get("auth_bundle_dir")
        or auto_cfg.get("abcard_dir")
        or "./CTF-reg"
    )
    loaded_from = os.path.dirname(os.path.abspath(cfg.get("_loaded_from") or __file__))
    config_path_raw = (
        auto_cfg.get("config_path")
        or auto_cfg.get("auth_bundle_config")
        or auto_cfg.get("abcard_config")
        or os.path.join(auth_bundle_dir, "config.noproxy.json")
    )
    config_path = _resolve_existing_path(
        config_path_raw,
        [
            config_path_raw if os.path.isabs(config_path_raw) else os.path.join(loaded_from, config_path_raw),
            config_path_raw if os.path.isabs(config_path_raw) else os.path.join(auth_bundle_dir, config_path_raw),
            os.path.join(auth_bundle_dir, "config.noproxy.json"),
            os.path.join(auth_bundle_dir, "config.json"),
            os.path.join(auth_bundle_dir, "config.example.json"),
        ],
    )
    persist_to = (auto_cfg.get("persist_to") or "").strip()
    if persist_to and not os.path.isabs(persist_to):
        persist_to = os.path.abspath(os.path.join(loaded_from, persist_to))

    candidate_paths: list[str] = []
    for candidate in (persist_to, config_path):
        if candidate and candidate not in candidate_paths:
            candidate_paths.append(candidate)

    for candidate_path in candidate_paths:
        if not os.path.exists(candidate_path):
            continue
        try:
            with open(candidate_path, "r", encoding="utf-8") as f:
                bundle_cfg = json.load(f)
        except Exception as e:
            _log(f"      [fresh] 读取本地登录态失败，跳过 {candidate_path}: {e}")
            continue

        access_token = (bundle_cfg.get("access_token") or "").strip()
        session_token = (bundle_cfg.get("session_token") or "").strip()
        device_id = (bundle_cfg.get("device_id") or "").strip()
        cookie_header = (bundle_cfg.get("cookie_header") or "").strip()
        if not cookie_header:
            cookie_header = _compose_cookie_header(
                "",
                session_token=session_token,
                device_id=device_id,
            )

        if not access_token and not session_token:
            continue
        if access_token and _is_access_token_expired(access_token):
            if session_token:
                _log(
                    "      [fresh] 本地 bundle 的 access_token 已过期，"
                    "但检测到 session_token，改为走 session 刷新 ..."
                )
                access_token = ""
            else:
                _log(
                    "      [fresh] 跳过本地现成登录态: "
                    f"{candidate_path} 的 access_token 已过期，且没有 session_token"
                )
                continue

        email = _extract_email_from_access_token(access_token) if access_token else ""
        _log(
            "      [fresh] 检测到本地 bundle 现成登录态: "
            f"config={candidate_path} "
            f"email={email or '?'} "
            f"access_token_len={len(access_token)} "
            f"session_token_len={len(session_token)} "
            f"device_id={'yes' if device_id else 'no'}"
        )
        return {
            "email": email,
            "access_token": access_token,
            "session_token": session_token,
            "device_id": device_id,
            "oai_device_id": device_id,
            "cookie_header": cookie_header,
        }

    return {}


def _provision_openai_auth_via_local_bundle(cfg: dict, fresh_cfg: dict) -> dict:
    auth_cfg = fresh_cfg.get("auth") or {}
    auto_cfg = (auth_cfg.get("auto_register") or fresh_cfg.get("auto_register") or {})
    login_email = (auto_cfg.get("login_email") or "").strip()
    login_password = auto_cfg.get("login_password")
    prefer_existing_account_login = bool(
        auto_cfg.get("prefer_existing_account_login", False) or login_email
    )

    auth_bundle_dir = (
        auto_cfg.get("project_dir")
        or auto_cfg.get("auth_bundle_dir")
        or auto_cfg.get("abcard_dir")
        or "./CTF-reg"
    )
    loaded_from = os.path.dirname(os.path.abspath(cfg.get("_loaded_from") or __file__))
    config_path_raw = (
        auto_cfg.get("config_path")
        or auto_cfg.get("auth_bundle_config")
        or auto_cfg.get("abcard_config")
        or os.path.join(auth_bundle_dir, "config.noproxy.json")
    )
    config_path = _resolve_existing_path(
        config_path_raw,
        [
            config_path_raw if os.path.isabs(config_path_raw) else os.path.join(loaded_from, config_path_raw),
            config_path_raw if os.path.isabs(config_path_raw) else os.path.join(auth_bundle_dir, config_path_raw),
            os.path.join(auth_bundle_dir, "config.noproxy.json"),
            os.path.join(auth_bundle_dir, "config.json"),
            os.path.join(auth_bundle_dir, "config.example.json"),
        ],
    )

    if not os.path.isdir(auth_bundle_dir):
        raise FreshCheckoutAuthError(f"本地认证目录不存在: {auth_bundle_dir}")
    if not os.path.exists(config_path):
        raise FreshCheckoutAuthError(f"本地认证配置不存在: {config_path}")

    with open(config_path, "r", encoding="utf-8") as f:
        ab_cfg = json.load(f)

    # 强制走“本地认证拿 fresh token”链路，避免复用已失效凭证。
    if not auto_cfg.get("reuse_existing_auth", False):
        ab_cfg["session_token"] = ""
        ab_cfg["access_token"] = ""
        ab_cfg["device_id"] = ""

    plan_cfg = fresh_cfg.get("plan") or {}
    team_plan = ab_cfg.setdefault("team_plan", {})
    if plan_cfg.get("plan_name"):
        team_plan["plan_name"] = plan_cfg["plan_name"]
    if plan_cfg.get("workspace_name"):
        team_plan["workspace_name"] = plan_cfg["workspace_name"]
    if plan_cfg.get("price_interval"):
        team_plan["price_interval"] = plan_cfg["price_interval"]
    if plan_cfg.get("seat_quantity") is not None:
        team_plan["seat_quantity"] = int(plan_cfg["seat_quantity"])
    if "promo_campaign_id" in plan_cfg and plan_cfg.get("promo_campaign_id") is not None:
        team_plan["promo_campaign_id"] = plan_cfg.get("promo_campaign_id")

    billing = ab_cfg.setdefault("billing", {})
    if plan_cfg.get("billing_country"):
        billing["country"] = str(plan_cfg["billing_country"]).upper()
    if plan_cfg.get("billing_currency"):
        billing["currency"] = str(plan_cfg["billing_currency"]).upper()

    mail_cfg = ab_cfg.setdefault("mail", {})
    # IMAP/SMTP 字段已废弃（OTP 走 CF Email Worker → KV，见 cf_kv_otp_provider）；
    # 这里只保留 catch_all_domain / catch_all_domains / auto_provision。
    for key in ("catch_all_domain", "catch_all_domains", "auto_provision"):
        if key in auto_cfg and auto_cfg.get(key) not in (None, ""):
            mail_cfg[key] = auto_cfg.get(key)
    if isinstance(auto_cfg.get("mail"), dict):
        for key, value in auto_cfg["mail"].items():
            if value not in (None, ""):
                mail_cfg[key] = value

    fresh_proxy_cfg = fresh_cfg["proxy"] if "proxy" in fresh_cfg else _PROXY_OVERRIDE_SENTINEL
    proxy_url = _build_proxy_url_from_cfg(_resolve_proxy_cfg(cfg, fresh_proxy_cfg))
    if auto_cfg.get("use_ctf_proxy", True):
        ab_cfg["proxy"] = proxy_url or ""
    else:
        # Direct protocol login must clear any proxy already present in CTF-reg config.
        ab_cfg["proxy"] = auto_cfg.get("proxy") if auto_cfg.get("proxy") not in (None, "") else ""

    env = os.environ.copy()
    env["PYTHONUNBUFFERED"] = "1"
    default_env_overrides = {
        "OAUTH_CODEX_RT_BEFORE_CALLBACK": "0",
        "OAUTH_CODEX_RT_EXCHANGE": "0",
        "OAUTH_SECONDARY_AUTHORIZE_EXCHANGE": "0",
        "OAUTH_EXCHANGE_BEFORE_CALLBACK": "0",
    }
    if auto_cfg.get("auth_http_trace") is not None:
        default_env_overrides["AUTH_HTTP_TRACE"] = "1" if auto_cfg.get("auth_http_trace") else "0"
    if auto_cfg.get("otp_timeout") not in (None, ""):
        default_env_overrides["OTP_TIMEOUT"] = str(auto_cfg.get("otp_timeout"))
    custom_env = auto_cfg.get("env") or {}
    for key, value in {**default_env_overrides, **custom_env}.items():
        if value is None:
            continue
        env[str(key)] = str(value)
    env["LOCALAUTH_PREFER_EXISTING_ACCOUNT_LOGIN"] = "1" if prefer_existing_account_login else "0"
    env["LOCALAUTH_LOGIN_EMAIL"] = login_email
    env["LOCALAUTH_LOGIN_PASSWORD"] = "" if login_password is None else str(login_password)

    script = r"""
import json
import logging
import os
import sys

auth_bundle_dir = sys.argv[1]
config_path = sys.argv[2]
sys.path.insert(0, auth_bundle_dir)

from config import Config
from auth_flow import AuthFlow
from mail_provider import MailProvider

logging.basicConfig(
    level=logging.INFO,
    format="%(asctime)s [%(levelname)s] %(name)s: %(message)s",
    datefmt="%H:%M:%S",
)

cfg = Config.from_file(config_path)
mail = MailProvider(cfg.mail.catch_all_domain, proxy=cfg.proxy)
flow = AuthFlow(cfg)
login_email = (os.getenv("LOCALAUTH_LOGIN_EMAIL") or "").strip()
login_password = os.getenv("LOCALAUTH_LOGIN_PASSWORD", "")
prefer_existing = os.getenv("LOCALAUTH_PREFER_EXISTING_ACCOUNT_LOGIN", "0") == "1"
if prefer_existing and login_email:
    result = flow.run_protocol_login(mail, email=login_email, password=login_password)
else:
    result = flow.run_register(mail)
print("LOCALAUTH_RESULT_JSON=" + json.dumps(result.to_dict(), ensure_ascii=False), flush=True)
"""

    persist_to = auto_cfg.get("persist_to") or ""
    if persist_to and not os.path.isabs(persist_to):
        persist_to = os.path.abspath(os.path.join(loaded_from, persist_to))

    with tempfile.NamedTemporaryFile(
        mode="w",
        suffix=".json",
        prefix="abcard_register_cfg_",
        delete=False,
        dir="/tmp",
    ) as tmp_cfg:
        json.dump(ab_cfg, tmp_cfg, ensure_ascii=False, indent=2)
        tmp_cfg.write("\n")
        tmp_cfg_path = tmp_cfg.name

    _log(f"      [fresh] 本地认证配置: {config_path}")
    _log(f"      [fresh] 本地认证目录: {auth_bundle_dir}")
    if prefer_existing_account_login and login_email:
        _log(f"      [fresh] 本地认证模式: 协议登录已有账号 ({login_email})")
    else:
        _log("      [fresh] 本地认证模式: 新注册")
    if ab_cfg.get("proxy"):
        _log(f"      [fresh] 本地认证代理: {ab_cfg.get('proxy')}")
    else:
        _log("      [fresh] 本地认证代理: 无 (直连)")

    max_register_attempts = int(auto_cfg.get("max_register_attempts", 3) or 3)
    last_tail_lines: list[str] = []
    child_result = None

    try:
        for attempt in range(1, max_register_attempts + 1):
            if max_register_attempts > 1:
                _log(f"      [fresh] 本地认证尝试 {attempt}/{max_register_attempts} ...")

            proc = subprocess.Popen(
                [sys.executable, "-c", script, auth_bundle_dir, tmp_cfg_path],
                cwd=auth_bundle_dir,
                env=env,
                stdout=subprocess.PIPE,
                stderr=subprocess.STDOUT,
                text=True,
                bufsize=1,
            )

            child_result = None
            tail_lines: list[str] = []
            assert proc.stdout is not None
            for raw_line in proc.stdout:
                line = raw_line.rstrip("\n")
                if not line:
                    continue
                if line.startswith("LOCALAUTH_RESULT_JSON="):
                    payload = line.split("=", 1)[1]
                    try:
                        child_result = json.loads(payload)
                    except Exception as e:
                        raise FreshCheckoutAuthError(f"解析本地注册结果失败: {e}") from e
                    continue
                tail_lines.append(line)
                if len(tail_lines) > 60:
                    tail_lines = tail_lines[-60:]
                _log(f"      [local-auth] {line}")

            rc = proc.wait()
            last_tail_lines = tail_lines
            if rc == 0:
                break

            tail_text = "\n".join(tail_lines).lower()
            retryable = any(
                marker in tail_text
                for marker in (
                    "等待 otp 超时",
                    "timeouterror",
                    "invalid_state",
                    "failed to create account. please try again.",
                    "passwordless 发码失败",
                )
            )
            if attempt < max_register_attempts and retryable:
                _log(
                    "      [fresh] 本地认证本轮失败，但属于可重试场景，"
                    f"准备重新开号重试 ({attempt}/{max_register_attempts}) ..."
                )
                continue

            if prefer_existing_account_login and login_email:
                _log(
                    "      [fresh] 指定已有账号登录失败，不回退使用 bundle 缓存登录态，"
                    "避免误用其他账号 ..."
                )
            else:
                fallback_auth = _load_existing_auth_from_local_bundle_config(cfg, fresh_cfg)
                if fallback_auth:
                    _log(
                        "      [fresh] 本地注册流程失败，"
                        "回退使用 bundle 中现成登录态继续 ..."
                    )
                    child_result = fallback_auth
                    break

            raise FreshCheckoutAuthError(
                "本地认证流程失败"
                + (f" (exit={rc})" if rc else "")
                + (f": {tail_lines[-1]}" if tail_lines else "")
            )
    finally:
        try:
            os.unlink(tmp_cfg_path)
        except Exception:
            pass

    if not isinstance(child_result, dict):
        raise FreshCheckoutAuthError(
            "本地认证流程未返回有效 JSON 结果"
            + (f": {last_tail_lines[-1]}" if last_tail_lines else "")
        )

    access_token = (child_result.get("access_token") or "").strip()
    session_token = (child_result.get("session_token") or "").strip()
    device_id = (child_result.get("device_id") or "").strip()
    allow_access_token_only = bool(auto_cfg.get("allow_access_token_only", False))
    if allow_access_token_only:
        if not (access_token or session_token):
            raise FreshCheckoutAuthError("本地认证完成，但未拿到有效 access_token/session_token")
    elif not (access_token and session_token):
        # 旧注册/支付路径仍要求 session_token 与 access_token 同时存在；
        # 只有选中 pay-only 长链接模式会显式打开 allow_access_token_only。
        raise FreshCheckoutAuthError("本地认证完成，但未同时拿到有效 access_token/session_token")

    masked = {
        "email": child_result.get("email", ""),
        "device_id": device_id,
        "access_token_len": len(access_token),
        "session_token_len": len(session_token),
        "cookie_header_len": len((child_result.get("cookie_header") or "").strip()),
        "generated_at": datetime.now(timezone.utc).isoformat(),
    }
    if persist_to:
        try:
            _persist_json(
                persist_to,
                {
                    **masked,
                    "access_token": access_token,
                    "session_token": session_token,
                    "cookie_header": child_result.get("cookie_header", ""),
                },
            )
            _log(f"      [fresh] 已保存最新本地认证凭证 → {persist_to}")
        except Exception as e:
            _log(f"      [fresh] 保存最新本地认证凭证失败: {e}")

    _log(
        "      [fresh] 本地认证成功: "
        f"email={masked['email']} device_id={device_id} "
        f"access_token_len={masked['access_token_len']} "
        f"session_token_len={masked['session_token_len']} "
        f"cookie_header_len={masked['cookie_header_len']}"
    )
    return child_result

# ---------------------------------------------------------------------------
# 常量
# ---------------------------------------------------------------------------
STRIPE_API = "https://api.stripe.com"
STRIPE_VERSION_FULL = "2025-03-31.basil; checkout_server_update_beta=v1; checkout_manual_approval_preview=v1"
STRIPE_VERSION_BASE = "2025-03-31.basil"
USER_AGENT = (
    "Mozilla/5.0 (Windows NT 10.0; Win64; x64) "
    "AppleWebKit/537.36 (KHTML, like Gecko) "
    "Chrome/146.0.0.0 Safari/537.36"
)
HCAPTCHA_SITE_KEY_FALLBACK = "c7faac4c-1cd7-4b1b-b2d4-42ba98d09c7a"
DEFAULT_TIMEZONE = "America/Chicago"
DEFAULT_STRIPE_RUNTIME_VERSION = "6f8494a281"

# 远端打码平台 API base URL（兼容 createTask / getTaskResult 协议）。
# 由 load_config() 从 captcha.api_url 字段读取并写入。
# 任何兼容此协议的服务商都可以填，比如自建打码网关。
_REMOTE_CAPTCHA_BASE_URL = ""


def _captcha_api_base() -> str:
    """Return the configured captcha API base URL without a trailing slash."""
    return (_REMOTE_CAPTCHA_BASE_URL or os.environ.get("CTF_CAPTCHA_API_URL", "")).rstrip("/")


def _captcha_task_type(api_url: str, task_type: str) -> str:
    """CapSolver uses `ProxyLess`; most compatible providers use `Proxyless`."""
    if "capsolver.com" in (api_url or "").lower() and task_type.endswith("TaskProxyless"):
        return task_type[:-len("TaskProxyless")] + "TaskProxyLess"
    return task_type


def _captcha_remote_configured(captcha_cfg: dict) -> bool:
    """True only when a real remote captcha endpoint and key are configured."""
    api_url = str((captcha_cfg or {}).get("api_url") or "").strip()
    api_key = str((captcha_cfg or {}).get("api_key") or "").strip()
    if not api_url or not api_key:
        return False
    return "your_captcha_provider" not in api_url.lower()


def _system_chrome_executable() -> str:
    """Return a locally installed Chrome-compatible browser executable."""
    env_path = str(os.environ.get("CTF_PLAYWRIGHT_CHROME_EXECUTABLE") or "").strip()
    candidates = [
        env_path,
        "/Applications/Google Chrome.app/Contents/MacOS/Google Chrome",
        "/Applications/Chromium.app/Contents/MacOS/Chromium",
        "/Applications/Microsoft Edge.app/Contents/MacOS/Microsoft Edge",
    ]
    return next((path for path in candidates if path and os.path.exists(path)), "")


def _is_playwright_missing_browser_error(error: Exception) -> bool:
    message = str(error).lower()
    return (
        "executable doesn't exist" in message
        or "please run the following command to download new browsers" in message
        or "playwright was just installed or updated" in message
    )


def _launch_playwright_chromium(playwright_ctx, launch_kwargs: dict):
    """Launch bundled Chromium, falling back to system Chrome when the bundle is missing."""
    try:
        return playwright_ctx.chromium.launch(**launch_kwargs)
    except Exception as exc:
        if not _is_playwright_missing_browser_error(exc):
            raise
        if launch_kwargs.get("executable_path") or launch_kwargs.get("channel"):
            raise
        chrome_path = _system_chrome_executable()
        if not chrome_path:
            raise
        fallback_kwargs = dict(launch_kwargs)
        fallback_kwargs["executable_path"] = chrome_path
        _log(f"      Playwright 浏览器缓存缺失，改用系统 Chrome: {chrome_path}")
        return playwright_ctx.chromium.launch(**fallback_kwargs)


def _remote_captcha_url(path: str = "") -> str:
    """拼出远端打码平台的完整 URL。path 是 /createTask 或 /getTaskResult 这种。"""
    base = _captcha_api_base()
    if not base:
        base = "https://YOUR_CAPTCHA_PROVIDER"
    if path and not path.startswith("/"):
        path = "/" + path
    return f"{base}{path}"


DEFAULT_STRIPE_HCAPTCHA_ASSET_VERSION = "v32.5"
DEFAULT_FRONTEND_EXECUTION = base64.b64encode(
    json.dumps({"fingerprintOutcome": "not_supported"}, separators=(",", ":")).encode()
).decode()

KNOWN_PUBLISHABLE_KEYS = {
    "1Pj377KslHRdbaPg": "pk_live_51Pj377KslHRdbaPgTJYjThzH3f5dt1N1vK7LUp0qh0yNSarhfZ6nfbG7FFlh8KLxVkvdMWN5o6Mc4Vda6NHaSnaV00C2Sbl8Zs",
    "1HOrSwC6h1nxGoI3": "pk_live_51HOrSwC6h1nxGoI3lTAgRjYVrz4dU3fVOabyCcKR3pbEJguCVAlqCxdxCUvoRh1XWwRacViovU3kLKvpkjh7IqkW00iXQsjo3n",
}

# PayPal 仅支持欧盟国家/地区
EU_COUNTRIES = {
    "AT", "BE", "BG", "HR", "CY", "CZ", "DK", "EE", "FI", "FR",
    "DE", "GR", "HU", "IE", "IT", "LV", "LT", "LU", "MT", "NL",
    "PL", "PT", "RO", "SK", "SI", "ES", "SE",
    # EEA + 常见关联
    "NO", "IS", "LI", "CH", "GB",
}

# ---------------------------------------------------------------------------
# 地域 / 浏览器配置 — 必须和代理 IP 出口一致
# ---------------------------------------------------------------------------
LOCALE_PROFILES = {
    "US": {
        "browser_locale": "en-US",
        "browser_timezone": "America/Chicago",
        "browser_language": "en-US",
        "color_depth": 24,
        "screen_w": 1920, "screen_h": 1080, "dpr": 1,
    },
    "CN": {
        "browser_locale": "zh-CN",
        "browser_timezone": "Asia/Shanghai",
        "browser_language": "zh-CN",
        "color_depth": 32,
        "screen_w": 1272, "screen_h": 716, "dpr": 1,
    },
    "ZH": {
        "browser_locale": "zh-CN",
        "browser_timezone": "Asia/Shanghai",
        "browser_language": "zh-CN",
        "color_depth": 32,
        "screen_w": 1272, "screen_h": 716, "dpr": 1,
    },
    "ES": {
        "browser_locale": "es-ES",
        "browser_timezone": "Europe/Madrid",
        "browser_language": "es-ES",
        "color_depth": 24,
        "screen_w": 1366, "screen_h": 768, "dpr": 1,
    },
    "IE": {
        "browser_locale": "en-IE",
        "browser_timezone": "Europe/Dublin",
        "browser_language": "en-IE",
        "color_depth": 24,
        "screen_w": 1920, "screen_h": 1080, "dpr": 1,
    },
    "DE": {
        "browser_locale": "de-DE",
        "browser_timezone": "Europe/Berlin",
        "browser_language": "de-DE",
        "color_depth": 24,
        "screen_w": 1920, "screen_h": 1080, "dpr": 1,
    },
    "FR": {
        "browser_locale": "fr-FR",
        "browser_timezone": "Europe/Paris",
        "browser_language": "fr-FR",
        "color_depth": 24,
        "screen_w": 1920, "screen_h": 1080, "dpr": 1,
    },
    "NL": {
        "browser_locale": "nl-NL",
        "browser_timezone": "Europe/Amsterdam",
        "browser_language": "nl-NL",
        "color_depth": 24,
        "screen_w": 1920, "screen_h": 1080, "dpr": 1,
    },
}


APATA_RBA_ORG_ID = "8t63q4n4"


def _browser_tz_offset(locale_profile: dict) -> int:
    """返回与浏览器 `Date.getTimezoneOffset()` 一致的分钟偏移。"""
    tz_name = locale_profile["browser_timezone"]
    now = datetime.now(ZoneInfo(tz_name))
    offset = now.utcoffset()
    if offset is None:
        return 0
    return int(-(offset.total_seconds() // 60))


def _locale_short(locale_profile: dict) -> str:
    return locale_profile["browser_locale"].split("-")[0]


def _accept_language_for_locale(locale_value: str | None) -> str:
    """把 `zh` / `en-US` 之类的 locale 转成更像真实浏览器的 Accept-Language。"""
    normalized = (locale_value or "").strip()
    lowered = normalized.lower()
    if lowered.startswith("zh"):
        return "zh-CN,zh;q=0.9"
    if lowered.startswith("en"):
        return "en-US,en;q=0.9"
    if lowered.startswith("es"):
        return "es-ES,es;q=0.9"
    if normalized:
        short = normalized.split("-")[0]
        return f"{normalized},{short};q=0.9"
    return "en-US,en;q=0.9"


def _browser_like_session_headers(locale_value: str | None) -> dict:
    """补一组更接近 flows 的浏览器请求头。"""
    return {
        "User-Agent": USER_AGENT,
        "Accept-Language": _accept_language_for_locale(locale_value),
        "Sec-CH-UA": '"Chromium";v="146", "Not-A.Brand";v="24", "Google Chrome";v="146"',
        "Sec-CH-UA-Mobile": "?0",
        "Sec-CH-UA-Platform": '"Windows"',
        "Sec-Fetch-Site": "same-site",
        "Sec-Fetch-Mode": "cors",
        "Sec-Fetch-Dest": "empty",
        "Priority": "u=1, i",
    }


def _elements_options_client_payload() -> dict:
    return {
        "elements_options_client[stripe_js_locale]": "auto",
        "elements_options_client[saved_payment_method][enable_save]": "never",
        "elements_options_client[saved_payment_method][enable_redisplay]": "never",
    }


def _build_stripe_hcaptcha_url(
    invisible: bool = True,
    frame_id: str | None = None,
    origin: str = "https://js.stripe.com",
) -> str:
    hcaptcha_frame_id = frame_id or str(uuid.uuid4())
    page_name = "HCaptchaInvisible.html" if invisible else "HCaptcha.html"
    return (
        "https://b.stripecdn.com/stripethirdparty-srv/assets/"
        f"{DEFAULT_STRIPE_HCAPTCHA_ASSET_VERSION}/{page_name}"
        f"?id={hcaptcha_frame_id}&origin={urllib.parse.quote(origin, safe='')}"
    )


def _extract_payment_method_types(payload: dict) -> list[str]:
    payment_method_types = payload.get("payment_method_types")
    if isinstance(payment_method_types, list) and payment_method_types:
        return [pm for pm in payment_method_types if isinstance(pm, str)]

    specs = payload.get("payment_method_specs")
    if isinstance(specs, list):
        out = []
        for spec in specs:
            if isinstance(spec, dict) and spec.get("type"):
                out.append(spec["type"])
        if out:
            return out

    return ["card"]

def _build_browser_fingerprint(locale_profile: dict) -> dict:
    """构建 RecordBrowserInfo 的完整设备指纹 payload"""
    sw = locale_profile["screen_w"]
    sh = locale_profile["screen_h"]
    dpr = locale_profile["dpr"]
    cd = locale_profile["color_depth"]
    lang = locale_profile["browser_language"]
    tz_name = locale_profile["browser_timezone"]
    tz_offset = _browser_tz_offset(locale_profile)

    # 可用高度 = 屏幕高度 - 任务栏 (48-60px)
    avail_h = sh - random.randint(40, 60)

    return {
        "navigator": {
            "mediaDevices": {"audioinput": random.randint(1, 3), "videoinput": random.randint(0, 2),
                             "audiooutput": random.randint(1, 3)},
            "battery": {"charging": True, "chargingTime": 0, "dischargingTime": None,
                        "level": round(random.uniform(0.5, 1.0), 2)},
            "appCodeName": "Mozilla", "appName": "Netscape",
            "appVersion": USER_AGENT.replace("Mozilla/", ""),
            "cookieEnabled": True, "doNotTrack": None,
            "hardwareConcurrency": random.choice([8, 12, 16, 32]),
            "language": lang,
            "languages": [lang, lang.split("-")[0]],
            "maxTouchPoints": 0, "onLine": True,
            "platform": "Win32", "product": "Gecko", "productSub": "20030107",
            "userAgent": USER_AGENT,
            "vendor": "Google Inc.", "vendorSub": "",
            "webdriver": False,
            "deviceMemory": random.choice([4, 8, 16]),
            "pdfViewerEnabled": True, "javaEnabled": False,
            "plugins": "PDF Viewer,Chrome PDF Viewer,Chromium PDF Viewer,Microsoft Edge PDF Viewer,WebKit built-in PDF",
            "connections": {
                "effectiveType": "4g",
                "downlink": round(random.uniform(1.0, 10.0), 2),
                "rtt": random.choice([50, 100, 150, 200, 250, 300, 350, 400]),
                "saveData": False,
            },
        },
        "screen": {
            "availHeight": avail_h, "availWidth": sw,
            "availLeft": 0, "availTop": 0,
            "colorDepth": cd, "height": sh, "width": sw,
            "pixelDepth": cd,
            "orientation": "landscape-primary",
            "devicePixelRatio": dpr,
        },
        "timezone": {"offset": tz_offset, "timezone": tz_name},
        "canvas": hashlib.sha256(os.urandom(32)).hexdigest(),
        "permissions": {
            "geolocation": "denied", "notifications": "denied",
            "midi": "denied", "camera": "denied", "microphone": "denied",
            "background-fetch": "prompt", "background-sync": "granted",
            "persistent-storage": "granted", "accelerometer": "granted",
            "gyroscope": "granted", "magnetometer": "granted",
            "clipboard-read": "denied", "clipboard-write": "denied",
            "screen-wake-lock": "denied", "display-capture": "denied",
            "idle-detection": "denied",
        },
        "audio": {"sum": 124.04347527516074},
        "browserBars": {
            "locationbar": True, "menubar": True, "personalbar": True,
            "statusbar": True, "toolbar": True, "scrollbars": True,
        },
        "sensors": {
            "accelerometer": True, "gyroscope": True, "linearAcceleration": True,
            "absoluteOrientation": True, "relativeOrientation": True,
            "magnetometer": False, "ambientLight": False, "proximity": False,
        },
        "storage": {
            "localStorage": True, "sessionStorage": True,
            "indexedDB": True, "openDatabase": False,
        },
        "webGl": {
            "dataHash": hashlib.sha256(os.urandom(32)).hexdigest(),
            "vendor": "Google Inc. (NVIDIA)",
            "renderer": "ANGLE (NVIDIA, NVIDIA GeForce RTX 4060 (0x00002882) Direct3D11 vs_5_0 ps_5_0, D3D11)",
        },
        "adblock": False,
        "clientRects": {
            "x": round(-10004 + random.uniform(-1, 1), 10),
            "y": round(2.35 + random.uniform(-0.01, 0.01), 10),
            "width": round(111.29 + random.uniform(-0.01, 0.01), 10),
            "height": round(111.29 + random.uniform(-0.01, 0.01), 10),
            "top": round(2.35 + random.uniform(-0.01, 0.01), 10),
            "bottom": round(113.64 + random.uniform(-0.01, 0.01), 10),
            "left": round(-10004 + random.uniform(-1, 1), 10),
            "right": round(-9893 + random.uniform(-1, 1), 10),
        },
        "fonts": {"installed_count": random.randint(40, 60), "not_installed_count": 0},
    }


def _gen_fingerprint():
    def _id():
        return str(uuid.uuid4()).replace("-", "") + uuid.uuid4().hex[:6]
    return _id(), _id(), _id()



_PLUGINS_STR = (
    "PDF Viewer,internal-pdf-viewer,application/pdf,pdf++text/pdf,pdf, "
    "Chrome PDF Viewer,internal-pdf-viewer,application/pdf,pdf++text/pdf,pdf, "
    "Chromium PDF Viewer,internal-pdf-viewer,application/pdf,pdf++text/pdf,pdf, "
    "Microsoft Edge PDF Viewer,internal-pdf-viewer,application/pdf,pdf++text/pdf,pdf, "
    "WebKit built-in PDF,internal-pdf-viewer,application/pdf,pdf++text/pdf,pdf"
)
_CANVAS_FPS = [
    "0100100101111111101111101111111001110010110111110111111",
    "0100100101111111101111101111111001110010110111110111110",
    "0100100101111111101111101111111001110010110111110111101",
]
_AUDIO_FPS = [
    "d331ca493eb692cfcd19ae5db713ad4b",
    "a7c5f72e1b3d4e8f9c0d2a6b7e8f1c3d",
    "e4b8d6f2a0c3d5e7f9b1c3d5e7f9a0b2",
]


def _encode_m6(payload: dict) -> str:
    """JSON → urlencode → base64 (m.stripe.com/6 编码格式)"""
    raw = json.dumps(payload, separators=(",", ":"))
    return base64.b64encode(urllib.parse.quote(raw, safe="").encode()).decode()


def _b64url_seg(n: int = 32) -> str:
    return base64.urlsafe_b64encode(os.urandom(n)).rstrip(b"=").decode()


def register_fingerprint(http: "requests.Session") -> tuple[str, str, str]:
    """向 m.stripe.com/6 发送 4 次指纹上报, 返回服务端分配的 (guid, muid, sid)。
    如果请求失败, 返回本地随机生成的值。
    """
    # 本地备用值
    guid, muid, sid = _gen_fingerprint()
    fp_id = uuid.uuid4().hex

    # 屏幕参数 (US 常见配置)
    screens = [(1920, 1080, 1), (1536, 864, 1.25), (2560, 1440, 1), (1440, 900, 1)]
    sw, sh, dpr = random.choice(screens)
    vh = sh - random.randint(40, 70)  # viewport = screen - chrome
    cpu = random.choice([4, 8, 12, 16])
    canvas_fp = random.choice(_CANVAS_FPS)
    audio_fp = random.choice(_AUDIO_FPS)

    def _build_full(v2: int, inc_ids: bool) -> dict:
        s1, s2, s3, s4, s5 = (_b64url_seg() for _ in range(5))
        ts_now = int(time.time() * 1000)
        return {
            "v2": v2, "id": fp_id,
            "t": round(random.uniform(3, 120), 1),
            "tag": "$npm_package_version", "src": "js",
            "a": {
                "a": {"v": "true", "t": 0},
                "b": {"v": "true", "t": 0},
                "c": {"v": "en-US", "t": 0},
                "d": {"v": "Win32", "t": 0},
                "e": {"v": _PLUGINS_STR, "t": round(random.uniform(0, 0.5), 1)},
                "f": {"v": f"{sw}w_{vh}h_24d_{dpr}r", "t": 0},
                "g": {"v": str(cpu), "t": 0},
                "h": {"v": "false", "t": 0},
                "i": {"v": "sessionStorage-enabled, localStorage-enabled", "t": round(random.uniform(0.5, 2), 1)},
                "j": {"v": canvas_fp, "t": round(random.uniform(5, 120), 1)},
                "k": {"v": "", "t": 0},
                "l": {"v": USER_AGENT, "t": 0},
                "m": {"v": "", "t": 0},
                "n": {"v": "false", "t": round(random.uniform(3, 50), 1)},
                "o": {"v": audio_fp, "t": round(random.uniform(20, 30), 1)},
            },
            "b": {
                "a": f"https://{s1}.{s2}.{s3}/",
                "b": f"https://{s1}.{s3}/{s4}/{s5}/{_b64url_seg()}",
                "c": _b64url_seg(),
                "d": muid if inc_ids else "NA",
                "e": sid if inc_ids else "NA",
                "f": False, "g": True, "h": True,
                "i": ["location"], "j": [],
                "n": round(random.uniform(800, 2000), 1),
                "u": "chatgpt.com", "v": "auth.openai.com",
                "w": f"{ts_now}:{hashlib.sha256(os.urandom(32)).hexdigest()}",
            },
            "h": os.urandom(10).hex(),
        }

    def _build_mouse(source: str) -> dict:
        return {
            "muid": muid, "sid": sid,
            "url": f"https://{_b64url_seg()}.{_b64url_seg()}/{_b64url_seg()}/{_b64url_seg()}/{_b64url_seg()}",
            "source": source,
            "data": [random.randint(1, 8) for _ in range(10)],
        }

    m6_headers = {
        "User-Agent": USER_AGENT,
        "Content-Type": "text/plain;charset=UTF-8",
        "Accept": "*/*",
        "Origin": "https://m.stripe.network",
        "Referer": "https://m.stripe.network/",
    }
    m6_url = "https://m.stripe.com/6"
    _log("      [指纹] 向 m.stripe.com/6 注册设备指纹 ...")

    # #1 完整指纹 (v2=1, 无 ID)
    try:
        r1 = http.post(m6_url, data=_encode_m6(_build_full(1, False)), headers=m6_headers, timeout=10)
        if r1.status_code == 200:
            j = r1.json()
            muid = j.get("muid", muid)
            guid = j.get("guid", guid)
            sid = j.get("sid", sid)
            _log(f"      [指纹] #1 OK → muid={muid[:20]}...")
    except Exception as e:
        _log(f"      [指纹] #1 失败: {e}")

    # #2 完整指纹 (v2=2, 带 ID)
    try:
        r2 = http.post(m6_url, data=_encode_m6(_build_full(2, True)), headers=m6_headers, timeout=10)
        if r2.status_code == 200:
            j = r2.json()
            guid = j.get("guid", guid)
            _log(f"      [指纹] #2 OK → guid={guid[:20]}...")
    except Exception as e:
        _log(f"      [指纹] #2 失败: {e}")

    # #3 鼠标行为 (mouse-timings-10-v2)
    try:
        http.post(m6_url, data=_encode_m6(_build_mouse("mouse-timings-10-v2")), headers=m6_headers, timeout=10)
        _log("      [指纹] #3 OK (mouse-timings-v2)")
    except Exception:
        pass

    # #4 鼠标行为 (mouse-timings-10)
    try:
        http.post(m6_url, data=_encode_m6(_build_mouse("mouse-timings-10")), headers=m6_headers, timeout=10)
        _log("      [指纹] #4 OK (mouse-timings)")
    except Exception:
        pass

    _log(f"      [指纹] 完成 → guid={guid[:25]}... muid={muid[:25]}... sid={sid[:25]}...")
    return guid, muid, sid


def _gen_elements_session_id():
    """生成类似 elements_session_15hfldlRpSm 的 session id"""
    import random, string
    chars = string.ascii_letters + string.digits
    return "elements_session_" + "".join(random.choices(chars, k=11))


def _stripe_headers():
    return {
        "User-Agent": USER_AGENT,
        "Accept": "application/json",
        "Origin": "https://js.stripe.com",
        "Referer": "https://js.stripe.com/",
    }
def parse_checkout_url(raw: str) -> tuple[str, str]:
    """解析输入，返回 (session_id, stripe_checkout_url)

    支持以下格式:
      - 裸 session_id: cs_live_xxx / cs_test_xxx
      - Stripe URL: https://checkout.stripe.com/c/pay/cs_live_xxx
      - ChatGPT URL: https://chatgpt.com/checkout/openai_llc/cs_live_xxx
    """
    raw = raw.strip()
    m = re.search(r"(cs_(?:live|test)_[A-Za-z0-9]+)", raw)
    if not m:
        raise ValueError(f"无法从输入中提取 checkout_session_id: {raw[:120]}...")
    session_id = m.group(1)

    # 构建用于 Playwright 等回退方案的 Stripe checkout URL
    # 如果输入是 checkout.stripe.com 的链接则直接使用，否则用标准格式构建
    if "checkout.stripe.com" in raw:
        stripe_url = raw
    else:
        stripe_url = f"https://checkout.stripe.com/c/pay/{session_id}"

    return session_id, stripe_url


def _should_generate_fresh_checkout(checkout_input: str | None, force_fresh: bool = False) -> bool:
    if force_fresh:
        return True
    normalized = (checkout_input or "").strip().lower()
    return normalized in {"", "fresh", "auto", "new", "generate", "checkout:auto"}


def _cookie_header_from_flow_request(request) -> str:
    cookie_lines = request.headers.get_all("cookie") or []
    if cookie_lines:
        return "; ".join(cookie_lines)
    return request.headers.get("cookie", "")


def _extract_cookie_value(cookie_header: str, name: str) -> str:
    if not cookie_header:
        return ""
    m = re.search(rf"(?:^|;\s*){re.escape(name)}=([^;]+)", cookie_header)
    if not m:
        return ""
    return urllib.parse.unquote(m.group(1))


def _decode_jwt_payload(token: str) -> dict:
    if not token or token.count(".") < 2:
        return {}
    try:
        payload_b64 = token.split(".")[1]
        payload_b64 += "=" * (-len(payload_b64) % 4)
        decoded = base64.urlsafe_b64decode(payload_b64.encode("utf-8")).decode("utf-8")
        payload = json.loads(decoded)
        return payload if isinstance(payload, dict) else {}
    except Exception:
        return {}


def _extract_email_from_access_token(token: str) -> str:
    payload = _decode_jwt_payload(token)
    profile = payload.get("https://api.openai.com/profile", {})
    if isinstance(profile, dict):
        return profile.get("email", "") or ""
    return ""


def _extract_plan_type_from_access_token(token: str) -> str:
    payload = _decode_jwt_payload(token)
    auth_claim = payload.get("https://api.openai.com/auth", {})
    if isinstance(auth_claim, dict):
        return auth_claim.get("chatgpt_plan_type", "") or ""
    return ""


def _is_access_token_expired(token: str, skew_seconds: int = 120) -> bool:
    payload = _decode_jwt_payload(token)
    exp = payload.get("exp")
    try:
        exp_ts = int(exp)
    except Exception:
        return False
    return (time.time() + max(0, int(skew_seconds))) >= exp_ts


def _compose_cookie_header(
    cookie_header: str = "",
    session_token: str = "",
    device_id: str = "",
) -> str:
    cookie_parts = []
    seen = set()

    for raw_part in (cookie_header or "").split(";"):
        part = raw_part.strip()
        if not part or "=" not in part:
            continue
        name = part.split("=", 1)[0].strip()
        if name in seen:
            continue
        seen.add(name)
        cookie_parts.append(part)

    def _append(name: str, value: str):
        if not value or name in seen:
            return
        seen.add(name)
        cookie_parts.append(f"{name}={value}")

    _append("__Secure-next-auth.session-token", session_token)
    _append("oai-did", device_id)
    return "; ".join(cookie_parts)


def _merge_cookie_headers(*cookie_headers: str) -> str:
    merged_parts = []
    seen = set()
    for cookie_header in cookie_headers:
        for raw_part in (cookie_header or "").split(";"):
            part = raw_part.strip()
            if not part or "=" not in part:
                continue
            name = part.split("=", 1)[0].strip()
            if not name or name in seen:
                continue
            seen.add(name)
            merged_parts.append(part)
    return "; ".join(merged_parts)


def _seed_session_cookies_from_header(session_obj, cookie_header: str, domain: str = ".chatgpt.com"):
    if not cookie_header or not hasattr(session_obj, "cookies"):
        return
    for raw_part in (cookie_header or "").split(";"):
        part = raw_part.strip()
        if not part or "=" not in part:
            continue
        name, value = part.split("=", 1)
        name = name.strip()
        if not name or not value:
            continue
        try:
            session_obj.cookies.set(name, value, domain=domain)
        except Exception:
            continue


def _cookie_header_from_session(session_obj, domain_keyword: str = "chatgpt.com") -> str:
    if not hasattr(session_obj, "cookies"):
        return ""
    cookie_parts = []
    seen = set()
    try:
        jar_iter = list(session_obj.cookies)
    except Exception:
        jar_iter = []
    for cookie in jar_iter:
        try:
            name = (getattr(cookie, "name", "") or "").strip()
            value = getattr(cookie, "value", "") or ""
            domain = (getattr(cookie, "domain", "") or "").strip().lower()
        except Exception:
            continue
        if not name or not value:
            continue
        if domain_keyword and domain_keyword not in domain:
            continue
        if name in seen:
            continue
        seen.add(name)
        cookie_parts.append(f"{name}={value}")
    return "; ".join(cookie_parts)


def _chatgpt_auth_headers(
    *,
    access_token: str = "",
    cookie_header: str = "",
    user_agent: str = "",
    accept_language: str = "",
    oai_device_id: str = "",
    accept: str = "application/json",
    include_origin: bool = False,
) -> dict:
    headers = {
        "user-agent": user_agent or USER_AGENT,
        "accept": accept,
        "accept-language": accept_language or "en-US,en;q=0.9",
        "referer": "https://chatgpt.com/",
    }
    if include_origin:
        headers["origin"] = "https://chatgpt.com"
    if access_token:
        headers["authorization"] = f"Bearer {access_token}"
    if cookie_header:
        headers["cookie"] = cookie_header
    if oai_device_id:
        headers["oai-device-id"] = oai_device_id
    return headers


def _warm_chatgpt_checkout_context(
    session_obj,
    *,
    access_token: str,
    session_token: str,
    cookie_header: str,
    user_agent: str,
    accept_language: str,
    locale_profile: dict,
    oai_device_id: str,
    billing_country: str,
    include_home_bounce: bool = True,
) -> dict:
    """
    在 fresh checkout 之前补齐 flows 中真实出现的 ChatGPT 侧预热请求：
    - 首页 / auth/session
    - accounts/check
    - domain-density-eligibility
    - checkout_pricing_config
    - （可选）home 页面的一组后台接口

    目的不是“证明本地像浏览器”，而是尽量补齐服务端在生成 checkout 前
    依赖的 cookie / eligibility / pricing 上下文。
    """
    if not access_token:
        return {
            "cookie_header": cookie_header,
            "session_token": session_token,
            "access_token": access_token,
            "device_id": oai_device_id,
        }

    _seed_session_cookies_from_header(session_obj, cookie_header, domain=".chatgpt.com")
    billing_country = str(billing_country or "US").upper()
    tz_offset = _browser_tz_offset(locale_profile)

    def _merged_cookie() -> str:
        return _merge_cookie_headers(cookie_header, _cookie_header_from_session(session_obj, "chatgpt.com"))

    def _session_cookie(name: str) -> str:
        try:
            return session_obj.cookies.get(name, "")
        except Exception:
            return ""

    auth_session_data = {}
    domain_density_data = {}
    warm_steps = [
        (
            "home",
            "GET",
            "https://chatgpt.com/",
            None,
            _chatgpt_auth_headers(
                access_token=access_token,
                cookie_header=_merged_cookie(),
                user_agent=user_agent,
                accept_language=accept_language,
                oai_device_id=oai_device_id,
                accept="text/html,application/xhtml+xml,application/xml;q=0.9,image/avif,image/webp,*/*;q=0.8",
            ),
        ),
        (
            "auth_session",
            "GET",
            "https://chatgpt.com/api/auth/session",
            None,
            _chatgpt_auth_headers(
                cookie_header=_merged_cookie(),
                user_agent=user_agent,
                accept_language=accept_language,
                oai_device_id=oai_device_id,
                accept="application/json",
            ),
        ),
        (
            "accounts_check",
            "GET",
            f"https://chatgpt.com/backend-api/accounts/check/v4-2023-04-27?timezone_offset_min={tz_offset}",
            None,
            _chatgpt_auth_headers(
                access_token=access_token,
                cookie_header=_merged_cookie(),
                user_agent=user_agent,
                accept_language=accept_language,
                oai_device_id=oai_device_id,
                accept="application/json",
                include_origin=True,
            ),
        ),
        (
            "domain_density",
            "GET",
            "https://chatgpt.com/backend-api/accounts/domain-density-eligibility",
            None,
            _chatgpt_auth_headers(
                access_token=access_token,
                cookie_header=_merged_cookie(),
                user_agent=user_agent,
                accept_language=accept_language,
                oai_device_id=oai_device_id,
                accept="application/json",
                include_origin=True,
            ),
        ),
        (
            "pricing_countries",
            "GET",
            "https://chatgpt.com/backend-api/checkout_pricing_config/countries",
            None,
            _chatgpt_auth_headers(
                access_token=access_token,
                cookie_header=_merged_cookie(),
                user_agent=user_agent,
                accept_language=accept_language,
                oai_device_id=oai_device_id,
                accept="application/json",
                include_origin=True,
            ),
        ),
        (
            "pricing_config",
            "GET",
            f"https://chatgpt.com/backend-api/checkout_pricing_config/configs/{billing_country}",
            None,
            _chatgpt_auth_headers(
                access_token=access_token,
                cookie_header=_merged_cookie(),
                user_agent=user_agent,
                accept_language=accept_language,
                oai_device_id=oai_device_id,
                accept="application/json",
                include_origin=True,
            ),
        ),
    ]

    if include_home_bounce:
        warm_steps.extend(
            [
                (
                    "conversation_init",
                    "POST",
                    "https://chatgpt.com/backend-api/conversation/init",
                    {
                        "gizmo_id": None,
                        "requested_default_model": None,
                        "conversation_id": None,
                        "timezone_offset_min": tz_offset,
                    },
                    _chatgpt_auth_headers(
                        access_token=access_token,
                        cookie_header=_merged_cookie(),
                        user_agent=user_agent,
                        accept_language=accept_language,
                        oai_device_id=oai_device_id,
                        accept="application/json",
                        include_origin=True,
                    ) | {"content-type": "application/json"},
                ),
                (
                    "sources_dropdown",
                    "GET",
                    "https://chatgpt.com/backend-api/apps/sources_dropdown",
                    None,
                    _chatgpt_auth_headers(
                        access_token=access_token,
                        cookie_header=_merged_cookie(),
                        user_agent=user_agent,
                        accept_language=accept_language,
                        oai_device_id=oai_device_id,
                        accept="application/json",
                        include_origin=True,
                    ),
                ),
                (
                    "user_segments",
                    "GET",
                    "https://chatgpt.com/backend-api/user_segments",
                    None,
                    _chatgpt_auth_headers(
                        access_token=access_token,
                        cookie_header=_merged_cookie(),
                        user_agent=user_agent,
                        accept_language=accept_language,
                        oai_device_id=oai_device_id,
                        accept="application/json",
                        include_origin=True,
                    ),
                ),
                (
                    "beacons_home",
                    "GET",
                    "https://chatgpt.com/backend-api/beacons/home",
                    None,
                    _chatgpt_auth_headers(
                        access_token=access_token,
                        cookie_header=_merged_cookie(),
                        user_agent=user_agent,
                        accept_language=accept_language,
                        oai_device_id=oai_device_id,
                        accept="application/json",
                        include_origin=True,
                    ),
                ),
                (
                    "realtime_status",
                    "POST",
                    "https://chatgpt.com/realtime/status",
                    {
                        "conversation_id": None,
                        "requested_voice_mode": "advanced",
                        "gizmo_id": None,
                        "voice": "cove",
                        "requested_default_model": "auto",
                        "timezone_offset_min": tz_offset,
                        "nonce": oai_device_id,
                        "voice_status_request_id": str(uuid.uuid4()).upper(),
                    },
                    _chatgpt_auth_headers(
                        access_token=access_token,
                        cookie_header=_merged_cookie(),
                        user_agent=user_agent,
                        accept_language=accept_language,
                        oai_device_id=oai_device_id,
                        accept="application/json",
                        include_origin=True,
                    ) | {"content-type": "application/json"},
                ),
            ]
        )

    before_names = {
        part.split("=", 1)[0].strip()
        for part in (cookie_header or "").split(";")
        if "=" in part
    }

    _log("      [fresh] 预热 ChatGPT 结账上下文 ...")
    for step_name, method, url, payload, headers in warm_steps:
        try:
            if method == "GET":
                resp = session_obj.get(url, headers=headers, timeout=20)
            else:
                resp = session_obj.post(url, headers=headers, json=payload, timeout=20)
            _log(f"      [fresh:warm] {step_name} → {resp.status_code}")
            if step_name == "auth_session" and resp.status_code == 200:
                try:
                    auth_session_data = resp.json() if resp is not None else {}
                except Exception:
                    auth_session_data = {}
            elif step_name == "domain_density":
                try:
                    domain_density_data = resp.json() if resp is not None else {}
                except Exception:
                    domain_density_data = {}
        except Exception as e:
            _log(f"      [fresh:warm] {step_name} 异常: {e}")

    warmed_cookie = _merge_cookie_headers(cookie_header, _cookie_header_from_session(session_obj, "chatgpt.com"))
    warmed_session_token = (
        _extract_cookie_value(warmed_cookie, "__Secure-next-auth.session-token")
        or _session_cookie("__Secure-next-auth.session-token")
        or session_token
    )
    warmed_device_id = (
        _extract_cookie_value(warmed_cookie, "oai-did")
        or _session_cookie("oai-did")
        or oai_device_id
    )
    warmed_access_token = (
        (auth_session_data.get("accessToken") or "").strip()
        if isinstance(auth_session_data, dict)
        else ""
    ) or access_token

    after_names = {
        part.split("=", 1)[0].strip()
        for part in warmed_cookie.split(";")
        if "=" in part
    }
    added_names = sorted(name for name in after_names - before_names if name)
    if added_names:
        _log(f"      [fresh:warm] 新增 cookies: {', '.join(added_names)}")
    if isinstance(domain_density_data, dict) and domain_density_data:
        _log(
            "      [fresh:warm] domain-density: "
            f"eligible={domain_density_data.get('eligible')} "
            f"domain_user_count={domain_density_data.get('domain_user_count')}"
        )

    return {
        "cookie_header": warmed_cookie,
        "session_token": warmed_session_token,
        "access_token": warmed_access_token,
        "device_id": warmed_device_id,
        "oai_device_id": warmed_device_id,
        "domain_density": domain_density_data,
    }


def _extract_checkout_identifiers(data: dict) -> tuple[str, str, str]:
    cs_id = (data.get("checkout_session_id") or data.get("session_id") or "").strip()
    processor_entity = (data.get("processor_entity") or "").strip()
    checkout_url = (
        data.get("checkout_url")
        or data.get("url")
        or data.get("openai_checkout_url")
        or ""
    ).strip()

    candidate_texts = [
        checkout_url,
        data.get("success_url", ""),
        data.get("cancel_url", ""),
        data.get("return_url", ""),
        data.get("client_secret", ""),
    ]

    if not cs_id:
        for text in candidate_texts:
            m = re.search(r"(cs_(?:live|test)_[A-Za-z0-9]+)", text or "")
            if m:
                cs_id = m.group(1)
                break

    if not processor_entity:
        for text in candidate_texts:
            m = re.search(r"/checkout/([^/]+)/cs_(?:live|test)_[A-Za-z0-9]+", text or "")
            if m:
                processor_entity = m.group(1)
                break
        if not processor_entity:
            m = re.search(r"processor_entity=([A-Za-z0-9_]+)", " ".join(candidate_texts))
            if m:
                processor_entity = m.group(1)

    if not checkout_url and cs_id and processor_entity:
        checkout_url = f"https://chatgpt.com/checkout/{processor_entity}/{cs_id}"

    return cs_id, processor_entity, checkout_url


def _select_fresh_checkout_url(
    *,
    provider_url: str,
    canonical_url: str,
    fresh_cfg: dict,
    checkout_payload: dict,
) -> str:
    """Choose which checkout URL should be exposed to callers.

    ChatGPT's checkout API may return a provider/hosted URL (for example the
    long hosted checkout URL) while the automation can also reconstruct the
    canonical in-app URL:

        https://chatgpt.com/checkout/{processor_entity}/{cs_live...}

    Historically we always rewrote the API response to the canonical URL. That
    is correct for embedded/custom checkout replay, but it hides the real
    hosted/long link when the request was created with hosted checkout mode.

    Selection is config driven:
      - fresh_checkout.output_url_mode or fresh_checkout.plan.output_url_mode
        can be provider/raw/long/hosted or canonical/chatgpt/short.
      - If omitted, checkout_ui_mode=hosted defaults to provider; everything
        else defaults to canonical.
    """

    provider_url = (provider_url or "").strip()
    canonical_url = (canonical_url or "").strip()
    plan_cfg = fresh_cfg.get("plan") or {}
    explicit_mode = str(
        plan_cfg.get("output_url_mode")
        or fresh_cfg.get("output_url_mode")
        or ""
    ).strip().lower()
    checkout_ui_mode = str(
        plan_cfg.get("checkout_ui_mode")
        or checkout_payload.get("checkout_ui_mode")
        or ""
    ).strip().lower()

    provider_modes = {"provider", "raw", "long", "hosted", "pay_openai", "pay.openai.com"}
    canonical_modes = {"canonical", "chatgpt", "short", "custom", "embedded"}

    if explicit_mode in provider_modes:
        return provider_url or canonical_url
    if explicit_mode in canonical_modes:
        return canonical_url or provider_url

    if checkout_ui_mode in {"hosted", "hosted_checkout", "redirect"}:
        return provider_url or canonical_url
    return canonical_url or provider_url


def _extract_checkout_totals(payload: dict | None) -> dict:
    payload = payload or {}
    total_summary = payload.get("total_summary") or {}
    invoice = payload.get("invoice") or {}

    def _to_int(value):
        if value in (None, ""):
            return None
        try:
            return int(value)
        except Exception:
            return None

    return {
        "due": _to_int(total_summary.get("due", invoice.get("amount_due"))),
        "subtotal": _to_int(total_summary.get("subtotal", invoice.get("subtotal"))),
        "total": _to_int(total_summary.get("total", invoice.get("total"))),
        "currency": (
            payload.get("currency")
            or invoice.get("currency")
            or ""
        ).lower(),
    }


def _resolve_expected_checkout_due(fresh_cfg: dict) -> int | None:
    candidates = [
        fresh_cfg.get("expected_due"),
        ((fresh_cfg.get("pricing_expectation") or {}).get("expected_due")),
    ]
    for candidate in candidates:
        if candidate in (None, ""):
            continue
        try:
            return int(candidate)
        except Exception:
            raise FreshCheckoutAuthError(f"expected_due 配置非法: {candidate!r}")
    return None


def _check_coupon_eligibility(
    session_obj,
    *,
    access_token: str,
    cookie_header: str,
    user_agent: str,
    accept_language: str,
    oai_device_id: str,
    coupon: str,
    is_coupon_from_query_param: bool,
    referer_url: str = "",
) -> dict:
    if not coupon:
        return {}

    url = "https://chatgpt.com/backend-api/promo_campaign/check_coupon"
    params = {
        "coupon": coupon,
        "is_coupon_from_query_param": "true" if is_coupon_from_query_param else "false",
    }
    headers = _chatgpt_auth_headers(
        access_token=access_token,
        cookie_header=cookie_header,
        user_agent=user_agent,
        accept_language=accept_language,
        oai_device_id=oai_device_id,
        accept="application/json",
        include_origin=True,
    )
    headers["referer"] = referer_url or "https://chatgpt.com/"

    _log_request("GET", url, params=params, tag="[fresh] check_coupon")
    try:
        resp = session_obj.get(url, params=params, headers=headers, timeout=20)
    except Exception as e:
        _log(f"      [fresh] check_coupon 异常: {e}")
        return {}

    _log_response(resp, tag="[fresh] check_coupon")
    if resp.status_code != 200:
        _log(f"      [fresh] check_coupon 非 200: {resp.status_code}")
        return {}

    try:
        data = resp.json()
    except Exception as e:
        _log(f"      [fresh] check_coupon JSON 解析失败: {e}")
        return {}

    redemption = data.get("redemption") or {}
    _log(
        "      [fresh] check_coupon: "
        f"state={data.get('state')} "
        f"user_redeemed={redemption.get('redeemed_by_user')} "
        f"workspace_redeemed={redemption.get('redeemed_by_workspace')}"
    )
    return data if isinstance(data, dict) else {}


def _is_checkout_inactive_text(text: str) -> bool:
    lower = (text or "").lower()
    markers = (
        "checkout_not_active_session",
        "this checkout session is no longer active",
        "checkout session is no longer active",
        "session is no longer active",
    )
    return any(marker in lower for marker in markers)


def _raise_if_checkout_inactive_response(resp: requests.Response, context: str):
    if _is_checkout_inactive_text(resp.text):
        try:
            payload = resp.json()
            error = payload.get("error", {}) if isinstance(payload, dict) else {}
            message = error.get("message") or resp.text[:300]
        except Exception:
            message = resp.text[:300]
        raise CheckoutSessionInactive(f"{context}: {message}")


def _load_fresh_checkout_bootstrap(flows_path: str) -> dict:
    try:
        from mitmproxy.io import FlowReader
    except Exception as e:
        raise FreshCheckoutAuthError(f"读取 flows 需要 mitmproxy: {e}") from e

    if not os.path.exists(flows_path):
        raise FreshCheckoutAuthError(f"flows 不存在: {flows_path}")

    latest_auth = None
    latest_checkout = None
    latest_sentinel = None

    with open(flows_path, "rb") as f:
        for idx, flow in enumerate(FlowReader(f).stream()):
            req = getattr(flow, "request", None)
            if not req or req.host != "chatgpt.com":
                continue

            base_url = req.pretty_url.split("?", 1)[0]
            if req.method == "GET" and base_url == "https://chatgpt.com/api/auth/session":
                latest_auth = (idx, flow)
                continue

            if req.method == "POST" and base_url == "https://chatgpt.com/backend-api/payments/checkout":
                latest_checkout = (idx, flow)
                continue

            if req.method == "POST" and base_url == "https://chatgpt.com/backend-api/sentinel/req":
                try:
                    body = json.loads(req.get_text(strict=False) or "{}")
                except Exception:
                    body = {}
                if body.get("flow") == "chatgpt_checkout":
                    latest_sentinel = (idx, flow)

    if not latest_checkout:
        raise FreshCheckoutAuthError("flows 中未找到 /backend-api/payments/checkout 请求")

    checkout_req = latest_checkout[1].request
    checkout_resp = latest_checkout[1].response
    checkout_body = {}
    try:
        checkout_body = json.loads(checkout_req.get_text(strict=False) or "{}")
    except Exception:
        checkout_body = {}

    checkout_resp_json = {}
    try:
        checkout_resp_json = checkout_resp.json() if checkout_resp else {}
    except Exception:
        checkout_resp_json = {}

    auth_req = latest_auth[1].request if latest_auth else checkout_req
    sentinel_req = latest_sentinel[1].request if latest_sentinel else None

    cookie_header = _cookie_header_from_flow_request(checkout_req)
    bootstrap = {
        "flows_path": flows_path,
        "cookie_header": cookie_header,
        "user_agent": checkout_req.headers.get("user-agent")
        or auth_req.headers.get("user-agent")
        or USER_AGENT,
        "accept_language": checkout_req.headers.get("accept-language")
        or auth_req.headers.get("accept-language")
        or "zh-CN,zh;q=0.9",
        "oai_language": checkout_req.headers.get("oai-language", ""),
        "oai_device_id": checkout_req.headers.get("oai-device-id")
        or auth_req.headers.get("oai-device-id")
        or _extract_cookie_value(cookie_header, "oai-did"),
        "oai_client_version": checkout_req.headers.get("oai-client-version", ""),
        "oai_client_build_number": checkout_req.headers.get("oai-client-build-number", ""),
        "openai_sentinel_token": checkout_req.headers.get("openai-sentinel-token", ""),
        "checkout_body": checkout_body,
        "checkout_response": checkout_resp_json,
    }

    if sentinel_req is not None:
        bootstrap["sentinel_url"] = sentinel_req.pretty_url
        bootstrap["sentinel_body"] = sentinel_req.get_text(strict=False) or ""
        bootstrap["sentinel_headers"] = {
            "content-type": sentinel_req.headers.get("content-type", "text/plain;charset=UTF-8"),
            "origin": sentinel_req.headers.get("origin", "https://chatgpt.com"),
            "referer": sentinel_req.headers.get(
                "referer",
                "https://chatgpt.com/backend-api/sentinel/frame.html",
            ),
            "user-agent": sentinel_req.headers.get("user-agent") or bootstrap["user_agent"],
            "accept-language": sentinel_req.headers.get("accept-language", bootstrap["accept_language"]),
            "sec-ch-ua": sentinel_req.headers.get("sec-ch-ua", ""),
            "sec-ch-ua-mobile": sentinel_req.headers.get("sec-ch-ua-mobile", ""),
            "sec-ch-ua-platform": sentinel_req.headers.get("sec-ch-ua-platform", ""),
            "oai-device-id": sentinel_req.headers.get("oai-device-id", bootstrap["oai_device_id"]),
        }

    return bootstrap


def _build_abcard_checkout_payload(fresh_cfg: dict) -> dict:
    plan_cfg = fresh_cfg.get("plan") or {}
    billing_country = str(plan_cfg.get("billing_country") or "US").upper()
    payload = {
        "plan_type": plan_cfg.get("plan_name") or "chatgptteamplan",
        "payment_lower_bound_amount_cents": int(
            plan_cfg.get("payment_lower_bound_amount_cents", 0) or 0
        ),
        "payment_upper_bound_amount_cents": int(
            plan_cfg.get("payment_upper_bound_amount_cents", 100000) or 100000
        ),
        "billing_country_code": billing_country,
        "billing_currency_code": str(plan_cfg.get("billing_currency") or "USD").upper(),
        "workspace_name": str(plan_cfg.get("workspace_name") or "MyWorkspace"),
        "seat_quantity": int(plan_cfg.get("seat_quantity", 5) or 5),
    }
    promo_campaign_id = plan_cfg.get("promo_campaign_id")
    if promo_campaign_id:
        payload["promo_campaign_id"] = promo_campaign_id
    # 非 US 国家强制指定 processor_entity 为 openai_ie（爱尔兰实体）
    processor_entity = plan_cfg.get("processor_entity", "")
    if not processor_entity and billing_country != "US":
        processor_entity = "openai_ie"
    if processor_entity:
        payload["processor_entity"] = processor_entity
    return payload


def _build_fresh_checkout_body(fresh_cfg: dict, bootstrap: dict) -> dict:
    base = json.loads(json.dumps(bootstrap.get("checkout_body") or {}))
    plan_cfg = fresh_cfg.get("plan") or {}

    plan_name = plan_cfg.get("plan_name") or (base.get("plan_name") if base else None) or "chatgptteamplan"
    is_plus = "plus" in str(plan_name).lower()
    default_entry = "all_plans_pricing_modal" if is_plus else "team_workspace_purchase_modal"

    if not base:
        base = {
            "entry_point": default_entry,
            "plan_name": plan_name,
            "billing_details": {
                "country": "US",
                "currency": "USD",
            },
            "cancel_url": "https://chatgpt.com/#pricing",
            "checkout_ui_mode": "custom",
            "promo_campaign": {
                "promo_campaign_id": "plus-1-month-free" if is_plus else "team-1-month-free",
                "is_coupon_from_query_param": False,
            },
        }
        if not is_plus:
            base["team_plan_data"] = {
                "workspace_name": "MyWorkspace",
                "price_interval": "month",
                "seat_quantity": 5,
            }

    if plan_cfg.get("entry_point"):
        base["entry_point"] = plan_cfg["entry_point"]
    base.setdefault("entry_point", default_entry)

    if plan_cfg.get("plan_name"):
        base["plan_name"] = plan_cfg["plan_name"]
    base.setdefault("plan_name", plan_name)

    if is_plus:
        # Plus 没有 workspace/seat 概念，删掉防止后端拒绝
        base.pop("team_plan_data", None)
    else:
        team_plan_data = dict(base.get("team_plan_data") or {})
        if plan_cfg.get("workspace_name"):
            team_plan_data["workspace_name"] = str(plan_cfg["workspace_name"])
        team_plan_data.setdefault("workspace_name", "MyWorkspace")
        if plan_cfg.get("price_interval"):
            team_plan_data["price_interval"] = plan_cfg["price_interval"]
        team_plan_data.setdefault("price_interval", "month")
        if "seat_quantity" in plan_cfg and plan_cfg["seat_quantity"] is not None:
            team_plan_data["seat_quantity"] = int(plan_cfg["seat_quantity"])
        team_plan_data.setdefault("seat_quantity", 5)
        base["team_plan_data"] = team_plan_data

    billing_details = dict(base.get("billing_details") or {})
    if plan_cfg.get("billing_country"):
        billing_details["country"] = str(plan_cfg["billing_country"]).upper()
    billing_details.setdefault("country", "US")
    if plan_cfg.get("billing_currency"):
        billing_details["currency"] = str(plan_cfg["billing_currency"]).upper()
    billing_details.setdefault("currency", "USD")
    base["billing_details"] = billing_details

    base["cancel_url"] = plan_cfg.get("cancel_url") or base.get("cancel_url") or "https://chatgpt.com/#pricing"
    base["checkout_ui_mode"] = (
        plan_cfg.get("checkout_ui_mode")
        or base.get("checkout_ui_mode")
        or "custom"
    )

    promo_campaign_id = plan_cfg.get("promo_campaign_id")
    if promo_campaign_id == "":
        base.pop("promo_campaign", None)
    else:
        promo_campaign = dict(base.get("promo_campaign") or {})
        effective_promo_id = promo_campaign_id or promo_campaign.get("promo_campaign_id")
        if effective_promo_id:
            promo_campaign["promo_campaign_id"] = effective_promo_id
            promo_campaign["is_coupon_from_query_param"] = bool(
                plan_cfg.get(
                    "is_coupon_from_query_param",
                    promo_campaign.get("is_coupon_from_query_param", False),
                )
            )
            base["promo_campaign"] = promo_campaign

    return base


def _fetch_auth_session_with_cookie(
    session: requests.Session,
    cookie_header: str,
    user_agent: str,
    accept_language: str,
) -> dict:
    if not cookie_header:
        return {}
    auth_headers = {
        "user-agent": user_agent,
        "accept": "application/json",
        "referer": "https://chatgpt.com/",
        "accept-language": accept_language,
        "cookie": cookie_header,
    }
    resp = session.get("https://chatgpt.com/api/auth/session", headers=auth_headers, timeout=30)
    if resp.status_code != 200:
        raise FreshCheckoutAuthError(
            f"/api/auth/session 失败 [{resp.status_code}]: {resp.text[:300]}"
        )
    try:
        data = resp.json()
    except Exception as e:
        raise FreshCheckoutAuthError(f"/api/auth/session JSON 解析失败: {e}") from e
    return data if isinstance(data, dict) else {}


def _refresh_openai_sentinel_token(session: requests.Session, cookie_header: str, bootstrap: dict) -> str:
    sentinel_url = bootstrap.get("sentinel_url")
    sentinel_body = bootstrap.get("sentinel_body")
    if not sentinel_url or not sentinel_body:
        return bootstrap.get("openai_sentinel_token", "")

    headers = {
        k: v
        for k, v in (bootstrap.get("sentinel_headers") or {}).items()
        if v
    }
    headers["cookie"] = cookie_header

    _log("      [fresh] 刷新 openai-sentinel-token ...")
    resp = session.post(sentinel_url, headers=headers, data=sentinel_body, timeout=30)
    if resp.status_code != 200:
        _log(f"      [fresh] sentinel/req 失败 [{resp.status_code}]，回退使用 bootstrap token")
        return bootstrap.get("openai_sentinel_token", "")

    try:
        data = resp.json()
    except Exception as e:
        _log(f"      [fresh] sentinel/req JSON 解析失败: {e}，回退使用 bootstrap token")
        return bootstrap.get("openai_sentinel_token", "")

    token = data.get("token", "")
    if token:
        _log(f"      [fresh] sentinel token 已刷新 ({len(token)} chars)")
        return token

    _log("      [fresh] sentinel/req 未返回 token，回退使用 bootstrap token")
    return bootstrap.get("openai_sentinel_token", "")


def generate_fresh_checkout(
    session: requests.Session,
    cfg: dict,
    locale_profile: dict | None = None,
) -> dict:
    fresh_cfg = cfg.get("fresh_checkout") or {}
    if not fresh_cfg.get("enabled", False):
        raise FreshCheckoutAuthError("fresh_checkout 未启用")

    locale_profile = locale_profile or LOCALE_PROFILES["US"]
    cfg_dir = os.path.dirname(os.path.abspath(cfg.get("_loaded_from") or __file__))
    auth_cfg = fresh_cfg.get("auth") or {}
    fresh_proxy_cfg = fresh_cfg["proxy"] if "proxy" in fresh_cfg else _PROXY_OVERRIDE_SENTINEL
    auto_register_cfg = (auth_cfg.get("auto_register") or fresh_cfg.get("auto_register") or {})
    auth_mode = (auth_cfg.get("mode") or "").strip().lower()
    request_style = (fresh_cfg.get("request_style") or "").strip().lower()
    access_token = (auth_cfg.get("access_token") or "").strip()
    session_token = (auth_cfg.get("session_token") or "").strip()
    bootstrap_cookie_header = (auth_cfg.get("cookie_header") or "").strip()
    oai_device_id = (
        (auth_cfg.get("device_id") or "").strip()
        or (auth_cfg.get("oai_device_id") or "").strip()
    )
    auto_register_enabled = bool(
        auto_register_cfg.get("enabled", False)
        or auth_mode in {"auto_register", "register", "abcard_register", "abcard_auth"}
    )
    auto_register_forced = auth_mode in {"auto_register", "register", "abcard_register", "abcard_auth"}
    auto_register_used = bool(auth_cfg.get("_auto_register_used", False))

    if not any((access_token, session_token, bootstrap_cookie_header)) and not auto_register_used:
        prefer_existing_bundle_auth = auto_register_cfg.get("prefer_existing_bundle_auth")
        if prefer_existing_bundle_auth is None:
            prefer_existing_bundle_auth = True
        if prefer_existing_bundle_auth:
            existing_bundle_auth = _load_existing_auth_from_local_bundle_config(cfg, fresh_cfg)
            if existing_bundle_auth:
                _log("[0/6] 自动复用本地 bundle 现成登录态生成 fresh checkout ...")
                refreshed_cfg = _build_cfg_with_fresh_auth(
                    cfg,
                    existing_bundle_auth,
                    forced_mode="access_token",
                    mark_auto_register_used=False,
                )
                return generate_fresh_checkout(session, refreshed_cfg, locale_profile=locale_profile)

    if auto_register_forced and not auto_register_used:
        prefer_existing_bundle_auth = auto_register_cfg.get("prefer_existing_bundle_auth")
        if prefer_existing_bundle_auth is None:
            prefer_existing_bundle_auth = True
        if prefer_existing_bundle_auth:
            existing_bundle_auth = _load_existing_auth_from_local_bundle_config(cfg, fresh_cfg)
            if existing_bundle_auth:
                _log("[0/6] 优先复用本地 bundle 现成登录态生成 fresh checkout ...")
                refreshed_cfg = _build_cfg_with_fresh_auth(
                    cfg,
                    existing_bundle_auth,
                    forced_mode="access_token",
                    mark_auto_register_used=False,
                )
                return generate_fresh_checkout(session, refreshed_cfg, locale_profile=locale_profile)

        _log("[0/6] 先通过本地注册流程获取 fresh 登录态 ...")
        provisioned_auth = _provision_openai_auth_via_local_bundle(cfg, fresh_cfg)
        refreshed_cfg = _build_cfg_with_fresh_auth(
            cfg,
            provisioned_auth,
            forced_mode="access_token",
            mark_auto_register_used=True,
        )
        return generate_fresh_checkout(session, refreshed_cfg, locale_profile=locale_profile)

    if not auth_mode:
        auth_mode = "access_token" if (access_token or session_token or bootstrap_cookie_header) else "flows"
    if not request_style:
        request_style = "abcard" if auth_mode == "access_token" else "modern"

    bootstrap = {}
    should_load_bootstrap = bool(
        fresh_cfg.get("bootstrap_from_flows", True)
        and (
            auth_mode == "flows"
            or fresh_cfg.get("use_flows_for_templates", False)
            or request_style in {"modern", "flow"}
        )
    )

    flows_path = fresh_cfg.get("flows_path", "../flows")
    if should_load_bootstrap:
        if not os.path.isabs(flows_path):
            candidate_paths = [
                os.path.abspath(os.path.join(cfg_dir, flows_path)),
                os.path.abspath(os.path.join(os.path.dirname(os.path.abspath(__file__)), flows_path)),
                os.path.abspath(os.path.join(os.path.dirname(os.path.abspath(__file__)), "..", "flows")),
            ]
            flows_path = next((path for path in candidate_paths if os.path.exists(path)), candidate_paths[0])
        _log("[0/6] 生成 fresh checkout（flows 模板 / access_token 模式） ...")
        _log(f"      [fresh] bootstrap flows: {flows_path}")
        bootstrap = _load_fresh_checkout_bootstrap(flows_path)
    else:
        _log("[0/6] 生成 fresh checkout（access_token 模式） ...")

    cookie_header = _compose_cookie_header(
        bootstrap_cookie_header or bootstrap.get("cookie_header", ""),
        session_token=session_token,
        device_id=oai_device_id or bootstrap.get("oai_device_id", ""),
    )
    user_agent = auth_cfg.get("user_agent") or bootstrap.get("user_agent") or USER_AGENT
    accept_language = (
        auth_cfg.get("accept_language")
        or bootstrap.get("accept_language")
        or _accept_language_for_locale(locale_profile["browser_locale"])
    )
    oai_device_id = (
        oai_device_id
        or bootstrap.get("oai_device_id")
        or _extract_cookie_value(cookie_header, "oai-did")
        or str(uuid.uuid4())
    )
    cookie_header = _compose_cookie_header(
        cookie_header,
        session_token=session_token,
        device_id=oai_device_id,
    )
    chatgpt_http, fresh_transport = _create_chatgpt_http_session(
        cfg,
        user_agent=user_agent,
        proxy_cfg_override=fresh_proxy_cfg,
    )
    _log(f"      [fresh] ChatGPT transport: {fresh_transport}")
    resolved_fresh_proxy_url = _build_proxy_url_from_cfg(_resolve_proxy_cfg(cfg, fresh_proxy_cfg))
    if resolved_fresh_proxy_url:
        _log(f"      [fresh] ChatGPT proxy: {resolved_fresh_proxy_url}")
    elif fresh_proxy_cfg is not _PROXY_OVERRIDE_SENTINEL:
        _log("      [fresh] ChatGPT proxy: 无 (fresh_checkout.proxy 显式直连)")

    auth_data = {}
    prefer_session_refresh = bool(auth_cfg.get("prefer_session_refresh", True))
    if session_token and prefer_session_refresh:
        _log("      [fresh] 使用 session_token 刷新 access_token (/api/auth/session) ...")
        try:
            auth_data = _fetch_auth_session_with_cookie(
                chatgpt_http,
                cookie_header=cookie_header,
                user_agent=user_agent,
                accept_language=accept_language,
            )
            refreshed_access_token = (auth_data.get("accessToken") or "").strip()
            if refreshed_access_token:
                access_token = refreshed_access_token
                _log("      [fresh] access_token 已通过 session_token 刷新")
        except Exception as e:
            _log(f"      [fresh] session_token 刷新 access_token 失败: {e}")
    elif (not access_token) and cookie_header:
        _log("      [fresh] 通过 cookie / session 获取 access_token (/api/auth/session) ...")
        auth_data = _fetch_auth_session_with_cookie(
            chatgpt_http,
            cookie_header=cookie_header,
            user_agent=user_agent,
            accept_language=accept_language,
        )
        access_token = (auth_data.get("accessToken") or "").strip()

    if not access_token:
        if auto_register_enabled and not auto_register_used:
            _log("      [fresh] 未拿到可用 access_token，尝试通过本地注册流程新开号 ...")
            provisioned_auth = _provision_openai_auth_via_local_bundle(cfg, fresh_cfg)
            refreshed_cfg = _build_cfg_with_fresh_auth(cfg, provisioned_auth)
            return generate_fresh_checkout(session, refreshed_cfg, locale_profile=locale_profile)
        raise FreshCheckoutAuthError(
            "未提供 fresh_checkout.auth.access_token，且也无法通过 session_token/cookie 刷新"
        )

    user_email = (auth_data.get("user") or {}).get("email", "") or _extract_email_from_access_token(access_token) or "?"
    plan_type = (auth_data.get("account") or {}).get("planType", "") or _extract_plan_type_from_access_token(access_token) or "?"
    _log(
        "      [fresh] 凭证来源: "
        f"access_token={'yes' if access_token else 'no'} "
        f"session_token={'yes' if session_token else 'no'} "
        f"cookie={'yes' if cookie_header else 'no'}"
    )
    _log(f"      [fresh] 当前账号: {user_email}  |  planType={plan_type}")
    # 保存到上下文供后续记录
    fresh_cfg["_chatgpt_email"] = user_email

    attempt_specs = []
    plan_cfg = fresh_cfg.get("plan") or {}
    if fresh_cfg.get("warmup_chatgpt_context", True):
        warm_result = _warm_chatgpt_checkout_context(
            chatgpt_http,
            access_token=access_token,
            session_token=session_token,
            cookie_header=cookie_header,
            user_agent=user_agent,
            accept_language=accept_language,
            locale_profile=locale_profile,
            oai_device_id=oai_device_id,
            billing_country=plan_cfg.get("billing_country") or bootstrap.get("billing_details", {}).get("country") or "US",
            include_home_bounce=bool(fresh_cfg.get("warmup_home_bounce", True)),
        )
        cookie_header = warm_result.get("cookie_header") or cookie_header
        session_token = warm_result.get("session_token") or session_token
        access_token = warm_result.get("access_token") or access_token
        oai_device_id = warm_result.get("device_id") or oai_device_id
        _log(
            "      [fresh] 预热后凭证: "
            f"access_token={'yes' if access_token else 'no'} "
            f"session_token={'yes' if session_token else 'no'} "
            f"cookie_count={len([p for p in cookie_header.split(';') if '=' in p])}"
        )

    if request_style in {"abcard", "legacy", "auto"}:
        legacy_payload = _build_abcard_checkout_payload(fresh_cfg)
        _log(
            "      [fresh] legacy 参数: "
            f"plan_type={legacy_payload.get('plan_type')} "
            f"workspace={legacy_payload.get('workspace_name')} "
            f"seats={legacy_payload.get('seat_quantity')} "
            f"country={legacy_payload.get('billing_country_code')} "
            f"currency={legacy_payload.get('billing_currency_code')} "
            f"promo={legacy_payload.get('promo_campaign_id', '')}"
        )
        legacy_headers = {
            "user-agent": user_agent,
            "accept": "application/json",
            "content-type": "application/json",
            "authorization": f"Bearer {access_token}",
            "origin": "https://chatgpt.com",
            "referer": "https://chatgpt.com/",
            "accept-language": accept_language,
        }
        if cookie_header:
            legacy_headers["cookie"] = cookie_header
        if oai_device_id:
            legacy_headers["oai-device-id"] = oai_device_id

        legacy_endpoints = fresh_cfg.get("legacy_endpoints") or [
            "https://chatgpt.com/backend-api/payments/checkout",
            "https://chatgpt.com/backend-api/subscriptions/checkout",
        ]
        for url in legacy_endpoints:
            attempt_specs.append(
                {
                    "label": "abcard",
                    "url": url,
                    "headers": legacy_headers,
                    "payload": legacy_payload,
                    "json_mode": True,
                }
            )

    if request_style in {"modern", "flow"} or (request_style == "auto" and bootstrap):
        sentinel_token = (
            auth_cfg.get("openai_sentinel_token")
            or _refresh_openai_sentinel_token(chatgpt_http, cookie_header, bootstrap)
            or bootstrap.get("openai_sentinel_token")
        )
        modern_payload = _build_fresh_checkout_body(fresh_cfg, bootstrap)
        team_plan_data = modern_payload.get("team_plan_data", {})
        billing_details = modern_payload.get("billing_details", {})
        _log(
            "      [fresh] Modern 参数: "
            f"plan_name={modern_payload.get('plan_name')} "
            f"workspace={team_plan_data.get('workspace_name')} "
            f"interval={team_plan_data.get('price_interval')} "
            f"seats={team_plan_data.get('seat_quantity')} "
            f"country={billing_details.get('country')} "
            f"currency={billing_details.get('currency')} "
            f"promo={((modern_payload.get('promo_campaign') or {}).get('promo_campaign_id') or '')} "
            f"coupon_from_query_param={((modern_payload.get('promo_campaign') or {}).get('is_coupon_from_query_param'))}"
        )

        modern_headers = {
            "authorization": f"Bearer {access_token}",
            "content-type": "application/json",
            "accept": "*/*",
            "origin": "https://chatgpt.com",
            "referer": "https://chatgpt.com/",
            "user-agent": user_agent,
            "accept-language": accept_language,
            "oai-language": auth_cfg.get("oai_language") or bootstrap.get("oai_language") or locale_profile["browser_locale"],
            "oai-session-id": str(uuid.uuid4()),
            "oai-device-id": oai_device_id,
            "x-openai-target-path": "/backend-api/payments/checkout",
            "x-openai-target-route": "/backend-api/payments/checkout",
        }
        if cookie_header:
            modern_headers["cookie"] = cookie_header
        if bootstrap.get("oai_client_version"):
            modern_headers["oai-client-version"] = bootstrap["oai_client_version"]
        if bootstrap.get("oai_client_build_number"):
            modern_headers["oai-client-build-number"] = str(bootstrap["oai_client_build_number"])
        if bootstrap.get("user_agent") or auth_cfg.get("sec_ch_ua"):
            modern_headers["sec-ch-ua"] = auth_cfg.get("sec_ch_ua") or '"Chromium";v="146", "Not-A.Brand";v="24", "Google Chrome";v="146"'
            modern_headers["sec-ch-ua-mobile"] = auth_cfg.get("sec_ch_ua_mobile") or "?0"
            modern_headers["sec-ch-ua-platform"] = auth_cfg.get("sec_ch_ua_platform") or '"Windows"'
        if sentinel_token:
            modern_headers["openai-sentinel-token"] = sentinel_token

        attempt_specs.append(
            {
                "label": "modern",
                "url": "https://chatgpt.com/backend-api/payments/checkout",
                "headers": modern_headers,
                "payload": modern_payload,
                "json_mode": True,
            }
        )

    if not attempt_specs:
        raise FreshCheckoutAuthError("fresh checkout 没有可用的请求模式；请检查 request_style 配置")

    errors = []
    saw_401 = False
    saw_token_invalidated = False
    saw_account_deactivated = False
    last_401_code = ""
    last_401_message = ""
    last_response_data = None

    for spec in attempt_specs:
        label = spec["label"]
        checkout_url = spec["url"]
        payload = spec["payload"]
        headers = spec["headers"]

        _log(f"      [fresh] 尝试 {label} checkout → {checkout_url}")
        _log_request("POST", checkout_url, data=payload, tag=f"[fresh:{label}] checkout")
        resp = chatgpt_http.post(
            checkout_url,
            headers=headers,
            json=payload if spec.get("json_mode", True) else None,
            data=None if spec.get("json_mode", True) else payload,
            timeout=30,
        )
        _log_response(resp, tag=f"[fresh:{label}] checkout")

        if resp.status_code == 200:
            try:
                data = resp.json()
            except Exception as e:
                errors.append(f"{label} JSON 解析失败: {e}")
                continue

            last_response_data = data
            session_id, processor_entity, fresh_url = _extract_checkout_identifiers(data)
            if session_id:
                if not processor_entity:
                    billing_country = str(
                        billing_details.get("country")
                        if label == "modern"
                        else plan_cfg.get("billing_country", "US")
                    ).upper()
                    processor_entity = "openai_llc" if billing_country == "US" else "openai_ie"
                provider_url = fresh_url
                canonical_chatgpt_url = (
                    f"https://chatgpt.com/checkout/{processor_entity}/{session_id}"
                    if processor_entity else ""
                )
                fresh_url = _select_fresh_checkout_url(
                    provider_url=provider_url,
                    canonical_url=canonical_chatgpt_url,
                    fresh_cfg=fresh_cfg,
                    checkout_payload=payload,
                )

                _log(f"      [fresh] session_id: {session_id}")
                if provider_url and provider_url != fresh_url:
                    _log(f"      [fresh] provider_url: {provider_url}")
                if canonical_chatgpt_url and canonical_chatgpt_url != fresh_url:
                    _log(f"      [fresh] canonical_url: {canonical_chatgpt_url}")
                if fresh_url:
                    _log(f"      [fresh] fresh_url: {fresh_url}")

                coupon_check = {}
                if label == "modern":
                    promo_campaign = modern_payload.get("promo_campaign") or {}
                    promo_coupon = (promo_campaign.get("promo_campaign_id") or "").strip()
                    should_check_coupon = fresh_cfg.get("check_coupon_after_checkout")
                    if should_check_coupon is None:
                        should_check_coupon = bool(promo_coupon)
                    if promo_coupon and should_check_coupon:
                        coupon_check = _check_coupon_eligibility(
                            chatgpt_http,
                            access_token=access_token,
                            cookie_header=cookie_header,
                            user_agent=user_agent,
                            accept_language=accept_language,
                            oai_device_id=oai_device_id,
                            coupon=promo_coupon,
                            is_coupon_from_query_param=bool(
                                promo_campaign.get("is_coupon_from_query_param")
                            ),
                            referer_url=canonical_chatgpt_url or provider_url or fresh_url,
                        )
                        # Promo 优惠不生效就直接 abort，避免真扣款。
                        # 原项目仅把 check_coupon 当观测信号（README 说明），
                        # 但这会导致 promo 失效时静默走完支付流程真扣 IDR ~35w。
                        # 默认行为改成 fail-fast；要绕过设
                        # `fresh_checkout.allow_charge_when_coupon_ineligible=true`
                        # 或环境变量 `ALLOW_CHARGE_WHEN_COUPON_INELIGIBLE=1`。
                        coupon_state = (coupon_check.get("state") or "").strip().lower()
                        allow_override = bool(fresh_cfg.get("allow_charge_when_coupon_ineligible"))
                        if not allow_override:
                            allow_override = str(
                                os.environ.get("ALLOW_CHARGE_WHEN_COUPON_INELIGIBLE", "")
                            ).strip().lower() in ("1", "true", "yes", "on")
                        if coupon_state and coupon_state != "eligible" and not allow_override:
                            redemption = coupon_check.get("redemption") or {}
                            raise RuntimeError(
                                f"promo coupon '{promo_coupon}' state={coupon_state} "
                                f"(user_redeemed={redemption.get('redeemed_by_user')} "
                                f"workspace_redeemed={redemption.get('redeemed_by_workspace')}) "
                                "→ 拒绝继续支付以免真扣款；要强行继续设 "
                                "fresh_checkout.allow_charge_when_coupon_ineligible=true"
                            )

                if fresh_cfg.get("warmup_route_data", True) and canonical_chatgpt_url and cookie_header:
                    route_data_url = (
                        f"https://chatgpt.com/checkout/{processor_entity}/{session_id}.data"
                        "?_routes=routes%2Fcheckout.%24entity.%24checkoutId"
                    )
                    route_headers = {
                        "user-agent": user_agent,
                        "accept-language": accept_language,
                        "referer": "https://chatgpt.com/",
                        "cookie": cookie_header,
                    }
                    try:
                        route_resp = chatgpt_http.get(route_data_url, headers=route_headers, timeout=20)
                        _log(f"      [fresh] route data warmup → {route_resp.status_code}")
                    except Exception as e:
                        _log(f"      [fresh] route data warmup 异常: {e}")

                return {
                    "url": fresh_url,
                    "checkout_session_id": session_id,
                    "processor_entity": processor_entity,
                    "provider_url": provider_url,
                    "canonical_url": canonical_chatgpt_url,
                    "publishable_key": data.get("publishable_key", ""),
                    "client_secret": data.get("client_secret", ""),
                    "coupon_check": coupon_check,
                    "auth": _fresh_auth_snapshot(
                        access_token=access_token,
                        session_token=session_token,
                        cookie_header=cookie_header,
                        device_id=oai_device_id,
                    ),
                    "raw": data,
                }

            errors.append(f"{label} 返回 200 但未提取到 checkout_session_id: {json.dumps(data, ensure_ascii=False)[:400]}")
            continue

        if resp.status_code == 401:
            saw_401 = True
            err_code, err_message = _extract_api_error(resp)
            if not err_code and "token_invalidated" in resp.text:
                saw_token_invalidated = True
            if err_code == "token_invalidated":
                saw_token_invalidated = True
            if err_code == "account_deactivated":
                saw_account_deactivated = True
            if err_code:
                last_401_code = err_code
            if err_message:
                last_401_message = err_message
            suffix = f"[{err_code}] " if err_code else ""
            detail = err_message or resp.text[:240]
            errors.append(f"{label} 401{suffix}: {detail}")
            continue

        errors.append(f"{label} [{resp.status_code}]: {resp.text[:300]}")

    if saw_account_deactivated:
        if auto_register_enabled and not auto_register_used and auto_register_cfg.get("retry_on_auth_error", True):
            _log("      [fresh] 当前账号已停用，尝试通过本地注册流程新开号后重试 ...")
            provisioned_auth = _provision_openai_auth_via_local_bundle(cfg, fresh_cfg)
            refreshed_cfg = _build_cfg_with_fresh_auth(
                cfg,
                provisioned_auth,
                forced_mode="access_token",
                mark_auto_register_used=True,
            )
            return generate_fresh_checkout(session, refreshed_cfg, locale_profile=locale_profile)
        msg = last_401_message or "当前 OpenAI 账号已被停用，无法生成优惠 checkout"
        raise FreshCheckoutAuthError(
            f"checkout 401[account_deactivated]：{msg}"
        )
    if saw_token_invalidated:
        if auto_register_enabled and not auto_register_used and auto_register_cfg.get("retry_on_auth_error", True):
            _log("      [fresh] 当前登录态已失效，尝试通过本地注册流程新开号后重试 ...")
            provisioned_auth = _provision_openai_auth_via_local_bundle(cfg, fresh_cfg)
            refreshed_cfg = _build_cfg_with_fresh_auth(
                cfg,
                provisioned_auth,
                forced_mode="access_token",
                mark_auto_register_used=True,
            )
            return generate_fresh_checkout(session, refreshed_cfg, locale_profile=locale_profile)
        raise FreshCheckoutAuthError(
            "checkout 401[token_invalidated]：当前 access_token / session_token 登录态已被撤销或失效"
        )
    if saw_401:
        retryable_codes = {"token_expired", "token_invalidated", "account_deactivated", "session_expired", "invalid_session"}
        if auto_register_enabled and not auto_register_used and auto_register_cfg.get("retry_on_auth_error", True):
            if (not last_401_code) or (last_401_code in retryable_codes):
                _log("      [fresh] 当前凭证不可用，尝试通过本地注册流程新开号后重试 ...")
                provisioned_auth = _provision_openai_auth_via_local_bundle(cfg, fresh_cfg)
                refreshed_cfg = _build_cfg_with_fresh_auth(
                    cfg,
                    provisioned_auth,
                    forced_mode="access_token",
                    mark_auto_register_used=True,
                )
                return generate_fresh_checkout(session, refreshed_cfg, locale_profile=locale_profile)
        if last_401_code or last_401_message:
            suffix = f"[{last_401_code}]" if last_401_code else ""
            sep = "：" if suffix or last_401_message else ""
            raise FreshCheckoutAuthError(
                f"checkout 401{suffix}{sep}{last_401_message or '当前 access_token 无效或已过期，无法生成 fresh checkout'}"
            )
        raise FreshCheckoutAuthError(
            "checkout 401：当前 access_token 无效或已过期，无法生成 fresh checkout"
        )

    if last_response_data is not None:
        raise FreshCheckoutAuthError(
            f"fresh checkout 返回无法解析的 200 响应: {json.dumps(last_response_data, ensure_ascii=False)[:400]}"
        )

    # 提前识别「User is already paid」并落库带 email 标记 → 下次 pay-only
    # `_paid_or_consumed_emails()` 能匹配到，跳过这个账号不再重试。
    # 之前所有 raise 都不带 email，导致同一已付费账号反复被选中。
    error_blob = " | ".join(errors[:8])
    if "user is already paid" in error_blob.lower():
        _email = fresh_cfg.get("_chatgpt_email") or ""
        if _email:
            try:
                _record_result(
                    status="error",
                    chatgpt_email=_email,
                    payment_channel="fresh_checkout",
                    config_path="",
                    error_msg=f"User is already paid (fresh_checkout 400)",
                )
                _log(f"      [fresh] ⚠ {_email} 已是 Plus 付费账号，标记 inventory 跳过")
            except Exception as _e:
                _log(f"      [fresh] 标记 already-paid 失败: {_e}")

    raise FreshCheckoutAuthError(
        "生成 fresh checkout 失败: " + " | ".join(errors[:4])
    )

def fetch_publishable_key(session: requests.Session, session_id: str, stripe_checkout_url: str) -> str:
    checkout_url = stripe_checkout_url

    _log("[2/6] 获取 publishable_key ...")

    for acct_id_part, known_pk in KNOWN_PUBLISHABLE_KEYS.items():
        try:
            url = f"{STRIPE_API}/v1/payment_pages/{session_id}/init"
            post_data = {"key": known_pk, "_stripe_version": STRIPE_VERSION_BASE,
                      "browser_locale": "en-US"}
            _log_request("POST", url, data=post_data, tag="[2/6] pk探测")
            test_resp = session.post(url, data=post_data, headers=_stripe_headers(), timeout=15)
            _log_response(test_resp, tag="[2/6] pk探测")
            _raise_if_checkout_inactive_response(test_resp, "publishable_key 探测")
            if test_resp.status_code == 200:
                _log(f"      publishable_key: {known_pk[:30]}... (已知)")
                return known_pk
        except Exception as e:
            _log(f"      pk探测异常: {e}")

    pk = _fetch_pk_playwright(checkout_url)
    if pk:
        _log(f"      publishable_key: {pk[:30]}... (playwright)")
        return pk

    raise RuntimeError("无法提取 publishable_key")


def _fetch_pk_playwright(checkout_url: str) -> str | None:
    try:
        from playwright.sync_api import sync_playwright
    except ImportError:
        return None

    pk = None

    def on_request(request):
        nonlocal pk
        if pk:
            return
        if "api.stripe.com" in request.url and "init" in request.url:
            post = request.post_data or ""
            m = re.search(r"key=(pk_(?:live|test)_[A-Za-z0-9]+)", post)
            if m:
                pk = m.group(1)

    try:
        with sync_playwright() as p:
            browser = p.chromium.launch(headless=True)
            page = browser.new_page()
            page.on("request", on_request)
            try:
                page.goto(checkout_url, wait_until="domcontentloaded", timeout=20000)
                for _ in range(10):
                    if pk:
                        break
                    page.wait_for_timeout(1000)
            except Exception:
                pass
            browser.close()
    except Exception:
        return None

    return pk


def init_checkout(session: requests.Session, session_id: str, pk: str, locale_profile: dict = None) -> tuple[dict, str, dict]:
    """返回 (init_resp, stripe_ver, ctx) — ctx 包含后续步骤需要的上下文"""
    locale_profile = locale_profile or LOCALE_PROFILES["US"]
    url = f"{STRIPE_API}/v1/payment_pages/{session_id}/init"
    stripe_js_id = str(uuid.uuid4())
    elements_session_id = _gen_elements_session_id()
    elements_options = _elements_options_client_payload()

    for version in [STRIPE_VERSION_BASE, STRIPE_VERSION_FULL]:
        data = {
            "browser_locale": locale_profile["browser_locale"],
            "browser_timezone": locale_profile["browser_timezone"],
            "elements_session_client[elements_init_source]": "custom_checkout",
            "elements_session_client[referrer_host]": "chatgpt.com",
            "elements_session_client[stripe_js_id]": stripe_js_id,
            "elements_session_client[locale]": locale_profile["browser_locale"],
            "elements_session_client[is_aggregation_expected]": "false",
            "key": pk,
            "_stripe_version": version,
        }
        data.update(elements_options)
        if version == STRIPE_VERSION_FULL:
            data["elements_session_client[client_betas][0]"] = "custom_checkout_server_updates_1"
            data["elements_session_client[client_betas][1]"] = "custom_checkout_manual_approval_1"

        _log(f"      初始化结账会话 (init) ... version={version[:30]}")
        _log_request("POST", url, data=data, tag="[2b/6] init")
        resp = session.post(url, data=data, headers=_stripe_headers())
        _log_response(resp, tag="[2b/6] init")
        _raise_if_checkout_inactive_response(resp, "init")
        if resp.status_code == 200:
            init_data = resp.json()
            ctx = {
                "stripe_js_id": stripe_js_id,
                "elements_session_id": elements_session_id,
                "elements_options_client": elements_options,
                "browser_locale": locale_profile["browser_locale"],
                "locale": init_data.get("locale") or _locale_short(locale_profile),
                "currency": (init_data.get("currency") or "usd").lower(),
                "checkout_amount": (
                    (init_data.get("total_summary") or {}).get("due")
                    if (init_data.get("total_summary") or {}).get("due") is not None
                    else (init_data.get("invoice") or {}).get("amount_due")
                ),
                "payment_method_types": _extract_payment_method_types(init_data),
                "config_id": init_data.get("config_id", ""),
                "init_checksum": init_data.get("init_checksum", ""),
                "return_url": init_data.get("return_url") or "",
                "stripe_hosted_url": init_data.get("stripe_hosted_url") or "",
            }
            return init_data, version, ctx
        if resp.status_code == 400 and "beta" in resp.text.lower():
            _log(f"      版本 {version[:20]}... 不支持 beta, 尝试下一个 ...")
            continue
        raise RuntimeError(f"init 失败 [{resp.status_code}]: {resp.text[:500]}")

    raise RuntimeError("init 失败: 所有 Stripe API 版本均不可用")


def extract_hcaptcha_config(init_resp: dict) -> dict:
    raw = json.dumps(init_resp)
    result = {
        "site_key": HCAPTCHA_SITE_KEY_FALLBACK,
        "rqdata": "",
        "is_invisible": True,
        "website_url": _build_stripe_hcaptcha_url(invisible=True),
    }

    if init_resp.get("site_key"):
        result["site_key"] = init_resp["site_key"]
    m = re.search(r'"hcaptcha_site_key"\s*:\s*"([^"]+)"', raw)
    if m and not init_resp.get("site_key"):
        result["site_key"] = m.group(1)

    m = re.search(r'"hcaptcha_rqdata"\s*:\s*"([^"]+)"', raw)
    if m:
        result["rqdata"] = m.group(1)

    return result


def extract_passive_captcha_config(init_resp: dict, elements_resp: dict | None = None) -> dict:
    """优先使用 elements/sessions 返回的 passive_captcha，其次回退到 init 响应。"""
    passive = (elements_resp or {}).get("passive_captcha") or {}
    site_key = passive.get("site_key") or init_resp.get("site_key") or HCAPTCHA_SITE_KEY_FALLBACK
    rqdata = passive.get("rqdata")
    if rqdata is None:
        rqdata = init_resp.get("rqdata", "")
    return {
        "site_key": site_key,
        "rqdata": rqdata or "",
        "is_invisible": True,
        "website_url": _build_stripe_hcaptcha_url(invisible=True),
    }


def fetch_elements_session(
    session: requests.Session,
    pk: str,
    session_id: str,
    ctx: dict,
    stripe_ver: str = STRIPE_VERSION_FULL,
    locale_profile: dict = None,
) -> dict:
    """调用 elements/sessions, 返回响应 dict 并更新 ctx 中的 elements_session_id"""
    locale_profile = locale_profile or LOCALE_PROFILES["US"]
    locale_short = ctx.get("locale") or _locale_short(locale_profile)  # HAR: "zh" 而非 "zh-CN"
    stripe_js_id = ctx.get("stripe_js_id", str(uuid.uuid4()))
    currency = (ctx.get("currency") or "usd").lower()
    deferred_amount = ctx.get("checkout_amount")
    if deferred_amount is None:
        deferred_amount = 0
    payment_method_types = ctx.get("payment_method_types") or ["card"]
    url = f"{STRIPE_API}/v1/elements/sessions"
    params = {
        "client_betas[0]": "custom_checkout_server_updates_1",
        "client_betas[1]": "custom_checkout_manual_approval_1",
        "deferred_intent[mode]": "subscription",
        "deferred_intent[amount]": str(int(deferred_amount)),
        "deferred_intent[currency]": currency,
        "deferred_intent[setup_future_usage]": "off_session",
        "currency": currency,
        "key": pk,
        "_stripe_version": stripe_ver,
        "elements_init_source": "custom_checkout",
        "referrer_host": "chatgpt.com",
        "stripe_js_id": stripe_js_id,
        "locale": locale_short,
        "type": "deferred_intent",
        "checkout_session_id": session_id,
    }
    for idx, payment_method_type in enumerate(payment_method_types):
        params[f"deferred_intent[payment_method_types][{idx}]"] = payment_method_type
    _log("      [elements] GET /v1/elements/sessions ...")
    _log_request("GET", url, params=params, tag="[2c] elements/sessions")
    resp = session.get(url, params=params, headers=_stripe_headers())
    _log_response(resp, tag="[2c] elements/sessions")

    if resp.status_code == 200:
        data = resp.json()
        # 提取真实的 elements_session_id (如果有)
        real_es_id = data.get("session_id") or data.get("id")
        if real_es_id:
            ctx["elements_session_id"] = real_es_id
            _log(f"      [elements] 真实 session_id: {real_es_id}")
        # 提取 config_id
        config_id = data.get("config_id")
        if config_id:
            ctx["elements_session_config_id"] = config_id
            _log(f"      [elements] config_id: {config_id}")
        passive_captcha = data.get("passive_captcha")
        if isinstance(passive_captcha, dict):
            ctx["passive_captcha"] = passive_captcha
        element_payment_types = []
        for spec in data.get("payment_method_specs", []):
            if isinstance(spec, dict) and spec.get("type"):
                element_payment_types.append(spec["type"])
        if element_payment_types:
            ctx["payment_method_types"] = element_payment_types
        return data
    else:
        _log(f"      [elements] 请求失败 [{resp.status_code}], 继续使用本地生成的 ID")
        return {}



def _stripe_link_cookie_headers() -> dict:
    return {
        "accept": "application/json",
        "content-type": "application/json",
        "origin": "https://js.stripe.com",
        "referer": "https://js.stripe.com/",
        "user-agent": USER_AGENT,
    }


def _stripe_get_link_cookie_secret(session: requests.Session) -> str:
    url = "https://merchant-ui-api.stripe.com/link/get-cookie?referrer_host=chatgpt.com"
    try:
        resp = session.get(url, headers=_stripe_link_cookie_headers(), timeout=10)
        _log_response(resp, tag="[2d] link/get-cookie")
        if resp.status_code == 200:
            try:
                data = resp.json()
            except Exception:
                data = {}
            token = (data.get("auth_session_client_secret") or "").strip() if isinstance(data, dict) else ""
            if token:
                return token
    except Exception as e:
        _log(f"      [link] get-cookie 异常: {e}")
    try:
        return session.cookies.get("__Host-LinkSession", "")
    except Exception:
        return ""


def _stripe_set_link_cookie_secret(session: requests.Session, auth_session_client_secret: str):
    if not auth_session_client_secret:
        return
    url = "https://merchant-ui-api.stripe.com/link/set-cookie"
    payload = {"auth_session_client_secret": auth_session_client_secret}
    try:
        _log_request("POST", url, data=payload, tag="[2d] link/set-cookie")
        resp = session.post(url, json=payload, headers=_stripe_link_cookie_headers(), timeout=10)
        _log_response(resp, tag="[2d] link/set-cookie")
    except Exception as e:
        _log(f"      [link] set-cookie 异常: {e}")


def lookup_consumer(
    session: requests.Session,
    pk: str,
    email: str,
    checkout_session_id: str,
    stripe_ver: str = STRIPE_VERSION_FULL,
    ctx: dict | None = None,
    init_resp: dict | None = None,
):
    """查询 Stripe Link 消费者会话，优先按 flows 的 cookie-based 链路重放。"""
    url = f"{STRIPE_API}/v1/consumers/sessions/lookup"
    ctx = ctx or {}
    init_resp = init_resp or {}
    results = []

    stripe_js_id = ctx.get("stripe_js_id", "") or checkout_session_id
    currency = str((ctx.get("currency") or init_resp.get("currency") or "usd")).lower()
    expected_amount = None
    total_summary = init_resp.get("total_summary") or {}
    invoice = init_resp.get("invoice") or {}
    if total_summary.get("due") is not None:
        expected_amount = int(total_summary["due"])
    elif invoice.get("amount_due") is not None:
        expected_amount = int(invoice["amount_due"])
    elif ctx.get("checkout_amount") is not None:
        expected_amount = int(ctx["checkout_amount"])

    verification_secret = (
        ctx.get("link_auth_session_client_secret")
        or ctx.get("verification_session_client_secret")
        or _stripe_get_link_cookie_secret(session)
    )

    if verification_secret:
        ctx["link_auth_session_client_secret"] = verification_secret
        _log("      [link] 使用 auth_session_client_secret 按 flows 模式 lookup ...")
        surfaces = [
            (
                "web_elements_controller",
                {
                    "request_surface": "web_elements_controller",
                    "cookies[verification_session_client_secrets][0]": verification_secret,
                    "cookies[lifetime]": "persistent",
                    "session_id": stripe_js_id,
                    "key": pk,
                    "_stripe_version": stripe_ver,
                    "do_not_log_consumer_funnel_event": "true",
                },
            ),
            (
                "web_link_authentication_in_payment_element",
                {
                    "request_surface": "web_link_authentication_in_payment_element",
                    "currency": currency,
                    "transaction_context[link_supported_payment_methods][0]": "CARD",
                    "transaction_context[link_supported_payment_methods][1]": "INSTANT_DEBITS",
                    "transaction_context[is_recurring]": "true",
                    "transaction_context[link_mode]": "LINK_CARD_BRAND",
                    "supported_payment_details_types[0]": "CARD",
                    "supported_payment_details_types[1]": "BANK_ACCOUNT",
                    "cookies[verification_session_client_secrets][0]": verification_secret,
                    "cookies[lifetime]": "persistent",
                    "session_id": checkout_session_id,
                    "key": pk,
                    "_stripe_version": stripe_ver,
                },
            ),
        ]
    else:
        surfaces = [
            (
                "web_elements_controller",
                {
                    "request_surface": "web_elements_controller",
                    "email_address": email,
                    "email_source": "default_value",
                    "session_id": stripe_js_id,
                    "key": pk,
                    "_stripe_version": stripe_ver,
                    "do_not_log_consumer_funnel_event": "true",
                },
            ),
            (
                "web_link_authentication_in_payment_element",
                {
                    "request_surface": "web_link_authentication_in_payment_element",
                    "email_address": email,
                    "email_source": "default_value",
                    "currency": currency,
                    "transaction_context[link_supported_payment_methods][0]": "CARD",
                    "transaction_context[link_supported_payment_methods][1]": "INSTANT_DEBITS",
                    "transaction_context[is_recurring]": "true",
                    "transaction_context[link_mode]": "LINK_CARD_BRAND",
                    "supported_payment_details_types[0]": "CARD",
                    "supported_payment_details_types[1]": "BANK_ACCOUNT",
                    "session_id": checkout_session_id,
                    "key": pk,
                    "_stripe_version": stripe_ver,
                },
            ),
        ]

    if expected_amount is not None and int(expected_amount) > 0:
        surfaces[-1][1]["amount"] = str(int(expected_amount))

    for surface, data in surfaces:
        try:
            _log(f"      [link] lookup ({surface[:30]}...) ...")
            _log_request("POST", url, data=data, tag="[2d] consumer/lookup")
            resp = session.post(url, data=data, headers=_stripe_headers(), timeout=10)
            _log_response(resp, tag="[2d] consumer/lookup")
            if resp.status_code == 200:
                payload = resp.json()
                results.append(payload)
                if isinstance(payload, dict):
                    new_secret = (payload.get("auth_session_client_secret") or "").strip()
                    if new_secret:
                        verification_secret = new_secret
                        ctx["link_auth_session_client_secret"] = new_secret
        except Exception as e:
            _log(f"      [link] lookup 异常: {e}")
        if verification_secret:
            _stripe_set_link_cookie_secret(session, verification_secret)
        time.sleep(random.uniform(0.3, 0.8))

    ctx["link_lookup_results"] = results
    return results


def update_payment_page_address(
    session: requests.Session,
    pk: str,
    session_id: str,
    card: dict,
    ctx: dict,
    stripe_ver: str = STRIPE_VERSION_FULL,
):
    """模拟浏览器逐字段提交地址/税区信息, 共 6 次 POST"""
    url = f"{STRIPE_API}/v1/payment_pages/{session_id}"
    addr = card.get("address", {})
    elements_session_id = ctx.get("elements_session_id", _gen_elements_session_id())
    stripe_js_id = ctx.get("stripe_js_id", str(uuid.uuid4()))
    locale = ctx.get("locale") or _locale_short(LOCALE_PROFILES["US"])

    # 基础字段 — 每次 update 都要带
    base = {
        "elements_session_client[client_betas][0]": "custom_checkout_server_updates_1",
        "elements_session_client[client_betas][1]": "custom_checkout_manual_approval_1",
        "elements_session_client[elements_init_source]": "custom_checkout",
        "elements_session_client[referrer_host]": "chatgpt.com",
        "elements_session_client[session_id]": elements_session_id,
        "elements_session_client[stripe_js_id]": stripe_js_id,
        "elements_session_client[locale]": locale,
        "elements_session_client[is_aggregation_expected]": "false",
        "client_attribution_metadata[merchant_integration_additional_elements][0]": "payment",
        "client_attribution_metadata[merchant_integration_additional_elements][1]": "address",
        "key": pk,
        "_stripe_version": stripe_ver,
    }
    base.update(ctx.get("elements_options_client") or _elements_options_client_payload())

    # HAR 中的逐字段提交顺序: country → (重复一次) → line1 → city → state → postal_code
    address_steps = [
        {"tax_region[country]": addr.get("country", "US")},
        {},  # 重复提交 (无新字段, 模拟用户切换焦点)
        {"tax_region[line1]": addr.get("line1", "")},
        {"tax_region[city]": addr.get("city", "")},
        {"tax_region[state]": addr.get("state", "")},
        {"tax_region[postal_code]": addr.get("postal_code", "")},
    ]

    _log("      [address] 逐字段提交税区地址 ...")
    accumulated = {}
    for step_idx, new_fields in enumerate(address_steps):
        accumulated.update(new_fields)
        data = dict(base)
        data.update(accumulated)

        step_name = list(new_fields.keys())[0] if new_fields else "(焦点变更)"
        _log(f"      [address] step {step_idx + 1}/6: {step_name}")
        _log_request("POST", url, data=data, tag=f"[2e] update_address({step_idx + 1}/6)")
        resp = session.post(url, data=data, headers=_stripe_headers())
        _log_response(resp, tag=f"[2e] update_address({step_idx + 1}/6)")

        if resp.status_code != 200:
            _log(f"      [address] step {step_idx + 1} 返回 {resp.status_code}, 继续 ...")

        # 模拟人类输入间隔 (2-5 秒)
        time.sleep(random.uniform(2.0, 4.5))

def send_telemetry(
    session: requests.Session,
    event_type: str,
    session_id: str,
    ctx: dict,
):
    """向 r.stripe.com/b 发送遥测事件, 模拟 stripe.js 行为上报"""
    url = "https://r.stripe.com/b"
    muid = ctx.get("muid", "")
    sid = ctx.get("sid", "")
    guid = ctx.get("guid", "")

    payload = {
        "v2": 1,
        "tag": event_type,
        "src": "js",
        "pid": "checkout_" + session_id[:20],
        "muid": muid,
        "sid": sid,
        "guid": guid,
    }
    headers = {
        "User-Agent": USER_AGENT,
        "Content-Type": "text/plain;charset=UTF-8",
        "Accept": "*/*",
        "Origin": "https://js.stripe.com",
        "Referer": "https://js.stripe.com/",
    }
    try:
        body = base64.b64encode(json.dumps(payload, separators=(",", ":")).encode()).decode()
        session.post(url, data=body, headers=headers, timeout=5)
    except Exception:
        pass


def send_telemetry_batch(
    session: requests.Session,
    session_id: str,
    ctx: dict,
    phase: str = "init",
):
    """按阶段批量发送遥测事件"""
    events_map = {
        "init": ["checkout.init", "elements.create", "payment_element.mount"],
        "address": ["address.update", "address.focus", "address.blur"],
        "card_input": ["card.focus", "card.input", "card.blur", "cvc.input"],
        "confirm": ["checkout.confirm.start", "payment_method.create", "checkout.confirm.intent"],
        "3ds": ["three_ds2.start", "three_ds2.fingerprint", "three_ds2.authenticate"],
        "poll": ["checkout.poll", "checkout.complete"],
    }
    events = events_map.get(phase, [])
    for evt in events:
        send_telemetry(session, evt, session_id, ctx)
        time.sleep(random.uniform(0.05, 0.2))


def submit_apata_fingerprint(
    session: requests.Session,
    three_ds_server_trans_id: str,
    three_ds_method_url: str,
    notification_url: str,
    locale_profile: dict,
    ctx: dict,
):


    # 1) POST acs-method.apata.io/v1/houston/method — 提交 threeDSMethodData
    _log("      [apata] POST houston/method ...")
    method_data = base64.b64encode(json.dumps({
        "threeDSServerTransID": three_ds_server_trans_id,
        "threeDSMethodNotificationURL": notification_url,
    }, separators=(",", ":")).encode()).decode()

    try:
        method_url = three_ds_method_url or "https://acs-method.apata.io/v1/houston/method"
        resp = session.post(
            method_url,
            data={"threeDSMethodData": method_data},
            headers={
                "User-Agent": USER_AGENT,
                "Content-Type": "application/x-www-form-urlencoded",
                "Origin": "https://js.stripe.com",
                "Referer": "https://js.stripe.com/",
            },
            timeout=15,
        )
        _log(f"      [apata] houston/method → {resp.status_code}")
    except Exception as e:
        _log(f"      [apata] houston/method 异常: {e}")

    time.sleep(random.uniform(0.5, 1.0))

    # 2) POST acs-method.apata.io/v1/RecordBrowserInfo — 设备指纹上报
    _log("      [apata] POST RecordBrowserInfo ...")
    # 生成 possessionDeviceId (localStorage acsRbaDeviceId 模拟)
    possession_device_id = ctx.get("apata_device_id") or str(uuid.uuid4())
    ctx["apata_device_id"] = possession_device_id

    fp_data = _build_browser_fingerprint(locale_profile)
    record_payload = {
        "threeDSServerTransID": three_ds_server_trans_id,
        "computedValue": hashlib.sha256(os.urandom(32)).hexdigest()[:20],
        "possessionDeviceId": possession_device_id,
    }
    record_payload.update(fp_data)

    try:
        record_url = "https://acs-method.apata.io/v1/RecordBrowserInfo"
        resp = session.post(
            record_url,
            json=record_payload,
            headers={
                "User-Agent": USER_AGENT,
                "Content-Type": "application/json",
                "Origin": "https://acs-method.apata.io",
                "Referer": "https://acs-method.apata.io/",
            },
            timeout=15,
        )
        _log(f"      [apata] RecordBrowserInfo → {resp.status_code}")
    except Exception as e:
        _log(f"      [apata] RecordBrowserInfo 异常: {e}")

    time.sleep(random.uniform(0.5, 1.0))

    # 3) GET rba.apata.io/xxx.js — 模拟 RBA profile 脚本加载
    _log("      [apata] GET rba profile script ...")
    rba_session_id = ctx.get("rba_session_id") or str(uuid.uuid4())
    ctx["rba_session_id"] = rba_session_id
    try:
        # HAR 中的 URL 格式: rba.apata.io/<random>.js?<random_param>=<org_id>&<random_param>=<session_id>
        rba_script_name = ''.join(random.choices(string.ascii_lowercase + string.digits, k=16)) + ".js"
        rba_param1 = ''.join(random.choices(string.ascii_lowercase + string.digits, k=16))
        rba_param2 = ''.join(random.choices(string.ascii_lowercase + string.digits, k=16))
        rba_url = f"https://rba.apata.io/{rba_script_name}?{rba_param1}={APATA_RBA_ORG_ID}&{rba_param2}={rba_session_id}"
        resp = session.get(rba_url, headers={"User-Agent": USER_AGENT}, timeout=10)
        _log(f"      [apata] rba profile → {resp.status_code}")
    except Exception as e:
        _log(f"      [apata] rba profile 异常: {e}")

    # 4) 模拟 aa.online-metrix.net CONNECT (WebRTC beacon 不可模拟, 仅日志标记)
    _log("      [apata] online-metrix beacon (WebRTC, 已跳过 — 无法在 requests 中模拟)")

    # 总等待: 让 Apata 有时间处理指纹结果 (HAR 中这个窗口约 8-12 秒)
    wait = random.uniform(5.0, 8.0)
    _log(f"      [apata] 等待指纹处理完成 ({wait:.1f}s) ...")
    time.sleep(wait)

def solve_hcaptcha(
    captcha_cfg: dict,
    hcaptcha_config: dict,
    max_retries: int = 3,
    session: requests.Session | None = None,
) -> tuple[str, str]:
    """返回 (token, ekey) 元组"""
    if not _captcha_remote_configured(captcha_cfg):
        raise RuntimeError("未配置远端打码平台 api_url/api_key")
    api_url = (captcha_cfg.get("api_url") or "").rstrip("/")
    client_key = captcha_cfg["api_key"]
    site_key = hcaptcha_config["site_key"]
    rqdata = hcaptcha_config.get("rqdata", "")
    is_invisible = hcaptcha_config.get("is_invisible", True)
    website_url = hcaptcha_config.get("website_url") or _build_stripe_hcaptcha_url(invisible=is_invisible)

    for retry in range(max_retries):
        if retry > 0:
            _log(f"      --- 重试第 {retry + 1}/{max_retries} 次 ---")

        _log(f"      解 hCaptcha (siteKey: {site_key[:20]}...)")

        # 创建 1 个任务
        task_body = {
            "type": _captcha_task_type(api_url, "HCaptchaTaskProxyless"),
            "websiteURL": website_url,
            "websiteKey": site_key,
            "isEnterprise": True,
            "userAgent": USER_AGENT,
        }
        if is_invisible:
            task_body["isInvisible"] = True
        if rqdata:
            task_body["rqdata"] = rqdata

        create_payload = {"clientKey": client_key, "task": task_body}
        try:
            create_url = f"{api_url}/createTask"
            _log_request("POST", create_url, data=create_payload, tag="[captcha] createTask")
            create_resp = requests.post(create_url, json=create_payload, timeout=15)
            _log_response(create_resp, tag="[captcha] createTask")
            data = create_resp.json()
            if data.get("errorId", 1) != 0:
                _log(f"      任务创建失败: {data.get('errorDescription', '?')}")
                time.sleep(3)
                continue
            task_id = data["taskId"]
        except Exception as e:
            _log(f"      任务创建异常: {e}")
            time.sleep(3)
            continue

        _log(f"      任务: {task_id}  等待解题 ...")

     
        for attempt in range(60):
            time.sleep(3)
            try:
                result_url = f"{api_url}/getTaskResult"
                result_payload = {"clientKey": client_key, "taskId": task_id}
                result_resp = requests.post(result_url, json=result_payload, timeout=10)
                result_data = result_resp.json()
            except Exception:
                continue

            if result_data.get("errorId", 0) != 0:
                error_code = result_data.get("errorCode", "")
                if error_code == "ERROR_TASK_TIMEOUT":
                    _log("      任务超时, 重新发起 ...")
                    break
                continue

            if result_data.get("status") == "ready":
                solution = result_data["solution"]
                _log_raw(f"      solution keys: {list(solution.keys())}")
                _log_raw(f"      solution full: {json.dumps(solution, ensure_ascii=False)[:500]}")
                token = solution["gRecaptchaResponse"]
                # eKey 可能在不同字段名下
                ekey = solution.get("eKey", "") or solution.get("respKey", "") or solution.get("ekey", "")
                solved_user_agent = solution.get("userAgent", "")
                if solved_user_agent and solved_user_agent != USER_AGENT:
                    _log(f"      打码平台返回不同 UA，后续请求改用该 UA")
                    if session is not None:
                        session.headers["User-Agent"] = solved_user_agent
                _log(f"      已解决 (token: {len(token)} chars, ekey: {len(ekey)} chars)")
                _log_raw(f"      captcha_token(前100): {token[:100]}...")
                if ekey:
                    _log_raw(f"      captcha_ekey(前100): {ekey[:100]}...")
                return token, ekey

            if attempt % 5 == 4:
                _log(f"      等待中 ... ({attempt + 1}/60)")

    raise RuntimeError(f"打码平台解题失败 (已重试 {max_retries} 轮)")


def _solve_hcaptcha_auto(
    captcha_cfg: dict,
    hcaptcha_config: dict,
    init_ctx: dict,
    locale_profile: dict,
    *,
    session: requests.Session | None = None,
    merchant_id: str = "",
) -> tuple[str, str]:
    """Use configured remote captcha; otherwise fall back to the browser bridge."""
    if _captcha_remote_configured(captcha_cfg):
        return solve_hcaptcha(captcha_cfg, hcaptcha_config, session=session)

    _log("      未配置远端打码平台，改用浏览器 hCaptcha 兜底 ...")
    browser_cfg = dict((init_ctx or {}).get("browser_challenge") or {})
    browser_cfg["auto_launch_browser"] = True
    browser_cfg.setdefault("headless", False)
    browser_cfg.setdefault("timeout_ms", 5 * 60 * 1000)
    token, ekey, _ = solve_stripe_hcaptcha_in_browser(
        hcaptcha_config,
        merchant_id=merchant_id or (init_ctx or {}).get("merchant_account_id", ""),
        locale=(locale_profile or {}).get("browser_locale", "en-US"),
        browser_cfg=browser_cfg,
    )
    return token, ekey


def _build_stripe_hcaptcha_parent_html(
    frame_id: str,
    wrapper_url: str,
    site_key: str,
    rqdata: str,
    merchant_id: str,
    locale: str,
    invisible: bool = False,
) -> str:
    visible_payload = {
        "sitekey": site_key,
        "rqdata": rqdata,
        "merchantId": merchant_id,
        "locale": locale,
        "headerText": "Verification required",
        "instructionText": "Complete captcha to continue",
        "showCloseButton": False,
    }
    invisible_init_payload = {
        "tag": "INITIALIZE_HCAPTCHA_INVISIBLE",
        "message": {
            "sitekey": site_key,
        },
    }
    invisible_execute_payload = {
        "tag": "EXECUTE_HCAPTCHA_INVISIBLE",
        "message": {
            "sitekey": site_key,
            "rqdata": rqdata,
            "data": {
                "merchant_id": merchant_id or "",
                "locale": locale or "",
                "flow": "passive_captcha",
                "captcha_vendor": "hcaptcha",
            },
        },
    }
    invisible_signal_payloads = [
        {
            "tag": "SEND_FRAUD_SIGNALS_HCAPTCHA_INVISIBLE",
            "message": {
                "type": "mouse",
                "eventName": "mousemove",
                "coordinates": {"x": 168, "y": 132},
            },
        },
        {
            "tag": "SEND_FRAUD_SIGNALS_HCAPTCHA_INVISIBLE",
            "message": {
                "type": "pointer",
                "eventName": "pointermove",
                "coordinates": {"x": 214, "y": 176},
            },
        },
        {
            "tag": "SEND_FRAUD_SIGNALS_HCAPTCHA_INVISIBLE",
            "message": {
                "type": "keyboard",
                "eventName": "keydown",
            },
        },
    ]
    payload_js = json.dumps(visible_payload, ensure_ascii=False)
    invisible_init_payload_js = json.dumps(invisible_init_payload, ensure_ascii=False)
    invisible_execute_payload_js = json.dumps(invisible_execute_payload, ensure_ascii=False)
    invisible_signal_payloads_js = json.dumps(invisible_signal_payloads, ensure_ascii=False)
    return f"""<!doctype html>
<html>
  <head>
    <meta charset="utf-8" />
    <title>Stripe hCaptcha Bridge</title>
    <style>
      body {{
        margin: 0;
        font-family: Arial, sans-serif;
        background: #f7f7f7;
      }}
      .shell {{
        padding: 16px;
      }}
      #status {{
        font-size: 14px;
        margin-bottom: 12px;
        color: #333;
      }}
      iframe {{
        width: 420px;
        height: 720px;
        border: 0;
        background: white;
      }}
      pre {{
        white-space: pre-wrap;
        word-break: break-word;
        font-size: 12px;
      }}
    </style>
  </head>
  <body>
    <div class="shell">
      <div id="status">Waiting for Stripe captcha frame…</div>
      <iframe id="stripeCaptchaFrame" src="{wrapper_url}"></iframe>
      <pre id="result"></pre>
    </div>
    <script>
      window.__stripeChallengeEvents = [];
      window.__stripeChallengeResult = null;
      window.__stripeChallengeCancelled = false;
      window.__stripeChallengeError = null;
      const frameID = {json.dumps(frame_id)};
      const invisibleMode = {json.dumps(bool(invisible))};
      const childPayload = {payload_js};
      const invisibleInitPayload = {invisible_init_payload_js};
      const invisibleExecutePayload = {invisible_execute_payload_js};
      const invisibleSignalPayloads = {invisible_signal_payloads_js};
      let invisibleInitialized = false;
      let invisibleExecuted = false;

      function setStatus(text) {{
        document.getElementById("status").textContent = text;
      }}

      function postToBridge(path, payload) {{
        fetch(path, {{
          method: "POST",
          headers: {{
            "Content-Type": "application/json",
          }},
          body: JSON.stringify(payload || {{}}),
          keepalive: true,
        }}).catch(() => {{}});
      }}

      function postToChild(source, origin, payload) {{
        source.postMessage({{
          type: "stripe-third-party-parent-to-child",
          frameID,
          payload,
        }}, origin);
      }}

      function postInvisibleInitialize(source, origin) {{
        if (invisibleInitialized) {{
          return;
        }}
        invisibleInitialized = true;
        setStatus("Initializing invisible hCaptcha…");
        postToBridge("/event", {{
          type: "invisible_initialize",
          payload: invisibleInitPayload,
        }});
        postToChild(source, origin, invisibleInitPayload);
      }}

      function postInvisibleExecute(source, origin) {{
        if (invisibleExecuted) {{
          return;
        }}
        invisibleExecuted = true;
        setStatus("Executing invisible hCaptcha…");
        invisibleSignalPayloads.forEach((signalPayload, idx) => {{
          setTimeout(() => postToChild(source, origin, signalPayload), 50 * idx);
        }});
        setTimeout(() => {{
          postToBridge("/event", {{
            type: "invisible_execute",
            payload: invisibleExecutePayload,
          }});
          postToChild(source, origin, invisibleExecutePayload);
        }}, 180);
      }}

      window.addEventListener("message", (event) => {{
        window.__stripeChallengeEvents.push({{
          origin: event.origin,
          data: event.data,
        }});

        const data = event.data || {{}};
        if (data.type === "stripe-third-party-frame-ready" && data.frameID === frameID) {{
          setStatus("Stripe captcha frame ready. Loading challenge…");
          postToBridge("/event", {{
            type: "frame_ready",
            origin: event.origin,
            frameID,
          }});
          if (invisibleMode) {{
            postInvisibleInitialize(event.source, event.origin);
          }} else {{
            postToChild(event.source, event.origin, childPayload);
          }}
          return;
        }}

        if (data.type !== "stripe-third-party-child-to-parent" || data.frameID !== frameID) {{
          return;
        }}

        const payload = data.payload || {{}};
        document.getElementById("result").textContent = JSON.stringify(payload, null, 2);

        postToBridge("/event", {{
          type: "child_payload",
          origin: event.origin,
          requestID: data.requestID || null,
          payload,
        }});

        if (invisibleMode) {{
          const tag = payload.tag || "";
          const value = payload.value || {{}};

          if (tag === "LOAD_HCAPTCHA_INVISIBLE") {{
            setStatus("Invisible hCaptcha loaded. Executing…");
            postInvisibleExecute(event.source, event.origin);
            return;
          }}

          if (tag === "SEND_COMPLETE_HCAPTCHA_INVISIBLE") {{
            setStatus("Invisible hCaptcha fraud signals delivered.");
            return;
          }}

          if (tag === "RESPONSE_HCAPTCHA_INVISIBLE") {{
            const solved = {{
              response: value.response || "",
              ekey: value.key || "",
              duration: value.duration || 0,
              raw: payload,
            }};
            setStatus("Invisible hCaptcha solved. You can close this window.");
            window.__stripeChallengeResult = solved;
            postToBridge("/result", solved);
            return;
          }}

          if (tag === "ERROR_HCAPTCHA_INVISIBLE") {{
            const err = {{
              error: value.error || "unknown_error",
              raw: payload,
            }};
            setStatus("Invisible hCaptcha failed: " + err.error);
            window.__stripeChallengeError = err;
            postToBridge("/error", err);
            return;
          }}

          return;
        }}

        if (payload.type === "event") {{
          setStatus("Stripe captcha event: " + payload.name);
          postToBridge("/event", payload);
        }} else if (payload.type === "response") {{
          setStatus("Challenge solved. You can close this window.");
          window.__stripeChallengeResult = payload;
          postToBridge("/result", payload);
        }} else if (payload.type === "cancel") {{
          setStatus("Challenge cancelled.");
          window.__stripeChallengeCancelled = true;
          postToBridge("/cancel", payload);
        }}
      }});
    </script>
  </body>
</html>
"""


def solve_stripe_hcaptcha_in_browser(
    hcaptcha_config: dict,
    merchant_id: str,
    locale: str,
    browser_cfg: dict | None = None,
    verify_url: str = "",
    verify_form_base: dict | None = None,
) -> tuple[str, str, dict | None]:
    """通过 Stripe 自带 HCaptcha 包装页获取 token。

    - `is_invisible=true` 时优先用于 passive captcha，通常希望浏览器自动执行后直接回传 token
    - `is_invisible=false` 时用于 challenge captcha，必要时可人工处理
    """
    browser_cfg = browser_cfg or {}
    timeout_ms = int(browser_cfg.get("timeout_ms", 5 * 60 * 1000))
    headless = bool(browser_cfg.get("headless", False))
    auto_click_checkbox = bool(browser_cfg.get("auto_click_checkbox", True))
    invisible = bool(hcaptcha_config.get("is_invisible", False))
    external_solver_cfg = dict(browser_cfg.get("external_solver") or {})
    if not invisible and verify_url and not bool(external_solver_cfg.get("enabled")):
        bundled_solver = os.path.join(
            os.path.dirname(os.path.abspath(__file__)),
            "hcaptcha_auto_solver.py",
        )
        python_candidates = [
            str(os.environ.get("CTFML_PYTHON") or "").strip(),
            "~/.venvs/ctfml/bin/python",
            sys.executable,
        ]
        solver_python = next((p for p in python_candidates if p and os.path.exists(p)), sys.executable)
        auto_vlm_cfg = dict(external_solver_cfg.get("vlm") or {})
        auto_vlm_cfg.setdefault("enabled", True)
        auto_vlm_cfg.setdefault("model", "gpt-5.4")
        auto_vlm_cfg.setdefault("base_url", "https://YOUR_VLM_ENDPOINT/api")
        auto_vlm_cfg.setdefault("api_key", "")
        auto_vlm_cfg.setdefault("timeout_s", 45)
        external_solver_cfg = {
            **external_solver_cfg,
            "enabled": True,
            "python": external_solver_cfg.get("python") or solver_python,
            "script": external_solver_cfg.get("script") or bundled_solver,
            "out_dir": external_solver_cfg.get("out_dir") or "/tmp/hcaptcha_auto_solver_live",
            "timeout_s": int(
                external_solver_cfg.get("timeout_s")
                or max(180, int(timeout_ms / 1000))
            ),
            "headed": bool(external_solver_cfg.get("headed", False)),
            "vlm": auto_vlm_cfg,
        }
        browser_cfg["external_solver"] = external_solver_cfg
        _log("      challenge 分支未携带 external_solver，已在 solve_stripe_hcaptcha_in_browser 内补齐内置 solver")
    external_solver_enabled = bool(external_solver_cfg.get("enabled")) and not invisible
    if external_solver_enabled:
        solver_timeout_s = int(external_solver_cfg.get("timeout_s") or max(180, int(timeout_ms / 1000)))
        min_timeout_ms = max(timeout_ms, solver_timeout_s * 1000 + 15_000)
        if min_timeout_ms != timeout_ms:
            _log(
                "      browser_challenge.timeout_ms 对 external_solver 过短，"
                f"自动从 {timeout_ms}ms 提升到 {min_timeout_ms}ms"
            )
            timeout_ms = min_timeout_ms
    auto_launch_browser_requested = bool(browser_cfg.get("auto_launch_browser", True))
    auto_launch_browser = auto_launch_browser_requested and not external_solver_enabled
    viewport = browser_cfg.get("viewport") or {"width": 1280, "height": 960}
    site_key = hcaptcha_config["site_key"]
    rqdata = hcaptcha_config.get("rqdata", "")
    proxy_url = str(browser_cfg.get("proxy_url") or "").strip()
    verify_url = (verify_url or "").strip()
    verify_form_base = dict(verify_form_base or {})
    browser_timezone = str(
        browser_cfg.get("browser_timezone")
        or browser_cfg.get("timezone")
        or DEFAULT_TIMEZONE
    )
    browser_accept_language = str(
        browser_cfg.get("accept_language")
        or _accept_language_for_locale(locale)
    )
    playwright_proxy = None
    _log(
        "      浏览器 hCaptcha 运行参数: "
        f"invisible={invisible} auto_launch={auto_launch_browser_requested} "
        f"external_solver={external_solver_enabled} headless={headless}"
    )
    if proxy_url:
        try:
            parsed_proxy = urllib.parse.urlsplit(proxy_url)
            proxy_host = parsed_proxy.hostname or ""
            proxy_scheme = parsed_proxy.scheme or "http"
            proxy_port = parsed_proxy.port
            if proxy_host:
                server = f"{proxy_scheme}://{proxy_host}"
                if proxy_port:
                    server += f":{proxy_port}"
                playwright_proxy = {
                    "server": server,
                    "bypass": "127.0.0.1,localhost",
                }
                proxy_user = urllib.parse.unquote(parsed_proxy.username or "")
                proxy_pass = urllib.parse.unquote(parsed_proxy.password or "")
                if proxy_user:
                    playwright_proxy["username"] = proxy_user
                if proxy_pass:
                    playwright_proxy["password"] = proxy_pass
        except Exception:
            playwright_proxy = None

    bridge_meta_path = browser_cfg.get("bridge_meta_path") or "/tmp/stripe_hcaptcha_bridge_latest.json"

    def _display_looks_usable(env: dict) -> bool:
        display = str(env.get("DISPLAY") or "").strip()
        if not display:
            return False
        probe_env = dict(env)
        for probe_cmd in (["xdpyinfo"], ["xset", "q"]):
            try:
                proc = subprocess.run(
                    probe_cmd,
                    env=probe_env,
                    stdout=subprocess.DEVNULL,
                    stderr=subprocess.DEVNULL,
                    timeout=3,
                    check=False,
                )
            except FileNotFoundError:
                continue
            except Exception:
                return False
            return proc.returncode == 0
        display_suffix = display.split(":", 1)[-1].split(".", 1)[0]
        if display_suffix.isdigit() and os.path.exists(f"/tmp/.X11-unix/X{display_suffix}"):
            return True
        return False

    with tempfile.TemporaryDirectory(prefix="stripe-hcaptcha-bridge-") as tmpdir:
        frame_id = str(uuid.uuid4())
        bridge_state = {
            "events": [],
            "result": None,
            "cancelled": False,
            "error": None,
        }
        result_event = threading.Event()
        cancel_event = threading.Event()
        error_event = threading.Event()

        def _persist_bridge_meta():
            try:
                bridge_meta = {
                    "bridge_url": f"{origin}/index.html",
                    "site_key": site_key,
                    "rqdata": rqdata,
                    "merchant_id": merchant_id,
                    "locale": locale,
                    "frame_id": frame_id,
                    "wrapper_url": wrapper_url,
                    "invisible": invisible,
                    "created_at": bridge_state.get("created_at") or int(time.time()),
                    "updated_at": int(time.time()),
                    "state": bridge_state,
                }
                with open(bridge_meta_path, "w", encoding="utf-8") as f:
                    json.dump(bridge_meta, f, ensure_ascii=False, indent=2)
                bridge_state["created_at"] = bridge_meta["created_at"]
            except Exception:
                pass

        class _QuietHandler(http.server.SimpleHTTPRequestHandler):
            def __init__(self, *args, **kwargs):
                super().__init__(*args, directory=tmpdir, **kwargs)

            def log_message(self, fmt, *args):
                return

            def _write_json(self, status: int, payload: dict):
                body = json.dumps(payload, ensure_ascii=False).encode("utf-8")
                self.send_response(status)
                self.send_header("Content-Type", "application/json; charset=utf-8")
                self.send_header("Content-Length", str(len(body)))
                self.end_headers()
                self.wfile.write(body)

            def do_POST(self):
                try:
                    length = int(self.headers.get("Content-Length", "0"))
                except ValueError:
                    length = 0
                raw_body = self.rfile.read(length) if length > 0 else b"{}"
                try:
                    payload = json.loads(raw_body.decode("utf-8") or "{}")
                except Exception:
                    payload = {}

                if self.path == "/event":
                    bridge_state["events"].append(payload)
                    _persist_bridge_meta()
                    self._write_json(200, {"ok": True})
                    return

                if self.path == "/result":
                    bridge_state["result"] = payload
                    _persist_bridge_meta()
                    result_event.set()
                    self._write_json(200, {"ok": True})
                    return

                if self.path == "/cancel":
                    bridge_state["cancelled"] = True
                    bridge_state["cancel_payload"] = payload
                    _persist_bridge_meta()
                    cancel_event.set()
                    self._write_json(200, {"ok": True})
                    return

                if self.path == "/error":
                    bridge_state["error"] = payload
                    _persist_bridge_meta()
                    error_event.set()
                    self._write_json(200, {"ok": True})
                    return

                self._write_json(404, {"error": "not found"})

        class _BridgeTCPServer(socketserver.ThreadingMixIn, socketserver.TCPServer):
            allow_reuse_address = True
            daemon_threads = True

        httpd = _BridgeTCPServer(("127.0.0.1", 0), _QuietHandler)
        port = httpd.server_address[1]
        origin = f"http://127.0.0.1:{port}"
        wrapper_url = _build_stripe_hcaptcha_url(
            invisible=invisible,
            frame_id=frame_id,
            origin=origin,
        )
        html = _build_stripe_hcaptcha_parent_html(
            frame_id=frame_id,
            wrapper_url=wrapper_url,
            site_key=site_key,
            rqdata=rqdata,
            merchant_id=merchant_id,
            locale=locale,
            invisible=invisible,
        )
        with open(os.path.join(tmpdir, "index.html"), "w", encoding="utf-8") as f:
            f.write(html)

        server_thread = threading.Thread(target=httpd.serve_forever, daemon=True)
        server_thread.start()

        try:
            _log(
                "      启用浏览器 "
                + ("passive captcha" if invisible else "challenge")
                + " 方案 ..."
            )
            _log(f"      本地桥接页: {origin}/index.html")
            _log("      如未自动拉起浏览器，请手动复制上面的本地桥接页地址到可用浏览器中打开。")
            try:
                _persist_bridge_meta()
                _log(f"      bridge 元数据已写入: {bridge_meta_path}")
            except Exception as e:
                _log(f"      bridge 元数据写入失败，忽略: {e}")

            browser = None
            page = None
            external_solver_proc = None
            external_solver_reader = None
            external_solver_exit_logged = False
            if external_solver_enabled:
                solver_headed = bool(external_solver_cfg.get("headed", False))
                solver_python = str(external_solver_cfg.get("python") or sys.executable)
                solver_script = str(
                    external_solver_cfg.get("script")
                    or os.path.join(os.path.dirname(os.path.abspath(__file__)), "hcaptcha_auto_solver.py")
                )
                if not os.path.isabs(solver_script):
                    solver_script = os.path.join(os.path.dirname(os.path.abspath(__file__)), solver_script)
                solver_timeout_s = int(
                    external_solver_cfg.get("timeout_s")
                    or max(90, int(timeout_ms / 1000))
                )
                solver_out_dir = str(
                    external_solver_cfg.get("out_dir")
                    or "/tmp/hcaptcha_auto_solver_live"
                )
                os.makedirs(solver_out_dir, exist_ok=True)
                solver_log_path = os.path.join(
                    solver_out_dir,
                    f"solver_stdout_{int(time.time() * 1000)}.log",
                )
                solver_vlm_cfg = dict(external_solver_cfg.get("vlm") or {})
                solver_cmd = [
                    solver_python,
                    "-u",
                    solver_script,
                    f"{origin}/index.html",
                    "--timeout",
                    str(solver_timeout_s),
                    "--out-dir",
                    solver_out_dir,
                ]
                if proxy_url:
                    solver_cmd.extend(["--proxy-url", proxy_url])
                if bool(solver_vlm_cfg.get("enabled", True)):
                    solver_cmd.extend(
                        [
                            "--vlm-base-url",
                            str(solver_vlm_cfg.get("base_url") or "https://YOUR_VLM_ENDPOINT/api"),
                            "--vlm-model",
                            str(solver_vlm_cfg.get("model") or "gpt-5.4"),
                            "--vlm-timeout",
                            str(int(solver_vlm_cfg.get("timeout_s") or 45)),
                        ]
                    )
                else:
                    solver_cmd.append("--no-vlm")
                extra_args = external_solver_cfg.get("extra_args") or []
                if isinstance(extra_args, (list, tuple)):
                    solver_cmd.extend(str(x) for x in extra_args if x not in (None, ""))

                solver_env = os.environ.copy()
                solver_tmpdir = str(external_solver_cfg.get("tmpdir") or "").strip()
                if solver_tmpdir:
                    solver_env["TMPDIR"] = solver_tmpdir
                solver_cmd_prefix = []
                if solver_headed and not _display_looks_usable(solver_env):
                    xvfb_run = shutil.which("xvfb-run")
                    if xvfb_run:
                        solver_cmd_prefix = [
                            xvfb_run,
                            "-a",
                            "--server-args=-screen 0 1280x960x24",
                        ]
                        _log("      external_solver headed 模式无可用 DISPLAY，自动改用 xvfb-run 启动虚拟显示。")
                    else:
                        solver_headed = False
                        _log("      external_solver headed 模式不可用，且系统无 xvfb-run，自动回退为 headless。")
                solver_vlm_api_key = str(solver_vlm_cfg.get("api_key") or "").strip()
                if solver_vlm_api_key:
                    solver_env["CTF_VLM_API_KEY"] = solver_vlm_api_key
                if solver_headed:
                    solver_cmd.append("--headed")
                if verify_url and verify_form_base:
                    solver_cmd.extend(["--verify-url", verify_url])
                    if verify_form_base.get("client_secret"):
                        solver_cmd.extend(["--verify-client-secret", str(verify_form_base["client_secret"])])
                    if verify_form_base.get("key"):
                        solver_cmd.extend(["--verify-key", str(verify_form_base["key"])])
                    if verify_form_base.get("_stripe_version"):
                        solver_cmd.extend(["--verify-stripe-version", str(verify_form_base["_stripe_version"])])
                    if verify_form_base.get("captcha_vendor_name"):
                        solver_cmd.extend(["--verify-captcha-vendor", str(verify_form_base["captcha_vendor_name"])])
                solver_cmd.extend(["--browser-locale", str(locale or "en-US")])
                solver_cmd.extend(["--browser-timezone", browser_timezone])
                solver_cmd.extend(["--accept-language", browser_accept_language])

                final_solver_cmd = [*solver_cmd_prefix, *solver_cmd]
                _log(
                    "      启动 external_solver: "
                    + " ".join(final_solver_cmd)
                )
                _log(f"      external_solver stdout 日志: {solver_log_path}")
                try:
                    external_solver_proc = subprocess.Popen(
                        final_solver_cmd,
                        stdout=subprocess.PIPE,
                        stderr=subprocess.STDOUT,
                        text=True,
                        bufsize=1,
                        cwd=os.path.dirname(solver_script) or None,
                        env=solver_env,
                    )

                    def _forward_external_solver_output():
                        try:
                            if external_solver_proc is None or external_solver_proc.stdout is None:
                                return
                            with open(solver_log_path, "a", encoding="utf-8") as solver_log_f:
                                for line in external_solver_proc.stdout:
                                    solver_log_f.write(line)
                                    solver_log_f.flush()
                                    line = line.rstrip()
                                    if line:
                                        _log(f"      [solver] {line}")
                        except Exception as e:
                            _log(f"      [solver] 输出转发失败，忽略: {e}")

                    external_solver_reader = threading.Thread(
                        target=_forward_external_solver_output,
                        daemon=True,
                    )
                    external_solver_reader.start()
                except Exception as e:
                    raise RuntimeError(f"启动 external_solver 失败: {e}") from e

            if external_solver_enabled and auto_launch_browser_requested:
                _log("      challenge 已启用 external_solver，内置 Playwright 自动拉起将跳过。")
            if auto_launch_browser:
                try:
                    from playwright.sync_api import sync_playwright

                    has_display = bool(os.environ.get("DISPLAY") or os.environ.get("WAYLAND_DISPLAY"))
                    effective_headless = headless or not has_display
                    if not has_display and not headless:
                        _log("      当前环境没有可用 DISPLAY，自动回退为 headless Playwright。")
                    if effective_headless or has_display:
                        playwright_ctx = sync_playwright().start()
                        launch_kwargs = {"headless": effective_headless}
                        if playwright_proxy:
                            launch_kwargs["proxy"] = playwright_proxy
                            _log(f"      浏览器桥接代理: {_describe_proxy_cfg(proxy_url)}")
                        browser = _launch_playwright_chromium(playwright_ctx, launch_kwargs)
                        browser_context = browser.new_context(
                            viewport=viewport,
                            user_agent=USER_AGENT,
                            locale=str(locale or "en-US"),
                            timezone_id=browser_timezone,
                            extra_http_headers={
                                "Accept-Language": browser_accept_language,
                                "Sec-CH-UA": '"Chromium";v="146", "Not-A.Brand";v="24", "Google Chrome";v="146"',
                                "Sec-CH-UA-Mobile": "?0",
                                "Sec-CH-UA-Platform": '"Windows"',
                                "Priority": "u=1, i",
                            },
                        )
                        page = browser_context.new_page()
                        page.goto(f"{origin}/index.html", wait_until="domcontentloaded", timeout=60_000)
                        _log(
                            "      已自动拉起本地浏览器桥接页。"
                            f" (headless={'true' if effective_headless else 'false'})"
                        )
                    else:
                        _log("      当前环境没有可用 DISPLAY，跳过 Playwright 拉起；请手动在有图形界面的浏览器中打开桥接页。")
                        playwright_ctx = None
                except Exception as e:
                    playwright_ctx = None
                    _log(f"      自动拉起浏览器失败，改为手动打开桥接页: {e}")
            else:
                playwright_ctx = None

            try:
                if page is not None and auto_click_checkbox and not invisible:
                    try:
                        checkbox_deadline = time.time() + 20
                        checkbox_frame = None
                        while time.time() < checkbox_deadline:
                            checkbox_frame = next(
                                (frame for frame in page.frames if "frame=checkbox" in frame.url),
                                None,
                            )
                            if checkbox_frame:
                                break
                            page.wait_for_timeout(500)
                        if checkbox_frame:
                            for selector in ["#checkbox", '[role="checkbox"]', 'div[aria-checked]']:
                                try:
                                    checkbox_frame.locator(selector).first.click(timeout=2_000)
                                    _log("      已自动点击 hCaptcha checkbox，等待后续 challenge ...")
                                    break
                                except Exception:
                                    continue
                    except Exception as e:
                        _log(f"      自动点击 checkbox 失败，继续等待人工处理: {e}")

                deadline = time.time() + (timeout_ms / 1000)
                logged_event_count = 0
                while time.time() < deadline:
                    events = bridge_state["events"]
                    while logged_event_count < len(events):
                        event_payload = events[logged_event_count]
                        logged_event_count += 1
                        event_type = event_payload.get("type", "event")
                        event_name = event_payload.get("name", "")
                        if event_type == "child_payload" and invisible:
                            tag = (
                                (event_payload.get("payload") or {}).get("tag")
                                or "unknown"
                            )
                            _log(f"      Stripe invisible payload: {tag}")
                            continue
                        if event_type == "frame_ready":
                            _log("      Stripe captcha bridge 已就绪，等待 challenge 加载 ...")
                        elif event_type == "invisible_initialize":
                            _log("      Stripe invisible captcha 初始化 ...")
                        elif event_type == "invisible_execute":
                            _log("      Stripe invisible captcha 开始执行 ...")
                        elif event_name:
                            _log(f"      Stripe captcha 事件: {event_name}")

                    if result_event.wait(timeout=1):
                        result = bridge_state.get("result") or {}
                        raw = result.get("raw") or {}
                        source = raw.get("source") or "bridge_postmessage"
                        if source != "network_checkcaptcha":
                            wait_deadline = time.time() + 1.5
                            while time.time() < wait_deadline:
                                time.sleep(0.1)
                                newer_result = bridge_state.get("result") or {}
                                newer_raw = newer_result.get("raw") or {}
                                newer_source = newer_raw.get("source") or "bridge_postmessage"
                                if newer_source == "network_checkcaptcha":
                                    _log("      bridge result 已出现，但随后拿到真实 checkcaptcha(pass=true) 结果，优先使用网络侧结果")
                                    result = newer_result
                                    raw = newer_raw
                                    source = newer_source
                                    break
                        browser_verify = raw.get("browser_verify") if isinstance(raw, dict) else None
                        if source == "network_checkcaptcha" and not browser_verify and verify_url:
                            wait_deadline = time.time() + 4.0
                            while time.time() < wait_deadline:
                                time.sleep(0.1)
                                newer_result = bridge_state.get("result") or {}
                                newer_raw = newer_result.get("raw") or {}
                                newer_browser_verify = newer_raw.get("browser_verify") if isinstance(newer_raw, dict) else None
                                if newer_browser_verify:
                                    result = newer_result
                                    raw = newer_raw
                                    browser_verify = newer_browser_verify
                                    _log("      已拿到同浏览器上下文内的 verify_challenge 响应")
                                    break
                        token = result.get("response", "")
                        ekey = result.get("ekey", "")
                        _log(
                            "      浏览器 challenge 已完成 "
                            f"(source={source}, token: {len(token)} chars, ekey: {len(ekey)} chars)"
                        )
                        _log(f"      {_describe_challenge_artifact('challenge_token', token)}")
                        _log(f"      {_describe_challenge_artifact('challenge_ekey', ekey)}")
                        if source == "network_checkcaptcha":
                            _log("      challenge 凭证来源: 真实 checkcaptcha(pass=true) 网络结果")
                        if browser_verify:
                            bv_status = browser_verify.get("status")
                            bv_text = str(browser_verify.get("text") or "")
                            _log(
                                "      浏览器内 verify_challenge: "
                                f"status={bv_status} body_len={len(bv_text)}"
                            )
                        return token, ekey, browser_verify

                    if external_solver_proc is not None:
                        rc = external_solver_proc.poll()
                        if rc is not None and not external_solver_exit_logged:
                            external_solver_exit_logged = True
                            _log(f"      external_solver 已退出 rc={rc}")
                            if rc != 0 and not bridge_state.get("result"):
                                raise RuntimeError(f"external_solver 失败 (rc={rc})")

                    if error_event.is_set() or bridge_state.get("error"):
                        err = bridge_state.get("error") or {}
                        raise RuntimeError(
                            "浏览器 challenge 返回错误: "
                            + json.dumps(err, ensure_ascii=False)[:500]
                        )

                    if cancel_event.is_set() or bridge_state.get("cancelled"):
                        raise RuntimeError("浏览器 challenge 被取消")

                raise TimeoutError(f"浏览器 challenge 超时 ({timeout_ms / 1000:.0f}s)")
            finally:
                if page is not None:
                    try:
                        page.close()
                    except Exception:
                        pass
                if browser is not None:
                    try:
                        browser.close()
                    except Exception:
                        pass
                if playwright_ctx is not None:
                    try:
                        playwright_ctx.stop()
                    except Exception:
                        pass
                if external_solver_proc is not None:
                    try:
                        if external_solver_proc.poll() is None:
                            external_solver_proc.terminate()
                            try:
                                external_solver_proc.wait(timeout=5)
                            except Exception:
                                external_solver_proc.kill()
                    except Exception:
                        pass
        finally:
            httpd.shutdown()
            httpd.server_close()


def _build_inline_payment_method_fields(
    card: dict,
    session_id: str,
    ctx: dict,
    runtime_version: str,
) -> dict:
    addr = card.get("address", {})
    payment_method_checkout_config_id = (
        ctx.get("payment_method_checkout_config_id")
        or ctx.get("config_id")
        or ""
    )
    elements_session_config_id = (
        ctx.get("elements_session_config_id")
        or str(uuid.uuid4())
    )
    return {
        "payment_method_data[type]": "card",
        "payment_method_data[allow_redisplay]": "unspecified",
        "payment_method_data[billing_details][name]": card["name"],
        "payment_method_data[billing_details][email]": card["email"],
        "payment_method_data[billing_details][address][country]": addr.get("country", "US"),
        "payment_method_data[billing_details][address][line1]": addr.get("line1", ""),
        "payment_method_data[billing_details][address][city]": addr.get("city", ""),
        "payment_method_data[billing_details][address][postal_code]": addr.get("postal_code", ""),
        "payment_method_data[billing_details][address][state]": addr.get("state", ""),
        "payment_method_data[card][number]": card["number"],
        "payment_method_data[card][cvc]": card["cvc"],
        "payment_method_data[card][exp_month]": str(card["exp_month"]).zfill(2),
        "payment_method_data[card][exp_year]": str(card["exp_year"])[-2:],
        "payment_method_data[pasted_fields]": ctx.get("pasted_fields", "number"),
        "payment_method_data[payment_user_agent]": (
            f"stripe.js/{runtime_version}; stripe-js-v3/{runtime_version}; "
            "payment-element; deferred-intent"
        ),
        "payment_method_data[referrer]": "https://chatgpt.com",
        "payment_method_data[time_on_page]": str(
            ctx.get("time_on_page", random.randint(25000, 55000))
        ),
        "payment_method_data[client_attribution_metadata][client_session_id]": ctx.get("stripe_js_id", str(uuid.uuid4())),
        "payment_method_data[client_attribution_metadata][checkout_session_id]": session_id,
        "payment_method_data[client_attribution_metadata][checkout_config_id]": payment_method_checkout_config_id,
        "payment_method_data[client_attribution_metadata][elements_session_id]": ctx.get("elements_session_id", _gen_elements_session_id()),
        "payment_method_data[client_attribution_metadata][elements_session_config_id]": elements_session_config_id,
        "payment_method_data[client_attribution_metadata][merchant_integration_source]": "elements",
        "payment_method_data[client_attribution_metadata][merchant_integration_subtype]": "payment-element",
        "payment_method_data[client_attribution_metadata][merchant_integration_version]": "2021",
        "payment_method_data[client_attribution_metadata][payment_intent_creation_flow]": "deferred",
        "payment_method_data[client_attribution_metadata][payment_method_selection_flow]": "automatic",
        "payment_method_data[client_attribution_metadata][merchant_integration_additional_elements][0]": "payment",
        "payment_method_data[client_attribution_metadata][merchant_integration_additional_elements][1]": "address",
    }


def create_payment_method(
    session: requests.Session,
    pk: str,
    card: dict,
    captcha_token: str,
    session_id: str,
    stripe_ver: str = STRIPE_VERSION_BASE,
    ctx: dict = None,
) -> str:
    ctx = ctx or {}
    guid = ctx.get("guid") or _gen_fingerprint()[0]
    muid = ctx.get("muid") or _gen_fingerprint()[0]
    sid  = ctx.get("sid")  or _gen_fingerprint()[0]
    addr = card.get("address", {})

    data = {
        "billing_details[name]": card["name"],
        "billing_details[email]": card["email"],
        "billing_details[address][country]": addr.get("country", "US"),
        "billing_details[address][line1]": addr.get("line1", ""),
        "billing_details[address][city]": addr.get("city", ""),
        "billing_details[address][postal_code]": addr.get("postal_code", ""),
        "billing_details[address][state]": addr.get("state", ""),
        "type": "card",
        "card[number]": card["number"],
        "card[cvc]": card["cvc"],
        "card[exp_year]": card["exp_year"],
        "card[exp_month]": card["exp_month"],
        "allow_redisplay": "unspecified",

        "payment_user_agent": "stripe.js/5412f474d5; stripe-js-v3/5412f474d5; payment-element; deferred-intent",
        "referrer": "https://chatgpt.com",
        # time_on_page: 模拟从页面加载到提交的真实耗时 (HAR: 31368ms / 249421ms)
        "time_on_page": str(ctx.get("time_on_page", random.randint(25000, 55000))),
        "client_attribution_metadata[client_session_id]": str(uuid.uuid4()),
        "client_attribution_metadata[checkout_session_id]": session_id,
        "client_attribution_metadata[merchant_integration_source]": "elements",
        "client_attribution_metadata[merchant_integration_subtype]": "payment-element",
        "client_attribution_metadata[merchant_integration_version]": "2021",
        "client_attribution_metadata[payment_intent_creation_flow]": "deferred",
        "client_attribution_metadata[payment_method_selection_flow]": "automatic",
        "guid": guid,
        "muid": muid,
        "sid": sid,
        "key": pk,
        "_stripe_version": stripe_ver,
    }
    if captcha_token:
        data["radar_options[hcaptcha_token]"] = captcha_token

    url = f"{STRIPE_API}/v1/payment_methods"
    _log("[4/6] 创建支付方式 (payment_method) ...")
    _log_request("POST", url, data=data, tag="[4/6] create_payment_method")
    resp = session.post(url, data=data, headers=_stripe_headers())
    _log_response(resp, tag="[4/6] create_payment_method")
    if resp.status_code != 200:
        raise RuntimeError(f"创建 payment_method 失败 [{resp.status_code}]: {resp.text[:500]}")

    pm = resp.json()
    pm_id = pm["id"]
    brand = pm.get("card", {}).get("display_brand", "unknown")
    last4 = pm.get("card", {}).get("last4", "????")
    _log(f"      成功: {pm_id}  ({brand} ****{last4})")
    return pm_id


def create_paypal_payment_method(
    session: requests.Session,
    pk: str,
    card: dict,
    session_id: str,
    stripe_ver: str = STRIPE_VERSION_BASE,
    ctx: dict = None,
) -> str:
    """创建 type=paypal 的 payment_method（不含卡号信息）"""
    ctx = ctx or {}
    guid = ctx.get("guid") or _gen_fingerprint()[0]
    muid = ctx.get("muid") or _gen_fingerprint()[0]
    sid  = ctx.get("sid")  or _gen_fingerprint()[0]
    addr = card.get("address", {})
    runtime_version = ctx.get("runtime_version") or DEFAULT_STRIPE_RUNTIME_VERSION
    stripe_js_id = ctx.get("stripe_js_id", str(uuid.uuid4()))
    elements_session_id = ctx.get("elements_session_id", _gen_elements_session_id())
    elements_session_config_id = (
        ctx.get("elements_session_config_id")
        or str(uuid.uuid4())
    )
    payment_method_checkout_config_id = (
        ctx.get("payment_method_checkout_config_id")
        or ctx.get("config_id")
        or ""
    )

    data = {
        "type": "paypal",
        "billing_details[name]": card["name"],
        "billing_details[email]": card["email"],
        "billing_details[address][country]": addr.get("country", "US"),
        "billing_details[address][line1]": addr.get("line1", ""),
        "billing_details[address][city]": addr.get("city", ""),
        "billing_details[address][postal_code]": addr.get("postal_code", ""),
        "billing_details[address][state]": addr.get("state", ""),
        "payment_user_agent": (
            f"stripe.js/{runtime_version}; stripe-js-v3/{runtime_version}; "
            "payment-element; deferred-intent"
        ),
        "referrer": "https://chatgpt.com",
        "time_on_page": str(ctx.get("time_on_page", random.randint(25000, 55000))),
        "client_attribution_metadata[client_session_id]": stripe_js_id,
        "client_attribution_metadata[checkout_session_id]": session_id,
        "client_attribution_metadata[checkout_config_id]": payment_method_checkout_config_id,
        "client_attribution_metadata[elements_session_id]": elements_session_id,
        "client_attribution_metadata[elements_session_config_id]": elements_session_config_id,
        "client_attribution_metadata[merchant_integration_source]": "elements",
        "client_attribution_metadata[merchant_integration_subtype]": "payment-element",
        "client_attribution_metadata[merchant_integration_version]": "2021",
        "client_attribution_metadata[payment_intent_creation_flow]": "deferred",
        "client_attribution_metadata[payment_method_selection_flow]": "automatic",
        "client_attribution_metadata[merchant_integration_additional_elements][0]": "payment",
        "client_attribution_metadata[merchant_integration_additional_elements][1]": "address",
        "guid": guid,
        "muid": muid,
        "sid": sid,
        "key": pk,
        "_stripe_version": stripe_ver,
    }

    url = f"{STRIPE_API}/v1/payment_methods"
    _log("[4/6] 创建 PayPal 支付方式 (payment_method type=paypal) ...")
    _log_request("POST", url, data=data, tag="[4/6] create_paypal_payment_method")
    resp = session.post(url, data=data, headers=_stripe_headers())
    _log_response(resp, tag="[4/6] create_paypal_payment_method")
    if resp.status_code != 200:
        raise RuntimeError(f"创建 PayPal payment_method 失败 [{resp.status_code}]: {resp.text[:500]}")

    pm = resp.json()
    pm_id = pm["id"]
    _log(f"      成功: {pm_id}  (paypal)")
    return pm_id


def _drive_gopay_from_redirect(
    redirect_url: str,
    cfg: dict,
    otp_file: str = "",
    session_id: str = "",
    fresh_info: dict | None = None,
) -> None:
    """从 pm-redirects.stripe.com URL 接管 → Midtrans linking → GoPay PIN/OTP → 扣款。

    复用 gopay 模块的 GoPayCharger.run_from_redirect。OTP 从 stdin（CLI）或
    file-watch（webui runner）取。
    """
    import sys as _sys
    from pathlib import Path as _Path
    here = _Path(__file__).resolve().parent
    if str(here) not in _sys.path:
        _sys.path.insert(0, str(here))
    import gopay as _gopay

    auth_cfg = _runtime_fresh_auth_overlay(cfg, fresh_info)
    cs_session = _gopay._build_chatgpt_session(auth_cfg)
    proxy = (cfg.get("proxy") or "").strip() or None
    gopay_cfg = cfg.get("gopay") or {}

    if otp_file:
        provider = _gopay.file_watch_otp_provider(_Path(otp_file), timeout=300.0)
    else:
        provider = _gopay.build_configured_otp_provider(
            gopay_cfg,
            fallback_provider=_gopay.cli_otp_provider,
            log=_log,
        )

    charger = _gopay.GoPayCharger(
        cs_session, gopay_cfg,
        otp_provider=provider, proxy=proxy,
        runtime_cfg=cfg.get("runtime"),
    )
    _log(f"      [gopay] 从 redirect 接管 → {redirect_url[:80]}...")
    result = charger.run_from_redirect(redirect_url, cs_id=session_id)
    _log(f"      [gopay] 完成: {result}")


def create_gopay_payment_method(
    session: requests.Session,
    pk: str,
    card: dict,
    session_id: str,
    stripe_ver: str = STRIPE_VERSION_BASE,
    ctx: dict = None,
) -> str:
    """创建 type=gopay 的 payment_method（印尼 e-wallet, ChatGPT Plus 用）"""
    ctx = ctx or {}
    guid = ctx.get("guid") or _gen_fingerprint()[0]
    muid = ctx.get("muid") or _gen_fingerprint()[0]
    sid  = ctx.get("sid")  or _gen_fingerprint()[0]
    addr = card.get("address", {}) if card else {}
    runtime_version = ctx.get("runtime_version") or DEFAULT_STRIPE_RUNTIME_VERSION
    stripe_js_id = ctx.get("stripe_js_id", str(uuid.uuid4()))
    elements_session_id = ctx.get("elements_session_id", _gen_elements_session_id())
    elements_session_config_id = (
        ctx.get("elements_session_config_id") or str(uuid.uuid4())
    )
    payment_method_checkout_config_id = (
        ctx.get("payment_method_checkout_config_id")
        or ctx.get("config_id")
        or ""
    )

    data = {
        "type": "gopay",
        "billing_details[name]": (card or {}).get("name") or "John Doe",
        "billing_details[email]": (card or {}).get("email") or "buyer@example.com",
        "billing_details[address][country]": addr.get("country") or "US",
        "billing_details[address][line1]": addr.get("line1") or "3110 Sunset Boulevard",
        "billing_details[address][city]": addr.get("city") or "Los Angeles",
        "billing_details[address][postal_code]": addr.get("postal_code") or "90026",
        "billing_details[address][state]": addr.get("state") or "CA",
        "payment_user_agent": (
            f"stripe.js/{runtime_version}; stripe-js-v3/{runtime_version}; "
            "payment-element; deferred-intent"
        ),
        "referrer": "https://chatgpt.com",
        "time_on_page": str(ctx.get("time_on_page", random.randint(25000, 55000))),
        "client_attribution_metadata[client_session_id]": stripe_js_id,
        "client_attribution_metadata[checkout_session_id]": session_id,
        "client_attribution_metadata[checkout_config_id]": payment_method_checkout_config_id,
        "client_attribution_metadata[elements_session_id]": elements_session_id,
        "client_attribution_metadata[elements_session_config_id]": elements_session_config_id,
        "client_attribution_metadata[merchant_integration_source]": "elements",
        "client_attribution_metadata[merchant_integration_subtype]": "payment-element",
        "client_attribution_metadata[merchant_integration_version]": "2021",
        "client_attribution_metadata[payment_intent_creation_flow]": "deferred",
        "client_attribution_metadata[payment_method_selection_flow]": "automatic",
        "client_attribution_metadata[merchant_integration_additional_elements][0]": "payment",
        "client_attribution_metadata[merchant_integration_additional_elements][1]": "address",
        "guid": guid,
        "muid": muid,
        "sid": sid,
        "key": pk,
        "_stripe_version": stripe_ver,
    }

    url = f"{STRIPE_API}/v1/payment_methods"
    _log("[4/6] 创建 GoPay 支付方式 (payment_method type=gopay) ...")
    _log_request("POST", url, data=data, tag="[4/6] create_gopay_payment_method")
    resp = session.post(url, data=data, headers=_stripe_headers())
    _log_response(resp, tag="[4/6] create_gopay_payment_method")
    if resp.status_code != 200:
        raise RuntimeError(f"创建 GoPay payment_method 失败 [{resp.status_code}]: {resp.text[:500]}")

    pm = resp.json()
    pm_id = pm["id"]
    _log(f"      成功: {pm_id}  (gopay)")
    return pm_id


def _solve_arkose_funcaptcha(api_key: str, public_key: str, page_url: str, timeout: int = 120) -> str:
    """调用远端打码平台解 Arkose FunCaptcha"""
    if not api_key:
        _log("      未配置打码平台 API key，无法解 Arkose")
        return ""
    _log(f"      提交 FunCaptcha 到打码平台 (pk={public_key[:20]}...)")
    import requests as _req
    # 创建任务
    create_resp = _req.post(_remote_captcha_url("/createTask"), json={
        "clientKey": api_key,
        "task": {
            "type": _captcha_task_type(_captcha_api_base(), "FunCaptchaTaskProxyless"),
            "websiteURL": page_url,
            "websitePublicKey": public_key,
        }
    }, timeout=30)
    result = create_resp.json()
    if result.get("errorId"):
        _log(f"      打码平台创建任务失败: {result.get('errorDescription', '')}")
        return ""
    task_id = result.get("taskId")
    _log(f"      打码平台 taskId: {task_id}")

    # 轮询结果
    deadline = time.time() + timeout
    while time.time() < deadline:
        time.sleep(5)
        poll_resp = _req.post(_remote_captcha_url("/getTaskResult"), json={
            "clientKey": api_key,
            "taskId": task_id,
        }, timeout=15)
        poll_result = poll_resp.json()
        status = poll_result.get("status", "")
        if status == "ready":
            token = poll_result.get("solution", {}).get("token", "")
            _log(f"      打码平台 FunCaptcha 解题成功")
            return token
        elif poll_result.get("errorId"):
            _log(f"      打码平台解题失败: {poll_result.get('errorDescription', '')}")
            return ""
        _log(f"      打码平台轮询中... status={status}")
    _log("      打码平台 FunCaptcha 超时")
    return ""


def _generate_fn_sync_data(email_text: str = "", password_text: str = "") -> str:
    """生成 PayPal fn_sync_data 设备指纹（键盘时序 + 屏幕信息）"""
    def _keystroke_timing(text: str) -> str:
        if not text:
            return ""
        parts = []
        for _ in text:
            di = random.randint(45, 170)
            ui = random.randint(25, 85)
            dk = random.randint(35, 110)
            uk = random.randint(15, 65)
            parts.append(f"Di{di}Ui{ui}Dk{dk}Uk{uk}")
        return ",".join(parts)

    payload = {
        "ts1": _keystroke_timing(email_text),
        "ts2": _keystroke_timing(password_text),
        "rDT": str(random.randint(30, 200)),
        "bP": "24",
        "wI": "1920",
        "wO": "1080",
    }
    inner = json.dumps(payload, separators=(",", ":"))
    return urllib.parse.quote(inner)


def _solve_remote_hcaptcha_paypal(
    api_key: str,
    site_key: str,
    page_url: str,
    timeout: int = 120,
) -> str:
    """通过远端打码平台解 PayPal 页面上的 hCaptcha（多策略尝试）"""
    if not api_key:
        _log("      [hCaptcha] 未配置 captcha API key")
        return ""

    # 多策略尝试：Enterprise → 普通 → 不同 URL
    strategies = [
        {"type": _captcha_task_type(_captcha_api_base(), "HCaptchaTaskProxyless"), "websiteURL": page_url,
         "websiteKey": site_key, "isEnterprise": True, "userAgent": USER_AGENT},
        {"type": _captcha_task_type(_captcha_api_base(), "HCaptchaTaskProxyless"), "websiteURL": page_url,
         "websiteKey": site_key, "userAgent": USER_AGENT},
        {"type": _captcha_task_type(_captcha_api_base(), "HCaptchaTaskProxyless"), "websiteURL": "https://www.paypal.com",
         "websiteKey": site_key, "isEnterprise": True, "userAgent": USER_AGENT},
    ]
    for idx, task_spec in enumerate(strategies):
        ent = task_spec.get("isEnterprise", False)
        _log(f"      [hCaptcha] 策略 {idx + 1}/{len(strategies)} (enterprise={ent}, url={task_spec['websiteURL'][:40]}...)")
        try:
            create_resp = requests.post(_remote_captcha_url("/createTask"), json={
                "clientKey": api_key, "task": task_spec,
            }, timeout=30)
            result = create_resp.json()
        except Exception as e:
            _log(f"      [hCaptcha] 请求异常: {e}")
            continue
        if result.get("errorId"):
            _log(f"      [hCaptcha] 创建失败: {result.get('errorDescription', '')}")
            continue
        task_id = result.get("taskId")
        _log(f"      [hCaptcha] taskId: {task_id}")
        deadline = time.time() + timeout
        while time.time() < deadline:
            time.sleep(5)
            try:
                poll_resp = requests.post(_remote_captcha_url("/getTaskResult"), json={
                    "clientKey": api_key, "taskId": task_id,
                }, timeout=15)
                poll_result = poll_resp.json()
            except Exception:
                continue
            status = poll_result.get("status", "")
            if status == "ready":
                token = poll_result.get("solution", {}).get("gRecaptchaResponse", "")
                _log(f"      [hCaptcha] 解题成功 (策略 {idx + 1}, token len={len(token)})")
                return token
            elif poll_result.get("errorId"):
                _log(f"      [hCaptcha] 失败: {poll_result.get('errorDescription', '')}")
                break
            _log(f"      [hCaptcha] 轮询中... status={status}")
        else:
            _log(f"      [hCaptcha] 策略 {idx + 1} 超时")
    _log("      [hCaptcha] 所有策略均失败")
    return ""


def _solve_remote_recaptcha_v3(
    api_key: str,
    site_key: str,
    page_url: str,
    action: str = "LOGIN",
    timeout: int = 60,
) -> str:
    """通过远端打码平台解 Google reCAPTCHA Enterprise v3"""
    if not api_key:
        return ""
    _log(f"      [reCAPTCHA v3] 提交到打码平台 ...")
    create_resp = requests.post(_remote_captcha_url("/createTask"), json={
        "clientKey": api_key,
        "task": {
            "type": _captcha_task_type(_captcha_api_base(), "RecaptchaV3EnterpriseTaskProxyless"),
            "websiteURL": page_url,
            "websiteKey": site_key,
            "pageAction": action,
        }
    }, timeout=30)
    result = create_resp.json()
    if result.get("errorId"):
        _log(f"      [reCAPTCHA v3] 创建失败: {result.get('errorDescription', '')}")
        return ""
    task_id = result.get("taskId")
    _log(f"      [reCAPTCHA v3] taskId: {task_id}")
    deadline = time.time() + timeout
    while time.time() < deadline:
        time.sleep(3)
        poll_resp = requests.post(_remote_captcha_url("/getTaskResult"), json={
            "clientKey": api_key, "taskId": task_id,
        }, timeout=15)
        poll_result = poll_resp.json()
        status = poll_result.get("status", "")
        if status == "ready":
            token = poll_result.get("solution", {}).get("gRecaptchaResponse", "")
            _log(f"      [reCAPTCHA v3] 解题成功")
            return token
        elif poll_result.get("errorId"):
            _log(f"      [reCAPTCHA v3] 失败: {poll_result.get('errorDescription', '')}")
            return ""
    _log("      [reCAPTCHA v3] 超时")
    return ""


def _paypal_full_login(
    http: requests.Session,
    approve_html: str,
    approve_url: str,
    paypal_cfg: dict,
    captcha_api_key: str,
    csrf: str,
    sid: str,
    flow_id: str,
    ctx_id: str,
    recaptcha_key: str,
) -> None:
    """完整 PayPal 登录（邮箱→密码→验证码→2FA）。成功后 http session 带有效 auth cookies。"""
    paypal_email = paypal_cfg["email"]
    paypal_password = paypal_cfg["password"]
    _log("      ═══════ PayPal 完整登录 ═══════")

    # [L1] POST /signin/load-resource → 建立 x-pp-s session cookie
    _log("      [L1] load-resource ...")
    lr_data = {
        "_csrf": csrf, "flowId": flow_id,
        "intent": "checkout", "_sessionID": sid,
    }
    resp_lr = http.post(
        "https://www.paypal.com/signin/load-resource", data=lr_data,
        headers={
            "X-Requested-With": "XMLHttpRequest",
            "Content-Type": "application/x-www-form-urlencoded",
            "Origin": "https://www.paypal.com",
            "Referer": approve_url,
        }, timeout=30,
    )
    _log(f"      [L1] load-resource status={resp_lr.status_code}")
    try:
        lr_json = resp_lr.json()
        if lr_json.get("nonce"):
            csrf = lr_json["nonce"]
    except Exception:
        pass

    # [L2] POST /signin (email)
    _log(f"      [L2] 提交邮箱: {paypal_email}")
    fn_data_email = _generate_fn_sync_data(paypal_email)
    email_form = {
        "splitLoginContext": "inputEmail",
        "login_email": paypal_email,
        "_csrf": csrf,
        "_sessionID": sid,
        "intent": "checkout",
        "flowId": flow_id,
        "ctxId": ctx_id or f"xo_ctx_{flow_id}",
        "fn_sync_data": fn_data_email,
        "locale.x": "zh_XC",
    }
    resp_email = http.post(
        "https://www.paypal.com/signin", data=email_form,
        headers={
            "Content-Type": "application/x-www-form-urlencoded",
            "Origin": "https://www.paypal.com",
            "Referer": approve_url,
            "X-Requested-With": "XMLHttpRequest",
            "Accept": "application/json, text/html, */*",
        }, timeout=30,
    )
    _log(f"      [L2] email status={resp_email.status_code}")
    # 更新 csrf
    try:
        ej = resp_email.json()
        if ej.get("nonce"):
            csrf = ej["nonce"]
        _log(f"      [L2] next: {ej.get('splitLoginContext', '?')}")
    except Exception:
        m = re.search(r'name="_csrf"\s+value="([^"]+)"', resp_email.text)
        if m:
            csrf = m.group(1)

    # [L3] (可选) reCAPTCHA Enterprise v3 — 提升信任评分
    if recaptcha_key and captcha_api_key:
        _log("      [L3] 解 reCAPTCHA Enterprise v3 ...")
        grc_token = _solve_remote_recaptcha_v3(
            captcha_api_key, recaptcha_key,
            "https://www.paypal.com/signin", action="LOGIN", timeout=60,
        )
        if grc_token:
            resp_grc = http.post(
                "https://www.paypal.com/auth/verifygrcadenterprise",
                data={
                    "grcV3EntToken": grc_token,
                    "_sessionID": sid,
                    "_csrf": csrf,
                    "action": "LOGIN",
                },
                headers={
                    "X-Requested-With": "XMLHttpRequest",
                    "Content-Type": "application/x-www-form-urlencoded",
                    "Origin": "https://www.paypal.com",
                }, timeout=30,
            )
            _log(f"      [L3] reCAPTCHA verify status={resp_grc.status_code}")
    else:
        _log("      [L3] 跳过 reCAPTCHA v3")

    # [L4] POST /signin (password)
    _log("      [L4] 提交密码 ...")
    fn_data_pwd = _generate_fn_sync_data(paypal_email, paypal_password)
    pwd_form = {
        "splitLoginContext": "inputPassword",
        "login_email": paypal_email,
        "login_password": paypal_password,
        "_csrf": csrf,
        "_sessionID": sid,
        "intent": "checkout",
        "flowId": flow_id,
        "ctxId": ctx_id or f"xo_ctx_{flow_id}",
        "fn_sync_data": fn_data_pwd,
        "locale.x": "zh_XC",
    }
    resp_pwd = http.post(
        "https://www.paypal.com/signin", data=pwd_form,
        headers={
            "Content-Type": "application/x-www-form-urlencoded",
            "Origin": "https://www.paypal.com",
            "Referer": approve_url,
        },
        allow_redirects=False, timeout=30,
    )
    _log(f"      [L4] password status={resp_pwd.status_code}")

    # ── 处理密码提交后的响应 ──
    request_id = ""
    _hash = ""
    current_resp = resp_pwd

    if resp_pwd.status_code == 200:
        pwd_html = resp_pwd.text
        # debug: 页面标题 + 关键标记
        _title = re.search(r'<title>(.*?)</title>', pwd_html)
        _log(f"      [L4-debug] title={_title.group(1) if _title else 'N/A'}")
        # 调试: dump 完整 HTML
        try:
            with open("/tmp/paypal_pwd_resp.html", "w", encoding="utf-8") as _df:
                _df.write(pwd_html)
            _log("      [L4-debug] 已保存 /tmp/paypal_pwd_resp.html")
        except Exception:
            pass
        has_error = bool(re.search(r'(?:incorrectPassword|loginError|captcha)', pwd_html, re.I))
        has_hcaptcha_tag = "hcaptcha" in pwd_html.lower()
        _log(f"      [L4-debug] hasError={has_error} hasHCaptcha={has_hcaptcha_tag} len={len(pwd_html)}")
        m = re.search(r'name="_requestId"\s+value="([^"]+)"', pwd_html)
        if m:
            request_id = m.group(1)
        m = re.search(r'name="_hash"\s+value="([^"]+)"', pwd_html)
        if m:
            _hash = m.group(1)
        m = re.search(r'name="_csrf"\s+value="([^"]+)"', pwd_html)
        if m:
            csrf = m.group(1)
        _log(f"      [L4-debug] requestId={bool(request_id)} hash={bool(_hash)}")

        # 检查是否需要 hCaptcha
        needs_hcaptcha = has_hcaptcha_tag or bool(request_id)
        if needs_hcaptcha:
            if not captcha_api_key:
                raise RuntimeError("PayPal 需要 hCaptcha 但未配置验证码 API key")
            # 提取 sitekey（可能在 HTML 中）
            hcaptcha_sitekey = ""
            m = re.search(r'data-sitekey="([^"]+)"', pwd_html)
            if m:
                hcaptcha_sitekey = m.group(1)
            if not hcaptcha_sitekey:
                hcaptcha_sitekey = "bf07db68-5c2e-42e8-8779-ea8384890eea"

            _log(f"      [L5] 需要 hCaptcha (sitekey={hcaptcha_sitekey[:20]}...)")
            hcaptcha_token = _solve_remote_hcaptcha_paypal(
                captcha_api_key, hcaptcha_sitekey,
                "https://www.paypal.com/signin", timeout=120,
            )
            if not hcaptcha_token:
                raise RuntimeError("PayPal hCaptcha 解题失败")

            hcaptcha_form = {
                "_csrf": csrf,
                "_requestId": request_id,
                "_hash": _hash,
                "_sessionID": sid,
                "hcaptcha": hcaptcha_token,
                "_adsChallengeType": "visual-challenge",
                "hcaptcha_eval": str(random.randint(200, 600)),
                "hcaptcha_render": str(random.randint(100, 300)),
                "hcaptcha_verification": str(random.randint(5000, 15000)),
            }
            current_resp = http.post(
                "https://www.paypal.com/signin", data=hcaptcha_form,
                headers={
                    "Content-Type": "application/x-www-form-urlencoded",
                    "Origin": "https://www.paypal.com",
                    "Referer": approve_url,
                },
                allow_redirects=False, timeout=30,
            )
            _log(f"      [L5] hCaptcha submit status={current_resp.status_code}")

    # ── 跟随重定向链 ──
    for _ in range(10):
        if current_resp.status_code not in (301, 302, 303, 307, 308):
            break
        loc = current_resp.headers.get("Location", "")
        if not loc:
            break
        if loc.startswith("/"):
            loc = f"https://www.paypal.com{loc}"
        _log(f"      → redirect: {loc[:100]}")
        current_resp = http.get(loc, allow_redirects=False, timeout=30)

    current_url = getattr(current_resp, "url", "") or ""
    current_html = current_resp.text

    # ── 处理 2FA (authflow) ──
    if "/authflow" in current_url or "authflow" in current_html[:5000]:
        _log("      [L6] 进入 2FA 流程 ...")
        af_csrf = ""
        af_sid = ""
        af_doc_id = ""
        for pat in [r'"_csrf"\s*:\s*"([^"]+)"', r'name="_csrf"\s+value="([^"]+)"',
                    r'"csrfToken"\s*:\s*"([^"]+)"']:
            m = re.search(pat, current_html)
            if m:
                af_csrf = m.group(1)
                break
        m = re.search(r'"anw_sid"\s*:\s*"([^"]+)"', current_html)
        if m:
            af_sid = m.group(1)
        for pat in [r'"authflowDocumentId"\s*:\s*"([^"]+)"',
                    r'"documentId"\s*:\s*"([^"]+)"']:
            m = re.search(pat, current_html)
            if m:
                af_doc_id = m.group(1)
                break
        _log(f"      [L6] csrf={af_csrf[:15]}... anw_sid={af_sid[:15]}... docId={af_doc_id[:15]}...")

        # SELECT email challenge
        _log("      [L6-1] 选择邮箱验证 ...")
        select_body = {
            "_csrf": af_csrf,
            "anw_sid": af_sid,
            "authflowDocumentId": af_doc_id,
            "action": "SELECT_CHALLENGE",
            "selectedChallengeType": "email",
            "isCheckoutFlow": True,
            "fn_sync_data": _generate_fn_sync_data(),
        }
        resp_select = http.put(
            "https://www.paypal.com/authflow/challenges/email",
            json=select_body,
            headers={
                "Content-Type": "application/json",
                "X-Requested-With": "XMLHttpRequest",
                "Origin": "https://www.paypal.com",
                "Referer": current_url,
            }, timeout=30,
        )
        _log(f"      [L6-1] select status={resp_select.status_code}")
        try:
            sel_json = resp_select.json()
            af_doc_id = sel_json.get("authflowDocumentId", af_doc_id)
            af_csrf = sel_json.get("_csrf", af_csrf)
        except Exception:
            pass

        # 获取 OTP
        _log("      [L6-2] 等待 PayPal OTP ...")
        otp = _fetch_paypal_otp(paypal_cfg, timeout=90)
        if not otp:
            raise RuntimeError("PayPal 2FA OTP 获取失败")
        _log(f"      [L6-2] OTP: {otp}")

        # 提交 OTP
        answer_body = {
            "_csrf": af_csrf,
            "anw_sid": af_sid,
            "authflowDocumentId": af_doc_id,
            "action": "ANSWER",
            "answer": otp,
            "selectedChallengeType": "email",
            "isCheckoutFlow": True,
            "challengeStartTime": str(int(time.time() * 1000)),
        }
        resp_answer = http.put(
            "https://www.paypal.com/authflow/challenges/email",
            json=answer_body,
            headers={
                "Content-Type": "application/json",
                "X-Requested-With": "XMLHttpRequest",
                "Origin": "https://www.paypal.com",
                "Referer": current_url,
            }, timeout=30,
        )
        _log(f"      [L6-3] submit OTP status={resp_answer.status_code}")
        try:
            ans_json = resp_answer.json()
            for ch in ans_json.get("challenges", []):
                if ch.get("challengeType") == "email":
                    ch_status = ch.get("status", "")
                    _log(f"      [L6-3] challenge status: {ch_status}")
                    if ch_status != "PASSED":
                        raise RuntimeError(f"PayPal 2FA 验证失败: {ch_status}")
        except RuntimeError:
            raise
        except Exception:
            _log("      [L6-3] 无法解析 OTP 响应，继续")

        # 回到 signin/return
        _log("      [L6-4] signin/return ...")
        resp_return = http.get(
            f"https://www.paypal.com/signin/return?flowFrom=anw-stepup&ctxId={ctx_id}",
            allow_redirects=True, timeout=30,
        )
        _log(f"      [L6-4] 最终 URL: {resp_return.url[:100]}")

    _log("      ═══════ PayPal 登录完成 ═══════")


def _safe_screenshot(page, path: str):
    """取截图，失败不影响主流程"""
    try:
        page.screenshot(path=path, timeout=5000)
    except Exception:
        pass


def _camoufox_proxy_from_url(proxy_url: str, *, relay_port: int = 18899) -> dict | None:
    """Convert the project proxy URL into the shape Camoufox expects."""
    proxy_url = str(proxy_url or "").strip()
    if not proxy_url:
        return None
    from urllib.parse import urlparse as _urlparse
    pp = _urlparse(proxy_url)
    if pp.scheme in ("socks5", "socks5h") and pp.username:
        import socket as _sock
        try:
            with _sock.create_connection(("127.0.0.1", relay_port), timeout=2):
                pass
            _log(f"      [Browser] proxy: gost relay 127.0.0.1:{relay_port}")
            return {"server": f"socks5://127.0.0.1:{relay_port}"}
        except Exception:
            _log(f"      [Browser] 需要 gost 中继: gost -L=socks5://:{relay_port} -F={proxy_url}")
            return None
    if not pp.scheme or not pp.hostname:
        return None
    if pp.hostname in ("127.0.0.1", "localhost", "::1") and pp.port:
        import socket as _sock
        try:
            # A dead local relay leaves Camoufox on a blank loading page; fail
            # before opening the visible browser so the operator sees the cause.
            with _sock.create_connection((pp.hostname, pp.port), timeout=2):
                pass
        except Exception as e:
            raise RuntimeError(f"本地代理未监听: {pp.hostname}:{pp.port}，无法打开 checkout 页面") from e
    proxy = {"server": f"{pp.scheme}://{pp.hostname}:{pp.port}"}
    if pp.username:
        proxy["username"] = pp.username
    if pp.password:
        proxy["password"] = pp.password
    _log(f"      [Browser] proxy: {pp.hostname}:{pp.port}")
    return proxy


def _gm_xmlhttp_request_for_checkout(browser_cfg: dict, payload: dict) -> dict:
    """Provide the Tampermonkey GM_xmlhttpRequest API from Python, avoiding page CORS limits."""
    method = str((payload or {}).get("method") or "GET").upper()
    url = str((payload or {}).get("url") or "").strip()
    parsed = urllib.parse.urlparse(url)
    allowed_hosts = browser_cfg.get("user_script_connect_hosts") or ["meiguodizhi.com", "www.meiguodizhi.com"]
    allowed = {str(host or "").strip().lower() for host in allowed_hosts if str(host or "").strip()}
    if parsed.hostname and parsed.hostname.lower() not in allowed:
        raise RuntimeError(f"GM_xmlhttpRequest host not allowed: {parsed.hostname}")
    headers = payload.get("headers") if isinstance(payload.get("headers"), dict) else {}
    timeout = float(browser_cfg.get("user_script_request_timeout", 20) or 20)
    resp = requests.request(method, url, headers=headers, data=payload.get("data") or None, timeout=timeout)
    return {
        "status": resp.status_code,
        "statusText": resp.reason,
        "responseText": resp.text,
        "finalUrl": resp.url,
        "responseHeaders": "\n".join(f"{k}: {v}" for k, v in resp.headers.items()),
    }


def _checkout_env_or_browser_text(browser_cfg: dict, browser_name: str, env_name: str) -> str:
    """Read checkout textarea config with WebUI env taking precedence over JSON defaults."""
    env_value = os.environ.get(env_name)
    if env_value is not None:
        return str(env_value or "").strip()
    return str((browser_cfg or {}).get(browser_name) or "").strip()


def _parse_checkout_sms_pool(text: str) -> list[dict]:
    """Parse rows like '+19432874284----https://...' for PayPal phone verification."""
    pool: list[dict] = []
    for raw_line in str(text or "").splitlines():
        line = raw_line.strip()
        if not line:
            continue
        if "----" in line:
            phone, url = line.split("----", 1)
        elif "|" in line:
            phone, url = line.split("|", 1)
        else:
            continue
        phone = phone.strip()
        url = url.strip()
        digits = re.sub(r"\D+", "", phone)
        if not digits or not url:
            continue
        paypal_phone = digits[1:] if digits.startswith("1") and len(digits) == 11 else digits
        pool.append({
            "phone": phone,
            "phone_digits": digits,
            "paypal_phone": paypal_phone,
            "url": url,
        })
    return pool


def _normalize_checkout_card_key(key: str) -> str:
    """Map pasted card labels to the small field set the browser helper needs."""
    cleaned = re.sub(r"[\s_\-]+", " ", str(key or "").strip().upper())
    if cleaned == "NUMBER":
        return "number"
    if cleaned in {"CVV", "CVC", "CVV/CVC", "CVV CVC"}:
        return "cvv"
    if cleaned == "EXPIRY":
        return "expiry"
    if cleaned == "NAME":
        return "name"
    if cleaned == "EMAIL":
        return "email"
    if cleaned == "ADDRESS":
        return "address"
    if cleaned == "COUNTRY":
        return "country"
    if cleaned == "BRAND":
        return "brand"
    return ""


def _normalize_checkout_card_expiry(value: str) -> str:
    """Convert '06/2028' into the PayPal-style '06 / 28' text."""
    match = re.search(r"(\d{1,2})\s*[/\-\s]\s*(\d{2,4})", str(value or ""))
    if not match:
        return str(value or "").strip()
    month = int(match.group(1))
    year = match.group(2)
    yy = year[-2:]
    return f"{month:02d} / {yy}"


def _checkout_card_from_mapping(source: dict) -> dict:
    def pick(*names: str) -> str:
        normalized = {
            re.sub(r"[^A-Z0-9]+", "", str(k).upper()): v
            for k, v in source.items()
        }
        for name in names:
            value = normalized.get(re.sub(r"[^A-Z0-9]+", "", name.upper()))
            if value is not None:
                return str(value).strip()
        return ""

    expiry = pick("expiry", "expiration", "expirationDate", "expiration_date", "expDate", "exp")
    if not expiry:
        month = pick("exp_month", "expMonth", "month", "mm")
        year = pick("exp_year", "expYear", "year", "yyyy", "yy")
        if month and year:
            expiry = f"{month}/{year}"

    return {
        "number": re.sub(r"\D+", "", pick("number", "cardNumber", "card_number", "card no", "cc", "card", "creditCardNumber", "credit_card_number")),
        "name": pick("name", "cardholder", "cardholderName", "card holder"),
        "email": pick("email", "mail", "emailAddress", "email_address"),
        "address": pick("address", "billingAddress", "address1", "line1", "billingLine1"),
        "cvv": re.sub(r"\D+", "", pick("cvv", "cvc", "cvv/cvc", "cvv2", "cvc2", "securityCode")),
        "expiry": _normalize_checkout_card_expiry(expiry),
    }


def _parse_checkout_card_json_pool(text: str) -> list[dict]:
    raw = str(text or "").strip()
    if not raw or raw[0] not in "[{":
        return []

    decoder = json.JSONDecoder()
    values = []
    pos = 0
    while pos < len(raw):
        while pos < len(raw) and raw[pos].isspace():
            pos += 1
        if pos >= len(raw):
            break
        try:
            value, pos = decoder.raw_decode(raw, pos)
        except ValueError:
            return []
        values.append(value)

    def collect(value) -> list[dict]:
        if isinstance(value, list):
            out: list[dict] = []
            for item in value:
                out.extend(collect(item))
            return out
        if isinstance(value, dict):
            nested = (
                value.get("cards") or value.get("Cards") or value.get("creditCard")
                or value.get("CreditCard") or value.get("data") or value.get("result")
                or value.get("results")
            )
            if isinstance(nested, list):
                return collect(nested)
            card = _checkout_card_from_mapping(value)
            return [card] if card["number"] else []
        return []

    cards: list[dict] = []
    for value in values:
        cards.extend(collect(value))
    return cards


def _parse_checkout_card_pool(text: str) -> list[dict]:
    """Parse JSON arrays or legacy card blocks and keep only fields the page can fill."""
    json_cards = _parse_checkout_card_json_pool(text)
    if json_cards:
        return json_cards

    cards: list[dict] = []
    current: dict = {}

    def flush_current() -> None:
        if current.get("number"):
            card = _checkout_card_from_mapping(current)
            if card["number"]:
                cards.append(card)

    for raw_line in str(text or "").replace("\xa0", " ").splitlines():
        line = raw_line.strip()
        if not line:
            continue
        marker = re.match(r"^\d+\.\s*(.*)$", line)
        if marker:
            flush_current()
            current = {}
            line = marker.group(1).strip()
            if not line:
                continue
        match = re.match(r"^([A-Za-z][A-Za-z/\s_-]*?)\s*[:：]\s*(.+)$", line)
        if not match:
            continue
        key = _normalize_checkout_card_key(match.group(1))
        if not key:
            continue
        current[key] = match.group(2).strip()
    flush_current()
    return cards


def _checkout_cards_from_payment_config(cfg: dict) -> list[dict]:
    """Use the main payment cards as the Firefox checkout fallback card pool."""
    cards: list[dict] = []
    for item in (cfg or {}).get("cards") or []:
        if not isinstance(item, dict):
            continue
        source = dict(item)
        if source.get("cvc") and not source.get("cvv"):
            source["cvv"] = source.get("cvc")
        if not source.get("expiry") and (source.get("exp_month") or source.get("exp_year")):
            source["expiry"] = f"{source.get('exp_month', '')}/{source.get('exp_year', '')}"
        address = source.get("address")
        if isinstance(address, dict):
            # PayPal's visible form wants the street line, not the whole billing-address object.
            source["address"] = address.get("line1") or address.get("address1") or address.get("street") or ""
        card = _checkout_card_from_mapping(source)
        if card.get("number"):
            cards.append(card)
    return cards


def _checkout_card_use_limit(browser_cfg: dict) -> int:
    """Read the per-card checkout usage limit, defaulting to one fill per card."""
    raw = (
        os.environ.get("PAYPAL_CHECKOUT_CARD_USE_LIMIT")
        if os.environ.get("PAYPAL_CHECKOUT_CARD_USE_LIMIT") is not None
        else (browser_cfg or {}).get("checkout_card_use_limit", 1)
    )
    try:
        return max(1, int(raw))
    except Exception:
        return 1


def _checkout_card_number(card: dict) -> str:
    """Use the card number as the stable key for usage and exhaustion state."""
    return re.sub(r"\D+", "", str((card or {}).get("number") or ""))


_US_STATE_TO_ABBR = {
    "ALABAMA": "AL", "ALASKA": "AK", "ARIZONA": "AZ", "ARKANSAS": "AR", "CALIFORNIA": "CA",
    "COLORADO": "CO", "CONNECTICUT": "CT", "DELAWARE": "DE", "FLORIDA": "FL", "GEORGIA": "GA",
    "HAWAII": "HI", "IDAHO": "ID", "ILLINOIS": "IL", "INDIANA": "IN", "IOWA": "IA",
    "KANSAS": "KS", "KENTUCKY": "KY", "LOUISIANA": "LA", "MAINE": "ME", "MARYLAND": "MD",
    "MASSACHUSETTS": "MA", "MICHIGAN": "MI", "MINNESOTA": "MN", "MISSISSIPPI": "MS",
    "MISSOURI": "MO", "MONTANA": "MT", "NEBRASKA": "NE", "NEVADA": "NV", "NEW HAMPSHIRE": "NH",
    "NEW JERSEY": "NJ", "NEW MEXICO": "NM", "NEW YORK": "NY", "NORTH CAROLINA": "NC",
    "NORTH DAKOTA": "ND", "OHIO": "OH", "OKLAHOMA": "OK", "OREGON": "OR", "PENNSYLVANIA": "PA",
    "RHODE ISLAND": "RI", "SOUTH CAROLINA": "SC", "SOUTH DAKOTA": "SD", "TENNESSEE": "TN",
    "TEXAS": "TX", "UTAH": "UT", "VERMONT": "VT", "VIRGINIA": "VA", "WASHINGTON": "WA",
    "WEST VIRGINIA": "WV", "WISCONSIN": "WI", "WYOMING": "WY",
    "DISTRICT OF COLUMBIA": "DC",
}

_CHECKOUT_US_BILLING_ADDRESS_FALLBACK_POOL = (
    {
        "country": "US",
        "line1": "101 Mission St",
        "city": "San Francisco",
        "state": "CA",
        "postal_code": "94105",
    },
    {
        "country": "US",
        "line1": "350 5th Ave",
        "city": "New York",
        "state": "NY",
        "postal_code": "10118",
    },
    {
        "country": "US",
        "line1": "1100 Congress Ave",
        "city": "Austin",
        "state": "TX",
        "postal_code": "78701",
    },
    {
        "country": "US",
        "line1": "1600 Pennsylvania Ave NW",
        "city": "Washington",
        "state": "DC",
        "postal_code": "20500",
    },
    {
        "country": "US",
        "line1": "200 S Biscayne Blvd",
        "city": "Miami",
        "state": "FL",
        "postal_code": "33131",
    },
    {
        "country": "US",
        "line1": "600 4th Ave",
        "city": "Seattle",
        "state": "WA",
        "postal_code": "98104",
    },
)


def _normalize_checkout_state(value: str, country: str = "US") -> str:
    """Normalize full US state names to Stripe's two-letter values when possible."""
    text = str(value or "").strip()
    if not text:
        return ""
    if str(country or "").upper() == "US":
        upper = re.sub(r"\s+", " ", text.upper())
        if upper in _US_STATE_TO_ABBR:
            return _US_STATE_TO_ABBR[upper]
        if re.fullmatch(r"[A-Z]{2}", upper):
            return upper
    return text


def _normalize_checkout_billing_address_source(source: dict, fallback: dict, browser_cfg: dict | None = None) -> dict:
    """Normalize one billing address source into the fields PayPal/Stripe expect."""
    source = source if isinstance(source, dict) else {}
    fallback = fallback if isinstance(fallback, dict) else _CHECKOUT_US_BILLING_ADDRESS_FALLBACK_POOL[0]
    browser_cfg = browser_cfg if isinstance(browser_cfg, dict) else {}

    def pick(*names: str) -> str:
        for name in names:
            value = source.get(name)
            if value not in (None, ""):
                return str(value).strip()
        for name in names:
            value = browser_cfg.get(f"checkout_billing_{name}")
            if value not in (None, ""):
                return str(value).strip()
        return ""

    country = (pick("country") or fallback.get("country") or "US").upper()
    postal = pick("postal_code", "postal", "zip", "zipcode")
    postal_digits = re.sub(r"\D+", "", postal)
    if country == "US" and len(postal_digits) >= 5:
        postal = postal_digits[:5]

    address = {
        "country": country,
        "line1": pick("line1", "address", "street", "address1") or fallback.get("line1") or "101 Mission St",
        "city": pick("city", "locality") or fallback.get("city") or "San Francisco",
        "state": _normalize_checkout_state(pick("state", "province", "region") or fallback.get("state") or "CA", country),
        "postal_code": postal or fallback.get("postal_code") or "94105",
    }
    return address


def _checkout_billing_address_for_browser(browser_cfg: dict) -> dict:
    """Return the primary billing address for hosted checkout's manual address fields."""
    raw = (browser_cfg or {}).get("checkout_billing_address")
    source = raw if isinstance(raw, dict) else {}
    return _normalize_checkout_billing_address_source(
        source,
        _CHECKOUT_US_BILLING_ADDRESS_FALLBACK_POOL[0],
        browser_cfg,
    )


def _checkout_billing_address_pool_for_browser(browser_cfg: dict) -> list[dict]:
    """Return the primary address followed by coherent US fallbacks for PayPal retries."""
    entries = [_checkout_billing_address_for_browser(browser_cfg), *_CHECKOUT_US_BILLING_ADDRESS_FALLBACK_POOL]
    pool: list[dict] = []
    seen: set[tuple[str, str, str, str, str]] = set()
    for entry in entries:
        address = _normalize_checkout_billing_address_source(
            entry,
            _CHECKOUT_US_BILLING_ADDRESS_FALLBACK_POOL[0],
        )
        key = (
            address["country"].upper(),
            address["line1"].strip().lower(),
            address["city"].strip().lower(),
            address["state"].strip().upper(),
            address["postal_code"].strip().upper(),
        )
        if key in seen:
            continue
        seen.add(key)
        pool.append(address)
    return pool


def _checkout_card_pool_state_path() -> str:
    """Keep generated checkout cards separate from the older round-robin index file."""
    return os.path.join(_OUTPUT_DIR, "paypal_checkout_card_pool_state.json")


def _checkout_empty_card_pool_state() -> dict:
    """Return the on-disk shape used for generated cards and per-card usage counters."""
    return {
        "generated_cards": [],
        "generated_usage": {},
        "generated_fetched_total": 0,
        "generated_used_total": 0,
        "generated_last_fetch_count": 0,
        "generated_used_since_last_fetch": 0,
        "generated_refill_count": 0,
        "manual_usage": {},
        "manual_used_total": 0,
        "manual_exhausted": [],
        "manual_source_hash": "",
        "cursor": 0,
        "selection_count": 0,
        "last_selected_source": "",
        "last_selected_last4": "",
        "last_selected_at": "",
    }


def _checkout_state_int(value, default: int = 0) -> int:
    """Parse persisted counters defensively because users may edit the JSON by hand."""
    try:
        return int(value)
    except Exception:
        return default


def _load_checkout_card_pool_state() -> dict:
    """Load card pool state defensively so a corrupt file does not block checkout."""
    state = _checkout_empty_card_pool_state()
    try:
        loaded = json.loads(open(_checkout_card_pool_state_path(), "r", encoding="utf-8").read())
    except Exception:
        return state
    if not isinstance(loaded, dict):
        return state
    cursor = _checkout_state_int(loaded.get("cursor"), 0)
    generated_cards = loaded.get("generated_cards") if isinstance(loaded.get("generated_cards"), list) else []
    generated_used_total = _checkout_state_int(loaded.get("generated_used_total"), 0)
    generated_fetched_total = _checkout_state_int(loaded.get("generated_fetched_total"), 0)
    if generated_fetched_total <= 0 and generated_cards and generated_used_total > 0:
        # Older state files did not record fetch totals; preserve a useful observed total.
        generated_fetched_total = len(generated_cards) + generated_used_total
    state.update({
        "generated_cards": generated_cards,
        "generated_usage": loaded.get("generated_usage") if isinstance(loaded.get("generated_usage"), dict) else {},
        "generated_fetched_total": generated_fetched_total,
        "generated_used_total": generated_used_total,
        "generated_last_fetch_count": _checkout_state_int(loaded.get("generated_last_fetch_count"), 0),
        "generated_used_since_last_fetch": _checkout_state_int(loaded.get("generated_used_since_last_fetch"), 0),
        "generated_refill_count": _checkout_state_int(loaded.get("generated_refill_count"), 0),
        "manual_usage": loaded.get("manual_usage") if isinstance(loaded.get("manual_usage"), dict) else {},
        "manual_used_total": _checkout_state_int(loaded.get("manual_used_total"), 0),
        "manual_exhausted": loaded.get("manual_exhausted") if isinstance(loaded.get("manual_exhausted"), list) else [],
        "manual_source_hash": str(loaded.get("manual_source_hash") or ""),
        "cursor": cursor,
        "selection_count": _checkout_state_int(loaded.get("selection_count"), cursor),
        "last_selected_source": str(loaded.get("last_selected_source") or ""),
        "last_selected_last4": str(loaded.get("last_selected_last4") or ""),
        "last_selected_at": str(loaded.get("last_selected_at") or ""),
    })
    return state


def _save_checkout_card_pool_state(state: dict) -> None:
    """Persist pool state after each selected card so parallel launches share usage."""
    try:
        os.makedirs(os.path.dirname(_checkout_card_pool_state_path()), exist_ok=True)
        with open(_checkout_card_pool_state_path(), "w", encoding="utf-8") as f:
            json.dump(state, f, ensure_ascii=False, separators=(",", ":"))
    except Exception as e:
        _log(f"      [Browser] 保存 checkout 卡池状态失败: {e}")


def _parse_generated_checkout_cards(text: str) -> list[dict]:
    """Normalize VCC generator JSON/text into the same card shape as pasted pools."""
    cards = _parse_checkout_card_json_pool(text)
    if cards:
        return cards
    return _parse_checkout_card_pool(text)


def _fetch_checkout_generated_cards(browser_cfg: dict) -> list[dict]:
    """Fetch a batch of fallback cards when the configured checkout card pool is empty."""
    url = str(
        os.environ.get("PAYPAL_CHECKOUT_CARD_GENERATOR_URL")
        or (browser_cfg or {}).get("checkout_card_generator_url")
        or "https://www.vccgenerator.org/fetchdata/generate-home-credit-card/"
    ).strip()
    payload = {
        "brand": str(os.environ.get("PAYPAL_CHECKOUT_CARD_GENERATOR_BRAND") or (browser_cfg or {}).get("checkout_card_generator_brand") or "MASTERCARD"),
        "country": str(os.environ.get("PAYPAL_CHECKOUT_CARD_GENERATOR_COUNTRY") or (browser_cfg or {}).get("checkout_card_generator_country") or "UNITED STATES"),
        "bank": str(os.environ.get("PAYPAL_CHECKOUT_CARD_GENERATOR_BANK") or (browser_cfg or {}).get("checkout_card_generator_bank") or "BOFI FEDERAL BANK"),
        "cvv": "",
        "date": "",
        "year": str(os.environ.get("PAYPAL_CHECKOUT_CARD_GENERATOR_YEAR") or (browser_cfg or {}).get("checkout_card_generator_year") or "2027"),
        "range": str(os.environ.get("PAYPAL_CHECKOUT_CARD_GENERATOR_RANGE") or (browser_cfg or {}).get("checkout_card_generator_range") or "500 - 1000"),
        "amount": str(os.environ.get("PAYPAL_CHECKOUT_CARD_GENERATOR_AMOUNT") or (browser_cfg or {}).get("checkout_card_generator_amount") or "20"),
        "dataformat": "JSON",
        "pin": "on",
    }
    timeout = float((browser_cfg or {}).get("checkout_card_generator_timeout", 20) or 20)
    try:
        resp = requests.post(url, data=payload, timeout=timeout)
        if getattr(resp, "status_code", 0) in (403, 429) and _HAS_CURL_CFFI:
            # The generator is often behind Cloudflare; curl_cffi's browser
            # impersonation reaches the same endpoint that a normal browser can.
            with CurlCffiSession(impersonate="chrome120") as session:
                resp = session.post(url, data=payload, timeout=timeout)
        if hasattr(resp, "raise_for_status"):
            resp.raise_for_status()
        cards = _parse_generated_checkout_cards(getattr(resp, "text", ""))
        _log(f"      [Browser] checkout 卡池自动补卡: fetched={len(cards)} url={url}")
        return cards
    except Exception as e:
        _log(f"      [Browser] checkout 卡池自动补卡失败: {e}")
        return []


def _reset_manual_card_usage_if_source_changed(state: dict, card_text: str) -> None:
    """Reset manual-card counters when the operator changes the pasted textarea pool."""
    source_hash = hashlib.sha256(str(card_text or "").strip().encode("utf-8")).hexdigest() if str(card_text or "").strip() else ""
    if state.get("manual_source_hash") == source_hash:
        return
    state["manual_source_hash"] = source_hash
    state["manual_usage"] = {}
    state["manual_exhausted"] = []


def _available_checkout_card_entries(state: dict, manual_cards: list[dict], use_limit: int) -> list[tuple[str, dict]]:
    """Build the ordered card list, filtering cards that already reached their limit."""
    entries: list[tuple[str, dict]] = []
    manual_exhausted = {str(value) for value in (state.get("manual_exhausted") or [])}
    manual_usage = state.get("manual_usage") if isinstance(state.get("manual_usage"), dict) else {}
    generated_usage = state.get("generated_usage") if isinstance(state.get("generated_usage"), dict) else {}
    seen_numbers: set[str] = set()

    for card in manual_cards:
        number = _checkout_card_number(card)
        if not number or number in seen_numbers or number in manual_exhausted:
            continue
        if int(manual_usage.get(number) or 0) < use_limit:
            entries.append(("manual", card))
            seen_numbers.add(number)

    for card in state.get("generated_cards") or []:
        number = _checkout_card_number(card)
        if not number or number in seen_numbers:
            continue
        if int(generated_usage.get(number) or 0) < use_limit:
            entries.append(("generated", card))
            seen_numbers.add(number)
    return entries


def _append_generated_checkout_cards(state: dict, cards: list[dict]) -> int:
    """Append newly generated cards while preserving first-seen order and de-duping numbers."""
    existing = {_checkout_card_number(card) for card in (state.get("generated_cards") or [])}
    generated_cards = list(state.get("generated_cards") or [])
    added = 0
    for card in cards:
        number = _checkout_card_number(card)
        if not number or number in existing:
            continue
        generated_cards.append(card)
        existing.add(number)
        added += 1
    state["generated_cards"] = generated_cards
    if added:
        # These counters make "remaining cards" explainable across multiple refills.
        state["generated_fetched_total"] = _checkout_state_int(state.get("generated_fetched_total"), 0) + added
        state["generated_last_fetch_count"] = added
        state["generated_used_since_last_fetch"] = 0
        state["generated_refill_count"] = _checkout_state_int(state.get("generated_refill_count"), 0) + 1
    return added


def _mark_checkout_card_used(state: dict, source: str, card: dict, use_limit: int) -> None:
    """Increment usage immediately because the browser will fill the selected card."""
    number = _checkout_card_number(card)
    if not number:
        return
    state["selection_count"] = _checkout_state_int(state.get("selection_count"), 0) + 1
    state["last_selected_source"] = source
    state["last_selected_last4"] = number[-4:]
    state["last_selected_at"] = datetime.now(timezone.utc).isoformat()
    if source == "generated":
        state["generated_used_total"] = _checkout_state_int(state.get("generated_used_total"), 0) + 1
        state["generated_used_since_last_fetch"] = (
            _checkout_state_int(state.get("generated_used_since_last_fetch"), 0) + 1
        )
    else:
        state["manual_used_total"] = _checkout_state_int(state.get("manual_used_total"), 0) + 1
    usage_key = "generated_usage" if source == "generated" else "manual_usage"
    usage = state.get(usage_key) if isinstance(state.get(usage_key), dict) else {}
    count = int(usage.get(number) or 0) + 1
    usage[number] = count
    state[usage_key] = usage
    if count < use_limit:
        return
    if source == "generated":
        state["generated_cards"] = [
            item for item in (state.get("generated_cards") or [])
            if _checkout_card_number(item) != number
        ]
        usage.pop(number, None)
    else:
        exhausted = [str(value) for value in (state.get("manual_exhausted") or [])]
        if number not in exhausted:
            exhausted.append(number)
        state["manual_exhausted"] = exhausted


def _checkout_runtime_cards_for_browser(browser_cfg: dict, manual_cards: list[dict], card_text: str, advance_pool: bool) -> tuple[list[dict], int]:
    """Select the single card for this browser launch, replenishing fallback cards if needed."""
    if not advance_pool:
        return manual_cards, 0
    use_limit = _checkout_card_use_limit(browser_cfg)
    with _CHECKOUT_POOL_LOCK:
        state = _load_checkout_card_pool_state()
        _reset_manual_card_usage_if_source_changed(state, card_text)
        entries = _available_checkout_card_entries(state, manual_cards, use_limit)
        if not entries:
            _append_generated_checkout_cards(state, _fetch_checkout_generated_cards(browser_cfg))
            entries = _available_checkout_card_entries(state, manual_cards, use_limit)
        if not entries:
            _save_checkout_card_pool_state(state)
            return [], 0
        index = int(state.get("cursor") or 0) % len(entries)
        source, selected = entries[index]
        state["cursor"] = int(state.get("cursor") or 0) + 1
        _mark_checkout_card_used(state, source, selected, use_limit)
        _save_checkout_card_pool_state(state)
        selected_number = _checkout_card_number(selected)
        # Log counts instead of full card data so pool depletion is visible without leaking numbers.
        _log(
            "      [Browser] checkout 卡池选择: "
            f"source={source} last4={selected_number[-4:] if selected_number else ''} "
            f"use_limit={use_limit} generated_remaining={len(state.get('generated_cards') or [])} "
            f"generated_used_total={_checkout_state_int(state.get('generated_used_total'), 0)} "
            f"generated_used_since_last_fetch={_checkout_state_int(state.get('generated_used_since_last_fetch'), 0)} "
            f"manual_exhausted={len(state.get('manual_exhausted') or [])}"
        )
        return [selected], 0


def _checkout_userscript_runtime_config(cfg: dict, advance_pool: bool = False) -> dict:
    """Build the sanitized runtime data injected into the visible PayPal page."""
    browser_cfg = cfg.get("paypal_browser") if isinstance(cfg.get("paypal_browser"), dict) else {}
    sms_text = _checkout_env_or_browser_text(browser_cfg, "checkout_sms_text", "PAYPAL_CHECKOUT_SMS_TEXT")
    card_text = _checkout_env_or_browser_text(browser_cfg, "checkout_card_pool_text", "PAYPAL_CHECKOUT_CARD_POOL_TEXT")
    sms_pool = _parse_checkout_sms_pool(sms_text)
    cards = _parse_checkout_card_pool(card_text)
    if not cards:
        cards = _checkout_cards_from_payment_config(cfg)
        if cards:
            # Tie usage counters to the real fallback source when the browser textarea is empty.
            card_text = json.dumps((cfg or {}).get("cards") or [], sort_keys=True, ensure_ascii=False)
    cards, card_index = _checkout_runtime_cards_for_browser(browser_cfg, cards, card_text, advance_pool)
    card = cards[card_index % len(cards)] if cards else {}
    contact_email = str(card.get("email") or "").strip() if isinstance(card, dict) else ""
    if not contact_email:
        email_user = "".join(
            random.choices(string.ascii_lowercase + string.digits, k=random.randint(8, 12))
        )
        contact_email = f"{email_user}@{random.choice(['gmail.com', 'yahoo.com', 'outlook.com', 'hotmail.com', 'icloud.com', 'protonmail.com'])}"
    connect_hosts = []
    for entry in sms_pool:
        host = urllib.parse.urlparse(str(entry.get("url") or "")).hostname
        if host:
            connect_hosts.append(host.lower())
    sms_index = _checkout_next_pool_index("sms", len(sms_pool)) if advance_pool and sms_pool else 0
    billing_address = _checkout_billing_address_for_browser(browser_cfg)
    return {
        "sms_pool": sms_pool,
        "sms_index": sms_index,
        "cards": cards,
        "card_index": card_index,
        "contact_email": contact_email,
        "billing_address": billing_address,
        "billing_address_pool": _checkout_billing_address_pool_for_browser(browser_cfg),
        "connect_hosts": sorted(set(connect_hosts)),
    }


def _checkout_next_pool_index(name: str, count: int) -> int:
    """Advance a tiny JSON counter so separate pay-only browser launches cycle pools."""
    if count <= 0:
        return 0
    state_path = os.path.join(_OUTPUT_DIR, "paypal_checkout_pool_state.json")
    with _CHECKOUT_POOL_LOCK:
        try:
            state = json.loads(open(state_path, "r", encoding="utf-8").read())
        except Exception:
            state = {}
        try:
            current = int(state.get(name) or 0)
        except Exception:
            current = 0
        index = current % count
        state[name] = current + 1
        try:
            with open(state_path, "w", encoding="utf-8") as f:
                json.dump(state, f, ensure_ascii=False, separators=(",", ":"))
        except Exception:
            pass
    return index


def _extract_checkout_sms_code(text: str, ignored_codes: set[str] | None = None) -> str:
    """Return the first usable 6-digit code from arbitrary SMS API JSON or text."""
    raw = str(text or "")
    try:
        payload = json.loads(raw)
        raw = json.dumps(payload, ensure_ascii=False)
    except Exception:
        pass
    ignored = {str(code).strip() for code in (ignored_codes or set()) if re.fullmatch(r"\d{6}", str(code).strip())}
    for match in re.finditer(r"(?<!\d)(\d{6})(?!\d)", raw):
        code = match.group(1)
        if code not in ignored:
            return code
    return ""


def _load_checkout_userscript(cfg: dict, browser_cfg: dict) -> tuple[str, str]:
    """Resolve and read the checkout helper script configured for the visible browser flow."""
    raw_path = (
        browser_cfg.get("user_script_path")
        or os.environ.get("PAYPAL_OPEN_USER_SCRIPT_PATH")
        or os.environ.get("CHECKOUT_OPEN_USER_SCRIPT_PATH")
        or ""
    )
    script_path = _resolve_config_relative_path(cfg, raw_path, "")
    if not script_path:
        return "", ""
    if not os.path.exists(script_path):
        _log(f"      [Browser] user script 不存在，跳过注入: {script_path}")
        return "", ""
    try:
        return script_path, open(script_path, "r", encoding="utf-8").read()
    except Exception as e:
        _log(f"      [Browser] 读取 user script 失败，跳过注入: {e}")
        return "", ""


def _checkout_browser_int(browser_cfg: dict, name: str, default: int, minimum: int, maximum: int) -> int:
    """Read browser timing config defensively so bad UI input cannot break injection."""
    try:
        raw_value = browser_cfg.get(name, default)
        value = int(default if raw_value in (None, "") else raw_value)
    except (TypeError, ValueError):
        value = default
    return max(minimum, min(value, maximum))


def _adapt_checkout_userscript_for_wrapper(script_body: str) -> str:
    """Broaden the uploaded PayPal path checks without editing the user's script file."""
    replacements = {
        "host.includes('paypal.com') && path === '/pay'":
            "host.includes('paypal.com') && window.__ccpayIsPaypalLoginPage(path)",
        'host.includes("paypal.com") && path === "/pay"':
            'host.includes("paypal.com") && window.__ccpayIsPaypalLoginPage(path)',
        "host.includes('paypal.com') && path.includes('/checkoutweb/')":
            "host.includes('paypal.com') && window.__ccpayIsPaypalCheckoutPage(path)",
        'host.includes("paypal.com") && path.includes("/checkoutweb/")':
            'host.includes("paypal.com") && window.__ccpayIsPaypalCheckoutPage(path)',
        "t === 'Continue' || t === 'Agree'":
            "t === 'Continue' || t === 'Agree' || t === 'Create an Account' || t === 'Create account' || t === 'Agree & Create Account'",
        't === "Continue" || t === "Agree"':
            't === "Continue" || t === "Agree" || t === "Create an Account" || t === "Create account" || t === "Agree & Create Account"',
    }
    adapted = script_body
    for old, new in replacements.items():
        adapted = adapted.replace(old, new)
    return adapted


def _js_literal(value: str) -> str:
    """Encode a Python string as a safe JavaScript literal for source patching."""
    return json.dumps(str(value or ""), ensure_ascii=True)


def _adapt_checkout_userscript_runtime_values(script_body: str, runtime_config: dict) -> str:
    """Patch the uploaded script's static PayPal values so its one allowed run uses UI config."""
    adapted = script_body
    sms_pool = runtime_config.get("sms_pool") if isinstance(runtime_config.get("sms_pool"), list) else []
    cards = runtime_config.get("cards") if isinstance(runtime_config.get("cards"), list) else []
    try:
        sms_index = int(runtime_config.get("sms_index") or 0)
    except Exception:
        sms_index = 0
    try:
        card_index = int(runtime_config.get("card_index") or 0)
    except Exception:
        card_index = 0
    sms = sms_pool[sms_index % len(sms_pool)] if sms_pool else {}
    card = cards[card_index % len(cards)] if cards else {}
    replacements = {
        "phone": sms.get("paypal_phone") if isinstance(sms, dict) else "",
        "cardNumber": card.get("number") if isinstance(card, dict) else "",
        "cardExpiry": card.get("expiry") if isinstance(card, dict) else "",
        "cardCvv": card.get("cvv") if isinstance(card, dict) else "",
    }
    for key, value in replacements.items():
        if value:
            adapted = re.sub(rf"({re.escape(key)}\s*:\s*)['\"][^'\"]*['\"]", rf"\1{_js_literal(value)}", adapted)
    name = str(card.get("name") or "").strip() if isinstance(card, dict) else ""
    if name:
        parts = name.split()
        first_name = parts[0]
        last_name = " ".join(parts[1:]) if len(parts) > 1 else parts[0]
        adapted = re.sub(r"fill\('firstName',\s*['\"][^'\"]*['\"]\);", f"fill('firstName', {_js_literal(first_name)});", adapted)
        adapted = re.sub(r"fill\('lastName',\s*['\"][^'\"]*['\"]\);", f"fill('lastName', {_js_literal(last_name)});", adapted)
    billing_address = runtime_config.get("billing_address") if isinstance(runtime_config.get("billing_address"), dict) else {}
    address = str(
        billing_address.get("line1")
        or (card.get("address") if isinstance(card, dict) else "")
        or ""
    ).strip()
    if address:
        adapted = re.sub(r"fill\('billingLine1',\s*addr\.street\);", f"fill('billingLine1', {_js_literal(address)});", adapted)
    return adapted


def _checkout_userscript_document_guard() -> str:
    """Return JS that keeps checkout automation out of captcha and child frames."""
    return """
  window.__ccpayShouldRunCheckoutAutomation = window.__ccpayShouldRunCheckoutAutomation || function () {
    const host = String(location.host || '').toLowerCase();
    if (window.top !== window) {
      return false;
    }
    if (!host) {
      return false;
    }
    if (host === 'pay.openai.com' || host === 'checkout.stripe.com') {
      return true;
    }
    if (host === 'paypal.com' || host === 'www.paypal.com') {
      return true;
    }
    return false;
  };
  if (!window.__ccpayShouldRunCheckoutAutomation()) {
    return;
  }
"""


def _checkout_gm_xmlhttp_request_shim_script() -> str:
    """Return the page-side GM_xmlhttpRequest shim used by the uploaded userscript."""
    return """
(() => {
__CHECKOUT_DOCUMENT_GUARD__
  window.GM_xmlhttpRequest = function (opts) {
    const payload = {
      method: opts && opts.method,
      url: opts && opts.url,
      headers: opts && opts.headers,
      data: opts && opts.data
    };
    const bridge = globalThis.__ccpay_gm_xmlhttpRequest ||
      window.__ccpay_gm_xmlhttpRequest ||
      globalThis.__ccpay_gm_xmlhttpRequestBinding ||
      window.__ccpay_gm_xmlhttpRequestBinding;
    const fail = (err) => {
      const statusText = String(err && err.message || err || 'GM_xmlhttpRequest bridge missing');
      console.warn('[ccpay userscript] GM_xmlhttpRequest bridge missing ' + statusText);
      if (opts && opts.onerror) {
        opts.onerror({ statusText });
      }
    };
    if (typeof bridge !== 'function') {
      fail(new Error('GM_xmlhttpRequest bridge missing'));
      return;
    }
    try {
      Promise.resolve(bridge(payload))
      .then((resp) => opts && opts.onload && opts.onload(resp))
        .catch(fail);
    } catch (err) {
      fail(err);
    }
  };
  window.__ccpayGmXmlhttpRequestReady = true;
  console.info('[ccpay userscript] GM_xmlhttpRequest shim ready');
})();
""".replace("__CHECKOUT_DOCUMENT_GUARD__", _checkout_userscript_document_guard())


def _install_checkout_userscript(ctx, cfg: dict) -> dict | None:
    """Install the uploaded checkout automation script into every Camoufox document."""
    raw_browser_cfg = cfg.get("paypal_browser") if isinstance(cfg.get("paypal_browser"), dict) else {}
    runtime_config = _checkout_userscript_runtime_config(cfg, advance_pool=True)
    browser_cfg = dict(raw_browser_cfg)
    connect_hosts = list(browser_cfg.get("user_script_connect_hosts") or ["meiguodizhi.com", "www.meiguodizhi.com"])
    connect_hosts.extend(runtime_config.get("connect_hosts") or [])
    browser_cfg["user_script_connect_hosts"] = sorted({str(host or "").strip().lower() for host in connect_hosts if str(host or "").strip()})
    script_path, script_body = _load_checkout_userscript(cfg, browser_cfg)
    if not script_body:
        return None

    def _gm_request(payload):
        return _gm_xmlhttp_request_for_checkout(browser_cfg, payload)

    def _fetch_checkout_sms_code(payload):
        """Fetch configured SMS URLs through Python so the page does not hit CORS."""
        url = str((payload or {}).get("url") or "").strip()
        if not url:
            return {"ok": False, "code": "", "error": "missing url"}
        ignored_codes = {
            str(code).strip()
            for code in ((payload or {}).get("ignored_codes") or (payload or {}).get("ignoredCodes") or [])
            if re.fullmatch(r"\d{6}", str(code).strip())
        }
        try:
            resp = _gm_xmlhttp_request_for_checkout(browser_cfg, {"method": "GET", "url": url})
            code = _extract_checkout_sms_code(resp.get("responseText", ""), ignored_codes=ignored_codes)
            return {"ok": bool(code), "code": code, "status": resp.get("status"), "text": resp.get("responseText", "")[:500]}
        except Exception as e:
            return {"ok": False, "code": "", "error": str(e)[:300]}

    dom_stable_ms = _checkout_browser_int(browser_cfg, "user_script_dom_stable_ms", 1200, 100, 10000)
    max_wait_ms = _checkout_browser_int(browser_cfg, "user_script_max_wait_ms", 30000, dom_stable_ms, 120000)
    start_delay_ms = _checkout_browser_int(browser_cfg, "user_script_start_delay_ms", 1500, 0, 60000)
    load_wait_ms = _checkout_browser_int(browser_cfg, "user_script_load_wait_ms", 15000, 0, 120000)
    script_body = _adapt_checkout_userscript_for_wrapper(script_body)
    script_body = _adapt_checkout_userscript_runtime_values(script_body, runtime_config)
    indented_script = "\n".join(f"      {line}" for line in script_body.splitlines())
    runtime_json = json.dumps(runtime_config, ensure_ascii=True, separators=(",", ":"))

    # The uploaded script expects Tampermonkey's GM_xmlhttpRequest; expose a
    # narrow Python-backed shim before injecting the script on each navigation.
    ctx.expose_function("__ccpay_gm_xmlhttpRequest", _gm_request)
    ctx.expose_function("__ccpayFetchCheckoutSmsCode", _fetch_checkout_sms_code)
    expose_binding = getattr(ctx, "expose_binding", None)
    if callable(expose_binding):
        expose_binding("__ccpay_gm_xmlhttpRequestBinding", lambda _source, payload: _gm_request(payload))
        expose_binding("__ccpayFetchCheckoutSmsCodeBinding", lambda _source, payload: _fetch_checkout_sms_code(payload))
    gm_shim_script = _checkout_gm_xmlhttp_request_shim_script()
    ctx.add_init_script(gm_shim_script)
    wrapped_script = """
(() => {
__CHECKOUT_DOCUMENT_GUARD__
  window.__ccpayUserScriptWrapperLoadedAt = Date.now();
  const domStableMs = __DOM_STABLE_MS__;
  const maxWaitMs = __MAX_WAIT_MS__;
  const startDelayMs = __START_DELAY_MS__;
  const loadWaitMs = __LOAD_WAIT_MS__;
  const checkoutConfig = __CHECKOUT_CONFIG__;
  window.__ccpayCheckoutConfig = checkoutConfig;
  const sleep = (ms) => new Promise((resolve) => setTimeout(resolve, ms));
  const nextFrame = () => new Promise((resolve) => requestAnimationFrame(() => resolve()));
  const frameDetails = () => `top=${window.top === window} host=${location.host} ready=${document.readyState} href=${location.href}`;
  const isHostedCheckoutTopFrame = () => window.top === window && (
    location.host.includes('pay.openai.com') || location.host.includes('checkout.stripe.com')
  );
  const isPayPalTopFrame = () => window.top === window && location.host.includes('paypal.com');
  const visibleText = (el) => {
    if (!el) {
      return '';
    }
    return [
      el.getAttribute && el.getAttribute('aria-label'),
      el.textContent,
      el.value
    ].filter(Boolean).join(' ').replace(/\\s+/g, ' ').trim();
  };
  const nearbyText = (el) => {
    const box = el && (el.closest('label') || el.parentElement);
    return visibleText(box);
  };
  const controlText = (el) => {
    if (!el) {
      return '';
    }
    const cssEscape = (value) => window.CSS && CSS.escape
      ? CSS.escape(value)
      : String(value).replace(/["\\\\]/g, '\\\\$&');
    const label = el.id ? document.querySelector(`label[for="${cssEscape(el.id)}"]`) : null;
    const labelledBy = el.getAttribute && el.getAttribute('aria-labelledby')
      ? String(el.getAttribute('aria-labelledby')).split(/\\s+/)
        .map((id) => document.getElementById(id))
        .filter(Boolean)
        .map((node) => node.textContent)
        .join(' ')
      : '';
    return [
      el.id,
      el.name,
      el.autocomplete,
      el.placeholder,
      el.getAttribute && el.getAttribute('aria-label'),
      el.getAttribute && el.getAttribute('data-testid'),
      labelledBy,
      label && label.textContent,
      visibleText(el)
    ].filter(Boolean).join(' ').replace(/\\s+/g, ' ').trim();
  };
  const fireFieldEvents = (el) => {
    for (const eventName of ['input', 'change', 'blur']) {
      el.dispatchEvent(new Event(eventName, { bubbles: true }));
    }
  };
  const setFieldValue = (el, value) => {
    if (!el || value === undefined || value === null) {
      return false;
    }
    const nextValue = String(value);
    if (String(el.value || '') === nextValue) {
      return true;
    }
    const proto = el instanceof HTMLTextAreaElement
      ? HTMLTextAreaElement.prototype
      : (el instanceof HTMLSelectElement ? HTMLSelectElement.prototype : HTMLInputElement.prototype);
    const setter = Object.getOwnPropertyDescriptor(proto, 'value') &&
      Object.getOwnPropertyDescriptor(proto, 'value').set;
    if (setter) {
      setter.call(el, nextValue);
    } else {
      el.value = nextValue;
    }
    fireFieldEvents(el);
    return true;
  };
  const setSelectByTextOrValue = (el, value) => {
    if (!el || value === undefined || value === null) {
      return false;
    }
    if (!(el instanceof HTMLSelectElement)) {
      return setFieldValue(el, value);
    }
    const desired = String(value || '').trim().toLowerCase();
    if (!desired) {
      return false;
    }
    const option = Array.from(el.options || []).find((item) => {
      return String(item.value || '').trim().toLowerCase() === desired ||
        String(item.textContent || '').trim().toLowerCase() === desired ||
        String(item.textContent || '').trim().toLowerCase().includes(desired);
    });
    if (!option) {
      return false;
    }
    if (el.value === option.value) {
      return true;
    }
    el.value = option.value;
    fireFieldEvents(el);
    return true;
  };
  const bodyText = () => document.body ? (document.body.innerText || document.body.textContent || '') : '';
  const isVisible = (el) => {
    if (!el) {
      return false;
    }
    const rect = el.getBoundingClientRect();
    const style = window.getComputedStyle(el);
    return rect.width > 0 && rect.height > 0 && style.display !== 'none' && style.visibility !== 'hidden';
  };
  const hasControlMatching = (selector, patterns) => {
    return Array.from(document.querySelectorAll(selector)).some((el) => {
      if (!isVisible(el)) {
        return false;
      }
      const text = [controlText(el), nearbyText(el)].join(' ');
      return patterns.some((pattern) => pattern.test(text));
    });
  };
  const findControlMatching = (selector, patterns) => {
    return Array.from(document.querySelectorAll(selector)).find((el) => {
      if (!isVisible(el)) {
        return false;
      }
      const text = [controlText(el), nearbyText(el)].join(' ');
      return patterns.some((pattern) => pattern.test(text));
    }) || null;
  };
  const findFieldByLegacyIdOrPatterns = (legacyId, selector, patterns) => {
    const byId = document.getElementById(legacyId);
    if (byId && isVisible(byId)) {
      return byId;
    }
    return findControlMatching(selector, patterns);
  };
  const paypalHasCheckoutControls = () => {
    return hasControlMatching('input, select, textarea', [
      /card\\s*number|cc-number|cardNumber|credit\\s*card/i,
      /security\\s*code|cvv|cvc|cc-csc/i,
      /expiration|expiry|exp\\s*date|cc-exp/i,
      /billing|address\\s*line|postal|zip|city|state|province/i,
      /first\\s*name|last\\s*name|given-name|family-name/i
    ]) || /card number|security code|billing address|create your paypal account|debit or credit card/i.test(bodyText());
  };
  window.__ccpayIsPaypalCheckoutPage = (path = location.pathname) => {
    if (!location.host.includes('paypal.com')) {
      return false;
    }
    if (paypalHasCheckoutControls()) {
      return true;
    }
    return /checkoutweb|webapps\\/hermes|smart\\/checkout|payment/i.test(path);
  };
  window.__ccpayIsPaypalLoginPage = (path = location.pathname) => {
    if (!location.host.includes('paypal.com') || paypalHasCheckoutControls()) {
      return false;
    }
    const hasLoginInput = hasControlMatching('input', [
      /^email$|login_email|email|mobile|phone|telephone/i
    ]);
    return path === '/pay' || /signin|login|authflow|checkoutnow|checkoutweb\\/login/i.test(path) || hasLoginInput;
  };
  const hasPayPalReadySignal = () => {
    if (!document.body || !isPayPalTopFrame()) {
      return false;
    }
    const text = bodyText();
    return window.__ccpayIsPaypalLoginPage() ||
      window.__ccpayIsPaypalCheckoutPage() ||
      /Create an Account|Pay with debit or credit card|Email or mobile number|Billing address/i.test(text);
  };
  const hasCheckoutReadySignal = () => {
    if (!document.body) {
      return false;
    }
    if (document.querySelector('[data-testid="paypal-accordion-item-button"], .paypal-accordion-item button, button[data-testid="hosted-payment-submit-button"], button[data-testid="submit-button"], #termsOfServiceConsentCheckbox')) {
      return true;
    }
    return /Payment method|Pay with PayPal|Contact information|Subscribe/i.test(document.body.innerText || '');
  };
  const waitForLoadComplete = (maxMs) => new Promise((resolve) => {
    let settled = false;
    let timer;
    const finish = (reason) => {
      if (settled) {
        return;
      }
      settled = true;
      clearTimeout(timer);
      resolve(reason);
    };
    if (document.readyState === 'complete') {
      finish('load-complete');
      return;
    }
    window.addEventListener('load', () => finish('load-complete'), { once: true });
    if (maxMs > 0) {
      timer = setTimeout(() => finish('load-wait-timeout'), maxMs);
    }
  });
  const waitForDomStable = (stableMs, maxMs) => new Promise((resolve) => {
    let settled = false;
    let stableTimer;
    let maxTimer;
    let observer;
    const finish = (reason) => {
      if (settled) {
        return;
      }
      settled = true;
      clearTimeout(stableTimer);
      clearTimeout(maxTimer);
      if (observer) {
        observer.disconnect();
      }
      resolve(reason);
    };
    const bump = () => {
      if (settled) {
        return;
      }
      clearTimeout(stableTimer);
      stableTimer = setTimeout(() => finish('stable'), stableMs);
    };
    if (document.documentElement && typeof MutationObserver === 'function') {
      observer = new MutationObserver(bump);
      observer.observe(document.documentElement, { childList: true, subtree: true });
    }
    bump();
    maxTimer = setTimeout(() => finish('max-wait'), maxMs);
  });
  const waitForCheckoutReady = (maxMs) => new Promise((resolve) => {
    let settled = false;
    let maxTimer;
    let observer;
    const finish = (reason) => {
      if (settled) {
        return;
      }
      settled = true;
      clearTimeout(maxTimer);
      if (observer) {
        observer.disconnect();
      }
      resolve(reason);
    };
    const check = () => {
      if (hasCheckoutReadySignal()) {
        finish('checkout-ready');
      }
    };
    if (hasCheckoutReadySignal()) {
      finish('checkout-ready');
      return;
    }
    if (document.documentElement && typeof MutationObserver === 'function') {
      observer = new MutationObserver(check);
      observer.observe(document.documentElement, { childList: true, subtree: true, characterData: true });
    }
    maxTimer = setTimeout(() => finish('checkout-ready-max-wait'), maxMs);
  });
  const waitForPayPalReady = (maxMs) => new Promise((resolve) => {
    let settled = false;
    let maxTimer;
    let observer;
    const finish = (reason) => {
      if (settled) {
        return;
      }
      settled = true;
      clearTimeout(maxTimer);
      if (observer) {
        observer.disconnect();
      }
      resolve(reason);
    };
    const check = () => {
      if (hasPayPalReadySignal()) {
        finish('paypal-ready');
      }
    };
    if (hasPayPalReadySignal()) {
      finish('paypal-ready');
      return;
    }
    if (document.documentElement && typeof MutationObserver === 'function') {
      observer = new MutationObserver(check);
      observer.observe(document.documentElement, { childList: true, subtree: true, characterData: true });
    }
    maxTimer = setTimeout(() => finish('paypal-ready-max-wait'), Math.min(maxMs, 10000));
  });
	  const assignLegacyId = (legacyId, selector, patterns) => {
	    if (document.getElementById(legacyId)) {
	      return true;
	    }
	    const controls = Array.from(document.querySelectorAll(selector))
	      .filter((el) => isVisible(el) && (!el.id || !document.getElementById(legacyId)));
	    const control = controls.find((el) => {
	      const text = [controlText(el), nearbyText(el)].join(' ');
	      return patterns.some((pattern) => pattern.test(text));
	    });
	    if (!control) {
	      return false;
    }
    control.id = legacyId;
	    console.info('[ccpay userscript] compatibility field ' + legacyId + ' <- ' + controlText(control).slice(0, 120));
	    return true;
	  };
	  const shouldManagePayPalCountry = () => {
	    return isPayPalTopFrame() && paypalHasCheckoutControls();
	  };
	  const setNativeCountryToUs = () => {
	    const countrySelect = Array.from(document.querySelectorAll('select')).find((select) => {
	      return Array.from(select.options || []).some((option) => {
	        return option.value === 'US' || /United States/i.test(option.textContent || '');
      });
    });
    if (!countrySelect) {
      return false;
    }
    const option = Array.from(countrySelect.options || []).find((item) => {
      return item.value === 'US' || /United States/i.test(item.textContent || '');
    });
    if (!option || countrySelect.value === option.value) {
      return true;
    }
    countrySelect.value = option.value;
    fireFieldEvents(countrySelect);
    console.info('[ccpay userscript] compatibility country -> United States');
	    return true;
	  };
	  const clickCustomCountryUs = () => {
	    if (window.__ccpayCountryUnitedStatesDone || window.__ccpayCountryUnitedStatesBusy) {
	      return false;
	    }
    const textNow = document.body && document.body.innerText || '';
    if (/United States/i.test(textNow) && !/Bulgaria/i.test(textNow)) {
      window.__ccpayCountryUnitedStatesDone = true;
      return true;
    }
    const countryControl = Array.from(document.querySelectorAll('button, [role="combobox"], [aria-haspopup="listbox"]'))
      .find((el) => {
        const text = [controlText(el), nearbyText(el)].join(' ');
        return /(country|region|billing address|Bulgaria)/i.test(text) && !/PayPal|Card|Pay and subscribe/i.test(text);
      });
    if (!countryControl) {
      return false;
    }
    window.__ccpayCountryUnitedStatesBusy = true;
    countryControl.click();
    setTimeout(() => {
      const option = Array.from(document.querySelectorAll('[role="option"], li, button, div, span'))
        .find((el) => /United States/i.test(visibleText(el)) || el.getAttribute && el.getAttribute('data-value') === 'US');
      if (option) {
        option.click();
        window.__ccpayCountryUnitedStatesDone = true;
        console.info('[ccpay userscript] compatibility custom country -> United States');
      }
      window.__ccpayCountryUnitedStatesBusy = false;
    }, 350);
    return true;
  };
  const prepareLegacyBillingFields = () => {
    assignLegacyId('billingAddressLine1', 'input, textarea', [
      /address\\s*line\\s*1/i,
      /address-line1/i,
      /line1/i
    ]);
    assignLegacyId('billingLocality', 'input, textarea', [
      /\\bcity\\b/i,
      /locality/i,
      /address-level2/i
    ]);
    assignLegacyId('billingPostalCode', 'input, textarea', [
      /postal/i,
      /zip/i,
      /postal-code/i
    ]);
    assignLegacyId('billingAdministrativeArea', 'select, input', [
      /\\bstate\\b/i,
      /province/i,
      /administrative/i,
      /address-level1/i
    ]);
  };
  const normalizeHostedBillingAddress = (raw = {}) => {
    raw = raw && typeof raw === 'object' ? raw : {};
    return {
      country: String(raw.country || 'US'),
      line1: String(raw.line1 || '101 Mission St'),
      city: String(raw.city || 'San Francisco'),
      state: String(raw.state || 'CA'),
      postal_code: String(raw.postal_code || raw.zip || '94105').replace(/[^0-9A-Za-z-]/g, '').slice(0, 10)
    };
  };
  const hostedBillingAddressPool = () => {
    const pool = checkoutConfig && Array.isArray(checkoutConfig.billing_address_pool)
      ? checkoutConfig.billing_address_pool
      : [];
    const single = checkoutConfig && checkoutConfig.billing_address && typeof checkoutConfig.billing_address === 'object'
      ? [checkoutConfig.billing_address]
      : [];
    const source = pool.length ? pool : single;
    return (source.length ? source : [{}]).map((entry) => normalizeHostedBillingAddress(entry));
  };
  const hostedBillingAddress = () => {
    const pool = hostedBillingAddressPool();
    const index = Number.isFinite(Number(window.__ccpayHostedBillingAddressIndex))
      ? Number(window.__ccpayHostedBillingAddressIndex)
      : 0;
    return pool[((index % pool.length) + pool.length) % pool.length];
  };
  const advanceHostedBillingAddress = (reason = 'paypal-address-rejected') => {
    const pool = hostedBillingAddressPool();
    const current = Number.isFinite(Number(window.__ccpayHostedBillingAddressIndex))
      ? Number(window.__ccpayHostedBillingAddressIndex)
      : 0;
    if (pool.length > 1) {
      window.__ccpayHostedBillingAddressIndex = current + 1;
    }
    const addr = hostedBillingAddress();
    console.info('[ccpay userscript] paypal billing address rotated reason=' + reason + ' state=' + addr.state + ' zip=' + addr.postal_code.slice(0, 5));
    return addr;
  };
  const hostedContactEmail = () => {
    return String(checkoutConfig && checkoutConfig.contact_email || '').trim();
  };
  const payPalAddressRejected = () => {
    if (!isPayPalTopFrame() || !window.__ccpayIsPaypalCheckoutPage()) {
      return false;
    }
    const keyedError = document.querySelector('[data-error-key="pageLevelError.invalidAddress"], [data-error-key*="invalidAddress"]');
    if (keyedError && isVisible(keyedError)) {
      return true;
    }
    const pageError = Array.from(document.querySelectorAll('[data-testid="page-level-error-message"], [role="alert"], p, div'))
      .find((el) => isVisible(el) && /Check\\s+the\\s+address\\s+you\\s+entered\\s+and\\s+try\\s+again\\.?/i.test(visibleText(el)));
    if (pageError) {
      return true;
    }
    const text = bodyText().replace(/\\s+/g, ' ');
    return /Check\\s+the\\s+address\\s+you\\s+entered\\s+and\\s+try\\s+again\\.?/i.test(text);
  };
  // PayPal custom state dropdowns often render full names while config stores US state codes.
  const paypalUsStateNames = {
    AL: 'Alabama', AK: 'Alaska', AZ: 'Arizona', AR: 'Arkansas', CA: 'California',
    CO: 'Colorado', CT: 'Connecticut', DE: 'Delaware', DC: 'District of Columbia',
    FL: 'Florida', GA: 'Georgia', HI: 'Hawaii', ID: 'Idaho', IL: 'Illinois',
    IN: 'Indiana', IA: 'Iowa', KS: 'Kansas', KY: 'Kentucky', LA: 'Louisiana',
    ME: 'Maine', MD: 'Maryland', MA: 'Massachusetts', MI: 'Michigan', MN: 'Minnesota',
    MS: 'Mississippi', MO: 'Missouri', MT: 'Montana', NE: 'Nebraska', NV: 'Nevada',
    NH: 'New Hampshire', NJ: 'New Jersey', NM: 'New Mexico', NY: 'New York',
    NC: 'North Carolina', ND: 'North Dakota', OH: 'Ohio', OK: 'Oklahoma',
    OR: 'Oregon', PA: 'Pennsylvania', RI: 'Rhode Island', SC: 'South Carolina',
    SD: 'South Dakota', TN: 'Tennessee', TX: 'Texas', UT: 'Utah', VT: 'Vermont',
    VA: 'Virginia', WA: 'Washington', WV: 'West Virginia', WI: 'Wisconsin',
    WY: 'Wyoming'
  };
  const paypalStateWantedValues = (addr) => {
    // Try both the configured code and the visible full state name.
    const code = String(addr && addr.state || '').trim().toUpperCase();
    const name = paypalUsStateNames[code] || String(addr && addr.state || '').trim();
    return [code, name].filter(Boolean).filter((value, index, values) => values.indexOf(value) === index);
  };
  const paypalStateTextMatches = (rawText, wantedValues) => {
    // Short state codes must match exactly so unrelated text containing those letters is ignored.
    const text = String(rawText || '').replace(/\\s+/g, ' ').trim().toLowerCase();
    if (!text) {
      return false;
    }
    return wantedValues.some((wanted) => {
      const value = String(wanted || '').replace(/\\s+/g, ' ').trim().toLowerCase();
      if (!value) {
        return false;
      }
      return value.length <= 3 ? text === value : (text === value || text.includes(value));
    });
  };
  const hostedBillingHasZipError = () => {
    return isHostedCheckoutTopFrame() && /Invalid ZIP code|Invalid postal code/i.test(bodyText());
  };
  const clickHostedManualAddressLink = () => {
    if (!isHostedCheckoutTopFrame()) {
      return false;
    }
    const now = Date.now();
    if (window.__ccpayHostedManualAddressClickedAt && now - window.__ccpayHostedManualAddressClickedAt < 1500) {
      return false;
    }
    const link = Array.from(document.querySelectorAll('a, button, [role="button"], span, div'))
      .find((el) => isVisible(el) && /Enter address manually|Manually enter address|address manually/i.test(visibleText(el)));
    if (!link) {
      return false;
    }
    window.__ccpayHostedManualAddressClickedAt = now;
    link.click();
    console.info('[ccpay userscript] hosted billing manual address clicked');
    return true;
  };
  const fillHostedBillingAddress = (reason = 'hosted-billing', force = false) => {
    if (!isHostedCheckoutTopFrame()) {
      return false;
    }
    setNativeCountryToUs() || clickCustomCountryUs();
    prepareLegacyBillingFields();
    const addr = hostedBillingAddress();
    const line1 = findFieldByLegacyIdOrPatterns('billingAddressLine1', 'input, textarea', [
      /address\\s*line\\s*1/i,
      /street\\s*address/i,
      /address-line1/i,
      /line1/i
    ]);
    const city = findFieldByLegacyIdOrPatterns('billingLocality', 'input, textarea', [
      /\\bcity\\b/i,
      /locality/i,
      /address-level2/i
    ]);
    const postal = findFieldByLegacyIdOrPatterns('billingPostalCode', 'input, textarea', [
      /postal/i,
      /zip/i,
      /postal-code/i
    ]);
    const state = document.getElementById('billingAdministrativeArea') ||
      findControlMatching('select, input', [/\\bstate\\b/i, /province/i, /administrative/i, /address-level1/i]);
    if (!line1 || !city || !postal) {
      clickHostedManualAddressLink();
      return false;
    }
    const desiredZip = addr.postal_code.slice(0, 5);
    const needsFill = force ||
      hostedBillingHasZipError() ||
      String(line1.value || '').trim() !== addr.line1 ||
      String(city.value || '').trim() !== addr.city ||
      String(postal.value || '').trim().slice(0, 5) !== desiredZip ||
      (state && !(state instanceof HTMLSelectElement) && String(state.value || '').trim().toUpperCase() !== addr.state.toUpperCase());
    if (!needsFill) {
      return false;
    }
    // Hosted checkout's autocomplete mode can retain an invalid ZIP; manual fields are deterministic.
    setFieldValue(line1, '');
    setFieldValue(city, '');
    setFieldValue(postal, '');
    setFieldValue(line1, addr.line1);
    setFieldValue(city, addr.city);
    setFieldValue(postal, desiredZip);
    if (state) {
      setSelectByTextOrValue(state, addr.state);
    }
    window.__ccpayHostedBillingFilledAt = Date.now();
    console.info('[ccpay userscript] hosted billing address filled reason=' + reason + ' zip=' + desiredZip);
    return true;
  };
  const fillHostedContactEmail = (reason = 'hosted-contact', force = false) => {
    if (!isHostedCheckoutTopFrame()) {
      return false;
    }
    const email = hostedContactEmail();
    if (!email) {
      return false;
    }
    const field = document.getElementById('email') ||
      findControlMatching('input[type="email"], input[name="email"], input[inputmode="email"], input[autocomplete="email"], input', [
        /^email$/i,
        /contact information/i,
        /email@example\\.com/i,
        /required-email-fieldset/i
      ]);
    if (!field) {
      return false;
    }
    const current = String(field.value || '').trim();
    if (!force && current.toLowerCase() === email.toLowerCase()) {
      return false;
    }
    const filled = setFieldValue(field, email);
    if (filled) {
      window.__ccpayHostedContactEmailFilledAt = Date.now();
      console.info('[ccpay userscript] hosted contact email filled reason=' + reason + ' email=' + email.slice(0, 80));
    }
    return filled;
  };
	  const preparePayPalCompatibility = () => {
	    if (!isPayPalTopFrame()) {
	      return;
	    }
    // PayPal changes field ids between /checkoutnow, /webapps/hermes, and SPA steps;
    // keep the uploaded script's legacy ids pointing at the currently visible controls.
    assignLegacyId('email', 'input', [/^email$/i, /login_email/i, /email/i, /mobile|phone/i]);
    assignLegacyId('phone', 'input', [/phone/i, /mobile/i, /tel/i]);
    assignLegacyId('cardNumber', 'input', [/card\\s*number/i, /cardnumber/i, /cc-number/i, /credit\\s*card/i]);
    assignLegacyId('cardExpiry', 'input', [/expiry/i, /expiration/i, /exp\\s*date/i, /cc-exp/i]);
    assignLegacyId('cardCvv', 'input', [/cvv/i, /cvc/i, /security\\s*code/i, /cc-csc/i]);
    assignLegacyId('password', 'input[type="password"], input', [/password/i]);
    assignLegacyId('firstName', 'input', [/first\\s*name/i, /given-name/i, /given_name/i]);
    assignLegacyId('lastName', 'input', [/last\\s*name/i, /family-name/i, /family_name/i, /surname/i]);
    assignLegacyId('billingLine1', 'input, textarea', [/billing.*line\\s*1/i, /address\\s*line\\s*1/i, /address-line1/i, /street\\s*address/i, /line1/i]);
    assignLegacyId('billingCity', 'input', [/billing.*city/i, /\\bcity\\b/i, /locality/i, /address-level2/i]);
    assignLegacyId('billingPostalCode', 'input', [/postal/i, /zip/i, /postal-code/i]);
    assignLegacyId('billingState', 'select, input', [/\\bstate\\b/i, /province/i, /administrative/i, /address-level1/i]);
	    assignLegacyId('country', 'select', [/country/i, /region/i]);
	    if (shouldManagePayPalCountry()) {
	      setNativeCountryToUs() || clickCustomCountryUs();
	    }
	  };
  const activeCheckoutSms = () => {
    const pool = Array.isArray(checkoutConfig.sms_pool) ? checkoutConfig.sms_pool : [];
    if (!pool.length) {
      return null;
    }
    const index = Number.isFinite(Number(checkoutConfig.sms_index)) ? Number(checkoutConfig.sms_index) : 0;
    return pool[((index % pool.length) + pool.length) % pool.length];
  };
  const activeCheckoutCard = () => {
    const cards = Array.isArray(checkoutConfig.cards) ? checkoutConfig.cards : [];
    if (!cards.length) {
      return null;
    }
    const index = Number.isFinite(Number(checkoutConfig.card_index)) ? Number(checkoutConfig.card_index) : 0;
    return cards[((index % cards.length) + cards.length) % cards.length];
  };
  const applyCheckoutRuntimeToUploadedConfig = (reason = 'runtime') => {
    try {
      if (typeof CONFIG === 'undefined' || !CONFIG || typeof CONFIG !== 'object') {
        return false;
      }
      const sms = activeCheckoutSms();
      const card = activeCheckoutCard();
      // Uploaded helper scripts may carry stale hardcoded CONFIG values; keep
      // them aligned with the UI/runtime pool before their delayed fill runs.
      CONFIG.phone = sms && sms.paypal_phone ? String(sms.paypal_phone) : '';
      CONFIG.cardNumber = card && card.number ? String(card.number) : '';
      CONFIG.cardExpiry = card && card.expiry ? String(card.expiry) : '';
      CONFIG.cardCvv = card && card.cvv ? String(card.cvv) : '';
      const last4 = CONFIG.cardNumber ? CONFIG.cardNumber.slice(-4) : 'none';
      console.info('[ccpay userscript] uploaded CONFIG patched reason=' + reason + ' cardLast4=' + last4);
      return true;
    } catch (err) {
      console.warn('[ccpay userscript] uploaded CONFIG patch failed', err);
      return false;
    }
  };
  const splitFullName = (name) => {
    const parts = String(name || '').trim().split(/\\s+/).filter(Boolean);
    if (!parts.length) {
      return ['', ''];
    }
    if (parts.length === 1) {
      return [parts[0], parts[0]];
    }
    return [parts[0], parts.slice(1).join(' ')];
  };
  const fillPayPalFromCheckoutConfig = (reason = 'compat', force = false) => {
    if (!isPayPalTopFrame()) {
      return false;
    }
    if (!force && window.__ccpayCheckoutConfigFillDoneAt) {
      return false;
    }
    let filled = false;
    const sms = activeCheckoutSms();
    if (sms && sms.paypal_phone) {
      const phoneField = findFieldByLegacyIdOrPatterns('phone', 'input', [
        /phone/i,
        /mobile/i,
        /telephone/i,
        /\\btel\\b/i
      ]);
      if (phoneField) {
        filled = setFieldValue(phoneField, sms.paypal_phone) || filled;
      }
    }
    const card = activeCheckoutCard();
    if (card) {
      const cardNumber = findFieldByLegacyIdOrPatterns('cardNumber', 'input', [
        /card\\s*number/i,
        /cardnumber/i,
        /cc-number/i,
        /credit\\s*card/i
      ]);
      const cardExpiry = findFieldByLegacyIdOrPatterns('cardExpiry', 'input', [
        /expiry/i,
        /expiration/i,
        /exp\\s*date/i,
        /cc-exp/i
      ]);
      const cardCvv = findFieldByLegacyIdOrPatterns('cardCvv', 'input', [
        /cvv/i,
        /cvc/i,
        /security\\s*code/i,
        /cc-csc/i
      ]);
      filled = setFieldValue(cardNumber, card.number || '') || filled;
      filled = setFieldValue(cardExpiry, card.expiry || '') || filled;
      filled = setFieldValue(cardCvv, card.cvv || '') || filled;
      const [firstName, lastName] = splitFullName(card.name);
      const firstField = findFieldByLegacyIdOrPatterns('firstName', 'input', [/first\\s*name/i, /given-name/i, /given_name/i]);
      const lastField = findFieldByLegacyIdOrPatterns('lastName', 'input', [/last\\s*name/i, /family-name/i, /family_name/i, /surname/i]);
      const fullNameField = findControlMatching('input', [/cardholder/i, /name\\s*on\\s*card/i, /full\\s*name/i]);
      if (fullNameField && card.name) {
        filled = setFieldValue(fullNameField, card.name) || filled;
      }
      filled = setFieldValue(firstField, firstName) || filled;
      filled = setFieldValue(lastField, lastName) || filled;
      const billingAddr = hostedBillingAddress();
      const addressField = findFieldByLegacyIdOrPatterns('billingLine1', 'input, textarea', [
        /billing.*line\\s*1/i,
        /address\\s*line\\s*1/i,
        /street\\s*address/i,
        /address-line1/i,
        /line1/i
      ]);
      if (force && addressField) {
        setFieldValue(addressField, '');
      }
      filled = setFieldValue(addressField, billingAddr.line1 || '') || filled;
      const cityField = findFieldByLegacyIdOrPatterns('billingCity', 'input', [
        /billing.*city/i,
        /\\bcity\\b/i,
        /locality/i,
        /address-level2/i
      ]);
      const postalField = findFieldByLegacyIdOrPatterns('billingPostalCode', 'input', [
        /postal/i,
        /zip/i,
        /postal-code/i
      ]);
      const stateField = findFieldByLegacyIdOrPatterns('billingState', 'select, input', [
        /\\bstate\\b/i,
        /province/i,
        /administrative/i,
        /address-level1/i
      ]);
      if (force && cityField) {
        setFieldValue(cityField, '');
      }
      if (force && postalField) {
        setFieldValue(postalField, '');
      }
      filled = setFieldValue(cityField, billingAddr.city || '') || filled;
      filled = setFieldValue(postalField, billingAddr.postal_code || '') || filled;
      if (stateField) {
        if (force && !(stateField instanceof HTMLSelectElement)) {
          setFieldValue(stateField, '');
        }
        filled = setSelectByTextOrValue(stateField, billingAddr.state) || filled;
      }
    }
    if (filled) {
      window.__ccpayCheckoutConfigFillAt = Date.now();
      window.__ccpayCheckoutConfigFillDoneAt = force ? 0 : (window.__ccpayCheckoutConfigFillDoneAt || Date.now());
      console.info('[ccpay userscript] checkout config filled once reason=' + reason);
    }
    return filled;
  };
  const checkoutSmsCodeInputs = () => {
    const inputs = Array.from(document.querySelectorAll('#ci-ciBasic-0, #ci-ciBasic-1, #ci-ciBasic-2, #ci-ciBasic-3, #ci-ciBasic-4, #ci-ciBasic-5, input[name="ciBasic-0"], input[name="ciBasic-1"], input[name="ciBasic-2"], input[name="ciBasic-3"], input[name="ciBasic-4"], input[name="ciBasic-5"], input[name^="ciBasic-"], input[id^="ci-ciBasic-"]'))
      .filter((el) => isVisible(el));
    return inputs.sort((a, b) => {
      const ax = Number((a.name || a.id || '').match(/(\\d+)/)?.[1] || 0);
      const bx = Number((b.name || b.id || '').match(/(\\d+)/)?.[1] || 0);
      return ax - bx;
    }).slice(0, 6);
  };
  const checkoutSmsHasCompleteCode = () => /^\\d{6}$/.test(currentCheckoutSmsCode());
  const checkoutSmsNeedsTimedResend = () => {
    if (!isPayPalTopFrame() || window.__ccpayCheckoutSmsResendBusy || window.__ccpayCheckoutSmsTimedResendDoneAt) {
      return false;
    }
    const inputs = checkoutSmsCodeInputs();
    if (inputs.length !== 6) {
      window.__ccpayCheckoutSmsOtpSeenAt = 0;
      return false;
    }
    if (checkoutSmsHasCompleteCode()) {
      return false;
    }
    // When the OTP modal stays empty for a minute, assume the SMS provider missed it and request a new code.
    const now = Date.now();
    window.__ccpayCheckoutSmsOtpSeenAt = window.__ccpayCheckoutSmsOtpSeenAt || now;
    return now - window.__ccpayCheckoutSmsOtpSeenAt >= 60000;
  };
  const checkoutSmsIgnoredCodes = () => {
    window.__ccpayCheckoutSmsIgnoredCodes = window.__ccpayCheckoutSmsIgnoredCodes || [];
    return window.__ccpayCheckoutSmsIgnoredCodes;
  };
  const currentCheckoutSmsCode = () => checkoutSmsCodeInputs().map((el) => String(el.value || '').trim()).join('');
  const rememberRejectedCheckoutSmsCode = () => {
    const currentCode = currentCheckoutSmsCode();
    const code = /^\\d{6}$/.test(currentCode) ? currentCode : String(window.__ccpayCheckoutSmsLastCode || '');
    if (!/^\\d{6}$/.test(code)) {
      return '';
    }
    const ignoredCodes = checkoutSmsIgnoredCodes();
    if (!ignoredCodes.includes(code)) {
      ignoredCodes.push(code);
    }
    if (ignoredCodes.length > 8) {
      ignoredCodes.splice(0, ignoredCodes.length - 8);
    }
    return code;
  };
  const clearCheckoutSmsCodeInputs = () => {
    checkoutSmsCodeInputs().forEach((el) => setFieldValue(el, ''));
  };
  const firstAllowedCheckoutSmsCode = (text, ignoredCodes = []) => {
    const ignored = new Set((ignoredCodes || []).map((code) => String(code)));
    for (const match of String(text || '').matchAll(/(?<!\\d)(\\d{6})(?!\\d)/g)) {
      if (!ignored.has(match[1])) {
        return match[1];
      }
    }
    return '';
  };
  const fetchCheckoutSmsCode = async (sms, ignoredCodes = []) => {
    const ignored = (ignoredCodes || []).map((code) => String(code)).filter((code) => /^\\d{6}$/.test(code));
    const bridge = globalThis.__ccpayFetchCheckoutSmsCode ||
      window.__ccpayFetchCheckoutSmsCode ||
      globalThis.__ccpayFetchCheckoutSmsCodeBinding ||
      window.__ccpayFetchCheckoutSmsCodeBinding;
    if (typeof bridge === 'function') {
      const resp = await Promise.resolve(bridge({ url: sms.url, ignored_codes: ignored }));
      const code = resp && resp.code ? String(resp.code) : '';
      if (/^\\d{6}$/.test(code) && !ignored.includes(code)) {
        return code;
      }
      const text = resp && (resp.text || resp.responseText || resp.error) || '';
      return firstAllowedCheckoutSmsCode(text, ignored);
    }
    return new Promise((resolve) => {
      if (typeof window.GM_xmlhttpRequest !== 'function') {
        resolve('');
        return;
      }
      window.GM_xmlhttpRequest({
        method: 'GET',
        url: sms.url,
        onload: (resp) => {
          resolve(firstAllowedCheckoutSmsCode(resp && resp.responseText || '', ignored));
        },
        onerror: () => resolve('')
      });
    });
  };
  const fillCheckoutSmsCode = async (reason = 'auto', force = false) => {
    if (!isPayPalTopFrame() || window.__ccpayCheckoutSmsFetchBusy || (!force && window.__ccpayCheckoutSmsFilledAt)) {
      return false;
    }
    const inputs = checkoutSmsCodeInputs();
    if (inputs.length !== 6) {
      return false;
    }
    const sms = activeCheckoutSms();
    if (!sms || !sms.url) {
      return false;
    }
    window.__ccpayCheckoutSmsFetchBusy = true;
    try {
      const code = await fetchCheckoutSmsCode(sms, checkoutSmsIgnoredCodes());
      if (!/^\\d{6}$/.test(code)) {
        console.info('[ccpay userscript] checkout sms code not ready');
        return false;
      }
      code.split('').forEach((digit, index) => setFieldValue(inputs[index], digit));
      window.__ccpayCheckoutSmsFilledAt = Date.now();
      window.__ccpayCheckoutSmsLastCode = code;
      console.info('[ccpay userscript] checkout sms code filled reason=' + reason);
      return true;
    } catch (err) {
      console.warn('[ccpay userscript] checkout sms fetch failed', err);
      return false;
    } finally {
      window.__ccpayCheckoutSmsFetchBusy = false;
    }
  };
  const payPalOtpRejected = () => {
    if (!isPayPalTopFrame()) {
      return false;
    }
    const text = bodyText();
    // PayPal can reject the current OTP either as a bad code or by asking for a fresh code.
    return /Check the code and try again\\.?/i.test(text) ||
      (/Sorry,\\s*something went wrong/i.test(text) && /Get a new code/i.test(text));
  };
  const clickPayPalOtpResend = (reason = 'otp-rejected', force = false) => {
    if (!isPayPalTopFrame() || (!force && !payPalOtpRejected()) || window.__ccpayCheckoutSmsResendBusy) {
      return false;
    }
    const now = Date.now();
    if (window.__ccpayCheckoutSmsLastResendAt && now - window.__ccpayCheckoutSmsLastResendAt < 6500) {
      return false;
    }
    const candidates = [
      document.querySelector('button[data-testid="resend-link"]'),
      ...Array.from(document.querySelectorAll('button, a, [role="button"], input[type="button"], input[type="submit"]'))
        .filter((el) => /^Resend$/i.test(visibleText(el)))
    ].filter((el, index, items) => el && items.indexOf(el) === index);
    const button = candidates.find((el) => isVisible(el) && !el.disabled && el.getAttribute('aria-disabled') !== 'true');
    if (!button) {
      return false;
    }
    const rejectedCode = rememberRejectedCheckoutSmsCode();
    clearCheckoutSmsCodeInputs();
    window.__ccpayCheckoutSmsFilledAt = 0;
    window.__ccpayCheckoutSmsResendBusy = true;
    window.__ccpayCheckoutSmsLastResendAt = now;
    window.__ccpayCheckoutSmsOtpSeenAt = now;
    window.__ccpayCheckoutSmsTimedResendDoneAt = force && reason === 'otp-wait-timeout' ? now : window.__ccpayCheckoutSmsTimedResendDoneAt;
    console.info('[ccpay userscript] checkout sms resend clicked reason=' + reason + ' rejected=' + rejectedCode);
    button.click();
    setTimeout(() => {
      window.__ccpayCheckoutSmsResendBusy = false;
      window.__ccpayCheckoutSmsFilledAt = 0;
      fillCheckoutSmsCode('resend-after-rejected', true);
    }, 5000);
    return true;
  };
  const clickPayPalOtpTimedResend = (reason = 'otp-wait-timeout') => {
    if (!checkoutSmsNeedsTimedResend()) {
      return false;
    }
    console.info('[ccpay userscript] checkout sms wait timed out; clicking resend reason=' + reason);
    return clickPayPalOtpResend('otp-wait-timeout', true);
  };
  const findPayPalStateNativeField = () => {
    return document.getElementById('billingState') ||
      findControlMatching('select, input', [/\\bstate\\b/i, /province/i, /administrative/i, /address-level1/i]);
  };
  const findPayPalCustomStateControl = () => {
    return Array.from(document.querySelectorAll('button, [role="combobox"], [aria-haspopup="listbox"], [aria-expanded]'))
      .find((el) => {
        if (!isVisible(el)) {
          return false;
        }
        const text = [controlText(el), nearbyText(el), visibleText(el.parentElement)].join(' ');
        return /(\\bstate\\b|province|administrative|address-level1)/i.test(text) &&
          !/(country|region|phone|card|expiration|expiry|month|year|paypal)/i.test(text);
      }) || null;
  };
  const retryPayPalRejectedAddress = (reason = 'paypal-address-rejected') => {
    if (!payPalAddressRejected()) {
      return false;
    }
    const now = Date.now();
    if (window.__ccpayPaypalAddressRetryAt && now - window.__ccpayPaypalAddressRetryAt <= 2500) {
      return true;
    }
    window.__ccpayPaypalAddressRetryAt = now;
    // PayPal leaves the rejected city/state/ZIP in red fields; rotate to a coherent US fallback and clear before refill.
    advanceHostedBillingAddress(reason);
    if (fillPayPalFromCheckoutConfig(reason, true)) {
      console.info('[ccpay userscript] paypal address retry prepared reason=' + reason);
      setTimeout(() => clickPayPalCheckoutSubmit(reason + '-resubmit'), 450);
      return true;
    }
    console.info('[ccpay userscript] paypal address retry pending fields reason=' + reason);
    return true;
  };
  const clickPayPalCheckoutSubmit = (reason = 'paypal-checkout-submit') => {
    if (!isPayPalTopFrame() || !window.__ccpayIsPaypalCheckoutPage()) {
      return false;
    }
    if (retryPayPalRejectedAddress(reason)) {
      return false;
    }
    const now = Date.now();
    if (window.__ccpayPaypalCheckoutSubmitClickedAt && now - window.__ccpayPaypalCheckoutSubmitClickedAt < 2500) {
      return true;
    }
    const candidates = [
      document.querySelector('[data-testid="submit-button"]'),
      document.querySelector('[data-testid="create-account-button"]'),
      document.querySelector('button[type="submit"]'),
      ...Array.from(document.querySelectorAll('button, [role="button"], input[type="button"], input[type="submit"]'))
    ].filter((el, index, items) => el && items.indexOf(el) === index);
    const buttons = candidates.filter((el) => {
      if (!isVisible(el) || el.disabled || el.getAttribute('aria-disabled') === 'true') {
        return false;
      }
      const text = visibleText(el);
      const meta = [text, el.id, el.name, el.getAttribute && el.getAttribute('data-testid')].filter(Boolean).join(' ');
      if (/resend|edit|cancel|back|paypal|country|region|state/i.test(meta)) {
        return false;
      }
      return /agree\\s*(?:&|and)\\s*create|create\\s+(?:an\\s+)?account|continue|next|submit|pay\\s*now|complete/i.test(meta);
    });
    const button = buttons[buttons.length - 1];
    if (!button) {
      return false;
    }
    try {
      button.scrollIntoView({ block: 'center', inline: 'center' });
    } catch (err) {}
    window.__ccpayPaypalCheckoutSubmitClickedAt = now;
    console.info('[ccpay userscript] paypal checkout submit clicked reason=' + reason + ' text=' + visibleText(button).slice(0, 120));
    try {
      for (const eventName of ['pointerdown', 'mousedown', 'pointerup', 'mouseup']) {
        button.dispatchEvent(new MouseEvent(eventName, { bubbles: true, cancelable: true, view: window }));
      }
    } catch (err) {}
    button.click();
    return true;
  };
  const fixPayPalRequiredState = (reason = 'paypal-state') => {
    if (!isPayPalTopFrame() || !window.__ccpayIsPaypalCheckoutPage()) {
      return false;
    }
    const pageText = bodyText();
    if (!/This is required|state\\s+is\\s+required|required\\s+state|select\\s+(?:a\\s+)?state/i.test(pageText)) {
      return false;
    }
    const addr = hostedBillingAddress();
    const wantedValues = paypalStateWantedValues(addr);
    if (!wantedValues.length) {
      return false;
    }
    const nativeField = findPayPalStateNativeField();
    if (nativeField) {
      const selected = wantedValues.some((value) => setSelectByTextOrValue(nativeField, value));
      if (!selected) {
        return false;
      }
      fireFieldEvents(nativeField);
      window.__ccpayPaypalStateFixedAt = Date.now();
      console.info('[ccpay userscript] paypal state selected reason=' + reason + ' value=' + addr.state);
      setTimeout(() => clickPayPalCheckoutSubmit(reason + '-state-selected'), 300);
      return true;
    }
    const now = Date.now();
    if (window.__ccpayPaypalStateFixBusy || (window.__ccpayPaypalStateFixClickedAt && now - window.__ccpayPaypalStateFixClickedAt < 1600)) {
      return false;
    }
    const control = findPayPalCustomStateControl();
    if (!control) {
      return false;
    }
    const currentText = [controlText(control), visibleText(control)].join(' ');
    if (paypalStateTextMatches(currentText, wantedValues)) {
      console.info('[ccpay userscript] paypal state already selected reason=' + reason + ' value=' + addr.state);
      return clickPayPalCheckoutSubmit(reason + '-state-present');
    }
    // PayPal's custom combobox renders the option list after the click, so select it on the next tick.
    window.__ccpayPaypalStateFixBusy = true;
    window.__ccpayPaypalStateFixClickedAt = now;
    try {
      control.scrollIntoView({ block: 'center', inline: 'center' });
    } catch (err) {}
    control.click();
    setTimeout(() => {
      const option = Array.from(document.querySelectorAll('[role="option"], [data-value], li, button'))
        .find((el) => {
          if (!isVisible(el)) {
            return false;
          }
          const text = [
            visibleText(el),
            el.getAttribute && el.getAttribute('data-value'),
            el.getAttribute && el.getAttribute('aria-label')
          ].filter(Boolean).join(' ');
          return paypalStateTextMatches(text, wantedValues);
        });
      if (option) {
        option.click();
        window.__ccpayPaypalStateFixedAt = Date.now();
        console.info('[ccpay userscript] paypal state selected reason=' + reason + ' value=' + addr.state);
        setTimeout(() => clickPayPalCheckoutSubmit(reason + '-state-selected'), 350);
      }
      window.__ccpayPaypalStateFixBusy = false;
    }, 350);
    return true;
  };
  const clickPayPalCreateAccount = (reason = 'paypal-login') => {
    if (!isPayPalTopFrame() || !window.__ccpayIsPaypalLoginPage() || window.__ccpayCreateAccountClickedAt) {
      return false;
    }
    const candidates = Array.from(document.querySelectorAll('button, a, [role="button"], input[type="button"], input[type="submit"]'))
      .filter((el) => isVisible(el) && /Create\\s+an\\s+Account|Create\\s+account/i.test(visibleText(el)));
    const button = candidates[candidates.length - 1];
    if (!button || button.disabled || button.getAttribute('aria-disabled') === 'true') {
      return false;
    }
    window.__ccpayCreateAccountClickedAt = Date.now();
    console.info('[ccpay userscript] clicking PayPal Create an Account reason=' + reason + ' text=' + visibleText(button).slice(0, 120));
    button.click();
    return true;
  };
  const clickPayPalConsentButton = (reason = 'paypal-consent') => {
    if (!isPayPalTopFrame() || window.__ccpayConsentClickedAt) {
      return false;
    }
    const candidates = [
      document.querySelector('#consentButton'),
      document.querySelector('[data-testid="consentButton"]'),
      ...Array.from(document.querySelectorAll('button, [role="button"], input[type="button"], input[type="submit"]'))
        .filter((el) => /Agree\\s+and\\s+Continue/i.test(visibleText(el)))
    ].filter((el, index, items) => el && items.indexOf(el) === index);
    const button = candidates.find((el) => {
      return isVisible(el) && !el.disabled && el.getAttribute('aria-disabled') !== 'true';
    });
    if (!button) {
      return false;
    }
    window.__ccpayConsentClickedAt = Date.now();
    console.info('[ccpay userscript] clicking PayPal Agree and Continue reason=' + reason + ' text=' + visibleText(button).slice(0, 120));
    button.click();
    return true;
  };
  const hostedCheckoutTermsCheckbox = () => {
    return document.getElementById('termsOfServiceConsentCheckbox') ||
      Array.from(document.querySelectorAll('input[type="checkbox"], [role="checkbox"]')).find((el) => {
        const text = nearbyText(el);
        return /(charged|terms|privacy|subscribe|cancel any time)/i.test(text) && !/save my information/i.test(text);
      }) || null;
  };
  const hostedCheckoutTermsChecked = (terms) => {
    if (!terms) {
      return true;
    }
    if (terms.checked === true || terms.getAttribute('aria-checked') === 'true') {
      return true;
    }
    return false;
  };
  const ensureHostedCheckoutTermsChecked = (reason = 'hosted-submit') => {
    if (!isHostedCheckoutTopFrame()) {
      return false;
    }
    const terms = hostedCheckoutTermsCheckbox();
    if (!terms || hostedCheckoutTermsChecked(terms)) {
      return true;
    }
    const target = terms.closest('label') || terms.parentElement || terms;
    try {
      target.click();
      fireFieldEvents(terms);
      console.info('[ccpay userscript] hosted terms checkbox clicked reason=' + reason);
    } catch (err) {
      console.warn('[ccpay userscript] hosted terms checkbox click failed', err);
      return false;
    }
    return hostedCheckoutTermsChecked(terms);
  };
  const findHostedCheckoutSubmitButton = () => {
    if (!isHostedCheckoutTopFrame()) {
      return null;
    }
    const candidates = Array.from(document.querySelectorAll('button')).filter((el) => {
      if (!isVisible(el)) {
        return false;
      }
      const text = visibleText(el);
      const testId = el.getAttribute('data-testid') || '';
      const className = String(el.className || '');
      if (/card-accordion-item-button|paypal-accordion-item-button/i.test(testId)) {
        return false;
      }
      if (/PayPal|Pay with card|Pay with PayPal/i.test(text)) {
        return false;
      }
      return testId === 'hosted-payment-submit-button' ||
        testId === 'submit-button' ||
        /SubmitButton--complete/.test(className) ||
        /^(Pay and subscribe|Subscribe|Pay)(\\s*Processing)?$/i.test(text);
    });
    return candidates[candidates.length - 1] || null;
  };
  const hostedSubmitDisabled = (button) => {
    if (!button) {
      return true;
    }
    const className = String(button.className || '');
    return Boolean(button.disabled) ||
      button.getAttribute('aria-disabled') === 'true' ||
      /disabled|SubmitButton--disabled/i.test(className);
  };
  const clickHostedCheckoutFinalSubmit = (reason = 'hosted-submit') => {
    if (!isHostedCheckoutTopFrame()) {
      return false;
    }
    const now = Date.now();
    if (window.__ccpayHostedFinalSubmitClickedAt && now - window.__ccpayHostedFinalSubmitClickedAt < 8000) {
      return true;
    }
    if (fillHostedContactEmail(reason)) {
      return false;
    }
    const repairedBilling = fillHostedBillingAddress(reason, hostedBillingHasZipError());
    if (repairedBilling || hostedBillingHasZipError()) {
      return false;
    }
    if (!ensureHostedCheckoutTermsChecked(reason)) {
      return false;
    }
    const button = findHostedCheckoutSubmitButton();
    if (!button || hostedSubmitDisabled(button)) {
      return false;
    }
    try {
      button.scrollIntoView({ block: 'center', inline: 'center' });
    } catch (err) {}
    window.__ccpayHostedFinalSubmitClickedAt = now;
    const label = visibleText(button).slice(0, 120);
    console.info('[ccpay userscript] hosted final submit clicked reason=' + reason + ' text=' + label);
    try {
      for (const eventName of ['pointerdown', 'mousedown', 'pointerup', 'mouseup']) {
        button.dispatchEvent(new MouseEvent(eventName, { bubbles: true, cancelable: true, view: window }));
      }
    } catch (err) {}
    button.click();
    return true;
  };
  const startHostedCheckoutFinalSubmitLoop = () => {
    if (!isHostedCheckoutTopFrame() || window.__ccpayHostedFinalSubmitLoopStarted) {
      return;
    }
    window.__ccpayHostedFinalSubmitLoopStarted = true;
    const stopAt = Date.now() + 45000;
    const tick = () => {
      prepareCheckoutCompatibility();
      clickHostedCheckoutFinalSubmit('hosted-final-loop');
      if (Date.now() >= stopAt || !isHostedCheckoutTopFrame()) {
        clearInterval(window.__ccpayHostedFinalSubmitLoopTimer);
        window.__ccpayHostedFinalSubmitLoopTimer = null;
      }
    };
    window.__ccpayHostedFinalSubmitLoopTimer = setInterval(tick, 750);
    setTimeout(tick, 250);
  };
  const startCompatibilityLoop = () => {
    if (!(isHostedCheckoutTopFrame() || isPayPalTopFrame()) || window.__ccpayCompatibilityLoopStarted) {
      return;
    }
    window.__ccpayCompatibilityLoopStarted = true;
    const stopAt = Date.now() + (isPayPalTopFrame() ? 120000 : 20000);
    const tick = () => {
      if (isHostedCheckoutTopFrame()) {
        prepareCheckoutCompatibility();
        fillHostedContactEmail('compat-loop');
        startHostedCheckoutFinalSubmitLoop();
      }
      if (isPayPalTopFrame()) {
        preparePayPalCompatibility();
        fillPayPalFromCheckoutConfig();
        fixPayPalRequiredState('compat-loop');
        retryPayPalRejectedAddress('compat-loop');
        clickPayPalOtpTimedResend('compat-loop') || clickPayPalOtpResend('compat-loop') || fillCheckoutSmsCode('compat-loop');
        clickPayPalConsentButton('compat-loop');
      }
      if (Date.now() >= stopAt) {
        clearInterval(window.__ccpayCompatibilityLoopTimer);
        window.__ccpayCompatibilityLoopTimer = null;
      }
    };
    window.__ccpayCompatibilityLoopTimer = setInterval(tick, 250);
    tick();
  };
  const prepareCheckoutCompatibility = () => {
    if (!isHostedCheckoutTopFrame()) {
      return;
    }
    // The uploaded script knows older Stripe selectors; map the current visible controls to them.
    if (!document.querySelector('[data-testid="paypal-accordion-item-button"], .paypal-accordion-item button')) {
      const paypalControl = Array.from(document.querySelectorAll('button, [role="button"], label'))
        .find((el) => /paypal/i.test(visibleText(el)));
      if (paypalControl) {
        paypalControl.setAttribute('data-testid', 'paypal-accordion-item-button');
        console.info('[ccpay userscript] compatibility paypal control ' + visibleText(paypalControl).slice(0, 120));
      }
    }
    if (!document.getElementById('termsOfServiceConsentCheckbox')) {
      const checkboxes = Array.from(document.querySelectorAll('input[type="checkbox"], [role="checkbox"]'));
      const termsCheckbox = checkboxes.find((el) => {
        const text = nearbyText(el);
        return /(charged|terms|privacy|subscribe|cancel any time)/i.test(text) && !/save my information/i.test(text);
      }) || (checkboxes.length > 1 ? checkboxes[checkboxes.length - 1] : null);
      if (termsCheckbox) {
        termsCheckbox.id = 'termsOfServiceConsentCheckbox';
        console.info('[ccpay userscript] compatibility terms checkbox ready');
      }
    }
    setNativeCountryToUs() || clickCustomCountryUs();
    prepareLegacyBillingFields();
    fillHostedContactEmail('hosted-compat');
    fillHostedBillingAddress('hosted-compat', hostedBillingHasZipError());
  };
  const paypalAutomationSignature = () => {
    const controls = Array.from(document.querySelectorAll('input, select, textarea, button'))
      .filter(isVisible)
      .slice(0, 30)
      .map((el) => controlText(el))
      .join('|')
      .slice(0, 1200);
    return [location.href, document.readyState, controls, bodyText().length].join('::');
  };
  const paypalStageKey = () => {
    if (!isPayPalTopFrame()) {
      return '';
    }
    if (checkoutSmsCodeInputs().length === 6) {
      return 'paypal-otp';
    }
    if (window.__ccpayIsPaypalCheckoutPage()) {
      return 'paypal-checkout';
    }
    if (window.__ccpayIsPaypalLoginPage()) {
      return 'paypal-login';
    }
    return 'paypal-' + location.pathname;
  };
  const runCheckoutUserScript = (reason = 'initial') => {
    const now = Date.now();
    if (window.__ccpayUserScriptRunning || (window.__ccpayLastUserScriptRunAt && now - window.__ccpayLastUserScriptRunAt < 3500)) {
      return;
    }
    try {
      window.__ccpayUserScriptRunning = true;
      window.__ccpayLastUserScriptRunAt = now;
      startCompatibilityLoop();
      if (isPayPalTopFrame() && checkoutSmsCodeInputs().length === 6) {
        preparePayPalCompatibility();
        clickPayPalOtpTimedResend(reason) || clickPayPalOtpResend(reason) || fillCheckoutSmsCode(reason);
        console.info('[ccpay userscript] skip uploaded script on paypal otp reason=' + reason);
        return;
      }
      const payPalStage = paypalStageKey();
      if (payPalStage) {
        retryPayPalRejectedAddress(reason);
        window.__ccpayPaypalUploadedRunKeys = window.__ccpayPaypalUploadedRunKeys || {};
        if (window.__ccpayPaypalUploadedRunKeys[payPalStage]) {
          console.info('[ccpay userscript] uploaded script already ran for paypal stage=' + payPalStage + ' reason=' + reason);
          return;
        }
        window.__ccpayPaypalUploadedRunKeys[payPalStage] = now;
      }
      if (isPayPalTopFrame()) {
        preparePayPalCompatibility();
        fillPayPalFromCheckoutConfig();
        fixPayPalRequiredState(reason);
        clickPayPalOtpTimedResend(reason) || clickPayPalOtpResend(reason) || fillCheckoutSmsCode(reason);
        clickPayPalConsentButton(reason);
        window.__ccpayLastPaypalAutomationSignature = paypalAutomationSignature();
        console.info('[ccpay userscript] paypal run reason=' + reason + ' ' + frameDetails());
        setTimeout(() => clickPayPalCreateAccount(reason), 2800);
      }
__USER_SCRIPT__
      if (isPayPalTopFrame()) {
        preparePayPalCompatibility();
        applyCheckoutRuntimeToUploadedConfig('post-uploaded');
        setTimeout(() => fillPayPalFromCheckoutConfig('post-uploaded-delayed'), 2500);
        setTimeout(() => fillPayPalFromCheckoutConfig('post-uploaded-delayed'), 4500);
        setTimeout(() => fillPayPalFromCheckoutConfig('post-uploaded-delayed'), 6500);
        setTimeout(() => fixPayPalRequiredState('post-uploaded-delayed'), 900);
        setTimeout(() => fixPayPalRequiredState('post-uploaded-delayed'), 3000);
        clickPayPalOtpTimedResend('post-uploaded-delayed') || clickPayPalOtpResend('post-uploaded-delayed') || fillCheckoutSmsCode('post-uploaded-delayed');
        setTimeout(() => clickPayPalConsentButton('post-uploaded-delayed'), 1200);
      }
    } catch (err) {
      console.error('[ccpay userscript] failed', err);
    } finally {
      setTimeout(() => {
        window.__ccpayUserScriptRunning = false;
      }, 1000);
    }
  };
  window.__ccpayInstallPaypalRerunWatcher = () => {
    if (!isPayPalTopFrame() || window.__ccpayPaypalRerunWatcherStarted) {
      return;
    }
    window.__ccpayPaypalRerunWatcherStarted = true;
    let debounceTimer = null;
    const schedule = (reason) => {
      clearTimeout(debounceTimer);
      debounceTimer = setTimeout(() => {
        if (!isPayPalTopFrame()) {
          return;
        }
        preparePayPalCompatibility();
        const signature = paypalAutomationSignature();
        if (signature === window.__ccpayLastPaypalAutomationSignature) {
          return;
        }
        window.__ccpayLastPaypalAutomationSignature = signature;
        console.info('[ccpay userscript] paypal rerun scheduled reason=' + reason + ' ' + frameDetails());
        runCheckoutUserScript(reason);
      }, 900);
    };
    const patchHistory = (name) => {
      const original = history[name];
      if (typeof original !== 'function') {
        return;
      }
      history[name] = function () {
        const result = original.apply(this, arguments);
        schedule(name);
        return result;
      };
    };
    patchHistory('pushState');
    patchHistory('replaceState');
    window.addEventListener('popstate', () => schedule('popstate'));
    if (document.documentElement && typeof MutationObserver === 'function') {
      const observer = new MutationObserver(() => schedule('mutation'));
      observer.observe(document.documentElement, { childList: true, subtree: true, characterData: true });
    }
    window.__ccpayPaypalRerunInterval = setInterval(() => schedule('interval'), 2500);
    console.info('[ccpay userscript] paypal rerun watcher ready ' + frameDetails());
  };
  (async () => {
    // PayPal can keep adding checkout widgets after load; wait for a quiet DOM before automating.
    try {
      console.info('[ccpay userscript] wrapper loaded ' + frameDetails());
      console.info('[ccpay userscript] ready wait start ' + frameDetails() + ` domStableMs=${domStableMs} maxWaitMs=${maxWaitMs} startDelayMs=${startDelayMs} loadWaitMs=${loadWaitMs}`);
      const loadReason = await waitForLoadComplete(loadWaitMs);
      console.info('[ccpay userscript] load wait done ' + loadReason + ' ' + frameDetails());
      const stableReason = isHostedCheckoutTopFrame()
        ? await waitForCheckoutReady(maxWaitMs)
        : (isPayPalTopFrame()
          ? await waitForPayPalReady(maxWaitMs)
          : await waitForDomStable(domStableMs, maxWaitMs));
      window.__ccpayUserScriptReadyWaitDoneAt = Date.now();
      console.info('[ccpay userscript] DOM stable wait done ' + stableReason + ' ' + frameDetails());
      await nextFrame();
      await nextFrame();
      await sleep(startDelayMs);
    } catch (err) {
      console.warn('[ccpay userscript] page-ready wait failed, continuing', err);
    }
    window.__ccpayUserScriptRunAt = Date.now();
    console.info('[ccpay userscript] running uploaded script ' + frameDetails());
    runCheckoutUserScript();
    window.__ccpayInstallPaypalRerunWatcher();
    window.__ccpayUserScriptReturnedAt = Date.now();
    console.info('[ccpay userscript] uploaded script returned ' + frameDetails());
  })();
})();
"""
    wrapped_script = (
        wrapped_script
        .replace("__CHECKOUT_DOCUMENT_GUARD__", _checkout_userscript_document_guard())
        .replace("__DOM_STABLE_MS__", str(dom_stable_ms))
        .replace("__MAX_WAIT_MS__", str(max_wait_ms))
        .replace("__START_DELAY_MS__", str(start_delay_ms))
        .replace("__LOAD_WAIT_MS__", str(load_wait_ms))
        .replace("__CHECKOUT_CONFIG__", runtime_json)
        .replace("__USER_SCRIPT__", indented_script)
    )
    ctx.add_init_script(wrapped_script)
    _log(
        "      [Browser] 已注入 checkout user script: "
        f"{script_path} sms={len(runtime_config.get('sms_pool') or [])} cards={len(runtime_config.get('cards') or [])}"
    )
    return {
        "script_path": script_path,
        "gm_shim": gm_shim_script,
        "wrapped_script": wrapped_script,
        "runtime_config": runtime_config,
        "browser_cfg": browser_cfg,
    }


def _install_checkout_page_diagnostics(page) -> None:
    """Mirror browser console and page errors into card.log for userscript debugging."""
    if getattr(page, "_ccpay_checkout_diagnostics_installed", False):
        return
    try:
        setattr(page, "_ccpay_checkout_diagnostics_installed", True)
    except Exception:
        pass
    on = getattr(page, "on", None)
    if not callable(on):
        return

    def _event_attr(obj, name: str) -> str:
        value = getattr(obj, name, "")
        if callable(value):
            try:
                value = value()
            except Exception:
                value = ""
        return str(value or "")

    def _on_console(msg) -> None:
        msg_type = _event_attr(msg, "type") or "log"
        text = _event_attr(msg, "text")
        _log(f"      [Browser console:{msg_type}] {text[:1500]}")

    def _on_page_error(exc) -> None:
        _log(f"      [Browser pageerror] {str(exc)[:1500]}")

    def _on_frame_navigated(frame) -> None:
        try:
            parent_frame = getattr(frame, "parent_frame", None)
            if callable(parent_frame):
                parent_frame = parent_frame()
            is_main = parent_frame is None
            frame_url = str(getattr(frame, "url", "") or "")
        except Exception:
            return
        if is_main and frame_url:
            _log(f"      [Browser] 页面导航: {frame_url[:300]}")

    def _on_popup(popup) -> None:
        _log(f"      [Browser] 检测到新弹窗/页面: {str(getattr(popup, 'url', '') or '')[:300]}")
        _install_checkout_page_diagnostics(popup)

    try:
        on("console", _on_console)
        on("pageerror", _on_page_error)
        on("framenavigated", _on_frame_navigated)
        on("popup", _on_popup)
    except Exception as e:
        _log(f"      [Browser] 安装页面诊断日志失败: {e}")


def _checkout_page_runtime_state(page) -> dict:
    """Read the visible document state; page.url can lag behind Firefox UI on PayPal redirects."""
    evaluate = getattr(page, "evaluate", None)
    page_url = str(getattr(page, "url", "") or "")
    if not callable(evaluate):
        return {"url": page_url, "pageUrl": page_url, "evaluateUnavailable": True}
    try:
        state = evaluate("""
() => {
  window.__ccpayPageRuntimeState = true;
  const visibleText = (el) => {
    if (!el) {
      return '';
    }
    return [
      el.id,
      el.name,
      el.autocomplete,
      el.placeholder,
      el.getAttribute && el.getAttribute('aria-label'),
      el.getAttribute && el.getAttribute('data-testid'),
      el.textContent
    ].filter(Boolean).join(' ').replace(/\\s+/g, ' ').trim();
  };
  const isVisible = (el) => {
    if (!el) {
      return false;
    }
    const rect = el.getBoundingClientRect();
    const style = window.getComputedStyle(el);
    return rect.width > 0 && rect.height > 0 && style.display !== 'none' && style.visibility !== 'hidden';
  };
  const text = document.body ? (document.body.innerText || '') : '';
  const normalizedText = text.replace(/\\s+/g, ' ').trim();
  const lowerText = normalizedText.toLowerCase();
  const paypalTerminalError = location.host.includes('paypal.com') && (
    lowerText.includes('sorry, something went wrong. please try again') ||
    (lowerText.includes('something went wrong') && lowerText.includes('please try again') && lowerText.includes('return to merchant')) ||
    (text.includes('遇到了一些问题') && (text.includes('请稍后重试') || text.includes('请重试')))
  );
  const paypalSecurityChallengeBlocked = location.host.includes('paypal.com') && (
    (lowerText.includes('您已被阻止') || lowerText.includes("you've been blocked") || lowerText.includes('you have been blocked')) &&
    (
      lowerText.includes('无法加载安全挑战') ||
      lowerText.includes('unable to load security challenge') ||
      lowerText.includes('unable to load the security challenge') ||
      lowerText.includes("couldn't load the security challenge") ||
      lowerText.includes('could not load the security challenge')
    )
  );
  const hasPayPalOption = Array.from(document.querySelectorAll('button, [role="button"], label, [data-testid]'))
    .some((el) => {
      if (!isVisible(el)) {
        return false;
      }
      const text = visibleText(el);
      const testId = el.getAttribute && el.getAttribute('data-testid') || '';
      return /paypal-accordion-item-button/i.test(testId) || /Pay\\s*with\\s*PayPal|\\bPayPal\\b/i.test(text);
    });
  const hostedPayPalOptionMissing = (location.host.includes('pay.openai.com') || location.host.includes('checkout.stripe.com')) &&
    lowerText.includes('payment method') &&
    lowerText.includes('card') &&
    (lowerText.includes('card information') || lowerText.includes('billing address') || lowerText.includes('cardholder name')) &&
    !hasPayPalOption;
  const controls = Array.from(document.querySelectorAll('input, select, textarea, button, [role="button"]'))
    .filter(isVisible)
    .slice(0, 16)
    .map(visibleText)
    .filter(Boolean)
    .join(' | ')
    .slice(0, 700);
  return {
    url: location.href,
    pageUrl: '',
    readyState: document.readyState,
    isPaypal: location.host.includes('paypal.com'),
    isCheckout: location.host.includes('pay.openai.com') || location.host.includes('checkout.stripe.com'),
    isChatgpt: location.host.includes('chatgpt.com'),
    gmReady: Boolean(window.__ccpayGmXmlhttpRequestReady),
    wrapperLoaded: Boolean(window.__ccpayUserScriptWrapperLoadedAt),
    userScriptRun: Boolean(window.__ccpayUserScriptRunAt),
    paypalWatcher: Boolean(window.__ccpayPaypalRerunWatcherStarted),
    paypalTerminalError,
    paypalSecurityChallengeBlocked,
    hostedPayPalOptionMissing,
    paypalTerminalErrorText: paypalTerminalError ? normalizedText.slice(0, 260) : '',
    bodyTextLength: text.length,
    bodySnippet: normalizedText.slice(0, 220),
    controls
  };
}
""")
        if isinstance(state, dict):
            state["pageUrl"] = page_url
            return state
    except Exception as e:
        return {"url": page_url, "pageUrl": page_url, "evaluateError": str(e)}
    return {"url": page_url, "pageUrl": page_url}


def _checkout_runtime_state_signature(state: dict) -> str:
    """Build a compact signature so keep-open diagnostics log only meaningful changes."""
    return "|".join([
        str(state.get("url") or ""),
        str(state.get("pageUrl") or ""),
        str(state.get("readyState") or ""),
        "gm=1" if state.get("gmReady") else "gm=0",
        "wrap=1" if state.get("wrapperLoaded") else "wrap=0",
        "run=1" if state.get("userScriptRun") else "run=0",
        "watch=1" if state.get("paypalWatcher") else "watch=0",
        "paypal_error=1" if state.get("paypalTerminalError") else "paypal_error=0",
        "paypal_blocked=1" if state.get("paypalSecurityChallengeBlocked") else "paypal_blocked=0",
        "hosted_paypal_missing=1" if state.get("hostedPayPalOptionMissing") else "hosted_paypal_missing=0",
        str(state.get("bodyTextLength") or 0),
        str(state.get("controls") or "")[:220],
    ])


def _checkout_paypal_terminal_error(state: dict) -> str:
    """Detect PayPal hard-error pages that cannot recover by waiting or rerunning the userscript."""
    ready = str(state.get("readyState") or "").strip().lower()
    if ready and ready != "complete":
        return ""
    if state.get("paypalTerminalError"):
        return "something_went_wrong"
    url = f"{state.get('url') or ''} {state.get('pageUrl') or ''}".lower()
    text = " ".join([
        str(state.get("bodySnippet") or ""),
        str(state.get("controls") or ""),
        str(state.get("paypalTerminalErrorText") or ""),
    ]).lower()
    if not (state.get("isPaypal") or "paypal.com" in url):
        return ""
    if state.get("paypalSecurityChallengeBlocked"):
        return "security_challenge_blocked"
    if "sorry, something went wrong" in text:
        return "something_went_wrong"
    if _is_paypal_security_challenge_blocked_text(text):
        return "security_challenge_blocked"
    if "something went wrong" in text and "please try again" in text and "return to merchant" in text:
        return "something_went_wrong"
    if "遇到了一些问题" in text and ("请稍后重试" in text or "请重试" in text):
        return "something_went_wrong"
    return ""


def _checkout_terminal_error_confirm_seconds() -> float:
    """Wait briefly so PayPal loading shells containing error strings do not get closed early."""
    try:
        return max(0.0, float(os.getenv("PAYPAL_CHECKOUT_TERMINAL_ERROR_CONFIRM_SECONDS", "8") or 8))
    except Exception:
        return 8.0


def _checkout_missing_paypal_confirm_seconds() -> float:
    """Wait for hosted checkout payment methods to settle before treating PayPal as absent."""
    try:
        return max(1.0, float(os.getenv("PAYPAL_CHECKOUT_MISSING_PAYPAL_CONFIRM_SECONDS", "20") or 20))
    except Exception:
        return 20.0


def _close_checkout_context(ctx) -> None:
    """Close Camoufox immediately when a terminal checkout page is detected."""
    close = getattr(ctx, "close", None)
    if callable(close):
        try:
            close()
        except Exception:
            pass


def _log_checkout_runtime_state(page_index: int, page_count: int, state: dict) -> None:
    """Write enough page state to diagnose missed PayPal script injection without dumping secrets."""
    _log(
        "      [Browser] keep-open page "
        f"{page_index + 1}/{page_count}: "
        f"url={str(state.get('url') or '')[:260]} "
        f"page_url={str(state.get('pageUrl') or '')[:160]} "
        f"ready={state.get('readyState', '')} "
        f"gm={int(bool(state.get('gmReady')))} "
        f"wrapper={int(bool(state.get('wrapperLoaded')))} "
        f"run={int(bool(state.get('userScriptRun')))} "
        f"watcher={int(bool(state.get('paypalWatcher')))} "
        f"text={state.get('bodyTextLength', 0)} "
        f"controls={str(state.get('controls') or '')[:260]}"
    )


def _maybe_reinject_checkout_userscript(page, userscript_bundle: dict | None, state: dict, reason: str) -> bool:
    """Fallback for PayPal pages that were opened after the context init script was missed."""
    if not userscript_bundle or not state.get("isPaypal"):
        return False
    if state.get("wrapperLoaded") and state.get("userScriptRun") and state.get("paypalWatcher"):
        return False

    now = time.time()
    last_injected = float(getattr(page, "_ccpay_paypal_reinject_at", 0) or 0)
    if last_injected and now - last_injected < 15:
        return False
    try:
        setattr(page, "_ccpay_paypal_reinject_at", now)
    except Exception:
        pass

    evaluate = getattr(page, "evaluate", None)
    if not callable(evaluate):
        return False
    try:
        if not state.get("gmReady") and userscript_bundle.get("gm_shim"):
            evaluate(userscript_bundle["gm_shim"])
        evaluate(userscript_bundle["wrapped_script"])
        _log(
            "      [Browser] PayPal 页面未检测到 userscript，已主动补注入 "
            f"reason={reason} url={str(state.get('url') or '')[:260]}"
        )
        return True
    except Exception as e:
        _log(f"      [Browser] PayPal userscript 补注入失败 reason={reason}: {e}")
        return False


def _checkout_submit_state(page) -> dict:
    """Inspect whether the hosted checkout form is ready for the final submit click."""
    evaluate = getattr(page, "evaluate", None)
    if not callable(evaluate):
        return {"ready": False, "reason": "evaluate-unavailable"}
    try:
        state = evaluate("""
() => {
  const visibleText = (el) => {
    if (!el) {
      return '';
    }
    return [
      el.getAttribute && el.getAttribute('aria-label'),
      el.textContent,
      el.value
    ].filter(Boolean).join(' ').replace(/\\s+/g, ' ').trim();
  };
  const isVisible = (el) => {
    if (!el) {
      return false;
    }
    const rect = el.getBoundingClientRect();
    const style = window.getComputedStyle(el);
    return rect.width > 0 && rect.height > 0 && style.display !== 'none' && style.visibility !== 'hidden';
  };
  const checkoutHost = location.host.includes('pay.openai.com') || location.host.includes('checkout.stripe.com');
  const pageText = document.body ? (document.body.innerText || document.body.textContent || '') : '';
  const zipError = /Invalid ZIP code|Invalid postal code/i.test(pageText);
  const terms = document.getElementById('termsOfServiceConsentCheckbox') ||
    Array.from(document.querySelectorAll('input[type="checkbox"], [role="checkbox"]')).find((el) => {
      const text = visibleText(el.closest('label') || el.parentElement);
      return /(charged|terms|privacy|subscribe|cancel any time)/i.test(text);
    });
  const termsReady = !terms || terms.checked === true || terms.getAttribute('aria-checked') === 'true';
  const presentBillingFields = ['billingAddressLine1', 'billingLocality', 'billingPostalCode']
    .map((id) => document.getElementById(id))
    .filter(Boolean);
  const billingFieldsReady = presentBillingFields.length === 0 || presentBillingFields.every((el) => {
    // Post-PayPal confirmation pages may only show terms + Subscribe; when
    // billing fields are absent, do not block the final submit rescue.
    return String(el.value || '').trim();
  });
  const fieldReady = billingFieldsReady;
  if (!fieldReady && presentBillingFields.length > 0) {
    presentBillingFields.forEach((el) => {
      if (!String(el.value || '').trim()) {
        el.setAttribute('data-ccpay-empty-billing-field', '1');
      }
    });
  }
  const buttons = Array.from(document.querySelectorAll('button')).filter(isVisible);
  const button = buttons.find((el) => {
    const text = visibleText(el);
    const isSubmitLike = el.getAttribute('data-testid') === 'hosted-payment-submit-button' ||
      el.getAttribute('data-testid') === 'submit-button' ||
      /SubmitButton--complete/.test(el.className || '') ||
      /(Pay and subscribe|Subscribe|^Pay$)/i.test(text);
    return isSubmitLike && !/PayPal|Card/i.test(text);
  });
  const disabled = !button || button.disabled || button.getAttribute('aria-disabled') === 'true';
  let reason = 'ready';
  if (!checkoutHost) {
    reason = 'not-checkout-host';
  } else if (zipError) {
    reason = 'billing-zip-invalid';
  } else if (!termsReady) {
    reason = 'terms-not-checked';
  } else if (!fieldReady) {
    reason = 'billing-fields-not-ready';
  } else if (!button) {
    reason = 'submit-button-not-found';
  } else if (disabled) {
    reason = 'submit-button-disabled';
  }
  return {
    ready: checkoutHost && !zipError && termsReady && fieldReady && Boolean(button) && !disabled,
    reason,
    url: location.href,
    buttonText: button ? visibleText(button) : '',
  };
}
""")
        return state if isinstance(state, dict) else {"ready": False, "reason": "invalid-state"}
    except Exception as e:
        return {"ready": False, "reason": f"evaluate-failed: {e}"}


def _click_checkout_submit_with_playwright(page, browser_cfg: dict) -> bool:
    """Use Playwright's trusted click as a fallback after the uploaded script fills the checkout form."""
    if browser_cfg.get("user_script_submit_rescue_enabled", True) is False:
        return False
    attempts = _checkout_browser_int(browser_cfg, "user_script_submit_rescue_attempts", 2, 0, 5)
    interval_ms = _checkout_browser_int(browser_cfg, "user_script_submit_rescue_interval_ms", 4000, 500, 20000)
    if attempts <= 0:
        return False

    locator_fn = getattr(page, "locator", None)
    wait_for_timeout = getattr(page, "wait_for_timeout", None)
    clicked = False

    def _last_locator(locator):
        last = getattr(locator, "last", None)
        if callable(last):
            return last()
        return last or locator

    def _locator_has_match(locator) -> bool:
        count = getattr(locator, "count", None)
        if not callable(count):
            return True
        try:
            return count() > 0
        except Exception:
            return True

    def _mark_final_submit_button() -> dict:
        evaluate = getattr(page, "evaluate", None)
        if not callable(evaluate):
            return {"found": False, "reason": "evaluate-unavailable"}
        try:
            marked = evaluate("""
() => {
  const visibleText = (el) => {
    if (!el) {
      return '';
    }
    return [
      el.getAttribute && el.getAttribute('aria-label'),
      el.textContent,
      el.value
    ].filter(Boolean).join(' ').replace(/\\s+/g, ' ').trim();
  };
  const isVisible = (el) => {
    if (!el) {
      return false;
    }
    const rect = el.getBoundingClientRect();
    const style = window.getComputedStyle(el);
    return rect.width > 0 && rect.height > 0 && style.display !== 'none' && style.visibility !== 'hidden';
  };
  document.querySelectorAll('[data-ccpay-final-submit]').forEach((el) => {
    el.removeAttribute('data-ccpay-final-submit');
  });
  const candidates = Array.from(document.querySelectorAll('button')).filter((el) => {
    if (!isVisible(el)) {
      return false;
    }
    const text = visibleText(el);
    const testId = el.getAttribute('data-testid') || '';
    const className = String(el.className || '');
    if (/card-accordion-item-button|paypal-accordion-item-button/i.test(testId)) {
      return false;
    }
    if (/PayPal|Pay with card|Pay with PayPal/i.test(text)) {
      return false;
    }
    return testId === 'hosted-payment-submit-button' ||
      testId === 'submit-button' ||
      /SubmitButton--complete/.test(className) ||
      /^(Pay and subscribe|Subscribe|Pay)(\\s*Processing)?$/i.test(text);
  });
  const button = candidates[candidates.length - 1];
  if (!button) {
    return { found: false, reason: 'submit-button-not-found' };
  }
  button.setAttribute('data-ccpay-final-submit', '1');
  return { found: true, text: visibleText(button), testId: button.getAttribute('data-testid') || '' };
}
""")
            return marked if isinstance(marked, dict) else {"found": False, "reason": "invalid-marker-result"}
        except Exception as e:
            return {"found": False, "reason": f"marker-failed: {e}"}

    def _find_submit_button():
        if not callable(locator_fn):
            return None, {"found": False, "reason": "locator-unavailable"}
        selector_locator = locator_fn(
            "button[data-testid='hosted-payment-submit-button'], "
            "button[data-testid='submit-button'], "
            "button.SubmitButton--complete"
        )
        if _locator_has_match(selector_locator):
            return _last_locator(selector_locator), {"found": True, "reason": "selector"}
        marked = _mark_final_submit_button()
        if marked.get("found"):
            marker_locator = locator_fn("button[data-ccpay-final-submit='1']")
            if _locator_has_match(marker_locator):
                return _last_locator(marker_locator), marked
        get_by_role = getattr(page, "get_by_role", None)
        if callable(get_by_role):
            role_locator = get_by_role("button", name=re.compile(r"^(Pay and subscribe|Subscribe|Pay)$", re.I))
            if _locator_has_match(role_locator):
                return _last_locator(role_locator), {"found": True, "reason": "role-exact"}
        return None, marked

    for attempt in range(1, attempts + 1):
        state = _checkout_submit_state(page)
        if not state.get("ready"):
            _log(
                "      [Browser] final submit rescue 等待中 "
                f"({attempt}/{attempts}): {state.get('reason')} text={state.get('buttonText', '')[:80]}"
            )
            try:
                if callable(wait_for_timeout):
                    wait_for_timeout(interval_ms)
                else:
                    time.sleep(interval_ms / 1000)
            except Exception:
                pass
            continue

        try:
            button, marker = _find_submit_button()
            if button is None:
                _log(f"      [Browser] final submit rescue 未找到可点击按钮: {marker.get('reason')}")
                return clicked
            button.click(timeout=5000)
            clicked = True
            _log(f"      [Browser] final submit rescue 已点击: {str(state.get('buttonText') or '')[:80]}")
            try:
                if callable(wait_for_timeout):
                    wait_for_timeout(interval_ms)
                else:
                    time.sleep(interval_ms / 1000)
            except Exception:
                pass
            post_state = _checkout_submit_state(page)
            if not post_state.get("ready"):
                return True
        except Exception as e:
            _log(f"      [Browser] final submit rescue 点击失败 ({attempt}/{attempts}): {e}")
            try:
                if callable(wait_for_timeout):
                    wait_for_timeout(interval_ms)
                else:
                    time.sleep(interval_ms / 1000)
            except Exception:
                pass

    return clicked


def _wait_for_checkout_userscript_start(page, browser_cfg: dict) -> None:
    """Wait for the top checkout document to start the uploaded script before snapshot/keep-open."""
    dom_stable_ms = _checkout_browser_int(browser_cfg, "user_script_dom_stable_ms", 1200, 100, 10000)
    max_wait_ms = _checkout_browser_int(browser_cfg, "user_script_max_wait_ms", 30000, dom_stable_ms, 120000)
    start_delay_ms = _checkout_browser_int(browser_cfg, "user_script_start_delay_ms", 1500, 0, 60000)
    default_timeout = max_wait_ms + start_delay_ms + 5000
    timeout_ms = _checkout_browser_int(browser_cfg, "user_script_start_timeout_ms", default_timeout, 1000, 180000)
    post_start_wait_ms = _checkout_browser_int(browser_cfg, "user_script_post_start_wait_ms", 15000, 0, 60000)
    wait_for_function = getattr(page, "wait_for_function", None)
    started = False

    if callable(wait_for_function):
        try:
            _log(f"      [Browser] 等待 checkout user script 启动 (timeout={timeout_ms}ms) ...")
            wait_for_function("() => Boolean(window.__ccpayUserScriptRunAt)", timeout=timeout_ms)
            _log("      [Browser] checkout user script 已启动")
            started = True
        except Exception as e:
            _log(f"      [Browser] 等待 checkout user script 启动超时/失败，继续保持浏览器打开: {e}")

    if started and post_start_wait_ms > 0:
        # Keep Playwright active briefly so delayed clicks/timers inside the uploaded script can fire visibly.
        wait_for_timeout = getattr(page, "wait_for_timeout", None)
        try:
            if callable(wait_for_timeout):
                wait_for_timeout(post_start_wait_ms)
            else:
                time.sleep(post_start_wait_ms / 1000)
        except Exception:
            pass
        _click_checkout_submit_with_playwright(page, browser_cfg)


def _wait_for_camoufox_close(ctx, userscript_bundle: dict | None = None) -> dict | None:
    """Block until the visible Camoufox window closes or checkout redirects back to ChatGPT."""
    seen_states: dict[int, str] = {}
    terminal_error_seen: dict[int, tuple[str, float]] = {}
    missing_paypal_seen: dict[int, float] = {}
    seen_page_count: int | None = None
    while True:
        try:
            pages = list(getattr(ctx, "pages", []) or [])
        except Exception:
            return
        if not pages:
            return
        if seen_page_count != len(pages):
            seen_page_count = len(pages)
            _log(f"      [Browser] keep-open page count: {seen_page_count}")
        alive = []
        for index, page in enumerate(pages):
            is_closed = getattr(page, "is_closed", None)
            if callable(is_closed):
                try:
                    if is_closed():
                        continue
                except Exception:
                    continue
            alive.append(page)
            _install_checkout_page_diagnostics(page)
            state = _checkout_page_runtime_state(page)
            page_id = id(page)
            signature = _checkout_runtime_state_signature(state)
            if seen_states.get(page_id) != signature:
                seen_states[page_id] = signature
                _log_checkout_runtime_state(index, len(pages), state)
            state_url = str(state.get("url") or state.get("pageUrl") or "")
            terminal_error = _checkout_paypal_terminal_error(state)
            if terminal_error:
                now = time.time()
                first_reason, first_seen = terminal_error_seen.get(page_id, (terminal_error, now))
                if first_reason != terminal_error:
                    first_reason, first_seen = terminal_error, now
                terminal_error_seen[page_id] = (first_reason, first_seen)
                confirm_seconds = 0.0 if terminal_error == "security_challenge_blocked" else _checkout_terminal_error_confirm_seconds()
                elapsed = now - first_seen
                if elapsed < confirm_seconds:
                    _log(
                        "      [Browser] PayPal 疑似错误页，等待稳定确认: "
                        f"reason={terminal_error} elapsed={elapsed:.1f}/{confirm_seconds:.1f}s "
                        f"url={state_url[:220]}"
                    )
                    continue
                _safe_screenshot(page, "/tmp/paypal_checkout_terminal_error.png")
                if terminal_error == "security_challenge_blocked":
                    _log(
                        "      [Browser] PayPal 安全挑战阻断页，关闭浏览器并请求重开当前 checkout: "
                        f"url={state_url[:260]} text={str(state.get('bodySnippet') or '')[:220]}"
                    )
                    _close_checkout_context(ctx)
                    return {
                        "state": "checkout_restart_requested",
                        "reason": terminal_error,
                        "url": state_url,
                    }
                _log(
                    "      [Browser] PayPal checkout 错误页（something went wrong），关闭浏览器并请求重开: "
                    f"reason={terminal_error} url={state_url[:260]} "
                    f"text={str(state.get('paypalTerminalErrorText') or state.get('bodySnippet') or '')[:220]}"
                )
                _close_checkout_context(ctx)
                return {
                    "state": "checkout_restart_requested",
                    "reason": terminal_error,
                    "url": state_url,
                }
            terminal_error_seen.pop(page_id, None)
            if state.get("isChatgpt") or "://chatgpt.com" in state_url:
                _log(f"      [Browser] PayPal checkout 已跳转 ChatGPT，判定支付完成: {state_url[:260]}")
                return {"state": "checkout_completed", "url": state_url or "https://chatgpt.com/"}
            if state.get("hostedPayPalOptionMissing"):
                now = time.time()
                first_seen = missing_paypal_seen.get(page_id, now)
                missing_paypal_seen[page_id] = first_seen
                confirm_seconds = _checkout_missing_paypal_confirm_seconds()
                elapsed = now - first_seen
                if elapsed < confirm_seconds:
                    _log(
                        "      [Browser] hosted checkout 暂未发现 PayPal 入口，等待稳定确认: "
                        f"elapsed={elapsed:.1f}/{confirm_seconds:.1f}s url={state_url[:220]}"
                    )
                    continue
                _safe_screenshot(page, "/tmp/paypal_checkout_missing_paypal_option.png")
                _log(
                    "      [Browser] hosted checkout 没有 PayPal 选项，关闭浏览器并重开当前 checkout: "
                    f"url={state_url[:260]} controls={str(state.get('controls') or '')[:220]}"
                )
                _close_checkout_context(ctx)
                return {
                    "state": "checkout_restart_requested",
                    "reason": "hosted_paypal_option_missing",
                    "url": state_url,
                }
            missing_paypal_seen.pop(page_id, None)
            _maybe_reinject_checkout_userscript(page, userscript_bundle, state, "keep-open")
        if not alive:
            return
        time.sleep(1)


def _checkout_open_wait_until(browser_cfg: dict, has_proxy: bool) -> str:
    """Pick a navigation wait mode that does not hang on slow third-party resources."""
    raw = str(browser_cfg.get("open_wait_until") or "").strip().lower()
    if raw in {"commit", "domcontentloaded", "load", "networkidle"}:
        return raw
    return "domcontentloaded" if has_proxy else "load"


def _checkout_open_profile_dir(browser_cfg: dict, checkout_url: str) -> str:
    """Use a fresh Camoufox profile per checkout unless the operator explicitly opts into sharing one."""
    explicit = str((browser_cfg or {}).get("open_profile_dir") or "").strip()
    if explicit:
        return os.path.abspath(os.path.expanduser(explicit))
    digest = hashlib.sha256(str(checkout_url or "").encode("utf-8")).hexdigest()[:10]
    stamp = datetime.now(timezone.utc).strftime("%Y%m%d_%H%M%S_%f")
    profile_name = f"checkout_{stamp}_{os.getpid()}_{digest}_{uuid.uuid4().hex[:8]}"
    return os.path.join(_OUTPUT_DIR, "paypal_link_open_profiles", profile_name)


def _checkout_document_signal(page) -> dict:
    """Inspect whether the top checkout document has real DOM content."""
    page_url = str(getattr(page, "url", "") or "")
    evaluate = getattr(page, "evaluate", None)
    if not callable(evaluate):
        return {
            "url": page_url,
            "readyState": "unknown",
            "bodyTextLength": 1,
            "bodyChildCount": 1,
            "hasCheckoutSignal": False,
            "blank": False,
            "evaluateUnavailable": True,
        }
    try:
        state = evaluate("""
() => {
  const body = document.body;
  const text = body ? (body.innerText || body.textContent || '').trim() : '';
  const childCount = body ? body.children.length : 0;
  const hasCheckoutSignal = Boolean(document.querySelector(
    '[data-testid="paypal-accordion-item-button"], .paypal-accordion-item button, ' +
    'button[data-testid="hosted-payment-submit-button"], button[data-testid="submit-button"], ' +
    '#termsOfServiceConsentCheckbox, iframe'
  )) || /Payment method|Pay with PayPal|Contact information|Subscribe/i.test(text);
  return {
    url: location.href,
    readyState: document.readyState,
    bodyTextLength: text.length,
    bodyChildCount: childCount,
    hasCheckoutSignal,
    blank: !hasCheckoutSignal && text.length === 0 && childCount === 0
  };
}
""")
        if isinstance(state, dict):
            return state
    except Exception as e:
        return {
            "url": page_url,
            "readyState": "unknown",
            "bodyTextLength": 0,
            "bodyChildCount": 0,
            "hasCheckoutSignal": False,
            "blank": True,
            "evaluateError": str(e),
        }
    return {
        "url": page_url,
        "readyState": "unknown",
        "bodyTextLength": 0,
        "bodyChildCount": 0,
        "hasCheckoutSignal": False,
        "blank": True,
    }


def _checkout_document_has_content(signal: dict) -> bool:
    """Return true only when the navigation produced something the script can work with."""
    try:
        body_text_len = int(signal.get("bodyTextLength") or 0)
    except Exception:
        body_text_len = 0
    try:
        child_count = int(signal.get("bodyChildCount") or 0)
    except Exception:
        child_count = 0
    return bool(signal.get("hasCheckoutSignal") or body_text_len > 0 or child_count > 0)


class _CheckoutUserscriptCollector:
    """Collect Playwright init scripts so native browsers can load them another way."""

    def __init__(self):
        self.init_scripts = []
        self.exposed = {}

    def expose_function(self, name, callback):
        self.exposed[name] = callback

    def expose_binding(self, name, callback):
        self.exposed[name] = callback

    def add_init_script(self, script):
        self.init_scripts.append(script)


def _firefox_proxy_prefs_from_url(proxy_url: str) -> dict:
    """Translate the prepared gost/local proxy URL into Firefox profile prefs."""
    proxy_url = str(proxy_url or "").strip()
    if not proxy_url:
        return {}
    pp = urllib.parse.urlparse(proxy_url)
    if not pp.scheme or not pp.hostname or not pp.port:
        return {}
    if pp.username or pp.password:
        raise RuntimeError("Firefox 打开 PayPal checkout 需要无认证本地代理；请先用 gost 转成本地 socks5 中继")
    host = pp.hostname
    port = int(pp.port)
    if host in ("127.0.0.1", "localhost", "::1"):
        try:
            with socket.create_connection((host, port), timeout=2):
                pass
        except Exception as e:
            raise RuntimeError(f"本地代理未监听: {host}:{port}，无法打开 Firefox checkout 页面") from e
    prefs = {
        "network.proxy.type": 1,
        "network.proxy.no_proxies_on": "localhost, 127.0.0.1",
    }
    scheme = pp.scheme.lower()
    if scheme in ("socks5", "socks5h", "socks"):
        prefs.update({
            "network.proxy.socks": host,
            "network.proxy.socks_port": port,
            "network.proxy.socks_version": 5,
            "network.proxy.socks_remote_dns": True,
        })
        return prefs
    if scheme in ("http", "https"):
        prefs.update({
            "network.proxy.http": host,
            "network.proxy.http_port": port,
            "network.proxy.ssl": host,
            "network.proxy.ssl_port": port,
        })
        return prefs
    raise RuntimeError(f"Firefox 暂不支持此代理协议: {pp.scheme}")


# ---------------------------------------------------------------------------
# CapSolver DataDome (DatadomeSliderTask) integration for the Firefox
# checkout-only path.
#
# Doc: https://docs.capsolver.com/zh/guide/captcha/datadome/
#
# Why we run our own bridge instead of the CapSolver browser extension:
#   The CapSolver Firefox extension does not advertise DataDome support
#   (only reCAPTCHA / hCaptcha / FunCaptcha / Cloudflare / AWS / GeeTest).
#   PayPal/Stripe sometimes serve DataDome slider, so we wire createTask
#   + getTaskResult into our existing checkout helper extension and inject
#   the resulting `datadome` cookie via browser.cookies.set.
#
# Hard requirements per CapSolver docs:
#   * proxy is mandatory; rotating proxies are rejected by DataDome
#   * userAgent sent to CapSolver MUST match the browser UA exactly
#   * UA must be one of CapSolver's recommended Chrome 137-146 strings;
#     Firefox is therefore overridden via general.useragent.override
# ---------------------------------------------------------------------------

DATADOME_DEFAULT_USER_AGENT = (
    "Mozilla/5.0 (Windows NT 10.0; Win64; x64) AppleWebKit/537.36 "
    "(KHTML, like Gecko) Chrome/142.0.0.0 Safari/537.36"
)

DATADOME_RECOMMENDED_USER_AGENTS = tuple(
    f"Mozilla/5.0 (Windows NT 10.0; Win64; x64) AppleWebKit/537.36 "
    f"(KHTML, like Gecko) Chrome/{ver}.0.0.0 Safari/537.36"
    for ver in range(146, 136, -1)
)


def _capsolver_proxy_from_url(proxy_url: str) -> str:
    """Translate a standard proxy URL to CapSolver classic 'host:port[:user:pass]'."""
    raw = str(proxy_url or "").strip()
    if not raw:
        return ""
    try:
        from urllib.parse import urlparse, unquote
        parsed = urlparse(raw)
    except Exception:
        return ""
    host = parsed.hostname or ""
    port = parsed.port
    if not host or not port:
        return ""
    if host in ("127.0.0.1", "localhost", "::1"):
        # Local relays cannot be reached by CapSolver's solver fleet.
        return ""
    user = unquote(parsed.username or "")
    password = unquote(parsed.password or "")
    if user and password:
        return f"{host}:{port}:{user}:{password}"
    return f"{host}:{port}"


def _normalize_capsolver_proxy(value: str) -> str:
    """Accept either url-form or CapSolver classic form; return classic 'host:port[:user:pass]'."""
    s = str(value or "").strip()
    if not s:
        return ""
    if "://" in s:
        return _capsolver_proxy_from_url(s)
    # already CapSolver-classic shape; sanity-check it has at least host:port
    parts = s.split(":")
    if len(parts) < 2:
        return ""
    if not parts[0] or not parts[1].isdigit():
        return ""
    if parts[0] in ("127.0.0.1", "localhost", "::1"):
        return ""
    return s


def _capsolver_datadome_runtime(cfg: dict) -> dict:
    """Resolve DataDome runtime config or return {} when disabled / not configured.

    Proxy resolution order:
      1. cfg.captcha.datadome.proxy            (user-typed)
      2. cfg.captcha.datadome._resolved_proxy  (pipeline-injected from webshare)
    """
    if not isinstance(cfg, dict):
        return {}
    captcha_cfg = cfg.get("captcha") if isinstance(cfg.get("captcha"), dict) else {}
    dd_cfg = captcha_cfg.get("datadome") if isinstance(captcha_cfg.get("datadome"), dict) else {}
    if not dd_cfg.get("enabled"):
        return {}
    api_url = str(captcha_cfg.get("api_url") or "").strip()
    api_key = str(captcha_cfg.get("api_key") or captcha_cfg.get("client_key") or "").strip()
    if not api_url or not api_key:
        return {}
    proxy = _normalize_capsolver_proxy(
        dd_cfg.get("proxy") or dd_cfg.get("_resolved_proxy") or ""
    )
    if not proxy:
        return {}
    user_agent = str(dd_cfg.get("user_agent") or "").strip() or DATADOME_DEFAULT_USER_AGENT

    def _bounded(name: str, default: int, lo: int, hi: int) -> int:
        try:
            return max(lo, min(int(dd_cfg.get(name, default) or default), hi))
        except (TypeError, ValueError):
            return default

    target_hosts_raw = dd_cfg.get("target_hosts") or [
        "paypal.com",
        "www.paypal.com",
        "checkout.stripe.com",
        "pay.openai.com",
    ]
    target_hosts = sorted({
        str(h or "").strip().lower()
        for h in target_hosts_raw
        if str(h or "").strip()
    })
    # DataDome serves /captcha/?t=fe from one of these hostnames. Customers
    # frequently CNAME a subdomain to DataDome (e.g. PayPal -> geo.ddc.paypal.com).
    captcha_hosts_raw = dd_cfg.get("captcha_hosts") or [
        "geo.captcha-delivery.com",
        "geo.ddc.paypal.com",
    ]
    captcha_hosts = sorted({
        str(h or "").strip().lower()
        for h in captcha_hosts_raw
        if str(h or "").strip()
    })
    return {
        "enabled": True,
        "api_url": api_url.rstrip("/"),
        "api_key": api_key,
        "app_id": str(dd_cfg.get("app_id") or "").strip(),
        "proxy": proxy,
        "user_agent": user_agent,
        "max_retries": _bounded("max_retries", 3, 0, 10),
        "poll_interval_ms": _bounded("poll_interval_ms", 2500, 500, 30000),
        "poll_timeout_s": _bounded("poll_timeout_s", 120, 10, 600),
        "page_retry_timeout_s": _bounded("page_retry_timeout_s", 30, 10, 120),
        "target_hosts": target_hosts,
        "captcha_hosts": captcha_hosts,
    }


def _firefox_datadome_content_script(captcha_hosts: list[str] | None = None) -> str:
    """Detect DataDome slider iframes and ask background to solve via CapSolver."""
    hosts = sorted({str(h or "").strip().lower() for h in (captcha_hosts or []) if str(h or "").strip()})
    if not hosts:
        hosts = ["geo.captcha-delivery.com", "geo.ddc.paypal.com"]
    hosts_literal = json.dumps(hosts, ensure_ascii=True)
    return r"""
(() => {
  if (window.__ccpayDatadomeContentReady) return;
  window.__ccpayDatadomeContentReady = true;

  const LOG = '[ccpay datadome cs]';
  const DATADOME_HOSTS = new Set(__CAPTCHA_HOSTS__);
  const DATADOME_PATH_PREFIX = '/captcha/';

  function isDatadomeUrl(url) {
    try {
      const u = new URL(String(url || ''));
      return DATADOME_HOSTS.has(u.hostname) && u.pathname.indexOf(DATADOME_PATH_PREFIX) === 0;
    } catch (_e) {
      return false;
    }
  }""".replace("__CAPTCHA_HOSTS__", hosts_literal) + r"""

  // CapSolver DatadomeSliderTask only handles t=fe (slider). t=bv (interstitial /
  // device check) is a different challenge and needs a different solver.
  function isSliderChallenge(url) {
    try {
      return new URL(String(url || '')).searchParams.get('t') === 'fe';
    } catch (_e) {
      return false;
    }
  }

  console.info(LOG, 'content script loaded at', location.href.slice(0, 200));

  const seen = new Set();
  const runtimeApi = (typeof browser !== 'undefined' && browser.runtime) ? browser.runtime
    : (typeof chrome !== 'undefined' && chrome.runtime ? chrome.runtime : null);

  function dispatch(captchaUrl, where) {
    if (!captchaUrl || seen.has(captchaUrl)) return;
    if (!runtimeApi) { console.warn(LOG, 'no runtime API'); return; }
    seen.add(captchaUrl);
    if (seen.size > 32) seen.clear();
    console.info(LOG, 'dispatch', where, captchaUrl.slice(0, 200));
    try {
      const send = runtimeApi.sendMessage({
        type: 'ccpay_solve_datadome',
        captchaUrl: captchaUrl,
        websiteURL: location.href,
      });
      if (send && typeof send.catch === 'function') send.catch((e) => console.warn(LOG, 'sendMessage failed', e));
    } catch (e) { console.warn(LOG, 'sendMessage threw', e); }
  }

  function scanIframes(scope) {
    const root = scope || document;
    if (!root || typeof root.querySelectorAll !== 'function') return;
    // Two selectors: explicit src OR data-src (DD lazy-loads sometimes).
    const frames = root.querySelectorAll('iframe');
    frames.forEach((el) => {
      const src = el.src || el.getAttribute('src') || el.getAttribute('data-src') || '';
      if (isDatadomeUrl(src) && isSliderChallenge(src)) dispatch(src, 'iframe-scan');
    });
  }

  function scanTopLevel() {
    // Content scripts injected into the captcha-delivery iframe itself land here.
    if (!isDatadomeUrl(location.href)) return;
    if (!isSliderChallenge(location.href)) return;
    dispatch(location.href, 'top-level-frame');
  }

  if (document.readyState === 'loading') {
    document.addEventListener('DOMContentLoaded', () => {
      scanTopLevel();
      scanIframes(document);
    }, { once: true });
  } else {
    scanTopLevel();
    scanIframes(document);
  }

  // Observe both subtree additions AND attribute mutations on existing iframes
  // (DataDome pattern: insert empty <iframe> first, then set src async).
  const observer = new MutationObserver((mutations) => {
    for (let i = 0; i < mutations.length; i++) {
      const m = mutations[i];
      if (m.type === 'attributes' && m.target && m.target.tagName === 'IFRAME') {
        const src = m.target.src || m.target.getAttribute('src') || '';
        if (isDatadomeUrl(src) && isSliderChallenge(src)) dispatch(src, 'iframe-attr-change');
        continue;
      }
      if (!m.addedNodes) continue;
      m.addedNodes.forEach((n) => {
        if (!n || n.nodeType !== 1) return;
        if (n.tagName === 'IFRAME') {
          const src = n.src || n.getAttribute('src') || '';
          if (isDatadomeUrl(src) && isSliderChallenge(src)) dispatch(src, 'iframe-added');
        }
        if (typeof n.querySelectorAll === 'function') scanIframes(n);
      });
    }
  });
  try {
    observer.observe(document.documentElement || document, {
      childList: true,
      subtree: true,
      attributes: true,
      attributeFilter: ['src'],
    });
  } catch (e) { console.warn(LOG, 'observe failed', e); }
})();
"""


def _firefox_datadome_background_module(datadome_cfg: dict) -> str:
    """Return the JS module appended to background.js when DataDome is enabled."""
    runtime = json.dumps(datadome_cfg, ensure_ascii=True)
    return f"""

// ---------------- CapSolver DataDome integration ----------------
const DATADOME_RUNTIME = {runtime};
const datadomeInflight = new Map();
const datadomeTabRetryState = new Map();
const DATADOME_DEFAULT_URL_PATTERN_HINT = 'geo.captcha-delivery.com/captcha/';

function datadomePageRetryTimeoutMs() {{
  const seconds = Number((DATADOME_RUNTIME && DATADOME_RUNTIME.page_retry_timeout_s) || 30);
  return Math.max(10, Math.min(seconds || 30, 120)) * 1000;
}}

async function withDatadomeSolveTimeout(work) {{
  // CapSolver can remain "processing" for too long; abort the browser-side wait
  // so the current DataDome iframe gets a fresh challenge instead of hanging.
  const controller = new AbortController();
  const timeoutMs = datadomePageRetryTimeoutMs();
  const timer = setTimeout(() => controller.abort(new Error('solve_timeout_30s')), timeoutMs);
  try {{
    return await work(controller.signal);
  }} catch (e) {{
    const aborted = controller.signal.aborted || String(e && e.name || '').toLowerCase() === 'aborterror';
    if (aborted) return {{ ok: false, error: 'solve_timeout_30s' }};
    return {{ ok: false, error: String(e && e.message || e || 'solve_failed') }};
  }} finally {{
    clearTimeout(timer);
  }}
}}

async function refreshDatadomePageForRetry(tabId, reason) {{
  if (tabId === undefined || tabId < 0) return;
  const maxRefreshes = Number((DATADOME_RUNTIME && DATADOME_RUNTIME.max_retries) || 0);
  const count = Number(datadomeTabRetryState.get(tabId) || 0) + 1;
  if (count > maxRefreshes) {{
    console.warn('[ccpay datadome] retry refresh limit reached count=' + count + ' reason=' + reason);
    return false;
  }}
  datadomeTabRetryState.set(tabId, count);
  console.warn('[ccpay datadome] refresh page for retry count=' + count + ' reason=' + reason);
  try {{
    await browser.tabs.reload(tabId, {{ bypassCache: true }});
  }} catch (e) {{
    console.warn('[ccpay datadome] retry reload failed', e && e.message || e);
  }}
  return true;
}}

async function solveDatadomeOnce(captchaUrl, websiteURL, tabId, abortSignal) {{
  const cfg = DATADOME_RUNTIME;
  const taskBody = {{
    clientKey: cfg.api_key,
    task: {{
      type: 'DatadomeSliderTask',
      captchaUrl: captchaUrl,
      userAgent: cfg.user_agent,
      proxy: cfg.proxy,
    }},
  }};
  if (cfg.app_id) taskBody.appId = cfg.app_id;
  let createResp;
  try {{
    createResp = await fetch(cfg.api_url + '/createTask', {{
      method: 'POST',
      headers: {{ 'Content-Type': 'application/json' }},
      body: JSON.stringify(taskBody),
      signal: abortSignal,
    }});
  }} catch (e) {{
    return {{ ok: false, error: 'createTask_network: ' + (e && e.message || e) }};
  }}
  let create;
  try {{ create = await createResp.json(); }} catch (_e) {{ return {{ ok: false, error: 'createTask_json' }}; }}
  if (Number(create.errorId || 0) !== 0 || !create.taskId) {{
    return {{ ok: false, error: 'createTask: ' + (create.errorCode || create.errorDescription || JSON.stringify(create)) }};
  }}
  const taskId = create.taskId;
  const deadline = Date.now() + (cfg.poll_timeout_s * 1000);
  while (Date.now() < deadline && !(abortSignal && abortSignal.aborted)) {{
    await new Promise((r) => setTimeout(r, cfg.poll_interval_ms));
    if (abortSignal && abortSignal.aborted) {{
      return {{ ok: false, error: 'solve_timeout_30s' }};
    }}
    let pollResp;
    try {{
      pollResp = await fetch(cfg.api_url + '/getTaskResult', {{
        method: 'POST',
        headers: {{ 'Content-Type': 'application/json' }},
        body: JSON.stringify({{ clientKey: cfg.api_key, taskId: taskId }}),
        signal: abortSignal,
      }});
    }} catch (e) {{
      console.warn('[ccpay datadome] poll network', e && e.message || e);
      continue;
    }}
    let got;
    try {{ got = await pollResp.json(); }} catch (_e) {{ continue; }}
    if (got.status === 'ready' && got.solution && got.solution.cookie) {{
      const applied = await applyDatadomeCookie(got.solution.cookie, websiteURL);
      if (!applied) return {{ ok: false, error: 'cookie_apply_failed' }};
      datadomeTabRetryState.delete(tabId);
      try {{ await browser.tabs.reload(tabId, {{ bypassCache: true }}); }} catch (_e) {{}}
      return {{ ok: true }};
    }}
    if (Number(got.errorId || 0) !== 0) {{
      return {{ ok: false, error: 'poll: ' + (got.errorCode || got.errorDescription || JSON.stringify(got)) }};
    }}
  }}
  return {{ ok: false, error: 'poll_timeout' }};
}}

async function applyDatadomeCookie(setCookieStr, websiteURL) {{
  try {{
    const parts = String(setCookieStr || '')
      .split(';')
      .map((s) => s.trim())
      .filter(Boolean);
    if (parts.length === 0) return false;
    const head = parts[0];
    const eq = head.indexOf('=');
    if (eq < 0) return false;
    const name = head.slice(0, eq).trim();
    const value = head.slice(eq + 1).trim();
    if (!name) return false;
    const opts = {{ url: websiteURL, name: name, value: value, path: '/', secure: true }};
    let domainAttr = '';
    let sameSite = 'no_restriction';
    for (let i = 1; i < parts.length; i++) {{
      const attr = parts[i];
      const idx = attr.indexOf('=');
      const k = (idx < 0 ? attr : attr.slice(0, idx)).trim().toLowerCase();
      const v = idx < 0 ? '' : attr.slice(idx + 1).trim();
      if (k === 'max-age' && v) {{
        const secs = parseInt(v, 10);
        if (Number.isFinite(secs)) opts.expirationDate = Math.floor(Date.now() / 1000) + secs;
      }} else if (k === 'domain' && v) {{
        domainAttr = v.replace(/^\\./, '');
      }} else if (k === 'path' && v) {{
        opts.path = v;
      }} else if (k === 'samesite' && v) {{
        const sv = v.toLowerCase();
        sameSite = sv === 'none' ? 'no_restriction' : (sv === 'strict' ? 'strict' : 'lax');
      }} else if (k === 'secure') {{
        opts.secure = true;
      }}
    }}
    opts.sameSite = sameSite;
    let targetHost = '';
    try {{ targetHost = new URL(websiteURL).hostname; }} catch (_e) {{}}
    const primary = Object.assign({{}}, opts);
    primary.domain = domainAttr || targetHost;
    if (!primary.domain) return false;
    await browser.cookies.set(primary);
    if (targetHost) {{
      const labels = targetHost.split('.');
      if (labels.length >= 2) {{
        const parent = labels.slice(-2).join('.');
        if (parent && parent !== primary.domain) {{
          try {{ await browser.cookies.set(Object.assign({{}}, opts, {{ domain: '.' + parent }})); }} catch (_e) {{}}
        }}
      }}
    }}
    return true;
  }} catch (e) {{
    console.warn('[ccpay datadome] applyDatadomeCookie', e && e.message || e);
    return false;
  }}
}}

async function handleSolveDatadome(message, sender) {{
  const tabId = sender && sender.tab && sender.tab.id;
  const captchaUrl = String((message && message.captchaUrl) || '');
  const websiteURL = String((message && message.websiteURL) || (sender && sender.tab && sender.tab.url) || '');
  if (!captchaUrl || tabId === undefined) {{
    console.warn('[ccpay datadome] invalid_request url=' + captchaUrl + ' tabId=' + tabId);
    return {{ ok: false, error: 'invalid_request' }};
  }}
  if (datadomeInflight.has(captchaUrl)) {{
    return datadomeInflight.get(captchaUrl);
  }}
  const cfg = DATADOME_RUNTIME;
  const maxRetries = (cfg && cfg.max_retries) || 0;
  console.info('[ccpay datadome] solve start url=' + captchaUrl.slice(0, 200));
  const promise = (async () => {{
    let lastErr = '';
    for (let attempt = 0; attempt <= maxRetries; attempt++) {{
      const r = await withDatadomeSolveTimeout((signal) => solveDatadomeOnce(captchaUrl, websiteURL, tabId, signal));
      console.info('[ccpay datadome] attempt=' + (attempt + 1) + '/' + (maxRetries + 1) + ' result=' + JSON.stringify(r));
      if (r.ok) return r;
      lastErr = r.error || 'unknown';
      const refreshed = await refreshDatadomePageForRetry(tabId, lastErr);
      return {{ ok: false, error: lastErr, refreshed: Boolean(refreshed) }};
    }}
    return {{ ok: false, error: lastErr }};
  }})();
  datadomeInflight.set(captchaUrl, promise);
  promise.finally(() => datadomeInflight.delete(captchaUrl));
  return promise;
}}

// webRequest fires for every DataDome /captcha/ load (iframe src, fetch, redirect).
// This is the most reliable signal — independent of DOM injection style. Hosts
// list covers both the standard DataDome edge AND customer CNAMEs (e.g.
// geo.ddc.paypal.com — PayPal's whitelabeled DataDome subdomain).
const DATADOME_CAPTCHA_HOSTS = new Set((DATADOME_RUNTIME && DATADOME_RUNTIME.captcha_hosts) || ['geo.captcha-delivery.com']);
const DATADOME_URL_PATTERNS = (DATADOME_RUNTIME && DATADOME_RUNTIME.captcha_hosts || ['geo.captcha-delivery.com']).map(
  (h) => '*://' + h + '/captcha/*'
);
try {{
  if (typeof browser !== 'undefined' && browser.webRequest && browser.webRequest.onBeforeRequest) {{
    browser.webRequest.onBeforeRequest.addListener(
      (details) => {{
        try {{
          if (!details || !details.url) return;
          if (details.tabId === undefined || details.tabId < 0) return;
          const url = new URL(details.url);
          if (!DATADOME_CAPTCHA_HOSTS.has(url.hostname)) return;
          if (url.pathname.indexOf('/captcha/') !== 0) return;
          if (url.searchParams.get('t') !== 'fe') return;
          const websiteURL = details.originUrl || details.documentUrl || '';
          console.info('[ccpay datadome wr] caught', details.url.slice(0, 200), 'origin=' + websiteURL.slice(0, 120));
          handleSolveDatadome(
            {{ captchaUrl: details.url, websiteURL: websiteURL }},
            {{ tab: {{ id: details.tabId, url: websiteURL }} }},
          );
        }} catch (e) {{
          console.warn('[ccpay datadome wr] listener error', e && e.message || e);
        }}
      }},
      {{ urls: DATADOME_URL_PATTERNS }},
    );
    console.info('[ccpay datadome] webRequest listener installed for', DATADOME_URL_PATTERNS);
  }} else {{
    console.warn('[ccpay datadome] webRequest API unavailable; falling back to DOM scan only');
  }}
}} catch (e) {{
  console.warn('[ccpay datadome] failed to install webRequest listener', e && e.message || e);
}}
"""


def _write_firefox_user_prefs(profile_dir: str, proxy_url: str, datadome_cfg: dict | None = None) -> None:
    """Write checkout-only Firefox prefs into the fresh profile."""
    # Fresh web-ext profiles can show Firefox first-run welcome/telemetry UI over Stripe.
    prefs = {
        "app.normandy.enabled": False,
        "app.normandy.first_run": False,
        "browser.aboutwelcome.didSeeFinalScreen": True,
        "browser.shell.checkDefaultBrowser": False,
        "browser.shell.skipDefaultBrowserCheckOnFirstRun": True,
        "browser.aboutwelcome.enabled": False,
        "browser.laterrun.enabled": False,
        "browser.rights.3.shown": True,
        "browser.startup.homepage": "about:blank",
        "browser.startup.homepage_override.mstone": "ignore",
        "browser.startup.page": 0,
        "browser.uitour.enabled": False,
        "datareporting.healthreport.service.enabled": False,
        "datareporting.healthreport.uploadEnabled": False,
        "datareporting.policy.dataSubmissionEnabled": False,
        "datareporting.policy.dataSubmissionPolicyAcceptedVersion": 2,
        "datareporting.policy.dataSubmissionPolicyBypassNotification": True,
        "startup.homepage_welcome_url": "",
        "startup.homepage_welcome_url.additional": "",
        "toolkit.telemetry.enabled": False,
        "toolkit.telemetry.reportingpolicy.firstRun": False,
        "toolkit.telemetry.unified": False,
        "trailhead.firstrun.didSeeAboutWelcome": True,
    }
    prefs.update(_firefox_proxy_prefs_from_url(proxy_url))
    if isinstance(datadome_cfg, dict) and datadome_cfg.get("enabled"):
        ua = str(datadome_cfg.get("user_agent") or "").strip()
        if ua:
            # CapSolver returns the datadome cookie bound to (UA, IP); Firefox must
            # therefore present the same UA we send in the DatadomeSliderTask request.
            prefs["general.useragent.override"] = ua
            # resistFingerprinting forces Firefox's own UA back, which would defeat
            # the override and immediately invalidate the solved cookie.
            prefs["privacy.resistFingerprinting"] = False
            # Auto-enable extensions in fresh profiles so cookie-API is available.
            prefs["extensions.autoDisableScopes"] = 0
            prefs["extensions.enabledScopes"] = 15
    os.makedirs(profile_dir, exist_ok=True)
    lines = [
        f"user_pref({json.dumps(str(key))}, {json.dumps(value)});"
        for key, value in sorted(prefs.items())
    ]
    with open(os.path.join(profile_dir, "user.js"), "w", encoding="utf-8") as f:
        f.write("\n".join(lines) + "\n")


def _firefox_checkout_extension_gm_script() -> str:
    """Return a Firefox WebExtension GM bridge that keeps SMS fetches out of page CORS."""
    return """
(() => {
__CHECKOUT_DOCUMENT_GUARD__
  const runtimeApi = typeof browser !== 'undefined' ? browser : chrome;
  const send = (message) => Promise.resolve(runtimeApi.runtime.sendMessage(message));
  window.GM_xmlhttpRequest = function (opts) {
    const payload = {
      method: opts && opts.method,
      url: opts && opts.url,
      headers: opts && opts.headers,
      data: opts && opts.data
    };
    const fail = (err) => {
      const statusText = String(err && err.message || err || 'GM_xmlhttpRequest failed');
      console.warn('[ccpay userscript] GM_xmlhttpRequest extension bridge failed ' + statusText);
      if (opts && opts.onerror) {
        opts.onerror({ statusText });
      }
    };
    send({ type: 'ccpay_gm_xmlhttpRequest', payload })
      .then((resp) => opts && opts.onload && opts.onload(resp))
      .catch(fail);
  };
  window.__ccpayFetchCheckoutSmsCode = function (payload) {
    return send({ type: 'ccpay_fetch_checkout_sms_code', payload });
  };
  window.__ccpayGmXmlhttpRequestReady = true;
  console.info('[ccpay userscript] Firefox extension GM bridge ready');
})();
""".replace("__CHECKOUT_DOCUMENT_GUARD__", _checkout_userscript_document_guard())


def _firefox_checkout_completion_watcher_script() -> str:
    """Return a small content script that reports the terminal ChatGPT redirect."""
    return """
(() => {
  const host = String(location.hostname || '').toLowerCase();
  if (host !== 'chatgpt.com' && host !== 'www.chatgpt.com') {
    return;
  }
  if (window.__ccpayCheckoutCompletionReported) {
    return;
  }
  window.__ccpayCheckoutCompletionReported = true;
  const runtimeApi = typeof browser !== 'undefined' ? browser : chrome;
  const report = () => {
    runtimeApi.runtime.sendMessage({
      type: 'ccpay_checkout_completed',
      url: location.href,
      title: document.title || ''
    }).catch(() => {});
  };
  if (document.readyState === 'loading') {
    document.addEventListener('DOMContentLoaded', report, { once: true });
    setTimeout(report, 1500);
  } else {
    report();
  }
})();
"""


def _firefox_hosted_checkout_watcher_script() -> str:
    """Return a Firefox content script that restarts hosted checkout when PayPal is absent."""
    return """
(() => {
  const host = String(location.hostname || '').toLowerCase();
  if (host !== 'pay.openai.com' && host !== 'checkout.stripe.com') {
    return;
  }
  if (window.__ccpayHostedCheckoutWatcherReady) {
    return;
  }
  window.__ccpayHostedCheckoutWatcherReady = true;
  const runtimeApi = typeof browser !== 'undefined' ? browser : chrome;
  const startedAt = Date.now();

  const visibleText = (el) => {
    if (!el) {
      return '';
    }
    return [
      el.id,
      el.name,
      el.getAttribute && el.getAttribute('aria-label'),
      el.getAttribute && el.getAttribute('data-testid'),
      el.textContent
    ].filter(Boolean).join(' ').replace(/\\s+/g, ' ').trim();
  };

  const isVisible = (el) => {
    if (!el) {
      return false;
    }
    const rect = el.getBoundingClientRect();
    const style = window.getComputedStyle(el);
    return rect.width > 0 && rect.height > 0 && style.display !== 'none' && style.visibility !== 'hidden';
  };

  const hasPayPalOption = () => {
    return Array.from(document.querySelectorAll('button, [role="button"], label, [data-testid]'))
      .some((el) => {
        if (!isVisible(el)) {
          return false;
        }
        const text = visibleText(el);
        const testId = el.getAttribute && el.getAttribute('data-testid') || '';
        return /paypal-accordion-item-button/i.test(testId) || /Pay\\s*with\\s*PayPal|\\bPayPal\\b/i.test(text);
      });
  };

  const hasHostedPaymentMethodLoaded = () => {
    const text = document.body ? (document.body.innerText || document.body.textContent || '') : '';
    return /Payment method/i.test(text) && (
      /Card information|Cardholder name|Billing address/i.test(text) ||
      Array.from(document.querySelectorAll('input, iframe, button, [role="button"]')).some(isVisible)
    );
  };

  const hasCardOnlyPaymentMethod = () => {
    const text = document.body ? (document.body.innerText || document.body.textContent || '') : '';
    return /Payment method/i.test(text) && /\\bCard\\b/i.test(text) && !hasPayPalOption();
  };

  const reportMissingPayPal = () => {
    if (window.__ccpayHostedPayPalMissingReported) {
      return true;
    }
    if (!hasHostedPaymentMethodLoaded() || !hasCardOnlyPaymentMethod()) {
      return false;
    }
    if (Date.now() - startedAt < 20000) {
      return false;
    }
    window.__ccpayHostedPayPalMissingReported = true;
    console.warn('[ccpay userscript] hosted checkout PayPal option missing; requesting Firefox relaunch');
    Promise.resolve(runtimeApi.runtime.sendMessage({
      type: 'ccpay_checkout_restart_requested',
      reason: 'hosted_paypal_option_missing',
      url: location.href,
      title: document.title || ''
    })).catch(() => {});
    return true;
  };

  const schedule = () => {
    reportMissingPayPal();
    setTimeout(reportMissingPayPal, 8000);
    setTimeout(reportMissingPayPal, 20000);
    setTimeout(reportMissingPayPal, 30000);
  };

  if (document.readyState === 'loading') {
    document.addEventListener('DOMContentLoaded', schedule, { once: true });
  } else {
    schedule();
  }

  try {
    const observer = new MutationObserver(() => reportMissingPayPal());
    observer.observe(document.documentElement || document, {
      childList: true,
      subtree: true,
      characterData: true
    });
  } catch (_err) {}
})();
"""


def _firefox_neterror_refresh_config(browser_cfg: dict) -> dict:
    """Build bounded Firefox network-error refresh settings for Stripe redirect pages."""
    def bounded_int(name: str, default: int, minimum: int, maximum: int) -> int:
        try:
            value = int((browser_cfg or {}).get(name, default))
        except Exception:
            value = default
        return max(minimum, min(value, maximum))

    return {
        "attempts": bounded_int("firefox_neterror_refresh_attempts", 3, 0, 10),
        "delay_ms": bounded_int("firefox_neterror_refresh_delay_ms", 1500, 250, 30000),
    }


def _firefox_paypal_error_refresh_config(browser_cfg: dict) -> dict:
    """Build bounded refresh settings for PayPal's static JS/ad-blocker error page."""
    def bounded_int(name: str, default: int, minimum: int, maximum: int) -> int:
        try:
            value = int((browser_cfg or {}).get(name, default))
        except Exception:
            value = default
        return max(minimum, min(value, maximum))

    return {
        "attempts": bounded_int("firefox_paypal_error_refresh_attempts", 3, 0, 10),
        "delay_ms": bounded_int("firefox_paypal_error_refresh_delay_ms", 1500, 250, 30000),
    }


def _paypal_checkout_browser_restart_attempts(browser_cfg: dict) -> int:
    """Bound browser relaunches inside the PayPal checkout stage only."""
    try:
        value = int((browser_cfg or {}).get(
            "paypal_checkout_browser_restart_attempts",
            (browser_cfg or {}).get("firefox_paypal_generic_error_restart_attempts", 2),
        ))
    except Exception:
        value = 2
    return max(0, min(value, 5))


def _firefox_paypal_generic_error_restart_attempts(browser_cfg: dict) -> int:
    """Backward-compatible name for Firefox checkout-stage browser relaunches."""
    return _paypal_checkout_browser_restart_attempts(browser_cfg)


def _firefox_paypal_refresh_watcher_script(refresh_config: dict | None = None) -> str:
    """Return a content script for PayPal static error pages and terminal genericError pages."""
    return f"""
(() => {{
  if (window.__ccpayPaypalRefreshWatcherReady) {{
    return;
  }}
  window.__ccpayPaypalRefreshWatcherReady = true;
  const REFRESH_CONFIG = {json.dumps(refresh_config or {"attempts": 3, "delay_ms": 1500}, ensure_ascii=True)};
  const ERROR_TEXT = 'Please enable JS and disable any ad blocker';
  const runtimeApi = typeof browser !== 'undefined' ? browser : chrome;

  function isPaypalTopPage() {{
    if (window.top !== window) {{
      return false;
    }}
    const host = String(location.hostname || '').toLowerCase();
    return host === 'paypal.com' || host === 'www.paypal.com';
  }}

  function visiblePaypalErrorText() {{
    const body = document.body;
    const bodyText = String((body && (body.innerText || body.textContent)) || '');
    const selector = '[data-testid="page-level-error-message"],[data-error-key],[role="alert"]';
    const elementText = Array.from(document.querySelectorAll(selector))
      .map((el) => String(el && (el.innerText || el.textContent) || '').trim())
      .filter(Boolean)
      .join('\\n');
    return (bodyText + '\\n' + elementText).trim();
  }}

  function checkGenericErrorAndRestart() {{
    if (!isPaypalTopPage()) {{
      return false;
    }}
    const bodyText = visiblePaypalErrorText();
    const lowerText = bodyText.toLowerCase();
    const path = String(location.pathname || '');
    const genericErrorPath = 'checkoutweb/genericError';
    const isGenericErrorUrl = path.toLowerCase().includes('/' + genericErrorPath.toLowerCase());
    const isGenericErrorText = (/Sorry,\\s*something went wrong\\.\\s*Please try again\\./i.test(bodyText)
      && /Return to merchant/i.test(bodyText))
      || (/遇到了一些问题/.test(bodyText) && (/请稍后重试/.test(bodyText) || /请重试/.test(bodyText)));
    const isSecurityChallengeBlocked = (
      (/您已被阻止|you(?:'|’)?ve been blocked|you have been blocked/i.test(bodyText)) &&
      (/无法加载安全挑战|unable to load (?:the )?security challenge|could(?: not|n't) load (?:the )?security challenge/i.test(bodyText))
    );
    if (!isGenericErrorUrl && !isGenericErrorText && !isSecurityChallengeBlocked) {{
      return false;
    }}
    const restartReason = isSecurityChallengeBlocked ? 'paypal_security_challenge_blocked' : 'paypal_generic_error';
    if (window.__ccpayPaypalRestartReportedReason === restartReason) {{
      return true;
    }}
    window.__ccpayPaypalRestartReportedReason = restartReason;
    console.warn('[ccpay userscript] PayPal restart page detected; requesting Firefox relaunch reason=' + restartReason);
    Promise.resolve(runtimeApi.runtime.sendMessage({{
      type: 'ccpay_checkout_restart_requested',
      reason: restartReason,
      url: location.href,
      title: document.title || ''
    }})).catch(() => {{}});
    return true;
  }}

  function checkAndRefresh() {{
    const attempts = Number(REFRESH_CONFIG.attempts || 0);
    if (checkGenericErrorAndRestart()) {{
      return;
    }}
    if (attempts <= 0 || !isPaypalTopPage()) {{
      return;
    }}
    const bodyText = String(document.body && document.body.innerText || '');
    if (!bodyText.includes(ERROR_TEXT)) {{
      sessionStorage.removeItem('ccpay_paypal_error_refresh:' + location.pathname);
      return;
    }}
    const key = 'ccpay_paypal_error_refresh:' + location.pathname;
    const nextAttempt = Number(sessionStorage.getItem(key) || '0') + 1;
    if (nextAttempt > attempts) {{
      console.warn('[ccpay userscript] PayPal JS/ad-blocker refresh limit reached');
      return;
    }}
    sessionStorage.setItem(key, String(nextAttempt));
    const delayMs = Math.max(250, Number(REFRESH_CONFIG.delay_ms || 1500));
    console.warn('[ccpay userscript] PayPal JS/ad-blocker page; refreshing ' + nextAttempt + '/' + attempts);
    setTimeout(() => {{
      location.reload();
    }}, delayMs);
  }}

  function installPersistentGenericErrorWatch() {{
    let reported = false;
    const reportIfNeeded = () => {{
      if (reported) {{
        return true;
      }}
      reported = checkGenericErrorAndRestart();
      return reported;
    }};
    // PayPal often renders login-level generic errors after the initial page-idle checks.
    const intervalId = setInterval(() => {{
      if (reportIfNeeded()) {{
        clearInterval(intervalId);
      }}
    }}, 1000);
    try {{
      const observer = new MutationObserver(() => {{
        if (reportIfNeeded()) {{
          observer.disconnect();
          clearInterval(intervalId);
        }}
      }});
      observer.observe(document.documentElement || document, {{
        childList: true,
        subtree: true,
        characterData: true
      }});
    }} catch (_err) {{}}
  }}

  function startWatching() {{
    checkAndRefresh();
    setTimeout(checkAndRefresh, 2000);
    setTimeout(checkGenericErrorAndRestart, 4000);
    installPersistentGenericErrorWatch();
  }}

  if (document.readyState === 'loading') {{
    document.addEventListener('DOMContentLoaded', startWatching, {{ once: true }});
  }} else {{
    startWatching();
  }}
}})();
"""


def _firefox_paypal_security_challenge_watcher_script() -> str:
    """Return a content script for PayPal DDC iframe security-challenge block pages."""
    return r"""
(() => {
  if (window.__ccpayPaypalSecurityChallengeWatcherReady) return;
  window.__ccpayPaypalSecurityChallengeWatcherReady = true;
  const runtimeApi = typeof browser !== 'undefined' ? browser : chrome;

  function pageText() {
    const body = document.body;
    return String((body && (body.innerText || body.textContent)) || '');
  }

  function isSecurityChallengeBlocked(text) {
    return (
      (/您已被阻止|you(?:'|’)?ve been blocked|you have been blocked/i.test(text)) &&
      (/无法加载安全挑战|unable to load (?:the )?security challenge|could(?: not|n't) load (?:the )?security challenge/i.test(text))
    );
  }

  function reportBlockedPage() {
    if (window.__ccpayPaypalSecurityChallengeReported) {
      return true;
    }
    const text = pageText();
    if (!isSecurityChallengeBlocked(text)) {
      return false;
    }
    window.__ccpayPaypalSecurityChallengeReported = true;
    console.warn('[ccpay userscript] PayPal DDC security challenge blocked; requesting Firefox relaunch');
    Promise.resolve(runtimeApi.runtime.sendMessage({
      type: 'ccpay_checkout_restart_requested',
      reason: 'paypal_security_challenge_blocked',
      url: location.href,
      title: document.title || ''
    })).catch(() => {});
    return true;
  }

  function scheduleChecks() {
    reportBlockedPage();
    setTimeout(reportBlockedPage, 1000);
    setTimeout(reportBlockedPage, 3000);
  }

  if (document.readyState === 'loading') {
    document.addEventListener('DOMContentLoaded', scheduleChecks, { once: true });
  } else {
    scheduleChecks();
  }

  try {
    const observer = new MutationObserver(() => {
      if (reportBlockedPage()) {
        observer.disconnect();
      }
    });
    observer.observe(document.documentElement || document, {
      childList: true,
      subtree: true,
      characterData: true
    });
  } catch (_err) {}
})();
"""


def _firefox_checkout_extension_background(
    runtime_config: dict,
    connect_hosts: list[str],
    completion_callback: dict | None = None,
    neterror_refresh: dict | None = None,
    datadome_cfg: dict | None = None,
) -> str:
    """Return a Firefox extension background script for allowed GM-style requests."""
    allowed = sorted({str(host or "").strip().lower() for host in connect_hosts if str(host or "").strip()})
    callback_url = str((completion_callback or {}).get("url") or "")
    network_callback_url = str((completion_callback or {}).get("network_url") or "")
    callback_token = str((completion_callback or {}).get("token") or "")
    return f"""
const ALLOWED_HOSTS = new Set({json.dumps(allowed, ensure_ascii=True)});
const COMPLETION_CALLBACK_URL = {json.dumps(callback_url, ensure_ascii=True)};
const NETWORK_TRACE_CALLBACK_URL = {json.dumps(network_callback_url, ensure_ascii=True)};
const COMPLETION_CALLBACK_TOKEN = {json.dumps(callback_token, ensure_ascii=True)};
const NETERROR_REFRESH = {json.dumps(neterror_refresh or {"attempts": 3, "delay_ms": 1500}, ensure_ascii=True)};
const STRIPE_REDIRECT_REFRESH_HOSTS = new Set(['pm-redirects.stripe.com']);
const stripeRedirectRefreshAttempts = new Map();
const TRACE_RESOURCE_TYPES = new Set(['xmlhttprequest', 'fetch', 'websocket', 'ping', 'beacon', 'other']);
const TRACE_URL_FILTERS = [
  '*://pay.openai.com/*',
  '*://checkout.stripe.com/*',
  '*://paypal.com/*',
  '*://www.paypal.com/*',
  '*://chatgpt.com/*',
  '*://www.chatgpt.com/*',
  '*://geo.ddc.paypal.com/*',
  '*://geo.captcha-delivery.com/*'
];

function firstAllowedCheckoutSmsCode(text, ignoredCodes = []) {{
  const ignored = new Set((ignoredCodes || []).map((code) => String(code)));
  const pattern = /(?<!\\d)(\\d{{6}})(?!\\d)/g;
  let match;
  while ((match = pattern.exec(String(text || ''))) !== null) {{
    if (!ignored.has(match[1])) {{
      return match[1];
    }}
  }}
  return '';
}}

function assertAllowed(url) {{
  const parsed = new URL(String(url || ''));
  if (!ALLOWED_HOSTS.has(parsed.hostname.toLowerCase())) {{
    throw new Error('GM_xmlhttpRequest host not allowed: ' + parsed.hostname);
  }}
  return parsed.toString();
}}

async function gmRequest(payload) {{
  const url = assertAllowed(payload && payload.url);
  const method = String(payload && payload.method || 'GET').toUpperCase();
  const headers = payload && payload.headers && typeof payload.headers === 'object' ? payload.headers : {{}};
  const resp = await fetch(url, {{
    method,
    headers,
    body: method === 'GET' || method === 'HEAD' ? undefined : (payload && payload.data || undefined),
    credentials: 'omit'
  }});
  const responseText = await resp.text();
  const responseHeaders = Array.from(resp.headers.entries()).map(([key, value]) => key + ': ' + value).join('\\n');
  return {{
    status: resp.status,
    statusText: resp.statusText,
    responseText,
    finalUrl: resp.url,
    responseHeaders
  }};
}}

async function fetchCheckoutSmsCode(payload) {{
  const ignored = (payload && (payload.ignored_codes || payload.ignoredCodes) || [])
    .map((code) => String(code))
    .filter((code) => /^\\d{{6}}$/.test(code));
  try {{
    const resp = await gmRequest({{ method: 'GET', url: payload && payload.url }});
    const code = firstAllowedCheckoutSmsCode(resp.responseText, ignored);
    return {{ ok: Boolean(code), code, status: resp.status, text: resp.responseText.slice(0, 500) }};
  }} catch (err) {{
    return {{ ok: false, code: '', error: String(err && err.message || err).slice(0, 300) }};
  }}
}}

async function notifyCheckoutCompleted(message, sender) {{
  if (!COMPLETION_CALLBACK_URL || !COMPLETION_CALLBACK_TOKEN) {{
    return {{ ok: false, skipped: true }};
  }}
  const url = new URL(COMPLETION_CALLBACK_URL);
  url.searchParams.set('token', COMPLETION_CALLBACK_TOKEN);
  url.searchParams.set('url', String(message && message.url || ''));
  await fetch(url.toString(), {{ method: 'POST', credentials: 'omit' }});
  if (sender && sender.tab && sender.tab.windowId !== undefined) {{
    try {{
      await browser.windows.remove(sender.tab.windowId);
    }} catch (err) {{
      try {{
        await browser.tabs.remove(sender.tab.id);
      }} catch (_err) {{}}
    }}
  }}
  return {{ ok: true }};
}}

async function notifyCheckoutRestartRequested(message, sender) {{
  if (!COMPLETION_CALLBACK_URL || !COMPLETION_CALLBACK_TOKEN) {{
    return {{ ok: false, skipped: true }};
  }}
  const url = new URL(COMPLETION_CALLBACK_URL);
  url.pathname = '/restart';
  url.searchParams.set('token', COMPLETION_CALLBACK_TOKEN);
  url.searchParams.set('url', String(message && message.url || ''));
  url.searchParams.set('reason', String(message && message.reason || 'checkout_restart_requested'));
  await fetch(url.toString(), {{ method: 'POST', credentials: 'omit' }});
  if (sender && sender.tab && sender.tab.windowId !== undefined) {{
    try {{
      await browser.windows.remove(sender.tab.windowId);
    }} catch (err) {{
      try {{
        await browser.tabs.remove(sender.tab.id);
      }} catch (_err) {{}}
    }}
  }}
  return {{ ok: true }};
}}

function isLocalTraceCallbackUrl(parsed) {{
  if (!parsed || !['127.0.0.1', 'localhost'].includes(parsed.hostname)) {{
    return false;
  }}
  return parsed.pathname === '/network' || parsed.pathname === '/complete' || parsed.pathname === '/restart';
}}

function shouldTraceFirefoxRequest(details) {{
  if (!NETWORK_TRACE_CALLBACK_URL || !COMPLETION_CALLBACK_TOKEN || !details || !details.url) {{
    return false;
  }}
  if (!TRACE_RESOURCE_TYPES.has(String(details.type || '').toLowerCase())) {{
    return false;
  }}
  try {{
    const parsed = new URL(String(details.url || ''));
    if (isLocalTraceCallbackUrl(parsed)) {{
      return false;
    }}
    return parsed.protocol === 'http:' || parsed.protocol === 'https:' || parsed.protocol === 'wss:';
  }} catch (_err) {{
    return false;
  }}
}}

function compactFirefoxTraceDetails(details, eventName) {{
  return {{
    event: eventName,
    requestId: details.requestId,
    tabId: details.tabId,
    frameId: details.frameId,
    parentFrameId: details.parentFrameId,
    method: details.method,
    type: details.type,
    url: details.url,
    statusCode: details.statusCode,
    ip: details.ip,
    fromCache: details.fromCache,
    requestHeaders: details.requestHeaders || [],
    responseHeaders: details.responseHeaders || [],
    requestBody: details.requestBody || undefined,
    error: details.error || ''
  }};
}}

async function sendFirefoxNetworkTrace(details, eventName) {{
  if (!shouldTraceFirefoxRequest(details)) {{
    return;
  }}
  try {{
    const url = new URL(NETWORK_TRACE_CALLBACK_URL);
    url.searchParams.set('token', COMPLETION_CALLBACK_TOKEN);
    await fetch(url.toString(), {{
      method: 'POST',
      credentials: 'omit',
      headers: {{ 'Content-Type': 'application/json' }},
      body: JSON.stringify(compactFirefoxTraceDetails(details, eventName))
    }});
  }} catch (err) {{
    console.warn('[ccpay userscript] ccpay_trace_firefox_network failed: ' + String(err && err.message || err));
  }}
}}

function shouldRefreshStripeRedirectError(details) {{
  if (!details || details.frameId !== 0 || details.tabId === undefined || details.tabId < 0) {{
    return false;
  }}
  if (Number(NETERROR_REFRESH.attempts || 0) <= 0) {{
    return false;
  }}
  const error = String(details.error || '').toUpperCase();
  if (error.includes('ABORT')) {{
    return false;
  }}
  try {{
    const parsed = new URL(String(details.url || ''));
    return STRIPE_REDIRECT_REFRESH_HOSTS.has(parsed.hostname.toLowerCase());
  }} catch (_err) {{
    return false;
  }}
}}

function scheduleStripeRedirectRefresh(details) {{
  if (!shouldRefreshStripeRedirectError(details)) {{
    return;
  }}
  const key = String(details.tabId) + ':' + String(details.url || '');
  const nextAttempt = Number(stripeRedirectRefreshAttempts.get(key) || 0) + 1;
  const maxAttempts = Number(NETERROR_REFRESH.attempts || 0);
  if (nextAttempt > maxAttempts) {{
    console.warn('[ccpay userscript] Stripe redirect neterror refresh limit reached');
    return;
  }}
  stripeRedirectRefreshAttempts.set(key, nextAttempt);
  const delayMs = Math.max(250, Number(NETERROR_REFRESH.delay_ms || 1500));
  console.warn('[ccpay userscript] Stripe redirect neterror; refreshing page ' + nextAttempt + '/' + maxAttempts);
  setTimeout(async () => {{
    try {{
      await browser.tabs.reload(details.tabId, {{ bypassCache: true }});
    }} catch (err) {{
      try {{
        await browser.tabs.update(details.tabId, {{ url: details.url }});
      }} catch (_err) {{}}
    }}
  }}, delayMs);
}}

if (browser.webNavigation && browser.webNavigation.onErrorOccurred) {{
  // Firefox network error pages are internal pages; background navigation events can still see them.
  browser.webNavigation.onErrorOccurred.addListener(scheduleStripeRedirectRefresh, {{
    url: [{{ hostEquals: 'pm-redirects.stripe.com' }}]
  }});
}}

if (browser.webRequest && NETWORK_TRACE_CALLBACK_URL) {{
  // Native Firefox is not Playwright-controlled, so the temporary extension
  // streams interface-level network events back to the local Python process.
  browser.webRequest.onBeforeRequest.addListener(
    (details) => {{ sendFirefoxNetworkTrace(details, 'request'); }},
    {{ urls: TRACE_URL_FILTERS }},
    ['requestBody']
  );
  browser.webRequest.onBeforeSendHeaders.addListener(
    (details) => {{ sendFirefoxNetworkTrace(details, 'request_headers'); }},
    {{ urls: TRACE_URL_FILTERS }},
    ['requestHeaders']
  );
  browser.webRequest.onHeadersReceived.addListener(
    (details) => {{ sendFirefoxNetworkTrace(details, 'response'); }},
    {{ urls: TRACE_URL_FILTERS }},
    ['responseHeaders']
  );
  browser.webRequest.onErrorOccurred.addListener(
    (details) => {{ sendFirefoxNetworkTrace(details, 'error'); }},
    {{ urls: TRACE_URL_FILTERS }}
  );
}}

browser.runtime.onMessage.addListener((message, sender) => {{
  if (!message || message.type === undefined) {{
    return undefined;
  }}
  if (message.type === 'ccpay_gm_xmlhttpRequest') {{
    return gmRequest(message.payload || {{}});
  }}
  if (message.type === 'ccpay_fetch_checkout_sms_code') {{
    return fetchCheckoutSmsCode(message.payload || {{}});
  }}
  if (message.type === 'ccpay_checkout_completed') {{
    return notifyCheckoutCompleted(message, sender);
  }}
  if (message.type === 'ccpay_checkout_restart_requested') {{
    return notifyCheckoutRestartRequested(message, sender);
  }}
  if (message.type === 'ccpay_solve_datadome' && typeof handleSolveDatadome === 'function') {{
    return handleSolveDatadome(message, sender);
  }}
  return undefined;
}});

void {json.dumps(runtime_config, ensure_ascii=True)};
{_firefox_datadome_background_module(datadome_cfg) if (isinstance(datadome_cfg, dict) and datadome_cfg.get("enabled")) else ""}
"""


def _write_firefox_checkout_extension(
    cfg: dict,
    profile_dir: str,
    completion_callback: dict | None = None,
) -> str:
    """Create a temporary Firefox extension that injects the checkout userscript."""
    collector = _CheckoutUserscriptCollector()
    bundle = _install_checkout_userscript(collector, cfg)
    extension_dir = os.path.join(profile_dir, "ccpay_firefox_checkout_extension")
    os.makedirs(extension_dir, exist_ok=True)
    runtime_config = (bundle or {}).get("runtime_config") if isinstance(bundle, dict) else {}
    browser_cfg = (bundle or {}).get("browser_cfg") if isinstance(bundle, dict) else {}
    connect_hosts = list((browser_cfg or {}).get("user_script_connect_hosts") or [])
    for host in (runtime_config or {}).get("connect_hosts") or []:
        connect_hosts.append(host)
    connect_hosts = sorted({str(host or "").strip().lower() for host in connect_hosts if str(host or "").strip()})
    checkout_hosts = [
        "pay.openai.com",
        "checkout.stripe.com",
        "paypal.com",
        "www.paypal.com",
    ]
    paypal_security_challenge_hosts = [
        "geo.captcha-delivery.com",
        "geo.ddc.paypal.com",
    ]
    completion_hosts = ["chatgpt.com", "www.chatgpt.com"]
    datadome_cfg = _capsolver_datadome_runtime(cfg)
    datadome_extra_perms: set[str] = set()
    datadome_target_hosts: list[str] = []
    datadome_captcha_hosts: list[str] = []
    if datadome_cfg:
        datadome_target_hosts = list(datadome_cfg.get("target_hosts") or [])
        datadome_captcha_hosts = list(datadome_cfg.get("captcha_hosts") or [])
        datadome_extra_perms = {
            "cookies",
            "webRequest",
            "*://api.capsolver.com/*",
        }
        for host in datadome_captcha_hosts:
            datadome_extra_perms.add(f"*://{host}/*")
            paypal_security_challenge_hosts.append(host)
        for host in datadome_target_hosts:
            datadome_extra_perms.add(f"*://{host}/*")
            datadome_extra_perms.add(f"*://*.{host}/*")
    paypal_security_challenge_hosts = sorted({
        str(host or "").strip().lower()
        for host in paypal_security_challenge_hosts
        if str(host or "").strip()
    })
    permissions = sorted(
        {f"*://{host}/*" for host in checkout_hosts + completion_hosts + connect_hosts}
        | {f"*://{host}/*" for host in paypal_security_challenge_hosts}
        | {
            "<all_urls>",
            "*://pm-redirects.stripe.com/*",
            "http://127.0.0.1/*",
            "http://localhost/*",
            "tabs",
            "webNavigation",
            "webRequest",
        }
        | datadome_extra_perms
    )
    content_scripts = [{
        "matches": [f"*://{host}/*" for host in checkout_hosts],
        "js": ["gm_xmlhttp_request.js", "checkout_userscript.js"],
        "run_at": "document_start",
        "all_frames": False,
    }, {
        "matches": ["*://pay.openai.com/*", "*://checkout.stripe.com/*"],
        "js": ["hosted_checkout_watcher.js"],
        "run_at": "document_idle",
        "all_frames": False,
    }, {
        "matches": ["*://paypal.com/*", "*://www.paypal.com/*"],
        "js": ["paypal_refresh_watcher.js"],
        "run_at": "document_idle",
        "all_frames": False,
    }, {
        "matches": [f"*://{host}/captcha/*" for host in paypal_security_challenge_hosts],
        "js": ["paypal_security_challenge_watcher.js"],
        "run_at": "document_idle",
        "all_frames": True,
    }, {
        "matches": [f"*://{host}/*" for host in completion_hosts],
        "js": ["completion_watcher.js"],
        "run_at": "document_start",
        "all_frames": False,
    }]
    if datadome_cfg:
        # The slider iframe loads from a DataDome edge host (or customer CNAME
        # like geo.ddc.paypal.com); inject in all frames so we can also see the
        # iframe URL with its one-time `s=` token if webRequest somehow misses.
        datadome_matches = sorted({
            *[f"*://{host}/*" for host in datadome_target_hosts],
            *[f"*://*.{host}/*" for host in datadome_target_hosts],
            *[f"*://{host}/*" for host in datadome_captcha_hosts],
        })
        content_scripts.append({
            "matches": datadome_matches,
            "js": ["datadome_content.js"],
            "run_at": "document_start",
            "all_frames": True,
        })
    manifest = {
        "manifest_version": 2,
        "name": "CCPay Checkout Helper",
        "version": "1.0.0",
        "permissions": permissions,
        "background": {"scripts": ["background.js"]},
        "content_scripts": content_scripts,
        "browser_specific_settings": {
            "gecko": {"id": "ccpay-checkout-helper@local"}
        },
    }
    with open(os.path.join(extension_dir, "manifest.json"), "w", encoding="utf-8") as f:
        json.dump(manifest, f, ensure_ascii=False, indent=2)
    with open(os.path.join(extension_dir, "gm_xmlhttp_request.js"), "w", encoding="utf-8") as f:
        f.write(_firefox_checkout_extension_gm_script())
    with open(os.path.join(extension_dir, "background.js"), "w", encoding="utf-8") as f:
        f.write(_firefox_checkout_extension_background(
            runtime_config or {},
            connect_hosts,
            completion_callback,
            _firefox_neterror_refresh_config(browser_cfg or {}),
            datadome_cfg=datadome_cfg or None,
        ))
    with open(os.path.join(extension_dir, "paypal_refresh_watcher.js"), "w", encoding="utf-8") as f:
        f.write(_firefox_paypal_refresh_watcher_script(_firefox_paypal_error_refresh_config(browser_cfg or {})))
    with open(os.path.join(extension_dir, "hosted_checkout_watcher.js"), "w", encoding="utf-8") as f:
        f.write(_firefox_hosted_checkout_watcher_script())
    with open(os.path.join(extension_dir, "paypal_security_challenge_watcher.js"), "w", encoding="utf-8") as f:
        f.write(_firefox_paypal_security_challenge_watcher_script())
    with open(os.path.join(extension_dir, "completion_watcher.js"), "w", encoding="utf-8") as f:
        f.write(_firefox_checkout_completion_watcher_script())
    with open(os.path.join(extension_dir, "checkout_userscript.js"), "w", encoding="utf-8") as f:
        f.write((bundle or {}).get("wrapped_script") or "")
    if datadome_cfg:
        with open(os.path.join(extension_dir, "datadome_content.js"), "w", encoding="utf-8") as f:
            f.write(_firefox_datadome_content_script(datadome_captcha_hosts))
    return extension_dir


def _firefox_binary_from_cfg(browser_cfg: dict) -> str:
    """Resolve the Firefox binary path without depending on macOS app launching."""
    configured = str((browser_cfg or {}).get("firefox_binary") or os.environ.get("PAYPAL_FIREFOX_BINARY") or "").strip()
    if configured:
        return os.path.abspath(os.path.expanduser(configured))
    for candidate in (
        shutil.which("firefox"),
        "/Applications/Firefox.app/Contents/MacOS/firefox",
    ):
        if candidate and os.path.exists(candidate):
            return candidate
    raise RuntimeError("找不到 Firefox，可先安装 /Applications/Firefox.app 或配置 paypal_browser.firefox_binary")


def _firefox_web_ext_command(browser_cfg: dict) -> list[str]:
    """Resolve the web-ext command used to load the temporary Firefox extension."""
    configured = str((browser_cfg or {}).get("firefox_web_ext_command") or os.environ.get("PAYPAL_FIREFOX_WEB_EXT_COMMAND") or "").strip()
    if configured:
        return shlex.split(configured)
    found = shutil.which("web-ext")
    if found:
        return [found]
    for candidate in ("/opt/homebrew/bin/web-ext", "/usr/local/bin/web-ext"):
        if os.path.exists(candidate):
            return [candidate]
    npx = shutil.which("npx")
    if npx:
        return [npx, "-y", "web-ext"]
    for candidate in ("/opt/homebrew/bin/npx", "/usr/local/bin/npx"):
        if os.path.exists(candidate):
            return [candidate, "-y", "web-ext"]
    raise RuntimeError("找不到 web-ext/npx，无法给 Firefox 自动注入 checkout 脚本")


def _start_firefox_checkout_completion_server(
    *,
    enable_completion: bool = True,
    network_trace_path: str = "",
) -> tuple[object, dict, dict]:
    """Start loopback callbacks used by the Firefox extension for browser events."""
    token = uuid.uuid4().hex
    completed = threading.Event()
    network_trace_path = os.path.abspath(os.path.expanduser(str(network_trace_path or ""))) if network_trace_path else ""
    state = {
        "completed": False,
        "restart_requested": False,
        "url": "",
        "restart_url": "",
        "restart_reason": "",
        "token": token,
        "event": completed,
        "network_trace_path": network_trace_path,
    }

    class _CompletionHandler(http.server.BaseHTTPRequestHandler):
        def log_message(self, _fmt, *_args):
            return

        def _write_json(self, status: int, payload: dict):
            body = json.dumps(payload, ensure_ascii=False).encode("utf-8")
            self.send_response(status)
            self.send_header("Content-Type", "application/json; charset=utf-8")
            self.send_header("Content-Length", str(len(body)))
            self.end_headers()
            self.wfile.write(body)

        def do_POST(self):
            parsed_path = urllib.parse.urlsplit(self.path)
            if parsed_path.path not in {"/complete", "/restart", "/network"}:
                self._write_json(404, {"ok": False, "error": "not_found"})
                return

            query = urllib.parse.parse_qs(parsed_path.query)
            if (query.get("token") or [""])[0] != token:
                self._write_json(403, {"ok": False, "error": "bad_token"})
                return

            if parsed_path.path == "/network":
                if not network_trace_path:
                    self._write_json(204, {"ok": True, "skipped": True})
                    return
                try:
                    length = int(self.headers.get("Content-Length", "0") or 0)
                except Exception:
                    length = 0
                raw_body = self.rfile.read(min(length, 1024 * 1024)) if length > 0 else b"{}"
                try:
                    payload = json.loads(raw_body.decode("utf-8", "replace") or "{}")
                except Exception:
                    payload = {"event": "parse_error", "raw": raw_body.decode("utf-8", "replace")[:500]}
                if isinstance(payload, dict) and str(payload.get("type") or "").lower() in _FIREFOX_NETWORK_TRACE_TYPES:
                    _append_firefox_network_trace(network_trace_path, payload)
                self._write_json(200, {"ok": True})
                return

            if not enable_completion:
                self._write_json(204, {"ok": True, "skipped": True})
                return

            if parsed_path.path == "/restart":
                restart_url = (query.get("url") or [""])[0]
                parsed_restart = urllib.parse.urlsplit(restart_url)
                restart_hosts = {
                    "pay.openai.com",
                    "checkout.stripe.com",
                    "paypal.com",
                    "www.paypal.com",
                    "geo.captcha-delivery.com",
                    "geo.ddc.paypal.com",
                }
                if (parsed_restart.hostname or "").lower() not in restart_hosts:
                    self._write_json(400, {"ok": False, "error": "unexpected_restart_host"})
                    return

                state["restart_requested"] = True
                state["restart_url"] = restart_url
                state["restart_reason"] = (query.get("reason") or ["checkout_restart_requested"])[0]
                completed.set()
                self._write_json(200, {"ok": True})
                return

            completion_url = (query.get("url") or ["https://chatgpt.com/"])[0] or "https://chatgpt.com/"
            parsed_completion = urllib.parse.urlsplit(completion_url)
            # Only the terminal ChatGPT redirect should be allowed to mark this run as paid.
            if (parsed_completion.hostname or "").lower() not in {"chatgpt.com", "www.chatgpt.com"}:
                self._write_json(400, {"ok": False, "error": "unexpected_completion_host"})
                return

            state["completed"] = True
            state["url"] = completion_url
            completed.set()
            self._write_json(200, {"ok": True})

    class _CompletionServer(socketserver.ThreadingMixIn, socketserver.TCPServer):
        allow_reuse_address = True
        daemon_threads = True

    httpd = _CompletionServer(("127.0.0.1", 0), _CompletionHandler)
    thread = threading.Thread(target=httpd.serve_forever, daemon=True)
    thread.start()
    port = int(httpd.server_address[1])
    callback = {
        "url": f"http://127.0.0.1:{port}/complete",
        "network_url": f"http://127.0.0.1:{port}/network" if network_trace_path else "",
        "token": token,
    }
    state["server_thread"] = thread
    return httpd, state, callback


def _stop_firefox_checkout_process(proc, log_path: str, wait_timeout: float = 5.0) -> None:
    """Stop the web-ext process group so the checkout-only Firefox app exits from the Dock."""
    if proc is None:
        return

    try:
        proc.wait(timeout=wait_timeout)
        return
    except subprocess.TimeoutExpired:
        pass
    except Exception as exc:
        _log(f"      [Browser] Firefox 退出等待失败，准备强制收尾: {exc}")

    pid = getattr(proc, "pid", None)
    try:
        if pid:
            # Popen uses start_new_session=True, so killing the process group targets only this run.
            os.killpg(os.getpgid(pid), signal.SIGTERM)
        else:
            terminate = getattr(proc, "terminate", None)
            if callable(terminate):
                terminate()
        _log(f"      [Browser] 已请求退出 Firefox checkout 进程，日志: {log_path}")
    except Exception as exc:
        terminate = getattr(proc, "terminate", None)
        if callable(terminate):
            try:
                terminate()
                _log(f"      [Browser] 已回退 terminate Firefox checkout 进程，日志: {log_path}")
            except Exception as term_exc:
                _log(f"      [Browser] Firefox checkout 进程收尾失败: {term_exc} ({exc})")
        else:
            _log(f"      [Browser] Firefox checkout 进程收尾失败: {exc}")

    try:
        proc.wait(timeout=3)
        return
    except subprocess.TimeoutExpired:
        pass
    except Exception:
        return

    try:
        if pid:
            os.killpg(os.getpgid(pid), signal.SIGKILL)
        else:
            kill = getattr(proc, "kill", None)
            if callable(kill):
                kill()
        _log(f"      [Browser] 已强制结束 Firefox checkout 进程，日志: {log_path}")
    except Exception as exc:
        kill = getattr(proc, "kill", None)
        if callable(kill):
            try:
                kill()
            except Exception:
                pass
        _log(f"      [Browser] Firefox checkout 强制收尾异常: {exc}")


def _checkout_browser_timeout_seconds(browser_cfg: dict) -> int:
    """Bound the visible checkout wait so a stuck Firefox cannot hold the queue forever."""
    try:
        value = int((browser_cfg or {}).get("checkout_browser_timeout_s", 600) or 600)
    except (TypeError, ValueError):
        value = 600
    return max(1, min(value, 3600))


def _open_checkout_url_in_firefox(
    checkout_url: str,
    cfg: dict,
    proxy_url: str = "",
) -> dict:
    """Open checkout in native Firefox with a temporary extension injecting the helper script."""
    checkout_url = str(checkout_url or "").strip()
    if not checkout_url.startswith(("https://", "http://")):
        raise RuntimeError("checkout 长链接为空或格式不正确")
    browser_cfg = cfg.get("paypal_browser") if isinstance(cfg.get("paypal_browser"), dict) else {}
    keep_open = browser_cfg.get("open_keep_alive", True) is not False
    firefox_binary = _firefox_binary_from_cfg(browser_cfg)
    restart_limit = _firefox_paypal_generic_error_restart_attempts(browser_cfg) if keep_open else 0
    restart_returns_to_parent = bool(browser_cfg.get("firefox_restart_returns_to_parent"))
    browser_timeout_s = _checkout_browser_timeout_seconds(browser_cfg) if keep_open else 0
    restart_count = 0
    network_trace_log = _firefox_network_trace_path(browser_cfg)

    datadome_cfg = _capsolver_datadome_runtime(cfg)
    if datadome_cfg:
        _log(
            "      [Browser] CapSolver DataDome 自动求解已启用 "
            f"(ua={(datadome_cfg.get('user_agent') or '')[:32]}..., "
            f"max_retries={datadome_cfg.get('max_retries')})"
        )

    while True:
        profile_dir = _checkout_open_profile_dir(browser_cfg, checkout_url)
        _log("      [Browser] 启动 Firefox 打开 PayPal checkout 长链接 ...")
        if restart_count:
            _log(f"      [Browser] Firefox PayPal 错误页后重开: attempt={restart_count + 1}")
        _log(f"      [Browser] profile={profile_dir}")
        _log(f"      [Browser] firefox={firefox_binary}")
        os.makedirs(profile_dir, exist_ok=True)
        _write_firefox_user_prefs(profile_dir, proxy_url, datadome_cfg=datadome_cfg or None)
        if proxy_url:
            _log(f"      [Browser] Firefox proxy={proxy_url}")

        completion_server = None
        completion_state = None
        completion_callback = None
        completion_server, completion_state, completion_callback = _start_firefox_checkout_completion_server(
            enable_completion=keep_open,
            network_trace_path=network_trace_log,
        )
        if network_trace_log:
            _log(f"      [Browser] Firefox 接口请求日志={network_trace_log}")
        extension_dir = _write_firefox_checkout_extension(cfg, profile_dir, completion_callback=completion_callback)
        _log(f"      [Browser] Firefox extension={extension_dir}")
        cmd = (
            _firefox_web_ext_command(browser_cfg)
            + [
                "run",
                "--source-dir", extension_dir,
                "--firefox", firefox_binary,
                "--firefox-profile", profile_dir,
                "--keep-profile-changes",
                "--start-url", checkout_url,
            ]
        )
        log_path = os.path.join(profile_dir, "web-ext.log")
        _log(f"      [Browser] 打开长链接: {checkout_url[:120]}")
        restart_requested = False
        try:
            with open(log_path, "ab") as log_file:
                proc = subprocess.Popen(cmd, stdout=log_file, stderr=log_file, start_new_session=True)
            _log(f"      [Browser] Firefox pid={getattr(proc, 'pid', '?')} web-ext-log={log_path}")
            if keep_open:
                opened_at = time.time()
                _log(f"      [Browser] Firefox 将保持打开；跳回 ChatGPT 后会自动关闭并标记完成；超时={browser_timeout_s}s")
                completion_event = completion_state.get("event") if completion_state else None
                while True:
                    if completion_event is not None and completion_event.wait(timeout=1):
                        if (completion_state or {}).get("completed"):
                            completed_url = str((completion_state or {}).get("url") or "https://chatgpt.com/")
                            _log(f"      [Browser] Firefox 已跳转 ChatGPT，判定支付完成: {completed_url[:260]}")
                            _stop_firefox_checkout_process(proc, log_path)
                            result = {
                                "state": "checkout_completed",
                                "browser": "firefox",
                                "url": completed_url,
                                "input_url": checkout_url,
	                                "profile": profile_dir,
	                                "extension": extension_dir,
	                                "web_ext_log": log_path,
	                                "network_trace_log": network_trace_log,
	                            }
                            if restart_count:
                                result["restart_count"] = restart_count
                            return result

                        if (completion_state or {}).get("restart_requested"):
                            restart_requested = True
                            restart_url = str((completion_state or {}).get("restart_url") or "")
                            restart_reason = str((completion_state or {}).get("restart_reason") or "checkout_restart_requested")
                            _log(
                                "      [Browser] Firefox 检测到 PayPal 错误页，关闭并准备重开: "
                                f"reason={restart_reason} url={restart_url[:260]}"
                            )
                            _stop_firefox_checkout_process(proc, log_path)
                            if restart_returns_to_parent:
                                return {
                                    "state": "checkout_restart_requested",
                                    "browser": "firefox",
                                    "reason": restart_reason,
                                    "url": restart_url,
                                    "input_url": checkout_url,
                                    "profile": profile_dir,
                                    "extension": extension_dir,
                                    "web_ext_log": log_path,
                                    "network_trace_log": network_trace_log,
                                }
                            if restart_count >= restart_limit:
                                raise RuntimeError(
                                    f"PayPal checkout 错误页反复出现，已达到 Firefox 重开上限 {restart_limit}"
                                )
                            restart_count += 1
                            _log(f"      [Browser] 重新发起 Firefox checkout 流程 ({restart_count}/{restart_limit})")
                            break

                    if browser_timeout_s > 0 and time.time() - opened_at >= browser_timeout_s:
                        _log(f"      [Browser] Firefox checkout 打开超过 {browser_timeout_s}s 未完成，关闭并标记 pay 超时")
                        _stop_firefox_checkout_process(proc, log_path)
                        result = {
                            "state": "checkout_browser_timeout",
                            "browser": "firefox",
                            "reason": "超时pay失败,请重试",
                            "timeout_s": browser_timeout_s,
                            "url": getattr(proc, "url", "") or checkout_url,
                            "input_url": checkout_url,
                            "profile": profile_dir,
                            "extension": extension_dir,
                            "web_ext_log": log_path,
                            "network_trace_log": network_trace_log,
                        }
                        if restart_count:
                            result["restart_count"] = restart_count
                        return result

                    poll = getattr(proc, "poll", None)
                    exit_code = poll() if callable(poll) else getattr(proc, "returncode", None)
                    if exit_code is not None:
                        if exit_code not in (0, None):
                            raise RuntimeError(f"Firefox checkout 窗口异常退出 (exit={exit_code})，日志: {log_path}")
                        break
            else:
                time.sleep(2)
                if getattr(proc, "returncode", None) not in (None, 0):
                    raise RuntimeError(f"Firefox checkout 启动失败 (exit={proc.returncode})，日志: {log_path}")
            if restart_requested:
                continue
            result = {
                "state": "checkout_opened",
                "browser": "firefox",
                "url": checkout_url,
                "input_url": checkout_url,
	                "profile": profile_dir,
	                "extension": extension_dir,
	                "web_ext_log": log_path,
	                "network_trace_log": network_trace_log,
	            }
            if restart_count:
                result["restart_count"] = restart_count
            return result
        finally:
            if completion_server is not None:
                completion_server.shutdown()
                completion_server.server_close()


def _open_checkout_url_in_configured_browser(
    checkout_url: str,
    cfg: dict,
    proxy_url: str = "",
) -> dict:
    """Dispatch checkout opening to the configured visible browser."""
    browser_cfg = cfg.get("paypal_browser") if isinstance(cfg.get("paypal_browser"), dict) else {}
    browser_name = str(
        browser_cfg.get("open_browser")
        or browser_cfg.get("browser")
        or browser_cfg.get("open_with")
        or "camoufox"
    ).strip().lower()
    if browser_name in {"firefox", "native_firefox"}:
        return _open_checkout_url_in_firefox(checkout_url, cfg, proxy_url=proxy_url)
    if browser_name in {"camoufox", "browser", "playwright", ""}:
        return _open_checkout_url_in_camoufox(checkout_url, cfg, proxy_url=proxy_url)
    raise RuntimeError(f"不支持的 PayPal checkout 浏览器: {browser_name}")


def _open_checkout_url_in_camoufox(
    checkout_url: str,
    cfg: dict,
    proxy_url: str = "",
) -> dict:
    """Open a hosted checkout/PayPal link in Camoufox and stop there."""
    checkout_url = str(checkout_url or "").strip()
    if not checkout_url.startswith(("https://", "http://")):
        raise RuntimeError("checkout 长链接为空或格式不正确")

    browser_cfg = cfg.get("paypal_browser") if isinstance(cfg.get("paypal_browser"), dict) else {}
    goto_timeout = int(browser_cfg.get("open_timeout_ms", 60000) or 60000)
    screenshot_path = str(browser_cfg.get("open_screenshot_path") or "/tmp/paypal_checkout_open.png")
    profile_dir = ""
    headless = bool(browser_cfg.get("open_headless", False))
    keep_open = browser_cfg.get("open_keep_alive", True) is not False
    restart_limit = _paypal_checkout_browser_restart_attempts(browser_cfg) if keep_open else 0
    restart_count = 0

    cf_proxy = _camoufox_proxy_from_url(proxy_url)
    wait_until = _checkout_open_wait_until(browser_cfg, bool(cf_proxy))

    from camoufox.sync_api import Camoufox
    from browserforge.fingerprints import Screen

    def _run_with_geoip(geoip_enabled: bool) -> dict:
        with Camoufox(
            headless=headless,
            humanize=False,
            persistent_context=True,
            user_data_dir=profile_dir,
            os="windows",
            screen=Screen(max_width=1920, max_height=1080),
            proxy=cf_proxy,
            geoip=geoip_enabled,
            locale="en-US",
        ) as ctx:
            userscript_bundle = _install_checkout_userscript(ctx, cfg)
            ctx_on = getattr(ctx, "on", None)
            if callable(ctx_on):
                try:
                    def _on_checkout_context_page(new_page):
                        _log(f"      [Browser] context 新页面: {str(getattr(new_page, 'url', '') or '')[:300]}")
                        _install_checkout_page_diagnostics(new_page)
                        state = _checkout_page_runtime_state(new_page)
                        _log_checkout_runtime_state(0, len(list(getattr(ctx, "pages", []) or [])) or 1, state)
                        _maybe_reinject_checkout_userscript(new_page, userscript_bundle, state, "context-page")

                    ctx_on("page", _on_checkout_context_page)
                except Exception:
                    pass
            page = ctx.pages[0] if ctx.pages else ctx.new_page()
            _install_checkout_page_diagnostics(page)
            _log(f"      [Browser] 打开长链接: {checkout_url[:120]} (wait_until={wait_until})")
            try:
                page.goto(checkout_url, wait_until=wait_until, timeout=goto_timeout)
            except Exception as e:
                signal = _checkout_document_signal(page)
                if _checkout_document_has_content(signal):
                    _log(
                        "      [Browser] 导航超时但页面已有 DOM，继续交给 checkout script: "
                        f"ready={signal.get('readyState')} text={signal.get('bodyTextLength')} "
                        f"children={signal.get('bodyChildCount')}"
                    )
                else:
                    _safe_screenshot(page, screenshot_path)
                    _log(
                        "      [Browser] checkout 页面空白，通常是代理未连通或目标站点连接超时: "
                        f"url={signal.get('url') or getattr(page, 'url', '')} error={e}"
                    )
                    raise RuntimeError(f"checkout 页面空白，代理未连通或页面主文档未加载: {e}") from e
            try:
                page.bring_to_front()
            except Exception:
                pass
            _log(f"      [Browser] 当前 URL: {page.url[:120]}")
            if userscript_bundle:
                _wait_for_checkout_userscript_start(page, browser_cfg)
            _safe_screenshot(page, screenshot_path)
            _log(f"      [Browser] 截图: {screenshot_path}")
            if keep_open:
                _log("      [Browser] 浏览器将保持打开；手动关闭窗口后流程结束")
                completion = _wait_for_camoufox_close(ctx, userscript_bundle)
                if completion:
                    result = {
                        "state": completion.get("state", "checkout_completed"),
                        "url": completion.get("url") or page.url or checkout_url,
                        "input_url": checkout_url,
                        "screenshot": screenshot_path,
                    }
                    if completion.get("reason"):
                        result["reason"] = completion.get("reason")
                    return result
            return {
                "state": "checkout_opened",
                "url": page.url or checkout_url,
                "input_url": checkout_url,
                "screenshot": screenshot_path,
            }

    if "open_geoip" in browser_cfg:
        geoip_enabled = browser_cfg.get("open_geoip") is not False
    else:
        # Camoufox's startup geoip probe can fail on authenticated Webshare proxies
        # even when the proxy itself works. With an explicit proxy we already know
        # the intended region, so skip the pre-probe instead of retrying in-process.
        geoip_enabled = not bool(cf_proxy)
        if cf_proxy:
            _log("      [Browser] 检测到显式代理，默认 geoip=false，跳过 Camoufox 启动前 IP 预探测")
    while True:
        profile_dir = _checkout_open_profile_dir(browser_cfg, checkout_url)
        _log("      [Browser] 启动 Camoufox 打开 PayPal checkout 长链接 ...")
        if restart_count:
            _log(f"      [Browser] Camoufox PayPal 阻断页后重开: attempt={restart_count + 1}")
        _log(f"      [Browser] headless={'yes' if headless else 'no (visible)'}")
        _log(f"      [Browser] profile={profile_dir}")
        os.makedirs(profile_dir, exist_ok=True)
        result = _run_with_geoip(geoip_enabled)
        if result.get("state") == "checkout_restart_requested":
            reason = str(result.get("reason") or "checkout_restart_requested")
            if restart_count >= restart_limit:
                raise RuntimeError(f"PayPal checkout 浏览器阶段反复阻断，已达到重开上限 {restart_limit}: {reason}")
            restart_count += 1
            _log(f"      [Browser] 仅重开 PayPal checkout 浏览器阶段 ({restart_count}/{restart_limit}) reason={reason}")
            continue
        if restart_count:
            result["restart_count"] = restart_count
        return result


def _fetch_outlook_login_otp(
    target_email: str,
    timeout: int = 180,
    issued_after: float | None = None,
    proxy_url: str = "",
    ignored_codes: set[str] | None = None,
) -> tuple[str, bool]:
    """Use the selected Outlook pool account for RT login OTP.

    The boolean tells the caller whether Outlook is the active OTP source, so
    an Outlook-selected run does not silently fall back to CF KV.
    """
    email_key = (target_email or "").strip().lower()
    if not email_key:
        return "", False
    try:
        from outlook_otp_provider import OutlookOtpProvider, outlook_otp_config
    except ImportError as e:
        _log(f"      [RT-OTP] Outlook provider 不可用: {e}")
        return "", False

    try:
        if not outlook_otp_config.is_enabled():
            return "", False
        state = outlook_otp_config.load_state()
        for account in state.get("accounts", []):
            if not isinstance(account, dict):
                continue
            if str(account.get("email") or "").strip().lower() != email_key:
                continue
            if str(account.get("status") or "").strip().lower() == "failed":
                _log(f"      [RT-OTP] Outlook 账号已标记 failed，跳过: {email_key}")
                return "", True
            if not account.get("client_id") or not account.get("refresh_token"):
                _log(f"      [RT-OTP] Outlook 账号缺少 client_id/令牌: {email_key}")
                return "", True
            _log(f"      [RT-OTP] 走 Outlook 账号池取验证码: {email_key}")
            provider = OutlookOtpProvider(account, http_proxy=proxy_url)
            try:
                otp = provider.wait_for_otp(
                    target_email,
                    timeout=timeout,
                    issued_after=issued_after,
                    ignored_codes=ignored_codes,
                )
            except TypeError as e:
                if "ignored_codes" not in str(e):
                    raise
                otp = provider.wait_for_otp(
                    target_email,
                    timeout=timeout,
                    issued_after=issued_after,
                )
            return otp, True
        _log(f"      [RT-OTP] Outlook 已启用，但账号池未找到匹配邮箱: {email_key}")
        return "", True
    except TimeoutError:
        _log(f"      [RT-OTP] Outlook 等 OTP 超时 {timeout}s")
        return "", True
    except Exception as e:
        _log(f"      [RT-OTP] Outlook 取 OTP 异常: {e}")
        return "", True


def _fetch_openai_login_otp(
    target_email: str,
    timeout: int = 180,
    issued_after: float | None = None,
    proxy_url: str = "",
    ignored_codes: set[str] | None = None,
) -> str:
    """取 OpenAI 登录 OTP，优先 WebUI relay，其次 Outlook 池，兜底 CF KV。

    返回空串表示超时或 KV 路径配置缺失，调用方按需 fallback。
    """
    webui_otp = _wait_for_webui_email_otp(
        target_email,
        timeout=timeout,
        issued_after=issued_after,
        ignored_codes=ignored_codes,
    )
    if webui_otp:
        return webui_otp
    if (os.getenv("WEBUI_EMAIL_OTP_SOURCE") or "").strip().lower() == "icloud":
        _log("      [RT-OTP] iCloud/WebUI 邮箱验证码超时，不再回退 CF KV")
        return ""

    outlook_otp, outlook_selected = _fetch_outlook_login_otp(
        target_email,
        timeout=timeout,
        issued_after=issued_after,
        proxy_url=proxy_url,
        ignored_codes=ignored_codes,
    )
    if outlook_otp:
        return outlook_otp
    if outlook_selected:
        return ""

    try:
        from cf_kv_otp_provider import CloudflareKVOtpProvider
    except ImportError as e:
        _log(f"      [RT-OTP] cf_kv_otp_provider 不可用: {e}")
        return ""
    try:
        provider = CloudflareKVOtpProvider.from_env_or_secrets()
        return provider.wait_for_otp(
            target_email,
            timeout=timeout,
            issued_after=issued_after,
            ignored_codes=ignored_codes,
        )
    except TimeoutError:
        _log(f"      [RT-OTP] CF KV 等 OTP 超时 {timeout}s")
        return ""
    except Exception as e:
        _log(f"      [RT-OTP] CF KV 取 OTP 异常: {e}")
        return ""


def _wait_for_webui_email_otp(
    target_email: str,
    timeout: int = 180,
    issued_after: float | None = None,
    ignored_codes: set[str] | None = None,
) -> str:
    """Poll the WebUI email OTP endpoint so manual input works during RT login."""
    base_url = (os.getenv("WEBUI_EMAIL_OTP_URL") or "").strip()
    email_key = (target_email or "").strip().lower()
    if not base_url or not email_key:
        return ""

    default_request_timeout = 20.0 if email_key.endswith("@icloud.com") else 10.0
    try:
        request_timeout = float(
            os.getenv("WEBUI_EMAIL_OTP_HTTP_TIMEOUT", str(default_request_timeout))
            or default_request_timeout
        )
    except Exception:
        request_timeout = default_request_timeout
    request_timeout = max(default_request_timeout, request_timeout)
    ignored = {str(code).strip() for code in (ignored_codes or set()) if str(code).strip()}
    since = float(issued_after or time.time())
    deadline = time.time() + max(1, int(timeout or 180))
    print(f"EMAIL_OTP_REQUEST email={email_key}", flush=True)
    _log(f"      [RT-OTP] 等待 WebUI 邮箱验证码: {email_key}")

    while time.time() < deadline:
        params = {"email": email_key, "since": f"{since:.3f}"}
        if ignored:
            params["ignored"] = ",".join(sorted(ignored))
        sep = "&" if "?" in base_url else "?"
        url = base_url + sep + urllib.parse.urlencode(params)
        try:
            req = urllib.request.Request(url, headers={"Accept": "application/json"}, method="GET")
            with urllib.request.urlopen(req, timeout=request_timeout) as resp:
                if getattr(resp, "status", 0) == 204:
                    time.sleep(1)
                    continue
                payload = json.loads(resp.read().decode("utf-8"))
            otp = str((payload or {}).get("otp") or "").strip()
            if otp in ignored:
                _log(f"      [RT-OTP] WebUI 返回已拒邮箱验证码，继续等待新码 (len={len(otp)})")
                time.sleep(1)
                continue
            if otp:
                print(f"EMAIL_OTP_RECEIVED email={email_key}", flush=True)
                _log(f"      [RT-OTP] WebUI 邮箱验证码已收到 (len={len(otp)})")
                return otp
        except Exception as e:
            _log(f"      [RT-OTP] WebUI 轮询失败: {str(e)[:100]}")
        time.sleep(1)

    _log(f"      [RT-OTP] WebUI 等 OTP 超时 {timeout}s")
    return ""


_OPENAI_CODEX_CLIENT_ID = "app_EMoamEEZ73f0CkXaXp7hrann"
_ICLOUD_EMAIL_OTP_DOMAINS = {"icloud.com", "me.com", "mac.com"}


def _rt_external_add_phone_skip_enabled() -> bool:
    """External pasted-email RT skips phone binding unless a manual phone pool exists."""
    return (
        _rt_env_flag("WEBUI_EXTERNAL_RT_SKIP_ADD_PHONE", "0")
        or _rt_env_flag("WEBUI_EXTERNAL_RT_ONLY", "0")
    )


def _rt_icloud_otp_forced_for_email(email: str) -> bool:
    email_key = str(email or "").strip().lower()
    domain = email_key.rsplit("@", 1)[-1] if "@" in email_key else ""
    return (
        (os.getenv("WEBUI_EMAIL_OTP_SOURCE") or "").strip().lower() == "icloud"
        and domain in _ICLOUD_EMAIL_OTP_DOMAINS
    )


def _resolve_codex_oauth_client_id(*values: str) -> str:
    """Return the first non-placeholder Codex OAuth client id, or the
    OpenAI Codex CLI's well-known constant as a final fallback. Treat
    ``YOUR_*`` placeholders as absent — they would 400 at authorize."""
    candidates = [os.getenv("OAUTH_CODEX_CLIENT_ID", ""), *values]
    for value in candidates:
        client_id = (value or "").strip()
        if not client_id:
            continue
        if client_id.startswith("YOUR_") or client_id.endswith("_CLIENT_ID"):
            continue
        return client_id
    return _OPENAI_CODEX_CLIENT_ID


def _codex_oauth_client_id_from_config(cfg: dict) -> str:
    """Resolve the Codex OAuth client_id from payment config/env."""
    if not isinstance(cfg, dict):
        cfg = {}
    cpa_cfg = cfg.get("cpa") or {}
    fresh_cfg = cfg.get("fresh_checkout") or {}
    auth_cfg = fresh_cfg.get("auth") or {}
    return _resolve_codex_oauth_client_id(
        (cpa_cfg or {}).get("oauth_client_id", ""),
        cfg.get("oauth_client_id", ""),
        cfg.get("codex_oauth_client_id", ""),
        auth_cfg.get("oauth_client_id", ""),
    )


def _click_rt_passwordless_login(page) -> bool:
    """Click OpenAI's one-time-code login option when an account has no password."""
    selectors = [
        'button:has-text("Log in with a one-time code")',
        'button:has-text("Login with a one-time code")',
        'button:has-text("Use a one-time code")',
        'button:has-text("Email me a code")',
        'a:has-text("Log in with a one-time code")',
        'a:has-text("Use a one-time code")',
        '[data-testid*="one-time"]',
        '[data-testid*="otp"]',
        '[data-testid*="passwordless"]',
    ]
    for sel in selectors:
        try:
            btn = page.query_selector(sel)
            if btn and btn.is_visible():
                btn.click()
                _log(f"      [RT] 无密码账号点击一次性验证码登录: {sel}")
                time.sleep(3)
                return True
        except Exception as e:
                _log(f"      [RT] 一次性验证码入口点击异常 {sel}: {str(e)[:80]}")
    return False


def _rt_is_auth_retry_error_page(page) -> bool:
    """Detect OpenAI auth transient error pages that expose a Try again action."""
    url = (getattr(page, "url", "") or "").lower()
    if not any(path in url for path in ("/log-in", "/email-verification", "/create-account")):
        return False
    try:
        text = page.inner_text("body", timeout=1000)
    except Exception:
        text = ""
    if not text:
        return False
    if re.search(
        r"email_already_in_use|already_in_use|"
        r"already\s+(?:associated|registered|used|exists|taken)|"
        r"email\s+(?:is\s+)?already|existing\s+account|"
        r"邮箱.*(?:已注册|已存在|被使用)|账号.*已存在",
        text,
        re.I,
    ):
        return False
    return bool(re.search(
        r"oops,\s*an\s*error\s*occurred|something\s+went\s+wrong|"
        r"unknown\s+error|operation\s+timed\s+out|route\s+error|"
        r"405\s+method\s+not\s+allowed|try\s+again|重试|操作超时",
        text,
        re.I,
    ))


def _rt_is_auth_timeout_error_page(page) -> bool:
    """Detect timeout-specific auth pages so they can retry forever instead of consuming the generic cap."""
    url = (getattr(page, "url", "") or "").lower()
    if not any(path in url for path in ("/log-in", "/email-verification", "/create-account")):
        return False
    try:
        text = page.inner_text("body", timeout=1000)
    except Exception:
        text = ""
    if not text:
        return False
    if re.search(
        r"email_already_in_use|already_in_use|existing\s+account|"
        r"邮箱.*(?:已注册|已存在|被使用)|账号.*已存在",
        text,
        re.I,
    ):
        return False
    return bool(re.search(
        r"operation\s+timed\s+out|timed\s+out|time\s*out|timeout|操作超时|页面.*超时",
        text,
        re.I,
    ))


def _rt_reopen_auth_after_timeout(page, auth_url: str, *, attempt: int) -> None:
    """Recover when OpenAI's auth page times out but does not expose a usable retry button."""
    try:
        page.reload(wait_until="domcontentloaded", timeout=30000)
        _log(f"      [RT] auth timeout 第 {attempt} 次：页面 reload 后继续")
        time.sleep(2)
        return
    except Exception as reload_exc:
        _log(f"      [RT] auth timeout 第 {attempt} 次：reload 失败 {str(reload_exc)[:100]}")
    if auth_url:
        try:
            _goto_rt_authorize_with_retries(page, auth_url)
            _log(f"      [RT] auth timeout 第 {attempt} 次：已重开 Codex authorize")
            time.sleep(2)
        except Exception as goto_exc:
            _log(f"      [RT] auth timeout 第 {attempt} 次：重开 authorize 失败 {str(goto_exc)[:100]}")


def _rt_is_email_verified_page(page) -> bool:
    """Detect the terminal page shown after add-email OTP already succeeded."""
    url = (getattr(page, "url", "") or "").lower()
    if "auth.openai.com" not in url:
        return False
    try:
        text = page.inner_text("body", timeout=1000)
    except Exception:
        text = ""
    if not text:
        return False
    if re.search(r"email_already_in_use|already_in_use|existing\s+account", text, re.I):
        return False
    return bool(re.search(
        r"email\s+verified|already\s+been\s+verified|邮箱.*已验证|邮箱.*验证完成",
        text,
        re.I,
    ))


def _rt_resume_authorize_after_email_verified(page, auth_url: str) -> bool:
    """Continue OAuth when OpenAI confirms the bound email was already verified."""
    if not _rt_is_email_verified_page(page):
        return False
    _log("      [RT] 邮箱已验证完成页，重新打开 Codex authorize URL 继续 OAuth")
    _goto_rt_authorize_with_retries(page, auth_url)
    return True


def _rt_click_auth_retry(page, *, log_label: str = "auth 错误页重试") -> bool:
    """Click the retry button on an OpenAI auth transient error page."""
    for sel in [
        'button:has-text("Try again")',
        'button:has-text("Retry")',
        'button:has-text("Continue")',
        'a:has-text("Try again")',
        'a:has-text("Retry")',
        'button:has-text("重试")',
        'a:has-text("重试")',
        '[data-testid*="retry"]',
    ]:
        try:
            btn = page.query_selector(sel)
            if btn and btn.is_visible():
                btn.click()
                _log(f"      [RT] {log_label}: {sel}")
                time.sleep(2)
                return True
        except Exception:
            continue
    return False


def _rt_mark_last_codes_ignored_after_auth_retry(
    email_ignored_codes: set[str],
    email_last_otp: str,
    phone_ignored_codes: set[str],
    phone_last_otp: str,
) -> None:
    """Avoid replaying OTP codes that already led to an auth retry page."""
    email_code = str(email_last_otp or "").strip()
    if email_code:
        email_ignored_codes.add(email_code)
        _log(f"      [RT-OTP] auth 错误页后忽略上一枚邮箱验证码 (len={len(email_code)})")
    phone_code = str(phone_last_otp or "").strip()
    if phone_code:
        phone_ignored_codes.add(phone_code)
        _log(f"      [RT-SMS] auth 错误页后忽略上一枚手机验证码 (len={len(phone_code)})")


def _submit_rt_password(page, password: str, *, wait_timeout: int = 20000, log_failure: bool = True) -> str:
    """Submit password, or report retry_page/missing so the caller can recover."""
    if _rt_is_auth_retry_error_page(page):
        return "retry_page"
    try:
        page.wait_for_selector('input[type="password"]', state="visible", timeout=wait_timeout)
        pwd_input = page.query_selector('input[type="password"]:visible')
        if not pwd_input:
            if _rt_is_auth_retry_error_page(page):
                return "retry_page"
            return "missing"
        pwd_input.click()
        time.sleep(0.3)
        pwd_input.fill(password)
        time.sleep(random.uniform(0.5, 1.2))
        for sel in ['button[type="submit"]', 'button:has-text("Continue")']:
            b = page.query_selector(sel)
            if b and b.is_visible():
                b.click()
                _log("      [RT] 密码提交")
                time.sleep(5)
                return "submitted"
        return "missing"
    except Exception as e:
        if _rt_is_auth_retry_error_page(page):
            return "retry_page"
        if log_failure:
            _log(f"      [RT] 密码框超时（passwordless 路径），跳过到 OTP 等待: {str(e)[:80]}")
        return "missing"


def _rt_is_email_otp_challenge_page(page) -> bool:
    """Detect an OpenAI email-code challenge without waiting for a fresh selector."""
    cur = (getattr(page, "url", "") or "").lower()
    if "/email-otp" in cur or "/email-verification" in cur or "passwordless" in cur:
        return True
    for sel in [
        'input[autocomplete="one-time-code"]',
        'input[inputmode="numeric"]',
        'input[maxlength="1"][inputmode="numeric"]',
    ]:
        try:
            item = page.query_selector(sel)
            if item and (not hasattr(item, "is_visible") or item.is_visible()):
                return True
        except Exception:
            continue
    return False


def _rt_initial_email_otp_issued_after(
    *,
    identity_submit_ts: float,
    credential_submit_ts: float,
    credential_state: str,
    email_otp_page: bool,
) -> float:
    """Choose the timestamp that actually triggered the first email OTP."""
    identity_ts = float(identity_submit_ts or 0.0)
    credential_ts = float(credential_submit_ts or 0.0)
    if str(credential_state or "").strip().lower() == "submitted" and credential_ts:
        return credential_ts
    if email_otp_page and identity_ts:
        return identity_ts
    return credential_ts or identity_ts or time.time()


def _rt_env_flag(name: str, default: str = "0") -> bool:
    return str(os.getenv(name, default) or "").strip().lower() in ("1", "true", "yes", "on")


def _rt_no_phone_only_enabled() -> bool:
    """Selected RT mode that must only use email login and email OTP."""
    return _rt_env_flag("RT_EMAIL_ONLY_NO_PHONE", "0")


def _rt_env_int(name: str, default: int) -> int:
    try:
        return int(os.getenv(name, str(default)) or default)
    except Exception:
        return default


@contextmanager
def _rt_temporary_env(updates: dict[str, str | None]):
    """Temporarily set protocol-flow flags without leaking them to fallback paths."""
    previous = {key: os.environ.get(key) for key in updates}
    try:
        for key, value in updates.items():
            if value is None:
                os.environ.pop(key, None)
            else:
                os.environ[key] = str(value)
        yield
    finally:
        for key, value in previous.items():
            if value is None:
                os.environ.pop(key, None)
            else:
                os.environ[key] = value


def _rt_env_float(name: str, default: float) -> float:
    try:
        return float(os.getenv(name, str(default)) or default)
    except Exception:
        return default


def _retry_rt_authorize_after_add_phone(page, auth_url: str, code_captured: dict) -> str:
    """Retry Codex authorize after an add-phone branch.

    Returns callback/moved/blocked/disabled so the caller can keep driving the
    current browser page without guessing what happened.
    """
    if not _rt_env_flag("OAUTH_CODEX_ADD_PHONE_REFRESH_RETRY", "1"):
        return "disabled"

    attempts = max(1, _rt_env_int("OAUTH_CODEX_ADD_PHONE_REFRESH_RETRY_COUNT", 3))
    sleep_s = max(0.0, _rt_env_float("OAUTH_CODEX_ADD_PHONE_REFRESH_SLEEP", 1.2))
    _log(f"      [RT] add-phone 命中，重新发起 authorize 重试: count={attempts} sleep={sleep_s:.1f}s")
    for idx in range(attempts):
        try:
            page.goto(auth_url, wait_until="domcontentloaded", timeout=30000)
        except Exception as e:
            _log(f"      [RT] add-phone authorize 重试 {idx + 1}/{attempts} goto 异常: {str(e)[:120]}")
        if sleep_s > 0:
            time.sleep(sleep_s)

        cur = getattr(page, "url", "") or ""
        if code_captured.get("url"):
            _log(f"      [RT] add-phone 重试 {idx + 1}/{attempts} 已捕获 callback")
            return "callback"
        if "localhost:1455" in cur and "code=" in cur:
            code_captured["url"] = cur
            _log(f"      [RT] add-phone 重试 {idx + 1}/{attempts} URL 命中 callback")
            return "callback"

        _log(f"      [RT] add-phone 重试 {idx + 1}/{attempts} URL: {cur[:140]}")
        if "/add-phone" not in cur and "phone-number" not in cur:
            return "moved"

    return "blocked"


def _submit_rt_email(
    page,
    email: str,
    *,
    wait_timeout: int = 20000,
    log_label: str = "邮箱提交",
    log_failure: bool = True,
) -> bool:
    """Fill the OpenAI login email form and click Continue."""
    def _dom_submit() -> bool:
        try:
            result = page.evaluate(
                """(email) => {
                    const visible = (el) => {
                        if (!el) return false;
                        const style = window.getComputedStyle(el);
                        const rect = el.getBoundingClientRect();
                        return style.display !== 'none'
                            && style.visibility !== 'hidden'
                            && rect.width > 0
                            && rect.height > 0;
                    };
                    const textOf = (el) => [
                        el?.textContent || '',
                        el?.value || '',
                        el?.getAttribute?.('aria-label') || '',
                    ].join(' ').replace(/\\s+/g, ' ').trim();
                    const input = Array.from(document.querySelectorAll('input[type="email"], input[name="email"]'))
                        .find(visible);
                    if (!input) return { ok: false, error: 'missing-email-input' };
                    input.focus();
                    input.value = String(email || '');
                    input.dispatchEvent(new Event('input', { bubbles: true }));
                    input.dispatchEvent(new Event('change', { bubbles: true }));
                    const buttons = Array.from(document.querySelectorAll('button, [role="button"], input[type="submit"]'))
                        .filter(visible);
                    const submit = buttons.find((button) => String(button.type || '').toLowerCase() === 'submit')
                        || buttons.find((button) => /continue|next|submit|继续|下一步/i.test(textOf(button)));
                    if (!submit) return { ok: false, error: 'missing-submit' };
                    if (submit.disabled || submit.getAttribute('aria-disabled') === 'true') {
                        return { ok: false, error: 'submit-disabled', text: textOf(submit) };
                    }
                    submit.click();
                    return { ok: true, clicked: true, text: textOf(submit) };
                }""",
                email,
            )
            return bool(isinstance(result, dict) and result.get("ok"))
        except Exception as exc:
            if log_failure:
                _log(f"      [RT] 邮箱 DOM 提交失败: {str(exc)[:160]}")
            return False

    try:
        page.wait_for_selector(
            'input[type="email"], input[name="email"]',
            state="visible",
            timeout=wait_timeout,
        )
        for attempt in range(3):
            email_input = page.query_selector('input[type="email"]:visible') or \
                          page.query_selector('input[name="email"]:visible')
            if not email_input:
                time.sleep(0.5)
                continue
            try:
                email_input.click()
                time.sleep(0.3)
                email_input.fill(email)
            except Exception:
                if _dom_submit():
                    _log(f"      [RT] {log_label}")
                    time.sleep(3)
                    return True
                raise
            time.sleep(random.uniform(0.5, 1.2))
            for sel in ['button[type="submit"]', 'button:has-text("Continue")', '#btnNext']:
                b = page.query_selector(sel)
                if not b:
                    continue
                try:
                    if b.is_visible():
                        b.click()
                        _log(f"      [RT] {log_label}")
                        time.sleep(3)
                        return True
                except Exception as click_exc:
                    if _dom_submit():
                        _log(f"      [RT] {log_label}")
                        time.sleep(3)
                        return True
                    if attempt >= 2:
                        raise click_exc
            if _dom_submit():
                _log(f"      [RT] {log_label}")
                time.sleep(3)
                return True
            time.sleep(0.5)
        return False
    except Exception as e:
        if log_failure:
            _log(f"      [RT] 邮箱填写失败: {e}")
        return False


def _rt_is_add_email_page(page) -> bool:
    """Detect OpenAI's phone-login add-email binding page."""
    for sel in [
        'input[autocomplete="one-time-code"]:visible',
        'input[inputmode="numeric"]:visible',
        'input[maxlength="1"][inputmode="numeric"]',
    ]:
        try:
            item = page.query_selector(sel)
            if item and (not hasattr(item, "is_visible") or item.is_visible()):
                return False
        except Exception:
            continue
    url = (getattr(page, "url", "") or "").lower()
    if "/add-email" in url:
        return True
    try:
        text = page.inner_text("body", timeout=1000)
    except Exception:
        text = ""
    if re.search(r"check\s+your\s+inbox|six[-\s]*digit\s+code", text, re.I):
        return False
    return bool(re.search(r"email\s+required|add\s+(?:your\s+)?email|添加邮箱|绑定邮箱", text, re.I))


def _rt_has_add_email_registered_error(page) -> bool:
    """Detect the add-email rejection that means this mailbox is already taken."""
    try:
        text = page.inner_text("body", timeout=1000)
    except Exception:
        text = ""
    return bool(re.search(
        r"already\s+(?:associated|registered|used|exists|taken)|"
        r"email_already_in_use|already_in_use|"
        r"email\s+(?:is\s+)?already|"
        r"existing\s+account|"
        r"邮箱.*(?:已注册|已存在|被使用)|"
        r"账号.*已存在",
        text,
        re.I,
    ))


def _submit_rt_add_email(page, email: str, *, wait_timeout: int = 20000) -> bool:
    """Bind the account email after phone login so OAuth can continue."""
    if not (email or "").strip():
        _log("      [RT] add-email 页面缺少可绑定邮箱")
        return False
    return _submit_rt_email(
        page,
        email.strip(),
        wait_timeout=wait_timeout,
        log_label="绑定邮箱提交",
    )


def _rt_phone_digits(value: str) -> str:
    digits = re.sub(r"\D", "", value or "")
    if digits.startswith("00"):
        return digits[2:]
    return digits


_RT_KNOWN_DIAL_CODES = (
    "1246", "1264", "1268", "1284", "1340", "1345", "1441", "1473", "1649", "1664", "1670", "1671", "1684",
    "1721", "1758", "1767", "1784", "1809", "1829", "1849", "1868", "1869", "1876",
    "971", "962", "886", "880", "856", "855", "852", "853", "673", "672", "670", "599", "598", "597", "596",
    "595", "594", "593", "592", "591", "590", "509", "508", "507", "506", "505", "504", "503", "502", "501",
    "423", "421", "420", "389", "387", "386", "385", "383", "382", "381", "380", "379", "378", "377", "376",
    "375", "374", "373", "372", "371", "370", "359", "358", "357", "356", "355", "354", "353", "352", "351",
    "350", "299", "298", "297", "291", "290", "269", "268", "267", "266", "265", "264", "263", "262", "261",
    "260", "258", "257", "256", "255", "254", "253", "252", "251", "250", "249", "248", "247", "246", "245",
    "244", "243", "242", "241", "240", "239", "238", "237", "236", "235", "234", "233", "232", "231", "230",
    "229", "228", "227", "226", "225", "224", "223", "222", "221", "220", "218", "216", "213", "212", "211",
    "98", "95", "94", "93", "92", "91", "90", "89", "88", "86", "84", "82", "81", "66", "65", "64", "63",
    "62", "61", "60", "58", "57", "56", "55", "54", "53", "52", "51", "49", "48", "47", "46", "45", "44",
    "43", "41", "40", "39", "36", "34", "33", "32", "31", "30", "27", "20", "7", "1",
)


def _rt_resolve_dial_code_from_phone_number(phone_number: str) -> str:
    digits = _rt_phone_digits(phone_number)
    if not digits:
        return ""
    return next((code for code in _RT_KNOWN_DIAL_CODES if digits.startswith(code) and len(digits) > len(code)), "")


def _rt_dial_code_for_country(country_id: str, country_label: str) -> str:
    label = (country_label or "").lower()
    try:
        cid = int(float(str(country_id or "0")))
    except Exception:
        cid = 0
    # Reuse the HeroSMS/SMS-Activate ids recorded during phone signup when RT needs a phone login.
    extra_dial_codes = {
        151: "56",  # Chile
        6: "62",    # Indonesia
        73: "55",   # Brazil
        4: "63",    # Philippines
    }
    if cid in extra_dial_codes:
        return extra_dial_codes[cid]
    if "chile" in label or "智利" in label:
        return "56"
    if "indonesia" in label or "印度尼西亚" in label:
        return "62"
    if "brazil" in label or "巴西" in label:
        return "55"
    if "philipp" in label or "菲律宾" in label:
        return "63"
    if cid == 16 or "kingdom" in label or "england" in label or label in {"uk", "gb"}:
        return "44"
    if cid == 52 or "thai" in label:
        return "66"
    if cid == 187 or "united states" in label or label == "us":
        return "1"
    return ""


def _rt_national_phone_number(phone_number: str, dial_code: str) -> str:
    digits = _rt_phone_digits(phone_number)
    dial = _rt_phone_digits(dial_code)
    if dial and digits.startswith(dial):
        return digits[len(dial):] or digits
    return digits


def _rt_e164_phone_number(phone_number: str, dial_code: str) -> str:
    digits = _rt_phone_digits(phone_number)
    dial = _rt_phone_digits(dial_code)
    if not digits:
        return ""
    if dial and not digits.startswith(dial):
        digits = f"{dial}{digits.lstrip('0')}"
    return f"+{digits}"


def _rt_mask_phone(value: str) -> str:
    """Return a log-safe phone hint without exposing the full number."""
    digits = _rt_phone_digits(value)
    if len(digits) <= 7:
        return "***"
    # Keep four trailing digits so adjacent pool numbers do not collapse to
    # the same display value, e.g. 2164578054 vs 2166124854.
    return f"{digits[:3]}***{digits[-4:]}"


_USMS8_DEFAULT_API_TOKEN = "4CE04348066F1DC511DF73B68C1D"
_USMS8_DEFAULT_BASE_URL = "https://us.sms8.net"
_USMS8_DEFAULT_APP_ID = "912"
_USMS8_DEFAULT_APP_NAME = "ChatGPT-OpenAI"
_USMS8_DEFAULT_CATE_ID = "3"
_USMS8_DEFAULT_BUY_TYPE = 1
_USMS8_DEFAULT_BUY_NUM = 2
_USMS8_DEFAULT_EXPIRY = 1
_USMS8_DEFAULT_PREFIX = "1581"
_USMS8_RANDOM_PREFIX_MARKER = "*"
_RT_EMAIL_USMS8_STATE_KEY = "rt_email_usms8_reuse_state"
_RT_USMS8_SUSPENDED_PREFIXES: set[str] = set()


def _rt_raise_usms8_prefix_exhausted(message: str) -> None:
    """Abort the whole worker process once every configured usms8 prefix is unsafe."""
    text = str(message or "prefix 配置项已无可用前缀，停止本任务").strip()
    _log(f"      [RT-USMS8-PROTOCOL] usms8_prefix_exhausted: {text}")
    raise SystemExit("usms8_prefix_exhausted")


def _rt_raise_manual_phone_otp_exhausted(message: str) -> None:
    """Abort the whole worker process when the operator-provided phone pool is spent."""
    text = str(message or "手动接码池已无可用手机号，停止本任务").strip()
    _log(f"      [RT-MANUAL-PHONE] manual_phone_otp_exhausted: {text}")
    raise SystemExit("manual_phone_otp_exhausted")


def _rt_positive_int_value(value, default: int, *, minimum: int = 1) -> int:
    """Parse operator-tuned env values without letting a typo break RT flow."""
    try:
        parsed = int(float(str(value if value not in (None, "") else default)))
    except Exception:
        parsed = int(default)
    return max(int(minimum), parsed)


def _rt_usms8_random_prefix_enabled(value: str = "") -> bool:
    """Treat a literal '*' prefix as provider-random, meaning no prefix field is sent."""
    return str(value or "").strip() == _USMS8_RANDOM_PREFIX_MARKER


def _rt_usms8_prefix_values(value: str = "") -> list[int | None]:
    """Parse usms8 prefixes; '*' keeps a placeholder so buy/create omits prefix."""
    raw = str(value if value not in (None, "") else _USMS8_DEFAULT_PREFIX)
    if _rt_usms8_random_prefix_enabled(raw):
        return [None]
    prefixes: list[int] = []
    for part in raw.split(","):
        item = part.strip()
        if not item:
            continue
        try:
            prefixes.append(int(float(item)))
        except Exception:
            continue
    if not prefixes:
        prefixes.append(int(_USMS8_DEFAULT_PREFIX))
    return prefixes


class Usms8PhoneEntry:
    """A single usms8 phone API line used only for the email RT add-phone branch."""

    def __init__(
        self,
        *,
        phone: str,
        api_url: str = "",
        api_id: str = "",
        ordernum: str = "",
        app_id: str = "",
        country_label: str = "",
        seen_codes=None,
    ):
        self.phone = str(phone or "").strip()
        self.api_url = str(api_url or "").strip()
        self.api_id = str(api_id or "").strip()
        self.ordernum = str(ordernum or "").strip()
        self.app_id = str(app_id or "").strip()
        self.country_label = str(country_label or "").strip()
        self.seen_codes = {str(code).strip() for code in (seen_codes or set()) if str(code).strip()}


def _rt_usms8_success_reuse_limit() -> int:
    return max(0, _rt_env_int("USMS8_REUSE_SUCCESS_LIMIT", 3))


def _rt_usms8_success_count_from_state(raw: dict) -> int:
    try:
        return max(0, int(float(str((raw or {}).get("success_count") or 0))))
    except Exception:
        return 0


def _rt_usms8_entry_payload(entry: Usms8PhoneEntry) -> dict:
    """Serialize one usms8 phone entry into the DB-backed phone pool."""
    return {
        "phone": getattr(entry, "phone", ""),
        "api_url": getattr(entry, "api_url", ""),
        "api_id": getattr(entry, "api_id", ""),
        "ordernum": getattr(entry, "ordernum", ""),
        "app_id": getattr(entry, "app_id", ""),
        "country_label": getattr(entry, "country_label", ""),
        "seen_codes": sorted(getattr(entry, "seen_codes", set()) or []),
    }


def _rt_usms8_entry_slot(
    entry: Usms8PhoneEntry,
    *,
    success_count: int = 0,
    unusable: bool = False,
    unusable_reason: str = "",
) -> dict:
    """Build one persisted pool slot with explicit unusable state."""
    return {
        "entry": _rt_usms8_entry_payload(entry),
        "success_count": max(0, int(success_count or 0)),
        "unusable": bool(unusable),
        "unusable_reason": str(unusable_reason or "").strip(),
        "updated_at": time.time(),
    }


def _rt_usms8_entry_from_state(raw: dict) -> Usms8PhoneEntry | None:
    if not isinstance(raw, dict):
        return None
    data = raw.get("entry") if isinstance(raw.get("entry"), dict) else raw
    phone = str(data.get("phone") or "").strip()
    api_url = str(data.get("api_url") or "").strip()
    if not phone or not api_url:
        return None
    return Usms8PhoneEntry(
        phone=phone,
        api_url=api_url,
        api_id=str(data.get("api_id") or "").strip(),
        ordernum=str(data.get("ordernum") or "").strip(),
        app_id=str(data.get("app_id") or "").strip(),
        country_label=str(data.get("country_label") or "").strip(),
        seen_codes=data.get("seen_codes") or [],
    )


def _rt_usms8_pool_slots_from_state(raw: dict) -> list[dict]:
    """Read the DB-backed usms8 pool, accepting the old single-entry shape."""
    if not isinstance(raw, dict):
        return []
    raw_slots = raw.get("entries")
    if not isinstance(raw_slots, list):
        raw_slots = [raw] if raw.get("entry") else []
    slots: list[dict] = []
    for raw_slot in raw_slots:
        if not isinstance(raw_slot, dict):
            continue
        entry = _rt_usms8_entry_from_state(raw_slot)
        if not entry:
            continue
        slots.append(_rt_usms8_entry_slot(
            entry,
            success_count=_rt_usms8_success_count_from_state(raw_slot),
            unusable=bool(raw_slot.get("unusable") or raw_slot.get("exhausted")),
            unusable_reason=str(raw_slot.get("unusable_reason") or raw_slot.get("exhausted_reason") or "").strip(),
        ))
    return slots


def _rt_usms8_pool_state(slots: list[dict], *, active_index: int = 0) -> dict:
    """Persist the phone pool while mirroring the active slot for legacy readers/tests."""
    clean_slots = _rt_usms8_pool_slots_from_state({"entries": slots})
    if not clean_slots:
        return {"entries": [], "active_index": 0, "updated_at": time.time()}
    active_index = min(max(0, int(active_index or 0)), len(clean_slots) - 1)
    active = clean_slots[active_index]
    return {
        "entry": dict(active.get("entry") or {}),
        "success_count": _rt_usms8_success_count_from_state(active),
        "unusable": bool(active.get("unusable")),
        "unusable_reason": str(active.get("unusable_reason") or ""),
        "entries": clean_slots,
        "active_index": active_index,
        "updated_at": time.time(),
    }


def _rt_save_email_usms8_pool(slots: list[dict], *, active_index: int = 0) -> None:
    """Write the full usms8 phone pool into runtime_json in the project DB."""
    try:
        get_db().set_runtime_json(
            _RT_EMAIL_USMS8_STATE_KEY,
            _rt_usms8_pool_state(slots, active_index=active_index),
        )
    except Exception as exc:
        _log(f"      [RT-USMS8] 保存复用号码池失败: {str(exc)[:120]}")


def _rt_load_email_usms8_reuse_state() -> dict:
    try:
        state = get_db().get_runtime_json(_RT_EMAIL_USMS8_STATE_KEY, {}) or {}
    except Exception as exc:
        _log(f"      [RT-USMS8] 读取复用号码状态失败: {str(exc)[:120]}")
        return {}
    return state if isinstance(state, dict) else {}


def _rt_pool_slot_is_usable(slot: dict) -> bool:
    """Check whether a persisted usms8 slot can still be returned for add-phone."""
    if not isinstance(slot, dict) or slot.get("unusable"):
        return False
    entry = _rt_usms8_entry_from_state(slot)
    return bool(entry and _rt_usms8_success_count_from_state(slot) < _rt_usms8_success_reuse_limit())


def _rt_usms8_ordernum_time(ordernum: str) -> datetime | None:
    """Decode usms8 order numbers such as 260516231056... into local datetimes."""
    match = re.match(r"^(\d{2})(\d{2})(\d{2})(\d{2})(\d{2})(\d{2})", str(ordernum or "").strip())
    if not match:
        return None
    year, month, day, hour, minute, second = [int(part) for part in match.groups()]
    try:
        return datetime(2000 + year, month, day, hour, minute, second)
    except Exception:
        return None


def _rt_usms8_since_time(since_text: str) -> datetime | None:
    """Parse the operator-provided import cutoff timestamp."""
    text = str(since_text or "").strip()
    for fmt in ("%Y-%m-%d %H:%M:%S", "%Y/%m/%d %H:%M:%S"):
        try:
            return datetime.strptime(text, fmt)
        except Exception:
            continue
    return None


def _rt_append_email_usms8_entries_to_pool(
    entries: list[Usms8PhoneEntry],
    *,
    prefer_first_new: bool = False,
    reactivate_existing: bool = False,
) -> int:
    """Append imported usms8 numbers, optionally resetting confirmed-unused duplicates."""
    raw = _rt_load_email_usms8_reuse_state()
    slots = _rt_usms8_pool_slots_from_state(raw)
    seen_keys: dict[str, int] = {}
    for idx, slot in enumerate(slots):
        entry = _rt_usms8_entry_from_state(slot)
        if not entry:
            continue
        key = _rt_phone_digits(entry.phone) or getattr(entry, "api_url", "")
        if key:
            seen_keys[key] = idx

    first_new_index = -1
    first_changed_index = -1
    changed_keys: set[str] = set()
    imported = 0
    for entry in entries or []:
        if not entry:
            continue
        key = _rt_phone_digits(getattr(entry, "phone", "")) or getattr(entry, "api_url", "")
        if not key:
            continue
        if key in seen_keys:
            if reactivate_existing and key not in changed_keys:
                # Manual historical imports mean the operator has confirmed these
                # orders are unused, so reset stale unusable markers from old runs.
                idx = seen_keys[key]
                slots[idx] = _rt_usms8_entry_slot(entry, success_count=0)
                if first_changed_index < 0:
                    first_changed_index = idx
                changed_keys.add(key)
                imported += 1
            continue
        seen_keys[key] = len(slots)
        if first_new_index < 0:
            first_new_index = len(slots)
        slots.append(_rt_usms8_entry_slot(entry, success_count=0))
        imported += 1
    if not imported:
        return 0

    try:
        current_index = int(float(str(raw.get("active_index") or 0)))
    except Exception:
        current_index = 0
    if prefer_first_new and first_new_index >= 0:
        active_index = first_new_index
    elif 0 <= current_index < len(slots) and _rt_pool_slot_is_usable(slots[current_index]):
        active_index = current_index
    elif first_changed_index >= 0:
        active_index = first_changed_index
    elif first_new_index >= 0:
        active_index = first_new_index
    else:
        active_index = next((idx for idx, slot in enumerate(slots) if _rt_pool_slot_is_usable(slot)), 0)
    _rt_save_email_usms8_pool(slots, active_index=active_index)
    return imported


def _rt_reactivate_email_usms8_pool_orders_since(since_text: str) -> int:
    """Mark existing pool entries from the confirmed-unused usms8 order window usable again."""
    since_dt = _rt_usms8_since_time(since_text)
    if not since_dt:
        return 0
    raw = _rt_load_email_usms8_reuse_state()
    slots = _rt_usms8_pool_slots_from_state(raw)
    first_matching_index = -1
    first_changed_index = -1
    changed = 0
    for idx, slot in enumerate(slots):
        entry = _rt_usms8_entry_from_state(slot)
        order_dt = _rt_usms8_ordernum_time(getattr(entry, "ordernum", "") if entry else "")
        if not entry or not order_dt or order_dt < since_dt:
            continue
        if first_matching_index < 0:
            first_matching_index = idx
        if _rt_pool_slot_is_usable(slot) and _rt_usms8_success_count_from_state(slot) == 0:
            continue
        slots[idx] = _rt_usms8_entry_slot(entry, success_count=0)
        if first_changed_index < 0:
            first_changed_index = idx
        changed += 1
    try:
        current_index = int(float(str(raw.get("active_index") or 0)))
    except Exception:
        current_index = 0
    if changed or (first_matching_index >= 0 and current_index != first_matching_index):
        # A since-window import should resume from the earliest recovered order,
        # matching the operator's "from this time onward" usage order.
        active_index = first_matching_index if first_matching_index >= 0 else first_changed_index
        _rt_save_email_usms8_pool(slots, active_index=active_index)
    return changed


def _rt_import_email_usms8_orders_since_to_pool(
    service=None,
    since_text: str = "",
    *,
    max_pages: int = 20,
    page_size: int = 100,
) -> int:
    """Import existing usms8 orders into the email RT phone pool for sequential reuse."""
    if service is None:
        service = Usms8PhoneService(log_fn=lambda msg: _log(f"      [RT-USMS8] {msg}"))
    entries = service.load_order_entries_since(
        str(since_text or "").strip(),
        max_pages=max_pages,
        page_size=page_size,
    )
    imported = _rt_append_email_usms8_entries_to_pool(entries, reactivate_existing=True)
    reactivated = _rt_reactivate_email_usms8_pool_orders_since(since_text)
    imported += reactivated
    _log(f"      [RT-USMS8] 已导入 usms8 历史订单手机号 {imported}/{len(entries or [])} 个")
    return imported


def _rt_save_email_usms8_reuse_state(entry: Usms8PhoneEntry, *, success_count: int) -> None:
    """Backward-compatible helper: persist a one-number pool."""
    _rt_save_email_usms8_pool([
        _rt_usms8_entry_slot(entry, success_count=success_count),
    ])


def _rt_reset_email_usms8_reuse_state() -> None:
    """Clear the persisted email-RT usms8 number; tests and manual resets use this."""
    try:
        get_db().delete_runtime_key(_RT_EMAIL_USMS8_STATE_KEY)
    except Exception:
        pass


def _rt_usms8_prefix_text(value) -> str:
    """Normalize a configured usms8 prefix to digits for comparisons."""
    if str(value or "").strip() == _USMS8_RANDOM_PREFIX_MARKER:
        return _USMS8_RANDOM_PREFIX_MARKER
    return re.sub(r"\D+", "", str(value or "").strip())


def _rt_usms8_prefix_is_excluded(prefix, excluded_prefixes) -> bool:
    """Return whether a configured prefix has been suspended for this run."""
    prefix_text = _rt_usms8_prefix_text(prefix)
    if not prefix_text:
        return False
    for raw in excluded_prefixes or set():
        excluded = _rt_usms8_prefix_text(raw)
        if excluded and (prefix_text.startswith(excluded) or excluded.startswith(prefix_text)):
            return True
    return False


def _rt_usms8_phone_has_excluded_prefix(phone: str, excluded_prefixes) -> bool:
    """Check persisted numbers against suspended configured prefixes."""
    digits = _rt_phone_digits(phone)
    return any(
        excluded and digits.startswith(excluded)
        for excluded in (_rt_usms8_prefix_text(item) for item in (excluded_prefixes or set()))
    )


def _rt_usms8_config_prefix_for_phone(service, phone: str) -> str:
    """Pick the configured prefix that produced this phone, falling back to a provider hint."""
    if getattr(service, "random_prefix", False):
        return _USMS8_RANDOM_PREFIX_MARKER
    digits = _rt_phone_digits(phone)
    configured = sorted(
        {_rt_usms8_prefix_text(item) for item in getattr(service, "prefix_values", [])},
        key=len,
        reverse=True,
    )
    for prefix in configured:
        if prefix and digits.startswith(prefix):
            return prefix
    try:
        return _rt_usms8_prefix_text(service.prefix_hint(phone))
    except Exception:
        return digits[:4]


def _rt_usms8_available_config_prefixes(service, excluded_prefixes) -> list[str]:
    """Return remaining configured prefixes after runtime suspicious-behavior suspension."""
    if getattr(service, "random_prefix", False):
        return [] if _rt_usms8_prefix_is_excluded(_USMS8_RANDOM_PREFIX_MARKER, excluded_prefixes) else [
            _USMS8_RANDOM_PREFIX_MARKER
        ]
    raw_values = getattr(service, "prefix_values", None)
    if raw_values is None:
        return []
    return [
        _rt_usms8_prefix_text(item)
        for item in raw_values
        if _rt_usms8_prefix_text(item) and not _rt_usms8_prefix_is_excluded(item, excluded_prefixes)
    ]


def _rt_suspend_usms8_prefix_for_run(state: dict, service, prefix: str, reason: str) -> bool:
    """Remove a risky prefix from this task's effective usms8 prefix list."""
    prefix_text = _rt_usms8_prefix_text(prefix)
    if not prefix_text:
        return False
    _RT_USMS8_SUSPENDED_PREFIXES.add(prefix_text)
    state.setdefault("excluded_prefixes", set()).add(prefix_text)
    if getattr(service, "random_prefix", False):
        if hasattr(service, "prefix_values"):
            service.prefix_values = []
        _log(f"      [RT-USMS8] 随机前缀模式下屏蔽号码前缀={prefix_text}: {reason}")
        return True
    if hasattr(service, "prefix_values"):
        service.prefix_values = [
            value for value in getattr(service, "prefix_values", [])
            if not _rt_usms8_prefix_is_excluded(value, {prefix_text})
        ]
    if hasattr(service, "prefix"):
        service.prefix = ",".join(str(value) for value in getattr(service, "prefix_values", []))
    _log(f"      [RT-USMS8] 暂停 prefix={prefix_text}: {reason}")
    return True


def _rt_reset_usms8_suspicious_state(state: dict) -> None:
    """Clear consecutive suspicious-behavior counters after a non-suspicious outcome."""
    if not isinstance(state, dict):
        return
    state.pop("suspicious_prefix", None)
    state.pop("suspicious_failures", None)


def _rt_note_usms8_suspicious_failure(state: dict, service, entry: Usms8PhoneEntry) -> bool:
    """Count suspicious rejects and suspend the current configured prefix on the third hit."""
    if not isinstance(state, dict):
        return False
    prefix = _rt_usms8_config_prefix_for_phone(service, getattr(entry, "phone", ""))
    previous_prefix = str(state.get("suspicious_prefix") or "")
    count = int(state.get("suspicious_failures") or 0) + 1 if previous_prefix == prefix else 1
    state["suspicious_prefix"] = prefix
    state["suspicious_failures"] = count
    limit = max(1, _rt_env_int("USMS8_SUSPICIOUS_PREFIX_LIMIT", 3))
    _log(f"      [RT-USMS8] prefix={prefix or '-'} suspicious behavior 连续 {count}/{limit} 次")
    if count < limit:
        return False
    _rt_suspend_usms8_prefix_for_run(state, service, prefix, f"连续 {count} 次 suspicious behavior")
    _rt_reset_usms8_suspicious_state(state)
    return True


def _rt_acquire_reusable_email_usms8_entry(service, state: dict) -> Usms8PhoneEntry | None:
    """Return the next usable persisted usms8 phone before buying a new batch."""
    raw = _rt_load_email_usms8_reuse_state()
    slots = _rt_usms8_pool_slots_from_state(raw)
    limit = _rt_usms8_success_reuse_limit()
    excluded_prefixes = set(state.get("excluded_prefixes") or set())
    excluded_prefixes.update(_RT_USMS8_SUSPENDED_PREFIXES)
    state["excluded_prefixes"] = excluded_prefixes
    excluded_phones = state.setdefault("excluded_phones", set())
    changed = False

    for idx, slot in enumerate(slots):
        entry = _rt_usms8_entry_from_state(slot)
        if not entry:
            continue
        success_count = _rt_usms8_success_count_from_state(slot)
        phone_digits = _rt_phone_digits(entry.phone)
        if success_count >= limit and not slot.get("unusable"):
            slot["unusable"] = True
            slot["unusable_reason"] = f"success_count_reached_{limit}"
            slot["updated_at"] = time.time()
            changed = True
            _log(
                f"      [RT-USMS8] 手机号 {_rt_mask_phone(entry.phone)} "
                f"已成功接码 {success_count} 次，达到 {limit}，标记不可用"
            )
        if (
            slot.get("unusable")
            or phone_digits in excluded_phones
            or _rt_usms8_phone_has_excluded_prefix(entry.phone, excluded_prefixes)
        ):
            if phone_digits:
                # Persisted bad/exhausted numbers should never be returned by a later
                # buy/create response, even when the provider recycles old orders.
                excluded_phones.add(phone_digits)
            continue
        state["entry"] = entry
        state["reuse_success_count"] = success_count
        _rt_save_email_usms8_pool(slots, active_index=idx)
        _log(f"      [RT-USMS8] 复用手机号 {_rt_mask_phone(entry.phone)} 已成功接码 {success_count} 次")
        return entry

    if changed:
        _rt_save_email_usms8_pool(slots, active_index=max(0, len(slots) - 1))

    try:
        entries = service.acquire_phone_entries(
            exclude_prefixes=excluded_prefixes,
            exclude_phones=excluded_phones,
        )
    except TypeError:
        entries = service.acquire_phone_entries(exclude_prefixes=excluded_prefixes)
    except AttributeError:
        entry = service.acquire_phone(exclude_prefixes=excluded_prefixes)
        entries = [entry] if entry else []
    if not entries:
        return None
    new_slots = [_rt_usms8_entry_slot(entry, success_count=0) for entry in entries if entry]
    if not new_slots:
        return None
    slots.extend(new_slots)
    active_index = len(slots) - len(new_slots)
    entry = _rt_usms8_entry_from_state(slots[active_index])
    if entry:
        state["entry"] = entry
        state["reuse_success_count"] = 0
        _rt_save_email_usms8_pool(slots, active_index=active_index)
    return entry


def _rt_mark_email_usms8_code_success(entry: Usms8PhoneEntry, code: str) -> None:
    clean_code = str(code or "").strip()
    if not entry or not clean_code:
        return
    raw = _rt_load_email_usms8_reuse_state()
    slots = _rt_usms8_pool_slots_from_state(raw)
    target_digits = _rt_phone_digits(getattr(entry, "phone", ""))
    active_index = 0
    slot_found = False
    success_count = 0
    for idx, slot in enumerate(slots):
        saved = _rt_usms8_entry_from_state(slot)
        if saved and _rt_phone_digits(saved.phone) == target_digits:
            active_index = idx
            success_count = _rt_usms8_success_count_from_state(slot)
            slot_found = True
            break
    if not slot_found:
        slots.append(_rt_usms8_entry_slot(entry, success_count=0))
        active_index = len(slots) - 1
    success_count += 1
    entry.seen_codes.add(clean_code)
    slots[active_index] = _rt_usms8_entry_slot(
        entry,
        success_count=success_count,
        unusable=success_count >= _rt_usms8_success_reuse_limit(),
        unusable_reason=(
            f"success_count_reached_{_rt_usms8_success_reuse_limit()}"
            if success_count >= _rt_usms8_success_reuse_limit()
            else ""
        ),
    )
    _rt_save_email_usms8_pool(slots, active_index=active_index)
    _log(f"      [RT-USMS8] 手机号 {_rt_mask_phone(entry.phone)} 接码成功累计 {success_count} 次")


def _rt_discard_email_usms8_entry(state: dict, reason: str = "") -> None:
    """Stop reusing a usms8 number that OpenAI rejected before sending SMS."""
    if not isinstance(state, dict):
        return
    entry = state.get("entry")
    service = state.get("service")
    phone = getattr(entry, "phone", "")
    if phone:
        state.setdefault("excluded_phones", set()).add(_rt_phone_digits(phone))
    if phone:
        suffix = f": {reason}" if reason else ""
        _log(f"      [RT-USMS8] 丢弃手机号 {_rt_mask_phone(phone)}{suffix}")
    if entry:
        raw = _rt_load_email_usms8_reuse_state()
        slots = _rt_usms8_pool_slots_from_state(raw)
        target_digits = _rt_phone_digits(phone)
        marked = False
        for idx, slot in enumerate(slots):
            saved = _rt_usms8_entry_from_state(slot)
            if saved and _rt_phone_digits(saved.phone) == target_digits:
                # Keep exhausted/bad numbers in the DB with an explicit unusable marker.
                slot["unusable"] = True
                slot["unusable_reason"] = str(reason or "discarded").strip()
                slot["updated_at"] = time.time()
                _rt_save_email_usms8_pool(slots, active_index=idx)
                marked = True
                break
        if not marked:
            slots.append(_rt_usms8_entry_slot(
                entry,
                success_count=0,
                unusable=True,
                unusable_reason=str(reason or "discarded").strip(),
            ))
            _rt_save_email_usms8_pool(slots, active_index=len(slots) - 1)
    state.pop("entry", None)
    state.pop("reuse_success_count", None)


def _rt_is_phone_rate_limit_text(text: str) -> bool:
    """Match OpenAI's English/Chinese add-phone request-frequency errors."""
    value = str(text or "").lower()
    return bool(
        re.search(
            r"too many phone verification requests|too many .*phone.*requests|"
            r"phone verification requests.*try again later|手机.*请求.*过多|请求.*频繁",
            value,
            re.I,
        )
    )


def _rt_phone_rate_limit_sleep_seconds() -> int:
    """Return the cooldown used after OpenAI says phone requests are too frequent."""
    return _rt_positive_int_value(
        os.getenv("RT_PHONE_RATE_LIMIT_SLEEP_SECONDS") or os.getenv("PHONE_RATE_LIMIT_SLEEP_SECONDS"),
        180,
    )


def _rt_sleep_after_phone_rate_limit(prefix: str = "RT") -> None:
    """Pause before continuing so the next phone attempt does not immediately hit the same limit."""
    seconds = _rt_phone_rate_limit_sleep_seconds()
    if seconds <= 0:
        return
    _log(f"      [{prefix}] OpenAI 请求过多，休息 {seconds} 秒后继续")
    time.sleep(seconds)


def _rt_is_phone_suspicious_text(text: str) -> bool:
    """Match OpenAI's phone-cluster risk error; this number must not be reused."""
    value = str(text or "").lower()
    return bool(re.search(
        r"suspicious behavior from phone numbers similar to yours|"
        r"phone numbers similar to yours|"
        r"手机号.*异常|号码.*异常|手机号.*风险|号码.*风险",
        value,
        re.I,
    ))


def _rt_is_phone_already_in_use_text(text: str) -> bool:
    """Match OpenAI's terminal add-phone rejection for numbers already bound elsewhere."""
    value = str(text or "").lower()
    return bool(re.search(
        r"phone number already in use|number already in use|"
        r"手机号.*已.*使用|号码.*已.*使用|手机号.*已.*绑定|号码.*已.*绑定",
        value,
        re.I,
    ))


def _rt_is_phone_max_accounts_text(text: str) -> bool:
    """Match OpenAI's add-phone rejection when the number reached its account limit."""
    value = str(text or "").lower()
    return bool(re.search(
        r"already linked to the maximum number of accounts|maximum number of accounts|"
        r"手机号.*(?:绑定|账号).*上限|号码.*(?:绑定|账号).*上限|达到.*(?:绑定|账号).*上限",
        value,
        re.I,
    ))


def _rt_phone_terminal_failure_reason(reason: str) -> str:
    """Keep terminal phone failures specific so the pool does not hide OpenAI's real reason."""
    raw = str(reason or "").strip()
    clipped = raw[:180]
    if _rt_is_phone_max_accounts_text(raw):
        return f"OpenAI 提示手机号绑定数达到上限: {clipped}"
    if _rt_is_phone_already_in_use_text(raw):
        return f"OpenAI 提示手机号已被使用: {clipped}"
    return clipped or "OpenAI 提示手机号不可用"


def _rt_mark_usms8_phone_rate_limited(state: dict, *, prefix: str = "RT-USMS8") -> bool:
    """Mark the current usms8 number unusable when OpenAI rate-limits that phone."""
    if not isinstance(state, dict):
        return False
    entry = state.get("entry")
    phone = getattr(entry, "phone", "")
    if not phone:
        _log(f"      [{prefix}] OpenAI 请求过多，但没有当前 usms8 手机号上下文")
        _rt_sleep_after_phone_rate_limit(prefix)
        return False
    _log(f"      [{prefix}] 手机号 {_rt_mask_phone(phone)} OpenAI 请求过多，切换下一个手机号")
    _rt_sleep_after_phone_rate_limit(prefix)
    _rt_discard_email_usms8_entry(state, "OpenAI 请求过多")
    state.pop("phone_rate_limit_failures", None)
    return True


def _rt_retry_same_usms8_phone_after_rate_limit(page, state: dict, *, proxy_url: str = "") -> bool:
    """Browser add-phone rate-limit handler: switch away from the rejected usms8 number."""
    if not _rt_mark_usms8_phone_rate_limited(state, prefix="RT-USMS8"):
        return False
    # The current page is still on add-phone; submit the next persisted number,
    # or let the normal acquisition path buy a fresh batch if the pool is empty.
    return _rt_submit_email_add_phone_with_usms8(page, state, proxy_url=proxy_url)


def _rt_extract_sms_codes_from_payload(payload, _depth: int = 0) -> list[str]:
    """Extract all plausible 4-8 digit SMS codes from varied provider response shapes."""
    if payload is None:
        return []
    if isinstance(payload, dict):
        codes: list[str] = []
        for key in ("data", "record", "sms", "message", "result"):
            codes.extend(_rt_extract_sms_codes_from_payload(payload.get(key), _depth + 1))
        for key in ("sms_code", "verify_code", "verification_code", "otp", "code", "content", "text", "msg"):
            value = payload.get(key)
            # The top-level usms8 `code` is a status flag, while nested
            # `data.code` may be the actual numeric OTP.
            if key == "code" and _depth == 0 and isinstance(value, (int, float)):
                continue
            codes.extend(_rt_extract_sms_codes_from_payload(value, _depth + 1))
        return list(dict.fromkeys(code for code in codes if code))
    if isinstance(payload, (list, tuple)):
        codes: list[str] = []
        for item in payload:
            codes.extend(_rt_extract_sms_codes_from_payload(item, _depth + 1))
        return list(dict.fromkeys(code for code in codes if code))
    return re.findall(r"(?<!\d)(\d{4,8})(?!\d)", str(payload or ""))


def _rt_extract_sms_code_from_payload(payload, _depth: int = 0) -> str:
    """Extract the first 4-8 digit SMS code from the provider payload."""
    codes = _rt_extract_sms_codes_from_payload(payload, _depth=_depth)
    return codes[0] if codes else ""


def _rt_find_nested_text(payload, *keys: str) -> str:
    """Find the first non-empty string under any of the given keys."""
    if isinstance(payload, dict):
        for key in keys:
            value = str(payload.get(key) or "").strip()
            if value:
                return value
        for value in payload.values():
            found = _rt_find_nested_text(value, *keys)
            if found:
                return found
    if isinstance(payload, (list, tuple)):
        for item in payload:
            found = _rt_find_nested_text(item, *keys)
            if found:
                return found
    return ""


def _rt_is_usms8_temporary_access_limit_text(text: str) -> bool:
    """Detect usms8's throttling text that can still mean buy/create created an order."""
    value = str(text or "").lower()
    return bool(
        "请求过于频繁" in value
        or "当前用户访问已被临时限制" in value
        or "temporarily limited" in value
        or "too frequent" in value
    )


def _rt_usms8_country_label_for_cate(cate_id: str) -> str:
    """Map usms8 project category ids to labels OpenAI's phone selector can match."""
    try:
        cid = int(float(str(cate_id or "0")))
    except Exception:
        cid = 0
    return {
        2: "United States",
        3: "Canada",
        4: "Hong Kong",
        5: "United States",
        6: "United Kingdom",
        7: "Indonesia",
    }.get(cid, "")


class Usms8ApiError(RuntimeError):
    """RuntimeError carrying a non-success usms8 JSON body for recovery paths."""

    def __init__(self, path: str, body: dict):
        self.path = str(path or "")
        self.body = body if isinstance(body, dict) else {}
        msg = self.body.get("msg") or self.body.get("message") or self.body
        super().__init__(f"usms8 {self.path} 失败: {msg}")


class Usms8PhoneService:
    """Minimal usms8 client for buying a ChatGPT number and polling its SMS record."""

    def __init__(
        self,
        *,
        api_token: str = "",
        app_id: str = "",
        cate_id: str = "",
        app_name: str = "",
        buy_type: int | str = "",
        num: int | str = "",
        expiry: int | str = "",
        prefix: str = "",
        base_url: str = "",
        session=None,
        log_fn=None,
        sleep_fn=None,
        time_fn=None,
        max_attempts: int | None = None,
        poll_interval_seconds: int | None = None,
        otp_timeout_seconds: int | None = None,
    ):
        self.api_token = (
            str(api_token or "").strip()
            or os.getenv("USMS8_API_TOKEN", "").strip()
            or os.getenv("SMS8_API_TOKEN", "").strip()
            or _USMS8_DEFAULT_API_TOKEN
        )
        self.app_id = str(app_id or os.getenv("USMS8_APP_ID", "") or _USMS8_DEFAULT_APP_ID).strip()
        self.cate_id = str(cate_id or os.getenv("USMS8_CATE_ID", "") or _USMS8_DEFAULT_CATE_ID).strip()
        self.app_name = str(app_name or os.getenv("USMS8_APP_NAME", "") or _USMS8_DEFAULT_APP_NAME).strip()
        # These map directly to the usms8 buy/create API fields circled in the operator docs.
        self.buy_type = _rt_positive_int_value(
            buy_type or os.getenv("USMS8_TYPE") or os.getenv("USMS8_BUY_TYPE"),
            _USMS8_DEFAULT_BUY_TYPE,
        )
        self.num = _rt_positive_int_value(
            num or os.getenv("USMS8_NUM") or os.getenv("USMS8_BUY_NUM"),
            _USMS8_DEFAULT_BUY_NUM,
        )
        self.expiry = _rt_positive_int_value(
            expiry or os.getenv("USMS8_EXPIRY") or os.getenv("USMS8_BUY_EXPIRY"),
            _USMS8_DEFAULT_EXPIRY,
        )
        self.prefix = str(prefix or os.getenv("USMS8_PREFIX", "") or _USMS8_DEFAULT_PREFIX).strip()
        self.random_prefix = _rt_usms8_random_prefix_enabled(self.prefix)
        self.prefix_values = _rt_usms8_prefix_values(self.prefix)
        self.base_url = str(base_url or os.getenv("USMS8_BASE_URL", "") or _USMS8_DEFAULT_BASE_URL).strip().rstrip("/")
        self.session = session or requests.Session()
        self.log_fn = log_fn or (lambda _msg: None)
        self.sleep_fn = sleep_fn or time.sleep
        self.time_fn = time_fn or time.time
        self.max_attempts = _rt_positive_int_value(max_attempts or os.getenv("USMS8_MAX_ATTEMPTS"), 3)
        self.poll_interval_seconds = _rt_positive_int_value(
            poll_interval_seconds or os.getenv("USMS8_POLL_INTERVAL"),
            5,
        )
        self.otp_timeout_seconds = _rt_positive_int_value(
            otp_timeout_seconds or os.getenv("USMS8_OTP_TIMEOUT"),
            180,
            minimum=10,
        )
        self._resolved_app_id = ""

    @property
    def enabled(self) -> bool:
        return bool(self.api_token)

    def prefix_hint(self, phone: str) -> str:
        return _rt_phone_digits(phone)[:7]

    def _headers(self) -> dict:
        return {"Authorization": self.api_token, "Accept": "application/json"}

    def _api_url(self, path: str) -> str:
        return f"{self.base_url}/api/v1/{path.lstrip('/')}"

    def _post_json(self, path: str, payload: dict) -> dict:
        url = self._api_url(path)
        response = self.session.post(url, json=payload, headers=self._headers(), timeout=30)
        if response.status_code != 200:
            raise RuntimeError(f"usms8 {path} HTTP {response.status_code}: {str(response.text or '')[:180]}")
        try:
            body = response.json()
        except Exception as exc:
            raise RuntimeError(f"usms8 {path} 返回非 JSON: {str(response.text or '')[:180]}") from exc
        if str(body.get("code")) not in {"1", "True", "true"}:
            raise Usms8ApiError(path, body)
        data = body.get("data")
        return data if isinstance(data, dict) else {"value": data}

    def _resolve_app_id(self) -> str:
        if self.app_id:
            return self.app_id
        if self._resolved_app_id:
            return self._resolved_app_id

        payload = {"cate_id": int(float(self.cate_id)), "name": self.app_name} if self.cate_id else {"name": self.app_name}
        data = self._post_json("app/list", payload)
        apps = data.get("list") or []
        exact = [
            app for app in apps
            if str(app.get("name") or "").strip().lower() == self.app_name.lower()
            and int(float(str(app.get("num") or "0"))) > 0
        ]
        candidates = exact or [
            app for app in apps
            if self.app_name.lower() in str(app.get("name") or "").lower()
            and int(float(str(app.get("num") or "0"))) > 0
        ]
        if not candidates:
            raise RuntimeError(f"usms8 未找到可用项目: cate_id={self.cate_id} name={self.app_name}")
        self._resolved_app_id = str(candidates[0].get("id") or "").strip()
        if not self._resolved_app_id:
            raise RuntimeError("usms8 项目返回空 id")
        self.log_fn(f"usms8 项目: id={self._resolved_app_id} cate={self.cate_id} name={self.app_name}")
        return self._resolved_app_id

    def _entries_from_payload(self, payload: dict, *, ordernum: str = "") -> list[Usms8PhoneEntry]:
        raw_items = []
        if isinstance(payload.get("list"), list):
            raw_items.extend(payload.get("list") or [])
        data = payload.get("data")
        if isinstance(data, dict):
            raw_items.append(data)
        if payload.get("tel") or payload.get("phone"):
            raw_items.append(payload)

        url_list = payload.get("url_list") or []
        fallback_host = str((url_list[0] if url_list else "") or "https://api.sms8.net").rstrip("/")
        entries = []
        for item in raw_items:
            if not isinstance(item, dict):
                continue
            phone = str(item.get("tel") or item.get("phone") or item.get("number") or "").strip()
            token = str(item.get("token") or "").strip()
            api_url = str(item.get("api") or "").strip()
            if not api_url and token:
                api_url = f"{fallback_host}/api/record?token={urllib.parse.quote(token)}"
            if not phone:
                continue
            entries.append(Usms8PhoneEntry(
                phone=phone,
                api_url=api_url,
                api_id=str(item.get("id") or item.get("api_id") or "").strip(),
                ordernum=ordernum,
                app_id=str(item.get("app_id") or self._resolved_app_id or self.app_id or "").strip(),
                country_label=_rt_usms8_country_label_for_cate(str(item.get("cate_id") or self.cate_id)),
            ))
        return entries

    def _list_orders(self, *, page: int = 1, page_size: int = 100) -> tuple[list[dict], int]:
        """Read the usms8 dashboard order list through the API used by the web UI."""
        data = self._post_json("order/list", {
            "page": max(1, int(page or 1)),
            "limit": max(1, int(page_size or 100)),
            "yearly": 0,
        })
        raw_orders = data.get("list") if isinstance(data.get("list"), list) else []
        orders = [order for order in raw_orders if isinstance(order, dict)]
        try:
            total = int(float(str(data.get("total") or len(orders))))
        except Exception:
            total = len(orders)
        return orders, max(0, total)

    def _order_time(self, order: dict) -> datetime | None:
        """Parse usms8 order timestamps so imported orders can be used oldest first."""
        text = str((order or {}).get("create_time") or (order or {}).get("created_at") or "").strip()
        return _rt_usms8_since_time(text)

    def _order_matches_current_config(self, order: dict) -> bool:
        """Keep recovery scoped to the configured ChatGPT project/operator."""
        if not isinstance(order, dict):
            return False
        target_app_id = str(self._resolved_app_id or self.app_id or "").strip()
        order_app_id = str(order.get("app_id") or "").strip()
        if target_app_id and order_app_id and order_app_id != target_app_id:
            return False
        target_cate_id = str(self.cate_id or "").strip()
        order_cate_id = str(order.get("cate_id") or "").strip()
        if target_cate_id and order_cate_id and order_cate_id != target_cate_id:
            return False
        return True

    def _entries_for_orders(
        self,
        orders: list[dict],
        *,
        pause_between_orders: float = 0.0,
    ) -> list[Usms8PhoneEntry]:
        """Expand order rows into per-phone entries, skipping unreadable rows."""
        entries: list[Usms8PhoneEntry] = []
        seen_orders: set[str] = set()
        for idx, order in enumerate(orders):
            if idx > 0 and pause_between_orders > 0:
                self.sleep_fn(float(pause_between_orders))
            ordernum = _rt_find_nested_text(order, "ordernum", "order_num", "orderNo", "order_no")
            if not ordernum or ordernum in seen_orders:
                continue
            seen_orders.add(ordernum)
            for attempt in range(1, 4):
                try:
                    entries.extend(self._load_order_entries(ordernum))
                    break
                except Usms8ApiError as exc:
                    if _rt_is_usms8_temporary_access_limit_text(str(exc)) and attempt < 3:
                        # order/api shares the same throttling as buy/create; slow down
                        # instead of hammering the provider into more empty recoveries.
                        wait_seconds = min(10.0, 2.0 * attempt)
                        self.log_fn(f"usms8 读取历史订单 {ordernum} 被限流，等待 {wait_seconds:g}s 后重试")
                        self.sleep_fn(wait_seconds)
                        continue
                    self.log_fn(f"usms8 读取历史订单 {ordernum} 失败: {str(exc)[:120]}")
                    break
                except Exception as exc:
                    self.log_fn(f"usms8 读取历史订单 {ordernum} 失败: {str(exc)[:120]}")
                    break
        return entries

    def _load_order_entries(self, ordernum: str) -> list[Usms8PhoneEntry]:
        data = self._post_json("order/api", {"ordernum": ordernum})
        return self._entries_from_payload(data, ordernum=ordernum)

    def load_recent_order_entries(self, *, max_orders: int = 5, page_size: int = 20) -> list[Usms8PhoneEntry]:
        """Recover the newest matching orders after buy/create reports a throttled request."""
        orders, _total = self._list_orders(page=1, page_size=max(max_orders, page_size))
        matched = [order for order in orders if self._order_matches_current_config(order)]
        return self._entries_for_orders(matched[:max(1, int(max_orders or 1))])

    def load_order_entries_since(
        self,
        since_text: str,
        *,
        max_pages: int = 20,
        page_size: int = 100,
    ) -> list[Usms8PhoneEntry]:
        """Load all matching usms8 order numbers created at or after a timestamp."""
        since_dt = _rt_usms8_since_time(since_text)
        try:
            pause_between_orders = max(0.0, float(os.getenv("USMS8_ORDER_IMPORT_INTERVAL", "1.0")))
        except Exception:
            pause_between_orders = 1.0
        collected: list[dict] = []
        for page in range(1, max(1, int(max_pages or 1)) + 1):
            orders, total = self._list_orders(page=page, page_size=page_size)
            if not orders:
                break
            page_times = []
            for order in orders:
                created_at = self._order_time(order)
                if created_at:
                    page_times.append(created_at)
                if since_dt and (not created_at or created_at < since_dt):
                    continue
                if self._order_matches_current_config(order):
                    collected.append(order)
            if since_dt and page_times and min(page_times) < since_dt:
                break
            if total and page * page_size >= total:
                break
        collected.sort(key=lambda order: (
            self._order_time(order) or datetime.max,
            str(order.get("id") or ""),
            str(order.get("ordernum") or ""),
        ))
        return self._entries_for_orders(collected, pause_between_orders=pause_between_orders)

    def _recover_entries_after_limited_buy(self, error: Usms8ApiError) -> list[Usms8PhoneEntry]:
        """Treat usms8 temporary-limit buy/create as possibly successful and recover orders."""
        body = getattr(error, "body", {}) if isinstance(error, Usms8ApiError) else {}
        data = body.get("data") if isinstance(body.get("data"), dict) else body
        ordernum = _rt_find_nested_text(data, "ordernum", "order_num", "orderNo", "order_no")
        if ordernum:
            entries = self._load_order_entries(ordernum)
            if entries:
                return entries
        return self.load_recent_order_entries(max_orders=max(5, self.num), page_size=max(20, self.num))

    def acquire_phone_entries(self, *, exclude_prefixes=None, exclude_phones=None) -> list[Usms8PhoneEntry]:
        """Buy one usms8 order and return every usable number from that batch."""
        if not self.enabled:
            return []
        excluded = {str(prefix or "").strip() for prefix in (exclude_prefixes or set()) if str(prefix or "").strip()}
        excluded_digits = {
            _rt_phone_digits(phone)
            for phone in (exclude_phones or set())
            if _rt_phone_digits(phone)
        }
        app_id = int(float(self._resolve_app_id()))
        last_error = ""
        for attempt in range(1, self.max_attempts + 1):
            available_prefixes = [
                prefix_value for prefix_value in self.prefix_values
                if not _rt_usms8_prefix_is_excluded(
                    _USMS8_RANDOM_PREFIX_MARKER if prefix_value is None else prefix_value,
                    excluded,
                )
            ]
            if not available_prefixes:
                self.log_fn("usms8 prefix 配置项已无可用前缀，停止购号")
                return []
            for prefix_value in available_prefixes:
                # usms8 buy/create accepts one prefix per request; comma config
                # means trying each configured prefix. '*' means random, so omit prefix.
                payload = {
                    "app_id": app_id,
                    "type": self.buy_type,
                    "num": self.num,
                    "expiry": self.expiry,
                }
                if prefix_value is not None:
                    payload["prefix"] = prefix_value
                prefix_label = _USMS8_RANDOM_PREFIX_MARKER if prefix_value is None else prefix_value
                try:
                    data = self._post_json("buy/create", payload)
                    ordernum = _rt_find_nested_text(data, "ordernum", "order_num", "orderNo", "order_no")
                    entries = self._entries_from_payload(data, ordernum=ordernum)
                    if not entries and ordernum:
                        entries = self._load_order_entries(ordernum)
                except Usms8ApiError as exc:
                    last_error = str(exc)
                    if _rt_is_usms8_temporary_access_limit_text(last_error):
                        try:
                            entries = self._recover_entries_after_limited_buy(exc)
                        except Exception as recover_exc:
                            raise RuntimeError(
                                "usms8 buy/create 返回临时限制，可能已下单；"
                                f"但从订单列表恢复失败: {str(recover_exc)[:160]}"
                            ) from recover_exc
                        if not entries:
                            raise RuntimeError(
                                "usms8 buy/create 返回临时限制，可能已下单；"
                                "订单列表未找到可用手机号，已停止继续下单"
                            )
                        self.log_fn(
                            f"usms8 buy/create 返回临时限制，已从订单列表恢复 {len(entries)} 个手机号"
                        )
                    else:
                        self.log_fn(
                            f"usms8 购号失败 {attempt}/{self.max_attempts} prefix={prefix_label}: {last_error[:160]}"
                        )
                        continue
                except Exception as exc:
                    last_error = str(exc)
                    self.log_fn(
                        f"usms8 购号失败 {attempt}/{self.max_attempts} prefix={prefix_label}: {last_error[:160]}"
                    )
                    continue
                usable = []
                for entry in entries:
                    if _rt_usms8_phone_has_excluded_prefix(entry.phone, excluded):
                        continue
                    if _rt_phone_digits(entry.phone) in excluded_digits:
                        continue
                    usable.append(entry)
                if usable:
                    # Some provider responses can include more rows than the requested
                    # num; respect the operator setting before persisting the batch.
                    usable = usable[:self.num]
                    self.log_fn(
                        f"usms8 已购买手机号批次 num={self.num} count={len(usable)} "
                        f"first={_rt_mask_phone(usable[0].phone)} order={usable[0].ordernum or '-'}"
                    )
                    return usable
                last_error = f"usms8 订单未返回可用手机号 prefix={prefix_label}"
        raise RuntimeError(last_error or "usms8 获取手机号失败")

    def acquire_phone(self, *, exclude_prefixes=None, exclude_phones=None) -> Usms8PhoneEntry | None:
        """Backward-compatible single-number wrapper around the batch buyer."""
        entries = self.acquire_phone_entries(exclude_prefixes=exclude_prefixes, exclude_phones=exclude_phones)
        return entries[0] if entries else None

    def wait_for_code(self, entry: Usms8PhoneEntry, *, timeout: int | None = None, ignored_codes=None) -> str:
        """Poll the per-number record API until a new SMS code appears or times out."""
        if not entry or not entry.api_url:
            return ""
        ignored = {str(code).strip() for code in (ignored_codes or set()) if str(code).strip()}
        deadline = self.time_fn() + max(1, int(timeout or self.otp_timeout_seconds))
        while True:
            try:
                response = self.session.get(entry.api_url, headers={"Accept": "application/json"}, timeout=30)
                payload = response.json()
            except Exception as exc:
                self.log_fn(f"usms8 轮询短信异常: {str(exc)[:120]}")
                payload = {}
            code = _rt_extract_sms_code_from_payload(payload)
            if code and code not in ignored and code not in entry.seen_codes:
                entry.seen_codes.add(code)
                self.log_fn(f"usms8 收到手机号验证码 len={len(code)}")
                return code
            if self.time_fn() >= deadline:
                self.log_fn("usms8 等手机验证码超时")
                return ""
            self.sleep_fn(min(self.poll_interval_seconds, max(0.0, deadline - self.time_fn())))


def _rt_submit_email_add_phone_with_usms8(page, state: dict, *, proxy_url: str = "") -> bool:
    """For email RT only: buy a fresh usms8 number, submit it to OpenAI add-phone."""
    if not isinstance(state, dict):
        state = {}
    service = state.get("service")
    if service is None:
        try:
            service = Usms8PhoneService(log_fn=lambda msg: _log(f"      [RT-USMS8] {msg}"))
        except Exception as exc:
            _log(f"      [RT-USMS8] 初始化失败: {str(exc)[:160]}")
            return False
        state["service"] = service
    if not getattr(service, "enabled", False):
        _log("      [RT-USMS8] 未配置 usms8 token，无法完成邮箱 RT add-phone")
        return False

    entry = state.get("entry")
    if entry is None:
        try:
            entry = _rt_acquire_reusable_email_usms8_entry(service, state)
        except Exception as exc:
            _log(f"      [RT-USMS8] 获取手机号失败: {str(exc)[:160]}")
            return False
        if not entry:
            _log("      [RT-USMS8] 平台无可用手机号")
            return False
        state["entry"] = entry

    country_label = getattr(entry, "country_label", "") or _rt_usms8_country_label_for_cate(getattr(service, "cate_id", ""))
    ok = _submit_rt_phone(
        page,
        getattr(entry, "phone", ""),
        country_label=country_label,
        log_label="usms8 手机号提交",
    )
    if not ok:
        # The current phone failed before an accepted SMS challenge; keep the
        # rest of the purchased batch and mark only this slot unusable in DB.
        _rt_discard_email_usms8_entry(state, "手机号提交失败")
    return bool(ok)


def _rt_fetch_usms8_phone_otp(state: dict, *, ignored_codes=None, mark_success: bool = True) -> str:
    """Poll the usms8 entry; protocol mode can delay success marking until OpenAI accepts it."""
    if not isinstance(state, dict):
        return ""
    service = state.get("service")
    entry = state.get("entry")
    if not service or not entry:
        return ""
    try:
        code = service.wait_for_code(entry, ignored_codes=ignored_codes)
    except TypeError:
        code = service.wait_for_code(entry)
    except Exception as exc:
        _log(f"      [RT-USMS8] 取手机验证码异常: {str(exc)[:160]}")
        return ""
    if code and mark_success:
        _rt_mark_email_usms8_code_success(entry, code)
    return code or ""


def _rt_manual_phone_success_reuse_limit() -> int:
    """Manual numbers are operator-provided and intentionally capped at three accepted OTPs."""
    return max(1, _rt_env_int("MANUAL_PHONE_OTP_REUSE_SUCCESS_LIMIT", manual_phone_otp.REUSE_SUCCESS_LIMIT))


def _rt_load_manual_phone_otp_state() -> dict:
    """Read the manual phone pool from its own runtime_meta key, isolated from usms8."""
    try:
        state = get_db().get_runtime_json(manual_phone_otp.RUNTIME_KEY, {}) or {}
    except Exception as exc:
        _log(f"      [RT-MANUAL-PHONE] 读取手动接码池失败: {str(exc)[:120]}")
        state = {}
    if isinstance(state, dict) and manual_phone_otp.has_entries(state):
        return state
    snapshot = _rt_load_manual_phone_otp_snapshot_state()
    return snapshot if snapshot else (state if isinstance(state, dict) else {})


def _rt_load_manual_phone_otp_snapshot_state() -> dict:
    """Recover the runner-provided manual pool snapshot when a child sees an empty DB."""
    raw = {}
    snapshot_path = str(os.getenv("MANUAL_PHONE_OTP_POOL_PATH") or "").strip()
    if snapshot_path:
        try:
            with open(snapshot_path, "r", encoding="utf-8") as fh:
                raw = json.load(fh)
        except Exception as exc:
            _log(f"      [RT-MANUAL-PHONE] 读取手动接码池快照失败: {str(exc)[:120]}")
    if not raw:
        snapshot_json = str(os.getenv("MANUAL_PHONE_OTP_POOL_JSON") or "").strip()
        if snapshot_json:
            try:
                raw = json.loads(snapshot_json)
            except Exception as exc:
                _log(f"      [RT-MANUAL-PHONE] 解析手动接码池快照失败: {str(exc)[:120]}")
    entries = manual_phone_otp.pool_entries_from_state(raw if isinstance(raw, dict) else {})
    if not entries:
        return {}
    try:
        active_index = int((raw or {}).get("active_index") or 0)
    except Exception:
        active_index = 0
    state = manual_phone_otp.pool_state(entries, active_index=active_index)
    try:
        get_db().set_runtime_json(manual_phone_otp.RUNTIME_KEY, state)
    except Exception as exc:
        _log(f"      [RT-MANUAL-PHONE] 写入手动接码池快照失败: {str(exc)[:120]}")
    _log(f"      [RT-MANUAL-PHONE] 从启动快照恢复手动接码池 entries={len(entries)}")
    return state


def _rt_manual_phone_pool_configured(state: dict | None = None) -> bool:
    """A configured manual pool is authoritative, even after all rows are exhausted."""
    if _rt_no_phone_only_enabled():
        return False
    if manual_phone_otp.has_entries(state if state is not None else _rt_load_manual_phone_otp_state()):
        return True
    return _rt_env_flag("MANUAL_PHONE_OTP_ENABLED", "0")


def _rt_write_manual_phone_otp_snapshot_state(state: dict) -> None:
    """Keep the runner snapshot aligned with DB updates made inside child processes."""
    snapshot_path = str(os.getenv("MANUAL_PHONE_OTP_POOL_PATH") or "").strip()
    if not snapshot_path or not isinstance(state, dict):
        return
    try:
        folder = os.path.dirname(os.path.abspath(snapshot_path))
        if folder:
            os.makedirs(folder, exist_ok=True)
        tmp_path = f"{snapshot_path}.tmp"
        with open(tmp_path, "w", encoding="utf-8") as fh:
            json.dump(state, fh, ensure_ascii=False, separators=(",", ":"))
        os.replace(tmp_path, snapshot_path)
    except Exception as exc:
        _log(f"      [RT-MANUAL-PHONE] 同步手动接码池快照失败: {str(exc)[:120]}")


def _rt_save_manual_phone_otp_pool(entries: list[dict], *, active_index: int = 0) -> None:
    """Persist manual pool state without touching the usms8 phone reuse key."""
    state = manual_phone_otp.pool_state(entries, active_index=active_index)
    try:
        get_db().set_runtime_json(manual_phone_otp.RUNTIME_KEY, state)
    except Exception as exc:
        _log(f"      [RT-MANUAL-PHONE] 保存手动接码池失败: {str(exc)[:120]}")
    _rt_write_manual_phone_otp_snapshot_state(state)


def _rt_manual_phone_entry_key(entry: dict) -> tuple[str, str]:
    """Use phone plus URL so a provider URL change can still be tracked explicitly."""
    if not isinstance(entry, dict):
        return ("", "")
    return (_rt_phone_digits(entry.get("phone", "")), str(entry.get("sms_url") or "").strip())


def _rt_manual_phone_skip_key(entry: dict) -> str:
    """Use a stable string key for per-task manual-phone skip bookkeeping."""
    phone, sms_url = _rt_manual_phone_entry_key(entry)
    if not phone:
        return ""
    return f"{phone}\n{sms_url}"


def _rt_manual_phone_entry_is_usable(entry: dict) -> bool:
    """Return whether a manual phone can still be selected for another add-phone attempt."""
    if not isinstance(entry, dict) or entry.get("unusable"):
        return False
    try:
        success_count = int(float(str(entry.get("success_count") or 0)))
    except Exception:
        success_count = 0
    return success_count < _rt_manual_phone_success_reuse_limit()


def _rt_refresh_manual_phone_otp_entry(entry: dict) -> dict:
    """Merge the active manual phone with its persisted DB row before reuse."""
    if not isinstance(entry, dict):
        return {}
    target_key = _rt_manual_phone_entry_key(entry)
    if not target_key[0]:
        return entry
    raw = _rt_load_manual_phone_otp_state()
    for saved in manual_phone_otp.pool_entries_from_state(raw):
        if _rt_manual_phone_entry_key(saved) == target_key:
            entry.update(saved)
            return entry
    return entry


def _rt_acquire_manual_phone_otp_entry(state: dict) -> dict | None:
    """Select the next usable manual phone, honoring active_index and per-task skips."""
    raw = _rt_load_manual_phone_otp_state()
    entries = manual_phone_otp.pool_entries_from_state(raw)
    if not entries:
        return None
    limit = _rt_manual_phone_success_reuse_limit()
    try:
        start_index = int((raw or {}).get("active_index") or 0)
    except Exception:
        start_index = 0
    start_index = min(max(0, start_index), len(entries) - 1)
    skipped = set()
    if isinstance(state, dict):
        skipped = {
            str(item)
            for item in (state.get("skipped_manual_phone_keys") or set())
            if str(item)
        }
        state["skipped_manual_phone_keys"] = skipped
    changed = False
    ordered_indices = list(range(start_index, len(entries))) + list(range(0, start_index))
    for idx in ordered_indices:
        entry = entries[idx]
        try:
            success_count = int(float(str(entry.get("success_count") or 0)))
        except Exception:
            success_count = 0
        if success_count >= limit and not entry.get("unusable"):
            entry["unusable"] = True
            entry["unusable_reason"] = f"success_count_reached_{limit}"
            entry["updated_at"] = time.time()
            changed = True
        if not _rt_manual_phone_entry_is_usable(entry):
            continue
        if _rt_manual_phone_skip_key(entry) in skipped:
            continue
        state["entry"] = entry
        _rt_save_manual_phone_otp_pool(entries, active_index=idx)
        _log(
            f"      [RT-MANUAL-PHONE] 使用手动手机号 {_rt_mask_phone(entry.get('phone', ''))} "
            f"成功次数={success_count}/{limit}"
        )
        return entry
    if changed:
        _rt_save_manual_phone_otp_pool(entries, active_index=max(0, len(entries) - 1))
    return None


def _rt_mark_manual_phone_otp_success(entry: dict, code: str) -> bool:
    """Increment accepted-use count only after OpenAI validates the SMS code."""
    if not isinstance(entry, dict):
        return False
    target_key = _rt_manual_phone_entry_key(entry)
    if not target_key[0]:
        return False
    raw = _rt_load_manual_phone_otp_state()
    entries = manual_phone_otp.pool_entries_from_state(raw)
    active_index = 0
    found = False
    spent = False
    for idx, saved in enumerate(entries):
        if _rt_manual_phone_entry_key(saved) != target_key:
            continue
        active_index = idx
        found = True
        saved["success_count"] = int(saved.get("success_count") or 0) + 1
        seen_codes = {str(item).strip() for item in (saved.get("seen_codes") or []) if str(item).strip()}
        clean_code = str(code or "").strip()
        if clean_code:
            seen_codes.add(clean_code)
        saved["seen_codes"] = sorted(seen_codes)
        saved["updated_at"] = time.time()
        if saved["success_count"] >= _rt_manual_phone_success_reuse_limit():
            saved["unusable"] = True
            saved["unusable_reason"] = f"success_count_reached_{_rt_manual_phone_success_reuse_limit()}"
        entry.update(saved)
        spent = not _rt_manual_phone_entry_is_usable(saved)
        _log(
            f"      [RT-MANUAL-PHONE] 手机号 {_rt_mask_phone(saved.get('phone', ''))} "
            f"接码成功累计 {saved['success_count']} 次"
        )
        break
    if not found:
        entry = dict(entry)
        entry["success_count"] = 1
        entry["seen_codes"] = [str(code or "").strip()] if str(code or "").strip() else []
        entries.append(entry)
        active_index = len(entries) - 1
        spent = not _rt_manual_phone_entry_is_usable(entry)
    _rt_save_manual_phone_otp_pool(entries, active_index=active_index)
    return spent


def _rt_discard_manual_phone_otp_entry(state: dict, reason: str = "") -> None:
    """Mark only the current manual phone unusable; usms8 pool state stays untouched."""
    if not isinstance(state, dict):
        return
    entry = state.get("entry")
    if not isinstance(entry, dict):
        return
    target_key = _rt_manual_phone_entry_key(entry)
    reason_text = str(reason or "discarded").strip()
    raw = _rt_load_manual_phone_otp_state()
    entries = manual_phone_otp.pool_entries_from_state(raw)
    active_index = 0
    for idx, saved in enumerate(entries):
        if _rt_manual_phone_entry_key(saved) != target_key:
            continue
        saved["unusable"] = True
        saved["unusable_reason"] = reason_text
        saved["updated_at"] = time.time()
        active_index = idx
        break
    else:
        entry = dict(entry)
        entry["unusable"] = True
        entry["unusable_reason"] = reason_text
        entries.append(entry)
        active_index = len(entries) - 1
    _rt_save_manual_phone_otp_pool(entries, active_index=active_index)
    _log(f"      [RT-MANUAL-PHONE] 丢弃手动手机号 {_rt_mask_phone(entry.get('phone', ''))}: {reason_text}")
    state.pop("entry", None)


def _rt_release_manual_phone_otp_entry(state: dict, reason: str = "", *, skip_current: bool = False) -> None:
    """Forget this attempt's manual phone without burning its reusable DB slot."""
    if not isinstance(state, dict):
        return
    entry = state.pop("entry", None)
    reason_text = str(reason or "临时失败").strip()
    if isinstance(entry, dict):
        if skip_current:
            # Rate limits are temporary: keep the number reusable for later
            # runs, but skip it in this task and move active_index forward.
            skip_key = _rt_manual_phone_skip_key(entry)
            if skip_key:
                skipped = {
                    str(item)
                    for item in (state.get("skipped_manual_phone_keys") or set())
                    if str(item)
                }
                skipped.add(skip_key)
                state["skipped_manual_phone_keys"] = skipped
            raw = _rt_load_manual_phone_otp_state()
            entries = manual_phone_otp.pool_entries_from_state(raw)
            target_key = _rt_manual_phone_entry_key(entry)
            current_idx = next(
                (idx for idx, saved in enumerate(entries) if _rt_manual_phone_entry_key(saved) == target_key),
                -1,
            )
            if current_idx >= 0:
                ordered = list(range(current_idx + 1, len(entries))) + list(range(0, current_idx))
                next_idx = next(
                    (
                        idx
                        for idx in ordered
                        if _rt_manual_phone_entry_is_usable(entries[idx])
                        and _rt_manual_phone_skip_key(entries[idx]) not in state.get("skipped_manual_phone_keys", set())
                    ),
                    current_idx,
                )
                _rt_save_manual_phone_otp_pool(entries, active_index=next_idx)
        _log(
            f"      [RT-MANUAL-PHONE] 保留手动手机号 {_rt_mask_phone(entry.get('phone', ''))}: {reason_text}"
        )


def _rt_manual_phone_failure_is_terminal(reason: str) -> bool:
    """Only permanent OpenAI phone rejections should consume a manual-pool number."""
    text = str(reason or "")
    return (
        _rt_is_phone_suspicious_text(text)
        or _rt_is_phone_max_accounts_text(text)
        or _rt_is_phone_already_in_use_text(text)
        or "手机 OTP 获取超时" in text
        or "OTP 获取超时" in text
    )


def _rt_protocol_manual_phone_e164(entry: dict) -> str:
    """Format a manual-pool phone as US +1 unless the row already included that prefix."""
    if not isinstance(entry, dict):
        return ""
    dial_code = _rt_phone_digits(entry.get("country_code") or manual_phone_otp.DEFAULT_COUNTRY_CODE)
    return _rt_e164_phone_number(entry.get("phone", ""), dial_code)


def _rt_fetch_manual_phone_otp(state: dict, *, ignored_codes=None) -> str:
    """Poll one operator-provided SMS URL until a fresh 4-8 digit OTP appears."""
    if not isinstance(state, dict):
        return ""
    entry = state.get("entry")
    if not isinstance(entry, dict):
        return ""
    entry = _rt_refresh_manual_phone_otp_entry(entry)
    state["entry"] = entry
    sms_url = str(entry.get("sms_url") or "").strip()
    if not sms_url:
        return ""
    ignored = {str(code).strip() for code in (ignored_codes or set()) if str(code).strip()}
    ignored.update(str(code).strip() for code in (entry.get("seen_codes") or []) if str(code).strip())
    timeout = _rt_positive_int_value(os.getenv("MANUAL_PHONE_OTP_TIMEOUT") or os.getenv("USMS8_OTP_TIMEOUT"), 180)
    poll_interval = _rt_positive_int_value(
        os.getenv("MANUAL_PHONE_OTP_POLL_INTERVAL") or os.getenv("USMS8_POLL_INTERVAL"),
        5,
    )
    session = state.get("session")
    if session is None:
        session = requests.Session()
        state["session"] = session
    deadline = time.time() + timeout
    while True:
        try:
            resp = session.get(sms_url, headers={"Accept": "application/json,text/plain,*/*"}, timeout=30)
            try:
                payload = resp.json()
            except Exception:
                payload = getattr(resp, "text", "")
            codes = _rt_extract_sms_codes_from_payload(payload)
            code = next((item for item in codes if item and item not in ignored), "")
            if code:
                _log(f"      [RT-MANUAL-PHONE] 手动手机号收到验证码 len={len(code)}")
                return code
        except Exception as exc:
            _log(f"      [RT-MANUAL-PHONE] 轮询短信异常: {str(exc)[:120]}")
        if time.time() >= deadline:
            _log("      [RT-MANUAL-PHONE] 等手机验证码超时")
            return ""
        time.sleep(min(poll_interval, max(0.0, deadline - time.time())))


def _rt_email_add_phone_provider(state: dict) -> str:
    """Return the active browser add-phone provider for email RT fallback."""
    return "manual" if isinstance(state, dict) and state.get("phone_provider") == "manual" else "usms8"


def _rt_submit_email_add_phone_with_manual_pool(page, state: dict, *, proxy_url: str = "") -> bool:
    """Submit a browser add-phone challenge with the operator-provided manual pool."""
    if not isinstance(state, dict):
        state = {}
    if state.get("phone_provider") != "manual":
        state.pop("entry", None)
        state.pop("service", None)
    state["phone_provider"] = "manual"

    while True:
        entry = state.get("entry")
        if isinstance(entry, dict):
            entry = _rt_refresh_manual_phone_otp_entry(entry)
            if _rt_manual_phone_entry_is_usable(entry):
                state["entry"] = entry
            else:
                state.pop("entry", None)
                entry = None
        if not isinstance(entry, dict):
            entry = _rt_acquire_manual_phone_otp_entry(state)
            if not entry:
                _rt_raise_manual_phone_otp_exhausted("手动接码池已无可用手机号，停止本任务")
            state["entry"] = entry

        phone_e164 = _rt_protocol_manual_phone_e164(entry)
        if not phone_e164:
            _rt_discard_manual_phone_otp_entry(state, "手机号格式化失败")
            continue

        ok = _submit_rt_phone(
            page,
            phone_e164,
            country_label=str(entry.get("country_label") or manual_phone_otp.DEFAULT_COUNTRY_LABEL),
            log_label="手动手机号提交",
        )
        if ok:
            return True
        _rt_release_manual_phone_otp_entry(state, "手机号提交失败")
        return False


def _rt_retry_manual_phone_after_rate_limit(page, state: dict, *, proxy_url: str = "") -> bool:
    """Skip the rate-limited manual phone, then try the next manual-pool number."""
    _rt_sleep_after_phone_rate_limit("RT-MANUAL-PHONE")
    _rt_release_manual_phone_otp_entry(state, "OpenAI 请求过多", skip_current=True)
    return _rt_submit_email_add_phone_with_manual_pool(page, state, proxy_url=proxy_url)


def _rt_fetch_email_add_phone_otp(state: dict, *, ignored_codes=None) -> str:
    """Fetch the SMS code from the active email add-phone provider."""
    if _rt_email_add_phone_provider(state) == "manual":
        _log("      [RT-MANUAL-PHONE] 检测到手机验证码页面，从手动接码池取验证码 ...")
        return _rt_fetch_manual_phone_otp(state, ignored_codes=ignored_codes)
    _log("      [RT-USMS8] 检测到手机验证码页面，从 usms8 取验证码 ...")
    return _rt_fetch_usms8_phone_otp(state, ignored_codes=ignored_codes)


def _rt_discard_email_add_phone_entry(state: dict, reason: str) -> None:
    """Discard the current browser add-phone number without crossing provider state."""
    if _rt_email_add_phone_provider(state) == "manual":
        if _rt_manual_phone_failure_is_terminal(reason):
            _rt_discard_manual_phone_otp_entry(state, reason)
        elif _rt_is_phone_rate_limit_text(reason):
            _rt_release_manual_phone_otp_entry(state, reason, skip_current=True)
        else:
            _rt_release_manual_phone_otp_entry(state, reason)
    else:
        _rt_discard_email_usms8_entry(state, reason)


def _rt_mark_email_add_phone_otp_success(state: dict, code: str) -> None:
    """Count successful manual-pool browser OTP submissions; usms8 counts during fetch."""
    if _rt_email_add_phone_provider(state) == "manual":
        if _rt_mark_manual_phone_otp_success((state or {}).get("entry"), code):
            state.pop("entry", None)


def _rt_stage_protocol_manual_phone_success(
    flow,
    state: dict,
    entry: dict,
    *,
    code: str,
    phone_e164: str,
    bound_email: str,
) -> None:
    """Remember a validated phone OTP until the OAuth/registration chain succeeds."""
    if not isinstance(state, dict) or not isinstance(entry, dict):
        return
    clean_code = str(code or "").strip()
    pending = {
        "entry": dict(entry),
        "code": clean_code,
        "phone_e164": str(phone_e164 or "").strip(),
        "bound_email": str(bound_email or "").strip(),
    }
    if clean_code:
        seen_codes = {str(item).strip() for item in (entry.get("seen_codes") or []) if str(item).strip()}
        seen_codes.add(clean_code)
        entry["seen_codes"] = sorted(seen_codes)
    state["pending_manual_phone_success"] = pending
    setattr(flow, "_protocol_manual_phone_pending_success", pending)


def _rt_commit_protocol_manual_phone_success(flow) -> None:
    """Commit the staged manual phone use only after refresh_token/account success."""
    state = getattr(flow, "_protocol_manual_phone_add_phone_state", None)
    if not isinstance(state, dict):
        state = {}
    pending = state.pop("pending_manual_phone_success", None)
    if not isinstance(pending, dict):
        pending = getattr(flow, "_protocol_manual_phone_pending_success", None)
    if not isinstance(pending, dict):
        return
    entry = pending.get("entry") if isinstance(pending.get("entry"), dict) else {}
    code = str(pending.get("code") or "").strip()
    spent = _rt_mark_manual_phone_otp_success(entry, code)
    current = state.get("entry")
    if spent and isinstance(current, dict) and _rt_manual_phone_entry_key(current) == _rt_manual_phone_entry_key(entry):
        state.pop("entry", None)
    bound_email = str(pending.get("bound_email") or "").strip()
    phone_e164 = str(pending.get("phone_e164") or "").strip()
    if bound_email and phone_e164:
        _rt_persist_email_bound_phone(bound_email, phone_e164, log_prefix="RT-MANUAL-PHONE")
    if hasattr(flow, "_protocol_manual_phone_pending_success"):
        try:
            delattr(flow, "_protocol_manual_phone_pending_success")
        except Exception:
            pass


def _rt_protocol_usms8_phone_e164(entry: Usms8PhoneEntry, service) -> str:
    """Format a usms8 phone for OpenAI's protocol add-phone API."""
    phone = getattr(entry, "phone", "")
    country_label = getattr(entry, "country_label", "") or _rt_usms8_country_label_for_cate(
        getattr(service, "cate_id", "")
    )
    dial_code = _rt_dial_code_for_country("", country_label) or _rt_resolve_dial_code_from_phone_number(phone)
    return _rt_e164_phone_number(phone, dial_code)


def _rt_persist_email_bound_phone(email: str, phone: str, *, log_prefix: str = "RT-USMS8") -> bool:
    """Persist a successful add-phone binding onto the existing email inventory row."""
    target_email = str(email or "").strip().lower()
    phone = str(phone or "").strip()
    if not target_email or not phone:
        return False
    try:
        account = get_db().find_latest_registered_account(target_email) or {}
        account_id = int(account.get("id") or 0)
        if not account_id:
            return False
        ok = get_db().update_registered_account_phone_number(account_id, phone)
        if ok:
            _log(f"      [{log_prefix}] 已记录账号绑定手机号: {target_email} -> {_rt_mask_phone(phone)}")
        return bool(ok)
    except Exception as exc:
        _log(f"      [{log_prefix}] 记录绑定手机号失败: {str(exc)[:140]}")
        return False


def _rt_persist_email_bound_usms8_phone(email: str, state: dict) -> bool:
    """Persist the usms8 add-phone number onto the existing email account row."""
    target_email = str(email or "").strip().lower()
    if not target_email or not isinstance(state, dict):
        return False
    entry = state.get("entry")
    if not entry:
        return False
    service = state.get("service")
    phone = _rt_protocol_usms8_phone_e164(entry, service) if service is not None else getattr(entry, "phone", "")
    phone = str(phone or getattr(entry, "phone", "") or "").strip()
    if not phone:
        return False
    return _rt_persist_email_bound_phone(target_email, phone, log_prefix="RT-USMS8")


def _protocol_manual_phone_add_phone_handler(flow, *, continue_url: str = "") -> str:
    """Complete AuthFlow add-phone with the DB-backed manual phone pool when available."""
    state = getattr(flow, "_protocol_manual_phone_add_phone_state", None)
    if not isinstance(state, dict):
        state = {}
        setattr(flow, "_protocol_manual_phone_add_phone_state", state)
    manual_configured = _rt_manual_phone_pool_configured()
    if not manual_configured:
        return ""

    while True:
        entry = state.get("entry")
        if isinstance(entry, dict):
            entry = _rt_refresh_manual_phone_otp_entry(entry)
            if _rt_manual_phone_entry_is_usable(entry):
                state["entry"] = entry
            else:
                state.pop("entry", None)
                entry = None
        if entry is None:
            entry = _rt_acquire_manual_phone_otp_entry(state)
            if not entry:
                _rt_raise_manual_phone_otp_exhausted("手动接码池已无可用手机号，停止本任务")
            state["entry"] = entry

        phone_e164 = _rt_protocol_manual_phone_e164(entry)
        if not phone_e164:
            _rt_discard_manual_phone_otp_entry(state, "手机号格式化失败")
            continue

        try:
            _log(f"      [RT-MANUAL-PHONE] 提交 add-phone 手机号 {_rt_mask_phone(phone_e164)}")
            send_resp = flow._add_phone_send(phone_e164)
            send_page_type = flow._extract_page_type(send_resp)
            send_continue = flow._normalize_continue_url(flow._extract_continue_url_from_step(send_resp))
            if send_page_type not in ("phone_otp_verification", "external_url") and "phone-verification" not in (
                send_continue or ""
            ):
                _rt_release_manual_phone_otp_entry(
                    state,
                    f"add-phone/send 未进入手机验证码页: page={send_page_type or '(empty)'}",
                )
                return continue_url or ""

            phone_code = _rt_fetch_manual_phone_otp(state)
            if not phone_code:
                # A manual SMS URL that returns no code after the full window
                # should not be retried forever; advance to the next pool row.
                _rt_discard_manual_phone_otp_entry(state, "手机 OTP 获取超时")
                continue

            validate_resp = flow._phone_otp_validate(phone_code)
            next_url = flow._normalize_continue_url(flow._extract_continue_url_from_step(validate_resp))
            bound_email = (
                getattr(flow, "_protocol_usms8_bound_email", "")
                or getattr(getattr(flow, "result", None), "email", "")
            )
            _rt_stage_protocol_manual_phone_success(
                flow,
                state,
                entry,
                code=phone_code,
                phone_e164=phone_e164,
                bound_email=bound_email,
            )
            _log(f"      [RT-MANUAL-PHONE] add-phone 验证通过 next={(next_url or '')[:140]}")
            return next_url or continue_url or ""
        except Exception as exc:
            reason = str(exc)
            if _rt_is_phone_suspicious_text(reason):
                _rt_discard_manual_phone_otp_entry(state, "OpenAI 提示相似号码存在 suspicious behavior")
                continue
            if _rt_is_phone_max_accounts_text(reason) or _rt_is_phone_already_in_use_text(reason):
                _rt_discard_manual_phone_otp_entry(state, _rt_phone_terminal_failure_reason(reason))
                continue
            if _rt_is_phone_rate_limit_text(reason):
                _rt_sleep_after_phone_rate_limit("RT-MANUAL-PHONE")
                _rt_release_manual_phone_otp_entry(state, "OpenAI 请求过多", skip_current=True)
                continue
            _log(f"      [RT-MANUAL-PHONE] add-phone 接码失败: {reason[:180]}")
            _rt_release_manual_phone_otp_entry(state, reason[:180] or "add-phone 接码失败")
            return continue_url or ""


def _protocol_usms8_add_phone_handler(flow, *, continue_url: str = "") -> str:
    """Complete AuthFlow add-phone by buying/reusing usms8, sending it, then validating SMS OTP."""
    state = getattr(flow, "_protocol_usms8_add_phone_state", None)
    if not isinstance(state, dict):
        state = {}
        setattr(flow, "_protocol_usms8_add_phone_state", state)

    service = state.get("service")
    if service is None:
        try:
            service = Usms8PhoneService(log_fn=lambda msg: _log(f"      [RT-USMS8-PROTOCOL] {msg}"))
        except Exception as exc:
            _log(f"      [RT-USMS8-PROTOCOL] 初始化失败: {str(exc)[:160]}")
            return continue_url or ""
        state["service"] = service
    if not getattr(service, "enabled", False):
        _log("      [RT-USMS8-PROTOCOL] 未配置 usms8 token，无法完成纯协议 add-phone")
        return continue_url or ""

    while True:
        entry = state.get("entry")
        if entry is None:
            try:
                entry = _rt_acquire_reusable_email_usms8_entry(service, state)
            except Exception as exc:
                _log(f"      [RT-USMS8-PROTOCOL] 获取手机号失败: {str(exc)[:160]}")
                return continue_url or ""
            if not entry:
                if not _rt_usms8_available_config_prefixes(service, state.get("excluded_prefixes")):
                    _rt_raise_usms8_prefix_exhausted("prefix 配置项已无可用前缀，停止本任务")
                else:
                    _log("      [RT-USMS8-PROTOCOL] 平台无可用手机号")
                return continue_url or ""
            state["entry"] = entry

        phone_e164 = _rt_protocol_usms8_phone_e164(entry, service)
        if not phone_e164:
            _rt_discard_email_usms8_entry(state, "手机号格式化失败")
            state.pop("phone_rate_limit_failures", None)
            _rt_reset_usms8_suspicious_state(state)
            continue

        try:
            _log(f"      [RT-USMS8-PROTOCOL] 提交 add-phone 手机号 {_rt_mask_phone(phone_e164)}")
            send_resp = flow._add_phone_send(phone_e164)
            send_page_type = flow._extract_page_type(send_resp)
            send_continue = flow._normalize_continue_url(flow._extract_continue_url_from_step(send_resp))
            if send_page_type not in ("phone_otp_verification", "external_url") and "phone-verification" not in (
                send_continue or ""
            ):
                _rt_discard_email_usms8_entry(
                    state,
                    f"add-phone/send 未进入手机验证码页: page={send_page_type or '(empty)'}",
                )
                state.pop("phone_rate_limit_failures", None)
                _rt_reset_usms8_suspicious_state(state)
                continue

            phone_code = _rt_fetch_usms8_phone_otp(state, mark_success=False)
            if not phone_code:
                _log("      [RT-USMS8-PROTOCOL] 手机 OTP 获取超时")
                _rt_discard_email_usms8_entry(state, "手机 OTP 获取超时")
                state.pop("phone_rate_limit_failures", None)
                _rt_reset_usms8_suspicious_state(state)
                continue
            validate_resp = flow._phone_otp_validate(phone_code)
            _rt_mark_email_usms8_code_success(entry, phone_code)
            next_url = flow._normalize_continue_url(flow._extract_continue_url_from_step(validate_resp))
            bound_email = (
                getattr(flow, "_protocol_usms8_bound_email", "")
                or getattr(getattr(flow, "result", None), "email", "")
            )
            _rt_persist_email_bound_usms8_phone(bound_email, state)
            _log(f"      [RT-USMS8-PROTOCOL] add-phone 验证通过 next={(next_url or '')[:140]}")
            _rt_reset_usms8_suspicious_state(state)
            return next_url or continue_url or ""
        except Exception as exc:
            reason = str(exc)
            if _rt_is_phone_suspicious_text(reason):
                suspended = _rt_note_usms8_suspicious_failure(state, service, entry)
                _rt_discard_email_usms8_entry(
                    state,
                    "OpenAI 提示相似号码存在 suspicious behavior",
                )
                state.pop("phone_rate_limit_failures", None)
                if suspended and not _rt_usms8_available_config_prefixes(service, state.get("excluded_prefixes")):
                    _rt_raise_usms8_prefix_exhausted(
                        "suspicious behavior 熔断后 prefix 配置项已无可用前缀，停止本任务"
                    )
                continue
            if _rt_is_phone_already_in_use_text(reason):
                # The SMS may have arrived, but OpenAI refused the binding, so
                # this number is not a successful reusable add-phone number.
                _rt_discard_email_usms8_entry(
                    state,
                    _rt_phone_terminal_failure_reason(reason),
                )
                state.pop("phone_rate_limit_failures", None)
                _rt_reset_usms8_suspicious_state(state)
                continue
            if _rt_is_phone_max_accounts_text(reason):
                # Maximum-account rejections are also terminal, but keep the
                # reason distinct from a plain already-used response.
                _rt_discard_email_usms8_entry(
                    state,
                    _rt_phone_terminal_failure_reason(reason),
                )
                state.pop("phone_rate_limit_failures", None)
                _rt_reset_usms8_suspicious_state(state)
                continue
            if _rt_is_phone_rate_limit_text(reason):
                _rt_mark_usms8_phone_rate_limited(state, prefix="RT-USMS8-PROTOCOL")
                _rt_reset_usms8_suspicious_state(state)
                continue
            _log(f"      [RT-USMS8-PROTOCOL] add-phone 接码失败: {reason[:180]}")
            _rt_discard_email_usms8_entry(state, reason[:180] or "add-phone 接码失败")
            state.pop("phone_rate_limit_failures", None)
            _rt_reset_usms8_suspicious_state(state)
            continue


def _protocol_email_add_phone_handler(flow, *, continue_url: str = "") -> str:
    """Use a configured manual pool as authoritative; otherwise keep the usms8 path."""
    if _rt_no_phone_only_enabled():
        _log("      [RT-NO-PHONE] 无手机号补 RT 禁用纯协议 add-phone")
        return ""
    if _rt_manual_phone_pool_configured():
        # Once a manual pool exists, it is authoritative for this protocol run;
        # exhaustion raises manual_phone_otp_exhausted instead of buying usms8.
        return _protocol_manual_phone_add_phone_handler(flow, continue_url=continue_url)
    if not _rt_env_flag("USMS8_RT_ADD_PHONE_ENABLED", "1"):
        return ""
    return _protocol_usms8_add_phone_handler(flow, continue_url=continue_url)


def _install_protocol_usms8_add_phone_handler(flow) -> None:
    """Attach the protocol add-phone handler while preserving usms8 as the fallback path."""
    if _rt_no_phone_only_enabled():
        _log("      [RT-NO-PHONE] 无手机号补 RT 禁用纯协议 add-phone 手机号接码")
        return
    manual_state = _rt_load_manual_phone_otp_state()
    manual_configured = _rt_manual_phone_pool_configured(manual_state)
    if _rt_external_add_phone_skip_enabled() and not manual_configured:
        _log("      [RT-USMS8-PROTOCOL] 外部补 RT 模式禁用 add-phone 手机号接码")
        return
    if not manual_configured and not _rt_env_flag("USMS8_RT_ADD_PHONE_ENABLED", "1"):
        return
    if getattr(flow, "add_phone_verification_handler", None):
        return
    flow.add_phone_verification_handler = _protocol_email_add_phone_handler
    flow.add_phone_verification_success_handler = _rt_commit_protocol_manual_phone_success


def _rt_first_visible(page, selectors):
    for sel in selectors:
        try:
            item = page.query_selector(sel)
            if item and item.is_visible():
                return item
        except Exception:
            continue
    return None


def _rt_click_first_visible(page, selectors) -> bool:
    for sel in selectors:
        try:
            item = page.query_selector(sel)
            if item and item.is_visible():
                item.click()
                time.sleep(1)
                return True
        except Exception:
            continue
    return False


def _rt_phone_input(page):
    return _rt_first_visible(page, [
        'input[type="tel"]:not([maxlength="6"])',
        'input[name*="phone" i]',
        'input[id*="phone" i]',
        'input[autocomplete="tel"]',
        'input[placeholder*="phone" i]',
        'input[aria-label*="phone" i]',
        'input[placeholder*="手机"]',
        'input[aria-label*="手机"]',
    ])


def _rt_open_phone_login_entry(page, timeout_s: float = 20.0):
    deadline = time.time() + timeout_s
    while time.time() < deadline:
        phone = _rt_phone_input(page)
        if phone:
            return phone
        _rt_click_first_visible(page, [
            'button:has-text("Continue with phone")',
            'button:has-text("Continue using phone")',
            'button:has-text("Use phone")',
            'button:has-text("Phone number")',
            'a:has-text("Continue with phone")',
            'a:has-text("Use phone")',
            'button:has-text("手机号")',
            'button:has-text("手机")',
            'a:has-text("手机号")',
        ])
        phone = _rt_phone_input(page)
        if phone:
            return phone
        _rt_click_first_visible(page, [
            'button:has-text("More options")',
            'button:has-text("More")',
            'button:has-text("其他")',
            'button:has-text("更多")',
        ])
        time.sleep(0.5)
    _safe_screenshot(page, "/tmp/rt_phone_entry_missing.png")
    return None


def _rt_select_native_phone_country(page, country_label: str, phone_number: str, dial_code: str) -> bool:
    script = r"""({ countryLabel, phoneNumber, dialCode }) => {
        const normalizeDigits = (value) => {
            let digits = String(value || '').replace(/\D+/g, '');
            if (digits.startsWith('00')) digits = digits.slice(2);
            return digits;
        };
        const normalizeLabel = (value) => String(value || '')
            .normalize('NFKD')
            .replace(/[\u0300-\u036f]/g, '')
            .replace(/&/g, ' and ')
            .replace(/[^\p{L}\p{N}\s]/gu, ' ')
            .replace(/\s+/g, ' ')
            .trim()
            .toLowerCase();
        const aliasesFor = (value) => {
            const aliases = new Set();
            const add = (entry) => {
                const normalized = normalizeLabel(entry);
                if (normalized) aliases.add(normalized);
            };
            const raw = String(value || '').trim();
            add(raw);
            const compact = normalizeLabel(raw).replace(/\s+/g, '');
            if (
                /(?:^|\s)(?:gb|uk)(?:\s|$)/i.test(raw)
                || /england|united\s*kingdom|great\s*britain|\bbritain\b/i.test(raw)
                || /英国|英格兰|大不列颠/.test(raw)
                || ['gb', 'uk', 'england', 'unitedkingdom', 'greatbritain', 'britain'].includes(compact)
            ) {
                ['GB', 'UK', 'United Kingdom', 'Great Britain', 'Britain', 'England', '英国', '英格兰', '大不列颠'].forEach(add);
            }
            return Array.from(aliases);
        };
        const textOf = (el) => String(el?.innerText || el?.textContent || el?.label || '')
            .replace(/\s+/g, ' ')
            .trim();
        const extractDial = (text) => {
            const match = String(text || '').match(/\(\+\s*(\d{1,4})\s*\)|\+\s*\(\s*(\d{1,4})\s*\)|\+\s*(\d{1,4})(?!\d)/);
            return String(match?.[1] || match?.[2] || match?.[3] || '').replace(/\D+/g, '');
        };
        const dispatch = (el) => {
            el.dispatchEvent(new Event('input', { bubbles: true }));
            el.dispatchEvent(new Event('change', { bubbles: true }));
        };
        const tel = document.querySelector('input[type="tel"], input[name*="phone" i], input[id*="phone" i], input[autocomplete="tel"]');
        const form = tel?.closest?.('form') || document.querySelector('form[action*="/add-phone" i], form[action*="/log-in" i]');
        const select = form?.querySelector?.('select') || document.querySelector('form[action*="/add-phone" i] select, form[action*="/log-in" i] select, select');
        if (!select || !select.options || !select.options.length) {
            return { ok: false, reason: 'no-select' };
        }
        const options = Array.from(select.options);
        const aliases = aliasesFor(countryLabel);
        let target = options.find((option) => aliases.includes(normalizeLabel(textOf(option))))
            || options.find((option) => {
                const normalized = normalizeLabel(textOf(option));
                return normalized.length > 2 && aliases.some((alias) => (
                    alias.length > 2 && (normalized.includes(alias) || alias.includes(normalized))
                ));
            });
        if (!target) {
            const digits = normalizeDigits(phoneNumber);
            let best = null;
            let bestLength = 0;
            for (const option of options) {
                const code = normalizeDigits(extractDial(textOf(option)));
                if (code && digits.startsWith(code) && code.length > bestLength) {
                    best = option;
                    bestLength = code.length;
                }
            }
            target = best;
        }
        if (!target && dialCode) {
            target = options.find((option) => normalizeDigits(extractDial(textOf(option))) === normalizeDigits(dialCode));
        }
        if (!target) {
            return { ok: false, reason: 'no-target' };
        }
        select.value = String(target.value || '');
        dispatch(select);
        const selected = select.options[select.selectedIndex] || null;
        return {
            ok: Boolean(selected && String(selected.value || '') === String(target.value || '')),
            text: textOf(selected || target),
            value: String(selected?.value || target.value || ''),
        };
    }"""
    try:
        result = page.evaluate(
            script,
            {
                "countryLabel": country_label or "",
                "phoneNumber": phone_number or "",
                "dialCode": dial_code or "",
            },
        ) or {}
    except Exception as exc:
        _log(f"      [RT] 手机登录 native 国家选择失败，改用弹层选择: {str(exc)[:100]}")
        return False
    if result.get("ok"):
        _log(f"      [RT] 手机登录国家/区号已通过 select 选择: {result.get('text') or result.get('value') or dial_code}")
        time.sleep(0.3)
        return True
    return False


def _rt_try_select_phone_country(page, country_label: str, dial_code: str, phone_number: str = "") -> bool:
    country_label = (country_label or "").strip()
    dial_code = _rt_phone_digits(dial_code)
    dial_text = f"+{dial_code}" if dial_code else ""
    if not country_label and not dial_text:
        return False
    if dial_code and _rt_select_native_phone_country(page, country_label, phone_number, dial_code):
        return True
    try:
        _rt_click_first_visible(page, [
            '[role="combobox"]',
            'button[aria-haspopup="listbox"]',
            'button:has-text("+")',
            'button:has-text("Country")',
            'button:has-text("国家")',
        ])
        patterns = [p for p in (country_label, dial_text, "England" if "United Kingdom" in country_label else "") if p]
        for text in patterns:
            try:
                option = page.get_by_text(text, exact=False).first
                option.click(timeout=2500)
                time.sleep(0.5)
                _log(f"      [RT] 手机登录国家/区号已选择: {text}")
                return True
            except Exception:
                continue
    except Exception as exc:
        _log(f"      [RT] 手机登录国家选择失败，改填完整号码: {str(exc)[:100]}")
    return False


def _rt_dom_fill_and_submit_phone(page, visible_value: str, e164_value: str) -> bool:
    """Fill and submit the phone form with DOM events to avoid pointer overlays."""
    script = r"""({ visibleValue, e164Value }) => {
        const isVisible = (el) => {
            if (!el) return false;
            const style = window.getComputedStyle(el);
            const rect = el.getBoundingClientRect();
            return style.display !== 'none'
                && style.visibility !== 'hidden'
                && rect.width > 0
                && rect.height > 0;
        };
        const enabled = (el) => {
            if (!el) return false;
            if (el.disabled) return false;
            return String(el.getAttribute('aria-disabled') || '').toLowerCase() !== 'true';
        };
        const setNativeValue = (el, value) => {
            const proto = el instanceof HTMLTextAreaElement ? HTMLTextAreaElement.prototype : HTMLInputElement.prototype;
            const descriptor = Object.getOwnPropertyDescriptor(proto, 'value');
            if (descriptor && typeof descriptor.set === 'function') {
                descriptor.set.call(el, value);
            } else {
                el.value = value;
            }
        };
        const dispatchInputEvents = (el, value) => {
            try {
                el.dispatchEvent(new InputEvent('input', {
                    bubbles: true,
                    composed: true,
                    data: String(value || ''),
                    inputType: 'insertText',
                }));
            } catch {
                el.dispatchEvent(new Event('input', { bubbles: true }));
            }
            el.dispatchEvent(new Event('change', { bubbles: true }));
        };
        const textOf = (el) => String(
            el?.innerText || el?.textContent || el?.value || el?.getAttribute?.('aria-label') || ''
        ).replace(/\s+/g, ' ').trim();
        const inputSelectors = [
            'input[type="tel"]',
            'input[name="__reservedForPhoneNumberInput_tel"]',
            'input[autocomplete="tel"]',
            'input[name*="phone" i]',
            'input[id*="phone" i]',
            'input[placeholder*="phone" i]',
            'input[aria-label*="phone" i]',
            'input[placeholder*="手机"]',
            'input[aria-label*="手机"]',
        ].join(',');
        const inputs = Array.from(document.querySelectorAll(inputSelectors))
            .filter((el) => String(el.type || '').toLowerCase() !== 'hidden');
        const phoneInput = inputs.find(isVisible) || inputs[0] || null;
        if (!phoneInput) {
            return { ok: false, reason: 'no-phone-input' };
        }
        const form = phoneInput.closest('form')
            || document.querySelector('form[action*="/add-phone" i], form[action*="/log-in" i]')
            || phoneInput.form
            || null;
        const root = form || document;

        phoneInput.focus();
        setNativeValue(phoneInput, String(visibleValue || ''));
        dispatchInputEvents(phoneInput, visibleValue);
        try { phoneInput.blur(); } catch {}

        if (e164Value) {
            const hiddenInputs = Array.from(root.querySelectorAll([
                'input[name="phoneNumber"]',
                'input[type="hidden"][name*="phone" i]',
                'input[type="hidden"][id*="phone" i]',
            ].join(',')));
            for (const hidden of hiddenInputs) {
                setNativeValue(hidden, String(e164Value || ''));
                dispatchInputEvents(hidden, e164Value);
            }
        }

        // React Aria listboxes sometimes remain open and intercept Playwright mouse clicks.
        try {
            document.dispatchEvent(new KeyboardEvent('keydown', { key: 'Escape', bubbles: true }));
            document.dispatchEvent(new KeyboardEvent('keyup', { key: 'Escape', bubbles: true }));
        } catch {}

        const actions = Array.from(root.querySelectorAll('button, input[type="submit"], [role="button"]'))
            .filter((el) => isVisible(el) && enabled(el));
        const submitButton = actions.find((el) => String(el.type || '').toLowerCase() === 'submit')
            || actions.find((el) => /continue|next|verify|log\s*in|submit|继续|下一步|提交|验证/i.test(textOf(el)))
            || null;
        if (!submitButton && !form) {
            return { ok: false, reason: 'no-submit', filled: true };
        }

        const simulateClick = (el) => {
            for (const type of ['pointerdown', 'mousedown', 'pointerup', 'mouseup', 'click']) {
                const Ctor = type.startsWith('pointer') && window.PointerEvent ? window.PointerEvent : window.MouseEvent;
                el.dispatchEvent(new Ctor(type, { bubbles: true, cancelable: true, view: window }));
            }
            if (typeof el.click === 'function') el.click();
        };
        if (submitButton) {
            simulateClick(submitButton);
            return { ok: true, filled: true, submitted: true };
        }
        if (form && typeof form.requestSubmit === 'function') {
            form.requestSubmit();
            return { ok: true, filled: true, submitted: true, via: 'requestSubmit' };
        }
        return { ok: false, reason: 'submit-unavailable', filled: true };
    }"""
    try:
        result = page.evaluate(
            script,
            {
                "visibleValue": visible_value or "",
                "e164Value": e164_value or "",
            },
        ) or {}
    except Exception as exc:
        _log(f"      [RT] DOM 手机号提交失败，回退 Playwright: {str(exc)[:100]}")
        return False
    return bool(result.get("ok") and result.get("submitted"))


def _submit_rt_phone(
    page,
    phone_number: str,
    *,
    country_id: str = "",
    country_label: str = "",
    wait_timeout: int = 20000,
    log_label: str = "手机号提交",
    log_failure: bool = True,
) -> bool:
    try:
        phone_input = _rt_open_phone_login_entry(page, timeout_s=max(1, wait_timeout / 1000))
        if not phone_input:
            return False
        dial_code = _rt_resolve_dial_code_from_phone_number(phone_number) or _rt_dial_code_for_country(country_id, country_label)
        selected = _rt_try_select_phone_country(page, country_label, dial_code, phone_number)
        # NANP numbers share +1; if the country picker remains at the default
        # United States/Canada value, the visible field still needs national digits.
        use_national_digits = selected or (dial_code == "1" and _rt_phone_digits(phone_number).startswith("1"))
        value = _rt_national_phone_number(phone_number, dial_code) if use_national_digits else phone_number
        e164_value = _rt_e164_phone_number(phone_number, dial_code) or phone_number
        phone_input = _rt_phone_input(page) or phone_input
        if _rt_dom_fill_and_submit_phone(page, value, e164_value):
            _log(f"      [RT] {log_label}: {_rt_mask_phone(phone_number)}")
            time.sleep(3)
            return True
        phone_input.click()
        time.sleep(0.3)
        try:
            phone_input.fill(value)
        except Exception:
            phone_input.evaluate(
                """(el, value) => {
                    el.focus();
                    el.value = value;
                    el.dispatchEvent(new Event('input', { bubbles: true }));
                    el.dispatchEvent(new Event('change', { bubbles: true }));
                }""",
                value,
            )
        try:
            page.evaluate(
                """(full) => {
                    document.querySelectorAll('input[type="hidden"], input[name*="phone" i]')
                        .forEach(el => {
                            const name = `${el.name || ''} ${el.id || ''}`.toLowerCase();
                            if (name.includes('phone')) {
                                el.value = full;
                                el.dispatchEvent(new Event('input', { bubbles: true }));
                                el.dispatchEvent(new Event('change', { bubbles: true }));
                            }
                        });
                }""",
                e164_value,
            )
        except Exception:
            pass
        time.sleep(random.uniform(0.5, 1.2))
        for sel in ['button[type="submit"]', 'button:has-text("Continue")', 'button:has-text("Next")', '#btnNext']:
            b = page.query_selector(sel)
            if b and b.is_visible():
                b.click()
                _log(f"      [RT] {log_label}: {_rt_mask_phone(phone_number)}")
                time.sleep(3)
                return True
        return False
    except Exception as e:
        if log_failure:
            _log(f"      [RT] 手机号填写失败: {e}")
        return False


def _rt_is_phone_verification_page(page) -> bool:
    url = (getattr(page, "url", "") or "").lower()
    if "/add-phone" in url or "phone-number" in url:
        return False
    if "phone-verification" in url:
        return True
    try:
        text = page.inner_text("body", timeout=1000).lower()
    except Exception:
        text = ""
    return bool(re.search(r"phone\s+verification|verify\s+your\s+phone|check\s+your\s+phone|sms|text\s+message|手机验证码|短信", text))


def _rt_has_phone_request_rate_limit(page) -> bool:
    """Detect add-phone failures where OpenAI did not send an SMS at all."""
    try:
        text = page.inner_text("body", timeout=1000)
    except Exception:
        return False
    return bool(re.search(
        r"too many phone verification requests|too many .*phone.*requests|"
        r"phone verification requests.*try again later|手机.*请求.*过多|请求.*频繁",
        text or "",
        re.I,
    ))


def _rt_handle_add_phone_page(
    page,
    *,
    auth_url: str,
    code_captured: dict,
    login_identifier_type: str,
    email_add_phone_state: dict,
    proxy_url: str = "",
) -> str:
    """Handle browser add-phone by submitting usms8 first for email accounts.

    Returns one of: submitted, skipped, callback, moved, failed, break.
    """
    if not getattr(page, "_addphone_dumped", False):
        try:
            _safe_screenshot(page, "/tmp/rt_addphone.png")
            btns = page.evaluate("""
                () => Array.from(document.querySelectorAll('button,a[role=button],a,[role=button]')).map(b => ({
                    text: (b.innerText||'').trim().slice(0,40),
                    href: b.href||'',
                    testid: b.getAttribute('data-testid')||'',
                    type: b.getAttribute('type')||'',
                    tag: b.tagName
                })).filter(b => b.text || b.testid)
            """)
            _log(f"      [RT] add-phone 按钮列表: {btns}")
            page._addphone_dumped = True
        except Exception:
            pass

    if _rt_no_phone_only_enabled():
        _log("      [RT-NO-PHONE] add-phone 需要手机号，按无手机号补 RT 模式停止当前账号")
        return "failed"

    manual_configured = login_identifier_type == "email" and _rt_manual_phone_pool_configured()
    if login_identifier_type == "email" and _rt_external_add_phone_skip_enabled() and not manual_configured:
        _log("      [RT] external_rt_add_phone_skipped: 外部补 RT 遇到 add-phone，跳过当前邮箱")
        return "failed"

    usms8_enabled = (
        login_identifier_type == "email"
        and not manual_configured
        and _rt_env_flag("USMS8_RT_ADD_PHONE_ENABLED", "1")
    )
    if _rt_has_phone_request_rate_limit(page):
        if manual_configured:
            if email_add_phone_state.get("entry"):
                if _rt_retry_manual_phone_after_rate_limit(
                    page,
                    email_add_phone_state,
                    proxy_url=proxy_url,
                ):
                    return "submitted"
                return "failed"
            _log("      [RT-MANUAL-PHONE] OpenAI 提示手机号验证请求过多，但没有当前手动手机号上下文")
            _rt_sleep_after_phone_rate_limit("RT-MANUAL-PHONE")
            return "failed"
        if usms8_enabled and email_add_phone_state.get("entry"):
            if _rt_retry_same_usms8_phone_after_rate_limit(
                page,
                email_add_phone_state,
                proxy_url=proxy_url,
            ):
                return "submitted"
            return "failed"
        _log("      [RT] OpenAI 提示手机号验证请求过多，停止本次 refresh_token 获取")
        _rt_sleep_after_phone_rate_limit("RT")
        return "failed"

    if manual_configured:
        # Manual pool is authoritative for browser OAuth fallback too; do not
        # fall through to usms8 while operator-provided numbers exist/exhaust.
        if _rt_submit_email_add_phone_with_manual_pool(page, email_add_phone_state, proxy_url=proxy_url):
            return "submitted"
        _log("      [RT-MANUAL-PHONE] 邮箱 RT add-phone 接码流程未完成")
        return "failed"

    if usms8_enabled:
        # Once OpenAI requires add-phone for an email account, complete that
        # state directly with usms8 instead of restarting the OAuth authorize URL.
        if _rt_submit_email_add_phone_with_usms8(page, email_add_phone_state, proxy_url=proxy_url):
            return "submitted"
        _log("      [RT-USMS8] 邮箱 RT add-phone 接码流程未完成")
        return "failed"

    for sel in [
        'a:has-text("Skip")', 'button:has-text("Skip")',
        'a:has-text("Not now")', 'button:has-text("Not now")',
        'a:has-text("Maybe later")', 'button:has-text("Maybe later")',
        'a:has-text("Skip for now")', 'button:has-text("Skip for now")',
        '[data-testid*="skip"]',
        'a[href*="skip"]',
    ]:
        try:
            b = page.query_selector(sel)
            if b and b.is_visible():
                b.click()
                _log(f"      [RT] add-phone 跳过: {sel}")
                time.sleep(2)
                return "skipped"
        except Exception:
            pass

    # Non-email or no-usms8 legacy fallback: a few sessions can escape add-phone
    # by restarting the authorize URL. Email+usms8 paths never reach this branch.
    if not getattr(page, "_addphone_retry_done", False):
        page._addphone_retry_done = True
        retry_state = _retry_rt_authorize_after_add_phone(page, auth_url, code_captured)
        if retry_state == "callback":
            return "callback"
        if retry_state == "moved":
            page._addphone_dumped = False
            return "moved"

    if not getattr(page, "_addphone_gaveup", False):
        page._addphone_gaveup = True
        _log("      [RT] add-phone 找不到 Skip 按钮，提前放弃避免 240s 空等")
    return "break"


def _rt_has_otp_error(page) -> bool:
    try:
        if page.query_selector('text=/incorrect code|invalid code|wrong code|验证码不正确|验证码错误/i'):
            return True
    except Exception:
        pass
    try:
        text = page.inner_text("body", timeout=1000)
        return bool(re.search(r"incorrect code|invalid code|wrong code|验证码不正确|验证码错误", text, re.I))
    except Exception:
        return False


def _rt_click_phone_resend(page) -> bool:
    for sel in [
        'button[name="intent"][value="resend"]',
        'button[value="resend"]',
        'input[type="submit"][value="resend"]',
        'button:has-text("Resend")',
        'button:has-text("Send again")',
        'button:has-text("Try again")',
        'button:has-text("重新发送")',
        'button:has-text("重发")',
    ]:
        try:
            b = page.query_selector(sel)
            if b and b.is_visible():
                b.click()
                _log(f"      [RT-SMS] 已点击登录手机验证码重发: {sel}")
                time.sleep(1)
                return True
        except Exception:
            continue
    return False


def _rt_click_email_resend(page) -> bool:
    """Click OpenAI's email verification resend action after a rejected code."""
    for sel in [
        'button:has-text("Resend email")',
        'button:has-text("Send again")',
        'button:has-text("Try again")',
        'button:has-text("重新发送")',
        'button:has-text("重发")',
    ]:
        try:
            b = page.query_selector(sel)
            if b and b.is_visible():
                b.click()
                _log(f"      [RT-OTP] 已点击邮箱验证码重发: {sel}")
                time.sleep(1)
                return True
        except Exception:
            continue
    return False


def _rt_fill_otp_code(page, code: str) -> bool:
    for _ in range(5):
        try:
            single = page.query_selector('input[autocomplete="one-time-code"]:visible') or \
                     page.query_selector('input[inputmode="numeric"]:not([maxlength="1"]):visible')
        except Exception:
            single = None
        if single:
            try:
                single.click()
                time.sleep(0.2)
                try:
                    single.fill("")
                except Exception:
                    pass
                try:
                    single.type(code, delay=80)
                except Exception:
                    single.fill(code)
                return True
            except Exception:
                time.sleep(0.3)
                continue
        try:
            digits = page.query_selector_all('input[maxlength="1"][inputmode="numeric"]') or \
                     page.query_selector_all('input[maxlength="1"]')
        except Exception:
            digits = []
        if len(digits) >= 6:
            try:
                for i, ch in enumerate(code[:6]):
                    digits[i].click()
                    time.sleep(0.1)
                    try:
                        digits[i].type(ch, delay=80)
                    except Exception:
                        digits[i].fill(ch)
                return True
            except Exception:
                time.sleep(0.3)
                continue
    return False


def _rt_page_route(url: str) -> str:
    low = (url or "").lower()
    if "localhost:1455" in low and "code=" in low:
        return "callback"
    if "/email-verification" in low:
        return "email-verification"
    if "/log-in/password" in low:
        return "password"
    if "/log-in" in low:
        return "login"
    if "/add-email" in low:
        return "add-email"
    if "/phone-verification" in low:
        return "phone-verification"
    if "/add-phone" in low or "phone-number" in low:
        return "add-phone"
    if "/consent" in low or "/authorize" in low:
        return "authorize"
    return "other"


def _rt_page_signal(page) -> dict:
    """Return page-state signals for diagnosis without inspecting OTP value length."""
    url = getattr(page, "url", "") or ""
    signal = {
        "route": _rt_page_route(url),
        "url": url[:160],
        "hasOtpInput": False,
        "hasRetryAction": False,
        "hasSubmitAction": False,
        "errorText": "",
        "buttons": [],
    }
    try:
        data = page.evaluate(
            r"""() => {
                const visible = (el) => {
                    const rect = el?.getBoundingClientRect?.();
                    const style = window.getComputedStyle?.(el);
                    return Boolean(rect && rect.width > 0 && rect.height > 0 && style?.display !== 'none' && style?.visibility !== 'hidden');
                };
                const text = (el) => String(el?.innerText || el?.textContent || el?.value || el?.getAttribute?.('aria-label') || '')
                    .replace(/\s+/g, ' ')
                    .trim();
                const buttons = Array.from(document.querySelectorAll('button, [role="button"], input[type="submit"], a[role="button"]'))
                    .filter(visible)
                    .map(text)
                    .filter(Boolean)
                    .slice(0, 8);
                const errors = Array.from(document.querySelectorAll(
                    '.react-aria-FieldError, [slot="errorMessage"], [role="alert"], [id$="-error"], [class*="error"]'
                ))
                    .filter(visible)
                    .map(text)
                    .filter(Boolean);
                const bodyText = text(document.body).slice(0, 500);
                const retryPattern = /try again|retry|重试|oops,\s*an\s*error\s*occurred|something\s+went\s+wrong|unknown\s+error|operation\s+timed\s+out/i;
                const submitPattern = /continue|verify|confirm|submit|继续|验证|确认|提交/i;
                return {
                    hasOtpInput: Array.from(document.querySelectorAll(
                        'input[autocomplete="one-time-code"], input[inputmode="numeric"], input[maxlength="1"]'
                    )).some(visible),
                    hasRetryAction: buttons.some((value) => retryPattern.test(value)) || retryPattern.test(bodyText),
                    hasSubmitAction: buttons.some((value) => submitPattern.test(value)),
                    errorText: (errors[0] || (retryPattern.test(bodyText) ? bodyText : '') || '').slice(0, 160),
                    buttons,
                };
            }"""
        )
        if isinstance(data, dict):
            signal.update({k: v for k, v in data.items() if k in signal})
    except Exception:
        pass
    return signal


def _rt_log_page_signal(page, label: str) -> dict:
    signal = _rt_page_signal(page)
    _log(
        "      [RT] "
        f"{label}: route={signal.get('route')} "
        f"otp_input={bool(signal.get('hasOtpInput'))} "
        f"submit={bool(signal.get('hasSubmitAction'))} "
        f"retry={bool(signal.get('hasRetryAction'))} "
        f"buttons={signal.get('buttons') or []} "
        f"error={str(signal.get('errorText') or '')[:90]}"
    )
    return signal


def _rt_monitor_page_after_action(page, code_captured: dict, *, label: str, seconds: float = 8.0) -> str:
    """Monitor page transitions after a click; return callback/auth_retry/moved/still_verification."""
    deadline = time.time() + max(1.0, float(seconds or 8.0))
    last_key = ""
    outcome = "unknown"
    while time.time() < deadline:
        cur = getattr(page, "url", "") or ""
        if code_captured.get("url") or ("localhost:1455" in cur and "code=" in cur):
            if "localhost:1455" in cur and "code=" in cur:
                code_captured["url"] = cur
            _log(f"      [RT] {label} 页面监控: 捕获 callback")
            return "callback"
        signal = _rt_page_signal(page)
        key = json.dumps({
            "route": signal.get("route"),
            "retry": bool(signal.get("hasRetryAction")),
            "otp": bool(signal.get("hasOtpInput")),
            "submit": bool(signal.get("hasSubmitAction")),
            "buttons": signal.get("buttons") or [],
            "error": str(signal.get("errorText") or "")[:60],
        }, ensure_ascii=False, sort_keys=True)
        if key != last_key:
            _rt_log_page_signal(page, f"{label} 页面监控")
            last_key = key
        if signal.get("hasRetryAction"):
            return "auth_retry"
        if signal.get("route") not in ("email-verification", "other"):
            outcome = "moved"
        elif signal.get("route") == "email-verification":
            outcome = "still_verification"
        time.sleep(1)
    return outcome


def _rt_dom_fill_and_submit_otp(page, code: str) -> bool:
    """Fill and submit an OpenAI OTP page through native DOM events."""
    clean_code = "".join(ch for ch in str(code or "") if ch.isdigit())[:6]
    if len(clean_code) != 6:
        return False
    try:
        result = page.evaluate(
            r"""({ code }) => {
                const isVisible = (el) => {
                    if (!el || el.disabled || el.getAttribute('aria-disabled') === 'true') return false;
                    const rect = el.getBoundingClientRect?.();
                    const style = window.getComputedStyle?.(el);
                    return Boolean(rect && rect.width > 0 && rect.height > 0 && style?.visibility !== 'hidden' && style?.display !== 'none');
                };
                const nativeSet = (el, value) => {
                    const proto = el instanceof HTMLTextAreaElement ? HTMLTextAreaElement.prototype : HTMLInputElement.prototype;
                    const setter = Object.getOwnPropertyDescriptor(proto, 'value')?.set;
                    if (setter) setter.call(el, value);
                    else el.value = value;
                    el.dispatchEvent(new InputEvent('input', { bubbles: true, inputType: 'insertText', data: String(value || '') }));
                    el.dispatchEvent(new Event('change', { bubbles: true }));
                };
                const keyEvents = (el, value) => {
                    for (const ch of String(value || '')) {
                        try {
                            el.dispatchEvent(new KeyboardEvent('keydown', { key: ch, bubbles: true }));
                            el.dispatchEvent(new KeyboardEvent('keyup', { key: ch, bubbles: true }));
                        } catch {}
                    }
                };
                const actionText = (el) => String(el?.innerText || el?.textContent || el?.value || '').trim();
                const findSubmit = (root) => {
                    const scope = root?.querySelectorAll ? root : document;
                    const direct = Array.from(scope.querySelectorAll('button[type="submit"], input[type="submit"]')).find(isVisible);
                    if (direct) return direct;
                    return Array.from(scope.querySelectorAll('button, [role="button"], input[type="button"], input[type="submit"]'))
                        .find((el) => isVisible(el) && /verify|confirm|submit|continue|确认|验证|继续/i.test(actionText(el))) || null;
                };
                const simulateClick = (el) => {
                    if (!el) return false;
                    el.scrollIntoView?.({ behavior: 'auto', block: 'center' });
                    el.focus?.();
                    const opts = { bubbles: true, cancelable: true, view: window };
                    for (const type of ['pointerdown', 'mousedown', 'pointerup', 'mouseup', 'click']) {
                        try { el.dispatchEvent(new MouseEvent(type, opts)); } catch {}
                    }
                    return true;
                };

                const splitInputs = Array.from(document.querySelectorAll('input[maxlength="1"][inputmode="numeric"], input[maxlength="1"]'))
                    .filter(isVisible)
                    .slice(0, 6);
                let target = null;
                let mode = 'none';
                if (splitInputs.length >= 6) {
                    mode = 'split';
                    splitInputs.forEach((input, index) => {
                        input.focus?.();
                        nativeSet(input, code[index] || '');
                        keyEvents(input, code[index] || '');
                    });
                    target = splitInputs[0];
                } else {
                    target = Array.from(document.querySelectorAll(
                        'input[autocomplete="one-time-code"], input[inputmode="numeric"]:not([maxlength="1"]), input[name*="code" i], input[id*="code" i]'
                    )).find(isVisible);
                    if (target) {
                        mode = 'single';
                        target.focus?.();
                        nativeSet(target, '');
                        nativeSet(target, code);
                        keyEvents(target, code);
                    }
                }
                if (!target) return { ok: false, filled: false, submitted: false, mode };
                const form = target.form || target.closest?.('form') || document.querySelector('form');
                const button = findSubmit(form) || findSubmit(document);
                const submitted = button ? simulateClick(button) : Boolean(form?.requestSubmit && (form.requestSubmit(), true));
                return { ok: true, filled: true, submitted, mode };
            }""",
            {"code": clean_code},
        )
        return bool(isinstance(result, dict) and result.get("ok") and result.get("filled"))
    except Exception:
        return False


def _rt_click_otp_submit(page, *, log_label: str = "OTP 提交") -> bool:
    """Click the visible OTP submit action with Playwright, matching a real browser click."""
    for sel in [
        'button[type="submit"]',
        'button:has-text("Continue")',
        'button:has-text("Verify")',
        'button:has-text("Confirm")',
        'input[type="submit"]',
    ]:
        try:
            button = page.query_selector(sel)
            if button and button.is_visible():
                button.click()
                _log(f"      [RT] {log_label}")
                time.sleep(1)
                return True
        except Exception:
            continue
    return False


def _rt_dump_email_verification_state(page) -> dict:
    """Return a compact, log-safe snapshot of the current email verification UI."""
    try:
        data = page.evaluate(
            r"""() => {
                const text = (el) => String(el?.innerText || el?.textContent || el?.value || '')
                    .replace(/\s+/g, ' ')
                    .trim();
                const visible = (el) => {
                    const rect = el?.getBoundingClientRect?.();
                    const style = window.getComputedStyle?.(el);
                    return Boolean(rect && rect.width > 0 && rect.height > 0 && style?.display !== 'none' && style?.visibility !== 'hidden');
                };
                const inputs = Array.from(document.querySelectorAll('input, textarea')).filter(visible).map((el) => ({
                    type: el.getAttribute('type') || '',
                    name: el.getAttribute('name') || '',
                    autocomplete: el.getAttribute('autocomplete') || '',
                    inputmode: el.getAttribute('inputmode') || '',
                    maxlength: el.getAttribute('maxlength') || '',
                    valueLength: String(el.value || '').length,
                })).slice(0, 12);
                const buttons = Array.from(document.querySelectorAll('button, [role="button"], input[type="submit"]')).filter(visible).map((el) => ({
                    text: text(el).slice(0, 60),
                    type: el.getAttribute('type') || '',
                    disabled: Boolean(el.disabled || el.getAttribute('aria-disabled') === 'true'),
                })).slice(0, 12);
                const forms = Array.from(document.querySelectorAll('form')).map((el) => ({
                    action: el.getAttribute('action') || '',
                    method: el.getAttribute('method') || '',
                })).slice(0, 6);
                const alerts = Array.from(document.querySelectorAll('[role="alert"], [data-testid*="error" i], .error, [class*="error" i]'))
                    .filter(visible)
                    .map((el) => text(el).slice(0, 120))
                    .filter(Boolean)
                    .slice(0, 6);
                return {
                    title: document.title || '',
                    path: location.pathname || '',
                    bodyText: text(document.body).slice(0, 240),
                    inputs,
                    buttons,
                    forms,
                    alerts,
                };
            }"""
        )
        return data if isinstance(data, dict) else {}
    except Exception as exc:
        return {"error": str(exc)[:120]}


def _fetch_openai_phone_login_otp(
    phone_number: str,
    activation_id: str,
    *,
    country_id: str = "",
    country_label: str = "",
    proxy_url: str = "",
    page=None,
    ignored_codes: set[str] | None = None,
) -> str:
    if not activation_id:
        _log("      [RT-SMS] 缺少 HeroSMS activation_id，无法接收登录手机验证码")
        return ""
    try:
        from config import Config
        from herosms_provider import HeroSmsProvider, PhoneActivation
    except ImportError as e:
        _log(f"      [RT-SMS] HeroSMS provider 不可用: {e}")
        return ""
    try:
        cfg_path = os.path.join(_REPO_DIR, "CTF-reg", "config.paypal-proxy.json")
        cfg = Config.from_file(cfg_path)
        provider = HeroSmsProvider(getattr(cfg, "phone_sms", None), http_proxy=proxy_url)
        activation = PhoneActivation(
            activation_id=str(activation_id),
            phone_number=str(phone_number or ""),
            country_id=int(float(str(country_id or provider.country_id or 0))),
            country_label=str(country_label or provider.country_label or ""),
            service_code=provider.service_code,
        )
        reactivated = False
        if hasattr(provider, "reactivate"):
            try:
                activation = provider.reactivate(activation)
                reactivated = True
                _log("      [RT-SMS] HeroSMS 已 reactivate 注册手机号订单用于登录短信")
            except Exception as exc:
                _log(f"      [RT-SMS] HeroSMS reactivate 失败，改用 setStatus(3): {str(exc)[:120]}")
        if not reactivated:
            try:
                provider.request_additional_sms(activation)
                _log("      [RT-SMS] 已请求 HeroSMS 发送登录验证码短信")
            except Exception as exc:
                _log(f"      [RT-SMS] 请求新短信失败，继续轮询现有订单: {str(exc)[:120]}")
        ignored = {str(code).strip() for code in (ignored_codes or set()) if str(code).strip()}
        total_windows = max(1, int(getattr(provider, "code_timeout_windows", 1) or 1))
        last_error: Exception | None = None
        for window_index in range(1, total_windows + 1):
            try:
                return provider.poll_code(
                    activation,
                    timeout=getattr(provider, "code_wait_seconds", None),
                    interval=getattr(provider, "code_poll_interval_seconds", None),
                    max_rounds=getattr(provider, "code_poll_rounds", None),
                    ignored_codes=ignored,
                )
            except TypeError as exc:
                if "ignored_codes" not in str(exc):
                    raise
                code = provider.poll_code(
                    activation,
                    timeout=getattr(provider, "code_wait_seconds", None),
                    interval=getattr(provider, "code_poll_interval_seconds", None),
                    max_rounds=getattr(provider, "code_poll_rounds", None),
                )
                if code not in ignored:
                    return code
                last_error = TimeoutError(f"HeroSMS 仍返回已拒绝的旧登录验证码: {code}")
            except TimeoutError as exc:
                last_error = exc
            if window_index >= total_windows:
                break
            if page is not None:
                _rt_click_phone_resend(page)
            try:
                provider.request_additional_sms(activation)
            except Exception as exc:
                _log(f"      [RT-SMS] 超时窗口后请求新短信失败: {str(exc)[:120]}")
        raise last_error or TimeoutError("HeroSMS 等登录验证码超时")
    except TimeoutError:
        _log("      [RT-SMS] HeroSMS 等登录验证码超时")
        return ""
    except Exception as e:
        _log(f"      [RT-SMS] HeroSMS 取登录验证码异常: {e}")
        return ""


def _rt_page_has_rendered_auth_content(page) -> bool:
    """Detect whether the auth shell has rendered real login/consent content."""
    try:
        body_text = page.inner_text("body", timeout=1000)
    except TypeError:
        try:
            body_text = page.inner_text("body")
        except Exception:
            body_text = ""
    except Exception:
        body_text = ""
    if str(body_text or "").strip():
        return True

    # A blank OpenAI auth shell often has no visible text yet; visible controls
    # are enough to treat the page as rendered and let the normal flow continue.
    for selector in ("input", "button", 'a[role="button"]', '[role="button"]', "form"):
        try:
            item = page.query_selector(selector)
            if item and (not hasattr(item, "is_visible") or item.is_visible()):
                return True
        except Exception:
            continue
    return False


def _rt_authorize_page_needs_retry(page) -> bool:
    """Return True when authorize navigation stayed blank or aborted."""
    cur = str(getattr(page, "url", "") or "").strip().lower()
    if not cur or cur == "about:blank":
        return True
    if "auth.openai.com" in cur and not _rt_page_has_rendered_auth_content(page):
        return True
    return False


def _goto_rt_authorize_with_retries(page, auth_url: str, max_failures: int = 5) -> None:
    """Open the Codex authorize URL, retrying transient blank auth renders."""
    failures = 0
    while True:
        _log("      [RT] 打开 Codex authorize URL ...")
        try:
            page.goto(auth_url, wait_until="domcontentloaded", timeout=30000)
        except Exception as e_nav:
            _log(f"      [RT] goto 异常: {str(e_nav)[:120]}")
        time.sleep(3)
        _log(f"      [RT] 当前 URL: {str(getattr(page, 'url', '') or '')[:120]}")

        if not _rt_authorize_page_needs_retry(page):
            return

        failures += 1
        _safe_screenshot(page, "/tmp/rt_authorize_blank.png")
        if failures >= max(1, int(max_failures or 5)):
            _log(f"      [RT] authorize 页面连续 {failures} 次空白/中止，继续后续流程")
            return
        _log(f"      [RT] authorize 页面空白/中止，重新打开 auth_url ({failures}/{max_failures})")
        time.sleep(1)


def _oauth_token_exchange_error_is_transient(error: Exception) -> bool:
    text = str(error or "").lower()
    return any(
        marker in text
        for marker in (
            "curl: (7)",
            "curl: (28)",
            "curl: (35)",
            "curl: (52)",
            "curl: (56)",
            "tls connect",
            "unexpected eof",
            "connection reset",
            "broken pipe",
            "timed out",
            "timeout",
        )
    )


def _rt_error_is_identity_provider_mismatch(error: Exception) -> bool:
    """Detect the about-you/password mismatch that needs a signup-style repair pass."""
    text = str(error or "").lower()
    return "identity_provider_mismatch" in text or "codex_about_you_identity_provider_mismatch" in text


def _rt_apply_protocol_oauth_proxy(cfg, log_prefix: str) -> str:
    """Keep protocol OAuth off the payment proxy unless explicitly overridden."""
    protocol_proxy_url = str(
        os.getenv("RT_PROTOCOL_OAUTH_PROXY_URL")
        or os.getenv("RT_PROTOCOL_PROXY_URL")
        or ""
    ).strip()
    cfg.proxy = protocol_proxy_url
    if protocol_proxy_url:
        _log(f"      [{log_prefix}] 协议 OAuth 使用专用代理: {_describe_proxy_cfg(protocol_proxy_url)}")
    else:
        _log(f"      [{log_prefix}] 协议 OAuth 使用系统网络（不继承支付代理）")
    return protocol_proxy_url


def _exchange_oauth_code_for_refresh_token(
    *,
    codex_client_id: str,
    code: str,
    codex_redirect: str,
    verifier: str,
    proxy_url: str = "",
) -> str:
    from curl_cffi.requests import Session as CffiSession

    attempts = []
    if proxy_url:
        attempts.append((proxy_url, "proxy"))
    attempts.append(("", "direct"))

    for index, (attempt_proxy, label) in enumerate(attempts, 1):
        try:
            http_rt = CffiSession(impersonate="chrome136")
            _apply_proxy_to_http_session(http_rt, attempt_proxy)
            r = http_rt.post(
                "https://auth.openai.com/oauth/token",
                data={
                    "grant_type": "authorization_code",
                    "client_id": codex_client_id,
                    "code": code,
                    "redirect_uri": codex_redirect,
                    "code_verifier": verifier,
                },
                headers={
                    "Content-Type": "application/x-www-form-urlencoded",
                    "Accept": "application/json",
                },
                timeout=30,
            )
            if r.status_code != 200:
                _log(f"      [RT] /oauth/token({label}): {r.status_code} {r.text[:200]}")
                if attempt_proxy and 500 <= int(r.status_code) < 600 and index < len(attempts):
                    _log("      [RT] /oauth/token 代理返回服务端错误，改用直连重试")
                    continue
                return ""
            tj = r.json()
            return tj.get("refresh_token", "") or ""
        except Exception as e_tok:
            _log(f"      [RT] /oauth/token({label}) 异常: {e_tok}")
            if attempt_proxy and index < len(attempts) and _oauth_token_exchange_error_is_transient(e_tok):
                _log("      [RT] /oauth/token 代理交换失败，改用直连重试")
                continue
            return ""

    return ""


def _exchange_refresh_token_with_protocol_oauth(
    *,
    email: str,
    password: str,
    mail_cfg: dict,
    proxy_url: str = "",
    oauth_client_id: str = "",
) -> str:
    """Use the CTF-reg protocol OAuth flow to get an RT before browser fallback."""
    target_email = str(email or "").strip()
    if not target_email:
        return ""

    try:
        from config import Config
        from mail_provider import MailProvider
        from auth_flow import AuthFlow
    except Exception as exc:
        _log(f"      [RT-PROTOCOL] 协议 OAuth 依赖不可用: {str(exc)[:140]}")
        return ""

    cfg_path = os.path.join(_REPO_DIR, "CTF-reg", "config.paypal-proxy.json")
    try:
        cfg = Config.from_file(cfg_path) if os.path.exists(cfg_path) else Config()
    except Exception as exc:
        _log(f"      [RT-PROTOCOL] 读取注册配置失败，使用内存配置继续: {str(exc)[:120]}")
        cfg = Config()

    if isinstance(mail_cfg, dict):
        catch_all_domain = str(mail_cfg.get("catch_all_domain") or "").strip()
        if catch_all_domain:
            cfg.mail.catch_all_domain = catch_all_domain
        catch_all_domains = mail_cfg.get("catch_all_domains")
        if isinstance(catch_all_domains, list):
            cfg.mail.catch_all_domains = catch_all_domains
    _rt_apply_protocol_oauth_proxy(cfg, "RT-PROTOCOL")

    env_updates = {
        "OAUTH_REFRESH_ONLY": "1",
        "OAUTH_CODEX_RT_BEFORE_CALLBACK": "1",
        "OAUTH_CODEX_RT_EXCHANGE": "0",
        "OAUTH_CODEX_RT_SINGLE_ATTEMPT": "1",
        "OAUTH_CODEX_PROMPT": "",
        "OAUTH_EXCHANGE_BEFORE_CALLBACK": "0",
        "SKIP_OAUTH_TOKEN_EXCHANGE": "1",
        "OAUTH_ALLOW_GENERIC_TOKEN_EXCHANGE": "0",
        "OAUTH_ALLOW_GENERIC_TOKEN_BRUTE_FORCE": "0",
        "OAUTH_CODEX_CLIENT_ID": _resolve_codex_oauth_client_id(oauth_client_id),
    }
    _log("      [RT-PROTOCOL] 邮箱账号优先走协议 OAuth 获取 refresh_token ...")
    flow = None

    def _run_protocol_login_attempt(*, signup_probe: bool = False):
        """Run one protocol-login attempt; signup_probe re-enters the original signup OTP branch."""
        nonlocal flow
        attempt_env = dict(env_updates)
        if signup_probe:
            attempt_env["LOCALAUTH_EXISTING_LOGIN_USE_LOGIN_HINT"] = "0"
        with _rt_temporary_env(attempt_env):
            mail = MailProvider(getattr(cfg.mail, "catch_all_domain", ""), proxy=str(cfg.proxy or ""))
            outlook_account, outlook_selected, outlook_reason = _rt_outlook_account_for_protocol_oauth(target_email)
            if outlook_selected:
                if not outlook_account:
                    _log(f"      [RT-PROTOCOL] Outlook 账号池无法绑定目标邮箱，浏览器兜底: {outlook_reason}")
                    return None
                from outlook_otp_provider import OutlookOtpProvider

                # Bind the exact checked-out mailbox so protocol OTP polling
                # does not reserve the next Outlook account from the pool.
                mail._outlook_provider = OutlookOtpProvider(outlook_account, http_proxy=str(cfg.proxy or ""))
                mail.current_email = target_email
                _log(f"      [RT-PROTOCOL] Outlook 协议 OAuth 绑定目标邮箱: {target_email.lower()}")
            flow = AuthFlow(cfg)
            flow._protocol_usms8_bound_email = target_email
            _install_protocol_usms8_add_phone_handler(flow)
            return flow.run_protocol_login(mail, target_email, password=password or "")

    try:
        try:
            result = _run_protocol_login_attempt(signup_probe=False)
        except Exception as exc:
            if not _rt_error_is_identity_provider_mismatch(exc):
                raise
            _log("      [RT-PROTOCOL] about-you 命中 identity_provider_mismatch，改走 signup 初始流程补全资料后重试")
            result = _run_protocol_login_attempt(signup_probe=True)
    except Exception as exc:
        _log(f"      [RT-PROTOCOL] 协议 OAuth 未获得 RT，准备浏览器兜底: {str(exc)[:180]}")
        return ""
    if result is None:
        return ""

    rt = str(getattr(result, "refresh_token", "") or "").strip()
    if rt:
        _rt_persist_email_bound_usms8_phone(
            target_email,
            getattr(flow, "_protocol_usms8_add_phone_state", {}) or {},
        )
        _log(f"      [RT-PROTOCOL] ✅ 协议 OAuth 获得 refresh_token 长度={len(rt)}")
        return rt
    _log("      [RT-PROTOCOL] 协议 OAuth 返回空 refresh_token，准备浏览器兜底")
    return ""


def _exchange_refresh_token_with_phone_protocol_oauth(
    *,
    phone_number: str,
    password: str,
    mail_cfg: dict,
    bound_email: str = "",
    proxy_url: str = "",
    oauth_client_id: str = "",
    phone_activation_id: str = "",
    phone_country_id: str = "",
    phone_country_label: str = "",
) -> str:
    """Use phone+password protocol OAuth for phone-created accounts before browser fallback."""
    target_phone = str(phone_number or "").strip()
    if not target_phone:
        return ""

    try:
        from config import Config
        from mail_provider import MailProvider
        from auth_flow import AuthFlow
    except Exception as exc:
        _log(f"      [RT-PHONE-PROTOCOL] 协议 OAuth 依赖不可用: {str(exc)[:140]}")
        return ""

    cfg_path = os.path.join(_REPO_DIR, "CTF-reg", "config.paypal-proxy.json")
    try:
        cfg = Config.from_file(cfg_path) if os.path.exists(cfg_path) else Config()
    except Exception as exc:
        _log(f"      [RT-PHONE-PROTOCOL] 读取注册配置失败，使用内存配置继续: {str(exc)[:120]}")
        cfg = Config()

    if isinstance(mail_cfg, dict):
        catch_all_domain = str(mail_cfg.get("catch_all_domain") or "").strip()
        if catch_all_domain:
            cfg.mail.catch_all_domain = catch_all_domain
        catch_all_domains = mail_cfg.get("catch_all_domains")
        if isinstance(catch_all_domains, list):
            cfg.mail.catch_all_domains = catch_all_domains
    _rt_apply_protocol_oauth_proxy(cfg, "RT-PHONE-PROTOCOL")

    env_updates = {
        "OAUTH_REFRESH_ONLY": "1",
        "OAUTH_CODEX_RT_BEFORE_CALLBACK": "1",
        "OAUTH_CODEX_RT_EXCHANGE": "0",
        "OAUTH_CODEX_RT_SINGLE_ATTEMPT": "1",
        "OAUTH_CODEX_PROMPT": "",
        "OAUTH_EXCHANGE_BEFORE_CALLBACK": "0",
        "SKIP_OAUTH_TOKEN_EXCHANGE": "1",
        "OAUTH_ALLOW_GENERIC_TOKEN_EXCHANGE": "0",
        "OAUTH_ALLOW_GENERIC_TOKEN_BRUTE_FORCE": "0",
        "OAUTH_CODEX_CLIENT_ID": _resolve_codex_oauth_client_id(oauth_client_id),
    }
    _log("      [RT-PHONE-PROTOCOL] 手机号账号优先走手机号+密码协议 OAuth 获取 refresh_token ...")
    flow = None
    bound_email = str(bound_email or "").strip()

    def _phone_login_otp_handler(_flow, timeout=180, ignored_codes=None):
        """Bridge AuthFlow's phone OTP wait to the original HeroSMS activation."""
        code = _fetch_openai_phone_login_otp(
            target_phone,
            phone_activation_id,
            country_id=phone_country_id,
            country_label=phone_country_label,
            proxy_url=proxy_url,
            ignored_codes=ignored_codes or set(),
        )
        if not code:
            raise TimeoutError("HeroSMS 未返回手机号登录验证码")
        return code

    try:
        with _rt_temporary_env(env_updates):
            mail = MailProvider(getattr(cfg.mail, "catch_all_domain", ""), proxy=str(cfg.proxy or ""))
            if bound_email:
                outlook_account, outlook_selected, outlook_reason = _rt_outlook_account_for_protocol_oauth(bound_email)
                if outlook_selected:
                    if not outlook_account:
                        _log(f"      [RT-PHONE-PROTOCOL] 绑定邮箱无法匹配 Outlook 池，浏览器兜底: {outlook_reason}")
                        return ""
                    from outlook_otp_provider import OutlookOtpProvider

                    # This only binds the OTP mailbox for add-email; the login
                    # identity remains the phone number.
                    mail._outlook_provider = OutlookOtpProvider(outlook_account, http_proxy=str(cfg.proxy or ""))
                    mail.current_email = bound_email
                    _log(f"      [RT-PHONE-PROTOCOL] 绑定邮箱 OTP 使用 Outlook: {bound_email.lower()}")
            flow = AuthFlow(cfg)
            flow.phone_login_otp_handler = _phone_login_otp_handler
            result = flow.run_phone_protocol_login(
                mail,
                target_phone,
                password=password or "",
                bound_email=bound_email,
                phone_activation_id=phone_activation_id,
                phone_country_id=phone_country_id,
                phone_country_label=phone_country_label,
            )
    except Exception as exc:
        _log(f"      [RT-PHONE-PROTOCOL] 协议 OAuth 未获得 RT，准备浏览器兜底: {str(exc)[:180]}")
        return ""

    rt = str(getattr(result, "refresh_token", "") or "").strip()
    if rt:
        _log(f"      [RT-PHONE-PROTOCOL] ✅ 协议 OAuth 获得 refresh_token 长度={len(rt)}")
        return rt
    _log("      [RT-PHONE-PROTOCOL] 协议 OAuth 返回空 refresh_token，准备浏览器兜底")
    return ""


def _rt_outlook_account_for_protocol_oauth(target_email: str) -> tuple[dict | None, bool, str]:
    """Return the exact Outlook pool account for protocol OAuth, if Outlook is active."""
    email_key = str(target_email or "").strip().lower()
    if not email_key:
        return None, False, "empty_email"
    if _rt_icloud_otp_forced_for_email(email_key):
        return None, False, "icloud_source_forced"
    try:
        from outlook_otp_provider import outlook_otp_config
    except Exception:
        return None, False, "provider_unavailable"
    try:
        if not outlook_otp_config.is_enabled():
            return None, False, "outlook_disabled"
        state = outlook_otp_config.load_state()
        accounts = state.get("accounts", []) if isinstance(state, dict) else []
        for account in accounts:
            if not isinstance(account, dict):
                continue
            if str(account.get("email") or "").strip().lower() != email_key:
                continue
            if str(account.get("status") or "").strip().lower() == "failed":
                return None, True, f"{email_key} status=failed"
            if not account.get("client_id") or not account.get("refresh_token"):
                return None, True, f"{email_key} missing client_id/refresh_token"
            return dict(account), True, "matched"
        return None, True, f"{email_key} not_found"
    except Exception as exc:
        return None, True, f"state_error: {str(exc)[:120]}"


def _rt_should_skip_protocol_oauth_for_outlook_source(target_email: str) -> bool:
    """Skip only when Outlook is active but the target mailbox cannot be bound exactly."""
    account, outlook_selected, reason = _rt_outlook_account_for_protocol_oauth(target_email)
    if not outlook_selected:
        return False
    if account:
        _log(f"      [RT-PROTOCOL] Outlook 邮箱池账号将走协议 OAuth: {str(target_email or '').strip().lower()}")
        return False
    _log(f"      [RT-PROTOCOL] Outlook 账号池未匹配目标邮箱，跳过协议 OAuth: {reason}")
    return True


def _exchange_refresh_token_with_session(email: str, password: str, mail_cfg: dict,
                                          proxy_url: str = "",
                                          oauth_client_id: str = "",
                                          account_identifier_type: str = "email",
                                          account_identifier: str = "",
                                          phone_number: str = "",
                                          phone_activation_id: str = "",
                                          phone_country_id: str = "",
                                          phone_country_label: str = "") -> str:
    """
    支付成功后重新登录换 refresh_token。
    流程：
      1. Camoufox 打开 Codex authorize URL
      2. 重定向到 auth.openai.com/log-in
      3. 按 account_identifier_type 填邮箱或手机号 → 继续 → 填密码 → 继续
      4. 可能触发 Turnstile / 邮箱 OTP / 手机 OTP
      5. workspace/select (选择默认 workspace)
      6. 自动 authorize Codex client → localhost callback
      7. POST /oauth/token 换 refresh_token
    """
    import base64 as _b64
    import hashlib as _hashlib
    import secrets as _secrets
    import tempfile as _tmp
    import shutil as _sh
    from urllib.parse import urlparse as _urlparse, urlencode as _urlencode, parse_qs as _parse_qs

    def _b64url_nopad(raw: bytes) -> str:
        return _b64.urlsafe_b64encode(raw).decode().rstrip("=")

    no_phone_only = _rt_no_phone_only_enabled()
    login_identifier_type = "phone" if str(account_identifier_type or "").strip().lower() == "phone" else "email"
    login_phone_number = (phone_number or (account_identifier if login_identifier_type == "phone" else "") or "").strip()
    login_email = (email or (account_identifier if login_identifier_type == "email" else "") or "").strip()
    if no_phone_only and login_identifier_type == "phone":
        if not login_email:
            _log("      [RT-NO-PHONE] 手机号账号没有绑定邮箱，无法执行无手机号补 RT")
            return ""
        _log("      [RT-NO-PHONE] 手机号账号改用绑定邮箱登录，跳过手机号协议和短信")
        login_identifier_type = "email"
        login_phone_number = ""
    if login_identifier_type == "phone" and not login_phone_number:
        _log("      [RT] 手机号登录缺少 phone_number/account_identifier，回退邮箱登录")
        login_identifier_type = "email"
    if login_identifier_type == "email" and not login_email:
        _log("      [RT] 邮箱登录缺少 email")
        return ""

    phone_protocol_first = False
    email_protocol_first = False
    if login_identifier_type == "email":
        email_protocol_first = _rt_env_flag("RT_EMAIL_PROTOCOL_OAUTH_FIRST", "1")
    elif login_identifier_type == "phone":
        phone_protocol_first = (not no_phone_only) and _rt_env_flag("RT_PHONE_PROTOCOL_OAUTH_FIRST", "1")

    if phone_protocol_first and login_phone_number:
        rt = _exchange_refresh_token_with_phone_protocol_oauth(
            phone_number=login_phone_number,
            password=password or "",
            mail_cfg=mail_cfg or {},
            bound_email=login_email,
            proxy_url=proxy_url,
            oauth_client_id=oauth_client_id,
            phone_activation_id=phone_activation_id,
            phone_country_id=phone_country_id,
            phone_country_label=phone_country_label,
        )
        if rt:
            return rt
        _log("      [RT] 手机号协议 OAuth 主路径失败，继续浏览器兜底")

    if email_protocol_first and login_email:
        if _rt_should_skip_protocol_oauth_for_outlook_source(login_email):
            _log("      [RT] Outlook 邮箱池账号直接走浏览器 RT 兜底")
        else:
            rt = _exchange_refresh_token_with_protocol_oauth(
                email=login_email,
                password=password or "",
                mail_cfg=mail_cfg or {},
                proxy_url=proxy_url,
                oauth_client_id=oauth_client_id,
            )
            if rt:
                return rt
            _log("      [RT] 协议 OAuth 主路径失败，继续浏览器兜底")

    codex_client_id = _resolve_codex_oauth_client_id(oauth_client_id)
    codex_redirect = "http://localhost:1455/auth/callback"
    codex_state = _b64url_nopad(_secrets.token_bytes(24))
    verifier = _b64url_nopad(_secrets.token_bytes(64))
    challenge = _b64url_nopad(_hashlib.sha256(verifier.encode()).digest())
    auth_url = "https://auth.openai.com/oauth/authorize?" + _urlencode({
        "client_id": codex_client_id,
        "response_type": "code",
        "redirect_uri": codex_redirect,
        "scope": "openid email profile offline_access",
        "state": codex_state,
        "code_challenge": challenge,
        "code_challenge_method": "S256",
        "id_token_add_organizations": "true",
        "codex_cli_simplified_flow": "true",
    })

    # Camoufox proxy
    cf_proxy = None
    if proxy_url:
        pp = _urlparse(proxy_url)
        if pp.scheme in ("socks5", "socks5h") and pp.username:
            import socket as _sock
            relay_port = 18899
            try:
                with _sock.create_connection(("127.0.0.1", relay_port), timeout=2):
                    pass
                cf_proxy = {"server": f"socks5://127.0.0.1:{relay_port}"}
            except Exception:
                pass
        else:
            cf_proxy = {"server": f"{pp.scheme}://{pp.hostname}:{pp.port}",
                        "username": pp.username or "", "password": pp.password or ""}

    has_display = bool(os.environ.get("DISPLAY") or os.environ.get("WAYLAND_DISPLAY"))
    tmp_profile = _tmp.mkdtemp(prefix="rt_login_")
    code_captured = {"url": ""}

    try:
        from camoufox.sync_api import Camoufox
        from browserforge.fingerprints import Screen

        with Camoufox(
            headless=not has_display,
            humanize=False,
            persistent_context=True,
            user_data_dir=tmp_profile,
            os="windows",
            screen=Screen(max_width=1920, max_height=1080),
            proxy=cf_proxy,
            geoip=True,
            locale="en-US",
        ) as ctx:
            page = ctx.pages[0] if ctx.pages else ctx.new_page()

            # localhost 拦截
            def _intercept(route):
                url = route.request.url
                if "localhost:1455" in url and "code=" in url:
                    code_captured["url"] = url
                    _log("      [RT] 拦截 callback: code=<redacted>")
                try:
                    route.fulfill(status=200, content_type="text/html", body="<html>OK</html>")
                except Exception:
                    try: route.abort()
                    except Exception: pass
            page.route("http://localhost:1455/**", _intercept)

            # [1] goto Codex authorize → 触发登录；auth 前端偶发空白时先重开。
            _goto_rt_authorize_with_retries(page, auth_url)

            # [2] 填登录身份：手机号注册账号必须走手机号入口，邮箱账号保持原路径。
            identity_submit_ts = time.time()
            if login_identifier_type == "phone":
                if not _submit_rt_phone(
                    page,
                    login_phone_number,
                    country_id=phone_country_id,
                    country_label=phone_country_label,
                    log_label="手机号提交",
                ):
                    return ""
            else:
                if not _submit_rt_email(page, login_email, log_label="邮箱提交"):
                    return ""

            # [3] 填密码；无密码账号必须显式切到 one-time-code，否则会卡在 password 页。
            credential_submit_ts = 0.0
            credential_state = ""
            if (password or "").strip():
                credential_submit_ts = time.time()
                pwd_state = _submit_rt_password(page, password, wait_timeout=20000)
                credential_state = pwd_state
                if pwd_state == "retry_page":
                    _log("      [RT] 登录密码阶段遇到 auth 错误页，尝试点击重试")
                    if not _rt_click_auth_retry(page, log_label="auth 错误页，点击重试"):
                        _log("      [RT] auth 错误页未找到 Try again 按钮")
                    _safe_screenshot(page, "/tmp/rt_pwd_skip.png")
            else:
                credential_submit_ts = time.time()
                if not _click_rt_passwordless_login(page):
                    _log("      [RT] 无密码账号未找到一次性验证码入口，继续观察页面")
                    _safe_screenshot(page, "/tmp/rt_pwd_skip.png")
                    credential_state = "missing"
                else:
                    credential_state = "submitted"

            # [4] 处理 OTP / Turnstile / 各种中间页
            _log(f"      [RT] 登录步骤后 URL: {page.url[:120]}")
            _safe_screenshot(page, "/tmp/rt_after_pwd.png")
            # 最长等 4 分钟看能不能到 localhost callback
            end = time.time() + 240
            otp_sent_ts = _rt_initial_email_otp_issued_after(
                identity_submit_ts=identity_submit_ts,
                credential_submit_ts=credential_submit_ts,
                credential_state=credential_state,
                email_otp_page=_rt_is_email_otp_challenge_page(page),
            )
            otp_fetched = False
            email_otp_attempts = 0
            email_ignored_codes: set[str] = set()
            email_last_otp = ""
            phone_otp_fetched = False
            phone_otp_attempts = 0
            phone_ignored_codes: set[str] = set()
            phone_last_otp = ""
            otp_submitted_ts = 0.0
            email_verification_dumped = False
            email_add_phone_state: dict = {}
            auth_retry_attempts = 0
            auth_timeout_retry_attempts = 0
            last_url = ""
            last_log_ts = 0.0
            while time.time() < end:
                if code_captured["url"]:
                    break
                if "localhost:1455" in page.url and "code=" in page.url:
                    code_captured["url"] = page.url
                    break
                cur = page.url
                # URL 变化或每 15s 打印一次
                now = time.time()
                if cur != last_url or (now - last_log_ts) > 15:
                    _log(f"      [RT] URL: {cur[:140]}")
                    last_url = cur
                    last_log_ts = now
                if _rt_resume_authorize_after_email_verified(page, auth_url):
                    otp_fetched = False
                    email_otp_attempts = 0
                    email_last_otp = ""
                    phone_otp_fetched = False
                    phone_last_otp = ""
                    otp_sent_ts = time.time()
                    time.sleep(1)
                    continue
                if _rt_is_auth_retry_error_page(page):
                    is_timeout_error = _rt_is_auth_timeout_error_page(page)
                    if is_timeout_error:
                        auth_timeout_retry_attempts += 1
                        # Timeout is a transient OpenAI page state; keep the RT run alive
                        # while we retry this same OAuth chain.
                        end = max(end, time.time() + 240)
                        _log(f"      [RT] auth 页面 time out，第 {auth_timeout_retry_attempts} 次无限重试")
                    else:
                        auth_retry_attempts += 1
                        if auth_retry_attempts > 3:
                            _log("      [RT] auth 错误页重试超过上限，提前结束本次 refresh_token 获取")
                            break
                    _safe_screenshot(page, "/tmp/rt_auth_retry_error.png")
                    if not _rt_click_auth_retry(page, log_label="auth 错误页，点击重试"):
                        _log("      [RT] auth 错误页未找到 Try again 按钮")
                        if is_timeout_error:
                            _rt_reopen_auth_after_timeout(
                                page,
                                auth_url,
                                attempt=auth_timeout_retry_attempts,
                            )
                        else:
                            break
                    _rt_mark_last_codes_ignored_after_auth_retry(
                        email_ignored_codes,
                        email_last_otp,
                        phone_ignored_codes,
                        phone_last_otp,
                    )
                    otp_fetched = False
                    email_otp_attempts = 0
                    email_last_otp = ""
                    phone_otp_fetched = False
                    phone_last_otp = ""
                    otp_sent_ts = time.time()
                    time.sleep(1)
                    continue
                # Phone-login accounts can be asked to bind an email before the
                # normal email OTP page appears; fill the bound email and reset
                # the OTP timer so the next code comes from this submission.
                if _rt_has_add_email_registered_error(page):
                    _log("      [RT] 绑定邮箱已注册，准备换 iCloud 邮箱")
                    return ""
                if _rt_is_add_email_page(page):
                    if not login_email:
                        _log("      [RT] add-email 页面出现，但账号没有 bound email")
                        return ""
                    if not _submit_rt_add_email(page, login_email, wait_timeout=1200):
                        _safe_screenshot(page, "/tmp/rt_add_email_failed.png")
                        return ""
                    time.sleep(1)
                    if _rt_has_add_email_registered_error(page):
                        _log("      [RT] 绑定邮箱已注册，准备换 iCloud 邮箱")
                        return ""
                    otp_sent_ts = time.time()
                    otp_fetched = False
                    email_otp_attempts = 0
                    email_ignored_codes = set()
                    email_last_otp = ""
                    phone_otp_fetched = False
                    time.sleep(1)
                    continue
                # 登录入口页可能在 authorize 重试后回退，按原账号身份重新提交。
                if "/log-in" in cur and "/log-in/password" not in cur and not _rt_is_phone_verification_page(page):
                    if login_identifier_type == "phone":
                        resubmitted = _submit_rt_phone(
                            page,
                            login_phone_number,
                            country_id=phone_country_id,
                            country_label=phone_country_label,
                            wait_timeout=1200,
                            log_label="authorize 重试后手机号重新提交",
                            log_failure=False,
                        )
                    else:
                        resubmitted = _submit_rt_email(
                            page,
                            login_email,
                            wait_timeout=1200,
                            log_label="authorize 重试后邮箱重新提交",
                            log_failure=False,
                        )
                    if resubmitted:
                        otp_fetched = False
                        email_otp_attempts = 0
                        email_ignored_codes = set()
                        email_last_otp = ""
                        phone_otp_fetched = False
                        phone_last_otp = ""
                        otp_sent_ts = time.time()
                        continue
                if "/log-in/password" in cur:
                    if (password or "").strip():
                        pwd_state = _submit_rt_password(page, password, wait_timeout=1500, log_failure=False)
                        if pwd_state == "submitted":
                            otp_fetched = False
                            email_otp_attempts = 0
                            email_ignored_codes = set()
                            phone_otp_fetched = False
                            otp_sent_ts = time.time()
                            continue
                        if pwd_state == "retry_page":
                            continue
                    else:
                        if not _click_rt_passwordless_login(page):
                            _log("      [RT] 仍停在密码页且无密码可填，本次 RT 获取提前放弃")
                            break
                        time.sleep(1)
                        continue
                if login_identifier_type == "email" and _rt_is_phone_verification_page(page):
                    if no_phone_only:
                        _log("      [RT-NO-PHONE] 邮箱登录进入手机验证码页，停止当前账号")
                        return ""
                    phone_provider = _rt_email_add_phone_provider(email_add_phone_state)
                    phone_log_prefix = "RT-MANUAL-PHONE" if phone_provider == "manual" else "RT-USMS8"
                    if not email_add_phone_state.get("entry"):
                        _log(f"      [{phone_log_prefix}] 邮箱 RT 进入手机验证码页，但没有接码上下文")
                        return ""
                    if phone_otp_fetched and _rt_has_otp_error(page):
                        if phone_last_otp:
                            phone_ignored_codes.add(phone_last_otp)
                        if phone_otp_attempts >= 3:
                            _log(f"      [{phone_log_prefix}] 手机 OTP 连续被拒，停止本次 refresh_token 获取")
                            _rt_discard_email_add_phone_entry(email_add_phone_state, "手机 OTP 连续被拒")
                            return ""
                        _rt_click_phone_resend(page)
                        phone_otp_fetched = False
                    if not phone_otp_fetched:
                        phone_otp_attempts += 1
                        otp_code = _rt_fetch_email_add_phone_otp(
                            email_add_phone_state,
                            ignored_codes=phone_ignored_codes,
                        )
                        if not otp_code:
                            _log(f"      [{phone_log_prefix}] 手机 OTP 获取超时，尝试点击重发后再等一次")
                            if _rt_click_phone_resend(page):
                                otp_code = _rt_fetch_email_add_phone_otp(
                                    email_add_phone_state,
                                    ignored_codes=phone_ignored_codes,
                                )
                        if not otp_code:
                            _rt_discard_email_add_phone_entry(email_add_phone_state, "手机 OTP 获取超时")
                            return ""
                        _log(f"      [{phone_log_prefix}] 手机 OTP 已获取 (len={len(otp_code)})")
                        filled = _rt_fill_otp_code(page, otp_code)
                        if filled:
                            time.sleep(0.5)
                            for sel in ['button[type="submit"]', 'button:has-text("Continue")',
                                        'button:has-text("Verify")']:
                                b = page.query_selector(sel)
                                if b and b.is_visible():
                                    b.click()
                                    _log(f"      [{phone_log_prefix}] 手机 OTP 提交")
                                    break
                            _rt_mark_email_add_phone_otp_success(email_add_phone_state, otp_code)
                            phone_last_otp = otp_code
                            phone_otp_fetched = True
                            time.sleep(3)
                    time.sleep(1)
                    continue
                if login_identifier_type == "phone" and _rt_is_phone_verification_page(page):
                    if no_phone_only:
                        _log("      [RT-NO-PHONE] 检测到手机验证码页，停止当前账号")
                        return ""
                    if phone_otp_fetched and _rt_has_otp_error(page):
                        if phone_last_otp:
                            phone_ignored_codes.add(phone_last_otp)
                        if phone_otp_attempts >= 3:
                            _log("      [RT] 手机 OTP 连续被拒，停止本次 refresh_token 获取")
                            return ""
                        _rt_click_phone_resend(page)
                        phone_otp_fetched = False
                    if not phone_otp_fetched:
                        _log("      [RT] 检测到手机验证码页面，从 HeroSMS 取验证码 ...")
                        phone_otp_attempts += 1
                        otp_code = _fetch_openai_phone_login_otp(
                            login_phone_number,
                            phone_activation_id,
                            country_id=phone_country_id,
                            country_label=phone_country_label,
                            proxy_url=proxy_url,
                            page=page,
                            ignored_codes=phone_ignored_codes,
                        )
                        if not otp_code:
                            _log("      [RT] 手机 OTP 获取超时")
                            return ""
                        _log(f"      [RT] 手机 OTP 已获取 (len={len(otp_code)})")
                        filled = _rt_fill_otp_code(page, otp_code)
                        if filled:
                            time.sleep(0.5)
                            for sel in ['button[type="submit"]', 'button:has-text("Continue")',
                                        'button:has-text("Verify")']:
                                b = page.query_selector(sel)
                                if b and b.is_visible():
                                    b.click()
                                    _log("      [RT] 手机 OTP 提交")
                                    break
                            phone_last_otp = otp_code
                            phone_otp_fetched = True
                            time.sleep(3)
                    time.sleep(1)
                    continue
                if _rt_is_email_otp_challenge_page(page):
                    if otp_fetched and _rt_has_otp_error(page):
                        _log("      [RT] email OTP 被拒，点击 Resend email 重新取码")
                        if email_last_otp:
                            email_ignored_codes.add(email_last_otp)
                            _log(f"      [RT-OTP] 忽略上一枚邮箱验证码 (len={len(email_last_otp)})")
                        email_otp_attempts += 1
                        if email_otp_attempts >= 3:
                            _log("      [RT] email OTP 连续被拒，停止本次 refresh_token 获取")
                            return ""
                        if not _rt_click_email_resend(page):
                            _log("      [RT] email OTP 被拒，但未找到 Resend email 按钮")
                            return ""
                        otp_sent_ts = time.time()
                        otp_submitted_ts = 0.0
                        otp_fetched = False
                        email_verification_dumped = False
                        time.sleep(1)
                        continue
                    if not otp_fetched:
                        _log("      [RT] 检测到 OTP 页面，从 WebUI/邮箱取验证码 ...")
                        otp_code = _fetch_openai_login_otp(
                            target_email=login_email,
                            timeout=180,
                            issued_after=otp_sent_ts,
                            proxy_url=proxy_url,
                            ignored_codes=email_ignored_codes,
                        )
                        if not otp_code:
                            _log("      [RT] OTP 获取超时")
                            return ""
                        _log(f"      [RT] OTP 已获取 (len={len(otp_code)})")
                        email_last_otp = otp_code
                        filled = _rt_fill_otp_code(page, otp_code)
                        if filled:
                            time.sleep(0.5)
                            _rt_log_page_signal(page, "OTP 提交前页面状态")
                            submitted = _rt_click_otp_submit(page, log_label="OTP 提交")
                            if submitted:
                                monitor_outcome = _rt_monitor_page_after_action(
                                    page,
                                    code_captured,
                                    label="OTP 提交后",
                                    seconds=8,
                                )
                                if monitor_outcome == "callback":
                                    break
                                if monitor_outcome == "auth_retry":
                                    otp_fetched = True
                                    otp_submitted_ts = time.time()
                                    continue
                            else:
                                _log("      [RT] OTP 已填写但未找到提交按钮")
                        else:
                            # DOM submission is intentionally a fallback: OpenAI's
                            # Remix action pages can reject synthetic submits that
                            # do not look like a real user click.
                            filled = _rt_dom_fill_and_submit_otp(page, otp_code)
                            if filled:
                                _log("      [RT] OTP DOM 兜底提交")
                                monitor_outcome = _rt_monitor_page_after_action(
                                    page,
                                    code_captured,
                                    label="OTP DOM 兜底提交后",
                                    seconds=8,
                                )
                                if monitor_outcome == "callback":
                                    break
                                if monitor_outcome == "auth_retry":
                                    otp_fetched = True
                                    otp_submitted_ts = time.time()
                                    continue
                        if filled:
                            otp_fetched = True
                            otp_submitted_ts = time.time()
                            time.sleep(3)
                if (
                    "/email-verification" in cur
                    and otp_fetched
                    and otp_submitted_ts
                    and not email_verification_dumped
                    and (time.time() - otp_submitted_ts) >= 20
                ):
                    _safe_screenshot(page, "/tmp/rt_email_verification_stuck.png")
                    _log(f"      [RT] email-verification 卡住状态: {_rt_dump_email_verification_state(page)}")
                    email_verification_dumped = True
                # /about-you 页（偶尔会出现）— 跳过
                if "/about-you" in cur:
                    for sel in ['button:has-text("Finish")', 'button:has-text("Continue")',
                                'button[type="submit"]']:
                        b = page.query_selector(sel)
                        if b and b.is_visible():
                            try:
                                b.click()
                            except Exception:
                                pass
                            break
                # /add-phone 页（OpenAI 风控强制塞这一步）— 邮箱账号优先直接接码完成。
                if "/add-phone" in cur or "phone-number" in cur:
                    add_phone_outcome = _rt_handle_add_phone_page(
                        page,
                        auth_url=auth_url,
                        code_captured=code_captured,
                        login_identifier_type=login_identifier_type,
                        email_add_phone_state=email_add_phone_state,
                        proxy_url=proxy_url,
                    )
                    if add_phone_outcome == "callback":
                        break
                    if add_phone_outcome == "failed":
                        return ""
                    if add_phone_outcome == "submitted":
                        phone_otp_fetched = False
                        phone_otp_attempts = 0
                        phone_last_otp = ""
                        phone_ignored_codes = set()
                        time.sleep(1)
                        continue
                    if add_phone_outcome in ("skipped", "moved"):
                        time.sleep(1)
                        continue
                    if add_phone_outcome == "break":
                        break
                # Codex consent 授权页 — 自动点 Authorize
                if "/consent" in cur or "/authorize" in cur:
                    if not getattr(page, "_consent_dumped", False):
                        try:
                            _safe_screenshot(page, "/tmp/rt_consent.png")
                            btns = page.evaluate("""
                                () => Array.from(document.querySelectorAll('button,a[role=button],[role=button]')).map(b => ({
                                    text: (b.innerText||'').trim().slice(0,40),
                                    type: b.getAttribute('type')||'',
                                    testid: b.getAttribute('data-testid')||'',
                                    name: b.getAttribute('name')||'',
                                    id: b.id||'',
                                    tag: b.tagName
                                }))
                            """)
                            _log(f"      [RT] consent 页按钮列表: {btns}")
                            page._consent_dumped = True
                        except Exception as e_d:
                            _log(f"      [RT] consent dump 异常: {e_d}")
                    clicked = False
                    for sel in ['button:has-text("Authorize")',
                                'button:has-text("Allow")',
                                'button:has-text("Continue")',
                                'button:has-text("Accept")',
                                'button:has-text("Confirm")',
                                'button[type="submit"]',
                                'button[data-testid*="consent"]',
                                'button[data-testid*="authorize"]',
                                'button[data-testid*="allow"]',
                                'button[name="action"][value="accept"]',
                                'form button']:
                        b = page.query_selector(sel)
                        if b and b.is_visible():
                            try:
                                b.click()
                                _log(f"      [RT] consent 点击: {sel}")
                                clicked = True
                                time.sleep(2)
                            except Exception as e_c:
                                _log(f"      [RT] consent 点击异常 {sel}: {e_c}")
                            break
                    if not clicked:
                        # 兜底：表单 submit
                        try:
                            ok = page.evaluate("""
                                () => {
                                    const f = document.querySelector('form');
                                    if (f) { f.submit(); return true; }
                                    return false;
                                }
                            """)
                            if ok:
                                _log("      [RT] consent 走表单 submit")
                                time.sleep(2)
                        except Exception:
                            pass
                time.sleep(1)

            try:
                if not code_captured["url"]:
                    _safe_screenshot(page, "/tmp/rt_callback_missing.png")
                page.unroute("http://localhost:1455/**")
            except Exception:
                pass
    finally:
        try:
            _sh.rmtree(tmp_profile, ignore_errors=True)
        except Exception:
            pass

    cb_url = code_captured["url"]
    if not cb_url:
        _log("      [RT] 未捕获到 callback URL")
        return ""
    code = _parse_qs(_urlparse(cb_url).query).get("code", [""])[0]
    if not code:
        _log(f"      [RT] callback 无 code: {cb_url[:150]}")
        return ""
    _log(f"      [RT] 获得 code，POST /oauth/token 换 refresh_token ...")
    rt_value = _exchange_oauth_code_for_refresh_token(
        codex_client_id=codex_client_id,
        code=code,
        codex_redirect=codex_redirect,
        verifier=verifier,
        proxy_url=proxy_url,
    )
    if rt_value and login_identifier_type == "email":
        _rt_persist_email_bound_usms8_phone(login_email, email_add_phone_state)
    return rt_value


def _paypal_browser_authorize(
    redirect_url: str,
    paypal_cfg: dict,
    captcha_api_key: str = "",
    proxy_url: str = "",
    _agreement_restart_count: int = 0,
) -> bool:
    """Playwright 浏览器完成 PayPal 授权全流程（登录+hCaptcha+2FA+授权）。
    当纯 HTTP 因 hCaptcha 失败时的回退路径。
    """
    from playwright.sync_api import sync_playwright
    import subprocess, shutil

    paypal_email = paypal_cfg.get("email", "")
    paypal_password = paypal_cfg.get("password", "")
    if not paypal_email or not paypal_password:
        raise RuntimeError("PayPal 浏览器模式需要 email + password")

    # VLM 配置（用于 hCaptcha 视觉识别）
    vlm_base_url = os.environ.get("CTF_VLM_BASE_URL", "https://YOUR_VLM_ENDPOINT/api")
    vlm_api_key = os.environ.get("CTF_VLM_API_KEY", "")
    vlm_model = os.environ.get("CTF_VLM_MODEL", "gpt-5.4")

    _log("      [Browser] 启动 Camoufox 反检测浏览器 ...")
    has_display = bool(os.environ.get("DISPLAY") or os.environ.get("WAYLAND_DISPLAY"))
    _log(f"      [Browser] display={'yes' if has_display else 'no (virtual)'}")

    # 代理配置 (Camoufox 格式 — socks5 auth 需要 gost 中继)
    cf_proxy = None
    if proxy_url:
        from urllib.parse import urlparse as _urlparse
        pp = _urlparse(proxy_url)
        if pp.scheme in ("socks5", "socks5h") and pp.username:
            import socket as _sock
            relay_port = 18899
            try:
                with _sock.create_connection(("127.0.0.1", relay_port), timeout=2):
                    pass
                cf_proxy = {"server": f"socks5://127.0.0.1:{relay_port}"}
                _log(f"      [Browser] proxy: gost relay 127.0.0.1:{relay_port}")
            except Exception:
                _log(f"      [Browser] 需要 gost 中继: gost -L=socks5://:{relay_port} -F={proxy_url}")
        else:
            cf_proxy = {
                "server": f"{pp.scheme}://{pp.hostname}:{pp.port}",
                "username": pp.username or "",
                "password": pp.password or "",
            }
            _log(f"      [Browser] proxy: {pp.hostname}:{pp.port}")

    success = False
    from camoufox.sync_api import Camoufox
    from browserforge.fingerprints import Screen
    # 持久化 profile: 首次成功登录后 PayPal "Remember this computer" 生效
    # 后续跑批量时跳过 email+password+2FA，直接到 /agreements/approve
    # 保存在项目目录（/tmp 会重启丢失 + tmpfs 空间有限）
    # 若遇到损坏/DDC 失败状态，删除 CTF-pay/paypal_cf_persist 即可重置
    _persist_profile = os.path.join(os.path.dirname(os.path.abspath(__file__)), "paypal_cf_persist")
    os.makedirs(_persist_profile, exist_ok=True)
    profile_existed = any(os.scandir(_persist_profile))
    _log(f"      [Browser] 持久化 profile: {_persist_profile} (existed={profile_existed})")
    restart_limit = _paypal_checkout_browser_restart_attempts(paypal_cfg)
    if _agreement_restart_count:
        _log(
            "      [Browser] PayPal 协议审批浏览器阶段重开 "
            f"attempt={_agreement_restart_count + 1}/{restart_limit + 1}"
        )
    with Camoufox(
        headless=not has_display,
        humanize=False,
        persistent_context=True,
        user_data_dir=_persist_profile,
        os="windows",
        screen=Screen(max_width=1920, max_height=1080),
        proxy=cf_proxy,
        geoip=True,
        locale="zh-CN",
    ) as ctx:
        # persistent_context 返回的是 BrowserContext 而不是 Browser
        page = ctx.pages[0] if ctx.pages else ctx.new_page()

        # 不注入旧 cookies — 过期 cookies 会让 DDC 更严格

        try:
            # [B1] 跟随 Stripe redirect → PayPal
            _log("      [B1] 打开 PayPal 授权页 ...")
            page.goto(redirect_url, wait_until="domcontentloaded", timeout=60000)
            _log(f"      [B1] URL: {page.url[:100]}")

            # [B-DDC] 等待 DDC 自然通过（Camoufox 反检测指纹 + 全新 profile）
            time.sleep(3)
            _SLIDER_KWS = ("将滑块", "确认您是人类", "Slide the puzzle",
                            "move the slider", "Move the slider", "滑动到最右")
            def _slider_visible() -> bool:
                """主文档 + 所有 iframe（尤其 geo.ddc.paypal.com/captcha）里搜滑块关键字。"""
                try:
                    pt = page.inner_text("body")[:1500]
                    if any(kw in pt for kw in _SLIDER_KWS):
                        return True
                except Exception:
                    pass
                for fr in page.frames:
                    u = fr.url or ""
                    if fr.url == page.url:
                        continue
                    # 只对 DataDome 相关 iframe 取文本（其它 iframe 如 PayPal 内部 about:srcdoc 无意义）
                    if not ("ddc" in u or "captcha" in u or "datadome" in u):
                        continue
                    try:
                        txt = (fr.inner_text("body") or "")[:1500]
                    except Exception:
                        continue
                    if any(kw in txt for kw in _SLIDER_KWS):
                        return True
                return False

            def _paypal_security_challenge_blocked() -> bool:
                return _paypal_security_challenge_blocked_page(page)

            def _restart_paypal_agreement_browser(reason: str) -> bool:
                if _agreement_restart_count >= restart_limit:
                    raise RuntimeError(
                        f"PayPal 协议审批浏览器阶段反复阻断，已达到重开上限 {restart_limit}: {reason}"
                    )
                _safe_screenshot(page, "/tmp/paypal_agreement_security_blocked.png")
                _log(
                    "      [Browser] PayPal 协议审批页安全挑战阻断，"
                    f"关闭浏览器并仅重开第二阶段 ({_agreement_restart_count + 1}/{restart_limit})"
                )
                try:
                    ctx.close()
                except Exception:
                    pass
                return _paypal_browser_authorize(
                    redirect_url,
                    paypal_cfg,
                    captcha_api_key=captcha_api_key,
                    proxy_url=proxy_url,
                    _agreement_restart_count=_agreement_restart_count + 1,
                )
            ddc_frame = any("ddc" in f.url or "captcha" in f.url
                             for f in page.frames if f.url != page.url)

            def _find_ddc_iframe():
                for fr in page.frames:
                    u = fr.url or ""
                    if "ddc" in u or "captcha" in u or "datadome" in u:
                        return fr
                return None

            def _try_solve_ddc_slider(attempts: int = 2) -> bool:
                """尝试拖拽 DataDome 可见滑块。成功返回 True。"""
                for attempt in range(attempts):
                    fr = _find_ddc_iframe()
                    if not fr:
                        return False
                    # iframe 元素在主文档里的位置
                    iframe_el = None
                    for sel in ['iframe[src*="ddc"]', 'iframe[src*="captcha"]',
                                'iframe[src*="datadome"]']:
                        iframe_el = page.query_selector(sel)
                        if iframe_el: break
                    if not iframe_el:
                        return False
                    try:
                        iframe_box = iframe_el.bounding_box()
                    except Exception:
                        iframe_box = None
                    if not iframe_box:
                        return False
                    # 滑块 handle：常见 selector
                    handle = None
                    for sel in ['.slider', '[role="slider"]',
                                '.slider-handle', '.sliderIcon',
                                'div[class*="slider"]', 'button[class*="slider"]',
                                '#ddv1-captcha-container .slider']:
                        try:
                            el = fr.query_selector(sel)
                        except Exception:
                            el = None
                        if el:
                            try:
                                if el.is_visible():
                                    handle = el
                                    break
                            except Exception:
                                pass
                    if not handle:
                        return False
                    try:
                        hb = handle.bounding_box()
                    except Exception:
                        hb = None
                    if not hb:
                        return False
                    # 绝对坐标 = iframe 左上 + handle 在 iframe 内的位置
                    start_x = iframe_box["x"] + hb["x"] + hb["width"] / 2
                    start_y = iframe_box["y"] + hb["y"] + hb["height"] / 2
                    # 滑块 track 通常 iframe 宽度减去两侧边距；保守拖到距离 iframe 右边 10px
                    end_x = iframe_box["x"] + iframe_box["width"] - 10
                    end_y = start_y
                    _log(f"      [B-DDC] 拖拽 solver attempt={attempt+1} "
                          f"start=({start_x:.0f},{start_y:.0f}) → end=({end_x:.0f},{end_y:.0f})")
                    # 人类化拖动：移近 → 按下 → smoothstep 多段 → 抬起
                    try:
                        page.mouse.move(start_x - random.uniform(20, 40),
                                         start_y + random.uniform(-5, 5))
                        time.sleep(random.uniform(0.15, 0.35))
                        page.mouse.move(start_x, start_y)
                        time.sleep(random.uniform(0.08, 0.18))
                        page.mouse.down()
                        time.sleep(random.uniform(0.1, 0.22))
                        steps = random.randint(28, 42)
                        for i in range(1, steps + 1):
                            t = i / steps
                            eased = t * t * (3 - 2 * t)
                            x = start_x + (end_x - start_x) * eased
                            y = start_y + random.uniform(-1.8, 1.8)
                            page.mouse.move(x, y)
                            time.sleep(random.uniform(0.012, 0.028))
                        time.sleep(random.uniform(0.08, 0.18))
                        page.mouse.up()
                    except Exception as e:
                        _log(f"      [B-DDC] 拖拽异常: {e}")
                        continue
                    for _wt in range(8):
                        time.sleep(0.8)
                        if not _slider_visible():
                            _log(f"      [B-DDC] ✓ 滑块通过 (attempt {attempt+1})")
                            return True
                        cur = page.url
                        if any(kw in cur for kw in ("/webapps/hermes", "checkoutweb",
                                                      "/signin", "chatgpt.com")):
                            _log(f"      [B-DDC] ✓ 滑块通过 → {cur[:80]}")
                            return True
                    _log(f"      [B-DDC] attempt {attempt+1} 未通过，重试")
                    time.sleep(random.uniform(1.0, 2.0))
                return False

            slider_visible = _slider_visible()
            if slider_visible:
                _safe_screenshot(page, "/tmp/paypal_ddc_slider.png")
                _log("      [B-DDC] 检测到可见滑块，尝试 drag solver ...")
                if _try_solve_ddc_slider(attempts=2):
                    _log("      [B-DDC] drag solver 成功，继续流程")
                else:
                    _log("      [B-DDC] drag solver 失败，发 marker 交给外层")
                    _log("CARD_DATADOME_SLIDER=1")
                    raise RuntimeError("DataDome 滑块 solver 失败")
            if ddc_frame:
                _log("      [B-DDC] 检测到 DDC 隐形挑战，等待自然通过 ...")
                _safe_screenshot(page, "/tmp/paypal_ddc_detected.png")
                for _dw in range(25):
                    time.sleep(2)
                    cur = page.url
                    if any(kw in cur for kw in ["/signin", "/authflow", "/webapps/hermes",
                                                 "/pay", "chatgpt.com"]):
                        _log(f"      [B-DDC] DDC 通过! → {cur[:80]}")
                        break
                    if page.query_selector('input[name="login_email"]') or \
                       page.query_selector('#consentButton'):
                        _log("      [B-DDC] DDC 通过 (检测到页面元素)")
                        break
                    # 中途升级到可见滑块的情况
                    if _slider_visible():
                        _safe_screenshot(page, "/tmp/paypal_ddc_slider.png")
                        _log("      [B-DDC] 等待中升级为可见滑块，中止以便外层换 IP")
                        _log("CARD_DATADOME_SLIDER=1")
                        raise RuntimeError("DataDome 可见滑块，放弃当前 IP")
                    # 如果出现"重试"按钮，点击它刷新
                    retry_btn = page.query_selector('button:has-text("重试")') or \
                                page.query_selector('button:has-text("Retry")')
                    if retry_btn and retry_btn.is_visible():
                        _log("      [B-DDC] 点击重试刷新 DDC ...")
                        retry_btn.click()
                        time.sleep(3)
                    if _dw == 10:
                        _safe_screenshot(page, "/tmp/paypal_ddc_wait.png")
                        _log(f"      [B-DDC] 20s: {cur[:60]}")
                else:
                    _safe_screenshot(page, "/tmp/paypal_ddc_timeout.png")
                    _log(f"      [B-DDC] DDC 50s 超时: {page.url[:80]}")

            # [B2-onetouch] 持久化 profile 识别账号时 PayPal 会显示 "Continue as XXX" /
            # WebAuthn 等一键登录入口，此时 login_email input 仍在 DOM 但被隐藏。
            # 先尝试顺着登录态走一键登录，避免落到 B2 死等 email input 可见。
            onetouch_clicked = False
            try:
                onetouch_selectors = [
                    'button[data-testid*="one-touch"]',
                    'button[data-testid*="continue"]:not([disabled])',
                    'button[data-testid*="login-button"]',
                    'button.oneTouchLoginButton',
                    '#loginButton',
                    'button:has-text("Continue as")',
                    'a:has-text("Continue as")',
                    'button:has-text("Stay signed in")',
                    'button:has-text("以")',
                    'button:has-text("继续")',
                    'button:has-text("Log In as")',
                ]
                for sel in onetouch_selectors:
                    btn = page.query_selector(sel)
                    if btn and btn.is_visible():
                        txt = (btn.inner_text() or "")[:40]
                        _log(f"      [B2-onetouch] 一键登录按钮: {sel}  text={txt!r}")
                        try:
                            btn.click()
                            onetouch_clicked = True
                            _log("      [B2-onetouch] 已点击一键登录，等待跳转 ...")
                            time.sleep(3)
                        except Exception as e_o:
                            _log(f"      [B2-onetouch] 点击异常: {e_o}")
                        break
            except Exception as e_det:
                _log(f"      [B2-onetouch] 检测异常: {e_det}")

            # 一键登录后若仍在 /signin，说明需要进一步认证，继续走 B2
            email_visible = False
            try:
                ei = page.query_selector('input[name="login_email"]')
                email_visible = bool(ei and ei.is_visible())
            except Exception:
                pass

            # [B2] 需要填写邮箱登录的条件：没走一键登录 + (仍在 signin 页 or email input 可见)
            if (not onetouch_clicked) and ("/signin" in page.url or email_visible):
                _log("      [B2] 需要登录，填写邮箱 ...")
                page.wait_for_selector('input[name="login_email"]', state="visible", timeout=15000)
                # 先关闭 cookie 弹窗（如果有）
                for cookie_sel in ['button:has-text("接受")', 'button:has-text("Accept")', '#acceptAllButton']:
                    try:
                        cb = page.query_selector(cookie_sel)
                        if cb and cb.is_visible():
                            cb.click()
                            time.sleep(0.5)
                            break
                    except Exception:
                        pass
                # PayPal 记住账号时 email input 会被 disabled + 预填（value 已有），此时 fill 会卡住
                # 判断：input.disabled 且 value 非空 → 跳过 fill，直接走 Next/Log In
                skip_fill = False
                try:
                    ei_now = page.query_selector('input[name="login_email"]')
                    if ei_now:
                        is_disabled = ei_now.get_attribute("disabled") is not None
                        cur_val = (ei_now.get_attribute("value") or "").strip()
                        if is_disabled and cur_val:
                            skip_fill = True
                            _log(f"      [B2] email 已预填+disabled ({cur_val}),跳过 fill 直接 Next")
                except Exception:
                    pass
                if not skip_fill:
                    page.fill('input[name="login_email"]', paypal_email)
                    time.sleep(random.uniform(0.8, 1.5))

                # 点击 Next (下一步)
                _log("      [B2] 点击 Next ...")
                for btn_sel in ['#btnNext', 'button[name="signin-submit"]',
                                'button:has-text("下一步")', 'button:has-text("Next")',
                                'button[type="submit"]']:
                    btn = page.query_selector(btn_sel)
                    if btn and btn.is_visible():
                        btn.click()
                        _log(f"      [B2] 点击了: {btn_sel}")
                        break

                # [B3] 等待密码输入框变为可见
                _log("      [B3] 等待密码输入框 ...")
                try:
                    page.wait_for_selector(
                        'input[name="login_password"]',
                        state="visible", timeout=30000,
                    )
                except Exception:
                    # 可能是单页登录或需要更长等待
                    _log("      [B3] 标准等待超时，尝试等待 URL 变化 ...")
                    time.sleep(5)
                pwd_input = page.query_selector('input[name="login_password"]:visible') or \
                            page.query_selector('input[type="password"]:visible')
                if pwd_input:
                    _log("      [B3] 密码框可见，填写密码 ...")
                    pwd_input.fill(paypal_password)
                    time.sleep(random.uniform(0.5, 1))
                    for btn_sel in ['#btnLogin', 'button[name="signin-submit"]',
                                    'button:has-text("登录")', 'button:has-text("Log In")',
                                    'button[type="submit"]']:
                        btn = page.query_selector(btn_sel)
                        if btn and btn.is_visible():
                            btn.click()
                            _log(f"      [B3] 登录按钮: {btn_sel}")
                            break
                    time.sleep(4)
                else:
                    _log("      [B3] 密码框仍不可见")
                    _safe_screenshot(page, "/tmp/paypal_no_pwd.png")
                    _log("      [B3] 截图: /tmp/paypal_no_pwd.png")

            # 登录后截图 + 状态
            time.sleep(2)
            _safe_screenshot(page, "/tmp/paypal_after_login.png")
            _log(f"      [B-diag] 登录后 URL: {page.url[:100]}")
            _log(f"      [B-diag] frames: {[f.url[:60] for f in page.frames[:5]]}")
            _log(f"      [B-diag] 截图: /tmp/paypal_after_login.png")

            # [B4] 处理 hCaptcha（如果出现）
            hcaptcha_frame = None
            for _ in range(8):
                for frame in page.frames:
                    if "hcaptcha" in frame.url:
                        hcaptcha_frame = frame
                        break
                if hcaptcha_frame:
                    break
                time.sleep(1)

            if hcaptcha_frame:
                _log("      [B4] 检测到 hCaptcha，使用人类模拟点击 ...")
                # 用真实鼠标移动 + 点击（避免被检测为自动化）
                clicked = False
                try:
                    hc_iframes = page.locator('iframe[src*="hcaptcha"]')
                    for i in range(hc_iframes.count()):
                        iframe_el = hc_iframes.nth(i)
                        box = iframe_el.bounding_box()
                        if box and box["height"] < 200:  # checkbox iframe 较小
                            # 模拟人类鼠标移动: 先随机位置 → 目标附近 → checkbox
                            cx = box["x"] + box["width"] * 0.3  # checkbox 在左侧
                            cy = box["y"] + box["height"] * 0.5
                            # 先移动到随机位置
                            page.mouse.move(
                                random.uniform(100, 800),
                                random.uniform(200, 500),
                            )
                            time.sleep(random.uniform(0.3, 0.7))
                            # 分多步移动到目标
                            for step in range(5):
                                frac = (step + 1) / 5
                                mx = 400 + (cx - 400) * frac + random.uniform(-3, 3)
                                my = 350 + (cy - 350) * frac + random.uniform(-3, 3)
                                page.mouse.move(mx, my)
                                time.sleep(random.uniform(0.02, 0.06))
                            time.sleep(random.uniform(0.1, 0.3))
                            page.mouse.click(cx, cy)
                            clicked = True
                            _log(f"      [B4] 鼠标点击 hCaptcha checkbox ({cx:.0f},{cy:.0f})")
                            break
                except Exception as e:
                    _log(f"      [B4] 鼠标点击失败: {e}")
                if not clicked:
                    _log("      [B4] 回退到 JS 点击")
                    for frame in page.frames:
                        if "hcaptcha" not in frame.url:
                            continue
                        try:
                            frame.evaluate("document.querySelector('#checkbox')?.click()")
                            clicked = True
                            break
                        except Exception:
                            pass
                time.sleep(5)

                # 等待安全检查完成（最长 60 秒）
                _log("      [B4] 等待安全检查完成 ...")
                captcha_passed = False
                for wait_sec in range(25):
                    cur = page.url
                    # 检查是否跳转到 hermes/consent/2FA/pay
                    if any(kw in cur for kw in ["/webapps/hermes", "/pay/", "/pay?",
                                                 "/authflow", "checkoutweb",
                                                 "chatgpt.com", "pm-redirects"]):
                        captcha_passed = True
                        _log(f"      [B4] 安全检查通过! URL: {cur[:80]}")
                        break
                    # 检查是否还有 hcaptcha iframe（可能已消失）
                    if wait_sec > 10:
                        has_hc = any("hcaptcha" in f.url for f in page.frames)
                        if not has_hc and "signin" not in cur:
                            captcha_passed = True
                            _log(f"      [B4] hCaptcha iframe 已消失，检查通过")
                            break
                    if wait_sec == 15:
                        _safe_screenshot(page, "/tmp/paypal_b4_wait15.png")
                        _log(f"      [B4-diag] 15s: {cur[:80]}")
                    if wait_sec == 30:
                        _safe_screenshot(page, "/tmp/paypal_b4_wait30.png")
                        _log(f"      [B4-diag] 30s: {cur[:80]}")
                    time.sleep(1)

                if not captcha_passed:
                    # 可能触发了视觉挑战或仍在加载
                    _safe_screenshot(page, "/tmp/paypal_hcaptcha_timeout.png")
                    _log(f"      [B4] 60s 超时，URL: {page.url[:80]}")
                    _log("      [B4] 截图: /tmp/paypal_hcaptcha_timeout.png")
                    # 检查是否有视觉挑战
                    has_visual = page.query_selector('.task-image') or \
                                 page.query_selector('[class*="challenge"]')
                    if has_visual:
                        _log("      [B4] 检测到视觉挑战，尝试 VLM ...")
                        challenge_frame = None
                        for frame in page.frames:
                            if "hcaptcha" in frame.url:
                                challenge_frame = frame
                                break
                        if challenge_frame:
                            solved = _solve_hcaptcha_via_vlm(
                                page, challenge_frame,
                                vlm_base_url, vlm_api_key, vlm_model,
                            )
                            if solved:
                                captcha_passed = True
                    if not captcha_passed:
                        raise RuntimeError("PayPal hCaptcha 安全检查超时")

            # [B5] 处理 2FA（如果出现）
            if "/authflow" in page.url:
                _log(f"      [B5] 进入 2FA 流程: {page.url[:80]}")
                _safe_screenshot(page, "/tmp/paypal_2fa.png")
                time.sleep(3)

                # 确保 Remember this device 勾选（让 trusted device 保存到 profile）
                for sel in ['input[type="checkbox"]']:
                    cbs = page.query_selector_all(sel)
                    for cb in cbs:
                        try:
                            if cb.is_visible() and not cb.is_checked():
                                cb.check(force=True)
                                _log(f"      [B5] 勾选复选框 (Remember this device)")
                        except Exception:
                            pass

                # 点击 Next 触发 2FA（email 或 push）
                _log("      [B5] 点击 Next 触发 2FA ...")
                for sel in ['button:has-text("Next")', 'button:has-text("下一步")',
                            'button[type="submit"]', 'button[class*="primary"]']:
                    btn = page.query_selector(sel)
                    if btn and btn.is_visible():
                        btn.click()
                        _log(f"      [B5] 点击 Next: {sel}")
                        time.sleep(4)
                        break
                _safe_screenshot(page, "/tmp/paypal_2fa_after_next.png")

                # 根据 URL 判断走 email 还是 push
                cur_url = page.url
                is_email_flow = "/challenges/email" in cur_url
                is_push_flow = "/challenges/pn" in cur_url or "/challenges/push" in cur_url
                # 兼容：URL 还没变时，看页面是否有 OTP 输入框
                if not is_email_flow and not is_push_flow:
                    if page.query_selector('input[autocomplete="one-time-code"]') or \
                       page.query_selector('input[inputmode="numeric"]'):
                        is_email_flow = True
                _log(f"      [B5] 2FA 路径: email={is_email_flow} push={is_push_flow}")

                if is_push_flow:
                    _log("*" * 60)
                    _log("      [B5] ⚠️  请在手机 PayPal app 里点击确认")
                    _log("*" * 60)
                    confirmed = False
                    for _pm_wait in range(150):
                        time.sleep(2)
                        if "/authflow" not in page.url:
                            confirmed = True
                            _log(f"      [B5] ✅ 手机确认完成 → {page.url[:80]}")
                            break
                    if not confirmed:
                        _safe_screenshot(page, "/tmp/paypal_push_timeout.png")
                        raise RuntimeError("PayPal 手机推送 5 分钟未确认")
                else:
                    # 邮件 OTP 模式：等 IMAP 收码（3 分钟，PayPal 有时要 2 分钟才发）
                    _log("      [B5] 等待 PayPal 邮件 OTP (最长 180s) ...")
                    otp = _fetch_paypal_otp(paypal_cfg, timeout=180)
                    if not otp:
                        _log("      [B5] OTP 首次超时，重发 ...")
                        for sel in ['button:has-text("Resend")', 'button:has-text("重新发送")',
                                    'a:has-text("Resend")', 'button:has-text("Send again")']:
                            btn = page.query_selector(sel)
                            if btn and btn.is_visible():
                                btn.click()
                                _log(f"      [B5] 重发 OTP: {sel}")
                                break
                        time.sleep(3)
                        otp = _fetch_paypal_otp(paypal_cfg, timeout=120)
                    if not otp:
                        _safe_screenshot(page, "/tmp/paypal_2fa_timeout.png")
                        raise RuntimeError("PayPal 2FA 邮件 OTP 获取超时")
                    _log(f"      [B5] OTP: {otp}")
                    otp_filled = False
                    for sel in ['input[name="otpCode"]', 'input[autocomplete="one-time-code"]',
                                'input[inputmode="numeric"]', 'input[name="answer"]',
                                'input[type="tel"]',
                                'input[maxlength="6"]', 'input[class*="otp"]']:
                        otp_input = page.query_selector(sel)
                        if otp_input and otp_input.is_visible():
                            otp_input.fill(otp)
                            otp_filled = True
                            _log(f"      [B5] OTP 已填入: {sel}")
                            break
                    if not otp_filled:
                        digit_inputs = page.query_selector_all('input[maxlength="1"]')
                        if len(digit_inputs) >= 6:
                            for i, ch in enumerate(otp[:6]):
                                digit_inputs[i].fill(ch)
                            otp_filled = True
                            _log("      [B5] OTP 已逐位填入")
                    time.sleep(1)
                    for sel in ['button[type="submit"]', 'button:has-text("确认")',
                                'button:has-text("Confirm")', 'button:has-text("Continue")',
                                'button:has-text("Next")']:
                        btn = page.query_selector(sel)
                        if btn and btn.is_visible():
                            btn.click()
                            _log(f"      [B5] 点击确认 OTP: {sel}")
                            break
                    time.sleep(5)
                _log(f"      [B5] 2FA 完成，当前 URL: {page.url[:80]}")

            # [B6] 等待到达 consent 页面 / hermes
            _log("      [B6] 等待授权页面 ...")
            for wait_i in range(30):
                cur = page.url
                if "paypal.com" in cur and _paypal_security_challenge_blocked():
                    return _restart_paypal_agreement_browser("paypal_security_challenge_blocked")
                if "/webapps/hermes" in cur or "checkoutweb" in cur:
                    _log(f"      [B6] 到达授权页: {cur[:80]}")
                    break
                if "chatgpt.com" in cur or "pm-redirects" in cur:
                    _log(f"      [B6] 已完成: {cur[:80]}")
                    success = True
                    break
                # B6 原地转：check 是否卡在 DataDome 可见滑块
                if wait_i >= 5 and "/agreements/approve" in cur:
                    ddc_frame_now = any(("ddc" in (f.url or "") or
                                           "captcha" in (f.url or "") or
                                           "datadome" in (f.url or ""))
                                          for f in page.frames if f.url != cur)
                    if _slider_visible() or (wait_i >= 15 and ddc_frame_now):
                        _safe_screenshot(page, "/tmp/paypal_ddc_slider.png")
                        reason = "关键字匹配" if _slider_visible() else "agreements 原地转+DDC iframe"
                        _log(f"      [B6] 检到可见滑块 ({reason})，尝试 drag solver ...")
                        if _try_solve_ddc_slider(attempts=2):
                            _log("      [B6] drag solver 成功，继续等 hermes")
                            continue
                        _log("      [B6] drag solver 失败，发 marker 交给外层")
                        _log("CARD_DATADOME_SLIDER=1")
                        raise RuntimeError("DataDome 滑块 solver 失败")
                if wait_i == 15:
                    _safe_screenshot(page, "/tmp/paypal_b6_wait.png")
                    _log(f"      [B6-diag] 15s URL: {cur[:100]}")
                    _log(f"      [B6-diag] 截图: /tmp/paypal_b6_wait.png")
                time.sleep(1)

            if not success:
                # [B7] 到达 hermes 页面 — 提取参数，用纯 HTTP 完成 authorize + return
                _log("      [B7] 到达 hermes，提取授权参数 ...")
                hermes_html = page.content()
                hermes_url = page.url
                # 提取 cookies 供 HTTP 使用
                browser_cookies = ctx.cookies()
                http_finish = requests.Session()
                http_finish.headers.update({
                    "User-Agent": USER_AGENT,
                    "Accept-Language": "zh-CN,zh;q=0.9,en;q=0.8",
                })
                try:
                    http_finish.trust_env = False
                except Exception:
                    pass
                if proxy_url:
                    _apply_proxy_to_http_session(http_finish, proxy_url)
                for c in browser_cookies:
                    if "paypal.com" in c.get("domain", ""):
                        http_finish.cookies.set(
                            c["name"], c["value"],
                            domain=c.get("domain", ".paypal.com"),
                            path=c.get("path", "/"),
                        )
                _log(f"      [B7] 提取了 {len(browser_cookies)} 个 cookies")

                # 提取 fundingOptionId + EC token
                funding_m = re.search(r'"fundingOptionId"\s*:\s*"([^"]+)"', hermes_html)
                funding_id = funding_m.group(1) if funding_m else ""
                ec_token = ""
                m = re.search(r'(EC-[A-Z0-9]{17,})', hermes_html)
                if m:
                    ec_token = m.group(1)
                if not ec_token:
                    ec_token = urllib.parse.parse_qs(
                        urllib.parse.urlparse(hermes_url).query
                    ).get("token", [""])[0]
                ba_token_h = urllib.parse.parse_qs(
                    urllib.parse.urlparse(hermes_url).query
                ).get("ba_token", [""])[0]
                _log(f"      [B7] funding={funding_id} ec={ec_token} ba={ba_token_h}")

                if funding_id and ec_token:
                    # [B8] GraphQL authorize
                    _log("      [B8] GraphQL authorize ...")
                    gql = [{
                        "operationName": "authorize",
                        "variables": {
                            "billingAgreementId": ec_token,
                            "fundingPreference": {
                                "fundingOptionId": funding_id,
                                "balancePreference": "OPT_OUT",
                            },
                            "legalAgreements": {},
                        },
                        "query": (
                            "mutation authorize("
                            "$billingAgreementId: String!, $addressId: String, "
                            "$fundingPreference: billingFundingPreferenceInput, "
                            "$legalAgreements: billingLegalAgreementsInput"
                            ") { billing { authorize( "
                            "billingAgreementId: $billingAgreementId "
                            "addressId: $addressId "
                            "fundingPreference: $fundingPreference "
                            "legalAgreements: $legalAgreements "
                            ") { billingAgreementToken paymentAction "
                            "returnURL { href __typename } "
                            "buyer { userId __typename } __typename } __typename } }"
                        ),
                    }]
                    resp_gql = http_finish.post(
                        "https://www.paypal.com/graphql/", json=gql,
                        headers={
                            "Content-Type": "application/json",
                            "X-Requested-With": "fetch",
                            "X-App-Name": "checkoutuinodeweb",
                            "Origin": "https://www.paypal.com",
                            "Referer": hermes_url,
                        }, timeout=30,
                    )
                    _log(f"      [B8] GraphQL status={resp_gql.status_code}")
                    if resp_gql.status_code == 200:
                        try:
                            ret_url = resp_gql.json()[0]["data"]["billing"]["authorize"]["returnURL"]["href"]
                            _log(f"      [B8] returnURL: {ret_url[:200]}")
                            # 确保 returnURL 有完整参数
                            if "status=" not in ret_url:
                                sep = "&" if "?" in ret_url else "?"
                                ret_url += f"{sep}status=success"
                            if "ba_token=" not in ret_url and ba_token_h:
                                ret_url += f"&ba_token={ba_token_h}"
                            _log(f"      [B8] 完整 returnURL: {ret_url[:200]}")
                            # [B9] 用浏览器导航到 returnURL（保留完整 session 上下文）
                            _log("      [B9] 浏览器导航到 returnURL ...")
                            page.goto(ret_url, wait_until="domcontentloaded", timeout=30000)
                            _log(f"      [B9] 最终 URL: {page.url[:120]}")
                            for _ in range(15):
                                if "chatgpt.com" in page.url or "redirect_status=succeeded" in page.url:
                                    break
                                time.sleep(1)
                            _log(f"      [B9] Stripe 回调完成: {page.url[:120]}")
                            success = True
                        except Exception as e:
                            _log(f"      [B8] GraphQL 解析失败: {e}")
                            _log(f"      [B8] 响应: {resp_gql.text[:300]}")
                    else:
                        _log(f"      [B8] GraphQL 失败: {resp_gql.text[:300]}")
                else:
                    # 监听网络请求（捕获 pm-redirects return URL）
                    captured_return_url = []
                    def _on_request(request):
                        if "pm-redirects" in request.url and "/return/" in request.url:
                            captured_return_url.append(request.url)
                            _log(f"      [B-NET] 捕获 pm-redirects return: {request.url[:150]}")
                    page.on("request", _on_request)

                    _log("      [B7] 通过浏览器点击 consent 按钮 ...")
                    for sel in ['button#consentButton', 'button:has-text("Agree")',
                                'button:has-text("同意并继续")', 'button[type="submit"]']:
                        btn = page.query_selector(sel)
                        if btn and btn.is_visible():
                            btn.click()
                            _log(f"      [B7] 已点击: {sel}")
                            break
                    # 等待完整重定向链
                    _log("      [B8] 等待 PayPal → Stripe 重定向链 ...")
                    for wait_b8 in range(90):
                        cur = page.url
                        if "chatgpt.com" in cur or ("stripe.com" in cur and "redirect_status" in cur):
                            _log(f"      [B8] 完成: {cur[:120]}")
                            success = True
                            break
                        if wait_b8 == 30:
                            _log(f"      [B8-diag] 30s: {cur[:80]}")
                        time.sleep(1)
                    page.remove_listener("request", _on_request)
                    if captured_return_url:
                        _log(f"      [B8] 捕获到 {len(captured_return_url)} 个 pm-redirects 请求")
                    else:
                        _log("      [B8] 警告: 未捕获到 pm-redirects 请求")

        except Exception as e:
            _log(f"      [Browser] 异常: {e}")
            # 截图保存
            try:
                _safe_screenshot(page, "/tmp/paypal_browser_error.png")
                _log("      [Browser] 错误截图: /tmp/paypal_browser_error.png")
            except Exception:
                pass
            raise

        # 保存 PayPal cookies 供后续纯 HTTP 模式复用
        if success:
            try:
                all_cookies = ctx.cookies()
                pp_cookies = [c for c in all_cookies if "paypal.com" in (c.get("domain", ""))]
                if pp_cookies:
                    cookies_str = "; ".join(f"{c['name']}={c['value']}" for c in pp_cookies)
                    import json as _json_save, datetime as _dt_save
                    with open("/tmp/paypal_browser_cookies.json", "w") as _cf:
                        _json_save.dump({
                            "cookies_str": cookies_str,
                            "ts": _dt_save.datetime.now().isoformat(),
                            "email": paypal_email,
                        }, _cf)
                    _log(f"      [Browser] PayPal cookies 已保存 ({len(pp_cookies)} 个)")
            except Exception as e_save:
                _log(f"      [Browser] cookies 保存失败: {e_save}")

    # 持久化 profile 保留，下次运行复用（trusted device 生效）
    if success:
        _log("      [Browser] PayPal 浏览器授权成功!")
    return success


def _solve_hcaptcha_via_vlm(page, hcaptcha_frame, vlm_base_url, vlm_api_key, vlm_model, max_rounds=5):
    """在 Playwright 中使用 VLM 求解 hCaptcha 视觉挑战"""
    import base64
    for round_idx in range(max_rounds):
        _log(f"      [VLM-hCaptcha] 第 {round_idx + 1}/{max_rounds} 轮 ...")

        # 截图 hCaptcha 区域
        try:
            screenshot_bytes = hcaptcha_frame.locator("body").screenshot(timeout=10000)
        except Exception:
            screenshot_bytes = page.screenshot()
        b64_img = base64.b64encode(screenshot_bytes).decode()

        # 提取 prompt（挑战文字说明）
        prompt_text = ""
        try:
            prompt_el = hcaptcha_frame.query_selector(".prompt-text") or \
                        hcaptcha_frame.query_selector("[class*='prompt']")
            if prompt_el:
                prompt_text = prompt_el.inner_text()
        except Exception:
            pass
        _log(f"      [VLM-hCaptcha] prompt: {prompt_text[:60]}...")

        # 调用 VLM
        vlm_prompt = (
            f"This is a hCaptcha visual challenge screenshot. "
            f"The challenge says: '{prompt_text}'. "
            f"The image shows a 3x3 grid of tiles numbered 1-9 (left to right, top to bottom). "
            f"Which tiles match the challenge? Return ONLY a JSON: {{\"tiles\": [1, 3, 5]}} "
            f"where the numbers are the matching tile positions."
        )
        try:
            vlm_resp = requests.post(
                f"{vlm_base_url}/v1/chat/completions",
                json={
                    "model": vlm_model,
                    "messages": [{"role": "user", "content": [
                        {"type": "text", "text": vlm_prompt},
                        {"type": "image_url", "image_url": {"url": f"data:image/png;base64,{b64_img}"}},
                    ]}],
                    "max_tokens": 200,
                },
                headers={"Authorization": f"Bearer {vlm_api_key}"},
                timeout=45,
            )
            vlm_json = vlm_resp.json()
            if "error" in vlm_json:
                _log(f"      [VLM-hCaptcha] VLM 错误: {str(vlm_json['error'])[:200]}")
                continue
            if "choices" not in vlm_json:
                _log(f"      [VLM-hCaptcha] VLM 异常响应: {str(vlm_json)[:200]}")
                continue
            vlm_text = vlm_json["choices"][0]["message"]["content"]
            _log(f"      [VLM-hCaptcha] VLM 回复: {vlm_text[:100]}")

            # 解析 tiles
            m = re.search(r'\{[^}]*"tiles"\s*:\s*\[([0-9, ]+)\]', vlm_text)
            if m:
                tiles = [int(x.strip()) for x in m.group(1).split(",") if x.strip().isdigit()]
            else:
                # 兜底: 提取所有数字
                tiles = [int(x) for x in re.findall(r'\b([1-9])\b', vlm_text)]
            _log(f"      [VLM-hCaptcha] 选择 tiles: {tiles}")

            if not tiles:
                _log("      [VLM-hCaptcha] 无有效 tiles")
                continue

        except Exception as e:
            _log(f"      [VLM-hCaptcha] VLM 调用失败: {e}")
            continue

        # 点击对应的 tiles
        task_images = hcaptcha_frame.query_selector_all(".task-image") or \
                      hcaptcha_frame.query_selector_all("[class*='image']") or \
                      hcaptcha_frame.query_selector_all(".border-focus")
        _log(f"      [VLM-hCaptcha] 找到 {len(task_images)} 个 tile 元素")

        for tile_num in tiles:
            idx = tile_num - 1  # 1-based to 0-based
            if 0 <= idx < len(task_images):
                task_images[idx].click()
                time.sleep(random.uniform(0.3, 0.8))

        # 点击 verify/submit
        time.sleep(0.5)
        verify_btn = hcaptcha_frame.query_selector('button.verify-button') or \
                     hcaptcha_frame.query_selector('div.button-submit') or \
                     hcaptcha_frame.query_selector('[class*="submit"]')
        if verify_btn:
            verify_btn.click()
            _log("      [VLM-hCaptcha] 已点击验证按钮")

        time.sleep(3)

        # 检查是否通过
        still_has_captcha = False
        for frame in page.frames:
            if "hcaptcha" in frame.url:
                # 检查是否还有 challenge
                challenge = frame.query_selector(".challenge-container") or \
                            frame.query_selector("[class*='challenge']")
                if challenge and challenge.is_visible():
                    still_has_captcha = True
                break
        if not still_has_captcha:
            _log("      [VLM-hCaptcha] hCaptcha 已通过!")
            return True
        _log("      [VLM-hCaptcha] 未通过，重试 ...")

    return False


def _handle_paypal_redirect(
    redirect_url: str,
    paypal_cfg: dict,
    locale_profile: dict = None,
    ctx: dict = None,
) -> bool:
    """纯 HTTP 完成 PayPal 授权。
    支持两种路径：
      1. Cookied Login (ud-token) — 需要 paypal.cookies
      2. Full Login (邮箱→密码→hCaptcha→2FA) — 需要 email/password/imap
    """
    ctx = ctx or {}
    proxy_url = str(ctx.get("proxy_url") or "").strip()
    captcha_api_key = ctx.get("captcha_api_key", "")
    paypal_cookies_str = paypal_cfg.get("cookies", "")
    paypal_email = paypal_cfg.get("email", "")
    paypal_password = paypal_cfg.get("password", "")
    ud_return_url = ""

    # 尝试加载浏览器保存的 PayPal cookies
    if not paypal_cookies_str:
        try:
            import json as _json
            with open("/tmp/paypal_browser_cookies.json", "r") as _cf:
                saved = _json.load(_cf)
            saved_cookies = saved.get("cookies_str", "")
            if saved_cookies:
                paypal_cookies_str = saved_cookies
                _log(f"      [PayPal] 复用浏览器保存的 cookies ({saved.get('email', '?')})")
        except Exception:
            pass

    # ── 创建 HTTP session (curl_cffi Chrome 指纹) ──
    try:
        from curl_cffi.requests import Session as CffiSession
        http = CffiSession(impersonate="chrome136")
        _log("      [PayPal] 使用 curl_cffi (chrome136 TLS 指纹)")
    except ImportError:
        http = requests.Session()
        _log("      [PayPal] curl_cffi 不可用，使用 requests (TLS 指纹暴露风险)")
    http.headers.update({
        "User-Agent": USER_AGENT,
        "Accept": "text/html,application/xhtml+xml,application/xml;q=0.9,image/avif,image/webp,*/*;q=0.8",
        "Accept-Language": "zh-CN,zh;q=0.9,en;q=0.8",
        "sec-ch-ua": '"Chromium";v="146", "Google Chrome";v="146", "Not=A?Brand";v="99"',
        "sec-ch-ua-mobile": "?0",
        "sec-ch-ua-platform": '"Windows"',
        "Sec-Fetch-Dest": "document",
        "Sec-Fetch-Mode": "navigate",
        "Sec-Fetch-Site": "cross-site",
    })
    try:
        http.trust_env = False
    except Exception:
        pass
    if proxy_url:
        _apply_proxy_to_http_session(http, proxy_url)
    if paypal_cookies_str:
        for pair in paypal_cookies_str.split(";"):
            pair = pair.strip()
            if "=" in pair:
                k, v = pair.split("=", 1)
                http.cookies.set(k.strip(), v.strip(), domain=".paypal.com", path="/")

    # [1] 跟随 Stripe redirect → PayPal /agreements/approve
    # 默认跳过 hermes 纯 HTTP 路径——PayPal 对非浏览器 session 返回 genericError(DEFAULT)，
    # 实测 2026-04 近期所有 daemon 日志 hermes 100% 失败（55+ 次全 fallback），每次浪费 5-10s。
    # 如需保留旧路径作为逆向参考，设 SKIP_HERMES_FAST_PATH=0。
    if str(os.environ.get("SKIP_HERMES_FAST_PATH", "1")).lower() in ("1", "true", "yes", "on"):
        if paypal_email and paypal_password:
            _log("      [1] SKIP_HERMES_FAST_PATH=1，直接走浏览器模式")
            return _paypal_browser_authorize(
                redirect_url, paypal_cfg,
                captcha_api_key=captcha_api_key, proxy_url=proxy_url,
            )
    # 如果有有效 cookies，尝试纯 HTTP 路径；否则直接走浏览器（跳过必失败的 HTTP）
    if not paypal_cookies_str and paypal_email and paypal_password:
        _log("      [1] 无 PayPal cookies，直接走浏览器模式（跳过 HTTP）")
        return _paypal_browser_authorize(
            redirect_url, paypal_cfg,
            captcha_api_key=captcha_api_key, proxy_url=proxy_url,
        )
    _log("      [1] 跟随 Stripe redirect → PayPal ...")
    resp1 = http.get(redirect_url, allow_redirects=True, timeout=30)
    _log(f"      [1] 到达: {resp1.url[:120]}  status={resp1.status_code}")
    if resp1.status_code == 403:
        _log("      [1] 403 被拦截，走浏览器模式")
        return _paypal_browser_authorize(
            redirect_url, paypal_cfg,
            captcha_api_key=captcha_api_key, proxy_url=proxy_url,
        )
    html = resp1.text
    ba_token = urllib.parse.parse_qs(
        urllib.parse.urlparse(resp1.url).query
    ).get("ba_token", [""])[0]

    # 提取页面参数
    csrf = ""
    for pat in [r'name="_csrf"\s+value="([^"]+)"',
                r'"csrfNonce"\s*:\s*"([^"]+)"',
                r'"token"\s*:\s*"([^"]{20,})"']:
        m = re.search(pat, html)
        if m:
            csrf = m.group(1)
            break
    sid = ""
    for pat in [r'_sessionID.*?value="([^"]+)"', r'"_sessionID"\s*:\s*"([^"]+)"']:
        m = re.search(pat, html)
        if m:
            sid = m.group(1)
            break
    ctx_id = ""
    m = re.search(r'"ctxId"\s*:\s*"([^"]+)"', html)
    if m:
        ctx_id = m.group(1)
    flow_id = ctx_id
    m = re.search(r'"flowId"\s*:\s*"([^"]+)"', html)
    if m:
        flow_id = m.group(1)
    recaptcha_key = ""
    for rk_pat in [r'"fppAPIKey"\s*:\s*"([^"]+)"',
                   r'recaptcha[^"]*?key[^"]*?["\']\s*:\s*["\']([^"\']{20,})',
                   r'enterpriseKey["\']?\s*:\s*["\']([^"\']+)',
                   r'render/([A-Za-z0-9_-]{30,})\?']:
        m = re.search(rk_pat, html, re.I)
        if m:
            recaptcha_key = m.group(1)
            break
    _log(f"      [1] csrf={csrf[:20]}... ba_token={ba_token} reCAPTCHA_key={'yes' if recaptcha_key else 'no'}")

    # ── 判断登录状态 ──
    at_hermes = "/webapps/hermes" in resp1.url
    logged_in = at_hermes

    if not at_hermes and paypal_cookies_str:
        # 尝试 ud-token 快速登录
        _log("      [2-UD] 尝试 cookied login ...")
        ud_data = {
            "_csrf": csrf, "_sessionID": sid, "intent": "checkout",
            "ctxId": ctx_id, "flowId": flow_id,
            "returnUri": "/webapps/hermes", "locale.x": "zh_XC",
            "state": urllib.parse.urlparse(resp1.url).query,
            "fn_sync_data": "",
        }
        resp_ud = http.post(
            "https://www.paypal.com/signin/ud-token", data=ud_data,
            headers={
                "X-Requested-With": "XMLHttpRequest",
                "Accept": "application/json",
                "Content-Type": "application/x-www-form-urlencoded",
                "Origin": "https://www.paypal.com",
                "Referer": resp1.url,
            }, timeout=30,
        )
        _log(f"      [2-UD] ud-token status={resp_ud.status_code}")
        if resp_ud.status_code == 200:
            try:
                ud_json = resp_ud.json()
                if ud_json.get("returnUrl") or ud_json.get("email"):
                    logged_in = True
                    ud_return_url = ud_json.get("returnUrl", "")
                    _log(f"      [2-UD] cookied login 成功 (returnUrl={'yes' if ud_return_url else 'no'})")
            except Exception:
                pass
        if not logged_in:
            _log("      [2-UD] cookied login 失败，回退到完整登录")

    if not logged_in:
        if not paypal_email or not paypal_password:
            raise RuntimeError(
                "PayPal 授权需要: (1) 有效 cookies 或 (2) email + password"
            )
        try:
            _paypal_full_login(
                http, html, resp1.url, paypal_cfg, captcha_api_key,
                csrf, sid, flow_id, ctx_id, recaptcha_key,
            )
        except Exception as e:
            _log(f"      纯 HTTP 登录失败: {e}")
            _log("      回退到浏览器模式 ...")
            return _paypal_browser_authorize(
                redirect_url, paypal_cfg,
                captcha_api_key=captcha_api_key,
                proxy_url=proxy_url,
            )

    # ── [H] GET hermes ──
    # 优先使用 ud-token 返回的 URL（包含正确的 EC token）
    # 构造 hermes URL（必须包含 ba_token + EC token）
    hermes_url = (
        f"https://www.paypal.com/webapps/hermes"
        f"?flow=1-P&ulReturn=true&ba_token={ba_token}"
    )
    if flow_id:
        hermes_url += f"&token={flow_id}"
    # ud-token returnUrl 可能包含额外参数（如 ssrt/rcache）
    if ud_return_url:
        _log(f"      [H] ud-token returnUrl: {ud_return_url[:100]}")
        if "ba_token=" in ud_return_url and "token=" in ud_return_url:
            hermes_url = f"https://www.paypal.com{ud_return_url}" if ud_return_url.startswith("/") else ud_return_url
    if at_hermes:
        hermes_html = html
        hermes_final_url = resp1.url
        _log("      [H] 已在 hermes 页面")
    else:
        _log("      [H] GET hermes ...")
        resp_h = http.get(hermes_url, timeout=30)
        hermes_html = resp_h.text
        hermes_final_url = resp_h.url
        _log(f"      [H] hermes status={resp_h.status_code} url={resp_h.url[:80]}")

    # 提取 fundingOptionId + EC token
    funding_m = re.search(r'"fundingOptionId"\s*:\s*"([^"]+)"', hermes_html)
    funding_id = funding_m.group(1) if funding_m else ""
    ec_token = urllib.parse.parse_qs(
        urllib.parse.urlparse(hermes_final_url).query
    ).get("token", [""])[0]
    if not ec_token:
        m = re.search(r'(EC-[A-Z0-9]{17,})', hermes_html)
        ec_token = m.group(1) if m else ""
    _log(f"      [H] fundingOptionId={funding_id}  ec={ec_token}")

    if not funding_id or not ec_token:
        _title = re.search(r'<title>(.*?)</title>', hermes_html)
        title_text = _title.group(1) if _title else "N/A"
        _log(f"      [H] hermes title: {title_text}")
        # hermes 失败（genericError / 需要重新登录）→ 回退到浏览器
        if paypal_email and paypal_password:
            _log("      [H] hermes 失败，回退到浏览器模式 ...")
            return _paypal_browser_authorize(
                redirect_url, paypal_cfg,
                captcha_api_key=captcha_api_key, proxy_url=proxy_url,
            )
        raise RuntimeError(
            f"hermes 参数缺失 (可能需要登录): funding={funding_id} ec={ec_token}"
        )

    # ── [G] GraphQL authorize ──
    _log("      [G] graphql authorize ...")
    gql = [{
        "operationName": "authorize",
        "variables": {
            "billingAgreementId": ec_token,
            "fundingPreference": {
                "fundingOptionId": funding_id,
                "balancePreference": "OPT_OUT",
            },
            "legalAgreements": {},
        },
        "query": (
            "mutation authorize("
            "$billingAgreementId: String!, $addressId: String, "
            "$fundingPreference: billingFundingPreferenceInput, "
            "$legalAgreements: billingLegalAgreementsInput"
            ") { billing { authorize( "
            "billingAgreementId: $billingAgreementId "
            "addressId: $addressId "
            "fundingPreference: $fundingPreference "
            "legalAgreements: $legalAgreements "
            ") { billingAgreementToken paymentAction "
            "returnURL { href __typename } "
            "buyer { userId __typename } __typename } __typename } }"
        ),
    }]
    resp_gql = http.post(
        "https://www.paypal.com/graphql/", json=gql,
        headers={
            "Content-Type": "application/json",
            "X-Requested-With": "fetch",
            "X-App-Name": "checkoutuinodeweb",
            "Origin": "https://www.paypal.com",
            "Referer": hermes_final_url,
        }, timeout=30,
    )
    _log(f"      [G] graphql status={resp_gql.status_code}")
    if resp_gql.status_code != 200:
        raise RuntimeError(
            f"graphql 失败: {resp_gql.status_code} {resp_gql.text[:300]}"
        )
    try:
        ret_url = resp_gql.json()[0]["data"]["billing"]["authorize"]["returnURL"]["href"]
    except Exception:
        raise RuntimeError(f"graphql 响应异常: {resp_gql.text[:500]}")
    _log(f"      [G] return URL: {ret_url[:100]}")

    # ── [R] GET return URL → Stripe 完成 ──
    _log("      [R] 回调 Stripe ...")
    resp_ret = http.get(ret_url, allow_redirects=True, timeout=30)
    _log(f"      [R] 最终: {resp_ret.url[:100]}  status={resp_ret.status_code}")
    _log("      PayPal 授权成功!")
    return True



def _fetch_paypal_otp(paypal_cfg: dict, timeout: int = 90) -> str:
    """从 CF KV 取 PayPal 发送的 2FA OTP。

    前提：PayPal 账户绑定的邮箱（`paypal_cfg["email"]`）已迁移到 catch-all
    域名，PayPal 发的 OTP 邮件就会落进 otp-relay Worker 写到 KV。
    若仍是 IMAP 邮箱（QQ 等），KV 里取不到，会超时返回空串。
    """
    target = (paypal_cfg.get("email") or "").strip()
    if not target:
        _log("      [PayPal OTP] 缺 paypal.email 配置")
        return ""
    try:
        from cf_kv_otp_provider import CloudflareKVOtpProvider
    except ImportError as e:
        _log(f"      [PayPal OTP] cf_kv_otp_provider 不可用: {e}")
        return ""
    try:
        provider = CloudflareKVOtpProvider.from_env_or_secrets()
        otp = provider.wait_for_otp(target, timeout=timeout)
        _log(f"      [PayPal OTP] 收到 {otp} (key={target})")
        return otp
    except TimeoutError:
        _log(f"      [PayPal OTP] CF KV 等 OTP 超时 {timeout}s key={target}")
        return ""
    except Exception as e:
        _log(f"      [PayPal OTP] CF KV 取异常: {e}")
        return ""


def confirm_payment(
    session: requests.Session,
    pk: str,
    session_id: str,
    pm_id: str,
    card: dict | None,
    captcha_token: str,
    init_resp: dict,
    stripe_ver: str = STRIPE_VERSION_BASE,
    captcha_cfg: dict = None,
    captcha_ekey: str = "",
    ctx: dict = None,
    locale_profile: dict = None,
) -> dict:
    ctx = ctx or {}
    locale_profile = locale_profile or LOCALE_PROFILES["US"]
    guid = ctx.get("guid") or _gen_fingerprint()[0]
    muid = ctx.get("muid") or _gen_fingerprint()[0]
    sid  = ctx.get("sid")  or _gen_fingerprint()[0]
    runtime_version = ctx.get("runtime_version") or DEFAULT_STRIPE_RUNTIME_VERSION
    locale_short = ctx.get("locale") or _locale_short(locale_profile)
    top_checkout_config_id = ctx.get("top_checkout_config_id") or ctx.get("config_id", "")
    elements_session_config_id = (
        ctx.get("elements_session_config_id")
        or str(uuid.uuid4())
    )
    confirm_mode = ctx.get("confirm_mode", "inline_payment_method_data")

    # 优先从 total_summary.due 获取金额（最准确）
    expected_amount = "0"
    total_summary = init_resp.get("total_summary", {})
    if total_summary.get("due") is not None:
        expected_amount = str(total_summary["due"])
    elif init_resp.get("invoice", {}).get("amount_due") is not None:
        expected_amount = str(init_resp["invoice"]["amount_due"])
    else:
        line_items = init_resp.get("line_items", [])
        if line_items:
            total = sum(item.get("amount", 0) for item in line_items)
            expected_amount = str(total)


    init_checksum = init_resp.get("init_checksum", "")
    stripe_js_id = ctx.get("stripe_js_id", str(uuid.uuid4()))
    elements_session_id = ctx.get("elements_session_id", _gen_elements_session_id())
    stripe_hosted_url = (
        ctx.get("stripe_hosted_url")
        or init_resp.get("stripe_hosted_url")
        or ""
    )
    success_return_url = (
        ctx.get("return_url")
        or init_resp.get("return_url")
        or init_resp.get("url")
        or ""
    )
    checkout_url = stripe_hosted_url or success_return_url
    if stripe_hosted_url and success_return_url:
        parsed_hosted = urllib.parse.urlsplit(stripe_hosted_url)
        hosted_query = urllib.parse.urlencode(
            [
                ("returned_from_redirect", "true"),
                ("ui_mode", "custom"),
                ("return_url", success_return_url),
            ]
        )
        checkout_url = urllib.parse.urlunsplit(
            (
                parsed_hosted.scheme,
                parsed_hosted.netloc,
                parsed_hosted.path,
                hosted_query,
                parsed_hosted.fragment,
            )
        )


    ver = STRIPE_VERSION_FULL

    data = {
        "guid": guid,
        "muid": muid,
        "sid": sid,
        "expected_amount": expected_amount,
        "expected_payment_method_type": ctx.get("payment_method_type", "card"),
        "key": pk,
        "_stripe_version": ver,
  
        "init_checksum": init_checksum,
     
        "version": runtime_version,
      
        "return_url": checkout_url,
    
        "elements_session_client[elements_init_source]": "custom_checkout",
        "elements_session_client[referrer_host]": "chatgpt.com",
        "elements_session_client[stripe_js_id]": stripe_js_id,
        "elements_session_client[locale]": locale_short,
        "elements_session_client[is_aggregation_expected]": "false",
        "elements_session_client[session_id]": elements_session_id,
        "elements_session_client[client_betas][0]": "custom_checkout_server_updates_1",
        "elements_session_client[client_betas][1]": "custom_checkout_manual_approval_1",
  
        "client_attribution_metadata[client_session_id]": stripe_js_id,
        "client_attribution_metadata[checkout_session_id]": session_id,
        "client_attribution_metadata[checkout_config_id]": top_checkout_config_id,
        "client_attribution_metadata[elements_session_id]": elements_session_id,
        "client_attribution_metadata[elements_session_config_id]": elements_session_config_id,
        "client_attribution_metadata[merchant_integration_source]": "checkout",
        "client_attribution_metadata[merchant_integration_subtype]": "payment-element",
        "client_attribution_metadata[merchant_integration_version]": "custom",
        "client_attribution_metadata[payment_intent_creation_flow]": "deferred",
        "client_attribution_metadata[payment_method_selection_flow]": "automatic",
        "client_attribution_metadata[merchant_integration_additional_elements][0]": "payment",
        "client_attribution_metadata[merchant_integration_additional_elements][1]": "address",
    }
    consent_behavior = ctx.get("include_terms_of_service_consent")
    if consent_behavior is None:
        consent_collection = init_resp.get("consent_collection", {}) or {}
        consent_behavior = consent_collection.get("terms_of_service") not in (None, "", "none")
    if consent_behavior:
        data["consent[terms_of_service]"] = "accepted"

    data.update(ctx.get("elements_options_client") or _elements_options_client_payload())

    if ctx.get("js_checksum"):
        data["js_checksum"] = ctx["js_checksum"]
    if ctx.get("rv_timestamp"):
        data["rv_timestamp"] = ctx["rv_timestamp"]

  
    if captcha_token:
        data["passive_captcha_token"] = captcha_token
    if captcha_ekey:
        data["passive_captcha_ekey"] = captcha_ekey

    if confirm_mode == "inline_payment_method_data":
        if not card:
            raise RuntimeError("inline confirm 模式缺少 card 数据")
        if not data.get("js_checksum") or not data.get("rv_timestamp"):
            raise RuntimeError("inline confirm 需要 runtime.js_checksum 与 runtime.rv_timestamp")
        data.update(_build_inline_payment_method_fields(card, session_id, ctx, runtime_version))
    else:
        if not pm_id:
            raise RuntimeError("shared_payment_method 模式缺少 payment_method")
        data["payment_method"] = pm_id
  

    url = f"{STRIPE_API}/v1/payment_pages/{session_id}/confirm"
    _log("[5/6] 确认支付 (confirm) ...")
    _log_request("POST", url, data=data, tag="[5/6] confirm")
    resp = session.post(url, data=data, headers=_stripe_headers())
    _log_response(resp, tag="[5/6] confirm")
    if (
        resp.status_code == 400
        and "consent[terms_of_service]" not in data
        and "terms of service" in (resp.text or "").lower()
    ):
        _log("      confirm 提示需要接受 merchant terms of service，自动补 consent 后重试一次 ...")
        data["consent[terms_of_service]"] = "accepted"
        ctx["include_terms_of_service_consent"] = True
        _log_request("POST", url, data=data, tag="[5/6] confirm(retry_tos)")
        resp = session.post(url, data=data, headers=_stripe_headers())
        _log_response(resp, tag="[5/6] confirm(retry_tos)")
    if resp.status_code != 200:
        raise RuntimeError(f"confirm 失败 [{resp.status_code}]: {resp.text[:500]}")

    confirm_data = resp.json()

    # 从顶层、payment_intent 或 setup_intent 提取 next_action
    next_action = confirm_data.get("next_action")
    if not next_action:
        pi_obj = confirm_data.get("payment_intent")
        if pi_obj and isinstance(pi_obj, dict):
            next_action = pi_obj.get("next_action")
    if not next_action:
        seti = _find_setup_intent(confirm_data)
        if seti and isinstance(seti, dict):
            next_action = seti.get("next_action")

    if next_action and next_action.get("type") == "use_stripe_sdk":
        _log("      触发 3DS/challenge 验证，正在处理 ...")
        _handle_3ds(session, pk, confirm_data, captcha_token, stripe_ver, captcha_cfg,
                    locale_profile=locale_profile, ctx=ctx)

    return confirm_data


def _extract_terminal_payment_failure(intent_obj: dict, source_kind: str = "setup_intent") -> dict | None:
    """把 Stripe 已经明确给出的终态失败对象标准化，避免继续误判成“要重试/继续轮询”."""
    if not isinstance(intent_obj, dict):
        return None

    status = intent_obj.get("status", "")
    error = intent_obj.get("last_setup_error") or intent_obj.get("last_payment_error") or {}
    if status != "requires_payment_method" or not error:
        return None

    err_code = (error.get("code") or "").lower()
    err_msg = (error.get("message") or "").lower()
    if "captcha" in err_msg or "authentication_failure" in err_code:
        return None

    return {
        "state": "failed",
        "payment_object_status": status,
        "source_kind": source_kind,
        "error": error,
        source_kind: intent_obj,
    }


def _find_setup_intent(data: dict) -> dict | None:
    si = data.get("setup_intent")
    if si:
        return si
    pm_obj = data.get("payment_method_object")
    if pm_obj and isinstance(pm_obj, dict):
        return pm_obj.get("setup_intent")
    raw = json.dumps(data)
    m = re.search(r"seti_[A-Za-z0-9]+", raw)
    if m:
        return {"id": m.group(0)}
    return None


def _build_3ds_browser_payload(locale_profile: dict, ctx: dict) -> dict:
    return {
        "fingerprintAttempted": False,
        "fingerprintData": None,
        "challengeWindowSize": None,
        "threeDSCompInd": "Y",
        "browserJavaEnabled": False,
        "browserJavascriptEnabled": True,
        "browserLanguage": locale_profile.get("browser_language", "en-US"),
        "browserColorDepth": str(locale_profile.get("color_depth", 24)),
        "browserScreenHeight": str(locale_profile.get("screen_h", 1080)),
        "browserScreenWidth": str(locale_profile.get("screen_w", 1920)),
        "browserTZ": str(_browser_tz_offset(locale_profile)),
        "browserUserAgent": USER_AGENT,
    }


def _handle_3ds(
    session: requests.Session,
    pk: str,
    confirm_data: dict,
    captcha_token: str,
    stripe_ver: str = STRIPE_VERSION_BASE,
    captcha_cfg: dict = None,
    locale_profile: dict = None,
    ctx: dict = None,
):
    """处理 3DS2 认证流程 (模拟浏览器: captcha → verify_challenge → Apata指纹 → 3ds2/authenticate)"""
    locale_profile = locale_profile or LOCALE_PROFILES["US"]
    ctx = ctx or {}
    browser_challenge_cfg = ctx.get("browser_challenge") or {}
    stage_proxy_cfg = ctx.get("stage_proxies") or {}
    raw = json.dumps(confirm_data)

    # 查找 setatt_ (直接在 confirm 响应中)
    source_match = re.search(r"(setatt_[A-Za-z0-9]+)", raw)
    source = source_match.group(1) if source_match else None
    _log(f"      3DS: setatt_ = {source}")

    # 查找 seti_ 和 client_secret
    seti_match = re.search(r"(seti_[A-Za-z0-9]+)", raw)
    seti_id = seti_match.group(1) if seti_match else None
    _log(f"      3DS: seti_id = {seti_id}")

    client_secret = None
    if seti_id:
        cs_match = re.search(rf"({re.escape(seti_id)}_secret_[A-Za-z0-9]+)", raw)
        if cs_match:
            client_secret = cs_match.group(1)
    _log(f"      3DS: client_secret = {client_secret[:40] + '...' if client_secret else None}")


    challenge_site_key = None
    challenge_rqdata = ""
    challenge_verify_url = None
    intent_id = None
    intent_client_secret = None

    # 优先从 payment_intent 提取 challenge 信息
    pi_obj = confirm_data.get("payment_intent")
    if pi_obj and isinstance(pi_obj, dict):
        intent_id = pi_obj.get("id")
        intent_client_secret = pi_obj.get("client_secret")
        na = pi_obj.get("next_action", {})
        sdk_info = na.get("use_stripe_sdk", {})
        stripe_js = sdk_info.get("stripe_js", {})
        if stripe_js.get("site_key"):
            challenge_site_key = stripe_js["site_key"]
            challenge_rqdata = stripe_js.get("rqdata", "")
            challenge_verify_url = stripe_js.get("verification_url", "")
            _log(f"      检测到 payment_intent confirmation challenge (site_key: {challenge_site_key[:20]}...)")

    # 如果 payment_intent 没有，再从 setup_intent 提取
    if not challenge_site_key:
        seti_obj = _find_setup_intent(confirm_data)
        if seti_obj and isinstance(seti_obj, dict):
            na = seti_obj.get("next_action", {})
            sdk_info = na.get("use_stripe_sdk", {})
            stripe_js = sdk_info.get("stripe_js", {})
            if stripe_js.get("site_key"):
                challenge_site_key = stripe_js["site_key"]
                challenge_rqdata = stripe_js.get("rqdata", "")
                challenge_verify_url = stripe_js.get("verification_url", "")
                _log(f"      检测到 setup_intent confirmation challenge (site_key: {challenge_site_key[:20]}...)")

    # 用于 verify_challenge 的 intent 标识（兼容 pi_ 和 seti_）
    if not intent_id:
        intent_id = seti_id
    if not intent_client_secret:
        intent_client_secret = client_secret

    merchant_id = (
        confirm_data.get("account_settings", {}).get("account_id")
        or ctx.get("merchant_account_id")
        or ""
    )
    effective_browser_challenge_cfg = dict(browser_challenge_cfg or {})
    verify_browser_proxy = _resolve_stage_proxy_cfg(stage_proxy_cfg, "verify_challenge_browser")
    if verify_browser_proxy is not _PROXY_OVERRIDE_SENTINEL:
        effective_browser_challenge_cfg["proxy_url"] = _build_proxy_url_from_cfg(verify_browser_proxy)

    if challenge_site_key and intent_id and intent_client_secret and (captcha_cfg or browser_challenge_cfg.get("enabled")):
        # 构建 verify_challenge URL
        if challenge_verify_url and challenge_verify_url.startswith("/"):
            actual_verify_url = f"{STRIPE_API}{challenge_verify_url}"
        elif intent_id.startswith("pi_"):
            actual_verify_url = f"{STRIPE_API}/v1/payment_intents/{intent_id}/verify_challenge"
        else:
            actual_verify_url = f"{STRIPE_API}/v1/setup_intents/{intent_id}/verify_challenge"

        challenge_hcaptcha_cfg = {
            "site_key": challenge_site_key,
            "rqdata": challenge_rqdata,
            "is_invisible": False,
            "website_url": _build_stripe_hcaptcha_url(invisible=False),
        }

        _log("      解 challenge captcha ...")
        browser_verify_result = None
        verify_form_base = {
            "client_secret": intent_client_secret,
            "captcha_vendor_name": "hcaptcha",
            "key": pk,
            "_stripe_version": STRIPE_VERSION_FULL,
        }
        if browser_challenge_cfg.get("enabled"):
            effective_browser_challenge_cfg = dict(effective_browser_challenge_cfg or {})
            if not effective_browser_challenge_cfg.get("external_solver"):
                bundled_solver = os.path.join(
                    os.path.dirname(os.path.abspath(__file__)),
                    "hcaptcha_auto_solver.py",
                )
                python_candidates = [
                    str(os.environ.get("CTFML_PYTHON") or "").strip(),
                    "~/.venvs/ctfml/bin/python",
                    sys.executable,
                ]
                solver_python = next((p for p in python_candidates if p and os.path.exists(p)), sys.executable)
                auto_vlm_cfg = {
                    "enabled": True,
                    "model": "gpt-5.4",
                    "base_url": "https://YOUR_VLM_ENDPOINT/api",
                    "api_key": "",
                    "timeout_s": 45,
                }
                effective_browser_challenge_cfg["external_solver"] = {
                    "enabled": True,
                    "python": solver_python,
                    "script": bundled_solver,
                    "out_dir": "/tmp/hcaptcha_auto_solver_live",
                    "timeout_s": max(180, int(effective_browser_challenge_cfg.get("timeout_ms", 300000) / 1000)),
                    "headed": not bool(effective_browser_challenge_cfg.get("headless", False)),
                    "vlm": auto_vlm_cfg,
                }
            challenge_token, challenge_ekey, browser_verify_result = solve_stripe_hcaptcha_in_browser(
                challenge_hcaptcha_cfg,
                merchant_id=merchant_id,
                locale=locale_profile.get("browser_locale", "en-US"),
                browser_cfg=effective_browser_challenge_cfg,
                verify_url=actual_verify_url,
                verify_form_base=verify_form_base,
            )
        else:
            challenge_token, challenge_ekey = _solve_hcaptcha_auto(
                captcha_cfg,
                challenge_hcaptcha_cfg,
                ctx,
                locale_profile,
                session=session,
                merchant_id=merchant_id,
            )

        _log(f"      {_describe_challenge_artifact('challenge_response_token', challenge_token)}")
        if challenge_ekey:
            _log(f"      {_describe_challenge_artifact('challenge_response_ekey', challenge_ekey)}")
        else:
            _log("      challenge_response_ekey: <empty>")
        _log(f"      verify_challenge ({intent_id[:30]}...) ...")
        verify_data = {
            **verify_form_base,
            "challenge_response_token": challenge_token,
        }
        if challenge_ekey:
            verify_data["challenge_response_ekey"] = challenge_ekey

        verify_status_code = 0
        verify_text = ""
        if browser_verify_result and int(browser_verify_result.get("status") or 0):
            verify_status_code = int(browser_verify_result.get("status") or 0)
            verify_text = str(browser_verify_result.get("text") or "")
            _log_request("POST", actual_verify_url, data=verify_data, tag="[5/6] verify_challenge(browser)")
            _log(f"      使用浏览器内 verify_challenge 响应，跳过 Python requests verify")
        else:
            _log_request("POST", actual_verify_url, data=verify_data, tag="[5/6] verify_challenge")
            with _http_session_stage_proxy(session, stage_proxy_cfg, "verify_challenge"):
                resp = session.post(actual_verify_url, data=verify_data, headers=_stripe_headers())
            _log_response(resp, tag="[5/6] verify_challenge")
            verify_status_code = resp.status_code
            verify_text = resp.text

        if verify_status_code != 200:
            err_text = verify_text[:300]
            _log(f"      verify_challenge 返回 {verify_status_code}: {err_text}")
            if "no valid challenge" in err_text.lower():
                raise ChallengeReconfirmRequired(
                    f"challenge 已失效 (Stripe 返回 {verify_status_code}), 需要重新 confirm 获取新的 challenge"
                )
            raise RuntimeError(f"verify_challenge 失败 [{verify_status_code}]: {err_text}")

        verify_result = (
            browser_verify_result.get("json")
            if browser_verify_result and isinstance(browser_verify_result.get("json"), dict)
            else json.loads(verify_text)
        )
        verify_status = verify_result.get("status", "unknown")
        _log(f"      verify_challenge 状态: {verify_status}")

        # 检测 captcha challenge 失败（payment_intent 用 last_payment_error，setup_intent 用 last_setup_error）
        payment_error = verify_result.get("last_payment_error", {})
        setup_error = verify_result.get("last_setup_error", {})
        error_to_check = payment_error if payment_error else setup_error
        if error_to_check:
            err_code = error_to_check.get("code", "")
            err_msg = error_to_check.get("message", "")
            err_decline = error_to_check.get("decline_code", "")
            _log(
                "      verify_challenge error: "
                f"code={err_code or '-'} decline_code={err_decline or '-'} msg={err_msg or '-'}"
            )
            if "captcha" in err_msg.lower() or "authentication_failure" in err_code:
                raise ChallengeReconfirmRequired(
                    f"challenge captcha 被 Stripe 拒绝: [{err_code}] {err_msg}"
                )

        source_kind = "payment_intent" if intent_id.startswith("pi_") else "setup_intent"
        terminal_failure = _extract_terminal_payment_failure(verify_result, source_kind=source_kind)
        if terminal_failure:
            ctx["terminal_result"] = terminal_failure
            err = terminal_failure.get("error", {})
            _log(
                "      verify_challenge 已落到终态失败: "
                f"[{err.get('code', '?')}] {err.get('decline_code', '')} {err.get('message', '')}".strip()
            )
            return

        if verify_status == "requires_payment_method":
            raise ChallengeReconfirmRequired(
                "verify_challenge 后 setup_intent 进入 requires_payment_method，需要重新 confirm 获取新的 challenge"
            )

        # verify 成功, 从响应中提取 setatt_
        verify_raw = json.dumps(verify_result)
        new_source = re.search(r"(setatt_[A-Za-z0-9]+)", verify_raw)
        if new_source:
            source = new_source.group(1)
            _log(f"      从 verify 响应中获取 setatt_: {source[:30]}...")

    elif seti_id and client_secret and not source:
        # 没有 challenge 但也没有 setatt_, 尝试原始 verify_challenge
        verify_url = f"{STRIPE_API}/v1/setup_intents/{seti_id}/verify_challenge"
        _log(f"      verify_challenge (seti: {seti_id[:30]}...) ...")
        verify_data = {
            "client_secret": client_secret,
            "challenge_response_token": captcha_token,
            "captcha_vendor_name": "hcaptcha",
            "key": pk,
            "_stripe_version": STRIPE_VERSION_FULL,
        }
        if browser_challenge_cfg.get("enabled"):
            fallback_hcaptcha_cfg = {
                "site_key": challenge_site_key or HCAPTCHA_SITE_KEY_FALLBACK,
                "rqdata": challenge_rqdata,
                "is_invisible": False,
                "website_url": _build_stripe_hcaptcha_url(invisible=False),
            }
            challenge_token, challenge_ekey, _ = solve_stripe_hcaptcha_in_browser(
                fallback_hcaptcha_cfg,
                merchant_id=merchant_id,
                locale=locale_profile.get("browser_locale", "en-US"),
                browser_cfg=browser_challenge_cfg,
            )
            verify_data["challenge_response_token"] = challenge_token
            if challenge_ekey:
                verify_data["challenge_response_ekey"] = challenge_ekey
        elif captcha_cfg:
            fallback_hcaptcha_cfg = {
                "site_key": challenge_site_key or HCAPTCHA_SITE_KEY_FALLBACK,
                "rqdata": challenge_rqdata,
                "is_invisible": False,
                "website_url": _build_stripe_hcaptcha_url(invisible=False),
            }
            challenge_token, challenge_ekey = _solve_hcaptcha_auto(
                captcha_cfg,
                fallback_hcaptcha_cfg,
                ctx,
                locale_profile,
                session=session,
                merchant_id=merchant_id,
            )
            verify_data["challenge_response_token"] = challenge_token
            if challenge_ekey:
                verify_data["challenge_response_ekey"] = challenge_ekey
        _log(f"      {_describe_challenge_artifact('challenge_response_token', verify_data.get('challenge_response_token', ''))}")
        if verify_data.get("challenge_response_ekey"):
            _log(f"      {_describe_challenge_artifact('challenge_response_ekey', verify_data['challenge_response_ekey'])}")
        else:
            _log("      challenge_response_ekey: <empty>")
        _log_request("POST", verify_url, data=verify_data, tag="[5/6] verify_challenge(fallback)")
        with _http_session_stage_proxy(session, stage_proxy_cfg, "verify_challenge"):
            resp = session.post(verify_url, data=verify_data, headers=_stripe_headers())
        _log_response(resp, tag="[5/6] verify_challenge(fallback)")
        if resp.status_code == 200:
            si_result = resp.json()
            _log(f"      verify_challenge 状态: {si_result.get('status', 'unknown')}")
            # 检测 captcha challenge 失败
            setup_error = si_result.get("last_setup_error", {})
            if setup_error:
                err_code = setup_error.get("code", "")
                err_msg = setup_error.get("message", "")
                err_decline = setup_error.get("decline_code", "")
                _log(
                    "      verify_challenge error: "
                    f"code={err_code or '-'} decline_code={err_decline or '-'} msg={err_msg or '-'}"
                )
                if "captcha" in err_msg.lower() or "authentication_failure" in err_code:
                    raise ChallengeReconfirmRequired(f"challenge captcha 被 Stripe 拒绝: [{err_code}] {err_msg}")
            verify_raw = json.dumps(si_result)
            new_source = re.search(r"(setatt_[A-Za-z0-9]+)", verify_raw)
            if new_source:
                source = new_source.group(1)
        else:
            _log(f"      verify_challenge 返回 {resp.status_code}: {resp.text[:300]}")
            if "no valid challenge" in resp.text.lower():
                raise ChallengeReconfirmRequired(
                    f"challenge 已失效 (Stripe 返回 {resp.status_code}), 需要重新 confirm 获取新的 challenge"
                )

    if source:
        auth_url = f"{STRIPE_API}/v1/3ds2/authenticate"
        _log(f"      3DS2 authenticate (source: {source[:30]}...) ...")
        auth_data = {
            "source": source,
            "browser": json.dumps(_build_3ds_browser_payload(locale_profile, ctx)),
            "one_click_authn_device_support[hosted]": "false",
            "one_click_authn_device_support[same_origin_frame]": "false",
            "one_click_authn_device_support[spc_eligible]": "true",
            "one_click_authn_device_support[webauthn_eligible]": "true",
            "one_click_authn_device_support[publickey_credentials_get_allowed]": "true",
            "frontend_execution": ctx.get("frontend_execution", DEFAULT_FRONTEND_EXECUTION),
            "key": pk,
            "_stripe_version": STRIPE_VERSION_FULL,
        }
        _log_request("POST", auth_url, data=auth_data, tag="[5/6] 3ds2/authenticate")
        with _http_session_stage_proxy(session, stage_proxy_cfg, "three_ds_authenticate"):
            resp = session.post(auth_url, data=auth_data, headers=_stripe_headers())
        _log_response(resp, tag="[5/6] 3ds2/authenticate")
        if resp.status_code == 200:
            result = resp.json()
            state = result.get("state", "unknown")
            trans_status = result.get("ares", {}).get("transStatus", "?")
            _log(f"      3DS2 结果: state={state}, transStatus={trans_status}")
            ctx["three_ds_result"] = {
                "state": state,
                "trans_status": trans_status,
                "source": result.get("source") or source,
                "acs_url": result.get("ares", {}).get("acsURL"),
                "creq": result.get("creq"),
                "three_ds_server_trans_id": result.get("ares", {}).get("threeDSServerTransID"),
            }
            if state == "challenge_required":
                _log("      3DS2 进入 challenge_required；这不是废卡，后续需要浏览器侧完成 challenge。")
                return
        else:
            _log(f"      3DS2 authenticate 返回 {resp.status_code}: {resp.text[:200]}")
    else:
        _log("      ⚠ 没有 setatt_ source, 跳过 3DS2 authenticate")
        raise RuntimeError("3DS 验证失败: 未获取到 setatt_ source, 无法完成认证")

  
    if seti_id and client_secret:
        time.sleep(3)
        poll_url = f"{STRIPE_API}/v1/setup_intents/{seti_id}"
        poll_params = {
            "client_secret": client_secret,
            "is_stripe_sdk": "false",
            "key": pk,
            "_stripe_version": STRIPE_VERSION_FULL,
        }
        _log(f"      查询 setup_intent 最终状态 ...")
        _log_request("GET", poll_url, params=poll_params, tag="[5/6] setup_intent状态")
        with _http_session_stage_proxy(session, stage_proxy_cfg, "setup_intent_poll"):
            poll_resp = session.get(poll_url, params=poll_params, headers=_stripe_headers())
        _log_response(poll_resp, tag="[5/6] setup_intent状态")
        if poll_resp.status_code == 200:
            si_data = poll_resp.json()
            si_status = si_data.get("status", "unknown")
            _log(f"      setup_intent 状态: {si_status}")
            terminal_failure = _extract_terminal_payment_failure(si_data, source_kind="setup_intent")
            if terminal_failure:
                ctx["terminal_result"] = terminal_failure
                err = terminal_failure.get("error", {})
                _log(
                    "      setup_intent 已落到终态失败: "
                    f"[{err.get('code', '?')}] {err.get('decline_code', '')} {err.get('message', '')}".strip()
                )
        else:
            _log("      ⚠ 无 seti_id / client_secret, 跳过 setup_intent 查询")


def poll_result(session: requests.Session, pk: str, session_id: str, stripe_ver: str = STRIPE_VERSION_BASE) -> dict:
    url = f"{STRIPE_API}/v1/payment_pages/{session_id}/poll"
    params = {
        "key": pk,
        "_stripe_version": stripe_ver,
    }

    _log("[6/6] 轮询支付结果 ...")
    attempt = 0
    # Stripe can keep a just-submitted checkout in processing longer than 60s;
    # only terminal states should end this poll loop.
    while True:
        attempt += 1
        time.sleep(2)
        _log_request("GET", url, params=params, tag=f"[6/6] poll({attempt})")
        try:
            resp = session.get(url, params=params, headers=_stripe_headers())
        except Exception as exc:
            _log(f"      poll 请求异常，继续无限重试: {str(exc)[:160]}")
            continue
        _log_response(resp, tag=f"[6/6] poll({attempt})")
        if resp.status_code != 200:
            _log(f"      poll 返回 {resp.status_code}, 重试 ...")
            continue

        data = resp.json()
        state = data.get("state", "unknown")
        payment_status = data.get("payment_object_status", "unknown")

        if state == "succeeded":
            return_url = data.get("return_url", "")
            _log(f"\n{'='*60}")
            _log(f"  支付成功!")
            _log(f"  state:          {state}")
            _log(f"  payment_status: {payment_status}")
            _log(f"  mode:           {data.get('mode', '?')}")
            _log(f"  return_url:     {return_url}")
            _log(f"{'='*60}\n")
            return data

        if state in ("failed", "expired", "canceled"):
            _log(f"\n  支付失败: state={state}")
            _log_raw(f"  完整 poll 响应: {json.dumps(data, ensure_ascii=False, indent=4)}")
            return data

        _log(f"      state={state}, payment_status={payment_status} (poll #{attempt})")



def _record_result(
    status: str,
    chatgpt_email: str = "",
    session_id: str = "",
    payment_channel: str = "card",
    processor_entity: str = "",
    config_path: str = "",
    error_msg: str = "",
    extra: dict = None,
):
    """把支付结果写入 SQLite 运行时数据库。"""
    record = {
        "ts": time.strftime("%Y-%m-%d %H:%M:%S"),
        "status": status,
        "chatgpt_email": chatgpt_email,
        "session_id": session_id,
        "channel": payment_channel,
        "entity": processor_entity,
        "config": os.path.basename(config_path) if config_path else "",
    }
    if error_msg:
        record["error"] = error_msg[:200]
    if extra:
        # 只保留 refresh_token 和 team_account_id，不落盘 access_token/session_token
        allowed = {"refresh_token", "team_account_id"}
        for k, v in extra.items():
            if k in allowed and v:
                record[k] = v
    try:
        get_db().add_card_result(record)
    except Exception:
        pass


def load_config(path: str) -> dict:
    script_dir = os.path.dirname(os.path.abspath(__file__))
    candidates = []

    def _add_candidate(candidate: str):
        if candidate and candidate not in candidates:
            candidates.append(candidate)

    _add_candidate(path)
    if not os.path.isabs(path):
        _add_candidate(os.path.join(script_dir, path))
    _add_candidate(os.path.join(script_dir, "config.auto.json"))

    for candidate in candidates:
        if os.path.exists(candidate):
            with open(candidate, "r", encoding="utf-8") as f:
                cfg = json.load(f)
            cfg["_loaded_from"] = candidate
            # 同步打码平台 base URL 到 module-level，让 helper 函数能拿到
            global _REMOTE_CAPTCHA_BASE_URL
            _REMOTE_CAPTCHA_BASE_URL = (
                (cfg.get("captcha", {}) or {}).get("api_url") or ""
            ).rstrip("/")
            return cfg

    raise FileNotFoundError(
        f"未找到配置文件。已尝试: {', '.join(candidates)}"
    )


def _resolve_config_relative_path(cfg: dict, path_value: str, default_value: str = "") -> str:
    candidate = str(path_value or default_value or "").strip()
    if not candidate:
        return ""
    if os.path.isabs(candidate):
        return candidate

    script_dir = os.path.dirname(os.path.abspath(__file__))
    base_dirs = []
    loaded_from = str(cfg.get("_loaded_from") or "").strip()
    if loaded_from:
        base_dirs.append(os.path.dirname(os.path.abspath(loaded_from)))
    base_dirs.append(script_dir)
    base_dirs.append(os.path.dirname(script_dir))

    seen = set()
    for base_dir in base_dirs:
        if not base_dir or base_dir in seen:
            continue
        seen.add(base_dir)
        resolved = os.path.abspath(os.path.join(base_dir, candidate))
        if os.path.exists(resolved):
            return resolved

    first_base = base_dirs[0] if base_dirs else script_dir
    return os.path.abspath(os.path.join(first_base, candidate))


def _normalize_terminal_result(payload: dict | None) -> dict:
    data = json.loads(json.dumps(payload or {}))
    data.setdefault("source_kind", "setup_intent")
    data.setdefault("payment_object_status", "requires_payment_method")
    err = data.setdefault("error", {})
    err.setdefault("code", "card_declined")
    err.setdefault("decline_code", "generic_decline")
    err.setdefault("message", "Your card was declined.")
    return data


def _build_offline_terminal_result(offline_cfg: dict) -> dict:
    explicit = offline_cfg.get("terminal_result")
    if explicit:
        return _normalize_terminal_result(explicit)

    scenario = str(offline_cfg.get("scenario") or "3ds_succeeded_card_declined").strip().lower()
    if scenario == "challenge_failed":
        return _normalize_terminal_result(
            {
                "source_kind": "setup_intent",
                "payment_object_status": "requires_payment_method",
                "error": {
                    "code": "setup_intent_authentication_failure",
                    "decline_code": "",
                    "message": "Captcha challenge failed. Try again with a different payment method.",
                },
            }
        )
    if scenario in {"no_3ds_card_declined", "direct_decline"}:
        return _normalize_terminal_result(
            {
                "source_kind": "payment_intent",
                "payment_object_status": "requires_payment_method",
                "error": {
                    "code": "card_declined",
                    "decline_code": "generic_decline",
                    "message": "Your card was declined.",
                },
            }
        )

    return _normalize_terminal_result(
        {
            "source_kind": "setup_intent",
            "payment_object_status": "requires_payment_method",
            "error": {
                "code": "card_declined",
                "decline_code": "generic_decline",
                "message": "Your card was declined.",
            },
        }
    )


def _build_offline_fresh_checkout_info(cfg: dict) -> dict:
    fresh_cfg = cfg.get("fresh_checkout") or {}
    offline_cfg = cfg.get("offline_replay") or {}
    flows_path = _resolve_config_relative_path(
        cfg,
        offline_cfg.get("flows_path") or fresh_cfg.get("flows_path"),
        "../flows",
    )
    bootstrap = _load_fresh_checkout_bootstrap(flows_path)
    body = _build_fresh_checkout_body(fresh_cfg, bootstrap)
    checkout_resp = bootstrap.get("checkout_response") or {}
    checkout_session_id, processor_entity, checkout_url = _extract_checkout_identifiers(checkout_resp)
    if not checkout_url and checkout_session_id and processor_entity:
        checkout_url = f"https://chatgpt.com/checkout/{processor_entity}/{checkout_session_id}"
    if not checkout_url:
        raise FreshCheckoutAuthError("离线回放未能从 flows 还原 checkout_url")

    return {
        "url": checkout_url,
        "session_id": checkout_session_id,
        "processor_entity": processor_entity,
        "body": body,
        "bootstrap": bootstrap,
    }


def _run_offline_replay(
    checkout_input: str,
    *,
    cfg: dict,
    card: dict,
    locale_profile: dict,
    force_fresh: bool = False,
    fresh_only: bool = False,
):
    offline_cfg = cfg.get("offline_replay") or {}
    scenario = str(offline_cfg.get("scenario") or "3ds_succeeded_card_declined").strip().lower()
    _log("      [offline] 已启用离线回放模式：仅使用本地 flows / fixture，不发起外部网络请求")

    effective_checkout_input = checkout_input
    fresh_info = None
    if _should_generate_fresh_checkout(checkout_input, force_fresh):
        fresh_info = _build_offline_fresh_checkout_info(cfg)
        effective_checkout_input = fresh_info["url"]

        body = fresh_info.get("body") or {}
        team_plan_data = body.get("team_plan_data") or {}
        billing_details = body.get("billing_details") or {}
        promo_campaign = body.get("promo_campaign") or {}
        _log("[fresh/offline] 从本地 flows 重建 checkout 创建参数 ...")
        _log(
            "      request: "
            f"plan_name={body.get('plan_name') or '?'} "
            f"workspace_name={team_plan_data.get('workspace_name') or '?'} "
            f"seat_quantity={team_plan_data.get('seat_quantity') or '?'} "
            f"country={billing_details.get('country') or '?'} "
            f"currency={billing_details.get('currency') or '?'} "
            f"promo={promo_campaign.get('promo_campaign_id') or ''} "
            f"checkout_ui_mode={body.get('checkout_ui_mode') or '?'}"
        )
        _log(f"      fresh checkout: {fresh_info['url']}")
        if fresh_only:
            _log(f"\n日志已保存到: {LOG_FILE}")
            print(fresh_info["url"])
            return fresh_info

    _log("[1/6] 解析 checkout session ID ...")
    session_id, stripe_checkout_url = parse_checkout_url(effective_checkout_input)
    _log(f"      session_id: {session_id}")
    if "chatgpt.com" in effective_checkout_input:
        _log("      输入格式: ChatGPT 嵌入式链接 → 转换为 Stripe URL")
    elif _should_generate_fresh_checkout(checkout_input, force_fresh):
        _log("      输入格式: fresh/auto → 已从本地 flows 重建 checkout")
    _log(f"      stripe_url: {stripe_checkout_url}")

    _log("[2/6] 初始化结账会话 (offline replay) ...")
    _log("      [offline] 跳过指纹、elements、Link、地址上报与遥测请求")
    _log(
        "      [offline] 使用卡: "
        f"****{card['number'][-4:]}  ({card['name']})  "
        f"locale={locale_profile.get('browser_locale', 'en-US')}"
    )

    trace_steps: list[dict] = []

    def _trace(step: str, **extra):
        trace_steps.append(
            {
                "step": step,
                "ts": int(time.time()),
                **extra,
            }
        )

    if scenario in {"challenge_failed", "challenge_pass_then_decline", "3ds_succeeded_card_declined"}:
        _log("[3/6] 进入 challenge/3DS 离线回放链路 ...")
        _trace("confirm", phase="challenge_entry")
        _log("[5/6] 确认支付 (offline replay) ...")
        _log("      触发 3DS/challenge 验证，正在处理 ...")
        _trace("challenge_detected", source_kind="setup_intent")
        if scenario == "challenge_failed":
            _log("      [offline] 模拟浏览器 challenge 结果: network_checkcaptcha(pass=true)=false")
            _log("      verify_challenge 状态: requires_payment_method")
            _log(
                "      challenge captcha 被 Stripe 拒绝: "
                "[setup_intent_authentication_failure] "
                "Captcha challenge failed. Try again with a different payment method."
            )
            _trace(
                "verify_challenge",
                status="requires_payment_method",
                error_code="setup_intent_authentication_failure",
            )
        else:
            _log("      [offline] 模拟浏览器 challenge 结果: network_checkcaptcha(pass=true)")
            _log("      verify_challenge 状态: requires_action")
            _log("      3DS2 authenticate (offline replay) ...")
            _log("      3DS2 结果: state=succeeded, transStatus=Y")
            _log("      查询 setup_intent 最终状态 ...")
            _log("      setup_intent 状态: requires_payment_method")
            _trace("network_checkcaptcha", pass_result=True)
            _trace("verify_challenge", status="requires_action")
            _trace("3ds2_authenticate", state="succeeded", trans_status="Y")
            _trace("setup_intent_terminal", status="requires_payment_method")
    elif scenario in {"no_3ds_card_declined", "direct_decline"}:
        _log("[3/6] 进入非 3DS 离线回放链路 ...")
        _trace("confirm", phase="direct_decline")
        _log("[5/6] 确认支付 (offline replay) ...")
        _log("      [offline] 未触发 3DS/challenge，直接进入支付终态")
        _trace("terminal_without_3ds", status="requires_payment_method")
    else:
        _log(f"[3/6] 未知 offline scenario={scenario!r}，回退到 challenge_pass_then_decline")
        _trace("scenario_fallback", scenario=scenario, fallback="challenge_pass_then_decline")
        _log("[5/6] 确认支付 (offline replay) ...")
        _log("      触发 3DS/challenge 验证，正在处理 ...")
        _log("      [offline] 模拟浏览器 challenge 结果: network_checkcaptcha(pass=true)")
        _log("      verify_challenge 状态: requires_action")
        _log("      3DS2 authenticate (offline replay) ...")
        _log("      3DS2 结果: state=succeeded, transStatus=Y")
        _log("      查询 setup_intent 最终状态 ...")
        _log("      setup_intent 状态: requires_payment_method")
        _trace("network_checkcaptcha", pass_result=True)
        _trace("verify_challenge", status="requires_action")
        _trace("3ds2_authenticate", state="succeeded", trans_status="Y")
        _trace("setup_intent_terminal", status="requires_payment_method")

    terminal_result = _build_offline_terminal_result(offline_cfg)
    err = terminal_result.get("error", {})
    if scenario not in {"challenge_failed"}:
        _log(
            "      setup_intent 已落到终态失败: "
            f"[{err.get('code', '?')}] {err.get('decline_code', '')} {err.get('message', '')}".rstrip()
        )
    artifact_path = (
        _resolve_config_relative_path(
            cfg,
            offline_cfg.get("artifact_path"),
            "/tmp/ctf_offline_replay_latest.json",
        )
        if offline_cfg.get("artifact_path", "/tmp/ctf_offline_replay_latest.json")
        else ""
    )
    if artifact_path:
        try:
            artifact = {
                "scenario": scenario,
                "checkout_input": effective_checkout_input,
                "trace_steps": trace_steps,
                "terminal_result": terminal_result,
            }
            with open(artifact_path, "w", encoding="utf-8") as f:
                json.dump(artifact, f, ensure_ascii=False, indent=2)
            _log(f"      [offline] 回放工件已写入: {artifact_path}")
        except Exception as e:
            _log(f"      [offline] 回放工件写入失败，忽略: {e}")

    _log(f"\n{'='*60}")
    _log("  支付已落到终态失败")
    _log(f"  source_kind:     {terminal_result.get('source_kind', '?')}")
    _log(f"  payment_status:  {terminal_result.get('payment_object_status', '?')}")
    _log(f"  code:            {err.get('code', '?')}")
    _log(f"  decline_code:    {err.get('decline_code', '?')}")
    _log(f"  message:         {err.get('message', '')}")
    _log(f"{'='*60}\n")
    _log(f"\n日志已保存到: {LOG_FILE}")
    return terminal_result


def _run_local_mock_gateway(
    checkout_input: str,
    *,
    cfg: dict,
    card: dict,
    locale_profile: dict,
    force_fresh: bool = False,
    fresh_only: bool = False,
):
    from local_mock_gateway import LocalMockGateway

    mock_cfg = cfg.get("local_mock") or {}
    scenario = str(
        mock_cfg.get("scenario")
        or (cfg.get("offline_replay") or {}).get("scenario")
        or "challenge_pass_then_decline"
    ).strip().lower()
    terminal_result = _build_offline_terminal_result(
        {
            "scenario": scenario,
            "terminal_result": mock_cfg.get("terminal_result"),
        }
    )
    amount_due = int(
        mock_cfg.get("due")
        if mock_cfg.get("due") is not None
        else ((cfg.get("fresh_checkout") or {}).get("expected_due") or 0)
    )

    effective_checkout_input = checkout_input
    fresh_info = None
    if _should_generate_fresh_checkout(checkout_input, force_fresh):
        fresh_info = _build_offline_fresh_checkout_info(cfg)
        effective_checkout_input = fresh_info["url"]

    session_id = ""
    processor_entity = "openai_llc"
    if effective_checkout_input and not _should_generate_fresh_checkout(checkout_input, force_fresh):
        session_id, _ = parse_checkout_url(effective_checkout_input)
    elif fresh_info:
        session_id = fresh_info.get("session_id") or ""
        processor_entity = fresh_info.get("processor_entity") or "openai_llc"

    artifact_path = _resolve_config_relative_path(
        cfg,
        mock_cfg.get("artifact_path"),
        "/tmp/ctf_local_mock_latest.json",
    )

    gateway = LocalMockGateway(
        scenario=scenario,
        terminal_result=terminal_result,
        checkout_url=effective_checkout_input if effective_checkout_input and "chatgpt.com/checkout/" in effective_checkout_input else "",
        checkout_session_id=session_id,
        processor_entity=processor_entity,
        due=amount_due,
    )
    base_url = gateway.start()

    def _request_json(method: str, path: str, payload: dict | None = None, tag: str = "") -> dict:
        url = urllib.parse.urljoin(base_url + "/", path.lstrip("/"))
        _log_request(method, url, data=payload, tag=tag)
        if method.upper() == "GET":
            resp = requests.get(url, timeout=10)
        else:
            resp = requests.post(url, json=payload or {}, timeout=10)
        _log_response(resp, tag=tag)
        resp.raise_for_status()
        return resp.json()

    try:
        _log("      [local-mock] 已启用本地 HTTP mock gateway：所有请求仅发往 127.0.0.1")
        _log(f"      [local-mock] gateway: {base_url}  scenario={scenario}")

        if fresh_info is None:
            _log("[0/6] 向本地 mock 生成 fresh checkout ...")
            body = _build_fresh_checkout_body(cfg.get("fresh_checkout") or {}, {"checkout_response": {}})
            fresh_info = {
                "body": body,
            }

        checkout_body = fresh_info.get("body") or {}
        checkout_resp = _request_json(
            "POST",
            "/backend-api/payments/checkout",
            payload=checkout_body,
            tag="local-mock fresh_checkout",
        )
        effective_checkout_input = (checkout_resp.get("checkout_url") or "").strip() or effective_checkout_input
        if not effective_checkout_input:
            raise RuntimeError("local mock 未返回 checkout_url")

        if fresh_only:
            _log(f"      [local-mock] fresh checkout: {effective_checkout_input}")
            print(effective_checkout_input)
            return checkout_resp

        _log("[1/6] 解析 checkout session ID ...")
        session_id, stripe_checkout_url = parse_checkout_url(effective_checkout_input)
        _log(f"      session_id: {session_id}")
        _log("      输入格式: local mock fresh checkout")
        _log(f"      stripe_url: {stripe_checkout_url}")

        _log("[2/6] 初始化结账会话 (local mock) ...")
        init_data = _request_json(
            "GET",
            f"/v1/checkout/sessions/{session_id}/init",
            tag="local-mock init",
        )
        total_summary = init_data.get("total_summary") or {}
        _log(
            "      商户: "
            f"{init_data.get('merchant', '?')}  |  模式: {init_data.get('mode', '?')}  |  due={total_summary.get('due', '?')}"
        )
        _log(
            "      [local-mock] 使用卡: "
            f"****{card['number'][-4:]}  ({card['name']})  locale={locale_profile.get('browser_locale', 'en-US')}"
        )

        _log("[3/6] 提交 confirm 到本地 mock ...")
        confirm_payload = {
            "payment_method_data": {
                "type": "card",
                "billing_details": {
                    "name": card.get("name") or "",
                    "email": card.get("email") or "",
                    "address": card.get("address") or {},
                },
                "card": {
                    "last4": str(card.get("number") or "")[-4:],
                    "exp_month": card.get("exp_month"),
                    "exp_year": card.get("exp_year"),
                },
            }
        }
        seti_id = gateway.seti_id
        confirm_resp = _request_json(
            "POST",
            f"/v1/setup_intents/{seti_id}/confirm",
            payload=confirm_payload,
            tag="local-mock confirm",
        )

        if scenario in {"no_3ds_card_declined", "direct_decline"}:
            _log("[5/6] 未触发 3DS/challenge，直接进入终态 ...")
        else:
            _log("[5/6] 触发 challenge，提交 verify_challenge 到本地 mock ...")
            next_action = confirm_resp.get("next_action") or {}
            captcha_action = next_action.get("captcha_challenge") or {}
            _log(
                "      challenge: "
                f"site_key={captcha_action.get('site_key', '?')} "
                f"ekey={captcha_action.get('ekey', '?')}"
            )
            verify_resp = _request_json(
                "POST",
                f"/v1/setup_intents/{seti_id}/verify_challenge",
                payload={
                    "client_secret": gateway.client_secret,
                    "challenge_response_token": "mock-solved-token",
                    "challenge_response_ekey": captcha_action.get("ekey") or "",
                },
                tag="local-mock verify_challenge",
            )
            verify_status = verify_resp.get("status") or "?"
            _log(f"      verify_challenge 状态: {verify_status}")
            if verify_status == "requires_action":
                auth_resp = _request_json(
                    "POST",
                    "/v1/3ds2/authenticate",
                    payload={
                        "source": ((verify_resp.get("next_action") or {}).get("use_stripe_sdk") or {}).get("source") or gateway.source_id,
                        "browser": {"locale": locale_profile.get("browser_locale", "en-US")},
                    },
                    tag="local-mock 3ds2_authenticate",
                )
                _log(
                    "      3DS2 结果: "
                    f"state={auth_resp.get('state', '?')}, transStatus={((auth_resp.get('ares') or {}).get('transStatus') or '?')}"
                )
                setup_intent_resp = _request_json(
                    "GET",
                    f"/v1/setup_intents/{seti_id}",
                    tag="local-mock setup_intent retrieve",
                )
                _log(f"      setup_intent 状态: {setup_intent_resp.get('status', '?')}")
            else:
                last_setup_error = verify_resp.get("last_setup_error") or {}
                _log(
                    "      challenge 被拒绝: "
                    f"[{last_setup_error.get('code', '?')}] {last_setup_error.get('message', '')}"
                )

        poll_resp = _request_json(
            "GET",
            f"/v1/checkout/sessions/{session_id}/poll",
            tag="local-mock poll",
        )
        terminal_result = _normalize_terminal_result(poll_resp.get("terminal_result") or {})
        err = terminal_result.get("error", {})

        if artifact_path:
            try:
                artifact = {
                    "scenario": scenario,
                    "checkout_input": effective_checkout_input,
                    "gateway_state": gateway.export_state(),
                    "poll_response": poll_resp,
                    "terminal_result": terminal_result,
                }
                with open(artifact_path, "w", encoding="utf-8") as f:
                    json.dump(artifact, f, ensure_ascii=False, indent=2)
                _log(f"      [local-mock] 回放工件已写入: {artifact_path}")
            except Exception as e:
                _log(f"      [local-mock] 回放工件写入失败，忽略: {e}")

        _log(f"\n{'='*60}")
        _log("  支付已落到终态失败")
        _log(f"  source_kind:     {terminal_result.get('source_kind', '?')}")
        _log(f"  payment_status:  {terminal_result.get('payment_object_status', '?')}")
        _log(f"  code:            {err.get('code', '?')}")
        _log(f"  decline_code:    {err.get('decline_code', '?')}")
        _log(f"  message:         {err.get('message', '')}")
        _log(f"{'='*60}\n")
        _log(f"\n日志已保存到: {LOG_FILE}")
        return terminal_result
    finally:
        gateway.stop()


def run(
    checkout_input: str,
    card_index: int = 0,
    config_path: str = "config.json",
    manual_token: str = "",
    force_fresh: bool = False,
    fresh_only: bool = False,
    offline_replay: bool = False,
    local_mock: bool = False,
    open_checkout_only: bool = False,
    use_paypal: bool = False,
    use_gopay: bool = False,
    gopay_otp_file: str = "",
):
    _init_log()  # 初始化日志文件

    cfg = load_config(config_path)
    runtime_cfg = cfg.get("runtime", {})
    behavior_cfg = cfg.get("behavior", {})
    pre_solve_passive_captcha = cfg.get("pre_solve_passive_captcha", True)
    browser_challenge_cfg = cfg.get("browser_challenge", {})
    cards = cfg["cards"]
    if card_index >= len(cards):
        raise ValueError(f"卡索引 {card_index} 超出范围，共 {len(cards)} 张卡")
    card = json.loads(json.dumps(cards[card_index]))
    captcha_cfg = cfg["captcha"]
    resolved_config_path = cfg.get("_loaded_from", config_path)
    if offline_replay:
        cfg.setdefault("offline_replay", {})
        cfg["offline_replay"]["enabled"] = True
    if local_mock:
        cfg.setdefault("local_mock", {})
        cfg["local_mock"]["enabled"] = True

    # PayPal / GoPay 模式校验
    if use_paypal and use_gopay:
        raise ValueError("--paypal 与 --gopay 互斥")
    paypal_cfg = cfg.get("paypal") or {}
    if use_paypal:
        has_login_creds = paypal_cfg.get("email") and paypal_cfg.get("password")
        has_cookies = paypal_cfg.get("cookies")
        if not has_login_creds and not has_cookies:
            raise ValueError("PayPal 模式需要提供 paypal.email + paypal.password，或 paypal.cookies")
        billing_country = card.get("address", {}).get("country", "").upper()
        if billing_country and billing_country not in EU_COUNTRIES:
            _log(
                f"  [警告] PayPal 通常仅支持欧盟国家地址，当前 billing country={billing_country}。"
                f"继续尝试，但可能被 Stripe 拒绝。"
            )
    if use_gopay:
        gopay_cfg = cfg.get("gopay") or {}
        if not all(gopay_cfg.get(k) for k in ("country_code", "phone_number", "pin")):
            raise ValueError("GoPay 模式需 cfg.gopay 提供 country_code / phone_number / pin")

    _FIRST_NAMES = [
        "JAMES", "JOHN", "ROBERT", "MICHAEL", "WILLIAM", "DAVID", "RICHARD", "JOSEPH",
        "THOMAS", "CHARLES", "DANIEL", "MATTHEW", "ANTHONY", "MARK", "STEVEN",
        "MARY", "PATRICIA", "JENNIFER", "LINDA", "ELIZABETH", "BARBARA", "SUSAN",
        "JESSICA", "SARAH", "KAREN", "NANCY", "LISA", "BETTY", "MARGARET", "SANDRA",
    ]
    _LAST_NAMES = [
        "SMITH", "JOHNSON", "WILLIAMS", "BROWN", "JONES", "GARCIA", "MILLER",
        "DAVIS", "RODRIGUEZ", "MARTINEZ", "WILSON", "ANDERSON", "TAYLOR", "THOMAS",
        "MOORE", "JACKSON", "MARTIN", "LEE", "THOMPSON", "WHITE", "HARRIS", "CLARK",
    ]
    _EMAIL_DOMAINS = [
        "gmail.com", "yahoo.com", "outlook.com", "hotmail.com", "icloud.com", "protonmail.com",
    ]

    def _gen_name() -> str:
        return f"{random.choice(_FIRST_NAMES)} {random.choice(_LAST_NAMES)}"

    def _gen_email() -> str:
        email_user = "".join(
            random.choices(string.ascii_lowercase + string.digits, k=random.randint(8, 12))
        )
        return f"{email_user}@{random.choice(_EMAIL_DOMAINS)}"

    addr = dict(card.get("address", {}) or {})
    card["address"] = addr

    if cfg.get("randomize_identity", False):
        card["name"] = _gen_name()
        card["email"] = _gen_email()
        line1 = addr.get("line1", "")
        if line1:
            new_line1 = re.sub(r"^\d+", str(random.randint(100, 999)), line1)
            if new_line1 == line1:
                new_line1 = f"{random.randint(100, 999)} {line1}"
            addr["line1"] = new_line1
    else:
        if not card.get("name"):
            card["name"] = _gen_name()
        if not card.get("email"):
            card["email"] = _gen_email()

    locale_key = cfg.get("locale", addr.get("country", "US")).upper()
    locale_profile = LOCALE_PROFILES.get(locale_key, LOCALE_PROFILES["US"])
    _log(f"  地域: {locale_key} (tz={locale_profile['browser_timezone']}, lang={locale_profile['browser_locale']})")

    _log(f"\n{'='*60}")
    if use_paypal:
        _log(f"  Stripe 自动化支付 (PayPal 渠道)")
        _log(f"  PayPal 账号: {paypal_cfg['email']}")
    else:
        _log(f"  Stripe 自动化支付")
        _log(f"  使用卡: ****{card['number'][-4:]}  ({card['name']})")
    _log(f"  邮箱: {card['email']}")
    _log(f"  地址: {addr.get('line1', '')} ({addr.get('country', '')})")
    _log(f"  配置文件: {resolved_config_path}")
    _log(f"{'='*60}\n")

    if open_checkout_only:
        proxy_url = _build_proxy_url_from_cfg(cfg.get("proxy")) if cfg.get("proxy") else ""
        result = _open_checkout_url_in_configured_browser(checkout_input, cfg, proxy_url=proxy_url)
        _log(f"\n日志已保存到: {LOG_FILE}")
        return result

    if (cfg.get("offline_replay") or {}).get("enabled", False):
        return _run_offline_replay(
            checkout_input,
            cfg=cfg,
            card=card,
            locale_profile=locale_profile,
            force_fresh=force_fresh,
            fresh_only=fresh_only,
        )
    if (cfg.get("local_mock") or {}).get("enabled", False):
        return _run_local_mock_gateway(
            checkout_input,
            cfg=cfg,
            card=card,
            locale_profile=locale_profile,
            force_fresh=force_fresh,
            fresh_only=fresh_only,
        )

    http = requests.Session()
    http.headers.update(_browser_like_session_headers(locale_profile["browser_locale"]))
    stage_proxy_cfg = cfg.get("stage_proxies") or {}

    # 代理配置
    proxy_cfg = cfg.get("proxy")
    if proxy_cfg:
        proxy_url = _build_proxy_url_from_cfg(proxy_cfg)
        _apply_proxy_to_http_session(http, proxy_url)
        _log(f"      代理: {_describe_proxy_cfg(proxy_cfg)}")
    else:
        _log("      代理: 无 (直连)")
    if stage_proxy_cfg:
        _log("      stage_proxies:")
        for stage_name in sorted(stage_proxy_cfg):
            _log(f"        - {stage_name}: {_describe_proxy_cfg(stage_proxy_cfg.get(stage_name))}")

    with _http_session_stage_proxy(http, stage_proxy_cfg, "fingerprint"):
        reg_guid, reg_muid, reg_sid = register_fingerprint(http)

    effective_checkout_input = checkout_input
    fresh_cfg = cfg.get("fresh_checkout") or {}
    if _should_generate_fresh_checkout(checkout_input, force_fresh):
        fresh_info = generate_fresh_checkout(http, cfg, locale_profile=locale_profile)
        effective_checkout_input = fresh_info["url"]
        if fresh_only:
            _log(f"\n日志已保存到: {LOG_FILE}")
            print(fresh_info["url"])
            return fresh_info

    init_attempt = 0
    inactive_refresh_limit = 2 if fresh_cfg.get("auto_refresh_on_inactive", False) else 1
    inactive_refresh_count = 0
    expected_due = _resolve_expected_checkout_due(fresh_cfg) if fresh_cfg.get("enabled", False) else None
    due_refresh_limit = int(fresh_cfg.get("max_due_mismatch_refreshes", 3) or 0)
    if not fresh_cfg.get("auto_refresh_on_due_mismatch", True):
        due_refresh_limit = 0
    due_refresh_count = 0
    while True:
        init_attempt += 1
        _log("[1/6] 解析 checkout session ID ...")
        session_id, stripe_checkout_url = parse_checkout_url(effective_checkout_input)
        _log(f"      session_id: {session_id}")
        if "chatgpt.com" in effective_checkout_input:
            _log("      输入格式: ChatGPT 嵌入式链接 → 转换为 Stripe URL")
        elif _should_generate_fresh_checkout(checkout_input, force_fresh):
            _log("      输入格式: fresh/auto → 已从 ChatGPT 后端生成新的 checkout")
        _log(f"      stripe_url: {stripe_checkout_url}")

        try:
            with _http_session_stage_proxy(http, stage_proxy_cfg, "fetch_publishable_key"):
                pk = fetch_publishable_key(http, session_id, stripe_checkout_url)
            with _http_session_stage_proxy(http, stage_proxy_cfg, "stripe_init"):
                init_resp, stripe_ver, init_ctx = init_checkout(http, session_id, pk, locale_profile=locale_profile)
            pricing = _extract_checkout_totals(init_resp)
            _log(
                "      pricing: "
                f"due={pricing.get('due')} "
                f"subtotal={pricing.get('subtotal')} "
                f"total={pricing.get('total')} "
                f"currency={pricing.get('currency') or '?'}"
            )
            if expected_due is not None:
                actual_due = pricing.get("due")
                if actual_due is None:
                    raise RuntimeError("无法从 Stripe init 响应提取 due，无法校验优惠链路")
                if actual_due != expected_due:
                    if due_refresh_count < due_refresh_limit and fresh_cfg.get("enabled", False):
                        due_refresh_count += 1
                        _log(
                            "      fresh checkout 金额未命中预期，"
                            f"expected_due={expected_due} actual_due={actual_due}，"
                            f"自动重刷 fresh checkout ({due_refresh_count}/{due_refresh_limit}) ..."
                        )
                        fresh_info = generate_fresh_checkout(http, cfg, locale_profile=locale_profile)
                        effective_checkout_input = fresh_info["url"]
                        continue
                    raise RuntimeError(
                        f"fresh checkout 金额未命中预期: expected_due={expected_due}, actual_due={actual_due}"
                    )
            init_ctx["pricing"] = pricing
            break
        except CheckoutSessionInactive as e:
            if (inactive_refresh_count + 1) >= inactive_refresh_limit or not fresh_cfg.get("enabled", False):
                raise
            inactive_refresh_count += 1
            _log(f"      {e}")
            _log("      当前 checkout 已失活，自动生成 fresh checkout 后重试 ...")
            fresh_info = generate_fresh_checkout(http, cfg, locale_profile=locale_profile)
            effective_checkout_input = fresh_info["url"]
            continue
    init_ctx["guid"] = reg_guid
    init_ctx["muid"] = reg_muid
    init_ctx["sid"] = reg_sid
    init_ctx["page_load_ts"] = int(time.time() * 1000)
    init_ctx["runtime_version"] = runtime_cfg.get("version") or DEFAULT_STRIPE_RUNTIME_VERSION
    init_ctx["js_checksum"] = runtime_cfg.get("js_checksum", "")
    init_ctx["rv_timestamp"] = runtime_cfg.get("rv_timestamp", "")
    http.headers.update(_browser_like_session_headers(init_ctx.get("locale") or locale_profile["browser_locale"]))
    init_ctx["top_checkout_config_id"] = (
        runtime_cfg.get("top_checkout_config_id")
        or init_ctx.get("config_id", "")
    )
    init_ctx["payment_method_checkout_config_id"] = (
        runtime_cfg.get("payment_method_checkout_config_id")
        or init_ctx.get("config_id", "")
    )
    if use_paypal:
        # PayPal 必须走 shared_payment_method 模式（先创建 pm，再 confirm 引用）
        init_ctx["confirm_mode"] = "shared_payment_method"
    elif use_gopay:
        init_ctx["confirm_mode"] = "shared_payment_method"
        init_ctx["payment_method_type"] = "gopay"
    else:
        init_ctx["confirm_mode"] = runtime_cfg.get("confirm_mode", "inline_payment_method_data")
    # 把 processor_entity 透传给 manual_approval 阶段；默认 openai_llc（IDR/Plus 用）
    if fresh_info and fresh_info.get("processor_entity"):
        init_ctx["processor_entity"] = fresh_info["processor_entity"]
    init_ctx["frontend_execution"] = (
        runtime_cfg.get("frontend_execution")
        or DEFAULT_FRONTEND_EXECUTION
    )
    init_ctx["pasted_fields"] = behavior_cfg.get("pasted_fields", "number")
    init_ctx["min_time_on_page_ms"] = int(behavior_cfg.get("min_time_on_page_ms", 0) or 0)
    init_ctx["include_terms_of_service_consent"] = behavior_cfg.get("include_terms_of_service_consent")
    init_ctx["merchant_account_id"] = init_resp.get("account_settings", {}).get("account_id", "")
    # 全局代理 URL 传入 ctx，供 PayPal Playwright 浏览器使用
    if proxy_cfg:
        init_ctx["proxy_url"] = _build_proxy_url_from_cfg(proxy_cfg)
    init_ctx["captcha_api_key"] = captcha_cfg.get("api_key", "")
    init_ctx["stage_proxies"] = stage_proxy_cfg
    effective_external_solver_cfg = dict(browser_challenge_cfg.get("external_solver") or {})
    has_display = bool(os.environ.get("DISPLAY") or os.environ.get("WAYLAND_DISPLAY"))
    should_autofill_external_solver = (
        browser_challenge_cfg.get("enabled", True)
        and not effective_external_solver_cfg
        and (not browser_challenge_cfg.get("auto_launch_browser", True) or not has_display)
    )
    if should_autofill_external_solver:
        bundled_solver = os.path.join(os.path.dirname(os.path.abspath(__file__)), "hcaptcha_auto_solver.py")
        python_candidates = [
            str(os.environ.get("CTFML_PYTHON") or "").strip(),
            "~/.venvs/ctfml/bin/python",
            sys.executable,
        ]
        solver_python = next((p for p in python_candidates if p and os.path.exists(p)), sys.executable)
        effective_external_solver_cfg = {
            "enabled": True,
            "python": solver_python,
            "script": bundled_solver,
            "out_dir": "/tmp/hcaptcha_auto_solver_live",
            "timeout_s": max(180, int(browser_challenge_cfg.get("timeout_ms", 300000) / 1000)),
            "headed": not bool(browser_challenge_cfg.get("headless", False)),
        }
        _log(
            "      未显式配置 browser_challenge.external_solver，"
            "已自动启用项目内置 solver"
        )
    effective_vlm_cfg = dict(effective_external_solver_cfg.get("vlm") or {})
    effective_vlm_cfg.setdefault("enabled", True)
    effective_vlm_cfg.setdefault("model", "gpt-5.4")
    effective_vlm_cfg.setdefault("base_url", "https://YOUR_VLM_ENDPOINT/api")
    effective_vlm_cfg.setdefault("api_key", "")
    effective_vlm_cfg.setdefault("timeout_s", 45)
    effective_external_solver_cfg["vlm"] = effective_vlm_cfg
    init_ctx["browser_challenge"] = {
        "enabled": browser_challenge_cfg.get("enabled", True),
        "auto_launch_browser": browser_challenge_cfg.get("auto_launch_browser", True),
        "headless": browser_challenge_cfg.get("headless", False),
        "use_for_passive_captcha": browser_challenge_cfg.get("use_for_passive_captcha", True),
        "passive_headless": browser_challenge_cfg.get("passive_headless", True),
        "passive_timeout_ms": int(browser_challenge_cfg.get("passive_timeout_ms", 90000)),
        "timeout_ms": int(browser_challenge_cfg.get("timeout_ms", 300000)),
        "auto_click_checkbox": browser_challenge_cfg.get("auto_click_checkbox", True),
        "viewport": browser_challenge_cfg.get("viewport") or {"width": 1280, "height": 960},
        "external_solver": effective_external_solver_cfg,
        "proxy_url": str(browser_challenge_cfg.get("proxy_url") or "").strip(),
    }
    mode = init_resp.get("mode", "unknown")
    display_name = init_resp.get("account_settings", {}).get("display_name", "?")
    _log(f"      商户: {display_name}  |  模式: {mode}")
    _log(
        "      runtime: "
        f"confirm_mode={init_ctx['confirm_mode']}, "
        f"version={init_ctx['runtime_version']}, "
        f"js_checksum={'yes' if init_ctx.get('js_checksum') else 'no'}, "
        f"rv_timestamp={'yes' if init_ctx.get('rv_timestamp') else 'no'}"
    )
    if init_ctx["browser_challenge"]["enabled"]:
        _log(
            "      browser_challenge: "
            f"enabled(auto_launch={init_ctx['browser_challenge']['auto_launch_browser']}, "
            f"headless={init_ctx['browser_challenge']['headless']}, "
            f"timeout_ms={init_ctx['browser_challenge']['timeout_ms']})"
        )
        if init_ctx["browser_challenge"]["external_solver"].get("enabled"):
            _log(
                "      browser_challenge.external_solver: "
                f"python={init_ctx['browser_challenge']['external_solver'].get('python') or sys.executable}, "
                f"script={init_ctx['browser_challenge']['external_solver'].get('script') or 'hcaptcha_auto_solver.py'}"
            )
            vlm_cfg = init_ctx["browser_challenge"]["external_solver"].get("vlm") or {}
            _log(
                "      browser_challenge.external_solver.vlm: "
                f"enabled={bool(vlm_cfg.get('enabled', True))}, "
                f"model={vlm_cfg.get('model') or 'gpt-5.4'}, "
                f"base_url={vlm_cfg.get('base_url') or 'https://YOUR_VLM_ENDPOINT/api'}"
            )


    with _http_session_stage_proxy(http, stage_proxy_cfg, "telemetry_init"):
        send_telemetry_batch(http, session_id, init_ctx, phase="init")

   
    _log("[2c/6] 获取 elements session ...")
    with _http_session_stage_proxy(http, stage_proxy_cfg, "elements"):
        elements_resp = fetch_elements_session(
            http, pk, session_id, init_ctx, stripe_ver=stripe_ver, locale_profile=locale_profile
        )

   
    _log("[2d/6] 查询 Link 消费者 ...")
    with _http_session_stage_proxy(http, stage_proxy_cfg, "link_lookup"):
        lookup_consumer(
            http,
            pk,
            card["email"],
            session_id,
            stripe_ver=stripe_ver,
            ctx=init_ctx,
            init_resp=init_resp,
        )

  
    _log("[2e/6] 逐字段提交地址 ...")
    with _http_session_stage_proxy(http, stage_proxy_cfg, "address"):
        update_payment_page_address(http, pk, session_id, card, init_ctx, stripe_ver=stripe_ver)

    
    with _http_session_stage_proxy(http, stage_proxy_cfg, "telemetry_address"):
        send_telemetry_batch(http, session_id, init_ctx, phase="address")


    init_ctx["time_on_page"] = int(time.time() * 1000) - init_ctx.get("page_load_ts", int(time.time() * 1000))

    hcaptcha_cfg = extract_hcaptcha_config(init_resp)
    passive_captcha_cfg = extract_passive_captcha_config(init_resp, elements_resp)
    _log(f"      hCaptcha site_key: {hcaptcha_cfg['site_key']}")
    if hcaptcha_cfg.get("rqdata"):
        _log(f"      hCaptcha rqdata: {hcaptcha_cfg['rqdata'][:50]}...")
    _log(f"      passive captcha site_key: {passive_captcha_cfg['site_key']}")
    if passive_captcha_cfg.get("rqdata"):
        _log(f"      passive captcha rqdata: {passive_captcha_cfg['rqdata'][:50]}...")

    with _http_session_stage_proxy(http, stage_proxy_cfg, "telemetry_card_input"):
        send_telemetry_batch(http, session_id, init_ctx, phase="card_input")

    def _submit_confirm(captcha_token: str, captcha_ekey: str):
        measured_time_on_page = int(time.time() * 1000) - init_ctx.get(
            "page_load_ts", int(time.time() * 1000)
        )
        min_time_on_page_ms = int(init_ctx.get("min_time_on_page_ms") or 0)
        if min_time_on_page_ms > 0 and measured_time_on_page < min_time_on_page_ms:
            _log(
                f"      [behavior] time_on_page 从 {measured_time_on_page}ms 提升到最小阈值 {min_time_on_page_ms}ms"
            )
            measured_time_on_page = min_time_on_page_ms
        init_ctx["time_on_page"] = measured_time_on_page
        pm_id = ""
        if use_paypal:
            # PayPal 模式: 创建 type=paypal 的 payment_method，走 shared 模式
            init_ctx["payment_method_type"] = "paypal"
            with _http_session_stage_proxy(http, stage_proxy_cfg, "payment_method"):
                pm_id = create_paypal_payment_method(
                    http, pk, card, session_id, stripe_ver, ctx=init_ctx
                )
        elif use_gopay:
            with _http_session_stage_proxy(http, stage_proxy_cfg, "payment_method"):
                pm_id = create_gopay_payment_method(
                    http, pk, card, session_id, stripe_ver, ctx=init_ctx
                )
        elif init_ctx.get("confirm_mode") != "inline_payment_method_data":
            with _http_session_stage_proxy(http, stage_proxy_cfg, "payment_method"):
                pm_id = create_payment_method(
                    http, pk, card, captcha_token, session_id, stripe_ver, ctx=init_ctx
                )
        with _http_session_stage_proxy(http, stage_proxy_cfg, "telemetry_confirm"):
            send_telemetry_batch(http, session_id, init_ctx, phase="confirm")
        with _http_session_stage_proxy(http, stage_proxy_cfg, "confirm"):
            confirm_data = confirm_payment(
                http,
                pk,
                session_id,
                pm_id,
                card if (not use_paypal and not use_gopay and init_ctx.get("confirm_mode") == "inline_payment_method_data") else None,
                captcha_token,
                init_resp,
                stripe_ver,
                captcha_cfg,
                captcha_ekey=captcha_ekey,
                ctx=init_ctx,
                locale_profile=locale_profile,
            )

        # PayPal 模式: 检测 redirect_to_url 并启动浏览器授权
        if use_paypal or use_gopay:
            next_action = None
            for source_key in ("next_action", "payment_intent", "setup_intent"):
                obj = confirm_data.get(source_key)
                if isinstance(obj, dict):
                    na = obj.get("next_action") if source_key != "next_action" else obj
                    if isinstance(na, dict) and na.get("type") == "redirect_to_url":
                        next_action = na
                        break
            if not next_action:
                # 也检查 _find_setup_intent
                seti = _find_setup_intent(confirm_data)
                if seti and isinstance(seti, dict):
                    na = seti.get("next_action")
                    if isinstance(na, dict) and na.get("type") == "redirect_to_url":
                        next_action = na

            if next_action:
                redirect_info = next_action.get("redirect_to_url", {})
                paypal_redirect_url = redirect_info.get("url", "")
                if paypal_redirect_url:
                    _log(f"      redirect URL: {paypal_redirect_url[:100]}...")
                    if use_gopay:
                        _drive_gopay_from_redirect(
                            paypal_redirect_url, cfg, gopay_otp_file,
                            session_id=session_id,
                            fresh_info=fresh_info,
                        )
                        _log("      GoPay 授权 + 扣款完成，继续 poll 结果 ...")
                    else:
                        success = _handle_paypal_redirect(
                            paypal_redirect_url,
                            paypal_cfg,
                            locale_profile=locale_profile,
                            ctx=init_ctx,
                        )
                        if not success:
                            raise RuntimeError("PayPal 授权失败或超时")
                        _log("      PayPal 授权完成，继续 poll 结果 ...")
                else:
                    raise RuntimeError("PayPal confirm 返回了 redirect_to_url 但缺少 url 字段")
            else:
                # manual_approval beta 新流程：
                #   1. confirm 返回 requires_approval 和 submission_attempt
                #   2. 调用 ChatGPT 的 /backend-api/payments/checkout/approve 批准
                #   3. 再 GET /payment_pages/<session>?client_betas=... 取 redirect_to_url
                submission = confirm_data.get("submission_attempt") or {}
                if submission.get("state") == "requires_approval":
                    _log("      [manual_approval] 调 ChatGPT approve 端点 ...")
                    try:
                        approve_auth = _manual_approval_auth(cfg, fresh_info)
                        access_token = approve_auth["access_token"]
                        oai_device_id = approve_auth["device_id"]
                        cookie_header = approve_auth["cookie_header"]
                        processor_entity = init_ctx.get("processor_entity") or "openai_ie"
                        # 推断: processor_entity 可能在 init_resp 或 fresh_info
                        if not processor_entity:
                            processor_entity = init_resp.get("merchant_of_record_country", "openai_ie")
                        approve_headers = {
                            "content-type": "application/json",
                            "accept": "*/*",
                            "authorization": f"Bearer {access_token}",
                            "origin": "https://chatgpt.com",
                            "referer": f"https://chatgpt.com/checkout/{processor_entity}/{session_id}",
                            "x-openai-target-path": "/backend-api/payments/checkout/approve",
                            "x-openai-target-route": "/backend-api/payments/checkout/approve",
                        }
                        if oai_device_id:
                            approve_headers["oai-device-id"] = oai_device_id
                        if isinstance(cookie_header, str) and cookie_header:
                            approve_headers["cookie"] = cookie_header
                        approve_body = {
                            "checkout_session_id": session_id,
                            "processor_entity": processor_entity,
                        }
                        # 创建独立 HTTP session 走 ChatGPT 代理
                        chatgpt_http_for_approve, _transport = _create_chatgpt_http_session(cfg)
                        ar = chatgpt_http_for_approve.post(
                            "https://chatgpt.com/backend-api/payments/checkout/approve",
                            json=approve_body, headers=approve_headers, timeout=20,
                        )
                        _log(f"      [manual_approval] ChatGPT approve: {ar.status_code} body={ar.text[:200]}")
                        if ar.status_code != 200:
                            raise RuntimeError(f"ChatGPT approve 失败: {ar.status_code} {ar.text[:200]}")
                        try:
                            approve_payload = ar.json() or {}
                        except Exception:
                            approve_payload = {}
                        approve_result = str(approve_payload.get("result") or "").lower()
                        if approve_result and approve_result != "approved":
                            # result=blocked is the signal that this confirm path needs
                            # an hCaptcha-backed retry. Surface the literal word so the
                            # outer confirm retry handler falls into the existing solver
                            # path instead of polling Stripe until timeout.
                            raise RuntimeError(f"manual_approval approve blocked: result={approve_result}")
                    except Exception as e_ap:
                        _log(f"      [manual_approval] approve 异常: {e_ap}")
                        raise

                    _log("      [manual_approval] 再 GET 取 redirect ...")
                    get_params = {
                        "key": pk,
                        "_stripe_version": STRIPE_VERSION_FULL,
                        "elements_session_client[client_betas][0]": "custom_checkout_server_updates_1",
                        "elements_session_client[client_betas][1]": "custom_checkout_manual_approval_1",
                        "elements_session_client[elements_init_source]": "custom_checkout",
                        "elements_session_client[referrer_host]": "chatgpt.com",
                    }
                    got_redirect = False
                    for poll_i in range(15):
                        gr = http.get(
                            f"https://api.stripe.com/v1/payment_pages/{session_id}",
                            params=get_params, timeout=20,
                        )
                        if gr.status_code != 200:
                            _log(f"      [manual_approval] GET {gr.status_code}")
                            time.sleep(1); continue
                        try:
                            gj = gr.json()
                        except Exception:
                            time.sleep(1); continue
                        na = None
                        for src in ("next_action", "setup_intent", "payment_intent"):
                            obj = gj.get(src)
                            if isinstance(obj, dict):
                                candidate = obj.get("next_action") if src != "next_action" else obj
                                if isinstance(candidate, dict) and candidate.get("type") == "redirect_to_url":
                                    na = candidate
                                    break
                        if not na:
                            seti = _find_setup_intent(gj)
                            if seti and isinstance(seti, dict):
                                c2 = seti.get("next_action")
                                if isinstance(c2, dict) and c2.get("type") == "redirect_to_url":
                                    na = c2
                        if na:
                            url = (na.get("redirect_to_url") or {}).get("url", "")
                            if url:
                                _log(f"      [manual_approval] 拿到 redirect: {url[:100]}")
                                if use_gopay:
                                    _drive_gopay_from_redirect(
                                        url, cfg, gopay_otp_file,
                                        session_id=session_id,
                                        fresh_info=fresh_info,
                                    )
                                    got_redirect = True
                                    break
                                success = _handle_paypal_redirect(
                                    url, paypal_cfg,
                                    locale_profile=locale_profile, ctx=init_ctx,
                                )
                                if not success:
                                    raise RuntimeError("PayPal 授权失败或超时")
                                got_redirect = True
                                break
                        sa2 = (gj.get("submission_attempt") or {}).get("state")
                        _log(f"      [manual_approval] poll {poll_i+1}: sub_state={sa2}")
                        if sa2 and sa2 not in ("requires_approval",):
                            break
                        time.sleep(1)
                    if not got_redirect:
                        raise RuntimeError("manual_approval approve 后仍未拿到 redirect_to_url")
                else:
                    _log("      PayPal confirm 未返回 redirect，可能不需要授权 (直接完成)")

        return confirm_data

    def _solve_passive_confirm_captcha() -> tuple[str, str]:
        if manual_token:
            return manual_token, ""
        if not pre_solve_passive_captcha:
            return "", ""
        _log("      预先解 passive captcha ...")

        passive_browser_cfg = dict(init_ctx.get("browser_challenge") or {})
        passive_browser_enabled = bool(
            passive_browser_cfg.get("enabled")
            and passive_browser_cfg.get("use_for_passive_captcha", True)
        )
        if passive_browser_enabled:
            auto_browser_cfg = dict(passive_browser_cfg)
            auto_browser_cfg["auto_launch_browser"] = True
            auto_browser_cfg["headless"] = bool(
                passive_browser_cfg.get("passive_headless", True)
            )
            auto_browser_cfg["auto_click_checkbox"] = False
            auto_browser_cfg["timeout_ms"] = int(
                passive_browser_cfg.get("passive_timeout_ms", 90000)
            )
            auto_browser_cfg["proxy_url"] = str(
                passive_browser_cfg.get("passive_proxy_url")
                or ""
            ).strip()
            try:
                token, ekey, _ = solve_stripe_hcaptcha_in_browser(
                    passive_captcha_cfg,
                    merchant_id=init_ctx.get("merchant_account_id", ""),
                    locale=locale_profile.get("browser_locale", "en-US"),
                    browser_cfg=auto_browser_cfg,
                )
                return token, ekey
            except Exception as e:
                _log(f"      浏览器 passive captcha 未拿到 token，回退打码平台: {e}")

        return _solve_hcaptcha_auto(
            captcha_cfg,
            passive_captcha_cfg,
            init_ctx,
            locale_profile,
            session=http,
            merchant_id=init_ctx.get("merchant_account_id", ""),
        )

    if manual_token:
        _log(f"[3/6] 使用手动传入的 token (长度: {len(manual_token)})")
        max_confirm_attempts = 3
        for confirm_attempt in range(1, max_confirm_attempts + 1):
            try:
                captcha_token, captcha_ekey = _solve_passive_confirm_captcha()
                _submit_confirm(captcha_token, captcha_ekey)
                break
            except ChallengeReconfirmRequired as e:
                if confirm_attempt >= max_confirm_attempts:
                    raise
                _log(f"      {e}")
                _log(f"      重新 confirm 获取新的 challenge ({confirm_attempt}/{max_confirm_attempts}) ...")
    else:
        if pre_solve_passive_captcha:
            _log("[3/6] 先按真实链路解 passive captcha，再提交 confirm ...")
        else:
            _log("[3/6] 尝试不带 hCaptcha 直接提交 ...")
        max_confirm_attempts = 3
        for confirm_attempt in range(1, max_confirm_attempts + 1):
            try:
                captcha_token, captcha_ekey = _solve_passive_confirm_captcha()
                _submit_confirm(captcha_token, captcha_ekey)
                break
            except ChallengeReconfirmRequired as e:
                if confirm_attempt >= max_confirm_attempts:
                    raise
                _log(f"      {e}")
                _log(f"      重新 confirm 获取新的 challenge ({confirm_attempt}/{max_confirm_attempts}) ...")
                continue
            except RuntimeError as e:
                err_msg = str(e).lower()
                if any(kw in err_msg for kw in ["captcha", "hcaptcha", "blocked", "denied", "radar", "challenge_response"]):
                    _log("      需要 captcha，开始解题 ...")
                    captcha_token, captcha_ekey = _solve_hcaptcha_auto(
                        captcha_cfg,
                        passive_captcha_cfg,
                        init_ctx,
                        locale_profile,
                        session=http,
                        merchant_id=init_ctx.get("merchant_account_id", ""),
                    )
                    try:
                        _submit_confirm(captcha_token, captcha_ekey)
                        break
                    except ChallengeReconfirmRequired as challenge_error:
                        if confirm_attempt >= max_confirm_attempts:
                            raise
                        _log(f"      {challenge_error}")
                        _log(f"      重新 confirm 获取新的 challenge ({confirm_attempt}/{max_confirm_attempts}) ...")
                        continue
                raise

  
    with _http_session_stage_proxy(http, stage_proxy_cfg, "telemetry_poll"):
        send_telemetry_batch(http, session_id, init_ctx, phase="poll")

    terminal_result = init_ctx.get("terminal_result")
    if terminal_result:
        err = terminal_result.get("error", {})
        _log(f"\n{'='*60}")
        _log("  支付已落到终态失败")
        _log(f"  source_kind:     {terminal_result.get('source_kind', '?')}")
        _log(f"  payment_status:  {terminal_result.get('payment_object_status', '?')}")
        _log(f"  code:            {err.get('code', '?')}")
        _log(f"  decline_code:    {err.get('decline_code', '?')}")
        _log(f"  message:         {err.get('message', '')}")
        _log(f"{'='*60}\n")
        _log(f"\n日志已保存到: {LOG_FILE}")
        return terminal_result

    # Step 6
    with _http_session_stage_proxy(http, stage_proxy_cfg, "poll"):
        result = poll_result(http, pk, session_id, stripe_ver)

    # 记录结果
    chatgpt_email = fresh_cfg.get("_chatgpt_email", card.get("email", ""))
    payment_channel = "gopay" if use_gopay else ("paypal" if use_paypal else "card")
    result_state = result.get("state", "unknown")

    # 从数据库查最近一条匹配 email 的账号凭证。
    extra_info = {}
    # 支付成功时记录 Team workspace account_id
    try:
        ru = result.get("return_url", "") if isinstance(result, dict) else ""
        if ru:
            import urllib.parse as _up
            qs = _up.parse_qs(_up.urlparse(ru).query)
            aid = (qs.get("account_id") or [""])[0]
            if aid:
                extra_info["team_account_id"] = aid
    except Exception:
        pass

    # 支付成功才拿 refresh_token（失败不拿）
    # auto-loop 不需要 RT，可设 SKIP_PAY_RT_EXCHANGE=1 跳过整段。
    if (
        result_state == "succeeded"
        and chatgpt_email
        and str(os.environ.get("SKIP_PAY_RT_EXCHANGE", "")).strip().lower() not in ("1", "true", "yes", "on")
    ):
        try:
            # 从 SQLite 主存储取本账号的 password。
            import os as _os
            _password = ""
            _account = {}
            try:
                _account = get_db().find_latest_registered_account(chatgpt_email) or {}
                _password = _account.get("password", "") or ""
            except Exception:
                _password = ""

            # 加载 CTF-reg/config.paypal-proxy.json 里的 mail 配置（供 IMAP 取 OTP）
            _mail_cfg = {}
            reg_cfg_path = _os.path.join(
                _os.path.dirname(_os.path.dirname(_os.path.abspath(__file__))),
                "CTF-reg", "config.paypal-proxy.json",
            )
            if _os.path.exists(reg_cfg_path):
                try:
                    with open(reg_cfg_path, "r", encoding="utf-8") as rf:
                        _reg_cfg = json.load(rf)
                    _mail_cfg = _reg_cfg.get("mail", {}) or {}
                except Exception as e:
                    _log(f"      [RT] 读取 mail 配置失败: {e}")

            # passwordless_signup 账号 DB 里 password=""——但浏览器流程在
            # card.py:5240 已有 passwordless 分支（找不到密码框就跳到 OTP 等
            # 邮件再 callback）。所以 password 不再是硬条件，mail_cfg 够就启动。
            if _mail_cfg:
                if _password:
                    _log("      [RT] 支付成功，重新登录拿 refresh_token ...")
                else:
                    _log("      [RT] 支付成功，账号无 password (passwordless_signup)，走 OTP 登录路径...")
                rt_value = _exchange_refresh_token_with_session(
                    email=chatgpt_email,
                    password=_password,
                    mail_cfg=_mail_cfg,
                    proxy_url=_build_proxy_url_from_cfg(cfg.get("proxy")) if isinstance(cfg, dict) else "",
                    oauth_client_id=_codex_oauth_client_id_from_config(cfg),
                    account_identifier_type=_account.get("account_identifier_type", "email"),
                    account_identifier=_account.get("account_identifier", ""),
                    phone_number=_account.get("phone_number", ""),
                    phone_activation_id=_account.get("phone_activation_id", ""),
                    phone_country_id=_account.get("phone_country_id", ""),
                    phone_country_label=_account.get("phone_country_label", ""),
                )
                if rt_value:
                    extra_info["refresh_token"] = rt_value
                    _log(f"      [RT] ✅ 获得 refresh_token 长度={len(rt_value)}")
                else:
                    _log("      [RT] ❌ refresh_token 获取失败（不影响支付结果）")
            else:
                _log(f"      [RT] 缺少 mail_cfg，跳过（无邮件渠道接 OTP）")
        except Exception as e:
            _log(f"      [RT] 获取异常: {e}")

    _record_result(
        status=result_state,
        chatgpt_email=chatgpt_email,
        session_id=session_id,
        payment_channel=payment_channel,
        processor_entity=init_resp.get("account_settings", {}).get("display_name", ""),
        config_path=resolved_config_path,
        extra=extra_info if extra_info else None,
    )
    _log(f"\n日志已保存到: {LOG_FILE}")
    return result



def main():
    parser = argparse.ArgumentParser(
        description="Stripe Checkout 自动化支付",
        epilog=(
            "示例:\n"
            "  python card.py cs_live_xxx\n"
            "  python card.py fresh --fresh-only\n"
            "  python card.py auto --config config.auto.json"
        ),
    )
    parser.add_argument(
        "session_id",
        nargs="?",
        default="fresh",
        help="Checkout Session URL / cs_live_xxx；传 fresh/auto 则自动生成新的 checkout",
    )
    parser.add_argument("--card", type=int, default=0, help="使用第 N 张卡 (0-based, 默认 0)")
    parser.add_argument("--config", default="config.json", help="配置文件路径 (默认 config.json)")
    parser.add_argument("--token", default="", help="手动传入 hCaptcha token (跳过打码平台)")
    parser.add_argument("--fresh", action="store_true", help="忽略传入 session，先生成 fresh checkout")
    parser.add_argument("--fresh-only", action="store_true", help="只生成并输出 fresh checkout URL")
    parser.add_argument("--open-checkout-only", action="store_true", help="只用配置的浏览器打开传入 checkout 长链接")
    parser.add_argument(
        "--offline-replay",
        action="store_true",
        help="仅使用本地 flows/fixture 回放，不发起外部网络请求",
    )
    parser.add_argument(
        "--local-mock",
        action="store_true",
        help="启动本地 HTTP mock gateway，并仅通过 127.0.0.1 回放 checkout/challenge/3DS 状态机",
    )
    parser.add_argument(
        "--paypal",
        action="store_true",
        help="使用 PayPal 支付（需要配置文件中包含 paypal 段，仅支持欧盟国家地址）",
    )
    parser.add_argument(
        "--gopay",
        action="store_true",
        help="使用 GoPay tokenization (印尼 e-wallet, ChatGPT Plus)",
    )
    parser.add_argument(
        "--gopay-otp-file",
        default="",
        help="webui 模式: gopay 从这个文件读 WhatsApp OTP",
    )
    parser.add_argument(
        "--json-result",
        action="store_true",
        help="输出结构化 JSON 结果到 stdout（供 pipeline 解析）",
    )
    args = parser.parse_args()

    try:
        result = run(
            args.session_id,
            card_index=args.card,
            config_path=args.config,
            manual_token=args.token,
            force_fresh=args.fresh,
            fresh_only=args.fresh_only,
            open_checkout_only=args.open_checkout_only,
            offline_replay=args.offline_replay,
            local_mock=args.local_mock,
            use_paypal=args.paypal,
            use_gopay=args.gopay,
            gopay_otp_file=args.gopay_otp_file,
        )
        if args.json_result and result:
            print("CARD_RESULT_JSON=" + json.dumps(result, ensure_ascii=False), flush=True)
    except Exception as e:
        import traceback as _tb
        err_msg = f"\n[ERROR] {type(e).__name__}: {e}\n{_tb.format_exc()}"
        print(err_msg, file=sys.stderr)
        # 记录失败
        _record_result(
            status="error",
            payment_channel="paypal" if args.paypal else "card",
            config_path=args.config,
            error_msg=str(e),
        )
        # 也写入日志
        try:
            import traceback
            with open(LOG_FILE, "a", encoding="utf-8") as f:
                f.write(f"\n{'!'*60}\n")
                f.write(err_msg + "\n")
                f.write(traceback.format_exc())
                f.write(f"{'!'*60}\n")
        except Exception:
            pass
        sys.exit(1)


if __name__ == "__main__":
    main()
