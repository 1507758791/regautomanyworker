"""
基于 Camoufox 真浏览器的 ChatGPT 注册流程。
目的：让 Turnstile/反欺诈指纹通过真实浏览器执行，避免账号被内部风控标记
（导致注册 OK 但后续 Team 邀请功能被禁用）。

流程：
  1. Camoufox 启动 → goto https://chatgpt.com/
  2. 点击 Sign up → 跳转到 auth.openai.com
  3. 填邮箱 → Continue
  4. 填密码 → Continue（可能触发 Turnstile，Camoufox 指纹可通过）
  5. 邮箱 OTP provider 取码 → 填入 → Continue
  6. 填姓名/生日 → Continue
  7. 回到 chatgpt.com → 从 /api/auth/session 拿 access_token
  8. 从 Cookie 拿 session_token / oai-did

返回：{email, password, session_token, access_token, device_id, cookie_header}
"""
import os
import random
import string
import time
import logging
import tempfile
import shutil
import json
import re
import hashlib
import base64
import secrets
from pathlib import Path
from typing import Any, Optional
from urllib.parse import parse_qsl, parse_qs, urlencode, urlparse, urlunparse

logger = logging.getLogger(__name__)


def _mask_email(value: str) -> str:
    text = str(value or "")
    if "@" not in text:
        return "***"
    local, domain = text.split("@", 1)
    return f"{local[:2]}***@{domain}"


def _mask_tail(value: str, keep: int = 4) -> str:
    text = str(value or "")
    if not text:
        return ""
    return f"***{text[-keep:]}" if len(text) > keep else "***"


_TRACE_SENSITIVE_KEYS = {
    "access_token",
    "api_key",
    "authorization",
    "code",
    "cookie",
    "credential",
    "csrf",
    "csrf_token",
    "id_token",
    "login_secret",
    "otp",
    "passcode",
    "password",
    "refresh_token",
    "session",
    "session_token",
    "state",
    "token",
}
_TRACE_INTERESTING_RESOURCE_TYPES = {"document", "fetch", "xhr", "websocket", "other"}


def _trace_enabled() -> bool:
    flag = os.getenv("BROWSER_REG_TRACE", "1").strip().lower()
    return flag not in {"0", "false", "no", "off"}


def _trace_dir() -> Path:
    return Path(os.getenv("BROWSER_REG_TRACE_DIR") or "output/browser_phone_trace").expanduser()


def _trace_key_is_sensitive(key: str) -> bool:
    lowered = str(key or "").lower()
    return any(part in lowered for part in _TRACE_SENSITIVE_KEYS)


def _trace_mask_scalar(value: Any) -> Any:
    if not isinstance(value, str):
        return value
    text = value.strip()
    if not text:
        return value
    if "@" in text and re.match(r"^[^@\s]+@[^@\s]+\.[^@\s]+$", text):
        return _mask_email(text)
    digits = re.sub(r"\D", "", text)
    if len(digits) >= 7 and len(digits) >= len(text) - 3:
        return _mask_tail(text)
    if len(text) > 600:
        return text[:600] + f"...<truncated {len(text) - 600} chars>"
    return value


def _trace_sanitize(value: Any, key: str = "") -> Any:
    if _trace_key_is_sensitive(key):
        return "<redacted>"
    if isinstance(value, dict):
        return {str(k): _trace_sanitize(v, str(k)) for k, v in value.items()}
    if isinstance(value, list):
        return [_trace_sanitize(item, key) for item in value[:20]]
    return _trace_mask_scalar(value)


def _trace_parse_payload(raw: str | None) -> Any:
    text = str(raw or "").strip()
    if not text:
        return None
    try:
        return json.loads(text)
    except Exception:
        pass
    parsed = parse_qsl(text, keep_blank_values=True)
    if parsed:
        return {k: v for k, v in parsed}
    return _trace_mask_scalar(text)


def _trace_sanitize_url(url: str) -> str:
    parsed = urlparse(url or "")
    if not parsed.query:
        return url or ""
    query = []
    for key, value in parse_qsl(parsed.query, keep_blank_values=True):
        query.append((key, "<redacted>" if _trace_key_is_sensitive(key) else _trace_mask_scalar(value)))
    return urlunparse(parsed._replace(query=urlencode(query, doseq=True)))


def _trace_headers(headers: Any) -> dict[str, Any]:
    if not isinstance(headers, dict):
        return {}
    return {str(k): _trace_sanitize(v, str(k)) for k, v in headers.items()}


def _trace_compact(value: Any, max_len: int = 500) -> str:
    if value in (None, "", {}):
        return ""
    try:
        text = json.dumps(value, ensure_ascii=False, sort_keys=True)
    except Exception:
        text = str(value)
    return text if len(text) <= max_len else text[:max_len] + f"...<truncated {len(text) - max_len} chars>"


class BrowserNetworkTrace:
    def __init__(self, label: str):
        self.enabled = _trace_enabled()
        self.label = label
        self.path: Path | None = None
        self._fh = None
        self._seq = 0
        self._request_seq: dict[int, int] = {}
        self._records: list[dict[str, Any]] = []

    def attach(self, ctx) -> "BrowserNetworkTrace":
        if not self.enabled:
            return self
        out_dir = _trace_dir()
        out_dir.mkdir(parents=True, exist_ok=True)
        stamp = time.strftime("%Y%m%d-%H%M%S")
        self.path = out_dir / f"{self.label}-{stamp}-{os.getpid()}.jsonl"
        self._fh = self.path.open("a", encoding="utf-8")
        # Hook the persistent browser context, not a single page, so modal
        # redirects and newly-created pages stay in the same network trace.
        ctx.on("request", self._on_request)
        ctx.on("response", self._on_response)
        logger.info("[browser-reg][trace] 浏览器网络接口录制已开启: %s", self.path)
        return self

    def close(self) -> None:
        if not self.enabled:
            return
        try:
            if self._fh:
                self._fh.close()
        finally:
            self._fh = None
        self._write_latest_files()

    def _should_record(self, request) -> bool:
        try:
            resource_type = str(getattr(request, "resource_type", "") or "").lower()
            if resource_type and resource_type not in _TRACE_INTERESTING_RESOURCE_TYPES:
                return False
            host = (urlparse(getattr(request, "url", "") or "").hostname or "").lower()
            return host.endswith("openai.com") or host.endswith("chatgpt.com")
        except Exception:
            return False

    def _next_seq(self, request) -> int:
        rid = id(request)
        seq = self._request_seq.get(rid)
        if seq is not None:
            return seq
        self._seq += 1
        self._request_seq[rid] = self._seq
        return self._seq

    def _on_request(self, request) -> None:
        if not self._should_record(request):
            return
        try:
            post_data = getattr(request, "post_data", None)
            if callable(post_data):
                post_data = post_data()
            record = {
                "ts": time.strftime("%Y-%m-%d %H:%M:%S"),
                "seq": self._next_seq(request),
                "event": "request",
                "method": getattr(request, "method", ""),
                "url": _trace_sanitize_url(getattr(request, "url", "") or ""),
                "resource_type": getattr(request, "resource_type", ""),
                "headers": _trace_headers(getattr(request, "headers", {}) or {}),
                "post": _trace_sanitize(_trace_parse_payload(post_data)),
            }
            self._write(record)
        except Exception as exc:
            logger.debug("[browser-reg][trace] request 记录失败: %s", exc)

    def _on_response(self, response) -> None:
        request = getattr(response, "request", None)
        if request is None or not self._should_record(request):
            return
        try:
            headers = getattr(response, "headers", {}) or {}
            content_type = str(headers.get("content-type") or headers.get("Content-Type") or "").lower()
            body: Any = ""
            resource_type = str(getattr(request, "resource_type", "") or "").lower()
            # Only read JSON API bodies. HTML documents and streams can be large
            # or long-lived, and the request/response metadata already shows them.
            if resource_type in {"fetch", "xhr", "other"} and "json" in content_type:
                body = self._response_body(response)
            record = {
                "ts": time.strftime("%Y-%m-%d %H:%M:%S"),
                "seq": self._next_seq(request),
                "event": "response",
                "method": getattr(request, "method", ""),
                "url": _trace_sanitize_url(getattr(response, "url", "") or getattr(request, "url", "") or ""),
                "resource_type": getattr(request, "resource_type", ""),
                "status": getattr(response, "status", 0),
                "headers": _trace_headers(headers),
                "body": _trace_sanitize(body),
            }
            self._write(record)
        except Exception as exc:
            logger.debug("[browser-reg][trace] response 记录失败: %s", exc)

    def _response_body(self, response) -> Any:
        try:
            finished = getattr(response, "finished", None)
            if callable(finished):
                finished()
        except Exception:
            pass
        try:
            text_fn = getattr(response, "text", None)
            text = text_fn() if callable(text_fn) else ""
        except Exception as exc:
            return f"<body unavailable: {str(exc)[:120]}>"
        text = str(text or "")
        parsed = _trace_parse_payload(text)
        return parsed if parsed is not None else text

    def _write(self, record: dict[str, Any]) -> None:
        self._records.append(record)
        if not self._fh:
            return
        self._fh.write(json.dumps(record, ensure_ascii=False, sort_keys=True) + "\n")
        self._fh.flush()

    def _write_latest_files(self) -> None:
        if not self.path:
            return
        out_dir = self.path.parent
        latest_jsonl = out_dir / "latest.jsonl"
        latest_summary = out_dir / "latest-summary.md"
        try:
            latest_jsonl.write_text(self.path.read_text(encoding="utf-8"), encoding="utf-8")
        except Exception:
            pass
        latest_summary.write_text(self._summary_markdown(), encoding="utf-8")
        logger.info("[browser-reg][trace] 浏览器网络接口摘要: %s", latest_summary)

    def _summary_markdown(self) -> str:
        lines = [
            "# Browser Phone Signup Network Trace",
            "",
            f"- raw: `{self.path}`",
            f"- generated_at: `{time.strftime('%Y-%m-%d %H:%M:%S')}`",
            "",
            "## Sequence",
            "",
        ]
        for record in self._records:
            if record.get("event") == "request":
                post = _trace_compact(record.get("post"))
                lines.append(
                    f"- #{record.get('seq')} REQUEST `{record.get('method')}` "
                    f"`{record.get('url')}`"
                    + (f" body `{post}`" if post else "")
                )
            elif record.get("event") == "response":
                body = _trace_compact(record.get("body"))
                lines.append(
                    f"  - RESPONSE `{record.get('status')}`"
                    + (f" body `{body}`" if body else "")
                )
        lines.append("")
        return "\n".join(lines)


def _gen_name() -> tuple[str, str]:
    first_names = ["James", "John", "Emily", "Sophia", "Michael", "Oliver", "Emma",
                   "William", "Amelia", "Lucas", "Mia", "Ethan"]
    last_names = ["Smith", "Johnson", "Williams", "Brown", "Jones", "Garcia",
                  "Miller", "Davis", "Rodriguez", "Martinez"]
    return random.choice(first_names), random.choice(last_names)


def _gen_birthday() -> tuple[str, str, str]:
    # 成年，1980-2000 随机
    year = random.randint(1980, 2000)
    month = random.randint(1, 12)
    day = random.randint(1, 28)
    return str(month).zfill(2), str(day).zfill(2), str(year)


def _b64url_no_pad(raw: bytes) -> str:
    return base64.urlsafe_b64encode(raw).decode().rstrip("=")


def _build_pkce_pair(raw_bytes: int = 64) -> tuple[str, str]:
    verifier = _b64url_no_pad(secrets.token_bytes(raw_bytes))
    challenge = _b64url_no_pad(hashlib.sha256(verifier.encode()).digest())
    return verifier, challenge


def _workspace_id_from_client_auth_session_cookie(cookie_value: str) -> str:
    text = str(cookie_value or "").strip()
    if not text:
        return ""
    try:
        parts = text.split(".")
        for idx in range(min(2, len(parts))):
            segment = (parts[idx] or "").strip()
            if not segment:
                continue
            payload_b64 = segment + "=" * (-len(segment) % 4)
            decoded = json.loads(base64.urlsafe_b64decode(payload_b64.encode("utf-8")).decode("utf-8"))
            if not isinstance(decoded, dict):
                continue
            wid = str(decoded.get("workspace_id") or "").strip()
            if wid:
                return wid
            workspaces = decoded.get("workspaces", [])
            if isinstance(workspaces, list):
                for item in workspaces:
                    if isinstance(item, dict):
                        wid = str(item.get("id") or "").strip()
                        if wid:
                            return wid
    except Exception:
        return ""
    return ""


def _parse_proxy(proxy_url: str):
    """Camoufox 需要 socks5 + 无 auth 的格式。socks5 + auth 需要走 gost 中继。"""
    if not proxy_url:
        return None
    pp = urlparse(proxy_url)
    if pp.scheme in ("socks5", "socks5h") and pp.username:
        import socket as _sock
        relay_port = 18899
        try:
            with _sock.create_connection(("127.0.0.1", relay_port), timeout=2):
                pass
            return {"server": f"socks5://127.0.0.1:{relay_port}"}
        except Exception:
            raise RuntimeError(
                f"需要 gost 中继: gost -L=socks5://:{relay_port} -F={proxy_url}"
            )
    return {
        "server": f"{pp.scheme}://{pp.hostname}:{pp.port}",
        "username": pp.username or "",
        "password": pp.password or "",
    }


def _camoufox_geoip_enabled(cf_proxy) -> bool:
    """Skip Camoufox's startup IP probe when a proxy is already configured."""
    return not bool(cf_proxy)


def _page_text(page) -> str:
    try:
        return page.inner_text("body", timeout=3000)
    except Exception:
        return ""


def _blocking_challenge_reason(page) -> str:
    title = ""
    try:
        title = page.title() or ""
    except Exception:
        pass
    url = getattr(page, "url", "") or ""
    text = _page_text(page)
    haystack = "\n".join([title, url, text]).lower()

    if "just a moment" in haystack and ("cloudflare" in haystack or "verifying" in haystack):
        return "Cloudflare challenge"
    if "cf-turnstile" in haystack or "turnstile" in haystack:
        return "Turnstile challenge"
    if "verify you are human" in haystack or "verifying you are human" in haystack:
        return "human verification challenge"
    return ""


def _raise_if_blocking_challenge(page, *, stage: str, screenshot_path) -> None:
    reason = _blocking_challenge_reason(page)
    if not reason:
        return
    try:
        page.screenshot(path=str(screenshot_path))
    except Exception:
        pass
    raise RuntimeError(
        f"{reason} detected during {stage}; saved diagnostic screenshot to {screenshot_path}. "
        "This is a target-site verification page, not a missing form selector. "
        "Retry later, change network conditions, or complete verification manually if supported."
    )


def _auth_terminal_error_reason(page) -> str:
    """Return permanent auth error markers that should stop browser registration."""
    text = _page_text(page)
    url = getattr(page, "url", "") or ""
    haystack = "\n".join([url, text]).lower()
    for marker in (
        "account_deactivated",
        "account deactivated",
        "account disabled",
        "account suspended",
    ):
        if marker in haystack:
            return marker
    return ""


def _raise_if_auth_terminal_error(page, *, stage: str, screenshot_path) -> None:
    """Fail fast when OpenAI says the account is permanently unusable."""
    reason = _auth_terminal_error_reason(page)
    if not reason:
        return
    try:
        page.screenshot(path=str(screenshot_path))
    except Exception:
        pass
    raise RuntimeError(
        f"OpenAI 认证失败: {reason} during {stage}; "
        f"saved diagnostic screenshot to {screenshot_path}"
    )


def _fill_email_input(email_input, email: str) -> None:
    """Fill email even when a real click is swallowed by overlays or navigation."""
    try:
        email_input.click(timeout=5000)
    except Exception as click_error:
        logger.info(f"[browser-reg] email input click 超时/失败，改用 focus+fill: {str(click_error)[:100]}")
        try:
            email_input.focus()
        except Exception:
            pass
    time.sleep(0.3)
    try:
        email_input.fill(email)
    except Exception:
        email_input.evaluate(
            """(el, value) => {
                el.focus();
                el.value = value;
                el.dispatchEvent(new Event('input', { bubbles: true }));
                el.dispatchEvent(new Event('change', { bubbles: true }));
            }""",
            email,
        )


_OTP_INPUT_SELECTORS = [
    'input[autocomplete="one-time-code"]',
    'input[name="code"]',
    'input[inputmode="numeric"]',
]
_PASSWORD_INPUT_SELECTORS = [
    'input[type="password"]',
    'input[name="password"]',
]
_CONTINUE_BUTTON_SELECTORS = [
    'button[type="submit"]',
    'button:has-text("Continue")',
    'button:has-text("Verify")',
    'button:has-text("Next")',
]


def _is_visible_handle(handle) -> bool:
    """Treat selector matches as usable only when Playwright says they are visible."""
    if not handle:
        return False
    try:
        return bool(handle.is_visible())
    except Exception:
        return True


def _first_visible(page, selectors: list[str]):
    """Return the first visible element for a selector list, or None."""
    for selector in selectors:
        try:
            handle = page.query_selector(selector)
            if _is_visible_handle(handle):
                return handle
        except Exception:
            continue
    return None


def _session_access_token_len(page) -> int:
    """Return ChatGPT session access token length, or 0 while login is unsettled."""
    try:
        info = page.evaluate('''async () => {
            try {
                const r = await fetch("/api/auth/session", {credentials: "include"});
                const d = await r.json();
                return d.accessToken ? d.accessToken.length : 0;
            } catch(e){ return 0; }
        }''')
        return int(info or 0)
    except Exception:
        return 0


def _first_otp_input(page):
    """Find the OTP input, including OpenAI's email-verification single-box variant."""
    found = _first_visible(page, _OTP_INPUT_SELECTORS)
    if found:
        return found
    url = getattr(page, "url", "") or ""
    if "email-verification" not in url:
        return None
    try:
        generic = page.query_selector("input")
        if _is_visible_handle(generic):
            return generic
    except Exception:
        return None
    return None


def _detect_auth_step(page) -> str:
    """Classify the current auth page so passwordless OTP does not wait 30s."""
    url = getattr(page, "url", "") or ""
    if _first_otp_input(page) or "email-verification" in url:
        return "otp"
    if _first_visible(page, _PASSWORD_INPUT_SELECTORS):
        return "password"
    if "about-you" in url:
        return "about_you"
    if "chatgpt.com" in url and "auth.openai.com" not in url and _session_access_token_len(page) > 100:
        return "chatgpt"
    return ""


def _wait_for_auth_step(page, timeout_s: float = 12.0) -> str:
    """Wait briefly for password, OTP, about-you, or final chat page to appear."""
    deadline = time.time() + max(1.0, float(timeout_s))
    while time.time() < deadline:
        step = _detect_auth_step(page)
        if step:
            return step
        time.sleep(0.5)
    return _detect_auth_step(page)


def _click_first_visible(
    page,
    selectors: list[str],
    *,
    attempts: int = 2,
    delay_s: float = 0.25,
) -> str:
    """Click the first visible action, re-querying after auth-page re-renders."""
    attempts = max(1, int(attempts or 1))
    for attempt in range(attempts):
        for selector in selectors:
            try:
                button = page.query_selector(selector)
                if not _is_visible_handle(button):
                    continue
                if _safe_click(button):
                    return selector
            except Exception:
                continue
        if attempt < attempts - 1:
            time.sleep(delay_s)
    return ""


def _has_otp_error(page) -> bool:
    """Detect OTP rejection text before blindly retrying the same code."""
    try:
        err = page.query_selector(
            'text=/incorrect code|invalid code|wrong code|验证码不正确|验证码错误/i'
        )
        return bool(err and err.is_visible())
    except Exception:
        return False


def _wait_after_otp_submit(page, timeout_s: float = 35.0, retry_every_s: float = 5.0) -> str:
    """After OTP submit, retry Continue/Enter while still on email verification."""
    deadline = time.time() + max(1.0, float(timeout_s))
    last_retry_at = time.time()
    while time.time() < deadline:
        if _has_otp_error(page):
            return "rejected"
        step = _detect_auth_step(page)
        url = getattr(page, "url", "") or ""
        if step in ("about_you", "chatgpt") or "email-verification" not in url:
            return "advanced"
        now = time.time()
        if now - last_retry_at >= retry_every_s:
            clicked = _click_first_visible(page, _CONTINUE_BUTTON_SELECTORS)
            try:
                page.keyboard.press("Enter")
            except Exception:
                pass
            if clicked:
                logger.info(f"[browser-reg] OTP 后仍在邮箱验证页，重试继续: {clicked}")
            last_retry_at = now
        time.sleep(1)
    return "stuck"


def _signup_method(cfg) -> str:
    signup = getattr(cfg, "signup", None)
    return "phone" if str(getattr(signup, "method", "email") or "").strip().lower() == "phone" else "email"


def _registration_password(cfg, email: str = "", persona=None) -> str:
    """Return the configured registration password, with old generators as fallback."""
    signup = getattr(cfg, "signup", None)
    configured = str(getattr(signup, "registration_password", "") or "").strip()
    if configured:
        return configured
    if persona is not None and str(getattr(persona, "password", "") or "").strip():
        return str(persona.password).strip()
    password = (email or "").replace("@", "")
    if len(password) < 8:
        password = f"{password}2026OpenAI"
    return password


def _safe_click(handle, timeout: int = 5000) -> bool:
    if not handle:
        return False
    try:
        if hasattr(handle, "scroll_into_view_if_needed"):
            handle.scroll_into_view_if_needed(timeout=2000)
    except Exception:
        pass
    try:
        handle.click(timeout=timeout)
        return True
    except Exception:
        try:
            handle.evaluate("el => el.click()")
            return True
        except Exception:
            return False


def _fill_handle_value(handle, value: str, *, label: str = "input") -> bool:
    """Fill a Playwright handle without logging the possibly sensitive value."""
    if not handle:
        return False
    try:
        _safe_click(handle, timeout=3000)
        time.sleep(0.2)
        handle.fill(value)
        return True
    except Exception as fill_error:
        try:
            handle.evaluate(
                """(el, value) => {
                    el.focus();
                    el.value = value;
                    el.dispatchEvent(new Event('input', { bubbles: true }));
                    el.dispatchEvent(new Event('change', { bubbles: true }));
                }""",
                value,
            )
            return True
        except Exception as dom_error:
            logger.info(
                "[browser-reg] %s 输入框填写失败，准备重查 DOM: %s / %s",
                label,
                str(fill_error)[:100],
                str(dom_error)[:100],
            )
            return False


def _fill_first_visible_input(
    page,
    selectors: list[str],
    value: str,
    *,
    label: str = "input",
    attempts: int = 4,
    delay_s: float = 0.4,
) -> bool:
    """Fill the first visible matching input, retrying with fresh handles."""
    attempts = max(1, int(attempts or 1))
    for attempt in range(attempts):
        try:
            handle = _first_visible(page, selectors)
            if handle and _fill_handle_value(handle, value, label=label):
                return True
        except Exception as exc:
            logger.info(
                "[browser-reg] %s 输入框句柄不可用，准备重查 DOM: %s",
                label,
                str(exc)[:100],
            )
        if attempt < attempts - 1:
            time.sleep(delay_s)
    return False


def _dismiss_google_onetap(page) -> None:
    try:
        page.evaluate(
            """() => {
                document.querySelectorAll('iframe[src*="accounts.google.com/gsi"]')
                    .forEach(el => el.remove());
            }"""
        )
    except Exception:
        pass
    # Keep the close click scoped to Google One-Tap; the auth modal also has a
    # generic "Close" button and closing it hides the phone signup form.
    for selector in ('div#credential_picker_container button[aria-label*="Close"]',):
        try:
            handle = page.query_selector(selector)
            if _is_visible_handle(handle):
                _safe_click(handle, timeout=1500)
        except Exception:
            pass


def _is_transient_navigation_error(exc: Exception) -> bool:
    text = str(exc).lower()
    return any(
        marker in text
        for marker in (
            "ns_error_net_interrupt",
            "net::err_network_changed",
            "net::err_connection_reset",
            "net::err_connection_closed",
            "navigation failed because page crashed",
        )
    )


def _goto_with_transient_retry(
    page,
    url: str,
    *,
    wait_until: str = "domcontentloaded",
    timeout: int = 60000,
    attempts: int = 3,
    label: str = "navigation",
) -> None:
    """Retry browser navigations that fail from short-lived proxy/network cuts."""
    last_error: Exception | None = None
    attempts = max(1, int(attempts or 1))
    for attempt in range(1, attempts + 1):
        try:
            page.goto(url, wait_until=wait_until, timeout=timeout)
            return
        except Exception as exc:
            last_error = exc
            if attempt >= attempts or not _is_transient_navigation_error(exc):
                raise
            logger.warning(
                "[browser-reg] %s 导航被网络中断，重试 %s/%s: %s",
                label,
                attempt + 1,
                attempts,
                str(exc).splitlines()[0][:160],
            )
            time.sleep(1.5 * attempt)
    if last_error:
        raise last_error


def _open_signup_entry(page) -> None:
    logger.info("[browser-reg][phone] 打开 ChatGPT 首页 ...")
    _goto_with_transient_retry(
        page,
        "https://chatgpt.com/",
        wait_until="domcontentloaded",
        timeout=60000,
        attempts=3,
        label="ChatGPT 首页",
    )
    _raise_if_blocking_challenge(
        page,
        stage="opening ChatGPT home for phone signup",
        screenshot_path="/tmp/browser_phone_reg_cloudflare_challenge.png",
    )
    try:
        page.wait_for_selector('button[data-testid="signup-button"], a[data-testid="signup-button"]',
                               state="visible", timeout=20000)
    except Exception:
        pass
    time.sleep(2)
    for selector in (
        'a[data-testid="signup-button"]',
        'button[data-testid="signup-button"]',
        'button:has-text("Sign up for free")',
        'a:has-text("Sign up for free")',
        'button:has-text("Get started")',
        'a:has-text("Get started")',
        'button:has-text("Try ChatGPT")',
        'a:has-text("Try ChatGPT")',
        'button:has-text("Sign up")',
        'a:has-text("Sign up")',
        'button:has-text("Log in")',
        'a:has-text("Log in")',
    ):
        try:
            for button in page.query_selector_all(selector):
                label = (button.inner_text() or "").strip()
                if _safe_click(button):
                    logger.info(f"[browser-reg][phone] 点击 ChatGPT 首页入口: {selector} text={label[:60]}")
                    time.sleep(2)
                    return
        except Exception:
            continue
    fallback = _find_action_by_text(
        page,
        [
            r"sign\s*up(?:\s+for\s+free)?",
            r"register",
            r"create\s+(?:an?\s+)?account",
            r"get\s+started",
            r"try\s+chatgpt",
            r"log\s*in",
            r"免费注册|立即注册|注册|开始使用|登录",
        ],
        [
            r"google|apple|microsoft|sso|pricing|download|help|terms|privacy",
        ],
    )
    if fallback and _safe_click(fallback, timeout=3000):
        logger.info("[browser-reg][phone] 点击 ChatGPT 首页通用入口")
        time.sleep(2)
        return
    page.screenshot(path="/tmp/browser_phone_reg_no_signup.png")
    raise RuntimeError(f"手机号注册未找到 Sign up 按钮, URL={page.url[:120]}")


def _find_action_by_text(page, include_patterns: list[str], exclude_patterns: list[str] | None = None):
    exclude_patterns = exclude_patterns or []
    script = r"""([includes, excludes]) => {
        const inc = includes.map(p => new RegExp(p, 'i'));
        const exc = excludes.map(p => new RegExp(p, 'i'));
        const nodes = Array.from(document.querySelectorAll('button,a,[role="button"]'));
        for (const el of nodes) {
            const rect = el.getBoundingClientRect();
            const style = getComputedStyle(el);
            if (!rect.width || !rect.height || style.visibility === 'hidden' || style.display === 'none') continue;
            const text = (el.innerText || el.textContent || el.getAttribute('aria-label') || '').trim();
            if (!text) continue;
            if (exc.some(re => re.test(text))) continue;
            if (inc.some(re => re.test(text))) return el;
        }
        return null;
    }"""
    try:
        return page.evaluate_handle(script, [include_patterns, exclude_patterns]).as_element()
    except Exception:
        return None


def _phone_input(page):
    selectors = [
        'input[type="tel"]:not([maxlength="6"])',
        'input[name*="phone" i]',
        'input[id*="phone" i]',
        'input[autocomplete="tel"]',
        'input[placeholder*="phone" i]',
        'input[aria-label*="phone" i]',
        'input[placeholder*="手机"]',
        'input[aria-label*="手机"]',
    ]
    return _first_visible(page, selectors)


def _ensure_phone_entry(page, timeout_s: float = 30.0):
    deadline = time.time() + timeout_s
    last_more_click = 0.0
    last_auth_reopen_click = 0.0
    while time.time() < deadline:
        phone = _phone_input(page)
        if phone:
            return phone
        _dismiss_google_onetap(page)
        trigger = _find_action_by_text(
            page,
            [
                r"continue\s+(?:with|using)\s+(?:a\s+)?phone",
                r"use\s+(?:a\s+)?phone",
                r"sign\s*(?:in|up)\s+with\s+(?:a\s+)?phone",
                r"phone\s+number",
                r"手机号|手机|电话号码",
            ],
            [r"google|apple|email|邮箱|电子邮件"],
        )
        if trigger and _safe_click(trigger, timeout=3000):
            logger.info("[browser-reg][phone] 已点击手机号注册入口")
            time.sleep(1.2)
            continue
        if time.time() - last_auth_reopen_click > 3:
            # The ChatGPT home signup button can land back on the guest home
            # without leaving the modal open; click login/signup again to reopen it.
            reopen = _find_action_by_text(
                page,
                [r"sign\s*up(?:\s+for\s+free)?", r"log\s*in", r"登录|注册"],
                [r"google|apple|email|邮箱|privacy|terms|pricing|settings|help|cookie"],
            )
            if reopen and _safe_click(reopen, timeout=2500):
                last_auth_reopen_click = time.time()
                logger.info("[browser-reg][phone] 重新打开登录/注册弹窗")
                time.sleep(1.2)
                continue
        if time.time() - last_more_click > 2:
            more = _find_action_by_text(page, [r"more\s+options|其他|更多"], [])
            if more and _safe_click(more, timeout=2000):
                last_more_click = time.time()
                logger.info("[browser-reg][phone] 展开更多登录选项")
                time.sleep(0.8)
                continue
        time.sleep(0.5)
    page.screenshot(path="/tmp/browser_phone_reg_no_phone_entry.png")
    raise RuntimeError(f"未找到手机号注册入口，URL={page.url[:120]}")


def _dial_code_for_country(country_id: int, country_label: str) -> str:
    label = (country_label or "").lower()
    cid = int(country_id or 0)
    # HeroSMS uses SMS-Activate country ids; keep this fallback for numbers without an explicit prefix.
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
    if cid == 16 or "kingdom" in label or "england" in label or "uk" in label:
        return "44"
    if cid == 52 or "thai" in label:
        return "66"
    if cid == 187 or "united states" in label or label == "us":
        return "1"
    return ""


_KNOWN_DIAL_CODES = (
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


def _phone_digits(value: str) -> str:
    digits = re.sub(r"\D", "", value or "")
    if digits.startswith("00"):
        return digits[2:]
    return digits


def _resolve_dial_code_from_phone_number(phone_number: str) -> str:
    """Port the extension's longest-prefix dial-code resolution for provider numbers."""
    digits = _phone_digits(phone_number)
    if not digits:
        return ""
    return next((code for code in _KNOWN_DIAL_CODES if digits.startswith(code) and len(digits) > len(code)), "")


def _national_phone_number(phone_number: str, dial_code: str) -> str:
    digits = _phone_digits(phone_number)
    dial = _phone_digits(dial_code)
    if dial and digits.startswith(dial):
        return digits[len(dial):] or digits
    return digits


def _e164_phone_number(phone_number: str, dial_code: str) -> str:
    """Mirror the extension: hidden phoneNumber should carry a full +E.164 value."""
    digits = _phone_digits(phone_number)
    dial = _phone_digits(dial_code)
    if not digits:
        return ""
    if dial and not digits.startswith(dial):
        digits = f"{dial}{digits.lstrip('0')}"
    return f"+{digits}"


_DIAL_CODE_TEXT_RE = re.compile(
    r"\(\+\s*(\d{1,4})\s*\)|\+\s*\(\s*(\d{1,4})\s*\)|\+\s*(\d{1,4})(?!\d)"
)

_PHONE_INVALID_MARKERS = (
    "phone number is not valid",
    "invalid phone number",
    "invalid phone",
    "not a valid phone",
    "请输入有效的手机号",
    "手机号无效",
)

_PHONE_SMS_SEND_FAILURE_MARKERS = (
    "unable to send a text message to this phone number",
    "couldn't send a text message to this phone number",
    "could not send a text message to this phone number",
    "无法向此手机号发送短信",
)

_PHONE_PASSWORD_MISMATCH_MARKERS = (
    "incorrect phone number or password",
    "wrong phone number or password",
    "invalid phone number or password",
    "phone number or password is incorrect",
    "手机号或密码不正确",
    "电话号码或密码不正确",
)


def _extract_dial_code_from_text(value: str) -> str:
    match = _DIAL_CODE_TEXT_RE.search(str(value or ""))
    if not match:
        return ""
    return next((part for part in match.groups() if part), "")


def _phone_country_text_matches_dial_code(text: str, dial_code: str) -> bool:
    wanted = _phone_digits(dial_code)
    return bool(wanted) and _phone_digits(_extract_dial_code_from_text(text)) == wanted


def _phone_invalid_reason(page) -> str:
    haystack = _page_text(page).lower()
    return next((marker for marker in _PHONE_INVALID_MARKERS if marker in haystack), "")


def _phone_sms_send_failure_reason(page) -> str:
    haystack = _page_text(page).lower()
    return next((marker for marker in _PHONE_SMS_SEND_FAILURE_MARKERS if marker in haystack), "")


def _phone_signup_password_mismatch_reason(page) -> str:
    """Detect the reference flow's phone/password mismatch restart condition."""
    url = (getattr(page, "url", "") or "").lower()
    text = _page_text(page).lower()
    haystack = "\n".join([url, text])
    for marker in _PHONE_PASSWORD_MISMATCH_MARKERS:
        if marker in haystack:
            return marker
    if "/log-in/password" in url and _first_visible(page, _PASSWORD_INPUT_SELECTORS):
        return "landed on login password page after signup password submit"
    return ""


def _raise_if_phone_invalid(page, *, stage: str, screenshot_path: str) -> None:
    reason = _phone_invalid_reason(page)
    if not reason:
        return
    try:
        page.screenshot(path=screenshot_path)
    except Exception:
        pass
    raise RuntimeError(
        f"手机号注册号码被页面判定无效: {reason} during {stage}; "
        f"saved diagnostic screenshot to {screenshot_path}"
    )


def _phone_country_selector_text(page) -> str:
    script = r"""() => {
        const textOf = (el) => String(el?.innerText || el?.textContent || el?.getAttribute?.('aria-label') || '')
            .replace(/\s+/g, ' ')
            .trim();
        const visible = (el) => {
            if (!el) return false;
            const rect = el.getBoundingClientRect();
            const style = getComputedStyle(el);
            return Boolean(rect.width && rect.height && style.visibility !== 'hidden' && style.display !== 'none');
        };
        const inFloatingOptions = (el) => Boolean(
            el?.matches?.('[role="option"], [data-radix-collection-item], [cmdk-item]') ||
            el?.closest?.('[role="listbox"], [data-radix-select-content], [data-radix-popper-content-wrapper], [cmdk-list], [role="menu"]')
        );
        const tel = document.querySelector('input[type="tel"], input[name*="phone" i], input[id*="phone" i]');
        const telRect = tel?.getBoundingClientRect?.();
        const candidates = Array.from(document.querySelectorAll('button[role="combobox"], [role="combobox"], button, [role="button"]'))
            .filter((el) => visible(el))
            .map((el) => ({ el, text: textOf(el), rect: el.getBoundingClientRect() }))
            // Read only the closed country selector; open dropdown options can
            // also be buttons and otherwise look closer to the phone input.
            .filter((item) => !inFloatingOptions(item.el) && /\+\s*\(?\s*\d{1,4}\s*\)?/.test(item.text) && !/continue|next|sign/i.test(item.text));
        if (!candidates.length) return '';
        if (telRect) {
            candidates.sort((left, right) => {
                const dl = Math.abs(left.rect.top - telRect.top) + Math.abs(left.rect.left - telRect.left);
                const dr = Math.abs(right.rect.top - telRect.top) + Math.abs(right.rect.left - telRect.left);
                return dl - dr;
            });
        }
        return candidates[0].text;
    }"""
    try:
        return str(page.evaluate(script) or "")
    except Exception:
        return ""


def _phone_country_selector_handle(page):
    script = r"""() => {
        const textOf = (el) => String(el?.innerText || el?.textContent || el?.getAttribute?.('aria-label') || '')
            .replace(/\s+/g, ' ')
            .trim();
        const visible = (el) => {
            if (!el) return false;
            const rect = el.getBoundingClientRect();
            const style = getComputedStyle(el);
            return Boolean(rect.width && rect.height && style.visibility !== 'hidden' && style.display !== 'none');
        };
        const inFloatingOptions = (el) => Boolean(
            el?.matches?.('[role="option"], [data-radix-collection-item], [cmdk-item]') ||
            el?.closest?.('[role="listbox"], [data-radix-select-content], [data-radix-popper-content-wrapper], [cmdk-list], [role="menu"]')
        );
        const tel = document.querySelector('input[type="tel"], input[name*="phone" i], input[id*="phone" i]');
        const telRect = tel?.getBoundingClientRect?.();
        const candidates = Array.from(document.querySelectorAll('button[role="combobox"], [role="combobox"], button, [role="button"]'))
            .filter((el) => visible(el))
            .map((el) => ({ el, text: textOf(el), rect: el.getBoundingClientRect() }))
            // Keep dropdown options out of the trigger search; Radix/cmdk items
            // can expose button roles while the menu is open.
            .filter((item) => !inFloatingOptions(item.el) && /\+\s*\(?\s*\d{1,4}\s*\)?/.test(item.text) && !/continue|next|sign/i.test(item.text));
        if (!candidates.length) return null;
        if (telRect) {
            candidates.sort((left, right) => {
                const dl = Math.abs(left.rect.top - telRect.top) + Math.abs(left.rect.left - telRect.left);
                const dr = Math.abs(right.rect.top - telRect.top) + Math.abs(right.rect.left - telRect.left);
                return dl - dr;
            });
        }
        return candidates[0].el;
    }"""
    try:
        return page.evaluate_handle(script).as_element()
    except Exception:
        return None


def _phone_country_option_handle(page, dial_code: str):
    script = r"""(dialCode) => {
        const wanted = String(dialCode || '').replace(/\D+/g, '');
        const textOf = (el) => String(el?.innerText || el?.textContent || el?.getAttribute?.('aria-label') || '')
            .replace(/\s+/g, ' ')
            .trim();
        const visible = (el) => {
            if (!el) return false;
            const rect = el.getBoundingClientRect();
            const style = getComputedStyle(el);
            return Boolean(rect.width && rect.height && style.visibility !== 'hidden' && style.display !== 'none');
        };
        const extractDial = (text) => {
            const match = String(text || '').match(/\(\+\s*(\d{1,4})\s*\)|\+\s*\(\s*(\d{1,4})\s*\)|\+\s*(\d{1,4})(?!\d)/);
            return String(match?.[1] || match?.[2] || match?.[3] || '').replace(/\D+/g, '');
        };
        const dialMatches = (text) => Array.from(String(text || '').matchAll(/\(\+\s*(\d{1,4})\s*\)|\+\s*\(\s*(\d{1,4})\s*\)|\+\s*(\d{1,4})(?!\d)/g))
            .map((match) => String(match?.[1] || match?.[2] || match?.[3] || '').replace(/\D+/g, ''))
            .filter(Boolean);
        const isOptionLike = (el) => Boolean(
            el?.matches?.('[role="option"], [data-radix-collection-item], [cmdk-item], li, button, [role="button"]')
        );
        const candidates = Array.from(document.querySelectorAll('[role="option"], [data-radix-collection-item], [cmdk-item], li, button, [role="button"]'));
        return candidates.find((el) => {
            if (!visible(el) || !isOptionLike(el)) return false;
            const text = textOf(el);
            const matches = dialMatches(text);
            // Avoid clicking a wrapper that contains many country rows; click a
            // single row whose only visible dial code is the target.
            return matches.length === 1 && matches[0] === wanted && text.length < 140;
        }) || candidates.find((el) => visible(el) && extractDial(textOf(el)) === wanted && textOf(el).length < 140) || null;
    }"""
    try:
        return page.evaluate_handle(script, _phone_digits(dial_code)).as_element()
    except Exception:
        return None


def _select_native_phone_country(page, country_label: str, phone_number: str, dial_code: str) -> bool:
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
        const form = tel?.closest?.('form') || document.querySelector('form[action*="/add-phone" i]');
        const select = form?.querySelector?.('select') || document.querySelector('form[action*="/add-phone" i] select');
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
        logger.debug("[browser-reg][phone] native select 国家选择失败: %s", exc)
        return False
    if result.get("ok"):
        logger.info(
            "[browser-reg][phone] 国家/区号已通过 select 选择: %s -> %s",
            country_label or phone_number,
            result.get("text") or result.get("value") or f"+{dial_code}",
        )
        time.sleep(0.3)
        return True
    return False


def _scroll_phone_country_options(page) -> None:
    script = r"""() => {
        const visible = (el) => {
            if (!el) return false;
            const rect = el.getBoundingClientRect();
            const style = getComputedStyle(el);
            return Boolean(rect.width && rect.height && style.visibility !== 'hidden' && style.display !== 'none');
        };
        const containers = Array.from(document.querySelectorAll('[role="listbox"], [data-radix-select-viewport], [cmdk-list], div, ul'))
            .filter((el) => visible(el) && el.scrollHeight > el.clientHeight + 8);
        for (const el of containers) {
            el.scrollTop += Math.max(220, Math.round(el.clientHeight * 0.8));
        }
        return containers.length;
    }"""
    try:
        page.evaluate(script)
    except Exception:
        pass


def _try_select_phone_country(page, country_label: str, dial_code: str, phone_number: str = "") -> bool:
    country_label = (country_label or "").strip()
    dial_code = _phone_digits(dial_code)
    dial_text = f"+{dial_code}" if dial_code else ""
    if not dial_code:
        return False
    try:
        if _select_native_phone_country(page, country_label, phone_number, dial_code):
            selected_text = _phone_country_selector_text(page)
            if not selected_text or _phone_country_text_matches_dial_code(selected_text, dial_code):
                return True
            logger.warning(
                f"[browser-reg][phone] select 选择后按钮校验失败: 期望 {dial_text}, 当前={selected_text or '未知'}"
            )

        current_text = _phone_country_selector_text(page)
        if _phone_country_text_matches_dial_code(current_text, dial_code):
            logger.info(f"[browser-reg][phone] 国家/区号当前已是 {dial_text}: {current_text}")
            return True

        current = _phone_country_selector_handle(page)
        if not current:
            current = _find_action_by_text(page, [r"\+\d{1,4}|country|国家|地区"], [r"continue|next|sign"])
        if not current or not _safe_click(current, timeout=2000):
            logger.warning(f"[browser-reg][phone] 未能打开国家/区号下拉，当前={current_text or '未知'}")
            return False

        time.sleep(0.5)
        for _ in range(8):
            option = _phone_country_option_handle(page, dial_code)
            if option and _safe_click(option, timeout=3000):
                time.sleep(0.5)
                selected_text = _phone_country_selector_text(page)
                if _phone_country_text_matches_dial_code(selected_text, dial_code):
                    logger.info(
                        f"[browser-reg][phone] 国家/区号已选择并校验: {country_label or dial_text} -> {selected_text}"
                    )
                    return True
                logger.warning(
                    f"[browser-reg][phone] 区号选择后校验失败: 期望 {dial_text}, 当前={selected_text or '未知'}"
                )
                return False
            _scroll_phone_country_options(page)
            time.sleep(0.2)
    except Exception as exc:
        logger.info(f"[browser-reg][phone] 国家/区号选择失败: {str(exc)[:120]}")
    return False


def _fill_phone_number(page, phone_input, phone_number: str, country_label: str, country_id: int) -> None:
    dial_code = _resolve_dial_code_from_phone_number(phone_number) or _dial_code_for_country(country_id, country_label)
    selected = _try_select_phone_country(page, country_label, dial_code, phone_number)
    if dial_code and not selected:
        current_text = _phone_country_selector_text(page)
        page.screenshot(path="/tmp/browser_phone_reg_country_dial_mismatch.png")
        raise RuntimeError(
            f"手机号国家区号选择失败: 期望 +{dial_code}, 当前={current_text or '未知'}; "
            "saved diagnostic screenshot to /tmp/browser_phone_reg_country_dial_mismatch.png"
        )
    value = _national_phone_number(phone_number, dial_code) if selected else phone_number
    e164_value = _e164_phone_number(phone_number, dial_code) if selected else phone_number
    phone_filled = False
    for attempt in range(4):
        current_input = _phone_input(page) or (phone_input if attempt == 0 else None)
        if _fill_handle_value(current_input, value, label="phone"):
            phone_filled = True
            break
        time.sleep(0.4)
    if not phone_filled:
        page.screenshot(path="/tmp/browser_phone_reg_phone_fill_failed.png")
        raise RuntimeError("手机号输入框无法填写，已保存 /tmp/browser_phone_reg_phone_fill_failed.png")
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
    logger.info(f"[browser-reg][phone] 手机号已填写: {_mask_tail(phone_number)}")


def _submit_visible_continue(page, label: str = "continue") -> str:
    clicked = _click_first_visible(
        page,
        [
            'button[type="submit"]',
            'button:has-text("Continue")',
            'button:has-text("Next")',
            'button:has-text("Verify")',
            'button:has-text("Create")',
            'button:has-text("Finish")',
        ],
    )
    if clicked:
        logger.info(f"[browser-reg][phone] 点击 {label}: {clicked}")
        return clicked
    try:
        page.keyboard.press("Enter")
        logger.info(f"[browser-reg][phone] {label} 未找到按钮，改用 Enter")
        return "Enter"
    except Exception:
        return ""


def _detect_phone_signup_step(page) -> str:
    url = getattr(page, "url", "") or ""
    text = _page_text(page).lower()
    if "chatgpt.com" in url and "auth.openai.com" not in url and _session_access_token_len(page) > 100:
        return "chatgpt"
    if _phone_signup_password_mismatch_reason(page):
        return "password_mismatch"
    if _phone_invalid_reason(page):
        return "phone_invalid"
    if "about-you" in url:
        return "about_you"
    if _first_visible(page, _PASSWORD_INPUT_SELECTORS):
        return "password"
    if _phone_input(page):
        return "phone_entry"
    if _first_otp_input(page):
        if "email-verification" in url and not any(k in text for k in ("phone", "sms", "手机", "短信")):
            return "otp"
        return "phone_otp"
    if "add email" in text or "add your email" in text or "添加邮箱" in text:
        return "add_email"
    if _first_visible(page, ['input[type="email"]', 'input[name="email"]']):
        return "add_email" if "phone" in text or "手机" in text else "email"
    return ""


def _wait_for_phone_step(page, expected: set[str] | None = None, timeout_s: float = 30.0) -> str:
    expected = expected or set()
    deadline = time.time() + timeout_s
    while time.time() < deadline:
        _raise_if_auth_terminal_error(
            page,
            stage="phone signup transition",
            screenshot_path="/tmp/browser_phone_reg_auth_terminal_error.png",
        )
        _raise_if_phone_invalid(
            page,
            stage="phone signup transition",
            screenshot_path="/tmp/browser_phone_reg_invalid_phone.png",
        )
        step = _detect_phone_signup_step(page)
        if step and (not expected or step in expected):
            return step
        time.sleep(0.5)
    return _detect_phone_signup_step(page)


def _submit_signup_password_dom(page, password: str) -> dict:
    """Fill and submit the signup password with native DOM events as a fallback."""
    try:
        result = page.evaluate(
            """async (password) => {
                const sleep = (ms) => new Promise((resolve) => setTimeout(resolve, ms));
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
                    el?.getAttribute?.('title') || '',
                ].join(' ').replace(/\\s+/g, ' ').trim();
                const passwordInput = Array.from(document.querySelectorAll('input[type="password"], input[name="password"]'))
                    .find(visible);
                if (!passwordInput) return { ok: false, error: 'missing-password-input' };
                passwordInput.focus();
                passwordInput.value = '';
                passwordInput.dispatchEvent(new Event('input', { bubbles: true }));
                passwordInput.value = String(password || '');
                try {
                    passwordInput.dispatchEvent(new InputEvent('beforeinput', {
                        inputType: 'insertText',
                        data: String(password || ''),
                        bubbles: true,
                    }));
                    passwordInput.dispatchEvent(new InputEvent('input', {
                        inputType: 'insertText',
                        data: String(password || ''),
                        bubbles: true,
                    }));
                } catch {
                    passwordInput.dispatchEvent(new Event('input', { bubbles: true }));
                }
                passwordInput.dispatchEvent(new Event('change', { bubbles: true }));
                await sleep(250);
                const buttons = Array.from(document.querySelectorAll('button, [role="button"]')).filter(visible);
                const submit = buttons.find((button) => String(button.type || '').toLowerCase() === 'submit')
                    || buttons.find((button) => /continue|submit|create|sign\\s*up|继续|创建|注册/i.test(textOf(button)));
                if (!submit) return { ok: false, error: 'missing-submit' };
                const disabled = Boolean(submit.disabled) || submit.getAttribute('aria-disabled') === 'true';
                if (disabled) {
                    return { ok: false, error: 'submit-disabled', buttonText: textOf(submit) };
                }
                submit.click();
                return { ok: true, clicked: true, buttonText: textOf(submit) };
            }""",
            password,
        )
        return result if isinstance(result, dict) else {"ok": False, "error": "invalid-result"}
    except Exception as exc:
        return {"ok": False, "error": str(exc)[:160]}


_AUTH_RETRY_TITLE_RE = re.compile(r"糟糕，出错了|something\s+went\s+wrong|oops", re.I)
_AUTH_RETRY_DETAIL_RE = re.compile(
    r"operation\s+timed\s+out|timed\s+out|请求超时|操作超时|failed\s+to\s+fetch|network[-\s]+error|fetch\s+failed",
    re.I,
)
_AUTH_RETRY_ROUTE_RE = re.compile(
    r"405\s+method\s+not\s+allowed|route\s+error.*405|did\s+not\s+provide\s+an?\s+[`'\"]?action",
    re.I,
)


def _auth_retry_button(page):
    """Find the auth retry action on OpenAI transient error pages."""
    selectors = [
        'button[data-dd-action-name="Try again"]',
        'button:has-text("Try again")',
        '[role="button"]:has-text("Try again")',
        'button:has-text("重试")',
        '[role="button"]:has-text("重试")',
    ]
    for selector in selectors:
        try:
            locator = page.locator(selector)
            if _is_visible_handle(locator):
                return locator
        except Exception:
            pass
        try:
            handle = page.query_selector(selector)
            if _is_visible_handle(handle):
                return handle
        except Exception:
            pass
    return _find_action_by_text(page, [r"try\s+again", r"重试"])


def _auth_retry_page_state(page, *, path_patterns: list[re.Pattern] | None = None) -> dict:
    """Classify OpenAI transient auth retry pages without treating forms as errors."""
    url = getattr(page, "url", "") or ""
    try:
        path = urlparse(url).path
    except Exception:
        path = url
    if path_patterns and not any(pattern.search(path) for pattern in path_patterns):
        return {"is_retry_page": False, "url": url}

    retry_button = _auth_retry_button(page)
    if not retry_button:
        return {"is_retry_page": False, "url": url}

    title = ""
    try:
        title = page.title() or ""
    except Exception:
        pass
    text = _page_text(page)
    haystack = "\n".join([title, text, url])
    title_matched = bool(_AUTH_RETRY_TITLE_RE.search(haystack))
    detail_matched = bool(_AUTH_RETRY_DETAIL_RE.search(haystack))
    route_error_matched = bool(_AUTH_RETRY_ROUTE_RE.search(haystack))
    max_check_attempts_blocked = "max_check_attempts" in haystack.lower()
    user_already_exists_blocked = "user_already_exists" in haystack.lower()
    email_in_use_blocked = "email_in_use" in haystack.lower()
    if not any(
        [
            title_matched,
            detail_matched,
            route_error_matched,
            max_check_attempts_blocked,
            user_already_exists_blocked,
            email_in_use_blocked,
        ]
    ):
        return {"is_retry_page": False, "url": url}

    retry_enabled = True
    try:
        retry_enabled = bool(retry_button.is_enabled())
    except Exception:
        pass
    return {
        "is_retry_page": True,
        "url": url,
        "retry_button": retry_button,
        "retry_enabled": retry_enabled,
        "title_matched": title_matched,
        "detail_matched": detail_matched,
        "route_error_matched": route_error_matched,
        "max_check_attempts_blocked": max_check_attempts_blocked,
        "user_already_exists_blocked": user_already_exists_blocked,
        "email_in_use_blocked": email_in_use_blocked,
    }


def _recover_auth_retry_page(
    page,
    *,
    stage: str,
    path_patterns: list[re.Pattern] | None = None,
    max_clicks: int = 2,
    wait_after_click_s: float = 3.0,
) -> bool:
    """Click Try again on transient OpenAI auth retry pages and let the caller resume."""
    for click_index in range(max(1, int(max_clicks or 1))):
        state = _auth_retry_page_state(page, path_patterns=path_patterns)
        if not state.get("is_retry_page"):
            return click_index > 0
        if state.get("max_check_attempts_blocked"):
            raise RuntimeError("OpenAI 认证重试页触发 max_check_attempts，停止当前认证步骤")
        if state.get("user_already_exists_blocked"):
            raise RuntimeError("OpenAI 认证重试页提示 user_already_exists，当前注册账号已存在")
        if state.get("email_in_use_blocked"):
            raise RuntimeError("OpenAI 认证重试页提示 email_in_use，当前邮箱已被占用")
        if not state.get("retry_enabled"):
            logger.warning("[browser-reg][phone] %s 检测到认证重试页，但 Try again 暂不可用", stage)
            time.sleep(1.0)
            continue

        logger.warning(
            "[browser-reg][phone] %s 检测到认证重试页，点击 Try again 恢复（第 %s/%s 次）",
            stage,
            click_index + 1,
            max_clicks,
        )
        if not _safe_click(state.get("retry_button"), timeout=4000):
            time.sleep(0.8)
            continue
        deadline = time.time() + max(0.2, float(wait_after_click_s))
        while time.time() < deadline:
            if _detect_phone_signup_step(page) or not _auth_retry_page_state(page, path_patterns=path_patterns).get("is_retry_page"):
                return True
            time.sleep(0.25)
        return True
    return False


def _phone_signup_password_page_snapshot(page) -> dict:
    """Collect password-page diagnostics without including the password value."""
    try:
        result = page.evaluate(
            """() => {
                const visible = (el) => {
                    if (!el) return false;
                    const style = window.getComputedStyle(el);
                    const rect = el.getBoundingClientRect();
                    return style.display !== 'none'
                        && style.visibility !== 'hidden'
                        && rect.width > 0
                        && rect.height > 0;
                };
                const textOf = (el) => (el?.textContent || '').replace(/\\s+/g, ' ').trim();
                const fieldErrorSelectors = [
                    '.react-aria-FieldError',
                    '[slot="errorMessage"]',
                    '[id$="-error"]',
                    '[role="alert"]',
                    '[class*="error"]',
                ];
                const fieldError = fieldErrorSelectors
                    .flatMap((selector) => Array.from(document.querySelectorAll(selector)))
                    .find((el) => visible(el) && textOf(el));
                const submit = Array.from(document.querySelectorAll('button, [role="button"]'))
                    .find((button) => visible(button)
                        && (String(button.type || '').toLowerCase() === 'submit'
                            || /continue|submit|create|sign\\s*up|继续|创建|注册/i.test(textOf(button))));
                return {
                    url: location.href,
                    title: document.title || '',
                    fieldError: fieldError ? textOf(fieldError).slice(0, 240) : '',
                    passwordInputCount: document.querySelectorAll('input[type="password"], input[name="password"]').length,
                    submitButton: submit ? {
                        text: textOf(submit).slice(0, 80),
                        disabled: Boolean(submit.disabled),
                        ariaDisabled: submit.getAttribute('aria-disabled') || '',
                    } : null,
                };
            }"""
        )
        return result if isinstance(result, dict) else {}
    except Exception:
        return {}


def _phone_signup_password_stuck_detail(page) -> str:
    """Explain why password submit did not leave the password page, when visible."""
    mismatch = _phone_signup_password_mismatch_reason(page)
    if mismatch:
        return f"手机号/密码不匹配: {mismatch}"
    terminal = _auth_terminal_error_reason(page)
    if terminal:
        return f"OpenAI 认证终止错误: {terminal}"

    snapshot = _phone_signup_password_page_snapshot(page)
    parts = [f"url={getattr(page, 'url', '')[:120]}"]
    field_error = str(snapshot.get("fieldError") or "").strip()
    if field_error:
        parts.append(f"fieldError={field_error}")
    submit = snapshot.get("submitButton") if isinstance(snapshot, dict) else None
    if isinstance(submit, dict):
        disabled = bool(submit.get("disabled")) or str(submit.get("ariaDisabled") or "").lower() == "true"
        parts.append(f"button={str(submit.get('text') or '')[:60]} disabled={disabled}")
    text = _page_text(page).lower()
    if any(marker in text for marker in ("network error", "failed to fetch", "timed out", "请求超时", "网络错误")):
        parts.append("pageText=network-error")
    return "; ".join(part for part in parts if part)


def _fill_otp_code(page, code: str, screenshot_path: str) -> None:
    """Fill an OTP after re-querying inputs, because auth pages often re-render."""
    last_error: Exception | None = None
    for _ in range(5):
        single = _first_otp_input(page)
        if single:
            try:
                try:
                    single.click(timeout=3000)
                except Exception:
                    single.focus()
                time.sleep(0.2)
                try:
                    single.fill("")
                except Exception:
                    pass
                single.fill(code)
                return
            except Exception as exc:
                last_error = exc
                time.sleep(0.4)
                continue

        try:
            digits = page.query_selector_all('input[maxlength="1"][inputmode="numeric"]') or \
                     page.query_selector_all('input[maxlength="1"]')
        except Exception as exc:
            last_error = exc
            digits = []
        if len(digits) >= 6:
            try:
                for idx, ch in enumerate(code[:6]):
                    digits[idx].click(timeout=1500)
                    time.sleep(0.05)
                    digits[idx].fill(ch)
                return
            except Exception as exc:
                last_error = exc
                time.sleep(0.4)
                continue
    page.screenshot(path=screenshot_path)
    detail = f": {last_error}" if last_error else ""
    raise RuntimeError(f"OTP 输入框未找到或不可填写{detail}")


def _click_phone_resend(page) -> bool:
    resend = _find_action_by_text(
        page,
        [
            r"resend",
            r"send\s+again",
            r"try\s+again",
            r"重新发送",
            r"重发",
            r"再次发送",
        ],
        [r"email|邮箱|back|返回"],
    )
    if resend and _safe_click(resend, timeout=3000):
        logger.info("[browser-reg][phone] 已点击手机验证码页面的重新发送")
        time.sleep(0.5)
        return True
    logger.warning("[browser-reg][phone] 未找到手机验证码页面重新发送按钮，继续轮询 HeroSMS")
    return False


def _request_next_phone_sms(page, hero, activation, reason: str) -> None:
    """Keep OpenAI resend and HeroSMS status in sync before waiting for a new SMS."""
    try:
        hero.request_additional_sms(activation)
        logger.info("[browser-reg][phone] 已向 HeroSMS 请求下一条短信: %s", reason)
    except Exception as resend_exc:
        logger.warning(f"[browser-reg][phone] HeroSMS 请求下一条短信失败: {resend_exc}")
    _click_phone_resend(page)


def _wait_for_phone_sms_code(page, hero, activation, ignored_codes: set[str] | None = None) -> str:
    """Wait for a fresh HeroSMS code and fail fast when OpenAI says no SMS was sent."""
    total_windows = max(1, int(getattr(hero, "code_timeout_windows", 1) or 1))
    last_error: Exception | None = None
    ignored_codes = {str(code).strip() for code in (ignored_codes or set()) if str(code).strip()}
    for window_index in range(1, total_windows + 1):
        send_failure = _phone_sms_send_failure_reason(page)
        if send_failure:
            raise TimeoutError(f"OpenAI 未发送手机短信: {send_failure}")
        logger.info(
            "[browser-reg][phone] 等待 HeroSMS 手机验证码: %s window=%s/%s",
            _mask_tail(getattr(activation, "phone_number", "")),
            window_index,
            total_windows,
        )
        try:
            return hero.poll_code(
                activation,
                timeout=getattr(hero, "code_wait_seconds", None),
                interval=getattr(hero, "code_poll_interval_seconds", None),
                max_rounds=getattr(hero, "code_poll_rounds", None),
                ignored_codes=ignored_codes,
            )
        except TypeError as exc:
            if "ignored_codes" not in str(exc):
                raise
            code = hero.poll_code(
                activation,
                timeout=getattr(hero, "code_wait_seconds", None),
                interval=getattr(hero, "code_poll_interval_seconds", None),
                max_rounds=getattr(hero, "code_poll_rounds", None),
            )
            if code not in ignored_codes:
                return code
            last_error = TimeoutError("HeroSMS 仍返回已拒绝的旧验证码")
        except TimeoutError as exc:
            last_error = exc
        if window_index >= total_windows:
            break
        logger.warning(
            "[browser-reg][phone] HeroSMS 本轮未收到新验证码，准备请求重发: %s",
            str(last_error)[:180],
        )
        _request_next_phone_sms(page, hero, activation, str(last_error)[:120])
    raise last_error or TimeoutError("等待 HeroSMS 验证码超时")


def _wait_after_phone_otp_submit(page, timeout_s: float = 35.0, retry_every_s: float = 5.0) -> str:
    """Wait for the phone OTP form to advance instead of judging the current frame."""
    deadline = time.time() + max(1.0, float(timeout_s))
    last_retry_at = time.time()
    while time.time() < deadline:
        _raise_if_auth_terminal_error(
            page,
            stage="after phone otp submit",
            screenshot_path="/tmp/browser_phone_reg_auth_terminal_error.png",
        )
        _raise_if_phone_invalid(
            page,
            stage="after phone otp submit",
            screenshot_path="/tmp/browser_phone_reg_invalid_phone.png",
        )
        if _has_otp_error(page):
            return "phone_otp"
        step = _detect_phone_signup_step(page)
        if step and step != "phone_otp":
            return step
        now = time.time()
        if now - last_retry_at >= retry_every_s:
            _submit_visible_continue(page, "phone OTP retry continue")
            last_retry_at = now
        time.sleep(1)
    return _detect_phone_signup_step(page) or "phone_otp"


def _store_phone_activation_result(result: dict, activation) -> None:
    result["account_identifier"] = activation.phone_number
    result["phone_number"] = activation.phone_number
    result["phone_activation_id"] = activation.activation_id
    result["phone_country_id"] = str(activation.country_id)
    result["phone_country_label"] = activation.country_label


def _return_to_phone_entry_for_replacement(page, *, timeout_s: float = 15.0):
    patterns = [
        r"change\s+(?:phone|number)",
        r"edit\s+(?:phone|number)",
        r"use\s+(?:a\s+)?different\s+(?:phone|number)",
        r"try\s+(?:a\s+)?different\s+(?:phone|number)",
        r"back",
        r"更换|修改|返回|换一个",
    ]
    deadline = time.time() + timeout_s
    while time.time() < deadline:
        phone = _phone_input(page)
        if phone:
            return phone
        action = _find_action_by_text(page, patterns, [r"email|邮箱|continue|next"])
        if action and _safe_click(action, timeout=2500):
            time.sleep(1.0)
            continue
        try:
            page.go_back(wait_until="domcontentloaded", timeout=5000)
            time.sleep(1.0)
            continue
        except Exception:
            pass
        time.sleep(0.5)
    page.screenshot(path="/tmp/browser_phone_reg_cannot_replace_number.png")
    raise RuntimeError("HeroSMS 短信超时后无法回到手机号输入页换号")


def _replace_phone_activation(page, hero, activation, result: dict):
    try:
        hero.cancel(activation)
    except Exception:
        pass
    new_activation = hero.acquire_number()
    _store_phone_activation_result(result, new_activation)
    try:
        phone_input = _return_to_phone_entry_for_replacement(page)
    except Exception as exc:
        # Some OpenAI OTP error pages do not expose a working back/change
        # control. Re-open the signup modal and submit the new number instead
        # of burning the whole free-register iteration.
        logger.warning(
            "[browser-reg][phone] 无法从验证码页回到手机号输入，重新打开注册弹窗换号: %s",
            str(exc)[:160],
        )
        _open_signup_entry(page)
        _dismiss_google_onetap(page)
        phone_input = _ensure_phone_entry(page, timeout_s=35)
    _fill_phone_number(
        page,
        phone_input,
        new_activation.phone_number,
        new_activation.country_label,
        new_activation.country_id,
    )
    _submit_visible_continue(page, "replacement phone continue")
    return new_activation


def _restart_phone_signup_with_new_activation(
    page,
    hero,
    activation,
    result: dict,
    reason: str,
    attempt: int | None = None,
    limit: int | None = None,
):
    """Restart the phone signup modal with a fresh HeroSMS number."""
    try:
        hero.cancel(activation)
    except Exception:
        pass
    new_activation = hero.acquire_number()
    _store_phone_activation_result(result, new_activation)
    retry_label = f" {attempt}/{limit}" if attempt is not None and limit is not None else ""
    logger.warning(
        "[browser-reg][phone] 当前手机号提交密码后进入登录密码页，按参考项目逻辑换号重开本轮%s: %s",
        retry_label,
        str(reason or "password_mismatch")[:180],
    )
    _open_signup_entry(page)
    _dismiss_google_onetap(page)
    phone_input = _ensure_phone_entry(page, timeout_s=35)
    _fill_phone_number(
        page,
        phone_input,
        new_activation.phone_number,
        new_activation.country_label,
        new_activation.country_id,
    )
    _submit_visible_continue(page, "replacement phone continue")
    return new_activation


def _submit_phone_signup_password_if_needed(page, password: str) -> str:
    """Submit the signup password and return the next classified phone step."""
    step = _wait_for_phone_step(
        page,
        {"password", "password_mismatch", "phone_otp", "add_email", "about_you", "chatgpt"},
        timeout_s=45,
    )
    if step != "password":
        return step
    if not _fill_first_visible_input(
        page,
        _PASSWORD_INPUT_SELECTORS,
        password,
        label="phone password",
        attempts=4,
        delay_s=0.5,
    ):
        return _detect_phone_signup_step(page)
    post_password_steps = {"phone_otp", "add_email", "about_you", "chatgpt", "password_mismatch"}
    for attempt in range(3):
        if attempt:
            _fill_first_visible_input(
                page,
                _PASSWORD_INPUT_SELECTORS,
                password,
                label="phone password",
                attempts=2,
                delay_s=0.3,
            )
        _submit_visible_continue(page, "password continue")
        next_step = _wait_for_phone_step(
            page,
            post_password_steps,
            timeout_s=15,
        )
        if next_step in post_password_steps:
            return next_step
        if next_step and next_step != "password":
            return next_step
        if "/create-account/password" in (getattr(page, "url", "") or ""):
            if _recover_auth_retry_page(
                page,
                stage="密码提交后",
                path_patterns=[re.compile(r"/create-account/password(?:[/?#]|$)", re.I)],
                max_clicks=2,
                wait_after_click_s=3.0,
            ):
                continue
            dom_result = _submit_signup_password_dom(page, password)
            if dom_result.get("ok"):
                logger.info("[browser-reg][phone] 密码页常规点击未前进，已改用 DOM 原生事件提交")
                next_step = _wait_for_phone_step(
                    page,
                    post_password_steps,
                    timeout_s=12,
                )
                if next_step in post_password_steps:
                    return next_step
                if next_step and next_step != "password":
                    return next_step
            else:
                logger.warning(
                    "[browser-reg][phone] 密码页 DOM 提交兜底未执行: %s",
                    dom_result,
                )
                if _recover_auth_retry_page(
                    page,
                    stage="密码页 DOM 兜底后",
                    path_patterns=[re.compile(r"/create-account/password(?:[/?#]|$)", re.I)],
                    max_clicks=2,
                    wait_after_click_s=3.0,
                ):
                    continue
        if "/create-account/password" not in (getattr(page, "url", "") or ""):
            return next_step
        if attempt < 2:
            logger.warning(
                "[browser-reg][phone] 密码提交后仍在注册密码页，重试继续按钮确认；诊断: %s",
                _phone_signup_password_stuck_detail(page),
            )
            time.sleep(1.0)
    return "password"


def _submit_email_otp_if_needed(page, email: str, mail_provider) -> None:
    step = _detect_phone_signup_step(page)
    if step != "add_email":
        return
    if not email:
        raise RuntimeError("手机号注册进入添加邮箱页，但未配置邮箱服务")
    email_input = _first_visible(page, ['input[type="email"]', 'input[name="email"]'])
    if not email_input:
        page.screenshot(path="/tmp/browser_phone_reg_no_add_email_input.png")
        raise RuntimeError("添加邮箱页未找到邮箱输入框")
    logger.info(f"[browser-reg][phone] 添加邮箱: {_mask_email(email)}")
    _fill_email_input(email_input, email)
    _submit_visible_continue(page, "add-email continue")
    otp_sent_at = time.time()
    step = _wait_for_phone_step(page, {"otp", "phone_otp", "about_you", "chatgpt"}, timeout_s=30)
    if step in ("about_you", "chatgpt"):
        return
    otp_timeout = max(30, int(os.getenv("OTP_TIMEOUT", "180") or "180"))
    code = mail_provider.wait_for_otp(email, timeout=otp_timeout, issued_after=otp_sent_at)
    logger.info("[browser-reg][phone] 收到添加邮箱 OTP")
    _fill_otp_code(page, code, "/tmp/browser_phone_reg_email_otp_fail.png")
    _submit_visible_continue(page, "email OTP continue")
    after = _wait_after_otp_submit(page, timeout_s=35, retry_every_s=5)
    if after == "rejected":
        page.screenshot(path="/tmp/browser_phone_reg_email_otp_rejected.png")
        raise RuntimeError("OpenAI 拒绝添加邮箱 OTP")


_ABOUT_YOU_NON_FILLABLE_INPUT_TYPES = {
    "hidden",
    "submit",
    "button",
    "checkbox",
    "radio",
    "password",
    "file",
    "image",
    "reset",
    "range",
    "color",
}


def _about_you_input_blob(meta: dict) -> str:
    return " ".join(
        str(meta.get(k, ""))
        for k in ("type", "name", "placeholder", "ariaLabel", "label")
    ).lower()


def _is_fillable_about_you_input(meta: dict) -> bool:
    input_type = str(meta.get("type") or "text").strip().lower()
    if input_type in _ABOUT_YOU_NON_FILLABLE_INPUT_TYPES:
        return False
    if meta.get("disabled") or meta.get("readOnly"):
        return False
    return bool(meta.get("visible"))


def _is_about_you_age_input(meta: dict) -> bool:
    blob = _about_you_input_blob(meta)
    return any(k in blob for k in ("age", "old"))


def _pick_about_you_input_meta(inputs: list[dict]) -> tuple[dict | None, dict | None]:
    fillable = [m for m in inputs if _is_fillable_about_you_input(m)]
    if not fillable:
        return None, None
    birthday_meta = next(
        (
            m for m in fillable
            if m.get("type") == "date"
            or any(k in _about_you_input_blob(m) for k in ("birth", "birthday", "dob"))
        ),
        None,
    )
    name_meta = next(
        (
            m for m in fillable
            if m is not birthday_meta
            and any(k in _about_you_input_blob(m) for k in ("name", "first", "last", "full"))
        ),
        None,
    )
    age_meta = next((m for m in fillable if m is not name_meta and _is_about_you_age_input(m)), None)
    if name_meta and age_meta and not birthday_meta:
        return name_meta, age_meta
    if not name_meta and len(fillable) >= 2:
        name_meta = fillable[0]
        birthday_meta = birthday_meta or fillable[1]
    return name_meta, birthday_meta


def _fill_about_you_fields_by_meta(
    page,
    payload: dict,
    name_meta: dict,
    birthday_meta: dict,
) -> bool:
    """Fill current about-you inputs from metadata without reusing stale handles."""
    age_mode = _is_about_you_age_input(birthday_meta)
    birthday_value = (
        str(payload["age"])
        if age_mode
        else (
            f"{payload['year']}-01-15"
            if birthday_meta.get("type") == "date"
            else f"01/15/{payload['year']}"
        )
    )
    try:
        result = page.evaluate(
            r"""({ payload, nameMeta, birthdayMeta, birthdayValue }) => {
                const nonFillableTypes = new Set([
                    'hidden', 'submit', 'button', 'checkbox', 'radio', 'password',
                    'file', 'image', 'reset', 'range', 'color'
                ]);
                const norm = (value) => String(value || '').replace(/\s+/g, ' ').trim().toLowerCase();
                const visible = (el) => {
                    if (!el) return false;
                    const rect = el.getBoundingClientRect();
                    const style = getComputedStyle(el);
                    return Boolean(rect.width && rect.height && style.visibility !== 'hidden' && style.display !== 'none');
                };
                const fillable = (el) => {
                    const type = norm(el.type || 'text');
                    return visible(el) && !nonFillableTypes.has(type) && !el.disabled && !el.readOnly;
                };
                const textOf = (el) => norm([
                    el.type || '',
                    el.name || '',
                    el.placeholder || '',
                    el.getAttribute('aria-label') || '',
                    (el.labels && el.labels[0] && el.labels[0].innerText) || '',
                ].join(' '));
                const score = (item, meta, patterns) => {
                    const el = item.el;
                    if (!fillable(el)) return -1;
                    const blob = textOf(el);
                    let value = 0;
                    if (meta?.name && norm(el.name) === norm(meta.name)) value += 8;
                    if (meta?.type && norm(el.type || 'text') === norm(meta.type)) value += 3;
                    if (meta?.placeholder && norm(el.placeholder) === norm(meta.placeholder)) value += 3;
                    if (meta?.ariaLabel && norm(el.getAttribute('aria-label')) === norm(meta.ariaLabel)) value += 3;
                    if (Number.isInteger(meta?.idx) && item.idx === meta.idx) value += 1;
                    if (patterns.some((pattern) => pattern.test(blob))) value += 5;
                    return value;
                };
                const findInput = (meta, patterns) => {
                    const ranked = Array.from(document.querySelectorAll('input'))
                        .map((el, idx) => ({ el, idx, score: score({ el, idx }, meta, patterns) }))
                        .filter((item) => item.score > 0)
                        .sort((left, right) => right.score - left.score);
                    return ranked[0]?.el || null;
                };
                const fillInput = (el, value) => {
                    el.focus();
                    const text = String(value);
                    el.value = text;
                    try {
                        el.dispatchEvent(new InputEvent('input', {
                            inputType: 'insertText',
                            data: text,
                            bubbles: true,
                        }));
                    } catch {
                        el.dispatchEvent(new Event('input', { bubbles: true }));
                    }
                    el.dispatchEvent(new Event('change', { bubbles: true }));
                    el.blur();
                };

                const birthdayBlob = norm([
                    birthdayMeta?.type || '',
                    birthdayMeta?.name || '',
                    birthdayMeta?.placeholder || '',
                    birthdayMeta?.ariaLabel || '',
                    birthdayMeta?.label || '',
                ].join(' '));
                const nameInput = findInput(nameMeta, [/name|first|last|full|given|family|姓名|全名/i]);
                const birthdayInput = findInput(
                    birthdayMeta,
                    /age|old|年龄/i.test(birthdayBlob)
                        ? [/age|old|年龄/i]
                        : [/birth|birthday|dob|出生|生日|mm\s*\/\s*dd\s*\/\s*yyyy/i]
                );
                if (!nameInput || !birthdayInput) {
                    return { ok: false, error: 'missing-current-input' };
                }
                fillInput(nameInput, payload.fullName);
                fillInput(birthdayInput, birthdayValue);
                return {
                    ok: true,
                    mode: /age|old|年龄/i.test(textOf(birthdayInput)) ? 'age' : 'birthday',
                };
            }""",
            {
                "payload": payload,
                "nameMeta": name_meta,
                "birthdayMeta": birthday_meta,
                "birthdayValue": birthday_value,
            },
        )
    except Exception as exc:
        logger.info(f"[browser-reg] about-you DOM 兜底填写失败，准备保守跳过: {str(exc)[:120]}")
        return False
    if isinstance(result, dict) and result.get("ok"):
        logger.info(f"[browser-reg] about-you DOM 兜底已填写: {result.get('mode') or 'unknown'}")
        return True
    logger.warning(f"[browser-reg] about-you DOM 兜底未完成: {result}")
    return False


def _about_you_profile_payload(first_name: str, last_name: str) -> dict:
    import datetime as _dt
    age = random.randint(26, 40)
    year = _dt.datetime.now().year - age
    return {
        "firstName": first_name,
        "lastName": last_name,
        "fullName": f"{first_name} {last_name}",
        "age": age,
        "year": year,
        "month": 1,
        "day": 15,
    }


def _fill_about_you_with_reference_dom(page, payload: dict) -> bool:
    """Fill about-you using the same DOM modes as extension 7.3 Step 5."""
    try:
        result = page.evaluate(r"""async (payload) => {
            const sleep = (ms) => new Promise(resolve => setTimeout(resolve, ms));
            const visible = (el) => {
                if (!el) return false;
                const r = el.getBoundingClientRect();
                const cs = getComputedStyle(el);
                return Boolean(r.width && r.height && cs.visibility !== 'hidden' && cs.display !== 'none');
            };
            const norm = (value) => String(value || '').replace(/\s+/g, ' ').trim().toLowerCase();
            const fillInput = (el, value) => {
                el.focus();
                const text = String(value);
                if ('value' in el) el.value = text;
                else el.textContent = text;
                try {
                    el.dispatchEvent(new InputEvent('input', {
                        inputType: 'insertText',
                        data: text,
                        bubbles: true,
                    }));
                } catch {
                    el.dispatchEvent(new Event('input', { bubbles: true }));
                }
                el.dispatchEvent(new Event('change', { bubbles: true }));
                el.blur();
            };
            const findInputByText = (patterns) => Array.from(document.querySelectorAll('input')).find((el) => {
                if (!visible(el)) return false;
                const label = el.labels && el.labels[0] ? el.labels[0].innerText : '';
                const blob = norm([
                    el.name || '',
                    el.placeholder || '',
                    el.getAttribute('aria-label') || '',
                    label || '',
                ].join(' '));
                return patterns.some((pattern) => pattern.test(blob));
            }) || null;
            const findNameInput = () => {
                const direct = document.querySelector('input[name="name"], input[autocomplete="name"]');
                return direct && visible(direct) ? direct : findInputByText([/full\s*name|name|全名|姓名/]);
            };
            const findAgeInput = () => {
                const direct = document.querySelector('input[name="age"]');
                return direct && visible(direct) ? direct : findInputByText([/\bage\b|how old|年龄/]);
            };
            const findNativeBirthdayInput = () => Array.from(document.querySelectorAll('input')).find((el) => {
                if (!visible(el) || String(el.type || '').toLowerCase() === 'hidden') return false;
                const label = el.labels && el.labels[0] ? el.labels[0].innerText : '';
                const blob = norm([
                    el.type || '',
                    el.name || '',
                    el.placeholder || '',
                    el.getAttribute('aria-label') || '',
                    label || '',
                ].join(' '));
                return /birth|birthday|dob|出生|生日|mm\s*\/\s*dd\s*\/\s*yyyy/.test(blob);
            }) || null;
            const findReactSelect = (labels) => {
                const wanted = labels.map(norm);
                for (const root of document.querySelectorAll('.react-aria-Select')) {
                    const labelEl = Array.from(root.querySelectorAll('span')).find((el) => wanted.includes(norm(el.textContent)));
                    if (!labelEl) continue;
                    const item = root.closest('[class*="selectItem"], ._selectItem_ppsls_113') || root.parentElement;
                    return {
                        nativeSelect: item?.querySelector('[data-testid="hidden-select-container"] select') || null,
                        button: root.querySelector('button[aria-haspopup="listbox"]') || null,
                    };
                }
                return null;
            };
            const setNativeSelect = (select, value) => {
                if (!select) return false;
                const desired = String(value);
                const option = Array.from(select.options || []).find((item) => item.value === desired);
                if (!option) return false;
                select.value = desired;
                option.selected = true;
                select.dispatchEvent(new Event('input', { bubbles: true }));
                select.dispatchEvent(new Event('change', { bubbles: true }));
                return true;
            };
            const setSpinButton = async (el, value) => {
                el.focus();
                document.execCommand('selectAll', false, null);
                const text = String(value);
                for (const char of text) {
                    el.dispatchEvent(new KeyboardEvent('keydown', { key: char, bubbles: true }));
                    el.dispatchEvent(new KeyboardEvent('keypress', { key: char, bubbles: true }));
                    try {
                        el.dispatchEvent(new InputEvent('beforeinput', { inputType: 'insertText', data: char, bubbles: true }));
                        el.dispatchEvent(new InputEvent('input', { inputType: 'insertText', data: char, bubbles: true }));
                    } catch {
                        el.dispatchEvent(new Event('input', { bubbles: true }));
                    }
                    await sleep(40);
                }
                el.dispatchEvent(new Event('change', { bubbles: true }));
                el.blur();
            };

            let nameInput = null;
            let ageInput = null;
            let birthdayInput = null;
            let hiddenBirthday = null;
            let yearSpinner = null;
            let monthSpinner = null;
            let daySpinner = null;
            let yearSelect = null;
            let monthSelect = null;
            let daySelect = null;
            for (let i = 0; i < 100; i++) {
                nameInput = findNameInput();
                ageInput = findAgeInput();
                birthdayInput = findNativeBirthdayInput();
                hiddenBirthday = document.querySelector('input[name="birthday"]');
                yearSpinner = document.querySelector('[role="spinbutton"][data-type="year"]');
                monthSpinner = document.querySelector('[role="spinbutton"][data-type="month"]');
                daySpinner = document.querySelector('[role="spinbutton"][data-type="day"]');
                yearSelect = findReactSelect(['年', 'year']);
                monthSelect = findReactSelect(['月', 'month']);
                daySelect = findReactSelect(['天', 'day']);
                const hasSpinners = yearSpinner && monthSpinner && daySpinner && visible(yearSpinner) && visible(monthSpinner) && visible(daySpinner);
                const hasSelects = yearSelect?.button && monthSelect?.button && daySelect?.button
                    && visible(yearSelect.button) && visible(monthSelect.button) && visible(daySelect.button);
                const hasAge = ageInput && visible(ageInput);
                if (nameInput && visible(nameInput) && (hasAge || birthdayInput || hiddenBirthday || hasSpinners || hasSelects)) break;
                await sleep(100);
            }
            if (!nameInput || !visible(nameInput)) return { ok: false, error: 'missing-name' };

            fillInput(nameInput, payload.fullName);
            await sleep(250);
            if (ageInput && visible(ageInput)) {
                fillInput(ageInput, payload.age);
            } else {
                const year = String(payload.year);
                const month = String(payload.month).padStart(2, '0');
                const day = String(payload.day).padStart(2, '0');
                const desiredDate = `${year}-${month}-${day}`;
                let filledBirthday = false;
                if (yearSelect?.nativeSelect && monthSelect?.nativeSelect && daySelect?.nativeSelect) {
                    filledBirthday = setNativeSelect(yearSelect.nativeSelect, Number(year))
                        && setNativeSelect(monthSelect.nativeSelect, Number(month))
                        && setNativeSelect(daySelect.nativeSelect, Number(day));
                }
                if (yearSpinner && monthSpinner && daySpinner && visible(yearSpinner) && visible(monthSpinner) && visible(daySpinner)) {
                    await setSpinButton(yearSpinner, year);
                    await setSpinButton(monthSpinner, month);
                    await setSpinButton(daySpinner, day);
                    filledBirthday = true;
                }
                if (birthdayInput && visible(birthdayInput)) {
                    fillInput(birthdayInput, String(birthdayInput.type || '').toLowerCase() === 'date' ? desiredDate : `${month}/${day}/${year}`);
                    filledBirthday = true;
                }
                if (hiddenBirthday) {
                    hiddenBirthday.value = desiredDate;
                    hiddenBirthday.dispatchEvent(new Event('input', { bubbles: true }));
                    hiddenBirthday.dispatchEvent(new Event('change', { bubbles: true }));
                    filledBirthday = true;
                }
                if (!filledBirthday) return { ok: false, error: 'missing-age-or-birthday' };
            }

            const consent = Array.from(document.querySelectorAll('input[type="checkbox"], [role="checkbox"]')).find((el) => {
                const label = el.closest('label');
                const blob = norm([label?.textContent || '', el.getAttribute('aria-label') || '', el.getAttribute('name') || ''].join(' '));
                return /agree|同意/.test(blob);
            });
            if (consent && consent.checked !== true && consent.getAttribute('aria-checked') !== 'true') {
                (consent.closest('label') || consent).click();
                await sleep(250);
            }

            const buttons = Array.from(document.querySelectorAll('button'));
            const submit = buttons.find((button) => visible(button) && button.type === 'submit')
                || buttons.find((button) => visible(button) && /finish creating account|finish|create|continue|done|agree|完成|创建|继续/i.test(button.textContent || ''));
            if (!submit) return { ok: false, error: 'missing-submit' };
            submit.click();
            return { ok: true, mode: ageInput && visible(ageInput) ? 'age' : 'birthday' };
        }""", payload)
    except Exception as exc:
        logger.info(f"[browser-reg][phone] about-you DOM helper 不可用，改用 Python 兜底: {str(exc)[:120]}")
        return False
    if isinstance(result, dict) and result.get("ok"):
        logger.info(f"[browser-reg][phone] about-you 已按 7.3 DOM 模式填写并提交: {result.get('mode') or 'unknown'}")
        return True
    logger.warning(f"[browser-reg][phone] about-you DOM helper 未完成: {result}")
    return False


def _fill_about_you_if_present(page, first_name: str, last_name: str) -> None:
    for _ in range(20):
        step = _detect_phone_signup_step(page)
        if step == "chatgpt":
            return
        if step == "about_you" or "about-you" in (getattr(page, "url", "") or ""):
            break
        time.sleep(1)
    payload = _about_you_profile_payload(first_name, last_name)
    if _fill_about_you_with_reference_dom(page, payload):
        return
    name_meta = None
    birthday_meta = None
    inputs = []
    for attempt in range(30):
        try:
            inputs = page.evaluate('''() => Array.from(document.querySelectorAll('input')).map((el, idx) => {
                const r = el.getBoundingClientRect();
                const cs = getComputedStyle(el);
                return {
                    idx,
                    type: (el.type || '').toLowerCase(),
                    name: el.name || '',
                    placeholder: el.placeholder || '',
                    ariaLabel: el.getAttribute('aria-label') || '',
                    label: (el.labels && el.labels[0] && el.labels[0].innerText) || '',
                    disabled: Boolean(el.disabled),
                    readOnly: Boolean(el.readOnly),
                    visible: (r.width > 0 && r.height > 0 && cs.visibility !== 'hidden' && cs.display !== 'none')
                };
            })''') or []
        except Exception:
            inputs = []
        name_meta, birthday_meta = _pick_about_you_input_meta(inputs)
        if name_meta and birthday_meta:
            break
        if _detect_phone_signup_step(page) == "chatgpt":
            return
        if attempt == 5:
            logger.info("[browser-reg][phone] 等待 about-you 输入框加载")
        time.sleep(1)
    if not name_meta or not birthday_meta:
        try:
            page.screenshot(path="/tmp/browser_phone_reg_about_you_missing_inputs.png")
        except Exception:
            pass
        logger.warning("[browser-reg][phone] 未找到 about-you 姓名/年龄或生日输入框")
        return
    full_name = payload["fullName"]
    age = payload["age"]
    year = payload["year"]
    age_mode = _is_about_you_age_input(birthday_meta)
    birthday_str = str(age) if age_mode else (f"{year}-01-15" if birthday_meta.get("type") == "date" else f"01/15/{year}")
    logger.info(f"[browser-reg][phone] 填资料: {full_name} / {birthday_str}")
    if _fill_about_you_fields_by_meta(page, payload, name_meta, birthday_meta):
        _submit_visible_continue(page, "about-you continue")
        return
    try:
        page.screenshot(path="/tmp/browser_phone_reg_about_you_dom_fill_failed.png")
    except Exception:
        pass
    raise RuntimeError(
        "手机号注册 about-you DOM 填写失败，已停止旧句柄兜底，"
        "避免误填 file/stale input；saved diagnostic screenshot to "
        "/tmp/browser_phone_reg_about_you_dom_fill_failed.png"
    )


def _is_signup_profile_page_url(url: str) -> bool:
    try:
        parsed = urlparse(url or "")
    except Exception:
        return False
    host = (parsed.hostname or "").lower()
    if host not in ("auth.openai.com", "auth0.openai.com", "accounts.openai.com"):
        return False
    return bool(re.search(r"/(?:create-account/profile|about-you)(?:[/?#]|$)", parsed.path or "", re.I))


def _wait_chatgpt_and_collect(ctx, page, result: dict, first_name: str = "", last_name: str = "") -> None:
    logger.info("[browser-reg][phone] 等待跳转回 chatgpt.com ...")
    arrived = False
    last_url = ""
    profile_refill_attempts = 0
    saw_chatgpt_without_session = False
    for i in range(120):
        time.sleep(1)
        cur = page.url
        if cur != last_url:
            logger.info(f"[browser-reg][phone] URL@{i}s: {cur[:120]}")
            last_url = cur
        _raise_if_auth_terminal_error(
            page,
            stage="phone signup final redirect",
            screenshot_path="/tmp/browser_phone_reg_auth_terminal_error.png",
        )
        _raise_if_phone_invalid(
            page,
            stage="phone signup final redirect",
            screenshot_path="/tmp/browser_phone_reg_invalid_phone.png",
        )
        if "chatgpt.com" in cur and "auth.openai.com" not in cur:
            token_len = _session_access_token_len(page)
            if token_len > 100:
                arrived = True
                break
            saw_chatgpt_without_session = True
        if first_name and last_name and _is_signup_profile_page_url(cur) and profile_refill_attempts < 3:
            profile_refill_attempts += 1
            logger.info("[browser-reg][phone] 后续流程落到资料页，按 7.3 逻辑补填 profile")
            _fill_about_you_if_present(page, first_name, last_name)
            continue
        if "auth.openai.com" in cur and i % 10 == 5:
            _submit_visible_continue(page, "intermediate continue")
    if not arrived:
        page.screenshot(path="/tmp/browser_phone_reg_no_chatgpt.png")
        if saw_chatgpt_without_session:
            raise RuntimeError(
                f"手机号注册已到 chatgpt.com 但 session accessToken 未生成，当前: {page.url[:120]}"
            )
        raise RuntimeError(f"手机号注册未跳转回 chatgpt.com，当前: {page.url[:120]}")

    time.sleep(3)
    session_info = page.evaluate('''async () => {
        const r = await fetch("/api/auth/session", {credentials: "include"});
        return await r.json();
    }''')
    if isinstance(session_info, dict):
        result["access_token"] = session_info.get("accessToken", "")
        result["id_token"] = session_info.get("idToken", "") or ""
    all_cookies = ctx.cookies()
    chatgpt_cookies = [c for c in all_cookies if "chatgpt.com" in c.get("domain", "")]
    for cookie in chatgpt_cookies:
        name = cookie["name"]
        if name == "__Secure-next-auth.session-token":
            result["session_token"] = cookie["value"]
        if name in ("oai-did", "oai-device-id"):
            result["device_id"] = cookie["value"]
        if name == "__Host-next-auth.csrf-token":
            result["csrf_token"] = cookie["value"].split("|")[0] if "|" in cookie["value"] else cookie["value"]
        if name == "oai-client-auth-session" and not result.get("workspace_id"):
            result["workspace_id"] = _workspace_id_from_client_auth_session_cookie(cookie.get("value", ""))
    result["cookie_header"] = "; ".join(f"{c['name']}={c['value']}" for c in chatgpt_cookies)
    if not result["access_token"] or not result["session_token"]:
        page.screenshot(path="/tmp/browser_phone_reg_missing_token.png")
        raise RuntimeError(
            f"手机号注册缺少凭证: access_token={bool(result['access_token'])} "
            f"session_token={bool(result['session_token'])}"
        )


def browser_register_phone(cfg, mail_provider) -> dict:
    """Phone-first ChatGPT registration path, isolated from the email flow."""
    from camoufox.sync_api import Camoufox
    from browserforge.fingerprints import Screen
    from herosms_provider import HeroSmsProvider

    bind_email = bool(getattr(getattr(cfg, "signup", None), "bind_email_after_phone", True))
    hero = HeroSmsProvider(getattr(cfg, "phone_sms", None), http_proxy=getattr(cfg, "proxy", "") or "")
    if hero.manual_phone_number:
        raise RuntimeError("当前 Camoufox 手机号注册分支需要 HeroSMS 自动获取号码；请清空“注册手机号”手动值。")
    activation = hero.acquire_number()

    if bind_email:
        logger.info("[browser-reg][phone] HeroSMS 已拿号，创建 Hotmail/Outlook 绑定邮箱用于邮箱 OTP")
    else:
        logger.info("[browser-reg][phone] 配置为不绑定邮箱，使用 phone.local 占位身份")
    email = mail_provider.create_mailbox() if bind_email else ""
    persona = getattr(mail_provider, "last_persona", None)
    if persona is not None:
        first_name = persona.first
        last_name = persona.last
    else:
        first_name, last_name = _gen_name()
    password = _registration_password(cfg, email or "phoneuser", persona)

    result_email = email or f"phone-{_phone_digits(activation.phone_number)}@phone.local"
    result = {
        "email": result_email,
        "password": password,
        "session_token": "",
        "access_token": "",
        "device_id": "",
        "csrf_token": "",
        "id_token": "",
        "refresh_token": "",
        "cookie_header": "",
        "workspace_id": "",
        "signup_method": "phone",
        "account_identifier_type": "phone",
        "account_identifier": activation.phone_number,
        "bound_email": email,
        "phone_number": activation.phone_number,
        "phone_activation_id": activation.activation_id,
        "phone_country_id": str(activation.country_id),
        "phone_country_label": activation.country_label,
    }
    _store_phone_activation_result(result, activation)

    cf_proxy = _parse_proxy(getattr(cfg, "proxy", "") or "")
    has_display = bool(os.environ.get("DISPLAY") or os.environ.get("WAYLAND_DISPLAY"))
    tmp_profile = tempfile.mkdtemp(prefix="chatgpt_phone_reg_")
    trace = BrowserNetworkTrace("browser-phone")
    logger.info(f"[browser-reg][phone] 临时 profile: {tmp_profile}")
    try:
        with Camoufox(
            headless=not has_display,
            humanize=True,
            persistent_context=True,
            user_data_dir=tmp_profile,
            os="windows",
            screen=Screen(max_width=1920, max_height=1080),
            proxy=cf_proxy,
            geoip=_camoufox_geoip_enabled(cf_proxy),
            locale="en-US",
        ) as ctx:
            trace.attach(ctx)
            page = ctx.pages[0] if ctx.pages else ctx.new_page()
            _open_signup_entry(page)
            _dismiss_google_onetap(page)
            phone_input = _ensure_phone_entry(page, timeout_s=35)
            _fill_phone_number(page, phone_input, activation.phone_number, activation.country_label, activation.country_id)
            _submit_visible_continue(page, "phone continue")

            step = ""
            phone_replacements = 0
            used_sms_codes: set[str] = set()
            while True:
                step = _submit_phone_signup_password_if_needed(page, password)
                if step == "password_mismatch":
                    if phone_replacements >= hero.replacement_limit:
                        page.screenshot(path="/tmp/browser_phone_reg_password_mismatch.png")
                        raise RuntimeError(
                            "手机号注册提交密码后仍进入登录密码页，"
                            f"已换号 {phone_replacements}/{hero.replacement_limit} 次"
                        )
                    phone_replacements += 1
                    activation = _restart_phone_signup_with_new_activation(
                        page,
                        hero,
                        activation,
                        result,
                        _phone_signup_password_mismatch_reason(page),
                        phone_replacements,
                        hero.replacement_limit,
                    )
                    used_sms_codes.clear()
                    continue

                if step == "password":
                    page.screenshot(path="/tmp/browser_phone_reg_password_stuck.png")
                    detail = _phone_signup_password_stuck_detail(page)
                    raise RuntimeError(
                        f"手机号注册提交密码后仍停留密码页，当前: {page.url[:120]}；诊断: {detail}"
                    )

                if step != "phone_otp":
                    break

                logger.info("[browser-reg][phone] 等待 HeroSMS 手机验证码 ...")
                sms_submit_attempt = 0
                replaced_for_sms_timeout = False
                while step == "phone_otp":
                    try:
                        code = _wait_for_phone_sms_code(page, hero, activation, ignored_codes=used_sms_codes)
                    except TimeoutError as exc:
                        if phone_replacements >= hero.replacement_limit:
                            page.screenshot(path="/tmp/browser_phone_reg_sms_timeout.png")
                            raise RuntimeError(
                                f"HeroSMS 连续 {phone_replacements} 次换号后仍未收到手机验证码: {exc}"
                            ) from exc
                        phone_replacements += 1
                        logger.warning(
                            "[browser-reg][phone] 当前号码未收到验证码，开始换号 %s/%s: %s",
                            phone_replacements,
                            hero.replacement_limit,
                            str(exc)[:180],
                        )
                        activation = _replace_phone_activation(page, hero, activation, result)
                        used_sms_codes.clear()
                        replaced_for_sms_timeout = True
                        break
                    sms_submit_attempt += 1
                    used_sms_codes.add(code)
                    logger.info("[browser-reg][phone] 收到手机验证码，开始填写")
                    _fill_otp_code(page, code, "/tmp/browser_phone_reg_sms_otp_fail.png")
                    _submit_visible_continue(page, "phone OTP continue")
                    next_step = _wait_after_phone_otp_submit(page, timeout_s=35, retry_every_s=5)
                    if next_step != "phone_otp" and not _has_otp_error(page):
                        hero.finish(activation)
                        step = next_step
                        break
                    if sms_submit_attempt >= hero.resend_attempts:
                        raise RuntimeError("手机验证码连续提交后仍停留在验证码页")
                    logger.warning("[browser-reg][phone] 手机验证码未通过或页面未前进，尝试请求下一条短信")
                    _request_next_phone_sms(page, hero, activation, "phone otp rejected")
                if replaced_for_sms_timeout:
                    continue
                break

            _submit_email_otp_if_needed(page, email, mail_provider)
            _fill_about_you_if_present(page, first_name, last_name)
            _wait_chatgpt_and_collect(ctx, page, result, first_name, last_name)
    except Exception:
        try:
            hero.cancel(activation)
        except Exception:
            pass
        raise
    finally:
        trace.close()
        try:
            shutil.rmtree(tmp_profile, ignore_errors=True)
        except Exception:
            pass

    return result


def browser_register(cfg, mail_provider) -> dict:
    """
    用真实浏览器走注册流程。
    cfg: Config 实例（需要 proxy 字段）
    mail_provider: MailProvider 实例（调 create_mailbox + wait_for_otp）
    返回 dict：与 AuthResult.to_dict() 格式兼容
    """
    from camoufox.sync_api import Camoufox
    from browserforge.fingerprints import Screen

    if _signup_method(cfg) == "phone":
        return browser_register_phone(cfg, mail_provider)

    email = mail_provider.create_mailbox()
    # 优先复用 mail_provider 算法生成的同源 persona（邮箱前缀与 first/last 一致 + 密码=local 倒序）
    persona = getattr(mail_provider, "last_persona", None)
    if persona is not None:
        first_name = persona.first
        last_name = persona.last
        logger.info(f"[browser-reg] 使用 mail_provider 同源 persona")
    else:
        first_name, last_name = _gen_name()
    password = _registration_password(cfg, email, persona)
    bmonth, bday, byear = _gen_birthday()
    logger.info(f"[browser-reg] 创建账号: {_mask_email(email)}")
    logger.info(f"[browser-reg] 已生成注册密码与姓名: {first_name} {last_name}")

    cf_proxy = _parse_proxy(cfg.proxy)
    has_display = bool(os.environ.get("DISPLAY") or os.environ.get("WAYLAND_DISPLAY"))

    tmp_profile = tempfile.mkdtemp(prefix="chatgpt_reg_")
    logger.info(f"[browser-reg] 临时 profile: {tmp_profile}")

    result = {
        "email": email,
        "password": password,
        "session_token": "",
        "access_token": "",
        "device_id": "",
        "csrf_token": "",
        "id_token": "",
        "refresh_token": "",
        "cookie_header": "",
        "workspace_id": "",
    }

    try:
        with Camoufox(
            headless=not has_display,
            humanize=True,
            persistent_context=True,
            user_data_dir=tmp_profile,
            os="windows",
            screen=Screen(max_width=1920, max_height=1080),
            proxy=cf_proxy,
            geoip=_camoufox_geoip_enabled(cf_proxy),
            locale="en-US",
        ) as ctx:
            page = ctx.pages[0] if ctx.pages else ctx.new_page()

            # [1] 打开 ChatGPT 首页，点 "Sign up for free"
            logger.info("[browser-reg] 打开 ChatGPT 首页 ...")
            _goto_with_transient_retry(
                page,
                "https://chatgpt.com/",
                wait_until="domcontentloaded",
                timeout=60000,
                attempts=3,
                label="ChatGPT 首页",
            )
            _raise_if_blocking_challenge(
                page,
                stage="opening ChatGPT home",
                screenshot_path="/tmp/browser_reg_cloudflare_challenge.png",
            )
            # 等 React 渲染完成 + Sign up 按钮可交互
            try:
                page.wait_for_selector('button[data-testid="signup-button"], a[data-testid="signup-button"]',
                                       state='visible', timeout=20000)
            except Exception:
                _raise_if_blocking_challenge(
                    page,
                    stage="waiting for signup button",
                    screenshot_path="/tmp/browser_reg_cloudflare_challenge.png",
                )
                pass
            time.sleep(3)

            # 点击 Sign up 按钮 — 找右上角的 "Sign up for free"
            clicked_signup = False
            for sel in ['a[data-testid="signup-button"]',
                        'button[data-testid="signup-button"]',
                        'button:has-text("Sign up for free")',
                        'a:has-text("Sign up for free")',
                        'button:has-text("Sign up")',
                        'a:has-text("Sign up")']:
                try:
                    btns = page.query_selector_all(sel)
                except Exception:
                    continue
                for btn in btns:
                    try:
                        if not btn.is_visible():
                            continue
                        text = btn.inner_text().lower()
                        if "sign up" not in text:
                            continue
                        if not _safe_click(btn):
                            continue
                        clicked_signup = True
                        logger.info(f"[browser-reg] 点击 Sign up ({sel}): {text[:40]}")
                        break
                    except Exception as e_click:
                        if "attached to the DOM" in str(e_click) or "detached" in str(e_click).lower():
                            continue
                        logger.warning(f"[browser-reg] click 异常: {e_click}")
                if clicked_signup:
                    break
            if not clicked_signup:
                page.screenshot(path="/tmp/browser_reg_no_signup.png")
                raise RuntimeError(f"未找到 Sign up 按钮, URL={page.url[:120]}")

            # 等待跳转到 auth.openai.com 或 modal 加载（含重试点击）
            pre_url = page.url
            for i in range(20):
                time.sleep(1)
                if "auth.openai.com" in page.url or page.query_selector('input[type="email"]'):
                    break
                # 如果 5s 后还没变化，重试点击 Sign up
                if i == 5 and page.url == pre_url:
                    logger.info("[browser-reg] Sign up 点击未生效，重试")
                    try:
                        btn = page.query_selector('button[data-testid="signup-button"], a[data-testid="signup-button"]')
                        if btn:
                            _safe_click(btn, timeout=3000)
                    except Exception:
                        pass
            logger.info(f"[browser-reg] 当前 URL: {page.url[:120]}")
            page.screenshot(path="/tmp/browser_reg_before_email.png")
            _raise_if_blocking_challenge(
                page,
                stage="before email form",
                screenshot_path="/tmp/browser_reg_cloudflare_challenge.png",
            )

            # [2a] 新版 OpenAI（2026-05 起）: 点 Sign up 后不跳 auth.openai.com，
            # 而是在 chatgpt.com 上弹「Log in or sign up」modal，里面是
            # Continue with Google / Apple / Phone + OR + Continue with email。
            # 旧脚本直接等 input[type=email] 会 30s 超时，所以先识别 modal、
            # 关掉 Google One-Tap、再点「Continue with email」。
            try:
                # Google One-Tap iframe（标题含 "Sign in with Google"）会盖在 modal 上面，
                # 先关掉以免拦截点击。
                for ot_sel in [
                    'iframe[src*="accounts.google.com/gsi"]',
                    'div#credential_picker_container button[aria-label*="Close"]',
                    '[aria-label="Close"][role="button"]',
                ]:
                    try:
                        f = page.query_selector(ot_sel)
                        if f and f.is_visible():
                            if "iframe" in ot_sel:
                                # iframe 自己点不到，直接 JS 删掉容器
                                page.evaluate(
                                    "() => document.querySelectorAll("
                                    "'iframe[src*=\"accounts.google.com/gsi\"]')"
                                    ".forEach(el => el.remove())"
                                )
                            else:
                                _safe_click(f, timeout=2000)
                    except Exception:
                        pass
            except Exception:
                pass

            if not page.query_selector('input[type="email"], input[name="email"]'):
                # 如果当前没看到 email 输入框，找 modal 里的 email 入口按钮再点一次。
                # 顺序：先精确匹配 "Continue with email"，再宽松到包含 email 的按钮。
                modal_email_clicked = False
                for sel in [
                    'button:has-text("Continue with email")',
                    'button:has-text("Sign up with email")',
                    'a:has-text("Continue with email")',
                    'a:has-text("Sign up with email")',
                    'button:has-text("Email")',
                    'button[data-testid*="email"]',
                ]:
                    try:
                        btns = page.query_selector_all(sel)
                    except Exception:
                        continue
                    for b in btns:
                        try:
                            if not b.is_visible():
                                continue
                            label = (b.inner_text() or "").lower().strip()
                            # 排除 Google/Apple/Phone 这些社交按钮里碰巧含 "email" 的字样
                            if any(skip in label for skip in ("google", "apple", "phone")):
                                continue
                            if not _safe_click(b):
                                continue
                            modal_email_clicked = True
                            logger.info(f"[browser-reg] 点击 modal email 入口 ({sel}): {label[:40]}")
                            break
                        except Exception:
                            continue
                    if modal_email_clicked:
                        break

            # [2] 填邮箱（click + fill 分步，React 重渲染可能让 handle 失效 → 每步重新 query）
            logger.info("[browser-reg] 填邮箱 ...")
            page.wait_for_selector('input[type="email"], input[name="email"]', timeout=30000)
            for _try in range(4):
                try:
                    ei = page.query_selector('input[type="email"]') or \
                         page.query_selector('input[name="email"]')
                    if not ei: time.sleep(0.5); continue
                    ei2 = page.query_selector('input[type="email"]') or \
                          page.query_selector('input[name="email"]')
                    _fill_email_input(ei2 or ei, email)
                    break
                except Exception as e:
                    if "not attached" in str(e).lower() or "detached" in str(e).lower():
                        logger.info(f"[browser-reg] email input 脱链 重试 {_try+1}/4")
                        time.sleep(0.5)
                        continue
                    raise
            time.sleep(random.uniform(0.5, 1.2))
            # Continue
            clicked_email = _click_first_visible(
                page,
                [
                    'button[type="submit"]',
                    'button:has-text("Continue")',
                    'button:has-text("Next")',
                ],
                attempts=3,
                delay_s=0.35,
            )
            if clicked_email:
                logger.info(f"[browser-reg] 点击 email 继续: {clicked_email}")
            time.sleep(3)

            # [3] 填密码（新账号会看到密码框；无密码分支会直接进邮箱 OTP）
            logger.info("[browser-reg] 等待密码框或 OTP 页面 ...")
            auth_step = _wait_for_auth_step(page, timeout_s=25)
            if auth_step == "password":
                if not _fill_first_visible_input(
                    page,
                    _PASSWORD_INPUT_SELECTORS,
                    password,
                    label="password",
                    attempts=5,
                    delay_s=0.5,
                ):
                    page.screenshot(path="/tmp/browser_reg_password_fill_failed.png")
                    raise RuntimeError("密码输入框无法填写，已保存 /tmp/browser_reg_password_fill_failed.png")
                time.sleep(random.uniform(0.5, 1.2))
                clicked = _click_first_visible(
                    page,
                    [
                        'button[type="submit"]',
                        'button:has-text("Continue")',
                        'button:has-text("Create")',
                        'button:has-text("Next")',
                    ],
                )
                if clicked:
                    logger.info(f"[browser-reg] 点击 password 继续: {clicked}")
            elif auth_step == "otp":
                logger.info("[browser-reg] 已进入邮箱验证页，跳过密码框等待")
            elif auth_step == "chatgpt":
                logger.info("[browser-reg] 邮箱后已进入 chatgpt.com，跳过密码框")
            else:
                logger.info(f"[browser-reg] 未看到密码框或 OTP，继续观察当前 URL={page.url[:100]}")

            time.sleep(3)
            logger.info(f"[browser-reg] 密码后 URL: {page.url[:120]}")

            # [4] Turnstile / hCaptcha 等待（Camoufox 指纹通常可自动通过）
            logger.info("[browser-reg] 等待反欺诈检查 ...")
            for wait_i in range(30):
                time.sleep(1)
                _raise_if_auth_terminal_error(
                    page,
                    stage="anti-fraud wait",
                    screenshot_path="/tmp/browser_reg_auth_terminal_error.png",
                )
                cur = page.url
                # 到达 OTP 输入或真正可用的 ChatGPT session → 通过
                cur_step = _detect_auth_step(page)
                if cur_step == "otp":
                    logger.info(f"[browser-reg] 已到达 OTP 页面")
                    break
                if cur_step == "chatgpt":
                    logger.info(f"[browser-reg] 已直接登录到 chatgpt.com")
                    break
                if wait_i == 15:
                    page.screenshot(path="/tmp/browser_reg_wait15.png")
                    logger.info(f"[browser-reg] 15s 等待中: {cur[:80]}")

            # [5] OTP 步骤
            skip_about_you = False
            if _detect_auth_step(page) == "otp":
                logger.info("[browser-reg] 等待邮箱 OTP ...")
                otp_sent_at = time.time()
                try:
                    otp_timeout = max(30, int(os.getenv("OTP_TIMEOUT", "180")))
                except Exception:
                    otp_timeout = 180
                otp_code = mail_provider.wait_for_otp(email, timeout=otp_timeout, issued_after=otp_sent_at)
                logger.info("[browser-reg] 收到 OTP，开始填写")
                _fill_otp_code(page, otp_code, "/tmp/browser_reg_otp_fail.png")
                time.sleep(0.8)
                clicked_otp = _click_first_visible(page, _CONTINUE_BUTTON_SELECTORS)
                if clicked_otp:
                    logger.info(f"[browser-reg] 点击 OTP 继续: {clicked_otp}")
                else:
                    try:
                        page.keyboard.press("Enter")
                        logger.info("[browser-reg] OTP 未找到继续按钮，改用 Enter 提交")
                    except Exception:
                        pass

                # OpenAI 在 OTP 错误时会显示 "Incorrect code" 红字，反复点
                # Continue 会触发 max_check_attempts 风控（永久卡死）。早退。
                _raise_if_auth_terminal_error(
                    page,
                    stage="after otp submit",
                    screenshot_path="/tmp/browser_reg_auth_terminal_error.png",
                )
                otp_submit_state = _wait_after_otp_submit(page, timeout_s=35, retry_every_s=5)
                _raise_if_auth_terminal_error(
                    page,
                    stage="after otp submit wait",
                    screenshot_path="/tmp/browser_reg_auth_terminal_error.png",
                )
                if otp_submit_state == "rejected":
                    page.screenshot(path="/tmp/browser_reg_otp_rejected.png")
                    raise RuntimeError(
                        "OpenAI 拒绝 OTP（OTP 抽取错误，可能是 hex 颜色/tracking id 假阳性）"
                    )
                if otp_submit_state == "stuck":
                    skip_about_you = True
                    page.screenshot(path="/tmp/browser_reg_email_verification_stuck.png")
                    logger.warning(
                        f"[browser-reg] OTP 提交后仍停在邮箱验证页，URL={page.url[:120]}，"
                        "跳过 about-you 探测并进入中转等待"
                    )

            # [6] /about-you：Full name + Age（单框）
            logger.info(f"[browser-reg] OTP 后 URL: {page.url[:120]}")
            should_probe_about_you = not (skip_about_you and "email-verification" in page.url)
            if should_probe_about_you:
                time.sleep(5)  # 等重定向到 /about-you
            logger.info(f"[browser-reg] 稳定后 URL: {page.url[:120]}")

            # 等 /about-you 表单加载完成。先等 URL 稳定
            if should_probe_about_you:
                for _ in range(20):
                    time.sleep(1)
                    if "about-you" in page.url or "chatgpt.com" in page.url:
                        break

            # OpenAI about-you 变种：
            #   老版：Full name + Age（数字框）
            #   新版（2026-04 起）：Full name + Birthday（日期框，预填今日）
            # 用 JS 一次性把所有 input 的元数据导出，避免 visibility 检测不一致
            def _enum_inputs():
                try:
                    return page.evaluate('''() => {
                        return Array.from(document.querySelectorAll('input')).map((el, idx) => {
                            const r = el.getBoundingClientRect();
                            const cs = getComputedStyle(el);
                            return {
                                idx,
                                type: (el.type || '').toLowerCase(),
                                name: el.name || '',
                                placeholder: el.placeholder || '',
                                ariaLabel: el.getAttribute('aria-label') || '',
                                label: (el.labels && el.labels[0] && el.labels[0].innerText) || '',
                                value: el.value || '',
                                visible: (r.width > 0 && r.height > 0 &&
                                          cs.visibility !== 'hidden' && cs.display !== 'none'),
                            };
                        });
                    }''') or []
                except Exception:
                    return []

            def _is_birthday(meta: dict) -> bool:
                blob = " ".join([meta.get("type",""), meta.get("name",""),
                                  meta.get("placeholder",""), meta.get("ariaLabel",""),
                                  meta.get("label","")]).lower()
                if meta.get("type") == "date":
                    return True
                return any(kw in blob for kw in ("birth", "birthday", "dob",
                                                  "mm/dd/yyyy", "mm / dd / yyyy"))

            def _is_name_input(meta: dict) -> bool:
                blob = " ".join([meta.get("name",""), meta.get("placeholder",""),
                                  meta.get("ariaLabel",""), meta.get("label","")]).lower()
                # 老版 about-you 用 "age" 数字框；新版用 "Full name" + "Birthday"
                return any(kw in blob for kw in ("name", "first", "last", "full",
                                                  "given", "family", "age"))

            def _looks_like_chat_ui() -> bool:
                """chatgpt.com 主页的特征：右下角 chat 输入框 + sidebar 上的「New chat」。
                这种页面不是 about-you 表单，看到 2 个 input 也不能瞎填。"""
                try:
                    return bool(page.evaluate('''() => {
                        const url = location.href;
                        if (url.includes("/about-you")) return false;
                        // chat 输入框：textarea 或 contenteditable，placeholder 含 "Ask"
                        const ta = document.querySelector(
                            'textarea[placeholder*="Ask"], div[contenteditable="true"]'
                        );
                        // 左侧 New chat 链接
                        const nc = Array.from(document.querySelectorAll("a, button"))
                            .some(el => /new chat/i.test(el.textContent || ""));
                        return !!(ta || nc);
                    }'''))
                except Exception:
                    return False

            full_name_input = None
            birthday_input = None
            birthday_meta = None
            about_you_attempts = 0 if skip_about_you and "email-verification" in page.url else 30
            if about_you_attempts == 0:
                logger.info("[browser-reg] 当前仍在 email-verification，跳过 about-you 输入框等待")
            for attempt in range(about_you_attempts):
                metas = _enum_inputs()
                visible_metas = [m for m in metas if m["visible"]
                                  and m["type"] not in ("hidden","submit","button",
                                                         "checkbox","radio","password")]
                # 先挑 Birthday + 关键字命中的 name input — 双方关键字都要命中才认。
                bd = next((m for m in visible_metas if _is_birthday(m)), None)
                name_m = next((m for m in visible_metas
                                if m is not bd
                                and _is_name_input(m)
                                and not _is_birthday(m)), None)
                if bd and name_m:
                    all_inputs_el = page.query_selector_all('input')
                    full_name_input = all_inputs_el[name_m["idx"]]
                    birthday_input = all_inputs_el[bd["idx"]]
                    birthday_meta = bd
                    logger.info(f"[browser-reg] 表单: name.idx={name_m['idx']} "
                                f"birthday.idx={bd['idx']} type={bd['type']} "
                                f"placeholder={bd['placeholder'][:30]!r}")
                    break
                # 兼容老版 age：2 个 input + 至少一个命中 name 关键字 + URL 不在
                # chatgpt.com 主聊天页（避免把 chat textarea + search 当表单瞎填）。
                if (
                    not bd
                    and len(visible_metas) >= 2
                    and any(_is_name_input(m) for m in visible_metas)
                    and not _looks_like_chat_ui()
                ):
                    all_inputs_el = page.query_selector_all('input')
                    full_name_input = all_inputs_el[visible_metas[0]["idx"]]
                    birthday_input = all_inputs_el[visible_metas[1]["idx"]]
                    birthday_meta = visible_metas[1]
                    logger.info(f"[browser-reg] 表单 (legacy age): {len(visible_metas)} inputs")
                    break
                # 已经在 chatgpt.com 主页（非 about-you 子路径），且看不到 about-you 表单
                # —— 注册可能已直接完成，跳出循环让外层去判断 accessToken。
                if (
                    "chatgpt.com" in page.url
                    and "auth" not in page.url
                    and "/about-you" not in page.url
                    and _looks_like_chat_ui()
                ):
                    logger.info("[browser-reg] URL 在 chatgpt.com 主页，无 about-you 表单 → 跳过表单填写")
                    break
                if attempt == 5:
                    page.screenshot(path="/tmp/browser_reg_about_you_wait.png")
                    logger.info(f"[browser-reg] 等待 about-you 输入框 5s, URL={page.url[:100]} "
                                f"inputs visible={len(visible_metas)}")
                time.sleep(1)

            if full_name_input and birthday_input:
                page.screenshot(path="/tmp/browser_reg_about_you.png")
                full_name = f"{first_name} {last_name}"
                # Birthday：26-40 岁之间的 1 月 15 日（足够>18，固定日期便于一致指纹）
                import datetime as _dt
                year = _dt.datetime.now().year - random.randint(26, 40)
                mm, dd = "01", "15"
                # native date input 用 YYYY-MM-DD，文本框大多是 MM/DD/YYYY
                bd_type = (birthday_meta or {}).get("type", "")
                if bd_type == "date":
                    birthday_str = f"{year}-{mm}-{dd}"
                else:
                    birthday_str = f"{mm}/{dd}/{year}"
                legacy_age = str(random.randint(26, 40))
                logger.info(f"[browser-reg] 填 Full name={full_name}  "
                            f"Birthday={birthday_str} (legacy_age={legacy_age})")
                try:
                    full_name_input.focus(); time.sleep(0.3)
                    page.keyboard.type(full_name, delay=random.randint(30, 80))
                    time.sleep(random.uniform(0.4, 0.9))
                    birthday_input.focus(); time.sleep(0.3)
                    # 先清空（预填可能有今日日期）
                    try:
                        page.keyboard.press("Control+A")
                        page.keyboard.press("Delete")
                    except Exception:
                        pass
                    # 对 native date input 用 fill 直接写 ISO；文本框用 keyboard.type
                    if bd_type == "date":
                        try:
                            birthday_input.fill(birthday_str)
                        except Exception:
                            page.keyboard.type(birthday_str, delay=random.randint(30, 70))
                    else:
                        # MM/DD/YYYY：为兼容 age 老版，若看起来是 number/age 就只打 age
                        if _is_birthday(birthday_meta or {}):
                            page.keyboard.type(birthday_str, delay=random.randint(30, 70))
                        else:
                            page.keyboard.type(legacy_age, delay=random.randint(40, 100))
                    time.sleep(random.uniform(0.4, 0.9))
                    clicked = False
                    clicked_sel = _click_first_visible(
                        page,
                        [
                            'button:has-text("Finish")',
                            'button:has-text("Create")',
                            'button:has-text("Agree")',
                            'button[type="submit"]',
                            'button:has-text("Continue")',
                        ],
                        attempts=3,
                        delay_s=0.35,
                    )
                    if clicked_sel:
                        clicked = True
                        logger.info(f"[browser-reg] 点击 about-you 继续: {clicked_sel}")
                    if not clicked:
                        page.screenshot(path="/tmp/browser_reg_no_finish_btn.png")
                except Exception as e:
                    logger.warning(f"[browser-reg] about-you 填写异常: {e}")
                    page.screenshot(path="/tmp/browser_reg_name_fail.png")
            elif about_you_attempts == 0:
                pass
            else:
                page.screenshot(path="/tmp/browser_reg_no_name_form.png")
                logger.warning(f"[browser-reg] 未找到 about-you 表单，URL={page.url[:120]}")

            # [7] 等待回到 chatgpt.com (可能有中间页如 email-verification / success-page)
            logger.info("[browser-reg] 等待跳转回 chatgpt.com ...")
            arrived = False
            last_url = ""
            for i in range(120):
                time.sleep(1)
                cur = page.url
                if cur != last_url:
                    logger.info(f"[browser-reg] URL@{i}s: {cur[:120]}")
                    last_url = cur
                _raise_if_auth_terminal_error(
                    page,
                    stage="final redirect wait",
                    screenshot_path="/tmp/browser_reg_auth_terminal_error.png",
                )
                # 到 chatgpt.com 且已加载 React 主界面
                if "chatgpt.com" in cur and "auth.openai.com" not in cur:
                    # 等 /api/auth/session 能正常返回 accessToken 才算完成
                    try:
                        info = page.evaluate('''async () => {
                            try {
                                const r = await fetch("/api/auth/session", {credentials: "include"});
                                const d = await r.json();
                                return d.accessToken ? d.accessToken.length : 0;
                            } catch(e){ return -1; }
                        }''')
                        if info and info > 100:
                            arrived = True
                            logger.info(f"[browser-reg] 到达 + session accessToken 长度={info}")
                            break
                    except Exception:
                        pass
                # 如果仍在 auth.openai.com，可能还有 /email-verification 或其他中转，继续点 continue
                if "auth.openai.com" in cur and i % 10 == 5:
                    clicked_midway = _click_first_visible(
                        page,
                        [
                            'button:has-text("Continue")',
                            'button:has-text("Next")',
                            'button[type="submit"]',
                        ],
                        attempts=1,
                    )
                    if clicked_midway:
                        logger.info(f"[browser-reg] 中转点击: {clicked_midway}")
            if not arrived:
                page.screenshot(path="/tmp/browser_reg_no_chatgpt.png")
                raise RuntimeError(f"未跳转回 chatgpt.com，当前: {page.url[:120]}")

            # [8] 等 JS 初始化完成，取 access_token
            time.sleep(5)
            logger.info("[browser-reg] 拉取 /api/auth/session ...")
            session_info = page.evaluate('''async () => {
                const r = await fetch("/api/auth/session", {credentials: "include"});
                return await r.json();
            }''')
            result["access_token"] = session_info.get("accessToken", "")
            result["id_token"] = session_info.get("idToken", "") if isinstance(session_info, dict) else ""
            logger.info(f"[browser-reg] access_token 长度: {len(result['access_token'])}")

            # [9] 提取 cookies
            all_cookies = ctx.cookies()
            chatgpt_cookies = [c for c in all_cookies if "chatgpt.com" in c.get("domain", "")]
            for c in chatgpt_cookies:
                n = c["name"]
                if n == "__Secure-next-auth.session-token":
                    result["session_token"] = c["value"]
                if n in ("oai-did", "oai-device-id"):
                    result["device_id"] = c["value"]
                if n == "__Host-next-auth.csrf-token":
                    result["csrf_token"] = c["value"].split("|")[0] if "|" in c["value"] else c["value"]
                if n == "oai-client-auth-session" and not result.get("workspace_id"):
                    result["workspace_id"] = _workspace_id_from_client_auth_session_cookie(c.get("value", ""))
            result["cookie_header"] = "; ".join(
                f"{c['name']}={c['value']}" for c in chatgpt_cookies
            )
            logger.info(
                f"[browser-reg] session_token={'yes' if result['session_token'] else 'no'} "
                f"device_id={result['device_id'][:16]}..."
            )

            # [10] Codex OAuth 获取 refresh_token
            # 已知限制: signup 完成后 auth.openai.com 的 hydra session 无法给 Codex 换 token
            # (login_session 只是 signup 挑战态，不是完整用户会话)
            # 当前 refresh_token 会为空；如需 refresh_token，需要登录账号重走 Codex OAuth
            #
            # 经实证（2026-04 近期 daemon + self-dealer 全量日志），signup-state Codex OAuth
            # 100% 返回 token_exchange_user_error，每次浪费 ~30s。默认跳过；如需保留旧路径
            # 作为逆向参考，设 SKIP_SIGNUP_CODEX_RT=0。后续 _exchange_refresh_token_with_session
            # (card.py) 或 self-dealer 的 member 重登会正常拿 RT。
            if str(os.environ.get("SKIP_SIGNUP_CODEX_RT", "1")).lower() in ("1", "true", "yes", "on"):
                logger.info("[browser-reg] 跳过 signup 态 Codex OAuth（SKIP_SIGNUP_CODEX_RT=1，已知 100% 失败）")
                result["refresh_token"] = result.get("refresh_token", "") or ""
            else:
                try:
                    codex_client_id = (os.getenv("OAUTH_CODEX_CLIENT_ID", "") or "").strip() or "app_EMoamEEZ73f0CkXaXp7hrann"
                    codex_redirect = "http://localhost:1455/auth/callback"
                    codex_scope = "openid email profile offline_access"
                    codex_state = _b64url_no_pad(secrets.token_bytes(24))
                    verifier, challenge = _build_pkce_pair()
                    auth_params = {
                        "client_id": codex_client_id,
                        "response_type": "code",
                        "redirect_uri": codex_redirect,
                        "scope": codex_scope,
                        "state": codex_state,
                        "code_challenge": challenge,
                        "code_challenge_method": "S256",
                        "id_token_add_organizations": "true",
                        "codex_cli_simplified_flow": "true",
                        # 不加 prompt=none: session 已经通过浏览器注册建立，
                        # 让服务器自动识别 session，有 consent 页面时自动 auto-approve
                    }
                    auth_url = f"https://auth.openai.com/oauth/authorize?{urlencode(auth_params)}"
                    logger.info("[browser-reg] Codex OAuth 获取 refresh_token ...")
                    # 真浏览器 goto + route 拦截 localhost
                    cb_url = ""
                    callback_holder = {"url": ""}

                    def _codex_intercept(route):
                        url = route.request.url
                        if "localhost:1455" in url and "code=" in url:
                            callback_holder["url"] = url
                            logger.info(f"[browser-reg] 拦截到 Codex callback: {url[:150]}")
                        try:
                            route.fulfill(status=200, content_type="text/html", body="<html>OK</html>")
                        except Exception:
                            try: route.abort()
                            except: pass

                    page.route("**/localhost:1455/**", _codex_intercept)
                    page.route("http://localhost:1455/**", _codex_intercept)
                    page.route("**localhost:1455**", _codex_intercept)

                    try:
                        page.goto(auth_url, wait_until="commit", timeout=30000)
                    except Exception as e_nav:
                        logger.info(f"[browser-reg] Codex goto: {str(e_nav)[:120]}")

                    for _ in range(30):
                        if callback_holder["url"]:
                            break
                        if "localhost:1455" in page.url and "code=" in page.url:
                            callback_holder["url"] = page.url
                            break
                        time.sleep(0.5)

                    try:
                        page.unroute("**/localhost:1455/**")
                        page.unroute("http://localhost:1455/**")
                        page.unroute("**localhost:1455**")
                    except Exception:
                        pass

                    cb_url = callback_holder["url"]
                    logger.info(f"[browser-reg] Codex callback URL: {cb_url[:150] if cb_url else '<空>'}")
                    if not cb_url:
                        logger.info(f"[browser-reg] 当前 page.url: {page.url[:200]}")
                    if cb_url:
                        qs = parse_qs(urlparse(cb_url).query)
                        code = (qs.get("code") or [""])[0]
                        if code:
                            logger.info(f"[browser-reg] 获得 auth code, 换 refresh_token ...")
                            import curl_cffi.requests as cr
                            http_token = cr.Session(impersonate="chrome136")
                            if cf_proxy and cf_proxy.get("server"):
                                pu = cf_proxy["server"]
                                http_token.proxies = {"http": pu, "https": pu}
                            resp_token = http_token.post(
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
                            logger.info(f"[browser-reg] /oauth/token: {resp_token.status_code}")
                            if resp_token.status_code == 200:
                                try:
                                    tj = resp_token.json()
                                    result["refresh_token"] = tj.get("refresh_token", "") or ""
                                    if tj.get("access_token"):
                                        result["codex_access_token"] = tj["access_token"]
                                    logger.info(f"[browser-reg] refresh_token 长度: {len(result['refresh_token'])}")
                                except Exception as e_tok:
                                    logger.warning(f"[browser-reg] 解析 token 响应失败: {e_tok}")
                            else:
                                logger.warning(f"[browser-reg] token 交换失败: {resp_token.status_code} {resp_token.text[:200]}")
                        else:
                            logger.warning(f"[browser-reg] callback 无 code: {cb_url[:120]}")
                    else:
                        logger.warning("[browser-reg] 未捕获到 callback URL")
                except Exception as e_codex:
                    logger.warning(f"[browser-reg] Codex OAuth 异常: {e_codex}")

            if not result["access_token"] or not result["session_token"]:
                page.screenshot(path="/tmp/browser_reg_missing_token.png")
                raise RuntimeError(
                    f"缺少凭证: access_token={bool(result['access_token'])} "
                    f"session_token={bool(result['session_token'])}"
                )
    finally:
        try:
            shutil.rmtree(tmp_profile, ignore_errors=True)
        except Exception:
            pass

    return result
