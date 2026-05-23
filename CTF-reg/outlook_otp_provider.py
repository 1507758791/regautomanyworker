"""Outlook/Microsoft Graph OTP provider for OpenAI email verification.

The account pool lives in WebUI SQLite runtime_meta.  This provider only checks
out one mailbox, refreshes a Microsoft access token, polls recent mail, and
extracts the six digit OpenAI verification code.
"""
from __future__ import annotations

import html
import http.client
import imaplib
import json
import logging
import os
import re
import socket
import ssl
import sys
import time
import urllib.error
import urllib.parse
import urllib.request
from datetime import datetime
from email import message_from_bytes
from email.header import decode_header
from email.policy import default as email_default_policy
from pathlib import Path
from typing import Any, Optional


_REPO_ROOT = Path(__file__).resolve().parents[1]
if str(_REPO_ROOT) not in sys.path:
    sys.path.insert(0, str(_REPO_ROOT))

from webui.backend import outlook_otp_config

try:
    from curl_cffi import requests as _curl_requests
except Exception:
    _curl_requests = None

try:
    import requests as _plain_requests
except Exception:
    _plain_requests = None


logger = logging.getLogger(__name__)

GRAPH_BASE = "https://graph.microsoft.com/v1.0"
OUTLOOK_API_BASE = "https://outlook.office.com/api/v2.0"
TOKEN_ENDPOINTS = (
    "https://login.microsoftonline.com/consumers/oauth2/v2.0/token",
    "https://login.live.com/oauth20_token.srf",
    "https://login.microsoftonline.com/common/oauth2/v2.0/token",
)
OUTLOOK_TOKEN_ENDPOINTS = (
    "https://login.microsoftonline.com/common/oauth2/v2.0/token",
    "https://login.microsoftonline.com/consumers/oauth2/v2.0/token",
    "https://login.live.com/oauth20_token.srf",
)
TOKEN_SCOPES = (
    "https://graph.microsoft.com/.default",
    "https://graph.microsoft.com/Mail.Read offline_access",
    "https://outlook.office.com/.default offline_access",
    "https://outlook.office.com/IMAP.AccessAsUser.All offline_access",
    "offline_access Mail.Read",
    "",
)
IMAP_TOKEN_SCOPES = (
    "https://outlook.office.com/IMAP.AccessAsUser.All offline_access",
    "https://outlook.office.com/.default offline_access",
    "https://graph.microsoft.com/.default",
    "",
)
OUTLOOK_TOKEN_SCOPES = (
    "",
    "https://outlook.office.com/.default offline_access",
    "https://outlook.office.com/IMAP.AccessAsUser.All offline_access",
    "offline_access Mail.Read",
    "https://graph.microsoft.com/Mail.Read offline_access",
)
MAIL_FOLDERS = ("inbox", "junkemail", "deleteditems")
IMAP_HOSTS = ("outlook.office365.com", "outlook.live.com", "imap-mail.outlook.com")
IMAP_FOLDERS = ("INBOX", "Junk", "Deleted Items", "Trash")
_OTP_RE = re.compile(r"(?<!\d)(\d[\s-]?\d[\s-]?\d[\s-]?\d[\s-]?\d[\s-]?\d)(?!\d)")


class HttpStatusError(RuntimeError):
    """Small HTTP error wrapper so fallback clients behave like urllib errors."""

    def __init__(self, status_code: int, body: str, url: str):
        self.code = int(status_code)
        self.body = body
        self.url = url
        super().__init__(f"HTTP {self.code}: {body[:200]}")

    def read(self) -> bytes:
        """Match urllib.error.HTTPError enough for existing logging code."""
        return self.body.encode("utf-8", errors="replace")


def _text(value: Any) -> str:
    """Convert Graph/account values into trimmed strings."""
    if value is None:
        return ""
    return str(value).strip()


def _html_to_text(value: str) -> str:
    """Strip lightweight HTML wrappers from Graph body.content."""
    text = re.sub(r"<[^>]+>", " ", value or "")
    return html.unescape(re.sub(r"\s+", " ", text)).strip()


def _decode_header_value(value: str) -> str:
    """Decode MIME encoded-word headers such as Outlook subjects."""
    parts: list[str] = []
    for item, charset in decode_header(value or ""):
        if isinstance(item, bytes):
            try:
                parts.append(item.decode(charset or "utf-8", errors="replace"))
            except Exception:
                parts.append(item.decode("utf-8", errors="replace"))
        else:
            parts.append(str(item))
    return "".join(parts).strip()


def _parse_graph_time(value: Any) -> float:
    """Parse Microsoft Graph ISO timestamps into epoch seconds."""
    raw = _text(value)
    if not raw:
        return 0.0
    try:
        if raw.endswith("Z"):
            raw = raw[:-1] + "+00:00"
        return datetime.fromisoformat(raw).timestamp()
    except Exception:
        return 0.0


def _normalize_proxy_url(value: Any) -> str:
    """Normalize a configured proxy for HTTP clients without using global env."""
    raw = _text(value)
    if not raw:
        raw = _text(os.getenv("OUTLOOK_OTP_PROXY") or os.getenv("OUTLOOK_HTTP_PROXY"))
    if raw.startswith("socks5://"):
        return "socks5h://" + raw[len("socks5://"):]
    return raw


def _local_tcp_port_open(host: str, port: int) -> bool:
    """Return true when a localhost proxy port accepts TCP quickly."""
    try:
        with socket.create_connection((host, int(port)), timeout=0.25):
            return True
    except Exception:
        return False


def _clash_controller_socket_path() -> str:
    """Resolve Clash/Mihomo's local unix controller socket if available."""
    path = _text(os.getenv("CLASH_CONTROLLER_UNIX") or os.getenv("MIHOMO_CONTROLLER_UNIX"))
    if path:
        return path
    default_path = "/tmp/verge/verge-mihomo.sock"
    return default_path if os.path.exists(default_path) else ""


class _UnixHTTPConnection(http.client.HTTPConnection):
    """Tiny HTTP client for Clash's unix-socket controller."""

    def __init__(self, socket_path: str, timeout: float = 1.0):
        super().__init__("localhost", timeout=timeout)
        self.socket_path = socket_path

    def connect(self) -> None:
        sock = socket.socket(socket.AF_UNIX, socket.SOCK_STREAM)
        sock.settimeout(self.timeout)
        sock.connect(self.socket_path)
        self.sock = sock


def _clash_request(method: str, path: str, payload: dict[str, Any] | None = None) -> dict[str, Any]:
    """Call the local Clash controller without shelling out or exposing secrets."""
    socket_path = _clash_controller_socket_path()
    if not socket_path:
        return {}
    body = json.dumps(payload).encode("utf-8") if payload is not None else None
    headers = {"Content-Type": "application/json"} if payload is not None else {}
    conn = _UnixHTTPConnection(socket_path, timeout=1.0)
    try:
        conn.request(method, path, body=body, headers=headers)
        resp = conn.getresponse()
        text = resp.read().decode("utf-8", errors="replace")
        if resp.status >= 400:
            raise RuntimeError(f"Clash controller HTTP {resp.status}: {text[:120]}")
        if not text:
            return {}
        data = json.loads(text)
        return data if isinstance(data, dict) else {}
    finally:
        conn.close()


def _clash_controller_available() -> bool:
    """Return true when the local Clash/Mihomo controller answers."""
    try:
        return bool(_clash_request("GET", "/configs"))
    except Exception:
        return False


def _clash_get_mode() -> str:
    """Read Clash mode: rule/global/direct."""
    try:
        return _text(_clash_request("GET", "/configs").get("mode")).lower()
    except Exception:
        return ""


def _clash_set_mode(mode: str) -> bool:
    """Switch Clash mode through the unix controller."""
    mode = _text(mode).lower()
    if mode not in {"rule", "global", "direct"}:
        return False
    try:
        _clash_request("PATCH", "/configs", {"mode": mode})
        return True
    except Exception as exc:
        logger.debug(f"[outlook-otp] Clash mode 切换失败: {exc}")
        return False


def _auto_local_outlook_proxy_url() -> str:
    """Use Clash Verge's default mixed port when Outlook traffic needs a proxy."""
    if _text(os.getenv("OUTLOOK_OTP_DISABLE_AUTO_PROXY")).lower() in {"1", "true", "yes"}:
        return ""
    if _clash_controller_available() and _local_tcp_port_open("127.0.0.1", 7801):
        return "http://127.0.0.1:7801"
    return ""


def _urllib_proxy_map(proxy_url: str) -> dict[str, str]:
    """urllib only supports HTTP(S) proxies here; SOCKS is handled by fallbacks."""
    if proxy_url.startswith(("http://", "https://")):
        return {"http": proxy_url, "https": proxy_url}
    return {}


def _requests_proxy_map(proxy_url: str) -> dict[str, str] | None:
    """requests/curl_cffi use the same proxy map shape for HTTP and SOCKS."""
    if not proxy_url:
        return None
    return {"http": proxy_url, "https": proxy_url}


def _is_local_clash_proxy(proxy_url: str) -> bool:
    """Return true for Clash Verge's local mixed HTTP proxy."""
    try:
        parsed = urllib.parse.urlsplit(proxy_url)
        host = (parsed.hostname or "").lower()
        return host in {"127.0.0.1", "localhost"} and int(parsed.port or 0) == 7801
    except Exception:
        return False


def extract_otp_from_message(message: dict[str, Any]) -> str:
    """Return a six digit OpenAI OTP from a Graph message, or an empty string."""
    subject = _text(message.get("subject"))
    preview = _text(message.get("bodyPreview"))
    body = message.get("body") if isinstance(message.get("body"), dict) else {}
    body_text = _html_to_text(_text(body.get("content")))
    haystack = "\n".join([subject, preview, body_text])
    low = haystack.lower()
    if not any(marker in low for marker in ("openai", "chatgpt", "auth.openai.com", "verification code")):
        return ""
    for match in _OTP_RE.finditer(haystack):
        code = re.sub(r"\D", "", match.group(1))
        if len(code) == 6:
                return code
    return ""


def _normalize_outlook_api_message(message: dict[str, Any]) -> dict[str, Any]:
    """Convert Outlook REST v2 casing into the Graph-style shape used below."""
    sender = message.get("From") or message.get("from") or {}
    email_addr = sender.get("EmailAddress") if isinstance(sender, dict) else {}
    if isinstance(sender, dict) and not email_addr:
        email_addr = sender.get("emailAddress") or {}
    body = message.get("Body") or message.get("body") or {}
    content = body.get("Content") if isinstance(body, dict) else ""
    if isinstance(body, dict) and content is None:
        content = body.get("content")
    return {
        "id": _text(message.get("Id") or message.get("id")),
        "subject": _text(message.get("Subject") or message.get("subject")),
        "from": {
            "emailAddress": {
                "address": _text(email_addr.get("Address") or email_addr.get("address")) if isinstance(email_addr, dict) else "",
                "name": _text(email_addr.get("Name") or email_addr.get("name")) if isinstance(email_addr, dict) else "",
            }
        },
        "bodyPreview": _text(message.get("BodyPreview") or message.get("bodyPreview")),
        "body": {"content": _text(content)},
        "receivedDateTime": _text(message.get("ReceivedDateTime") or message.get("receivedDateTime")),
    }


def _is_transport_error(exc: Exception) -> bool:
    """Identify transient network/TLS failures worth retrying with another stack."""
    if isinstance(exc, (ssl.SSLError, TimeoutError, OSError, urllib.error.URLError)):
        return True
    text = str(exc).lower()
    return any(
        marker in text
        for marker in (
            "unexpected_eof",
            "eof occurred",
            "connection reset",
            "connection aborted",
            "timed out",
            "graph 请求失败",
            "http fallback 不可用",
            "fallback unavailable",
            "graph request failed",
            "tls",
            "ssl",
        )
    )


def _json_from_response(response: Any, url: str) -> dict[str, Any]:
    """Parse JSON and normalize non-2xx responses from fallback clients."""
    status = int(getattr(response, "status_code", 200) or 200)
    text = getattr(response, "text", "") or ""
    if status >= 400:
        raise HttpStatusError(status, text, url)
    try:
        payload = response.json()
    except Exception:
        payload = json.loads(text)
    return payload if isinstance(payload, dict) else {}


class OutlookOtpProvider:
    """Poll one checked-out Outlook account for OpenAI verification codes."""

    def __init__(self, account: dict[str, Any], poll_interval_s: float = 2.0, http_proxy: str = ""):
        self.account = dict(account)
        self.email = _text(self.account.get("email")).lower()
        self.poll_interval_s = max(1.0, float(poll_interval_s or 2.0))
        self.http_proxy = _normalize_proxy_url(http_proxy) or _auto_local_outlook_proxy_url()
        self._request_proxies = _requests_proxy_map(self.http_proxy)
        self._access_token_cache: dict[str, str] = {}
        self._opener = urllib.request.build_opener(
            urllib.request.ProxyHandler(_urllib_proxy_map(self.http_proxy))
        )

    def _enter_outlook_network_mode(self) -> str:
        """Temporarily force Clash global mode for Microsoft mail endpoints."""
        if not _is_local_clash_proxy(self.http_proxy):
            return ""
        mode = _clash_get_mode()
        if mode and mode != "global" and _clash_set_mode("global"):
            logger.info(f"[outlook-otp] Clash 临时切到 global 取 Outlook OTP (原模式: {mode})")
            return mode
        return ""

    def _restore_outlook_network_mode(self, previous_mode: str) -> None:
        """Restore the user's Clash mode after Outlook polling finishes."""
        if previous_mode:
            _clash_set_mode(previous_mode)
            logger.info(f"[outlook-otp] Clash 已恢复为 {previous_mode}")

    @classmethod
    def checkout(cls, http_proxy: str = "") -> "OutlookOtpProvider":
        """Reserve one available account from the WebUI Outlook pool."""
        return cls(outlook_otp_config.checkout_account(), http_proxy=http_proxy)

    def release(self, *, success: bool, error: str = "") -> bool:
        """Return the account to the pool or mark it consumed."""
        return outlook_otp_config.release_account(self.email, success=success, error=error)

    def warm_access_token(self) -> None:
        """Validate the checked-out Outlook refresh token before OpenAI signup starts."""
        token = self._access_token("graph")
        if token:
            self._access_token_cache["graph"] = token

    def _post_token(self, endpoint: str, scope: str) -> dict[str, Any]:
        """Refresh a Microsoft OAuth access token against one candidate endpoint."""
        data = {
            "client_id": _text(self.account.get("client_id")),
            "refresh_token": _text(self.account.get("refresh_token")),
            "grant_type": "refresh_token",
        }
        if scope:
            data["scope"] = scope
        return self._request_json(
            "POST",
            endpoint,
            headers={
                "Accept": "application/json",
                "Content-Type": "application/x-www-form-urlencoded",
            },
            data=urllib.parse.urlencode(data).encode("utf-8"),
            timeout=20,
        )

    def _access_token(self, backend: str = "graph") -> str:
        """Try common Microsoft token endpoints/scopes used by Outlook imports."""
        cached = self._access_token_cache.pop(backend, "")
        if cached:
            return cached
        errors: list[str] = []
        if backend == "imap":
            scopes = IMAP_TOKEN_SCOPES
            endpoints = TOKEN_ENDPOINTS
        elif backend == "outlook":
            scopes = OUTLOOK_TOKEN_SCOPES
            endpoints = OUTLOOK_TOKEN_ENDPOINTS
        else:
            scopes = TOKEN_SCOPES
            endpoints = TOKEN_ENDPOINTS
        for endpoint in endpoints:
            for scope in scopes:
                try:
                    payload = self._post_token(endpoint, scope)
                    token = _text(payload.get("access_token"))
                    if token:
                        return token
                    errors.append(f"{endpoint}: no access_token")
                except (urllib.error.HTTPError, HttpStatusError) as exc:
                    body = exc.read().decode("utf-8", errors="replace")[:200]
                    errors.append(f"{endpoint}: HTTP {exc.code} {body}")
                except Exception as exc:
                    errors.append(f"{endpoint}: {exc}")
        msg = "; ".join(errors[-4:]) or "unknown token error"
        if outlook_otp_config._is_permanent_account_failure(msg):
            outlook_otp_config.mark_failed(self.email, msg)
        else:
            outlook_otp_config.release_account(self.email, success=False, error=msg)
        raise RuntimeError(f"Outlook OAuth 刷新 access_token 失败: {msg}")

    def _request_json(
        self,
        method: str,
        url: str,
        *,
        headers: dict[str, str],
        data: bytes | None = None,
        timeout: int = 20,
    ) -> dict[str, Any]:
        """Fetch JSON, falling back when stdlib TLS breaks on Microsoft Graph."""
        req = urllib.request.Request(
            url,
            data=data,
            headers=headers,
            method=method,
        )
        try:
            with self._opener.open(req, timeout=timeout) as resp:
                return json.loads(resp.read().decode("utf-8"))
        except (urllib.error.HTTPError, HttpStatusError):
            raise
        except Exception as first_error:
            if not _is_transport_error(first_error):
                raise
            logger.debug(f"[outlook-otp] urllib {method} 失败，尝试 fallback HTTP: {first_error}")

        if _curl_requests is not None:
            try:
                response = _curl_requests.request(
                    method,
                    url,
                    data=data,
                    headers=headers,
                    timeout=timeout,
                    impersonate="chrome124",
                    proxies=self._request_proxies,
                )
                return _json_from_response(response, url)
            except (urllib.error.HTTPError, HttpStatusError):
                raise
            except Exception as exc:
                logger.debug(f"[outlook-otp] curl_cffi {method} fallback 失败: {exc}")

        if _plain_requests is not None:
            try:
                response = _plain_requests.request(
                    method,
                    url,
                    data=data,
                    headers=headers,
                    timeout=timeout,
                    proxies=self._request_proxies,
                )
                return _json_from_response(response, url)
            except (urllib.error.HTTPError, HttpStatusError):
                raise
            except Exception as exc:
                logger.debug(f"[outlook-otp] requests {method} fallback 失败: {exc}")

        raise RuntimeError(f"Outlook Graph 请求失败，HTTP fallback 不可用: {url}")

    def _graph_get(self, url: str, access_token: str) -> dict[str, Any]:
        """GET one Microsoft Graph JSON endpoint with retry-capable HTTP."""
        return self._request_json(
            "GET",
            url,
            headers={
                "Authorization": f"Bearer {access_token}",
                "Accept": "application/json",
                "Prefer": 'outlook.body-content-type="text"',
            },
            timeout=20,
        )

    def _folder_messages(self, folder: str, access_token: str) -> list[dict[str, Any]]:
        """Fetch a small recent-message window from one Outlook folder."""
        query = urllib.parse.urlencode(
            {
                "$top": "25",
                "$orderby": "receivedDateTime desc",
                "$select": "id,subject,bodyPreview,body,receivedDateTime,from,toRecipients",
            }
        )
        url = f"{GRAPH_BASE}/me/mailFolders/{folder}/messages?{query}"
        payload = self._graph_get(url, access_token)
        value = payload.get("value")
        return value if isinstance(value, list) else []

    def _outlook_api_get(self, url: str, access_token: str) -> dict[str, Any]:
        """GET one Outlook REST v2 endpoint used by older Outlook tokens."""
        return self._request_json(
            "GET",
            url,
            headers={
                "Authorization": f"Bearer {access_token}",
                "Accept": "application/json",
            },
            timeout=20,
        )

    def _outlook_folder_messages(self, folder: str, access_token: str) -> list[dict[str, Any]]:
        """Fetch recent messages from Outlook REST v2 and normalize the casing."""
        query = urllib.parse.urlencode(
            {
                "$top": "25",
                "$orderby": "ReceivedDateTime desc",
                "$select": "Id,Subject,From,BodyPreview,Body,ReceivedDateTime",
            }
        )
        url = f"{OUTLOOK_API_BASE}/me/mailfolders/{folder}/messages?{query}"
        payload = self._outlook_api_get(url, access_token)
        value = payload.get("value")
        if not isinstance(value, list):
            return []
        return [_normalize_outlook_api_message(item) for item in value if isinstance(item, dict)]

    def _imap_auth_oauth(self, imap_conn: imaplib.IMAP4_SSL, access_token: str) -> None:
        """Authenticate to Outlook IMAP using OAuth XOAUTH2."""
        auth_string = f"user={self.email}\x01auth=Bearer {access_token}\x01\x01"
        imap_conn.authenticate("XOAUTH2", lambda _: auth_string.encode("utf-8"))

    def _open_imap(self) -> imaplib.IMAP4_SSL:
        """Open Outlook IMAP with OAuth first, then password as a last fallback."""
        access_token = self._access_token("imap")
        password = _text(self.account.get("password"))
        last_error: Exception | None = None
        for host in IMAP_HOSTS:
            try:
                conn = imaplib.IMAP4_SSL(host, 993, timeout=20)
                self._imap_auth_oauth(conn, access_token)
                logger.info(f"[outlook-otp][imap] XOAUTH2 登录成功 host={host}")
                return conn
            except Exception as exc:
                last_error = exc
                logger.debug(f"[outlook-otp][imap] XOAUTH2 登录失败 host={host}: {exc}")
                try:
                    conn.logout()
                except Exception:
                    pass
            if password:
                try:
                    conn = imaplib.IMAP4_SSL(host, 993, timeout=20)
                    conn.login(self.email, password)
                    logger.info(f"[outlook-otp][imap] password 登录成功 host={host}")
                    return conn
                except Exception as exc:
                    last_error = exc
                    logger.debug(f"[outlook-otp][imap] password 登录失败 host={host}: {exc}")
                    try:
                        conn.logout()
                    except Exception:
                        pass
        raise RuntimeError(f"Outlook IMAP 登录失败: {last_error}")

    def _extract_email_text(self, raw: bytes) -> str:
        """Extract readable text from a raw RFC822 message."""
        msg = message_from_bytes(raw, policy=email_default_policy)
        parts: list[str] = [_decode_header_value(msg.get("Subject", ""))]
        if msg.is_multipart():
            for part in msg.walk():
                ctype = part.get_content_type()
                disposition = str(part.get("Content-Disposition") or "").lower()
                if "attachment" in disposition or ctype not in ("text/plain", "text/html"):
                    continue
                try:
                    content = part.get_content()
                except Exception:
                    payload = part.get_payload(decode=True) or b""
                    content = payload.decode(part.get_content_charset() or "utf-8", errors="replace")
                parts.append(_html_to_text(content) if ctype == "text/html" else str(content))
        else:
            ctype = msg.get_content_type()
            try:
                content = msg.get_content()
            except Exception:
                payload = msg.get_payload(decode=True) or b""
                content = payload.decode(msg.get_content_charset() or "utf-8", errors="replace")
            parts.append(_html_to_text(content) if ctype == "text/html" else str(content))
        return "\n".join(part for part in parts if part)

    def _imap_poll_once(self, target: str, accept_after: float, ignored_codes: Optional[set[str]] = None) -> str:
        """Read recent Outlook IMAP messages once and extract an OpenAI OTP."""
        ignored = {str(code).strip() for code in (ignored_codes or set()) if str(code).strip()}
        conn = self._open_imap()
        try:
            for folder in IMAP_FOLDERS:
                try:
                    status, _ = conn.select(folder, readonly=True)
                    if status != "OK":
                        continue
                    status, data = conn.uid("search", None, "ALL")
                    if status != "OK":
                        continue
                    ids = data[0].split() if data and data[0] else []
                    for uid in reversed(ids[-50:]):
                        status, msg_data = conn.uid("fetch", uid, "(RFC822)")
                        if status != "OK":
                            continue
                        raw = None
                        for item in msg_data or []:
                            if isinstance(item, tuple) and item[1]:
                                raw = item[1]
                                break
                        if not raw:
                            continue
                        text = self._extract_email_text(raw)
                        message = {"subject": "", "bodyPreview": text, "body": {"content": text}}
                        code = extract_otp_from_message(message)
                        if code:
                            if code in ignored:
                                logger.info(f"[outlook-otp][imap] 跳过已失败 OTP email={target} folder={folder}")
                                continue
                            logger.info(f"[outlook-otp][imap] 收到 OTP email={target} folder={folder}")
                            return code
                except Exception as exc:
                    logger.debug(f"[outlook-otp][imap] folder={folder} 查询失败: {exc}")
                    continue
        finally:
            try:
                conn.logout()
            except Exception:
                pass
        return ""

    def wait_for_otp(
        self,
        email_addr: str,
        timeout: int = 180,
        issued_after: Optional[float] = None,
        ignored_codes: Optional[set[str]] = None,
    ) -> str:
        """Poll Outlook folders until a fresh OpenAI OTP message appears."""
        restore_mode = self._enter_outlook_network_mode()
        try:
            target = _text(email_addr).lower() or self.email
            access_token = self._access_token("graph")
            outlook_access_token = ""
            if issued_after is None:
                issued_after = time.time()
            ignored = {str(code).strip() for code in (ignored_codes or set()) if str(code).strip()}
            # Keep a small clock-skew allowance, but do not accept the previous
            # registration/login OTP from the same mailbox minutes earlier.
            try:
                accept_skew = max(0.0, float(os.getenv("OUTLOOK_OTP_ACCEPT_SKEW_SECONDS", "8") or 8))
            except Exception:
                accept_skew = 8.0
            accept_after = max(0.0, float(issued_after) - accept_skew)
            timeout_s = max(30, int(timeout or 180))
            start = time.time()
            deadline = start + timeout_s
            last_log_at = 0.0

            logger.info(f"[outlook-otp] 等 OTP email={target} timeout={timeout}s")
            while time.time() < deadline:
                graph_transport_errors = 0
                graph_fallback_errors = 0
                for folder in MAIL_FOLDERS:
                    try:
                        messages = self._folder_messages(folder, access_token)
                    except (urllib.error.HTTPError, HttpStatusError) as exc:
                        if exc.code in (401, 403):
                            logger.info("[outlook-otp] Graph token 过期，重新刷新")
                            access_token = self._access_token()
                            messages = []
                        else:
                            body = exc.read().decode("utf-8", errors="replace")[:200]
                            logger.warning(f"[outlook-otp] Graph {folder} HTTP {exc.code}: {body}")
                            graph_fallback_errors += 1
                            messages = []
                    except Exception as exc:
                        logger.warning(f"[outlook-otp] Graph {folder} 读取失败: {exc}")
                        if _is_transport_error(exc):
                            graph_transport_errors += 1
                            graph_fallback_errors += 1
                        messages = []

                    for message in messages:
                        received = _parse_graph_time(message.get("receivedDateTime"))
                        if received and received < accept_after:
                            continue
                        code = extract_otp_from_message(message)
                        if code:
                            if code in ignored:
                                logger.info(f"[outlook-otp] 跳过已失败 OTP email={target} folder={folder}")
                                continue
                            logger.info(f"[outlook-otp] 收到 OTP email={target} folder={folder}")
                            return code

                outlook_errors = 0
                if graph_fallback_errors:
                    try:
                        # The reference extension tries Outlook REST v2 before IMAP;
                        # some imported Outlook tokens can read mail there when Graph is flaky.
                        outlook_access_token = outlook_access_token or self._access_token("outlook")
                        for folder in MAIL_FOLDERS:
                            try:
                                messages = self._outlook_folder_messages(folder, outlook_access_token)
                            except (urllib.error.HTTPError, HttpStatusError) as exc:
                                if exc.code in (401, 403):
                                    logger.info("[outlook-otp] Outlook API token 过期，重新刷新")
                                    outlook_access_token = self._access_token("outlook")
                                    messages = []
                                else:
                                    body = exc.read().decode("utf-8", errors="replace")[:200]
                                    logger.warning(f"[outlook-otp] Outlook API {folder} HTTP {exc.code}: {body}")
                                    outlook_errors += 1
                                    messages = []
                            except Exception as exc:
                                logger.warning(f"[outlook-otp] Outlook API {folder} 读取失败: {exc}")
                                if _is_transport_error(exc):
                                    outlook_errors += 1
                                messages = []

                            for message in messages:
                                received = _parse_graph_time(message.get("receivedDateTime"))
                                if received and received < accept_after:
                                    continue
                                code = extract_otp_from_message(message)
                                if code:
                                    if code in ignored:
                                        logger.info(f"[outlook-otp] Outlook API 跳过已失败 OTP email={target} folder={folder}")
                                        continue
                                    logger.info(f"[outlook-otp] Outlook API 收到 OTP email={target} folder={folder}")
                                    return code
                    except Exception as exc:
                        outlook_errors += 1
                        logger.warning(f"[outlook-otp] Outlook API fallback 初始化失败: {exc}")

                if graph_transport_errors or outlook_errors:
                    try:
                        code = self._imap_poll_once(target, accept_after, ignored_codes=ignored)
                        if code:
                            return code
                        logger.info("[outlook-otp] Graph/Outlook API 不稳定，已尝试 IMAP fallback，本轮未命中 OTP")
                    except Exception as exc:
                        logger.warning(f"[outlook-otp] IMAP fallback 读取失败: {exc}")

                now = time.time()
                if now - last_log_at >= 30:
                    logger.info(f"[outlook-otp] 轮询中 email={target} 已等 {int(now - start)}s")
                    last_log_at = now
                time.sleep(self.poll_interval_s)

            raise TimeoutError(f"OutlookOtpProvider: 等 OTP 超时 {timeout}s email={target}")
        finally:
            self._restore_outlook_network_mode(restore_mode)
