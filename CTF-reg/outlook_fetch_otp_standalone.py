#!/usr/bin/env python3
"""Standalone Outlook OTP fetcher for OpenAI/ChatGPT verification emails.

Fill the CONFIG block below, then run:
    python3 CTF-reg/outlook_fetch_otp_standalone.py
"""
from __future__ import annotations

import html
import imaplib
import json
import logging
import os
import re
import ssl
import time
import urllib.error
import urllib.parse
import urllib.request
from datetime import datetime
from email import message_from_bytes
from email.header import decode_header
from email.policy import default as email_default_policy
from typing import Any


# ──────────────────────────────────────────────────────────────────────────────
# CONFIG: 只改这里
# ──────────────────────────────────────────────────────────────────────────────
# 方式 A：直接粘贴一整行，格式：邮箱----密码----clientid----令牌
OUTLOOK_ACCOUNT_LINE = "NavalFissori168@hotmail.com----DWZwjFZ6----9e5f94bc-e8a4-4e73-b8be-63364c29d753----M.C525_BAY.0.U.-CiqIcqxmG4qsN9WlkIL!utaQGjKEgzCnvUEbLn8B4M72kvYsMdQBiiNDjv5HLaON4!zysF3gEBAra0gf!LsfXYsF5Y7AQ**2!oyeqgRU50nTDddhixtRRSxFYIwRculuxP4Sb0iZcuyauNcA21gokdmvSy87SVQolsjcTo4OFx8Xy9VHW3X28TOh6l!SmyJuquiZ0b7V5dZggxNsx7a!TeiMfbb7YdnfQbCvPrl4LcbqHk2bbXj*!X6yfEcajTcl2fjDh22TsSmnCILAVHtErwjreLXbFbIv5!H97B*!8cEybo5MF1Z*ckZhl624JHpCVtSEPOsx!Qq78Jgtwqle*7OOxG7qKV!liGrwP1lePmyZUQAzK2XzXoeB6e7bUp81MoQJzSLXwKX0Bloi6tOdnnOpl6Mv*Hffk1VCx!dLfPTiw51cRBOUPADJPguGOSTn4f35Gui!NHoUFxrr0ANP3aU$"

# 方式 B：如果不想用一整行，就分别填写下面四项。
OUTLOOK_EMAIL = ""
OUTLOOK_PASSWORD = ""
CLIENT_ID = ""
REFRESH_TOKEN = ""

# 代理可留空；如果你本机 Clash mixed-port 是 7801，就填这个。
HTTP_PROXY = "http://127.0.0.1:7801"

# 通常留空，脚本会用 OUTLOOK_EMAIL。若注册邮箱和收件邮箱不同，可填目标邮箱。
TARGET_EMAIL = ""

TIMEOUT_SECONDS = 180
POLL_INTERVAL_SECONDS = 2

# 为了避免拿到旧验证码，只接受最近 N 秒内的邮件。调试历史邮件可改大。
ACCEPT_EMAIL_AFTER_SECONDS_AGO = 600

# Graph 全部失败时尝试 IMAP fallback。一般保持 True。
ENABLE_IMAP_FALLBACK = True


GRAPH_BASE = "https://graph.microsoft.com/v1.0"
TOKEN_ENDPOINTS = (
    "https://login.microsoftonline.com/consumers/oauth2/v2.0/token",
    "https://login.live.com/oauth20_token.srf",
    "https://login.microsoftonline.com/common/oauth2/v2.0/token",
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
MAIL_FOLDERS = ("inbox", "junkemail", "deleteditems")
IMAP_HOSTS = ("outlook.office365.com", "outlook.live.com", "imap-mail.outlook.com")
IMAP_FOLDERS = ("INBOX", "Junk", "Deleted Items", "Trash")
OTP_RE = re.compile(r"(?<!\d)(\d[\s-]?\d[\s-]?\d[\s-]?\d[\s-]?\d[\s-]?\d)(?!\d)")

try:
    from curl_cffi import requests as curl_requests
except Exception:
    curl_requests = None

try:
    import requests as plain_requests
except Exception:
    plain_requests = None


logging.basicConfig(
    level=logging.INFO,
    format="%(asctime)s [%(levelname)s] %(message)s",
    datefmt="%H:%M:%S",
)
logger = logging.getLogger("outlook-otp")


class HttpStatusError(RuntimeError):
    """Normalize fallback HTTP client errors so one handler can log them."""

    def __init__(self, status_code: int, body: str, url: str):
        self.code = int(status_code)
        self.body = body
        self.url = url
        super().__init__(f"HTTP {self.code}: {body[:200]}")

    def read(self) -> bytes:
        return self.body.encode("utf-8", errors="replace")


def text(value: Any) -> str:
    """Convert loose config and API values to trimmed strings."""
    if value is None:
        return ""
    return str(value).strip()


def html_to_text(value: str) -> str:
    """Turn Graph HTML/plain body content into searchable text."""
    stripped = re.sub(r"<[^>]+>", " ", value or "")
    return html.unescape(re.sub(r"\s+", " ", stripped)).strip()


def decode_header_value(value: str) -> str:
    """Decode MIME encoded email headers before OTP matching."""
    parts: list[str] = []
    for item, charset in decode_header(value or ""):
        if isinstance(item, bytes):
            parts.append(item.decode(charset or "utf-8", errors="replace"))
        else:
            parts.append(str(item))
    return "".join(parts).strip()


def parse_graph_time(value: Any) -> float:
    """Parse Microsoft Graph ISO timestamps into epoch seconds."""
    raw = text(value)
    if not raw:
        return 0.0
    try:
        if raw.endswith("Z"):
            raw = raw[:-1] + "+00:00"
        return datetime.fromisoformat(raw).timestamp()
    except Exception:
        return 0.0


def normalize_proxy_url(value: str) -> str:
    """Use socks5h for DNS-through-proxy when a SOCKS proxy is configured."""
    raw = text(value)
    if raw.startswith("socks5://"):
        return "socks5h://" + raw[len("socks5://"):]
    return raw


def urllib_proxy_map(proxy_url: str) -> dict[str, str]:
    """urllib supports HTTP(S) proxies here; SOCKS goes through fallback clients."""
    if proxy_url.startswith(("http://", "https://")):
        return {"http": proxy_url, "https": proxy_url}
    return {}


def requests_proxy_map(proxy_url: str) -> dict[str, str] | None:
    """requests/curl_cffi share this proxy mapping shape."""
    if not proxy_url:
        return None
    return {"http": proxy_url, "https": proxy_url}


def load_config_from_top_block() -> dict[str, str]:
    """Read either the one-line account format or the four explicit fields."""
    line = text(OUTLOOK_ACCOUNT_LINE)
    if line:
        parts = [part.strip() for part in line.split("----")]
        if len(parts) != 4:
            raise SystemExit("OUTLOOK_ACCOUNT_LINE 格式错误，应为: 邮箱----密码----clientid----令牌")
        email, password, client_id, refresh_token = parts
        return {
            "email": email,
            "password": password,
            "client_id": client_id,
            "refresh_token": refresh_token,
        }

    return {
        "email": OUTLOOK_EMAIL,
        "password": OUTLOOK_PASSWORD,
        "client_id": CLIENT_ID,
        "refresh_token": REFRESH_TOKEN,
    }


def is_transport_error(exc: Exception) -> bool:
    """Only retry with fallback HTTP stacks for network/TLS style failures."""
    if isinstance(exc, (ssl.SSLError, TimeoutError, OSError, urllib.error.URLError)):
        return True
    low = str(exc).lower()
    return any(s in low for s in ("unexpected_eof", "eof occurred", "reset", "timed out", "tls", "ssl"))


def json_from_response(response: Any, url: str) -> dict[str, Any]:
    """Parse JSON and raise a small error for non-2xx fallback responses."""
    status = int(getattr(response, "status_code", 200) or 200)
    body = getattr(response, "text", "") or ""
    if status >= 400:
        raise HttpStatusError(status, body, url)
    try:
        payload = response.json()
    except Exception:
        payload = json.loads(body)
    return payload if isinstance(payload, dict) else {}


class OutlookOtpFetcher:
    """Directly poll one Outlook mailbox using configured OAuth credentials."""

    def __init__(self, *, email: str, password: str, client_id: str, refresh_token: str, proxy: str = ""):
        self.email = text(email).lower()
        self.password = text(password)
        self.client_id = text(client_id)
        self.refresh_token = text(refresh_token)
        self.proxy = normalize_proxy_url(proxy)
        self.request_proxies = requests_proxy_map(self.proxy)
        self.opener = urllib.request.build_opener(
            urllib.request.ProxyHandler(urllib_proxy_map(self.proxy))
        )

    def validate_config(self) -> None:
        """Fail early with clear messages before making network requests."""
        missing = []
        if not self.email or "@" not in self.email:
            missing.append("OUTLOOK_EMAIL")
        if not self.client_id:
            missing.append("CLIENT_ID")
        if not self.refresh_token:
            missing.append("REFRESH_TOKEN")
        if missing:
            raise SystemExit("请先在脚本顶部填写: " + ", ".join(missing))

    def request_json(
        self,
        method: str,
        url: str,
        *,
        headers: dict[str, str],
        data: bytes | None = None,
        timeout: int = 20,
    ) -> dict[str, Any]:
        """Request JSON with urllib first, then curl_cffi/requests as fallback."""
        req = urllib.request.Request(url, data=data, headers=headers, method=method)
        try:
            with self.opener.open(req, timeout=timeout) as resp:
                return json.loads(resp.read().decode("utf-8"))
        except (urllib.error.HTTPError, HttpStatusError):
            raise
        except Exception as first_error:
            if not is_transport_error(first_error):
                raise
            logger.debug("urllib %s failed, trying fallback: %s", method, first_error)

        if curl_requests is not None:
            try:
                response = curl_requests.request(
                    method,
                    url,
                    data=data,
                    headers=headers,
                    timeout=timeout,
                    impersonate="chrome124",
                    proxies=self.request_proxies,
                )
                return json_from_response(response, url)
            except (urllib.error.HTTPError, HttpStatusError):
                raise
            except Exception as exc:
                logger.debug("curl_cffi fallback failed: %s", exc)

        if plain_requests is not None:
            try:
                response = plain_requests.request(
                    method,
                    url,
                    data=data,
                    headers=headers,
                    timeout=timeout,
                    proxies=self.request_proxies,
                )
                return json_from_response(response, url)
            except (urllib.error.HTTPError, HttpStatusError):
                raise
            except Exception as exc:
                logger.debug("requests fallback failed: %s", exc)

        raise RuntimeError(f"HTTP 请求失败，且 fallback 不可用: {url}")

    def post_token(self, endpoint: str, scope: str) -> dict[str, Any]:
        """Refresh a Microsoft access token against one endpoint/scope pair."""
        data = {
            "client_id": self.client_id,
            "refresh_token": self.refresh_token,
            "grant_type": "refresh_token",
        }
        if scope:
            data["scope"] = scope
        return self.request_json(
            "POST",
            endpoint,
            headers={
                "Accept": "application/json",
                "Content-Type": "application/x-www-form-urlencoded",
            },
            data=urllib.parse.urlencode(data).encode("utf-8"),
            timeout=20,
        )

    def access_token(self, backend: str = "graph") -> str:
        """Try common Microsoft token endpoints/scopes used by imported Outlook accounts."""
        scopes = IMAP_TOKEN_SCOPES if backend == "imap" else TOKEN_SCOPES
        errors: list[str] = []
        for endpoint in TOKEN_ENDPOINTS:
            for scope in scopes:
                try:
                    payload = self.post_token(endpoint, scope)
                    token = text(payload.get("access_token"))
                    if token:
                        logger.info("Microsoft access_token 刷新成功 backend=%s endpoint=%s", backend, endpoint)
                        return token
                    errors.append(f"{endpoint}: no access_token")
                except (urllib.error.HTTPError, HttpStatusError) as exc:
                    body = exc.read().decode("utf-8", errors="replace")[:300]
                    errors.append(f"{endpoint}: HTTP {exc.code} {body}")
                except Exception as exc:
                    errors.append(f"{endpoint}: {exc}")
        raise RuntimeError("Outlook OAuth 刷新 access_token 失败: " + "; ".join(errors[-5:]))

    def graph_get(self, url: str, access_token: str) -> dict[str, Any]:
        """GET one Microsoft Graph endpoint."""
        return self.request_json(
            "GET",
            url,
            headers={
                "Authorization": f"Bearer {access_token}",
                "Accept": "application/json",
                "Prefer": 'outlook.body-content-type="text"',
            },
            timeout=20,
        )

    def folder_messages(self, folder: str, access_token: str) -> list[dict[str, Any]]:
        """Fetch recent messages from a Graph mail folder."""
        query = urllib.parse.urlencode({
            "$top": "25",
            "$orderby": "receivedDateTime desc",
            "$select": "id,subject,bodyPreview,body,receivedDateTime,from,toRecipients",
        })
        payload = self.graph_get(f"{GRAPH_BASE}/me/mailFolders/{folder}/messages?{query}", access_token)
        value = payload.get("value")
        return value if isinstance(value, list) else []

    def extract_otp_from_message(self, message: dict[str, Any]) -> str:
        """Return a six digit OpenAI/ChatGPT code from a Graph-style message."""
        subject = text(message.get("subject"))
        preview = text(message.get("bodyPreview"))
        body = message.get("body") if isinstance(message.get("body"), dict) else {}
        body_text = html_to_text(text(body.get("content")))
        haystack = "\n".join([subject, preview, body_text])
        low = haystack.lower()
        if not any(s in low for s in ("openai", "chatgpt", "auth.openai.com", "verification code")):
            return ""
        for match in OTP_RE.finditer(haystack):
            code = re.sub(r"\D", "", match.group(1))
            if len(code) == 6:
                return code
        return ""

    def imap_auth_oauth(self, imap_conn: imaplib.IMAP4_SSL, access_token: str) -> None:
        """Authenticate to Outlook IMAP with XOAUTH2."""
        auth_string = f"user={self.email}\x01auth=Bearer {access_token}\x01\x01"
        imap_conn.authenticate("XOAUTH2", lambda _: auth_string.encode("utf-8"))

    def open_imap(self) -> imaplib.IMAP4_SSL:
        """Open IMAP using OAuth first, then password as a last fallback."""
        access_token = self.access_token("imap")
        last_error: Exception | None = None
        for host in IMAP_HOSTS:
            try:
                conn = imaplib.IMAP4_SSL(host, 993, timeout=20)
                self.imap_auth_oauth(conn, access_token)
                logger.info("IMAP XOAUTH2 登录成功 host=%s", host)
                return conn
            except Exception as exc:
                last_error = exc
                logger.debug("IMAP XOAUTH2 登录失败 host=%s: %s", host, exc)
                try:
                    conn.logout()
                except Exception:
                    pass

            if self.password:
                try:
                    conn = imaplib.IMAP4_SSL(host, 993, timeout=20)
                    conn.login(self.email, self.password)
                    logger.info("IMAP password 登录成功 host=%s", host)
                    return conn
                except Exception as exc:
                    last_error = exc
                    logger.debug("IMAP password 登录失败 host=%s: %s", host, exc)
                    try:
                        conn.logout()
                    except Exception:
                        pass
        raise RuntimeError(f"Outlook IMAP 登录失败: {last_error}")

    def extract_email_text(self, raw: bytes) -> str:
        """Extract readable text from a raw RFC822 message."""
        msg = message_from_bytes(raw, policy=email_default_policy)
        parts: list[str] = [decode_header_value(msg.get("Subject", ""))]
        if msg.is_multipart():
            for part in msg.walk():
                ctype = part.get_content_type()
                disposition = str(part.get("Content-Disposition") or "").lower()
                if "attachment" in disposition or ctype not in ("text/plain", "text/html"):
                    continue
                content = part.get_content()
                parts.append(html_to_text(content) if ctype == "text/html" else str(content))
        else:
            content = msg.get_content()
            parts.append(html_to_text(content) if msg.get_content_type() == "text/html" else str(content))
        return "\n".join(part for part in parts if part)

    def imap_poll_once(self, target: str, accept_after: float) -> str:
        """Scan recent IMAP messages once for an OTP."""
        conn = self.open_imap()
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
                        raw = next((item[1] for item in msg_data or [] if isinstance(item, tuple) and item[1]), None)
                        if not raw:
                            continue
                        message = {
                            "subject": "",
                            "bodyPreview": self.extract_email_text(raw),
                            "body": {"content": ""},
                        }
                        code = self.extract_otp_from_message(message)
                        if code:
                            logger.info("IMAP 收到 OTP target=%s folder=%s", target, folder)
                            return code
                except Exception as exc:
                    logger.debug("IMAP folder=%s 查询失败: %s", folder, exc)
        finally:
            try:
                conn.logout()
            except Exception:
                pass
        return ""

    def wait_for_otp(self, target_email: str, timeout: int, poll_interval: float, accept_after: float) -> str:
        """Poll Graph folders until a fresh OTP appears, with optional IMAP fallback."""
        target = text(target_email).lower() or self.email
        access_token = self.access_token("graph")
        deadline = time.time() + max(1, int(timeout))
        last_log_at = 0.0
        logger.info("开始等待 OTP target=%s timeout=%ss proxy=%s", target, timeout, self.proxy or "none")

        while time.time() < deadline:
            graph_transport_errors = 0
            for folder in MAIL_FOLDERS:
                try:
                    messages = self.folder_messages(folder, access_token)
                except (urllib.error.HTTPError, HttpStatusError) as exc:
                    if exc.code in (401, 403):
                        logger.info("Graph token 过期，重新刷新")
                        access_token = self.access_token("graph")
                        messages = []
                    else:
                        logger.warning("Graph %s HTTP %s: %s", folder, exc.code, exc.read().decode(errors="replace")[:200])
                        messages = []
                except Exception as exc:
                    logger.warning("Graph %s 读取失败: %s", folder, exc)
                    if is_transport_error(exc):
                        graph_transport_errors += 1
                    messages = []

                for message in messages:
                    received = parse_graph_time(message.get("receivedDateTime"))
                    if received and received < accept_after:
                        continue
                    code = self.extract_otp_from_message(message)
                    if code:
                        logger.info("Graph 收到 OTP target=%s folder=%s", target, folder)
                        return code

            if graph_transport_errors and ENABLE_IMAP_FALLBACK:
                try:
                    code = self.imap_poll_once(target, accept_after)
                    if code:
                        return code
                except Exception as exc:
                    logger.warning("IMAP fallback 失败: %s", exc)

            now = time.time()
            if now - last_log_at >= 15:
                logger.info("等待中，已等待 %ss", int(now - (deadline - timeout)))
                last_log_at = now
            time.sleep(max(1.0, float(poll_interval)))

        raise TimeoutError(f"等待 OTP 超时 {timeout}s target={target}")


def main() -> int:
    """Entrypoint that prints only the final OTP on success."""
    cfg = load_config_from_top_block()
    fetcher = OutlookOtpFetcher(
        email=cfg["email"],
        password=cfg["password"],
        client_id=cfg["client_id"],
        refresh_token=cfg["refresh_token"],
        proxy=HTTP_PROXY,
    )
    fetcher.validate_config()
    accept_after = time.time() - max(0, int(ACCEPT_EMAIL_AFTER_SECONDS_AGO))
    try:
        code = fetcher.wait_for_otp(
            target_email=TARGET_EMAIL or OUTLOOK_EMAIL,
            timeout=TIMEOUT_SECONDS,
            poll_interval=POLL_INTERVAL_SECONDS,
            accept_after=accept_after,
        )
    except Exception as exc:
        logger.error("获取 OTP 失败: %s", exc)
        return 1

    print(f"OTP={code}", flush=True)
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
