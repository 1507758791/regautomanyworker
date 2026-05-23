"""Email OTP relay for OpenAI login flows started by the WebUI."""
from __future__ import annotations

import email as email_lib
import html
import imaplib
import json
import os
import re
import sqlite3
import ssl
import time
from datetime import datetime
from datetime import timezone
from email.header import decode_header
from email.utils import parsedate_to_datetime
from pathlib import Path

from . import wa_relay
from .db import get_db


_STATE_KEY = "email_otp_state"
_X7_MAIN_FORWARD_EMAIL = "2877328244@qq.com"
_ICLOUD_DOMAINS = {"icloud.com", "me.com", "mac.com"}
_MAILBOX_FALLBACKS = (
    "INBOX",
    "Junk",
    "Junk Email",
    "Junk E-mail",
    "Spam",
    "Bulk Mail",
    "Archive",
    "All Mail",
    "Deleted Messages",
    "Trash",
    "垃圾邮件",
    "垃圾郵件",
    "垃圾桶",
    "迷惑メール",
    "迷惑邮件",
)
_EMAIL_RE = re.compile(r"([A-Za-z0-9._%+\-]{1,128}@[A-Za-z0-9.\-]+\.[A-Za-z]{2,})")
_OTP_RE = re.compile(r"(?<!\d)(\d{6})(?!\d)")
_OTP_SPACED_RE = re.compile(r"(?<!\d)(\d(?:[\s\-\u200b\u200c\u200d\u2060]*\d){5})(?!\d)")
_INTERNALDATE_RE = re.compile(r'INTERNALDATE\s+"([^"]+)"', re.IGNORECASE)
_SINCE_CLOCK_SKEW_S = 2.0
_DEFAULT_SCAN_LIMIT = 300
_INBOX_KEYWORDS = ("inbox", "收件", "收件箱", "收件匣", "受信", "受信トレイ")
_JUNK_KEYWORDS = ("junk", "spam", "bulk", "trash", "垃圾", "迷惑")
_FALLBACK_KEYWORDS = ("deleted", "trash", "bin", "archive", "all mail", "allmail", "已删除", "已刪除", "归档", "封存", "所有邮件", "所有郵件")


def otp_url() -> str:
    base = wa_relay.internal_base_url()
    return f"{base}/api/run/email-otp/latest?token={wa_relay.relay_token()}"


def _read_state() -> dict:
    data = get_db().get_runtime_json(_STATE_KEY, {})
    return data if isinstance(data, dict) else {}


def _write_state(data: dict) -> None:
    get_db().set_runtime_json(_STATE_KEY, data if isinstance(data, dict) else {})


def _decode_mime_words(value: str | None) -> str:
    if not value:
        return ""
    chunks: list[str] = []
    for text, charset in decode_header(value):
        if isinstance(text, bytes):
            enc = charset or "utf-8"
            try:
                chunks.append(text.decode(enc, errors="replace"))
            except LookupError:
                chunks.append(text.decode("utf-8", errors="replace"))
        else:
            chunks.append(text)
    return "".join(chunks).strip()


def _normalize_text(raw: str) -> str:
    value = html.unescape(raw or "")
    value = re.sub(r"<script\b[^>]*>.*?</script>", " ", value, flags=re.I | re.S)
    value = re.sub(r"<style\b[^>]*>.*?</style>", " ", value, flags=re.I | re.S)
    value = re.sub(r"<[^>]+>", " ", value)
    return re.sub(r"\s+", " ", value).strip()


def _extract_text(msg: email_lib.message.Message) -> str:
    parts: list[str] = []
    if msg.is_multipart():
        payloads = msg.walk()
    else:
        payloads = [msg]

    for part in payloads:
        content_type = part.get_content_type()
        disposition = (part.get("Content-Disposition") or "").lower()
        if "attachment" in disposition or content_type not in {"text/plain", "text/html"}:
            continue
        payload = part.get_payload(decode=True)
        if not payload:
            continue
        charset = part.get_content_charset() or "utf-8"
        try:
            text = payload.decode(charset, errors="replace")
        except LookupError:
            text = payload.decode("utf-8", errors="replace")
        parts.append(_normalize_text(text))
    return _normalize_text(" ".join(parts))


def _extract_alias_candidates(msg: email_lib.message.Message) -> set[str]:
    aliases: set[str] = set()
    for header_name in (
        "To",
        "Cc",
        "Delivered-To",
        "X-Original-To",
        "Envelope-To",
        "X-Forwarded-To",
        "Reply-To",
    ):
        for raw_value in msg.get_all(header_name, []):
            decoded = _decode_mime_words(raw_value or "")
            for matched in _EMAIL_RE.findall(decoded):
                aliases.add(matched.lower())
    return aliases


def _message_mentions_target(msg: email_lib.message.Message, text: str, target: str) -> bool:
    """Return True when a forwarded mail still references the original alias."""
    target = str(target or "").strip().lower()
    if not target:
        return False
    haystack = [text or ""]
    for header_name in (
        "To",
        "Cc",
        "Delivered-To",
        "X-Original-To",
        "Envelope-To",
        "X-Forwarded-To",
        "Reply-To",
        "Subject",
    ):
        for raw_value in msg.get_all(header_name, []):
            haystack.append(_decode_mime_words(raw_value or ""))
    return target in "\n".join(haystack).lower()


def _extract_otp(text: str) -> str:
    direct = _OTP_RE.search(text or "")
    if direct:
        return direct.group(1)
    spaced = _OTP_SPACED_RE.search(text or "")
    if not spaced:
        return ""
    digits = re.sub(r"\D", "", spaced.group(1))
    return digits if len(digits) == 6 else ""


def _parse_mail_datetime(msg: email_lib.message.Message, meta: bytes | str = b"") -> float:
    meta_text = meta.decode("utf-8", "ignore") if isinstance(meta, bytes) else str(meta or "")
    m = _INTERNALDATE_RE.search(meta_text)
    candidates = [m.group(1) if m else "", msg.get("Date", "")]
    for raw in candidates:
        if not raw:
            continue
        try:
            dt = parsedate_to_datetime(raw)
        except Exception:
            continue
        if dt.tzinfo is None:
            dt = dt.replace(tzinfo=timezone.utc)
        return dt.astimezone(timezone.utc).timestamp()
    return time.time()


def _x7_project_root() -> Path:
    configured = (os.getenv("X7_ICLOUD_PROJECT_ROOT") or os.getenv("X7_PROJECT_ROOT") or "").strip()
    candidates = []
    if configured:
        candidates.append(Path(configured).expanduser())
    candidates.append(Path(__file__).resolve().parents[2] / "external" / "X7-iCloud" / "X7")
    candidates.append(Path.home() / "Downloads" / "soft" / "X7-iCloud" / "X7")
    candidates.append(Path.home() / ".trae-cn" / "mcps" / "s_X7-iCloud普号注册机-d04b204e" / "X7")
    for candidate in candidates:
        if (candidate / "config.json").exists() or (candidate / "data" / "icloud" / "icloud.sqlite3").exists():
            return candidate
    return candidates[0]


def _is_truthy(value) -> bool:
    if isinstance(value, bool):
        return value
    if isinstance(value, (int, float)):
        return value != 0
    return str(value or "").strip().lower() in {"1", "true", "yes", "y", "on"}


def _load_x7_forward_config() -> dict:
    root = _x7_project_root()
    cfg_path = root / "config.json"
    cfg = {}
    if cfg_path.exists():
        try:
            cfg = json.loads(cfg_path.read_text(encoding="utf-8"))
        except Exception:
            cfg = {}
    forward = cfg.get("mail_forward") if isinstance(cfg.get("mail_forward"), dict) else {}
    enabled = _is_truthy(forward.get("enabled", True))
    login_email = (
        os.getenv("WEBUI_ICLOUD_FORWARD_EMAIL")
        or str(forward.get("login_email") or "").strip()
        or _X7_MAIN_FORWARD_EMAIL
    )
    login_secret = os.getenv("WEBUI_ICLOUD_FORWARD_SECRET") or str(forward.get("login_secret") or "").strip()
    host = os.getenv("WEBUI_ICLOUD_FORWARD_HOST") or str(forward.get("host") or "imap.qq.com").strip()
    try:
        port = int(os.getenv("WEBUI_ICLOUD_FORWARD_PORT") or forward.get("port") or 993)
    except Exception:
        port = 993
    if not enabled or not login_email or not login_secret or not host:
        return {}
    return {
        "project_root": str(root),
        "email": login_email,
        "secret": login_secret.replace(" ", ""),
        "host": host,
        "port": max(1, port),
    }


def _is_x7_icloud_alias(email_addr: str) -> bool:
    target = str(email_addr or "").strip().lower()
    if "@" not in target:
        return False
    domain = target.rsplit("@", 1)[1]
    if domain in _ICLOUD_DOMAINS:
        return True

    db_path = _x7_project_root() / "data" / "icloud" / "icloud.sqlite3"
    if not db_path.exists():
        return False
    try:
        with sqlite3.connect(str(db_path), timeout=5) as conn:
            row = conn.execute(
                "SELECT 1 FROM aliases WHERE lower(alias_email) = lower(?) LIMIT 1",
                (target,),
            ).fetchone()
        return row is not None
    except Exception:
        return False


def _resolve_mailboxes(client: imaplib.IMAP4_SSL) -> list[str]:
    names_by_key: dict[str, str] = {}
    try:
        status, payload = client.list()
    except Exception:
        status, payload = "NO", None
    if status == "OK" and payload:
        for raw in payload:
            text = raw.decode("utf-8", "ignore") if isinstance(raw, bytes) else str(raw)
            chunks = text.split()
            mailbox = text.rsplit(' "/" ', 1)[-1].strip() if ' "/" ' in text else (chunks[-1].strip() if chunks else "")
            mailbox = mailbox.strip().strip('"')
            if mailbox:
                names_by_key.setdefault(mailbox.lower(), mailbox)

    resolved: list[str] = []
    seen: set[str] = set()

    def push(mailbox: str) -> None:
        name = str(mailbox or "").strip()
        key = name.lower()
        if not name or key in seen:
            return
        seen.add(key)
        resolved.append(name)

    names = list(names_by_key.values())
    for preferred in _MAILBOX_FALLBACKS:
        actual = names_by_key.get(preferred.lower())
        if actual:
            push(actual)
    for mailbox in names:
        if any(token in mailbox.lower() for token in _INBOX_KEYWORDS):
            push(mailbox)
    for mailbox in names:
        if any(token in mailbox.lower() for token in _JUNK_KEYWORDS):
            push(mailbox)
    for mailbox in names:
        if any(token in mailbox.lower() for token in _FALLBACK_KEYWORDS):
            push(mailbox)
    for mailbox in names:
        push(mailbox)
    return resolved or ["INBOX"]


def _select_mailbox(client: imaplib.IMAP4_SSL, mailbox: str) -> bool:
    candidates = [mailbox]
    if " " in mailbox and not (mailbox.startswith('"') and mailbox.endswith('"')):
        candidates.append(f'"{mailbox}"')
    for name in candidates:
        try:
            status, _ = client.select(name)
        except Exception:
            continue
        if status == "OK":
            return True
    return False


def _imap_since_criterion(since: float) -> tuple[str, ...]:
    cutoff = float(since or 0.0) - 24 * 3600
    if cutoff <= 0:
        return ("ALL",)
    dt = datetime.fromtimestamp(max(0.0, cutoff), tz=timezone.utc)
    return ("SINCE", dt.strftime("%d-%b-%Y"))


def _record_auto_poll_status(state: dict, target: str, **updates) -> None:
    auto_poll = state.get("auto_poll") if isinstance(state.get("auto_poll"), dict) else {}
    poll_meta = auto_poll.get(target) if isinstance(auto_poll.get(target), dict) else {}
    poll_meta.update(updates)
    auto_poll[target] = poll_meta
    state["auto_poll"] = auto_poll


def _search_openai_candidates(client: imaplib.IMAP4_SSL) -> tuple[list[bytes], bool]:
    """Return candidate IDs, preferring UID SEARCH from OpenAI for speed."""
    try:
        status, payload = client.uid("search", None, '(FROM "openai")')
    except Exception:
        status, payload = "NO", None
    if status == "OK" and payload and payload[0]:
        return list(payload[0].split()), True
    return [], False


def _search_recent_candidates(client: imaplib.IMAP4_SSL, since: float) -> list[bytes]:
    try:
        status, payload = client.search(None, *_imap_since_criterion(since))
    except Exception:
        status, payload = "NO", None
    if status == "OK" and payload and payload[0]:
        return list(payload[0].split())
    return []


def _fetch_message(client: imaplib.IMAP4_SSL, message_id: bytes, *, uid_mode: bool) -> tuple[bytes, bytes | str]:
    if uid_mode:
        status, data = client.uid("fetch", message_id, "(RFC822 INTERNALDATE)")
    else:
        status, data = client.fetch(message_id, "(RFC822 INTERNALDATE)")
    if status != "OK" or not data:
        return b"", b""
    for part in data:
        if isinstance(part, tuple) and len(part) >= 2 and isinstance(part[1], bytes):
            return part[1], part[0]
    return b"", b""


def _poll_x7_icloud_forward_otp(email_addr: str, since: float = 0.0) -> dict | None:
    target = str(email_addr or "").strip().lower()
    if not _is_x7_icloud_alias(target):
        return None
    cfg = _load_x7_forward_config()
    if not cfg:
        return None

    client = None
    newest: dict | None = None
    cutoff = max(0.0, float(since or 0.0) - 180.0)
    try:
        scan_limit = int(os.getenv("WEBUI_ICLOUD_FORWARD_SCAN_LIMIT", str(_DEFAULT_SCAN_LIMIT)) or _DEFAULT_SCAN_LIMIT)
    except Exception:
        scan_limit = _DEFAULT_SCAN_LIMIT
    scan_limit = max(80, min(scan_limit, 2000))
    try:
        client = imaplib.IMAP4_SSL(
            host=cfg["host"],
            port=int(cfg["port"]),
            timeout=int(os.getenv("WEBUI_ICLOUD_FORWARD_TIMEOUT", "12") or 12),
            ssl_context=ssl.create_default_context(),
        )
        client.login(cfg["email"], cfg["secret"])
        for mailbox in _resolve_mailboxes(client):
            if not _select_mailbox(client, mailbox):
                continue
            message_ids, uid_mode = _search_openai_candidates(client)
            if not message_ids:
                message_ids = _search_recent_candidates(client, since=since)
                uid_mode = False
            for message_id in reversed(message_ids[-scan_limit:]):
                try:
                    raw, meta = _fetch_message(client, message_id, uid_mode=uid_mode)
                except Exception:
                    continue
                if not raw:
                    continue
                msg = email_lib.message_from_bytes(raw)
                msg_ts = _parse_mail_datetime(msg, meta)
                if cutoff and msg_ts < cutoff:
                    continue
                aliases = _extract_alias_candidates(msg)
                subject = _decode_mime_words(msg.get("Subject", ""))
                sender = _decode_mime_words(msg.get("From", ""))
                text = f"{subject}\n{sender}\n{_extract_text(msg)}"
                if aliases and target not in aliases and not _message_mentions_target(msg, text, target):
                    continue
                if "openai" not in text.lower():
                    continue
                code = _extract_otp(text)
                if not code:
                    continue
                item = {
                    "email": target,
                    "otp": code,
                    "ts": msg_ts,
                    "source": "x7_icloud_forward",
                }
                if not newest or msg_ts > float(newest.get("ts") or 0.0):
                    newest = item
                return item
            try:
                client.close()
            except Exception:
                pass
    except Exception:
        return None
    finally:
        if client is not None:
            try:
                client.logout()
            except Exception:
                pass
    return newest


def _store_latest_item(state: dict, target: str, item: dict) -> None:
    latest_by_email = state.get("latest_by_email") if isinstance(state.get("latest_by_email"), dict) else {}
    history = state.get("history") if isinstance(state.get("history"), list) else []
    latest_by_email[target] = item
    history.append(item)
    state.update({
        "latest": item,
        "latest_by_email": latest_by_email,
        "history": history[-50:],
        "updated_at": time.time(),
    })


def submit_manual_otp(email: str, value: str) -> dict:
    code = "".join(ch for ch in str(value or "").strip() if ch.isalnum())
    target = str(email or "").strip().lower()
    if not code:
        raise ValueError("邮箱验证码为空")
    if not target:
        raise ValueError("邮箱为空")

    item = {
        "email": target,
        "otp": code,
        "ts": time.time(),
        "source": "manual_webui",
    }
    state = _read_state()
    _store_latest_item(state, target, item)
    _write_state(state)
    return item


def latest_otp(email: str, since: float = 0.0, ignored_codes: set[str] | None = None) -> dict | None:
    target = str(email or "").strip().lower()
    if not target:
        return None
    ignored = {str(code).strip() for code in (ignored_codes or set()) if str(code).strip()}
    state = _read_state()
    latest_by_email = state.get("latest_by_email") or {}
    if not isinstance(latest_by_email, dict):
        latest_by_email = {}
    item = latest_by_email.get(target) or {}
    if isinstance(item, dict) and item.get("otp"):
        try:
            ts = float(item.get("ts") or 0.0)
        except Exception:
            ts = 0.0
        # IMAP INTERNALDATE only has second precision, while the caller's
        # issued_after marker includes fractional seconds. Accept a tiny skew so
        # a code delivered in the same second is not discarded as stale.
        if (not since or ts + _SINCE_CLOCK_SKEW_S >= since) and str(item.get("otp") or "").strip() not in ignored:
            return item

    auto_poll = state.get("auto_poll") if isinstance(state.get("auto_poll"), dict) else {}
    poll_meta = auto_poll.get(target) if isinstance(auto_poll.get(target), dict) else {}
    try:
        interval = float(os.getenv("WEBUI_ICLOUD_EMAIL_OTP_POLL_INTERVAL", "5") or 5)
    except Exception:
        interval = 5.0
    now = time.time()
    if now - float(poll_meta.get("last_checked") or 0.0) < max(0.0, interval):
        return None

    poll_meta["last_checked"] = now
    poll_meta["last_error"] = ""
    auto_poll[target] = poll_meta
    state["auto_poll"] = auto_poll
    auto_item = _poll_x7_icloud_forward_otp(target, since=since)
    if auto_item:
        if str(auto_item.get("otp") or "").strip() in ignored:
            _record_auto_poll_status(state, target, last_miss_at=time.time(), last_ignored_otp_at=time.time())
            _write_state(state)
            return None
        _store_latest_item(state, target, auto_item)
        _record_auto_poll_status(
            state,
            target,
            last_source=auto_item.get("source", ""),
            last_found_at=time.time(),
            last_found_ts=auto_item.get("ts", 0),
            last_error="",
        )
        _write_state(state)
        return auto_item
    _record_auto_poll_status(state, target, last_miss_at=time.time())
    _write_state(state)
    return None
