"""Helpers for the X7 iCloud text pool used by WebUI email OTP flows."""
from __future__ import annotations

import os
import re
from pathlib import Path

from . import email_otp, outlook_otp_config


def is_enabled() -> bool:
    """Return whether Step04 selected the iCloud alias pool."""
    return outlook_otp_config.is_icloud_enabled()


def project_root() -> Path:
    """Use the same X7 project discovery as the forwarding mailbox reader."""
    return email_otp._x7_project_root()


def forward_configured() -> bool:
    """True when the forwarding mailbox can be used to receive iCloud OTP."""
    return bool(email_otp._load_x7_forward_config())


def _db_path() -> Path:
    return project_root() / "data" / "icloud" / "icloud.sqlite3"


def fresh_accounts_path() -> Path:
    configured = (
        os.getenv("WEBUI_ICLOUD_FRESH_ACCOUNTS_PATH")
        or os.getenv("X7_ICLOUD_FRESH_ACCOUNTS_PATH")
        or ""
    ).strip()
    if configured:
        return Path(configured).expanduser()
    return project_root() / "成功获取凭证" / "accounts全新邮箱.txt"


def registered_accounts_path() -> Path:
    configured = (
        os.getenv("WEBUI_ICLOUD_REGISTERED_ACCOUNTS_PATH")
        or os.getenv("X7_ICLOUD_REGISTERED_ACCOUNTS_PATH")
        or ""
    ).strip()
    if configured:
        return Path(configured).expanduser()
    return project_root() / "成功获取凭证" / "accounts已注册邮箱.txt"


def _count_emails(path: Path) -> int:
    if not path.exists():
        return 0
    try:
        text = path.read_text(encoding="utf-8", errors="ignore")
    except Exception:
        return 0
    return len(re.findall(r"[A-Za-z0-9._%+-]+@[A-Za-z0-9.-]+\.[A-Za-z]{2,}", text))


def pool_counts() -> dict[str, int]:
    """Return lightweight text-pool counts without exposing mailbox secrets."""
    available = _count_emails(fresh_accounts_path())
    registered = _count_emails(registered_accounts_path())
    return {"total": available + registered, "available": available, "registered": registered}


def available_count() -> int:
    """Count fresh iCloud emails available for a new OpenAI account binding."""
    return int(pool_counts().get("available") or 0)
