"""Runtime configuration for Outlook OTP account pools.

The wizard stores Outlook mailbox credentials in SQLite runtime_meta so the
registration subprocess can consume the same pool without passing secrets
through generated JSON config files.
"""
from __future__ import annotations

import time
from typing import Any

from .db import get_db


RUNTIME_KEY = "outlook_otp"
SOURCE_OUTLOOK = "outlook"
SOURCE_ICLOUD = "icloud"
SOURCE_CF_KV = "cf_kv"
AVAILABLE = "available"
IN_USE = "in_use"
USED = "used"
FAILED = "failed"
MAILBOX_SOURCES = {SOURCE_OUTLOOK, SOURCE_ICLOUD}


def _default_state() -> dict[str, Any]:
    """Return the disabled default state used when the wizard has not opted in."""
    return {"source": SOURCE_CF_KV, "enabled": False, "accounts": []}


def _text(value: Any) -> str:
    """Normalize loose wizard/database values to trimmed strings."""
    if value is None:
        return ""
    return str(value).strip()


def _normalize_account(row: dict[str, Any]) -> dict[str, Any]:
    """Keep account records stable even when older state is missing fields."""
    status = _text(row.get("status")) or AVAILABLE
    try:
        attempts = int(row.get("attempts") or 0)
    except Exception:
        attempts = 0
    account = {
        "email": _text(row.get("email")).lower(),
        "password": _text(row.get("password")),
        "client_id": _text(row.get("client_id")),
        "refresh_token": _text(row.get("refresh_token")),
        "status": status,
        "attempts": max(attempts, 0),
        "last_error": _text(row.get("last_error")),
    }
    if row.get("checked_out_at"):
        account["checked_out_at"] = float(row.get("checked_out_at") or 0)
    if row.get("updated_at"):
        account["updated_at"] = float(row.get("updated_at") or 0)
    return account


def parse_accounts_text(text: str) -> list[dict[str, Any]]:
    """Parse `邮箱----密码----clientid----令牌` rows into available accounts."""
    accounts: list[dict[str, Any]] = []
    for line_no, raw in enumerate((text or "").splitlines(), start=1):
        line = raw.strip()
        if not line or line.startswith("#"):
            continue
        parts = [part.strip() for part in line.split("----")]
        if len(parts) != 4:
            raise ValueError(f"第 {line_no} 行格式错误，应为 邮箱----密码----clientid----令牌")
        email, password, client_id, refresh_token = parts
        if "@" not in email:
            raise ValueError(f"第 {line_no} 行邮箱无效: {email}")
        if not client_id or not refresh_token:
            raise ValueError(f"第 {line_no} 行 clientid/令牌不能为空")
        accounts.append(
            {
                "email": email.lower(),
                "password": password,
                "client_id": client_id,
                "refresh_token": refresh_token,
                "status": AVAILABLE,
                "attempts": 0,
                "last_error": "",
            }
        )
    return accounts


def _account_identity(account: dict[str, Any]) -> tuple[str, str, str]:
    """Identify a mailbox row by the credential tuple entered in the wizard."""
    return (
        _text(account.get("email")).lower(),
        _text(account.get("client_id")),
        _text(account.get("refresh_token")),
    )


def _merge_preserved_account_states(accounts: list[dict[str, Any]]) -> list[dict[str, Any]]:
    """Keep consumed mailbox rows consumed when the wizard re-syncs unchanged text."""
    existing = {
        _account_identity(account): account
        for account in load_state().get("accounts", [])
        if isinstance(account, dict)
    }
    for account in accounts:
        old = existing.get(_account_identity(account))
        if not old:
            continue
        old_status = _text(old.get("status")).lower()
        if old_status not in {USED, FAILED}:
            continue
        account["status"] = old_status
        account["attempts"] = max(int(old.get("attempts") or 0), int(account.get("attempts") or 0))
        account["last_error"] = _text(old.get("last_error"))
        if old.get("updated_at"):
            account["updated_at"] = float(old.get("updated_at") or 0)
    return accounts


def _normalize_state(state: dict[str, Any] | None) -> dict[str, Any]:
    """Normalize persisted state so all callers see the same schema."""
    if not isinstance(state, dict):
        return _default_state()
    out = _default_state()
    source = _text(state.get("source")) or (SOURCE_OUTLOOK if state.get("enabled") else SOURCE_CF_KV)
    source = source.lower()
    out["source"] = source if source in {SOURCE_CF_KV, SOURCE_OUTLOOK, SOURCE_ICLOUD} else SOURCE_CF_KV
    out["enabled"] = bool(state.get("enabled")) and out["source"] in MAILBOX_SOURCES
    raw_accounts = state.get("accounts") if isinstance(state.get("accounts"), list) else []
    out["accounts"] = [_normalize_account(row) for row in raw_accounts if isinstance(row, dict)]
    if out["source"] == SOURCE_ICLOUD:
        # iCloud aliases live in the X7 SQLite pool, not in this Outlook account list.
        out["accounts"] = []
    return out


def load_state() -> dict[str, Any]:
    """Load Outlook OTP state from SQLite runtime_meta."""
    return _normalize_state(get_db().get_runtime_json(RUNTIME_KEY, _default_state()))


def save_state(state: dict[str, Any]) -> dict[str, Any]:
    """Persist normalized Outlook OTP state and return the saved structure."""
    clean = _normalize_state(state)
    get_db().set_runtime_json(RUNTIME_KEY, clean)
    return clean


def save_accounts_text(text: str, *, enabled: bool = True) -> dict[str, Any]:
    """Replace the Outlook pool with parsed rows from the wizard textarea."""
    accounts = _merge_preserved_account_states(parse_accounts_text(text)) if enabled else parse_accounts_text(text)
    return save_state(
        {
            "source": SOURCE_OUTLOOK if enabled else SOURCE_CF_KV,
            "enabled": bool(enabled),
            "accounts": accounts,
        }
    )


def sync_from_answers(answers: dict[str, Any]) -> dict[str, Any] | None:
    """Apply the wizard Step04 OTP source answer to runtime state."""
    if not isinstance(answers, dict):
        return None
    kv = answers.get("cloudflare_kv") if isinstance(answers.get("cloudflare_kv"), dict) else {}
    if not kv:
        return None
    source = _text(kv.get("otp_source") or SOURCE_CF_KV).lower()
    if source == SOURCE_OUTLOOK:
        return save_accounts_text(_text(kv.get("outlook_accounts_text")), enabled=True)
    if source == SOURCE_ICLOUD:
        return save_state({"source": SOURCE_ICLOUD, "enabled": True, "accounts": []})

    state = load_state()
    state["source"] = SOURCE_CF_KV
    state["enabled"] = False
    return save_state(state)


def sync_from_wizard_state() -> dict[str, Any] | None:
    """Load saved wizard answers and sync Step04 before health/start checks."""
    state = get_db().get_runtime_json("wizard_state", {})
    answers = state.get("answers") if isinstance(state, dict) else {}
    return sync_from_answers(answers if isinstance(answers, dict) else {})


def is_enabled() -> bool:
    """Return true only when Outlook is the selected OTP source."""
    state = load_state()
    return bool(state.get("enabled") and state.get("source") == SOURCE_OUTLOOK)


def is_icloud_enabled() -> bool:
    """Return true only when the X7 iCloud alias pool is the selected OTP source."""
    state = load_state()
    return bool(state.get("enabled") and state.get("source") == SOURCE_ICLOUD)


def available_count() -> int:
    """Count accounts that can still be checked out by a registration run."""
    consumed = _unavailable_emails()
    return sum(
        1
        for account in load_state().get("accounts", [])
        if account.get("status") == AVAILABLE
        and _text(account.get("email")).lower() not in consumed
        and account.get("client_id")
        and account.get("refresh_token")
    )


def _unavailable_emails() -> dict[str, str]:
    """Emails that should not be checked out for a new registration run."""
    consumed: dict[str, str] = {}
    try:
        db = get_db()
        for row in db.iter_registered_accounts():
            for key in ("email", "bound_email"):
                email = _text(row.get(key)).lower()
                if email and not email.endswith("@phone.local"):
                    consumed[email] = "already registered"

        for row in db.iter_pipeline_results():
            pay = row.get("payment") if isinstance(row.get("payment"), dict) else {}
            reg = row.get("registration") if isinstance(row.get("registration"), dict) else {}
            status = _text(pay.get("status") or row.get("status")).lower()
            email = _text(
                pay.get("email")
                or reg.get("email")
                or row.get("chatgpt_email")
                or row.get("email")
            ).lower()
            error = _text(pay.get("error") or row.get("error")).lower()
            if email and (status == "succeeded" or "user is already paid" in error):
                consumed[email] = "already paid"

        for row in db.iter_card_results():
            status = _text(row.get("status")).lower()
            email = _text(row.get("chatgpt_email") or row.get("email")).lower()
            error = _text(row.get("error")).lower()
            if email and (status == "succeeded" or "user is already paid" in error):
                consumed[email] = "already paid"
    except Exception:
        return {}
    return consumed


def checkout_account() -> dict[str, Any]:
    """Reserve the first available Outlook account for one registration attempt."""
    state = load_state()
    if not state.get("enabled"):
        raise RuntimeError("Outlook OTP 未启用")
    now = time.time()
    consumed = _unavailable_emails()
    for account in state.get("accounts", []):
        if account.get("status") != AVAILABLE:
            continue
        email = _text(account.get("email")).lower()
        if not email:
            continue
        if email in consumed:
            account["status"] = USED
            account["last_error"] = consumed[email]
            account["updated_at"] = now
            account.pop("checked_out_at", None)
            save_state(state)
            continue
        if not account.get("client_id") or not account.get("refresh_token"):
            continue
        account["status"] = IN_USE
        account["attempts"] = int(account.get("attempts") or 0) + 1
        account["checked_out_at"] = now
        account["updated_at"] = now
        save_state(state)
        return dict(account)
    raise RuntimeError("没有可用的 Outlook 邮箱账号")


def _is_permanent_account_failure(error: str) -> bool:
    """Classify failures that should burn an Outlook account instead of retrying."""
    text = _text(error).lower()
    return any(
        marker in text
        for marker in (
            "account_deactivated",
            "deleted or deactivated",
            "do not have an account",
            "user_already_exists",
            "account already exists for this email",
            "account deactivated",
            "account disabled",
            "account suspended",
            "invalid_grant",
            "aadsts70000",
            "refresh_token is not valid",
            "refresh_token' or 'assertion' is not valid",
            "invalid refresh token",
            "refresh token has expired",
            "refresh token has been revoked",
        )
    )


def release_account(email: str, *, success: bool, error: str = "") -> bool:
    """Mark a checked-out account used on success, or reusable on failure."""
    target = _text(email).lower()
    if not target:
        return False
    state = load_state()
    now = time.time()
    for account in state.get("accounts", []):
        if account.get("email") != target:
            continue
        permanent_failure = (not success) and _is_permanent_account_failure(error)
        # Do not resurrect a credential that a child process already proved bad.
        current_status = _text(account.get("status")).lower()
        keep_failed = (not success) and current_status == FAILED
        account["status"] = USED if success else (FAILED if permanent_failure or keep_failed else AVAILABLE)
        account["last_error"] = "" if success else _text(error)
        account["updated_at"] = now
        account.pop("checked_out_at", None)
        save_state(state)
        return True
    return False


def mark_failed(email: str, error: str = "") -> bool:
    """Move an unusable mailbox to failed when its credentials cannot receive OTP."""
    target = _text(email).lower()
    if not target:
        return False
    state = load_state()
    now = time.time()
    for account in state.get("accounts", []):
        if account.get("email") != target:
            continue
        account["status"] = FAILED
        account["last_error"] = _text(error)
        account["updated_at"] = now
        account.pop("checked_out_at", None)
        save_state(state)
        return True
    return False
