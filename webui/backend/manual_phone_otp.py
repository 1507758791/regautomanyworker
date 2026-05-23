"""DB-backed manual phone OTP pool for protocol email add-phone."""
from __future__ import annotations

import re
import time
from typing import Any

from .db import get_db


RUNTIME_KEY = "rt_manual_phone_otp_inventory"
DEFAULT_COUNTRY_CODE = "1"
DEFAULT_COUNTRY_LABEL = "United States"
REUSE_SUCCESS_LIMIT = 3


def _phone_digits(value: str) -> str:
    """Normalize operator phone input while preserving NANP leading country code."""
    digits = re.sub(r"\D+", "", str(value or ""))
    if digits.startswith("00"):
        return digits[2:]
    return digits


def _success_count(raw: dict[str, Any]) -> int:
    """Read persisted reuse count defensively because runtime_meta is user-editable JSON."""
    try:
        return max(0, int(float(str((raw or {}).get("success_count") or 0))))
    except Exception:
        return 0


def _updated_at(raw: dict[str, Any], data: dict[str, Any]) -> float:
    """Keep bad hand-edited timestamps from breaking the whole pool load."""
    try:
        return float(raw.get("updated_at") or data.get("updated_at") or time.time())
    except Exception:
        return time.time()


def normalize_entry(raw: dict[str, Any] | None) -> dict[str, Any] | None:
    """Return one clean manual pool entry or None when required fields are missing."""
    if not isinstance(raw, dict):
        return None
    data = raw.get("entry") if isinstance(raw.get("entry"), dict) else raw
    phone = _phone_digits(str(data.get("phone") or ""))
    sms_url = str(data.get("sms_url") or data.get("api_url") or "").strip()
    if not phone or not sms_url:
        return None
    seen_codes = [
        str(code).strip()
        for code in (data.get("seen_codes") or raw.get("seen_codes") or [])
        if str(code).strip()
    ]
    success_count = _success_count(raw if "success_count" in raw else data)
    unusable = bool(raw.get("unusable") or data.get("unusable")) or success_count >= REUSE_SUCCESS_LIMIT
    reason = str(raw.get("unusable_reason") or data.get("unusable_reason") or "").strip()
    if success_count >= REUSE_SUCCESS_LIMIT and not reason:
        reason = f"success_count_reached_{REUSE_SUCCESS_LIMIT}"
    return {
        "phone": phone,
        "sms_url": sms_url,
        "country_code": str(data.get("country_code") or DEFAULT_COUNTRY_CODE).strip() or DEFAULT_COUNTRY_CODE,
        "country_label": str(data.get("country_label") or DEFAULT_COUNTRY_LABEL).strip() or DEFAULT_COUNTRY_LABEL,
        "success_count": success_count,
        "unusable": unusable,
        "unusable_reason": reason,
        "seen_codes": sorted(set(seen_codes)),
        "updated_at": _updated_at(raw, data),
    }


def pool_entries_from_state(raw: dict[str, Any] | None) -> list[dict[str, Any]]:
    """Load entries from the current list shape, accepting a legacy single entry too."""
    if not isinstance(raw, dict):
        return []
    raw_entries = raw.get("entries")
    if not isinstance(raw_entries, list):
        raw_entries = [raw] if raw.get("phone") or raw.get("entry") else []
    entries: list[dict[str, Any]] = []
    for item in raw_entries:
        entry = normalize_entry(item)
        if entry:
            entries.append(entry)
    return entries


def pool_state(entries: list[dict[str, Any]], *, active_index: int = 0) -> dict[str, Any]:
    """Build the persisted state, keeping active_index in range for sequential reads."""
    clean = [entry for entry in (normalize_entry(item) for item in entries) if entry]
    if not clean:
        return {"entries": [], "active_index": 0, "updated_at": time.time()}
    active_index = min(max(0, int(active_index or 0)), len(clean) - 1)
    return {"entries": clean, "active_index": active_index, "updated_at": time.time()}


def parse_text(text: str) -> tuple[list[dict[str, Any]], list[dict[str, Any]]]:
    """Parse one `phone|sms_url` row per line and report invalid non-empty rows."""
    entries: list[dict[str, Any]] = []
    invalid: list[dict[str, Any]] = []
    seen_phones: set[str] = set()
    for index, raw in enumerate(str(text or "").splitlines(), start=1):
        line = raw.strip()
        if not line:
            continue
        if "|" not in line:
            invalid.append({"line": index, "text": line, "reason": "missing_separator"})
            continue
        phone_raw, sms_url = (part.strip() for part in line.split("|", 1))
        phone = _phone_digits(phone_raw)
        if not phone or len(phone) < 10:
            invalid.append({"line": index, "text": line, "reason": "invalid_phone"})
            continue
        if not re.match(r"^https?://", sms_url, re.I):
            invalid.append({"line": index, "text": line, "reason": "invalid_url"})
            continue
        if phone in seen_phones:
            continue
        seen_phones.add(phone)
        entries.append({
            "phone": phone,
            "sms_url": sms_url,
            "country_code": DEFAULT_COUNTRY_CODE,
            "country_label": DEFAULT_COUNTRY_LABEL,
            "success_count": 0,
            "unusable": False,
            "unusable_reason": "",
            "seen_codes": [],
            "updated_at": time.time(),
        })
    return entries, invalid


def load_state() -> dict[str, Any]:
    """Read the manual pool without throwing into runner/card flows."""
    state = get_db().get_runtime_json(RUNTIME_KEY, {}) or {}
    return state if isinstance(state, dict) else {}


def save_state(entries: list[dict[str, Any]], *, active_index: int = 0) -> dict[str, Any]:
    """Persist a normalized manual pool and return the exact state written."""
    state = pool_state(entries, active_index=active_index)
    get_db().set_runtime_json(RUNTIME_KEY, state)
    return state


def sync_from_text(text: str) -> dict[str, Any]:
    """Move the textarea snapshot into DB, preserving reuse counts for unchanged phones."""
    if not str(text or "").strip():
        # Blank textarea means "reuse the DB-backed manual pool", not "clear it";
        # this lets previously imported numbers keep driving later protocol runs.
        state = pool_state(pool_entries_from_state(load_state()))
        if state.get("entries"):
            get_db().set_runtime_json(RUNTIME_KEY, state)
        return state
    entries, invalid = parse_text(text)
    if invalid:
        first = invalid[0]
        raise ValueError(f"手动接码第 {first['line']} 行格式错误: {first['text']}")

    previous = {entry["phone"]: entry for entry in pool_entries_from_state(load_state())}
    merged: list[dict[str, Any]] = []
    for entry in entries:
        old = previous.get(entry["phone"]) or {}
        if old:
            # Reuse limits are per phone number, so a new run must not reset old usage.
            entry["success_count"] = _success_count(old)
            entry["unusable"] = bool(old.get("unusable")) or entry["success_count"] >= REUSE_SUCCESS_LIMIT
            entry["unusable_reason"] = str(old.get("unusable_reason") or entry.get("unusable_reason") or "")
            entry["seen_codes"] = list(old.get("seen_codes") or [])
        merged.append(entry)

    active_index = next(
        (idx for idx, entry in enumerate(merged) if not entry.get("unusable") and _success_count(entry) < REUSE_SUCCESS_LIMIT),
        0,
    )
    return save_state(merged, active_index=active_index)


def has_usable_entries(state: dict[str, Any] | None = None) -> bool:
    """Return whether the protocol handler can try at least one manual number."""
    entries = pool_entries_from_state(state if state is not None else load_state())
    return any(not entry.get("unusable") and _success_count(entry) < REUSE_SUCCESS_LIMIT for entry in entries)


def has_entries(state: dict[str, Any] | None = None) -> bool:
    """Return whether a manual pool is configured, even if every number is spent."""
    return bool(pool_entries_from_state(state if state is not None else load_state()))
