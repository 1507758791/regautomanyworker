"""WhatsApp Web sidecar control + status."""
from __future__ import annotations

import secrets

from fastapi import APIRouter, Header, HTTPException, Response
from pydantic import BaseModel, Field

from ..auth import CurrentUser
from .. import runner, wa_relay


router = APIRouter(prefix="/api/whatsapp", tags=["whatsapp"])


class StartRequest(BaseModel):
    mode: str = Field(pattern="^(qr|pairing)$", default="qr")
    phone: str = ""
    engine: str = ""


class SettingsRequest(BaseModel):
    engine: str = ""
    otp_mode: str = ""


class IngestRequest(BaseModel):
    otp: str


def _check_relay_token(token: str = "", x_wa_relay_token: str = "") -> None:
    got = token or x_wa_relay_token or ""
    expected = wa_relay.relay_token()
    if not got or not secrets.compare_digest(got, expected):
        raise HTTPException(status_code=403, detail="invalid relay token")


@router.get("/status")
def get_status(user: str = CurrentUser):
    return wa_relay.status()


@router.post("/start")
def start(req: StartRequest, user: str = CurrentUser):
    try:
        return wa_relay.start(mode=req.mode, pairing_phone=req.phone, engine=req.engine)
    except (ValueError, RuntimeError) as e:
        raise HTTPException(status_code=400, detail=str(e))


@router.post("/settings")
def update_settings(req: SettingsRequest, user: str = CurrentUser):
    try:
        return wa_relay.set_settings(engine=req.engine, otp_mode_value=req.otp_mode)
    except ValueError as e:
        raise HTTPException(status_code=400, detail=str(e))


@router.post("/stop")
def stop(user: str = CurrentUser):
    return wa_relay.stop()


@router.post("/logout")
def logout(user: str = CurrentUser):
    return wa_relay.logout()


@router.post("/sidecar/state")
def sidecar_state(
    payload: dict,
    token: str = "",
    x_wa_relay_token: str = Header(default=""),
):
    _check_relay_token(token=token, x_wa_relay_token=x_wa_relay_token)
    return {"ok": True, "state": wa_relay.apply_sidecar_state(payload)}


@router.get("/latest-otp")
def latest_otp(
    response: Response,
    since: float = 0.0,
    token: str = "",
    x_wa_relay_token: str = Header(default=""),
):
    _check_relay_token(token=token, x_wa_relay_token=x_wa_relay_token)
    item = wa_relay.latest_otp(since=since)
    if item:
        return item
    status = wa_relay.status()
    relay_state = str(status.get("status") or "").strip().lower()
    blocked = status.get("privacy_blocked") if isinstance(status.get("privacy_blocked"), dict) else {}
    try:
        blocked_ts = float(blocked.get("ts") or 0.0)
    except Exception:
        blocked_ts = 0.0
    if status.get("otp_capture_blocked") and (not since or blocked_ts >= since):
        return {
            "otp_pending": True,
            "otp_capture_blocked": True,
            "manual_required": True,
            "relay_status": relay_state or "unknown",
            "privacy_blocked": blocked,
            "message": "WhatsApp hid this OTP on the linked device; enter the code from the primary phone in WebUI.",
        }
    if relay_state and relay_state != "connected":
        return {
            "otp_pending": True,
            "otp_capture_blocked": False,
            "manual_required": True,
            "relay_status": relay_state,
            "message": f"WhatsApp listener is {relay_state}; reconnect WhatsApp or enter the OTP manually in WebUI.",
        }
    response.status_code = 204
    return None


@router.post("/ingest")
def ingest_otp(
    req: IngestRequest,
    token: str = "",
    x_wa_relay_token: str = Header(default=""),
):
    _check_relay_token(token=token, x_wa_relay_token=x_wa_relay_token)
    if not runner.status().get("otp_pending"):
        raise HTTPException(
            status_code=409,
            detail="OTP API closed (no OTP currently requested by pipeline)",
        )
    try:
        item = wa_relay.submit_manual_otp(req.otp)
    except ValueError as e:
        raise HTTPException(status_code=400, detail=str(e))
    return {"ok": True, "item": item}


@router.get("/ingest-info")
def ingest_info(user: str = CurrentUser):
    return {
        "path": "/api/whatsapp/ingest",
        "method": "POST",
        "token": wa_relay.relay_token(),
        "header_name": "X-WA-Relay-Token",
        "query_name": "token",
        "active": bool(runner.status().get("otp_pending")),
    }


@router.get("/latest-otp-session")
def latest_otp_session(
    response: Response,
    since: float = 0.0,
    user: str = CurrentUser,
):
    item = wa_relay.latest_otp(since=since)
    if not item:
        response.status_code = 204
        return None
    return item
