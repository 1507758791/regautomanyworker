"""HTTP routes for the auto-loop runner."""
from __future__ import annotations

from fastapi import APIRouter, HTTPException
from pydantic import BaseModel, Field

from ..auth import CurrentUser
from .. import auto_loop


router = APIRouter(prefix="/api/auto-loop", tags=["auto-loop"])


class StartRequest(BaseModel):
    target_success: int = Field(ge=1, le=10000, default=5)
    max_consec_fail: int = Field(ge=1, le=100, default=5)
    paypal: bool = False
    gopay: bool = True
    pay_only: bool = False
    register_only: bool = False
    register_mode: str = Field(default="browser", pattern="^(browser|protocol)$")
    signup_method: str = Field(default="email", pattern="^(email|phone)$")
    registration_password: str = "zdl6630441.."
    hero_sms_api_key: str = ""
    hero_sms_country_id: int = 16
    hero_sms_country_label: str = "United Kingdom"
    hero_sms_max_price: float | None = None
    hero_sms_preferred_price: float | None = None
    phone_code_wait_seconds: int = 60
    phone_code_timeout_windows: int = 2
    phone_code_poll_interval_seconds: int = 5
    phone_code_poll_rounds: int = 4
    phone_resend_attempts: int = 4
    phone_replacement_limit: int = 3
    phone_manual_number: str = ""
    manual_phone_otp_text: str = ""
    usms8_num: int = 2
    usms8_expiry: int = 1
    usms8_prefix: str = "1581"


@router.post("/start")
def start(req: StartRequest, user: str = CurrentUser):
    try:
        return auto_loop.start(**req.model_dump())
    except (RuntimeError, ValueError) as e:
        raise HTTPException(status_code=409, detail=str(e))


@router.post("/stop")
def stop(user: str = CurrentUser):
    return auto_loop.stop()


@router.get("/status")
def status(user: str = CurrentUser):
    return auto_loop.status()
