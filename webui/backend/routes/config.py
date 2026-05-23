from fastapi import APIRouter
from typing import Union

from pydantic import BaseModel
from ..auth import CurrentUser
from ..config_health import build_config_health
from ..config_writer import write_configs
from ..runner import normalize_start_payload

router = APIRouter(prefix="/api/config", tags=["config"])


class ExportRequest(BaseModel):
    answers: dict


class HealthRequest(BaseModel):
    mode: str = "single"
    payment_method: str = "both"
    paypal: bool = True
    paypal_link_only: bool = True
    paypal_open_link: bool = True
    gopay: bool = False
    pay_only: bool = False
    register_only: bool = False
    register_mode: str = "browser"
    signup_method: str = "email"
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
    batch: int = 0
    workers: int = 3
    self_dealer: int = 0
    count: int = 0
    manual_login_email: str = ""
    manual_login_password: str = ""
    # 运行页的选中账号操作也会复用配置健康检查，需要保留这些专用标记。
    target_emails: list[str] = []
    rt_only: bool = False
    rt_email_only: bool = False
    access_token_only: bool = False
    external_rt_only: bool = False
    external_rt_emails: Union[list[str], str] = []
    external_rt_password: str = "zdl6630441.."


@router.post("/export")
def export(req: ExportRequest, user: str = CurrentUser):
    return write_configs(req.answers)


@router.post("/health")
def health(req: HealthRequest, user: str = CurrentUser):
    return build_config_health(normalize_start_payload(req.model_dump()))


@router.get("/health")
def health_get(user: str = CurrentUser):
    return build_config_health({})
