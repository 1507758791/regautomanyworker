import asyncio
import json
import secrets
from typing import Union

from fastapi import APIRouter, Header, HTTPException, Response
from pydantic import BaseModel, Field
from sse_starlette.sse import EventSourceResponse
from ..auth import CurrentUser
from .. import runner
from .. import email_otp, wa_relay
from ..config_health import build_config_health, health_error_message

router = APIRouter(prefix="/api/run", tags=["run"])
EXTERNAL_RT_ALLOWED_DOMAINS = {"icloud.com", "me.com", "mac.com"}


class StartRequest(BaseModel):
    mode: str = Field(pattern="^(single|batch|self_dealer|daemon|free_register|free_backfill_rt)$")
    payment_method: str = "both"
    paypal: bool = True
    paypal_link_only: bool = True
    paypal_open_link: bool = True
    batch: int = 0
    workers: int = 3
    self_dealer: int = 0
    register_only: bool = False
    pay_only: bool = False
    gopay: bool = False
    count: int = 0  # free_register 模式下注册次数（0 = 无限）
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
    # 选中账号定向操作：配合 pay_only 或 rt_only
    target_emails: list[str] = []
    rt_only: bool = False
    # 选中补 RT 的纯邮箱模式：不启用手机号登录、add-phone、usms8 或手动手机号池。
    rt_email_only: bool = False
    # 选中补 accessToken：只登录并把 access_token 写回账号库存，不支付也不补 RT。
    access_token_only: bool = False
    # 外部已注册邮箱补 RT：不依赖库存选中账号，不走支付。
    external_rt_only: bool = False
    external_rt_emails: Union[list[str], str] = []
    external_rt_password: str = "zdl6630441.."
    # pay_only 手动指定现有账号登录，不写入磁盘配置。
    manual_login_email: str = ""
    manual_login_password: str = ""
    # Camoufox 打开 PayPal checkout 后使用的手机号接码池和信用卡池。
    paypal_checkout_sms_text: str = ""
    paypal_checkout_card_pool_text: str = ""
    paypal_checkout_card_use_limit: int = 1


class OTPRequest(BaseModel):
    otp: str = Field(min_length=4, max_length=12)


class EmailOTPRequest(BaseModel):
    otp: str = Field(min_length=4, max_length=12)
    email: str = ""


def _check_relay_token(token: str = "", x_wa_relay_token: str = "") -> None:
    got = token or x_wa_relay_token or ""
    expected = wa_relay.relay_token()
    if not got or not secrets.compare_digest(got, expected):
        raise HTTPException(status_code=403, detail="invalid relay token")


def _validate_external_rt_payload(payload: dict) -> None:
    if not payload.get("external_rt_only"):
        return
    emails = payload.get("external_rt_emails") or []
    if not emails:
        raise HTTPException(status_code=400, detail="外部邮箱列表不能为空")
    if len(emails) > 500:
        raise HTTPException(status_code=400, detail="单次最多 500 个外部邮箱")
    for item in emails:
        text = str(item or "").strip()
        if not text or any(ch.isspace() for ch in text) or "," in text or "@" not in text:
            raise HTTPException(status_code=400, detail=f"外部邮箱格式错误: {text or '(空)'}")
        domain = text.rsplit("@", 1)[-1].lower()
        if domain not in EXTERNAL_RT_ALLOWED_DOMAINS:
            raise HTTPException(status_code=400, detail=f"外部补 RT 只支持 iCloud 邮箱: {text}")


def _selected_target_emails(payload: dict | None) -> list[str]:
    """Accept selected-account targets from JSON arrays or comma text used by previews."""
    if not payload:
        return []
    raw_targets = payload.get("target_emails") or []
    if isinstance(raw_targets, str):
        raw_targets = raw_targets.split(",")
    return [str(item or "").strip() for item in raw_targets if str(item or "").strip()]


def _validate_access_token_only_payload(raw_payload: dict, payload: dict) -> None:
    """Reject access-token starts unless they stay isolated to selected email login."""
    if not raw_payload.get("access_token_only") and not payload.get("access_token_only"):
        return
    targets = _selected_target_emails(payload) or _selected_target_emails(raw_payload)
    if not targets:
        raise HTTPException(status_code=400, detail="选中补 accessToken 需要至少选择 1 个账号")
    if not payload.get("access_token_only"):
        raise HTTPException(status_code=409, detail="accessToken 补取未进入专用模式，请刷新/重启 WebUI 后重试")
    forbidden = [
        flag for flag in (
            "paypal", "paypal_link_only", "paypal_open_link", "gopay",
            "pay_only", "register_only", "rt_only", "rt_email_only", "external_rt_only",
        )
        if payload.get(flag)
    ]
    if forbidden:
        raise HTTPException(status_code=409, detail="accessToken 补取配置未隔离，请刷新/重启 WebUI 后重试")


def _require_external_rt_textarea_snapshot(payload: dict) -> None:
    if not payload.get("external_rt_only"):
        return
    if not isinstance(payload.get("external_rt_emails"), str):
        raise HTTPException(
            status_code=409,
            detail="外部补 RT 需要读取当前输入框原文；页面版本较旧，请强制刷新页面后重试",
        )


@router.get("/status")
def get_status(user: str = CurrentUser):
    return runner.status()


@router.post("/start")
def start(req: StartRequest, user: str = CurrentUser):
    raw_payload = req.model_dump()
    _require_external_rt_textarea_snapshot(raw_payload)
    payload = runner.normalize_start_payload(raw_payload)
    _validate_access_token_only_payload(raw_payload, payload)
    _validate_external_rt_payload(payload)
    if payload["mode"] == "batch" and payload["batch"] < 1:
        raise HTTPException(status_code=400, detail="batch 模式下批次数必须 ≥ 1")
    if payload["mode"] == "self_dealer" and payload["self_dealer"] < 1:
        raise HTTPException(status_code=400, detail="self_dealer 模式下成员数必须 ≥ 1")
    health = build_config_health(payload)
    if not health.get("ok"):
        raise HTTPException(
            status_code=400,
            detail={
                "message": health_error_message(health) or "配置健康检查未通过",
                "health": health,
            },
        )
    try:
        return runner.start(**payload)
    except ValueError as e:
        raise HTTPException(status_code=400, detail=str(e))
    except RuntimeError as e:
        raise HTTPException(status_code=409, detail=str(e))


@router.post("/stop")
def stop(user: str = CurrentUser):
    return runner.stop()


@router.post("/otp")
def submit_otp(req: OTPRequest, user: str = CurrentUser):
    try:
        return runner.submit_otp(req.otp)
    except RuntimeError as e:
        raise HTTPException(status_code=409, detail=str(e))


@router.post("/email-otp")
def submit_email_otp(req: EmailOTPRequest, user: str = CurrentUser):
    try:
        return runner.submit_email_otp(req.otp, email=req.email)
    except ValueError as e:
        raise HTTPException(status_code=400, detail=str(e))
    except RuntimeError as e:
        raise HTTPException(status_code=409, detail=str(e))


@router.get("/email-otp/latest")
def latest_email_otp(
    response: Response,
    email: str = "",
    since: float = 0.0,
    ignored: str = "",
    token: str = "",
    x_wa_relay_token: str = Header(default=""),
):
    _check_relay_token(token=token, x_wa_relay_token=x_wa_relay_token)
    ignored_codes = {part.strip() for part in str(ignored or "").split(",") if part.strip()}
    item = email_otp.latest_otp(email=email, since=since, ignored_codes=ignored_codes)
    if not item:
        response.status_code = 204
        return None
    return item


@router.get("/logs")
def get_logs(tail: int = 500, user: str = CurrentUser):
    return {"lines": runner.get_tail(tail)}


@router.get("/stream")
async def stream(user: str = CurrentUser):
    """SSE: 每 300ms 检查 / 推送新日志行。"""
    last_seq = 0

    async def gen():
        nonlocal last_seq
        # Backlog: 先推最近 200 行
        for entry in runner.get_tail(200):
            last_seq = max(last_seq, entry["seq"])
            yield {"event": "line", "data": json.dumps(entry)}
        # Live
        while True:
            await asyncio.sleep(0.3)
            new_lines = runner.get_lines_since(last_seq, limit=500)
            for entry in new_lines:
                last_seq = entry["seq"]
                yield {"event": "line", "data": json.dumps(entry)}
            st = runner.status()
            # OTP heartbeat: re-send periodically while pending
            if st.get("otp_pending"):
                yield {
                    "event": "otp_pending",
                    "data": json.dumps({
                        "pending": True,
                        "manual_prompt": bool(st.get("otp_manual_prompt")),
                        "reason": st.get("otp_manual_reason", ""),
                    }),
                }
            if st.get("email_otp_pending"):
                yield {
                    "event": "email_otp_pending",
                    "data": json.dumps({
                        "pending": True,
                        "email": st.get("email_otp_email", ""),
                    }),
                }
            if not st["running"]:
                # 进程已退出，再扫一次确保没遗漏，然后发 done
                tail = runner.get_lines_since(last_seq, limit=500)
                for entry in tail:
                    last_seq = entry["seq"]
                    yield {"event": "line", "data": json.dumps(entry)}
                yield {"event": "done", "data": json.dumps(st)}
                break

    return EventSourceResponse(gen())


@router.post("/preview")
def preview(req: StartRequest, user: str = CurrentUser):
    """干跑：只返命令行不实际启动。"""
    raw_payload = req.model_dump()
    _require_external_rt_textarea_snapshot(raw_payload)
    payload = runner.normalize_start_payload(raw_payload)
    _validate_access_token_only_payload(raw_payload, payload)
    _validate_external_rt_payload(payload)
    cmd = runner.build_cmd(
        payload["mode"], payload["paypal"], payload["batch"], payload["workers"], payload["self_dealer"],
        payload["register_only"], payload["pay_only"], gopay=payload["gopay"], count=payload["count"],
        target_emails=payload.get("target_emails"), rt_only=payload.get("rt_only", False),
        rt_email_only=payload.get("rt_email_only", False),
        access_token_only=payload.get("access_token_only", False),
        external_rt_only=payload.get("external_rt_only", False),
        external_rt_emails=payload.get("external_rt_emails"),
        external_rt_password=payload.get("external_rt_password", ""),
        paypal_link_only=payload.get("paypal_link_only", False),
        paypal_open_link=payload.get("paypal_open_link", False),
    )
    return {"cmd": cmd, "cmd_str": " ".join(cmd)}
