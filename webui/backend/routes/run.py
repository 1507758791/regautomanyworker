import asyncio
import json
import secrets
from fastapi import APIRouter, Header, HTTPException, Response
from pydantic import BaseModel, Field
from sse_starlette.sse import EventSourceResponse
from ..auth import CurrentUser
from .. import runner
from .. import email_otp, wa_relay
from ..config_health import build_config_health, health_error_message

router = APIRouter(prefix="/api/run", tags=["run"])


class StartRequest(BaseModel):
    mode: str = Field(pattern="^(single|batch|self_dealer|daemon|free_register|free_backfill_rt)$")
    paypal: bool = True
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
    # 选中账号定向操作：配合 pay_only 或 rt_only
    target_emails: list[str] = []
    rt_only: bool = False
    # pay_only 手动指定现有账号登录，不写入磁盘配置。
    manual_login_email: str = ""
    manual_login_password: str = ""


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


@router.get("/status")
def get_status(user: str = CurrentUser):
    return runner.status()


@router.post("/start")
def start(req: StartRequest, user: str = CurrentUser):
    payload = runner.normalize_start_payload(req.model_dump())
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
    payload = runner.normalize_start_payload(req.model_dump())
    cmd = runner.build_cmd(
        payload["mode"], payload["paypal"], payload["batch"], payload["workers"], payload["self_dealer"],
        payload["register_only"], payload["pay_only"], gopay=payload["gopay"], count=payload["count"],
        target_emails=payload.get("target_emails"), rt_only=payload.get("rt_only", False),
    )
    return {"cmd": cmd, "cmd_str": " ".join(cmd)}
