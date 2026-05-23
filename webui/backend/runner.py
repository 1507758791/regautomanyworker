"""单 active-run 的 pipeline 进程控制器。

封装 `pipeline.py [args]` 子进程：spawn / 流式收 stdout
到环形日志缓冲 / SIGTERM-优先 stop / 暴露 status + log 给路由层。

GoPay 模式下额外支持 OTP 中转：默认通过 WebUI 内部 HTTP endpoint
把 WhatsApp / 手动补录 OTP 写入 SQLite，gopay.py 轮询该 endpoint。
保留 `GOPAY_OTP_REQUEST path=<file>` 旧格式识别，只作为显式 legacy
file provider 的兼容 fallback。
"""
import json
import os
import platform
import re
import signal
import subprocess
import sys
import threading
import time
from pathlib import Path
from typing import Optional

from . import email_otp, link_state, settings as s
from . import manual_phone_otp, outlook_otp_config
from . import wa_relay


_lock = threading.Lock()
_proc: Optional[subprocess.Popen] = None
_started_at: Optional[float] = None
_ended_at: Optional[float] = None
_exit_code: Optional[int] = None
_cmd: Optional[list[str]] = None
_mode: Optional[str] = None
_log_lines: list[dict] = []  # {seq, ts, line}
_seq_counter = 0
_otp_file: Optional[Path] = None       # legacy file provider path, if used
_otp_to_db: bool = False               # True when gopay.py waits on WebUI SQLite OTP endpoint
_otp_pending: bool = False             # set when gopay.py asks/waits for OTP
_otp_wait_started_at: float = 0.0      # start timestamp for the current GoPay OTP wait
_otp_manual_prompt: bool = False       # true when frontend should show the manual fallback modal
_otp_file_is_temp: bool = False
_active_gopay_phone: str = ""          # digits-only phone for the running gopay flow
_preserve_log_on_next_start: bool = False  # auto-loop sets True so log scrolls across iterations
_email_otp_pending: bool = False       # set when OpenAI login asks/waits for email OTP
_email_otp_email: str = ""

# WhatsApp relay auto-capture is the normal path. Keep the manual modal hidden
# while the relay is connected; set WEBUI_GOPAY_OTP_MANUAL_FALLBACK_DELAY_S to
# a positive value only if you explicitly want a delayed connected-state prompt.
OTP_MANUAL_FALLBACK_DELAY_S = float(os.getenv("WEBUI_GOPAY_OTP_MANUAL_FALLBACK_DELAY_S", "0") or 0)
OTP_PRIVACY_BLOCK_GRACE_S = float(os.getenv("WEBUI_GOPAY_OTP_PRIVACY_BLOCK_GRACE_S", "600") or 600)
LOCAL_LISTENER_MANUAL_PROMPT_DELAY_S = float(os.getenv("WEBUI_GOPAY_LOCAL_LISTENER_PROMPT_DELAY_S", "30") or 30)


def _pipeline_python() -> str:
    """Use the project virtualenv for pipeline children when it is available."""
    venv_python = s.ROOT / ".venv" / "bin" / "python"
    if venv_python.exists():
        return str(venv_python)
    return sys.executable


def _read_pay_config() -> dict:
    try:
        return json.loads(s.PAY_CONFIG_PATH.read_text(encoding="utf-8"))
    except Exception:
        return {}


_LINK_OK_RE = re.compile(r"\[gopay\]\s+midtrans linking ok\s+reference=(\S+)")
_CHARGE_SETTLED_RE = re.compile(r"\[gopay\]\s+charge settled")
_GOPAY_OTP_DONE_RE = re.compile(r"\[gopay\]\s+(?:otp ok\b|linking complete\b)")
# 406「account already linked」signal —— Midtrans 服务端确认该号已绑，
# 不论后续重试是否成功，本地都应该 mark linked 来跟服务端对齐
_LINK_406_RE = re.compile(r"\[gopay\]\s+midtrans linking 406")
FREE_MODES = {"free_register", "free_backfill_rt"}


def _paypal_link_only_requested(data: dict) -> bool:
    """PayPal phase one registers by email protocol, then generates a hosted checkout link."""
    mode = str(data.get("mode") or "single").strip()
    if mode in FREE_MODES:
        return False
    payment_method = str(data.get("payment_method") or "both").strip().lower()
    if payment_method != "both":
        return False
    return bool(
        data.get("paypal_link_only", True)
        and data.get("paypal", True)
        and not data.get("gopay")
        and not data.get("pay_only")
        and not data.get("register_only")
        and not data.get("rt_only")
        and not data.get("access_token_only")
        and not data.get("external_rt_only")
    )


def _paypal_open_link_requested(data: dict) -> bool:
    """PayPal phase two opens the generated hosted checkout link in Camoufox."""
    return bool(_paypal_link_only_requested(data) and data.get("paypal_open_link", True))


def _paypal_selected_pay_only_link_requested(data: dict) -> bool:
    """Selected dual-backup pay-only reuses accounts but still opens the hosted checkout link."""
    mode = str(data.get("mode") or "single").strip()
    if mode in FREE_MODES:
        return False
    payment_method = str(data.get("payment_method") or "both").strip().lower()
    targets = [e for e in (data.get("target_emails") or []) if str(e or "").strip()]
    return bool(
        payment_method == "both"
        and data.get("paypal_link_only", True)
        and data.get("paypal", True)
        and data.get("pay_only")
        and targets
        and not data.get("gopay")
        and not data.get("register_only")
        and not data.get("rt_only")
        and not data.get("access_token_only")
        and not data.get("external_rt_only")
    )


def _selected_rt_dual_backup_requested(data: dict) -> bool:
    """Treat selected RT in dual-backup mode as email-OTP only with no phone providers."""
    mode = str(data.get("mode") or "single").strip()
    if mode in FREE_MODES:
        return False
    payment_method = str(data.get("payment_method") or "both").strip().lower()
    raw_targets = data.get("target_emails") or []
    if isinstance(raw_targets, str):
        raw_targets = raw_targets.split(",")
    targets = [e for e in raw_targets if str(e or "").strip()]
    return bool(
        payment_method == "both"
        and data.get("rt_only")
        and targets
        and not data.get("pay_only")
        and not data.get("external_rt_only")
    )


def _access_token_only_requested(data: dict) -> bool:
    """Selected access-token refresh wins over stale payment/RT UI flags."""
    mode = str(data.get("mode") or "single").strip()
    raw_targets = data.get("target_emails") or []
    if isinstance(raw_targets, str):
        raw_targets = raw_targets.split(",")
    targets = [e for e in raw_targets if str(e or "").strip()]
    return bool(
        mode not in FREE_MODES
        and data.get("access_token_only")
        and targets
    )


def _normalize_external_rt_emails(value) -> list[str]:
    """Normalize external RT input from either textarea text or a JSON list."""
    if isinstance(value, str):
        raw_items = value.splitlines()
    elif isinstance(value, list):
        raw_items = value
    else:
        raw_items = []
    seen: set[str] = set()
    emails: list[str] = []
    for item in raw_items:
        text = str(item or "").strip().lower()
        if not text or text in seen:
            continue
        seen.add(text)
        emails.append(text)
    return emails


def normalize_start_payload(payload: dict) -> dict:
    """Drop payment-only state that can leak into free registration modes."""
    data = dict(payload or {})
    mode = str(data.get("mode") or "").strip()
    if mode in FREE_MODES:
        data["paypal"] = False
        data["gopay"] = False
        data["pay_only"] = False
        data["register_only"] = False
        data["rt_only"] = False
        data["rt_email_only"] = False
        data["access_token_only"] = False
        data["target_emails"] = []
        data["external_rt_only"] = False
        data["external_rt_emails"] = []
        data["external_rt_password"] = ""
        data["manual_login_email"] = ""
        data["manual_login_password"] = ""
    if _access_token_only_requested(data):
        # Access-token backfill is selected-account login only, so it clears every payment/RT branch first.
        data["mode"] = "single"
        data["paypal"] = False
        data["paypal_link_only"] = False
        data["paypal_open_link"] = False
        data["gopay"] = False
        data["pay_only"] = False
        data["register_only"] = False
        data["rt_only"] = False
        data["rt_email_only"] = False
        data["external_rt_only"] = False
        data["external_rt_emails"] = []
        data["manual_phone_otp_text"] = ""
        data["manual_login_email"] = ""
        data["manual_login_password"] = ""
    if data.get("external_rt_only"):
        data["mode"] = "single"
        data["paypal"] = False
        data["paypal_link_only"] = False
        data["gopay"] = False
        data["pay_only"] = False
        data["register_only"] = False
        data["rt_only"] = False
        data["rt_email_only"] = False
        data["access_token_only"] = False
        data["target_emails"] = []
        data["external_rt_emails"] = _normalize_external_rt_emails(data.get("external_rt_emails"))
        data["manual_login_email"] = ""
        data["manual_login_password"] = ""
    if _selected_rt_dual_backup_requested(data):
        data["rt_email_only"] = True
    if data.get("rt_email_only") and not data.get("external_rt_only"):
        data["mode"] = "single"
        data["paypal"] = False
        data["paypal_link_only"] = False
        data["paypal_open_link"] = False
        data["gopay"] = False
        data["pay_only"] = False
        data["register_only"] = False
        data["rt_only"] = True
        data["external_rt_only"] = False
        data["external_rt_emails"] = []
        data["signup_method"] = "email"
        data["manual_phone_otp_text"] = ""
        data["manual_login_email"] = ""
        data["manual_login_password"] = ""
    if _paypal_link_only_requested(data) or _paypal_selected_pay_only_link_requested(data):
        data["paypal_link_only"] = True
        data["paypal_open_link"] = bool(data.get("paypal_open_link", True))
        data["register_mode"] = "protocol"
        data["signup_method"] = "email"
        data["manual_phone_otp_text"] = ""
    else:
        data["paypal_link_only"] = False
        data["paypal_open_link"] = False
    data["paypal_checkout_sms_text"] = str(data.get("paypal_checkout_sms_text") or "").strip()
    data["paypal_checkout_card_pool_text"] = str(data.get("paypal_checkout_card_pool_text") or "").strip()
    try:
        data["paypal_checkout_card_use_limit"] = max(1, int(data.get("paypal_checkout_card_use_limit") or 1))
    except Exception:
        data["paypal_checkout_card_use_limit"] = 1
    return data


def _write_manual_phone_otp_snapshot(state: dict | None) -> str:
    """Write an absolute snapshot so nested protocol children cannot miss the manual pool."""
    entries = manual_phone_otp.pool_entries_from_state(state)
    if not entries:
        return ""
    try:
        active_index = int((state or {}).get("active_index") or 0)
    except Exception:
        active_index = 0
    snapshot_state = manual_phone_otp.pool_state(entries, active_index=active_index)
    path = s.get_data_dir() / "manual_phone_otp_pool.json"
    path.parent.mkdir(parents=True, exist_ok=True)
    path.write_text(json.dumps(snapshot_state, ensure_ascii=False, separators=(",", ":")), encoding="utf-8")
    return str(path)


def _current_relay_otp_block(relay_status: dict, wait_started_at: float) -> str:
    """Return a reason when WhatsApp hid the current OTP from linked devices."""
    if not isinstance(relay_status, dict) or not relay_status.get("otp_capture_blocked"):
        return ""
    item = relay_status.get("privacy_blocked") or {}
    if not isinstance(item, dict):
        return ""
    try:
        ts = float(item.get("ts") or 0.0)
    except Exception:
        ts = 0.0
    if wait_started_at and ts + OTP_PRIVACY_BLOCK_GRACE_S < wait_started_at:
        return ""
    if not wait_started_at and ts + OTP_PRIVACY_BLOCK_GRACE_S < time.time():
        return ""
    reason = str(item.get("reason") or "").strip()
    return reason or "whatsapp_otp_hidden_on_linked_device"


def _gopay_auto_otp_enabled() -> bool:
    """Return True when config has a non-manual gopay.otp provider.

    Legacy helper kept for old tests/tools. Current WebUI injects
    WEBUI_GOPAY_OTP_URL and uses the SQLite-backed HTTP provider by default.
    """
    try:
        cfg = json.loads(s.PAY_CONFIG_PATH.read_text(encoding="utf-8"))
    except Exception:
        return False
    gp = cfg.get("gopay") or {}
    if not isinstance(gp, dict):
        return False
    otp = gp.get("otp") or gp.get("otp_provider") or {}
    if not isinstance(otp, dict):
        return False
    source = str(otp.get("source") or otp.get("type") or "auto").strip().lower()
    if source in ("", "manual", "cli", "stdin"):
        return False
    has_url = bool((otp.get("url") or otp.get("relay_url") or "").strip())
    has_path = bool((otp.get("path") or otp.get("state_file") or otp.get("log_file") or "").strip())
    has_command = bool(otp.get("command") or otp.get("cmd"))
    if source in ("http", "https", "relay", "whatsapp_http", "wa_http"):
        return has_url
    if source in ("file", "state_file", "log", "whatsapp_file", "wa_file"):
        return has_path
    if source in ("command", "cmd"):
        return has_command
    if source == "auto":
        return has_url or has_path or has_command
    return False


def build_cmd(mode: str, paypal: bool, batch: int, workers: int, self_dealer: int,
              register_only: bool, pay_only: bool, gopay: bool = False,
              gopay_otp_file: str = "", count: int = 0,
              target_emails: Optional[list] = None, rt_only: bool = False,
              rt_email_only: bool = False,
              access_token_only: bool = False,
              external_rt_only: bool = False,
              external_rt_emails: Optional[list] = None,
              external_rt_password: str = "",
              paypal_link_only: bool = False,
              paypal_open_link: bool = False) -> list[str]:
    """根据参数拼出最终命令行。"""
    cmd = [_pipeline_python(), "-u", "pipeline.py", "--config", str(s.PAY_CONFIG_PATH)]
    if platform.system() != "Darwin":
        cmd = ["xvfb-run", "-a", *cmd]
    # free_only 两个子模式不需要 paypal / gopay 支付段
    if mode in ("free_register", "free_backfill_rt"):
        if mode == "free_register":
            cmd.append("--free-register")
            if count > 0:
                cmd.extend(["--count", str(count)])
        else:
            cmd.append("--free-backfill-rt")
        return cmd
    if external_rt_only:
        cmd.append("--external-rt-only")
        joined = ",".join(e.strip() for e in (external_rt_emails or []) if e and e.strip())
        if joined:
            cmd.extend(["--external-rt-emails", joined])
        password = str(external_rt_password or "").strip()
        if password:
            cmd.extend(["--external-rt-password", password])
        return cmd
    if access_token_only:
        cmd.append("--access-token-only")
        joined = ",".join(e.strip() for e in (target_emails or []) if e and e.strip())
        if joined:
            cmd.extend(["--target-emails", joined])
        return cmd
    selected_pay_only_link = bool(pay_only and target_emails)
    if paypal_link_only and paypal and not gopay and not register_only and (not pay_only or selected_pay_only_link):
        cmd.append("--paypal-link-only")
        if paypal_open_link:
            cmd.append("--paypal-open-link")
    elif gopay:
        cmd.append("--gopay")
        if gopay_otp_file:
            cmd.extend(["--gopay-otp-file", gopay_otp_file])
    elif paypal:
        cmd.append("--paypal")
    # mode 决定循环结构（daemon ∞ / self_dealer / batch N / 单次）
    if mode == "daemon":
        cmd.append("--daemon")
    elif mode == "self_dealer":
        cmd.extend(["--self-dealer", str(self_dealer)])
    elif mode == "batch":
        cmd.extend(["--batch", str(batch), "--workers", str(workers)])
    # mode == "single" → no extra flags
    # register_only / pay_only 是 modifier，跟 mode 正交（batch + register-only
    # = 批量注册 N 个；single + register-only = 单次注册）
    if register_only:
        cmd.append("--register-only")
    elif pay_only:
        cmd.append("--pay-only")
    if rt_only:
        cmd.append("--rt-only")
        if rt_email_only:
            cmd.append("--rt-email-only")
    if target_emails:
        joined = ",".join(e.strip() for e in target_emails if e and e.strip())
        if joined:
            cmd.extend(["--target-emails", joined])
    return cmd


def status() -> dict:
    global _proc
    is_running = _proc is not None and _proc.poll() is None
    otp_manual_prompt = _otp_manual_prompt
    otp_manual_reason = ""
    otp_listener_mode = "whatsapp_relay"
    try:
        otp_listener_mode = wa_relay.otp_mode()
    except Exception:
        otp_listener_mode = "whatsapp_relay"
    if _otp_pending and _otp_to_db and not otp_manual_prompt:
        elapsed = time.time() - float(_otp_wait_started_at or time.time())
        try:
            relay_status = wa_relay.status()
        except Exception:
            relay_status = {}
        relay_state = str(relay_status.get("status") or "").strip().lower()
        relay_signal_visible = relay_state in {"connected", "disconnected"} or bool(relay_status.get("otp_capture_blocked"))
        if otp_listener_mode == "local_listener" and not relay_signal_visible:
            otp_manual_prompt = elapsed >= LOCAL_LISTENER_MANUAL_PROMPT_DELAY_S
            if otp_manual_prompt:
                otp_manual_reason = "local_listener_timeout"
        else:
            relay_connected = relay_state == "connected"
            otp_manual_reason = _current_relay_otp_block(relay_status, float(_otp_wait_started_at or 0.0))
            connected_fallback = (
                OTP_MANUAL_FALLBACK_DELAY_S > 0
                and elapsed >= OTP_MANUAL_FALLBACK_DELAY_S
            )
            otp_manual_prompt = bool(otp_manual_reason) or (not relay_connected) or connected_fallback
            if otp_manual_prompt and not otp_manual_reason:
                otp_manual_reason = "whatsapp_not_connected" if not relay_connected else "manual_fallback_timeout"
    return {
        "running": is_running,
        "started_at": _started_at,
        "ended_at": _ended_at,
        "exit_code": _exit_code if not is_running else None,
        "cmd": _cmd,
        "mode": _mode,
        "pid": _proc.pid if is_running and _proc else None,
        "log_count": _seq_counter,
        "otp_pending": _otp_pending,
        "otp_manual_prompt": bool(otp_manual_prompt),
        "otp_manual_reason": otp_manual_reason,
        "otp_listener_mode": otp_listener_mode,
        "email_otp_pending": _email_otp_pending,
        "email_otp_email": _email_otp_email,
    }


def start(*, mode: str, paypal: bool = True, batch: int = 0, workers: int = 3,
          self_dealer: int = 0, register_only: bool = False, pay_only: bool = False,
          gopay: bool = False, count: int = 0, register_mode: str = "browser",
          payment_method: str = "both",
          paypal_link_only: bool = True,
          paypal_open_link: bool = True,
          signup_method: str = "email", registration_password: str = "zdl6630441..",
          hero_sms_api_key: str = "",
          hero_sms_country_id: int = 16, hero_sms_country_label: str = "United Kingdom",
          hero_sms_max_price=None, hero_sms_preferred_price=None,
          phone_code_wait_seconds: int = 60, phone_code_timeout_windows: int = 2,
          phone_code_poll_interval_seconds: int = 5, phone_code_poll_rounds: int = 4,
          phone_resend_attempts: int = 4, phone_replacement_limit: int = 3,
          phone_manual_number: str = "", manual_phone_otp_text: str = "",
          usms8_num: int = 2,
          usms8_expiry: int = 1, usms8_prefix: str = "1581",
          env_overrides: Optional[dict] = None,
          target_emails: Optional[list] = None, rt_only: bool = False,
          rt_email_only: bool = False,
          access_token_only: bool = False,
          external_rt_only: bool = False, external_rt_emails: Optional[list] = None,
          external_rt_password: str = "",
          manual_login_email: str = "", manual_login_password: str = "",
          paypal_checkout_sms_text: str = "", paypal_checkout_card_pool_text: str = "",
          paypal_checkout_card_use_limit: int = 1) -> dict:
    global _proc, _started_at, _ended_at, _exit_code, _cmd, _mode
    global _log_lines, _seq_counter, _otp_file, _otp_to_db, _otp_pending, _otp_wait_started_at
    global _otp_manual_prompt, _otp_file_is_temp
    global _active_gopay_phone, _email_otp_pending, _email_otp_email
    with _lock:
        if _proc is not None and _proc.poll() is None:
            raise RuntimeError("a pipeline is already running")

        if mode in FREE_MODES:
            # Free modes are register/RT/CPA only. Normalize again here so
            # direct runner.start callers cannot suppress phone-signup env vars
            # with a stale pay_only flag.
            paypal = False
            paypal_link_only = False
            paypal_open_link = False
            gopay = False
            pay_only = False
            register_only = False
            rt_only = False
            rt_email_only = False
            access_token_only = False
            target_emails = []
            external_rt_only = False
            external_rt_emails = []
            external_rt_password = ""
            manual_login_email = ""
            manual_login_password = ""
        access_token_targets = target_emails or []
        if isinstance(access_token_targets, str):
            access_token_targets = access_token_targets.split(",")
        has_access_token_targets = any(str(e or "").strip() for e in access_token_targets)
        # Direct runner callers get the same priority rule as /api/run/start: selected accessToken wins.
        access_token_requested = bool(access_token_only and mode not in FREE_MODES and has_access_token_targets)
        if external_rt_only and not access_token_requested:
            mode = "single"
            paypal = False
            paypal_link_only = False
            paypal_open_link = False
            gopay = False
            pay_only = False
            register_only = False
            rt_only = False
            rt_email_only = False
            access_token_only = False
            target_emails = []
            manual_login_email = ""
            manual_login_password = ""
        payment_method_key = str(payment_method or "both").strip().lower()
        selected_rt_targets = target_emails or []
        if isinstance(selected_rt_targets, str):
            selected_rt_targets = selected_rt_targets.split(",")
        selected_rt_dual_backup = bool(
            payment_method_key == "both"
            and rt_only
            and any(str(e or "").strip() for e in selected_rt_targets)
            and not pay_only
            and not external_rt_only
            and mode not in FREE_MODES
        )
        if selected_rt_dual_backup:
            rt_email_only = True
        if access_token_only and mode not in FREE_MODES and not has_access_token_targets:
            raise ValueError("选中补 accessToken 需要至少选择 1 个账号")
        access_token_only = bool(
            access_token_only
            and has_access_token_targets
            and mode not in FREE_MODES
        )
        if access_token_only:
            # This inventory action is login-only; stale UI flags must not fall through to registration or payment.
            mode = "single"
            paypal = False
            paypal_link_only = False
            paypal_open_link = False
            gopay = False
            pay_only = False
            register_only = False
            rt_only = False
            rt_email_only = False
            external_rt_only = False
            external_rt_emails = []
            manual_phone_otp_text = ""
            manual_login_email = ""
            manual_login_password = ""
        if rt_email_only:
            mode = "single"
            paypal = False
            paypal_link_only = False
            paypal_open_link = False
            gopay = False
            pay_only = False
            register_only = False
            rt_only = True
            external_rt_only = False
            external_rt_emails = []
            signup_method = "email"
            manual_phone_otp_text = ""
            manual_login_email = ""
            manual_login_password = ""

        # OTP 默认走 WebUI SQLite endpoint；不再创建临时 FIFO 文件。
        otp_p: Optional[Path] = None

        selected_pay_only_link = bool(
            paypal_link_only
            and paypal
            and payment_method_key == "both"
            and pay_only
            and target_emails
            and not gopay
            and not register_only
            and not rt_only
            and not access_token_only
            and not external_rt_only
            and mode not in FREE_MODES
        )
        regular_paypal_link_only = bool(
            paypal_link_only
            and paypal
            and payment_method_key == "both"
            and not gopay
            and not pay_only
            and not register_only
            and not rt_only
            and not access_token_only
            and not external_rt_only
            and mode not in FREE_MODES
        )
        paypal_link_only = bool(regular_paypal_link_only or selected_pay_only_link)
        if paypal_link_only:
            paypal_open_link = bool(paypal_open_link)
            register_mode = "protocol"
            signup_method = "email"
            manual_phone_otp_text = ""
        else:
            paypal_open_link = False

        cmd = build_cmd(mode, paypal, batch, workers, self_dealer,
                        register_only, pay_only, gopay=gopay,
                        gopay_otp_file="", count=count,
                        target_emails=target_emails, rt_only=rt_only,
                        rt_email_only=rt_email_only,
                        access_token_only=access_token_only,
                        external_rt_only=external_rt_only,
                        external_rt_emails=external_rt_emails,
                        external_rt_password=external_rt_password,
                        paypal_link_only=paypal_link_only,
                        paypal_open_link=paypal_open_link)

        # GoPay link-state pre-flight: if the configured phone is currently
        # linked from a prior successful charge, GoPay will reject the next
        # linking attempt with 406 "account already linked". Refuse to start
        # until an external service POSTs to /api/gopay/link-state/unlink.
        active_phone = ""
        if gopay:
            cfg = _read_pay_config()
            gp = cfg.get("gopay") if isinstance(cfg.get("gopay"), dict) else {}
            otp_mode = str(gp.get("whatsapp_otp_mode") or gp.get("otp_mode") or "").strip()
            if otp_mode:
                try:
                    wa_relay.set_otp_mode(otp_mode)
                except Exception:
                    pass
            active_phone = link_state.phone_from_gopay_config(cfg)
            if active_phone and link_state.is_linked(active_phone):
                raise RuntimeError(
                    f"gopay phone {active_phone} is currently linked; "
                    "external service must POST /api/gopay/link-state/unlink first"
                )

        # Validate and persist the manual phone pool before marking the run as
        # started, so a malformed textarea returns a clean 400 without dirty state.
        rm = (register_mode or "browser").strip().lower()
        sm = (signup_method or "email").strip().lower()
        manual_phone_state = None
        if not rt_email_only and not access_token_only and not pay_only and sm != "phone":
            manual_phone_state = manual_phone_otp.sync_from_text(manual_phone_otp_text)

        # Reset (auto-loop 跨 iteration 时保留之前的日志，方便用户连续看)
        global _preserve_log_on_next_start
        if not _preserve_log_on_next_start:
            _log_lines = []
            _seq_counter = 0
        _preserve_log_on_next_start = False
        _started_at = time.time()
        _ended_at = None
        _exit_code = None
        _cmd = cmd
        _mode = mode
        _otp_file = otp_p
        _otp_to_db = False
        _otp_file_is_temp = otp_p is not None
        _otp_pending = False
        _otp_wait_started_at = 0.0
        _otp_manual_prompt = False
        _active_gopay_phone = active_phone
        _email_otp_pending = False
        _email_otp_email = ""

        env = {**os.environ, "PYTHONUNBUFFERED": "1"}
        for stale_key in (
            "WEBUI_MANUAL_LOGIN_EMAIL",
            "WEBUI_MANUAL_LOGIN_PASSWORD",
            "WEBUI_EMAIL_OTP_URL",
            "WEBUI_EMAIL_OTP_SOURCE",
            "WEBUI_SIGNUP_METHOD",
            "WEBUI_REGISTRATION_PASSWORD",
            "RT_EMAIL_PROTOCOL_OAUTH_FIRST",
            "RT_PHONE_PROTOCOL_OAUTH_FIRST",
            "RT_EMAIL_ONLY_NO_PHONE",
            "OAUTH_CODEX_RT_BEFORE_CALLBACK",
            "OAUTH_CODEX_RT_EXCHANGE",
            "OAUTH_EXCHANGE_BEFORE_CALLBACK",
            "SKIP_OAUTH_TOKEN_EXCHANGE",
            "OAUTH_ALLOW_GENERIC_TOKEN_EXCHANGE",
            "OAUTH_ALLOW_GENERIC_TOKEN_BRUTE_FORCE",
            "HERO_SMS_API_KEY",
            "HERO_SMS_COUNTRY_ID",
            "HERO_SMS_COUNTRY_LABEL",
            "HERO_SMS_MAX_PRICE",
            "HERO_SMS_PREFERRED_PRICE",
            "HERO_SMS_CODE_WAIT_SECONDS",
            "HERO_SMS_CODE_TIMEOUT_WINDOWS",
            "HERO_SMS_CODE_POLL_INTERVAL_SECONDS",
            "HERO_SMS_CODE_POLL_ROUNDS",
            "HERO_SMS_RESEND_ATTEMPTS",
            "HERO_SMS_REPLACEMENT_LIMIT",
            "HERO_SMS_MANUAL_PHONE_NUMBER",
            "MANUAL_PHONE_OTP_ENABLED",
            "MANUAL_PHONE_OTP_POOL_PATH",
            "MANUAL_PHONE_OTP_POOL_JSON",
            "USMS8_RT_ADD_PHONE_ENABLED",
            "WEBUI_EXTERNAL_RT_SKIP_ADD_PHONE",
            "USMS8_NUM",
            "USMS8_EXPIRY",
            "USMS8_PREFIX",
            "PAYPAL_CHECKOUT_SMS_TEXT",
            "PAYPAL_CHECKOUT_CARD_POOL_TEXT",
        ):
            env.pop(stale_key, None)
        email_otp_source = ""
        try:
            state = outlook_otp_config.sync_from_wizard_state() or outlook_otp_config.load_state()
            email_otp_source = str((state or {}).get("source") or "").strip().lower()
        except Exception:
            email_otp_source = ""
        if email_otp_source == outlook_otp_config.SOURCE_ICLOUD:
            # iCloud aliases deliver OpenAI mail through the X7 forwarding inbox;
            # both registration and RT login poll the WebUI email-otp endpoint.
            env["WEBUI_EMAIL_OTP_SOURCE"] = outlook_otp_config.SOURCE_ICLOUD
            env["WEBUI_EMAIL_OTP_URL"] = email_otp.otp_url()
        if gopay:
            env["WEBUI_GOPAY_OTP_URL"] = wa_relay.otp_url()
        manual_email = (manual_login_email or "").strip() if pay_only else ""
        if manual_email:
            env["WEBUI_MANUAL_LOGIN_EMAIL"] = manual_email
            env["WEBUI_MANUAL_LOGIN_PASSWORD"] = manual_login_password or ""
            env["WEBUI_EMAIL_OTP_URL"] = email_otp.otp_url()
        if selected_pay_only_link:
            # Selected dual-backup pay-only logs into existing email accounts;
            # it should collect email OTP only and skip any add-phone branch.
            env["USMS8_RT_ADD_PHONE_ENABLED"] = "0"
            env["WEBUI_EXTERNAL_RT_SKIP_ADD_PHONE"] = "1"
        if paypal_link_only:
            # Any dual-backup hosted checkout browser phase can use the UI-provided
            # phone/card pools; non-dual payment paths never receive these env vars.
            checkout_sms_text = str(paypal_checkout_sms_text or "").strip()
            checkout_card_pool_text = str(paypal_checkout_card_pool_text or "").strip()
            if checkout_sms_text:
                env["PAYPAL_CHECKOUT_SMS_TEXT"] = checkout_sms_text
            if checkout_card_pool_text:
                env["PAYPAL_CHECKOUT_CARD_POOL_TEXT"] = checkout_card_pool_text
            env["PAYPAL_CHECKOUT_CARD_USE_LIMIT"] = str(max(1, int(paypal_checkout_card_use_limit or 1)))
        if rt_email_only:
            env["RT_EMAIL_ONLY_NO_PHONE"] = "1"
            env["RT_PHONE_PROTOCOL_OAUTH_FIRST"] = "0"
            env["USMS8_RT_ADD_PHONE_ENABLED"] = "0"
            env["WEBUI_EXTERNAL_RT_SKIP_ADD_PHONE"] = "1"
        # 注册路径切换：browser=Camoufox/Playwright；protocol=auth_flow HTTP 直连
        env["WEBUI_REG_MODE"] = "protocol" if rm == "protocol" else "browser"
        if not pay_only and not access_token_only:
            env["WEBUI_SIGNUP_METHOD"] = "phone" if sm == "phone" else "email"
            password_text = str(registration_password or "").strip() or "zdl6630441.."
            env["WEBUI_REGISTRATION_PASSWORD"] = password_text
            if sm != "phone":
                if rt_email_only:
                    # This selected RT mode is email-OTP only, so no phone pool or usms8 settings are exported.
                    pass
                elif paypal_link_only:
                    # 双备份第一阶段只接邮箱验证码；遇到 add-phone 直接跳过，不买短信号。
                    env["USMS8_RT_ADD_PHONE_ENABLED"] = "0"
                    env["WEBUI_EXTERNAL_RT_SKIP_ADD_PHONE"] = "1"
                # Email accounts can hit add-phone both during protocol signup
                # and later while the RT capture flow runs in card.py.
                elif manual_phone_state and manual_phone_otp.has_entries(manual_phone_state):
                    env["MANUAL_PHONE_OTP_ENABLED"] = "1"
                    snapshot_path = _write_manual_phone_otp_snapshot(manual_phone_state)
                    if snapshot_path:
                        env["MANUAL_PHONE_OTP_POOL_PATH"] = snapshot_path
                if not paypal_link_only and not rt_email_only:
                    env["USMS8_NUM"] = str(usms8_num or 2).strip() or "2"
                    env["USMS8_EXPIRY"] = str(usms8_expiry or 1).strip() or "1"
                    env["USMS8_PREFIX"] = str(usms8_prefix or "1581").strip() or "1581"
            if (rt_only or external_rt_only) and rm == "protocol" and sm != "phone":
                # Selected email RT backfill should mirror any-auto-register:
                # establish login/session, then run an independent Codex
                # OAuth+PKCE authorize chain for the refresh_token.
                env["RT_EMAIL_PROTOCOL_OAUTH_FIRST"] = "1"
                env["OAUTH_CODEX_RT_BEFORE_CALLBACK"] = "1"
                env["OAUTH_CODEX_RT_EXCHANGE"] = "1"
                env["OAUTH_EXCHANGE_BEFORE_CALLBACK"] = "0"
                env["SKIP_OAUTH_TOKEN_EXCHANGE"] = "1"
                env["OAUTH_ALLOW_GENERIC_TOKEN_EXCHANGE"] = "0"
                env["OAUTH_ALLOW_GENERIC_TOKEN_BRUTE_FORCE"] = "0"
            if sm == "phone":
                phone_env = {
                    "HERO_SMS_API_KEY": hero_sms_api_key,
                    "HERO_SMS_COUNTRY_ID": hero_sms_country_id,
                    "HERO_SMS_COUNTRY_LABEL": hero_sms_country_label,
                    "HERO_SMS_MAX_PRICE": hero_sms_max_price,
                    "HERO_SMS_PREFERRED_PRICE": hero_sms_preferred_price,
                    "HERO_SMS_CODE_WAIT_SECONDS": phone_code_wait_seconds,
                    "HERO_SMS_CODE_TIMEOUT_WINDOWS": phone_code_timeout_windows,
                    "HERO_SMS_CODE_POLL_INTERVAL_SECONDS": phone_code_poll_interval_seconds,
                    "HERO_SMS_CODE_POLL_ROUNDS": phone_code_poll_rounds,
                    "HERO_SMS_RESEND_ATTEMPTS": phone_resend_attempts,
                    "HERO_SMS_REPLACEMENT_LIMIT": phone_replacement_limit,
                    "HERO_SMS_MANUAL_PHONE_NUMBER": phone_manual_number,
                }
                for key, value in phone_env.items():
                    if value is None:
                        continue
                    text = str(value).strip()
                    if text:
                        env[key] = text
        if env_overrides:
            for k, v in env_overrides.items():
                if v is None:
                    env.pop(str(k), None)
                else:
                    env[str(k)] = str(v)
        try:
            proc = subprocess.Popen(
                cmd,
                cwd=str(s.ROOT),
                stdout=subprocess.PIPE,
                stderr=subprocess.STDOUT,
                text=True,
                bufsize=1,
                env=env,
                # 让 pipeline 子进程独立成 session leader，webui 后端重启时
                # 不会随之被杀。stop() 用 killpg 显式终止整组。
                start_new_session=True,
            )
        except FileNotFoundError as e:
            _ended_at = time.time()
            _exit_code = -1
            raise RuntimeError(f"failed to spawn: {e}") from e
        _proc = proc

        threading.Thread(target=_drain, args=(proc,), daemon=True).start()
    return status()


def _detect_otp_wait_target(line: str) -> tuple[str, Optional[Path]]:
    """Return (kind, path) from GoPay OTP wait markers."""
    if "GOPAY_OTP_REQUEST" in line:
        m = re.search(r"\bpath=(.+?)\s*$", line)
        if m:
            return "file", Path(m.group(1).strip().strip("'\""))
        return "file", _otp_file

    # Legacy configured file provider path.
    m = re.search(r"\[gopay\]\s+waiting WhatsApp OTP from file:\s*(.+?)\s*$", line)
    if m:
        return "file", Path(m.group(1).strip().strip("'\""))

    # New DB-backed WebUI provider, e.g.
    # [gopay] waiting WhatsApp OTP from relay: http://127.0.0.1:8765/api/whatsapp/latest-otp?...
    if re.search(r"\[gopay\]\s+waiting WhatsApp OTP from relay:", line):
        return "db", None
    return "", None


def _detect_email_otp_wait_target(line: str) -> str:
    m = re.search(r"\bEMAIL_OTP_REQUEST\s+email=(\S+)", line)
    if m:
        return m.group(1).strip().strip("'\"")
    m = re.search(r"\[webui-email-otp\]\s+waiting email OTP email=(\S+)", line)
    if m:
        return m.group(1).strip().strip("'\"")
    return ""


def _clear_gopay_otp_wait() -> None:
    """Clear the manual fallback state once GoPay confirms the OTP was used."""
    global _otp_pending, _otp_manual_prompt, _otp_wait_started_at
    _otp_pending = False
    _otp_manual_prompt = False
    _otp_wait_started_at = 0.0


def _drain(proc: subprocess.Popen) -> None:
    global _ended_at, _exit_code, _seq_counter, _log_lines, _otp_pending, _otp_file, _otp_to_db
    global _otp_wait_started_at, _otp_manual_prompt, _otp_file_is_temp
    global _email_otp_pending, _email_otp_email
    last_link_ref = ""
    try:
        if proc.stdout is None:
            return
        for line in iter(proc.stdout.readline, ""):
            line = line.rstrip()
            if not line:
                continue
            with _lock:
                _seq_counter += 1
                _log_lines.append({"seq": _seq_counter, "ts": time.time(), "line": line})
                if len(_log_lines) > 3000:
                    _log_lines = _log_lines[-2000:]
                # Detect GoPay OTP request/wait markers.  The second form is
                # used by the configured WhatsApp relay provider; making it
                # pending lets the existing WebUI OTP modal act as a fallback
                # when WhatsApp hides OTP bodies from linked devices.
                wait_kind, wait_path = _detect_otp_wait_target(line)
                if wait_kind:
                    _otp_to_db = wait_kind == "db"
                    _otp_file = wait_path
                    _otp_file_is_temp = _otp_file_is_temp or "GOPAY_OTP_REQUEST" in line
                    _otp_pending = True
                    _otp_wait_started_at = time.time()
                    _otp_manual_prompt = wait_kind != "db"
                email_wait = _detect_email_otp_wait_target(line)
                if email_wait:
                    _email_otp_pending = True
                    _email_otp_email = email_wait
                if "EMAIL_OTP_RECEIVED" in line:
                    _email_otp_pending = False
                if _GOPAY_OTP_DONE_RE.search(line):
                    _clear_gopay_otp_wait()

                # Track the merchant reference from the linking step so we can
                # store it alongside the linked-state record on charge settle.
                m = _LINK_OK_RE.search(line)
                if m:
                    last_link_ref = m.group(1).strip().strip(",.")

                # 提前检测 406：Midtrans 已经认定 phone 绑了，本地应同步。
                # 不等 charge settled 才更新——失败的支付也会留下 linked 状态，
                # 否则下一单还会盲目重试，被同样的 406 拦下。
                if _LINK_406_RE.search(line) and _active_gopay_phone:
                    try:
                        link_state.mark_linked(
                            _active_gopay_phone,
                            payment_ref=last_link_ref or "auto_from_406",
                            source="pipeline_406_detect",
                        )
                    except Exception:
                        pass

                # Mark the configured phone as linked when a charge settles.
                # GoPay treats the phone as bound at this point, so subsequent
                # linking attempts return 406 unless an external service has
                # called /api/gopay/link-state/unlink in the meantime.
                if _CHARGE_SETTLED_RE.search(line) and _active_gopay_phone:
                    try:
                        link_state.mark_linked(
                            _active_gopay_phone,
                            payment_ref=last_link_ref,
                            source="pipeline",
                        )
                    except Exception:
                        pass
    finally:
        proc.wait()
        with _lock:
            _ended_at = time.time()
            _exit_code = proc.returncode
            _clear_gopay_otp_wait()
            _email_otp_pending = False
            # Cleanup OTP file.  For the auto relay path this intentionally
            # removes stale OTPs too; future waits use mtime checks, but an
            # empty/clean file is easier to reason about.
            if _otp_file is not None:
                try:
                    _otp_file.unlink(missing_ok=True)
                except Exception:
                    pass


def stop() -> dict:
    global _proc
    with _lock:
        proc = _proc
        if proc is None or proc.poll() is not None:
            return status()
    # subprocess 是独立 session leader（start_new_session=True），用 killpg
    # 终止整组，否则只 SIGTERM 父进程会留下 xvfb-run/python pipeline 孤儿。
    try:
        os.killpg(os.getpgid(proc.pid), signal.SIGTERM)
    except (ProcessLookupError, PermissionError):
        try:
            proc.terminate()
        except Exception:
            pass
    try:
        proc.wait(timeout=5)
    except subprocess.TimeoutExpired:
        try:
            os.killpg(os.getpgid(proc.pid), signal.SIGKILL)
        except Exception:
            try:
                proc.kill()
            except Exception:
                pass
        try:
            proc.wait(timeout=2)
        except Exception:
            pass
    return status()


def submit_otp(value: str) -> dict:
    """Front-end calls this with the OTP user typed. Stores it in DB by default."""
    global _otp_pending, _otp_manual_prompt
    with _lock:
        if not _otp_pending:
            try:
                relay_status = wa_relay.status()
            except Exception:
                relay_status = {}
            if _current_relay_otp_block(relay_status, 0.0):
                wa_relay.submit_manual_otp(value)
                return status()
            raise RuntimeError("no OTP currently requested")
        path = _otp_file
        use_db = _otp_to_db
    if use_db:
        wa_relay.submit_manual_otp(value)
    else:
        if path is None:
            raise RuntimeError("no OTP file currently requested")
        path.parent.mkdir(parents=True, exist_ok=True)
        path.write_text(value.strip(), encoding="utf-8")
    with _lock:
        _otp_pending = False
        _otp_manual_prompt = False
    return status()


def submit_email_otp(value: str, *, email: str = "") -> dict:
    """Store a manually entered OpenAI email OTP for the waiting child flow."""
    global _email_otp_pending
    with _lock:
        target = (email or _email_otp_email or "").strip().lower()
        if not _email_otp_pending and not target:
            raise RuntimeError("no email OTP currently requested")
    email_otp.submit_manual_otp(target, value)
    with _lock:
        _email_otp_pending = False
    return status()


def append_log(line: str) -> None:
    """Append a synthetic line into the rolling log (used by auto-loop to inject
    [auto-loop] progress markers between subprocess iterations)."""
    global _seq_counter, _log_lines
    with _lock:
        _seq_counter += 1
        _log_lines.append({"seq": _seq_counter, "ts": time.time(), "line": line})
        if len(_log_lines) > 3000:
            _log_lines = _log_lines[-2000:]


def preserve_log_on_next_start() -> None:
    """Auto-loop calls before each runner.start() to keep the rolling log
    instead of wiping it on every iteration."""
    global _preserve_log_on_next_start
    _preserve_log_on_next_start = True


def get_lines_since(since_seq: int = 0, limit: int = 1000) -> list[dict]:
    with _lock:
        return [e for e in _log_lines if e["seq"] > since_seq][:limit]


def get_tail(n: int = 200) -> list[dict]:
    with _lock:
        return _log_lines[-n:]
