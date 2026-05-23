"""Mode-aware configuration health checks for pipeline starts.

The goal is to fail fast before a real registration/payment run consumes time
or external state.  The checks are intentionally local and side-effect free:
they inspect SQLite runtime config, exported JSON config, and local inventory,
but they do not call Cloudflare/OpenAI/Stripe/PayPal/GoPay.
"""
from __future__ import annotations

import json
import os
from pathlib import Path
from typing import Any

from . import settings as s
from .account_inventory import build_accounts_inventory
from .db import get_db
from . import wa_relay
from . import icloud_otp_config
from . import outlook_otp_config


_PLACEHOLDER_MARKERS = (
    "your_",
    "your-",
    "example.com",
    "example street",
    "tester@example.com",
    "you@your-catch-all-zone.com",
    "your_paypal_password",
    "your_6_digit_gopay_pin",
    "subdomain.example.com",
    "change_me",
    "changeme",
    "todo",
)


def _text(value: Any) -> str:
    return "" if value is None else str(value).strip()


def _is_missing(value: Any, *, allow_example: bool = False) -> bool:
    text = _text(value)
    if not text:
        return True
    if allow_example:
        return False
    low = text.lower()
    if low in {"", "none", "null", "undefined"}:
        return True
    return any(marker in low for marker in _PLACEHOLDER_MARKERS)


def _get(obj: Any, path: str, default: Any = None) -> Any:
    cur = obj
    for part in path.split("."):
        if not isinstance(cur, dict):
            return default
        cur = cur.get(part)
    return default if cur is None else cur


def _load_json(path: Path) -> tuple[dict, str]:
    try:
        data = json.loads(path.read_text(encoding="utf-8"))
    except FileNotFoundError:
        return {}, f"文件不存在: {path}"
    except Exception as e:
        return {}, f"JSON 解析失败: {path}: {e}"
    if not isinstance(data, dict):
        return {}, f"JSON 顶层不是对象: {path}"
    return data, ""


def _resolve_reg_config_path(pay_cfg: dict) -> Path:
    raw = _text(_get(pay_cfg, "fresh_checkout.auth.auto_register.config_path"))
    if not raw:
        return s.REG_CONFIG_PATH
    p = Path(raw)
    return p if p.is_absolute() else (s.ROOT / p)


def _check(
    checks: list[dict],
    name: str,
    status: str,
    message: str,
    *,
    missing: list[str] | None = None,
    blocking: bool | None = None,
    details: str = "",
    action: str = "",
) -> None:
    if blocking is None:
        blocking = status == "fail"
    checks.append({
        "name": name,
        "status": status,
        "message": message,
        "missing": missing or [],
        "blocking": bool(blocking),
        "details": details,
        "action": action,
    })


def _effective_cloudflare_secret_presence() -> dict[str, bool]:
    secrets = get_db().get_runtime_json("secrets", {})
    cf = (secrets.get("cloudflare") or {}) if isinstance(secrets, dict) else {}
    return {
        "cloudflare.api_token": bool(
            _text(os.getenv("CF_API_TOKEN"))
            or _text(cf.get("kv_api_token"))
            or _text(cf.get("api_token"))
        ),
        "cloudflare.account_id": bool(
            _text(os.getenv("CF_ACCOUNT_ID"))
            or _text(cf.get("account_id"))
        ),
        "cloudflare.otp_kv_namespace_id": bool(
            _text(os.getenv("CF_OTP_KV_NAMESPACE_ID"))
            or _text(cf.get("otp_kv_namespace_id"))
        ),
    }


def _missing_paths(obj: dict, paths: list[str]) -> list[str]:
    return [p for p in paths if _is_missing(_get(obj, p))]


def _target_identities(req: dict) -> list[str]:
    """Normalize selected inventory identities from either JSON array or comma text."""
    raw = req.get("target_emails") or []
    if isinstance(raw, str):
        raw = raw.split(",")
    seen: set[str] = set()
    targets: list[str] = []
    for item in raw:
        text = _text(item).lower()
        if not text or text in seen:
            continue
        seen.add(text)
        targets.append(text)
    return targets


def _is_rt_only(req: dict) -> bool:
    """RT-only 只给选中老账号补 refresh_token，不新注册也不走支付。"""
    return bool(req.get("rt_only")) or bool(req.get("external_rt_only"))


def _is_access_token_only(req: dict) -> bool:
    """Selected accessToken backfill only logs in existing accounts and writes auth back."""
    mode = _text(req.get("mode")) or "single"
    return bool(req.get("access_token_only")) and mode not in {"free_register", "free_backfill_rt"}


def _is_paypal_link_only(req: dict) -> bool:
    """双备份第一阶段只注册账号并生成 hosted checkout 长链接。"""
    mode = _text(req.get("mode")) or "single"
    payment_method = (_text(req.get("payment_method")) or "both").lower()
    return bool(
        req.get("paypal_link_only", True)
        and bool(req.get("paypal", True))
        and payment_method == "both"
        and not bool(req.get("gopay"))
        and not bool(req.get("pay_only"))
        and not bool(req.get("register_only"))
        and not _is_rt_only(req)
        and not _is_access_token_only(req)
        and mode not in {"free_register", "free_backfill_rt"}
    )


def _is_paypal_selected_pay_only_link(req: dict) -> bool:
    """选中账号 pay-only 在双备份下复用账号登录，只生成并打开 hosted checkout。"""
    mode = _text(req.get("mode")) or "single"
    payment_method = (_text(req.get("payment_method")) or "both").lower()
    targets = _target_identities(req)
    return bool(
        req.get("paypal_link_only", True)
        and bool(req.get("paypal", True))
        and payment_method == "both"
        and bool(req.get("pay_only"))
        and targets
        and not bool(req.get("gopay"))
        and not bool(req.get("register_only"))
        and not _is_rt_only(req)
        and not _is_access_token_only(req)
        and mode not in {"free_register", "free_backfill_rt"}
    )


def _is_paypal_checkout_link_flow(req: dict) -> bool:
    """All dual-backup flows that stop at/open a hosted checkout link."""
    return _is_paypal_link_only(req) or _is_paypal_selected_pay_only_link(req)


def _is_rt_backfill_mode(req: dict) -> bool:
    """补 RT 模式处理已有账号，不用新邮箱池库存做启动前硬拦截。"""
    mode = _text(req.get("mode")) or "single"
    return _is_rt_only(req) or mode == "free_backfill_rt"


def _requires_registration(req: dict) -> bool:
    mode = _text(req.get("mode")) or "single"
    if _is_access_token_only(req):
        return False
    if _is_rt_backfill_mode(req):
        return False
    if mode == "free_register":
        return True
    if mode == "free_backfill_rt":
        return False
    return not bool(req.get("pay_only"))


def _requires_email_otp(req: dict) -> bool:
    mode = _text(req.get("mode")) or "single"
    if _is_access_token_only(req):
        return True
    # 补 RT 用选中的已有账号推进，不能因为“新邮箱池”没有 available 账号就拒绝启动。
    if _is_rt_backfill_mode(req):
        return False
    return (
        _requires_registration(req)
        or _is_paypal_selected_pay_only_link(req)
        or mode == "free_backfill_rt"
        or bool(req.get("register_only"))
    )


def _manual_login_requested(req: dict) -> bool:
    return bool(req.get("pay_only")) and bool(_text(req.get("manual_login_email")))


def _payment_kind(req: dict) -> str:
    mode = _text(req.get("mode")) or "single"
    if _is_access_token_only(req):
        return "none"
    if _is_rt_backfill_mode(req):
        return "none"
    if mode in {"free_register", "free_backfill_rt"} or bool(req.get("register_only")):
        return "none"
    if _is_paypal_checkout_link_flow(req):
        return "none"
    if bool(req.get("gopay")):
        return "gopay"
    if bool(req.get("paypal", True)):
        return "paypal"
    return "card"


def _signup_method(req: dict, reg_cfg: dict | None = None) -> str:
    requested = _text(req.get("signup_method")).lower()
    if requested in {"email", "phone"}:
        return requested
    signup = (reg_cfg or {}).get("signup") if isinstance((reg_cfg or {}).get("signup"), dict) else {}
    configured = _text(signup.get("method")).lower()
    return "phone" if configured == "phone" else "email"


def _config_has_embedded_auth(pay_cfg: dict) -> bool:
    auth = _get(pay_cfg, "fresh_checkout.auth", {})
    if not isinstance(auth, dict):
        return False
    return any(
        not _is_missing(auth.get(key), allow_example=True)
        for key in ("session_token", "access_token", "cookie_header")
    )


def _check_config_files(checks: list[dict], req: dict) -> tuple[dict, dict, Path]:
    pay_cfg, pay_err = _load_json(s.PAY_CONFIG_PATH)
    if pay_err:
        _check(
            checks,
            "pay_config",
            "fail",
            "支付/运行配置文件不可用",
            missing=[str(s.PAY_CONFIG_PATH)],
            details=pay_err,
            action="先在配置向导导出配置，或修复 CTF-pay/config.paypal.json",
        )
        return {}, {}, s.REG_CONFIG_PATH
    _check(
        checks,
        "pay_config",
        "ok",
        "支付/运行配置文件可读取",
        details=str(s.PAY_CONFIG_PATH),
        blocking=False,
    )

    reg_path = _resolve_reg_config_path(pay_cfg)
    reg_cfg: dict = {}
    if _requires_registration(req):
        reg_cfg, reg_err = _load_json(reg_path)
        if reg_err:
            _check(
                checks,
                "reg_config",
                "fail",
                "注册配置文件不可用",
                missing=[str(reg_path)],
                details=reg_err,
                action="重新导出配置向导，确认 fresh_checkout.auth.auto_register.config_path 指向真实 CTF-reg 配置",
            )
        else:
            _check(
                checks,
                "reg_config",
                "ok",
                "注册配置文件可读取",
                details=str(reg_path),
                blocking=False,
            )
    return pay_cfg, reg_cfg, reg_path


def _check_cloudflare_kv(checks: list[dict], req: dict) -> None:
    if _is_access_token_only(req):
        # Existing-account login may ask for OTP, but it must not consume the new-email pool.
        _check(
            checks,
            "email_otp_gate",
            "ok",
            "选中补 accessToken 只登录已有账号，不检查新邮箱 available 库存",
            blocking=False,
        )
        return
    if _is_rt_backfill_mode(req):
        _check(
            checks,
            "email_otp_gate",
            "ok",
            "补 RT 不检查新邮箱/Outlook available 库存，直接使用选中的已有账号推进",
            blocking=False,
        )
        return
    if _manual_login_requested(req):
        _check(
            checks,
            "cloudflare_kv_secrets",
            "ok",
            "现有账号邮箱 OTP 走 WebUI relay；iCloud 默认用 X7 中转邮箱接收，不需要 Cloudflare KV",
            blocking=False,
        )
        return
    if outlook_otp_config.is_enabled():
        _check_outlook_otp_accounts(checks, req)
        return
    if icloud_otp_config.is_enabled():
        _check_icloud_otp_pool(checks, req)
        return
    presence = _effective_cloudflare_secret_presence()
    missing = [name for name, ok in presence.items() if not ok]
    if not missing:
        _check(
            checks,
            "cloudflare_kv_secrets",
            "ok",
            "Cloudflare KV OTP 凭证已配置",
            details="来源：环境变量或 SQLite runtime_meta[secrets].cloudflare",
            blocking=False,
        )
        return

    if _requires_email_otp(req):
        _check(
            checks,
            "cloudflare_kv_secrets",
            "fail",
            "注册 / OAuth 邮箱 OTP 需要 Cloudflare KV 凭证",
            missing=missing,
            action="去配置向导的 Cloudflare KV 步骤重新保存，或写入 SQLite runtime_meta[secrets].cloudflare",
        )
    else:
        _check(
            checks,
            "cloudflare_kv_secrets",
            "warn",
            "Cloudflare KV OTP 凭证缺失；pay-only 支付可继续，但后续补 RT/CPA 可能失败",
            missing=missing,
            blocking=False,
            action="如果需要自动拿 refresh_token，请先补齐 Cloudflare KV 凭证",
        )


def _check_outlook_otp_accounts(checks: list[dict], req: dict) -> None:
    """Validate the Outlook pool when Step04 selected Outlook for email OTP."""
    state = outlook_otp_config.load_state()
    total = len(state.get("accounts") or [])
    available = outlook_otp_config.available_count()
    if not _requires_email_otp(req):
        _check(
            checks,
            "outlook_otp_accounts",
            "ok",
            "当前模式不需要邮箱 OTP；Outlook 账号池不会被消费",
            details=f"available={available}, total={total}",
            blocking=False,
        )
        return
    if available > 0:
        _check(
            checks,
            "outlook_otp_accounts",
            "ok",
            f"Outlook OTP 账号池可用 {available} 个",
            details=f"total={total}",
            blocking=False,
        )
        return
    _check(
        checks,
        "outlook_otp_accounts",
        "fail",
        "Outlook OTP 账号池没有可用账号",
        missing=["cloudflare_kv.outlook_accounts_text 至少 1 个 available 账号"],
        action="在配置项04填入 Outlook 邮箱----密码----clientid----令牌，并重新导出配置",
    )


def _check_icloud_otp_pool(checks: list[dict], req: dict) -> None:
    """Validate the X7 iCloud text pool and forwarding mailbox selection."""
    counts = icloud_otp_config.pool_counts()
    available = int(counts.get("available") or 0)
    total = int(counts.get("total") or 0)
    if not _requires_email_otp(req):
        _check(
            checks,
            "icloud_otp_pool",
            "ok",
            "当前模式不需要邮箱 OTP；iCloud 邮箱池不会被消费",
            details=f"available={available}, total={total}",
            blocking=False,
        )
        return
    if not icloud_otp_config.forward_configured():
        _check(
            checks,
            "icloud_otp_pool",
            "fail",
            "iCloud 邮箱池缺少转发收件箱配置",
            missing=["X7 config.json mail_forward.login_secret"],
            action="在 X7-iCloud config.json 配好 mail_forward，或设置 WEBUI_ICLOUD_FORWARD_* 环境变量",
        )
        return
    if available > 0:
        _check(
            checks,
            "icloud_otp_pool",
            "ok",
            f"iCloud OTP 邮箱池可用 {available} 个",
            details=f"total={total}, path={icloud_otp_config.fresh_accounts_path()}",
            blocking=False,
        )
        return
    _check(
        checks,
        "icloud_otp_pool",
        "fail",
        "iCloud OTP 邮箱池没有全新邮箱",
        missing=["成功获取凭证/accounts全新邮箱.txt 至少 1 个邮箱"],
        action="在 X7-iCloud 生成/同步全新 iCloud 邮箱后重试",
    )


def _check_registration_config(checks: list[dict], req: dict, reg_cfg: dict) -> None:
    if not _requires_registration(req):
        return
    method = _signup_method(req, reg_cfg)
    if method == "phone":
        _check_phone_signup_config(checks, req, reg_cfg)
    if outlook_otp_config.is_enabled():
        _check(
            checks,
            "mail_domains",
            "ok",
            "注册邮箱由 Outlook/Hotmail 账号池提供，不需要 catch-all 域名",
            blocking=False,
        )
    elif icloud_otp_config.is_enabled():
        _check(
            checks,
            "mail_domains",
            "ok",
            "注册邮箱由 iCloud 邮箱池提供，验证码走转发邮箱，不需要 catch-all 域名",
            blocking=False,
        )
    else:
        signup = reg_cfg.get("signup") if isinstance(reg_cfg.get("signup"), dict) else {}
        bind_email_after_phone = bool(signup.get("bind_email_after_phone", True))
        if method == "phone" and not bind_email_after_phone:
            _check(
                checks,
                "mail_domains",
                "ok",
                "手机号注册未启用后续邮箱绑定，不检查 catch-all 域名",
                blocking=False,
            )
            return
        mail = reg_cfg.get("mail") if isinstance(reg_cfg.get("mail"), dict) else {}
        domains = mail.get("catch_all_domains")
        has_domain = False
        if isinstance(domains, list):
            has_domain = any(not _is_missing(x) for x in domains)
        has_domain = has_domain or not _is_missing(mail.get("catch_all_domain"))
        if not has_domain:
            _check(
                checks,
                "mail_domains",
                "fail",
                "注册需要 catch-all 邮箱域名",
                missing=["mail.catch_all_domain 或 mail.catch_all_domains"],
                action="在配置向导 Cloudflare 步骤填写 zone_names 后重新导出配置",
            )
        else:
            _check(
                checks,
                "mail_domains",
                "ok",
                "注册邮箱域名已配置",
                blocking=False,
            )

    captcha_key = _text(_get(reg_cfg, "captcha.client_key"))
    if not captcha_key:
        _check(
            checks,
            "captcha",
            "warn",
            "注册 captcha client_key 未配置；遇到验证码时可能失败",
            missing=["captcha.client_key"],
            blocking=False,
            action="如近期注册触发验证码，先在配置向导补打码平台配置",
        )


def _check_phone_signup_config(checks: list[dict], req: dict, reg_cfg: dict) -> None:
    register_mode = _text(req.get("register_mode") or "browser").lower()
    phone = reg_cfg.get("phone_sms") if isinstance(reg_cfg.get("phone_sms"), dict) else {}
    provider = _text(req.get("phone_sms_provider") or phone.get("provider") or "herosms").lower()
    api_key = _text(req.get("hero_sms_api_key") or os.getenv("HERO_SMS_API_KEY") or phone.get("api_key"))
    country_id = _text(req.get("hero_sms_country_id") or phone.get("country_id") or "16")
    if provider not in {"herosms", "hero-sms", "hero_sms"}:
        _check(
            checks,
            "phone_signup",
            "fail",
            "手机号注册当前只支持 HeroSMS",
            missing=["phone_sms.provider=herosms"],
            action="把接码服务商选择为 HeroSMS",
        )
        return
    missing = []
    if not api_key:
        missing.append("hero_sms_api_key")
    if not country_id:
        missing.append("hero_sms_country_id")
    if missing:
        _check(
            checks,
            "phone_signup",
            "fail",
            "手机号注册缺少 HeroSMS 配置",
            missing=missing,
            action="在运行页接码设置填写 HeroSMS API 和国家优先级",
        )
        return
    _check(
        checks,
        "phone_signup",
        "ok",
        "手机号注册 HeroSMS 配置已就绪",
        details=f"provider=HeroSMS, country_id={country_id}, register_mode={register_mode or 'browser'}",
        blocking=False,
    )


def _check_payment_config(checks: list[dict], req: dict, pay_cfg: dict) -> None:
    kind = _payment_kind(req)
    if kind == "none":
        message = "双备份只生成/打开 checkout 长链接，不检查 PayPal 凭据" if _is_paypal_checkout_link_flow(req) else "当前模式不走支付"
        _check(checks, "payment_config", "ok", message, blocking=False)
        return

    if kind == "gopay":
        gp = pay_cfg.get("gopay") if isinstance(pay_cfg.get("gopay"), dict) else {}
        missing = [
            key for key in ("country_code", "phone_number", "pin")
            if _is_missing(gp.get(key))
        ]
        if missing:
            _check(
                checks,
                "gopay_config",
                "fail",
                "GoPay 支付配置不完整",
                missing=[f"gopay.{x}" for x in missing],
                action="在配置向导 GoPay 步骤填写国家码、手机号和 6 位 PIN 后重新导出",
            )
        else:
            _check(checks, "gopay_config", "ok", "GoPay 支付配置已配置", blocking=False)

        wa = wa_relay.status()
        if wa.get("status") == "connected":
            _check(
                checks,
                "whatsapp_relay",
                "ok",
                "WhatsApp relay 已连接，可自动接收 GoPay OTP",
                details=f"engine={wa.get('engine')}",
                blocking=False,
            )
        else:
            _check(
                checks,
                "whatsapp_relay",
                "warn",
                "WhatsApp relay 当前未连接；GoPay OTP 将等待自动 relay 或前端手动补录",
                details=f"status={wa.get('status')}",
                blocking=False,
                action="如需自动接收 GoPay OTP，先打开 WhatsApp 登录入口扫码连接",
            )
        return

    if kind == "paypal":
        pp = pay_cfg.get("paypal") if isinstance(pay_cfg.get("paypal"), dict) else {}
        missing = [
            key for key in ("email", "password")
            if _is_missing(pp.get(key))
        ]
        if missing:
            _check(
                checks,
                "paypal_config",
                "fail",
                "PayPal 支付配置不完整",
                missing=[f"paypal.{x}" for x in missing],
                action="在配置向导 PayPal 步骤填写邮箱和密码后重新导出",
            )
        else:
            _check(checks, "paypal_config", "ok", "PayPal 支付配置已配置", blocking=False)
        return

    cards = pay_cfg.get("cards") if isinstance(pay_cfg.get("cards"), list) else []
    usable = [
        c for c in cards
        if isinstance(c, dict)
        and all(not _is_missing(c.get(k), allow_example=True) for k in ("number", "cvc", "exp_month", "exp_year"))
    ]
    if not usable:
        _check(
            checks,
            "card_config",
            "fail",
            "卡支付配置不完整",
            missing=["cards[0].number", "cards[0].cvc", "cards[0].exp_month", "cards[0].exp_year"],
            action="在配置向导卡信息步骤填写卡信息后重新导出",
        )
    else:
        first = str(usable[0].get("number") or "")
        if first.startswith("424242"):
            _check(
                checks,
                "card_config",
                "warn",
                "检测到疑似 Stripe 测试卡号；真实支付前请确认已换成真实卡",
                blocking=False,
            )
        else:
            _check(checks, "card_config", "ok", "卡支付配置已配置", blocking=False)


def _check_pay_only_inventory(checks: list[dict], req: dict, pay_cfg: dict) -> None:
    if _is_access_token_only(req) or not bool(req.get("pay_only")):
        return
    if _manual_login_requested(req):
        _check(
            checks,
            "pay_only_inventory",
            "ok",
            "pay-only 将使用手动指定的现有账号登录",
            blocking=False,
        )
        return
    if _is_paypal_selected_pay_only_link(req):
        targets = _target_identities(req)
        missing = [
            email for email in targets
            if not get_db().find_latest_registered_account_by_identifier(email)
        ]
        if missing:
            _check(
                checks,
                "pay_only_inventory",
                "fail",
                "选中 pay-only 有账号不在库存中",
                missing=missing[:5],
                action="刷新账号库存后重新勾选，或确认该邮箱已注册入库",
            )
        else:
            _check(
                checks,
                "pay_only_inventory",
                "ok",
                f"选中账号 {len(targets)} 个，将登录获取 accessToken 后生成 checkout 长链接",
                blocking=False,
            )
        return
    inv = build_accounts_inventory()
    eligible = int((inv.get("counts") or {}).get("pay_only_eligible", 0) or 0)
    if eligible > 0:
        _check(
            checks,
            "pay_only_inventory",
            "ok",
            f"可复用账号库存 {eligible} 个",
            blocking=False,
        )
        return
    if _config_has_embedded_auth(pay_cfg):
        _check(
            checks,
            "pay_only_inventory",
            "warn",
            "数据库暂无可复用账号，将回退使用 config 里的 auth",
            blocking=False,
        )
        return
    _check(
        checks,
        "pay_only_inventory",
        "fail",
        "pay-only 没有可复用账号，且 config 里没有可回退 auth",
        missing=["registered_accounts 可复用账号", "fresh_checkout.auth.session_token/access_token/cookie_header"],
        action="先跑 register-only/注册流程生成账号，或在配置里填入可用 session/access token",
    )


def _access_token_login_email(account: dict) -> str:
    """Return the email identity this mode can use without entering phone/add-phone paths."""
    for key in ("bound_email", "email", "account_identifier"):
        value = _text(account.get(key)).lower()
        if "@" in value and not value.endswith("@phone.local"):
            return value
    return ""


def _check_access_token_inventory(checks: list[dict], req: dict) -> None:
    if not _is_access_token_only(req):
        return
    targets = _target_identities(req)
    if not targets:
        _check(
            checks,
            "access_token_inventory",
            "fail",
            "选中补 accessToken 缺少目标账号",
            missing=["target_emails"],
            action="在账号库存勾选账号后再点击“选中补 accessToken”",
        )
        return

    missing: list[str] = []
    no_email_login: list[str] = []
    no_password: list[str] = []
    for target in targets:
        account = get_db().find_latest_registered_account_by_identifier(target)
        if not account:
            missing.append(target)
            continue
        login_email = _access_token_login_email(account)
        if not login_email:
            no_email_login.append(target)
            continue
        if not _text(account.get("password")):
            no_password.append(login_email)

    if missing or no_email_login:
        problems = missing[:5] + no_email_login[:5]
        _check(
            checks,
            "access_token_inventory",
            "fail",
            "选中补 accessToken 有账号无法直接邮箱登录",
            missing=problems[:8],
            action="刷新账号库存后重新勾选，或确认选中账号已入库且有可登录邮箱",
        )
        return

    _check(
        checks,
        "access_token_inventory",
        "ok",
        f"选中账号 {len(targets)} 个，将只登录获取 accessToken 并写回库存",
        blocking=False,
    )
    if no_password:
        _check(
            checks,
            "access_token_password",
            "warn",
            "部分账号库存没有密码，登录可能需要依赖已有会话或后续人工处理",
            missing=no_password[:5],
            blocking=False,
        )


def _check_cpa(checks: list[dict], req: dict, pay_cfg: dict) -> None:
    cpa = pay_cfg.get("cpa") if isinstance(pay_cfg.get("cpa"), dict) else {}
    mode = _text(req.get("mode")) or "single"
    if not cpa.get("enabled"):
        if mode in {"free_register", "free_backfill_rt"}:
            _check(
                checks,
                "cpa_config",
                "warn",
                "CPA 未启用；free 模式会注册/补 RT，但不会推 CPA",
                blocking=False,
            )
        return

    required = ["base_url", "admin_key"]
    missing = [f"cpa.{p}" for p in required if _is_missing(cpa.get(p), allow_example=True)]

    if missing:
        _check(
            checks,
            "cpa_config",
            "fail" if mode in {"free_register", "free_backfill_rt"} else "warn",
            "CPA 配置不完整",
            missing=missing,
            blocking=mode in {"free_register", "free_backfill_rt"},
            action="在配置向导 CPA 步骤填写 base_url/admin_key 后重新导出",
        )
    else:
        _check(checks, "cpa_config", "ok", "CPA 配置已配置", blocking=False)


def _check_team_system(checks: list[dict], req: dict, pay_cfg: dict) -> None:
    mode = _text(req.get("mode")) or "single"
    if mode != "daemon":
        return
    ts = pay_cfg.get("team_system") if isinstance(pay_cfg.get("team_system"), dict) else {}
    missing = []
    if not ts.get("enabled"):
        missing.append("team_system.enabled")
    for key in ("base_url", "username", "password"):
        if _is_missing(ts.get(key), allow_example=True):
            missing.append(f"team_system.{key}")
    if missing:
        _check(
            checks,
            "team_system",
            "fail",
            "daemon 需要 team_system 配置",
            missing=missing,
            action="在配置向导 Team System 步骤补齐后重新导出配置",
        )
    else:
        _check(checks, "team_system", "ok", "team_system 配置已配置", blocking=False)


def _check_free_backfill_inventory(checks: list[dict], req: dict) -> None:
    if _text(req.get("mode")) != "free_backfill_rt":
        return
    inv = build_accounts_inventory()
    counts = inv.get("counts") or {}
    total = int(counts.get("registered_total", 0) or 0)
    candidates = int(counts.get("rt_missing", 0) or 0) + int(counts.get("rt_retryable", 0) or 0)
    if total <= 0:
        _check(
            checks,
            "backfill_inventory",
            "fail",
            "数据库里没有可补 RT 的老账号",
            missing=["registered_accounts"],
            action="先跑注册流程生成账号库存",
        )
    elif candidates <= 0:
        _check(
            checks,
            "backfill_inventory",
            "warn",
            "账号库存存在，但当前没有 RT 待补/可重试账号",
            blocking=False,
        )
    else:
        _check(checks, "backfill_inventory", "ok", f"RT 待补/可重试账号 {candidates} 个", blocking=False)


def build_config_health(req: dict | None = None) -> dict:
    req = dict(req or {})
    req.setdefault("mode", "single")
    req.setdefault("payment_method", "both")
    req.setdefault("paypal", True)
    req.setdefault("paypal_link_only", True)
    req.setdefault("paypal_open_link", True)
    # The Run page may start after the user only changed Step04 in the wizard.
    # Sync that saved answer into runtime_meta so subprocess mail_provider reads it.
    outlook_otp_config.sync_from_wizard_state()
    checks: list[dict] = []

    pay_cfg, reg_cfg, reg_path = _check_config_files(checks, req)
    if pay_cfg:
        _check_cloudflare_kv(checks, req)
        _check_registration_config(checks, req, reg_cfg)
        _check_payment_config(checks, req, pay_cfg)
        _check_pay_only_inventory(checks, req, pay_cfg)
        _check_access_token_inventory(checks, req)
        _check_cpa(checks, req, pay_cfg)
        _check_team_system(checks, req, pay_cfg)
        _check_free_backfill_inventory(checks, req)

    blocking = [c for c in checks if c.get("blocking") and c.get("status") == "fail"]
    return {
        "ok": not blocking,
        "mode": req.get("mode"),
        "payment_kind": _payment_kind(req),
        "requires_registration": _requires_registration(req),
        "requires_email_otp": _requires_email_otp(req),
        "paths": {
            "pay_config": str(s.PAY_CONFIG_PATH),
            "reg_config": str(reg_path),
            "database": str(get_db().path),
        },
        "checks": checks,
        "blocking": blocking,
    }


def health_error_message(health: dict) -> str:
    blocking = health.get("blocking") or []
    if not blocking:
        return ""
    head = blocking[0].get("message") or "配置健康检查未通过"
    missing: list[str] = []
    for check in blocking:
        missing.extend(check.get("missing") or [])
    suffix = f"；缺: {', '.join(missing[:6])}" if missing else ""
    if len(missing) > 6:
        suffix += f" 等 {len(missing)} 项"
    return head + suffix
