import json
import os
import time
from pathlib import Path
from . import settings as s
from .db import get_db
from . import outlook_otp_config, wa_relay


def _deep_merge(dst: dict, src: dict) -> dict:
    for k, v in src.items():
        if isinstance(v, dict) and isinstance(dst.get(k), dict):
            _deep_merge(dst[k], v)
        else:
            dst[k] = v
    return dst


def _backup(path: Path) -> Path | None:
    if not path.exists():
        return None
    bak = path.with_suffix(path.suffix + f".bak.{int(time.time())}")
    bak.write_bytes(path.read_bytes())
    return bak


def _payment_method(answers: dict) -> str:
    return str((answers.get("payment") or {}).get("method", "both") or "both").strip().lower()


def _normalize_gopay_otp_mode(value: str) -> str:
    try:
        return wa_relay._normalize_otp_mode(value)
    except Exception:
        return wa_relay.OTP_MODE_WHATSAPP_RELAY


def _text(value) -> str:
    return "" if value is None else str(value).strip()


def _int_value(value, default: int) -> int:
    try:
        return int(float(str(value).strip()))
    except Exception:
        return default


def _instance_gost_port(proxy: dict) -> int:
    """Use a per-instance gost port when the UI still submits the legacy default."""
    instance_default = _int_value(os.getenv("WEBUI_GOST_LISTEN_PORT"), 18898)
    submitted = _int_value((proxy or {}).get("gost_listen_port"), 18898)
    if os.getenv("WEBUI_GOST_LISTEN_PORT") and submitted == 18898:
        return instance_default
    return submitted


def _float_or_none(value):
    text = _text(value)
    if not text:
        return None
    try:
        return float(text)
    except Exception:
        return None


def _project_pay(answers: dict) -> dict:
    """Map flat wizard answers onto CTF-pay config schema."""
    out: dict = {}
    pm = _payment_method(answers)
    if "paypal" in answers and pm in ("paypal", "both"):
        out["paypal"] = answers["paypal"]
    if "captcha" in answers:
        out["captcha"] = {
            "api_url": answers["captcha"].get("api_url", ""),
            "api_key": answers["captcha"].get("api_key") or answers["captcha"].get("client_key", ""),
        }
        dd = answers["captcha"].get("datadome") if isinstance(answers["captcha"], dict) else None
        if isinstance(dd, dict) and dd.get("enabled"):
            block: dict = {"enabled": True}
            for key in ("proxy", "user_agent", "app_id"):
                value = dd.get(key)
                if value not in (None, ""):
                    block[key] = str(value).strip()
            for key, lo, hi in (
                ("max_retries", 0, 10),
                ("poll_interval_ms", 500, 30000),
                ("poll_timeout_s", 10, 600),
            ):
                if dd.get(key) in (None, ""):
                    continue
                try:
                    block[key] = max(lo, min(int(dd[key]), hi))
                except (TypeError, ValueError):
                    continue
            target_hosts = dd.get("target_hosts")
            if isinstance(target_hosts, list) and target_hosts:
                block["target_hosts"] = sorted({
                    str(h).strip().lower() for h in target_hosts if str(h or "").strip()
                })
            out["captcha"]["datadome"] = block
    if "team_system" in answers:
        out["team_system"] = answers["team_system"]
    if "cpa" in answers:
        out["cpa"] = answers["cpa"]
    if pm == "gopay" and "gopay" in answers:
        gp = answers["gopay"] or {}
        if all(gp.get(k) for k in ("country_code", "phone_number", "pin")):
            out["gopay"] = {
                "country_code": str(gp["country_code"]).lstrip("+"),
                "phone_number": str(gp["phone_number"]),
                "pin": str(gp["pin"]),
                "whatsapp_otp_mode": _normalize_gopay_otp_mode(
                    gp.get("whatsapp_otp_mode") or gp.get("otp_mode") or ""
                ),
            }
            if gp.get("midtrans_client_id"):
                out["gopay"]["midtrans_client_id"] = gp["midtrans_client_id"]
            out["gopay"]["otp"] = {
                "source": "auto",
                "timeout": int(gp.get("otp_timeout") or 300),
                "interval": 1,
            }
    if "team_plan" in answers:
        tp = answers["team_plan"] or {}
        plan: dict = {}
        for k in (
            "plan_name",
            "entry_point",
            "promo_campaign_id",
            "price_interval",
            "workspace_name",
            "seat_quantity",
            "billing_country",
            "billing_currency",
            "checkout_ui_mode",
            "output_url_mode",
            "is_coupon_from_query_param",
        ):
            if k in tp and tp[k] not in (None, ""):
                plan[k] = tp[k]
        if plan:
            if pm == "both":
                # 双备份第一阶段生成的是美国 hosted/provider checkout 长链接。
                plan["billing_country"] = "US"
                plan["billing_currency"] = "USD"
                plan["checkout_ui_mode"] = "hosted"
                plan["output_url_mode"] = "provider"
            out["fresh_checkout"] = {"plan": plan}
    if "daemon" in answers:
        out["daemon"] = answers["daemon"]
    if "stripe_runtime" in answers and pm in ("card", "both"):
        out["runtime"] = answers["stripe_runtime"]
    if "card" in answers and pm in ("card", "both"):
        out["cards"] = [answers["card"]]
    if "proxy" in answers:
        proxy = answers["proxy"]
        mode = proxy.get("mode")
        if mode == "webshare" and proxy.get("api_key"):
            gost_port = _instance_gost_port(proxy)
            out["webshare"] = {
                "enabled": True,
                "api_key": proxy["api_key"],
                "lock_country": proxy.get("lock_country", "US"),
                "refresh_threshold": proxy.get("refresh_threshold", 2),
                "zone_rotate_after_ip_rotations": proxy.get("zone_rotate_after_ip_rotations", 2),
                "zone_rotate_on_reg_fails": proxy.get("zone_rotate_on_reg_fails", 3),
                "no_rotation_cooldown_s": proxy.get("no_rotation_cooldown_s", 10800),
                "gost_listen_port": gost_port,
                "sync_team_proxy": proxy.get("sync_team_proxy", True),
            }
            # webshare 模式下 pipeline._ensure_gost_alive 会拉起本地 gost 中继；
            # card.py 直接连这个地址出网（避开 example 模板透传的 USER:PASS 占位）
            out["proxy"] = f"socks5://127.0.0.1:{gost_port}"
        elif mode == "none":
            out["proxy"] = ""
        elif proxy.get("url"):
            out["proxy"] = proxy["url"]
    return out


def _force_dual_backup_checkout_plan(pay: dict, answers: dict) -> None:
    if _payment_method(answers) != "both":
        return
    plan = ((pay.get("fresh_checkout") or {}).get("plan") or {})
    if not isinstance(plan, dict) or not plan:
        return
    # 双备份生成的是美国 hosted/provider checkout 长链接，避免 skeleton 或旧配置带入其它地区。
    plan["billing_country"] = "US"
    plan["billing_currency"] = "USD"
    plan["checkout_ui_mode"] = "hosted"
    plan["output_url_mode"] = "provider"


def _preserve_paypal_browser_config(pay: dict) -> None:
    """Keep local Camoufox/open-link settings when the wizard rewrites payment config."""
    if isinstance(pay.get("paypal_browser"), dict):
        return
    try:
        existing = json.loads(s.PAY_CONFIG_PATH.read_text(encoding="utf-8"))
    except Exception:
        return
    paypal_browser = existing.get("paypal_browser") if isinstance(existing, dict) else {}
    if isinstance(paypal_browser, dict) and paypal_browser:
        pay["paypal_browser"] = paypal_browser


def _project_reg(answers: dict) -> dict:
    """Map flat wizard answers onto CTF-reg config schema."""
    out: dict = {}
    pm = _payment_method(answers)
    # mail.catch_all_domain(s) 来自 Step03 Cloudflare 的 zone_names
    # IMAP 字段（imap_server/port/email/auth_code）已彻底删除——OTP 走
    # CF Email Worker → KV，凭证存 SQLite runtime_meta[secrets]。
    zones = (answers.get("cloudflare") or {}).get("zone_names") or []
    if zones:
        out["mail"] = {
            "catch_all_domain": zones[0],
            "catch_all_domains": list(zones),
        }
    if "card" in answers and pm in ("card", "both"):
        out["card"] = {k: answers["card"].get(k, "") for k in ("number", "cvc", "exp_month", "exp_year")}
    if "billing" in answers:
        out["billing"] = answers["billing"]
    if "team_plan" in answers:
        out["team_plan"] = answers["team_plan"]
    if "captcha" in answers:
        out["captcha"] = {"client_key": answers["captcha"].get("client_key") or answers["captcha"].get("api_key", "")}
    if "phone_signup" in answers:
        phone = answers.get("phone_signup") or {}
        signup_method = "phone" if _text(phone.get("signup_method")).lower() == "phone" else "email"
        out["signup"] = {
            "method": signup_method,
            "bind_email_after_phone": bool(phone.get("bind_email_after_phone", True)),
        }
        if _text(phone.get("registration_password")):
            out["signup"]["registration_password"] = _text(phone.get("registration_password"))
        country_id = _int_value(phone.get("hero_sms_country_id"), 16)
        out["phone_sms"] = {
            "provider": "herosms",
            "api_key": _text(phone.get("hero_sms_api_key")),
            "country_id": country_id,
            "country_label": _text(phone.get("hero_sms_country_label")) or "United Kingdom",
            "service_code": _text(phone.get("hero_sms_service_code")) or "dr",
            "service_label": _text(phone.get("hero_sms_service_label")) or "OpenAI",
            "max_price": _float_or_none(phone.get("hero_sms_max_price")),
            "preferred_price": _float_or_none(phone.get("hero_sms_preferred_price")),
            "resend_attempts": _int_value(phone.get("phone_resend_attempts"), 4),
            "replacement_limit": _int_value(phone.get("phone_replacement_limit"), 3),
            "code_wait_seconds": _int_value(phone.get("phone_code_wait_seconds"), 60),
            "code_timeout_windows": _int_value(phone.get("phone_code_timeout_windows"), 2),
            "code_poll_interval_seconds": _int_value(phone.get("phone_code_poll_interval_seconds"), 5),
            "code_poll_rounds": _int_value(phone.get("phone_code_poll_rounds"), 4),
            "manual_phone_number": _text(phone.get("phone_manual_number")),
        }
        fallback = phone.get("hero_sms_country_fallback")
        if isinstance(fallback, list):
            out["phone_sms"]["country_fallback"] = fallback[:3]
    if "proxy" in answers:
        proxy = answers["proxy"]
        mode = proxy.get("mode")
        if mode == "webshare" and proxy.get("api_key"):
            gost_port = _instance_gost_port(proxy)
            out["proxy"] = f"socks5://127.0.0.1:{gost_port}"
        elif mode == "none":
            out["proxy"] = ""
        elif proxy.get("url"):
            out["proxy"] = proxy["url"]
    return out


def _write_secrets(answers: dict) -> str | None:
    """合并 Cloudflare 凭证到 SQLite runtime_meta[secrets]。

    输入合成：
      - api_token / zone_names: Step03 cloudflare 的 cf_token + zone_names
      - account_id / otp_kv_namespace_id / otp_worker_name: Step04 cloudflare_kv
      - forward_to (可选): Step03 forward_to

    返回存储位置描述；如无任何字段则返回 None。
    """
    cf = answers.get("cloudflare") or {}
    kv = answers.get("cloudflare_kv") or {}

    cf_section: dict = {}
    if cf.get("cf_token"):
        cf_section["api_token"] = cf["cf_token"]
    if cf.get("zone_names"):
        cf_section["zone_names"] = list(cf["zone_names"])
    if kv.get("account_id"):
        cf_section["account_id"] = kv["account_id"]
    if kv.get("kv_namespace_id"):
        cf_section["otp_kv_namespace_id"] = kv["kv_namespace_id"]
    if kv.get("worker_name"):
        cf_section["otp_worker_name"] = kv["worker_name"]
    # 注：fallback_to 不写 secrets——它只是给 Worker 部署时绑的
    # FALLBACK_TO env var 用，pipeline.py 这边没人读它。

    if not cf_section:
        return None

    db = get_db()
    existing = db.get_runtime_json("secrets", {})
    if not isinstance(existing, dict):
        existing = {}
    existing.setdefault("cloudflare", {}).update(cf_section)
    db.set_runtime_json("secrets", existing)
    return "sqlite:runtime_meta/secrets"


def _write_otp_source(answers: dict) -> str | None:
    """Persist the Step04 OTP source selection for registration subprocesses."""
    if "cloudflare_kv" not in answers:
        return None
    outlook_otp_config.sync_from_answers(answers)
    return "sqlite:runtime_meta/outlook_otp"


def write_configs(answers: dict) -> dict:
    """Returns {pay_path, reg_path, secrets_path, backups: [path, ...]}."""
    pay_skeleton = json.loads(s.PAY_EXAMPLE_PATH.read_text(encoding="utf-8"))
    reg_skeleton = json.loads(s.REG_EXAMPLE_PATH.read_text(encoding="utf-8"))

    # Skeleton 里 auto_register.config_path 默认指向 .example.json 模板，
    # 直接 merge 后 pipeline 子进程会读到模板。用 wizard 实际写的真实
    # reg 路径覆盖它。
    auth = pay_skeleton.setdefault("fresh_checkout", {}).setdefault("auth", {})
    auto = auth.setdefault("auto_register", {})
    auto["config_path"] = str(s.REG_CONFIG_PATH)

    pay = _deep_merge(pay_skeleton, _project_pay(answers))
    reg = _deep_merge(reg_skeleton, _project_reg(answers))
    _force_dual_backup_checkout_plan(pay, answers)
    _preserve_paypal_browser_config(pay)

    backups = []
    for p in (s.PAY_CONFIG_PATH, s.REG_CONFIG_PATH):
        b = _backup(p)
        if b:
            backups.append(str(b))

    s.PAY_CONFIG_PATH.parent.mkdir(parents=True, exist_ok=True)
    s.REG_CONFIG_PATH.parent.mkdir(parents=True, exist_ok=True)
    s.PAY_CONFIG_PATH.write_text(json.dumps(pay, ensure_ascii=False, indent=2), encoding="utf-8")
    s.REG_CONFIG_PATH.write_text(json.dumps(reg, ensure_ascii=False, indent=2), encoding="utf-8")

    gp = pay.get("gopay") if isinstance(pay.get("gopay"), dict) else {}
    if gp.get("whatsapp_otp_mode"):
        wa_relay.set_otp_mode(str(gp["whatsapp_otp_mode"]))

    otp_source_path = _write_otp_source(answers)
    secrets_path = _write_secrets(answers)

    return {
        "pay_path": str(s.PAY_CONFIG_PATH),
        "reg_path": str(s.REG_CONFIG_PATH),
        "secrets_path": secrets_path,
        "otp_source_path": otp_source_path,
        "backups": backups,
    }
