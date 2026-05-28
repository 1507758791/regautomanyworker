"""邮箱服务（CF Email Routing 路径）。

历史上这个模块走 IMAP 拉 QQ 邮箱接 OTP（5s 轮询 + 转发链路 30–90s 延迟）。
现在彻底切到 Cloudflare Email Worker → KV 路径：

    寄件人 → CF MX (catch-all) → otp-relay Worker → KV
                                                       ↓
                                            cf_kv_otp_provider 读

OTP 提取由 Worker 端做（见 scripts/otp_email_worker.js），
本模块只剩两件事：
  1. 用 catch-all 域名生成随机收件地址 (`create_mailbox`)
  2. 委托 `CloudflareKVOtpProvider` 阻塞拿 OTP (`wait_for_otp`)

KV 凭证读取顺序：环境变量 `CF_API_TOKEN/CF_ACCOUNT_ID/CF_OTP_KV_NAMESPACE_ID`
→ SQLite runtime_meta[secrets] 的 cloudflare 段。详见 cf_kv_otp_provider.py。
"""
from __future__ import annotations

import logging
import fcntl
import json
import os
import random
import re
import sqlite3
import time
import urllib.parse
import urllib.request
from pathlib import Path
from typing import Optional

logger = logging.getLogger(__name__)

_EMAIL_RE = re.compile(r"[A-Za-z0-9._%+-]+@[A-Za-z0-9.-]+\.[A-Za-z]{2,}")


def _email_otp_source() -> str:
    """Read the WebUI-selected mailbox source from the runner environment."""
    return (os.getenv("WEBUI_EMAIL_OTP_SOURCE") or "").strip().lower()


def _is_outlook_permanent_token_error(error: str) -> bool:
    """Detect Microsoft refresh-token failures that should skip to the next mailbox."""
    text = (error or "").strip().lower()
    return any(
        marker in text
        for marker in (
            "invalid_grant",
            "aadsts70000",
            "refresh_token is not valid",
            "refresh_token' or 'assertion' is not valid",
            "invalid refresh token",
            "refresh token has expired",
            "refresh token has been revoked",
        )
    )


def _x7_project_root() -> Path:
    configured = (os.getenv("X7_ICLOUD_PROJECT_ROOT") or os.getenv("X7_PROJECT_ROOT") or "").strip()
    candidates = []
    if configured:
        candidates.append(Path(configured).expanduser())
    candidates.append(Path(__file__).resolve().parents[1] / "external" / "X7-iCloud" / "X7")
    candidates.append(Path.home() / "Downloads" / "soft" / "X7-iCloud" / "X7")
    candidates.append(Path.home() / ".trae-cn" / "mcps" / "s_X7-iCloud普号注册机-d04b204e" / "X7")
    for candidate in candidates:
        if (
            (candidate / "data" / "icloud" / "icloud.sqlite3").exists()
            or (candidate / "成功获取凭证" / "accounts全新邮箱.txt").exists()
            or (candidate / "config.json").exists()
        ):
            return candidate
    return candidates[0]


def _x7_icloud_db_path() -> Path:
    return _x7_project_root() / "data" / "icloud" / "icloud.sqlite3"


def _x7_success_dir() -> Path:
    return _x7_project_root() / "成功获取凭证"


def _icloud_fresh_accounts_path() -> Path:
    configured = (
        os.getenv("WEBUI_ICLOUD_FRESH_ACCOUNTS_PATH")
        or os.getenv("X7_ICLOUD_FRESH_ACCOUNTS_PATH")
        or ""
    ).strip()
    if configured:
        return Path(configured).expanduser()
    return _x7_success_dir() / "accounts全新邮箱.txt"


def _icloud_registered_accounts_path() -> Path:
    configured = (
        os.getenv("WEBUI_ICLOUD_REGISTERED_ACCOUNTS_PATH")
        or os.getenv("X7_ICLOUD_REGISTERED_ACCOUNTS_PATH")
        or ""
    ).strip()
    if configured:
        return Path(configured).expanduser()
    return _x7_success_dir() / "accounts已注册邮箱.txt"


def _icloud_used_accounts_path() -> Path:
    configured = (
        os.getenv("WEBUI_ICLOUD_USED_ACCOUNTS_PATH")
        or os.getenv("X7_ICLOUD_USED_ACCOUNTS_PATH")
        or ""
    ).strip()
    if configured:
        return Path(configured).expanduser()
    return _x7_success_dir() / "accounts已使用邮箱.txt"


def _normalize_email(value: str) -> str:
    matched = _EMAIL_RE.search(str(value or ""))
    return matched.group(0).strip().lower() if matched else ""


def _read_email_lines(path: Path) -> list[str]:
    if not path.exists():
        return []
    out: list[str] = []
    for line in path.read_text(encoding="utf-8", errors="ignore").splitlines():
        email = _normalize_email(line)
        if email:
            out.append(email)
    return out


def _write_email_lines(path: Path, emails: list[str]) -> None:
    path.parent.mkdir(parents=True, exist_ok=True)
    text = "".join(f"{email}\n" for email in emails if _normalize_email(email))
    path.write_text(text, encoding="utf-8")


def _append_unique_email(path: Path, email: str) -> bool:
    target = _normalize_email(email)
    if not target:
        return False
    existing = _read_email_lines(path)
    if target not in existing:
        existing.append(target)
        _write_email_lines(path, existing)
    return True


def _remove_email_from_file(path: Path, email: str) -> bool:
    target = _normalize_email(email)
    if not target:
        return False
    lines = _read_email_lines(path)
    kept = [item for item in lines if item != target]
    if kept != lines:
        _write_email_lines(path, kept)
        return True
    return False


def _with_icloud_pool_lock(fn):
    lock_path = _x7_success_dir() / ".accounts全新邮箱.lock"
    lock_path.parent.mkdir(parents=True, exist_ok=True)
    with lock_path.open("a+", encoding="utf-8") as lock:
        fcntl.flock(lock.fileno(), fcntl.LOCK_EX)
        try:
            return fn()
        finally:
            fcntl.flock(lock.fileno(), fcntl.LOCK_UN)


def checkout_icloud_fresh_email() -> str:
    """Pop the next iCloud account from accounts全新邮箱.txt."""
    def _checkout() -> str:
        fresh_path = _icloud_fresh_accounts_path()
        if not fresh_path.exists():
            raise RuntimeError(f"iCloud 邮箱池文件不存在: {fresh_path}")
        emails = _read_email_lines(fresh_path)
        if not emails:
            raise RuntimeError(f"iCloud 邮箱池 accounts全新邮箱.txt 已耗尽: {fresh_path}")
        picked = emails[0]
        _write_email_lines(fresh_path, emails[1:])
        return picked

    return _with_icloud_pool_lock(_checkout)


def mark_icloud_email_registered(email_addr: str) -> bool:
    """Move an already-registered iCloud email out of active pool files."""
    target = _normalize_email(email_addr)
    if not target:
        return False

    def _mark() -> bool:
        _remove_email_from_file(_icloud_fresh_accounts_path(), target)
        _remove_email_from_file(_icloud_used_accounts_path(), target)
        return _append_unique_email(_icloud_registered_accounts_path(), target)

    return bool(_with_icloud_pool_lock(_mark))


def _mark_icloud_email_used(email_addr: str) -> bool:
    target = _normalize_email(email_addr)
    if not target:
        return False

    def _mark() -> bool:
        _remove_email_from_file(_icloud_fresh_accounts_path(), target)
        return _append_unique_email(_icloud_used_accounts_path(), target)

    return bool(_with_icloud_pool_lock(_mark))


def _release_icloud_email_to_fresh(email_addr: str) -> bool:
    target = _normalize_email(email_addr)
    if not target:
        return False

    def _release() -> bool:
        fresh_path = _icloud_fresh_accounts_path()
        emails = _read_email_lines(fresh_path)
        if target not in emails:
            emails.insert(0, target)
            _write_email_lines(fresh_path, emails)
        return True

    return bool(_with_icloud_pool_lock(_release))


def _utc_now_text() -> str:
    return time.strftime("%Y-%m-%dT%H:%M:%SZ", time.gmtime())


def _alias_columns(conn: sqlite3.Connection) -> set[str]:
    """Support both current X7 DBs and small test fixtures."""
    return {str(row[1]) for row in conn.execute("PRAGMA table_info(aliases)").fetchall()}


def _update_alias_status(conn: sqlite3.Connection, where_sql: str, values: tuple, status: str) -> sqlite3.Cursor:
    columns = _alias_columns(conn)
    now = _utc_now_text()
    assignments = ["status = ?"]
    params: list[object] = [status]
    if "last_used_at" in columns:
        assignments.append("last_used_at = ?")
        params.append(now)
    if "updated_at" in columns:
        assignments.append("updated_at = ?")
        params.append(now)
    params.extend(values)
    return conn.execute(f"UPDATE aliases SET {', '.join(assignments)} {where_sql}", params)


def _checkout_icloud_alias() -> str:
    """Reserve one fresh X7 iCloud account email for this registration attempt."""
    return checkout_icloud_fresh_email()


def _is_already_registered_error(error: str) -> bool:
    text = str(error or "").lower()
    return (
        "user_already_exists" in text
        or "account already exists for this email" in text
        or "please login instead" in text
    )


def release_icloud_alias(email_addr: str, *, success: bool, error: str = "") -> bool:
    """Mark an X7 iCloud email used on success, or put it back on failure."""
    target = (email_addr or "").strip().lower()
    if not target:
        return False
    if success:
        return _mark_icloud_email_used(target)
    if _is_already_registered_error(error):
        return mark_icloud_email_registered(target)
    return _release_icloud_email_to_fresh(target)


def _release_icloud_alias_in_sqlite(email_addr: str, *, success: bool) -> bool:
    target = (email_addr or "").strip().lower()
    db_path = _x7_icloud_db_path()
    if not target or not db_path.exists():
        return False
    next_status = "used" if success else "available"
    try:
        with sqlite3.connect(str(db_path), timeout=10) as conn:
            cur = _update_alias_status(conn, "WHERE lower(alias_email) = lower(?)", (target,), next_status)
            conn.commit()
            return cur.rowcount > 0
    except Exception as exc:
        logger.debug(f"[mail] iCloud 邮箱池状态更新失败: {exc}")
        return False


def _wait_for_webui_manual_otp(
    email_addr: str,
    timeout: int = 120,
    issued_after: Optional[float] = None,
    ignored_codes: Optional[set[str]] = None,
) -> str:
    base_url = (os.getenv("WEBUI_EMAIL_OTP_URL") or "").strip()
    if not base_url:
        return ""

    key = (email_addr or "").strip().lower()
    since = issued_after or time.time()
    ignored = {str(code).strip() for code in (ignored_codes or set()) if str(code).strip()}
    deadline = time.time() + timeout
    print(f"EMAIL_OTP_REQUEST email={key}", flush=True)
    logger.info(f"[webui-email-otp] waiting email OTP email={key} timeout={timeout}s")

    while time.time() < deadline:
        params = {"email": key, "since": f"{since:.3f}"}
        if ignored:
            # WebUI can already filter stale OTP values; pass failed codes through
            # so a retry does not immediately return the same wrong code.
            params["ignored"] = ",".join(sorted(ignored))
        sep = "&" if "?" in base_url else "?"
        url = base_url + sep + urllib.parse.urlencode(params)
        try:
            req = urllib.request.Request(url, headers={"Accept": "application/json"}, method="GET")
            with urllib.request.urlopen(req, timeout=10) as resp:
                if resp.status == 204:
                    time.sleep(1)
                    continue
                payload = json.loads(resp.read().decode("utf-8"))
            otp = str((payload or {}).get("otp") or "").strip()
            if otp:
                print(f"EMAIL_OTP_RECEIVED email={key}", flush=True)
                return otp
        except Exception as e:
            logger.debug(f"[webui-email-otp] poll failed: {e}")
        time.sleep(1)
    raise TimeoutError(f"等待 WebUI 手动邮箱 OTP 超时: {key}")


# —— 真人风邮箱前缀生成 ——
# 与 browser_register._gen_name 保持同款英美常见名池；OpenAI 反欺诈系统对
# "随机字符串前缀"评分较低，用 first/last 组合更接近真实新用户分布。
_FIRST_NAMES = [
    "james", "john", "emily", "sophia", "michael", "oliver", "emma",
    "william", "amelia", "lucas", "mia", "ethan", "noah", "ava", "liam",
    "isabella", "mason", "charlotte", "logan", "harper", "elijah", "evelyn",
    "benjamin", "abigail", "jacob", "ella", "alexander", "scarlett", "henry",
    "grace", "daniel", "chloe", "matthew", "lily", "samuel", "zoe",
    "david", "hannah", "joseph", "aria", "ryan", "nora",
]
_LAST_NAMES = [
    "smith", "johnson", "williams", "brown", "jones", "garcia",
    "miller", "davis", "rodriguez", "martinez", "wilson", "anderson",
    "taylor", "thomas", "moore", "jackson", "martin", "lee", "walker",
    "hall", "allen", "young", "king", "wright", "scott", "green",
    "baker", "adams", "nelson", "carter",
]


def _humanlike_local_part(rng: random.Random | None = None) -> str:
    """生成像真人的邮箱前缀，例如 emma.davis、jsmith92、liam_wilson03。

    采样模式（权重）：
      - first.last                       (常见专业邮箱)
      - firstlast                        (无分隔)
      - first_last                       (下划线)
      - first.last + 1-2 位数字
      - firstlast + 2-4 位数字（含年份）
      - first 首字母 + last + 数字 (jsmith92)
      - first + last 首字母 + 数字 (emmas01)
      - first + 出生年（1985-2003）

    所有结果只含 [a-z0-9._]，长度 5-22，符合 RFC + 多数邮件服务的本地部要求。
    """
    r = rng or random
    first = r.choice(_FIRST_NAMES)
    last = r.choice(_LAST_NAMES)

    pattern = r.choices(
        population=[
            "first.last", "firstlast", "first_last",
            "first.last+num", "firstlast+num",
            "f.last+num", "first.l+num", "first+year",
        ],
        weights=[14, 10, 6, 18, 16, 14, 10, 12],
        k=1,
    )[0]

    if pattern == "first.last":
        local = f"{first}.{last}"
    elif pattern == "firstlast":
        local = f"{first}{last}"
    elif pattern == "first_last":
        local = f"{first}_{last}"
    elif pattern == "first.last+num":
        n = r.randint(1, 99)
        local = f"{first}.{last}{n:02d}"
    elif pattern == "firstlast+num":
        # 偏向 4 位年份样式（更像真人）
        if r.random() < 0.55:
            n = r.randint(1985, 2003)
            local = f"{first}{last}{n}"
        else:
            n = r.randint(1, 999)
            local = f"{first}{last}{n}"
    elif pattern == "f.last+num":
        n = r.randint(1, 99)
        local = f"{first[0]}{last}{n:02d}"
    elif pattern == "first.l+num":
        n = r.randint(1, 99)
        local = f"{first}{last[0]}{n:02d}"
    else:  # first+year
        n = r.randint(1985, 2003)
        local = f"{first}{n}"

    # 兜底长度（极个别长姓如 rodriguez+full year 会到 22）
    if len(local) > 22:
        local = local[:22]
    return local


class MailProvider:
    """生成 catch-all 子域随机邮箱 + 委托 CF KV provider 取 OTP。

    `last_persona` 暴露最近一次 `create_mailbox()` 产生的完整 persona
    （邮箱 / first / last / 密码），供 `browser_register` 复用，
    确保「邮箱 first-name 与注册显示姓名一致」——OpenAI 反欺诈系统
    会对二者不一致打负分。
    """

    def __init__(self, catch_all_domain: str = "", proxy: str = ""):
        self.catch_all_domain = catch_all_domain
        self.proxy = (proxy or "").strip()
        self._reuse_email: Optional[str] = None  # 兼容 register-only resume
        # 算法化 persona 生成器（音节合成法，详见 persona.py）
        from persona import PersonaGenerator, Persona
        self._persona_gen = PersonaGenerator(catch_all_domain)
        self.last_persona: Optional[Persona] = None
        self.current_email: str = ""
        self._outlook_provider = None
        self._icloud_email: str = ""

    def _outlook_enabled(self) -> bool:
        """Check WebUI runtime state without making Outlook a hard dependency."""
        try:
            from outlook_otp_provider import outlook_otp_config

            return outlook_otp_config.is_enabled()
        except Exception as e:
            logger.debug(f"[mail] Outlook OTP 状态不可用，继续 CF KV 路径: {e}")
            return False

    def _ensure_outlook_provider(self):
        """Create and cache the checked-out Outlook provider for this run."""
        if self._outlook_provider is None:
            from outlook_otp_provider import OutlookOtpProvider

            last_error = ""
            while True:
                try:
                    # Outlook token/Graph 取件要跟注册流量使用同一个显式代理。
                    provider = OutlookOtpProvider.checkout(http_proxy=self.proxy)
                except Exception as e:
                    if last_error:
                        raise RuntimeError(f"没有可用的 Outlook 邮箱账号，上一错误: {last_error}") from e
                    raise
                try:
                    warm = getattr(provider, "warm_access_token", None)
                    if callable(warm):
                        warm()
                    self._outlook_provider = provider
                    break
                except Exception as e:
                    last_error = str(e)
                    try:
                        provider.release(success=False, error=last_error)
                    except Exception:
                        pass
                    if not _is_outlook_permanent_token_error(last_error):
                        raise
                    logger.warning(f"[mail] Outlook 账号不可用，跳过并尝试下一个: {provider.email} error={last_error}")
        return self._outlook_provider

    def _outlook_account_for_email(self, email_addr: str) -> dict | None:
        """Find the exact Outlook pool credential for an existing-login mailbox."""
        target = (email_addr or "").strip().lower()
        if not target:
            return None
        try:
            from outlook_otp_provider import outlook_otp_config

            state = outlook_otp_config.load_state()
        except Exception as e:
            logger.debug(f"[mail] Outlook 池读取失败，无法按目标邮箱绑定: {e}")
            return None

        accounts = state.get("accounts") if isinstance(state, dict) else []
        for account in accounts or []:
            if not isinstance(account, dict):
                continue
            if (account.get("email") or "").strip().lower() != target:
                continue
            if not account.get("client_id") or not account.get("refresh_token"):
                raise RuntimeError(f"Outlook OTP 池中目标邮箱缺少 client_id/refresh_token: {target}")
            return dict(account)
        return None

    def _outlook_provider_for_wait(self, email_addr: str):
        """Choose the mailbox that actually owns the requested OTP address."""
        target = (email_addr or "").strip().lower()
        if self._outlook_provider is not None:
            provider_email = (getattr(self._outlook_provider, "email", "") or "").strip().lower()
            if not target or provider_email == target:
                return self._outlook_provider

        account = self._outlook_account_for_email(target)
        if account:
            from outlook_otp_provider import OutlookOtpProvider

            logger.info(f"[mail] 绑定目标 Outlook 邮箱取 OTP: {target}")
            return OutlookOtpProvider(account, http_proxy=self.proxy)

        if self._outlook_provider is not None:
            provider_email = (getattr(self._outlook_provider, "email", "") or "").strip().lower()
            raise RuntimeError(f"Outlook OTP 邮箱不匹配: target={target} provider={provider_email}")

        if target.endswith(("@outlook.com", "@hotmail.com", "@live.com", "@msn.com")):
            raise RuntimeError(f"Outlook OTP 池里找不到目标邮箱: {target}")

        return self._ensure_outlook_provider()

    @staticmethod
    def _random_name() -> str:
        # 保留旧 API 兼容；新流程走 persona generator
        return _humanlike_local_part()

    def create_mailbox(self) -> str:
        """生成 random@catch_all 邮箱地址（也可复用 _reuse_email）。

        同时将算法生成的完整 persona 缓存到 `self.last_persona`，
        `browser_register` 通过该字段读取与邮箱同源的姓名 / 密码。
        """
        if self._reuse_email:
            addr = self._reuse_email
            self._reuse_email = None
            logger.info(f"复用邮箱: {addr}")
            self.last_persona = None  # resume 路径无法回推 first/last
            self.current_email = addr
            return addr
        if _email_otp_source() == "icloud":
            addr = _checkout_icloud_alias()
            self.last_persona = None
            self.current_email = addr
            self._icloud_email = addr
            print(f"ICLOUD_OTP_ACCOUNT_EMAIL={addr}", flush=True)
            if os.getenv("WEBUI_SIGNUP_METHOD", "").strip().lower() == "phone":
                logger.info(f"手机号注册绑定邮箱已取用: {addr} (路径: iCloud 转发邮箱)")
            else:
                logger.info(f"邮箱已创建: {addr} (路径: iCloud 转发邮箱)")
            return addr
        if self._outlook_enabled():
            provider = self._ensure_outlook_provider()
            addr = provider.email
            self.last_persona = None
            self.current_email = addr
            print(f"OUTLOOK_OTP_ACCOUNT_EMAIL={addr}", flush=True)
            if os.getenv("WEBUI_SIGNUP_METHOD", "").strip().lower() == "phone":
                logger.info(f"手机号注册绑定邮箱已取用: {addr} (路径: Outlook Graph)")
            else:
                logger.info(f"邮箱已创建: {addr} (路径: Outlook Graph)")
            return addr
        if not self.catch_all_domain:
            raise RuntimeError(
                "MailProvider.create_mailbox: catch_all_domain 未配置；"
                "CF Email Worker 路径需要 catch-all 子域（在 zone 内）"
            )
        persona = self._persona_gen.next()
        self.last_persona = persona
        logger.info(
            f"邮箱已创建: {persona.email} | persona={persona.first} {persona.last} "
            f"(路径: CF Email Worker → KV)"
        )
        self.current_email = persona.email
        return persona.email

    def mark_registration_result(self, email_addr: str = "", *, success: bool, error: str = "") -> bool:
        """Update Outlook pool state after the registration attempt finishes."""
        target = (email_addr or self.current_email or "").strip().lower()
        provider = self._outlook_provider
        if provider is not None:
            return provider.release(success=success, error=error)
        if self._icloud_email:
            return release_icloud_alias(self._icloud_email, success=success, error=error)
        if not target or not self._outlook_enabled():
            return False
        try:
            from outlook_otp_provider import outlook_otp_config

            return outlook_otp_config.release_account(target, success=success, error=error)
        except Exception as e:
            logger.debug(f"[mail] Outlook 账号状态更新失败: {e}")
            return False

    def wait_for_otp(
        self,
        email_addr: str,
        timeout: int = 120,
        issued_after: Optional[float] = None,
        ignored_codes: Optional[set[str]] = None,
    ) -> str:
        """阻塞等 OTP。直接走 CF KV，不再有 IMAP fallback。

        失败抛 TimeoutError 或 RuntimeError。原 IMAP 路径已删除——
        QQ 邮箱 / auth_code 这些参数全部废弃。
        """
        manual = _wait_for_webui_manual_otp(
            email_addr,
            timeout=timeout,
            issued_after=issued_after,
            ignored_codes=ignored_codes,
        )
        if manual:
            return manual

        if self._outlook_provider is not None or self._outlook_enabled():
            provider = self._outlook_provider_for_wait(email_addr)
            provider_email = (getattr(provider, "email", "") or "").strip().lower()
            logger.info(f"[mail] 走 Outlook Graph 取 OTP -> {email_addr} via {provider_email} (timeout={timeout}s)")
            return provider.wait_for_otp(
                email_addr,
                timeout=timeout,
                issued_after=issued_after,
                ignored_codes=ignored_codes,
            )

        from cf_kv_otp_provider import CloudflareKVOtpProvider

        logger.info(
            f"[mail] 走 CF KV 取 OTP -> {email_addr} (timeout={timeout}s)"
        )
        provider = CloudflareKVOtpProvider.from_env_or_secrets()
        return provider.wait_for_otp(
            email_addr,
            timeout=timeout,
            issued_after=issued_after,
            ignored_codes=ignored_codes,
        )
