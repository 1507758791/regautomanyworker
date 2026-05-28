"""
注册/登录流程 - 协议直连方式
完整链路:
  chatgpt_csrf -> chatgpt_signin_openai -> auth_oauth_init -> sentinel
  -> signup -> send_otp -> verify_otp -> create_account
  -> redirect_chain -> auth_session -> (optional) oauth_token_exchange
"""
import json
import base64
import hashlib
import logging
import os
import random
import re
import secrets
import subprocess
import time
import uuid
from datetime import datetime
from typing import Optional, Any
from urllib.parse import urlparse, parse_qs, parse_qsl, urljoin, urlencode, urlunparse

from config import Config
from mail_provider import MailProvider
from http_client import create_http_session, USER_AGENT

logger = logging.getLogger(__name__)

PHONE_PROTOCOL_USER_AGENT = (
    "Mozilla/5.0 (Windows NT 10.0; Win64; x64; rv:135.0) "
    "Gecko/20100101 Firefox/135.0"
)


class AuthResult:
    """认证结果"""

    def __init__(self):
        self.email: str = ""
        self.password: str = ""
        self.session_token: str = ""
        self.access_token: str = ""
        self.device_id: str = ""
        self.csrf_token: str = ""
        self.id_token: str = ""
        self.refresh_token: str = ""
        self.cookie_header: str = ""
        self.workspace_id: str = ""
        self.signup_method: str = "email"
        self.account_identifier_type: str = "email"
        self.account_identifier: str = ""
        self.bound_email: str = ""
        self.phone_number: str = ""
        self.phone_activation_id: str = ""
        self.phone_country_id: str = ""
        self.phone_country_label: str = ""

    def is_valid(self) -> bool:
        # ChatGPT can return an access token while modern cookie/session-token
        # material is hidden; downstream payment/import paths already support that.
        return bool(self.session_token or self.access_token)

    def to_dict(self) -> dict:
        return {
            "email": self.email,
            "password": self.password,
            "session_token": self.session_token,
            "access_token": self.access_token,
            "device_id": self.device_id,
            "csrf_token": self.csrf_token,
            "id_token": self.id_token,
            "refresh_token": self.refresh_token,
            "cookie_header": self.cookie_header,
            "workspace_id": self.workspace_id,
            "signup_method": self.signup_method,
            "account_identifier_type": self.account_identifier_type,
            "account_identifier": self.account_identifier,
            "bound_email": self.bound_email,
            "phone_number": self.phone_number,
            "phone_activation_id": self.phone_activation_id,
            "phone_country_id": self.phone_country_id,
            "phone_country_label": self.phone_country_label,
        }


class AuthFlow:
    """注册/登录协议流"""

    def __init__(self, config: Config):
        self.config = config
        self._impersonate_candidates = ["chrome136", "chrome124", "chrome120"]
        self._impersonate_idx = 0
        self.session = create_http_session(
            proxy=config.proxy,
            impersonate=self._impersonate_candidates[self._impersonate_idx],
        )
        self.result = AuthResult()
        self._http_trace_enabled = str(os.getenv("AUTH_HTTP_TRACE", "0")).lower() in ("1", "true", "yes", "on")
        self._existing_email_verification_mode = ""
        self._existing_page_type = ""
        self._manual_login_verifier = (os.getenv("LOGIN_VERIFIER", "") or "").strip()
        self._captured_login_verifier = ""
        self._oauth_client_secret = (os.getenv("OAUTH_CLIENT_SECRET", "") or "").strip()
        self._oauth_client_id = "YOUR_OPENAI_WEB_CLIENT_ID"
        self._oauth_redirect_uri = "https://chatgpt.com/api/auth/callback/openai"
        self._oauth_scope = ""
        self._oauth_state = ""
        self._oauth_auth_url = ""
        self._client_auth_session_dump: dict[str, Any] = {}
        self._client_auth_session_id: str = ""
        self._dump_login_verifier: str = ""
        self._codex_rt_attempted: bool = False
        self._codex_about_you_terminal_error: str = ""
        self._last_sentinel_token: str = ""
        self._last_register_password_error: str = ""
        self._last_register_password_response: dict[str, Any] = {}
        self._last_phone_otp_resend_error: str = ""
        self._last_auth_referer: str = "https://chatgpt.com/auth/login"
        self._last_auth_oauth_final_url: str = ""
        self._trace_dump_enabled = str(os.getenv("AUTH_TRACE_DUMP", "0")).lower() in ("1", "true", "yes", "on")
        self._trace_include_cookie = str(os.getenv("AUTH_TRACE_INCLUDE_COOKIE", "0")).lower() in (
            "1", "true", "yes", "on"
        )
        self._trace_dump_path = ""
        self._phone_protocol_browser_mode = False
        if self._trace_dump_enabled:
            self._init_trace_dump()

    def _remember_workspace_id(self, workspace_id: str) -> str:
        workspace_id = str(workspace_id or "").strip()
        if workspace_id:
            self.result.workspace_id = workspace_id
        return workspace_id

    def _init_trace_dump(self) -> None:
        """Initialize the optional jsonl HTTP trace before any auth request runs."""
        try:
            os.makedirs("outputs", exist_ok=True)
            ts = datetime.utcnow().strftime("%Y%m%d_%H%M%S")
            self._trace_dump_path = os.path.join("outputs", f"auth_trace_{ts}_{os.getpid()}.jsonl")
            logger.info(f"HTTP 明文抓包已启用: {self._trace_dump_path}")
        except Exception as e:
            logger.warning(f"初始化 HTTP 抓包文件失败: {e}")
            self._trace_dump_enabled = False

    def _build_chatgpt_cookie_header(self) -> str:
        """
        导出当前会话中的 chatgpt.com 相关 cookie。

        说明：
        - `/backend-api/payments/checkout` 的 modern/custom 入口不仅依赖
          `__Secure-next-auth.session-token`，还会校验若干同域 cookie
          （如 csrf / oai-sc / Cloudflare 相关 cookie 等）。
        - 因此这里不能只回传 session_token，需要尽量保留当前会话里已经拿到的
          `chatgpt.com` 域 cookie 集合。
        """
        cookie_pairs: list[tuple[str, str]] = []
        seen: set[str] = set()

        try:
            jar_iter = list(self.session.cookies)
        except Exception:
            jar_iter = []

        for cookie in jar_iter:
            try:
                name = (getattr(cookie, "name", "") or "").strip()
                value = getattr(cookie, "value", "") or ""
                domain = (getattr(cookie, "domain", "") or "").strip().lower()
            except Exception:
                continue
            if not name or not value:
                continue
            if domain and "chatgpt.com" not in domain:
                continue
            if name in seen:
                continue
            seen.add(name)
            cookie_pairs.append((name, value))

        # 兜底补齐关键 cookie，避免某些 cookiejar 迭代行为差异导致遗漏
        critical_names = [
            "__Secure-next-auth.session-token",
            "__Host-next-auth.csrf-token",
            "__Secure-next-auth.callback-url",
            "oai-did",
            "oai-sc",
            "cf_clearance",
            "__cf_bm",
            "_cfuvid",
            "__cflb",
            "__stripe_mid",
            "__stripe_sid",
            "oai-client-auth-info",
            "oai-gn",
            "oai-nav-state",
            "oai-hlib",
            "_account_is_fedramp",
            "oai_consent_analytics",
            "oai_consent_marketing",
            "oai-allow-ne",
            "_ga",
            "_ga_9SHBSK2D9J",
            "_gcl_au",
            "_fbp",
            "_puid",
            "_dd_s",
            "g_state",
        ]
        for name in critical_names:
            if name in seen:
                continue
            try:
                value = self.session.cookies.get(name, "")
            except Exception:
                value = ""
            if value:
                seen.add(name)
                cookie_pairs.append((name, value))

        return "; ".join(f"{name}={value}" for name, value in cookie_pairs if name and value)

    def _trace_http(self, step: str, resp, extra_request: dict | None = None):
        """可选 HTTP 细粒度追踪（用于协议调试）"""
        if (not self._http_trace_enabled and not self._trace_dump_enabled) or resp is None:
            return
        try:
            req = getattr(resp, "request", None)
            method = getattr(req, "method", "") if req else ""
            req_url = getattr(req, "url", "") if req else ""
            req_body = ""
            req_headers = {}
            if req is not None:
                raw_req_body = getattr(req, "body", None)
                if raw_req_body is None:
                    raw_req_body = getattr(req, "content", None)
                if raw_req_body is None:
                    raw_req_body = getattr(req, "data", None)
                if isinstance(raw_req_body, bytes):
                    req_body = raw_req_body.decode("utf-8", errors="replace")
                elif raw_req_body is not None:
                    req_body = str(raw_req_body)
                try:
                    req_headers = dict(getattr(req, "headers", {}) or {})
                except Exception:
                    req_headers = {}

            # 手动补充请求信息（curl_cffi 某些场景 request.body/headers 为空）
            if isinstance(extra_request, dict):
                if not method:
                    method = str(extra_request.get("method", "") or "")
                if not req_url:
                    req_url = str(extra_request.get("url", "") or "")
                if not req_body:
                    maybe_body = extra_request.get("body", "")
                    if isinstance(maybe_body, bytes):
                        req_body = maybe_body.decode("utf-8", errors="replace")
                    else:
                        req_body = str(maybe_body or "")
                extra_headers = extra_request.get("headers", {})
                if isinstance(extra_headers, dict):
                    merged = dict(req_headers or {})
                    merged.update(extra_headers)
                    req_headers = merged

            status = getattr(resp, "status_code", "N/A")
            final_url = str(getattr(resp, "url", "") or "")
            req_cookie = (req_headers.get("Cookie", "") or "")
            location = (resp.headers.get("Location", "") or "")[:180]
            req_id = (resp.headers.get("x-request-id", "") or "")[:120]
            ctype = (resp.headers.get("Content-Type", "") or "")[:120]
            # 尽量保留完整 Set-Cookie（某些关键 cookie 可能在后续片段）
            set_cookie_list: list[str] = []
            try:
                get_list = getattr(resp.headers, "get_list", None) or getattr(resp.headers, "getlist", None)
                if callable(get_list):
                    vals = get_list("Set-Cookie")
                    if isinstance(vals, list):
                        set_cookie_list = [str(x) for x in vals if x]
            except Exception:
                set_cookie_list = []
            if not set_cookie_list:
                one = (resp.headers.get("Set-Cookie", "") or "")
                if one:
                    set_cookie_list = [one]
            set_cookie_raw = " || ".join(set_cookie_list)
            set_cookie = set_cookie_raw[:260]
            body = (resp.text or "").replace("\n", " ").replace("\r", " ")
            body = body[:260]
            req_headers_lc = {(str(k).lower()): v for k, v in (req_headers or {}).items()}

            if self._http_trace_enabled:
                logger.info(
                    "[HTTP TRACE] %s | %s %s -> %s | url=%s | location=%s | req_id=%s | ctype=%s | set_cookie=%s | body=%s",
                    step,
                    method,
                    req_url[:180],
                    status,
                    final_url[:180],
                    location,
                    req_id,
                    ctype,
                    set_cookie,
                    body,
                )
                if self._trace_include_cookie and req_cookie:
                    logger.info("[HTTP TRACE] %s | req_cookie=%s", step, req_cookie[:360])

            # 从多处信息中抓取 login_verifier/code_verifier
            self._sniff_login_verifier(req_url, f"{step}:req_url")
            self._sniff_login_verifier(req_body, f"{step}:req_body")
            self._sniff_login_verifier(final_url, f"{step}:final_url")
            self._sniff_login_verifier(location, f"{step}:location")
            raw_text = resp.text or ""
            self._sniff_login_verifier(raw_text, f"{step}:resp_body")

            # 明文 HTTP 抓包落盘（jsonl）
            if self._trace_dump_enabled and self._trace_dump_path:
                try:
                    include_req_cookie = self._env_flag("AUTH_TRACE_INCLUDE_REQ_COOKIE", "0")
                    record = {
                        "ts": datetime.utcnow().isoformat() + "Z",
                        "step": step,
                        "request": {
                            "method": method,
                            "url": req_url,
                            "body": req_body[:120000],
                            "headers": {
                                "Content-Type": (req_headers_lc.get("content-type", "") or "")[:240],
                                "Accept": (req_headers_lc.get("accept", "") or "")[:240],
                                "Referer": (req_headers_lc.get("referer", "") or "")[:500],
                                "Origin": (req_headers_lc.get("origin", "") or "")[:120],
                                "User-Agent": (req_headers_lc.get("user-agent", "") or "")[:240],
                                "Sec-Fetch-Dest": (req_headers_lc.get("sec-fetch-dest", "") or "")[:80],
                                "Sec-Fetch-Mode": (req_headers_lc.get("sec-fetch-mode", "") or "")[:80],
                                "Sec-Fetch-Site": (req_headers_lc.get("sec-fetch-site", "") or "")[:80],
                                "Sec-Fetch-User": (req_headers_lc.get("sec-fetch-user", "") or "")[:80],
                                "Upgrade-Insecure-Requests": (
                                    req_headers_lc.get("upgrade-insecure-requests", "") or ""
                                )[:80],
                                # Keep sensitive values out while making header parity debuggable.
                                "openai-sentinel-token": (
                                    "<present>" if req_headers_lc.get("openai-sentinel-token") else ""
                                ),
                                "oai-device-id": "<present>" if req_headers_lc.get("oai-device-id") else "",
                                **(
                                    {
                                        "Cookie": (req_headers_lc.get("cookie", "") or "")[:6000],
                                    }
                                    if include_req_cookie
                                    else {}
                                ),
                            },
                        },
                        "response": {
                            "status_code": status,
                            "url": final_url,
                            "location": resp.headers.get("Location", ""),
                            "x_request_id": resp.headers.get("x-request-id", ""),
                            "content_type": resp.headers.get("Content-Type", ""),
                            "set_cookie": set_cookie_raw,
                            "set_cookie_list": set_cookie_list,
                            "body": raw_text[:120000],
                        },
                        "captured_login_verifier": self._captured_login_verifier,
                    }
                    if self._trace_include_cookie and req_cookie:
                        record["request"]["headers"]["Cookie"] = req_cookie[:8000]
                    with open(self._trace_dump_path, "a", encoding="utf-8") as fw:
                        fw.write(json.dumps(record, ensure_ascii=False) + "\n")
                except Exception as e:
                    logger.debug(f"HTTP 抓包写入失败: {e}")
        except Exception as e:
            logger.debug(f"HTTP trace 输出失败: {e}")

    def _sniff_login_verifier(self, text: str, source: str = ""):
        """从任意文本中提取 login_verifier/code_verifier。"""
        if not text:
            return
        try:
            patterns = [
                r"(?:login_verifier|code_verifier|verifier)=([A-Za-z0-9._~-]{8,})",
                r'"(?:login_verifier|code_verifier|verifier)"\s*:\s*"([^"]{8,})"',
            ]
            for p in patterns:
                m = re.search(p, text)
                if not m:
                    continue
                v = (m.group(1) or "").strip()
                if not v:
                    continue
                if v != self._captured_login_verifier:
                    self._captured_login_verifier = v
                    logger.info("捕获 login_verifier 来源=%s len=%s", source or "unknown", len(v))
                return
        except Exception:
            return

    @staticmethod
    def _walk_collect_str_fields(obj: Any, wanted_keys: set[str], out: dict[str, str], depth: int = 0, max_depth: int = 6):
        """递归收集目标字段（仅字符串值）。"""
        if depth > max_depth or obj is None:
            return
        if isinstance(obj, dict):
            for k, v in obj.items():
                kk = (str(k) or "").strip().lower()
                if kk in wanted_keys and isinstance(v, str) and v.strip():
                    out[kk] = v.strip()
                AuthFlow._walk_collect_str_fields(v, wanted_keys, out, depth + 1, max_depth)
        elif isinstance(obj, list):
            for it in obj:
                AuthFlow._walk_collect_str_fields(it, wanted_keys, out, depth + 1, max_depth)

    def fetch_client_auth_session_dump(self, stage: str = "") -> dict:
        """
        尝试读取 auth.openai 的 client_auth_session_dump：
        - 可能包含 session_id / client_auth_session 的额外状态
        - 若出现 verifier/refresh 相关字段，自动注入当前流程
        """
        headers = self._common_headers("https://auth.openai.com/email-verification")
        headers["Accept"] = "application/json"
        try:
            resp = self.session.get(
                "https://auth.openai.com/api/accounts/client_auth_session_dump",
                headers=headers,
                timeout=30,
            )
            self._trace_http(f"client_auth_session_dump_{stage or 'default'}", resp)
        except Exception as e:
            logger.debug(f"client_auth_session_dump 请求异常({stage}): {e}")
            return {}

        if resp.status_code != 200:
            logger.info(
                "client_auth_session_dump(%s) 非 200: %s",
                stage or "default",
                resp.status_code,
            )
            return {}

        try:
            data = resp.json()
        except Exception:
            logger.warning(f"client_auth_session_dump({stage}) JSON 解析失败")
            return {}

        if not isinstance(data, dict):
            return {}

        self._client_auth_session_dump = data
        cas = data.get("client_auth_session", {}) if isinstance(data.get("client_auth_session"), dict) else {}

        sid = (data.get("session_id", "") or "").strip() or (cas.get("session_id", "") or "").strip()
        if sid:
            self._client_auth_session_id = sid

        # 同步 OAuth client_id（若 dump 给出更准确值）
        dump_client_id = (cas.get("openai_client_id", "") or data.get("openai_client_id", "") or "").strip()
        if dump_client_id:
            if self._codex_client_with_chatgpt_callback(dump_client_id, self._oauth_redirect_uri):
                logger.info(
                    "client_auth_session_dump 跳过不匹配的 Codex client_id: client_id=%s redirect_uri=%s",
                    dump_client_id,
                    self._oauth_redirect_uri,
                )
            else:
                self._oauth_client_id = dump_client_id

        wanted = {
            "login_verifier", "code_verifier", "verifier", "pkce_verifier", "oauth_code_verifier",
            "refresh_token", "oauth_refresh_token", "access_token", "id_token",
        }
        found: dict[str, str] = {}
        self._walk_collect_str_fields(data, wanted, found)

        # verifier 候选
        for key in ("login_verifier", "code_verifier", "verifier", "pkce_verifier", "oauth_code_verifier"):
            v = (found.get(key, "") or "").strip()
            if v and len(v) >= 8:
                self._dump_login_verifier = v
                self._captured_login_verifier = v
                logger.info("client_auth_session_dump 捕获 verifier: key=%s len=%s", key, len(v))
                break

        # token 候选（极少见，但若有直接收下）
        refresh = (found.get("refresh_token", "") or found.get("oauth_refresh_token", "")).strip()
        if refresh:
            self.result.refresh_token = refresh
        acc = (found.get("access_token", "") or "").strip()
        if acc:
            self.result.access_token = acc
        idt = (found.get("id_token", "") or "").strip()
        if idt:
            self.result.id_token = idt

        logger.info(
            "client_auth_session_dump(%s) 成功: top_keys=%s cas_keys=%s session_id=%s refresh=%s verifier=%s",
            stage or "default",
            list(data.keys())[:12],
            list(cas.keys())[:18] if isinstance(cas, dict) else [],
            (self._client_auth_session_id[:24] if self._client_auth_session_id else ""),
            "有" if self.result.refresh_token else "无",
            "有" if self._dump_login_verifier else "无",
        )
        return data

    @staticmethod
    def _is_tls_error(exc: Exception) -> bool:
        msg = str(exc).lower()
        markers = ["curl: (35)", "tls connect error", "openssl_internal", "sslerror"]
        return any(m in msg for m in markers)

    @staticmethod
    def _is_registration_disallowed_error(exc: Exception) -> bool:
        msg = str(exc).lower()
        return (
            "registration_disallowed" in msg
            or "not the authentication method" in msg
            or "try again using the authentication method" in msg
        )

    @staticmethod
    def _is_user_already_exists_error(exc: Exception) -> bool:
        """Detect create-account responses that actually hand us back to login."""
        msg = str(exc).lower()
        return (
            "user_already_exists" in msg
            or "account already exists for this email" in msg
            or "please login instead" in msg
        )

    @staticmethod
    def _extract_redirect_uri_from_error(exc: Exception) -> str:
        """Pull redirect_uri out of an OpenAI JSON error embedded in exception text."""
        text = str(exc or "")
        for match in re.finditer(r"\{", text):
            snippet = text[match.start():]
            try:
                payload = json.loads(snippet)
            except Exception:
                continue
            if isinstance(payload, dict):
                err = payload.get("error") if isinstance(payload.get("error"), dict) else payload
                redirect_uri = (err.get("redirect_uri", "") or "") if isinstance(err, dict) else ""
                if redirect_uri:
                    return str(redirect_uri).strip()
        matched = re.search(r'"redirect_uri"\s*:\s*"([^"]+)"', text)
        if matched:
            return matched.group(1).strip()
        if AuthFlow._is_user_already_exists_error(exc):
            # Truncated pretty-printed errors can cut redirect_uri mid-string;
            # the login_with endpoint is the stable fallback OpenAI provides.
            return "https://chatgpt.com/auth/login_with?callback_path=/"
        return ""

    @staticmethod
    def _is_identity_provider_mismatch_error(exc: Exception) -> bool:
        """识别账号注册方式与当前登录方式不一致的 OpenAI auth 错误。"""
        msg = str(exc).lower()
        return (
            "identity_provider_mismatch" in msg
            or "not the authentication method" in msg
            or "try again using the authentication method" in msg
        )

    def _get_cookie_value_by_name(self, name: str) -> str:
        """按 cookie 名称获取值（忽略 domain 冲突）。"""
        try:
            jar = getattr(self.session.cookies, "jar", None)
            if jar is None:
                return ""
            target = (name or "").strip().lower()
            for c in jar:
                if (getattr(c, "name", "") or "").strip().lower() == target:
                    return (getattr(c, "value", "") or "").strip()
        except Exception:
            pass
        return ""

    def _extract_login_challenge_from_cookie(self) -> str:
        """
        从 login_session cookie 中提取 login_challenge。
        login_session 的第一段通常是 base64url(JSON)。
        """
        raw = self._get_cookie_value_by_name("login_session")
        if not raw:
            return ""
        try:
            p0 = raw.split(".")[0]
            p0 += "=" * (-len(p0) % 4)
            payload = json.loads(base64.urlsafe_b64decode(p0.encode("utf-8")).decode("utf-8"))
            return (payload.get("login_challenge", "") or "").strip()
        except Exception:
            return ""

    @staticmethod
    def _extract_query_first(url: str, keys: list[str]) -> str:
        if not url:
            return ""
        try:
            qs = parse_qs(urlparse(url).query)
        except Exception:
            return ""
        for k in keys:
            val = qs.get(k, [None])[0]
            if val:
                return val
        return ""

    @staticmethod
    def _extract_page_type(resp_json: dict | None) -> str:
        if not isinstance(resp_json, dict):
            return ""
        page = resp_json.get("page", {})
        if not isinstance(page, dict):
            return ""
        return (page.get("type", "") or "").strip()

    @staticmethod
    def _extract_continue_url_from_step(resp_json: dict | None) -> str:
        """
        从 auth step 响应提取 continue_url：
        - 顶层 continue_url
        - page.type=external_url 时 payload.url
        """
        if not isinstance(resp_json, dict):
            return ""
        continue_url = (resp_json.get("continue_url", "") or "").strip()
        if continue_url:
            return continue_url
        page = resp_json.get("page", {})
        if not isinstance(page, dict):
            return ""
        if (page.get("type", "") or "").strip() != "external_url":
            return ""
        payload = page.get("payload", {})
        if not isinstance(payload, dict):
            return ""
        return (payload.get("url", "") or "").strip()

    @staticmethod
    def _env_flag(name: str, default: str = "0") -> bool:
        return str(os.getenv(name, default)).lower() in ("1", "true", "yes", "on")

    @staticmethod
    def _b64url_no_pad(raw: bytes) -> str:
        return base64.urlsafe_b64encode(raw).decode("utf-8").rstrip("=")

    @staticmethod
    def _url_origin_path(url: str) -> tuple[str, str, str]:
        if not url:
            return "", "", ""
        try:
            parsed = urlparse(url)
            path = (parsed.path or "/").rstrip("/") or "/"
            return parsed.scheme.lower(), parsed.netloc.lower(), path
        except Exception:
            return "", "", ""

    @classmethod
    def _same_oauth_redirect_base(cls, left_url: str, right_url: str) -> bool:
        left = cls._url_origin_path(left_url)
        right = cls._url_origin_path(right_url)
        return bool(left[0] and right[0] and left == right)

    @staticmethod
    def _configured_codex_oauth_client_ids() -> set[str]:
        """Return only the OAuth app ids that this project uses for the independent Codex RT flow."""
        ids = {"app_EMoamEEZ73f0CkXaXp7hrann"}
        env_id = (os.getenv("OAUTH_CODEX_CLIENT_ID", "") or "").strip()
        if env_id:
            ids.add(env_id)
        return ids

    @classmethod
    def _is_codex_oauth_client_id(cls, client_id: str) -> bool:
        """Do not treat every app_* id as Codex; ChatGPT web signin now also returns app_* clients."""
        return (client_id or "").strip() in cls._configured_codex_oauth_client_ids()

    @classmethod
    def _is_chatgpt_callback_redirect(cls, redirect_uri: str) -> bool:
        _scheme, host, path = cls._url_origin_path(redirect_uri)
        return host == "chatgpt.com" and path == "/api/auth/callback/openai"

    @classmethod
    def _codex_client_with_chatgpt_callback(cls, client_id: str, redirect_uri: str) -> bool:
        return cls._is_codex_oauth_client_id(client_id) and cls._is_chatgpt_callback_redirect(redirect_uri)

    def _oauth_code_url_for_exchange(self, callback_url: str, continue_url: str) -> str:
        for url in (callback_url, continue_url):
            if self._extract_query_first(url, ["code"]):
                return url or ""
        return ""

    def _oauth_exchange_context_error(self, code_url: str) -> str:
        client_id = (self._oauth_client_id or "").strip()
        redirect_uri = (self._oauth_redirect_uri or "").strip()
        if not code_url:
            return "缺少携带 code 的 callback URL"
        if not client_id or client_id == "YOUR_OPENAI_WEB_CLIENT_ID":
            return "OAuth client_id 未初始化"
        if not redirect_uri:
            return "OAuth redirect_uri 未初始化"
        if self._codex_client_with_chatgpt_callback(client_id, redirect_uri):
            return "Codex client_id 不能搭配 ChatGPT callback redirect_uri"
        if not self._same_oauth_redirect_base(code_url, redirect_uri):
            return "callback code URL 与当前 redirect_uri 不属于同一 OAuth 流"
        return ""

    def _allow_generic_oauth_token_exchange(self, refresh_only_mode: bool) -> bool:
        if self._env_flag("SKIP_OAUTH_TOKEN_EXCHANGE", "0"):
            return False
        if not (
            self._env_flag("OAUTH_ALLOW_GENERIC_TOKEN_EXCHANGE", "0")
            or self._env_flag("OAUTH_ALLOW_GENERIC_TOKEN_BRUTE_FORCE", "0")
        ):
            if refresh_only_mode:
                logger.info("refresh-only 模式默认跳过 generic OAuth token exchange，补 RT 只走 Codex OAuth 单链路")
            else:
                logger.info("默认跳过 generic OAuth token exchange；如需实验可设置 OAUTH_ALLOW_GENERIC_TOKEN_EXCHANGE=1")
            return False
        return True

    def _remember_oauth_params(self, auth_url: str):
        """从 authorize URL 记住 OAuth 参数，供后续 token exchange 使用。"""
        if not auth_url:
            return
        self._oauth_auth_url = auth_url
        try:
            qs = parse_qs(urlparse(auth_url).query)
            self._oauth_client_id = (qs.get("client_id", [self._oauth_client_id])[0] or self._oauth_client_id).strip()
            self._oauth_redirect_uri = (
                qs.get("redirect_uri", [self._oauth_redirect_uri])[0] or self._oauth_redirect_uri
            ).strip()
            self._oauth_scope = (qs.get("scope", [""])[0] or "").strip()
            self._oauth_state = (qs.get("state", [""])[0] or "").strip()
        except Exception:
            return

    def _build_pkce_pair(self, raw_bytes: int = 64) -> tuple[str, str]:
        """生成 (code_verifier, code_challenge)。"""
        verifier = self._b64url_no_pad(secrets.token_bytes(max(32, int(raw_bytes))))
        if len(verifier) < 43:
            verifier = (verifier + ("A" * 43))[:43]
        if len(verifier) > 128:
            verifier = verifier[:128]
        challenge = self._b64url_no_pad(hashlib.sha256(verifier.encode("utf-8")).digest())
        return verifier, challenge

    def _build_codex_authorize(self, prompt_override: Optional[str] = None) -> tuple[str, str, str, str, str]:
        """
        构建用于获取 refresh_token 的 Codex OAuth 授权 URL。
        参考 any-auto-register 的实现：独立 client_id + redirect_uri + 可控 PKCE。
        """
        client_id = (os.getenv("OAUTH_CODEX_CLIENT_ID", "") or "").strip() or "app_EMoamEEZ73f0CkXaXp7hrann"
        redirect_uri = (os.getenv("OAUTH_CODEX_REDIRECT_URI", "") or "").strip() or "http://localhost:1455/auth/callback"
        scope = (os.getenv("OAUTH_CODEX_SCOPE", "") or "").strip() or "openid email profile offline_access"
        state = self._b64url_no_pad(secrets.token_bytes(24))
        verifier, challenge = self._build_pkce_pair()
        prompt = (
            (os.getenv("OAUTH_CODEX_PROMPT", "login") or "").strip()
            if prompt_override is None
            else (prompt_override or "").strip()
        )
        params = {
            "client_id": client_id,
            "response_type": "code",
            "audience": (os.getenv("OAUTH_CODEX_AUDIENCE", "") or "").strip() or "https://api.openai.com/v1",
            "redirect_uri": redirect_uri,
            "scope": scope,
            "state": state,
            "code_challenge": challenge,
            "code_challenge_method": "S256",
            "id_token_add_organizations": "true",
            "codex_cli_simplified_flow": "true",
            "auth_session_logging_id": str(uuid.uuid4()),
            "ext-passkey-client-capabilities": (
                (os.getenv("OAUTH_CODEX_PASSKEY_CAPABILITIES", "") or "").strip() or "1111"
            ),
        }
        # 参考项目会把目标身份和设备号带进 authorize，避免停在 choose-an-account。
        # 手机号账号必须保持 phone 作为登录身份；绑定邮箱只用于后续 add-email OTP。
        login_hint = (os.getenv("OAUTH_CODEX_LOGIN_HINT", "") or "").strip()
        if not login_hint:
            result = getattr(self, "result", None)
            if self._is_phone_account_context():
                login_hint = (
                    (getattr(result, "phone_number", "") or "").strip()
                    or (getattr(result, "account_identifier", "") or "").strip()
                )
            else:
                login_hint = (getattr(result, "email", "") or "").strip()
        if login_hint and self._env_flag("OAUTH_CODEX_INCLUDE_LOGIN_HINT", "1"):
            params["login_hint"] = login_hint

        screen_hint = (os.getenv("OAUTH_CODEX_SCREEN_HINT", "") or "").strip() or "login_or_signup"
        if screen_hint:
            params["screen_hint"] = screen_hint

        device_id = (getattr(getattr(self, "result", None), "device_id", "") or "").strip()
        if not device_id:
            try:
                cookies = getattr(getattr(self, "session", None), "cookies", None)
                device_id = (cookies.get("oai-did", "") if cookies is not None else "") or ""
            except Exception:
                device_id = ""
        if device_id and self._env_flag("OAUTH_CODEX_INCLUDE_DEVICE_HINT", "1"):
            params["ext-oai-did"] = device_id
        if prompt:
            params["prompt"] = prompt
        auth_url = f"https://auth.openai.com/oauth/authorize?{urlencode(params)}"
        return auth_url, state, verifier, redirect_uri, client_id

    @staticmethod
    def _callback_has_code(url: str, redirect_uri: str) -> bool:
        if not url:
            return False
        try:
            cb_base = (redirect_uri or "").split("?", 1)[0].rstrip("/")
            target = url.split("?", 1)[0].rstrip("/")
            if cb_base and target == cb_base:
                qs = parse_qs(urlparse(url).query)
                return bool((qs.get("code", [""])[0] or "").strip())
        except Exception:
            return False
        return False

    def _follow_authorize_for_callback(self, start_url: str, redirect_uri: str, trace_prefix: str) -> tuple[str, str]:
        """
        跟随 auth.openai.com 授权链路，捕获 callback（不消费 callback）。
        返回 (callback_url, final_url)。
        """
        current = start_url
        callback_url = ""
        for i in range(12):
            if self._callback_has_code(current, redirect_uri):
                callback_url = current
                break
            resp = self.session.get(
                current,
                headers={
                    "Accept": "text/html,application/xhtml+xml,application/xml;q=0.9,*/*;q=0.8",
                    "Referer": "https://chatgpt.com/",
                    "User-Agent": self._auth_user_agent(),
                },
                timeout=30,
                allow_redirects=False,
            )
            self._trace_http(f"{trace_prefix}_hop_{i+1}", resp)

            # workspace/consent 页面 200 时，主动选择 workspace，拿下一跳 continue_url
            if resp.status_code == 200:
                is_workspace_like = (
                    ("/workspace" in current)
                    or ("/sign-in-with-chatgpt/" in current)
                    or ("/consent" in current)
                )
                if is_workspace_like:
                    workspace_id = self._remember_workspace_id(
                        self._extract_workspace_id() or self._extract_workspace_id_from_html(resp.text or "")
                    )
                    if workspace_id:
                        next_url = self._workspace_select(workspace_id)
                        if next_url:
                            if next_url.startswith("/"):
                                next_url = urljoin("https://auth.openai.com", next_url)
                            current = next_url
                            continue

            if resp.status_code not in (301, 302, 303, 307, 308):
                break
            loc = (resp.headers.get("Location", "") or "").strip()
            if not loc:
                break
            if loc.startswith("/"):
                loc = urljoin(current, loc)
            if self._callback_has_code(loc, redirect_uri):
                callback_url = loc
                current = loc
                break
            current = loc
        return callback_url, current

    @staticmethod
    def _drop_query_keys(url: str, drop_keys: set[str]) -> str:
        if not url:
            return ""
        try:
            parsed = urlparse(url)
            params = parse_qsl(parsed.query, keep_blank_values=True)
            kept = [(k, v) for (k, v) in params if (k or "").strip() not in drop_keys]
            return urlunparse(parsed._replace(query=urlencode(kept)))
        except Exception:
            return url

    def _exchange_codex_callback_code(
        self,
        callback_url: str,
        expected_state: str,
        verifier: str,
        redirect_uri: str,
        client_id: str,
    ) -> bool:
        qs = parse_qs(urlparse(callback_url).query)
        code = (qs.get("code", [""])[0] or "").strip()
        got_state = (qs.get("state", [""])[0] or "").strip()
        if not code:
            logger.warning("Codex callback 缺少 code")
            return False
        if expected_state and got_state and got_state != expected_state:
            logger.warning("Codex callback state 不匹配，期望=%s 实际=%s", expected_state[:20], got_state[:20])
            return False

        headers = {
            "Content-Type": "application/x-www-form-urlencoded",
            "Accept": "application/json",
            "Origin": "https://auth.openai.com",
            "Referer": "https://auth.openai.com/sign-in-with-chatgpt/codex/consent",
            "User-Agent": self._auth_user_agent(),
        }
        form = {
            "grant_type": "authorization_code",
            "client_id": client_id,
            "code": code,
            "redirect_uri": redirect_uri,
            "code_verifier": verifier,
        }
        encoded_form = urlencode(form)
        resp = self.session.post(
            "https://auth.openai.com/oauth/token",
            headers=headers,
            data=encoded_form,
            timeout=30,
        )
        self._trace_http(
            "oauth_token_exchange_codex_pkce",
            resp,
            extra_request={
                "method": "POST",
                "url": "https://auth.openai.com/oauth/token",
                "body": encoded_form,
                "headers": headers,
            },
        )
        if resp.status_code != 200:
            logger.warning("Codex oauth/token 失败: %s - %s", resp.status_code, (resp.text or "")[:220])
            return False
        data = resp.json() if resp is not None else {}
        self.result.id_token = data.get("id_token", self.result.id_token)
        self.result.access_token = data.get("access_token", self.result.access_token)
        self.result.refresh_token = data.get("refresh_token", self.result.refresh_token)
        logger.info(
            "Codex OAuth 交换成功: access=%s refresh=%s",
            "有" if self.result.access_token else "无",
            "有" if self.result.refresh_token else "无",
        )
        return True

    def _is_phone_account_context(self) -> bool:
        """Return True when the current auth result belongs to a phone-created account."""
        result = getattr(self, "result", None)
        if result is None:
            return False
        return (
            (getattr(result, "account_identifier_type", "") or "").strip().lower() == "phone"
            or (getattr(result, "signup_method", "") or "").strip().lower() == "phone"
            or bool((getattr(result, "phone_number", "") or "").strip())
        )

    def _phone_login_identifier(self) -> str:
        """Pick the phone number that should be submitted to the auth login state."""
        result = getattr(self, "result", None)
        if result is None:
            return ""
        return (
            (getattr(result, "phone_number", "") or "").strip()
            or (getattr(result, "account_identifier", "") or "").strip()
        )

    def _authorize_continue_phone_login(self, phone_number: str, sentinel_token: str) -> dict:
        """Submit a phone identity to /log-in, matching the browser fallback's first step."""
        last_error = ""
        for kind in ("phone_number", "phone"):
            try:
                return self.authorize_continue(
                    email=phone_number,
                    sentinel_token=sentinel_token,
                    screen_hint="login",
                    referer="https://auth.openai.com/log-in",
                    trace_step=f"authorize_continue_phone_login_{kind}",
                    username_kind=kind,
                )
            except RuntimeError as e:
                last_error = str(e)
                logger.warning("Codex 手机号登录提交失败(kind=%s): %s", kind, last_error[:180])
        raise RuntimeError(f"Codex 手机号登录提交失败: {last_error}")

    def _codex_drive_login_from_log_in(self, mail_provider: Optional[MailProvider] = None) -> str:
        """
        当 Codex 授权回落到 /log-in 时，补走一次纯协议登录推进状态机。
        返回可继续跟随的 continue_url（若无则返回空字符串）。
        """
        phone_login = self._is_phone_account_context()
        login_identity = self._phone_login_identifier() if phone_login else (self.result.email or "").strip()
        if not login_identity:
            logger.warning("Codex 登录推进缺少 %s", "手机号" if phone_login else "email")
            return ""
        password = (self.result.password or "").strip() or self._default_password_from_email(login_identity)
        self.result.password = password

        device_id = (self.result.device_id or "").strip() or (self.session.cookies.get("oai-did", "") or "").strip()
        if not device_id:
            device_id = str(uuid.uuid4())
            self.result.device_id = device_id

        sentinel = self.get_sentinel_token(device_id)
        if phone_login:
            step = self._authorize_continue_phone_login(login_identity, sentinel)
        else:
            step = self.authorize_continue(
                email=login_identity,
                sentinel_token=sentinel,
                screen_hint="login",
                referer="https://auth.openai.com/log-in",
                trace_step="authorize_continue_login_codex",
            )
        page_type = self._extract_page_type(step)
        continue_url = self._normalize_continue_url(self._extract_continue_url_from_step(step))

        if page_type == "login_password" or "/log-in/password" in continue_url:
            step = self.login_password_verify(password)
            page_type = self._extract_page_type(step)
            continue_url = self._normalize_continue_url(self._extract_continue_url_from_step(step))

        if phone_login and (
            page_type in ("phone_otp_send", "phone_otp_verification")
            or "contact-verification" in (continue_url or "")
            or "phone-verification" in (continue_url or "")
        ):
            try:
                otp_timeout = max(30, int(os.getenv("OPENAI_PHONE_OTP_TIMEOUT", os.getenv("OTP_TIMEOUT", "180"))))
            except Exception:
                otp_timeout = 180
            step = self._validate_phone_login_otp(timeout=otp_timeout)
            page_type = self._extract_page_type(step)
            continue_url = self._normalize_continue_url(self._extract_continue_url_from_step(step))

        if phone_login and (
            self._is_add_email_state(page_type=page_type, continue_url=continue_url)
            or self._is_email_verification_state(page_type=page_type, continue_url=continue_url)
        ):
            if mail_provider is None:
                logger.warning("Codex 手机号登录需要绑定邮箱 OTP，但未提供 mail_provider")
                return continue_url or ""
            continue_url = self._complete_phone_bound_email_if_needed(continue_url, mail_provider)
            return continue_url or ""

        need_otp = (page_type == "email_otp_verification") or ("/email-verification" in (continue_url or ""))
        if need_otp:
            if mail_provider is None:
                logger.warning("Codex 登录推进需要 OTP，但未提供 mail_provider")
                return continue_url or ""
            try:
                otp_timeout = max(30, int(os.getenv("OTP_TIMEOUT", "180")))
            except Exception:
                otp_timeout = 180
            otp_sent_at = time.time()
            if not self.kickoff_otp_delivery("codex_login_need_otp"):
                self.send_otp("https://auth.openai.com/email-verification")
            otp_code = mail_provider.wait_for_otp(
                login_identity,
                timeout=otp_timeout,
                issued_after=otp_sent_at,
            )
            otp_resp = self.verify_otp(otp_code)
            continue_url = self._normalize_continue_url(self._extract_continue_url_from_step(otp_resp))

        # add-phone 分支（可选）：
        # 仅在配置了手机号与验证码获取方式时尝试自动推进
        if self._is_add_phone_state(page_type="", continue_url=continue_url):
            next_url = self._handle_add_phone_verification(continue_url=continue_url)
            if next_url:
                continue_url = self._normalize_continue_url(next_url)

        return continue_url or ""

    def _codex_drive_email_verification(self, mail_provider: Optional[MailProvider] = None) -> str:
        """
        Codex 独立 OAuth 链停在 email-verification 时，按参考项目继续推进 OTP 状态机。
        返回 verify 后的 continue_url，后续再 follow 到 workspace/consent/callback。
        """
        email = (self.result.email or "").strip()
        if not email:
            logger.warning("Codex email-verification 推进缺少 email")
            return ""
        if mail_provider is None:
            logger.warning("Codex email-verification 需要 OTP，但未提供 mail_provider")
            return "https://auth.openai.com/email-verification"

        try:
            otp_timeout = max(30, int(os.getenv("OTP_TIMEOUT", "180")))
        except Exception:
            otp_timeout = 180

        otp_sent_at = time.time()
        if not self.kickoff_otp_delivery("codex_email_verification"):
            self.send_otp("https://auth.openai.com/email-verification")
            otp_sent_at = time.time()

        ignored_codes: set[str] = set()
        otp_resp: dict = {}
        for attempt in range(2):
            wait_kwargs = {
                "timeout": otp_timeout,
                "issued_after": otp_sent_at,
            }
            if ignored_codes:
                wait_kwargs["ignored_codes"] = ignored_codes
            try:
                otp_code = mail_provider.wait_for_otp(email, **wait_kwargs)
            except TypeError as e:
                if "ignored_codes" not in str(e):
                    raise
                # Some tests or custom providers may not yet expose ignored_codes.
                wait_kwargs.pop("ignored_codes", None)
                otp_code = mail_provider.wait_for_otp(email, **wait_kwargs)
            try:
                otp_resp = self.verify_otp(otp_code)
                break
            except RuntimeError as e:
                if attempt >= 1 or not any(code in str(e) for code in ("401", "409", "wrong_email_otp_code")):
                    raise
                # A stale OTP can be valid-looking but bound to the previous auth state.
                # Ignore it, resend, and wait for a different code for this Codex chain.
                ignored_codes.add(str(otp_code).strip())
                logger.warning(f"Codex email-verification OTP 首次验证失败，重发重试: {e}")
                otp_sent_at = time.time()
                if not self.kickoff_otp_delivery("codex_email_verification_retry"):
                    self.send_otp("https://auth.openai.com/email-verification")
                    otp_sent_at = time.time()

        continue_url = self._normalize_continue_url(self._extract_continue_url_from_step(otp_resp))
        logger.info("Codex email-verification OTP 验证完成，next=%s", (continue_url or "")[:180])
        return continue_url or ""

    def _codex_complete_about_you_if_needed(self, continue_url: str) -> str:
        """Codex OAuth 链遇到 about-you 时先补资料，再继续后续授权跳转。"""
        out = self._normalize_continue_url(continue_url or "")
        if "/about-you" not in (out or ""):
            return out
        logger.info("Codex OAuth 命中 about-you，通过 create_account 提交 name/birthdate 后继续授权链")
        try:
            return self._normalize_continue_url(self.create_account())
        except Exception as e:
            if self._is_identity_provider_mismatch_error(e):
                # 该错误表示账号原注册方式不是 password。继续 authorize 会再次撞
                # email/add-phone，所以标记终止态，阻断后续 force retry 消耗手机号。
                self._codex_about_you_terminal_error = "identity_provider_mismatch"
                logger.warning("Codex about-you 命中登录方式不匹配，停止当前 Codex OAuth 链: %s", e)
                raise RuntimeError("codex_about_you_identity_provider_mismatch") from e
            if self._is_registration_disallowed_error(e):
                logger.warning("Codex about-you create_account 被拒绝，保留原 about-you URL: %s", e)
                return out
            raise

    def _protocol_complete_about_you_if_needed(self, continue_url: str, *, stage: str = "协议登录") -> str:
        """纯协议链路命中 about-you 时先补 name/birthdate，避免直接拿 about-you 做回调。"""
        out = self._normalize_continue_url(continue_url or "")
        if "/about-you" not in (out or ""):
            return out
        logger.info("%s 命中 about-you，通过 create_account 提交 name/birthdate", stage)
        try:
            return self._normalize_continue_url(self.create_account())
        except Exception as e:
            if stage.startswith("协议登录") and self._is_user_already_exists_error(e):
                # Existing-account login can be bounced to about-you even when
                # the account already exists; in that case OpenAI returns a
                # login_with redirect_uri instead of accepting create_account.
                redirect_uri = self._extract_redirect_uri_from_error(e)
                if redirect_uri:
                    logger.info("%s about-you 已存在账号，改走登录 redirect_uri", stage)
                    return self._normalize_continue_url(redirect_uri)
            if self._is_identity_provider_mismatch_error(e):
                # 当前账号的注册方式与密码链路不匹配，继续跑只会重复 add-phone。
                self._codex_about_you_terminal_error = "identity_provider_mismatch"
                raise RuntimeError("about-you 创建账户被拒绝: identity_provider_mismatch，停止当前邮箱") from e
            raise

    def _complete_registration_required_states(
        self,
        continue_url: str,
        *,
        mail_provider: Optional[MailProvider] = None,
        stage: str = "注册",
    ) -> str:
        """Finish required post-registration pages before following the OAuth callback."""
        out = self._normalize_continue_url(continue_url or "")
        for _ in range(4):
            before = out
            if self._is_add_phone_state(page_type="", continue_url=out):
                # New email signups can now bounce from about-you into add-phone;
                # submitting that URL directly to /api/auth/session leaves tokens empty.
                logger.info("%s 命中 add-phone，先完成手机号验证后再继续 callback", stage)
                handled = self._normalize_continue_url(
                    self._handle_add_phone_verification(continue_url=out)
                )
                if not handled:
                    return out
                out = handled

            out = self._protocol_complete_about_you_if_needed(out, stage=stage)
            if out == before:
                break
        return out

    def _raise_registration_about_you_failure(self, exc: Exception, *, stage: str) -> None:
        """Stop registration instead of saving an account whose about-you step failed."""
        reason = str(exc)
        logger.error("%s about-you/create_account 未完成，停止保存该账号: %s", stage, reason)
        raise RuntimeError(f"{stage} about-you 未完成，停止保存该账号: {reason}") from exc

    def _commit_add_phone_verification_success_if_needed(self) -> None:
        """Notify card.py that add-phone can be counted after the OAuth chain really succeeds."""
        handler = getattr(self, "add_phone_verification_success_handler", None)
        if not callable(handler):
            return
        try:
            handler(self)
        except Exception as e:
            logger.warning("add-phone 成功提交回调失败: %s", e)

    @staticmethod
    def _is_add_phone_state(page_type: str = "", continue_url: str = "") -> bool:
        pt = (page_type or "").strip().lower()
        cu = (continue_url or "").strip().lower()
        return (pt == "add_phone") or ("add-phone" in cu)

    @staticmethod
    def _is_email_verification_state(page_type: str = "", continue_url: str = "") -> bool:
        pt = (page_type or "").strip().lower()
        cu = (continue_url or "").strip().lower()
        return (pt == "email_otp_verification") or ("email-verification" in cu) or ("email-otp" in cu)

    @staticmethod
    def _is_add_email_state(page_type: str = "", continue_url: str = "") -> bool:
        pt = (page_type or "").strip().lower()
        cu = (continue_url or "").strip().lower()
        return pt in {"add_email", "email_required"} or "add-email" in cu

    def _add_email_send(self, email: str) -> dict:
        headers = self._common_headers("https://auth.openai.com/add-email")
        headers["Accept"] = "application/json"
        headers["Content-Type"] = "application/json"
        if self._last_sentinel_token:
            headers["openai-sentinel-token"] = self._last_sentinel_token
        resp = self.session.post(
            "https://auth.openai.com/api/accounts/add-email/send",
            headers=headers,
            json={"email": email},
            timeout=30,
        )
        self._trace_http("add_email_send", resp)
        if resp.status_code != 200:
            raise RuntimeError(f"add-email/send 失败: {resp.status_code} - {(resp.text or '')[:220]}")
        try:
            return resp.json() if resp is not None else {}
        except Exception:
            return {}

    def _phone_headers(self, referer: str) -> dict:
        headers = self._common_headers(referer)
        headers["Accept"] = "application/json"
        headers["Content-Type"] = "application/json"
        headers["Origin"] = "https://auth.openai.com"
        device_id = (self.result.device_id or "").strip() or (self.session.cookies.get("oai-did", "") or "").strip()
        if device_id:
            headers["oai-device-id"] = device_id
        return headers

    def _add_phone_send(self, phone_number: str) -> dict:
        headers = self._phone_headers("https://auth.openai.com/add-phone")
        resp = self.session.post(
            "https://auth.openai.com/api/accounts/add-phone/send",
            headers=headers,
            json={"phone_number": phone_number},
            timeout=30,
        )
        self._trace_http("add_phone_send", resp)
        if resp.status_code != 200:
            raise RuntimeError(f"add-phone/send 失败: {resp.status_code} - {(resp.text or '')[:220]}")
        try:
            return resp.json() if resp is not None else {}
        except Exception:
            return {}

    def _phone_otp_send(self) -> dict:
        """Trigger the phone OTP send endpoint used by browser phone signup."""
        headers = self._browser_navigation_headers(
            "https://auth.openai.com/create-account/password",
            sec_fetch_site="same-origin",
        )
        resp = self.session.get(
            "https://auth.openai.com/api/accounts/phone-otp/send",
            headers=headers,
            timeout=30,
            allow_redirects=False,
        )
        self._trace_http("phone_otp_send", resp)
        if resp.status_code in (301, 302, 303, 307, 308):
            loc = (resp.headers.get("Location", "") or "").strip()
            if loc.startswith("/"):
                loc = urljoin("https://auth.openai.com", loc)
            if loc:
                try:
                    # Firefox follows the send redirect as a lean document request
                    # before the page starts OTP resend/validate fetches.
                    page_resp = self.session.get(
                        loc,
                        headers=self._browser_redirect_document_headers(
                            "https://auth.openai.com/create-account/password"
                        ),
                        timeout=30,
                    )
                    self._trace_http("phone_otp_contact_verification", page_resp)
                except Exception as e:
                    logger.warning("打开 contact-verification 页面失败，继续等待手机验证码: %s", e)
            return {
                "continue_url": loc or "https://auth.openai.com/contact-verification",
                "page": {"type": "phone_otp_verification"},
            }
        if resp.status_code != 200:
            raise RuntimeError(f"phone-otp/send 失败: {resp.status_code} - {(resp.text or '')[:220]}")
        try:
            data = resp.json() if resp is not None else {}
            return data if isinstance(data, dict) else {}
        except Exception:
            return {
                "continue_url": "https://auth.openai.com/contact-verification",
                "page": {"type": "phone_otp_verification"},
            }

    def _phone_otp_resend(self) -> bool:
        """Ask OpenAI to send another phone OTP for the current contact-verification state."""
        self._last_phone_otp_resend_error = ""
        # Browser resend is an empty fetch. JSON-style headers or device headers
        # diverge from Firefox and can push this endpoint into fraud_guard.
        headers = self._browser_fetch_headers(
            "https://auth.openai.com/contact-verification",
            origin="https://auth.openai.com",
            accept="*/*",
            datadog=True,
        )
        resp = self.session.post(
            "https://auth.openai.com/api/accounts/phone-otp/resend",
            headers=headers,
            timeout=30,
        )
        self._trace_http("phone_otp_resend", resp)
        if resp.status_code != 200:
            self._last_phone_otp_resend_error = f"HTTP {resp.status_code}: {(resp.text or '')[:360]}"
            return False
        return True

    def _phone_otp_validate(self, code: str) -> dict:
        """Validate the phone OTP in the browser-observed contact-verification state."""
        headers = self._browser_fetch_headers(
            "https://auth.openai.com/contact-verification",
            origin="https://auth.openai.com",
            accept="application/json",
            content_type="application/json",
            datadog=True,
        )
        resp = self.session.post(
            "https://auth.openai.com/api/accounts/phone-otp/validate",
            headers=headers,
            json={"code": code},
            timeout=30,
        )
        self._trace_http("phone_otp_validate", resp)
        if resp.status_code != 200:
            raise RuntimeError(f"phone-otp/validate 失败: {resp.status_code} - {(resp.text or '')[:220]}")
        try:
            return resp.json() if resp is not None else {}
        except Exception:
            return {}

    @staticmethod
    def _extract_otp6(text: str) -> str:
        if not text:
            return ""
        m = re.search(r"(?<!\d)(\d{6})(?!\d)", text)
        return (m.group(1) if m else "").strip()

    def _read_phone_otp_from_cmd(self) -> str:
        """
        从环境变量 OPENAI_PHONE_OTP_CMD 指定的命令读取手机验证码（stdout）。
        命令输出中只要出现 6 位数字即视为命中。
        """
        cmd = (os.getenv("OPENAI_PHONE_OTP_CMD", "") or "").strip()
        if not cmd:
            return ""
        try:
            out = subprocess.check_output(cmd, shell=True, text=True, timeout=20)
            return self._extract_otp6(out or "")
        except Exception:
            return ""

    def _wait_phone_otp(self, timeout: int = 180) -> str:
        static_otp = self._extract_otp6(os.getenv("OPENAI_PHONE_OTP", "") or "")
        if static_otp:
            return static_otp

        deadline = time.time() + max(20, int(timeout))
        while time.time() < deadline:
            code = self._read_phone_otp_from_cmd()
            if code:
                return code
            time.sleep(4)
        raise TimeoutError(f"等待手机 OTP 超时 ({timeout}s)")

    def _wait_phone_login_otp(self, timeout: int = 180, ignored_codes: set[str] | None = None) -> str:
        """Read a phone-login OTP from card.py's handler, falling back to env-based OTP sources."""
        handler = getattr(self, "phone_login_otp_handler", None)
        if callable(handler):
            try:
                code = handler(self, timeout=timeout, ignored_codes=ignored_codes or set())
            except TypeError:
                code = handler(self)
            code = str(code or "").strip()
            if code:
                return code
        return self._wait_phone_otp(timeout=timeout)

    def _validate_phone_login_otp(self, timeout: int = 180) -> dict:
        """Validate the phone-login OTP, retrying once after a rejected stale code."""
        ignored_codes: set[str] = set()
        for attempt in range(2):
            code = self._wait_phone_login_otp(timeout=timeout, ignored_codes=ignored_codes)
            try:
                return self._phone_otp_validate(code)
            except RuntimeError as e:
                if attempt >= 1 or not any(marker in str(e) for marker in ("401", "409", "wrong", "invalid")):
                    raise
                ignored_codes.add(str(code).strip())
                try:
                    self._phone_otp_resend()
                except Exception:
                    pass
        return {}

    def _handle_add_phone_verification(self, continue_url: str = "") -> str:
        """
        处理 add-phone 验证分支（纯协议）：
        - 需要通过环境变量提供号码与验证码来源：
          - OPENAI_PHONE_NUMBER=+1...
          - OPENAI_PHONE_OTP_CMD='...返回短信内容...' 或 OPENAI_PHONE_OTP=123456
        """
        phone_raw = (os.getenv("OPENAI_PHONE_NUMBER", "") or "").strip()
        phone_candidates = [x.strip() for x in phone_raw.split(",") if x.strip()]
        if not phone_candidates:
            external_handler = getattr(self, "add_phone_verification_handler", None)
            if callable(external_handler):
                try:
                    next_url = external_handler(self, continue_url=continue_url)
                    if next_url:
                        return self._normalize_continue_url(str(next_url))
                except Exception as e:
                    logger.warning("外部 add-phone 接码处理失败: %s", e)
            logger.warning("命中 add-phone，但未配置 OPENAI_PHONE_NUMBER，无法继续推进")
            return continue_url or ""

        try:
            otp_timeout = max(30, int(os.getenv("OPENAI_PHONE_OTP_TIMEOUT", "180")))
        except Exception:
            otp_timeout = 180

        last_err = ""
        for idx, phone in enumerate(phone_candidates, 1):
            try:
                logger.info("add-phone 尝试号码 %s/%s: %s", idx, len(phone_candidates), phone)
                send_resp = self._add_phone_send(phone)
                send_page_type = self._extract_page_type(send_resp)
                send_continue = self._normalize_continue_url(self._extract_continue_url_from_step(send_resp))
                if send_page_type not in ("phone_otp_verification", "external_url") and "phone-verification" not in (send_continue or ""):
                    logger.warning(
                        "add-phone/send 未进入手机验证码页: page=%s continue=%s",
                        send_page_type or "(empty)",
                        (send_continue or "")[:180],
                    )
                    continue

                phone_code = self._wait_phone_otp(timeout=otp_timeout)
                validate_resp = self._phone_otp_validate(phone_code)
                next_url = self._normalize_continue_url(self._extract_continue_url_from_step(validate_resp))
                logger.info("add-phone 验证通过，next=%s", (next_url or "")[:180])
                return next_url or continue_url or ""
            except Exception as e:
                last_err = str(e)
                logger.warning("add-phone 号码 %s 失败: %s", phone, e)
                try:
                    self._phone_otp_resend()
                except Exception:
                    pass

        if last_err:
            logger.warning("add-phone 阶段未成功: %s", last_err)
        return continue_url or ""

    def _codex_refresh_retry_after_add_phone(
        self,
        auth_url: str,
        redirect_uri: str,
        attempts: int = 3,
        sleep_seconds: float = 1.2,
    ) -> tuple[str, str]:
        """
        当命中 add-phone 时，按“刷新重试”策略重复发起 authorize，
        期望命中不需要 add-phone 的分支并直接拿 callback code。
        """
        callback_url = ""
        final_url = ""
        start_url = self._drop_query_keys(auth_url, {"prompt"}) or auth_url
        rounds = max(1, int(attempts))
        wait_s = max(0.0, float(sleep_seconds))

        for i in range(rounds):
            callback_url, final_url = self._follow_authorize_for_callback(
                start_url,
                redirect_uri,
                f"codex_add_phone_refresh_retry_{i+1}",
            )
            if callback_url:
                return callback_url, final_url
            if i < rounds - 1 and wait_s > 0:
                time.sleep(wait_s)

        return callback_url, final_url

    def _codex_try_canonical_consent_callback(
        self,
        redirect_uri: str,
        trace_prefix: str = "codex_canonical_consent",
    ) -> tuple[str, str]:
        """
        add-phone 卡住时参考 any-auto-register：绕过 add-phone 页面，
        直接访问 Codex canonical consent，尝试 workspace/select 后捕获 callback code。
        """
        consent_url = self._codex_canonical_consent_url()
        callback_url, final_url = self._follow_authorize_for_callback(
            consent_url,
            redirect_uri,
            trace_prefix,
        )
        if callback_url:
            return callback_url, final_url

        # 若 consent 页面没有自动推进，直接用 cookie 中的 workspace_id 再抢一次。
        workspace_id = self._remember_workspace_id(self._extract_workspace_id())
        if not workspace_id:
            return callback_url, final_url
        next_url = self._workspace_select(workspace_id)
        if not next_url:
            return callback_url, final_url
        next_url = self._normalize_continue_url(next_url)
        return self._follow_authorize_for_callback(
            next_url,
            redirect_uri,
            f"{trace_prefix}_workspace",
        )

    def _codex_canonical_consent_url(self) -> str:
        """返回 Codex 标准 consent URL，用于绕过错误的 about-you/password 态。"""
        return (
            os.getenv("OAUTH_CODEX_CANONICAL_CONSENT_URL", "").strip()
            or "https://auth.openai.com/sign-in-with-chatgpt/codex/consent"
        )

    def oauth_codex_rt_exchange(
        self,
        mail_provider: Optional[MailProvider] = None,
        *,
        force_retry: bool = False,
    ) -> bool:
        """
        纯协议方式获取 RT（参考 any-auto-register）：
        - 使用独立 Codex OAuth 参数重新授权（可控 PKCE）
        - 捕获 callback code（不消费）
        - 直接调 /oauth/token 交换 access_token + refresh_token
        """
        terminal_error = (getattr(self, "_codex_about_you_terminal_error", "") or "").strip()
        if terminal_error:
            logger.warning("Codex OAuth 已因 about-you 终止态跳过: %s", terminal_error)
            return False
        allow_retry = self._env_flag("OAUTH_CODEX_RT_ALLOW_RETRY", "0")
        if self._codex_rt_attempted and (not allow_retry) and (not force_retry):
            logger.info("Codex RT 本轮已尝试过，跳过重复尝试（可用 OAUTH_CODEX_RT_ALLOW_RETRY=1 强制重试）")
            return False
        self._codex_rt_attempted = True

        if force_retry:
            logger.info("强制重走独立 Codex OAuth 链换取 refresh_token ...")
        else:
            logger.info("尝试 Codex OAuth 直连换取 refresh_token ...")
        previous_oauth_state = {
            "auth_url": self._oauth_auth_url,
            "client_id": self._oauth_client_id,
            "redirect_uri": self._oauth_redirect_uri,
            "scope": self._oauth_scope,
            "state": self._oauth_state,
            "manual_verifier": self._manual_login_verifier,
            "captured_verifier": self._captured_login_verifier,
        }
        codex_exchange_ok = False
        codex_add_phone_blocked = False
        try:
            auth_url, state, verifier, redirect_uri, client_id = self._build_codex_authorize()
            self._oauth_auth_url = auth_url
            self._oauth_client_id = client_id
            self._oauth_redirect_uri = redirect_uri
            self._oauth_state = state
            self._manual_login_verifier = verifier
            self._captured_login_verifier = verifier
            single_attempt = self._env_flag("OAUTH_CODEX_RT_SINGLE_ATTEMPT", "0")
            callback_url, final_url = self._follow_authorize_for_callback(
                auth_url, redirect_uri, "codex_authorize"
            )

            # 若被打回 /log-in，补走一次协议登录，再继续授权链路
            if (not callback_url) and "/log-in" in (final_url or ""):
                logger.info("Codex 授权回落到 /log-in，尝试协议推进登录状态...")
                continue_url = ""
                try:
                    continue_url = self._codex_drive_login_from_log_in(mail_provider=mail_provider)
                except Exception as e:
                    logger.warning(f"Codex 登录推进失败，改走 no-prompt 兜底: {e}")
                if continue_url:
                    if self._is_add_phone_state(page_type="", continue_url=continue_url):
                        # add-phone is a real required state now: complete phone
                        # verification first, then continue the returned URL.
                        logger.info("命中 add-phone，先执行手机号验证处理")
                        handled_url = self._handle_add_phone_verification(continue_url=continue_url)
                        handled_url = self._codex_complete_about_you_if_needed(handled_url)
                        if handled_url and not self._is_add_phone_state(page_type="", continue_url=handled_url):
                            callback_url, final_url = self._follow_authorize_for_callback(
                                handled_url,
                                redirect_uri,
                                "codex_post_add_phone",
                            )
                        else:
                            final_url = handled_url or continue_url
                            codex_add_phone_blocked = True
                            logger.warning("Codex add-phone 手机号验证未完成，停止本次 token 交换")
                    elif not callback_url:
                        callback_url, final_url = self._follow_authorize_for_callback(
                            continue_url,
                            redirect_uri,
                            "codex_post_login",
                        )

            if (not callback_url) and self._is_email_verification_state(continue_url=final_url):
                logger.info("Codex 授权停在 email-verification，继续推进邮箱 OTP 状态机")
                continue_url = self._codex_drive_email_verification(mail_provider=mail_provider)
                if continue_url:
                    continue_url = self._codex_complete_about_you_if_needed(continue_url)
                    if self._is_add_phone_state(page_type="", continue_url=continue_url):
                        # Email OTP can unlock the next state but still require
                        # phone binding before Codex returns a callback code.
                        logger.info("Codex email-verification 后仍停在 add-phone，继续手机号验证处理")
                        handled_url = self._handle_add_phone_verification(continue_url=continue_url)
                        handled_url = self._codex_complete_about_you_if_needed(handled_url)
                        if handled_url and not self._is_add_phone_state(page_type="", continue_url=handled_url):
                            callback_url, final_url = self._follow_authorize_for_callback(
                                handled_url,
                                redirect_uri,
                                "codex_post_email_add_phone",
                            )
                        else:
                            final_url = handled_url or continue_url
                            codex_add_phone_blocked = True
                            logger.warning("Codex email-verification 后 add-phone 手机号验证未完成")
                    else:
                        callback_url, final_url = self._follow_authorize_for_callback(
                            continue_url,
                            redirect_uri,
                            "codex_post_email_verification",
                        )

            if (
                (not callback_url)
                and (not codex_add_phone_blocked)
                and self._is_add_phone_state(page_type="", continue_url=final_url)
            ):
                logger.info("authorize 最终停在 add-phone，先执行手机号验证处理")
                handled_url = self._handle_add_phone_verification(continue_url=final_url)
                handled_url = self._codex_complete_about_you_if_needed(handled_url)
                if handled_url and not self._is_add_phone_state(page_type="", continue_url=handled_url):
                    callback_url, final_url = self._follow_authorize_for_callback(
                        handled_url,
                        redirect_uri,
                        "codex_final_post_add_phone",
                    )
                else:
                    final_url = handled_url or final_url
                    codex_add_phone_blocked = True
                    logger.warning("Codex final add-phone 手机号验证未完成，停止本次 token 交换")

            # Optional legacy fallback: disabled for the post-register RT pass so
            # one round cannot hit prompt and no-prompt authorize back-to-back.
            if (not callback_url) and (not codex_add_phone_blocked) and (not single_attempt):
                no_prompt_url = self._drop_query_keys(auth_url, {"prompt"})
                if no_prompt_url and no_prompt_url != auth_url:
                    callback_url, final_url = self._follow_authorize_for_callback(
                        no_prompt_url,
                        redirect_uri,
                        "codex_authorize_noprompt",
                    )
                    if (not callback_url) and self._is_email_verification_state(continue_url=final_url):
                        logger.info("Codex no-prompt 授权停在 email-verification，继续推进邮箱 OTP 状态机")
                        continue_url = self._codex_drive_email_verification(mail_provider=mail_provider)
                        if continue_url:
                            continue_url = self._codex_complete_about_you_if_needed(continue_url)
                            if self._is_add_phone_state(page_type="", continue_url=continue_url):
                                # Same no-prompt chain can bounce email OTP ->
                                # add-phone; finish phone before following.
                                logger.info("Codex no-prompt email-verification 后仍停在 add-phone，继续手机号验证处理")
                                handled_url = self._handle_add_phone_verification(continue_url=continue_url)
                                handled_url = self._codex_complete_about_you_if_needed(handled_url)
                                if handled_url and not self._is_add_phone_state(page_type="", continue_url=handled_url):
                                    callback_url, final_url = self._follow_authorize_for_callback(
                                        handled_url,
                                        redirect_uri,
                                        "codex_noprompt_post_add_phone",
                                    )
                                else:
                                    final_url = handled_url or continue_url
                                    codex_add_phone_blocked = True
                                    logger.warning("Codex no-prompt add-phone 手机号验证未完成")
                            else:
                                callback_url, final_url = self._follow_authorize_for_callback(
                                    continue_url,
                                    redirect_uri,
                                    "codex_noprompt_post_email_verification",
                                )
            elif (not callback_url) and single_attempt:
                logger.info("Codex OAuth 单次模式未返回 callback，跳过 no-prompt 兜底")

            if not callback_url:
                logger.warning("Codex OAuth 状态链推进后仍未返回 callback code, final=%s", (final_url or "")[:180])
                return False
            codex_exchange_ok = self._exchange_codex_callback_code(
                callback_url=callback_url,
                expected_state=state,
                verifier=verifier,
                redirect_uri=redirect_uri,
                client_id=client_id,
            )
            if codex_exchange_ok:
                self._commit_add_phone_verification_success_if_needed()
            return codex_exchange_ok
        except Exception as e:
            logger.warning(f"Codex OAuth 交换异常: {e}")
            return False
        finally:
            # Codex RT runs as an independent OAuth chain, so always restore
            # the primary ChatGPT OAuth context before the main callback continues.
            self._oauth_auth_url = previous_oauth_state["auth_url"]
            self._oauth_client_id = previous_oauth_state["client_id"]
            self._oauth_redirect_uri = previous_oauth_state["redirect_uri"]
            self._oauth_scope = previous_oauth_state["scope"]
            self._oauth_state = previous_oauth_state["state"]
            self._manual_login_verifier = previous_oauth_state["manual_verifier"]
            self._captured_login_verifier = previous_oauth_state["captured_verifier"]

    def _inject_pkce_into_auth_url(self, auth_url: str) -> str:
        """为 authorize URL 注入 PKCE 参数（可选）。"""
        if not auth_url:
            return auth_url
        if not self._env_flag("OAUTH_SECONDARY_PKCE", "0"):
            return auth_url

        try:
            parsed = urlparse(auth_url)
            params = dict(parse_qsl(parsed.query, keep_blank_values=True))
            if params.get("code_challenge") and params.get("code_challenge_method"):
                return auth_url

            verifier, challenge = self._build_pkce_pair()
            params["code_challenge"] = challenge
            params["code_challenge_method"] = "S256"
            new_url = urlunparse(parsed._replace(query=urlencode(params)))
            # 若用户未手动指定 verifier，则自动注入本轮 verifier
            if not self._manual_login_verifier:
                self._manual_login_verifier = verifier
            logger.info(
                "已启用二次 PKCE 注入: verifier_len=%s challenge=%s...",
                len(verifier),
                challenge[:16],
            )
            return new_url
        except Exception as e:
            logger.warning(f"注入 PKCE 参数失败，回退原始 auth_url: {e}")
            return auth_url

    @staticmethod
    def _safe_b64url_decode_text(data: str) -> str:
        if not data:
            return ""
        try:
            s = data + "=" * (-len(data) % 4)
            return base64.urlsafe_b64decode(s.encode("utf-8")).decode("utf-8", errors="replace")
        except Exception:
            return ""

    def _extract_hydra_redirect_values(self) -> list[str]:
        """从 hydra_redirect cookie 中提取可能的会话值。"""
        raw = self._get_cookie_value_by_name("hydra_redirect")
        if not raw:
            return []
        out: list[str] = []
        try:
            p0 = (raw.split(".", 1)[0] or "").strip()
            text = self._safe_b64url_decode_text(p0)
            if text:
                obj = json.loads(text)
                if isinstance(obj, dict):
                    for v in obj.values():
                        if isinstance(v, str) and v.strip():
                            vv = v.strip()
                            out.append(vv)
                            if "|" in vv:
                                out.extend([x for x in vv.split("|") if isinstance(x, str) and x.strip()])
        except Exception:
            return out
        return out

    def _collect_code_verifier_candidates(self, callback_url: str, continue_url: str) -> list[tuple[str, str]]:
        """收集 code_verifier 候选（来源 + 值）。"""
        raw_candidates: list[tuple[str, str]] = [
            ("query", self._extract_query_first(continue_url, ["login_verifier", "code_verifier", "verifier"])),
            ("query_callback", self._extract_query_first(callback_url, ["login_verifier", "code_verifier", "verifier"])),
            ("dump", self._dump_login_verifier),
            ("captured", self._captured_login_verifier),
            ("manual", self._manual_login_verifier),
            ("cookie_login_verifier", self._get_cookie_value_by_name("login_verifier")),
            ("cookie_code_verifier", self._get_cookie_value_by_name("code_verifier")),
            ("cookie_login_challenge", self._extract_login_challenge_from_cookie()),
            ("cookie_nextauth_state", self._get_cookie_value_by_name("__Secure-next-auth.state")),
        ]

        # hydra_redirect 中可能包含编码后的 csrf/session 串，作为实验候选
        for i, hv in enumerate(self._extract_hydra_redirect_values()):
            raw_candidates.append((f"hydra_{i}", hv))

        out: list[tuple[str, str]] = []
        seen: set[str] = set()

        max_len = max(128, int(os.getenv("OAUTH_MAX_VERIFIER_LEN", "4096")))
        for src, val in raw_candidates:
            v = (val or "").strip()
            if not v:
                continue
            if len(v) > max_len:
                v = v[:max_len]
            if v not in seen:
                seen.add(v)
                out.append((src, v))
            # PKCE 标准长度 43~128；对超长候选补一个截断版本
            if len(v) > 128:
                v128 = v[:128]
                if v128 not in seen:
                    seen.add(v128)
                    out.append((f"{src}_trunc128", v128))

        return out

    def _rotate_impersonate_session(self) -> bool:
        """仅在 curl_cffi 指纹模式内切换 UA 指纹版本重试。"""
        if self._impersonate_idx >= len(self._impersonate_candidates) - 1:
            return False
        self._impersonate_idx += 1
        imp = self._impersonate_candidates[self._impersonate_idx]
        logger.warning(f"TLS 异常，切换指纹重试: impersonate={imp}")
        self.session = create_http_session(proxy=self.config.proxy, impersonate=imp)
        return True

    @staticmethod
    def _datadog_trace_headers() -> dict:
        """生成 Datadog APM 追踪头。

        OpenAI 前端集成 Datadog RUM，所有真实浏览器请求都带这 6 个头；
        缺失会被风控判定为非浏览器会话，OTP 邮件等敏感操作会被 silent-drop
        （接口返 200 但邮件不下发）。

        参考 https://github.com/zc-zhangchen/any-auto-register
        platforms/chatgpt/utils.py:generate_datadog_trace（MIT）。
        """
        trace_id = str(random.getrandbits(64))
        parent_id = str(random.getrandbits(64))
        trace_hex = format(int(trace_id), "016x")
        parent_hex = format(int(parent_id), "016x")
        return {
            "traceparent": f"00-0000000000000000{trace_hex}-{parent_hex}-01",
            "tracestate": "dd=s:1;o:rum",
            "x-datadog-origin": "rum",
            "x-datadog-parent-id": parent_id,
            "x-datadog-sampling-priority": "1",
            "x-datadog-trace-id": trace_id,
        }

    def _auth_user_agent(self) -> str:
        """Use the captured browser UA for phone protocol while keeping email flow unchanged."""
        if getattr(self, "_phone_protocol_browser_mode", False):
            return (os.getenv("OPENAI_PHONE_PROTOCOL_USER_AGENT", "") or PHONE_PROTOCOL_USER_AGENT).strip()
        return USER_AGENT

    def _browser_fetch_headers(
        self,
        referer: str,
        *,
        origin: str = "",
        accept: str = "*/*",
        content_type: str = "",
        sec_fetch_site: str = "same-origin",
        datadog: bool = False,
    ) -> dict:
        """Build headers for browser fetch/XHR calls observed in the phone signup trace."""
        headers = {
            "Accept": accept,
            "Accept-Language": "en-US,en;q=0.5",
            "Referer": referer,
            "User-Agent": self._auth_user_agent(),
            "Sec-Fetch-Dest": "empty",
            "Sec-Fetch-Mode": "cors",
            "Sec-Fetch-Site": sec_fetch_site,
        }
        if origin:
            headers["Origin"] = origin
        if content_type:
            headers["Content-Type"] = content_type
        if datadog:
            headers.update(self._datadog_trace_headers())
        return headers

    def _browser_navigation_headers(
        self,
        referer: str,
        *,
        sec_fetch_site: str,
    ) -> dict:
        """Build headers for document navigations such as authorize and phone-otp/send."""
        return {
            "Accept": "text/html,application/xhtml+xml,application/xml;q=0.9,*/*;q=0.8",
            "Accept-Language": "en-US,en;q=0.5",
            "Referer": referer,
            "User-Agent": self._auth_user_agent(),
            "Sec-Fetch-Dest": "document",
            "Sec-Fetch-Mode": "navigate",
            "Sec-Fetch-Site": sec_fetch_site,
            "Sec-Fetch-User": "?1",
            "Upgrade-Insecure-Requests": "1",
        }

    def _browser_redirect_document_headers(self, referer: str) -> dict:
        """Build the lean document headers Firefox sends for redirected auth pages."""
        return {
            "Accept": "text/html,application/xhtml+xml,application/xml;q=0.9,*/*;q=0.8",
            "Accept-Language": "en-US,en;q=0.5",
            "Referer": referer,
            "User-Agent": self._auth_user_agent(),
        }

    def _common_headers(self, referer: str = "https://chatgpt.com/") -> dict:
        """
        构造通用请求头。

        关键点：
        - Origin 必须与 Referer 同源（尤其 auth.openai.com 的状态机接口），
          否则容易触发 invalid_state / 风控分支。
        - 在 auth.openai.com 域下，尽量补充 oai-device-id，提升状态机连续性。
        - 全请求注入 Datadog trace 头，避免 OTP silent-drop。
        """
        origin = "https://chatgpt.com"
        try:
            parsed = urlparse(referer or "")
            if parsed.scheme and parsed.netloc:
                origin = f"{parsed.scheme}://{parsed.netloc}"
        except Exception:
            pass

        headers = {
            "Accept": "application/json",
            "Referer": referer,
            "Origin": origin,
            "User-Agent": self._auth_user_agent(),
        }

        # auth.openai.com 侧请求补设备标识（若可得）
        try:
            host = (urlparse(origin).netloc or "").lower()
        except Exception:
            host = ""
        if "auth.openai.com" in host:
            device_id = (self.result.device_id or "").strip() or (self.session.cookies.get("oai-did", "") or "").strip()
            if device_id:
                headers["oai-device-id"] = device_id

        headers.update(self._datadog_trace_headers())
        return headers

    # ── Step 1: 检查代理连通性 ──
    def check_proxy(self) -> bool:
        logger.info("检查网络连通性...")
        try:
            resp = self.session.get("https://cloudflare.com/cdn-cgi/trace", timeout=15)
            if resp.status_code == 200:
                loc = re.search(r"loc=(\w+)", resp.text)
                ip = re.search(r"ip=([^\n]+)", resp.text)
                logger.info(f"网络正常 - IP: {ip.group(1) if ip else 'N/A'}, "
                            f"地区: {loc.group(1) if loc else 'N/A'}")
            else:
                logger.warning(f"网络探测异常: cloudflare trace {resp.status_code}")

            if getattr(self, "_phone_protocol_browser_mode", False):
                logger.info("手机号协议注册已完成基础网络探测，跳过额外 CSRF 预检查以保持浏览器路径一致")
                return True

            # 关键链路探测: chatgpt csrf
            csrf_headers = self._common_headers("https://chatgpt.com/auth/login")
            csrf_resp = self.session.get(
                "https://chatgpt.com/api/auth/csrf",
                headers=csrf_headers,
                timeout=20,
            )
            if csrf_resp.status_code == 200:
                logger.info("chatgpt csrf 连通正常")
                return True

            logger.warning(f"chatgpt csrf 连通异常: {csrf_resp.status_code}")
            return False
        except Exception as e:
            logger.error(f"网络检查失败: {e}")
        return False

    # ── Step 2: 获取 CSRF Token ──
    def get_csrf_token(self) -> str:
        logger.info("[1/10] 获取 CSRF Token...")
        if getattr(self, "_phone_protocol_browser_mode", False):
            headers = self._browser_fetch_headers(
                "https://chatgpt.com/",
                content_type="application/json",
            )
        else:
            headers = self._common_headers("https://chatgpt.com/auth/login")

        # Cloudflare 可能在短时间内多次请求后返回 403，重试 3 次
        for attempt in range(3):
            try:
                resp = self.session.get(
                    "https://chatgpt.com/api/auth/csrf",
                    headers=headers,
                    timeout=30,
                )
            except Exception as e:
                if self._is_tls_error(e) and self._rotate_impersonate_session():
                    continue
                if self._is_tls_error(e):
                    raise RuntimeError(
                        "chatgpt.com TLS 握手失败，当前网络无法建立到 /api/auth/csrf 的 HTTPS 连接。"
                        "请切换可直连 chatgpt.com 的网络或在界面中配置可用代理后重试。"
                    ) from e
                raise
            if resp.status_code == 403 and attempt < 2:
                wait = (attempt + 1) * 5
                logger.warning(f"Cloudflare 403, {wait}s 后重试 ({attempt + 1}/3)...")
                import time
                time.sleep(wait)
                continue
            resp.raise_for_status()
            break

        self._trace_http("chatgpt_csrf", resp)
        csrf = resp.json().get("csrfToken", "")
        if not csrf:
            raise RuntimeError("CSRF Token 获取失败")
        self.result.csrf_token = csrf
        logger.info(f"CSRF Token: {csrf[:20]}...")
        return csrf

    # ── Step 3: 获取 auth URL ──
    def get_auth_url(
        self,
        csrf_token: str,
        *,
        login_hint: str = "",
        screen_hint: str = "",
        prompt: str = "",
        device_id: str = "",
    ) -> str:
        logger.info("[2/10] 获取 OpenAI 授权地址...")
        referer = "https://chatgpt.com/" if login_hint else "https://chatgpt.com/auth/login"
        self._last_auth_referer = referer
        if login_hint:
            headers = self._browser_fetch_headers(
                referer,
                origin="https://chatgpt.com",
                content_type="application/x-www-form-urlencoded",
            )
        else:
            headers = self._common_headers(referer)
            headers["Content-Type"] = "application/x-www-form-urlencoded"
        signin_url = "https://chatgpt.com/api/auth/signin/openai"
        query: dict[str, str] = {}
        # Phone signup's browser path puts identity hints on the signin URL,
        # not inside authorize/continue. Keep email signup unchanged.
        if prompt:
            query["prompt"] = prompt
        if device_id:
            query["ext-oai-did"] = device_id
        if screen_hint:
            query["screen_hint"] = screen_hint
        if login_hint:
            query["login_hint"] = login_hint
        if query:
            query.setdefault("auth_session_logging_id", str(uuid.uuid4()))
            signin_url = f"{signin_url}?{urlencode(query)}"
        resp = self.session.post(
            signin_url,
            headers=headers,
            data={
                "csrfToken": csrf_token,
                "callbackUrl": "https://chatgpt.com/",
                "json": "true",
            },
            timeout=30,
        )
        resp.raise_for_status()
        self._trace_http("chatgpt_signin_openai", resp)
        auth_url = resp.json().get("url", "")
        if not auth_url:
            raise RuntimeError("Auth URL 获取失败")
        # 记住 OAuth 参数，并根据开关可选注入 PKCE
        self._remember_oauth_params(auth_url)
        if not login_hint:
            auth_url = self._inject_pkce_into_auth_url(auth_url)
        self._remember_oauth_params(auth_url)
        logger.info(f"Auth URL: {auth_url[:80]}...")
        return auth_url

    # ── Step 4: OAuth 初始化 & 获取 device_id ──
    def auth_oauth_init(self, auth_url: str) -> str:
        logger.info("[3/10] OAuth 初始化...")
        referer = (getattr(self, "_last_auth_referer", "") or "https://chatgpt.com/").strip()
        headers = self._browser_navigation_headers(referer, sec_fetch_site="cross-site")
        last_tls_error: Exception | None = None
        while True:
            try:
                # Browser trace shows authorize as a visible 302 followed by a
                # separate document GET. If curl_cffi TLS fails mid-chain, restart
                # the whole authorize chain after rotating the fingerprint.
                resp = self.session.get(auth_url, headers=headers, timeout=30, allow_redirects=False)
                self._trace_http("auth_oauth_init_authorize", resp)
                for hop in range(3):
                    if resp.status_code not in (301, 302, 303, 307, 308):
                        break
                    loc = (resp.headers.get("Location", "") or "").strip()
                    if not loc:
                        break
                    next_url = urljoin(str(getattr(resp, "url", "") or auth_url), loc)
                    redirect_headers = self._browser_redirect_document_headers(referer)
                    resp = self.session.get(next_url, headers=redirect_headers, timeout=30, allow_redirects=False)
                    self._trace_http(f"auth_oauth_init_redirect_{hop + 1}", resp)
                break
            except Exception as e:
                if self._is_tls_error(e) and self._rotate_impersonate_session():
                    last_tls_error = e
                    headers = self._browser_navigation_headers(referer, sec_fetch_site="cross-site")
                    continue
                if self._is_tls_error(e):
                    raise RuntimeError(
                        "auth.openai.com TLS 握手失败，已尝试切换 curl_cffi 指纹仍无法完成 OAuth 初始化。"
                    ) from (last_tls_error or e)
                raise

        self._last_auth_oauth_final_url = str(getattr(resp, "url", "") or auth_url or "")
        self._trace_http("auth_oauth_init", resp)

        # 从 cookie 获取 oai-did
        device_id = ""
        for cookie in self.session.cookies:
            if hasattr(cookie, "name"):
                if cookie.name == "oai-did":
                    device_id = cookie.value
                    break
            elif isinstance(cookie, str) and cookie == "oai-did":
                device_id = self.session.cookies.get("oai-did", "")
                break

        # curl_cffi cookies 访问方式
        if not device_id:
            try:
                device_id = self.session.cookies.get("oai-did", "")
            except Exception:
                pass

        # fallback: 从 HTML 提取
        if not device_id:
            m = re.search(r'oai-did["\s:=]+([a-f0-9-]{36})', resp.text)
            if m:
                device_id = m.group(1)

        if not device_id:
            device_id = str(uuid.uuid4())
            logger.warning(f"未从响应中获取 device_id，使用生成值: {device_id}")

        self.result.device_id = device_id
        logger.info(f"Device ID: {device_id}")
        return device_id

    # ── Step 5: 获取 Sentinel Token ──
    def get_sentinel_token(self, device_id: str) -> str:
        logger.info("[4/10] 获取 Sentinel Token (PoW)...")
        from sentinel import get_sentinel_token
        token = get_sentinel_token(
            self.session,
            device_id=device_id,
            flow="authorize_continue",
            user_agent=self._auth_user_agent(),
        )
        self._last_sentinel_token = token or ""
        logger.info("Sentinel Token 获取成功")
        return token

    # ── Step 6: 提交注册邮箱 ──
    def authorize_continue(
        self,
        email: str,
        sentinel_token: str,
        screen_hint: str = "signup",
        referer: str = "https://auth.openai.com/create-account",
        trace_step: str = "",
        username_kind: str = "email",
    ) -> dict:
        """调用 /api/accounts/authorize/continue，返回 JSON。"""
        headers = self._common_headers(referer)
        headers["Content-Type"] = "application/json"
        if sentinel_token:
            headers["openai-sentinel-token"] = sentinel_token
        kind = (username_kind or "email").strip() or "email"
        payload = {
            "username": {"value": email, "kind": kind},
            "screen_hint": screen_hint,
        }
        resp = self.session.post(
            "https://auth.openai.com/api/accounts/authorize/continue",
            headers=headers,
            json=payload,
            timeout=30,
        )
        self._trace_http(trace_step or f"authorize_continue_{screen_hint}", resp)
        if resp.status_code != 200:
            body = (resp.text or "")[:360]
            raise RuntimeError(
                f"authorize/continue 失败(screen_hint={screen_hint}): HTTP {resp.status_code} - {body}"
            )
        try:
            return resp.json() if resp is not None else {}
        except Exception:
            return {}

    def authorize_continue_phone_signup(self, phone_number: str, sentinel_token: str) -> dict:
        """Submit a phone identity to the auth signup state machine."""
        headers = self._common_headers("https://auth.openai.com/create-account")
        headers["Content-Type"] = "application/json"
        if sentinel_token:
            headers["openai-sentinel-token"] = sentinel_token

        last_error = ""
        for kind in ("phone_number", "phone"):
            payload = {
                "username": {"value": phone_number, "kind": kind},
                "screen_hint": "signup",
            }
            resp = self.session.post(
                "https://auth.openai.com/api/accounts/authorize/continue",
                headers=headers,
                json=payload,
                timeout=30,
            )
            self._trace_http(f"authorize_continue_phone_signup_{kind}", resp)
            if resp.status_code == 200:
                try:
                    return resp.json() if resp is not None else {}
                except Exception:
                    return {}
            last_error = f"HTTP {resp.status_code} - {(resp.text or '')[:260]}"
            logger.warning("手机号 authorize/continue 失败(kind=%s): %s", kind, last_error)

        raise RuntimeError(f"手机号 authorize/continue 失败: {last_error}")

    def signup(self, email: str, sentinel_token: str) -> bool:
        """提交注册邮箱。返回 True 表示要设置密码，False 表示直接进入 OTP 验证流程。"""
        logger.info("[5/10] 提交注册邮箱...")
        data = self.authorize_continue(
            email=email,
            sentinel_token=sentinel_token,
            screen_hint="signup",
            referer="https://auth.openai.com/create-account",
            trace_step="authorize_continue_signup",
        )

        # 检测 page_type/continue_url，区分设置密码分支与 OTP 验证分支
        try:
            page = (data.get("page") or {}) if isinstance(data, dict) else {}
            page_type = (page.get("type") or "").strip()
            payload = (page.get("payload") or {}) if isinstance(page, dict) else {}
            continue_url = (data.get("continue_url") or "").strip()

            # 新账号标准分支
            if page_type == "create_account_password" or "/create-account/password" in continue_url:
                self._is_existing_account = False
                self._existing_email_verification_mode = ""
                self._existing_page_type = page_type
                logger.info("注册邮箱已提交")
                return True

            # OTP 分支：既可能是已有账号登录，也可能是 passwordless_signup 新注册。
            if page_type == "email_otp_verification":
                self._existing_email_verification_mode = (payload.get("email_verification_mode", "") or "").strip()
                self._existing_page_type = page_type
                if self._existing_email_verification_mode == "passwordless_signup":
                    logger.info("检测到 passwordless_signup 注册 OTP 流程，继续邮箱验证码验证")
                    self._is_existing_account = False
                else:
                    logger.info("检测到邮箱 OTP 验证流程，继续验证码验证")
                    self._is_existing_account = True
                return False

            # 未知 page_type：通常是社交登录/风控分支，按 OTP 流程处理，避免误进 register_password 导致 invalid_state
            self._existing_email_verification_mode = (payload.get("email_verification_mode", "") or "").strip()
            self._existing_page_type = page_type
            self._is_existing_account = True
            logger.warning(
                "authorize/continue 返回非标准注册页面: page_type=%s continue_url=%s，按 OTP 流程处理",
                page_type or "(empty)",
                continue_url[:180] or "(empty)",
            )
            return False
        except Exception:
            # JSON 解析失败时保守按新注册处理
            self._is_existing_account = False
            self._existing_email_verification_mode = ""
            self._existing_page_type = ""
            logger.info("注册邮箱已提交")
            return True

    # ── Step 6.5: 注册密码 ──
    def register_password(self, email: str) -> bool:
        logger.info("[5.5/10] 注册密码...")
        self._last_register_password_error = ""
        self._last_register_password_response = {}
        # 按需求：密码默认使用注册邮箱，去掉 '@'
        # 例如: abc123@example.com -> abc123example.com
        password = self._default_password_from_email(email)
        self.result.password = password

        # If OAuth already followed the 302 onto the password page, a second GET
        # can rotate the server-side auth state before /user/register.
        landed_password_page = "/create-account/password" in (
            getattr(self, "_last_auth_oauth_final_url", "") or ""
        )
        if getattr(self, "_phone_protocol_browser_mode", False) and not landed_password_page:
            final_url = getattr(self, "_last_auth_oauth_final_url", "") or ""
            if final_url:
                # Browser phone signup must land on this page from authorize.
                # Any other page means the auth state is not a password-create state.
                self._last_register_password_error = (
                    "手机号协议 OAuth 未进入 create-account/password: "
                    f"{final_url[:220]}"
                )
                logger.warning(self._last_register_password_error)
                return False
        if not landed_password_page:
            try:
                pw_headers = self._browser_navigation_headers(
                    "https://chatgpt.com/" if getattr(self, "_phone_protocol_browser_mode", False)
                    else "https://auth.openai.com/create-account",
                    sec_fetch_site="cross-site" if getattr(self, "_phone_protocol_browser_mode", False)
                    else "same-origin",
                )
                pw_page = self.session.get(
                    "https://auth.openai.com/create-account/password",
                    headers=pw_headers,
                    timeout=15,
                )
                self._trace_http("create_account_password_page", pw_page)
                logger.info(f"create-account/password 页面: {pw_page.status_code}")
            except Exception as e:
                logger.warning(f"访问 create-account/password 页面失败: {e}")
        else:
            logger.info("create-account/password 已由 authorize 跳转打开，跳过重复 GET")

        # 注册前需要刷新 sentinel token，且 flow 必须为 username_password_create
        if self.result.device_id:
            try:
                from sentinel import get_sentinel_token as _get_st
                token = _get_st(
                    self.session,
                    device_id=self.result.device_id,
                    flow="username_password_create",
                    user_agent=self._auth_user_agent(),
                )
                self._last_sentinel_token = token or ""
                logger.info("Sentinel Token 获取成功")
            except Exception as e:
                logger.warning(f"注册前刷新 sentinel 失败: {e}")

        headers = self._browser_fetch_headers(
            "https://auth.openai.com/create-account/password",
            origin="https://auth.openai.com",
            accept="application/json",
            content_type="application/json",
            datadog=True,
        )
        if self._last_sentinel_token:
            headers["openai-sentinel-token"] = self._last_sentinel_token
        resp = self.session.post(
            "https://auth.openai.com/api/accounts/user/register",
            headers=headers,
            json={"password": password, "username": email},
            timeout=30,
        )
        self._trace_http("register_password", resp)
        if resp.status_code != 200:
            body = (resp.text or "")[:360]
            self._last_register_password_error = f"HTTP {resp.status_code}: {body}"
            logger.warning(f"密码注册返回 {resp.status_code}: {body[:200]}")
            return False
        try:
            data = resp.json() if resp is not None else {}
            self._last_register_password_response = data if isinstance(data, dict) else {}
        except Exception:
            self._last_register_password_response = {}
        logger.info("密码注册成功")
        return True

    # ── Step 7: 发送 OTP ──
    def send_otp(self, referer: str = "https://auth.openai.com/create-account/password"):
        """发送邮箱 OTP；协议登录态可传入 email-verification referer 避免 state 错位。"""
        logger.info("[6/10] 发送 OTP...")
        headers = self._common_headers(referer or "https://auth.openai.com/create-account/password")
        if self._last_sentinel_token:
            headers["openai-sentinel-token"] = self._last_sentinel_token
        # zhuce6 用 GET /api/accounts/email-otp/send
        resp = self.session.get(
            "https://auth.openai.com/api/accounts/email-otp/send",
            headers=headers,
            timeout=30,
        )
        self._trace_http("send_email_otp", resp)
        if resp.status_code != 200:
            raise RuntimeError(f"发送 OTP 失败: {resp.status_code} - {resp.text[:200]}")
        logger.info("OTP 已发送到邮箱")

    def send_passwordless_otp(self, referer: str = "https://auth.openai.com/create-account/password") -> bool:
        """
        走 passwordless 发码（create-account/password 页面可触发该路径）。
        """
        headers = self._common_headers(referer)
        headers["Content-Type"] = "application/json"
        if self._last_sentinel_token:
            headers["openai-sentinel-token"] = self._last_sentinel_token
        resp = self.session.post(
            "https://auth.openai.com/api/accounts/passwordless/send-otp",
            headers=headers,
            timeout=30,
        )
        self._trace_http("send_passwordless_otp", resp)
        if resp.status_code == 200:
            logger.info("passwordless OTP 已发送")
            return True
        logger.warning(f"passwordless 发码失败: {resp.status_code} - {(resp.text or '')[:220]}")
        return False

    def resend_otp(self, referer: str = "https://auth.openai.com/email-verification") -> bool:
        """
        重发 OTP（适用于已有账号 passwordless/login_challenge）。
        返回 True 代表请求成功。
        """
        headers = self._common_headers(referer)
        headers["Content-Type"] = "application/json"
        if self._last_sentinel_token:
            headers["openai-sentinel-token"] = self._last_sentinel_token
        resp = self.session.post(
            "https://auth.openai.com/api/accounts/email-otp/resend",
            headers=headers,
            timeout=30,
        )
        self._trace_http("resend_email_otp", resp)
        if resp.status_code == 200:
            logger.info("OTP 已重发")
            return True
        logger.warning(f"重发 OTP 失败: {resp.status_code} - {(resp.text or '')[:200]}")
        return False

    def kickoff_otp_delivery(self, mode: str = "") -> bool:
        """
        统一发码策略：
        - 新注册链路优先 passwordless，再兼容 resend/send
        - 协议/已有账号链路已处于 email-verification，必须 resend/send 优先
        """
        mode_lc = (mode or "").strip().lower()
        resend_first = mode_lc.startswith(("protocol_", "existing_", "codex_"))
        if resend_first:
            # 已经进入 email-verification 的协议/已有账号链路，先用 resend/send。
            # 再打 passwordless/send-otp 会破坏当前 state，常见表现是 409 invalid_state。
            if self.resend_otp("https://auth.openai.com/email-verification"):
                return True
            try:
                self.send_otp("https://auth.openai.com/email-verification")
                return True
            except Exception as e:
                logger.warning(f"send_otp 兜底失败(mode={mode_lc or 'unknown'}): {e}")
                return False

        if self.send_passwordless_otp("https://auth.openai.com/create-account/password"):
            return True
        if self.resend_otp("https://auth.openai.com/email-verification"):
            return True
        try:
            self.send_otp()
            return True
        except Exception as e:
            logger.warning(f"send_otp 兜底失败(mode={mode_lc or 'unknown'}): {e}")
            return False

    def _default_password_from_email(self, email: str) -> str:
        configured = str(getattr(getattr(self.config, "signup", None), "registration_password", "") or "").strip()
        if configured:
            return configured
        pwd = (email or "").replace("@", "")
        if len(pwd) < 8:
            pwd = f"{pwd}2026OpenAI"
        return pwd

    def login_password_verify(self, password: str) -> dict:
        """已有账号密码登录一步（/password/verify）。"""
        headers = self._common_headers("https://auth.openai.com/log-in/password")
        headers["Content-Type"] = "application/json"
        if self._last_sentinel_token:
            headers["openai-sentinel-token"] = self._last_sentinel_token
        resp = self.session.post(
            "https://auth.openai.com/api/accounts/password/verify",
            headers=headers,
            json={"password": password},
            timeout=30,
        )
        self._trace_http("login_password_verify", resp)
        if resp.status_code != 200:
            body = (resp.text or "")[:260]
            raise RuntimeError(f"密码登录失败: {resp.status_code} - {body}")
        try:
            return resp.json()
        except Exception:
            return {}

    # ── Step 8: 验证 OTP ──
    def verify_otp(self, otp_code: str) -> dict:
        logger.info("[7/10] 验证 OTP...")
        headers = self._common_headers("https://auth.openai.com/email-verification")
        headers["Content-Type"] = "application/json"
        resp = self.session.post(
            "https://auth.openai.com/api/accounts/email-otp/validate",
            headers=headers,
            json={"code": otp_code},
            timeout=30,
        )
        self._trace_http("validate_email_otp", resp)
        if resp.status_code != 200:
            body = (resp.text or "")[:260]
            raise RuntimeError(f"OTP 验证失败: {resp.status_code} - {body}")
        logger.info("OTP 验证成功")
        try:
            return resp.json()
        except Exception:
            return {}

    # ── Step 9: 创建账户 ──
    def create_account(self) -> str:
        logger.info("[8/10] 创建账户...")
        # Browser signup refreshes sentinel with oauth_create_account before
        # posting name/birthdate on the about-you page.
        if self.result.device_id:
            try:
                from sentinel import get_sentinel_token as _get_st
                token = _get_st(
                    self.session,
                    device_id=self.result.device_id,
                    flow="oauth_create_account",
                    user_agent=self._auth_user_agent(),
                )
                self._last_sentinel_token = token or ""
                logger.info("Sentinel Token 获取成功")
            except Exception as e:
                logger.warning(f"创建账户前刷新 sentinel 失败: {e}")
        headers = self._browser_fetch_headers(
            "https://auth.openai.com/about-you",
            origin="https://auth.openai.com",
            accept="application/json",
            content_type="application/json",
            datadog=True,
        )
        if self._last_sentinel_token:
            headers["openai-sentinel-token"] = self._last_sentinel_token
        _FIRST = ["James", "John", "Robert", "Michael", "William", "David", "Richard",
                  "Joseph", "Thomas", "Charles", "Mary", "Patricia", "Jennifer", "Linda",
                  "Elizabeth", "Barbara", "Susan", "Jessica", "Sarah", "Karen"]
        _LAST = ["Smith", "Johnson", "Williams", "Brown", "Jones", "Garcia", "Miller",
                 "Davis", "Rodriguez", "Martinez", "Wilson", "Anderson", "Taylor", "Thomas"]
        name = f"{random.choice(_FIRST)} {random.choice(_LAST)}"
        birthdate = f"{random.randint(1985, 2000)}-{random.randint(1, 12):02d}-{random.randint(1, 28):02d}"
        resp = self.session.post(
            "https://auth.openai.com/api/accounts/create_account",
            headers=headers,
            json={"name": name, "birthdate": birthdate},
            timeout=30,
        )
        self._trace_http("create_account", resp)
        if resp.status_code != 200:
            body = (resp.text or "")[:500]
            logger.error("创建账户失败: http=%s body=%s", resp.status_code, body)
            raise RuntimeError(f"创建账户失败: {resp.status_code} - {body}")
        data = resp.json()
        continue_url = data.get("continue_url", "")
        self._sniff_login_verifier(continue_url, "create_account_continue_url")

        # 尝试 workspace select
        if not continue_url:
            workspace_id = self._remember_workspace_id(self._extract_workspace_id())
            if workspace_id:
                continue_url = self._workspace_select(workspace_id)

        if not continue_url:
            raise RuntimeError("创建账户后未获取到 continue_url")

        logger.info("账户创建成功")
        return continue_url

    def _extract_workspace_id(self) -> str:
        """从 cookie 中提取 workspace_id"""
        try:
            auth_session = self.session.cookies.get("oai-client-auth-session", "")
            if auth_session:
                parts = auth_session.split(".")
                # 兼容不同 cookie 形态：workspace_id 可能在第 1 段/第 2 段，也可能在 workspaces[0].id
                for idx in range(min(2, len(parts))):
                    segment = (parts[idx] or "").strip()
                    if not segment:
                        continue
                    payload_b64 = segment + "=" * (-len(segment) % 4)
                    decoded = json.loads(base64.urlsafe_b64decode(payload_b64.encode("utf-8")).decode("utf-8"))
                    if not isinstance(decoded, dict):
                        continue
                    wid = (decoded.get("workspace_id", "") or "").strip()
                    if wid:
                        return self._remember_workspace_id(wid)
                    workspaces = decoded.get("workspaces", [])
                    if isinstance(workspaces, list):
                        for it in workspaces:
                            if isinstance(it, dict):
                                wid = (it.get("id", "") or "").strip()
                                if wid:
                                    return self._remember_workspace_id(wid)
        except Exception:
            pass
        return ""

    def _workspace_select(self, workspace_id: str) -> str:
        logger.info("执行 workspace 选择...")
        headers = self._common_headers("https://auth.openai.com/sign-in-with-chatgpt/codex/consent")
        headers["Content-Type"] = "application/json"
        resp = self.session.post(
            "https://auth.openai.com/api/accounts/workspace/select",
            headers=headers,
            json={"workspace_id": workspace_id},
            timeout=30,
        )
        self._trace_http("workspace_select", resp)
        return resp.json().get("continue_url", "") if resp.status_code == 200 else ""

    def _normalize_continue_url(self, continue_url: str) -> str:
        """
        标准化 continue_url：
        1) 相对路径 -> 绝对路径
        2) workspace 页面 -> 调用 workspace/select 取下一跳
        """
        if not continue_url:
            return ""
        out = continue_url.strip()
        if out.startswith("/"):
            out = urljoin("https://auth.openai.com", out)
        if "/workspace" in out:
            workspace_id = self._remember_workspace_id(
                self._extract_workspace_id() or self._extract_query_first(out, ["workspace_id", "id"])
            )
            if workspace_id:
                logger.info("检测到 workspace 页面，尝试 workspace/select: workspace_id=%s", workspace_id)
                next_url = self._workspace_select(workspace_id)
                if next_url:
                    out = next_url
        return out

    @staticmethod
    def _extract_workspace_id_from_html(html_text: str) -> str:
        """从 workspace 页面 HTML 文本中提取 workspace_id（兜底）。"""
        if not html_text:
            return ""
        try:
            # 先把转义引号还原，便于正则匹配
            text = html_text.replace('\\"', '"')
            patterns = [
                r'workspaces".{0,1600}?"id","([0-9a-fA-F-]{36})"',
                r'"workspace_id"\s*:\s*"([0-9a-fA-F-]{36})"',
                r'"workspaceId"\s*:\s*"([0-9a-fA-F-]{36})"',
            ]
            for p in patterns:
                m = re.search(p, text, flags=re.DOTALL | re.IGNORECASE)
                if m:
                    return (m.group(1) or "").strip()
        except Exception:
            return ""
        return ""

    # ── Step 10: 跟踪重定向链 ──
    def follow_redirect_chain(self, start_url: str) -> tuple[str, str]:
        """手动跟踪重定向，返回 (callback_url, final_url)"""
        logger.info("[9/10] 跟踪重定向链...")
        current_url = start_url
        callback_url = ""
        max_hops = 12

        for i in range(max_hops):
            headers = {
                "Accept": "text/html,application/xhtml+xml,application/xml;q=0.9,*/*;q=0.8",
                "Referer": "https://chatgpt.com/",
                "User-Agent": self._common_headers()["User-Agent"],
            }
            resp = self.session.get(
                current_url, headers=headers, timeout=30, allow_redirects=False
            )
            self._trace_http(f"redirect_hop_{i+1}", resp)

            if "/api/auth/callback/openai" in current_url:
                callback_url = current_url
                self._sniff_login_verifier(current_url, f"redirect_hop_{i+1}_callback_url")

            # workspace 页面常见为 200，需要主动调 workspace/select 获取下一跳
            if "/workspace" in current_url and resp.status_code == 200:
                workspace_id = self._remember_workspace_id(
                    self._extract_workspace_id() or self._extract_workspace_id_from_html(resp.text or "")
                )
                if workspace_id:
                    logger.info("workspace 页面提取到 workspace_id=%s，尝试继续授权", workspace_id)
                    next_url = self._workspace_select(workspace_id)
                    if next_url:
                        if next_url.startswith("/"):
                            next_url = urljoin("https://auth.openai.com", next_url)
                        current_url = next_url
                        continue

            if resp.status_code in (301, 302, 303, 307, 308):
                location = resp.headers.get("Location", "")
                if not location:
                    break
                if location.startswith("/"):
                    parsed = urlparse(current_url)
                    location = f"{parsed.scheme}://{parsed.netloc}{location}"
                # 关键：不要主动 GET callback，避免 code 被服务端回调消费
                if "/api/auth/callback/openai" in location and "code=" in location:
                    callback_url = location
                    current_url = location
                    self._sniff_login_verifier(location, f"redirect_hop_{i+1}_location_callback")
                    logger.info("捕获 callback URL（未消费）")
                    break
                current_url = location
                logger.debug(f"  重定向 {i + 1}: {current_url[:80]}...")
            else:
                break

        # 补一跳首页
        if (not callback_url) and (not current_url.rstrip("/").endswith("chatgpt.com")):
            self.session.get(
                "https://chatgpt.com/",
                headers={"Referer": current_url},
                timeout=30,
            )

        logger.info(f"重定向链完成, callback: {'有' if callback_url else '无'}")
        return callback_url, current_url

    def _can_finish_with_current_tokens(self, *, refresh_only_mode: bool = False) -> bool:
        """Return whether already captured tokens are enough to finish this auth flow."""
        if refresh_only_mode:
            return bool(self.result.refresh_token or self.result.access_token or self.result.session_token)
        return bool(self.result.session_token or self.result.access_token)

    def _follow_redirect_chain_best_effort(
        self,
        start_url: str,
        *,
        refresh_only_mode: bool = False,
    ) -> tuple[str, str]:
        """Keep a completed token exchange from being lost to a later redirect hiccup."""
        try:
            return self.follow_redirect_chain(start_url)
        except Exception as e:
            if self._can_finish_with_current_tokens(refresh_only_mode=refresh_only_mode):
                logger.warning("重定向链异常，但已拿到可用 token，继续完成流程: %s", e)
                return "", start_url
            raise

    def _get_auth_session_best_effort(self, *, refresh_only_mode: bool = False) -> tuple[str, str]:
        """Fetch ChatGPT session when possible, but do not discard already captured OAuth tokens."""
        try:
            return self.get_auth_session()
        except Exception as e:
            if self._can_finish_with_current_tokens(refresh_only_mode=refresh_only_mode):
                logger.warning("获取 ChatGPT session 异常，但已有可用 token，继续完成流程: %s", e)
                return self.result.session_token, self.result.access_token
            raise

    def _consume_chatgpt_callback_for_session(self, callback_url: str) -> bool:
        """Visit the ChatGPT OAuth callback once so NextAuth writes the web session."""
        target = (callback_url or "").strip()
        if not target or not self._is_chatgpt_callback_redirect(target):
            return False
        if self._can_finish_with_current_tokens(refresh_only_mode=False):
            return False
        if getattr(self, "_consumed_chatgpt_callback_url", "") == target:
            return False

        session = getattr(self, "session", None)
        if session is None or not hasattr(session, "get"):
            return False

        logger.info("消费 ChatGPT callback URL 以建立 session ...")
        self._consumed_chatgpt_callback_url = target
        try:
            resp = session.get(
                target,
                headers=self._browser_navigation_headers(
                    "https://auth.openai.com/",
                    sec_fetch_site="cross-site",
                ),
                timeout=30,
                allow_redirects=True,
            )
            self._trace_http("chatgpt_callback_consume", resp)
            return True
        except Exception as e:
            logger.warning("消费 ChatGPT callback URL 失败，继续尝试读取 session: %s", e)
            return False

    def _consume_chatgpt_callback_for_session_if_needed(
        self,
        callback_url: str,
        final_url: str = "",
        *,
        refresh_only_mode: bool = False,
        prefer_token_exchange: bool = True,
    ) -> bool:
        """Consume callback before /api/auth/session when generic token exchange will not use it."""
        if refresh_only_mode or self._can_finish_with_current_tokens(refresh_only_mode=refresh_only_mode):
            return False
        if prefer_token_exchange and self._allow_generic_oauth_token_exchange(refresh_only_mode):
            return False
        target = callback_url if self._is_chatgpt_callback_redirect(callback_url or "") else final_url
        return self._consume_chatgpt_callback_for_session(target)

    def _reauthorize_for_session(self, original_auth_url: str) -> str | None:
        """已有账号 OTP 验证后，重新发起 authorize 获取 callback URL"""
        logger.info("[9.5/10] 重新 authorize 获取 session ...")
        try:
            # 去掉 prompt=login 参数，利用已有的 auth session cookie
            from urllib.parse import urlparse, parse_qs, urlencode, urlunparse
            parsed = urlparse(original_auth_url)
            params = parse_qs(parsed.query, keep_blank_values=True)
            params.pop("prompt", None)
            # 重新构建 URL
            new_query = urlencode({k: v[0] for k, v in params.items()})
            authorize_url = urlunparse(parsed._replace(query=new_query))

            resp = self.session.get(
                authorize_url,
                allow_redirects=False,
                timeout=15,
            )
            self._trace_http("reauthorize_start", resp)
            logger.info(f"reauthorize status={resp.status_code}")

            # 跟随 redirect chain 找到 callback URL
            current_url = resp.headers.get("Location", "")
            logger.info(f"reauthorize Location: {current_url[:150]}")
            if resp.status_code in (301, 302, 303, 307, 308) and current_url:
                for hop in range(10):
                    logger.debug(f"reauthorize redirect hop {hop+1}: {current_url[:100]}")
                    if "code=" in current_url and "state=" in current_url:
                        logger.info("reauthorize: 找到 callback URL")
                        return current_url
                    try:
                        hop_resp = self.session.get(
                            current_url,
                            allow_redirects=False,
                            timeout=15,
                        )
                        self._trace_http(f"reauthorize_hop_{hop+1}", hop_resp)
                        next_loc = hop_resp.headers.get("Location", "")
                        if hop_resp.status_code not in (301, 302, 303, 307, 308) or not next_loc:
                            # 检查最终 URL
                            final_url = str(getattr(hop_resp, 'url', current_url))
                            if "code=" in final_url:
                                return final_url
                            break
                        current_url = next_loc
                        if not current_url.startswith("http"):
                            from urllib.parse import urljoin
                            current_url = urljoin(authorize_url, current_url)
                    except Exception:
                        break
            logger.warning("reauthorize: 未能获取 callback URL")
            return None
        except Exception as e:
            logger.warning(f"reauthorize 失败: {e}")
            return None

    # ── Step 11: 获取 session ──
    def get_auth_session(self) -> tuple[str, str]:
        """获取 session_token 和 access_token"""
        logger.info("[10/10] 获取认证 Session...")
        headers = self._common_headers("https://chatgpt.com/")
        resp = self.session.get(
            "https://chatgpt.com/api/auth/session",
            headers=headers,
            timeout=30,
        )
        self._trace_http("chatgpt_auth_session", resp)
        resp.raise_for_status()

        session_token = self.session.cookies.get("__Secure-next-auth.session-token", "")
        access_token = resp.json().get("accessToken", "")

        if session_token:
            self.result.session_token = session_token
        if access_token:
            self.result.access_token = access_token
        self.result.cookie_header = self._build_chatgpt_cookie_header()

        logger.info(f"session_token: {'有' if session_token else '无'}, "
                     f"access_token: {'有' if access_token else '无'}")
        return session_token, access_token

    # ── 可选: OAuth Token 交换 ──
    def oauth_token_exchange(self, callback_url: str, continue_url: str) -> bool:
        """
        交换 OAuth token（尽力模式）：
        只允许同一条 OAuth/PKCE 流捕获到的 callback code 进入交换。
        Codex RT 已有独立单链路实现，不能把 Codex client_id 与 ChatGPT callback 混用。
        """
        auth_code = self._extract_query_first(callback_url, ["code"]) or self._extract_query_first(continue_url, ["code"])

        if not auth_code:
            logger.info("缺少 auth_code，跳过 token 交换")
            return False

        code_url = self._oauth_code_url_for_exchange(callback_url, continue_url)
        context_error = self._oauth_exchange_context_error(code_url)
        if context_error:
            logger.warning(
                "跳过 OAuth Token 交换: %s (client_id=%s redirect_uri=%s code_url=%s)",
                context_error,
                self._oauth_client_id or "",
                self._oauth_redirect_uri or "",
                (code_url or "")[:180],
            )
            return False

        verifier_candidates = self._collect_code_verifier_candidates(callback_url, continue_url)
        if not verifier_candidates:
            logger.info("当前未获取到可用 code_verifier，将先尝试无 verifier 交换")
        else:
            show = ", ".join([f"{src}:{len(v)}" for src, v in verifier_candidates[:8]])
            logger.info("code_verifier 候选数=%s 示例=%s", len(verifier_candidates), show)

        logger.info("执行 OAuth Token 交换...")
        headers = {
            "Content-Type": "application/x-www-form-urlencoded",
            "Accept": "application/json",
            "Origin": "https://auth.openai.com",
            "Referer": "https://auth.openai.com/sign-in-with-chatgpt/codex/consent",
        }
        base_form = {
            "grant_type": "authorization_code",
            "client_id": self._oauth_client_id or "YOUR_OPENAI_WEB_CLIENT_ID",
            "code": auth_code,
            "redirect_uri": self._oauth_redirect_uri or "https://chatgpt.com/api/auth/callback/openai",
        }
        logger.info(
            "Token 交换参数: client_id=%s redirect_uri=%s",
            base_form["client_id"],
            base_form["redirect_uri"],
        )

        candidates: list[tuple[str, dict]] = []
        if self._oauth_client_secret:
            d = dict(base_form)
            d["client_secret"] = self._oauth_client_secret
            candidates.append(("with_client_secret", d))

        try:
            max_verifier_try = max(1, int(os.getenv("OAUTH_MAX_VERIFIER_TRY", "18")))
        except Exception:
            max_verifier_try = 18

        for src, verifier in verifier_candidates[:max_verifier_try]:
            d = dict(base_form)
            d["code_verifier"] = verifier
            candidates.append((f"with_verifier_{src}", d))
            if self._oauth_client_secret:
                d2 = dict(d)
                d2["client_secret"] = self._oauth_client_secret
                candidates.append((f"with_verifier_{src}_and_client_secret", d2))

        # 一些服务端可能要求额外参数（实验候选）
        audience = self._extract_query_first(self._oauth_auth_url, ["audience"])
        if audience:
            d = dict(base_form)
            d["audience"] = audience
            candidates.append(("without_verifier_with_audience", d))
        if self._oauth_scope:
            d = dict(base_form)
            d["scope"] = self._oauth_scope
            candidates.append(("without_verifier_with_scope", d))

        candidates.append(("without_verifier", dict(base_form)))

        seen_fingerprints: set[str] = set()
        failures: list[tuple[str, int, str]] = []
        for mode, form in candidates:
            fp = json.dumps(form, sort_keys=True, ensure_ascii=False)
            if fp in seen_fingerprints:
                continue
            seen_fingerprints.add(fp)
            try:
                self._sniff_login_verifier(urlencode(form), f"oauth_token_exchange_{mode}:form")
            except Exception:
                pass
            encoded_form = urlencode(form)
            extra_request = {
                "method": "POST",
                "url": "https://auth.openai.com/oauth/token",
                "body": encoded_form,
                "headers": headers,
            }

            resp = self.session.post(
                "https://auth.openai.com/oauth/token",
                headers=headers,
                data=encoded_form,
                timeout=30,
            )
            self._trace_http(f"oauth_token_exchange_{mode}", resp, extra_request=extra_request)
            if resp.status_code == 200:
                data = resp.json()
                self.result.id_token = data.get("id_token", "")
                self.result.access_token = data.get("access_token", self.result.access_token)
                self.result.refresh_token = data.get("refresh_token", "")
                logger.info(
                    "Token 交换成功(mode=%s): refresh_token=%s",
                    mode,
                    "有" if self.result.refresh_token else "无",
                )
                return True

            body = (resp.text or "")[:240]
            failures.append((mode, resp.status_code, body))

        if failures:
            summary = ", ".join(f"{mode}:{status}" for mode, status, _body in failures[:8])
            if len(failures) > 8:
                summary = f"{summary}, ..."
            logger.warning(
                "Token 交换全部失败: attempts=%s summary=%s last_body=%s",
                len(failures),
                summary,
                failures[-1][2],
            )
        return False

    def oauth_secondary_authorize_exchange(self) -> bool:
        """
        二次授权实验：
        - 在当前已登录会话上，重新发起一条带 PKCE 的 authorize
        - 仅提取 callback code，不消费 callback
        - 再走 oauth/token 交换
        """
        logger.info("尝试二次 authorize + PKCE 换 refresh_token ...")
        try:
            csrf = self.get_csrf_token()
            auth_url = self.get_auth_url(csrf)
        except Exception as e:
            logger.warning(f"二次 authorize 初始化失败: {e}")
            return False

        try:
            verifier, challenge = self._build_pkce_pair()
            parsed = urlparse(auth_url)
            params = dict(parse_qsl(parsed.query, keep_blank_values=True))
            params["code_challenge"] = challenge
            params["code_challenge_method"] = "S256"
            if not params.get("state"):
                params["state"] = self._b64url_no_pad(os.urandom(16))
            sec_url = urlunparse(parsed._replace(query=urlencode(params)))

            self._manual_login_verifier = verifier
            self._captured_login_verifier = verifier
            self._remember_oauth_params(sec_url)

            current = sec_url
            callback_url = ""
            max_hops = 10
            for i in range(max_hops):
                resp = self.session.get(
                    current,
                    headers={
                        "Accept": "text/html,application/xhtml+xml,application/xml;q=0.9,*/*;q=0.8",
                        "Referer": "https://chatgpt.com/",
                        "User-Agent": self._common_headers()["User-Agent"],
                    },
                    timeout=30,
                    allow_redirects=False,
                )
                self._trace_http(f"secondary_authorize_hop_{i+1}", resp)

                loc = (resp.headers.get("Location", "") or "").strip()
                if loc and loc.startswith("/"):
                    loc = urljoin(current, loc)

                if loc and "/api/auth/callback/openai" in loc and "code=" in loc:
                    callback_url = loc
                    break
                if resp.status_code not in (301, 302, 303, 307, 308) or not loc:
                    break
                current = loc

            if not callback_url:
                logger.warning("二次 authorize 未捕获 callback code")
                return False

            ok = self.oauth_token_exchange(callback_url, callback_url)
            logger.info("二次 authorize 交换结果: %s", "成功" if ok else "失败")
            return ok
        except Exception as e:
            logger.warning(f"二次 authorize 交换异常: {e}")
            return False

    @staticmethod
    def _phone_protocol_error_text(value: Any) -> str:
        return str(value or "").strip()

    @classmethod
    def _is_phone_password_mismatch_text(cls, value: Any) -> bool:
        text = cls._phone_protocol_error_text(value).lower()
        return bool(
            re.search(
                r"incorrect phone number or password|wrong phone number or password|"
                r"invalid phone number or password|phone number or password is incorrect|"
                r"/log-in/password|login_password|login password page|"
                r"手机号或密码不正确|电话号码或密码不正确",
                text,
                re.I,
            )
        )

    @classmethod
    def _is_phone_invalid_text(cls, value: Any) -> bool:
        text = cls._phone_protocol_error_text(value).lower()
        return bool(
            re.search(
                r"phone number is not valid|invalid phone number|invalid phone|not a valid phone|"
                r"unable to send a text message to this phone number|"
                r"couldn['’]?t send a text message to this phone number|"
                r"could not send a text message to this phone number|"
                r"请输入有效的手机号|手机号无效|无法向此手机号发送短信",
                text,
                re.I,
            )
        )

    @classmethod
    def _is_phone_terminal_text(cls, value: Any) -> bool:
        text = cls._phone_protocol_error_text(value).lower()
        return bool(
            re.search(
                r"suspicious behavior from phone numbers similar to yours|phone numbers similar to yours|"
                r"phone number already in use|number already in use|"
                r"already linked to the maximum number of accounts|maximum number of accounts|"
                r"手机号.*异常|号码.*异常|手机号.*风险|号码.*风险|"
                r"手机号.*已.*使用|号码.*已.*使用|手机号.*已.*绑定|号码.*已.*绑定|"
                r"手机号.*(?:绑定|账号).*上限|号码.*(?:绑定|账号).*上限|达到.*(?:绑定|账号).*上限",
                text,
                re.I,
            )
        )

    @classmethod
    def _is_phone_rate_limit_text(cls, value: Any) -> bool:
        text = cls._phone_protocol_error_text(value).lower()
        return bool(
            re.search(
                r"too many phone verification requests|too many .*phone.*requests|"
                r"phone verification requests.*try again later|手机.*请求.*过多|请求.*频繁",
                text,
                re.I,
            )
        )

    @classmethod
    def _is_phone_account_creation_failed_text(cls, value: Any) -> bool:
        """Treat OpenAI's generic create-account rejection as a number-level retry."""
        text = cls._phone_protocol_error_text(value).lower()
        return bool(
            re.search(
                r"account_creation_failed|failed to create account\. please try again",
                text,
                re.I,
            )
        )

    @classmethod
    def _should_replace_phone_activation(cls, value: Any) -> bool:
        return (
            cls._is_phone_password_mismatch_text(value)
            or cls._is_phone_invalid_text(value)
            or cls._is_phone_terminal_text(value)
            or cls._is_phone_rate_limit_text(value)
            or cls._is_phone_account_creation_failed_text(value)
        )

    @classmethod
    def _is_retriable_phone_otp_error(cls, value: Any) -> bool:
        text = cls._phone_protocol_error_text(value).lower()
        return bool(
            re.search(
                r"wrong_phone_otp_code|invalid_phone_otp|wrong.*(?:otp|code)|"
                r"incorrect.*(?:otp|code)|invalid.*(?:otp|code)|401|409",
                text,
                re.I,
            )
        )

    @staticmethod
    def _phone_digits(phone_number: str) -> str:
        """Return only digits for synthetic phone-local inventory emails."""
        return "".join(ch for ch in str(phone_number or "") if ch.isdigit())

    @classmethod
    def _phone_local_email(cls, phone_number: str) -> str:
        digits = cls._phone_digits(phone_number)
        return f"phone-{digits}@phone.local" if digits else "phone-account@phone.local"

    def _enable_phone_protocol_browser_mode(self) -> None:
        """Start phone signup from a Firefox-like session, matching the captured browser path."""
        if self._env_flag("OPENAI_PHONE_PROTOCOL_TRACE", "1") and not self._trace_dump_enabled:
            self._trace_dump_enabled = True
            self._init_trace_dump()
        self._reset_phone_protocol_browser_session(force_new_device=False)

    def _reset_phone_protocol_browser_session(self, *, force_new_device: bool = False) -> None:
        """Open a clean browser-like auth session for a phone signup attempt."""
        self._phone_protocol_browser_mode = True
        self._last_auth_oauth_final_url = ""
        self._last_register_password_error = ""
        self._last_register_password_response = {}
        self._last_phone_otp_resend_error = ""
        self._last_sentinel_token = ""
        self._captured_login_verifier = ""
        if force_new_device:
            # A number rejected as an existing-login state can leave auth cookies
            # tied to that username; a fresh device mirrors a fresh browser retry.
            self.result.device_id = ""
        impersonate = (os.getenv("OPENAI_PHONE_PROTOCOL_IMPERSONATE", "firefox") or "").strip()
        if not impersonate:
            try:
                self.session.cookies.clear()
            except Exception:
                pass
            return
        try:
            self.session = create_http_session(proxy=getattr(self.config, "proxy", "") or "", impersonate=impersonate)
            self._impersonate_candidates = [impersonate, "chrome136", "chrome124", "chrome120"]
            self._impersonate_idx = 0
            logger.info("手机号协议注册重开浏览器会话: impersonate=%s new_device=%s", impersonate, force_new_device)
        except Exception as e:
            try:
                self.session.cookies.clear()
            except Exception:
                pass
            logger.warning("手机号协议注册切换浏览器指纹失败，继续使用当前会话: %s", e)

    def _ensure_phone_protocol_device_id(self) -> str:
        """Create the browser stable device id before signin so state and Sentinel agree."""
        device_id = (self.result.device_id or "").strip()
        if not device_id:
            try:
                device_id = (self.session.cookies.get("oai-did", "") or "").strip()
            except Exception:
                device_id = ""
        if not device_id:
            device_id = str(uuid.uuid4())
        self.result.device_id = device_id

        cookies = getattr(getattr(self, "session", None), "cookies", None)
        if cookies is not None:
            for domain in ("chatgpt.com", ".chatgpt.com", "auth.openai.com", ".openai.com"):
                try:
                    cookies.set("oai-did", device_id, domain=domain, path="/")
                except Exception:
                    try:
                        cookies["oai-did"] = device_id
                    except Exception:
                        pass
        return device_id

    def _prime_phone_signup_browser_context(self) -> None:
        """Warm the ChatGPT auth cookies with the same lightweight pages the browser hits first."""
        session = getattr(self, "session", None)
        if session is None:
            return
        probes = [
            (
                "phone_signup_chatgpt_home",
                "https://chatgpt.com/",
                self._browser_navigation_headers("https://chatgpt.com/", sec_fetch_site="none"),
            ),
            (
                "phone_signup_auth_session",
                "https://chatgpt.com/api/auth/session",
                self._browser_fetch_headers("https://chatgpt.com/"),
            ),
            (
                "phone_signup_auth_providers",
                "https://chatgpt.com/api/auth/providers",
                self._browser_fetch_headers("https://chatgpt.com/", content_type="application/json"),
            ),
        ]
        for step, url, headers in probes:
            try:
                resp = session.get(
                    url,
                    headers=headers,
                    timeout=20,
                    allow_redirects=True,
                )
                self._trace_http(step, resp)
            except Exception as e:
                logger.debug("手机号协议注册预热 %s 失败，继续主链路: %s", step, e)

    def _populate_phone_identity(self, activation, bound_email: str = "") -> None:
        phone_number = str(getattr(activation, "phone_number", "") or "").strip()
        self.result.signup_method = "phone"
        self.result.account_identifier_type = "phone"
        self.result.account_identifier = phone_number
        self.result.bound_email = (bound_email or "").strip()
        self.result.phone_number = phone_number
        self.result.phone_activation_id = str(getattr(activation, "activation_id", "") or "").strip()
        self.result.phone_country_id = str(getattr(activation, "country_id", "") or "").strip()
        self.result.phone_country_label = str(getattr(activation, "country_label", "") or "").strip()
        self.result.email = self.result.bound_email or self._phone_local_email(phone_number)

    def _start_phone_protocol_auth_state(self, phone_number: str = "") -> tuple[str, str]:
        """Start the browser-style phone signup auth state for one phone number."""
        self._phone_protocol_browser_mode = True
        device_hint = self._ensure_phone_protocol_device_id()
        self._prime_phone_signup_browser_context()
        csrf_token = self.get_csrf_token()
        auth_url = self.get_auth_url(
            csrf_token,
            login_hint=(phone_number or "").strip(),
            screen_hint="login_or_signup",
            prompt="login",
            device_id=device_hint,
        )
        device_id = self.auth_oauth_init(auth_url)
        if device_id and not self.result.device_id:
            self.result.device_id = device_id
        # The browser does not submit the phone username through authorize/continue.
        # Sentinel is refreshed later with username_password_create in register_password.
        return auth_url, ""

    def _replace_phone_protocol_activation(
        self,
        hero,
        activation,
        *,
        bound_email: str,
        reason: str,
        attempt: int,
        limit: int,
    ):
        """Cancel the rejected number and acquire a fresh one, mirroring the browser path."""
        try:
            hero.cancel(activation)
        except Exception:
            pass
        new_activation = hero.acquire_number()
        self._populate_phone_identity(new_activation, bound_email)
        self.result.password = self._default_password_from_email(self.result.phone_number or self.result.email)
        self._reset_phone_protocol_browser_session(force_new_device=True)
        logger.warning(
            "手机号协议注册换号重启 %s/%s: %s",
            attempt,
            limit,
            (reason or "phone activation rejected")[:180],
        )
        return new_activation

    def _request_next_phone_sms_protocol(self, hero, activation, reason: str) -> str:
        """Ask HeroSMS and OpenAI for another phone OTP before polling again."""
        try:
            if hasattr(hero, "request_additional_sms"):
                hero.request_additional_sms(activation)
                logger.info("手机号协议注册已向 HeroSMS 请求下一条短信: %s", (reason or "")[:120])
        except Exception as e:
            logger.warning("手机号协议注册 HeroSMS 请求下一条短信失败: %s", e)
        try:
            if not self._phone_otp_resend():
                resend_error = getattr(self, "_last_phone_otp_resend_error", "") or "phone-otp/resend 未成功"
                logger.warning("手机号协议注册 phone-otp/resend 未成功: %s", resend_error[:180])
                return resend_error
        except Exception as e:
            logger.warning("手机号协议注册 phone-otp/resend 异常: %s", e)
            return str(e)
        return ""

    def _wait_for_phone_protocol_code(self, hero, activation, ignored_codes: set[str] | None = None) -> str:
        """Wait for a fresh HeroSMS code with the same retry windows as the browser path."""
        ignored = {str(code).strip() for code in (ignored_codes or set()) if str(code).strip()}
        poll_code = getattr(hero, "poll_code", None)
        if not callable(poll_code):
            code = hero.wait_for_code(activation)
            if code in ignored:
                raise TimeoutError(f"HeroSMS 仍返回已拒绝的旧验证码: {code}")
            return code

        total_windows = max(1, int(getattr(hero, "code_timeout_windows", 1) or 1))
        last_error: Exception | None = None
        for window_index in range(1, total_windows + 1):
            try:
                code = poll_code(
                    activation,
                    timeout=getattr(hero, "code_wait_seconds", None),
                    interval=getattr(hero, "code_poll_interval_seconds", None),
                    max_rounds=getattr(hero, "code_poll_rounds", None),
                    ignored_codes=ignored,
                )
                if str(code).strip() not in ignored:
                    return code
                last_error = TimeoutError(f"HeroSMS 仍返回已拒绝的旧验证码: {code}")
            except TypeError as e:
                if "ignored_codes" not in str(e):
                    raise
                code = poll_code(
                    activation,
                    timeout=getattr(hero, "code_wait_seconds", None),
                    interval=getattr(hero, "code_poll_interval_seconds", None),
                    max_rounds=getattr(hero, "code_poll_rounds", None),
                )
                if str(code).strip() not in ignored:
                    return code
                last_error = TimeoutError(f"HeroSMS 仍返回已拒绝的旧验证码: {code}")
            except TimeoutError as e:
                last_error = e
            if window_index >= total_windows:
                break
            resend_error = self._request_next_phone_sms_protocol(hero, activation, str(last_error or "")[:120])
            if resend_error and self._should_replace_phone_activation(resend_error):
                # A terminal OpenAI resend rejection belongs to the current number,
                # so bubble it as a timeout-like replacement trigger.
                raise TimeoutError(resend_error)
        raise last_error or TimeoutError("等待 HeroSMS 验证码超时")

    def _complete_phone_bound_email_if_needed(self, continue_url: str, mail_provider: MailProvider) -> str:
        """Mirror browser phone signup's add-email and email OTP states."""
        out = self._normalize_continue_url(continue_url or "")
        page_type = ""
        if not (
            self._is_add_email_state(page_type=page_type, continue_url=out)
            or self._is_email_verification_state(page_type=page_type, continue_url=out)
        ):
            return out

        email = (self.result.bound_email or "").strip()
        if not email:
            raise RuntimeError("手机号协议注册进入绑定邮箱页，但未配置 bound_email")

        otp_sent_at = time.time()
        if self._is_add_email_state(page_type=page_type, continue_url=out):
            add_resp = self._add_email_send(email)
            page_type = self._extract_page_type(add_resp)
            out = self._normalize_continue_url(self._extract_continue_url_from_step(add_resp))
            otp_sent_at = time.time()
            if not self._is_email_verification_state(page_type=page_type, continue_url=out):
                return out
        else:
            if not self.kickoff_otp_delivery("protocol_phone_bind_email"):
                self.send_otp("https://auth.openai.com/email-verification")
            otp_sent_at = time.time()

        try:
            otp_timeout = max(30, int(os.getenv("OTP_TIMEOUT", "180")))
        except Exception:
            otp_timeout = 180

        ignored_codes: set[str] = set()
        otp_resp: dict = {}
        for attempt in range(2):
            wait_kwargs = {
                "timeout": otp_timeout,
                "issued_after": otp_sent_at,
            }
            if ignored_codes:
                wait_kwargs["ignored_codes"] = ignored_codes
            try:
                otp_code = mail_provider.wait_for_otp(email, **wait_kwargs)
            except TypeError as e:
                if "ignored_codes" not in str(e):
                    raise
                wait_kwargs.pop("ignored_codes", None)
                otp_code = mail_provider.wait_for_otp(email, **wait_kwargs)
            try:
                otp_resp = self.verify_otp(otp_code)
                break
            except RuntimeError as e:
                if attempt >= 1 or not any(code in str(e) for code in ("401", "409", "wrong_email_otp_code")):
                    raise
                ignored_codes.add(str(otp_code).strip())
                otp_sent_at = time.time()
                if not self.kickoff_otp_delivery("protocol_phone_bind_email_retry"):
                    self.send_otp("https://auth.openai.com/email-verification")
                otp_sent_at = time.time()

        return self._normalize_continue_url(self._extract_continue_url_from_step(otp_resp))

    def _finalize_register_continue_url(self, continue_url: str, mail_provider: Optional[MailProvider] = None) -> None:
        """Collect ChatGPT/Codex credentials after a completed registration state."""
        continue_url = self._complete_registration_required_states(
            continue_url,
            mail_provider=mail_provider,
            stage="注册收尾",
        )
        callback_url = ""
        final_url = ""
        refresh_only_mode = self._env_flag("OAUTH_REFRESH_ONLY", "0")

        if continue_url:
            # Normal registration must finish the ChatGPT callback/session first;
            # Codex RT is now an outer post-registration step.
            if refresh_only_mode and (not self.result.refresh_token) and self._env_flag("OAUTH_CODEX_RT_BEFORE_CALLBACK", "1"):
                self.oauth_codex_rt_exchange(mail_provider=mail_provider)
            pre_exchange = self._env_flag("OAUTH_EXCHANGE_BEFORE_CALLBACK", "0")
            if pre_exchange and self._allow_generic_oauth_token_exchange(refresh_only_mode):
                self.oauth_token_exchange(continue_url, continue_url)
            callback_url, final_url = self._follow_redirect_chain_best_effort(
                continue_url,
                refresh_only_mode=refresh_only_mode,
            )
            if (not callback_url) and final_url and ("/workspace" in final_url):
                normalized = self._normalize_continue_url(final_url)
                if normalized and normalized != final_url:
                    callback_url, final_url = self._follow_redirect_chain_best_effort(
                        normalized,
                        refresh_only_mode=refresh_only_mode,
                    )

        if not refresh_only_mode:
            self._consume_chatgpt_callback_for_session_if_needed(
                callback_url,
                final_url,
                refresh_only_mode=refresh_only_mode,
            )
            self._get_auth_session_best_effort(refresh_only_mode=refresh_only_mode)

        if callback_url or continue_url:
            self.fetch_client_auth_session_dump("pre_oauth_exchange_register")
            if self._allow_generic_oauth_token_exchange(refresh_only_mode):
                self.oauth_token_exchange(callback_url or "", continue_url or "")
            if refresh_only_mode and (not self.result.refresh_token) and self._env_flag("OAUTH_CODEX_RT_EXCHANGE", "1"):
                self.oauth_codex_rt_exchange(mail_provider=mail_provider, force_retry=True)
            if refresh_only_mode and (not self.result.refresh_token) and self._env_flag("OAUTH_SECONDARY_AUTHORIZE_EXCHANGE", "0"):
                self.oauth_secondary_authorize_exchange()
            if not refresh_only_mode:
                self._consume_chatgpt_callback_for_session_if_needed(
                    callback_url,
                    final_url,
                    refresh_only_mode=refresh_only_mode,
                    prefer_token_exchange=False,
                )
                self._get_auth_session_best_effort(refresh_only_mode=refresh_only_mode)

        if refresh_only_mode:
            if not (self.result.refresh_token or self.result.access_token):
                raise RuntimeError("流程完成但未获取 refresh_token/access_token")
        elif not self.result.is_valid():
            raise RuntimeError("注册完成但未获取有效凭证")
        self._commit_add_phone_verification_success_if_needed()

    def run_phone_register(self, mail_provider: MailProvider) -> AuthResult:
        """Execute phone-first ChatGPT registration through protocol requests."""
        from herosms_provider import HeroSmsProvider

        bind_email = bool(getattr(getattr(self.config, "signup", None), "bind_email_after_phone", True))
        hero = HeroSmsProvider(getattr(self.config, "phone_sms", None), http_proxy=getattr(self.config, "proxy", "") or "")
        if getattr(hero, "manual_phone_number", ""):
            raise RuntimeError("当前纯协议手机号注册需要 HeroSMS 自动获取号码；请清空“注册手机号”手动值。")

        activation = None
        activation_closed = False
        try:
            activation = hero.acquire_number()
            bound_email = mail_provider.create_mailbox() if bind_email else ""
            self._populate_phone_identity(activation, bound_email)
            self.result.password = self._default_password_from_email(self.result.phone_number or self.result.email)
            self._enable_phone_protocol_browser_mode()

            if not self.check_proxy():
                logger.warning("网络预检查未通过，继续尝试手机号协议注册链路以获取精确错误...")

            auth_url, _sentinel = self._start_phone_protocol_auth_state(self.result.phone_number)
            phone_replacements = 0
            replacement_limit = max(0, int(getattr(hero, "replacement_limit", 0) or 0))
            used_sms_codes: set[str] = set()
            otp_resp: dict = {}

            while True:
                try:
                    if not self.register_password(self.result.phone_number):
                        reason = getattr(self, "_last_register_password_error", "") or "手机号协议注册密码提交失败"
                        if self._is_phone_password_mismatch_text(reason) and phone_replacements < replacement_limit:
                            phone_replacements += 1
                            activation = self._replace_phone_protocol_activation(
                                hero,
                                activation,
                                bound_email=bound_email,
                                reason=reason,
                                attempt=phone_replacements,
                                limit=replacement_limit,
                            )
                            activation_closed = False
                            used_sms_codes.clear()
                            auth_url, _sentinel = self._start_phone_protocol_auth_state(self.result.phone_number)
                            continue
                        raise RuntimeError(f"手机号协议注册密码提交失败: {reason}")

                    send_resp = self._phone_otp_send()
                    send_page_type = self._extract_page_type(send_resp)
                    send_continue = self._normalize_continue_url(self._extract_continue_url_from_step(send_resp))
                    if (
                        send_page_type not in ("phone_otp_send", "phone_otp_verification", "external_url")
                        and "phone-verification" not in send_continue
                        and "contact-verification" not in send_continue
                    ):
                        raise RuntimeError(
                            "手机号协议注册未进入手机验证码页: "
                            f"page={send_page_type or '(empty)'} continue={send_continue or '(empty)'}"
                        )
                except Exception as e:
                    reason = str(e)
                    if self._should_replace_phone_activation(reason) and phone_replacements < replacement_limit:
                        phone_replacements += 1
                        activation = self._replace_phone_protocol_activation(
                            hero,
                            activation,
                            bound_email=bound_email,
                            reason=reason,
                            attempt=phone_replacements,
                            limit=replacement_limit,
                        )
                        activation_closed = False
                        used_sms_codes.clear()
                        auth_url, _sentinel = self._start_phone_protocol_auth_state(self.result.phone_number)
                        continue
                    raise

                sms_submit_attempt = 0
                restart_with_new_phone = False
                while True:
                    try:
                        phone_code = self._wait_for_phone_protocol_code(hero, activation, ignored_codes=used_sms_codes)
                    except TimeoutError as e:
                        if phone_replacements >= replacement_limit:
                            raise RuntimeError(
                                f"HeroSMS 连续 {phone_replacements} 次换号后仍未收到手机验证码: {e}"
                            ) from e
                        phone_replacements += 1
                        activation = self._replace_phone_protocol_activation(
                            hero,
                            activation,
                            bound_email=bound_email,
                            reason=str(e),
                            attempt=phone_replacements,
                            limit=replacement_limit,
                        )
                        activation_closed = False
                        used_sms_codes.clear()
                        auth_url, _sentinel = self._start_phone_protocol_auth_state(self.result.phone_number)
                        restart_with_new_phone = True
                        break

                    sms_submit_attempt += 1
                    used_sms_codes.add(str(phone_code).strip())
                    try:
                        otp_resp = self._phone_otp_validate(phone_code)
                        hero.finish(activation)
                        activation_closed = True
                        break
                    except RuntimeError as e:
                        reason = str(e)
                        if self._is_retriable_phone_otp_error(reason) and sms_submit_attempt < max(
                            1,
                            int(getattr(hero, "resend_attempts", 1) or 1),
                        ):
                            logger.warning("手机号协议注册手机验证码未通过，尝试请求下一条短信: %s", reason[:180])
                            resend_error = self._request_next_phone_sms_protocol(hero, activation, "phone otp rejected")
                            if resend_error and self._should_replace_phone_activation(resend_error):
                                reason = resend_error
                            else:
                                continue
                        if self._should_replace_phone_activation(reason) and phone_replacements < replacement_limit:
                            phone_replacements += 1
                            activation = self._replace_phone_protocol_activation(
                                hero,
                                activation,
                                bound_email=bound_email,
                                reason=reason,
                                attempt=phone_replacements,
                                limit=replacement_limit,
                            )
                            activation_closed = False
                            used_sms_codes.clear()
                            auth_url, _sentinel = self._start_phone_protocol_auth_state(self.result.phone_number)
                            restart_with_new_phone = True
                            break
                        if self._should_replace_phone_activation(reason):
                            raise RuntimeError(reason)
                        raise

                if restart_with_new_phone:
                    continue
                break

            continue_url = self._normalize_continue_url(self._extract_continue_url_from_step(otp_resp))
            continue_url = self._complete_phone_bound_email_if_needed(continue_url, mail_provider)
            continue_url = self._protocol_complete_about_you_if_needed(
                continue_url,
                stage="手机号协议注册",
            )
            if not continue_url:
                continue_url = self._reauthorize_for_session(auth_url)
            self._finalize_register_continue_url(continue_url, mail_provider=mail_provider)

            logger.info("手机号协议注册流程完成!")
            return self.result
        except Exception:
            if activation is not None and not activation_closed:
                try:
                    hero.cancel(activation)
                except Exception:
                    pass
            raise

    def run_phone_protocol_login(
        self,
        mail_provider: MailProvider,
        phone_number: str,
        password: str = "",
        *,
        bound_email: str = "",
        phone_activation_id: str = "",
        phone_country_id: str = "",
        phone_country_label: str = "",
    ) -> AuthResult:
        """
        Existing phone-created account login through protocol requests.

        The login identity is the phone number plus password. bound_email is
        only used later if OpenAI asks the phone account to bind/verify email.
        """
        phone = str(phone_number or "").strip()
        if not phone:
            raise RuntimeError("run_phone_protocol_login 缺少手机号")

        bound_email = str(bound_email or "").strip()
        self.result.signup_method = "phone"
        self.result.account_identifier_type = "phone"
        self.result.account_identifier = phone
        self.result.phone_number = phone
        self.result.phone_activation_id = str(phone_activation_id or "").strip()
        self.result.phone_country_id = str(phone_country_id or "").strip()
        self.result.phone_country_label = str(phone_country_label or "").strip()
        self.result.bound_email = bound_email
        self.result.email = bound_email or self._phone_local_email(phone)
        login_password = (password or "").strip() or self._default_password_from_email(phone)
        self.result.password = login_password
        self._enable_phone_protocol_browser_mode()

        if not self.check_proxy():
            logger.warning("网络预检查未通过，继续尝试手机号协议登录链路以获取精确错误...")

        if self._env_flag("OAUTH_REFRESH_ONLY", "0"):
            # RT 补跑阶段必须从 Codex authorize 开始；手机号、密码、
            # 绑定邮箱 OTP 都在这条 Codex OAuth 状态链里完成。
            self._ensure_phone_protocol_device_id()
            self._prime_phone_signup_browser_context()
            self.oauth_codex_rt_exchange(mail_provider=mail_provider)
            if not (self.result.refresh_token or self.result.access_token):
                raise RuntimeError("手机号协议 Codex OAuth 完成，但未拿到 refresh_token/access_token")
            logger.info("手机号协议 Codex OAuth 登录流程完成")
            return self.result

        auth_url, _sentinel = self._start_phone_protocol_auth_state(phone)
        if self.result.device_id:
            try:
                self.get_sentinel_token(self.result.device_id)
            except Exception as e:
                logger.warning("手机号协议登录 password 前刷新 sentinel 失败，继续尝试: %s", e)

        login_resp = self.login_password_verify(login_password)
        page_type = (self._extract_page_type(login_resp) or "").lower()
        continue_url = self._normalize_continue_url(self._extract_continue_url_from_step(login_resp))

        if (
            page_type in ("phone_otp_send", "phone_otp_verification")
            or "contact-verification" in continue_url
            or "phone-verification" in continue_url
        ):
            # The password step can trigger a phone OTP challenge; use the
            # original signup activation through card.py's handler.
            try:
                otp_timeout = max(30, int(os.getenv("OPENAI_PHONE_OTP_TIMEOUT", os.getenv("OTP_TIMEOUT", "180"))))
            except Exception:
                otp_timeout = 180
            otp_resp = self._validate_phone_login_otp(timeout=otp_timeout)
            page_type = (self._extract_page_type(otp_resp) or "").lower()
            continue_url = self._normalize_continue_url(self._extract_continue_url_from_step(otp_resp))

        if (
            self._is_add_email_state(page_type=page_type, continue_url=continue_url)
            or self._is_email_verification_state(page_type=page_type, continue_url=continue_url)
        ):
            continue_url = self._complete_phone_bound_email_if_needed(continue_url, mail_provider)

        continue_url = self._protocol_complete_about_you_if_needed(
            self._normalize_continue_url(continue_url),
            stage="手机号协议登录",
        )
        if not continue_url:
            continue_url = self._reauthorize_for_session(auth_url) or ""

        refresh_only_mode = self._env_flag("OAUTH_REFRESH_ONLY", "0")
        callback_url = ""
        if continue_url:
            # In RT-only mode this is the single Codex OAuth attempt; normal
            # callback/session completion still follows the ChatGPT URL.
            if (not self.result.refresh_token) and self._env_flag("OAUTH_CODEX_RT_BEFORE_CALLBACK", "1"):
                self.oauth_codex_rt_exchange(mail_provider=mail_provider)
            pre_exchange = self._env_flag("OAUTH_EXCHANGE_BEFORE_CALLBACK", "0")
            if pre_exchange and self._allow_generic_oauth_token_exchange(refresh_only_mode):
                self.oauth_token_exchange(continue_url, continue_url)
            callback_url, final_url = self._follow_redirect_chain_best_effort(
                continue_url,
                refresh_only_mode=refresh_only_mode,
            )
            if (not callback_url) and final_url and ("/workspace" in final_url):
                normalized = self._normalize_continue_url(final_url)
                if normalized and normalized != final_url:
                    callback_url, final_url = self._follow_redirect_chain_best_effort(
                        normalized,
                        refresh_only_mode=refresh_only_mode,
                    )

        if not refresh_only_mode:
            self._consume_chatgpt_callback_for_session_if_needed(
                callback_url,
                final_url,
                refresh_only_mode=refresh_only_mode,
            )
            self._get_auth_session_best_effort(refresh_only_mode=refresh_only_mode)

        if callback_url or continue_url:
            self.fetch_client_auth_session_dump("pre_oauth_exchange_phone_protocol")
            if self._allow_generic_oauth_token_exchange(refresh_only_mode):
                self.oauth_token_exchange(callback_url or "", continue_url or "")
            if (not self.result.refresh_token) and self._env_flag("OAUTH_CODEX_RT_EXCHANGE", "1"):
                self.oauth_codex_rt_exchange(mail_provider=mail_provider, force_retry=True)
            if (not self.result.refresh_token) and self._env_flag("OAUTH_SECONDARY_AUTHORIZE_EXCHANGE", "0"):
                self.oauth_secondary_authorize_exchange()
            if not refresh_only_mode:
                self._consume_chatgpt_callback_for_session_if_needed(
                    callback_url,
                    final_url,
                    refresh_only_mode=refresh_only_mode,
                    prefer_token_exchange=False,
                )
                self._get_auth_session_best_effort(refresh_only_mode=refresh_only_mode)

        if refresh_only_mode:
            if not (self.result.refresh_token or self.result.access_token):
                raise RuntimeError("手机号协议登录完成，但未拿到 refresh_token/access_token")
        elif not self.result.is_valid():
            raise RuntimeError("手机号协议登录完成，但未拿到有效 session/access token")

        logger.info("手机号协议登录流程完成")
        return self.result

    # ── 完整注册流程 ──
    def run_register(self, mail_provider: MailProvider) -> AuthResult:
        """执行完整注册流程"""
        signup_method = str(getattr(getattr(self.config, "signup", None), "method", "email") or "email").strip().lower()
        if signup_method == "phone":
            return self.run_phone_register(mail_provider)

        # 检查网络
        if not self.check_proxy():
            logger.warning("网络预检查未通过，继续尝试注册链路以获取精确错误...")

        # 创建邮箱
        email = mail_provider.create_mailbox()
        self.result.email = email

        # 登录/注册链路
        csrf_token = self.get_csrf_token()
        auth_url = self.get_auth_url(csrf_token)
        device_id = self.auth_oauth_init(auth_url)
        sentinel = self.get_sentinel_token(device_id)
        is_new = self.signup(email, sentinel)

        if is_new:
            # 新账号：注册密码 → 发 OTP → 验证 → 创建账户
            password_registered = self.register_password(email)
            otp_sent_at = time.time()
            if password_registered:
                if not self.kickoff_otp_delivery("register_password_success"):
                    otp_sent_at = time.time()
                    self.send_otp()
            else:
                # 注册密码失败时优先按“已有账号 OTP”回退，避免卡死在 invalid_auth_step
                logger.warning("注册密码失败，回退到已有账号 OTP 路径")
                self.fetch_client_auth_session_dump("post_register_password_failed_new")
                if not self.kickoff_otp_delivery("register_password_failed_fallback"):
                    self.send_otp()

            try:
                otp_timeout = max(30, int(os.getenv("OTP_TIMEOUT", "180")))
            except Exception:
                otp_timeout = 180
            otp_code = mail_provider.wait_for_otp(
                email,
                timeout=otp_timeout,
                issued_after=otp_sent_at,
            )
            otp_resp = {}
            try:
                otp_resp = self.verify_otp(otp_code)
                self.fetch_client_auth_session_dump("post_verify_otp_new")
            except RuntimeError as e:
                # 偶发 401 错码，补发一次 OTP 并重试
                if "401" in str(e):
                    logger.warning(f"OTP 首次验证失败，补发重试: {e}")
                    otp_sent_at = time.time()
                    if not self.kickoff_otp_delivery("verify_otp_retry_new"):
                        self.send_otp()
                    otp_code = mail_provider.wait_for_otp(
                        email,
                        timeout=otp_timeout,
                        issued_after=otp_sent_at,
                    )
                    otp_resp = self.verify_otp(otp_code)
                    self.fetch_client_auth_session_dump("post_verify_otp_retry_new")
                else:
                    raise
            otp_next = self._normalize_continue_url(self._extract_continue_url_from_step(otp_resp))
            logger.info(
                "注册 OTP 验证完成: page_type=%s next=%s",
                self._extract_page_type(otp_resp) or "(empty)",
                (otp_next or "")[:180] or "(empty)",
            )

            try:
                continue_url = self.create_account()
                logger.info("注册 about-you create_account 完成，next=%s", (continue_url or "")[:180] or "(empty)")
            except Exception as e:
                # about-you 是注册完成的必要步骤；失败时不能 reauthorize 继续保存半成品账号。
                self._raise_registration_about_you_failure(e, stage="新账号注册")
        else:
            # OTP 直达分支：已有账号登录或 passwordless_signup 新注册都会走这里。
            mode = (self._existing_email_verification_mode or "").lower()
            page_type = (self._existing_page_type or "").lower()
            continue_url = ""

            try:
                otp_timeout = max(30, int(os.getenv("OTP_TIMEOUT", "180")))
            except Exception:
                otp_timeout = 180

            if page_type == "login_password":
                logger.info("已有账号进入 login_password 分支，先走密码校验再 OTP")
                login_password = (os.getenv("LOGIN_PASSWORD", "") or "").strip()
                if not login_password:
                    login_password = self._default_password_from_email(email)
                self.result.password = login_password
                login_resp = self.login_password_verify(login_password)
                continue_url = self._normalize_continue_url(
                    (login_resp or {}).get("continue_url", "") if isinstance(login_resp, dict) else ""
                )

                # 部分账号密码校验后仍需 email otp（二次校验）
                if not continue_url or "/email-verification" in continue_url:
                    # password/verify 后推荐使用 resend，而不是 /email-otp/send
                    otp_sent_at = time.time()
                    self.kickoff_otp_delivery("existing_login_password")
                    otp_code = mail_provider.wait_for_otp(
                        email,
                        timeout=otp_timeout,
                        issued_after=otp_sent_at,
                    )
                    otp_resp = self.verify_otp(otp_code)
                    continue_url = self._normalize_continue_url(
                        (otp_resp or {}).get("continue_url", "") if isinstance(otp_resp, dict) else ""
                    )
            else:
                need_send_otp = mode not in ("passwordless_signup", "passwordless_login")
                if need_send_otp:
                    otp_sent_at = time.time()
                    self.send_otp()
                else:
                    # 某些模式在 /authorize/continue 已触发发码，不要重复 /email-otp/send 以免破坏 state
                    # 默认先尝试 /email-otp/resend 获取新码，失败再回看短窗口
                    forced_resend = self._env_flag("OTP_FORCE_RESEND", "1")
                    if forced_resend and self.kickoff_otp_delivery("existing_forced_resend"):
                        otp_sent_at = time.time()
                        logger.info(f"OTP 验证模式={mode}，已主动 resend OTP")
                    else:
                        # 回看短窗口，避免误读上一轮旧验证码
                        otp_sent_at = time.time() - 8
                        logger.info(f"OTP 验证模式={mode}，跳过额外 send_otp，直接等邮件")

                try:
                    otp_code = mail_provider.wait_for_otp(
                        email,
                        timeout=otp_timeout,
                        issued_after=otp_sent_at,
                    )
                except TimeoutError:
                    # 若本轮没等到，优先 resend，再兜底 send_otp
                    logger.warning("未等到已有账号 OTP，先重发后重试等待")
                    otp_sent_at = time.time()
                    if not self.kickoff_otp_delivery("existing_timeout_retry"):
                        self.send_otp()
                    otp_code = mail_provider.wait_for_otp(
                        email,
                        timeout=otp_timeout,
                        issued_after=otp_sent_at,
                    )
                try:
                    otp_resp = self.verify_otp(otp_code)
                    self.fetch_client_auth_session_dump("post_verify_otp_existing")
                except RuntimeError as e:
                    if any(code in str(e) for code in ("401", "409")):
                        logger.warning(f"OTP 首次验证失败，重发重试: {e}")
                        otp_sent_at = time.time()
                        if not self.kickoff_otp_delivery("existing_verify_retry"):
                            self.send_otp()
                        otp_code = mail_provider.wait_for_otp(
                            email,
                            timeout=otp_timeout,
                            issued_after=otp_sent_at,
                        )
                        otp_resp = self.verify_otp(otp_code)
                        self.fetch_client_auth_session_dump("post_verify_otp_retry_existing")
                    else:
                        raise
                continue_url = (otp_resp or {}).get("continue_url", "") if isinstance(otp_resp, dict) else ""
                continue_url = self._normalize_continue_url(continue_url)
                if self._is_add_phone_state(page_type=self._extract_page_type(otp_resp), continue_url=continue_url):
                    continue_url = self._normalize_continue_url(
                        self._handle_add_phone_verification(continue_url=continue_url)
                    )

            # 某些已有账号在 OTP 后会进入 about-you，需要补一次 create_account
            if continue_url and "/about-you" in continue_url:
                try:
                    continue_url = self.create_account()
                    logger.info("注册 OTP 后 about-you create_account 完成，next=%s", (continue_url or "")[:180])
                except Exception as e:
                    # passwordless_signup 也属于注册入口；about-you 失败不能继续保存。
                    self._raise_registration_about_you_failure(e, stage="注册 OTP 后")

            # 若 otp 响应未给可用 continue_url，则回退到 reauthorize
            if not continue_url:
                # auth.openai.com 的 session cookie 已设置，直接拿 code
                continue_url = self._reauthorize_for_session(auth_url)

        if continue_url:
            continue_url = self._complete_registration_required_states(
                continue_url,
                mail_provider=mail_provider,
                stage="注册",
            )
            refresh_only_mode = self._env_flag("OAUTH_REFRESH_ONLY", "0")
            # Normal registration keeps Codex RT out of the callback path; only
            # refresh-only repair/login mode may attempt it before callback.
            if refresh_only_mode and (not self.result.refresh_token) and self._env_flag("OAUTH_CODEX_RT_BEFORE_CALLBACK", "1"):
                self.oauth_codex_rt_exchange(mail_provider=mail_provider)
            # 可选：在 callback 被消费前尝试 token 交换（可能影响后续 callback，默认关闭）
            pre_exchange = self._env_flag("OAUTH_EXCHANGE_BEFORE_CALLBACK", "0")
            if pre_exchange and self._allow_generic_oauth_token_exchange(refresh_only_mode):
                self.oauth_token_exchange(continue_url, continue_url)
            callback_url, final_url = self._follow_redirect_chain_best_effort(
                continue_url,
                refresh_only_mode=refresh_only_mode,
            )
            if (not callback_url) and final_url and ("/workspace" in final_url):
                normalized = self._normalize_continue_url(final_url)
                if normalized and normalized != final_url:
                    callback_url, final_url = self._follow_redirect_chain_best_effort(
                        normalized,
                        refresh_only_mode=refresh_only_mode,
                    )
        else:
            callback_url, final_url = None, None

        refresh_only_mode = self._env_flag("OAUTH_REFRESH_ONLY", "0")
        if not refresh_only_mode:
            # 获取 session
            self._consume_chatgpt_callback_for_session_if_needed(
                callback_url,
                final_url,
                refresh_only_mode=refresh_only_mode,
            )
            self._get_auth_session_best_effort(refresh_only_mode=refresh_only_mode)

        # 可选 token 交换
        if callback_url or continue_url:
            self.fetch_client_auth_session_dump("pre_oauth_exchange_register")
            if self._allow_generic_oauth_token_exchange(refresh_only_mode):
                self.oauth_token_exchange(callback_url or "", continue_url or "")
            if refresh_only_mode and (not self.result.refresh_token) and self._env_flag("OAUTH_CODEX_RT_EXCHANGE", "1"):
                self.oauth_codex_rt_exchange(mail_provider=mail_provider, force_retry=True)
            if refresh_only_mode and (not self.result.refresh_token) and self._env_flag("OAUTH_SECONDARY_AUTHORIZE_EXCHANGE", "0"):
                self.oauth_secondary_authorize_exchange()
            # 按需求：最终 access_token 以 chatgpt.com/api/auth/session 为准
            if not refresh_only_mode:
                self._consume_chatgpt_callback_for_session_if_needed(
                    callback_url,
                    final_url,
                    refresh_only_mode=refresh_only_mode,
                    prefer_token_exchange=False,
                )
                self._get_auth_session_best_effort(refresh_only_mode=refresh_only_mode)

        if refresh_only_mode:
            if not (self.result.refresh_token or self.result.access_token):
                raise RuntimeError("流程完成但未获取 refresh_token/access_token")
        elif not self.result.is_valid():
            raise RuntimeError("注册完成但未获取有效凭证")
        self._commit_add_phone_verification_success_if_needed()

        logger.info("注册流程完成!")
        return self.result

    # ── 纯协议已有账号登录流程（目标：拿 callback/session/refresh） ──
    def run_protocol_login(self, mail_provider: MailProvider, email: str, password: str = "") -> AuthResult:
        """
        纯协议登录（不创建随机邮箱）：
        - 适配 passwordless / login_password 两类已有账号入口
        - 可配合 OAUTH_EXCHANGE_BEFORE_CALLBACK / OAUTH_REFRESH_ONLY 尝试优先拿 refresh_token
        """
        if not (email or "").strip():
            raise RuntimeError("run_protocol_login 缺少邮箱")

        if not self.check_proxy():
            logger.warning("网络预检查未通过，继续尝试登录链路以获取精确错误...")

        email = email.strip()
        self.result.email = email
        login_password = (password or "").strip() or self._default_password_from_email(email)
        self.result.password = login_password

        csrf_token = self.get_csrf_token()
        auth_url = self.get_auth_url(csrf_token)
        device_id = self.auth_oauth_init(auth_url)
        sentinel = self.get_sentinel_token(device_id)

        continue_url = ""
        try:
            otp_timeout = max(30, int(os.getenv("OTP_TIMEOUT", "180")))
        except Exception:
            otp_timeout = 180

        page_type = ""
        mode = ""
        prefer_login_screen_first = str(
            os.getenv("LOCALAUTH_EXISTING_LOGIN_USE_LOGIN_HINT", "1")
        ).lower() in ("1", "true", "yes", "on")

        def _drive_login_email_verification_state(sentinel_token: str, trace_step: str) -> tuple[str, str, str]:
            """Drive the current login auth state to password or email-OTP verification."""
            login_step_inner = self.authorize_continue(
                email=email,
                sentinel_token=sentinel_token,
                screen_hint="login",
                referer="https://auth.openai.com/log-in",
                trace_step=trace_step,
            )
            page_type_inner = (self._extract_page_type(login_step_inner) or "").lower()
            continue_url_inner = self._normalize_continue_url(
                self._extract_continue_url_from_step(login_step_inner)
            )
            page_inner = (login_step_inner.get("page") or {}) if isinstance(login_step_inner, dict) else {}
            payload_inner = (page_inner.get("payload") or {}) if isinstance(page_inner, dict) else {}
            mode_inner = (payload_inner.get("email_verification_mode", "") or "").lower()
            self._existing_page_type = page_type_inner
            self._existing_email_verification_mode = mode_inner
            if page_type_inner == "login_password" or "/log-in/password" in (continue_url_inner or ""):
                logger.info("登录分支: login_password -> password/verify")
                login_resp_inner = self.login_password_verify(login_password)
                page_type_inner = (self._extract_page_type(login_resp_inner) or "").lower()
                continue_url_inner = self._normalize_continue_url(
                    self._extract_continue_url_from_step(login_resp_inner)
                )
            return page_type_inner, continue_url_inner, mode_inner

        def _restart_login_email_verification_state(trace_step: str) -> tuple[str, str, str]:
            """Start a new login auth state after a wrong OTP consumes the old state."""
            nonlocal auth_url
            csrf_token_inner = self.get_csrf_token()
            auth_url = self.get_auth_url(csrf_token_inner)
            device_id_inner = self.auth_oauth_init(auth_url)
            sentinel_inner = self.get_sentinel_token(device_id_inner)
            return _drive_login_email_verification_state(sentinel_inner, trace_step)

        if prefer_login_screen_first:
            try:
                logger.info("已有账号协议登录：优先走 login screen_hint 探测 password/otp 分支")
                page_type, continue_url, mode = _drive_login_email_verification_state(
                    sentinel,
                    "authorize_continue_login_protocol"
                )
                if page_type == "email_otp_verification" or "/email-verification" in (continue_url or ""):
                    logger.info("登录分支: email_otp_verification")
                else:
                    logger.info(
                        "login screen_hint 未直接命中已有账号完成态: page_type=%s continue_url=%s",
                        page_type or "(empty)",
                        (continue_url or "")[:180] or "(empty)",
                    )
            except Exception as e:
                logger.warning(f"login screen_hint 探测失败，回退 signup 探测: {e}")
                continue_url = ""
                page_type = ""
                mode = ""

        if not continue_url and page_type not in ("login_password", "email_otp_verification"):
            is_new = self.signup(email, sentinel)
            if is_new:
                logger.warning("目标邮箱未命中已有账号分支，回退到注册链路")
                self.register_password(email)
                otp_sent_at = time.time()
                self.send_otp()
                otp_code = mail_provider.wait_for_otp(
                    email,
                    timeout=otp_timeout,
                    issued_after=otp_sent_at,
                )
                self.verify_otp(otp_code)
                continue_url = self.create_account()
            else:
                page_type = (self._existing_page_type or "").lower()
                mode = (self._existing_email_verification_mode or "").lower()
        else:
            page_type = (page_type or self._existing_page_type or "").lower()
            mode = (mode or self._existing_email_verification_mode or "").lower()

        refresh_only_mode = self._env_flag("OAUTH_REFRESH_ONLY", "0")
        if not continue_url or "/email-verification" in continue_url:
            # 仍需 OTP：优先 resend 获取新码
            otp_sent_at = time.time()
            resend_ok = self.kickoff_otp_delivery("protocol_need_otp")
            if not resend_ok and mode not in ("passwordless_signup", "passwordless_login"):
                self.send_otp("https://auth.openai.com/email-verification")
                otp_sent_at = time.time()

            # The mailbox can contain the just-used registration OTP; if OpenAI
            # rejects it, force the retry to wait for a different code.
            ignored_codes: set[str] = set()
            otp_code = mail_provider.wait_for_otp(
                email,
                timeout=otp_timeout,
                issued_after=otp_sent_at,
            )
            try:
                otp_resp = self.verify_otp(otp_code)
                self.fetch_client_auth_session_dump("post_verify_otp_protocol")
            except RuntimeError as e:
                if any(code in str(e) for code in ("401", "409")):
                    logger.warning(f"OTP 首次验证失败，重启登录态后重试: {e}")
                    ignored_codes.add(str(otp_code).strip())
                    try:
                        page_type, continue_url, mode = _restart_login_email_verification_state(
                            "authorize_continue_login_protocol_retry"
                        )
                    except Exception as retry_state_error:
                        logger.warning(f"重启已有账号登录态失败，回退原 resend 重试: {retry_state_error}")
                    otp_sent_at = time.time()
                    if not self.kickoff_otp_delivery("protocol_need_otp_restart"):
                        self.send_otp("https://auth.openai.com/email-verification")
                    otp_code = mail_provider.wait_for_otp(
                        email,
                        timeout=otp_timeout,
                        issued_after=otp_sent_at,
                        ignored_codes=ignored_codes,
                    )
                    otp_resp = self.verify_otp(otp_code)
                    self.fetch_client_auth_session_dump("post_verify_otp_retry_protocol")
                else:
                    raise
            continue_url = self._extract_continue_url_from_step(otp_resp)
            continue_url = self._normalize_continue_url(continue_url)
            if self._is_add_phone_state(page_type=self._extract_page_type(otp_resp), continue_url=continue_url):
                # Existing-account recovery must not force Codex RT here: accounts
                # without add-phone cannot finish that Codex chain, while the
                # ChatGPT web callback can still provide session/access tokens.
                handled_continue = self._normalize_continue_url(
                    self._handle_add_phone_verification(continue_url=continue_url)
                )
                if self._is_add_phone_state(page_type="", continue_url=handled_continue):
                    if (
                        refresh_only_mode
                        and (not self.result.refresh_token)
                        and self._env_flag("OAUTH_CODEX_RT_BEFORE_CALLBACK", "1")
                    ):
                        self.oauth_codex_rt_exchange(mail_provider=mail_provider)
                    if self.result.refresh_token or self.result.access_token:
                        continue_url = ""
                    else:
                        raise RuntimeError("协议登录命中 add-phone，纯协议手机号验证未完成，交给浏览器/usms8兜底")
                else:
                    continue_url = handled_continue
            # add-phone 通过后常会进入 about-you；这里必须先补资料，
            # 不能把 about-you URL 直接交给后面的回调/RT 链路。
            continue_url = self._protocol_complete_about_you_if_needed(
                continue_url,
                stage="协议登录 add-phone 后",
            )

        continue_url = self._normalize_continue_url(continue_url)
        # 某些边缘态 OTP 后未返回 callback，回退 reauthorize
        if not continue_url:
            continue_url = self._reauthorize_for_session(auth_url) or ""

        callback_url = ""
        if continue_url:
            continue_url = self._normalize_continue_url(continue_url)
            if (
                refresh_only_mode
                and (not self.result.refresh_token)
                and self._env_flag("OAUTH_CODEX_RT_BEFORE_CALLBACK", "1")
            ):
                self.oauth_codex_rt_exchange(mail_provider=mail_provider)
            pre_exchange = self._env_flag("OAUTH_EXCHANGE_BEFORE_CALLBACK", "0")
            if pre_exchange and self._allow_generic_oauth_token_exchange(refresh_only_mode):
                self.oauth_token_exchange(continue_url, continue_url)
            callback_url, final_url = self._follow_redirect_chain_best_effort(
                continue_url,
                refresh_only_mode=refresh_only_mode,
            )
            if (not callback_url) and final_url and ("/workspace" in final_url):
                normalized = self._normalize_continue_url(final_url)
                if normalized and normalized != final_url:
                    callback_url, final_url = self._follow_redirect_chain_best_effort(
                        normalized,
                        refresh_only_mode=refresh_only_mode,
                    )

        if not refresh_only_mode:
            self._consume_chatgpt_callback_for_session_if_needed(
                callback_url,
                final_url,
                refresh_only_mode=refresh_only_mode,
            )
            self._get_auth_session_best_effort(refresh_only_mode=refresh_only_mode)

        if callback_url or continue_url:
            self.fetch_client_auth_session_dump("pre_oauth_exchange_protocol")
            if self._allow_generic_oauth_token_exchange(refresh_only_mode):
                self.oauth_token_exchange(callback_url or "", continue_url or "")
            if (
                refresh_only_mode
                and (not self.result.refresh_token)
                and self._env_flag("OAUTH_CODEX_RT_EXCHANGE", "1")
            ):
                self.oauth_codex_rt_exchange(mail_provider=mail_provider, force_retry=True)
            if (
                refresh_only_mode
                and (not self.result.refresh_token)
                and self._env_flag("OAUTH_SECONDARY_AUTHORIZE_EXCHANGE", "0")
            ):
                self.oauth_secondary_authorize_exchange()
            if not refresh_only_mode:
                self._consume_chatgpt_callback_for_session_if_needed(
                    callback_url,
                    final_url,
                    refresh_only_mode=refresh_only_mode,
                    prefer_token_exchange=False,
                )
                self._get_auth_session_best_effort(refresh_only_mode=refresh_only_mode)

        if refresh_only_mode:
            if not (self.result.refresh_token or self.result.access_token):
                raise RuntimeError("协议登录完成，但未拿到 refresh_token/access_token")
        elif not self.result.is_valid():
            raise RuntimeError("协议登录完成，但未拿到有效 session/access token")

        logger.info("纯协议登录流程完成")
        return self.result

    # ── 从已有凭证初始化 ──
    def from_existing_credentials(
        self, session_token: str, access_token: str, device_id: str
    ) -> AuthResult:
        """使用已有凭证（跳过注册）"""
        self.result.device_id = device_id or str(uuid.uuid4())
        self.session.cookies.set("oai-did", self.result.device_id, domain=".chatgpt.com")
        detected_email = ""

        # 如果有 session_token, 用它刷新 access_token (旧 access_token 可能已过期)
        if session_token:
            self.session.cookies.set(
                "__Secure-next-auth.session-token",
                session_token,
                domain=".chatgpt.com",
            )
            logger.info("使用 session_token 刷新 access_token...")
            try:
                headers = self._common_headers("https://chatgpt.com/")
                resp = self.session.get(
                    "https://chatgpt.com/api/auth/session",
                    headers=headers,
                    timeout=30,
                )
                session_data = resp.json() if resp is not None else {}
                new_access_token = session_data.get("accessToken", "")
                user_obj = session_data.get("user", {}) if isinstance(session_data, dict) else {}
                if isinstance(user_obj, dict):
                    detected_email = detected_email or (user_obj.get("email", "") or "")
                new_session_token = self.session.cookies.get("__Secure-next-auth.session-token", "")
                if new_access_token:
                    access_token = new_access_token
                    logger.info("access_token 刷新成功")
                else:
                    logger.warning(f"access_token 刷新失败 (status={resp.status_code}), 使用原 token")
                if new_session_token:
                    session_token = new_session_token
            except Exception as e:
                logger.warning(f"刷新 access_token 失败: {e}, 使用原 token")
        elif access_token:
            # 没有 session_token, 尝试通过 access_token 获取
            logger.info("未提供 session_token, 尝试通过 access_token 获取...")
            try:
                headers = self._common_headers("https://chatgpt.com/")
                headers["Authorization"] = f"Bearer {access_token}"
                resp = self.session.get(
                    "https://chatgpt.com/api/auth/session",
                    headers=headers,
                    timeout=30,
                )
                session_data = resp.json() if resp is not None else {}
                user_obj = session_data.get("user", {}) if isinstance(session_data, dict) else {}
                if isinstance(user_obj, dict):
                    detected_email = detected_email or (user_obj.get("email", "") or "")
                session_token = self.session.cookies.get("__Secure-next-auth.session-token", "")
                if session_token:
                    logger.info("通过 access_token 获取 session_token 成功")
                else:
                    logger.warning("未能获取 session_token, 可能需要手动提供")
            except Exception as e:
                logger.warning(f"获取 session_token 失败: {e}")

        self.result.access_token = access_token
        self.result.session_token = session_token
        if session_token:
            self.session.cookies.set(
                "__Secure-next-auth.session-token",
                session_token,
                domain=".chatgpt.com",
            )
        self.result.cookie_header = self._build_chatgpt_cookie_header()

        # 回填 email（skip-register 模式下常用于账单 email）
        if not detected_email and access_token and access_token.count(".") >= 2:
            try:
                payload_b64 = access_token.split(".")[1]
                payload_b64 += "=" * (-len(payload_b64) % 4)
                payload = json.loads(base64.urlsafe_b64decode(payload_b64.encode("utf-8")).decode("utf-8"))
                prof = payload.get("https://api.openai.com/profile", {}) if isinstance(payload, dict) else {}
                if isinstance(prof, dict):
                    detected_email = detected_email or (prof.get("email", "") or "")
            except Exception:
                pass
        self.result.email = detected_email or ""
        logger.info("使用已有凭证初始化完成")
        return self.result
