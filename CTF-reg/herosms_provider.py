"""HeroSMS client used by the isolated Camoufox phone-signup branch."""

import json
import logging
import os
import re
import time
import urllib.parse
from dataclasses import dataclass
from typing import Any

import requests

from http_client import create_http_session


logger = logging.getLogger(__name__)


@dataclass
class PhoneActivation:
    activation_id: str
    phone_number: str
    country_id: int
    country_label: str
    service_code: str = "dr"
    provider: str = "herosms"
    status_action: str = "getStatus"


def _text(value: Any) -> str:
    return "" if value is None else str(value).strip()


def _num(value: Any, default: int = 0) -> int:
    try:
        parsed = int(float(str(value).strip()))
        return parsed if parsed > 0 else default
    except Exception:
        return default


def _price(value: Any):
    if value is None or value == "":
        return None
    try:
        parsed = float(str(value).replace(",", ".").strip())
        return parsed if parsed > 0 else None
    except Exception:
        match = re.search(r"\d+(?:[.,]\d+)?", str(value))
        if not match:
            return None
        return float(match.group(0).replace(",", "."))


class HeroSmsProvider:
    """Small HeroSMS API wrapper for OpenAI phone signup.

    The extension project supports several SMS providers and many reuse modes.
    This Python port intentionally keeps only the HeroSMS path requested by the
    WebUI so the existing email registration flow remains untouched.
    """

    def __init__(self, cfg, *, http_proxy: str = ""):
        self.api_key = _text(getattr(cfg, "api_key", ""))
        self.base_url = _text(getattr(cfg, "base_url", "")) or "https://hero-sms.com/stubs/handler_api.php"
        self.service_code = _text(getattr(cfg, "service_code", "")) or "dr"
        self.service_label = _text(getattr(cfg, "service_label", "")) or "OpenAI"
        self.country_id = _num(getattr(cfg, "country_id", 16), 16)
        self.country_label = _text(getattr(cfg, "country_label", "")) or "United Kingdom"
        self.country_fallback = self._normalize_country_fallback(getattr(cfg, "country_fallback", []))
        self.max_price = _price(getattr(cfg, "max_price", None))
        self.preferred_price = _price(getattr(cfg, "preferred_price", None))
        self.resend_attempts = max(1, _num(getattr(cfg, "resend_attempts", 4), 4))
        self.replacement_limit = max(0, _num(getattr(cfg, "replacement_limit", 3), 3))
        self.code_wait_seconds = max(15, _num(getattr(cfg, "code_wait_seconds", 60), 60))
        self.code_timeout_windows = max(1, _num(getattr(cfg, "code_timeout_windows", 2), 2))
        self.code_poll_interval_seconds = max(1, _num(getattr(cfg, "code_poll_interval_seconds", 5), 5))
        self.code_poll_rounds = max(1, _num(getattr(cfg, "code_poll_rounds", 4), 4))
        self.activation_retry_rounds = max(1, _num(getattr(cfg, "activation_retry_rounds", 3), 3))
        self.activation_retry_delay_ms = max(250, _num(getattr(cfg, "activation_retry_delay_ms", 2000), 2000))
        self.manual_phone_number = _text(getattr(cfg, "manual_phone_number", ""))
        self._http_proxy = _text(http_proxy)
        self._http_backend = (
            _text(getattr(cfg, "http_backend", ""))
            or _text(os.getenv("HERO_SMS_HTTP_BACKEND", ""))
            or "requests"
        ).lower()
        # HeroSMS is a small API endpoint. Standard requests is more stable here;
        # curl_cffi remains available as an explicit or fallback backend.
        self._session = None
        if self._http_backend == "curl":
            self._session = create_http_session(proxy=self._http_proxy or None, impersonate="chrome136")

    @staticmethod
    def _is_curl_tls_failure(exc: Exception) -> bool:
        """Recognize libcurl TLS failures that are unrelated to HeroSMS API state."""
        text = str(exc).lower()
        return "curl: (35)" in text or "tls connect error" in text or "invalid library" in text

    @staticmethod
    def _redact_sensitive_text(value: Any) -> str:
        """Hide HeroSMS credentials before an exception is shown in logs or UI."""
        text = _text(value)
        if not text:
            return ""
        return re.sub(r"(?i)(api_key=)[^&\s)]+", r"\1***", text)

    @classmethod
    def _exception_summary(cls, exc: Exception) -> str:
        """Include the exception chain while keeping URLs safe to display."""
        parts: list[str] = []
        seen: set[int] = set()
        current: BaseException | None = exc
        while current is not None and id(current) not in seen:
            seen.add(id(current))
            text = cls._redact_sensitive_text(str(current))
            parts.append(f"{current.__class__.__name__}: {text}" if text else current.__class__.__name__)
            current = current.__cause__ or current.__context__
        return " | caused by ".join(parts)

    @staticmethod
    def _is_ssl_transport_failure(value: Any) -> bool:
        """Detect transient HeroSMS TLS failures that need a longer cool-down."""
        text = _text(value).lower()
        return "sslerror" in text or "tls connect error" in text or "invalid library" in text

    def _requests_get(self, url: str, *, headers: dict, timeout: int):
        """Use requests for HeroSMS with short retries for transient route drops."""
        last_exc: Exception | None = None
        for attempt in range(1, 4):
            session = requests.Session()
            session.trust_env = False
            if self._http_proxy:
                proxy = self._http_proxy
                if proxy.startswith("socks5://"):
                    proxy = "socks5h://" + proxy[len("socks5://"):]
                session.proxies = {"https": proxy, "http": proxy}
            try:
                return session.get(url, headers=headers, timeout=timeout)
            except Exception as exc:
                last_exc = exc
                try:
                    session.close()
                except Exception:
                    pass
                if attempt >= 3:
                    break
                delay = float(attempt)
                logger.warning(
                    "[herosms] requests 传输失败(第 %s/3 次)，%.1fs 后重试: %s",
                    attempt,
                    delay,
                    self._exception_summary(exc)[:260],
                )
                time.sleep(delay)
        assert last_exc is not None
        raise last_exc

    def _curl_get(self, url: str, *, headers: dict, timeout: int):
        """Lazily create curl_cffi only when requested or when requests fails."""
        if self._session is None:
            self._session = create_http_session(proxy=self._http_proxy or None, impersonate="chrome136")
        return self._session.get(url, headers=headers, timeout=timeout)

    @staticmethod
    def _normalize_country_fallback(value: Any) -> list[dict[str, Any]]:
        source = value if isinstance(value, list) else []
        out: list[dict[str, Any]] = []
        seen = set()
        for item in source:
            if isinstance(item, dict):
                country_id = _num(item.get("id") or item.get("country_id"), 0)
                label = _text(item.get("label") or item.get("country_label"))
            else:
                parts = _text(item).split(":", 1)
                country_id = _num(parts[0], 0)
                label = _text(parts[1]) if len(parts) > 1 else ""
            if country_id <= 0 or country_id in seen:
                continue
            seen.add(country_id)
            out.append({"id": country_id, "label": label or f"Country #{country_id}"})
        return out[:3]

    @staticmethod
    def parse_payload(text: str):
        text = _text(text)
        if not text:
            return ""
        if (text.startswith("{") and text.endswith("}")) or (text.startswith("[") and text.endswith("]")):
            try:
                return json.loads(text)
            except Exception:
                return text
        return text

    @staticmethod
    def describe_payload(payload: Any) -> str:
        if isinstance(payload, str):
            return payload.strip()
        if isinstance(payload, dict):
            if payload.get("title") or payload.get("details"):
                title = _text(payload.get("title"))
                details = _text(payload.get("details"))
                return f"{title}: {details}" if details else title
            if payload.get("status") == "false" and payload.get("msg"):
                return _text(payload.get("msg"))
            return json.dumps(payload, ensure_ascii=False)
        return _text(payload)

    @staticmethod
    def normalize_phone_number(value: Any) -> str:
        """Keep HeroSMS numbers in E.164 form for OpenAI's phone auth state."""
        text = _text(value).replace(" ", "")
        if not text:
            return ""
        if text.startswith("+"):
            return "+" + re.sub(r"\D", "", text)
        digits = re.sub(r"\D", "", text)
        return f"+{digits}" if digits else ""

    @staticmethod
    def parse_activation_payload(payload: Any, *, country_id: int, country_label: str,
                                 service_code: str = "dr") -> PhoneActivation:
        if isinstance(payload, dict):
            activation_id = _text(
                payload.get("activationId")
                or payload.get("activation_id")
                or payload.get("id")
                or payload.get("tzid")
            )
            phone_number = _text(payload.get("phoneNumber") or payload.get("number") or payload.get("phone"))
            status_action = "getStatusV2" if payload.get("sms") is not None or payload.get("activationId") else "getStatus"
            if activation_id and phone_number:
                return PhoneActivation(
                    activation_id=activation_id,
                    phone_number=HeroSmsProvider.normalize_phone_number(phone_number),
                    country_id=country_id,
                    country_label=country_label,
                    service_code=service_code,
                    status_action=status_action,
                )

        text = HeroSmsProvider.describe_payload(payload)
        match = re.match(r"^ACCESS_NUMBER:([^:]+):(.+)$", text, flags=re.I)
        if not match:
            raise RuntimeError(f"HeroSMS 未返回手机号订单: {text or 'empty response'}")
        return PhoneActivation(
            activation_id=_text(match.group(1)),
            phone_number=HeroSmsProvider.normalize_phone_number(match.group(2)),
            country_id=country_id,
            country_label=country_label,
            service_code=service_code,
        )

    @staticmethod
    def extract_code(payload: Any) -> str:
        if isinstance(payload, dict):
            for value in (
                ((payload.get("sms") or {}) if isinstance(payload.get("sms"), dict) else {}).get("code"),
                ((payload.get("call") or {}) if isinstance(payload.get("call"), dict) else {}).get("code"),
                payload.get("code"),
                payload.get("sms_code"),
                payload.get("message"),
            ):
                code = HeroSmsProvider.extract_code(value)
                if code:
                    return code
            return ""
        text = _text(payload)
        status_ok = re.match(r"^STATUS_OK:(.+)$", text, flags=re.I)
        if status_ok:
            text = status_ok.group(1)
        match = re.search(r"(?<!\d)(\d[\s-]?\d[\s-]?\d[\s-]?\d[\s-]?\d[\s-]?\d)(?!\d)", text)
        return re.sub(r"\D", "", match.group(1)) if match else ""

    @staticmethod
    def is_no_numbers(payload: Any) -> bool:
        return bool(re.search(r"\bNO_NUMBERS\b|no\s+numbers", HeroSmsProvider.describe_payload(payload), re.I))

    @staticmethod
    def is_terminal_error(payload: Any) -> bool:
        return bool(re.search(
            r"\bNO_BALANCE\b|\bNOT_ENOUGH_BALANCE\b|\bBAD_KEY\b|\bINVALID_KEY\b|\bBANNED\b|\bWRONG_KEY\b",
            HeroSmsProvider.describe_payload(payload),
            re.I,
        ))

    def _url(self, params: dict[str, Any]) -> str:
        query = {"api_key": self.api_key, **params}
        filtered = {k: v for k, v in query.items() if v not in (None, "")}
        return self.base_url + ("&" if "?" in self.base_url else "?") + urllib.parse.urlencode(filtered)

    def request(self, action: str, **params):
        if not self.api_key:
            raise RuntimeError("HeroSMS API key 未配置")
        url = self._url({"action": action, **params})
        headers = {
            "Accept": "application/json,text/plain,*/*",
            "Accept-Language": "zh-CN,zh;q=0.9,en;q=0.8",
            "User-Agent": (
                "Mozilla/5.0 (Windows NT 10.0; Win64; x64) "
                "AppleWebKit/537.36 (KHTML, like Gecko) "
                "Chrome/136.0.0.0 Safari/537.36"
            ),
        }
        try:
            if self._http_backend == "curl":
                resp = self._curl_get(url, headers=headers, timeout=20)
            else:
                resp = self._requests_get(url, headers=headers, timeout=20)
        except Exception as exc:
            if self._http_backend == "curl":
                if not self._is_curl_tls_failure(exc):
                    raise RuntimeError(f"HeroSMS 请求失败: {self._exception_summary(exc)}") from exc
                logger.warning("[herosms] curl TLS 失败，改用 requests 兜底: %s", self._exception_summary(exc)[:260])
                try:
                    resp = self._requests_get(url, headers=headers, timeout=20)
                except Exception as fallback_exc:
                    raise RuntimeError(
                        "HeroSMS 请求失败: "
                        f"{self._exception_summary(exc)}; "
                        f"requests 兜底也失败: {self._exception_summary(fallback_exc)}"
                    ) from fallback_exc
            else:
                logger.warning("[herosms] requests 连续失败，改用 curl_cffi 兜底: %s", self._exception_summary(exc)[:260])
                try:
                    resp = self._curl_get(url, headers=headers, timeout=20)
                except Exception as fallback_exc:
                    raise RuntimeError(
                        "HeroSMS 请求失败: "
                        f"requests={self._exception_summary(exc)}; "
                        f"curl_cffi 兜底也失败: {self._exception_summary(fallback_exc)}"
                    ) from fallback_exc

        body = getattr(resp, "text", "") or ""
        payload = self.parse_payload(body)
        status = int(getattr(resp, "status_code", 0) or 0)
        if status < 200 or status >= 300:
            message = self.describe_payload(payload) or getattr(resp, "reason", "") or f"HTTP {status}"
            err = RuntimeError(f"HeroSMS HTTP {status}: {message}")
            err.payload = payload  # type: ignore[attr-defined]
            err.status = status  # type: ignore[attr-defined]
            raise err
        return payload

    def country_candidates(self) -> list[dict[str, Any]]:
        primary = {"id": self.country_id, "label": self.country_label}
        seen = {self.country_id}
        candidates = [primary]
        for item in self.country_fallback:
            country_id = _num(item.get("id"), 0)
            if country_id <= 0 or country_id in seen:
                continue
            seen.add(country_id)
            candidates.append({"id": country_id, "label": _text(item.get("label")) or f"Country #{country_id}"})
        return candidates[:3]

    def acquire_number(self, *, blocked_country_ids: set[int] | None = None) -> PhoneActivation:
        blocked = blocked_country_ids or set()
        candidates = [c for c in self.country_candidates() if c["id"] not in blocked] or self.country_candidates()
        last_error = ""
        prices = []
        for value in (self.preferred_price, self.max_price):
            if value is None:
                continue
            if self.max_price is not None and value > self.max_price:
                continue
            if value not in prices:
                prices.append(value)
        if not prices and self.preferred_price is None and self.max_price is None:
            prices.append(None)

        for round_index in range(self.activation_retry_rounds):
            for country in candidates:
                for action in ("getNumber", "getNumberV2"):
                    for max_price in prices:
                        params = {
                            "service": self.service_code,
                            "country": country["id"],
                        }
                        if max_price is not None:
                            params["maxPrice"] = max_price
                            params["fixedPrice"] = "true"
                        try:
                            payload = self.request(action, **params)
                            activation = self.parse_activation_payload(
                                payload,
                                country_id=country["id"],
                                country_label=country["label"],
                                service_code=self.service_code,
                            )
                            if action == "getNumberV2":
                                activation.status_action = "getStatusV2"
                            logger.info(
                                "[herosms] acquired phone %s country=%s action=%s",
                                activation.phone_number,
                                country["label"],
                                action,
                            )
                            return activation
                        except Exception as exc:
                            last_error = str(exc)
                            payload = getattr(exc, "payload", None) or last_error
                            if self.is_terminal_error(payload):
                                raise
                            if not self.is_no_numbers(payload) and "未返回手机号订单" not in last_error:
                                logger.warning("[herosms] acquire failed: %s", last_error[:200])
                            if self._is_ssl_transport_failure(last_error):
                                # TLS failures often persist for a short window in the local route/TUN layer.
                                logger.warning("[herosms] SSL/TLS 传输失败，暂停 60s 后继续尝试")
                                time.sleep(60)
            if round_index + 1 < self.activation_retry_rounds:
                time.sleep(self.activation_retry_delay_ms / 1000.0)
        raise RuntimeError(f"HeroSMS 暂无可用号码: {last_error or 'NO_NUMBERS'}")

    def poll_code(self, activation: PhoneActivation, *, timeout: int | None = None,
                  interval: int | None = None, max_rounds: int | None = None,
                  ignored_codes: set[str] | None = None) -> str:
        """Poll until HeroSMS returns a code that has not already been rejected."""
        deadline = time.time() + (timeout or self.code_wait_seconds)
        poll_interval = interval or self.code_poll_interval_seconds
        rounds = max_rounds or self.code_poll_rounds
        ignored = {str(code).strip() for code in (ignored_codes or set()) if str(code).strip()}
        last = ""
        count = 0
        while time.time() < deadline and count < rounds:
            payload = self.request(activation.status_action or "getStatus", id=activation.activation_id)
            last = self.describe_payload(payload)
            code = self.extract_code(payload)
            if code:
                if code in ignored:
                    last = f"STATUS_OLD_CODE:{code}"
                    count += 1
                    time.sleep(poll_interval)
                    continue
                return code
            if re.match(r"^STATUS_(WAIT_CODE|WAIT_RETRY|WAIT_RESEND)(?::.+)?$", last, flags=re.I):
                count += 1
                time.sleep(poll_interval)
                continue
            if activation.status_action == "getStatusV2" and isinstance(payload, dict):
                count += 1
                time.sleep(poll_interval)
                continue
            if re.match(r"^STATUS_CANCEL$", last, flags=re.I):
                raise RuntimeError("HeroSMS 订单已取消，未收到短信")
            if self.is_terminal_error(payload):
                raise RuntimeError(f"HeroSMS 收码失败: {last}")
            count += 1
            time.sleep(poll_interval)
        raise TimeoutError(f"等待 HeroSMS 验证码超时，最后状态: {last or 'empty'}")

    def wait_for_code(self, activation: PhoneActivation) -> str:
        total_windows = max(1, self.code_timeout_windows)
        last_error: Exception | None = None
        for _ in range(total_windows):
            try:
                return self.poll_code(
                    activation,
                    timeout=self.code_wait_seconds,
                    interval=self.code_poll_interval_seconds,
                    max_rounds=self.code_poll_rounds,
                )
            except TimeoutError as exc:
                last_error = exc
        raise last_error or TimeoutError("等待 HeroSMS 验证码超时")

    def reactivate(self, activation: PhoneActivation) -> PhoneActivation:
        payload = self.request("reactivate", id=activation.activation_id)
        if isinstance(payload, dict):
            activation_id = _text(
                payload.get("activationId")
                or payload.get("activation_id")
                or payload.get("id")
                or payload.get("tzid")
                or activation.activation_id
            )
            phone_number = _text(payload.get("phoneNumber") or payload.get("number") or payload.get("phone")) or activation.phone_number
            if activation_id and phone_number:
                return PhoneActivation(
                    activation_id=activation_id,
                    phone_number=self.normalize_phone_number(phone_number),
                    country_id=activation.country_id,
                    country_label=activation.country_label,
                    service_code=activation.service_code or self.service_code,
                    status_action="getStatusV2" if payload.get("sms") is not None or payload.get("activationId") else activation.status_action,
                )
        return self.parse_activation_payload(
            payload,
            country_id=activation.country_id,
            country_label=activation.country_label,
            service_code=activation.service_code or self.service_code,
        )

    def set_status(self, activation: PhoneActivation, status: int):
        return self.request("setStatus", id=activation.activation_id, status=int(status))

    def request_additional_sms(self, activation: PhoneActivation) -> None:
        self.set_status(activation, 3)

    def finish(self, activation: PhoneActivation) -> None:
        try:
            self.set_status(activation, 6)
        except Exception as exc:
            logger.debug("[herosms] finish ignored: %s", exc)

    def cancel(self, activation: PhoneActivation) -> None:
        try:
            self.set_status(activation, 8)
        except Exception as exc:
            logger.debug("[herosms] cancel ignored: %s", exc)
