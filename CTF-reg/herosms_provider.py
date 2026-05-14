"""HeroSMS client used by the isolated Camoufox phone-signup branch."""

import json
import logging
import re
import time
import urllib.parse
from dataclasses import dataclass
from typing import Any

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
        self._session = create_http_session(proxy=_text(http_proxy) or None, impersonate="chrome136")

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
                    phone_number=phone_number,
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
            phone_number=_text(match.group(2)),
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
            resp = self._session.get(url, headers=headers, timeout=20)
        except Exception as exc:
            raise RuntimeError(f"HeroSMS 请求失败: {exc}") from exc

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
        price_candidates = [
            self.preferred_price,
            self.max_price,
            None,
        ]
        prices = []
        for value in price_candidates:
            if value not in prices:
                prices.append(value)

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
                    phone_number=phone_number,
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
