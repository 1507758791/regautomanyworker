from __future__ import annotations

import importlib.util
import json
import os
import sys
import types
from pathlib import Path

import pytest

import pipeline


def _load_card_module(name: str = "card_phone_rt_test"):
    repo_root = Path(__file__).resolve().parents[2]
    card_dir = repo_root / "CTF-pay"
    reg_dir = repo_root / "CTF-reg"
    for path in (card_dir, reg_dir):
        if str(path) not in sys.path:
            sys.path.insert(0, str(path))
    module_path = card_dir / "card.py"
    spec = importlib.util.spec_from_file_location(name, module_path)
    module = importlib.util.module_from_spec(spec)
    assert spec.loader is not None
    spec.loader.exec_module(module)
    return module


def test_rt_phone_helpers_match_reference_dial_and_e164_logic():
    card = _load_card_module("card_rt_phone_helpers_test")

    assert card._rt_phone_digits("00447423278610") == "447423278610"
    assert card._rt_resolve_dial_code_from_phone_number("447423278610") == "44"
    assert card._rt_resolve_dial_code_from_phone_number("+12461234567") == "1246"
    assert card._rt_national_phone_number("447423278610", "44") == "7423278610"
    assert card._rt_e164_phone_number("7423278610", "44") == "+447423278610"


def test_rt_phone_country_dial_codes_cover_added_herosms_countries():
    card = _load_card_module("card_rt_added_country_test")

    assert card._rt_dial_code_for_country("151", "Chile") == "56"
    assert card._rt_dial_code_for_country("6", "Indonesia") == "62"
    assert card._rt_dial_code_for_country("73", "Brazil") == "55"
    assert card._rt_dial_code_for_country("4", "Philippines") == "63"


def test_submit_rt_phone_uses_provider_dial_code_and_hidden_e164(monkeypatch):
    card = _load_card_module("card_rt_submit_phone_test")
    calls = {"dial": "", "hidden": "", "submitted": 0}

    class FakePhoneInput:
        def __init__(self):
            self.value = ""

        def click(self):
            pass

        def fill(self, value):
            self.value = value

    class FakeButton:
        def is_visible(self):
            return True

        def click(self):
            calls["submitted"] += 1

    class FakePage:
        def query_selector(self, selector):
            if "button" in selector or selector == "#btnNext":
                return FakeButton()
            return None

        def evaluate(self, _script, value=None):
            calls["hidden"] = value

    phone_input = FakePhoneInput()

    def fake_select(_page, _country_label, dial_code, phone_number):
        calls["dial"] = dial_code
        assert phone_number == "447423278610"
        return True

    monkeypatch.setattr(card, "_rt_open_phone_login_entry", lambda _page, timeout_s=0: phone_input)
    monkeypatch.setattr(card, "_rt_phone_input", lambda _page: phone_input)
    monkeypatch.setattr(card, "_rt_try_select_phone_country", fake_select)
    monkeypatch.setattr(card.time, "sleep", lambda _seconds: None)
    monkeypatch.setattr(card.random, "uniform", lambda _a, _b: 0)

    ok = card._submit_rt_phone(
        FakePage(),
        "447423278610",
        country_id="16",
        country_label="United Kingdom",
    )

    assert ok is True
    assert calls["dial"] == "44"
    assert phone_input.value == "7423278610"
    assert calls["hidden"] == "+447423278610"
    assert calls["submitted"] == 1


def test_submit_rt_phone_uses_dom_submission_when_popover_blocks_click(monkeypatch):
    card = _load_card_module("card_rt_submit_phone_dom_test")
    calls = {"submitted": 0, "visible": "", "hidden": ""}

    class FakePhoneInput:
        def click(self):
            raise TimeoutError("React Aria listbox subtree intercepts pointer events")

        def fill(self, _value):
            raise AssertionError("DOM submission should avoid Playwright fill after click interception")

    class FakePage:
        def query_selector(self, _selector):
            return None

        def evaluate(self, script, payload=None):
            if isinstance(payload, dict) and "visibleValue" in payload:
                calls["visible"] = payload["visibleValue"]
                calls["hidden"] = payload["e164Value"]
                calls["submitted"] += 1
                return {"ok": True, "submitted": True}
            return None

    phone_input = FakePhoneInput()
    monkeypatch.setattr(card, "_rt_open_phone_login_entry", lambda _page, timeout_s=0: phone_input)
    monkeypatch.setattr(card, "_rt_phone_input", lambda _page: phone_input)
    monkeypatch.setattr(card, "_rt_try_select_phone_country", lambda *_args: True)
    monkeypatch.setattr(card.time, "sleep", lambda _seconds: None)
    monkeypatch.setattr(card.random, "uniform", lambda _a, _b: 0)

    ok = card._submit_rt_phone(
        FakePage(),
        "447423278610",
        country_id="16",
        country_label="United Kingdom",
    )

    assert ok is True
    assert calls == {"submitted": 1, "visible": "7423278610", "hidden": "+447423278610"}


def test_submit_rt_phone_strips_nanp_country_code_when_country_picker_stays_default(monkeypatch):
    card = _load_card_module("card_rt_submit_phone_nanp_default_test")
    calls = {}

    class FakePhoneInput:
        def click(self):
            pass

        def fill(self, _value):
            pass

    class FakePage:
        def evaluate(self, _script, payload=None):
            calls.update(payload or {})
            return {"ok": True, "submitted": True}

    monkeypatch.setattr(card, "_rt_open_phone_login_entry", lambda _page, timeout_s=0: FakePhoneInput())
    monkeypatch.setattr(card, "_rt_phone_input", lambda _page: FakePhoneInput())
    monkeypatch.setattr(card, "_rt_try_select_phone_country", lambda *_args: False)
    monkeypatch.setattr(card.time, "sleep", lambda _seconds: None)

    ok = card._submit_rt_phone(
        FakePage(),
        "15813448407",
        country_label="Canada",
    )

    assert ok is True
    assert calls["visibleValue"] == "5813448407"
    assert calls["e164Value"] == "+15813448407"


def test_authorize_goto_retries_blank_page_five_failures_before_continuing(monkeypatch):
    card = _load_card_module("card_rt_authorize_blank_retry_test")

    class FakePage:
        url = "about:blank"

        def __init__(self):
            self.goto_calls = 0

        def goto(self, *_args, **_kwargs):
            self.goto_calls += 1
            self.url = "about:blank"
            raise RuntimeError("Page.goto: NS_ERROR_ABORT")

        def inner_text(self, *_args, **_kwargs):
            return ""

        def query_selector(self, _selector):
            return None

    page = FakePage()
    monkeypatch.setattr(card.time, "sleep", lambda _seconds: None)
    monkeypatch.setattr(card, "_safe_screenshot", lambda *_args, **_kwargs: None)

    card._goto_rt_authorize_with_retries(page, "https://auth.openai.com/oauth/authorize?client_id=x")

    assert page.goto_calls == 5


def test_submit_rt_add_email_helper_fills_bound_email(monkeypatch):
    card = _load_card_module("card_rt_add_email_test")
    actions = []

    class FakeInput:
        def is_visible(self):
            return True

        def click(self):
            actions.append("input_click")

        def fill(self, value):
            actions.append(("fill", value))

    class FakeButton:
        def is_visible(self):
            return True

        def click(self):
            actions.append("button_click")

    class FakePage:
        url = "https://auth.openai.com/add-email"

        def wait_for_selector(self, *_args, **_kwargs):
            return None

        def query_selector(self, selector):
            if selector == 'input[type="email"]:visible':
                return FakeInput()
            if selector == 'button[type="submit"]':
                return FakeButton()
            return None

        def inner_text(self, *_args, **_kwargs):
            return "Email required"

    monkeypatch.setattr(card.time, "sleep", lambda _seconds: None)
    monkeypatch.setattr(card.random, "uniform", lambda _a, _b: 0)

    page = FakePage()
    assert card._rt_is_add_email_page(page) is True
    assert card._submit_rt_add_email(page, "bound@example.com", wait_timeout=1000)
    assert actions == ["input_click", ("fill", "bound@example.com"), "button_click"]


def test_submit_rt_add_email_uses_dom_fallback_when_button_detaches(monkeypatch):
    card = _load_card_module("card_rt_add_email_dom_fallback_test")
    calls = {"dom": []}

    class FakeInput:
        def is_visible(self):
            return True

        def click(self):
            pass

        def fill(self, _value):
            pass

    class DetachedButton:
        def is_visible(self):
            return True

        def click(self):
            raise RuntimeError("ElementHandle.click: Element is not attached to the DOM")

    class FakePage:
        url = "https://auth.openai.com/add-email"

        def wait_for_selector(self, *_args, **_kwargs):
            return None

        def query_selector(self, selector):
            if selector == 'input[type="email"]:visible':
                return FakeInput()
            if selector == 'button[type="submit"]':
                return DetachedButton()
            return None

        def evaluate(self, _script, email):
            calls["dom"].append(email)
            return {"ok": True, "clicked": True}

    monkeypatch.setattr(card.time, "sleep", lambda _seconds: None)
    monkeypatch.setattr(card.random, "uniform", lambda _a, _b: 0)

    assert card._submit_rt_add_email(FakePage(), "bound@example.com", wait_timeout=1000)
    assert calls["dom"] == ["bound@example.com"]


def test_rt_add_email_registered_error_is_classified_for_icloud_retry():
    card = _load_card_module("card_rt_add_email_registered_test")

    class FakePage:
        url = "https://auth.openai.com/add-email"

        def inner_text(self, *_args, **_kwargs):
            return "This email is already associated with an existing account."

    assert card._rt_has_add_email_registered_error(FakePage()) is True
    assert pipeline._classify_oauth_failure("      [RT] 绑定邮箱已注册，准备换 iCloud 邮箱") == "icloud_email_registered"


def test_rt_add_email_registered_error_detects_openai_error_code():
    card = _load_card_module("card_rt_add_email_registered_code_test")

    class FakePage:
        url = "https://auth.openai.com/email-verification"

        def inner_text(self, *_args, **_kwargs):
            return "error_code: email_already_in_use"

    assert card._rt_has_add_email_registered_error(FakePage()) is True


def test_rt_email_already_in_use_is_not_generic_auth_retry():
    card = _load_card_module("card_rt_email_in_use_priority_test")

    class FakePage:
        url = "https://auth.openai.com/email-verification"

        def inner_text(self, *_args, **_kwargs):
            return "error_code: email_already_in_use Try again"

    page = FakePage()
    assert card._rt_has_add_email_registered_error(page) is True
    assert card._rt_is_auth_retry_error_page(page) is False


def test_rt_email_verified_page_reopens_authorize(monkeypatch):
    card = _load_card_module("card_rt_email_verified_resume_test")
    calls = []

    class FakePage:
        url = "https://auth.openai.com/email-verification"

        def inner_text(self, *_args, **_kwargs):
            return "Email verified Your email (alias@icloud.com) has already been verified"

    monkeypatch.setattr(card, "_goto_rt_authorize_with_retries", lambda _page, auth_url: calls.append(auth_url))

    page = FakePage()
    assert card._rt_is_email_verified_page(page) is True
    assert card._rt_has_add_email_registered_error(page) is False
    assert card._rt_resume_authorize_after_email_verified(page, "https://auth.openai.com/oauth/authorize?client_id=x") is True
    assert calls == ["https://auth.openai.com/oauth/authorize?client_id=x"]


def test_rt_webui_email_otp_request_timeout_exceeds_icloud_imap_timeout(monkeypatch):
    card = _load_card_module("card_rt_webui_email_timeout_test")
    captured = {}

    class FakeResponse:
        status = 204

        def __enter__(self):
            return self

        def __exit__(self, *_args):
            return False

    def fake_urlopen(_req, timeout=None):
        captured["timeout"] = timeout
        return FakeResponse()

    times = iter([1000.0, 1000.1, 1002.0])
    monkeypatch.setenv("WEBUI_EMAIL_OTP_URL", "http://127.0.0.1:8765/api/run/email-otp/latest?token=t")
    monkeypatch.setattr(card.urllib.request, "urlopen", fake_urlopen)
    monkeypatch.setattr(card.time, "time", lambda: next(times))
    monkeypatch.setattr(card.time, "sleep", lambda _seconds: None)

    assert card._wait_for_webui_email_otp("alias@icloud.com", timeout=1, issued_after=999.0) == ""
    assert captured["timeout"] >= 20


def test_rt_add_email_detection_defers_to_otp_when_code_input_visible():
    card = _load_card_module("card_rt_add_email_otp_test")

    class FakeOtpInput:
        def is_visible(self):
            return True

    class FakePage:
        url = "https://auth.openai.com/add-email"

        def query_selector(self, selector):
            if selector == 'input[autocomplete="one-time-code"]:visible':
                return FakeOtpInput()
            return None

        def inner_text(self, *_args, **_kwargs):
            return "Check your inbox Enter the six-digit code"

    assert card._rt_is_add_email_page(FakePage()) is False


def test_rt_email_otp_dom_submit_dispatches_native_events():
    card = _load_card_module("card_rt_email_otp_dom_test")
    calls = []

    class FakePage:
        def evaluate(self, _script, payload):
            calls.append(payload)
            return {"ok": True, "filled": True, "submitted": True, "mode": "split"}

    assert card._rt_dom_fill_and_submit_otp(FakePage(), "654321") is True
    assert calls == [{"code": "654321"}]


def test_rt_click_otp_submit_uses_visible_button(monkeypatch):
    card = _load_card_module("card_rt_email_otp_click_test")
    calls = {"clicked": 0}

    class FakeButton:
        def is_visible(self):
            return True

        def click(self):
            calls["clicked"] += 1

    class FakePage:
        def query_selector(self, selector):
            if selector == 'button[type="submit"]':
                return FakeButton()
            return None

    monkeypatch.setattr(card.time, "sleep", lambda _seconds: None)

    assert card._rt_click_otp_submit(FakePage(), log_label="测试 OTP 提交") is True
    assert calls["clicked"] == 1


def test_rt_fill_otp_code_prefers_keyboard_typing(monkeypatch):
    card = _load_card_module("card_rt_email_otp_type_test")
    calls = []

    class FakeInput:
        def click(self):
            calls.append("click")

        def fill(self, value):
            calls.append(("fill", value))

        def type(self, value, delay=0):
            calls.append(("type", value, delay))

    class FakePage:
        def query_selector(self, selector):
            if selector == 'input[autocomplete="one-time-code"]:visible':
                return FakeInput()
            return None

    monkeypatch.setattr(card.time, "sleep", lambda _seconds: None)

    assert card._rt_fill_otp_code(FakePage(), "123456") is True
    assert ("type", "123456", 80) in calls


def test_rt_page_signal_reports_auth_retry_without_using_otp_length():
    card = _load_card_module("card_rt_page_signal_test")

    class FakePage:
        url = "https://auth.openai.com/email-verification"

        def evaluate(self, _script):
            return {
                "hasOtpInput": True,
                "hasRetryAction": True,
                "errorText": "Oops, an error occurred!",
                "buttons": ["Try again"],
            }

    signal = card._rt_page_signal(FakePage())

    assert signal["route"] == "email-verification"
    assert signal["hasRetryAction"] is True
    assert "inputValue" not in signal


def test_oauth_failure_classifies_token_exchange_network_before_click_noise():
    log = """
      [RT] consent 点击异常 button:has-text("Continue"): ElementHandle.click: Element is not attached to the DOM
      [RT] 获得 code，POST /oauth/token 换 refresh_token ...
      [RT] /oauth/token 异常: Failed to perform, curl: (35) TLS connect error
    """

    assert pipeline._classify_oauth_failure(log) == "token_exchange_network"


def test_oauth_failure_classifies_rt_browser_network_interrupt_separately():
    log = """
      [RT] 打开 Codex authorize URL ...
      [RT] goto 异常: Page.goto: NS_ERROR_NET_INTERRUPT
      [RT] 未捕获到 callback URL
    """

    assert pipeline._classify_oauth_failure(log) == "rt_browser_network"


def test_oauth_code_exchange_falls_back_to_direct_after_proxy_tls_error(monkeypatch):
    card = _load_card_module("card_rt_token_exchange_fallback_test")
    attempts = []

    class FakeResponse:
        status_code = 200
        text = '{"refresh_token":"rt_ok"}'

        def json(self):
            return {"refresh_token": "rt_ok"}

    class FakeSession:
        def __init__(self, impersonate=None):
            self.impersonate = impersonate
            self.proxies = {}

        def post(self, _url, **_kwargs):
            attempts.append(dict(self.proxies))
            if any(self.proxies.values()):
                raise RuntimeError("curl: (35) TLS connect error")
            return FakeResponse()

    fake_requests = types.ModuleType("curl_cffi.requests")
    fake_requests.Session = FakeSession
    fake_pkg = types.ModuleType("curl_cffi")
    fake_pkg.requests = fake_requests
    monkeypatch.setitem(sys.modules, "curl_cffi", fake_pkg)
    monkeypatch.setitem(sys.modules, "curl_cffi.requests", fake_requests)

    logs = []
    monkeypatch.setattr(card, "_log", logs.append)

    rt = card._exchange_oauth_code_for_refresh_token(
        codex_client_id="client",
        code="code",
        codex_redirect="http://localhost:1455/auth/callback",
        verifier="verifier",
        proxy_url="http://127.0.0.1:18080",
    )

    assert rt == "rt_ok"
    assert attempts == [
        {"http": "http://127.0.0.1:18080", "https": "http://127.0.0.1:18080"},
        {"http": "", "https": ""},
    ]
    assert any("直连重试" in line for line in logs)


def test_fetch_openai_phone_login_otp_passes_ignored_codes(monkeypatch):
    card = _load_card_module("card_rt_phone_otp_test")
    calls = {"ignored": set(), "additional": 0}

    class FakeConfig:
        phone_sms = types.SimpleNamespace(api_key="hero-key")

        @classmethod
        def from_file(cls, _path):
            return cls()

    class FakeActivation:
        def __init__(self, **kwargs):
            self.__dict__.update(kwargs)

    class FakeProvider:
        country_id = 16
        country_label = "United Kingdom"
        service_code = "dr"
        code_timeout_windows = 1
        code_wait_seconds = 60
        code_poll_interval_seconds = 5
        code_poll_rounds = 4

        def __init__(self, *_args, **_kwargs):
            pass

        def request_additional_sms(self, _activation):
            calls["additional"] += 1

        def poll_code(self, _activation, timeout=None, interval=None, max_rounds=None, ignored_codes=None):
            calls["ignored"] = set(ignored_codes or set())
            return "883311"

    fake_config = types.ModuleType("config")
    fake_config.Config = FakeConfig
    fake_herosms = types.ModuleType("herosms_provider")
    fake_herosms.HeroSmsProvider = FakeProvider
    fake_herosms.PhoneActivation = FakeActivation
    monkeypatch.setitem(sys.modules, "config", fake_config)
    monkeypatch.setitem(sys.modules, "herosms_provider", fake_herosms)

    code = card._fetch_openai_phone_login_otp(
        "447423278610",
        "act-1",
        country_id="16",
        country_label="United Kingdom",
        ignored_codes={"335079"},
    )

    assert code == "883311"
    assert calls["additional"] == 1
    assert calls["ignored"] == {"335079"}


def test_fetch_openai_login_otp_passes_ignored_codes_to_outlook(monkeypatch):
    card = _load_card_module("card_rt_outlook_ignored_codes_test")
    seen = {}

    class FakeOutlookConfig:
        @staticmethod
        def is_enabled():
            return True

        @staticmethod
        def load_state():
            return {
                "accounts": [{
                    "email": "person@outlook.com",
                    "client_id": "client-id",
                    "refresh_token": "outlook-refresh",
                }]
            }

    class FakeOutlookProvider:
        def __init__(self, account, http_proxy=""):
            self.account = account

        def wait_for_otp(self, target_email, timeout=0, issued_after=None, ignored_codes=None):
            seen["target_email"] = target_email
            seen["ignored_codes"] = set(ignored_codes or set())
            return "654321"

    fake_outlook = types.ModuleType("outlook_otp_provider")
    fake_outlook.outlook_otp_config = FakeOutlookConfig
    fake_outlook.OutlookOtpProvider = FakeOutlookProvider
    monkeypatch.setitem(sys.modules, "outlook_otp_provider", fake_outlook)
    monkeypatch.delenv("WEBUI_EMAIL_OTP_URL", raising=False)
    monkeypatch.delenv("WEBUI_EMAIL_OTP_SOURCE", raising=False)

    code = card._fetch_openai_login_otp(
        "person@outlook.com",
        timeout=30,
        issued_after=1000.0,
        ignored_codes={"111111"},
    )

    assert code == "654321"
    assert seen["target_email"] == "person@outlook.com"
    assert seen["ignored_codes"] == {"111111"}


def test_rt_email_otp_issue_time_uses_email_submit_time_when_passwordless_page_appears():
    card = _load_card_module("card_rt_email_otp_issue_ts_test")

    issued_at = card._rt_initial_email_otp_issued_after(
        identity_submit_ts=100.0,
        credential_submit_ts=125.0,
        credential_state="missing",
        email_otp_page=True,
    )

    assert issued_at == 100.0


def test_phone_rt_flow_keeps_herosms_and_does_not_touch_usms8(monkeypatch):
    card = _load_card_module("card_rt_phone_flow_no_usms8_test")
    calls = {"phone_submit": [], "hero_otp": []}

    class FakeSubmitButton:
        def is_visible(self):
            return True

        def click(self):
            fake_page.url = "http://localhost:1455/auth/callback?code=phone-code"

    class FakePage:
        url = "https://auth.openai.com/log-in"

        def route(self, *_args, **_kwargs):
            pass

        def unroute(self, *_args, **_kwargs):
            pass

        def query_selector(self, selector):
            if selector == 'button[type="submit"]':
                return FakeSubmitButton()
            return None

        def inner_text(self, *_args, **_kwargs):
            return ""

    fake_page = FakePage()

    class FakeContext:
        pages = [fake_page]

        def __enter__(self):
            return self

        def __exit__(self, *_args):
            return False

        def new_page(self):
            return fake_page

    class FakeCamoufox:
        def __init__(self, **_kwargs):
            pass

        def __enter__(self):
            return FakeContext()

        def __exit__(self, *_args):
            return False

    fake_camoufox_module = types.ModuleType("camoufox.sync_api")
    fake_camoufox_module.Camoufox = FakeCamoufox
    fake_camoufox_pkg = types.ModuleType("camoufox")
    fake_camoufox_pkg.sync_api = fake_camoufox_module
    fake_fingerprints = types.ModuleType("browserforge.fingerprints")
    fake_fingerprints.Screen = lambda **_kwargs: object()
    fake_browserforge = types.ModuleType("browserforge")
    fake_browserforge.fingerprints = fake_fingerprints
    monkeypatch.setitem(sys.modules, "camoufox", fake_camoufox_pkg)
    monkeypatch.setitem(sys.modules, "camoufox.sync_api", fake_camoufox_module)
    monkeypatch.setitem(sys.modules, "browserforge", fake_browserforge)
    monkeypatch.setitem(sys.modules, "browserforge.fingerprints", fake_fingerprints)

    # Phone-registered accounts must stay on the original HeroSMS OTP branch.
    def fake_submit_phone(_page, phone, **kwargs):
        calls["phone_submit"].append((phone, kwargs.get("country_label")))
        fake_page.url = "https://auth.openai.com/phone-verification"
        return True

    def fake_hero_otp(phone, activation_id, **kwargs):
        calls["hero_otp"].append((phone, activation_id, kwargs.get("country_label")))
        return "123456"

    def fail_if_usms8_runs(*_args, **_kwargs):
        raise AssertionError("usms8 should not run for phone RT")

    monkeypatch.setattr(card, "_goto_rt_authorize_with_retries", lambda _page, _auth_url: None)
    monkeypatch.setattr(card, "_submit_rt_phone", fake_submit_phone)
    monkeypatch.setattr(card, "_submit_rt_password", lambda *_args, **_kwargs: "submitted")
    monkeypatch.setattr(card, "_rt_is_phone_verification_page", lambda _page: fake_page.url.endswith("/phone-verification"))
    monkeypatch.setattr(card, "_fetch_openai_phone_login_otp", fake_hero_otp)
    monkeypatch.setattr(card, "_rt_fill_otp_code", lambda _page, _code: True)
    monkeypatch.setattr(card, "_exchange_oauth_code_for_refresh_token", lambda **_kwargs: "rt-phone")
    monkeypatch.setattr(card, "_safe_screenshot", lambda *_args, **_kwargs: None)
    monkeypatch.setattr(card, "_rt_is_auth_retry_error_page", lambda _page: False)
    monkeypatch.setattr(card, "_rt_has_add_email_registered_error", lambda _page: False)
    monkeypatch.setattr(card, "_rt_is_add_email_page", lambda _page: False)
    monkeypatch.setattr(card, "_rt_submit_email_add_phone_with_usms8", fail_if_usms8_runs)
    monkeypatch.setattr(card, "_rt_fetch_usms8_phone_otp", fail_if_usms8_runs)
    monkeypatch.setattr(card, "_exchange_refresh_token_with_protocol_oauth", fail_if_usms8_runs)
    monkeypatch.setattr(card, "Usms8PhoneService", fail_if_usms8_runs)
    monkeypatch.setenv("RT_PHONE_PROTOCOL_OAUTH_FIRST", "0")
    monkeypatch.setattr(card.time, "sleep", lambda _seconds: None)

    rt = card._exchange_refresh_token_with_session(
        email="bound@example.com",
        password="zdl6630441..",
        mail_cfg={},
        account_identifier_type="phone",
        account_identifier="447423278610",
        phone_number="447423278610",
        phone_activation_id="act-1",
        phone_country_id="16",
        phone_country_label="United Kingdom",
    )

    assert rt == "rt-phone"
    assert calls["phone_submit"] == [("447423278610", "United Kingdom")]
    assert calls["hero_otp"] == [("447423278610", "act-1", "United Kingdom")]


def test_email_rt_uses_protocol_oauth_before_browser(monkeypatch):
    card = _load_card_module("card_rt_email_protocol_first_test")
    calls = []

    def fake_protocol(**kwargs):
        calls.append(("protocol", kwargs["email"], kwargs["password"]))
        return "rt-protocol"

    monkeypatch.setattr(card, "_exchange_refresh_token_with_protocol_oauth", fake_protocol)
    monkeypatch.setattr(card, "_rt_should_skip_protocol_oauth_for_outlook_source", lambda _email: False)
    monkeypatch.setitem(sys.modules, "camoufox", None)
    monkeypatch.setitem(sys.modules, "camoufox.sync_api", None)

    rt = card._exchange_refresh_token_with_session(
        email="alias@example.com",
        password="zdl6630441..",
        mail_cfg={"catch_all_domain": "example.com"},
        account_identifier_type="email",
    )

    assert rt == "rt-protocol"
    assert calls == [("protocol", "alias@example.com", "zdl6630441..")]


def test_phone_rt_uses_phone_protocol_oauth_before_browser(monkeypatch):
    card = _load_card_module("card_rt_phone_protocol_first_test")
    calls = []

    def fake_phone_protocol(**kwargs):
        calls.append(("phone_protocol", kwargs["phone_number"], kwargs["password"], kwargs["bound_email"]))
        return "rt-protocol-phone"

    monkeypatch.setattr(card, "_exchange_refresh_token_with_phone_protocol_oauth", fake_phone_protocol)
    monkeypatch.setattr(
        card,
        "_exchange_refresh_token_with_protocol_oauth",
        lambda **_kwargs: (_ for _ in ()).throw(AssertionError("phone RT must not use email protocol OAuth")),
    )
    monkeypatch.setattr(card, "_rt_should_skip_protocol_oauth_for_outlook_source", lambda _email: False)
    monkeypatch.setitem(sys.modules, "camoufox", None)
    monkeypatch.setitem(sys.modules, "camoufox.sync_api", None)

    rt = card._exchange_refresh_token_with_session(
        email="bound@example.com",
        password="zdl6630441..",
        mail_cfg={"catch_all_domain": "example.com"},
        account_identifier_type="phone",
        account_identifier="+55169984366",
        phone_number="+55169984366",
    )

    assert rt == "rt-protocol-phone"
    assert calls == [("phone_protocol", "+55169984366", "zdl6630441..", "bound@example.com")]


def test_rt_email_only_forces_bound_email_login_for_phone_account(monkeypatch):
    card = _load_card_module("card_rt_email_only_phone_account_test")
    calls = []

    def fake_email_protocol(**kwargs):
        calls.append(("email_protocol", kwargs["email"], kwargs["password"]))
        return "rt-email-only"

    monkeypatch.setenv("RT_EMAIL_ONLY_NO_PHONE", "1")
    monkeypatch.setattr(
        card,
        "_exchange_refresh_token_with_phone_protocol_oauth",
        lambda **_kwargs: (_ for _ in ()).throw(AssertionError("no-phone RT must not use phone protocol OAuth")),
    )
    monkeypatch.setattr(card, "_exchange_refresh_token_with_protocol_oauth", fake_email_protocol)
    monkeypatch.setattr(card, "_rt_should_skip_protocol_oauth_for_outlook_source", lambda _email: False)
    monkeypatch.setitem(sys.modules, "camoufox", None)
    monkeypatch.setitem(sys.modules, "camoufox.sync_api", None)

    rt = card._exchange_refresh_token_with_session(
        email="bound@example.com",
        password="zdl6630441..",
        mail_cfg={"catch_all_domain": "example.com"},
        account_identifier_type="phone",
        account_identifier="+55169984366",
        phone_number="+55169984366",
        phone_activation_id="act-1",
    )

    assert rt == "rt-email-only"
    assert calls == [("email_protocol", "bound@example.com", "zdl6630441..")]


def test_phone_protocol_oauth_calls_auth_flow_with_phone_identity(monkeypatch):
    card = _load_card_module("card_rt_phone_protocol_auth_flow_test")
    seen = {}

    class FakeConfig:
        def __init__(self):
            self.mail = types.SimpleNamespace(catch_all_domain="", catch_all_domains=[])
            self.proxy = "socks5://127.0.0.1:18898"

        @classmethod
        def from_file(cls, _path):
            return cls()

    class FakeMailProvider:
        def __init__(self, catch_all_domain="", proxy=""):
            seen["mail_init"] = (catch_all_domain, proxy)
            self._outlook_provider = None
            self.current_email = ""

    class FakeAuthFlow:
        def __init__(self, _cfg):
            self.phone_login_otp_handler = None

        def run_phone_protocol_login(self, mail, phone_number, password="", bound_email="", **kwargs):
            seen["login"] = (phone_number, password, bound_email, kwargs)
            seen["has_phone_otp_handler"] = callable(self.phone_login_otp_handler)
            return types.SimpleNamespace(refresh_token="rt-phone-protocol")

        def run_protocol_login(self, *_args, **_kwargs):
            raise AssertionError("phone protocol path must not call email run_protocol_login")

    fake_config = types.ModuleType("config")
    fake_config.Config = FakeConfig
    fake_mail = types.ModuleType("mail_provider")
    fake_mail.MailProvider = FakeMailProvider
    fake_auth = types.ModuleType("auth_flow")
    fake_auth.AuthFlow = FakeAuthFlow
    monkeypatch.setitem(sys.modules, "config", fake_config)
    monkeypatch.setitem(sys.modules, "mail_provider", fake_mail)
    monkeypatch.setitem(sys.modules, "auth_flow", fake_auth)
    monkeypatch.setattr(card, "_rt_outlook_account_for_protocol_oauth", lambda _email: (None, False, "disabled"))

    rt = card._exchange_refresh_token_with_phone_protocol_oauth(
        phone_number="+55169984366",
        password="zdl6630441..",
        bound_email="bound@example.com",
        mail_cfg={"catch_all_domain": "example.com"},
        phone_activation_id="act-1",
        phone_country_id="73",
        phone_country_label="Brazil",
    )

    assert rt == "rt-phone-protocol"
    assert seen["mail_init"] == ("example.com", "")
    assert seen["has_phone_otp_handler"] is True
    assert seen["login"] == (
        "+55169984366",
        "zdl6630441..",
        "bound@example.com",
        {
            "phone_activation_id": "act-1",
            "phone_country_id": "73",
            "phone_country_label": "Brazil",
        },
    )


def test_email_rt_protocol_oauth_binds_exact_outlook_pool_mailbox(monkeypatch):
    card = _load_card_module("card_rt_outlook_pool_protocol_test")
    seen = {}

    class FakeOutlookConfig:
        @staticmethod
        def is_enabled():
            return True

        @staticmethod
        def load_state():
            return {
                "accounts": [
                    {
                        "email": "person@outlook.com",
                        "status": "used",
                        "client_id": "client-id",
                        "refresh_token": "outlook-refresh",
                    },
                    {
                        "email": "next@outlook.com",
                        "status": "available",
                        "client_id": "next-client-id",
                        "refresh_token": "next-refresh",
                    },
                ]
            }

    class FakeOutlookProvider:
        def __init__(self, account, http_proxy=""):
            seen["outlook_account"] = account
            seen["outlook_proxy"] = http_proxy
            self.account = account

    fake_outlook = types.ModuleType("outlook_otp_provider")
    fake_outlook.outlook_otp_config = FakeOutlookConfig
    fake_outlook.OutlookOtpProvider = FakeOutlookProvider
    monkeypatch.setitem(sys.modules, "outlook_otp_provider", fake_outlook)

    class FakeConfig:
        def __init__(self):
            self.mail = types.SimpleNamespace(catch_all_domain="", catch_all_domains=[])
            self.proxy = "socks5://127.0.0.1:18898"

        @classmethod
        def from_file(cls, _path):
            return cls()

    class FakeMailProvider:
        def __init__(self, catch_all_domain="", proxy=""):
            seen["mail_init"] = (catch_all_domain, proxy)
            self._outlook_provider = None
            self.current_email = ""

    class FakeAuthFlow:
        def __init__(self, cfg):
            seen["auth_proxy"] = cfg.proxy

        def run_protocol_login(self, mail, email, password=""):
            import os

            seen["login"] = (email, password)
            seen["env"] = {
                "OAUTH_REFRESH_ONLY": os.environ.get("OAUTH_REFRESH_ONLY"),
                "OAUTH_CODEX_RT_BEFORE_CALLBACK": os.environ.get("OAUTH_CODEX_RT_BEFORE_CALLBACK"),
                "OAUTH_CODEX_RT_EXCHANGE": os.environ.get("OAUTH_CODEX_RT_EXCHANGE"),
                "OAUTH_CODEX_RT_SINGLE_ATTEMPT": os.environ.get("OAUTH_CODEX_RT_SINGLE_ATTEMPT"),
                "OAUTH_CODEX_PROMPT": os.environ.get("OAUTH_CODEX_PROMPT"),
                "SKIP_OAUTH_TOKEN_EXCHANGE": os.environ.get("SKIP_OAUTH_TOKEN_EXCHANGE"),
                "OAUTH_ALLOW_GENERIC_TOKEN_EXCHANGE": os.environ.get("OAUTH_ALLOW_GENERIC_TOKEN_EXCHANGE"),
                "OAUTH_ALLOW_GENERIC_TOKEN_BRUTE_FORCE": os.environ.get("OAUTH_ALLOW_GENERIC_TOKEN_BRUTE_FORCE"),
            }
            provider = getattr(mail, "_outlook_provider", None)
            assert provider is not None
            assert provider.account["email"] == "person@outlook.com"
            return types.SimpleNamespace(refresh_token="rt-protocol")

    fake_config = types.ModuleType("config")
    fake_config.Config = FakeConfig
    fake_mail = types.ModuleType("mail_provider")
    fake_mail.MailProvider = FakeMailProvider
    fake_auth = types.ModuleType("auth_flow")
    fake_auth.AuthFlow = FakeAuthFlow
    monkeypatch.setitem(sys.modules, "config", fake_config)
    monkeypatch.setitem(sys.modules, "mail_provider", fake_mail)
    monkeypatch.setitem(sys.modules, "auth_flow", fake_auth)

    rt = card._exchange_refresh_token_with_protocol_oauth(
        email="person@outlook.com",
        password="zdl6630441..",
        mail_cfg={"catch_all_domain": "example.com"},
        proxy_url="http://127.0.0.1:7801",
    )

    assert rt == "rt-protocol"
    assert seen["outlook_account"]["email"] == "person@outlook.com"
    assert seen["auth_proxy"] == ""
    assert seen["outlook_proxy"] == ""
    assert seen["mail_init"] == ("example.com", "")
    assert seen["login"] == ("person@outlook.com", "zdl6630441..")
    assert seen["env"] == {
        "OAUTH_REFRESH_ONLY": "1",
        "OAUTH_CODEX_RT_BEFORE_CALLBACK": "1",
        "OAUTH_CODEX_RT_EXCHANGE": "0",
        "OAUTH_CODEX_RT_SINGLE_ATTEMPT": "1",
        "OAUTH_CODEX_PROMPT": "",
        "SKIP_OAUTH_TOKEN_EXCHANGE": "1",
        "OAUTH_ALLOW_GENERIC_TOKEN_EXCHANGE": "0",
        "OAUTH_ALLOW_GENERIC_TOKEN_BRUTE_FORCE": "0",
    }


def test_protocol_oauth_icloud_target_ignores_outlook_pool_when_icloud_source_forced(monkeypatch):
    card = _load_card_module("card_rt_icloud_protocol_source_test")
    seen = {}

    class FakeOutlookConfig:
        @staticmethod
        def is_enabled():
            return True

        @staticmethod
        def load_state():
            return {"accounts": [{"email": "other@outlook.com", "client_id": "c", "refresh_token": "r"}]}

    fake_outlook = types.ModuleType("outlook_otp_provider")
    fake_outlook.outlook_otp_config = FakeOutlookConfig
    fake_outlook.OutlookOtpProvider = object
    monkeypatch.setitem(sys.modules, "outlook_otp_provider", fake_outlook)
    monkeypatch.setenv("WEBUI_EMAIL_OTP_SOURCE", "icloud")

    class FakeConfig:
        def __init__(self):
            self.mail = types.SimpleNamespace(catch_all_domain="", catch_all_domains=[])
            self.proxy = ""

        @classmethod
        def from_file(cls, _path):
            return cls()

    class FakeMailProvider:
        def __init__(self, catch_all_domain="", proxy=""):
            self._outlook_provider = None
            seen["mail_init"] = (catch_all_domain, proxy)

    class FakeAuthFlow:
        def __init__(self, _cfg):
            pass

        def run_protocol_login(self, mail, email, password=""):
            seen["login"] = (email, password)
            seen["outlook_provider"] = getattr(mail, "_outlook_provider", None)
            return types.SimpleNamespace(refresh_token="rt-icloud")

    fake_config = types.ModuleType("config")
    fake_config.Config = FakeConfig
    fake_mail = types.ModuleType("mail_provider")
    fake_mail.MailProvider = FakeMailProvider
    fake_auth = types.ModuleType("auth_flow")
    fake_auth.AuthFlow = FakeAuthFlow
    monkeypatch.setitem(sys.modules, "config", fake_config)
    monkeypatch.setitem(sys.modules, "mail_provider", fake_mail)
    monkeypatch.setitem(sys.modules, "auth_flow", fake_auth)

    rt = card._exchange_refresh_token_with_protocol_oauth(
        email="alias@icloud.com",
        password="zdl6630441..",
        mail_cfg={},
    )

    assert rt == "rt-icloud"
    assert seen["login"] == ("alias@icloud.com", "zdl6630441..")
    assert seen["outlook_provider"] is None


def test_protocol_oauth_retries_signup_probe_after_identity_provider_mismatch(monkeypatch):
    card = _load_card_module("card_rt_about_you_signup_repair_test")
    calls = []
    monkeypatch.setenv("WEBUI_EMAIL_OTP_SOURCE", "icloud")

    class FakeConfig:
        def __init__(self):
            self.mail = types.SimpleNamespace(catch_all_domain="", catch_all_domains=[])
            self.proxy = ""

        @classmethod
        def from_file(cls, _path):
            return cls()

    class FakeMailProvider:
        def __init__(self, catch_all_domain="", proxy=""):
            self._outlook_provider = None
            self.current_email = ""

    class FakeAuthFlow:
        def __init__(self, _cfg):
            pass

        def run_protocol_login(self, mail, email, password=""):
            # The retry must switch away from login screen_hint so OpenAI can
            # finish a passwordless_signup about-you state before Codex OAuth.
            calls.append((email, password, os.environ.get("LOCALAUTH_EXISTING_LOGIN_USE_LOGIN_HINT")))
            if len(calls) == 1:
                raise RuntimeError("about-you 创建账户被拒绝: identity_provider_mismatch，停止当前邮箱")
            return types.SimpleNamespace(refresh_token="rt-after-signup-repair")

    fake_config = types.ModuleType("config")
    fake_config.Config = FakeConfig
    fake_mail = types.ModuleType("mail_provider")
    fake_mail.MailProvider = FakeMailProvider
    fake_auth = types.ModuleType("auth_flow")
    fake_auth.AuthFlow = FakeAuthFlow
    monkeypatch.setitem(sys.modules, "config", fake_config)
    monkeypatch.setitem(sys.modules, "mail_provider", fake_mail)
    monkeypatch.setitem(sys.modules, "auth_flow", fake_auth)

    rt = card._exchange_refresh_token_with_protocol_oauth(
        email="alias@icloud.com",
        password="zdl6630441..",
        mail_cfg={},
    )

    assert rt == "rt-after-signup-repair"
    assert calls == [
        ("alias@icloud.com", "zdl6630441..", None),
        ("alias@icloud.com", "zdl6630441..", "0"),
    ]


def test_email_rt_session_uses_protocol_for_matching_outlook_pool_mailbox(monkeypatch):
    card = _load_card_module("card_rt_outlook_pool_session_protocol_test")
    calls = []

    class FakeOutlookConfig:
        @staticmethod
        def is_enabled():
            return True

        @staticmethod
        def load_state():
            return {
                "accounts": [{
                    "email": "person@outlook.com",
                    "status": "used",
                    "client_id": "client-id",
                    "refresh_token": "outlook-refresh",
                }]
            }

    fake_outlook = types.ModuleType("outlook_otp_provider")
    fake_outlook.outlook_otp_config = FakeOutlookConfig
    fake_outlook.OutlookOtpProvider = object
    monkeypatch.setitem(sys.modules, "outlook_otp_provider", fake_outlook)

    def fake_protocol(**kwargs):
        calls.append((kwargs["email"], kwargs["password"]))
        return "rt-protocol"

    monkeypatch.setattr(card, "_exchange_refresh_token_with_protocol_oauth", fake_protocol)
    monkeypatch.setitem(sys.modules, "camoufox", None)
    monkeypatch.setitem(sys.modules, "camoufox.sync_api", None)

    rt = card._exchange_refresh_token_with_session(
        email="person@outlook.com",
        password="zdl6630441..",
        mail_cfg={},
        account_identifier_type="email",
    )

    assert rt == "rt-protocol"
    assert calls == [("person@outlook.com", "zdl6630441..")]


def test_protocol_usms8_add_phone_handler_submits_phone_and_validates_code(monkeypatch, tmp_path):
    card = _load_card_module("card_rt_protocol_usms8_add_phone_test")
    calls = []
    monkeypatch.setenv("WEBUI_DATA_DIR", str(tmp_path))
    card._rt_reset_email_usms8_reuse_state()

    class FakeService:
        enabled = True
        cate_id = "3"

        def __init__(self, **_kwargs):
            calls.append(("service",))

        def acquire_phone(self, exclude_prefixes=None):
            calls.append(("acquire", set(exclude_prefixes or set())))
            return card.Usms8PhoneEntry(
                phone="15813448407",
                api_url="https://api.sms8.net/api/record?token=protocol",
                country_label="Canada",
            )

        def wait_for_code(self, entry, **_kwargs):
            calls.append(("wait", entry.phone))
            return "654321"

        def prefix_hint(self, phone):
            return str(phone)[:7]

    class FakeFlow:
        def __init__(self):
            self.sent_phones = []
            self.validated_codes = []

        def _add_phone_send(self, phone):
            self.sent_phones.append(phone)
            return {
                "page": {"type": "phone_otp_verification"},
                "continue_url": "https://auth.openai.com/phone-verification",
            }

        def _phone_otp_validate(self, code):
            self.validated_codes.append(code)
            return {
                "continue_url": "https://auth.openai.com/sign-in-with-chatgpt/codex/consent",
            }

        def _extract_page_type(self, payload):
            return (payload.get("page") or {}).get("type", "")

        def _extract_continue_url_from_step(self, payload):
            return payload.get("continue_url", "")

        def _normalize_continue_url(self, url):
            return url

    monkeypatch.setattr(card, "Usms8PhoneService", FakeService)
    flow = FakeFlow()
    card._install_protocol_usms8_add_phone_handler(flow)

    next_url = flow.add_phone_verification_handler(
        flow,
        continue_url="https://auth.openai.com/add-phone",
    )

    assert next_url == "https://auth.openai.com/sign-in-with-chatgpt/codex/consent"
    assert flow.sent_phones == ["+15813448407"]
    assert flow.validated_codes == ["654321"]
    assert calls == [("service",), ("acquire", set()), ("wait", "15813448407")]


def test_external_rt_protocol_does_not_install_usms8_add_phone_handler(monkeypatch, tmp_path):
    card = _load_card_module("card_rt_external_protocol_add_phone_skip_test")
    monkeypatch.setenv("WEBUI_DATA_DIR", str(tmp_path))
    monkeypatch.setenv("WEBUI_EXTERNAL_RT_SKIP_ADD_PHONE", "1")
    monkeypatch.setenv("USMS8_RT_ADD_PHONE_ENABLED", "1")

    flow = types.SimpleNamespace()

    card._install_protocol_usms8_add_phone_handler(flow)

    assert not hasattr(flow, "add_phone_verification_handler")


def test_rt_email_only_protocol_does_not_install_any_add_phone_handler(monkeypatch, tmp_path):
    card = _load_card_module("card_rt_email_only_protocol_add_phone_skip_test")
    from webui.backend.db import get_db
    from webui.backend import manual_phone_otp

    monkeypatch.setenv("WEBUI_DATA_DIR", str(tmp_path))
    monkeypatch.setenv("RT_EMAIL_ONLY_NO_PHONE", "1")
    monkeypatch.setenv("USMS8_RT_ADD_PHONE_ENABLED", "1")
    get_db().set_runtime_json(manual_phone_otp.RUNTIME_KEY, {
        "entries": [
            {
                "phone": "3522567485",
                "sms_url": "http://sms.example/manual",
                "country_code": "1",
                "country_label": "United States",
                "success_count": 0,
                "unusable": False,
                "seen_codes": [],
            }
        ],
        "active_index": 0,
    })

    flow = types.SimpleNamespace()

    card._install_protocol_usms8_add_phone_handler(flow)

    assert not hasattr(flow, "add_phone_verification_handler")


def test_rt_email_only_browser_add_phone_fails_without_sms(monkeypatch):
    card = _load_card_module("card_rt_email_only_browser_add_phone_skip_test")
    monkeypatch.setenv("RT_EMAIL_ONLY_NO_PHONE", "1")
    monkeypatch.setattr(
        card,
        "_rt_submit_email_add_phone_with_manual_pool",
        lambda *_args, **_kwargs: (_ for _ in ()).throw(AssertionError("manual phone pool should not run")),
    )
    monkeypatch.setattr(
        card,
        "_rt_submit_email_add_phone_with_usms8",
        lambda *_args, **_kwargs: (_ for _ in ()).throw(AssertionError("usms8 should not run")),
    )

    class FakePage:
        _addphone_dumped = True
        url = "https://auth.openai.com/add-phone"

        def query_selector(self, _selector):
            raise AssertionError("no-phone add-phone should not look for skip or SMS controls")

    outcome = card._rt_handle_add_phone_page(
        FakePage(),
        auth_url="https://auth.openai.com/oauth/authorize",
        code_captured={},
        login_identifier_type="email",
        email_add_phone_state={"entry": {"phone": "3522567485"}, "phone_provider": "manual"},
    )

    assert outcome == "failed"


def test_external_rt_protocol_uses_manual_phone_pool_despite_add_phone_skip(monkeypatch, tmp_path):
    card = _load_card_module("card_rt_external_manual_phone_skip_override_test")
    from webui.backend.db import get_db
    from webui.backend import manual_phone_otp

    monkeypatch.setenv("WEBUI_DATA_DIR", str(tmp_path))
    monkeypatch.setenv("WEBUI_EXTERNAL_RT_SKIP_ADD_PHONE", "1")
    monkeypatch.setenv("USMS8_RT_ADD_PHONE_ENABLED", "0")
    get_db().set_runtime_json(manual_phone_otp.RUNTIME_KEY, {
        "entries": [
            {
                "phone": "3522567485",
                "sms_url": "http://sms.example/external-manual",
                "country_code": "1",
                "country_label": "United States",
                "success_count": 0,
                "unusable": False,
                "seen_codes": [],
            }
        ],
        "active_index": 0,
    })

    class FakeResponse:
        text = "code 456789"

        def json(self):
            return {"message": "code 456789"}

    class FakeSession:
        def get(self, url, **_kwargs):
            assert url == "http://sms.example/external-manual"
            return FakeResponse()

    class FakeFlow:
        def __init__(self):
            self.sent_phones = []

        def _add_phone_send(self, phone):
            self.sent_phones.append(phone)
            return {"page": {"type": "phone_otp_verification"}, "continue_url": "https://auth.openai.com/phone-verification"}

        def _phone_otp_validate(self, code):
            assert code == "456789"
            return {"continue_url": "https://auth.openai.com/consent"}

        def _extract_page_type(self, payload):
            return (payload.get("page") or {}).get("type", "")

        def _extract_continue_url_from_step(self, payload):
            return payload.get("continue_url", "")

        def _normalize_continue_url(self, url):
            return url

    monkeypatch.setattr(card.requests, "Session", lambda: FakeSession())
    monkeypatch.setattr(card, "Usms8PhoneService", lambda **_kwargs: (_ for _ in ()).throw(AssertionError("usms8 should not run")))
    flow = FakeFlow()
    card._install_protocol_usms8_add_phone_handler(flow)

    next_url = flow.add_phone_verification_handler(flow, continue_url="https://auth.openai.com/add-phone")

    assert next_url == "https://auth.openai.com/consent"
    assert flow.sent_phones == ["+13522567485"]


def test_protocol_manual_phone_add_phone_uses_db_pool_before_usms8(monkeypatch, tmp_path):
    card = _load_card_module("card_rt_protocol_manual_phone_first_test")
    from webui.backend.db import get_db
    from webui.backend import manual_phone_otp

    monkeypatch.setenv("WEBUI_DATA_DIR", str(tmp_path))
    monkeypatch.setenv("USMS8_RT_ADD_PHONE_ENABLED", "0")
    get_db().set_runtime_json(manual_phone_otp.RUNTIME_KEY, {
        "entries": [
            {
                "phone": "3522567485",
                "sms_url": "http://sms.example/manual-a",
                "country_code": "1",
                "country_label": "United States",
                "success_count": 0,
                "unusable": False,
                "seen_codes": [],
            }
        ],
        "active_index": 0,
    })

    class FakeResponse:
        text = '{"data":"Your OpenAI verification code is 456789"}'

        def json(self):
            return {"data": "Your OpenAI verification code is 456789"}

    class FakeSession:
        def get(self, url, **_kwargs):
            assert url == "http://sms.example/manual-a"
            return FakeResponse()

    class FakeFlow:
        def __init__(self):
            self.sent_phones = []
            self.validated_codes = []

        def _add_phone_send(self, phone):
            self.sent_phones.append(phone)
            return {"page": {"type": "phone_otp_verification"}, "continue_url": "https://auth.openai.com/phone-verification"}

        def _phone_otp_validate(self, code):
            self.validated_codes.append(code)
            return {"continue_url": "https://auth.openai.com/sign-in-with-chatgpt/codex/consent"}

        def _extract_page_type(self, payload):
            return (payload.get("page") or {}).get("type", "")

        def _extract_continue_url_from_step(self, payload):
            return payload.get("continue_url", "")

        def _normalize_continue_url(self, url):
            return url

    monkeypatch.setattr(card.requests, "Session", lambda: FakeSession())
    monkeypatch.setattr(card, "Usms8PhoneService", lambda **_kwargs: (_ for _ in ()).throw(AssertionError("usms8 should not run")))
    flow = FakeFlow()
    card._install_protocol_usms8_add_phone_handler(flow)

    next_url = flow.add_phone_verification_handler(flow, continue_url="https://auth.openai.com/add-phone")

    state = get_db().get_runtime_json(manual_phone_otp.RUNTIME_KEY, {})
    assert next_url == "https://auth.openai.com/sign-in-with-chatgpt/codex/consent"
    assert flow.sent_phones == ["+13522567485"]
    assert flow.validated_codes == ["456789"]
    assert state["entries"][0]["success_count"] == 0
    assert hasattr(flow, "add_phone_verification_success_handler")

    flow.add_phone_verification_success_handler(flow)
    state = get_db().get_runtime_json(manual_phone_otp.RUNTIME_KEY, {})
    assert state["entries"][0]["success_count"] == 1


def test_protocol_manual_phone_otp_timeout_discards_number_and_tries_next(monkeypatch, tmp_path):
    card = _load_card_module("card_rt_protocol_manual_phone_timeout_next_test")
    from webui.backend.db import get_db
    from webui.backend import manual_phone_otp

    monkeypatch.setenv("WEBUI_DATA_DIR", str(tmp_path))
    get_db().set_runtime_json(manual_phone_otp.RUNTIME_KEY, {
        "entries": [
            {
                "phone": "4432265980",
                "sms_url": "http://sms.example/timeout",
                "country_code": "1",
                "country_label": "United States",
                "success_count": 0,
                "unusable": False,
                "seen_codes": [],
            },
            {
                "phone": "5174027770",
                "sms_url": "http://sms.example/ok",
                "country_code": "1",
                "country_label": "United States",
                "success_count": 0,
                "unusable": False,
                "seen_codes": [],
            },
        ],
        "active_index": 0,
    })

    class FakeFlow:
        def __init__(self):
            self.sent_phones = []
            self.validated_codes = []

        def _add_phone_send(self, phone):
            self.sent_phones.append(phone)
            return {"page": {"type": "phone_otp_verification"}, "continue_url": "https://auth.openai.com/phone-verification"}

        def _phone_otp_validate(self, code):
            self.validated_codes.append(code)
            return {"continue_url": "https://auth.openai.com/sign-in-with-chatgpt/codex/consent"}

        def _extract_page_type(self, payload):
            return (payload.get("page") or {}).get("type", "")

        def _extract_continue_url_from_step(self, payload):
            return payload.get("continue_url", "")

        def _normalize_continue_url(self, url):
            return url

    codes = iter(["", "654321"])
    monkeypatch.setattr(card, "_rt_fetch_manual_phone_otp", lambda _state: next(codes))
    monkeypatch.setattr(card, "Usms8PhoneService", lambda **_kwargs: (_ for _ in ()).throw(AssertionError("usms8 should not run")))
    flow = FakeFlow()
    card._install_protocol_usms8_add_phone_handler(flow)

    next_url = flow.add_phone_verification_handler(flow, continue_url="https://auth.openai.com/add-phone")

    state = get_db().get_runtime_json(manual_phone_otp.RUNTIME_KEY, {})
    assert next_url == "https://auth.openai.com/sign-in-with-chatgpt/codex/consent"
    assert flow.sent_phones == ["+14432265980", "+15174027770"]
    assert flow.validated_codes == ["654321"]
    assert state["entries"][0]["unusable"] is True
    assert state["entries"][0]["unusable_reason"] == "手机 OTP 获取超时"
    assert state["active_index"] == 1


def test_protocol_manual_phone_add_phone_does_not_count_when_flow_never_commits(monkeypatch, tmp_path):
    card = _load_card_module("card_rt_protocol_manual_phone_defer_count_test")
    from webui.backend.db import get_db
    from webui.backend import manual_phone_otp

    monkeypatch.setenv("WEBUI_DATA_DIR", str(tmp_path))
    get_db().set_runtime_json(manual_phone_otp.RUNTIME_KEY, {
        "entries": [
            {
                "phone": "2164635596",
                "sms_url": "http://sms.example/manual-no-commit",
                "country_code": "1",
                "country_label": "United States",
                "success_count": 1,
                "unusable": False,
                "seen_codes": ["102620"],
            }
        ],
        "active_index": 0,
    })

    class FakeResponse:
        text = "OpenAI code: 234507"

        def json(self):
            return {"message": "OpenAI code: 234507"}

    class FakeSession:
        def get(self, url, **_kwargs):
            assert url == "http://sms.example/manual-no-commit"
            return FakeResponse()

    class FakeFlow:
        def _add_phone_send(self, _phone):
            return {"page": {"type": "phone_otp_verification"}, "continue_url": "https://auth.openai.com/phone-verification"}

        def _phone_otp_validate(self, code):
            assert code == "234507"
            return {"continue_url": "https://auth.openai.com/about-you"}

        def _extract_page_type(self, payload):
            return (payload.get("page") or {}).get("type", "")

        def _extract_continue_url_from_step(self, payload):
            return payload.get("continue_url", "")

        def _normalize_continue_url(self, url):
            return url

    monkeypatch.setattr(card.requests, "Session", lambda: FakeSession())
    flow = FakeFlow()
    card._install_protocol_usms8_add_phone_handler(flow)

    next_url = flow.add_phone_verification_handler(flow, continue_url="https://auth.openai.com/add-phone")

    state = get_db().get_runtime_json(manual_phone_otp.RUNTIME_KEY, {})
    assert next_url == "https://auth.openai.com/about-you"
    assert state["entries"][0]["success_count"] == 1
    assert state["entries"][0]["unusable"] is False


def test_protocol_manual_phone_add_phone_uses_runner_snapshot_when_db_empty(monkeypatch, tmp_path):
    card = _load_card_module("card_rt_protocol_manual_phone_snapshot_test")
    from webui.backend import manual_phone_otp

    snapshot_path = tmp_path / "manual-phone-snapshot.json"
    snapshot_path.write_text(
        json.dumps({
            "entries": [
                {
                    "phone": "3522567485",
                    "sms_url": "http://sms.example/snapshot",
                    "country_code": "1",
                    "country_label": "United States",
                    "success_count": 0,
                    "unusable": False,
                    "seen_codes": [],
                }
            ],
            "active_index": 0,
        }),
        encoding="utf-8",
    )
    monkeypatch.setenv("WEBUI_DATA_DIR", str(tmp_path / "db"))
    monkeypatch.setenv("MANUAL_PHONE_OTP_ENABLED", "1")
    monkeypatch.setenv("MANUAL_PHONE_OTP_POOL_PATH", str(snapshot_path))
    monkeypatch.setenv("USMS8_RT_ADD_PHONE_ENABLED", "1")

    class FakeResponse:
        text = "OpenAI code: 456789"

        def json(self):
            return {"message": "OpenAI code: 456789"}

    class FakeSession:
        def get(self, url, **_kwargs):
            assert url == "http://sms.example/snapshot"
            return FakeResponse()

    class FakeFlow:
        def __init__(self):
            self.sent_phones = []

        def _add_phone_send(self, phone):
            self.sent_phones.append(phone)
            return {"page": {"type": "phone_otp_verification"}, "continue_url": "https://auth.openai.com/phone-verification"}

        def _phone_otp_validate(self, code):
            assert code == "456789"
            return {"continue_url": "https://auth.openai.com/consent"}

        def _extract_page_type(self, payload):
            return (payload.get("page") or {}).get("type", "")

        def _extract_continue_url_from_step(self, payload):
            return payload.get("continue_url", "")

        def _normalize_continue_url(self, url):
            return url

    monkeypatch.setattr(card.requests, "Session", lambda: FakeSession())
    monkeypatch.setattr(card, "Usms8PhoneService", lambda **_kwargs: (_ for _ in ()).throw(AssertionError("usms8 should not run")))
    flow = FakeFlow()
    card._install_protocol_usms8_add_phone_handler(flow)

    next_url = flow.add_phone_verification_handler(flow, continue_url="https://auth.openai.com/add-phone")

    assert next_url == "https://auth.openai.com/consent"
    assert flow.sent_phones == ["+13522567485"]
    assert manual_phone_otp.has_entries(card._rt_load_manual_phone_otp_state())


def test_protocol_manual_phone_enabled_without_pool_stops_instead_of_usms8(monkeypatch, tmp_path):
    card = _load_card_module("card_rt_protocol_manual_phone_enabled_empty_test")

    monkeypatch.setenv("WEBUI_DATA_DIR", str(tmp_path))
    monkeypatch.setenv("MANUAL_PHONE_OTP_ENABLED", "1")
    monkeypatch.setenv("USMS8_RT_ADD_PHONE_ENABLED", "1")

    class FakeFlow:
        def _add_phone_send(self, _phone):
            raise AssertionError("empty manual pool should stop before sending a phone")

    monkeypatch.setattr(card, "Usms8PhoneService", lambda **_kwargs: (_ for _ in ()).throw(AssertionError("usms8 should not run")))
    flow = FakeFlow()
    card._install_protocol_usms8_add_phone_handler(flow)

    with pytest.raises(SystemExit) as exc:
        flow.add_phone_verification_handler(flow, continue_url="https://auth.openai.com/add-phone")

    assert str(exc.value) == "manual_phone_otp_exhausted"


def test_protocol_manual_phone_add_phone_skips_entries_after_three_successes(monkeypatch, tmp_path):
    card = _load_card_module("card_rt_protocol_manual_phone_limit_test")
    from webui.backend.db import get_db
    from webui.backend import manual_phone_otp

    monkeypatch.setenv("WEBUI_DATA_DIR", str(tmp_path))
    get_db().set_runtime_json(manual_phone_otp.RUNTIME_KEY, {
        "entries": [
            {
                "phone": "3522567485",
                "sms_url": "http://sms.example/exhausted",
                "country_code": "1",
                "country_label": "United States",
                "success_count": 3,
                "unusable": False,
                "seen_codes": [],
            },
            {
                "phone": "3105988996",
                "sms_url": "http://sms.example/manual-b",
                "country_code": "1",
                "country_label": "United States",
                "success_count": 0,
                "unusable": False,
                "seen_codes": [],
            },
        ],
        "active_index": 0,
    })

    class FakeResponse:
        text = "OpenAI code: 567890"

        def json(self):
            return {"message": "OpenAI code: 567890"}

    class FakeSession:
        def get(self, url, **_kwargs):
            assert url == "http://sms.example/manual-b"
            return FakeResponse()

    class FakeFlow:
        def __init__(self):
            self.sent_phones = []

        def _add_phone_send(self, phone):
            self.sent_phones.append(phone)
            return {"page": {"type": "phone_otp_verification"}, "continue_url": "https://auth.openai.com/phone-verification"}

        def _phone_otp_validate(self, code):
            assert code == "567890"
            return {"continue_url": "https://auth.openai.com/consent"}

        def _extract_page_type(self, payload):
            return (payload.get("page") or {}).get("type", "")

        def _extract_continue_url_from_step(self, payload):
            return payload.get("continue_url", "")

        def _normalize_continue_url(self, url):
            return url

    monkeypatch.setattr(card.requests, "Session", lambda: FakeSession())
    monkeypatch.setattr(card, "Usms8PhoneService", lambda **_kwargs: (_ for _ in ()).throw(AssertionError("usms8 should not run")))
    flow = FakeFlow()
    card._install_protocol_usms8_add_phone_handler(flow)

    next_url = flow.add_phone_verification_handler(flow, continue_url="https://auth.openai.com/add-phone")

    state = get_db().get_runtime_json(manual_phone_otp.RUNTIME_KEY, {})
    assert next_url == "https://auth.openai.com/consent"
    assert flow.sent_phones == ["+13105988996"]
    assert state["entries"][0]["unusable"] is True
    assert state["entries"][0]["unusable_reason"] == "success_count_reached_3"
    # Phone OTP validation only stages usage; the RT/account success callback commits the count.
    assert state["entries"][1]["success_count"] == 0

    flow.add_phone_verification_success_handler(flow)
    state = get_db().get_runtime_json(manual_phone_otp.RUNTIME_KEY, {})
    assert state["entries"][1]["success_count"] == 1


def test_protocol_manual_phone_success_at_limit_clears_active_entry(monkeypatch, tmp_path):
    card = _load_card_module("card_rt_protocol_manual_phone_clear_spent_active_test")
    from webui.backend.db import get_db
    from webui.backend import manual_phone_otp

    monkeypatch.setenv("WEBUI_DATA_DIR", str(tmp_path))
    get_db().set_runtime_json(manual_phone_otp.RUNTIME_KEY, {
        "entries": [
            {
                "phone": "3522567485",
                "sms_url": "http://sms.example/manual-a",
                "country_code": "1",
                "country_label": "United States",
                "success_count": 2,
                "unusable": False,
                "seen_codes": ["111111", "222222"],
            },
            {
                "phone": "3105988996",
                "sms_url": "http://sms.example/manual-b",
                "country_code": "1",
                "country_label": "United States",
                "success_count": 0,
                "unusable": False,
                "seen_codes": [],
            },
        ],
        "active_index": 0,
    })

    class FakeResponse:
        def __init__(self, text):
            self.text = text

        def json(self):
            return self.text

    class FakeSession:
        def get(self, url, **_kwargs):
            if url == "http://sms.example/manual-a":
                return FakeResponse("OpenAI code: 333333")
            if url == "http://sms.example/manual-b":
                return FakeResponse("OpenAI code: 444444")
            raise AssertionError(url)

    class FakeFlow:
        def __init__(self):
            self.sent_phones = []
            self.validated_codes = []

        def _add_phone_send(self, phone):
            self.sent_phones.append(phone)
            return {"page": {"type": "phone_otp_verification"}, "continue_url": "https://auth.openai.com/phone-verification"}

        def _phone_otp_validate(self, code):
            self.validated_codes.append(code)
            return {"continue_url": "https://auth.openai.com/consent"}

        def _extract_page_type(self, payload):
            return (payload.get("page") or {}).get("type", "")

        def _extract_continue_url_from_step(self, payload):
            return payload.get("continue_url", "")

        def _normalize_continue_url(self, url):
            return url

    monkeypatch.setattr(card.requests, "Session", lambda: FakeSession())
    flow = FakeFlow()
    card._install_protocol_usms8_add_phone_handler(flow)

    flow.add_phone_verification_handler(flow, continue_url="https://auth.openai.com/add-phone")
    # The first number reaches its third successful account only after the outer flow commits.
    flow.add_phone_verification_success_handler(flow)
    flow.add_phone_verification_handler(flow, continue_url="https://auth.openai.com/add-phone")
    flow.add_phone_verification_success_handler(flow)

    state = get_db().get_runtime_json(manual_phone_otp.RUNTIME_KEY, {})
    assert flow.sent_phones == ["+13522567485", "+13105988996"]
    assert flow.validated_codes == ["333333", "444444"]
    assert state["entries"][0]["success_count"] == 3
    assert state["entries"][0]["unusable"] is True
    assert state["entries"][1]["success_count"] == 1


def test_manual_phone_fetch_ignores_persisted_seen_code_when_state_is_stale(monkeypatch, tmp_path):
    card = _load_card_module("card_rt_manual_fetch_persisted_seen_test")
    from webui.backend.db import get_db
    from webui.backend import manual_phone_otp

    monkeypatch.setenv("WEBUI_DATA_DIR", str(tmp_path))
    monkeypatch.setenv("MANUAL_PHONE_OTP_TIMEOUT", "1")
    monkeypatch.setenv("MANUAL_PHONE_OTP_POLL_INTERVAL", "1")
    get_db().set_runtime_json(manual_phone_otp.RUNTIME_KEY, {
        "entries": [
            {
                "phone": "3522567485",
                "sms_url": "http://sms.example/manual-a",
                "country_code": "1",
                "country_label": "United States",
                "success_count": 1,
                "unusable": False,
                "seen_codes": ["111111"],
            }
        ],
        "active_index": 0,
    })

    class FakeResponse:
        text = "unused"

        def json(self):
            return ["OpenAI code: 111111", "OpenAI code: 222222"]

    class FakeSession:
        def get(self, url, **_kwargs):
            assert url == "http://sms.example/manual-a"
            return FakeResponse()

    state = {
        "entry": {
            "phone": "3522567485",
            "sms_url": "http://sms.example/manual-a",
            "country_code": "1",
            "country_label": "United States",
            "success_count": 0,
            "unusable": False,
            "seen_codes": [],
        },
        "session": FakeSession(),
    }

    assert card._rt_fetch_manual_phone_otp(state) == "222222"


def test_protocol_manual_phone_add_phone_exhaustion_stops_instead_of_usms8(monkeypatch, tmp_path):
    card = _load_card_module("card_rt_protocol_manual_phone_exhausted_test")
    from webui.backend.db import get_db
    from webui.backend import manual_phone_otp

    monkeypatch.setenv("WEBUI_DATA_DIR", str(tmp_path))
    monkeypatch.setenv("USMS8_RT_ADD_PHONE_ENABLED", "1")
    get_db().set_runtime_json(manual_phone_otp.RUNTIME_KEY, {
        "entries": [
            {
                "phone": "3522567485",
                "sms_url": "http://sms.example/exhausted",
                "country_code": "1",
                "country_label": "United States",
                "success_count": 3,
                "unusable": False,
                "seen_codes": [],
            }
        ],
        "active_index": 0,
    })

    class FakeFlow:
        def _add_phone_send(self, _phone):
            raise AssertionError("exhausted manual pool should stop before sending a phone")

    monkeypatch.setattr(card, "Usms8PhoneService", lambda **_kwargs: (_ for _ in ()).throw(AssertionError("usms8 should not run")))
    flow = FakeFlow()
    card._install_protocol_usms8_add_phone_handler(flow)

    with pytest.raises(SystemExit) as exc:
        flow.add_phone_verification_handler(flow, continue_url="https://auth.openai.com/add-phone")

    assert str(exc.value) == "manual_phone_otp_exhausted"


def test_protocol_usms8_rate_limit_switches_to_next_batch_phone(monkeypatch, tmp_path):
    card = _load_card_module("card_rt_protocol_usms8_rate_limit_switch_test")
    calls = []
    monkeypatch.setenv("WEBUI_DATA_DIR", str(tmp_path))
    card._rt_reset_email_usms8_reuse_state()

    class FakeService:
        enabled = True
        cate_id = "3"

        def __init__(self, **_kwargs):
            calls.append(("service",))

        def acquire_phone_entries(self, exclude_prefixes=None, exclude_phones=None):
            calls.append(("acquire_batch", set(exclude_phones or set())))
            return [
                card.Usms8PhoneEntry(
                    phone="15813448407",
                    api_url="https://api.sms8.net/api/record?token=one",
                    country_label="Canada",
                ),
                card.Usms8PhoneEntry(
                    phone="15813449999",
                    api_url="https://api.sms8.net/api/record?token=two",
                    country_label="Canada",
                ),
            ]

        def wait_for_code(self, entry, **_kwargs):
            calls.append(("wait", entry.phone))
            return "654321"

        def prefix_hint(self, phone):
            return str(phone)[:7]

    class FakeFlow:
        def __init__(self):
            self.sent_phones = []
            self.validated_codes = []

        def _add_phone_send(self, phone):
            self.sent_phones.append(phone)
            if phone == "+15813448407":
                raise RuntimeError("too many phone verification requests")
            return {
                "page": {"type": "phone_otp_verification"},
                "continue_url": "https://auth.openai.com/phone-verification",
            }

        def _phone_otp_validate(self, code):
            self.validated_codes.append(code)
            return {
                "continue_url": "https://auth.openai.com/sign-in-with-chatgpt/codex/consent",
            }

        def _extract_page_type(self, payload):
            return (payload.get("page") or {}).get("type", "")

        def _extract_continue_url_from_step(self, payload):
            return payload.get("continue_url", "")

        def _normalize_continue_url(self, url):
            return url

    monkeypatch.setattr(card, "Usms8PhoneService", FakeService)
    monkeypatch.setattr(card.time, "sleep", lambda seconds: calls.append(("sleep", seconds)))
    flow = FakeFlow()
    card._install_protocol_usms8_add_phone_handler(flow)

    try:
        next_url = flow.add_phone_verification_handler(
            flow,
            continue_url="https://auth.openai.com/add-phone",
        )
        persisted = card._rt_load_email_usms8_reuse_state()
    finally:
        card._rt_reset_email_usms8_reuse_state()

    assert next_url == "https://auth.openai.com/sign-in-with-chatgpt/codex/consent"
    assert flow.sent_phones == ["+15813448407", "+15813449999"]
    assert flow.validated_codes == ["654321"]
    assert calls == [
        ("service",),
        ("acquire_batch", set()),
        ("sleep", 180),
        ("wait", "15813449999"),
    ]
    assert persisted["entries"][0]["unusable"] is True
    assert persisted["entries"][0]["unusable_reason"] == "OpenAI 请求过多"
    assert persisted["entries"][1]["success_count"] == 1


def test_protocol_usms8_suspicious_phone_rebuys_before_sms_poll(monkeypatch, tmp_path):
    card = _load_card_module("card_rt_protocol_usms8_suspicious_rebuy_test")
    calls = []
    monkeypatch.setenv("WEBUI_DATA_DIR", str(tmp_path))
    card._rt_reset_email_usms8_reuse_state()

    class FakeService:
        enabled = True
        cate_id = "3"

        def __init__(self, **_kwargs):
            calls.append(("service",))

        def acquire_phone(self, exclude_prefixes=None):
            idx = len([item for item in calls if item[0] == "acquire"]) + 1
            phone = "15813448407" if idx == 1 else "15813449999"
            calls.append(("acquire", phone, set(exclude_prefixes or set())))
            return card.Usms8PhoneEntry(
                phone=phone,
                api_url=f"https://api.sms8.net/api/record?token=protocol-{idx}",
                country_label="Canada",
            )

        def wait_for_code(self, entry, **_kwargs):
            calls.append(("wait", entry.phone))
            return "654321"

        def prefix_hint(self, phone):
            return str(phone)[:7]

    class FakeFlow:
        def __init__(self):
            self.sent_phones = []
            self.validated_codes = []

        def _add_phone_send(self, phone):
            self.sent_phones.append(phone)
            if len(self.sent_phones) == 1:
                raise RuntimeError("We've detected suspicious behavior from phone numbers similar to yours")
            return {
                "page": {"type": "phone_otp_verification"},
                "continue_url": "https://auth.openai.com/phone-verification",
            }

        def _phone_otp_validate(self, code):
            self.validated_codes.append(code)
            return {
                "continue_url": "https://auth.openai.com/sign-in-with-chatgpt/codex/consent",
            }

        def _extract_page_type(self, payload):
            return (payload.get("page") or {}).get("type", "")

        def _extract_continue_url_from_step(self, payload):
            return payload.get("continue_url", "")

        def _normalize_continue_url(self, url):
            return url

    monkeypatch.setattr(card, "Usms8PhoneService", FakeService)
    flow = FakeFlow()
    card._install_protocol_usms8_add_phone_handler(flow)

    next_url = flow.add_phone_verification_handler(
        flow,
        continue_url="https://auth.openai.com/add-phone",
    )

    assert next_url == "https://auth.openai.com/sign-in-with-chatgpt/codex/consent"
    assert flow.sent_phones == ["+15813448407", "+15813449999"]
    assert flow.validated_codes == ["654321"]
    assert calls == [
        ("service",),
        ("acquire", "15813448407", set()),
        ("acquire", "15813449999", set()),
        ("wait", "15813449999"),
    ]
    persisted = card._rt_load_email_usms8_reuse_state()
    assert persisted["entry"]["phone"] == "15813449999"


def test_protocol_usms8_suspicious_three_times_suspends_prefix_and_tries_next(monkeypatch, tmp_path):
    card = _load_card_module("card_rt_protocol_usms8_suspicious_prefix_switch_test")
    calls = []
    monkeypatch.setenv("WEBUI_DATA_DIR", str(tmp_path))
    card._rt_reset_email_usms8_reuse_state()

    class FakeService:
        enabled = True
        cate_id = "3"
        prefix = "1263,1581"
        prefix_values = [1263, 1581]

        def __init__(self, **_kwargs):
            calls.append(("service",))

        def acquire_phone_entries(self, *, exclude_prefixes=None, exclude_phones=None):
            excluded = {str(item) for item in (exclude_prefixes or set())}
            calls.append(("acquire_batch", set(excluded)))
            if "1263" not in excluded and 1263 in self.prefix_values:
                idx = len([item for item in calls if item[0] == "acquire_batch"])
                return [card.Usms8PhoneEntry(
                    phone=f"1263700540{idx}",
                    api_url=f"https://api.sms8.net/api/record?token=bad-{idx}",
                    country_label="Canada",
                )]
            if 1581 in self.prefix_values:
                return [card.Usms8PhoneEntry(
                    phone="15813448407",
                    api_url="https://api.sms8.net/api/record?token=good",
                    country_label="Canada",
                )]
            return []

        def wait_for_code(self, entry, **_kwargs):
            calls.append(("wait", entry.phone))
            return "654321"

    class FakeFlow:
        def __init__(self):
            self.sent_phones = []
            self.validated_codes = []

        def _add_phone_send(self, phone):
            self.sent_phones.append(phone)
            if phone.startswith("+1263"):
                raise RuntimeError("We've detected suspicious behavior from phone numbers similar to yours")
            return {
                "page": {"type": "phone_otp_verification"},
                "continue_url": "https://auth.openai.com/phone-verification",
            }

        def _phone_otp_validate(self, code):
            self.validated_codes.append(code)
            return {"continue_url": "https://auth.openai.com/sign-in-with-chatgpt/codex/consent"}

        def _extract_page_type(self, payload):
            return (payload.get("page") or {}).get("type", "")

        def _extract_continue_url_from_step(self, payload):
            return payload.get("continue_url", "")

        def _normalize_continue_url(self, url):
            return url

    monkeypatch.setattr(card, "Usms8PhoneService", FakeService)
    flow = FakeFlow()
    card._install_protocol_usms8_add_phone_handler(flow)

    try:
        next_url = flow.add_phone_verification_handler(flow, continue_url="https://auth.openai.com/add-phone")
        state = flow._protocol_usms8_add_phone_state
    finally:
        card._rt_reset_email_usms8_reuse_state()

    assert next_url == "https://auth.openai.com/sign-in-with-chatgpt/codex/consent"
    assert flow.sent_phones == ["+12637005401", "+12637005402", "+12637005403", "+15813448407"]
    assert flow.validated_codes == ["654321"]
    assert "1263" in state["excluded_prefixes"]
    assert state["service"].prefix_values == [1581]
    assert ("acquire_batch", {"1263"}) in calls
    assert ("wait", "15813448407") in calls


def test_protocol_usms8_suspicious_three_times_stops_when_no_prefix_left(monkeypatch, tmp_path):
    card = _load_card_module("card_rt_protocol_usms8_suspicious_no_prefix_test")
    calls = []
    monkeypatch.setenv("WEBUI_DATA_DIR", str(tmp_path))
    card._rt_reset_email_usms8_reuse_state()

    class FakeService:
        enabled = True
        cate_id = "3"
        prefix = "1263"
        prefix_values = [1263]

        def __init__(self, **_kwargs):
            calls.append(("service",))

        def acquire_phone_entries(self, *, exclude_prefixes=None, exclude_phones=None):
            calls.append(("acquire_batch", {str(item) for item in (exclude_prefixes or set())}))
            return [card.Usms8PhoneEntry(
                phone=f"1263700540{len([item for item in calls if item[0] == 'acquire_batch'])}",
                api_url="https://api.sms8.net/api/record?token=bad",
                country_label="Canada",
            )]

        def wait_for_code(self, entry, **_kwargs):
            raise AssertionError("suspicious send should stop before SMS polling")

    class FakeFlow:
        def __init__(self):
            self.sent_phones = []

        def _add_phone_send(self, phone):
            self.sent_phones.append(phone)
            raise RuntimeError("We've detected suspicious behavior from phone numbers similar to yours")

        def _extract_page_type(self, payload):
            return ""

        def _extract_continue_url_from_step(self, payload):
            return ""

        def _normalize_continue_url(self, url):
            return url

    monkeypatch.setattr(card, "Usms8PhoneService", FakeService)
    flow = FakeFlow()
    card._install_protocol_usms8_add_phone_handler(flow)

    try:
        with pytest.raises(SystemExit):
            flow.add_phone_verification_handler(flow, continue_url="https://auth.openai.com/add-phone")
        state = flow._protocol_usms8_add_phone_state
    finally:
        card._rt_reset_email_usms8_reuse_state()

    assert flow.sent_phones == ["+12637005401", "+12637005402", "+12637005403"]
    assert state["service"].prefix_values == []
    assert "1263" in state["excluded_prefixes"]
    assert len([item for item in calls if item[0] == "acquire_batch"]) == 3


def test_usms8_random_prefix_suspicious_counts_against_star_marker():
    card = _load_card_module("card_rt_usms8_random_prefix_suspicious_counter_test")

    class FakeService:
        random_prefix = True
        prefix = "*"
        prefix_values = [None]

        def prefix_hint(self, phone):
            return str(phone)[:7]

    state = {}
    service = FakeService()
    entries = [
        card.Usms8PhoneEntry(phone="1285550001", api_url="https://api.sms8.net/api/record?token=1"),
        card.Usms8PhoneEntry(phone="1875550002", api_url="https://api.sms8.net/api/record?token=2"),
        card.Usms8PhoneEntry(phone="1365550003", api_url="https://api.sms8.net/api/record?token=3"),
    ]

    assert card._rt_note_usms8_suspicious_failure(state, service, entries[0]) is False
    assert state["suspicious_prefix"] == "*"
    assert state["suspicious_failures"] == 1
    assert card._rt_note_usms8_suspicious_failure(state, service, entries[1]) is False
    assert state["suspicious_prefix"] == "*"
    assert state["suspicious_failures"] == 2
    assert card._rt_note_usms8_suspicious_failure(state, service, entries[2]) is True
    assert "*" in state["excluded_prefixes"]
    assert card._rt_usms8_available_config_prefixes(service, state["excluded_prefixes"]) == []


def test_usms8_random_prefix_exclusion_prevents_more_buy_create(monkeypatch):
    card = _load_card_module("card_rt_usms8_random_prefix_exclusion_test")
    monkeypatch.setenv("USMS8_APP_ID", "912")
    monkeypatch.setenv("USMS8_PREFIX", "*")

    class FakeSession:
        def post(self, url, json=None, headers=None, timeout=30):
            raise AssertionError("random prefix was already suspended; should not buy again")

    service = card.Usms8PhoneService(
        api_token="api-token",
        session=FakeSession(),
        sleep_fn=lambda _seconds: None,
    )

    assert service.acquire_phone_entries(exclude_prefixes={"*"}) == []


def test_protocol_usms8_suspended_prefix_applies_to_new_flow_state(monkeypatch, tmp_path):
    card = _load_card_module("card_rt_protocol_usms8_suspended_prefix_global_test")
    calls = []
    monkeypatch.setenv("WEBUI_DATA_DIR", str(tmp_path))
    card._rt_reset_email_usms8_reuse_state()
    card._RT_USMS8_SUSPENDED_PREFIXES.clear()

    class FakeService:
        enabled = True
        prefix = "1263"
        prefix_values = [1263]

        def __init__(self, **_kwargs):
            calls.append(("service",))

        def acquire_phone_entries(self, *, exclude_prefixes=None, exclude_phones=None):
            calls.append(("acquire_batch", {str(item) for item in (exclude_prefixes or set())}))
            return []

    class FakeFlow:
        pass

    try:
        card._rt_suspend_usms8_prefix_for_run({}, FakeService(), "1263", "test")
        monkeypatch.setattr(card, "Usms8PhoneService", FakeService)
        flow = FakeFlow()
        card._install_protocol_usms8_add_phone_handler(flow)
        with pytest.raises(SystemExit):
            flow.add_phone_verification_handler(flow, continue_url="https://auth.openai.com/add-phone")
        state = flow._protocol_usms8_add_phone_state
    finally:
        card._RT_USMS8_SUSPENDED_PREFIXES.clear()
        card._rt_reset_email_usms8_reuse_state()

    assert state["excluded_prefixes"] == {"1263"}
    assert ("acquire_batch", {"1263"}) in calls


def test_usms8_phone_service_buys_chatgpt_number_and_reads_record(monkeypatch):
    card = _load_card_module("card_rt_usms8_service_test")
    calls = []
    monkeypatch.delenv("USMS8_APP_ID", raising=False)
    monkeypatch.delenv("USMS8_TYPE", raising=False)
    monkeypatch.delenv("USMS8_NUM", raising=False)
    monkeypatch.delenv("USMS8_EXPIRY", raising=False)
    monkeypatch.delenv("USMS8_PREFIX", raising=False)

    class FakeResponse:
        def __init__(self, payload, status_code=200):
            self._payload = payload
            self.status_code = status_code
            self.text = json_dumps(payload)

        def json(self):
            return self._payload

    def json_dumps(payload):
        import json

        return json.dumps(payload, ensure_ascii=False)

    class FakeSession:
        def post(self, url, json=None, headers=None, timeout=30):
            calls.append(("POST", url, json, headers.get("Authorization")))
            if url.endswith("/buy/create"):
                assert json == {"app_id": 912, "type": 1, "num": 2, "expiry": 1, "prefix": 1581}
                return FakeResponse({"code": 1, "data": {"ordernum": "order-1"}})
            if url.endswith("/order/api"):
                assert json == {"ordernum": "order-1"}
                return FakeResponse({
                    "code": 1,
                    "data": {
                        "list": [{
                            "id": 83002633,
                            "tel": "15813448407",
                            "api": "https://api.sms8.net/api/record?token=order-token",
                        }],
                    },
                })
            raise AssertionError(url)

        def get(self, url, headers=None, timeout=30):
            calls.append(("GET", url, None, None))
            return FakeResponse({"code": 1, "data": {"code": "654321"}})

    service = card.Usms8PhoneService(
        api_token="api-token",
        cate_id="3",
        session=FakeSession(),
        sleep_fn=lambda _seconds: None,
    )

    entry = service.acquire_phone()
    code = service.wait_for_code(entry, timeout=1)

    assert entry.phone == "15813448407"
    assert code == "654321"
    assert calls[0] == (
        "POST",
        "https://us.sms8.net/api/v1/buy/create",
        {"app_id": 912, "type": 1, "num": 2, "expiry": 1, "prefix": 1581},
        "api-token",
    )


def test_usms8_phone_service_uses_buy_create_env_overrides(monkeypatch):
    card = _load_card_module("card_rt_usms8_buy_config_test")
    payloads = []
    monkeypatch.setenv("USMS8_APP_ID", "913")
    monkeypatch.setenv("USMS8_TYPE", "2")
    monkeypatch.setenv("USMS8_NUM", "3")
    monkeypatch.delenv("USMS8_EXPIRY", raising=False)
    monkeypatch.delenv("USMS8_PREFIX", raising=False)

    class FakeResponse:
        status_code = 200
        text = "{}"

        def __init__(self, payload):
            self._payload = payload

        def json(self):
            return self._payload

    class FakeSession:
        def post(self, url, json=None, headers=None, timeout=30):
            payloads.append((url, json))
            if url.endswith("/buy/create"):
                return FakeResponse({"code": 1, "data": {"ordernum": "order-2"}})
            if url.endswith("/order/api"):
                return FakeResponse({
                    "code": 1,
                    "data": {"list": [{"tel": "15813448407", "api": "https://api.sms8.net/api/record?token=t"}]},
                })
            raise AssertionError(url)

    service = card.Usms8PhoneService(
        api_token="api-token",
        session=FakeSession(),
        sleep_fn=lambda _seconds: None,
    )

    assert service.acquire_phone().phone == "15813448407"
    assert payloads[0] == (
        "https://us.sms8.net/api/v1/buy/create",
        {"app_id": 913, "type": 2, "num": 3, "expiry": 1, "prefix": 1581},
    )


def test_usms8_phone_service_sends_default_expiry_and_prefix(monkeypatch):
    card = _load_card_module("card_rt_usms8_default_expiry_prefix_test")
    payloads = []
    monkeypatch.delenv("USMS8_APP_ID", raising=False)
    monkeypatch.delenv("USMS8_TYPE", raising=False)
    monkeypatch.delenv("USMS8_NUM", raising=False)
    monkeypatch.delenv("USMS8_EXPIRY", raising=False)
    monkeypatch.delenv("USMS8_PREFIX", raising=False)

    class FakeResponse:
        status_code = 200
        text = "{}"

        def __init__(self, payload):
            self._payload = payload

        def json(self):
            return self._payload

    class FakeSession:
        def post(self, url, json=None, headers=None, timeout=30):
            payloads.append((url, json))
            if url.endswith("/buy/create"):
                return FakeResponse({"code": 1, "data": {"ordernum": "order-default"}})
            if url.endswith("/order/api"):
                return FakeResponse({
                    "code": 1,
                    "data": {"list": [{"tel": "15813448407", "api": "https://api.sms8.net/api/record?token=t"}]},
                })
            raise AssertionError(url)

    service = card.Usms8PhoneService(
        api_token="api-token",
        cate_id="3",
        session=FakeSession(),
        sleep_fn=lambda _seconds: None,
    )

    assert service.acquire_phone().phone == "15813448407"
    assert payloads[0] == (
        "https://us.sms8.net/api/v1/buy/create",
        {"app_id": 912, "type": 1, "num": 2, "expiry": 1, "prefix": 1581},
    )


def test_usms8_phone_service_omits_prefix_for_random_prefix_marker(monkeypatch):
    card = _load_card_module("card_rt_usms8_random_prefix_test")
    payloads = []
    monkeypatch.setenv("USMS8_APP_ID", "912")
    monkeypatch.setenv("USMS8_PREFIX", "*")

    class FakeResponse:
        status_code = 200
        text = "{}"

        def __init__(self, payload):
            self._payload = payload

        def json(self):
            return self._payload

    class FakeSession:
        def post(self, url, json=None, headers=None, timeout=30):
            payloads.append((url, json))
            if url.endswith("/buy/create"):
                assert "prefix" not in json
                return FakeResponse({
                    "code": 1,
                    "data": {
                        "list": [{
                            "tel": "447700900123",
                            "api": "https://api.sms8.net/api/record?token=random",
                        }],
                    },
                })
            raise AssertionError((url, json))

    service = card.Usms8PhoneService(
        api_token="api-token",
        session=FakeSession(),
        sleep_fn=lambda _seconds: None,
    )

    assert service.acquire_phone().phone == "447700900123"
    assert payloads[0] == (
        "https://us.sms8.net/api/v1/buy/create",
        {"app_id": 912, "type": 1, "num": 2, "expiry": 1},
    )


def test_usms8_phone_service_tries_comma_separated_prefixes(monkeypatch):
    card = _load_card_module("card_rt_usms8_multi_prefix_test")
    payloads = []
    monkeypatch.setenv("USMS8_APP_ID", "912")
    monkeypatch.setenv("USMS8_EXPIRY", "2")
    monkeypatch.setenv("USMS8_PREFIX", "1581,1821")

    class FakeResponse:
        status_code = 200
        text = "{}"

        def __init__(self, payload):
            self._payload = payload

        def json(self):
            return self._payload

    class FakeSession:
        def post(self, url, json=None, headers=None, timeout=30):
            payloads.append((url, json))
            if url.endswith("/buy/create") and json.get("prefix") == 1581:
                return FakeResponse({"code": 1, "data": {"ordernum": "order-empty"}})
            if url.endswith("/buy/create") and json.get("prefix") == 1821:
                return FakeResponse({
                    "code": 1,
                    "data": {
                        "list": [{
                            "tel": "18213448407",
                            "api": "https://api.sms8.net/api/record?token=next",
                        }],
                    },
                })
            if url.endswith("/order/api"):
                return FakeResponse({"code": 1, "data": {"list": []}})
            raise AssertionError((url, json))

    service = card.Usms8PhoneService(
        api_token="api-token",
        session=FakeSession(),
        sleep_fn=lambda _seconds: None,
        max_attempts=1,
    )

    assert service.acquire_phone().phone == "18213448407"
    assert [payload for url, payload in payloads if url.endswith("/buy/create")] == [
        {"app_id": 912, "type": 1, "num": 2, "expiry": 2, "prefix": 1581},
        {"app_id": 912, "type": 1, "num": 2, "expiry": 2, "prefix": 1821},
    ]


def test_usms8_phone_service_returns_all_numbers_from_batch_buy(monkeypatch):
    card = _load_card_module("card_rt_usms8_batch_entries_test")
    payloads = []
    monkeypatch.setenv("USMS8_APP_ID", "912")
    monkeypatch.setenv("USMS8_NUM", "2")

    class FakeResponse:
        status_code = 200
        text = "{}"

        def __init__(self, payload):
            self._payload = payload

        def json(self):
            return self._payload

    class FakeSession:
        def post(self, url, json=None, headers=None, timeout=30):
            payloads.append((url, json))
            if url.endswith("/buy/create"):
                return FakeResponse({
                    "code": 1,
                    "data": {
                        "ordernum": "order-batch",
                        "list": [
                            {"tel": "15813448407", "api": "https://api.sms8.net/api/record?token=one"},
                            {"tel": "15813449999", "api": "https://api.sms8.net/api/record?token=two"},
                        ],
                    },
                })
            raise AssertionError((url, json))

    service = card.Usms8PhoneService(
        api_token="api-token",
        session=FakeSession(),
        sleep_fn=lambda _seconds: None,
    )

    entries = service.acquire_phone_entries()

    assert [entry.phone for entry in entries] == ["15813448407", "15813449999"]
    assert payloads[0] == (
        "https://us.sms8.net/api/v1/buy/create",
        {"app_id": 912, "type": 1, "num": 2, "expiry": 1, "prefix": 1581},
    )


def test_usms8_phone_service_caps_returned_batch_to_configured_num(monkeypatch):
    card = _load_card_module("card_rt_usms8_num_cap_test")
    payloads = []
    monkeypatch.setenv("USMS8_APP_ID", "912")
    monkeypatch.setenv("USMS8_NUM", "1")
    monkeypatch.setenv("USMS8_PREFIX", "1548")

    class FakeResponse:
        status_code = 200
        text = "{}"

        def __init__(self, payload):
            self._payload = payload

        def json(self):
            return self._payload

    class FakeSession:
        def post(self, url, json=None, headers=None, timeout=30):
            payloads.append((url, json))
            if url.endswith("/buy/create"):
                return FakeResponse({
                    "code": 1,
                    "data": {
                        "ordernum": "order-one",
                        "list": [
                            {"tel": "15481234567", "api": "https://api.sms8.net/api/record?token=one"},
                            {"tel": "15487654321", "api": "https://api.sms8.net/api/record?token=two"},
                        ],
                    },
                })
            raise AssertionError((url, json))

    service = card.Usms8PhoneService(
        api_token="api-token",
        session=FakeSession(),
        sleep_fn=lambda _seconds: None,
    )

    entries = service.acquire_phone_entries()

    assert payloads[0] == (
        "https://us.sms8.net/api/v1/buy/create",
        {"app_id": 912, "type": 1, "num": 1, "expiry": 1, "prefix": 1548},
    )
    assert [entry.phone for entry in entries] == ["15481234567"]


def test_usms8_phone_service_recovers_rate_limited_buy_from_recent_orders(monkeypatch):
    card = _load_card_module("card_rt_usms8_rate_limit_recovery_test")
    payloads = []
    monkeypatch.setenv("USMS8_APP_ID", "912")
    monkeypatch.setenv("USMS8_NUM", "2")

    class FakeResponse:
        status_code = 200
        text = "{}"

        def __init__(self, payload):
            self._payload = payload

        def json(self):
            return self._payload

    class FakeSession:
        def post(self, url, json=None, headers=None, timeout=30):
            payloads.append((url, json))
            if url.endswith("/buy/create"):
                return FakeResponse({
                    "code": 0,
                    "msg": "请求过于频繁，当前用户访问已被临时限制",
                    "data": None,
                })
            if url.endswith("/order/list"):
                return FakeResponse({
                    "code": 1,
                    "data": {
                        "list": [{
                            "ordernum": "26051623511056988",
                            "app_id": "912",
                            "cate_id": 3,
                            "type": 1,
                            "num": 2,
                            "create_time": "2026-05-16 23:51:10",
                            "smsApp": {"name": "ChatGPT-OpenAI"},
                        }],
                        "total": 1,
                    },
                })
            if url.endswith("/order/api"):
                assert json == {"ordernum": "26051623511056988"}
                return FakeResponse({
                    "code": 1,
                    "data": {
                        "list": [
                            {"tel": "12637005400", "api": "https://api.sms8.net/api/record?token=one"},
                            {"tel": "12637005401", "api": "https://api.sms8.net/api/record?token=two"},
                        ],
                    },
                })
            raise AssertionError((url, json))

    service = card.Usms8PhoneService(
        api_token="api-token",
        session=FakeSession(),
        sleep_fn=lambda _seconds: None,
        max_attempts=3,
    )

    entries = service.acquire_phone_entries()

    assert [entry.phone for entry in entries] == ["12637005400", "12637005401"]
    assert [url for url, _payload in payloads if url.endswith("/buy/create")] == [
        "https://us.sms8.net/api/v1/buy/create",
    ]
    assert any(url.endswith("/order/list") for url, _payload in payloads)


def test_usms8_phone_service_filters_excluded_prefix_after_rate_limit_recovery(monkeypatch):
    card = _load_card_module("card_rt_usms8_rate_limit_recovery_excluded_prefix_test")
    payloads = []
    monkeypatch.setenv("USMS8_APP_ID", "912")
    monkeypatch.setenv("USMS8_NUM", "2")
    monkeypatch.setenv("USMS8_PREFIX", "1263,1581")

    class FakeResponse:
        status_code = 200
        text = "{}"

        def __init__(self, payload):
            self._payload = payload

        def json(self):
            return self._payload

    class FakeSession:
        def post(self, url, json=None, headers=None, timeout=30):
            payloads.append((url, json))
            if url.endswith("/buy/create"):
                assert json["prefix"] == 1581
                return FakeResponse({
                    "code": 0,
                    "msg": "请求过于频繁，当前用户访问已被临时限制",
                    "data": None,
                })
            if url.endswith("/order/list"):
                return FakeResponse({
                    "code": 1,
                    "data": {
                        "list": [{
                            "ordernum": "26051623511056988",
                            "app_id": "912",
                            "cate_id": 3,
                            "create_time": "2026-05-16 23:51:10",
                        }],
                        "total": 1,
                    },
                })
            if url.endswith("/order/api"):
                return FakeResponse({
                    "code": 1,
                    "data": {
                        "list": [
                            {"tel": "12637005400", "api": "https://api.sms8.net/api/record?token=bad"},
                            {"tel": "15813448407", "api": "https://api.sms8.net/api/record?token=good"},
                        ],
                    },
                })
            raise AssertionError((url, json))

    service = card.Usms8PhoneService(
        api_token="api-token",
        session=FakeSession(),
        sleep_fn=lambda _seconds: None,
        max_attempts=1,
    )

    entries = service.acquire_phone_entries(exclude_prefixes={"1263"})

    assert [entry.phone for entry in entries] == ["15813448407"]
    assert [payload for url, payload in payloads if url.endswith("/buy/create")] == [
        {"app_id": 912, "type": 1, "num": 2, "expiry": 1, "prefix": 1581},
    ]


def test_rt_import_usms8_orders_since_persists_numbers_in_create_time_order(monkeypatch, tmp_path):
    card = _load_card_module("card_rt_usms8_import_recent_orders_test")
    monkeypatch.setenv("WEBUI_DATA_DIR", str(tmp_path))
    card._rt_reset_email_usms8_reuse_state()

    class FakeService:
        def load_order_entries_since(self, since_text, *, max_pages=20, page_size=100):
            assert since_text == "2026-05-16 23:10:56"
            assert max_pages == 20
            assert page_size == 100
            return [
                card.Usms8PhoneEntry(
                    phone="12637005400",
                    api_url="https://api.sms8.net/api/record?token=old-one",
                    ordernum="26051623105600001",
                    country_label="Canada",
                ),
                card.Usms8PhoneEntry(
                    phone="12637005401",
                    api_url="https://api.sms8.net/api/record?token=old-two",
                    ordernum="26051623105600001",
                    country_label="Canada",
                ),
                card.Usms8PhoneEntry(
                    phone="12637005500",
                    api_url="https://api.sms8.net/api/record?token=new-one",
                    ordernum="26051623511056988",
                    country_label="Canada",
                ),
            ]

    try:
        imported = card._rt_import_email_usms8_orders_since_to_pool(
            FakeService(),
            "2026-05-16 23:10:56",
        )
        state = card._rt_load_email_usms8_reuse_state()
    finally:
        card._rt_reset_email_usms8_reuse_state()

    assert imported == 3
    assert state["active_index"] == 0
    assert [slot["entry"]["phone"] for slot in state["entries"]] == [
        "12637005400",
        "12637005401",
        "12637005500",
    ]
    assert all(slot["success_count"] == 0 and slot["unusable"] is False for slot in state["entries"])


def test_rt_import_usms8_orders_reactivates_existing_unusable_slots(monkeypatch, tmp_path):
    card = _load_card_module("card_rt_usms8_import_reactivate_test")
    monkeypatch.setenv("WEBUI_DATA_DIR", str(tmp_path))
    card._rt_reset_email_usms8_reuse_state()

    existing_entry = card.Usms8PhoneEntry(
        phone="12637005400",
        api_url="https://api.sms8.net/api/record?token=old-one",
        ordernum="26051623105600001",
        country_label="Canada",
    )
    card._rt_save_email_usms8_pool([
        card._rt_usms8_entry_slot(
            existing_entry,
            success_count=2,
            unusable=True,
            unusable_reason="旧流程误判",
        ),
    ])

    class FakeService:
        def load_order_entries_since(self, *_args, **_kwargs):
            return [existing_entry]

    try:
        imported = card._rt_import_email_usms8_orders_since_to_pool(
            FakeService(),
            "2026-05-16 23:10:56",
        )
        state = card._rt_load_email_usms8_reuse_state()
    finally:
        card._rt_reset_email_usms8_reuse_state()

    assert imported == 1
    assert state["active_index"] == 0
    assert state["entries"][0]["success_count"] == 0
    assert state["entries"][0]["unusable"] is False
    assert state["entries"][0]["unusable_reason"] == ""


def test_rt_reactivate_usms8_orders_since_sets_active_to_earliest_recovered(monkeypatch, tmp_path):
    card = _load_card_module("card_rt_usms8_reactivate_active_order_test")
    monkeypatch.setenv("WEBUI_DATA_DIR", str(tmp_path))
    card._rt_reset_email_usms8_reuse_state()

    first_entry = card.Usms8PhoneEntry(
        phone="12637005400",
        api_url="https://api.sms8.net/api/record?token=first",
        ordernum="26051623105679724",
        country_label="Canada",
    )
    second_entry = card.Usms8PhoneEntry(
        phone="12637005500",
        api_url="https://api.sms8.net/api/record?token=second",
        ordernum="26051623511056988",
        country_label="Canada",
    )
    card._rt_save_email_usms8_pool([
        card._rt_usms8_entry_slot(first_entry, success_count=1, unusable=True, unusable_reason="old"),
        card._rt_usms8_entry_slot(second_entry, success_count=1, unusable=True, unusable_reason="old"),
    ], active_index=1)

    try:
        reactivated = card._rt_reactivate_email_usms8_pool_orders_since("2026-05-16 23:10:56")
        state = card._rt_load_email_usms8_reuse_state()
    finally:
        card._rt_reset_email_usms8_reuse_state()

    assert reactivated == 2
    assert state["active_index"] == 0
    assert state["entry"]["phone"] == "12637005400"


def test_rt_reactivate_usms8_orders_since_realigns_active_when_already_usable(monkeypatch, tmp_path):
    card = _load_card_module("card_rt_usms8_reactivate_active_idempotent_test")
    monkeypatch.setenv("WEBUI_DATA_DIR", str(tmp_path))
    card._rt_reset_email_usms8_reuse_state()

    first_entry = card.Usms8PhoneEntry(
        phone="12637005400",
        api_url="https://api.sms8.net/api/record?token=first",
        ordernum="26051623105679724",
        country_label="Canada",
    )
    second_entry = card.Usms8PhoneEntry(
        phone="12637005500",
        api_url="https://api.sms8.net/api/record?token=second",
        ordernum="26051623511056988",
        country_label="Canada",
    )
    card._rt_save_email_usms8_pool([
        card._rt_usms8_entry_slot(first_entry, success_count=0),
        card._rt_usms8_entry_slot(second_entry, success_count=0),
    ], active_index=1)

    try:
        reactivated = card._rt_reactivate_email_usms8_pool_orders_since("2026-05-16 23:10:56")
        state = card._rt_load_email_usms8_reuse_state()
    finally:
        card._rt_reset_email_usms8_reuse_state()

    assert reactivated == 0
    assert state["active_index"] == 0
    assert state["entry"]["phone"] == "12637005400"


def test_usms8_extracts_numeric_nested_record_code_without_status_code():
    card = _load_card_module("card_rt_usms8_numeric_code_test")

    payload = {
        "code": 1,
        "msg": "success",
        "data": {
            "code": 735681,
            "code_time": "2026-05-15 13:07:48",
            "expired_date": "2026-05-15 13:17:48",
        },
    }

    assert card._rt_extract_sms_code_from_payload(payload) == "735681"
    assert card._rt_extract_sms_code_from_payload({
        "code": 0,
        "msg": "No verification code.",
        "data": {"code": "", "code_time": "", "expired_date": ""},
    }) == ""


def test_usms8_email_rt_reuses_number_until_success_count_reaches_three(monkeypatch, tmp_path):
    card = _load_card_module("card_rt_usms8_reuse_limit_test")
    calls = []
    monkeypatch.setenv("WEBUI_DATA_DIR", str(tmp_path))

    class FakeService:
        enabled = True

        def __init__(self, **_kwargs):
            pass

        def acquire_phone(self, exclude_prefixes=None):
            idx = len([item for item in calls if item[0] == "acquire"]) + 1
            phone = "15813448407" if idx == 1 else "15813449999"
            calls.append(("acquire", phone, set(exclude_prefixes or set())))
            return card.Usms8PhoneEntry(
                phone=phone,
                api_url=f"https://api.sms8.net/api/record?token={idx}",
                country_label="Canada",
            )

        def wait_for_code(self, entry, **_kwargs):
            calls.append(("wait", entry.phone))
            return "654321"

        def prefix_hint(self, phone):
            return str(phone)[:7]

    monkeypatch.setattr(card, "Usms8PhoneService", FakeService)
    monkeypatch.setattr(card, "_submit_rt_phone", lambda _page, phone, **_kwargs: calls.append(("submit", phone)) or True)
    card._rt_reset_email_usms8_reuse_state()

    try:
        for _ in range(4):
            state = {}
            assert card._rt_submit_email_add_phone_with_usms8(object(), state) is True
            assert card._rt_fetch_usms8_phone_otp(state) == "654321"

        fifth_state = {}
        assert card._rt_submit_email_add_phone_with_usms8(object(), fifth_state) is True
    finally:
        card._rt_reset_email_usms8_reuse_state()

    acquired = [item[1] for item in calls if item[0] == "acquire"]
    submitted = [item[1] for item in calls if item[0] == "submit"]
    assert acquired == ["15813448407", "15813449999"]
    assert submitted == [
        "15813448407",
        "15813448407",
        "15813448407",
        "15813449999",
        "15813449999",
    ]


def test_usms8_email_rt_rebuys_when_success_count_reaches_limit(monkeypatch, tmp_path):
    card = _load_card_module("card_rt_usms8_reuse_at_limit_test")
    calls = []
    monkeypatch.setenv("WEBUI_DATA_DIR", str(tmp_path))

    saved_entry = card.Usms8PhoneEntry(
        phone="15813448407",
        api_url="https://api.sms8.net/api/record?token=saved",
        country_label="Canada",
    )
    card._rt_save_email_usms8_reuse_state(saved_entry, success_count=3)

    class FakeService:
        enabled = True

        def acquire_phone(self, exclude_prefixes=None):
            calls.append(("acquire", set(exclude_prefixes or set())))
            return card.Usms8PhoneEntry(
                phone="15813449999",
                api_url="https://api.sms8.net/api/record?token=new",
                country_label="Canada",
            )

        def prefix_hint(self, phone):
            return str(phone)[:7]

    try:
        state = {}
        entry = card._rt_acquire_reusable_email_usms8_entry(FakeService(), state)
    finally:
        card._rt_reset_email_usms8_reuse_state()

    assert entry.phone == "15813449999"
    assert calls == [("acquire", set())]


def test_usms8_email_rt_uses_all_numbers_from_persisted_batch_before_rebuy(monkeypatch, tmp_path):
    card = _load_card_module("card_rt_usms8_batch_pool_test")
    calls = []
    monkeypatch.setenv("WEBUI_DATA_DIR", str(tmp_path))
    card._rt_reset_email_usms8_reuse_state()

    class FakeService:
        enabled = True

        def acquire_phone_entries(self, exclude_prefixes=None):
            calls.append(("acquire_batch", set(exclude_prefixes or set())))
            return [
                card.Usms8PhoneEntry(
                    phone="15813448407",
                    api_url="https://api.sms8.net/api/record?token=one",
                    country_label="Canada",
                ),
                card.Usms8PhoneEntry(
                    phone="15813449999",
                    api_url="https://api.sms8.net/api/record?token=two",
                    country_label="Canada",
                ),
            ]

        def acquire_phone(self, **_kwargs):
            raise AssertionError("batch-capable service should not fall back to single-number acquire")

        def prefix_hint(self, phone):
            return str(phone)[:7]

    try:
        first_state = {}
        first = card._rt_acquire_reusable_email_usms8_entry(FakeService(), first_state)
        for index in range(3):
            card._rt_mark_email_usms8_code_success(first, f"65432{index}")
        second_state = {}
        second = card._rt_acquire_reusable_email_usms8_entry(FakeService(), second_state)
        persisted = card._rt_load_email_usms8_reuse_state()
    finally:
        card._rt_reset_email_usms8_reuse_state()

    assert first.phone == "15813448407"
    assert second.phone == "15813449999"
    assert calls == [("acquire_batch", set())]
    assert persisted["entry"]["phone"] == "15813449999"
    assert [slot["entry"]["phone"] for slot in persisted["entries"]] == ["15813448407", "15813449999"]
    assert persisted["entries"][0]["success_count"] == 3
    assert persisted["entries"][0]["unusable"] is True
    assert persisted["entries"][0]["unusable_reason"] == "success_count_reached_3"


def test_usms8_email_rt_discarded_number_moves_to_next_persisted_batch_entry(monkeypatch, tmp_path):
    card = _load_card_module("card_rt_usms8_batch_discard_next_test")
    calls = []
    monkeypatch.setenv("WEBUI_DATA_DIR", str(tmp_path))
    card._rt_reset_email_usms8_reuse_state()

    class FakeService:
        enabled = True

        def acquire_phone_entries(self, exclude_prefixes=None):
            calls.append(("acquire_batch", set(exclude_prefixes or set())))
            return [
                card.Usms8PhoneEntry(
                    phone="15813448407",
                    api_url="https://api.sms8.net/api/record?token=one",
                    country_label="Canada",
                ),
                card.Usms8PhoneEntry(
                    phone="15813449999",
                    api_url="https://api.sms8.net/api/record?token=two",
                    country_label="Canada",
                ),
            ]

        def acquire_phone(self, **_kwargs):
            raise AssertionError("discard should use the remaining persisted batch number first")

        def prefix_hint(self, phone):
            return str(phone)[:7]

    try:
        state = {"service": FakeService()}
        first = card._rt_acquire_reusable_email_usms8_entry(state["service"], state)
        card._rt_discard_email_usms8_entry(state, "OpenAI refused this number")
        next_state = {}
        second = card._rt_acquire_reusable_email_usms8_entry(FakeService(), next_state)
        persisted = card._rt_load_email_usms8_reuse_state()
    finally:
        card._rt_reset_email_usms8_reuse_state()

    assert first.phone == "15813448407"
    assert second.phone == "15813449999"
    assert calls == [("acquire_batch", set())]
    assert persisted["entries"][0]["unusable"] is True
    assert persisted["entries"][0]["unusable_reason"] == "OpenAI refused this number"
    assert persisted["entries"][1]["entry"]["phone"] == "15813449999"


def test_usms8_email_rt_excludes_unusable_phone_digits_when_buying_next_batch(monkeypatch, tmp_path):
    card = _load_card_module("card_rt_usms8_exclude_unusable_digits_test")
    calls = []
    monkeypatch.setenv("WEBUI_DATA_DIR", str(tmp_path))
    card._rt_reset_email_usms8_reuse_state()

    old_entry = card.Usms8PhoneEntry(
        phone="15813448407",
        api_url="https://api.sms8.net/api/record?token=old",
        country_label="Canada",
    )
    card._rt_save_email_usms8_reuse_state(old_entry, success_count=3)

    class FakeService:
        enabled = True

        def acquire_phone_entries(self, *, exclude_prefixes=None, exclude_phones=None):
            calls.append((
                "acquire_batch",
                set(exclude_prefixes or set()),
                set(exclude_phones or set()),
            ))
            return [
                card.Usms8PhoneEntry(
                    phone="15813449999",
                    api_url="https://api.sms8.net/api/record?token=new",
                    country_label="Canada",
                )
            ]

    try:
        state = {}
        entry = card._rt_acquire_reusable_email_usms8_entry(FakeService(), state)
        persisted = card._rt_load_email_usms8_reuse_state()
    finally:
        card._rt_reset_email_usms8_reuse_state()

    assert entry.phone == "15813449999"
    assert calls == [("acquire_batch", set(), {"15813448407"})]
    assert persisted["entries"][0]["unusable"] is True
    assert persisted["entries"][0]["unusable_reason"] == "success_count_reached_3"


def test_email_rt_submit_failure_marks_current_number_unusable_without_clearing_pool(monkeypatch, tmp_path):
    card = _load_card_module("card_rt_usms8_submit_failure_pool_marker_test")
    calls = []
    monkeypatch.setenv("WEBUI_DATA_DIR", str(tmp_path))
    card._rt_reset_email_usms8_reuse_state()

    class FakeService:
        enabled = True
        cate_id = "3"

        def acquire_phone_entries(self, *, exclude_prefixes=None, exclude_phones=None):
            calls.append(("acquire_batch", set(exclude_phones or set())))
            return [
                card.Usms8PhoneEntry(
                    phone="15813448407",
                    api_url="https://api.sms8.net/api/record?token=one",
                    country_label="Canada",
                ),
                card.Usms8PhoneEntry(
                    phone="15813449999",
                    api_url="https://api.sms8.net/api/record?token=two",
                    country_label="Canada",
                ),
            ]

        def prefix_hint(self, phone):
            return str(phone)[:7]

    monkeypatch.setattr(card, "Usms8PhoneService", lambda **_kwargs: FakeService())
    monkeypatch.setattr(
        card,
        "_submit_rt_phone",
        lambda _page, phone, **_kwargs: calls.append(("submit", phone)) or False,
    )

    try:
        state = {}
        ok = card._rt_submit_email_add_phone_with_usms8(object(), state)
        persisted = card._rt_load_email_usms8_reuse_state()
    finally:
        card._rt_reset_email_usms8_reuse_state()

    assert ok is False
    assert calls == [("acquire_batch", set()), ("submit", "15813448407")]
    assert [slot["entry"]["phone"] for slot in persisted["entries"]] == ["15813448407", "15813449999"]
    assert persisted["entries"][0]["unusable"] is True
    assert persisted["entries"][0]["unusable_reason"] == "手机号提交失败"
    assert persisted["entries"][1]["unusable"] is False


def test_protocol_usms8_send_non_otp_page_marks_unusable_and_uses_next_batch_phone(monkeypatch, tmp_path):
    card = _load_card_module("card_rt_protocol_usms8_send_non_otp_next_test")
    calls = []
    monkeypatch.setenv("WEBUI_DATA_DIR", str(tmp_path))
    card._rt_reset_email_usms8_reuse_state()

    class FakeService:
        enabled = True
        cate_id = "3"

        def __init__(self, **_kwargs):
            calls.append(("service",))

        def acquire_phone_entries(self, *, exclude_prefixes=None, exclude_phones=None):
            calls.append(("acquire_batch", set(exclude_phones or set())))
            return [
                card.Usms8PhoneEntry(
                    phone="15813448407",
                    api_url="https://api.sms8.net/api/record?token=one",
                    country_label="Canada",
                ),
                card.Usms8PhoneEntry(
                    phone="15813449999",
                    api_url="https://api.sms8.net/api/record?token=two",
                    country_label="Canada",
                ),
            ]

        def wait_for_code(self, entry, **_kwargs):
            calls.append(("wait", entry.phone))
            return "654321"

    class FakeFlow:
        def __init__(self):
            self.sent_phones = []
            self.validated_codes = []

        def _add_phone_send(self, phone):
            self.sent_phones.append(phone)
            if len(self.sent_phones) == 1:
                return {"page": {"type": "add_phone"}, "continue_url": "https://auth.openai.com/add-phone"}
            return {
                "page": {"type": "phone_otp_verification"},
                "continue_url": "https://auth.openai.com/phone-verification",
            }

        def _phone_otp_validate(self, code):
            self.validated_codes.append(code)
            return {"continue_url": "https://auth.openai.com/sign-in-with-chatgpt/codex/consent"}

        def _extract_page_type(self, payload):
            return (payload.get("page") or {}).get("type", "")

        def _extract_continue_url_from_step(self, payload):
            return payload.get("continue_url", "")

        def _normalize_continue_url(self, url):
            return url

    monkeypatch.setattr(card, "Usms8PhoneService", FakeService)
    flow = FakeFlow()
    card._install_protocol_usms8_add_phone_handler(flow)

    try:
        next_url = flow.add_phone_verification_handler(flow, continue_url="https://auth.openai.com/add-phone")
        persisted = card._rt_load_email_usms8_reuse_state()
    finally:
        card._rt_reset_email_usms8_reuse_state()

    assert next_url == "https://auth.openai.com/sign-in-with-chatgpt/codex/consent"
    assert flow.sent_phones == ["+15813448407", "+15813449999"]
    assert flow.validated_codes == ["654321"]
    assert persisted["entries"][0]["unusable"] is True
    assert persisted["entries"][0]["unusable_reason"].startswith("add-phone/send 未进入手机验证码页")
    assert persisted["entries"][1]["success_count"] == 1


def test_protocol_usms8_otp_timeout_marks_unusable_and_uses_next_batch_phone(monkeypatch, tmp_path):
    card = _load_card_module("card_rt_protocol_usms8_otp_timeout_next_test")
    calls = []
    monkeypatch.setenv("WEBUI_DATA_DIR", str(tmp_path))
    card._rt_reset_email_usms8_reuse_state()

    class FakeService:
        enabled = True
        cate_id = "3"

        def __init__(self, **_kwargs):
            calls.append(("service",))

        def acquire_phone_entries(self, *, exclude_prefixes=None, exclude_phones=None):
            calls.append(("acquire_batch", set(exclude_phones or set())))
            return [
                card.Usms8PhoneEntry(
                    phone="15813448407",
                    api_url="https://api.sms8.net/api/record?token=one",
                    country_label="Canada",
                ),
                card.Usms8PhoneEntry(
                    phone="15813449999",
                    api_url="https://api.sms8.net/api/record?token=two",
                    country_label="Canada",
                ),
            ]

        def wait_for_code(self, entry, **_kwargs):
            calls.append(("wait", entry.phone))
            return "" if entry.phone == "15813448407" else "654321"

    class FakeFlow:
        def __init__(self):
            self.sent_phones = []
            self.validated_codes = []

        def _add_phone_send(self, phone):
            self.sent_phones.append(phone)
            return {
                "page": {"type": "phone_otp_verification"},
                "continue_url": "https://auth.openai.com/phone-verification",
            }

        def _phone_otp_validate(self, code):
            self.validated_codes.append(code)
            return {"continue_url": "https://auth.openai.com/sign-in-with-chatgpt/codex/consent"}

        def _extract_page_type(self, payload):
            return (payload.get("page") or {}).get("type", "")

        def _extract_continue_url_from_step(self, payload):
            return payload.get("continue_url", "")

        def _normalize_continue_url(self, url):
            return url

    monkeypatch.setattr(card, "Usms8PhoneService", FakeService)
    flow = FakeFlow()
    card._install_protocol_usms8_add_phone_handler(flow)

    try:
        next_url = flow.add_phone_verification_handler(flow, continue_url="https://auth.openai.com/add-phone")
        persisted = card._rt_load_email_usms8_reuse_state()
    finally:
        card._rt_reset_email_usms8_reuse_state()

    assert next_url == "https://auth.openai.com/sign-in-with-chatgpt/codex/consent"
    assert flow.sent_phones == ["+15813448407", "+15813449999"]
    assert calls == [
        ("service",),
        ("acquire_batch", set()),
        ("wait", "15813448407"),
        ("wait", "15813449999"),
    ]
    assert persisted["entries"][0]["unusable"] is True
    assert persisted["entries"][0]["unusable_reason"] == "手机 OTP 获取超时"
    assert persisted["entries"][1]["success_count"] == 1


def test_protocol_usms8_validate_failure_does_not_count_or_reuse_number(monkeypatch, tmp_path):
    card = _load_card_module("card_rt_protocol_usms8_validate_fail_rebuy_test")
    calls = []
    monkeypatch.setenv("WEBUI_DATA_DIR", str(tmp_path))

    saved_entry = card.Usms8PhoneEntry(
        phone="15813448407",
        api_url="https://api.sms8.net/api/record?token=old",
        country_label="Canada",
    )
    card._rt_save_email_usms8_reuse_state(saved_entry, success_count=2)

    class FakeService:
        enabled = True
        cate_id = "3"

        def __init__(self, **_kwargs):
            calls.append(("service",))

        def acquire_phone(self, exclude_prefixes=None):
            calls.append(("acquire", set(exclude_prefixes or set())))
            return card.Usms8PhoneEntry(
                phone="15813449999",
                api_url="https://api.sms8.net/api/record?token=new",
                country_label="Canada",
            )

        def wait_for_code(self, entry, **_kwargs):
            calls.append(("wait", entry.phone))
            return "654321"

        def prefix_hint(self, phone):
            return str(phone)[:7]

    class FakeFlow:
        def __init__(self):
            self.sent_phones = []
            self.validated_codes = []

        def _add_phone_send(self, phone):
            self.sent_phones.append(phone)
            return {
                "page": {"type": "phone_otp_verification"},
                "continue_url": "https://auth.openai.com/phone-verification",
            }

        def _phone_otp_validate(self, code):
            self.validated_codes.append(code)
            if len(self.validated_codes) == 1:
                raise RuntimeError("phone-otp/validate 失败: 400 - Phone number already in use. Please try again.")
            return {
                "continue_url": "https://auth.openai.com/sign-in-with-chatgpt/codex/consent",
            }

        def _extract_page_type(self, payload):
            return (payload.get("page") or {}).get("type", "")

        def _extract_continue_url_from_step(self, payload):
            return payload.get("continue_url", "")

        def _normalize_continue_url(self, url):
            return url

    monkeypatch.setattr(card, "Usms8PhoneService", FakeService)
    flow = FakeFlow()
    card._install_protocol_usms8_add_phone_handler(flow)

    try:
        next_url = flow.add_phone_verification_handler(flow, continue_url="https://auth.openai.com/add-phone")
        persisted = card._rt_load_email_usms8_reuse_state()
    finally:
        card._rt_reset_email_usms8_reuse_state()

    assert next_url == "https://auth.openai.com/sign-in-with-chatgpt/codex/consent"
    assert flow.sent_phones == ["+15813448407", "+15813449999"]
    assert calls == [
        ("service",),
        ("wait", "15813448407"),
        ("acquire", set()),
        ("wait", "15813449999"),
    ]
    assert persisted["entry"]["phone"] == "15813449999"
    assert persisted["success_count"] == 1


def test_usms8_email_rt_reuse_survives_module_reload(monkeypatch, tmp_path):
    monkeypatch.setenv("WEBUI_DATA_DIR", str(tmp_path))
    first_card = _load_card_module("card_rt_usms8_reuse_persist_first")
    first_calls = []

    class FirstService:
        enabled = True

        def __init__(self, **_kwargs):
            pass

        def acquire_phone(self, exclude_prefixes=None):
            first_calls.append(("acquire", set(exclude_prefixes or set())))
            return first_card.Usms8PhoneEntry(
                phone="15813448407",
                api_url="https://api.sms8.net/api/record?token=first",
                country_label="Canada",
            )

        def wait_for_code(self, entry, **_kwargs):
            first_calls.append(("wait", entry.phone))
            return "654321"

        def prefix_hint(self, phone):
            return str(phone)[:7]

    monkeypatch.setattr(first_card, "Usms8PhoneService", FirstService)
    monkeypatch.setattr(first_card, "_submit_rt_phone", lambda _page, phone, **_kwargs: first_calls.append(("submit", phone)) or True)
    first_card._rt_reset_email_usms8_reuse_state()
    first_state = {}

    assert first_card._rt_submit_email_add_phone_with_usms8(object(), first_state) is True
    assert first_card._rt_fetch_usms8_phone_otp(first_state) == "654321"

    second_card = _load_card_module("card_rt_usms8_reuse_persist_second")
    second_calls = []

    class SecondService:
        enabled = True

        def __init__(self, **_kwargs):
            pass

        def acquire_phone(self, exclude_prefixes=None):
            second_calls.append(("acquire", set(exclude_prefixes or set())))
            return second_card.Usms8PhoneEntry(
                phone="15813449999",
                api_url="https://api.sms8.net/api/record?token=second",
                country_label="Canada",
            )

        def wait_for_code(self, entry, **_kwargs):
            second_calls.append(("wait", entry.phone))
            return "111222"

        def prefix_hint(self, phone):
            return str(phone)[:7]

    monkeypatch.setattr(second_card, "Usms8PhoneService", SecondService)
    monkeypatch.setattr(second_card, "_submit_rt_phone", lambda _page, phone, **_kwargs: second_calls.append(("submit", phone)) or True)

    second_state = {}
    assert second_card._rt_submit_email_add_phone_with_usms8(object(), second_state) is True

    assert second_calls == [("submit", "15813448407")]


def test_email_rt_add_phone_uses_usms8_without_herosms(monkeypatch, tmp_path):
    card = _load_card_module("card_rt_email_add_phone_usms8_test")
    calls = []
    monkeypatch.setenv("WEBUI_DATA_DIR", str(tmp_path))
    card._rt_reset_email_usms8_reuse_state()

    class FakeService:
        def __init__(self, **_kwargs):
            self.enabled = True

        def acquire_phone(self, exclude_prefixes=None):
            calls.append(("acquire", set(exclude_prefixes or set())))
            return card.Usms8PhoneEntry(
                phone="15813448407",
                api_url="https://api.sms8.net/api/record?token=order-token",
                country_label="Canada",
            )

    monkeypatch.setattr(card, "Usms8PhoneService", FakeService)
    monkeypatch.setattr(
        card,
        "_submit_rt_phone",
        lambda _page, phone, **kwargs: calls.append(("submit", phone, kwargs.get("country_label"))) or True,
    )

    state = {}
    ok = card._rt_submit_email_add_phone_with_usms8(object(), state)

    assert ok is True
    assert state["entry"].phone == "15813448407"
    assert calls == [("acquire", set()), ("submit", "15813448407", "Canada")]


def test_email_add_phone_page_submits_usms8_before_authorize_retry(monkeypatch, tmp_path):
    card = _load_card_module("card_rt_email_add_phone_priority_test")
    calls = []
    monkeypatch.setenv("WEBUI_DATA_DIR", str(tmp_path))
    monkeypatch.setenv("USMS8_RT_ADD_PHONE_ENABLED", "1")

    class FakePage:
        url = "https://auth.openai.com/add-phone"

        def query_selector(self, *_args, **_kwargs):
            return None

        def evaluate(self, *_args, **_kwargs):
            return []

    monkeypatch.setattr(card, "_safe_screenshot", lambda *_args, **_kwargs: None)
    monkeypatch.setattr(card, "_rt_has_phone_request_rate_limit", lambda _page: False)
    monkeypatch.setattr(
        card,
        "_rt_submit_email_add_phone_with_usms8",
        lambda *_args, **_kwargs: calls.append("usms8") or True,
    )
    monkeypatch.setattr(
        card,
        "_retry_rt_authorize_after_add_phone",
        lambda *_args, **_kwargs: calls.append("authorize") or "moved",
    )

    outcome = card._rt_handle_add_phone_page(
        FakePage(),
        auth_url="https://auth.openai.com/oauth/authorize",
        code_captured={"url": ""},
        login_identifier_type="email",
        email_add_phone_state={},
        proxy_url="",
    )

    assert outcome == "submitted"
    assert calls == ["usms8"]


def test_browser_email_add_phone_uses_manual_pool_before_usms8(monkeypatch, tmp_path):
    card = _load_card_module("card_rt_browser_manual_add_phone_first_test")
    from webui.backend.db import get_db
    from webui.backend import manual_phone_otp

    calls = []
    monkeypatch.setenv("WEBUI_DATA_DIR", str(tmp_path))
    monkeypatch.setenv("MANUAL_PHONE_OTP_ENABLED", "1")
    monkeypatch.setenv("USMS8_RT_ADD_PHONE_ENABLED", "1")
    get_db().set_runtime_json(manual_phone_otp.RUNTIME_KEY, {
        "entries": [
            {
                "phone": "3522567485",
                "sms_url": "http://sms.example/manual-browser",
                "country_code": "1",
                "country_label": "United States",
                "success_count": 0,
                "unusable": False,
                "seen_codes": [],
            }
        ],
        "active_index": 0,
    })

    class FakePage:
        url = "https://auth.openai.com/add-phone"

        def query_selector(self, *_args, **_kwargs):
            return None

        def evaluate(self, *_args, **_kwargs):
            return []

    monkeypatch.setattr(card, "_safe_screenshot", lambda *_args, **_kwargs: None)
    monkeypatch.setattr(card, "_rt_has_phone_request_rate_limit", lambda _page: False)
    monkeypatch.setattr(
        card,
        "_submit_rt_phone",
        lambda _page, phone, **kwargs: calls.append(("manual_submit", phone, kwargs.get("log_label"))) or True,
    )
    monkeypatch.setattr(
        card,
        "_rt_submit_email_add_phone_with_usms8",
        lambda *_args, **_kwargs: (_ for _ in ()).throw(AssertionError("usms8 should not run")),
    )

    state = {}
    outcome = card._rt_handle_add_phone_page(
        FakePage(),
        auth_url="https://auth.openai.com/oauth/authorize",
        code_captured={"url": ""},
        login_identifier_type="email",
        email_add_phone_state=state,
        proxy_url="",
    )

    assert outcome == "submitted"
    assert calls == [("manual_submit", "+13522567485", "手动手机号提交")]
    assert state["phone_provider"] == "manual"
    assert state["entry"]["phone"] == "3522567485"


def test_browser_email_add_phone_manual_pool_exhaustion_stops_usms8(monkeypatch, tmp_path):
    card = _load_card_module("card_rt_browser_manual_add_phone_exhausted_test")
    from webui.backend.db import get_db
    from webui.backend import manual_phone_otp

    monkeypatch.setenv("WEBUI_DATA_DIR", str(tmp_path))
    monkeypatch.setenv("MANUAL_PHONE_OTP_ENABLED", "1")
    monkeypatch.setenv("USMS8_RT_ADD_PHONE_ENABLED", "1")
    get_db().set_runtime_json(manual_phone_otp.RUNTIME_KEY, {
        "entries": [
            {
                "phone": "3522567485",
                "sms_url": "http://sms.example/exhausted-browser",
                "country_code": "1",
                "country_label": "United States",
                "success_count": 3,
                "unusable": True,
                "unusable_reason": "success_count_reached_3",
                "seen_codes": [],
            }
        ],
        "active_index": 0,
    })

    class FakePage:
        url = "https://auth.openai.com/add-phone"

        def query_selector(self, *_args, **_kwargs):
            return None

        def evaluate(self, *_args, **_kwargs):
            return []

    monkeypatch.setattr(card, "_safe_screenshot", lambda *_args, **_kwargs: None)
    monkeypatch.setattr(card, "_rt_has_phone_request_rate_limit", lambda _page: False)
    monkeypatch.setattr(
        card,
        "_rt_submit_email_add_phone_with_usms8",
        lambda *_args, **_kwargs: (_ for _ in ()).throw(AssertionError("usms8 should not run")),
    )

    with pytest.raises(SystemExit) as exc:
        card._rt_handle_add_phone_page(
            FakePage(),
            auth_url="https://auth.openai.com/oauth/authorize",
            code_captured={"url": ""},
            login_identifier_type="email",
            email_add_phone_state={},
            proxy_url="",
        )

    assert str(exc.value) == "manual_phone_otp_exhausted"


def test_browser_manual_phone_submit_failure_keeps_number_usable(monkeypatch, tmp_path):
    card = _load_card_module("card_rt_browser_manual_submit_failure_keeps_test")
    from webui.backend.db import get_db
    from webui.backend import manual_phone_otp

    monkeypatch.setenv("WEBUI_DATA_DIR", str(tmp_path))
    get_db().set_runtime_json(manual_phone_otp.RUNTIME_KEY, {
        "entries": [
            {
                "phone": "3105988996",
                "sms_url": "http://sms.example/manual-submit-fail",
                "country_code": "1",
                "country_label": "United States",
                "success_count": 1,
                "unusable": False,
                "seen_codes": ["448627"],
            }
        ],
        "active_index": 0,
    })
    monkeypatch.setattr(card, "_submit_rt_phone", lambda *_args, **_kwargs: False)

    state = {}
    ok = card._rt_submit_email_add_phone_with_manual_pool(object(), state)

    persisted = get_db().get_runtime_json(manual_phone_otp.RUNTIME_KEY, {})
    assert ok is False
    assert persisted["entries"][0]["phone"] == "3105988996"
    assert persisted["entries"][0]["success_count"] == 1
    assert persisted["entries"][0]["unusable"] is False
    assert "entry" not in state


def test_phone_max_accounts_message_has_specific_terminal_reason(monkeypatch, tmp_path):
    card = _load_card_module("card_rt_manual_max_accounts_unusable_test")

    message = (
        "add-phone/send 失败: 403 - {\"error\":{\"message\":"
        "\"This phone number is already linked to the maximum number of accounts.\"}}"
    )

    reason = card._rt_phone_terminal_failure_reason(message)
    assert card._rt_is_phone_max_accounts_text(message) is True
    assert card._rt_is_phone_already_in_use_text(message) is False
    assert reason.startswith("OpenAI 提示手机号绑定数达到上限:")


def test_manual_phone_discard_syncs_runner_snapshot(monkeypatch, tmp_path):
    card = _load_card_module("card_rt_manual_snapshot_sync_test")
    from webui.backend.db import get_db
    from webui.backend import manual_phone_otp

    monkeypatch.setenv("WEBUI_DATA_DIR", str(tmp_path / "db"))
    snapshot_path = tmp_path / "manual_phone_otp_pool.json"
    entries = [
        {
            "phone": "2164578054",
            "sms_url": "http://sms.example/one",
            "country_code": "1",
            "country_label": "United States",
            "success_count": 0,
            "unusable": False,
            "seen_codes": [],
        },
        {
            "phone": "5159839340",
            "sms_url": "http://sms.example/two",
            "country_code": "1",
            "country_label": "United States",
            "success_count": 0,
            "unusable": False,
            "seen_codes": [],
        },
    ]
    state = manual_phone_otp.pool_state(entries, active_index=0)
    get_db().set_runtime_json(manual_phone_otp.RUNTIME_KEY, state)
    snapshot_path.write_text(json.dumps(state, ensure_ascii=False), encoding="utf-8")
    monkeypatch.setenv("MANUAL_PHONE_OTP_POOL_PATH", str(snapshot_path))

    runtime_state = {}
    entry = card._rt_acquire_manual_phone_otp_entry(runtime_state)
    assert entry["phone"] == "2164578054"

    card._rt_discard_manual_phone_otp_entry(
        runtime_state,
        "OpenAI 提示手机号已被使用: add-phone/send 失败",
    )

    persisted = get_db().get_runtime_json(manual_phone_otp.RUNTIME_KEY, {})
    snapshot = json.loads(snapshot_path.read_text(encoding="utf-8"))
    assert persisted["entries"][0]["unusable"] is True
    assert snapshot["entries"][0]["unusable"] is True
    assert snapshot["entries"][0]["unusable_reason"].startswith("OpenAI 提示手机号已被使用")


def test_email_add_phone_otp_fetch_uses_manual_provider(monkeypatch):
    card = _load_card_module("card_rt_browser_manual_phone_otp_fetch_test")
    calls = []
    state = {
        "phone_provider": "manual",
        "entry": {
            "phone": "3522567485",
            "sms_url": "http://sms.example/manual-browser",
        },
    }

    monkeypatch.setattr(
        card,
        "_rt_fetch_manual_phone_otp",
        lambda got_state, ignored_codes=None: calls.append(("manual", got_state is state, set(ignored_codes or []))) or "456789",
    )
    monkeypatch.setattr(
        card,
        "_rt_fetch_usms8_phone_otp",
        lambda *_args, **_kwargs: (_ for _ in ()).throw(AssertionError("usms8 OTP should not run")),
    )

    assert card._rt_fetch_email_add_phone_otp(state, ignored_codes={"111111"}) == "456789"
    assert calls == [("manual", True, {"111111"})]


def test_external_rt_add_phone_skips_sms_and_fails_fast(monkeypatch, tmp_path):
    card = _load_card_module("card_rt_external_add_phone_skip_sms_test")
    calls = []
    monkeypatch.setenv("WEBUI_DATA_DIR", str(tmp_path))
    monkeypatch.setenv("WEBUI_EXTERNAL_RT_SKIP_ADD_PHONE", "1")
    monkeypatch.setenv("USMS8_RT_ADD_PHONE_ENABLED", "1")

    class FakePage:
        url = "https://auth.openai.com/add-phone"

        def query_selector(self, *_args, **_kwargs):
            return None

        def evaluate(self, *_args, **_kwargs):
            return []

    monkeypatch.setattr(card, "_safe_screenshot", lambda *_args, **_kwargs: None)
    monkeypatch.setattr(card, "_rt_has_phone_request_rate_limit", lambda _page: False)
    monkeypatch.setattr(
        card,
        "_rt_submit_email_add_phone_with_usms8",
        lambda *_args, **_kwargs: calls.append("usms8") or True,
    )
    monkeypatch.setattr(
        card,
        "_retry_rt_authorize_after_add_phone",
        lambda *_args, **_kwargs: calls.append("authorize") or "moved",
    )

    outcome = card._rt_handle_add_phone_page(
        FakePage(),
        auth_url="https://auth.openai.com/oauth/authorize",
        code_captured={"url": ""},
        login_identifier_type="email",
        email_add_phone_state={},
        proxy_url="",
    )

    assert outcome == "failed"
    assert calls == []


def test_email_add_phone_success_persists_bound_usms8_phone(monkeypatch, tmp_path):
    monkeypatch.setenv("WEBUI_DATA_DIR", str(tmp_path))
    card = _load_card_module("card_rt_email_add_phone_persist_phone_test")
    from webui.backend.db import get_db

    db = get_db()
    db.clear_runtime_data()
    db.add_registered_account({"email": "bound-phone@example.com", "session_token": "sess"})
    entry = card.Usms8PhoneEntry(
        phone="15813448407",
        api_url="https://api.sms8.net/api/record?token=t",
        country_label="Canada",
    )

    assert card._rt_persist_email_bound_usms8_phone(
        "bound-phone@example.com",
        {"entry": entry, "service": object()},
    ) is True

    account = db.find_latest_registered_account("bound-phone@example.com")
    assert account["phone_number"] == "+15813448407"


def test_rt_add_phone_rate_limit_is_not_treated_as_sms_verification_page():
    card = _load_card_module("card_rt_add_phone_rate_limit_detection_test")

    class FakePage:
        url = "https://auth.openai.com/add-phone"

        def inner_text(self, *_args, **_kwargs):
            return (
                "Phone number required "
                "You've made too many phone verification requests. Please try again later."
            )

    page = FakePage()

    assert card._rt_has_phone_request_rate_limit(page) is True
    assert card._rt_is_phone_verification_page(page) is False


def test_rt_manual_phone_rate_limit_waits_and_skips_to_next_number(monkeypatch, tmp_path):
    card = _load_card_module("card_rt_manual_phone_rate_limit_sleep_test")
    from webui.backend.db import get_db
    from webui.backend import manual_phone_otp

    calls = []
    monkeypatch.setenv("WEBUI_DATA_DIR", str(tmp_path))
    get_db().set_runtime_json(manual_phone_otp.RUNTIME_KEY, {
        "entries": [
            {
                "phone": "5174027770",
                "sms_url": "http://sms.example/first",
                "country_code": "1",
                "country_label": "United States",
                "success_count": 0,
                "unusable": False,
                "seen_codes": [],
            },
            {
                "phone": "5172047466",
                "sms_url": "http://sms.example/second",
                "country_code": "1",
                "country_label": "United States",
                "success_count": 0,
                "unusable": False,
                "seen_codes": [],
            },
        ],
        "active_index": 0,
    })
    state = {"entry": {"phone": "5174027770", "sms_url": "http://sms.example/first"}}

    monkeypatch.setattr(card.time, "sleep", lambda seconds: calls.append(("sleep", seconds)))
    monkeypatch.setattr(
        card,
        "_submit_rt_phone",
        lambda _page, phone, **_kwargs: calls.append(("submit", phone)) or True,
    )

    ok = card._rt_retry_manual_phone_after_rate_limit(object(), state)

    assert ok is True
    assert calls == [("sleep", 180), ("submit", "+15172047466")]
    assert state["entry"]["phone"] == "5172047466"
    persisted = get_db().get_runtime_json(manual_phone_otp.RUNTIME_KEY, {})
    assert persisted["entries"][0]["unusable"] is False
    assert persisted["entries"][0].get("unusable_reason", "") == ""
    assert persisted["active_index"] == 1
    next_state = {}
    assert card._rt_acquire_manual_phone_otp_entry(next_state)["phone"] == "5172047466"


def test_rt_add_phone_rate_limit_switches_to_next_usms8_number(monkeypatch, tmp_path):
    card = _load_card_module("card_rt_add_phone_rate_limit_next_number_test")
    calls = []
    monkeypatch.setenv("WEBUI_DATA_DIR", str(tmp_path))

    first_entry = card.Usms8PhoneEntry(
        phone="15813448407",
        api_url="https://api.sms8.net/api/record?token=old",
        country_label="Canada",
    )
    second_entry = card.Usms8PhoneEntry(
        phone="15813449999",
        api_url="https://api.sms8.net/api/record?token=next",
        country_label="Canada",
    )
    card._rt_save_email_usms8_pool([
        card._rt_usms8_entry_slot(first_entry, success_count=1),
        card._rt_usms8_entry_slot(second_entry, success_count=0),
    ])

    class FakeService:
        enabled = True

        def __init__(self, **_kwargs):
            pass

        def acquire_phone(self, exclude_prefixes=None):
            raise AssertionError("rate limit should use the next persisted batch number first")

        def prefix_hint(self, phone):
            return str(phone)[:7]

    monkeypatch.setattr(card, "Usms8PhoneService", FakeService)
    monkeypatch.setattr(
        card,
        "_submit_rt_phone",
        lambda _page, phone, **_kwargs: calls.append(("submit", phone)) or True,
    )
    monkeypatch.setattr(card.time, "sleep", lambda seconds: calls.append(("sleep", seconds)))

    state = {"entry": first_entry, "service": FakeService()}
    ok = card._rt_retry_same_usms8_phone_after_rate_limit(object(), state)

    assert ok is True
    assert calls == [("sleep", 180), ("submit", "15813449999")]
    assert state["entry"].phone == "15813449999"
    persisted = card._rt_load_email_usms8_reuse_state()
    assert persisted["entry"]["phone"] == "15813449999"
    assert persisted["entries"][0]["unusable"] is True
    assert persisted["entries"][0]["unusable_reason"] == "OpenAI 请求过多"


def test_rt_add_phone_rate_limit_buys_new_batch_when_no_next_number(monkeypatch, tmp_path):
    card = _load_card_module("card_rt_add_phone_rate_limit_buy_next_batch_test")
    calls = []
    monkeypatch.setenv("WEBUI_DATA_DIR", str(tmp_path))

    entry = card.Usms8PhoneEntry(
        phone="15813448407",
        api_url="https://api.sms8.net/api/record?token=old",
        country_label="Canada",
    )
    card._rt_save_email_usms8_reuse_state(entry, success_count=2)

    class FakeService:
        enabled = True

        def acquire_phone_entries(self, *, exclude_prefixes=None, exclude_phones=None):
            calls.append(("acquire_batch", set(exclude_phones or set())))
            return [
                card.Usms8PhoneEntry(
                    phone="15813449999",
                    api_url="https://api.sms8.net/api/record?token=new",
                    country_label="Canada",
                )
            ]

        def prefix_hint(self, phone):
            return str(phone)[:7]

    monkeypatch.setattr(
        card,
        "_submit_rt_phone",
        lambda _page, phone, **_kwargs: calls.append(("submit", phone)) or True,
    )
    monkeypatch.setattr(card.time, "sleep", lambda seconds: calls.append(("sleep", seconds)))

    state = {"entry": entry, "service": FakeService(), "phone_rate_limit_failures": 2}
    ok = card._rt_retry_same_usms8_phone_after_rate_limit(object(), state)

    assert ok is True
    assert calls == [("sleep", 180), ("acquire_batch", {"15813448407"}), ("submit", "15813449999")]
    assert state["entry"].phone == "15813449999"
    persisted = card._rt_load_email_usms8_reuse_state()
    assert persisted["entry"]["phone"] == "15813449999"
    assert persisted["entries"][0]["unusable"] is True
    assert persisted["entries"][0]["unusable_reason"] == "OpenAI 请求过多"


def test_rt_click_email_resend_clicks_openai_resend_button(monkeypatch):
    card = _load_card_module("card_rt_email_resend_test")
    calls = {"clicked": 0}

    class FakeButton:
        def is_visible(self):
            return True

        def click(self):
            calls["clicked"] += 1

    class FakePage:
        def query_selector(self, selector):
            if selector == 'button:has-text("Resend email")':
                return FakeButton()
            return None

    monkeypatch.setattr(card.time, "sleep", lambda _seconds: None)

    assert card._rt_click_email_resend(FakePage()) is True
    assert calls["clicked"] == 1


def test_oauth_failure_classifies_email_otp_rejected_before_no_callback():
    log = "      [RT] email OTP 被拒，点击 Resend email 重新取码\n      [RT] 未捕获到 callback URL"

    assert pipeline._classify_oauth_failure(log) == "otp_rejected"


def test_rt_auth_retry_error_page_is_detected_and_clicks_try_again(monkeypatch):
    card = _load_card_module("card_rt_auth_retry_page_test")
    calls = {"clicked": 0}

    class FakeButton:
        def is_visible(self):
            return True

        def click(self):
            calls["clicked"] += 1

    class FakePage:
        url = "https://auth.openai.com/log-in/password"

        def inner_text(self, *_args, **_kwargs):
            return "Oops, an error occurred! Unknown error: {} Try again"

        def query_selector(self, selector):
            if selector == 'button:has-text("Try again")':
                return FakeButton()
            return None

    monkeypatch.setattr(card.time, "sleep", lambda _seconds: None)

    page = FakePage()
    assert card._rt_is_auth_retry_error_page(page) is True
    assert card._rt_click_auth_retry(page, log_label="测试重试") is True
    assert calls["clicked"] == 1


def test_rt_auth_timeout_error_page_is_separate_from_generic_retry():
    card = _load_card_module("card_rt_auth_timeout_retry_page_test")

    class FakePage:
        url = "https://auth.openai.com/log-in"

        def inner_text(self, *_args, **_kwargs):
            return "Operation timed out. Try again"

    page = FakePage()

    assert card._rt_is_auth_retry_error_page(page) is True
    assert card._rt_is_auth_timeout_error_page(page) is True


def test_payment_poll_retries_past_sixty_second_timeout_until_terminal_state(monkeypatch):
    card = _load_card_module("card_payment_poll_timeout_retry_test")
    calls = {"get": 0}

    class FakeResponse:
        status_code = 200
        text = "{}"

        def __init__(self, payload):
            self._payload = payload

        def json(self):
            return self._payload

    class FakeSession:
        def get(self, *_args, **_kwargs):
            calls["get"] += 1
            if calls["get"] <= 31:
                return FakeResponse({
                    "state": "processing",
                    "payment_object_status": "processing",
                })
            return FakeResponse({
                "state": "succeeded",
                "payment_object_status": "succeeded",
                "return_url": "https://chatgpt.com/",
            })

    monkeypatch.setattr(card.time, "sleep", lambda _seconds: None)

    result = card.poll_result(FakeSession(), "pk_test", "cs_test")

    assert result["state"] == "succeeded"
    assert calls["get"] == 32


def test_oauth_failure_classifies_auth_retry_error_before_no_callback():
    log = "      [RT] auth 错误页，点击重试\n      [RT] 未捕获到 callback URL"

    assert pipeline._classify_oauth_failure(log) == "auth_retry_error"


def test_oauth_failure_classifies_usms8_prefix_exhausted_before_add_phone_blocked():
    log = (
        "      [RT-USMS8-PROTOCOL] usms8_prefix_exhausted: "
        "suspicious behavior 熔断后 prefix 配置项已无可用前缀，停止本任务\n"
        "      [RT] 当前页面仍在 /add-phone"
    )

    assert pipeline._classify_oauth_failure(log) == "usms8_prefix_exhausted"


def test_oauth_failure_classifies_manual_phone_otp_exhausted_before_add_phone_blocked():
    log = (
        "      [RT-MANUAL-PHONE] manual_phone_otp_exhausted: "
        "手动接码池已无可用手机号，停止本任务\n"
        "      [RT] 当前页面仍在 /add-phone"
    )

    assert pipeline._classify_oauth_failure(log) == "manual_phone_otp_exhausted"


def test_rt_auth_retry_state_ignores_last_submitted_otp():
    card = _load_card_module("card_rt_auth_retry_state_test")
    email_ignored = {"111111"}
    phone_ignored = set()

    card._rt_mark_last_codes_ignored_after_auth_retry(
        email_ignored,
        "222222",
        phone_ignored,
        "333333",
    )

    assert email_ignored == {"111111", "222222"}
    assert phone_ignored == {"333333"}


def test_external_rt_success_creates_inventory_account(monkeypatch, tmp_path):
    from webui.backend.db import Database

    db = Database(tmp_path / "webui.db")
    monkeypatch.setattr(pipeline, "get_db", lambda: db)
    monkeypatch.setattr(
        pipeline,
        "_load_external_rt_context",
        lambda _path: ({}, "http://proxy.local:8080", "client-id"),
    )
    monkeypatch.setattr(
        pipeline,
        "_exchange_rt_with_classification",
        lambda email, password, mail_cfg, proxy_url, **kwargs: ("rt-created", ""),
    )

    result = pipeline.external_rt_for_email("pay.json", "Outside@iCloud.com", "zdl6630441..")

    row = db.find_latest_registered_account("outside@icloud.com")
    oauth = db.load_oauth_status_map()["outside@icloud.com"]
    assert result["status"] == "succeeded"
    assert result["id"] == row["id"]
    assert row["password"] == "zdl6630441.."
    assert row["refresh_token"] == "rt-created"
    assert oauth["status"] == "succeeded"


def test_external_rt_icloud_forces_forwarding_email_otp(monkeypatch, tmp_path):
    from webui.backend.db import Database

    db = Database(tmp_path / "webui.db")
    seen = {}
    monkeypatch.setattr(pipeline, "get_db", lambda: db)
    monkeypatch.setattr(
        pipeline,
        "_load_external_rt_context",
        lambda _path: ({}, "", "client-id"),
    )
    monkeypatch.delenv("WEBUI_EMAIL_OTP_SOURCE", raising=False)
    monkeypatch.delenv("WEBUI_EMAIL_OTP_URL", raising=False)
    monkeypatch.setattr(pipeline, "_webui_email_otp_url", lambda: "http://127.0.0.1:8765/api/run/email-otp/latest?token=t")

    def fake_exchange(email, password, mail_cfg, proxy_url, **kwargs):
        import os

        seen["email"] = email
        seen["source"] = os.environ.get("WEBUI_EMAIL_OTP_SOURCE")
        seen["url"] = os.environ.get("WEBUI_EMAIL_OTP_URL")
        return "rt-icloud", ""

    monkeypatch.setattr(pipeline, "_exchange_rt_with_classification", fake_exchange)

    result = pipeline.external_rt_for_email("pay.json", "Alias@iCloud.com", "zdl6630441..")

    assert result["status"] == "succeeded"
    assert seen == {
        "email": "alias@icloud.com",
        "source": "icloud",
        "url": "http://127.0.0.1:8765/api/run/email-otp/latest?token=t",
    }


def test_external_rt_icloud_disables_add_phone_sms_env(monkeypatch, tmp_path):
    from webui.backend.db import Database

    db = Database(tmp_path / "webui.db")
    seen = {}
    monkeypatch.setattr(pipeline, "get_db", lambda: db)
    monkeypatch.setattr(
        pipeline,
        "_load_external_rt_context",
        lambda _path: ({}, "", "client-id"),
    )
    monkeypatch.setattr(pipeline, "_webui_email_otp_url", lambda: "")
    monkeypatch.setenv("OPENAI_PHONE_NUMBER", "+15813448407")
    monkeypatch.setenv("OPENAI_PHONE_OTP", "123456")
    monkeypatch.setenv("OPENAI_PHONE_OTP_CMD", "echo 123456")
    monkeypatch.setenv("USMS8_RT_ADD_PHONE_ENABLED", "1")

    def fake_exchange(email, password, mail_cfg, proxy_url, **kwargs):
        import os

        seen["external"] = os.environ.get("WEBUI_EXTERNAL_RT_ONLY")
        seen["skip_add_phone"] = os.environ.get("WEBUI_EXTERNAL_RT_SKIP_ADD_PHONE")
        seen["phone_number"] = os.environ.get("OPENAI_PHONE_NUMBER")
        seen["phone_otp"] = os.environ.get("OPENAI_PHONE_OTP")
        seen["phone_otp_cmd"] = os.environ.get("OPENAI_PHONE_OTP_CMD")
        seen["usms8"] = os.environ.get("USMS8_RT_ADD_PHONE_ENABLED")
        return "", "external_rt_add_phone_skipped"

    monkeypatch.setattr(pipeline, "_exchange_rt_with_classification", fake_exchange)

    result = pipeline.external_rt_for_email("pay.json", "SkipPhone@iCloud.com", "zdl6630441..")

    assert result["status"] == "add_phone_skipped"
    assert result["fail_reason"] == "external_rt_add_phone_skipped"
    assert seen == {
        "external": "1",
        "skip_add_phone": "1",
        "phone_number": "",
        "phone_otp": "",
        "phone_otp_cmd": "",
        "usms8": "0",
    }
    assert os.environ["OPENAI_PHONE_NUMBER"] == "+15813448407"
    assert os.environ["USMS8_RT_ADD_PHONE_ENABLED"] == "1"


def test_external_rt_targets_counts_add_phone_as_skip(monkeypatch):
    monkeypatch.setattr(
        pipeline,
        "external_rt_for_email",
        lambda _cfg, email, _password="": {
            "status": "add_phone_skipped",
            "email": email,
            "fail_reason": "external_rt_add_phone_skipped",
        },
    )

    result = pipeline.external_rt_targets("pay.json", ["skip@icloud.com"], password="zdl6630441..")

    assert result["ok"] == 0
    assert result["skip"] == 1
    assert result["fail"] == 0


def test_external_rt_targets_stops_when_usms8_prefixes_exhausted(monkeypatch):
    calls = []

    def fake_external_rt(_cfg, email, _password=""):
        calls.append(email)
        return {
            "status": "no_rt",
            "email": email,
            "fail_reason": "usms8_prefix_exhausted",
        }

    monkeypatch.setattr(pipeline, "external_rt_for_email", fake_external_rt)

    result = pipeline.external_rt_targets(
        "pay.json",
        ["first@icloud.com", "second@icloud.com"],
        password="zdl6630441..",
    )

    assert calls == ["first@icloud.com"]
    assert result["ok"] == 0
    assert result["skip"] == 0
    assert result["fail"] == 1


def test_external_rt_targets_stops_when_manual_phone_pool_exhausted(monkeypatch):
    calls = []

    def fake_external_rt(_cfg, email, _password=""):
        calls.append(email)
        return {
            "status": "no_rt",
            "email": email,
            "fail_reason": "manual_phone_otp_exhausted",
        }

    monkeypatch.setattr(pipeline, "external_rt_for_email", fake_external_rt)

    result = pipeline.external_rt_targets(
        "pay.json",
        ["first@icloud.com", "second@icloud.com"],
        password="zdl6630441..",
    )

    assert calls == ["first@icloud.com"]
    assert result["ok"] == 0
    assert result["skip"] == 0
    assert result["fail"] == 1


def test_rt_only_targets_stops_when_usms8_prefixes_exhausted(monkeypatch):
    calls = []

    def fake_rt_only(_cfg, email):
        calls.append(email)
        return {
            "status": "no_rt",
            "email": email,
            "fail_reason": "usms8_prefix_exhausted",
        }

    monkeypatch.setattr(pipeline, "rt_only_for_email", fake_rt_only)

    result = pipeline.rt_only_targets("pay.json", ["first@icloud.com", "second@icloud.com"])

    assert calls == ["first@icloud.com"]
    assert result["ok"] == 0
    assert result["skip"] == 0
    assert result["fail"] == 1


def test_rt_only_targets_stops_when_manual_phone_pool_exhausted(monkeypatch):
    calls = []

    def fake_rt_only(_cfg, email):
        calls.append(email)
        return {
            "status": "no_rt",
            "email": email,
            "fail_reason": "manual_phone_otp_exhausted",
        }

    monkeypatch.setattr(pipeline, "rt_only_for_email", fake_rt_only)

    result = pipeline.rt_only_targets("pay.json", ["first@icloud.com", "second@icloud.com"])

    assert calls == ["first@icloud.com"]
    assert result["ok"] == 0
    assert result["skip"] == 0
    assert result["fail"] == 1


def test_external_rt_context_loads_without_name_error(monkeypatch, tmp_path):
    fake_card = types.ModuleType("card")
    fake_card._build_proxy_url_from_cfg = lambda value: f"proxy://{value or 'none'}"
    fake_card._codex_oauth_client_id_from_config = lambda _cfg: "client-id"
    monkeypatch.setitem(sys.modules, "card", fake_card)
    cfg = tmp_path / "pay.json"
    cfg.write_text('{"proxy":"p1","mail":{"source":"inline"}}', encoding="utf-8")

    mail_cfg, proxy_url, client_id = pipeline._load_external_rt_context(str(cfg))

    assert isinstance(mail_cfg, dict)
    assert proxy_url == "proxy://p1"
    assert client_id == "client-id"


def test_external_rt_invalid_password_skips_without_inventory_row(monkeypatch, tmp_path):
    from webui.backend.db import Database

    db = Database(tmp_path / "webui.db")
    monkeypatch.setattr(pipeline, "get_db", lambda: db)
    monkeypatch.setattr(
        pipeline,
        "_load_external_rt_context",
        lambda _path: ({}, "", "client-id"),
    )
    monkeypatch.setattr(
        pipeline,
        "_exchange_rt_with_classification",
        lambda email, password, mail_cfg, proxy_url, **kwargs: ("", "invalid_password"),
    )

    result = pipeline.external_rt_for_email("pay.json", "wrong@icloud.com", "zdl6630441..")

    oauth = db.load_oauth_status_map()["wrong@icloud.com"]
    assert result["status"] == "invalid_password"
    assert db.find_latest_registered_account("wrong@icloud.com") == {}
    assert oauth["status"] == "dead"
    assert oauth["fail_reason"] == "invalid_password"
