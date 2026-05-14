from __future__ import annotations

import importlib.util
import sys
import types
from pathlib import Path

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


def test_oauth_failure_classifies_auth_retry_error_before_no_callback():
    log = "      [RT] auth 错误页，点击重试\n      [RT] 未捕获到 callback URL"

    assert pipeline._classify_oauth_failure(log) == "auth_retry_error"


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
