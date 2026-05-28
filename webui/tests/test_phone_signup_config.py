from __future__ import annotations

import importlib.util
import json
import sys
import types
from pathlib import Path

import pytest


def _load_reg_module(name: str, filename: str):
    repo_root = Path(__file__).resolve().parents[2]
    reg_dir = repo_root / "CTF-reg"
    if str(reg_dir) not in sys.path:
        sys.path.insert(0, str(reg_dir))
    module_path = reg_dir / filename
    spec = importlib.util.spec_from_file_location(name, module_path)
    module = importlib.util.module_from_spec(spec)
    assert spec.loader is not None
    spec.loader.exec_module(module)
    return module


def test_config_loads_phone_signup_and_env_overrides(tmp_path, monkeypatch):
    config_mod = _load_reg_module("reg_config_phone_test", "config.py")
    cfg_path = tmp_path / "reg.json"
    cfg_path.write_text(
        json.dumps({
            "signup": {"method": "email", "bind_email_after_phone": False},
            "phone_sms": {
                "provider": "herosms",
                "api_key": "file-key",
                "country_id": 16,
                "country_label": "United Kingdom",
                "max_price": 0.02,
            },
        }),
        encoding="utf-8",
    )

    monkeypatch.setenv("WEBUI_SIGNUP_METHOD", "phone")
    monkeypatch.setenv("HERO_SMS_API_KEY", "env-key")
    monkeypatch.setenv("HERO_SMS_COUNTRY_ID", "52")
    monkeypatch.setenv("HERO_SMS_COUNTRY_LABEL", "Thailand")

    cfg = config_mod.Config.from_file(str(cfg_path))

    assert cfg.signup.method == "phone"
    assert cfg.signup.bind_email_after_phone is False
    assert cfg.phone_sms.provider == "herosms"
    assert cfg.phone_sms.api_key == "env-key"
    assert cfg.phone_sms.country_id == 52
    assert cfg.phone_sms.country_label == "Thailand"
    assert cfg.phone_sms.max_price == 0.02


def test_registration_password_defaults_and_env_override(tmp_path, monkeypatch):
    config_mod = _load_reg_module("reg_config_password_test", "config.py")
    cfg_path = tmp_path / "reg.json"
    cfg_path.write_text(json.dumps({"signup": {"method": "email"}}), encoding="utf-8")

    cfg = config_mod.Config.from_file(str(cfg_path))
    assert cfg.signup.registration_password == "zdl6630441.."

    monkeypatch.setenv("WEBUI_REGISTRATION_PASSWORD", "custom-pass-123")
    cfg = config_mod.Config.from_file(str(cfg_path))
    assert cfg.signup.registration_password == "custom-pass-123"


def test_browser_register_uses_configured_registration_password():
    browser_register = _load_reg_module("browser_register_password_test", "browser_register.py")
    cfg = types.SimpleNamespace(signup=types.SimpleNamespace(registration_password="fixed-pass"))
    persona = types.SimpleNamespace(password="persona-pass")

    assert browser_register._registration_password(cfg, "person@example.com", persona) == "fixed-pass"


def test_config_writer_projects_phone_signup_answers():
    from webui.backend import config_writer

    reg = config_writer._project_reg({
        "phone_signup": {
            "signup_method": "phone",
            "bind_email_after_phone": True,
            "hero_sms_api_key": "hero-key",
            "hero_sms_country_id": 16,
            "hero_sms_country_label": "United Kingdom",
            "hero_sms_max_price": 0.02,
            "hero_sms_preferred_price": 0.02,
            "phone_code_wait_seconds": 60,
            "phone_code_timeout_windows": 2,
            "phone_code_poll_interval_seconds": 5,
            "phone_code_poll_rounds": 4,
            "phone_resend_attempts": 4,
            "phone_replacement_limit": 3,
        },
    })

    assert reg["signup"]["method"] == "phone"
    assert reg["signup"]["bind_email_after_phone"] is True
    assert reg["phone_sms"]["provider"] == "herosms"
    assert reg["phone_sms"]["api_key"] == "hero-key"
    assert reg["phone_sms"]["country_id"] == 16
    assert reg["phone_sms"]["country_label"] == "United Kingdom"
    assert reg["phone_sms"]["max_price"] == 0.02
    assert reg["phone_sms"]["preferred_price"] == 0.02
    assert reg["phone_sms"]["code_wait_seconds"] == 60
    assert reg["phone_sms"]["code_timeout_windows"] == 2
    assert reg["phone_sms"]["code_poll_interval_seconds"] == 5
    assert reg["phone_sms"]["code_poll_rounds"] == 4
    assert reg["phone_sms"]["resend_attempts"] == 4
    assert reg["phone_sms"]["replacement_limit"] == 3


def test_herosms_provider_parses_access_number_and_status_code():
    herosms = _load_reg_module("herosms_provider_parse_test", "herosms_provider.py")

    activation = herosms.HeroSmsProvider.parse_activation_payload(
        "ACCESS_NUMBER:12345:+447700900123",
        country_id=16,
        country_label="United Kingdom",
    )
    assert activation.activation_id == "12345"
    assert activation.phone_number == "+447700900123"
    assert activation.country_id == 16
    assert activation.country_label == "United Kingdom"

    assert herosms.HeroSmsProvider.extract_code("STATUS_OK:Your OpenAI code is 123456") == "123456"
    assert herosms.HeroSmsProvider.extract_code({"sms": {"code": "654321"}}) == "654321"


def test_herosms_provider_normalizes_phone_number_to_e164():
    herosms = _load_reg_module("herosms_provider_phone_normalize_test", "herosms_provider.py")

    activation = herosms.HeroSmsProvider.parse_activation_payload(
        "ACCESS_NUMBER:12345:447700900123",
        country_id=16,
        country_label="United Kingdom",
    )
    assert activation.phone_number == "+447700900123"

    activation = herosms.HeroSmsProvider.parse_activation_payload(
        {"activationId": "12346", "phoneNumber": "447700900124"},
        country_id=16,
        country_label="United Kingdom",
    )
    assert activation.phone_number == "+447700900124"


def test_herosms_provider_uses_requests_before_curl_by_default(monkeypatch):
    herosms = _load_reg_module("herosms_provider_requests_first_test", "herosms_provider.py")
    calls = {}

    class FakeResponse:
        status_code = 403
        text = '{"title":"BLOCKED","details":"cf 1010"}'
        reason = "Forbidden"

    class FakeSession:
        def get(self, url, headers=None, timeout=None):
            calls["url"] = url
            calls["headers"] = headers or {}
            calls["timeout"] = timeout
            return FakeResponse()

    monkeypatch.setattr(herosms, "create_http_session", lambda **_kwargs: pytest.fail("HeroSMS should avoid curl_cffi by default"))
    monkeypatch.setattr(herosms.requests, "Session", lambda: FakeSession())
    cfg = types.SimpleNamespace(api_key="hero-key")
    provider = herosms.HeroSmsProvider(cfg)

    with pytest.raises(RuntimeError, match="HeroSMS HTTP 403"):
        provider.request("getBalance")

    assert "api_key=hero-key" in calls["url"]
    assert calls["headers"]["User-Agent"].startswith("Mozilla/5.0")
    assert calls["timeout"] == 20


def test_herosms_provider_can_force_curl_backend(monkeypatch):
    herosms = _load_reg_module("herosms_provider_http_test", "herosms_provider.py")
    calls = {}

    class FakeResponse:
        status_code = 403
        text = '{"title":"BLOCKED","details":"cf 1010"}'
        reason = "Forbidden"

    class FakeSession:
        def get(self, url, headers=None, timeout=None):
            calls["url"] = url
            calls["headers"] = headers or {}
            calls["timeout"] = timeout
            return FakeResponse()

    monkeypatch.setenv("HERO_SMS_HTTP_BACKEND", "curl")
    monkeypatch.setattr(herosms, "create_http_session", lambda **kwargs: FakeSession())
    cfg = types.SimpleNamespace(api_key="hero-key")
    provider = herosms.HeroSmsProvider(cfg)

    with pytest.raises(RuntimeError, match="HeroSMS HTTP 403"):
        provider.request("getBalance")

    assert "api_key=hero-key" in calls["url"]
    assert calls["headers"]["User-Agent"].startswith("Mozilla/5.0")
    assert calls["timeout"] == 20


def test_herosms_provider_falls_back_to_requests_on_curl_tls_failure(monkeypatch):
    herosms = _load_reg_module("herosms_provider_curl_tls_fallback_test", "herosms_provider.py")
    calls = []

    class BrokenCurlSession:
        def get(self, url, headers=None, timeout=None):
            calls.append(("curl", url, headers or {}, timeout))
            raise RuntimeError("Failed to perform, curl: (35) TLS connect error: invalid library (0)")

    class FakeRequestsResponse:
        status_code = 200
        text = "ACCESS_NUMBER:12345:+447700900123"
        reason = "OK"

    class FakeRequestsSession:
        trust_env = True
        proxies = {}

        def get(self, url, headers=None, timeout=None):
            calls.append(("requests", url, headers or {}, timeout))
            return FakeRequestsResponse()

    monkeypatch.setattr(herosms, "create_http_session", lambda **_kwargs: BrokenCurlSession())
    monkeypatch.setattr(herosms.requests, "Session", lambda: FakeRequestsSession())
    monkeypatch.setenv("HERO_SMS_HTTP_BACKEND", "curl")

    provider = herosms.HeroSmsProvider(types.SimpleNamespace(api_key="hero-key"))
    payload = provider.request("getNumber", service="dr", country=16)

    assert payload == "ACCESS_NUMBER:12345:+447700900123"
    assert calls[0][0] == "curl"
    assert calls[1][0] == "requests"
    assert calls[1][3] == 20


def test_herosms_provider_retries_requests_transport_before_curl(monkeypatch):
    herosms = _load_reg_module("herosms_provider_requests_retry_test", "herosms_provider.py")
    calls = []
    sleeps = []

    class FakeResponse:
        status_code = 200
        text = "ACCESS_NUMBER:12345:+447700900123"
        reason = "OK"

    class FlakyRequestsSession:
        trust_env = True
        proxies = {}

        def get(self, url, headers=None, timeout=None):
            calls.append(("requests", url, timeout))
            if len(calls) < 3:
                raise herosms.requests.exceptions.ConnectionError("temporary route failure")
            return FakeResponse()

    monkeypatch.setattr(herosms.requests, "Session", lambda: FlakyRequestsSession())
    monkeypatch.setattr(herosms.time, "sleep", lambda seconds: sleeps.append(seconds))
    monkeypatch.setattr(herosms, "create_http_session", lambda **_kwargs: pytest.fail("curl fallback should wait for requests retries"))

    provider = herosms.HeroSmsProvider(types.SimpleNamespace(api_key="hero-key"))
    payload = provider.request("getNumber", service="dr", country=16)

    assert payload == "ACCESS_NUMBER:12345:+447700900123"
    assert [call[0] for call in calls] == ["requests", "requests", "requests"]
    assert sleeps == [1.0, 2.0]


def test_herosms_provider_redacts_api_key_in_transport_errors(monkeypatch):
    herosms = _load_reg_module("herosms_provider_redacted_error_test", "herosms_provider.py")

    class BrokenRequestsSession:
        trust_env = True
        proxies = {}

        def get(self, url, headers=None, timeout=None):
            raise herosms.requests.exceptions.ConnectionError(
                f"Max retries exceeded with url: {url}"
            )

    class BrokenCurlSession:
        def get(self, url, headers=None, timeout=None):
            raise RuntimeError(f"curl failed for {url}")

    monkeypatch.setattr(herosms.requests, "Session", lambda: BrokenRequestsSession())
    monkeypatch.setattr(herosms, "create_http_session", lambda **_kwargs: BrokenCurlSession())
    monkeypatch.setattr(herosms.time, "sleep", lambda _seconds: None)

    provider = herosms.HeroSmsProvider(types.SimpleNamespace(api_key="secret-hero-key"))
    with pytest.raises(RuntimeError) as excinfo:
        provider.request("getBalance")

    message = str(excinfo.value)
    assert "secret-hero-key" not in message
    assert "api_key=***" in message
    assert "ConnectionError" in message


def test_herosms_provider_pauses_after_ssl_acquire_failure(monkeypatch):
    herosms = _load_reg_module("herosms_provider_ssl_cooldown_test", "herosms_provider.py")
    sleeps = []
    actions = []

    cfg = types.SimpleNamespace(
        api_key="hero-key",
        country_id=4,
        country_label="Philippines",
        max_price=None,
        preferred_price=None,
        activation_retry_rounds=1,
    )
    provider = herosms.HeroSmsProvider(cfg)

    def fake_request(action, **params):
        actions.append((action, params))
        if len(actions) == 1:
            raise RuntimeError(
                "HeroSMS 请求失败: requests=SSLError: HTTPSConnectionPool(host='hero-sms.com', "
                "port=443): Max retries exceeded with url: /stubs/handler_api.php?"
                "api_key=***&action=getNumberV2&service=dr&country=4"
            )
        return "ACCESS_NUMBER:12345:+639170000000"

    monkeypatch.setattr(provider, "request", fake_request)
    monkeypatch.setattr(herosms.time, "sleep", lambda seconds: sleeps.append(seconds))

    activation = provider.acquire_number()

    assert activation.phone_number == "+639170000000"
    assert [action for action, _params in actions] == ["getNumber", "getNumberV2"]
    assert sleeps == [60]


def test_herosms_provider_keeps_configured_price_limit_hard(monkeypatch):
    herosms = _load_reg_module("herosms_provider_price_limit_test", "herosms_provider.py")
    calls = []

    cfg = types.SimpleNamespace(
        api_key="hero-key",
        country_id=73,
        country_label="Brazil",
        max_price=0.025,
        preferred_price=0.025,
        activation_retry_rounds=1,
    )
    provider = herosms.HeroSmsProvider(cfg)

    def fake_request(action, **params):
        calls.append((action, params))
        if "maxPrice" not in params:
            return "ACCESS_NUMBER:expensive:+5511999999999"
        return "NO_NUMBERS"

    monkeypatch.setattr(provider, "request", fake_request)

    with pytest.raises(RuntimeError, match="HeroSMS 暂无可用号码"):
        provider.acquire_number()

    assert [action for action, _params in calls] == ["getNumber", "getNumberV2"]
    assert all(params.get("maxPrice") == 0.025 for _action, params in calls)
    assert all(params.get("fixedPrice") == "true" for _action, params in calls)


def test_phone_signup_acquires_sms_before_creating_mailbox(monkeypatch):
    browser_register = _load_reg_module("browser_register_phone_order_test", "browser_register.py")

    camoufox_pkg = types.ModuleType("camoufox")
    camoufox_sync = types.ModuleType("camoufox.sync_api")
    camoufox_sync.Camoufox = object
    browserforge_pkg = types.ModuleType("browserforge")
    fingerprints = types.ModuleType("browserforge.fingerprints")
    fingerprints.Screen = object
    monkeypatch.setitem(sys.modules, "camoufox", camoufox_pkg)
    monkeypatch.setitem(sys.modules, "camoufox.sync_api", camoufox_sync)
    monkeypatch.setitem(sys.modules, "browserforge", browserforge_pkg)
    monkeypatch.setitem(sys.modules, "browserforge.fingerprints", fingerprints)

    class FailingHeroSms:
        manual_phone_number = ""
        def __init__(self, *args, **kwargs):
            pass
        def acquire_number(self):
            raise RuntimeError("HeroSMS HTTP 403: cf 1010")

    fake_herosms = types.ModuleType("herosms_provider")
    fake_herosms.HeroSmsProvider = FailingHeroSms
    monkeypatch.setitem(sys.modules, "herosms_provider", fake_herosms)

    class MailProvider:
        calls = 0
        def create_mailbox(self):
            self.calls += 1
            return "unused@example.com"

    cfg = types.SimpleNamespace(
        signup=types.SimpleNamespace(bind_email_after_phone=True),
        phone_sms=types.SimpleNamespace(api_key="hero-key"),
        proxy="",
    )
    mail = MailProvider()

    with pytest.raises(RuntimeError, match="HeroSMS HTTP 403"):
        browser_register.browser_register_phone(cfg, mail)

    assert mail.calls == 0


def test_phone_about_you_picker_ignores_file_input():
    browser_register = _load_reg_module("browser_register_phone_about_you_test", "browser_register.py")

    name_meta, birthday_meta = browser_register._pick_about_you_input_meta([
        {
            "idx": 0,
            "type": "file",
            "name": "profilePhoto",
            "label": "Full name avatar upload",
            "visible": True,
        },
        {
            "idx": 1,
            "type": "text",
            "name": "fullName",
            "placeholder": "Full name",
            "visible": True,
        },
        {
            "idx": 2,
            "type": "date",
            "name": "birthday",
            "visible": True,
        },
    ])

    assert name_meta["idx"] == 1
    assert birthday_meta["idx"] == 2


def test_phone_about_you_waits_for_age_inputs_and_fills_numeric_age(monkeypatch):
    browser_register = _load_reg_module("browser_register_phone_about_you_age_test", "browser_register.py")
    calls = {"submits": 0}

    class FakeInput:
        def __init__(self):
            self.value = ""

        def click(self):
            pass

        def fill(self, value):
            self.value = value

    class FakePage:
        url = "https://auth.openai.com/about-you"

        def __init__(self):
            self.evaluations = 0
            self.inputs = [FakeInput(), FakeInput()]

        def evaluate(self, _script, arg=None):
            if arg is not None:
                self.inputs[0].value = arg["payload"]["fullName"]
                self.inputs[1].value = str(arg["payload"]["age"])
                return {"ok": True, "mode": "age"}
            self.evaluations += 1
            if self.evaluations == 1:
                return []
            return [
                {
                    "idx": 0,
                    "type": "text",
                    "name": "name",
                    "placeholder": "Full name",
                    "label": "Full name",
                    "visible": True,
                },
                {
                    "idx": 1,
                    "type": "text",
                    "name": "age",
                    "label": "Age",
                    "visible": True,
                },
            ]

    page = FakePage()
    monkeypatch.setattr(browser_register, "_detect_phone_signup_step", lambda _page: "about_you")
    monkeypatch.setattr(browser_register, "_submit_visible_continue", lambda _page, _label: calls.__setitem__("submits", calls["submits"] + 1))
    monkeypatch.setattr(browser_register.random, "randint", lambda _start, _end: 30)
    monkeypatch.setattr(browser_register.time, "sleep", lambda _seconds: None)

    browser_register._fill_about_you_if_present(page, "Ava", "Stone")

    assert page.inputs[0].value == "Ava Stone"
    assert page.inputs[1].value == "30"
    assert calls["submits"] == 1


def test_phone_about_you_uses_reference_dom_helper_when_available(monkeypatch):
    browser_register = _load_reg_module("browser_register_phone_about_you_dom_test", "browser_register.py")
    calls = {"payload": None, "fallback_submits": 0}

    class FakePage:
        url = "https://auth.openai.com/about-you"

        def evaluate(self, _script, payload=None):
            if payload is None:
                return []
            calls["payload"] = payload
            return {"ok": True, "mode": "age"}

        def query_selector_all(self, _selector):
            raise AssertionError("DOM helper success should not use Python input fallback")

    monkeypatch.setattr(browser_register, "_detect_phone_signup_step", lambda _page: "about_you")
    monkeypatch.setattr(
        browser_register,
        "_submit_visible_continue",
        lambda _page, _label: calls.__setitem__("fallback_submits", calls["fallback_submits"] + 1),
    )
    monkeypatch.setattr(browser_register.random, "randint", lambda _start, _end: 31)
    monkeypatch.setattr(browser_register.time, "sleep", lambda _seconds: None)

    browser_register._fill_about_you_if_present(FakePage(), "Ava", "Stone")

    assert calls["payload"]["fullName"] == "Ava Stone"
    assert calls["payload"]["age"] == 31
    assert calls["fallback_submits"] == 0


def test_phone_country_dial_parser_ignores_wrong_option_label():
    browser_register = _load_reg_module("browser_register_phone_dial_test", "browser_register.py")

    assert browser_register._extract_dial_code_from_text("United States +(44)") == "44"
    assert browser_register._extract_dial_code_from_text("United States +(81)") == "81"
    assert browser_register._resolve_dial_code_from_phone_number("447423278610") == "44"
    assert browser_register._resolve_dial_code_from_phone_number("+8613800138000") == "86"
    assert browser_register._resolve_dial_code_from_phone_number("12461234567") == "1246"
    assert browser_register._phone_country_text_matches_dial_code("United States +(44)", "44") is True
    assert browser_register._phone_country_text_matches_dial_code("United States +(81)", "44") is False
    assert browser_register._phone_country_text_matches_dial_code("United States +144", "44") is False


def test_phone_country_dial_codes_cover_added_herosms_countries():
    browser_register = _load_reg_module("browser_register_phone_added_country_test", "browser_register.py")

    assert browser_register._dial_code_for_country(151, "Chile") == "56"
    assert browser_register._dial_code_for_country(6, "Indonesia") == "62"
    assert browser_register._dial_code_for_country(73, "Brazil") == "55"
    assert browser_register._dial_code_for_country(4, "Philippines") == "63"


def test_fill_phone_number_derives_dial_from_provider_number(monkeypatch):
    browser_register = _load_reg_module("browser_register_phone_fill_dial_test", "browser_register.py")
    calls = {"dial": "", "hidden": ""}

    class FakePhoneInput:
        def __init__(self):
            self.value = ""

        def click(self):
            pass

        def fill(self, value):
            self.value = value

    class FakePage:
        def evaluate(self, _script, value=None):
            calls["hidden"] = value

    phone_input = FakePhoneInput()
    monkeypatch.setattr(browser_register, "_phone_input", lambda _page: phone_input)

    def fake_select(_page, _country_label, dial_code, _phone_number):
        calls["dial"] = dial_code
        return True

    monkeypatch.setattr(browser_register, "_try_select_phone_country", fake_select)

    browser_register._fill_phone_number(FakePage(), phone_input, "447423278610", "Country #16", 0)

    assert calls["dial"] == "44"
    assert phone_input.value == "7423278610"
    assert calls["hidden"] == "+447423278610"


def test_phone_invalid_reason_detects_openai_phone_error():
    browser_register = _load_reg_module("browser_register_phone_invalid_test", "browser_register.py")

    class InvalidPhonePage:
        url = "https://chatgpt.com/"

        def inner_text(self, selector, timeout=0):
            assert selector == "body"
            return "Phone number is not valid."

    reason = browser_register._phone_invalid_reason(InvalidPhonePage())

    assert "phone number is not valid" in reason


def test_phone_sms_wait_fails_fast_when_openai_cannot_send_text():
    browser_register = _load_reg_module("browser_register_phone_sms_send_fail_test", "browser_register.py")

    class SendFailurePage:
        def inner_text(self, selector, timeout=0):
            assert selector == "body"
            return "Unable to send a text message to this phone number"

    class FakeActivation:
        activation_id = "act-1"
        phone_number = "+447700900123"

    class FakeHero:
        code_timeout_windows = 2
        code_wait_seconds = 60
        code_poll_interval_seconds = 5
        code_poll_rounds = 4

        def __init__(self):
            self.polls = 0

        def poll_code(self, activation, timeout=None, interval=None, max_rounds=None, ignored_codes=None):
            self.polls += 1
            return "123456"

    hero = FakeHero()
    with pytest.raises(TimeoutError, match="OpenAI 未发送手机短信"):
        browser_register._wait_for_phone_sms_code(SendFailurePage(), hero, FakeActivation())

    assert hero.polls == 0


def test_phone_entry_reopens_auth_modal_when_signup_click_lands_on_home(monkeypatch):
    browser_register = _load_reg_module("browser_register_phone_reopen_modal_test", "browser_register.py")
    state = {"opened": False, "clicked": 0, "now": 0.0}

    class FakePhoneInput:
        pass

    class FakeReopenButton:
        def scroll_into_view_if_needed(self, timeout=0):
            pass

        def click(self, timeout=0):
            state["clicked"] += 1
            state["opened"] = True

    class FakePage:
        url = "https://chatgpt.com/"

        def screenshot(self, path):
            pass

    def fake_phone_input(_page):
        return FakePhoneInput() if state["opened"] else None

    def fake_find_action(_page, include_patterns, exclude_patterns=None):
        joined = " ".join(include_patterns)
        if "phone" in joined or "手机" in joined:
            return None
        if "sign" in joined or "log" in joined:
            return FakeReopenButton()
        return None

    def fake_time():
        state["now"] += 0.25
        return state["now"]

    monkeypatch.setattr(browser_register, "_phone_input", fake_phone_input)
    monkeypatch.setattr(browser_register, "_find_action_by_text", fake_find_action)
    monkeypatch.setattr(browser_register, "_dismiss_google_onetap", lambda _page: None)
    monkeypatch.setattr(browser_register.time, "sleep", lambda _seconds: None)
    monkeypatch.setattr(browser_register.time, "time", fake_time)

    phone_input = browser_register._ensure_phone_entry(FakePage(), timeout_s=5)

    assert isinstance(phone_input, FakePhoneInput)
    assert state["clicked"] == 1


def test_open_signup_entry_retries_chatgpt_home_net_interrupt(monkeypatch):
    browser_register = _load_reg_module("browser_register_phone_home_retry_test", "browser_register.py")
    state = {"goto": 0, "clicked": 0}

    class FakeSignupButton:
        def inner_text(self):
            return "Sign up"

        def scroll_into_view_if_needed(self, timeout=0):
            pass

        def click(self, timeout=0):
            state["clicked"] += 1

    class FakePage:
        url = "about:blank"

        def goto(self, url, wait_until="", timeout=0):
            state["goto"] += 1
            self.url = url
            if state["goto"] == 1:
                raise RuntimeError("Page.goto: NS_ERROR_NET_INTERRUPT")

        def wait_for_selector(self, *_args, **_kwargs):
            return None

        def query_selector_all(self, selector):
            if "signup" in selector.lower() or "Sign up" in selector:
                return [FakeSignupButton()]
            return []

        def query_selector(self, _selector):
            return None

    monkeypatch.setattr(browser_register, "_raise_if_blocking_challenge", lambda *_args, **_kwargs: None)
    monkeypatch.setattr(browser_register.time, "sleep", lambda _seconds: None)

    browser_register._open_signup_entry(FakePage())

    assert state["goto"] == 2
    assert state["clicked"] == 1


def test_open_signup_entry_uses_generic_home_entry_fallback(monkeypatch):
    browser_register = _load_reg_module("browser_register_phone_home_entry_fallback_test", "browser_register.py")
    state = {"clicked": 0}

    class FakeHomeEntry:
        def scroll_into_view_if_needed(self, timeout=0):
            pass

        def click(self, timeout=0):
            state["clicked"] += 1

    class FakePage:
        url = "https://chatgpt.com/"

        def goto(self, *_args, **_kwargs):
            pass

        def wait_for_selector(self, *_args, **_kwargs):
            return None

        def query_selector_all(self, _selector):
            return []

        def query_selector(self, _selector):
            return None

    monkeypatch.setattr(browser_register, "_raise_if_blocking_challenge", lambda *_args, **_kwargs: None)
    monkeypatch.setattr(
        browser_register,
        "_find_action_by_text",
        lambda _page, include, exclude=None: FakeHomeEntry() if any("get" in item or "log" in item for item in include) else None,
    )
    monkeypatch.setattr(browser_register.time, "sleep", lambda _seconds: None)

    browser_register._open_signup_entry(FakePage())

    assert state["clicked"] == 1


def test_phone_replacement_restarts_signup_when_otp_page_cannot_go_back(monkeypatch):
    browser_register = _load_reg_module("browser_register_phone_restart_replace_test", "browser_register.py")
    calls = {"restart": 0, "filled": "", "submitted": 0}

    class Activation:
        activation_id = "old"
        phone_number = "+447000000001"
        country_id = 16
        country_label = "United Kingdom"

    class NewActivation:
        activation_id = "new"
        phone_number = "+447000000002"
        country_id = 16
        country_label = "United Kingdom"

    class FakeHero:
        def cancel(self, activation):
            pass

        def acquire_number(self):
            return NewActivation()

    class FakePhoneInput:
        pass

    monkeypatch.setattr(
        browser_register,
        "_return_to_phone_entry_for_replacement",
        lambda _page: (_ for _ in ()).throw(RuntimeError("cannot go back")),
    )
    monkeypatch.setattr(browser_register, "_open_signup_entry", lambda _page: calls.__setitem__("restart", calls["restart"] + 1))
    monkeypatch.setattr(browser_register, "_dismiss_google_onetap", lambda _page: None)
    monkeypatch.setattr(browser_register, "_ensure_phone_entry", lambda _page, timeout_s=0: FakePhoneInput())
    monkeypatch.setattr(
        browser_register,
        "_fill_phone_number",
        lambda _page, _input, phone_number, _label, _country_id: calls.__setitem__("filled", phone_number),
    )
    monkeypatch.setattr(
        browser_register,
        "_submit_visible_continue",
        lambda _page, _label: calls.__setitem__("submitted", calls["submitted"] + 1),
    )

    result = {}
    activation = browser_register._replace_phone_activation(object(), FakeHero(), Activation(), result)

    assert activation.activation_id == "new"
    assert result["phone_number"] == "+447000000002"
    assert calls["restart"] == 1
    assert calls["filled"] == "+447000000002"
    assert calls["submitted"] == 1


def test_phone_sms_wait_requests_resend_between_timeout_windows(monkeypatch):
    browser_register = _load_reg_module("browser_register_phone_sms_resend_test", "browser_register.py")

    class FakeActivation:
        activation_id = "act-1"
        phone_number = "+447700900123"

    class FakeHero:
        code_timeout_windows = 2
        code_wait_seconds = 60
        code_poll_interval_seconds = 5
        code_poll_rounds = 4

        def __init__(self):
            self.polls = 0
            self.additional_sms = 0

        def poll_code(self, activation, timeout=None, interval=None, max_rounds=None, ignored_codes=None):
            self.polls += 1
            if self.polls == 1:
                raise TimeoutError("等待 HeroSMS 验证码超时，最后状态: STATUS_WAIT_CODE")
            return "123456"

        def request_additional_sms(self, activation):
            self.additional_sms += 1

    class FakeButton:
        def __init__(self):
            self.clicks = 0

        def scroll_into_view_if_needed(self, timeout=0):
            pass

        def click(self, timeout=0):
            self.clicks += 1

    fake_button = FakeButton()
    monkeypatch.setattr(browser_register.time, "sleep", lambda _seconds: None)
    monkeypatch.setattr(browser_register, "_find_action_by_text", lambda *args, **kwargs: fake_button)

    hero = FakeHero()
    code = browser_register._wait_for_phone_sms_code(object(), hero, FakeActivation())

    assert code == "123456"
    assert hero.polls == 2
    assert hero.additional_sms == 1
    assert fake_button.clicks == 1


def test_phone_sms_wait_passes_rejected_codes_and_requests_new_sms(monkeypatch):
    browser_register = _load_reg_module("browser_register_phone_sms_ignore_old_test", "browser_register.py")

    class FakeActivation:
        activation_id = "act-1"
        phone_number = "+447700900123"

    class FakeHero:
        code_timeout_windows = 2
        code_wait_seconds = 60
        code_poll_interval_seconds = 5
        code_poll_rounds = 4

        def __init__(self):
            self.polls = 0
            self.additional_sms = 0
            self.ignored_seen = []

        def poll_code(self, activation, timeout=None, interval=None, max_rounds=None, ignored_codes=None):
            self.polls += 1
            self.ignored_seen.append(set(ignored_codes or set()))
            if self.polls == 1:
                raise TimeoutError("HeroSMS 仍返回已拒绝的旧验证码: 335079")
            return "883311"

        def request_additional_sms(self, activation):
            self.additional_sms += 1

    class FakeButton:
        def __init__(self):
            self.clicks = 0

        def scroll_into_view_if_needed(self, timeout=0):
            pass

        def click(self, timeout=0):
            self.clicks += 1

    fake_button = FakeButton()
    monkeypatch.setattr(browser_register.time, "sleep", lambda _seconds: None)
    monkeypatch.setattr(browser_register, "_find_action_by_text", lambda *args, **kwargs: fake_button)

    hero = FakeHero()
    code = browser_register._wait_for_phone_sms_code(
        object(),
        hero,
        FakeActivation(),
        ignored_codes={"335079"},
    )

    assert code == "883311"
    assert hero.ignored_seen == [{"335079"}, {"335079"}]
    assert hero.additional_sms == 1
    assert fake_button.clicks == 1


def test_herosms_poll_code_ignores_previously_rejected_code(monkeypatch):
    herosms = _load_reg_module("herosms_provider_ignore_old_code_test", "herosms_provider.py")
    cfg = types.SimpleNamespace(api_key="hero-key", code_poll_interval_seconds=1, code_poll_rounds=3)
    provider = herosms.HeroSmsProvider(cfg)
    responses = iter([
        "STATUS_OK:Your OpenAI code is 335079",
        "STATUS_OK:Your OpenAI code is 335079",
        "STATUS_OK:Your OpenAI code is 883311",
    ])

    monkeypatch.setattr(herosms.time, "sleep", lambda _seconds: None)
    provider.request = lambda *args, **kwargs: next(responses)

    activation = herosms.PhoneActivation(
        activation_id="act-1",
        phone_number="+447700900123",
        country_id=16,
        country_label="United Kingdom",
    )

    code = provider.poll_code(activation, timeout=30, interval=1, max_rounds=3, ignored_codes={"335079"})

    assert code == "883311"


def test_herosms_reactivate_reuses_phone_metadata():
    herosms = _load_reg_module("herosms_provider_reactivate_test", "herosms_provider.py")
    cfg = types.SimpleNamespace(api_key="hero-key")
    provider = herosms.HeroSmsProvider(cfg)
    calls = {}

    def fake_request(action, **params):
        calls["action"] = action
        calls["params"] = params
        return {"activationId": "new-act"}

    provider.request = fake_request
    activation = herosms.PhoneActivation(
        activation_id="old-act",
        phone_number="+447700900123",
        country_id=16,
        country_label="United Kingdom",
    )

    reactivated = provider.reactivate(activation)

    assert calls == {"action": "reactivate", "params": {"id": "old-act"}}
    assert reactivated.activation_id == "new-act"
    assert reactivated.phone_number == "+447700900123"
    assert reactivated.country_id == 16


def test_phone_otp_submit_waits_for_step_change(monkeypatch):
    browser_register = _load_reg_module("browser_register_phone_otp_submit_wait_test", "browser_register.py")
    state = {"calls": 0, "now": 0.0, "retries": 0}

    class FakePage:
        pass

    def fake_detect(_page):
        state["calls"] += 1
        return "phone_otp" if state["calls"] < 3 else "add_email"

    monkeypatch.setattr(browser_register, "_detect_phone_signup_step", fake_detect)
    monkeypatch.setattr(browser_register, "_has_otp_error", lambda _page: False)
    monkeypatch.setattr(browser_register, "_raise_if_auth_terminal_error", lambda *args, **kwargs: None)
    monkeypatch.setattr(browser_register, "_raise_if_phone_invalid", lambda *args, **kwargs: None)
    monkeypatch.setattr(browser_register, "_submit_visible_continue", lambda *_args, **_kwargs: state.__setitem__("retries", state["retries"] + 1))
    monkeypatch.setattr(browser_register.time, "time", lambda: state["now"])

    def fake_sleep(seconds):
        state["now"] += float(seconds)

    monkeypatch.setattr(browser_register.time, "sleep", fake_sleep)

    step = browser_register._wait_after_phone_otp_submit(FakePage(), timeout_s=10, retry_every_s=5)

    assert step == "add_email"
    assert state["calls"] == 3


def test_phone_signup_password_mismatch_detects_login_password_page():
    browser_register = _load_reg_module("browser_register_phone_password_mismatch_test", "browser_register.py")

    class FakePassword:
        def is_visible(self):
            return True

    class FakePage:
        url = "https://auth.openai.com/log-in/password"

        def inner_text(self, selector, timeout=0):
            assert selector == "body"
            return "Welcome back"

        def query_selector(self, selector):
            if "password" in selector:
                return FakePassword()
            return None

    reason = browser_register._phone_signup_password_mismatch_reason(FakePage())

    assert "login password page" in reason
    assert browser_register._detect_phone_signup_step(FakePage()) == "password_mismatch"


def test_phone_signup_password_submit_retries_when_password_page_persists(monkeypatch):
    browser_register = _load_reg_module("browser_register_phone_password_retry_test", "browser_register.py")
    state = {"waits": 0, "submits": 0, "fills": [], "expected": []}

    class FakePasswordInput:
        def click(self):
            pass

        def fill(self, value):
            state["fills"].append(value)

    class FakePage:
        url = "https://auth.openai.com/create-account/password"

    def fake_wait(_page, expected=None, timeout_s=0):
        state["waits"] += 1
        state["expected"].append(set(expected or set()))
        if state["waits"] == 1:
            return "password"
        return "password" if state["submits"] < 2 else "phone_otp"

    monkeypatch.setattr(browser_register, "_wait_for_phone_step", fake_wait)
    monkeypatch.setattr(browser_register, "_first_visible", lambda _page, _selectors: FakePasswordInput())
    monkeypatch.setattr(
        browser_register,
        "_submit_visible_continue",
        lambda _page, _label: state.__setitem__("submits", state["submits"] + 1) or "button",
    )
    monkeypatch.setattr(browser_register.time, "sleep", lambda _seconds: None)

    step = browser_register._submit_phone_signup_password_if_needed(FakePage(), "Secret123!")

    assert step == "phone_otp"
    assert state["submits"] == 2
    assert state["fills"] == ["Secret123!", "Secret123!"]
    assert "password" in state["expected"][0]
    assert "password" not in state["expected"][1]


def test_phone_signup_password_submit_uses_dom_fallback_when_button_click_persists(monkeypatch):
    browser_register = _load_reg_module("browser_register_phone_password_dom_retry_test", "browser_register.py")
    state = {"waits": 0, "submits": 0, "dom_fallbacks": 0}

    class FakePasswordInput:
        def click(self):
            pass

        def fill(self, _value):
            pass

    class FakePage:
        url = "https://auth.openai.com/create-account/password"

    def fake_wait(_page, expected=None, timeout_s=0):
        state["waits"] += 1
        if state["waits"] == 1:
            return "password"
        if state["dom_fallbacks"]:
            return "phone_otp"
        return "password"

    def fake_dom_submit(_page, _password):
        state["dom_fallbacks"] += 1
        return {"ok": True, "clicked": True}

    monkeypatch.setattr(browser_register, "_wait_for_phone_step", fake_wait)
    monkeypatch.setattr(browser_register, "_first_visible", lambda _page, _selectors: FakePasswordInput())
    monkeypatch.setattr(
        browser_register,
        "_submit_visible_continue",
        lambda _page, _label: state.__setitem__("submits", state["submits"] + 1) or "button",
    )
    monkeypatch.setattr(browser_register, "_submit_signup_password_dom", fake_dom_submit)
    monkeypatch.setattr(browser_register.time, "sleep", lambda _seconds: None)

    step = browser_register._submit_phone_signup_password_if_needed(FakePage(), "Secret123!")

    assert step == "phone_otp"
    assert state["submits"] == 1
    assert state["dom_fallbacks"] == 1


def test_phone_signup_password_recovers_auth_retry_page(monkeypatch):
    browser_register = _load_reg_module("browser_register_phone_password_retry_page_test", "browser_register.py")
    state = {"waits": 0, "submits": 0, "retry_clicks": 0, "fills": []}

    class FakePasswordInput:
        def click(self):
            pass

        def fill(self, value):
            state["fills"].append(value)

    class FakeRetryButton:
        def is_visible(self, timeout=0):
            return True

        def is_enabled(self, timeout=0):
            return True

        def click(self, timeout=0):
            state["retry_clicks"] += 1

    class FakePage:
        url = "https://auth.openai.com/create-account/password"

        def locator(self, selector):
            assert selector == 'button[data-dd-action-name="Try again"]'
            return FakeRetryButton()

        def inner_text(self, selector, timeout=0):
            assert selector == "body"
            return "Oops, something went wrong network-error Try again"

        def title(self):
            return "Something went wrong"

        def evaluate(self, _script):
            return {
                "url": self.url,
                "title": "Something went wrong",
                "fieldError": "",
                "submitButton": {"text": "Try again", "disabled": False, "ariaDisabled": ""},
            }

    def fake_wait(_page, expected=None, timeout_s=0):
        state["waits"] += 1
        if state["waits"] == 1:
            return "password"
        if state["retry_clicks"] and state["submits"] >= 2:
            return "phone_otp"
        return ""

    monkeypatch.setattr(browser_register, "_wait_for_phone_step", fake_wait)
    monkeypatch.setattr(browser_register, "_first_visible", lambda _page, _selectors: FakePasswordInput())
    monkeypatch.setattr(
        browser_register,
        "_submit_visible_continue",
        lambda _page, _label: state.__setitem__("submits", state["submits"] + 1) or "button",
    )
    monkeypatch.setattr(browser_register, "_submit_signup_password_dom", lambda _page, _password: {"ok": False, "error": "missing-password-input"})
    monkeypatch.setattr(browser_register.time, "sleep", lambda _seconds: None)

    step = browser_register._submit_phone_signup_password_if_needed(FakePage(), "Secret123!")

    assert step == "phone_otp"
    assert state["retry_clicks"] == 1
    assert state["submits"] == 2


def test_phone_signup_password_stuck_detail_includes_visible_error(monkeypatch):
    browser_register = _load_reg_module("browser_register_phone_password_detail_test", "browser_register.py")

    class FakePage:
        url = "https://auth.openai.com/create-account/password"

        def inner_text(self, selector, timeout=0):
            assert selector == "body"
            return "Create your account Password must be at least 12 characters"

        def evaluate(self, _script):
            return {
                "url": self.url,
                "fieldError": "Password must be at least 12 characters",
                "submitButton": {"text": "Continue", "disabled": True, "ariaDisabled": ""},
            }

    detail = browser_register._phone_signup_password_stuck_detail(FakePage())

    assert "Password must be at least 12 characters" in detail
    assert "disabled=True" in detail


def test_phone_signup_password_mismatch_restart_acquires_new_number(monkeypatch):
    browser_register = _load_reg_module("browser_register_phone_password_restart_test", "browser_register.py")
    calls = {"cancel": "", "opened": 0, "filled": "", "submitted": 0}

    class OldActivation:
        activation_id = "old-act"
        phone_number = "+447000000001"
        country_id = 16
        country_label = "United Kingdom"

    class NewActivation:
        activation_id = "new-act"
        phone_number = "+447000000002"
        country_id = 16
        country_label = "United Kingdom"

    class FakeHero:
        def cancel(self, activation):
            calls["cancel"] = activation.activation_id

        def acquire_number(self):
            return NewActivation()

    class FakePhoneInput:
        pass

    monkeypatch.setattr(browser_register, "_open_signup_entry", lambda _page: calls.__setitem__("opened", calls["opened"] + 1))
    monkeypatch.setattr(browser_register, "_dismiss_google_onetap", lambda _page: None)
    monkeypatch.setattr(browser_register, "_ensure_phone_entry", lambda _page, timeout_s=0: FakePhoneInput())
    monkeypatch.setattr(
        browser_register,
        "_fill_phone_number",
        lambda _page, _input, phone_number, _label, _country_id: calls.__setitem__("filled", phone_number),
    )
    monkeypatch.setattr(
        browser_register,
        "_submit_visible_continue",
        lambda _page, _label: calls.__setitem__("submitted", calls["submitted"] + 1),
    )

    result = {}
    activation = browser_register._restart_phone_signup_with_new_activation(
        object(),
        FakeHero(),
        OldActivation(),
        result,
        "landed on login password page",
    )

    assert activation.activation_id == "new-act"
    assert calls["cancel"] == "old-act"
    assert calls["opened"] == 1
    assert calls["filled"] == "+447000000002"
    assert calls["submitted"] == 1
    assert result["phone_activation_id"] == "new-act"


def test_phone_final_wait_refills_profile_page_before_intermediate_continue(monkeypatch):
    browser_register = _load_reg_module("browser_register_phone_final_profile_test", "browser_register.py")
    calls = {"fills": [], "continues": []}

    class FakePage:
        url = "https://auth.openai.com/create-account/profile"

        def evaluate(self, _script):
            return {"accessToken": "a" * 128, "idToken": "id-token"}

        def screenshot(self, path):
            pass

    class FakeContext:
        def cookies(self):
            return [
                {"domain": ".chatgpt.com", "name": "__Secure-next-auth.session-token", "value": "session-token"},
                {"domain": ".chatgpt.com", "name": "oai-did", "value": "device-id"},
                {"domain": ".chatgpt.com", "name": "__Host-next-auth.csrf-token", "value": "csrf|hash"},
            ]

    page = FakePage()

    def fake_fill(_page, first_name, last_name):
        calls["fills"].append((first_name, last_name))
        _page.url = "https://chatgpt.com/"

    monkeypatch.setattr(browser_register, "_session_access_token_len", lambda _page: 128 if "chatgpt.com" in _page.url else 0)
    monkeypatch.setattr(browser_register, "_fill_about_you_if_present", fake_fill)
    monkeypatch.setattr(browser_register, "_submit_visible_continue", lambda _page, label: calls["continues"].append(label))
    monkeypatch.setattr(browser_register.time, "sleep", lambda _seconds: None)

    result = {}
    browser_register._wait_chatgpt_and_collect(FakeContext(), page, result, "Ada", "Lovelace")

    assert calls["fills"] == [("Ada", "Lovelace")]
    assert calls["continues"] == []
    assert result["access_token"] == "a" * 128
    assert result["session_token"] == "session-token"


def test_phone_final_wait_reports_chatgpt_without_session(monkeypatch):
    browser_register = _load_reg_module("browser_register_phone_final_no_session_test", "browser_register.py")

    class FakePage:
        url = "https://chatgpt.com/"

        def screenshot(self, path):
            pass

    class FakeContext:
        def cookies(self):
            return []

    monkeypatch.setattr(browser_register, "_session_access_token_len", lambda _page: 0)
    monkeypatch.setattr(browser_register.time, "sleep", lambda _seconds: None)

    try:
        browser_register._wait_chatgpt_and_collect(FakeContext(), FakePage(), {})
    except RuntimeError as exc:
        msg = str(exc)
    else:
        raise AssertionError("expected missing session to raise")

    assert "chatgpt.com" in msg
    assert "session accessToken" in msg
