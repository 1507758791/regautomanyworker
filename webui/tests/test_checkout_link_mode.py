from __future__ import annotations

import importlib.util
import json
import pytest
import sys
import types
from pathlib import Path
from urllib.parse import parse_qs, urlparse


ROOT = Path(__file__).resolve().parents[2]
SPEC = importlib.util.spec_from_file_location("card_mod", ROOT / "CTF-pay" / "card.py")
card = importlib.util.module_from_spec(SPEC)
SPEC.loader.exec_module(card)  # type: ignore[union-attr]


def test_hosted_checkout_defaults_to_provider_long_url():
    selected = card._select_fresh_checkout_url(
        provider_url="https://pay.openai.com/c/pay/cs_live_long#frag",
        canonical_url="https://chatgpt.com/checkout/openai_llc/cs_live_long",
        fresh_cfg={"plan": {"checkout_ui_mode": "hosted"}},
        checkout_payload={"checkout_ui_mode": "hosted"},
    )
    assert selected == "https://pay.openai.com/c/pay/cs_live_long#frag"


def test_custom_checkout_defaults_to_canonical_short_url():
    selected = card._select_fresh_checkout_url(
        provider_url="https://pay.openai.com/c/pay/cs_live_short#frag",
        canonical_url="https://chatgpt.com/checkout/openai_llc/cs_live_short",
        fresh_cfg={"plan": {"checkout_ui_mode": "custom"}},
        checkout_payload={"checkout_ui_mode": "custom"},
    )
    assert selected == "https://chatgpt.com/checkout/openai_llc/cs_live_short"


def test_explicit_output_url_mode_overrides_checkout_ui_mode():
    selected = card._select_fresh_checkout_url(
        provider_url="https://pay.openai.com/c/pay/cs_live_forced#frag",
        canonical_url="https://chatgpt.com/checkout/openai_llc/cs_live_forced",
        fresh_cfg={"plan": {"checkout_ui_mode": "custom", "output_url_mode": "provider"}},
        checkout_payload={"checkout_ui_mode": "custom"},
    )
    assert selected == "https://pay.openai.com/c/pay/cs_live_forced#frag"


def test_manual_approval_uses_fresh_info_auth_before_static_cfg():
    auth = card._manual_approval_auth(
        {
            "fresh_checkout": {
                "auth": {
                    "access_token": "",
                    "cookie_header": "",
                    "device_id": "",
                }
            }
        },
        {
            "auth": {
                "access_token": "fresh-access",
                "cookie_header": "cookie=1",
                "device_id": "fresh-device",
            }
        },
    )

    assert auth["access_token"] == "fresh-access"
    assert auth["cookie_header"] == "cookie=1"
    assert auth["device_id"] == "fresh-device"


def test_manual_existing_login_does_not_fallback_to_cached_auth(tmp_path, monkeypatch):
    auth_dir = tmp_path / "CTF-reg"
    auth_dir.mkdir()
    reg_config = auth_dir / "config.json"
    reg_config.write_text("{}", encoding="utf-8")
    stale_auth = tmp_path / "stale_auth.json"
    stale_auth.write_text(
        json.dumps({
            "email": "old@example.com",
            "session_token": "stale-session",
            "access_token": "stale-access",
            "device_id": "stale-device",
            "cookie_header": "old=1",
        }),
        encoding="utf-8",
    )

    class FailedLoginProc:
        stdout = ["RuntimeError: 协议登录完成，但未拿到有效 session/access token\n"]

        def wait(self):
            return 1

    monkeypatch.setattr(card.subprocess, "Popen", lambda *_args, **_kwargs: FailedLoginProc())

    cfg = {"_loaded_from": str(tmp_path / "pay.json")}
    fresh_cfg = {
        "auth": {
            "auto_register": {
                "project_dir": str(auth_dir),
                "config_path": str(reg_config),
                "persist_to": str(stale_auth),
                "login_email": "new@example.com",
                "prefer_existing_account_login": True,
            }
        }
    }

    with pytest.raises(card.FreshCheckoutAuthError, match="本地注册流程失败"):
        card._provision_openai_auth_via_local_bundle(cfg, fresh_cfg)


def test_gopay_redirect_uses_fresh_info_auth_before_static_cfg(monkeypatch):
    captured = {}

    def fake_build_chatgpt_session(auth_cfg):
        captured["auth_cfg"] = auth_cfg
        return object()

    class FakeGoPayCharger:
        def __init__(self, *_args, **_kwargs):
            pass

        def run_from_redirect(self, redirect_url, cs_id=""):
            captured["redirect_url"] = redirect_url
            captured["cs_id"] = cs_id
            return {"ok": True}

    fake_gopay = types.SimpleNamespace(
        _build_chatgpt_session=fake_build_chatgpt_session,
        build_configured_otp_provider=lambda *_args, **_kwargs: lambda: "",
        cli_otp_provider=lambda: "",
        file_watch_otp_provider=lambda *_args, **_kwargs: lambda: "",
        GoPayCharger=FakeGoPayCharger,
    )
    monkeypatch.setitem(importlib.import_module("sys").modules, "gopay", fake_gopay)

    card._drive_gopay_from_redirect(
        "https://pm-redirects.stripe.com/authorize/test",
        {
            "fresh_checkout": {
                "auth": {
                    "session_token": "",
                    "cookie_header": "",
                    "access_token": "",
                }
            },
            "gopay": {},
        },
        session_id="cs_test",
        fresh_info={
            "auth": {
                "session_token": "fresh-session",
                "cookie_header": "cookie=1",
                "access_token": "fresh-access",
                "device_id": "fresh-device",
            }
        },
    )

    assert captured["auth_cfg"]["session_token"] == "fresh-session"
    assert captured["auth_cfg"]["cookie_header"] == "cookie=1"
    assert captured["auth_cfg"]["access_token"] == "fresh-access"
    assert captured["auth_cfg"]["device_id"] == "fresh-device"
    assert captured["redirect_url"] == "https://pm-redirects.stripe.com/authorize/test"
    assert captured["cs_id"] == "cs_test"


def test_captcha_task_type_uses_capsolver_capitalization_only_for_capsolver():
    assert (
        card._captcha_task_type("https://api.capsolver.com", "HCaptchaTaskProxyless")
        == "HCaptchaTaskProxyLess"
    )
    assert (
        card._captcha_task_type("https://captcha.datalabs.net", "HCaptchaTaskProxyless")
        == "HCaptchaTaskProxyless"
    )


def test_captcha_remote_config_requires_real_url_and_key():
    assert card._captcha_remote_configured({"api_url": "https://api.capsolver.com", "api_key": "k"})
    assert not card._captcha_remote_configured({"api_url": "", "api_key": ""})
    assert not card._captcha_remote_configured({"api_url": "https://YOUR_CAPTCHA_PROVIDER", "api_key": "k"})


def test_solve_hcaptcha_auto_uses_browser_when_remote_missing(monkeypatch):
    calls = []

    def fake_browser_solver(hcaptcha_config, merchant_id, locale, browser_cfg=None, **_kwargs):
        calls.append(("browser", hcaptcha_config, merchant_id, locale, browser_cfg))
        return "browser-token", "browser-ekey", {"ok": True}

    def fake_remote_solver(*_args, **_kwargs):
        calls.append(("remote",))
        raise AssertionError("remote solver should not be called when captcha config is empty")

    monkeypatch.setattr(card, "solve_stripe_hcaptcha_in_browser", fake_browser_solver)
    monkeypatch.setattr(card, "solve_hcaptcha", fake_remote_solver)

    token, ekey = card._solve_hcaptcha_auto(
        {},
        {"site_key": "site", "is_invisible": True},
        {"browser_challenge": {"enabled": True, "auto_launch_browser": False}},
        {"browser_locale": "en-US"},
        session=None,
        merchant_id="acct_test",
    )

    assert (token, ekey) == ("browser-token", "browser-ekey")
    assert calls[0][0] == "browser"
    assert calls[0][4]["auto_launch_browser"] is True


def test_solve_hcaptcha_auto_keeps_remote_when_configured(monkeypatch):
    calls = []

    def fake_browser_solver(*_args, **_kwargs):
        calls.append(("browser",))
        raise AssertionError("browser fallback should not be called when remote captcha is configured")

    def fake_remote_solver(captcha_cfg, hcaptcha_config, **_kwargs):
        calls.append(("remote", captcha_cfg, hcaptcha_config))
        return "remote-token", "remote-ekey"

    monkeypatch.setattr(card, "solve_stripe_hcaptcha_in_browser", fake_browser_solver)
    monkeypatch.setattr(card, "solve_hcaptcha", fake_remote_solver)

    token, ekey = card._solve_hcaptcha_auto(
        {"api_url": "https://captcha.datalabs.net", "api_key": "k"},
        {"site_key": "site"},
        {"browser_challenge": {"enabled": True}},
        {"browser_locale": "en-US"},
        session=None,
        merchant_id="acct_test",
    )

    assert (token, ekey) == ("remote-token", "remote-ekey")
    assert calls[0][0] == "remote"


def test_launch_playwright_chromium_falls_back_to_system_chrome(monkeypatch):
    attempts = []

    class FakeChromium:
        def launch(self, **kwargs):
            attempts.append(kwargs)
            if len(attempts) == 1:
                raise RuntimeError("Executable doesn't exist at /Users/test/Library/Caches/ms-playwright/chromium_headless_shell")
            return "browser"

    fake_ctx = types.SimpleNamespace(chromium=FakeChromium())
    monkeypatch.setattr(card, "_system_chrome_executable", lambda: "/Applications/Google Chrome.app/Contents/MacOS/Google Chrome")

    browser = card._launch_playwright_chromium(fake_ctx, {"headless": True})

    assert browser == "browser"
    assert attempts == [
        {"headless": True},
        {
            "headless": True,
            "executable_path": "/Applications/Google Chrome.app/Contents/MacOS/Google Chrome",
        },
    ]


def test_rt_email_otp_prefers_webui_relay(monkeypatch):
    monkeypatch.setattr(card, "_log", lambda *_args, **_kwargs: None)
    seen = {}

    class FakeResp:
        status = 200

        def __enter__(self):
            return self

        def __exit__(self, *_args):
            return False

        def read(self):
            return json.dumps({"otp": "123456"}).encode("utf-8")

    def fake_urlopen(req, timeout=0):
        seen["url"] = req.full_url
        seen["timeout"] = timeout
        return FakeResp()

    monkeypatch.setenv("WEBUI_EMAIL_OTP_URL", "http://127.0.0.1:8766/api/run/email-otp/latest?token=t")
    monkeypatch.setattr(card.urllib.request, "urlopen", fake_urlopen)

    otp = card._wait_for_webui_email_otp("Person@Example.com", timeout=5, issued_after=1234.5)

    parsed = urlparse(seen["url"])
    params = parse_qs(parsed.query)
    assert otp == "123456"
    assert params["email"] == ["person@example.com"]
    assert params["since"] == ["1234.500"]
    assert seen["timeout"] == 10


def test_rt_email_otp_passes_ignored_codes_to_webui_relay(monkeypatch):
    monkeypatch.setattr(card, "_log", lambda *_args, **_kwargs: None)
    seen = {"urls": []}

    class FakeResp:
        status = 200

        def __enter__(self):
            return self

        def __exit__(self, *_args):
            return False

        def read(self):
            return json.dumps({"otp": "654321"}).encode("utf-8")

    def fake_urlopen(req, timeout=0):
        seen["urls"].append(req.full_url)
        return FakeResp()

    monkeypatch.setenv("WEBUI_EMAIL_OTP_URL", "http://127.0.0.1:8766/api/run/email-otp/latest?token=t")
    monkeypatch.setattr(card.urllib.request, "urlopen", fake_urlopen)

    otp = card._wait_for_webui_email_otp(
        "Person@Example.com",
        timeout=5,
        issued_after=1234.5,
        ignored_codes={"123456"},
    )

    params = parse_qs(urlparse(seen["urls"][0]).query)
    assert otp == "654321"
    assert params["ignored"] == ["123456"]


def test_rt_email_otp_uses_outlook_pool_account_after_registration(monkeypatch):
    monkeypatch.setattr(card, "_log", lambda *_args, **_kwargs: None)
    monkeypatch.delenv("WEBUI_EMAIL_OTP_URL", raising=False)
    seen = {}

    class FakeOutlookConfig:
        @staticmethod
        def is_enabled():
            return True

        @staticmethod
        def load_state():
            return {
                "enabled": True,
                "source": "outlook",
                "accounts": [
                    {
                        "email": "person@outlook.com",
                        "password": "pw",
                        "client_id": "client-id",
                        "refresh_token": "mail-refresh-token",
                        "status": "used",
                    }
                ],
            }

    class FakeOutlookProvider:
        def __init__(self, account, http_proxy=""):
            seen["account"] = account
            seen["http_proxy"] = http_proxy

        def wait_for_otp(self, email_addr, timeout=120, issued_after=None):
            seen["email_addr"] = email_addr
            seen["timeout"] = timeout
            seen["issued_after"] = issued_after
            return "654321"

    fake_outlook = types.ModuleType("outlook_otp_provider")
    fake_outlook.outlook_otp_config = FakeOutlookConfig
    fake_outlook.OutlookOtpProvider = FakeOutlookProvider
    monkeypatch.setitem(sys.modules, "outlook_otp_provider", fake_outlook)

    otp = card._fetch_openai_login_otp(
        "Person@Outlook.com",
        timeout=9,
        issued_after=123.4,
        proxy_url="http://127.0.0.1:7801",
    )

    assert otp == "654321"
    assert seen["account"]["email"] == "person@outlook.com"
    assert seen["email_addr"] == "Person@Outlook.com"
    assert seen["timeout"] == 9
    assert seen["issued_after"] == 123.4
    assert seen["http_proxy"] == "http://127.0.0.1:7801"


def test_rt_email_otp_does_not_fallback_to_cf_when_outlook_selected(monkeypatch):
    monkeypatch.setattr(card, "_log", lambda *_args, **_kwargs: None)
    monkeypatch.delenv("WEBUI_EMAIL_OTP_URL", raising=False)
    calls = []

    class FakeOutlookConfig:
        @staticmethod
        def is_enabled():
            return True

        @staticmethod
        def load_state():
            return {"enabled": True, "source": "outlook", "accounts": []}

    fake_outlook = types.ModuleType("outlook_otp_provider")
    fake_outlook.outlook_otp_config = FakeOutlookConfig
    fake_outlook.OutlookOtpProvider = object
    monkeypatch.setitem(sys.modules, "outlook_otp_provider", fake_outlook)

    class FakeCfProvider:
        @classmethod
        def from_env_or_secrets(cls):
            calls.append("cf")
            return cls()

    fake_cf = types.ModuleType("cf_kv_otp_provider")
    fake_cf.CloudflareKVOtpProvider = FakeCfProvider
    monkeypatch.setitem(sys.modules, "cf_kv_otp_provider", fake_cf)

    otp = card._fetch_openai_login_otp("missing@outlook.com", timeout=1, issued_after=0)

    assert otp == ""
    assert calls == []


def test_rt_email_otp_does_not_fallback_to_cf_when_icloud_selected(monkeypatch):
    monkeypatch.setattr(card, "_log", lambda *_args, **_kwargs: None)
    monkeypatch.setenv("WEBUI_EMAIL_OTP_SOURCE", "icloud")
    monkeypatch.setenv("WEBUI_EMAIL_OTP_URL", "http://127.0.0.1:8766/api/run/email-otp/latest?token=t")
    calls = []

    class FakeResp:
        status = 204

        def __enter__(self):
            return self

        def __exit__(self, *_args):
            return False

    def fake_urlopen(_req, timeout=0):
        return FakeResp()

    class FakeCfProvider:
        @classmethod
        def from_env_or_secrets(cls):
            calls.append("cf")
            return cls()

    fake_cf = types.ModuleType("cf_kv_otp_provider")
    fake_cf.CloudflareKVOtpProvider = FakeCfProvider
    monkeypatch.setitem(sys.modules, "cf_kv_otp_provider", fake_cf)
    monkeypatch.setattr(card.urllib.request, "urlopen", fake_urlopen)
    monkeypatch.setattr(card.time, "sleep", lambda _seconds: None)

    otp = card._fetch_openai_login_otp("missing@icloud.com", timeout=1, issued_after=0)

    assert otp == ""
    assert calls == []


def test_rt_passwordless_login_clicks_one_time_code(monkeypatch):
    monkeypatch.setattr(card, "_log", lambda *_args, **_kwargs: None)
    clicked = []

    class FakeButton:
        def is_visible(self):
            return True

        def click(self):
            clicked.append(True)

    class FakePage:
        def query_selector(self, selector):
            if selector == 'button:has-text("Log in with a one-time code")':
                return FakeButton()
            return None

    monkeypatch.setattr(card.time, "sleep", lambda *_args: None)

    assert card._click_rt_passwordless_login(FakePage()) is True
    assert clicked == [True]


def test_rt_add_phone_retry_reopens_authorize_until_callback(monkeypatch):
    monkeypatch.setattr(card, "_log", lambda *_args, **_kwargs: None)
    monkeypatch.setenv("OAUTH_CODEX_ADD_PHONE_REFRESH_RETRY_COUNT", "2")
    monkeypatch.setattr(card.time, "sleep", lambda *_args: None)
    code_captured = {"url": ""}
    calls = []

    class FakePage:
        url = "https://auth.openai.com/add-phone"

        def goto(self, url, wait_until="domcontentloaded", timeout=30000):
            calls.append((url, wait_until, timeout))
            code_captured["url"] = "http://localhost:1455/auth/callback?code=abc"

    state = card._retry_rt_authorize_after_add_phone(
        FakePage(),
        "https://auth.openai.com/oauth/authorize?client_id=x",
        code_captured,
    )

    assert state == "callback"
    assert calls == [("https://auth.openai.com/oauth/authorize?client_id=x", "domcontentloaded", 30000)]


def test_rt_submit_email_helper_refills_login_after_retry(monkeypatch):
    monkeypatch.setattr(card, "_log", lambda *_args, **_kwargs: None)
    monkeypatch.setattr(card.time, "sleep", lambda *_args: None)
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
        def wait_for_selector(self, *_args, **_kwargs):
            return None

        def query_selector(self, selector):
            if selector == 'input[type="email"]:visible':
                return FakeInput()
            if selector == 'button[type="submit"]':
                return FakeButton()
            return None

    assert card._submit_rt_email(FakePage(), "person@example.com", wait_timeout=1000)
    assert actions == ["input_click", ("fill", "person@example.com"), "button_click"]
