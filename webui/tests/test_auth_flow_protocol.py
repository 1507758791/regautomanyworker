from __future__ import annotations

import importlib.util
import logging
import sys
import types
import uuid
from pathlib import Path
from urllib.parse import parse_qs, urlparse

import pytest


def _load_auth_flow_module(name: str = "auth_flow_protocol_test"):
    """Load CTF-reg/auth_flow.py under a unique module name for isolated monkeypatching."""
    repo_root = Path(__file__).resolve().parents[2]
    reg_dir = repo_root / "CTF-reg"
    if str(reg_dir) not in sys.path:
        sys.path.insert(0, str(reg_dir))
    module_path = reg_dir / "auth_flow.py"
    spec = importlib.util.spec_from_file_location(name, module_path)
    module = importlib.util.module_from_spec(spec)
    assert spec.loader is not None
    spec.loader.exec_module(module)
    return module


def _make_flow(auth_flow):
    """Build an AuthFlow shell without creating a real HTTP session."""
    flow = auth_flow.AuthFlow.__new__(auth_flow.AuthFlow)
    flow.config = types.SimpleNamespace(signup=types.SimpleNamespace(registration_password="Secret123!"))
    flow.result = auth_flow.AuthResult()
    flow._existing_email_verification_mode = ""
    flow._existing_page_type = ""
    flow._codex_rt_attempted = False
    flow._oauth_auth_url = ""
    flow._oauth_client_id = "YOUR_OPENAI_WEB_CLIENT_ID"
    flow._oauth_redirect_uri = "https://chatgpt.com/api/auth/callback/openai"
    flow._oauth_scope = ""
    flow._oauth_state = ""
    flow._manual_login_verifier = ""
    flow._captured_login_verifier = ""
    flow._dump_login_verifier = ""
    flow._oauth_client_secret = ""
    flow._client_auth_session_dump = {}
    flow._client_auth_session_id = ""
    flow._codex_about_you_terminal_error = ""
    flow._last_register_password_error = ""
    flow._last_register_password_response = {}
    flow._last_phone_otp_resend_error = ""
    flow._last_auth_referer = "https://chatgpt.com/auth/login"
    flow._last_auth_oauth_final_url = ""
    flow._http_trace_enabled = False
    flow._trace_dump_enabled = False
    flow._trace_include_cookie = False
    flow._trace_dump_path = ""
    return flow


def test_auth_result_serializes_phone_identity_fields():
    auth_flow = _load_auth_flow_module("auth_flow_result_phone_identity_test")
    result = auth_flow.AuthResult()

    result.email = "bound@example.com"
    result.signup_method = "phone"
    result.account_identifier_type = "phone"
    result.account_identifier = "+447700900123"
    result.bound_email = "bound@example.com"
    result.phone_number = "+447700900123"
    result.phone_activation_id = "act-1"
    result.phone_country_id = "16"
    result.phone_country_label = "United Kingdom"
    result.workspace_id = "ws-123"

    data = result.to_dict()

    assert data["signup_method"] == "phone"
    assert data["account_identifier_type"] == "phone"
    assert data["account_identifier"] == "+447700900123"
    assert data["bound_email"] == "bound@example.com"
    assert data["phone_number"] == "+447700900123"
    assert data["phone_activation_id"] == "act-1"
    assert data["phone_country_id"] == "16"
    assert data["phone_country_label"] == "United Kingdom"
    assert data["workspace_id"] == "ws-123"


def test_run_register_dispatches_phone_protocol_signup(monkeypatch):
    auth_flow = _load_auth_flow_module("auth_flow_phone_dispatch_test")
    flow = _make_flow(auth_flow)
    flow.config.signup.method = "phone"
    calls = []
    expected = auth_flow.AuthResult()
    expected.email = "phone-447700900123@phone.local"

    monkeypatch.setattr(
        flow,
        "run_phone_register",
        lambda mail_provider: calls.append(mail_provider) or expected,
        raising=False,
    )

    mail = object()
    result = flow.run_register(mail)

    assert result is expected
    assert calls == [mail]


def test_run_register_completes_add_phone_after_about_you(monkeypatch):
    auth_flow = _load_auth_flow_module("auth_flow_email_add_phone_after_about_you_test")
    flow = _make_flow(auth_flow)
    followed = {"callback": False}
    calls = []

    class FakeMail:
        current_email = "new@example.com"

        def create_mailbox(self):
            return self.current_email

        def wait_for_otp(self, *_args, **_kwargs):
            return "123456"

    monkeypatch.setattr(flow, "check_proxy", lambda: True)
    monkeypatch.setattr(flow, "get_csrf_token", lambda: "csrf-token")
    monkeypatch.setattr(flow, "get_auth_url", lambda _csrf: "https://auth.openai.com/authorize")
    monkeypatch.setattr(flow, "auth_oauth_init", lambda _auth_url: "device-fixed")
    monkeypatch.setattr(flow, "get_sentinel_token", lambda _device_id: "sentinel-token")
    monkeypatch.setattr(flow, "signup", lambda _email, _sentinel: True)
    monkeypatch.setattr(flow, "register_password", lambda _email: True)
    monkeypatch.setattr(flow, "kickoff_otp_delivery", lambda _stage: True)
    monkeypatch.setattr(flow, "verify_otp", lambda _code: {"continue_url": "https://auth.openai.com/about-you"})
    monkeypatch.setattr(flow, "create_account", lambda: "https://auth.openai.com/add-phone")
    monkeypatch.setattr(flow, "fetch_client_auth_session_dump", lambda *_args, **_kwargs: {})
    monkeypatch.setattr(flow, "_allow_generic_oauth_token_exchange", lambda _refresh_only_mode: False)

    def add_phone_handler(_flow, *, continue_url=""):
        calls.append(("add_phone", continue_url))
        return "https://chatgpt.com/api/auth/callback/openai?code=ok&state=state"

    def follow_redirect(start_url, *, refresh_only_mode=False):
        followed["callback"] = "code=ok" in (start_url or "")
        return (start_url if followed["callback"] else "", start_url)

    def get_session(*, refresh_only_mode=False):
        if followed["callback"]:
            flow.result.access_token = "access-token"
        return flow.result.session_token, flow.result.access_token

    flow.add_phone_verification_handler = add_phone_handler
    monkeypatch.setattr(flow, "_follow_redirect_chain_best_effort", follow_redirect)
    monkeypatch.setattr(flow, "_get_auth_session_best_effort", get_session)

    result = flow.run_register(FakeMail())

    assert result.access_token == "access-token"
    assert calls == [("add_phone", "https://auth.openai.com/add-phone")]


def test_get_auth_url_includes_browser_phone_signup_hints(monkeypatch):
    auth_flow = _load_auth_flow_module("auth_flow_phone_signin_hint_test")
    flow = _make_flow(auth_flow)
    posted = {}

    class FakeResponse:
        status_code = 200
        text = "{}"

        def raise_for_status(self):
            pass

        def json(self):
            return {"url": "https://auth.openai.com/api/accounts/authorize?client_id=web"}

    class FakeSession:
        def post(self, url, headers=None, data=None, timeout=None):
            posted["url"] = url
            posted["headers"] = headers or {}
            posted["data"] = data or {}
            posted["timeout"] = timeout
            return FakeResponse()

    flow.session = FakeSession()
    monkeypatch.setattr(flow, "_trace_http", lambda *_args, **_kwargs: None)

    auth_url = flow.get_auth_url(
        "csrf-token",
        login_hint="+447700900123",
        screen_hint="login_or_signup",
        prompt="login",
        device_id="device-fixed",
    )

    params = parse_qs(urlparse(posted["url"]).query)
    assert auth_url.startswith("https://auth.openai.com/api/accounts/authorize")
    assert params["prompt"] == ["login"]
    assert params["screen_hint"] == ["login_or_signup"]
    assert params["login_hint"] == ["+447700900123"]
    assert params["ext-oai-did"] == ["device-fixed"]
    assert params["auth_session_logging_id"][0]
    assert posted["headers"]["Referer"] == "https://chatgpt.com/"
    assert posted["headers"]["Accept"] == "*/*"
    assert posted["headers"]["Sec-Fetch-Dest"] == "empty"
    assert posted["headers"]["Sec-Fetch-Mode"] == "cors"
    assert posted["headers"]["Sec-Fetch-Site"] == "same-origin"
    assert posted["data"] == {
        "csrfToken": "csrf-token",
        "callbackUrl": "https://chatgpt.com/",
        "json": "true",
    }


def test_phone_get_auth_url_does_not_inject_secondary_pkce(monkeypatch):
    auth_flow = _load_auth_flow_module("auth_flow_phone_no_secondary_pkce_test")
    flow = _make_flow(auth_flow)
    monkeypatch.setenv("OAUTH_SECONDARY_PKCE", "1")

    class FakeResponse:
        status_code = 200
        text = "{}"

        def raise_for_status(self):
            pass

        def json(self):
            return {"url": "https://auth.openai.com/api/accounts/authorize?client_id=web&state=state"}

    class FakeSession:
        def post(self, *_args, **_kwargs):
            return FakeResponse()

    flow.session = FakeSession()
    monkeypatch.setattr(flow, "_trace_http", lambda *_args, **_kwargs: None)

    auth_url = flow.get_auth_url(
        "csrf-token",
        login_hint="+447700900123",
        screen_hint="login_or_signup",
        prompt="login",
        device_id="device-fixed",
    )

    query = parse_qs(urlparse(auth_url).query)
    assert "code_challenge" not in query
    assert "code_challenge_method" not in query


def test_start_phone_protocol_auth_state_generates_device_id_before_signin(monkeypatch):
    auth_flow = _load_auth_flow_module("auth_flow_phone_device_before_signin_test")
    flow = _make_flow(auth_flow)
    captured = {}

    class FakeCookies(dict):
        def set(self, name, value, domain=None, path="/"):
            self[f"{domain or ''}:{name}"] = value
            self[name] = value

    flow.session = types.SimpleNamespace(cookies=FakeCookies())
    monkeypatch.setattr(flow, "_prime_phone_signup_browser_context", lambda: None)
    monkeypatch.setattr(flow, "get_csrf_token", lambda: "csrf-token")

    def get_auth_url(csrf_token, **kwargs):
        captured["csrf_token"] = csrf_token
        captured.update(kwargs)
        return "https://auth.openai.com/api/accounts/authorize?state=state"

    monkeypatch.setattr(flow, "get_auth_url", get_auth_url)
    monkeypatch.setattr(flow, "auth_oauth_init", lambda _auth_url: captured["device_id"])

    flow._start_phone_protocol_auth_state("+447700900123")

    uuid.UUID(captured["device_id"])
    assert captured["device_id"] == flow.result.device_id
    assert captured["login_hint"] == "+447700900123"
    assert flow.session.cookies[".chatgpt.com:oai-did"] == captured["device_id"]
    assert flow.session.cookies[".openai.com:oai-did"] == captured["device_id"]


def test_auth_oauth_init_uses_browser_navigation_headers(monkeypatch):
    auth_flow = _load_auth_flow_module("auth_flow_phone_authorize_headers_test")
    flow = _make_flow(auth_flow)
    flow._last_auth_referer = "https://chatgpt.com/"
    captured = {}

    class FakeResponse:
        status_code = 200
        text = ""
        url = "https://auth.openai.com/create-account/password"
        headers = {}

    class FakeSession:
        cookies = {"oai-did": "device-fixed"}

        def get(self, url, **kwargs):
            captured["url"] = url
            captured.update(kwargs)
            return FakeResponse()

    flow.session = FakeSession()
    monkeypatch.setattr(flow, "_trace_http", lambda *_args, **_kwargs: None)

    assert flow.auth_oauth_init("https://auth.openai.com/api/accounts/authorize?state=state") == "device-fixed"
    assert captured["headers"]["Referer"] == "https://chatgpt.com/"
    assert captured["headers"]["Sec-Fetch-Dest"] == "document"
    assert captured["headers"]["Sec-Fetch-Mode"] == "navigate"
    assert captured["headers"]["Sec-Fetch-Site"] == "cross-site"
    assert captured["headers"]["Sec-Fetch-User"] == "?1"
    assert captured["headers"]["Upgrade-Insecure-Requests"] == "1"


def test_auth_oauth_init_manually_follows_password_redirect_like_browser(monkeypatch):
    auth_flow = _load_auth_flow_module("auth_flow_phone_authorize_manual_redirect_test")
    flow = _make_flow(auth_flow)
    flow._last_auth_referer = "https://chatgpt.com/"
    calls = []

    class RedirectResponse:
        status_code = 302
        text = ""
        url = "https://auth.openai.com/api/accounts/authorize?state=state"
        headers = {"Location": "https://auth.openai.com/create-account/password"}

    class PasswordResponse:
        status_code = 200
        text = ""
        url = "https://auth.openai.com/create-account/password"
        headers = {}

    class FakeSession:
        cookies = {"oai-did": "device-fixed"}

        def get(self, url, **kwargs):
            calls.append((url, kwargs))
            return RedirectResponse() if len(calls) == 1 else PasswordResponse()

    flow.session = FakeSession()
    monkeypatch.setattr(flow, "_trace_http", lambda *_args, **_kwargs: None)

    assert flow.auth_oauth_init("https://auth.openai.com/api/accounts/authorize?state=state") == "device-fixed"

    assert calls[0][0] == "https://auth.openai.com/api/accounts/authorize?state=state"
    assert calls[0][1]["allow_redirects"] is False
    assert calls[0][1]["headers"]["Sec-Fetch-Site"] == "cross-site"
    assert calls[1][0] == "https://auth.openai.com/create-account/password"
    assert calls[1][1]["allow_redirects"] is False
    assert calls[1][1]["headers"]["Referer"] == "https://chatgpt.com/"
    assert "Sec-Fetch-Site" not in calls[1][1]["headers"]
    assert flow._last_auth_oauth_final_url == "https://auth.openai.com/create-account/password"


def test_auth_oauth_init_retries_tls_error_with_rotated_session(monkeypatch):
    auth_flow = _load_auth_flow_module("auth_flow_authorize_tls_retry_test")
    flow = _make_flow(auth_flow)
    flow._last_auth_referer = "https://chatgpt.com/"
    calls = []

    class GoodResponse:
        status_code = 200
        text = ""
        url = "https://auth.openai.com/create-account/password"
        headers = {}

    class FailingSession:
        cookies = {}

        def get(self, url, **kwargs):
            calls.append(("fail", url, kwargs))
            raise RuntimeError("Failed to perform, curl: (35) TLS connect error: invalid library (0)")

    class GoodSession:
        cookies = {"oai-did": "device-rotated"}

        def get(self, url, **kwargs):
            calls.append(("ok", url, kwargs))
            return GoodResponse()

    flow.session = FailingSession()

    def rotate_session():
        calls.append(("rotate", "", {}))
        flow.session = GoodSession()
        return True

    monkeypatch.setattr(flow, "_rotate_impersonate_session", rotate_session)
    monkeypatch.setattr(flow, "_trace_http", lambda *_args, **_kwargs: None)

    assert flow.auth_oauth_init("https://auth.openai.com/api/accounts/authorize?state=state") == "device-rotated"
    assert [item[0] for item in calls] == ["fail", "rotate", "ok"]
    assert calls[-1][2]["headers"]["Sec-Fetch-Site"] == "cross-site"


def test_phone_browser_mode_check_proxy_does_not_probe_csrf():
    auth_flow = _load_auth_flow_module("auth_flow_phone_check_proxy_probe_test")
    flow = _make_flow(auth_flow)
    flow._phone_protocol_browser_mode = True
    seen_urls = []

    class FakeResponse:
        status_code = 200
        text = "ip=203.0.113.10\nloc=JP\n"

    class FakeSession:
        def get(self, url, **_kwargs):
            seen_urls.append(url)
            return FakeResponse()

    flow.session = FakeSession()

    assert flow.check_proxy() is True
    assert seen_urls == ["https://cloudflare.com/cdn-cgi/trace"]


def test_phone_browser_mode_enables_protocol_trace_by_default(monkeypatch):
    auth_flow = _load_auth_flow_module("auth_flow_phone_trace_default_test")
    flow = _make_flow(auth_flow)
    flow._trace_dump_enabled = False
    calls = []

    monkeypatch.delenv("OPENAI_PHONE_PROTOCOL_TRACE", raising=False)
    monkeypatch.setattr(flow, "_init_trace_dump", lambda: calls.append("init_trace"))
    monkeypatch.setattr(auth_flow, "create_http_session", lambda **_kwargs: types.SimpleNamespace(cookies={}))

    flow._enable_phone_protocol_browser_mode()

    assert flow._trace_dump_enabled is True
    assert calls == ["init_trace"]


def test_register_password_skips_duplicate_password_page_after_oauth_lands_there(monkeypatch):
    auth_flow = _load_auth_flow_module("auth_flow_phone_skip_duplicate_password_page_test")
    flow = _make_flow(auth_flow)
    flow.result.device_id = "device-fixed"
    flow._last_auth_oauth_final_url = "https://auth.openai.com/create-account/password"

    fake_sentinel = types.ModuleType("sentinel")
    fake_sentinel.get_sentinel_token = lambda *_args, **_kwargs: "sentinel-token"
    monkeypatch.setitem(sys.modules, "sentinel", fake_sentinel)
    get_calls = []

    class FakeResponse:
        status_code = 200
        text = "{}"

        def json(self):
            return {
                "continue_url": "https://auth.openai.com/api/accounts/phone-otp/send",
                "page": {"type": "phone_otp_send"},
            }

    class FakeSession:
        cookies = {}

        def get(self, url, **_kwargs):
            get_calls.append(url)
            return FakeResponse()

        def post(self, url, **kwargs):
            assert url == "https://auth.openai.com/api/accounts/user/register"
            assert kwargs["json"] == {"password": "Secret123!", "username": "+447700900123"}
            return FakeResponse()

    flow.session = FakeSession()

    assert flow.register_password("+447700900123") is True
    assert get_calls == []
    assert flow._last_register_password_response["page"]["type"] == "phone_otp_send"


def test_phone_register_password_headers_match_browser_without_device_header(monkeypatch):
    auth_flow = _load_auth_flow_module("auth_flow_phone_register_headers_test")
    flow = _make_flow(auth_flow)
    flow.result.device_id = "device-fixed"
    flow._last_auth_oauth_final_url = "https://auth.openai.com/create-account/password"
    captured = {}

    fake_sentinel = types.ModuleType("sentinel")
    fake_sentinel.get_sentinel_token = lambda *_args, **_kwargs: "sentinel-token"
    monkeypatch.setitem(sys.modules, "sentinel", fake_sentinel)

    class FakeResponse:
        status_code = 200
        text = "{}"

        def json(self):
            return {"continue_url": "https://auth.openai.com/api/accounts/phone-otp/send"}

    class FakeSession:
        cookies = {"oai-did": "device-fixed"}

        def post(self, url, **kwargs):
            captured["url"] = url
            captured.update(kwargs)
            return FakeResponse()

    flow.session = FakeSession()
    monkeypatch.setattr(flow, "_trace_http", lambda *_args, **_kwargs: None)

    assert flow.register_password("+447700900123") is True

    headers = captured["headers"]
    assert headers["Accept"] == "application/json"
    assert headers["Content-Type"] == "application/json"
    assert headers["Origin"] == "https://auth.openai.com"
    assert headers["Referer"] == "https://auth.openai.com/create-account/password"
    assert headers["Sec-Fetch-Dest"] == "empty"
    assert headers["Sec-Fetch-Mode"] == "cors"
    assert headers["Sec-Fetch-Site"] == "same-origin"
    assert "openai-sentinel-token" in headers
    assert "oai-device-id" not in headers


def test_phone_register_password_stops_when_authorize_did_not_land_on_password(monkeypatch):
    auth_flow = _load_auth_flow_module("auth_flow_phone_register_wrong_state_guard_test")
    flow = _make_flow(auth_flow)
    flow._phone_protocol_browser_mode = True
    flow.result.device_id = "device-fixed"
    flow._last_auth_oauth_final_url = "https://auth.openai.com/log-in-or-create-account"
    posted = []

    class FakeSession:
        cookies = {"oai-did": "device-fixed"}

        def get(self, *_args, **_kwargs):
            raise AssertionError("phone protocol must not force-open password page after wrong authorize state")

        def post(self, *args, **kwargs):
            posted.append((args, kwargs))
            raise AssertionError("phone protocol must not submit register from wrong authorize state")

    flow.session = FakeSession()

    assert flow.register_password("+447700900123") is False
    assert "未进入 create-account/password" in flow._last_register_password_error
    assert posted == []


def test_phone_otp_resend_headers_match_browser_fetch_without_device_or_json(monkeypatch):
    auth_flow = _load_auth_flow_module("auth_flow_phone_resend_headers_test")
    flow = _make_flow(auth_flow)
    flow._phone_protocol_browser_mode = True
    flow.result.device_id = "device-fixed"
    captured = {}

    class FakeResponse:
        status_code = 200
        text = '{"success":true}'

    class FakeSession:
        cookies = {"oai-did": "device-fixed"}

        def post(self, url, **kwargs):
            captured["url"] = url
            captured.update(kwargs)
            return FakeResponse()

    flow.session = FakeSession()
    monkeypatch.setattr(flow, "_trace_http", lambda *_args, **_kwargs: None)

    assert flow._phone_otp_resend() is True

    # Browser resend is an empty fetch, not a JSON API call with device headers.
    headers = captured["headers"]
    assert captured["url"] == "https://auth.openai.com/api/accounts/phone-otp/resend"
    assert headers["Accept"] == "*/*"
    assert headers["Origin"] == "https://auth.openai.com"
    assert headers["Referer"] == "https://auth.openai.com/contact-verification"
    assert headers["Sec-Fetch-Dest"] == "empty"
    assert headers["Sec-Fetch-Mode"] == "cors"
    assert headers["Sec-Fetch-Site"] == "same-origin"
    assert headers["x-datadog-origin"] == "rum"
    assert headers["traceparent"].startswith("00-0000000000000000")
    assert "Content-Type" not in headers
    assert "oai-device-id" not in headers
    assert "json" not in captured
    assert "data" not in captured


def test_phone_otp_send_opens_contact_verification_after_redirect(monkeypatch):
    auth_flow = _load_auth_flow_module("auth_flow_phone_send_redirect_page_test")
    flow = _make_flow(auth_flow)
    flow._phone_protocol_browser_mode = True
    calls = []
    traced_steps = []

    class FakeResponse:
        def __init__(self, status_code, location=""):
            self.status_code = status_code
            self.headers = {"Location": location} if location else {}
            self.text = ""

        def json(self):
            return {}

    class FakeSession:
        def get(self, url, **kwargs):
            calls.append((url, kwargs))
            if len(calls) == 1:
                return FakeResponse(302, "https://auth.openai.com/contact-verification")
            return FakeResponse(200)

    flow.session = FakeSession()
    monkeypatch.setattr(flow, "_trace_http", lambda step, *_args, **_kwargs: traced_steps.append(step))

    result = flow._phone_otp_send()

    # The browser follows the 302 as a document navigation before any OTP fetch calls.
    assert result["continue_url"] == "https://auth.openai.com/contact-verification"
    assert result["page"]["type"] == "phone_otp_verification"
    assert [call[0] for call in calls] == [
        "https://auth.openai.com/api/accounts/phone-otp/send",
        "https://auth.openai.com/contact-verification",
    ]
    assert calls[0][1]["allow_redirects"] is False
    assert calls[0][1]["headers"]["Sec-Fetch-Dest"] == "document"
    assert calls[1][1]["headers"]["Referer"] == "https://auth.openai.com/create-account/password"
    assert "Sec-Fetch-Dest" not in calls[1][1]["headers"]
    assert traced_steps == ["phone_otp_send", "phone_otp_contact_verification"]


def test_phone_otp_validate_uses_browser_rum_fetch_headers(monkeypatch):
    auth_flow = _load_auth_flow_module("auth_flow_phone_validate_headers_test")
    flow = _make_flow(auth_flow)
    flow._phone_protocol_browser_mode = True
    flow.result.device_id = "device-fixed"
    captured = {}

    class FakeResponse:
        status_code = 200
        text = "{}"

        def json(self):
            return {"continue_url": "https://auth.openai.com/about-you"}

    class FakeSession:
        cookies = {"oai-did": "device-fixed"}

        def post(self, url, **kwargs):
            captured["url"] = url
            captured.update(kwargs)
            return FakeResponse()

    flow.session = FakeSession()
    monkeypatch.setattr(flow, "_trace_http", lambda *_args, **_kwargs: None)

    assert flow._phone_otp_validate("123456")["continue_url"] == "https://auth.openai.com/about-you"

    # Browser validate is JSON, but still carries Datadog RUM headers and no oai-device-id.
    headers = captured["headers"]
    assert captured["url"] == "https://auth.openai.com/api/accounts/phone-otp/validate"
    assert captured["json"] == {"code": "123456"}
    assert headers["Accept"] == "application/json"
    assert headers["Content-Type"] == "application/json"
    assert headers["Origin"] == "https://auth.openai.com"
    assert headers["Referer"] == "https://auth.openai.com/contact-verification"
    assert headers["Sec-Fetch-Dest"] == "empty"
    assert headers["Sec-Fetch-Mode"] == "cors"
    assert headers["Sec-Fetch-Site"] == "same-origin"
    assert headers["x-datadog-origin"] == "rum"
    assert headers["traceparent"].startswith("00-0000000000000000")
    assert "oai-device-id" not in headers


def test_phone_protocol_reset_starts_fresh_session_and_device(monkeypatch):
    auth_flow = _load_auth_flow_module("auth_flow_phone_reset_session_test")
    flow = _make_flow(auth_flow)
    flow.config.proxy = "socks5://127.0.0.1:18888"
    flow.result.device_id = "old-device"
    flow._last_auth_oauth_final_url = "https://auth.openai.com/log-in/password"
    flow._last_register_password_error = "old error"
    flow._last_register_password_response = {"stale": True}
    flow._last_phone_otp_resend_error = "old resend error"
    created = []

    class FakeSession:
        cookies = {}

    def fake_create_http_session(*, proxy="", impersonate=""):
        created.append((proxy, impersonate))
        return FakeSession()

    monkeypatch.setattr(auth_flow, "create_http_session", fake_create_http_session)

    flow._reset_phone_protocol_browser_session(force_new_device=True)

    # Replacements need a clean browser context; stale login-session cookies can
    # keep forcing the next number into /log-in/password.
    assert created == [("socks5://127.0.0.1:18888", "firefox")]
    assert isinstance(flow.session, FakeSession)
    assert flow.result.device_id == ""
    assert flow._last_auth_oauth_final_url == ""
    assert flow._last_register_password_error == ""
    assert flow._last_register_password_response == {}
    assert flow._last_phone_otp_resend_error == ""


def test_phone_protocol_signup_returns_phone_identity_and_finishes_activation(monkeypatch):
    events = []

    class Activation:
        activation_id = "act-1"
        phone_number = "+447700900123"
        country_id = 16
        country_label = "United Kingdom"

    class FakeHeroSmsProvider:
        manual_phone_number = ""

        def __init__(self, cfg, *, http_proxy=""):
            events.append(("hero_init", cfg, http_proxy))

        def acquire_number(self):
            events.append(("acquire",))
            return Activation()

        def wait_for_code(self, activation):
            events.append(("wait_code", activation.activation_id))
            return "123456"

        def finish(self, activation):
            events.append(("finish", activation.activation_id))

        def cancel(self, activation):
            events.append(("cancel", activation.activation_id))

    fake_herosms = types.ModuleType("herosms_provider")
    fake_herosms.HeroSmsProvider = FakeHeroSmsProvider
    monkeypatch.setitem(sys.modules, "herosms_provider", fake_herosms)

    auth_flow = _load_auth_flow_module("auth_flow_phone_success_test")
    flow = _make_flow(auth_flow)
    flow.config.signup.method = "phone"
    flow.config.signup.bind_email_after_phone = True
    flow.config.phone_sms = types.SimpleNamespace(api_key="hero-key")
    flow.config.proxy = "socks5://127.0.0.1:18888"

    monkeypatch.setattr(flow, "check_proxy", lambda: True)
    monkeypatch.setattr(flow, "get_csrf_token", lambda: "csrf")
    monkeypatch.setattr(flow, "get_auth_url", lambda _csrf, **_kwargs: "https://auth.openai.com/oauth/authorize")
    monkeypatch.setattr(flow, "auth_oauth_init", lambda _auth_url: "device-fixed")
    monkeypatch.setattr(flow, "get_sentinel_token", lambda _device_id: "sentinel")
    monkeypatch.setattr(
        flow,
        "_reset_phone_protocol_browser_session",
        lambda **kwargs: events.append(("reset_session", kwargs.get("force_new_device"))),
        raising=False,
    )
    monkeypatch.setattr(
        flow,
        "authorize_continue_phone_signup",
        lambda *_args, **_kwargs: pytest.fail("phone signup must not use authorize/continue"),
        raising=False,
    )
    monkeypatch.setattr(
        flow,
        "register_password",
        lambda username: events.append(("register_password", username)) or True,
    )
    monkeypatch.setattr(
        flow,
        "_phone_otp_send",
        lambda: events.append(("send_phone_otp",)) or {
            "page": {"type": "phone_otp_verification"},
            "continue_url": "https://auth.openai.com/contact-verification",
        },
    )
    monkeypatch.setattr(
        flow,
        "_phone_otp_validate",
        lambda code: events.append(("validate_phone", code)) or {
            "continue_url": "https://auth.openai.com/about-you",
        },
    )
    monkeypatch.setattr(
        flow,
        "_protocol_complete_about_you_if_needed",
        lambda continue_url, stage="": events.append(("about_you", continue_url, stage)) or "https://auth.openai.com/callback",
    )

    def finalize(continue_url, mail_provider=None):
        events.append(("finalize", continue_url, mail_provider is not None))
        flow.result.access_token = "access-from-test"
        flow.result.session_token = "session-from-test"
        flow.result.cookie_header = "cookie=1"

    monkeypatch.setattr(flow, "_finalize_register_continue_url", finalize, raising=False)

    mail = types.SimpleNamespace(create_mailbox=lambda: "bound@example.com")

    result = flow.run_phone_register(mail)

    assert result.email == "bound@example.com"
    assert result.password == "Secret123!"
    assert result.signup_method == "phone"
    assert result.account_identifier_type == "phone"
    assert result.account_identifier == "+447700900123"
    assert result.bound_email == "bound@example.com"
    assert result.phone_number == "+447700900123"
    assert result.phone_activation_id == "act-1"
    assert result.phone_country_id == "16"
    assert result.phone_country_label == "United Kingdom"
    assert result.access_token == "access-from-test"
    assert ("finish", "act-1") in events
    assert not any(event[0] == "cancel" for event in events)
    assert ("register_password", "+447700900123") in events
    assert ("send_phone_otp",) in events
    assert ("finalize", "https://auth.openai.com/callback", True) in events


def test_phone_protocol_signup_mirrors_browser_register_endpoint_sequence(monkeypatch):
    events = []

    class Activation:
        activation_id = "act-browser"
        phone_number = "+447700900140"
        country_id = 16
        country_label = "United Kingdom"

    class FakeHeroSmsProvider:
        manual_phone_number = ""

        def __init__(self, cfg, *, http_proxy=""):
            pass

        def acquire_number(self):
            events.append(("acquire_number",))
            return Activation()

        def wait_for_code(self, activation):
            events.append(("wait_code", activation.activation_id))
            return "123456"

        def finish(self, activation):
            events.append(("finish", activation.activation_id))

        def cancel(self, activation):
            events.append(("cancel", activation.activation_id))

    fake_herosms = types.ModuleType("herosms_provider")
    fake_herosms.HeroSmsProvider = FakeHeroSmsProvider
    monkeypatch.setitem(sys.modules, "herosms_provider", fake_herosms)

    auth_flow = _load_auth_flow_module("auth_flow_phone_browser_sequence_test")
    flow = _make_flow(auth_flow)
    flow.config.signup.method = "phone"
    flow.config.signup.bind_email_after_phone = False
    flow.config.phone_sms = types.SimpleNamespace(api_key="hero-key")
    flow.config.proxy = ""

    monkeypatch.setattr(flow, "_enable_phone_protocol_browser_mode", lambda: events.append(("enable_browser_mode",)))
    monkeypatch.setattr(flow, "check_proxy", lambda: True)
    monkeypatch.setattr(flow, "get_csrf_token", lambda: "csrf")
    monkeypatch.setattr(
        flow,
        "get_auth_url",
        lambda csrf, **kwargs: events.append(("signin_openai", csrf, kwargs.get("login_hint"))) or "https://auth.openai.com/api/accounts/authorize",
    )
    monkeypatch.setattr(flow, "auth_oauth_init", lambda auth_url: events.append(("authorize", auth_url)) or "device-fixed")
    monkeypatch.setattr(
        flow,
        "authorize_continue_phone_signup",
        lambda *_args, **_kwargs: pytest.fail("browser phone signup does not call authorize/continue for username"),
        raising=False,
    )
    monkeypatch.setattr(flow, "_add_phone_send", lambda *_args, **_kwargs: pytest.fail("browser phone signup does not call add-phone/send"))
    monkeypatch.setattr(flow, "register_password", lambda username: events.append(("user_register", username)) or True)
    monkeypatch.setattr(flow, "_phone_otp_send", lambda: events.append(("phone_otp_send",)) or {"continue_url": "https://auth.openai.com/contact-verification"})
    monkeypatch.setattr(flow, "_phone_otp_validate", lambda code: events.append(("phone_otp_validate", code)) or {"continue_url": "https://auth.openai.com/about-you"})
    monkeypatch.setattr(flow, "_protocol_complete_about_you_if_needed", lambda continue_url, stage="": events.append(("about_you", continue_url, stage)) or "https://chatgpt.com/api/auth/callback/openai?code=web-code")
    monkeypatch.setattr(
        flow,
        "_finalize_register_continue_url",
        lambda continue_url, mail_provider=None: events.append(("finalize", continue_url)) or setattr(flow.result, "access_token", "access"),
        raising=False,
    )

    result = flow.run_phone_register(types.SimpleNamespace(create_mailbox=lambda: "unused@example.com"))

    assert result.access_token == "access"
    assert events[:6] == [
        ("acquire_number",),
        ("enable_browser_mode",),
        ("signin_openai", "csrf", "+447700900140"),
        ("authorize", "https://auth.openai.com/api/accounts/authorize"),
        ("user_register", "+447700900140"),
        ("phone_otp_send",),
    ]
    assert ("phone_otp_validate", "123456") in events


def test_phone_protocol_signup_cancels_activation_on_failure(monkeypatch):
    events = []

    class Activation:
        activation_id = "act-2"
        phone_number = "+447700900124"
        country_id = 16
        country_label = "United Kingdom"

    class FakeHeroSmsProvider:
        manual_phone_number = ""

        def __init__(self, cfg, *, http_proxy=""):
            pass

        def acquire_number(self):
            events.append(("acquire",))
            return Activation()

        def wait_for_code(self, activation):
            events.append(("wait_code", activation.activation_id))
            return "123456"

        def finish(self, activation):
            events.append(("finish", activation.activation_id))

        def cancel(self, activation):
            events.append(("cancel", activation.activation_id))

    fake_herosms = types.ModuleType("herosms_provider")
    fake_herosms.HeroSmsProvider = FakeHeroSmsProvider
    monkeypatch.setitem(sys.modules, "herosms_provider", fake_herosms)

    auth_flow = _load_auth_flow_module("auth_flow_phone_cancel_test")
    flow = _make_flow(auth_flow)
    flow.config.signup.method = "phone"
    flow.config.signup.bind_email_after_phone = False
    flow.config.phone_sms = types.SimpleNamespace(api_key="hero-key")
    flow.config.proxy = ""

    monkeypatch.setattr(flow, "check_proxy", lambda: True)
    monkeypatch.setattr(flow, "get_csrf_token", lambda: "csrf")
    monkeypatch.setattr(flow, "get_auth_url", lambda _csrf, **_kwargs: "https://auth.openai.com/oauth/authorize")
    monkeypatch.setattr(flow, "auth_oauth_init", lambda _auth_url: "device-fixed")
    monkeypatch.setattr(flow, "get_sentinel_token", lambda _device_id: "sentinel")
    monkeypatch.setattr(flow, "authorize_continue_phone_signup", lambda *_args: {}, raising=False)
    monkeypatch.setattr(flow, "register_password", lambda _username: True)
    monkeypatch.setattr(
        flow,
        "_phone_otp_send",
        lambda: {
            "page": {"type": "phone_otp_verification"},
            "continue_url": "https://auth.openai.com/contact-verification",
        },
    )
    monkeypatch.setattr(
        flow,
        "_phone_otp_validate",
        lambda _code: (_ for _ in ()).throw(RuntimeError("bad code")),
    )

    with pytest.raises(RuntimeError, match="bad code"):
        flow.run_phone_register(types.SimpleNamespace(create_mailbox=lambda: "unused@example.com"))

    assert ("cancel", "act-2") in events
    assert not any(event[0] == "finish" for event in events)


def test_phone_protocol_signup_restarts_with_new_number_on_password_mismatch(monkeypatch):
    events = []

    class OldActivation:
        activation_id = "old-act"
        phone_number = "+447700900130"
        country_id = 16
        country_label = "United Kingdom"

    class NewActivation:
        activation_id = "new-act"
        phone_number = "+447700900131"
        country_id = 16
        country_label = "United Kingdom"

    class FakeHeroSmsProvider:
        manual_phone_number = ""
        replacement_limit = 2
        resend_attempts = 1

        def __init__(self, cfg, *, http_proxy=""):
            self.activations = [OldActivation(), NewActivation()]

        def acquire_number(self):
            activation = self.activations.pop(0)
            events.append(("acquire", activation.activation_id))
            return activation

        def wait_for_code(self, activation):
            events.append(("wait_code", activation.activation_id))
            return "123456"

        def finish(self, activation):
            events.append(("finish", activation.activation_id))

        def cancel(self, activation):
            events.append(("cancel", activation.activation_id))

    fake_herosms = types.ModuleType("herosms_provider")
    fake_herosms.HeroSmsProvider = FakeHeroSmsProvider
    monkeypatch.setitem(sys.modules, "herosms_provider", fake_herosms)

    auth_flow = _load_auth_flow_module("auth_flow_phone_password_mismatch_retry_test")
    flow = _make_flow(auth_flow)
    flow.config.signup.method = "phone"
    flow.config.signup.bind_email_after_phone = True
    flow.config.phone_sms = types.SimpleNamespace(api_key="hero-key")
    flow.config.proxy = ""

    monkeypatch.setattr(flow, "check_proxy", lambda: True)
    monkeypatch.setattr(flow, "get_csrf_token", lambda: "csrf")
    monkeypatch.setattr(flow, "get_auth_url", lambda _csrf, **_kwargs: "https://auth.openai.com/oauth/authorize")
    monkeypatch.setattr(flow, "auth_oauth_init", lambda _auth_url: "device-fixed")
    monkeypatch.setattr(flow, "get_sentinel_token", lambda _device_id: "sentinel")
    monkeypatch.setattr(
        flow,
        "_reset_phone_protocol_browser_session",
        lambda **kwargs: events.append(("reset_session", kwargs.get("force_new_device"))),
    )
    monkeypatch.setattr(
        flow,
        "authorize_continue_phone_signup",
        lambda *_args, **_kwargs: pytest.fail("phone signup must not use authorize/continue"),
        raising=False,
    )

    def register_password(username):
        events.append(("register_password", username))
        if username == "+447700900130":
            flow._last_register_password_error = "landed on login password page after signup password submit"
            return False
        return True

    monkeypatch.setattr(flow, "register_password", register_password)
    monkeypatch.setattr(
        flow,
        "_phone_otp_send",
        lambda: events.append(("send_phone_otp", flow.result.phone_number)) or {
            "page": {"type": "phone_otp_verification"},
            "continue_url": "https://auth.openai.com/contact-verification",
        },
    )
    monkeypatch.setattr(flow, "_phone_otp_validate", lambda _code: {"continue_url": "https://auth.openai.com/about-you"})
    monkeypatch.setattr(flow, "_protocol_complete_about_you_if_needed", lambda continue_url, stage="": continue_url)
    monkeypatch.setattr(
        flow,
        "_finalize_register_continue_url",
        lambda continue_url, mail_provider=None: setattr(flow.result, "access_token", "access"),
        raising=False,
    )

    result = flow.run_phone_register(types.SimpleNamespace(create_mailbox=lambda: "bound@example.com"))

    assert result.phone_number == "+447700900131"
    assert result.account_identifier == "+447700900131"
    assert ("cancel", "old-act") in events
    assert ("finish", "new-act") in events
    assert ("reset_session", True) in events
    assert ("register_password", "+447700900130") in events
    assert ("register_password", "+447700900131") in events


def test_phone_protocol_signup_restarts_with_new_number_on_account_creation_failed(monkeypatch):
    events = []

    class OldActivation:
        activation_id = "old-act"
        phone_number = "+447700900132"
        country_id = 16
        country_label = "United Kingdom"

    class NewActivation:
        activation_id = "new-act"
        phone_number = "+447700900133"
        country_id = 16
        country_label = "United Kingdom"

    class FakeHeroSmsProvider:
        manual_phone_number = ""
        replacement_limit = 2
        resend_attempts = 1

        def __init__(self, cfg, *, http_proxy=""):
            self.activations = [OldActivation(), NewActivation()]

        def acquire_number(self):
            activation = self.activations.pop(0)
            events.append(("acquire", activation.activation_id))
            return activation

        def wait_for_code(self, activation):
            events.append(("wait_code", activation.activation_id))
            return "123456"

        def finish(self, activation):
            events.append(("finish", activation.activation_id))

        def cancel(self, activation):
            events.append(("cancel", activation.activation_id))

    fake_herosms = types.ModuleType("herosms_provider")
    fake_herosms.HeroSmsProvider = FakeHeroSmsProvider
    monkeypatch.setitem(sys.modules, "herosms_provider", fake_herosms)

    auth_flow = _load_auth_flow_module("auth_flow_phone_account_creation_failed_retry_test")
    flow = _make_flow(auth_flow)
    flow.config.signup.method = "phone"
    flow.config.signup.bind_email_after_phone = True
    flow.config.phone_sms = types.SimpleNamespace(api_key="hero-key")
    flow.config.proxy = ""

    monkeypatch.setattr(flow, "check_proxy", lambda: True)
    monkeypatch.setattr(flow, "get_csrf_token", lambda: "csrf")
    monkeypatch.setattr(flow, "get_auth_url", lambda _csrf, **_kwargs: "https://auth.openai.com/oauth/authorize")
    monkeypatch.setattr(flow, "auth_oauth_init", lambda _auth_url: "device-fixed")
    monkeypatch.setattr(flow, "get_sentinel_token", lambda _device_id: "sentinel")
    monkeypatch.setattr(
        flow,
        "_reset_phone_protocol_browser_session",
        lambda **kwargs: events.append(("reset_session", kwargs.get("force_new_device"))),
    )
    monkeypatch.setattr(
        flow,
        "authorize_continue_phone_signup",
        lambda *_args, **_kwargs: pytest.fail("phone signup must not use authorize/continue"),
        raising=False,
    )

    def register_password(username):
        events.append(("register_password", username))
        if username == "+447700900132":
            flow._last_register_password_error = (
                'HTTP 400: {"error":{"message":"Failed to create account. Please try again.",'
                '"type":"invalid_request_error","code":"account_creation_failed"}}'
            )
            return False
        return True

    monkeypatch.setattr(flow, "register_password", register_password)
    monkeypatch.setattr(
        flow,
        "_phone_otp_send",
        lambda: events.append(("send_phone_otp", flow.result.phone_number)) or {
            "page": {"type": "phone_otp_verification"},
            "continue_url": "https://auth.openai.com/contact-verification",
        },
    )
    monkeypatch.setattr(flow, "_phone_otp_validate", lambda _code: {"continue_url": "https://auth.openai.com/about-you"})
    monkeypatch.setattr(flow, "_protocol_complete_about_you_if_needed", lambda continue_url, stage="": continue_url)
    monkeypatch.setattr(
        flow,
        "_finalize_register_continue_url",
        lambda continue_url, mail_provider=None: setattr(flow.result, "access_token", "access"),
        raising=False,
    )

    result = flow.run_phone_register(types.SimpleNamespace(create_mailbox=lambda: "bound@example.com"))

    assert result.phone_number == "+447700900133"
    assert ("cancel", "old-act") in events
    assert ("finish", "new-act") in events
    assert ("reset_session", True) in events
    assert ("register_password", "+447700900132") in events
    assert ("register_password", "+447700900133") in events


def test_phone_protocol_signup_retries_rejected_sms_code_with_new_message(monkeypatch):
    events = []

    class Activation:
        activation_id = "act-otp"
        phone_number = "+447700900132"
        country_id = 16
        country_label = "United Kingdom"

    class FakeHeroSmsProvider:
        manual_phone_number = ""
        replacement_limit = 0
        resend_attempts = 2
        code_timeout_windows = 1
        code_wait_seconds = 60
        code_poll_interval_seconds = 5
        code_poll_rounds = 4

        def __init__(self, cfg, *, http_proxy=""):
            self.codes = ["111111", "222222"]

        def acquire_number(self):
            return Activation()

        def poll_code(self, activation, timeout=None, interval=None, max_rounds=None, ignored_codes=None):
            events.append(("poll", activation.activation_id, set(ignored_codes or set())))
            return self.codes.pop(0)

        def request_additional_sms(self, activation):
            events.append(("additional_sms", activation.activation_id))

        def finish(self, activation):
            events.append(("finish", activation.activation_id))

        def cancel(self, activation):
            events.append(("cancel", activation.activation_id))

    fake_herosms = types.ModuleType("herosms_provider")
    fake_herosms.HeroSmsProvider = FakeHeroSmsProvider
    monkeypatch.setitem(sys.modules, "herosms_provider", fake_herosms)

    auth_flow = _load_auth_flow_module("auth_flow_phone_wrong_sms_retry_test")
    flow = _make_flow(auth_flow)
    flow.config.signup.method = "phone"
    flow.config.signup.bind_email_after_phone = False
    flow.config.phone_sms = types.SimpleNamespace(api_key="hero-key")
    flow.config.proxy = ""

    monkeypatch.setattr(flow, "check_proxy", lambda: True)
    monkeypatch.setattr(flow, "get_csrf_token", lambda: "csrf")
    monkeypatch.setattr(flow, "get_auth_url", lambda _csrf, **_kwargs: "https://auth.openai.com/oauth/authorize")
    monkeypatch.setattr(flow, "auth_oauth_init", lambda _auth_url: "device-fixed")
    monkeypatch.setattr(flow, "get_sentinel_token", lambda _device_id: "sentinel")
    monkeypatch.setattr(flow, "authorize_continue_phone_signup", lambda *_args: {}, raising=False)
    monkeypatch.setattr(flow, "register_password", lambda _username: True)
    monkeypatch.setattr(
        flow,
        "_phone_otp_send",
        lambda: {
            "page": {"type": "phone_otp_verification"},
            "continue_url": "https://auth.openai.com/contact-verification",
        },
    )
    monkeypatch.setattr(flow, "_phone_otp_resend", lambda: events.append(("openai_resend",)) or True)

    def validate(code):
        events.append(("validate", code))
        if code == "111111":
            raise RuntimeError("wrong_phone_otp_code 401")
        return {"continue_url": "https://auth.openai.com/about-you"}

    monkeypatch.setattr(flow, "_phone_otp_validate", validate)
    monkeypatch.setattr(flow, "_protocol_complete_about_you_if_needed", lambda continue_url, stage="": continue_url)
    monkeypatch.setattr(
        flow,
        "_finalize_register_continue_url",
        lambda continue_url, mail_provider=None: setattr(flow.result, "access_token", "access"),
        raising=False,
    )

    result = flow.run_phone_register(types.SimpleNamespace(create_mailbox=lambda: "unused@example.com"))

    assert result.access_token == "access"
    assert ("validate", "111111") in events
    assert ("validate", "222222") in events
    assert ("additional_sms", "act-otp") in events
    assert ("openai_resend",) in events
    assert ("poll", "act-otp", {"111111"}) in events
    assert not any(event[0] == "cancel" for event in events)


def test_phone_protocol_code_wait_filters_old_code_even_when_provider_returns_it(monkeypatch):
    auth_flow = _load_auth_flow_module("auth_flow_phone_wait_filters_old_code_test")
    flow = _make_flow(auth_flow)
    events = []

    class Activation:
        activation_id = "act-filter"

    class FakeHero:
        code_timeout_windows = 2
        code_wait_seconds = 60
        code_poll_interval_seconds = 5
        code_poll_rounds = 4

        def __init__(self):
            self.codes = ["111111", "222222"]

        def poll_code(self, activation, timeout=None, interval=None, max_rounds=None, ignored_codes=None):
            events.append(("poll", activation.activation_id, set(ignored_codes or set())))
            return self.codes.pop(0)

    monkeypatch.setattr(
        flow,
        "_request_next_phone_sms_protocol",
        lambda _hero, activation, reason: events.append(("request_next", activation.activation_id, reason)),
        raising=False,
    )

    code = flow._wait_for_phone_protocol_code(FakeHero(), Activation(), ignored_codes={"111111"})

    assert code == "222222"
    assert ("request_next", "act-filter", "HeroSMS 仍返回已拒绝的旧验证码: 111111") in events
    assert events.count(("poll", "act-filter", {"111111"})) == 2


def test_phone_protocol_signup_replaces_number_after_sms_timeout(monkeypatch):
    events = []

    class OldActivation:
        activation_id = "old-timeout"
        phone_number = "+447700900133"
        country_id = 16
        country_label = "United Kingdom"

    class NewActivation:
        activation_id = "new-timeout"
        phone_number = "+447700900134"
        country_id = 16
        country_label = "United Kingdom"

    class FakeHeroSmsProvider:
        manual_phone_number = ""
        replacement_limit = 1
        resend_attempts = 1
        code_timeout_windows = 1
        code_wait_seconds = 60
        code_poll_interval_seconds = 5
        code_poll_rounds = 4

        def __init__(self, cfg, *, http_proxy=""):
            self.activations = [OldActivation(), NewActivation()]

        def acquire_number(self):
            activation = self.activations.pop(0)
            events.append(("acquire", activation.activation_id))
            return activation

        def poll_code(self, activation, timeout=None, interval=None, max_rounds=None, ignored_codes=None):
            events.append(("poll", activation.activation_id))
            if activation.activation_id == "old-timeout":
                raise TimeoutError("等待 HeroSMS 验证码超时，最后状态: STATUS_WAIT_CODE")
            return "123456"

        def finish(self, activation):
            events.append(("finish", activation.activation_id))

        def cancel(self, activation):
            events.append(("cancel", activation.activation_id))

    fake_herosms = types.ModuleType("herosms_provider")
    fake_herosms.HeroSmsProvider = FakeHeroSmsProvider
    monkeypatch.setitem(sys.modules, "herosms_provider", fake_herosms)

    auth_flow = _load_auth_flow_module("auth_flow_phone_sms_timeout_replacement_test")
    flow = _make_flow(auth_flow)
    flow.config.signup.method = "phone"
    flow.config.signup.bind_email_after_phone = True
    flow.config.phone_sms = types.SimpleNamespace(api_key="hero-key")
    flow.config.proxy = ""

    monkeypatch.setattr(flow, "check_proxy", lambda: True)
    monkeypatch.setattr(flow, "get_csrf_token", lambda: "csrf")
    monkeypatch.setattr(flow, "get_auth_url", lambda _csrf, **_kwargs: "https://auth.openai.com/oauth/authorize")
    monkeypatch.setattr(flow, "auth_oauth_init", lambda _auth_url: "device-fixed")
    monkeypatch.setattr(flow, "get_sentinel_token", lambda _device_id: "sentinel")
    monkeypatch.setattr(
        flow,
        "authorize_continue_phone_signup",
        lambda *_args, **_kwargs: pytest.fail("phone signup must not use authorize/continue"),
        raising=False,
    )
    monkeypatch.setattr(flow, "register_password", lambda username: events.append(("register_password", username)) or True)
    monkeypatch.setattr(
        flow,
        "_phone_otp_send",
        lambda: events.append(("send_phone_otp", flow.result.phone_number)) or {
            "page": {"type": "phone_otp_verification"},
            "continue_url": "https://auth.openai.com/contact-verification",
        },
    )
    monkeypatch.setattr(flow, "_phone_otp_validate", lambda _code: {"continue_url": "https://auth.openai.com/about-you"})
    monkeypatch.setattr(flow, "_protocol_complete_about_you_if_needed", lambda continue_url, stage="": continue_url)
    monkeypatch.setattr(
        flow,
        "_finalize_register_continue_url",
        lambda continue_url, mail_provider=None: setattr(flow.result, "access_token", "access"),
        raising=False,
    )

    result = flow.run_phone_register(types.SimpleNamespace(create_mailbox=lambda: "bound@example.com"))

    assert result.phone_number == "+447700900134"
    assert ("cancel", "old-timeout") in events
    assert ("finish", "new-timeout") in events
    assert ("register_password", "+447700900133") in events
    assert ("register_password", "+447700900134") in events


def test_phone_protocol_signup_replaces_number_after_resend_fraud_guard(monkeypatch):
    events = []

    class OldActivation:
        activation_id = "old-fraud"
        phone_number = "+447700900135"
        country_id = 16
        country_label = "United Kingdom"

    class NewActivation:
        activation_id = "new-fraud"
        phone_number = "+447700900136"
        country_id = 16
        country_label = "United Kingdom"

    class FakeHeroSmsProvider:
        manual_phone_number = ""
        replacement_limit = 1
        resend_attempts = 1
        code_timeout_windows = 2
        code_wait_seconds = 60
        code_poll_interval_seconds = 5
        code_poll_rounds = 4

        def __init__(self, cfg, *, http_proxy=""):
            self.activations = [OldActivation(), NewActivation()]

        def acquire_number(self):
            activation = self.activations.pop(0)
            events.append(("acquire", activation.activation_id))
            return activation

        def poll_code(self, activation, timeout=None, interval=None, max_rounds=None, ignored_codes=None):
            events.append(("poll", activation.activation_id))
            if activation.activation_id == "old-fraud":
                raise TimeoutError("等待 HeroSMS 验证码超时，最后状态: STATUS_WAIT_CODE")
            return "123456"

        def request_additional_sms(self, activation):
            events.append(("additional_sms", activation.activation_id))

        def finish(self, activation):
            events.append(("finish", activation.activation_id))

        def cancel(self, activation):
            events.append(("cancel", activation.activation_id))

    fake_herosms = types.ModuleType("herosms_provider")
    fake_herosms.HeroSmsProvider = FakeHeroSmsProvider
    monkeypatch.setitem(sys.modules, "herosms_provider", fake_herosms)

    auth_flow = _load_auth_flow_module("auth_flow_phone_resend_fraud_replacement_test")
    flow = _make_flow(auth_flow)
    flow.config.signup.method = "phone"
    flow.config.signup.bind_email_after_phone = False
    flow.config.phone_sms = types.SimpleNamespace(api_key="hero-key")
    flow.config.proxy = ""

    monkeypatch.setattr(flow, "check_proxy", lambda: True)
    monkeypatch.setattr(flow, "get_csrf_token", lambda: "csrf")
    monkeypatch.setattr(flow, "get_auth_url", lambda _csrf, **_kwargs: "https://auth.openai.com/oauth/authorize")
    monkeypatch.setattr(flow, "auth_oauth_init", lambda _auth_url: "device-fixed")
    monkeypatch.setattr(flow, "get_sentinel_token", lambda _device_id: "sentinel")
    monkeypatch.setattr(flow, "register_password", lambda username: events.append(("register_password", username)) or True)
    monkeypatch.setattr(
        flow,
        "_phone_otp_send",
        lambda: events.append(("send_phone_otp", flow.result.phone_number)) or {
            "page": {"type": "phone_otp_verification"},
            "continue_url": "https://auth.openai.com/contact-verification",
        },
    )

    def resend_fraud_guard():
        events.append(("openai_resend", flow.result.phone_number))
        flow._last_phone_otp_resend_error = (
            "HTTP 400: {\"code\":\"fraud_guard\","
            "\"message\":\"We've detected suspicious behavior from phone numbers similar to yours.\"}"
        )
        return False

    monkeypatch.setattr(flow, "_phone_otp_resend", resend_fraud_guard)
    monkeypatch.setattr(flow, "_phone_otp_validate", lambda _code: {"continue_url": "https://auth.openai.com/about-you"})
    monkeypatch.setattr(flow, "_protocol_complete_about_you_if_needed", lambda continue_url, stage="": continue_url)
    monkeypatch.setattr(
        flow,
        "_finalize_register_continue_url",
        lambda continue_url, mail_provider=None: setattr(flow.result, "access_token", "access"),
        raising=False,
    )

    result = flow.run_phone_register(types.SimpleNamespace(create_mailbox=lambda: "unused@example.com"))

    # fraud_guard belongs to the phone number, so retry with a fresh activation immediately.
    assert result.phone_number == "+447700900136"
    assert events.count(("poll", "old-fraud")) == 1
    assert ("cancel", "old-fraud") in events
    assert ("finish", "new-fraud") in events
    assert ("openai_resend", "+447700900135") in events


def test_phone_protocol_signup_binds_email_when_add_email_state_returned(monkeypatch):
    events = []

    class Activation:
        activation_id = "act-3"
        phone_number = "+447700900125"
        country_id = 16
        country_label = "United Kingdom"

    class FakeHeroSmsProvider:
        manual_phone_number = ""

        def __init__(self, cfg, *, http_proxy=""):
            pass

        def acquire_number(self):
            return Activation()

        def wait_for_code(self, activation):
            events.append(("wait_phone", activation.activation_id))
            return "123456"

        def finish(self, activation):
            events.append(("finish", activation.activation_id))

        def cancel(self, activation):
            events.append(("cancel", activation.activation_id))

    fake_herosms = types.ModuleType("herosms_provider")
    fake_herosms.HeroSmsProvider = FakeHeroSmsProvider
    monkeypatch.setitem(sys.modules, "herosms_provider", fake_herosms)

    auth_flow = _load_auth_flow_module("auth_flow_phone_bind_email_test")
    flow = _make_flow(auth_flow)
    flow.config.signup.method = "phone"
    flow.config.signup.bind_email_after_phone = True
    flow.config.phone_sms = types.SimpleNamespace(api_key="hero-key")
    flow.config.proxy = ""

    monkeypatch.setattr(flow, "check_proxy", lambda: True)
    monkeypatch.setattr(flow, "get_csrf_token", lambda: "csrf")
    monkeypatch.setattr(flow, "get_auth_url", lambda _csrf, **_kwargs: "https://auth.openai.com/oauth/authorize")
    monkeypatch.setattr(flow, "auth_oauth_init", lambda _auth_url: "device-fixed")
    monkeypatch.setattr(flow, "get_sentinel_token", lambda _device_id: "sentinel")
    monkeypatch.setattr(flow, "authorize_continue_phone_signup", lambda *_args: {}, raising=False)
    monkeypatch.setattr(flow, "register_password", lambda _username: True)
    monkeypatch.setattr(
        flow,
        "_phone_otp_send",
        lambda: {
            "page": {"type": "phone_otp_verification"},
            "continue_url": "https://auth.openai.com/contact-verification",
        },
    )
    monkeypatch.setattr(
        flow,
        "_phone_otp_validate",
        lambda _code: {
            "continue_url": "https://auth.openai.com/add-email",
        },
    )
    monkeypatch.setattr(
        flow,
        "_add_email_send",
        lambda email: events.append(("add_email_send", email)) or {
            "page": {"type": "email_otp_verification"},
            "continue_url": "https://auth.openai.com/email-verification",
        },
        raising=False,
    )
    monkeypatch.setattr(
        flow,
        "verify_otp",
        lambda code: events.append(("verify_email", code)) or {
            "continue_url": "https://auth.openai.com/about-you",
        },
    )
    monkeypatch.setattr(
        flow,
        "_protocol_complete_about_you_if_needed",
        lambda continue_url, stage="": events.append(("about_you", continue_url, stage)) or "https://auth.openai.com/callback",
    )

    def finalize(continue_url, mail_provider=None):
        events.append(("finalize", continue_url))
        flow.result.access_token = "access"

    monkeypatch.setattr(flow, "_finalize_register_continue_url", finalize, raising=False)

    mail = types.SimpleNamespace(
        create_mailbox=lambda: "bound@example.com",
        wait_for_otp=lambda email, timeout=0, issued_after=0, ignored_codes=None: events.append(
            ("wait_email", email, timeout, issued_after)
        ) or "654321",
    )

    result = flow.run_phone_register(mail)

    assert result.bound_email == "bound@example.com"
    assert ("add_email_send", "bound@example.com") in events
    assert any(event[0] == "wait_email" and event[1] == "bound@example.com" for event in events)
    assert ("verify_email", "654321") in events
    assert ("finalize", "https://auth.openai.com/callback") in events


def test_phone_protocol_signup_handles_direct_email_verification_after_phone(monkeypatch):
    events = []

    class Activation:
        activation_id = "act-4"
        phone_number = "+447700900126"
        country_id = 16
        country_label = "United Kingdom"

    class FakeHeroSmsProvider:
        manual_phone_number = ""

        def __init__(self, cfg, *, http_proxy=""):
            pass

        def acquire_number(self):
            return Activation()

        def wait_for_code(self, activation):
            return "123456"

        def finish(self, activation):
            events.append(("finish", activation.activation_id))

        def cancel(self, activation):
            events.append(("cancel", activation.activation_id))

    fake_herosms = types.ModuleType("herosms_provider")
    fake_herosms.HeroSmsProvider = FakeHeroSmsProvider
    monkeypatch.setitem(sys.modules, "herosms_provider", fake_herosms)

    auth_flow = _load_auth_flow_module("auth_flow_phone_direct_email_otp_test")
    flow = _make_flow(auth_flow)
    flow.config.signup.method = "phone"
    flow.config.signup.bind_email_after_phone = True
    flow.config.phone_sms = types.SimpleNamespace(api_key="hero-key")
    flow.config.proxy = ""

    monkeypatch.setattr(flow, "check_proxy", lambda: True)
    monkeypatch.setattr(flow, "get_csrf_token", lambda: "csrf")
    monkeypatch.setattr(flow, "get_auth_url", lambda _csrf, **_kwargs: "https://auth.openai.com/oauth/authorize")
    monkeypatch.setattr(flow, "auth_oauth_init", lambda _auth_url: "device-fixed")
    monkeypatch.setattr(flow, "get_sentinel_token", lambda _device_id: "sentinel")
    monkeypatch.setattr(flow, "authorize_continue_phone_signup", lambda *_args: {}, raising=False)
    monkeypatch.setattr(flow, "register_password", lambda _username: True)
    monkeypatch.setattr(
        flow,
        "_phone_otp_send",
        lambda: {
            "page": {"type": "phone_otp_verification"},
            "continue_url": "https://auth.openai.com/contact-verification",
        },
    )
    monkeypatch.setattr(
        flow,
        "_phone_otp_validate",
        lambda _code: {
            "page": {"type": "email_otp_verification"},
            "continue_url": "https://auth.openai.com/email-verification",
        },
    )
    monkeypatch.setattr(
        flow,
        "kickoff_otp_delivery",
        lambda mode: events.append(("kickoff", mode)) or True,
    )
    monkeypatch.setattr(
        flow,
        "verify_otp",
        lambda code: events.append(("verify_email", code)) or {
            "continue_url": "https://auth.openai.com/about-you",
        },
    )
    monkeypatch.setattr(
        flow,
        "_protocol_complete_about_you_if_needed",
        lambda continue_url, stage="": "https://auth.openai.com/callback",
    )
    monkeypatch.setattr(
        flow,
        "_finalize_register_continue_url",
        lambda continue_url, mail_provider=None: setattr(flow.result, "access_token", "access"),
        raising=False,
    )

    mail = types.SimpleNamespace(
        create_mailbox=lambda: "bound@example.com",
        wait_for_otp=lambda email, timeout=0, issued_after=0, ignored_codes=None: events.append(
            ("wait_email", email)
        ) or "654321",
    )

    result = flow.run_phone_register(mail)

    assert result.access_token == "access"
    assert ("kickoff", "protocol_phone_bind_email") in events
    assert ("wait_email", "bound@example.com") in events
    assert ("verify_email", "654321") in events


def test_protocol_otp_delivery_uses_resend_before_passwordless(monkeypatch):
    auth_flow = _load_auth_flow_module("auth_flow_protocol_otp_delivery_test")
    flow = _make_flow(auth_flow)
    calls = []

    monkeypatch.setattr(
        flow,
        "send_passwordless_otp",
        lambda referer="": calls.append(("passwordless", referer)) or False,
    )
    monkeypatch.setattr(
        flow,
        "resend_otp",
        lambda referer="": calls.append(("resend", referer)) or True,
    )
    monkeypatch.setattr(
        flow,
        "send_otp",
        lambda referer="": calls.append(("send", referer)) or None,
    )

    assert flow.kickoff_otp_delivery("protocol_need_otp") is True
    assert calls == [("resend", "https://auth.openai.com/email-verification")]


def test_protocol_login_stops_before_token_exchange_when_add_phone_unhandled(monkeypatch):
    auth_flow = _load_auth_flow_module("auth_flow_protocol_add_phone_test")
    flow = _make_flow(auth_flow)
    calls = []

    monkeypatch.setenv("OAUTH_REFRESH_ONLY", "1")
    monkeypatch.setenv("OAUTH_CODEX_RT_BEFORE_CALLBACK", "1")
    monkeypatch.delenv("OPENAI_PHONE_NUMBER", raising=False)
    monkeypatch.setattr(flow, "check_proxy", lambda: True)
    monkeypatch.setattr(flow, "get_csrf_token", lambda: "csrf")
    monkeypatch.setattr(flow, "get_auth_url", lambda _csrf: "https://auth.openai.com/oauth/authorize")
    monkeypatch.setattr(flow, "auth_oauth_init", lambda _auth_url: "device-fixed")
    monkeypatch.setattr(flow, "get_sentinel_token", lambda _device_id: "sentinel")
    monkeypatch.setattr(flow, "kickoff_otp_delivery", lambda _mode: True)
    monkeypatch.setattr(flow, "fetch_client_auth_session_dump", lambda _stage="": {})
    monkeypatch.setattr(flow, "follow_redirect_chain", lambda _url: pytest.fail("stale add-phone URL should not be followed"))
    monkeypatch.setattr(flow, "oauth_token_exchange", lambda *_args, **_kwargs: pytest.fail("stale add-phone URL should not be exchanged"))

    def authorize_continue(**_kwargs):
        return {
            "page": {
                "type": "email_otp_verification",
                "payload": {"email_verification_mode": "passwordless_login"},
            },
            "continue_url": "https://auth.openai.com/email-verification",
        }

    def verify_otp(_code):
        return {
            "page": {"type": "add_phone"},
            "continue_url": "https://auth.openai.com/add-phone",
        }

    def codex_rt_exchange(**_kwargs):
        if flow._codex_rt_attempted:
            return False
        flow._codex_rt_attempted = True
        calls.append("codex_rt_exchange")
        return False

    monkeypatch.setattr(flow, "authorize_continue", authorize_continue)
    monkeypatch.setattr(flow, "verify_otp", verify_otp)
    monkeypatch.setattr(flow, "_handle_add_phone_verification", lambda continue_url="": continue_url)
    monkeypatch.setattr(flow, "oauth_codex_rt_exchange", codex_rt_exchange)

    mail = types.SimpleNamespace(wait_for_otp=lambda email, timeout=0, issued_after=0: "123456")

    with pytest.raises(RuntimeError, match="add-phone"):
        flow.run_protocol_login(mail, "user@example.com", password="")

    assert calls == ["codex_rt_exchange"]


def test_phone_protocol_login_runs_codex_oauth_directly(monkeypatch):
    auth_flow = _load_auth_flow_module("auth_flow_phone_protocol_login_test")
    flow = _make_flow(auth_flow)
    events = []

    monkeypatch.setenv("OAUTH_REFRESH_ONLY", "1")
    monkeypatch.setenv("OAUTH_CODEX_RT_BEFORE_CALLBACK", "1")
    monkeypatch.setenv("OAUTH_CODEX_RT_EXCHANGE", "0")
    monkeypatch.setattr(flow, "check_proxy", lambda: True)

    def codex_rt_exchange(**kwargs):
        events.append(("codex_rt", kwargs.get("force_retry", False)))
        flow.result.refresh_token = "rt-phone-protocol"
        return True

    monkeypatch.setattr(flow, "_enable_phone_protocol_browser_mode", lambda: events.append(("enable_phone_mode",)))
    monkeypatch.setattr(
        flow,
        "_start_phone_protocol_auth_state",
        lambda _phone: pytest.fail("phone RT protocol must start from Codex OAuth, not ChatGPT signin"),
    )
    monkeypatch.setattr(
        flow,
        "login_password_verify",
        lambda _password: pytest.fail("outer phone RT login must be driven inside the Codex OAuth chain"),
    )
    monkeypatch.setattr(flow, "oauth_codex_rt_exchange", codex_rt_exchange)

    mail = types.SimpleNamespace(name="mail")
    result = flow.run_phone_protocol_login(
        mail,
        "+55169984366",
        password="phone-pass",
        bound_email="bound@example.com",
        phone_activation_id="act-1",
        phone_country_id="73",
        phone_country_label="Brazil",
    )

    assert result.refresh_token == "rt-phone-protocol"
    assert result.account_identifier_type == "phone"
    assert result.account_identifier == "+55169984366"
    assert result.phone_number == "+55169984366"
    assert result.bound_email == "bound@example.com"
    assert events == [("enable_phone_mode",), ("codex_rt", False)]


def test_codex_phone_login_from_log_in_uses_phone_then_bound_email(monkeypatch):
    auth_flow = _load_auth_flow_module("auth_flow_codex_phone_login_order_test")
    flow = _make_flow(auth_flow)
    events = []
    flow.result.signup_method = "phone"
    flow.result.account_identifier_type = "phone"
    flow.result.account_identifier = "+55169984366"
    flow.result.phone_number = "+55169984366"
    flow.result.bound_email = "bound@example.com"
    flow.result.email = "bound@example.com"
    flow.result.password = "phone-pass"
    flow.result.device_id = "device-phone"

    def authorize_continue(**kwargs):
        events.append(("identity", kwargs.get("email"), kwargs.get("username_kind"), kwargs.get("referer")))
        return {
            "continue_url": "https://auth.openai.com/log-in/password",
            "page": {"type": "login_password"},
        }

    def login_password(password):
        events.append(("password", password))
        return {
            "continue_url": "https://auth.openai.com/contact-verification",
            "page": {"type": "phone_otp_verification"},
        }

    def validate_phone(timeout=0):
        events.append(("phone_otp", timeout))
        return {
            "continue_url": "https://auth.openai.com/add-email",
            "page": {"type": "add_email"},
        }

    def complete_bound_email(continue_url, mail_provider):
        events.append(("bound_email", continue_url, getattr(mail_provider, "name", "")))
        return "https://auth.openai.com/sign-in-with-chatgpt/codex/consent"

    monkeypatch.setattr(flow, "get_sentinel_token", lambda device_id: events.append(("sentinel", device_id)) or "sentinel")
    monkeypatch.setattr(flow, "authorize_continue", authorize_continue)
    monkeypatch.setattr(flow, "login_password_verify", login_password)
    monkeypatch.setattr(flow, "_validate_phone_login_otp", validate_phone)
    monkeypatch.setattr(flow, "_complete_phone_bound_email_if_needed", complete_bound_email)

    continue_url = flow._codex_drive_login_from_log_in(mail_provider=types.SimpleNamespace(name="mail"))

    assert continue_url == "https://auth.openai.com/sign-in-with-chatgpt/codex/consent"
    assert events == [
        ("sentinel", "device-phone"),
        ("identity", "+55169984366", "phone_number", "https://auth.openai.com/log-in"),
        ("password", "phone-pass"),
        ("phone_otp", 180),
        ("bound_email", "https://auth.openai.com/add-email", "mail"),
    ]


def test_codex_authorize_uses_phone_hint_instead_of_bound_email(monkeypatch):
    auth_flow = _load_auth_flow_module("auth_flow_codex_phone_hint_test")
    flow = _make_flow(auth_flow)
    flow.result.signup_method = "phone"
    flow.result.account_identifier_type = "phone"
    flow.result.account_identifier = "+55169984366"
    flow.result.phone_number = "+55169984366"
    flow.result.bound_email = "bound@example.com"
    flow.result.email = "bound@example.com"

    monkeypatch.setenv("OAUTH_CODEX_PROMPT", "")

    auth_url, *_ = flow._build_codex_authorize()
    qs = parse_qs(urlparse(auth_url).query)

    assert qs["login_hint"] == ["+55169984366"]


def test_protocol_login_completes_about_you_after_add_phone_before_redirect(monkeypatch):
    auth_flow = _load_auth_flow_module("auth_flow_protocol_about_you_after_add_phone_test")
    flow = _make_flow(auth_flow)
    calls = []

    monkeypatch.setenv("OAUTH_CODEX_RT_BEFORE_CALLBACK", "0")
    monkeypatch.setenv("OAUTH_CODEX_RT_EXCHANGE", "0")
    monkeypatch.delenv("OAUTH_REFRESH_ONLY", raising=False)
    monkeypatch.setattr(flow, "check_proxy", lambda: True)
    monkeypatch.setattr(flow, "get_csrf_token", lambda: "csrf")
    monkeypatch.setattr(flow, "get_auth_url", lambda _csrf: "https://auth.openai.com/oauth/authorize")
    monkeypatch.setattr(flow, "auth_oauth_init", lambda _auth_url: "device-fixed")
    monkeypatch.setattr(flow, "get_sentinel_token", lambda _device_id: "sentinel")
    monkeypatch.setattr(flow, "kickoff_otp_delivery", lambda _mode: True)
    monkeypatch.setattr(flow, "fetch_client_auth_session_dump", lambda _stage="": {})

    def authorize_continue(**_kwargs):
        return {
            "page": {
                "type": "email_otp_verification",
                "payload": {"email_verification_mode": "passwordless_login"},
            },
            "continue_url": "https://auth.openai.com/email-verification",
        }

    def verify_otp(_code):
        return {
            "page": {"type": "add_phone"},
            "continue_url": "https://auth.openai.com/add-phone",
        }

    def add_phone_handler(continue_url=""):
        calls.append(("add_phone", continue_url))
        return "https://auth.openai.com/about-you"

    def create_account():
        calls.append(("create_account",))
        return "https://auth.openai.com/sign-in-with-chatgpt/codex/consent"

    def follow_redirect_chain(url):
        calls.append(("follow", url))
        assert url == "https://auth.openai.com/sign-in-with-chatgpt/codex/consent"
        return (
            "https://chatgpt.com/api/auth/callback/openai?code=chatgpt-code&state=web-state",
            "https://chatgpt.com/api/auth/callback/openai?code=chatgpt-code&state=web-state",
        )

    def get_auth_session():
        flow.result.session_token = "session"
        flow.result.access_token = "access"
        return "session", "access"

    monkeypatch.setattr(flow, "authorize_continue", authorize_continue)
    monkeypatch.setattr(flow, "verify_otp", verify_otp)
    monkeypatch.setattr(flow, "_handle_add_phone_verification", add_phone_handler)
    monkeypatch.setattr(flow, "create_account", create_account)
    monkeypatch.setattr(flow, "follow_redirect_chain", follow_redirect_chain)
    monkeypatch.setattr(flow, "get_auth_session", get_auth_session)
    monkeypatch.setattr(flow, "oauth_token_exchange", lambda *_args, **_kwargs: False)

    mail = types.SimpleNamespace(wait_for_otp=lambda email, timeout=0, issued_after=0: "123456")

    result = flow.run_protocol_login(mail, "user@example.com", password="")

    assert result.access_token == "access"
    assert calls[:3] == [
        ("add_phone", "https://auth.openai.com/add-phone"),
        ("create_account",),
        ("follow", "https://auth.openai.com/sign-in-with-chatgpt/codex/consent"),
    ]


def test_protocol_login_uses_redirect_uri_when_about_you_reports_existing_account(monkeypatch):
    auth_flow = _load_auth_flow_module("auth_flow_protocol_about_you_existing_redirect_test")
    flow = _make_flow(auth_flow)
    calls = []

    monkeypatch.setenv("OAUTH_CODEX_RT_BEFORE_CALLBACK", "0")
    monkeypatch.setenv("OAUTH_CODEX_RT_EXCHANGE", "0")
    monkeypatch.delenv("OAUTH_REFRESH_ONLY", raising=False)
    monkeypatch.setattr(flow, "check_proxy", lambda: True)
    monkeypatch.setattr(flow, "get_csrf_token", lambda: "csrf")
    monkeypatch.setattr(flow, "get_auth_url", lambda _csrf: "https://auth.openai.com/oauth/authorize")
    monkeypatch.setattr(flow, "auth_oauth_init", lambda _auth_url: "device-fixed")
    monkeypatch.setattr(flow, "get_sentinel_token", lambda _device_id: "sentinel")
    monkeypatch.setattr(flow, "kickoff_otp_delivery", lambda _mode: True)
    monkeypatch.setattr(flow, "fetch_client_auth_session_dump", lambda _stage="": {})

    def authorize_continue(**_kwargs):
        return {
            "page": {
                "type": "email_otp_verification",
                "payload": {"email_verification_mode": "passwordless_login"},
            },
            "continue_url": "https://auth.openai.com/email-verification",
        }

    def verify_otp(_code):
        return {
            "page": {"type": "about_you"},
            "continue_url": "https://auth.openai.com/about-you",
        }

    def create_account():
        calls.append(("create_account",))
        raise RuntimeError(
            '创建账户失败: 400 - {"error":{"message":"An account already exists for this email address, '
            'please login instead.","code":"user_already_exists","redirect_uri":"https://chatgpt.com/auth/login_with?callback"}}'
        )

    def follow_redirect_chain(url):
        calls.append(("follow", url))
        assert url == "https://chatgpt.com/auth/login_with?callback"
        return (
            "https://chatgpt.com/api/auth/callback/openai?code=chatgpt-code&state=web-state",
            "https://chatgpt.com/api/auth/callback/openai?code=chatgpt-code&state=web-state",
        )

    def get_auth_session():
        flow.result.session_token = "session-existing"
        flow.result.access_token = "access-existing"
        return "session-existing", "access-existing"

    monkeypatch.setattr(flow, "authorize_continue", authorize_continue)
    monkeypatch.setattr(flow, "verify_otp", verify_otp)
    monkeypatch.setattr(flow, "create_account", create_account)
    monkeypatch.setattr(flow, "follow_redirect_chain", follow_redirect_chain)
    monkeypatch.setattr(flow, "get_auth_session", get_auth_session)
    monkeypatch.setattr(flow, "oauth_token_exchange", lambda *_args, **_kwargs: False)

    mail = types.SimpleNamespace(wait_for_otp=lambda email, timeout=0, issued_after=0: "123456")

    result = flow.run_protocol_login(mail, "user@example.com", password="")

    assert result.access_token == "access-existing"
    assert calls == [
        ("create_account",),
        ("follow", "https://chatgpt.com/auth/login_with?callback"),
    ]


def test_protocol_login_falls_back_when_existing_account_redirect_uri_is_truncated(monkeypatch):
    auth_flow = _load_auth_flow_module("auth_flow_protocol_about_you_truncated_redirect_test")
    flow = _make_flow(auth_flow)
    calls = []

    monkeypatch.setenv("OAUTH_CODEX_RT_BEFORE_CALLBACK", "0")
    monkeypatch.setenv("OAUTH_CODEX_RT_EXCHANGE", "0")
    monkeypatch.delenv("OAUTH_REFRESH_ONLY", raising=False)
    monkeypatch.setattr(flow, "check_proxy", lambda: True)
    monkeypatch.setattr(flow, "get_csrf_token", lambda: "csrf")
    monkeypatch.setattr(flow, "get_auth_url", lambda _csrf: "https://auth.openai.com/oauth/authorize")
    monkeypatch.setattr(flow, "auth_oauth_init", lambda _auth_url: "device-fixed")
    monkeypatch.setattr(flow, "get_sentinel_token", lambda _device_id: "sentinel")
    monkeypatch.setattr(flow, "kickoff_otp_delivery", lambda _mode: True)
    monkeypatch.setattr(flow, "fetch_client_auth_session_dump", lambda _stage="": {})
    monkeypatch.setattr(
        flow,
        "authorize_continue",
        lambda **_kwargs: {
            "page": {"type": "email_otp_verification", "payload": {"email_verification_mode": "passwordless_login"}},
            "continue_url": "https://auth.openai.com/email-verification",
        },
    )
    monkeypatch.setattr(
        flow,
        "verify_otp",
        lambda _code: {"page": {"type": "about_you"}, "continue_url": "https://auth.openai.com/about-you"},
    )

    def create_account():
        calls.append(("create_account",))
        raise RuntimeError(
            '创建账户失败: 400 - { "error": { "message": "An account already exists for this email address, '
            'please login instead.", "code": "user_already_exists", "redirect_uri": "https://chatgpt.com/auth/login_with?callbac'
        )

    def follow_redirect_chain(url):
        calls.append(("follow", url))
        assert url == "https://chatgpt.com/auth/login_with?callback_path=/"
        return (
            "https://chatgpt.com/api/auth/callback/openai?code=chatgpt-code&state=web-state",
            "https://chatgpt.com/api/auth/callback/openai?code=chatgpt-code&state=web-state",
        )

    monkeypatch.setattr(flow, "create_account", create_account)
    monkeypatch.setattr(flow, "follow_redirect_chain", follow_redirect_chain)

    def get_auth_session():
        flow.result.session_token = "session-existing"
        flow.result.access_token = "access-existing"
        return "session-existing", "access-existing"

    monkeypatch.setattr(flow, "get_auth_session", get_auth_session)
    monkeypatch.setattr(flow, "oauth_token_exchange", lambda *_args, **_kwargs: False)

    mail = types.SimpleNamespace(wait_for_otp=lambda email, timeout=0, issued_after=0: "123456")

    result = flow.run_protocol_login(mail, "user@example.com", password="")

    assert result.is_valid()
    assert calls == [
        ("create_account",),
        ("follow", "https://chatgpt.com/auth/login_with?callback_path=/"),
    ]


def test_protocol_login_fallback_send_otp_uses_email_verification_referer(monkeypatch):
    auth_flow = _load_auth_flow_module("auth_flow_protocol_fallback_send_test")
    flow = _make_flow(auth_flow)
    send_referers = []

    monkeypatch.setenv("OAUTH_REFRESH_ONLY", "1")
    monkeypatch.setattr(flow, "check_proxy", lambda: True)
    monkeypatch.setattr(flow, "get_csrf_token", lambda: "csrf")
    monkeypatch.setattr(flow, "get_auth_url", lambda _csrf: "https://auth.openai.com/oauth/authorize")
    monkeypatch.setattr(flow, "auth_oauth_init", lambda _auth_url: "device-fixed")
    monkeypatch.setattr(flow, "get_sentinel_token", lambda _device_id: "sentinel")
    monkeypatch.setattr(flow, "kickoff_otp_delivery", lambda _mode: False)
    monkeypatch.setattr(flow, "fetch_client_auth_session_dump", lambda _stage="": {})

    def authorize_continue(**_kwargs):
        return {
            "page": {
                "type": "email_otp_verification",
                "payload": {"email_verification_mode": ""},
            },
            "continue_url": "https://auth.openai.com/email-verification",
        }

    def send_otp(referer=""):
        send_referers.append(referer)

    def verify_otp(_code):
        flow.result.refresh_token = "rt-from-test"
        return {"continue_url": ""}

    monkeypatch.setattr(flow, "authorize_continue", authorize_continue)
    monkeypatch.setattr(flow, "send_otp", send_otp)
    monkeypatch.setattr(flow, "verify_otp", verify_otp)
    monkeypatch.setattr(flow, "_reauthorize_for_session", lambda _auth_url: "")

    mail = types.SimpleNamespace(wait_for_otp=lambda email, timeout=0, issued_after=0: "123456")

    result = flow.run_protocol_login(mail, "user@example.com", password="")

    assert result.refresh_token == "rt-from-test"
    assert send_referers == ["https://auth.openai.com/email-verification"]


def test_protocol_login_retries_wrong_otp_with_ignored_code(monkeypatch):
    auth_flow = _load_auth_flow_module("auth_flow_protocol_wrong_otp_retry_test")
    flow = _make_flow(auth_flow)
    calls = []

    monkeypatch.setenv("OAUTH_REFRESH_ONLY", "1")
    monkeypatch.setattr(flow, "check_proxy", lambda: True)
    monkeypatch.setattr(flow, "get_csrf_token", lambda: "csrf")
    monkeypatch.setattr(flow, "get_auth_url", lambda _csrf: "https://auth.openai.com/oauth/authorize")
    monkeypatch.setattr(flow, "auth_oauth_init", lambda _auth_url: "device-fixed")
    monkeypatch.setattr(flow, "get_sentinel_token", lambda _device_id: "sentinel")
    monkeypatch.setattr(flow, "kickoff_otp_delivery", lambda mode="": calls.append(("kickoff", mode)) or True)
    monkeypatch.setattr(flow, "fetch_client_auth_session_dump", lambda _stage="": {})
    monkeypatch.setattr(flow, "_reauthorize_for_session", lambda _auth_url: "")

    def authorize_continue(**_kwargs):
        return {
            "page": {
                "type": "email_otp_verification",
                "payload": {"email_verification_mode": "passwordless_login"},
            },
            "continue_url": "https://auth.openai.com/email-verification",
        }

    def verify_otp(code):
        calls.append(("verify", code))
        if code == "111111":
            raise RuntimeError('OTP 验证失败: 401 - {"code":"wrong_email_otp_code"}')
        flow.result.refresh_token = "rt-after-retry"
        return {"continue_url": ""}

    class Mail:
        def wait_for_otp(self, email, timeout=0, issued_after=0, ignored_codes=None):
            ignored = tuple(sorted(ignored_codes or []))
            calls.append(("wait", email, ignored))
            return "222222" if "111111" in ignored else "111111"

    monkeypatch.setattr(flow, "authorize_continue", authorize_continue)
    monkeypatch.setattr(flow, "verify_otp", verify_otp)

    result = flow.run_protocol_login(Mail(), "user@example.com", password="")

    assert result.refresh_token == "rt-after-retry"
    assert calls == [
        ("kickoff", "protocol_need_otp"),
        ("wait", "user@example.com", ()),
        ("verify", "111111"),
        ("kickoff", "protocol_need_otp_restart"),
        ("wait", "user@example.com", ("111111",)),
        ("verify", "222222"),
    ]


def test_protocol_login_restarts_login_state_after_wrong_otp(monkeypatch):
    auth_flow = _load_auth_flow_module("auth_flow_protocol_wrong_otp_restart_test")
    flow = _make_flow(auth_flow)
    calls = []

    monkeypatch.setenv("OAUTH_REFRESH_ONLY", "1")
    monkeypatch.setattr(flow, "check_proxy", lambda: True)
    monkeypatch.setattr(flow, "get_csrf_token", lambda: calls.append(("csrf",)) or "csrf")
    monkeypatch.setattr(flow, "get_auth_url", lambda _csrf: calls.append(("auth_url",)) or "https://auth.openai.com/oauth/authorize")
    monkeypatch.setattr(flow, "auth_oauth_init", lambda _auth_url: calls.append(("oauth_init",)) or "device-fixed")
    monkeypatch.setattr(flow, "get_sentinel_token", lambda _device_id: calls.append(("sentinel",)) or "sentinel")
    monkeypatch.setattr(flow, "fetch_client_auth_session_dump", lambda _stage="": {})
    monkeypatch.setattr(flow, "_reauthorize_for_session", lambda _auth_url: "")

    def authorize_continue(**_kwargs):
        calls.append(("authorize_continue",))
        return {
            "page": {
                "type": "email_otp_verification",
                "payload": {"email_verification_mode": "passwordless_login"},
            },
            "continue_url": "https://auth.openai.com/email-verification",
        }

    def kickoff(mode=""):
        calls.append(("kickoff", mode))
        if mode == "protocol_verify_retry":
            raise AssertionError("wrong-code recovery must restart login state before requesting another OTP")
        return True

    def verify_otp(code):
        calls.append(("verify", code))
        if code == "111111":
            raise RuntimeError('OTP 验证失败: 401 - {"code":"wrong_email_otp_code"}')
        flow.result.refresh_token = "rt-after-restarted-login"
        return {"continue_url": ""}

    class Mail:
        def wait_for_otp(self, email, timeout=0, issued_after=0, ignored_codes=None):
            calls.append(("wait", email, tuple(sorted(ignored_codes or []))))
            return "222222" if "111111" in (ignored_codes or set()) else "111111"

    monkeypatch.setattr(flow, "authorize_continue", authorize_continue)
    monkeypatch.setattr(flow, "kickoff_otp_delivery", kickoff)
    monkeypatch.setattr(flow, "verify_otp", verify_otp)

    result = flow.run_protocol_login(Mail(), "user@example.com", password="")

    assert result.refresh_token == "rt-after-restarted-login"
    assert calls.count(("authorize_continue",)) == 2
    assert ("kickoff", "protocol_need_otp") in calls
    assert ("kickoff", "protocol_verify_retry") not in calls
    assert ("wait", "user@example.com", ("111111",)) in calls


def test_codex_rt_exchange_handles_add_phone_before_authorize_retry(monkeypatch):
    auth_flow = _load_auth_flow_module("auth_flow_codex_add_phone_handler_first_test")
    flow = _make_flow(auth_flow)
    calls = []

    monkeypatch.setenv("OAUTH_CODEX_ADD_PHONE_REFRESH_RETRY", "1")
    monkeypatch.setattr(
        flow,
        "_build_codex_authorize",
        lambda: (
            "https://auth.openai.com/oauth/authorize?prompt=login",
            "state-fixed",
            "verifier-fixed",
            "http://localhost:1455/auth/callback",
            "codex-client",
        ),
    )

    def follow_authorize(start_url, redirect_uri, trace_prefix):
        calls.append(("follow", start_url, redirect_uri, trace_prefix))
        if trace_prefix == "codex_post_add_phone":
            return "http://localhost:1455/auth/callback?code=codex-code&state=state-fixed", "callback"
        return "", "https://auth.openai.com/log-in"

    def exchange_code(**kwargs):
        calls.append(("exchange", kwargs["callback_url"], kwargs["verifier"]))
        flow.result.refresh_token = "rt-add-phone"
        return True

    def external_handler(owner, *, continue_url=""):
        calls.append(("add_phone_handler", owner is flow, continue_url))
        return "https://auth.openai.com/sign-in-with-chatgpt/codex/consent"

    monkeypatch.setattr(flow, "_follow_authorize_for_callback", follow_authorize)
    monkeypatch.setattr(flow, "_codex_drive_login_from_log_in", lambda mail_provider=None: "https://auth.openai.com/add-phone")
    monkeypatch.setattr(flow, "_codex_refresh_retry_after_add_phone", lambda **_kwargs: pytest.fail("add-phone should not refresh authorize before handler"))
    monkeypatch.setattr(flow, "_codex_try_canonical_consent_callback", lambda **_kwargs: pytest.fail("add-phone should not use canonical consent before handler"), raising=False)
    monkeypatch.setattr(flow, "_exchange_codex_callback_code", exchange_code)
    flow.add_phone_verification_handler = external_handler

    assert flow.oauth_codex_rt_exchange(mail_provider=object()) is True
    assert flow.result.refresh_token == "rt-add-phone"
    assert ("add_phone_handler", True, "https://auth.openai.com/add-phone") in calls
    assert ("follow", "https://auth.openai.com/sign-in-with-chatgpt/codex/consent", "http://localhost:1455/auth/callback", "codex_post_add_phone") in calls
    assert calls[-1] == (
        "exchange",
        "http://localhost:1455/auth/callback?code=codex-code&state=state-fixed",
        "verifier-fixed",
    )


def test_add_phone_uses_external_handler_when_openai_phone_env_missing(monkeypatch):
    auth_flow = _load_auth_flow_module("auth_flow_external_add_phone_test")
    flow = _make_flow(auth_flow)
    calls = []

    monkeypatch.delenv("OPENAI_PHONE_NUMBER", raising=False)

    def external_handler(owner, *, continue_url=""):
        calls.append((owner is flow, continue_url))
        return "https://auth.openai.com/sign-in-with-chatgpt/codex/consent"

    flow.add_phone_verification_handler = external_handler

    next_url = flow._handle_add_phone_verification(
        continue_url="https://auth.openai.com/add-phone"
    )

    assert next_url == "https://auth.openai.com/sign-in-with-chatgpt/codex/consent"
    assert calls == [(True, "https://auth.openai.com/add-phone")]


def test_codex_authorize_uses_reference_account_and_device_hints(monkeypatch):
    auth_flow = _load_auth_flow_module("auth_flow_codex_authorize_hint_test")
    flow = _make_flow(auth_flow)
    flow.result.email = "target@example.com"
    flow.result.device_id = "device-fixed"

    for name in (
        "OAUTH_CODEX_LOGIN_HINT",
        "OAUTH_CODEX_SCREEN_HINT",
        "OAUTH_CODEX_AUDIENCE",
        "OAUTH_CODEX_INCLUDE_DEVICE_HINT",
    ):
        monkeypatch.delenv(name, raising=False)

    # These params mirror any-auto-register's single-link OAuth registration path.
    auth_url, _state, _verifier, _redirect_uri, _client_id = flow._build_codex_authorize()
    params = parse_qs(urlparse(auth_url).query)

    assert params["login_hint"] == ["target@example.com"]
    assert params["screen_hint"] == ["login_or_signup"]
    assert params["ext-oai-did"] == ["device-fixed"]
    assert params["audience"] == ["https://api.openai.com/v1"]
    assert params["ext-passkey-client-capabilities"] == ["1111"]
    assert params["auth_session_logging_id"][0]


def test_failed_codex_rt_exchange_does_not_poison_primary_oauth_state(monkeypatch):
    auth_flow = _load_auth_flow_module("auth_flow_codex_restore_state_test")
    flow = _make_flow(auth_flow)
    flow._oauth_auth_url = "https://chatgpt.com/api/auth/signin/openai?client_id=web-client"
    flow._oauth_client_id = "web-client"
    flow._oauth_redirect_uri = "https://chatgpt.com/api/auth/callback/openai"
    flow._oauth_scope = "openid profile"
    flow._oauth_state = "web-state"
    flow._manual_login_verifier = "web-verifier"
    flow._captured_login_verifier = "web-captured"

    monkeypatch.setattr(
        flow,
        "_build_codex_authorize",
        lambda: (
            "https://auth.openai.com/oauth/authorize?client_id=codex-client&prompt=login",
            "codex-state",
            "codex-verifier",
            "http://localhost:1455/auth/callback",
            "codex-client",
        ),
    )
    monkeypatch.setattr(
        flow,
        "_follow_authorize_for_callback",
        lambda *_args, **_kwargs: ("", "https://auth.openai.com/choose-an-account"),
    )

    # A failed Codex attempt must not make the later ChatGPT callback exchange use Codex PKCE data.
    assert flow.oauth_codex_rt_exchange(mail_provider=None) is False
    assert flow._oauth_auth_url == "https://chatgpt.com/api/auth/signin/openai?client_id=web-client"
    assert flow._oauth_client_id == "web-client"
    assert flow._oauth_redirect_uri == "https://chatgpt.com/api/auth/callback/openai"
    assert flow._oauth_scope == "openid profile"
    assert flow._oauth_state == "web-state"
    assert flow._manual_login_verifier == "web-verifier"
    assert flow._captured_login_verifier == "web-captured"


def test_successful_codex_rt_exchange_does_not_poison_primary_oauth_state(monkeypatch):
    auth_flow = _load_auth_flow_module("auth_flow_codex_success_restore_state_test")
    flow = _make_flow(auth_flow)
    flow._oauth_auth_url = "https://chatgpt.com/api/auth/signin/openai?client_id=web-client"
    flow._oauth_client_id = "web-client"
    flow._oauth_redirect_uri = "https://chatgpt.com/api/auth/callback/openai"
    flow._oauth_scope = "openid profile"
    flow._oauth_state = "web-state"
    flow._manual_login_verifier = "web-verifier"
    flow._captured_login_verifier = "web-captured"

    monkeypatch.setattr(
        flow,
        "_build_codex_authorize",
        lambda: (
            "https://auth.openai.com/oauth/authorize?client_id=app_codex",
            "codex-state",
            "codex-verifier",
            "http://localhost:1455/auth/callback",
            "app_codex",
        ),
    )
    monkeypatch.setattr(
        flow,
        "_follow_authorize_for_callback",
        lambda *_args, **_kwargs: (
            "http://localhost:1455/auth/callback?code=codex-code&state=codex-state",
            "http://localhost:1455/auth/callback?code=codex-code&state=codex-state",
        ),
    )

    def exchange_codex(**_kwargs):
        flow.result.refresh_token = "rt-codex"
        return True

    monkeypatch.setattr(flow, "_exchange_codex_callback_code", exchange_codex)

    # Codex RT is an independent OAuth chain; success must not leave Codex
    # client/redirect data attached to the later ChatGPT callback exchange.
    assert flow.oauth_codex_rt_exchange(mail_provider=None) is True
    assert flow.result.refresh_token == "rt-codex"
    assert flow._oauth_auth_url == "https://chatgpt.com/api/auth/signin/openai?client_id=web-client"
    assert flow._oauth_client_id == "web-client"
    assert flow._oauth_redirect_uri == "https://chatgpt.com/api/auth/callback/openai"
    assert flow._oauth_scope == "openid profile"
    assert flow._oauth_state == "web-state"
    assert flow._manual_login_verifier == "web-verifier"
    assert flow._captured_login_verifier == "web-captured"


def test_successful_codex_rt_exchange_commits_pending_add_phone_success(monkeypatch):
    auth_flow = _load_auth_flow_module("auth_flow_codex_commit_add_phone_success_test")
    flow = _make_flow(auth_flow)
    calls = []

    monkeypatch.setattr(
        flow,
        "_build_codex_authorize",
        lambda: (
            "https://auth.openai.com/oauth/authorize?client_id=app_codex",
            "codex-state",
            "codex-verifier",
            "http://localhost:1455/auth/callback",
            "app_codex",
        ),
    )
    monkeypatch.setattr(
        flow,
        "_follow_authorize_for_callback",
        lambda *_args, **_kwargs: (
            "http://localhost:1455/auth/callback?code=codex-code&state=codex-state",
            "callback",
        ),
    )

    def exchange_codex(**_kwargs):
        flow.result.refresh_token = "rt-codex"
        return True

    flow.add_phone_verification_success_handler = lambda owner: calls.append(owner is flow)
    monkeypatch.setattr(flow, "_exchange_codex_callback_code", exchange_codex)

    assert flow.oauth_codex_rt_exchange(mail_provider=None) is True
    assert calls == [True]


def test_failed_codex_rt_exchange_does_not_commit_pending_add_phone_success(monkeypatch):
    auth_flow = _load_auth_flow_module("auth_flow_codex_no_commit_add_phone_failure_test")
    flow = _make_flow(auth_flow)
    calls = []

    monkeypatch.setattr(
        flow,
        "_build_codex_authorize",
        lambda: (
            "https://auth.openai.com/oauth/authorize?client_id=app_codex",
            "codex-state",
            "codex-verifier",
            "http://localhost:1455/auth/callback",
            "app_codex",
        ),
    )
    monkeypatch.setattr(
        flow,
        "_follow_authorize_for_callback",
        lambda *_args, **_kwargs: (
            "http://localhost:1455/auth/callback?code=codex-code&state=codex-state",
            "callback",
        ),
    )

    flow.add_phone_verification_success_handler = lambda owner: calls.append(owner is flow)
    monkeypatch.setattr(flow, "_exchange_codex_callback_code", lambda **_kwargs: False)

    assert flow.oauth_codex_rt_exchange(mail_provider=None) is False
    assert calls == []


def test_oauth_token_exchange_rejects_codex_client_with_chatgpt_callback(monkeypatch):
    auth_flow = _load_auth_flow_module("auth_flow_token_exchange_mismatch_test")
    flow = _make_flow(auth_flow)
    flow._oauth_client_id = "app_EMoamEEZ73f0CkXaXp7hrann"
    flow._oauth_redirect_uri = "https://chatgpt.com/api/auth/callback/openai"
    flow._manual_login_verifier = "codex-verifier"
    posted = []

    class FakeSession:
        def post(self, *_args, **_kwargs):
            posted.append((_args, _kwargs))
            raise AssertionError("mismatched OAuth context must not call /oauth/token")

    flow.session = FakeSession()

    ok = flow.oauth_token_exchange(
        "https://chatgpt.com/api/auth/callback/openai?code=web-code&state=web-state",
        "",
    )

    assert ok is False
    assert posted == []


def test_oauth_token_exchange_allows_chatgpt_app_client_with_chatgpt_callback(monkeypatch):
    auth_flow = _load_auth_flow_module("auth_flow_token_exchange_chatgpt_app_client_test")
    flow = _make_flow(auth_flow)
    flow._oauth_client_id = "app_X8zY6vW2pQ9tR3dE7nK1jL5gH"
    flow._oauth_redirect_uri = "https://chatgpt.com/api/auth/callback/openai"
    posted = []

    class FakeResponse:
        status_code = 400
        text = '{"error":"test"}'

    class FakeSession:
        cookies = {}

        def post(self, *args, **kwargs):
            posted.append((args, kwargs))
            return FakeResponse()

    flow.session = FakeSession()
    monkeypatch.setattr(flow, "_trace_http", lambda *_args, **_kwargs: None)

    ok = flow.oauth_token_exchange(
        "https://chatgpt.com/api/auth/callback/openai?code=web-code&state=web-state",
        "",
    )

    assert ok is False
    assert posted
    assert posted[0][0][0] == "https://auth.openai.com/oauth/token"
    assert "client_id=app_X8zY6vW2pQ9tR3dE7nK1jL5gH" in posted[0][1]["data"]


def test_client_auth_dump_does_not_replace_chatgpt_client_with_codex_client(monkeypatch):
    auth_flow = _load_auth_flow_module("auth_flow_dump_client_guard_test")
    flow = _make_flow(auth_flow)
    flow._oauth_client_id = "web-client"
    flow._oauth_redirect_uri = "https://chatgpt.com/api/auth/callback/openai"

    class FakeResponse:
        status_code = 200
        headers = {}
        text = "{}"

        def json(self):
            return {
                "client_auth_session": {
                    "openai_client_id": "app_EMoamEEZ73f0CkXaXp7hrann",
                    "session_id": "session-fixed",
                }
            }

    class FakeSession:
        def get(self, *_args, **_kwargs):
            return FakeResponse()

    flow.session = FakeSession()
    monkeypatch.setattr(flow, "_common_headers", lambda _referer="": {})

    flow.fetch_client_auth_session_dump("test")

    assert flow._oauth_client_id == "web-client"
    assert flow._oauth_redirect_uri == "https://chatgpt.com/api/auth/callback/openai"
    assert flow._client_auth_session_id == "session-fixed"


def test_client_auth_dump_accepts_chatgpt_app_client_with_chatgpt_callback(monkeypatch):
    auth_flow = _load_auth_flow_module("auth_flow_dump_chatgpt_app_client_test")
    flow = _make_flow(auth_flow)
    flow._oauth_client_id = "web-client"
    flow._oauth_redirect_uri = "https://chatgpt.com/api/auth/callback/openai"

    class FakeResponse:
        status_code = 200
        headers = {}
        text = "{}"

        def json(self):
            return {
                "client_auth_session": {
                    "openai_client_id": "app_X8zY6vW2pQ9tR3dE7nK1jL5gH",
                    "session_id": "session-fixed",
                }
            }

    class FakeSession:
        def get(self, *_args, **_kwargs):
            return FakeResponse()

    flow.session = FakeSession()
    monkeypatch.setattr(flow, "_common_headers", lambda _referer="": {})

    flow.fetch_client_auth_session_dump("test")

    assert flow._oauth_client_id == "app_X8zY6vW2pQ9tR3dE7nK1jL5gH"
    assert flow._client_auth_session_id == "session-fixed"


def test_refresh_only_protocol_login_skips_generic_exchange_after_codex_failure(monkeypatch):
    auth_flow = _load_auth_flow_module("auth_flow_refresh_only_skip_generic_test")
    flow = _make_flow(auth_flow)
    calls = []

    monkeypatch.setenv("OAUTH_REFRESH_ONLY", "1")
    monkeypatch.setenv("OAUTH_CODEX_RT_BEFORE_CALLBACK", "1")
    monkeypatch.setenv("OAUTH_CODEX_RT_EXCHANGE", "1")
    monkeypatch.delenv("OAUTH_ALLOW_GENERIC_TOKEN_EXCHANGE", raising=False)
    monkeypatch.delenv("OAUTH_EXCHANGE_BEFORE_CALLBACK", raising=False)
    monkeypatch.setattr(flow, "check_proxy", lambda: True)
    monkeypatch.setattr(flow, "get_csrf_token", lambda: "csrf")
    monkeypatch.setattr(
        flow,
        "get_auth_url",
        lambda _csrf: "https://auth.openai.com/oauth/authorize?client_id=web-client&redirect_uri=https%3A%2F%2Fchatgpt.com%2Fapi%2Fauth%2Fcallback%2Fopenai&state=web-state",
    )
    monkeypatch.setattr(flow, "auth_oauth_init", lambda _auth_url: "device-fixed")
    monkeypatch.setattr(flow, "get_sentinel_token", lambda _device_id: "sentinel")
    monkeypatch.setattr(flow, "kickoff_otp_delivery", lambda _mode: True)
    monkeypatch.setattr(flow, "fetch_client_auth_session_dump", lambda _stage="": {})
    monkeypatch.setattr(flow, "follow_redirect_chain", lambda _url: ("", "https://auth.openai.com/consent"))
    monkeypatch.setattr(flow, "oauth_token_exchange", lambda *_args, **_kwargs: pytest.fail("refresh-only must not run generic token exchange by default"))

    def authorize_continue(**_kwargs):
        return {
            "page": {
                "type": "email_otp_verification",
                "payload": {"email_verification_mode": "passwordless_login"},
            },
            "continue_url": "https://auth.openai.com/email-verification",
        }

    def verify_otp(_code):
        return {
            "continue_url": "https://auth.openai.com/sign-in-with-chatgpt/codex/consent",
        }

    def codex_rt_exchange(**_kwargs):
        if flow._codex_rt_attempted:
            return False
        flow._codex_rt_attempted = True
        calls.append("codex_rt_exchange")
        return False

    monkeypatch.setattr(flow, "authorize_continue", authorize_continue)
    monkeypatch.setattr(flow, "verify_otp", verify_otp)
    monkeypatch.setattr(flow, "oauth_codex_rt_exchange", codex_rt_exchange)

    mail = types.SimpleNamespace(wait_for_otp=lambda email, timeout=0, issued_after=0: "123456")

    with pytest.raises(RuntimeError, match="refresh_token/access_token"):
        flow.run_protocol_login(mail, "user@example.com", password="")

    assert calls == ["codex_rt_exchange"]


def test_existing_protocol_login_uses_chatgpt_session_without_codex_rt(monkeypatch):
    auth_flow = _load_auth_flow_module("auth_flow_existing_login_no_codex_rt_test")
    flow = _make_flow(auth_flow)
    callback_url = "https://chatgpt.com/api/auth/callback/openai?code=web-code&state=web-state"
    consumed = {"callback": False}

    monkeypatch.delenv("OAUTH_REFRESH_ONLY", raising=False)
    monkeypatch.setenv("OAUTH_CODEX_RT_BEFORE_CALLBACK", "1")
    monkeypatch.setenv("OAUTH_CODEX_RT_EXCHANGE", "1")
    monkeypatch.setattr(flow, "check_proxy", lambda: True)
    monkeypatch.setattr(flow, "get_csrf_token", lambda: "csrf")
    monkeypatch.setattr(flow, "get_auth_url", lambda _csrf: "https://auth.openai.com/oauth/authorize")
    monkeypatch.setattr(flow, "auth_oauth_init", lambda _auth_url: "device-fixed")
    monkeypatch.setattr(flow, "get_sentinel_token", lambda _device_id: "sentinel")
    monkeypatch.setattr(flow, "kickoff_otp_delivery", lambda _mode: True)
    monkeypatch.setattr(flow, "fetch_client_auth_session_dump", lambda _stage="": {})
    monkeypatch.setattr(flow, "oauth_codex_rt_exchange", lambda **_kwargs: pytest.fail("existing login must not force Codex RT"))
    monkeypatch.setattr(flow, "oauth_token_exchange", lambda *_args, **_kwargs: pytest.fail("generic exchange stays opt-in"))

    def authorize_continue(**_kwargs):
        return {
            "page": {
                "type": "email_otp_verification",
                "payload": {"email_verification_mode": "passwordless_login"},
            },
            "continue_url": "https://auth.openai.com/email-verification",
        }

    def verify_otp(_code):
        return {"continue_url": "https://auth.openai.com/sign-in-with-chatgpt/codex/consent"}

    def follow_redirect_chain(_url):
        return callback_url, callback_url

    def consume_callback(callback, final_url="", **_kwargs):
        consumed["callback"] = callback == callback_url or final_url == callback_url
        return consumed["callback"]

    def get_auth_session():
        if consumed["callback"]:
            flow.result.session_token = "session-existing"
            flow.result.access_token = "access-existing"
        return flow.result.session_token, flow.result.access_token

    monkeypatch.setattr(flow, "authorize_continue", authorize_continue)
    monkeypatch.setattr(flow, "verify_otp", verify_otp)
    monkeypatch.setattr(flow, "follow_redirect_chain", follow_redirect_chain)
    monkeypatch.setattr(flow, "_consume_chatgpt_callback_for_session_if_needed", consume_callback)
    monkeypatch.setattr(flow, "get_auth_session", get_auth_session)
    mail = types.SimpleNamespace(wait_for_otp=lambda email, timeout=0, issued_after=0, **_kwargs: "123456")

    result = flow.run_protocol_login(mail, "existing@example.com", password="")

    assert result.session_token == "session-existing"
    assert result.access_token == "access-existing"
    assert result.refresh_token == ""
    assert consumed["callback"] is True


def test_generic_oauth_token_exchange_is_opt_in_for_normal_protocol(monkeypatch):
    auth_flow = _load_auth_flow_module("auth_flow_generic_exchange_opt_in_test")
    flow = _make_flow(auth_flow)

    monkeypatch.delenv("SKIP_OAUTH_TOKEN_EXCHANGE", raising=False)
    monkeypatch.delenv("OAUTH_ALLOW_GENERIC_TOKEN_EXCHANGE", raising=False)
    monkeypatch.delenv("OAUTH_ALLOW_GENERIC_TOKEN_BRUTE_FORCE", raising=False)
    assert flow._allow_generic_oauth_token_exchange(refresh_only_mode=False) is False

    monkeypatch.setenv("OAUTH_ALLOW_GENERIC_TOKEN_EXCHANGE", "1")
    assert flow._allow_generic_oauth_token_exchange(refresh_only_mode=False) is True


def test_oauth_token_exchange_summarizes_repeated_failures(monkeypatch, caplog):
    auth_flow = _load_auth_flow_module("auth_flow_token_exchange_summary_test")
    flow = _make_flow(auth_flow)
    flow._oauth_client_id = "app_X8zY6vW2pQ9tR3dE7nK1jL5gH"
    flow._oauth_redirect_uri = "https://chatgpt.com/api/auth/callback/openai"
    flow._oauth_scope = "openid email profile"
    flow._oauth_auth_url = "https://auth.openai.com/oauth/authorize?audience=https%3A%2F%2Fapi.openai.com%2Fv1"
    flow._manual_login_verifier = "v" * 43

    class FakeResponse:
        status_code = 401
        text = (
            '{"error":{"message":"Invalid request. Please try again later.",'
            '"type":"invalid_request_error","code":"token_exchange_user_error"}}'
        )

    class FakeSession:
        cookies = {}

        def post(self, *_args, **_kwargs):
            return FakeResponse()

    flow.session = FakeSession()
    monkeypatch.setattr(flow, "_trace_http", lambda *_args, **_kwargs: None)

    with caplog.at_level(logging.INFO):
        ok = flow.oauth_token_exchange(
            "https://chatgpt.com/api/auth/callback/openai?code=web-code&state=web-state",
            "",
        )

    messages = [record.getMessage() for record in caplog.records]
    assert ok is False
    assert any("Token 交换全部失败" in msg and "attempts=" in msg for msg in messages)
    assert not any("Token 交换失败(mode=" in msg and "body=" in msg for msg in messages)


def test_register_completes_chatgpt_callback_without_inline_codex_rt(monkeypatch):
    auth_flow = _load_auth_flow_module("auth_flow_register_no_inline_codex_rt_test")
    flow = _make_flow(auth_flow)
    codex_force_flags = []

    monkeypatch.setenv("OAUTH_CODEX_RT_BEFORE_CALLBACK", "1")
    monkeypatch.setenv("OAUTH_CODEX_RT_EXCHANGE", "1")
    monkeypatch.delenv("OAUTH_REFRESH_ONLY", raising=False)
    monkeypatch.setattr(flow, "check_proxy", lambda: True)
    monkeypatch.setattr(flow, "get_csrf_token", lambda: "csrf")
    monkeypatch.setattr(flow, "get_auth_url", lambda _csrf: "https://auth.openai.com/oauth/authorize")
    monkeypatch.setattr(flow, "auth_oauth_init", lambda _auth_url: "device-fixed")
    monkeypatch.setattr(flow, "get_sentinel_token", lambda _device_id: "sentinel")
    monkeypatch.setattr(flow, "signup", lambda _email, _sentinel: False)
    monkeypatch.setattr(flow, "send_otp", lambda referer="": None)
    monkeypatch.setattr(flow, "fetch_client_auth_session_dump", lambda _stage="": {})
    monkeypatch.setattr(
        flow,
        "verify_otp",
        lambda _code: {
            "continue_url": "https://auth.openai.com/sign-in-with-chatgpt/codex/consent",
        },
    )
    monkeypatch.setattr(
        flow,
        "follow_redirect_chain",
        lambda _url: (
            "https://chatgpt.com/api/auth/callback/openai?code=chatgpt-code&state=web-state",
            "https://chatgpt.com/api/auth/callback/openai?code=chatgpt-code&state=web-state",
        ),
    )
    monkeypatch.setattr(flow, "oauth_token_exchange", lambda *_args, **_kwargs: False)

    def get_auth_session():
        flow.result.session_token = "session"
        flow.result.access_token = "access"
        return "session", "access"

    def codex_rt_exchange(*, mail_provider=None, force_retry=False):
        codex_force_flags.append(force_retry)
        return False

    monkeypatch.setattr(flow, "get_auth_session", get_auth_session)
    monkeypatch.setattr(flow, "oauth_codex_rt_exchange", codex_rt_exchange)

    mail = types.SimpleNamespace(
        create_mailbox=lambda: "fresh@example.com",
        wait_for_otp=lambda email, timeout=0, issued_after=0: "123456",
    )

    result = flow.run_register(mail)

    assert result.session_token == "session"
    assert result.access_token == "access"
    assert result.refresh_token == ""
    assert codex_force_flags == []


def test_register_accepts_access_token_without_session_cookie(monkeypatch):
    auth_flow = _load_auth_flow_module("auth_flow_register_access_only_success_test")
    flow = _make_flow(auth_flow)

    monkeypatch.setenv("OAUTH_CODEX_RT_BEFORE_CALLBACK", "0")
    monkeypatch.setenv("OAUTH_CODEX_RT_EXCHANGE", "0")
    monkeypatch.delenv("OAUTH_REFRESH_ONLY", raising=False)
    monkeypatch.setattr(flow, "check_proxy", lambda: True)
    monkeypatch.setattr(flow, "get_csrf_token", lambda: "csrf")
    monkeypatch.setattr(flow, "get_auth_url", lambda _csrf: "https://auth.openai.com/oauth/authorize")
    monkeypatch.setattr(flow, "auth_oauth_init", lambda _auth_url: "device-fixed")
    monkeypatch.setattr(flow, "get_sentinel_token", lambda _device_id: "sentinel")
    monkeypatch.setattr(flow, "signup", lambda _email, _sentinel: True)
    monkeypatch.setattr(flow, "register_password", lambda _email: True)
    monkeypatch.setattr(flow, "kickoff_otp_delivery", lambda _mode: True)
    monkeypatch.setattr(flow, "send_otp", lambda referer="": None)
    monkeypatch.setattr(flow, "verify_otp", lambda _code: {})
    monkeypatch.setattr(flow, "fetch_client_auth_session_dump", lambda _stage="": {})
    monkeypatch.setattr(
        flow,
        "create_account",
        lambda: "https://auth.openai.com/sign-in-with-chatgpt/codex/consent",
    )
    monkeypatch.setattr(
        flow,
        "follow_redirect_chain",
        lambda _url: (
            "https://chatgpt.com/api/auth/callback/openai?code=chatgpt-code&state=web-state",
            "https://chatgpt.com/api/auth/callback/openai?code=chatgpt-code&state=web-state",
        ),
    )
    monkeypatch.setattr(flow, "oauth_token_exchange", lambda *_args, **_kwargs: False)

    def get_auth_session():
        flow.result.access_token = "access-only"
        flow.result.session_token = ""
        return "", "access-only"

    monkeypatch.setattr(flow, "get_auth_session", get_auth_session)
    mail = types.SimpleNamespace(
        create_mailbox=lambda: "fresh@example.com",
        wait_for_otp=lambda email, timeout=0, issued_after=0: "123456",
    )

    result = flow.run_register(mail)

    assert result.access_token == "access-only"
    assert result.session_token == ""


def test_register_consumes_chatgpt_callback_before_session_when_exchange_disabled(monkeypatch):
    auth_flow = _load_auth_flow_module("auth_flow_register_callback_consume_test")
    flow = _make_flow(auth_flow)
    callback_url = "https://chatgpt.com/api/auth/callback/openai?code=chatgpt-code&state=web-state"
    consumed = {"callback": False}

    class FakeResponse:
        status_code = 302
        text = ""
        url = "https://chatgpt.com/"
        headers = {"Location": "https://chatgpt.com/"}

    class FakeSession:
        cookies = {}

        def get(self, url, **kwargs):
            consumed["callback"] = url == callback_url
            consumed["headers"] = kwargs.get("headers") or {}
            return FakeResponse()

    flow.session = FakeSession()
    monkeypatch.setenv("OAUTH_CODEX_RT_BEFORE_CALLBACK", "0")
    monkeypatch.setenv("OAUTH_CODEX_RT_EXCHANGE", "0")
    monkeypatch.delenv("OAUTH_REFRESH_ONLY", raising=False)
    monkeypatch.delenv("OAUTH_ALLOW_GENERIC_TOKEN_EXCHANGE", raising=False)
    monkeypatch.setattr(flow, "check_proxy", lambda: True)
    monkeypatch.setattr(flow, "get_csrf_token", lambda: "csrf")
    monkeypatch.setattr(flow, "get_auth_url", lambda _csrf: "https://auth.openai.com/oauth/authorize")
    monkeypatch.setattr(flow, "auth_oauth_init", lambda _auth_url: "device-fixed")
    monkeypatch.setattr(flow, "get_sentinel_token", lambda _device_id: "sentinel")
    monkeypatch.setattr(flow, "signup", lambda _email, _sentinel: True)
    monkeypatch.setattr(flow, "register_password", lambda _email: True)
    monkeypatch.setattr(flow, "kickoff_otp_delivery", lambda _mode: True)
    monkeypatch.setattr(flow, "verify_otp", lambda _code: {})
    monkeypatch.setattr(flow, "fetch_client_auth_session_dump", lambda _stage="": {})
    monkeypatch.setattr(flow, "create_account", lambda: "https://auth.openai.com/consent")
    monkeypatch.setattr(flow, "follow_redirect_chain", lambda _url: (callback_url, callback_url))
    monkeypatch.setattr(flow, "oauth_token_exchange", lambda *_args, **_kwargs: pytest.fail("generic exchange is disabled"))

    def get_auth_session():
        if consumed["callback"]:
            flow.result.access_token = "access-after-callback"
        return flow.result.session_token, flow.result.access_token

    monkeypatch.setattr(flow, "get_auth_session", get_auth_session)
    mail = types.SimpleNamespace(
        create_mailbox=lambda: "fresh@example.com",
        wait_for_otp=lambda email, timeout=0, issued_after=0: "123456",
    )

    result = flow.run_register(mail)

    assert result.access_token == "access-after-callback"
    assert consumed["headers"]["Sec-Fetch-Dest"] == "document"


def test_register_new_account_uses_unified_otp_delivery_after_password(monkeypatch):
    auth_flow = _load_auth_flow_module("auth_flow_register_new_unified_otp_test")
    flow = _make_flow(auth_flow)
    events = []

    monkeypatch.setenv("OAUTH_CODEX_RT_BEFORE_CALLBACK", "0")
    monkeypatch.setenv("OAUTH_CODEX_RT_EXCHANGE", "0")
    monkeypatch.delenv("OAUTH_REFRESH_ONLY", raising=False)
    monkeypatch.setattr(flow, "check_proxy", lambda: True)
    monkeypatch.setattr(flow, "get_csrf_token", lambda: "csrf")
    monkeypatch.setattr(flow, "get_auth_url", lambda _csrf: "https://auth.openai.com/oauth/authorize")
    monkeypatch.setattr(flow, "auth_oauth_init", lambda _auth_url: "device-fixed")
    monkeypatch.setattr(flow, "get_sentinel_token", lambda _device_id: "sentinel")
    monkeypatch.setattr(flow, "signup", lambda _email, _sentinel: True)
    monkeypatch.setattr(flow, "register_password", lambda _email: True)
    monkeypatch.setattr(flow, "kickoff_otp_delivery", lambda mode="": events.append(("kickoff", mode)) or True)
    monkeypatch.setattr(flow, "send_otp", lambda referer="": events.append(("send", referer)))
    monkeypatch.setattr(flow, "verify_otp", lambda _code: {})
    monkeypatch.setattr(flow, "fetch_client_auth_session_dump", lambda _stage="": {})
    monkeypatch.setattr(
        flow,
        "create_account",
        lambda: "https://auth.openai.com/sign-in-with-chatgpt/codex/consent",
    )
    monkeypatch.setattr(
        flow,
        "follow_redirect_chain",
        lambda _url: (
            "https://chatgpt.com/api/auth/callback/openai?code=chatgpt-code&state=web-state",
            "https://chatgpt.com/api/auth/callback/openai?code=chatgpt-code&state=web-state",
        ),
    )
    monkeypatch.setattr(flow, "oauth_token_exchange", lambda *_args, **_kwargs: False)

    def get_auth_session():
        flow.result.session_token = "session"
        flow.result.access_token = "access"
        return "session", "access"

    monkeypatch.setattr(flow, "get_auth_session", get_auth_session)
    mail = types.SimpleNamespace(
        create_mailbox=lambda: "fresh@example.com",
        wait_for_otp=lambda email, timeout=0, issued_after=0: "123456",
    )

    flow.run_register(mail)

    assert events == [("kickoff", "register_password_success")]


def test_register_does_not_use_inline_codex_rt_to_mask_callback_failure(monkeypatch):
    auth_flow = _load_auth_flow_module("auth_flow_register_redirect_drop_no_codex_test")
    flow = _make_flow(auth_flow)
    codex_calls = []

    monkeypatch.delenv("OAUTH_REFRESH_ONLY", raising=False)
    monkeypatch.setenv("OAUTH_CODEX_RT_BEFORE_CALLBACK", "1")
    monkeypatch.setenv("OAUTH_CODEX_RT_EXCHANGE", "0")
    monkeypatch.setattr(flow, "check_proxy", lambda: True)
    monkeypatch.setattr(flow, "get_csrf_token", lambda: "csrf")
    monkeypatch.setattr(flow, "get_auth_url", lambda _csrf: "https://auth.openai.com/oauth/authorize")
    monkeypatch.setattr(flow, "auth_oauth_init", lambda _auth_url: "device-fixed")
    monkeypatch.setattr(flow, "get_sentinel_token", lambda _device_id: "sentinel")
    monkeypatch.setattr(flow, "signup", lambda _email, _sentinel: True)
    monkeypatch.setattr(flow, "register_password", lambda _email: True)
    monkeypatch.setattr(flow, "kickoff_otp_delivery", lambda _mode: True)
    monkeypatch.setattr(flow, "send_otp", lambda referer="": None)
    monkeypatch.setattr(flow, "verify_otp", lambda _code: {})
    monkeypatch.setattr(flow, "fetch_client_auth_session_dump", lambda _stage="": {})
    monkeypatch.setattr(
        flow,
        "create_account",
        lambda: "https://auth.openai.com/sign-in-with-chatgpt/codex/consent",
    )

    def codex_rt_exchange(**_kwargs):
        codex_calls.append("codex")
        flow.result.access_token = "access-from-codex"
        flow.result.refresh_token = "rt-from-codex"
        return True

    def follow_redirect_chain(_url):
        raise ConnectionError("Failed to perform, curl: (56) Connection closed abruptly")

    monkeypatch.setattr(flow, "oauth_codex_rt_exchange", codex_rt_exchange)
    monkeypatch.setattr(flow, "follow_redirect_chain", follow_redirect_chain)
    monkeypatch.setattr(flow, "get_auth_session", lambda: (_ for _ in ()).throw(ConnectionError("session dropped")))

    mail = types.SimpleNamespace(
        create_mailbox=lambda: "fresh@example.com",
        wait_for_otp=lambda email, timeout=0, issued_after=0: "123456",
    )

    with pytest.raises(ConnectionError, match="Connection closed abruptly"):
        flow.run_register(mail)

    assert codex_calls == []


def test_register_new_account_about_you_rejection_is_fatal(monkeypatch):
    auth_flow = _load_auth_flow_module("auth_flow_register_new_about_you_required_test")
    flow = _make_flow(auth_flow)

    monkeypatch.setenv("OAUTH_CODEX_RT_BEFORE_CALLBACK", "0")
    monkeypatch.setenv("OAUTH_CODEX_RT_EXCHANGE", "0")
    monkeypatch.delenv("OAUTH_REFRESH_ONLY", raising=False)
    monkeypatch.setattr(flow, "check_proxy", lambda: True)
    monkeypatch.setattr(flow, "get_csrf_token", lambda: "csrf")
    monkeypatch.setattr(flow, "get_auth_url", lambda _csrf: "https://auth.openai.com/oauth/authorize")
    monkeypatch.setattr(flow, "auth_oauth_init", lambda _auth_url: "device-fixed")
    monkeypatch.setattr(flow, "get_sentinel_token", lambda _device_id: "sentinel")
    monkeypatch.setattr(flow, "signup", lambda _email, _sentinel: True)
    monkeypatch.setattr(flow, "register_password", lambda _email: True)
    monkeypatch.setattr(flow, "kickoff_otp_delivery", lambda _mode: True)
    monkeypatch.setattr(flow, "send_otp", lambda referer="": None)
    monkeypatch.setattr(flow, "verify_otp", lambda _code: {"continue_url": "https://auth.openai.com/about-you"})
    monkeypatch.setattr(flow, "fetch_client_auth_session_dump", lambda _stage="": {})
    monkeypatch.setattr(
        flow,
        "create_account",
        lambda: (_ for _ in ()).throw(
            RuntimeError(
                '创建账户失败: 400 - {"error":{"code":"identity_provider_mismatch",'
                '"message":"You tried signing in using a password, which is not the authentication method"}}'
            )
        ),
    )
    monkeypatch.setattr(
        flow,
        "_reauthorize_for_session",
        lambda _auth_url: "https://chatgpt.com/api/auth/callback/openai?code=chatgpt-code&state=web-state",
    )
    monkeypatch.setattr(
        flow,
        "follow_redirect_chain",
        lambda _url: (
            "https://chatgpt.com/api/auth/callback/openai?code=chatgpt-code&state=web-state",
            "https://chatgpt.com/api/auth/callback/openai?code=chatgpt-code&state=web-state",
        ),
    )
    monkeypatch.setattr(flow, "oauth_token_exchange", lambda *_args, **_kwargs: False)
    def get_auth_session():
        flow.result.session_token = "session"
        flow.result.access_token = "access"
        return "session", "access"

    monkeypatch.setattr(flow, "get_auth_session", get_auth_session)

    mail = types.SimpleNamespace(
        create_mailbox=lambda: "fresh@example.com",
        wait_for_otp=lambda email, timeout=0, issued_after=0: "123456",
    )

    with pytest.raises(RuntimeError, match="about-you"):
        flow.run_register(mail)


def test_about_you_failure_preserves_user_already_exists_reason(monkeypatch):
    auth_flow = _load_auth_flow_module("auth_flow_about_you_preserves_already_exists_test")
    flow = _make_flow(auth_flow)

    with pytest.raises(RuntimeError) as exc_info:
        flow._raise_registration_about_you_failure(
            RuntimeError(
                '创建账户失败: 400 - {"error":{"message":"An account already exists '
                'for this email address, please login instead.","code":"user_already_exists"}}'
            ),
            stage="注册 OTP 后",
        )

    assert "about-you" in str(exc_info.value)
    assert "user_already_exists" in str(exc_info.value)


def test_register_passwordless_signup_about_you_rejection_is_fatal(monkeypatch):
    auth_flow = _load_auth_flow_module("auth_flow_register_passwordless_about_you_required_test")
    flow = _make_flow(auth_flow)

    monkeypatch.setenv("OAUTH_CODEX_RT_BEFORE_CALLBACK", "0")
    monkeypatch.setenv("OAUTH_CODEX_RT_EXCHANGE", "0")
    monkeypatch.delenv("OAUTH_REFRESH_ONLY", raising=False)
    monkeypatch.setattr(flow, "check_proxy", lambda: True)
    monkeypatch.setattr(flow, "get_csrf_token", lambda: "csrf")
    monkeypatch.setattr(flow, "get_auth_url", lambda _csrf: "https://auth.openai.com/oauth/authorize")
    monkeypatch.setattr(flow, "auth_oauth_init", lambda _auth_url: "device-fixed")
    monkeypatch.setattr(flow, "get_sentinel_token", lambda _device_id: "sentinel")

    def signup(_email, _sentinel):
        flow._existing_page_type = "email_otp_verification"
        flow._existing_email_verification_mode = "passwordless_signup"
        return False

    monkeypatch.setattr(flow, "signup", signup)
    monkeypatch.setattr(flow, "kickoff_otp_delivery", lambda _mode: True)
    monkeypatch.setattr(flow, "verify_otp", lambda _code: {"continue_url": "https://auth.openai.com/about-you"})
    monkeypatch.setattr(flow, "fetch_client_auth_session_dump", lambda _stage="": {})
    monkeypatch.setattr(
        flow,
        "create_account",
        lambda: (_ for _ in ()).throw(
            RuntimeError(
                '创建账户失败: 400 - {"error":{"code":"identity_provider_mismatch",'
                '"message":"You tried signing in using a password, which is not the authentication method"}}'
            )
        ),
    )
    monkeypatch.setattr(
        flow,
        "_reauthorize_for_session",
        lambda _auth_url: "https://chatgpt.com/api/auth/callback/openai?code=chatgpt-code&state=web-state",
    )
    monkeypatch.setattr(
        flow,
        "follow_redirect_chain",
        lambda _url: (
            "https://chatgpt.com/api/auth/callback/openai?code=chatgpt-code&state=web-state",
            "https://chatgpt.com/api/auth/callback/openai?code=chatgpt-code&state=web-state",
        ),
    )
    monkeypatch.setattr(flow, "oauth_token_exchange", lambda *_args, **_kwargs: False)
    def get_auth_session():
        flow.result.session_token = "session"
        flow.result.access_token = "access"
        return "session", "access"

    monkeypatch.setattr(flow, "get_auth_session", get_auth_session)

    mail = types.SimpleNamespace(
        create_mailbox=lambda: "fresh@example.com",
        wait_for_otp=lambda email, timeout=0, issued_after=0: "123456",
    )

    with pytest.raises(RuntimeError, match="about-you"):
        flow.run_register(mail)


def test_registration_disallowed_detector_matches_auth_method_mismatch():
    auth_flow = _load_auth_flow_module("auth_flow_auth_method_mismatch_test")

    err = RuntimeError(
        '创建账户失败: 400 - {"error":{"message":"You tried signing in as '
        '\\"person@example.com\\" using a password, which is not the authentication '
        'method you used during sign up. Try again using the authentication method '
        'you used during sign up.","type":"invalid"}}'
    )

    assert auth_flow.AuthFlow._is_registration_disallowed_error(err) is True


def test_codex_rt_exchange_continues_email_verification_to_callback(monkeypatch):
    auth_flow = _load_auth_flow_module("auth_flow_codex_email_verification_test")
    flow = _make_flow(auth_flow)
    flow.result.email = "person@outlook.com"
    flow.result.device_id = "device-fixed"
    calls = []

    monkeypatch.setattr(
        flow,
        "_build_codex_authorize",
        lambda: (
            "https://auth.openai.com/oauth/authorize?client_id=codex-client",
            "codex-state",
            "codex-verifier",
            "http://localhost:1455/auth/callback",
            "codex-client",
        ),
    )

    def follow_authorize(start_url, redirect_uri, trace_prefix):
        calls.append(("follow", start_url, redirect_uri, trace_prefix))
        if trace_prefix == "codex_authorize":
            return "", "https://auth.openai.com/email-verification"
        if trace_prefix == "codex_post_email_verification":
            return "http://localhost:1455/auth/callback?code=codex-code&state=codex-state", "callback"
        raise AssertionError(trace_prefix)

    def verify_otp(code):
        calls.append(("verify", code))
        return {
            "continue_url": "https://auth.openai.com/sign-in-with-chatgpt/codex/consent",
        }

    def exchange_code(**kwargs):
        calls.append(("exchange", kwargs["callback_url"], kwargs["verifier"]))
        flow.result.refresh_token = "rt-email-otp"
        return True

    monkeypatch.setattr(flow, "_follow_authorize_for_callback", follow_authorize)
    monkeypatch.setattr(flow, "kickoff_otp_delivery", lambda mode="": calls.append(("kickoff", mode)) or True)
    monkeypatch.setattr(flow, "verify_otp", verify_otp)
    monkeypatch.setattr(flow, "_exchange_codex_callback_code", exchange_code)

    mail = types.SimpleNamespace(wait_for_otp=lambda email, timeout=0, issued_after=0: calls.append(("wait", email)) or "123456")

    assert flow.oauth_codex_rt_exchange(mail_provider=mail) is True
    assert flow.result.refresh_token == "rt-email-otp"
    assert ("kickoff", "codex_email_verification") in calls
    assert ("wait", "person@outlook.com") in calls
    assert ("verify", "123456") in calls
    assert calls[-1] == (
        "exchange",
        "http://localhost:1455/auth/callback?code=codex-code&state=codex-state",
        "codex-verifier",
    )


def test_codex_noprompt_email_verification_handles_add_phone_before_callback(monkeypatch):
    auth_flow = _load_auth_flow_module("auth_flow_codex_noprompt_email_then_add_phone_test")
    flow = _make_flow(auth_flow)
    flow.result.email = "person@outlook.com"
    calls = []

    monkeypatch.setattr(
        flow,
        "_build_codex_authorize",
        lambda: (
            "https://auth.openai.com/oauth/authorize?client_id=codex-client&prompt=login",
            "codex-state",
            "codex-verifier",
            "http://localhost:1455/auth/callback",
            "codex-client",
        ),
    )

    def follow_authorize(start_url, redirect_uri, trace_prefix):
        calls.append(("follow", start_url, trace_prefix))
        if trace_prefix == "codex_authorize":
            return "", "https://auth.openai.com/choose-account"
        if trace_prefix == "codex_authorize_noprompt":
            return "", "https://auth.openai.com/email-verification"
        if trace_prefix == "codex_noprompt_post_add_phone":
            return "http://localhost:1455/auth/callback?code=codex-code&state=codex-state", "callback"
        if trace_prefix == "codex_noprompt_post_email_verification":
            raise AssertionError("add-phone must be handled before following the post-email URL")
        raise AssertionError(trace_prefix)

    def verify_otp(code):
        calls.append(("verify", code))
        return {"continue_url": "https://auth.openai.com/add-phone"}

    def add_phone_handler(continue_url=""):
        calls.append(("add_phone", continue_url))
        return "https://auth.openai.com/sign-in-with-chatgpt/codex/consent"

    def exchange_code(**kwargs):
        calls.append(("exchange", kwargs["callback_url"]))
        flow.result.refresh_token = "rt-after-add-phone"
        return True

    monkeypatch.setattr(flow, "_follow_authorize_for_callback", follow_authorize)
    monkeypatch.setattr(flow, "kickoff_otp_delivery", lambda mode="": calls.append(("kickoff", mode)) or True)
    monkeypatch.setattr(flow, "verify_otp", verify_otp)
    monkeypatch.setattr(flow, "_handle_add_phone_verification", add_phone_handler)
    monkeypatch.setattr(flow, "_exchange_codex_callback_code", exchange_code)

    mail = types.SimpleNamespace(wait_for_otp=lambda email, timeout=0, issued_after=0: calls.append(("wait", email)) or "123456")

    assert flow.oauth_codex_rt_exchange(mail_provider=mail) is True
    assert flow.result.refresh_token == "rt-after-add-phone"
    assert ("add_phone", "https://auth.openai.com/add-phone") in calls
    assert ("follow", "https://auth.openai.com/sign-in-with-chatgpt/codex/consent", "codex_noprompt_post_add_phone") in calls


def test_codex_noprompt_add_phone_about_you_is_completed_before_callback(monkeypatch):
    auth_flow = _load_auth_flow_module("auth_flow_codex_noprompt_add_phone_about_you_test")
    flow = _make_flow(auth_flow)
    flow.result.email = "person@outlook.com"
    calls = []

    monkeypatch.setattr(
        flow,
        "_build_codex_authorize",
        lambda: (
            "https://auth.openai.com/oauth/authorize?client_id=codex-client&prompt=login",
            "codex-state",
            "codex-verifier",
            "http://localhost:1455/auth/callback",
            "codex-client",
        ),
    )

    def follow_authorize(start_url, _redirect_uri, trace_prefix):
        calls.append(("follow", start_url, trace_prefix))
        if trace_prefix == "codex_authorize":
            return "", "https://auth.openai.com/choose-account"
        if trace_prefix == "codex_authorize_noprompt":
            return "", "https://auth.openai.com/email-verification"
        if trace_prefix == "codex_noprompt_post_add_phone":
            return "http://localhost:1455/auth/callback?code=codex-code&state=codex-state", "callback"
        raise AssertionError(trace_prefix)

    monkeypatch.setattr(flow, "_follow_authorize_for_callback", follow_authorize)
    monkeypatch.setattr(flow, "kickoff_otp_delivery", lambda mode="": calls.append(("kickoff", mode)) or True)
    monkeypatch.setattr(
        flow,
        "verify_otp",
        lambda _code: calls.append(("verify", _code)) or {"continue_url": "https://auth.openai.com/add-phone"},
    )
    monkeypatch.setattr(
        flow,
        "_handle_add_phone_verification",
        lambda continue_url="": calls.append(("add_phone", continue_url)) or "https://auth.openai.com/about-you",
    )
    monkeypatch.setattr(
        flow,
        "create_account",
        lambda: calls.append(("create_account",)) or "https://auth.openai.com/sign-in-with-chatgpt/codex/consent",
    )

    def exchange_code(**kwargs):
        calls.append(("exchange", kwargs["callback_url"]))
        flow.result.refresh_token = "rt-after-about-you"
        return True

    monkeypatch.setattr(flow, "_exchange_codex_callback_code", exchange_code)
    mail = types.SimpleNamespace(wait_for_otp=lambda email, timeout=0, issued_after=0: calls.append(("wait", email)) or "123456")

    assert flow.oauth_codex_rt_exchange(mail_provider=mail) is True
    assert flow.result.refresh_token == "rt-after-about-you"
    assert ("add_phone", "https://auth.openai.com/add-phone") in calls
    assert ("create_account",) in calls
    assert ("follow", "https://auth.openai.com/sign-in-with-chatgpt/codex/consent", "codex_noprompt_post_add_phone") in calls


def test_codex_about_you_auth_method_mismatch_stops_force_retry_without_second_phone(monkeypatch):
    auth_flow = _load_auth_flow_module("auth_flow_codex_about_you_mismatch_consent_test")
    flow = _make_flow(auth_flow)
    flow.result.email = "person@outlook.com"
    calls = []

    monkeypatch.setattr(
        flow,
        "_build_codex_authorize",
        lambda: (
            "https://auth.openai.com/oauth/authorize?client_id=codex-client&prompt=login",
            "codex-state",
            "codex-verifier",
            "http://localhost:1455/auth/callback",
            "codex-client",
        ),
    )

    def follow_authorize(start_url, _redirect_uri, trace_prefix):
        calls.append(("follow", start_url, trace_prefix))
        if trace_prefix == "codex_authorize":
            return "", "https://auth.openai.com/add-phone"
        if trace_prefix == "codex_final_post_add_phone":
            pytest.fail("identity_provider_mismatch should stop before following consent")
        raise AssertionError(trace_prefix)

    def add_phone_handler(continue_url=""):
        calls.append(("add_phone", continue_url))
        return "https://auth.openai.com/about-you"

    def create_account():
        calls.append(("create_account",))
        raise RuntimeError(
            '创建账户失败: 400 - {"error":{"code":"identity_provider_mismatch",'
            '"message":"You tried signing in as \\"person@outlook.com\\" using a password, '
            'which is not the authentication method you used during sign up."}}'
        )

    monkeypatch.setattr(flow, "_follow_authorize_for_callback", follow_authorize)
    monkeypatch.setattr(flow, "_handle_add_phone_verification", add_phone_handler)
    monkeypatch.setattr(flow, "create_account", create_account)
    monkeypatch.setattr(
        flow,
        "_exchange_codex_callback_code",
        lambda **_kwargs: pytest.fail("mismatched about-you must not exchange Codex token"),
    )

    assert flow.oauth_codex_rt_exchange(mail_provider=object()) is False
    assert calls.count(("add_phone", "https://auth.openai.com/add-phone")) == 1
    assert ("create_account",) in calls
    assert getattr(flow, "_codex_about_you_terminal_error", "") == "identity_provider_mismatch"

    assert flow.oauth_codex_rt_exchange(mail_provider=object(), force_retry=True) is False
    assert calls.count(("add_phone", "https://auth.openai.com/add-phone")) == 1


def test_codex_rt_single_attempt_skips_noprompt_fallback(monkeypatch):
    auth_flow = _load_auth_flow_module("auth_flow_codex_single_attempt_test")
    flow = _make_flow(auth_flow)
    flow.result.email = "person@example.com"
    calls = []

    monkeypatch.setenv("OAUTH_CODEX_RT_SINGLE_ATTEMPT", "1")
    monkeypatch.setenv("OAUTH_CODEX_PROMPT", "login")

    def follow_authorize(_url, _redirect_uri, trace_prefix):
        calls.append(trace_prefix)
        return "", "https://auth.openai.com/error?payload=rate-limit"

    monkeypatch.setattr(flow, "_follow_authorize_for_callback", follow_authorize)
    monkeypatch.setattr(
        flow,
        "_exchange_codex_callback_code",
        lambda **_kwargs: pytest.fail("single-attempt miss must not exchange a token"),
    )

    assert flow.oauth_codex_rt_exchange(mail_provider=None) is False
    assert calls == ["codex_authorize"]


def test_codex_email_verification_retries_wrong_otp_with_ignored_code(monkeypatch):
    auth_flow = _load_auth_flow_module("auth_flow_codex_email_otp_retry_test")
    flow = _make_flow(auth_flow)
    flow.result.email = "person@outlook.com"
    calls = []

    monkeypatch.setenv("OTP_TIMEOUT", "30")
    monkeypatch.setattr(flow, "kickoff_otp_delivery", lambda mode="": calls.append(("kickoff", mode)) or True)

    def verify_otp(code):
        calls.append(("verify", code))
        if code == "111111":
            raise RuntimeError('OTP 验证失败: 401 - {"code":"wrong_email_otp_code"}')
        return {"continue_url": "https://auth.openai.com/sign-in-with-chatgpt/codex/consent"}

    class Mail:
        def __init__(self):
            self.codes = iter(["111111", "222222"])

        def wait_for_otp(self, email, timeout=0, issued_after=0, ignored_codes=None):
            calls.append(("wait", email, tuple(sorted(ignored_codes or []))))
            return next(self.codes)

    monkeypatch.setattr(flow, "verify_otp", verify_otp)

    continue_url = flow._codex_drive_email_verification(mail_provider=Mail())

    assert continue_url == "https://auth.openai.com/sign-in-with-chatgpt/codex/consent"
    assert calls == [
        ("kickoff", "codex_email_verification"),
        ("wait", "person@outlook.com", ()),
        ("verify", "111111"),
        ("kickoff", "codex_email_verification_retry"),
        ("wait", "person@outlook.com", ("111111",)),
        ("verify", "222222"),
    ]
