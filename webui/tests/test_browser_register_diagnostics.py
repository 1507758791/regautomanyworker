from __future__ import annotations

import importlib.util
from pathlib import Path


def _load_browser_register():
    repo_root = Path(__file__).resolve().parents[2]
    module_path = repo_root / "CTF-reg" / "browser_register.py"
    spec = importlib.util.spec_from_file_location("browser_register", module_path)
    module = importlib.util.module_from_spec(spec)
    assert spec.loader is not None
    spec.loader.exec_module(module)
    return module


class FakePage:
    url = "https://chatgpt.com/"

    def title(self):
        return "Just a moment..."

    def inner_text(self, selector, timeout=0):
        assert selector == "body"
        return "Verifying you are human. This may take a few seconds. Cloudflare Ray ID"

    def screenshot(self, path):
        Path(path).write_bytes(b"png")


def test_raise_if_blocking_challenge_reports_cloudflare(tmp_path):
    browser_register = _load_browser_register()
    screenshot_path = tmp_path / "challenge.png"

    try:
        browser_register._raise_if_blocking_challenge(
            FakePage(),
            stage="before email form",
            screenshot_path=screenshot_path,
        )
    except RuntimeError as exc:
        msg = str(exc)
    else:
        raise AssertionError("expected Cloudflare challenge to raise")

    assert "Cloudflare" in msg
    assert "before email form" in msg
    assert str(screenshot_path) in msg
    assert screenshot_path.exists()


def test_camoufox_geoip_disabled_when_proxy_is_configured():
    browser_register = _load_browser_register()

    assert browser_register._camoufox_geoip_enabled(None) is True
    assert browser_register._camoufox_geoip_enabled({"server": "socks5://127.0.0.1:18898"}) is False


class TraceContext:
    def __init__(self):
        self.handlers = {}

    def on(self, name, handler):
        self.handlers[name] = handler


class TraceRequest:
    url = "https://auth.openai.com/api/accounts/phone/authorize/continue?state=secret-state"
    method = "POST"
    resource_type = "fetch"
    headers = {
        "content-type": "application/json",
        "authorization": "Bearer very-secret-token",
    }
    post_data = (
        '{"username":{"kind":"phone_number","phone_number":"+447423278610"},'
        '"password":"Secret123!"}'
    )


class TraceResponse:
    def __init__(self, request):
        self.request = request
        self.url = request.url
        self.status = 200
        self.headers = {"content-type": "application/json"}

    def finished(self):
        return None

    def text(self):
        return '{"message":"ok","access_token":"secret-access-token","phone":"+447423278610"}'


def test_browser_network_trace_records_sanitized_openai_api(monkeypatch, tmp_path):
    browser_register = _load_browser_register()
    monkeypatch.setenv("BROWSER_REG_TRACE_DIR", str(tmp_path))
    ctx = TraceContext()
    trace = browser_register.BrowserNetworkTrace("test-phone").attach(ctx)
    req = TraceRequest()

    ctx.handlers["request"](req)
    ctx.handlers["response"](TraceResponse(req))
    trace.close()

    latest_jsonl = tmp_path / "latest.jsonl"
    latest_summary = tmp_path / "latest-summary.md"
    assert latest_jsonl.exists()
    assert latest_summary.exists()
    text = latest_jsonl.read_text(encoding="utf-8")
    summary = latest_summary.read_text(encoding="utf-8")
    assert "authorize/continue" in summary
    assert '"kind": "phone_number"' in summary
    assert "447423278610" not in text
    assert "very-secret-token" not in text
    assert "Secret123!" not in text
    assert "secret-state" not in text


class AccountDeactivatedPage:
    url = "https://auth.openai.com/error"

    def inner_text(self, selector, timeout=0):
        assert selector == "body"
        return "Oops, an error occurred! account_deactivated Please try again."

    def screenshot(self, path):
        Path(path).write_bytes(b"png")


def test_raise_if_auth_terminal_error_reports_account_deactivated(tmp_path):
    browser_register = _load_browser_register()
    screenshot_path = tmp_path / "auth_error.png"

    try:
        browser_register._raise_if_auth_terminal_error(
            AccountDeactivatedPage(),
            stage="after otp submit",
            screenshot_path=screenshot_path,
        )
    except RuntimeError as exc:
        msg = str(exc)
    else:
        raise AssertionError("expected account_deactivated to raise")

    assert "account_deactivated" in msg
    assert "after otp submit" in msg
    assert screenshot_path.exists()


class ClickTimeoutInput:
    def __init__(self):
        self.value = ""
        self.clicked = False
        self.filled = False
        self.focused = False

    def click(self, timeout=0):
        self.clicked = True
        raise TimeoutError("ElementHandle.click: Timeout 5000ms exceeded")

    def focus(self):
        self.focused = True

    def fill(self, value):
        self.value = value
        self.filled = True


def test_fill_email_input_falls_back_when_click_times_out():
    browser_register = _load_browser_register()
    email_input = ClickTimeoutInput()

    browser_register._fill_email_input(email_input, "person@example.com")

    assert email_input.clicked is True
    assert email_input.focused is True
    assert email_input.filled is True
    assert email_input.value == "person@example.com"


class NoPasswordEmailVerificationPage:
    url = "https://auth.openai.com/email-verification"

    def query_selector(self, selector):
        return None


def test_detect_auth_step_treats_email_verification_as_otp_path():
    browser_register = _load_browser_register()

    step = browser_register._detect_auth_step(NoPasswordEmailVerificationPage())

    assert step == "otp"


class ChatgptWithoutSessionPage:
    url = "https://chatgpt.com/"

    def query_selector(self, selector):
        return None

    def evaluate(self, _script):
        return 0


def test_detect_auth_step_does_not_treat_transient_chatgpt_as_done():
    browser_register = _load_browser_register()

    step = browser_register._detect_auth_step(ChatgptWithoutSessionPage())

    assert step == ""


class GenericOtpInput:
    def is_visible(self):
        return True


class EmailVerificationGenericInputPage:
    url = "https://auth.openai.com/email-verification"

    def __init__(self):
        self.input = GenericOtpInput()

    def query_selector(self, selector):
        if selector == "input":
            return self.input
        return None


def test_otp_input_falls_back_to_visible_input_on_email_verification():
    browser_register = _load_browser_register()
    page = EmailVerificationGenericInputPage()

    assert browser_register._first_otp_input(page) is page.input


class GenericCloseButton:
    def __init__(self):
        self.clicked = False

    def is_visible(self):
        return True

    def click(self, timeout=0):
        self.clicked = True


class AuthModalWithClosePage:
    def __init__(self):
        self.close = GenericCloseButton()

    def evaluate(self, _script):
        return None

    def query_selector(self, selector):
        if selector == '[aria-label="Close"][role="button"]':
            return self.close
        return None


def test_dismiss_google_onetap_does_not_close_auth_modal():
    browser_register = _load_browser_register()
    page = AuthModalWithClosePage()

    browser_register._dismiss_google_onetap(page)

    assert page.close.clicked is False


class RetryButton:
    def __init__(self):
        self.clicks = 0

    def is_visible(self):
        return True

    def click(self, timeout=0):
        self.clicks += 1


class RetryKeyboard:
    def __init__(self):
        self.presses = []

    def press(self, key):
        self.presses.append(key)


class StuckEmailVerificationPage:
    url = "https://auth.openai.com/email-verification"

    def __init__(self):
        self.button = RetryButton()
        self.keyboard = RetryKeyboard()

    def query_selector(self, selector):
        if "incorrect code" in selector.lower() or "invalid code" in selector.lower():
            return None
        if "button" in selector:
            return self.button
        return None


def test_wait_after_otp_submit_retries_when_email_verification_stays(monkeypatch):
    browser_register = _load_browser_register()
    page = StuckEmailVerificationPage()
    now = {"value": 0.0}

    monkeypatch.setattr(browser_register.time, "time", lambda: now["value"])

    def fake_sleep(seconds):
        now["value"] += float(seconds)

    monkeypatch.setattr(browser_register.time, "sleep", fake_sleep)

    result = browser_register._wait_after_otp_submit(
        page,
        timeout_s=3,
        retry_every_s=1,
    )

    assert result == "stuck"
    assert page.button.clicks >= 2
    assert "Enter" in page.keyboard.presses


class DetachingButton:
    def is_visible(self):
        return True

    def scroll_into_view_if_needed(self, timeout=0):
        return None

    def click(self, timeout=0):
        raise RuntimeError("ElementHandle.click: Element is not attached to the DOM")

    def evaluate(self, _script):
        raise RuntimeError("ElementHandle.evaluate: Element is not attached to the DOM")


class FreshButton:
    def __init__(self):
        self.clicked = False

    def is_visible(self):
        return True

    def scroll_into_view_if_needed(self, timeout=0):
        return None

    def click(self, timeout=0):
        self.clicked = True


class RequeryClickPage:
    def __init__(self):
        self.detached = DetachingButton()
        self.fresh = FreshButton()
        self.calls = 0

    def query_selector(self, selector):
        assert selector == 'button[type="submit"]'
        self.calls += 1
        return self.detached if self.calls == 1 else self.fresh


def test_click_first_visible_requeries_when_handle_detaches():
    browser_register = _load_browser_register()
    page = RequeryClickPage()

    clicked = browser_register._click_first_visible(
        page,
        ['button[type="submit"]'],
        attempts=2,
        delay_s=0,
    )

    assert clicked == 'button[type="submit"]'
    assert page.calls == 2
    assert page.fresh.clicked is True


class DetachingPasswordInput:
    def is_visible(self):
        return True

    def scroll_into_view_if_needed(self, timeout=0):
        return None

    def click(self, timeout=0):
        raise RuntimeError("ElementHandle.click: Element is not attached to the DOM")

    def evaluate(self, _script, *_args):
        raise RuntimeError("ElementHandle.evaluate: Element is not attached to the DOM")


class FreshPasswordInput:
    def __init__(self):
        self.value = ""
        self.clicked = False

    def is_visible(self):
        return True

    def scroll_into_view_if_needed(self, timeout=0):
        return None

    def click(self, timeout=0):
        self.clicked = True

    def fill(self, value):
        self.value = value


class RequeryInputPage:
    def __init__(self):
        self.detached = DetachingPasswordInput()
        self.fresh = FreshPasswordInput()
        self.calls = 0

    def query_selector(self, selector):
        assert selector == 'input[type="password"]'
        self.calls += 1
        return self.detached if self.calls == 1 else self.fresh


def test_fill_first_visible_input_requeries_when_handle_detaches():
    browser_register = _load_browser_register()
    page = RequeryInputPage()

    filled = browser_register._fill_first_visible_input(
        page,
        ['input[type="password"]'],
        "safe-password",
        label="password",
        attempts=2,
        delay_s=0,
    )

    assert filled is True
    assert page.calls == 2
    assert page.fresh.clicked is True
    assert page.fresh.value == "safe-password"


class FileInputHandle:
    def __init__(self):
        self.fill_attempted = False

    def fill(self, _value):
        self.fill_attempted = True
        raise RuntimeError('Input of type "file" cannot be filled')


class AboutYouFallbackPage:
    url = "https://auth.openai.com/about-you"

    def __init__(self):
        self.file_input = FileInputHandle()
        self.used_handle_fallback = False
        self.dom_fill_args = None

    def inner_text(self, selector, timeout=0):
        assert selector == "body"
        return ""

    def query_selector(self, _selector):
        return None

    def query_selector_all(self, selector):
        assert selector == "input"
        self.used_handle_fallback = True
        return [object(), self.file_input]

    def evaluate(self, script, arg=None):
        if "Array.from(document.querySelectorAll('input')).map" in script:
            return [
                {
                    "idx": 0,
                    "type": "text",
                    "name": "name",
                    "placeholder": "Full name",
                    "ariaLabel": "",
                    "label": "",
                    "disabled": False,
                    "readOnly": False,
                    "visible": True,
                },
                {
                    "idx": 1,
                    "type": "date",
                    "name": "birthday",
                    "placeholder": "",
                    "ariaLabel": "Birthday",
                    "label": "",
                    "disabled": False,
                    "readOnly": False,
                    "visible": True,
                },
            ]
        self.dom_fill_args = arg
        return {"ok": True, "mode": "birthday"}

    def screenshot(self, path):
        Path(path).write_bytes(b"png")


def test_about_you_fallback_uses_dom_fill_instead_of_stale_input_handles(monkeypatch):
    browser_register = _load_browser_register()
    page = AboutYouFallbackPage()

    monkeypatch.setattr(browser_register, "_fill_about_you_with_reference_dom", lambda _page, _payload: False)
    monkeypatch.setattr(browser_register.time, "sleep", lambda _seconds: None)

    browser_register._fill_about_you_if_present(page, "Ada", "Lovelace")

    assert page.used_handle_fallback is False
    assert page.file_input.fill_attempted is False
    assert page.dom_fill_args["payload"]["fullName"] == "Ada Lovelace"


def test_about_you_fallback_fails_without_using_stale_input_handles(monkeypatch):
    browser_register = _load_browser_register()
    page = AboutYouFallbackPage()

    monkeypatch.setattr(browser_register, "_fill_about_you_with_reference_dom", lambda _page, _payload: False)
    monkeypatch.setattr(browser_register, "_fill_about_you_fields_by_meta", lambda *_args: False)
    monkeypatch.setattr(browser_register.time, "sleep", lambda _seconds: None)

    try:
        browser_register._fill_about_you_if_present(page, "Ada", "Lovelace")
    except RuntimeError as exc:
        msg = str(exc)
    else:
        raise AssertionError("expected about-you DOM fallback failure to raise")

    assert "about-you" in msg
    assert page.used_handle_fallback is False
    assert page.file_input.fill_attempted is False
