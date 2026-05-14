from __future__ import annotations

import importlib.util
import sys
from pathlib import Path

from webui.backend import outlook_otp_config
from webui.backend.db import get_db


def _load_module(name: str, filename: str):
    repo_root = Path(__file__).resolve().parents[2]
    reg_dir = repo_root / "CTF-reg"
    if str(reg_dir) not in sys.path:
        sys.path.insert(0, str(reg_dir))
    spec = importlib.util.spec_from_file_location(name, reg_dir / filename)
    module = importlib.util.module_from_spec(spec)
    assert spec.loader is not None
    spec.loader.exec_module(module)
    return module


def test_mail_provider_checks_out_outlook_account_when_enabled(tmp_path, monkeypatch):
    monkeypatch.setenv("WEBUI_DATA_DIR", str(tmp_path))
    get_db().delete_runtime_key(outlook_otp_config.RUNTIME_KEY)
    outlook_otp_config.save_accounts_text(
        "person@outlook.com----pw----client-id----refresh-token",
        enabled=True,
    )
    mail_provider = _load_module("mail_provider_outlook_checkout_test", "mail_provider.py")

    mail = mail_provider.MailProvider("")
    email = mail.create_mailbox()

    assert email == "person@outlook.com"
    state = outlook_otp_config.load_state()
    assert state["accounts"][0]["status"] == "in_use"
    mail.mark_registration_result(email, success=True)
    assert outlook_otp_config.load_state()["accounts"][0]["status"] == "used"


def test_mail_provider_releases_outlook_account_on_failure(tmp_path, monkeypatch):
    monkeypatch.setenv("WEBUI_DATA_DIR", str(tmp_path))
    get_db().delete_runtime_key(outlook_otp_config.RUNTIME_KEY)
    outlook_otp_config.save_accounts_text(
        "person@outlook.com----pw----client-id----refresh-token",
        enabled=True,
    )
    mail_provider = _load_module("mail_provider_outlook_release_test", "mail_provider.py")

    mail = mail_provider.MailProvider("")
    email = mail.create_mailbox()
    mail.mark_registration_result(email, success=False, error="registration failed")

    state = outlook_otp_config.load_state()
    assert state["accounts"][0]["status"] == "available"
    assert state["accounts"][0]["last_error"] == "registration failed"


def test_outlook_provider_extracts_openai_otp_from_graph_message():
    provider_mod = _load_module("outlook_otp_provider_extract_test", "outlook_otp_provider.py")

    code = provider_mod.extract_otp_from_message({
        "subject": "OpenAI verification code",
        "bodyPreview": "Your OpenAI code is 654321.",
        "body": {"content": "<p>Use 654321 to verify your email.</p>"},
    })

    assert code == "654321"


def test_outlook_provider_graph_get_falls_back_after_urllib_ssl_error(monkeypatch):
    provider_mod = _load_module("outlook_otp_provider_fallback_test", "outlook_otp_provider.py")
    provider = provider_mod.OutlookOtpProvider({
        "email": "person@outlook.com",
        "client_id": "client-id",
        "refresh_token": "refresh-token",
    })

    class BrokenOpener:
        def open(self, *_args, **_kwargs):
            raise OSError("[SSL: UNEXPECTED_EOF_WHILE_READING] EOF occurred")

    class FakeResponse:
        status_code = 200
        text = '{"value":[{"subject":"OpenAI verification code","bodyPreview":"Code 123456"}]}'

        def json(self):
            return {"value": [{"subject": "OpenAI verification code", "bodyPreview": "Code 123456"}]}

        def raise_for_status(self):
            return None

    calls = []

    class FakeCurlRequests:
        @staticmethod
        def request(method, url, **kwargs):
            calls.append((method, url, kwargs))
            return FakeResponse()

    provider._opener = BrokenOpener()
    monkeypatch.setattr(provider_mod, "_curl_requests", FakeCurlRequests)

    payload = provider._graph_get("https://graph.microsoft.com/v1.0/me/messages", "token")

    assert payload["value"][0]["bodyPreview"] == "Code 123456"
    assert calls and calls[0][0] == "GET"


def test_outlook_provider_passes_explicit_proxy_to_fallback_clients(monkeypatch):
    provider_mod = _load_module("outlook_otp_provider_proxy_test", "outlook_otp_provider.py")
    provider = provider_mod.OutlookOtpProvider({
        "email": "person@outlook.com",
        "client_id": "client-id",
        "refresh_token": "refresh-token",
    }, http_proxy="http://127.0.0.1:7801")

    class BrokenOpener:
        def open(self, *_args, **_kwargs):
            raise OSError("[SSL: UNEXPECTED_EOF_WHILE_READING] EOF occurred")

    class FakeResponse:
        status_code = 200
        text = '{"value":[]}'

        def json(self):
            return {"value": []}

    calls = []

    class FakeCurlRequests:
        @staticmethod
        def request(method, url, **kwargs):
            calls.append((method, url, kwargs))
            return FakeResponse()

    provider._opener = BrokenOpener()
    monkeypatch.setattr(provider_mod, "_curl_requests", FakeCurlRequests)

    payload = provider._graph_get("https://graph.microsoft.com/v1.0/me/messages", "token")

    assert payload == {"value": []}
    assert calls[0][2]["proxies"] == {
        "http": "http://127.0.0.1:7801",
        "https": "http://127.0.0.1:7801",
    }


def test_outlook_provider_auto_uses_local_clash_proxy(monkeypatch):
    provider_mod = _load_module("outlook_otp_provider_auto_proxy_test", "outlook_otp_provider.py")

    monkeypatch.setattr(provider_mod, "_local_tcp_port_open", lambda host, port: host == "127.0.0.1" and port == 7801)
    monkeypatch.setattr(provider_mod, "_clash_controller_available", lambda: True)

    provider = provider_mod.OutlookOtpProvider({
        "email": "person@outlook.com",
        "client_id": "client-id",
        "refresh_token": "refresh-token",
    })

    assert provider.http_proxy == "http://127.0.0.1:7801"
    assert provider._request_proxies == {
        "http": "http://127.0.0.1:7801",
        "https": "http://127.0.0.1:7801",
    }


def test_outlook_provider_temporarily_switches_local_clash_global_for_wait(monkeypatch):
    provider_mod = _load_module("outlook_otp_provider_clash_mode_test", "outlook_otp_provider.py")
    provider = provider_mod.OutlookOtpProvider({
        "email": "person@outlook.com",
        "client_id": "client-id",
        "refresh_token": "refresh-token",
    }, http_proxy="http://127.0.0.1:7801")
    mode_changes = []

    monkeypatch.setattr(provider_mod, "_clash_get_mode", lambda: "rule")
    monkeypatch.setattr(provider_mod, "_clash_set_mode", lambda mode: mode_changes.append(mode) or True)
    monkeypatch.setattr(provider, "_access_token", lambda backend="graph": f"{backend}-token")
    monkeypatch.setattr(provider, "_folder_messages", lambda *_args, **_kwargs: [{
        "subject": "OpenAI verification code",
        "bodyPreview": "Your code is 654321.",
        "receivedDateTime": "2099-01-01T00:00:00Z",
    }])

    code = provider.wait_for_otp("person@outlook.com", timeout=30, issued_after=0)

    assert code == "654321"
    assert mode_changes == ["global", "rule"]


def test_outlook_provider_outlook_api_messages_are_normalized(monkeypatch):
    provider_mod = _load_module("outlook_otp_provider_outlook_api_normalize_test", "outlook_otp_provider.py")
    provider = provider_mod.OutlookOtpProvider({
        "email": "person@outlook.com",
        "client_id": "client-id",
        "refresh_token": "refresh-token",
    })
    seen_urls = []

    def fake_outlook_api_get(url, access_token):
        seen_urls.append((url, access_token))
        return {
            "value": [{
                "Id": "message-id",
                "Subject": "OpenAI verification code",
                "BodyPreview": "Preview 123456",
                "Body": {"Content": "<p>Use 123456</p>"},
                "ReceivedDateTime": "2099-01-01T00:00:00Z",
                "From": {"EmailAddress": {"Address": "noreply@tm.openai.com", "Name": "OpenAI"}},
            }]
        }

    monkeypatch.setattr(provider, "_outlook_api_get", fake_outlook_api_get, raising=False)

    messages = provider._outlook_folder_messages("junkemail", "outlook-token")

    assert messages[0]["subject"] == "OpenAI verification code"
    assert messages[0]["bodyPreview"] == "Preview 123456"
    assert messages[0]["body"]["content"] == "<p>Use 123456</p>"
    assert messages[0]["from"]["emailAddress"]["address"] == "noreply@tm.openai.com"
    assert seen_urls[0][1] == "outlook-token"
    assert seen_urls[0][0].startswith("https://outlook.office.com/api/v2.0/me/mailfolders/junkemail/messages?")


def test_mail_provider_passes_proxy_to_outlook_checkout(monkeypatch):
    mail_provider = _load_module("mail_provider_outlook_proxy_test", "mail_provider.py")

    class FakeOutlookConfig:
        @staticmethod
        def is_enabled():
            return True

    class FakeOutlookProvider:
        seen_proxy = None
        email = "person@outlook.com"

        @classmethod
        def checkout(cls, http_proxy=""):
            cls.seen_proxy = http_proxy
            return cls()

        def release(self, *, success: bool, error: str = ""):
            return True

    fake_module = type(sys)("outlook_otp_provider")
    fake_module.outlook_otp_config = FakeOutlookConfig
    fake_module.OutlookOtpProvider = FakeOutlookProvider
    monkeypatch.setitem(sys.modules, "outlook_otp_provider", fake_module)

    mail = mail_provider.MailProvider("", proxy="http://127.0.0.1:7801")
    email = mail.create_mailbox()

    assert email == "person@outlook.com"
    assert FakeOutlookProvider.seen_proxy == "http://127.0.0.1:7801"


def test_outlook_provider_wait_uses_imap_when_graph_transport_fails(monkeypatch):
    provider_mod = _load_module("outlook_otp_provider_imap_fallback_test", "outlook_otp_provider.py")
    provider = provider_mod.OutlookOtpProvider({
        "email": "person@outlook.com",
        "client_id": "client-id",
        "refresh_token": "refresh-token",
    })

    monkeypatch.setattr(provider, "_access_token", lambda backend="graph": f"{backend}-token")
    monkeypatch.setattr(provider, "_folder_messages", lambda *_args, **_kwargs: (_ for _ in ()).throw(OSError("ssl eof")))
    monkeypatch.setattr(provider, "_outlook_folder_messages", lambda *_args, **_kwargs: (_ for _ in ()).throw(OSError("outlook ssl eof")))
    monkeypatch.setattr(provider, "_imap_poll_once", lambda *_args, **_kwargs: "654321")

    code = provider.wait_for_otp("person@outlook.com", timeout=30, issued_after=0)

    assert code == "654321"


def test_outlook_provider_wait_uses_imap_when_http_fallback_is_unavailable(monkeypatch):
    provider_mod = _load_module("outlook_otp_provider_http_fallback_error_test", "outlook_otp_provider.py")
    provider = provider_mod.OutlookOtpProvider({
        "email": "person@outlook.com",
        "client_id": "client-id",
        "refresh_token": "refresh-token",
    })

    monkeypatch.setattr(provider, "_access_token", lambda backend="graph": f"{backend}-token")
    monkeypatch.setattr(
        provider,
        "_folder_messages",
        lambda *_args, **_kwargs: (_ for _ in ()).throw(
            RuntimeError("Outlook Graph 请求失败，HTTP fallback 不可用: https://graph.microsoft.com/v1.0/me/messages")
        ),
    )
    monkeypatch.setattr(provider, "_outlook_folder_messages", lambda *_args, **_kwargs: (_ for _ in ()).throw(OSError("outlook ssl eof")))
    monkeypatch.setattr(provider, "_imap_poll_once", lambda *_args, **_kwargs: "654321")

    code = provider.wait_for_otp("person@outlook.com", timeout=30, issued_after=0)

    assert code == "654321"


def test_outlook_provider_wait_uses_outlook_api_before_imap_when_graph_transport_fails(monkeypatch):
    provider_mod = _load_module("outlook_otp_provider_outlook_api_fallback_test", "outlook_otp_provider.py")
    provider = provider_mod.OutlookOtpProvider({
        "email": "person@outlook.com",
        "client_id": "client-id",
        "refresh_token": "refresh-token",
    })

    token_backends = []

    def fake_access_token(backend="graph"):
        token_backends.append(backend)
        return f"{backend}-token"

    def fake_outlook_folder_messages(folder, access_token):
        if folder == "junkemail":
            return [{
                "subject": "OpenAI verification code",
                "bodyPreview": "Your code is 654321.",
                "receivedDateTime": "2099-01-01T00:00:00Z",
            }]
        return []

    monkeypatch.setattr(provider, "_access_token", fake_access_token)
    monkeypatch.setattr(provider, "_folder_messages", lambda *_args, **_kwargs: (_ for _ in ()).throw(OSError("ssl eof")))
    monkeypatch.setattr(provider, "_outlook_folder_messages", fake_outlook_folder_messages, raising=False)
    monkeypatch.setattr(
        provider,
        "_imap_poll_once",
        lambda *_args, **_kwargs: (_ for _ in ()).throw(AssertionError("IMAP should wait until Outlook API fails")),
    )

    code = provider.wait_for_otp("person@outlook.com", timeout=30, issued_after=0)

    assert code == "654321"
    assert token_backends == ["graph", "outlook"]
