import base64
import json
import sys
import types
from datetime import datetime, timedelta, timezone
from pathlib import Path
import pytest

import pipeline
from webui.backend import outlook_otp_config
from webui.backend.db import get_db


def _reset_db(tmp_path, monkeypatch):
    monkeypatch.setenv("WEBUI_DATA_DIR", str(tmp_path))
    db = get_db()
    db.clear_runtime_data()
    return db


def test_register_uses_current_python_by_default(tmp_path, monkeypatch):
    _reset_db(tmp_path, monkeypatch)
    cfg = tmp_path / "reg.json"
    cfg.write_text("{}", encoding="utf-8")
    captured = {}
    monkeypatch.setenv("WEBUI_EMAIL_OTP_URL", "http://127.0.0.1:8766/api/run/email-otp/latest?token=old")
    monkeypatch.setenv("WEBUI_MANUAL_LOGIN_EMAIL", "old@example.com")
    monkeypatch.setenv("WEBUI_MANUAL_LOGIN_PASSWORD", "old-pass")

    class FakeProc:
        def __init__(self, cmd, **kwargs):
            captured["cmd"] = cmd
            captured["env"] = kwargs.get("env") or {}
            self.stdout = [
                'LOCALAUTH_RESULT_JSON={"email":"new@example.com","session_token":"sess"}\n',
            ]
            self.returncode = 0

        def wait(self):
            return self.returncode

        def kill(self):
            self.returncode = -9

    monkeypatch.setattr(pipeline.subprocess, "Popen", FakeProc)

    result = pipeline.register(str(cfg))

    assert result["email"] == "new@example.com"
    assert captured["cmd"][0] == sys.executable
    assert "WEBUI_EMAIL_OTP_URL" not in captured["env"]
    assert "WEBUI_MANUAL_LOGIN_EMAIL" not in captured["env"]
    assert "WEBUI_MANUAL_LOGIN_PASSWORD" not in captured["env"]


def test_register_preserves_webui_email_otp_url_for_icloud_source(tmp_path, monkeypatch):
    _reset_db(tmp_path, monkeypatch)
    cfg = tmp_path / "reg.json"
    cfg.write_text("{}", encoding="utf-8")
    captured = {}
    monkeypatch.setenv("WEBUI_EMAIL_OTP_SOURCE", "icloud")
    monkeypatch.setenv("WEBUI_EMAIL_OTP_URL", "http://127.0.0.1:8766/api/run/email-otp/latest?token=t")
    monkeypatch.setenv("WEBUI_MANUAL_LOGIN_EMAIL", "old@example.com")

    class FakeProc:
        def __init__(self, cmd, **kwargs):
            captured["env"] = kwargs.get("env") or {}
            self.stdout = [
                'LOCALAUTH_RESULT_JSON={"email":"new@icloud.com","session_token":"sess"}\n',
            ]
            self.returncode = 0

        def wait(self):
            return self.returncode

        def kill(self):
            self.returncode = -9

    monkeypatch.setattr(pipeline.subprocess, "Popen", FakeProc)

    result = pipeline.register(str(cfg))

    assert result["email"] == "new@icloud.com"
    assert captured["env"]["WEBUI_EMAIL_OTP_SOURCE"] == "icloud"
    assert captured["env"]["WEBUI_EMAIL_OTP_URL"].endswith("token=t")
    assert "WEBUI_MANUAL_LOGIN_EMAIL" not in captured["env"]


def test_protocol_register_installs_usms8_add_phone_handler(tmp_path, monkeypatch):
    _reset_db(tmp_path, monkeypatch)
    cfg = tmp_path / "reg.json"
    cfg.write_text("{}", encoding="utf-8")
    captured = {}
    monkeypatch.setenv("WEBUI_REG_MODE", "protocol")

    class FakeProc:
        def __init__(self, cmd, **kwargs):
            captured["cmd"] = cmd
            captured["env"] = kwargs.get("env") or {}
            self.stdout = [
                'LOCALAUTH_RESULT_JSON={"email":"new@example.com","session_token":"sess"}\n',
            ]
            self.returncode = 0

        def wait(self):
            return self.returncode

        def kill(self):
            self.returncode = -9

    monkeypatch.setattr(pipeline.subprocess, "Popen", FakeProc)

    result = pipeline.register(str(cfg))

    script = captured["cmd"][captured["cmd"].index("-c") + 1]
    assert result["email"] == "new@example.com"
    assert "_install_protocol_usms8_add_phone_handler(flow)" in script
    assert str(pipeline.CARD_DIR) in captured["cmd"]


def test_protocol_register_ignores_config_proxy(tmp_path, monkeypatch):
    _reset_db(tmp_path, monkeypatch)
    auth_dir = tmp_path / "CTF-reg"
    card_dir = tmp_path / "CTF-pay"
    auth_dir.mkdir()
    card_dir.mkdir()
    cfg = tmp_path / "reg.json"
    cfg.write_text(json.dumps({"proxy": "socks5://127.0.0.1:18898"}), encoding="utf-8")
    (auth_dir / "config.py").write_text(
        """
import json
class Mail:
    catch_all_domain = ""
class Config:
    @classmethod
    def from_file(cls, path):
        data = json.load(open(path, encoding="utf-8"))
        cfg = cls()
        cfg.proxy = data.get("proxy", "")
        cfg.mail = Mail()
        return cfg
""",
        encoding="utf-8",
    )
    (auth_dir / "mail_provider.py").write_text(
        """
class MailProvider:
    def __init__(self, _domain, proxy=""):
        self.proxy = proxy
        self.current_email = ""
    def mark_registration_result(self, *_args, **_kwargs):
        pass
""",
        encoding="utf-8",
    )
    (auth_dir / "auth_flow.py").write_text(
        """
class Result:
    email = "new@example.com"
    def __init__(self, auth_proxy, mail_proxy):
        self.auth_proxy = auth_proxy
        self.mail_proxy = mail_proxy
    def to_dict(self):
        return {"email": self.email, "auth_proxy": self.auth_proxy, "mail_proxy": self.mail_proxy}
class AuthFlow:
    def __init__(self, cfg):
        self.proxy = cfg.proxy
    def run_register(self, mail):
        return Result(self.proxy, mail.proxy)
""",
        encoding="utf-8",
    )
    (card_dir / "card.py").write_text(
        """
def _install_protocol_usms8_add_phone_handler(_flow):
    return None
""",
        encoding="utf-8",
    )
    monkeypatch.setattr(pipeline, "CARDW_DIR", auth_dir)
    monkeypatch.setattr(pipeline, "CARD_DIR", card_dir)
    monkeypatch.setenv("WEBUI_REG_MODE", "protocol")

    result = pipeline.register(str(cfg))

    assert result["auth_proxy"] == ""
    assert result["mail_proxy"] == ""


def test_register_marks_outlook_account_used_from_child_result(tmp_path, monkeypatch):
    _reset_db(tmp_path, monkeypatch)
    cfg = tmp_path / "reg.json"
    cfg.write_text("{}", encoding="utf-8")
    outlook_otp_config.save_accounts_text(
        "person@outlook.com----pw----client-id----refresh-token",
        enabled=True,
    )

    class FakeProc:
        def __init__(self, cmd, **kwargs):
            self.stdout = [
                "OUTLOOK_OTP_ACCOUNT_EMAIL=person@outlook.com\n",
                'LOCALAUTH_RESULT_JSON={"email":"person@outlook.com","session_token":"sess","access_token":"at"}\n',
            ]
            self.returncode = 0

        def wait(self):
            return self.returncode

        def kill(self):
            self.returncode = -9

    monkeypatch.setattr(pipeline.subprocess, "Popen", FakeProc)

    result = pipeline.register(str(cfg))

    assert result["email"] == "person@outlook.com"
    assert outlook_otp_config.load_state()["accounts"][0]["status"] == "used"


def test_register_releases_outlook_account_when_child_fails(tmp_path, monkeypatch):
    _reset_db(tmp_path, monkeypatch)
    cfg = tmp_path / "reg.json"
    cfg.write_text("{}", encoding="utf-8")
    outlook_otp_config.save_accounts_text(
        "person@outlook.com----pw----client-id----refresh-token",
        enabled=True,
    )
    outlook_otp_config.checkout_account()

    class FakeProc:
        def __init__(self, cmd, **kwargs):
            self.stdout = [
                "OUTLOOK_OTP_ACCOUNT_EMAIL=person@outlook.com\n",
                "registration failed\n",
            ]
            self.returncode = 1

        def wait(self):
            return self.returncode

        def kill(self):
            self.returncode = -9

    monkeypatch.setattr(pipeline.subprocess, "Popen", FakeProc)

    try:
        pipeline.register(str(cfg))
    except pipeline.RegistrationError as exc:
        assert "注册失败" in str(exc)
    else:
        raise AssertionError("expected RegistrationError")

    state = outlook_otp_config.load_state()
    assert state["accounts"][0]["status"] == "available"
    assert "注册失败" in state["accounts"][0]["last_error"]


def test_parent_cleanup_releases_recent_outlook_account_when_child_did_not_print_email(tmp_path, monkeypatch):
    _reset_db(tmp_path, monkeypatch)
    outlook_otp_config.save_accounts_text(
        "person@outlook.com----pw----client-id----refresh-token",
        enabled=True,
    )
    checked_out = outlook_otp_config.checkout_account()
    cutoff = float(checked_out["checked_out_at"]) - 1

    pipeline._mark_outlook_registration_result(
        "",
        success=False,
        error="注册超时",
        checked_out_after=cutoff,
    )

    state = outlook_otp_config.load_state()
    assert state["accounts"][0]["status"] == "available"
    assert state["accounts"][0]["last_error"] == "注册超时"


def test_pay_uses_current_python_by_default(tmp_path, monkeypatch):
    cfg = tmp_path / "pay.json"
    cfg.write_text(json.dumps({}), encoding="utf-8")
    captured = {}

    class FakeProc:
        def __init__(self, cmd, **kwargs):
            captured["cmd"] = cmd
            self.stdout = [
                'CARD_RESULT_JSON={"state":"succeeded","session_id":"cs_test"}\n',
            ]
            self.returncode = 0

        def wait(self):
            return self.returncode

        def kill(self):
            self.returncode = -9

    monkeypatch.setattr(pipeline.subprocess, "Popen", FakeProc)

    result = pipeline.pay(str(cfg), use_gopay=True)

    assert result["status"] == "succeeded"
    assert captured["cmd"][0] == sys.executable


def test_register_pay_chain_continues_with_access_token_only(tmp_path, monkeypatch):
    card_cfg = tmp_path / "pay.json"
    reg_cfg = tmp_path / "reg.json"
    reg_cfg.write_text("{}", encoding="utf-8")
    card_cfg.write_text(json.dumps({
        "fresh_checkout": {"auth": {"auto_register": {"config_path": str(reg_cfg)}}},
        "cpa": {"enabled": False},
    }), encoding="utf-8")
    captured = {}

    def fake_register(config_path, **kwargs):
        captured["register_config"] = config_path
        return {
            "email": "new@example.com",
            "access_token": "access-only",
            "session_token": "",
            "device_id": "dev-123",
        }

    def fake_pay(config_path, **kwargs):
        captured["pay_kwargs"] = kwargs
        return {"status": "succeeded", "raw": {"session_id": "cs_test"}}

    monkeypatch.setattr(pipeline, "register", fake_register)
    monkeypatch.setattr(pipeline, "pay", fake_pay)
    monkeypatch.setattr(pipeline, "_append_result", lambda record: None)

    result = pipeline.pipeline(str(card_cfg), use_paypal=True, pool=False, team_client=False, proxy_pool=False)

    assert result["registration"]["email"] == "new@example.com"
    assert captured["register_config"] == str(reg_cfg.resolve())
    assert captured["pay_kwargs"]["access_token"] == "access-only"
    assert captured["pay_kwargs"]["session_token"] == ""
    assert captured["pay_kwargs"]["device_id"] == "dev-123"
    assert captured["pay_kwargs"]["use_paypal"] is True


def test_pay_only_selects_latest_registered_unpaid_account(tmp_path, monkeypatch):
    db = _reset_db(tmp_path, monkeypatch)

    for row in [
        {
            "ts": "2026-05-03T01:00:00+00:00",
            "email": "paid@example.com",
            "session_token": "sess-paid",
            "access_token": "at-paid",
            "device_id": "dev-paid",
        },
        {
            "ts": "2026-05-03T02:00:00+00:00",
            "email": "retry@example.com",
            "session_token": "sess-retry",
            "access_token": "at-retry",
            "device_id": "dev-retry",
        },
        {
            "ts": "2026-05-03T03:00:00+00:00",
            "email": "no-auth@example.com",
            "session_token": "",
            "access_token": "",
            "device_id": "dev-noauth",
        },
    ]:
        db.add_registered_account(row)
    db.add_pipeline_result({
        "registration": {"status": "ok", "email": "paid@example.com"},
        "payment": {"status": "succeeded", "email": "paid@example.com"},
    })
    db.add_pipeline_result({
        "registration": {"status": "ok", "email": "retry@example.com"},
        "payment": {"status": "error", "email": "retry@example.com", "error": "OTP timeout"},
    })

    selected = pipeline._select_recent_registered_account_for_pay_only()
    assert selected is not None
    assert selected["email"] == "retry@example.com"
    assert selected["session_token"] == "sess-retry"
    assert selected["access_token"] == "at-retry"


def test_pay_only_treats_already_paid_error_as_consumed(tmp_path, monkeypatch):
    db = _reset_db(tmp_path, monkeypatch)

    db.add_registered_account({"email": "older@example.com", "session_token": "sess-older", "access_token": ""})
    db.add_registered_account({"email": "latest@example.com", "session_token": "sess-latest", "access_token": ""})
    db.add_pipeline_result({
        "registration": {"status": "ok", "email": "latest@example.com"},
        "payment": {
            "status": "error",
            "email": "latest@example.com",
            "error": '生成 fresh checkout 失败: modern [400]: {"detail":"User is already paid"}',
        },
    })

    selected = pipeline._select_recent_registered_account_for_pay_only()
    assert selected is not None
    assert selected["email"] == "older@example.com"


def test_pay_only_success_imports_cpa_with_plus_tag(tmp_path, monkeypatch):
    db = _reset_db(tmp_path, monkeypatch)
    card_config = tmp_path / "config.paypal.json"

    db.add_registered_account({
        "email": "retry@example.com",
        "session_token": "sess-retry",
        "access_token": "at-retry",
        "device_id": "dev-retry",
    })
    card_config.write_text(json.dumps({
        "fresh_checkout": {"plan": {"plan_name": "chatgptplusplan"}},
        "cpa": {
            "enabled": True,
            "base_url": "https://cpa.example.com",
            "admin_key": "adm",
            "oauth_client_id": "app_test",
            "plan_tag": "team",
        },
    }), encoding="utf-8")

    calls = []

    def fake_pay(*args, **kwargs):
        return {
            "status": "succeeded",
            "raw": {
                "session_id": "cs_test",
                "chatgpt_email": "retry@example.com",
            },
        }

    def fake_cpa(email, sid, cpa_cfg, **kwargs):
        calls.append((email, sid, cpa_cfg, kwargs))
        return "ok"

    monkeypatch.setattr(pipeline, "pay", fake_pay)
    monkeypatch.setattr(pipeline, "_cpa_import_after_team", fake_cpa)

    result = pipeline.pay_only(str(card_config), use_gopay=True)

    assert result["status"] == "succeeded"
    assert calls
    email, sid, cpa_cfg, kwargs = calls[0]
    assert email == "retry@example.com"
    assert sid == "cs_test"
    assert cpa_cfg["plan_tag"] == "plus"
    rows = get_db().iter_pipeline_results()
    assert rows[-1]["cpa_import"] == "ok"


def test_pay_only_passes_manual_login_to_pay_layer(tmp_path, monkeypatch):
    _reset_db(tmp_path, monkeypatch)
    card_config = tmp_path / "config.paypal.json"
    card_config.write_text(json.dumps({"fresh_checkout": {"auth": {"auto_register": {}}}}), encoding="utf-8")
    captured = {}

    def fake_pay(*args, **kwargs):
        captured.update(kwargs)
        return {"status": "succeeded", "raw": {"chatgpt_email": "person@example.com"}}

    monkeypatch.setattr(pipeline, "pay", fake_pay)

    result = pipeline.pay_only(
        str(card_config),
        use_paypal=True,
        manual_login_email="person@example.com",
        manual_login_password="secret-pass",
    )

    assert result["status"] == "succeeded"
    assert captured["manual_login_email"] == "person@example.com"
    assert captured["manual_login_password"] == "secret-pass"
    assert captured["allow_access_token_only_for_checkout"] is False


def test_pay_only_manual_login_overrides_reusable_inventory(tmp_path, monkeypatch):
    db = _reset_db(tmp_path, monkeypatch)
    db.add_registered_account({
        "email": "inventory@example.com",
        "session_token": "sess-inventory",
        "access_token": "at-inventory",
        "device_id": "dev-inventory",
    })
    card_config = tmp_path / "config.paypal.json"
    card_config.write_text(json.dumps({"fresh_checkout": {"auth": {"auto_register": {}}}}), encoding="utf-8")
    captured = {}

    def fake_pay(*args, **kwargs):
        captured.update(kwargs)
        return {"status": "succeeded", "raw": {"chatgpt_email": "person@example.com"}}

    monkeypatch.setattr(pipeline, "pay", fake_pay)

    result = pipeline.pay_only(
        str(card_config),
        use_paypal=True,
        manual_login_email="person@example.com",
        manual_login_password="secret-pass",
    )

    assert result["status"] == "succeeded"
    assert captured["session_token"] is None
    assert captured["access_token"] is None
    assert captured["manual_login_email"] == "person@example.com"
    assert captured["manual_login_password"] == "secret-pass"
    assert captured["allow_access_token_only_for_checkout"] is False


def test_selected_pay_only_dual_backup_logs_in_then_opens_checkout(tmp_path, monkeypatch):
    db = _reset_db(tmp_path, monkeypatch)
    db.add_registered_account({
        "email": "selected@example.com",
        "password": "secret-pass",
        "session_token": "old-session",
        "access_token": "old-access",
        "device_id": "old-device",
    })
    card_config = tmp_path / "config.paypal.json"
    card_config.write_text(json.dumps({
        "proxy": "socks5://127.0.0.1:18898",
        "fresh_checkout": {"auth": {"auto_register": {}}},
        "webshare": {"enabled": True, "api_key": "key", "gost_listen_port": 18898},
    }), encoding="utf-8")
    calls = []

    def fake_pay(config_path, **kwargs):
        calls.append(("pay", config_path, json.loads(Path(config_path).read_text()), kwargs))
        return {"status": "fresh_checkout_generated", "raw": {"url": "https://pay.openai.com/c/pay/cs_live_long"}}

    def fake_prepare_system(card_cfg, team_client=None):
        calls.append(("prepare_system", dict(card_cfg)))
        return {}

    def fake_prepare_us(card_cfg, team_client=None):
        calls.append(("prepare_us", dict(card_cfg)))
        return {
            "country_code": "US",
            "proxy_address": "203.0.113.30",
            "port": 6114,
            "username": "user",
            "password": "pass",
        }

    def fake_open(config_path, checkout_url, **kwargs):
        calls.append(("open", config_path, json.loads(Path(config_path).read_text()), checkout_url, kwargs))
        return {"status": "checkout_opened", "raw": {"url": checkout_url}}

    monkeypatch.setattr(pipeline, "pay", fake_pay)
    monkeypatch.setattr(pipeline, "_prepare_paypal_link_only_proxy", fake_prepare_system)
    monkeypatch.setattr(pipeline, "_prepare_paypal_browser_open_proxy", fake_prepare_us)
    monkeypatch.setattr(pipeline, "open_paypal_checkout_browser", fake_open)
    monkeypatch.setattr(pipeline, "_append_result", lambda _record: None)

    result = pipeline.pay_only_targets(
        str(card_config),
        ["selected@example.com"],
        use_paypal=True,
        fresh_only=True,
        open_checkout_browser=True,
    )

    assert result["ok"] == 1
    assert [item[0] for item in calls] == ["prepare_system", "pay", "prepare_us", "open"]
    assert calls[1][2]["proxy"] == ""
    assert calls[1][2]["fresh_checkout"]["proxy"] == ""
    pay_kwargs = calls[1][3]
    assert pay_kwargs["fresh_only"] is True
    assert pay_kwargs["manual_login_email"] == "selected@example.com"
    assert pay_kwargs["manual_login_password"] == "secret-pass"
    assert pay_kwargs["session_token"] is None
    assert pay_kwargs["access_token"] is None
    assert pay_kwargs["allow_access_token_only_for_checkout"] is True
    assert calls[3][2]["proxy"] == "socks5://127.0.0.1:18898"
    assert calls[3][3] == "https://pay.openai.com/c/pay/cs_live_long"


def test_selected_pay_only_marks_paid_after_chatgpt_redirect(tmp_path, monkeypatch):
    db = _reset_db(tmp_path, monkeypatch)
    db.add_registered_account({
        "email": "selected@example.com",
        "password": "secret-pass",
        "session_token": "old-session",
        "access_token": "old-access",
        "device_id": "old-device",
    })
    card_config = tmp_path / "config.paypal.json"
    card_config.write_text(json.dumps({
        "fresh_checkout": {"auth": {"auto_register": {}}},
    }), encoding="utf-8")
    appended = []

    def fake_pay(_config_path, **_kwargs):
        return {"status": "fresh_checkout_generated", "raw": {"url": "https://pay.openai.com/c/pay/cs_live_long"}}

    def fake_open(_config_path, checkout_url, **_kwargs):
        return {"status": "checkout_completed", "raw": {"url": "https://chatgpt.com/", "input_url": checkout_url}}

    monkeypatch.setattr(pipeline, "pay", fake_pay)
    monkeypatch.setattr(pipeline, "_prepare_paypal_link_only_proxy", lambda _cfg, team_client=None: {})
    monkeypatch.setattr(pipeline, "_prepare_paypal_browser_open_proxy", lambda _cfg: {})
    monkeypatch.setattr(pipeline, "open_paypal_checkout_browser", fake_open)
    monkeypatch.setattr(pipeline, "_append_result", appended.append)

    result = pipeline.pay_only_targets(
        str(card_config),
        ["selected@example.com"],
        use_paypal=True,
        fresh_only=True,
        open_checkout_browser=True,
    )

    assert result["ok"] == 1
    assert result["results"][0]["result"]["status"] == "succeeded"
    assert appended[0]["payment"]["status"] == "succeeded"
    assert appended[0]["payment"]["email"] == "selected@example.com"
    assert appended[0]["payment"]["opened_url"] == "https://chatgpt.com/"


def test_cpa_import_falls_back_to_access_token_without_refresh_token(tmp_path, monkeypatch):
    db = _reset_db(tmp_path, monkeypatch)
    db.add_registered_account({
        "email": "fallback@example.com",
        "access_token": "eyJhbGciOiJub25lIn0.eyJodHRwczovL2FwaS5vcGVuYWkuY29tL2F1dGgiOnsiY2hhdGdwdF9hY2NvdW50X2lkIjoiYWNjdF8xMjMifSwiZXhwIjoyNTM0MDk0NDAwfQ.sig",
    })
    monkeypatch.setattr(pipeline, "_find_latest_refresh_token_for_email", lambda *args, **kwargs: "")

    fake_calls = []

    class FakeResponse:
        status_code = 200
        text = ""

    class FakeSession:
        def __init__(self, *args, **kwargs):
            self.proxies = {}
            self.trust_env = False

        def post(self, url, params=None, json=None, headers=None, timeout=None):
            fake_calls.append({"url": url, "params": params, "json": json, "headers": headers, "timeout": timeout})
            return FakeResponse()

    fake_requests = types.ModuleType("curl_cffi.requests")
    fake_requests.Session = lambda impersonate=None: FakeSession()
    fake_pkg = types.ModuleType("curl_cffi")
    fake_pkg.requests = fake_requests
    monkeypatch.setitem(sys.modules, "curl_cffi", fake_pkg)
    monkeypatch.setitem(sys.modules, "curl_cffi.requests", fake_requests)

    status = pipeline._cpa_import_after_team(
        "fallback@example.com",
        "cs_test",
        {
            "enabled": True,
            "base_url": "https://cpa.example.com",
            "admin_key": "secret-admin-key",
            "oauth_client_id": "app_test_client",
            "plan_tag": "team",
            "free_plan_tag": "free",
        },
    )

    assert status == "ok"
    assert fake_calls
    body = fake_calls[0]["json"]
    assert body["email"] == "fallback@example.com"
    assert body["access_token"].startswith("eyJhbGciOiJub25lIn0.")
    assert body["refresh_token"] == ""
    assert body["account_id"] == "acct_123"


def test_exchange_rt_classification_passes_phone_login_identity(monkeypatch):
    calls = []

    fake_card = types.ModuleType("card")

    def fake_exchange(**kwargs):
        calls.append(kwargs)
        return "rt-phone"

    fake_card._exchange_refresh_token_with_session = fake_exchange
    monkeypatch.setitem(sys.modules, "card", fake_card)

    account = {
        "email": "bound@hotmail.com",
        "password": "secret-pass",
        "signup_method": "phone",
        "account_identifier_type": "phone",
        "account_identifier": "+447700900123",
        "phone_number": "+447700900123",
        "phone_activation_id": "act-123",
        "phone_country_id": "16",
        "phone_country_label": "United Kingdom",
    }

    rt, fail = pipeline._exchange_rt_with_classification(
        "bound@hotmail.com",
        "secret-pass",
        {"provider": "hotmail"},
        "socks5://127.0.0.1:1080",
        account=account,
        oauth_client_id="app_test",
    )

    assert rt == "rt-phone"
    assert fail == ""
    assert calls
    call = calls[0]
    assert call["email"] == "bound@hotmail.com"
    assert call["account_identifier_type"] == "phone"
    assert call["account_identifier"] == "+447700900123"
    assert call["phone_number"] == "+447700900123"
    assert call["phone_activation_id"] == "act-123"
    assert call["phone_country_id"] == "16"
    assert call["phone_country_label"] == "United Kingdom"
    assert call["oauth_client_id"] == "app_test"


def test_exchange_rt_classifies_phone_submit_interception_as_retryable():
    log = "      [RT] 手机号填写失败: ElementHandle.click timeout; subtree intercepts pointer events"

    assert pipeline._classify_oauth_failure(log) == "phone_submit_failed"


def test_exchange_rt_classifies_external_add_phone_skip():
    log = "      [RT] external_rt_add_phone_skipped: 外部补 RT 遇到 add-phone，跳过当前邮箱"

    assert pipeline._classify_oauth_failure(log) == "external_rt_add_phone_skipped"


def test_exchange_rt_classifies_auth_rate_limit_payload():
    payload = base64.urlsafe_b64encode(
        json.dumps({"kind": "AuthApiFailure", "errorCode": "rate_limit_exceeded"}).encode()
    ).decode().rstrip("=")
    log = f"Codex OAuth 状态链推进后仍未返回 callback code, final=https://auth.openai.com/error?payload={payload}"

    assert pipeline._classify_oauth_failure(log) == "rate_limit_exceeded"


def test_payment_timeout_keepalive_recognizes_intentional_retry_lines():
    assert pipeline._payment_timeout_keepalive_line("      [RT] auth 页面 time out，第 1 次无限重试") is True
    assert pipeline._payment_timeout_keepalive_line("      poll 请求异常，继续无限重试: timed out") is True
    assert pipeline._payment_timeout_keepalive_line("      state=processing, payment_status=processing (poll #31)") is True
    assert pipeline._payment_timeout_keepalive_line("      [RT] 未捕获到 callback URL") is False


def test_oauth_unknown_transient_failure_can_retry_without_cooldown(tmp_path, monkeypatch):
    db = _reset_db(tmp_path, monkeypatch)
    db.set_oauth_status("retry@example.com", "transient_failed", "unknown", "2026-05-12T13:09:39+00:00")

    assert pipeline._should_skip_oauth_account("retry@example.com") is False


def test_oauth_auth_retry_error_can_retry_without_cooldown(tmp_path, monkeypatch):
    db = _reset_db(tmp_path, monkeypatch)
    db.set_oauth_status("retry@example.com", "transient_failed", "auth_retry_error", datetime.now(timezone.utc).isoformat())

    assert pipeline._should_skip_oauth_account("retry@example.com") is False


def test_oauth_token_exchange_network_can_retry_without_cooldown(tmp_path, monkeypatch):
    db = _reset_db(tmp_path, monkeypatch)
    db.set_oauth_status("retry@example.com", "transient_failed", "token_exchange_network", datetime.now(timezone.utc).isoformat())

    assert pipeline._should_skip_oauth_account("retry@example.com") is False


def test_oauth_rate_limit_uses_short_twenty_second_cooldown(tmp_path, monkeypatch):
    db = _reset_db(tmp_path, monkeypatch)
    now = datetime.now(timezone.utc)

    db.set_oauth_status("retry@example.com", "transient_failed", "rate_limit_exceeded", now.isoformat())
    assert pipeline._should_skip_oauth_account("retry@example.com") is True

    db.set_oauth_status(
        "retry@example.com",
        "transient_failed",
        "rate_limit_exceeded",
        (now - timedelta(seconds=25)).isoformat(),
    )
    assert pipeline._should_skip_oauth_account("retry@example.com") is False


def test_free_register_loop_writes_successful_refresh_token_to_inventory(tmp_path, monkeypatch):
    db = _reset_db(tmp_path, monkeypatch)
    card_cfg = tmp_path / "card.json"
    cardw_cfg = tmp_path / "reg.json"
    card_cfg.write_text("{}", encoding="utf-8")
    cardw_cfg.write_text("{}", encoding="utf-8")
    registered = {
        "ts": "2026-05-12T13:00:00+00:00",
        "email": "fresh@example.com",
        "password": "fresh-pass",
        "session_token": "sess",
        "access_token": "at",
        "device_id": "dev",
    }

    def fake_register(_config_path):
        # Match the real register() side effect: the account enters inventory before RT exchange.
        db.add_registered_account(dict(registered))
        return dict(registered)

    sleeps = []

    def fake_exchange(*_args, **_kwargs):
        # The post-registration RT pass must see the already-persisted ChatGPT account.
        assert db.find_latest_registered_account("fresh@example.com") is not None
        assert sleeps == [2]
        return "rt-fresh", ""

    monkeypatch.setattr(pipeline, "_read_card_cfg", lambda _path: {"cpa": {"enabled": False}, "mail": {}, "proxy": ""})
    monkeypatch.setattr(pipeline, "_load_cardw_path_from_card_cfg", lambda *_args, **_kwargs: str(cardw_cfg))
    monkeypatch.setattr(pipeline, "_ensure_gost_alive", lambda _cfg: None)
    monkeypatch.setattr(pipeline, "_build_domain_pool_from_cardw", lambda _path: None)
    monkeypatch.setattr(pipeline, "register", fake_register)
    monkeypatch.setattr(pipeline, "_exchange_rt_with_classification", fake_exchange)
    monkeypatch.setattr(pipeline.time, "sleep", lambda seconds: sleeps.append(seconds))

    pipeline.free_register_loop(str(card_cfg), count=1)

    account = db.find_latest_registered_account("fresh@example.com")
    assert account["refresh_token"] == "rt-fresh"
    assert sleeps == [2, 5]


def test_free_register_loop_keeps_registration_refresh_token_without_retry(tmp_path, monkeypatch):
    db = _reset_db(tmp_path, monkeypatch)
    card_cfg = tmp_path / "card.json"
    cardw_cfg = tmp_path / "reg.json"
    card_cfg.write_text("{}", encoding="utf-8")
    cardw_cfg.write_text("{}", encoding="utf-8")
    registered = {
        "ts": "2026-05-12T13:00:00+00:00",
        "email": "fresh@example.com",
        "password": "fresh-pass",
        "session_token": "sess",
        "access_token": "at",
        "device_id": "dev",
        "refresh_token": "rt-from-registration",
    }

    def fake_register(_config_path):
        # Protocol registration can already return a Codex RT; free mode should
        # not spend another email/SMS OTP trying to fetch the same credential.
        db.add_registered_account(dict(registered))
        return dict(registered)

    def fail_if_retried(*_args, **_kwargs):
        raise AssertionError("free_register_loop should reuse registration refresh_token")

    monkeypatch.setattr(pipeline, "_read_card_cfg", lambda _path: {"cpa": {"enabled": False}, "mail": {}, "proxy": ""})
    monkeypatch.setattr(pipeline, "_load_cardw_path_from_card_cfg", lambda *_args, **_kwargs: str(cardw_cfg))
    monkeypatch.setattr(pipeline, "_ensure_gost_alive", lambda _cfg: None)
    monkeypatch.setattr(pipeline, "_build_domain_pool_from_cardw", lambda _path: None)
    monkeypatch.setattr(pipeline, "register", fake_register)
    monkeypatch.setattr(pipeline, "_exchange_rt_with_classification", fail_if_retried)
    monkeypatch.setattr(pipeline.time, "sleep", lambda _seconds: None)

    pipeline.free_register_loop(str(card_cfg), count=1)

    account = db.find_latest_registered_account("fresh@example.com")
    assert account["refresh_token"] == "rt-from-registration"
    assert db.load_oauth_status_map()["fresh@example.com"]["status"] == "succeeded"


def test_free_register_loop_stops_when_usms8_prefixes_exhausted(tmp_path, monkeypatch):
    db = _reset_db(tmp_path, monkeypatch)
    card_cfg = tmp_path / "card.json"
    cardw_cfg = tmp_path / "reg.json"
    card_cfg.write_text("{}", encoding="utf-8")
    cardw_cfg.write_text("{}", encoding="utf-8")
    register_calls = []

    def fake_register(_config_path):
        idx = len(register_calls) + 1
        account = {
            "email": f"fresh{idx}@example.com",
            "password": "fresh-pass",
            "session_token": "sess",
            "device_id": f"dev-{idx}",
        }
        register_calls.append(account["email"])
        db.add_registered_account(dict(account))
        return dict(account)

    monkeypatch.setattr(pipeline, "_read_card_cfg", lambda _path: {"cpa": {"enabled": False}, "mail": {}, "proxy": ""})
    monkeypatch.setattr(pipeline, "_load_cardw_path_from_card_cfg", lambda *_args, **_kwargs: str(cardw_cfg))
    monkeypatch.setattr(pipeline, "_ensure_gost_alive", lambda _cfg: None)
    monkeypatch.setattr(pipeline, "_build_domain_pool_from_cardw", lambda _path: None)
    monkeypatch.setattr(pipeline, "register", fake_register)
    monkeypatch.setattr(pipeline, "_exchange_rt_with_classification", lambda *_args, **_kwargs: ("", "usms8_prefix_exhausted"))
    monkeypatch.setattr(pipeline.time, "sleep", lambda _seconds: None)

    pipeline.free_register_loop(str(card_cfg), count=3)

    assert register_calls == ["fresh1@example.com"]
    assert db.load_oauth_status_map()["fresh1@example.com"]["fail_reason"] == "usms8_prefix_exhausted"


def test_free_register_loop_stops_when_manual_phone_pool_exhausted(tmp_path, monkeypatch):
    db = _reset_db(tmp_path, monkeypatch)
    card_cfg = tmp_path / "card.json"
    cardw_cfg = tmp_path / "reg.json"
    card_cfg.write_text("{}", encoding="utf-8")
    cardw_cfg.write_text("{}", encoding="utf-8")
    register_calls = []

    def fake_register(_config_path):
        idx = len(register_calls) + 1
        account = {
            "email": f"fresh{idx}@example.com",
            "password": "fresh-pass",
            "session_token": "sess",
            "device_id": f"dev-{idx}",
        }
        register_calls.append(account["email"])
        db.add_registered_account(dict(account))
        return dict(account)

    monkeypatch.setattr(pipeline, "_read_card_cfg", lambda _path: {"cpa": {"enabled": False}, "mail": {}, "proxy": ""})
    monkeypatch.setattr(pipeline, "_load_cardw_path_from_card_cfg", lambda *_args, **_kwargs: str(cardw_cfg))
    monkeypatch.setattr(pipeline, "_ensure_gost_alive", lambda _cfg: None)
    monkeypatch.setattr(pipeline, "_build_domain_pool_from_cardw", lambda _path: None)
    monkeypatch.setattr(pipeline, "register", fake_register)
    monkeypatch.setattr(pipeline, "_exchange_rt_with_classification", lambda *_args, **_kwargs: ("", "manual_phone_otp_exhausted"))
    monkeypatch.setattr(pipeline.time, "sleep", lambda _seconds: None)

    pipeline.free_register_loop(str(card_cfg), count=3)

    assert register_calls == ["fresh1@example.com"]
    assert db.load_oauth_status_map()["fresh1@example.com"]["fail_reason"] == "manual_phone_otp_exhausted"


def test_free_register_loop_stops_when_registration_child_exhausts_usms8_prefixes(tmp_path, monkeypatch):
    _reset_db(tmp_path, monkeypatch)
    card_cfg = tmp_path / "card.json"
    cardw_cfg = tmp_path / "reg.json"
    card_cfg.write_text("{}", encoding="utf-8")
    cardw_cfg.write_text("{}", encoding="utf-8")
    register_calls = []

    def fake_register(_config_path):
        register_calls.append(len(register_calls) + 1)
        raise pipeline.RegistrationError("注册失败: usms8_prefix_exhausted")

    monkeypatch.setattr(pipeline, "_read_card_cfg", lambda _path: {"cpa": {"enabled": False}, "mail": {}, "proxy": ""})
    monkeypatch.setattr(pipeline, "_load_cardw_path_from_card_cfg", lambda *_args, **_kwargs: str(cardw_cfg))
    monkeypatch.setattr(pipeline, "_ensure_gost_alive", lambda _cfg: None)
    monkeypatch.setattr(pipeline, "_build_domain_pool_from_cardw", lambda _path: None)
    monkeypatch.setattr(pipeline, "register", fake_register)
    monkeypatch.setattr(pipeline.time, "sleep", lambda _seconds: None)

    with pytest.raises(pipeline.FatalTaskStop):
        pipeline.free_register_loop(str(card_cfg), count=3)

    assert register_calls == [1]


def test_free_register_loop_retries_next_icloud_email_when_rt_says_registered(tmp_path, monkeypatch):
    db = _reset_db(tmp_path, monkeypatch)
    card_cfg = tmp_path / "card.json"
    cardw_cfg = tmp_path / "reg.json"
    card_cfg.write_text("{}", encoding="utf-8")
    cardw_cfg.write_text("{}", encoding="utf-8")
    registered = {
        "ts": "2026-05-12T13:00:00+00:00",
        "email": "taken@icloud.com",
        "bound_email": "taken@icloud.com",
        "password": "phone-pass",
        "session_token": "sess",
        "access_token": "at",
        "device_id": "dev",
        "signup_method": "phone",
        "account_identifier_type": "phone",
        "account_identifier": "+447700900123",
        "phone_number": "+447700900123",
    }
    exchanged = []
    marked = []

    def fake_register(_config_path):
        db.add_registered_account(dict(registered))
        return dict(registered)

    def fake_exchange(email, *_args, **_kwargs):
        exchanged.append(email)
        if email == "taken@icloud.com":
            return "", "icloud_email_registered"
        return "rt-new", ""

    monkeypatch.setenv("WEBUI_EMAIL_OTP_SOURCE", "icloud")
    monkeypatch.setattr(pipeline, "_read_card_cfg", lambda _path: {"cpa": {"enabled": False}, "mail": {}, "proxy": ""})
    monkeypatch.setattr(pipeline, "_load_cardw_path_from_card_cfg", lambda *_args, **_kwargs: str(cardw_cfg))
    monkeypatch.setattr(pipeline, "_ensure_gost_alive", lambda _cfg: None)
    monkeypatch.setattr(pipeline, "_build_domain_pool_from_cardw", lambda _path: None)
    monkeypatch.setattr(pipeline, "register", fake_register)
    monkeypatch.setattr(pipeline, "_exchange_rt_with_classification", fake_exchange)
    monkeypatch.setattr(pipeline, "_mark_icloud_registered_email_for_rt", lambda email: marked.append(email) or True)
    monkeypatch.setattr(pipeline, "_checkout_next_icloud_email_for_rt", lambda: "next@icloud.com")
    monkeypatch.setattr(pipeline.time, "sleep", lambda _seconds: None)

    pipeline.free_register_loop(str(card_cfg), count=1)

    assert exchanged == ["taken@icloud.com", "next@icloud.com"]
    assert marked == ["taken@icloud.com"]
    account = db.find_latest_registered_account_by_identifier("+447700900123", "phone")
    assert account["email"] == "next@icloud.com"
    assert account["bound_email"] == "next@icloud.com"
    assert account["refresh_token"] == "rt-new"


def test_rt_only_retries_next_icloud_email_when_bound_email_is_registered(tmp_path, monkeypatch):
    db = _reset_db(tmp_path, monkeypatch)
    card_cfg = tmp_path / "card.json"
    card_cfg.write_text(json.dumps({"proxy": {}}), encoding="utf-8")
    reg_dir = tmp_path / "CTF-reg"
    reg_dir.mkdir()
    (reg_dir / "config.paypal-proxy.json").write_text(
        json.dumps({"mail": {"provider": "icloud"}}),
        encoding="utf-8",
    )
    db.add_registered_account({
        "email": "taken@icloud.com",
        "bound_email": "taken@icloud.com",
        "password": "phone-pass",
        "signup_method": "phone",
        "account_identifier_type": "phone",
        "account_identifier": "+447700900123",
        "phone_number": "+447700900123",
    })
    exchanged = []
    marked = []
    fake_card = types.ModuleType("card")

    def fake_exchange(**kwargs):
        exchanged.append(kwargs["email"])
        if kwargs["email"] == "taken@icloud.com":
            print("      [RT] 绑定邮箱已注册，准备换 iCloud 邮箱")
            return ""
        return "rt-new"

    fake_card._exchange_refresh_token_with_session = fake_exchange
    fake_card._build_proxy_url_from_cfg = lambda _cfg: ""
    fake_card._codex_oauth_client_id_from_config = lambda _cfg: "app_test"

    monkeypatch.setitem(sys.modules, "card", fake_card)
    monkeypatch.setenv("WEBUI_EMAIL_OTP_SOURCE", "icloud")
    monkeypatch.setattr(pipeline, "ROOT", tmp_path)
    monkeypatch.setattr(pipeline, "_mark_icloud_registered_email_for_rt", lambda email: marked.append(email) or True)
    monkeypatch.setattr(pipeline, "_checkout_next_icloud_email_for_rt", lambda: "next@icloud.com")
    monkeypatch.setattr(pipeline.time, "sleep", lambda _seconds: None)

    result = pipeline.rt_only_for_email(str(card_cfg), "+447700900123")

    assert result["status"] == "succeeded"
    assert exchanged == ["taken@icloud.com", "next@icloud.com"]
    assert marked == ["taken@icloud.com"]
    account = db.find_latest_registered_account_by_identifier("+447700900123", "phone")
    assert account["email"] == "next@icloud.com"
    assert account["bound_email"] == "next@icloud.com"
    assert account["refresh_token"] == "rt-new"


def test_rt_only_email_only_uses_bound_email_without_phone_identity(tmp_path, monkeypatch):
    db = _reset_db(tmp_path, monkeypatch)
    card_cfg = tmp_path / "card.json"
    card_cfg.write_text(json.dumps({"proxy": {}}), encoding="utf-8")
    reg_dir = tmp_path / "CTF-reg"
    reg_dir.mkdir()
    (reg_dir / "config.paypal-proxy.json").write_text(
        json.dumps({"mail": {"provider": "icloud"}}),
        encoding="utf-8",
    )
    db.add_registered_account({
        "email": "bound@icloud.com",
        "bound_email": "bound@icloud.com",
        "password": "phone-pass",
        "signup_method": "phone",
        "account_identifier_type": "phone",
        "account_identifier": "+447700900123",
        "phone_number": "+447700900123",
        "phone_activation_id": "act-1",
    })
    captured = {}
    fake_card = types.ModuleType("card")
    fake_card._build_proxy_url_from_cfg = lambda _cfg: ""
    fake_card._codex_oauth_client_id_from_config = lambda _cfg: "app_test"

    def fake_exchange(email, password, mail_cfg, proxy_url, *, account=None, oauth_client_id=""):
        captured["email"] = email
        captured["password"] = password
        captured["mail_cfg"] = mail_cfg
        captured["proxy_url"] = proxy_url
        captured["account"] = dict(account or {})
        captured["oauth_client_id"] = oauth_client_id
        return "rt-email-only", ""

    monkeypatch.setitem(sys.modules, "card", fake_card)
    monkeypatch.setattr(pipeline, "ROOT", tmp_path)
    monkeypatch.setattr(pipeline, "_exchange_rt_with_classification", fake_exchange)

    result = pipeline.rt_only_for_email(str(card_cfg), "+447700900123", email_only=True)

    assert result["status"] == "succeeded"
    assert captured["email"] == "bound@icloud.com"
    assert captured["password"] == "phone-pass"
    assert captured["account"]["signup_method"] == "email"
    assert captured["account"]["account_identifier_type"] == "email"
    assert captured["account"]["account_identifier"] == "bound@icloud.com"
    assert captured["account"]["phone_number"] == ""
    assert captured["account"]["phone_activation_id"] == ""
    account = db.find_latest_registered_account_by_identifier("+447700900123", "phone")
    assert account["refresh_token"] == "rt-email-only"


def test_access_token_only_login_updates_selected_account(tmp_path, monkeypatch):
    db = _reset_db(tmp_path, monkeypatch)
    card_cfg = tmp_path / "card.json"
    reg_cfg = tmp_path / "CTF-reg" / "config.paypal-proxy.json"
    reg_cfg.parent.mkdir()
    reg_cfg.write_text(json.dumps({"mail": {"provider": "icloud"}}), encoding="utf-8")
    card_cfg.write_text(json.dumps({
        "_loaded_from": str(card_cfg),
        "fresh_checkout": {
            "auth": {
                "auto_register": {
                    "config_path": str(reg_cfg),
                    "prefer_existing_bundle_auth": True,
                }
            }
        },
    }), encoding="utf-8")
    db.add_registered_account({
        "email": "selected@example.com",
        "password": "secret-pass",
        "access_token": "",
        "session_token": "old-session",
        "refresh_token": "rt-keep",
    })
    captured = {}
    fake_card = types.ModuleType("card")

    def fake_provision(cfg, fresh_cfg):
        auto_cfg = fresh_cfg["auth"]["auto_register"]
        captured["fresh_proxy"] = fresh_cfg.get("proxy")
        captured["login_email"] = auto_cfg["login_email"]
        captured["login_password"] = auto_cfg["login_password"]
        captured["prefer_existing_account_login"] = auto_cfg["prefer_existing_account_login"]
        captured["prefer_existing_bundle_auth"] = auto_cfg["prefer_existing_bundle_auth"]
        captured["reuse_existing_auth"] = auto_cfg["reuse_existing_auth"]
        captured["allow_access_token_only"] = auto_cfg["allow_access_token_only"]
        captured["use_ctf_proxy"] = auto_cfg["use_ctf_proxy"]
        return {
            "email": "selected@example.com",
            "access_token": "access-new",
            "session_token": "session-new",
            "device_id": "device-new",
            "cookie_header": "oai-did=device-new",
        }

    fake_card._provision_openai_auth_via_local_bundle = fake_provision
    monkeypatch.setitem(sys.modules, "card", fake_card)
    monkeypatch.setattr(pipeline, "ROOT", tmp_path)

    result = pipeline.access_token_only_for_email(str(card_cfg), "selected@example.com")

    assert result["status"] == "succeeded"
    assert result["access_token_len"] == len("access-new")
    assert captured == {
        "fresh_proxy": "",
        "login_email": "selected@example.com",
        "login_password": "secret-pass",
        "prefer_existing_account_login": True,
        "prefer_existing_bundle_auth": False,
        "reuse_existing_auth": False,
        "allow_access_token_only": True,
        "use_ctf_proxy": False,
    }
    account = db.find_latest_registered_account("selected@example.com")
    assert account["access_token"] == "access-new"
    assert account["session_token"] == "session-new"
    assert account["device_id"] == "device-new"
    assert account["cookie_header"] == "oai-did=device-new"
    assert account["refresh_token"] == "rt-keep"


def test_free_register_loop_stops_when_icloud_pool_is_exhausted(tmp_path, monkeypatch):
    db = _reset_db(tmp_path, monkeypatch)
    card_cfg = tmp_path / "card.json"
    cardw_cfg = tmp_path / "reg.json"
    card_cfg.write_text("{}", encoding="utf-8")
    cardw_cfg.write_text("{}", encoding="utf-8")
    registered = {
        "email": "taken@icloud.com",
        "bound_email": "taken@icloud.com",
        "password": "phone-pass",
        "signup_method": "phone",
        "account_identifier_type": "phone",
        "account_identifier": "+447700900123",
        "phone_number": "+447700900123",
    }

    def fake_register(_config_path):
        db.add_registered_account(dict(registered))
        return dict(registered)

    monkeypatch.setenv("WEBUI_EMAIL_OTP_SOURCE", "icloud")
    monkeypatch.setattr(pipeline, "_read_card_cfg", lambda _path: {"cpa": {"enabled": False}, "mail": {}, "proxy": ""})
    monkeypatch.setattr(pipeline, "_load_cardw_path_from_card_cfg", lambda *_args, **_kwargs: str(cardw_cfg))
    monkeypatch.setattr(pipeline, "_ensure_gost_alive", lambda _cfg: None)
    monkeypatch.setattr(pipeline, "_build_domain_pool_from_cardw", lambda _path: None)
    monkeypatch.setattr(pipeline, "register", fake_register)
    monkeypatch.setattr(pipeline, "_exchange_rt_with_classification", lambda *_args, **_kwargs: ("", "icloud_email_registered"))
    monkeypatch.setattr(pipeline, "_mark_icloud_registered_email_for_rt", lambda _email: True)
    monkeypatch.setattr(pipeline, "_checkout_next_icloud_email_for_rt", lambda: (_ for _ in ()).throw(RuntimeError("iCloud 邮箱池 accounts全新邮箱.txt 已耗尽")))
    monkeypatch.setattr(pipeline.time, "sleep", lambda _seconds: None)

    with pytest.raises(RuntimeError, match="iCloud 邮箱池"):
        pipeline.free_register_loop(str(card_cfg), count=1)


def test_cpa_import_phone_account_uses_bound_email_and_phone_metadata(tmp_path, monkeypatch):
    db = _reset_db(tmp_path, monkeypatch)
    db.add_registered_account({
        "email": "bound@hotmail.com",
        "access_token": "eyJhbGciOiJub25lIn0.eyJodHRwczovL2FwaS5vcGVuYWkuY29tL2F1dGgiOnsiY2hhdGdwdF9hY2NvdW50X2lkIjoiYWNjdF9waG9uZSJ9LCJleHAiOjI1MzQwOTQ0MDB9.sig",
        "signup_method": "phone",
        "account_identifier_type": "phone",
        "account_identifier": "+447700900123",
        "phone_number": "+447700900123",
        "phone_activation_id": "act-123",
        "phone_country_id": 16,
        "phone_country_label": "United Kingdom",
    })
    monkeypatch.setattr(pipeline, "_find_latest_refresh_token_for_account", lambda *args, **kwargs: "")

    fake_calls = []

    class FakeResponse:
        status_code = 200
        text = ""

    class FakeSession:
        def __init__(self, *args, **kwargs):
            self.proxies = {}
            self.trust_env = False

        def post(self, url, params=None, json=None, headers=None, timeout=None):
            fake_calls.append({"url": url, "params": params, "json": json, "headers": headers, "timeout": timeout})
            return FakeResponse()

    fake_requests = types.ModuleType("curl_cffi.requests")
    fake_requests.Session = lambda impersonate=None: FakeSession()
    fake_pkg = types.ModuleType("curl_cffi")
    fake_pkg.requests = fake_requests
    monkeypatch.setitem(sys.modules, "curl_cffi", fake_pkg)
    monkeypatch.setitem(sys.modules, "curl_cffi.requests", fake_requests)

    account = db.find_latest_registered_account_by_identifier("+447700900123", "phone")
    status = pipeline._cpa_import_after_team(
        "bound@hotmail.com",
        "cs_test",
        {
            "enabled": True,
            "base_url": "https://cpa.example.com",
            "admin_key": "secret-admin-key",
            "oauth_client_id": "app_test_client",
            "plan_tag": "team",
        },
        account=account,
    )

    assert status == "ok"
    assert fake_calls
    upload = fake_calls[0]
    body = upload["json"]
    assert body["email"] == "bound@hotmail.com"
    assert body["account_identifier_type"] == "phone"
    assert body["account_identifier"] == "+447700900123"
    assert body["phone_number"] == "+447700900123"
    assert body["phone_activation_id"] == "act-123"
    assert "phone-447700900123" in upload["params"]["name"]
