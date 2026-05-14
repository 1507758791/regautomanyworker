import json
import sys
import types
from datetime import datetime, timezone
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

    monkeypatch.setattr(pipeline, "_read_card_cfg", lambda _path: {"cpa": {"enabled": False}, "mail": {}, "proxy": ""})
    monkeypatch.setattr(pipeline, "_load_cardw_path_from_card_cfg", lambda *_args, **_kwargs: str(cardw_cfg))
    monkeypatch.setattr(pipeline, "_ensure_gost_alive", lambda _cfg: None)
    monkeypatch.setattr(pipeline, "_build_domain_pool_from_cardw", lambda _path: None)
    monkeypatch.setattr(pipeline, "register", fake_register)
    monkeypatch.setattr(pipeline, "_exchange_rt_with_classification", lambda *_args, **_kwargs: ("rt-fresh", ""))
    monkeypatch.setattr(pipeline.time, "sleep", lambda _seconds: None)

    pipeline.free_register_loop(str(card_cfg), count=1)

    account = db.find_latest_registered_account("fresh@example.com")
    assert account["refresh_token"] == "rt-fresh"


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
