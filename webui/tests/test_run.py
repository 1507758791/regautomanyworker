"""Run controller tests — mock subprocess so we don't actually spawn pipeline."""
import json
import queue
import sys
import threading
import time
from pathlib import Path
import pytest


def _login(client):
    client.post("/api/setup", json={"username": "admin", "password": "hunter2hunter2"})
    client.post("/api/login", json={"username": "admin", "password": "hunter2hunter2"})


def test_run_status_idle(client):
    _login(client)
    r = client.get("/api/run/status")
    assert r.status_code == 200
    body = r.json()
    assert body["running"] is False


def test_run_preview_single(client):
    _login(client)
    r = client.post("/api/run/preview", json={"mode": "single"})
    assert r.status_code == 200
    body = r.json()
    assert "pipeline.py" in body["cmd_str"]
    assert "--paypal-link-only" in body["cmd"]
    assert "--paypal-open-link" in body["cmd"]
    assert "--paypal" not in body["cmd"]


def test_run_preview_paypal_only_keeps_paypal_payment_flow(client):
    _login(client)
    r = client.post("/api/run/preview", json={
        "mode": "single",
        "payment_method": "paypal",
        "paypal": True,
        "paypal_link_only": True,
        "paypal_open_link": True,
    })
    assert r.status_code == 200
    body = r.json()
    assert "--paypal" in body["cmd"]
    assert "--paypal-link-only" not in body["cmd"]
    assert "--paypal-open-link" not in body["cmd"]


def test_run_preview_selected_pay_only_uses_dual_backup_link_flow(client):
    _login(client)
    r = client.post("/api/run/preview", json={
        "mode": "single",
        "payment_method": "both",
        "paypal": True,
        "pay_only": True,
        "target_emails": ["selected@example.com"],
    })
    assert r.status_code == 200
    body = r.json()
    assert "--paypal-link-only" in body["cmd"]
    assert "--paypal-open-link" in body["cmd"]
    assert "--pay-only" in body["cmd"]
    assert "--target-emails" in body["cmd"]
    assert "selected@example.com" in body["cmd"]
    assert "--paypal" not in body["cmd"]


def test_run_preview_selected_access_token_only_uses_dedicated_flags(client):
    _login(client)
    r = client.post("/api/run/preview", json={
        "mode": "single",
        "payment_method": "both",
        "paypal": True,
        "access_token_only": True,
        "target_emails": ["selected@example.com"],
    })

    assert r.status_code == 200
    body = r.json()
    assert "--access-token-only" in body["cmd"]
    assert "--target-emails" in body["cmd"]
    assert "selected@example.com" in body["cmd"]
    assert "--paypal" not in body["cmd"]
    assert "--rt-only" not in body["cmd"]
    assert "--pay-only" not in body["cmd"]


def test_run_preview_access_token_only_overrides_stale_payment_flags(client):
    _login(client)
    r = client.post("/api/run/preview", json={
        "mode": "single",
        "payment_method": "both",
        "paypal": True,
        "gopay": True,
        "pay_only": True,
        "rt_only": True,
        "register_only": True,
        "access_token_only": True,
        "external_rt_only": True,
        "external_rt_emails": "stale@icloud.com",
        "target_emails": ["selected@example.com"],
    })

    assert r.status_code == 200
    body = r.json()
    assert "--access-token-only" in body["cmd"]
    assert "--target-emails" in body["cmd"]
    assert "selected@example.com" in body["cmd"]
    assert "--paypal" not in body["cmd"]
    assert "--gopay" not in body["cmd"]
    assert "--pay-only" not in body["cmd"]
    assert "--rt-only" not in body["cmd"]
    assert "--register-only" not in body["cmd"]
    assert "--external-rt-only" not in body["cmd"]


def test_run_preview_access_token_only_requires_targets(client):
    _login(client)
    r = client.post("/api/run/preview", json={
        "mode": "single",
        "payment_method": "both",
        "paypal": True,
        "access_token_only": True,
        "target_emails": [],
    })

    assert r.status_code == 400
    assert "accessToken" in r.json()["detail"]


def test_normalize_dual_backup_selected_rt_only_forces_email_only():
    import webui.backend.runner as runner_mod

    payload = runner_mod.normalize_start_payload({
        "mode": "single",
        "payment_method": "both",
        "paypal": False,
        "gopay": False,
        "rt_only": True,
        "target_emails": ["old@example.com"],
        "register_mode": "browser",
        "signup_method": "email",
        "manual_phone_otp_text": "3522567485|http://sms.example/a",
        "manual_login_email": "stale@example.com",
        "manual_login_password": "stale-password",
    })

    assert payload["rt_email_only"] is True
    assert payload["rt_only"] is True
    assert payload["register_mode"] == "browser"
    assert payload["signup_method"] == "email"
    assert payload["manual_phone_otp_text"] == ""
    assert payload["manual_login_email"] == ""
    assert payload["manual_login_password"] == ""


def test_normalize_access_token_only_overrides_stale_flags():
    import webui.backend.runner as runner_mod

    payload = runner_mod.normalize_start_payload({
        "mode": "single",
        "payment_method": "both",
        "paypal": True,
        "gopay": True,
        "pay_only": True,
        "rt_only": True,
        "register_only": True,
        "access_token_only": True,
        "external_rt_only": True,
        "external_rt_emails": "stale@icloud.com",
        "target_emails": ["selected@example.com"],
        "manual_phone_otp_text": "3522567485|http://sms.example/a",
        "manual_login_email": "stale@example.com",
        "manual_login_password": "stale-pass",
    })

    assert payload["access_token_only"] is True
    assert payload["paypal"] is False
    assert payload["gopay"] is False
    assert payload["pay_only"] is False
    assert payload["rt_only"] is False
    assert payload["register_only"] is False
    assert payload["external_rt_only"] is False
    assert payload["external_rt_emails"] == []
    assert payload["manual_phone_otp_text"] == ""
    assert payload["manual_login_email"] == ""
    assert payload["manual_login_password"] == ""


def test_run_start_exports_paypal_checkout_pools_for_dual_backup_start(client, monkeypatch):
    _login(client)
    import webui.backend.runner as runner_mod
    import webui.backend.routes.run as run_route

    captured = {}

    class FakeProc:
        def __init__(self):
            self.pid = 24680
            self.stdout = None
            self.returncode = None

        def poll(self):
            return None

        def terminate(self):
            self.returncode = 0

        def wait(self, timeout=None):
            self.returncode = 0

        def kill(self):
            self.returncode = -9

    def fake_popen(cmd, **kwargs):
        captured["cmd"] = cmd
        captured["env"] = kwargs.get("env") or {}
        return FakeProc()

    monkeypatch.setattr(runner_mod, "_drain", lambda proc: None)
    monkeypatch.setattr(runner_mod.subprocess, "Popen", fake_popen)
    monkeypatch.setattr(run_route, "build_config_health", lambda _req: {"ok": True, "blocking": [], "checks": []})
    runner_mod._proc = None

    r = client.post("/api/run/start", json={
        "mode": "single",
        "payment_method": "both",
        "paypal": True,
        "paypal_link_only": True,
        "paypal_open_link": True,
        "paypal_checkout_sms_text": " +19432874284----https://sms.example/code ",
        "paypal_checkout_card_pool_text": " NUMBER : 4418382436842835\nCVV/CVC : 447 ",
        "paypal_checkout_card_use_limit": 3,
    })

    assert r.status_code == 200
    assert captured["env"]["PAYPAL_CHECKOUT_SMS_TEXT"] == "+19432874284----https://sms.example/code"
    assert captured["env"]["PAYPAL_CHECKOUT_CARD_POOL_TEXT"] == "NUMBER : 4418382436842835\nCVV/CVC : 447"
    assert captured["env"]["PAYPAL_CHECKOUT_CARD_USE_LIMIT"] == "3"

    runner_mod._proc = None


def test_run_start_does_not_export_paypal_checkout_pools_outside_dual_backup(client, monkeypatch):
    _login(client)
    import webui.backend.runner as runner_mod
    import webui.backend.routes.run as run_route

    captured = {}

    class FakeProc:
        def __init__(self):
            self.pid = 24682
            self.stdout = None
            self.returncode = None

        def poll(self):
            return None

        def terminate(self):
            self.returncode = 0

        def wait(self, timeout=None):
            self.returncode = 0

        def kill(self):
            self.returncode = -9

    def fake_popen(cmd, **kwargs):
        captured["cmd"] = cmd
        captured["env"] = kwargs.get("env") or {}
        return FakeProc()

    monkeypatch.setattr(runner_mod, "_drain", lambda proc: None)
    monkeypatch.setattr(runner_mod.subprocess, "Popen", fake_popen)
    monkeypatch.setattr(run_route, "build_config_health", lambda _req: {"ok": True, "blocking": [], "checks": []})
    runner_mod._proc = None

    r = client.post("/api/run/start", json={
        "mode": "single",
        "payment_method": "paypal",
        "paypal": True,
        "paypal_link_only": True,
        "paypal_open_link": True,
        "paypal_checkout_sms_text": " +19432874284----https://sms.example/code ",
        "paypal_checkout_card_pool_text": " NUMBER : 4418382436842835\nCVV/CVC : 447 ",
        "paypal_checkout_card_use_limit": 3,
    })

    assert r.status_code == 200
    assert "PAYPAL_CHECKOUT_SMS_TEXT" not in captured["env"]
    assert "PAYPAL_CHECKOUT_CARD_POOL_TEXT" not in captured["env"]
    assert "PAYPAL_CHECKOUT_CARD_USE_LIMIT" not in captured["env"]

    runner_mod._proc = None


def test_run_start_exports_paypal_checkout_pools_only_for_selected_dual_backup_pay_only(client, monkeypatch):
    _login(client)
    import webui.backend.runner as runner_mod
    import webui.backend.routes.run as run_route

    captured = {}

    class FakeProc:
        def __init__(self):
            self.pid = 24681
            self.stdout = None
            self.returncode = None

        def poll(self):
            return None

        def terminate(self):
            self.returncode = 0

        def wait(self, timeout=None):
            self.returncode = 0

        def kill(self):
            self.returncode = -9

    def fake_popen(cmd, **kwargs):
        captured["cmd"] = cmd
        captured["env"] = kwargs.get("env") or {}
        return FakeProc()

    monkeypatch.setattr(runner_mod, "_drain", lambda proc: None)
    monkeypatch.setattr(runner_mod.subprocess, "Popen", fake_popen)
    monkeypatch.setattr(run_route, "build_config_health", lambda _req: {"ok": True, "blocking": [], "checks": []})
    runner_mod._proc = None

    r = client.post("/api/run/start", json={
        "mode": "single",
        "payment_method": "both",
        "paypal": True,
        "paypal_link_only": True,
        "paypal_open_link": True,
        "pay_only": True,
        "target_emails": ["selected@example.com"],
        "paypal_checkout_sms_text": " +19432874284----https://sms.example/code ",
        "paypal_checkout_card_pool_text": " NUMBER : 4418382436842835\nCVV/CVC : 447 ",
        "paypal_checkout_card_use_limit": 4,
    })

    assert r.status_code == 200
    assert captured["env"]["PAYPAL_CHECKOUT_SMS_TEXT"] == "+19432874284----https://sms.example/code"
    assert captured["env"]["PAYPAL_CHECKOUT_CARD_POOL_TEXT"] == "NUMBER : 4418382436842835\nCVV/CVC : 447"
    assert captured["env"]["PAYPAL_CHECKOUT_CARD_USE_LIMIT"] == "4"

    runner_mod._proc = None


def test_build_cmd_skips_xvfb_on_macos(monkeypatch):
    import webui.backend.runner as runner_mod

    monkeypatch.setattr(runner_mod.platform, "system", lambda: "Darwin")
    monkeypatch.setattr(runner_mod.s, "ROOT", runner_mod.s.ROOT.parent)

    cmd = runner_mod.build_cmd(
        mode="single",
        paypal=True,
        batch=0,
        workers=3,
        self_dealer=0,
        register_only=False,
        pay_only=False,
    )

    assert cmd[:3] == [sys.executable, "-u", "pipeline.py"]
    assert "xvfb-run" not in cmd


def test_build_cmd_prefers_project_venv_python_on_macos(tmp_path, monkeypatch):
    import webui.backend.runner as runner_mod

    venv_python = tmp_path / ".venv" / "bin" / "python"
    venv_python.parent.mkdir(parents=True)
    venv_python.write_text("#!/bin/sh\n", encoding="utf-8")
    venv_python.chmod(0o755)

    monkeypatch.setattr(runner_mod.platform, "system", lambda: "Darwin")
    monkeypatch.setattr(runner_mod.s, "ROOT", tmp_path)

    cmd = runner_mod.build_cmd(
        mode="free_register",
        paypal=False,
        batch=0,
        workers=1,
        self_dealer=0,
        register_only=False,
        pay_only=False,
        count=1,
    )

    assert cmd[:3] == [str(venv_python), "-u", "pipeline.py"]
    assert "xvfb-run" not in cmd


def test_run_preview_batch(client):
    _login(client)
    r = client.post("/api/run/preview", json={"mode": "batch", "batch": 5, "workers": 2})
    body = r.json()
    assert "--batch" in body["cmd_str"]
    assert "5" in body["cmd_str"]
    assert "--workers" in body["cmd_str"]


def test_run_preview_external_rt_only_uses_dedicated_flags(client):
    _login(client)
    r = client.post("/api/run/preview", json={
        "mode": "single",
        "paypal": True,
        "gopay": True,
        "rt_only": True,
        "target_emails": ["selected@example.com"],
        "external_rt_only": True,
        "external_rt_emails": "outside@icloud.com",
        "external_rt_password": "zdl6630441..",
    })

    assert r.status_code == 200
    body = r.json()
    assert "--external-rt-only" in body["cmd_str"]
    assert "--external-rt-emails" in body["cmd_str"]
    assert "outside@icloud.com" in body["cmd_str"]
    assert "--external-rt-password" in body["cmd_str"]
    assert "--rt-only" not in body["cmd_str"]
    assert "--target-emails" not in body["cmd_str"]
    assert "--paypal" not in body["cmd_str"]
    assert "--gopay" not in body["cmd_str"]


def test_run_preview_external_rt_only_accepts_textarea_lines(client):
    _login(client)
    r = client.post("/api/run/preview", json={
        "mode": "single",
        "external_rt_only": True,
        "external_rt_emails": "First@iCloud.com\n\nsecond@icloud.com\nfirst@icloud.com",
        "external_rt_password": "zdl6630441..",
    })

    assert r.status_code == 200
    body = r.json()
    assert "--external-rt-only" in body["cmd_str"]
    assert "first@icloud.com,second@icloud.com" in body["cmd_str"]
    assert "--target-emails" not in body["cmd_str"]


def test_run_preview_external_rt_only_rejects_comma_text(client):
    _login(client)
    r = client.post("/api/run/preview", json={
        "mode": "single",
        "external_rt_only": True,
        "external_rt_emails": "first@icloud.com,second@icloud.com",
    })

    assert r.status_code == 400
    assert "外部邮箱格式错误" in str(r.json()["detail"])


def test_run_preview_external_rt_only_rejects_non_icloud_domain(client):
    _login(client)
    r = client.post("/api/run/preview", json={
        "mode": "single",
        "external_rt_only": True,
        "external_rt_emails": "person@outlook.com",
    })

    assert r.status_code == 400
    assert "只支持 iCloud 邮箱" in str(r.json()["detail"])


def test_run_preview_external_rt_only_rejects_old_array_payload(client):
    _login(client)
    r = client.post("/api/run/preview", json={
        "mode": "single",
        "external_rt_only": True,
        "external_rt_emails": ["outside@icloud.com"],
    })

    assert r.status_code == 409
    assert "强制刷新页面" in str(r.json()["detail"])


def test_run_preview_self_dealer(client):
    _login(client)
    r = client.post("/api/run/preview", json={"mode": "self_dealer", "self_dealer": 4})
    body = r.json()
    assert "--self-dealer" in body["cmd_str"]
    assert "4" in body["cmd_str"]


def test_run_preview_daemon(client):
    _login(client)
    r = client.post("/api/run/preview", json={"mode": "daemon"})
    body = r.json()
    assert "--daemon" in body["cmd_str"]


def test_run_invalid_mode(client):
    _login(client)
    r = client.post("/api/run/preview", json={"mode": "bogus"})
    assert r.status_code == 422


def test_run_requires_auth(client):
    r = client.get("/api/run/status")
    assert r.status_code == 401


def test_run_start_then_409(client, monkeypatch):
    """Mock 一个不会立即退出的 subprocess，确保第二次 start 返 409。

    We bypass the drain thread entirely by also monkeypatching _drain to a no-op,
    so the module-level _proc stays alive (poll() returns None).
    """
    _login(client)
    import webui.backend.runner as runner_mod

    class FakeProc:
        """Simulate a long-running process: poll() returns None until terminated."""
        def __init__(self):
            self.pid = 12345
            self.stdout = None
            self.returncode = None
            self._terminated = False
        def poll(self):
            return None if not self._terminated else 0
        def terminate(self):
            self._terminated = True
            self.returncode = 0
        def wait(self, timeout=None):
            self._terminated = True
            self.returncode = 0
        def kill(self):
            self._terminated = True
            self.returncode = -9

    fake_procs: list = []
    def fake_popen(cmd, **kwargs):
        p = FakeProc()
        fake_procs.append(p)
        return p

    # Patch _drain to no-op so the daemon thread doesn't call proc.wait()
    # and flip _proc to "terminated" before our assertions.
    monkeypatch.setattr(runner_mod, "_drain", lambda proc: None)
    monkeypatch.setattr(runner_mod.subprocess, "Popen", fake_popen)

    # Bypass config health gate — this test focuses on the runner state
    # machine, not config validation (covered separately in test_config_health).
    import webui.backend.routes.run as run_route
    monkeypatch.setattr(
        run_route,
        "build_config_health",
        lambda req: {"ok": True, "blocking": [], "checks": []},
    )

    # Reset module state from prior tests
    runner_mod._proc = None
    runner_mod._ended_at = None
    runner_mod._exit_code = None

    r = client.post("/api/run/start", json={"mode": "single"})
    assert r.status_code == 200
    body = r.json()
    assert body["running"] is True

    r = client.post("/api/run/start", json={"mode": "single"})
    assert r.status_code == 409

    r = client.post("/api/run/stop")
    assert r.status_code == 200

    # Cleanup module state
    runner_mod._proc = None


def test_run_start_manual_login_sets_child_env(client, monkeypatch):
    """Starting pay-only with a manual account passes login and OTP relay env."""
    _login(client)
    import webui.backend.runner as runner_mod
    import webui.backend.routes.run as run_route

    captured = {}

    class FakeProc:
        def __init__(self):
            self.pid = 23456
            self.stdout = None
            self.returncode = None
        def poll(self):
            return None
        def terminate(self):
            self.returncode = 0
        def wait(self, timeout=None):
            self.returncode = 0
        def kill(self):
            self.returncode = -9

    def fake_popen(cmd, **kwargs):
        captured["cmd"] = cmd
        captured["env"] = kwargs.get("env") or {}
        return FakeProc()

    monkeypatch.setattr(runner_mod, "_drain", lambda proc: None)
    monkeypatch.setattr(runner_mod.subprocess, "Popen", fake_popen)
    monkeypatch.setattr(
        run_route,
        "build_config_health",
        lambda req: {"ok": True, "blocking": [], "checks": []},
    )
    monkeypatch.setenv("WEBUI_INTERNAL_BASE_URL", "http://127.0.0.1:8765")
    runner_mod._proc = None

    r = client.post("/api/run/start", json={
        "mode": "single",
        "pay_only": True,
        "paypal": True,
        "manual_login_email": "person@example.com",
        "manual_login_password": "secret-pass",
    })

    assert r.status_code == 200
    assert "--pay-only" in captured["cmd"]
    assert captured["env"]["WEBUI_MANUAL_LOGIN_EMAIL"] == "person@example.com"
    assert captured["env"]["WEBUI_MANUAL_LOGIN_PASSWORD"] == "secret-pass"
    assert captured["env"]["WEBUI_EMAIL_OTP_URL"].startswith("http://127.0.0.1:8765/api/run/email-otp/latest")

    runner_mod._proc = None


def test_run_start_register_pay_ignores_stale_manual_login_env(client, monkeypatch):
    """A stale manual-login field must not route registration OTP through WebUI relay."""
    _login(client)
    import webui.backend.runner as runner_mod
    import webui.backend.routes.run as run_route

    captured = {}

    class FakeProc:
        def __init__(self):
            self.pid = 23457
            self.stdout = None
            self.returncode = None
        def poll(self):
            return None
        def terminate(self):
            self.returncode = 0
        def wait(self, timeout=None):
            self.returncode = 0
        def kill(self):
            self.returncode = -9

    def fake_popen(cmd, **kwargs):
        captured["cmd"] = cmd
        captured["env"] = kwargs.get("env") or {}
        return FakeProc()

    monkeypatch.setattr(runner_mod, "_drain", lambda proc: None)
    monkeypatch.setattr(runner_mod.subprocess, "Popen", fake_popen)
    monkeypatch.setattr(
        run_route,
        "build_config_health",
        lambda req: {"ok": True, "blocking": [], "checks": []},
    )
    monkeypatch.setenv("WEBUI_INTERNAL_BASE_URL", "http://127.0.0.1:8765")
    monkeypatch.setenv("WEBUI_MANUAL_LOGIN_EMAIL", "old@example.com")
    monkeypatch.setenv("WEBUI_MANUAL_LOGIN_PASSWORD", "old-pass")
    monkeypatch.setenv("WEBUI_EMAIL_OTP_URL", "http://127.0.0.1:8765/api/run/email-otp/latest?token=old")
    runner_mod._proc = None

    r = client.post("/api/run/start", json={
        "mode": "single",
        "payment_method": "paypal",
        "pay_only": False,
        "paypal": True,
        "manual_login_email": "stale@example.com",
        "manual_login_password": "stale-pass",
    })

    assert r.status_code == 200
    assert "--pay-only" not in captured["cmd"]
    assert "--register-only" not in captured["cmd"]
    assert "--paypal" in captured["cmd"]
    assert captured["env"]["WEBUI_REG_MODE"] == "browser"
    assert "WEBUI_MANUAL_LOGIN_EMAIL" not in captured["env"]
    assert "WEBUI_MANUAL_LOGIN_PASSWORD" not in captured["env"]
    assert "WEBUI_EMAIL_OTP_URL" not in captured["env"]

    runner_mod._proc = None


def test_run_start_phone_signup_sets_child_env(client, monkeypatch):
    _login(client)
    import webui.backend.runner as runner_mod
    import webui.backend.routes.run as run_route

    captured = {}

    class FakeProc:
        def __init__(self):
            self.pid = 23458
            self.stdout = None
            self.returncode = None
        def poll(self):
            return None
        def terminate(self):
            self.returncode = 0
        def wait(self, timeout=None):
            self.returncode = 0
        def kill(self):
            self.returncode = -9

    def fake_popen(cmd, **kwargs):
        captured["env"] = kwargs.get("env") or {}
        return FakeProc()

    monkeypatch.setattr(runner_mod, "_drain", lambda proc: None)
    monkeypatch.setattr(runner_mod.subprocess, "Popen", fake_popen)
    monkeypatch.setattr(
        run_route,
        "build_config_health",
        lambda req: {"ok": True, "blocking": [], "checks": []},
    )
    runner_mod._proc = None

    r = client.post("/api/run/start", json={
        "mode": "single",
        "payment_method": "paypal",
        "paypal": True,
        "register_mode": "browser",
        "signup_method": "phone",
        "registration_password": "custom-pass",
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
    })

    assert r.status_code == 200
    assert captured["env"]["WEBUI_SIGNUP_METHOD"] == "phone"
    assert captured["env"]["WEBUI_REGISTRATION_PASSWORD"] == "custom-pass"
    assert captured["env"]["HERO_SMS_API_KEY"] == "hero-key"
    assert captured["env"]["HERO_SMS_COUNTRY_ID"] == "16"
    assert captured["env"]["HERO_SMS_COUNTRY_LABEL"] == "United Kingdom"
    assert captured["env"]["HERO_SMS_MAX_PRICE"] == "0.02"
    assert captured["env"]["HERO_SMS_PREFERRED_PRICE"] == "0.02"
    assert captured["env"]["HERO_SMS_CODE_WAIT_SECONDS"] == "60"
    assert captured["env"]["HERO_SMS_CODE_TIMEOUT_WINDOWS"] == "2"
    assert captured["env"]["HERO_SMS_CODE_POLL_INTERVAL_SECONDS"] == "5"
    assert captured["env"]["HERO_SMS_CODE_POLL_ROUNDS"] == "4"
    assert captured["env"]["HERO_SMS_RESEND_ATTEMPTS"] == "4"
    assert captured["env"]["HERO_SMS_REPLACEMENT_LIMIT"] == "3"

    runner_mod._proc = None


def test_run_start_phone_protocol_signup_sets_protocol_env(client, monkeypatch):
    _login(client)
    import webui.backend.runner as runner_mod
    import webui.backend.routes.run as run_route

    captured = {}

    class FakeProc:
        def __init__(self):
            self.pid = 23459
            self.stdout = None
            self.returncode = None
        def poll(self):
            return None
        def terminate(self):
            self.returncode = 0
        def wait(self, timeout=None):
            self.returncode = 0
        def kill(self):
            self.returncode = -9

    def fake_popen(cmd, **kwargs):
        captured["env"] = kwargs.get("env") or {}
        return FakeProc()

    monkeypatch.setattr(runner_mod, "_drain", lambda proc: None)
    monkeypatch.setattr(runner_mod.subprocess, "Popen", fake_popen)
    monkeypatch.setattr(
        run_route,
        "build_config_health",
        lambda req: {"ok": True, "blocking": [], "checks": []},
    )
    runner_mod._proc = None

    r = client.post("/api/run/start", json={
        "mode": "single",
        "payment_method": "paypal",
        "paypal": True,
        "register_mode": "protocol",
        "signup_method": "phone",
        "registration_password": "custom-pass",
        "hero_sms_api_key": "hero-key",
        "hero_sms_country_id": 16,
        "hero_sms_country_label": "United Kingdom",
    })

    assert r.status_code == 200
    assert captured["env"]["WEBUI_REG_MODE"] == "protocol"
    assert captured["env"]["WEBUI_SIGNUP_METHOD"] == "phone"
    assert captured["env"]["HERO_SMS_API_KEY"] == "hero-key"

    runner_mod._proc = None


def test_run_start_sets_icloud_email_otp_relay_for_phone_signup(client, tmp_path, monkeypatch):
    _login(client)
    import webui.backend.runner as runner_mod
    import webui.backend.routes.run as run_route
    from webui.backend import outlook_otp_config
    from webui.backend.db import get_db

    monkeypatch.setenv("WEBUI_DATA_DIR", str(tmp_path))
    get_db().delete_runtime_key(outlook_otp_config.RUNTIME_KEY)
    outlook_otp_config.save_state({"source": "icloud", "enabled": True, "accounts": []})
    captured = {}

    class FakeProc:
        def __init__(self):
            self.pid = 23460
            self.stdout = None
            self.returncode = None
        def poll(self):
            return None
        def terminate(self):
            self.returncode = 0
        def wait(self, timeout=None):
            self.returncode = 0
        def kill(self):
            self.returncode = -9

    def fake_popen(cmd, **kwargs):
        captured["env"] = kwargs.get("env") or {}
        return FakeProc()

    monkeypatch.setattr(runner_mod, "_drain", lambda proc: None)
    monkeypatch.setattr(runner_mod.subprocess, "Popen", fake_popen)
    monkeypatch.setattr(
        run_route,
        "build_config_health",
        lambda req: {"ok": True, "blocking": [], "checks": []},
    )
    runner_mod._proc = None

    r = client.post("/api/run/start", json={
        "mode": "single",
        "payment_method": "paypal",
        "paypal": True,
        "register_mode": "browser",
        "signup_method": "phone",
        "registration_password": "custom-free-pass",
        "hero_sms_api_key": "hero-key",
        "hero_sms_country_id": 151,
        "hero_sms_country_label": "Chile",
    })

    assert r.status_code == 200
    assert captured["env"]["WEBUI_SIGNUP_METHOD"] == "phone"
    assert captured["env"]["WEBUI_EMAIL_OTP_SOURCE"] == "icloud"
    assert "/api/run/email-otp/latest?token=" in captured["env"]["WEBUI_EMAIL_OTP_URL"]

    runner_mod._proc = None


def test_free_register_ignores_stale_pay_only_and_sets_phone_env(client, monkeypatch):
    _login(client)
    import webui.backend.runner as runner_mod
    import webui.backend.routes.run as run_route

    captured = {}

    class FakeProc:
        def __init__(self):
            self.pid = 23459
            self.stdout = None
            self.returncode = None
        def poll(self):
            return None
        def terminate(self):
            self.returncode = 0
        def wait(self, timeout=None):
            self.returncode = 0
        def kill(self):
            self.returncode = -9

    def fake_popen(cmd, **kwargs):
        captured["cmd"] = cmd
        captured["env"] = kwargs.get("env") or {}
        return FakeProc()

    monkeypatch.setattr(runner_mod, "_drain", lambda proc: None)
    monkeypatch.setattr(runner_mod.subprocess, "Popen", fake_popen)
    def fake_health(req):
        captured["health_req"] = req
        return {"ok": True, "blocking": [], "checks": []}

    monkeypatch.setattr(run_route, "build_config_health", fake_health)
    runner_mod._proc = None

    r = client.post("/api/run/start", json={
        "mode": "free_register",
        "paypal": True,
        "gopay": True,
        "pay_only": True,
        "register_only": True,
        "signup_method": "phone",
        "registration_password": "custom-free-pass",
        "hero_sms_api_key": "hero-key",
        "manual_login_email": "stale@example.com",
        "manual_login_password": "stale-pass",
        "target_emails": ["old@example.com"],
    })

    assert r.status_code == 200
    assert "--free-register" in captured["cmd"]
    assert "--gopay" not in captured["cmd"]
    assert "--pay-only" not in captured["cmd"]
    assert "--target-emails" not in captured["cmd"]
    assert captured["health_req"]["pay_only"] is False
    assert captured["health_req"]["gopay"] is False
    assert captured["env"]["WEBUI_SIGNUP_METHOD"] == "phone"
    assert captured["env"]["WEBUI_REGISTRATION_PASSWORD"] == "custom-free-pass"
    assert captured["env"]["HERO_SMS_API_KEY"] == "hero-key"
    assert "WEBUI_MANUAL_LOGIN_EMAIL" not in captured["env"]
    assert "WEBUI_MANUAL_LOGIN_PASSWORD" not in captured["env"]
    assert "WEBUI_GOPAY_OTP_URL" not in captured["env"]

    runner_mod._proc = None


def test_free_register_protocol_email_passes_usms8_num_env(client, monkeypatch):
    _login(client)
    import webui.backend.runner as runner_mod
    import webui.backend.routes.run as run_route

    captured = {}

    class FakeProc:
        def __init__(self):
            self.pid = 23460
            self.stdout = None
            self.returncode = None

        def poll(self):
            return None

        def terminate(self):
            self.returncode = 0

        def wait(self, timeout=None):
            self.returncode = 0

        def kill(self):
            self.returncode = -9

    def fake_popen(cmd, **kwargs):
        captured["cmd"] = cmd
        captured["env"] = kwargs.get("env") or {}
        return FakeProc()

    monkeypatch.setattr(runner_mod, "_drain", lambda proc: None)
    monkeypatch.setattr(runner_mod.subprocess, "Popen", fake_popen)
    monkeypatch.setattr(run_route, "build_config_health", lambda _req: {"ok": True, "blocking": [], "checks": []})
    runner_mod._proc = None

    r = client.post("/api/run/start", json={
        "mode": "free_register",
        "register_mode": "protocol",
        "signup_method": "email",
        "usms8_num": 1,
        "usms8_expiry": 4,
        "usms8_prefix": "1548",
    })

    assert r.status_code == 200
    assert "--free-register" in captured["cmd"]
    assert captured["env"]["WEBUI_REG_MODE"] == "protocol"
    assert captured["env"]["WEBUI_SIGNUP_METHOD"] == "email"
    assert captured["env"]["USMS8_NUM"] == "1"
    assert captured["env"]["USMS8_EXPIRY"] == "4"
    assert captured["env"]["USMS8_PREFIX"] == "1548"

    runner_mod._proc = None


def test_run_start_syncs_manual_phone_otp_pool_without_touching_usms8(client, monkeypatch):
    _login(client)
    import webui.backend.runner as runner_mod
    import webui.backend.routes.run as run_route
    from webui.backend.db import get_db
    from webui.backend import manual_phone_otp

    captured = {}

    class FakeProc:
        def __init__(self):
            self.pid = 23462
            self.stdout = None
            self.returncode = None

        def poll(self):
            return None

        def terminate(self):
            self.returncode = 0

        def wait(self, timeout=None):
            self.returncode = 0

        def kill(self):
            self.returncode = -9

    def fake_popen(cmd, **kwargs):
        captured["cmd"] = cmd
        captured["env"] = kwargs.get("env") or {}
        return FakeProc()

    get_db().set_runtime_json(manual_phone_otp.RUNTIME_KEY, {
        "entries": [
            {
                "phone": "3522567485",
                "sms_url": "http://sms.example/a",
                "country_code": "1",
                "country_label": "United States",
                "success_count": 2,
                "unusable": False,
                "seen_codes": [],
            }
        ],
        "active_index": 0,
    })
    monkeypatch.setattr(runner_mod, "_drain", lambda proc: None)
    monkeypatch.setattr(runner_mod.subprocess, "Popen", fake_popen)
    monkeypatch.setattr(run_route, "build_config_health", lambda _req: {"ok": True, "blocking": [], "checks": []})
    runner_mod._proc = None

    r = client.post("/api/run/start", json={
        "mode": "free_register",
        "register_mode": "protocol",
        "signup_method": "email",
        "usms8_num": 2,
        "usms8_expiry": 1,
        "usms8_prefix": "1581",
        "manual_phone_otp_text": "\n3522567485|http://sms.example/a\n3105988996|http://sms.example/b\n",
    })

    assert r.status_code == 200
    state = get_db().get_runtime_json(manual_phone_otp.RUNTIME_KEY, {})
    entries = state["entries"]
    assert [entry["phone"] for entry in entries] == ["3522567485", "3105988996"]
    assert entries[0]["success_count"] == 2
    assert entries[1]["sms_url"] == "http://sms.example/b"
    assert captured["env"]["MANUAL_PHONE_OTP_ENABLED"] == "1"
    snapshot = Path(captured["env"]["MANUAL_PHONE_OTP_POOL_PATH"])
    snapshot_state = json.loads(snapshot.read_text(encoding="utf-8"))
    assert [entry["phone"] for entry in snapshot_state["entries"]] == ["3522567485", "3105988996"]
    assert captured["env"]["USMS8_NUM"] == "2"
    assert captured["env"]["USMS8_PREFIX"] == "1581"

    runner_mod._proc = None


def test_run_start_blank_manual_phone_text_preserves_db_manual_pool(client, monkeypatch):
    _login(client)
    import webui.backend.runner as runner_mod
    import webui.backend.routes.run as run_route
    from webui.backend.db import get_db
    from webui.backend import manual_phone_otp

    captured = {}

    class FakeProc:
        def __init__(self):
            self.pid = 23463
            self.stdout = None
            self.returncode = None

        def poll(self):
            return None

        def terminate(self):
            self.returncode = 0

        def wait(self, timeout=None):
            self.returncode = 0

        def kill(self):
            self.returncode = -9

    def fake_popen(cmd, **kwargs):
        captured["cmd"] = cmd
        captured["env"] = kwargs.get("env") or {}
        return FakeProc()

    get_db().set_runtime_json(manual_phone_otp.RUNTIME_KEY, {
        "entries": [
            {
                "phone": "3522567485",
                "sms_url": "http://sms.example/persisted",
                "country_code": "1",
                "country_label": "United States",
                "success_count": 1,
                "unusable": False,
                "seen_codes": ["123456"],
            }
        ],
        "active_index": 0,
    })
    monkeypatch.setattr(runner_mod, "_drain", lambda proc: None)
    monkeypatch.setattr(runner_mod.subprocess, "Popen", fake_popen)
    monkeypatch.setattr(run_route, "build_config_health", lambda _req: {"ok": True, "blocking": [], "checks": []})
    runner_mod._proc = None

    r = client.post("/api/run/start", json={
        "mode": "single",
        "payment_method": "paypal",
        "register_mode": "protocol",
        "signup_method": "email",
        "manual_phone_otp_text": "",
    })

    assert r.status_code == 200
    state = get_db().get_runtime_json(manual_phone_otp.RUNTIME_KEY, {})
    assert state["entries"][0]["phone"] == "3522567485"
    assert state["entries"][0]["success_count"] == 1
    assert captured["env"]["MANUAL_PHONE_OTP_ENABLED"] == "1"
    snapshot = Path(captured["env"]["MANUAL_PHONE_OTP_POOL_PATH"])
    snapshot_state = json.loads(snapshot.read_text(encoding="utf-8"))
    assert snapshot_state["entries"][0]["phone"] == "3522567485"

    runner_mod._proc = None


def test_run_start_marks_exhausted_manual_phone_pool_authoritative(client, monkeypatch):
    _login(client)
    import webui.backend.runner as runner_mod
    import webui.backend.routes.run as run_route
    from webui.backend.db import get_db
    from webui.backend import manual_phone_otp

    captured = {}

    class FakeProc:
        def __init__(self):
            self.pid = 23464
            self.stdout = None
            self.returncode = None

        def poll(self):
            return None

        def terminate(self):
            self.returncode = 0

        def wait(self, timeout=None):
            self.returncode = 0

        def kill(self):
            self.returncode = -9

    def fake_popen(cmd, **kwargs):
        captured["cmd"] = cmd
        captured["env"] = kwargs.get("env") or {}
        return FakeProc()

    get_db().set_runtime_json(manual_phone_otp.RUNTIME_KEY, {
        "entries": [
            {
                "phone": "3522567485",
                "sms_url": "http://sms.example/exhausted",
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
    monkeypatch.setattr(runner_mod, "_drain", lambda proc: None)
    monkeypatch.setattr(runner_mod.subprocess, "Popen", fake_popen)
    monkeypatch.setattr(run_route, "build_config_health", lambda _req: {"ok": True, "blocking": [], "checks": []})
    runner_mod._proc = None

    r = client.post("/api/run/start", json={
        "mode": "free_register",
        "register_mode": "protocol",
        "signup_method": "email",
        "manual_phone_otp_text": "",
    })

    assert r.status_code == 200
    assert captured["env"]["MANUAL_PHONE_OTP_ENABLED"] == "1"
    snapshot = Path(captured["env"]["MANUAL_PHONE_OTP_POOL_PATH"])
    snapshot_state = json.loads(snapshot.read_text(encoding="utf-8"))
    assert snapshot_state["entries"][0]["unusable"] is True

    runner_mod._proc = None


def test_email_register_browser_passes_usms8_num_env_for_rt_add_phone(client, monkeypatch):
    _login(client)
    import webui.backend.runner as runner_mod
    import webui.backend.routes.run as run_route

    captured = {}

    class FakeProc:
        def __init__(self):
            self.pid = 23461
            self.stdout = None
            self.returncode = None

        def poll(self):
            return None

        def terminate(self):
            self.returncode = 0

        def wait(self, timeout=None):
            self.returncode = 0

        def kill(self):
            self.returncode = -9

    def fake_popen(cmd, **kwargs):
        captured["cmd"] = cmd
        captured["env"] = kwargs.get("env") or {}
        return FakeProc()

    monkeypatch.setattr(runner_mod, "_drain", lambda proc: None)
    monkeypatch.setattr(runner_mod.subprocess, "Popen", fake_popen)
    monkeypatch.setattr(run_route, "build_config_health", lambda _req: {"ok": True, "blocking": [], "checks": []})
    runner_mod._proc = None

    r = client.post("/api/run/start", json={
        "mode": "single",
        "payment_method": "paypal",
        "register_mode": "browser",
        "signup_method": "email",
        "usms8_num": 1,
        "usms8_expiry": 3,
        "usms8_prefix": "126",
    })

    assert r.status_code == 200
    assert captured["env"]["WEBUI_REG_MODE"] == "browser"
    assert captured["env"]["WEBUI_SIGNUP_METHOD"] == "email"
    assert captured["env"]["USMS8_NUM"] == "1"
    assert captured["env"]["USMS8_EXPIRY"] == "3"
    assert captured["env"]["USMS8_PREFIX"] == "126"

    runner_mod._proc = None


def test_run_start_rt_only_selected_skips_payment_health_and_builds_target_cmd(client, tmp_path, monkeypatch):
    """Selected RT backfill starts a no-payment rt-only pipeline for the chosen account."""
    _login(client)
    import webui.backend.runner as runner_mod
    import webui.backend.settings as settings_mod
    from webui.backend.db import get_db
    from webui.backend import outlook_otp_config

    pay_path = tmp_path / "CTF-pay" / "config.paypal.json"
    reg_path = tmp_path / "CTF-reg" / "config.paypal-proxy.json"
    pay_path.parent.mkdir(parents=True, exist_ok=True)
    reg_path.parent.mkdir(parents=True, exist_ok=True)
    pay_path.write_text(json.dumps({
        "paypal": {"email": "", "password": ""},
        "fresh_checkout": {
            "auth": {
                "auto_register": {"config_path": str(reg_path)},
            },
        },
        "cpa": {"enabled": False},
    }), encoding="utf-8")
    reg_path.write_text(json.dumps({
        "mail": {"catch_all_domain": "", "catch_all_domains": []},
        "captcha": {"client_key": ""},
    }), encoding="utf-8")
    monkeypatch.setattr(settings_mod, "PAY_CONFIG_PATH", pay_path)
    monkeypatch.setattr(settings_mod, "REG_CONFIG_PATH", reg_path)

    db = get_db()
    db.clear_runtime_data()
    outlook_otp_config.save_state({
        "source": "outlook",
        "enabled": True,
        "accounts": [
            {
                "email": "used@outlook.com",
                "password": "pw",
                "client_id": "client-id",
                "refresh_token": "refresh-token",
                "status": "used",
            }
        ],
    })

    captured = {}

    class FakeProc:
        def __init__(self):
            self.pid = 34567
            self.stdout = None
            self.returncode = None
        def poll(self):
            return None
        def terminate(self):
            self.returncode = 0
        def wait(self, timeout=None):
            self.returncode = 0
        def kill(self):
            self.returncode = -9

    def fake_popen(cmd, **kwargs):
        captured["cmd"] = cmd
        captured["env"] = kwargs.get("env") or {}
        return FakeProc()

    monkeypatch.setattr(runner_mod, "_drain", lambda proc: None)
    monkeypatch.setattr(runner_mod.subprocess, "Popen", fake_popen)
    runner_mod._proc = None

    r = client.post("/api/run/start", json={
        "mode": "single",
        "payment_method": "paypal",
        "paypal": False,
        "gopay": False,
        "rt_only": True,
        "target_emails": ["old@example.com"],
        "register_mode": "protocol",
        "signup_method": "email",
        "usms8_num": 4,
        "usms8_expiry": 2,
        "usms8_prefix": "1581,1821",
    })

    assert r.status_code == 200
    assert "--rt-only" in captured["cmd"]
    assert "--target-emails" in captured["cmd"]
    assert "old@example.com" in captured["cmd"]
    assert "--paypal" not in captured["cmd"]
    assert "--gopay" not in captured["cmd"]
    assert captured["env"]["WEBUI_REG_MODE"] == "protocol"
    assert captured["env"]["WEBUI_SIGNUP_METHOD"] == "email"
    assert captured["env"]["RT_EMAIL_PROTOCOL_OAUTH_FIRST"] == "1"
    assert captured["env"]["OAUTH_CODEX_RT_BEFORE_CALLBACK"] == "1"
    assert captured["env"]["OAUTH_CODEX_RT_EXCHANGE"] == "1"
    assert captured["env"]["SKIP_OAUTH_TOKEN_EXCHANGE"] == "1"
    assert captured["env"]["OAUTH_ALLOW_GENERIC_TOKEN_EXCHANGE"] == "0"
    assert captured["env"]["USMS8_NUM"] == "4"
    assert captured["env"]["USMS8_EXPIRY"] == "2"
    assert captured["env"]["USMS8_PREFIX"] == "1581,1821"

    runner_mod._proc = None


def test_run_start_rt_email_only_selected_disables_phone_providers(client, tmp_path, monkeypatch):
    """No-phone selected RT uses email OTP only and does not expose phone pools to the child."""
    _login(client)
    import webui.backend.runner as runner_mod
    import webui.backend.routes.run as run_route
    import webui.backend.settings as settings_mod
    from webui.backend.db import get_db
    from webui.backend import manual_phone_otp

    pay_path = tmp_path / "CTF-pay" / "config.paypal.json"
    reg_path = tmp_path / "CTF-reg" / "config.paypal-proxy.json"
    pay_path.parent.mkdir(parents=True, exist_ok=True)
    reg_path.parent.mkdir(parents=True, exist_ok=True)
    pay_path.write_text(json.dumps({
        "paypal": {"email": "", "password": ""},
        "fresh_checkout": {"auth": {"auto_register": {"config_path": str(reg_path)}}},
        "cpa": {"enabled": False},
    }), encoding="utf-8")
    reg_path.write_text(json.dumps({"mail": {"provider": "icloud"}}), encoding="utf-8")
    monkeypatch.setattr(settings_mod, "PAY_CONFIG_PATH", pay_path)
    monkeypatch.setattr(settings_mod, "REG_CONFIG_PATH", reg_path)
    monkeypatch.setattr(run_route, "build_config_health", lambda _req: {"ok": True, "blocking": [], "checks": []})

    get_db().clear_runtime_data()
    get_db().set_runtime_json(manual_phone_otp.RUNTIME_KEY, {
        "entries": [
            {
                "phone": "3522567485",
                "sms_url": "http://sms.example/a",
                "country_code": "1",
                "country_label": "United States",
                "success_count": 0,
                "unusable": False,
                "seen_codes": [],
            }
        ],
        "active_index": 0,
    })
    captured = {}

    class FakeProc:
        def __init__(self):
            self.pid = 34568
            self.stdout = None
            self.returncode = None
        def poll(self):
            return None
        def terminate(self):
            self.returncode = 0
        def wait(self, timeout=None):
            self.returncode = 0
        def kill(self):
            self.returncode = -9

    def fake_popen(cmd, **kwargs):
        captured["cmd"] = cmd
        captured["env"] = kwargs.get("env") or {}
        return FakeProc()

    monkeypatch.setattr(runner_mod, "_drain", lambda proc: None)
    monkeypatch.setattr(runner_mod.subprocess, "Popen", fake_popen)
    runner_mod._proc = None

    r = client.post("/api/run/start", json={
        "mode": "single",
        "paypal": False,
        "gopay": False,
        "rt_only": True,
        "rt_email_only": True,
        "target_emails": ["old@example.com"],
        "register_mode": "protocol",
        "signup_method": "email",
        "manual_phone_otp_text": "3522567485|http://sms.example/a",
        "usms8_num": 4,
        "usms8_expiry": 2,
        "usms8_prefix": "1581,1821",
    })

    assert r.status_code == 200
    assert "--rt-only" in captured["cmd"]
    assert "--rt-email-only" in captured["cmd"]
    assert captured["env"]["RT_EMAIL_ONLY_NO_PHONE"] == "1"
    assert captured["env"]["RT_PHONE_PROTOCOL_OAUTH_FIRST"] == "0"
    assert captured["env"]["USMS8_RT_ADD_PHONE_ENABLED"] == "0"
    assert captured["env"]["WEBUI_EXTERNAL_RT_SKIP_ADD_PHONE"] == "1"
    assert "MANUAL_PHONE_OTP_ENABLED" not in captured["env"]
    assert "MANUAL_PHONE_OTP_POOL_PATH" not in captured["env"]
    assert "USMS8_NUM" not in captured["env"]
    assert "USMS8_EXPIRY" not in captured["env"]
    assert "USMS8_PREFIX" not in captured["env"]

    runner_mod._proc = None


def test_run_start_external_rt_only_builds_external_cmd_and_protocol_env(client, tmp_path, monkeypatch):
    """External RT backfill uses its own flags and keeps selected RT behavior untouched."""
    _login(client)
    import webui.backend.runner as runner_mod
    import webui.backend.settings as settings_mod
    from webui.backend.db import get_db

    pay_path = tmp_path / "CTF-pay" / "config.paypal.json"
    reg_path = tmp_path / "CTF-reg" / "config.paypal-proxy.json"
    pay_path.parent.mkdir(parents=True, exist_ok=True)
    reg_path.parent.mkdir(parents=True, exist_ok=True)
    pay_path.write_text(json.dumps({
        "paypal": {"email": "", "password": ""},
        "fresh_checkout": {
            "auth": {
                "auto_register": {"config_path": str(reg_path)},
            },
        },
        "cpa": {"enabled": False},
    }), encoding="utf-8")
    reg_path.write_text(json.dumps({
        "mail": {"catch_all_domain": "", "catch_all_domains": []},
        "captcha": {"client_key": ""},
    }), encoding="utf-8")
    monkeypatch.setattr(settings_mod, "PAY_CONFIG_PATH", pay_path)
    monkeypatch.setattr(settings_mod, "REG_CONFIG_PATH", reg_path)
    get_db().clear_runtime_data()

    captured = {}

    class FakeProc:
        def __init__(self):
            self.pid = 45678
            self.stdout = None
            self.returncode = None
        def poll(self):
            return None
        def terminate(self):
            self.returncode = 0
        def wait(self, timeout=None):
            self.returncode = 0
        def kill(self):
            self.returncode = -9

    def fake_popen(cmd, **kwargs):
        captured["cmd"] = cmd
        captured["env"] = kwargs.get("env") or {}
        return FakeProc()

    monkeypatch.setattr(runner_mod, "_drain", lambda proc: None)
    monkeypatch.setattr(runner_mod.subprocess, "Popen", fake_popen)
    runner_mod._proc = None

    r = client.post("/api/run/start", json={
        "mode": "single",
        "paypal": True,
        "gopay": True,
        "rt_only": True,
        "target_emails": ["selected@example.com"],
        "external_rt_only": True,
        "external_rt_emails": "outside@icloud.com",
        "external_rt_password": "zdl6630441..",
        "register_mode": "protocol",
        "signup_method": "email",
        "usms8_num": 2,
        "usms8_expiry": 1,
        "usms8_prefix": "1581",
    })

    assert r.status_code == 200
    assert "--external-rt-only" in captured["cmd"]
    assert "--external-rt-emails" in captured["cmd"]
    assert "outside@icloud.com" in captured["cmd"]
    assert "--external-rt-password" in captured["cmd"]
    assert "zdl6630441.." in captured["cmd"]
    assert "--rt-only" not in captured["cmd"]
    assert "--target-emails" not in captured["cmd"]
    assert "--paypal" not in captured["cmd"]
    assert "--gopay" not in captured["cmd"]
    assert captured["env"]["WEBUI_REG_MODE"] == "protocol"
    assert captured["env"]["WEBUI_SIGNUP_METHOD"] == "email"
    assert captured["env"]["RT_EMAIL_PROTOCOL_OAUTH_FIRST"] == "1"
    assert captured["env"]["OAUTH_CODEX_RT_BEFORE_CALLBACK"] == "1"
    assert captured["env"]["OAUTH_CODEX_RT_EXCHANGE"] == "1"

    runner_mod._proc = None


def test_gopay_auto_otp_skips_manual_fifo(tmp_path, monkeypatch):
    import json
    import webui.backend.runner as runner_mod

    cfg = tmp_path / "pay.json"
    cfg.write_text(json.dumps({
        "gopay": {
            "otp": {
                "source": "http",
                "url": "http://127.0.0.1:8765/latest",
            },
        },
    }))
    monkeypatch.setattr(runner_mod.s, "PAY_CONFIG_PATH", cfg)

    assert runner_mod._gopay_auto_otp_enabled() is True


def test_gopay_relay_wait_does_not_prompt_manual_modal_when_whatsapp_connected(monkeypatch):
    import webui.backend.runner as runner_mod

    class FakeStdout:
        def __init__(self, lines):
            self._lines = iter(lines)

        def readline(self):
            return next(self._lines, "")

    class FakeProc:
        stdout = FakeStdout([
            "[gopay] waiting WhatsApp OTP from relay: http://127.0.0.1:8765/api/whatsapp/latest-otp?token=t\n",
        ])
        returncode = 0

        def wait(self):
            return 0

    monkeypatch.setattr(runner_mod.wa_relay, "status", lambda: {"status": "connected"})
    runner_mod._otp_pending = False
    runner_mod._otp_manual_prompt = False

    runner_mod._drain(FakeProc())

    # _drain clears pending at process end, so simulate the in-flight state from
    # the same relay wait marker for the status calculation under test.
    runner_mod._otp_pending = True
    runner_mod._otp_to_db = True
    runner_mod._otp_wait_started_at = time.time()

    body = runner_mod.status()
    assert body["otp_pending"] is True
    assert body["otp_manual_prompt"] is False

    runner_mod._otp_wait_started_at = time.time() - runner_mod.OTP_MANUAL_FALLBACK_DELAY_S - 1
    assert runner_mod.status()["otp_manual_prompt"] is False


def test_gopay_relay_wait_prompts_manual_modal_when_whatsapp_disconnected(monkeypatch):
    import webui.backend.runner as runner_mod

    monkeypatch.setattr(runner_mod.wa_relay, "status", lambda: {"status": "disconnected"})
    runner_mod._otp_pending = True
    runner_mod._otp_to_db = True
    runner_mod._otp_manual_prompt = False
    runner_mod._otp_wait_started_at = time.time()

    assert runner_mod.status()["otp_manual_prompt"] is True


def test_gopay_local_listener_wait_delays_manual_modal_and_keeps_polling(monkeypatch):
    import webui.backend.runner as runner_mod

    monkeypatch.setattr(runner_mod.wa_relay, "otp_mode", lambda: "local_listener")
    monkeypatch.setattr(runner_mod.wa_relay, "status", lambda: {"status": "stopped"})
    runner_mod._otp_pending = True
    runner_mod._otp_to_db = True
    runner_mod._otp_manual_prompt = False
    runner_mod._otp_wait_started_at = time.time() - 29

    body = runner_mod.status()
    assert body["otp_pending"] is True
    assert body["otp_manual_prompt"] is False

    runner_mod._otp_wait_started_at = time.time() - 31

    body = runner_mod.status()
    assert body["otp_pending"] is True
    assert body["otp_manual_prompt"] is True
    assert body["otp_manual_reason"] == "local_listener_timeout"


def test_gopay_relay_wait_prompts_when_whatsapp_hides_otp(monkeypatch):
    import webui.backend.runner as runner_mod

    started_at = time.time()
    monkeypatch.setattr(runner_mod.wa_relay, "status", lambda: {
        "status": "connected",
        "otp_capture_blocked": True,
        "privacy_blocked": {
            "ts": started_at + 1,
            "reason": "whatsapp_business_content_placeholder",
            "type": "biz_content_placeholder",
        },
    })
    runner_mod._otp_pending = True
    runner_mod._otp_to_db = True
    runner_mod._otp_manual_prompt = False
    runner_mod._otp_wait_started_at = started_at

    body = runner_mod.status()

    assert body["otp_manual_prompt"] is True
    assert body["otp_manual_reason"] == "whatsapp_business_content_placeholder"


def test_gopay_relay_ignores_old_whatsapp_privacy_block(monkeypatch):
    import webui.backend.runner as runner_mod

    started_at = time.time()
    monkeypatch.setattr(runner_mod.wa_relay, "status", lambda: {
        "status": "connected",
        "otp_capture_blocked": True,
        "privacy_blocked": {
            "ts": started_at - runner_mod.OTP_PRIVACY_BLOCK_GRACE_S - 1,
            "reason": "whatsapp_business_content_placeholder",
            "type": "biz_content_placeholder",
        },
    })
    runner_mod._otp_pending = True
    runner_mod._otp_to_db = True
    runner_mod._otp_manual_prompt = False
    runner_mod._otp_wait_started_at = started_at

    assert runner_mod.status()["otp_manual_prompt"] is False


def test_gopay_otp_ok_clears_pending_before_process_exits(monkeypatch):
    import webui.backend.runner as runner_mod

    class BlockingStdout:
        def __init__(self):
            self._lines = queue.Queue()

        def push(self, line):
            self._lines.put(line)

        def close(self):
            self._lines.put("")

        def readline(self):
            return self._lines.get(timeout=2)

    class FakeProc:
        def __init__(self, stdout):
            self.stdout = stdout
            self.returncode = 0

        def wait(self):
            return 0

    def wait_until(predicate):
        deadline = time.time() + 2
        while time.time() < deadline:
            if predicate():
                return
            time.sleep(0.01)
        raise AssertionError("condition was not reached")

    monkeypatch.setattr(runner_mod.wa_relay, "status", lambda: {"status": "connected"})
    runner_mod._otp_pending = False
    runner_mod._otp_manual_prompt = False
    runner_mod._otp_to_db = False

    stdout = BlockingStdout()
    thread = threading.Thread(target=runner_mod._drain, args=(FakeProc(stdout),), daemon=True)
    thread.start()

    stdout.push("[gopay] waiting WhatsApp OTP from relay: http://127.0.0.1:8765/api/whatsapp/latest-otp?token=t\n")
    wait_until(lambda: runner_mod.status()["otp_pending"] is True)

    stdout.push("[gopay] otp ok challenge_id=abcd\n")
    wait_until(lambda: runner_mod.status()["otp_pending"] is False)

    stdout.close()
    thread.join(timeout=2)
    assert not thread.is_alive()


def test_submit_otp_allows_recent_whatsapp_privacy_block_without_runner_pending(monkeypatch):
    import webui.backend.runner as runner_mod

    submitted = {}
    monkeypatch.setattr(runner_mod.wa_relay, "status", lambda: {
        "status": "connected",
        "otp_capture_blocked": True,
        "privacy_blocked": {
            "ts": time.time(),
            "reason": "whatsapp_business_content_placeholder",
        },
    })
    monkeypatch.setattr(runner_mod.wa_relay, "submit_manual_otp", lambda value: submitted.setdefault("otp", value))
    runner_mod._otp_pending = False
    runner_mod._otp_to_db = False

    runner_mod.submit_otp("123456")

    assert submitted["otp"] == "123456"
