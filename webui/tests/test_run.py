"""Run controller tests — mock subprocess so we don't actually spawn pipeline."""
import queue
import sys
import threading
import time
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
    assert "--paypal" in body["cmd_str"]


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
