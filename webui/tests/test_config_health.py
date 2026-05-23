from __future__ import annotations

import json

from webui.backend.db import get_db
from webui.backend import outlook_otp_config


def _login(client):
    client.post("/api/setup", json={"username": "admin", "password": "hunter2hunter2"})
    client.post("/api/login", json={"username": "admin", "password": "hunter2hunter2"})


def _seed_configs(tmp_path, monkeypatch):
    pay_path = tmp_path / "CTF-pay" / "config.paypal.json"
    reg_path = tmp_path / "CTF-reg" / "config.paypal-proxy.json"
    pay_path.parent.mkdir(parents=True, exist_ok=True)
    reg_path.parent.mkdir(parents=True, exist_ok=True)

    pay_path.write_text(json.dumps({
        "paypal": {"email": "payer@example.org", "password": "secret123", "cookies": ""},
        "fresh_checkout": {
            "auth": {
                "session_token": "sess-123",
                "access_token": "at-123",
                "cookie_header": "cookie=1",
                "auto_register": {"config_path": str(reg_path)},
            }
        },
        "cpa": {"enabled": False},
    }), encoding="utf-8")

    reg_path.write_text(json.dumps({
        "mail": {
            "catch_all_domain": "catch.example.org",
            "catch_all_domains": ["catch.example.org"],
        },
        "captcha": {"client_key": "captcha-key"},
    }), encoding="utf-8")

    import webui.backend.settings as s
    monkeypatch.setattr(s, "PAY_CONFIG_PATH", pay_path)
    monkeypatch.setattr(s, "REG_CONFIG_PATH", reg_path)
    return pay_path, reg_path


def _seed_configs_without_mail_domain(tmp_path, monkeypatch):
    pay_path, reg_path = _seed_configs(tmp_path, monkeypatch)
    reg_path.write_text(json.dumps({
        "mail": {
            "catch_all_domain": "",
            "catch_all_domains": [],
        },
        "captcha": {"client_key": "captcha-key"},
    }), encoding="utf-8")
    return pay_path, reg_path


def _seed_x7_icloud_pool(tmp_path, monkeypatch, *, available: int = 1):
    x7_root = tmp_path / "X7"
    pool_dir = x7_root / "成功获取凭证"
    pool_dir.mkdir(parents=True)
    (x7_root / "config.json").write_text(
        json.dumps({
            "mail_forward": {
                "enabled": True,
                "login_email": "forward@example.com",
                "login_secret": "forward-secret",
                "host": "imap.example.com",
                "port": 993,
            }
        }),
        encoding="utf-8",
    )
    emails = [f"alias{i}@icloud.com" for i in range(max(0, int(available)))]
    (pool_dir / "accounts全新邮箱.txt").write_text("\n".join(emails) + ("\n" if emails else ""), encoding="utf-8")
    monkeypatch.setenv("X7_ICLOUD_PROJECT_ROOT", str(x7_root))
    return x7_root


def test_config_health_fails_without_cloudflare_secrets(client, tmp_path, monkeypatch):
    _login(client)
    _seed_configs(tmp_path, monkeypatch)

    from webui.backend.db import get_db
    get_db().clear_runtime_data()

    r = client.post("/api/config/health", json={"mode": "single", "paypal": True})
    assert r.status_code == 200
    body = r.json()
    assert body["ok"] is False
    names = {c["name"] for c in body["blocking"]}
    assert "cloudflare_kv_secrets" in names


def test_config_health_ok_with_cloudflare_secrets(client, tmp_path, monkeypatch):
    _login(client)
    _seed_configs(tmp_path, monkeypatch)

    db = get_db()
    db.clear_runtime_data()
    db.set_runtime_json("secrets", {
        "cloudflare": {
            "api_token": "tok-abc",
            "account_id": "acct-123",
            "otp_kv_namespace_id": "kv-123",
        }
    })

    r = client.post("/api/config/health", json={"mode": "single", "paypal": True})
    assert r.status_code == 200
    body = r.json()
    assert body["ok"] is True
    assert not body["blocking"]


def test_config_health_outlook_source_skips_cf_and_catch_all_requirements(client, tmp_path, monkeypatch):
    _login(client)
    _seed_configs_without_mail_domain(tmp_path, monkeypatch)

    db = get_db()
    db.clear_runtime_data()
    outlook_otp_config.save_accounts_text(
        "person@outlook.com----pw----client-id----refresh-token",
        enabled=True,
    )

    r = client.post("/api/config/health", json={"mode": "single", "paypal": True})
    assert r.status_code == 200
    body = r.json()
    assert body["ok"] is True
    assert not body["blocking"]
    outlook = next(c for c in body["checks"] if c["name"] == "outlook_otp_accounts")
    assert outlook["status"] == "ok"
    assert "1" in outlook["message"]


def test_config_health_syncs_outlook_source_from_saved_wizard_state(client, tmp_path, monkeypatch):
    _login(client)
    _seed_configs_without_mail_domain(tmp_path, monkeypatch)

    db = get_db()
    db.clear_runtime_data()
    db.set_runtime_json("wizard_state", {
        "current_step": 14,
        "answers": {
            "cloudflare_kv": {
                "otp_source": "outlook",
                "outlook_accounts_text": "person@outlook.com----pw----client-id----refresh-token",
            }
        },
    })

    r = client.post("/api/config/health", json={"mode": "single", "paypal": True})
    assert r.status_code == 200
    body = r.json()
    assert body["ok"] is True
    assert outlook_otp_config.load_state()["enabled"] is True
    assert outlook_otp_config.load_state()["accounts"][0]["email"] == "person@outlook.com"
    outlook = next(c for c in body["checks"] if c["name"] == "outlook_otp_accounts")
    assert outlook["status"] == "ok"


def test_config_health_outlook_source_requires_available_account(client, tmp_path, monkeypatch):
    _login(client)
    _seed_configs_without_mail_domain(tmp_path, monkeypatch)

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
            },
        ],
    })

    r = client.post("/api/config/health", json={"mode": "single", "paypal": True})
    assert r.status_code == 200
    body = r.json()
    assert body["ok"] is False
    names = {c["name"] for c in body["blocking"]}
    assert "outlook_otp_accounts" in names


def test_config_health_icloud_source_skips_cf_and_catch_all_requirements(client, tmp_path, monkeypatch):
    _login(client)
    _seed_configs_without_mail_domain(tmp_path, monkeypatch)
    _seed_x7_icloud_pool(tmp_path, monkeypatch, available=2)

    db = get_db()
    db.clear_runtime_data()
    outlook_otp_config.save_state({"source": "icloud", "enabled": True, "accounts": []})

    r = client.post("/api/config/health", json={
        "mode": "single",
        "payment_method": "paypal",
        "paypal": True,
        "register_mode": "browser",
        "signup_method": "phone",
        "hero_sms_api_key": "hero-key",
        "hero_sms_country_id": 151,
    })

    assert r.status_code == 200
    body = r.json()
    assert body["ok"] is True
    icloud = next(c for c in body["checks"] if c["name"] == "icloud_otp_pool")
    assert icloud["status"] == "ok"
    assert "2" in icloud["message"]
    mail = next(c for c in body["checks"] if c["name"] == "mail_domains")
    assert mail["status"] == "ok"
    assert "iCloud" in mail["message"]


def test_config_health_phone_signup_requires_herosms_key(client, tmp_path, monkeypatch):
    _login(client)
    _seed_configs_without_mail_domain(tmp_path, monkeypatch)

    db = get_db()
    db.clear_runtime_data()
    outlook_otp_config.save_accounts_text(
        "person@hotmail.com----pw----client-id----refresh-token",
        enabled=True,
    )

    r = client.post("/api/config/health", json={
        "mode": "single",
        "payment_method": "paypal",
        "paypal": True,
        "register_mode": "browser",
        "signup_method": "phone",
        "hero_sms_api_key": "",
    })

    assert r.status_code == 200
    body = r.json()
    assert body["ok"] is False
    names = {c["name"] for c in body["blocking"]}
    assert "phone_signup" in names


def test_config_health_phone_signup_ok_with_hotmail_pool_and_herosms(client, tmp_path, monkeypatch):
    _login(client)
    _seed_configs_without_mail_domain(tmp_path, monkeypatch)

    db = get_db()
    db.clear_runtime_data()
    outlook_otp_config.save_accounts_text(
        "person@hotmail.com----pw----client-id----refresh-token",
        enabled=True,
    )

    r = client.post("/api/config/health", json={
        "mode": "single",
        "payment_method": "paypal",
        "paypal": True,
        "register_mode": "browser",
        "signup_method": "phone",
        "hero_sms_api_key": "hero-key",
        "hero_sms_country_id": 16,
    })

    assert r.status_code == 200
    body = r.json()
    assert body["ok"] is True
    phone = next(c for c in body["checks"] if c["name"] == "phone_signup")
    assert phone["status"] == "ok"
    outlook = next(c for c in body["checks"] if c["name"] == "outlook_otp_accounts")
    assert outlook["status"] == "ok"


def test_config_health_phone_protocol_signup_ok_with_herosms(client, tmp_path, monkeypatch):
    _login(client)
    _seed_configs_without_mail_domain(tmp_path, monkeypatch)

    db = get_db()
    db.clear_runtime_data()
    outlook_otp_config.save_accounts_text(
        "person@hotmail.com----pw----client-id----refresh-token",
        enabled=True,
    )

    r = client.post("/api/config/health", json={
        "mode": "single",
        "payment_method": "paypal",
        "paypal": True,
        "register_mode": "protocol",
        "signup_method": "phone",
        "hero_sms_api_key": "hero-key",
        "hero_sms_country_id": 16,
    })

    assert r.status_code == 200
    body = r.json()
    assert body["ok"] is True
    phone = next(c for c in body["checks"] if c["name"] == "phone_signup")
    assert phone["status"] == "ok"


def test_config_health_manual_login_skips_cloudflare_requirement(client, tmp_path, monkeypatch):
    _login(client)
    _seed_configs(tmp_path, monkeypatch)

    db = get_db()
    db.clear_runtime_data()

    r = client.post("/api/config/health", json={
        "mode": "single",
        "paypal": True,
        "pay_only": True,
        "manual_login_email": "person@example.com",
        "manual_login_password": "secret-pass",
    })

    assert r.status_code == 200
    body = r.json()
    assert body["ok"] is True
    assert not body["blocking"]
    cloudflare = next(c for c in body["checks"] if c["name"] == "cloudflare_kv_secrets")
    assert cloudflare["status"] == "ok"
    assert "WebUI relay" in cloudflare["message"]


def test_config_health_selected_pay_only_dual_backup_skips_paypal_credentials(client, tmp_path, monkeypatch):
    _login(client)
    pay_path, _reg_path = _seed_configs(tmp_path, monkeypatch)
    cfg = json.loads(pay_path.read_text(encoding="utf-8"))
    cfg["paypal"] = {"email": "", "password": ""}
    pay_path.write_text(json.dumps(cfg), encoding="utf-8")

    db = get_db()
    db.clear_runtime_data()
    db.add_registered_account({
        "email": "selected@example.com",
        "password": "secret-pass",
        "session_token": "",
        "access_token": "",
    })
    outlook_otp_config.save_state({
        "source": "outlook",
        "enabled": True,
        "accounts": [
            {
                "email": "otp@outlook.com",
                "password": "pw",
                "client_id": "client-id",
                "refresh_token": "refresh-token",
                "status": "available",
            }
        ],
    })

    r = client.post("/api/config/health", json={
        "mode": "single",
        "payment_method": "both",
        "paypal": True,
        "paypal_link_only": True,
        "paypal_open_link": True,
        "pay_only": True,
        "target_emails": ["selected@example.com"],
    })

    assert r.status_code == 200
    body = r.json()
    assert body["ok"] is True
    assert body["payment_kind"] == "none"
    assert body["requires_email_otp"] is True
    names = {c["name"] for c in body["checks"]}
    assert "paypal_config" not in names
    payment = next(c for c in body["checks"] if c["name"] == "payment_config")
    assert payment["status"] == "ok"
    assert "checkout 长链接" in payment["message"]


def test_config_health_rt_only_skips_payment_and_registration_checks(client, tmp_path, monkeypatch):
    _login(client)
    _seed_configs_without_mail_domain(tmp_path, monkeypatch)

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

    r = client.post("/api/config/health", json={
        "mode": "single",
        "paypal": False,
        "gopay": False,
        "rt_only": True,
        "target_emails": ["old@example.com"],
        "register_mode": "protocol",
        "signup_method": "email",
    })

    assert r.status_code == 200
    body = r.json()
    assert body["ok"] is True
    assert body["payment_kind"] == "none"
    assert body["requires_registration"] is False
    assert body["requires_email_otp"] is False
    assert not body["blocking"]
    names = {c["name"] for c in body["checks"]}
    assert "card_config" not in names
    assert "mail_domains" not in names
    assert "outlook_otp_accounts" not in names
    payment = next(c for c in body["checks"] if c["name"] == "payment_config")
    assert payment["status"] == "ok"
    otp = next(c for c in body["checks"] if c["name"] == "email_otp_gate")
    assert otp["status"] == "ok"


def test_config_health_access_token_only_skips_payment_but_requires_login_otp(client, tmp_path, monkeypatch):
    _login(client)
    _seed_configs_without_mail_domain(tmp_path, monkeypatch)

    db = get_db()
    db.clear_runtime_data()
    db.add_registered_account({
        "email": "selected@example.com",
        "password": "secret-pass",
    })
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

    r = client.post("/api/config/health", json={
        "mode": "single",
        "payment_method": "both",
        "paypal": True,
        "access_token_only": True,
        "target_emails": ["selected@example.com"],
    })

    assert r.status_code == 200
    body = r.json()
    assert body["ok"] is True
    assert body["payment_kind"] == "none"
    assert body["requires_registration"] is False
    assert body["requires_email_otp"] is True
    names = {c["name"] for c in body["checks"]}
    assert "paypal_config" not in names
    assert "mail_domains" not in names
    account = next(c for c in body["checks"] if c["name"] == "access_token_inventory")
    assert account["status"] == "ok"


def test_config_health_register_pay_ignores_stale_manual_login_email(client, tmp_path, monkeypatch):
    _login(client)
    _seed_configs(tmp_path, monkeypatch)

    db = get_db()
    db.clear_runtime_data()

    r = client.post("/api/config/health", json={
        "mode": "single",
        "paypal": True,
        "pay_only": False,
        "manual_login_email": "stale@example.com",
        "manual_login_password": "stale-pass",
    })

    assert r.status_code == 200
    body = r.json()
    assert body["ok"] is False
    cloudflare = next(c for c in body["checks"] if c["name"] == "cloudflare_kv_secrets")
    assert cloudflare["status"] == "fail"
    assert "WebUI relay" not in cloudflare["message"]


def test_run_start_blocked_by_config_health(client, tmp_path, monkeypatch):
    _login(client)
    _seed_configs(tmp_path, monkeypatch)

    from webui.backend.db import get_db
    get_db().clear_runtime_data()

    r = client.post("/api/run/start", json={"mode": "single", "paypal": True})
    assert r.status_code == 400
    detail = r.json()["detail"]
    assert "message" in detail
    assert "Cloudflare" in detail["message"] or "cloudflare" in detail["message"].lower()
    assert detail["health"]["blocking"]
