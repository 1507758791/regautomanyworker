from __future__ import annotations

import base64
import json
from datetime import datetime, timedelta, timezone

from webui.backend.db import get_db


def _login(client):
    client.post("/api/setup", json={"username": "admin", "password": "hunter2hunter2"})
    client.post("/api/login", json={"username": "admin", "password": "hunter2hunter2"})


def test_inventory_requires_auth(client):
    r = client.get("/api/inventory/accounts")
    assert r.status_code == 401


def test_inventory_summarizes_pay_and_rt_states(client):
    _login(client)
    db = get_db()
    db.clear_runtime_data()

    now = datetime.now(timezone.utc)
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
            "email": "noauth@example.com",
            "session_token": "",
            "access_token": "",
            "device_id": "dev-noauth",
        },
        {
            "ts": "2026-05-03T04:00:00+00:00",
            "email": "hasrt@example.com",
            "session_token": "sess-rt",
            "access_token": "at-rt",
            "device_id": "dev-rt",
            "refresh_token": "rt-hasrt",
        },
        {
            "ts": "2026-05-03T05:00:00+00:00",
            "email": "dead@example.com",
            "session_token": "sess-dead",
            "access_token": "at-dead",
            "device_id": "dev-dead",
        },
    ]:
        db.add_registered_account(row)

    db.add_pipeline_result({
        "ts": "2026-05-03T10:00:00+00:00",
        "registration": {"status": "ok", "email": "paid@example.com"},
        "payment": {"status": "succeeded", "email": "paid@example.com"},
    })
    db.add_pipeline_result({
        "ts": "2026-05-03T11:00:00+00:00",
        "registration": {"status": "ok", "email": "retry@example.com"},
        "payment": {"status": "error", "email": "retry@example.com", "error": "OTP timeout"},
    })
    db.set_oauth_status(
        "retry@example.com",
        "transient_failed",
        "otp_timeout",
        (now - timedelta(minutes=10)).isoformat(),
    )
    db.set_oauth_status(
        "dead@example.com",
        "dead",
        "account_dead",
        now.isoformat(),
    )

    r = client.get("/api/inventory/accounts")
    assert r.status_code == 200
    body = r.json()

    assert body["counts"]["registered_total"] == 5
    assert body["counts"]["raw_registered_rows"] == 5
    assert body["counts"]["with_auth"] == 4
    assert body["counts"]["pay_only_eligible"] == 3
    assert body["counts"]["pay_only_consumed"] == 1
    assert body["counts"]["pay_only_no_auth"] == 1
    assert body["counts"]["with_refresh_token"] == 1
    assert body["counts"]["rt_missing"] == 2
    assert body["counts"]["rt_processed"] == 1
    assert body["counts"]["rt_cooldown"] == 1
    assert body["counts"]["rt_dead"] == 1

    by_email = {acc["email"]: acc for acc in body["accounts"]}
    assert by_email["paid@example.com"]["pay_state"] == "consumed"
    assert by_email["retry@example.com"]["pay_state"] == "reusable"
    assert by_email["retry@example.com"]["rt_state"] == "cooldown"
    assert by_email["retry@example.com"]["can_backfill_rt"] is False
    assert by_email["noauth@example.com"]["pay_state"] == "no_auth"
    assert by_email["hasrt@example.com"]["rt_state"] == "has_rt"
    assert by_email["dead@example.com"]["rt_state"] == "dead"
    # 新字段：每个 item 都暴露 id 和 last_check_*
    for acc in body["accounts"]:
        assert "id" in acc and isinstance(acc["id"], int)
        assert acc["last_check_status"] == ""
        assert acc["last_check_at"] == 0


def test_inventory_keeps_unknown_transient_rt_failures_retryable(client):
    _login(client)
    db = get_db()
    db.clear_runtime_data()
    db.add_registered_account({
        "ts": "2026-05-12T13:00:00+00:00",
        "email": "retryable@example.com",
        "session_token": "sess",
        "access_token": "at",
        "device_id": "dev",
    })
    db.set_oauth_status(
        "retryable@example.com",
        "transient_failed",
        "unknown",
        datetime.now(timezone.utc).isoformat(),
    )

    r = client.get("/api/inventory/accounts")
    assert r.status_code == 200
    body = r.json()

    account = body["accounts"][0]
    assert account["rt_state"] == "retryable"
    assert account["can_backfill_rt"] is True
    assert body["counts"]["rt_retryable"] == 1
    assert body["counts"]["rt_cooldown"] == 0


def test_inventory_keeps_token_exchange_network_failures_retryable(client):
    _login(client)
    db = get_db()
    db.clear_runtime_data()
    db.add_registered_account({
        "ts": "2026-05-12T13:00:00+00:00",
        "email": "token-retry@example.com",
        "session_token": "sess",
        "access_token": "at",
        "device_id": "dev",
    })
    db.set_oauth_status(
        "token-retry@example.com",
        "transient_failed",
        "token_exchange_network",
        datetime.now(timezone.utc).isoformat(),
    )

    r = client.get("/api/inventory/accounts")
    assert r.status_code == 200
    body = r.json()

    account = body["accounts"][0]
    assert account["rt_state"] == "retryable"
    assert account["can_backfill_rt"] is True
    assert body["counts"]["rt_retryable"] == 1
    assert body["counts"]["rt_cooldown"] == 0


def test_inventory_exposes_bound_phone_for_email_account(client):
    _login(client)
    db = get_db()
    db.clear_runtime_data()
    db.add_registered_account({
        "email": "bound-phone@example.com",
        "session_token": "sess",
        "access_token": "at",
        "phone_number": "+15813448407",
    })

    r = client.get("/api/inventory/accounts")

    assert r.status_code == 200
    account = r.json()["accounts"][0]
    assert account["email"] == "bound-phone@example.com"
    assert account["account_identifier_type"] == "email"
    assert account["phone_number"] == "+15813448407"


def test_delete_requires_auth(client):
    r = client.post("/api/inventory/accounts/delete", json={"ids": [1]})
    assert r.status_code == 401


def test_delete_rejects_empty_ids(client):
    _login(client)
    r = client.post("/api/inventory/accounts/delete", json={"ids": []})
    assert r.status_code == 400


def test_delete_hard_deletes_accounts(client):
    _login(client)
    db = get_db()
    db.clear_runtime_data()
    db.add_registered_account({"email": "a@x.com", "session_token": "s1"})
    db.add_registered_account({"email": "b@x.com", "session_token": "s2"})
    db.add_registered_account({"email": "c@x.com", "session_token": "s3"})
    rows = db.iter_registered_accounts()
    ids = [r["id"] for r in rows[:2]]
    r = client.post("/api/inventory/accounts/delete", json={"ids": ids})
    assert r.status_code == 200
    assert r.json() == {"deleted": 2, "requested": 2}
    remaining = [r["email"] for r in db.iter_registered_accounts()]
    assert remaining == ["c@x.com"]


def test_mark_plus_records_manual_payment_success(client):
    _login(client)
    db = get_db()
    db.clear_runtime_data()
    db.add_registered_account({"email": "free@x.com", "session_token": "s1"})
    account_id = db.iter_registered_accounts()[0]["id"]

    r = client.post("/api/inventory/accounts/mark-plus", json={"id": account_id})

    assert r.status_code == 200
    assert r.json()["plan_tag"] == "plus"
    body = client.get("/api/inventory/accounts").json()
    account = body["accounts"][0]
    assert account["email"] == "free@x.com"
    assert account["plan_tag"] == "plus"
    assert account["pay_state"] == "consumed"
    assert body["counts"]["pay_only_consumed"] == 1


def test_check_requires_auth(client):
    r = client.post("/api/inventory/accounts/check", json={"ids": [1]})
    assert r.status_code == 401


def test_check_rejects_empty_ids(client):
    _login(client)
    r = client.post("/api/inventory/accounts/check", json={"ids": []})
    assert r.status_code == 400


def test_check_persists_results(client, monkeypatch):
    _login(client)
    db = get_db()
    db.clear_runtime_data()
    db.add_registered_account({"email": "valid@x.com", "session_token": "s1"})
    db.add_registered_account({"email": "invalid@x.com", "session_token": "s2"})
    db.add_registered_account({"email": "unknown@x.com", "session_token": "s3"})

    # mock the validator so tests don't hit chatgpt.com
    def fake(account, **kwargs):
        email = account.get("email", "")
        if email.startswith("valid"):
            return ("valid", "ok")
        if email.startswith("invalid"):
            return ("invalid", "http 403")
        return ("unknown", "timeout")
    monkeypatch.setattr("webui.backend.account_validator.validate_account", fake)

    ids = [r["id"] for r in db.iter_registered_accounts()]
    r = client.post("/api/inventory/accounts/check", json={"ids": ids})
    assert r.status_code == 200
    body = r.json()
    assert body["summary"] == {"total": 3, "valid": 1, "invalid": 1, "unknown": 1}

    # results persisted
    by_email = {a["email"]: a for a in db.iter_registered_accounts()}
    assert by_email["valid@x.com"]["last_check_status"] == "valid"
    assert by_email["invalid@x.com"]["last_check_status"] == "invalid"
    assert by_email["unknown@x.com"]["last_check_status"] == "unknown"
    assert by_email["valid@x.com"]["last_check_at"] > 0


def _fake_jwt(payload: dict) -> str:
    """Build a lightweight JWT-shaped token so export tests can exercise decoding."""
    def encode(part: dict) -> str:
        raw = json.dumps(part, separators=(",", ":")).encode()
        return base64.urlsafe_b64encode(raw).decode().rstrip("=")

    return f"{encode({'alg': 'none'})}.{encode(payload)}.sig"


def test_export_cpa_exports_refresh_token_accounts_as_ndjson_txt(client):
    _login(client)
    db = get_db()
    db.clear_runtime_data()
    access_token = _fake_jwt({
        "exp": 1893456000,
        "https://api.openai.com/auth": {"chatgpt_account_id": "acct-cpa-123"},
    })
    db.add_registered_account({
        "ts": "2026-05-03T04:00:00+00:00",
        "email": "hasrt@example.com",
        "password": "pw-1",
        "access_token": access_token,
        "id_token": "id-token-1",
        "refresh_token": "rt-hasrt",
    })
    db.add_registered_account({
        "ts": "2026-05-03T05:00:00+00:00",
        "email": "nort@example.com",
        "password": "pw-2",
        "access_token": "at-no-rt",
    })

    r = client.post("/api/inventory/accounts/export-cpa", json={"ids": []})

    assert r.status_code == 200
    assert r.headers["content-type"].startswith("text/plain")
    assert "cpa-accounts-" in r.headers["content-disposition"]
    lines = [line for line in r.text.splitlines() if line.strip()]
    assert len(lines) == 2
    by_email = {json.loads(line)["email"]: json.loads(line) for line in lines}
    item = by_email["hasrt@example.com"]
    assert item["email"] == "hasrt@example.com"
    assert item["outlook_email"] == "hasrt@example.com"
    assert item["oai_password"] == "pw-1"
    assert item["refresh_token"] == "rt-hasrt"
    assert item["access_token"] == access_token
    assert item["account_id"] == "acct-cpa-123"
    assert item["expired"] == "2030-01-01T00:00:00Z"
    assert item["type"] == "codex"
    assert item["status"] == "success"
    assert by_email["nort@example.com"]["refresh_token"] == ""
    assert by_email["nort@example.com"]["access_token"] == "at-no-rt"


def test_export_cpa_exports_access_token_only_accounts_with_empty_refresh_token(client):
    _login(client)
    db = get_db()
    db.clear_runtime_data()
    access_token = _fake_jwt({
        "exp": 1893456000,
        "https://api.openai.com/auth": {"chatgpt_account_id": "acct-access-only"},
    })
    db.add_registered_account({
        "email": "access-only@example.com",
        "password": "pw-access",
        "access_token": access_token,
        "id_token": "id-access",
    })

    r = client.post("/api/inventory/accounts/export-cpa", json={"ids": []})

    assert r.status_code == 200
    item = json.loads(r.text.strip())
    assert item["email"] == "access-only@example.com"
    assert item["refresh_token"] == ""
    assert item["access_token"] == access_token
    assert item["account_id"] == "acct-access-only"


def test_export_cpa_selected_inventory_row_uses_latest_refresh_token_for_same_email(client):
    _login(client)
    db = get_db()
    db.clear_runtime_data()
    db.add_registered_account({
        "ts": "2026-05-03T04:00:00+00:00",
        "email": "same@example.com",
        "password": "old-pw",
        "refresh_token": "rt-old",
    })
    db.add_registered_account({
        "ts": "2026-05-03T05:00:00+00:00",
        "email": "same@example.com",
        "password": "new-pw",
    })
    latest_id = db.iter_registered_accounts()[-1]["id"]

    r = client.post("/api/inventory/accounts/export-cpa", json={"ids": [latest_id]})

    assert r.status_code == 200
    item = json.loads(r.text.strip())
    assert item["email"] == "same@example.com"
    assert item["refresh_token"] == "rt-old"
    assert item["oai_password"] == "old-pw"


def test_export_sub2api_exports_common_token_aliases(client):
    _login(client)
    db = get_db()
    db.clear_runtime_data()
    access_token = _fake_jwt({
        "https://api.openai.com/auth": {"chatgpt_account_id": "acct-sub2api-123"},
    })
    db.add_registered_account({
        "email": "sub@example.com",
        "password": "pw-sub",
        "access_token": access_token,
        "id_token": "id-sub",
        "refresh_token": "rt-sub",
    })

    r = client.post("/api/inventory/accounts/export-sub2api", json={"ids": []})

    assert r.status_code == 200
    assert "sub2api-accounts-" in r.headers["content-disposition"]
    item = json.loads(r.text.strip())
    assert item["email"] == "sub@example.com"
    assert item["password"] == "pw-sub"
    assert item["refresh_token"] == "rt-sub"
    assert item["refreshToken"] == "rt-sub"
    assert item["access_token"] == access_token
    assert item["accessToken"] == access_token
    assert item["id_token"] == "id-sub"
    assert item["idToken"] == "id-sub"
    assert item["account_id"] == "acct-sub2api-123"
    assert item["accountId"] == "acct-sub2api-123"


def test_export_sub2api_exports_access_token_only_accounts_with_empty_refresh_token(client):
    _login(client)
    db = get_db()
    db.clear_runtime_data()
    access_token = _fake_jwt({
        "https://api.openai.com/auth": {"chatgpt_account_id": "acct-sub-access-only"},
    })
    db.add_registered_account({
        "email": "sub-access-only@example.com",
        "access_token": access_token,
        "id_token": "id-sub-access",
    })

    r = client.post("/api/inventory/accounts/export-sub2api", json={"ids": []})

    assert r.status_code == 200
    item = json.loads(r.text.strip())
    assert item["email"] == "sub-access-only@example.com"
    assert item["refresh_token"] == ""
    assert item["refreshToken"] == ""
    assert item["access_token"] == access_token
    assert item["accessToken"] == access_token


def test_export_credentials_refreshes_current_access_token_as_txt_json_lines(client, monkeypatch):
    _login(client)
    db = get_db()
    db.clear_runtime_data()
    import webui.backend.routes.inventory as inventory_route

    fresh_access = _fake_jwt({
        "exp": 1893456000,
        "https://api.openai.com/auth": {"chatgpt_account_id": "acct-creds-123"},
    })
    fresh_id = _fake_jwt({"exp": 1893456001})
    db.add_registered_account({
        "email": "creds@example.com",
        "access_token": "stale-access",
        "refresh_token": "rt-old",
    })

    def fake_exchange(refresh_token):
        assert refresh_token == "rt-old"
        return {
            "access_token": fresh_access,
            "id_token": fresh_id,
            "refresh_token": "rt-new",
            "expires_in": 3600,
        }

    monkeypatch.setattr(inventory_route, "_exchange_refresh_token_for_export", fake_exchange, raising=False)

    r = client.post("/api/inventory/accounts/export-credentials", json={"ids": []})

    assert r.status_code == 200
    disposition = r.headers["content-disposition"]
    assert "credentials-accounts-" in disposition
    assert ".txt" in disposition
    assert r.headers["x-export-count"] == "1"
    item = json.loads(r.text.strip())
    assert item == {
        "email": "creds@example.com",
        "refresh_token": "rt-new",
        "access_token": fresh_access,
        "expires_at": "2030-01-01T00:00:00Z",
        "chatgpt_account_id": "acct-creds-123",
        "id_token": fresh_id,
    }


def test_export_credentials_uses_stored_access_token_when_refresh_token_missing(client, monkeypatch):
    _login(client)
    db = get_db()
    db.clear_runtime_data()
    import webui.backend.routes.inventory as inventory_route

    access_token = _fake_jwt({
        "exp": 1893456000,
        "https://api.openai.com/auth": {"chatgpt_account_id": "acct-stored-access"},
    })
    id_token = _fake_jwt({"exp": 1893456001})
    db.add_registered_account({
        "email": "stored-access@example.com",
        "access_token": access_token,
        "id_token": id_token,
    })

    def fail_exchange(refresh_token):
        raise AssertionError("access-token-only exports must not exchange refresh_token")

    monkeypatch.setattr(inventory_route, "_exchange_refresh_token_for_export", fail_exchange, raising=False)

    r = client.post("/api/inventory/accounts/export-credentials", json={"ids": []})

    assert r.status_code == 200
    assert r.headers["x-export-count"] == "1"
    item = json.loads(r.text.strip())
    assert item == {
        "email": "stored-access@example.com",
        "refresh_token": "",
        "access_token": access_token,
        "expires_at": "2030-01-01T00:00:00Z",
        "chatgpt_account_id": "acct-stored-access",
        "id_token": id_token,
    }


def test_export_credentials_falls_back_to_stored_workspace_id_when_token_claim_missing(client, monkeypatch):
    _login(client)
    db = get_db()
    db.clear_runtime_data()
    import webui.backend.routes.inventory as inventory_route

    access_token = _fake_jwt({
        "exp": 1893456000,
        "https://api.openai.com/auth": {"user_id": "user-123"},
    })
    id_token = _fake_jwt({
        "exp": 1893456001,
        "organizations": [{"id": "org-personal", "is_default": True}],
    })
    db.add_registered_account({
        "email": "workspace-fallback@example.com",
        "access_token": access_token,
        "id_token": id_token,
        "workspace_id": "ws-fallback-123",
    })

    def fail_exchange(refresh_token):
        raise AssertionError("access-token-only exports must not exchange refresh_token")

    monkeypatch.setattr(inventory_route, "_exchange_refresh_token_for_export", fail_exchange, raising=False)

    r = client.post("/api/inventory/accounts/export-credentials", json={"ids": []})

    assert r.status_code == 200
    assert r.headers["x-export-count"] == "1"
    item = json.loads(r.text.strip())
    assert item == {
        "email": "workspace-fallback@example.com",
        "refresh_token": "",
        "access_token": access_token,
        "expires_at": "2030-01-01T00:00:00Z",
        "chatgpt_account_id": "ws-fallback-123",
        "id_token": id_token,
    }


def test_export_credentials_fetches_and_persists_workspace_id_when_token_claim_missing(client, monkeypatch):
    _login(client)
    db = get_db()
    db.clear_runtime_data()
    import webui.backend.routes.inventory as inventory_route

    access_token = _fake_jwt({
        "exp": 1893456000,
        "https://api.openai.com/auth": {"user_id": "user-123"},
    })
    db.add_registered_account({
        "email": "missing-workspace@example.com",
        "access_token": access_token,
    })

    def fake_fetch(access):
        assert access == access_token
        return "acct-from-me"

    monkeypatch.setattr(inventory_route, "_fetch_account_id_with_bearer", fake_fetch, raising=False)

    r = client.post("/api/inventory/accounts/export-credentials", json={"ids": []})

    assert r.status_code == 200
    item = json.loads(r.text.strip())
    assert item["chatgpt_account_id"] == "acct-from-me"
    assert db.find_latest_registered_account("missing-workspace@example.com")["workspace_id"] == "acct-from-me"


def test_export_credentials_falls_back_to_stored_access_when_refresh_exchange_fails(client, monkeypatch):
    _login(client)
    db = get_db()
    db.clear_runtime_data()
    import webui.backend.routes.inventory as inventory_route

    access_token = _fake_jwt({
        "exp": 1893456000,
        "https://api.openai.com/auth": {"user_id": "user-123"},
    })
    db.add_registered_account({
        "email": "rt-fails-access-current@example.com",
        "access_token": access_token,
        "refresh_token": "rt-stored",
    })

    def fail_exchange(refresh_token):
        assert refresh_token == "rt-stored"
        raise RuntimeError("refresh_token 交换失败")

    monkeypatch.setattr(inventory_route, "_exchange_refresh_token_for_export", fail_exchange, raising=False)
    monkeypatch.setattr(inventory_route, "_fetch_account_id_with_bearer", lambda access: "acct-fallback", raising=False)

    r = client.post("/api/inventory/accounts/export-credentials", json={"ids": []})

    assert r.status_code == 200
    assert r.headers["x-export-count"] == "1"
    item = json.loads(r.text.strip())
    assert item["email"] == "rt-fails-access-current@example.com"
    assert item["refresh_token"] == "rt-stored"
    assert item["access_token"] == access_token
    assert item["chatgpt_account_id"] == "acct-fallback"


def test_export_credentials_fetches_workspace_id_with_cookie_when_bearer_fails(client, monkeypatch):
    _login(client)
    db = get_db()
    db.clear_runtime_data()
    import webui.backend.routes.inventory as inventory_route

    access_token = _fake_jwt({
        "exp": 1893456000,
        "https://api.openai.com/auth": {"user_id": "user-123"},
    })
    db.add_registered_account({
        "email": "cookie-fallback@example.com",
        "access_token": access_token,
        "session_token": "sess-cookie",
        "cookie_header": "cookie=value",
    })

    monkeypatch.setattr(
        inventory_route,
        "_fetch_account_id_with_bearer",
        lambda _access: (_ for _ in ()).throw(RuntimeError("bearer failed")),
        raising=False,
    )
    monkeypatch.setattr(
        inventory_route,
        "_fetch_account_id_with_cookie",
        lambda account: "acct-cookie",
        raising=False,
    )

    r = client.post("/api/inventory/accounts/export-credentials", json={"ids": []})

    assert r.status_code == 200
    item = json.loads(r.text.strip())
    assert item["chatgpt_account_id"] == "acct-cookie"


def test_export_credentials_reports_last_failure_when_all_rows_skip(client, monkeypatch):
    _login(client)
    db = get_db()
    db.clear_runtime_data()
    import webui.backend.routes.inventory as inventory_route

    db.add_registered_account({
        "email": "all-fail@example.com",
        "refresh_token": "rt-bad",
    })

    monkeypatch.setattr(
        inventory_route,
        "_exchange_refresh_token_for_export",
        lambda _rt: (_ for _ in ()).throw(RuntimeError("rt exchange exploded")),
        raising=False,
    )

    r = client.post("/api/inventory/accounts/export-credentials", json={"ids": []})

    assert r.status_code == 400
    assert "rt exchange exploded" in r.json()["detail"]
