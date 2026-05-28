import pytest
from webui.backend.db import Database


@pytest.fixture
def db(tmp_path):
    return Database(tmp_path / "test.db")


def test_create_and_verify_user(db):
    db.create_user("admin", "secret")
    assert db.verify_user("admin", "secret") is True
    assert db.verify_user("admin", "wrong") is False
    assert db.verify_user("nobody", "secret") is False


def test_user_count_distinguishes_uninitialized(db):
    assert db.user_count() == 0
    db.create_user("admin", "secret")
    assert db.user_count() == 1


def test_session_create_lookup_delete(db):
    db.create_user("admin", "secret")
    sid = db.create_session("admin")
    assert db.lookup_session(sid) == "admin"
    db.delete_session(sid)
    assert db.lookup_session(sid) is None


def test_session_expires(db, monkeypatch):
    import webui.backend.db as db_mod
    db.create_user("admin", "secret")
    times = [1000.0]
    monkeypatch.setattr(db_mod.time, "time", lambda: times[0])
    sid = db.create_session("admin", ttl_s=60)
    times[0] = 1061.0  # past TTL
    assert db.lookup_session(sid) is None


def test_clear_runtime_data_preserves_durable_runtime_config(db):
    db.set_runtime_json("secrets", {"cloudflare": {"api_token": "tok"}})
    db.set_runtime_json("wizard_state", {"current_step": 4, "answers": {}})
    db.set_runtime_json("wa_settings", {"engine": "baileys"})
    db.set_runtime_json("wa_session_snapshot", {"data": "snapshot"})
    db.set_runtime_json("daemon_state", {"old": True})
    db.set_runtime_json("wa_state", {"latest": {"otp": "123456"}})
    db.add_registered_account({"email": "a@example.com", "session_token": "sess"})
    db.add_card_result({"chatgpt_email": "a@example.com", "status": "succeeded"})

    db.clear_runtime_data()

    assert db.iter_registered_accounts() == []
    assert db.iter_card_results() == []
    assert db.get_runtime_json("secrets", {})["cloudflare"]["api_token"] == "tok"
    assert db.get_runtime_json("wizard_state", {})["current_step"] == 4
    assert db.get_runtime_json("wa_settings", {})["engine"] == "baileys"
    assert db.get_runtime_json("wa_session_snapshot", {})["data"] == "snapshot"
    assert db.get_runtime_json("daemon_state", {}) == {}
    assert db.get_runtime_json("wa_state", {}) == {}


def test_registered_account_preserves_phone_identity(db):
    db.add_registered_account({
        "email": "bound@hotmail.com",
        "password": "secret-pass",
        "session_token": "sess",
        "access_token": "at",
        "signup_method": "phone",
        "account_identifier_type": "phone",
        "account_identifier": "+447700900123",
        "phone_number": "+447700900123",
        "phone_activation_id": "act-123",
        "phone_country_id": 16,
        "phone_country_label": "United Kingdom",
    })

    row = db.find_latest_registered_account_by_identifier("+447700900123")

    assert row["email"] == "bound@hotmail.com"
    assert row["signup_method"] == "phone"
    assert row["account_identifier_type"] == "phone"
    assert row["account_identifier"] == "+447700900123"
    assert row["phone_number"] == "+447700900123"
    assert row["phone_activation_id"] == "act-123"
    assert row["phone_country_id"] == "16"
    assert row["phone_country_label"] == "United Kingdom"
    assert row["bound_email"] == "bound@hotmail.com"


def test_registered_account_persists_workspace_id(db):
    db.add_registered_account({
        "email": "workspace@example.com",
        "session_token": "sess",
        "workspace_id": "ws-stored-123",
    })

    row = db.find_latest_registered_account("workspace@example.com")

    assert row["workspace_id"] == "ws-stored-123"


def test_update_registered_account_bound_phone_for_email_account(db):
    db.add_registered_account({
        "email": "bound-phone@example.com",
        "session_token": "sess",
    })
    row = db.find_latest_registered_account("bound-phone@example.com")

    assert db.update_registered_account_phone_number(row["id"], "+15813448407") is True

    updated = db.find_latest_registered_account("bound-phone@example.com")
    assert updated["signup_method"] == "email"
    assert updated["account_identifier_type"] == "email"
    assert updated["phone_number"] == "+15813448407"


def test_update_latest_registered_account_auth_tokens_preserves_refresh_token(db):
    db.add_registered_account({
        "email": "auth@example.com",
        "session_token": "old-session",
        "access_token": "",
        "device_id": "old-device",
        "refresh_token": "rt-existing",
    })
    existing = db.find_latest_registered_account("auth@example.com")

    row_id = db.update_latest_registered_account_auth_tokens("auth@example.com", {
        "access_token": "new-access",
        "session_token": "new-session",
        "device_id": "new-device",
        "cookie_header": "oai-did=new-device",
    }, "email")

    updated = db.get_registered_account(row_id)
    assert row_id == existing["id"]
    assert updated["access_token"] == "new-access"
    assert updated["session_token"] == "new-session"
    assert updated["device_id"] == "new-device"
    assert updated["cookie_header"] == "oai-did=new-device"
    assert updated["refresh_token"] == "rt-existing"
    assert len(db.iter_registered_accounts()) == 1


def test_update_latest_registered_account_auth_tokens_updates_workspace_id(db):
    db.add_registered_account({
        "email": "workspace-auth@example.com",
        "session_token": "old-session",
    })

    row_id = db.update_latest_registered_account_auth_tokens("workspace-auth@example.com", {
        "access_token": "new-access",
        "workspace_id": "ws-auth-456",
    }, "email")

    updated = db.get_registered_account(row_id)
    assert updated["workspace_id"] == "ws-auth-456"


def test_upsert_external_registered_email_refresh_token_inserts_new_account(db):
    row_id = db.upsert_external_registered_email_refresh_token(
        "External@iCloud.com",
        "zdl6630441..",
        "rt-external",
    )

    row = db.get_registered_account(row_id)
    assert row["email"] == "external@icloud.com"
    assert row["signup_method"] == "email"
    assert row["account_identifier_type"] == "email"
    assert row["account_identifier"] == "external@icloud.com"
    assert row["password"] == "zdl6630441.."
    assert row["refresh_token"] == "rt-external"


def test_upsert_external_registered_email_refresh_token_updates_latest_account(db):
    db.add_registered_account({
        "email": "external@icloud.com",
        "password": "old",
        "session_token": "sess",
    })
    existing = db.find_latest_registered_account("external@icloud.com")

    row_id = db.upsert_external_registered_email_refresh_token(
        "external@icloud.com",
        "zdl6630441..",
        "rt-new",
    )

    rows = db.iter_registered_accounts()
    updated = db.get_registered_account(row_id)
    assert row_id == existing["id"]
    assert len(rows) == 1
    assert updated["session_token"] == "sess"
    assert updated["password"] == "zdl6630441.."
    assert updated["refresh_token"] == "rt-new"
