from webui.backend import outlook_otp_config
from webui.backend.db import get_db


def test_parse_outlook_accounts_text_accepts_four_part_rows():
    rows = outlook_otp_config.parse_accounts_text(
        "person@outlook.com----pass----client-id----refresh-token\n"
        "# ignored\n"
        "other@hotmail.com----pw----client-2----token-2"
    )

    assert rows == [
        {
            "email": "person@outlook.com",
            "password": "pass",
            "client_id": "client-id",
            "refresh_token": "refresh-token",
            "status": "available",
            "attempts": 0,
            "last_error": "",
        },
        {
            "email": "other@hotmail.com",
            "password": "pw",
            "client_id": "client-2",
            "refresh_token": "token-2",
            "status": "available",
            "attempts": 0,
            "last_error": "",
        },
    ]


def test_sync_from_answers_accepts_icloud_source(tmp_path, monkeypatch):
    monkeypatch.setenv("WEBUI_DATA_DIR", str(tmp_path))
    get_db().delete_runtime_key(outlook_otp_config.RUNTIME_KEY)

    state = outlook_otp_config.sync_from_answers({
        "cloudflare_kv": {
            "otp_source": "icloud",
            "outlook_accounts_text": "ignored@outlook.com----pw----client----rt",
        },
    })

    assert state["source"] == "icloud"
    assert state["enabled"] is True
    assert state["accounts"] == []
    assert outlook_otp_config.is_enabled() is False
    assert outlook_otp_config.is_icloud_enabled() is True


def test_outlook_account_consumption_states(tmp_path, monkeypatch):
    monkeypatch.setenv("WEBUI_DATA_DIR", str(tmp_path))
    get_db().delete_runtime_key(outlook_otp_config.RUNTIME_KEY)
    outlook_otp_config.save_accounts_text(
        "person@outlook.com----pass----client-id----refresh-token",
        enabled=True,
    )

    account = outlook_otp_config.checkout_account()

    assert account["email"] == "person@outlook.com"
    state = outlook_otp_config.load_state()
    assert state["accounts"][0]["status"] == "in_use"
    assert state["accounts"][0]["attempts"] == 1

    outlook_otp_config.release_account("person@outlook.com", success=False, error="registration failed")
    state = outlook_otp_config.load_state()
    assert state["accounts"][0]["status"] == "available"
    assert state["accounts"][0]["last_error"] == "registration failed"

    account = outlook_otp_config.checkout_account()
    assert account["email"] == "person@outlook.com"
    outlook_otp_config.release_account("person@outlook.com", success=True)
    state = outlook_otp_config.load_state()
    assert state["accounts"][0]["status"] == "used"


def test_checkout_skips_used_and_failed_accounts(tmp_path, monkeypatch):
    monkeypatch.setenv("WEBUI_DATA_DIR", str(tmp_path))
    get_db().delete_runtime_key(outlook_otp_config.RUNTIME_KEY)
    outlook_otp_config.save_state({
        "enabled": True,
        "accounts": [
            {"email": "used@outlook.com", "status": "used"},
            {"email": "failed@outlook.com", "status": "failed"},
            {
                "email": "next@outlook.com",
                "password": "pw",
                "client_id": "client",
                "refresh_token": "token",
                "status": "available",
            },
        ],
    })

    account = outlook_otp_config.checkout_account()

    assert account["email"] == "next@outlook.com"


def test_checkout_skips_accounts_already_paid_in_runtime_db(tmp_path, monkeypatch):
    monkeypatch.setenv("WEBUI_DATA_DIR", str(tmp_path))
    db = get_db()
    db.clear_runtime_data()
    get_db().delete_runtime_key(outlook_otp_config.RUNTIME_KEY)
    outlook_otp_config.save_accounts_text(
        "paid@outlook.com----pass----client-id----refresh-token\n"
        "next@outlook.com----pw----client-2----token-2",
        enabled=True,
    )
    db.add_card_result({
        "status": "succeeded",
        "chatgpt_email": "paid@outlook.com",
    })

    account = outlook_otp_config.checkout_account()

    assert account["email"] == "next@outlook.com"
    state = outlook_otp_config.load_state()
    assert state["accounts"][0]["status"] == "used"
    assert state["accounts"][0]["last_error"] == "already paid"
    assert state["accounts"][1]["status"] == "in_use"


def test_checkout_skips_accounts_already_registered_without_rt(tmp_path, monkeypatch):
    monkeypatch.setenv("WEBUI_DATA_DIR", str(tmp_path))
    db = get_db()
    db.clear_runtime_data()
    get_db().delete_runtime_key(outlook_otp_config.RUNTIME_KEY)
    outlook_otp_config.save_accounts_text(
        "registered@outlook.com----pass----client-id----refresh-token\n"
        "next@outlook.com----pw----client-2----token-2",
        enabled=True,
    )
    db.add_registered_account({
        "email": "registered@outlook.com",
        "password": "pw",
        "refresh_token": "",
    })

    account = outlook_otp_config.checkout_account()

    assert account["email"] == "next@outlook.com"
    state = outlook_otp_config.load_state()
    assert state["accounts"][0]["status"] == "used"
    assert state["accounts"][0]["last_error"] == "already registered"
    assert state["accounts"][1]["status"] == "in_use"


def test_available_count_excludes_already_paid_accounts(tmp_path, monkeypatch):
    monkeypatch.setenv("WEBUI_DATA_DIR", str(tmp_path))
    db = get_db()
    db.clear_runtime_data()
    get_db().delete_runtime_key(outlook_otp_config.RUNTIME_KEY)
    outlook_otp_config.save_accounts_text(
        "paid@outlook.com----pass----client-id----refresh-token\n"
        "next@outlook.com----pw----client-2----token-2",
        enabled=True,
    )
    db.add_pipeline_result({
        "registration": {"email": "paid@outlook.com"},
        "payment": {"status": "succeeded", "email": "paid@outlook.com"},
    })

    assert outlook_otp_config.available_count() == 1


def test_release_marks_permanent_account_failure_as_failed(tmp_path, monkeypatch):
    monkeypatch.setenv("WEBUI_DATA_DIR", str(tmp_path))
    get_db().delete_runtime_key(outlook_otp_config.RUNTIME_KEY)
    outlook_otp_config.save_accounts_text(
        "person@outlook.com----pass----client-id----refresh-token",
        enabled=True,
    )
    outlook_otp_config.checkout_account()

    outlook_otp_config.release_account(
        "person@outlook.com",
        success=False,
        error="OpenAI 认证失败: account_deactivated",
    )

    state = outlook_otp_config.load_state()
    assert state["accounts"][0]["status"] == "failed"
    assert "account_deactivated" in state["accounts"][0]["last_error"]


def test_release_marks_openai_deleted_or_deactivated_message_as_failed(tmp_path, monkeypatch):
    monkeypatch.setenv("WEBUI_DATA_DIR", str(tmp_path))
    get_db().delete_runtime_key(outlook_otp_config.RUNTIME_KEY)
    outlook_otp_config.save_accounts_text(
        "person@outlook.com----pass----client-id----refresh-token",
        enabled=True,
    )
    outlook_otp_config.checkout_account()

    outlook_otp_config.release_account(
        "person@outlook.com",
        success=False,
        error=(
            'OTP 验证失败: 403 - {"error":{"message":"You do not have an account '
            'because it has been deleted or deactivated. If you believe this was '
            'an error, please contact us through our help center at help.openai.com.",'
            '"type":"invalid_request_error"}}'
        ),
    )

    state = outlook_otp_config.load_state()
    assert state["accounts"][0]["status"] == "failed"
    assert "deleted or deactivated" in state["accounts"][0]["last_error"]


def test_release_marks_user_already_exists_as_failed(tmp_path, monkeypatch):
    monkeypatch.setenv("WEBUI_DATA_DIR", str(tmp_path))
    get_db().delete_runtime_key(outlook_otp_config.RUNTIME_KEY)
    outlook_otp_config.save_accounts_text(
        "person@outlook.com----pass----client-id----refresh-token",
        enabled=True,
    )
    outlook_otp_config.checkout_account()

    outlook_otp_config.release_account(
        "person@outlook.com",
        success=False,
        error=(
            '创建账户失败: 400 - {"error":{"message":"An account already exists '
            'for this email address, please login instead.",'
            '"code":"user_already_exists"}}'
        ),
    )

    state = outlook_otp_config.load_state()
    assert state["accounts"][0]["status"] == "failed"
    assert "user_already_exists" in state["accounts"][0]["last_error"]


def test_sync_from_answers_preserves_failed_outlook_account(tmp_path, monkeypatch):
    monkeypatch.setenv("WEBUI_DATA_DIR", str(tmp_path))
    get_db().delete_runtime_key(outlook_otp_config.RUNTIME_KEY)
    accounts_text = (
        "taken@outlook.com----pass----client-id----refresh-token\n"
        "next@outlook.com----pw----client-2----token-2"
    )
    outlook_otp_config.save_accounts_text(accounts_text, enabled=True)
    outlook_otp_config.checkout_account()
    outlook_otp_config.release_account(
        "taken@outlook.com",
        success=False,
        error='创建账户失败: {"code":"user_already_exists"}',
    )

    outlook_otp_config.sync_from_answers({
        "cloudflare_kv": {
            "otp_source": "outlook",
            "outlook_accounts_text": accounts_text,
        },
    })

    account = outlook_otp_config.checkout_account()
    state = outlook_otp_config.load_state()
    assert account["email"] == "next@outlook.com"
    assert state["accounts"][0]["status"] == "failed"
    assert "user_already_exists" in state["accounts"][0]["last_error"]


def test_release_marks_invalid_refresh_token_as_failed(tmp_path, monkeypatch):
    monkeypatch.setenv("WEBUI_DATA_DIR", str(tmp_path))
    get_db().delete_runtime_key(outlook_otp_config.RUNTIME_KEY)
    outlook_otp_config.save_accounts_text(
        "person@outlook.com----pass----client-id----refresh-token",
        enabled=True,
    )
    outlook_otp_config.checkout_account()

    outlook_otp_config.release_account(
        "person@outlook.com",
        success=False,
        error="Outlook OAuth 刷新 access_token 失败: invalid_grant AADSTS70000 refresh_token is not valid",
    )

    state = outlook_otp_config.load_state()
    assert state["accounts"][0]["status"] == "failed"
    assert "invalid_grant" in state["accounts"][0]["last_error"]


def test_release_failure_does_not_resurrect_failed_account(tmp_path, monkeypatch):
    monkeypatch.setenv("WEBUI_DATA_DIR", str(tmp_path))
    get_db().delete_runtime_key(outlook_otp_config.RUNTIME_KEY)
    outlook_otp_config.save_state({
        "source": "outlook",
        "enabled": True,
        "accounts": [{
            "email": "person@outlook.com",
            "password": "pw",
            "client_id": "client-id",
            "refresh_token": "refresh-token",
            "status": "failed",
            "last_error": "invalid_grant",
        }],
    })

    outlook_otp_config.release_account(
        "person@outlook.com",
        success=False,
        error="注册失败 (exit=1): child traceback",
    )

    state = outlook_otp_config.load_state()
    assert state["accounts"][0]["status"] == "failed"
    assert "注册失败" in state["accounts"][0]["last_error"]
