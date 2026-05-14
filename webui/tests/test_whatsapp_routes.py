import time


def _login(client):
    client.post("/api/setup", json={"username": "admin", "password": "hunter2hunter2"})
    client.post("/api/login", json={"username": "admin", "password": "hunter2hunter2"})


def test_whatsapp_status_requires_auth(client):
    r = client.get("/api/whatsapp/status")
    assert r.status_code == 401


def test_whatsapp_status_authed(client, monkeypatch):
    _login(client)

    from webui.backend import wa_relay
    monkeypatch.setattr(wa_relay, "status", lambda: {"running": False, "status": "stopped"})

    r = client.get("/api/whatsapp/status")
    assert r.status_code == 200
    assert r.json()["status"] == "stopped"


def test_whatsapp_start_calls_relay(client, monkeypatch):
    _login(client)

    from webui.backend import wa_relay
    calls = []

    def fake_start(mode="qr", pairing_phone="", engine=""):
        calls.append((mode, pairing_phone, engine))
        return {"running": True, "status": "awaiting_qr_scan"}

    monkeypatch.setattr(wa_relay, "start", fake_start)

    r = client.post("/api/whatsapp/start", json={"mode": "qr", "engine": "wwebjs"})
    assert r.status_code == 200
    assert r.json()["running"] is True
    assert calls == [("qr", "", "wwebjs")]


def test_whatsapp_start_rejects_bad_engine(client):
    _login(client)

    r = client.post("/api/whatsapp/start", json={"mode": "qr", "engine": "nope"})
    assert r.status_code == 400
    assert "engine must be baileys or wwebjs" in r.json()["detail"]


def test_whatsapp_engine_aliases():
    from webui.backend import wa_relay

    assert wa_relay._normalize_engine("baileys") == "baileys"
    assert wa_relay._normalize_engine("wwebjs") == "wwebjs"
    assert wa_relay._normalize_engine("whatsapp-web.js") == "wwebjs"


def test_whatsapp_otp_url_detects_live_internal_base(monkeypatch):
    from webui.backend import wa_relay

    monkeypatch.delenv("WEBUI_INTERNAL_BASE_URL", raising=False)
    monkeypatch.setattr(
        wa_relay,
        "_candidate_internal_base_urls",
        lambda: ["http://127.0.0.1:8765", "http://127.0.0.1:8766"],
        raising=False,
    )
    monkeypatch.setattr(
        wa_relay,
        "_internal_base_is_alive",
        lambda base: base.endswith(":8766"),
        raising=False,
    )

    assert wa_relay.otp_url().startswith("http://127.0.0.1:8766/api/whatsapp/latest-otp")


def test_whatsapp_preferred_engine_persists(client, tmp_path, monkeypatch):
    _login(client)

    from webui.backend import wa_relay

    monkeypatch.setenv("WEBUI_DATA_DIR", str(tmp_path))
    wa_relay.set_preferred_engine("wwebjs")

    assert wa_relay._read_preferred_engine() == "wwebjs"
    status = wa_relay.status()
    assert status["preferred_engine"] == "wwebjs"
    assert status["engine"] == "wwebjs"


def test_whatsapp_settings_route_persists_engine(client):
    _login(client)

    r = client.post("/api/whatsapp/settings", json={"engine": "wwebjs"})
    assert r.status_code == 200
    body = r.json()
    assert body["preferred_engine"] == "wwebjs"
    assert body["engine"] == "wwebjs"


def test_whatsapp_settings_route_persists_local_listener_mode(client):
    _login(client)

    r = client.post("/api/whatsapp/settings", json={"otp_mode": "local_listener"})

    assert r.status_code == 200
    body = r.json()
    assert body["otp_mode"] == "local_listener"
    assert body["preferred_otp_mode"] == "local_listener"


def test_whatsapp_session_snapshot_roundtrip(tmp_path, monkeypatch):
    from webui.backend import wa_relay
    from webui.backend.db import get_db

    monkeypatch.setenv("WEBUI_DATA_DIR", str(tmp_path))
    db = get_db()
    db.clear_runtime_data()

    session_dir = tmp_path / "wa_session"
    nested = session_dir / "baileys-gopay"
    nested.mkdir(parents=True)
    (nested / "creds.json").write_text('{"registered":true}', encoding="utf-8")

    wa_relay._persist_session_snapshot()
    assert not session_dir.exists()
    assert db.has_runtime_key("wa_session_snapshot")

    assert wa_relay._restore_session_snapshot() is True
    assert (nested / "creds.json").read_text(encoding="utf-8") == '{"registered":true}'

    wa_relay._clear_session_snapshot()
    assert not session_dir.exists()
    assert not db.has_runtime_key("wa_session_snapshot")


def test_whatsapp_start_preserves_existing_session_without_snapshot(tmp_path, monkeypatch):
    from webui.backend import settings, wa_relay
    from webui.backend.db import get_db

    monkeypatch.setenv("WEBUI_DATA_DIR", str(tmp_path))
    get_db().clear_runtime_data()
    monkeypatch.setattr(wa_relay, "_proc", None)
    monkeypatch.setattr(wa_relay, "_purge_stale_chrome", lambda _: None)
    monkeypatch.setattr(wa_relay, "_kill_sidecar_pids", lambda *_args, **_kwargs: None, raising=False)
    monkeypatch.setattr(wa_relay, "_find_sidecar_pids", lambda: [], raising=False)
    monkeypatch.setattr(wa_relay, "internal_base_url", lambda: "http://127.0.0.1:8766")

    session_dir = tmp_path / "wa_session"
    existing = session_dir / "session-gopay" / "Default" / "Local Storage" / "leveldb" / "000003.log"
    existing.parent.mkdir(parents=True)
    existing.write_text("logged-in-session", encoding="utf-8")

    relay_dir = tmp_path / "relay"
    relay_dir.mkdir()
    (relay_dir / "index.js").write_text("// fake sidecar\n", encoding="utf-8")
    (relay_dir / "node_modules").mkdir()
    monkeypatch.setattr(settings, "WA_RELAY_DIR", relay_dir)

    class FakeProc:
        pid = 4242

        def poll(self):
            return None

    monkeypatch.setattr(wa_relay.subprocess, "Popen", lambda *_, **__: FakeProc())
    monkeypatch.setattr(wa_relay, "_read_state", lambda: {"status": "starting"})

    wa_relay.start(mode="qr", engine="wwebjs")

    assert existing.read_text(encoding="utf-8") == "logged-in-session"


def test_whatsapp_status_reports_orphan_sidecar_as_running(monkeypatch):
    from webui.backend import wa_relay

    monkeypatch.setattr(wa_relay, "_proc", None)
    monkeypatch.setattr(wa_relay, "_mode", "")
    monkeypatch.setattr(wa_relay, "_engine", "")
    monkeypatch.setattr(wa_relay, "_started_at", None)
    monkeypatch.setattr(wa_relay, "_read_preferred_engine", lambda: "wwebjs")
    monkeypatch.setattr(wa_relay, "_find_sidecar_pids", lambda: [1234], raising=False)
    monkeypatch.setattr(wa_relay, "_read_state", lambda: {
        "status": "connected",
        "engine": "wwebjs",
        "updated_at": time.time(),
    })

    status = wa_relay.status()

    assert status["running"] is True
    assert status["pid"] == 1234
    assert status["status"] == "connected"


def test_whatsapp_status_marks_stale_connected_state(monkeypatch):
    from webui.backend import wa_relay

    monkeypatch.setattr(wa_relay, "_proc", None)
    monkeypatch.setattr(wa_relay, "_mode", "")
    monkeypatch.setattr(wa_relay, "_engine", "")
    monkeypatch.setattr(wa_relay, "_started_at", None)
    monkeypatch.setattr(wa_relay, "_read_preferred_engine", lambda: "wwebjs")
    monkeypatch.setattr(wa_relay, "_find_sidecar_pids", lambda: [1234], raising=False)
    monkeypatch.setattr(wa_relay, "_read_state", lambda: {
        "status": "connected",
        "engine": "wwebjs",
        "updated_at": time.time() - wa_relay.WA_STATE_STALE_AFTER_S - 5,
    })

    status = wa_relay.status()

    assert status["running"] is True
    assert status["status"] == "stale"
    assert status["stale"] is True
    assert "heartbeat" in status["reason"]


def test_whatsapp_manual_otp_does_not_refresh_sidecar_connection_state(monkeypatch):
    from webui.backend import wa_relay

    written = {}
    monkeypatch.setattr(wa_relay, "_engine", "wwebjs")
    monkeypatch.setattr(wa_relay, "_read_preferred_engine", lambda: "wwebjs")
    monkeypatch.setattr(wa_relay, "_read_state", lambda: {
        "status": "stale",
        "updated_at": 123.0,
        "history": [],
    })
    monkeypatch.setattr(wa_relay, "_write_state", lambda data: written.update(data))

    item = wa_relay.submit_manual_otp("123456")

    assert item["otp"] == "123456"
    assert written["status"] == "stale"
    assert written["updated_at"] == 123.0
    assert written["latest"]["source"] == "manual_webui"


def test_whatsapp_status_derives_privacy_blocked_from_placeholder(monkeypatch):
    from webui.backend import wa_relay

    monkeypatch.setattr(wa_relay, "_proc", None)
    monkeypatch.setattr(wa_relay, "_mode", "")
    monkeypatch.setattr(wa_relay, "_engine", "")
    monkeypatch.setattr(wa_relay, "_started_at", None)
    monkeypatch.setattr(wa_relay, "_read_preferred_engine", lambda: "wwebjs")
    monkeypatch.setattr(wa_relay, "_find_sidecar_pids", lambda: [1234], raising=False)
    monkeypatch.setattr(wa_relay, "_read_state", lambda: {
        "status": "connected",
        "engine": "wwebjs",
        "updated_at": time.time(),
        "latest_raw": {
            "ts": time.time(),
            "engine": "wwebjs",
            "from": "98535861162231@lid",
            "id": "raw-id",
            "type": "biz_content_placeholder",
            "text": "",
        },
    })

    status = wa_relay.status()

    assert status["status"] == "connected"
    assert status["otp_capture_blocked"] is True
    assert status["privacy_blocked"]["reason"] == "whatsapp_business_content_placeholder"
    assert status["privacy_blocked"]["type"] == "biz_content_placeholder"


def test_whatsapp_start_error_returns_400(client, monkeypatch):
    _login(client)

    from webui.backend import wa_relay
    monkeypatch.setattr(wa_relay, "start", lambda **_: (_ for _ in ()).throw(RuntimeError("boom")))

    r = client.post("/api/whatsapp/start", json={"mode": "qr"})
    assert r.status_code == 400
    assert "boom" in r.json()["detail"]


def test_whatsapp_ingest_rejects_missing_token(client):
    r = client.post("/api/whatsapp/ingest", json={"otp": "123456"})
    assert r.status_code == 403


def test_whatsapp_ingest_rejects_wrong_token(client):
    r = client.post(
        "/api/whatsapp/ingest",
        json={"otp": "123456"},
        headers={"X-WA-Relay-Token": "definitely-not-the-real-token"},
    )
    assert r.status_code == 403


def _set_otp_pending(value: bool) -> None:
    import webui.backend.runner as runner_mod
    runner_mod._otp_pending = value


def test_whatsapp_ingest_rejects_empty_otp(client):
    from webui.backend import wa_relay

    token = wa_relay.relay_token()
    _set_otp_pending(True)
    try:
        r = client.post(
            f"/api/whatsapp/ingest?token={token}",
            json={"otp": "no-digits-here"},
        )
    finally:
        _set_otp_pending(False)
    assert r.status_code == 400
    assert "OTP" in r.json()["detail"]


def test_whatsapp_ingest_rejects_when_no_otp_pending(client):
    from webui.backend import wa_relay

    token = wa_relay.relay_token()
    _set_otp_pending(False)
    r = client.post(
        "/api/whatsapp/ingest",
        json={"otp": "246810"},
        headers={"X-WA-Relay-Token": token},
    )
    assert r.status_code == 409
    assert "closed" in r.json()["detail"].lower()


def test_whatsapp_ingest_stores_otp_for_latest_endpoint(client):
    from webui.backend import wa_relay

    token = wa_relay.relay_token()
    _set_otp_pending(True)
    try:
        r = client.post(
            "/api/whatsapp/ingest",
            json={"otp": "246810"},
            headers={"X-WA-Relay-Token": token},
        )
    finally:
        _set_otp_pending(False)
    assert r.status_code == 200
    body = r.json()
    assert body["ok"] is True
    assert body["item"]["otp"] == "246810"

    r2 = client.get(f"/api/whatsapp/latest-otp?token={token}")
    assert r2.status_code == 200
    assert r2.json()["otp"] == "246810"


def test_whatsapp_latest_otp_reports_stopped_listener_for_gopay(client, monkeypatch):
    from webui.backend import wa_relay

    token = wa_relay.relay_token()
    monkeypatch.setattr(wa_relay, "latest_otp", lambda since=0.0: None)
    monkeypatch.setattr(wa_relay, "status", lambda: {
        "status": "stopped",
        "otp_capture_blocked": False,
    })

    r = client.get(f"/api/whatsapp/latest-otp?token={token}&since={time.time()}")

    assert r.status_code == 200
    body = r.json()
    assert body["manual_required"] is True
    assert body["relay_status"] == "stopped"
    assert "WhatsApp listener is stopped" in body["message"]


def test_whatsapp_latest_otp_reports_current_privacy_block_for_gopay(client, monkeypatch):
    from webui.backend import wa_relay

    now = time.time()
    token = wa_relay.relay_token()
    monkeypatch.setattr(wa_relay, "latest_otp", lambda since=0.0: None)
    monkeypatch.setattr(wa_relay, "status", lambda: {
        "status": "connected",
        "otp_capture_blocked": True,
        "privacy_blocked": {
            "ts": now + 1,
            "reason": "whatsapp_business_content_placeholder",
        },
    })

    r = client.get(f"/api/whatsapp/latest-otp?token={token}&since={now}")

    assert r.status_code == 200
    body = r.json()
    assert body["otp_capture_blocked"] is True
    assert body["manual_required"] is True
    assert body["privacy_blocked"]["reason"] == "whatsapp_business_content_placeholder"


def test_whatsapp_ingest_strips_non_digits(client):
    from webui.backend import wa_relay

    token = wa_relay.relay_token()
    _set_otp_pending(True)
    try:
        r = client.post(
            "/api/whatsapp/ingest",
            json={"otp": "your code is 9-9-8-7-7-7"},
            headers={"X-WA-Relay-Token": token},
        )
    finally:
        _set_otp_pending(False)
    assert r.status_code == 200
    assert r.json()["item"]["otp"] == "998777"


def test_whatsapp_ingest_info_requires_auth(client):
    r = client.get("/api/whatsapp/ingest-info")
    assert r.status_code == 401


def test_whatsapp_ingest_info_returns_token_and_path(client):
    _login(client)

    from webui.backend import wa_relay
    expected = wa_relay.relay_token()

    _set_otp_pending(True)
    try:
        r = client.get("/api/whatsapp/ingest-info")
    finally:
        _set_otp_pending(False)
    assert r.status_code == 200
    body = r.json()
    assert body["path"] == "/api/whatsapp/ingest"
    assert body["method"] == "POST"
    assert body["token"] == expected
    assert body["header_name"] == "X-WA-Relay-Token"
    assert body["query_name"] == "token"
    assert body["active"] is True


def test_whatsapp_ingest_info_active_false_when_idle(client):
    _login(client)
    _set_otp_pending(False)
    r = client.get("/api/whatsapp/ingest-info")
    assert r.status_code == 200
    assert r.json()["active"] is False


def test_whatsapp_latest_otp_session_requires_auth(client):
    r = client.get("/api/whatsapp/latest-otp-session")
    assert r.status_code == 401


def test_whatsapp_latest_otp_session_returns_204_when_empty(client):
    _login(client)
    r = client.get("/api/whatsapp/latest-otp-session")
    assert r.status_code == 204


def test_whatsapp_latest_otp_session_returns_latest_after_ingest(client):
    _login(client)
    from webui.backend import wa_relay

    token = wa_relay.relay_token()
    _set_otp_pending(True)
    try:
        r = client.post(
            "/api/whatsapp/ingest",
            json={"otp": "557799"},
            headers={"X-WA-Relay-Token": token},
        )
        assert r.status_code == 200
    finally:
        _set_otp_pending(False)

    r2 = client.get("/api/whatsapp/latest-otp-session")
    assert r2.status_code == 200
    assert r2.json()["otp"] == "557799"
