import json


def _login(client):
    client.post("/api/setup", json={"username": "admin", "password": "hunter2hunter2"})
    client.post("/api/login", json={"username": "admin", "password": "hunter2hunter2"})


def _disable_pay_hydration(tmp_path, monkeypatch):
    import webui.backend.settings as s
    monkeypatch.setattr(s, "PAY_CONFIG_PATH", tmp_path / "missing-pay-config.json")


def test_wizard_state_requires_auth(client):
    r = client.get("/api/wizard/state")
    assert r.status_code == 401


def test_wizard_state_initially_empty(client, tmp_path, monkeypatch):
    _disable_pay_hydration(tmp_path, monkeypatch)
    _login(client)
    r = client.get("/api/wizard/state")
    assert r.status_code == 200
    assert r.json() == {"current_step": 1, "answers": {}}


def test_wizard_state_persists(client, tmp_path, monkeypatch):
    _disable_pay_hydration(tmp_path, monkeypatch)
    _login(client)
    payload = {"current_step": 3, "answers": {"cloudflare": {"cf_token": "x"}}}
    r = client.post("/api/wizard/state", json=payload)
    assert r.status_code == 200

    r = client.get("/api/wizard/state")
    assert r.json() == payload


def test_wizard_state_partial_update(client, tmp_path, monkeypatch):
    _disable_pay_hydration(tmp_path, monkeypatch)
    _login(client)
    client.post("/api/wizard/state", json={"current_step": 3, "answers": {"a": 1}})
    client.post("/api/wizard/state", json={"current_step": 4, "answers": {"b": 2}})
    r = client.get("/api/wizard/state")
    body = r.json()
    assert body["current_step"] == 4
    assert body["answers"] == {"b": 2}  # full replace, not merge


def test_wizard_state_hydrates_existing_cpa_when_answer_was_cleared(client, tmp_path, monkeypatch):
    _login(client)
    import webui.backend.settings as s

    pay_path = tmp_path / "CTF-pay" / "config.paypal.json"
    pay_path.parent.mkdir(parents=True)
    pay_path.write_text(json.dumps({
        "cpa": {
            "enabled": True,
            "base_url": "https://cpa.example.com",
            "admin_key": "secret-admin-key",
        },
        "team_system": {
            "enabled": True,
            "base_url": "https://team.example.com",
            "username": "admin",
            "password": "secret-pass",
        },
    }), encoding="utf-8")
    monkeypatch.setattr(s, "PAY_CONFIG_PATH", pay_path)

    client.post("/api/wizard/state", json={
        "current_step": 11,
        "answers": {
            "cpa": {"enabled": True, "base_url": "", "admin_key": ""},
            "team_system": {},
        },
    })

    r = client.get("/api/wizard/state")

    assert r.status_code == 200
    answers = r.json()["answers"]
    assert answers["cpa"]["enabled"] is True
    assert answers["cpa"]["base_url"] == "https://cpa.example.com"
    assert answers["cpa"]["admin_key"] == "secret-admin-key"
    assert answers["team_system"]["base_url"] == "https://team.example.com"
