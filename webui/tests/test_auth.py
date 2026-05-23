def _setup(client):
    client.post("/api/setup", json={"username": "admin", "password": "hunter2hunter2"})


def test_login_sets_session_cookie(client):
    _setup(client)
    r = client.post("/api/login", json={"username": "admin", "password": "hunter2hunter2"})
    assert r.status_code == 200
    assert r.json() == {"ok": True}
    assert "session_id" in r.cookies


def test_instance_login_uses_instance_scoped_session_cookie(tmp_path, monkeypatch):
    from fastapi.testclient import TestClient
    from webui.server import create_app

    monkeypatch.setenv("WEBUI_DATA_DIR", str(tmp_path / "instance-output"))
    monkeypatch.setenv("WEBUI_INSTANCE_NAME", "B")
    monkeypatch.setenv("WEBUI_PORT", "8766")
    client = TestClient(create_app())

    _setup(client)
    r = client.post("/api/login", json={"username": "admin", "password": "hunter2hunter2"})

    assert r.status_code == 200
    assert "session_id_B" in r.cookies
    assert "session_id" not in r.cookies
    assert client.get("/api/me").status_code == 200
    assert client.post("/api/logout").status_code == 200
    assert client.get("/api/me").status_code == 401


def test_login_wrong_password(client):
    _setup(client)
    r = client.post("/api/login", json={"username": "admin", "password": "wrong"})
    assert r.status_code == 401


def test_me_requires_session(client):
    _setup(client)
    r = client.get("/api/me")
    assert r.status_code == 401

    client.post("/api/login", json={"username": "admin", "password": "hunter2hunter2"})
    r = client.get("/api/me")
    assert r.status_code == 200
    assert r.json() == {"username": "admin"}


def test_logout_clears_cookie(client):
    _setup(client)
    client.post("/api/login", json={"username": "admin", "password": "hunter2hunter2"})
    client.post("/api/logout")
    r = client.get("/api/me")
    assert r.status_code == 401
