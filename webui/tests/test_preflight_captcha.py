import respx
from httpx import Response


def _login(client):
    client.post("/api/setup", json={"username": "admin", "password": "hunter2hunter2"})
    client.post("/api/login", json={"username": "admin", "password": "hunter2hunter2"})


@respx.mock
def test_captcha_ok(client):
    _login(client)
    respx.post("https://api.example.com/createTask").mock(
        return_value=Response(200, json={"errorId": 0, "taskId": "t-1"})
    )
    r = client.post("/api/preflight/captcha", json={
        "api_url": "https://api.example.com",
        "client_key": "k",
    })
    assert r.json()["status"] == "ok"


@respx.mock
def test_captcha_bad_key(client):
    _login(client)
    respx.post("https://api.example.com/createTask").mock(
        return_value=Response(200, json={"errorId": 1, "errorDescription": "ERROR_KEY_DENIED_ACCESS"})
    )
    r = client.post("/api/preflight/captcha", json={
        "api_url": "https://api.example.com",
        "client_key": "bad",
    })
    assert r.json()["status"] == "fail"


@respx.mock
def test_captcha_capsolver_preflight_uses_balance_check(client):
    _login(client)
    balance_route = respx.post("https://api.capsolver.com/getBalance").mock(
        return_value=Response(200, json={"errorId": 0, "balance": 6})
    )

    r = client.post("/api/preflight/captcha", json={
        "api_url": "https://api.capsolver.com",
        "client_key": "k",
    })

    body = r.json()
    assert body["status"] == "ok"
    assert body["checks"][0]["message"] == "balance 6"
    assert balance_route.called


@respx.mock
def test_captcha_datadome_proxy_local_is_rejected(client):
    _login(client)
    respx.post("https://api.capsolver.com/getBalance").mock(
        return_value=Response(200, json={"errorId": 0, "balance": 6})
    )
    r = client.post("/api/preflight/captcha", json={
        "api_url": "https://api.capsolver.com",
        "client_key": "k",
        "datadome": {
            "enabled": True,
            "proxy": "127.0.0.1:8080:u:p",
        },
    })
    body = r.json()
    assert body["status"] == "fail"
    assert any(c["name"] == "datadome.proxy" and c["status"] == "fail" for c in body["checks"])


@respx.mock
def test_captcha_datadome_proxy_url_form_is_normalized(client):
    _login(client)
    respx.post("https://api.capsolver.com/getBalance").mock(
        return_value=Response(200, json={"errorId": 0, "balance": 6})
    )
    r = client.post("/api/preflight/captcha", json={
        "api_url": "https://api.capsolver.com",
        "client_key": "k",
        "datadome": {
            "enabled": True,
            "proxy": "http://user:pass@p.example.com:80",
            "user_agent": (
                "Mozilla/5.0 (Windows NT 10.0; Win64; x64) AppleWebKit/537.36 "
                "(KHTML, like Gecko) Chrome/142.0.0.0 Safari/537.36"
            ),
        },
    })
    body = r.json()
    assert body["status"] == "ok"
    assert any(c["name"] == "datadome.proxy" and c["status"] == "ok" for c in body["checks"])


@respx.mock
def test_captcha_datadome_warns_when_proxy_blank(client):
    _login(client)
    respx.post("https://api.capsolver.com/getBalance").mock(
        return_value=Response(200, json={"errorId": 0, "balance": 6})
    )
    r = client.post("/api/preflight/captcha", json={
        "api_url": "https://api.capsolver.com",
        "client_key": "k",
        "datadome": {"enabled": True, "proxy": ""},
    })
    body = r.json()
    # blank proxy is a warn (pipeline will derive from webshare), not a fail.
    assert body["status"] == "warn"
    assert any(
        c["name"] == "datadome.proxy" and c["status"] == "warn"
        for c in body["checks"]
    )


@respx.mock
def test_captcha_datadome_warns_on_unrecommended_user_agent(client):
    _login(client)
    respx.post("https://api.capsolver.com/getBalance").mock(
        return_value=Response(200, json={"errorId": 0, "balance": 6})
    )
    r = client.post("/api/preflight/captcha", json={
        "api_url": "https://api.capsolver.com",
        "client_key": "k",
        "datadome": {
            "enabled": True,
            "proxy": "p.example.com:80:u:p",
            "user_agent": "Mozilla/5.0 (Macintosh) Firefox/120.0",
        },
    })
    body = r.json()
    assert body["status"] == "warn"
    assert any(
        c["name"] == "datadome.user_agent" and c["status"] == "warn"
        for c in body["checks"]
    )
