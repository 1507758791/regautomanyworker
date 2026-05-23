import re

import pytest

from webui.server import FRONTEND_DIST, FRONTEND_NO_CACHE_HEADERS


def test_healthz_returns_ok(client):
    r = client.get("/api/healthz")
    assert r.status_code == 200
    assert r.json() == {"status": "ok"}


def test_frontend_spa_responses_disable_cache(client):
    if not (FRONTEND_DIST / "index.html").exists():
        pytest.skip("frontend dist is not built in this test checkout")

    r = client.get("/webui/run")

    assert r.status_code == 200
    for key, value in FRONTEND_NO_CACHE_HEADERS.items():
        assert r.headers[key] == value

    asset_match = re.search(r'src="(/webui/assets/[^"]+\.js)"', r.text)
    assert asset_match
    asset = client.get(asset_match.group(1))
    assert asset.status_code == 200
    for key, value in FRONTEND_NO_CACHE_HEADERS.items():
        assert asset.headers[key] == value
