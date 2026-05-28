"""Unit tests for the CapSolver DatadomeSliderTask integration in the
double-backup (双备份) Firefox checkout-only path.

The DataDome flow lives across three modules:

* ``CTF-pay/card.py``        – proxy normalization, runtime resolver,
                               content script & background module emitters,
                               extension manifest wiring.
* ``pipeline.py``            – ``_capsolver_proxy_string_from_proxy_info`` and
                               ``_inject_datadome_resolved_proxy`` glue from
                               the Webshare ``proxy_info`` fetched at runtime.
* ``webui/backend/preflight/captcha.py`` – shape validation for the wizard.

These tests cover the unit-level behaviour of those helpers without
touching the network or real Firefox.
"""

from __future__ import annotations

import importlib.util
import json
import pathlib
import sys
import types

ROOT = pathlib.Path(__file__).resolve().parents[2]


def _load(name: str, path: pathlib.Path):
    spec = importlib.util.spec_from_file_location(name, path)
    module = importlib.util.module_from_spec(spec)
    assert spec.loader is not None
    spec.loader.exec_module(module)  # type: ignore[union-attr]
    return module


card = _load("card_for_datadome", ROOT / "CTF-pay" / "card.py")
pipeline = _load("pipeline_for_datadome", ROOT / "pipeline.py")


# ---------------------------------------------------------------------------
# card._capsolver_proxy_from_url & _normalize_capsolver_proxy
# ---------------------------------------------------------------------------


def test_capsolver_proxy_from_url_with_credentials():
    out = card._capsolver_proxy_from_url("http://user1:pa%40ss@p.example.com:80")
    assert out == "p.example.com:80:user1:pa@ss"


def test_capsolver_proxy_from_url_without_credentials():
    out = card._capsolver_proxy_from_url("socks5://gateway.example.com:1080")
    assert out == "gateway.example.com:1080"


def test_capsolver_proxy_from_url_rejects_local_host():
    assert card._capsolver_proxy_from_url("http://127.0.0.1:9000") == ""
    assert card._capsolver_proxy_from_url("socks5://localhost:1080") == ""


def test_capsolver_proxy_from_url_rejects_invalid():
    assert card._capsolver_proxy_from_url("") == ""
    assert card._capsolver_proxy_from_url("not a url") == ""


def test_normalize_capsolver_proxy_classic_passthrough():
    assert card._normalize_capsolver_proxy("p.example.com:80:u:p") == "p.example.com:80:u:p"
    assert card._normalize_capsolver_proxy("p.example.com:80") == "p.example.com:80"


def test_normalize_capsolver_proxy_url_form():
    assert (
        card._normalize_capsolver_proxy("http://u:p@p.example.com:80")
        == "p.example.com:80:u:p"
    )


def test_normalize_capsolver_proxy_rejects_missing_port():
    assert card._normalize_capsolver_proxy("p.example.com") == ""
    assert card._normalize_capsolver_proxy("p.example.com:abc") == ""


def test_normalize_capsolver_proxy_rejects_local():
    assert card._normalize_capsolver_proxy("127.0.0.1:8080:u:p") == ""


# ---------------------------------------------------------------------------
# card._capsolver_datadome_runtime
# ---------------------------------------------------------------------------


def _captcha_cfg(**dd_overrides):
    base = {
        "captcha": {
            "api_url": "https://api.capsolver.com",
            "api_key": "CAP-XXXX",
            "datadome": {
                "enabled": True,
                "proxy": "p.example.com:80:u:p",
            },
        }
    }
    base["captcha"]["datadome"].update(dd_overrides)
    return base


def test_runtime_disabled_returns_empty():
    cfg = _captcha_cfg()
    cfg["captcha"]["datadome"]["enabled"] = False
    assert card._capsolver_datadome_runtime(cfg) == {}


def test_runtime_missing_proxy_returns_empty():
    cfg = _captcha_cfg(proxy="")
    assert card._capsolver_datadome_runtime(cfg) == {}


def test_runtime_uses_resolved_proxy_when_user_proxy_blank():
    cfg = _captcha_cfg(proxy="", _resolved_proxy="auto.example.com:443:u:p")
    rt = card._capsolver_datadome_runtime(cfg)
    assert rt["proxy"] == "auto.example.com:443:u:p"


def test_runtime_user_proxy_overrides_resolved():
    cfg = _captcha_cfg(proxy="manual.example.com:80:u:p", _resolved_proxy="auto.example.com:443:u:p")
    rt = card._capsolver_datadome_runtime(cfg)
    assert rt["proxy"] == "manual.example.com:80:u:p"


def test_runtime_default_user_agent_chrome_142():
    cfg = _captcha_cfg()
    cfg["captcha"]["datadome"]["user_agent"] = ""
    rt = card._capsolver_datadome_runtime(cfg)
    assert "Chrome/142.0.0.0" in rt["user_agent"]


def test_runtime_clamps_max_retries_and_timeouts():
    cfg = _captcha_cfg(max_retries=99, poll_interval_ms=10, poll_timeout_s=9999)
    rt = card._capsolver_datadome_runtime(cfg)
    assert rt["max_retries"] == 10
    assert rt["poll_interval_ms"] == 500
    assert rt["poll_timeout_s"] == 600
    assert rt["page_retry_timeout_s"] == 30


def test_runtime_missing_api_key_disables():
    cfg = _captcha_cfg()
    cfg["captcha"]["api_key"] = ""
    assert card._capsolver_datadome_runtime(cfg) == {}


def test_runtime_target_hosts_default_includes_paypal_and_stripe():
    rt = card._capsolver_datadome_runtime(_captcha_cfg())
    assert "paypal.com" in rt["target_hosts"]
    assert "checkout.stripe.com" in rt["target_hosts"]


# ---------------------------------------------------------------------------
# card._firefox_datadome_content_script & background module
# ---------------------------------------------------------------------------


def test_content_script_targets_datadome_iframe_and_slider():
    js = card._firefox_datadome_content_script()
    assert "geo.captcha-delivery.com" in js
    # only handles slider t=fe; interstitial t=bv must not match.
    assert "t === 'fe'" in js or "'fe'" in js
    assert "ccpay_solve_datadome" in js
    # MutationObserver covers iframe injected after load.
    assert "MutationObserver" in js
    # Attribute mutations on existing iframes (DD pattern: append then setSrc).
    assert "attributeFilter" in js
    assert "'src'" in js
    # Diagnostic console logs help users verify the script loaded inside Firefox devtools.
    assert "content script loaded" in js


def test_background_module_embeds_runtime_and_uses_datadomeslidertask():
    rt = {
        "enabled": True,
        "api_url": "https://api.capsolver.com",
        "api_key": "CAP-TEST",
        "app_id": "",
        "proxy": "p.example.com:80:u:p",
        "user_agent": "Mozilla/5.0 (Windows NT 10.0; Win64; x64) AppleWebKit/537.36 (KHTML, like Gecko) Chrome/142.0.0.0 Safari/537.36",
        "max_retries": 3,
        "poll_interval_ms": 2500,
        "poll_timeout_s": 120,
        "target_hosts": ["paypal.com"],
    }
    js = card._firefox_datadome_background_module(rt)
    assert "DatadomeSliderTask" in js
    assert "/createTask" in js
    assert "/getTaskResult" in js
    assert "browser.cookies.set" in js
    assert "applyDatadomeCookie" in js
    assert "handleSolveDatadome" in js
    # runtime is embedded literally so background can reach it without IO.
    runtime_payload = json.dumps(rt, ensure_ascii=True)
    assert runtime_payload in js


def test_background_module_refreshes_page_when_capsolver_stalls_or_fails():
    rt = {
        "enabled": True,
        "api_url": "https://api.capsolver.com",
        "api_key": "CAP-TEST",
        "app_id": "",
        "proxy": "p.example.com:80:u:p",
        "user_agent": "Mozilla/5.0 (...)",
        "max_retries": 3,
        "poll_interval_ms": 2500,
        "poll_timeout_s": 120,
        "page_retry_timeout_s": 30,
        "target_hosts": ["paypal.com"],
    }
    js = card._firefox_datadome_background_module(rt)

    assert "page_retry_timeout_s" in js
    assert "AbortController" in js
    assert "solve_timeout_30s" in js
    assert "refreshDatadomePageForRetry" in js
    assert "browser.tabs.reload(tabId, { bypassCache: true })" in js
    assert "datadomeTabRetryState.delete(tabId)" in js


def test_background_module_registers_webrequest_listener():
    rt = {
        "enabled": True,
        "api_url": "https://api.capsolver.com",
        "api_key": "CAP-TEST",
        "app_id": "",
        "proxy": "p.example.com:80:u:p",
        "user_agent": "Mozilla/5.0 (...)",
        "max_retries": 3,
        "poll_interval_ms": 2500,
        "poll_timeout_s": 120,
        "target_hosts": ["paypal.com"],
    }
    js = card._firefox_datadome_background_module(rt)
    # Network-level detection avoids DOM scanning races.
    assert "webRequest.onBeforeRequest" in js
    assert "geo.captcha-delivery.com/captcha/" in js


# ---------------------------------------------------------------------------
# Extension manifest + content script wiring inside _write_firefox_checkout_extension
# ---------------------------------------------------------------------------


def _write_extension_with_datadome(tmp_path):
    user_script = tmp_path / "cc.user.js"
    user_script.write_text("window.__ccpayInjected = true;", encoding="utf-8")
    cfg = {
        "paypal_browser": {"user_script_path": str(user_script)},
        "captcha": {
            "api_url": "https://api.capsolver.com",
            "api_key": "CAP-TEST",
            "datadome": {
                "enabled": True,
                "proxy": "p.example.com:80:u:p",
                "user_agent": "Mozilla/5.0 (Windows NT 10.0; Win64; x64) AppleWebKit/537.36 (KHTML, like Gecko) Chrome/142.0.0.0 Safari/537.36",
            },
        },
    }
    return pathlib.Path(card._write_firefox_checkout_extension(cfg, str(tmp_path / "profile")))


def test_extension_manifest_adds_cookies_permission_when_datadome_enabled(tmp_path):
    ext = _write_extension_with_datadome(tmp_path)
    manifest = json.loads((ext / "manifest.json").read_text(encoding="utf-8"))
    assert "cookies" in manifest["permissions"]
    # webRequest is required so background can hook /captcha/ network requests.
    assert "webRequest" in manifest["permissions"]
    assert "*://geo.captcha-delivery.com/*" in manifest["permissions"]
    assert "*://api.capsolver.com/*" in manifest["permissions"]
    assert (ext / "datadome_content.js").exists()
    # datadome content script must be referenced as a content_script entry.
    cs_groups = manifest["content_scripts"]
    assert any("datadome_content.js" in (group.get("js") or []) for group in cs_groups)


def test_extension_background_includes_datadome_module_when_enabled(tmp_path):
    ext = _write_extension_with_datadome(tmp_path)
    bg = (ext / "background.js").read_text(encoding="utf-8")
    assert "DatadomeSliderTask" in bg
    assert "ccpay_solve_datadome" in bg
    assert "handleSolveDatadome" in bg


def test_extension_skips_datadome_when_disabled(tmp_path):
    user_script = tmp_path / "cc.user.js"
    user_script.write_text("// noop", encoding="utf-8")
    cfg = {
        "paypal_browser": {"user_script_path": str(user_script)},
        "captcha": {"api_url": "https://api.capsolver.com", "api_key": "CAP"},
    }
    ext = pathlib.Path(card._write_firefox_checkout_extension(cfg, str(tmp_path / "profile")))
    manifest = json.loads((ext / "manifest.json").read_text(encoding="utf-8"))
    assert "cookies" not in manifest["permissions"]
    assert not (ext / "datadome_content.js").exists()
    bg = (ext / "background.js").read_text(encoding="utf-8")
    assert "DatadomeSliderTask" not in bg


# ---------------------------------------------------------------------------
# Firefox prefs UA override
# ---------------------------------------------------------------------------


def test_user_prefs_writes_useragent_override_when_datadome_enabled(monkeypatch, tmp_path):
    profile = tmp_path / "p"
    dd = {
        "enabled": True,
        "user_agent": "Mozilla/5.0 (Windows NT 10.0; Win64; x64) AppleWebKit/537.36 (KHTML, like Gecko) Chrome/142.0.0.0 Safari/537.36",
    }

    class FakeSocket:
        def __enter__(self):
            return self

        def __exit__(self, *_args):
            return False

    monkeypatch.setattr(card.socket, "create_connection", lambda *_args, **_kwargs: FakeSocket())
    card._write_firefox_user_prefs(str(profile), "socks5://127.0.0.1:18899", datadome_cfg=dd)
    prefs_text = (profile / "user.js").read_text(encoding="utf-8")
    assert 'user_pref("general.useragent.override"' in prefs_text
    assert "Chrome/142.0.0.0" in prefs_text
    assert 'user_pref("privacy.resistFingerprinting", false);' in prefs_text


def test_user_prefs_skips_useragent_override_when_datadome_disabled(monkeypatch, tmp_path):
    profile = tmp_path / "p"

    class FakeSocket:
        def __enter__(self):
            return self

        def __exit__(self, *_args):
            return False

    monkeypatch.setattr(card.socket, "create_connection", lambda *_args, **_kwargs: FakeSocket())
    card._write_firefox_user_prefs(str(profile), "socks5://127.0.0.1:18899", datadome_cfg=None)
    prefs_text = (profile / "user.js").read_text(encoding="utf-8")
    assert 'general.useragent.override' not in prefs_text


# ---------------------------------------------------------------------------
# pipeline.py: proxy_info -> _resolved_proxy injection
# ---------------------------------------------------------------------------


def test_pipeline_capsolver_proxy_string_from_proxy_info():
    pi = {"proxy_address": "p.example.com", "port": 80, "username": "u", "password": "p"}
    assert pipeline._capsolver_proxy_string_from_proxy_info(pi) == "p.example.com:80:u:p"


def test_pipeline_capsolver_proxy_string_rejects_local_or_missing():
    assert pipeline._capsolver_proxy_string_from_proxy_info({}) == ""
    assert pipeline._capsolver_proxy_string_from_proxy_info({"host": "127.0.0.1", "port": 80}) == ""


def test_pipeline_inject_datadome_resolved_proxy_only_when_enabled():
    data = {"captcha": {"datadome": {"enabled": False}}}
    pipeline._inject_datadome_resolved_proxy(
        data, {"proxy_address": "p.example.com", "port": 80, "username": "u", "password": "p"}
    )
    assert "_resolved_proxy" not in data["captcha"]["datadome"]


def test_pipeline_inject_datadome_resolved_proxy_respects_user_value():
    data = {"captcha": {"datadome": {"enabled": True, "proxy": "manual.example.com:80:u:p"}}}
    pipeline._inject_datadome_resolved_proxy(
        data, {"proxy_address": "p.example.com", "port": 80, "username": "u", "password": "p"}
    )
    # Should not overwrite user-supplied proxy.
    assert "_resolved_proxy" not in data["captcha"]["datadome"]


def test_pipeline_inject_datadome_resolved_proxy_writes_when_blank():
    data = {"captcha": {"datadome": {"enabled": True}}}
    pipeline._inject_datadome_resolved_proxy(
        data, {"proxy_address": "p.example.com", "port": 80, "username": "u", "password": "p"}
    )
    assert data["captcha"]["datadome"]["_resolved_proxy"] == "p.example.com:80:u:p"
