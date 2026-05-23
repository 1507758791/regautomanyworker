from __future__ import annotations

import importlib.util
from pathlib import Path


def _load_script_module():
    root = Path(__file__).resolve().parents[2]
    script_path = root / "scripts" / "fresh_url_from_access_token.py"
    spec = importlib.util.spec_from_file_location("fresh_url_from_access_token", script_path)
    module = importlib.util.module_from_spec(spec)
    assert spec.loader is not None
    spec.loader.exec_module(module)
    return module


def test_build_checkout_config_sets_access_token_and_provider_output():
    module = _load_script_module()
    base_config = {
        "proxy": "socks5://USER:PASS@PROXY_HOST:PORT",
        "fresh_checkout": {
            "enabled": False,
            "request_style": "abcard",
            "auth": {
                "mode": "auto_register",
                "access_token": "old-token",
                "session_token": "old-session",
                "auto_register": {"enabled": True},
            },
            "plan": {
                "plan_name": "chatgptteamplan",
                "checkout_ui_mode": "custom",
            },
        },
    }
    options = module.ScriptOptions(
        access_token="new-access-token",
        session_token="",
        device_id="device-123",
        openai_sentinel_token="sentinel-123",
        proxy=None,
        request_style="modern",
        plan_name="chatgptplusplan",
        billing_country="US",
        billing_currency="USD",
        promo_campaign_id="plus-1-month-free",
        check_coupon=False,
    )

    cfg = module.build_checkout_config(base_config, options)

    assert cfg["proxy"] == ""
    fresh = cfg["fresh_checkout"]
    assert fresh["enabled"] is True
    assert fresh["bootstrap_from_flows"] is False
    assert fresh["request_style"] == "modern"
    assert fresh["check_coupon_after_checkout"] is False
    assert fresh["plan"]["plan_name"] == "chatgptplusplan"
    assert fresh["plan"]["checkout_ui_mode"] == "hosted"
    assert fresh["plan"]["output_url_mode"] == "provider"
    assert fresh["auth"]["mode"] == "access_token"
    assert fresh["auth"]["access_token"] == "new-access-token"
    assert fresh["auth"]["session_token"] == ""
    assert fresh["auth"]["device_id"] == "device-123"
    assert fresh["auth"]["openai_sentinel_token"] == "sentinel-123"
    assert fresh["auth"]["auto_register"]["enabled"] is False


def test_extract_fresh_url_prefers_generated_url():
    module = _load_script_module()

    url = module.extract_fresh_url({
        "url": "https://pay.openai.com/c/pay/cs_live_123",
        "provider_url": "https://pay.openai.com/c/pay/cs_live_provider",
        "canonical_url": "https://chatgpt.com/checkout/openai_llc/cs_live_123",
    })

    assert url == "https://pay.openai.com/c/pay/cs_live_123"
