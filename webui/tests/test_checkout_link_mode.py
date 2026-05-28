from __future__ import annotations

import inspect
import importlib.util
import json
import pytest
import re
import socket
import sys
import types
from pathlib import Path
from urllib.parse import parse_qs, urlparse


ROOT = Path(__file__).resolve().parents[2]
SPEC = importlib.util.spec_from_file_location("card_mod", ROOT / "CTF-pay" / "card.py")
card = importlib.util.module_from_spec(SPEC)
SPEC.loader.exec_module(card)  # type: ignore[union-attr]

PIPELINE_SPEC = importlib.util.spec_from_file_location("pipeline_mod_for_link_test", ROOT / "pipeline.py")
pipeline = importlib.util.module_from_spec(PIPELINE_SPEC)
assert PIPELINE_SPEC.loader is not None
PIPELINE_SPEC.loader.exec_module(pipeline)  # type: ignore[union-attr]


def test_hosted_checkout_defaults_to_provider_long_url():
    selected = card._select_fresh_checkout_url(
        provider_url="https://pay.openai.com/c/pay/cs_live_long#frag",
        canonical_url="https://chatgpt.com/checkout/openai_llc/cs_live_long",
        fresh_cfg={"plan": {"checkout_ui_mode": "hosted"}},
        checkout_payload={"checkout_ui_mode": "hosted"},
    )
    assert selected == "https://pay.openai.com/c/pay/cs_live_long#frag"


def test_custom_checkout_defaults_to_canonical_short_url():
    selected = card._select_fresh_checkout_url(
        provider_url="https://pay.openai.com/c/pay/cs_live_short#frag",
        canonical_url="https://chatgpt.com/checkout/openai_llc/cs_live_short",
        fresh_cfg={"plan": {"checkout_ui_mode": "custom"}},
        checkout_payload={"checkout_ui_mode": "custom"},
    )
    assert selected == "https://chatgpt.com/checkout/openai_llc/cs_live_short"


def test_explicit_output_url_mode_overrides_checkout_ui_mode():
    selected = card._select_fresh_checkout_url(
        provider_url="https://pay.openai.com/c/pay/cs_live_forced#frag",
        canonical_url="https://chatgpt.com/checkout/openai_llc/cs_live_forced",
        fresh_cfg={"plan": {"checkout_ui_mode": "custom", "output_url_mode": "provider"}},
        checkout_payload={"checkout_ui_mode": "custom"},
    )
    assert selected == "https://pay.openai.com/c/pay/cs_live_forced#frag"


def test_pipeline_paypal_link_only_invokes_card_fresh_only_without_paypal(tmp_path, monkeypatch):
    cfg_path = tmp_path / "config.paypal.json"
    cfg_path.write_text(json.dumps({
        "cards": [{
            "number": "4242424242424242",
            "cvc": "123",
            "exp_month": "12",
            "exp_year": "2030",
        }],
        "captcha": {"api_url": "", "api_key": ""},
        "paypal": {"email": "", "password": ""},
        "fresh_checkout": {
            "plan": {"checkout_ui_mode": "custom", "output_url_mode": "canonical"},
            "auth": {"auto_register": {"enabled": False}},
        },
    }), encoding="utf-8")
    captured = {}

    class FakeStdout:
        def __iter__(self):
            yield "CARD_RESULT_JSON={\"url\":\"https://pay.openai.com/c/pay/cs_live_long\",\"session_id\":\"cs_live_long\"}\n"

    class FakeProc:
        stdout = FakeStdout()
        returncode = 0

        def wait(self):
            return 0

        def kill(self):
            self.returncode = -9

    def fake_popen(cmd, **kwargs):
        captured["cmd"] = cmd
        captured["env"] = kwargs.get("env") or {}
        return FakeProc()

    monkeypatch.setattr(pipeline.subprocess, "Popen", fake_popen)

    result = pipeline.pay(
        str(cfg_path),
        session_token="sess",
        access_token="access",
        device_id="device",
        use_paypal=True,
        fresh_only=True,
        timeout=30,
    )

    assert "--fresh-only" in captured["cmd"]
    assert "--paypal" not in captured["cmd"]
    assert result["status"] == "fresh_checkout_generated"
    assert result["raw"]["url"] == "https://pay.openai.com/c/pay/cs_live_long"


def test_pipeline_main_paypal_open_link_runs_fresh_checkout_and_browser_open(tmp_path, monkeypatch):
    cfg_path = tmp_path / "config.paypal.json"
    cfg_path.write_text("{}", encoding="utf-8")
    captured = {}

    def fake_pipeline(config, **kwargs):
        captured["config"] = config
        captured["kwargs"] = kwargs
        return {"payment": {"status": "fresh_checkout_opened"}}

    monkeypatch.setattr(pipeline.sys, "argv", ["pipeline.py", "--config", str(cfg_path), "--paypal-open-link"])
    monkeypatch.setattr(pipeline, "pipeline", fake_pipeline)

    pipeline.main()

    assert captured["config"] == str(cfg_path)
    assert captured["kwargs"]["use_paypal"] is True
    assert captured["kwargs"]["fresh_only"] is True
    assert captured["kwargs"]["open_checkout_browser"] is True


def test_pipeline_main_selected_pay_only_open_link_uses_target_flow(tmp_path, monkeypatch):
    cfg_path = tmp_path / "config.paypal.json"
    cfg_path.write_text("{}", encoding="utf-8")
    captured = {}

    def fake_pay_only_targets(config, targets, **kwargs):
        captured["config"] = config
        captured["targets"] = targets
        captured["kwargs"] = kwargs
        return {"ok": 1, "fail": 0, "results": []}

    monkeypatch.setattr(
        pipeline.sys,
        "argv",
        [
            "pipeline.py",
            "--config",
            str(cfg_path),
            "--paypal-open-link",
            "--pay-only",
            "--target-emails",
            "selected@example.com",
        ],
    )
    monkeypatch.setattr(pipeline, "pay_only_targets", fake_pay_only_targets)

    pipeline.main()

    assert captured["config"] == str(cfg_path)
    assert captured["targets"] == ["selected@example.com"]
    assert captured["kwargs"]["use_paypal"] is True
    assert captured["kwargs"]["fresh_only"] is True
    assert captured["kwargs"]["open_checkout_browser"] is True


def test_prepare_paypal_link_only_proxy_uses_system_network(monkeypatch):
    card_cfg = {"webshare": {"enabled": True, "api_key": "key", "lock_country": "US"}}

    def fail_rotate(*_args, **_kwargs):
        raise AssertionError("first phase must not rotate webshare")

    monkeypatch.setattr(pipeline, "_rotate_webshare_ip", fail_rotate)

    result = pipeline._prepare_paypal_link_only_proxy(card_cfg)

    assert result == {}
    assert card_cfg["webshare"]["lock_country"] == "US"


def test_fresh_checkout_generation_config_clears_webshare_proxy(tmp_path):
    reg_cfg = tmp_path / "reg.json"
    pay_cfg = tmp_path / "pay.json"
    reg_cfg.write_text(json.dumps({"proxy": "socks5://127.0.0.1:18898"}), encoding="utf-8")
    pay_cfg.write_text(json.dumps({
        "proxy": "socks5://127.0.0.1:18898",
        "webshare": {"enabled": True, "api_key": "key", "gost_listen_port": 18898},
        "fresh_checkout": {
            "auth": {"auto_register": {"config_path": str(reg_cfg), "use_ctf_proxy": True}},
        },
    }), encoding="utf-8")

    temp_pay = pipeline._first_phase_checkout_config(str(pay_cfg), json.loads(pay_cfg.read_text()))
    temp_reg = pipeline._first_phase_register_config(str(reg_cfg))

    pay_data = json.loads(Path(temp_pay).read_text())
    reg_data = json.loads(Path(temp_reg).read_text())
    linked_reg_data = json.loads(Path(pay_data["fresh_checkout"]["auth"]["auto_register"]["config_path"]).read_text())

    assert temp_pay != str(pay_cfg)
    assert temp_reg != str(reg_cfg)
    assert pay_data["proxy"] == ""
    assert pay_data["fresh_checkout"]["proxy"] == ""
    assert pay_data["fresh_checkout"]["auth"]["auto_register"]["config_path"] != str(reg_cfg)
    assert linked_reg_data["proxy"] == ""
    assert reg_data["proxy"] == ""


def test_open_checkout_config_uses_local_gost_proxy_for_camoufox(tmp_path):
    pay_cfg = tmp_path / "pay.json"
    pay_cfg.write_text(json.dumps({
        "proxy": "",
        "webshare": {"enabled": True, "api_key": "key", "gost_listen_port": 18898},
    }), encoding="utf-8")

    temp_open = pipeline._checkout_browser_open_config(
        str(pay_cfg),
        json.loads(pay_cfg.read_text()),
        proxy_info={
            "proxy_address": "203.0.113.30",
            "port": 6114,
            "username": "user",
            "password": "pass",
        },
    )
    data = json.loads(Path(temp_open).read_text())

    assert temp_open != str(pay_cfg)
    assert data["proxy"] == "socks5://127.0.0.1:18898"


def test_prepare_paypal_browser_open_proxy_reuses_current_us_proxy(monkeypatch):
    card_cfg = {"webshare": {"enabled": True, "api_key": "key", "lock_country": "JP"}}

    class FakeClient:
        def __init__(self, *_args, **_kwargs):
            pass

        def get_current_proxy(self):
            return {
                "proxy_address": "203.0.113.30",
                "port": 6114,
                "username": "user",
                "password": "pass",
                "country_code": "US",
                "valid": True,
            }

    def fail_rotate(*_args, **_kwargs):
        raise AssertionError("already-US proxy should not be refreshed")

    monkeypatch.setattr(pipeline, "WebshareClient", FakeClient)
    monkeypatch.setattr(pipeline, "_rotate_webshare_ip", fail_rotate)
    monkeypatch.setattr(pipeline, "_ensure_gost_alive", lambda *_args, **_kwargs: True)

    result = pipeline._prepare_paypal_browser_open_proxy(card_cfg)

    assert result["country_code"] == "US"
    assert card_cfg["webshare"]["lock_country"] == "US"


def test_prepare_paypal_browser_open_proxy_reuses_existing_us_proxy_without_refresh(monkeypatch):
    card_cfg = {
        "webshare": {
            "enabled": True,
            "api_key": "key",
            "lock_country": "JP",
            "gost_listen_port": 18898,
        }
    }
    calls = []

    class FakeClient:
        def __init__(self, *_args, **_kwargs):
            pass

        def get_current_proxy(self):
            return {
                "proxy_address": "203.0.113.20",
                "port": 6114,
                "username": "jp-user",
                "password": "jp-pass",
                "country_code": "JP",
                "valid": True,
            }

        def iter_proxies(self, page_size=100, max_pages=10):
            calls.append(("iter", page_size, max_pages))
            yield {
                "proxy_address": "203.0.113.20",
                "port": 6114,
                "username": "jp-user",
                "password": "jp-pass",
                "country_code": "JP",
                "valid": True,
            }
            yield {
                "proxy_address": "203.0.113.30",
                "port": 6114,
                "username": "us-user",
                "password": "us-pass",
                "country_code": "US",
                "valid": True,
            }

    def fake_restart(proxy, _cfg, listen_port, probe_timeout, **_kwargs):
        calls.append(("restart", proxy["proxy_address"], listen_port, probe_timeout))
        return True

    def fail_rotate(*_args, **_kwargs):
        raise AssertionError("existing US proxy should be reused before refresh")

    monkeypatch.setattr(pipeline, "WebshareClient", FakeClient)
    monkeypatch.setattr(pipeline, "_restart_gost_from_webshare_proxy", fake_restart)
    monkeypatch.setattr(pipeline, "_rotate_webshare_ip", fail_rotate)
    monkeypatch.setattr(pipeline, "_ensure_gost_alive", lambda *_args, **_kwargs: True)

    result = pipeline._prepare_paypal_browser_open_proxy(card_cfg)

    assert result["proxy_address"] == "203.0.113.30"
    assert result["country_code"] == "US"
    assert calls == [("iter", 100, 10), ("restart", "203.0.113.30", 18898, 8)]
    assert card_cfg["webshare"]["lock_country"] == "US"


def test_prepare_paypal_browser_open_proxy_rotates_when_current_us_proxy_gost_unreachable(monkeypatch):
    card_cfg = {"webshare": {"enabled": True, "api_key": "key", "lock_country": "JP"}}
    calls = []

    class FakeClient:
        def __init__(self, *_args, **_kwargs):
            pass

        def get_current_proxy(self):
            return {
                "proxy_address": "203.0.113.30",
                "port": 6114,
                "username": "user",
                "password": "pass",
                "country_code": "US",
                "valid": True,
            }

    def fake_gost(_cfg, team_client=None, **_kwargs):
        calls.append(("gost", team_client))
        return len([item for item in calls if item[0] == "gost"]) > 1

    def fake_rotate(cfg, **kwargs):
        calls.append(("rotate", kwargs))
        return {
            "proxy_address": "203.0.113.31",
            "port": 6114,
            "username": "user2",
            "password": "pass2",
            "country_code": "US",
            "valid": True,
        }

    monkeypatch.setattr(pipeline, "WebshareClient", FakeClient)
    monkeypatch.setattr(pipeline, "_ensure_gost_alive", fake_gost)
    monkeypatch.setattr(pipeline, "_rotate_webshare_ip", fake_rotate)

    result = pipeline._prepare_paypal_browser_open_proxy(card_cfg)

    assert result["proxy_address"] == "203.0.113.31"
    assert calls == [
        ("gost", None),
        ("rotate", {"team_client": None, "force": True, "start_gost": True}),
        ("gost", None),
    ]


def test_prepare_paypal_browser_open_proxy_restarts_known_current_proxy_without_refresh(monkeypatch):
    card_cfg = {
        "webshare": {
            "enabled": True,
            "api_key": "key",
            "lock_country": "JP",
            "gost_listen_port": 18898,
        }
    }
    calls = []

    class FakeClient:
        def __init__(self, *_args, **_kwargs):
            pass

        def get_current_proxy(self):
            calls.append(("current_proxy",))
            if len([item for item in calls if item[0] == "current_proxy"]) > 1:
                raise TimeoutError("Webshare API timed out")
            return {
                "proxy_address": "203.0.113.30",
                "port": 6114,
                "username": "user",
                "password": "pass",
                "country_code": "US",
                "valid": True,
            }

    def fake_probe(_port, timeout_s=5):
        calls.append(("probe", timeout_s))
        return len([item for item in calls if item[0] == "probe"]) > 1

    def fake_swap(ip, port, username, password, **kwargs):
        calls.append(("swap", ip, port, username, password, kwargs))

    def fail_rotate(*_args, **_kwargs):
        raise AssertionError("known current US proxy should restart gost without refresh")

    monkeypatch.setattr(pipeline, "WebshareClient", FakeClient)
    monkeypatch.setattr(pipeline, "_local_tcp_port_open", lambda *_args, **_kwargs: True)
    monkeypatch.setattr(pipeline, "_probe_gost_upstream", fake_probe)
    monkeypatch.setattr(pipeline, "_swap_gost_relay", fake_swap)
    monkeypatch.setattr(pipeline, "_rotate_webshare_ip", fail_rotate)

    result = pipeline._prepare_paypal_browser_open_proxy(card_cfg)

    assert result["proxy_address"] == "203.0.113.30"
    assert calls == [
        ("current_proxy",),
        ("probe", 8),
        (
            "swap",
            "203.0.113.30",
            6114,
            "user",
            "pass",
            {"listen_port": 18898, "upstream_scheme": "socks5h", "probe_timeout_s": 8},
        ),
        ("probe", 8),
        ("probe", 8),
    ]


def test_ensure_gost_alive_restarts_current_proxy_before_rotation(monkeypatch):
    card_cfg = {
        "webshare": {
            "enabled": True,
            "api_key": "key",
            "gost_listen_port": 18898,
            "gost_upstream_scheme": "socks5h",
        }
    }
    calls = []

    class FakeClient:
        def __init__(self, *_args, **_kwargs):
            pass

        def get_current_proxy(self):
            calls.append(("current_proxy",))
            return {
                "proxy_address": "203.0.113.30",
                "port": 6114,
                "username": "user",
                "password": "pass",
                "country_code": "US",
                "valid": True,
            }

    def fake_probe(_port, timeout_s=5):
        calls.append(("probe", timeout_s))
        return len([item for item in calls if item[0] == "probe"]) > 1

    def fake_swap(ip, port, username, password, **kwargs):
        calls.append(("swap", ip, port, username, password, kwargs))

    def fail_rotate(*_args, **_kwargs):
        raise AssertionError("current valid proxy should be restarted before refresh")

    monkeypatch.setattr(pipeline, "_local_tcp_port_open", lambda *_args, **_kwargs: True)
    monkeypatch.setattr(pipeline, "_probe_gost_upstream", fake_probe)
    monkeypatch.setattr(pipeline, "WebshareClient", FakeClient)
    monkeypatch.setattr(pipeline, "_swap_gost_relay", fake_swap)
    monkeypatch.setattr(pipeline, "_rotate_webshare_ip", fail_rotate)

    assert pipeline._ensure_gost_alive(card_cfg) is True
    assert calls == [
        ("probe", 8),
        ("current_proxy",),
        (
            "swap",
            "203.0.113.30",
            6114,
            "user",
            "pass",
            {"listen_port": 18898, "upstream_scheme": "socks5h", "probe_timeout_s": 8},
        ),
        ("probe", 8),
    ]


def test_prepare_paypal_browser_open_proxy_forces_us(monkeypatch):
    card_cfg = {"webshare": {"enabled": True, "api_key": "key", "lock_country": "JP", "max_latency_ms": 500}}
    captured = {}

    class FakeClient:
        def __init__(self, *_args, **_kwargs):
            pass

        def get_current_proxy(self):
            return {"proxy_address": "203.0.113.20", "country_code": "JP", "valid": True}

    def fake_rotate(cfg, **kwargs):
        captured["cfg"] = cfg
        captured["kwargs"] = kwargs
        return {"proxy_address": "203.0.113.30", "country_code": "US", "latency_ms": 220}

    monkeypatch.setattr(pipeline, "WebshareClient", FakeClient)
    monkeypatch.setattr(pipeline, "_rotate_webshare_ip", fake_rotate)
    monkeypatch.setattr(pipeline, "_ensure_gost_alive", lambda *_args, **_kwargs: True)

    result = pipeline._prepare_paypal_browser_open_proxy(card_cfg)

    assert result["country_code"] == "US"
    assert card_cfg["webshare"]["lock_country"] == "US"
    assert captured["kwargs"]["force"] is True
    assert captured["kwargs"]["start_gost"] is True


def test_prepare_paypal_browser_open_proxy_force_switches_to_pool_us_without_refresh(monkeypatch):
    card_cfg = {"webshare": {"enabled": True, "api_key": "key", "lock_country": "JP"}}
    calls = []

    class FakeClient:
        def __init__(self, *_args, **_kwargs):
            pass

        def get_current_proxy(self):
            return {
                "proxy_address": "203.0.113.30",
                "port": 6114,
                "country_code": "US",
                "valid": True,
            }

        def iter_proxies(self, *_args, **_kwargs):
            calls.append(("scan_pool", None, None))
            return iter([
                {
                    "proxy_address": "203.0.113.30",
                    "port": 6114,
                    "country_code": "US",
                    "valid": True,
                },
                {
                    "proxy_address": "203.0.113.44",
                    "port": 6114,
                    "country_code": "US",
                    "valid": True,
                },
            ])

    def fake_rotate(cfg, **kwargs):
        raise AssertionError("forced retry must not spend Webshare refresh quota")

    def fake_restart(candidate, cfg, listen_port, probe_timeout, **kwargs):
        calls.append(("restart_gost", candidate["proxy_address"], cfg["webshare"]["lock_country"]))
        return True

    monkeypatch.setattr(pipeline, "WebshareClient", FakeClient)
    monkeypatch.setattr(pipeline, "_rotate_webshare_ip", fake_rotate)
    monkeypatch.setattr(pipeline, "_restart_gost_from_webshare_proxy", fake_restart)
    monkeypatch.setattr(pipeline, "_ensure_gost_alive", lambda *_args, **_kwargs: True)

    result = pipeline._prepare_paypal_browser_open_proxy(card_cfg, force_refresh=True)

    assert result["proxy_address"] == "203.0.113.44"
    assert calls == [
        ("scan_pool", None, None),
        ("restart_gost", "203.0.113.44", "US"),
    ]
    assert card_cfg["webshare"]["lock_country"] == "US"


def test_prepare_paypal_browser_open_proxy_force_skips_previous_browser_proxy(monkeypatch):
    card_cfg = {"webshare": {"enabled": True, "api_key": "key", "lock_country": "JP"}}
    calls = []

    class FakeClient:
        def __init__(self, *_args, **_kwargs):
            pass

        def get_current_proxy(self):
            return {
                "proxy_address": "203.0.113.20",
                "port": 6114,
                "country_code": "US",
                "valid": True,
            }

        def iter_proxies(self, *_args, **_kwargs):
            calls.append(("scan_pool",))
            return iter([
                {
                    "proxy_address": "203.0.113.30",
                    "port": 6114,
                    "country_code": "US",
                    "valid": True,
                },
                {
                    "proxy_address": "203.0.113.44",
                    "port": 6114,
                    "country_code": "US",
                    "valid": True,
                },
            ])

    def fake_rotate(*_args, **_kwargs):
        raise AssertionError("forced retry must not spend Webshare refresh quota")

    def fake_restart(candidate, cfg, listen_port, probe_timeout, **kwargs):
        calls.append(("restart_gost", candidate["proxy_address"]))
        return True

    monkeypatch.setattr(pipeline, "WebshareClient", FakeClient)
    monkeypatch.setattr(pipeline, "_rotate_webshare_ip", fake_rotate)
    monkeypatch.setattr(pipeline, "_restart_gost_from_webshare_proxy", fake_restart)
    monkeypatch.setattr(pipeline, "_ensure_gost_alive", lambda *_args, **_kwargs: True)

    result = pipeline._prepare_paypal_browser_open_proxy(
        card_cfg,
        force_refresh=True,
        exclude_proxies=[{"proxy_address": "203.0.113.30", "port": 6114}],
    )

    assert result["proxy_address"] == "203.0.113.44"
    assert calls == [
        ("scan_pool",),
        ("restart_gost", "203.0.113.44"),
    ]


def test_gost_upstream_scheme_normalizes_socks5h_for_gost_command():
    assert pipeline._gost_upstream_scheme_for_command("socks5h") == "socks5"
    assert pipeline._gost_upstream_scheme_for_command("socks5") == "socks5"


def test_gost_binary_resolution_falls_back_when_gui_path_misses_homebrew(monkeypatch, tmp_path):
    """GUI-launched WebUI processes can miss Homebrew from PATH, but gost still exists."""
    fake_gost = tmp_path / "gost"
    fake_gost.write_text("#!/bin/sh\n", encoding="utf-8")
    fake_gost.chmod(0o755)
    monkeypatch.setattr(pipeline.shutil, "which", lambda _name: None)

    assert pipeline._resolve_gost_binary(candidates=(str(fake_gost),)) == str(fake_gost)


def test_gost_pid_lookup_handles_macos_pgrep_pid_only(monkeypatch):
    calls = []

    def fake_check_output(cmd, text=True):
        calls.append(cmd)
        if cmd == ["pgrep", "-f", "gost"]:
            return "123\n456\n"
        if cmd == ["ps", "-p", "123", "-o", "command="]:
            return "gost -L=socks5://:18898 -F=socks5://user:pass@203.0.113.30:6114\n"
        if cmd == ["ps", "-p", "456", "-o", "command="]:
            return "gost -L=socks5://:19000 -F=socks5://user:pass@203.0.113.31:6114\n"
        raise AssertionError(cmd)

    monkeypatch.setattr(pipeline.subprocess, "check_output", fake_check_output)

    assert pipeline._gost_pids_for_listen_port(18898) == [123]
    assert calls[0] == ["pgrep", "-f", "gost"]


def test_local_tcp_port_open_detects_listening_socket():
    sock = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
    sock.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
    sock.bind(("127.0.0.1", 0))
    sock.listen(1)
    port = sock.getsockname()[1]
    try:
        assert pipeline._local_tcp_port_open(port) is True
    finally:
        sock.close()

    assert pipeline._local_tcp_port_open(port) is False


def test_pipeline_fresh_only_opens_checkout_after_switching_to_us(tmp_path, monkeypatch):
    pay_cfg = tmp_path / "pay.json"
    reg_cfg = tmp_path / "reg.json"
    pay_cfg.write_text(json.dumps({
        "proxy": "socks5://127.0.0.1:18898",
        "webshare": {"enabled": True, "api_key": "key", "gost_listen_port": 18898},
        "fresh_checkout": {"auth": {"auto_register": {"config_path": str(reg_cfg)}}},
    }), encoding="utf-8")
    reg_cfg.write_text(json.dumps({"proxy": "socks5://127.0.0.1:18898"}), encoding="utf-8")
    calls = []

    class EmptyPool:
        domains = []
        provisioner = None

    class EmptyProxyPool:
        proxies = []

    def fake_register(config_path, **kwargs):
        calls.append(("register", config_path, json.loads(Path(config_path).read_text()), kwargs))
        return {
            "email": "person@example.com",
            "session_token": "sess",
            "access_token": "access",
            "device_id": "device",
            "signup_method": "email",
        }

    def fake_pay(config_path, **kwargs):
        calls.append(("pay", config_path, json.loads(Path(config_path).read_text()), kwargs))
        return {"status": "fresh_checkout_generated", "raw": {"url": "https://pay.openai.com/c/pay/cs_live_long"}}

    def fake_prepare_us(card_cfg, team_client=None):
        calls.append(("prepare_us", card_cfg))
        return {
            "country_code": "US",
            "proxy_address": "203.0.113.30",
            "port": 6114,
            "username": "user",
            "password": "pass",
        }

    def fake_open(config_path, checkout_url, **kwargs):
        calls.append(("open", config_path, json.loads(Path(config_path).read_text()), checkout_url, kwargs))
        return {"status": "checkout_opened", "raw": {"url": checkout_url}}

    monkeypatch.setattr(pipeline, "register", fake_register)
    monkeypatch.setattr(pipeline, "pay", fake_pay)
    monkeypatch.setattr(pipeline, "_prepare_paypal_browser_open_proxy", fake_prepare_us)
    monkeypatch.setattr(pipeline, "open_paypal_checkout_browser", fake_open)
    monkeypatch.setattr(pipeline, "_append_result", lambda _record: None)

    result = pipeline.pipeline(
        str(pay_cfg),
        cardw_config_path=str(reg_cfg),
        use_paypal=True,
        fresh_only=True,
        open_checkout_browser=True,
        pool=EmptyPool(),
        team_client=None,
        card_cfg=json.loads(pay_cfg.read_text()),
        proxy_pool=EmptyProxyPool(),
    )

    assert [item[0] for item in calls] == ["register", "pay", "prepare_us", "open"]
    assert calls[0][2]["proxy"] == ""
    assert calls[1][2]["proxy"] == ""
    assert calls[1][2]["fresh_checkout"]["proxy"] == ""
    assert calls[3][2]["proxy"] == "socks5://127.0.0.1:18898"
    assert calls[3][3] == "https://pay.openai.com/c/pay/cs_live_long"
    assert result["payment"]["status"] == "fresh_checkout_opened"
    assert result["payment"]["checkout_browser_status"] == "checkout_opened"


def test_pipeline_fresh_only_rotates_us_and_reopens_after_firefox_restart(tmp_path, monkeypatch):
    pay_cfg = tmp_path / "pay.json"
    reg_cfg = tmp_path / "reg.json"
    pay_cfg.write_text(json.dumps({
        "proxy": "socks5://127.0.0.1:18898",
        "webshare": {"enabled": True, "api_key": "key", "gost_listen_port": 18898},
        "paypal_browser": {
            "open_browser": "firefox",
            "firefox_paypal_generic_error_restart_attempts": 1,
        },
        "fresh_checkout": {"auth": {"auto_register": {"config_path": str(reg_cfg)}}},
    }), encoding="utf-8")
    reg_cfg.write_text(json.dumps({"proxy": "socks5://127.0.0.1:18898"}), encoding="utf-8")
    calls = []

    class EmptyPool:
        domains = []
        provisioner = None

    class EmptyProxyPool:
        proxies = []

    def fake_register(config_path, **kwargs):
        calls.append(("register", config_path, json.loads(Path(config_path).read_text()), kwargs))
        return {
            "email": "person@example.com",
            "session_token": "sess",
            "access_token": "access",
            "device_id": "device",
            "signup_method": "email",
        }

    def fake_pay(config_path, **kwargs):
        calls.append(("pay", config_path, json.loads(Path(config_path).read_text()), kwargs))
        return {"status": "fresh_checkout_generated", "raw": {"url": "https://pay.openai.com/c/pay/cs_live_long"}}

    def fake_prepare_us(card_cfg, team_client=None, **kwargs):
        calls.append(("prepare_us", kwargs))
        return {
            "country_code": "US",
            "proxy_address": "203.0.113.30" if not kwargs.get("force_refresh") else "203.0.113.44",
            "port": 6114,
            "username": "user",
            "password": "pass",
        }

    def fake_open(config_path, checkout_url, **kwargs):
        config = json.loads(Path(config_path).read_text())
        calls.append(("open", config, checkout_url, kwargs))
        if len([item for item in calls if item[0] == "open"]) == 1:
            return {
                "status": "checkout_restart_requested",
                "raw": {
                    "state": "checkout_restart_requested",
                    "reason": "paypal_generic_error",
                    "url": "https://www.paypal.com/pay?token=BA-test",
                },
            }
        return {"status": "checkout_completed", "raw": {"url": "https://chatgpt.com/"}}

    def fake_prepare_link_only(card_cfg, **_kwargs):
        card_cfg["proxy"] = ""
        if isinstance(card_cfg.get("webshare"), dict):
            card_cfg["webshare"]["enabled"] = False
        return {}

    monkeypatch.setattr(pipeline, "register", fake_register)
    monkeypatch.setattr(pipeline, "pay", fake_pay)
    monkeypatch.setattr(pipeline, "_prepare_paypal_browser_open_proxy", fake_prepare_us)
    monkeypatch.setattr(pipeline, "_prepare_paypal_link_only_proxy", fake_prepare_link_only)
    monkeypatch.setattr(pipeline, "open_paypal_checkout_browser", fake_open)
    monkeypatch.setattr(pipeline, "_append_result", lambda _record: None)

    result = pipeline.pipeline(
        str(pay_cfg),
        cardw_config_path=str(reg_cfg),
        use_paypal=True,
        fresh_only=True,
        open_checkout_browser=True,
        pool=EmptyPool(),
        team_client=None,
        card_cfg=json.loads(pay_cfg.read_text()),
        proxy_pool=EmptyProxyPool(),
    )

    assert [item[0] for item in calls] == ["register", "pay", "prepare_us", "open", "prepare_us", "open"]
    assert calls[2][1] == {}
    assert calls[4][1]["force_refresh"] is True
    assert calls[4][1]["exclude_proxies"][0]["proxy_address"] == "203.0.113.30"
    assert calls[3][1]["paypal_browser"]["firefox_restart_returns_to_parent"] is True
    assert calls[5][1]["paypal_browser"]["firefox_restart_returns_to_parent"] is True
    assert result["payment"]["status"] == "succeeded"
    assert result["payment"]["checkout_browser_status"] == "checkout_completed"


def test_checkout_browser_retry_excludes_previously_used_us_proxy(monkeypatch, tmp_path):
    pay_cfg = tmp_path / "pay.json"
    pay_cfg.write_text(json.dumps({
        "webshare": {"enabled": True, "api_key": "key"},
        "paypal_browser": {"firefox_paypal_generic_error_restart_attempts": 1},
    }), encoding="utf-8")
    prepare_calls = []
    open_calls = []

    def fake_prepare(card_cfg, team_client=None, force_refresh=False, exclude_proxies=None):
        prepare_calls.append({
            "force_refresh": force_refresh,
            "exclude_proxies": exclude_proxies,
        })
        if force_refresh:
            return {
                "proxy_address": "203.0.113.44",
                "port": 6114,
                "country_code": "US",
                "valid": True,
            }
        return {
            "proxy_address": "203.0.113.30",
            "port": 6114,
            "country_code": "US",
            "valid": True,
        }

    def fake_open(config_path, checkout_url, **kwargs):
        open_calls.append((config_path, checkout_url, kwargs))
        if len(open_calls) == 1:
            return {
                "status": "checkout_restart_requested",
                "raw": {
                    "state": "checkout_restart_requested",
                    "reason": "paypal_generic_error",
                    "url": "https://www.paypal.com/pay?token=BA-test",
                },
            }
        return {"status": "checkout_completed", "raw": {"url": "https://chatgpt.com/"}}

    monkeypatch.setattr(pipeline, "_prepare_paypal_browser_open_proxy", fake_prepare)
    monkeypatch.setattr(pipeline, "open_paypal_checkout_browser", fake_open)
    monkeypatch.setattr(pipeline, "_checkout_browser_open_config", lambda *_args, **_kwargs: str(pay_cfg))

    result = pipeline._open_paypal_checkout_browser_with_us_retry(
        str(pay_cfg),
        json.loads(pay_cfg.read_text()),
        json.loads(pay_cfg.read_text()),
        "https://pay.openai.com/c/pay/cs_live_long",
        timeout=600,
    )

    assert result["status"] == "checkout_completed"
    assert prepare_calls[0]["exclude_proxies"] is None
    assert prepare_calls[1]["force_refresh"] is True
    assert prepare_calls[1]["exclude_proxies"][0]["proxy_address"] == "203.0.113.30"


def test_card_open_checkout_url_uses_camoufox(monkeypatch, tmp_path):
    opened = {}
    user_script = tmp_path / "cc.user.js"
    user_script.write_text("window.__ccpayInjected = true;", encoding="utf-8")

    class FakePage:
        url = "about:blank"

        def on(self, event, handler):
            opened.setdefault("page_events", []).append(event)
            opened.setdefault("page_handlers", {})[event] = handler

        def goto(self, url, **kwargs):
            opened["url"] = url
            opened["goto_kwargs"] = kwargs
            self.url = url

        def screenshot(self, **kwargs):
            opened["screenshot"] = kwargs

        def wait_for_function(self, expression, **kwargs):
            opened.setdefault("wait_for_function", []).append((expression, kwargs))

        def wait_for_timeout(self, timeout):
            opened.setdefault("wait_for_timeout", []).append(timeout)

        def evaluate(self, _script):
            return {
                "url": self.url,
                "readyState": "interactive",
                "bodyTextLength": 24,
                "bodyChildCount": 1,
                "hasCheckoutSignal": True,
                "blank": False,
            }

    class FakeContext:
        def __init__(self):
            self.pages = [FakePage()]

        def __enter__(self):
            return self

        def __exit__(self, *_args):
            opened["closed"] = True

        def new_page(self):
            page = FakePage()
            self.pages.append(page)
            return page

        def expose_function(self, name, callback):
            opened.setdefault("exposed", {})[name] = callback

        def add_init_script(self, script):
            opened.setdefault("init_scripts", []).append(script)

        def on(self, event, handler):
            opened.setdefault("context_events", []).append(event)
            opened.setdefault("context_handlers", {})[event] = handler

    class FakeCamoufox:
        def __init__(self, **kwargs):
            opened["camoufox_kwargs"] = kwargs

        def __enter__(self):
            return FakeContext().__enter__()

        def __exit__(self, *_args):
            opened["closed"] = True

    fake_camoufox = types.ModuleType("camoufox.sync_api")
    fake_camoufox.Camoufox = FakeCamoufox
    fake_fingerprints = types.ModuleType("browserforge.fingerprints")

    class FakeScreen:
        def __init__(self, **kwargs):
            opened["screen_kwargs"] = kwargs

    fake_fingerprints.Screen = FakeScreen
    monkeypatch.setitem(sys.modules, "camoufox.sync_api", fake_camoufox)
    monkeypatch.setitem(sys.modules, "browserforge.fingerprints", fake_fingerprints)
    monkeypatch.setattr(card, "time", types.SimpleNamespace(sleep=lambda _seconds: None, time=card.time.time))

    result = card._open_checkout_url_in_camoufox(
        "https://pay.openai.com/c/pay/cs_live_long",
        {"paypal_browser": {"open_keep_alive": False, "user_script_path": str(user_script)}},
    )

    assert opened["url"] == "https://pay.openai.com/c/pay/cs_live_long"
    assert opened["goto_kwargs"]["wait_until"] == "load"
    assert opened["camoufox_kwargs"]["headless"] is False
    assert opened["camoufox_kwargs"]["persistent_context"] is True
    assert {"console", "pageerror"}.issubset(set(opened["page_events"]))
    assert opened["context_events"] == ["page"]
    assert "__ccpay_gm_xmlhttpRequest" in opened["exposed"]
    gm_shim = next(script for script in opened["init_scripts"] if "GM_xmlhttpRequest shim ready" in script)
    assert "globalThis.__ccpay_gm_xmlhttpRequest" in gm_shim
    assert "GM_xmlhttpRequest bridge missing" in gm_shim
    assert any("__ccpayInjected" in script for script in opened["init_scripts"])
    wrapper = next(script for script in opened["init_scripts"] if "__ccpayInjected" in script)
    assert "__ccpayUserScriptRunAt" in wrapper
    assert "[ccpay userscript] running uploaded script" in wrapper
    assert "top=${window.top === window}" in wrapper
    assert "loadWaitMs" in wrapper
    assert "load-wait-timeout" in wrapper
    assert "waitForCheckoutReady" in wrapper
    assert "waitForPayPalReady" in wrapper
    assert "prepareCheckoutCompatibility" in wrapper
    assert "__ccpayIsPaypalLoginPage" in wrapper
    assert "__ccpayIsPaypalCheckoutPage" in wrapper
    assert "__ccpayInstallPaypalRerunWatcher" in wrapper
    assert "__ccpayPaypalUploadedRunKeys" in wrapper
    assert "paypalStageKey" in wrapper
    assert "uploaded script already ran for paypal stage" in wrapper
    assert "skip uploaded script on paypal otp" in wrapper
    assert "clickPayPalConsentButton" in wrapper
    assert "consentButton" in wrapper
    assert "Agree and Continue" in wrapper
    assert "__ccpayCheckoutConfigFillDoneAt" in wrapper
    assert "post-uploaded-delayed" in wrapper
    assert "Create an Account" in wrapper
    assert "paypal-accordion-item-button" in wrapper
    assert "termsOfServiceConsentCheckbox" in wrapper
    assert "startHostedCheckoutFinalSubmitLoop" in wrapper
    assert "clickHostedCheckoutFinalSubmit" in wrapper
    assert "hosted final submit clicked" in wrapper
    assert "fillHostedBillingAddress" in wrapper
    assert "hostedBillingHasZipError" in wrapper
    assert "Enter address manually" in wrapper
    assert "billingAddressLine1" in wrapper
    assert "billingLocality" in wrapper
    assert "billingPostalCode" in wrapper
    assert "billingAdministrativeArea" in wrapper
    assert "United States" in wrapper
    assert "const text = [controlText(el), nearbyText(el)].join(' ');" in wrapper
    assert ".filter((el) => isVisible(el) && (!el.id || !document.getElementById(legacyId)))" in wrapper
    assert "const shouldManagePayPalCountry" in wrapper
    assert "if (shouldManagePayPalCountry())" in wrapper
    assert "assignLegacyId('country', 'select'," in wrapper
    assert "assignLegacyId('country', 'select, input, button" not in wrapper
    assert "street\\s*address" in wrapper
    assert "document.readyState === 'complete'" in wrapper
    assert "MutationObserver" in wrapper
    assert "observer.observe(document.documentElement, { childList: true, subtree: true });" in wrapper
    assert "attributes: true" not in wrapper
    assert "requestAnimationFrame" in wrapper
    assert opened["wait_for_function"][0][0] == "() => Boolean(window.__ccpayUserScriptRunAt)"
    assert result["state"] == "checkout_opened"
    assert result["url"] == "https://pay.openai.com/c/pay/cs_live_long"


def test_checkout_submit_state_does_not_require_absent_billing_fields():
    source = inspect.getsource(card._checkout_submit_state)

    assert "presentBillingFields.length === 0" in source
    assert "billingFieldsReady" in source


def test_checkout_submit_state_blocks_invalid_zip_message():
    source = inspect.getsource(card._checkout_submit_state)

    assert "Invalid ZIP code" in source
    assert "billing-zip-invalid" in source


def test_configured_checkout_browser_can_open_firefox(monkeypatch):
    calls = []

    def fake_firefox(url, cfg, proxy_url=""):
        calls.append(("firefox", url, cfg, proxy_url))
        return {"state": "checkout_opened", "browser": "firefox", "url": url}

    def fake_camoufox(url, cfg, proxy_url=""):
        calls.append(("camoufox", url, cfg, proxy_url))
        return {"state": "checkout_opened", "browser": "camoufox", "url": url}

    monkeypatch.setattr(card, "_open_checkout_url_in_firefox", fake_firefox)
    monkeypatch.setattr(card, "_open_checkout_url_in_camoufox", fake_camoufox)

    result = card._open_checkout_url_in_configured_browser(
        "https://pay.openai.com/c/pay/cs_live_long",
        {"paypal_browser": {"open_browser": "firefox"}},
        proxy_url="socks5://127.0.0.1:18899",
    )

    assert result["browser"] == "firefox"
    assert [item[0] for item in calls] == ["firefox"]
    assert calls[0][3] == "socks5://127.0.0.1:18899"


def test_card_open_checkout_url_uses_firefox_webextension(monkeypatch, tmp_path):
    opened = {}
    user_script = tmp_path / "cc.user.js"
    user_script.write_text("window.__ccpayInjected = true;", encoding="utf-8")
    profile_dir = tmp_path / "firefox-profile"

    class FakeProc:
        pid = 4321
        returncode = 0

        def wait(self):
            opened["waited"] = True
            return 0

    def fake_popen(cmd, **kwargs):
        opened["cmd"] = cmd
        opened["popen_kwargs"] = kwargs
        return FakeProc()

    class FakeSocket:
        def __enter__(self):
            return self

        def __exit__(self, *_args):
            return False

    monkeypatch.setattr(card.socket, "create_connection", lambda *_args, **_kwargs: FakeSocket())
    monkeypatch.setattr(card.subprocess, "Popen", fake_popen)
    monkeypatch.setattr(card, "time", types.SimpleNamespace(sleep=lambda _seconds: None, time=card.time.time))

    result = card._open_checkout_url_in_firefox(
        "https://pay.openai.com/c/pay/cs_live_long",
        {
            "paypal_browser": {
                "open_browser": "firefox",
                "open_keep_alive": False,
                "open_profile_dir": str(profile_dir),
                "firefox_binary": "/Applications/Firefox.app/Contents/MacOS/firefox",
                "firefox_web_ext_command": "/usr/local/bin/web-ext",
                "firefox_network_trace_path": str(tmp_path / "firefox-network.jsonl"),
                "user_script_path": str(user_script),
            }
        },
        proxy_url="socks5://127.0.0.1:18899",
    )

    cmd = opened["cmd"]
    assert cmd[:2] == ["/usr/local/bin/web-ext", "run"]
    assert "--source-dir" in cmd
    extension_dir = Path(cmd[cmd.index("--source-dir") + 1])
    assert cmd[cmd.index("--firefox") + 1] == "/Applications/Firefox.app/Contents/MacOS/firefox"
    assert cmd[cmd.index("--firefox-profile") + 1] == str(profile_dir)
    assert cmd[cmd.index("--start-url") + 1] == "https://pay.openai.com/c/pay/cs_live_long"
    assert (extension_dir / "manifest.json").exists()
    assert (extension_dir / "gm_xmlhttp_request.js").exists()
    profile_prefs = (profile_dir / "user.js").read_text(encoding="utf-8")
    assert 'user_pref("browser.aboutwelcome.enabled", false);' in profile_prefs
    assert 'user_pref("browser.startup.homepage_override.mstone", "ignore");' in profile_prefs
    assert 'user_pref("datareporting.policy.dataSubmissionPolicyBypassNotification", true);' in profile_prefs
    assert 'user_pref("network.proxy.type", 1);' in profile_prefs
    assert 'user_pref("network.proxy.socks", "127.0.0.1");' in profile_prefs
    assert 'user_pref("network.proxy.socks_port", 18899);' in profile_prefs
    assert 'user_pref("network.proxy.socks_remote_dns", true);' in profile_prefs
    injected_script = (extension_dir / "checkout_userscript.js").read_text(encoding="utf-8")
    assert "__ccpayInjected" in injected_script
    assert "__ccpayUserScriptRunAt" in injected_script
    assert result["browser"] == "firefox"
    assert result["state"] == "checkout_opened"
    assert result["network_trace_log"] == str(tmp_path / "firefox-network.jsonl")


def test_card_open_checkout_url_does_not_trace_firefox_network_by_default(monkeypatch, tmp_path):
    user_script = tmp_path / "cc.user.js"
    user_script.write_text("window.__ccpayInjected = true;", encoding="utf-8")
    profile_dir = tmp_path / "profile"
    opened = {}

    class FakeProc:
        pid = 4321
        returncode = 0

    def fake_popen(cmd, **kwargs):
        opened["cmd"] = cmd
        opened["popen_kwargs"] = kwargs
        return FakeProc()

    monkeypatch.setattr(card.subprocess, "Popen", fake_popen)
    monkeypatch.setattr(card, "time", types.SimpleNamespace(sleep=lambda _seconds: None, time=card.time.time))

    result = card._open_checkout_url_in_firefox(
        "https://pay.openai.com/c/pay/cs_live_long",
        {
            "paypal_browser": {
                "open_browser": "firefox",
                "open_keep_alive": False,
                "open_profile_dir": str(profile_dir),
                "firefox_binary": "/Applications/Firefox.app/Contents/MacOS/firefox",
                "firefox_web_ext_command": "/usr/local/bin/web-ext",
                "user_script_path": str(user_script),
            }
        },
    )

    extension_dir = Path(opened["cmd"][opened["cmd"].index("--source-dir") + 1])
    background = (extension_dir / "background.js").read_text(encoding="utf-8")
    assert 'const NETWORK_TRACE_CALLBACK_URL = "";' in background
    assert not list((tmp_path / "logs").glob("firefox-network-*.jsonl"))
    assert result["network_trace_log"] == ""


def test_firefox_web_ext_command_falls_back_to_homebrew_path(monkeypatch):
    def fake_exists(path):
        return path == "/opt/homebrew/bin/web-ext"

    monkeypatch.setattr(card.shutil, "which", lambda _name: None)
    monkeypatch.setattr(card.os.path, "exists", fake_exists)

    assert card._firefox_web_ext_command({}) == ["/opt/homebrew/bin/web-ext"]


def test_firefox_extension_reports_chatgpt_completion(tmp_path):
    user_script = tmp_path / "cc.user.js"
    user_script.write_text("window.__ccpayInjected = true;", encoding="utf-8")
    extension_dir = Path(card._write_firefox_checkout_extension(
        {"paypal_browser": {"user_script_path": str(user_script)}},
        str(tmp_path / "profile"),
        completion_callback={"url": "http://127.0.0.1:54321/complete", "token": "tok123"},
    ))

    manifest = json.loads((extension_dir / "manifest.json").read_text(encoding="utf-8"))
    assert "*://chatgpt.com/*" in manifest["permissions"]
    assert "http://127.0.0.1/*" in manifest["permissions"]
    assert any(item["js"] == ["completion_watcher.js"] for item in manifest["content_scripts"])
    background = (extension_dir / "background.js").read_text(encoding="utf-8")
    watcher = (extension_dir / "completion_watcher.js").read_text(encoding="utf-8")
    assert "ccpay_checkout_completed" in background
    assert "browser.windows.remove" in background
    assert "http://127.0.0.1:54321/complete" in background
    assert "tok123" in background
    assert "chatgpt.com" in watcher


def test_firefox_extension_records_interface_requests(tmp_path):
    user_script = tmp_path / "cc.user.js"
    user_script.write_text("window.__ccpayInjected = true;", encoding="utf-8")
    trace_path = tmp_path / "firefox-network.jsonl"
    server, _state, callback = card._start_firefox_checkout_completion_server(
        enable_completion=False,
        network_trace_path=str(trace_path),
    )
    try:
        extension_dir = Path(card._write_firefox_checkout_extension(
            {"paypal_browser": {"user_script_path": str(user_script)}},
            str(tmp_path / "profile"),
            completion_callback=callback,
        ))
        manifest = json.loads((extension_dir / "manifest.json").read_text(encoding="utf-8"))
        background = (extension_dir / "background.js").read_text(encoding="utf-8")

        assert "webRequest" in manifest["permissions"]
        assert "<all_urls>" in manifest["permissions"]
        assert "ccpay_trace_firefox_network" in background
        assert "onBeforeRequest" in background
        assert "onHeadersReceived" in background
        assert "isLocalTraceCallbackUrl" in background

        payload = {
            "event": "request",
            "requestId": "abc",
            "method": "POST",
            "type": "xmlhttprequest",
            "url": "https://chatgpt.com/backend-api/test?code=secret-code&ok=1",
            "requestHeaders": [
                {"name": "Authorization", "value": "Bearer secret-token"},
                {"name": "X-Test", "value": "visible"},
            ],
            "requestBody": {"formData": {"password": ["secret"], "name": ["Ada"]}},
        }
        request = card.urllib.request.Request(
            callback["network_url"] + f"?token={callback['token']}",
            data=json.dumps(payload).encode("utf-8"),
            headers={"Content-Type": "application/json"},
            method="POST",
        )
        with card.urllib.request.urlopen(request, timeout=2) as resp:
            assert resp.status == 200
    finally:
        server.shutdown()
        server.server_close()

    records = [json.loads(line) for line in trace_path.read_text(encoding="utf-8").splitlines()]
    assert records[0]["url"] == "https://chatgpt.com/backend-api/test?code=%3Credacted%3E&ok=1"
    assert records[0]["requestHeaders"][0]["value"] == "<redacted>"
    assert records[0]["requestHeaders"][1]["value"] == "visible"
    assert records[0]["requestBody"]["formData"]["password"] == "<redacted>"
    assert records[0]["requestBody"]["formData"]["name"] == ["Ada"]


def test_firefox_extension_excludes_local_trace_callbacks(tmp_path):
    user_script = tmp_path / "cc.user.js"
    user_script.write_text("window.__ccpayInjected = true;", encoding="utf-8")
    extension_dir = Path(card._write_firefox_checkout_extension(
        {"paypal_browser": {"user_script_path": str(user_script)}},
        str(tmp_path / "profile"),
        completion_callback={
            "url": "http://127.0.0.1:54321/complete",
            "network_url": "http://127.0.0.1:54321/network",
            "token": "tok123",
        },
    ))

    background = (extension_dir / "background.js").read_text(encoding="utf-8")

    assert "isLocalTraceCallbackUrl(parsed)" in background
    assert "['127.0.0.1', 'localhost'].includes(parsed.hostname)" in background
    assert "parsed.pathname === '/network'" in background
    assert "parsed.pathname === '/complete'" in background
    assert "parsed.pathname === '/restart'" in background


def test_firefox_extension_refreshes_stripe_redirect_network_errors(tmp_path):
    user_script = tmp_path / "cc.user.js"
    user_script.write_text("window.__ccpayInjected = true;", encoding="utf-8")
    extension_dir = Path(card._write_firefox_checkout_extension(
        {
            "paypal_browser": {
                "user_script_path": str(user_script),
                "firefox_neterror_refresh_attempts": 4,
                "firefox_neterror_refresh_delay_ms": 750,
            }
        },
        str(tmp_path / "profile"),
    ))

    manifest = json.loads((extension_dir / "manifest.json").read_text(encoding="utf-8"))
    background = (extension_dir / "background.js").read_text(encoding="utf-8")

    assert "webNavigation" in manifest["permissions"]
    assert "tabs" in manifest["permissions"]
    assert "*://pm-redirects.stripe.com/*" in manifest["permissions"]
    assert "browser.webNavigation.onErrorOccurred" in background
    assert "pm-redirects.stripe.com" in background
    assert "browser.tabs.reload" in background
    assert '"attempts": 4' in background
    assert '"delay_ms": 750' in background


def test_firefox_extension_refreshes_paypal_js_adblock_page(tmp_path):
    user_script = tmp_path / "cc.user.js"
    user_script.write_text("window.__ccpayInjected = true;", encoding="utf-8")
    extension_dir = Path(card._write_firefox_checkout_extension(
        {
            "paypal_browser": {
                "user_script_path": str(user_script),
                "firefox_paypal_error_refresh_attempts": 5,
                "firefox_paypal_error_refresh_delay_ms": 900,
            }
        },
        str(tmp_path / "profile"),
    ))

    manifest = json.loads((extension_dir / "manifest.json").read_text(encoding="utf-8"))
    watcher = (extension_dir / "paypal_refresh_watcher.js").read_text(encoding="utf-8")

    assert any(item["js"] == ["paypal_refresh_watcher.js"] for item in manifest["content_scripts"])
    assert "Please enable JS and disable any ad blocker" in watcher
    assert "location.reload()" in watcher
    assert '"attempts": 5' in watcher
    assert '"delay_ms": 900' in watcher


def test_firefox_extension_reports_paypal_generic_error_restart(tmp_path):
    user_script = tmp_path / "cc.user.js"
    user_script.write_text("window.__ccpayInjected = true;", encoding="utf-8")
    extension_dir = Path(card._write_firefox_checkout_extension(
        {"paypal_browser": {"user_script_path": str(user_script)}},
        str(tmp_path / "profile"),
        completion_callback={"url": "http://127.0.0.1:54321/complete", "token": "tok123"},
    ))

    background = (extension_dir / "background.js").read_text(encoding="utf-8")
    watcher = (extension_dir / "paypal_refresh_watcher.js").read_text(encoding="utf-8")

    assert "ccpay_checkout_restart_requested" in background
    assert "notifyCheckoutRestartRequested" in background
    assert "/restart" in background
    assert "checkoutweb/genericError" in watcher
    assert "something went wrong" in watcher
    assert "ccpay_checkout_restart_requested" in watcher


def test_firefox_extension_keeps_watching_delayed_paypal_chinese_generic_error(tmp_path):
    user_script = tmp_path / "cc.user.js"
    user_script.write_text("window.__ccpayInjected = true;", encoding="utf-8")
    extension_dir = Path(card._write_firefox_checkout_extension(
        {"paypal_browser": {"user_script_path": str(user_script)}},
        str(tmp_path / "profile"),
        completion_callback={"url": "http://127.0.0.1:54321/complete", "token": "tok123"},
    ))

    manifest = json.loads((extension_dir / "manifest.json").read_text(encoding="utf-8"))
    watcher = (extension_dir / "paypal_refresh_watcher.js").read_text(encoding="utf-8")

    assert any(
        item["js"] == ["paypal_refresh_watcher.js"]
        and "*://www.paypal.com/*" in item["matches"]
        and "*://paypal.com/*" in item["matches"]
        for item in manifest["content_scripts"]
    )
    assert "遇到了一些问题" in watcher
    assert "请稍后重试" in watcher
    assert "MutationObserver" in watcher
    assert "setInterval" in watcher
    assert "ccpay_checkout_restart_requested" in watcher


def test_firefox_extension_restarts_when_hosted_checkout_lacks_paypal_option(tmp_path):
    user_script = tmp_path / "cc.user.js"
    user_script.write_text("window.__ccpayInjected = true;", encoding="utf-8")
    extension_dir = Path(card._write_firefox_checkout_extension(
        {"paypal_browser": {"user_script_path": str(user_script)}},
        str(tmp_path / "profile"),
        completion_callback={"url": "http://127.0.0.1:54321/complete", "token": "tok123"},
    ))

    manifest = json.loads((extension_dir / "manifest.json").read_text(encoding="utf-8"))
    watcher = (extension_dir / "hosted_checkout_watcher.js").read_text(encoding="utf-8")

    assert any(
        item["js"] == ["hosted_checkout_watcher.js"]
        and "*://pay.openai.com/*" in item["matches"]
        for item in manifest["content_scripts"]
    )
    assert "hosted_paypal_option_missing" in watcher
    assert "paypal-accordion-item-button" in watcher
    assert "Payment method" in watcher
    assert "ccpay_checkout_restart_requested" in watcher


def test_firefox_extension_reports_paypal_security_challenge_restart(tmp_path):
    user_script = tmp_path / "cc.user.js"
    user_script.write_text("window.__ccpayInjected = true;", encoding="utf-8")
    extension_dir = Path(card._write_firefox_checkout_extension(
        {"paypal_browser": {"user_script_path": str(user_script)}},
        str(tmp_path / "profile"),
        completion_callback={"url": "http://127.0.0.1:54321/complete", "token": "tok123"},
    ))

    watcher = (extension_dir / "paypal_refresh_watcher.js").read_text(encoding="utf-8")

    assert "paypal_security_challenge_blocked" in watcher
    assert "security challenge" in watcher
    assert "无法加载安全挑战" in watcher
    assert "ccpay_checkout_restart_requested" in watcher


def test_firefox_extension_watches_paypal_ddc_iframe_for_security_challenge(tmp_path):
    user_script = tmp_path / "cc.user.js"
    user_script.write_text("window.__ccpayInjected = true;", encoding="utf-8")
    extension_dir = Path(card._write_firefox_checkout_extension(
        {"paypal_browser": {"user_script_path": str(user_script)}},
        str(tmp_path / "profile"),
        completion_callback={"url": "http://127.0.0.1:54321/complete", "token": "tok123"},
    ))

    manifest = json.loads((extension_dir / "manifest.json").read_text(encoding="utf-8"))
    watcher = (extension_dir / "paypal_security_challenge_watcher.js").read_text(encoding="utf-8")

    assert any(
        item["js"] == ["paypal_security_challenge_watcher.js"]
        and item["all_frames"] is True
        and "*://geo.ddc.paypal.com/captcha/*" in item["matches"]
        for item in manifest["content_scripts"]
    )
    assert "paypal_security_challenge_blocked" in watcher
    assert "您已被阻止" in watcher
    assert "ccpay_checkout_restart_requested" in watcher


def test_firefox_restart_callback_accepts_paypal_ddc_iframe_url():
    server, state, callback = card._start_firefox_checkout_completion_server()
    try:
        request = card.urllib.request.Request(
            callback["url"].replace("/complete", "/restart")
            + f"?token={callback['token']}"
            + "&reason=paypal_security_challenge_blocked"
            + "&url=https%3A%2F%2Fgeo.ddc.paypal.com%2Fcaptcha%2F%3FinitialCid%3Dtest",
            method="POST",
        )
        with card.urllib.request.urlopen(request, timeout=2) as resp:
            assert resp.status == 200
    finally:
        server.shutdown()
        server.server_close()

    assert state["restart_requested"] is True
    assert state["restart_reason"] == "paypal_security_challenge_blocked"


def test_firefox_restart_callback_accepts_hosted_checkout_url():
    server, state, callback = card._start_firefox_checkout_completion_server()
    try:
        request = card.urllib.request.Request(
            callback["url"].replace("/complete", "/restart")
            + f"?token={callback['token']}"
            + "&reason=hosted_paypal_option_missing"
            + "&url=https%3A%2F%2Fpay.openai.com%2Fc%2Fpay%2Fcs_live_test",
            method="POST",
        )
        with card.urllib.request.urlopen(request, timeout=2) as resp:
            assert resp.status == 200
    finally:
        server.shutdown()
        server.server_close()

    assert state["restart_requested"] is True
    assert state["restart_reason"] == "hosted_paypal_option_missing"


def test_firefox_open_marks_completed_after_chatgpt_callback(monkeypatch, tmp_path):
    user_script = tmp_path / "cc.user.js"
    user_script.write_text("window.__ccpayInjected = true;", encoding="utf-8")
    profile_dir = tmp_path / "firefox-profile"

    class FakeProc:
        pid = 4321
        returncode = None

        def poll(self):
            return self.returncode

        def wait(self, timeout=None):
            self.returncode = 0
            return 0

    def fake_popen(cmd, **_kwargs):
        extension_dir = Path(cmd[cmd.index("--source-dir") + 1])
        background = (extension_dir / "background.js").read_text(encoding="utf-8")
        callback_url = re.search(r'COMPLETION_CALLBACK_URL = "([^"]+)"', background).group(1)
        token = re.search(r'COMPLETION_CALLBACK_TOKEN = "([^"]+)"', background).group(1)
        request = card.urllib.request.Request(
            f"{callback_url}?token={token}&url=https%3A%2F%2Fchatgpt.com%2F",
            method="POST",
        )
        with card.urllib.request.urlopen(request, timeout=2) as resp:
            assert resp.status == 200
        return FakeProc()

    monkeypatch.setattr(card.subprocess, "Popen", fake_popen)
    monkeypatch.setattr(card.time, "sleep", lambda _seconds: None)

    result = card._open_checkout_url_in_firefox(
        "https://pay.openai.com/c/pay/cs_live_long",
        {
            "paypal_browser": {
                "open_browser": "firefox",
                "open_keep_alive": True,
                "open_profile_dir": str(profile_dir),
                "firefox_binary": "/Applications/Firefox.app/Contents/MacOS/firefox",
                "firefox_web_ext_command": "/usr/local/bin/web-ext",
                "user_script_path": str(user_script),
            }
        },
    )

    assert result["state"] == "checkout_completed"
    assert result["url"] == "https://chatgpt.com/"


def test_firefox_open_restarts_after_paypal_generic_error_callback(monkeypatch, tmp_path):
    user_script = tmp_path / "cc.user.js"
    user_script.write_text("window.__ccpayInjected = true;", encoding="utf-8")
    opened = {"popen_calls": 0, "stopped": 0}

    class FakeProc:
        def __init__(self):
            self.pid = 4300 + opened["popen_calls"]
            self.returncode = None

        def poll(self):
            return self.returncode

        def wait(self, timeout=None):
            self.returncode = 0
            return 0

    def fake_popen(cmd, **_kwargs):
        opened["popen_calls"] += 1
        extension_dir = Path(cmd[cmd.index("--source-dir") + 1])
        background = (extension_dir / "background.js").read_text(encoding="utf-8")
        callback_url = re.search(r'COMPLETION_CALLBACK_URL = "([^"]+)"', background).group(1)
        token = re.search(r'COMPLETION_CALLBACK_TOKEN = "([^"]+)"', background).group(1)
        if opened["popen_calls"] == 1:
            restart_url = callback_url.replace("/complete", "/restart")
            query = (
                f"{restart_url}?token={token}"
                "&reason=paypal_generic_error"
                "&url=https%3A%2F%2Fwww.paypal.com%2Fcheckoutweb%2FgenericError"
            )
        else:
            query = f"{callback_url}?token={token}&url=https%3A%2F%2Fchatgpt.com%2F"
        request = card.urllib.request.Request(query, method="POST")
        with card.urllib.request.urlopen(request, timeout=2) as resp:
            assert resp.status == 200
        return FakeProc()

    def fake_stop(proc, log_path, wait_timeout=5.0):
        opened["stopped"] += 1
        proc.returncode = 0

    monkeypatch.setattr(card.subprocess, "Popen", fake_popen)
    monkeypatch.setattr(card, "_stop_firefox_checkout_process", fake_stop)
    monkeypatch.setattr(card.time, "sleep", lambda _seconds: None)

    result = card._open_checkout_url_in_firefox(
        "https://pay.openai.com/c/pay/cs_live_long",
        {
            "paypal_browser": {
                "open_browser": "firefox",
                "open_keep_alive": True,
                "firefox_paypal_generic_error_restart_attempts": 1,
                "firefox_binary": "/Applications/Firefox.app/Contents/MacOS/firefox",
                "firefox_web_ext_command": "/usr/local/bin/web-ext",
                "user_script_path": str(user_script),
            }
        },
    )

    assert result["state"] == "checkout_completed"
    assert result["url"] == "https://chatgpt.com/"
    assert opened["popen_calls"] == 2
    assert opened["stopped"] == 2


def test_firefox_open_times_out_and_closes_checkout_process(monkeypatch, tmp_path):
    user_script = tmp_path / "cc.user.js"
    user_script.write_text("window.__ccpayInjected = true;", encoding="utf-8")
    opened = {"popen_calls": 0, "stopped": 0}

    class FakeProc:
        pid = 4501
        returncode = None

        def poll(self):
            return self.returncode

        def wait(self, timeout=None):
            self.returncode = 0
            return 0

    class FakeEvent:
        def wait(self, timeout=None):
            return False

    class FakeServer:
        def shutdown(self):
            pass

        def server_close(self):
            pass

    def fake_popen(_cmd, **_kwargs):
        opened["popen_calls"] += 1
        return FakeProc()

    def fake_start_server(**_kwargs):
        return (
            FakeServer(),
            {"event": FakeEvent(), "completed": False, "restart_requested": False},
            {"url": "http://127.0.0.1:54321/complete", "token": "tok"},
        )

    def fake_stop(proc, log_path, wait_timeout=5.0):
        opened["stopped"] += 1
        proc.returncode = 0

    times = iter([100.0, 102.0, 103.0])
    monkeypatch.setattr(card.time, "time", lambda: next(times, 103.0))
    monkeypatch.setattr(card.subprocess, "Popen", fake_popen)
    monkeypatch.setattr(card, "_start_firefox_checkout_completion_server", fake_start_server)
    monkeypatch.setattr(card, "_stop_firefox_checkout_process", fake_stop)

    result = card._open_checkout_url_in_firefox(
        "https://pay.openai.com/c/pay/cs_live_long",
        {
            "paypal_browser": {
                "open_browser": "firefox",
                "open_keep_alive": True,
                "checkout_browser_timeout_s": 1,
                "firefox_binary": "/Applications/Firefox.app/Contents/MacOS/firefox",
                "firefox_web_ext_command": "/usr/local/bin/web-ext",
                "user_script_path": str(user_script),
            }
        },
    )

    assert result["state"] == "checkout_browser_timeout"
    assert result["reason"] == "超时pay失败,请重试"
    assert result["timeout_s"] == 1
    assert opened == {"popen_calls": 1, "stopped": 1}


def test_firefox_open_returns_restart_request_to_parent_when_configured(monkeypatch, tmp_path):
    user_script = tmp_path / "cc.user.js"
    user_script.write_text("window.__ccpayInjected = true;", encoding="utf-8")
    opened = {"popen_calls": 0, "stopped": 0}

    class FakeProc:
        pid = 4401
        returncode = None

        def poll(self):
            return self.returncode

        def wait(self, timeout=None):
            self.returncode = 0
            return 0

    def fake_popen(cmd, **_kwargs):
        opened["popen_calls"] += 1
        extension_dir = Path(cmd[cmd.index("--source-dir") + 1])
        background = (extension_dir / "background.js").read_text(encoding="utf-8")
        callback_url = re.search(r'COMPLETION_CALLBACK_URL = "([^"]+)"', background).group(1)
        token = re.search(r'COMPLETION_CALLBACK_TOKEN = "([^"]+)"', background).group(1)
        restart_url = callback_url.replace("/complete", "/restart")
        request = card.urllib.request.Request(
            f"{restart_url}?token={token}"
            "&reason=paypal_generic_error"
            "&url=https%3A%2F%2Fwww.paypal.com%2Fpay%3Ftoken%3DBA-test",
            method="POST",
        )
        with card.urllib.request.urlopen(request, timeout=2) as resp:
            assert resp.status == 200
        return FakeProc()

    def fake_stop(proc, log_path, wait_timeout=5.0):
        opened["stopped"] += 1
        proc.returncode = 0

    monkeypatch.setattr(card.subprocess, "Popen", fake_popen)
    monkeypatch.setattr(card, "_stop_firefox_checkout_process", fake_stop)
    monkeypatch.setattr(card.time, "sleep", lambda _seconds: None)

    result = card._open_checkout_url_in_firefox(
        "https://pay.openai.com/c/pay/cs_live_long",
        {
            "paypal_browser": {
                "open_browser": "firefox",
                "open_keep_alive": True,
                "firefox_restart_returns_to_parent": True,
                "firefox_paypal_generic_error_restart_attempts": 0,
                "firefox_binary": "/Applications/Firefox.app/Contents/MacOS/firefox",
                "firefox_web_ext_command": "/usr/local/bin/web-ext",
                "user_script_path": str(user_script),
            }
        },
    )

    assert result["state"] == "checkout_restart_requested"
    assert result["reason"] == "paypal_generic_error"
    assert result["url"] == "https://www.paypal.com/pay?token=BA-test"
    assert opened["popen_calls"] == 1
    assert opened["stopped"] == 1


def test_firefox_open_terminates_process_group_after_chatgpt_callback(monkeypatch, tmp_path):
    user_script = tmp_path / "cc.user.js"
    user_script.write_text("window.__ccpayInjected = true;", encoding="utf-8")
    profile_dir = tmp_path / "firefox-profile"
    opened = {"killed_pg": False, "terminated": False}

    class FakeProc:
        pid = 4321
        returncode = None

        def poll(self):
            return self.returncode

        def wait(self, timeout=None):
            if opened["killed_pg"] or opened["terminated"]:
                self.returncode = 0
                return 0
            raise card.subprocess.TimeoutExpired("web-ext", timeout)

        def terminate(self):
            opened["terminated"] = True
            self.returncode = 0

    fake_proc = FakeProc()

    def fake_popen(cmd, **_kwargs):
        extension_dir = Path(cmd[cmd.index("--source-dir") + 1])
        background = (extension_dir / "background.js").read_text(encoding="utf-8")
        callback_url = re.search(r'COMPLETION_CALLBACK_URL = "([^"]+)"', background).group(1)
        token = re.search(r'COMPLETION_CALLBACK_TOKEN = "([^"]+)"', background).group(1)
        request = card.urllib.request.Request(
            f"{callback_url}?token={token}&url=https%3A%2F%2Fchatgpt.com%2F",
            method="POST",
        )
        with card.urllib.request.urlopen(request, timeout=2) as resp:
            assert resp.status == 200
        return fake_proc

    def fake_killpg(pgid, sig):
        opened["killed_pg"] = (pgid, sig)
        fake_proc.returncode = 0

    monkeypatch.setattr(card.subprocess, "Popen", fake_popen)
    monkeypatch.setattr(card.os, "getpgid", lambda pid: 9876)
    monkeypatch.setattr(card.os, "killpg", fake_killpg)
    monkeypatch.setattr(card.time, "sleep", lambda _seconds: None)

    result = card._open_checkout_url_in_firefox(
        "https://pay.openai.com/c/pay/cs_live_long",
        {
            "paypal_browser": {
                "open_browser": "firefox",
                "open_keep_alive": True,
                "open_profile_dir": str(profile_dir),
                "firefox_binary": "/Applications/Firefox.app/Contents/MacOS/firefox",
                "firefox_web_ext_command": "/usr/local/bin/web-ext",
                "user_script_path": str(user_script),
            }
        },
    )

    assert result["state"] == "checkout_completed"
    assert opened["killed_pg"] or opened["terminated"]


def test_keep_open_returns_completed_when_paypal_redirects_to_chatgpt(monkeypatch):
    opened = {"sleep_calls": 0}

    class FakePage:
        url = "https://chatgpt.com/"

        def is_closed(self):
            return False

        def on(self, *_args):
            pass

        def evaluate(self, script):
            if "window.__ccpayPageRuntimeState" in script:
                return {
                    "url": "https://chatgpt.com/",
                    "pageUrl": "https://chatgpt.com/",
                    "readyState": "complete",
                    "isPaypal": False,
                    "isCheckout": False,
                    "isChatgpt": True,
                    "gmReady": True,
                    "wrapperLoaded": True,
                    "userScriptRun": True,
                    "paypalWatcher": True,
                    "bodyTextLength": 10,
                    "controls": "",
                }
            return None

    class FakeContext:
        pages = [FakePage()]

    def fake_sleep(_seconds):
        opened["sleep_calls"] += 1

    monkeypatch.setattr(card, "time", types.SimpleNamespace(sleep=fake_sleep, time=card.time.time))

    result = card._wait_for_camoufox_close(FakeContext(), None)

    assert result == {"state": "checkout_completed", "url": "https://chatgpt.com/"}
    assert opened["sleep_calls"] == 0


def test_keep_open_confirms_before_failing_on_paypal_something_went_wrong(monkeypatch):
    opened = {"sleep_calls": 0, "now": 1000.0}

    class FakePage:
        url = "https://www.paypal.com/checkoutweb/error?token=EC-test"

        def is_closed(self):
            return False

        def on(self, *_args):
            pass

        def evaluate(self, script):
            if "window.__ccpayPageRuntimeState" in script:
                return {
                    "url": self.url,
                    "pageUrl": self.url,
                    "readyState": "complete",
                    "isPaypal": True,
                    "isCheckout": False,
                    "isChatgpt": False,
                    "gmReady": True,
                    "wrapperLoaded": True,
                    "userScriptRun": True,
                    "paypalWatcher": True,
                    "bodyTextLength": 92,
                    "bodySnippet": "PayPal Sorry, something went wrong. Please try again.",
                    "controls": "Return to merchant",
                }
            return None

    class FakeContext:
        pages = [FakePage()]

        def close(self):
            opened["closed"] = True

    def fake_sleep(_seconds):
        opened["sleep_calls"] += 1
        opened["now"] += 1

    monkeypatch.setenv("PAYPAL_CHECKOUT_TERMINAL_ERROR_CONFIRM_SECONDS", "2")
    monkeypatch.setattr(card, "time", types.SimpleNamespace(sleep=fake_sleep, time=lambda: opened["now"]))

    with pytest.raises(RuntimeError, match="PayPal checkout 错误页"):
        card._wait_for_camoufox_close(FakeContext(), None)

    assert opened["closed"] is True
    assert opened["sleep_calls"] >= 2


def test_keep_open_detects_paypal_security_challenge_blocked_text():
    state = {
        "readyState": "complete",
        "isPaypal": True,
        "url": "https://www.paypal.com/authflow/challenge",
        "bodySnippet": "PayPal 您已被阻止。 我们无法加载安全挑战。 遇到问题？ 提交反馈",
        "controls": "",
    }

    assert card._checkout_paypal_terminal_error(state) == "security_challenge_blocked"


def test_keep_open_restarts_when_hosted_checkout_lacks_paypal_option(monkeypatch):
    opened = {"sleep_calls": 0, "now": 1000.0}

    class FakePage:
        url = "https://pay.openai.com/c/pay/cs_live_card_only"

        def is_closed(self):
            return False

        def on(self, *_args):
            pass

        def evaluate(self, script):
            if "window.__ccpayPageRuntimeState" in script:
                return {
                    "url": self.url,
                    "pageUrl": self.url,
                    "readyState": "complete",
                    "isPaypal": False,
                    "isCheckout": True,
                    "isChatgpt": False,
                    "gmReady": True,
                    "wrapperLoaded": True,
                    "userScriptRun": True,
                    "paypalWatcher": False,
                    "hostedPayPalOptionMissing": True,
                    "bodyTextLength": 180,
                    "bodySnippet": "Payment method Card Card information Billing address",
                    "controls": "Card | Card information | Cardholder name | Billing address",
                }
            return None

    class FakeContext:
        pages = [FakePage()]

        def close(self):
            opened["closed"] = True

    def fake_sleep(_seconds):
        opened["sleep_calls"] += 1
        opened["now"] += 1

    monkeypatch.setenv("PAYPAL_CHECKOUT_MISSING_PAYPAL_CONFIRM_SECONDS", "1")
    monkeypatch.setattr(card, "time", types.SimpleNamespace(sleep=fake_sleep, time=lambda: opened["now"]))

    result = card._wait_for_camoufox_close(FakeContext(), None)

    assert result["state"] == "checkout_restart_requested"
    assert result["reason"] == "hosted_paypal_option_missing"
    assert opened["closed"] is True
    assert opened["sleep_calls"] >= 1


def test_paypal_security_challenge_blocked_text_helper_matches_agreement_page():
    body = "PayPal 您已被阻止。 我们无法加载安全挑战。 遇到问题？ 提交反馈 ID: 1455519b"

    assert card._is_paypal_security_challenge_blocked_text(body) is True


def test_paypal_security_challenge_blocked_page_detects_ddc_iframe_text():
    class FakeFrame:
        def __init__(self, url, text):
            self.url = url
            self._text = text

        def inner_text(self, selector, timeout=1000):
            assert selector == "body"
            return self._text

    class FakePage:
        url = "https://www.paypal.com/agreements/approve?ba_token=BA-test"
        frames = [
            FakeFrame(url, "PayPal agreement page"),
            FakeFrame(
                "https://geo.ddc.paypal.com/captcha/?initialCid=test",
                "PayPal 您已被阻止。 我们无法加载安全挑战。 遇到问题？ 提交反馈",
            ),
        ]

        def inner_text(self, selector, timeout=1000):
            assert selector == "body"
            return "PayPal agreement page"

    assert card._paypal_security_challenge_blocked_page(FakePage()) is True


def test_keep_open_ignores_loading_paypal_initial_data_error_text(monkeypatch):
    opened = {"sleep_calls": 0}

    class FakePage:
        url = "https://www.paypal.com/webapps/hermes?token=EC-test"
        closed = False

        def is_closed(self):
            return self.closed

        def on(self, *_args):
            pass

        def evaluate(self, script):
            if "window.__ccpayPageRuntimeState" in script:
                return {
                    "url": self.url,
                    "pageUrl": self.url,
                    "readyState": "loading",
                    "isPaypal": True,
                    "isCheckout": False,
                    "isChatgpt": False,
                    "gmReady": True,
                    "wrapperLoaded": True,
                    "userScriptRun": False,
                    "paypalWatcher": False,
                    "bodyTextLength": 101489,
                    "bodySnippet": "Server side data window.__INITIAL_DATA__ Sorry, something went wrong. Please try again.",
                    "controls": "",
                }
            return None

    page = FakePage()

    class FakeContext:
        pages = [page]

        def close(self):
            opened["closed"] = True

    def fake_sleep(_seconds):
        opened["sleep_calls"] += 1
        page.closed = True

    monkeypatch.setattr(card, "time", types.SimpleNamespace(sleep=fake_sleep, time=card.time.time))

    result = card._wait_for_camoufox_close(FakeContext(), None)

    assert result is None
    assert "closed" not in opened
    assert opened["sleep_calls"] == 1


def test_checkout_open_profile_dir_defaults_to_unique_output_profiles(monkeypatch, tmp_path):
    monkeypatch.setattr(card, "_OUTPUT_DIR", str(tmp_path))

    first = card._checkout_open_profile_dir({}, "https://pay.openai.com/c/pay/cs_live_one")
    second = card._checkout_open_profile_dir({}, "https://pay.openai.com/c/pay/cs_live_one")

    assert first != second
    assert str(tmp_path / "paypal_link_open_profiles") in first
    assert "paypal_link_open_persist" not in first


def test_checkout_open_profile_dir_preserves_explicit_config(tmp_path):
    explicit = tmp_path / "shared-profile"

    profile_dir = card._checkout_open_profile_dir({"open_profile_dir": str(explicit)}, "https://pay.openai.com/c/pay/cs_live_one")

    assert profile_dir == str(explicit)


def test_checkout_config_parser_normalizes_sms_and_card_pool():
    parsed = card._checkout_userscript_runtime_config({
        "paypal_browser": {
            "checkout_sms_text": "+19432874284----https://sms.qiqicdn1.cf/api/get_sms?key=abc",
            "checkout_card_pool_text": """
1. BRAND : VISA
   NUMBER : 4418382436842835
   NAME : Manlio Toscani
   ADDRESS : 235 Hidden Meadow Drive
   CVV/CVC : 447
   EXPIRY : 06/2028
""",
        }
    })

    assert parsed["sms_pool"] == [{
        "phone": "+19432874284",
        "phone_digits": "19432874284",
        "paypal_phone": "9432874284",
        "url": "https://sms.qiqicdn1.cf/api/get_sms?key=abc",
    }]
    assert parsed["cards"] == [{
        "number": "4418382436842835",
        "name": "Manlio Toscani",
        "email": "",
        "address": "235 Hidden Meadow Drive",
        "cvv": "447",
        "expiry": "06 / 28",
    }]
    assert "sms.qiqicdn1.cf" in parsed["connect_hosts"]
    assert parsed["billing_address"] == {
        "country": "US",
        "line1": "101 Mission St",
        "city": "San Francisco",
        "state": "CA",
        "postal_code": "94105",
    }
    assert parsed["billing_address_pool"][0] == parsed["billing_address"]
    assert {
        "country": "US",
        "line1": "350 5th Ave",
        "city": "New York",
        "state": "NY",
        "postal_code": "10118",
    } in parsed["billing_address_pool"]


def test_checkout_config_parser_accepts_billing_address_override():
    parsed = card._checkout_userscript_runtime_config({
        "paypal_browser": {
            "checkout_billing_address": {
                "address": "350 Fifth Avenue",
                "city": "New York",
                "state": "New York",
                "zip": "10001-0110",
            },
        }
    })

    assert parsed["billing_address"] == {
        "country": "US",
        "line1": "350 Fifth Avenue",
        "city": "New York",
        "state": "NY",
        "postal_code": "10001",
    }
    assert parsed["billing_address_pool"][0] == parsed["billing_address"]
    assert len(parsed["billing_address_pool"]) >= 4


def test_checkout_config_parser_keeps_custom_address_first_before_fallback_pool():
    parsed = card._checkout_userscript_runtime_config({
        "paypal_browser": {
            "checkout_billing_address": {
                "address": "1 Bad Match Road",
                "city": "New York",
                "state": "Arizona",
                "zip": "22000",
            },
        }
    })

    assert parsed["billing_address_pool"][0] == {
        "country": "US",
        "line1": "1 Bad Match Road",
        "city": "New York",
        "state": "AZ",
        "postal_code": "22000",
    }
    assert {
        "country": "US",
        "line1": "101 Mission St",
        "city": "San Francisco",
        "state": "CA",
        "postal_code": "94105",
    } in parsed["billing_address_pool"][1:]


def test_checkout_uploaded_script_uses_billing_address_line_for_paypal_line1():
    adapted = card._adapt_checkout_userscript_runtime_values(
        "fill('billingLine1', addr.street);",
        {
            "cards": [{"address": "235 Hidden Meadow Drive"}],
            "card_index": 0,
            "billing_address": {
                "line1": "101 Mission St",
            },
        },
    )

    assert "101 Mission St" in adapted
    assert "235 Hidden Meadow Drive" not in adapted


def test_checkout_config_parser_accepts_json_card_pool():
    parsed = card._checkout_userscript_runtime_config({
        "paypal_browser": {
            "checkout_card_pool_text": json.dumps([{
                "IssuingNetwork": "VISA",
                "CardNumber": "4111111111111111",
                "Name": "Test User",
                "Address": "123 Test Street",
                "Country": "UNITED STATES",
                "CVV": 123,
                "Expiry": "01/2030",
                "Pin": 9999,
            }]),
        }
    })

    assert parsed["cards"] == [{
        "number": "4111111111111111",
        "name": "Test User",
        "email": "",
        "address": "123 Test Street",
        "cvv": "123",
        "expiry": "01 / 30",
    }]


def test_checkout_runtime_uses_payment_config_cards_when_browser_pool_empty(monkeypatch, tmp_path):
    monkeypatch.setattr(card, "_OUTPUT_DIR", str(tmp_path))

    def fail_fetch(_browser_cfg):
        raise AssertionError("config cards should avoid the public fallback generator")

    monkeypatch.setattr(card, "_fetch_checkout_generated_cards", fail_fetch)

    parsed = card._checkout_userscript_runtime_config({
        "cards": [{
            "number": "4242424242424242",
            "name": "JOHN DOE",
            "cvc": "123",
            "exp_month": "12",
            "exp_year": "2030",
            "address": {"line1": "1 Example Street", "postal_code": "94105"},
        }],
        "paypal_browser": {},
    }, advance_pool=True)

    assert parsed["cards"] == [{
        "number": "4242424242424242",
        "name": "JOHN DOE",
        "email": "",
        "address": "1 Example Street",
        "cvv": "123",
        "expiry": "12 / 30",
    }]


def test_checkout_runtime_generates_cards_when_checkout_pool_is_empty(monkeypatch, tmp_path):
    captured = {}

    def fake_post(url, data=None, timeout=None, **_kwargs):
        captured["url"] = url
        captured["data"] = data
        captured["timeout"] = timeout

        class FakeResponse:
            status_code = 200
            text = json.dumps({
                "creditCard": [{
                    "card_number": "5555555555554444",
                    "cvv": "321",
                    "month": "12",
                    "year": "2027",
                    "name": "Generated User",
                }, {
                    "CardNumber": "5396348040537973",
                    "CVV": 560,
                    "Expiry": "07/2027",
                    "Name": "Second Generated",
                }]
            })
            reason = "OK"

            def raise_for_status(self):
                pass

        return FakeResponse()

    monkeypatch.setattr(card, "_OUTPUT_DIR", str(tmp_path))
    monkeypatch.setattr(card.requests, "post", fake_post)

    parsed = card._checkout_userscript_runtime_config({
        "paypal_browser": {"checkout_card_use_limit": 1}
    }, advance_pool=True)

    assert captured["url"] == "https://www.vccgenerator.org/fetchdata/generate-home-credit-card/"
    assert captured["data"]["brand"] == "MASTERCARD"
    assert captured["data"]["country"] == "UNITED STATES"
    assert captured["data"]["amount"] == "20"
    assert parsed["cards"] == [{
        "number": "5555555555554444",
        "name": "Generated User",
        "email": "",
        "address": "",
        "cvv": "321",
        "expiry": "12 / 27",
    }]


def test_checkout_runtime_reuses_generated_state_before_refetching(monkeypatch, tmp_path):
    fetch_count = 0
    logs = []

    def fake_fetch(_browser_cfg):
        nonlocal fetch_count
        fetch_count += 1
        return [
            {
                "number": "5555555555554444",
                "name": "Generated One",
                "address": "",
                "cvv": "321",
                "expiry": "12 / 27",
            },
            {
                "number": "5396348040537973",
                "name": "Generated Two",
                "address": "",
                "cvv": "560",
                "expiry": "07 / 27",
            },
        ]

    monkeypatch.setattr(card, "_OUTPUT_DIR", str(tmp_path))
    monkeypatch.setattr(card, "_fetch_checkout_generated_cards", fake_fetch)
    monkeypatch.setattr(card, "_log", lambda msg: logs.append(msg))
    cfg = {"paypal_browser": {"checkout_card_use_limit": 1}}

    first = card._checkout_userscript_runtime_config(cfg, advance_pool=True)
    state_after_first = json.loads((tmp_path / "paypal_checkout_card_pool_state.json").read_text(encoding="utf-8"))
    second = card._checkout_userscript_runtime_config(cfg, advance_pool=True)

    assert fetch_count == 1
    assert first["cards"][0]["number"] == "5555555555554444"
    assert second["cards"][0]["number"] == "5396348040537973"
    assert [item["number"] for item in state_after_first["generated_cards"]] == ["5396348040537973"]
    assert any("checkout 卡池选择" in msg and "generated_remaining=1" in msg for msg in logs)


def test_checkout_runtime_retries_empty_generator_fetches_without_cooldown(monkeypatch, tmp_path):
    fetch_count = 0
    logs = []

    def fake_fetch(_browser_cfg):
        nonlocal fetch_count
        fetch_count += 1
        return []

    monkeypatch.setattr(card, "_OUTPUT_DIR", str(tmp_path))
    monkeypatch.setattr(card, "_fetch_checkout_generated_cards", fake_fetch)
    monkeypatch.setattr(card, "_log", lambda msg: logs.append(msg))

    cfg = {"paypal_browser": {"checkout_card_generator_cooldown_s": 3600}}
    first = card._checkout_userscript_runtime_config(cfg, advance_pool=True)
    second = card._checkout_userscript_runtime_config(cfg, advance_pool=True)
    state = json.loads((tmp_path / "paypal_checkout_card_pool_state.json").read_text(encoding="utf-8"))

    assert first["cards"] == []
    assert second["cards"] == []
    assert fetch_count == 2
    assert "generated_last_fetch_failed_at" not in state
    assert not any("checkout 卡池自动补卡冷却中" in msg for msg in logs)


def test_checkout_runtime_tracks_generated_pool_totals(monkeypatch, tmp_path):
    batches = [
        [
            {"number": "5555555555554444", "name": "Generated One", "address": "", "cvv": "321", "expiry": "12 / 27"},
            {"number": "5396348040537973", "name": "Generated Two", "address": "", "cvv": "560", "expiry": "07 / 27"},
        ],
        [
            {"number": "5204747499900059", "name": "Generated Three", "address": "", "cvv": "111", "expiry": "08 / 27"},
            {"number": "5105105105105100", "name": "Generated Four", "address": "", "cvv": "222", "expiry": "09 / 27"},
        ],
    ]

    def fake_fetch(_browser_cfg):
        return batches.pop(0)

    monkeypatch.setattr(card, "_OUTPUT_DIR", str(tmp_path))
    monkeypatch.setattr(card, "_fetch_checkout_generated_cards", fake_fetch)
    monkeypatch.setattr(card, "_log", lambda _msg: None)
    cfg = {"paypal_browser": {"checkout_card_use_limit": 1}}

    card._checkout_userscript_runtime_config(cfg, advance_pool=True)
    state_after_first = json.loads((tmp_path / "paypal_checkout_card_pool_state.json").read_text(encoding="utf-8"))
    card._checkout_userscript_runtime_config(cfg, advance_pool=True)
    card._checkout_userscript_runtime_config(cfg, advance_pool=True)
    state_after_refill = json.loads((tmp_path / "paypal_checkout_card_pool_state.json").read_text(encoding="utf-8"))

    assert state_after_first["generated_fetched_total"] == 2
    assert state_after_first["generated_used_total"] == 1
    assert state_after_first["generated_used_since_last_fetch"] == 1
    assert state_after_refill["generated_fetched_total"] == 4
    assert state_after_refill["generated_used_total"] == 3
    assert state_after_refill["generated_last_fetch_count"] == 2
    assert state_after_refill["generated_used_since_last_fetch"] == 1
    assert state_after_refill["generated_refill_count"] == 2
    assert state_after_refill["selection_count"] == 3


def test_checkout_card_state_migrates_observed_generated_total(monkeypatch, tmp_path):
    state_path = tmp_path / "paypal_checkout_card_pool_state.json"
    state_path.write_text(json.dumps({
        "generated_cards": [
            {"number": "5555555555554444"},
            {"number": "5396348040537973"},
        ],
        "generated_fetched_total": 0,
        "generated_used_total": 5,
        "generated_refill_count": 0,
        "cursor": 32,
    }), encoding="utf-8")
    monkeypatch.setattr(card, "_OUTPUT_DIR", str(tmp_path))

    state = card._load_checkout_card_pool_state()

    assert state["generated_fetched_total"] == 7
    assert state["selection_count"] == 32


def test_checkout_runtime_removes_manual_card_after_use_limit(monkeypatch, tmp_path):
    monkeypatch.setattr(card, "_OUTPUT_DIR", str(tmp_path))
    monkeypatch.setattr(card, "_fetch_checkout_generated_cards", lambda _browser_cfg: [])

    cfg = {
        "paypal_browser": {
            "checkout_card_use_limit": 2,
            "checkout_card_pool_text": """
1. NUMBER : 4111111111111111
   CVV/CVC : 123
   EXPIRY : 01/2027
""",
        }
    }

    first = card._checkout_userscript_runtime_config(cfg, advance_pool=True)
    second = card._checkout_userscript_runtime_config(cfg, advance_pool=True)
    third = card._checkout_userscript_runtime_config(cfg, advance_pool=True)

    assert first["cards"][0]["number"] == "4111111111111111"
    assert second["cards"][0]["number"] == "4111111111111111"
    assert third["cards"] == []


def test_checkout_sms_code_extractor_skips_rejected_codes():
    text = json.dumps({
        "messages": [
            {"text": "Your PayPal code is 111222"},
            {"text": "Your PayPal code is 333444"},
        ],
    })

    assert card._extract_checkout_sms_code(text, ignored_codes={"111222"}) == "333444"


def test_checkout_userscript_wrapper_includes_runtime_sms_and_card_helpers(monkeypatch, tmp_path):
    opened = {}
    monkeypatch.setattr(card, "_OUTPUT_DIR", str(tmp_path))
    user_script = tmp_path / "cc.user.js"
    user_script.write_text("window.__ccpayInjected = true;", encoding="utf-8")

    class FakeContext:
        def expose_function(self, name, callback):
            opened.setdefault("exposed", {})[name] = callback

        def expose_binding(self, name, callback):
            opened.setdefault("bindings", {})[name] = callback

        def add_init_script(self, script):
            opened.setdefault("init_scripts", []).append(script)

    bundle = card._install_checkout_userscript(FakeContext(), {
        "paypal_browser": {
            "user_script_path": str(user_script),
            "checkout_sms_text": "+19432874284----https://sms.qiqicdn1.cf/api/get_sms?key=abc",
            "checkout_card_pool_text": "NUMBER : 4418382436842835\nCVV/CVC : 447\nEXPIRY : 06/2028",
        }
    })

    wrapper = bundle["wrapped_script"]
    assert "window.__ccpayCheckoutConfig" in wrapper
    assert "fillCheckoutSmsCode" in wrapper
    assert "ciBasic-0" in wrapper
    assert "__ccpayFetchCheckoutSmsCode" in wrapper
    assert "fillPayPalFromCheckoutConfig" in wrapper
    assert "applyCheckoutRuntimeToUploadedConfig" in wrapper
    assert "CONFIG.cardNumber" in wrapper
    assert "4418382436842835" in wrapper
    assert "9432874284" in wrapper
    assert "contact_email" in wrapper


def test_checkout_userscript_runtime_config_includes_contact_email(monkeypatch, tmp_path):
    monkeypatch.setattr(card, "_OUTPUT_DIR", str(tmp_path))
    runtime = card._checkout_userscript_runtime_config({
        "paypal_browser": {
            "checkout_card_pool_text": (
                "NUMBER : 4418382436842835\n"
                "CVV/CVC : 447\n"
                "EXPIRY : 06/2028\n"
                "EMAIL : chosen@example.com"
            ),
        }
    }, advance_pool=False)

    assert runtime["contact_email"] == "chosen@example.com"


def test_checkout_userscript_runtime_config_generates_contact_email_when_missing(monkeypatch, tmp_path):
    monkeypatch.setattr(card, "_OUTPUT_DIR", str(tmp_path))
    monkeypatch.setattr(card.random, "randint", lambda a, b: 8)
    monkeypatch.setattr(card.random, "choices", lambda _seq, k=0: list("abc123xy"))
    monkeypatch.setattr(card.random, "choice", lambda seq: seq[0])

    runtime = card._checkout_userscript_runtime_config({
        "paypal_browser": {
            "checkout_card_pool_text": (
                "NUMBER : 4418382436842835\n"
                "CVV/CVC : 447\n"
                "EXPIRY : 06/2028"
            ),
        }
    }, advance_pool=False)

    assert runtime["contact_email"] == "abc123xy@gmail.com"


def test_checkout_userscript_init_scripts_skip_captcha_and_child_frames(monkeypatch, tmp_path):
    opened = {}
    monkeypatch.setattr(card, "_OUTPUT_DIR", str(tmp_path))
    user_script = tmp_path / "cc.user.js"
    user_script.write_text("window.__ccpayInjected = true;", encoding="utf-8")

    class FakeContext:
        def expose_function(self, name, callback):
            opened.setdefault("exposed", {})[name] = callback

        def expose_binding(self, name, callback):
            opened.setdefault("bindings", {})[name] = callback

        def add_init_script(self, script):
            opened.setdefault("init_scripts", []).append(script)

    bundle = card._install_checkout_userscript(FakeContext(), {
        "paypal_browser": {"user_script_path": str(user_script)}
    })

    gm_shim = opened["init_scripts"][0]
    wrapper = bundle["wrapped_script"]
    assert "window.__ccpayShouldRunCheckoutAutomation" in gm_shim
    assert "window.top !== window" in gm_shim
    assert "if (!window.__ccpayShouldRunCheckoutAutomation())" in wrapper


def test_checkout_userscript_retries_paypal_sms_after_rejected_code(monkeypatch, tmp_path):
    opened = {}
    user_script = tmp_path / "cc.user.js"
    user_script.write_text("window.__ccpayInjected = true;", encoding="utf-8")

    class FakeContext:
        def expose_function(self, name, callback):
            opened.setdefault("exposed", {})[name] = callback

        def expose_binding(self, name, callback):
            opened.setdefault("bindings", {})[name] = callback

        def add_init_script(self, script):
            opened.setdefault("init_scripts", []).append(script)

    bundle = card._install_checkout_userscript(FakeContext(), {
        "paypal_browser": {
            "user_script_path": str(user_script),
            "checkout_sms_text": "+19432874284----https://sms.qiqicdn1.cf/api/get_sms?key=abc",
        }
    })

    wrapper = bundle["wrapped_script"]
    assert "Check the code and try again" in wrapper
    assert "Get a new code" in wrapper
    assert 'button[data-testid="resend-link"]' in wrapper
    assert "clickPayPalOtpResend" in wrapper
    assert "rememberRejectedCheckoutSmsCode" in wrapper
    assert "ignored_codes" in wrapper
    assert "window.__ccpayCheckoutSmsFilledAt = 0" in wrapper
    assert "setTimeout(() => {" in wrapper
    assert "5000" in wrapper
    assert "fillCheckoutSmsCode('resend-after-rejected', true)" in wrapper


def test_checkout_userscript_resends_paypal_sms_after_otp_wait_timeout(monkeypatch, tmp_path):
    opened = {}
    user_script = tmp_path / "cc.user.js"
    user_script.write_text("window.__ccpayInjected = true;", encoding="utf-8")

    class FakeContext:
        def expose_function(self, name, callback):
            opened.setdefault("exposed", {})[name] = callback

        def expose_binding(self, name, callback):
            opened.setdefault("bindings", {})[name] = callback

        def add_init_script(self, script):
            opened.setdefault("init_scripts", []).append(script)

    bundle = card._install_checkout_userscript(FakeContext(), {
        "paypal_browser": {
            "user_script_path": str(user_script),
            "checkout_sms_text": "+15724005763----https://sms.qiqicdn1.cf/api/get_sms?key=abc",
        }
    })

    wrapper = bundle["wrapped_script"]
    assert "checkoutSmsNeedsTimedResend" in wrapper
    assert "window.__ccpayCheckoutSmsOtpSeenAt" in wrapper
    assert "60000" in wrapper
    assert "clickPayPalOtpResend('otp-wait-timeout', true)" in wrapper
    assert "checkout sms wait timed out" in wrapper


def test_checkout_userscript_fixes_paypal_required_state_dropdown(monkeypatch, tmp_path):
    opened = {}
    user_script = tmp_path / "cc.user.js"
    user_script.write_text("window.__ccpayInjected = true;", encoding="utf-8")

    class FakeContext:
        def expose_function(self, name, callback):
            opened.setdefault("exposed", {})[name] = callback

        def expose_binding(self, name, callback):
            opened.setdefault("bindings", {})[name] = callback

        def add_init_script(self, script):
            opened.setdefault("init_scripts", []).append(script)

    bundle = card._install_checkout_userscript(FakeContext(), {
        "paypal_browser": {
            "user_script_path": str(user_script),
            "checkout_billing_address": {
                "address": "612 Late Avenue",
                "city": "Washington",
                "state": "DC",
                "zip": "20005",
            },
        }
    })

    wrapper = bundle["wrapped_script"]
    assert "fixPayPalRequiredState" in wrapper
    assert "paypal state selected reason=" in wrapper
    assert "This is required" in wrapper
    assert "addr.state" in wrapper
    assert "clickPayPalCheckoutSubmit" in wrapper
    assert "fixPayPalRequiredState('compat-loop')" in wrapper


def test_checkout_userscript_retries_paypal_address_after_address_error(monkeypatch, tmp_path):
    opened = {}
    user_script = tmp_path / "cc.user.js"
    user_script.write_text("window.__ccpayInjected = true;", encoding="utf-8")

    class FakeContext:
        def expose_function(self, name, callback):
            opened.setdefault("exposed", {})[name] = callback

        def expose_binding(self, name, callback):
            opened.setdefault("bindings", {})[name] = callback

        def add_init_script(self, script):
            opened.setdefault("init_scripts", []).append(script)

    bundle = card._install_checkout_userscript(FakeContext(), {
        "paypal_browser": {
            "user_script_path": str(user_script),
            "checkout_billing_address": {
                "address": "612 Late Avenue",
                "city": "Washington",
                "state": "DC",
                "zip": "20005",
            },
        }
    })

    wrapper = bundle["wrapped_script"]
    assert "payPalAddressRejected" in wrapper
    assert "Check\\s+the\\s+address\\s+you\\s+entered" in wrapper
    assert "pageLevelError.invalidAddress" in wrapper
    assert "billing_address_pool" in wrapper
    assert "window.__ccpayHostedBillingAddressIndex" in wrapper
    assert "advanceHostedBillingAddress(reason)" in wrapper
    assert "setFieldValue(addressField, billingAddr.line1 || '')" in wrapper
    assert "setFieldValue(addressField, card.address || '')" not in wrapper
    assert "fillPayPalFromCheckoutConfig(reason, true)" in wrapper
    assert "retryPayPalRejectedAddress('compat-loop')" in wrapper
    assert "paypal address retry prepared" in wrapper
    assert "clickPayPalCheckoutSubmit(reason + '-resubmit')" in wrapper


def test_checkout_userscript_fills_hosted_contact_email(monkeypatch, tmp_path):
    opened = {}
    monkeypatch.setattr(card, "_OUTPUT_DIR", str(tmp_path))
    user_script = tmp_path / "cc.user.js"
    user_script.write_text("window.__ccpayInjected = true;", encoding="utf-8")

    class FakeContext:
        def expose_function(self, name, callback):
            opened.setdefault("exposed", {})[name] = callback

        def expose_binding(self, name, callback):
            opened.setdefault("bindings", {})[name] = callback

        def add_init_script(self, script):
            opened.setdefault("init_scripts", []).append(script)

    bundle = card._install_checkout_userscript(FakeContext(), {
        "paypal_browser": {
            "user_script_path": str(user_script),
            "checkout_card_pool_text": (
                "NUMBER : 4418382436842835\n"
                "CVV/CVC : 447\n"
                "EXPIRY : 06/2028\n"
                "EMAIL : hosted-contact@example.com"
            ),
        }
    })

    wrapper = bundle["wrapped_script"]
    assert "fillHostedContactEmail" in wrapper
    assert "Contact information" in wrapper
    assert "required-email-fieldset" in wrapper
    assert "hosted-contact@example.com" in wrapper
    assert "fillHostedContactEmail('hosted-compat')" in wrapper
    assert "fillHostedContactEmail(reason)" in wrapper


def test_checkout_userscript_adapter_broadens_paypal_next_page_paths():
    source = """
if (host.includes('paypal.com') && path === '/pay') {
  window.__loginBranch = true;
}
if (host.includes('paypal.com') && path.includes('/checkoutweb/')) {
  window.__checkoutBranch = true;
}
if (t === '下一页' || t === 'Next' || t === 'Subscribe' || t === 'Pay' || t === 'Continue' || t === 'Agree') {
  btn = all[i];
}
"""

    adapted = card._adapt_checkout_userscript_for_wrapper(source)

    assert "window.__ccpayIsPaypalLoginPage(path)" in adapted
    assert "window.__ccpayIsPaypalCheckoutPage(path)" in adapted
    assert "Create an Account" in adapted
    assert "Agree & Create Account" in adapted
    assert "path === '/pay'" not in adapted
    assert "path.includes('/checkoutweb/')" not in adapted


def test_keep_open_reinjects_when_visible_page_reaches_paypal_with_stale_page_url(monkeypatch):
    opened = {"sleep_calls": 0}
    bundle = {
        "gm_shim": "(() => { window.__ccpayGmXmlhttpRequestReady = true; })();",
        "wrapped_script": "(() => { window.__ccpayUserScriptRunAt = Date.now(); })();",
    }

    class FakePage:
        url = "https://pay.openai.com/c/pay/cs_live_long"

        def __init__(self):
            self.closed = False

        def is_closed(self):
            return self.closed

        def on(self, event, handler):
            opened.setdefault("page_events", []).append(event)

        def evaluate(self, script):
            opened.setdefault("evaluations", []).append(script)
            if "window.__ccpayPageRuntimeState" in script:
                return {
                    "url": "https://www.paypal.com/checkoutweb/signup?token=EC-test",
                    "readyState": "complete",
                    "isPaypal": True,
                    "gmReady": False,
                    "wrapperLoaded": False,
                    "userScriptRun": False,
                    "paypalWatcher": False,
                    "bodyTextLength": 180,
                    "bodySnippet": "Pay with debit or credit card",
                    "controls": "Email | Card number | Expiration date | CVV",
                }
            return None

    page = FakePage()

    class FakeContext:
        pages = [page]

    def fake_sleep(_seconds):
        opened["sleep_calls"] += 1
        page.closed = True

    monkeypatch.setattr(card, "time", types.SimpleNamespace(sleep=fake_sleep, time=card.time.time))

    card._wait_for_camoufox_close(FakeContext(), bundle)

    assert bundle["gm_shim"] in opened["evaluations"]
    assert bundle["wrapped_script"] in opened["evaluations"]


def test_card_open_checkout_rejects_blank_page_after_proxy_timeout(monkeypatch, tmp_path):
    opened = {}
    user_script = tmp_path / "cc.user.js"
    user_script.write_text("window.__ccpayInjected = true;", encoding="utf-8")

    class FakePage:
        url = "about:blank"

        def on(self, *_args):
            pass

        def goto(self, url, **kwargs):
            opened["url"] = url
            opened["goto_kwargs"] = kwargs
            self.url = url
            raise RuntimeError("Page.goto: NS_ERROR_NET_TIMEOUT")

        def screenshot(self, **kwargs):
            opened["screenshot"] = kwargs

        def evaluate(self, _script):
            return {
                "url": self.url,
                "readyState": "loading",
                "bodyTextLength": 0,
                "bodyChildCount": 0,
                "hasCheckoutSignal": False,
                "blank": True,
            }

    class FakeContext:
        def __init__(self):
            self.pages = [FakePage()]

        def __enter__(self):
            return self

        def __exit__(self, *_args):
            opened["closed"] = True

        def new_page(self):
            page = FakePage()
            self.pages.append(page)
            return page

        def expose_function(self, name, callback):
            opened.setdefault("exposed", {})[name] = callback

        def add_init_script(self, script):
            opened.setdefault("init_scripts", []).append(script)

        def on(self, *_args):
            pass

    class FakeCamoufox:
        def __init__(self, **kwargs):
            opened["camoufox_kwargs"] = kwargs

        def __enter__(self):
            return FakeContext().__enter__()

        def __exit__(self, *_args):
            opened["closed"] = True

    fake_camoufox = types.ModuleType("camoufox.sync_api")
    fake_camoufox.Camoufox = FakeCamoufox
    fake_fingerprints = types.ModuleType("browserforge.fingerprints")

    class FakeScreen:
        def __init__(self, **kwargs):
            opened["screen_kwargs"] = kwargs

    fake_fingerprints.Screen = FakeScreen
    monkeypatch.setitem(sys.modules, "camoufox.sync_api", fake_camoufox)
    monkeypatch.setitem(sys.modules, "browserforge.fingerprints", fake_fingerprints)

    with pytest.raises(RuntimeError, match="checkout 页面空白"):
        card._open_checkout_url_in_camoufox(
            "https://pay.openai.com/c/pay/cs_live_long",
            {"paypal_browser": {"open_keep_alive": False, "user_script_path": str(user_script)}},
            proxy_url="http://user:pass@203.0.113.30:6114",
        )

    assert opened["goto_kwargs"]["wait_until"] == "domcontentloaded"


def test_card_open_checkout_disables_geoip_by_default_when_proxy_is_explicit(monkeypatch, tmp_path):
    opened = {"camoufox_kwargs": []}
    user_script = tmp_path / "cc.user.js"
    user_script.write_text("window.__ccpayInjected = true;", encoding="utf-8")

    class FakePage:
        url = "about:blank"

        def on(self, *_args):
            pass

        def goto(self, url, **kwargs):
            opened["url"] = url
            opened["goto_kwargs"] = kwargs
            self.url = url

        def screenshot(self, **kwargs):
            opened["screenshot"] = kwargs

        def wait_for_function(self, expression, **kwargs):
            opened.setdefault("wait_for_function", []).append((expression, kwargs))

        def wait_for_timeout(self, timeout):
            opened.setdefault("wait_for_timeout", []).append(timeout)

    class FakeContext:
        def __init__(self):
            self.pages = [FakePage()]

        def __enter__(self):
            return self

        def __exit__(self, *_args):
            opened["closed"] = True

        def new_page(self):
            page = FakePage()
            self.pages.append(page)
            return page

        def expose_function(self, name, callback):
            opened.setdefault("exposed", {})[name] = callback

        def add_init_script(self, script):
            opened.setdefault("init_scripts", []).append(script)

        def on(self, *_args):
            pass

    class FakeCamoufox:
        def __init__(self, **kwargs):
            opened["camoufox_kwargs"].append(kwargs)
            self.kwargs = kwargs

        def __enter__(self):
            if self.kwargs.get("geoip") is True:
                raise RuntimeError("InvalidIP: Failed to get IP address")
            return FakeContext().__enter__()

        def __exit__(self, *_args):
            opened["closed"] = True

    fake_camoufox = types.ModuleType("camoufox.sync_api")
    fake_camoufox.Camoufox = FakeCamoufox
    fake_fingerprints = types.ModuleType("browserforge.fingerprints")

    class FakeScreen:
        def __init__(self, **kwargs):
            opened["screen_kwargs"] = kwargs

    fake_fingerprints.Screen = FakeScreen
    monkeypatch.setitem(sys.modules, "camoufox.sync_api", fake_camoufox)
    monkeypatch.setitem(sys.modules, "browserforge.fingerprints", fake_fingerprints)
    monkeypatch.setattr(card, "time", types.SimpleNamespace(sleep=lambda _seconds: None, time=card.time.time))

    result = card._open_checkout_url_in_camoufox(
        "https://pay.openai.com/c/pay/cs_live_long",
        {
            "proxy": "http://user:pass@203.0.113.30:6114",
            "paypal_browser": {"open_keep_alive": False, "user_script_path": str(user_script)},
        },
        proxy_url="http://user:pass@203.0.113.30:6114",
    )

    assert [kwargs["geoip"] for kwargs in opened["camoufox_kwargs"]] == [False]
    assert opened["camoufox_kwargs"][0]["proxy"]["server"] == "http://203.0.113.30:6114"
    assert opened["goto_kwargs"]["wait_until"] == "domcontentloaded"
    assert result["state"] == "checkout_opened"


def test_card_open_checkout_continues_after_partial_proxy_timeout(monkeypatch, tmp_path):
    opened = {}
    user_script = tmp_path / "cc.user.js"
    user_script.write_text("window.__ccpayInjected = true;", encoding="utf-8")

    class FakePage:
        url = "about:blank"

        def on(self, *_args):
            pass

        def goto(self, url, **kwargs):
            opened["url"] = url
            opened["goto_kwargs"] = kwargs
            self.url = url
            raise RuntimeError("Page.goto: NS_ERROR_NET_TIMEOUT")

        def screenshot(self, **kwargs):
            opened["screenshot"] = kwargs

        def wait_for_function(self, expression, **kwargs):
            opened.setdefault("wait_for_function", []).append((expression, kwargs))

        def wait_for_timeout(self, timeout):
            opened.setdefault("wait_for_timeout", []).append(timeout)

    class FakeContext:
        def __init__(self):
            self.pages = [FakePage()]

        def __enter__(self):
            return self

        def __exit__(self, *_args):
            opened["closed"] = True

        def new_page(self):
            page = FakePage()
            self.pages.append(page)
            return page

        def expose_function(self, name, callback):
            opened.setdefault("exposed", {})[name] = callback

        def add_init_script(self, script):
            opened.setdefault("init_scripts", []).append(script)

        def on(self, *_args):
            pass

    class FakeCamoufox:
        def __init__(self, **kwargs):
            opened["camoufox_kwargs"] = kwargs

        def __enter__(self):
            return FakeContext().__enter__()

        def __exit__(self, *_args):
            opened["closed"] = True

    fake_camoufox = types.ModuleType("camoufox.sync_api")
    fake_camoufox.Camoufox = FakeCamoufox
    fake_fingerprints = types.ModuleType("browserforge.fingerprints")

    class FakeScreen:
        def __init__(self, **kwargs):
            opened["screen_kwargs"] = kwargs

    fake_fingerprints.Screen = FakeScreen
    monkeypatch.setitem(sys.modules, "camoufox.sync_api", fake_camoufox)
    monkeypatch.setitem(sys.modules, "browserforge.fingerprints", fake_fingerprints)
    monkeypatch.setattr(card, "time", types.SimpleNamespace(sleep=lambda _seconds: None, time=card.time.time))

    result = card._open_checkout_url_in_camoufox(
        "https://pay.openai.com/c/pay/cs_live_long",
        {"paypal_browser": {"open_keep_alive": False, "user_script_path": str(user_script)}},
        proxy_url="http://user:pass@203.0.113.30:6114",
    )

    assert opened["goto_kwargs"]["wait_until"] == "domcontentloaded"
    assert opened["wait_for_function"][0][0] == "() => Boolean(window.__ccpayUserScriptRunAt)"
    assert result["state"] == "checkout_opened"
    assert result["url"] == "https://pay.openai.com/c/pay/cs_live_long"


def test_checkout_submit_rescue_uses_playwright_click_after_form_ready():
    opened = {}

    class FakeSubmitButton:
        def count(self):
            return 1

        def last(self):
            return self

        def click(self, **kwargs):
            opened["clicked"] = kwargs

    class FakePage:
        url = "https://pay.openai.com/c/pay/cs_live_long"

        def evaluate(self, script):
            opened.setdefault("evaluations", []).append(script)
            return {
                "ready": True,
                "reason": "ready",
                "url": self.url,
                "buttonText": "SubscribeProcessing",
            }

        def get_by_role(self, role, **kwargs):
            opened["role"] = role
            opened["role_kwargs"] = kwargs
            return FakeSubmitButton()

        def wait_for_timeout(self, timeout):
            opened.setdefault("timeouts", []).append(timeout)

        def locator(self, selector):
            opened["selector"] = selector
            return FakeSubmitButton()

    result = card._click_checkout_submit_with_playwright(
        FakePage(),
        {"user_script_submit_rescue_attempts": 1, "user_script_submit_rescue_interval_ms": 1234},
    )

    assert result is True
    assert "hosted-payment-submit-button" in opened["selector"]
    assert "role" not in opened
    assert opened["clicked"]["timeout"] == 5000
    assert opened["timeouts"] == [1234]


def test_checkout_submit_rescue_does_not_click_payment_method_buttons():
    opened = {}

    class MultiRoleLocator:
        def count(self):
            return 3

        @property
        def last(self):
            return self

        def click(self, **_kwargs):
            raise AssertionError("role locator should not be used for broad Pay regex")

    class SubmitLocator:
        def count(self):
            return 1

        @property
        def last(self):
            return self

        def click(self, **kwargs):
            opened["clicked"] = kwargs

    class FakePage:
        url = "https://pay.openai.com/c/pay/cs_live_long"

        def evaluate(self, script):
            opened.setdefault("evaluations", []).append(script)
            return {
                "ready": True,
                "reason": "ready",
                "url": self.url,
                "buttonText": "Subscribe",
            }

        def get_by_role(self, role, **kwargs):
            opened["role"] = role
            opened["role_kwargs"] = kwargs
            return MultiRoleLocator()

        def locator(self, selector):
            opened["selector"] = selector
            return SubmitLocator()

        def wait_for_timeout(self, timeout):
            opened.setdefault("timeouts", []).append(timeout)

    result = card._click_checkout_submit_with_playwright(
        FakePage(),
        {"user_script_submit_rescue_attempts": 1, "user_script_submit_rescue_interval_ms": 1000},
    )

    assert result is True
    assert "role" not in opened
    assert opened["clicked"]["timeout"] == 5000


def test_pipeline_fresh_only_forces_protocol_email_registration(tmp_path, monkeypatch):
    pay_cfg = tmp_path / "pay.json"
    reg_cfg = tmp_path / "reg.json"
    pay_cfg.write_text(json.dumps({"fresh_checkout": {"auth": {"auto_register": {"config_path": str(reg_cfg)}}}}), encoding="utf-8")
    reg_cfg.write_text("{}", encoding="utf-8")
    captured = {}

    class EmptyPool:
        domains = []
        provisioner = None

    class EmptyProxyPool:
        proxies = []

    def fake_register(config_path, **kwargs):
        captured["register_config"] = config_path
        captured["register_kwargs"] = kwargs
        return {
            "email": "person@example.com",
            "session_token": "sess",
            "access_token": "access",
            "device_id": "device",
            "signup_method": "email",
        }

    def fake_pay(config_path, **kwargs):
        captured["pay_kwargs"] = kwargs
        return {"status": "fresh_checkout_generated", "raw": {"url": "https://pay.openai.com/c/pay/cs_live_long"}}

    monkeypatch.setattr(pipeline, "register", fake_register)
    monkeypatch.setattr(pipeline, "pay", fake_pay)
    monkeypatch.setattr(pipeline, "_append_result", lambda _record: None)

    result = pipeline.pipeline(
        str(pay_cfg),
        cardw_config_path=str(reg_cfg),
        use_paypal=True,
        fresh_only=True,
        pool=EmptyPool(),
        team_client=None,
        card_cfg={"fresh_checkout": {"auth": {"auto_register": {"config_path": str(reg_cfg)}}}},
        proxy_pool=EmptyProxyPool(),
    )

    assert captured["register_kwargs"]["browser"] is False
    assert captured["register_kwargs"]["signup_method"] == "email"
    assert captured["register_kwargs"]["skip_add_phone"] is True
    assert captured["pay_kwargs"]["fresh_only"] is True
    assert result["payment"]["checkout_url"] == "https://pay.openai.com/c/pay/cs_live_long"


def test_manual_approval_uses_fresh_info_auth_before_static_cfg():
    auth = card._manual_approval_auth(
        {
            "fresh_checkout": {
                "auth": {
                    "access_token": "",
                    "cookie_header": "",
                    "device_id": "",
                }
            }
        },
        {
            "auth": {
                "access_token": "fresh-access",
                "cookie_header": "cookie=1",
                "device_id": "fresh-device",
            }
        },
    )

    assert auth["access_token"] == "fresh-access"
    assert auth["cookie_header"] == "cookie=1"
    assert auth["device_id"] == "fresh-device"


def test_manual_existing_login_does_not_fallback_to_cached_auth(tmp_path, monkeypatch):
    auth_dir = tmp_path / "CTF-reg"
    auth_dir.mkdir()
    reg_config = auth_dir / "config.json"
    reg_config.write_text("{}", encoding="utf-8")
    stale_auth = tmp_path / "stale_auth.json"
    stale_auth.write_text(
        json.dumps({
            "email": "old@example.com",
            "session_token": "stale-session",
            "access_token": "stale-access",
            "device_id": "stale-device",
            "cookie_header": "old=1",
        }),
        encoding="utf-8",
    )

    class FailedLoginProc:
        stdout = ["RuntimeError: 协议登录完成，但未拿到有效 session/access token\n"]

        def wait(self):
            return 1

    monkeypatch.setattr(card.subprocess, "Popen", lambda *_args, **_kwargs: FailedLoginProc())

    cfg = {"_loaded_from": str(tmp_path / "pay.json")}
    fresh_cfg = {
        "auth": {
            "auto_register": {
                "project_dir": str(auth_dir),
                "config_path": str(reg_config),
                "persist_to": str(stale_auth),
                "login_email": "new@example.com",
                "prefer_existing_account_login": True,
            }
        }
    }

    with pytest.raises(card.FreshCheckoutAuthError, match="本地认证流程失败"):
        card._provision_openai_auth_via_local_bundle(cfg, fresh_cfg)


def test_local_bundle_requires_session_with_access_token_by_default(tmp_path, monkeypatch):
    auth_dir = tmp_path / "CTF-reg"
    auth_dir.mkdir()
    reg_config = auth_dir / "config.json"
    reg_config.write_text("{}", encoding="utf-8")

    class AccessOnlyStdout:
        def __iter__(self):
            yield (
                'LOCALAUTH_RESULT_JSON={"email":"person@outlook.com",'
                '"access_token":"access-only","session_token":"","device_id":"device-1"}\n'
            )

    class AccessOnlyProc:
        stdout = AccessOnlyStdout()

        def wait(self):
            return 0

    monkeypatch.setattr(card.subprocess, "Popen", lambda *_args, **_kwargs: AccessOnlyProc())

    cfg = {"_loaded_from": str(tmp_path / "pay.json")}
    fresh_cfg = {
        "auth": {
            "auto_register": {
                "project_dir": str(auth_dir),
                "config_path": str(reg_config),
                "login_email": "person@outlook.com",
                "prefer_existing_account_login": True,
            }
        }
    }

    with pytest.raises(card.FreshCheckoutAuthError, match="未同时拿到有效"):
        card._provision_openai_auth_via_local_bundle(cfg, fresh_cfg)


def test_local_bundle_pay_only_checkout_accepts_access_token_without_session(tmp_path, monkeypatch):
    auth_dir = tmp_path / "CTF-reg"
    auth_dir.mkdir()
    reg_config = auth_dir / "config.json"
    reg_config.write_text("{}", encoding="utf-8")
    captured = {}

    class AccessOnlyStdout:
        def __iter__(self):
            yield (
                'LOCALAUTH_RESULT_JSON={"email":"person@outlook.com",'
                '"access_token":"access-only","session_token":"","device_id":"device-1"}\n'
            )

    class AccessOnlyProc:
        stdout = AccessOnlyStdout()

        def wait(self):
            return 0

    def fake_popen(cmd, **kwargs):
        captured["env"] = kwargs.get("env") or {}
        return AccessOnlyProc()

    monkeypatch.setattr(card.subprocess, "Popen", fake_popen)

    cfg = {"_loaded_from": str(tmp_path / "pay.json")}
    fresh_cfg = {
        "auth": {
            "auto_register": {
                "project_dir": str(auth_dir),
                "config_path": str(reg_config),
                "login_email": "person@outlook.com",
                "prefer_existing_account_login": True,
                "allow_access_token_only": True,
            }
        }
    }

    auth = card._provision_openai_auth_via_local_bundle(cfg, fresh_cfg)

    assert auth["access_token"] == "access-only"
    assert auth["session_token"] == ""
    assert auth["device_id"] == "device-1"
    assert captured["env"]["LOCALAUTH_PREFER_EXISTING_ACCOUNT_LOGIN"] == "1"


def test_local_bundle_use_ctf_proxy_false_clears_auth_config_proxy(tmp_path, monkeypatch):
    auth_dir = tmp_path / "CTF-reg"
    auth_dir.mkdir()
    reg_config = auth_dir / "config.json"
    reg_config.write_text(json.dumps({"proxy": "socks5://127.0.0.1:18898"}), encoding="utf-8")
    captured = {}

    class AccessOnlyStdout:
        def __iter__(self):
            yield (
                'LOCALAUTH_RESULT_JSON={"email":"person@outlook.com",'
                '"access_token":"access-only","session_token":"","device_id":"device-1"}\n'
            )

    class AccessOnlyProc:
        stdout = AccessOnlyStdout()

        def wait(self):
            return 0

    def fake_popen(cmd, **kwargs):
        captured["tmp_config"] = json.loads(Path(cmd[4]).read_text(encoding="utf-8"))
        return AccessOnlyProc()

    monkeypatch.setattr(card.subprocess, "Popen", fake_popen)

    cfg = {"_loaded_from": str(tmp_path / "pay.json"), "proxy": "socks5://127.0.0.1:18898"}
    fresh_cfg = {
        "auth": {
            "auto_register": {
                "project_dir": str(auth_dir),
                "config_path": str(reg_config),
                "login_email": "person@outlook.com",
                "prefer_existing_account_login": True,
                "allow_access_token_only": True,
                "use_ctf_proxy": False,
            }
        }
    }

    auth = card._provision_openai_auth_via_local_bundle(cfg, fresh_cfg)

    assert auth["access_token"] == "access-only"
    assert captured["tmp_config"]["proxy"] == ""


def test_gopay_redirect_uses_fresh_info_auth_before_static_cfg(monkeypatch):
    captured = {}

    def fake_build_chatgpt_session(auth_cfg):
        captured["auth_cfg"] = auth_cfg
        return object()

    class FakeGoPayCharger:
        def __init__(self, *_args, **_kwargs):
            pass

        def run_from_redirect(self, redirect_url, cs_id=""):
            captured["redirect_url"] = redirect_url
            captured["cs_id"] = cs_id
            return {"ok": True}

    fake_gopay = types.SimpleNamespace(
        _build_chatgpt_session=fake_build_chatgpt_session,
        build_configured_otp_provider=lambda *_args, **_kwargs: lambda: "",
        cli_otp_provider=lambda: "",
        file_watch_otp_provider=lambda *_args, **_kwargs: lambda: "",
        GoPayCharger=FakeGoPayCharger,
    )
    monkeypatch.setitem(importlib.import_module("sys").modules, "gopay", fake_gopay)

    card._drive_gopay_from_redirect(
        "https://pm-redirects.stripe.com/authorize/test",
        {
            "fresh_checkout": {
                "auth": {
                    "session_token": "",
                    "cookie_header": "",
                    "access_token": "",
                }
            },
            "gopay": {},
        },
        session_id="cs_test",
        fresh_info={
            "auth": {
                "session_token": "fresh-session",
                "cookie_header": "cookie=1",
                "access_token": "fresh-access",
                "device_id": "fresh-device",
            }
        },
    )

    assert captured["auth_cfg"]["session_token"] == "fresh-session"
    assert captured["auth_cfg"]["cookie_header"] == "cookie=1"
    assert captured["auth_cfg"]["access_token"] == "fresh-access"
    assert captured["auth_cfg"]["device_id"] == "fresh-device"
    assert captured["redirect_url"] == "https://pm-redirects.stripe.com/authorize/test"
    assert captured["cs_id"] == "cs_test"


def test_captcha_task_type_uses_capsolver_capitalization_only_for_capsolver():
    assert (
        card._captcha_task_type("https://api.capsolver.com", "HCaptchaTaskProxyless")
        == "HCaptchaTaskProxyLess"
    )
    assert (
        card._captcha_task_type("https://captcha.datalabs.net", "HCaptchaTaskProxyless")
        == "HCaptchaTaskProxyless"
    )


def test_captcha_remote_config_requires_real_url_and_key():
    assert card._captcha_remote_configured({"api_url": "https://api.capsolver.com", "api_key": "k"})
    assert not card._captcha_remote_configured({"api_url": "", "api_key": ""})
    assert not card._captcha_remote_configured({"api_url": "https://YOUR_CAPTCHA_PROVIDER", "api_key": "k"})


def test_solve_hcaptcha_auto_uses_browser_when_remote_missing(monkeypatch):
    calls = []

    def fake_browser_solver(hcaptcha_config, merchant_id, locale, browser_cfg=None, **_kwargs):
        calls.append(("browser", hcaptcha_config, merchant_id, locale, browser_cfg))
        return "browser-token", "browser-ekey", {"ok": True}

    def fake_remote_solver(*_args, **_kwargs):
        calls.append(("remote",))
        raise AssertionError("remote solver should not be called when captcha config is empty")

    monkeypatch.setattr(card, "solve_stripe_hcaptcha_in_browser", fake_browser_solver)
    monkeypatch.setattr(card, "solve_hcaptcha", fake_remote_solver)

    token, ekey = card._solve_hcaptcha_auto(
        {},
        {"site_key": "site", "is_invisible": True},
        {"browser_challenge": {"enabled": True, "auto_launch_browser": False}},
        {"browser_locale": "en-US"},
        session=None,
        merchant_id="acct_test",
    )

    assert (token, ekey) == ("browser-token", "browser-ekey")
    assert calls[0][0] == "browser"
    assert calls[0][4]["auto_launch_browser"] is True


def test_solve_hcaptcha_auto_keeps_remote_when_configured(monkeypatch):
    calls = []

    def fake_browser_solver(*_args, **_kwargs):
        calls.append(("browser",))
        raise AssertionError("browser fallback should not be called when remote captcha is configured")

    def fake_remote_solver(captcha_cfg, hcaptcha_config, **_kwargs):
        calls.append(("remote", captcha_cfg, hcaptcha_config))
        return "remote-token", "remote-ekey"

    monkeypatch.setattr(card, "solve_stripe_hcaptcha_in_browser", fake_browser_solver)
    monkeypatch.setattr(card, "solve_hcaptcha", fake_remote_solver)

    token, ekey = card._solve_hcaptcha_auto(
        {"api_url": "https://captcha.datalabs.net", "api_key": "k"},
        {"site_key": "site"},
        {"browser_challenge": {"enabled": True}},
        {"browser_locale": "en-US"},
        session=None,
        merchant_id="acct_test",
    )

    assert (token, ekey) == ("remote-token", "remote-ekey")
    assert calls[0][0] == "remote"


def test_launch_playwright_chromium_falls_back_to_system_chrome(monkeypatch):
    attempts = []

    class FakeChromium:
        def launch(self, **kwargs):
            attempts.append(kwargs)
            if len(attempts) == 1:
                raise RuntimeError("Executable doesn't exist at /Users/test/Library/Caches/ms-playwright/chromium_headless_shell")
            return "browser"

    fake_ctx = types.SimpleNamespace(chromium=FakeChromium())
    monkeypatch.setattr(card, "_system_chrome_executable", lambda: "/Applications/Google Chrome.app/Contents/MacOS/Google Chrome")

    browser = card._launch_playwright_chromium(fake_ctx, {"headless": True})

    assert browser == "browser"
    assert attempts == [
        {"headless": True},
        {
            "headless": True,
            "executable_path": "/Applications/Google Chrome.app/Contents/MacOS/Google Chrome",
        },
    ]


def test_rt_email_otp_prefers_webui_relay(monkeypatch):
    monkeypatch.setattr(card, "_log", lambda *_args, **_kwargs: None)
    seen = {}

    class FakeResp:
        status = 200

        def __enter__(self):
            return self

        def __exit__(self, *_args):
            return False

        def read(self):
            return json.dumps({"otp": "123456"}).encode("utf-8")

    def fake_urlopen(req, timeout=0):
        seen["url"] = req.full_url
        seen["timeout"] = timeout
        return FakeResp()

    monkeypatch.setenv("WEBUI_EMAIL_OTP_URL", "http://127.0.0.1:8766/api/run/email-otp/latest?token=t")
    monkeypatch.setattr(card.urllib.request, "urlopen", fake_urlopen)

    otp = card._wait_for_webui_email_otp("Person@Example.com", timeout=5, issued_after=1234.5)

    parsed = urlparse(seen["url"])
    params = parse_qs(parsed.query)
    assert otp == "123456"
    assert params["email"] == ["person@example.com"]
    assert params["since"] == ["1234.500"]
    assert seen["timeout"] == 10


def test_rt_email_otp_passes_ignored_codes_to_webui_relay(monkeypatch):
    monkeypatch.setattr(card, "_log", lambda *_args, **_kwargs: None)
    seen = {"urls": []}

    class FakeResp:
        status = 200

        def __enter__(self):
            return self

        def __exit__(self, *_args):
            return False

        def read(self):
            return json.dumps({"otp": "654321"}).encode("utf-8")

    def fake_urlopen(req, timeout=0):
        seen["urls"].append(req.full_url)
        return FakeResp()

    monkeypatch.setenv("WEBUI_EMAIL_OTP_URL", "http://127.0.0.1:8766/api/run/email-otp/latest?token=t")
    monkeypatch.setattr(card.urllib.request, "urlopen", fake_urlopen)

    otp = card._wait_for_webui_email_otp(
        "Person@Example.com",
        timeout=5,
        issued_after=1234.5,
        ignored_codes={"123456"},
    )

    params = parse_qs(urlparse(seen["urls"][0]).query)
    assert otp == "654321"
    assert params["ignored"] == ["123456"]


def test_rt_email_otp_uses_outlook_pool_account_after_registration(monkeypatch):
    monkeypatch.setattr(card, "_log", lambda *_args, **_kwargs: None)
    monkeypatch.delenv("WEBUI_EMAIL_OTP_URL", raising=False)
    seen = {}

    class FakeOutlookConfig:
        @staticmethod
        def is_enabled():
            return True

        @staticmethod
        def load_state():
            return {
                "enabled": True,
                "source": "outlook",
                "accounts": [
                    {
                        "email": "person@outlook.com",
                        "password": "pw",
                        "client_id": "client-id",
                        "refresh_token": "mail-refresh-token",
                        "status": "used",
                    }
                ],
            }

    class FakeOutlookProvider:
        def __init__(self, account, http_proxy=""):
            seen["account"] = account
            seen["http_proxy"] = http_proxy

        def wait_for_otp(self, email_addr, timeout=120, issued_after=None):
            seen["email_addr"] = email_addr
            seen["timeout"] = timeout
            seen["issued_after"] = issued_after
            return "654321"

    fake_outlook = types.ModuleType("outlook_otp_provider")
    fake_outlook.outlook_otp_config = FakeOutlookConfig
    fake_outlook.OutlookOtpProvider = FakeOutlookProvider
    monkeypatch.setitem(sys.modules, "outlook_otp_provider", fake_outlook)

    otp = card._fetch_openai_login_otp(
        "Person@Outlook.com",
        timeout=9,
        issued_after=123.4,
        proxy_url="http://127.0.0.1:7801",
    )

    assert otp == "654321"
    assert seen["account"]["email"] == "person@outlook.com"
    assert seen["email_addr"] == "Person@Outlook.com"
    assert seen["timeout"] == 9
    assert seen["issued_after"] == 123.4
    assert seen["http_proxy"] == "http://127.0.0.1:7801"


def test_rt_email_otp_does_not_fallback_to_cf_when_outlook_selected(monkeypatch):
    monkeypatch.setattr(card, "_log", lambda *_args, **_kwargs: None)
    monkeypatch.delenv("WEBUI_EMAIL_OTP_URL", raising=False)
    calls = []

    class FakeOutlookConfig:
        @staticmethod
        def is_enabled():
            return True

        @staticmethod
        def load_state():
            return {"enabled": True, "source": "outlook", "accounts": []}

    fake_outlook = types.ModuleType("outlook_otp_provider")
    fake_outlook.outlook_otp_config = FakeOutlookConfig
    fake_outlook.OutlookOtpProvider = object
    monkeypatch.setitem(sys.modules, "outlook_otp_provider", fake_outlook)

    class FakeCfProvider:
        @classmethod
        def from_env_or_secrets(cls):
            calls.append("cf")
            return cls()

    fake_cf = types.ModuleType("cf_kv_otp_provider")
    fake_cf.CloudflareKVOtpProvider = FakeCfProvider
    monkeypatch.setitem(sys.modules, "cf_kv_otp_provider", fake_cf)

    otp = card._fetch_openai_login_otp("missing@outlook.com", timeout=1, issued_after=0)

    assert otp == ""
    assert calls == []


def test_rt_email_otp_does_not_fallback_to_cf_when_icloud_selected(monkeypatch):
    monkeypatch.setattr(card, "_log", lambda *_args, **_kwargs: None)
    monkeypatch.setenv("WEBUI_EMAIL_OTP_SOURCE", "icloud")
    monkeypatch.setenv("WEBUI_EMAIL_OTP_URL", "http://127.0.0.1:8766/api/run/email-otp/latest?token=t")
    calls = []

    class FakeResp:
        status = 204

        def __enter__(self):
            return self

        def __exit__(self, *_args):
            return False

    def fake_urlopen(_req, timeout=0):
        return FakeResp()

    class FakeCfProvider:
        @classmethod
        def from_env_or_secrets(cls):
            calls.append("cf")
            return cls()

    fake_cf = types.ModuleType("cf_kv_otp_provider")
    fake_cf.CloudflareKVOtpProvider = FakeCfProvider
    monkeypatch.setitem(sys.modules, "cf_kv_otp_provider", fake_cf)
    monkeypatch.setattr(card.urllib.request, "urlopen", fake_urlopen)
    monkeypatch.setattr(card.time, "sleep", lambda _seconds: None)

    otp = card._fetch_openai_login_otp("missing@icloud.com", timeout=1, issued_after=0)

    assert otp == ""
    assert calls == []


def test_rt_passwordless_login_clicks_one_time_code(monkeypatch):
    monkeypatch.setattr(card, "_log", lambda *_args, **_kwargs: None)
    clicked = []

    class FakeButton:
        def is_visible(self):
            return True

        def click(self):
            clicked.append(True)

    class FakePage:
        def query_selector(self, selector):
            if selector == 'button:has-text("Log in with a one-time code")':
                return FakeButton()
            return None

    monkeypatch.setattr(card.time, "sleep", lambda *_args: None)

    assert card._click_rt_passwordless_login(FakePage()) is True
    assert clicked == [True]


def test_rt_add_phone_retry_reopens_authorize_until_callback(monkeypatch):
    monkeypatch.setattr(card, "_log", lambda *_args, **_kwargs: None)
    monkeypatch.setenv("OAUTH_CODEX_ADD_PHONE_REFRESH_RETRY_COUNT", "2")
    monkeypatch.setattr(card.time, "sleep", lambda *_args: None)
    code_captured = {"url": ""}
    calls = []

    class FakePage:
        url = "https://auth.openai.com/add-phone"

        def goto(self, url, wait_until="domcontentloaded", timeout=30000):
            calls.append((url, wait_until, timeout))
            code_captured["url"] = "http://localhost:1455/auth/callback?code=abc"

    state = card._retry_rt_authorize_after_add_phone(
        FakePage(),
        "https://auth.openai.com/oauth/authorize?client_id=x",
        code_captured,
    )

    assert state == "callback"
    assert calls == [("https://auth.openai.com/oauth/authorize?client_id=x", "domcontentloaded", 30000)]


def test_rt_submit_email_helper_refills_login_after_retry(monkeypatch):
    monkeypatch.setattr(card, "_log", lambda *_args, **_kwargs: None)
    monkeypatch.setattr(card.time, "sleep", lambda *_args: None)
    actions = []

    class FakeInput:
        def is_visible(self):
            return True

        def click(self):
            actions.append("input_click")

        def fill(self, value):
            actions.append(("fill", value))

    class FakeButton:
        def is_visible(self):
            return True

        def click(self):
            actions.append("button_click")

    class FakePage:
        def wait_for_selector(self, *_args, **_kwargs):
            return None

        def query_selector(self, selector):
            if selector == 'input[type="email"]:visible':
                return FakeInput()
            if selector == 'button[type="submit"]':
                return FakeButton()
            return None

    assert card._submit_rt_email(FakePage(), "person@example.com", wait_timeout=1000)
    assert actions == ["input_click", ("fill", "person@example.com"), "button_click"]
