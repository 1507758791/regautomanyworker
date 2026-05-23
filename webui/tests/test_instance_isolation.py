from __future__ import annotations

import importlib
import importlib.util
import os
from pathlib import Path

import pytest


INSTANCE_ENV_KEYS = (
    "WEBUI_INSTANCE_NAME",
    "WEBUI_INSTANCE_DIR",
    "WEBUI_DATA_DIR",
    "WEBUI_OUTPUT_DIR",
    "WEBUI_PAY_CONFIG_PATH",
    "WEBUI_REG_CONFIG_PATH",
    "WEBUI_HOST",
    "WEBUI_PORT",
)


@pytest.fixture(autouse=True)
def _restore_instance_modules(monkeypatch):
    yield
    for key in INSTANCE_ENV_KEYS:
        monkeypatch.delenv(key, raising=False)
    import webui.backend.settings as settings_mod
    import pipeline as pipeline_mod

    importlib.reload(settings_mod)
    importlib.reload(pipeline_mod)


def _reload_settings(monkeypatch, **env):
    import webui.backend.settings as settings_mod

    for key in INSTANCE_ENV_KEYS:
        monkeypatch.delenv(key, raising=False)
    for key, value in env.items():
        monkeypatch.setenv(key, str(value))
    return importlib.reload(settings_mod)


def test_settings_derives_isolated_paths_from_instance_name(monkeypatch):
    settings = _reload_settings(monkeypatch, WEBUI_INSTANCE_NAME="alpha")
    instance_dir = settings.ROOT / "instances" / "alpha"

    assert settings.INSTANCE_NAME == "alpha"
    assert settings.INSTANCE_DIR == instance_dir
    assert settings.DATA_DIR == instance_dir / "output"
    assert settings.get_data_dir() == instance_dir / "output"
    assert settings.PAY_CONFIG_PATH == instance_dir / "CTF-pay" / "config.paypal.json"
    assert settings.REG_CONFIG_PATH == instance_dir / "CTF-reg" / "config.paypal-proxy.json"


def test_settings_env_overrides_win_over_instance_defaults(tmp_path, monkeypatch):
    data_dir = tmp_path / "data"
    pay_config = tmp_path / "pay.json"
    reg_config = tmp_path / "reg.json"
    settings = _reload_settings(
        monkeypatch,
        WEBUI_INSTANCE_NAME="alpha",
        WEBUI_DATA_DIR=data_dir,
        WEBUI_PAY_CONFIG_PATH=pay_config,
        WEBUI_REG_CONFIG_PATH=reg_config,
    )

    assert settings.DATA_DIR == data_dir
    assert settings.get_data_dir() == data_dir
    assert settings.PAY_CONFIG_PATH == pay_config
    assert settings.REG_CONFIG_PATH == reg_config


def test_server_host_port_reads_env(monkeypatch):
    import webui.server as server_mod

    monkeypatch.setenv("WEBUI_HOST", "0.0.0.0")
    monkeypatch.setenv("WEBUI_PORT", "8777")

    assert server_mod._server_host_port() == ("0.0.0.0", 8777)


def test_server_host_port_falls_back_on_invalid_port(monkeypatch):
    import webui.server as server_mod

    monkeypatch.setenv("WEBUI_PORT", "bad")

    assert server_mod._server_host_port() == ("127.0.0.1", 8765)


def test_pipeline_output_dir_follows_instance_output_env(tmp_path, monkeypatch):
    monkeypatch.setenv("WEBUI_OUTPUT_DIR", str(tmp_path / "instance-output"))
    import pipeline as pipeline_mod

    pipeline = importlib.reload(pipeline_mod)

    assert pipeline.OUTPUT_DIR == tmp_path / "instance-output"
    assert pipeline.RUNTIME_DB_FILE == tmp_path / "instance-output" / "webui.db"
    assert (tmp_path / "instance-output" / "logs").is_dir()


def test_pipeline_temp_configs_are_written_under_instance_output(tmp_path, monkeypatch):
    output_dir = tmp_path / "instance-output"
    monkeypatch.setenv("WEBUI_OUTPUT_DIR", str(output_dir))
    import pipeline as pipeline_mod

    pipeline = importlib.reload(pipeline_mod)
    reg_src = tmp_path / "reg.json"
    pay_src = tmp_path / "pay.json"
    reg_src.write_text('{"mail": {}}', encoding="utf-8")
    pay_src.write_text("{}", encoding="utf-8")

    reg_tmp = Path(pipeline._rewrite_cardw_with_domain(reg_src, "example.com"))
    pay_tmp = Path(pipeline._rewrite_card_with_proxy(pay_src, "socks5://127.0.0.1:18898"))

    assert reg_tmp.parent == output_dir / "tmp"
    assert pay_tmp.parent == output_dir / "tmp"
    assert reg_tmp.name.startswith("pipeline_cardw_")
    assert pay_tmp.name.startswith("pipeline_pay_px_")


def test_card_log_file_follows_instance_output_env(tmp_path, monkeypatch):
    monkeypatch.setenv("WEBUI_OUTPUT_DIR", str(tmp_path / "instance-output"))
    repo_root = Path(__file__).resolve().parents[2]
    card_path = repo_root / "CTF-pay" / "card.py"
    spec = importlib.util.spec_from_file_location("card_instance_output_test", card_path)
    card_mod = importlib.util.module_from_spec(spec)
    assert spec.loader is not None
    spec.loader.exec_module(card_mod)

    assert Path(card_mod.LOG_FILE) == tmp_path / "instance-output" / "logs" / "card.log"


def test_run_webui_instance_script_exports_isolation_variables():
    script = Path("scripts/run-webui-instance.sh").read_text(encoding="utf-8")

    assert "WEBUI_INSTANCE_NAME" in script
    assert "WEBUI_INSTANCE_DIR" in script
    assert "WEBUI_DATA_DIR" in script
    assert "WEBUI_OUTPUT_DIR" in script
    assert "WEBUI_PAY_CONFIG_PATH" in script
    assert "WEBUI_REG_CONFIG_PATH" in script
    assert "WEBUI_INTERNAL_BASE_URL" in script
    assert "WEBUI_GOST_LISTEN_PORT" in script
    assert "WEBUI_PREFLIGHT_GOST_RELAY_PORT" in script
    assert "BROWSER_REG_TRACE_DIR" in script
    assert "/opt/homebrew/bin" in script
    assert "/usr/local/bin" in script
    assert "export PATH" in script
    assert "backfill_paypal_browser_config" in script
    assert "paypal_browser" in script
    assert "missing paypal_browser" in script
    assert "normalize_gost_port" in script
    assert "-m webui.server" in script


def test_config_writer_uses_instance_gost_port_for_default_proxy_answers(monkeypatch):
    import webui.backend.config_writer as config_writer

    monkeypatch.setenv("WEBUI_GOST_LISTEN_PORT", "18899")
    answers = {
        "proxy": {
            "mode": "webshare",
            "api_key": "ws-key",
            "gost_listen_port": 18898,
        }
    }

    pay = config_writer._project_pay(answers)
    reg = config_writer._project_reg(answers)

    assert pay["webshare"]["gost_listen_port"] == 18899
    assert pay["proxy"] == "socks5://127.0.0.1:18899"
    assert reg["proxy"] == "socks5://127.0.0.1:18899"


def test_proxy_preflight_gost_relay_port_reads_env(monkeypatch):
    import webui.backend.preflight.proxy as proxy_mod

    monkeypatch.setenv("WEBUI_PREFLIGHT_GOST_RELAY_PORT", "19899")
    proxy_mod = importlib.reload(proxy_mod)

    assert proxy_mod.GOST_RELAY_PORT == 19899
