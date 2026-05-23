import os
from pathlib import Path

ROOT = Path(__file__).resolve().parents[2]
CTF_PAY_DIR = ROOT / "CTF-pay"
CTF_REG_DIR = ROOT / "CTF-reg"
WA_RELAY_DIR = ROOT / "webui" / "whatsapp_relay"
PAY_EXAMPLE_PATH = CTF_PAY_DIR / "config.paypal.example.json"
REG_EXAMPLE_PATH = CTF_REG_DIR / "config.paypal-proxy.example.json"
WIZARD_STATE_KEY = "wizard_state"


def _env_text(name: str) -> str:
    """Read an env var as stripped text so blank values do not override defaults."""
    return str(os.environ.get(name, "") or "").strip()


def _path(value: str | os.PathLike) -> Path:
    """Normalize user-provided paths without requiring them to exist yet."""
    return Path(value).expanduser()


def _current_instance_name() -> str:
    """Return the optional instance name used to derive isolated paths."""
    return _env_text("WEBUI_INSTANCE_NAME")


def _current_instance_dir() -> Path | None:
    """Resolve the active instance directory, if multi-instance mode is enabled."""
    explicit = _env_text("WEBUI_INSTANCE_DIR")
    if explicit:
        return _path(explicit)
    name = _current_instance_name()
    if name:
        return ROOT / "instances" / name
    return None


def _default_data_dir() -> Path:
    """Keep legacy output/ by default, or instances/<name>/output for isolated runs."""
    instance_dir = _current_instance_dir()
    return instance_dir / "output" if instance_dir else ROOT / "output"


def _default_pay_config_path() -> Path:
    """Use per-instance config files when an instance directory is active."""
    instance_dir = _current_instance_dir()
    return instance_dir / "CTF-pay" / "config.paypal.json" if instance_dir else CTF_PAY_DIR / "config.paypal.json"


def _default_reg_config_path() -> Path:
    """Use per-instance registration config files when an instance directory is active."""
    instance_dir = _current_instance_dir()
    return instance_dir / "CTF-reg" / "config.paypal-proxy.json" if instance_dir else CTF_REG_DIR / "config.paypal-proxy.json"


def _path_from_env(name: str, default: Path) -> Path:
    """Allow operators to override a derived path for custom deployments."""
    value = _env_text(name)
    return _path(value) if value else default


INSTANCE_NAME = _current_instance_name()
INSTANCE_DIR = _current_instance_dir()
DATA_DIR = _path_from_env("WEBUI_DATA_DIR", _default_data_dir())
DB_PATH = DATA_DIR / "webui.db"
PAY_CONFIG_PATH = _path_from_env("WEBUI_PAY_CONFIG_PATH", _default_pay_config_path())
REG_CONFIG_PATH = _path_from_env("WEBUI_REG_CONFIG_PATH", _default_reg_config_path())


def get_data_dir() -> Path:
    """Get the data directory from env at call time so tests and child runs stay isolated."""
    return _path_from_env("WEBUI_DATA_DIR", _default_data_dir())
