"""WhatsApp Web sidecar lifecycle + OTP state reader.

The WebUI exposes one user-facing "WhatsApp 登录" entry. Behind it, this module
manages a single Node sidecar (`webui/whatsapp_relay/index.js`) that logs in to
WhatsApp Web, watches incoming messages, extracts GoPay OTPs, and writes all
application state/OTP data into SQLite (`runtime_meta`). The only remaining
filesystem state is the WhatsApp client auth/session cache required by the
upstream WhatsApp libraries and the plain process log.
"""
from __future__ import annotations

import base64
import io
import glob
import os
import secrets
import shutil
import signal
import subprocess
import threading
import time
import tarfile
import urllib.request
from pathlib import Path
from typing import Optional

from . import settings as s
from .db import get_db


_lock = threading.Lock()
_proc: Optional[subprocess.Popen] = None
_mode: str = ""
_engine: str = ""
_started_at: Optional[float] = None

_STATE_KEY = "wa_state"
_SETTINGS_KEY = "wa_settings"
_TOKEN_KEY = "wa_relay_token"
_SESSION_SNAPSHOT_KEY = "wa_session_snapshot"
WA_STATE_STALE_AFTER_S = float(os.getenv("WEBUI_WA_STATE_STALE_AFTER_S", "90") or 90)
OTP_MODE_WHATSAPP_RELAY = "whatsapp_relay"
OTP_MODE_LOCAL_LISTENER = "local_listener"


def _normalize_engine(engine: str = "", *, _from_env: bool = False) -> str:
    raw = (engine or "").strip().lower().replace("_", "-")
    if raw in ("", "default"):
        if _from_env:
            return "baileys"
        return _normalize_engine(os.environ.get("WEBUI_WA_ENGINE", "baileys"), _from_env=True)
    if raw in ("baileys",):
        return "baileys"
    if raw in ("wwebjs", "whatsapp-web.js", "whatsapp-web-js", "whatsappwebjs"):
        return "wwebjs"
    if _from_env:
        return "baileys"
    raise ValueError(f"engine must be baileys or wwebjs, got {engine!r}")


def _normalize_otp_mode(mode: str = "") -> str:
    raw = (mode or "").strip().lower().replace("-", "_").replace(" ", "_")
    if raw in ("", "default", "auto", "whatsapp", "whatsapp_relay", "wa_relay", "relay", "sidecar"):
        return OTP_MODE_WHATSAPP_RELAY
    if raw in ("local", "local_listener", "local_listen", "http_ingest", "phone_notification", "本地监听"):
        return OTP_MODE_LOCAL_LISTENER
    raise ValueError(f"otp_mode must be whatsapp_relay or local_listener, got {mode!r}")


def _data_dir() -> Path:
    d = s.get_data_dir()
    d.mkdir(parents=True, exist_ok=True)
    return d


def _session_dir(*, create: bool = True) -> Path:
    p = _data_dir() / "wa_session"
    if create:
        p.mkdir(parents=True, exist_ok=True)
    return p


def _session_snapshot_path() -> Path:
    return _session_dir(create=False)


def _safe_extract_tar(tar: tarfile.TarFile, dest: Path) -> None:
    dest = dest.resolve()
    for member in tar.getmembers():
        target = (dest / member.name).resolve()
        if dest not in target.parents and target != dest:
            raise RuntimeError(f"unsafe session snapshot entry: {member.name}")
    try:
        tar.extractall(dest, filter="data")
    except TypeError:
        tar.extractall(dest)


def _read_session_snapshot() -> dict:
    data = get_db().get_runtime_json(_SESSION_SNAPSHOT_KEY, {})
    return data if isinstance(data, dict) else {}


def _write_session_snapshot(payload: dict) -> None:
    if payload:
        get_db().set_runtime_json(_SESSION_SNAPSHOT_KEY, payload)
    else:
        get_db().delete_runtime_key(_SESSION_SNAPSHOT_KEY)


def _snapshot_session_dir() -> None:
    session_dir = _session_snapshot_path()
    if not session_dir.exists():
        _write_session_snapshot({})
        return
    entries = [p for p in session_dir.rglob("*") if p.is_file() and not p.is_symlink()]
    if not entries:
        _write_session_snapshot({})
        return
    bio = io.BytesIO()
    with tarfile.open(fileobj=bio, mode="w:gz") as tar:
        for p in entries:
            tar.add(p, arcname=str(p.relative_to(session_dir)))
    _write_session_snapshot({
        "format": "tar.gz+base64",
        "engine": _read_preferred_engine(),
        "updated_at": time.time(),
        "data": base64.b64encode(bio.getvalue()).decode("ascii"),
    })


def _restore_session_snapshot() -> bool:
    payload = _read_session_snapshot()
    data = str(payload.get("data") or "")
    if not data:
        return False
    try:
        raw = base64.b64decode(data.encode("ascii"))
    except Exception:
        return False
    session_dir = _session_dir(create=True)
    try:
        if session_dir.exists():
            shutil.rmtree(session_dir, ignore_errors=True)
        session_dir.mkdir(parents=True, exist_ok=True)
        with tarfile.open(fileobj=io.BytesIO(raw), mode="r:gz") as tar:
            _safe_extract_tar(tar, session_dir)
        return True
    except Exception:
        shutil.rmtree(session_dir, ignore_errors=True)
        session_dir.mkdir(parents=True, exist_ok=True)
        return False


def _persist_session_snapshot() -> None:
    _snapshot_session_dir()
    session_dir = _session_snapshot_path()
    if session_dir.exists():
        shutil.rmtree(session_dir, ignore_errors=True)


def _clear_session_snapshot() -> None:
    _write_session_snapshot({})
    session_dir = _session_snapshot_path()
    if session_dir.exists():
        shutil.rmtree(session_dir, ignore_errors=True)


def _read_state() -> dict:
    data = get_db().get_runtime_json(_STATE_KEY, {})
    return data if isinstance(data, dict) else {}


def _write_state(data: dict) -> None:
    get_db().set_runtime_json(_STATE_KEY, data if isinstance(data, dict) else {})


def _raw_message_is_otp_placeholder(raw: dict) -> bool:
    if not isinstance(raw, dict):
        return False
    typ = str(raw.get("type") or "").lower()
    text = str(raw.get("text") or "").strip()
    return not text and ("placeholder" in typ or typ == "biz_content_placeholder")


def _derive_privacy_blocked_from_raw(raw: dict) -> dict:
    return {
        "ts": raw.get("ts"),
        "from": raw.get("from", ""),
        "author": raw.get("author", ""),
        "id": raw.get("id", ""),
        "text": raw.get("text", ""),
        "engine": raw.get("engine", ""),
        "type": raw.get("type", ""),
        "reason": "whatsapp_business_content_placeholder",
    }


def _read_settings() -> dict:
    data = get_db().get_runtime_json(_SETTINGS_KEY, {})
    return data if isinstance(data, dict) else {}


def _write_settings(data: dict) -> None:
    get_db().set_runtime_json(_SETTINGS_KEY, data if isinstance(data, dict) else {})


def _read_preferred_engine() -> str:
    data = _read_settings()
    if isinstance(data, dict):
        try:
            return _normalize_engine(str(data.get("engine") or ""))
        except Exception:
            pass
    return _normalize_engine(os.environ.get("WEBUI_WA_ENGINE", "baileys"), _from_env=True)


def _write_preferred_engine(engine: str) -> None:
    data = _read_settings()
    data["engine"] = _normalize_engine(engine)
    _write_settings(data)


def otp_mode() -> str:
    data = _read_settings()
    try:
        return _normalize_otp_mode(str(data.get("otp_mode") or ""))
    except Exception:
        return OTP_MODE_WHATSAPP_RELAY


def _write_otp_mode(mode: str) -> None:
    data = _read_settings()
    data["otp_mode"] = _normalize_otp_mode(mode)
    _write_settings(data)


def set_settings(engine: str = "", otp_mode_value: str = "") -> dict:
    """Persist WhatsApp engine and GoPay OTP receive mode in SQLite."""
    data = _read_settings()
    if engine:
        data["engine"] = _normalize_engine(engine)
    if otp_mode_value:
        data["otp_mode"] = _normalize_otp_mode(otp_mode_value)
    _write_settings(data)
    st = status()
    st["preferred_engine"] = _read_preferred_engine()
    st["preferred_otp_mode"] = otp_mode()
    st["otp_mode"] = otp_mode()
    return st


def set_preferred_engine(engine: str) -> dict:
    """Persist the preferred WhatsApp engine in SQLite.

    This replaces the old browser-local preference (`localStorage`) so the
    engine selector is consistent across browsers / nginx sessions and remains
    part of the server-side runtime database.
    """
    return set_settings(engine=engine)


def set_otp_mode(mode: str) -> dict:
    _write_otp_mode(mode)
    st = status()
    st["preferred_otp_mode"] = otp_mode()
    st["otp_mode"] = otp_mode()
    return st


def relay_token() -> str:
    token = get_db().get_runtime_value(_TOKEN_KEY, "")
    if not token:
        token = secrets.token_urlsafe(32)
        get_db().set_runtime_value(_TOKEN_KEY, token)
    return token


def _candidate_internal_base_urls() -> list[str]:
    return [
        "http://127.0.0.1:8765",
        "http://127.0.0.1:8766",
    ]


def _internal_base_is_alive(base: str) -> bool:
    try:
        with urllib.request.urlopen(f"{base.rstrip('/')}/api/healthz", timeout=0.25) as resp:
            return 200 <= int(resp.status) < 500
    except Exception:
        return False


def internal_base_url() -> str:
    env_base = os.environ.get("WEBUI_INTERNAL_BASE_URL", "").strip()
    if env_base:
        return env_base.rstrip("/")
    for base in _candidate_internal_base_urls():
        if _internal_base_is_alive(base):
            return base.rstrip("/")
    return "http://127.0.0.1:8765"


def otp_url() -> str:
    base = internal_base_url()
    return f"{base}/api/whatsapp/latest-otp?token={relay_token()}"


def is_running() -> bool:
    return _proc is not None and _proc.poll() is None


def _sidecar_index_path() -> Path:
    return (s.WA_RELAY_DIR / "index.js").resolve()


def _find_sidecar_pids() -> list[int]:
    """Return live Node sidecars for this repo that outlived the backend."""
    try:
        out = subprocess.run(
            ["pgrep", "-f", str(_sidecar_index_path())],
            capture_output=True,
            text=True,
            timeout=5,
        ).stdout
    except Exception:
        return []

    owned_pid = _proc.pid if _proc is not None else None
    current_pid = os.getpid()
    pids: list[int] = []
    for line in out.splitlines():
        try:
            pid = int(line.strip())
        except ValueError:
            continue
        if pid in (current_pid, owned_pid):
            continue
        pids.append(pid)
    return pids


def _kill_sidecar_pids(pids: list[int], *, timeout: float = 5.0) -> None:
    """Stop orphan sidecars without touching the saved WhatsApp session."""
    if not pids:
        return
    for pid in pids:
        try:
            os.killpg(os.getpgid(pid), signal.SIGTERM)
        except Exception:
            try:
                os.kill(pid, signal.SIGTERM)
            except (ProcessLookupError, PermissionError):
                pass

    deadline = time.time() + timeout
    remaining = set(pids)
    while remaining and time.time() < deadline:
        for pid in list(remaining):
            try:
                os.kill(pid, 0)
            except ProcessLookupError:
                remaining.discard(pid)
            except PermissionError:
                remaining.discard(pid)
        if remaining:
            time.sleep(0.1)

    for pid in remaining:
        try:
            os.killpg(os.getpgid(pid), signal.SIGKILL)
        except Exception:
            try:
                os.kill(pid, signal.SIGKILL)
            except (ProcessLookupError, PermissionError):
                pass


def _session_dir_has_files(session_dir: Path) -> bool:
    try:
        return session_dir.exists() and any(p.is_file() for p in session_dir.rglob("*"))
    except Exception:
        return False


def _prepare_session_dir_for_start(session_dir: Path) -> None:
    """Reuse a live filesystem session; restore DB snapshot only when needed."""
    session_dir.mkdir(parents=True, exist_ok=True)
    snapshot = _read_session_snapshot()
    if snapshot.get("data") and not _session_dir_has_files(session_dir):
        _restore_session_snapshot()


def status() -> dict:
    """Read state from SQLite.

    When the sidecar is not running, force status to `stopped` so callers do
    not treat stale `connected` state as live.
    """
    running = is_running()
    orphan_pids: list[int] = []
    if not running:
        orphan_pids = _find_sidecar_pids()
        running = bool(orphan_pids)
    preferred_engine = _read_preferred_engine()
    preferred_otp_mode = otp_mode()
    base = {
        "running": running,
        "pid": (_proc.pid if is_running() and _proc else (orphan_pids[0] if orphan_pids else None)),
        "mode": _mode,
        "engine": _engine if running and _engine else preferred_engine,
        "preferred_engine": preferred_engine,
        "otp_mode": preferred_otp_mode,
        "preferred_otp_mode": preferred_otp_mode,
        "started_at": _started_at,
        "state_store": "sqlite",
        "database": str(get_db().path),
        "otp_source": "sqlite_http",
        "otp_url_configured": bool(get_db().get_runtime_value(_TOKEN_KEY, "")),
        "session_store": "sqlite_snapshot",
        "session_snapshot_configured": get_db().has_runtime_key(_SESSION_SNAPSHOT_KEY),
        "session_dir": str(_session_dir(create=False)),
    }
    loaded = _read_state()
    if loaded:
        base.update(loaded)

    if not running:
        base["status"] = "stopped"
        base["engine"] = preferred_engine
        for key in ("qr", "qr_data_url", "qr_ascii", "code"):
            base.pop(key, None)
    elif "status" not in base:
        base["status"] = "starting"
    elif base.get("status") == "connected":
        try:
            age = time.time() - float(base.get("updated_at") or 0.0)
        except Exception:
            age = WA_STATE_STALE_AFTER_S + 1
        if age > WA_STATE_STALE_AFTER_S:
            base["status"] = "stale"
            base["stale"] = True
            base["reason"] = f"sidecar heartbeat stale ({int(age)}s)"
    if not base.get("privacy_blocked") and _raw_message_is_otp_placeholder(base.get("latest_raw") or {}):
        base["otp_capture_blocked"] = True
        base["privacy_blocked"] = _derive_privacy_blocked_from_raw(base["latest_raw"])
    return base


def apply_sidecar_state(payload: dict) -> dict:
    if not isinstance(payload, dict):
        payload = {}
    state = _read_state()
    state.update(payload)
    state["updated_at"] = time.time()
    _write_state(state)
    return state


def submit_manual_otp(value: str) -> dict:
    code = "".join(ch for ch in str(value or "") if ch.isdigit())
    if not code:
        raise ValueError("OTP 为空")
    item = {
        "otp": code,
        "ts": time.time(),
        "from": "webui_manual",
        "source": "manual_webui",
        "engine": _engine or _read_preferred_engine(),
        "text": "",
    }
    state = _read_state()
    history = state.get("history") if isinstance(state.get("history"), list) else []
    history.append(item)
    state.update({
        "latest": item,
        "history": history[-50:],
        "manual_otp_updated_at": time.time(),
    })
    _write_state(state)
    return item


def latest_otp(since: float = 0.0) -> dict | None:
    latest = (_read_state().get("latest") or {})
    if not isinstance(latest, dict) or not latest.get("otp"):
        return None
    try:
        ts = float(latest.get("ts") or 0.0)
    except Exception:
        ts = 0.0
    if since and ts < since:
        return None
    return latest


def start(mode: str = "qr", pairing_phone: str = "", engine: str = "") -> dict:
    """Spawn the Node sidecar in QR mode.

    `pairing` mode is kept at the API level for compatibility, but the WebUI now
    exposes only the QR WhatsApp login entry.
    """
    global _proc, _mode, _engine, _started_at

    mode = (mode or "qr").lower()
    engine = _normalize_engine(engine or _read_preferred_engine())
    if mode not in ("qr", "pairing"):
        raise ValueError(f"mode must be qr or pairing, got {mode!r}")
    if mode == "pairing":
        digits = "".join(ch for ch in (pairing_phone or "") if ch.isdigit())
        if len(digits) < 10:
            raise ValueError("pairing 模式需要 pairing_phone（含国家码，10+ 位数字）")
        pairing_phone = digits

    with _lock:
        _write_preferred_engine(engine)

        if is_running() and _mode == mode and _engine == engine:
            return status()

        _stop_locked()
        session_dir = _session_dir(create=True)
        _kill_sidecar_pids(_find_sidecar_pids())
        _purge_stale_chrome(session_dir)
        _prepare_session_dir_for_start(session_dir)

        relay_dir = s.WA_RELAY_DIR
        index_js = relay_dir / "index.js"
        if not index_js.exists():
            raise RuntimeError(f"relay sidecar 缺失: {index_js}")
        node_modules = relay_dir / "node_modules"
        if not node_modules.exists():
            raise RuntimeError(f"未安装 sidecar 依赖；先跑 `cd {relay_dir} && npm install`")

        get_db().delete_runtime_key(_STATE_KEY)

        token = relay_token()
        internal_base = internal_base_url()
        env = {
            **os.environ,
            # Baileys listens on the raw WhatsApp multi-device socket and is
            # more suitable for OTP capture than DOM scraping via Chromium.
            # The WebUI can switch this per start request; WEBUI_WA_ENGINE only
            # acts as the initial default.
            "WA_ENGINE": engine,
            "WA_LOGIN_MODE": mode,
            "WA_STATE_URL": f"{internal_base}/api/whatsapp/sidecar/state",
            "WA_RELAY_TOKEN": token,
            "WA_SESSION_DIR": str(_session_dir()),
            "WA_HEADLESS": "1",
        }
        if mode == "pairing":
            env["WA_PAIRING_PHONE"] = pairing_phone

        log_path = _data_dir() / "wa_relay.log"
        log_fd = os.open(str(log_path), os.O_WRONLY | os.O_CREAT | os.O_APPEND, 0o644)
        try:
            proc = subprocess.Popen(
                ["node", str(index_js)],
                cwd=str(relay_dir),
                stdout=log_fd,
                stderr=subprocess.STDOUT,
                stdin=subprocess.DEVNULL,
                env=env,
                start_new_session=True,
            )
        finally:
            os.close(log_fd)

        _proc = proc
        _mode = mode
        _engine = engine
        _started_at = time.time()

        # Give the sidecar a short window to fail fast (missing browser, bad
        # dependency, etc.) so the UI gets a useful error instead of spinning.
        deadline = time.time() + 3.0
        while time.time() < deadline:
            if proc.poll() is not None:
                _proc = None
                _mode = ""
                _engine = ""
                _started_at = None
                detail = ""
                try:
                    detail = log_path.read_text(encoding="utf-8", errors="replace")[-1200:]
                except Exception:
                    pass
                raise RuntimeError(f"WhatsApp relay 启动后退出: rc={proc.returncode} {detail}")
            if _read_state():
                break
            time.sleep(0.1)
        return status()


def _purge_stale_chrome(session_dir: Path) -> None:
    """Kill orphan Chromium processes using our WhatsApp session dir."""
    pat = str(session_dir.resolve())
    try:
        out = subprocess.run(
            ["pgrep", "-f", f"chrome.*user-data-dir={pat}"],
            capture_output=True,
            text=True,
            timeout=5,
        ).stdout
    except Exception:
        out = ""
    for line in out.splitlines():
        try:
            os.kill(int(line.strip()), signal.SIGKILL)
        except (ValueError, ProcessLookupError, PermissionError):
            pass

    for name in ("SingletonLock", "SingletonCookie", "SingletonSocket"):
        for p in session_dir.rglob(name):
            try:
                p.unlink()
            except (FileNotFoundError, IsADirectoryError):
                pass

    for d in glob.glob("/tmp/org.chromium.Chromium.*"):
        try:
            shutil.rmtree(d, ignore_errors=True)
        except Exception:
            pass


def _stop_locked() -> None:
    global _proc, _mode, _engine, _started_at

    proc = _proc
    if proc is None:
        return
    if proc.poll() is None:
        try:
            os.killpg(os.getpgid(proc.pid), signal.SIGTERM)
        except Exception:
            try:
                proc.terminate()
            except Exception:
                pass
        try:
            proc.wait(timeout=5)
        except subprocess.TimeoutExpired:
            try:
                os.killpg(os.getpgid(proc.pid), signal.SIGKILL)
            except Exception:
                proc.kill()
            proc.wait()
    _proc = None
    _mode = ""
    _engine = ""
    _started_at = None
    _persist_session_snapshot()


def stop() -> dict:
    with _lock:
        _stop_locked()
    return status()


def logout() -> dict:
    """Stop sidecar and remove WhatsApp session so the next start shows QR."""
    with _lock:
        _stop_locked()
        sd = _session_dir(create=False)
        _purge_stale_chrome(sd)
        _clear_session_snapshot()
        get_db().delete_runtime_key(_STATE_KEY)
    return {"status": "logged_out"}
