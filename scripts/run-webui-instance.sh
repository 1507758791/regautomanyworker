#!/usr/bin/env bash
set -euo pipefail

# launchd starts with a minimal PATH; include Homebrew so helpers like gost resolve.
export PATH="${PATH:-/usr/bin:/bin:/usr/sbin:/sbin}"
for bin_dir in /usr/local/bin /opt/homebrew/bin; do
  if [[ -d "${bin_dir}" && ":${PATH}:" != *":${bin_dir}:"* ]]; then
    export PATH="${bin_dir}:${PATH}"
  fi
done

if [[ $# -lt 1 || "${1:-}" == "-h" || "${1:-}" == "--help" ]]; then
  echo "Usage: $0 <instance-name> [port]" >&2
  echo "Example: $0 A 8765" >&2
  exit 2
fi

INSTANCE_NAME="$1"
PORT="${2:-8765}"
if [[ ! "${PORT}" =~ ^[0-9]+$ ]]; then
  echo "Port must be numeric: ${PORT}" >&2
  exit 2
fi
SCRIPT_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
ROOT_DIR="$(cd "${SCRIPT_DIR}/.." && pwd)"
INSTANCE_DIR="${WEBUI_INSTANCE_DIR:-${ROOT_DIR}/instances/${INSTANCE_NAME}}"

export WEBUI_INSTANCE_NAME="${INSTANCE_NAME}"
export WEBUI_INSTANCE_DIR="${INSTANCE_DIR}"
export WEBUI_HOST="${WEBUI_HOST:-127.0.0.1}"
export WEBUI_PORT="${PORT}"
export WEBUI_DATA_DIR="${WEBUI_DATA_DIR:-${INSTANCE_DIR}/output}"
export WEBUI_OUTPUT_DIR="${WEBUI_OUTPUT_DIR:-${WEBUI_DATA_DIR}}"
export WEBUI_PAY_CONFIG_PATH="${WEBUI_PAY_CONFIG_PATH:-${INSTANCE_DIR}/CTF-pay/config.paypal.json}"
export WEBUI_REG_CONFIG_PATH="${WEBUI_REG_CONFIG_PATH:-${INSTANCE_DIR}/CTF-reg/config.paypal-proxy.json}"
export WEBUI_INTERNAL_BASE_URL="${WEBUI_INTERNAL_BASE_URL:-http://${WEBUI_HOST}:${WEBUI_PORT}}"
export WEBUI_GOST_LISTEN_PORT="${WEBUI_GOST_LISTEN_PORT:-$((PORT + 10133))}"
export WEBUI_PREFLIGHT_GOST_RELAY_PORT="${WEBUI_PREFLIGHT_GOST_RELAY_PORT:-$((PORT + 11133))}"
export BROWSER_REG_TRACE_DIR="${BROWSER_REG_TRACE_DIR:-${INSTANCE_DIR}/browser_phone_trace}"

mkdir -p \
  "${WEBUI_DATA_DIR}/logs" \
  "$(dirname "${WEBUI_PAY_CONFIG_PATH}")" \
  "$(dirname "${WEBUI_REG_CONFIG_PATH}")" \
  "${BROWSER_REG_TRACE_DIR}"

seed_config() {
  local src_primary="$1"
  local src_fallback="$2"
  local dst="$3"
  if [[ -f "${dst}" ]]; then
    return
  fi
  if [[ -f "${src_primary}" ]]; then
    cp "${src_primary}" "${dst}"
  elif [[ -f "${src_fallback}" ]]; then
    cp "${src_fallback}" "${dst}"
  else
    echo "Missing seed config for ${dst}" >&2
    exit 1
  fi
}

# Seed only on first run so each instance can diverge safely after wizard export.
seed_config \
  "${ROOT_DIR}/CTF-pay/config.paypal.json" \
  "${ROOT_DIR}/CTF-pay/config.paypal.example.json" \
  "${WEBUI_PAY_CONFIG_PATH}"
seed_config \
  "${ROOT_DIR}/CTF-reg/config.paypal-proxy.json" \
  "${ROOT_DIR}/CTF-reg/config.paypal-proxy.example.json" \
  "${WEBUI_REG_CONFIG_PATH}"

normalize_gost_port() {
  local path="$1"
  "${PYTHON_BIN:-python3}" - "$path" "$WEBUI_GOST_LISTEN_PORT" <<'PY'
import json
import sys
from pathlib import Path

path = Path(sys.argv[1])
port = int(sys.argv[2])
try:
    data = json.loads(path.read_text(encoding="utf-8"))
except Exception:
    raise SystemExit(0)

changed = False
def as_int(value, default):
    try:
        return int(float(str(value).strip()))
    except Exception:
        return default

webshare = data.get("webshare")
if isinstance(webshare, dict) and as_int(webshare.get("gost_listen_port"), 18898) == 18898:
    webshare["gost_listen_port"] = port
    changed = True

if str(data.get("proxy") or "") == "socks5://127.0.0.1:18898":
    data["proxy"] = f"socks5://127.0.0.1:{port}"
    changed = True

if changed:
    path.write_text(json.dumps(data, ensure_ascii=False, indent=2), encoding="utf-8")
PY
}

backfill_paypal_browser_config() {
  local root_pay_config="$1"
  local instance_pay_config="$2"
  "${PYTHON_BIN:-python3}" - "$root_pay_config" "$instance_pay_config" <<'PY'
import json
import sys
from pathlib import Path

root_path = Path(sys.argv[1])
instance_path = Path(sys.argv[2])
try:
    root = json.loads(root_path.read_text(encoding="utf-8"))
    instance = json.loads(instance_path.read_text(encoding="utf-8"))
except Exception:
    raise SystemExit(0)

if isinstance(instance.get("paypal_browser"), dict) and instance["paypal_browser"]:
    raise SystemExit(0)

paypal_browser = root.get("paypal_browser")
if not isinstance(paypal_browser, dict) or not paypal_browser:
    raise SystemExit(0)

instance["paypal_browser"] = paypal_browser
instance_path.write_text(json.dumps(instance, ensure_ascii=False, indent=2), encoding="utf-8")
print(f"[instance] missing paypal_browser copied from {root_path}", file=sys.stderr)
PY
}

PYTHON_BIN="${PYTHON_BIN:-${ROOT_DIR}/.venv/bin/python}"
if [[ ! -x "${PYTHON_BIN}" ]]; then
  PYTHON_BIN="${PYTHON_BIN_FALLBACK:-python3}"
fi

# Older instance configs may predate the checkout userscript settings. Backfill
# the block from the root config without overwriting per-instance custom values.
backfill_paypal_browser_config \
  "${ROOT_DIR}/CTF-pay/config.paypal.json" \
  "${WEBUI_PAY_CONFIG_PATH}"

# Root configs are often copied with the legacy :18898 relay. Rewrite that
# default to the instance port while preserving any non-default user choice.
normalize_gost_port "${WEBUI_PAY_CONFIG_PATH}"
normalize_gost_port "${WEBUI_REG_CONFIG_PATH}"

echo "[instance:${INSTANCE_NAME}] url=${WEBUI_INTERNAL_BASE_URL}"
echo "[instance:${INSTANCE_NAME}] data=${WEBUI_DATA_DIR}"
echo "[instance:${INSTANCE_NAME}] pay_config=${WEBUI_PAY_CONFIG_PATH}"
echo "[instance:${INSTANCE_NAME}] reg_config=${WEBUI_REG_CONFIG_PATH}"
echo "[instance:${INSTANCE_NAME}] gost_listen_port=${WEBUI_GOST_LISTEN_PORT}"
echo "[instance:${INSTANCE_NAME}] preflight_gost_port=${WEBUI_PREFLIGHT_GOST_RELAY_PORT}"

cd "${ROOT_DIR}"
exec "${PYTHON_BIN}" -m webui.server
