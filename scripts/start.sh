#!/usr/bin/env bash
set -euo pipefail

ROOT_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")/.." && pwd)"
PORT="8080"
BIND_IP="127.0.0.1"
AUDIT_DIR=""
AUDIT_KEY=""
TRUSTED_PROXY=""
TIMEOUT_MS=""
FOREGROUND=0
UNSAFE_ALLOW_PUBLIC=0
BIN_PATH="${ROOT_DIR}/fvcalc"
PID_FILE=""
LOG_FILE=""

usage() {
  cat <<'EOF'
Usage:
  scripts/start.sh [options]

Options:
  --port PORT              TCP port (1..65535, default: 8080)
  --bind IP                Bind IPv4 (default: 127.0.0.1; non-loopback rejected unless --unsafe-allow-public)
  --audit-dir DIR          Persistent audit log directory (0700 owned by user)
  --audit-key PATH         HMAC-SHA256 audit key file (0400/0600, 32..256 bytes, outside audit-dir)
  --trusted-proxy IP       Single trusted IPv4 reverse proxy for X-Forwarded-For
  --timeout-ms MS          Request timeout in ms (100..300000, default: 5000)
  --pid-file PATH          PID file path (default: run/fvcalc-<port>.pid)
  --log-file PATH          Log file path (default: run/fvcalc-<port>.log)
  --foreground             Run in foreground (exec fvcalc directly)
  --unsafe-allow-public    Allow non-loopback --bind IP (NOT recommended without TLS reverse proxy)
EOF
}

while [[ $# -gt 0 ]]; do
  case "$1" in
    --port)                [[ $# -ge 2 ]] || { echo "ERROR: --port requires value" >&2; exit 2; }; PORT="$2"; shift 2 ;;
    --bind)                [[ $# -ge 2 ]] || { echo "ERROR: --bind requires value" >&2; exit 2; }; BIND_IP="$2"; shift 2 ;;
    --audit-dir)           [[ $# -ge 2 ]] || { echo "ERROR: --audit-dir requires value" >&2; exit 2; }; AUDIT_DIR="$2"; shift 2 ;;
    --audit-key)           [[ $# -ge 2 ]] || { echo "ERROR: --audit-key requires value" >&2; exit 2; }; AUDIT_KEY="$2"; shift 2 ;;
    --trusted-proxy)       [[ $# -ge 2 ]] || { echo "ERROR: --trusted-proxy requires value" >&2; exit 2; }; TRUSTED_PROXY="$2"; shift 2 ;;
    --timeout-ms)          [[ $# -ge 2 ]] || { echo "ERROR: --timeout-ms requires value" >&2; exit 2; }; TIMEOUT_MS="$2"; shift 2 ;;
    --pid-file)            [[ $# -ge 2 ]] || { echo "ERROR: --pid-file requires value" >&2; exit 2; }; PID_FILE="$2"; shift 2 ;;
    --log-file)            [[ $# -ge 2 ]] || { echo "ERROR: --log-file requires value" >&2; exit 2; }; LOG_FILE="$2"; shift 2 ;;
    --foreground)          FOREGROUND=1; shift ;;
    --unsafe-allow-public) UNSAFE_ALLOW_PUBLIC=1; shift ;;
    -h|--help)             usage; exit 0 ;;
    *)                     echo "ERROR: Unknown option: $1" >&2; exit 2 ;;
  esac
done

if ! [[ "${PORT}" =~ ^[0-9]+$ ]] || (( PORT < 1 || PORT > 65535 )); then
  echo "ERROR: Invalid --port '${PORT}' (must be 1..65535)" >&2
  exit 2
fi

if [[ "${BIND_IP}" != "127.0.0.1" && "${UNSAFE_ALLOW_PUBLIC}" -ne 1 ]]; then
  echo "SECURITY_BLOCKED: Refusing non-loopback bind '${BIND_IP}' without --unsafe-allow-public (default is 127.0.0.1 only; place behind TLS reverse proxy for remote access)." >&2
  exit 12
fi

if [[ ! -x "${BIN_PATH}" ]]; then
  echo "ERROR: ${BIN_PATH} not found or not executable. Run 'make' or './scripts/build.sh' first." >&2
  exit 10
fi

if ! command -v python3 >/dev/null 2>&1; then
  echo "ERROR: python3 is required by scripts/start.sh for TCP/HTTP readiness probes (install: sudo apt update && sudo apt install -y python3)." >&2
  exit 10
fi

mkdir -p "${ROOT_DIR}/run"
if [[ -z "${PID_FILE}" ]]; then
  PID_FILE="${ROOT_DIR}/run/fvcalc-${PORT}.pid"
fi
if [[ -z "${LOG_FILE}" ]]; then
  LOG_FILE="${ROOT_DIR}/run/fvcalc-${PORT}.log"
fi

# Prevent double-start against active PID file
if [[ -f "${PID_FILE}" ]]; then
  OLD_PID="$(tr -d '[:space:]' < "${PID_FILE}" || true)"
  if [[ "${OLD_PID}" =~ ^[0-9]+$ ]] && kill -0 "${OLD_PID}" 2>/dev/null; then
    COMM="$(cat "/proc/${OLD_PID}/comm" 2>/dev/null || true)"
    if [[ "${COMM}" == fvcalc* ]]; then
      echo "ALREADY_RUNNING: fvcalc is already running (pid=${OLD_PID}, pid_file=${PID_FILE}). Run ./scripts/stop.sh --port ${PORT} first." >&2
      exit 14
    fi
  fi
  rm -f "${PID_FILE}"
fi

# Detect existing port conflict before starting
if python3 - "${BIND_IP}" "${PORT}" <<'PY'
import socket, sys
s = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
s.settimeout(0.4)
try:
    s.connect((sys.argv[1], int(sys.argv[2])))
    sys.exit(0)
except OSError:
    sys.exit(1)
finally:
    s.close()
PY
then
  echo "PORT_IN_USE: ${BIND_IP}:${PORT} is already listening (Address already in use). Stop the existing process or choose another --port." >&2
  exit 15
fi

ARGS=(--bind "${BIND_IP}")
[[ -n "${AUDIT_DIR}" ]]     && ARGS+=(--audit-dir "${AUDIT_DIR}")
[[ -n "${AUDIT_KEY}" ]]     && ARGS+=(--audit-key "${AUDIT_KEY}")
[[ -n "${TRUSTED_PROXY}" ]] && ARGS+=(--trusted-proxy "${TRUSTED_PROXY}")
[[ -n "${TIMEOUT_MS}" ]]    && ARGS+=(--timeout-ms "${TIMEOUT_MS}")
ARGS+=("${PORT}")

if [[ "${FOREGROUND}" -eq 1 ]]; then
  echo "Starting fvcalc in foreground on http://${BIND_IP}:${PORT}/ ..."
  exec "${BIN_PATH}" "${ARGS[@]}"
fi

nohup "${BIN_PATH}" "${ARGS[@]}" > "${LOG_FILE}" 2>&1 < /dev/null &
SERVER_PID=$!
printf '%s\n' "${SERVER_PID}" > "${PID_FILE}"

# Wait up to 4 seconds for process survival + TCP listen + HTTP 200 GET /
READY=0
for _ in $(seq 1 20); do
  if ! kill -0 "${SERVER_PID}" 2>/dev/null; then
    wait "${SERVER_PID}" 2>/dev/null || true
    rm -f "${PID_FILE}"
    echo "START_FAILED: fvcalc terminated unexpectedly. Log (${LOG_FILE}):" >&2
    cat "${LOG_FILE}" >&2 || true
    exit 16
  fi
  if python3 - "${BIND_IP}" "${PORT}" <<'PY'
import sys, urllib.request
try:
    with urllib.request.urlopen(f"http://{sys.argv[1]}:{sys.argv[2]}/", timeout=0.5) as r:
        sys.exit(0 if r.status == 200 else 1)
except Exception:
    sys.exit(1)
PY
  then
    READY=1
    break
  fi
  sleep 0.2
done

if [[ "${READY}" -ne 1 ]]; then
  kill -TERM "${SERVER_PID}" 2>/dev/null || true
  rm -f "${PID_FILE}"
  echo "START_FAILED: fvcalc did not return HTTP 200 on http://${BIND_IP}:${PORT}/ within timeout. Log:" >&2
  cat "${LOG_FILE}" >&2 || true
  exit 17
fi

echo "SERVER_READY: pid=${SERVER_PID} url=http://${BIND_IP}:${PORT}/ pid_file=${PID_FILE} log_file=${LOG_FILE}"
