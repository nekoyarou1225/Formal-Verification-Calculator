#!/usr/bin/env bash
set -euo pipefail

ROOT_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")/.." && pwd)"
PORT="8080"
BIND_IP="127.0.0.1"
PID_FILE=""

usage() {
  cat <<'EOF'
Usage:
  scripts/status.sh [--port PORT] [--bind IP] [--pid-file PATH]
EOF
}

while [[ $# -gt 0 ]]; do
  case "$1" in
    --port)     [[ $# -ge 2 ]] || { echo "ERROR: --port requires value" >&2; exit 2; }; PORT="$2"; shift 2 ;;
    --bind)     [[ $# -ge 2 ]] || { echo "ERROR: --bind requires value" >&2; exit 2; }; BIND_IP="$2"; shift 2 ;;
    --pid-file) [[ $# -ge 2 ]] || { echo "ERROR: --pid-file requires value" >&2; exit 2; }; PID_FILE="$2"; shift 2 ;;
    -h|--help)  usage; exit 0 ;;
    *)          echo "ERROR: Unknown option: $1" >&2; exit 2 ;;
  esac
done

if [[ -z "${PID_FILE}" ]]; then
  PID_FILE="${ROOT_DIR}/run/fvcalc-${PORT}.pid"
fi

echo "=== Formal Verification Calculator — Server Status ==="
echo "TARGET=http://${BIND_IP}:${PORT}/"

# 1. Binary presence
if [[ -x "${ROOT_DIR}/fvcalc" ]]; then
  echo "EXECUTABLE=PRESENT (${ROOT_DIR}/fvcalc)"
else
  echo "EXECUTABLE=MISSING (run 'make' or './scripts/build.sh')"
fi

# 2. Process state (strict identity check)
PROC_STATE="NOT_RUNNING"
PROC_PID=""
if [[ -f "${PID_FILE}" ]]; then
  CAND="$(tr -d '[:space:]' < "${PID_FILE}" || true)"
  if [[ "${CAND}" =~ ^[0-9]+$ ]] && kill -0 "${CAND}" 2>/dev/null; then
    COMM="$(cat "/proc/${CAND}/comm" 2>/dev/null || true)"
    if [[ "${COMM}" == fvcalc* ]]; then
      PROC_STATE="RUNNING"
      PROC_PID="${CAND}"
    else
      PROC_STATE="PID_RECYCLED_NOT_FVCALC"
    fi
  else
    PROC_STATE="STALE_PID_FILE"
  fi
fi
echo "PROCESS_STATE=${PROC_STATE}${PROC_PID:+ (pid=${PROC_PID})}"

if ! command -v python3 >/dev/null 2>&1; then
  echo "ERROR: python3 is required by scripts/status.sh for TCP/HTTP health probes (install: sudo apt update && sudo apt install -y python3)." >&2
  echo "BACKEND_STATUS=BLOCKED_MISSING_PYTHON3"
  exit 10
fi

# 3. Port TCP check & 4. Actual HTTP probe (never rely on PID alone)
python3 - "${BIND_IP}" "${PORT}" "${PROC_STATE}" <<'PY'
import socket, sys, urllib.error, urllib.request

host, port_s, proc_state = sys.argv[1:4]
port = int(port_s)

s = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
s.settimeout(1.5)
try:
    s.connect((host, port))
    s.close()
    print(f"PORT_LISTEN=OPEN ({host}:{port})")
except OSError as e:
    print(f"PORT_LISTEN=CLOSED ({host}:{port}: {e})")
    print("HTTP_RESPONSE=NONE")
    print("BACKEND_STATUS=BACKEND_NOT_RUNNING")
    sys.exit(1)

try:
    with urllib.request.urlopen(f"http://{host}:{port}/", timeout=2.5) as resp:
        body = resp.read().decode("utf-8", "replace")
        has_title = "Formal Verification Calculator" in body
        print(f"HTTP_RESPONSE=HTTP_{resp.status} (bytes={len(body)}, valid_ui={has_title})")
        if resp.status == 200 and has_title:
            print("BACKEND_STATUS=BACKEND_READY")
            sys.exit(0)
        print("BACKEND_STATUS=API_RESPONSE_INVALID")
        sys.exit(2)
except urllib.error.HTTPError as e:
    print(f"HTTP_RESPONSE=HTTP_{e.code}")
    print("BACKEND_STATUS=HTTP_ERROR")
    sys.exit(2)
except Exception as e:
    print(f"HTTP_RESPONSE=ERROR ({e})")
    print("BACKEND_STATUS=BACKEND_TIMEOUT_OR_ERROR")
    sys.exit(2)
PY
