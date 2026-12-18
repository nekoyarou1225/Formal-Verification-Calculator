#!/usr/bin/env bash
set -euo pipefail

ROOT_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")/.." && pwd)"
PORT="8080"
PID_FILE=""
FORCE=0

usage() {
  cat <<'EOF'
Usage:
  scripts/stop.sh [--port PORT] [--pid-file PATH] [--force]
EOF
}

while [[ $# -gt 0 ]]; do
  case "$1" in
    --port)     [[ $# -ge 2 ]] || { echo "ERROR: --port requires value" >&2; exit 2; }; PORT="$2"; shift 2 ;;
    --pid-file) [[ $# -ge 2 ]] || { echo "ERROR: --pid-file requires value" >&2; exit 2; }; PID_FILE="$2"; shift 2 ;;
    --force)    FORCE=1; shift ;;
    -h|--help)  usage; exit 0 ;;
    *)          echo "ERROR: Unknown option: $1" >&2; exit 2 ;;
  esac
done

if [[ -z "${PID_FILE}" ]]; then
  PID_FILE="${ROOT_DIR}/run/fvcalc-${PORT}.pid"
fi

if [[ ! -f "${PID_FILE}" ]]; then
  echo "STOP_SKIPPED: PID file not found (${PID_FILE}). Server is not managed/running via start.sh for port ${PORT}."
  exit 0
fi

PID="$(tr -d '[:space:]' < "${PID_FILE}" || true)"
if ! [[ "${PID}" =~ ^[0-9]+$ ]]; then
  rm -f "${PID_FILE}"
  echo "STOP_ERROR: Invalid PID file contents; cleaned stale ${PID_FILE}" >&2
  exit 10
fi

if ! kill -0 "${PID}" 2>/dev/null; then
  rm -f "${PID_FILE}"
  echo "STOP_OK: Process pid=${PID} was already dead; removed stale PID file."
  exit 0
fi

# Verify executable identity before signaling so recycled unrelated PIDs are NEVER killed
COMM="$(cat "/proc/${PID}/comm" 2>/dev/null || true)"
CMDLINE="$(tr '\0' ' ' < "/proc/${PID}/cmdline" 2>/dev/null || true)"
if [[ "${COMM}" != fvcalc* && "${CMDLINE}" != *"fvcalc"* ]]; then
  echo "STOP_REFUSED: pid=${PID} (comm=${COMM}) is NOT fvcalc; refusing to signal unrelated process!" >&2
  exit 11
fi

kill -TERM "${PID}"
STOPPED=0
for _ in $(seq 1 25); do
  if ! kill -0 "${PID}" 2>/dev/null; then
    STOPPED=1
    break
  fi
  sleep 0.2
done

if [[ "${STOPPED}" -ne 1 ]]; then
  if [[ "${FORCE}" -eq 1 ]]; then
    kill -KILL "${PID}" 2>/dev/null || true
    sleep 0.2
    if ! kill -0 "${PID}" 2>/dev/null; then
      STOPPED=1
    fi
  fi
fi

if [[ "${STOPPED}" -ne 1 ]]; then
  echo "STOP_FAILED: fvcalc pid=${PID} did not terminate cleanly (retry with --force)." >&2
  exit 12
fi

rm -f "${PID_FILE}"
echo "STOP_OK: fvcalc (pid=${PID}, port=${PORT}) stopped cleanly."
