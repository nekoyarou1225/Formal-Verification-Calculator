#!/usr/bin/env bash
set -euo pipefail

ROOT_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")/.." && pwd)"
LOCAL_URL="http://127.0.0.1:8080"
TUNNEL_URL=""
LOG_FILE=""
PAGES_DIR="${ROOT_DIR}/deploy/cloudflare/pages"
STATE_FILE="${ROOT_DIR}/deploy/cloudflare/state/backend_origin.txt"

usage() {
  cat <<'EOF'
Usage:
  scripts/cloudflare-quick-tunnel-check.sh [options]

Options:
  --local-url URL     Local C11 backend URL (default: http://127.0.0.1:8080)
  --tunnel-url URL    Active Quick Tunnel URL (e.g. https://actual-name.trycloudflare.com)
  --log-file PATH     cloudflared output log to parse active trycloudflare.com URL from
  --pages-dir DIR     Pages output directory (default: deploy/cloudflare/pages)
  --state-file PATH   External recorded origin file (default: deploy/cloudflare/state/backend_origin.txt)
EOF
}

while [[ $# -gt 0 ]]; do
  case "$1" in
    --local-url)   [[ $# -ge 2 ]] || { echo "ERROR: --local-url requires value" >&2; exit 2; }; LOCAL_URL="$2"; shift 2 ;;
    --tunnel-url)  [[ $# -ge 2 ]] || { echo "ERROR: --tunnel-url requires value" >&2; exit 2; }; TUNNEL_URL="$2"; shift 2 ;;
    --log-file)    [[ $# -ge 2 ]] || { echo "ERROR: --log-file requires value" >&2; exit 2; }; LOG_FILE="$2"; shift 2 ;;
    --pages-dir)   [[ $# -ge 2 ]] || { echo "ERROR: --pages-dir requires value" >&2; exit 2; }; PAGES_DIR="$2"; shift 2 ;;
    --state-file)  [[ $# -ge 2 ]] || { echo "ERROR: --state-file requires value" >&2; exit 2; }; STATE_FILE="$2"; shift 2 ;;
    -h|--help)     usage; exit 0 ;;
    *)             echo "ERROR: Unknown option: $1" >&2; exit 2 ;;
  esac
done

echo "=== Formal Verification Calculator — Quick Tunnel 13-Step Readiness Check ==="
echo "UTC: $(date -u +%Y-%m-%dT%H:%M:%SZ)"

# 1. Local C11 backend check [LOCAL HTTP]
LOCAL_HOST=$(python3 -c 'import sys,urllib.parse; u=urllib.parse.urlsplit(sys.argv[1]); print(u.hostname or "127.0.0.1")' "${LOCAL_URL}")
LOCAL_PORT=$(python3 -c 'import sys,urllib.parse; u=urllib.parse.urlsplit(sys.argv[1]); print(u.port or (443 if u.scheme=="https" else 80))' "${LOCAL_URL}")

PROC_FOUND=$(python3 - "${LOCAL_PORT}" <<'PY'
import os, sys
target_port = sys.argv[1]
found = 0
for pid in os.listdir("/proc"):
    if not pid.isdigit():
        continue
    try:
        raw = open(f"/proc/{pid}/cmdline", "rb").read()
    except OSError:
        continue
    args = [a.decode("utf-8", "ignore") for a in raw.split(b"\0") if a]
    if not args:
        continue
    exe = os.path.basename(args[0])
    if not exe.startswith("fvcalc"):
        continue
    explicit_ports = [a for a in args[1:] if a.isdigit()]
    if (explicit_ports and target_port in explicit_ports) or (not explicit_ports and target_port == "8080"):
        found = 1
        break
print(found)
PY
)
PORT_OPEN=0
if python3 -c "import socket,sys; s=socket.socket(); s.settimeout(1.5); s.connect((sys.argv[1], int(sys.argv[2]))); s.close()" "${LOCAL_HOST}" "${LOCAL_PORT}" 2>/dev/null; then
  PORT_OPEN=1
fi

BACKEND_STATUS="LOCAL_BACKEND_PASS"
if [[ "${PROC_FOUND}" -eq 0 && "${PORT_OPEN}" -eq 0 ]]; then
  BACKEND_STATUS="BACKEND_PROCESS_STOPPED"
elif [[ "${PORT_OPEN}" -eq 0 ]]; then
  BACKEND_STATUS="BACKEND_PORT_CLOSED"
else
  curl_rc=0
  local_http="$(curl -sS -o /dev/null -w "%{http_code}" --max-time 4 --max-redirs 0 "${LOCAL_URL}/")" || curl_rc=$?
  echo "[LOCAL HTTP] GET ${LOCAL_URL}/ -> curl_exit=${curl_rc} http_status=${local_http}"
  if [[ "${curl_rc}" -ne 0 || "${local_http}" != "200" ]]; then
    BACKEND_STATUS="BACKEND_LOCAL_CONNECTION_FAILED"
  fi
fi
echo "Local Backend Status: ${BACKEND_STATUS}"

# 2. Extract URL from log if provided
if [[ -z "${TUNNEL_URL}" && -n "${LOG_FILE}" ]]; then
  if [[ ! -r "${LOG_FILE}" || -L "${LOG_FILE}" ]]; then
    echo "STATUS: TUNNEL_NOT_CONFIGURED (log file missing, symlink, or unreadable)"
    exit 10
  fi
  TUNNEL_URL="$(grep -Eo 'https://[a-z0-9-]+\.trycloudflare\.com' "${LOG_FILE}" | tail -n 1 || true)"
  if [[ -z "${TUNNEL_URL}" ]]; then
    echo "STATUS: TUNNEL_UNHEALTHY (no trycloudflare.com URL found in ${LOG_FILE})"
    exit 11
  fi
  echo "Extracted Quick Tunnel URL from log: ${TUNNEL_URL}"
fi

# 3. cloudflared binary check
if ! command -v cloudflared >/dev/null 2>&1; then
  echo "STATUS: TUNNEL_NOT_CONFIGURED (cloudflared binary not installed)"
  echo "Manual Quick Tunnel steps when cloudflared is installed:"
  echo "  1. cloudflared tunnel --url ${LOCAL_URL} 2>&1 | tee /tmp/cloudflared-quick.log"
  echo "  2. Extract https://actual-name.trycloudflare.com -> API_ORIGIN"
  echo "  3. ./scripts/build-cloudflare-pages.sh --mode production \"\${API_ORIGIN}\""
  exit 12
fi

echo "cloudflared_version: $(cloudflared --version 2>&1 | head -n 1)"

if [[ -z "${TUNNEL_URL}" ]]; then
  echo "STATUS: TUNNEL_NOT_CONFIGURED (pass --tunnel-url or --log-file to test an active Quick Tunnel)"
  exit 13
fi

# 4. Strict URL validation + DNS check
URL_META="$("${ROOT_DIR}/scripts/validate_backend_url.py" --mode production --resolve-dns --url "${TUNNEL_URL}")"
NORM_TUNNEL="$(echo "${URL_META}" | awk -F= '/^NORMALIZED_ORIGIN=/{print $2}')"
EXPECTED_OP="$(echo "${URL_META}" | awk -F= '/^NORMALIZED_OP_URL=/{print $2}')"

# 5. Staleness & Pages parity check (external state file)
if [[ -f "${STATE_FILE}" ]]; then
  REC_ORIGIN="$(tr -d '\r\n' < "${STATE_FILE}")"
  if [[ -n "${REC_ORIGIN}" && "${REC_ORIGIN}" != "${EXPECTED_OP}" ]]; then
    echo "STATUS: QUICK_TUNNEL_URL_STALE / STALE_BACKEND_ORIGIN (recorded=${REC_ORIGIN} != active=${EXPECTED_OP})"
    exit 15
  fi
fi

if [[ ! -f "${PAGES_DIR}/index.html" ]]; then
  echo "PAGES_STATUS: PAGES_INDEX_MISSING (${PAGES_DIR}/index.html not generated for ${EXPECTED_OP})"
else
  if ! "${ROOT_DIR}/scripts/verify-pages-artifacts.py" --mode production --pages-dir "${PAGES_DIR}" --expected-op-url "${EXPECTED_OP}" >/dev/null 2>&1; then
    echo "PAGES_STATUS: API_FORM_ACTION_MISMATCH / QUICK_TUNNEL_URL_STALE"
    exit 16
  fi
  echo "PAGES_STATUS: PASS (index.html matches ${EXPECTED_OP})"
fi

# 6. Live Quick Tunnel [PUBLIC HTTPS] probes (strict curl exit separation)
curl_rc=0
live_get="$(curl -sS -o /dev/null -w "%{http_code}" --max-time 8 --max-redirs 0 "${NORM_TUNNEL}/")" || curl_rc=$?
echo "[PUBLIC HTTPS] GET ${NORM_TUNNEL}/ -> curl_exit=${curl_rc} http_status=${live_get}"
if [[ "${curl_rc}" -ne 0 || "${live_get}" != "200" ]]; then
  echo "STATUS: BACKEND_UNREACHABLE / TUNNEL_UNHEALTHY"
  exit 17
fi

TMP_OP=$(mktemp)
curl_rc=0
live_post="$(curl -sS -o "${TMP_OP}" -w "%{http_code}" --max-time 8 --max-redirs 0 \
  -X POST -H "Content-Type: application/x-www-form-urlencoded" \
  --data "expr=0.1+%2B+0.2&k=EQ" "${EXPECTED_OP}")" || curl_rc=$?
OP_OK=0
grep -q '3/10' "${TMP_OP}" && OP_OK=1 || true
rm -f "${TMP_OP}"
echo "[PUBLIC HTTPS] POST ${EXPECTED_OP} -> curl_exit=${curl_rc} http_status=${live_post} exact_3_10=${OP_OK}"
if [[ "${curl_rc}" -ne 0 || "${live_post}" != "200" || "${OP_OK}" -ne 1 ]]; then
  echo "STATUS: FORM_POST_FAILED / TUNNEL_UNHEALTHY"
  exit 18
fi

echo "STATUS: PUBLIC_TUNNEL_HTTPS_PASS"
