#!/usr/bin/env bash
set -euo pipefail

ROOT_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")/.." && pwd)"
MODE="production"
PAGES_DIR=""
STATE_FILE=""
EXPECTED_OP_URL="${FVCALC_BACKEND_OP_URL:-}"
ALLOW_LOCAL=0

usage() {
  cat <<'EOF'
Usage:
  FVCALC_BACKEND_OP_URL="https://actual-name.trycloudflare.com/op" \
    bash scripts/cloudflare-pages-preflight.sh

Options:
  --mode MODE             production (default) | staging
  --pages-dir DIR         Pages directory (default: deploy/cloudflare/pages; staging: /tmp/fvcalc-staging-*)
  --state-file PATH       External recorded origin file (default: deploy/cloudflare/state/backend_origin.txt)
  --expected-op-url URL   Override FVCALC_BACKEND_OP_URL
  --allow-local           Alias for --mode staging
EOF
}

while [[ $# -gt 0 ]]; do
  case "$1" in
    --mode)            [[ $# -ge 2 ]] || { echo "ERROR: --mode requires value" >&2; exit 2; }; MODE="$2"; shift 2 ;;
    --pages-dir)       [[ $# -ge 2 ]] || { echo "ERROR: --pages-dir requires value" >&2; exit 2; }; PAGES_DIR="$2"; shift 2 ;;
    --state-file)      [[ $# -ge 2 ]] || { echo "ERROR: --state-file requires value" >&2; exit 2; }; STATE_FILE="$2"; shift 2 ;;
    --expected-op-url) [[ $# -ge 2 ]] || { echo "ERROR: --expected-op-url requires value" >&2; exit 2; }; EXPECTED_OP_URL="$2"; shift 2 ;;
    --allow-local)     ALLOW_LOCAL=1; MODE="staging"; shift ;;
    -h|--help)         usage; exit 0 ;;
    *)                 echo "ERROR: Unknown option: $1" >&2; exit 2 ;;
  esac
done

if [[ "${MODE}" != "production" && "${MODE}" != "staging" ]]; then
  echo "ERROR: Invalid --mode '${MODE}'" >&2
  exit 2
fi

if [[ -z "${PAGES_DIR}" ]]; then
  if [[ "${MODE}" == "production" ]]; then
    PAGES_DIR="${ROOT_DIR}/deploy/cloudflare/pages"
  else
    echo "ERROR: STAGING_OUT_DIR_REQUIRED: --mode staging requires --pages-dir /tmp/fvcalc-staging-..." >&2
    exit 13
  fi
fi

if [[ "${PAGES_DIR}" == *".."* ]] || [[ -L "${PAGES_DIR}" ]] || [[ ! -d "${PAGES_DIR}" ]]; then
  echo "PAGES_BUILD_BLOCKED: invalid Pages directory ${PAGES_DIR}" >&2
  exit 13
fi

if [[ "${MODE}" == "staging" ]] && ! [[ "${PAGES_DIR}" =~ ^/tmp/fvcalc-staging-[A-Za-z0-9._-]+$ ]]; then
  echo "ERROR: STAGING_OUT_DIR_INVALID: --pages-dir must match /tmp/fvcalc-staging-*" >&2
  exit 13
fi

if [[ -z "${STATE_FILE}" ]]; then
  if [[ "${MODE}" == "production" ]]; then
    STATE_FILE="${ROOT_DIR}/deploy/cloudflare/state/backend_origin.txt"
  else
    STATE_FILE="/tmp/fvcalc-staging-state/$(basename "${PAGES_DIR}").origin"
  fi
fi

echo "=== Formal Verification Calculator — Cloudflare Pages Preflight (mode=${MODE}) ==="
echo "PAGES_DIR=${PAGES_DIR}"
echo "STATE_FILE=${STATE_FILE}"

URL_META="$("${ROOT_DIR}/scripts/validate_backend_url.py" --mode "${MODE}" --url "${EXPECTED_OP_URL}")"
EXPECTED_OP_URL="$(echo "${URL_META}" | awk -F= '/^NORMALIZED_OP_URL=/{print $2}')"

if [[ ! -e "${PAGES_DIR}/index.html" ]]; then
  echo "PAGES_INDEX_MISSING: ${PAGES_DIR}/index.html not found (run scripts/build-cloudflare-pages.sh first)" >&2
  exit 14
fi

if [[ ! -s "${PAGES_DIR}/index.html" ]]; then
  echo "PAGES_INDEX_EMPTY: ${PAGES_DIR}/index.html is 0 bytes" >&2
  exit 15
fi

# Detect stale recorded backend origin mismatch (external state file)
if [[ -f "${STATE_FILE}" ]]; then
  RECORDED_ORIGIN="$(tr -d '\r\n' < "${STATE_FILE}")"
  if [[ -n "${RECORDED_ORIGIN}" && "${RECORDED_ORIGIN}" != "${EXPECTED_OP_URL}" ]]; then
    echo "STALE_BACKEND_ORIGIN: recorded=${RECORDED_ORIGIN} != FVCALC_BACKEND_OP_URL=${EXPECTED_OP_URL}" >&2
    echo "Action required: rebuild static Pages artifacts with the active URL and re-deploy." >&2
    exit 16
  fi
fi

"${ROOT_DIR}/scripts/verify-pages-artifacts.py" \
  --mode "${MODE}" \
  --pages-dir "${PAGES_DIR}" \
  --expected-op-url "${EXPECTED_OP_URL}"

SHA_INDEX="$(sha256sum "${PAGES_DIR}/index.html" | awk '{print $1}')"
SHA_HDR="$(sha256sum "${PAGES_DIR}/_headers" | awk '{print $1}')"

echo "SHA256 index.html: ${SHA_INDEX}"
echo "SHA256 _headers:   ${SHA_HDR}"
echo "PASS: CLOUDFLARE_PAGES_PREFLIGHT_OK (mode=${MODE}, expected_op_url=${EXPECTED_OP_URL})"
