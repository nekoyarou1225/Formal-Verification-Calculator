#!/usr/bin/env bash
set -euo pipefail

ROOT_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")/.." && pwd)"
MODE="production"
OUT_DIR=""
STATE_FILE=""
CHECK_REACHABLE=0
SKIP_LIVE_CHECK=0
BACKEND_INPUT=""

usage() {
  cat <<'EOF'
Usage:
  # Production mode (HTTPS + resolvable DNS + live HTTP 200 & TLS required):
  API_ORIGIN="https://actual-name.trycloudflare.com"
  scripts/build-cloudflare-pages.sh --mode production "${API_ORIGIN}/op"

  # Local staging mode (ONLY 127.0.0.1 / localhost / ::1; requires /tmp/fvcalc-staging-* out-dir):
  scripts/build-cloudflare-pages.sh --mode staging \
    --out-dir /tmp/fvcalc-staging-demo --check-reachable "http://127.0.0.1:8080/op"

Options:
  --mode MODE         production (default) | staging
  --allow-local       Alias for --mode staging
  --out-dir DIR       Target directory (staging MUST use /tmp/fvcalc-staging-*)
  --state-file PATH   External state file path (never inside Pages public dir)
  --check-reachable   Verify live GET / reachability (enabled automatically in production)
  --skip-live-check   Skip live HTTP/DNS probe (ONLY for explicit offline failure-injection tests)
EOF
}

while [[ $# -gt 0 ]]; do
  case "$1" in
    --mode)
      [[ $# -ge 2 ]] || { echo "ERROR: --mode requires an argument" >&2; exit 2; }
      MODE="$2"; shift 2 ;;
    --allow-local)
      MODE="staging"; shift ;;
    --out-dir)
      [[ $# -ge 2 ]] || { echo "ERROR: --out-dir requires an argument" >&2; exit 2; }
      OUT_DIR="$2"; shift 2 ;;
    --state-file)
      [[ $# -ge 2 ]] || { echo "ERROR: --state-file requires an argument" >&2; exit 2; }
      STATE_FILE="$2"; shift 2 ;;
    --check-reachable)
      CHECK_REACHABLE=1; shift ;;
    --skip-live-check)
      SKIP_LIVE_CHECK=1; shift ;;
    -h|--help)
      usage; exit 0 ;;
    -*)
      echo "ERROR: Unknown option: $1" >&2; exit 2 ;;
    *)
      if [[ -n "${BACKEND_INPUT}" ]]; then
        echo "ERROR: Unexpected extra argument: $1" >&2; exit 2
      fi
      BACKEND_INPUT="$1"; shift ;;
  esac
done

if [[ "${MODE}" != "production" && "${MODE}" != "staging" ]]; then
  echo "ERROR: Invalid --mode '${MODE}' (expected: production or staging)" >&2
  exit 2
fi

if [[ -z "${BACKEND_INPUT}" ]]; then
  BACKEND_INPUT="${FVCALC_BACKEND_OP_URL:-}"
fi

# Strict URL validation via urllib.parse + ipaddress (+ DNS resolution in production unless skipped)
DNS_FLAG=()
if [[ "${MODE}" == "production" && "${SKIP_LIVE_CHECK}" -eq 0 ]]; then
  DNS_FLAG=(--resolve-dns)
  CHECK_REACHABLE=1
fi

URL_META="$("${ROOT_DIR}/scripts/validate_backend_url.py" --mode "${MODE}" "${DNS_FLAG[@]}" --url "${BACKEND_INPUT}")"
BACKEND_ORIGIN="$(echo "${URL_META}" | awk -F= '/^NORMALIZED_ORIGIN=/{print $2}')"
BACKEND_OP_URL="$(echo "${URL_META}" | awk -F= '/^NORMALIZED_OP_URL=/{print $2}')"

# Output directory boundary isolation
PROD_DEFAULT_DIR="${ROOT_DIR}/deploy/cloudflare/pages"
if [[ "${MODE}" == "staging" ]]; then
  if [[ -z "${OUT_DIR}" ]]; then
    echo "ERROR: STAGING_OUT_DIR_REQUIRED: --mode staging requires --out-dir /tmp/fvcalc-staging-..." >&2
    exit 14
  fi
  if ! [[ "${OUT_DIR}" =~ ^/tmp/fvcalc-staging-[A-Za-z0-9._-]+$ ]]; then
    echo "ERROR: STAGING_OUT_DIR_INVALID: staging --out-dir must match /tmp/fvcalc-staging-* (got: ${OUT_DIR})" >&2
    exit 14
  fi
  if [[ -z "${STATE_FILE}" ]]; then
    STATE_FILE="/tmp/fvcalc-staging-state/$(basename "${OUT_DIR}").origin"
  fi
else
  if [[ -z "${OUT_DIR}" ]]; then
    OUT_DIR="${PROD_DEFAULT_DIR}"
  fi
  if [[ -z "${STATE_FILE}" ]]; then
    STATE_FILE="${ROOT_DIR}/deploy/cloudflare/state/backend_origin.txt"
  fi
fi

# Reject path traversal and symlinks in OUT_DIR & STATE_FILE
if [[ "${OUT_DIR}" == *".."* ]] || [[ -L "${OUT_DIR}" ]]; then
  echo "ERROR: Invalid output directory (symlink or traversal): ${OUT_DIR}" >&2
  exit 14
fi

# Never allow state file inside OUT_DIR!
OUT_REAL_PARENT="$(mkdir -p "$(dirname "${OUT_DIR}")" && cd "$(dirname "${OUT_DIR}")" && pwd)/$(basename "${OUT_DIR}")"
STATE_REAL_PARENT="$(mkdir -p "$(dirname "${STATE_FILE}")" && cd "$(dirname "${STATE_FILE}")" && pwd)"
if [[ "${STATE_REAL_PARENT}" == "${OUT_REAL_PARENT}"* ]]; then
  echo "ERROR: STATE_FILE must be stored outside Pages public dir (${STATE_FILE})" >&2
  exit 14
fi

# Live HTTP / HTTPS reachability & strict curl exit-code classification (no HTTP 000000!)
if [[ "${CHECK_REACHABLE}" -eq 1 && "${SKIP_LIVE_CHECK}" -eq 0 ]]; then
  TMP_PROBE_H="$(mktemp)"
  curl_exit=0
  http_status="$(curl -sS -o /dev/null -D "${TMP_PROBE_H}" -w "%{http_code}" --max-time 8 --max-redirs 0 "${BACKEND_ORIGIN}/")" || curl_exit=$?
  redir_loc="$(grep -i '^location:' "${TMP_PROBE_H}" | head -n1 | cut -d: -f2- | tr -d '\r ' || true)"
  rm -f "${TMP_PROBE_H}"

  echo "LIVE_PROBE: url=${BACKEND_ORIGIN}/ curl_exit=${curl_exit} http_status=${http_status}"
  if [[ "${curl_exit}" -ne 0 ]]; then
    case "${curl_exit}" in
      6)                echo "DNS_RESOLUTION_FAILED: curl_exit=6 url=${BACKEND_ORIGIN}/" >&2 ;;
      7)                echo "HTTP_TRANSPORT_ERROR: BACKEND_UNREACHABLE curl_exit=7 url=${BACKEND_ORIGIN}/" >&2 ;;
      28)               echo "HTTP_TIMEOUT: curl_exit=28 url=${BACKEND_ORIGIN}/" >&2 ;;
      35|51|58|60|77|83) echo "TLS_CERTIFICATE_INVALID: curl_exit=${curl_exit} url=${BACKEND_ORIGIN}/" >&2 ;;
      *)                echo "HTTP_TRANSPORT_ERROR: curl_exit=${curl_exit} url=${BACKEND_ORIGIN}/" >&2 ;;
    esac
    exit 16
  fi

  case "${http_status}" in
    200)
      echo "HTTP_STATUS_200: GET ${BACKEND_ORIGIN}/ reachable"
      ;;
    301|302|303|307|308)
      echo "HTTP_REDIRECT_REJECTED: HTTP_STATUS_${http_status} location=${redir_loc} (redirects not auto-accepted)" >&2
      exit 16
      ;;
    *)
      echo "HTTP_STATUS_${http_status}: BACKEND_UNREACHABLE GET ${BACKEND_ORIGIN}/ did not return 200" >&2
      exit 16
      ;;
  esac
fi

mkdir -p "${OUT_DIR}"
mkdir -p "$(dirname "${STATE_FILE}")"

TMP_WORK="$(mktemp -d /tmp/fvcalc_pages_build_XXXXXX)"
cleanup() {
  rm -rf "${TMP_WORK}"
}
trap cleanup EXIT

FVCALC_BIN="${FVCALC_BIN:-}"
if [[ -z "${FVCALC_BIN}" || ! -x "${FVCALC_BIN}" ]]; then
  FVCALC_BIN="${TMP_WORK}/fvcalc_gen"
  gcc -std=c11 -D_POSIX_C_SOURCE=200809L -Wall -Wextra -Werror -pedantic -O2 -ffp-contract=off \
    -fstack-protector-strong -D_FORTIFY_SOURCE=3 -fPIE -pie -Wl,-z,relro,-z,now \
    "${ROOT_DIR}/main.c" "${ROOT_DIR}/http.c" "${ROOT_DIR}/session.c" "${ROOT_DIR}/calc.c" \
    "${ROOT_DIR}/codegen.c" "${ROOT_DIR}/bignum.c" "${ROOT_DIR}/consts.c" "${ROOT_DIR}/units.c" \
    "${ROOT_DIR}/keys.c" "${ROOT_DIR}/sha256_x86_64.S" "${ROOT_DIR}/bignum_x86_64.S" \
    -lm -o "${FVCALC_BIN}"
fi

TMP_RAW="${TMP_WORK}/raw_panel.html"
TMP_STAGE_DIR="${TMP_WORK}/pages_stage"
mkdir -p "${TMP_STAGE_DIR}"
cp "${ROOT_DIR}/deploy/cloudflare/pages/DEPLOYMENT_INFO.txt" "${TMP_STAGE_DIR}/DEPLOYMENT_INFO.txt"

"${FVCALC_BIN}" --emit-panel "${BACKEND_OP_URL}" > "${TMP_RAW}"

python3 - "${TMP_RAW}" "${TMP_STAGE_DIR}/index.html" "${TMP_STAGE_DIR}/_headers" "${BACKEND_OP_URL}" "${MODE}" <<'PY'
import sys, urllib.parse, re

raw_p, out_html_p, out_hdr_p, op_url, mode = sys.argv[1:6]
raw = open(raw_p, "r", encoding="utf-8").read()

parsed = urllib.parse.urlsplit(op_url)
origin = f"{parsed.scheme}://{parsed.netloc}"

clean = re.sub(
    r"^\s*\./fvcalc --emit-panel https://YOUR-DOMAIN\.example/op > index\.html\s*$",
    f"    ./scripts/build-cloudflare-pages.sh --mode {mode} \"{op_url}\"",
    raw,
    flags=re.MULTILINE,
)

if mode == "staging":
    staging_meta = '<meta name="fvcalc-build-mode" content="staging">\n<!-- FVCALC_STAGING_BUILD: LOCAL TEST ONLY -->'
    clean = clean.replace(
        '<meta name="viewport" content="width=device-width, initial-scale=1.0">',
        f'<meta name="viewport" content="width=device-width, initial-scale=1.0">\n{staging_meta}',
        1,
    )
else:
    prod_meta = '<meta name="fvcalc-build-mode" content="production">'
    clean = clean.replace(
        '<meta name="viewport" content="width=device-width, initial-scale=1.0">',
        f'<meta name="viewport" content="width=device-width, initial-scale=1.0">\n{prod_meta}',
        1,
    )

open(out_html_p, "w", encoding="utf-8", newline="\n").write(clean)

expected_csp = f"default-src 'none'; style-src 'unsafe-inline'; form-action {origin}"
hdr = f"""/*
  X-Content-Type-Options: nosniff
  X-Frame-Options: DENY
  Referrer-Policy: no-referrer
  Permissions-Policy: accelerometer=(), camera=(), geolocation=(), gyroscope=(), magnetometer=(), microphone=(), payment=(), usb=()
  Cross-Origin-Resource-Policy: same-origin

/
  Cache-Control: no-store
  Content-Security-Policy: {expected_csp}

/index.html
  Cache-Control: no-store
  Content-Security-Policy: {expected_csp}
"""
open(out_hdr_p, "w", encoding="utf-8", newline="\n").write(hdr)
PY

# Verify staging directory completely BEFORE modifying OUT_DIR!
"${ROOT_DIR}/scripts/verify-pages-artifacts.py" \
  --mode "${MODE}" \
  --pages-dir "${TMP_STAGE_DIR}" \
  --expected-op-url "${BACKEND_OP_URL}"

# Atomic replace into OUT_DIR (also remove any stale retired 404.html)
rm -f "${OUT_DIR}/404.html"
install -m 0644 "${TMP_STAGE_DIR}/index.html" "${OUT_DIR}/index.html.tmp.$$"
install -m 0644 "${TMP_STAGE_DIR}/_headers" "${OUT_DIR}/_headers.tmp.$$"
install -m 0644 "${TMP_STAGE_DIR}/DEPLOYMENT_INFO.txt" "${OUT_DIR}/DEPLOYMENT_INFO.txt.tmp.$$"
mv -f "${OUT_DIR}/index.html.tmp.$$" "${OUT_DIR}/index.html"
mv -f "${OUT_DIR}/_headers.tmp.$$" "${OUT_DIR}/_headers"
mv -f "${OUT_DIR}/DEPLOYMENT_INFO.txt.tmp.$$" "${OUT_DIR}/DEPLOYMENT_INFO.txt"

# Record backend origin strictly OUTSIDE OUT_DIR
printf '%s\n' "${BACKEND_OP_URL}" > "${STATE_FILE}.tmp.$$"
mv -f "${STATE_FILE}.tmp.$$" "${STATE_FILE}"

# Re-verify final target OUT_DIR
"${ROOT_DIR}/scripts/verify-pages-artifacts.py" \
  --mode "${MODE}" \
  --pages-dir "${OUT_DIR}" \
  --expected-op-url "${BACKEND_OP_URL}"

SHA_HTML="$(sha256sum "${OUT_DIR}/index.html" | awk '{print $1}')"
SHA_HDR="$(sha256sum "${OUT_DIR}/_headers" | awk '{print $1}')"
echo "PAGES_INDEX_READY (mode=${MODE}): ${OUT_DIR}/index.html (sha256=${SHA_HTML}), _headers (sha256=${SHA_HDR}), state=${STATE_FILE} -> ${BACKEND_OP_URL}"
