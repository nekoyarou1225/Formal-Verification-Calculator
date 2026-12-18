#!/usr/bin/env bash
set -euo pipefail

ROOT_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")/.." && pwd)"
LOCAL_URL="http://127.0.0.1:8080"
LOCAL_PAGES_URL=""
PAGES_URL=""
API_URL=""
TUNNEL_NAME=""
TUNNEL_CONFIG="/etc/cloudflared/config.yml"
PAGES_DIR="${ROOT_DIR}/deploy/cloudflare/pages"
STATE_FILE="${ROOT_DIR}/deploy/cloudflare/state/backend_origin.txt"

usage() {
  cat <<'EOF'
Usage:
  scripts/cloudflare-diagnose.sh [options]

Options:
  --local-url URL        Local C11 backend HTTP URL (default: http://127.0.0.1:8080)
  --local-pages-url URL  Local staging HTTP server URL (strictly labeled [LOCAL HTTP])
  --pages-url URL        Public Cloudflare Pages HTTPS URL (e.g. https://project.pages.dev)
  --api-url URL          Public Tunnel / API HTTPS URL (e.g. https://actual.trycloudflare.com)
  --tunnel-name NAME     Named Cloudflare Tunnel name
  --tunnel-config PATH   cloudflared config.yml path (default: /etc/cloudflared/config.yml)
  --pages-dir DIR        Local Pages directory to inspect (default: deploy/cloudflare/pages)
  --state-file PATH      External recorded origin file (default: deploy/cloudflare/state/backend_origin.txt)
EOF
}

while [[ $# -gt 0 ]]; do
  case "$1" in
    --local-url)       LOCAL_URL="$2"; shift 2 ;;
    --local-pages-url) LOCAL_PAGES_URL="$2"; shift 2 ;;
    --pages-url)       PAGES_URL="$2"; shift 2 ;;
    --api-url)         API_URL="$2"; shift 2 ;;
    --tunnel-name)     TUNNEL_NAME="$2"; shift 2 ;;
    --tunnel-config)   TUNNEL_CONFIG="$2"; shift 2 ;;
    --pages-dir)       PAGES_DIR="$2"; shift 2 ;;
    --state-file)      STATE_FILE="$2"; shift 2 ;;
    -h|--help)         usage; exit 0 ;;
    *)                 echo "Unknown option: $1" >&2; exit 2 ;;
  esac
done

LOCAL_URL="${LOCAL_URL%/}"
LOCAL_PAGES_URL="${LOCAL_PAGES_URL%/}"
PAGES_URL="${PAGES_URL%/}"
API_URL="${API_URL%/}"
API_URL="${API_URL%/op}"
API_URL="${API_URL%/convert}"

redact_headers() {
  sed -E 's/^(set-cookie|cookie|authorization):.*/\1: [REDACTED]/I'
}

classify_curl_error() {
  local rc="$1"
  case "${rc}" in
    6)                 echo "DNS_RESOLUTION_FAILED" ;;
    7)                 echo "HTTP_TRANSPORT_ERROR" ;;
    28)                echo "HTTP_TIMEOUT" ;;
    35|51|58|60|77|83) echo "TLS_CERTIFICATE_INVALID" ;;
    *)                 echo "HTTP_TRANSPORT_ERROR" ;;
  esac
}

SUMMARY_CODES=()
PASS_TOKENS=()
add_code() {
  local code="$1"
  for existing in "${SUMMARY_CODES[@]:-}"; do
    [[ "${existing}" == "${code}" ]] && return 0
  done
  SUMMARY_CODES+=("${code}")
}
add_pass() {
  local tok="$1"
  for existing in "${PASS_TOKENS[@]:-}"; do
    [[ "${existing}" == "${tok}" ]] && return 0
  done
  PASS_TOKENS+=("${tok}")
}

echo "=== Formal Verification Calculator — Round 8 11-Step Diagnostics ==="
echo "UTC: $(date -u +%Y-%m-%dT%H:%M:%SZ)"
echo ""

# -------------------------------------------------------------------------
# 1. [LOCAL HTTP] Backend Process & Port
# -------------------------------------------------------------------------
echo "[1/11] [LOCAL HTTP] Backend Process & Port (${LOCAL_URL})"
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

if [[ "${PROC_FOUND}" -eq 0 && "${PORT_OPEN}" -eq 0 ]]; then
  echo "STATUS: BACKEND_NOT_RUNNING | BACKEND_PROCESS_STOPPED | BACKEND_PORT_CLOSED | BACKEND_CONNECTION_REFUSED (${LOCAL_HOST}:${LOCAL_PORT})"
  add_code "BACKEND_NOT_RUNNING"
  add_code "BACKEND_PORT_CLOSED"
  add_code "BACKEND_CONNECTION_REFUSED"
elif [[ "${PORT_OPEN}" -eq 0 ]]; then
  echo "STATUS: BACKEND_PORT_CLOSED | BACKEND_CONNECTION_REFUSED (${LOCAL_HOST}:${LOCAL_PORT})"
  add_code "BACKEND_PORT_CLOSED"
  add_code "BACKEND_CONNECTION_REFUSED"
else
  echo "STATUS: PASS (${LOCAL_HOST}:${LOCAL_PORT} listening, proc_found=${PROC_FOUND})"
fi
echo ""

# -------------------------------------------------------------------------
# 2. [LOCAL HTTP] GET /
# -------------------------------------------------------------------------
echo "[2/11] [LOCAL HTTP] Backend GET ${LOCAL_URL}/"
LOCAL_HTTP_GET_OK=0
if [[ "${PORT_OPEN}" -eq 1 ]]; then
  TMP_H=$(mktemp); TMP_B=$(mktemp)
  curl_rc=0
  http_code="$(curl -sS -o "${TMP_B}" -D "${TMP_H}" -w "%{http_code}" --max-time 5 --max-redirs 0 "${LOCAL_URL}/")" || curl_rc=$?
  if [[ "${curl_rc}" -ne 0 ]]; then
    if [[ "${curl_rc}" -eq 28 ]]; then
      echo "STATUS: BACKEND_TIMEOUT (curl_exit=28, http_status=${http_code})"
      add_code "BACKEND_TIMEOUT"
    elif [[ "${curl_rc}" -eq 7 ]]; then
      echo "STATUS: BACKEND_CONNECTION_REFUSED (curl_exit=7, http_status=${http_code})"
      add_code "BACKEND_CONNECTION_REFUSED"
    else
      echo "STATUS: $(classify_curl_error "${curl_rc}") (curl_exit=${curl_rc}, http_status=${http_code})"
    fi
    add_code "BACKEND_LOCAL_CONNECTION_FAILED"
  elif [[ "${http_code}" != "200" ]]; then
    echo "STATUS: HTTP_STATUS_${http_code} BACKEND_LOCAL_CONNECTION_FAILED"
    add_code "BACKEND_LOCAL_CONNECTION_FAILED"
  else
    LOCAL_HTTP_GET_OK=1
    echo "STATUS: HTTP_STATUS_200 (bytes=$(wc -c < "${TMP_B}"))"
    grep -iE '^(cache-control|content-security-policy|x-content-type-options|x-frame-options|content-type):' "${TMP_H}" | redact_headers || true
  fi
  rm -f "${TMP_H}" "${TMP_B}"
else
  echo "STATUS: BACKEND_PORT_CLOSED (skipped local GET)"
fi
echo ""

# -------------------------------------------------------------------------
# 3. [LOCAL HTTP] POST /op & /convert
# -------------------------------------------------------------------------
echo "[3/11] [LOCAL HTTP] Backend POST /op & POST /convert"
if [[ "${PORT_OPEN}" -eq 1 && "${LOCAL_HTTP_GET_OK}" -eq 1 ]]; then
  TMP_H=$(mktemp); TMP_B=$(mktemp)
  curl_rc=0
  op_code="$(curl -sS -o "${TMP_B}" -D "${TMP_H}" -w "%{http_code}" --max-time 5 --max-redirs 0 \
    -X POST -H "Content-Type: application/x-www-form-urlencoded" \
    --data "expr=0.1+%2B+0.2&k=EQ" "${LOCAL_URL}/op")" || curl_rc=$?
  OP_HIT=0; grep -q '3/10' "${TMP_B}" && OP_HIT=1 || true
  echo "[LOCAL HTTP] POST ${LOCAL_URL}/op -> curl_exit=${curl_rc} http_status=${op_code} exact_3_10=${OP_HIT}"

  curl_rc2=0
  cv_code="$(curl -sS -o "${TMP_B}" -D "${TMP_H}" -w "%{http_code}" --max-time 5 --max-redirs 0 \
    -X POST -H "Content-Type: application/x-www-form-urlencoded" \
    --data "conv_cat=length&conv_val=10&conv_from=in&conv_to=mm" "${LOCAL_URL}/convert")" || curl_rc2=$?
  CV_HIT=0; grep -q '254' "${TMP_B}" && CV_HIT=1 || true
  echo "[LOCAL HTTP] POST ${LOCAL_URL}/convert -> curl_exit=${curl_rc2} http_status=${cv_code} exact_254=${CV_HIT}"

  if [[ "${curl_rc}" -eq 0 && "${op_code}" == "200" && "${OP_HIT}" -eq 1 && "${curl_rc2}" -eq 0 && "${cv_code}" == "200" && "${CV_HIT}" -eq 1 ]]; then
    echo "STATUS: LOCAL_BACKEND_PASS"
    add_pass "LOCAL_BACKEND_PASS"
  else
    echo "STATUS: FORM_POST_FAILED / CONVERT_POST_FAILED"
    add_code "FORM_POST_FAILED"
  fi
  rm -f "${TMP_H}" "${TMP_B}"
else
  echo "STATUS: BACKEND_UNREACHABLE (skipped local POST tests)"
fi
echo ""

# -------------------------------------------------------------------------
# 4. cloudflared Presence
# -------------------------------------------------------------------------
echo "[4/11] cloudflared Binary & Version"
CF_PRESENT=0
if ! command -v cloudflared >/dev/null 2>&1; then
  echo "STATUS: TUNNEL_NOT_CONFIGURED (cloudflared binary not installed)"
  add_code "TUNNEL_NOT_CONFIGURED"
else
  CF_PRESENT=1
  echo "STATUS: PASS ($(cloudflared --version 2>&1 | head -n 1))"
fi
echo ""

# -------------------------------------------------------------------------
# 5. Tunnel Running State & Origin Staleness
# -------------------------------------------------------------------------
echo "[5/11] Tunnel Running State & External Origin State"
if [[ "${CF_PRESENT}" -eq 0 ]]; then
  echo "STATUS: TUNNEL_NOT_CONFIGURED"
else
  if pgrep -x cloudflared >/dev/null 2>&1; then
    echo "cloudflared_process: RUNNING"
    if [[ -n "${TUNNEL_NAME}" ]]; then
      if ! cloudflared tunnel info "${TUNNEL_NAME}" 2>&1 | redact_headers; then
        echo "STATUS: TUNNEL_UNHEALTHY"
        add_code "TUNNEL_UNHEALTHY"
      fi
    fi
  else
    echo "STATUS: TUNNEL_PROCESS_STOPPED"
    add_code "TUNNEL_PROCESS_STOPPED"
  fi
fi

if [[ -f "${STATE_FILE}" ]]; then
  REC_ORIGIN="$(tr -d '\r\n' < "${STATE_FILE}")"
  echo "recorded_origin_state (${STATE_FILE}): ${REC_ORIGIN}"
  if [[ -n "${API_URL}" && -n "${REC_ORIGIN}" && "${REC_ORIGIN}" != "${API_URL}/op" ]]; then
    echo "STATUS: QUICK_TUNNEL_URL_STALE (recorded=${REC_ORIGIN} != active=${API_URL}/op)"
    add_code "QUICK_TUNNEL_URL_STALE"
  fi
fi
echo ""

# -------------------------------------------------------------------------
# 6. [PUBLIC HTTPS] DNS Resolution
# -------------------------------------------------------------------------
echo "[6/11] [PUBLIC HTTPS] DNS Resolution"
if [[ -z "${API_URL}" && -z "${PAGES_URL}" ]]; then
  echo "STATUS: NEEDS_BACKEND_ORIGIN / PUBLIC_HTTPS_UNVERIFIED (no public --api-url or --pages-url specified)"
  add_code "PUBLIC_HTTPS_UNVERIFIED"
else
  for pair in "API:${API_URL}" "PAGES:${PAGES_URL}"; do
    lbl="${pair%%:*}"; u="${pair#*:}"
    [[ -z "${u}" ]] && continue
    HOST=$(python3 -c 'import sys,urllib.parse; print(urllib.parse.urlsplit(sys.argv[1]).hostname or "")' "${u}")
    if [[ -z "${HOST}" ]] || ! getent hosts "${HOST}" 2>&1; then
      echo "STATUS: DNS_RESOLUTION_FAILED (${lbl} host=${HOST})"
      add_code "DNS_RESOLUTION_FAILED"
    fi
  done
fi
echo ""

# -------------------------------------------------------------------------
# 7. [PUBLIC HTTPS] TLS Certificate Validation
# -------------------------------------------------------------------------
echo "[7/11] [PUBLIC HTTPS] TLS Certificate Validation"
if [[ -z "${API_URL}" && -z "${PAGES_URL}" ]]; then
  echo "STATUS: PUBLIC_HTTPS_UNVERIFIED"
else
  for pair in "API:${API_URL}" "PAGES:${PAGES_URL}"; do
    lbl="${pair%%:*}"; u="${pair#*:}"
    [[ -z "${u}" ]] && continue
    SCHEME=$(python3 -c 'import sys,urllib.parse; print(urllib.parse.urlsplit(sys.argv[1]).scheme)' "${u}")
    HOST=$(python3 -c 'import sys,urllib.parse; print(urllib.parse.urlsplit(sys.argv[1]).hostname or "")' "${u}")
    PORT=$(python3 -c 'import sys,urllib.parse; x=urllib.parse.urlsplit(sys.argv[1]); print(x.port or 443)' "${u}")
    if [[ "${SCHEME}" != "https" ]]; then
      echo "STATUS: FAIL (${lbl} URL is not HTTPS: ${u})"
      add_code "TLS_CERTIFICATE_INVALID"
      continue
    fi
    if ! echo | openssl s_client -verify_return_error -servername "${HOST}" -connect "${HOST}:${PORT}" 2>/dev/null \
        | openssl x509 -noout -subject -issuer -dates 2>&1; then
      echo "STATUS: TLS_CERTIFICATE_INVALID (${lbl} ${HOST}:${PORT})"
      add_code "TLS_CERTIFICATE_INVALID"
    fi
  done
fi
echo ""

# -------------------------------------------------------------------------
# 8. Pages Local Artifacts & [LOCAL HTTP] vs [PUBLIC HTTPS] Root / 404
# -------------------------------------------------------------------------
echo "[8/11] Pages Artifacts, Allowlist & Root Reachability"
ART_MODE="production"
if [[ -n "${LOCAL_PAGES_URL}" && -z "${PAGES_URL}" ]]; then
  ART_MODE="staging"
fi

LOCAL_PAGES_ACTION=""
LOCAL_PAGES_CSP=""
if [[ ! -d "${PAGES_DIR}" ]]; then
  echo "STATUS: PAGES_ARTIFACT_INVALID (missing dir ${PAGES_DIR})"
  add_code "PAGES_ARTIFACT_INVALID"
elif [[ ! -e "${PAGES_DIR}/index.html" ]]; then
  echo "STATUS: PAGES_INDEX_MISSING (${PAGES_DIR}/index.html absent)"
  add_code "PAGES_INDEX_MISSING"
else
  EXP_ARGS=()
  if [[ -n "${API_URL}" ]]; then
    EXP_ARGS=(--expected-op-url "${API_URL}/op")
  fi
  if VERIFY_OUT=$("${ROOT_DIR}/scripts/verify-pages-artifacts.py" --mode "${ART_MODE}" --pages-dir "${PAGES_DIR}" "${EXP_ARGS[@]}" 2>&1); then
    echo "Artifact Allowlist & Integrity Check (${ART_MODE}): PASS"
    echo "${VERIFY_OUT}"
  else
    echo "Artifact Allowlist & Integrity Check (${ART_MODE}): FAILED"
    echo "${VERIFY_OUT}"
    add_code "PAGES_ARTIFACT_INVALID"
  fi
  LOCAL_PAGES_ACTION=$(python3 -c 'import re,sys; t=open(sys.argv[1],encoding="utf-8").read(); m=re.search(r"<form[^>]+action=\"([^\"]+)\"",t); print(m.group(1) if m else "")' "${PAGES_DIR}/index.html" 2>/dev/null || true)
  LOCAL_PAGES_CSP=$(python3 -c 'import re,sys; t=open(sys.argv[1],encoding="utf-8").read(); m=re.search(r"http-equiv=\"Content-Security-Policy\"\s+content=\"([^\"]+)\"",t,re.I); print(m.group(1) if m else "")' "${PAGES_DIR}/index.html" 2>/dev/null || true)
fi

if [[ -n "${LOCAL_PAGES_URL}" ]]; then
  TMP_B=$(mktemp)
  curl_rc=0
  lpc="$(curl -sS -o "${TMP_B}" -w "%{http_code}" --max-time 5 --max-redirs 0 "${LOCAL_PAGES_URL}/")" || curl_rc=$?
  lp404="$(curl -sS -o /dev/null -w "%{http_code}" --max-time 5 "${LOCAL_PAGES_URL}/main.c" || true)"
  echo "[LOCAL HTTP] Staging Pages GET ${LOCAL_PAGES_URL}/ -> curl_exit=${curl_rc} http_status=${lpc}, /main.c=${lp404}"
  if [[ "${curl_rc}" -eq 0 && "${lpc}" == "200" && "${lp404}" == "404" ]]; then
    echo "STATUS: LOCAL_STAGED_PAGES_PASS (staging HTTP only; NEVER public HTTPS)"
    add_pass "LOCAL_STAGED_PAGES_PASS"
  else
    add_code "PAGES_ARTIFACT_INVALID"
  fi
  rm -f "${TMP_B}"
fi

PUBLIC_PAGES_OK=0
if [[ -z "${PAGES_URL}" ]]; then
  echo "Public Cloudflare Pages (${PAGES_URL:-UNSET}): CLOUDFLARE_PAGES_NOT_DEPLOYED / PUBLIC_HTTPS_UNVERIFIED"
  add_code "CLOUDFLARE_PAGES_NOT_DEPLOYED"
else
  TMP_H=$(mktemp); TMP_B=$(mktemp)
  curl_rc=0
  pc="$(curl -sS -o "${TMP_B}" -D "${TMP_H}" -w "%{http_code}" --max-time 8 --max-redirs 0 "${PAGES_URL}/")" || curl_rc=$?
  RAY=$(grep -i '^cf-ray:' "${TMP_H}" | head -n1 | tr -d '\r' || true)
  echo "[PUBLIC HTTPS] Pages GET ${PAGES_URL}/ -> curl_exit=${curl_rc} http_status=${pc} cf_ray=${RAY:-NONE}"
  if [[ "${curl_rc}" -ne 0 ]]; then
    echo "STATUS: $(classify_curl_error "${curl_rc}") (Pages public GET)"
    add_code "CLOUDFLARE_PAGES_NOT_DEPLOYED"
  elif [[ "${pc}" != "200" ]]; then
    echo "STATUS: HTTP_STATUS_${pc} CLOUDFLARE_PAGES_NOT_DEPLOYED"
    add_code "CLOUDFLARE_PAGES_NOT_DEPLOYED"
  else
    if [[ -z "${RAY}" ]]; then
      echo "NOTICE: PUBLIC_VERIFICATION_UNCONFIRMED (missing cf-ray header on ${PAGES_URL})"
      add_code "PUBLIC_VERIFICATION_UNCONFIRMED"
    fi
    pc404="$(curl -sS -o /dev/null -w "%{http_code}" --max-time 8 "${PAGES_URL}/main.c" || true)"
    echo "[PUBLIC HTTPS] Pages GET ${PAGES_URL}/main.c -> http_status=${pc404} (expected 404)"
    if [[ "${pc404}" == "404" ]]; then
      PUBLIC_PAGES_OK=1
      add_pass "PUBLIC_PAGES_HTTPS_PASS"
    else
      add_code "PAGES_ARTIFACT_INVALID"
    fi
  fi
  rm -f "${TMP_H}" "${TMP_B}"
fi
echo ""

# -------------------------------------------------------------------------
# 9. [PUBLIC HTTPS] Tunnel / API Endpoints (/ /op /convert)
# -------------------------------------------------------------------------
echo "[9/11] [PUBLIC HTTPS] Tunnel / API Endpoints (/ /op /convert)"
PUBLIC_API_OK=0
if [[ -z "${API_URL}" ]]; then
  echo "STATUS: PUBLIC_HTTPS_UNVERIFIED (--api-url not configured)"
  add_code "PUBLIC_HTTPS_UNVERIFIED"
else
  TMP_H=$(mktemp); TMP_B=$(mktemp)
  curl_rc=0
  c_root="$(curl -sS -o "${TMP_B}" -D "${TMP_H}" -w "%{http_code}" --max-time 8 --max-redirs 0 "${API_URL}/")" || curl_rc=$?
  RAY_API=$(grep -i '^cf-ray:' "${TMP_H}" | head -n1 | tr -d '\r' || true)
  echo "[PUBLIC HTTPS] API GET ${API_URL}/ -> curl_exit=${curl_rc} http_status=${c_root} cf_ray=${RAY_API:-NONE}"

  curl_rc_op=0
  c_op="$(curl -sS -o "${TMP_B}" -D "${TMP_H}" -w "%{http_code}" --max-time 8 --max-redirs 0 \
    -X POST -H "Content-Type: application/x-www-form-urlencoded" --data "expr=0.1+%2B+0.2&k=EQ" "${API_URL}/op")" || curl_rc_op=$?
  HIT_OP=0; grep -q '3/10' "${TMP_B}" && HIT_OP=1 || true
  echo "[PUBLIC HTTPS] API POST ${API_URL}/op -> curl_exit=${curl_rc_op} http_status=${c_op} exact_3_10=${HIT_OP}"

  curl_rc_cv=0
  c_cv="$(curl -sS -o "${TMP_B}" -D "${TMP_H}" -w "%{http_code}" --max-time 8 --max-redirs 0 \
    -X POST -H "Content-Type: application/x-www-form-urlencoded" --data "conv_cat=length&conv_val=10&conv_from=in&conv_to=mm" "${API_URL}/convert")" || curl_rc_cv=$?
  HIT_CV=0; grep -q '254' "${TMP_B}" && HIT_CV=1 || true
  echo "[PUBLIC HTTPS] API POST ${API_URL}/convert -> curl_exit=${curl_rc_cv} http_status=${c_cv} exact_254=${HIT_CV}"

  if [[ "${curl_rc}" -eq 0 && "${c_root}" == "200" && "${curl_rc_op}" -eq 0 && "${c_op}" == "200" && "${HIT_OP}" -eq 1 && "${curl_rc_cv}" -eq 0 && "${c_cv}" == "200" && "${HIT_CV}" -eq 1 ]]; then
    PUBLIC_API_OK=1
    add_pass "PUBLIC_TUNNEL_HTTPS_PASS"
    add_pass "PUBLIC_FORM_POST_PASS"
    add_pass "PUBLIC_CONVERT_POST_PASS"
    if [[ -z "${RAY_API}" ]]; then
      echo "NOTICE: PUBLIC_VERIFICATION_UNCONFIRMED (missing cf-ray header on ${API_URL})"
      add_code "PUBLIC_VERIFICATION_UNCONFIRMED"
    fi
  else
    add_code "BACKEND_UNREACHABLE"
  fi
  rm -f "${TMP_H}" "${TMP_B}"
fi
echo ""

# -------------------------------------------------------------------------
# 10. [PUBLIC HTTPS] End-to-End Parity
# -------------------------------------------------------------------------
echo "[10/11] [PUBLIC HTTPS] Pages -> Public Tunnel End-to-End Parity"
if [[ "${PUBLIC_PAGES_OK}" -ne 1 || "${PUBLIC_API_OK}" -ne 1 ]]; then
  echo "STATUS: PUBLIC_HTTPS_UNVERIFIED / END_TO_END_FAILED (requires live HTTPS Pages AND live HTTPS API)"
  add_code "PUBLIC_HTTPS_UNVERIFIED"
else
  if [[ "${LOCAL_PAGES_ACTION}" != "${API_URL}/op" ]] || [[ "${LOCAL_PAGES_CSP}" != *"form-action ${API_URL}"* ]]; then
    echo "STATUS: PAGES_ARTIFACT_INVALID (form action or CSP mismatch)"
    add_code "PAGES_ARTIFACT_INVALID"
  else
    echo "STATUS: PUBLIC_END_TO_END_PASS"
    add_pass "PUBLIC_END_TO_END_PASS"
  fi
fi
echo ""

# -------------------------------------------------------------------------
# 11. Final Summary
# -------------------------------------------------------------------------
echo "[11/11] Final Diagnostic Summary"
echo "PASS_TOKENS: ${PASS_TOKENS[*]:-NONE}"
if [[ ${#SUMMARY_CODES[@]} -eq 0 ]]; then
  echo "OVERALL: PASS"
  exit 0
else
  echo "OVERALL: INCOMPLETE_OR_BLOCKED"
  echo "ISSUE_CODES: ${SUMMARY_CODES[*]}"
  exit 1
fi
