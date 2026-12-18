#!/usr/bin/env bash
set -euo pipefail

ROOT_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")/.." && pwd)"
BACKEND_OP_URL="${FVCALC_BACKEND_OP_URL:-}"
PROJECT_NAME=""
MODE="production"
DRY_RUN=0
BUILD_ONLY=0
DO_DEPLOY=0
CHECK_LIVE=0
SKIP_LIVE_CHECK=0
PAGES_DIR=""
PUBLIC_PAGES_URL=""
STATE_FILE=""

usage() {
  cat <<'EOF'
Usage:
  scripts/deploy-cloudflare-pages.sh --backend-op-url URL --mode production|staging [options]

Options:
  --backend-op-url URL   Backend /op (or root) URL (required unless FVCALC_BACKEND_OP_URL is set)
  --project-name NAME    Cloudflare Pages project name (required for --deploy)
  --mode MODE            production (default) | staging
  --pages-dir DIR        Target Pages directory (staging MUST use /tmp/fvcalc-staging-*)
  --state-file PATH      External state file path (never inside Pages public directory)
  --pages-url URL        Public Cloudflare Pages HTTPS URL for --check-live verification
  --dry-run              Show 25-step plan & tool/auth readiness without writing or deploying
  --build-only           Execute steps 1-18 (build & verify artifacts locally; do not upload)
  --deploy               Execute full 25-step build, verify, Wrangler upload & live E2E
  --check-live           Verify live public HTTPS Pages & API endpoints (step 24-25)
  --skip-live-check      Skip live DNS/HTTP probe in step 17 (strictly for offline tests)
EOF
}

while [[ $# -gt 0 ]]; do
  case "$1" in
    --backend-op-url) [[ $# -ge 2 ]] || { echo "ERROR: --backend-op-url requires value" >&2; exit 2; }; BACKEND_OP_URL="$2"; shift 2 ;;
    --project-name)   [[ $# -ge 2 ]] || { echo "ERROR: --project-name requires value" >&2; exit 2; }; PROJECT_NAME="$2"; shift 2 ;;
    --mode)           [[ $# -ge 2 ]] || { echo "ERROR: --mode requires value" >&2; exit 2; }; MODE="$2"; shift 2 ;;
    --pages-dir)      [[ $# -ge 2 ]] || { echo "ERROR: --pages-dir requires value" >&2; exit 2; }; PAGES_DIR="$2"; shift 2 ;;
    --state-file)     [[ $# -ge 2 ]] || { echo "ERROR: --state-file requires value" >&2; exit 2; }; STATE_FILE="$2"; shift 2 ;;
    --pages-url)      [[ $# -ge 2 ]] || { echo "ERROR: --pages-url requires value" >&2; exit 2; }; PUBLIC_PAGES_URL="$2"; shift 2 ;;
    --dry-run)        DRY_RUN=1; shift ;;
    --build-only)     BUILD_ONLY=1; shift ;;
    --deploy)         DO_DEPLOY=1; shift ;;
    --check-live)     CHECK_LIVE=1; shift ;;
    --skip-live-check) SKIP_LIVE_CHECK=1; shift ;;
    -h|--help)        usage; exit 0 ;;
    *)                echo "ERROR: Unknown option: $1" >&2; exit 2 ;;
  esac
done

if [[ "${MODE}" != "production" && "${MODE}" != "staging" ]]; then
  echo "ERROR: Invalid --mode '${MODE}'" >&2
  exit 2
fi

if [[ "${BUILD_ONLY}" -eq 1 && "${DO_DEPLOY}" -eq 1 ]]; then
  echo "ERROR: --build-only and --deploy cannot be combined" >&2
  exit 2
fi

if [[ "${DRY_RUN}" -eq 0 && "${BUILD_ONLY}" -eq 0 && "${DO_DEPLOY}" -eq 0 && "${CHECK_LIVE}" -eq 0 ]]; then
  echo "ERROR: Specify one action mode: --dry-run, --build-only, --deploy, or --check-live" >&2
  exit 2
fi

if [[ "${DO_DEPLOY}" -eq 1 ]]; then
  if [[ "${MODE}" == "staging" ]]; then
    echo "ERROR: STAGING_ONLY: staging mode artifacts are strictly forbidden from --deploy to Cloudflare Pages" >&2
    exit 14
  fi
  if [[ -z "${PROJECT_NAME}" ]]; then
    echo "ERROR: --project-name is required with --deploy" >&2
    exit 2
  fi
  CHECK_LIVE=1
fi

if [[ -z "${PAGES_DIR}" ]]; then
  if [[ "${MODE}" == "production" ]]; then
    PAGES_DIR="${ROOT_DIR}/deploy/cloudflare/pages"
  else
    echo "ERROR: STAGING_OUT_DIR_REQUIRED: --mode staging requires --pages-dir /tmp/fvcalc-staging-..." >&2
    exit 14
  fi
fi

if [[ "${PAGES_DIR}" == *".."* ]] || [[ -L "${PAGES_DIR}" ]]; then
  echo "ERROR: Invalid --pages-dir (path traversal or symlink forbidden): ${PAGES_DIR}" >&2
  exit 14
fi

if [[ "${MODE}" == "staging" ]] && ! [[ "${PAGES_DIR}" =~ ^/tmp/fvcalc-staging-[A-Za-z0-9._-]+$ ]]; then
  echo "ERROR: STAGING_OUT_DIR_INVALID: --pages-dir in staging must match /tmp/fvcalc-staging-* (got: ${PAGES_DIR})" >&2
  exit 14
fi

if [[ -z "${STATE_FILE}" ]]; then
  if [[ "${MODE}" == "production" ]]; then
    STATE_FILE="${ROOT_DIR}/deploy/cloudflare/state/backend_origin.txt"
  else
    STATE_FILE="/tmp/fvcalc-staging-state/$(basename "${PAGES_DIR}").origin"
  fi
fi

echo "=== Formal Verification Calculator — Unified Cloudflare Pages Deploy Orchestrator ==="
echo "UTC=$(date -u +%Y-%m-%dT%H:%M:%SZ) MODE=${MODE} DRY_RUN=${DRY_RUN} BUILD_ONLY=${BUILD_ONLY} DEPLOY=${DO_DEPLOY} CHECK_LIVE=${CHECK_LIVE}"

# Step 1: Verify exact SHA-256 of all 19 frozen internal files
echo "[Step 1/25] Checking SHA-256 integrity of all 19 frozen internal files..."
python3 - "${ROOT_DIR}" <<'PY'
import hashlib, os, sys
root = sys.argv[1]
expected = {
    "main.c": "d28720e9d3209dc15b5c2b1931bc2c0881fb58e432fc6022bd63349000a4d8bb",
    "http.c": "bec456e6f3e91b1300eb4199a8030b70df3650d24596f20e2546b4bf8b160b59",
    "session.c": "c9c4292e2ac65cd2b69a549cfdbc2e28f21b5367ffba54a1cd71b19d70ad1ec1",
    "calc.c": "c57647a25abe13d6c9f0784db2ec5b74527c6200479e531ff8db94e4f72c9fd3",
    "codegen.c": "b66827cca478dad30d05704167a4a5182a24e4171ebec8993cfd9368e2ddf7ab",
    "bignum.c": "a607cdbe65de3c8e6e9e6b4fae5bd5e959de98ae4b3673088d3b949ebadae8a2",
    "consts.c": "467af32421a082dc6e1736936cf0beb7e53c83f77226765c1ee5386631dd0c39",
    "units.c": "c80b024f2740cac53858d9cb1f86056ad40bd3d345b04a39981fc17b4ec782c4",
    "keys.c": "fc4eea8fc77d7efe315818169ab1a2cf680f30c7b6f24b0b3720a57ef34c2400",
    "bignum.h": "7542ec342e08742abf2c20fe3184b03a700853192af23d6621013d9d0c70189a",
    "calc.h": "44b44db2191affc7fda4b0ab71b695cd872c0402eee5aaaf60e3181a40150229",
    "consts.h": "8300328195e6a1656c1d2ccaeb7a979fca89515bc8f11a0742da5bdc9e0b1098",
    "units.h": "925a59d2a57433bedf378a938a2a80a80991988eea98a77130fa5449cb83e36b",
    "session.h": "858d84063d647ac85d7d16d46e9c931b1f2fade74c037cba9f50b4014ba55ad8",
    "keys.h": "045e39a4e2395471e8d49dc2ecef7bf8156a5d7ae3e48219bfddcc1ba9d11cdc",
    "http.h": "91018a5868ff9b46021bc2e0f8b80980e115f3c949b04f7e695abe11c25d2764",
    "sha256_x86_64.S": "5e8e891a119ef21ecc11b5eb596148ce4928e2af11e5e2b2650c5e3551c78b28",
    "bignum_x86_64.S": "2f5e1da81c8ec3e4d168b4ddffe82039eace7c6d5feac456a0bd8ebcb22c01e3",
    "index.html": "ae49aed248fe20fa4968b6f1448da6ff007216ff60fd0c962b1dfe8a522825d9",
}
for rel, exp in expected.items():
    p = os.path.join(root, rel)
    got = hashlib.sha256(open(p, "rb").read()).hexdigest()
    if got != exp:
        print(f"FAIL: FROZEN_CODE_MODIFIED: {rel} ({got} != {exp})", file=sys.stderr)
        sys.exit(20)
print("PASS: 19/19 frozen files verified")
PY

# Step 2: Check compiler & core CLI tools
echo "[Step 2/25] Checking compiler and toolchain presence..."
for tool in gcc python3 curl openssl; do
  if ! command -v "${tool}" >/dev/null 2>&1; then
    echo "BLOCKED: Required tool '${tool}' missing" >&2
    exit 21
  fi
done
echo "PASS: gcc, python3, curl, openssl present"

# Helper to find Wrangler safely without triggering npx install prompts
find_wrangler() {
  if command -v wrangler >/dev/null 2>&1; then
    echo "wrangler"
    return 0
  fi
  if command -v npx >/dev/null 2>&1 && npx --no-install wrangler --version >/dev/null 2>&1; then
    echo "npx --no-install wrangler"
    return 0
  fi
  return 1
}

if [[ "${DRY_RUN}" -eq 1 ]]; then
  echo "[Dry-Run] Validating URL syntax without DNS/file writes/deploy..."
  if [[ -z "${BACKEND_OP_URL}" ]]; then
    echo "DRY_RUN_STATUS: NEEDS_BACKEND_ORIGIN (supply --backend-op-url or FVCALC_BACKEND_OP_URL)"
  else
    "${ROOT_DIR}/scripts/validate_backend_url.py" --mode "${MODE}" --url "${BACKEND_OP_URL}" || true
  fi
  if WCMD="$(find_wrangler)"; then
    echo "DRY_RUN_WRANGLER: PRESENT ($(${WCMD} --version 2>&1 | head -n1))"
  else
    echo "DRY_RUN_WRANGLER: WRANGLER_NOT_INSTALLED"
  fi
  echo "DRY_RUN_STEPS_PLANNED: 1..25 (Mode=${MODE}, PagesDir=${PAGES_DIR}, Project=${PROJECT_NAME:-UNSET})"
  echo "DRY_RUN_ONLY: PASS (dry-run never constitutes live deployment success)"
  exit 0
fi

# Step 3..18: Build, generate HTML/_headers, verify allowlist/50-keys/Zero-JS/CSP/reachability, and atomically update PAGES_DIR
if [[ -z "${BACKEND_OP_URL}" ]]; then
  echo "NEEDS_BACKEND_ORIGIN: --backend-op-url or FVCALC_BACKEND_OP_URL is required" >&2
  exit 10
fi

echo "[Step 3-18/25] Executing build-cloudflare-pages.sh (mode=${MODE})..."
EXTRA_BUILD_FLAGS=()
if [[ "${SKIP_LIVE_CHECK}" -eq 1 ]]; then
  EXTRA_BUILD_FLAGS+=(--skip-live-check)
elif [[ "${MODE}" == "staging" ]]; then
  EXTRA_BUILD_FLAGS+=(--check-reachable)
fi

"${ROOT_DIR}/scripts/build-cloudflare-pages.sh" \
  --mode "${MODE}" \
  --out-dir "${PAGES_DIR}" \
  --state-file "${STATE_FILE}" \
  "${EXTRA_BUILD_FLAGS[@]}" \
  "${BACKEND_OP_URL}"

URL_META="$("${ROOT_DIR}/scripts/validate_backend_url.py" --mode "${MODE}" --url "${BACKEND_OP_URL}")"
NORM_ORIGIN="$(echo "${URL_META}" | awk -F= '/^NORMALIZED_ORIGIN=/{print $2}')"
NORM_OP_URL="$(echo "${URL_META}" | awk -F= '/^NORMALIZED_OP_URL=/{print $2}')"

echo "[Step 18/25] Running fail-closed preflight verification..."
PREFLIGHT_FLAGS=()
if [[ "${MODE}" == "staging" ]]; then
  PREFLIGHT_FLAGS+=(--allow-local)
fi
FVCALC_BACKEND_OP_URL="${NORM_OP_URL}" bash "${ROOT_DIR}/scripts/cloudflare-pages-preflight.sh" \
  --mode "${MODE}" \
  --pages-dir "${PAGES_DIR}" \
  --state-file "${STATE_FILE}" \
  "${PREFLIGHT_FLAGS[@]}"

if [[ "${BUILD_ONLY}" -eq 1 ]]; then
  if [[ "${MODE}" == "staging" ]]; then
    echo "FINAL_STATUS: STAGING_ONLY (build & artifact checks passed in ${PAGES_DIR}; not deployed)"
  else
    echo "FINAL_STATUS: PASS_BUILD_ONLY (production artifacts ready in ${PAGES_DIR}; upload skipped per --build-only)"
  fi
  exit 0
fi

# Step 19: Wrangler presence
echo "[Step 19/25] Checking Wrangler CLI..."
if ! WRANGLER_CMD="$(find_wrangler)"; then
  echo "BLOCKED: WRANGLER_NOT_INSTALLED (install wrangler locally or in CI before --deploy)" >&2
  exit 30
fi
echo "WRANGLER_VERSION: $(${WRANGLER_CMD} --version 2>&1 | head -n1)"

# Step 20: Cloudflare authentication (NEVER print secrets/tokens!)
echo "[Step 20/25] Checking Cloudflare authentication..."
WHOAMI_TMP="$(mktemp)"
set +e
${WRANGLER_CMD} whoami > "${WHOAMI_TMP}" 2>&1
WHOAMI_RC=$?
set -e
if [[ "${WHOAMI_RC}" -ne 0 ]] || grep -qiE 'not logged in|CLOUDFLARE_API_TOKEN|missing' "${WHOAMI_TMP}"; then
  rm -f "${WHOAMI_TMP}"
  echo "BLOCKED: CLOUDFLARE_AUTH_REQUIRED (run 'wrangler login' or provide CLOUDFLARE_API_TOKEN securely)" >&2
  exit 31
fi
echo "CLOUDFLARE_AUTH: AUTHENTICATED (details redacted)"
rm -f "${WHOAMI_TMP}"

# Step 21: Check Pages project existence (never assume a missing project exists)
if [[ "${DO_DEPLOY}" -eq 1 ]]; then
  echo "[Step 21/25] Verifying Cloudflare Pages project '${PROJECT_NAME}' exists..."
  PROJ_LIST="$(mktemp)"
  set +e
  ${WRANGLER_CMD} pages project list > "${PROJ_LIST}" 2>&1
  PROJ_RC=$?
  set -e
  if [[ "${PROJ_RC}" -ne 0 ]] || ! grep -qw "${PROJECT_NAME}" "${PROJ_LIST}"; then
    rm -f "${PROJ_LIST}"
    echo "BLOCKED: CLOUDFLARE_PROJECT_NOT_FOUND ('${PROJECT_NAME}' not found via wrangler pages project list)" >&2
    exit 32
  fi
  rm -f "${PROJ_LIST}"

  # Step 22: Direct Upload (no staging files ever reach here)
  echo "[Step 22/25] Uploading verified production artifacts to Cloudflare Pages '${PROJECT_NAME}'..."
  DEPLOY_OUT="$(mktemp)"
  set +e
  ${WRANGLER_CMD} pages deploy "${PAGES_DIR}" --project-name "${PROJECT_NAME}" > "${DEPLOY_OUT}" 2>&1
  DEPLOY_RC=$?
  set -e
  if [[ "${DEPLOY_RC}" -ne 0 ]]; then
    echo "FAIL: WRANGLER_DEPLOY_FAILED (exit=${DEPLOY_RC}; previous Pages deployment remains untouched)" >&2
    tail -n 20 "${DEPLOY_OUT}" >&2 || true
    rm -f "${DEPLOY_OUT}"
    exit 33
  fi

  # Step 23: Extract public Pages URL
  echo "[Step 23/25] Extracting deployed public URL..."
  DETECTED_URL="$(grep -Eo 'https://[A-Za-z0-9.-]+\.pages\.dev' "${DEPLOY_OUT}" | tail -n1 || true)"
  rm -f "${DEPLOY_OUT}"
  if [[ -z "${PUBLIC_PAGES_URL}" && -n "${DETECTED_URL}" ]]; then
    PUBLIC_PAGES_URL="${DETECTED_URL}"
  fi
  echo "PUBLIC_PAGES_URL=${PUBLIC_PAGES_URL:-UNKNOWN}"
fi

# Step 24-25: Public HTTPS & E2E verification
if [[ "${CHECK_LIVE}" -eq 1 ]]; then
  echo "[Step 24-25/25] Verifying live Public HTTPS & Form E2E..."
  if [[ -z "${PUBLIC_PAGES_URL}" ]]; then
    echo "PUBLIC_HTTPS_UNVERIFIED: --pages-url not provided or detected" >&2
    exit 34
  fi
  "${ROOT_DIR}/scripts/cloudflare-diagnose.sh" \
    --api-url "${NORM_ORIGIN}" \
    --pages-url "${PUBLIC_PAGES_URL}" \
    --pages-dir "${PAGES_DIR}" \
    --state-file "${STATE_FILE}"
fi

echo "PUBLIC_E2E_PASS: Cloudflare Pages deployed and verified end-to-end"
