#!/usr/bin/env bash
set -euo pipefail

ROOT_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")/.." && pwd)"
MISSING_REQ=()

echo "=== Formal Verification Calculator — Environment Check (setup.sh) ==="
echo "UTC=$(date -u +%Y-%m-%dT%H:%M:%SZ)"
echo "WORKSPACE=${ROOT_DIR}"

OS_NAME="$(uname -s || true)"
ARCH_NAME="$(uname -m || true)"
echo "OS=${OS_NAME}"
echo "ARCH=${ARCH_NAME}"

if [[ "${OS_NAME}" != "Linux" ]]; then
  echo "UNSUPPORTED_OS: This project officially targets Linux x86-64 (got OS=${OS_NAME})." >&2
  exit 10
fi

if [[ "${ARCH_NAME}" != "x86_64" ]]; then
  echo "UNSUPPORTED_ARCH: x86-64 GNU Assembly modules (sha256_x86_64.S, bignum_x86_64.S) require x86_64 (got ARCH=${ARCH_NAME})." >&2
  exit 11
fi

check_tool() {
  local name="$1"
  local label="$2"
  local required="$3"
  local found=""
  if command -v "${name}" >/dev/null 2>&1; then
    found="$(command -v "${name}")"
    local ver=""
    case "${name}" in
      gcc|as|ld|make|git|python3|curl)
        ver="$("${name}" --version 2>/dev/null | head -n 1 || true)" ;;
      *)
        ver="present" ;;
    esac
    echo "[OK]       ${label} (${name}): ${found} | ${ver}"
  else
    if [[ "${required}" == "1" ]]; then
      echo "[MISSING]  ${label} (${name}): NOT INSTALLED (REQUIRED)"
      MISSING_REQ+=("${name}")
    else
      echo "[OPTIONAL] ${label} (${name}): not installed"
    fi
  fi
}

check_tool gcc     "C11 Compiler"              1
check_tool as      "GNU Assembler"             1
check_tool ld      "GNU Linker"                1
check_tool make    "GNU Make"                  1
check_tool git     "Git SCM"                   1
check_tool python3 "Lifecycle/Audit/Test Helper" 1

echo "--- Optional / External Verification Tools ---"
check_tool curl    "HTTP Probe Client" 0
check_tool z3      "Z3 SMT Solver"     0
check_tool cvc5    "cvc5 SMT Solver"   0
check_tool tlc     "TLA+ Checker"      0

echo "--- Dependency Separation Notice ---"
echo "  * C11/ASM calculation core (./fvcalc --selftest & HTTP server): requires gcc/as/ld/make only (NO Python runtime dependency)."
echo "  * Lifecycle/audit/test scripts (start.sh, status.sh, security-audit.sh, tests/): require python3."

echo "--- System Resources ---"
if [[ -r /proc/meminfo ]]; then
  grep -E '^(MemTotal|MemAvailable):' /proc/meminfo || true
fi
df -h "${ROOT_DIR}" | tail -n 2 || true

if [[ -w "${ROOT_DIR}" ]]; then
  echo "WORKSPACE_WRITABLE=YES"
else
  echo "WORKSPACE_WRITABLE=NO (check directory ownership/permissions)" >&2
  exit 12
fi

if [[ -x "${ROOT_DIR}/fvcalc" ]]; then
  echo "BINARY_STATUS=BUILT (${ROOT_DIR}/fvcalc)"
else
  echo "BINARY_STATUS=NOT_BUILT (run 'make' or './scripts/build.sh')"
fi

if [[ "${#MISSING_REQ[@]}" -gt 0 ]]; then
  echo "" >&2
  echo "SETUP_FAILED: Missing required tools: ${MISSING_REQ[*]}" >&2
  echo "On Ubuntu / Debian / Chromebook Linux (Crostini), install them manually with:" >&2
  echo "  sudo apt update && sudo apt install -y git build-essential python3" >&2
  exit 13
fi

echo ""
echo "SETUP_STATUS=PASS (Linux x86-64 build + lifecycle/audit environment ready)"
