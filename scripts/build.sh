#!/usr/bin/env bash
set -euo pipefail

ROOT_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")/.." && pwd)"
PROFILE="hardened"
OUT_BIN="${ROOT_DIR}/fvcalc"

usage() {
  cat <<'EOF'
Usage:
  scripts/build.sh [options]

Options:
  --hardened    Security-hardened PIE/RELRO/FORTIFY build (default)
  --standard    Standard -O2 C11 + x86-64 ASM build
  --san         ASan + UBSan diagnostic build (outputs /tmp/fvcalc_san unless --out given)
  --out PATH    Output executable path (default: ./fvcalc)
EOF
}

while [[ $# -gt 0 ]]; do
  case "$1" in
    --hardened) PROFILE="hardened"; shift ;;
    --standard) PROFILE="standard"; shift ;;
    --san)      PROFILE="san"; OUT_BIN="/tmp/fvcalc_san"; shift ;;
    --out)      [[ $# -ge 2 ]] || { echo "ERROR: --out requires value" >&2; exit 2; }; OUT_BIN="$2"; shift 2 ;;
    -h|--help)  usage; exit 0 ;;
    *)          echo "ERROR: Unknown option: $1" >&2; exit 2 ;;
  esac
done

C_SRCS=(
  main.c http.c session.c calc.c codegen.c bignum.c consts.c units.c keys.c
)
ASM_SRCS=(
  sha256_x86_64.S bignum_x86_64.S
)

if ! command -v gcc >/dev/null 2>&1; then
  echo "BUILD_FAILED: gcc not found. Install build-essential first." >&2
  exit 10
fi

cd "${ROOT_DIR}"

echo "=== Formal Verification Calculator — Build (${PROFILE}) ==="
echo "UTC=$(date -u +%Y-%m-%dT%H:%M:%SZ)"
echo "OUT=${OUT_BIN}"

COMMON_FLAGS=(-std=c11 -D_POSIX_C_SOURCE=200809L -Wall -Wextra -Werror -pedantic -ffp-contract=off)
case "${PROFILE}" in
  hardened)
    EXTRA_FLAGS=(-O2 -fstack-protector-strong -D_FORTIFY_SOURCE=3 -fPIE -pie -Wl,-z,relro,-z,now) ;;
  standard)
    EXTRA_FLAGS=(-O2) ;;
  san)
    EXTRA_FLAGS=(-O1 -g -fno-omit-frame-pointer -fsanitize=address,undefined -fno-sanitize-recover=all) ;;
esac

gcc "${COMMON_FLAGS[@]}" "${EXTRA_FLAGS[@]}" "${C_SRCS[@]}" "${ASM_SRCS[@]}" -lm -o "${OUT_BIN}"
chmod 0755 "${OUT_BIN}"

BIN_SHA="$(sha256sum "${OUT_BIN}" | awk '{print $1}')"
BIN_SIZE="$(wc -c < "${OUT_BIN}")"
echo "BUILD_STATUS=PASS"
echo "BINARY=${OUT_BIN} (bytes=${BIN_SIZE}, sha256=${BIN_SHA})"
