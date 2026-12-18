#!/usr/bin/env bash
set -euo pipefail

ROOT_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")/.." && pwd)"
APPLY=0
REMOVE_SOURCE=0

usage() {
  cat <<'EOF'
Usage:
  scripts/uninstall.sh [--apply] [--remove-source]

Safety Policy:
  - By default (no --apply), runs in DRY-RUN mode showing what will be deleted and preserved.
  - NEVER deletes audit/ logs, *.key, *.pem, or user secrets automatically!
  - --apply         Stops running fvcalc servers and removes built binary (fvcalc), *.o, and run/
  - --remove-source Additionally requires interactive confirmation ('DELETE SOURCE') to remove project files (still preserves audit/ and *.key/*.pem).
EOF
}

while [[ $# -gt 0 ]]; do
  case "$1" in
    --apply)         APPLY=1; shift ;;
    --remove-source) REMOVE_SOURCE=1; shift ;;
    -h|--help)       usage; exit 0 ;;
    *)               echo "ERROR: Unknown option: $1" >&2; exit 2 ;;
  esac
done

echo "=== Formal Verification Calculator — Safe Uninstall ==="
echo "MODE=$([[ "${APPLY}" -eq 1 ]] && echo APPLY || echo DRY_RUN)"
echo ""
echo "[Preserved User Data (NEVER auto-deleted)]"
echo "  - audit/ / audit_logs/ (SHA-256 / HMAC audit logs)"
echo "  - *.key / *.pem / *audit_key* (cryptographic keys)"
echo ""
echo "[Targets to Remove]"
echo "  - Running fvcalc processes via scripts/stop.sh"
echo "  - ${ROOT_DIR}/fvcalc, /tmp/fvcalc_san, *.o, ${ROOT_DIR}/run/"
if [[ "${REMOVE_SOURCE}" -eq 1 ]]; then
  echo "  - Source tree in ${ROOT_DIR} (excluding audit/ & key files, requires confirmation)"
fi

if [[ "${APPLY}" -ne 1 ]]; then
  echo ""
  echo "DRY_RUN_COMPLETE: No files removed. Re-run with --apply to remove build artifacts."
  exit 0
fi

# Stop any PID files in run/
if [[ -d "${ROOT_DIR}/run" ]]; then
  for pf in "${ROOT_DIR}/run"/fvcalc-*.pid; do
    [[ -e "${pf}" ]] || continue
    "${ROOT_DIR}/scripts/stop.sh" --pid-file "${pf}" || true
  done
fi

rm -f "${ROOT_DIR}/fvcalc" /tmp/fvcalc_san "${ROOT_DIR}"/*.o
rm -rf "${ROOT_DIR}/run"
echo "UNINSTALL_ARTIFACTS_REMOVED=OK (audit logs and keys preserved)"

if [[ "${REMOVE_SOURCE}" -eq 1 ]]; then
  read -r -p "Type 'DELETE SOURCE' to remove project source files in ${ROOT_DIR} (audit/ and *.key/*.pem preserved): " ans
  if [[ "${ans}" != "DELETE SOURCE" ]]; then
    echo "SOURCE_REMOVAL_ABORTED"
    exit 1
  fi
  find "${ROOT_DIR}" -mindepth 1 -maxdepth 1 \
    ! -name 'audit' ! -name 'audit_logs' ! -name '*.key' ! -name '*.pem' ! -name '*audit_key*' \
    -exec rm -rf {} +
  echo "SOURCE_REMOVAL_COMPLETE (audit logs & key files preserved)"
fi
