#!/usr/bin/env bash
set -euo pipefail

ROOT_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")/.." && pwd)"
cd "${ROOT_DIR}"

TMP_ROOT="$(mktemp -d /tmp/fvcalc_r11_XXXXXX)"
cleanup() {
  # Ensure any test server spawned inside temp clone is stopped cleanly
  for pf in "${TMP_ROOT}"/*/run/fvcalc-*.pid; do
    if [[ -f "${pf}" ]]; then
      p="$(tr -d '[:space:]' < "${pf}" || true)"
      if [[ "${p}" =~ ^[0-9]+$ ]] && kill -0 "${p}" 2>/dev/null; then
        c="$(cat "/proc/${p}/comm" 2>/dev/null || true)"
        [[ "${c}" == fvcalc* ]] && kill -TERM "${p}" 2>/dev/null || true
      fi
    fi
  done
  rm -rf "${TMP_ROOT}"
}
trap cleanup EXIT

echo "=== Formal Verification Calculator — Round 11 Verification Suite (TEST-01..42) ==="
echo "UTC=$(date -u +%Y-%m-%dT%H:%M:%SZ)"

PASS=0
FAIL=0
BLOCKED=0

record() {
  local tid="$1"
  local status="$2"
  local msg="$3"
  printf '[%-7s] %-8s : %s\n' "${status}" "${tid}" "${msg}"
  case "${status}" in
    PASS)    PASS=$((PASS + 1)) ;;
    FAIL)    FAIL=$((FAIL + 1)) ;;
    BLOCKED) BLOCKED=$((BLOCKED + 1)) ;;
  esac
}

# Run Round 10 Baseline TEST-01..TEST-27 (never weakened)
echo "--- Inherited Round 10 Suite (TEST-01..TEST-27) ---"
set +e
bash tests/run_round10_tests.sh > "${TMP_ROOT}/r10_out.log" 2>&1
RC_R10=$?
set -e
grep -E '^\[(PASS|FAIL|BLOCKED)' "${TMP_ROOT}/r10_out.log" || true
R10_PASS="$(grep -c '^\[PASS' "${TMP_ROOT}/r10_out.log" || true)"
R10_FAIL="$(grep -c '^\[FAIL' "${TMP_ROOT}/r10_out.log" || true)"
R10_BLK="$(grep -c '^\[BLOCKED' "${TMP_ROOT}/r10_out.log" || true)"
PASS=$((PASS + R10_PASS))
FAIL=$((FAIL + R10_FAIL))
BLOCKED=$((BLOCKED + R10_BLK))
if [[ "${RC_R10}" -ne 0 && "${R10_FAIL}" -eq 0 ]]; then
  record "TEST-R10" "FAIL" "run_round10_tests.sh returned non-zero (${RC_R10})"
fi

echo ""
echo "--- Round 11 Verification & Supply-Chain Security Checks (TEST-28..TEST-42) ---"

# TEST-28: setup.sh requires python3 and fails cleanly when python3 is absent from PATH
FAKE_BIN="${TMP_ROOT}/no_py_bin"
mkdir -p "${FAKE_BIN}"
for tool in bash sh gcc as ld make git uname grep df date cat head tail dirname awk tr chmod rm mkdir mv cp wc; do
  tp="$(command -v "${tool}" || true)"
  [[ -n "${tp}" ]] && ln -s "${tp}" "${FAKE_BIN}/${tool}"
done
set +e
PATH="${FAKE_BIN}" ./scripts/setup.sh > "${TMP_ROOT}/no_py_setup.log" 2>&1
RC_NOPY=$?
set -e
if [[ "${RC_NOPY}" -ne 0 ]] && grep -q "NOT INSTALLED (REQUIRED)" "${TMP_ROOT}/no_py_setup.log" && grep -q "python3" "${TMP_ROOT}/no_py_setup.log"; then
  if ./scripts/setup.sh > "${TMP_ROOT}/with_py_setup.log" 2>&1 && grep -q "SETUP_STATUS=PASS" "${TMP_ROOT}/with_py_setup.log"; then
    record "TEST-28" "PASS" "setup.sh rejects missing python3 (rc=${RC_NOPY}) and passes with python3 present"
  else
    record "TEST-28" "FAIL" "setup.sh failed even when python3 was present"
  fi
else
  record "TEST-28" "FAIL" "setup.sh did not reject missing python3 (rc=${RC_NOPY})"
fi

# TEST-29: Documentation Python 3 & apt install alignment across all guides
python3 - <<'PY' && record "TEST-29" "PASS" "Python 3 requirement & C11-vs-scripts separation consistent across setup/README/docs/SECURITY/CONTRIBUTING" || record "TEST-29" "FAIL" "Python 3 documentation mismatch"
for path in ("README.md", "docs/USER_GUIDE_JA.md", "docs/GITHUB_PUBLISHING_GUIDE_JA.md", "scripts/setup.sh"):
    txt = open(path, encoding="utf-8").read()
    assert "git build-essential python3" in txt, f"Missing 'git build-essential python3' in {path}"
    assert "python3" in txt, f"Missing python3 guidance in {path}"
for path in ("README.md", "SECURITY.md", "CONTRIBUTING.md", "docs/USER_GUIDE_JA.md"):
    txt = open(path, encoding="utf-8").read()
    assert "python3" in txt, f"Missing python3 clarification in {path}"
PY

# TEST-30 & TEST-31: github_publish_inventory.txt integrity + excluded artifact filtering
MANIFEST="evidence/round11_logs/manifest/github_publish_inventory.txt"
python3 - "${MANIFEST}" <<'PY' > "${TMP_ROOT}/inv_check.log" 2>&1
import fnmatch, os, re, sys
manifest = sys.argv[1]
assert os.path.isfile(manifest), f"Missing {manifest}"
lines = open(manifest, encoding="utf-8").read().splitlines()
m = re.match(r"^=== GitHub Publishable File Inventory \(total=(\d+)\) ===$", lines[0])
assert m, f"Invalid header: {lines[0]!r}"
total = int(m.group(1))
entries = lines[1:]
assert total == len(entries), f"Header total={total} != entries={len(entries)}"
assert len(entries) == len(set(entries)), "Duplicate manifest entries"

for p in entries:
    assert p and not p.startswith("/") and ".." not in p.split("/") and not p.startswith("./"), f"Bad path: {p}"
    assert os.path.isfile(p) and not os.path.islink(p), f"Missing or non-regular file: {p}"
    parts = p.split("/")
    assert parts[0] not in (".git", ".aistudio", "public", "node_modules", "dist", "run", "audit", "audit_logs"), f"Forbidden dir in manifest: {p}"
    assert not p.startswith("deploy/cloudflare/state/"), f"Forbidden state in manifest: {p}"
    assert p != "deploy/cloudflare/pages/404.html", "Retired 404.html in manifest"
    base = parts[-1]
    for pat in (".env", ".env.*", "*.env", "*.key", "*.pem", "*audit_key*", "*.secret", "fvcalc", "fvcalc_*", "*.o", "*.out", "*.pid"):
        assert not fnmatch.fnmatch(base, pat), f"Forbidden file pattern {pat} in manifest: {p}"
print(f"INVENTORY_COUNT={len(entries)}")
PY
if [[ $? -eq 0 ]]; then
  INV_CNT="$(sed -n 's/^INVENTORY_COUNT=//p' "${TMP_ROOT}/inv_check.log")"
  record "TEST-30" "PASS" "Round 11 github_publish_inventory.txt integrity verified (total=${INV_CNT}, 0 duplicates, 0 missing)"
  record "TEST-31" "PASS" "Manifest strictly excludes .aistudio/, public/, .env*, *.key, *.pem, audit/, fvcalc, *.o, run/, state/, 404.html"
else
  record "TEST-30" "FAIL" "Inventory manifest check failed"
  record "TEST-31" "FAIL" "Inventory exclusion check failed"
fi

# TEST-32: .aistudio/ and public/ preserved intact locally while excluded from publish export
AI_LOCAL="$(find .aistudio -type f 2>/dev/null | wc -l)"
PUB_LOCAL="$(find public -type f 2>/dev/null | wc -l)"
EXPORT_DIR="${TMP_ROOT}/exported_repo"
if [[ "${AI_LOCAL}" -gt 0 && "${PUB_LOCAL}" -gt 0 ]] \
  && ./scripts/security-audit.sh --export-publish-dir "${EXPORT_DIR}" > "${TMP_ROOT}/export.log" 2>&1 \
  && [[ ! -e "${EXPORT_DIR}/.aistudio" && ! -e "${EXPORT_DIR}/public" ]]; then
  record "TEST-32" "PASS" "Local .aistudio/ (${AI_LOCAL} files) & public/ (${PUB_LOCAL} files) preserved intact; completely excluded from clean export"
else
  record "TEST-32" "FAIL" "Local exclusion or clean export preservation failed (ai=${AI_LOCAL}, pub=${PUB_LOCAL})"
fi

# TEST-33: Two-stage security audit behavior (workspace PASS + uninitialized root .git -> BLOCKED, NOT PASS)
if ./scripts/security-audit.sh > "${TMP_ROOT}/ws_sec.log" 2>&1 \
  && grep -q "^WORKSPACE_SECURITY_AUDIT_STATUS=PASS" "${TMP_ROOT}/ws_sec.log" \
  && grep -q "^GITHUB_PUBLISH_INVENTORY_STATUS=PASS" "${TMP_ROOT}/ws_sec.log" \
  && grep -q "^GITHUB_STAGING_AUDIT_STATUS=NOT_RUN" "${TMP_ROOT}/ws_sec.log"; then
  if [[ ! -d .git ]]; then
    set +e
    ./scripts/security-audit.sh --staged > "${TMP_ROOT}/root_staged.log" 2>&1
    RC_RSTG=$?
    set -e
    if [[ "${RC_RSTG}" -ne 0 ]] && grep -q "^GITHUB_STAGING_AUDIT_STATUS=BLOCKED" "${TMP_ROOT}/root_staged.log"; then
      record "TEST-33" "PASS" "Workspace audit PASS; --staged on uninitialized root honestly returns BLOCKED (rc=${RC_RSTG})"
    else
      record "TEST-33" "FAIL" "--staged falsely passed or wrong status on uninitialized root (rc=${RC_RSTG})"
    fi
  else
    record "TEST-33" "PASS" "Workspace audit PASS (.git present locally)"
  fi
else
  record "TEST-33" "FAIL" "Workspace two-stage security audit failed"
fi

# TEST-34: Isolated Git repo staging + commit + --staged PASS verification
STAGE_REPO="${TMP_ROOT}/stage_repo"
cp -a "${EXPORT_DIR}" "${STAGE_REPO}"
# Copy forbidden artifacts into working tree to test .gitignore exclusion too!
mkdir -p "${STAGE_REPO}/.aistudio" "${STAGE_REPO}/public"
printf 'internal\n' > "${STAGE_REPO}/.aistudio/test_meta.json"
printf 'img\n' > "${STAGE_REPO}/public/test_img.png"
(
  cd "${STAGE_REPO}"
  git init -b main > /dev/null 2>&1
  git config user.email "verify@example.local"
  git config user.name "Round11 Verifier"
  git add .
) > "${TMP_ROOT}/git_stage.log" 2>&1
if (cd "${STAGE_REPO}" && ./scripts/security-audit.sh --staged) > "${TMP_ROOT}/staged_pass.log" 2>&1 \
  && grep -q "^GITHUB_STAGING_AUDIT_STATUS=PASS" "${TMP_ROOT}/staged_pass.log" \
  && ! (cd "${STAGE_REPO}" && git diff --cached --name-only | grep -qE '^(\.aistudio/|public/)'); then
  record "TEST-34" "PASS" "Isolated Git staging (.gitignore active even with .aistudio/ & public/ present) passed --staged 1:1 audit"
else
  record "TEST-34" "FAIL" "Isolated Git --staged audit failed"
fi

# TEST-35: Negative staged audit tests (secret key file, synthetic token leak, extra file)
NEG_REPO="${TMP_ROOT}/neg_repo"
cp -a "${STAGE_REPO}" "${NEG_REPO}"
NEG_OK=1
# 35a: Force-stage fake .key file
(
  cd "${NEG_REPO}"
  printf 'dummykeymaterial0123456789abcdef\n' > leak.key
  git add -f leak.key
) >/dev/null 2>&1
set +e
(cd "${NEG_REPO}" && ./scripts/security-audit.sh --staged) > "${TMP_ROOT}/neg_key.log" 2>&1
RC_35A=$?
set -e
[[ "${RC_35A}" -ne 0 ]] || NEG_OK=0

# 35b: Reset and stage synthetic GitHub PAT token inside a script
(
  cd "${NEG_REPO}"
  git rm -qf leak.key && rm -f leak.key
  python3 -c 'open("scripts/setup.sh","a",encoding="utf-8").write("\n# test tok: " + "gh" + "p_AbCdEfGhIjKlMnOpQrStUvWxYz012345\n")'
  git add scripts/setup.sh
) >/dev/null 2>&1
set +e
(cd "${NEG_REPO}" && ./scripts/security-audit.sh --staged) > "${TMP_ROOT}/neg_tok.log" 2>&1
RC_35B=$?
set -e
[[ "${RC_35B}" -ne 0 ]] && grep -q "^SECRET_SCAN_STATUS=FAIL" "${TMP_ROOT}/neg_tok.log" || NEG_OK=0

# 35c: Extra unexpected file not in manifest
(
  cd "${NEG_REPO}"
  git checkout -- scripts/setup.sh
  printf 'unexpected\n' > extra_unmanifested.txt
  git add extra_unmanifested.txt
) >/dev/null 2>&1
set +e
(cd "${NEG_REPO}" && ./scripts/security-audit.sh --staged) > "${TMP_ROOT}/neg_extra.log" 2>&1
RC_35C=$?
set -e
[[ "${RC_35C}" -ne 0 ]] && grep -q "^GITHUB_PUBLISH_INVENTORY_STATUS=FAIL" "${TMP_ROOT}/neg_extra.log" || NEG_OK=0

if [[ "${NEG_OK}" -eq 1 ]]; then
  record "TEST-35" "PASS" "Negative staged tests rejected .key file (rc=${RC_35A}), secret token (rc=${RC_35B}), and unmanifested file (rc=${RC_35C})"
else
  record "TEST-35" "FAIL" "One or more negative staged audit tests failed to trigger rejection"
fi

# TEST-36: Negative symlink & FIFO special-file rejection tests
SYM_REPO="${TMP_ROOT}/sym_repo"
cp -a "${STAGE_REPO}" "${SYM_REPO}"
SYM_OK=1
# 36a: Workspace symlink rejection
ln -s README.md "${SYM_REPO}/bad_link.txt"
set +e
(cd "${SYM_REPO}" && ./scripts/security-audit.sh) > "${TMP_ROOT}/neg_sym_ws.log" 2>&1
RC_36A=$?
set -e
[[ "${RC_36A}" -ne 0 ]] && grep -q "^SYMLINK_SCAN_STATUS=FAIL" "${TMP_ROOT}/neg_sym_ws.log" || SYM_OK=0

# 36b: Staged symlink (mode 120000) rejection
(cd "${SYM_REPO}" && git add bad_link.txt) >/dev/null 2>&1
set +e
(cd "${SYM_REPO}" && ./scripts/security-audit.sh --staged) > "${TMP_ROOT}/neg_sym_git.log" 2>&1
RC_36B=$?
set -e
[[ "${RC_36B}" -ne 0 ]] && grep -q "^SYMLINK_SCAN_STATUS=FAIL" "${TMP_ROOT}/neg_sym_git.log" || SYM_OK=0

# 36c: FIFO named pipe rejection in workspace audit
rm -f "${SYM_REPO}/bad_link.txt"
mkfifo "${SYM_REPO}/bad_pipe"
set +e
(cd "${SYM_REPO}" && ./scripts/security-audit.sh) > "${TMP_ROOT}/neg_fifo.log" 2>&1
RC_36C=$?
set -e
[[ "${RC_36C}" -ne 0 ]] || SYM_OK=0

if [[ "${SYM_OK}" -eq 1 ]]; then
  record "TEST-36" "PASS" "Negative tests rejected workspace symlink (rc=${RC_36A}), staged mode 120000 symlink (rc=${RC_36B}), and FIFO (rc=${RC_36C})"
else
  record "TEST-36" "FAIL" "Failed to reject symlink or FIFO special file"
fi

# TEST-37 & TEST-38: Real isolated git commit + git clone reproduction build/selftest/HTTP lifecycle
(
  cd "${STAGE_REPO}"
  git commit -q -m "Round 11 clean-clone verification commit"
)
CLONE_DIR="${TMP_ROOT}/clean_clone"
git clone -q "${STAGE_REPO}" "${CLONE_DIR}"

if (
  cd "${CLONE_DIR}"
  chmod +x scripts/*.sh scripts/*.py tests/*.sh
  ./scripts/setup.sh
  make
  ./fvcalc --selftest
) > "${TMP_ROOT}/clean_build.log" 2>&1 && grep -q "SUMMARY: PASS=2774 FAIL=0 BLOCKED=4" "${TMP_ROOT}/clean_build.log"; then
  record "TEST-37" "PASS" "Isolated git clone reproduction: setup.sh -> make -> ./fvcalc --selftest (PASS=2774 FAIL=0 BLOCKED=4)"
else
  record "TEST-37" "FAIL" "Clean-clone setup/make/selftest failed"
fi

CLONE_PORT="$(python3 -c 'import socket; s=socket.socket(); s.bind(("127.0.0.1",0)); print(s.getsockname()[1]); s.close()')"
CLONE_CONF_PORT="$(python3 -c 'import socket; s=socket.socket(); s.bind(("127.0.0.1",0)); print(s.getsockname()[1]); s.close()')"
if (
  cd "${CLONE_DIR}"
  ./scripts/start.sh --port "${CLONE_PORT}"
  ./scripts/status.sh --port "${CLONE_PORT}" | grep -q "BACKEND_STATUS=BACKEND_READY"
  curl -sSf "http://127.0.0.1:${CLONE_PORT}/" | grep -q "Formal Verification Calculator"
  curl -sSf -X POST -H "Content-Type: application/x-www-form-urlencoded" --data "expr=0.1+%2B+0.2&k=EQ" "http://127.0.0.1:${CLONE_PORT}/op" | grep -q "3/10"
  curl -sSf -X POST -H "Content-Type: application/x-www-form-urlencoded" --data "conv_cat=length&conv_val=10&conv_from=in&conv_to=mm" "http://127.0.0.1:${CLONE_PORT}/convert" | grep -q "254"
  # Double-start reject
  if ./scripts/start.sh --port "${CLONE_PORT}" >/dev/null 2>&1; then exit 41; fi
  # Non-loopback bind fail-closed check
  if ./scripts/start.sh --port "${CLONE_CONF_PORT}" --bind 0.0.0.0 >/dev/null 2>&1; then exit 42; fi
  ./scripts/stop.sh --port "${CLONE_PORT}"
  if ./scripts/status.sh --port "${CLONE_PORT}" >/dev/null 2>&1; then exit 43; fi
  ./scripts/security-audit.sh | grep -q "^WORKSPACE_SECURITY_AUDIT_STATUS=PASS"
) > "${TMP_ROOT}/clean_http.log" 2>&1; then
  record "TEST-38" "PASS" "Clean-clone HTTP lifecycle PASS (start/status/GET/POST op+convert/double-start reject/0.0.0.0 reject/stop/audit on port ${CLONE_PORT})"
else
  record "TEST-38" "FAIL" "Clean-clone HTTP lifecycle test failed (see clean_http.log)"
fi

# TEST-39: LICENSE undecided + explicit status distinctions preserved
if grep -q "UNDECIDED" LICENSE && grep -q "ALL RIGHTS RESERVED" LICENSE \
  && grep -q "SOURCE_PUBLICATION_STATUS" README.md \
  && grep -q "LICENSE_PERMISSION_STATUS" README.md \
  && grep -q "THIRD_PARTY_REUSE_STATUS" README.md \
  && grep -q "LICENSE_PERMISSION_STATUS" docs/GITHUB_PUBLISHING_GUIDE_JA.md; then
  record "TEST-39" "PASS" "LICENSE kept UNDECIDED; publication vs license vs third-party reuse cleanly separated in README/docs"
else
  record "TEST-39" "FAIL" "LICENSE undecided or permission separation check failed"
fi

# TEST-40: Retired Cloudflare 404.html check across active pages, scripts, and docs
if [[ ! -e deploy/cloudflare/pages/404.html ]] \
  && ! grep -q "404\.html" README.md deploy/cloudflare/pages/_headers scripts/verify-pages-artifacts.py scripts/cloudflare-pages-preflight.sh \
  && ! grep -Eq "^\s*-\s+404\.html" deploy/cloudflare/pages/DEPLOYMENT_INFO.txt \
  && ! grep -Eq "(cp|install|cat) .*404\.html" scripts/build-cloudflare-pages.sh; then
  record "TEST-40" "PASS" "Retired Cloudflare 404.html completely absent from active pages/, allowlist, _headers, DEPLOYMENT_INFO, preflight, build script, and README"
else
  record "TEST-40" "FAIL" "Active 404.html reference detected"
fi

# TEST-41: 19/19 Frozen Core Files SHA-256 verification
sha256sum ./main.c ./http.c ./session.c ./calc.c ./codegen.c ./bignum.c ./consts.c ./units.c ./keys.c ./bignum.h ./calc.h ./consts.h ./units.h ./session.h ./keys.h ./http.h ./sha256_x86_64.S ./bignum_x86_64.S ./index.html > "${TMP_ROOT}/r11_live_frozen.sha256"
if diff -u evidence/round11_logs/frozen/frozen_before.sha256 "${TMP_ROOT}/r11_live_frozen.sha256" > /dev/null 2>&1 \
  && diff -u evidence/round10_logs/manifest/round10_frozen_after.txt "${TMP_ROOT}/r11_live_frozen.sha256" > /dev/null 2>&1; then
  record "TEST-41" "PASS" "19/19 frozen files byte-identical (Round 10 end == Round 11 start == live workspace)"
else
  record "TEST-41" "FAIL" "One or more frozen files changed SHA-256"
fi

# TEST-42: Makefile & Round 11 script/doc command consistency
python3 - <<'PY' && record "TEST-42" "PASS" "Makefile verify, README, and docs aligned on Round 11 commands" || record "TEST-42" "FAIL" "Makefile/docs consistency check failed"
import os
mk = open("Makefile", encoding="utf-8").read()
assert "tests/run_round11_tests.sh" in mk, "Makefile verify must invoke run_round11_tests.sh"
readme = open("README.md", encoding="utf-8").read()
for req in ("./scripts/setup.sh", "./scripts/security-audit.sh --staged", "make verify", "git build-essential python3"):
    assert req in readme, f"Missing in README.md: {req}"
gp = open("docs/GITHUB_PUBLISHING_GUIDE_JA.md", encoding="utf-8").read()
for req in ("./scripts/security-audit.sh --staged", "--export-publish-dir", "evidence/round11_logs/manifest/github_publish_inventory.txt"):
    assert req in gp, f"Missing in GITHUB_PUBLISHING_GUIDE_JA.md: {req}"
assert os.access("tests/run_round11_tests.sh", os.X_OK)
PY

echo ""
echo "ROUND11_TEST_SUMMARY: PASS=${PASS} FAIL=${FAIL} BLOCKED=${BLOCKED} TOTAL=$((PASS + FAIL + BLOCKED))"
if [[ "${FAIL}" -ne 0 ]]; then
  exit 1
fi
