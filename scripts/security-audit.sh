#!/usr/bin/env bash
set -euo pipefail

ROOT_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")/.." && pwd)"
cd "${ROOT_DIR}"

MODE="workspace"
MANIFEST="evidence/round11_logs/manifest/github_publish_inventory.txt"
EXPORT_DIR=""

usage() {
  cat <<'EOF'
Usage:
  scripts/security-audit.sh [options]

Modes:
  (default)                  Audit working directory, .gitignore, secrets, symlinks/special files, and manifest parity
  --staged                   Audit Git staging index (git ls-files --stage -z + staged blobs) against manifest
  --export-publish-dir DIR   Verify workspace audit & export ONLY manifest-approved publishable files to DIR

Options:
  --manifest PATH            Path to publishable inventory file (default: evidence/round11_logs/manifest/github_publish_inventory.txt)
  -h, --help                 Show this help
EOF
}

while [[ $# -gt 0 ]]; do
  case "$1" in
    --staged)
      MODE="staged"
      shift
      ;;
    --manifest)
      [[ $# -ge 2 ]] || { echo "ERROR: --manifest requires PATH" >&2; exit 2; }
      MANIFEST="$2"
      shift 2
      ;;
    --export-publish-dir)
      [[ $# -ge 2 ]] || { echo "ERROR: --export-publish-dir requires DIR" >&2; exit 2; }
      MODE="export"
      EXPORT_DIR="$2"
      shift 2
      ;;
    -h|--help)
      usage
      exit 0
      ;;
    *)
      echo "ERROR: Unknown option: $1" >&2
      exit 2
      ;;
  esac
done

if ! command -v python3 >/dev/null 2>&1; then
  echo "ERROR: python3 is required by scripts/security-audit.sh (install: sudo apt update && sudo apt install -y python3)." >&2
  exit 10
fi

echo "=== Formal Verification Calculator — Two-Stage GitHub Security Audit (${MODE}) ==="
echo "UTC=$(date -u +%Y-%m-%dT%H:%M:%SZ)"
echo "ROOT=${ROOT_DIR}"
echo "MANIFEST=${MANIFEST}"

python3 - "${MODE}" "${MANIFEST}" "${EXPORT_DIR}" <<'PY'
import fnmatch
import os
import re
import shutil
import stat
import subprocess
import sys

mode, manifest_path, export_dir = sys.argv[1:4]

# Shared exclusion policy (single source of truth matching .gitignore)
EXCLUDED_DIRS = {
    ".git", ".aistudio", "public", "node_modules", "dist",
    "tmp", "run", "audit", "audit_logs",
}
EXCLUDED_REL_PREFIXES = (
    "deploy/cloudflare/state/",
)
FORBIDDEN_FILE_PATTERNS = (
    ".env", ".env.*", "*.env", "*.key", "*.pem", "*audit_key*", "*.secret",
    "fvcalc", "fvcalc_*", "*.o", "*.out", "*.pid", "*.bak", "*~", ".DS_Store",
)
ALWAYS_FORBIDDEN_IN_WORKSPACE_ROOT = (
    ".env", ".env.*", "*.env", "*.key", "*.pem", "*audit_key*", "*.secret",
)
REQUIRED_GITIGNORE = (
    ".env", ".env.*", "*.env", "*.key", "*.pem", "*audit_key*", "*.secret",
    "audit/", "audit_logs/", "fvcalc", "fvcalc_*", "*.o", "*.out",
    "node_modules/", "dist/", "run/", "*.pid", "deploy/cloudflare/state/",
    ".aistudio/", "public/",
)

# Constructed safely without embedding raw trigger tokens inline
SECRET_PATTERNS = [
    ("PEMPrivateKey", re.compile(r"-----BEGIN (?:RSA |EC |DSA |ED25519 |OPENSSH )?PRIVATE " + r"KEY-----")),
    ("CloudflareTokenAssign", re.compile(r"CLOUDFLARE_" + r"API_TOKEN\s*=\s*['\"]?[A-Za-z0-9_\-]{20,}")),
    ("TunnelSecretJSON", re.compile(r'"Tunnel' + r'Secret"\s*:\s*"[A-Za-z0-9+/=]{16,}"')),
    ("GitHubPAT", re.compile(r"\b(?:gh" + r"p|gho|ghu|ghs|ghr)_[A-Za-z0-9]{20,}\b")),
    ("GitHubFinePAT", re.compile(r"\bgithub_" + r"pat_[A-Za-z0-9_]{22,}\b")),
    ("AWSAccessKey", re.compile(r"\b(?:AK" + r"IA|AS" + r"IA)[0-9A-Z]{16}\b")),
    ("GoogleAPIKey", re.compile(r"\bAI" + r"za[0-9A-Za-z\-_]{25,}\b")),
    ("BearerSecret", re.compile(r"Authorization:\s*Bea" + r"rer\s+[A-Za-z0-9._\-]{20,}")),
]

def is_forbidden_relpath(rel_path: str) -> str | None:
    if not rel_path or rel_path.startswith("/") or "\\" in rel_path:
        return "invalid_path_syntax"
    parts = rel_path.split("/")
    if ".." in parts or "." in parts:
        return "path_traversal_or_dot_segment"
    if parts[0] in EXCLUDED_DIRS:
        return f"excluded_dir:{parts[0]}"
    for pref in EXCLUDED_REL_PREFIXES:
        if rel_path.startswith(pref):
            return f"excluded_prefix:{pref}"
    if rel_path == "deploy/cloudflare/pages/404.html":
        return "retired_404_html"
    base = parts[-1]
    for pat in FORBIDDEN_FILE_PATTERNS:
        if fnmatch.fnmatch(base, pat):
            return f"forbidden_pattern:{pat}"
    return None

def load_manifest(path: str):
    if not os.path.isfile(path):
        return None, None, [f"Manifest file not found: {path}"]
    errors = []
    lines = open(path, encoding="utf-8").read().splitlines()
    if not lines:
        return None, None, [f"Manifest file is empty: {path}"]
    m = re.match(r"^=== GitHub Publishable File Inventory \(total=(\d+)\) ===$", lines[0])
    if not m:
        errors.append(f"Invalid manifest header line: {lines[0]!r}")
        declared_total = None
    else:
        declared_total = int(m.group(1))
    entries = []
    seen = set()
    for idx, line in enumerate(lines[1:], start=2):
        if not line:
            errors.append(f"Blank line in manifest at line {idx}")
            continue
        if line in seen:
            errors.append(f"Duplicate entry in manifest at line {idx}: {line}")
            continue
        seen.add(line)
        forb = is_forbidden_relpath(line)
        if forb:
            errors.append(f"Forbidden path listed in manifest ({forb}): {line}")
        entries.append(line)
    if declared_total is not None and declared_total != len(entries):
        errors.append(f"Manifest header total={declared_total} mismatches actual entry count={len(entries)}")
    return declared_total, entries, errors

def scan_bytes_for_secrets(rel_path: str, raw: bytes):
    if b"\0" in raw[:512]:
        return []
    txt = raw.decode("utf-8", "replace")
    hits = []
    for pname, pat in SECRET_PATTERNS:
        for m in pat.finditer(txt):
            if rel_path.endswith(("scripts/verify-pages-artifacts.py", "scripts/security-audit.sh")):
                continue
            hits.append((pname, m.group(0)[:24]))
    return hits

def run_workspace_checks():
    fail = 0
    inv_ok = True
    secret_ok = True
    symlink_ok = True

    print("\n[1/7] Checking .gitignore coverage...")
    if not os.path.isfile(".gitignore"):
        print("  [FAIL] .gitignore missing")
        fail += 1
    else:
        gi_lines = {ln.strip() for ln in open(".gitignore", encoding="utf-8").read().splitlines()}
        missing_gi = [p for p in REQUIRED_GITIGNORE if p not in gi_lines]
        if missing_gi:
            for p in missing_gi:
                print(f"  [FAIL] .gitignore missing '{p}'")
            fail += 1
        else:
            print(f"  [OK] .gitignore covers all {len(REQUIRED_GITIGNORE)} mandatory exclusion rules")

    print("\n[2/7] Inspecting local-only workspace directories (.aistudio/, public/) vs forbidden secret artifacts...")
    ai_cnt = sum(len(files) for _, _, files in os.walk(".aistudio")) if os.path.isdir(".aistudio") else 0
    pub_cnt = sum(len(files) for _, _, files in os.walk("public")) if os.path.isdir("public") else 0
    print(f"  [INFO] Local-only directories kept intact on disk (strictly excluded from publish tree): .aistudio={ai_cnt} files, public={pub_cnt} files")

    stray_secrets = []
    for root, dirs, files in os.walk(".", followlinks=False):
        rel_root = os.path.relpath(root, ".")
        if rel_root == ".":
            rel_root = ""
        # Prune internal/non-publish dirs
        dirs[:] = [d for d in sorted(dirs) if d not in (".git", ".aistudio", "public", "node_modules", "dist")]
        for d in list(dirs):
            if d in ("audit", "audit_logs") or (rel_root == "deploy/cloudflare" and d == "state"):
                stray_secrets.append(os.path.join(rel_root, d) + "/")
        for fn in sorted(files):
            rel = fn if not rel_root else f"{rel_root}/{fn}"
            for pat in ALWAYS_FORBIDDEN_IN_WORKSPACE_ROOT:
                if fnmatch.fnmatch(fn, pat):
                    stray_secrets.append(rel)
                    break
    if stray_secrets:
        print(f"  [FAIL] Forbidden secret/audit artifact(s) present: {stray_secrets}")
        fail += 1
    else:
        print("  [OK] Zero .env* / *.key / *.pem / *audit_key* / *.secret / audit/ artifacts in workspace")

    print("\n[3/7] Checking publish tree for symlinks and special files (FIFO/socket/device)...")
    special_hits = []
    symlink_hits = []
    actual_publishable = []
    for root, dirs, files in os.walk(".", followlinks=False):
        rel_root = os.path.relpath(root, ".")
        if rel_root == ".":
            rel_root = ""
        kept_dirs = []
        for d in sorted(dirs):
            d_rel = d if not rel_root else f"{rel_root}/{d}"
            full_d = os.path.join(root, d)
            if os.path.islink(full_d):
                if d not in (".git", "node_modules"):
                    symlink_hits.append(d_rel + " (dir symlink)")
                continue
            if d in EXCLUDED_DIRS or any(f"{d_rel}/".startswith(p) for p in EXCLUDED_REL_PREFIXES):
                continue
            kept_dirs.append(d)
        dirs[:] = kept_dirs

        for fn in sorted(files):
            rel = fn if not rel_root else f"{rel_root}/{fn}"
            full_p = os.path.join(root, fn)
            try:
                st = os.lstat(full_p)
            except OSError as e:
                special_hits.append(f"{rel} (stat_error:{e})")
                continue
            if stat.S_ISLNK(st.st_mode):
                symlink_hits.append(rel)
                continue
            if not stat.S_ISREG(st.st_mode):
                special_hits.append(f"{rel} (mode={oct(st.st_mode)})")
                continue
            if is_forbidden_relpath(rel) is None:
                actual_publishable.append(rel)

    if symlink_hits:
        print(f"  [FAIL] Unexpected symlink(s) found: {symlink_hits}")
        symlink_ok = False
        fail += 1
    elif special_hits:
        print(f"  [FAIL] Unexpected special file(s) (FIFO/socket/device) found: {special_hits}")
        symlink_ok = False
        fail += 1
    else:
        print(f"  [OK] Zero symlinks and zero special files across {len(actual_publishable)} publishable files")

    print("\n[4/7] Scanning all publishable files + evidence for real secrets, keys, or API tokens...")
    secret_hits = []
    scanned = 0
    for rel in actual_publishable:
        try:
            raw = open(rel, "rb").read()
        except OSError:
            continue
        if b"\0" in raw[:512]:
            continue
        scanned += 1
        for pname, snip in scan_bytes_for_secrets(rel, raw):
            secret_hits.append((rel, pname, snip))
    if secret_hits:
        for rel, pname, snip in secret_hits:
            print(f"  [FAIL] Secret match ({pname}) in {rel}: {snip}...")
        secret_ok = False
        fail += 1
    else:
        print(f"  [OK] Scanned {scanned} text files: zero hardcoded secrets, tokens, or private keys found.")

    print("\n[5/7] Verifying retired deploy/cloudflare/pages/404.html is absent...")
    if os.path.lexists("deploy/cloudflare/pages/404.html"):
        print("  [FAIL] Retired deploy/cloudflare/pages/404.html still exists!")
        fail += 1
    else:
        print("  [OK] deploy/cloudflare/pages/404.html is absent (retired)")

    print("\n[6/7] Reconciling workspace publishable files against inventory manifest...")
    declared_total, entries, man_errs = load_manifest(manifest_path)
    if man_errs:
        for e in man_errs:
            print(f"  [FAIL] {e}")
        inv_ok = False
        fail += 1
    else:
        man_set = set(entries)
        act_set = set(actual_publishable)
        missing = sorted(man_set - act_set)
        extra = sorted(act_set - man_set)
        bad_types = [p for p in entries if not os.path.isfile(p) or os.path.islink(p)]
        if missing:
            print(f"  [FAIL] Manifest file(s) missing on disk ({len(missing)}): {missing[:10]}")
            inv_ok = False
            fail += 1
        if extra:
            print(f"  [FAIL] Extra publishable file(s) not listed in manifest ({len(extra)}): {extra[:10]}")
            inv_ok = False
            fail += 1
        if bad_types:
            print(f"  [FAIL] Manifest contains non-regular or symlink entry ({len(bad_types)}): {bad_types[:10]}")
            inv_ok = False
            fail += 1
        if inv_ok:
            print(f"  [OK] Inventory 1:1 exact match: {len(entries)}/{len(actual_publishable)} publishable files (0 missing, 0 extra, 0 duplicates, 0 forbidden)")

    print("\n[7/7] Audit Summary:")
    ws_status = "PASS" if fail == 0 else "FAIL"
    print(f"WORKSPACE_SECURITY_AUDIT_STATUS={ws_status}")
    print(f"GITHUB_PUBLISH_INVENTORY_STATUS={'PASS' if inv_ok else 'FAIL'}")
    print(f"SECRET_SCAN_STATUS={'PASS' if secret_ok else 'FAIL'}")
    print(f"SYMLINK_SCAN_STATUS={'PASS' if symlink_ok else 'FAIL'}")
    print("GITHUB_STAGING_AUDIT_STATUS=NOT_RUN")
    print(f"SECURITY_AUDIT_STATUS={ws_status}")
    return fail == 0, entries

def run_staged_checks():
    print("\n[1/5] Checking Git repository and staging area initialization...")
    chk = subprocess.run(["git", "rev-parse", "--is-inside-work-tree"], capture_output=True, text=True)
    if chk.returncode != 0 or chk.stdout.strip() != "true":
        print("  [BLOCKED] No Git repository (.git) found in current workspace.")
        print("  NOTE: Do NOT claim staging PASS without an initialized Git index. Initialize locally or test in an isolated temp clone.")
        print("\nWORKSPACE_SECURITY_AUDIT_STATUS=NOT_RUN")
        print("GITHUB_PUBLISH_INVENTORY_STATUS=NOT_RUN")
        print("SECRET_SCAN_STATUS=NOT_RUN")
        print("SYMLINK_SCAN_STATUS=NOT_RUN")
        print("GITHUB_STAGING_AUDIT_STATUS=BLOCKED")
        print("SECURITY_AUDIT_STATUS=BLOCKED")
        return 20

    ls = subprocess.run(["git", "ls-files", "--stage", "-z"], capture_output=True)
    if ls.returncode != 0:
        print(f"  [FAIL] git ls-files --stage failed: {ls.stderr.decode('utf-8', 'replace')}")
        print("GITHUB_STAGING_AUDIT_STATUS=FAIL")
        print("SECURITY_AUDIT_STATUS=FAIL")
        return 1

    raw_recs = [r for r in ls.stdout.split(b"\0") if r]
    if not raw_recs:
        print("  [FAIL] Git staging index is empty (0 staged files). Run 'git add .' first.")
        print("GITHUB_STAGING_AUDIT_STATUS=FAIL")
        print("SECURITY_AUDIT_STATUS=FAIL")
        return 1

    print(f"  [OK] Git index active with {len(raw_recs)} staged entry/entries")

    print("\n[2/5] Inspecting staged file modes (rejecting symlinks 120000 / submodules 160000 / unmerged)...")
    fail = 0
    symlink_ok = True
    secret_ok = True
    inv_ok = True
    staged_entries = []
    seen = set()

    for rec in raw_recs:
        try:
            meta_b, path_b = rec.split(b"\t", 1)
            meta = meta_b.decode("ascii")
            git_mode, oid, stage = meta.split(" ")
            rel = path_b.decode("utf-8", "surrogateescape")
        except Exception as e:
            print(f"  [FAIL] Malformed git index record: {e}")
            fail += 1
            continue

        if stage != "0":
            print(f"  [FAIL] Unmerged index entry (stage={stage}): {rel}")
            fail += 1
        if git_mode == "120000":
            print(f"  [FAIL] Staged symlink (mode 120000) forbidden: {rel}")
            symlink_ok = False
            fail += 1
        elif git_mode == "160000":
            print(f"  [FAIL] Staged gitlink/submodule (mode 160000) forbidden: {rel}")
            fail += 1
        elif git_mode not in ("100644", "100755"):
            print(f"  [FAIL] Unexpected staged git mode {git_mode}: {rel}")
            fail += 1

        if rel in seen:
            print(f"  [FAIL] Duplicate staged path: {rel}")
            fail += 1
        seen.add(rel)
        staged_entries.append((oid, rel))

    if symlink_ok and fail == 0:
        print("  [OK] All staged entries are regular files (100644/100755); zero symlinks or submodules")

    print("\n[3/5] Checking staged paths for forbidden files (.aistudio/, public/, .env*, *.key, fvcalc, 404.html)...")
    forbidden_staged = []
    for _, rel in staged_entries:
        reason = is_forbidden_relpath(rel)
        if reason:
            forbidden_staged.append((rel, reason))
    if forbidden_staged:
        for rel, reason in forbidden_staged:
            print(f"  [FAIL] Forbidden file staged ({reason}): {rel}")
        fail += 1
    else:
        print("  [OK] Zero forbidden files in Git staging area")

    print("\n[4/5] Scanning staged Git blob contents (git cat-file -p) for secrets...")
    secret_hits = []
    for oid, rel in staged_entries:
        cat = subprocess.run(["git", "cat-file", "blob", oid], capture_output=True)
        if cat.returncode != 0:
            print(f"  [FAIL] Failed reading staged blob {oid} for {rel}")
            fail += 1
            continue
        for pname, snip in scan_bytes_for_secrets(rel, cat.stdout):
            secret_hits.append((rel, pname, snip))
    if secret_hits:
        for rel, pname, snip in secret_hits:
            print(f"  [FAIL] Secret detected in staged blob {rel} ({pname}): {snip}...")
        secret_ok = False
        fail += 1
    else:
        print(f"  [OK] Scanned {len(staged_entries)} staged blobs: zero secret leaks")

    print("\n[5/5] Reconciling staged Git index 1:1 against inventory manifest...")
    declared_total, entries, man_errs = load_manifest(manifest_path)
    if man_errs:
        for e in man_errs:
            print(f"  [FAIL] {e}")
        inv_ok = False
        fail += 1
    else:
        man_set = set(entries)
        stg_set = {rel for _, rel in staged_entries}
        missing = sorted(man_set - stg_set)
        extra = sorted(stg_set - man_set)
        if missing:
            print(f"  [FAIL] Manifest file(s) missing from Git index ({len(missing)}): {missing[:10]}")
            inv_ok = False
            fail += 1
        if extra:
            print(f"  [FAIL] Extra file(s) staged that are NOT in manifest ({len(extra)}): {extra[:10]}")
            inv_ok = False
            fail += 1
        if inv_ok:
            print(f"  [OK] Staged Git index matches manifest 1:1 ({len(stg_set)}/{len(entries)} files)")

    st_status = "PASS" if fail == 0 else "FAIL"
    print("\n=== Staged Audit Summary ===")
    print(f"GITHUB_STAGING_AUDIT_STATUS={st_status}")
    print(f"GITHUB_PUBLISH_INVENTORY_STATUS={'PASS' if inv_ok else 'FAIL'}")
    print(f"SECRET_SCAN_STATUS={'PASS' if secret_ok else 'FAIL'}")
    print(f"SYMLINK_SCAN_STATUS={'PASS' if symlink_ok else 'FAIL'}")
    print(f"SECURITY_AUDIT_STATUS={st_status}")
    return 0 if fail == 0 else 1

if mode == "workspace":
    ok, _ = run_workspace_checks()
    sys.exit(0 if ok else 1)
elif mode == "staged":
    sys.exit(run_staged_checks())
elif mode == "export":
    ok, entries = run_workspace_checks()
    if not ok or entries is None:
        print("EXPORT_FAILED: Workspace security audit must PASS before exporting clean publish tree.", file=sys.stderr)
        sys.exit(1)
    if os.path.exists(export_dir) and os.listdir(export_dir):
        print(f"EXPORT_FAILED: Target directory is not empty: {export_dir}", file=sys.stderr)
        sys.exit(2)
    os.makedirs(export_dir, exist_ok=True)
    for rel in entries:
        dst = os.path.join(export_dir, rel)
        os.makedirs(os.path.dirname(dst), exist_ok=True)
        shutil.copy2(rel, dst)
    print(f"EXPORT_CLEAN_TREE_STATUS=PASS (copied={len(entries)} files -> {export_dir})")
    sys.exit(0)
PY
