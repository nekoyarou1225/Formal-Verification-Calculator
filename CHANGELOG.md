# Changelog

All notable engineering milestones and releases are documented in this file.

## Unreleased — Round 11 (Publish Inventory Integrity, Python 3 Alignment & Two-Stage Git Security Audit)
- Aligned `python3` dependency across `scripts/setup.sh` (now required for lifecycle/audit/test scripts), `scripts/start.sh`, `scripts/status.sh`, `README.md`, `docs/USER_GUIDE_JA.md`, `docs/GITHUB_PUBLISHING_GUIDE_JA.md`, `SECURITY.md`, and `CONTRIBUTING.md`, clearly separating C11/ASM core (`python3` not required) from helper scripts (`python3` required) and updating install command to `sudo apt install -y git build-essential python3`.
- Upgraded `scripts/security-audit.sh` with two-stage verification: workspace audit + `--staged` Git index audit (`git ls-files --stage -z`, symlink `120000` / submodule `160000` rejection, staged blob secret scan, and honest `BLOCKED` status if `.git` is uninitialized), special-file detection (FIFO/socket/device), strict 1:1 manifest reconciliation, and `--export-publish-dir` helper for clean Web UI uploads.
- Added Round 11 verification suite `tests/run_round11_tests.sh` (`TEST-01` through `TEST-42`) including negative tests (`python3` missing, secret injection, symlink/FIFO rejection, uninitialized `.git` handling) and isolated clean-clone build/selftest/HTTP lifecycle reproduction without deleting local `.aistudio/` or `public/`.
- Preserved `LICENSE` (`UNDECIDED`) with explicit separation between `SOURCE_PUBLICATION_STATUS`, `LICENSE_PERMISSION_STATUS`, and `THIRD_PARTY_REUSE_STATUS`, kept all 19 frozen core files byte-identical, and documented readiness in `docs/reports_round11/round11_release_security_readiness.md`.

## Unreleased — Round 10 (GitHub Self-Hosting & Documentation Release Prep)
- Added Linux x86-64 lifecycle tooling: `Makefile`, `scripts/setup.sh`, `scripts/build.sh`, `scripts/start.sh`, `scripts/stop.sh`, `scripts/status.sh`, `scripts/uninstall.sh`, `scripts/security-audit.sh`.
- Added automated Round 10 end-to-end verification suite `tests/run_round10_tests.sh` covering `TEST-01` through `TEST-27`.
- Added complete 18-chapter beginner-to-operator Japanese manual `docs/USER_GUIDE_JA.md` and manual GitHub publishing guide `docs/GITHUB_PUBLISHING_GUIDE_JA.md`.
- Added repository governance templates: `LICENSE` (marked undecided awaiting owner choice), `SECURITY.md`, `CONTRIBUTING.md`, updated `README.md`, and `docs/reports_round10/round10_github_release_readiness.md`.
- Hardened `.gitignore` (excluding `.aistudio/`, `public/`, `run/`, `*.pid`, `*.bak`, `*~`, secrets, binaries, and audit directories).
- Maintained Cloudflare Pages `404.html` retirement (removed active `deploy/cloudflare/pages/404.html` and excluded from `verify-pages-artifacts.py`, `_headers`, `build-cloudflare-pages.sh`, and `cloudflare-pages-preflight.sh`) while keeping prior Round 2–9 evidence intact.

## Prior Engineering Rounds (Rounds 1–9)
- **Round 9**: Standalone 10-stage DNS/TCP/TLS/CORS/API diagnostics (`scripts/diagnose-backend-connection.sh`), mode separation, and root `index.html` fix removing `YOUR-BACKEND.example` placeholder in favor of `http://127.0.0.1:8080/op`.
- **Rounds 6–8**: Strict Cloudflare Pages vs local staging isolation (`scripts/build-cloudflare-pages.sh`, `scripts/verify-pages-artifacts.py`, `scripts/build-local-html.sh`, `scripts/verify-local-html.sh`).
- **Rounds 1–5**: C11 + x86-64 GNU Assembly arbitrary-precision BigInt/BigRat core, independent 2-system V&V, 629-pair unit conversion, SMT-LIB2 / TLA+ / C11 / x86-64 ASM generators, `--audit-dir` / `--audit-key` RFC 2104 HMAC-SHA256 fail-closed persistence, multiprocess `.audit.lock`, and HTTP/1.1 DoS/XFF hardening (`--selftest` 2,774 checks).
