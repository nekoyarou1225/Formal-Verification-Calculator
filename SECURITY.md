# Security Policy

## Scope & Architecture Boundaries
Formal Verification Calculator is implemented as a **C11 + x86-64 GNU Assembly + Zero-JS HTML5/CSS3** backend server (`fvcalc`) designed to run locally on **`127.0.0.1`** by default.
- The compiled calculation engine (`./fvcalc`) has **zero dependency on Node.js, Python, JavaScript, or external APIs**.
- Helper lifecycle/audit/verification scripts under `scripts/` and `tests/` require `python3` for TCP/HTTP probing, JSON/regex inspection, and GitHub publish inventory verification.

## Supported Environment
- Linux x86-64 (Ubuntu / Debian / Chromebook Linux Crostini)
- Windows native (non-WSL) and macOS are not officially verified or supported.

## Critical Operational Security Rules
1. **Loopback Default**: Keep the server bound to `127.0.0.1` (`./scripts/start.sh`). Never expose plaintext HTTP on `0.0.0.0` to untrusted networks without TLS termination, authentication, and network access control.
2. **Audit Signing Keys (`--audit-key`)**:
   - Store keys outside `--audit-dir` in a `0700` directory with file mode `0400` or `0600` (32..256 non-zero bytes, regular non-symlink file).
   - **NEVER commit or upload `*.key`, `*.pem`, `*audit_key*`, `.env*`, or `audit/` logs to GitHub.**
   - If a key may ever have been exposed, delete the file AND immediately **revoke / rotate** the key and switch to a fresh `--audit-dir`.
3. **Pre-Release Supply-Chain & Staging Hygiene**:
   - Always run `./scripts/security-audit.sh` (workspace, secret patterns, symlinks/special files, `.gitignore`, 1:1 publish manifest parity) and `./scripts/security-audit.sh --staged` (verifies `git ls-files --stage -z` modes and staged blobs) before pushing to GitHub.
   - Internal sandbox/attachment paths (`.aistudio/`, `public/`) and compiled/runtime artifacts (`fvcalc`, `*.o`, `run/`, `*.pid`, `deploy/cloudflare/state/`) are strictly excluded from publishing.
4. **Known Threat Model Limits**:
   - Single-host file logging with `--audit-key` detects entry modification, truncation/NUL injection, and cross-session log substitution (`TAMPER_DETECTED`), but cannot detect full-file rollback to an earlier valid prefix without external append-only storage (`ROLLBACK_NOT_DETECTED`).
   - `--trusted-proxy` validates a single IPv4 reverse proxy hop; multi-hop proxy chains and IPv6 `X-Forwarded-For` are not supported.

## Reporting a Vulnerability
Do **not** open a public GitHub Issue with exploit details, private logs, or key material.
Contact the repository maintainer privately via GitHub Security Advisories (Private Vulnerability Reporting, if enabled on the published repository) or direct maintainer contact details published upon release, including:
- Affected version/commit hash and OS/compiler details (`gcc --version`, `uname -a`)
- Minimal reproducible expression or HTTP request (without real keys or sensitive data)
- Output of `./fvcalc --selftest` or `./scripts/build.sh --san` if applicable
