# Contributing to Formal Verification Calculator

Contributions are welcome once the repository owner establishes the public license in `LICENSE`.

## Core Architectural Invariants (Mandatory)
1. **Language Stack**: Keep core calculation, V&V, formal specification generation, auditing, and HTTP serving in **C11 + x86-64 GNU Assembly (`*.S`)** with **Zero-JS HTML5/CSS3** UI.
2. **Zero External Runtime Dependencies in Engine**:
   - Do NOT introduce Node.js, Python, npm runtime packages, external CDNs, or external AI APIs into the C11/ASM calculation engine (`./fvcalc`).
   - `python3` is required **only** by operator helper/audit/test scripts under `scripts/` and `tests/`.
3. **Compiler Strictness**:
   - All C code must compile cleanly with zero warnings under:
     `-std=c11 -D_POSIX_C_SOURCE=200809L -Wall -Wextra -Werror -pedantic -ffp-contract=off`
4. **Honest Reporting**:
   - Never fake `PASS` for unavailable external tools (`z3`, `cvc5`, `tlc`, `clang`) or uninitialized Git repos. Report unavailable states honestly as `BLOCKED`.
5. **Security & Secrets Hygiene**:
   - Never commit `.env*`, `*.key`, `*.pem`, `audit/`, built binaries (`fvcalc`, `*.o`), `.aistudio/`, or `public/`.
   - Keep `evidence/round11_logs/manifest/github_publish_inventory.txt` strictly reconciled with actual publishable files.

## Verification Checklist Before Submitting Changes
```bash
./scripts/setup.sh
make clean && make
./fvcalc --selftest
make verify
./scripts/security-audit.sh
# When staged in Git:
./scripts/security-audit.sh --staged
```
