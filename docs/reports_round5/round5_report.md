# Formal Verification Calculator — Round 5 総合報告書
（監査検証器 OOM 脆弱性修正・マルチプロセス排他制御・暗号検証 Fail-Closed・証跡完全性）

## 1. エグゼクティブサマリー

Round 5 では、Formal Verification Calculator の C11 / x86-64 ASM / Zero-JS HTML5+CSS3 アーキテクチャおよび Round 1〜4 の全計算精度・機能・既存証跡を維持したまま、以下の重大脆弱性（P0）を修正し、GCC 多プロファイルビルド・ASan/UBSan/LeakSanitizer・OOM/POSIX 故障注入・マルチプロセス同時起動検証・19項目監査耐久性テスト・HTTP/1.1 セキュリティ試験によって修正を実証した。

- **監査検証器 `audit_verify()` OOM バイパス脆弱性の完全修復**:
  診断配列 `log->broken_seqs`（`FV_CALLOC`）または詳細文字列 `StrBuf details`（`malloc` / `realloc`）の確保失敗（OOM）が発生しても、独立した検証判定フラグ（`verify_failed`, `verify_crypto_failed`, `verify_resource_failed`, `verify_missing_key`, `verify_hash_mismatch`, `verify_hmac_mismatch`, `verify_sequence_mismatch`, `verify_chain_mismatch`）と `AuditVerifyState` が Fail-Closed で維持され、改ざん済みログで `verify_ok == 1` や `HMAC_VALID` / `HASH_CHAIN_VALID` へ誤転落することを完全に防止した。
- **マルチプロセス `--audit-dir` 単一ライター排他制御（方式A: `.audit.lock` + `flock`）の実装**:
  `openat(dfd, ".audit.lock", O_RDWR | O_CREAT | O_NOFOLLOW | O_NONBLOCK | O_CLOEXEC, 0600)` + `fstat()`（通常ファイル・`st_nlink == 1`・所有者・`0600` 検証）+ 非ブロッキング `flock(LOCK_EX | LOCK_NB)` をサーバー起動〜終了まで保持し、競合する第2プロセスの同一 `--audit-dir` 起動を即座に `AUDIT_DIR_IN_USE` で拒否し、正常終了および `SIGKILL` 強制終了後も OS カーネルによるロック解放で安全に再起動できることを確認した。
- **監査ディレクトリ・状態整合性・UI/HTTP 表面の強化**:
  `audit_load_verified_file()` およびスキャン処理でハードリンク（`st_nlink != 1`）、シンボリックリンク、FIFO、0バイト `.log`、予期しない異物ファイル、不正権限 `.audit.lock` を Fail-Closed で拒否し、`keys.c`（Panel 6 SSR）・`audit_format_export()`・`http.c` の全出力で `AuditVerifyState` を厳密統一した。
- **証跡完全性**:
  Round 2〜4 の既存証跡・報告書を変更せず、`evidence/round5_logs/` 配下に 0 バイトファイルなし・重複なし・ネガティブテストラベル明記（`NEGATIVE_TEST_PASS` / `EXPECTED_FAILURE_TEST`）のログおよび前後 SHA-256 マニフェストを生成・照合した。外部ツール未導入項目（`clang`, `z3`, `cvc5`, `tlc`, `vite`）は正直に `BLOCKED_TOOL_UNAVAILABLE` として記録した。

---

## 2. 修正前ベースラインと環境ツール実測

- 変更前ベースライン照合（`evidence/round5_logs/manifest/`）:
  - `input_sha256.txt` / `before_sha256.txt`: 86 ファイル記録
  - Round 4 `after_sha256.txt` との不一致（`hash_mismatch.txt`）: `NONE`
  - 余剰ファイル（`extra_files.txt`）: `NONE`
  - Round 3 からの既知欠落（`missing_files.txt`）: `.env.example` のみ（`FROM_ROUND3_MANIFEST`）
- 実行環境ツール実測（`evidence/round5_logs/build/env_tools_probe.log`）:
  - 利用可能: `gcc` 12.2.0 (`/usr/bin/gcc`), `cc` 12.2.0, `as` 2.40, `ld` 2.40, `python3` 3.11.2, `bun` 1.4.5, `node` v22.24.0, `npm` 10.9.9
  - 未導入（`BLOCKED_TOOL_UNAVAILABLE`）: `clang`, `z3`, `cvc5`, `tlc`, `java`, `vite`（`tla2tools.jar` も未存在確認済み）

---

## 3. P0-1: `audit_verify()` OOM バイパス脆弱性の原因分析と修正

### 3-1. 根本原因
修正前は、改ざん・連鎖不整合の有無を診断配列 `broken_seqs` への追加可否や単一フラグに依存していた場合、OOM（例: `FV_CALLOC` による `log->broken_seqs` 失敗、または `StrBuf details` の `malloc` / `realloc` 失敗）時にループが中断されるか改ざんフラグが確定せず、`verify_ok` やステータス文字列の組み立てで不整合が生じる危険があった。

### 3-2. 修正アーキテクチャ（`session.h`, `session.c`）
1. `AuditVerifyState` 列挙型を導入:
   - `VERIFY_NOT_EXECUTED`, `VERIFY_VALID`, `VERIFY_INVALID`, `VERIFY_RESOURCE_ERROR`, `VERIFY_CRYPTO_ERROR`, `VERIFY_KEY_MISSING`
2. `AuditLog` 構造体へ診断配列と独立した 8 つの判定ブール値を追加:
   - `verify_failed`, `verify_crypto_failed`, `verify_resource_failed`, `verify_missing_key`, `verify_hash_mismatch`, `verify_hmac_mismatch`, `verify_sequence_mismatch`, `verify_chain_mismatch`
3. `audit_verify()` での Fail-Closed 不変条件:
   - `log->broken_seqs`（`FV_CALLOC`）または `StrBuf details`（`sb_init` / `sb_reserve`）が OOM になっても、`verify_resource_failed = 1` および `verification_failed = 1` を記録したうえで全エントリの `seq`・`prev_hash`・`SHA-256`・`HMAC-SHA256` 検証を継続する。
   - OOM 発生時は `status_codes` に `VERIFY_RESOURCE_ERROR` と `AUDIT_BLOCKED` を必ず付与し、**いかなる状況でも `HMAC_VALID` や `HASH_CHAIN_VALID` を出力しない**。
   - `compute_entry_hash_ex()` および `compute_entry_hmac_ex()` により、JSON/StrBuf の OOM（`resource_failed`）と SHA-256 / HMAC-SHA256 の暗号計算失敗（`crypto_failed`）を厳密分離した。

---

## 4. P0-2: 状態整合性の統一（`session.c`, `keys.c`, `http.c`）

- **`audit_format_export()`（`session.c`）**: `# Verify State: <audit_verify_state_name>` を明示し、未検証時は `VERIFY_NOT_EXECUTED`、異常時は独立判定トークンをそのまま出力。
- **Panel 6 SSR（`keys.c`）**: `verify-ok` CSS クラスは `verify_ok && verify_state == VERIFY_VALID && !verify_failed && !verify_resource_failed && !verify_crypto_failed` の場合のみ許可し、`[${vstate_label}]` を先頭に表示する。`verify_resource_failed` 時は位置情報省略の注意文を明記する。
- **`http.c`（`POST /` / `/op` `action=verify`）**: `audit_verify()` が失敗した際に UI 通知バー（`notice`）へ Fail-Closed と `audit_verify_state_name(sess->audit.verify_state)` を必ず表示する。
- 既存の計算・換算後に自動呼出しされる `audit_reset_verify_state()` により、`audit_append()` 後は `verify_state = VERIFY_NOT_EXECUTED` へ安全にリセットされる。

---

## 5. P0-3: マルチプロセス `--audit-dir` 排他制御とファイル種別検証（`session.c`）

- **採用設計**: 方式A（単一ライター固定、起動〜終了まで排他ロック保持）。
- **ロック取得手順（`validate_and_scan_audit_dir()`）**:
  1. `open(audit_dir, O_RDONLY | O_DIRECTORY | O_NOFOLLOW | O_CLOEXEC)` および `fstat()` で所有者・`0700` を検証。
  2. `openat(dfd, ".audit.lock", O_RDWR | O_CREAT | O_NOFOLLOW | O_NONBLOCK | O_CLOEXEC, 0600)` でオープン。
  3. `fstat(lfd, &lst)` で通常ファイル（`S_ISREG`）・`st_nlink == 1`・所有者一致・`(mode & 0177) == 0`・サイズ `<= 64` を検証（シンボリックリンク・ハードリンク・`0644` 改変ロックを拒否）。
  4. `FV_FLOCK(lfd, LOCK_EX | LOCK_NB)` により非ブロッキングでカーネル排他ロック取得。`EWOULDBLOCK` / `EAGAIN` / `EACCES` 時は `store->audit_dir_in_use = 1` とし `AUDIT_DIR_IN_USE` で起動失敗する。
  5. ロック取得成功後、`ftruncate(lfd, 0)` して PID 文字列を書き込み、`store->audit_lock_fd = lfd` としてプロセス生存期間中保持（`session_store_free()` で解放、また `SIGKILL` 等による異常終了時もカーネルが FD クローズに伴い自動解放）。
- **ディレクトリ走査・ロード検証強化**:
  - `.audit.lock` は上記検証後に走査対象からスキップ（`unlink` は行わず inode を安定維持）。
  - すべての監査ファイルに対し、シンボリックリンク、ハードリンク（`st_nlink != 1`）、FIFO、デバイスファイル、0バイト `.log` ファイル、不正拡張子・異物ファイルを Fail-Closed 拒否。

---

## 6. 多コンパイラ・多プロファイルビルド結果と自己テスト（`--selftest`）

| プロファイル | コマンド概要 | Exit | Selftest 結果 | 証跡ログ |
|---|---|---|---|---|
| GCC 通常 (`norm`) | `-std=c11 -Wall -Wextra -Werror -pedantic -O2 -ffp-contract=off` | 0 | 2,774 PASS / 0 FAIL (`2632+42+65+35`) | `evidence/round5_logs/build/gcc_norm.log`, `evidence/round5_logs/selftest/selftest_gcc_norm.log` |
| GCC Hardened | `-fstack-protector-strong -D_FORTIFY_SOURCE=2 -fPIE -pie -Wl,-z,relro,-z,now` | 0 | 2,774 PASS / 0 FAIL | `evidence/round5_logs/build/gcc_hardened.log`, `evidence/round5_logs/selftest/selftest_gcc_hardened.log` |
| GCC NDEBUG | `-O2 -DNDEBUG` | 0 | 2,774 PASS / 0 FAIL | `evidence/round5_logs/build/gcc_ndebug.log`, `evidence/round5_logs/selftest/selftest_gcc_ndebug.log` |
| GCC Strict | `-Wshadow -Wconversion -Wsign-conversion -Wformat=2 -pedantic -Werror` | 0 | 2,774 PASS / 0 FAIL | `evidence/round5_logs/build/gcc_strict.log`, `evidence/round5_logs/selftest/selftest_gcc_strict.log` |
| GCC ASan+UBSan+LSan | `-O1 -g -fsanitize=address,undefined -fno-sanitize-recover=all` | 0 | 2,774 PASS / 0 FAIL (LeakSanitizer 無検出) | `evidence/round5_logs/build/gcc_asan_ubsan.log`, `evidence/round5_logs/selftest/selftest_gcc_asan_ubsan.log` |
| GCC 故障注入 (2構成) | `-DFV_ENABLE_FAULT_INJECTION` + ASan/UBSan および `-DNDEBUG` | 0 | 23/23 故障注入ケース x 2構成 PASS | `evidence/round5_logs/build/gcc_fault_injection.log` |
| Clang 5構成 | 未導入環境のため実測ブロック | N/A | `BLOCKED_TOOL_UNAVAILABLE` | `evidence/round5_logs/build/clang_*.log` |

- `main.c` の自己テストでは、`BASELINE_SUMMARY (2632)`, `ROUND3_SUMMARY (42)`, `ROUND4_SUMMARY (65)`, `ROUND5_SUMMARY (35)` をそれぞれ動的カウンタで集計し、`SUMMARY: PASS=2774 FAIL=0 BLOCKED=4` を確認済み（ハードコードなし）。

---

## 7. OOM / 暗号 / POSIX 故障注入検証結果

`evidence/round5_logs/fault_injection/audit_verify_oom_and_faults.log`（ASan+UBSan+LSan および `-DNDEBUG` の 2 プロファイルで各 23 ケース、計 46 シナリオ全件 PASS / `EXPECTED_FAILURE_TEST`）:

- **Case A〜E**: 正常検証、`exact_result` 改ざん、`prev_hash` 改ざん、`hmac` 改ざん、`seq` 改ざんを全件期待通り分類。
- **Case F1 / F2 / F3（最重要 PoC）**: `broken_seqs` の `FV_CALLOC` 失敗（`fail_alloc_at=1`）をクリーンログ・鍵付き改ざんログ・鍵なし改ざんログ（§2-2 PoC 完全再現）に注入。すべて `audit_verify() == 0`, `verify_ok == 0`, 改ざんログ時は `TAMPER_DETECTED | VERIFY_RESOURCE_ERROR | AUDIT_BLOCKED`、`HMAC_VALID`/`HASH_CHAIN_VALID` 不在を実証。
- **Case G1 / G2**: `StrBuf details` の `sb_init` `malloc` 失敗（`fail_alloc_at=2`）をクリーンおよび改ざんログ双方で検証し Fail-Closed 維持。
- **Case H**: 80 件全改ざんログにおいて `details` が 4096B を超えて `sb_reserve` `realloc` 失敗に陥る OOM を再現し、`VERIFY_INVALID` + `TAMPER_DETECTED` + `VERIFY_RESOURCE_ERROR` の維持を確認。
- **Case I / J**: `fail_sha256` / `fail_hmac` 注入時に `VERIFY_CRYPTO_ERROR`（`CRYPTO_ERROR | AUDIT_BLOCKED`）となり、改ざん誤分類や `HMAC_VALID` 出力が起きないことを確認。
- **Case K / L / M**: 鍵欠落（`VERIFY_KEY_MISSING`）、誤鍵（`VERIFY_INVALID`）、複合複数フィールド改ざん + OOM の Fail-Closed 維持。
- **Case N1〜N6（POSIX 耐久性・`.audit.lock`）**: `flock(EWOULDBLOCK) -> AUDIT_DIR_IN_USE`、`EINTR` 2回注入後の `AUDIT_DURABLE` 完走、部分書き込み + `ENOSPC -> AUDIT_PARTIAL_WRITE`、`fsync(EINVAL) -> AUDIT_FSYNC_FAILED`、ディレクトリ `fsync(EIO) -> AUDIT_FSYNC_FAILED`、`close(EIO) -> AUDIT_WRITE_FAILED` をすべて実証。

---

## 8. 暗号ベクトル・シンボル衛生結果

- **`evidence/round5_logs/crypto/symbol_and_vector_hygiene.log`**: `gcc_norm`, `gcc_hardened`, `gcc_ndebug` の各本番バイナリを `nm` 検査し、`fv_fault` / `g_fv_fault` / `fv_fi_` シンボル数が **0** であることを実証。
- **`evidence/round5_logs/crypto/crypto_vectors_and_failures.log`**: NIST FIPS 180-4 SHA-256（空文字列・`"abc"`）および RFC 4231 HMAC-SHA256 全 7 テストベクターが PASS、NULL ポインタ・0長鍵・暗号故障時は `rc=0` で Fail-Closed になることを確認。

---

## 9. マルチプロセス実サーバー・19項目監査耐久性・HTTP実測結果

- **ライブマルチプロセス `.audit.lock` 試験（`evidence/round5_logs/multiprocess/multiprocess_audit_lock.log`）**:
  - Server 1 起動中に同一 `--audit-dir` で起動した Server 2 が即座に終了コード `!=0` と `AUDIT_DIR_IN_USE` で拒否（`NEGATIVE_TEST_PASS`）。
  - Server 1 正常終了後 Server 2 が再起動して `seq=1` をロードし `seq=2` を追記。
  - Server 2 へ `SIGKILL` を送信後、Server 3 が `.audit.lock` 残留に阻害されず再起動し `POST / action=verify` で `[VERIFY_VALID]`・`HMAC_VALID` を返すことを実測。
- **19項目監査耐久性・回復試験（`evidence/round5_logs/audit/audit_durability_and_recovery.log`）**:
  - `11 PASS + 8 NEGATIVE_TEST_PASS = 19/19 (FAIL=0)`。
- **ライブ HTTP/1.1 セキュリティ・リソース実測（`evidence/round5_logs/http/http_conformance_and_limits.log`）**:
  - セキュリティヘッダ（`X-Content-Type-Options: nosniff`, `X-Frame-Options: DENY`, `Content-Security-Policy: default-src 'none' ...`）、Panel 6 SSR 状態遷移、不正 HTTP `400`、Slowloris `408`、同時接続上限 `503`、Trusted Proxy `X-Forwarded-For` クライアント別レート制限 `429` / `200`、ファイルディスクリプタ数 `fd_before == 6 == fd_after`（リーク 0）を実測。
- **秘密情報・同期・パッケージ検査**:
  - `evidence/round5_logs/security/secret_and_env_scan.log`: 秘密鍵・API キー混入 0 件、`package.json` への `FV_ENABLE_FAULT_INJECTION` 非混入確認。
  - `evidence/round5_logs/package/panel_sync_check.log`: `index.html` と `--emit-panel` の 0 バイト差分同期を確認。
  - `evidence/round5_logs/package/zip_distribution_check.log`: `/tmp` 一時成果物の全削除とクリーンな作業ツリーを確認。

---

## 10. BLOCKED 項目と前提境界（偽装ゼロ）

以下の外部依存検証は本環境にツールが存在しないため、実測の上正直に `BLOCKED_TOOL_UNAVAILABLE` と記録した（未証明の PASS 化は一切行っていない）:

1. `clang`（5ビルドプロファイル）— 代替として `gcc 12.2.0` による 5 プロファイル + 故障注入 2 プロファイルを実施済み。
2. `z3` / `cvc5`（SMT-LIB2 外部証明）— `SPEC_GENERATED_ONLY`。
3. `tlc`（`tla2tools.jar` TLA+ モデル検査）— `SPEC_GENERATED_ONLY`。
4. `vite`（`npm run build` は Node/Bun で代替可能だが Vite 自体は未構成またはプロジェクト直下は純 C11+ASM 構成に維持）。

---

## 11. 証跡ディレクトリとマニフェスト完全性

- 全出力先は `evidence/round5_logs/{build,selftest,audit,crypto,fault_injection,multiprocess,http,security,manifest,package}/` に格納（`manifest_verification.log` により 0バイトファイル 0 件・重複名 0 件・参照実在性を機械検証済み）。
- Round 2 / Round 3 / Round 4 の既存レポート・証跡は一切改変していない。
