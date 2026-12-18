# Formal Verification Calculator — Round 4 完了報告書
## 暗号API Fail-Closed化・監査永続性・出力エスケープ・レート制限耐枯渇・CLI設定整合性修正

**作成日時 (UTC)**: 2026-12-18  
**対象リポジトリ**: Formal Verification Calculator (`C11 + x86-64 GNU Assembly + Zero-JS HTML5/CSS3`)  
**検証証跡ディレクトリ**: `evidence/round4_logs/`

---

## 1. 総合サマリー（Round 4）

Round 4 では、Round 1〜3 の既存機能・精度・x86-64 ASM・Zero-JS HTML5/CSS3 アーキテクチャおよび過去の証跡 (`docs/reports_round3/`, `evidence/round3_logs/`) を完全に維持したまま、セキュリティ監査で特定された以下の課題に対してコード修正・5プロファイルコンパイル・故障注入・実TCP回帰検証を実施しました。

| 分類 | 状態 | 実測根拠・証跡ログ |
| :--- | :--- | :--- |
| **ベースライン保全 & マニフェスト照合** | PASS | 修正前57件 (`evidence/round4_logs/manifest/round4_before_sha256.txt`) および Round 3 照合 (`round3_manifest_reconciliation.txt`) を記録。Round 3 全ファイル不変 |
| **P0: ストリーミング SHA-256 & メモリ確保なし HMAC-SHA256 Fail-Closed 化** | PASS | `fv_sha256_init/update/final`, `fv_sha256_raw`, `fv_sha256_hex`, `fv_hmac_sha256_hex` をすべて `int` 戻り値 (`1`/`0`) へ刷新し、失敗時は出力を即時クリア（ゼロ文字列フォールバック廃止）。RFC 4231 TC 1〜7 全通過 |
| **P0: 監査ログ耐障害永続性 (`O_CLOEXEC` / `fsync` / `dir_fsync` / トランザクションコミット)** | PASS | `EINVAL` 無視を削除し `AUDIT_FSYNC_FAILED` / `AUDIT_WRITE_FAILED` / `AUDIT_PARTIAL_WRITE` / `AUDIT_DURABLE` を明確化。ディスク書込＋`fsync` 成功前にはメモリ側履歴へ確定しない設計へ修正 |
| **P1: 監査エクスポート制御文字・クォートエスケープ** | PASS | `audit_format_export()` へ `sb_append_export_escaped()` を実装し、`\`, `"`, `\n`, `\r`, `\t`, `<0x20`, `0x7F` を無害化・改行インジェクション遮断 |
| **P1: HTTP レート制限 512枠 LRU 枯渇耐性** | PASS | ペナルティ中・未期限切れスロットの LRU 退避を禁止し、256系統 `/24` プレフィックスバケット + `overflow_bucket` + `global_bucket` を導入。560/1000-IP ローテーション攻撃下でも攻撃元 IP の 429 保持を実証 |
| **CLI設定専用化・秘密情報・`.env.example` 整理** | PASS | 不要な `.env.example` を削除（`fvcalc` は `getenv()` ゼロ・CLI引数専用）。`README.md` と `.gitignore`、`package.json` (`4.0.0`) を実態一致へ更新。配布ZIP検査通過 |
| **全ビルド & `--selftest` (5プロファイル)** | PASS | GCC `norm`, `hardened`, `ndebug`, `strict`, `asan_ubsan_lsan` 全警告ゼロ成功・**`2,739 PASS` (`2,632 baseline + 42 R3 + 65 R4`), `FAIL=0`, `BLOCKED=4`** |
| **故障注入テスト (`-DFV_ENABLE_FAULT_INJECTION` + ASan/UBSan/LSan)** | PASS | `FAIL=0`, **`PASS=40`** (HMAC失敗, OOMスイープ1..6, `EINTR`再試行, `ENOSPC`, `fsync(EINVAL)`, `fsync(dir_fd) EIO`, `close EIO`, 部分書込 `EDQUOT`, メモリリークゼロ) |
| **実TCP HTTP / Rate-Limit / Audit 耐久性・再起動検証** | PASS | `http_conformance_and_limits.log` / `rate_limit_evasion_regression.log` / `audit_durability_and_recovery.log` 全項目 PASS・FDリークゼロ (`5 == 5`) |
| **未導入外部ツール (`clang`, `z3`, `cvc5`, `tlc`, `vite`)** | BLOCKED_TOOL_UNAVAILABLE | コンテナ環境に未インストールのため実測非対象 (`BLOCKED` 表記を維持し、PASS偽装なし) |

---

## 2. 変更ファイル一覧とハッシュ比較

修正前ベースライン (`evidence/round4_logs/manifest/round4_before_sha256.txt`) との全差分は `evidence/round4_logs/manifest/changed_files.txt`、修正後マニフェストは `round4_after_sha256.txt` に格納されています。

| ファイル | 区分 | 変更前 SHA-256 (先頭16桁) | 変更後 SHA-256 (先頭16桁) | 主な修正内容 |
| :--- | :--- | :--- | :--- | :--- |
| `.env.example` | 削除 | `0bd10fa5b4ede5fa` | (削除) | 環境変数非依存 (CLI専用) に伴い削除 |
| `.gitignore` | 変更 | `daa9fcc35e17c2fb` | `89f377ad49c89d5c` | `!.env.example` 例外削除（全 `.env*` を一括除外） |
| `README.md` | 変更 | `8286a2c9eaab351e` | `db1f8466a6ec3e7c` | CLI設定専用仕様・`package.json` 役割・`AUDIT_*` 状態定義追記 |
| `package.json` | 変更 | `261d844e9679978f` | `22de0c21bf6dda40` | バージョン `4.0.0` 更新・C11ビルド/検証ラッパー明記 |
| `calc.h` | 変更 | `505125931bc1e369` | `44b44db2191affc7` | テスト専用故障注入マクロ (`FV_ENABLE_FAULT_INJECTION` 限定) |
| `calc.c` | 変更 | `5b92287ed4c54f12` | `c57647a25abe13d6` | `sb_reserve()` `SIZE_MAX` 加算オーバーフロー防止・64 MiB 上限 |
| `session.h` | 変更 | `1299baf4f051bb83` | `1cdb41712a2074a1` | `FvSha256Ctx`, `int` 戻り値暗号API, RFC 4231 1-7 API, `AuditPersistState` |
| `session.c` | 変更 | `24b95341d2177d70` | `85dc0807a8fe5478` | Fail-Closed暗号/HMAC・`fsync(EINVAL)`拒否・`dir_fd`同期・エクスポートエスケープ |
| `http.h` | 変更 | `e39d832668b82fc9` | `91018a5868ff9b46` | 期限・ペナルティ保持定数、`/24`・overflow・global バケット構造体追加 |
| `http.c` | 変更 | `5031e038eddc5404` | `d8cca79fc11bc069` | 保護付きスロット管理、`dl=audit` 失敗時 `503`、監査失敗通知バナー表示 |
| `keys.c` | 変更 | `e07195954c6116df` | `8e19616a4bdc936e` | Panel 6 SSR への `CRYPTO_ERROR`・`AUDIT_*` 状態表示追加 (`keys_render_panel_html` 不変) |
| `main.c` | 変更 | `9a07e9a1b95093e4` | `1413e2c53c93e8b7` | Round 4 回帰テスト群 Section 20 (65項目) 追加 |
| `docs/reports_round4/round4_report.md` | 新規 | (不在) | `round4_after_sha256.txt` 参照 | Round 4 完了報告書（本ファイル） |
| 計算・ASM・パネルHTML (`calc`コア/`bignum*`/`codegen.c`/`consts*`/`units*`/`*.S`/`index.html`) | 不変 | 完全一致 | 完全一致 | 変更なし・`index.html` と `--emit-panel` の 0バイト一致を確認 |

---

## 3. 主要セキュリティ・信頼性改善の詳細

### 3-1. 暗号 API の完全な Fail-Closed 化 (`session.h`, `session.c`)
- **ストリーミング SHA-256 (`FvSha256Ctx`)**: `sha256_compress` (`sha256_x86_64.S`) 上に直接 64 バイトブロックバッファを構築し、FIPS 180-4 64ビット総ビット長オーバーフロー (`UINT64_MAX / 8ULL`)、`NULL` かつ `len > 0` の不正引数を厳格拒否したうえで最終ダイジェスト出力後に構造体を揮発ゼロクリア。
- **`malloc()` 不要の RFC 2104 HMAC-SHA256**: `fv_hmac_sha256_hex()` 内の動的メモリ確保を全廃し、固定スタック配列 (`key_pad[64]`, `ipad[64]`, `opad[64]`, `inner[32]`, `outer[32]`) 上で処理。異常時は `out_hex[0] = '\0'` を設定し **`0` を返却（`0x00*64` 偽成功を完全廃止）**。
- **RFC 4231 Test Case 1〜7 実測検証**: 短鍵 (20B), `"Jefe"`, 0xaa パターン, 25B 鍵, 128bit 切り詰め (TC5), 131B 長鍵ハッシュ化 (TC6/TC7) の全 7 ケースを実装・自動検証。
- **暗号障害と改ざんの分離**: `compute_entry_hash()` / `compute_entry_hmac()` / `build_entry_canonical_json()` が失敗した場合は `TAMPER_DETECTED` ではなく **`CRYPTO_ERROR` + `AUDIT_BLOCKED`** として明確に区別し、部分エントリをメモリ・ディスクの双方へ一切書き込まない設計へ統一。

### 3-2. 監査ログの耐障害永続性・起動時 Fail-Closed (`session.c`, `keys.c`)
- **`O_CLOEXEC | O_NOFOLLOW`・トランザクション書込順**: `audit_ensure_slot()` によりメモリ配列確保を先行させ、正規JSON化・ハッシュ・HMAC・`openat(..., O_CREAT|O_EXCL)` による新規作成判定・`write_all_fd()`・`fsync_all_file()`・`close()`・（新規作成時の）`fsync_all_dir(log->audit_dir_fd)` のすべてが成功した後にのみ `log->entries` / `count` / `total_seq` を更新。
- **`fsync()` `EINVAL` 無視バグの解消**: 以前存在した `errno == EINVAL` を成功扱いするフォールバックを撤去し、実ファイルディスクへの同期失敗時は明示的に **`AUDIT_FSYNC_FAILED`** へ遷移して以降の追記をブロック (`AUDIT_BLOCKED`)。`EINTR` のみ安全に再試行し、部分書込 (`written > 0`) 後の障害は **`AUDIT_PARTIAL_WRITE`** として隔離。
- **起動時検証**: `--audit-dir` 再読込時、未完了末尾行・NULバイト・不正文字・HMAC不一致・`--audit-key` 欠落・ディレクトリ権限違反・シンボリックリンクはいずれも起動時に終了コード `1` で即時拒否。

### 3-3. 監査エクスポート (`audit_format_export`) 制御文字無害化
- `sb_append_export_escaped()` により、`expr`、`exact_result`、`float_result`、`status`、`verify_banner` 等の全文字列から `\`, `"`, `\n`, `\r`, `\t`, `< 0x20`, `0x7F` を `\u00XX` 形式を含めエスケープ。細工入力による行分割・偽 `seq=` レコード注入を防ぎ、失敗時は HTTP `503 Service Unavailable` を返却 (`http.c`)。

### 3-4. HTTP レート制限 512枠 LRU 枯渇・バイパス耐性 (`http.h`, `http.c`)
- **スロット保護規則**: 既にペナルティ保持期間内 (`now_ms < throttled_until_ms`) または非期限切れ (`idle < HTTP_RATE_EXPIRE_MS`) もしくは未回復 (`tokens < HTTP_RATE_CAP`) のスロットは、後続の攻撃 IP スプレーによって LRU 退避されないよう保護。
- **多層トークンバケット**: 256分割の `/24` サブネットプレフィックスバケット (`CAP=80, REFILL=30/s`)、全512スロットが保護対象で埋まった際の共有 `overflow_bucket` (`CAP=8, REFILL=4/s`)、および全体上限 `global_bucket` (`CAP=600, REFILL=250/s`) を導入。

---

## 4. 検証結果と証跡パス一覧

1. **5プロファイル ビルド & `--selftest` (`evidence/round4_logs/build/`, `evidence/round4_logs/selftest/`)**:
   - `gcc_norm`, `gcc_hardened`, `gcc_ndebug`, `gcc_strict`, `gcc_asan_ubsan_lsan`: 全プロファイル `-Werror` 下で警告ゼロコンパイル成功。
   - 自己テスト総計: **2,739 checks PASS (`2,632` baseline + `42` Round 3 + `65` Round 4), FAIL=0, BLOCKED=4 (`clang`, `z3`, `cvc5`, `tlc`)**。
   - `crypto_vectors_and_failures.log`: 通常版・硬化版バイナリにテスト専用故障注入シンボル (`g_fv_fault`, `fv_fi_*`) が一切混入していないことを `nm` で検証。
2. **故障注入テスト (`evidence/round4_logs/fault_injection/fault_injection.log`)**:
   - `-DFV_ENABLE_FAULT_INJECTION -fsanitize=address,undefined` で **40/40 PASS (FAIL=0, リークゼロ)**。
3. **実TCP HTTP / Rate-Limit / 永続性・再起動試験**:
   - `evidence/round4_logs/http/http_conformance_and_limits.log`: `GET /` (CSP/nosniff/DENY, Zero-JS)、`POST /op` 計算と `AUDIT_DURABLE`、`dl=audit` エスケープ、400/404/405/413/414/415、Slowloris 408、16ソケット飽和時の 503、および解放後の 200 回復と **FDリークゼロ (`fd_base=5 == fd_after=5`)** を実測確認。
   - `evidence/round4_logs/rate_limit/rate_limit_evasion_regression.log`: 攻撃元 `198.51.100.10` の 429 制限後、560 個の異なる `/24` IP スプレーを経ても攻撃元スロットが維持され 429 が継続すること、および `/24` プレフィックス・オーバーフロー抑制を実測。
   - `evidence/round4_logs/audit/audit_durability_and_recovery.log`: HMAC 鍵付き2エントリ永続 (`0600`) → 再起動後3エントリ目追記成功を確認。続けて鍵なし・誤鍵・結果改ざん・末尾欠損・シンボリックリンク・`0755` 権限の 6 パターンすべてで非ゼロ終了コード拒否を実証。
4. **秘密情報・パッケージ整合性 (`evidence/round4_logs/security/`, `evidence/round4_logs/package/`)**:
   - `panel_sync_check.log`: `index.html` と `./fvcalc --emit-panel https://YOUR-BACKEND.example/op` の `diff -u` 終了コード `0` (差分 0 バイト)。
   - `secret_and_env_scan.log`: `.env*` 不在、`getenv()` ゼロ、実キー不在を確認。
   - `zip_distribution_check.log`: 配布想定ZIP内 24 ファイルに `.env*` / 秘密鍵 / バイナリ / 重複 / APIキーが含まれないことを確認。
