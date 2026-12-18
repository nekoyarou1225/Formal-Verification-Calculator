# Formal Verification Calculator — Round 2 調査・修正・最適化・実測検証報告書

> **重要表記ルール**: 本報告書では、実測で確認した項目のみ `PASS` とし、環境未導入ツールに依存する項目は `BLOCKED_TOOL_UNAVAILABLE`、外部ツール実行前提の生成仕様は `SPEC_GENERATED_ONLY`、未検証項目は `NOT_TESTED` として明確に区別します。

---

## 1. エグゼクティブサマリー

Formal Verification Calculator の既存プロジェクト全体を対象に、アーキテクチャ（**C11 + x86-64 GNU Assembly + HTML5/CSS3、JavaScript不使用**）を維持したまま整合性修復・セキュリティ強化・メモリ最適化・実機検証を実施しました。

- **整合性修復（P0）**: `index.html` と `./fvcalc --emit-panel https://YOUR-BACKEND.example/op` の出力を完全一致させ（`diff -u` 差分 0）、Zero-JS・50キー単一描画を確認しました。
- **監査ログ永続化（P0）**: `--audit-dir <dir>` を導入し、ファイル名を `<sha256(sid)>.log` にハッシュ化して生トークンのファイル名・内容への露出を排除しました。`lstat` / `fstat` / `openat(..., O_NOFOLLOW)` / `0700`・`0600` 検査、起動時全件検証、再起動後リロード・鎖延長、EOF途中切断/NUL/パーミッション不整合時の上書き拒否（Fail-Closed）、`fflush` + `fsync` + `close` 検査、`16 MiB` 上限を実装しました。
- **HTTP セキュリティ強化（P0）**: `HTTP/1.1` 厳格パーサ（裸の `\n` / `\r` / NUL・重複/欠落 `Host`・重複 `Content-Length`・`Transfer-Encoding`・非フォーム `415`・過大/パイプライン余剰ボディ `400`/`413`/`414`/`405` 拒否）、URLデコード厳格化（`%00`・不正 `%XX`・HPP重複キー拒否）、`--trusted-proxy <IPv4>` による安全側 `X-Forwarded-For` クライアント解決を実装しました。
- **コード生成正確性・物理定数・単位換算（P1）**: C11/ASM 生成での `ans`・ASM未対応組合せ演算の明示的拒否、`.balign 16` SSE2定数整列、`min`/`max` 多引数畳み込み、`pct` 浮動小数点経路修正を実施し、`gcc` / `as` で 19 ケースの実コンパイル・実行一致を確認しました。温度変換の絶対零度（`T >= 0 K`）境界と全 629 ペア単位換算を検証しました。
- **メモリ最適化（P1）**: 起動時一括 `calloc(1000, sizeof(CalcSession))`（約 229 MB 相当）を廃止し、Lazy スロット + `CompactEval` 動的確保へ刷新。1,000 セッション作成時の RSS 増分を **44,228 KB（約 43.2 MB）** へ削減し、ASan/LSan でメモリリーク 0 件を確認しました。
- **テスト結果**: GCC 通常 / Hardened / ASan+UBSan+LSan / `-DNDEBUG` の 4 ビルドすべてでコンパイル警告 0 件（追加厳格警告 `-Wshadow -Wformat=2 -Wundef -Wstrict-prototypes -Wwrite-strings -Wcast-qual` 含む）、実行可能セルフテスト **2,629 項目 `PASS`・`FAIL=0`**、未導入外部ツール（`clang`・`z3`・`cvc5`・`tlc`）4 件は **`BLOCKED_TOOL_UNAVAILABLE`** となりました。

---

## 2. 前提と制約（使用技術・禁止事項の遵守確認）

- **計算エンジン・サーバー・検証コア**: C11（`-std=c11 -D_POSIX_C_SOURCE=200809L -Wall -Wextra -Werror -pedantic -ffp-contract=off`）+ `-lm` を維持。
- **低レイヤー演算**: `sha256_x86_64.S`（SHA-256 圧縮）、`bignum_x86_64.S`（64bit 多倍長加算・減算・キャリー/ボロー伝搬）を継続利用し、System V AMD64 ABI 準拠を維持。
- **フロントエンド・SSR UI**: HTML5 + CSS3（Zero-JS：`<script>`・インライン `on*=`・`javascript:` URL・外部CDN・外部フォント一切なし）。
- **禁止事項の遵守**: Node.js/Python/JS への計算移植、Gemini API 連携、外部通信、テスト簡略化による見かけ上の PASS 化はいずれも行っていません。

---

## 3. 調査手法（静的調査・動的検証・実機実測）

1. **ベースライン保全**: 変更前に全 19 ソース/HTML ファイルの SHA-256 ハッシュを `evidence/round2_logs/manifest/baseline_sha256.txt` に保存。
2. **ツール有無プローブ**: `gcc`, `as`, `curl` の存在と、`clang`, `z3`, `cvc5`, `tlc`, `java` の未導入を確認（`evidence/round2_logs/external_tools_probe.log`）。
3. **マルチビルド検証**: GCC 通常（`-O2`）、ASan+UBSan+LSan（`-fsanitize=address,undefined`, `ASAN_OPTIONS=detect_leaks=1`）、GCC セキュリティ強化（`-fstack-protector-strong -D_FORTIFY_SOURCE=3 -fPIE -pie -Wl,-z,relro,-z,now`）、および `NDEBUG` 耐性確認（`-DNDEBUG`）を実施。
4. **ループバック実サーバー検証**: 実際に `./fvcalc` を `--audit-dir`・`--trusted-proxy` 付きで起動し、`curl` および `/dev/tcp` 生ソケットで `GET`/`POST`/`/convert`/再起動継続/不正HTTP/レート制限を検証。

---

## 4. 発見された問題点一覧（重大度順）

| 重大度 | 領域 | 発見された問題 | 対処モジュール | 状態 |
| :--- | :--- | :--- | :--- | :--- |
| **P0** | パネル整合性 | `index.html` と `--emit-panel` 生成 HTML の運用同期および自動検証手続きの不足 | `keys.c`, `index.html` | 修復済み (`PASS`) |
| **P0** | 監査ログ永続化 | `--audit-dir` 永続化・生トークン非露出・シンボリックリンク/パーミッション/EOF途中切断検査・再起動復元が未整備 | `session.h`, `session.c`, `main.c`, `keys.c` | 実装・検証済み (`PASS`) |
| **P0** | HTTP パーサ・プロキシ | 裸 `\n`・不正/重複 `Host`/`Content-Length`・`Transfer-Encoding`・`%00`・HPP重複キー・パイプライン余剰・`X-Forwarded-For` 信頼境界の厳格化が必要 | `http.h`, `http.c`, `main.c` | 実装・検証済み (`PASS`) |
| **P1** | メモリ効率 | `CalcSession` が固定長 `CalcResult` 相当を 1,000 枠一括保持し、起動時 RSS/仮想確保が過大（約 229 MB 相当） | `session.h`, `session.c`, `keys.c` | 最適化・実測済み (`PASS`) |
| **P1** | C11 / ASM 生成意味論 | `ans` や ASM 未対応組合せ演算の扱い、`.balign 16` アライメント、`min`/`max` 多引数、`pct` 固定小数点丸め、`tan(90 deg)` トラップの一貫性 | `codegen.c` | 修正・実行比較済み (`PASS`) |
| **P1** | 定数分類・温度定義域 | 協定基準値（`g0`）と導出定数（`R = NA*kB`）の分類、および絶対零度（`< 0 K`）物理境界拒否 | `consts.h`, `consts.c`, `units.c` | 修正・全ペア検証済み (`PASS`) |
| **P1** | 自己テスト独立性 | `-DNDEBUG` 時に無効化されない `assert()` 非依存テスト基盤と安全な一時ディレクトリ管理 | `main.c` | 置換・検証済み (`PASS`) |

---

## 5. `index.html` と `--emit-panel` の整合性修復

- `./fvcalc --emit-panel https://YOUR-BACKEND.example/op` の出力をルート `index.html` として生成し、`diff -u index.html <(...)` で **差分 0 行**（`40,505 bytes`）を確認しました（`evidence/round2_logs/panel_sync_check.log`）。
- 静的スキャンにより `<script`、`javascript:`、`onclick=`/`onload=`/`onerror=`、Vite参照（`/index.tsx`, `/index.css`）が 0 件であることを確認しました。
- `--selftest` グループ 17 にて `keys_table()` の全 50 キー（`data-key-id="..."`）が 1 回ずつ過不足なく出力され、`action="https://YOUR-BACKEND.example/op"` および `formaction="https://YOUR-BACKEND.example/convert"` が正しく出力されることを検証済みです（`PASS`）。

---

## 6. `--audit-dir` 監査ログ永続化とセキュリティ設計

`session.h` / `session.c` / `main.c` / `keys.c` に対して以下の堅牢化を実装しました（グループ 14 および実サーバー再起動テストで `PASS`）。

1. **ハッシュ化ファイル名と生トークン非露出**:
   - ログファイル名を `sha256(sid).log`（64桁hex + `.log` = 68文字）とし、生の `sid` はファイル名にもファイル内容（TSV本文）にも一切記録しません。
2. **ファイルシステム・権限検証（TOCTOU/シンボリックリンク対策）**:
   - `--audit-dir` 自体の所有 UID（`euid` 一致）・`S_ISDIR`・パーミッション `0700` を検査。
   - ディレクトリFD（`audit_dir_fd`）を開き、`O_NOFOLLOW` 付き `openat` + `fstat` で各ログファイルの通常ファイル種別・所有 UID・`0600` を検証します。不整合・シンボリックリンク検出時は **Fail-Closed で起動を拒否**します。
3. **起動時スキャン・リロード・破損検知（上書き禁止）**:
   - 起動時に既存全 `.log` を走査・厳格TSVパース（NULバイト禁止・エスケープ検証・EOF末尾 `\n` 欠損検出）・SHA-256 ハッシュ連鎖検証を実行。
   - EOF 5バイト欠損（途中切断）ファイルでも **元ファイルを 1 バイトも上書きせず** 検証エラーとして起動時拒否することを確認済みです。
   - 正常なログはサーバー再起動後も同一 `sid` でリロードされ、`seq` 番号と鎖を継続して追記・検証（`verify-ok`）できることを実HTTPサーバー再起動試験で確認しました。
4. **耐久性・上限・UI通知**:
   - 追記ごとに `fflush()` + `fsync()` + `close()` 戻り値を検証し、`AUDIT_FILE_MAX_BYTES`（16 MiB）超過または異常発生時は `file_write_blocked = 1` として以降のディスク追記を遮断し、SSR 画面上に Fail-Closed 警告バナーを表示します。

---

## 7. HTTP セキュリティ・リバースプロキシ・ブラウザ防衛

`http.h` / `http.c` に実装した防御層を、単体テスト（グループ 15〜16）と実ループバックソケットテスト（`evidence/round2_logs/live_http_test.log`）で検証しました。

- **HTTP/1.1 厳格ヘッダ検証（`http_inspect_headers_ex`）**:
  - `METHOD SP target SP HTTP/1.1 CRLF` 厳格一致（裸 `\n` / `\r` / NUL は `400`）。
  - 欠落 `Host` / 重複 `Host` / 重複 `Content-Length` / `Transfer-Encoding: chunked` / リクエストライン長超過（`414`）/ ボディ・ヘッダ超過（`413`）/ 非 `application/x-www-form-urlencoded`（`415`）/ GET・POST 以外のメソッド（`405`）を遮断。
  - パイプライン送信や宣言 `Content-Length` を超える余剰バイト到着を `400 Bad Request (Excess Body / Pipelining)` として拒否。
- **厳格フォームデコード（`form_parse_strict`）**:
  - `%00`（NULインジェクション）、不正エスケープ（`%ZZ`）、制御文字、パラメータ長超過、および重複パラメータキー（HTTP Parameter Pollution: 例 `k=1&k=2`）を `400 Bad Request` で拒否。
- **信頼プロキシ（`--trusted-proxy <IPv4>`）と IP トークンバケット制限**:
  - 接続元が `--trusted-proxy` と一致する場合のみ `X-Forwarded-For` を解釈し、不正 IP 文字列を含む場合は `400`、有効リストからは信頼プロキシを除く右端のクライアント IPv4 を採用。非信頼ピアからの偽装 `X-Forwarded-For` は無視して実ピア IP を適用。
  - 実機 `/dev/tcp` 連続 50 リクエスト試験にて `X-Forwarded-For: 203.0.113.5` がバケット枯渇により `200=41, 429=9`（`Retry-After: 1` 付き `429 Too Many Requests`）となる一方、別クライアント `203.0.113.99` は影響を受けず `200 OK` となることを確認しました。
- **出力セキュリティヘッダ**:
  - `Content-Security-Policy: default-src 'none'; style-src 'unsafe-inline'; form-action 'self'`
  - `X-Content-Type-Options: nosniff`、`X-Frame-Options: DENY`、`Referrer-Policy: no-referrer`、`Cache-Control: no-store`

---

## 8. 計算コード生成（C11 / x86-64 ASM）と形式仕様生成の正確性

`codegen.c` を監査・修正し、`--selftest` グループ 10〜11 にて **実際に `gcc` と `as` でコンパイル・リンク・実行した出力を主計算エンジンと比較** しました。

- **修正点**:
  - `ans` を含む式の C11/ASM 生成を暗黙の `0.0` フォールバックではなく明示的 `STATUS: UNSUPPORTED` へ修正。
  - ASM 非対応の組合せ演算（`ncr`, `npr`, `gcd`, `lcm`）を無言の誤結果ではなく `UNSUPPORTED` として明示。
  - `fact` の SSE2 `cvttsd2si` 整数化、2引数対数 `log(base, x)` のオペランド順、`.balign 16` 付き 16バイト `.quad ..., 0` マスク定数配置（`xorpd`/`andpd` アライメント保証）、`tan(90 deg)` の ASM トラップ、`min`/`max` の `arg_count - 1` 畳み込み（固定小数点 `int64_t` ASM 経路の誤制約も解消）、`pct(x)` の浮動小数点経路ルーティング（`pct(250)=2.5` 一致）を修正。
  - SMT 生成における `fv_fv_pow` 二重接頭辞を `fv_pow` へ修正し、2引数 `log(b, x)` を `fv_log_base` に分離して1引数 `fv_log` とのアリティ衝突を解消。固定小数点 C11 の `fx_mod` (`INT64_MIN % -1`)・`fx_round` オーバーフロー保護、および SSE2 ASM `sign(NaN)` の `.Loverflow_trap` 遷移を追加。
  - 数値コア（`calc.c`）の工学表示（`FMT_ENG`）における非正規化数（`5e-324`）の `Infinity` 化・丸め繰り上がり（`999.999999` -> `1.00000e+3`）を修正し、`gcd`/`lcm` の浮動小数点側安全整数範囲超過（`> 2^53-1`・非有限値）での `uint64_t` キャスト未定義動作（UB）を解消。
  - HTTP ルーター（`http.c`）の空値 `reuse_hist=` 誤再評価と `atoi()` 依存を修正。
- **検証範囲**:
  - 四則演算、負数を含む floor 剰余（`7 % -3 = -2`）、べき乗・負冪、`sqrt`、`5!`、`sin(pi/6)`、DEG `sin(30)` / `cos(60)`、`log(2, 8)`、`log2(1024)`、`min`/`max`、およびトラップ検査（`1 / 0`, `tan(90 deg)`）の計 **19 ケース** が、GCC + GNU `as` による実実行で主エンジンと一致しました（`PASS`）。
  - SMT-LIB2 / TLA+ は生成文字列の構文・構造検証（グループ 10）は `PASS`、外部ソルバ証明そのものは未導入のため **`SPEC_GENERATED_ONLY`** / **`BLOCKED_TOOL_UNAVAILABLE`** としています。

---

## 9. 物理定数分類と単位換算の厳密化

- **定数分類（`consts.h`, `consts.c`）**:
  - 2019 SI 再定義による厳密値（`CONST_SI_EXACT`: `c`, `h`, `e`, `kB`, `NA` 等）、SI 導出厳密値（`CONST_SI_DERIVED`: `R = NA * kB`）、協定基準厳密値（`CONST_CONVENTIONAL`: `g0 = 9.80665`）、測定値（`CONST_MEASURED_DEC`: `G`, `me`, `mp`, `epsilon0`, `mu0`）、無次元/無理数（`CONST_MATH_FLOAT`）へ明確に分類。
- **単位換算・物理境界（`units.c`）**:
  - 入力数値の厳格構文検証（末尾ゴミ・重複符号/小数点・異常指数拒否）。
  - 熱力学温度の下限 `T >= 0 K` を厳格強制：`-273.15 C -> K` は `0 K` として許可、`-273.16 C`・`-0.01 K`・`-460 F` は `0 K未満` として Fail-Closed 拒否。
  - 9 系統全 **629 ペア** の往還換算テストを `--selftest` グループ 7 で全数実行し `PASS`。

---

## 10. メモリ最適化と実測ベンチマーク（`/proc/self/status`）

`session.h` / `session.c` にて、旧来の固定配列 `CalcSession` 1,000 枠（約 229 MB）の一括 `calloc` を廃止し、`CalcSession **slots`（Lazy 割当）＋ `CompactEval`（`AstNode *nodes`・`ast_tree`・文字列表現の必要最小サイズ動的割当）へ刷新しました。

| 測定ポイント | GCC 通常 (`-O2`) | GCC Hardened (`-O2 PIE`) | GCC ASan + UBSan (`-O1`) |
| :--- | ---: | ---: | ---: |
| ベースライン `VmRSS` | `5,572 KB` | `5,796 KB` | `100,652 KB` |
| 1 セッション時 `VmRSS` | `5,572 KB` | `5,796 KB` | `104,524 KB` |
| 10 セッション時 `VmRSS` | `6,168 KB` | `6,392 KB` | `111,004 KB` |
| 100 セッション時 `VmRSS` | `10,184 KB` | `10,408 KB` | `139,132 KB` |
| 500 セッション時 `VmRSS` | `27,712 KB` | `27,936 KB` | `260,668 KB` |
| **1,000 セッション時 `VmRSS`** | **`49,800 KB`** | **`50,024 KB`** | `411,004 KB` |
| **1,000 セッション増分 (ΔRSS)** | **`+44,228 KB` (約 43.2 MB)** | **`+44,228 KB` (約 43.2 MB)** | `+310,352 KB`（※ASan影メモリ/隔離領域） |
| 50回評価 + 50件監査増分 | `+132 KB` | `+132 KB` | `+22,288 KB` |
| `session_store_free()` 後 | `29,800 KB` | `30,020 KB` | `410,492 KB` |

- ASan + LeakSanitizer（`ASAN_OPTIONS=detect_leaks=1`）において終了時 **メモリリーク 0 件・UBSan エラー 0 件** を確認しました。

---

## 11. `assert()` 非依存テスト基盤の構築（`--selftest`）

`main.c` の旧 `assert()` ベーステストをすべて排除し、`-DNDEBUG` ビルドでも全項目が確実に評価される `TEST_CHECK(cond, msg)` および `TEST_BLOCKED(msg)` へ統一しました。一時ファイル生成はすべて `mkdtemp("/tmp/fv_selftest_XXXXXX")` と `O_CREAT | O_EXCL` を使用し、シェルを経由しない `fork() + execvp()` のみでテストを完結させ、終了時に全一時ファイルを削除しています。

---

## 12. ビルド・セルフテスト結果サマリー

| 検証構成 | ビルド結果 | セルフテスト結果 | 証跡ログ |
| :--- | :--- | :--- | :--- |
| **GCC 通常** (`-O2 -Wall -Wextra -Werror -pedantic`) | `PASS` (警告 0) | `PASS=2629 FAIL=0 BLOCKED=4` | `evidence/round2_logs/build_gcc_norm.log`, `selftest_gcc_norm.log` |
| **GCC ASan + UBSan + LSan** (`-fsanitize=address,undefined`) | `PASS` (警告 0) | `PASS=2629 FAIL=0 BLOCKED=4` (リーク 0) | `evidence/round2_logs/build_gcc_asan_ubsan.log`, `selftest_gcc_asan_ubsan.log` |
| **GCC Hardened** (`-fstack-protector-strong -D_FORTIFY_SOURCE=3 -fPIE -pie -Wl,-z,relro,-z,now`) | `PASS` (警告 0) | `PASS=2629 FAIL=0 BLOCKED=4` | `evidence/round2_logs/build_gcc_hardened.log`, `selftest_gcc_hardened.log` |
| **GCC `-DNDEBUG`** (`-O2 -DNDEBUG`) | `PASS` (警告 0) | `PASS=2629 FAIL=0 BLOCKED=4` | `evidence/round2_logs/build_gcc_ndebug.log`, `selftest_gcc_ndebug.log` |

---

## 13. 外部ツール依存機能と `BLOCKED_TOOL_UNAVAILABLE` の正直な記録

`evidence/round2_logs/external_tools_probe.log` に記録した通り、コンテナ環境内の外部ツール導入状況は以下の通りです。

- 利用可能: `gcc` (`/usr/bin/gcc`), `as` (`/usr/bin/as`), `curl` (`/usr/bin/curl`)
- 未導入（`BLOCKED_TOOL_UNAVAILABLE`）:
  - `clang`: 未インストールのため Clang コンパイル・Clang UBSan/ASan 検証は `BLOCKED_TOOL_UNAVAILABLE`。
  - `z3` / `cvc5`: 未インストールのため生成 SMT-LIB2 のソルバ証明は `BLOCKED_TOOL_UNAVAILABLE`（状態: `SPEC_GENERATED_ONLY`）。
  - `tlc` / `java`: 未インストールのため生成 TLA+ のモデル検査は `BLOCKED_TOOL_UNAVAILABLE`（状態: `SPEC_GENERATED_ONLY`）。

---

## 14. 実ループバック HTTP サーバー検証結果

`--bind 127.0.0.1 --audit-dir <tmp> --trusted-proxy 127.0.0.1 18080` で実プロセスを起動し、以下を確認しました（`evidence/round2_logs/live_http_test.log`）。

- `GET /`: `200 OK`、CSP / `nosniff` / `DENY` / `no-referrer` / `no-store` ヘッダ付与、32桁 `sid` 発行。
- `POST /op`: `7 % -3` -> `-2`、`sin(pi/6)` -> `0.5`、`action=verify` -> `verify-ok`、`dl=c11` / `dl=smt` / `dl=audit` すべて `200 OK`。
- `POST /convert`: `100 C -> F` が `212`、`-273.16 C -> K` は `0 K未満` として拒否。
- 再起動永続性: サーバー停止・同一 `--audit-dir` 再起動後も元 `sid` で `2^10` 評価（`1024`）・`verify-ok`・ログ件数増加（3→6件）を確認。ディスク上のファイル名は `sha256(sid).log`（長さ 68）で生 `sid` 非露出。
- 不正HTTP拒否: `PUT /op` (`405`)、`application/json` (`415`)、`%00` NUL (`400`)、HPP重複キー (`400`)、生ソケットの裸LF (`400`)、Host欠落 (`400`)、重複 `Content-Length` (`400`)、`Transfer-Encoding: chunked` (`400`)、パイプライン余剰ボディ (`400`)。

---

## 15. 変更ファイル一覧とマニフェスト追跡

- ベースライン（Round 2 修正前）: `evidence/round2_logs/manifest/baseline_sha256.txt`（19 ファイル）
- 修正後マニフェスト: `evidence/round2_logs/manifest/after_sha256.txt`
- 主な更新・追加ファイル:
  - ソース/ヘッダ: `calc.c`, `consts.h`, `consts.c`, `units.c`, `codegen.c`, `session.h`, `session.c`, `http.h`, `http.c`, `keys.c`, `main.c`
  - 静的パネル・ドキュメント: `index.html`, `README.md`, `docs/reports_round2/round2_report.md`
  - 不変コア（ハッシュ一致維持・ABI/アルゴリズム保全）: `bignum.c`, `bignum.h`, `bignum_x86_64.S`, `sha256_x86_64.S`, `calc.h`, `keys.h`, `units.h`

---

## 16. ビルド・リポジトリ衛生状態の確認

- ルートディレクトリ（`/app/applet`）および `/tmp` にコンパイル済み実行ファイル（`fvcalc`・`/tmp/fvcalc_*`）やテスト用一時ディレクトリを残さないよう清掃しました。
- `README.md` は現行 C11 + x86-64 ASM + HTML5/CSS3 構成および公開時の TLS 終端・Cloudflare Pages ヘッダ設定に整合させました。

---

## 17. 証跡ファイル索引

- `evidence/round2_logs/manifest/baseline_sha256.txt` — Round 2 着手前 SHA-256 マニフェスト
- `evidence/round2_logs/manifest/after_sha256.txt` — Round 2 完了後 SHA-256 マニフェスト
- `evidence/round2_logs/build_gcc_norm.log` / `selftest_gcc_norm.log` — GCC 通常ビルドとセルフテストログ
- `evidence/round2_logs/build_gcc_asan_ubsan.log` / `selftest_gcc_asan_ubsan.log` — ASan+UBSan+LSan ビルドとリーク 0 検証ログ
- `evidence/round2_logs/build_gcc_hardened.log` / `selftest_gcc_hardened.log` — セキュリティ強化ビルドとセルフテストログ
- `evidence/round2_logs/build_gcc_ndebug.log` / `selftest_gcc_ndebug.log` — `-DNDEBUG` ビルドのテスト網羅性確認ログ
- `evidence/round2_logs/panel_sync_check.log` — `index.html` と `--emit-panel` のゼロ差分および Zero-JS スキャン結果
- `evidence/round2_logs/live_http_test.log` — 実ループバックサーバー、監査永続化、HTTP不正入力、XFFレート制限検証ログ
- `evidence/round2_logs/external_tools_probe.log` — 環境内の外部ツール導入状況記録

---

## 18. 残存リスクと未解決・制約事項

1. **外部ソルバ未検証 (`BLOCKED_TOOL_UNAVAILABLE`)**: 本環境には `z3` / `cvc5` / `tlc` / `clang` が未導入のため、生成された SMT-LIB2・TLA+ 仕様の外部ソルバ自動証明および Clang での追加サニタイザ検証は未実施です。
2. **平文 HTTP/1.1 単体サーバー**: 本バイナリ自体は TLS を終端しません。インターネット公開時は `nginx` や `Caddy` 等の TLS 終端リバースプロキシと `--trusted-proxy` の併用が必須です。
3. **セッション・監査ログ容量上限**: メモリ保護のため同時アクティブセッション上限は `1,000`（LRU 退避）、監査ファイル 1 本あたり上限は `16 MiB`（超過時は Fail-Closed 追記停止）に設定されています。高負荷・長期保管時はローテーション運用または上限見直しが必要です。
4. **C11 / x86-64 ASM コード生成の言語境界**: `ans` 参照や ASM 側の組合せ論関数・複素領域は設計上 `UNSUPPORTED` として遮断され、主エンジン側の結果とは独立した学習・検証補助出力として機能します。

---

## 19. 公開・運用時の推奨アクション

1. 本番サーバーでは「セキュリティ強化ビルド（`-fPIE -pie -fstack-protector-strong -D_FORTIFY_SOURCE=3 -Wl,-z,relro,-z,now`）」を使用する。
2. `chmod 0700` の専用ディレクトリを作成して `--audit-dir` を指定し、リバースプロキシ背後の `127.0.0.1` にバインドして `--trusted-proxy 127.0.0.1` を付与する。
3. Cloudflare Pages 等で `index.html` を公開する場合は、バックエンド実URLで `./fvcalc --emit-panel <URL> > index.html` を再生成し、`README.md` 記載の CSP / セキュリティヘッダを設定する。
4. 外部検証 CI 環境で `z3`, `cvc5`, `tlc`, `clang` を導入したうえで `calc.smt2` / `FormalCalcSpec.tla` の外部ソルバ検証を実施する。

---

## 20. 総合判定

| 評価軸 | 判定 | 根拠 |
| :--- | :--- | :--- |
| コア計算・V&V・629単位換算 | **`PASS`** | GCC 4 ビルドすべてで 2,629 項目 `PASS` (`FAIL=0`) |
| `index.html` / `--emit-panel` 整合性 | **`PASS`** | `diff -u` 差分 0、Zero-JS・50 キー単一描画確認 |
| `--audit-dir` 永続化・Fail-Closed | **`PASS`** | ハッシュファイル名、パーミッション/シンボリックリンク/EOF切断検査、再起動復元確認 |
| HTTP セキュリティ・XFF レート制限 | **`PASS`** | `400`/`405`/`413`/`415`/`429` 実ソケットおよび単体テスト通過 |
| C11 / x86-64 ASM 生成と実実行一致 | **`PASS`** | `gcc` + `as` 実ビルド・19 ケース出力比較一致 |
| メモリ効率・リークゼロ | **`PASS`** | 1,000 セッション ΔRSS `44,228 KB`（約 43.2 MB）、ASan/LSan リーク 0 |
| 外部ソルバ / Clang 実行 | **`BLOCKED_TOOL_UNAVAILABLE`** | `clang` / `z3` / `cvc5` / `tlc` 未導入（SMT/TLA+ は `SPEC_GENERATED_ONLY`） |
