# Formal Verification Calculator — Round 3 完了報告書
## セキュリティ境界修復・秘密情報排除・HTTP同時接続制御・監査真正性・独立検証証跡強化

**作成日時 (UTC)**: 2026-12-18  
**対象リポジトリ**: Formal Verification Calculator (`C11 + x86-64 GNU Assembly + HTML5/CSS3`)  
**検証ログ格納先**: `evidence/round3_logs/`

---

## 1. Round 3 総合評価

| 観点 | 結果 | 根拠・詳細 |
| :--- | :--- | :--- |
| **アーキテクチャ維持** | PASS | C11計算エンジン・x86-64 ASM (`sha256_x86_64.S`, `bignum_x86_64.S`)・Zero-JS HTML5/CSS3 UI を完全に維持（JS/Node/Python/Gemini API への委譲なし） |
| **秘密情報・環境変数ハイジーン (P0)** | PASS | 現ワークスペース内に `.env.local`・実APIキー・`getenv()` 参照は存在せず（`SECRET_FREE`）、`.gitignore` および値なし `.env.example` を整備。上流スナップショット経由リスクは `SECRET_REQUIRES_REVIEW` としてローテーション手順を明記 |
| **Vite / 開発バインド分離 (P0)** | BLOCKED_TOOL_UNAVAILABLE (適用外) | `vite`・`vite.config.ts`・`package.json` はワークスペースに不在。READMEへ本番C11(`127.0.0.1`)との分離規則を明記 |
| **リバースプロキシ同時接続・XFF検証 (P0)** | PASS | 解決済みクライアントIP別同時接続上限 (`HTTP_MAX_CONNS_PER_IP=16`)・未パース接続上限 (`64`/`32`)・プロキシ総接続上限 (`192`)・XFF末尾カンマバグ修正を実装し実TCP負荷試験 A/B/C/D 全通過 (`FD増減=0`) |
| **監査ログ鍵付き真正性 HMAC-SHA256 (P1)** | PASS | `sha256_x86_64.S` 上に RFC 2104 HMAC-SHA256（RFC 4231 ベクトル検証済み）を実装し、`--audit-key`・ディレクトリ分離・再起動検証・別セッション差し替え検知・明示的ステータス区分 (`HASH_CHAIN_VALID` / `HMAC_VALID` / `AUTHENTICITY_NOT_GUARANTEED` / `ROLLBACK_NOT_DETECTED` 等) を完成 |
| **全ビルド・自己テスト・回帰検証** | PASS | GCC 5プロファイル (`norm`, `hardened`, `asan`, `ndebug`, `strict_warnings`) 警告ゼロ成功。`--selftest` 全4プロファイルで **2,671件 PASS (既存2,629 + Round 3新規42), FAIL=0, BLOCKED=4** |

---

## 2. 変更前後のファイル SHA-256 マニフェスト

- Round 2 ベースライン: `evidence/round3_logs/manifest/round2_baseline_sha256.txt`
- Round 3 最終マニフェスト: `evidence/round3_logs/manifest/round3_sha256.txt`

| ファイル | 変更区分 | SHA-256 (Round 2 Baseline → Round 3 Final) | 主な変更内容 |
| :--- | :--- | :--- | :--- |
| `http.h` | 変更 | `f70fa04c...24f` → `e39d8326...550` | `XffState`、未パース/プロキシ上限定数、`http_inspect_headers_xff`、`http_serve_cfg`、`http_policy_can_accept` / `http_policy_can_admit_client` 追加 |
| `http.c` | 変更 | `c8076d92...f971` → `8359c168...5ec` | `parse_xff_client_ip` 末尾カンマ欠陥修正、プロキシ経由クライアント単位同時接続制限 (`16`)、即時フラッシュクローズ、`--timeout-ms` 対応 |
| `session.h` | 変更 | `4355f634...619` → `ea6a7956...e51` | `fv_sha256_raw` / `fv_hmac_sha256_hex` / `fv_verify_hmac_sha256_rfc4231_vectors`、`AuditKeyState`、`hmac`/`status_codes`/`session_hash`、`session_store_init_ex` 追加 |
| `session.c` | 変更 | `728a0936...1fb` → `0b87065c...6a7` | RFC 2104 HMAC-SHA256、定数時間比較、揮発ゼロクリア、`--audit-key` Fail-Closed/ディレクトリ分離検査、9列TSV・混在拒否・セッション紐付けHMAC検証 |
| `keys.c` | 変更 | `191df5f4...237` → `e74b6180...53e` | SSR 監査パネルへ RFC 4231・鍵状態・`ROLLBACK_NOT_DETECTED`・`hmac_sha256` 表示追加（`keys_render_panel_html` 不変） |
| `main.c` | 変更 | `a2a17065...0d3` → `8356fbed...00e` | `--audit-key` / `--timeout-ms` CLI 追加、Section 19 Round 3 検証テスト42件追加（既存2,629件保持） |
| `README.md` | 変更 | (Round 2 版) → `8286a2c9...0d7` | 秘密情報ハイジーン、ZIP除外、プロキシ同時接続境界、HMAC鍵運用・ローテーション・ロールバック限界明記 |
| `.gitignore` | 新規 | (不在) → `daa9fcc3...eed` | `.env`, `.env.*` (`!.env.example`), `*.key`, `*.pem`, `*audit_key*`, `audit/`, `fvcalc`, `*.o` 除外 |
| `.env.example` | 新規 | (不在) → `0bd10fa5...79` | 値なし・APIキー記述なしの非秘密設定テンプレート |
| `index.html` | 不変検証済 | `1878076d...da0` (`--emit-panel` と差分0) | Round 2 末尾修正後と完全一致・Zero-JS 検証済み (`diff_exit_code=0`) |
| 計算・ASM群 | 不変 | `calc.*`, `codegen.c`, `bignum.*`, `consts.*`, `units.*`, `*.S` | ハッシュ完全一致（計算コア・精度・ASM無変更） |

---

## 3. P0：秘密情報スキャンとリポジトリ衛生管理

- **スキャン手法**: ソースコード (`main.c`, `*.c`, `*.h`, `*.S`, `index.html`, `README.md`, `.gitignore`, `.env.example`) と硬化済みバイナリ (`/tmp/fvcalc_hardened`) の `nm -u` / `strings` を実査 (`evidence/round3_logs/security/secret_scan.log`)。
- **検証結果分類**:
  - 現ワークスペースファイル: **`SECRET_FREE`**（`.env`・`.env.local` 不在、実キー文字列なし、`nm -u` 上 `getenv`/`system`/`popen` なし、`0.0.0.0` バインド実装なし）。
  - 過去 ZIP スナップショットに含まれていた `.env.local` (`GEMINI_API_KEY`) リスク: **`SECRET_REQUIRES_REVIEW`**（現行C11計算器には無関係かつ非搭載だが、過去に配布・共有された実キーが残存する場合は即座に失効・再発行が必要）。
- **追加衛生策**: `.gitignore`、値なし `.env.example`、および `README.md` の配布 ZIP 除外コマンド (`zip -r ... -x "*.env*" "*.key" "*.pem" "*audit_key*" "audit/*" "fvcalc" "*.o" ".git/*"`) を整備。

---

## 4. P0：Vite / 静的開発環境境界の確認

- `evidence/round3_logs/build/vite_check.log` および `env_and_tools_probe.log` により、本ワークスペースに `vite` バイナリ、`vite.config.ts`、`package.json`、`tsconfig.json` は一切存在しないことを確認（`BLOCKED_TOOL_UNAVAILABLE` / 純粋 C11+ASM+HTML5 構成）。
- JSランタイム・Vite設定を捏造せず、`README.md` 上で本番C11サーバー (`127.0.0.1:8080`) と外部プロキシ/静的パネル配信の分離境界を文書化。

---

## 5. P0：リバースプロキシ経由 HTTP 同時接続制御と XFF 検証強化

### 5-1. 発見した欠陥と修正
1. **プロキシ経由クライアント単位同時接続制限の欠落**: 従来は `from_proxy` 時に `accept()` の `HTTP_MAX_CONNS_PER_IP` をスキップしたままヘッダ解析後も `client_ip_be` の同時接続数を確認しておらず、1クライアントが全256スロットを占有可能だった。
2. **XFF 末尾カンマ検証抜け**: `parse_xff_client_ip` (`http.c`) が `while (*p)` ループだったため `"203.0.113.7,"` の末尾カンマを許容していた。`for (;;)` へ修正し、空要素・先頭カンマ・連続カンマ・末尾カンマを確実に `400 Bad Request` へ変更。

### 5-2. 実装した多層接続制限と XFF 状態分離 (`http.h` / `http.c`)
- `peer_ip_be`（TCPソケット対向IP）と `client_ip_be`（解決済みクライアントIP）、`XffState`（`NONE` / `PENDING` / `RESOLVED_CLIENT` / `PROXY_DIRECT` / `REJECTED`）を明確に分離。
- `http_policy_can_accept`（`accept()` 時）と `http_policy_can_admit_client`（ヘッダ解析完了・XFF解決時）を共通関数化し、サーバー本体と `--selftest` の双方で同一ロジックを検証：
  - `HTTP_MAX_CONNS = 256`（全体上限）
  - `HTTP_MAX_UNPARSED_CONNS = 64`（全体未パース接続上限）
  - `HTTP_MAX_PROXY_CONNS = 192`（信頼プロキシ総接続上限）
  - `HTTP_MAX_PROXY_UNPARSED = 32`（信頼プロキシ未パース接続上限）
  - `HTTP_MAX_CONNS_PER_IP = 16`（直接ピアおよび**プロキシ経由解決済みクライアントIP単位**の上限）
  - 超過時は `503 Service Unavailable` (`Retry-After: 1`) で即時応答・スロット解放。
- 非信頼ピアからの `X-Forwarded-For` は無視し `peer_ip_be` 基準で制限・レート制限を適用。

### 5-3. 信頼範囲と制約
- 本サーバーの `--trusted-proxy <IPv4>` は **直前ホップ1台の単一リバースプロキシ（nginx / Caddy 等）を信頼する設計** であり、多段プロキシチェーンの複数IP信頼リストおよび IPv6 アドレスは現スコープ外。

---

## 6. P0：実TCP通信による同時接続・負荷テスト（Tests A, B, C, D）

C11製テストハーネス (`/tmp/fv_tcp_test`、終了後削除) を硬化版サーバー (`/tmp/fvcalc_hardened --bind 127.0.0.1 --trusted-proxy 127.0.0.1 --timeout-ms 1200`) に対しループバック実TCPで実行 (`evidence/round3_logs/http/live_concurrency_and_load.log`)。

| テスト項目 | 検証条件 | 実測結果 |
| :--- | :--- | :--- |
| **Test A: 同一クライアント同時接続上限と再利用** | XFF `198.51.100.10` でヘッダ完了済みソケット16本維持 → 17本目送信 → 1本close → 再接続 | 1〜16本保持成功、17本目 `503` 拒否、1本close後の新規接続 `200 OK`、試験前後 `/proc/$PID/fd` **`4 -> 4 (delta=0)`** |
| **Test B: 他クライアントの隔離** | Client A (`198.51.100.10`) が16/16飽和中に Client B (`198.51.100.20`) から送信 | Client B は影響を受けず **`200 OK`** |
| **Test C: 不正・偽装 XFF** | 末尾カンマ / 先頭カンマ / 連続カンマ / 空白のみ / 非IP / 17ホップ / 重複XFF、および非信頼ピア (`trusted-proxy=10.255.255.1`) からのXFF偽装 | 信頼プロキシ経由不正7種すべて **`400 Bad Request`**。非信頼ピアXFF偽装による上限回避は **`503`** で阻止 |
| **Test D: Slowloris / タイムアウト / 途中切断 / バースト** | 信頼プロキシ未パース接続32本保持 → 33本目要求 → 1200ms待機 → 途中FIN切断 → 48回連続バースト | 33本目 **`503`**、未完了ソケット **`408 Request Timeout`** 回収、途中切断 **`400`**、バースト **`200=40, 429=8`**、RSS `7,116 KB -> 11,476 KB` で安定 |

---

## 7. P1：監査ログ HMAC-SHA256 認証・鍵分離・脅威モデル区分

### 7-1. 暗号学的強度と脅威モデルの明確化
- **`--audit-key` 未指定時**: 従来の SHA-256 ハッシュ連鎖のみであり、偶然破損・部分改ざんのみ検知可能。`audit_verify()` は **`HASH_CHAIN_VALID | AUTHENTICITY_NOT_GUARANTEED | KEY_MISSING | ROLLBACK_NOT_DETECTED`** を返す。
- **`--audit-key <FILE>` 指定時**: 既存の `sha256_x86_64.S` 上に RFC 2104 HMAC-SHA256（起動時 RFC 4231 ベクトル自動検証必須）を実装。各エントリ正規化JSON + `entry.hash` + `sha256(sid)` を署名し、9列TSVへ保存する。
  - **ファイル全体再計算改ざんの阻止**: 鍵を持たない攻撃者がファイル全体の SHA-256 連鎖を再計算しても HMAC 検証で **`TAMPER_DETECTED`** となる。
  - **セッション間差し替え阻止**: `sha256(sid)` を署名対象へ束縛したため、別セッションログへのファイルリネームも起動/復元時に Fail-Closed 拒否。
- **残存する構造的限界（明示）**: 単一ローカルホスト上で外部単調増加カウンタや遠隔追記専用ストアを持たない限り、攻撃者が「鍵生成後の過去の正常な短いログファイル全体」へファイルごと差し戻すロールバック／切り詰め全体置換は検知不能であるため、すべてのモードで **`ROLLBACK_NOT_DETECTED`** をUI・エクスポート・レポートで明示する。

### 7-2. `--audit-key` Fail-Closed 検証と検証実績 (`security_regression.log`)
- 通常ファイル必須 (`lstat` + `O_NOFOLLOW`・シンボリックリンク不可)、所有者 `euid` 一致、権限 `0400`/`0600` のみ（`0644`・実行ビット拒否）、長さ `32〜256` バイト（全ゼロ不可）、**`--audit-dir` 内部・配下配置禁止**（POSIX `openat("..")` の `(st_dev, st_ino)` 祖先走査＋正規化パス比較）。
- 鍵バイト列はログ・エラー・HTML・エクスポートへ一切出力せず、異常時・終了時に `volatile` `secure_zero()` で消去。
- 実サーバー試験にて、(1) 未存在/短鍵16B/`0644`/symlink/`--audit-dir`内配置の全起動拒否 (`exit 1`)、(2) 鍵付き運用 (`tsv_columns=9`, `raw_sid_matches=0`) と再起動後 `sid` 継続、(3) 鍵付きログへの鍵無し起動拒否 (`KEY_MISSING`)・誤鍵拒否 (`TAMPER_DETECTED`)・改ざん拒否を実測確認。

---

## 8. ビルド・自己検証・環境プローブ結果サマリ

すべてのビルドログ・自己テストログはコマンド・タイムスタンプ・コンパイラパス・バージョン・バイナリ SHA-256・終了コード込みで非空ファイルとして保存済み (`evidence/round3_logs/`)。

| プロファイル / 検査 | 結果 | チェック数 / 状態 | 証跡ログ |
| :--- | :--- | :--- | :--- |
| GCC 通常 (`-O2 -Werror -pedantic`) | PASS | `exit=0`, `2629 + 42 = 2671 PASS, 0 FAIL` | `build/gcc_norm.log`, `selftest/selftest_norm.log` |
| GCC セキュリティ強化 (`FORTIFY=3, PIE, RELRO, NOW`) | PASS | `exit=0`, `2629 + 42 = 2671 PASS, 0 FAIL` (1000セッション Peak RSS `52,240 KB`, free後 `6,708 KB`) | `build/gcc_hardened.log`, `selftest/selftest_hardened.log` |
| GCC サニタイザ (`ASan + UBSan + LSan`) | PASS | `exit=0`, メモリリーク・UB 0件 (`2671 PASS, 0 FAIL`) | `build/gcc_asan.log`, `selftest/selftest_asan.log` |
| GCC `NDEBUG` (`-O2 -DNDEBUG`) | PASS | `exit=0`, `2671 PASS, 0 FAIL` (`assert` 非依存確認) | `build/gcc_ndebug.log`, `selftest/selftest_ndebug.log` |
| GCC 追加厳格警告 (`-Wshadow -Wformat=2 -Wundef -Wstrict-prototypes -Wwrite-strings -Wcast-qual`) | PASS | `exit=0`, 警告ゼロ | `build/gcc_strict_warnings.log` |
| 静的パネル同期 (`index.html` vs `--emit-panel`) | PASS | `diff_exit_code=0`, Zero-JS クリーン | `security/panel_sync_check.log` |
| `clang` / `vite` / `z3` / `cvc5` / `tlc` | **BLOCKED_TOOL_UNAVAILABLE** | 環境未インストールのため実行不可（偽装なし） | `build/clang_build.log`, `build/vite_check.log`, `build/env_and_tools_probe.log` |

---

## 9. セキュリティチェックリスト（25観点総括）

1. **C11 + x86-64 ASM + HTML5/CSS3 純粋維持**: PASS（JS計算移植・外部API委譲ゼロ）
2. **既存計算精度（有理数/`double`/`long double`/物理定数/単位629ペア）維持**: PASS
3. **配布物から `.env.local`・実APIキー排除**: PASS (`SECRET_FREE` / 上流向けローテーション勧告を `SECRET_REQUIRES_REVIEW` で明記)
4. **`.gitignore` による秘密・鍵・ログ・バイナリ除外**: PASS
5. **安全な `.env.example`（APIキー・秘密値なし）**: PASS
6. **ZIP 配布時除外手順の文書化**: PASS (`README.md`)
7. **Vite / 開発設定の分離と `0.0.0.0` 非バインド確認**: PASS (`vite` 不在は `BLOCKED_TOOL_UNAVAILABLE` として正直報告)
8. **HTTP `peer_ip_be` / `client_ip_be` / `XffState` 分離**: PASS
9. **プロキシ経由解決済みクライアント別同時接続上限 (`16`) 実装**: PASS
10. **プロキシ総上限 (`192`)・未パース接続上限 (`64`/`32`)・Slowloris 緩和**: PASS
11. **XFF 末尾カンマ・先頭カンマ・連続カンマ・空値・17ホップ・`>=512B` 拒否**: PASS
12. **非信頼ピアの XFF 偽装無視（直接ピアIP適用）**: PASS
13. **ライブ TCP テスト A（16許容・17拒否503・解放後再接続・FD漏れ0）**: PASS
14. **ライブ TCP テスト B（Client A 飽和時の Client B 200隔離）**: PASS
15. **ライブ TCP テスト C/D（不正XFF 400・Slowloris 503・408タイムアウト・400切断・429レート制限）**: PASS
16. **SHA-256 単独チェーンの限界明示 (`AUTHENTICITY_NOT_GUARANTEED | KEY_MISSING`)**: PASS
17. **RFC 2104 HMAC-SHA256 + RFC 4231 ベクトル検証 (`sha256_x86_64.S` 基盤)**: PASS
18. **`--audit-key` 権限(`0400`/`0600`)・非symlink・長さ(`>=32B`)・ディレクトリ分離 Fail-Closed**: PASS
19. **セッション束縛HMAC（別セッションログ差し替え検知）**: PASS
20. **鍵付き/鍵無し混在の起動時拒否・改ざんファイル非上書き保護**: PASS
21. **ロールバック検知不能限界の明示 (`ROLLBACK_NOT_DETECTED`)**: PASS
22. **メモリ安全・リークゼロ（ASan + UBSan + LSan + 1,000セッションRSS検証）**: PASS
23. **`--emit-panel` と `index.html` のゼロ差分同期**: PASS
24. **非空ビルド/自己テスト/セキュリティ証跡ログ完備 (`evidence/round3_logs/`)**: PASS
25. **一時ビルド成果物・テスト鍵・テストログの後片付け（ワークスペース・`/tmp` 清浄）**: PASS
