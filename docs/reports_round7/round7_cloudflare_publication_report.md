# Formal Verification Calculator — Round 7 Cloudflare 公開修復・Fail-Closed 検証報告書

- **作成日 (UTC)**: 2026-12-18
- **対象システム**: Formal Verification Calculator（C11 + x86-64 GNU Assembly + Zero-JS HTML5/CSS3）
- **絶対方針**: 内部計算・HTTP・セッション・監査コード 19 ファイルの完全凍結（SHA-256 完全一致確認済み）

---

## 1. 全体サマリと判定分類（誠実報告原則）

| 検査領域 | 判定 | 詳細・根拠 |
| :--- | :--- | :--- |
| **凍結対象 19 ファイル保全** | **PASS** | `evidence/round7_logs/frozen_code/frozen_hash_comparison.log`（19/19 バイト完全一致・差分ゼロ） |
| **C11 + ASM ビルド & 自己検証 (`--selftest`)** | **PASS** | `evidence/round7_logs/backend/build_and_selftest.log`（2,774 checks PASS, FAIL=0, 4 外部ツール `BLOCKED_TOOL_UNAVAILABLE`） |
| **ローカル C11 Origin HTTP 実通信** | **PASS** | `evidence/round7_logs/backend/live_local_http.log`（`GET /` HTTP 200、`POST /op` `0.1+0.2 -> 3/10`、`action=verify -> VERIFY_VALID/HMAC_VALID`、`POST /convert` `10 in -> 254 mm`） |
| **Pages 検証スクリプト Fail-Closed 化** | **PASS** | `scripts/verify-pages-artifacts.py` / `scripts/cloudflare-pages-preflight.sh`（`PAGES_INDEX_MISSING`, `NEEDS_BACKEND_ORIGIN`, `STALE_BACKEND_ORIGIN`, `PAGES_INDEX_EMPTY`, `PAGES_CSP_MISMATCH`, `PAGES_FORM_ACTION_MISMATCH`, `PAGES_SECRET_LEAK`, `BACKEND_UNREACHABLE` すべて非ゼロ終了） |
| **Quick Tunnel 正規化 & ステージング E2E** | **PASS** | `evidence/round7_logs/pages_build/staging_and_negative_tests.log` / `evidence/round7_logs/e2e/staged_pages_to_backend_e2e.log`（ルート URL `/op` 自動補完、`STALE_BACKEND_ORIGIN` 検知、静的 Pages HTTP → C11 Origin `0.1+0.2`, `10 in->mm`, `404` 確認） |
| **リポジトリ内 `deploy/cloudflare/pages/index.html`** | **`PAGES_INDEX_MISSING`** / **`NEEDS_DOMAIN_CONFIGURATION`** | 実際の Quick Tunnel URL または所有 API ドメインが未供給のため捏造・プレースホルダ出力を行わず意図的に未配置（Fail-Closed 正常動作） |
| **公開 Quick Tunnel HTTPS 接続** | **BLOCKED (`TUNNEL_NOT_CONFIGURED`)** | `cloudflared` バイナリ未導入のため実 Quick Tunnel 起動不可（`evidence/round7_logs/quick_tunnel/quick_tunnel_check.log`） |
| **Named Tunnel 公開構成** | **BLOCKED (`NAMED_TUNNEL_NEEDS_DOMAIN` / `TUNNEL_NOT_CONFIGURED`)** | `cloudflared` 未導入および所有独自ドメイン未設定（`evidence/round7_logs/named_tunnel/named_tunnel_status.log`） |
| **公開 Cloudflare Pages デプロイ** | **BLOCKED (`CLOUDFLARE_PAGES_NOT_DEPLOYED`)** | `wrangler` CLI 未導入・Cloudflare アカウント認証情報なし（`evidence/round7_logs/https/public_https_status.log`） |
| **実ブラウザ / 公開 HTTPS E2E** | **BLOCKED** | `chromium` / `playwright` / 公開 TLS エンドポイント非存在（`evidence/round7_logs/https/public_https_status.log`） |
| **IPv6 XFF 制限（凍結済み `http.c`）** | **`INTERNAL_CODE_CHANGE_REQUIRED` / `SECURITY_LIMITATION`** | `http.c` の XFF パーサは IPv4 のみ許容（凍結コード変更禁止のため Cloudflare Rate Limiting / IPv4 プロキシで補完） |

> **最重要**: 実ドメイン・`cloudflared`・`wrangler`・ヘッドレスブラウザが存在しないコンテナ環境において、**架空の `.trycloudflare.com` URL や仮ドメインを使った `index.html` の生成・公開済み誤判定は一切行っていません**。

---

## 2. 実施した修復内容（Round 6 残課題への対応）

1. **`scripts/build-cloudflare-pages.sh` の実運用対応と正規化**:
   - ルート URL（例: `https://actual-name.trycloudflare.com`）および末尾 `/` 付き URL を正規化し、自動的に `/op` へ統一するよう改修。
   - `--check-reachable` 指定時は事前 `GET /` 疎通を確認し、HTTP 200 以外では `BACKEND_UNREACHABLE` で即中断。
   - 正常生成時の最終エンドポイント URL を `deploy/cloudflare/.last_backend_origin`（カスタム `--out-dir` 指定時は対象ディレクトリ内）へ記録。
2. **`scripts/verify-pages-artifacts.py` の完全 Fail-Closed 化**:
   - 従来 `index.html` 不在時に exit `0` で終了していた挙動を廃止し、`PAGES_INDEX_MISSING`（非ゼロ終了）を必ず返すよう改修。
   - `PAGES_INDEX_READY`, `PAGES_INDEX_MISSING`, `PAGES_INDEX_EMPTY`, `PAGES_FORM_ACTION_MISMATCH`, `PAGES_CSP_MISMATCH`, `PAGES_FILE_REFERENCE_ERROR`, `PAGES_SECRET_LEAK`, `PAGES_BUILD_BLOCKED` の 8 状態を厳密判別。
3. **`scripts/cloudflare-pages-preflight.sh` 新設（`Build command: exit 0` 廃止）**:
   - Cloudflare Pages の Build command として `bash scripts/cloudflare-pages-preflight.sh` を導入。
   - `FVCALC_BACKEND_OP_URL` 未設定（`NEEDS_BACKEND_ORIGIN`）、`index.html` 欠落（`PAGES_INDEX_MISSING`）、記録済み URL との乖離・Quick Tunnel 再起動後の陳腐化（`STALE_BACKEND_ORIGIN`）を非ゼロ終了で阻止し、`index.html` / `_headers` / `404.html` の SHA-256 を出力。
4. **`scripts/cloudflare-quick-tunnel-check.sh` 新設 & 11 段階 `scripts/cloudflare-diagnose.sh` 拡張**:
   - Quick Tunnel ログ抽出・URL 正規化・`.last_backend_origin` 陳腐化検知（`QUICK_TUNNEL_URL_STALE`）を自動化。
   - `cloudflare-diagnose.sh` に Round 7 の 15 状態コードと 11 段階診断フロー（ローカルプロセス・ポート・GET・POST・`cloudflared`・Tunnel 状態・DNS・TLS・Pages 静的ファイル/404・公開 API・E2E 整合性）を実装。ポート一致判定も `/proc/<pid>/cmdline` で他ポート稼働プロセスと誤認しないよう厳格化。
5. **シェル山括弧リダイレクト事故の根絶 & デプロイ手順刷新**:
   - `deploy/cloudflare/`, `scripts/`, `README.md` からシェル誤作動の原因となる山括弧ドメイン記法・`Build command: exit 0` を撤去し、ダブルクォート変数形式（`API_ORIGIN="..."` + `"${API_ORIGIN}/op"`）と Method A（GitHub 連携 + preflight）/ Method B（Wrangler Direct Upload）を文書化。

---

## 3. 変更ファイル一覧（凍結対象 19 ファイル・Round 2〜6 証跡は一切不変）

- `scripts/build-cloudflare-pages.sh`（更新）
- `scripts/verify-pages-artifacts.py`（更新）
- `scripts/cloudflare-pages-preflight.sh`（新規）
- `scripts/cloudflare-quick-tunnel-check.sh`（新規）
- `scripts/cloudflare-diagnose.sh`（更新）
- `deploy/cloudflare/pages/DEPLOYMENT_INFO.txt`（更新）
- `deploy/cloudflare/tunnel/config.yml.example`（更新）
- `deploy/cloudflare/DEPLOY_GUIDE_JA.md`（更新）
- `README.md`（更新）
- `evidence/round7_logs/...`・`docs/reports_round7/round7_cloudflare_publication_report.md`（Round 7 証跡・報告書）

---

## 4. 証跡ログ一覧

| カテゴリ | ファイルパス |
| :--- | :--- |
| 凍結コード SHA-256 比較 | `evidence/round7_logs/frozen_code/frozen_before_sha256.txt`, `frozen_after_sha256.txt`, `frozen_hash_comparison.log` |
| マニフェスト・差分・整合検証 | `evidence/round7_logs/manifest/before_sha256.txt`, `after_sha256.txt`, `changed_files.txt`, `manifest_verification.log` |
| バックエンド・`--selftest`・HTTP | `evidence/round7_logs/backend/build_and_selftest.log`, `live_local_http.log` |
| Pages Fail-Closed・異常系 | `evidence/round7_logs/pages_build/repo_fail_closed.log`, `staging_and_negative_tests.log` |
| 静的ファイル衛生・禁止パターン | `evidence/round7_logs/pages_files/file_hygiene.log`, `placeholder_scan.log` |
| ステージング Pages → C11 E2E | `evidence/round7_logs/e2e/staged_pages_build.log`, `staged_pages_to_backend_e2e.log` |
| Quick Tunnel / Named Tunnel / HTTPS | `evidence/round7_logs/quick_tunnel/env_probe.log`, `quick_tunnel_check.log`, `evidence/round7_logs/named_tunnel/named_tunnel_status.log`, `evidence/round7_logs/https/public_https_status.log` |
| 11 段階診断（稼働・停止・ステージ） | `evidence/round7_logs/diagnostics/diagnose_backend_running.log`, `diagnose_backend_stopped.log`, `diagnose_staged_local.log` |
| セキュリティ・秘密情報スキャン | `evidence/round7_logs/security/secret_and_leak_scan.log` |

---

## 5. 実公開のための残作業（ホスト・アカウント側で実施）

1. Linux Origin サーバーで `fvcalc` を起動（`deploy/linux/fvcalc.service.example` 参照）。
2. `cloudflared` を導入し、Quick Tunnel 試用時は `cloudflared tunnel --url http://127.0.0.1:8080`、本番時は所有ドメインで Named Tunnel を起動。
3. 実取得した URL で `./scripts/build-cloudflare-pages.sh --check-reachable "${API_ORIGIN}"` を実行して `deploy/cloudflare/pages/index.html` を生成し、`FVCALC_BACKEND_OP_URL="${API_ORIGIN}/op"` を設定したうえで Method A（GitHub 連携 + `bash scripts/cloudflare-pages-preflight.sh`）または Method B（`wrangler pages deploy`）で公開し、`./scripts/cloudflare-diagnose.sh` で全 11 段階が `PASS` になることを確認してください。
