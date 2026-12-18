# Formal Verification Calculator — Round 8 Cloudflare Direct Upload・分離検証・公開準備報告書

- **作成日 (UTC)**: 2026-12-18
- **対象**: Formal Verification Calculator（C11 + x86-64 GNU Assembly + Zero-JS HTML5/CSS3）
- **方針**: 凍結対象 19 ファイル・Round 2〜7 証跡を一切変更せず、公開・デプロイ自動化と安全境界のみを完成

---

## 1. 最終判定マトリクス（§14 準拠）

| 検査項目 | 判定 | 根拠ログ |
| :--- | :--- | :--- |
| **内部 19 ファイル凍結保全** | **PASS** | `evidence/round8_logs/frozen_code/frozen_hash_comparison.log`（19/19 SHA-256 完全一致・変更ゼロ） |
| **C11 + ASM ビルド & `--selftest`** | **PASS** | `evidence/round8_logs/local_backend/build_selftest.log`（2,774 checks PASS, FAIL=0） |
| **URL 構文・本番/ステージング分離** | **PASS** | `evidence/round8_logs/url_validation/url_validation_tests.log`（HTTPS限定・userinfo/query/fragment/私的IPv4/IPv6拒否・ログ秘匿） |
| **`curl` エラー分離（`HTTP 000000` 解消）** | **PASS** | `evidence/round8_logs/build/build_and_curl_error_tests.log`（`curl_exit=7 http_status=000`、`HTTP 000000` ゼロ） |
| **Pages 完全許可リスト・リンク/型保護** | **PASS** | `evidence/round8_logs/pages_artifacts/allowlist_and_tamper_tests.log`（許可4ファイルのみ、`.last_backend_origin`/未知ファイル/ハードリンク/シンボリックリンク/FIFO/ステージング誤投入を全拒否） |
| **統合デプロイスクリプト（--dry-run/--build-only）** | **PASS** | `evidence/round8_logs/build/build_and_curl_error_tests.log`, `evidence/round8_logs/pages_artifacts/allowlist_and_tamper_tests.log` |
| **ローカル E2E（ステージング Pages → C11）** | **`STAGING_ONLY`** / **PASS** | `evidence/round8_logs/e2e/staged_local_e2e.log`, `evidence/round8_logs/e2e/diagnose_local_vs_public.log`（`LOCAL_BACKEND_PASS` + `LOCAL_STAGED_PAGES_PASS`、`0.1+0.2 -> 3/10`, `10 in -> 254 mm`, `/main.c=404`） |
| **障害保全・ロールバック耐性・陳腐化検知** | **PASS** | `evidence/round8_logs/recovery/failure_and_rollback_tests.log`（再ビルド失敗時 SHA-256 不変保存、`STALE_BACKEND_ORIGIN` 検知） |
| **秘密情報・プレースホルダ不在確認** | **PASS** | `evidence/round8_logs/security/security_hygiene_scan.log` |
| **リポジトリ `deploy/cloudflare/pages/index.html`** | **`PAGES_INDEX_MISSING`** / **`NEEDS_BACKEND_ORIGIN`** | 本番 API URL 未設定のため意図的に未生成（プレースホルダ・仮URL禁止原則） |
| **Wrangler CLI / Cloudflare 認証** | **`WRANGLER_NOT_INSTALLED`** / **`CLOUDFLARE_AUTH_REQUIRED`** | `evidence/round8_logs/wrangler/env_probe.log`, `evidence/round8_logs/deployment/deploy_blocked_no_wrangler.log`（実ツール・アカウント未設定） |
| **Quick Tunnel / Named Tunnel 実接続** | **`TUNNEL_NOT_CONFIGURED`** / **BLOCKED** | `evidence/round8_logs/quick_tunnel/quick_tunnel_check.log`, `evidence/round8_logs/named_tunnel/named_tunnel_status.log`（`cloudflared`・所有ドメイン未導入） |
| **Cloudflare Pages 公開デプロイ・HTTPS E2E** | **`PUBLIC_HTTPS_UNVERIFIED`** / **BLOCKED** | `evidence/round8_logs/public_https/public_https_status.log`（`CLOUDFLARE_PAGES_NOT_DEPLOYED`・未検証項目を PASS 扱いしない） |

---

## 2. §13 の20項目記録対照表

1. **内部19ファイル SHA-256**: `evidence/round8_logs/frozen_code/frozen_before_sha256.txt` & `frozen_after_sha256.txt` & `frozen_hash_comparison.log`
2. **Pages 公開ファイル一覧**: `deploy/cloudflare/pages/` は `_headers`, `404.html`, `DEPLOYMENT_INFO.txt`（実 URL 供給後に `index.html` を追加）。隠しファイル・状態ファイルは公開ディレクトリ外 `deploy/cloudflare/state/backend_origin.txt` へ完全分離。
3. **本番・ステージング分離結果**: `build-cloudflare-pages.sh`, `deploy-cloudflare-pages.sh`, `verify-pages-artifacts.py`, `validate_backend_url.py` で完全強制。
4. **URL 検証結果**: `evidence/round8_logs/url_validation/url_validation_tests.log`
5. **curl エラー処理結果**: `evidence/round8_logs/build/build_and_curl_error_tests.log`
6. **build script 結果**: `evidence/round8_logs/build/build_and_curl_error_tests.log`
7. **preflight 結果**: `evidence/round8_logs/build/build_and_curl_error_tests.log`, `evidence/round8_logs/pages_artifacts/allowlist_and_tamper_tests.log`
8. **Wrangler 確認**: `evidence/round8_logs/wrangler/env_probe.log`, `evidence/round8_logs/deployment/deploy_blocked_no_wrangler.log`
9. **Cloudflare 認証確認**: `evidence/round8_logs/public_https/public_https_status.log`（`CLOUDFLARE_AUTH_REQUIRED`）
10. **Quick Tunnel 確認**: `evidence/round8_logs/quick_tunnel/quick_tunnel_check.log`（`LOCAL_BACKEND_PASS` / `TUNNEL_NOT_CONFIGURED`）
11. **Named Tunnel 確認**: `evidence/round8_logs/named_tunnel/named_tunnel_status.log`（`NAMED_TUNNEL_NEEDS_CONFIGURATION`）
12. **Pages デプロイ結果**: `evidence/round8_logs/deployment/deploy_blocked_no_wrangler.log`（Step 19 `WRANGLER_NOT_INSTALLED` で安全停止）
13. **公開 HTTPS 結果**: `evidence/round8_logs/public_https/public_https_status.log`（`PUBLIC_HTTPS_UNVERIFIED`）
14. **公開 POST 結果**: 公開未検証（ステージング代替は `evidence/round8_logs/e2e/staged_local_e2e.log` に `STAGING_ONLY` として明記）
15. **公開単位換算結果**: 公開未検証（ステージング代替で `10 in -> 254 mm` を検証）
16. **CSP 検証**: `evidence/round8_logs/pages_artifacts/allowlist_and_tamper_tests.log`（HTML meta CSP と `_headers` 完全一致）
17. **ファイル許可リスト検証**: `evidence/round8_logs/pages_artifacts/allowlist_and_tamper_tests.log`
18. **秘密情報スキャン**: `evidence/round8_logs/security/security_hygiene_scan.log`
19. **ロールバック試験**: `evidence/round8_logs/recovery/failure_and_rollback_tests.log`
20. **未解決問題**: 本環境には Cloudflare アカウント認証情報・`wrangler`・`cloudflared`・所有ドメイン・実ブラウザが存在しないため、実環境公開（`PUBLIC_E2E_PASS`）は未実施。

---

## 3. ユーザーが実公開を完了するための正確コマンド

Cloudflare アカウント・`cloudflared`・`wrangler` が導入された実環境で、以下の順で実行してください。

1. **Linux Origin 上でバックエンド起動**:
   ```bash
   ./fvcalc --bind 127.0.0.1 --audit-dir /var/lib/fvcalc/audit --audit-key /etc/fvcalc/audit.key 8080
   ```
2. **Quick Tunnel（試用）または Named Tunnel（本番ドメイン）起動**:
   ```bash
   cloudflared tunnel --url http://127.0.0.1:8080 2>&1 | tee /tmp/cloudflared-quick.log
   API_ORIGIN="$(grep -Eo 'https://[a-z0-9-]+\.trycloudflare\.com' /tmp/cloudflared-quick.log | tail -n 1)"
   test -n "${API_ORIGIN}"
   ```
3. **Wrangler 認証（いずれか一方）**:
   ```bash
   npx wrangler login
   # または CI 向けに保護された環境変数として CLOUDFLARE_API_TOKEN / CLOUDFLARE_ACCOUNT_ID を設定
   ```
4. **本番 Pages 生成・検査・Direct Upload・公開 E2E（全 25 工程）**:
   ```bash
   ./scripts/deploy-cloudflare-pages.sh \
     --mode production \
     --backend-op-url "${API_ORIGIN}/op" \
     --project-name YOUR_EXISTING_PAGES_PROJECT \
     --deploy
   ```
5. **公開 URL の 11 段階診断・計算動作確認**:
   ```bash
   ./scripts/cloudflare-diagnose.sh \
     --local-url http://127.0.0.1:8080 \
     --api-url "${API_ORIGIN}" \
     --pages-url "https://YOUR_PROJECT.pages.dev"
   ```
   ブラウザで公開 URL を開き、`0.1 + 0.2` → `3/10`、`10 in -> mm` → `254` が返ることを確認してください。
