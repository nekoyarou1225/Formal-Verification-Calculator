# Formal Verification Calculator — Cloudflare Pages & Tunnel デプロイ手順書（日本語）

本書は、凍結済み C11 + x86-64 ASM サーバー（`fvcalc`）を Linux Origin 上で稼働させ、**Cloudflare Pages（静的 Zero-JS フロントエンド）** と **Cloudflare Tunnel（Quick Tunnel 試験 / Named Tunnel 本番）** で安全に公開するための Round 8 正式運用手順書です。

---

## 0. コマンド記述原則・本番とローカルステージングの完全分離

- **シェルリダイレクト事故防止**: 山括弧を含むドメイン記法をコマンドへ直接書かず、必ずダブルクォート済み環境変数を使用してください。
- **本番モード（`--mode production`）**: `https://` 限定・DNS 解決必須・`127.0.0.1` / `localhost` / `::1` / プライベートIP / ユーザー情報 / クエリ / フラグメント禁止・実接続 HTTP 200 & TLS 検証必須。出力先 `deploy/cloudflare/pages/`、状態ファイル `deploy/cloudflare/state/backend_origin.txt`（公開ディレクトリ外）。
- **ステージングモード（`--mode staging`）**: `127.0.0.1` / `localhost` / `::1` のみ許容、`--out-dir /tmp/fvcalc-staging-*` 必須、`fvcalc-build-mode=staging` メタを埋め込み、本番アップロード時は必ず拒否します。

---

## 1. 統合デプロイコマンド（`scripts/deploy-cloudflare-pages.sh`）

1. **ドライラン（計画・ツール・構文確認のみ、変更・公開なし）**:
   ```bash
   API_ORIGIN="https://actual-name.trycloudflare.com"
   ./scripts/deploy-cloudflare-pages.sh --mode production --backend-op-url "${API_ORIGIN}/op" --dry-run
   ```
2. **本番ビルド＋Fail-Closed 検証のみ（`--build-only`）**:
   ```bash
   ./scripts/deploy-cloudflare-pages.sh --mode production --backend-op-url "${API_ORIGIN}/op" --build-only
   ```
3. **Wrangler Direct Upload 本番公開＋公開後 E2E（`--deploy`）**:
   ```bash
   ./scripts/deploy-cloudflare-pages.sh \
     --mode production \
     --backend-op-url "${API_ORIGIN}/op" \
     --project-name existing-fvcalc-project \
     --deploy
   ```

---

## 2. GitHub 連携 vs Direct Upload（両方式を明確に分離）

| 項目 | Method A: GitHub 連携デプロイ | Method B: Wrangler Direct Upload |
| :--- | :--- | :--- |
| **ビルド実行場所** | Cloudflare Pages CI 環境 | ローカル Linux / 管理 CI 環境 |
| **ビルド要件** | CI 上で `gcc` が使えるか、事前に本番生成済み `index.html` を厳格管理すること（`gcc` 不在で再生成が必要なら `BLOCKED`） | ローカル Linux で C11 `--emit-panel` を実行し、`deploy/cloudflare/pages/` へ許可4ファイルのみ生成 |
| **必須コマンド** | Build command: `bash scripts/cloudflare-pages-preflight.sh`（`exit 0` 厳禁）＋環境変数 `FVCALC_BACKEND_OP_URL` | `./scripts/deploy-cloudflare-pages.sh --deploy --project-name ...`（`npx wrangler pages deploy deploy/cloudflare/pages --project-name ...`） |
| **排他原則** | 既存プロジェクトの連携方式（Git 連携 / Direct Upload）を確認せず無条件で方式混在させない |

### Wrangler 認証管理（秘密情報保護）
- **対話認証（個人環境）**: `npx wrangler login` を実行し `npx wrangler whoami` でアカウント確認。
- **非対話トークン（CI 環境）**: 保護された CI シークレットとして `CLOUDFLARE_API_TOKEN`（最小権限：Cloudflare Pages Edit）と `CLOUDFLARE_ACCOUNT_ID` を環境変数で渡す（リポジトリ・ZIP・ログへトークン値・設定ファイルを絶対に出力しない）。
- 未認証時は `CLOUDFLARE_AUTH_REQUIRED`、Wrangler 未導入時は `WRANGLER_NOT_INSTALLED` として即停止します。

---

## 3. Tunnel 構築・検証手順（Quick Tunnel 13 段階 / Named Tunnel 本番）

### 3A. Quick Tunnel（独自ドメイン不要・試験公開）

1. C11 サーバー起動（`127.0.0.1:8080` バインド）。
2. `127.0.0.1:8080` の待受とローカル `GET /`、`POST /op`、`POST /convert` を確認。
3. `cloudflared` 存在確認（未導入時は `TUNNEL_NOT_CONFIGURED`）。
4. `cloudflared tunnel --url http://127.0.0.1:8080 2>&1 | tee /tmp/cloudflared-quick.log` で起動し、実 `https://*.trycloudflare.com` URL を取得。
5. DNS 解決・TLS 証明書・HTTPS `GET /`, `POST /op`, `POST /convert` を検証:
   ```bash
   API_ORIGIN="$(grep -Eo 'https://[a-z0-9-]+\.trycloudflare\.com' /tmp/cloudflared-quick.log | tail -n 1)"
   test -n "${API_ORIGIN}"
   ./scripts/cloudflare-quick-tunnel-check.sh --log-file /tmp/cloudflared-quick.log
   ./scripts/deploy-cloudflare-pages.sh --mode production --backend-op-url "${API_ORIGIN}/op" --build-only
   ```
   > Quick Tunnel は再起動ごとに URL が変わります。状態ファイル `deploy/cloudflare/state/backend_origin.txt` との不一致（`QUICK_TUNNEL_URL_STALE` / `STALE_BACKEND_ORIGIN`）を検知したら必ず HTML 再生成・再アップロードを実施してください。

### 3B. Named Tunnel（独自ドメイン必須・恒久本番）

所有ドメイン・Tunnel UUID・Credentials JSON（`/etc/cloudflared/`、`0400`）が揃っていない場合は `NAMED_TUNNEL_NEEDS_CONFIGURATION` として扱います。
1. `cloudflared tunnel login` → `cloudflared tunnel create fvcalc-prod`
2. `deploy/cloudflare/tunnel/config.yml.example` を `/etc/cloudflared/config.yml` へ配置（`REPLACE_WITH_TUNNEL_UUID` / `api.REPLACE_WITH_DOMAIN` を実値設定、`http://127.0.0.1:8080` へ転送）。
3. `sudo systemctl enable --now fvcalc cloudflared` で永続稼働させ、外部ポートを直接公開しない。`--trusted-proxy` は接続元 IPv4 検証（`http.c` IPv4 限定制約：`INTERNAL_CODE_CHANGE_REQUIRED`）を確認したうえで適用する。

---

## 4. ローカル E2E と公開 HTTPS E2E の厳密分離（`cloudflare-diagnose.sh`）

- `[LOCAL HTTP]` 検査: `LOCAL_BACKEND_PASS`, `LOCAL_STAGED_PAGES_PASS`（`127.0.0.1` HTTP 通信は絶対に公開成功とみなさない）。
- `[PUBLIC HTTPS]` 検査: `PUBLIC_TUNNEL_HTTPS_PASS`, `PUBLIC_PAGES_HTTPS_PASS`, `PUBLIC_FORM_POST_PASS`, `PUBLIC_CONVERT_POST_PASS`, `PUBLIC_END_TO_END_PASS`（Cloudflare `CF-Ray` ヘッダ確認、未確認時は `PUBLIC_VERIFICATION_UNCONFIRMED`）。

---

## 5. 障害復旧・ロールバック手順（Failure Recovery）

1. **ビルド / 検証失敗時**: `build-cloudflare-pages.sh` と `deploy-cloudflare-pages.sh` は一時ディレクトリで全検査を通過するまで本番 `deploy/cloudflare/pages/` を書き換えず、失敗時も既存の正常成果物と公開済み Pages デプロイメントを削除しません。
2. **Pages アップロード中断 / トークン失効 / プロジェクト不在時**:
   - `CLOUDFLARE_AUTH_REQUIRED` / `WRANGLER_DEPLOY_FAILED` 時は再認証（`wrangler login` または新しい `CLOUDFLARE_API_TOKEN`）後に `--deploy` を再実行。
   - 公開済み不良バージョンの巻き戻しは Cloudflare Dashboard（Pages → Deployments → 以前の正常デプロイで **Rollback to this deployment**）または `npx wrangler pages deployment list --project-name ...` で正常デプロイ ID を特定して実行（デプロイ成功とロールバック成功は必ず別判定として記録）。
3. **Origin / Tunnel 停止・Quick Tunnel URL 変更時**:
   - Origin 復旧: `sudo systemctl restart fvcalc && curl -i http://127.0.0.1:8080/`
   - Quick Tunnel URL 変更時: 新 URL で `./scripts/deploy-cloudflare-pages.sh --mode production --backend-op-url "${NEW_ORIGIN}/op" --deploy` を再実行。
