# Formal Verification Calculator — Round 6 Cloudflare 公開環境構築・完全検証報告書

## エグゼクティブ判定

- **ローカルC11+x86-64 ASMビルド・自己検証・Pages生成パイプライン・ローカルE2E**: **PASS**
- **Cloudflare 公開ドメイン・Tunnel・外部HTTPS疎通・ブラウザE2E**: **`NEEDS_DOMAIN_CONFIGURATION` / `TUNNEL_NOT_CONFIGURED` / `BLOCKED`**（本コンテナ環境に実ドメイン、`cloudflared`、Cloudflare アカウント資格情報、ヘッドレスブラウザが未存在のため）
- **内部コード凍結保証**: **PASS**（全18内部ソース・ヘッダー・アセンブリファイルおよびルート直下 `index.html` の変更前後 SHA-256 が **100% 完全一致**）

---

## §17 必須報告 23 項目の検証結果一覧

| # | 検査・構築項目 | 判定ステータス | 実測概要 | 紐付け証跡ログ |
|---|---|---|---|---|
| 1 | 内部コード変更の有無 | **PASS** | C11 9本・ヘッダー 7本・ASM 2本・ルート `index.html`・過去Round証跡への変更ゼロ | `evidence/round6_logs/manifest/frozen_hash_comparison.log` |
| 2 | SHA-256一致結果 | **PASS** | `frozen_before_sha256.txt` と `frozen_after_sha256.txt` の全19項目が 100% 一致（不一致 0 件） | `evidence/round6_logs/manifest/frozen_after_sha256.txt` |
| 3 | Pages公開ファイル一覧 | **PASS**（`index.html` 未確定: `NEEDS_DOMAIN_CONFIGURATION`） | `deploy/cloudflare/pages/` 配下: `_headers`, `404.html`, `DEPLOYMENT_INFO.txt`。`.c`/`.h`/`.S`/`.key`/`.pem`/`.env*` 混入ゼロ。実ドメイン未設定のため仮URL付き `index.html` は生成せず fail-closed 維持 | `evidence/round6_logs/files/files_and_references_audit.log` |
| 4 | Pages Build設定 | **PASS** | Root directory=`/`、Build command=`exit 0`、Build output directory=`deploy/cloudflare/pages` 設計・自動化スクリプト `scripts/build-cloudflare-pages.sh` 検証済み | `evidence/round6_logs/pages/pages_build_and_validation.log` |
| 5 | APIオリジン設定 | **`NEEDS_DOMAIN_CONFIGURATION`** | 規定構成例は `https://api.YOUR-DOMAIN.example/op` だが実ドメイン未指定のため推測せず。`scripts/build-cloudflare-pages.sh` は引数未指定・仮URL指定時 `NEEDS_BACKEND_ORIGIN` で終了し既存の正常ファイルを保護。独立ステージでは `--allow-local` および仮本番URLで完全生成テスト済み | `evidence/round6_logs/pages/pages_build_and_validation.log` |
| 6 | HTMLフォーム送信先 | **PASS**（ステージ生成検証・ルート未改変） | 隔離ステージ生成 HTML パーサー検査で `<form action=".../op">` と `<button formaction=".../convert">` の一致および50キー維持・CSS維持・JSゼロを確認。**要内部修正記録**: `keys.c:483` の `--emit-panel` 先頭コメント例に `YOUR-DOMAIN.example` が固定出力されるため（`INTERNAL_CODE_CHANGE_REQUIRED`）、`build-cloudflare-pages.sh` でコメント行のみ安全サニタイズ | `evidence/round6_logs/pages/pages_build_and_validation.log` |
| 7 | CSP整合性 | **PASS** | `build-cloudflare-pages.sh` が HTML `<meta Content-Security-Policy>` と `deploy/cloudflare/pages/_headers` の `form-action` オリジンを同一値で同期出力（未設定時は `'none'` で重複遮断・矛盾を防止） | `evidence/round6_logs/pages/pages_build_and_validation.log` |
| 8 | Tunnel設定 | **`TUNNEL_NOT_CONFIGURED`** | 単一ホスト設定例 `deploy/cloudflare/tunnel/config.yml.example`（`http://127.0.0.1:8080` + `http_status:404`、資格情報除外）と `deploy/linux/fvcalc.service.example` を作成。実行環境に `cloudflared` 未導入 | `evidence/round6_logs/tunnel/tunnel_and_public_probes.log` |
| 9 | DNS検証 | **`NEEDS_DOMAIN_CONFIGURATION`** | 実ドメイン未設定・`dig`/`nslookup` 未導入（`getent` のみ）のため公開ドメイン DNS 検証は未実施 | `evidence/round6_logs/build/env_tools_probe.log` |
| 10 | TLS検証 | **`NEEDS_DOMAIN_CONFIGURATION`** | 実公開ドメイン未設定のため公開 TLS 証明書確認は未実施（`cloudflare-diagnose.sh` に `openssl s_client` 検査を実装済み） | `evidence/round6_logs/tunnel/tunnel_and_public_probes.log` |
| 11 | バックエンド起動結果 | **PASS** | 凍結 C11+ASM ソースを GCC hardened フラグでビルドし、`--selftest` 2,774 件（`2632+42+65+35`）全 PASS。非 root systemd 例（`deploy/linux/fvcalc.service.example`）整備 | `evidence/round6_logs/build/c11_build_and_selftest.log` |
| 12 | ローカルGET結果 | **PASS** | `GET http://127.0.0.1:<port>/` → HTTP 200、`Content-Type: text/html; charset=utf-8`、`Cache-Control: no-store`、`X-Content-Type-Options: nosniff`、`X-Frame-Options: DENY` | `evidence/round6_logs/backend/backend_startup_and_local_http.log` |
| 13 | ローカルPOST結果 | **PASS** | `POST /op`（`0.1 + 0.2` → 厳密分数 `3/10`）、`POST /convert`（`10 in -> mm` → `254`）、`action=verify`（`[VERIFY_VALID]`・`HMAC_VALID`）すべて HTTP 200・`Cache-Control: no-store`。停止時診断 `BACKEND_PROCESS_STOPPED` も実測確認 | `evidence/round6_logs/backend/backend_startup_and_local_http.log`, `evidence/round6_logs/e2e/e2e_static_panel_to_backend.log` |
| 14 | 公開GET結果 | **`BLOCKED` / `NEEDS_DOMAIN_CONFIGURATION`** | 公開 Pages / API URL が未設定かつ外部公開経路未構築のため未到達 | `evidence/round6_logs/tunnel/tunnel_and_public_probes.log` |
| 15 | 公開POST結果 | **`BLOCKED` / `NEEDS_DOMAIN_CONFIGURATION`** | 同上（ローカル静的パネル配信サーバー → C11 バックエンド間の抽出済みフォーム送信は E2E PASS） | `evidence/round6_logs/e2e/e2e_static_panel_to_backend.log` |
| 16 | `/convert` 結果 | **PASS**（ローカル・静的パネルE2E） / **`BLOCKED`**（公開HTTPS） | 静的パネル `<button formaction=".../convert">` からの `POST /convert` が C11 バックエンドへ正常到達し `254 mm` とセッション継承を確認 | `evidence/round6_logs/e2e/e2e_static_panel_to_backend.log` |
| 17 | ブラウザE2E結果 | **`BLOCKED`**（環境ブラウザ未導入） | `chromium`/`google-chrome`/`playwright` 不在のためブラウザ操作は BLOCKED。代替として静的 HTTP 配信 + HTML パーサー抽出 + `urllib` 実POST で同等 E2E フローを実測検証 | `evidence/round6_logs/e2e/e2e_static_panel_to_backend.log` |
| 18 | ファイル欠落・エラー一覧 | **PASS** | 対象ファイル全存在確認・0 バイトなし・UTF-8 正常・LF 統一・シンボリックリンク排除・外部壊れ参照 0 件。`/main.c` 静的取得試行は HTTP 404 | `evidence/round6_logs/files/files_and_references_audit.log` |
| 19 | 秘密情報スキャン | **PASS** | `deploy/`・`scripts/`・公開ディレクトリ内に Tunnel token・資格情報 JSON・`--audit-key` 実体・API キー・`Access-Control-Allow-Origin: *` の混入 0 件 | `evidence/round6_logs/security/secret_and_header_scan.log` |
| 20 | キャッシュ検証 | **PASS** | Pages `_headers` および C11 バックエンド全応答で `Cache-Control: no-store` を設定（SSR 計算結果・`/op`・`/convert`・セッション状態を非キャッシュ化） | `evidence/round6_logs/backend/backend_startup_and_local_http.log` |
| 21 | 残存問題 | **`INTERNAL_CODE_CHANGE_REQUIRED` / `SECURITY_LIMITATION`** | 下記「発見された内部制約・代替案制限」参照（今回は §0 凍結方針に基づき内部コード無改変） | `docs/reports_round6/round6_cloudflare_deployment_report.md` |
| 22 | BLOCKED項目 | **`BLOCKED`** | `cloudflared`, `wrangler`, `dig`, `nslookup`, `systemctl`, `docker`, `chromium`/`playwright`, 実ドメイン/Cloudflare アカウント | `evidence/round6_logs/build/env_tools_probe.log` |
| 23 | 公開可能性判定 | **ローカル検証完了 / 公開待機（`NEEDS_DOMAIN_CONFIGURATION`）** | 実ドメインと Origin Tunnel の 2 項目を設定・`build-cloudflare-pages.sh <REAL-API-URL>` 実行後に即時公開可能 | `evidence/round6_logs/manifest/manifest_verification.log` |

---

## 発見された内部制約（`INTERNAL_CODE_CHANGE_REQUIRED`）および代替構成制約（`SECURITY_LIMITATION`）

1. **`INTERNAL_CODE_CHANGE_REQUIRED` — `http.c:296`（`parse_xff_client_ip` IPv4 限定）**:
   - `--trusted-proxy 127.0.0.1` 有効時、IPv6 クライアントの `X-Forwarded-For` ヘッダを拒否（`HTTP 400`）する仕様が凍結ファイル `http.c` に存在する。
   - **緩和策（コード無改変）**: `cloudflared` 接続元を実測検証せずに `--trusted-proxy` を有効化しないこと（`deploy/linux/fvcalc.service.example` および `DEPLOY_GUIDE_JA.md` へ明記済み）。将来 IPv6 XFF 対応を行う場合は別途内部コード変更ラウンドで実施する。
2. **`INTERNAL_CODE_CHANGE_REQUIRED` — `keys.c:483`（`--emit-panel` HTML コメント内の固定文字列）**:
   - 凍結ファイル `keys.c:483` の案内コメント内に `YOUR-DOMAIN.example` がリテラル出力される。
   - **緩和策（コード無改変）**: `scripts/build-cloudflare-pages.sh` が生成後の一時ファイルから当該コメント行のみを実 URL コマンドへ置換したうえで HTML パーサー検査を通すため、生成済み公開HTMLに仮ドメイン文字列は一切残らない。
3. **`SECURITY_LIMITATION` — Cloudflare Containers 代替案**:
   - Containers はローカルディスクがエフェメラル（揮発性）であり、再起動・再配置時に `--audit-dir` の POSIX 監査ログとインメモリセッションが失われる。永続監査要件を満たすため、本番運用は永続ストレージ付き Linux Origin + Cloudflare Tunnel 構成を優先すること（`deploy/cloudflare/DEPLOY_GUIDE_JA.md` 第 5 章）。

---

## 新規作成・構成ファイル一覧（内部ソース変更ゼロ）

- `deploy/cloudflare/pages/_headers` — Cloudflare Pages セキュリティヘッダ & CSP（`Cache-Control: no-store`、CORS `*` なし）
- `deploy/cloudflare/pages/404.html` — Zero-JS 404 ページ
- `deploy/cloudflare/pages/DEPLOYMENT_INFO.txt` — Pages ビルド設定・許可リスト・`NEEDS_DOMAIN_CONFIGURATION` 状態説明
- `deploy/cloudflare/tunnel/config.yml.example` — 単一ホスト Cloudflare Tunnel ingress 例（認証情報非含有）
- `deploy/linux/fvcalc.service.example` — 非 root systemd サービス定義例（`--audit-dir` + `--audit-key` 分離・権限最小化）
- `deploy/cloudflare/DEPLOY_GUIDE_JA.md` — Cloudflare Pages + Tunnel + systemd + Containers 制限の完全日本語手順書
- `scripts/build-cloudflare-pages.sh` — `--emit-panel` ラッパー + URL/仮ドメイン拒否 + HTML/CSP/50キー検証 + atomic 配置スクリプト
- `scripts/cloudflare-diagnose.sh` — ローカルバックエンド / `/op` / `/convert` / Tunnel / DNS / TLS / Public HTTPS / Pages 段階診断スクリプト（機密自動マスク）
- `scripts/verify-pages-artifacts.py` — UTF-8・LF・権限・シンボリックリンク・Pages 許可リスト・HTML パーサー機械検証スクリプト
