# Round 9 追加修正 — DNS 名前解決・バックエンド URL・API 接続診断レポート

- **作成日時 (UTC)**: `2026-12-18T10:34Z`
- **凍結対象ベースライン検証**: 19/19 ファイル完全一致（`evidence/round9_logs/manifest/dns_fix_frozen_before.txt` vs `dns_fix_frozen_after.txt`, `diff` 0 バイト）
- **対象診断スクリプト**: `scripts/diagnose-backend-connection.sh`, `scripts/validate_backend_url.py`, `scripts/verify-local-html.sh`, `scripts/build-cloudflare-pages.sh`, `scripts/verify-pages-artifacts.py`

---

## 1. `https://your-backend.example/op` 失敗（`ERR_NAME_NOT_RESOLVED`）の根本原因と修復

1. ユーザーがブラウザで開いたリポジトリルート直下の `index.html` は、従来 `--emit-panel https://YOUR-BACKEND.example/op` のプレースホルダーを保持していたため、HTML を開いて各ボタン（`0`〜`9`・演算・`=`・プリセット・単位換算等）を押すと、Chrome が `https://your-backend.example/op` への DNS 名前解決を試行し `ERR_NAME_NOT_RESOLVED` で停止していた。
   - 従来のプレースホルダー箇所: `action="https://YOUR-BACKEND.example/op"`, `formaction="https://YOUR-BACKEND.example/convert"`, `form-action https://YOUR-BACKEND.example`, コメント内 `YOUR-DOMAIN.example`。
2. **実施した修復**: 18 個の C11 / x86-64 ASM ソースコード（`main.c`〜`bignum_x86_64.S`）は一切変更せず、ルート `index.html` を C11 `--emit-panel http://127.0.0.1:8080/op` 生成ベース（`deploy/local/index.html` と完全同一 `sha256: ae49aed248fe20fa4968b6f1448da6ff007216ff60fd0c962b1dfe8a522825d9`）へ置き換えた。
   - 送信先: `http://127.0.0.1:8080/op` および `http://127.0.0.1:8080/convert`
   - CSP: `default-src 'none'; style-src 'unsafe-inline'; form-action http://127.0.0.1:8080`
   - プレースホルダー（`your-backend.example`, `YOUR-BACKEND.example`, `YOUR-DOMAIN.example`）: 0 件
   - `verify-pages-artifacts.py --mode production` により Cloudflare 本番成果物への混入は引き続き自動遮断される。
3. **本障害は C11 計算エンジン・`/op` ルートの計算処理によるものではなく、静的 `index.html` の送信先プレースホルダー残存による到達前エラーであり、ルート `index.html` の送信先修復およびローカルバックエンド起動案内により解消した。**

---

## 2. プロジェクト全体のプレースホルダー URL 調査結果

全ワークスペース検索（`evidence/round9_logs/dns/placeholder_audit.log`）の結果は以下のとおり。

| 種別 | 検出ファイル・行番号 | 内容 | 区分・扱い |
| :--- | :--- | :--- | :--- |
| C11 テストコード（変更なし） | `keys.c:483`<br>`main.c:13,1101,1107,1108` | `YOUR-BACKEND.example`, `YOUR-DOMAIN.example` | C11 `--selftest` 内の単体文字列検査および `--emit-panel` ヘルプ表記。 |
| 検出・拒否ルール定義 | `scripts/validate_backend_url.py:16-28`<br>`scripts/diagnose-backend-connection.sh:80-89`<br>`scripts/verify-local-html.sh:117`<br>`scripts/verify-pages-artifacts.py:207` | `your-backend.example`, `your-domain.example`, `your_backend_url`, `backend_url`, `api_base_url`, `api_endpoint`, `example.com/net/org` | プレースホルダー混入を検知し `PLACEHOLDER_URL_DETECTED` / `NEEDS_BACKEND_ORIGIN` で Fail-Closed 停止するための禁止リスト。 |
| ドキュメント記載例 | `README.md:89,142` | `calc-api.example.com` | nginx / CLI 設定例としての注記（実在エンドポイントではない）。 |
| テンプレート定義 | `deploy/cloudflare/tunnel/config.yml.example` | `REPLACE_WITH_TUNNEL_UUID`, `api.REPLACE_WITH_DOMAIN` | 管理者手動設定用テンプレート。 |
| ルート・ローカル動作用 HTML | `index.html`<br>`deploy/local/index.html` | `http://127.0.0.1:8080/op`, `/convert` | `LOCAL_FILE_MODE` / `LOCAL_HTTP_MODE` 専用（修復後 `verify-local-html.sh` PASS）。本番出力先 `deploy/cloudflare/pages/` への混入は自動拒否される。 |
| Cloudflare 本番公開用 | `deploy/cloudflare/pages/index.html` | **未生成（不在）** | 所有 HTTPS バックエンド URL が未指定のため意図的に未生成。偽ドメイン生成禁止・`URL_NOT_CONFIGURED` として扱う。 |

---

## 3. 実際のバックエンド URL 設定・3 モード完全分離状態

| モード | 許可される接続先 | 現在の状態 | 禁止事項 |
| :--- | :--- | :--- | :--- |
| **`LOCAL_HTTP_MODE`** | `http://127.0.0.1:8080`（および `localhost` ループバック） | **PASS（実稼働中）**: コンテナ内 `127.0.0.1:8080` (nginx → C11 サーバー `127.0.0.1:3000`) に対し `deploy/local/index.html` および HTTP で疎通・計算確認済み | Cloudflare 本番ディレクトリ（`deploy/cloudflare/pages/`）への出力・本番判定への流用を禁止 |
| **`CLOUDFARE_STAGING_MODE`** | 管理下のステージング `https://` URL | **URL_NOT_CONFIGURED / BLOCKED**: ステージング HTTPS URL 未指定時は Stage 1 で即停止 | プレースホルダー・非グローバル IP・自動仮ドメイン生成を禁止 |
| **`CLOUDFLARE_PRODUCTION_MODE`** | 所有・管理下の本番 `https://` ドメインのみ | **URL_NOT_CONFIGURED / BLOCKED**: 所有本番 HTTPS ドメイン未提供のため未公開・未生成 | `http://`、`127.0.0.1`、`localhost`、プライベート IP、プレースホルダーを全面禁止 |

---

## 4. 10 段階接続診断および DNS / TCP / TLS / CORS / API ルート検証結果

### 4-1. 独立 DNS 診断エンジン結果
- **ツール環境**: `dig=MISSING`, `nslookup=MISSING`, `host=MISSING`（`DNS_TOOL_MISSING`）、glibc `getent` (`/usr/bin/getent`) ＋ Python `socket.getaddrinfo` によりフォールバック検査を実施。
- **実在しないドメイン（`nonexistent-fvc-r9-check-99812.com`）**: `DNS_NAME_NOT_FOUND` → `STAGE_STATUS: DNS_FAILED` を出力して即終了（Exit 15）。**後続の HTTP ステージは一切実行せず、PASS と誤判定しないことを実測確認済み。**
- **公開 DNS 解決能力確認**: `getent ahostsv4 cloudflare.com` は `104.16.133.229` / `104.16.132.229` を正常解決（`RC=0`）。
- **本番ドメイン検査**: `FVCALC_BACKEND_OP_URL` 未設定のため `URL_NOT_CONFIGURED` / `BLOCKED`（仮定ドメインでの通過判定は行わない）。

### 4-2. TCP / TLS / 混在コンテンツ / CORS 検証結果
- **TCP 接続（ローカル `127.0.0.1:8080`）**: `TCP_READY`（Stage 3 PASS）。閉鎖ポートでは `TCP_CONNECTION_REFUSED`（Exit 16）、無応答ソケットでは `TCP_TIMEOUT`（Exit 18）を厳密分類。
- **TLS 証明書検証**: `ssl.create_default_context()` による自己署名証明書検証で `SSLCertVerificationError` (`TLS_CERTIFICATE_INVALID`) の Fail-Closed 拒否を確認済み（検証無効化オプション不使用）。本番モードでの `http://` 指定も `TLS_CERTIFICATE_INVALID`（Exit 12）で拒否。本番公開ドメイン TLS は `URL_NOT_CONFIGURED` のため `BLOCKED`。
- **混在コンテンツ・CORS**:
  - `https://` ページから `http://` バックエンドへの接続要求は Stage 6 で `CORS_BLOCKED (MIXED_CONTENT_BLOCKED)`（Exit 19）として拒否。
  - `file://` (`deploy/local/index.html`) または `http://localhost` から `http://127.0.0.1:8080` への Zero-JS HTML `<form method="post">` 送信はナビゲーション遷移であり Mixed Content 非該当・CORS プリフライト不要。
  - 凍結 `http.c` は `Access-Control-Allow-Origin: *` を一切返さず、`OPTIONS /op` に対して `405 Method Not Allowed` を返す。

### 4-3. `/op`・`/convert` ルートと HTTP メソッド仕様検証（対 `http://127.0.0.1:8080`）
| エンドポイント | メソッド | 応答コード | 実測応答・セキュリティヘッダ | 判定 |
| :--- | :--- | :--- | :--- | :--- |
| `/` | `GET` | `200 OK` | `Content-Type: text/html; charset=utf-8`, `Cache-Control: no-store`, `X-Content-Type-Options: nosniff`, `X-Frame-Options: DENY` | **PASS** |
| `/op` | `GET` | `404 Not Found` | 凍結 `http.c:596-600` 仕様通り（`/` 以外の GET は 404。計算障害と誤分類しない） | **PASS（仕様通り）** |
| `/op` | `OPTIONS` | `405 Method Not Allowed` | 凍結 `http.c:572-574` 仕様通り（`GET`/`POST` のみ許可） | **PASS（仕様通り）** |
| `/op` | `POST` | `200 OK` | `expr=0.1+%2B+0.2&k=EQ` → `3/10 (0.3)` 厳密有理数返却、`Cache-Control: no-store`、CSP・nosniff・DENY 付与 | **PASS** |
| `/convert` | `GET` | `404 Not Found` | 凍結 `http.c:596-600` 仕様通り | **PASS（仕様通り）** |
| `/convert` | `POST` | `200 OK` | `10 in -> mm` → `254` 厳密値返却、`Cache-Control: no-store` 付与 | **PASS** |

---

## 5. TEST-01〜TEST-15 実施結果一覧

| テスト ID | 内容 | 判定 | 証跡ログ |
| :--- | :--- | :--- | :--- |
| **TEST-01** | プレースホルダー URL 検知（`your-backend.example`, `YOUR_BACKEND_URL`, `example.com`） | **PASS** | `evidence/round9_logs/dns/test_01_02_placeholder_and_empty.log` |
| **TEST-02** | 空・未設定 URL 検知（`URL_NOT_CONFIGURED`, Exit 10） | **PASS** | `evidence/round9_logs/dns/test_01_02_placeholder_and_empty.log` |
| **TEST-03** | ローカル HTTP バックエンド接続 & `LOCAL_FILE_MODE` / `LOCAL_HTTP_MODE` 検証 | **PASS** | `evidence/round9_logs/backend_connection/test_03_local_http.log` |
| **TEST-04** | DNS 名前解決診断（NXDOMAIN 時 `DNS_FAILED` ＋後続 HTTP 中断・`cloudflare.com` 解決確認・本番ドメインは `BLOCKED`） | **PASS（本番ドメイン未設定部は BLOCKED）** | `evidence/round9_logs/dns/test_04_dns_resolution.log` |
| **TEST-05** | TCP 接続検査（閉鎖ポート `TCP_CONNECTION_REFUSED`・無応答ソケット `TCP_TIMEOUT`・稼働時 `TCP_READY`） | **PASS** | `evidence/round9_logs/backend_connection/test_05_tcp_connection.log` |
| **TEST-06** | TLS 証明書検証（自己署名 Fail-Closed `TLS_CERTIFICATE_INVALID`・本番 HTTP 拒否・Mixed Content 検知・実本番 TLS は `BLOCKED`） | **PASS（本番 TLS 部は BLOCKED）** | `evidence/round9_logs/backend_connection/test_06_tls_and_mixed_content.log` |
| **TEST-07** | CORS・非ワイルドカード・Zero-JS フォーム遷移検証（`OPTIONS /op` → `405`） | **PASS** | `evidence/round9_logs/api_routes/test_07_cors.log` |
| **TEST-08** | `/op` ルート・メソッド（GET 404 / OPTIONS 405 / POST `0.1+0.2` → `3/10`） | **PASS** | `evidence/round9_logs/api_routes/test_08_op_route.log` |
| **TEST-09** | `/convert` ルート・メソッド（GET 404 / POST `10 in -> mm` → `254`） | **PASS** | `evidence/round9_logs/api_routes/test_09_convert_route.log` |
| **TEST-10** | API レスポンスヘッダ確認（`Content-Type`, `Cache-Control: no-store`, `CSP`, `X-Content-Type-Options`, `X-Frame-Options`） | **PASS** | `evidence/round9_logs/api_routes/test_10_api_headers.log` |
| **TEST-11** | Cloudflare 本番成果物へのローカル URL（`127.0.0.1` / `localhost` / プライベート IP）混入防止 | **PASS** | `evidence/round9_logs/backend_connection/test_11_local_url_isolation.log` |
| **TEST-12** | Cloudflare 本番成果物へのプレースホルダー混入防止（ルート `index.html`・`.example` 拒否） | **PASS** | `evidence/round9_logs/backend_connection/test_12_placeholder_isolation.log` |
| **TEST-13** | C11 / x86-64 ASM 既存数理機能回帰テスト（`--selftest` 全 2,774 項目 PASS, FAIL=0, 外部ツール 4 件 BLOCKED） | **PASS** | `evidence/round9_logs/api_routes/test_13_c11_selftest.log` |
| **TEST-14** | 停止状態 4 分類およびユーザー向けエラー表示（`URL_NOT_CONFIGURED`, `PLACEHOLDER_URL_DETECTED`, `DNS_FAILED` ＋ 秘密情報非開示 HTML 生成） | **PASS** | `evidence/round9_logs/backend_connection/test_14_error_display.log` |
| **TEST-15** | ブラウザ UI 実クリック計算検証（ヘッドレス Chrome/Chromium/Playwright 未導入・本番 URL 未設定により実ブラウザ操作は `BLOCKED`。`file://` ＋ `http://localhost` `<form>` POST パリティは `PASS`） | **BLOCKED（実ブラウザ未導入）** | `evidence/round9_logs/api_routes/test_15_browser_ui_status.log` |

---

## 6. 未解決・外部設定待ち（`BLOCKED`）項目と正直な総合判定

1. **所有本番 HTTPS バックエンド URL の不在 (`URL_NOT_CONFIGURED`)**: Cloudflare Tunnel (`cloudflared`) / Wrangler / 所有公開ドメインが当環境で提供されていないため、Cloudflare Pages 本番 `deploy/cloudflare/pages/index.html` の生成・DNS 疎通・HTTPS E2E 公開確認は **`BLOCKED`** である。ローカル `127.0.0.1:8080` での成功をもって本番公開 PASS とは判定していない。
2. **ブラウザ実クリック・DNS 専用CLI (`BLOCKED`)**: `google-chrome` / `chromium` / `playwright` / `dig` / `nslookup` が未導入のため、Chrome 実 GUI 操作は `BLOCKED`（Zero-JS `<form>` HTTP リクエスト同値確認と glibc `getent` + `socket.getaddrinfo` により代替検査を実施済み）。
3. **総合判定**:
   - **ローカル環境（`LOCAL_HTTP_MODE` / `deploy/local/index.html`）＋ 接続診断エンジン・プレースホルダー防御・凍結コア回帰**: **PASS**
   - **Cloudflare 本番公開（`CLOUDFLARE_PRODUCTION_MODE`）**: **BLOCKED (`URL_NOT_CONFIGURED`)** — 管理下の実在 HTTPS バックエンド URL を設定して `./scripts/diagnose-backend-connection.sh --mode CLOUDFLARE_PRODUCTION_MODE --url "<実URL>"` および `./scripts/deploy-cloudflare-pages.sh --mode production --backend-op-url "<実URL>/op" --deploy` を実行した後に本番検証を完了する必要がある。
