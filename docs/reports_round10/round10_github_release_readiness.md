# Round 10 — GitHub公開準備・ユーザーセルフホスティング・総合検証報告書

- **作成日時 (UTC)**: `2026-12-18T11:06Z`
- **対象プロジェクト**: Formal Verification Calculator（C11 + x86-64 GNU Assembly + Zero-JS HTML5/CSS3）
- **自動検証スイート**: `tests/run_round10_tests.sh`（`PASS=27 / FAIL=0 / BLOCKED=0 / TOTAL=27`、`--selftest` 内外部ツール 4 件は `BLOCKED`）

---

## 1. 実装した変更・整備ファイル一覧

### 1-1. 新規作成したファイル
| ファイル | 役割 |
| :--- | :--- |
| `Makefile` | Linux x86-64 向け標準／強化ビルド (`all`, `build`, `selftest`, `verify`, `setup`, `run`, `stop`, `status`, `clean`) |
| `LICENSE` | **ライセンス未決定（UNDECIDED / ALL RIGHTS RESERVED）** の明示（第三者の誤認を防止し開発者の選択待ち） |
| `SECURITY.md` | ローカル専用バインド方針・秘密鍵管理・ロールバック/XFF 限界・脆弱性報告手順 |
| `CONTRIBUTING.md` | C11 / x86-64 ASM / Zero-JS / `-Werror` / Honest Reporting 原則と検証チェックリスト |
| `CHANGELOG.md` | Round 1〜Round 10 の変更履歴 |
| `scripts/setup.sh` | OS (`Linux`)・CPU (`x86_64`)・`gcc`・`as`・`ld`・`make`・`git`・空きメモリ/ディスク自動診断（自動インストールは行わない） |
| `scripts/build.sh` | `--hardened`（既定・PIE/RELRO/FORTIFY）/ `--standard` / `--san` ビルドおよび SHA-256 記録 |
| `scripts/start.sh` | `127.0.0.1:8080` 既定起動・`0.0.0.0` 非ループバック保護・二重起動防止・ポート競合事前検知・実 HTTP 200 確認 |
| `scripts/stop.sh` | PID ファイル＋`/proc/<pid>/comm`・`cmdline` の厳密照合による `fvcalc` 限定安全停止 |
| `scripts/status.sh` | バイナリ有無・PID 実体・TCP 待受・`GET /` 実 HTTP 200 応答確認（プロセス存在だけで READY にしない） |
| `scripts/uninstall.sh` | ドライラン既定＋`--apply` ビルド物削除（`audit/`・`*.key`・`*.pem` は絶対自動削除しない） |
| `scripts/security-audit.sh` | `.gitignore`・機密ファイル名・シンボリックリンク・トークン/秘密鍵パターン・`404.html` 不在スキャン |
| `tests/run_round10_tests.sh` | Round 10 総合検証（`TEST-01`〜`TEST-27`） |
| `docs/USER_GUIDE_JA.md` | 初心者向け全 18 章 完全操作マニュアル（日本語） |
| `docs/GITHUB_PUBLISHING_GUIDE_JA.md` | 開発者本人による GitHub 手動公開手順書（Web UI / Git CLI 両対応・自動 push 禁止遵守） |
| `docs/reports_round10/round10_github_release_readiness.md` | 本報告書 |

### 1-2. 更新・削除したファイル
- **`README.md`**: GitHub クイックスタート、対応環境、セルフホストコマンド（`setup.sh`, `make`, `--selftest`, `start.sh`, `status.sh`, `stop.sh`）、トラブルシューティング、セキュリティ、ライセンス未決定状態、`docs/USER_GUIDE_JA.md` への導線を全面整備。
- **`.gitignore`**: 既存の機密・ビルド除外に加え、`public/`・`.aistudio/`・`run/`・`*.pid`・`*.bak`・`*~` を追加除外。
- **Cloudflare 独自 `404.html` 廃止（§11 継承）**:
  - 現行成果物 `deploy/cloudflare/pages/404.html` を削除（Round 2〜9 の過去証跡ログ・報告書は一切無変更で保持）。
  - `scripts/verify-pages-artifacts.py`（`ALLOWED_FILES` 3 ファイル化）、`scripts/build-cloudflare-pages.sh`、`scripts/cloudflare-pages-preflight.sh`、`deploy/cloudflare/pages/_headers`、`deploy/cloudflare/pages/DEPLOYMENT_INFO.txt` から `404.html` 参照を除外。

---

## 2. 凍結 19 ファイルの SHA-256 照合結果（§2）

1. **Round 10 期間中の保全（開始前 `round10_frozen_before.txt` vs 終了後 `round10_frozen_after.txt`）**:
   - **19/19 ファイル完全一致（差分 0 バイト）** — `evidence/round10_logs/manifest/round10_frozen_diff.log`
2. **Round 9 基準マニフェスト（`evidence/round9_logs/manifest/dns_fix_frozen_before.txt`）との比較**:
   - **C11 / ヘッダ / x86-64 ASM 全 18 ファイル**: **18/18 完全一致（1 バイト変更なし）**
   - **`index.html` のみ差分あり**: Round 9 後にユーザーからの実画面指摘（「html を開いて各ボタンを押すと `your-backend.example` になる」）を受け、Round 10 開始前の対話ターンでプレースホルダー `YOUR-BACKEND.example` を `http://127.0.0.1:8080/op`（`sha256: ae49aed248fe20fa4968b6f1448da6ff007216ff60fd0c962b1dfe8a522825d9`）へ修復したため（`7f995ac4...` → `ae49aed2...`）。Round 10 中には一切変更していない。
   - **影響範囲**: ルート `index.html` を直接開いた際の DNS 名前解決エラーを解消したのみで、サーバー動的 SSR (`http.c` / `keys.c`)・C11 計算エンジン・`--selftest`・Cloudflare 本番用成果物（`verify-pages-artifacts.py` で本番混入自動拒否済み）に悪影響はない。

---

## 3. ビルド・自己検証・ローカル HTTP・セキュリティ監査結果

- **ビルド結果**: `make all`（GCC 12.2.0 `-std=c11 -Wall -Wextra -Werror -pedantic -fPIE -Wl,-z,relro,-z,now`）で警告ゼロビルド成功（`./fvcalc` 生成）。
- **自己検証 (`./fvcalc --selftest`)**:
  - **`SUMMARY: PASS=2774 FAIL=0 BLOCKED=4`**
  - Baseline 2,632 + Round 3: 42 + Round 4: 65 + Round 5: 35 = **2,774 項目全 PASS**、**FAIL=0**。
  - `BLOCKED=4`: 外部未導入ツール（`clang`, `z3`, `cvc5`, `tlc`）を偽って PASS とせず正直に `BLOCKED_TOOL_UNAVAILABLE` として出力。
- **ローカル HTTP ライフサイクル検証（`tests/run_round10_tests.sh`, ポート `55925`）**:
  - `scripts/start.sh` → `SERVER_READY`、`scripts/status.sh` → `BACKEND_READY`（TCP＋`GET /` HTTP 200 確認）
  - `GET /` → `200 OK`、`POST /op` (`0.1 + 0.2`) → `3/10` 厳密有理数、`POST /convert` (`10 in -> mm`) → `254` 厳密換算
  - 二重起動 → `ALREADY_RUNNING` 拒否、ポート競合 → `PORT_IN_USE` 拒否、`scripts/stop.sh` → プロセス名照合のうえ対象のみ安全停止・ポート解放
- **テスト一覧（`TEST-01`〜`TEST-27`）**: **`PASS=27 / FAIL=0 / BLOCKED=0 / TOTAL=27`**（証跡: `evidence/round10_logs/tests/round10_test_suite.log`）
- **セキュリティ監査（`scripts/security-audit.sh`）**:
  - `.gitignore` 網羅確認 OK、`0` 件の秘密鍵/API トークン/証明書漏えい、`0` 件のシンボリックリンク、退職済み `404.html` 不在確認済み（証跡: `evidence/round10_logs/security/security_audit.log`）。

---

## 4. マニュアル完成状況と README 整合性

- `docs/USER_GUIDE_JA.md`: 第1章〜第18章（概要・動作環境・インストール・セットアップ・ビルド・自己検証・起動・ブラウザ操作・形式検証・監査・停止再起動・トラブルシューティング・セキュリティ・アップデート・アンインストール・FAQ・コマンド早見表・既知の制約）をすべて実装済みコマンド・実 UI のみで記述し、リンク・スクリプト実在を `TEST-20`/`TEST-21` で検証済み。
- `docs/GITHUB_PUBLISHING_GUIDE_JA.md`: Web UI・Git CLI 両方の手動公開手順、リリース・ZIP 配布・秘密情報誤混入時のローテーションを記載済み。
- `README.md`: 全案内コマンドと `Makefile`・`scripts/*.sh`・`docs/USER_GUIDE_JA.md` との整合性を `TEST-19` で確認済み。

---

## 5. GitHub 公開対象ファイル一覧と公開禁止ファイル一覧

### 5-1. GitHub 公開対象ファイル（全一覧ログ: `evidence/round10_logs/manifest/github_publish_inventory.txt`）
- リポジトリルート設定・ドキュメント: `.gitignore`, `README.md`, `LICENSE`（※公開前差し替え対象）, `SECURITY.md`, `CONTRIBUTING.md`, `CHANGELOG.md`, `Makefile`, `package.json`
- C11 / x86-64 ASM コア＆ヘッダ・パネル: `main.c`, `http.c`, `session.c`, `calc.c`, `codegen.c`, `bignum.c`, `consts.c`, `units.c`, `keys.c`, `bignum.h`, `calc.h`, `consts.h`, `units.h`, `session.h`, `keys.h`, `http.h`, `sha256_x86_64.S`, `bignum_x86_64.S`, `index.html`
- スクリプト＆テスト: `scripts/*.sh`, `scripts/*.py`, `tests/run_round10_tests.sh`
- デプロイ補助・設定例（秘密情報なし）: `deploy/local/index.html`, `deploy/linux/fvcalc.service.example`, `deploy/cloudflare/DEPLOY_GUIDE_JA.md`, `deploy/cloudflare/tunnel/config.yml.example`, `deploy/cloudflare/pages/_headers`, `deploy/cloudflare/pages/DEPLOYMENT_INFO.txt`
- ドキュメント・検証証拠: `docs/USER_GUIDE_JA.md`, `docs/GITHUB_PUBLISHING_GUIDE_JA.md`, `docs/reports_round2..10/`, `evidence/local_fix_logs/`, `evidence/round2..10_logs/`

### 5-2. GitHub 公開禁止ファイル・フォルダ（絶対にアップロードしないこと）
- `.aistudio/`（AI Studio 内部作業メタデータ）
- `public/`（会話中のスクリーンショット添付画像等）
- `.env`, `.env.*`, `*.env`, `*.key`, `*.pem`, `*audit_key*`, `*.secret`（秘密鍵・環境変数・認証情報）
- `audit/`, `audit_logs/`（実行時の監査ログ）
- `fvcalc`, `fvcalc_*`, `*.o`, `*.out`, `run/`, `*.pid`, `/tmp/`（ローカルビルド済みバイナリ・PID・一時ファイル）
- `deploy/cloudflare/state/`（外部トンネル記録状態）

---

## 6. 未解決事項・BLOCKED 項目・開発者の公開前判断事項

- **`FAIL` 項目**: 0 件
- **`BLOCKED` / 未検証項目**:
  1. **外部形式検証ソルバー（`clang`, `z3`, `cvc5`, `tlc`）**: サンドボックス内に未導入のため `--selftest` では `BLOCKED=4`。各ユーザーが外部ツールを導入して `.smt2`/`.tla`/`.c` を個別実行可能。
  2. **非 Linux x86-64 環境（ARM64 / macOS / Windows 非 WSL）**: 実機未検証のため正式サポート外として明記済み。
  3. **ライセンスの確定**: `LICENSE` は意図的に `UNDECIDED` としており、**開発者ご本人が公開前に採用ライセンスを決定・更新するまで第三者利用許諾は未付与**。
  4. **公開前最終作業**: 開発者ご本人が GitHub アカウントで空リポジトリを作成し、`./scripts/security-audit.sh` PASS・公開禁止ファイル除外を確認したうえで手動 `git push`（または公開専用フォルダから Web アップロード）を実施すること。
