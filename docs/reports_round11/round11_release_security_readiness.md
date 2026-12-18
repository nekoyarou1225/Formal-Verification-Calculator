# Round 11 — GitHub公開対象厳密照合・Python 3 整合・二段階セキュリティ監査・クリーン環境再現報告書

- **作成日時 (UTC)**: `2026-12-18T11:25Z`
- **対象プロジェクト**: Formal Verification Calculator（Pure C11 + x86-64 GNU Assembly + Zero-JS HTML5/CSS3）
- **目的**: 計算コア・既存機能を保全したまま、Python 3 依存関係の整合、公開インベントリ 1:1 照合、ワークスペース＋Git ステージング二段階セキュリティ監査、およびクリーン `git clone` 再現検証を完成させる。

---

## 1. 変更点と修復サマリー

### 1-1. Python 3 依存関係の整合（優先修正 ①）
- **`scripts/setup.sh`**: `python3` を任意 (`0`) から **必須 (`1`)** へ昇格。未導入時は `SETUP_FAILED` で非ゼロ終了し、`sudo apt update && sudo apt install -y git build-essential python3` を案内。
- **`scripts/start.sh` / `scripts/status.sh` / `scripts/security-audit.sh`**: 実行開始時に `python3` 不在を検知した場合は即時明示エラーを返して安全終了。
- **アーキテクチャ境界の明確化**: `README.md`, `docs/USER_GUIDE_JA.md`, `docs/GITHUB_PUBLISHING_GUIDE_JA.md`, `SECURITY.md`, `CONTRIBUTING.md` に以下を明記：
  - **C11 + x86-64 ASM コア本体**（`make`, `./fvcalc --selftest`, `./fvcalc` HTTP サーバー）: **Python 3 不要**（`gcc`, `as`, `ld`, `make` のみで動作）。
  - **運用・監査・テストスクリプト**（`setup.sh`, `start.sh`, `status.sh`, `security-audit.sh`, `tests/run_round10_tests.sh`, `tests/run_round11_tests.sh`）: **`python3` 必須**。

### 1-2. GitHub 公開対象インベントリ厳密照合（優先修正 ②）
- `evidence/round11_logs/manifest/github_publish_inventory.txt` を Round 11 実ファイル集合から再生成し、ヘッダ件数と行数一致・重複ゼロ・シンボリックリンクゼロ・パストラバーサルゼロ・除外ディレクトリゼロを検査。
- ローカル作業用ディレクトリ `.aistudio/` およびチャット添付画像ディレクトリ `public/` は **削除せずローカル保持** したまま、公開ツリー・クリーンエクスポート・Git ステージング対象からは完全除外。

### 1-3. 二段階セキュリティ監査（優先修正 ③：`scripts/security-audit.sh`）
- **第 1 段階（ワークスペース監査 `./scripts/security-audit.sh`）**:
  - `.gitignore` 必須ルール（20 パターン）網羅確認
  - 秘密情報ファイル名（`.env*`, `*.key`, `*.pem`, `*audit_key*`, `*.secret`, `audit/`）除外確認
  - シンボリックリンク・特殊ファイル（FIFO / socket / device）ゼロ確認
  - 公開対象全テキストファイルの秘密鍵・API トークンパターン走査
  - 廃止済み `deploy/cloudflare/pages/404.html` 不在確認
  - `github_publish_inventory.txt` との 1:1 完全一致照合
- **第 2 段階（Git ステージング監査 `./scripts/security-audit.sh --staged`）**:
  - `.git` 未初期化の作業ルートでは誤って `PASS` にせず **`GITHUB_STAGING_AUDIT_STATUS=BLOCKED`**（終了コード 20）を返却。
  - Git リポジトリ上では `git ls-files --stage -z` を用いて空白文字含むファイル名も安全に検証し、通常ファイル (`100644`/`100755`) 以外（シンボリックリンク `120000`・サブモジュール `160000`）・禁止ファイル・`git cat-file blob` 内の秘密情報・マニフェストとの 1:1 不一致を拒否。
- **Web UI 手動公開用ヘルパー (`--export-publish-dir DIR`)**: ワークスペース監査合格ファイルのみを安全な別ディレクトリへ書き出す機能を実装。

---

## 2. 検証・証跡結果（`evidence/round11_logs/`）

- **ビルドログ** (`evidence/round11_logs/build/build.log`): `make clean && make` 警告ゼロビルド、`./fvcalc --selftest` (`SUMMARY: PASS=2774 FAIL=0 BLOCKED=4`)。
- **統合検証スイート** (`evidence/round11_logs/tests/round11_test_suite.log`): `tests/run_round11_tests.sh` による Round 10 継承 `TEST-01`〜`TEST-27` ＋ Round 11 新規 `TEST-28`〜`TEST-42` の全 42 項目実行結果（全項目 PASS / FAIL=0 / BLOCKED=0）。
- **ワークスペース監査ログ** (`evidence/round11_logs/security/workspace_security_audit.log`): `WORKSPACE_SECURITY_AUDIT_STATUS=PASS`, `GITHUB_PUBLISH_INVENTORY_STATUS=PASS`, `SECRET_SCAN_STATUS=PASS`, `SYMLINK_SCAN_STATUS=PASS`, `GITHUB_STAGING_AUDIT_STATUS=NOT_RUN`。
- **隔離 Git ステージング監査＋クリーン再現ログ** (`evidence/round11_logs/security/staged_security_audit.log`, `evidence/round11_logs/environment/clean_clone_test.log`):
  - 実ルートは `.git` 未初期化のため `--staged` 実行時は正直に `BLOCKED` を返却（誤 PASS なし）。
  - 一時ディレクトリへクリーンエクスポート後、`git init -b main && git add .` を実行し `./scripts/security-audit.sh --staged` で `GITHUB_STAGING_AUDIT_STATUS=PASS`、さらに `git commit` → 別ディレクトリへ `git clone` → `./scripts/setup.sh` → `make` → `./fvcalc --selftest` → `start.sh`/`status.sh`/HTTP 計算・換算/`stop.sh` まで全再現完了。
- **凍結 19 ファイル SHA-256 照合** (`evidence/round11_logs/frozen/frozen_before.sha256` vs `frozen_after.sha256`):
  - `main.c` 〜 `bignum_x86_64.S` + `index.html` の **19/19 ファイルが完全一致（差分 0 バイト）**、Round 10 終了時点マニフェストとも 19/19 一致。

---

## 3. 公開状態・ライセンス判断・残余 BLOCKED 項目

| 項目 | 状態 | 詳細 |
| :--- | :--- | :--- |
| `ROUND11_IMPLEMENTATION_STATUS` | `PASS` | Python 3 整合・二段階監査・ドキュメント・`TEST-28`〜`TEST-42` 実装完了 |
| `ROUND11_TEST_STATUS` | `PASS` | `tests/run_round11_tests.sh` 42/42 PASS（`--selftest` 内外部ソルバー 4 件は正直に `BLOCKED`） |
| `ROUND11_SECURITY_STATUS` | `PASS` | 秘密情報 0 件・シンボリックリンク/FIFO 0 件・除外対象厳格分離 |
| `GITHUB_PUBLISH_TREE_STATUS` | `PASS` | `github_publish_inventory.txt` と 1:1 完全一致（`.aistudio/`・`public/` 除外確認済み） |
| `GITHUB_STAGING_AUDIT_STATUS` | `PASS (ISOLATED)` / `BLOCKED (ROOT)` | 隔離 Git 環境で `PASS` 実証済み。実ルートは `.git` 未作成のため `BLOCKED` |
| `LICENSE_PERMISSION_STATUS` | `UNDECIDED` | `LICENSE` 未決定保持（`ALL RIGHTS RESERVED`）— 公開前に開発者判断が必須 |
| `THIRD_PARTY_REUSE_STATUS` | `UNGRANTED` | 採用ライセンス確定まで第三者利用許諾なし |
| `PUBLICATION_READINESS_STATUS` | `READY_FOR_OWNER_DECISION` | 技術準備完了。オーナーによる `LICENSE` 決定・`Public / Private` 選択・手動 push 待ち |
