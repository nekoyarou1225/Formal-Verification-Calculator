# Formal Verification Calculator — 開発者向け GitHub 手動公開マニュアル

本書は、開発者ご自身が **Formal Verification Calculator** を手動で GitHub へ公開・リリース・継続更新するための手順書です。自動化ツールが勝手にお客様の代理で push や認証を行うことはありません。公開前の二段階監査（ワークスペース監査 ＋ Git ステージング監査）とライセンス判断を完了したうえで、以下の手順に沿って手動で実施してください。

---

## 0. 公開前の必須確認（事前ゲート）

公開操作の前に、以下を必ずローカル環境で確認してください。

1. **公開準備状態・ライセンス許可・第三者再利用の明確な区別**:
   - `SOURCE_PUBLICATION_STATUS`: GitHub 公開用の技術準備状態（ファイル・スクリプト・検証証跡）。
   - `LICENSE_PERMISSION_STATUS`: **`UNDECIDED`（ALL RIGHTS RESERVED）**。現在の `LICENSE` は意図的に未決定のまま保持されています。
   - `THIRD_PARTY_REUSE_STATUS`: **未許諾**。開発者が `LICENSE` を公開ライセンス（MIT / Apache-2.0 / GPLv3 等）へ書き換えるまで、第三者への複製・改変・再配布許諾は付与されていません。
   - 公開前に方針を確定するまでは、GitHub リポジトリを **Private** として作成することを強く推奨します。
2. **秘密情報・公開インベントリ事前監査（第 1 段階：ワークスペース監査）**:
   ```bash
   ./scripts/setup.sh
   ./scripts/security-audit.sh
   ```
   `WORKSPACE_SECURITY_AUDIT_STATUS=PASS`・`GITHUB_PUBLISH_INVENTORY_STATUS=PASS`・`SECRET_SCAN_STATUS=PASS`・`SYMLINK_SCAN_STATUS=PASS` を確認します（`evidence/round11_logs/manifest/github_publish_inventory.txt` と 1:1 で照合されます）。
3. **絶対にアップロードしてはいけないフォルダ・ファイル（公開禁止リスト）**:
   - `.aistudio/`（Google AI Studio 内部メタデータ）
   - `public/`（チャット添付スクリーンショット画像等）
   - `.env`, `.env.*`, `*.env`, `*.key`, `*.pem`, `*audit_key*`, `*.secret`
   - `audit/`, `audit_logs/`, `run/`, `*.pid`
   - ビルド済みバイナリ（`fvcalc`, `fvcalc_*`, `*.o`, `*.out`）
   - `deploy/cloudflare/state/`, `node_modules/`, `dist/`
   - ※ `.aistudio/` や `public/` はローカル作業環境（AI Studio 等）には残りますが、`.gitignore` および公開インベントリにより GitHub 公開ツリーからは厳格に分離されます。ローカル環境上の `.aistudio/` や `public/` を手動・自動を問わず削除する必要はありません。

---

## 1. GitHub リポジトリの作成（Web UI）

1. ブラウザで GitHub にサインインします。
2. 右上の「`+`」メニューから **New repository** を選択します。
3. **Repository name** を入力します（推奨: `formal-verification-calculator`）。
4. **Description** を入力します（推奨）:
   `C11 and x86-64 Assembly based formal verification calculator with arbitrary-precision arithmetic, independent V&V, SMT-LIB2/TLA+ generation, and cryptographic audit logging.`
5. **Public / Private** を選択します（`LICENSE` 確定と全公開確認が完了するまでは **Private** 推奨）。
6. **重要 — README / .gitignore / License の重複生成を避ける**:
   ローカル側にすでに `README.md`・`.gitignore`・`LICENSE` を用意しているため、GitHub の「Add a README file」「Add .gitignore」「Choose a license」は **すべてチェックを外した空リポジトリ** として **Create repository** をクリックしてください。

---

## 2. アップロード方式の選択（Web UI vs Git CLI）

| 比較項目 | 方式 B: Git CLI (`git push`)【推奨】 | 方式 A: Web ブラウザアップロード (`uploading an existing file`) |
| :--- | :--- | :--- |
| **対象規模・除外保証** | `.gitignore` ＋ `./scripts/security-audit.sh --staged` により誤混入を機械検査可能 | 隠しファイル `.aistudio` 等をそのままドラッグすると誤混入する危険がある |
| **安全な運用方法** | `git add .` 後、`git status --short` / `git diff --cached` / `--staged` 監査を実行 | 事前に `--export-publish-dir` で公開専用フォルダを作ってからアップロード |
| **推奨用途** | 初回公開・Release タグ運用・継続アップデートすべてに推奨 | Git CLI が使えない場合の代替手順 |

---

## 3. 公開方法 A：Git CLI による初回コミットと手動公開（推奨）

ローカルの作業ディレクトリで、**第 1 段階監査（ワークスペース）** と **第 2 段階監査（Git ステージング）** の両方を必ず通過させてから手動で push します。

```bash
# 1. 環境確認＋第 1 段階ワークスペース監査
./scripts/setup.sh
./scripts/security-audit.sh

# 2. Git 初期化（.git 未作成の場合）
git init -b main

# 3. ステージ前の対象確認（.aistudio/, public/, audit/, *.key, fvcalc, *.o が絶対に無いこと！）
git status --short

# 4. 公開対象をステージしてパス一覧を確認
git add .
git diff --cached --name-only

# 5. 第 2 段階監査：Git ステージング済みインデックスそのものを 1:1 検査（PASS 必須）
./scripts/security-audit.sh --staged
# ※ GITHUB_STAGING_AUDIT_STATUS=PASS と GITHUB_PUBLISH_INVENTORY_STATUS=PASS を確認！

# 6. 初回コミット（必要に応じ事前に LICENSE を採用ライセンスへ差し替えてコミット）
git commit -m "Initial public release preparation"

# 7. GitHub で作成した空リポジトリの HTTPS URL を紐づけ・開発者本人が手動 push
git remote add origin https://github.com/<YOUR_GITHUB_USER>/formal-verification-calculator.git
git push -u origin main
```
※ 認証を求められた場合はご自身のブラウザログインまたは Git Credential Manager 等で認証してください。パーソナルアクセストークン（`ghp_...` 等）をスクリプトやリポジトリ内ファイルへ絶対に書き込まないでください。

---

## 4. 公開方法 B：GitHub Web ブラウザ画面からの手動アップロード

Git CLI を使わずブラウザからアップロードする場合は、作業ディレクトリを直接ドラッグ＆ドロップせず、**必ず公開専用の一時フォルダへ承認済みファイルだけを書き出してから**アップロードしてください：

```bash
# ワークスペース監査をパスした公開承認ファイルだけを別フォルダへ書き出す（元の .aistudio/ や public/ には触れません）
./scripts/security-audit.sh --export-publish-dir ../fvcalc-github-upload
```

1. 生成された `../fvcalc-github-upload/` の中に `.aistudio/`, `public/`, `run/`, `audit/`, `*.key`, `fvcalc`, `*.o` が 1 つも入っていないことを確認します。
2. 空の GitHub リポジトリ画面で **uploading an existing file** をクリックします。
3. `../fvcalc-github-upload/` 内のファイル群をドラッグ＆ドロップします（フォルダ階層を維持するため 1 回でルート内容を投入）。
4. Commit message に `Initial upload` 等を入力し、**Commit changes** を押します。

---

## 5. 公開後のファイル確認・クリーン環境再現検証

1. GitHub 上のリポジトリ画面をブラウザで開き、トップに `README.md`・`Makefile`・`SECURITY.md`・`docs/USER_GUIDE_JA.md` 等が表示されていることを確認します。
2. **`deploy/cloudflare/pages/`** 内に `404.html` や `.env` が含まれていないこと、リポジトリ全体に `.aistudio/`・`public/`・`*.key`・`audit/` が存在しないことを目視確認します。
3. クリーンな別ディレクトリ（Ubuntu / Debian / Chromebook Linux 等）で取得・依存導入・再現確認を行います：
   ```bash
   sudo apt update && sudo apt install -y git build-essential python3
   git clone https://github.com/<YOUR_GITHUB_USER>/formal-verification-calculator.git
   cd formal-verification-calculator
   chmod +x scripts/*.sh scripts/*.py tests/*.sh
   ./scripts/setup.sh
   make
   ./fvcalc --selftest
   make verify
   ./scripts/start.sh
   ./scripts/status.sh
   ./scripts/stop.sh
   ```

---

## 6. Release 作成方法と ZIP 配布方法・バージョン管理

### 6-1. セマンティックバージョニングと Git タグ
```bash
git tag -a v1.0.0 -m "Release v1.0.0: self-hosting release"
git push origin v1.0.0
```

### 6-2. GitHub Releases での作成
1. GitHub リポジトリ右側の **Releases → Create a new release** を開きます。
2. **Choose a tag** で `v1.0.0` を選択、Release title を入力、`CHANGELOG.md` の変更点を記載して **Publish release** をクリックします。
3. 手動 ZIP を作成する場合も、公開専用ディレクトリから作成するか以下で必ず機密除外を行います：
   ```bash
   zip -r fvcalc-release.zip . \
     -x "*.env*" "*.key" "*.pem" "*audit_key*" "audit/*" "audit_logs/*" \
        "fvcalc" "fvcalc_*" "*.o" "*.out" "run/*" "*.pid" ".git/*" ".aistudio/*" "public/*" "node_modules/*" "dist/*" "deploy/cloudflare/state/*"
   ```

---

## 7. 公開後のアップデート手順

1. ローカルで変更を加えた後、`make verify`（`TEST-01`〜`TEST-42`）と `./scripts/security-audit.sh` を必ず実行します。
2. `CHANGELOG.md` および `evidence/round11_logs/manifest/github_publish_inventory.txt` を更新します。
3. `git status` → `git add .` → `./scripts/security-audit.sh --staged` を確認してから `git commit` と `git push` を手動実行します。

---

## 8. 万一秘密情報等を誤って push してしまった場合

GitHub 履歴からファイルを削除しただけでは、公開済み履歴やクローン先に過去の秘密鍵・トークンが残ります。
- **該当する監査鍵・API トークン・証明書は直ちに失効（Revoke）および新規再発行（Rotate）してください。**
- その後、リポジトリ履歴の書き換え（`git filter-repo` 等）またはリポジトリ再作成を実施してください。
