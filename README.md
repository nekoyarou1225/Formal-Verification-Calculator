# Formal Verification Calculator

**C11 + x86-64 GNU Assembly + HTML5/CSS3（Zero-JavaScript・外部ランタイム依存なし）** で実装された、形式検証・高精度科学計算・監査ログ一体型のローカルセルフホスト電卓サーバーです。

詳細な全 18 章の初心者向け解説は **[docs/USER_GUIDE_JA.md](docs/USER_GUIDE_JA.md)** を参照してください。GitHub 手動公開手順は **[docs/GITHUB_PUBLISHING_GUIDE_JA.md](docs/GITHUB_PUBLISHING_GUIDE_JA.md)** にまとめています。

---

## 主な機能

- **多倍長整数・厳密有理数エンジン（BigInt / BigRat）＋ IEEE 754 `float64` 独立 2 系統 V&V**：`0.1 + 0.2` のような浮動小数点誤差を `PRECISION_DRIFT` として検出し、厳密有理数 `3/10` を提示します。
- **x86-64 GNU Assembly 高速低レイヤー演算**：System V AMD64 ABI 準拠の多倍長加減算（`bignum_x86_64.S`）と SHA-256（`sha256_x86_64.S`）。
- **形式仕様・低レイヤーコード自動生成**：1 回の計算ごとに **SMT-LIB2**（`calc.smt2`）、**TLA+**（`FormalCalcSpec.tla`）、**C11**（`calc.c`）、**x86-64 ASM**（`calc.s`）を生成（※ 外部証明実行には別途 `z3` / `cvc5` / `tlc` が必要）。
- **50 キー Zero-JS UI & 629 ペア単位換算**：三角関数・対数・階乗・組合せ・SI 物理定数分類・9 系統 629 ペア単位換算（絶対零度境界検証含む）。
- **暗号学的監査ログ（`--audit-dir`, `--audit-key`）**：SHA-256 ハッシュ連鎖および RFC 2104 HMAC-SHA256 署名（改ざん・切り詰め・シンボリックリンク・他プロセスロックを Fail-Closed 検知）。

> **非依存原則**: Node.js 計算エンジン、npm ランタイム依存、JavaScript (`<script>`), 外部 CDN、外部 AI/Gemini API は一切使用しません。計算コア本体 (`./fvcalc`) は Python にも依存しません。

---

## 対応環境と必要条件（C11 本体 vs 補助スクリプト）

- **正式サポート OS / CPU**: **Linux x86-64 (AMD64)** — Ubuntu 22.04+ / Debian 12+ / Chromebook Linux (Crostini)
  - ※ ARM64 (`aarch64`)・macOS・Windows ネイティブ（非 WSL）は正式検証対象外です。Windows では WSL2 (Ubuntu x86-64) 上で実行してください。

| 対象コンポーネント | 必須ツール | 備考 |
| :--- | :--- | :--- |
| **C11 + x86-64 ASM コア本体**（`make`, `./fvcalc --selftest`, `./fvcalc` サーバー） | `gcc`, `as`, `ld` (GNU binutils), `make` | **Python 3 不要**（C11/ASM のみで完結） |
| **ライフサイクル・監査・自動検証スクリプト**（`scripts/setup.sh`, `start.sh`, `status.sh`, `security-audit.sh`, `tests/run_round10_tests.sh`, `tests/run_round11_tests.sh`） | `git`, **`python3`**, `bash`, POSIX コマンド | **`python3` 必須**（ポート疎通・HTTP 応答・秘密情報/マニフェスト監査に使用） |
| **任意・外部プローブ／形式検証ツール** | `curl`, `z3`, `cvc5`, `tlc` | 未導入でも本体ビルド・自己検証・サーバー稼働可能（未導入外部ソルバーは `BLOCKED` 表示） |

Ubuntu / Debian / Chromebook Linux での標準インストール手順：
```bash
sudo apt update
sudo apt install -y git build-essential python3
```
※ 疎通診断テストで `curl` も使う場合は `sudo apt install -y curl` を追加してください。

---

## クイックスタート（GitHub 取得 〜 起動・停止）

各ユーザーはご自身の PC の **`127.0.0.1:8080`** 上で独立したバックエンドを起動して利用します（開発者の中央サーバーや外部サーバーへ接続しません）。

```bash
# 1. リポジトリを取得して移動
git clone https://github.com/<OWNER>/formal-verification-calculator.git
cd formal-verification-calculator

# 2. 実行権限付与と環境診断（gcc/as/ld/make/git/python3 を検査）
chmod +x scripts/*.sh scripts/*.py tests/*.sh
./scripts/setup.sh

# 3. ビルド（PIE / RELRO / FORTIFY 有効のセキュリティ強化ビルド）
make
# （または ./scripts/build.sh）

# 4. 内蔵自己検証テスト（2,774 項目 PASS, 外部ソルバー未導入項目は正直に BLOCKED 表示）
./fvcalc --selftest

# 5. ローカルサーバー起動（既定: 127.0.0.1:8080）
./scripts/start.sh
```

起動ログに `SERVER_READY` が表示されたら、同じ PC のブラウザで以下を開きます：

```text
http://127.0.0.1:8080
```

### 状態確認・停止・アンインストール
```bash
./scripts/status.sh    # 実行ファイル・PID実体・ポート・実 HTTP 200 応答を確認
./scripts/stop.sh      # PID と実行ファイル名を確認して対象プロセスだけを安全停止
./scripts/uninstall.sh # ドライラン確認（--apply でビルド物のみ削除、audit/ と *.key は保持）
```

ポート変更や監査オプション指定例（詳細は [docs/USER_GUIDE_JA.md](docs/USER_GUIDE_JA.md) 第 7・10 章）：
```bash
./scripts/start.sh --port 8090
./scripts/start.sh --audit-dir ./audit --audit-key ~/.fvcalc_keys/audit.key
```

---

## 検証・回帰テスト・公開前監査

```bash
make verify                        # Round 11 総合検証（TEST-01〜TEST-42）
./scripts/security-audit.sh        # 公開対象インベントリ・秘密情報・シンボリックリンク・.gitignore 監査
./scripts/security-audit.sh --staged # Git ステージ済みインデックスの 1:1 公開監査（git add 後）
./scripts/build.sh --san           # ASan + UBSan 検証ビルド（/tmp/fvcalc_san 生成）
```

---

## トラブルシューティング早見

- **`gcc: command not found` / `make: command not found` / `python3: command not found`**: `sudo apt update && sudo apt install -y git build-essential python3` を実行。
- **`Connection refused` / `127.0.0.1 で接続が拒否されました`**: `./fvcalc` サーバーが停止しています。`./scripts/status.sh` で確認後 `./scripts/start.sh` を実行してから `http://127.0.0.1:8080` を開いてください。
- **`Address already in use` / `PORT_IN_USE`**: `./scripts/stop.sh` で既存を停止するか、`./scripts/start.sh --port 8090` で別ポートを指定してください。
- **`HTTP 404` on `/op` or `/convert` / `HTTP 405` on `OPTIONS`**: `/` 以外の GET は 404、`GET`/`POST` 以外は 405 を返す仕様通りです。トップ `/` からフォーム操作してください。

---

## セキュリティ

- **ローカル専用バインド**: 初期状態では `127.0.0.1` のみにバインドします。TLS・認証・ネットワーク制限なしで `0.0.0.0` へ外部公開しないでください。
- **秘密情報管理**: `.env*`, `*.key`, `*.pem`, `*audit_key*`, `audit/`, `fvcalc`, `*.o`, `run/`, `public/`, `.aistudio/` は `.gitignore` で除外しています。
- 脆弱性報告・脅威モデル境界・鍵ローテーション方針は **[SECURITY.md](SECURITY.md)** を参照してください。

---

## 公開・ライセンス状態（明確な区別）

| 状態区分 | 現在の状態 | 説明 |
| :--- | :--- | :--- |
| `SOURCE_PUBLICATION_STATUS` | **技術準備完了（手動公開待ち）** | GitHub 配布構成・スクリプト・インベントリ・二段階監査は整備済み（自動 push は行いません） |
| `LICENSE_PERMISSION_STATUS` | **`UNDECIDED`（ALL RIGHTS RESERVED）** | `LICENSE` は意図的に未決定のまま保持されています |
| `THIRD_PARTY_REUSE_STATUS` | **未許諾（UNGRANTED）** | 開発者が `LICENSE`（MIT / Apache-2.0 / GPL 等）を決定・置換するまで、第三者への複製・改変・再配布は許可されていません |
| **公開可視性（Public / Private）** | **オーナー判断待ち** | ライセンス確定前は GitHub 上でも Private 作成を推奨（詳細は [LICENSE](LICENSE) および [docs/GITHUB_PUBLISHING_GUIDE_JA.md](docs/GITHUB_PUBLISHING_GUIDE_JA.md)） |

---

## ドキュメント一覧

- **[docs/USER_GUIDE_JA.md](docs/USER_GUIDE_JA.md)** — 初心者向け全 18 章 完全操作マニュアル
- **[docs/GITHUB_PUBLISHING_GUIDE_JA.md](docs/GITHUB_PUBLISHING_GUIDE_JA.md)** — 開発者向け GitHub 手動公開手順書
- **[SECURITY.md](SECURITY.md)** — セキュリティポリシー・鍵運用・脅威モデル
- **[CONTRIBUTING.md](CONTRIBUTING.md)** — 開発規約・アーキテクチャ境界
- **[CHANGELOG.md](CHANGELOG.md)** — Round 1〜Round 11 変更履歴
- **[docs/reports_round11/round11_release_security_readiness.md](docs/reports_round11/round11_release_security_readiness.md)** — Round 11 公開準備・セキュリティ監査・クリーン再現総合報告書
- **[docs/reports_round10/round10_github_release_readiness.md](docs/reports_round10/round10_github_release_readiness.md)** — Round 10 公開準備総合検証報告書
