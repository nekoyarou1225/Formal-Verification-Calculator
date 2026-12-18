# Formal Verification Calculator — 完全操作マニュアル

本マニュアルは、**Formal Verification Calculator** を GitHub 等からご自身の Linux x86-64 環境へ取得し、ビルド・自己検証・ローカルサーバー起動・ブラウザ操作・監査運用・トラブルシューティング・安全な保守・アンインストールまでを一貫して実施するための完全手順書です。

---

## 第1章：Formal Verification Calculatorとは

### 1-1. ソフトウェアの概要と主な機能
**Formal Verification Calculator** は、単なる数値電卓ではなく、「計算結果が数学的・形式的仕様に照らして正しいか」を **1 回の計算ごとに検証し、監査証跡付きで提示する形式検証・科学計算システム** です。

主な機能：
- **厳密有理数＋多倍長整数計算（任意精度分数 / BigInt・BigRat）** と **IEEE 754 `float64`** の独立 2 系統交差検証（V&V）
- **50 キー構成の科学関数・定数・メモリ電卓 UI**（三角関数 `RAD`/`DEG`、対数、指数、平方根・立方根、階乗、順列 `nPr`、組合せ `nCr`、最大公約数 `gcd`、最小公倍数 `lcm`、`floor`/`ceil`/`hypot` 等）
- **9 系統・629 ペアの単位換算エンジン**（絶対零度境界検証を含む厳密有理数換算）
- **形式仕様および実行コードの自動生成**（SMT-LIB2 仕様、TLA+ 仕様、C11 ソース、x86-64 アセンブリ）
- **暗号学的監査ログ**（x86-64 アセンブリ製 SHA-256 ハッシュ連鎖＋ `--audit-key` 指定時の RFC 2104 HMAC-SHA256 署名）

### 1-2. C11 と x86-64 GNU Assembly の役割
- **C11 コア (`main.c`, `calc.c`, `bignum.c`, `consts.c`, `units.c`, `codegen.c`, `session.c`, `http.c`, `keys.c`)**:
  数式字句解析・AST 構築・V&V 比較・形式仕様/コード生成・HTTP/1.1 非同期 `poll()` サーバー・セッション管理・HTML5/CSS3 サーバーサイドレンダリング（SSR）を担当します。
- **x86-64 GNU Assembly (`bignum_x86_64.S`, `sha256_x86_64.S`)**:
  多倍長整数のキャリー/ボロー伝播加減算および高速 SHA-256 圧縮関数を System V AMD64 ABI 準拠の機械語で実装しています。

### 1-3. Zero-JavaScript 設計とサーバーの仕組み
本ソフトウェアのブラウザ UI には **JavaScript (`<script>`・インラインイベントハンドラ・`javascript:` URL) を一切使用していません**。
- ブラウザ上のキーや `=` ボタン、単位換算ボタンを押すと、純粋な HTML `<form method="post">` 送信によって、**ご自身の PC 上の `http://127.0.0.1:8080` に待受中の C11 サーバー (`fvcalc`)** へリクエストが送られます。
- C11 サーバーが計算・形式検証・監査記録を実行し、完全な検証結果ページと右ペイン 6 タブを SSR HTML として返却します。
- そのため、ブラウザ単体で `.html` ファイルを開いただけ（`fvcalc` 未起動状態）では計算を実行できません。必ず自分の PC 上で `fvcalc` サーバーを起動して接続します。

---

## 第2章：必要な動作環境

### 2-1. 正式サポート OS・CPU
- **対応 OS（検証済み）**: Linux（Ubuntu 22.04+ / Debian 12+ / Chromebook Linux [Crostini] 等の POSIX 準拠 Linux 環境）
- **対応 CPU**: **x86-64 (AMD64)** 専用
  - 注意：`bignum_x86_64.S` および `sha256_x86_64.S` が x86-64 専用アセンブリであるため、ARM64 (`aarch64` / Raspberry Pi / Apple Silicon ネイティブ) や 32bit x86 ではそのままビルドできません。
- **未検証 OS について**: Windows ネイティブ（非 WSL）および macOS は現時点で正式サポート・動作検証の対象外です。Windows 上で利用する場合は WSL2 上の Ubuntu (x86-64) を使用してください。

### 2-2. 必要なコンパイラ・ツール・リソース
- **C11 + x86-64 ASM コア本体の必須ツール（計算実行自体は Python 不要）**:
  - `gcc`（C11 対応）
  - `as`（GNU Assembler / binutils）
  - `ld`（GNU Linker / binutils）
  - `make`（GNU Make）
- **ライフサイクル・公開前監査・自動検証スクリプトの必須ツール（`setup.sh` / `start.sh` / `status.sh` / `security-audit.sh` / `tests/` で使用）**:
  - `git`
  - `python3`（ポート疎通・HTTP 応答確認・秘密情報スキャン・公開インベントリ照合に使用）
  - 標準 POSIX ツール（`bash`, `sha256sum` 等）
- **外部任意ツール（未導入でも本体動作可能）**: `curl`（補助診断プローブ用）, `z3`, `cvc5`（SMT-LIB2 ソルバー）, `tlc`（TLA+ モデル検査器）
- **メモリ・ストレージ・ネットワーク要件**:
  - **メモリ**: 通常稼働時 RSS 約 5〜36 MB 程度（1,000 セッション負荷試験でも約 35.8 MB 実績）。確認コマンド: `free -h` または `grep -E 'MemTotal|MemAvailable' /proc/meminfo`
  - **ストレージ**: ソース＋ビルド生成物で数十 MB 程度、監査ログを永続化する場合は運用期間に応じた空き容量が必要。確認コマンド: `df -h .`
  - **ネットワーク**: 初回 `git clone` 時のみ GitHub への HTTPS 通信が必要。ビルド・自己検証・ローカル計算サーバー運用は **完全オフライン（`127.0.0.1` ループバックのみ）** で完結します。

---

## 第3章：インストール

### 3-1. 依存ツールのインストール（Ubuntu / Debian / Chromebook Linux）
ターミナルを開き、以下を実行してください（自動インストールは行われないため、利用者ご自身が実行します）。

```bash
sudo apt update
sudo apt install -y git build-essential python3
```
※ `build-essential` により `gcc`, `as`, `ld` (GNU binutils), `make`, 標準 C ヘッダ (`libc6-dev`) が一括で導入されます。`python3` は `./scripts/setup.sh`, `start.sh`, `status.sh`, `security-audit.sh` および検証スイートの実行に必須です（計算コア `./fvcalc` 自体は C11/ASM のみで動作します）。HTTP 手動疎通テスト用に `curl` が未導入の場合は `sudo apt install -y curl` も追加してください。

### 3-2. GitHub からの取得とディレクトリ構成確認
1. GitHub 上の本リポジトリページを開き、「Code」ボタンから **HTTPS URL**（例: `https://github.com/<OWNER>/formal-verification-calculator.git`）をコピーします。
2. ターミナルでクローンして移動します：

```bash
git clone https://github.com/<OWNER>/formal-verification-calculator.git
cd formal-verification-calculator
ls -la
```

主要ファイル・ディレクトリ構成：
- `main.c`, `calc.c`, `bignum.c`, `consts.c`, `units.c`, `codegen.c`, `session.c`, `http.c`, `keys.c`（C11 実装）
- `sha256_x86_64.S`, `bignum_x86_64.S`（x86-64 GNU Assembly モジュール）
- `*.h`（各モジュールのヘッダ）
- `Makefile`（ビルド・検証・起動の統一入口）
- `scripts/`（`setup.sh`, `build.sh`, `start.sh`, `stop.sh`, `status.sh`, `uninstall.sh`, `security-audit.sh` 等）
- `tests/`（自動検証スイート `run_round10_tests.sh` / `run_round11_tests.sh`）
- `docs/`（本マニュアル `USER_GUIDE_JA.md`, GitHub 公開手順 `GITHUB_PUBLISHING_GUIDE_JA.md`, 各ラウンド報告書）
- `deploy/`（ローカル HTML・Linux systemd 例・Cloudflare 分離用設定）
- `evidence/`（検証ログ・ハッシュ証跡）

---

## 第4章：初回セットアップ

ビルド前に環境診断スクリプトを実行し、OS・CPU・コンパイラ・空き容量・権限を確認します。

```bash
chmod +x scripts/*.sh scripts/*.py tests/*.sh
./scripts/setup.sh
```

- すべて揃っていれば最後に `SETUP_STATUS=PASS (Linux x86-64 build + lifecycle/audit environment ready)` と表示されます。
- ツール不足時は、`[MISSING]` 項目と `sudo apt update && sudo apt install -y git build-essential python3` の案内が表示されて終了します（スクリプトが勝手に `sudo` を実行することはありません）。
- 作業ディレクトリの書き込み権限エラーが出た場合は、`ls -ld .` で所有者とパーミッションを確認してください。

---

## 第5章：ビルド方法

### 5-1. `make` または `build.sh` による推奨ビルド（セキュリティ強化版）
以下のいずれかを実行します（内部で PIE / RELRO / `-fstack-protector-strong` / `-D_FORTIFY_SOURCE=3` / `-Wall -Wextra -Werror -pedantic` を有効化します）。

```bash
make
```
または：
```bash
./scripts/build.sh
```

### 5-2. GCC 直接ビルドコマンド
手動でコンパイルする場合：
```bash
# セキュリティ強化ビルド（推奨）
gcc -std=c11 -D_POSIX_C_SOURCE=200809L -Wall -Wextra -Werror -pedantic -O2 -ffp-contract=off \
  -fstack-protector-strong -D_FORTIFY_SOURCE=3 -fPIE -pie -Wl,-z,relro,-z,now \
  main.c http.c session.c calc.c codegen.c bignum.c consts.c units.c keys.c \
  sha256_x86_64.S bignum_x86_64.S -lm -o fvcalc
```
ASan / UBSan でメモリ検査ビルドを行う場合は `./scripts/build.sh --san` を実行します（`/tmp/fvcalc_san` を生成）。

### 5-3. ビルド後の確認
```bash
ls -lh ./fvcalc
```
`fvcalc` が生成され実行権限が付与されていればビルド成功です。警告が出た場合は `-Werror` により停止するため、第12章を参照して環境差異を確認してください。

---

## 第6章：自己検証

ビルド完了後、必ず内蔵自己検証テストを実行します。

```bash
./fvcalc --selftest
```
（または `make selftest`）

- **`PASS`**: `NDEBUG` に依存しない検証アサーションを通過した項目です。通常時は **合計 2,774 項目（Baseline 2,632 + Round 3: 42 + Round 4: 65 + Round 5: 35）** が `PASS`・`FAIL=0` になります。
  - x86-64 多倍長加減算 / NIST SHA-256 ベクトル / RFC 4231 HMAC-SHA256
  - 独立 2 系統 V&V（整数・有理数・三角関数・定義域エラー遮断）
  - 629 ペア単位換算・絶対零度境界
  - 生成 C11 / ASM のコンパイル実行比較
  - `--audit-dir` / `--audit-key` 改ざん・ロック・シンボリックリンク Fail-Closed 検査
  - HTTP/1.1 厳格パーサー・XFF 検証・レート制限
- **`FAIL`**: 1 件でも失敗した場合はバイナリが正しく動作していないため、サーバーを起動せず原因を解消してください。
- **`BLOCKED`**: `clang`, `z3`, `cvc5`, `tlc` などの **外部ツールが環境未導入の場合に表示**されます（例: `BLOCKED=4`）。これは内部計算や形式仕様生成の失敗ではなく、外部実行ツールの不在を捏造せず正直に報告している状態です。

---

## 第7章：サーバー起動

### 7-1. `start.sh` による起動（基本）
```bash
./scripts/start.sh
```
既定では **`127.0.0.1:8080`** のみにバインドしてバックグラウンド起動します。PID は `run/fvcalc-8080.pid`、標準出力ログは `run/fvcalc-8080.log` に保存され、`GET http://127.0.0.1:8080/` が HTTP `200 OK` を返したことを確認した上で `SERVER_READY` を表示します。

### 7-2. ポート変更・フォアグラウンド起動・監査オプション指定
```bash
# 別ポート（例: 8090）で起動
./scripts/start.sh --port 8090

# フォアグラウンドで直接起動してログを画面表示
./scripts/start.sh --foreground --port 8080

# 永続監査ログ + HMAC 署名鍵を有効にして起動（鍵管理は第10章参照）
./scripts/start.sh --audit-dir ./audit --audit-key ~/keys/fvcalc_audit.key --port 8080
```
- **`127.0.0.1` の意味**: 「ご自身のこの PC 内部だけ」を意味するループバックアドレスです。開発元のサーバーや外部の PC へ接続するものではありません。`--bind 0.0.0.0` のような外部公開バインドは既定で拒否されます（TLS なしでの直接露出防止）。

---

## 第8章：ブラウザでの利用

1. サーバーが `SERVER_READY` になったら、同じ PC のブラウザ（Chrome / Firefox 等）のアドレスバーへ以下を入力します。
   - **推奨アクセス先**: `http://127.0.0.1:8080`
   - ※ `index.html` をファイルとして直接開いた場合も `http://127.0.0.1:8080/op` へ送信しますが、上記の URL へ直接アクセスするとセッション ID (`sid`) が最初から引き継がれ、右ペインの 6 タブや履歴・メモリ機能が即座に利用できます。
2. **電卓操作（左ペイン）**:
   - **数式入力欄**: 直接式（例: `0.1 + 0.2` や `sin(pi / 6)`）を入力して Enter または `=` ボタンで形式検証を実行します。
   - **角度モード・表示形式**: `RAD` / `DEG` 切替、表示形式（`Normal` / `Sci` / `Eng`）、表示桁数（`6` / `10` / `15` / `17`）を選択できます。
   - **検証プリセット**: `0.1 + 0.2`, `1 / 0`, `sin(pi / 6)`, `sqrt(2)`, `6.022e23 * 2`, `7 % -3` をワンクリックで検証できます。
   - **50 キーのキーパッド**: 基本キーパッド・科学関数キーパッド・メモリ／モードキー（`2nd` 切替で逆三角関数・双曲線関数・`log2`・`gcd`・`lcm`・`ncr`・`npr`・`floor`・`ceil` 等を利用可能）を備えています。
   - **物理定数一覧 / 単位換算（折りたたみセクション）**: クリックして開き、カテゴリ（長さ・質量・時間・温度等 9 系統・629 ペア）を選んで「単位を換算して形式検証を実行」を押すと `/convert` へ送信されます。
   - **セッションと計算履歴**: セッションはサーバーメモリ内に保持され、過去の計算履歴から「再利用」ボタンで式を呼び出せます。
3. **検証結果の確認（画面左下サマリー＋右ペイン 6 タブ）**:
   - ステータスバッジ：`PASS`（厳密一致）、`PRECISION_DRIFT`（浮動小数点誤差を検出し厳密有理数を採用）、`FLOAT_ONLY`（無理数・超越関数のため `float64` 近似値表示）、`FAIL_CLOSED_BLOCKED`（ゼロ除算や定義域外・構文不正を安全に遮断）。

---

## 第9章：形式検証機能

計算のたびに右ペインの 6 タブで以下を確認できます。
- **V&V 比較タブ**: AST（抽象構文木）解析結果、**系統A（IEEE 754 `float64`）** と **系統B（BigInt/BigRat 厳密有理数）** の両結果を並べて比較し、誤差（例: `0.1 + 0.2` で `float64` は `0.30000000000000004`、有理数は `3/10 = 0.3`）を可視化します。
- **SMT-LIB2 タブ**: 入力式に対応する SMT-LIB2 形式仕様を自動生成し、`calc.smt2` として保存できます。
- **TLA+ タブ**: 状態遷移仕様 `FormalCalcSpec.tla` を自動生成し、保存できます。
- **C11 コード / x86-64 ASM タブ**: 同等演算の C11 ソース (`calc.c`) と Intel 構文 x86-64 アセンブリ (`calc.s`) を生成します。
- **重要な区別（仕様生成と外部証明）**:
  Web アプリ単体では **「仕様ファイルおよびコードの生成（`SPEC_GENERATED_ONLY`）」** までを行います。実際に SMT ソルバー（`z3` / `cvc5`）やモデル検査器（`tlc`）で数学的証明・モデル検査を実行するには、保存した `.smt2` / `.tla` ファイルを外部ツールへ入力して実行してください。未導入の外部ツールを実行せずに「証明済み」と表示することはありません。

---

## 第10章：監査機能

### 10-1. ハッシュ連鎖のみ（`--audit-dir` 指定）と HMAC 署名付き（`--audit-key` 追加）の違い
- `--audit-dir` のみ指定時：各計算エントリを x86-64 ASM 製 **SHA-256** で前のエントリと連鎖させて保存します。偶発破損や一部行の改変は検知できますが、ファイル書き込み権限を持つ攻撃者が先頭から全ハッシュを再計算した場合の偽造は防げません。
- `--audit-key <KEY_FILE>` を併用時：SHA-256 上の **RFC 2104 HMAC-SHA256** で各エントリ（JSON・ハッシュ・セッション ID ハッシュ）に署名し、改ざん・別セッション差し替えを起動時および UI 上の「監査ログ検証」で厳格に検知します（Fail-Closed）。

### 10-2. 秘密鍵の生成・保管・起動例
> **警告：監査用の秘密鍵（`*.key`）や実際の監査ログ（`audit/`）を絶対に GitHub や公開アーカイブへアップロード・コミットしないでください。**

```bash
# 1. --audit-dir とは別の安全なディレクトリに鍵を作成（32〜256 バイト・全ゼロ不可・0400）
mkdir -m 0700 -p ~/.fvcalc_keys
head -c 32 /dev/urandom > ~/.fvcalc_keys/audit.key
chmod 0400 ~/.fvcalc_keys/audit.key

# 2. 監査ログ用ディレクトリを作成（0700）
mkdir -m 0700 -p ./audit

# 3. 起動
./scripts/start.sh --audit-dir ./audit --audit-key ~/.fvcalc_keys/audit.key
```
- **必須要件**: 鍵は通常ファイル（シンボリックリンク不可）、実行ユーザー所有、権限 `0400` または `0600`、`--audit-dir` の外側にあること。
- **バックアップと鍵紛失時の注意**: `--audit-key` を紛失すると既存ログの HMAC 検証が通りません。安全なオフライン媒体へ保管してください。万一鍵が漏えいした場合は、直ちに既存鍵を破棄し、新しい鍵と新しい `--audit-dir` へ切り替えてローテーションしてください。
- **既知の限界（ロールバック）**: 追記専用外部ストレージを持たない単一ホスト構成では、攻撃者が過去の有効なログファイル全体（より古い短い状態）へ丸ごと巻き戻すロールバック攻撃自体は検知できません（`ROLLBACK_NOT_DETECTED`）。

---

## 第11章：サーバー停止・再起動

- **状態確認**:
  ```bash
  ./scripts/status.sh
  ```
  実行ファイルの有無・PID の実体（`fvcalc` かどうか）・待受ポート・`GET /` の実 HTTP 200 応答を確認し、すべて正常な場合のみ `BACKEND_STATUS=BACKEND_READY` を返します。
- **停止**:
  ```bash
  ./scripts/stop.sh
  ```
  `run/fvcalc-8080.pid` の PID と `/proc/<PID>/comm` が `fvcalc` であることを確認した上で対象プロセスのみを安全に終了します（PID 再利用による他プロセス誤停止を防止）。
- **再起動**:
  ```bash
  ./scripts/stop.sh && ./scripts/start.sh
  ```
- **二重起動とポート競合**: すでに `start.sh` で同一ポートが起動中の場合は `ALREADY_RUNNING`、他プロセスが同じポートを使用中の場合は `PORT_IN_USE` として安全に停止します。

---

## 第12章：トラブルシューティング

| 症状・エラー | 主な原因 | 診断コマンド | 解決方法 |
| :--- | :--- | :--- | :--- |
| `gcc: command not found` | GCC 未導入 | `./scripts/setup.sh` / `which gcc` | `sudo apt update && sudo apt install -y build-essential` |
| `make: command not found` | GNU Make 未導入 | `which make` | `sudo apt update && sudo apt install -y build-essential` |
| `Permission denied` | スクリプトの実行権限不足、またはディレクトリ権限不足 | `ls -l scripts/ ./` | `chmod +x scripts/*.sh scripts/*.py tests/*.sh` |
| `Address already in use` / `PORT_IN_USE` | 指定ポート（既定 8080）が他プロセスに使用中 | `./scripts/status.sh --port 8080` | `./scripts/stop.sh` で既存を止めるか、`./scripts/start.sh --port 8090` で別ポートを使用 |
| `Connection refused` / `127.0.0.1 で接続が拒否されました` | サーバー未起動のままブラウザからアクセスした、または別ポートで起動中 | `./scripts/status.sh` | `./scripts/start.sh` で `SERVER_READY` を確認してから `http://127.0.0.1:8080` を開く |
| `HTTP 400 Bad Request` | フォームサイズ超過・NUL文字・不正な XFF ヘッダ・不正リクエスト | `cat run/fvcalc-8080.log` | 正しいエンコード・通常の UI フォームから送信する |
| `HTTP 404 Not Found` | `GET /op` や `GET /convert` など存在しない GET パスへ直接アクセスした | `curl -i http://127.0.0.1:8080/` | ブラウザでは必ずトップ `/` にアクセスし、`/op`・`/convert` はフォームからの POST のみ使用する |
| `HTTP 405 Method Not Allowed` | `PUT`・`DELETE`・`OPTIONS` 等、許可外 HTTP メソッドを送信 | `curl -i -X OPTIONS http://127.0.0.1:8080/op` | 仕様通り（`GET` と `POST` のみ許可）であり異常ではありません |
| `HTTP 500` / `503` | 同時接続上限超過・タイムアウト・メモリ不足 | `./scripts/status.sh` / `tail run/fvcalc-8080.log` | リクエスト集中を避け、サーバー状態を確認する |
| ビルド失敗 | 非 x86-64 CPU または古いコンパイラ・パッケージ不足 | `./scripts/setup.sh` / `uname -m` | Linux x86-64 環境で `build-essential` を導入して `make clean && make` |
| 自己検証失敗 (`FAIL`) | 生成バイナリ破損・環境異常 | `./fvcalc --selftest` | `make clean && make` で再ビルドし、必要に応じ `./scripts/build.sh --san` で確認 |
| 監査鍵エラー (`KEY_INVALID` / `KEY_MISSING` / `TAMPER_DETECTED`) | 鍵のパーミッション違反・`--audit-dir` 内配置・鍵未指定・ログ改ざん | `ls -l ~/.fvcalc_keys/audit.key` | `chmod 0400`、長さ 32〜256 バイト（非全ゼロ）、`--audit-dir` 外配置、正しい鍵の一致を確認 |
| メモリ不足 (`Out of memory`) | システム空きメモリ枯渇 | `free -h` | 不要プロセスを終了して空きメモリを確保してから起動 |
| 未対応アーキテクチャ (`UNSUPPORTED_ARCH`) | ARM64 (`aarch64`) 等 x86-64 以外の CPU | `uname -m` | 本リリースは x86-64 専用のため、x86-64 の Linux 環境で実行してください |

---

## 第13章：セキュリティ

- **ローカルバインドの徹底**: 既定の `127.0.0.1` のみにバインドし、ルーターやファイアウォールの内側で使用してください。**平文 HTTP のまま `0.0.0.0` でインターネットや LAN へ公開しないでください。**
- **外部からアクセスさせる場合**: 必ず nginx 等のリバースプロキシによる HTTPS (TLS) 終端、認証・IP 制限、および単一信頼プロキシ時のみの `--trusted-proxy` 設定（IPv4 限定）を実施してください。
- **秘密鍵と監査ログの管理**: `*.key`, `*.pem`, `audit/` は Git に絶対に含めず、`0400` / `0700` で保護してください。
- **信頼できないソース・更新**: 公式リポジトリから `git clone` し、ビルド後に必ず `./fvcalc --selftest` を実行してください。脆弱性報告手順はリポジトリ直下の `SECURITY.md` を参照してください。

---

## 第14章：アップデート方法

既存の監査ログ（`audit/`）や鍵（外部保管）を上書きしないよう、以下の順で安全に更新します。

```bash
# 1. サーバーを停止
./scripts/stop.sh

# 2. 更新前の状態確認（未追跡の監査ログ・鍵は .gitignore で保護される）
git status

# 3. 更新を取得（ローカルの監査ログや鍵には触れません）
git pull --ff-only

# 4. 再ビルド・自己検証・再起動
make clean && make
./fvcalc --selftest
./scripts/start.sh
```
※ `./audit/` と鍵ファイルは必ず別途バックアップを取った上でアップデートしてください。

---

## 第15章：アンインストール

### 15-1. ビルド生成物のみの安全な削除（監査ログ・鍵を完全保全）
```bash
# 削除予定の確認（ドライラン）
./scripts/uninstall.sh

# サーバー停止＋実行バイナリ (fvcalc)・*.o・run/ のみ削除（audit/ と *.key は保持）
./scripts/uninstall.sh --apply
```

### 15-2. ソースディレクトリも含めて削除する場合
1. まず `./scripts/stop.sh` でサーバーを停止します。
2. `audit/` や `*.key` がディレクトリ内にある場合は**先に安全な別場所へ退避**してください。
3. `./scripts/uninstall.sh --apply --remove-source` は確認文字列 `DELETE SOURCE` の入力を必須とし、かつ `audit/`・`audit_logs/`・`*.key`・`*.pem` は自動除外して削除します。

---

## 第16章：FAQ

- **Q1. `index.html` をクリックしただけで計算できますか？**
  A. いいえ。JavaScript を使わない設計のため、計算を実行する C11 バックエンド（`./scripts/start.sh`）を同じ PC で起動しておく必要があります。起動後は `http://127.0.0.1:8080` から利用できます。
- **Q2. `--selftest` で `[BLOCKED] z3 / cvc5 / tlc not installed` と出ましたが異常ですか？**
  A. 異常ではありません。外部の SMT ソルバーやモデル検査器が未導入なだけであり、内蔵 2,774 項目の C11/ASM/V&V/監査テストは `PASS` しています。
- **Q3. `0.1 + 0.2` で `PRECISION_DRIFT` と表示されるのはバグですか？**
  A. バグではなく正常機能です。系統 A (`float64`) で生じる 2 進浮動小数点誤差 (`0.30000000000000004`) を検出し、系統 B（厳密有理数 `3/10 = 0.3`）が勝ったことを明示しています。
- **Q4. `LICENSE` がまだ MIT 等になっていないのはなぜですか？**
  A. 本番公開時に開発者ご本人が公開ライセンスを選択する設計になっているためです。

---

## 第17章：コマンド早見表

| 目的 | コマンド |
| :--- | :--- |
| 依存ツール導入（Ubuntu/Debian） | `sudo apt update && sudo apt install -y git build-essential python3` |
| 公開リポジトリ取得 | `git clone https://github.com/<OWNER>/formal-verification-calculator.git && cd formal-verification-calculator` |
| 初回権限付与 | `chmod +x scripts/*.sh scripts/*.py tests/*.sh` |
| 環境診断 | `./scripts/setup.sh` |
| ビルド（推奨強化ビルド） | `make` または `./scripts/build.sh` |
| 自己検証 | `./fvcalc --selftest` または `make selftest` |
| ローカルサーバー起動（既定 8080） | `./scripts/start.sh` または `make run` |
| ポート指定・監査付き起動 | `./scripts/start.sh --port 8090 --audit-dir ./audit --audit-key ~/.fvcalc_keys/audit.key` |
| サーバー状態確認（HTTP実応答含む） | `./scripts/status.sh` または `make status` |
| サーバー安全停止 | `./scripts/stop.sh` または `make stop` |
| ブラウザアクセス先 | `http://127.0.0.1:8080` |
| セキュリティ事前スキャン | `./scripts/security-audit.sh`（Git ステージ後は `./scripts/security-audit.sh --staged`） |
| 全自動検証スイート実行 | `make verify` または `bash tests/run_round11_tests.sh` |
| アップデート | `./scripts/stop.sh && git pull --ff-only && make clean && make && ./fvcalc --selftest && ./scripts/start.sh` |
| アンインストール（ビルド物削除） | `./scripts/uninstall.sh --apply` |

---

## 第18章：既知の制約

1. **対応アーキテクチャの限定**: x86-64 GNU Assembly (`sha256_x86_64.S`, `bignum_x86_64.S`) を使用するため Linux x86-64 専用です。ARM64 / Windows ネイティブ / macOS では未検証・未対応です。
2. **外部ソルバー検証**: 本体は SMT-LIB2 / TLA+ 仕様および C11 / ASM コードを「生成」します。実際のソルバー実行証明は外部に `z3` / `cvc5` / `tlc` 等を導入して実行する必要があります。
3. **Zero-JS ブラウザ操作の制約**: クライアントサイド JS を使わないため、キーパッド 1 クリックごとに POST リクエストでサーバーへ遷移します。サーバー未起動時は計算できません。
4. **リバースプロキシ / IPv6 XFF の制約**: `--trusted-proxy` は単一の信頼済み IPv4 プロキシからのみ X-Forwarded-For を検証する仕様であり、多段プロキシチェーンおよび IPv6 XFF は現仕様では未サポートです。
5. **単一ローカルホスト構成とロールバック限界**: `--audit-key` でエントリ改ざん・差し替えは確実に検知できますが、単一ホスト・ローカルファイル構成ではログファイル全体をより古い時点へ戻すロールバック攻撃自体は検知できません（`ROLLBACK_NOT_DETECTED`）。
6. **入力サイズ・計算上限**: 式長・ネスト深さ（32 段）・整数桁数（120 桁リテラル等）・同時接続数（グローバル 256 / IP 別 16）には DoS 防止の上限があります。複素数は非対応で、実数域外（例: `sqrt(-1)`, `1/0`）は `FAIL_CLOSED_BLOCKED` として安全に遮断されます。
