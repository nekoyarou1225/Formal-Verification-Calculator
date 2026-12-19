# Formal Verification Calculator (v1.0.5) — 完全操作マニュアル

本マニュアルは、**Formal Verification Calculator v1.0.5**（Copyright (c) 2026 neko / MIT License）を GitHub から取得し、Linux x86-64 環境でビルド・自己検証・ローカル起動・ブラウザ操作・監査運用・保守までを行うための手順書です。

> 本ソフトウェアは現状のまま（AS IS）提供され、無保証・自己責任での利用となります。第三者による監査は実施していない実験的ソフトウェアです。詳細はリポジトリ直下の `README.md` および `LICENSE` を参照してください。

---

## 第1章：概要と検証の境界

### 1-1. ソフトウェアの機能と検証境界
- **サーバー内で実実行する機能**:
  - 多倍長整数（BigInt）・厳密有理数（BigRat）演算と IEEE 754 `float64` の独立 2 系統比較（V&V）
  - 50 キー科学電卓（三角関数・対数・階乗・組合せ・最大公約数・最小公倍数・SI 定数分類）と 9 系統 629 ペア単位換算（実数域外・絶対零度未満は `FAIL_CLOSED_BLOCKED` 遮断）
  - 演算子優先順位: べき乗 `^` は右結合かつ単項符号より高優先（`-2^2 = -4`、`2^-3 = 1/8`）、曖昧な連続演算子（例: `2++3`）は Fail-Closed で遮断（明示的に `2 + (+3)` を使用）
  - x86-64 GNU Assembly 製 SHA-256 ハッシュ連鎖および `--audit-key` 指定時の RFC 2104 HMAC-SHA256 署名
- **外部ツール前提の出力（未証明）**:
  - 計算ごとに生成する **SMT-LIB2**、**TLA+**、**C11**、**x86-64 アセンブリ** は外部ツール（`z3`, `cvc5`, `tlc`, `gcc`/`clang`）向けの仕様・コード生成物であり、本サーバー単体で証明済みではありません。

### 1-2. Zero-JavaScript 設計
ブラウザ UI には JavaScript（`<script>`・インラインイベントハンドラ・`javascript:` URL）を使用していません。すべてのボタン・入力は HTML `<form method="post">` によって C11 バックエンドへ送信され、サーバー側で HTML をレンダリングします。

---

## 第2章：対応環境と必要ツール

- **正式対応 OS / CPU**: **Linux x86-64 (AMD64)** 専用（Windows ネイティブおよび macOS は未検証です。Windows では WSL2 の Linux x86-64 環境を使用してください）。
- **必須ツール**: `gcc`（C11 対応）、GNU `as`・GNU `ld`（binutils）、`git`
- **外部任意ツール**: `z3`, `cvc5`, `tlc`, `clang`（未導入でもビルド・サーバー稼働・`--selftest` は利用可能です）
- **不要な依存**: Node.js・Python・npm・JavaScript ランタイムは一切不要です。

Ubuntu / Debian 系での必要ツール導入例：
```bash
sudo apt update
sudo apt install -y git build-essential
```

---

## 第3章：取得・ビルド・検証

### 3-1. リポジトリの取得
```bash
git clone https://github.com/nekoyarou1225/Formal-Verification-Calculator.git
cd Formal-Verification-Calculator
```

### 3-2. セキュリティ強化ビルド（推奨）
```bash
gcc -std=c11 -D_POSIX_C_SOURCE=200809L -Wall -Wextra -Werror -pedantic -O2 -ffp-contract=off \
  -fstack-protector-strong -D_FORTIFY_SOURCE=3 -fPIE -pie -Wl,-z,relro,-z,now \
  main.c http.c session.c calc.c codegen.c bignum.c consts.c units.c keys.c perf.c lab.c \
  sha256_x86_64.S bignum_x86_64.S -lm -o fvcalc
```

### 3-3. メモリ検査ビルド（ASan + UBSan）と自己検証
```bash
gcc -std=c11 -D_POSIX_C_SOURCE=200809L -Wall -Wextra -Werror -pedantic -g -O1 \
  -fsanitize=address,undefined -fno-omit-frame-pointer -ffp-contract=off \
  main.c http.c session.c calc.c codegen.c bignum.c consts.c units.c keys.c perf.c lab.c \
  sha256_x86_64.S bignum_x86_64.S -lm -o /tmp/fvcalc_san && /tmp/fvcalc_san --selftest
```

### 3-4. バージョン確認・自己検証テスト・数理エンジン総合ラボ
```bash
./fvcalc --version
./fvcalc --selftest
./fvcalc --selftest-extended
./fvcalc --lab
```
- `./fvcalc --selftest` では、`clang`, `z3`, `cvc5`, `tlc` が未導入の場合、正直に `BLOCKED` として表示されます。`FAIL=0` であることを確認してください。
- `./fvcalc --selftest-extended` では、巨大有理数・反復二乗・多段累乗・上限境界・コード生成・12 項目メトリクスを含む拡張検証を実行できます。
- `./fvcalc --lab` では、BigInt/BigRat スケーリング・フェーズ内訳・代数的性質ファジング・負荷/障害シミュレーションを含む Round 15 総合ラボを実行できます。

---

## 第4章：サーバー起動・ブラウザ利用・停止

### 4-1. 起動方法
```bash
# 既定（127.0.0.1 ポート 8080）で起動
./fvcalc

# ポートを変更して起動（例: 8090）
./fvcalc 8090
```
ログに `Formal Verification Calculator listening on http://127.0.0.1:8080/` が表示されたら、同じ PC のブラウザで `http://127.0.0.1:8080`（電卓）または `http://127.0.0.1:8080/diag`（Zero-JS リアルタイム監視画面）を開きます。

### 4-2. 静的パネル HTML の利用
ルート `index.html` および `deploy/local/index.html` は `http://127.0.0.1:8080` へ POST 送信する静的 HTML5 パネルです（事前に `./fvcalc` サーバーを起動しておく必要があります）。URL を変更して再生成する場合は `--emit-panel` を使用します：
```bash
./fvcalc --emit-panel http://127.0.0.1:8080/op > deploy/local/index.html
```

### 4-3. 停止方法
- フォアグラウンド起動時: `Ctrl+C`
- バックグラウンド起動時: 起動プロセスの PID に対して `kill -TERM <PID>`

---

## 第5章：監査ログと秘密鍵の管理

1. `--audit-dir <DIR>` を指定すると、セッション別ログを SHA-256 ハッシュ連鎖付きで保存します。
2. `--audit-key <KEY_FILE>` を併用すると、各エントリに RFC 2104 HMAC-SHA256 署名が付与されます。
```bash
mkdir -m 0700 -p ~/.fvcalc_keys ./audit
head -c 32 /dev/urandom > ~/.fvcalc_keys/audit.key
chmod 0400 ~/.fvcalc_keys/audit.key
./fvcalc --audit-dir ./audit --audit-key ~/.fvcalc_keys/audit.key 8080
```
- **必須要件**: 鍵は通常ファイル（シンボリックリンク不可）、所有権一致、権限 `0400` または `0600`、長さ `32〜256` バイト（全ゼロ不可）、`--audit-dir` の外側に配置する必要があります。
- **警告**: `*.key`, `*.pem`, `*audit_key*`, `.env*`, `audit/` は絶対に Git へコミット・公開しないでください。

---

## 第6章：既知の制限と運用上の注意

- **Linux x86-64 専用**: Windows ネイティブ / macOS / ARM64 は動作未検証です。
- **外部証明未実施**: 生成された `.smt2` / `.tla` / `.c` / `.s` は外部検証用であり、本サーバー単体で証明済みではありません。
- **超越関数・無理数**: `sin`, `sqrt` 等の無理数・超越関数は `FLOAT_ONLY` となり、有理数系統による厳密検証は行われません。
- **生成固定小数点コードの除算**: 生成される C11 / x86-64 ASM の固定小数点版は除算で切り捨てが発生します。
- **複素数非対応・物理定数**: 複素数演算は非対応です。物理定数は CODATA 2018 ベースで実測不確かさを含みます。
- **TLS 非実装・単一ホスト前提**: C サーバー本体に TLS はありません。外部公開時は利用者自身で TLS 終端リバースプロキシとセキュリティ確認を行ってください（`--trusted-proxy` は単一 IPv4 ホップのみ対応）。
- **既知の制限の改善**: 今後のアップデートで修正・改善を予定していますが、時期や実施は確約していません。
