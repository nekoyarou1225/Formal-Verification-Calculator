# Formal Verification Calculator (v1.0.5)

## 概要

**Formal Verification Calculator (v1.0.5)** は、**C11 + x86-64 GNU Assembly + Zero-JavaScript HTML5/CSS3** のみで構成されたローカル起動型の高精度科学計算・形式検証支援サーバー (`fvcalc`) です。詳細マニュアルは [docs/USER_GUIDE_JA.md](docs/USER_GUIDE_JA.md)、公開時リバースプロキシ等の参考構成は [docs/GITHUB_PUBLISHING_GUIDE_JA.md](docs/GITHUB_PUBLISHING_GUIDE_JA.md) を参照してください。

**検証境界の誠実性について**:
- **サーバー内で実実行した検証**: 多倍長整数・厳密有理数（BigInt / BigRat）演算と IEEE 754 `float64` の 2 系統比較、定義域外・オーバーフローの不変条件遮断、および x86-64 アセンブリ製 SHA-256 / HMAC-SHA256 による監査ログハッシュ連鎖は、サーバー実行時および `--selftest` 内で実際に計算・検証されます。
- **外部ツール前提の仕様・コード**: 画面および API で出力される **SMT-LIB2**、**TLA+**、**C11**、**x86-64 アセンブリ** は「外部検証ツール（`z3`・`cvc5`・`tlc`・C コンパイラ等）へ渡すための仕様・コード生成物」であり、本サーバー単体では数学的に証明済みではありません（実計算で生成・出力される段階にとどまります）。

---

## 免責事項と所有者

- **所有者・著作権者**: `neko`
- **ライセンス**: MIT License（[LICENSE](LICENSE)）
- 本ソフトウェアは現状のまま（**AS IS**）提供され、商品性・特定目的適合性・非侵害を含むいかなる保証もありません。利用はすべて利用者ご自身の責任で行ってください。
- 作者（`neko`）は、法的に有効な範囲で、本ソフトウェアの利用・実行・計算結果・出力仕様または利用不能により生じた一切の直接的・間接的損害について責任を負いません。
- 本ソフトウェアは**第三者によるセキュリティ監査や形式検証の外部レビューを受けていない実験的ソフトウェア**です。
- 本番環境や外部公開環境で利用する場合は、利用者自身の責任でセキュリティ確認を実施し、必ず TLS（HTTPS）終端を行うリバースプロキシ、アクセス制御、適切なネットワーク隔離を用意してください。
- 後述の「既知の制限」は今後のアップデートで修正・改善していく予定ですが、修正時期や実施有無を確約するものではありません。

---

## 特徴

- **【サーバー内で実実行】多倍長整数・厳密有理数（BigInt / BigRat）＋ IEEE 754 `float64` 2 系統 V&V**:
  `0.1 + 0.2` などの 2 進浮動小数点誤差を `PRECISION_DRIFT` として検出し、厳密有理数 `3/10` を計算・提示します。
- **【サーバー内で実実行】x86-64 GNU Assembly モジュール**:
  System V AMD64 ABI 準拠の多倍長加減算（`bignum_x86_64.S`）および FIPS 180-4 SHA-256 圧縮（`sha256_x86_64.S`）。
- **【サーバー内で実実行】50 キー Zero-JS UI・629 ペア単位換算・暗号学的監査ログ**:
  JavaScript 不使用の HTML `<form>` 操作、9 系統 629 ペア単位換算（絶対零度境界検査含む）、SHA-256 連鎖＋`--audit-key` 指定時の RFC 2104 HMAC-SHA256 署名付き監査ログ。
- **【外部ツール前提】形式仕様・低レイヤーコード生成**:
  計算式ごとの SMT-LIB2（`calc.smt2`）、TLA+（`FormalCalcSpec.tla`）、C11（`calc.c`）、x86-64 ASM（`calc.s`）を生成します（※ 外部検証ツール `z3` / `cvc5` / `tlc` での証明実行は利用者側で別途行います）。

---

## 既知の制限

1. **対応プラットフォーム限定**: 対応環境は **Linux x86-64** のみです（Windows ネイティブおよび macOS は動作未検証です）。
2. **外部ツール未実行・未証明**: `z3` / `cvc5` / `tlc` などの外部検証ツールは自動実行されません。生成される SMT-LIB2・TLA+・C11/ASM は外部検証用の仕様・コードであり、証明済みではありません。
3. **超越関数・無理数の近似扱い**: 三角関数・対数・平方根などの超越関数・無理数を含む式は `FLOAT_ONLY`（厳密有理数系統なし）として評価され、有理数系統との厳密比較は行われません。
4. **生成 C11/ASM 固定小数点版の除算切り捨て**: 生成される C11 および x86-64 アセンブリの固定小数点（スケール演算）版コードでは、除算時に切り捨て（整数除算の丸め）が発生します。
5. **数域と物理定数の限界**: 複素数は非対応です。物理定数は **CODATA 2018** ベースの値を使用しており、SI 定義定数を除く実測値には測定上の不確かさが含まれます。
6. **単一ホスト・平文 HTTP**: 単一ホストでの稼働を前提としています。C サーバー本体には TLS（HTTPS）を実装していません。
7. **第三者監査未実施**: 第三者機関または外部専門家によるセキュリティ監査は実施していません。

---

## 対応環境

- **OS / CPU**: Linux x86-64（Ubuntu / Debian 等）
- **必須ツール**: `gcc`（C11 対応）、GNU `as`・GNU `ld`（binutils）、標準 C ライブラリ（`libm` / `libc`）
- **外部ライブラリ・外部ランタイム依存**: なし（Node.js / Python / npm / JavaScript / 外部 CDN は使用しません）
- **任意外部ツール**: `z3`, `cvc5`, `tlc`, `clang`（未導入でも本体ビルド・起動・`--selftest` は動作し、未導入ツール分は正直に `BLOCKED` として報告されます）

---

## ビルドと実行

### 1. 標準セキュリティ強化ビルド
```bash
gcc -std=c11 -D_POSIX_C_SOURCE=200809L -Wall -Wextra -Werror -pedantic -O2 -ffp-contract=off \
  -fstack-protector-strong -D_FORTIFY_SOURCE=3 -fPIE -pie -Wl,-z,relro,-z,now \
  main.c http.c session.c calc.c codegen.c bignum.c consts.c units.c keys.c perf.c lab.c \
  sha256_x86_64.S bignum_x86_64.S -lm -o fvcalc
```

### 2. 公開前のメモリ検査確認（ASan + UBSan ビルド + `--selftest`）
```bash
gcc -std=c11 -D_POSIX_C_SOURCE=200809L -Wall -Wextra -Werror -pedantic -g -O1 \
  -fsanitize=address,undefined -fno-omit-frame-pointer -ffp-contract=off \
  main.c http.c session.c calc.c codegen.c bignum.c consts.c units.c keys.c perf.c lab.c \
  sha256_x86_64.S bignum_x86_64.S -lm -o /tmp/fvcalc_san && /tmp/fvcalc_san --selftest
```

### 3. バージョン・ライセンス表示と自己検証・数理エンジン総合ラボ
```bash
./fvcalc --version
./fvcalc --selftest
./fvcalc --selftest-extended
./fvcalc --lab
```
- `./fvcalc --version`: バージョン、`Copyright (c) 2026 neko`、`MIT License`、無保証の旨を表示します。
- `./fvcalc --selftest`: 内蔵自己検証（QUICK 実計算回帰を含む）を実行し、未導入の外部ツール（`clang`, `z3`, `cvc5`, `tlc`）は `BLOCKED` と表示します。
- `./fvcalc --selftest-extended`: 大規模有理数・多段累乗・コード生成・SSR/監査・12 項目メトリクスを網羅検証する拡張自己検証を実行します。
- `./fvcalc --lab`: BigInt/BigRat 限界探索・フェーズ別プロファイリング・独立 V&V・代数的性質ファジング・負荷/障害シミュレーションを実行する純 C11 総合ラボを実行します。

### 4. ローカルサーバー起動・停止・リアルタイム診断画面 (`/diag`)
```bash
# 起動（既定: 127.0.0.1 ポート 8080 に待受）
./fvcalc

# ポートを指定して起動する場合（例: 8090）
./fvcalc 8090
```
サーバー起動後、同じ PC のブラウザで `http://127.0.0.1:8080`（電卓本体）または `http://127.0.0.1:8080/diag`（Zero-JavaScript リアルタイムエンジン・OS 監視画面、既定 3 秒自動更新）を開きます。フォアグラウンド実行時は `Ctrl+C` で停止し、バックグラウンド起動時は `fvcalc` プロセスを特定して `SIGTERM` で停止してください。

静的パネル HTML をローカル用に再生成する場合：
```bash
./fvcalc --emit-panel http://127.0.0.1:8080/op > index.html
```

### 5. コミット前の衛生確認
```bash
git status --short
grep -rnE '<script|javascript:|onclick=' *.c *.h *.S index.html deploy/local/index.html
```

---

## 使い方(電卓・単位換算・監査ログ)

1. **数式計算と V&V 確認**:
   - `http://127.0.0.1:8080` の入力欄または 50 キーパッドで式（例: `0.1 + 0.2`, `sin(pi / 6)`）を入力し `=` を押します。
   - 右ペイン 6 タブで **V&V 比較**（系統 A `float64` vs 系統 B 厳密有理数）、**SMT-LIB2**、**TLA+**、**C11**、**x86-64 ASM**、**監査ログ** を確認できます。
2. **単位換算**:
   - 画面左下の「単位換算フォーム」を展開し、カテゴリ・数値・変換元/変換先単位を選んで送信します（絶対零度未満の温度等、物理境界外は `FAIL_CLOSED_BLOCKED` で遮断されます）。
3. **永続監査ログと HMAC 署名（任意）**:
   ```bash
   mkdir -m 0700 -p ~/.fvcalc_keys ./audit
   head -c 32 /dev/urandom > ~/.fvcalc_keys/audit.key
   chmod 0400 ~/.fvcalc_keys/audit.key
   ./fvcalc --audit-dir ./audit --audit-key ~/.fvcalc_keys/audit.key 8080
   ```
   - **重要**: 秘密鍵（`*.key`, `*.pem`, `*audit_key*`）・環境設定ファイル（`.env*`）・トークン・実際の監査ログ（`audit/`, `audit_logs/`）は**絶対に Git リポジトリへコミット・公開しないでください**。

---

## 公開運用の注意

- 初期設定の `./fvcalc` はループバックアドレス **`127.0.0.1`** のみにバインドします。
- インターネットや信頼できないネットワーク越しに利用する場合、平文 HTTP のまま `0.0.0.0` で直接公開せず、必ず利用者自身の管理下で TLS 終端リバースプロキシ（nginx 等）やファイアウォールを構成してください。
- `--trusted-proxy` は単一の IPv4 リバースプロキシのみを検証します（IPv6 `X-Forwarded-For` や多段プロキシは非対応）。
- systemd サービス設定例・リバースプロキシ／トンネル設定例は **[docs/GITHUB_PUBLISHING_GUIDE_JA.md](docs/GITHUB_PUBLISHING_GUIDE_JA.md)** にコード例として記載しています。
- 秘密鍵、API トークン、監査ログ（`audit/`）、ローカル生成バイナリ（`fvcalc`, `*.o`, `run/`, `*.pid`）を誤ってステージ・コミットしないよう、`.gitignore` と `git status` を必ず確認してください。

---

## ライセンス

**MIT License** — `Copyright (c) 2026 neko`  
全文は [LICENSE](LICENSE) を参照してください。本ソフトウェアは無保証（AS IS）で提供されます。

---

## 貢献

貢献方針と開発上の制約は [CONTRIBUTING.md](CONTRIBUTING.md) を参照してください。投稿された貢献は MIT License で提供され、著作権表示は `neko` を維持するものとみなされます。

---

## セキュリティ報告

脆弱性やセキュリティ上の問題を発見された場合は、公開 Issue には記載せず、GitHub Security Advisories（Private vulnerability reporting）のみをご利用ください：

- `https://github.com/nekoyarou1225/Formal-Verification-Calculator/security/advisories/new`

詳細は [SECURITY.md](SECURITY.md) を参照してください（対応時期の確約なし・無保証、メールアドレス非公開）。
