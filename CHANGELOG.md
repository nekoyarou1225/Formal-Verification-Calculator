# Changelog

## [1.0.5] - 2026-12-19 (Round 16: 総合ラボ信頼性・統計完全性・1,000回反復障害耐性・SSR/HTTPルート別分布・バージョン整合性)
- **バージョン整合性の統一 (`main.c`, `keys.c`, `README.md`, `docs/USER_GUIDE_JA.md`, `CHANGELOG.md`)**:
  - `main.c` の `FVCALC_VERSION` を `"1.0.0"` から `"1.0.5"` へ更新し、`CHANGELOG.md`・`README.md`・`docs/USER_GUIDE_JA.md`・`/diag` フッターと一致させた。
  - `--selftest` Section 22 に `--version` 出力および `CHANGELOG.md` 先頭リリース版との自動整合性検証を追加。
- **レイテンシ統計の完全性と OOM 失敗時 Fail-Closed 強化 (`perf.h`, `perf.c`)**:
  - `fv_perf_compute_latency()` に明示的ステータス `FvLatencyStatus`（`FV_LATENCY_OK`, `FV_LATENCY_EMPTY`, `FV_LATENCY_ALLOCATION_FAILED`, `FV_LATENCY_INVALID_INPUT`）および `total_ms` を導入。
  - `n > 256` の動的ソートバッファ確保失敗時（OOM）に `0.00` を正常統計扱いせず `FV_LATENCY_ALLOCATION_FAILED` を返却するよう修正（`FV_ENABLE_FAULT_INJECTION` による OOM 注入単体検証を追加）。
- **SSR / HTTP ルート別独立レイテンシリングと `/diag` 可視化 (`perf.h`, `perf.c`, `http.c`, `keys.c`)**:
  - `GET /`, `GET /diag`, `POST /op`, `POST /convert`, `SSR Render`, `SSR Format`, `HTTP Total` それぞれに固定長 256 件リングバッファと累計書込カウンタを実装。
  - Zero-JavaScript `/diag` 画面にルート別分布表（`Min/Median/Mean/P90/P95/P99/Max`、未計測・確保失敗時は `UNAVAILABLE` 表示）を追加。
- **1,000回反復障害耐性・BigRat 境界マトリクス・統計完全性 (`lab.c`)**:
  - `SIM_MALFORMED_1K` を 12 種・1,020 回連続入力へ拡張、`SIM_BUDGET_1K` を隔離 `fork()` 子プロセス内 1,000 回連続予算枯渇＋復旧後正常計算検証へ拡張。
  - `LAB-S3B`（統計単体＋OOM検査）、`LAB-S3C`（7ワークロード ON/OFF オーバーヘッド行列）、`LAB-S5B`（BigRat 14 境界ケース）、`LAB-S10B`（カウンタ整合・リング上書・reset 検査）を追加。
- **統合報告書**: 全検証・独立 Python オラクル 16 ケース・修正前後比較を `docs/reports_round16/ROUND16_ULTIMATE_LAB_RELIABILITY_REPORT.md` に集約。

## [1.0.4] - 2026-12-19 (Round 15: 数理エンジン総合ラボ・Zero-JS リアルタイム監視 `/diag`・共通因数約分＆V&V高速化)
- **低オーバーヘッド・テレメトリ & Zero-JS リアルタイム監視画面 `/diag`（`perf.h`, `perf.c`, `keys.h`, `keys.c`, `http.c`）**:
  - 計算フェーズ別（AST / BigRat / GCD / Pow / Conv / V&V / Format / SSR / HTTP）の高分解能計測（`CLOCK_MONOTONIC`）、ローリング 256 件レイテンシパーセンタイル（Min/Med/Mean/P90/P95/P99/Max）、OS プロセス監視（`/proc/self/status` VmRSS/VmHWM/VmSize/Threads + `getrusage` CPU 時間・CPU %）を純 C11 で実装。
  - JavaScript 一切不使用の読み取り専用診断ページ `GET /diag`（`<meta http-equiv="refresh" content="3">` 既定・`refresh=0` または `2..60` の厳格クランプ・生数式非公開の不透明 `#eval-N` 表示・再読込時の再計算ゼロ）と `/` ヘッダーからの静かなリンクを追加。
- **純 C11 数理エンジン限界探索・総合検証ラボ `--lab`（`lab.h`, `lab.c`, `main.c`）**:
  - BigInt 64〜20,000 bit 限界＆32,768 bit Fail-Closed 検証、BigRat スケーリング、多段累乗・Round 14 DATA-01〜09 フェーズ内訳、固定シード代数的性質ファジング（1,800 検査）、C11/x86-64 ASM コード生成実行検証、段階的限界探索、`fork()` + `setrlimit` 隔離負荷/障害シミュレーションを統合。
- **実測で発見した 2 件の高重要度ボトルネック・不要オーバーフローを厳密性を保ったまま修正（`bignum.c`, `calc.c`）**:
  - **R15-ISS-001 (`bignum.c`)**: `rat_add` / `rat_sub` に同分母高速パス・整数高速パスおよび Knuth/GMP 方式の共通因数 `g = gcd(d1, d2)` 事前縮約を導入し、`rat_mul` に交差約分を導入。12,000〜15,000 bit 同分母・共通因数加算での不要な `BN_ERR_OVERFLOW` を解消し、Round 14 `DATA-09 5-term`（17,941 bit / 17,939 bit）も `BN_ERR_BUDGET` 枯渇から現行予算の 21.9% での厳密完走（`6.91 ms`）へ改善。
  - **R15-ISS-002 (`calc.c`)**: 大規模有理数（256 bit 超）の V&V 誤差大きさ算出で破棄される巨大分数に対する冗長な `bn_gcd` を排除し、`POW-E660` の V&V 時間を `12.661 ms`（81.7%）から `0.041 ms`（1.5%、約 309 倍高速化）、全体処理時間を `15.499 ms` から `2.818 ms`（5.50 倍高速化）へ短縮（数値出力・V&V 判定は完全一致）。
- **統合報告書**: 全ステージの実測データ・弱点カタログ・修正前後比較を `docs/reports_round15/ROUND15_ULTIMATE_MATHEMATICAL_ENGINE_LAB_REPORT.md` に集約。

## [1.0.3] - 2026-12-18 (Round 14: 実計算データ統合・巨大有理数・多段累乗・表示切捨区別・LOSSY コード生成改善)
- **巨大有理数・累乗・GCD の演算効率改善（`bignum.c`、現行上限 `BN_MAX_BITS=20000` / `BN_DEFAULT_WORK_BUDGET=5000000` を維持）**:
  - `bn_gcd` に早期 1 判定と不均衡オペランド向けユークリッド剰余縮約（`bn_divmod`）を導入し、`rat_make` に `den == 1` / `gcd == 1` の高速パスを追加。
  - `rat_add` / `rat_sub` / `rat_mul` に厳密整数同士（`den == 1`）の高速パスを追加し、`rat_pow` で既約有理数の累乗に対する数学的に冗長な `bn_gcd` および `den == 1` に対する累乗計算を省略（`BN_MAX_BITS` 検査は完全維持）。
  - これにより、`DATA-02 k=9`（15,308 bit）の消費予算を 24.8 分の 1、`DATA-04` 単項（14,949 bit）を 15.3 分の 1 に削減し、`DATA-06 E=300/330`（17,922 / 19,716 bit）や `DATA-08 E=160`（19,137 bit）が現行予算内で厳密完走するよう改善。
- **表示切捨・予算/ビット上限エラー・AST 切捨の明示化（`calc.c`, `keys.c`）**:
  - 巨大有理数（320 bit 超）の中間 AST ラベル整形における無駄な 10 進展開を抑制し、評価後の表示・V&V 整形に独立予算を適用。
  - 内部 `BigRat` が厳密成立する一方で 7,000 byte の分数表示バッファを超える場合、`FAIL_CLOSED_BLOCKED` とは明確に区別して `RESULT_DISPLAY_TRUNCATED (exact BigRat valid: num=... bits, den=... bits)` と UI 補足（省略部分は 0 ではない旨）を明示。
  - `mark_bn_failure` に `[BN_ERR_BUDGET]` / `[ARITHMETIC_LIMIT_REACHED]` トークンを明示し、`ast_tree`（16,384 byte）超過時は `[AST_DISPLAY_TRUNCATED]` を付与。
- **巨大分母有理数の C11 コード生成 `LOSSY:` 警告（`codegen.c`）**:
  - `int64_t` 固定小数点モードで厳密結果が `int64_t` へ丸められずに表現できない式（例: `DATA-01`, `DATA-02 k=1/2`, `DATA-08 E=2`）において、サイレントに `0` や切り捨て値を返すのではなく `stderr` へ `LOSSY:` 警告を出力するよう修正。
- **純 C11 実計算データ検証スイート統合（`main.c`, `tests/fixtures/round14_real_calculation_cases.md`）**:
  - `--selftest` に Section 25（Round 14 QUICK、21 項目）を統合し、新 CLI オプション `--selftest-extended`（EXT-01〜EXT-11、77 項目 / OOM 注入時 78 項目＋12 項目メトリクス出力）を追加。
  - セキュリティ強化ビルドで `--selftest` 2,976 件 PASS・`--selftest-extended` 77 件 PASS、ASan+UBSan+LSan+OOM ビルドで `--selftest` 2,980 件 PASS・`--selftest-extended` 78 件 PASS（`FAIL=0`、リーク 0 件）。

## [1.0.2] - 2026-12-18 (Round 13: 独立再検証・数値境界強化・コード生成意味整合性・OOM 回復性改善)
- **IEEE 754 変換・高精度有理数比較の境界修正 (`bignum.c`)**:
  - `rat_to_double` / `rat_to_ldouble` で計算予算（`g_bn_work_used` / `g_bn_work_limit`）を退避・独立化・復元するよう修正し、呼出元の予算枯渇時に `2^-200` 等が `0.0` へサイレント破綻する不具合を解消。
  - 最大シフト幅を `BN_MAX_BITS (20000)` から `BN_MAX_LIMBS * 32 - 32 (22368)` へ拡張し、20,000 bit 級分母での下位ビット切り捨てを排除。
  - 極小負数アンダーフロー（`exp_diff < -1076` / `-16447`）で `-0.0` / `-0.0L` の符号ビット対称性を保持するよう修正。
  - x87 80-bit `long double` 非正規化領域（`exp_diff <= -16382`, `ULP = 2^-16445`）での二重丸めを解消し、直接 ULP 丸めおよび `UINT64_MAX` 桁上げを実装。
  - `rat_cmp` の 11,200 bit 超有理数比較で損失のある `rat_to_double` フォールバックを廃止し、ビット長を増大させない厳密ユークリッド連分数展開比較へ置換。
- **単位換算の予算耐性修正 (`units.c`)**: 温度変換ブランチで `rat_from_sci_literal` 呼び出し前に `bn_budget_reset(BN_DEFAULT_WORK_BUDGET)` を実行し、直前評価の予算枯渇で正当な温度変換（例: `0 C -> K`）が誤遮断される不具合を修正。
- **C11 / x86-64 ASM コード生成の意味整合性修正 (`codegen.c`)**:
  - `INT64_MIN`（`-9223372036854775807 - 1`）を `INT64_C(-9223372036854775808)` ではなく標準マクロ `INT64_MIN` として出力し、`-std=c11 -Wall -Wextra -Werror` のビルドエラーを解消。
  - 厳密計算結果が固定小数点 `int64_t` 範囲を超える式（例: `21!`, `10^20`）で `FAIL_CLOSED` / `ud2` 終了せず IEEE 754 `double` / SSE2 モードへ安全にフォールバックする `c11_exact_fits_fixed` 判定を追加。
- **監査ログ OOM 分離・SSR OOM 伝播修正 (`session.c`, `keys.c`)**:
  - `audit_append` で一時的な JSON/StrBuf OOM を恒久的な `crypto_error` / `file_write_blocked` へ誤昇格させないよう `compute_entry_hash_ex` / `compute_entry_hmac_ex` による分離を実施。
  - `audit_verify` の `status_codes` における `"AUDIT_BLOCKED"` トークン重複を解消し、`session.c` の未経由アロケーションを `FV_MALLOC` / `FV_CALLOC` へ統一。
  - `keys_render_ssr_page` で SMT-LIB2 / TLA+ / C11 / ASM 生成時の OOM（`.err`）を `html->err = 1` へ伝播し、不完全な空タブ返却を防止。
- **構造化 Round 13 自己検証テスト追加 (`main.c`)**: Section 24 に 105 項目（`-DFV_ENABLE_FAULT_INJECTION` 時は OOM スイープ含め 109 項目）の構造化テストを追加（通常ビルド 2,955 件 PASS、ASan+UBSan+OOM ビルド 2,959 件 PASS、`FAIL=0`）。

## [1.0.1] - 2026-12-18 (Round 12: 計算精度・V&V・パーサー・単位換算・コード生成・セッション改善)
- **多倍長有理数→IEEE 754 変換精度修正 (`bignum.c`)**: `rat_to_double` / `rat_to_ldouble` のオーバーフロー／アンダーフロー反転返却バグおよび 54 bit 二重丸めを修正し、非正規化数領域（`ULP = 2^-1074`）と 4096 bit 近傍の比率変換を正しく丸めるよう改善。`rat_cmp` の高速化と `rat_to_decimal_info` の `bn_ctz` / `5^13` 最適化＋予算エラー伝播を実装。
- **V&V 誤差表示とパーサー仕様明確化 (`calc.c`)**: `1e-400` や `2^-1075` 等の float64 アンダーフロー時に `PRECISION_DRIFT` の `diff_str` が `"0"` と誤表示される不具合を修正（`< 2^-1074 (float64 underflow)` を明示）。曖昧な連続加算演算子（例: `2++3`）を Fail-Closed 遮断し、べき乗と単項符号の優先順位（`-2^2 = -4`, `2^-3 = 1/8`）をコード・UI・ドキュメント間で統一。
- **単位換算 Fail-Closed 強化 (`units.c`)**: 極端な温度値（例: `-1e10000 K`）で `rat_from_sci_literal` が失敗した際に絶対零度検査をスキップせず即座に遮断するよう修正。
- **形式仕様・低レイヤーコード生成修正 (`codegen.c`)**: C11 倍精度モードの `min`/`max` 重複出力構文エラーを修正、`ncr`/`npr` 単独使用時の `-Werror=unused-function` を解消、x86-64 ASM `abs` の `.Loverflow_trap` 未定義ラベルを修正、TLA+ の `Op_fact` 重複宣言・`Op_log_base` 分離・多引数 `RatMin`/`RatMax` 畳み込みを修正、SMT/TLA+/C11 コメント内の改行・`*/` サニタイズを追加。
- **セッション・メモリ・UI 改善 (`session.c`, `keys.c`, `index.html`, `deploy/local/index.html`)**: セッション初期化失敗時のスロット解放、分数・負数メモリ値 `MR` 挿入時の自動括弧化（例: `1 / (1/3)`）、`keys_render_ssr_page` の OOM 時 `html->err` 設定、改行含むエラー式のキャレット位置整合、および `--selftest` への Round 12 独立回帰テスト 75 項目追加（合計 2,850 件 PASS）。

## [1.0.0] - 2026-12-18 (ライセンス確定・免責追加・公開用リポジトリ整理)
- **ライセンス・著作権表示の確定**: `LICENSE` を MIT License（`Copyright (c) 2026 neko`）に確定し、全 `.c`・`.h`・`.S`・`index.html`・`deploy/local/index.html` 先頭に SPDX / 著作権 / 免責コメントブロックを追加。
- **UI フッター・CLI バージョン追加**: サーバーが返却する全 HTML ページおよび静的パネル HTML フッターに `© 2026 neko / MIT License / 無保証・自己責任 / 既知の制限は今後のアップデートで修正予定です` を追加。`./fvcalc --version` コマンドおよび `--selftest` 内検査項目（1 件）を追加。
- **ドキュメント整合**: `README.md`, `SECURITY.md`, `CONTRIBUTING.md`, `docs/USER_GUIDE_JA.md`, `docs/GITHUB_PUBLISHING_GUIDE_JA.md` に所有者・免責・既知の制限・検証境界（サーバー内実実行 vs 外部ツール前提）および GCC 直接ビルド／ASan+UBSan `--selftest` 手順を反映。
- **公開用リポジトリ整理**: プログラムコードを C11・x86-64 GNU Assembly・Zero-JS HTML5/CSS3 のみに純化するため、`Makefile`、`scripts/`、`tests/`、`evidence/`、`docs/reports_round*/`、および `deploy/` 配下の設定ファイル群をリポジトリから除外し `.gitignore` を更新。

## Prior Engineering Milestones
- **HTTP・静的パネル運用強化**: 静的パネル（`--emit-panel` / `deploy/local/index.html` / `index.html`）の送信先を既定のローカルサーバー `http://127.0.0.1:8080` に統一。
- **コア計算・形式検証・監査機能**: C11 + x86-64 GNU Assembly による多倍長整数・厳密有理数（BigInt/BigRat）演算、IEEE 754 `float64` 独立 2 系統 V&V、629 ペア単位換算、SMT-LIB2 / TLA+ / C11 / x86-64 ASM 生成、`--audit-dir` / `--audit-key` による SHA-256 連鎖および RFC 2104 HMAC-SHA256 監査ログ、マルチプロセス `.audit.lock`、HTTP/1.1 DoS/XFF 検証を実装。
