# Changelog

## [1.0.0] - 2026-12-18 (ライセンス確定・免責追加・公開用リポジトリ整理)
- **ライセンス・著作権表示の確定**: `LICENSE` を MIT License（`Copyright (c) 2026 neko`）に確定し、全 `.c`・`.h`・`.S`・`index.html`・`deploy/local/index.html` 先頭に SPDX / 著作権 / 免責コメントブロックを追加。
- **UI フッター・CLI バージョン追加**: サーバーが返却する全 HTML ページおよび静的パネル HTML フッターに `© 2026 neko / MIT License / 無保証・自己責任 / 既知の制限は今後のアップデートで修正予定です` を追加。`./fvcalc --version` コマンドおよび `--selftest` 内検査項目（1 件）を追加。
- **ドキュメント整合**: `README.md`, `SECURITY.md`, `CONTRIBUTING.md`, `docs/USER_GUIDE_JA.md`, `docs/GITHUB_PUBLISHING_GUIDE_JA.md` に所有者・免責・既知の制限・検証境界（サーバー内実実行 vs 外部ツール前提）および GCC 直接ビルド／ASan+UBSan `--selftest` 手順を反映。
- **公開用リポジトリ整理**: プログラムコードを C11・x86-64 GNU Assembly・Zero-JS HTML5/CSS3 のみに純化するため、`Makefile`、`scripts/`、`tests/`、`evidence/`、`docs/reports_round*/`、および `deploy/` 配下の設定ファイル群をリポジトリから除外し `.gitignore` を更新。

## Prior Engineering Milestones
- **HTTP・静的パネル運用強化**: 静的パネル（`--emit-panel` / `deploy/local/index.html` / `index.html`）の送信先を既定のローカルサーバー `http://127.0.0.1:8080` に統一。
- **コア計算・形式検証・監査機能**: C11 + x86-64 GNU Assembly による多倍長整数・厳密有理数（BigInt/BigRat）演算、IEEE 754 `float64` 独立 2 系統 V&V、629 ペア単位換算、SMT-LIB2 / TLA+ / C11 / x86-64 ASM 生成、`--audit-dir` / `--audit-key` による SHA-256 連鎖および RFC 2104 HMAC-SHA256 監査ログ、マルチプロセス `.audit.lock`、HTTP/1.1 DoS/XFF 検証を実装。
