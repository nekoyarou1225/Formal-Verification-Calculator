# Contributing to Formal Verification Calculator

## ライセンスおよび著作権表示の方針
- 投稿された貢献（Pull Request・パッチ・提案等）は、すべて **MIT License** で提供されるものとみなします。
- 著作権者表示は **`neko`**（`Copyright (c) 2026 neko`）を維持します。
- 新規または修正したソースファイルには、`SPDX-License-Identifier: MIT` および著作権・免責コメントブロックを維持・付与してください。

## 開発上の必須制約
1. **許可された実装言語のみ使用**:
   - プログラムコードに使用できるのは **C11**、**x86-64 アセンブリ（GNU `as`, `.intel_syntax noprefix`）**、**HTML5（`<style>` 内の CSS を含む）** のみです。
   - JavaScript、TypeScript、Python、Shell スクリプト、Makefile、JSON 設定ファイル等は追加しないでください。
2. **計算エンジンと既存機能の維持**:
   - 外部ライブラリ・外部通信・外部 AI API 呼び出しを追加しないでください。
   - 未導入の外部検証ツール（`z3`, `cvc5`, `tlc`, `clang`）について、`PASS` や「証明済み」と偽った出力をせず、誠実に `BLOCKED` として報告してください。
3. **コンパイラ厳格条件**:
   以下のコンパイルオプションで警告ゼロとなること：
   ```bash
   gcc -std=c11 -D_POSIX_C_SOURCE=200809L -Wall -Wextra -Werror -pedantic -O2 -ffp-contract=off \
     -fstack-protector-strong -D_FORTIFY_SOURCE=3 -fPIE -pie \
     main.c http.c session.c calc.c codegen.c bignum.c consts.c units.c keys.c \
     sha256_x86_64.S bignum_x86_64.S -lm -o fvcalc
   ```
4. **秘密情報・生成物の除外**:
   - `.env*`, `*.key`, `*.pem`, `*audit_key*`, `audit/`, `fvcalc`, `*.o`, `run/`, `*.pid` 等をコミットしないでください。

## 変更提出前の確認手順
```bash
gcc -std=c11 -D_POSIX_C_SOURCE=200809L -Wall -Wextra -Werror -pedantic -g -O1 \
  -fsanitize=address,undefined -fno-omit-frame-pointer -ffp-contract=off \
  main.c http.c session.c calc.c codegen.c bignum.c consts.c units.c keys.c \
  sha256_x86_64.S bignum_x86_64.S -lm -o /tmp/fvcalc_san && /tmp/fvcalc_san --selftest
./fvcalc --version
```
