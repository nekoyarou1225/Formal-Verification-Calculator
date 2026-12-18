# Formal Verification Calculator — 開発者向け GitHub 手動公開マニュアル

本書は、**Formal Verification Calculator**（Copyright (c) 2026 neko / MIT License）を GitHub へ手動公開・運用する際の手順およびリバースプロキシ等の参考構成例をまとめたドキュメントです。本リポジトリは言語制限方針に基づき、C11・x86-64 GNU Assembly・HTML5（CSS含む）および文書のみで構成しています。

---

## 0. 公開前の必須確認

公開操作の前に、ローカル環境で以下を必ず確認してください。

1. **ビルド・ASan/UBSan 検証・バージョン表示の確認**:
   ```bash
   # 標準セキュリティ強化ビルド
   gcc -std=c11 -D_POSIX_C_SOURCE=200809L -Wall -Wextra -Werror -pedantic -O2 -ffp-contract=off \
     -fstack-protector-strong -D_FORTIFY_SOURCE=3 -fPIE -pie \
     main.c http.c session.c calc.c codegen.c bignum.c consts.c units.c keys.c \
     sha256_x86_64.S bignum_x86_64.S -lm -o fvcalc

   # ASan / UBSan ビルド + --selftest（FAIL=0 を確認）
   gcc -std=c11 -D_POSIX_C_SOURCE=200809L -Wall -Wextra -Werror -pedantic -g -O1 \
     -fsanitize=address,undefined -fno-omit-frame-pointer -ffp-contract=off \
     main.c http.c session.c calc.c codegen.c bignum.c consts.c units.c keys.c \
     sha256_x86_64.S bignum_x86_64.S -lm -o /tmp/fvcalc_san && /tmp/fvcalc_san --selftest

   ./fvcalc --version
   ./fvcalc --selftest
   ```
2. **リポジトリ URL の確認**:
   `README.md` および `SECURITY.md` 内のリポジトリリンクが `https://github.com/nekoyarou1225/Formal-Verification-Calculator` に設定されていることを確認してください。
3. **秘密情報・禁止ファイルの除外確認（絶対にコミット・公開しないもの）**:
   - `.env`, `.env.*`, `*.env`, `*.key`, `*.pem`, `*audit_key*`, `*.secret`
   - `audit/`, `audit_logs/`, `run/`, `*.pid`
   - コンパイル済み成果物（`fvcalc`, `fvcalc_*`, `*.o`, `*.out`）
   - 内部作業用ディレクトリや非公開補助ファイル
   - 確認コマンド例：
     ```bash
     git status --short
     grep -rnE '<script|javascript:|onclick=' *.c *.h *.S index.html deploy/local/index.html
     ```

---

## 1. GitHub リポジトリの作成と手動プッシュ

1. GitHub 上で **New repository** を作成します（ローカル側に `README.md`・`.gitignore`・`LICENSE` が存在するため、GitHub 側の自動生成オプションはすべて未チェックにして空リポジトリを作成します）。
2. リポジトリ設定の **Security → Code security → Private vulnerability reporting** を有効にすると、`SECURITY.md` で案内している `https://github.com/nekoyarou1225/Formal-Verification-Calculator/security/advisories/new` が機能します。
3. 手動ステージ・確認・コミット・プッシュ手順：
   ```bash
   git init -b main
   git status --short
   git add .
   git diff --cached --name-only
   git commit -m "Release 1.0.0: MIT License, disclaimers, clean C11/ASM/HTML5 repository"
   git remote add origin https://github.com/nekoyarou1225/Formal-Verification-Calculator.git
   git push -u origin main
   ```

---

## 2. 本番・外部公開時の参考構成例（TLS 終端必須）

`fvcalc` 本体は C11 で平文 HTTP のみを扱い、`127.0.0.1` への待受を既定としています。外部公開する場合は、必ず利用者自身の責任でセキュリティ確認と TLS（HTTPS）終端リバースプロキシを構成してください。以下の設定例はすべて参考例であり、リポジトリ内にスクリプトや設定ファイルとしては同梱していません。

### 2-1. Linux systemd サービス定義例（`/etc/systemd/system/fvcalc.service`）

```ini
# Prerequisite:
#   sudo useradd --system --home-dir /var/lib/fvcalc --shell /usr/sbin/nologin fvcalc
#   sudo install -d -m 0755 /opt/fvcalc/bin
#   sudo install -m 0755 ./fvcalc /opt/fvcalc/bin/fvcalc
#   sudo install -d -m 0700 -o fvcalc -g fvcalc /var/lib/fvcalc /var/lib/fvcalc/audit /etc/fvcalc
#   head -c 32 /dev/urandom | sudo tee /etc/fvcalc/audit.key >/dev/null
#   sudo chown fvcalc:fvcalc /etc/fvcalc/audit.key && sudo chmod 0400 /etc/fvcalc/audit.key
# Note: Only pass --trusted-proxy 127.0.0.1 when proxy sends IPv4 X-Forwarded-For strictly.

[Unit]
Description=Formal Verification Calculator (C11 + x86-64 ASM Backend)
After=network-online.target
Wants=network-online.target

[Service]
Type=simple
User=fvcalc
Group=fvcalc
WorkingDirectory=/var/lib/fvcalc
ExecStart=/opt/fvcalc/bin/fvcalc \
  --bind 127.0.0.1 \
  --audit-dir /var/lib/fvcalc/audit \
  --audit-key /etc/fvcalc/audit.key \
  --timeout-ms 5000 \
  8080
Restart=on-failure
RestartSec=3s
NoNewPrivileges=yes
PrivateTmp=yes
ProtectSystem=strict
ProtectHome=yes
ReadWritePaths=/var/lib/fvcalc/audit
ReadOnlyPaths=/opt/fvcalc/bin /etc/fvcalc
RestrictAddressFamilies=AF_INET
CapabilityBoundingSet=
AmbientCapabilities=
UMask=0077

[Install]
WantedBy=multi-user.target
```

### 2-2. リバースプロキシ / Cloudflare Tunnel 設定例

```yaml
# /etc/cloudflared/config.yml (Do NOT commit real Tunnel UUIDs or credentials)
tunnel: REPLACE_WITH_TUNNEL_UUID
credentials-file: /etc/cloudflared/REPLACE_WITH_TUNNEL_UUID.json

ingress:
  - hostname: api.example.invalid
    service: http://127.0.0.1:8080
    originRequest:
      connectTimeout: 5s
      noHappyEyeballs: true
  - service: http_status:404
```

### 2-3. 静的フロントパネル用 HTTP セキュリティヘッダ例（`_headers` 例）

静的パネル（`./fvcalc --emit-panel https://api.example.invalid/op > index.html`）を静的ホスティングで配信する場合は、送信先オリジンに合わせて CSP の `form-action` を設定してください：

```text
/*
  X-Content-Type-Options: nosniff
  X-Frame-Options: DENY
  Referrer-Policy: no-referrer
  Permissions-Policy: accelerometer=(), camera=(), geolocation=(), gyroscope=(), magnetometer=(), microphone=(), payment=(), usb=()
  Cross-Origin-Resource-Policy: same-origin

/
  Cache-Control: no-store
  Content-Security-Policy: default-src 'none'; style-src 'unsafe-inline'; form-action https://api.example.invalid
```
