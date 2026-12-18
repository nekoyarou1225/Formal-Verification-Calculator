#!/usr/bin/env bash
set -euo pipefail

ROOT_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")/.." && pwd)"
TARGET_URL=""
MODE="CLOUDFLARE_PRODUCTION_MODE"
ORIGIN_SCHEME=""
TIMEOUT_SEC=5
ERROR_HTML_OUT=""

usage() {
  cat <<'EOF'
Usage:
  scripts/diagnose-backend-connection.sh --url URL --mode MODE [options]

Modes:
  LOCAL_HTTP_MODE             (allows http://127.0.0.1:8080 or http://localhost:PORT)
  CLOUDFARE_STAGING_MODE      (staging HTTPS backend URL; placeholder forbidden)
  CLOUDFLARE_STAGING_MODE     (alias for CLOUDFARE_STAGING_MODE)
  CLOUDFLARE_PRODUCTION_MODE  (owned production HTTPS backend URL; local/placeholder forbidden)

Options:
  --url URL               Target backend root or /op URL
  --mode MODE             Connection mode (default: CLOUDFLARE_PRODUCTION_MODE)
  --origin-scheme SCHEME  Frontend origin scheme: file | http | https (default: http for LOCAL_HTTP_MODE, https otherwise)
  --timeout-sec N         Timeout per network stage in seconds (default: 5)
  --emit-error-html PATH  Emit Zero-JS redacted Japanese error HTML when connection fails
EOF
}

while [[ $# -gt 0 ]]; do
  case "$1" in
    --url)             [[ $# -ge 2 ]] || { echo "ERROR: --url requires value" >&2; exit 2; }; TARGET_URL="$2"; shift 2 ;;
    --mode)            [[ $# -ge 2 ]] || { echo "ERROR: --mode requires value" >&2; exit 2; }; MODE="$2"; shift 2 ;;
    --origin-scheme)   [[ $# -ge 2 ]] || { echo "ERROR: --origin-scheme requires value" >&2; exit 2; }; ORIGIN_SCHEME="$2"; shift 2 ;;
    --timeout-sec)     [[ $# -ge 2 ]] || { echo "ERROR: --timeout-sec requires value" >&2; exit 2; }; TIMEOUT_SEC="$2"; shift 2 ;;
    --emit-error-html) [[ $# -ge 2 ]] || { echo "ERROR: --emit-error-html requires value" >&2; exit 2; }; ERROR_HTML_OUT="$2"; shift 2 ;;
    -h|--help)         usage; exit 0 ;;
    *)                 echo "ERROR: Unknown option: $1" >&2; exit 2 ;;
  esac
done

if [[ -z "${ORIGIN_SCHEME}" ]]; then
  if [[ "${MODE}" == "LOCAL_HTTP_MODE" ]]; then
    ORIGIN_SCHEME="http"
  else
    ORIGIN_SCHEME="https"
  fi
fi

python3 - "${TARGET_URL}" "${MODE}" "${ORIGIN_SCHEME}" "${TIMEOUT_SEC}" "${ERROR_HTML_OUT}" <<'PY'
import html
import ipaddress
import os
import re
import shutil
import socket
import ssl
import subprocess
import sys
import time
import urllib.error
import urllib.parse
import urllib.request

raw_url, mode, origin_scheme, timeout_s, error_html_out = sys.argv[1:6]
timeout = float(timeout_s)

VALID_MODES = {
    "LOCAL_HTTP_MODE",
    "CLOUDFARE_STAGING_MODE",
    "CLOUDFLARE_STAGING_MODE",
    "CLOUDFLARE_PRODUCTION_MODE",
}
if mode not in VALID_MODES:
    print(f"ERROR: Unsupported mode '{mode}'", file=sys.stderr)
    sys.exit(2)

PLACEHOLDER_SUBSTRINGS = (
    "your-backend.example",
    "your-domain.example",
    "your_backend_url",
    "backend_url",
    "api_base_url",
    "api_endpoint",
    "real-domain",
    "replace_with_",
    "example.com",
    "example.net",
    "example.org",
    "example-production-domain.invalid",
)

def emit_error_html(status_code, summary, reason, checks):
    if not error_html_out:
        return
    parent = os.path.dirname(os.path.abspath(error_html_out))
    os.makedirs(parent, exist_ok=True)
    items = "".join(f"<li>{html.escape(c)}</li>" for c in (checks or []))
    doc = f"""<!DOCTYPE html>
<html lang="ja">
<head>
<meta charset="utf-8">
<meta name="viewport" content="width=device-width, initial-scale=1.0">
<meta http-equiv="Content-Security-Policy" content="default-src 'none'; style-src 'unsafe-inline'; form-action 'none'">
<title>バックエンド接続エラー ({html.escape(status_code)})</title>
<style>
body{{font-family:system-ui,sans-serif;background:#0f172a;color:#e2e8f0;margin:0;padding:2rem;line-height:1.6}}
.card{{max-width:640px;margin:2rem auto;background:#1e293b;border:1px solid #ef4444;border-radius:10px;padding:1.5rem}}
h1{{margin:0 0 .5rem;font-size:1.25rem;color:#fca5a5}}
code{{background:#0f172a;padding:.15rem .4rem;border-radius:4px;color:#fcd34d}}
ul{{margin:.75rem 0 0;padding-left:1.25rem}}
</style>
</head>
<body>
<main class="card" role="alert">
<h1>{html.escape(summary)}</h1>
<p>状態コード: <code>{html.escape(status_code)}</code></p>
<p>{html.escape(reason)}</p>
{f'<h2>確認事項</h2><ul>{items}</ul>' if items else ''}
</main>
</body>
</html>
"""
    tmp = f"{error_html_out}.tmp.{os.getpid()}"
    with open(tmp, "w", encoding="utf-8", newline="\n") as f:
        f.write(doc)
    os.replace(tmp, error_html_out)

def print_user_error(status_code, summary, reason, checks=None):
    print("")
    print("--- ユーザー向け診断メッセージ（秘密情報・内部構成非開示） ---")
    print(summary)
    print(f"状態：{status_code}")
    print(f"原因：{reason}")
    if checks:
        print("確認事項：")
        for c in checks:
            print(f"- {c}")
    print("--------------------------------------------------------------")
    emit_error_html(status_code, summary, reason, checks)

def check_dns_tools():
    tools = {}
    for t in ("dig", "nslookup", "host", "getent"):
        tools[t] = shutil.which(t)
    return tools

print("=== Round 9 — 10-Stage Backend & DNS Connection Diagnostics ===")
print(f"UTC={time.strftime('%Y-%m-%dT%H:%M:%SZ', time.gmtime())}")
print(f"MODE={mode} ORIGIN_SCHEME={origin_scheme}")

# ------------------------------------------------------------------
# Stage 1: URL Configuration & Placeholder Detection
# ------------------------------------------------------------------
print("\n[Stage 1/10] URL設定検査")
if not raw_url or not raw_url.strip():
    print("STAGE_STATUS: URL_NOT_CONFIGURED")
    print_user_error(
        "URL_NOT_CONFIGURED",
        "「バックエンドURLが設定されていません」",
        "接続先のバックエンドURLが空または未設定です。",
        [
            "ローカル検証時は http://127.0.0.1:8080 を設定・起動しているか。",
            "ステージング/本番公開時は管理下の HTTPS バックエンドURLを設定したか。",
        ],
    )
    sys.exit(10)

if any(c in raw_url for c in ("\r", "\n", "\t", " ", "<", ">", "'", '"')):
    print("STAGE_STATUS: INVALID_HOSTNAME")
    print_user_error(
        "INVALID_HOSTNAME",
        "「バックエンド接続エラー」",
        "バックエンドURLに不正な文字または空白が含まれています。",
    )
    sys.exit(11)

low_raw = raw_url.lower()
if any(ph in low_raw for ph in PLACEHOLDER_SUBSTRINGS):
    print("STAGE_STATUS: PLACEHOLDER_URL_DETECTED")
    print_user_error(
        "PLACEHOLDER_URL_DETECTED",
        "「仮のバックエンドURLが検出されました。実際の接続先を設定してください」",
        "プレースホルダー（例: your-backend.example / example.com 等）が残っています。",
        [
            "ローカル直接起動には deploy/local/index.html (http://127.0.0.1:8080) を使用する。",
            "本番公開時は実在する管理下の HTTPS バックエンドドメインを設定する。",
        ],
    )
    sys.exit(11)

try:
    sp = urllib.parse.urlsplit(raw_url)
except ValueError:
    print("STAGE_STATUS: INVALID_HOSTNAME")
    sys.exit(11)

if sp.username is not None or sp.password is not None or sp.query or sp.fragment:
    print("STAGE_STATUS: INVALID_HOSTNAME (userinfo/query/fragment forbidden)")
    print_user_error(
        "INVALID_HOSTNAME",
        "「バックエンド接続エラー」",
        "URLに認証情報・クエリ文字列・フラグメントを含めることはできません。",
    )
    sys.exit(11)

scheme = sp.scheme.lower()
host = (sp.hostname or "").rstrip(".").lower()
port = sp.port
path = sp.path.rstrip("/")

if not host:
    print("STAGE_STATUS: INVALID_HOSTNAME")
    sys.exit(11)

if path not in ("", "/op", "/convert"):
    print(f"STAGE_STATUS: INVALID_HOSTNAME (unexpected path '{sp.path}')")
    sys.exit(11)

if mode == "LOCAL_HTTP_MODE":
    if scheme != "http" or host not in ("127.0.0.1", "localhost", "::1"):
        print(f"STAGE_STATUS: INVALID_HOSTNAME (LOCAL_HTTP_MODE requires http loopback, got scheme={scheme}, host={host})")
        sys.exit(12)
    effective_port = port or 80
else:
    # CLOUDFARE_STAGING_MODE / CLOUDFLARE_PRODUCTION_MODE
    if scheme != "https":
        print(f"STAGE_STATUS: TLS_CERTIFICATE_INVALID ({mode} requires https://, got {scheme}://)")
        sys.exit(12)
    try:
        ip_lit = ipaddress.ip_address(host)
        if not ip_lit.is_global or ip_lit.is_loopback or ip_lit.is_private:
            print(f"STAGE_STATUS: INVALID_HOSTNAME (local/private IP forbidden in {mode})")
            sys.exit(12)
    except ValueError:
        if host in ("localhost", "localhost.localdomain") or host.endswith((".localhost", ".local", ".internal", ".invalid")):
            print(f"STAGE_STATUS: INVALID_HOSTNAME (local domain forbidden in {mode})")
            sys.exit(12)
        if not re.fullmatch(r"[a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?(?:\.[a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?)+", host):
            print("STAGE_STATUS: INVALID_HOSTNAME")
            sys.exit(11)
    effective_port = port or 443

netloc = f"[{host}]" if ":" in host else host
if port:
    netloc = f"{netloc}:{port}"
base_origin = f"{scheme}://{netloc}"
print(f"URL_OK: origin={base_origin} (effective_port={effective_port})")

# ------------------------------------------------------------------
# Stage 2: Independent DNS Diagnostics Engine
# ------------------------------------------------------------------
print("\n[Stage 2/10] DNS名前解決検査")
dns_tools = check_dns_tools()
print("DNS_TOOLS:", {k: (v if v else "MISSING") for k, v in dns_tools.items()})

is_ip_literal = False
try:
    ipaddress.ip_address(host)
    is_ip_literal = True
except ValueError:
    is_ip_literal = False

dns_status = "DNS_READY"
resolved_addrs = []
a_records = []
aaaa_records = []
cname_records = []

if is_ip_literal:
    resolved_addrs = [host]
    print(f"DNS_STATUS: DNS_READY (IP literal {host})")
else:
    if dns_tools["dig"] is None and dns_tools["nslookup"] is None and dns_tools["host"] is None:
        print("DNS_RECORD_TOOL_NOTE: DNS_TOOL_MISSING (dig/nslookup/host unavailable; using libc getent + socket.getaddrinfo)")
    if dns_tools["dig"]:
        for rtype, bucket in (("A", a_records), ("AAAA", aaaa_records), ("CNAME", cname_records)):
            p = subprocess.run([dns_tools["dig"], "+short", "+time=3", "+tries=1", host, rtype], capture_output=True, text=True)
            for line in p.stdout.splitlines():
                line = line.strip()
                if line:
                    bucket.append(line)
    elif dns_tools["getent"]:
        p4 = subprocess.run([dns_tools["getent"], "ahostsv4", host], capture_output=True, text=True)
        for line in p4.stdout.splitlines():
            parts = line.split()
            if parts and parts[0] not in a_records:
                a_records.append(parts[0])
        p6 = subprocess.run([dns_tools["getent"], "ahostsv6", host], capture_output=True, text=True)
        for line in p6.stdout.splitlines():
            parts = line.split()
            if parts and parts[0] not in aaaa_records:
                aaaa_records.append(parts[0])

    try:
        infos = socket.getaddrinfo(host, effective_port, type=socket.SOCK_STREAM, flags=socket.AI_CANONNAME)
        for info in infos:
            addr = info[4][0].split("%")[0]
            if addr not in resolved_addrs:
                resolved_addrs.append(addr)
        if not resolved_addrs:
            dns_status = "DNS_NO_RECORD"
    except socket.gaierror as e:
        if e.errno == socket.EAI_AGAIN:
            dns_status = "DNS_TIMEOUT"
        elif e.errno == socket.EAI_NONAME:
            dns_status = "DNS_NAME_NOT_FOUND"
        elif e.errno == getattr(socket, "EAI_NODATA", -5):
            dns_status = "DNS_NO_RECORD"
        else:
            dns_status = "DNS_RESOLVER_ERROR"

    print(f"A_RECORDS={a_records or resolved_addrs} AAAA_RECORDS={aaaa_records} CNAME_RECORDS={cname_records if (dns_tools['dig'] or dns_tools['nslookup']) else ['TOOL_UNAVAILABLE']}")
    if dns_status != "DNS_READY":
        print(f"DNS_STATUS: {dns_status}")
        print("STAGE_STATUS: DNS_FAILED (subsequent HTTP stages halted; never treated as PASS)")
        print_user_error(
            "DNS_FAILED",
            "「バックエンド接続エラー」",
            f"設定されたバックエンドのホスト名を名前解決できません（{dns_status}）。",
            [
                "バックエンドURLが正しいか。",
                "DNSレコードが設定されているか。",
                "ドメインが実際に管理されているか。",
                "バックエンドサービスが正しい接続先で公開されているか。",
            ],
        )
        sys.exit(15)
    print(f"DNS_STATUS: DNS_READY (resolved={len(resolved_addrs)} address(es))")

# ------------------------------------------------------------------
# Stage 3: TCP Connection
# ------------------------------------------------------------------
print("\n[Stage 3/10] TCP接続検査")
tcp_ok = False
last_tcp_err = None
for addr in resolved_addrs:
    fam = socket.AF_INET6 if ":" in addr else socket.AF_INET
    s = socket.socket(fam, socket.SOCK_STREAM)
    s.settimeout(timeout)
    try:
        s.connect((addr, effective_port))
        tcp_ok = True
        s.close()
        break
    except TimeoutError:
        last_tcp_err = "TCP_TIMEOUT"
    except ConnectionRefusedError:
        last_tcp_err = "TCP_CONNECTION_REFUSED"
    except OSError:
        last_tcp_err = "TCP_CONNECTION_REFUSED"
    finally:
        try:
            s.close()
        except OSError:
            pass

if not tcp_ok:
    print(f"STAGE_STATUS: {last_tcp_err}")
    sys.exit(16)
print(f"TCP_STATUS: PASS (port {effective_port} reachable)")

# ------------------------------------------------------------------
# Stage 4: TLS Certificate Validation
# ------------------------------------------------------------------
print("\n[Stage 4/10] TLS証明書検証")
if scheme == "http":
    print("TLS_STATUS: SKIPPED_LOCAL_HTTP (plain HTTP strictly permitted only in LOCAL_HTTP_MODE)")
else:
    ctx = ssl.create_default_context()
    try:
        with socket.create_connection((host, effective_port), timeout=timeout) as sock:
            with ctx.wrap_socket(sock, server_hostname=host) as ssock:
                cert = ssock.getpeercert()
                print(f"TLS_STATUS: PASS (protocol={ssock.version()}, subject={cert.get('subject')}, notAfter={cert.get('notAfter')})")
    except ssl.SSLCertVerificationError as e:
        print(f"STAGE_STATUS: TLS_CERTIFICATE_INVALID ({e})")
        sys.exit(17)
    except (ssl.SSLError, OSError) as e:
        print(f"STAGE_STATUS: TLS_HANDSHAKE_FAILED ({e})")
        sys.exit(17)

# ------------------------------------------------------------------
# Stage 5: HTTP Connection (GET /)
# ------------------------------------------------------------------
print("\n[Stage 5/10] HTTP接続検査 (GET /)")
def do_http(method, path_str, body_bytes=None):
    url = f"{base_origin}{path_str}"
    headers = {}
    if body_bytes is not None:
        headers["Content-Type"] = "application/x-www-form-urlencoded"
    req = urllib.request.Request(url, data=body_bytes, headers=headers, method=method)
    try:
        with urllib.request.urlopen(req, timeout=timeout) as resp:
            return resp.status, dict(resp.headers), resp.read().decode("utf-8", "replace")
    except urllib.error.HTTPError as e:
        return e.code, dict(e.headers), e.read().decode("utf-8", "replace")
    except TimeoutError:
        return -28, {}, ""
    except urllib.error.URLError as e:
        return -7, {"error": str(e.reason)}, ""

st_root, hdr_root, body_root = do_http("GET", "/")
if st_root == -28:
    print("STAGE_STATUS: TCP_TIMEOUT")
    sys.exit(18)
if st_root < 0:
    print("STAGE_STATUS: TCP_CONNECTION_REFUSED")
    sys.exit(18)
if st_root in (401, 403):
    print(f"STAGE_STATUS: BACKEND_AUTH_REQUIRED (HTTP {st_root})")
    sys.exit(18)
if st_root == 404:
    print("STAGE_STATUS: HTTP_404")
    sys.exit(18)
if st_root >= 500:
    print(f"STAGE_STATUS: HTTP_{st_root}")
    sys.exit(18)
if st_root != 200:
    print(f"STAGE_STATUS: API_RESPONSE_INVALID (GET / returned HTTP {st_root})")
    sys.exit(18)
print(f"HTTP_GET_ROOT: HTTP_200 (bytes={len(body_root)})")

# ------------------------------------------------------------------
# Stage 6: Mixed Content & CORS Inspection
# ------------------------------------------------------------------
print("\n[Stage 6/10] CORS・混在コンテンツ・CSP検査")
if origin_scheme == "https" and scheme == "http":
    print("STAGE_STATUS: CORS_BLOCKED (MIXED_CONTENT_BLOCKED: https:// frontend cannot submit to http:// backend)")
    sys.exit(19)

st_opt, hdr_opt, _ = do_http("OPTIONS", "/op")
aco = hdr_opt.get("Access-Control-Allow-Origin") or hdr_root.get("Access-Control-Allow-Origin")
if aco == "*":
    print("WARNING: Wildcard Access-Control-Allow-Origin: * detected")
else:
    print(f"CORS_WILDCARD_ABSENT: Access-Control-Allow-Origin={aco or 'NONE'} (Zero-JS HTML form navigation compliant)")
print(f"OPTIONS /op -> HTTP {st_opt} (frozen C11 http.c allows GET/POST only -> 405 expected)")

# ------------------------------------------------------------------
# Stage 7 & 8: API Route & HTTP Method Matrix (/op & /convert)
# ------------------------------------------------------------------
print("\n[Stage 7-8/10] APIルート・HTTPメソッド検査 (/op, /convert)")
st_get_op, _, _ = do_http("GET", "/op")
st_get_cv, _, _ = do_http("GET", "/convert")
print(f"GET /op -> HTTP {st_get_op} (C11 http.c returns 404 on non-/ GET; NOT a calculation failure)")
print(f"GET /convert -> HTTP {st_get_cv} (C11 http.c returns 404 on non-/ GET; NOT a calculation failure)")
print(f"OPTIONS /op -> HTTP {st_opt} (C11 http.c returns 405 on unsupported method; expected)")
if st_get_op >= 500 or st_get_cv >= 500:
    print("STAGE_STATUS: HTTP_500")
    sys.exit(20)

# ------------------------------------------------------------------
# Stage 9 & 10: API Response & Real Calculation Verification (/op, /convert)
# ------------------------------------------------------------------
print("\n[Stage 9-10/10] APIレスポンス・実計算検証")
st_post_op, hdr_post_op, body_post_op = do_http("POST", "/op", b"expr=0.1+%2B+0.2&k=EQ")
if st_post_op == 404:
    print("STAGE_STATUS: HTTP_404 (/op)")
    sys.exit(21)
if st_post_op == 405:
    print("STAGE_STATUS: HTTP_405 (/op)")
    sys.exit(21)
if st_post_op >= 500:
    print(f"STAGE_STATUS: HTTP_500 (/op HTTP {st_post_op})")
    sys.exit(21)
if st_post_op != 200 or "3/10" not in body_post_op:
    print(f"STAGE_STATUS: API_RESPONSE_INVALID (/op status={st_post_op}, exact_3_10={'3/10' in body_post_op})")
    sys.exit(21)

st_post_cv, hdr_post_cv, body_post_cv = do_http("POST", "/convert", b"conv_cat=length&conv_val=10&conv_from=in&conv_to=mm")
if st_post_cv != 200 or "254" not in body_post_cv:
    print(f"STAGE_STATUS: API_RESPONSE_INVALID (/convert status={st_post_cv}, exact_254={'254' in body_post_cv})")
    sys.exit(21)

def hget(hdrs, key):
    kl = key.lower()
    for k, v in hdrs.items():
        if k.lower() == kl:
            return v
    return ""

cc_op = hget(hdr_post_op, "Cache-Control")
ct_op = hget(hdr_post_op, "Content-Type")
csp_op = hget(hdr_post_op, "Content-Security-Policy")
xcto_op = hget(hdr_post_op, "X-Content-Type-Options")
xfo_op = hget(hdr_post_op, "X-Frame-Options")

cc_cv = hget(hdr_post_cv, "Cache-Control")
ct_cv = hget(hdr_post_cv, "Content-Type")

if "no-store" not in cc_op.lower() or "no-store" not in cc_cv.lower():
    print(f"STAGE_STATUS: API_RESPONSE_INVALID (missing Cache-Control: no-store, op='{cc_op}', cv='{cc_cv}')")
    sys.exit(21)
if "text/html" not in ct_op.lower() or "text/html" not in ct_cv.lower():
    print(f"STAGE_STATUS: API_RESPONSE_INVALID (unexpected Content-Type, op='{ct_op}', cv='{ct_cv}')")
    sys.exit(21)

print(f"POST /op -> HTTP_{st_post_op} (exact '3/10' verified, Content-Type={ct_op}, Cache-Control={cc_op}, CSP={csp_op}, X-Content-Type-Options={xcto_op}, X-Frame-Options={xfo_op})")
print(f"POST /convert -> HTTP_{st_post_cv} (exact '254' verified, Content-Type={ct_cv}, Cache-Control={cc_cv})")
print("FINAL_STAGE_STATUS: BACKEND_READY")
PY
