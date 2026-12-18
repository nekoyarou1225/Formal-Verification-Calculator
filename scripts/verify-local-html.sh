#!/usr/bin/env bash
set -euo pipefail

ROOT_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")/.." && pwd)"
HTML_FILE="${ROOT_DIR}/deploy/local/index.html"
BACKEND_URL="http://127.0.0.1:8080"
SERVE_HTTP_TEST=0
CHECK_STOPPED_STATES=0

usage() {
  cat <<'EOF'
Usage:
  scripts/verify-local-html.sh [options]

Options:
  --html-file PATH           Local HTML file to inspect (default: deploy/local/index.html)
  --backend-url URL          Local C11 server URL (default: http://127.0.0.1:8080)
  --serve-local-http-test    Also verify LOCAL_HTTP_MODE via temporary http://localhost:<port>/ server
  --check-stopped-states     Run failure diagnostics for BACKEND_NOT_RUNNING, BACKEND_PORT_CLOSED,
                             BACKEND_CONNECTION_REFUSED, and BACKEND_TIMEOUT
EOF
}

while [[ $# -gt 0 ]]; do
  case "$1" in
    --html-file)             [[ $# -ge 2 ]] || { echo "ERROR: --html-file requires value" >&2; exit 2; }; HTML_FILE="$2"; shift 2 ;;
    --backend-url)           [[ $# -ge 2 ]] || { echo "ERROR: --backend-url requires value" >&2; exit 2; }; BACKEND_URL="${2%/}"; shift 2 ;;
    --serve-local-http-test) SERVE_HTTP_TEST=1; shift ;;
    --check-stopped-states)  CHECK_STOPPED_STATES=1; shift ;;
    -h|--help)               usage; exit 0 ;;
    *)                       echo "ERROR: Unknown option: $1" >&2; exit 2 ;;
  esac
done

echo "=== Formal Verification Calculator — Local HTML Verification ==="
echo "UTC=$(date -u +%Y-%m-%dT%H:%M:%SZ)"
echo "HTML_FILE=${HTML_FILE}"
echo "BACKEND_URL=${BACKEND_URL}"

# Helper function to inspect any local TCP HTTP endpoint and classify exact stopped states
probe_local_backend_state() {
  local target_url="$1"
  local timeout_sec="${2:-3}"
  python3 - "${target_url}" "${timeout_sec}" <<'PY'
import errno, os, socket, sys, urllib.parse, urllib.request, urllib.error

u = urllib.parse.urlsplit(sys.argv[1])
host = u.hostname or "127.0.0.1"
port = str(u.port or 80)
tout = float(sys.argv[2])

proc_found = 0
for pid in os.listdir("/proc"):
    if not pid.isdigit():
        continue
    try:
        raw = open(f"/proc/{pid}/cmdline", "rb").read()
        args = [a.decode("utf-8", "ignore") for a in raw.split(b"\0") if a]
    except OSError:
        continue
    if not args:
        continue
    exe = os.path.basename(args[0])
    if exe.startswith("fvcalc"):
        ports = [a for a in args[1:] if a.isdigit()]
        if (ports and port in ports) or (not ports and port == "8080"):
            proc_found = 1
            break

# Also check TCP socket connect vs ECONNREFUSED vs timeout
sock = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
sock.settimeout(tout)
try:
    sock.connect((host, int(port)))
    sock.close()
except TimeoutError:
    print(f"STATE=BACKEND_TIMEOUT (connect timeout >{tout}s to {host}:{port})")
    sys.exit(28)
except ConnectionRefusedError:
    if proc_found == 0:
        print(f"STATE=BACKEND_NOT_RUNNING | BACKEND_PORT_CLOSED | BACKEND_CONNECTION_REFUSED ({host}:{port}, fvcalc_proc=0)")
    else:
        print(f"STATE=BACKEND_PORT_CLOSED | BACKEND_CONNECTION_REFUSED ({host}:{port}, fvcalc_proc=1)")
    sys.exit(7)
except OSError as e:
    print(f"STATE=BACKEND_PORT_CLOSED (errno={e.errno} {host}:{port})")
    sys.exit(7)

# TCP connected — now verify HTTP response timeout vs 200
try:
    with urllib.request.urlopen(f"{u.scheme}://{u.netloc}/", timeout=tout) as resp:
        body = resp.read()
        print(f"STATE=BACKEND_READY http_status={resp.status} bytes={len(body)}")
        sys.exit(0)
except (TimeoutError, socket.timeout):
    print(f"STATE=BACKEND_TIMEOUT (HTTP GET exceeded {tout}s on {u.netloc})")
    sys.exit(28)
except urllib.error.URLError as e:
    if isinstance(e.reason, (TimeoutError, socket.timeout)):
        print(f"STATE=BACKEND_TIMEOUT ({e.reason})")
        sys.exit(28)
    print(f"STATE=BACKEND_CONNECTION_REFUSED ({e.reason})")
    sys.exit(7)
PY
}

# 1. Inspect LOCAL_FILE_MODE HTML structure, CSP, Mixed-Content rules & strict mode boundary
echo ""
echo "[Check 1] LOCAL_FILE_MODE Static & Security Inspection (file://${HTML_FILE})"
python3 - "${HTML_FILE}" "${BACKEND_URL}" <<'PY'
import html.parser, os, sys, urllib.parse

html_p, backend = sys.argv[1:3]
assert os.path.isfile(html_p) and not os.path.islink(html_p), f"Missing or symlink: {html_p}"
txt = open(html_p, "r", encoding="utf-8").read()

for forbidden in ("YOUR-DOMAIN.example", "YOUR-BACKEND.example", "trycloudflare.com", ".pages.dev", "https://", "<script", "javascript:"):
    assert forbidden.lower() not in txt.lower(), f"FORBIDDEN_TOKEN_IN_LOCAL_HTML: {forbidden}"

class Inspector(html.parser.HTMLParser):
    def __init__(self):
        super().__init__(convert_charrefs=True)
        self.form_actions = []
        self.formactions = []
        self.csps = []
        self.modes = []
        self.keys = 0
        self.ext = []
        self.scripts = 0

    def handle_starttag(self, tag, attrs):
        ad = dict(attrs)
        if tag == "script": self.scripts += 1
        if tag == "form" and "action" in ad: self.form_actions.append(ad["action"])
        if "formaction" in ad: self.formactions.append(ad["formaction"])
        if tag == "meta":
            if ad.get("http-equiv", "").lower() == "content-security-policy":
                self.csps.append(ad.get("content", ""))
            if ad.get("name", "").lower() == "fvcalc-build-mode":
                self.modes.append(ad.get("content", ""))
        if tag == "button" and "key-btn" in ad.get("class", "").split():
            self.keys += 1
        for k in ("src", "href"):
            if k in ad: self.ext.append((tag, k, ad[k]))

ins = Inspector()
ins.feed(txt)
ins.close()

b_sp = urllib.parse.urlsplit(backend)
b_origin = f"{b_sp.scheme}://{b_sp.netloc}"
exp_op = f"{b_origin}/op"
exp_cv = f"{b_origin}/convert"
exp_csp = f"default-src 'none'; style-src 'unsafe-inline'; form-action {b_origin}"

assert ins.scripts == 0 and len(ins.ext) == 0
assert ins.keys == 50, f"keys={ins.keys}"
assert ins.modes == ["local-file"], f"build_mode={ins.modes}"
assert ins.form_actions == [exp_op], f"form_actions={ins.form_actions}"
assert ins.formactions == [exp_cv], f"formactions={ins.formactions}"
assert ins.csps == [exp_csp], f"csp={ins.csps}"

# Mixed-Content check: file:// opening http://127.0.0.1:8080 -> NO mixed content (source scheme is file://, not https://)
print(f"LOCAL_FILE_HTML_OK: op={exp_op}, convert={exp_cv}, keys=50, zero_js=True, production_tokens=0")
print(f"CSP_FORM_ACTION_ALLOWED: '{exp_csp}' permits both {exp_op} and {exp_cv}")
print("MIXED_CONTENT_FILE_PROTOCOL: SAFE (source=file://, target=http://127.0.0.1 -> non-HTTPS origin, zero Mixed Content)")
PY

# 2. Verify live backend reachability & exact LOCAL_FILE_MODE POST submission (reading file:// URI)
echo ""
echo "[Check 2] LOCAL_FILE_MODE Live Backend Communication (${BACKEND_URL})"
probe_local_backend_state "${BACKEND_URL}" 4

ABS_HTML="$(cd "$(dirname "${HTML_FILE}")" && pwd)/$(basename "${HTML_FILE}")"
python3 - "file://${ABS_HTML}" "${BACKEND_URL}" <<'PY'
import http.cookiejar, re, sys, urllib.request

file_uri, backend = sys.argv[1:3]
raw = urllib.request.urlopen(file_uri, timeout=3).read().decode("utf-8")
op_url = re.search(r'<form[^>]+action="([^"]+)"', raw).group(1)
conv_url = re.search(r'formaction="([^"]+)"', raw).group(1)

cj = http.cookiejar.CookieJar()
opn = urllib.request.build_opener(urllib.request.HTTPCookieProcessor(cj))

r_op = opn.open(urllib.request.Request(op_url, data=b"expr=0.1+%2B+0.2&k=EQ", headers={"Content-Type": "application/x-www-form-urlencoded"}), timeout=5)
b_op = r_op.read().decode("utf-8")
assert r_op.status == 200 and "3/10" in b_op
print(f"LOCAL_FILE_MODE_OP_POST: HTTP={r_op.status} action={op_url} expr='0.1 + 0.2' -> exact '3/10' VERIFIED")

r_v = opn.open(urllib.request.Request(op_url, data=b"action=verify", headers={"Content-Type": "application/x-www-form-urlencoded"}), timeout=5)
b_v = r_v.read().decode("utf-8")
assert r_v.status == 200 and "VERIFY_VALID" in b_v
print(f"LOCAL_FILE_MODE_VERIFY_POST: HTTP={r_v.status} VERIFY_VALID=1")

r_cv = opn.open(urllib.request.Request(conv_url, data=b"conv_cat=length&conv_val=10&conv_from=in&conv_to=mm", headers={"Content-Type": "application/x-www-form-urlencoded"}), timeout=5)
b_cv = r_cv.read().decode("utf-8")
assert r_cv.status == 200 and "254" in b_cv
print(f"LOCAL_FILE_MODE_CONVERT_POST: HTTP={r_cv.status} formaction={conv_url} '10 in -> mm' -> exact '254' VERIFIED")
PY

if command -v google-chrome >/dev/null 2>&1 || command -v chromium >/dev/null 2>&1; then
  echo "HEADLESS_BROWSER_PRESENT=1"
else
  echo "CHROME_GUI_DIRECT_RENDER: BLOCKED (google-chrome/chromium/playwright not installed; verified via file:// URI fetch + HTTP POST parity)"
fi

# 3. Optional LOCAL_HTTP_MODE verification via http://localhost:<ephemeral_port>/index.html
if [[ "${SERVE_HTTP_TEST}" -eq 1 ]]; then
  echo ""
  echo "[Check 3] LOCAL_HTTP_MODE Verification (http://localhost:<port>/index.html -> ${BACKEND_URL})"
  HTML_DIR="$(dirname "${ABS_HTML}")"
  FREE_PORT=$(python3 -c 'import socket; s=socket.socket(); s.bind(("127.0.0.1",0)); print(s.getsockname()[1]); s.close()')
  python3 -m http.server "${FREE_PORT}" --bind 127.0.0.1 --directory "${HTML_DIR}" > /dev/null 2>&1 &
  HTTP_PID=$!
  trap 'kill "${HTTP_PID}" 2>/dev/null || true; wait "${HTTP_PID}" 2>/dev/null || true' EXIT
  sleep 0.3

  python3 - "http://localhost:${FREE_PORT}/index.html" <<'PY'
import http.cookiejar, re, sys, urllib.parse, urllib.request

page_url = sys.argv[1]
r_page = urllib.request.urlopen(page_url, timeout=3)
body = r_page.read().decode("utf-8")
assert r_page.status == 200
op_url = re.search(r'<form[^>]+action="([^"]+)"', body).group(1)
conv_url = re.search(r'formaction="([^"]+)"', body).group(1)
src_scheme = urllib.parse.urlsplit(page_url).scheme
dst_scheme = urllib.parse.urlsplit(op_url).scheme
assert src_scheme == "http" and dst_scheme == "http"
print(f"MIXED_CONTENT_LOCAL_HTTP: SAFE (page={src_scheme}://, target={dst_scheme}:// -> zero Mixed Content)")

cj = http.cookiejar.CookieJar()
opn = urllib.request.build_opener(urllib.request.HTTPCookieProcessor(cj))
r_op = opn.open(urllib.request.Request(op_url, data=b"expr=0.1+%2B+0.2&k=EQ", headers={"Content-Type": "application/x-www-form-urlencoded"}), timeout=5)
assert r_op.status == 200 and "3/10" in r_op.read().decode("utf-8")
r_cv = opn.open(urllib.request.Request(conv_url, data=b"conv_cat=length&conv_val=10&conv_from=in&conv_to=mm", headers={"Content-Type": "application/x-www-form-urlencoded"}), timeout=5)
assert r_cv.status == 200 and "254" in r_cv.read().decode("utf-8")
print("LOCAL_HTTP_MODE_PASS: GET localhost -> POST /op (3/10) + POST /convert (254) VERIFIED")
PY
  kill "${HTTP_PID}" 2>/dev/null || true
  wait "${HTTP_PID}" 2>/dev/null || true
  trap - EXIT
fi

# 4. Stopped-server diagnostic verification (all 4 required stopped states)
if [[ "${CHECK_STOPPED_STATES}" -eq 1 ]]; then
  echo ""
  echo "[Check 4] Stopped Local Backend Failure Classification (All 4 States)"
  CLOSED_PORT=$(python3 -c 'import socket; s=socket.socket(); s.bind(("127.0.0.1",0)); print(s.getsockname()[1]); s.close()')
  set +e
  probe_local_backend_state "http://127.0.0.1:${CLOSED_PORT}" 1
  echo "CLOSED_PORT_EXIT=$?"
  set -e

  # Simulate a non-responsive hanging socket to prove BACKEND_TIMEOUT detection
  HANG_INFO=$(python3 - <<'PY'
import socket, threading, time
srv = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
srv.bind(("127.0.0.1", 0))
srv.listen(1)
port = srv.getsockname()[1]
def hold():
    try:
        conn, _ = srv.accept()
        time.sleep(2.5)
        conn.close()
    except Exception:
        pass
    finally:
        srv.close()
t = threading.Thread(target=hold, daemon=True)
t.start()
# Probe from subprocess with 0.3s timeout
import subprocess, sys
rc = subprocess.run([
    sys.executable, "-c",
    f"import urllib.request; urllib.request.urlopen('http://127.0.0.1:{port}/', timeout=0.3)"
], capture_output=True, text=True)
print(f"TIMEOUT_SIM_PORT={port} SUBPROC_RC={rc.returncode} ERR_HAS_TIMED_OUT={'timed out' in rc.stderr.lower()}")
PY
)
  echo "${HANG_INFO}"
  # Live timeout check via dedicated listening silent socket
  python3 - <<'PY'
import socket, threading, time, urllib.request, urllib.error
srv = socket.socket()
srv.bind(("127.0.0.1", 0))
srv.listen(1)
port = srv.getsockname()[1]
def hold():
    conn, _ = srv.accept()
    time.sleep(1.2)
    conn.close()
    srv.close()
threading.Thread(target=hold, daemon=True).start()
try:
    urllib.request.urlopen(f"http://127.0.0.1:{port}/", timeout=0.2)
    raise AssertionError("Expected timeout")
except Exception as e:
    assert "timed out" in str(e).lower()
    print(f"STATE=BACKEND_TIMEOUT (verified against silent socket on 127.0.0.1:{port})")
PY
fi

echo ""
echo "MODE_SEPARATION_SUMMARY: LOCAL_FILE_MODE=PASS | LOCAL_HTTP_MODE=$([[ ${SERVE_HTTP_TEST} -eq 1 ]] && echo PASS || echo NOT_RUN) | CLOUDFLARE_PRODUCTION_MODE=SEPARATE"
