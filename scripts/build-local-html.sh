#!/usr/bin/env bash
set -euo pipefail

ROOT_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")/.." && pwd)"
PORT="8080"
OUT_FILE="${ROOT_DIR}/deploy/local/index.html"

usage() {
  cat <<'EOF'
Usage:
  scripts/build-local-html.sh [--port PORT] [--out-file PATH]

Generates local-only Zero-JS calculator HTML via frozen C11 `--emit-panel`:
  - Default output: deploy/local/index.html
  - Compute POST target: http://127.0.0.1:<port>/op
  - Convert POST target: http://127.0.0.1:<port>/convert
EOF
}

while [[ $# -gt 0 ]]; do
  case "$1" in
    --port)     [[ $# -ge 2 ]] || { echo "ERROR: --port requires value" >&2; exit 2; }; PORT="$2"; shift 2 ;;
    --out-file) [[ $# -ge 2 ]] || { echo "ERROR: --out-file requires value" >&2; exit 2; }; OUT_FILE="$2"; shift 2 ;;
    -h|--help)  usage; exit 0 ;;
    *)          echo "ERROR: Unknown option: $1" >&2; exit 2 ;;
  esac
done

if ! [[ "${PORT}" =~ ^[0-9]{1,5}$ ]] || [[ "${PORT}" -lt 1 || "${PORT}" -gt 65535 ]]; then
  echo "ERROR: Invalid port '${PORT}' (must be 1..65535)" >&2
  exit 2
fi

if [[ "${OUT_FILE}" == *".."* ]] || [[ -L "${OUT_FILE}" ]]; then
  echo "ERROR: Invalid --out-file (path traversal or symlink forbidden): ${OUT_FILE}" >&2
  exit 2
fi

# Never overwrite frozen root index.html or deploy/cloudflare/pages/index.html!
OUT_REAL="$(mkdir -p "$(dirname "${OUT_FILE}")" && cd "$(dirname "${OUT_FILE}")" && pwd)/$(basename "${OUT_FILE}")"
if [[ "${OUT_REAL}" == "${ROOT_DIR}/index.html" ]] || [[ "${OUT_REAL}" == "${ROOT_DIR}/deploy/cloudflare/pages/"* ]]; then
  echo "ERROR: BOUNDARY_VIOLATION: build-local-html.sh must NEVER write to root index.html or deploy/cloudflare/pages/" >&2
  exit 14
fi

OP_URL="http://127.0.0.1:${PORT}/op"
CONV_URL="http://127.0.0.1:${PORT}/convert"
EXPECTED_CSP="default-src 'none'; style-src 'unsafe-inline'; form-action http://127.0.0.1:${PORT}"

TMP_WORK="$(mktemp -d /tmp/fvcalc_local_build_XXXXXX)"
cleanup() { rm -rf "${TMP_WORK}"; }
trap cleanup EXIT

FVCALC_BIN="${FVCALC_BIN:-}"
if [[ -z "${FVCALC_BIN}" || ! -x "${FVCALC_BIN}" ]]; then
  FVCALC_BIN="${TMP_WORK}/fvcalc_local_gen"
  gcc -std=c11 -D_POSIX_C_SOURCE=200809L -Wall -Wextra -Werror -pedantic -O2 -ffp-contract=off \
    -fstack-protector-strong -D_FORTIFY_SOURCE=3 -fPIE -pie -Wl,-z,relro,-z,now \
    "${ROOT_DIR}/main.c" "${ROOT_DIR}/http.c" "${ROOT_DIR}/session.c" "${ROOT_DIR}/calc.c" \
    "${ROOT_DIR}/codegen.c" "${ROOT_DIR}/bignum.c" "${ROOT_DIR}/consts.c" "${ROOT_DIR}/units.c" \
    "${ROOT_DIR}/keys.c" "${ROOT_DIR}/sha256_x86_64.S" "${ROOT_DIR}/bignum_x86_64.S" \
    -lm -o "${FVCALC_BIN}"
fi

TMP_RAW="${TMP_WORK}/raw.html"
TMP_OUT="${TMP_WORK}/local_index.html"
"${FVCALC_BIN}" --emit-panel "${OP_URL}" > "${TMP_RAW}"

python3 - "${TMP_RAW}" "${TMP_OUT}" "${OP_URL}" "${CONV_URL}" "${EXPECTED_CSP}" <<'PY'
import sys, re, html.parser

raw_p, out_p, op_url, conv_url, exp_csp = sys.argv[1:6]
raw = open(raw_p, "r", encoding="utf-8").read()

clean = re.sub(
    r"^\s*\./fvcalc --emit-panel https://YOUR-DOMAIN\.example/op > index\.html\s*$",
    "    ./scripts/build-local-html.sh",
    raw,
    flags=re.MULTILINE,
)

local_meta = '<meta name="fvcalc-build-mode" content="local-file">\n<!-- FVCALC_LOCAL_FILE_MODE: ONLY FOR LOCAL http://127.0.0.1 -->'
clean = clean.replace(
    '<meta name="viewport" content="width=device-width, initial-scale=1.0">',
    f'<meta name="viewport" content="width=device-width, initial-scale=1.0">\n{local_meta}',
    1,
)

for bad in ("YOUR-DOMAIN.example", "YOUR-BACKEND.example", "trycloudflare.com", ".pages.dev", "https://", "<script", "javascript:"):
    assert bad.lower() not in clean.lower(), f"Prohibited token '{bad}' found in local HTML"

class LocalCheck(html.parser.HTMLParser):
    def __init__(self):
        super().__init__(convert_charrefs=True)
        self.form_actions = []
        self.formactions = []
        self.csps = []
        self.modes = []
        self.keys = 0
        self.scripts = 0
        self.ext = []
        self.events = []

    def handle_starttag(self, tag, attrs):
        ad = dict(attrs)
        if tag == "script": self.scripts += 1
        for k in ad:
            if k.lower().startswith("on"): self.events.append((tag, k))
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

lc = LocalCheck()
lc.feed(clean)
lc.close()

assert lc.scripts == 0 and not lc.events
assert lc.ext == []
assert lc.keys == 50, f"keys={lc.keys}"
assert lc.modes == ["local-file"], f"modes={lc.modes}"
assert lc.form_actions == [op_url], f"actions={lc.form_actions}"
assert lc.formactions == [conv_url], f"formactions={lc.formactions}"
assert lc.csps == [exp_csp], f"csp={lc.csps}"

open(out_p, "w", encoding="utf-8", newline="\n").write(clean)
PY

install -m 0644 "${TMP_OUT}" "${OUT_REAL}.tmp.$$"
mv -f "${OUT_REAL}.tmp.$$" "${OUT_REAL}"
SHA="$(sha256sum "${OUT_REAL}" | awk '{print $1}')"
echo "LOCAL_HTML_READY (LOCAL_FILE_MODE): ${OUT_REAL} (sha256=${SHA}, op=${OP_URL}, convert=${CONV_URL})"
