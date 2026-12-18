#!/usr/bin/env python3
"""
Round 8 Fail-Closed Cloudflare Pages Deployment & Strict Allowlist Verifier.
Enforces strict file allowlist (no hidden files, no hardlinks/symlinks/FIFOs/devices,
owner/size/UTF-8/LF checks) and strict staging vs production artifact isolation.
"""
import argparse
import hashlib
import html.parser
import ipaddress
import os
import re
import stat
import sys
import urllib.parse


ALLOWED_FILES = {
    "index.html",
    "_headers",
    "DEPLOYMENT_INFO.txt",
}

MAX_FILE_BYTES = 512 * 1024  # 512 KiB strict cap per static file

SECRET_PATTERNS = [
    ("PrivateKey", r"-----BEGIN [A-Z ]*PRIVATE KEY-----"),
    ("TunnelCredsJson", r'"AccountTag"\s*:|"TunnelSecret"\s*:'),
    ("CloudflareApiTokenEnv", r"CLOUDFLARE_API_TOKEN\s*=\s*[A-Za-z0-9_\-]{12,}"),
    ("BearerToken", r"Authorization:\s*Bearer\s+[A-Za-z0-9._\-]{12,}"),
    ("AIzaKey", r"AIza[0-9A-Za-z\-_]{20,}"),
    ("CorsWildcard", r"Access-Control-Allow-Origin:\s*\*"),
]


class HtmlInspector(html.parser.HTMLParser):
    def __init__(self):
        super().__init__(convert_charrefs=True)
        self.form_actions = []
        self.formactions = []
        self.csps = []
        self.build_modes = []
        self.ext_refs = []
        self.inline_events = []
        self.scripts = 0
        self.keypad_buttons = 0
        self.style_seen = False

    def handle_starttag(self, tag, attrs):
        ad = dict(attrs)
        if tag == "script":
            self.scripts += 1
        if tag == "style":
            self.style_seen = True
        for k in ad:
            if k.lower().startswith("on"):
                self.inline_events.append((tag, k))
        if tag == "form" and "action" in ad:
            self.form_actions.append(ad["action"])
        if "formaction" in ad:
            self.formactions.append(ad["formaction"])
        if tag == "meta":
            if ad.get("http-equiv", "").lower() == "content-security-policy":
                self.csps.append(ad.get("content", ""))
            if ad.get("name", "").lower() == "fvcalc-build-mode":
                self.build_modes.append(ad.get("content", ""))
        if tag == "button" and "key-btn" in ad.get("class", "").split():
            self.keypad_buttons += 1
        for k in ("src", "href"):
            if k in ad:
                self.ext_refs.append((tag, k, ad[k]))


def check_file_safe(path, expected_uid, allow_empty=False):
    if not os.path.lexists(path):
        return None, f"PAGES_INDEX_MISSING: {path} does not exist"
    st = os.lstat(path)
    if stat.S_ISLNK(st.st_mode):
        return None, f"PAGES_FILE_REFERENCE_ERROR: symlink forbidden ({path})"
    if stat.S_ISFIFO(st.st_mode) or stat.S_ISSOCK(st.st_mode) or stat.S_ISCHR(st.st_mode) or stat.S_ISBLK(st.st_mode):
        return None, f"PAGES_FILE_REFERENCE_ERROR: special file (FIFO/socket/device) forbidden ({path})"
    if not stat.S_ISREG(st.st_mode):
        return None, f"PAGES_FILE_REFERENCE_ERROR: non-regular file forbidden ({path})"
    if st.st_nlink != 1:
        return None, f"PAGES_FILE_REFERENCE_ERROR: hardlink forbidden (nlink={st.st_nlink}) ({path})"
    if st.st_uid != expected_uid:
        return None, f"PAGES_FILE_REFERENCE_ERROR: file owner mismatch (uid={st.st_uid} != {expected_uid}) ({path})"
    if st.st_size > MAX_FILE_BYTES:
        return None, f"PAGES_ARTIFACT_INVALID: file size {st.st_size} exceeds {MAX_FILE_BYTES} bytes ({path})"

    raw = open(path, "rb").read()
    if not allow_empty and len(raw) == 0:
        return None, f"PAGES_FILE_REFERENCE_ERROR: empty file ({path})"
    if b"\r\n" in raw:
        return None, f"PAGES_FILE_REFERENCE_ERROR: CRLF line ending detected ({path})"
    try:
        txt = raw.decode("utf-8")
    except UnicodeDecodeError as e:
        return None, f"PAGES_FILE_REFERENCE_ERROR: invalid UTF-8 ({path}): {e}"
    return (raw, txt, hashlib.sha256(raw).hexdigest()), None


def parse_headers_csp(headers_txt):
    section = None
    csps = {}
    for raw_line in headers_txt.splitlines():
        line = raw_line.strip()
        if not line:
            section = None
            continue
        if not raw_line.startswith((" ", "\t")):
            section = line
            continue
        if section in ("/", "/index.html") and line.lower().startswith("content-security-policy:"):
            csps[section] = line.split(":", 1)[1].strip()
    return csps


def is_staging_or_local_host(host):
    if not host:
        return True
    h = host.rstrip(".").lower()
    if h == "localhost" or h.endswith((".localhost", ".local", ".internal", ".invalid")):
        return True
    try:
        ip = ipaddress.ip_address(h)
        mapped = getattr(ip, "ipv4_mapped", None)
        if mapped is not None:
            ip = mapped
        return not (
            ip.is_global
            and not ip.is_loopback
            and not ip.is_private
            and not ip.is_link_local
            and not ip.is_unspecified
            and not ip.is_multicast
            and not ip.is_reserved
        )
    except ValueError:
        return False


def main():
    ap = argparse.ArgumentParser()
    ap.add_argument("--pages-dir", default="deploy/cloudflare/pages")
    ap.add_argument("--expected-op-url", default="")
    ap.add_argument("--mode", choices=("production", "staging"), default="production")
    args = ap.parse_args()

    print(f"=== Round 8 Fail-Closed Pages Artifact Verification (mode={args.mode}) ===")

    if ".." in os.path.normpath(args.pages_dir).split(os.sep):
        print(f"PAGES_BUILD_BLOCKED: path traversal rejected in pages-dir: {args.pages_dir}")
        return 2
    if not os.path.lexists(args.pages_dir) or os.path.islink(args.pages_dir) or not os.path.isdir(args.pages_dir):
        print(f"PAGES_BUILD_BLOCKED: invalid non-directory or symlink pages-dir: {args.pages_dir}")
        return 2

    expected_uid = os.getuid()
    entries = sorted(os.listdir(args.pages_dir))

    # Strict allowlist: reject ANY unknown file, hidden file, or subdirectory!
    for entry in entries:
        fp = os.path.join(args.pages_dir, entry)
        st = os.lstat(fp)
        if stat.S_ISLNK(st.st_mode):
            print(f"PAGES_ARTIFACT_INVALID: symlink forbidden in Pages dir: {fp}")
            return 4
        if stat.S_ISDIR(st.st_mode):
            print(f"PAGES_ARTIFACT_INVALID: unexpected subdirectory forbidden in Pages dir: {fp}")
            return 4
        if entry not in ALLOWED_FILES:
            if entry.startswith(".env") or entry.startswith(".last_backend") or entry.endswith((".key", ".pem", ".log", ".c", ".h", ".S", ".o", ".so")):
                print(f"PAGES_SECRET_LEAK: forbidden non-allowlisted file in Pages dir: {fp}")
                return 5
            print(f"PAGES_ARTIFACT_INVALID: non-allowlisted file '{entry}' rejected (allowed: {sorted(ALLOWED_FILES)})")
            return 5

    # Ensure index.html is present and non-empty first
    idx_path = os.path.join(args.pages_dir, "index.html")
    if not os.path.lexists(idx_path):
        print(f"PAGES_INDEX_MISSING: {idx_path} does not exist")
        return 10
    idx_st = os.lstat(idx_path)
    if stat.S_ISLNK(idx_st.st_mode) or not stat.S_ISREG(idx_st.st_mode) or idx_st.st_nlink != 1:
        print(f"PAGES_FILE_REFERENCE_ERROR: {idx_path} failed regular/symlink/hardlink check")
        return 11
    if idx_st.st_size == 0:
        print(f"PAGES_INDEX_EMPTY: {idx_path} is 0 bytes")
        return 12

    file_data = {}
    for req_name in ("_headers", "DEPLOYMENT_INFO.txt", "index.html"):
        req_path = os.path.join(args.pages_dir, req_name)
        res, err = check_file_safe(req_path, expected_uid)
        if err:
            print(f"PAGES_ARTIFACT_INVALID: {err}")
            return 13
        raw, txt, sha = res
        file_data[req_name] = (raw, txt, sha)
        for sname, spat in SECRET_PATTERNS:
            if re.search(spat, txt):
                print(f"PAGES_SECRET_LEAK: {sname} detected in {req_path}")
                return 7
        for bad in ("YOUR-BACKEND.example", "YOUR-DOMAIN.example", "<REAL-DOMAIN>", "REPLACE_WITH_"):
            if bad in txt:
                print(f"PAGES_BUILD_BLOCKED: placeholder token '{bad}' detected in {req_path}")
                return 8
        print(f"ALLOWLIST_FILE_OK: {req_name} ({len(raw)} bytes, sha256={sha[:12]})")

    raw_idx, idx_txt, idx_sha = file_data["index.html"]
    hi = HtmlInspector()
    hi.feed(idx_txt)
    hi.close()

    if hi.scripts != 0 or hi.inline_events or "javascript:" in idx_txt.lower():
        print("PAGES_ARTIFACT_INVALID: JavaScript or inline event handler detected in index.html")
        return 14
    if not hi.style_seen:
        print("PAGES_ARTIFACT_INVALID: missing inline <style> in index.html")
        return 15
    if hi.keypad_buttons != 50:
        print(f"PAGES_ARTIFACT_INVALID: expected 50 keypad buttons, found {hi.keypad_buttons}")
        return 16
    if len(hi.ext_refs) != 0:
        print(f"PAGES_ARTIFACT_INVALID: unexpected external src/href references: {hi.ext_refs}")
        return 17
    if len(hi.form_actions) != 1 or len(hi.formactions) != 1:
        print(f"PAGES_FORM_ACTION_MISMATCH: expected 1 form action & 1 formaction, got {hi.form_actions}, {hi.formactions}")
        return 18

    op_url = hi.form_actions[0]
    conv_url = hi.formactions[0]
    parsed_op = urllib.parse.urlsplit(op_url)
    parsed_cv = urllib.parse.urlsplit(conv_url)
    origin = f"{parsed_op.scheme}://{parsed_op.netloc}"

    if parsed_op.scheme not in ("http", "https") or not parsed_op.netloc or parsed_op.path != "/op":
        print(f"PAGES_FORM_ACTION_MISMATCH: invalid form action {op_url}")
        return 19
    if parsed_cv.scheme != parsed_op.scheme or parsed_cv.netloc != parsed_op.netloc or parsed_cv.path != "/convert":
        print(f"PAGES_FORM_ACTION_MISMATCH: formaction {conv_url} does not match {origin}/convert")
        return 20
    if args.expected_op_url and op_url != args.expected_op_url:
        print(f"PAGES_FORM_ACTION_MISMATCH: {op_url} != expected {args.expected_op_url}")
        return 21

    # Strict production vs staging/local artifact separation check!
    non_prod_meta = any(m.lower() in ("staging", "local-file", "local-http") for m in hi.build_modes)
    local_target = is_staging_or_local_host(parsed_op.hostname)
    if args.mode == "production":
        if non_prod_meta or parsed_op.scheme != "https" or local_target:
            print(
                f"PAGES_ARTIFACT_INVALID: staging/local artifact rejected in production mode "
                f"(non_prod_meta={non_prod_meta}, modes={hi.build_modes}, scheme={parsed_op.scheme}, host={parsed_op.hostname})"
            )
            return 24
    else:
        if not is_staging_meta:
            print("PAGES_ARTIFACT_INVALID: staging mode requires <meta name=\"fvcalc-build-mode\" content=\"staging\">")
            return 24
        if parsed_op.hostname not in ("127.0.0.1", "localhost", "::1"):
            print(f"PAGES_ARTIFACT_INVALID: staging artifact host '{parsed_op.hostname}' must be loopback")
            return 24

    expected_csp = f"default-src 'none'; style-src 'unsafe-inline'; form-action {origin}"
    if hi.csps != [expected_csp]:
        print(f"PAGES_CSP_MISMATCH: HTML meta CSP {hi.csps} != expected '{expected_csp}'")
        return 22

    _, hdr_txt, hdr_sha = file_data["_headers"]
    hdr_csps = parse_headers_csp(hdr_txt)
    if hdr_csps.get("/") != expected_csp or hdr_csps.get("/index.html") != expected_csp:
        print(f"PAGES_CSP_MISMATCH: _headers CSP {hdr_csps} != expected '{expected_csp}'")
        return 23

    print(
        f"PAGES_INDEX_READY: mode={args.mode}, index.html ({len(raw_idx)} bytes, sha256={idx_sha[:12]}), "
        f"_headers (sha256={hdr_sha[:12]}), op={op_url}, convert={conv_url}, keys=50, ext_refs=0, files={entries}"
    )
    return 0


if __name__ == "__main__":
    sys.exit(main())
