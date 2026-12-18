#!/usr/bin/env python3
"""
Round 8 Strict URL Parser & Production/Staging Boundary Validator.
Rejects userinfo, query, fragment, invalid percent-encoding, control/shell chars,
and strictly enforces production (HTTPS + global DNS) vs staging (127.0.0.1/localhost/::1).
"""
import argparse
import ipaddress
import re
import socket
import sys
import urllib.parse


PLACEHOLDER_TOKENS = (
    "your-backend.example",
    "your-domain.example",
    "your_backend_url",
    "backend_url",
    "api_base_url",
    "api_endpoint",
    "real-domain",
    "replace_with_",
    "example-production-domain.invalid",
    "example.com",
    "example.net",
    "example.org",
)

SHELL_META_CHARS = set("<>;|&$`\\\"'\r\n\t ")


def is_global_ip(ip_obj):
    mapped = getattr(ip_obj, "ipv4_mapped", None)
    if mapped is not None:
        return is_global_ip(mapped)
    if (
        ip_obj.is_loopback
        or ip_obj.is_unspecified
        or ip_obj.is_private
        or ip_obj.is_link_local
        or ip_obj.is_multicast
        or ip_obj.is_reserved
    ):
        return False
    return bool(ip_obj.is_global)


def has_bad_percent_encoding(s):
    i = 0
    while i < len(s):
        if s[i] == "%":
            if i + 2 >= len(s):
                return True
            hx = s[i + 1 : i + 3]
            if not re.fullmatch(r"[0-9A-Fa-f]{2}", hx):
                return True
            i += 3
        else:
            i += 1
    return False


def main():
    ap = argparse.ArgumentParser()
    ap.add_argument("--url", required=True)
    ap.add_argument(
        "--mode",
        choices=(
            "production",
            "staging",
            "CLOUDFLARE_PRODUCTION_MODE",
            "CLOUDFARE_STAGING_MODE",
            "CLOUDFLARE_STAGING_MODE",
        ),
        required=True,
    )
    ap.add_argument("--resolve-dns", action="store_true")
    args = ap.parse_args()
    if args.mode == "CLOUDFLARE_PRODUCTION_MODE":
        args.mode = "production"
    elif args.mode in ("CLOUDFARE_STAGING_MODE", "CLOUDFLARE_STAGING_MODE"):
        args.mode = "staging"

    raw = args.url
    if not raw:
        print("ERROR: NEEDS_BACKEND_ORIGIN: URL is empty", file=sys.stderr)
        return 10

    # Never echo raw userinfo/query/fragment or control chars into stderr
    for ch in raw:
        if ord(ch) < 32 or ord(ch) == 127 or ch in SHELL_META_CHARS:
            print("ERROR: INVALID_URL_SYNTAX: forbidden whitespace, control, or shell character", file=sys.stderr)
            return 11

    if has_bad_percent_encoding(raw):
        print("ERROR: INVALID_URL_SYNTAX: malformed percent-encoding", file=sys.stderr)
        return 11

    low = raw.lower()
    for ph in PLACEHOLDER_TOKENS:
        if ph in low:
            print("ERROR: NEEDS_BACKEND_ORIGIN: placeholder hostname rejected", file=sys.stderr)
            return 10

    if "?" in raw:
        print("ERROR: INVALID_URL_QUERY: query strings are forbidden", file=sys.stderr)
        return 11
    if "#" in raw:
        print("ERROR: INVALID_URL_FRAGMENT: fragments are forbidden", file=sys.stderr)
        return 11
    if "@" in raw:
        print("ERROR: INVALID_URL_USERINFO: userinfo (username/password) is forbidden", file=sys.stderr)
        return 11

    try:
        sp = urllib.parse.urlsplit(raw)
    except ValueError as e:
        print(f"ERROR: INVALID_URL_SYNTAX: {e}", file=sys.stderr)
        return 11

    if sp.username is not None or sp.password is not None:
        print("ERROR: INVALID_URL_USERINFO: userinfo is forbidden", file=sys.stderr)
        return 11
    if sp.query:
        print("ERROR: INVALID_URL_QUERY: query string is forbidden", file=sys.stderr)
        return 11
    if sp.fragment:
        print("ERROR: INVALID_URL_FRAGMENT: fragment is forbidden", file=sys.stderr)
        return 11

    scheme = sp.scheme.lower()
    if args.mode == "production":
        if scheme != "https":
            print(f"ERROR: PRODUCTION_HTTPS_REQUIRED: scheme '{scheme}' rejected in production mode", file=sys.stderr)
            return 12
    else:
        if scheme not in ("http", "https"):
            print(f"ERROR: INVALID_URL_SCHEME: scheme '{scheme}' rejected", file=sys.stderr)
            return 12

    try:
        port = sp.port
    except ValueError:
        print("ERROR: INVALID_URL_PORT: invalid port number", file=sys.stderr)
        return 11
    if port is not None and not (1 <= port <= 65535):
        print("ERROR: INVALID_URL_PORT: port out of range (1..65535)", file=sys.stderr)
        return 11

    host = sp.hostname
    if not host or "%" in host:
        print("ERROR: INVALID_URL_HOST: missing or invalid hostname", file=sys.stderr)
        return 11
    host_norm = host.rstrip(".").lower()

    path = sp.path or ""
    if "//" in path or ".." in path.split("/"):
        print("ERROR: INVALID_URL_PATH: path traversal or empty segments rejected", file=sys.stderr)
        return 11
    path_clean = path.rstrip("/")
    if path_clean not in ("", "/op", "/convert"):
        print(f"ERROR: INVALID_URL_PATH: disallowed path '{path}' (allowed: /, /op, /convert)", file=sys.stderr)
        return 11

    # Host boundary enforcement
    parsed_ip = None
    try:
        parsed_ip = ipaddress.ip_address(host_norm)
    except ValueError:
        parsed_ip = None

    if args.mode == "staging":
        allowed_staging = host_norm == "localhost" or (
            parsed_ip is not None and (parsed_ip == ipaddress.ip_address("127.0.0.1") or parsed_ip == ipaddress.ip_address("::1"))
        )
        if not allowed_staging:
            print(
                f"ERROR: STAGING_LOCAL_HOST_ONLY: host '{host_norm}' is not allowed in staging mode (allowed: 127.0.0.1, localhost, ::1)",
                file=sys.stderr,
            )
            return 13
    else:
        if host_norm == "localhost" or host_norm.endswith((".localhost", ".local", ".internal", ".invalid")):
            print(f"ERROR: PRODUCTION_FORBIDDEN_HOST: local/internal host '{host_norm}' rejected in production mode", file=sys.stderr)
            return 13
        if parsed_ip is not None:
            if not is_global_ip(parsed_ip):
                print(f"ERROR: PRODUCTION_FORBIDDEN_IP: non-global IP '{host_norm}' rejected in production mode", file=sys.stderr)
                return 13
        else:
            if not re.fullmatch(r"[a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?(?:\.[a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?)+", host_norm):
                print(f"ERROR: INVALID_URL_HOST: invalid DNS hostname '{host_norm}'", file=sys.stderr)
                return 11

    resolved_ips = []
    if args.mode == "production" and args.resolve_dns:
        target_port = port if port is not None else 443
        try:
            infos = socket.getaddrinfo(host_norm, target_port, type=socket.SOCK_STREAM)
        except socket.gaierror as e:
            print(f"ERROR: DNS_RESOLUTION_FAILED: failed to resolve '{host_norm}': {e}", file=sys.stderr)
            return 15
        seen = []
        for info in infos:
            addr_str = info[4][0].split("%")[0]
            ip_obj = ipaddress.ip_address(addr_str)
            if not is_global_ip(ip_obj):
                print(
                    f"ERROR: PRODUCTION_NON_GLOBAL_TARGET: '{host_norm}' resolved to non-global IP {addr_str}",
                    file=sys.stderr,
                )
                return 13
            if addr_str not in seen:
                seen.append(addr_str)
        if not seen:
            print(f"ERROR: DNS_RESOLUTION_FAILED: no addresses returned for '{host_norm}'", file=sys.stderr)
            return 15
        resolved_ips = seen

    netloc = f"[{host_norm}]" if ":" in host_norm else host_norm
    if port is not None:
        netloc = f"{netloc}:{port}"
    origin = f"{scheme}://{netloc}"
    op_url = f"{origin}/op"
    conv_url = f"{origin}/convert"

    print(f"NORMALIZED_ORIGIN={origin}")
    print(f"NORMALIZED_OP_URL={op_url}")
    print(f"NORMALIZED_CONVERT_URL={conv_url}")
    print(f"RESOLVED_HOST={host_norm}")
    print(f"RESOLVED_IPS={','.join(resolved_ips) if resolved_ips else 'NOT_PROBED'}")
    return 0


if __name__ == "__main__":
    sys.exit(main())
