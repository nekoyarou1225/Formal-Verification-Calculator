/*
 * SPDX-License-Identifier: MIT
 * Copyright (c) 2026 neko
 * 本ソフトウェアは現状のまま(AS IS)提供され、いかなる保証もありません。
 * 利用は自己責任で、作者(neko)は、法的に有効な範囲で、利用により生じた損害について責任を負いません。
 * 既知の制限は今後のアップデートで修正・改善する予定ですが、確約ではありません。
 */
#include "http.h"
#include "keys.h"
#include "perf.h"
#include "units.h"

#include <arpa/inet.h>
#include <errno.h>
#include <fcntl.h>
#include <netinet/in.h>
#include <poll.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/socket.h>
#include <time.h>
#include <unistd.h>

/* =========================================================================
 * Time & IP Rate Limiting (Token Bucket)
 * ========================================================================= */
static long monotonic_now_ms(void) {
    struct timespec ts;
    if (clock_gettime(CLOCK_MONOTONIC, &ts) != 0) return 0L;
    return (long)ts.tv_sec * 1000L + (ts.tv_nsec / 1000000L);
}

static int bucket_allow(HttpTokenBucket *b, int cap, int refill_ps, long now_ms) {
    if (!b->initialized) {
        b->initialized = 1;
        b->tokens = (double)(cap - 1);
        b->last_ms = now_ms;
        return 1;
    }
    long elapsed = now_ms - b->last_ms;
    if (elapsed > 0L) {
        b->tokens += ((double)elapsed / 1000.0) * (double)refill_ps;
        if (b->tokens > (double)cap) b->tokens = (double)cap;
        b->last_ms = now_ms;
    }
    if (b->tokens >= 1.0) {
        b->tokens -= 1.0;
        return 1;
    }
    return 0;
}

void http_rate_init(HttpRateTable *rt) {
    memset(rt, 0, sizeof(*rt));
}

int http_rate_allow(HttpRateTable *rt, uint32_t ip_be, long now_ms) {
    if (!rt) return 0;
    size_t match_idx = HTTP_RATE_SLOTS;
    size_t free_idx = HTTP_RATE_SLOTS;
    size_t expired_idx = HTTP_RATE_SLOTS;
    uint64_t oldest_expired = UINT64_MAX;

    uint32_t net24 = ntohl(ip_be) & 0xFFFFFF00U;
    size_t prefix_idx = (size_t)(((uint64_t)net24 * 2654435761ULL) >> 24) & (HTTP_RATE_PREFIX_BUCKETS - 1U);

    for (size_t i = 0; i < HTTP_RATE_SLOTS; i++) {
        HttpRateSlot *s = &rt->slots[i];
        if (!s->in_use) {
            if (free_idx == HTTP_RATE_SLOTS) free_idx = i;
            continue;
        }
        if (s->ip_be == ip_be) {
            match_idx = i;
            break;
        }
        long idle = now_ms - s->last_ms;
        double est_tokens = s->tokens;
        if (idle > 0L) {
            est_tokens += ((double)idle / 1000.0) * (double)HTTP_RATE_REFILL_PS;
            if (est_tokens > (double)HTTP_RATE_CAP) est_tokens = (double)HTTP_RATE_CAP;
        }
        /* Protect actively throttled or recently active slots from LRU eviction */
        if (idle >= HTTP_RATE_EXPIRE_MS &&
            now_ms >= s->throttled_until_ms &&
            est_tokens >= (double)HTTP_RATE_CAP - 0.001) {
            if (s->lru_tick < oldest_expired) {
                oldest_expired = s->lru_tick;
                expired_idx = i;
            }
        }
    }

    if (match_idx < HTTP_RATE_SLOTS) {
        HttpRateSlot *s = &rt->slots[match_idx];
        long elapsed = now_ms - s->last_ms;
        if (elapsed > 0L) {
            s->tokens += ((double)elapsed / 1000.0) * (double)HTTP_RATE_REFILL_PS;
            if (s->tokens > (double)HTTP_RATE_CAP) s->tokens = (double)HTTP_RATE_CAP;
            s->last_ms = now_ms;
        }
        s->lru_tick = ++rt->tick;
        if (s->tokens < 1.0) {
            s->throttled_until_ms = now_ms + HTTP_RATE_PENALTY_HOLD_MS;
            return 0;
        }
        if (!bucket_allow(&rt->global_bucket, HTTP_RATE_GLOBAL_CAP, HTTP_RATE_GLOBAL_REFILL_PS, now_ms)) {
            return 0;
        }
        if (!bucket_allow(&rt->prefix_buckets[prefix_idx], HTTP_RATE_PREFIX_CAP, HTTP_RATE_PREFIX_REFILL_PS, now_ms)) {
            return 0;
        }
        s->tokens -= 1.0;
        if (s->tokens < 1.0) {
            s->throttled_until_ms = now_ms + HTTP_RATE_PENALTY_HOLD_MS;
        }
        return 1;
    }

    if (!bucket_allow(&rt->global_bucket, HTTP_RATE_GLOBAL_CAP, HTTP_RATE_GLOBAL_REFILL_PS, now_ms)) {
        return 0;
    }
    if (!bucket_allow(&rt->prefix_buckets[prefix_idx], HTTP_RATE_PREFIX_CAP, HTTP_RATE_PREFIX_REFILL_PS, now_ms)) {
        return 0;
    }

    size_t idx = (free_idx < HTTP_RATE_SLOTS) ? free_idx : expired_idx;
    if (idx < HTTP_RATE_SLOTS) {
        HttpRateSlot *s = &rt->slots[idx];
        s->in_use = 1;
        s->ip_be = ip_be;
        s->tokens = (double)(HTTP_RATE_CAP - 1);
        s->last_ms = now_ms;
        s->throttled_until_ms = 0L;
        s->lru_tick = ++rt->tick;
        return 1;
    }

    /* All 512 slots are held by active/penalized IPs: enforce overflow bucket instead of evicting! */
    return bucket_allow(&rt->overflow_bucket, HTTP_RATE_OVERFLOW_CAP, HTTP_RATE_OVERFLOW_REFILL_PS, now_ms);
}

/* =========================================================================
 * Strict URL Decoding & Form Body Validation
 * ========================================================================= */
static int hex_val(char c) {
    if (c >= '0' && c <= '9') return c - '0';
    if (c >= 'a' && c <= 'f') return c - 'a' + 10;
    if (c >= 'A' && c <= 'F') return c - 'A' + 10;
    return -1;
}

/* Strict decode: rejects invalid %XX, %00, control chars (except \t/\r/\n for values), and buffer overflow */
static int url_decode_strict(const char *src, size_t len, char *dst, size_t cap, int allow_ws_ctl) {
    if (!dst || cap == 0U) return 0;
    size_t di = 0;
    for (size_t i = 0; i < len; i++) {
        unsigned char c = (unsigned char)src[i];
        unsigned char out_c = c;
        if (c == '+') {
            out_c = ' ';
        } else if (c == '%') {
            if (i + 2U >= len) return 0; /* truncated % */
            int h1 = hex_val(src[i + 1U]);
            int h2 = hex_val(src[i + 2U]);
            if (h1 < 0 || h2 < 0) return 0; /* invalid hex */
            int byte = (h1 << 4) | h2;
            if (byte == 0) return 0; /* %00 NUL rejected */
            out_c = (unsigned char)byte;
            i += 2U;
        } else if (c == '\0') {
            return 0;
        }
        if (out_c < 0x20U) {
            if (!allow_ws_ctl || (out_c != '\t' && out_c != '\r' && out_c != '\n')) {
                return 0;
            }
        } else if (out_c == 0x7FU) {
            return 0;
        }
        if (di + 1U >= cap) return 0; /* overflow / truncation rejected */
        dst[di++] = (char)out_c;
    }
    dst[di] = '\0';
    return 1;
}

#define FORM_MAX_PARAMS 32
typedef struct {
    char key[64];
    char val[1024];
} FormPair;

typedef struct {
    FormPair pairs[FORM_MAX_PARAMS];
    size_t count;
} ParsedForm;

static int form_parse_strict(const char *body, size_t body_len, ParsedForm *out) {
    memset(out, 0, sizeof(*out));
    if (body_len == 0U) return 1;
    if (!body || memchr(body, '\0', body_len) != NULL) return 0;

    size_t i = 0;
    while (i < body_len) {
        const char *amp = (const char *)memchr(body + i, '&', body_len - i);
        size_t pair_len = amp ? (size_t)(amp - (body + i)) : (body_len - i);
        if (pair_len == 0U) return 0; /* empty pair like a=1&&b=2 or trailing & */

        const char *eq = (const char *)memchr(body + i, '=', pair_len);
        if (!eq) return 0; /* missing '=' */

        if (out->count >= FORM_MAX_PARAMS) return 0;
        size_t klen = (size_t)(eq - (body + i));
        size_t vlen = pair_len - klen - 1U;
        if (klen == 0U) return 0;

        FormPair *fp = &out->pairs[out->count];
        if (!url_decode_strict(body + i, klen, fp->key, sizeof(fp->key), 0)) return 0;
        if (!url_decode_strict(eq + 1, vlen, fp->val, sizeof(fp->val), 1)) return 0;

        /* Reject duplicate keys (HTTP Parameter Pollution) */
        for (size_t j = 0; j < out->count; j++) {
            if (strcmp(out->pairs[j].key, fp->key) == 0) return 0;
        }
        out->count++;

        if (!amp) break;
        if (i + pair_len + 1U == body_len) return 0; /* trailing '&' */
        i += pair_len + 1U;
    }
    return 1;
}

/* Returns: 1 found and fits in cap, 0 not present, -1 buffer overflow (value too large) */
static int form_get_field(const ParsedForm *pf, const char *key, char *out, size_t cap) {
    for (size_t i = 0; i < pf->count; i++) {
        if (strcmp(pf->pairs[i].key, key) == 0) {
            size_t n = strlen(pf->pairs[i].val);
            if (n >= cap) return -1;
            memcpy(out, pf->pairs[i].val, n + 1U);
            return 1;
        }
    }
    return 0;
}

/* =========================================================================
 * Strict HTTP/1.1 Header Inspection & Reverse Proxy Validation
 * ========================================================================= */
static int ascii_strncasecmp(const char *a, const char *b, size_t n) {
    for (size_t i = 0; i < n; i++) {
        unsigned char ca = (unsigned char)a[i];
        unsigned char cb = (unsigned char)b[i];
        if (ca >= 'A' && ca <= 'Z') ca = (unsigned char)(ca - 'A' + 'a');
        if (cb >= 'A' && cb <= 'Z') cb = (unsigned char)(cb - 'A' + 'a');
        if (ca != cb) return (int)ca - (int)cb;
        if (ca == '\0') return 0;
    }
    return 0;
}

static int is_http_tchar(unsigned char c) {
    if ((c >= '0' && c <= '9') || (c >= 'A' && c <= 'Z') || (c >= 'a' && c <= 'z')) return 1;
    switch (c) {
        case '!': case '#': case '$': case '%': case '&': case '\'': case '*':
        case '+': case '-': case '.': case '^': case '_': case '`': case '|': case '~':
            return 1;
        default:
            return 0;
    }
}

static int is_valid_header_val(const char *s, size_t len) {
    for (size_t i = 0; i < len; i++) {
        unsigned char c = (unsigned char)s[i];
        if (c == 0x7FU || (c < 0x20U && c != '\t')) return 0;
    }
    return 1;
}

static int parse_xff_client_ip(const char *val, size_t len, int has_trusted_proxy,
                               uint32_t trusted_proxy_be, uint32_t *out_ip_be) {
    if (!val || len == 0U || len >= 512U) return 0;
    char buf[512];
    memcpy(buf, val, len);
    buf[len] = '\0';

    /* Parse comma-separated IPv4 list; reject any malformed hop or leading/double/trailing commas */
    uint32_t ips[16];
    size_t cnt = 0;
    char *p = buf;
    for (;;) {
        char *comma = strchr(p, ',');
        if (comma) *comma = '\0';
        while (*p == ' ' || *p == '\t') p++;
        size_t item_len = strlen(p);
        while (item_len > 0U && (p[item_len - 1U] == ' ' || p[item_len - 1U] == '\t')) {
            p[--item_len] = '\0';
        }
        if (item_len == 0U || cnt >= 16U) return 0;
        struct in_addr ina;
        if (inet_pton(AF_INET, p, &ina) != 1) return 0;
        ips[cnt++] = ina.s_addr;
        if (!comma) break;
        p = comma + 1;
    }
    if (cnt == 0U) return 0;
    /* Single trusted proxy assumption: choose rightmost non-trusted-proxy IP to resist spoofed left-side XFF headers */
    for (size_t idx = cnt; idx > 0U; idx--) {
        if (!has_trusted_proxy || ips[idx - 1U] != trusted_proxy_be) {
            *out_ip_be = ips[idx - 1U];
            return 1;
        }
    }
    *out_ip_be = ips[0];
    return 1;
}

static int is_form_urlencoded_ct(const char *val, size_t len) {
    while (len > 0U && (*val == ' ' || *val == '\t')) { val++; len--; }
    const char *semi = (const char *)memchr(val, ';', len);
    size_t media_len = semi ? (size_t)(semi - val) : len;
    while (media_len > 0U && (val[media_len - 1U] == ' ' || val[media_len - 1U] == '\t')) {
        media_len--;
    }
    const char *target = "application/x-www-form-urlencoded";
    size_t tlen = strlen(target);
    return (media_len == tlen && ascii_strncasecmp(val, target, tlen) == 0);
}

int http_inspect_headers_xff(const char *buf, size_t len, uint32_t peer_ip_be,
                             int has_trusted_proxy, uint32_t trusted_proxy_be,
                             size_t *out_hdr_len, long *out_content_len,
                             uint32_t *out_client_ip_be, XffState *out_xff_state) {
    int is_trusted_peer = (has_trusted_proxy && peer_ip_be == trusted_proxy_be);
    if (out_client_ip_be) *out_client_ip_be = peer_ip_be;
    if (out_xff_state) *out_xff_state = is_trusted_peer ? XFF_STATE_PENDING : XFF_STATE_NONE;

    size_t scan_lim = len < HTTP_MAX_HDR_BYTES ? len : HTTP_MAX_HDR_BYTES;
    const char *hdr_end = NULL;
    for (size_t i = 0; i < scan_lim; i++) {
        if (buf[i] == '\0') return -1;
        if (buf[i] == '\n') {
            if (i == 0U || buf[i - 1U] != '\r') return -1; /* bare LF rejected */
        }
        if (buf[i] == '\r') {
            if (i + 1U < scan_lim && buf[i + 1U] != '\n') return -1; /* bare CR rejected */
        }
        if (i + 3U < scan_lim &&
            buf[i] == '\r' && buf[i + 1U] == '\n' && buf[i + 2U] == '\r' && buf[i + 3U] == '\n') {
            hdr_end = buf + i;
            break;
        }
    }
    if (!hdr_end) {
        if (len >= HTTP_MAX_HDR_BYTES) return -2;
        return 0;
    }

    size_t hdr_len = (size_t)(hdr_end - buf) + 4U;
    if (hdr_len > HTTP_MAX_HDR_BYTES) return -2;

    /* Parse Request-Line strictly: METHOD SP request-target SP HTTP/1.1 CRLF */
    const char *rl_end = (const char *)memchr(buf, '\r', hdr_len);
    if (!rl_end || rl_end + 1 >= buf + hdr_len || rl_end[1] != '\n') return -1;
    size_t rl_len = (size_t)(rl_end - buf);
    if (rl_len == 0U || rl_len > HTTP_MAX_REQLINE_LEN) return -3;

    const char *sp1 = (const char *)memchr(buf, ' ', rl_len);
    if (!sp1 || sp1 == buf) return -1;
    size_t mlen = (size_t)(sp1 - buf);
    if (mlen > 15U) return -1;
    for (size_t i = 0; i < mlen; i++) {
        if (!is_http_tchar((unsigned char)buf[i])) return -1;
    }
    char method[16];
    memcpy(method, buf, mlen);
    method[mlen] = '\0';

    const char *tgt_start = sp1 + 1;
    size_t rem_rl = rl_len - (size_t)(tgt_start - buf);
    const char *sp2 = (const char *)memchr(tgt_start, ' ', rem_rl);
    if (!sp2 || sp2 == tgt_start) return -1;
    size_t tlen = (size_t)(sp2 - tgt_start);
    if (tlen > 1024U) return -3;
    for (size_t i = 0; i < tlen; i++) {
        unsigned char tc = (unsigned char)tgt_start[i];
        if (tc <= 0x20U || tc >= 0x7FU || tc == '\\') return -1;
    }
    if (tgt_start[0] != '/') return -1;

    const char *ver_start = sp2 + 1;
    size_t vlen = rl_len - (size_t)(ver_start - buf);
    if (vlen != 8U || memcmp(ver_start, "HTTP/1.1", 8U) != 0) {
        return -1; /* Require exact HTTP/1.1 */
    }

    /* Parse header lines */
    long found_cl = 0L;
    int seen_cl = 0;
    int seen_host = 0;
    int seen_ct = 0;
    int ct_valid_form = 0;
    int seen_xff = 0;
    uint32_t xff_ip_be = peer_ip_be;

    size_t pos = rl_len + 2U;
    size_t hdr_body_end = (size_t)(hdr_end - buf) + 2U; /* points past last header CRLF */
    while (pos < hdr_body_end) {
        const char *crlf = (const char *)memchr(buf + pos, '\r', hdr_body_end - pos);
        if (!crlf || crlf + 1 >= buf + hdr_len || crlf[1] != '\n') return -1;
        size_t line_len = (size_t)(crlf - (buf + pos));
        if (line_len == 0U) break;

        const char *line = buf + pos;
        /* Reject obs-fold (leading SP or HTAB) */
        if (line[0] == ' ' || line[0] == '\t') return -1;

        const char *colon = (const char *)memchr(line, ':', line_len);
        if (!colon || colon == line) return -1;
        size_t name_len = (size_t)(colon - line);
        for (size_t i = 0; i < name_len; i++) {
            if (!is_http_tchar((unsigned char)line[i])) return -1;
        }

        const char *val = colon + 1;
        size_t val_len = line_len - name_len - 1U;
        while (val_len > 0U && (*val == ' ' || *val == '\t')) { val++; val_len--; }
        while (val_len > 0U && (val[val_len - 1U] == ' ' || val[val_len - 1U] == '\t')) { val_len--; }
        if (!is_valid_header_val(val, val_len)) return -1;

        if (name_len == 4U && ascii_strncasecmp(line, "host", 4U) == 0) {
            if (seen_host || val_len == 0U) return -1;
            /* Reject whitespace or @ inside Host */
            for (size_t k = 0; k < val_len; k++) {
                if (val[k] == ' ' || val[k] == '\t' || val[k] == '@' || val[k] == '/') return -1;
            }
            seen_host = 1;
        } else if (name_len == 17U && ascii_strncasecmp(line, "transfer-encoding", 17U) == 0) {
            return -1;
        } else if (name_len == 14U && ascii_strncasecmp(line, "content-length", 14U) == 0) {
            if (seen_cl || val_len == 0U) return -1;
            seen_cl = 1;
            long v = 0L;
            for (size_t k = 0; k < val_len; k++) {
                if (val[k] < '0' || val[k] > '9') return -1;
                if (v > HTTP_MAX_BODY_BYTES) return -2;
                v = v * 10L + (val[k] - '0');
            }
            if (v > HTTP_MAX_BODY_BYTES) return -2;
            found_cl = v;
        } else if (name_len == 12U && ascii_strncasecmp(line, "content-type", 12U) == 0) {
            if (seen_ct) return -1;
            seen_ct = 1;
            ct_valid_form = is_form_urlencoded_ct(val, val_len);
        } else if (name_len == 15U && ascii_strncasecmp(line, "x-forwarded-for", 15U) == 0) {
            if (seen_xff) {
                if (out_xff_state) *out_xff_state = XFF_STATE_REJECTED;
                return -1;
            }
            seen_xff = 1;
            if (is_trusted_peer) {
                if (!parse_xff_client_ip(val, val_len, has_trusted_proxy, trusted_proxy_be, &xff_ip_be)) {
                    if (out_xff_state) *out_xff_state = XFF_STATE_REJECTED;
                    return -1;
                }
            }
            /* Untrusted direct peer sending X-Forwarded-For: ignore XFF cleanly (keep peer_ip_be) */
        }

        pos = (size_t)(crlf - buf) + 2U;
    }

    if (!seen_host) return -1;
    if (strcmp(method, "GET") == 0 && found_cl > 0L) return -1;
    if (strcmp(method, "POST") == 0) {
        if (seen_ct && !ct_valid_form) return -4;
        if (found_cl > 0L && !seen_ct) return -4;
    }

    *out_hdr_len = hdr_len;
    *out_content_len = found_cl;
    if (out_client_ip_be) *out_client_ip_be = xff_ip_be;
    if (out_xff_state) {
        if (is_trusted_peer) {
            *out_xff_state = seen_xff ? XFF_STATE_RESOLVED_CLIENT : XFF_STATE_PROXY_DIRECT;
        } else {
            *out_xff_state = XFF_STATE_NONE;
        }
    }
    return 1;
}

int http_inspect_headers_ex(const char *buf, size_t len, uint32_t peer_ip_be,
                            int has_trusted_proxy, uint32_t trusted_proxy_be,
                            size_t *out_hdr_len, long *out_content_len,
                            uint32_t *out_client_ip_be) {
    return http_inspect_headers_xff(buf, len, peer_ip_be, has_trusted_proxy, trusted_proxy_be,
                                    out_hdr_len, out_content_len, out_client_ip_be, NULL);
}

int http_inspect_headers(const char *buf, size_t len, size_t *out_hdr_len, long *out_content_len) {
    return http_inspect_headers_xff(buf, len, 0U, 0, 0U, out_hdr_len, out_content_len, NULL, NULL);
}

/* =========================================================================
 * Request Router & Handler
 * ========================================================================= */
static void set_plain_resp(HttpResponse *resp, int code, const char *text, const char *msg) {
    resp->status_code = code;
    resp->status_text = text;
    resp->content_type = "text/plain; charset=utf-8";
    resp->disposition_filename[0] = '\0';
    sb_init(&resp->body);
    sb_append(&resp->body, msg);
}

static int apply_display_settings(CalcSession *s, const ParsedForm *pf) {
    char fmt_s[16] = {0};
    char prec_s[16] = {0};
    char angle_s[16] = {0};

    int r1 = form_get_field(pf, "angle", angle_s, sizeof(angle_s));
    int r2 = form_get_field(pf, "disp_fmt", fmt_s, sizeof(fmt_s));
    int r3 = form_get_field(pf, "disp_prec", prec_s, sizeof(prec_s));
    if (r1 < 0 || r2 < 0 || r3 < 0) return 0;

    if (r1 > 0) {
        if (strcmp(angle_s, "DEG") == 0) s->angle_mode = ANGLE_DEG;
        else if (strcmp(angle_s, "RAD") == 0) s->angle_mode = ANGLE_RAD;
    }
    if (r2 > 0) {
        if (strcmp(fmt_s, "sci") == 0) s->disp_fmt = FMT_SCI;
        else if (strcmp(fmt_s, "eng") == 0) s->disp_fmt = FMT_ENG;
        else if (strcmp(fmt_s, "normal") == 0) s->disp_fmt = FMT_NORMAL;
    }
    if (r3 > 0) {
        if (strcmp(prec_s, "6") == 0) s->disp_prec = 6;
        else if (strcmp(prec_s, "10") == 0) s->disp_prec = 10;
        else if (strcmp(prec_s, "15") == 0) s->disp_prec = 15;
        else if (strcmp(prec_s, "17") == 0) s->disp_prec = 17;
    }

    session_update_eval_display(s);
    return 1;
}

static void parse_diag_refresh_query(const char *query, int *out_refresh, int *out_invalid) {
    *out_refresh = 3;
    *out_invalid = 0;
    if (!query || !query[0]) return;
    const char *p = query;
    while (*p) {
        const char *amp = strchr(p, '&');
        size_t len = amp ? (size_t)(amp - p) : strlen(p);
        if (len >= 8U && strncmp(p, "refresh=", 8U) == 0) {
            const char *val = p + 8U;
            size_t vlen = len - 8U;
            if (vlen == 0U || vlen > 3U) {
                *out_invalid = 1;
                *out_refresh = 3;
                return;
            }
            int parsed = 0;
            for (size_t i = 0; i < vlen; i++) {
                if (val[i] < '0' || val[i] > '9') {
                    *out_invalid = 1;
                    *out_refresh = 3;
                    return;
                }
                parsed = parsed * 10 + (val[i] - '0');
            }
            if (parsed == 0 || (parsed >= 2 && parsed <= 60)) {
                *out_refresh = parsed;
            } else {
                *out_invalid = 1;
                *out_refresh = 3;
            }
            return;
        }
        if (!amp) break;
        p = amp + 1;
    }
}

static void http_handle_request_core(SessionStore *store, const char *req_buf, size_t req_len,
                                     size_t hdr_len, time_t now, HttpResponse *resp) {
    memset(resp, 0, sizeof(*resp));

    const char *line_end = NULL;
    for (size_t i = 0; i + 1U < hdr_len; i++) {
        if (req_buf[i] == '\r' && req_buf[i + 1U] == '\n') { line_end = req_buf + i; break; }
    }
    if (!line_end) {
        set_plain_resp(resp, 400, "Bad Request", "400 Bad Request\n");
        return;
    }
    size_t rl_len = (size_t)(line_end - req_buf);
    if (rl_len >= 1200U) {
        set_plain_resp(resp, 414, "URI Too Long", "414 URI Too Long\n");
        return;
    }
    char req_line[1200];
    memcpy(req_line, req_buf, rl_len);
    req_line[rl_len] = '\0';

    char method[16] = {0};
    char raw_target[1024] = {0};
    char version[16] = {0};
    if (sscanf(req_line, "%15s %1023s %15s", method, raw_target, version) != 3 ||
        strcmp(version, "HTTP/1.1") != 0) {
        set_plain_resp(resp, 400, "Bad Request", "400 Bad Request\n");
        return;
    }

    if (strcmp(method, "GET") != 0 && strcmp(method, "POST") != 0) {
        set_plain_resp(resp, 405, "Method Not Allowed", "405 Method Not Allowed\n");
        return;
    }

    char path[256];
    const char *qmark = strchr(raw_target, '?');
    if (qmark) {
        size_t plen = (size_t)(qmark - raw_target);
        if (plen >= sizeof(path)) {
            set_plain_resp(resp, 414, "URI Too Long", "414 URI Too Long\n");
            return;
        }
        memcpy(path, raw_target, plen);
        path[plen] = '\0';
    } else {
        size_t tlen = strlen(raw_target);
        if (tlen >= sizeof(path)) {
            set_plain_resp(resp, 414, "URI Too Long", "414 URI Too Long\n");
            return;
        }
        memcpy(path, raw_target, tlen + 1U);
    }

    if (strcmp(method, "GET") == 0) {
        if (strcmp(path, "/diag") == 0) {
            int refresh_sec = 3;
            int invalid_refresh = 0;
            parse_diag_refresh_query(qmark ? (qmark + 1) : NULL, &refresh_sec, &invalid_refresh);
            resp->status_code = 200;
            resp->status_text = "OK";
            resp->content_type = "text/html; charset=utf-8";
            sb_init(&resp->body);
            keys_render_diag_page(store, refresh_sec, invalid_refresh, &resp->body);
            return;
        }
        if (strcmp(path, "/") != 0) {
            set_plain_resp(resp, 404, "Not Found", "404 Not Found\n");
            return;
        }
        int created = 0, invalid = 0;
        CalcSession *sess = session_lookup_or_create(store, NULL, now, &created, &invalid);
        if (!sess) {
            set_plain_resp(resp, 503, "Service Unavailable", "503 Service Unavailable\n");
            return;
        }
        resp->status_code = 200;
        resp->status_text = "OK";
        resp->content_type = "text/html; charset=utf-8";
        sb_init(&resp->body);
        keys_render_ssr_page(sess, store, "vv", NULL, &resp->body);
        return;
    }

    /* POST routes */
    if (strcmp(path, "/") != 0 && strcmp(path, "/op") != 0 && strcmp(path, "/convert") != 0) {
        set_plain_resp(resp, 404, "Not Found", "404 Not Found\n");
        return;
    }

    const char *body = req_buf + hdr_len;
    size_t blen = (req_len > hdr_len) ? (req_len - hdr_len) : 0U;

    ParsedForm *pf = (ParsedForm *)calloc(1U, sizeof(ParsedForm));
    if (!pf) {
        set_plain_resp(resp, 503, "Service Unavailable", "503 Out of Memory\n");
        return;
    }
    if (!form_parse_strict(body, blen, pf)) {
        free(pf);
        set_plain_resp(resp, 400, "Bad Request", "400 Bad Request (Malformed Form Body)\n");
        return;
    }

    char sid[64] = {0};
    if (form_get_field(pf, "sid", sid, sizeof(sid)) < 0) {
        free(pf);
        set_plain_resp(resp, 400, "Bad Request", "400 Bad Request (Invalid Session Token Length)\n");
        return;
    }

    int created = 0, invalid_sid = 0;
    CalcSession *sess = session_lookup_or_create(store, sid, now, &created, &invalid_sid);
    if (!sess) {
        free(pf);
        set_plain_resp(resp, 503, "Service Unavailable", "503 Service Unavailable\n");
        return;
    }

    char notice[256] = {0};
    if (invalid_sid) {
        snprintf(notice, sizeof(notice),
                 "セッションが見つからないか有効期限（30分）を過ぎたため、新しいセッションを発行しました。");
    }

    /* Download via POST (token never appears in URL) */
    char dl_kind[32] = {0};
    int has_dl = form_get_field(pf, "dl", dl_kind, sizeof(dl_kind));
    if (has_dl < 0) {
        free(pf);
        set_plain_resp(resp, 400, "Bad Request", "400 Bad Request\n");
        return;
    }
    if (has_dl > 0) {
        CalcResult *ev = (CalcResult *)calloc(1U, sizeof(CalcResult));
        if (!ev) {
            free(pf);
            set_plain_resp(resp, 503, "Service Unavailable", "503 Out of Memory\n");
            return;
        }
        session_fill_calc_result(sess, ev);
        sb_init(&resp->body);
        resp->status_code = 200;
        resp->status_text = "OK";
        resp->content_type = "text/plain; charset=utf-8";
        if (strcmp(dl_kind, "smt") == 0) {
            snprintf(resp->disposition_filename, sizeof(resp->disposition_filename), "calc.smt2");
            calc_generate_smt(ev, &resp->body);
        } else if (strcmp(dl_kind, "tla") == 0) {
            snprintf(resp->disposition_filename, sizeof(resp->disposition_filename), "FormalCalcSpec.tla");
            calc_generate_tla(ev, &resp->body);
        } else if (strcmp(dl_kind, "tla_cfg") == 0) {
            snprintf(resp->disposition_filename, sizeof(resp->disposition_filename), "FormalCalcSpec.cfg");
            calc_generate_tla_cfg(ev, &resp->body);
        } else if (strcmp(dl_kind, "c11") == 0) {
            snprintf(resp->disposition_filename, sizeof(resp->disposition_filename), "calc.c");
            calc_generate_c11(ev, &resp->body);
        } else if (strcmp(dl_kind, "asm") == 0) {
            snprintf(resp->disposition_filename, sizeof(resp->disposition_filename), "calc.s");
            calc_generate_asm(ev, &resp->body);
        } else if (strcmp(dl_kind, "audit") == 0) {
            snprintf(resp->disposition_filename, sizeof(resp->disposition_filename), "audit_log.txt");
            if (!audit_format_export(&sess->audit, &resp->body)) {
                sb_free(&resp->body);
                set_plain_resp(resp, 503, "Service Unavailable", "503 Audit Export Failed\n");
            }
        } else {
            sb_free(&resp->body);
            set_plain_resp(resp, 400, "Bad Request", "400 Bad Request (Unknown download kind)\n");
        }
        free(ev);
        free(pf);
        return;
    }

    if (!apply_display_settings(sess, pf)) {
        free(pf);
        set_plain_resp(resp, 400, "Bad Request", "400 Bad Request (Invalid Display Parameter)\n");
        return;
    }

    const char *active_tab = "vv";

    CalcResult *res = (CalcResult *)calloc(1U, sizeof(CalcResult));
    if (!res) {
        free(pf);
        set_plain_resp(resp, 503, "Service Unavailable", "503 Out of Memory\n");
        return;
    }

    if (strcmp(path, "/convert") == 0) {
        char ccat[16] = {0}, cval[64] = {0}, cfrom[16] = {0}, cto[16] = {0};
        int has_cval = form_get_field(pf, "conv_val", cval, sizeof(cval));
        if (form_get_field(pf, "conv_cat", ccat, sizeof(ccat)) < 0 ||
            has_cval < 0 ||
            form_get_field(pf, "conv_from", cfrom, sizeof(cfrom)) < 0 ||
            form_get_field(pf, "conv_to", cto, sizeof(cto)) < 0) {
            free(res);
            free(pf);
            set_plain_resp(resp, 400, "Bad Request", "400 Bad Request (Conversion Parameter Overflow)\n");
            return;
        }
        if (ccat[0]) snprintf(sess->conv_cat, sizeof(sess->conv_cat), "%s", ccat);
        if (has_cval > 0) snprintf(sess->conv_val, sizeof(sess->conv_val), "%s", cval);
        if (cfrom[0]) snprintf(sess->conv_from, sizeof(sess->conv_from), "%s", cfrom);
        if (cto[0]) snprintf(sess->conv_to, sizeof(sess->conv_to), "%s", cto);

        CalcEvalOpts opts;
        session_fill_eval_opts(sess, &opts);
        units_convert(sess->conv_cat, sess->conv_val, sess->conv_from, sess->conv_to, &opts, res);
        snprintf(sess->input_expr, sizeof(sess->input_expr), "%s", res->expr);
        if (!session_record_eval(store, sess, res) && !notice[0]) {
            snprintf(notice, sizeof(notice),
                     "監査ログ記録/永続化に失敗したためFail-Closedで停止しました（状態: %s）。",
                     audit_persist_state_name(sess->audit.persist_state));
        }
        free(res);
        free(pf);

        resp->status_code = 200;
        resp->status_text = "OK";
        resp->content_type = "text/html; charset=utf-8";
        sb_init(&resp->body);
        keys_render_ssr_page(sess, store, active_tab, notice[0] ? notice : NULL, &resp->body);
        return;
    }

    /* / or /op calculation/keypad/audit action */
    char post_expr[512] = {0};
    char action_val[32] = {0};
    char preset_val[128] = {0};
    char k_val[32] = {0};
    char angle_val[16] = {0};
    char reuse_val[16] = {0};

    int has_expr = form_get_field(pf, "expr", post_expr, sizeof(post_expr));
    int has_action = form_get_field(pf, "action", action_val, sizeof(action_val));
    int has_preset = form_get_field(pf, "preset", preset_val, sizeof(preset_val));
    int has_k = form_get_field(pf, "k", k_val, sizeof(k_val));
    int has_angle = form_get_field(pf, "angle", angle_val, sizeof(angle_val));
    int has_reuse = form_get_field(pf, "reuse_hist", reuse_val, sizeof(reuse_val));

    if (has_expr < 0 || has_action < 0 || has_preset < 0 || has_k < 0 || has_angle < 0 || has_reuse < 0) {
        free(res);
        free(pf);
        set_plain_resp(resp, 400, "Bad Request", "400 Bad Request (Parameter Too Long)\n");
        return;
    }
    free(pf);

    if (has_expr) {
        snprintf(sess->input_expr, sizeof(sess->input_expr), "%s", post_expr);
    }

    int record_ok = 1;
    if (has_action && (strcmp(action_val, "verify") == 0 ||
                       strcmp(action_val, "tamper") == 0 ||
                       strcmp(action_val, "restore") == 0)) {
        active_tab = "audit";
        if (strcmp(action_val, "verify") == 0) {
            if (!audit_verify(&sess->audit) && !notice[0]) {
                snprintf(notice, sizeof(notice),
                         "監査検証は Fail-Closed により非正常判定となりました（状態: %s）。",
                         audit_verify_state_name(sess->audit.verify_state));
            }
        } else if (strcmp(action_val, "tamper") == 0) {
            audit_tamper(&sess->audit);
        } else if (strcmp(action_val, "restore") == 0) {
            audit_restore(&sess->audit);
        }
    } else if (has_reuse) {
        if (reuse_val[0] >= '0' && reuse_val[0] <= '9') {
            char *endp = NULL;
            unsigned long idx = strtoul(reuse_val, &endp, 10);
            if (endp && *endp == '\0' && idx < sess->history_count) {
                const HistoryItem *hi = &sess->history[idx];
                if (hi->is_conversion) {
                    snprintf(sess->conv_cat, sizeof(sess->conv_cat), "%s", hi->conv_cat);
                    snprintf(sess->conv_val, sizeof(sess->conv_val), "%s", hi->conv_val);
                    snprintf(sess->conv_from, sizeof(sess->conv_from), "%s", hi->conv_from);
                    snprintf(sess->conv_to, sizeof(sess->conv_to), "%s", hi->conv_to);
                    CalcEvalOpts opts;
                    session_fill_eval_opts(sess, &opts);
                    units_convert(sess->conv_cat, sess->conv_val, sess->conv_from, sess->conv_to, &opts, res);
                    snprintf(sess->input_expr, sizeof(sess->input_expr), "%s", res->expr);
                    record_ok = session_record_eval(store, sess, res);
                } else {
                    snprintf(sess->input_expr, sizeof(sess->input_expr), "%s", hi->expr);
                    CalcEvalOpts opts;
                    session_fill_eval_opts(sess, &opts);
                    calc_evaluate_ex(sess->input_expr, &opts, res);
                    record_ok = session_record_eval(store, sess, res);
                }
            }
        }
    } else if (has_preset) {
        snprintf(sess->input_expr, sizeof(sess->input_expr), "%s", preset_val);
        CalcEvalOpts opts;
        session_fill_eval_opts(sess, &opts);
        calc_evaluate_ex(sess->input_expr, &opts, res);
        record_ok = session_record_eval(store, sess, res);
    } else if (has_k) {
        if (!keys_is_allowed_k(k_val)) {
            snprintf(notice, sizeof(notice), "許可されていないキー入力は無視されました（ホワイトリスト検証）。");
        } else if (strcmp(k_val, "C") == 0) {
            sess->input_expr[0] = '\0';
        } else if (strcmp(k_val, "BS") == 0) {
            keys_apply_backspace(sess->input_expr);
        } else if (strcmp(k_val, "2ND") == 0) {
            sess->second_mode = !sess->second_mode;
        } else if (strcmp(k_val, "MC") == 0 || strcmp(k_val, "MR") == 0 ||
                   strcmp(k_val, "M+") == 0 || strcmp(k_val, "M-") == 0) {
            session_memory_op(sess, k_val);
        } else if (strcmp(k_val, "EQ") == 0) {
            CalcEvalOpts opts;
            session_fill_eval_opts(sess, &opts);
            calc_evaluate_ex(sess->input_expr, &opts, res);
            record_ok = session_record_eval(store, sess, res);
        } else {
            const KeyDef *kd = keys_find_by_k(k_val, sess->second_mode);
            if (kd) {
                const char *ins = NULL;
                if (kd->k_2nd && strcmp(kd->k_2nd, k_val) == 0) ins = kd->insert_2nd;
                else ins = kd->insert_norm;
                if (ins && ins[0]) {
                    size_t cur = strlen(sess->input_expr);
                    size_t ilen = strlen(ins);
                    if (cur + ilen < sizeof(sess->input_expr)) {
                        memcpy(sess->input_expr + cur, ins, ilen + 1U);
                    }
                }
            }
        }
    } else if (has_angle && (!has_action || strcmp(action_val, "eval") != 0)) {
        if (sess->input_expr[0]) {
            CalcEvalOpts opts;
            session_fill_eval_opts(sess, &opts);
            calc_evaluate_ex(sess->input_expr, &opts, res);
            record_ok = session_record_eval(store, sess, res);
        }
    } else if (has_action && strcmp(action_val, "apply_fmt") == 0) {
        /* Display format/precision applied above */
    } else {
        CalcEvalOpts opts;
        session_fill_eval_opts(sess, &opts);
        calc_evaluate_ex(sess->input_expr, &opts, res);
        record_ok = session_record_eval(store, sess, res);
    }

    if (!record_ok && !notice[0]) {
        snprintf(notice, sizeof(notice),
                 "監査ログ記録/永続化に失敗したためFail-Closedで停止しました（状態: %s）。",
                 audit_persist_state_name(sess->audit.persist_state));
    }

    free(res);

    resp->status_code = 200;
    resp->status_text = "OK";
    resp->content_type = "text/html; charset=utf-8";
    sb_init(&resp->body);
    keys_render_ssr_page(sess, store, active_tab, notice[0] ? notice : NULL, &resp->body);
}

static FvHttpRoute classify_http_route(const char *req_buf, size_t hdr_len) {
    if (!req_buf || hdr_len == 0U) return FV_HTTP_ROUTE_OTHER;
    const char *line_end = NULL;
    for (size_t i = 0; i + 1U < hdr_len; i++) {
        if (req_buf[i] == '\r' && req_buf[i + 1U] == '\n') { line_end = req_buf + i; break; }
    }
    if (!line_end) return FV_HTTP_ROUTE_OTHER;
    size_t rl_len = (size_t)(line_end - req_buf);
    if (rl_len >= 1200U) return FV_HTTP_ROUTE_OTHER;
    char req_line[1200];
    memcpy(req_line, req_buf, rl_len);
    req_line[rl_len] = '\0';

    char method[16] = {0};
    char raw_target[1024] = {0};
    if (sscanf(req_line, "%15s %1023s", method, raw_target) != 2) return FV_HTTP_ROUTE_OTHER;

    const char *qmark = strchr(raw_target, '?');
    size_t plen = qmark ? (size_t)(qmark - raw_target) : strlen(raw_target);
    if (strcmp(method, "GET") == 0) {
        if (plen == 1U && raw_target[0] == '/') return FV_HTTP_ROUTE_ROOT;
        if (plen == 5U && strncmp(raw_target, "/diag", 5U) == 0) return FV_HTTP_ROUTE_DIAG;
        return FV_HTTP_ROUTE_OTHER;
    }
    if (strcmp(method, "POST") == 0) {
        if ((plen == 3U && strncmp(raw_target, "/op", 3U) == 0) ||
            (plen == 1U && raw_target[0] == '/')) return FV_HTTP_ROUTE_OP;
        if (plen == 8U && strncmp(raw_target, "/convert", 8U) == 0) return FV_HTTP_ROUTE_CONVERT;
        return FV_HTTP_ROUTE_OTHER;
    }
    return FV_HTTP_ROUTE_OTHER;
}

void http_handle_request(SessionStore *store, const char *req_buf, size_t req_len,
                         size_t hdr_len, time_t now, HttpResponse *resp) {
    uint64_t t0 = 0U;
    int perf_on = fv_perf_is_enabled();
    FvHttpRoute route = FV_HTTP_ROUTE_OTHER;
    if (perf_on) {
        route = classify_http_route(req_buf, hdr_len);
        t0 = fv_perf_now_ns();
    }
    http_handle_request_core(store, req_buf, req_len, hdr_len, now, resp);
    if (perf_on) {
        uint64_t t1 = fv_perf_now_ns();
        uint64_t dt = (t1 >= t0) ? (t1 - t0) : 0U;
        fv_perf_record_http(dt);
        fv_perf_record_http_route(route, dt);
    }
}

/* =========================================================================
 * Connection Admission Policy (Direct + Trusted Proxy Per-Client Quotas)
 * ========================================================================= */
int http_policy_can_accept(const HttpConnTrackEntry *entries, size_t cap,
                           uint32_t peer_ip_be, int from_proxy, size_t *out_free_idx) {
    if (!entries || cap == 0U) return 0;
    size_t free_idx = cap;
    size_t unparsed_total = 0U;
    size_t proxy_total = 0U;
    size_t proxy_unparsed = 0U;
    size_t direct_peer_cnt = 0U;

    for (size_t i = 0; i < cap; i++) {
        const HttpConnTrackEntry *e = &entries[i];
        if (!e->in_use) {
            if (free_idx == cap) free_idx = i;
            continue;
        }
        if (e->rejected) continue;
        if (!e->hdr_parsed) unparsed_total++;
        if (e->from_proxy) {
            proxy_total++;
            if (!e->hdr_parsed) proxy_unparsed++;
        } else if (!from_proxy && e->peer_ip_be == peer_ip_be) {
            direct_peer_cnt++;
        }
    }

    if (free_idx == cap) return 0;
    if (unparsed_total >= HTTP_MAX_UNPARSED_CONNS) return 0;
    if (from_proxy) {
        if (proxy_total >= HTTP_MAX_PROXY_CONNS) return 0;
        if (proxy_unparsed >= HTTP_MAX_PROXY_UNPARSED) return 0;
    } else {
        if (direct_peer_cnt >= HTTP_MAX_CONNS_PER_IP) return 0;
    }
    if (out_free_idx) *out_free_idx = free_idx;
    return 1;
}

int http_policy_can_admit_client(const HttpConnTrackEntry *entries, size_t cap,
                                 size_t self_idx, uint32_t client_ip_be, int from_proxy) {
    (void)from_proxy;
    if (!entries || cap == 0U) return 0;
    size_t client_cnt = 0U;
    for (size_t i = 0; i < cap; i++) {
        if (i == self_idx) continue;
        const HttpConnTrackEntry *e = &entries[i];
        if (!e->in_use || e->rejected) continue;
        if (!e->from_proxy) {
            if (e->peer_ip_be == client_ip_be) client_cnt++;
        } else if (e->hdr_parsed) {
            if (e->client_ip_be == client_ip_be) client_cnt++;
        }
    }
    return client_cnt < HTTP_MAX_CONNS_PER_IP;
}

/* =========================================================================
 * Non-Blocking poll() Event Loop
 * ========================================================================= */
typedef enum {
    CONN_FREE = 0,
    CONN_READING,
    CONN_WRITING
} ConnState;

typedef struct {
    int fd;
    ConnState state;
    uint32_t ip_be;
    uint32_t client_ip_be;
    XffState xff_state;
    long deadline_ms;
    char req_buf[HTTP_MAX_HDR_BYTES + HTTP_MAX_BODY_BYTES + 2];
    size_t req_len;
    int hdr_parsed;
    size_t hdr_len;
    long content_len;
    char *out_buf;
    size_t out_len;
    size_t out_sent;
} ConnSlot;

static void conn_close(ConnSlot *c, HttpConnTrackEntry *t) {
    if (c->fd >= 0) {
        close(c->fd);
        c->fd = -1;
    }
    free(c->out_buf);
    c->out_buf = NULL;
    c->state = CONN_FREE;
    c->req_len = 0;
    c->hdr_parsed = 0;
    c->hdr_len = 0;
    c->content_len = 0;
    c->out_len = 0;
    c->out_sent = 0;
    c->xff_state = XFF_STATE_NONE;
    if (t) memset(t, 0, sizeof(*t));
}

static void conn_queue_response(ConnSlot *c, HttpConnTrackEntry *t, const HttpResponse *resp) {
    StrBuf full;
    sb_init(&full);
    sb_printf(&full, "HTTP/1.1 %d %s\r\n", resp->status_code, resp->status_text);
    sb_printf(&full, "Content-Type: %s\r\n", resp->content_type);
    sb_printf(&full, "Content-Length: %zu\r\n", resp->body.len);
    sb_append(&full, "Content-Security-Policy: default-src 'none'; style-src 'unsafe-inline'; form-action 'self'\r\n");
    sb_append(&full, "X-Content-Type-Options: nosniff\r\n");
    sb_append(&full, "X-Frame-Options: DENY\r\n");
    sb_append(&full, "Referrer-Policy: no-referrer\r\n");
    sb_append(&full, "Cache-Control: no-store\r\n");
    if (resp->status_code == 429 || resp->status_code == 503) {
        sb_append(&full, "Retry-After: 1\r\n");
    }
    if (resp->disposition_filename[0]) {
        sb_printf(&full, "Content-Disposition: attachment; filename=\"%s\"\r\n", resp->disposition_filename);
    }
    sb_append(&full, "Connection: close\r\n\r\n");
    if (resp->body.len > 0 && resp->body.data) {
        sb_append_n(&full, resp->body.data, resp->body.len);
    }
    if (full.err) {
        sb_free(&full);
        conn_close(c, t);
        return;
    }
    c->out_buf = full.data;
    c->out_len = full.len;
    c->out_sent = 0;
    c->state = CONN_WRITING;

    /* Opportunistic immediate flush to release slots promptly */
    ssize_t wn = send(c->fd, c->out_buf, c->out_len, MSG_DONTWAIT);
    if (wn > 0) {
        c->out_sent = (size_t)wn;
        if (c->out_sent >= c->out_len) {
            conn_close(c, t);
        }
    } else if (wn < 0 && errno != EAGAIN && errno != EWOULDBLOCK && errno != EINTR) {
        conn_close(c, t);
    }
}

static void conn_queue_quick(ConnSlot *c, HttpConnTrackEntry *t, int code, const char *text, const char *msg) {
    if (t) t->rejected = 1;
    HttpResponse resp;
    memset(&resp, 0, sizeof(resp));
    set_plain_resp(&resp, code, text, msg);
    conn_queue_response(c, t, &resp);
    sb_free(&resp.body);
}

static int set_nonblock(int fd) {
    int flags = fcntl(fd, F_GETFL, 0);
    if (flags < 0) return -1;
    return fcntl(fd, F_SETFL, flags | O_NONBLOCK);
}

int http_serve_cfg(SessionStore *store, const char *bind_ip, int port,
                   const char *trusted_proxy_ip, long timeout_ms) {
    long effective_timeout_ms = (timeout_ms > 0L) ? timeout_ms : HTTP_DEADLINE_MS;

    struct sockaddr_in addr;
    memset(&addr, 0, sizeof(addr));
    addr.sin_family = AF_INET;
    addr.sin_port = htons((uint16_t)port);
    if (inet_pton(AF_INET, bind_ip, &addr.sin_addr) != 1) {
        fprintf(stderr, "Invalid bind IPv4 address: %s\n", bind_ip);
        return 1;
    }

    int has_trusted_proxy = 0;
    uint32_t trusted_proxy_be = 0U;
    if (trusted_proxy_ip && trusted_proxy_ip[0]) {
        struct in_addr paddr;
        if (inet_pton(AF_INET, trusted_proxy_ip, &paddr) != 1) {
            fprintf(stderr, "Invalid --trusted-proxy IPv4 address: %s\n", trusted_proxy_ip);
            return 1;
        }
        has_trusted_proxy = 1;
        trusted_proxy_be = paddr.s_addr;
    }

    uint32_t host_ip = ntohl(addr.sin_addr.s_addr);
    if ((host_ip >> 24) != 127U) {
        fprintf(stderr,
                "[WARNING] Binding to non-loopback address (%s): TLS termination reverse proxy (nginx/Caddy) is REQUIRED in production!\n",
                bind_ip);
        fflush(stderr);
    }

    int listen_fd = socket(AF_INET, SOCK_STREAM, 0);
    if (listen_fd < 0) {
        perror("socket");
        return 1;
    }
    int opt = 1;
    setsockopt(listen_fd, SOL_SOCKET, SO_REUSEADDR, &opt, sizeof(opt));
    if (set_nonblock(listen_fd) < 0) {
        perror("fcntl");
        close(listen_fd);
        return 1;
    }
    if (bind(listen_fd, (struct sockaddr *)&addr, sizeof(addr)) < 0) {
        perror("bind");
        close(listen_fd);
        return 1;
    }
    if (listen(listen_fd, 64) < 0) {
        perror("listen");
        close(listen_fd);
        return 1;
    }

    printf("Formal Verification Calculator listening on http://%s:%d/ (SHA-256 ASM NIST: OK, timeout=%ldms%s%s)\n",
           bind_ip, port, effective_timeout_ms,
           has_trusted_proxy ? ", trusted-proxy: " : "",
           has_trusted_proxy ? trusted_proxy_ip : "");
    fflush(stdout);

    ConnSlot *conns = (ConnSlot *)calloc(HTTP_MAX_CONNS, sizeof(ConnSlot));
    HttpConnTrackEntry *tracks = (HttpConnTrackEntry *)calloc(HTTP_MAX_CONNS, sizeof(HttpConnTrackEntry));
    struct pollfd *pfds = (struct pollfd *)calloc(HTTP_MAX_CONNS + 1U, sizeof(struct pollfd));
    if (!conns || !tracks || !pfds) {
        free(conns);
        free(tracks);
        free(pfds);
        close(listen_fd);
        return 1;
    }
    for (size_t i = 0; i < HTTP_MAX_CONNS; i++) conns[i].fd = -1;

    HttpRateTable rt;
    http_rate_init(&rt);

    for (;;) {
        long now_ms = monotonic_now_ms();
        nfds_t nfds = 0;
        pfds[nfds].fd = listen_fd;
        pfds[nfds].events = POLLIN;
        pfds[nfds].revents = 0;
        nfds++;

        size_t slot_map[HTTP_MAX_CONNS + 1U];
        slot_map[0] = HTTP_MAX_CONNS;

        for (size_t i = 0; i < HTTP_MAX_CONNS; i++) {
            if (conns[i].state == CONN_FREE) continue;
            if (now_ms >= conns[i].deadline_ms) {
                if (conns[i].state == CONN_READING) {
                    conn_queue_quick(&conns[i], &tracks[i], 408, "Request Timeout", "408 Request Timeout\n");
                }
                if (conns[i].state != CONN_FREE) {
                    conn_close(&conns[i], &tracks[i]);
                }
                continue;
            }
            pfds[nfds].fd = conns[i].fd;
            pfds[nfds].events = (conns[i].state == CONN_READING) ? POLLIN : POLLOUT;
            pfds[nfds].revents = 0;
            slot_map[nfds] = i;
            nfds++;
        }

        int poll_wait = (effective_timeout_ms < 250L) ? (int)effective_timeout_ms : 250;
        if (poll_wait < 10) poll_wait = 10;
        int pr = poll(pfds, nfds, poll_wait);
        if (pr < 0) {
            if (errno == EINTR) continue;
            perror("poll");
            break;
        }
        now_ms = monotonic_now_ms();

        /* Accept new connections */
        if (pfds[0].revents & POLLIN) {
            for (;;) {
                struct sockaddr_in peer;
                socklen_t plen = sizeof(peer);
                int cfd = accept(listen_fd, (struct sockaddr *)&peer, &plen);
                if (cfd < 0) {
                    if (errno == EAGAIN || errno == EWOULDBLOCK || errno == EINTR) break;
                    break;
                }
                set_nonblock(cfd);

                uint32_t peer_ip = peer.sin_addr.s_addr;
                int from_proxy = (has_trusted_proxy && peer_ip == trusted_proxy_be);
                size_t free_slot = HTTP_MAX_CONNS;
                if (!http_policy_can_accept(tracks, HTTP_MAX_CONNS, peer_ip, from_proxy, &free_slot)) {
                    const char *busy = "HTTP/1.1 503 Service Unavailable\r\nRetry-After: 1\r\nContent-Length: 24\r\nConnection: close\r\n\r\n503 Service Unavailable\n";
                    ssize_t wn = send(cfd, busy, strlen(busy), MSG_DONTWAIT);
                    (void)wn;
                    close(cfd);
                    continue;
                }

                ConnSlot *c = &conns[free_slot];
                HttpConnTrackEntry *t = &tracks[free_slot];
                memset(c, 0, sizeof(*c));
                memset(t, 0, sizeof(*t));
                c->fd = cfd;
                c->state = CONN_READING;
                c->ip_be = peer_ip;
                c->client_ip_be = peer_ip;
                c->xff_state = from_proxy ? XFF_STATE_PENDING : XFF_STATE_NONE;
                c->deadline_ms = now_ms + effective_timeout_ms;

                t->in_use = 1;
                t->from_proxy = from_proxy;
                t->hdr_parsed = 0;
                t->rejected = 0;
                t->peer_ip_be = peer_ip;
                t->client_ip_be = peer_ip;

                if (!from_proxy && !http_rate_allow(&rt, peer_ip, now_ms)) {
                    conn_queue_quick(c, t, 429, "Too Many Requests", "429 Too Many Requests\n");
                }
            }
        }

        /* Process active sockets */
        time_t wall_now = time(NULL);
        for (nfds_t p = 1; p < nfds; p++) {
            size_t idx = slot_map[p];
            if (idx >= HTTP_MAX_CONNS || conns[idx].state == CONN_FREE) continue;
            ConnSlot *c = &conns[idx];
            HttpConnTrackEntry *t = &tracks[idx];
            short rev = pfds[p].revents;
            if (rev == 0) continue;

            if (rev & (POLLERR | POLLNVAL)) {
                conn_close(c, t);
                continue;
            }

            if (c->state == CONN_READING && (rev & (POLLIN | POLLHUP))) {
                size_t cap = sizeof(c->req_buf) - 1U;
                ssize_t n = recv(c->fd, c->req_buf + c->req_len, cap - c->req_len, 0);
                if (n < 0) {
                    if (errno != EAGAIN && errno != EWOULDBLOCK && errno != EINTR) conn_close(c, t);
                    continue;
                }
                if (n == 0) {
                    if (!c->hdr_parsed || c->req_len < c->hdr_len + (size_t)c->content_len) {
                        conn_queue_quick(c, t, 400, "Bad Request", "400 Bad Request (Incomplete Request)\n");
                    } else if (c->req_len > c->hdr_len + (size_t)c->content_len) {
                        conn_queue_quick(c, t, 400, "Bad Request", "400 Bad Request (Excess Body / Pipelining)\n");
                    } else {
                        HttpResponse resp;
                        http_handle_request(store, c->req_buf, c->req_len, c->hdr_len, wall_now, &resp);
                        conn_queue_response(c, t, &resp);
                        sb_free(&resp.body);
                    }
                    continue;
                }
                c->req_len += (size_t)n;
                c->req_buf[c->req_len] = '\0';

                if (!c->hdr_parsed) {
                    int hst = http_inspect_headers_xff(c->req_buf, c->req_len, c->ip_be,
                                                       has_trusted_proxy, trusted_proxy_be,
                                                       &c->hdr_len, &c->content_len,
                                                       &c->client_ip_be, &c->xff_state);
                    if (hst == -1) {
                        conn_queue_quick(c, t, 400, "Bad Request", "400 Bad Request (Invalid Headers)\n");
                        continue;
                    }
                    if (hst == -2) {
                        conn_queue_quick(c, t, 413, "Payload Too Large", "413 Payload Too Large\n");
                        continue;
                    }
                    if (hst == -3) {
                        conn_queue_quick(c, t, 414, "URI Too Long", "414 URI Too Long\n");
                        continue;
                    }
                    if (hst == -4) {
                        conn_queue_quick(c, t, 415, "Unsupported Media Type", "415 Unsupported Media Type\n");
                        continue;
                    }
                    if (hst == 1) {
                        if (c->hdr_len + (size_t)c->content_len > cap - 1U) {
                            conn_queue_quick(c, t, 413, "Payload Too Large", "413 Payload Too Large\n");
                            continue;
                        }
                        c->hdr_parsed = 1;
                        t->hdr_parsed = 1;
                        t->client_ip_be = c->client_ip_be;

                        if (t->from_proxy) {
                            if (!http_policy_can_admit_client(tracks, HTTP_MAX_CONNS, idx,
                                                              c->client_ip_be, 1)) {
                                conn_queue_quick(c, t, 503, "Service Unavailable", "503 Client Concurrency Limit Reached\n");
                                continue;
                            }
                            if (!http_rate_allow(&rt, c->client_ip_be, now_ms)) {
                                conn_queue_quick(c, t, 429, "Too Many Requests", "429 Too Many Requests\n");
                                continue;
                            }
                        }
                    }
                }

                if (c->hdr_parsed) {
                    size_t expected_total = c->hdr_len + (size_t)c->content_len;
                    if (c->req_len > expected_total) {
                        conn_queue_quick(c, t, 400, "Bad Request", "400 Bad Request (Excess Body / Pipelining)\n");
                    } else if (c->req_len == expected_total) {
                        HttpResponse resp;
                        http_handle_request(store, c->req_buf, c->req_len, c->hdr_len, wall_now, &resp);
                        conn_queue_response(c, t, &resp);
                        sb_free(&resp.body);
                    }
                } else if (c->req_len >= cap) {
                    conn_queue_quick(c, t, 413, "Payload Too Large", "413 Payload Too Large\n");
                }
            } else if (c->state == CONN_WRITING && (rev & POLLOUT)) {
                ssize_t wn = send(c->fd, c->out_buf + c->out_sent, c->out_len - c->out_sent, 0);
                if (wn < 0) {
                    if (errno != EAGAIN && errno != EWOULDBLOCK && errno != EINTR) conn_close(c, t);
                    continue;
                }
                c->out_sent += (size_t)wn;
                if (c->out_sent >= c->out_len) {
                    conn_close(c, t);
                }
            }
        }
    }

    for (size_t i = 0; i < HTTP_MAX_CONNS; i++) conn_close(&conns[i], &tracks[i]);
    free(conns);
    free(tracks);
    free(pfds);
    close(listen_fd);
    return 0;
}

int http_serve_ex(SessionStore *store, const char *bind_ip, int port, const char *trusted_proxy_ip) {
    return http_serve_cfg(store, bind_ip, port, trusted_proxy_ip, HTTP_DEADLINE_MS);
}

int http_serve(SessionStore *store, const char *bind_ip, int port) {
    return http_serve_cfg(store, bind_ip, port, NULL, HTTP_DEADLINE_MS);
}
