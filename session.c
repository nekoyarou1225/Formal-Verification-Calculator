/*
 * SPDX-License-Identifier: MIT
 * Copyright (c) 2026 neko
 * 本ソフトウェアは現状のまま(AS IS)提供され、いかなる保証もありません。
 * 利用は自己責任で、作者(neko)は、法的に有効な範囲で、利用により生じた損害について責任を負いません。
 * 既知の制限は今後のアップデートで修正・改善する予定ですが、確約ではありません。
 */
#include "session.h"
#include <dirent.h>
#include <errno.h>
#include <fcntl.h>
#include <limits.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/file.h>
#include <sys/stat.h>
#include <unistd.h>

extern void sha256_compress(uint32_t state[8], const uint8_t block[64]);

#ifdef FV_ENABLE_FAULT_INJECTION
FvFaultConfig g_fv_fault = {0};

void fv_fault_reset(void) {
    memset(&g_fv_fault, 0, sizeof(g_fv_fault));
}

void *fv_fi_malloc(size_t sz) {
    if (g_fv_fault.fail_alloc_at > 0) {
        g_fv_fault.alloc_calls++;
        if (g_fv_fault.alloc_calls == g_fv_fault.fail_alloc_at) {
            errno = ENOMEM;
            return NULL;
        }
    }
    return malloc(sz);
}

void *fv_fi_realloc(void *ptr, size_t sz) {
    if (g_fv_fault.fail_alloc_at > 0) {
        g_fv_fault.alloc_calls++;
        if (g_fv_fault.alloc_calls == g_fv_fault.fail_alloc_at) {
            errno = ENOMEM;
            return NULL;
        }
    }
    return realloc(ptr, sz);
}

void *fv_fi_calloc(size_t n, size_t sz) {
    if (g_fv_fault.fail_alloc_at > 0) {
        g_fv_fault.alloc_calls++;
        if (g_fv_fault.alloc_calls == g_fv_fault.fail_alloc_at) {
            errno = ENOMEM;
            return NULL;
        }
    }
    return calloc(n, sz);
}

static ssize_t fv_fi_write(int fd, const void *buf, size_t n) {
    if (g_fv_fault.eintr_write_once > 0) {
        g_fv_fault.eintr_write_once--;
        errno = EINTR;
        return -1;
    }
    if (g_fv_fault.partial_write_bytes > 0) {
        size_t lim = (size_t)g_fv_fault.partial_write_bytes;
        if (n > lim) n = lim;
        ssize_t w = write(fd, buf, n);
        g_fv_fault.partial_write_bytes = 0;
        if (g_fv_fault.fail_write_errno == 0) g_fv_fault.fail_write_errno = EIO;
        return w;
    }
    if (g_fv_fault.fail_write_errno != 0) {
        errno = g_fv_fault.fail_write_errno;
        return -1;
    }
    return write(fd, buf, n);
}

static int fv_fi_fsync_file(int fd) {
    if (g_fv_fault.eintr_fsync_once > 0) {
        g_fv_fault.eintr_fsync_once--;
        errno = EINTR;
        return -1;
    }
    if (g_fv_fault.fail_fsync_errno != 0) {
        errno = g_fv_fault.fail_fsync_errno;
        return -1;
    }
    return fsync(fd);
}

static int fv_fi_fsync_dir(int fd) {
    if (g_fv_fault.fail_dir_fsync_errno != 0) {
        errno = g_fv_fault.fail_dir_fsync_errno;
        return -1;
    }
    return fsync(fd);
}

static int fv_fi_close(int fd) {
    if (g_fv_fault.fail_close_errno != 0) {
        int err_code = g_fv_fault.fail_close_errno;
        g_fv_fault.fail_close_errno = 0;
        (void)close(fd);
        errno = err_code;
        return -1;
    }
    return close(fd);
}

static int fv_fi_flock(int fd, int op) {
    if (g_fv_fault.fail_flock_errno != 0) {
        errno = g_fv_fault.fail_flock_errno;
        return -1;
    }
    return flock(fd, op);
}

#define FV_MALLOC(sz)       fv_fi_malloc(sz)
#define FV_REALLOC(p, sz)   fv_fi_realloc((p), (sz))
#define FV_CALLOC(n, sz)    fv_fi_calloc((n), (sz))
#define FV_WRITE(fd, b, n)  fv_fi_write((fd), (b), (n))
#define FV_FSYNC_FILE(fd)   fv_fi_fsync_file(fd)
#define FV_FSYNC_DIR(fd)    fv_fi_fsync_dir(fd)
#define FV_CLOSE(fd)        fv_fi_close(fd)
#define FV_FLOCK(fd, op)    fv_fi_flock((fd), (op))
#else
#define FV_MALLOC(sz)       malloc(sz)
#define FV_REALLOC(p, sz)   realloc((p), (sz))
#define FV_CALLOC(n, sz)    calloc((n), (sz))
#define FV_WRITE(fd, b, n)  write((fd), (b), (n))
#define FV_FSYNC_FILE(fd)   fsync(fd)
#define FV_FSYNC_DIR(fd)    fsync(fd)
#define FV_CLOSE(fd)        close(fd)
#define FV_FLOCK(fd, op)    flock((fd), (op))
#endif

static char *xstrdup_local(const char *s) {
    if (!s) s = "";
    size_t n = strlen(s);
    char *p = (char *)FV_MALLOC(n + 1U);
    if (p) memcpy(p, s, n + 1U);
    return p;
}

static int is_lower_hex_str(const char *s, size_t expected_len) {
    if (!s) return 0;
    size_t n = strlen(s);
    if (n != expected_len) return 0;
    for (size_t i = 0; i < n; i++) {
        char c = s[i];
        if (!((c >= '0' && c <= '9') || (c >= 'a' && c <= 'f'))) return 0;
    }
    return 1;
}

static int is_valid_audit_filename(const char *name) {
    if (!name) return 0;
    size_t n = strlen(name);
    if (n != 68U) return 0; /* <64 lowercase hex>.log */
    if (strcmp(name + 64U, ".log") != 0) return 0;
    for (size_t i = 0; i < 64U; i++) {
        char c = name[i];
        if (!((c >= '0' && c <= '9') || (c >= 'a' && c <= 'f'))) return 0;
    }
    return 1;
}

static void secure_zero(void *p, size_t n) {
    if (!p) return;
    volatile uint8_t *vp = (volatile uint8_t *)p;
    while (n--) {
        *vp++ = 0U;
    }
}

int fv_ct_hex_equal(const char *a, const char *b) {
    if (!a || !b) return 0;
    size_t la = strlen(a);
    size_t lb = strlen(b);
    if (la != 64U || lb != 64U) return 0;
    uint8_t diff = 0U;
    for (size_t i = 0; i < 64U; i++) {
        diff |= (uint8_t)a[i] ^ (uint8_t)b[i];
    }
    return diff == 0U;
}

static int ct_hex_equal(const char *a, const char *b) {
    return fv_ct_hex_equal(a, b);
}

/* =========================================================================
 * Streaming SHA-256 (FIPS 180-4) & Fail-Closed RFC 2104 HMAC-SHA256
 * Zero dynamic allocation inside HMAC; operates over x86-64 sha256_compress.
 * ========================================================================= */
void fv_sha256_ctx_zero(FvSha256Ctx *ctx) {
    if (!ctx) return;
    secure_zero(ctx, sizeof(*ctx));
}

int fv_sha256_init(FvSha256Ctx *ctx) {
    if (!ctx) return 0;
    secure_zero(ctx, sizeof(*ctx));
    ctx->state[0] = 0x6a09e667U;
    ctx->state[1] = 0xbb67ae85U;
    ctx->state[2] = 0x3c6ef372U;
    ctx->state[3] = 0xa54ff53aU;
    ctx->state[4] = 0x510e527fU;
    ctx->state[5] = 0x9b05688cU;
    ctx->state[6] = 0x1f83d9abU;
    ctx->state[7] = 0x5be0cd19U;
    return 1;
}

int fv_sha256_update(FvSha256Ctx *ctx, const uint8_t *data, size_t len) {
    if (!ctx) return 0;
    if (ctx->error || ctx->overflow) {
        ctx->error = 1;
        return 0;
    }
#ifdef FV_ENABLE_FAULT_INJECTION
    if (g_fv_fault.fail_sha256) {
        ctx->error = 1;
        return 0;
    }
#endif
    if (len == 0U) return 1;
    if (!data) {
        ctx->error = 1;
        return 0;
    }

    const uint64_t max_bytes = UINT64_MAX / 8ULL; /* FIPS 180-4 < 2^64 bits */
    if ((uint64_t)len > max_bytes - ctx->total_bytes) {
        ctx->overflow = 1;
        ctx->error = 1;
        return 0;
    }
    ctx->total_bytes += (uint64_t)len;

    size_t offset = 0U;
    if (ctx->buf_len > 0U) {
        if (ctx->buf_len >= 64U) {
            ctx->error = 1;
            return 0;
        }
        size_t need = 64U - ctx->buf_len;
        size_t take = (len < need) ? len : need;
        memcpy(ctx->buf + ctx->buf_len, data, take);
        ctx->buf_len += take;
        offset += take;
        if (ctx->buf_len == 64U) {
            sha256_compress(ctx->state, ctx->buf);
            ctx->buf_len = 0U;
        }
    }

    while (offset + 64U <= len) {
        sha256_compress(ctx->state, data + offset);
        offset += 64U;
    }

    if (offset < len) {
        size_t rem = len - offset;
        memcpy(ctx->buf, data + offset, rem);
        ctx->buf_len = rem;
    }
    return 1;
}

int fv_sha256_final(FvSha256Ctx *ctx, uint8_t out_hash[32]) {
    if (!ctx || !out_hash) {
        if (out_hash) memset(out_hash, 0, 32U);
        fv_sha256_ctx_zero(ctx);
        return 0;
    }
#ifdef FV_ENABLE_FAULT_INJECTION
    if (g_fv_fault.fail_sha256) {
        memset(out_hash, 0, 32U);
        fv_sha256_ctx_zero(ctx);
        return 0;
    }
#endif
    if (ctx->error || ctx->overflow || ctx->buf_len >= 64U) {
        memset(out_hash, 0, 32U);
        fv_sha256_ctx_zero(ctx);
        return 0;
    }

    uint8_t pad[128];
    memset(pad, 0, sizeof(pad));
    if (ctx->buf_len > 0U) {
        memcpy(pad, ctx->buf, ctx->buf_len);
    }
    pad[ctx->buf_len] = 0x80U;

    size_t total_blocks = (ctx->buf_len + 9U <= 64U) ? 1U : 2U;
    size_t final_len = total_blocks * 64U;
    uint64_t bit_len = ctx->total_bytes * 8ULL;
    for (int i = 0; i < 8; i++) {
        pad[final_len - 1U - (size_t)i] = (uint8_t)((bit_len >> (i * 8)) & 0xFFULL);
    }

    sha256_compress(ctx->state, pad);
    if (total_blocks == 2U) {
        sha256_compress(ctx->state, pad + 64U);
    }

    for (int i = 0; i < 8; i++) {
        out_hash[i * 4 + 0] = (uint8_t)((ctx->state[i] >> 24) & 0xFFU);
        out_hash[i * 4 + 1] = (uint8_t)((ctx->state[i] >> 16) & 0xFFU);
        out_hash[i * 4 + 2] = (uint8_t)((ctx->state[i] >> 8) & 0xFFU);
        out_hash[i * 4 + 3] = (uint8_t)(ctx->state[i] & 0xFFU);
    }

    secure_zero(pad, sizeof(pad));
    fv_sha256_ctx_zero(ctx);
    return 1;
}

int fv_sha256_raw(const uint8_t *data, size_t len, uint8_t out_hash[32]) {
    if (!out_hash) return 0;
    if (!data && len > 0U) {
        memset(out_hash, 0, 32U);
        return 0;
    }
    FvSha256Ctx ctx;
    if (!fv_sha256_init(&ctx) ||
        !fv_sha256_update(&ctx, data, len) ||
        !fv_sha256_final(&ctx, out_hash)) {
        memset(out_hash, 0, 32U);
        fv_sha256_ctx_zero(&ctx);
        return 0;
    }
    return 1;
}

int fv_sha256_hex(const uint8_t *data, size_t len, char out_hex[65]) {
    if (!out_hex) return 0;
    out_hex[0] = '\0';
    uint8_t raw[32];
    if (!fv_sha256_raw(data, len, raw)) {
        secure_zero(raw, sizeof(raw));
        out_hex[0] = '\0';
        return 0;
    }
    static const char hex[] = "0123456789abcdef";
    for (int i = 0; i < 32; i++) {
        out_hex[i * 2] = hex[(raw[i] >> 4) & 0x0FU];
        out_hex[i * 2 + 1] = hex[raw[i] & 0x0FU];
    }
    out_hex[64] = '\0';
    secure_zero(raw, sizeof(raw));
    return 1;
}

int fv_hmac_sha256_hex(const uint8_t *key, size_t key_len,
                       const uint8_t *data, size_t len, char out_hex[65]) {
    if (!out_hex) return 0;
    out_hex[0] = '\0';
    if (!key || key_len == 0U || (!data && len > 0U)) {
        return 0;
    }
#ifdef FV_ENABLE_FAULT_INJECTION
    if (g_fv_fault.fail_hmac) {
        return 0;
    }
#endif

    uint8_t k0[64];
    uint8_t ipad[64];
    uint8_t opad[64];
    uint8_t inner_hash[32];
    uint8_t mac[32];
    FvSha256Ctx ctx;
    int ok = 0;

    memset(k0, 0, sizeof(k0));
    memset(ipad, 0, sizeof(ipad));
    memset(opad, 0, sizeof(opad));
    memset(inner_hash, 0, sizeof(inner_hash));
    memset(mac, 0, sizeof(mac));

    if (key_len > 64U) {
        if (!fv_sha256_raw(key, key_len, k0)) goto cleanup;
    } else {
        memcpy(k0, key, key_len);
    }

    for (size_t i = 0; i < 64U; i++) {
        ipad[i] = (uint8_t)(k0[i] ^ 0x36U);
        opad[i] = (uint8_t)(k0[i] ^ 0x5cU);
    }

    if (!fv_sha256_init(&ctx) ||
        !fv_sha256_update(&ctx, ipad, 64U) ||
        !fv_sha256_update(&ctx, data, len) ||
        !fv_sha256_final(&ctx, inner_hash)) {
        goto cleanup;
    }

    if (!fv_sha256_init(&ctx) ||
        !fv_sha256_update(&ctx, opad, 64U) ||
        !fv_sha256_update(&ctx, inner_hash, 32U) ||
        !fv_sha256_final(&ctx, mac)) {
        goto cleanup;
    }

    {
        static const char hex[] = "0123456789abcdef";
        for (int i = 0; i < 32; i++) {
            out_hex[i * 2] = hex[(mac[i] >> 4) & 0x0FU];
            out_hex[i * 2 + 1] = hex[mac[i] & 0x0FU];
        }
        out_hex[64] = '\0';
        ok = 1;
    }

cleanup:
    if (!ok) out_hex[0] = '\0';
    fv_sha256_ctx_zero(&ctx);
    secure_zero(k0, sizeof(k0));
    secure_zero(ipad, sizeof(ipad));
    secure_zero(opad, sizeof(opad));
    secure_zero(inner_hash, sizeof(inner_hash));
    secure_zero(mac, sizeof(mac));
    return ok;
}

int fv_verify_sha256_nist_vectors(int *ok_empty, int *ok_abc) {
    char h_empty[65];
    char h_abc[65];
    int e = fv_sha256_hex((const uint8_t *)"", 0U, h_empty) &&
            ct_hex_equal(h_empty, "e3b0c44298fc1c149afbf4c8996fb92427ae41e4649b934ca495991b7852b855");
    int a = fv_sha256_hex((const uint8_t *)"abc", 3U, h_abc) &&
            ct_hex_equal(h_abc,   "ba7816bf8f01cfea414140de5dae2223b00361a396177a9cb410ff61f20015ad");
    if (ok_empty) *ok_empty = e;
    if (ok_abc) *ok_abc = a;
    return e && a;
}

int fv_verify_hmac_sha256_rfc4231_all(int out_cases[7]) {
    uint8_t k1[20];
    memset(k1, 0x0b, sizeof(k1));
    uint8_t k3[20];
    memset(k3, 0xaa, sizeof(k3));
    uint8_t d3[50];
    memset(d3, 0xdd, sizeof(d3));
    uint8_t k4[25];
    for (size_t i = 0; i < sizeof(k4); i++) k4[i] = (uint8_t)(i + 1U);
    uint8_t d4[50];
    memset(d4, 0xcd, sizeof(d4));
    uint8_t k5[20];
    memset(k5, 0x0c, sizeof(k5));
    uint8_t k67[131];
    memset(k67, 0xaa, sizeof(k67));

    const char *d6 = "Test Using Larger Than Block-Size Key - Hash Key First";
    const char *d7 = "This is a test using a larger than block-size key and a larger than block-size data. "
                     "The key needs to be hashed before being used by the HMAC algorithm.";

    char m1[65], m2[65], m3[65], m4[65], m5[65], m6[65], m7[65];
    int c1 = fv_hmac_sha256_hex(k1, sizeof(k1), (const uint8_t *)"Hi There", 8U, m1) &&
             ct_hex_equal(m1, "b0344c61d8db38535ca8afceaf0bf12b881dc200c9833da726e9376c2e32cff7");
    int c2 = fv_hmac_sha256_hex((const uint8_t *)"Jefe", 4U, (const uint8_t *)"what do ya want for nothing?", 28U, m2) &&
             ct_hex_equal(m2, "5bdcc146bf60754e6a042426089575c75a003f089d2739839dec58b964ec3843");
    int c3 = fv_hmac_sha256_hex(k3, sizeof(k3), d3, sizeof(d3), m3) &&
             ct_hex_equal(m3, "773ea91e36800e46854db8ebd09181a72959098b3ef8c122d9635514ced565fe");
    int c4 = fv_hmac_sha256_hex(k4, sizeof(k4), d4, sizeof(d4), m4) &&
             ct_hex_equal(m4, "82558a389a443c0ea4cc819899f2083a85f0faa3e578f8077a2e3ff46729665b");
    int c5 = fv_hmac_sha256_hex(k5, sizeof(k5), (const uint8_t *)"Test With Truncation", 20U, m5) &&
             (strncmp(m5, "a3b6167473100ee06e0c796c2955552b", 32U) == 0) &&
             ct_hex_equal(m5, "a3b6167473100ee06e0c796c2955552bfa6f7c0a6a8aef8b93f860aab0cd20c5");
    int c6 = fv_hmac_sha256_hex(k67, sizeof(k67), (const uint8_t *)d6, strlen(d6), m6) &&
             ct_hex_equal(m6, "60e431591ee0b67f0d8a26aacbf5b77f8e0bc6213728c5140546040f0ee37f54");
    int c7 = fv_hmac_sha256_hex(k67, sizeof(k67), (const uint8_t *)d7, strlen(d7), m7) &&
             ct_hex_equal(m7, "9b09ffa71b942fcb27635fbcd5b0e944bfdc63644f0713938a7f51535c3a35e2");

    if (out_cases) {
        out_cases[0] = c1; out_cases[1] = c2; out_cases[2] = c3; out_cases[3] = c4;
        out_cases[4] = c5; out_cases[5] = c6; out_cases[6] = c7;
    }
    return c1 && c2 && c3 && c4 && c5 && c6 && c7;
}

int fv_verify_hmac_sha256_rfc4231_vectors(int *ok_tc1, int *ok_tc2) {
    int cases[7] = {0};
    int all_ok = fv_verify_hmac_sha256_rfc4231_all(cases);
    if (ok_tc1) *ok_tc1 = cases[0];
    if (ok_tc2) *ok_tc2 = cases[1];
    return all_ok;
}

/* =========================================================================
 * CompactEval Helpers (Memory-Optimized Per-Session Storage)
 * ========================================================================= */
static void compact_eval_free(CompactEval *ce) {
    if (!ce) return;
    free(ce->nodes);
    free(ce->exact_frac);
    free(ce->exact_dec_text);
    free(ce->ast_tree);
    memset(ce, 0, sizeof(*ce));
}

static void compact_eval_from_result(CompactEval *ce, const CalcResult *res) {
    compact_eval_free(ce);
    memcpy(ce->expr, res->expr, sizeof(ce->expr));
    ce->angle_mode = res->angle_mode;
    ce->disp_fmt = res->disp_fmt;
    ce->disp_prec = res->disp_prec;
    ce->is_conversion = res->is_conversion;
    memcpy(ce->convert_summary, res->convert_summary, sizeof(ce->convert_summary));

    ce->node_count = res->node_count;
    ce->root_idx = res->root_idx;
    ce->has_ast = res->has_ast;
    if (res->node_count > 0 && res->node_count <= CALC_MAX_NODES) {
        ce->nodes = (AstNode *)FV_MALLOC((size_t)res->node_count * sizeof(AstNode));
        if (ce->nodes) {
            memcpy(ce->nodes, res->nodes, (size_t)res->node_count * sizeof(AstNode));
        } else {
            ce->node_count = 0;
            ce->has_ast = 0;
        }
    }

    ce->has_exact = res->has_exact;
    ce->used_measured_const = res->used_measured_const;
    ce->exact_rat = res->exact_rat;
    ce->exact_frac = xstrdup_local(res->exact_frac);
    ce->exact_dec_text = xstrdup_local(res->exact_dec.text);
    ce->exact_dec_terminating = res->exact_dec.terminating;
    ce->exact_dec_truncated = res->exact_dec.truncated;

    ce->ans_bound_has = res->ans_bound_has;
    ce->ans_bound_is_exact = res->ans_bound_is_exact;
    ce->ans_bound_rat = res->ans_bound_rat;
    ce->ans_bound_float = res->ans_bound_float;

    ce->has_float = res->has_float;
    ce->float_val = res->float_val;
    ce->ldbl_val = res->ldbl_val;
    memcpy(ce->float_str, res->float_str, sizeof(ce->float_str));
    memcpy(ce->float_disp_str, res->float_disp_str, sizeof(ce->float_disp_str));
    memcpy(ce->ldbl_str, res->ldbl_str, sizeof(ce->ldbl_str));

    memcpy(ce->diff_str, res->diff_str, sizeof(ce->diff_str));
    memcpy(ce->diff_note, res->diff_note, sizeof(ce->diff_note));
    ce->work_used = res->work_used;

    ce->status = res->status;
    memcpy(ce->block_reason, res->block_reason, sizeof(ce->block_reason));
    ce->error_pos = res->error_pos;
    ce->error_len = res->error_len;

    ce->ast_tree = xstrdup_local(res->ast_tree);
}

void session_fill_calc_result(const CalcSession *s, CalcResult *out) {
    memset(out, 0, sizeof(*out));
    if (!s) return;
    const CompactEval *ce = &s->saved_eval;

    memcpy(out->expr, ce->expr, sizeof(out->expr));
    out->angle_mode = ce->angle_mode;
    out->disp_fmt = ce->disp_fmt;
    out->disp_prec = ce->disp_prec;
    out->is_conversion = ce->is_conversion;
    memcpy(out->convert_summary, ce->convert_summary, sizeof(out->convert_summary));

    out->node_count = ce->node_count;
    out->root_idx = ce->root_idx;
    out->has_ast = ce->has_ast;
    if (ce->nodes && ce->node_count > 0 && ce->node_count <= CALC_MAX_NODES) {
        memcpy(out->nodes, ce->nodes, (size_t)ce->node_count * sizeof(AstNode));
    }

    out->has_exact = ce->has_exact;
    out->used_measured_const = ce->used_measured_const;
    out->exact_rat = ce->exact_rat;
    if (ce->exact_frac) snprintf(out->exact_frac, sizeof(out->exact_frac), "%s", ce->exact_frac);
    if (ce->exact_dec_text) snprintf(out->exact_dec.text, sizeof(out->exact_dec.text), "%s", ce->exact_dec_text);
    out->exact_dec.terminating = ce->exact_dec_terminating;
    out->exact_dec.truncated = ce->exact_dec_truncated;

    out->ans_bound_has = ce->ans_bound_has;
    out->ans_bound_is_exact = ce->ans_bound_is_exact;
    out->ans_bound_rat = ce->ans_bound_rat;
    out->ans_bound_float = ce->ans_bound_float;

    out->has_float = ce->has_float;
    out->float_val = ce->float_val;
    out->ldbl_val = ce->ldbl_val;
    memcpy(out->float_str, ce->float_str, sizeof(out->float_str));
    memcpy(out->float_disp_str, ce->float_disp_str, sizeof(out->float_disp_str));
    memcpy(out->ldbl_str, ce->ldbl_str, sizeof(out->ldbl_str));

    memcpy(out->diff_str, ce->diff_str, sizeof(out->diff_str));
    memcpy(out->diff_note, ce->diff_note, sizeof(out->diff_note));
    out->work_used = ce->work_used;

    out->status = ce->status;
    memcpy(out->block_reason, ce->block_reason, sizeof(out->block_reason));
    out->error_pos = ce->error_pos;
    out->error_len = ce->error_len;

    if (ce->ast_tree) snprintf(out->ast_tree, sizeof(out->ast_tree), "%s", ce->ast_tree);
}

void session_update_eval_display(CalcSession *s) {
    if (!s) return;
    s->saved_eval.disp_fmt = s->disp_fmt;
    s->saved_eval.disp_prec = s->disp_prec;
    if (s->saved_eval.has_float) {
        calc_format_display(s->saved_eval.float_val, s->disp_fmt, s->disp_prec,
                            s->saved_eval.float_disp_str, sizeof(s->saved_eval.float_disp_str));
    }
}

/* =========================================================================
 * Audit Log (Hash-Chained Per-Session Store + Hardened --audit-dir)
 * ========================================================================= */
static void sb_append_json_escaped(StrBuf *sb, const char *s) {
    sb_append(sb, "\"");
    for (const unsigned char *p = (const unsigned char *)s; *p; p++) {
        unsigned char c = *p;
        if (c == '"') sb_append(sb, "\\\"");
        else if (c == '\\') sb_append(sb, "\\\\");
        else if (c == '\b') sb_append(sb, "\\b");
        else if (c == '\f') sb_append(sb, "\\f");
        else if (c == '\n') sb_append(sb, "\\n");
        else if (c == '\r') sb_append(sb, "\\r");
        else if (c == '\t') sb_append(sb, "\\t");
        else if (c < 0x20U) sb_printf(sb, "\\u%04x", (unsigned int)c);
        else sb_append_n(sb, (const char *)p, 1U);
    }
    sb_append(sb, "\"");
}

static int build_entry_canonical_json(const AuditEntry *e, StrBuf *sb) {
    if (!e || !sb || sb->err) return 0;
    sb_printf(sb, "{\"seq\":%zu,\"timestamp_iso\":", e->seq);
    sb_append_json_escaped(sb, e->timestamp_iso);
    sb_append(sb, ",\"expr\":");
    sb_append_json_escaped(sb, e->expr);
    sb_append(sb, ",\"exact_result\":");
    sb_append_json_escaped(sb, e->exact_result ? e->exact_result : "");
    sb_append(sb, ",\"float_result\":");
    sb_append_json_escaped(sb, e->float_result);
    sb_append(sb, ",\"status\":");
    sb_append_json_escaped(sb, e->status);
    sb_append(sb, ",\"prev_hash\":");
    sb_append_json_escaped(sb, e->prev_hash);
    sb_append(sb, "}");
    return (!sb->err && sb->data != NULL);
}

static int compute_entry_hash_ex(const AuditEntry *e, char out_hex[65],
                                 int *out_oom, int *out_crypto_err) {
    if (out_oom) *out_oom = 0;
    if (out_crypto_err) *out_crypto_err = 0;
    if (!e || !out_hex) {
        if (out_crypto_err) *out_crypto_err = 1;
        return 0;
    }
    out_hex[0] = '\0';
    StrBuf sb;
    sb_init(&sb);
    int json_ok = build_entry_canonical_json(e, &sb);
    if (!json_ok) {
        if (out_oom) *out_oom = 1;
        sb_free(&sb);
        out_hex[0] = '\0';
        return 0;
    }
    int hash_ok = fv_sha256_hex((const uint8_t *)sb.data, sb.len, out_hex);
    sb_free(&sb);
    if (!hash_ok) {
        if (out_crypto_err) *out_crypto_err = 1;
        out_hex[0] = '\0';
        return 0;
    }
    return 1;
}

static int compute_entry_hash(const AuditEntry *e, char out_hex[65]) {
    return compute_entry_hash_ex(e, out_hex, NULL, NULL);
}

static int compute_entry_hmac_ex(const AuditLog *log, const AuditEntry *e, char out_hex[65],
                                 int *out_oom, int *out_crypto_err) {
    if (out_oom) *out_oom = 0;
    if (out_crypto_err) *out_crypto_err = 0;
    if (!log || !e || !out_hex) {
        if (out_crypto_err) *out_crypto_err = 1;
        return 0;
    }
    out_hex[0] = '\0';
    if (!log->hmac_key || log->hmac_key_len == 0U) {
        if (out_crypto_err) *out_crypto_err = 1;
        return 0;
    }
    StrBuf sb;
    sb_init(&sb);
    int json_ok = build_entry_canonical_json(e, &sb);
    if (json_ok) {
        sb_append(&sb, "|");
        sb_append(&sb, e->hash);
        sb_append(&sb, "|");
        sb_append(&sb, log->session_hash[0] ? log->session_hash : GENESIS_HASH);
        json_ok = (!sb.err && sb.data != NULL);
    }
    if (!json_ok) {
        if (out_oom) *out_oom = 1;
        sb_free(&sb);
        out_hex[0] = '\0';
        return 0;
    }
    int mac_ok = fv_hmac_sha256_hex(log->hmac_key, log->hmac_key_len,
                                    (const uint8_t *)sb.data, sb.len, out_hex);
    sb_free(&sb);
    if (!mac_ok) {
        if (out_crypto_err) *out_crypto_err = 1;
        out_hex[0] = '\0';
        return 0;
    }
    return 1;
}

static int compute_entry_hmac(const AuditLog *log, const AuditEntry *e, char out_hex[65]) {
    return compute_entry_hmac_ex(log, e, out_hex, NULL, NULL);
}

static void current_utc_iso(char buf[32]) {
    time_t now = time(NULL);
    struct tm tm_utc;
    struct tm *res = gmtime(&now);
    if (res) {
        tm_utc = *res;
        strftime(buf, 32, "%Y-%m-%dT%H:%M:%SZ", &tm_utc);
    } else {
        snprintf(buf, 32, "1970-01-01T00:00:00Z");
    }
}

static void sb_append_tsv_escaped(StrBuf *sb, const char *s) {
    if (!s) return;
    for (const char *p = s; *p; p++) {
        if (*p == '\\') sb_append(sb, "\\\\");
        else if (*p == '\t') sb_append(sb, "\\t");
        else if (*p == '\n') sb_append(sb, "\\n");
        else if (*p == '\r') sb_append(sb, "\\r");
        else sb_append_n(sb, p, 1U);
    }
}

static int tsv_unescape_dup(const char *src, size_t len, char **out_ptr, size_t max_out_len) {
    StrBuf sb;
    sb_init(&sb);
    for (size_t i = 0; i < len; i++) {
        unsigned char c = (unsigned char)src[i];
        if (c < 0x20U || c == 0x7FU) {
            sb_free(&sb);
            return 0;
        }
        if (c == '\\') {
            if (i + 1U >= len) {
                sb_free(&sb);
                return 0;
            }
            char esc = src[i + 1U];
            char dec = '\0';
            if (esc == '\\') dec = '\\';
            else if (esc == 't') dec = '\t';
            else if (esc == 'n') dec = '\n';
            else if (esc == 'r') dec = '\r';
            else {
                sb_free(&sb);
                return 0;
            }
            sb_append_n(&sb, &dec, 1U);
            i++;
        } else {
            sb_append_n(&sb, src + i, 1U);
        }
        if (sb.err || sb.len > max_out_len) {
            sb_free(&sb);
            return 0;
        }
    }
    if (!sb.data) {
        sb_free(&sb);
        *out_ptr = xstrdup_local("");
        return *out_ptr != NULL;
    }
    *out_ptr = sb.data;
    return 1;
}

/* Writes all bytes to fd; tracks whether at least one byte was written (for AUDIT_PARTIAL_WRITE). */
static int write_all_fd(int fd, const char *buf, size_t len, int *out_partial) {
    if (out_partial) *out_partial = 0;
    size_t off = 0U;
    while (off < len) {
        ssize_t n = FV_WRITE(fd, buf + off, len - off);
        if (n < 0) {
            if (errno == EINTR) continue;
            if (out_partial && off > 0U) *out_partial = 1;
            return -1;
        }
        if (n == 0) {
            errno = EIO;
            if (out_partial && off > 0U) *out_partial = 1;
            return -1;
        }
        off += (size_t)n;
        if (out_partial && off > 0U && off < len) *out_partial = 1;
    }
    if (out_partial) *out_partial = 0;
    return 0;
}

static int fsync_all_file(int fd) {
    while (FV_FSYNC_FILE(fd) != 0) {
        if (errno == EINTR) continue;
        return -1;
    }
    return 0;
}

static int fsync_all_dir(int fd) {
    while (FV_FSYNC_DIR(fd) != 0) {
        if (errno == EINTR) continue;
        return -1;
    }
    return 0;
}

const char *audit_persist_state_name(AuditPersistState st) {
    switch (st) {
        case AUDIT_MEMORY_ONLY:   return "AUDIT_MEMORY_ONLY";
        case AUDIT_PENDING:       return "AUDIT_PENDING";
        case AUDIT_DURABLE:       return "AUDIT_DURABLE";
        case AUDIT_WRITE_FAILED:  return "AUDIT_WRITE_FAILED";
        case AUDIT_PARTIAL_WRITE: return "AUDIT_PARTIAL_WRITE";
        case AUDIT_FSYNC_FAILED:  return "AUDIT_FSYNC_FAILED";
        case AUDIT_BLOCKED:       return "AUDIT_BLOCKED";
        default:                  return "AUDIT_BLOCKED";
    }
}

const char *audit_verify_state_name(AuditVerifyState st) {
    switch (st) {
        case VERIFY_NOT_EXECUTED:   return "VERIFY_NOT_EXECUTED";
        case VERIFY_VALID:          return "VERIFY_VALID";
        case VERIFY_INVALID:        return "VERIFY_INVALID";
        case VERIFY_RESOURCE_ERROR: return "VERIFY_RESOURCE_ERROR";
        case VERIFY_CRYPTO_ERROR:   return "VERIFY_CRYPTO_ERROR";
        case VERIFY_KEY_MISSING:    return "VERIFY_KEY_MISSING";
        default:                    return "VERIFY_NOT_EXECUTED";
    }
}

static void audit_reset_verify_state(AuditLog *log) {
    if (!log) return;
    free(log->broken_seqs);
    log->broken_seqs = NULL;
    log->broken_count = 0U;
    log->has_verified = 0;
    log->verify_ok = 0;
    log->verify_state = VERIFY_NOT_EXECUTED;
    log->verify_failed = 0;
    log->verify_crypto_failed = 0;
    log->verify_resource_failed = 0;
    log->verify_missing_key = 0;
    log->verify_hash_mismatch = 0;
    log->verify_hmac_mismatch = 0;
    log->verify_sequence_mismatch = 0;
    log->verify_chain_mismatch = 0;
    snprintf(log->status_codes, sizeof(log->status_codes), "VERIFY_NOT_EXECUTED");
    log->verify_banner[0] = '\0';
}

void audit_init(AuditLog *log) {
    memset(log, 0, sizeof(*log));
    log->audit_dir_fd = -1;
    log->persist_state = AUDIT_MEMORY_ONLY;
    log->verify_state = VERIFY_NOT_EXECUTED;
    snprintf(log->status_codes, sizeof(log->status_codes), "VERIFY_NOT_EXECUTED");
    snprintf(log->chain_anchor_hash, sizeof(log->chain_anchor_hash), "%s", GENESIS_HASH);
    snprintf(log->session_hash, sizeof(log->session_hash), "%s", GENESIS_HASH);
    log->chain_start_seq = 1U;
}

void audit_set_hmac_key(AuditLog *log, const uint8_t *key, size_t key_len, const char *session_hash) {
    if (!log) return;
    if (key && key_len > 0U) {
        log->hmac_key = key;
        log->hmac_key_len = key_len;
    } else {
        log->hmac_key = NULL;
        log->hmac_key_len = 0U;
    }
    if (session_hash && is_lower_hex_str(session_hash, 64U)) {
        snprintf(log->session_hash, sizeof(log->session_hash), "%s", session_hash);
    } else {
        snprintf(log->session_hash, sizeof(log->session_hash), "%s", GENESIS_HASH);
    }
}

void audit_free(AuditLog *log) {
    for (size_t i = 0; i < log->count; i++) {
        free(log->entries[i].exact_result);
    }
    free(log->entries);
    free(log->tamper_orig_exact);
    free(log->broken_seqs);
    memset(log, 0, sizeof(*log));
    log->audit_dir_fd = -1;
}

static int audit_ensure_slot(AuditLog *log) {
    if (log->count < AUDIT_MAX_ENTRIES && log->count >= log->cap) {
        size_t new_cap = log->cap == 0 ? 16U : log->cap * 2U;
        if (new_cap > AUDIT_MAX_ENTRIES) new_cap = AUDIT_MAX_ENTRIES;
        AuditEntry *p = (AuditEntry *)FV_REALLOC(log->entries, new_cap * sizeof(AuditEntry));
        if (!p) return 0;
        log->entries = p;
        log->cap = new_cap;
    }
    return 1;
}

static int audit_append_entry_struct(AuditLog *log, const AuditEntry *src) {
    if (log->count >= AUDIT_MAX_ENTRIES) {
        snprintf(log->chain_anchor_hash, sizeof(log->chain_anchor_hash), "%s", log->entries[0].hash);
        log->chain_start_seq = log->entries[0].seq + 1U;
        free(log->entries[0].exact_result);
        memmove(&log->entries[0], &log->entries[1], (log->count - 1U) * sizeof(AuditEntry));
        log->count--;
    } else if (!audit_ensure_slot(log)) {
        return 0;
    }
    log->entries[log->count] = *src;
    log->count++;
    return 1;
}

int audit_load_verified_file(int dir_fd, const char *filename,
                             const uint8_t *hmac_key, size_t hmac_key_len,
                             AuditLog *out_log, char *err_buf, size_t err_cap) {
    if (dir_fd < 0 || !is_valid_audit_filename(filename) || !out_log) {
        if (err_buf) snprintf(err_buf, err_cap, "invalid audit file argument");
        return 0;
    }

    int fd = openat(dir_fd, filename, O_RDONLY | O_NOFOLLOW | O_CLOEXEC);
    if (fd < 0) {
        if (err_buf) snprintf(err_buf, err_cap, "openat(%s): %s", filename, strerror(errno));
        return 0;
    }

    struct stat st;
    if (fstat(fd, &st) != 0) {
        if (err_buf) snprintf(err_buf, err_cap, "fstat(%s): %s", filename, strerror(errno));
        close(fd);
        return 0;
    }
    if (!S_ISREG(st.st_mode) || st.st_nlink != 1 || st.st_uid != geteuid() || (st.st_mode & 077) != 0) {
        if (err_buf) snprintf(err_buf, err_cap, "insecure audit file type/links/owner/permissions: %s", filename);
        close(fd);
        return 0;
    }
    if (st.st_size <= 0 || (uint64_t)st.st_size > (uint64_t)AUDIT_FILE_MAX_BYTES) {
        if (err_buf) snprintf(err_buf, err_cap, "audit file empty or oversized (%lld bytes): %s",
                              (long long)st.st_size, filename);
        close(fd);
        return 0;
    }

    size_t fsize = (size_t)st.st_size;
    char *buf = (char *)FV_MALLOC(fsize + 1U);
    if (!buf) {
        if (err_buf) snprintf(err_buf, err_cap, "out of memory reading %s", filename);
        close(fd);
        return 0;
    }

    size_t got = 0;
    while (got < fsize) {
        ssize_t n = read(fd, buf + got, fsize - got);
        if (n < 0) {
            if (errno == EINTR) continue;
            if (err_buf) snprintf(err_buf, err_cap, "read(%s): %s", filename, strerror(errno));
            free(buf);
            close(fd);
            return 0;
        }
        if (n == 0) break;
        got += (size_t)n;
    }
    close(fd);

    if (got != fsize) {
        if (err_buf) snprintf(err_buf, err_cap, "truncated read on %s", filename);
        free(buf);
        return 0;
    }
    buf[got] = '\0';

    /* Reject embedded NULs or missing trailing newline (EOF truncation guard) */
    if (memchr(buf, '\0', got) != NULL || buf[got - 1U] != '\n') {
        if (err_buf) snprintf(err_buf, err_cap, "audit file EOF truncated or NUL byte present: %s", filename);
        free(buf);
        return 0;
    }

    char file_sid_hash[65];
    memcpy(file_sid_hash, filename, 64U);
    file_sid_hash[64] = '\0';

    AuditLog tmp;
    audit_init(&tmp);
    tmp.audit_dir_fd = dir_fd;
    tmp.persist_to_file = 1;
    snprintf(tmp.file_name, sizeof(tmp.file_name), "%s", filename);
    audit_set_hmac_key(&tmp, hmac_key, hmac_key_len, file_sid_hash);

    int keyed_mode = (hmac_key != NULL && hmac_key_len > 0U);
    size_t expected_seq = 1U;
    char expected_prev[65];
    snprintf(expected_prev, sizeof(expected_prev), "%s", GENESIS_HASH);

    size_t pos = 0;
    while (pos < got) {
        const char *nl = (const char *)memchr(buf + pos, '\n', got - pos);
        if (!nl) {
            if (err_buf) snprintf(err_buf, err_cap, "missing newline in %s", filename);
            audit_free(&tmp);
            free(buf);
            return 0;
        }
        size_t line_len = (size_t)(nl - (buf + pos));
        if (line_len == 0U || line_len > 32768U) {
            if (err_buf) snprintf(err_buf, err_cap, "invalid audit line length (%zu) in %s", line_len, filename);
            audit_free(&tmp);
            free(buf);
            return 0;
        }

        const char *line = buf + pos;
        const char *fields[9];
        size_t flens[9];
        size_t fidx = 0;
        size_t fstart = 0;
        for (size_t k = 0; k < line_len; k++) {
            if (line[k] == '\t') {
                if (fidx >= 8U) {
                    fidx = 99U; /* > 9 fields */
                    break;
                }
                fields[fidx] = line + fstart;
                flens[fidx] = k - fstart;
                fidx++;
                fstart = k + 1U;
            }
        }
        if (fidx == 7U || fidx == 8U) {
            fields[fidx] = line + fstart;
            flens[fidx] = line_len - fstart;
            fidx++;
        }
        if (fidx != 8U && fidx != 9U) {
            if (err_buf) snprintf(err_buf, err_cap, "malformed TSV column count in %s (seq %zu)", filename, expected_seq);
            audit_free(&tmp);
            free(buf);
            return 0;
        }

        if (keyed_mode && fidx != 9U) {
            if (err_buf) snprintf(err_buf, err_cap, "TAMPER_DETECTED: unkeyed log entry rejected under --audit-key (%s seq %zu)",
                                  filename, expected_seq);
            audit_free(&tmp);
            free(buf);
            return 0;
        }
        if (!keyed_mode && fidx == 9U) {
            if (err_buf) snprintf(err_buf, err_cap, "KEY_MISSING: HMAC-signed log requires --audit-key (%s seq %zu)",
                                  filename, expected_seq);
            audit_free(&tmp);
            free(buf);
            return 0;
        }

        /* Field 0: seq */
        if (flens[0] == 0U || flens[0] > 20U) {
            if (err_buf) snprintf(err_buf, err_cap, "invalid seq field in %s", filename);
            audit_free(&tmp);
            free(buf);
            return 0;
        }
        char seq_buf[24];
        memcpy(seq_buf, fields[0], flens[0]);
        seq_buf[flens[0]] = '\0';
        for (size_t k = 0; k < flens[0]; k++) {
            if (seq_buf[k] < '0' || seq_buf[k] > '9') {
                if (err_buf) snprintf(err_buf, err_cap, "non-digit seq in %s", filename);
                audit_free(&tmp);
                free(buf);
                return 0;
            }
        }
        errno = 0;
        unsigned long long parsed_seq = strtoull(seq_buf, NULL, 10);
        if (errno != 0 || parsed_seq != (unsigned long long)expected_seq) {
            if (err_buf) snprintf(err_buf, err_cap, "non-contiguous seq in %s (got %llu, expected %zu)",
                                  filename, parsed_seq, expected_seq);
            audit_free(&tmp);
            free(buf);
            return 0;
        }

        AuditEntry e;
        memset(&e, 0, sizeof(e));
        e.seq = (size_t)parsed_seq;

        char *ts_s = NULL, *ex_s = NULL, *exr_s = NULL, *fl_s = NULL, *st_s = NULL, *ph_s = NULL, *hh_s = NULL, *hm_s = NULL;
        int unesc_ok = tsv_unescape_dup(fields[1], flens[1], &ts_s, sizeof(e.timestamp_iso) - 1U) &&
                       tsv_unescape_dup(fields[2], flens[2], &ex_s, sizeof(e.expr) - 1U) &&
                       tsv_unescape_dup(fields[3], flens[3], &exr_s, 16384U) &&
                       tsv_unescape_dup(fields[4], flens[4], &fl_s, sizeof(e.float_result) - 1U) &&
                       tsv_unescape_dup(fields[5], flens[5], &st_s, sizeof(e.status) - 1U) &&
                       tsv_unescape_dup(fields[6], flens[6], &ph_s, 64U) &&
                       tsv_unescape_dup(fields[7], flens[7], &hh_s, 64U);
        if (unesc_ok && fidx == 9U) {
            unesc_ok = tsv_unescape_dup(fields[8], flens[8], &hm_s, 64U);
        }
        if (!unesc_ok) {
            free(ts_s); free(ex_s); free(exr_s); free(fl_s); free(st_s); free(ph_s); free(hh_s); free(hm_s);
            if (err_buf) snprintf(err_buf, err_cap, "invalid TSV escape or field length in %s", filename);
            audit_free(&tmp);
            free(buf);
            return 0;
        }

        snprintf(e.timestamp_iso, sizeof(e.timestamp_iso), "%s", ts_s);
        snprintf(e.expr, sizeof(e.expr), "%s", ex_s);
        e.exact_result = exr_s;
        snprintf(e.float_result, sizeof(e.float_result), "%s", fl_s);
        snprintf(e.status, sizeof(e.status), "%s", st_s);
        snprintf(e.prev_hash, sizeof(e.prev_hash), "%s", ph_s);
        snprintf(e.hash, sizeof(e.hash), "%s", hh_s);
        if (fidx == 9U && hm_s) {
            e.has_hmac = 1;
            snprintf(e.hmac, sizeof(e.hmac), "%s", hm_s);
        }
        free(ts_s); free(ex_s); free(fl_s); free(st_s); free(ph_s); free(hh_s); free(hm_s);

        if (!is_lower_hex_str(e.prev_hash, 64U) || !is_lower_hex_str(e.hash, 64U) ||
            strcmp(e.prev_hash, expected_prev) != 0) {
            free(e.exact_result);
            if (err_buf) snprintf(err_buf, err_cap, "prev_hash mismatch in %s at seq %zu", filename, e.seq);
            audit_free(&tmp);
            free(buf);
            return 0;
        }

        char recomp[65];
        if (!compute_entry_hash(&e, recomp)) {
            free(e.exact_result);
            if (err_buf) snprintf(err_buf, err_cap, "CRYPTO_ERROR: SHA-256 recomputation failed in %s at seq %zu", filename, e.seq);
            audit_free(&tmp);
            free(buf);
            return 0;
        }
        if (!ct_hex_equal(e.hash, recomp)) {
            free(e.exact_result);
            if (err_buf) snprintf(err_buf, err_cap, "SHA-256 chain corruption in %s at seq %zu", filename, e.seq);
            audit_free(&tmp);
            free(buf);
            return 0;
        }

        if (keyed_mode) {
            if (!e.has_hmac || !is_lower_hex_str(e.hmac, 64U)) {
                free(e.exact_result);
                if (err_buf) snprintf(err_buf, err_cap, "invalid HMAC format in %s at seq %zu", filename, e.seq);
                audit_free(&tmp);
                free(buf);
                return 0;
            }
            char recomp_hmac[65];
            if (!compute_entry_hmac(&tmp, &e, recomp_hmac)) {
                free(e.exact_result);
                if (err_buf) snprintf(err_buf, err_cap, "CRYPTO_ERROR: HMAC-SHA256 recomputation failed in %s at seq %zu", filename, e.seq);
                audit_free(&tmp);
                free(buf);
                return 0;
            }
            if (!ct_hex_equal(e.hmac, recomp_hmac)) {
                free(e.exact_result);
                if (err_buf) snprintf(err_buf, err_cap, "TAMPER_DETECTED: HMAC-SHA256 mismatch in %s at seq %zu", filename, e.seq);
                audit_free(&tmp);
                free(buf);
                return 0;
            }
        }

        if (!audit_append_entry_struct(&tmp, &e)) {
            free(e.exact_result);
            if (err_buf) snprintf(err_buf, err_cap, "OOM loading %s", filename);
            audit_free(&tmp);
            free(buf);
            return 0;
        }
        tmp.total_seq = e.seq;
        snprintf(expected_prev, sizeof(expected_prev), "%s", e.hash);
        expected_seq++;
        pos = (size_t)(nl - buf) + 1U;
    }

    free(buf);
    tmp.persist_state = AUDIT_DURABLE;
    tmp.dir_fsync_ok = 1;
    audit_verify(&tmp);
    if (!tmp.verify_ok || tmp.verify_state != VERIFY_VALID) {
        if (err_buf) snprintf(err_buf, err_cap, "audit verification failed (%s) for %s",
                              audit_verify_state_name(tmp.verify_state), filename);
        audit_free(&tmp);
        return 0;
    }

    audit_free(out_log);
    *out_log = tmp;
    return 1;
}

static int audit_append_to_file(AuditLog *log, const AuditEntry *e) {
    if (log->file_write_blocked || log->tamper_active) {
        log->persist_state = AUDIT_BLOCKED;
        return 0;
    }
    if (!log->persist_to_file) {
        log->persist_state = AUDIT_MEMORY_ONLY;
        return 1;
    }
    if (log->audit_dir_fd < 0 || !is_valid_audit_filename(log->file_name)) {
        log->file_write_blocked = 1;
        log->persist_to_file = 0;
        log->persist_state = AUDIT_BLOCKED;
        snprintf(log->file_error_msg, sizeof(log->file_error_msg), "invalid audit dir descriptor");
        return 0;
    }

    log->persist_state = AUDIT_PENDING;

    StrBuf line;
    sb_init(&line);
    sb_printf(&line, "%zu\t", e->seq);
    sb_append_tsv_escaped(&line, e->timestamp_iso);
    sb_append(&line, "\t");
    sb_append_tsv_escaped(&line, e->expr);
    sb_append(&line, "\t");
    sb_append_tsv_escaped(&line, e->exact_result ? e->exact_result : "");
    sb_append(&line, "\t");
    sb_append_tsv_escaped(&line, e->float_result);
    sb_append(&line, "\t");
    sb_append_tsv_escaped(&line, e->status);
    sb_append(&line, "\t");
    sb_append_tsv_escaped(&line, e->prev_hash);
    sb_append(&line, "\t");
    sb_append_tsv_escaped(&line, e->hash);
    if (log->hmac_key && log->hmac_key_len > 0U && e->has_hmac) {
        sb_append(&line, "\t");
        sb_append_tsv_escaped(&line, e->hmac);
    }
    sb_append(&line, "\n");
    if (line.err || !line.data) {
        sb_free(&line);
        log->file_write_blocked = 1;
        log->persist_to_file = 0;
        log->persist_state = AUDIT_WRITE_FAILED;
        snprintf(log->file_error_msg, sizeof(log->file_error_msg), "out of memory formatting audit line");
        return 0;
    }

    int created_new_file = 0;
    int fd = openat(log->audit_dir_fd, log->file_name,
                    O_WRONLY | O_CREAT | O_EXCL | O_APPEND | O_NOFOLLOW | O_CLOEXEC, 0600);
    if (fd >= 0) {
        created_new_file = 1;
    } else if (errno == EEXIST) {
        fd = openat(log->audit_dir_fd, log->file_name,
                    O_WRONLY | O_APPEND | O_NOFOLLOW | O_CLOEXEC, 0600);
    }
    if (fd < 0) {
        sb_free(&line);
        log->file_write_blocked = 1;
        log->persist_to_file = 0;
        log->persist_state = AUDIT_WRITE_FAILED;
        snprintf(log->file_error_msg, sizeof(log->file_error_msg), "openat: %s", strerror(errno));
        return 0;
    }

    struct stat st;
    if (fstat(fd, &st) != 0) {
        snprintf(log->file_error_msg, sizeof(log->file_error_msg), "fstat: %s", strerror(errno));
        (void)FV_CLOSE(fd);
        sb_free(&line);
        log->file_write_blocked = 1;
        log->persist_to_file = 0;
        log->persist_state = AUDIT_BLOCKED;
        return 0;
    }
    if (!S_ISREG(st.st_mode) || st.st_uid != geteuid() || (st.st_mode & 077) != 0) {
        snprintf(log->file_error_msg, sizeof(log->file_error_msg), "insecure audit file mode/owner");
        (void)FV_CLOSE(fd);
        sb_free(&line);
        log->file_write_blocked = 1;
        log->persist_to_file = 0;
        log->persist_state = AUDIT_BLOCKED;
        return 0;
    }
    if ((uint64_t)st.st_size + (uint64_t)line.len > (uint64_t)AUDIT_FILE_MAX_BYTES) {
        snprintf(log->file_error_msg, sizeof(log->file_error_msg), "audit file size cap (%u bytes) reached",
                 AUDIT_FILE_MAX_BYTES);
        (void)FV_CLOSE(fd);
        sb_free(&line);
        log->file_write_blocked = 1;
        log->persist_to_file = 0;
        log->persist_state = AUDIT_BLOCKED;
        return 0;
    }
    /* Refuse overwriting or appending seq=1 into an already non-empty file unless verified continuation */
    if (e->seq == 1U && st.st_size > 0) {
        snprintf(log->file_error_msg, sizeof(log->file_error_msg), "refused append seq=1 to non-empty log");
        (void)FV_CLOSE(fd);
        sb_free(&line);
        log->file_write_blocked = 1;
        log->persist_to_file = 0;
        log->persist_state = AUDIT_BLOCKED;
        return 0;
    }

    int partial = 0;
    AuditPersistState fail_state = AUDIT_DURABLE;
    if (write_all_fd(fd, line.data, line.len, &partial) != 0) {
        int werr = errno;
        fail_state = partial ? AUDIT_PARTIAL_WRITE : AUDIT_WRITE_FAILED;
        snprintf(log->file_error_msg, sizeof(log->file_error_msg), "%s: %s",
                 partial ? "partial write" : "write", strerror(werr));
        (void)FV_CLOSE(fd);
        if (created_new_file && !partial) {
            (void)unlinkat(log->audit_dir_fd, log->file_name, 0);
        }
    } else if (fsync_all_file(fd) != 0) {
        int ferr = errno;
        fail_state = AUDIT_FSYNC_FAILED;
        snprintf(log->file_error_msg, sizeof(log->file_error_msg), "fsync(file): %s", strerror(ferr));
        (void)FV_CLOSE(fd);
    } else if (FV_CLOSE(fd) != 0) {
        int cerr = errno;
        fail_state = AUDIT_WRITE_FAILED;
        snprintf(log->file_error_msg, sizeof(log->file_error_msg), "close: %s", strerror(cerr));
    } else if (created_new_file && fsync_all_dir(log->audit_dir_fd) != 0) {
        int derr = errno;
        fail_state = AUDIT_FSYNC_FAILED;
        log->dir_fsync_ok = 0;
        snprintf(log->file_error_msg, sizeof(log->file_error_msg), "fsync(audit-dir): %s", strerror(derr));
    }

    sb_free(&line);
    if (fail_state != AUDIT_DURABLE) {
        log->persist_state = fail_state;
        log->file_write_blocked = 1;
        log->persist_to_file = 0;
        return 0;
    }
    if (created_new_file) log->dir_fsync_ok = 1;
    log->persist_state = AUDIT_DURABLE;
    return 1;
}

int audit_append(AuditLog *log, const CalcResult *res) {
    if (!log || !res) return 0;
    if (log->tamper_active) audit_restore(log);
    if (log->file_write_blocked || log->crypto_error) {
        log->persist_state = AUDIT_BLOCKED;
        return 0;
    }

    AuditEntry e;
    memset(&e, 0, sizeof(e));
    e.seq = log->total_seq + 1U;
    current_utc_iso(e.timestamp_iso);
    if (res->is_conversion && res->convert_summary[0]) {
        snprintf(e.expr, sizeof(e.expr), "[CONVERT] %.250s", res->convert_summary);
    } else {
        snprintf(e.expr, sizeof(e.expr), "%.263s", res->expr);
    }

    if (res->has_exact) {
        StrBuf eb;
        sb_init(&eb);
        sb_printf(&eb, "%s (%s)", res->exact_frac, res->exact_dec.text);
        if (eb.err || !eb.data) {
            sb_free(&eb);
            log->persist_state = AUDIT_BLOCKED;
            return 0;
        }
        e.exact_result = eb.data;
    } else if (res->status == CALC_FLOAT_ONLY) {
        e.exact_result = xstrdup_local("FLOAT_ONLY (N/A)");
        if (!e.exact_result) {
            log->persist_state = AUDIT_BLOCKED;
            return 0;
        }
    } else {
        e.exact_result = xstrdup_local("BLOCKED");
        if (!e.exact_result) {
            log->persist_state = AUDIT_BLOCKED;
            return 0;
        }
    }

    snprintf(e.float_result, sizeof(e.float_result), "%s",
             res->has_float ? res->float_str : "N/A");
    snprintf(e.status, sizeof(e.status), "%s", calc_status_name(res->status));

    if (log->count == 0U) {
        snprintf(e.prev_hash, sizeof(e.prev_hash), "%s", log->chain_anchor_hash);
    } else {
        snprintf(e.prev_hash, sizeof(e.prev_hash), "%s", log->entries[log->count - 1U].hash);
    }

    int h_oom = 0, h_crypto = 0;
    if (!compute_entry_hash_ex(&e, e.hash, &h_oom, &h_crypto)) {
        free(e.exact_result);
        if (h_oom && !h_crypto) {
            log->persist_state = AUDIT_BLOCKED;
            return 0;
        }
        log->crypto_error = 1;
        log->file_write_blocked = 1;
        log->persist_to_file = 0;
        log->persist_state = AUDIT_BLOCKED;
        snprintf(log->file_error_msg, sizeof(log->file_error_msg), "CRYPTO_ERROR: SHA-256 entry hash failed");
        return 0;
    }
    if (log->hmac_key && log->hmac_key_len > 0U) {
        e.has_hmac = 1;
        int hm_oom = 0, hm_crypto = 0;
        if (!compute_entry_hmac_ex(log, &e, e.hmac, &hm_oom, &hm_crypto)) {
            free(e.exact_result);
            if (hm_oom && !hm_crypto) {
                log->persist_state = AUDIT_BLOCKED;
                return 0;
            }
            log->crypto_error = 1;
            log->file_write_blocked = 1;
            log->persist_to_file = 0;
            log->persist_state = AUDIT_BLOCKED;
            snprintf(log->file_error_msg, sizeof(log->file_error_msg), "CRYPTO_ERROR: HMAC-SHA256 signing failed");
            return 0;
        }
    }

    /* Pre-reserve in-memory array slot before disk write so post-fsync commit cannot OOM */
    if (!audit_ensure_slot(log)) {
        free(e.exact_result);
        log->persist_state = AUDIT_BLOCKED;
        return 0;
    }

    /* Transactional order: persist and fsync BEFORE mutating log->entries / log->total_seq */
    if (log->persist_to_file) {
        if (!audit_append_to_file(log, &e)) {
            free(e.exact_result);
            return 0;
        }
    } else {
        log->persist_state = AUDIT_MEMORY_ONLY;
    }

    if (!audit_append_entry_struct(log, &e)) {
        free(e.exact_result);
        log->persist_state = AUDIT_BLOCKED;
        return 0;
    }
    log->total_seq++;
    audit_reset_verify_state(log);
    return 1;
}

static void append_status_token(char *buf, size_t cap, const char *tok) {
    if (!buf || cap == 0U || !tok || !tok[0]) return;
    size_t cur = strlen(buf);
    size_t tlen = strlen(tok);
    if (cur > 0U) {
        if (cur + 3U + tlen >= cap) return;
        memcpy(buf + cur, " | ", 3U);
        memcpy(buf + cur + 3U, tok, tlen + 1U);
    } else {
        if (tlen >= cap) tlen = cap - 1U;
        memcpy(buf, tok, tlen);
        buf[tlen] = '\0';
    }
}

int audit_verify(AuditLog *log) {
    if (!log) return 0;

    /* Reset verification outputs up-front (fail-closed until final confirmation) */
    audit_reset_verify_state(log);

    /* Independent verification booleans (never depend on broken_seqs/broken_count!) */
    int verification_failed = 0;
    int crypto_failed = log->crypto_error ? 1 : 0;
    int resource_failed = 0;
    int missing_key = 0;
    int hash_mismatch = 0;
    int hmac_mismatch = 0;
    int sequence_mismatch = 0;
    int chain_mismatch = 0;

    size_t broken_cap = (log->count > 0U) ? log->count : 1U;
    log->broken_seqs = (size_t *)FV_CALLOC(broken_cap, sizeof(size_t));
    if (!log->broken_seqs) {
        /* Diagnostic location buffer unavailable: keep verifying every entry! */
        resource_failed = 1;
    }

    StrBuf details;
    sb_init(&details);
    if (details.err) {
        resource_failed = 1;
    }

    int keyed = (log->hmac_key != NULL && log->hmac_key_len > 0U);
    size_t expected_seq = (log->chain_start_seq > 0U) ? log->chain_start_seq : 1U;
    const char *expected_prev = log->chain_anchor_hash[0] ? log->chain_anchor_hash : GENESIS_HASH;

    for (size_t i = 0; i < log->count; i++) {
        const AuditEntry *e = &log->entries[i];
        int entry_failed = 0;

        int seq_ok = (e->seq == expected_seq);
        if (!seq_ok) {
            sequence_mismatch = 1;
            verification_failed = 1;
            entry_failed = 1;
        }

        int link_ok = (strcmp(e->prev_hash, expected_prev) == 0);
        if (!link_ok) {
            chain_mismatch = 1;
            verification_failed = 1;
            entry_failed = 1;
        }

        char recomp[65];
        int h_oom = 0, h_crypto = 0;
        int hash_comp_ok = compute_entry_hash_ex(e, recomp, &h_oom, &h_crypto);
        int hash_ok = 0;
        if (!hash_comp_ok) {
            if (h_oom) resource_failed = 1;
            else crypto_failed = 1;
            verification_failed = 1;
            entry_failed = 1;
        } else {
            hash_ok = ct_hex_equal(e->hash, recomp);
            if (!hash_ok) {
                hash_mismatch = 1;
                verification_failed = 1;
                entry_failed = 1;
            }
        }

        int hmac_ok = 1;
        int hmac_comp_ok = 1;
        int hmac_oom = 0, hmac_crypto = 0;
        int entry_missing_key = 0;
        if (keyed) {
            if (!e->has_hmac) {
                hmac_ok = 0;
                hmac_mismatch = 1;
                verification_failed = 1;
                entry_failed = 1;
            } else {
                char recomp_hmac[65];
                hmac_comp_ok = compute_entry_hmac_ex(log, e, recomp_hmac, &hmac_oom, &hmac_crypto);
                if (!hmac_comp_ok) {
                    hmac_ok = 0;
                    if (hmac_oom) resource_failed = 1;
                    else crypto_failed = 1;
                    verification_failed = 1;
                    entry_failed = 1;
                } else {
                    hmac_ok = ct_hex_equal(e->hmac, recomp_hmac);
                    if (!hmac_ok) {
                        hmac_mismatch = 1;
                        verification_failed = 1;
                        entry_failed = 1;
                    }
                }
            }
        } else if (e->has_hmac) {
            hmac_ok = 0;
            entry_missing_key = 1;
            missing_key = 1;
            verification_failed = 1;
            entry_failed = 1;
        }

        if (entry_failed) {
            /* broken_seqs is diagnostic-only: never gates verification_failed! */
            if (log->broken_seqs && log->broken_count < broken_cap) {
                log->broken_seqs[log->broken_count++] = e->seq;
            } else {
                resource_failed = 1;
            }
            if (!details.err) {
                if (details.len > 0U) sb_append(&details, " / ");
                sb_printf(&details, "seq #%zu: ", e->seq);
                int need_dot = 0;
                if (!seq_ok) { sb_append(&details, "seq不整合"); need_dot = 1; }
                if (!link_ok) { if (need_dot) sb_append(&details, "・"); sb_append(&details, "prev_hash不整合"); need_dot = 1; }
                if (!hash_comp_ok) {
                    if (need_dot) sb_append(&details, "・");
                    sb_append(&details, h_oom ? "VERIFY_RESOURCE_ERROR(JSON OOM)" : "CRYPTO_ERROR(SHA-256計算失敗)");
                    need_dot = 1;
                } else if (!hash_ok) {
                    if (need_dot) sb_append(&details, "・");
                    sb_printf(&details, "SHA-256改ざん検知 (期待値: %.12s...)", recomp);
                    need_dot = 1;
                }
                if (!hmac_ok) {
                    if (need_dot) sb_append(&details, "・");
                    if (!hmac_comp_ok) {
                        sb_append(&details, hmac_oom ? "VERIFY_RESOURCE_ERROR(HMAC StrBuf OOM)" : "CRYPTO_ERROR(HMAC-SHA256計算失敗)");
                    } else if (entry_missing_key) {
                        sb_append(&details, "KEY_MISSING(HMAC検証鍵なし)");
                    } else {
                        sb_append(&details, "HMAC-SHA256署名不整合");
                    }
                }
            }
            if (details.err) {
                resource_failed = 1;
            }
        }
        expected_prev = e->hash;
        expected_seq++;
    }

    if (details.err) {
        resource_failed = 1;
    }

    int any_tamper = (hash_mismatch || hmac_mismatch || sequence_mismatch || chain_mismatch);
    if (any_tamper || crypto_failed || resource_failed || missing_key) {
        verification_failed = 1;
    }

    /* Persist independent boolean diagnostics */
    log->verify_failed = verification_failed;
    log->verify_crypto_failed = crypto_failed;
    log->verify_resource_failed = resource_failed;
    log->verify_missing_key = missing_key;
    log->verify_hash_mismatch = hash_mismatch;
    log->verify_hmac_mismatch = hmac_mismatch;
    log->verify_sequence_mismatch = sequence_mismatch;
    log->verify_chain_mismatch = chain_mismatch;

    /* Determine final VerifyState strictly fail-closed */
    AuditVerifyState st = VERIFY_NOT_EXECUTED;
    if (!verification_failed) {
        st = VERIFY_VALID;
    } else if (crypto_failed) {
        st = VERIFY_CRYPTO_ERROR;
    } else if (any_tamper) {
        st = VERIFY_INVALID;
    } else if (missing_key) {
        st = VERIFY_KEY_MISSING;
    } else if (resource_failed) {
        st = VERIFY_RESOURCE_ERROR;
    } else {
        st = VERIFY_NOT_EXECUTED;
    }

    const char *pstate_str = audit_persist_state_name(log->persist_state);
    log->status_codes[0] = '\0';

    if (st == VERIFY_VALID) {
        if (keyed) {
            snprintf(log->status_codes, sizeof(log->status_codes),
                     "HASH_CHAIN_VALID | HMAC_VALID | ROLLBACK_NOT_DETECTED | %s%s",
                     pstate_str,
                     log->file_write_blocked ? " | AUDIT_BLOCKED" : "");
            snprintf(log->verify_banner, sizeof(log->verify_banner),
                     "%s: 全 %zu 件の SHA-256 連鎖および鍵付き HMAC-SHA256 署名が検証されました（ファイル全体のロールバック/切り詰め置換の検知には外部単調増加カウンタ等が必要）。",
                     log->status_codes, log->count);
        } else {
            snprintf(log->status_codes, sizeof(log->status_codes),
                     "HASH_CHAIN_VALID | AUTHENTICITY_NOT_GUARANTEED | KEY_MISSING | ROLLBACK_NOT_DETECTED | %s%s",
                     pstate_str,
                     log->file_write_blocked ? " | AUDIT_BLOCKED" : "");
            snprintf(log->verify_banner, sizeof(log->status_codes) > 0U ? sizeof(log->verify_banner) : 0U,
                     "%s: 全 %zu 件の SHA-256 連鎖（誤破損・部分改ざん検知）は整合していますが、--audit-key 未指定のためファイル全体の再計算・改ざんに対する真正性は保証されません。",
                     log->status_codes, log->count);
        }
    } else {
        /* NEVER emit HMAC_VALID or HASH_CHAIN_VALID when any tamper/key/crypto/resource error occurred */
        if (any_tamper) append_status_token(log->status_codes, sizeof(log->status_codes), "TAMPER_DETECTED");
        if (crypto_failed) append_status_token(log->status_codes, sizeof(log->status_codes), "CRYPTO_ERROR");
        if (missing_key) append_status_token(log->status_codes, sizeof(log->status_codes), "KEY_MISSING");
        if (resource_failed) append_status_token(log->status_codes, sizeof(log->status_codes), "VERIFY_RESOURCE_ERROR");
        if (st == VERIFY_RESOURCE_ERROR && !any_tamper && !crypto_failed && !missing_key) {
            append_status_token(log->status_codes, sizeof(log->status_codes), "VERIFY_NOT_EXECUTED");
        }
        int added_blocked = 0;
        if (crypto_failed || resource_failed || log->file_write_blocked) {
            append_status_token(log->status_codes, sizeof(log->status_codes), "AUDIT_BLOCKED");
            added_blocked = 1;
        }
        append_status_token(log->status_codes, sizeof(log->status_codes), "ROLLBACK_NOT_DETECTED");
        if (!added_blocked || strcmp(pstate_str, "AUDIT_BLOCKED") != 0) {
            append_status_token(log->status_codes, sizeof(log->status_codes), pstate_str);
        }

        const char *diag_note = (!log->broken_seqs && details.err)
            ? "診断配列 broken_seqs および詳細文字列 StrBuf のメモリ確保に失敗"
            : (!log->broken_seqs ? "診断配列 broken_seqs のメモリ確保に失敗（位置リスト一部省略）"
                                 : (details.err ? "詳細文字列 StrBuf のメモリ確保に失敗" : ""));

        if (crypto_failed) {
            snprintf(log->verify_banner, sizeof(log->verify_banner),
                     "%s: 暗号処理失敗のため検証を Fail-Closed で拒否しました（詳細: %s%s%s）",
                     log->status_codes,
                     (!details.err && details.data && details.data[0]) ? details.data : "crypto failure",
                     diag_note[0] ? " / " : "", diag_note);
        } else if (any_tamper) {
            snprintf(log->verify_banner, sizeof(log->verify_banner),
                     "%s: 検証に失敗しました（不整合箇所: %s%s%s）",
                     log->status_codes,
                     (!details.err && details.data && details.data[0]) ? details.data : "改ざんまたは不整合検出（詳細バッファ不足）",
                     diag_note[0] ? " / " : "", diag_note);
        } else if (missing_key) {
            snprintf(log->verify_banner, sizeof(log->verify_banner),
                     "%s: HMAC署名付き監査ログですが --audit-key が未指定のため検証できません（%s）",
                     log->status_codes,
                     diag_note[0] ? diag_note : "KEY_MISSING");
        } else {
            snprintf(log->verify_banner, sizeof(log->verify_banner),
                     "%s: 検証器のリソース不足 (OOM) のため完全検証未確定（Fail-Closed / 未検証扱い: %s）",
                     log->status_codes,
                     diag_note[0] ? diag_note : "resource failure");
        }
    }

    sb_free(&details);

    /* Finalize verify_state, has_verified, and verify_ok strictly at the very end */
    log->verify_state = st;
    log->has_verified = 1;
    log->verify_ok = (st == VERIFY_VALID) ? 1 : 0;
    return log->verify_ok;
}

void audit_tamper(AuditLog *log) {
    if (log->count == 0U || log->tamper_active) return;
    size_t idx = log->count - 1U;
    log->tamper_active = 1;
    log->tamper_index = idx;
    free(log->tamper_orig_exact);
    log->tamper_orig_exact = xstrdup_local(log->entries[idx].exact_result ? log->entries[idx].exact_result : "");
    free(log->entries[idx].exact_result);
    log->entries[idx].exact_result = xstrdup_local("[TAMPERED] 999999999");
    audit_reset_verify_state(log);
}

void audit_restore(AuditLog *log) {
    if (!log->tamper_active || log->tamper_index >= log->count) return;
    free(log->entries[log->tamper_index].exact_result);
    log->entries[log->tamper_index].exact_result = log->tamper_orig_exact;
    log->tamper_orig_exact = NULL;
    log->tamper_active = 0;
    audit_reset_verify_state(log);
}

static void sb_append_export_escaped(StrBuf *sb, const char *s) {
    if (!s || !sb || sb->err) return;
    for (const unsigned char *p = (const unsigned char *)s; *p; p++) {
        unsigned char c = *p;
        if (c == '\\') sb_append(sb, "\\\\");
        else if (c == '"') sb_append(sb, "\\\"");
        else if (c == '\n') sb_append(sb, "\\n");
        else if (c == '\r') sb_append(sb, "\\r");
        else if (c == '\t') sb_append(sb, "\\t");
        else if (c < 0x20U || c == 0x7FU) sb_printf(sb, "\\x%02x", (unsigned int)c);
        else sb_append_n(sb, (const char *)p, 1U);
    }
}

int audit_format_export(const AuditLog *log, StrBuf *out) {
    if (!log || !out || out->err) return 0;
    sb_append(out, "# Formal Verification Calculator — SHA-256 / HMAC-SHA256 Session Audit Log\n");
    sb_printf(out, "# Keyed Authenticity: %s\n",
              (log->hmac_key && log->hmac_key_len > 0U) ? "HMAC-SHA256 (KEYED)" : "KEY_MISSING (AUTHENTICITY_NOT_GUARANTEED)");
    sb_printf(out, "# Persist State: %s%s\n",
              audit_persist_state_name(log->persist_state),
              log->file_write_blocked ? " (AUDIT_BLOCKED)" : "");
    sb_printf(out, "# Verify State: %s\n", audit_verify_state_name(log->verify_state));
    sb_append(out, "# Threat-Model Note: ROLLBACK_NOT_DETECTED without external monotonic counter / remote append-only sink.\n");
    if (log->has_verified) {
        sb_append(out, "# Verify Status: ");
        sb_append_export_escaped(out, log->verify_banner);
        sb_append(out, "\n");
    } else {
        sb_append(out, "# Verify Status: VERIFY_NOT_EXECUTED (run audit_verify before trusting entries)\n");
    }
    for (size_t i = 0; i < log->count; i++) {
        const AuditEntry *e = &log->entries[i];
        sb_printf(out, "seq=%zu time=\"", e->seq);
        sb_append_export_escaped(out, e->timestamp_iso);
        sb_append(out, "\" status=\"");
        sb_append_export_escaped(out, e->status);
        sb_append(out, "\" expr=\"");
        sb_append_export_escaped(out, e->expr);
        sb_append(out, "\" exact=\"");
        sb_append_export_escaped(out, e->exact_result ? e->exact_result : "");
        sb_append(out, "\" float=\"");
        sb_append_export_escaped(out, e->float_result);
        sb_append(out, "\" prev_hash=");
        sb_append_export_escaped(out, e->prev_hash);
        sb_append(out, " hash=");
        sb_append_export_escaped(out, e->hash);
        if (e->has_hmac) {
            sb_append(out, " hmac=");
            sb_append_export_escaped(out, e->hmac);
        }
        sb_append(out, "\n");
        if (out->err) return 0;
    }
    return (!out->err && out->data != NULL);
}

/* =========================================================================
 * Session Store (Lazy Allocated Slots, 128-bit Tokens, TTL & LRU)
 * ========================================================================= */
static int generate_sid_token(char out_sid[SESSION_TOKEN_LEN + 1]) {
    uint8_t raw[16];
    int fd = open("/dev/urandom", O_RDONLY | O_CLOEXEC);
    if (fd < 0) return 0;
    size_t got = 0;
    while (got < sizeof(raw)) {
        ssize_t n = read(fd, raw + got, sizeof(raw) - got);
        if (n < 0) {
            if (errno == EINTR) continue;
            close(fd);
            return 0;
        }
        if (n == 0) {
            close(fd);
            return 0;
        }
        got += (size_t)n;
    }
    close(fd);

    static const char hex[] = "0123456789abcdef";
    for (size_t i = 0; i < sizeof(raw); i++) {
        out_sid[i * 2U] = hex[(raw[i] >> 4) & 0xFU];
        out_sid[i * 2U + 1U] = hex[raw[i] & 0xFU];
    }
    out_sid[SESSION_TOKEN_LEN] = '\0';
    return 1;
}

int session_is_valid_token_fmt(const char *sid) {
    return is_lower_hex_str(sid, SESSION_TOKEN_LEN);
}

static void session_destroy(CalcSession *s) {
    if (!s) return;
    compact_eval_free(&s->saved_eval);
    audit_free(&s->audit);
    free(s);
}

static void session_init_common(SessionStore *store, CalcSession *s, const char *sid, time_t now) {
    s->in_use = 1;
    snprintf(s->sid, sizeof(s->sid), "%s", sid);
    s->last_access = now;
    s->lru_tick = ++store->tick_counter;
    s->angle_mode = ANGLE_RAD;
    s->disp_fmt = FMT_NORMAL;
    s->disp_prec = 17;
    s->second_mode = 0;
    snprintf(s->conv_cat, sizeof(s->conv_cat), "length");
    s->conv_val[0] = '\0';
    snprintf(s->conv_from, sizeof(s->conv_from), "in");
    snprintf(s->conv_to, sizeof(s->conv_to), "mm");
    s->has_eval = 0;
    snprintf(s->mem_disp, sizeof(s->mem_disp), "0");
}

static int session_set_audit_target(SessionStore *store, AuditLog *log, const char *sid) {
    char sid_hash[65];
    if (!fv_sha256_hex((const uint8_t *)sid, strlen(sid), sid_hash)) {
        log->crypto_error = 1;
        log->file_write_blocked = 1;
        log->persist_to_file = 0;
        log->persist_state = AUDIT_BLOCKED;
        snprintf(log->file_error_msg, sizeof(log->file_error_msg), "CRYPTO_ERROR: session_hash computation failed");
        return 0;
    }
    audit_set_hmac_key(log,
                       (store->key_state == AUDIT_KEY_VALID) ? store->hmac_key : NULL,
                       (store->key_state == AUDIT_KEY_VALID) ? store->hmac_key_len : 0U,
                       sid_hash);
    log->audit_dir_fd = store->audit_dir_fd;
    if (store->audit_dir_fd >= 0) {
        snprintf(log->file_name, sizeof(log->file_name), "%s.log", sid_hash);
        log->persist_to_file = 1;
        log->persist_state = AUDIT_PENDING;
    } else {
        log->file_name[0] = '\0';
        log->persist_to_file = 0;
        log->persist_state = AUDIT_MEMORY_ONLY;
    }
    return 1;
}

static int session_init_defaults(SessionStore *store, CalcSession *s, const char *sid, time_t now) {
    session_init_common(store, s, sid, now);
    audit_init(&s->audit);
    if (!session_set_audit_target(store, &s->audit, sid)) return 0;

    s->input_expr[0] = '\0';
    s->has_eval = 0;
    return 1;
}

static int normalize_abs_path(const char *path, char out_buf[PATH_MAX]) {
    if (!path || !path[0]) return 0;
    char combined[PATH_MAX];
    if (path[0] == '/') {
        if (strlen(path) >= sizeof(combined)) return 0;
        snprintf(combined, sizeof(combined), "%s", path);
    } else {
        char cwd[PATH_MAX];
        if (!getcwd(cwd, sizeof(cwd))) return 0;
        int n = snprintf(combined, sizeof(combined), "%s/%s", cwd, path);
        if (n < 0 || (size_t)n >= sizeof(combined)) return 0;
    }

    const char *segs[128];
    size_t seg_lens[128];
    size_t depth = 0U;
    const char *p = combined;
    while (*p) {
        while (*p == '/') p++;
        if (!*p) break;
        const char *slash = strchr(p, '/');
        size_t slen = slash ? (size_t)(slash - p) : strlen(p);
        if (slen == 1U && p[0] == '.') {
            /* skip */
        } else if (slen == 2U && p[0] == '.' && p[1] == '.') {
            if (depth > 0U) depth--;
        } else if (depth < 128U) {
            segs[depth] = p;
            seg_lens[depth] = slen;
            depth++;
        } else {
            return 0;
        }
        p += slen;
    }

    if (depth == 0U) {
        snprintf(out_buf, PATH_MAX, "/");
        return 1;
    }
    size_t pos = 0U;
    for (size_t i = 0; i < depth; i++) {
        if (pos + 1U + seg_lens[i] >= PATH_MAX) return 0;
        out_buf[pos++] = '/';
        memcpy(out_buf + pos, segs[i], seg_lens[i]);
        pos += seg_lens[i];
    }
    out_buf[pos] = '\0';
    return 1;
}

static int key_is_inside_audit_dir(const char *key_path, const char *audit_dir_opt) {
    char key_norm[PATH_MAX], dir_norm[PATH_MAX];
    if (!normalize_abs_path(key_path, key_norm) ||
        !normalize_abs_path(audit_dir_opt, dir_norm)) {
        return 1; /* fail-closed on path normalization error */
    }
    size_t dlen = strlen(dir_norm);
    if (strcmp(key_norm, dir_norm) == 0 ||
        (strncmp(key_norm, dir_norm, dlen) == 0 &&
         (key_norm[dlen] == '/' || strcmp(dir_norm, "/") == 0))) {
        return 1;
    }

    /* Also check real filesystem ancestry via (st_dev, st_ino) if audit_dir already exists */
    struct stat dst;
    if (lstat(audit_dir_opt, &dst) == 0) {
        char kparent[PATH_MAX];
        const char *slash = strrchr(key_path, '/');
        if (!slash) {
            snprintf(kparent, sizeof(kparent), ".");
        } else if (slash == key_path) {
            snprintf(kparent, sizeof(kparent), "/");
        } else {
            size_t plen = (size_t)(slash - key_path);
            if (plen >= sizeof(kparent)) return 1;
            memcpy(kparent, key_path, plen);
            kparent[plen] = '\0';
        }
        int cur_fd = open(kparent, O_RDONLY | O_DIRECTORY | O_CLOEXEC);
        if (cur_fd < 0) return 1;
        for (int hop = 0; hop < 64; hop++) {
            struct stat cst;
            if (fstat(cur_fd, &cst) != 0) {
                close(cur_fd);
                return 1;
            }
            if (cst.st_dev == dst.st_dev && cst.st_ino == dst.st_ino) {
                close(cur_fd);
                return 1;
            }
            int pfd = openat(cur_fd, "..", O_RDONLY | O_DIRECTORY | O_CLOEXEC);
            if (pfd < 0) {
                close(cur_fd);
                break;
            }
            struct stat pst;
            if (fstat(pfd, &pst) != 0 ||
                (pst.st_dev == cst.st_dev && pst.st_ino == cst.st_ino)) {
                close(pfd);
                close(cur_fd);
                break;
            }
            close(cur_fd);
            cur_fd = pfd;
        }
    }
    return 0;
}

static int load_audit_hmac_key(SessionStore *store, const char *key_path, const char *audit_dir_opt) {
    struct stat st;
    if (lstat(key_path, &st) != 0) {
        store->key_state = AUDIT_KEY_INVALID;
        snprintf(store->audit_init_error, sizeof(store->audit_init_error),
                 "KEY_INVALID: cannot lstat --audit-key '%s': %s", key_path, strerror(errno));
        return 0;
    }
    if (S_ISLNK(st.st_mode) || !S_ISREG(st.st_mode)) {
        store->key_state = AUDIT_KEY_INVALID;
        snprintf(store->audit_init_error, sizeof(store->audit_init_error),
                 "KEY_INVALID: --audit-key '%s' must be a regular non-symlink file", key_path);
        return 0;
    }
    if (st.st_uid != geteuid() || (st.st_mode & 0177) != 0) {
        store->key_state = AUDIT_KEY_INVALID;
        snprintf(store->audit_init_error, sizeof(store->audit_init_error),
                 "KEY_INVALID: --audit-key '%s' has insecure owner/mode (require 0400/0600 owned by euid)",
                 key_path);
        return 0;
    }

    int kfd = open(key_path, O_RDONLY | O_NOFOLLOW | O_CLOEXEC);
    if (kfd < 0) {
        store->key_state = AUDIT_KEY_INVALID;
        snprintf(store->audit_init_error, sizeof(store->audit_init_error),
                 "KEY_INVALID: cannot open --audit-key '%s' (O_NOFOLLOW): %s", key_path, strerror(errno));
        return 0;
    }
    if (fstat(kfd, &st) != 0 || !S_ISREG(st.st_mode) || st.st_uid != geteuid() || (st.st_mode & 0177) != 0) {
        store->key_state = AUDIT_KEY_INVALID;
        snprintf(store->audit_init_error, sizeof(store->audit_init_error),
                 "KEY_INVALID: --audit-key '%s' failed fstat security checks", key_path);
        close(kfd);
        return 0;
    }

    if (audit_dir_opt && audit_dir_opt[0] && key_is_inside_audit_dir(key_path, audit_dir_opt)) {
        store->key_state = AUDIT_KEY_INVALID;
        snprintf(store->audit_init_error, sizeof(store->audit_init_error),
                 "KEY_INVALID: --audit-key MUST be stored outside --audit-dir");
        close(kfd);
        return 0;
    }

    uint8_t tmp_key[257];
    size_t got = 0U;
    while (got < sizeof(tmp_key)) {
        ssize_t n = read(kfd, tmp_key + got, sizeof(tmp_key) - got);
        if (n < 0) {
            if (errno == EINTR) continue;
            store->key_state = AUDIT_KEY_INVALID;
            snprintf(store->audit_init_error, sizeof(store->audit_init_error),
                     "KEY_INVALID: read --audit-key failed: %s", strerror(errno));
            secure_zero(tmp_key, sizeof(tmp_key));
            close(kfd);
            return 0;
        }
        if (n == 0) break;
        got += (size_t)n;
    }
    close(kfd);

    if (got < 32U || got > 256U) {
        store->key_state = AUDIT_KEY_INVALID;
        snprintf(store->audit_init_error, sizeof(store->audit_init_error),
                 "KEY_INVALID: --audit-key length %zu bytes out of required range (32..256)", got);
        secure_zero(tmp_key, sizeof(tmp_key));
        return 0;
    }

    uint8_t or_acc = 0U;
    for (size_t i = 0; i < got; i++) or_acc |= tmp_key[i];
    if (or_acc == 0U) {
        store->key_state = AUDIT_KEY_INVALID;
        snprintf(store->audit_init_error, sizeof(store->audit_init_error),
                 "KEY_INVALID: --audit-key must not be all-zero");
        secure_zero(tmp_key, sizeof(tmp_key));
        return 0;
    }

    memcpy(store->hmac_key, tmp_key, got);
    store->hmac_key_len = got;
    store->key_state = AUDIT_KEY_VALID;
    secure_zero(tmp_key, sizeof(tmp_key));
    return 1;
}

static int validate_and_scan_audit_dir(SessionStore *store, const char *audit_dir_opt) {
    struct stat st;
    if (lstat(audit_dir_opt, &st) != 0) {
        if (errno != ENOENT) {
            snprintf(store->audit_init_error, sizeof(store->audit_init_error),
                     "lstat('%s') failed: %s", audit_dir_opt, strerror(errno));
            return 0;
        }
        if (mkdir(audit_dir_opt, 0700) != 0) {
            snprintf(store->audit_init_error, sizeof(store->audit_init_error),
                     "mkdir('%s') failed: %s", audit_dir_opt, strerror(errno));
            return 0;
        }
        if (lstat(audit_dir_opt, &st) != 0) {
            snprintf(store->audit_init_error, sizeof(store->audit_init_error),
                     "lstat('%s') after mkdir failed: %s", audit_dir_opt, strerror(errno));
            return 0;
        }
    }

    if (S_ISLNK(st.st_mode) || !S_ISDIR(st.st_mode)) {
        snprintf(store->audit_init_error, sizeof(store->audit_init_error),
                 "audit-dir '%s' must be a real directory (not symlink)", audit_dir_opt);
        return 0;
    }
    if (st.st_uid != geteuid() || (st.st_mode & 077) != 0) {
        snprintf(store->audit_init_error, sizeof(store->audit_init_error),
                 "audit-dir '%s' has insecure owner or permissions (require 0700 owned by euid)",
                 audit_dir_opt);
        return 0;
    }

    int dfd = open(audit_dir_opt, O_RDONLY | O_DIRECTORY | O_NOFOLLOW | O_CLOEXEC);
    if (dfd < 0) {
        snprintf(store->audit_init_error, sizeof(store->audit_init_error),
                 "open('%s', O_DIRECTORY|O_NOFOLLOW) failed: %s", audit_dir_opt, strerror(errno));
        return 0;
    }

    if (fstat(dfd, &st) != 0 || !S_ISDIR(st.st_mode) || st.st_uid != geteuid() || (st.st_mode & 077) != 0) {
        snprintf(store->audit_init_error, sizeof(store->audit_init_error),
                 "fstat('%s') failed security checks", audit_dir_opt);
        close(dfd);
        return 0;
    }

    /* Acquire Single-Writer exclusive advisory lock on .audit.lock (O_NOFOLLOW | O_NONBLOCK) */
    int lfd = openat(dfd, ".audit.lock", O_RDWR | O_CREAT | O_NOFOLLOW | O_NONBLOCK | O_CLOEXEC, 0600);
    if (lfd < 0) {
        snprintf(store->audit_init_error, sizeof(store->audit_init_error),
                 "cannot open .audit.lock in '%s' (O_NOFOLLOW): %s", audit_dir_opt, strerror(errno));
        close(dfd);
        return 0;
    }
    struct stat lst;
    if (fstat(lfd, &lst) != 0 || !S_ISREG(lst.st_mode) || lst.st_nlink != 1 ||
        lst.st_uid != geteuid() || (lst.st_mode & 0177) != 0 || lst.st_size > 64) {
        snprintf(store->audit_init_error, sizeof(store->audit_init_error),
                 ".audit.lock in '%s' failed regular/nlink/owner/perm security checks", audit_dir_opt);
        close(lfd);
        close(dfd);
        return 0;
    }
    if (FV_FLOCK(lfd, LOCK_EX | LOCK_NB) != 0) {
        int lerr = errno;
        if (lerr == EWOULDBLOCK || lerr == EAGAIN || lerr == EACCES) {
            store->audit_dir_in_use = 1;
            snprintf(store->audit_init_error, sizeof(store->audit_init_error),
                     "AUDIT_DIR_IN_USE: audit-dir '%s' is already locked by another running instance",
                     audit_dir_opt);
        } else {
            snprintf(store->audit_init_error, sizeof(store->audit_init_error),
                     "flock(.audit.lock) in '%s' failed: %s", audit_dir_opt, strerror(lerr));
        }
        close(lfd);
        close(dfd);
        return 0;
    }
    if (ftruncate(lfd, 0) == 0) {
        char pid_line[32];
        int pn = snprintf(pid_line, sizeof(pid_line), "%ld\n", (long)getpid());
        if (pn > 0) {
            ssize_t wn = write(lfd, pid_line, (size_t)pn);
            (void)wn;
        }
    }

    /* Startup scan: verify every existing *.log file in audit_dir fail-closed (excluding validated .audit.lock) */
    int scan_fd = dup(dfd);
    if (scan_fd < 0) {
        snprintf(store->audit_init_error, sizeof(store->audit_init_error), "dup(audit_dir_fd) failed");
        close(lfd);
        close(dfd);
        return 0;
    }
    DIR *dirp = fdopendir(scan_fd);
    if (!dirp) {
        snprintf(store->audit_init_error, sizeof(store->audit_init_error), "fdopendir failed: %s", strerror(errno));
        close(scan_fd);
        close(lfd);
        close(dfd);
        return 0;
    }

    const uint8_t *kptr = (store->key_state == AUDIT_KEY_VALID) ? store->hmac_key : NULL;
    size_t klen = (store->key_state == AUDIT_KEY_VALID) ? store->hmac_key_len : 0U;

    struct dirent *de;
    while ((de = readdir(dirp)) != NULL) {
        if (strcmp(de->d_name, ".") == 0 || strcmp(de->d_name, "..") == 0) continue;
        struct stat fst;
        if (fstatat(dfd, de->d_name, &fst, AT_SYMLINK_NOFOLLOW) != 0) {
            snprintf(store->audit_init_error, sizeof(store->audit_init_error),
                     "fstatat('%.80s'): %.96s", de->d_name, strerror(errno));
            closedir(dirp);
            close(lfd);
            close(dfd);
            return 0;
        }
        if (S_ISLNK(fst.st_mode)) {
            snprintf(store->audit_init_error, sizeof(store->audit_init_error),
                     "symlink rejected in audit-dir: %.128s", de->d_name);
            closedir(dirp);
            close(lfd);
            close(dfd);
            return 0;
        }
        if (!S_ISREG(fst.st_mode)) {
            snprintf(store->audit_init_error, sizeof(store->audit_init_error),
                     "non-regular entry rejected in audit-dir: %.128s", de->d_name);
            closedir(dirp);
            close(lfd);
            close(dfd);
            return 0;
        }
        if (fst.st_nlink != 1) {
            snprintf(store->audit_init_error, sizeof(store->audit_init_error),
                     "hardlink rejected in audit-dir: %.128s", de->d_name);
            closedir(dirp);
            close(lfd);
            close(dfd);
            return 0;
        }
        if (strcmp(de->d_name, ".audit.lock") == 0) {
            if (fst.st_uid != geteuid() || (fst.st_mode & 0177) != 0 || fst.st_size > 64) {
                snprintf(store->audit_init_error, sizeof(store->audit_init_error),
                         "invalid .audit.lock metadata in audit-dir");
                closedir(dirp);
                close(lfd);
                close(dfd);
                return 0;
            }
            continue;
        }
        if (!is_valid_audit_filename(de->d_name)) {
            snprintf(store->audit_init_error, sizeof(store->audit_init_error),
                     "unexpected file in audit-dir: %.128s", de->d_name);
            closedir(dirp);
            close(lfd);
            close(dfd);
            return 0;
        }
        AuditLog check_log;
        audit_init(&check_log);
        char err[200] = {0};
        int ok = audit_load_verified_file(dfd, de->d_name, kptr, klen, &check_log, err, sizeof(err));
        audit_free(&check_log);
        if (!ok) {
            snprintf(store->audit_init_error, sizeof(store->audit_init_error),
                     "audit verification failed on startup (%.80s): %.96s", de->d_name, err);
            closedir(dirp);
            close(lfd);
            close(dfd);
            return 0;
        }
    }
    closedir(dirp);

    store->audit_dir_fd = dfd;
    store->audit_lock_fd = lfd;
    snprintf(store->audit_dir, sizeof(store->audit_dir), "%s", audit_dir_opt);
    return 1;
}

int session_store_init_ex(SessionStore *store, const char *audit_dir_opt, const char *audit_key_path_opt) {
    memset(store, 0, sizeof(*store));
    store->audit_dir_fd = -1;
    store->audit_lock_fd = -1;
    store->key_state = AUDIT_KEY_NONE;
    store->capacity = SESSION_MAX_COUNT;
    store->slots = (CalcSession **)FV_CALLOC(store->capacity, sizeof(CalcSession *));
    if (!store->slots) return 0;

    store->sha_self_ok = fv_verify_sha256_nist_vectors(&store->sha_empty_ok, &store->sha_abc_ok);
    store->hmac_self_ok = fv_verify_hmac_sha256_rfc4231_vectors(&store->hmac_tc1_ok, &store->hmac_tc2_ok);
    if (!store->sha_self_ok || !store->hmac_self_ok) {
        free(store->slots);
        store->slots = NULL;
        snprintf(store->audit_init_error, sizeof(store->audit_init_error),
                 "SHA-256 NIST or HMAC-SHA256 RFC 4231 vector check failed");
        return 0;
    }

    if (audit_key_path_opt && audit_key_path_opt[0]) {
        if (!load_audit_hmac_key(store, audit_key_path_opt, audit_dir_opt)) {
            fprintf(stderr, "FATAL: --audit-key error: %s\n", store->audit_init_error);
            secure_zero(store->hmac_key, sizeof(store->hmac_key));
            free(store->slots);
            store->slots = NULL;
            return 0;
        }
    }

    if (audit_dir_opt && audit_dir_opt[0]) {
        if (!validate_and_scan_audit_dir(store, audit_dir_opt)) {
            fprintf(stderr, "FATAL: --audit-dir error: %s\n", store->audit_init_error);
            secure_zero(store->hmac_key, sizeof(store->hmac_key));
            free(store->slots);
            store->slots = NULL;
            return 0;
        }
    }
    return 1;
}

int session_store_init(SessionStore *store, const char *audit_dir_opt) {
    return session_store_init_ex(store, audit_dir_opt, NULL);
}

void session_store_free(SessionStore *store) {
    if (!store) return;
    if (store->slots) {
        for (size_t i = 0; i < store->capacity; i++) {
            if (store->slots[i]) {
                session_destroy(store->slots[i]);
                store->slots[i] = NULL;
            }
        }
        free(store->slots);
    }
    if (store->audit_lock_fd >= 0) {
        close(store->audit_lock_fd);
    }
    if (store->audit_dir_fd >= 0) {
        close(store->audit_dir_fd);
    }
    secure_zero(store->hmac_key, sizeof(store->hmac_key));
    memset(store, 0, sizeof(*store));
    store->audit_dir_fd = -1;
    store->audit_lock_fd = -1;
}

static void sweep_expired_sessions(SessionStore *store, time_t now) {
    for (size_t i = 0; i < store->capacity; i++) {
        CalcSession *s = store->slots[i];
        if (s && s->in_use) {
            double idle = difftime(now, s->last_access);
            if (idle >= (double)SESSION_TTL_SEC) {
                session_destroy(s);
                store->slots[i] = NULL;
                if (store->active_count > 0U) store->active_count--;
            }
        }
    }
}

static CalcSession *alloc_slot_for_session(SessionStore *store) {
    size_t target_idx = 0U;
    int found_free = 0;
    uint64_t oldest_tick = UINT64_MAX;
    for (size_t i = 0; i < store->capacity; i++) {
        if (!store->slots[i]) {
            target_idx = i;
            found_free = 1;
            break;
        }
        if (store->slots[i]->lru_tick < oldest_tick) {
            oldest_tick = store->slots[i]->lru_tick;
            target_idx = i;
        }
    }

    CalcSession *ns = (CalcSession *)FV_CALLOC(1U, sizeof(CalcSession));
    if (!ns) return NULL;

    if (!found_free && store->slots[target_idx]) {
        session_destroy(store->slots[target_idx]);
        store->slots[target_idx] = NULL;
        if (store->active_count > 0U) store->active_count--;
    }

    store->slots[target_idx] = ns;
    store->active_count++;
    return ns;
}

static void release_session_slot(SessionStore *store, CalcSession *s) {
    if (!store || !s) return;
    for (size_t i = 0; i < store->capacity; i++) {
        if (store->slots[i] == s) {
            session_destroy(s);
            store->slots[i] = NULL;
            if (store->active_count > 0U) store->active_count--;
            return;
        }
    }
    session_destroy(s);
}

CalcSession *session_lookup_or_create(SessionStore *store, const char *sid_opt, time_t now,
                                      int *out_created, int *out_invalid_sid) {
    if (out_created) *out_created = 0;
    if (out_invalid_sid) *out_invalid_sid = 0;

    sweep_expired_sessions(store, now);

    if (sid_opt && sid_opt[0]) {
        if (!session_is_valid_token_fmt(sid_opt)) {
            if (out_invalid_sid) *out_invalid_sid = 1;
        } else {
            for (size_t i = 0; i < store->capacity; i++) {
                CalcSession *s = store->slots[i];
                if (s && s->in_use && strcmp(s->sid, sid_opt) == 0) {
                    s->last_access = now;
                    s->lru_tick = ++store->tick_counter;
                    return s;
                }
            }

            /* If persisted on disk under --audit-dir, restore after server restart */
            if (store->audit_dir_fd >= 0) {
                char sid_hash[65];
                char fname[80];
                if (!fv_sha256_hex((const uint8_t *)sid_opt, strlen(sid_opt), sid_hash)) {
                    return NULL;
                }
                snprintf(fname, sizeof(fname), "%s.log", sid_hash);

                struct stat fst;
                if (fstatat(store->audit_dir_fd, fname, &fst, AT_SYMLINK_NOFOLLOW) == 0) {
                    CalcSession *restored = alloc_slot_for_session(store);
                    if (!restored) return NULL;
                    session_init_common(store, restored, sid_opt, now);
                    audit_init(&restored->audit);
                    if (!session_set_audit_target(store, &restored->audit, sid_opt)) {
                        return restored;
                    }

                    char err_buf[200] = {0};
                    const uint8_t *kptr = (store->key_state == AUDIT_KEY_VALID) ? store->hmac_key : NULL;
                    size_t klen = (store->key_state == AUDIT_KEY_VALID) ? store->hmac_key_len : 0U;
                    if (audit_load_verified_file(store->audit_dir_fd, fname, kptr, klen,
                                                 &restored->audit, err_buf, sizeof(err_buf))) {
                        /* Reconstruct display state from last log entry without duplicating audit entry */
                        const char *seed_expr = "";
                        if (restored->audit.count > 0U) {
                            const AuditEntry *last = &restored->audit.entries[restored->audit.count - 1U];
                            if (strncmp(last->expr, "[CONVERT] ", 10) != 0 && last->expr[0]) {
                                seed_expr = last->expr;
                            }
                        }
                        if (seed_expr[0]) {
                            snprintf(restored->input_expr, sizeof(restored->input_expr), "%.511s", seed_expr);
                            CalcResult *res = (CalcResult *)FV_CALLOC(1U, sizeof(CalcResult));
                            if (res) {
                                CalcEvalOpts opts;
                                session_fill_eval_opts(restored, &opts);
                                calc_evaluate_ex(restored->input_expr, &opts, res);
                                compact_eval_from_result(&restored->saved_eval, res);
                                restored->has_eval = 1;
                                free(res);
                            }
                        } else {
                            restored->input_expr[0] = '\0';
                            restored->has_eval = 0;
                        }
                        return restored;
                    } else {
                        /* Existing audit file was tampered/corrupted after startup: REFUSE writes and mark tamper */
                        restored->audit.persist_to_file = 0;
                        restored->audit.file_write_blocked = 1;
                        restored->audit.persist_state = AUDIT_BLOCKED;
                        snprintf(restored->audit.file_error_msg, sizeof(restored->audit.file_error_msg), "%.159s", err_buf);
                        restored->audit.has_verified = 1;
                        restored->audit.verify_ok = 0;
                        restored->audit.verify_state = VERIFY_INVALID;
                        restored->audit.verify_failed = 1;
                        snprintf(restored->audit.status_codes, sizeof(restored->audit.status_codes),
                                 "TAMPER_DETECTED | ROLLBACK_NOT_DETECTED | AUDIT_BLOCKED");
                        snprintf(restored->audit.verify_banner, sizeof(restored->audit.verify_banner),
                                 "TAMPER_DETECTED: 永続監査ログの検証に失敗したため追記を停止しました (%s)", err_buf);
                        restored->input_expr[0] = '\0';
                        restored->has_eval = 0;
                        return restored;
                    }
                }
            }
            if (out_invalid_sid) *out_invalid_sid = 1;
        }
    }

    char new_sid[SESSION_TOKEN_LEN + 1];
    if (!generate_sid_token(new_sid)) return NULL;

    CalcSession *ns = alloc_slot_for_session(store);
    if (!ns) return NULL;

    if (!session_init_defaults(store, ns, new_sid, now)) {
        /* Fail-closed and release slot even if crypto fails during session init */
        release_session_slot(store, ns);
        return NULL;
    }
    if (out_created) *out_created = 1;
    return ns;
}

void session_fill_eval_opts(const CalcSession *s, CalcEvalOpts *opts) {
    calc_default_opts(opts);
    if (!s) return;
    opts->angle_mode = s->angle_mode;
    opts->disp_fmt = s->disp_fmt;
    opts->disp_prec = s->disp_prec;
    opts->has_ans = s->has_ans;
    opts->ans_is_exact = s->ans_is_exact;
    opts->ans_rat = s->ans_rat;
    opts->ans_float = s->ans_float;
    opts->ans_ldbl = s->ans_ldbl;
}

int session_record_eval(SessionStore *store, CalcSession *s, const CalcResult *res) {
    (void)store;
    if (!s || !res) return 0;
    compact_eval_from_result(&s->saved_eval, res);
    s->has_eval = 1;

    if (res->status != CALC_FAIL_CLOSED_BLOCKED) {
        s->has_ans = 1;
        s->ans_float = res->float_val;
        s->ans_ldbl = res->ldbl_val;
        if (res->has_exact) {
            s->ans_is_exact = 1;
            s->ans_rat = res->exact_rat;
        } else {
            s->ans_is_exact = 0;
            rat_zero(&s->ans_rat);
        }
    }

    /* Prepend into fixed 20-entry history ring */
    if (s->history_count == SESSION_HISTORY_MAX) {
        memmove(&s->history[1], &s->history[0], (SESSION_HISTORY_MAX - 1U) * sizeof(HistoryItem));
    } else {
        if (s->history_count > 0U) {
            memmove(&s->history[1], &s->history[0], s->history_count * sizeof(HistoryItem));
        }
        s->history_count++;
    }
    HistoryItem *hi = &s->history[0];
    memset(hi, 0, sizeof(*hi));
    snprintf(hi->expr, sizeof(hi->expr), "%s", res->expr);
    snprintf(hi->status, sizeof(hi->status), "%s", calc_status_name(res->status));
    hi->is_conversion = res->is_conversion;
    if (res->is_conversion) {
        snprintf(hi->conv_cat, sizeof(hi->conv_cat), "%s", s->conv_cat);
        snprintf(hi->conv_val, sizeof(hi->conv_val), "%s", s->conv_val);
        snprintf(hi->conv_from, sizeof(hi->conv_from), "%s", s->conv_from);
        snprintf(hi->conv_to, sizeof(hi->conv_to), "%s", s->conv_to);
        snprintf(hi->expr, sizeof(hi->expr), "%.263s", res->convert_summary);
    }
    if (res->status == CALC_FAIL_CLOSED_BLOCKED) {
        snprintf(hi->result_summary, sizeof(hi->result_summary), "BLOCKED");
    } else if (res->has_exact) {
        snprintf(hi->result_summary, sizeof(hi->result_summary), "%.127s", res->exact_frac);
    } else {
        snprintf(hi->result_summary, sizeof(hi->result_summary), "%.63s", res->float_disp_str);
    }

    return audit_append(&s->audit, res);
}

void session_memory_op(CalcSession *s, const char *op) {
    if (!s || !op) return;
    if (strcmp(op, "MC") == 0) {
        s->has_mem = 0;
        s->mem_is_exact = 0;
        rat_zero(&s->mem_rat);
        s->mem_float = 0.0;
        s->mem_ldbl = 0.0L;
        snprintf(s->mem_disp, sizeof(s->mem_disp), "0");
        return;
    }
    if (strcmp(op, "MR") == 0) {
        const char *ins = s->has_mem ? s->mem_disp : "0";
        int wrap = (strchr(ins, '/') != NULL || ins[0] == '-');
        size_t cur = strlen(s->input_expr);
        size_t ilen = strlen(ins);
        size_t need = ilen + (wrap ? 2U : 0U);
        if (cur + need < sizeof(s->input_expr)) {
            if (wrap) {
                s->input_expr[cur++] = '(';
                memcpy(s->input_expr + cur, ins, ilen);
                cur += ilen;
                s->input_expr[cur++] = ')';
                s->input_expr[cur] = '\0';
            } else {
                memcpy(s->input_expr + cur, ins, ilen + 1U);
            }
        }
        return;
    }
    if (strcmp(op, "M+") == 0 || strcmp(op, "M-") == 0) {
        if (!s->has_eval || s->saved_eval.status == CALC_FAIL_CLOSED_BLOCKED || !s->saved_eval.has_float) return;
        int sign = (strcmp(op, "M+") == 0) ? 1 : -1;
        if (!s->has_mem) {
            s->has_mem = 1;
            s->mem_is_exact = s->saved_eval.has_exact ? 1 : 0;
            if (s->mem_is_exact) {
                if (sign > 0) s->mem_rat = s->saved_eval.exact_rat;
                else rat_neg(&s->mem_rat, &s->saved_eval.exact_rat);
            } else {
                rat_zero(&s->mem_rat);
            }
            s->mem_float = sign * s->saved_eval.float_val;
            s->mem_ldbl = sign * s->saved_eval.ldbl_val;
        } else {
            if (s->mem_is_exact && s->saved_eval.has_exact) {
                BigRat nr;
                BnStatus st = (sign > 0)
                    ? rat_add(&nr, &s->mem_rat, &s->saved_eval.exact_rat)
                    : rat_sub(&nr, &s->mem_rat, &s->saved_eval.exact_rat);
                if (st == BN_OK) s->mem_rat = nr;
                else s->mem_is_exact = 0;
            } else {
                s->mem_is_exact = 0;
            }
            s->mem_float += sign * s->saved_eval.float_val;
            s->mem_ldbl += sign * s->saved_eval.ldbl_val;
        }
        if (s->mem_is_exact) {
            if (rat_to_frac_str(&s->mem_rat, s->mem_disp, sizeof(s->mem_disp)) != BN_OK) {
                calc_format_float64(s->mem_float, s->mem_disp, sizeof(s->mem_disp));
            }
        } else {
            calc_format_float64(s->mem_float, s->mem_disp, sizeof(s->mem_disp));
        }
    }
}
