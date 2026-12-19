/*
 * SPDX-License-Identifier: MIT
 * Copyright (c) 2026 neko
 * 本ソフトウェアは現状のまま(AS IS)提供され、いかなる保証もありません。
 * 利用は自己責任で、作者(neko)は、法的に有効な範囲で、利用により生じた損害について責任を負いません。
 * 既知の制限は今後のアップデートで修正・改善する予定ですが、確約ではありません。
 */
#include "lab.h"
#include "bignum.h"
#include "calc.h"
#include "consts.h"
#include "http.h"
#include "keys.h"
#include "perf.h"
#include "session.h"
#include "units.h"

#include <errno.h>
#include <float.h>
#include <inttypes.h>
#include <math.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/resource.h>
#include <sys/types.h>
#include <sys/wait.h>
#include <time.h>
#include <unistd.h>

#define LAB_PRNG_SEED 0x52313501ULL

static int g_lab_pass = 0;
static int g_lab_fail = 0;
static int g_lab_blocked = 0;

static void lab_check(const char *id, int cond, const char *detail) {
    if (cond) {
        g_lab_pass++;
    } else {
        g_lab_fail++;
        fprintf(stderr, "[LAB-FAIL] %s: %s\n", id, detail);
    }
}

/* Deterministic xorshift64* PRNG for reproducible property fuzzing */
static uint64_t lab_rng_next(uint64_t *state) {
    uint64_t x = *state;
    x ^= x >> 12;
    x ^= x << 25;
    x ^= x >> 27;
    *state = x;
    return x * 2685821657736338717ULL;
}

/* Construct a deterministic BigInt of exact bit length `bits` (1..BN_MAX_BITS) */
static int lab_make_bigint_bits(BigInt *out, size_t bits, uint64_t *rng, int make_odd) {
    bn_zero(out);
    if (bits == 0U) return 1;
    if (bits > (size_t)BN_MAX_BITS) return 0;
    size_t limbs = (bits + 31U) / 32U;
    if (limbs > (size_t)BN_MAX_LIMBS) return 0;
    for (size_t i = 0; i < limbs; i++) {
        out->limbs[i] = (uint32_t)(lab_rng_next(rng) & 0xFFFFFFFFULL);
    }
    size_t top_bits = bits % 32U;
    if (top_bits == 0U) {
        out->limbs[limbs - 1U] |= 0x80000000U;
    } else {
        uint32_t mask = (1U << top_bits) - 1U;
        out->limbs[limbs - 1U] = (out->limbs[limbs - 1U] & mask) | (1U << (top_bits - 1U));
    }
    if (make_odd) out->limbs[0] |= 1U;
    out->len = limbs;
    out->sign = 1;
    return 1;
}

static uint64_t lab_dbl_bits(double x) {
    uint64_t u = 0ULL;
    memcpy(&u, &x, sizeof(u));
    return u;
}

static const char *bn_status_name(BnStatus st) {
    switch (st) {
        case BN_OK: return "BN_OK";
        case BN_ERR_DIV_ZERO: return "BN_ERR_DIV_ZERO";
        case BN_ERR_OVERFLOW: return "BN_ERR_OVERFLOW";
        case BN_ERR_INVALID: return "BN_ERR_INVALID";
        case BN_ERR_BUDGET: return "BN_ERR_BUDGET";
        default: return "BN_ERR_UNKNOWN";
    }
}

/* =========================================================================
 * LAB-S3: Instrumentation Overhead Measurement (Telemetry OFF vs ON)
 * ========================================================================= */
static void lab_stage3_overhead(void) {
    printf("\n=== LAB-S3: INSTRUMENTATION OVERHEAD (PERF OFF vs ON) ===\n");
    CalcResult *r = (CalcResult *)calloc(1U, sizeof(CalcResult));
    if (!r) {
        lab_check("S3-ALLOC", 0, "calloc CalcResult failed");
        return;
    }
    static const char *light_exprs[4] = {
        "1/3 + 1/6",
        "0.1 + 0.2",
        "123456 * 789012 - 42",
        "(17/19) / (23/29)"
    };
    const int light_iters = 4000;
    const int heavy_iters = 20;

    /* Warmup */
    for (int i = 0; i < 100; i++) calc_evaluate(light_exprs[i & 3], r);

    /* Light workload OFF */
    fv_perf_reset();
    fv_perf_set_enabled(0);
    uint64_t t0 = fv_perf_now_ns();
    for (int i = 0; i < light_iters; i++) {
        calc_evaluate(light_exprs[i & 3], r);
    }
    uint64_t light_off_ns = fv_perf_now_ns() - t0;

    /* Light workload ON */
    fv_perf_reset();
    fv_perf_set_enabled(1);
    t0 = fv_perf_now_ns();
    for (int i = 0; i < light_iters; i++) {
        calc_evaluate(light_exprs[i & 3], r);
    }
    uint64_t light_on_ns = fv_perf_now_ns() - t0;

    /* Heavy workload OFF */
    fv_perf_reset();
    fv_perf_set_enabled(0);
    t0 = fv_perf_now_ns();
    for (int i = 0; i < heavy_iters; i++) {
        calc_evaluate("(1 + 1/1000000007)^60", r);
    }
    uint64_t heavy_off_ns = fv_perf_now_ns() - t0;

    /* Heavy workload ON */
    fv_perf_reset();
    fv_perf_set_enabled(1);
    t0 = fv_perf_now_ns();
    for (int i = 0; i < heavy_iters; i++) {
        calc_evaluate("(1 + 1/1000000007)^60", r);
    }
    uint64_t heavy_on_ns = fv_perf_now_ns() - t0;

    double light_delta_pct = light_off_ns > 0U
        ? 100.0 * ((double)light_on_ns - (double)light_off_ns) / (double)light_off_ns
        : 0.0;
    double heavy_delta_pct = heavy_off_ns > 0U
        ? 100.0 * ((double)heavy_on_ns - (double)heavy_off_ns) / (double)heavy_off_ns
        : 0.0;

    printf("OVERHEAD_LIGHT: iters=%d off_ms=%.3f on_ms=%.3f delta_pct=%+.2f%% ns_per_eval_off=%.1f ns_per_eval_on=%.1f\n",
           light_iters, (double)light_off_ns / 1e6, (double)light_on_ns / 1e6, light_delta_pct,
           (double)light_off_ns / (double)light_iters, (double)light_on_ns / (double)light_iters);
    printf("OVERHEAD_HEAVY: iters=%d off_ms=%.3f on_ms=%.3f delta_pct=%+.2f%% ms_per_eval_off=%.3f ms_per_eval_on=%.3f\n",
           heavy_iters, (double)heavy_off_ns / 1e6, (double)heavy_on_ns / 1e6, heavy_delta_pct,
           (double)heavy_off_ns / (1e6 * (double)heavy_iters),
           (double)heavy_on_ns / (1e6 * (double)heavy_iters));

    lab_check("S3-OVERHEAD-MEASURED", light_off_ns > 0U && light_on_ns > 0U && heavy_off_ns > 0U && heavy_on_ns > 0U,
              "Overhead timings must be positive");
    free(r);
}

/* =========================================================================
 * LAB-S3B: Latency Statistics Unit & OOM Fault-Injection Verification
 * ========================================================================= */
static void lab_stage3b_latency_unit(void) {
    printf("\n=== LAB-S3B: LATENCY STATISTICS UNIT & OOM HARDENING ===\n");
    FvLatencySummary s;

    /* 1. Empty & Invalid Inputs */
    FvLatencyStatus st_empty = fv_perf_compute_latency(NULL, 0U, &s);
    lab_check("S3B-EMPTY", st_empty == FV_LATENCY_EMPTY && s.status == FV_LATENCY_EMPTY && s.count == 0U,
              "n=0 must return FV_LATENCY_EMPTY");
    FvLatencyStatus st_null = fv_perf_compute_latency(NULL, 5U, &s);
    lab_check("S3B-NULL-SAMPLES", st_null == FV_LATENCY_INVALID_INPUT && s.status == FV_LATENCY_INVALID_INPUT,
              "NULL samples with n>0 must return FV_LATENCY_INVALID_INPUT");
    FvLatencyStatus st_out = fv_perf_compute_latency(NULL, 0U, NULL);
    lab_check("S3B-NULL-OUT", st_out == FV_LATENCY_INVALID_INPUT,
              "NULL out must return FV_LATENCY_INVALID_INPUT");

    /* 2. Single sample (n=1) */
    uint64_t one[1] = { 12345ULL };
    FvLatencyStatus st1 = fv_perf_compute_latency(one, 1U, &s);
    int ok1 = (st1 == FV_LATENCY_OK && s.count == 1U &&
               fabs(s.min_us - 12.345) < 1e-9 && fabs(s.max_us - 12.345) < 1e-9 &&
               fabs(s.median_us - 12.345) < 1e-9 && fabs(s.mean_us - 12.345) < 1e-9 &&
               fabs(s.p90_us - 12.345) < 1e-9 && fabs(s.p95_us - 12.345) < 1e-9 &&
               fabs(s.p99_us - 12.345) < 1e-9 && fabs(s.total_ms - 0.012345) < 1e-12);
    lab_check("S3B-SINGLE", ok1, "n=1 latency stats exact match");

    /* 3. Identical values (n=50) */
    uint64_t same[50];
    for (size_t i = 0; i < 50U; i++) same[i] = 50000ULL;
    FvLatencyStatus st_same = fv_perf_compute_latency(same, 50U, &s);
    int ok_same = (st_same == FV_LATENCY_OK && s.count == 50U &&
                   fabs(s.min_us - 50.0) < 1e-9 && fabs(s.median_us - 50.0) < 1e-9 &&
                   fabs(s.mean_us - 50.0) < 1e-9 && fabs(s.p90_us - 50.0) < 1e-9 &&
                   fabs(s.p95_us - 50.0) < 1e-9 && fabs(s.p99_us - 50.0) < 1e-9 &&
                   fabs(s.max_us - 50.0) < 1e-9 && fabs(s.total_ms - 2.5) < 1e-9);
    lab_check("S3B-IDENTICAL", ok_same, "n=50 identical values exact match");

    /* 4. Ascending & Descending 1..100 us (cross-checked by Python oracle) */
    uint64_t asc[100], desc[100];
    for (size_t i = 0; i < 100U; i++) {
        asc[i] = (uint64_t)(i + 1U) * 1000ULL;
        desc[i] = (uint64_t)(100U - i) * 1000ULL;
    }
    FvLatencySummary s_asc, s_desc;
    FvLatencyStatus st_asc = fv_perf_compute_latency(asc, 100U, &s_asc);
    FvLatencyStatus st_desc = fv_perf_compute_latency(desc, 100U, &s_desc);
    int ok_ad = (st_asc == FV_LATENCY_OK && st_desc == FV_LATENCY_OK &&
                 fabs(s_asc.min_us - 1.0) < 1e-9 && fabs(s_asc.median_us - 50.5) < 1e-9 &&
                 fabs(s_asc.mean_us - 50.5) < 1e-9 && fabs(s_asc.p90_us - 90.1) < 1e-9 &&
                 fabs(s_asc.p95_us - 95.05) < 1e-9 && fabs(s_asc.p99_us - 99.01) < 1e-9 &&
                 fabs(s_asc.max_us - 100.0) < 1e-9 && fabs(s_asc.total_ms - 5.05) < 1e-9 &&
                 fabs(s_asc.median_us - s_desc.median_us) < 1e-9 &&
                 fabs(s_asc.p90_us - s_desc.p90_us) < 1e-9 &&
                 fabs(s_asc.p95_us - s_desc.p95_us) < 1e-9 &&
                 fabs(s_asc.p99_us - s_desc.p99_us) < 1e-9);
    lab_check("S3B-ASC-DESC-100", ok_ad, "Ascending/descending 1..100 exact percentile match");
    printf("LAT_VEC|ASC_100|min=%.6f|med=%.6f|mean=%.6f|p90=%.6f|p95=%.6f|p99=%.6f|max=%.6f|total_ms=%.6f\n",
           s_asc.min_us, s_asc.median_us, s_asc.mean_us, s_asc.p90_us, s_asc.p95_us, s_asc.p99_us, s_asc.max_us, s_asc.total_ms);

    /* 5. Duplicates vector (n=10, shuffled) */
    uint64_t dup[10] = { 100000ULL, 10000ULL, 20000ULL, 100000ULL, 50000ULL, 20000ULL, 100000ULL, 10000ULL, 100000ULL, 20000ULL };
    FvLatencyStatus st_dup = fv_perf_compute_latency(dup, 10U, &s);
    int ok_dup = (st_dup == FV_LATENCY_OK &&
                  fabs(s.min_us - 10.0) < 1e-9 && fabs(s.median_us - 35.0) < 1e-9 &&
                  fabs(s.mean_us - 53.0) < 1e-9 && fabs(s.p90_us - 100.0) < 1e-9 &&
                  fabs(s.p95_us - 100.0) < 1e-9 && fabs(s.p99_us - 100.0) < 1e-9 &&
                  fabs(s.max_us - 100.0) < 1e-9 && fabs(s.total_ms - 0.53) < 1e-9);
    lab_check("S3B-DUP-10", ok_dup, "Duplicate sample vector exact percentile match");
    printf("LAT_VEC|DUP_10|min=%.6f|med=%.6f|mean=%.6f|p90=%.6f|p95=%.6f|p99=%.6f|max=%.6f|total_ms=%.6f\n",
           s.min_us, s.median_us, s.mean_us, s.p90_us, s.p95_us, s.p99_us, s.max_us, s.total_ms);

    /* 6. Stack vs Heap Boundary: n=256, n=257, n=1000, n=10000 */
    uint64_t *big = (uint64_t *)malloc(10000U * sizeof(uint64_t));
    if (big) {
        for (size_t i = 0; i < 10000U; i++) big[i] = (uint64_t)((i * 37U) % 10000U + 1U) * 1000ULL;
        static const size_t ns[4] = { 256U, 257U, 1000U, 10000U };
        for (size_t k = 0; k < 4U; k++) {
            FvLatencyStatus stk = fv_perf_compute_latency(big, ns[k], &s);
            int mono = (stk == FV_LATENCY_OK && s.count == ns[k] &&
                        s.min_us <= s.median_us && s.median_us <= s.p90_us &&
                        s.p90_us <= s.p95_us && s.p95_us <= s.p99_us && s.p99_us <= s.max_us &&
                        s.total_ms > 0.0 && s.ops_per_sec > 0.0);
            lab_check("S3B-BOUNDARY-N", mono, "Stack/heap boundary n=256/257/1000/10000 monotonic & OK");
            printf("LAT_BOUNDARY|n=%zu|status=%s|min=%.2f|med=%.2f|mean=%.2f|p90=%.2f|p95=%.2f|p99=%.2f|max=%.2f|total_ms=%.3f\n",
                   ns[k], fv_perf_latency_status_name(stk),
                   s.min_us, s.median_us, s.mean_us, s.p90_us, s.p95_us, s.p99_us, s.max_us, s.total_ms);
        }
#ifdef FV_ENABLE_FAULT_INJECTION
        uint64_t oom_before = g_fv_perf.oom_count;
        fv_fault_reset();
        g_fv_fault.fail_alloc_at = 1;
        FvLatencyStatus st_oom = fv_perf_compute_latency(big, 300U, &s);
        fv_fault_reset();
        int oom_ok = (st_oom == FV_LATENCY_ALLOCATION_FAILED &&
                      s.status == FV_LATENCY_ALLOCATION_FAILED &&
                      s.count == 0U &&
                      g_fv_perf.oom_count == oom_before + 1U);
        lab_check("S3B-OOM-INJECT", oom_ok, "n>256 OOM must return FV_LATENCY_ALLOCATION_FAILED and increment oom_count");
        printf("LAT_OOM_INJECT|n=300|status=%s|oom_delta=%" PRIu64 "|verdict=%s\n",
               fv_perf_latency_status_name(st_oom), g_fv_perf.oom_count - oom_before, oom_ok ? "PASS" : "FAIL");
#else
        printf("LAT_OOM_INJECT|skipped=standard_build_no_fi_run_sanitizer_fi_build\n");
#endif
        free(big);
    } else {
        lab_check("S3B-ALLOC", 0, "Failed to allocate 10000-sample test array");
    }
}

/* =========================================================================
 * LAB-S3C: Expanded Telemetry Overhead Matrix (7 Workload Classes)
 * ========================================================================= */
static void lab_stage3c_overhead_matrix(void) {
    printf("\n=== LAB-S3C: EXPANDED TELEMETRY OVERHEAD MATRIX (7 WORKLOADS) ===\n");
    printf("HEADER: OVERHEAD_MAT|workload|iters|off_ms|on_ms|delta_pct|per_op_off_us|per_op_on_us\n");

    CalcResult *r = (CalcResult *)calloc(1U, sizeof(CalcResult));
    BigInt *ba = (BigInt *)calloc(1U, sizeof(BigInt));
    BigInt *bb = (BigInt *)calloc(1U, sizeof(BigInt));
    BigInt *bc = (BigInt *)calloc(1U, sizeof(BigInt));
    BigRat *ra = (BigRat *)calloc(1U, sizeof(BigRat));
    BigRat *rb = (BigRat *)calloc(1U, sizeof(BigRat));
    BigRat *rc = (BigRat *)calloc(1U, sizeof(BigRat));
    SessionStore *store = (SessionStore *)calloc(1U, sizeof(SessionStore));
    if (!r || !ba || !bb || !bc || !ra || !rb || !rc || !store) {
        lab_check("S3C-ALLOC", 0, "Allocation failed in S3C");
        free(r); free(ba); free(bb); free(bc); free(ra); free(rb); free(rc); free(store);
        return;
    }
    session_store_init(store, NULL);
    int created = 0, inv = 0;
    CalcSession *sess = session_lookup_or_create(store, NULL, time(NULL), &created, &inv);
    calc_evaluate("1/3 + 1/6", r);
    if (sess) session_record_eval(store, sess, r);

    uint64_t rng = LAB_PRNG_SEED ^ 0x5343ULL;
    lab_make_bigint_bits(ba, 4096U, &rng, 1);
    lab_make_bigint_bits(bb, 4096U, &rng, 1);
    lab_make_bigint_bits(&ra->num, 1024U, &rng, 1);
    lab_make_bigint_bits(&ra->den, 1024U, &rng, 1);
    lab_make_bigint_bits(&rb->num, 1024U, &rng, 1);
    lab_make_bigint_bits(&rb->den, 1024U, &rng, 1);

    const char *req_root = "GET / HTTP/1.1\r\nHost: 127.0.0.1\r\n\r\n";

    for (int kind = 0; kind < 7; kind++) {
        const char *name = "";
        int iters = 0;
        uint64_t off_ns = 0U, on_ns = 0U;

        for (int pass = 0; pass < 2; pass++) {
            fv_perf_reset();
            fv_perf_set_enabled(pass);
            uint64_t t0 = fv_perf_now_ns();
            if (kind == 0) {
                name = "SMALL_EVAL"; iters = 2000;
                for (int i = 0; i < iters; i++) calc_evaluate("1/3 + 1/6", r);
            } else if (kind == 1) {
                name = "MEDIUM_EVAL"; iters = 400;
                for (int i = 0; i < iters; i++) calc_evaluate("(1+1/1000000007)^10 + 1/3", r);
            } else if (kind == 2) {
                name = "HUGE_BIGINT_MUL_4096B"; iters = 60;
                for (int i = 0; i < iters; i++) {
                    bn_budget_reset(BN_DEFAULT_WORK_BUDGET);
                    (void)bn_mul(bc, ba, bb);
                }
            } else if (kind == 3) {
                name = "HUGE_BIGRAT_ADD_1024B"; iters = 30;
                for (int i = 0; i < iters; i++) {
                    bn_budget_reset(BN_DEFAULT_WORK_BUDGET);
                    (void)rat_add(rc, ra, rb);
                }
            } else if (kind == 4) {
                name = "VNV_HEAVY_POW60"; iters = 20;
                for (int i = 0; i < iters; i++) calc_evaluate("(1 + 1/1000000007)^60", r);
            } else if (kind == 5) {
                name = "SSR_RENDER"; iters = 80;
                for (int i = 0; i < iters; i++) {
                    StrBuf sb;
                    sb_init(&sb);
                    if (sess) keys_render_ssr_page(sess, store, "vv", NULL, &sb);
                    sb_free(&sb);
                }
            } else {
                name = "HTTP_GET_ROOT"; iters = 80;
                for (int i = 0; i < iters; i++) {
                    HttpResponse resp;
                    http_handle_request(store, req_root, strlen(req_root), strlen(req_root), time(NULL), &resp);
                    sb_free(&resp.body);
                }
            }
            uint64_t dt = fv_perf_now_ns() - t0;
            if (pass == 0) off_ns = dt; else on_ns = dt;
        }
        double delta_pct = (off_ns > 0U) ? (100.0 * ((double)on_ns - (double)off_ns) / (double)off_ns) : 0.0;
        printf("OVERHEAD_MAT|%s|%d|%.3f|%.3f|%+.2f%%|%.2f|%.2f\n",
               name, iters, (double)off_ns / 1e6, (double)on_ns / 1e6, delta_pct,
               (double)off_ns / (1000.0 * (double)iters),
               (double)on_ns / (1000.0 * (double)iters));
        lab_check("S3C-OVERHEAD-ROW", off_ns > 0U && on_ns > 0U, name);
    }

    fv_perf_set_enabled(1);
    session_store_free(store);
    free(store); free(rc); free(rb); free(ra); free(bc); free(bb); free(ba); free(r);
}

/* =========================================================================
 * LAB-S4: BigInt Limit & Scaling Benchmark (64..20,000 + 32,768 BLOCKED)
 * ========================================================================= */
static void print_bench_row(const char *cat, const char *op, size_t bits, const char *status,
                            size_t iters, const FvLatencySummary *lat, double bits_per_sec,
                            const FvOsSnapshot *os) {
    printf("BENCH|%s|%s|%zu|%s|%zu|%.3f|%.3f|%.3f|%.3f|%.3f|%.3f|%.3f|%.1f|%.0f|%ld|%ld\n",
           cat, op, bits, status, iters,
           lat->min_us, lat->median_us, lat->mean_us,
           lat->p90_us, lat->p95_us, lat->p99_us, lat->max_us,
           lat->ops_per_sec, bits_per_sec,
           os->has_rss ? os->rss_kb : -1L,
           os->has_peak_rss ? os->peak_rss_kb : -1L);
}

static void lab_stage4_bigint(void) {
    printf("\n=== LAB-S4: BIGINT SCALING & LIMITS (64..20000 PASS, 32768 FAIL-CLOSED) ===\n");
    printf("HEADER: BENCH|cat|op|bits|status|iters|min_us|med_us|mean_us|p90_us|p95_us|p99_us|max_us|ops_s|bits_s|rss_kb|peak_rss_kb\n");

    static const size_t bit_sizes[] = { 64U, 128U, 256U, 512U, 1024U, 2048U, 4096U, 8192U, 16384U, 20000U, 32768U };
    const size_t n_sizes = sizeof(bit_sizes) / sizeof(bit_sizes[0]);
    uint64_t rng = LAB_PRNG_SEED;

    BigInt *a = (BigInt *)calloc(1U, sizeof(BigInt));
    BigInt *b = (BigInt *)calloc(1U, sizeof(BigInt));
    BigInt *c = (BigInt *)calloc(1U, sizeof(BigInt));
    BigInt *q = (BigInt *)calloc(1U, sizeof(BigInt));
    BigInt *rem = (BigInt *)calloc(1U, sizeof(BigInt));
    BigInt *chk = (BigInt *)calloc(1U, sizeof(BigInt));
    char *dec_buf = (char *)malloc(8192U);
    uint64_t *samples = (uint64_t *)malloc(256U * sizeof(uint64_t));
    if (!a || !b || !c || !q || !rem || !chk || !dec_buf || !samples) {
        lab_check("S4-ALLOC", 0, "Allocation failure in stage 4");
        free(a); free(b); free(c); free(q); free(rem); free(chk); free(dec_buf); free(samples);
        return;
    }

    double add_med[11] = {0}, mul_med[11] = {0}, div_med[11] = {0}, gcd_med[11] = {0};

    for (size_t si = 0; si < n_sizes; si++) {
        size_t bits = bit_sizes[si];
        FvOsSnapshot os;
        if (bits > (size_t)BN_MAX_BITS) {
            /* Verify 32,768-bit Fail-Closed BLOCKED cleanly via bn_pow_u32(2, 32767) and decimal string */
            BigInt two;
            bn_from_u64(&two, 2ULL);
            bn_budget_reset(BN_DEFAULT_WORK_BUDGET);
            uint64_t t0 = fv_perf_now_ns();
            BnStatus st_pow = bn_pow_u32(c, &two, (uint32_t)(bits - 1U));
            uint64_t dt = fv_perf_now_ns() - t0;
            samples[0] = dt;
            FvLatencySummary lat;
            fv_perf_compute_latency(samples, 1U, &lat);
            fv_perf_sample_os(&os);
            int blocked_ok = (st_pow == BN_ERR_OVERFLOW);
            if (blocked_ok) g_lab_blocked++;
            lab_check("S4-32768-BLOCKED", blocked_ok, "32768-bit BigInt must fail-closed with BN_ERR_OVERFLOW");
            print_bench_row("BIGINT", "pow2_limit_probe", bits, blocked_ok ? "BLOCKED" : "FAIL",
                            1U, &lat, 0.0, &os);
            continue;
        }

        size_t iters_fast = (bits <= 1024U) ? 200U : (bits <= 4096U ? 80U : 25U);
        size_t iters_slow = (bits <= 512U) ? 100U : (bits <= 2048U ? 30U : (bits <= 8192U ? 10U : 5U));

        /* 1. bn_add & bn_sub (for bits==20000, use 19999-bit operands so sum stays <=20000 bits!) */
        size_t add_bits = (bits == (size_t)BN_MAX_BITS) ? (bits - 1U) : bits;
        lab_make_bigint_bits(a, add_bits, &rng, 1);
        lab_make_bigint_bits(b, add_bits, &rng, 1);
        BnStatus st = BN_OK;
        for (size_t it = 0; it < iters_fast; it++) {
            bn_budget_reset(BN_DEFAULT_WORK_BUDGET);
            uint64_t t0 = fv_perf_now_ns();
            st = bn_add(c, a, b);
            uint64_t t1 = fv_perf_now_ns();
            samples[it] = t1 - t0;
            if (st != BN_OK) break;
        }
        FvLatencySummary lat;
        fv_perf_compute_latency(samples, iters_fast, &lat);
        fv_perf_sample_os(&os);
        add_med[si] = lat.median_us;
        /* Verify algebraic inverse (a + b) - b == a */
        bn_budget_reset(BN_DEFAULT_WORK_BUDGET);
        BnStatus st_inv = (st == BN_OK) ? bn_sub(chk, c, b) : st;
        int add_ok = (st == BN_OK && st_inv == BN_OK && bn_cmp(chk, a) == 0);
        lab_check("S4-BN-ADD", add_ok, "bn_add inverse check failed");
        print_bench_row("BIGINT", "bn_add", bits, add_ok ? "PASS" : bn_status_name(st),
                        iters_fast, &lat, (double)add_bits * lat.ops_per_sec, &os);

        for (size_t it = 0; it < iters_fast; it++) {
            bn_budget_reset(BN_DEFAULT_WORK_BUDGET);
            uint64_t t0 = fv_perf_now_ns();
            st = bn_sub(c, a, b);
            uint64_t t1 = fv_perf_now_ns();
            samples[it] = t1 - t0;
            if (st != BN_OK) break;
        }
        fv_perf_compute_latency(samples, iters_fast, &lat);
        fv_perf_sample_os(&os);
        lab_check("S4-BN-SUB", st == BN_OK, "bn_sub failed");
        print_bench_row("BIGINT", "bn_sub", bits, st == BN_OK ? "PASS" : bn_status_name(st),
                        iters_fast, &lat, (double)add_bits * lat.ops_per_sec, &os);

        /* 2. bn_mul: operand size = bits/2 x bits/2 => product has <= bits bits (fits up to 20000b!) */
        size_t mul_op_bits = bits / 2U;
        lab_make_bigint_bits(a, mul_op_bits, &rng, 1);
        lab_make_bigint_bits(b, mul_op_bits, &rng, 1);
        for (size_t it = 0; it < iters_slow; it++) {
            bn_budget_reset(BN_DEFAULT_WORK_BUDGET);
            uint64_t t0 = fv_perf_now_ns();
            st = bn_mul(c, a, b);
            uint64_t t1 = fv_perf_now_ns();
            samples[it] = t1 - t0;
            if (st != BN_OK) break;
        }
        fv_perf_compute_latency(samples, iters_slow, &lat);
        fv_perf_sample_os(&os);
        mul_med[si] = lat.median_us;
        lab_check("S4-BN-MUL", st == BN_OK, "bn_mul failed");
        print_bench_row("BIGINT", "bn_mul(half*half)", bits, st == BN_OK ? "PASS" : bn_status_name(st),
                        iters_slow, &lat, (double)bits * lat.ops_per_sec, &os);

        /* 3. bn_divmod: dividend = bits, divisor = bits/2; verify q*b + r == a */
        lab_make_bigint_bits(a, bits, &rng, 1);
        lab_make_bigint_bits(b, bits / 2U, &rng, 1);
        for (size_t it = 0; it < iters_slow; it++) {
            bn_budget_reset(BN_DEFAULT_WORK_BUDGET);
            uint64_t t0 = fv_perf_now_ns();
            st = bn_divmod(q, rem, a, b);
            uint64_t t1 = fv_perf_now_ns();
            samples[it] = t1 - t0;
            if (st != BN_OK) break;
        }
        fv_perf_compute_latency(samples, iters_slow, &lat);
        fv_perf_sample_os(&os);
        div_med[si] = lat.median_us;
        int div_ok = 0;
        if (st == BN_OK) {
            bn_budget_reset(BN_DEFAULT_WORK_BUDGET);
            if (bn_mul(chk, q, b) == BN_OK && bn_add(chk, chk, rem) == BN_OK) {
                div_ok = (bn_cmp(chk, a) == 0 && bn_cmp_abs(rem, b) < 0);
            }
        }
        lab_check("S4-BN-DIVMOD", div_ok, "bn_divmod q*b+r==a failed");
        print_bench_row("BIGINT", "bn_divmod", bits, div_ok ? "PASS" : bn_status_name(st),
                        iters_slow, &lat, (double)bits * lat.ops_per_sec, &os);

        /* 4. bn_gcd: two random `bits`-bit odd integers */
        lab_make_bigint_bits(a, bits, &rng, 1);
        lab_make_bigint_bits(b, bits, &rng, 1);
        size_t gcd_iters = (bits <= 1024U) ? 40U : (bits <= 4096U ? 10U : 3U);
        size_t gcd_done = 0U;
        for (size_t it = 0; it < gcd_iters; it++) {
            bn_budget_reset(BN_DEFAULT_WORK_BUDGET);
            uint64_t t0 = fv_perf_now_ns();
            st = bn_gcd(c, a, b);
            uint64_t t1 = fv_perf_now_ns();
            samples[it] = t1 - t0;
            gcd_done++;
            if (st != BN_OK) break;
        }
        fv_perf_compute_latency(samples, gcd_done, &lat);
        fv_perf_sample_os(&os);
        gcd_med[si] = (st == BN_OK) ? lat.median_us : -1.0;
        if (st == BN_ERR_BUDGET) {
            g_lab_blocked++;
            print_bench_row("BIGINT", "bn_gcd", bits, "BLOCKED_BUDGET", gcd_done, &lat, 0.0, &os);
        } else {
            int gcd_ok = (st == BN_OK && c->sign == 1);
            lab_check("S4-BN-GCD", gcd_ok, "bn_gcd failed");
            print_bench_row("BIGINT", "bn_gcd", bits, gcd_ok ? "PASS" : bn_status_name(st),
                            gcd_done, &lat, (double)bits * lat.ops_per_sec, &os);
        }

        /* 5. bn_to_dec_str */
        lab_make_bigint_bits(a, bits, &rng, 1);
        size_t dec_iters = (bits <= 1024U) ? 40U : (bits <= 4096U ? 10U : 3U);
        for (size_t it = 0; it < dec_iters; it++) {
            bn_budget_reset(BN_DEFAULT_WORK_BUDGET);
            uint64_t t0 = fv_perf_now_ns();
            st = bn_to_dec_str(a, dec_buf, 8192U);
            uint64_t t1 = fv_perf_now_ns();
            samples[it] = t1 - t0;
            if (st != BN_OK) break;
        }
        fv_perf_compute_latency(samples, dec_iters, &lat);
        fv_perf_sample_os(&os);
        lab_check("S4-BN-DECSTR", st == BN_OK, "bn_to_dec_str failed");
        print_bench_row("BIGINT", "bn_to_dec_str", bits, st == BN_OK ? "PASS" : bn_status_name(st),
                        dec_iters, &lat, (double)bits * lat.ops_per_sec, &os);
    }

    /* Scaling ratios (2x, 4x, 8x from 1024b -> 2048b -> 4096b -> 8192b) */
    printf("SCALING_BIGINT (base=1024b): mul 2x=%.2f 4x=%.2f 8x=%.2f | div 2x=%.2f 4x=%.2f 8x=%.2f | add 2x=%.2f 4x=%.2f 8x=%.2f | gcd 2x=%.2f 4x=%.2f 8x=%.2f\n",
           mul_med[4] > 0 ? mul_med[5] / mul_med[4] : 0.0,
           mul_med[4] > 0 ? mul_med[6] / mul_med[4] : 0.0,
           mul_med[4] > 0 ? mul_med[7] / mul_med[4] : 0.0,
           div_med[4] > 0 ? div_med[5] / div_med[4] : 0.0,
           div_med[4] > 0 ? div_med[6] / div_med[4] : 0.0,
           div_med[4] > 0 ? div_med[7] / div_med[4] : 0.0,
           add_med[4] > 0 ? add_med[5] / add_med[4] : 0.0,
           add_med[4] > 0 ? add_med[6] / add_med[4] : 0.0,
           add_med[4] > 0 ? add_med[7] / add_med[4] : 0.0,
           (gcd_med[4] > 0 && gcd_med[5] > 0) ? gcd_med[5] / gcd_med[4] : -1.0,
           (gcd_med[4] > 0 && gcd_med[6] > 0) ? gcd_med[6] / gcd_med[4] : -1.0,
           (gcd_med[4] > 0 && gcd_med[7] > 0) ? gcd_med[7] / gcd_med[4] : -1.0);

    /* Sign / Zero / Boundary checks */
    {
        BigInt z, neg1, pos1, out;
        bn_zero(&z);
        bn_from_i64(&neg1, -1LL);
        bn_from_i64(&pos1, 1LL);
        bn_budget_reset(BN_DEFAULT_WORK_BUDGET);
        lab_check("S4-SIGN-ZERO-ADD", bn_add(&out, &neg1, &pos1) == BN_OK && bn_is_zero(&out), "-1 + 1 == 0");
        lab_check("S4-SIGN-DIVZERO", bn_divmod(&out, NULL, &pos1, &z) == BN_ERR_DIV_ZERO, "div by zero blocked");
        lab_check("S4-SIGN-MUL-NEG", bn_mul(&out, &neg1, &neg1) == BN_OK && bn_cmp(&out, &pos1) == 0, "(-1)*(-1)==1");
    }

    free(a); free(b); free(c); free(q); free(rem); free(chk); free(dec_buf); free(samples);
}

/* =========================================================================
 * LAB-S5: BigRat Limits, Scaling, Common-Factor & Asymmetry Stress
 * ========================================================================= */
static void lab_stage5_bigrat(void) {
    printf("\n=== LAB-S5: BIGRAT SCALING, GCD REDUCTION & EDGE STRESS ===\n");
    printf("HEADER: BENCH|cat|op|bits|status|iters|min_us|med_us|mean_us|p90_us|p95_us|p99_us|max_us|ops_s|bits_s|rss_kb|peak_rss_kb\n");

    BigRat *ra = (BigRat *)calloc(1U, sizeof(BigRat));
    BigRat *rb = (BigRat *)calloc(1U, sizeof(BigRat));
    BigRat *rc = (BigRat *)calloc(1U, sizeof(BigRat));
    BigInt *n1 = (BigInt *)calloc(1U, sizeof(BigInt));
    BigInt *d1 = (BigInt *)calloc(1U, sizeof(BigInt));
    BigInt *n2 = (BigInt *)calloc(1U, sizeof(BigInt));
    BigInt *d2 = (BigInt *)calloc(1U, sizeof(BigInt));
    RatDecimalInfo *dec = (RatDecimalInfo *)calloc(1U, sizeof(RatDecimalInfo));
    char *fbuf = (char *)malloc(8192U);
    uint64_t *samples = (uint64_t *)malloc(128U * sizeof(uint64_t));
    if (!ra || !rb || !rc || !n1 || !d1 || !n2 || !d2 || !dec || !fbuf || !samples) {
        lab_check("S5-ALLOC", 0, "Allocation failure in stage 5");
        free(ra); free(rb); free(rc); free(n1); free(d1); free(n2); free(d2); free(dec); free(fbuf); free(samples);
        return;
    }

    uint64_t rng = LAB_PRNG_SEED ^ 0xA5A5A5A5ULL;
    static const size_t rat_bits[] = { 128U, 512U, 1024U, 2048U, 4096U, 8192U };
    for (size_t i = 0; i < sizeof(rat_bits) / sizeof(rat_bits[0]); i++) {
        size_t bits = rat_bits[i];
        size_t iters = (bits <= 512U) ? 40U : (bits <= 2048U ? 12U : 4U);
        lab_make_bigint_bits(n1, bits, &rng, 1);
        lab_make_bigint_bits(d1, bits, &rng, 1);
        lab_make_bigint_bits(n2, bits, &rng, 1);
        lab_make_bigint_bits(d2, bits, &rng, 1);
        bn_budget_reset(BN_DEFAULT_WORK_BUDGET);
        BnStatus mk1 = rat_make(ra, n1, d1);
        BnStatus mk2 = rat_make(rb, n2, d2);
        if (mk1 != BN_OK || mk2 != BN_OK) {
            printf("BENCH|BIGRAT|rat_setup|%zu|%s|1|0|0|0|0|0|0|0|0|0|-1|-1\n",
                   bits, bn_status_name(mk1 != BN_OK ? mk1 : mk2));
            continue;
        }

        FvLatencySummary lat;
        FvOsSnapshot os;
        BnStatus st = BN_OK;
        size_t done = 0U;

        /* rat_add (disjoint denominators) */
        for (size_t it = 0; it < iters; it++) {
            bn_budget_reset(BN_DEFAULT_WORK_BUDGET);
            uint64_t t0 = fv_perf_now_ns();
            st = rat_add(rc, ra, rb);
            uint64_t t1 = fv_perf_now_ns();
            samples[it] = t1 - t0;
            done++;
            if (st != BN_OK) break;
        }
        fv_perf_compute_latency(samples, done, &lat);
        fv_perf_sample_os(&os);
        print_bench_row("BIGRAT", "rat_add_disjoint", bits, st == BN_OK ? "PASS" : bn_status_name(st),
                        done, &lat, (double)bits * lat.ops_per_sec, &os);

        /* rat_sub (disjoint denominators) */
        done = 0U;
        for (size_t it = 0; it < iters; it++) {
            bn_budget_reset(BN_DEFAULT_WORK_BUDGET);
            uint64_t t0 = fv_perf_now_ns();
            st = rat_sub(rc, ra, rb);
            uint64_t t1 = fv_perf_now_ns();
            samples[it] = t1 - t0;
            done++;
            if (st != BN_OK) break;
        }
        fv_perf_compute_latency(samples, done, &lat);
        fv_perf_sample_os(&os);
        print_bench_row("BIGRAT", "rat_sub_disjoint", bits, st == BN_OK ? "PASS" : bn_status_name(st),
                        done, &lat, (double)bits * lat.ops_per_sec, &os);

        /* rat_mul */
        done = 0U;
        for (size_t it = 0; it < iters; it++) {
            bn_budget_reset(BN_DEFAULT_WORK_BUDGET);
            uint64_t t0 = fv_perf_now_ns();
            st = rat_mul(rc, ra, rb);
            uint64_t t1 = fv_perf_now_ns();
            samples[it] = t1 - t0;
            done++;
            if (st != BN_OK) break;
        }
        fv_perf_compute_latency(samples, done, &lat);
        fv_perf_sample_os(&os);
        print_bench_row("BIGRAT", "rat_mul", bits, st == BN_OK ? "PASS" : bn_status_name(st),
                        done, &lat, (double)bits * lat.ops_per_sec, &os);

        /* rat_div */
        done = 0U;
        for (size_t it = 0; it < iters; it++) {
            bn_budget_reset(BN_DEFAULT_WORK_BUDGET);
            uint64_t t0 = fv_perf_now_ns();
            st = rat_div(rc, ra, rb);
            uint64_t t1 = fv_perf_now_ns();
            samples[it] = t1 - t0;
            done++;
            if (st != BN_OK) break;
        }
        fv_perf_compute_latency(samples, done, &lat);
        fv_perf_sample_os(&os);
        print_bench_row("BIGRAT", "rat_div", bits, st == BN_OK ? "PASS" : bn_status_name(st),
                        done, &lat, (double)bits * lat.ops_per_sec, &os);

        /* rat_cmp */
        int cmp_res = 0;
        for (size_t it = 0; it < iters; it++) {
            bn_budget_reset(BN_DEFAULT_WORK_BUDGET);
            uint64_t t0 = fv_perf_now_ns();
            cmp_res = rat_cmp(ra, rb);
            uint64_t t1 = fv_perf_now_ns();
            samples[it] = t1 - t0;
        }
        (void)cmp_res;
        fv_perf_compute_latency(samples, iters, &lat);
        fv_perf_sample_os(&os);
        print_bench_row("BIGRAT", "rat_cmp", bits, "PASS", iters, &lat, (double)bits * lat.ops_per_sec, &os);

        /* rat_to_double */
        double dv = 0.0;
        for (size_t it = 0; it < iters; it++) {
            bn_budget_reset(BN_DEFAULT_WORK_BUDGET);
            uint64_t t0 = fv_perf_now_ns();
            dv = rat_to_double(ra);
            uint64_t t1 = fv_perf_now_ns();
            samples[it] = t1 - t0;
        }
        fv_perf_compute_latency(samples, iters, &lat);
        fv_perf_sample_os(&os);
        lab_check("S5-RAT-TO-DBL", isfinite(dv) && dv > 0.0, "rat_to_double finite positive");
        print_bench_row("BIGRAT", "rat_to_double", bits, "PASS", iters, &lat, (double)bits * lat.ops_per_sec, &os);

        /* rat_to_decimal_info */
        for (size_t it = 0; it < (iters > 5U ? 5U : iters); it++) {
            bn_budget_reset(BN_DEFAULT_WORK_BUDGET);
            uint64_t t0 = fv_perf_now_ns();
            st = rat_to_decimal_info(ra, 30U, dec);
            uint64_t t1 = fv_perf_now_ns();
            samples[it] = t1 - t0;
            if (st != BN_OK) break;
        }
        fv_perf_compute_latency(samples, iters > 5U ? 5U : iters, &lat);
        fv_perf_sample_os(&os);
        print_bench_row("BIGRAT", "rat_to_decimal_info", bits, st == BN_OK ? "PASS" : bn_status_name(st),
                        iters > 5U ? 5U : iters, &lat, (double)bits * lat.ops_per_sec, &os);

        /* rat_to_frac_str */
        size_t f_iters = (iters > 5U ? 5U : iters);
        for (size_t it = 0; it < f_iters; it++) {
            bn_budget_reset(BN_DEFAULT_WORK_BUDGET);
            uint64_t t0 = fv_perf_now_ns();
            st = rat_to_frac_str(ra, fbuf, 8192U);
            uint64_t t1 = fv_perf_now_ns();
            samples[it] = t1 - t0;
            if (st != BN_OK) break;
        }
        fv_perf_compute_latency(samples, f_iters, &lat);
        fv_perf_sample_os(&os);
        print_bench_row("BIGRAT", "rat_to_frac_str", bits, st == BN_OK ? "PASS" : bn_status_name(st),
                        f_iters, &lat, (double)bits * lat.ops_per_sec, &os);
    }

    /* Probe shared-denominator rational addition at 4096b, 8192b, 10000b, 12000b, 15000b!
     * Mathematically a/D + b/D = (a+b)/D fits cleanly within BN_MAX_BITS=20000 even for D=15000b,
     * so observing whether rat_add overflows or slows down exposes cross-multiplication weakness! */
    static const size_t shared_bits[] = { 4096U, 8192U, 10000U, 12000U, 15000U };
    for (size_t i = 0; i < sizeof(shared_bits) / sizeof(shared_bits[0]); i++) {
        size_t bits = shared_bits[i];
        BigInt two, one, three;
        bn_from_u64(&two, 2ULL);
        bn_from_u64(&one, 1ULL);
        bn_from_u64(&three, 3ULL);
        bn_budget_reset(BN_DEFAULT_WORK_BUDGET);
        /* D = 2^(bits-1) + 1 (exact bits-bit odd denominator) */
        bn_pow_u32(d1, &two, (uint32_t)(bits - 1U));
        bn_add(d1, d1, &one);
        ra->num = one; ra->den = *d1;
        rb->num = three; rb->den = *d1;
        FvOsSnapshot os;
        uint64_t t0 = fv_perf_now_ns();
        bn_budget_reset(BN_DEFAULT_WORK_BUDGET);
        BnStatus st = rat_add(rc, ra, rb);
        uint64_t t1 = fv_perf_now_ns();
        uint64_t work = bn_budget_used();
        samples[0] = t1 - t0;
        FvLatencySummary lat;
        fv_perf_compute_latency(samples, 1U, &lat);
        fv_perf_sample_os(&os);
        printf("PROBE_SHARED_DEN|bits=%zu|status=%s|us=%.2f|work=%" PRIu64 "|res_den_bits=%zu\n",
               bits, bn_status_name(st), lat.median_us, work,
               st == BN_OK ? bn_bit_length(&rc->den) : 0U);
    }

    /* Probe shared-factor rational addition: 1/(p^k) + 1/(p^(k+1)) where p=1000000007, k=300..400 */
    {
        BigInt p, pk, pk1, one;
        bn_from_u64(&p, 1000000007ULL);
        bn_from_u64(&one, 1ULL);
        static const uint32_t ks[] = { 100U, 200U, 350U, 450U };
        for (size_t i = 0; i < sizeof(ks) / sizeof(ks[0]); i++) {
            bn_budget_reset(BN_DEFAULT_WORK_BUDGET);
            BnStatus s1 = bn_pow_u32(&pk, &p, ks[i]);
            BnStatus s2 = bn_mul(&pk1, &pk, &p);
            if (s1 == BN_OK && s2 == BN_OK) {
                ra->num = one; ra->den = pk;
                rb->num = one; rb->den = pk1;
                bn_budget_reset(BN_DEFAULT_WORK_BUDGET);
                uint64_t t0 = fv_perf_now_ns();
                BnStatus st = rat_add(rc, ra, rb);
                uint64_t t1 = fv_perf_now_ns();
                printf("PROBE_COMMON_FACTOR|p^%u+p^%u|den_bits=%zu|status=%s|us=%.2f|work=%" PRIu64 "\n",
                       ks[i], ks[i] + 1U, bn_bit_length(&pk1), bn_status_name(st),
                       (double)(t1 - t0) / 1000.0, bn_budget_used());
            }
        }
    }

    /* Probe huge-denominator tiny rational & asymmetry (num=1, den=2^19000 + 1) */
    {
        BigInt two, one;
        bn_from_u64(&two, 2ULL);
        bn_from_u64(&one, 1ULL);
        bn_budget_reset(BN_DEFAULT_WORK_BUDGET);
        BnStatus sp = bn_pow_u32(d1, &two, 19000U);
        bn_add(d1, d1, &one);
        ra->num = one; ra->den = *d1;
        uint64_t t0 = fv_perf_now_ns();
        double dv = rat_to_double(ra);
        uint64_t t1 = fv_perf_now_ns();
        bn_budget_reset(BN_DEFAULT_WORK_BUDGET);
        uint64_t t2 = fv_perf_now_ns();
        BnStatus sdec = rat_to_decimal_info(ra, 30U, dec);
        uint64_t t3 = fv_perf_now_ns();
        printf("PROBE_ASYMMETRY|1/(2^19000+1)|pow=%s|to_dbl=%.3e|to_dbl_us=%.2f|to_dec=%s|to_dec_us=%.2f|dec_text=%s\n",
               bn_status_name(sp), dv, (double)(t1 - t0) / 1000.0,
               bn_status_name(sdec), (double)(t3 - t2) / 1000.0, dec->text);
        lab_check("S5-TINY-UNDERFLOW", sp == BN_OK && dv == 0.0 && !signbit(dv), "1/(2^19000+1) underflows to +0.0");
    }

    /* Probe negative rational & near-zero cancellation: -1/(10^100) + 1/(10^100 + 1) */
    {
        BigInt ten, p100, p100p1, one, neg1;
        bn_from_u64(&ten, 10ULL);
        bn_from_u64(&one, 1ULL);
        bn_from_i64(&neg1, -1LL);
        bn_budget_reset(BN_DEFAULT_WORK_BUDGET);
        BnStatus sp = bn_pow_u32(&p100, &ten, 100U);
        bn_add(&p100p1, &p100, &one);
        ra->num = neg1; ra->den = p100;
        rb->num = one;  rb->den = p100p1;
        bn_budget_reset(BN_DEFAULT_WORK_BUDGET);
        uint64_t t0 = fv_perf_now_ns();
        BnStatus st_nz = rat_add(rc, ra, rb);
        uint64_t t1 = fv_perf_now_ns();
        double dv_nz = (st_nz == BN_OK) ? rat_to_double(rc) : 0.0;
        int ok_nz = (sp == BN_OK && st_nz == BN_OK && rc->num.sign == -1 &&
                     rc->num.len == 1U && rc->num.limbs[0] == 1U && dv_nz < 0.0);
        lab_check("S5-NEG-NEARZERO", ok_nz, "-1/10^100 + 1/(10^100+1) exact negative tiny rational");
        printf("PROBE_NEG_NEARZERO|-1/10^100+1/(10^100+1)|status=%s|us=%.2f|num_sign=%d|den_bits=%zu|to_dbl=%.3e\n",
               bn_status_name(st_nz), (double)(t1 - t0) / 1000.0,
               rc->num.sign, bn_bit_length(&rc->den), dv_nz);
    }

    free(ra); free(rb); free(rc); free(n1); free(d1); free(n2); free(d2); free(dec); free(fbuf); free(samples);
}

/* =========================================================================
 * LAB-S5B: BigRat 15-Case Boundary & Normalization Audit Matrix
 * ========================================================================= */
static void lab_stage5b_bigrat_boundaries(void) {
    printf("\n=== LAB-S5B: BIGRAT 15-CASE BOUNDARY & NORMALIZATION MATRIX ===\n");
    printf("HEADER: BIGRAT_EDGE|id|status|num_bits|den_bits|work|us|exact_preview\n");

    BigRat *ra = (BigRat *)calloc(1U, sizeof(BigRat));
    BigRat *rb = (BigRat *)calloc(1U, sizeof(BigRat));
    BigRat *rc = (BigRat *)calloc(1U, sizeof(BigRat));
    BigInt *bi1 = (BigInt *)calloc(1U, sizeof(BigInt));
    BigInt *bi2 = (BigInt *)calloc(1U, sizeof(BigInt));
    RatDecimalInfo *dec = (RatDecimalInfo *)calloc(1U, sizeof(RatDecimalInfo));
    char *fbuf = (char *)malloc(256U);
    if (!ra || !rb || !rc || !bi1 || !bi2 || !dec || !fbuf) {
        lab_check("S5B-ALLOC", 0, "Allocation failed in S5B");
        free(ra); free(rb); free(rc); free(bi1); free(bi2); free(dec); free(fbuf);
        return;
    }

    /* BR-01: rat_sub exact cancellation on huge common-factor powers */
    {
        BigRat base, exp200;
        int ek = 0;
        rat_from_i64(&base, 1000000008LL, 1000000007LL);
        rat_from_i64(&exp200, 200LL, 1LL);
        bn_budget_reset(BN_DEFAULT_WORK_BUDGET);
        BnStatus sp = rat_pow(ra, &base, &exp200, &ek);
        bn_budget_reset(BN_DEFAULT_WORK_BUDGET);
        uint64_t t0 = fv_perf_now_ns();
        BnStatus st = (sp == BN_OK) ? rat_sub(rc, ra, ra) : sp;
        uint64_t dt = fv_perf_now_ns() - t0;
        int ok = (st == BN_OK && rc->num.sign == 0 && rc->den.len == 1U && rc->den.limbs[0] == 1U);
        lab_check("S5B-BR01-SUB-CANCEL", ok, "rat_sub(x^200, x^200) == 0/1");
        printf("BIGRAT_EDGE|BR-01-SUB-CANCEL|%s|%zu|%zu|%" PRIu64 "|%.2f|0\n",
               bn_status_name(st), bn_bit_length(&rc->num), bn_bit_length(&rc->den),
               bn_budget_used(), (double)dt / 1000.0);
    }

    /* BR-02: rat_div exact (355/113) / (22/7) == 2485/2486 */
    {
        rat_from_i64(ra, 355LL, 113LL);
        rat_from_i64(rb, 22LL, 7LL);
        bn_budget_reset(BN_DEFAULT_WORK_BUDGET);
        uint64_t t0 = fv_perf_now_ns();
        BnStatus st = rat_div(rc, ra, rb);
        uint64_t dt = fv_perf_now_ns() - t0;
        fbuf[0] = '\0';
        (void)rat_to_frac_str(rc, fbuf, 256U);
        int ok = (st == BN_OK && strcmp(fbuf, "2485/2486") == 0);
        lab_check("S5B-BR02-DIV", ok, "(355/113)/(22/7) == 2485/2486");
        printf("BIGRAT_EDGE|BR-02-DIV|%s|%zu|%zu|%" PRIu64 "|%.2f|%s\n",
               bn_status_name(st), bn_bit_length(&rc->num), bn_bit_length(&rc->den),
               bn_budget_used(), (double)dt / 1000.0, fbuf);
    }

    /* BR-03: rat_div by zero Fail-Closed */
    {
        rat_from_i64(ra, 7LL, 3LL);
        rat_from_i64(rb, 0LL, 1LL);
        bn_budget_reset(BN_DEFAULT_WORK_BUDGET);
        uint64_t t0 = fv_perf_now_ns();
        BnStatus st = rat_div(rc, ra, rb);
        uint64_t dt = fv_perf_now_ns() - t0;
        int ok = (st == BN_ERR_DIV_ZERO);
        lab_check("S5B-BR03-DIV-ZERO", ok, "rat_div by 0 returns BN_ERR_DIV_ZERO");
        printf("BIGRAT_EDGE|BR-03-DIV-ZERO|%s|0|0|%" PRIu64 "|%.2f|BLOCKED\n",
               bn_status_name(st), bn_budget_used(), (double)dt / 1000.0);
    }

    /* BR-04: rat_to_frac_str negative reduced fraction */
    {
        rat_from_i64(ra, -710LL, 226LL);
        bn_budget_reset(BN_DEFAULT_WORK_BUDGET);
        uint64_t t0 = fv_perf_now_ns();
        BnStatus st = rat_to_frac_str(ra, fbuf, 256U);
        uint64_t dt = fv_perf_now_ns() - t0;
        int ok = (st == BN_OK && strcmp(fbuf, "-355/113") == 0);
        lab_check("S5B-BR04-FRAC-STR", ok, "rat_to_frac_str(-710/226) == -355/113");
        printf("BIGRAT_EDGE|BR-04-FRAC-STR|%s|%zu|%zu|%" PRIu64 "|%.2f|%s\n",
               bn_status_name(st), bn_bit_length(&ra->num), bn_bit_length(&ra->den),
               bn_budget_used(), (double)dt / 1000.0, fbuf);
    }

    /* BR-05: rat_to_decimal_info exact terminating & repeating */
    {
        rat_from_i64(ra, 1LL, 8LL);
        rat_from_i64(rb, 1LL, 3LL);
        bn_budget_reset(BN_DEFAULT_WORK_BUDGET);
        uint64_t t0 = fv_perf_now_ns();
        BnStatus s1 = rat_to_decimal_info(ra, 20U, dec);
        int ok1 = (s1 == BN_OK && dec->terminating && strcmp(dec->text, "0.125") == 0);
        BnStatus s2 = rat_to_decimal_info(rb, 20U, dec);
        uint64_t dt = fv_perf_now_ns() - t0;
        int ok2 = (s2 == BN_OK && !dec->terminating && strncmp(dec->text, "0.3333333333", 12U) == 0);
        lab_check("S5B-BR05-DEC-STR", ok1 && ok2, "rat_to_decimal_info 1/8 exact & 1/3 repeating");
        printf("BIGRAT_EDGE|BR-05-DEC-STR|%s|%zu|%zu|%" PRIu64 "|%.2f|1/8=0.125;1/3=%s\n",
               bn_status_name(s2), bn_bit_length(&rb->num), bn_bit_length(&rb->den),
               bn_budget_used(), (double)dt / 1000.0, dec->text);
    }

    /* BR-06: Negative denominator normalization rat_make(3, -6) -> -1/2 */
    {
        bn_from_i64(bi1, 3LL);
        bn_from_i64(bi2, -6LL);
        bn_budget_reset(BN_DEFAULT_WORK_BUDGET);
        uint64_t t0 = fv_perf_now_ns();
        BnStatus st = rat_make(rc, bi1, bi2);
        uint64_t dt = fv_perf_now_ns() - t0;
        (void)rat_to_frac_str(rc, fbuf, 256U);
        int ok = (st == BN_OK && rc->num.sign == -1 && rc->den.sign == 1 && strcmp(fbuf, "-1/2") == 0);
        lab_check("S5B-BR06-NEG-DEN-NORM", ok, "rat_make(3, -6) normalizes to -1/2 with den.sign==+1");
        printf("BIGRAT_EDGE|BR-06-NEG-DEN-NORM|%s|%zu|%zu|%" PRIu64 "|%.2f|%s\n",
               bn_status_name(st), bn_bit_length(&rc->num), bn_bit_length(&rc->den),
               bn_budget_used(), (double)dt / 1000.0, fbuf);
    }

    /* BR-07: 0/d normalization rat_make(0, -999983) -> 0/1 */
    {
        bn_zero(bi1);
        bn_from_i64(bi2, -999983LL);
        bn_budget_reset(BN_DEFAULT_WORK_BUDGET);
        uint64_t t0 = fv_perf_now_ns();
        BnStatus st = rat_make(rc, bi1, bi2);
        uint64_t dt = fv_perf_now_ns() - t0;
        (void)rat_to_frac_str(rc, fbuf, 256U);
        int ok = (st == BN_OK && rc->num.sign == 0 && rc->den.sign == 1 &&
                  rc->den.len == 1U && rc->den.limbs[0] == 1U && strcmp(fbuf, "0") == 0);
        lab_check("S5B-BR07-ZERO-OVER-D", ok, "rat_make(0, -999983) normalizes to 0/1");
        printf("BIGRAT_EDGE|BR-07-ZERO-OVER-D|%s|%zu|%zu|%" PRIu64 "|%.2f|%s\n",
               bn_status_name(st), bn_bit_length(&rc->num), bn_bit_length(&rc->den),
               bn_budget_used(), (double)dt / 1000.0, fbuf);
    }

    /* BR-08: n/1 integer rational */
    {
        bn_from_i64(bi1, -123456789012345LL);
        bn_from_i64(bi2, 1LL);
        bn_budget_reset(BN_DEFAULT_WORK_BUDGET);
        uint64_t t0 = fv_perf_now_ns();
        BnStatus st = rat_make(rc, bi1, bi2);
        uint64_t dt = fv_perf_now_ns() - t0;
        (void)rat_to_frac_str(rc, fbuf, 256U);
        int ok = (st == BN_OK && strcmp(fbuf, "-123456789012345") == 0 &&
                  rc->den.len == 1U && rc->den.limbs[0] == 1U);
        lab_check("S5B-BR08-N-OVER-1", ok, "rat_make(-123456789012345, 1) exact integer");
        printf("BIGRAT_EDGE|BR-08-N-OVER-1|%s|%zu|%zu|%" PRIu64 "|%.2f|%s\n",
               bn_status_name(st), bn_bit_length(&rc->num), bn_bit_length(&rc->den),
               bn_budget_used(), (double)dt / 1000.0, fbuf);
    }

    /* BR-09 & BR-10: +near-zero & -near-zero: +- (1/10^100 - 1/(10^100+1)) */
    {
        BigInt ten, p100, p100p1, one, neg1;
        bn_from_u64(&ten, 10ULL); bn_from_u64(&one, 1ULL); bn_from_i64(&neg1, -1LL);
        bn_budget_reset(BN_DEFAULT_WORK_BUDGET);
        (void)bn_pow_u32(&p100, &ten, 100U);
        (void)bn_add(&p100p1, &p100, &one);

        ra->num = one; ra->den = p100;
        rb->num = one; rb->den = p100p1;
        bn_budget_reset(BN_DEFAULT_WORK_BUDGET);
        uint64_t t0 = fv_perf_now_ns();
        BnStatus sp = rat_sub(rc, ra, rb);
        uint64_t dt_p = fv_perf_now_ns() - t0;
        int ok_p = (sp == BN_OK && rc->num.sign == 1 && rc->num.len == 1U && rc->num.limbs[0] == 1U);
        lab_check("S5B-BR09-POS-NEARZERO", ok_p, "+near-zero 1/10^100 - 1/(10^100+1) num==+1");
        printf("BIGRAT_EDGE|BR-09-POS-NEARZERO|%s|%zu|%zu|%" PRIu64 "|%.2f|+1/den(%zub)\n",
               bn_status_name(sp), bn_bit_length(&rc->num), bn_bit_length(&rc->den),
               bn_budget_used(), (double)dt_p / 1000.0, bn_bit_length(&rc->den));

        ra->num = neg1; ra->den = p100;
        rb->num = one;  rb->den = p100p1;
        bn_budget_reset(BN_DEFAULT_WORK_BUDGET);
        uint64_t t1 = fv_perf_now_ns();
        BnStatus sn = rat_add(rc, ra, rb);
        uint64_t dt_n = fv_perf_now_ns() - t1;
        int ok_n = (sn == BN_OK && rc->num.sign == -1 && rc->num.len == 1U && rc->num.limbs[0] == 1U);
        lab_check("S5B-BR10-NEG-NEARZERO", ok_n, "-near-zero -1/10^100 + 1/(10^100+1) num==-1");
        printf("BIGRAT_EDGE|BR-10-NEG-NEARZERO|%s|%zu|%zu|%" PRIu64 "|%.2f|-1/den(%zub)\n",
               bn_status_name(sn), bn_bit_length(&rc->num), bn_bit_length(&rc->den),
               bn_budget_used(), (double)dt_n / 1000.0, bn_bit_length(&rc->den));
    }

    /* BR-11: Huge numerator / tiny denominator asymmetry: (2^19000 + 1) / 3 */
    {
        BigInt two, one, three;
        bn_from_u64(&two, 2ULL); bn_from_u64(&one, 1ULL); bn_from_u64(&three, 3ULL);
        bn_budget_reset(BN_DEFAULT_WORK_BUDGET);
        (void)bn_pow_u32(bi1, &two, 19000U);
        (void)bn_add(bi1, bi1, &one);
        bn_budget_reset(BN_DEFAULT_WORK_BUDGET);
        uint64_t t0 = fv_perf_now_ns();
        BnStatus st = rat_make(rc, bi1, &three);
        uint64_t dt = fv_perf_now_ns() - t0;
        /* 2^19000 + 1 == 1 + 1 == 2 (mod 3), so gcd == 1 and den remains 3 */
        int ok = (st == BN_OK && bn_bit_length(&rc->num) == 19001U &&
                  rc->den.len == 1U && rc->den.limbs[0] == 3U);
        lab_check("S5B-BR11-HUGE-NUM-TINY-DEN", ok, "(2^19000+1)/3 stays reduced with num=19001b, den=3");
        printf("BIGRAT_EDGE|BR-11-HUGE-NUM-TINY-DEN|%s|%zu|%zu|%" PRIu64 "|%.2f|(2^19000+1)/3\n",
               bn_status_name(st), bn_bit_length(&rc->num), bn_bit_length(&rc->den),
               bn_budget_used(), (double)dt / 1000.0);
    }

    /* BR-12: Same large denominator (12,000b) fast-path */
    {
        uint64_t brng = LAB_PRNG_SEED ^ 0x5B12ULL;
        lab_make_bigint_bits(&ra->num, 12000U, &brng, 1);
        lab_make_bigint_bits(&ra->den, 12000U, &brng, 1);
        lab_make_bigint_bits(&rb->num, 12000U, &brng, 1);
        rb->den = ra->den;
        bn_budget_reset(BN_DEFAULT_WORK_BUDGET);
        uint64_t t0 = fv_perf_now_ns();
        BnStatus st = rat_add(rc, ra, rb);
        uint64_t dt = fv_perf_now_ns() - t0;
        int ok = (st == BN_OK && bn_bit_length(&rc->den) <= 12000U);
        lab_check("S5B-BR12-SAME-DEN-12K", ok, "12000-bit same-denominator rat_add succeeds");
        printf("BIGRAT_EDGE|BR-12-SAME-DEN-12K|%s|%zu|%zu|%" PRIu64 "|%.2f|same_den_12000b\n",
               bn_status_name(st), bn_bit_length(&rc->num), bn_bit_length(&rc->den),
               bn_budget_used(), (double)dt / 1000.0);
    }

    /* BR-13: Large common factor 1/p^350 + 1/p^351 (p=1000000007) */
    {
        BigInt p, pk, pk1, one;
        bn_from_u64(&p, 1000000007ULL); bn_from_u64(&one, 1ULL);
        bn_budget_reset(BN_DEFAULT_WORK_BUDGET);
        (void)bn_pow_u32(&pk, &p, 350U);
        (void)bn_mul(&pk1, &pk, &p);
        ra->num = one; ra->den = pk;
        rb->num = one; rb->den = pk1;
        bn_budget_reset(BN_DEFAULT_WORK_BUDGET);
        uint64_t t0 = fv_perf_now_ns();
        BnStatus st = rat_add(rc, ra, rb);
        uint64_t dt = fv_perf_now_ns() - t0;
        /* Exact result: (p + 1) / p^351 = 1000000008 / p^351 */
        int ok = (st == BN_OK && rc->num.len == 1U && rc->num.limbs[0] == 1000000008U &&
                  bn_cmp(&rc->den, &pk1) == 0);
        lab_check("S5B-BR13-COMMON-FACTOR", ok, "1/p^350 + 1/p^351 == 1000000008/p^351");
        printf("BIGRAT_EDGE|BR-13-COMMON-FACTOR|%s|%zu|%zu|%" PRIu64 "|%.2f|1000000008/p^351\n",
               bn_status_name(st), bn_bit_length(&rc->num), bn_bit_length(&rc->den),
               bn_budget_used(), (double)dt / 1000.0);
    }

    /* BR-14: Coprime large denominators 1/p^200 + 1/q^200 (p=1000000007, q=1000000009) */
    {
        BigInt p, q, p200, q200, one;
        bn_from_u64(&p, 1000000007ULL); bn_from_u64(&q, 1000000009ULL); bn_from_u64(&one, 1ULL);
        bn_budget_reset(BN_DEFAULT_WORK_BUDGET);
        (void)bn_pow_u32(&p200, &p, 200U);
        (void)bn_pow_u32(&q200, &q, 200U);
        ra->num = one; ra->den = p200;
        rb->num = one; rb->den = q200;
        bn_budget_reset(BN_DEFAULT_WORK_BUDGET);
        uint64_t t0 = fv_perf_now_ns();
        BnStatus st = rat_add(rc, ra, rb);
        uint64_t dt = fv_perf_now_ns() - t0;
        size_t den_bits = bn_bit_length(&rc->den);
        size_t sum_bits = bn_bit_length(&p200) + bn_bit_length(&q200);
        int ok = (st == BN_OK && den_bits >= sum_bits - 1U && den_bits <= sum_bits);
        lab_check("S5B-BR14-COPRIME-DEN", ok, "1/p^200 + 1/q^200 coprime denominator exact sum");
        printf("BIGRAT_EDGE|BR-14-COPRIME-DEN|%s|%zu|%zu|%" PRIu64 "|%.2f|(p^200+q^200)/(p^200*q^200)\n",
               bn_status_name(st), bn_bit_length(&rc->num), bn_bit_length(&rc->den),
               bn_budget_used(), (double)dt / 1000.0);
    }

    /* BR-15: Strict 20,000-bit PASS vs 20,001-bit OVERFLOW boundary */
    {
        BigInt two, one;
        bn_from_u64(&two, 2ULL); bn_from_u64(&one, 1ULL);
        bn_budget_reset(BN_DEFAULT_WORK_BUDGET);
        (void)bn_pow_u32(bi1, &two, 19999U);
        (void)bn_pow_u32(bi2, &two, 20000U);
        bn_budget_reset(BN_DEFAULT_WORK_BUDGET);
        uint64_t t0 = fv_perf_now_ns();
        BnStatus s_20000 = rat_make(ra, bi1, &one);
        BnStatus s_20001 = rat_make(rb, bi2, &one);
        uint64_t dt = fv_perf_now_ns() - t0;
        int ok = (s_20000 == BN_OK && bn_bit_length(&ra->num) == 20000U && s_20001 == BN_ERR_OVERFLOW);
        lab_check("S5B-BR15-20K-BOUNDARY", ok, "BigRat 20000b PASS / 20001b BN_ERR_OVERFLOW");
        printf("BIGRAT_EDGE|BR-15-20K-BOUNDARY|20000b=%s,20001b=%s|%zu|1|%" PRIu64 "|%.2f|2^19999_vs_2^20000\n",
               bn_status_name(s_20000), bn_status_name(s_20001),
               bn_bit_length(&ra->num), bn_budget_used(), (double)dt / 1000.0);
    }

    free(ra); free(rb); free(rc); free(bi1); free(bi2); free(dec); free(fbuf);
}

/* =========================================================================
 * LAB-S6: Power, Complex AST & Round 14 DATA-01..09 Full Phase Profiling
 * ========================================================================= */
static void lab_stage6_power_and_r14(void) {
    printf("\n=== LAB-S6: POWER, COMPLEX AST & ROUND 14 DATA-01..09 PHASE PROFILING ===\n");
    printf("HEADER: EVAL|id|status|total_ms|ast_ms|rat_ms|gcd_ms|pow_ms|conv_ms|vnv_ms|fmt_ms|vnv_pct|nodes|depth|work|num_bits|den_bits|rss_kb\n");

    CalcResult *r = (CalcResult *)calloc(1U, sizeof(CalcResult));
    if (!r) {
        lab_check("S6-ALLOC", 0, "calloc CalcResult failed");
        return;
    }

    static const struct {
        const char *id;
        const char *expr;
    } cases[] = {
        { "POW-E2",       "(1 + 1/1000000007)^2" },
        { "POW-E120",     "(1 + 1/1000000007)^120" },
        { "POW-E250",     "(1 + 1/1000000007)^250" },
        { "POW-E500",     "(1 + 1/1000000007)^500" },
        { "POW-E660",     "(1 + 1/1000000007)^660" },
        { "POW-E1024",    "(1 + 1/1000000007)^1024" },
        { "HARMONIC-10",  "1/1+1/2+1/3+1/4+1/5+1/6+1/7+1/8+1/9+1/10" },
        { "HARMONIC-20",  "1/1+1/2+1/3+1/4+1/5+1/6+1/7+1/8+1/9+1/10+1/11+1/12+1/13+1/14+1/15+1/16+1/17+1/18+1/19+1/20" },
        { "MULTIPOW-SUM", "2^500 + 3^300 - 5^200 + 7^150" },
        { "REPEATED-SUB", "(1+1/1000000007)^300 + (1+1/1000000007)^300" },
        { "SAME-DEN-450", "(1+1/1000000007)^450 + (1+1/1000000007)^450" },
        { "R14-DATA-01",  "((((((1+1/1000000007)^2)^2)^2)^2)^2)^2" },
        { "R14-DATA-02-K0","(2^1000 + 3^500) * (2^1000 - 3^500)" },
        { "R14-DATA-02-K2","(((2^1000 + 3^500) * (2^1000 - 3^500))^2)^2" },
        { "R14-DATA-03",  "(999999999/1000000000)^256" },
        { "R14-DATA-04",  "(10^500 + 1)^5" },
        { "R14-DATA-05",  "2^19999 + 1" },
        { "R14-DATA-06",  "(2^2000 - 1) / (2^1000 - 1)" },
        { "R14-DATA-07",  "((1+1/1000000007)^32)^16" },
        { "R14-DATA-08",  "1000! / 990!" },
        { "R14-DATA-09-4T","(1+1/1000000007)^100+(1+1/1000000007)^120+(1+1/1000000007)^140+(1+1/1000000007)^160" },
        { "R14-DATA-09-5T","(1+1/1000000007)^100+(1+1/1000000007)^120+(1+1/1000000007)^140+(1+1/1000000007)^160+(1+1/1000000007)^180" },
        { "DEEP-AST-30",  "((((((((((((((((((((((((((((((1+1))))))))))))))))))))))))))))))" },
        { "LONG-CHAIN",   "1+2-3+4-5+6-7+8-9+10-11+12-13+14-15+16-17+18-19+20-21+22-23+24-25+26-27+28-29+30" }
    };

    fv_perf_set_enabled(1);
    for (size_t i = 0; i < sizeof(cases) / sizeof(cases[0]); i++) {
        uint64_t g0 = g_fv_perf.ns_gcd;
        uint64_t p0 = g_fv_perf.ns_pow;
        uint64_t c0 = g_fv_perf.ns_conv;

        calc_evaluate(cases[i].expr, r);

        uint64_t dg = g_fv_perf.ns_gcd - g0;
        uint64_t dp = g_fv_perf.ns_pow - p0;
        uint64_t dc = g_fv_perf.ns_conv - c0;
        double tot_ms = (double)g_fv_perf.last_elapsed_ns / 1e6;
        double ast_ms = (double)g_fv_perf.last_ns_ast / 1e6;
        double rat_ms = (double)g_fv_perf.last_ns_bigrat / 1e6;
        double vnv_ms = (double)g_fv_perf.last_ns_vnv / 1e6;
        double fmt_ms = (double)g_fv_perf.last_ns_fmt / 1e6;
        double vnv_pct = (g_fv_perf.last_elapsed_ns > 0U)
            ? (100.0 * (double)g_fv_perf.last_ns_vnv / (double)g_fv_perf.last_elapsed_ns)
            : 0.0;
        FvOsSnapshot os;
        fv_perf_sample_os(&os);
        printf("EVAL|%s|%s|%.3f|%.3f|%.3f|%.3f|%.3f|%.3f|%.3f|%.3f|%.1f%%|%d|%d|%" PRIu64 "|%zu|%zu|%ld\n",
               cases[i].id, calc_status_name(r->status),
               tot_ms, ast_ms, rat_ms, (double)dg / 1e6, (double)dp / 1e6, (double)dc / 1e6,
               vnv_ms, fmt_ms, vnv_pct,
               r->node_count, g_fv_perf.last_ast_depth, r->work_used,
               r->has_exact ? bn_bit_length(&r->exact_rat.num) : 0U,
               r->has_exact ? bn_bit_length(&r->exact_rat.den) : 0U,
               os.has_rss ? os.rss_kb : -1L);
        if (r->status == CALC_FAIL_CLOSED_BLOCKED) {
            printf("  BLOCK_REASON|%s|%s\n", cases[i].id, r->block_reason);
        }
    }

    /* Key expectations */
    calc_evaluate("(1 + 1/1000000007)^500", r);
    lab_check("S6-POW500-PASS", r->status == CALC_PASS || r->status == CALC_PRECISION_DRIFT,
              "(1+1/1000000007)^500 must evaluate within 20000 bits");
    calc_evaluate("(1 + 1/1000000007)^1024", r);
    lab_check("S6-POW1024-BLOCKED", r->status == CALC_FAIL_CLOSED_BLOCKED,
              "(1+1/1000000007)^1024 exceeds 20000 bits and must Fail-Closed");
    if (r->status == CALC_FAIL_CLOSED_BLOCKED) g_lab_blocked++;

    free(r);
}

/* =========================================================================
 * LAB-S7: Zero-JS /diag HTTP Unit Verification (Read-Only, Privacy, Clamp)
 * ========================================================================= */
static void lab_stage7_diag_unit(void) {
    printf("\n=== LAB-S7: ZERO-JS /diag UNIT VERIFICATION ===\n");
    SessionStore *store = (SessionStore *)calloc(1U, sizeof(SessionStore));
    CalcResult *r = (CalcResult *)calloc(1U, sizeof(CalcResult));
    if (!store || !r) {
        lab_check("S7-ALLOC", 0, "Allocation failed");
        free(store); free(r);
        return;
    }
    session_store_init(store, NULL);
    fv_perf_reset();
    fv_perf_set_enabled(1);

    /* Run a distinctive expression and ensure it NEVER appears in /diag HTML */
    const char *secret_expr = "314159265/271828183 + 1/999983";
    calc_evaluate(secret_expr, r);
    uint64_t evals_before = g_fv_perf.completed_evals;

    HttpResponse resp;
    const char *req1 = "GET /diag HTTP/1.1\r\nHost: 127.0.0.1\r\n\r\n";
    http_handle_request(store, req1, strlen(req1), strlen(req1), time(NULL), &resp);
    int ok1 = (resp.status_code == 200 && resp.body.data != NULL &&
               strstr(resp.body.data, "<meta http-equiv=\"refresh\" content=\"3\">") != NULL &&
               strstr(resp.body.data, "<script") == NULL &&
               strstr(resp.body.data, "javascript:") == NULL &&
               strstr(resp.body.data, "onclick=") == NULL &&
               strstr(resp.body.data, "314159265/271828183") == NULL &&
               strstr(resp.body.data, "#eval-1") != NULL);
    lab_check("S7-DIAG-DEFAULT", ok1, "/diag default meta=3, zero-JS, opaque #eval-1, no raw expr leak");
    uint64_t evals_after1 = g_fv_perf.completed_evals;
    lab_check("S7-DIAG-NO-REEVAL", evals_after1 == evals_before, "/diag reload must not increment completed_evals");
    sb_free(&resp.body);

    const char *req0 = "GET /diag?refresh=0 HTTP/1.1\r\nHost: 127.0.0.1\r\n\r\n";
    http_handle_request(store, req0, strlen(req0), strlen(req0), time(NULL), &resp);
    int ok0 = (resp.status_code == 200 && resp.body.data != NULL &&
               strstr(resp.body.data, "<meta http-equiv=\"refresh\"") == NULL);
    lab_check("S7-DIAG-MANUAL", ok0, "/diag?refresh=0 omits <meta http-equiv=\"refresh\" tag");
    sb_free(&resp.body);

    const char *req_bad = "GET /diag?refresh=999%3Cscript%3E HTTP/1.1\r\nHost: 127.0.0.1\r\n\r\n";
    http_handle_request(store, req_bad, strlen(req_bad), strlen(req_bad), time(NULL), &resp);
    int ok_bad = (resp.status_code == 200 && resp.body.data != NULL &&
                  strstr(resp.body.data, "<meta http-equiv=\"refresh\" content=\"3\">") != NULL &&
                  strstr(resp.body.data, "<script") == NULL);
    lab_check("S7-DIAG-CLAMP-XSS", ok_bad, "Invalid refresh safely clamped to 3s with zero XSS");
    sb_free(&resp.body);

    /* Verify / header includes quiet link to /diag */
    const char *req_root = "GET / HTTP/1.1\r\nHost: 127.0.0.1\r\n\r\n";
    http_handle_request(store, req_root, strlen(req_root), strlen(req_root), time(NULL), &resp);
    int ok_root = (resp.status_code == 200 && resp.body.data != NULL &&
                   strstr(resp.body.data, "href=\"/diag\"") != NULL &&
                   strstr(resp.body.data, "<script") == NULL);
    lab_check("S7-ROOT-DIAG-LINK", ok_root, "/ includes quiet /diag link and remains Zero-JS");
    sb_free(&resp.body);

    /* Verify /diag renders the new SSR/HTTP table and v1.0.5 footer */
    http_handle_request(store, req1, strlen(req1), strlen(req1), time(NULL), &resp);
    int ok_tbl = (resp.status_code == 200 && resp.body.data != NULL &&
                  strstr(resp.body.data, "SSR / HTTP ルート別レイテンシ分布") != NULL &&
                  strstr(resp.body.data, "GET /diag") != NULL &&
                  strstr(resp.body.data, "POST /op") != NULL &&
                  strstr(resp.body.data, "POST /convert") != NULL &&
                  strstr(resp.body.data, "SSR Render") != NULL &&
                  strstr(resp.body.data, "SSR Format") != NULL &&
                  strstr(resp.body.data, "HTTP Total") != NULL &&
                  strstr(resp.body.data, "v1.0.5") != NULL &&
                  strstr(resp.body.data, "<script") == NULL);
    lab_check("S7-DIAG-SSR-TABLE", ok_tbl, "/diag renders SSR/HTTP distribution table and v1.0.5 with zero JS");
    sb_free(&resp.body);

    printf("DIAG_UNIT: default=%s no_reeval=%s manual=%s clamp=%s root_link=%s ssr_table=%s\n",
           ok1 ? "PASS" : "FAIL", (evals_after1 == evals_before) ? "PASS" : "FAIL",
           ok0 ? "PASS" : "FAIL", ok_bad ? "PASS" : "FAIL", ok_root ? "PASS" : "FAIL",
           ok_tbl ? "PASS" : "FAIL");

    /* Verify /diag immediately after fv_perf_reset() shows UNAVAILABLE (EMPTY) — never 0.00 */
    fv_perf_reset();
    http_handle_request(store, req1, strlen(req1), strlen(req1), time(NULL), &resp);
    int ok_empty_unavail = (resp.status_code == 200 && resp.body.data != NULL &&
                            strstr(resp.body.data, "UNAVAILABLE (EMPTY)") != NULL);
    lab_check("S7-DIAG-UNAVAILABLE-EMPTY", ok_empty_unavail, "Empty rings render UNAVAILABLE (EMPTY) on /diag");
    sb_free(&resp.body);

    /* Independent 256-sample SSR & HTTP per-route latency distribution benchmark */
    {
        printf("HEADER: HTTP_DIST|target|samples|seen|min_us|med_us|mean_us|p90_us|p95_us|p99_us|max_us|ops_s|total_ms|rss_kb|peak_rss_kb\n");
        fv_perf_reset();
        fv_perf_set_enabled(1);

        int created_s = 0, inv_s = 0;
        CalcSession *sess_b = session_lookup_or_create(store, NULL, time(NULL), &created_s, &inv_s);
        char post_op_req[512], post_conv_req[512];
        char op_body[256], conv_body[256];
        snprintf(op_body, sizeof(op_body), "sid=%s&expr=1/3%%2B1/6&action=eval", sess_b ? sess_b->sid : "");
        snprintf(conv_body, sizeof(conv_body), "sid=%s&conv_cat=length&conv_val=100&conv_from=in&conv_to=mm",
                 sess_b ? sess_b->sid : "");
        int op_hdr_len = snprintf(post_op_req, sizeof(post_op_req),
                                  "POST /op HTTP/1.1\r\nHost: 127.0.0.1\r\nContent-Length: %zu\r\n\r\n",
                                  strlen(op_body));
        memcpy(post_op_req + op_hdr_len, op_body, strlen(op_body) + 1U);
        int conv_hdr_len = snprintf(post_conv_req, sizeof(post_conv_req),
                                    "POST /convert HTTP/1.1\r\nHost: 127.0.0.1\r\nContent-Length: %zu\r\n\r\n",
                                    strlen(conv_body));
        memcpy(post_conv_req + conv_hdr_len, conv_body, strlen(conv_body) + 1U);

        uint64_t *http_samples = (uint64_t *)malloc(256U * sizeof(uint64_t));
        if (http_samples) {
            FvLatencySummary lat;
            FvOsSnapshot os_h;

            /* 1. GET / (256 samples) */
            for (size_t it = 0; it < 256U; it++) {
                uint64_t t0 = fv_perf_now_ns();
                http_handle_request(store, req_root, strlen(req_root), strlen(req_root), time(NULL), &resp);
                uint64_t t1 = fv_perf_now_ns();
                http_samples[it] = t1 - t0;
                sb_free(&resp.body);
            }
            fv_perf_compute_latency(http_samples, 256U, &lat);
            fv_perf_sample_os(&os_h);
            print_bench_row("HTTP", "GET_root_ssr", 0U, "PASS", 256U, &lat, 0.0, &os_h);
            printf("HTTP_DIST|GET_root|256|%" PRIu64 "|%.3f|%.3f|%.3f|%.3f|%.3f|%.3f|%.3f|%.1f|%.3f|%ld|%ld\n",
                   g_fv_perf.ring_http_route[FV_HTTP_ROUTE_ROOT].total_seen,
                   lat.min_us, lat.median_us, lat.mean_us, lat.p90_us, lat.p95_us, lat.p99_us, lat.max_us,
                   lat.ops_per_sec, lat.total_ms,
                   os_h.has_rss ? os_h.rss_kb : -1L, os_h.has_peak_rss ? os_h.peak_rss_kb : -1L);

            /* 2. GET /diag (256 samples) */
            for (size_t it = 0; it < 256U; it++) {
                uint64_t t0 = fv_perf_now_ns();
                http_handle_request(store, req1, strlen(req1), strlen(req1), time(NULL), &resp);
                uint64_t t1 = fv_perf_now_ns();
                http_samples[it] = t1 - t0;
                sb_free(&resp.body);
            }
            fv_perf_compute_latency(http_samples, 256U, &lat);
            fv_perf_sample_os(&os_h);
            print_bench_row("HTTP", "GET_diag_readonly", 0U, "PASS", 256U, &lat, 0.0, &os_h);
            printf("HTTP_DIST|GET_diag|256|%" PRIu64 "|%.3f|%.3f|%.3f|%.3f|%.3f|%.3f|%.3f|%.1f|%.3f|%ld|%ld\n",
                   g_fv_perf.ring_http_route[FV_HTTP_ROUTE_DIAG].total_seen,
                   lat.min_us, lat.median_us, lat.mean_us, lat.p90_us, lat.p95_us, lat.p99_us, lat.max_us,
                   lat.ops_per_sec, lat.total_ms,
                   os_h.has_rss ? os_h.rss_kb : -1L, os_h.has_peak_rss ? os_h.peak_rss_kb : -1L);

            /* 3. POST /op (256 samples) */
            int op_200 = 0;
            for (size_t it = 0; it < 256U; it++) {
                uint64_t t0 = fv_perf_now_ns();
                http_handle_request(store, post_op_req, strlen(post_op_req), (size_t)op_hdr_len, time(NULL), &resp);
                uint64_t t1 = fv_perf_now_ns();
                http_samples[it] = t1 - t0;
                if (resp.status_code == 200) op_200++;
                sb_free(&resp.body);
            }
            fv_perf_compute_latency(http_samples, 256U, &lat);
            fv_perf_sample_os(&os_h);
            lab_check("S7-HTTP-POST-OP-256", op_200 == 256, "256 POST /op requests returned HTTP 200");
            print_bench_row("HTTP", "POST_op_eval", 0U, op_200 == 256 ? "PASS" : "FAIL", 256U, &lat, 0.0, &os_h);
            printf("HTTP_DIST|POST_op|256|%" PRIu64 "|%.3f|%.3f|%.3f|%.3f|%.3f|%.3f|%.3f|%.1f|%.3f|%ld|%ld\n",
                   g_fv_perf.ring_http_route[FV_HTTP_ROUTE_OP].total_seen,
                   lat.min_us, lat.median_us, lat.mean_us, lat.p90_us, lat.p95_us, lat.p99_us, lat.max_us,
                   lat.ops_per_sec, lat.total_ms,
                   os_h.has_rss ? os_h.rss_kb : -1L, os_h.has_peak_rss ? os_h.peak_rss_kb : -1L);

            /* 4. POST /convert (256 samples) */
            int conv_200 = 0;
            for (size_t it = 0; it < 256U; it++) {
                uint64_t t0 = fv_perf_now_ns();
                http_handle_request(store, post_conv_req, strlen(post_conv_req), (size_t)conv_hdr_len, time(NULL), &resp);
                uint64_t t1 = fv_perf_now_ns();
                http_samples[it] = t1 - t0;
                if (resp.status_code == 200) conv_200++;
                sb_free(&resp.body);
            }
            fv_perf_compute_latency(http_samples, 256U, &lat);
            fv_perf_sample_os(&os_h);
            lab_check("S7-HTTP-POST-CONV-256", conv_200 == 256, "256 POST /convert requests returned HTTP 200");
            print_bench_row("HTTP", "POST_convert_unit", 0U, conv_200 == 256 ? "PASS" : "FAIL", 256U, &lat, 0.0, &os_h);
            printf("HTTP_DIST|POST_convert|256|%" PRIu64 "|%.3f|%.3f|%.3f|%.3f|%.3f|%.3f|%.3f|%.1f|%.3f|%ld|%ld\n",
                   g_fv_perf.ring_http_route[FV_HTTP_ROUTE_CONVERT].total_seen,
                   lat.min_us, lat.median_us, lat.mean_us, lat.p90_us, lat.p95_us, lat.p99_us, lat.max_us,
                   lat.ops_per_sec, lat.total_ms,
                   os_h.has_rss ? os_h.rss_kb : -1L, os_h.has_peak_rss ? os_h.peak_rss_kb : -1L);

            /* 5. SSR Render & SSR Result Format (256 direct samples) */
            for (size_t it = 0; it < 256U; it++) {
                StrBuf sb;
                sb_init(&sb);
                uint64_t t0 = fv_perf_now_ns();
                if (sess_b) keys_render_ssr_page(sess_b, store, "vv", NULL, &sb);
                uint64_t t1 = fv_perf_now_ns();
                http_samples[it] = t1 - t0;
                sb_free(&sb);
            }
            fv_perf_compute_latency(http_samples, 256U, &lat);
            fv_perf_sample_os(&os_h);
            print_bench_row("SSR", "SSR_render_direct", 0U, "PASS", 256U, &lat, 0.0, &os_h);
            printf("HTTP_DIST|SSR_render|256|%" PRIu64 "|%.3f|%.3f|%.3f|%.3f|%.3f|%.3f|%.3f|%.1f|%.3f|%ld|%ld\n",
                   g_fv_perf.ring_ssr.total_seen,
                   lat.min_us, lat.median_us, lat.mean_us, lat.p90_us, lat.p95_us, lat.p99_us, lat.max_us,
                   lat.ops_per_sec, lat.total_ms,
                   os_h.has_rss ? os_h.rss_kb : -1L, os_h.has_peak_rss ? os_h.peak_rss_kb : -1L);

            /* 6. SSR Format ring summary (256 samples in ring) */
            FvLatencyStatus st_fmt = fv_perf_get_named_ring_summary(&g_fv_perf.ring_ssr_fmt, &lat);
            lab_check("S7-SSR-FMT-RING", st_fmt == FV_LATENCY_OK && lat.count == 256U, "SSR format ring populated (256)");
            printf("HTTP_DIST|SSR_format|%zu|%" PRIu64 "|%.3f|%.3f|%.3f|%.3f|%.3f|%.3f|%.3f|%.1f|%.3f|%ld|%ld\n",
                   lat.count, g_fv_perf.ring_ssr_fmt.total_seen,
                   lat.min_us, lat.median_us, lat.mean_us, lat.p90_us, lat.p95_us, lat.p99_us, lat.max_us,
                   lat.ops_per_sec, lat.total_ms,
                   os_h.has_rss ? os_h.rss_kb : -1L, os_h.has_peak_rss ? os_h.peak_rss_kb : -1L);

            /* 7. HTTP Total ring summary (256 most recent across all routes) */
            FvLatencyStatus st_tot = fv_perf_get_named_ring_summary(&g_fv_perf.ring_http_total, &lat);
            lab_check("S7-HTTP-TOTAL-RING", st_tot == FV_LATENCY_OK && lat.count == 256U &&
                      g_fv_perf.ring_http_total.total_seen == 1024U,
                      "HTTP total ring recorded 1024 requests with 256-entry cap");
            printf("HTTP_DIST|HTTP_total|%zu|%" PRIu64 "|%.3f|%.3f|%.3f|%.3f|%.3f|%.3f|%.3f|%.1f|%.3f|%ld|%ld\n",
                   lat.count, g_fv_perf.ring_http_total.total_seen,
                   lat.min_us, lat.median_us, lat.mean_us, lat.p90_us, lat.p95_us, lat.p99_us, lat.max_us,
                   lat.ops_per_sec, lat.total_ms,
                   os_h.has_rss ? os_h.rss_kb : -1L, os_h.has_peak_rss ? os_h.peak_rss_kb : -1L);

            /* Verify /diag now renders ALL 7 rows populated (no UNAVAILABLE in SSR/HTTP table) */
            http_handle_request(store, req1, strlen(req1), strlen(req1), time(NULL), &resp);
            const char *tbl_pos = resp.body.data ? strstr(resp.body.data, "<table class=\"diag-dist-table\">") : NULL;
            const char *tbl_end = tbl_pos ? strstr(tbl_pos, "</table>") : NULL;
            int all_pop = 0;
            if (tbl_pos && tbl_end) {
                const char *u = strstr(tbl_pos, "UNAVAILABLE");
                all_pop = (u == NULL || u > tbl_end);
            }
            lab_check("S7-DIAG-ALL-ROUTES-POPULATED", all_pop, "All 7 SSR/HTTP rows populated on /diag after benchmark");
            sb_free(&resp.body);

            free(http_samples);
        } else {
            lab_check("S7-ALLOC-SAMPLES", 0, "Failed to allocate HTTP sample array");
        }
    }

    session_store_free(store);
    free(store);
    free(r);
}

/* =========================================================================
 * LAB-S8: Independent V&V, IEEE-754 Edge Cases, Units & Seeded Fuzzing
 * ========================================================================= */
static void lab_shrink_pair(int64_t a, int64_t b, const char *prop_name) {
    /* Delta-shrinking helper if any randomized algebraic property ever fails */
    fprintf(stderr, "[LAB-SHRINK] Property %s counterexample: a=%" PRId64 ", b=%" PRId64 "\n",
            prop_name, a, b);
}

static void lab_stage8_vnv_and_properties(void) {
    printf("\n=== LAB-S8: INDEPENDENT V&V, IEEE-754 BOUNDARIES & SEEDED PROPERTIES (SEED=0x%08" PRIx64 ") ===\n",
           (uint64_t)LAB_PRNG_SEED);

    CalcResult *r = (CalcResult *)calloc(1U, sizeof(CalcResult));
    if (!r) {
        lab_check("S8-ALLOC", 0, "calloc CalcResult failed");
        return;
    }

    /* 1. IEEE-754 Drift / Underflow / Overflow / Subnormal / Negative Zero */
    calc_evaluate("0.1 + 0.2", r);
    lab_check("S8-DRIFT-0102", r->status == CALC_PRECISION_DRIFT && strcmp(r->exact_frac, "3/10") == 0,
              "0.1+0.2 must detect PRECISION_DRIFT with exact 3/10");
    printf("VNV_CASE|0.1+0.2|status=%s|exact=%s|f64=%s|diff=%s\n",
           calc_status_name(r->status), r->exact_frac, r->float_str, r->diff_str);

    calc_evaluate("2^-1074", r);
    lab_check("S8-SUBNORMAL-MIN", r->status == CALC_PASS && lab_dbl_bits(r->float_val) == 0x0000000000000001ULL,
              "2^-1074 exact subnormal min");
    printf("VNV_CASE|2^-1074|status=%s|f64_bits=0x%016" PRIx64 "|diff=%s\n",
           calc_status_name(r->status), lab_dbl_bits(r->float_val), r->diff_str);

    calc_evaluate("2^-1075", r);
    lab_check("S8-UNDERFLOW-DRIFT", r->status == CALC_PRECISION_DRIFT && r->float_val == 0.0,
              "2^-1075 underflows f64 -> PRECISION_DRIFT");
    printf("VNV_CASE|2^-1075|status=%s|f64_bits=0x%016" PRIx64 "|diff=%s\n",
           calc_status_name(r->status), lab_dbl_bits(r->float_val), r->diff_str);

    calc_evaluate("-(2^-1075)", r);
    lab_check("S8-NEG-ZERO", r->status == CALC_PRECISION_DRIFT && lab_dbl_bits(r->float_val) == 0x8000000000000000ULL,
              "-(2^-1075) produces -0.0 with PRECISION_DRIFT");
    printf("VNV_CASE|-(2^-1075)|status=%s|f64_bits=0x%016" PRIx64 "|diff=%s\n",
           calc_status_name(r->status), lab_dbl_bits(r->float_val), r->diff_str);

    calc_evaluate("2^1024", r);
    lab_check("S8-OVERFLOW-F64", r->status == CALC_PRECISION_DRIFT && isinf(r->float_val),
              "2^1024 exact integer vs f64 +Inf -> PRECISION_DRIFT");
    printf("VNV_CASE|2^1024|status=%s|f64=%s|exact_bits=%zu\n",
           calc_status_name(r->status), r->float_str, bn_bit_length(&r->exact_rat.num));

    /* 2. Unit conversion round-trip & physical lower bound (-273.15 C) */
    CalcEvalOpts opts;
    calc_default_opts(&opts);
    units_convert("temp", "-273.15", "C", "K", &opts, r);
    lab_check("S8-UNIT-ABSZERO-PASS", r->status == CALC_PASS && strcmp(r->exact_frac, "0") == 0,
              "-273.15 C -> 0 K PASS");
    units_convert("temp", "-273.16", "C", "K", &opts, r);
    lab_check("S8-UNIT-BELOW-ABSZERO", r->status == CALC_FAIL_CLOSED_BLOCKED,
              "-273.16 C -> BLOCKED");
    if (r->status == CALC_FAIL_CLOSED_BLOCKED) g_lab_blocked++;

    units_convert("length", "100", "in", "mm", &opts, r);
    lab_check("S8-UNIT-IN-MM", r->status == CALC_PASS && strcmp(r->exact_frac, "2540") == 0,
              "100 in == 2540 mm exact");

    /* 3. Seeded algebraic property testing (300 randomized trials) */
    uint64_t rng = LAB_PRNG_SEED ^ 0x123456789ABCDEFULL;
    int prop_trials = 300;
    int prop_fail = 0;
    BigRat a, b, c, lhs, rhs, t1, t2;
    for (int i = 0; i < prop_trials; i++) {
        int64_t na = (int64_t)(lab_rng_next(&rng) % 200001ULL) - 100000LL;
        int64_t da = (int64_t)(lab_rng_next(&rng) % 50000ULL) + 1LL;
        int64_t nb = (int64_t)(lab_rng_next(&rng) % 200001ULL) - 100000LL;
        int64_t db = (int64_t)(lab_rng_next(&rng) % 50000ULL) + 1LL;
        int64_t nc = (int64_t)(lab_rng_next(&rng) % 200001ULL) - 100000LL;
        int64_t dc = (int64_t)(lab_rng_next(&rng) % 50000ULL) + 1LL;

        bn_budget_reset(BN_DEFAULT_WORK_BUDGET);
        rat_from_i64(&a, na, da);
        rat_from_i64(&b, nb, db);
        rat_from_i64(&c, nc, dc);

        /* Normalization invariant: den > 0, gcd(|num|, den) == 1 */
        BigInt g;
        bn_gcd(&g, &a.num, &a.den);
        if (a.den.sign != 1 || !(g.len == 1U && g.limbs[0] == 1U)) {
            lab_shrink_pair(na, da, "normalization");
            prop_fail++;
            break;
        }
        /* Commutativity: a + b == b + a and a * b == b * a */
        rat_add(&lhs, &a, &b);
        rat_add(&rhs, &b, &a);
        if (!rat_equal(&lhs, &rhs)) {
            lab_shrink_pair(na, nb, "add_comm");
            prop_fail++;
            break;
        }
        rat_mul(&lhs, &a, &b);
        rat_mul(&rhs, &b, &a);
        if (!rat_equal(&lhs, &rhs)) {
            lab_shrink_pair(na, nb, "mul_comm");
            prop_fail++;
            break;
        }
        /* Associativity: (a + b) + c == a + (b + c) */
        rat_add(&t1, &a, &b);
        rat_add(&lhs, &t1, &c);
        rat_add(&t2, &b, &c);
        rat_add(&rhs, &a, &t2);
        if (!rat_equal(&lhs, &rhs)) {
            lab_shrink_pair(na, nc, "add_assoc");
            prop_fail++;
            break;
        }
        /* Distributivity: a * (b + c) == a*b + a*c */
        rat_add(&t1, &b, &c);
        rat_mul(&lhs, &a, &t1);
        rat_mul(&t1, &a, &b);
        rat_mul(&t2, &a, &c);
        rat_add(&rhs, &t1, &t2);
        if (!rat_equal(&lhs, &rhs)) {
            lab_shrink_pair(na, nb, "distributive");
            prop_fail++;
            break;
        }
        /* Equivalent rational scaling: (k*na)/(k*da) == na/da */
        int64_t k = (int64_t)(lab_rng_next(&rng) % 97ULL) + 2LL;
        rat_from_i64(&t1, na * k, da * k);
        if (!rat_equal(&a, &t1) || rat_cmp(&a, &t1) != 0) {
            lab_shrink_pair(na, k, "equiv_scale");
            prop_fail++;
            break;
        }
    }
    lab_check("S8-ALGEBRAIC-PROPERTIES", prop_fail == 0, "300 seeded algebraic property trials failed");
    printf("PROPERTY_FUZZ|seed=0x%08" PRIx64 "|trials=%d|checks=%d|failures=%d\n",
           (uint64_t)LAB_PRNG_SEED, prop_trials, prop_trials * 6, prop_fail);

    free(r);
}

/* =========================================================================
 * LAB-S9: AST & Codegen (C11 + x86-64 ASM) Compile & Execution Verification
 * ========================================================================= */
static int lab_run_cmd_capture(const char *cmd, char *out_buf, size_t cap) {
    FILE *fp = popen(cmd, "r");
    if (!fp) return -1;
    size_t n = 0U;
    if (out_buf && cap > 0U) {
        n = fread(out_buf, 1U, cap - 1U, fp);
        out_buf[n] = '\0';
        while (n > 0U && (out_buf[n - 1U] == '\n' || out_buf[n - 1U] == '\r')) {
            out_buf[--n] = '\0';
        }
    }
    int st = pclose(fp);
    return WIFEXITED(st) ? WEXITSTATUS(st) : -1;
}

static void lab_stage9_ast_and_codegen(void) {
    printf("\n=== LAB-S9: AST PARSER & C11/ASM CODEGEN EXECUTION VERIFICATION ===\n");
    CalcResult *r = (CalcResult *)calloc(1U, sizeof(CalcResult));
    if (!r) {
        lab_check("S9-ALLOC", 0, "calloc CalcResult failed");
        return;
    }

    /* AST precedence / right-associativity / malformed */
    calc_evaluate("-2^2", r);
    lab_check("S9-PREC-UNARY-POW", r->status == CALC_PASS && strcmp(r->exact_frac, "-4") == 0, "-2^2 == -4");
    calc_evaluate("2^3^2", r);
    lab_check("S9-PREC-RIGHT-POW", r->status == CALC_PASS && strcmp(r->exact_frac, "512") == 0, "2^3^2 == 512");
    calc_evaluate("1 + * 2", r);
    lab_check("S9-MALFORMED-BLOCKED", r->status == CALC_FAIL_CLOSED_BLOCKED, "1 + * 2 blocked");

    /* C11 & ASM generated code compilation + execution check */
    static const struct {
        const char *id;
        const char *expr;
    } cg_cases[] = {
        { "CG-ARITH",   "(17 * 23 - 19) / 4" },
        { "CG-NEG-POW", "-2^4 + 3^3" },
        { "CG-MINMAX",  "min(12.5, max(-4, 7.25)) + abs(-3.5)" },
        { "CG-NCR-NPR", "ncr(10, 3) + npr(6, 2)" },
        { "CG-TRIG",    "sin(pi / 6) + cos(0)" }
    };

    char tmp_dir[] = "/tmp/fvcalc_lab_cg_XXXXXX";
    char *mk = mkdtemp(tmp_dir);
    if (!mk) {
        lab_check("S9-MKDTEMP", 0, "mkdtemp failed");
        free(r);
        return;
    }

    for (size_t i = 0; i < sizeof(cg_cases) / sizeof(cg_cases[0]); i++) {
        calc_evaluate(cg_cases[i].expr, r);
        StrBuf c11, asmb;
        sb_init(&c11);
        sb_init(&asmb);
        calc_generate_c11(r, &c11);
        calc_generate_asm(r, &asmb);

        char c_path[256], c_bin[256], s_path[256], drv_path[256], s_bin[256], cmd[2048], out_c[128], out_s[128];
        snprintf(c_path, sizeof(c_path), "%s/t_%zu.c", tmp_dir, i);
        snprintf(c_bin, sizeof(c_bin), "%s/t_%zu_c", tmp_dir, i);
        snprintf(s_path, sizeof(s_path), "%s/t_%zu.S", tmp_dir, i);
        snprintf(drv_path, sizeof(drv_path), "%s/t_%zu_drv.c", tmp_dir, i);
        snprintf(s_bin, sizeof(s_bin), "%s/t_%zu_s", tmp_dir, i);

        int asm_is_fixed = (asmb.data && strstr(asmb.data, "Fixed-point int64_t") != NULL);
        long long asm_scale = 1LL;
        if (asm_is_fixed) {
            const char *sp = strstr(asmb.data, "scale = ");
            if (sp) asm_scale = strtoll(sp + 8, NULL, 10);
            if (asm_scale <= 0LL) asm_scale = 1LL;
        }

        FILE *fc = fopen(c_path, "wb");
        if (fc && c11.data) { fwrite(c11.data, 1U, c11.len, fc); fclose(fc); }
        FILE *fs = fopen(s_path, "wb");
        if (fs && asmb.data) { fwrite(asmb.data, 1U, asmb.len, fs); fclose(fs); }
        FILE *fd = fopen(drv_path, "wb");
        if (fd) {
            if (asm_is_fixed) {
                fprintf(fd, "#include <inttypes.h>\n#include <stdio.h>\nextern int64_t eval_expr(void);\nint main(void){ printf(\"%%\" PRId64 \"\\n\", eval_expr()); return 0; }\n");
            } else {
                fprintf(fd, "#include <stdio.h>\nextern double eval_expr(void);\nint main(void){ printf(\"%%.17g\\n\", eval_expr()); return 0; }\n");
            }
            fclose(fd);
        }

        snprintf(cmd, sizeof(cmd),
                 "gcc -std=c11 -Wall -Wextra -Werror -O2 -ffp-contract=off '%s' -lm -o '%s' 2>/dev/null && '%s'",
                 c_path, c_bin, c_bin);
        out_c[0] = '\0';
        int rc_c = lab_run_cmd_capture(cmd, out_c, sizeof(out_c));
        double vc = NAN;
        if (rc_c == 0) {
            const char *sc = strstr(out_c, "(scale=");
            if (sc) {
                long long raw_v = strtoll(out_c, NULL, 10);
                long long scl = strtoll(sc + 7, NULL, 10);
                vc = (scl > 0LL) ? ((double)raw_v / (double)scl) : (double)raw_v;
            } else {
                vc = strtod(out_c, NULL);
            }
        }
        int c_match = (rc_c == 0 && fabs(vc - r->float_val) <= 1e-12 * (1.0 + fabs(r->float_val)));

        int asm_eligible = (asmb.data && strstr(asmb.data, ".globl eval_expr") != NULL);
        int s_match = 1;
        out_s[0] = '\0';
        if (asm_eligible) {
            snprintf(cmd, sizeof(cmd),
                     "gcc -std=c11 -O2 -ffp-contract=off '%s' '%s' -lm -o '%s' 2>/dev/null && '%s'",
                     drv_path, s_path, s_bin, s_bin);
            int rc_s = lab_run_cmd_capture(cmd, out_s, sizeof(out_s));
            double vs = NAN;
            if (rc_s == 0) {
                vs = asm_is_fixed ? ((double)strtoll(out_s, NULL, 10) / (double)asm_scale)
                                  : strtod(out_s, NULL);
            }
            s_match = (rc_s == 0 && fabs(vs - r->float_val) <= 1e-12 * (1.0 + fabs(r->float_val)));
        }

        lab_check("S9-CODEGEN-C11", c_match, cg_cases[i].id);
        lab_check("S9-CODEGEN-ASM", s_match, cg_cases[i].id);
        printf("CODEGEN|%s|engine=%.17g|c11=%s(%s)|asm=%s(%s)\n",
               cg_cases[i].id, r->float_val,
               out_c[0] ? out_c : "ERR", c_match ? "PASS" : "FAIL",
               asm_eligible ? (out_s[0] ? out_s : "ERR") : "N/A_NOT_EMITTED",
               asm_eligible ? (s_match ? "PASS" : "FAIL") : "SKIPPED");

        unlink(c_path); unlink(c_bin); unlink(s_path); unlink(drv_path); unlink(s_bin);
        sb_free(&c11);
        sb_free(&asmb);
    }
    rmdir(tmp_dir);
    free(r);
}

/* =========================================================================
 * LAB-S10: Stepwise Limit Exploration (Exact Last-PASS & First-BLOCKED)
 * ========================================================================= */
static void lab_stage10_limits(void) {
    printf("\n=== LAB-S10: STEPWISE LIMIT EXPLORATION (LAST-PASS vs FIRST-BLOCKED) ===\n");
    CalcResult *r = (CalcResult *)calloc(1U, sizeof(CalcResult));
    if (!r) {
        lab_check("S10-ALLOC", 0, "calloc CalcResult failed");
        return;
    }

    /* 1. BigRat strict 20,000-bit limit vs BigInt bn_pow_u32 scratch margin (20,032b) */
    BigInt two, one, out, out2;
    BigRat r_ok, r_ov;
    bn_from_u64(&two, 2ULL);
    bn_from_u64(&one, 1ULL);
    bn_budget_reset(BN_DEFAULT_WORK_BUDGET);
    BnStatus b_pass = bn_pow_u32(&out, &two, 19999U);
    size_t b_pass_bits = bn_bit_length(&out);
    BnStatus r_pass = rat_make(&r_ok, &out, &one);
    bn_budget_reset(BN_DEFAULT_WORK_BUDGET);
    BnStatus b_20001 = bn_pow_u32(&out2, &two, 20000U);
    BnStatus r_fail = (b_20001 == BN_OK) ? rat_make(&r_ov, &out2, &one) : b_20001;
    bn_budget_reset(BN_DEFAULT_WORK_BUDGET);
    BnStatus b_pow_ov = bn_pow_u32(&out2, &two, 20032U);
    lab_check("S10-BIGRAT-BITS", b_pass == BN_OK && b_pass_bits == 20000U && r_pass == BN_OK && r_fail == BN_ERR_OVERFLOW,
              "BigRat strict limit 20000 PASS / 20001 BLOCKED");
    printf("LIMIT|BigRat_bits|last_pass=%zu (%s)|first_blocked=20001 (%s)|bn_pow_u32_20001=%s|bn_pow_u32_20033=%s\n",
           b_pass_bits, bn_status_name(r_pass), bn_status_name(r_fail),
           bn_status_name(b_20001), bn_status_name(b_pow_ov));

    /* 2. AST nesting depth: 32 vs 33 */
    char depth_expr[128];
    int last_depth_pass = 0, first_depth_block = 0;
    for (int d = 30; d <= 34; d++) {
        size_t pos = 0U;
        for (int j = 0; j < d; j++) depth_expr[pos++] = '(';
        depth_expr[pos++] = '1';
        for (int j = 0; j < d; j++) depth_expr[pos++] = ')';
        depth_expr[pos] = '\0';
        calc_evaluate(depth_expr, r);
        if (r->status == CALC_PASS) last_depth_pass = d;
        else if (first_depth_block == 0) first_depth_block = d;
    }
    lab_check("S10-AST-DEPTH", last_depth_pass == 32 && first_depth_block == 33,
              "AST depth limit 32 PASS / 33 BLOCKED");
    printf("LIMIT|AST_depth|last_pass=%d|first_blocked=%d\n", last_depth_pass, first_depth_block);

    /* 3. Exponent limit via parser: 2^4096 vs 2^4097 */
    calc_evaluate("2^4096", r);
    CalcStatus e4096 = r->status;
    calc_evaluate("2^4097", r);
    CalcStatus e4097 = r->status;
    lab_check("S10-EXPONENT", (e4096 == CALC_PASS || e4096 == CALC_PRECISION_DRIFT) && e4097 == CALC_FAIL_CLOSED_BLOCKED,
              "Exponent limit 4096 PASS/DRIFT / 4097 BLOCKED");
    printf("LIMIT|Exponent|last_pass=4096 (%s)|first_blocked=4097 (%s)\n",
           calc_status_name(e4096), calc_status_name(e4097));

    /* 4. Input length limit: 200 vs 201 */
    char len_expr[220];
    memset(len_expr, ' ', 201U);
    len_expr[0] = '1';
    len_expr[199] = ' ';
    len_expr[200] = '\0';
    calc_evaluate(len_expr, r);
    CalcStatus l200 = r->status;
    len_expr[200] = ' ';
    len_expr[201] = '\0';
    calc_evaluate(len_expr, r);
    CalcStatus l201 = r->status;
    lab_check("S10-INPUT-LEN", l200 == CALC_PASS && l201 == CALC_FAIL_CLOSED_BLOCKED,
              "Input length 200 PASS / 201 BLOCKED");
    printf("LIMIT|Input_length|last_pass=200 (%s)|first_blocked=201 (%s)\n",
           calc_status_name(l200), calc_status_name(l201));

    /* 5. Max AST nodes reachable within CALC_MAX_INPUT_LEN=200 ("1+1+...+1" -> 99 '+' + 100 '1' = 199 chars = 199 nodes) */
    char chain_expr[204];
    size_t cp = 0U;
    chain_expr[cp++] = '1';
    while (cp + 2U <= 200U) {
        chain_expr[cp++] = '+';
        chain_expr[cp++] = '1';
    }
    chain_expr[cp] = '\0';
    calc_evaluate(chain_expr, r);
    lab_check("S10-AST-NODES-200", r->status == CALC_PASS && r->node_count == 199,
              "199-char addition chain builds 199 AST nodes and passes");
    printf("LIMIT|AST_nodes_within_200chars|last_pass=%d nodes (len=%zu, exact=%s)|theoretical_cap=%d\n",
           r->node_count, cp, r->exact_frac, CALC_MAX_NODES);

    /* 6. BigRat expression power boundary for (1 + 1/1000000007)^e: binary search last PASS e */
    int lo = 500, hi = 700, best_e = 500;
    while (lo <= hi) {
        int mid = (lo + hi) / 2;
        char ebuf[64];
        snprintf(ebuf, sizeof(ebuf), "(1+1/1000000007)^%d", mid);
        calc_evaluate(ebuf, r);
        if (r->status != CALC_FAIL_CLOSED_BLOCKED) {
            best_e = mid;
            lo = mid + 1;
        } else {
            hi = mid - 1;
        }
    }
    char ebuf_ok[64], ebuf_blk[64];
    snprintf(ebuf_ok, sizeof(ebuf_ok), "(1+1/1000000007)^%d", best_e);
    snprintf(ebuf_blk, sizeof(ebuf_blk), "(1+1/1000000007)^%d", best_e + 1);
    calc_evaluate(ebuf_ok, r);
    size_t ok_nb = bn_bit_length(&r->exact_rat.num);
    size_t ok_db = bn_bit_length(&r->exact_rat.den);
    size_t ok_flen = strlen(r->exact_frac);
    calc_evaluate(ebuf_blk, r);
    printf("LIMIT|BigRat_pow_(1+1/1e9+7)^e|last_pass=e=%d (num=%zub, den=%zub, frac_len=%zu)|first_blocked=e=%d (%s)\n",
           best_e, ok_nb, ok_db, ok_flen, best_e + 1, r->block_reason);

    /* 7. Result string truncation boundary (exact_frac[7000]) */
    calc_evaluate("2^4096", r);
    printf("LIMIT|Result_exact_frac_buf|cap=7000|2^4096_len=%zu|last_pass_pow_frac_len=%zu\n",
           strlen(r->exact_frac), ok_flen);

    free(r);
}

/* =========================================================================
 * LAB-S10B: Telemetry Counter Integrity, Ring Wrap-Around & Reset Check
 * ========================================================================= */
static void lab_stage10b_telemetry_integrity(void) {
    printf("\n=== LAB-S10B: TELEMETRY INTEGRITY, RING WRAP-AROUND & RESET ===\n");
    CalcResult *r = (CalcResult *)calloc(1U, sizeof(CalcResult));
    if (!r) {
        lab_check("S10B-ALLOC", 0, "calloc CalcResult failed");
        return;
    }

    fv_perf_set_enabled(1);
    fv_perf_reset();
    FvLatencySummary lat;
    FvLatencyStatus st0 = fv_perf_get_ring_summary(&lat);
    int reset_clean = (st0 == FV_LATENCY_EMPTY && g_fv_perf.completed_evals == 0U &&
                       g_fv_perf.failed_evals == 0U && g_fv_perf.ring_count == 0U &&
                       g_fv_perf.ring_total_seen == 0U && g_fv_perf.http_requests == 0U &&
                       g_fv_perf.ssr_renders == 0U);
    lab_check("S10B-RESET-CLEAN", reset_clean, "fv_perf_reset zeroes all counters and rings");

    /* 6 distinct evals covering all 4 outcome classes (2 PASS, 2 PRECISION_DRIFT, 1 FLOAT_ONLY, 1 BLOCKED) */
    calc_evaluate("1/3 + 1/6", r);      /* PASS */
    calc_evaluate("0.1 + 0.2", r);      /* PRECISION_DRIFT */
    calc_evaluate("sin(0.5)", r);       /* FLOAT_ONLY */
    calc_evaluate("1 / 0", r);          /* FAIL_CLOSED_BLOCKED */
    calc_evaluate("2^10 * 3^5", r);     /* PASS */
    calc_evaluate("2^100 * 3^50", r);   /* PRECISION_DRIFT (180-bit integer exceeds f64 53-bit significand) */

    int cnt_ok = (g_fv_perf.completed_evals == 6U &&
                  g_fv_perf.pass_evals == 2U &&
                  g_fv_perf.drift_evals == 2U &&
                  g_fv_perf.float_only_evals == 1U &&
                  g_fv_perf.failed_evals == 1U &&
                  g_fv_perf.bigint_ops > 0U &&
                  g_fv_perf.bigrat_ops > 0U &&
                  g_fv_perf.ring_count == 6U &&
                  g_fv_perf.ring_total_seen == 6U);
    lab_check("S10B-COUNTER-EXACT", cnt_ok, "6 evals match exact outcome & op counters");

    /* Ring wrap-around overwrite check: 300 more evals -> total_seen=306, ring_count=256 */
    for (int i = 0; i < 300; i++) calc_evaluate("1/3 + 1/6", r);
    FvLatencyStatus st_wrap = fv_perf_get_ring_summary(&lat);
    int wrap_ok = (st_wrap == FV_LATENCY_OK &&
                   g_fv_perf.completed_evals == 306U &&
                   g_fv_perf.ring_count == FV_PERF_RING_CAP &&
                   g_fv_perf.ring_total_seen == 306U &&
                   g_fv_perf.ring_head == (306U % FV_PERF_RING_CAP) &&
                   lat.count == FV_PERF_RING_CAP &&
                   lat.min_us <= lat.median_us && lat.median_us <= lat.p90_us &&
                   lat.p90_us <= lat.p95_us && lat.p95_us <= lat.p99_us && lat.p99_us <= lat.max_us);
    lab_check("S10B-RING-WRAPAROUND", wrap_ok, "306 writes wrap 256-cap ring with exact head & monotonic percentiles");

    /* Post-reset stale state clearance */
    fv_perf_reset();
    FvLatencyStatus st_after = fv_perf_get_ring_summary(&lat);
    int after_clean = (st_after == FV_LATENCY_EMPTY && g_fv_perf.completed_evals == 0U &&
                       g_fv_perf.ring_total_seen == 0U && g_fv_perf.eval_seq_id == 0U);
    lab_check("S10B-POST-RESET-NO-STALE", after_clean, "Post-reset leaves zero stale metrics");

    printf("TELEMETRY_INTEGRITY|reset_clean=%s|counters=%s|wrap_306_cap256=%s|post_reset=%s\n",
           reset_clean ? "PASS" : "FAIL", cnt_ok ? "PASS" : "FAIL",
           wrap_ok ? "PASS" : "FAIL", after_clean ? "PASS" : "FAIL");
    free(r);
}

/* =========================================================================
 * LAB-S11: Load, Fault, Stability & Isolated fork()+setrlimit Simulation
 * ========================================================================= */
typedef struct {
    int trials;
    int budget_blocked;
    int other_err;
    int unexpected_pass;
    int recovery_gcd;
    int recovery_rat;
    int recovery_eval;
    double total_ms;
    double ops_s;
    double min_us;
    double med_us;
    double mean_us;
    double p90_us;
    double p95_us;
    double p99_us;
    double max_us;
    long rss_start_kb;
    long rss_end_kb;
    long peak_rss_kb;
} BudgetSimReport;

static void lab_stage11_simulation(void) {
    printf("\n=== LAB-S11: LOAD, STABILITY, 1000x FAULT & ISOLATED RLIMIT SIMULATION ===\n");
    CalcResult *r = (CalcResult *)calloc(1U, sizeof(CalcResult));
    uint64_t *samples = (uint64_t *)malloc(10000U * sizeof(uint64_t));
    if (!r || !samples) {
        lab_check("S11-ALLOC", 0, "Allocation failure in stage 11");
        free(r); free(samples);
        return;
    }

    /* 1. Burst load: 10,000 rapid small evaluations (full stats including mean & P90) */
    static const char *burst_exprs[5] = {
        "1/3 + 1/6",
        "0.1 + 0.2",
        "2^32 - 1",
        "ncr(20, 10)",
        "sin(pi / 6)"
    };
    FvOsSnapshot os_start, os_end;
    fv_perf_sample_os(&os_start);
    uint64_t t_burst0 = fv_perf_now_ns();
    int burst_err = 0;
    for (size_t i = 0; i < 10000U; i++) {
        uint64_t t0 = fv_perf_now_ns();
        calc_evaluate(burst_exprs[i % 5U], r);
        uint64_t t1 = fv_perf_now_ns();
        samples[i] = t1 - t0;
        if (r->status == CALC_FAIL_CLOSED_BLOCKED) burst_err++;
    }
    uint64_t t_burst1 = fv_perf_now_ns();
    fv_perf_sample_os(&os_end);
    FvLatencySummary lat_b;
    FvLatencyStatus st_b_lat = fv_perf_compute_latency(samples, 10000U, &lat_b);
    lab_check("S11-BURST-10K", burst_err == 0 && st_b_lat == FV_LATENCY_OK,
              "10,000 burst evals had unexpected block or latency error");
    printf("SIM_BURST_10K|samples=10000|total_ms=%.2f|ops_s=%.1f|min=%.2f|med=%.2f|mean=%.2f|p90=%.2f|p95=%.2f|p99=%.2f|max=%.2f|rss_start=%ld|rss_end=%ld|rss_delta=%ld|peak_rss=%ld\n",
           (double)(t_burst1 - t_burst0) / 1e6,
           10000.0 / ((double)(t_burst1 - t_burst0) / 1e9),
           lat_b.min_us, lat_b.median_us, lat_b.mean_us,
           lat_b.p90_us, lat_b.p95_us, lat_b.p99_us, lat_b.max_us,
           os_start.has_rss ? os_start.rss_kb : -1L,
           os_end.has_rss ? os_end.rss_kb : -1L,
           (os_end.has_rss && os_start.has_rss) ? (os_end.rss_kb - os_start.rss_kb) : 0L,
           os_end.has_peak_rss ? os_end.peak_rss_kb : -1L);

    /* 2. Sustained mixed workload (2,000 iterations: full stats + first/second half stability) */
    static const char *mix_exprs[8] = {
        "(1+1/1000000007)^20",
        "1/1+1/2+1/3+1/4+1/5+1/6+1/7+1/8+1/9+1/10",
        "(2^200 + 3^100) * (2^200 - 3^100)",
        "0.1 + 0.2 - 0.3",
        "1 / 0",
        "((((((((((((((((((((((((((((((((((1))))))))))))))))))))))))))))))))))",
        "2^5000",
        "100! / 95!"
    };
    char first_frac[8][128];
    CalcStatus first_st[8];
    int det_mismatch = 0;
    fv_perf_sample_os(&os_start);
    uint64_t t_mix0 = fv_perf_now_ns();
    for (size_t i = 0; i < 2000U; i++) {
        size_t k = i % 8U;
        uint64_t t0 = fv_perf_now_ns();
        calc_evaluate(mix_exprs[k], r);
        uint64_t t1 = fv_perf_now_ns();
        samples[i] = t1 - t0;
        if (i < 8U) {
            first_st[k] = r->status;
            snprintf(first_frac[k], sizeof(first_frac[k]), "%.120s", r->exact_frac);
        } else {
            if (r->status != first_st[k] || strncmp(r->exact_frac, first_frac[k], 120U) != 0) {
                det_mismatch++;
            }
        }
    }
    uint64_t t_mix1 = fv_perf_now_ns();
    fv_perf_sample_os(&os_end);
    FvLatencySummary lat_m, lat_h1, lat_h2;
    FvLatencyStatus st_m_lat = fv_perf_compute_latency(samples, 2000U, &lat_m);
    fv_perf_compute_latency(samples, 1000U, &lat_h1);
    fv_perf_compute_latency(samples + 1000U, 1000U, &lat_h2);
    lab_check("S11-MIXED-DETERMINISM", det_mismatch == 0 && st_m_lat == FV_LATENCY_OK,
              "Sustained mixed workload determinism mismatch");
    printf("SIM_MIXED_2K|samples=2000|total_ms=%.2f|ops_s=%.1f|min=%.2f|med=%.2f|mean=%.2f|p90=%.2f|p95=%.2f|p99=%.2f|max=%.2f|first_half_med=%.2f|second_half_med=%.2f|rss_start=%ld|rss_end=%ld|rss_delta=%ld|peak_rss=%ld|det_mismatch=%d\n",
           (double)(t_mix1 - t_mix0) / 1e6,
           2000.0 / ((double)(t_mix1 - t_mix0) / 1e9),
           lat_m.min_us, lat_m.median_us, lat_m.mean_us,
           lat_m.p90_us, lat_m.p95_us, lat_m.p99_us, lat_m.max_us,
           lat_h1.median_us, lat_h2.median_us,
           os_start.has_rss ? os_start.rss_kb : -1L,
           os_end.has_rss ? os_end.rss_kb : -1L,
           (os_end.has_rss && os_start.has_rss) ? (os_end.rss_kb - os_start.rss_kb) : 0L,
           os_end.has_peak_rss ? os_end.peak_rss_kb : -1L,
           det_mismatch);

    /* 3. Fault simulation: invalid session & audit tamper detection */
    {
        SessionStore *store = (SessionStore *)calloc(1U, sizeof(SessionStore));
        if (store) {
            session_store_init(store, NULL);
            int created = 0, invalid_sid = 0;
            CalcSession *s = session_lookup_or_create(store, "BAD_TOKEN_INVALID", time(NULL), &created, &invalid_sid);
            lab_check("S11-FAULT-BAD-SID", s != NULL && invalid_sid == 1, "Invalid SID triggers clean replacement");
            if (s) {
                calc_evaluate("1/3 + 1/6", r);
                session_record_eval(store, s, r);
                int v_ok = audit_verify(&s->audit);
                audit_tamper(&s->audit);
                int v_tamper = audit_verify(&s->audit);
                audit_restore(&s->audit);
                int v_restored = audit_verify(&s->audit);
                lab_check("S11-FAULT-AUDIT-TAMPER", v_ok && !v_tamper && v_restored,
                          "Audit chain detects tamper and restores cleanly");
                printf("SIM_FAULT_AUDIT|initial=%s|tampered_detected=%s|restored=%s\n",
                       v_ok ? "PASS" : "FAIL", !v_tamper ? "PASS" : "FAIL", v_restored ? "PASS" : "FAIL");
            }
            session_store_free(store);
            free(store);
        }
    }

    /* 4. Isolated fork() child with setrlimit(RLIMIT_CPU=5s, RLIMIT_AS=256MB) */
    fflush(stdout);
    pid_t pid = fork();
    if (pid == 0) {
        struct rlimit rl_cpu;
        rl_cpu.rlim_cur = 5U;
        rl_cpu.rlim_max = 5U;
        (void)setrlimit(RLIMIT_CPU, &rl_cpu);
#if !defined(__SANITIZE_ADDRESS__)
        struct rlimit rl_as;
        rl_as.rlim_cur = 256ULL * 1024ULL * 1024ULL;
        rl_as.rlim_max = 256ULL * 1024ULL * 1024ULL;
        (void)setrlimit(RLIMIT_AS, &rl_as);
#endif
        CalcResult *cr = (CalcResult *)calloc(1U, sizeof(CalcResult));
        if (!cr) _exit(2);
        calc_evaluate("(1+1/1000000007)^250", cr);
        int ok = (cr->status == CALC_PASS || cr->status == CALC_PRECISION_DRIFT);
        calc_evaluate("(1+1/1000000007)^1024", cr);
        ok = ok && (cr->status == CALC_FAIL_CLOSED_BLOCKED);
        free(cr);
        _exit(ok ? 0 : 3);
    } else if (pid > 0) {
        int wst = 0;
        waitpid(pid, &wst, 0);
        int child_ok = (WIFEXITED(wst) && WEXITSTATUS(wst) == 0);
        lab_check("S11-FORK-RLIMIT", child_ok, "Isolated fork()+setrlimit child exited cleanly");
        printf("SIM_ISOLATED_RLIMIT|status=%s|exit_code=%d\n",
               child_ok ? "PASS" : "FAIL", WIFEXITED(wst) ? WEXITSTATUS(wst) : -1);
    } else {
        lab_check("S11-FORK-RLIMIT", 0, "fork() failed");
    }

    /* 5. Continuous malformed & adversarial input burst: 1,020 fixed-order requests (85 x 12 classes) */
    {
        char overlen_expr[212];
        memset(overlen_expr, '1', 205U);
        overlen_expr[205] = '\0';
        const char *bad_exprs[12];
        bad_exprs[0]  = "";
        bad_exprs[1]  = "2++3";
        bad_exprs[2]  = "(((1+2)";
        bad_exprs[3]  = "1 / 0";
        bad_exprs[4]  = "0^-1";
        bad_exprs[5]  = "sqrt(-1)";
        bad_exprs[6]  = "log(0)";
        bad_exprs[7]  = "unknown_fn(123)";
        bad_exprs[8]  = "2^5000";
        bad_exprs[9]  = "(((((((((((((((((((((((((((((((((((1)))))))))))))))))))))))))))))))))))";
        bad_exprs[10] = overlen_expr;
        bad_exprs[11] = "1e999999";

        /* Prepare a live session to verify zero session corruption across burst */
        SessionStore *mstore = (SessionStore *)calloc(1U, sizeof(SessionStore));
        CalcSession *msess = NULL;
        if (mstore) {
            session_store_init(mstore, NULL);
            int cr = 0, iv = 0;
            msess = session_lookup_or_create(mstore, NULL, time(NULL), &cr, &iv);
            calc_evaluate("1/3 + 1/6", r);
            if (msess) session_record_eval(mstore, msess, r);
        }

        uint64_t oom_before = g_fv_perf.oom_count;
        fv_perf_sample_os(&os_start);
        uint64_t t_bad0 = fv_perf_now_ns();
        int bad_blocked = 0;
        int unexpected_pass = 0;
        const size_t n_bad = 1020U;
        for (size_t i = 0; i < n_bad; i++) {
            uint64_t t0 = fv_perf_now_ns();
            calc_evaluate(bad_exprs[i % 12U], r);
            uint64_t t1 = fv_perf_now_ns();
            samples[i] = t1 - t0;
            if (r->status == CALC_FAIL_CLOSED_BLOCKED) bad_blocked++;
            else unexpected_pass++;
        }
        uint64_t t_bad1 = fv_perf_now_ns();
        fv_perf_sample_os(&os_end);

        /* Verify zero state leak & zero session corruption post-burst */
        calc_evaluate("1/3 + 1/6", r);
        int no_state_leak = (r->status == CALC_PASS && r->has_exact && strcmp(r->exact_frac, "1/2") == 0);
        int sess_intact = (msess != NULL && audit_verify(&msess->audit) && msess->audit.count == 1U);
        if (mstore) { session_store_free(mstore); free(mstore); }

        FvLatencySummary lat_bad, lat_bh1, lat_bh2;
        FvLatencyStatus st_bad = fv_perf_compute_latency(samples, n_bad, &lat_bad);
        fv_perf_compute_latency(samples, n_bad / 2U, &lat_bh1);
        fv_perf_compute_latency(samples + (n_bad / 2U), n_bad / 2U, &lat_bh2);
        uint64_t oom_delta = g_fv_perf.oom_count - oom_before;

        lab_check("S11-MALFORMED-1K",
                  st_bad == FV_LATENCY_OK && bad_blocked == (int)n_bad && unexpected_pass == 0 &&
                  no_state_leak && sess_intact && oom_delta == 0U,
                  "All 1,020 malformed/boundary inputs must Fail-Closed with 0 leak & intact session");
        printf("SIM_MALFORMED_1K|samples=%zu|classes=12|blocked=%d|unexpected_pass=%d|total_ms=%.2f|ops_s=%.1f|min=%.2f|med=%.2f|mean=%.2f|p90=%.2f|p95=%.2f|p99=%.2f|max=%.2f|h1_med=%.2f|h2_med=%.2f|rss_start=%ld|rss_end=%ld|rss_delta=%ld|peak_rss=%ld|oom=%" PRIu64 "|state_ok=%s|sess_ok=%s\n",
               n_bad, bad_blocked, unexpected_pass,
               (double)(t_bad1 - t_bad0) / 1e6,
               (double)n_bad / ((double)(t_bad1 - t_bad0) / 1e9),
               lat_bad.min_us, lat_bad.median_us, lat_bad.mean_us,
               lat_bad.p90_us, lat_bad.p95_us, lat_bad.p99_us, lat_bad.max_us,
               lat_bh1.median_us, lat_bh2.median_us,
               os_start.has_rss ? os_start.rss_kb : -1L,
               os_end.has_rss ? os_end.rss_kb : -1L,
               (os_end.has_rss && os_start.has_rss) ? (os_end.rss_kb - os_start.rss_kb) : 0L,
               os_end.has_peak_rss ? os_end.peak_rss_kb : -1L,
               oom_delta, no_state_leak ? "PASS" : "FAIL", sess_intact ? "PASS" : "FAIL");
    }

    /* 6. Isolated 1,000x Continuous Work-Budget Exhaustion & Post-Failure Recovery Simulation */
    {
        int pfd[2];
        if (pipe(pfd) != 0) {
            lab_check("S11-BUDGET-1K-PIPE", 0, "pipe() failed");
        } else {
            fflush(stdout);
            pid_t bpid = fork();
            if (bpid == 0) {
                close(pfd[0]);
                struct rlimit rl_cpu;
                rl_cpu.rlim_cur = 15U;
                rl_cpu.rlim_max = 15U;
                (void)setrlimit(RLIMIT_CPU, &rl_cpu);
#if !defined(__SANITIZE_ADDRESS__)
                struct rlimit rl_as;
                rl_as.rlim_cur = 256ULL * 1024ULL * 1024ULL;
                rl_as.rlim_max = 256ULL * 1024ULL * 1024ULL;
                (void)setrlimit(RLIMIT_AS, &rl_as);
#endif
                BudgetSimReport rep;
                memset(&rep, 0, sizeof(rep));
                rep.trials = 1000;

                BigInt *ba = (BigInt *)calloc(1U, sizeof(BigInt));
                BigInt *bb = (BigInt *)calloc(1U, sizeof(BigInt));
                BigInt *bg = (BigInt *)calloc(1U, sizeof(BigInt));
                uint64_t *bsamp = (uint64_t *)malloc(1000U * sizeof(uint64_t));
                CalcResult *cr = (CalcResult *)calloc(1U, sizeof(CalcResult));
                if (!ba || !bb || !bg || !bsamp || !cr) _exit(2);

                uint64_t brng = LAB_PRNG_SEED ^ 0xBEEF16ULL;
                lab_make_bigint_bits(ba, 4096U, &brng, 1);
                lab_make_bigint_bits(bb, 4096U, &brng, 1);

                FvOsSnapshot bs0, bs1;
                fv_perf_sample_os(&bs0);
                rep.rss_start_kb = bs0.has_rss ? bs0.rss_kb : -1L;

                uint64_t bt0 = fv_perf_now_ns();
                for (int i = 0; i < 1000; i++) {
                    bn_budget_reset(500ULL);
                    uint64_t t0 = fv_perf_now_ns();
                    BnStatus st = bn_gcd(bg, ba, bb);
                    uint64_t t1 = fv_perf_now_ns();
                    bsamp[i] = t1 - t0;
                    if (st == BN_ERR_BUDGET) rep.budget_blocked++;
                    else if (st == BN_OK) rep.unexpected_pass++;
                    else rep.other_err++;
                }
                uint64_t bt1 = fv_perf_now_ns();
                fv_perf_sample_os(&bs1);
                rep.rss_end_kb = bs1.has_rss ? bs1.rss_kb : -1L;
                rep.peak_rss_kb = bs1.has_peak_rss ? bs1.peak_rss_kb : -1L;

                FvLatencySummary blat;
                fv_perf_compute_latency(bsamp, 1000U, &blat);
                rep.total_ms = (double)(bt1 - bt0) / 1e6;
                rep.ops_s = 1000.0 / ((double)(bt1 - bt0) / 1e9);
                rep.min_us = blat.min_us;
                rep.med_us = blat.median_us;
                rep.mean_us = blat.mean_us;
                rep.p90_us = blat.p90_us;
                rep.p95_us = blat.p95_us;
                rep.p99_us = blat.p99_us;
                rep.max_us = blat.max_us;

                /* Post-failure recovery verification: normal BigInt GCD, BigRat add, and calc_evaluate */
                bn_budget_reset(BN_DEFAULT_WORK_BUDGET);
                BigInt r1, r2, rg;
                bn_from_u64(&r1, 1071ULL);
                bn_from_u64(&r2, 462ULL);
                BnStatus sg = bn_gcd(&rg, &r1, &r2);
                rep.recovery_gcd = (sg == BN_OK && rg.len == 1U && rg.limbs[0] == 21U);

                BigRat ra1, rb1, rc1;
                rat_from_i64(&ra1, 1LL, 3LL);
                rat_from_i64(&rb1, 1LL, 6LL);
                BnStatus sr = rat_add(&rc1, &ra1, &rb1);
                rep.recovery_rat = (sr == BN_OK && rc1.num.len == 1U && rc1.num.limbs[0] == 1U &&
                                    rc1.den.len == 1U && rc1.den.limbs[0] == 2U);

                calc_evaluate("(1+1/1000000007)^20", cr);
                rep.recovery_eval = (cr->has_exact &&
                                     (cr->status == CALC_PASS || cr->status == CALC_PRECISION_DRIFT) &&
                                     bn_bit_length(&cr->exact_rat.den) > 590U);

                ssize_t wr = write(pfd[1], &rep, sizeof(rep));
                (void)wr;
                close(pfd[1]);
                free(ba); free(bb); free(bg); free(bsamp); free(cr);
                _exit((rep.budget_blocked == 1000 && rep.other_err == 0 && rep.unexpected_pass == 0 &&
                       rep.recovery_gcd && rep.recovery_rat && rep.recovery_eval) ? 0 : 3);
            } else if (bpid > 0) {
                close(pfd[1]);
                BudgetSimReport rep;
                memset(&rep, 0, sizeof(rep));
                size_t got = 0U;
                while (got < sizeof(rep)) {
                    ssize_t n = read(pfd[0], ((char *)&rep) + got, sizeof(rep) - got);
                    if (n <= 0) break;
                    got += (size_t)n;
                }
                close(pfd[0]);
                int wst = 0;
                waitpid(bpid, &wst, 0);
                int ok_1k = (WIFEXITED(wst) && WEXITSTATUS(wst) == 0 && got == sizeof(rep) &&
                             rep.budget_blocked == 1000 && rep.other_err == 0 && rep.unexpected_pass == 0 &&
                             rep.recovery_gcd && rep.recovery_rat && rep.recovery_eval);
                lab_check("S11-BUDGET-1K-RECOVERY", ok_1k,
                          "1,000 consecutive tight-budget GCD trials Fail-Closed + 100% recovery");
                printf("SIM_BUDGET_1K|limit=500|trials=%d|budget_blocked=%d|other_err=%d|unexpected_pass=%d|total_ms=%.2f|ops_s=%.1f|min=%.2f|med=%.2f|mean=%.2f|p90=%.2f|p95=%.2f|p99=%.2f|max=%.2f|rss_start=%ld|rss_end=%ld|rss_delta=%ld|peak_rss=%ld|rec_gcd=%s|rec_rat=%s|rec_eval=%s\n",
                       rep.trials, rep.budget_blocked, rep.other_err, rep.unexpected_pass,
                       rep.total_ms, rep.ops_s,
                       rep.min_us, rep.med_us, rep.mean_us, rep.p90_us, rep.p95_us, rep.p99_us, rep.max_us,
                       rep.rss_start_kb, rep.rss_end_kb,
                       (rep.rss_end_kb >= 0 && rep.rss_start_kb >= 0) ? (rep.rss_end_kb - rep.rss_start_kb) : 0L,
                       rep.peak_rss_kb,
                       rep.recovery_gcd ? "PASS" : "FAIL",
                       rep.recovery_rat ? "PASS" : "FAIL",
                       rep.recovery_eval ? "PASS" : "FAIL");
            } else {
                close(pfd[0]);
                close(pfd[1]);
                lab_check("S11-BUDGET-1K-FORK", 0, "fork() failed for SIM_BUDGET_1K");
            }
        }
    }

    free(r);
    free(samples);
}

int run_lab_suite(void) {
    g_lab_pass = 0;
    g_lab_fail = 0;
    g_lab_blocked = 0;

    printf("=========================================================================\n");
    printf("Formal Verification Calculator v1.0.5 — Round 16 Mathematical Engine Lab\n");
    printf("BN_MAX_BITS=%d BN_MAX_LIMBS=%d WORK_BUDGET=%" PRIu64 " MAX_EXP=%d MAX_DEPTH=%d\n",
           BN_MAX_BITS, BN_MAX_LIMBS, (uint64_t)BN_DEFAULT_WORK_BUDGET,
           CALC_MAX_EXPONENT, CALC_MAX_NESTING);
    printf("=========================================================================\n");

    FvOsSnapshot os0, os1;
    fv_perf_sample_os(&os0);

    lab_stage3_overhead();
    lab_stage3b_latency_unit();
    lab_stage3c_overhead_matrix();
    lab_stage4_bigint();
    lab_stage5_bigrat();
    lab_stage5b_bigrat_boundaries();
    lab_stage6_power_and_r14();
    lab_stage7_diag_unit();
    lab_stage8_vnv_and_properties();
    lab_stage9_ast_and_codegen();
    lab_stage10_limits();
    lab_stage10b_telemetry_integrity();
    lab_stage11_simulation();

    fv_perf_sample_os(&os1);
    printf("\n=== LAB-SUMMARY ===\n");
    printf("OS_FINAL|rss_kb=%ld|peak_rss_kb=%ld|cpu_user_ms=%.2f|cpu_sys_ms=%.2f|cpu_total_ms=%.2f\n",
           os1.has_rss ? os1.rss_kb : -1L,
           os1.has_peak_rss ? os1.peak_rss_kb : -1L,
           os1.has_cpu_time ? os1.cpu_user_ms : -1.0,
           os1.has_cpu_time ? os1.cpu_sys_ms : -1.0,
           os1.has_cpu_time ? os1.cpu_total_ms : -1.0);
    printf("LAB_RESULT: PASS=%d FAIL=%d EXPECTED_BLOCKED=%d\n",
           g_lab_pass, g_lab_fail, g_lab_blocked);
    return g_lab_fail == 0 ? 0 : 1;
}
