/*
 * SPDX-License-Identifier: MIT
 * Copyright (c) 2026 neko
 * 本ソフトウェアは現状のまま(AS IS)提供され、いかなる保証もありません。
 * 利用は自己責任で、作者(neko)は、法的に有効な範囲で、利用により生じた損害について責任を負いません。
 * 既知の制限は今後のアップデートで修正・改善する予定ですが、確約ではありません。
 */
#ifndef PERF_H
#define PERF_H

#include <stddef.h>
#include <stdint.h>
#include <time.h>

#define FV_PERF_RING_CAP 256U

typedef enum {
    FV_ENG_IDLE = 0,
    FV_ENG_EVALUATING = 1,
    FV_ENG_VNV = 2,
    FV_ENG_SSR = 3
} FvEngineState;

typedef enum {
    FV_VNV_IDLE = 0,
    FV_VNV_RUNNING = 1,
    FV_VNV_DONE = 2
} FvVnvState;

typedef enum {
    FV_OP_NONE = 0,
    FV_OP_EVAL = 1,
    FV_OP_CONVERT = 2,
    FV_OP_BIGINT = 3,
    FV_OP_BIGRAT = 4,
    FV_OP_GCD = 5,
    FV_OP_POW = 6
} FvPerfOpKind;

typedef enum {
    FV_LATENCY_OK = 0,
    FV_LATENCY_EMPTY = 1,
    FV_LATENCY_ALLOCATION_FAILED = 2,
    FV_LATENCY_INVALID_INPUT = 3
} FvLatencyStatus;

typedef enum {
    FV_HTTP_ROUTE_ROOT = 0,
    FV_HTTP_ROUTE_DIAG = 1,
    FV_HTTP_ROUTE_OP = 2,
    FV_HTTP_ROUTE_CONVERT = 3,
    FV_HTTP_ROUTE_OTHER = 4,
    FV_HTTP_ROUTE_COUNT = 5
} FvHttpRoute;

typedef struct {
    uint64_t samples[FV_PERF_RING_CAP];
    size_t count;
    size_t head;
    uint64_t total_seen;
    time_t last_wall;
} FvLatencyRing;

typedef struct {
    int enabled;
    FvEngineState state;
    FvVnvState vnv_state;
    FvPerfOpKind current_op;

    /* Safe opaque evaluation identifier — never stores raw user expressions */
    uint64_t eval_seq_id;
    uint64_t eval_start_mono_ns;
    uint64_t last_elapsed_ns;
    time_t last_update_wall;

    int last_ast_nodes;
    int last_ast_depth;
    int last_status; /* CalcStatus cast to int to avoid circular header includes */

    /* Operation counters */
    uint64_t bigint_ops;
    uint64_t bigrat_ops;
    uint64_t gcd_ops;
    uint64_t pow_ops;
    uint64_t div_ops;
    uint64_t cmp_ops;

    /* Evaluation outcome counters */
    uint64_t completed_evals;
    uint64_t pass_evals;
    uint64_t drift_evals;
    uint64_t float_only_evals;
    uint64_t failed_evals;
    uint64_t interrupted_evals;

    /* Cumulative phase timings (nanoseconds, CLOCK_MONOTONIC) */
    uint64_t ns_total;
    uint64_t ns_ast;
    uint64_t ns_bigint;
    uint64_t ns_bigrat;
    uint64_t ns_gcd;
    uint64_t ns_pow;
    uint64_t ns_conv;
    uint64_t ns_vnv;
    uint64_t ns_fmt;
    uint64_t ns_ssr;
    uint64_t ns_ssr_fmt;
    uint64_t ns_http;
    uint64_t ssr_renders;
    uint64_t ssr_fmt_renders;
    uint64_t http_requests;

    /* Last evaluation phase breakdown */
    uint64_t last_ns_ast;
    uint64_t last_ns_bigrat;
    uint64_t last_ns_vnv;
    uint64_t last_ns_fmt;
    uint64_t last_ns_ssr;
    uint64_t last_ns_ssr_fmt;
    uint64_t last_ns_http;

    /* Rolling latency sample ring for evaluation (nanoseconds) */
    uint64_t ring_ns[FV_PERF_RING_CAP];
    size_t ring_count;
    size_t ring_head;
    uint64_t ring_total_seen;

    /* Independent fixed-size SSR & HTTP per-route latency rings */
    FvLatencyRing ring_ssr;
    FvLatencyRing ring_ssr_fmt;
    FvLatencyRing ring_http_total;
    FvLatencyRing ring_http_route[FV_HTTP_ROUTE_COUNT];

    /* Instrumented allocator counters (StrBuf / session / engine heap wrappers) */
    uint64_t alloc_count;
    uint64_t free_count;
    uint64_t oom_count;
    uint64_t live_bytes;
    uint64_t max_live_bytes;
} FvPerfStats;

typedef struct {
    FvLatencyStatus status;
    size_t count;
    double min_us;
    double max_us;
    double mean_us;
    double median_us;
    double p90_us;
    double p95_us;
    double p99_us;
    double total_ms;
    double ops_per_sec;
} FvLatencySummary;

typedef struct {
    int has_rss;
    long rss_kb;
    int has_peak_rss;
    long peak_rss_kb;
    int has_vsize;
    long vsize_kb;
    int has_threads;
    long threads;
    int has_state;
    char proc_state[32];
    int has_cpu_time;
    double cpu_user_ms;
    double cpu_sys_ms;
    double cpu_total_ms;
    int has_cpu_pct;
    double cpu_pct;
    double sample_window_ms;
} FvOsSnapshot;

extern FvPerfStats g_fv_perf;

uint64_t fv_perf_now_ns(void);
void fv_perf_reset(void);
void fv_perf_set_enabled(int enabled);
int fv_perf_is_enabled(void);

const char *fv_perf_engine_state_name(FvEngineState st);
const char *fv_perf_vnv_state_name(FvVnvState st);
const char *fv_perf_op_kind_name(FvPerfOpKind op);
const char *fv_perf_latency_status_name(FvLatencyStatus st);
const char *fv_perf_http_route_name(FvHttpRoute route);

void fv_perf_record_eval_sample(uint64_t elapsed_ns, int ast_nodes, int ast_depth,
                                int calc_status, uint64_t ast_ns, uint64_t rat_ns,
                                uint64_t vnv_ns, uint64_t fmt_ns);
void fv_perf_record_ssr(uint64_t elapsed_ns);
void fv_perf_record_ssr_fmt(uint64_t elapsed_ns);
void fv_perf_record_http(uint64_t elapsed_ns);
void fv_perf_record_http_route(FvHttpRoute route, uint64_t elapsed_ns);
void fv_perf_record_alloc(size_t bytes);
void fv_perf_record_free(size_t bytes);
void fv_perf_record_oom(void);

FvLatencyStatus fv_perf_compute_latency(const uint64_t *samples_ns, size_t n, FvLatencySummary *out);
FvLatencyStatus fv_perf_get_ring_summary(FvLatencySummary *out);
FvLatencyStatus fv_perf_get_named_ring_summary(const FvLatencyRing *ring, FvLatencySummary *out);
void fv_perf_sample_os(FvOsSnapshot *out);

#endif /* PERF_H */
