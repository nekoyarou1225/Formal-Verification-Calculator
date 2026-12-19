/*
 * SPDX-License-Identifier: MIT
 * Copyright (c) 2026 neko
 * 本ソフトウェアは現状のまま(AS IS)提供され、いかなる保証もありません。
 * 利用は自己責任で、作者(neko)は、法的に有効な範囲で、利用により生じた損害について責任を負いません。
 * 既知の制限は今後のアップデートで修正・改善する予定ですが、確約ではありません。
 */
#include "perf.h"

#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/resource.h>
#include <time.h>

#ifdef FV_ENABLE_FAULT_INJECTION
void *fv_fi_malloc(size_t sz);
#define FV_PERF_MALLOC(sz) fv_fi_malloc(sz)
#else
#define FV_PERF_MALLOC(sz) malloc(sz)
#endif

FvPerfStats g_fv_perf = {
    1, FV_ENG_IDLE, FV_VNV_IDLE, FV_OP_NONE,
    0U, 0U, 0U, (time_t)0,
    0, 0, 0,
    0U, 0U, 0U, 0U, 0U, 0U,
    0U, 0U, 0U, 0U, 0U, 0U,
    0U, 0U, 0U, 0U, 0U, 0U, 0U, 0U, 0U, 0U, 0U, 0U, 0U, 0U, 0U,
    0U, 0U, 0U, 0U, 0U, 0U, 0U,
    {0U}, 0U, 0U, 0U,
    {{0U}, 0U, 0U, 0U, (time_t)0},
    {{0U}, 0U, 0U, 0U, (time_t)0},
    {{0U}, 0U, 0U, 0U, (time_t)0},
    {{{0U}, 0U, 0U, 0U, (time_t)0}},
    0U, 0U, 0U, 0U, 0U
};

static uint64_t g_last_cpu_mono_ns = 0U;
static double g_last_cpu_total_ms = 0.0;

static void fv_ring_push(FvLatencyRing *ring, uint64_t elapsed_ns) {
    if (!ring) return;
    ring->samples[ring->head] = elapsed_ns;
    ring->head = (ring->head + 1U) % FV_PERF_RING_CAP;
    if (ring->count < FV_PERF_RING_CAP) ring->count++;
    ring->total_seen++;
    ring->last_wall = time(NULL);
}

uint64_t fv_perf_now_ns(void) {
    struct timespec ts;
    if (clock_gettime(CLOCK_MONOTONIC, &ts) != 0) return 0U;
    return (uint64_t)ts.tv_sec * 1000000000ULL + (uint64_t)ts.tv_nsec;
}

void fv_perf_reset(void) {
    int was_enabled = g_fv_perf.enabled;
    memset(&g_fv_perf, 0, sizeof(g_fv_perf));
    g_fv_perf.enabled = was_enabled;
    g_fv_perf.state = FV_ENG_IDLE;
    g_fv_perf.vnv_state = FV_VNV_IDLE;
    g_fv_perf.current_op = FV_OP_NONE;
    g_last_cpu_mono_ns = 0U;
    g_last_cpu_total_ms = 0.0;
}

void fv_perf_set_enabled(int enabled) {
    g_fv_perf.enabled = enabled ? 1 : 0;
}

int fv_perf_is_enabled(void) {
    return g_fv_perf.enabled;
}

const char *fv_perf_engine_state_name(FvEngineState st) {
    switch (st) {
        case FV_ENG_IDLE:       return "IDLE";
        case FV_ENG_EVALUATING: return "EVALUATING";
        case FV_ENG_VNV:        return "VNV_RUNNING";
        case FV_ENG_SSR:        return "SSR_RENDERING";
        default:                return "UNKNOWN";
    }
}

const char *fv_perf_vnv_state_name(FvVnvState st) {
    switch (st) {
        case FV_VNV_IDLE:    return "IDLE";
        case FV_VNV_RUNNING: return "RUNNING";
        case FV_VNV_DONE:    return "DONE";
        default:             return "UNKNOWN";
    }
}

const char *fv_perf_op_kind_name(FvPerfOpKind op) {
    switch (op) {
        case FV_OP_NONE:    return "NONE";
        case FV_OP_EVAL:    return "CALC_EVAL";
        case FV_OP_CONVERT: return "UNIT_CONVERT";
        case FV_OP_BIGINT:  return "BIGINT";
        case FV_OP_BIGRAT:  return "BIGRAT";
        case FV_OP_GCD:     return "GCD";
        case FV_OP_POW:     return "POW";
        default:            return "UNKNOWN";
    }
}

const char *fv_perf_latency_status_name(FvLatencyStatus st) {
    switch (st) {
        case FV_LATENCY_OK:                return "OK";
        case FV_LATENCY_EMPTY:             return "EMPTY";
        case FV_LATENCY_ALLOCATION_FAILED: return "ALLOCATION_FAILED";
        case FV_LATENCY_INVALID_INPUT:     return "INVALID_INPUT";
        default:                           return "UNKNOWN";
    }
}

const char *fv_perf_http_route_name(FvHttpRoute route) {
    switch (route) {
        case FV_HTTP_ROUTE_ROOT:    return "GET /";
        case FV_HTTP_ROUTE_DIAG:    return "GET /diag";
        case FV_HTTP_ROUTE_OP:      return "POST /op";
        case FV_HTTP_ROUTE_CONVERT: return "POST /convert";
        case FV_HTTP_ROUTE_OTHER:   return "HTTP OTHER";
        default:                    return "HTTP UNKNOWN";
    }
}

void fv_perf_record_eval_sample(uint64_t elapsed_ns, int ast_nodes, int ast_depth,
                                int calc_status, uint64_t ast_ns, uint64_t rat_ns,
                                uint64_t vnv_ns, uint64_t fmt_ns) {
    if (!g_fv_perf.enabled) return;
    g_fv_perf.eval_seq_id++;
    g_fv_perf.completed_evals++;
    g_fv_perf.last_elapsed_ns = elapsed_ns;
    g_fv_perf.last_ast_nodes = ast_nodes;
    g_fv_perf.last_ast_depth = ast_depth;
    g_fv_perf.last_status = calc_status;
    g_fv_perf.last_update_wall = time(NULL);

    g_fv_perf.ns_total += elapsed_ns;
    g_fv_perf.ns_ast += ast_ns;
    g_fv_perf.ns_bigrat += rat_ns;
    g_fv_perf.ns_vnv += vnv_ns;
    g_fv_perf.ns_fmt += fmt_ns;

    g_fv_perf.last_ns_ast = ast_ns;
    g_fv_perf.last_ns_bigrat = rat_ns;
    g_fv_perf.last_ns_vnv = vnv_ns;
    g_fv_perf.last_ns_fmt = fmt_ns;

    /* CalcStatus enum values: 0=PASS, 1=PRECISION_DRIFT, 2=FLOAT_ONLY, 3=FAIL_CLOSED_BLOCKED */
    if (calc_status == 0) g_fv_perf.pass_evals++;
    else if (calc_status == 1) g_fv_perf.drift_evals++;
    else if (calc_status == 2) g_fv_perf.float_only_evals++;
    else g_fv_perf.failed_evals++;

    g_fv_perf.ring_ns[g_fv_perf.ring_head] = elapsed_ns;
    g_fv_perf.ring_head = (g_fv_perf.ring_head + 1U) % FV_PERF_RING_CAP;
    if (g_fv_perf.ring_count < FV_PERF_RING_CAP) g_fv_perf.ring_count++;
    g_fv_perf.ring_total_seen++;
}

void fv_perf_record_ssr(uint64_t elapsed_ns) {
    if (!g_fv_perf.enabled) return;
    g_fv_perf.ssr_renders++;
    g_fv_perf.ns_ssr += elapsed_ns;
    g_fv_perf.last_ns_ssr = elapsed_ns;
    fv_ring_push(&g_fv_perf.ring_ssr, elapsed_ns);
}

void fv_perf_record_ssr_fmt(uint64_t elapsed_ns) {
    if (!g_fv_perf.enabled) return;
    g_fv_perf.ssr_fmt_renders++;
    g_fv_perf.ns_ssr_fmt += elapsed_ns;
    g_fv_perf.last_ns_ssr_fmt = elapsed_ns;
    fv_ring_push(&g_fv_perf.ring_ssr_fmt, elapsed_ns);
}

void fv_perf_record_http(uint64_t elapsed_ns) {
    if (!g_fv_perf.enabled) return;
    g_fv_perf.http_requests++;
    g_fv_perf.ns_http += elapsed_ns;
    g_fv_perf.last_ns_http = elapsed_ns;
    fv_ring_push(&g_fv_perf.ring_http_total, elapsed_ns);
}

void fv_perf_record_http_route(FvHttpRoute route, uint64_t elapsed_ns) {
    if (!g_fv_perf.enabled) return;
    if ((int)route < 0 || route >= FV_HTTP_ROUTE_COUNT) route = FV_HTTP_ROUTE_OTHER;
    fv_ring_push(&g_fv_perf.ring_http_route[route], elapsed_ns);
}

void fv_perf_record_alloc(size_t bytes) {
    if (!g_fv_perf.enabled) return;
    g_fv_perf.alloc_count++;
    g_fv_perf.live_bytes += (uint64_t)bytes;
    if (g_fv_perf.live_bytes > g_fv_perf.max_live_bytes) {
        g_fv_perf.max_live_bytes = g_fv_perf.live_bytes;
    }
}

void fv_perf_record_free(size_t bytes) {
    if (!g_fv_perf.enabled) return;
    g_fv_perf.free_count++;
    if (g_fv_perf.live_bytes >= (uint64_t)bytes) {
        g_fv_perf.live_bytes -= (uint64_t)bytes;
    } else {
        g_fv_perf.live_bytes = 0U;
    }
}

void fv_perf_record_oom(void) {
    g_fv_perf.oom_count++;
}

static int cmp_u64(const void *a, const void *b) {
    uint64_t va = *(const uint64_t *)a;
    uint64_t vb = *(const uint64_t *)b;
    if (va < vb) return -1;
    if (va > vb) return 1;
    return 0;
}

static double percentile_sorted(const uint64_t *sorted, size_t n, double p) {
    if (n == 0U) return 0.0;
    if (n == 1U) return (double)sorted[0] / 1000.0;
    double idx = p * (double)(n - 1U);
    size_t lo = (size_t)idx;
    size_t hi = (lo + 1U < n) ? (lo + 1U) : lo;
    double frac = idx - (double)lo;
    double v = (double)sorted[lo] * (1.0 - frac) + (double)sorted[hi] * frac;
    return v / 1000.0;
}

FvLatencyStatus fv_perf_compute_latency(const uint64_t *samples_ns, size_t n, FvLatencySummary *out) {
    if (!out) return FV_LATENCY_INVALID_INPUT;
    memset(out, 0, sizeof(*out));
    if (n == 0U) {
        out->status = FV_LATENCY_EMPTY;
        return FV_LATENCY_EMPTY;
    }
    if (!samples_ns) {
        out->status = FV_LATENCY_INVALID_INPUT;
        return FV_LATENCY_INVALID_INPUT;
    }
    if (n > (SIZE_MAX / sizeof(uint64_t))) {
        out->status = FV_LATENCY_INVALID_INPUT;
        return FV_LATENCY_INVALID_INPUT;
    }

    uint64_t stack_buf[FV_PERF_RING_CAP];
    uint64_t *sorted = stack_buf;
    uint64_t *heap_buf = NULL;
    if (n > FV_PERF_RING_CAP) {
        heap_buf = (uint64_t *)FV_PERF_MALLOC(n * sizeof(uint64_t));
        if (!heap_buf) {
            fv_perf_record_oom();
            out->status = FV_LATENCY_ALLOCATION_FAILED;
            return FV_LATENCY_ALLOCATION_FAILED;
        }
        sorted = heap_buf;
    }
    memcpy(sorted, samples_ns, n * sizeof(uint64_t));
    qsort(sorted, n, sizeof(uint64_t), cmp_u64);

    double sum_ns = 0.0;
    for (size_t i = 0; i < n; i++) sum_ns += (double)sorted[i];

    out->status = FV_LATENCY_OK;
    out->count = n;
    out->min_us = (double)sorted[0] / 1000.0;
    out->max_us = (double)sorted[n - 1U] / 1000.0;
    out->mean_us = (sum_ns / (double)n) / 1000.0;
    out->median_us = percentile_sorted(sorted, n, 0.50);
    out->p90_us = percentile_sorted(sorted, n, 0.90);
    out->p95_us = percentile_sorted(sorted, n, 0.95);
    out->p99_us = percentile_sorted(sorted, n, 0.99);
    out->total_ms = sum_ns / 1e6;
    out->ops_per_sec = (sum_ns > 0.0) ? ((double)n / (sum_ns / 1e9)) : 0.0;

    free(heap_buf);
    return FV_LATENCY_OK;
}

FvLatencyStatus fv_perf_get_ring_summary(FvLatencySummary *out) {
    return fv_perf_compute_latency(g_fv_perf.ring_ns, g_fv_perf.ring_count, out);
}

FvLatencyStatus fv_perf_get_named_ring_summary(const FvLatencyRing *ring, FvLatencySummary *out) {
    if (!out) return FV_LATENCY_INVALID_INPUT;
    if (!ring) {
        memset(out, 0, sizeof(*out));
        out->status = FV_LATENCY_INVALID_INPUT;
        return FV_LATENCY_INVALID_INPUT;
    }
    return fv_perf_compute_latency(ring->samples, ring->count, out);
}

static int parse_proc_status_kb_field(const char *key, long *out_val) {
    FILE *fp = fopen("/proc/self/status", "r");
    if (!fp) return 0;
    char line[256];
    size_t klen = strlen(key);
    int found = 0;
    while (fgets(line, (int)sizeof(line), fp) != NULL) {
        if (strncmp(line, key, klen) == 0 && line[klen] == ':') {
            long val = 0;
            if (sscanf(line + klen + 1U, "%ld", &val) == 1) {
                *out_val = val;
                found = 1;
            }
            break;
        }
    }
    fclose(fp);
    return found;
}

static int parse_proc_status_str_field(const char *key, char *out_buf, size_t cap) {
    FILE *fp = fopen("/proc/self/status", "r");
    if (!fp) return 0;
    char line[256];
    size_t klen = strlen(key);
    int found = 0;
    while (fgets(line, (int)sizeof(line), fp) != NULL) {
        if (strncmp(line, key, klen) == 0 && line[klen] == ':') {
            const char *p = line + klen + 1U;
            while (*p == ' ' || *p == '\t') p++;
            size_t len = strlen(p);
            while (len > 0U && (p[len - 1U] == '\n' || p[len - 1U] == '\r')) len--;
            if (len >= cap) len = cap - 1U;
            memcpy(out_buf, p, len);
            out_buf[len] = '\0';
            found = 1;
            break;
        }
    }
    fclose(fp);
    return found;
}

void fv_perf_sample_os(FvOsSnapshot *out) {
    memset(out, 0, sizeof(*out));
    out->has_rss = parse_proc_status_kb_field("VmRSS", &out->rss_kb);
    out->has_peak_rss = parse_proc_status_kb_field("VmHWM", &out->peak_rss_kb);
    out->has_vsize = parse_proc_status_kb_field("VmSize", &out->vsize_kb);
    out->has_threads = parse_proc_status_kb_field("Threads", &out->threads);
    out->has_state = parse_proc_status_str_field("State", out->proc_state, sizeof(out->proc_state));

    struct rusage ru;
    if (getrusage(RUSAGE_SELF, &ru) == 0) {
        out->has_cpu_time = 1;
        out->cpu_user_ms = (double)ru.ru_utime.tv_sec * 1000.0 + (double)ru.ru_utime.tv_usec / 1000.0;
        out->cpu_sys_ms = (double)ru.ru_stime.tv_sec * 1000.0 + (double)ru.ru_stime.tv_usec / 1000.0;
        out->cpu_total_ms = out->cpu_user_ms + out->cpu_sys_ms;
        if (!out->has_peak_rss && ru.ru_maxrss > 0L) {
            out->has_peak_rss = 1;
            out->peak_rss_kb = ru.ru_maxrss;
        }

        uint64_t now_ns = fv_perf_now_ns();
        if (g_last_cpu_mono_ns > 0U && now_ns > g_last_cpu_mono_ns) {
            double wall_ms = (double)(now_ns - g_last_cpu_mono_ns) / 1e6;
            if (wall_ms >= 50.0) {
                double d_cpu = out->cpu_total_ms - g_last_cpu_total_ms;
                if (d_cpu < 0.0) d_cpu = 0.0;
                out->has_cpu_pct = 1;
                out->cpu_pct = (d_cpu / wall_ms) * 100.0;
                out->sample_window_ms = wall_ms;
                g_last_cpu_mono_ns = now_ns;
                g_last_cpu_total_ms = out->cpu_total_ms;
            }
        } else {
            g_last_cpu_mono_ns = now_ns;
            g_last_cpu_total_ms = out->cpu_total_ms;
        }
    }
}
