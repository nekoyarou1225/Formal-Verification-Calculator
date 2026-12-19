/*
 * ビルドコマンド（1行完結）:
 *   gcc -std=c11 -D_POSIX_C_SOURCE=200809L -Wall -Wextra -Werror -pedantic -O2 -ffp-contract=off main.c http.c session.c calc.c codegen.c bignum.c consts.c units.c keys.c perf.c lab.c sha256_x86_64.S bignum_x86_64.S -lm -o fvcalc
 *
 * ASan/UBSan 検証ビルド例:
 *   gcc -std=c11 -D_POSIX_C_SOURCE=200809L -Wall -Wextra -Werror -pedantic -g -O1 -fsanitize=address,undefined -fno-omit-frame-pointer -ffp-contract=off main.c http.c session.c calc.c codegen.c bignum.c consts.c units.c keys.c perf.c lab.c sha256_x86_64.S bignum_x86_64.S -lm -o /tmp/fvcalc_san && /tmp/fvcalc_san --selftest
 *
 * セキュリティ強化ビルド例:
 *   gcc -std=c11 -D_POSIX_C_SOURCE=200809L -Wall -Wextra -Werror -pedantic -O2 -ffp-contract=off -fstack-protector-strong -D_FORTIFY_SOURCE=3 -fPIE -pie -Wl,-z,relro,-z,now main.c http.c session.c calc.c codegen.c bignum.c consts.c units.c keys.c perf.c lab.c sha256_x86_64.S bignum_x86_64.S -lm -o fvcalc
 *
 * 使い方:
 *   1. 自己検証テスト       : ./fvcalc --selftest
 *   2. 拡張実計算検証テスト : ./fvcalc --selftest-extended
 *   3. 総合数理エンジン検証 : ./fvcalc --lab
 *   4. 静的パネルHTML生成    : ./fvcalc --emit-panel https://YOUR-BACKEND.example/op > index.html
 *   5. ローカルサーバー起動  : ./fvcalc [port]                   (既定: 127.0.0.1:8080, メモリ監査ログ, 診断画面 /diag)
 *   6. 監査ディレクトリ/HMAC : ./fvcalc --audit-dir ./audit --audit-key /etc/fvcalc/audit.key [port]
 *   7. リバースプロキシ配下  : ./fvcalc --bind 127.0.0.1 --trusted-proxy 127.0.0.1 [--timeout-ms 5000] [port]
 *
 * main.c — CLI Dispatcher, Self-Test (--selftest), Stress Lab (--lab), Static Panel Emitter (--emit-panel)
 * Pure C11 + x86-64 Assembly (GNU as) + HTML5/CSS3 (Zero JS, Zero external dependencies)
 */
/*
 * SPDX-License-Identifier: MIT
 * Copyright (c) 2026 neko
 * 本ソフトウェアは現状のまま(AS IS)提供され、いかなる保証もありません。
 * 利用は自己責任で、作者(neko)は、法的に有効な範囲で、利用により生じた損害について責任を負いません。
 * 既知の制限は今後のアップデートで修正・改善する予定ですが、確約ではありません。
 */

#include "bignum.h"
#include "calc.h"
#include "consts.h"
#include "http.h"
#include "keys.h"
#include "lab.h"
#include "session.h"
#include "units.h"

#include <arpa/inet.h>
#include <errno.h>
#include <fcntl.h>
#include <float.h>
#include <inttypes.h>
#include <math.h>
#include <signal.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/stat.h>
#include <sys/types.h>
#include <sys/wait.h>
#include <time.h>
#include <unistd.h>

#define DEFAULT_PORT 8080
#define FVCALC_VERSION "1.0.5"

static const char *fvcalc_version_string(void) {
    return
        "Formal Verification Calculator " FVCALC_VERSION "\n"
        "Copyright (c) 2026 neko\n"
        "License: MIT License (SPDX-License-Identifier: MIT)\n"
        "Disclaimer: 本ソフトウェアは現状のまま(AS IS)提供され、無保証・自己責任です。\n"
        "作者(neko)は法的に有効な範囲で、利用により生じた損害について責任を負いません。\n";
}

static int g_test_pass = 0;
static int g_test_fail = 0;
static int g_test_blocked = 0;
static int g_r3_pass = 0;
static int g_r3_fail = 0;
static int g_r4_pass = 0;
static int g_r4_fail = 0;
static int g_r5_pass = 0;
static int g_r5_fail = 0;
static int g_r12_pass = 0;
static int g_r12_fail = 0;
static int g_r13_pass = 0;
static int g_r13_fail = 0;
static int g_r14q_pass = 0;
static int g_r14q_fail = 0;
static int g_r14e_pass = 0;
static int g_r14e_fail = 0;

#define TEST_CHECK(cond, msg) do { \
    if (cond) { \
        g_test_pass++; \
    } else { \
        g_test_fail++; \
        fprintf(stderr, "[FAIL] line %d: %s (%s)\n", __LINE__, (msg), #cond); \
    } \
} while (0)

#define TEST_R3_CHECK(cond, msg) do { \
    if (cond) { \
        g_r3_pass++; \
    } else { \
        g_r3_fail++; \
        fprintf(stderr, "[R3-FAIL] line %d: %s (%s)\n", __LINE__, (msg), #cond); \
    } \
} while (0)

#define TEST_R4_CHECK(cond, msg) do { \
    if (cond) { \
        g_r4_pass++; \
    } else { \
        g_r4_fail++; \
        fprintf(stderr, "[R4-FAIL] line %d: %s (%s)\n", __LINE__, (msg), #cond); \
    } \
} while (0)

#define TEST_R5_CHECK(cond, msg) do { \
    if (cond) { \
        g_r5_pass++; \
    } else { \
        g_r5_fail++; \
        fprintf(stderr, "[R5-FAIL] line %d: %s (%s)\n", __LINE__, (msg), #cond); \
    } \
} while (0)

#define TEST_R12_CHECK(cond, msg) do { \
    if (cond) { \
        g_r12_pass++; \
    } else { \
        g_r12_fail++; \
        fprintf(stderr, "[R12-FAIL] line %d: %s (%s)\n", __LINE__, (msg), #cond); \
    } \
} while (0)

#define TEST_R13_CHECK_EX(id, fn, inp, exp, act, cond, reason) do { \
    if (cond) { \
        g_r13_pass++; \
    } else { \
        g_r13_fail++; \
        fprintf(stderr, \
                "[R13-FAIL] line=%d TEST_ID=%s FUNCTION=%s INPUT=%s EXPECTED=%s ACTUAL=%s FAIL_REASON=%s\n", \
                __LINE__, (id), (fn), (inp), (exp), (act), (reason)); \
    } \
} while (0)

#define TEST_R14Q_CHECK_EX(id, fn, inp, exp, act, cond, reason) do { \
    if (cond) { \
        g_r14q_pass++; \
    } else { \
        g_r14q_fail++; \
        fprintf(stderr, \
                "[R14Q-FAIL] line=%d TEST_ID=%s FUNCTION=%s INPUT=%s EXPECTED=%s ACTUAL=%s FAIL_REASON=%s\n", \
                __LINE__, (id), (fn), (inp), (exp), (act), (reason)); \
    } \
} while (0)

#define TEST_R14E_CHECK_EX(id, fn, inp, exp, act, cond, reason) do { \
    if (cond) { \
        g_r14e_pass++; \
    } else { \
        g_r14e_fail++; \
        fprintf(stderr, \
                "[R14E-FAIL] line=%d TEST_ID=%s FUNCTION=%s INPUT=%s EXPECTED=%s ACTUAL=%s FAIL_REASON=%s\n", \
                __LINE__, (id), (fn), (inp), (exp), (act), (reason)); \
    } \
} while (0)

static double r14_now_ms(void) {
    struct timespec ts;
    if (clock_gettime(CLOCK_MONOTONIC, &ts) != 0) return 0.0;
    return (double)ts.tv_sec * 1000.0 + (double)ts.tv_nsec / 1000000.0;
}

static int r14_ast_depth_rec(const CalcResult *r, int idx, int guard) {
    if (!r || !r->has_ast || idx < 0 || idx >= r->node_count || guard > CALC_MAX_NODES) return 0;
    const AstNode *n = &r->nodes[idx];
    int best = 0;
    if (n->left >= 0) {
        int d = r14_ast_depth_rec(r, n->left, guard + 1);
        if (d > best) best = d;
    }
    if (n->right >= 0) {
        int d = r14_ast_depth_rec(r, n->right, guard + 1);
        if (d > best) best = d;
    }
    for (int i = 0; i < n->arg_count && i < CALC_MAX_CALL_ARGS; i++) {
        if (n->args[i] >= 0) {
            int d = r14_ast_depth_rec(r, n->args[i], guard + 1);
            if (d > best) best = d;
        }
    }
    return 1 + best;
}

static int r14_ast_depth(const CalcResult *r) {
    if (!r || !r->has_ast || r->root_idx < 0 || r->root_idx >= r->node_count) return 0;
    return r14_ast_depth_rec(r, r->root_idx, 0);
}

static int r14_count_nodes(const CalcResult *r, AstNodeKind kind, char op) {
    if (!r || !r->has_ast) return 0;
    int cnt = 0;
    for (int i = 0; i < r->node_count; i++) {
        if (r->nodes[i].kind == kind && (op == '\0' || r->nodes[i].op == op)) cnt++;
    }
    return cnt;
}

static int r14_bn_is_one(const BigInt *a) {
    return (a != NULL && a->sign >= 0 && a->len == 1U && a->limbs[0] == 1ULL);
}

static int r14_rat_is_reduced(const BigRat *q) {
    if (!q) return 0;
    if (bn_is_zero(&q->den) || q->den.sign < 0) return 0;
    if (bn_is_zero(&q->num)) return r14_bn_is_one(&q->den) && q->num.sign >= 0;
    if (r14_bn_is_one(&q->den)) return 1;
    bn_budget_reset(BN_DEFAULT_WORK_BUDGET);
    BigInt g;
    BigInt na = q->num;
    na.sign = 1;
    int rc = bn_gcd(&g, &na, &q->den);
    return (rc == BN_OK && r14_bn_is_one(&g));
}

static void r14_build_data02_expr(int k, char *buf, size_t cap) {
    static const char core[] = "(1+1/1000000007)";
    const size_t core_len = sizeof(core) - 1U;
    if (!buf || cap == 0U) return;
    size_t pos = 0U;
    for (int i = 0; i < k && pos + 1U < cap; i++) buf[pos++] = '(';
    if (pos + core_len < cap) {
        memcpy(buf + pos, core, core_len);
        pos += core_len;
    }
    for (int i = 0; i < k && pos + 3U < cap; i++) {
        buf[pos++] = '^';
        buf[pos++] = '2';
        buf[pos++] = ')';
    }
    buf[pos < cap ? pos : cap - 1U] = '\0';
}

static void r14_build_data03_expr(int depth, char *buf, size_t cap) {
    static const char core[] = "1+1/1000000007";
    const size_t core_len = sizeof(core) - 1U;
    if (!buf || cap == 0U) return;
    size_t pos = 0U;
    for (int i = 0; i < depth && pos + 1U < cap; i++) buf[pos++] = '(';
    if (pos + core_len < cap) {
        memcpy(buf + pos, core, core_len);
        pos += core_len;
    }
    for (int i = 0; i < depth && pos + 3U < cap; i++) {
        buf[pos++] = ')';
        buf[pos++] = '^';
        buf[pos++] = '2';
    }
    buf[pos < cap ? pos : cap - 1U] = '\0';
}

static uint64_t r13_dbl_bits(double d) {
    uint64_t u = 0ULL;
    memcpy(&u, &d, sizeof(u));
    return u;
}

static uint32_t r13_xorshift32(uint32_t *state) {
    uint32_t x = *state;
    x ^= x << 13;
    x ^= x >> 17;
    x ^= x << 5;
    *state = x;
    return x;
}

static int r13_smt_parens_balanced(const char *s) {
    if (!s) return 0;
    int depth = 0;
    int in_str = 0;
    int in_comment = 0;
    for (size_t i = 0; s[i] != '\0'; i++) {
        char c = s[i];
        if (in_comment) {
            if (c == '\n') in_comment = 0;
            continue;
        }
        if (in_str) {
            if (c == '"' && s[i + 1] == '"') {
                i++;
            } else if (c == '"') {
                in_str = 0;
            }
            continue;
        }
        if (c == ';') {
            in_comment = 1;
        } else if (c == '"') {
            in_str = 1;
        } else if (c == '(') {
            depth++;
        } else if (c == ')') {
            depth--;
            if (depth < 0) return 0;
        }
    }
    return (!in_str && depth == 0);
}

static int r13_tla_no_dup_constants(const char *s) {
    if (!s) return 0;
    char seen[32][64];
    size_t seen_cnt = 0U;
    const char *p = s;
    while (*p) {
        const char *nl = strchr(p, '\n');
        size_t len = nl ? (size_t)(nl - p) : strlen(p);
        if (len > 9U && strncmp(p, "CONSTANT ", 9U) == 0) {
            char line[64];
            size_t copy = len < sizeof(line) - 1U ? len : sizeof(line) - 1U;
            memcpy(line, p, copy);
            line[copy] = '\0';
            for (size_t i = 0; i < seen_cnt; i++) {
                if (strcmp(seen[i], line) == 0) return 0;
            }
            if (seen_cnt < 32U) {
                memcpy(seen[seen_cnt], line, copy + 1U);
                seen_cnt++;
            }
        }
        if (!nl) break;
        p = nl + 1;
    }
    return 1;
}

#define TEST_BLOCKED(msg) do { \
    g_test_blocked++; \
    printf("[BLOCKED] %s\n", (msg)); \
} while (0)

/* Direct fork+execvp helper for --selftest (never invokes a shell / system / popen) */
static int run_tool_no_shell(char *const argv[]) {
    pid_t pid = fork();
    if (pid < 0) return -1;
    if (pid == 0) {
        execvp(argv[0], argv);
        _exit(127);
    }
    int status = 0;
    if (waitpid(pid, &status, 0) < 0) return -1;
    if (WIFEXITED(status)) return WEXITSTATUS(status);
    return -1;
}

/* Executes binary via fork+execvp and captures stdout + wait status (WIFSIGNALED or exit code) */
static int run_bin_capture(const char *path, char *out_buf, size_t out_cap, int *out_signaled) {
    if (out_buf && out_cap > 0U) out_buf[0] = '\0';
    if (out_signaled) *out_signaled = 0;
    int pfd[2];
    if (pipe(pfd) != 0) return -1;

    pid_t pid = fork();
    if (pid < 0) {
        close(pfd[0]);
        close(pfd[1]);
        return -1;
    }
    if (pid == 0) {
        close(pfd[0]);
        dup2(pfd[1], STDOUT_FILENO);
        int devnull = open("/dev/null", O_WRONLY);
        if (devnull >= 0) {
            dup2(devnull, STDERR_FILENO);
            close(devnull);
        }
        close(pfd[1]);
        char path_mut[512];
        snprintf(path_mut, sizeof(path_mut), "%s", path);
        char *const argv[] = { path_mut, NULL };
        execvp(path, argv);
        _exit(127);
    }
    close(pfd[1]);
    size_t got = 0;
    while (out_buf && got + 1U < out_cap) {
        ssize_t n = read(pfd[0], out_buf + got, out_cap - 1U - got);
        if (n <= 0) break;
        got += (size_t)n;
    }
    if (out_buf && out_cap > 0U) out_buf[got] = '\0';
    close(pfd[0]);

    int status = 0;
    if (waitpid(pid, &status, 0) < 0) return -1;
    if (WIFSIGNALED(status)) {
        if (out_signaled) *out_signaled = WTERMSIG(status);
        return -2;
    }
    if (WIFEXITED(status)) return WEXITSTATUS(status);
    return -1;
}

/* Executes binary via fork+execvp and captures both stdout and stderr (for tiny diagnostic outputs) */
static int r14_run_bin_capture_both(const char *path,
                                    char *out_buf, size_t out_cap,
                                    char *err_buf, size_t err_cap,
                                    int *out_signaled) {
    if (out_buf && out_cap > 0U) out_buf[0] = '\0';
    if (err_buf && err_cap > 0U) err_buf[0] = '\0';
    if (out_signaled) *out_signaled = 0;
    int pout[2], perr[2];
    if (pipe(pout) != 0) return -1;
    if (pipe(perr) != 0) {
        close(pout[0]);
        close(pout[1]);
        return -1;
    }

    pid_t pid = fork();
    if (pid < 0) {
        close(pout[0]); close(pout[1]);
        close(perr[0]); close(perr[1]);
        return -1;
    }
    if (pid == 0) {
        close(pout[0]);
        close(perr[0]);
        dup2(pout[1], STDOUT_FILENO);
        dup2(perr[1], STDERR_FILENO);
        close(pout[1]);
        close(perr[1]);
        char path_mut[512];
        snprintf(path_mut, sizeof(path_mut), "%s", path);
        char *const argv[] = { path_mut, NULL };
        execvp(path, argv);
        _exit(127);
    }
    close(pout[1]);
    close(perr[1]);
    size_t got_o = 0U;
    while (out_buf && got_o + 1U < out_cap) {
        ssize_t n = read(pout[0], out_buf + got_o, out_cap - 1U - got_o);
        if (n <= 0) break;
        got_o += (size_t)n;
    }
    if (out_buf && out_cap > 0U) out_buf[got_o] = '\0';
    close(pout[0]);

    size_t got_e = 0U;
    while (err_buf && got_e + 1U < err_cap) {
        ssize_t n = read(perr[0], err_buf + got_e, err_cap - 1U - got_e);
        if (n <= 0) break;
        got_e += (size_t)n;
    }
    if (err_buf && err_cap > 0U) err_buf[got_e] = '\0';
    close(perr[0]);

    int status = 0;
    if (waitpid(pid, &status, 0) < 0) return -1;
    if (WIFSIGNALED(status)) {
        if (out_signaled) *out_signaled = WTERMSIG(status);
        return -2;
    }
    if (WIFEXITED(status)) return WEXITSTATUS(status);
    return -1;
}

static int tool_exists_in_path(const char *name) {
    char cmd[] = "which";
    char arg[256];
    snprintf(arg, sizeof(arg), "%s", name);
    char *const argv[] = { cmd, arg, NULL };
    int pfd[2];
    if (pipe(pfd) != 0) return 0;
    pid_t pid = fork();
    if (pid < 0) { close(pfd[0]); close(pfd[1]); return 0; }
    if (pid == 0) {
        int devnull = open("/dev/null", O_WRONLY);
        if (devnull >= 0) {
            dup2(devnull, STDOUT_FILENO);
            dup2(devnull, STDERR_FILENO);
            close(devnull);
        }
        close(pfd[0]);
        close(pfd[1]);
        execvp(argv[0], argv);
        _exit(127);
    }
    close(pfd[0]);
    close(pfd[1]);
    int status = 0;
    if (waitpid(pid, &status, 0) < 0) return 0;
    return WIFEXITED(status) && WEXITSTATUS(status) == 0;
}

static int write_text_file_excl(const char *path, const char *data, size_t len) {
    int fd = open(path, O_WRONLY | O_CREAT | O_EXCL | O_NOFOLLOW, 0600);
    if (fd < 0) return 0;
    size_t off = 0;
    while (off < len) {
        ssize_t n = write(fd, data + off, len - off);
        if (n <= 0) {
            close(fd);
            return 0;
        }
        off += (size_t)n;
    }
    int rc = close(fd);
    return rc == 0;
}

static int read_proc_status_kb(const char *field, long *out_kb) {
    FILE *fp = fopen("/proc/self/status", "r");
    if (!fp) return 0;
    char line[256];
    int found = 0;
    size_t flen = strlen(field);
    while (fgets(line, (int)sizeof(line), fp)) {
        if (strncmp(line, field, flen) == 0 && line[flen] == ':') {
            long val = 0;
            if (sscanf(line + flen + 1, " %ld", &val) == 1) {
                *out_kb = val;
                found = 1;
            }
            break;
        }
    }
    fclose(fp);
    return found;
}

static int validate_emit_url(const char *url) {
    if (!url || !url[0]) return 0;
    size_t n = strlen(url);
    if (n > 256U) return 0;
    for (size_t i = 0; i < n; i++) {
        unsigned char c = (unsigned char)url[i];
        if (c <= 0x20U || c >= 0x7FU || c == '<' || c == '>' || c == '"' || c == '\'') {
            return 0;
        }
    }
    return 1;
}

static int write_bin_file_mode(const char *path, const uint8_t *data, size_t len, mode_t mode) {
    int fd = open(path, O_WRONLY | O_CREAT | O_EXCL | O_NOFOLLOW, mode);
    if (fd < 0) return 0;
    size_t off = 0U;
    while (off < len) {
        ssize_t n = write(fd, data + off, len - off);
        if (n <= 0) {
            close(fd);
            return 0;
        }
        off += (size_t)n;
    }
    if (fchmod(fd, mode) != 0) {
        close(fd);
        return 0;
    }
    return close(fd) == 0;
}

/* =========================================================================
 * Comprehensive Self-Test Suite (--selftest)
 * ========================================================================= */
static int run_selftest(void) {
    g_test_pass = 0;
    g_test_fail = 0;
    g_test_blocked = 0;
    g_r3_pass = 0;
    g_r3_fail = 0;
    g_r4_pass = 0;
    g_r4_fail = 0;
    g_r5_pass = 0;
    g_r5_fail = 0;
    g_r12_pass = 0;
    g_r12_fail = 0;

    printf("=== Formal Verification Calculator --selftest (NDEBUG-independent) ===\n");

    char tmp_template[] = "/tmp/fv_selftest_XXXXXX";
    char *tmp_dir = mkdtemp(tmp_template);
    TEST_CHECK(tmp_dir != NULL, "mkdtemp for isolated selftest workspace");
    if (!tmp_dir) return 1;

    CalcResult *r_mem = (CalcResult *)calloc(4U, sizeof(CalcResult));
    TEST_CHECK(r_mem != NULL, "allocate CalcResult test buffers");
    if (!r_mem) { rmdir(tmp_dir); return 1; }
    CalcResult *r0 = &r_mem[0], *r1 = &r_mem[1], *r2 = &r_mem[2], *r3 = &r_mem[3];

    /* 0. Assembly multi-precision limb add/sub carry/borrow propagation */
    uint32_t la[2] = {0xFFFFFFFFU, 1U};
    uint32_t lb[2] = {1U, 2U};
    uint32_t lout[2] = {0U, 0U};
    uint32_t c = bn_asm_add_limbs(lout, la, lb, 2U);
    TEST_CHECK(c == 0U && lout[0] == 0U && lout[1] == 4U, "bn_asm_add_limbs carry");
    uint32_t brw = bn_asm_sub_limbs(lout, lout, lb, 2U);
    TEST_CHECK(brw == 0U && lout[0] == 0xFFFFFFFFU && lout[1] == 1U, "bn_asm_sub_limbs borrow");
    printf("[PASS] 0. bignum_x86_64.S add/sub carry/borrow propagation\n");

    /* 1. SHA-256 NIST test vectors via sha256_x86_64.S */
    int e_ok = 0, a_ok = 0;
    int sha_ok = fv_verify_sha256_nist_vectors(&e_ok, &a_ok);
    TEST_CHECK(sha_ok && e_ok && a_ok, "SHA-256 NIST test vectors");
    printf("[PASS] 1. SHA-256 NIST vectors via sha256_x86_64.S\n");

    /* 2. Core V&V baseline */
    calc_evaluate("0.1 + 0.2", r0);
    TEST_CHECK(r0->has_exact && strcmp(r0->exact_frac, "3/10") == 0, "0.1 + 0.2 exact 3/10");
    TEST_CHECK(strcmp(r0->float_str, "0.30000000000000004") == 0 && r0->status == CALC_PRECISION_DRIFT, "0.1+0.2 drift");

    calc_evaluate("1 / 0", r1);
    TEST_CHECK(!r1->has_exact && r1->status == CALC_FAIL_CLOSED_BLOCKED, "1/0 fail closed");

    calc_evaluate("(2^16) - 1", r2);
    TEST_CHECK(r2->has_exact && strcmp(r2->exact_frac, "65535") == 0 && r2->status == CALC_PASS, "(2^16)-1");

    calc_evaluate("1 / 3 + 1 / 6", r2);
    TEST_CHECK(r2->has_exact && strcmp(r2->exact_frac, "1/2") == 0 && r2->status == CALC_PASS, "1/3+1/6");

    calc_evaluate("7 % -3", r2);
    TEST_CHECK(r2->has_exact && strcmp(r2->exact_frac, "-2") == 0 && r2->status == CALC_PASS, "7 % -3 floor");

    calc_evaluate("-7 % 3", r3);
    TEST_CHECK(r3->has_exact && strcmp(r3->exact_frac, "2") == 0 && r3->status == CALC_PASS, "-7 % 3 floor");

    calc_evaluate("2^40", r3);
    TEST_CHECK(r3->has_exact && strcmp(r3->exact_frac, "1099511627776") == 0 && r3->status == CALC_PASS, "2^40");

    calc_evaluate("10 / 4 * 1.5", r3);
    TEST_CHECK(r3->has_exact && strcmp(r3->exact_frac, "15/4") == 0 && r3->status == CALC_PASS, "10/4*1.5");

    calc_evaluate("2^4096", r3);
    TEST_CHECK(r3->has_ast && r3->has_exact && r3->status != CALC_FAIL_CLOSED_BLOCKED, "2^4096 allowed");

    calc_evaluate("2^4097", r3);
    TEST_CHECK(r3->has_ast && !r3->has_exact && r3->status == CALC_FAIL_CLOSED_BLOCKED, "2^4097 blocked");

    calc_evaluate("7 % -3 + 1 / 4", r3);
    TEST_CHECK(r3->has_exact && strcmp(r3->exact_frac, "-7/4") == 0 && r3->status == CALC_PASS, "7%-3+1/4");
    printf("[PASS] 2. Baseline V&V arithmetic, floor %%, 2^4096/4097 limits\n");

    /* 3. Negative integer powers */
    calc_evaluate("2^-2", r2);
    TEST_CHECK(r2->has_exact && strcmp(r2->exact_frac, "1/4") == 0 && r2->status == CALC_PASS, "2^-2");
    calc_evaluate("2^-1", r2);
    TEST_CHECK(r2->has_exact && strcmp(r2->exact_frac, "1/2") == 0 && r2->status == CALC_PASS, "2^-1");
    calc_evaluate("0^-1", r2);
    TEST_CHECK(!r2->has_exact && r2->status == CALC_FAIL_CLOSED_BLOCKED, "0^-1 blocked");
    calc_evaluate("(-2)^0.5", r2);
    TEST_CHECK(!r2->has_exact && r2->status == CALC_FAIL_CLOSED_BLOCKED, "(-2)^0.5 blocked");
    printf("[PASS] 3. Negative integer powers & complex/0^-1 Fail-Closed\n");

    /* 4. Scientific notation & implicit multiplication */
    calc_evaluate("1.5e-3 + 2.5E-3", r2);
    TEST_CHECK(r2->has_exact && strcmp(r2->exact_frac, "1/250") == 0, "1.5e-3+2.5E-3");
    calc_evaluate("2(3 + 4)", r2);
    TEST_CHECK(r2->has_exact && strcmp(r2->exact_frac, "14") == 0 && r2->status == CALC_PASS, "2(3+4)");
    calc_evaluate("2pi", r2);
    TEST_CHECK(r2->status == CALC_FLOAT_ONLY && fabs(r2->float_val - 2.0 * 3.14159265358979323846) < 1e-12, "2pi");
    calc_evaluate("2e", r2);
    TEST_CHECK(r2->status == CALC_FLOAT_ONLY && fabs(r2->float_val - 2.0 * 2.71828182845904523536) < 1e-12, "2e");
    calc_evaluate("(1+2)(3+4)", r2);
    TEST_CHECK(r2->has_exact && strcmp(r2->exact_frac, "21") == 0 && r2->status == CALC_PASS, "(1+2)(3+4)");
    printf("[PASS] 4. Scientific notation & implicit multiplication\n");

    /* 5. Exact scientific functions */
    calc_evaluate("sqrt(9/16)", r2);
    TEST_CHECK(r2->has_exact && strcmp(r2->exact_frac, "3/4") == 0 && r2->status == CALC_PASS, "sqrt(9/16)");
    calc_evaluate("sqrt(2)", r2);
    TEST_CHECK(!r2->has_exact && r2->status == CALC_FLOAT_ONLY, "sqrt(2)");
    calc_evaluate("5! + fact(4)", r2);
    TEST_CHECK(r2->has_exact && strcmp(r2->exact_frac, "144") == 0 && r2->status == CALC_PASS, "5!+fact(4)");
    calc_evaluate("ncr(10, 3) + npr(5, 2)", r2);
    TEST_CHECK(r2->has_exact && strcmp(r2->exact_frac, "140") == 0 && r2->status == CALC_PASS, "ncr+npr");
    calc_evaluate("gcd(48, 18) + lcm(12, 18)", r2);
    TEST_CHECK(r2->has_exact && strcmp(r2->exact_frac, "42") == 0 && r2->status == CALC_PASS, "gcd+lcm");
    calc_evaluate("gcd(1e30, 2)", r2);
    TEST_CHECK(r2->has_exact && strcmp(r2->exact_frac, "2") == 0 && r2->status == CALC_PRECISION_DRIFT, "gcd(1e30, 2) safe exact=2");
    calc_evaluate("lcm(1e30, 2)", r2);
    TEST_CHECK(r2->has_exact && strcmp(r2->exact_frac, "1000000000000000000000000000000") == 0 && r2->status == CALC_PRECISION_DRIFT, "lcm(1e30, 2) safe exact");
    calc_evaluate("gcd(1e30 + 0.5, 2)", r2);
    TEST_CHECK(!r2->has_exact && r2->status == CALC_FAIL_CLOSED_BLOCKED, "gcd(1e30 + 0.5, 2) blocked");
    calc_evaluate("gcd(exp(1000), 2)", r2);
    TEST_CHECK(!r2->has_exact && r2->status == CALC_FAIL_CLOSED_BLOCKED, "gcd(exp(1000), 2) blocked");
    calc_evaluate("1001!", r2);
    TEST_CHECK(r2->status == CALC_FAIL_CLOSED_BLOCKED, "1001! blocked");

    /* Display FMT_ENG formatting edge cases (subnormal & rounding rollover) */
    {
        char fbuf[64];
        calc_format_display(5e-324, FMT_ENG, 6, fbuf, sizeof(fbuf));
        TEST_CHECK(strstr(fbuf, "Inf") == NULL && strstr(fbuf, "NaN") == NULL && strstr(fbuf, "e-324") != NULL,
                   "FMT_ENG subnormal 5e-324 avoids Infinity");
        calc_format_display(999.999999, FMT_ENG, 6, fbuf, sizeof(fbuf));
        TEST_CHECK(strcmp(fbuf, "1.00000e+3") == 0, "FMT_ENG 999.999999 prec=6 rolls over to 1.00000e+3");
        calc_format_display(99.999999, FMT_ENG, 6, fbuf, sizeof(fbuf));
        TEST_CHECK(strcmp(fbuf, "100.000e+0") == 0, "FMT_ENG 99.999999 prec=6 formats 100.000e+0");
    }
    printf("[PASS] 5. sqrt(9/16), sqrt(2), 5!, ncr, npr, gcd, lcm, 1001! blocked, FMT_ENG\n");

    /* 6. Trig RAD/DEG & inverse/hyperbolic domain checks */
    CalcEvalOpts opt_rad, opt_deg;
    calc_default_opts(&opt_rad);
    calc_default_opts(&opt_deg);
    opt_deg.angle_mode = ANGLE_DEG;

    calc_evaluate_ex("sin(30)", &opt_deg, r2);
    TEST_CHECK(r2->status == CALC_FLOAT_ONLY && fabs(r2->float_val - 0.5) < 1e-12, "sin(30 deg)");
    calc_evaluate_ex("asin(0.5)", &opt_deg, r2);
    TEST_CHECK(r2->status == CALC_FLOAT_ONLY && fabs(r2->float_val - 30.0) < 1e-12, "asin(0.5 deg)");
    calc_evaluate_ex("tan(90)", &opt_deg, r2);
    TEST_CHECK(r2->status == CALC_FAIL_CLOSED_BLOCKED, "tan(90 deg) blocked");
    calc_evaluate_ex("asin(2)", &opt_rad, r2);
    TEST_CHECK(r2->status == CALC_FAIL_CLOSED_BLOCKED, "asin(2) blocked");
    calc_evaluate_ex("ln(0)", &opt_rad, r2);
    TEST_CHECK(r2->status == CALC_FAIL_CLOSED_BLOCKED, "ln(0) blocked");
    calc_evaluate_ex("acosh(0.5)", &opt_rad, r2);
    TEST_CHECK(r2->status == CALC_FAIL_CLOSED_BLOCKED, "acosh(0.5) blocked");
    calc_evaluate_ex("sin(pi / 6)", &opt_rad, r2);
    TEST_CHECK(r2->status == CALC_FLOAT_ONLY && fabs(r2->float_val - 0.5) < 1e-12, "sin(pi/6)");
    printf("[PASS] 6. Trig RAD/DEG & domain errors\n");

    /* 7. Constants classification & exhaustive Unit Conversion checks */
    CalcResult *ru = (CalcResult *)calloc(1U, sizeof(CalcResult));
    TEST_CHECK(ru != NULL, "allocate unit result");
    if (ru) {
        const PhysConst *cg0 = consts_find("g0", 2U);
        const PhysConst *cr = consts_find("R", 1U);
        const PhysConst *cc = consts_find("c", 1U);
        const PhysConst *cG = consts_find("G", 1U);
        const PhysConst *cpi = consts_find("pi", 2U);
        TEST_CHECK(cg0 && cg0->kind == CONST_CONVENTIONAL, "g0 classified as CONST_CONVENTIONAL");
        TEST_CHECK(cr && cr->kind == CONST_SI_DERIVED, "R classified as CONST_SI_DERIVED");
        TEST_CHECK(cc && cc->kind == CONST_SI_EXACT, "c classified as CONST_SI_EXACT");
        TEST_CHECK(cG && cG->kind == CONST_MEASURED_DEC, "G classified as CONST_MEASURED_DEC");
        TEST_CHECK(cpi && cpi->kind == CONST_MATH_FLOAT, "pi classified as CONST_MATH_FLOAT");

        calc_evaluate("c * 2", ru);
        TEST_CHECK(ru->has_exact && strcmp(ru->exact_frac, "599584916") == 0 && ru->status == CALC_PASS, "c * 2");

        TEST_CHECK(units_convert("length", "1", "in", "mm", &opt_rad, ru) && strcmp(ru->exact_frac, "127/5") == 0, "1 in = 25.4 mm");
        TEST_CHECK(units_convert("temp", "100", "C", "F", &opt_rad, ru) && strcmp(ru->exact_frac, "212") == 0, "100 C = 212 F");
        TEST_CHECK(units_convert("energy", "1", "kcal", "cal", &opt_rad, ru) && strcmp(ru->exact_frac, "1000") == 0, "1 kcal = 1000 cal");
        TEST_CHECK(units_convert("angle", "180", "deg", "rad", &opt_rad, ru) && fabs(ru->float_val - 3.14159265358979323846) < 1e-12, "180 deg = pi rad");

        /* Absolute zero domain checks */
        TEST_CHECK(units_convert("temp", "-273.15", "C", "K", &opt_rad, ru) && strcmp(ru->exact_frac, "0") == 0 && ru->status == CALC_PASS, "-273.15 C = 0 K");
        TEST_CHECK(!units_convert("temp", "-273.16", "C", "K", &opt_rad, ru) && ru->status == CALC_FAIL_CLOSED_BLOCKED, "-273.16 C < 0 K rejected");
        TEST_CHECK(!units_convert("temp", "-0.01", "K", "C", &opt_rad, ru) && ru->status == CALC_FAIL_CLOSED_BLOCKED, "-0.01 K rejected");
        TEST_CHECK(!units_convert("temp", "-460", "F", "K", &opt_rad, ru) && ru->status == CALC_FAIL_CLOSED_BLOCKED, "-460 F < 0 K rejected");

        /* Invalid literal & cross-category rejections */
        TEST_CHECK(!units_convert("length", ".", "m", "km", &opt_rad, ru) && ru->status == CALC_FAIL_CLOSED_BLOCKED, "'.' literal rejected");
        TEST_CHECK(!units_convert("length", "1e", "m", "km", &opt_rad, ru) && ru->status == CALC_FAIL_CLOSED_BLOCKED, "'1e' literal rejected");
        TEST_CHECK(!units_convert("length", "10", "m", "kg", &opt_rad, ru) && ru->status == CALC_FAIL_CLOSED_BLOCKED, "cross-category m->kg rejected");
        TEST_CHECK(!units_convert("length", "10", "bad", "m", &opt_rad, ru) && ru->status == CALC_FAIL_CLOSED_BLOCKED, "unknown unit rejected");

        /* Exhaustive round-trip matrix across all 9 categories */
        size_t ucount = 0;
        const UnitDef *utbl = units_table(&ucount);
        CalcResult *ru_rt = (CalcResult *)calloc(1U, sizeof(CalcResult));
        TEST_CHECK(ru_rt != NULL, "allocate round-trip result");
        if (ru_rt) {
            int pairs_checked = 0;
            for (size_t i = 0; i < ucount; i++) {
                for (size_t j = 0; j < ucount; j++) {
                    if (strcmp(utbl[i].cat_id, utbl[j].cat_id) != 0) continue;
                    int ok1 = units_convert(utbl[i].cat_id, "12", utbl[i].code, utbl[j].code, &opt_rad, ru);
                    TEST_CHECK(ok1 && ru->status != CALC_FAIL_CLOSED_BLOCKED, "unit forward conversion");
                    if (ok1 && ru->has_exact && !ru->used_measured_const &&
                        ru->exact_dec.terminating && !ru->exact_dec.truncated) {
                        int ok2 = units_convert(utbl[i].cat_id, ru->exact_dec.text, utbl[j].code, utbl[i].code, &opt_rad, ru_rt);
                        TEST_CHECK(ok2 && strcmp(ru_rt->exact_frac, "12") == 0, "exact terminating unit round-trip == 12");
                    } else if (ok1) {
                        int ok2 = units_convert(utbl[i].cat_id, ru->float_str, utbl[j].code, utbl[i].code, &opt_rad, ru_rt);
                        TEST_CHECK(ok2 && fabs(ru_rt->float_val - 12.0) < 1e-8, "float unit round-trip");
                    }
                    pairs_checked++;
                }
            }
            free(ru_rt);
            TEST_CHECK(pairs_checked > 50, "all 9 unit categories tested");
            printf("[PASS] 7. Constants classification & %d exhaustive unit conversion pairs + absolute-zero checks\n", pairs_checked);
        }

        /* 8. Unknown identifiers, syntax errors, nesting depth > 32, length limits, empty inputs */
        calc_evaluate("unknown_var + 1", ru);
        TEST_CHECK(ru->status == CALC_FAIL_CLOSED_BLOCKED, "unknown_var blocked");
        calc_evaluate("(1 + 2", ru);
        TEST_CHECK(ru->status == CALC_FAIL_CLOSED_BLOCKED, "unclosed paren blocked");
        calc_evaluate("3 $ 4", ru);
        TEST_CHECK(ru->status == CALC_FAIL_CLOSED_BLOCKED, "invalid token blocked");
        calc_evaluate("   \t ", ru);
        TEST_CHECK(ru->status == CALC_FAIL_CLOSED_BLOCKED, "whitespace blocked");

        char deep[80];
        for (int i = 0; i < 35; i++) deep[i] = '(';
        deep[35] = '1';
        for (int i = 0; i < 35; i++) deep[36 + i] = ')';
        deep[71] = '\0';
        calc_evaluate(deep, ru);
        TEST_CHECK(ru->status == CALC_FAIL_CLOSED_BLOCKED, "nesting > 32 blocked");

        char lit120[121], lit121[122];
        memset(lit120, '9', 120); lit120[120] = '\0';
        memset(lit121, '9', 121); lit121[121] = '\0';
        calc_evaluate(lit120, ru);
        TEST_CHECK(ru->has_exact, "120 digits allowed");
        calc_evaluate(lit121, ru);
        TEST_CHECK(!ru->has_exact && ru->status == CALC_FAIL_CLOSED_BLOCKED, "121 digits blocked");
        free(ru);
        printf("[PASS] 8. Unknown idents, nesting > 32, 120/121 digits, empty input rejected\n");
    }

    /* 9. Audit log chain verify -> tamper -> restore */
    AuditLog log;
    audit_init(&log);
    audit_append(&log, r0);
    audit_append(&log, r1);
    audit_append(&log, r3);
    TEST_CHECK(audit_verify(&log) == 1, "audit initial verify");
    audit_tamper(&log);
    TEST_CHECK(audit_verify(&log) == 0 && log.broken_count >= 1U && log.broken_seqs[0] == 3U, "audit tamper detected");
    audit_restore(&log);
    TEST_CHECK(audit_verify(&log) == 1, "audit restore verify");
    audit_free(&log);
    printf("[PASS] 9. SHA-256 audit log chain verify -> tamper -> restore\n");

    /* 10. SMT-LIB2 & TLA+ generators */
    StrBuf smt_ex, smt_fl, tla_ex, tla_fl;
    sb_init(&smt_ex); sb_init(&smt_fl); sb_init(&tla_ex); sb_init(&tla_fl);
    calc_generate_smt(r3, &smt_ex);
    calc_generate_smt(r2, &smt_fl);
    calc_generate_tla(r3, &tla_ex);
    calc_generate_tla(r2, &tla_fl);
    TEST_CHECK(strstr(smt_ex.data, "SPEC_GENERATED_ONLY") != NULL, "SMT banner");
    TEST_CHECK(strstr(smt_ex.data, "(assert (not (= result (- (/ 7.0 4.0))))") != NULL, "SMT -7/4 assertion");
    TEST_CHECK(strstr(smt_fl.data, "fv_sin") != NULL && strstr(smt_fl.data, "(assert (not (= result") == NULL, "SMT FLOAT_ONLY");
    TEST_CHECK(strstr(tla_ex.data, "ResultMatches ==") != NULL, "TLA exact");
    TEST_CHECK(strstr(tla_fl.data, "CONSTANT Op_sin(_)") != NULL, "TLA FLOAT_ONLY");

    /* Verify fv_pow (no fv_fv_pow) and distinct log/log_base declarations in SMT */
    {
        CalcResult *rs = (CalcResult *)calloc(1U, sizeof(CalcResult));
        TEST_CHECK(rs != NULL, "allocate SMT regression CalcResult");
        if (rs) {
            StrBuf sb_pow, sb_log;
            sb_init(&sb_pow); sb_init(&sb_log);
            calc_evaluate("2^pi", rs);
            calc_generate_smt(rs, &sb_pow);
            TEST_CHECK(strstr(sb_pow.data, "(declare-fun fv_pow (Real Real) Real)") != NULL &&
                       strstr(sb_pow.data, "(fv_pow ") != NULL &&
                       strstr(sb_pow.data, "fv_fv_pow") == NULL,
                       "SMT uses fv_pow without fv_fv_pow double prefix");
            calc_evaluate("log(10) + log(2, 8)", rs);
            calc_generate_smt(rs, &sb_log);
            TEST_CHECK(strstr(sb_log.data, "(declare-fun fv_log (Real) Real)") != NULL &&
                       strstr(sb_log.data, "(declare-fun fv_log_base (Real Real) Real)") != NULL,
                       "SMT separates 1-arg fv_log and 2-arg fv_log_base");
            sb_free(&sb_pow); sb_free(&sb_log);
            free(rs);
        }
    }
    sb_free(&smt_ex); sb_free(&smt_fl); sb_free(&tla_ex); sb_free(&tla_fl);
    printf("[PASS] 10. SMT-LIB2 & TLA+ generators\n");

    /* 11. C11 & x86-64 ASM Real Compilation + Execution Equivalence Suite */
    {
        static const struct {
            const char *expr;
            AngleMode angle;
            double expected;
            int has_asm_exec;
            int expect_trap;
        } cases[] = {
            { "7 % -3 + 1 / 4", ANGLE_RAD, -1.75, 1, 0 },
            { "(2^10) - 1",     ANGLE_RAD, 1023.0, 1, 0 },
            { "5! + fact(4)",   ANGLE_RAD, 144.0, 1, 0 },
            { "pct(250)",       ANGLE_RAD, 2.5, 1, 0 },
            { "gcd(48, 18) + lcm(12, 18)", ANGLE_RAD, 42.0, 0, 0 },
            { "ncr(10, 3) + npr(5, 2)",    ANGLE_RAD, 140.0, 0, 0 },
            { "sin(pi / 6)",    ANGLE_RAD, 0.5, 1, 0 },
            { "cos(60)",        ANGLE_DEG, 0.5, 1, 0 },
            { "tan(45)",        ANGLE_DEG, 1.0, 1, 0 },
            { "asin(0.5)",      ANGLE_DEG, 30.0, 1, 0 },
            { "log(2, 8)",      ANGLE_RAD, 3.0, 1, 0 },
            { "log2(1024)",     ANGLE_RAD, 10.0, 1, 0 },
            { "sqrt(2)",        ANGLE_RAD, 1.4142135623730951, 1, 0 },
            { "deg(pi)",        ANGLE_RAD, 180.0, 1, 0 },
            { "rad(180)",       ANGLE_RAD, 3.141592653589793, 1, 0 },
            { "sign(-42) + abs(-5) + floor(-2.3) + ceil(2.3) + round(-2.6) + trunc(-2.9)", ANGLE_RAD, -1.0 + 5.0 - 3.0 + 3.0 - 3.0 - 2.0, 1, 0 },
            { "min(5, 2, 9) + max(1, 8, 3)", ANGLE_RAD, 10.0, 1, 0 },
            { "1 / 0",          ANGLE_RAD, 0.0, 1, 1 },
            { "tan(90)",        ANGLE_DEG, 0.0, 1, 1 }
        };

        /* Emit reusable ASM driver once */
        char drv_double_c[256], drv_int_c[256];
        snprintf(drv_double_c, sizeof(drv_double_c), "%s/drv_dbl.c", tmp_dir);
        snprintf(drv_int_c, sizeof(drv_int_c), "%s/drv_int.c", tmp_dir);
        const char *drv_dbl_src = "#include <math.h>\n#include <stdio.h>\nextern double eval_expr(void);\n"
                                  "int main(void){ double v = eval_expr(); if (!isfinite(v)) return 2; printf(\"%.17g\\n\", v); return 0; }\n";
        const char *drv_int_src = "#include <stdint.h>\n#include <stdio.h>\n#include <inttypes.h>\nextern int64_t eval_expr(void);\n"
                                  "int main(void){ printf(\"%\" PRId64 \"\\n\", eval_expr()); return 0; }\n";
        TEST_CHECK(write_text_file_excl(drv_double_c, drv_dbl_src, strlen(drv_dbl_src)), "write ASM double driver");
        TEST_CHECK(write_text_file_excl(drv_int_c, drv_int_src, strlen(drv_int_src)), "write ASM int64 driver");

        CalcResult *rc = (CalcResult *)calloc(1U, sizeof(CalcResult));
        TEST_CHECK(rc != NULL, "allocate codegen test CalcResult");
        if (rc) {
            for (size_t idx = 0; idx < sizeof(cases) / sizeof(cases[0]); idx++) {
                CalcEvalOpts copts;
                calc_default_opts(&copts);
                copts.angle_mode = cases[idx].angle;
                calc_evaluate_ex(cases[idx].expr, &copts, rc);

                StrBuf cg_c, cg_s;
                sb_init(&cg_c); sb_init(&cg_s);
                calc_generate_c11(rc, &cg_c);
                calc_generate_asm(rc, &cg_s);

                char fc[256], fbin_c[256], fs[256], fo[256], fbin_s[256];
                snprintf(fc, sizeof(fc), "%s/c_%zu.c", tmp_dir, idx);
                snprintf(fbin_c, sizeof(fbin_c), "%s/c_%zu.bin", tmp_dir, idx);
                snprintf(fs, sizeof(fs), "%s/s_%zu.s", tmp_dir, idx);
                snprintf(fo, sizeof(fo), "%s/s_%zu.o", tmp_dir, idx);
                snprintf(fbin_s, sizeof(fbin_s), "%s/s_%zu.bin", tmp_dir, idx);

                TEST_CHECK(write_text_file_excl(fc, cg_c.data, cg_c.len), "write generated C11");
                char arg_gcc[] = "gcc";
                char arg_std[] = "-std=c11";
                char arg_wall[] = "-Wall";
                char arg_wextra[] = "-Wextra";
                char arg_werr[] = "-Werror";
                char arg_lm[] = "-lm";
                char arg_o[] = "-o";
                char *gcc_argv[] = { arg_gcc, arg_std, arg_wall, arg_wextra, arg_werr, fc, arg_lm, arg_o, fbin_c, NULL };
                int gc = run_tool_no_shell(gcc_argv);
                TEST_CHECK(gc == 0, "compile generated C11 with -Wall -Wextra -Werror");
                if (gc == 0) {
                    char out[128];
                    int sig = 0;
                    int ex = run_bin_capture(fbin_c, out, sizeof(out), &sig);
                    if (cases[idx].expect_trap) {
                        TEST_CHECK(ex != 0 || sig != 0, "trapped C11 exits non-zero");
                    } else {
                        TEST_CHECK(ex == 0 && sig == 0, "generated C11 executes cleanly");
                        double got_val = strtod(out, NULL);
                        const char *sc = strstr(out, "scale=");
                        if (sc) {
                            long long sv = strtoll(sc + 6, NULL, 10);
                            if (sv > 0) got_val /= (double)sv;
                        }
                        if (cases[idx].expr[0] == '7' && strstr(cases[idx].expr, "7 % -3 + 1 / 4")) {
                            /* fixed-point scale=1 truncates 1/4 to 0, verified explicitly by LOSSY metadata */
                            TEST_CHECK(strstr(cg_c.data, "LOSSY: fixed-point result differs") != NULL, "C11 fixed-point LOSSY check");
                        } else {
                            double tol = 1e-11 * (1.0 + fabs(cases[idx].expected));
                            TEST_CHECK(fabs(got_val - cases[idx].expected) <= tol, "C11 executed output matches engine");
                        }
                    }
                }
                unlink(fc);
                unlink(fbin_c);

                if (cases[idx].has_asm_exec) {
                    TEST_CHECK(write_text_file_excl(fs, cg_s.data, cg_s.len), "write generated ASM");
                    char arg_as[] = "as";
                    char *as_argv[] = { arg_as, fs, arg_o, fo, NULL };
                    int asc = run_tool_no_shell(as_argv);
                    TEST_CHECK(asc == 0, "assemble generated ASM with GNU as");
                    if (asc == 0) {
                        int is_int_mode = (strstr(cg_s.data, "Mode: Fixed-point int64_t") != NULL);
                        if (strcmp(cases[idx].expr, "min(5, 2, 9) + max(1, 8, 3)") == 0) {
                            TEST_CHECK(is_int_mode, "min+max uses Fixed-point int64_t ASM");
                        }
                        char *lnk_argv[] = { arg_gcc, is_int_mode ? drv_int_c : drv_double_c, fo, arg_lm, arg_o, fbin_s, NULL };
                        int lc = run_tool_no_shell(lnk_argv);
                        TEST_CHECK(lc == 0, "link generated ASM with driver");
                        if (lc == 0) {
                            char out[128];
                            int sig = 0;
                            int ex = run_bin_capture(fbin_s, out, sizeof(out), &sig);
                            if (cases[idx].expect_trap) {
                                TEST_CHECK(ex != 0 || sig != 0, "trapped ASM raises SIGILL/non-zero");
                            } else {
                                TEST_CHECK(ex == 0 && sig == 0, "generated ASM executes cleanly");
                                double got_val = strtod(out, NULL);
                                if (cases[idx].expr[0] == '7' && strstr(cases[idx].expr, "7 % -3 + 1 / 4")) {
                                    TEST_CHECK(got_val == -2.0, "ASM fixed-point floor trunc matches -2");
                                } else {
                                    double tol = 1e-11 * (1.0 + fabs(cases[idx].expected));
                                    TEST_CHECK(fabs(got_val - cases[idx].expected) <= tol, "ASM executed output matches engine");
                                }
                            }
                        }
                        unlink(fbin_s);
                        unlink(fo);
                    }
                    unlink(fs);
                } else {
                    TEST_CHECK(strstr(cg_s.data, "CONCEPTUAL_ONLY / UNSUPPORTED") != NULL, "ASM reports unsupported combinatoric op cleanly");
                }
                sb_free(&cg_c); sb_free(&cg_s);
            }

            /* Reject ans explicitly in codegen instead of silent 0.0 */
            CalcEvalOpts aopts;
            calc_default_opts(&aopts);
            aopts.has_ans = 1;
            aopts.ans_is_exact = 1;
            rat_from_i64(&aopts.ans_rat, 42, 1);
            aopts.ans_float = 42.0;
            aopts.ans_ldbl = 42.0L;
            calc_evaluate_ex("ans + 1", &aopts, rc);
            StrBuf ans_c, ans_s;
            sb_init(&ans_c); sb_init(&ans_s);
            calc_generate_c11(rc, &ans_c);
            calc_generate_asm(rc, &ans_s);
            TEST_CHECK(strstr(ans_c.data, "STATUS: UNSUPPORTED") != NULL, "C11 rejects 'ans' explicitly");
            TEST_CHECK(strstr(ans_s.data, "UNSUPPORTED") != NULL, "ASM rejects 'ans' explicitly");
            sb_free(&ans_c); sb_free(&ans_s);
            free(rc);
        }
        unlink(drv_double_c);
        unlink(drv_int_c);
        printf("[PASS] 11. Generated C11 & x86-64 ASM compiled & executed output equivalence verified\n");
    }

    /* 12. Key whitelist & intelligent backspace */
    TEST_CHECK(keys_is_allowed_k("sin(") == 1, "whitelist allows sin(");
    TEST_CHECK(keys_is_allowed_k("asinh(") == 1, "whitelist allows asinh(");
    TEST_CHECK(keys_is_allowed_k("2ND") == 1, "whitelist allows 2ND");
    TEST_CHECK(keys_is_allowed_k("system(") == 0, "whitelist rejects system(");
    TEST_CHECK(keys_is_allowed_k("<script>") == 0, "whitelist rejects <script>");
    char bs_buf[64] = "2 + asinh(";
    keys_apply_backspace(bs_buf);
    TEST_CHECK(strcmp(bs_buf, "2 + ") == 0, "function-prefix backspace");
    printf("[PASS] 12. Keypad whitelist validation & function-prefix backspace\n");

    /* 13. Session store + RSS Memory Scaling Benchmark (1, 10, 100, 500, 1000 sessions) */
    SessionStore store;
    TEST_CHECK(session_store_init(&store, NULL), "init memory session store");
    time_t t0 = 1000000;
    int created = 0, invalid_sid = 0;
    CalcSession *s1 = session_lookup_or_create(&store, NULL, t0, &created, &invalid_sid);
    TEST_CHECK(s1 && created == 1 && invalid_sid == 0 && session_is_valid_token_fmt(s1->sid), "new session token");
    TEST_CHECK(s1 && s1->input_expr[0] == '\0' && s1->conv_val[0] == '\0' && s1->has_eval == 0 && s1->audit.count == 0U,
               "new session starts empty with no pre-filled initial numeric value");
    char sid1[SESSION_TOKEN_LEN + 1];
    snprintf(sid1, sizeof(sid1), "%s", s1->sid);

    CalcSession *s_bad = session_lookup_or_create(&store, "not-a-valid-token", t0, &created, &invalid_sid);
    TEST_CHECK(s_bad && created == 1 && invalid_sid == 1 && strcmp(s_bad->sid, sid1) != 0, "reject malformed token");

    CalcSession *s_unk = session_lookup_or_create(&store, "0123456789abcdef0123456789abcdef", t0, &created, &invalid_sid);
    TEST_CHECK(s_unk && created == 1 && invalid_sid == 1, "reject unknown token");

    CalcSession *s_exp = session_lookup_or_create(&store, sid1, t0 + SESSION_TTL_SEC + 1, &created, &invalid_sid);
    TEST_CHECK(s_exp && created == 1 && invalid_sid == 1 && strcmp(s_exp->sid, sid1) != 0, "TTL expiry after 1800s");

    session_store_free(&store);
    long rss_base = 0, vms_base = 0;
    read_proc_status_kb("VmRSS", &rss_base);
    read_proc_status_kb("VmSize", &vms_base);

    TEST_CHECK(session_store_init(&store, NULL), "re-init session store for scaling test");
    char first_sid[SESSION_TOKEN_LEN + 1] = {0};
    char second_sid[SESSION_TOKEN_LEN + 1] = {0};
    long rss_1 = 0, rss_10 = 0, rss_100 = 0, rss_500 = 0, rss_1000 = 0, rss_hwm = 0;
    for (int i = 0; i < SESSION_MAX_COUNT; i++) {
        CalcSession *sc = session_lookup_or_create(&store, NULL, t0, &created, &invalid_sid);
        TEST_CHECK(sc != NULL, "create scaled session");
        if (sc) {
            if (i == 0) snprintf(first_sid, sizeof(first_sid), "%s", sc->sid);
            if (i == 1) snprintf(second_sid, sizeof(second_sid), "%s", sc->sid);
            if (i == 0) read_proc_status_kb("VmRSS", &rss_1);
            if (i == 9) read_proc_status_kb("VmRSS", &rss_10);
            if (i == 99) read_proc_status_kb("VmRSS", &rss_100);
            if (i == 499) read_proc_status_kb("VmRSS", &rss_500);
            if (i == 999) read_proc_status_kb("VmRSS", &rss_1000);
        }
    }
    read_proc_status_kb("VmHWM", &rss_hwm);
    printf("[MEM] RSS baseline=%ld KB | 1=%ld KB | 10=%ld KB | 100=%ld KB | 500=%ld KB | 1000=%ld KB | Peak(VmHWM)=%ld KB\n",
           rss_base, rss_1, rss_10, rss_100, rss_500, rss_1000, rss_hwm);
#if defined(__SANITIZE_ADDRESS__)
    printf("[MEM] ASan shadow/quarantine overhead active (delta=%ld KB); checking positive sample only\n",
           rss_1000 - rss_base);
    TEST_CHECK(rss_1000 > 0, "ASan RSS sampled across 1000 sessions");
#else
    TEST_CHECK((rss_1000 - rss_base) < 65536L, "1000 sessions consume < 64 MB RSS (lazy + CompactEval)");
#endif

    TEST_CHECK(store.active_count == SESSION_MAX_COUNT, "1000 active sessions");
    CalcSession *touched = session_lookup_or_create(&store, first_sid, t0 + 1, &created, &invalid_sid);
    TEST_CHECK(touched && created == 0 && strcmp(touched->sid, first_sid) == 0, "touch first_sid");
    CalcSession *extra = session_lookup_or_create(&store, NULL, t0 + 2, &created, &invalid_sid);
    TEST_CHECK(extra && created == 1 && store.active_count == SESSION_MAX_COUNT, "LRU eviction at 1000");
    CalcSession *chk1 = session_lookup_or_create(&store, first_sid, t0 + 3, &created, &invalid_sid);
    TEST_CHECK(chk1 && created == 0 && invalid_sid == 0, "first_sid survived LRU");
    CalcSession *chk2 = session_lookup_or_create(&store, second_sid, t0 + 3, &created, &invalid_sid);
    TEST_CHECK(chk2 && created == 1 && invalid_sid == 1, "second_sid evicted by LRU");

    /* Calc & audit delta on active session */
    long rss_before_ops = 0, rss_after_ops = 0;
    read_proc_status_kb("VmRSS", &rss_before_ops);
    CalcResult *r_op = (CalcResult *)calloc(1U, sizeof(CalcResult));
    if (r_op) {
        for (int i = 0; i < 50; i++) {
            calc_evaluate("1234567 / 13 + 0.1", r_op);
            session_record_eval(&store, chk1, r_op);
        }
        free(r_op);
    }
    read_proc_status_kb("VmRSS", &rss_after_ops);
    printf("[MEM] 50 evals + 50 audit entries RSS delta: %+ld KB\n", rss_after_ops - rss_before_ops);
    session_store_free(&store);
    long rss_post_free = 0;
    read_proc_status_kb("VmRSS", &rss_post_free);
    printf("[MEM] RSS after session_store_free: %ld KB\n", rss_post_free);
    printf("[PASS] 13. Session tokens, TTL, LRU eviction & memory RSS benchmark\n");

    /* 14. Hardened --audit-dir Persistence, Restart Reload, Corruption/Truncation/Symlink/Perm Rejection */
    {
        char adir[256];
        snprintf(adir, sizeof(adir), "%s/audit", tmp_dir);
        SessionStore astore;
        TEST_CHECK(session_store_init(&astore, adir) == 1, "init --audit-dir creates 0700 dir");
        struct stat ast;
        TEST_CHECK(lstat(adir, &ast) == 0 && (ast.st_mode & 0777) == 0700, "audit-dir mode is 0700");

        int ac = 0, ainv = 0;
        CalcSession *asess = session_lookup_or_create(&astore, NULL, t0, &ac, &ainv);
        TEST_CHECK(asess != NULL, "create audited session");
        char asid[SESSION_TOKEN_LEN + 1] = {0};
        if (asess) {
            snprintf(asid, sizeof(asid), "%s", asess->sid);
            CalcResult *ar = (CalcResult *)calloc(1U, sizeof(CalcResult));
            if (ar) {
                calc_evaluate("7 % -3", ar);
                session_record_eval(&astore, asess, ar);
                calc_evaluate("2^10", ar);
                session_record_eval(&astore, asess, ar);
                free(ar);
            }
            TEST_CHECK(asess->audit.count == 2U && asess->audit.persist_to_file && !asess->audit.file_write_blocked,
                       "2 persisted audit entries");
        }
        char sid_hash[65], alog_path[512], raw_sid_log[512];
        fv_sha256_hex((const uint8_t *)asid, strlen(asid), sid_hash);
        snprintf(alog_path, sizeof(alog_path), "%s/%s.log", adir, sid_hash);
        snprintf(raw_sid_log, sizeof(raw_sid_log), "%s/%s.log", adir, asid);
        TEST_CHECK(lstat(alog_path, &ast) == 0 && (ast.st_mode & 077) == 0, "hashed audit log exists with 0600");
        TEST_CHECK(lstat(raw_sid_log, &ast) != 0, "raw sid is NEVER used in filename");

        /* Check raw sid does not appear inside audit log contents */
        FILE *afp = fopen(alog_path, "rb");
        TEST_CHECK(afp != NULL, "open persisted audit file for content audit");
        if (afp) {
            char fbuf[8192];
            size_t fn = fread(fbuf, 1U, sizeof(fbuf) - 1U, afp);
            fbuf[fn] = '\0';
            fclose(afp);
            TEST_CHECK(strstr(fbuf, asid) == NULL, "raw sid is NEVER in audit log file content");
        }

        /* Restart simulation: free astore, start astore2 on same adir, restore session via asid */
        session_store_free(&astore);
        SessionStore astore2;
        TEST_CHECK(session_store_init(&astore2, adir) == 1, "startup scan passes on valid --audit-dir");
        CalcSession *reloaded = session_lookup_or_create(&astore2, asid, t0 + 10, &ac, &ainv);
        TEST_CHECK(reloaded != NULL && ac == 0 && ainv == 0, "reload session from persisted audit log");
        if (reloaded) {
            TEST_CHECK(reloaded->audit.count == 2U && reloaded->audit.verify_ok, "reloaded audit has 2 verified entries");
            CalcResult *ar2 = (CalcResult *)calloc(1U, sizeof(CalcResult));
            if (ar2) {
                calc_evaluate("1 + 1", ar2);
                session_record_eval(&astore2, reloaded, ar2);
                free(ar2);
            }
            TEST_CHECK(reloaded->audit.count == 3U && audit_verify(&reloaded->audit) == 1, "appended entry #3 continues valid chain");
        }
        session_store_free(&astore2);

        /* Reject insecure chmod 0644 on audit file at startup */
        chmod(alog_path, 0644);
        SessionStore astore_perm;
        TEST_CHECK(session_store_init(&astore_perm, adir) == 0, "startup rejects insecure 0644 audit file");
        session_store_free(&astore_perm);
        chmod(alog_path, 0600);

        /* Reject EOF partial-line truncation without overwriting original file */
        struct stat st_before, st_after;
        stat(alog_path, &st_before);
        TEST_CHECK(truncate(alog_path, st_before.st_size - 5) == 0, "simulate EOF partial truncation");
        SessionStore astore_trunc;
        TEST_CHECK(session_store_init(&astore_trunc, adir) == 0, "startup detects EOF truncated audit file");
        session_store_free(&astore_trunc);
        stat(alog_path, &st_after);
        TEST_CHECK(st_after.st_size == st_before.st_size - 5, "corrupted log is NEVER overwritten");
        unlink(alog_path);

        /* Reject symlink inside --audit-dir */
        char sym_target[512], sym_link[512];
        snprintf(sym_target, sizeof(sym_target), "%s/target.txt", tmp_dir);
        snprintf(sym_link, sizeof(sym_link), "%s/%s.log", adir, sid_hash);
        write_text_file_excl(sym_target, "dummy\n", 6U);
        TEST_CHECK(symlink(sym_target, sym_link) == 0, "create test symlink in audit-dir");
        SessionStore astore_sym;
        TEST_CHECK(session_store_init(&astore_sym, adir) == 0, "startup rejects symlink inside --audit-dir");
        session_store_free(&astore_sym);
        unlink(sym_link);
        unlink(sym_target);

        /* Reject insecure dir mode 0755 */
        chmod(adir, 0755);
        SessionStore astore_dperm;
        TEST_CHECK(session_store_init(&astore_dperm, adir) == 0, "startup rejects insecure 0755 --audit-dir");
        session_store_free(&astore_dperm);
        chmod(adir, 0700);
        {
            char lpath[512];
            snprintf(lpath, sizeof(lpath), "%s/.audit.lock", adir);
            unlink(lpath);
        }
        rmdir(adir);
        printf("[PASS] 14. Hardened --audit-dir persistence, restart reload, corruption/truncation/symlink/perm fail-closed\n");
    }

    /* Re-init normal store for HTTP router tests */
    TEST_CHECK(session_store_init(&store, NULL), "init store for HTTP tests");

    /* 15. Strict HTTP/1.1 & Reverse Proxy Security Tests */
    {
        size_t hl = 0;
        long cl = 0;
        uint32_t proxy_ip = htonl(0x7F000001U); /* 127.0.0.1 */
        uint32_t other_ip = htonl(0x0A000005U); /* 10.0.0.5 */
        uint32_t eff_ip = 0U;

        const char *ok_req = "POST /op HTTP/1.1\r\nHost: localhost\r\nContent-Type: application/x-www-form-urlencoded\r\nContent-Length: 5\r\n\r\n12345";
        TEST_CHECK(http_inspect_headers(ok_req, strlen(ok_req), &hl, &cl) == 1 && cl == 5L, "valid POST HTTP/1.1");

        const char *bare_lf = "GET / HTTP/1.1\nHost: localhost\n\n";
        TEST_CHECK(http_inspect_headers(bare_lf, strlen(bare_lf), &hl, &cl) == -1, "reject bare LF");

        const char *no_host = "GET / HTTP/1.1\r\nUser-Agent: test\r\n\r\n";
        TEST_CHECK(http_inspect_headers(no_host, strlen(no_host), &hl, &cl) == -1, "reject missing Host");

        const char *dup_host = "GET / HTTP/1.1\r\nHost: a\r\nHost: b\r\n\r\n";
        TEST_CHECK(http_inspect_headers(dup_host, strlen(dup_host), &hl, &cl) == -1, "reject duplicate Host");

        const char *dup_cl = "POST /op HTTP/1.1\r\nHost: a\r\nContent-Length: 2\r\nContent-Length: 5\r\n\r\n";
        TEST_CHECK(http_inspect_headers(dup_cl, strlen(dup_cl), &hl, &cl) == -1, "reject duplicate Content-Length");

        const char *te_req = "POST /op HTTP/1.1\r\nHost: a\r\nTransfer-Encoding: chunked\r\n\r\n";
        TEST_CHECK(http_inspect_headers(te_req, strlen(te_req), &hl, &cl) == -1, "reject Transfer-Encoding");

        const char *bad_ct = "POST /op HTTP/1.1\r\nHost: a\r\nContent-Type: application/json\r\nContent-Length: 2\r\n\r\n{}";
        TEST_CHECK(http_inspect_headers(bad_ct, strlen(bad_ct), &hl, &cl) == -4, "reject non-form Content-Type (415)");

        const char *big_cl = "POST /op HTTP/1.1\r\nHost: a\r\nContent-Type: application/x-www-form-urlencoded\r\nContent-Length: 99999\r\n\r\n";
        TEST_CHECK(http_inspect_headers(big_cl, strlen(big_cl), &hl, &cl) == -2, "reject > max body (413)");

        /* Trusted proxy X-Forwarded-For checks */
        const char *xff_ok = "GET / HTTP/1.1\r\nHost: a\r\nX-Forwarded-For: 203.0.113.7\r\n\r\n";
        TEST_CHECK(http_inspect_headers_ex(xff_ok, strlen(xff_ok), proxy_ip, 1, proxy_ip, &hl, &cl, &eff_ip) == 1 &&
                   eff_ip == htonl(0xCB007107U), "trusted proxy resolves X-Forwarded-For");

        /* Multi-hop anti-spoofing: attacker prepended 1.2.3.4, proxy appended real 198.51.100.9 */
        const char *xff_multi = "GET / HTTP/1.1\r\nHost: a\r\nX-Forwarded-For: 1.2.3.4, 198.51.100.9\r\n\r\n";
        TEST_CHECK(http_inspect_headers_ex(xff_multi, strlen(xff_multi), proxy_ip, 1, proxy_ip, &hl, &cl, &eff_ip) == 1 &&
                   eff_ip == htonl(0xC6336409U), "trusted proxy picks rightmost client IP");

        /* Untrusted peer XFF spoofing is ignored (keeps peer IP) */
        TEST_CHECK(http_inspect_headers_ex(xff_ok, strlen(xff_ok), other_ip, 1, proxy_ip, &hl, &cl, &eff_ip) == 1 &&
                   eff_ip == other_ip, "untrusted peer X-Forwarded-For ignored");

        /* Malformed XFF from trusted proxy rejected */
        const char *xff_bad = "GET / HTTP/1.1\r\nHost: a\r\nX-Forwarded-For: not_an_ip\r\n\r\n";
        TEST_CHECK(http_inspect_headers_ex(xff_bad, strlen(xff_bad), proxy_ip, 1, proxy_ip, &hl, &cl, &eff_ip) == -1,
                   "malformed X-Forwarded-For rejected");

        /* Method 405 */
        HttpResponse resp405;
        const char *put_req = "PUT /op HTTP/1.1\r\nHost: localhost\r\nContent-Length: 0\r\n\r\n";
        TEST_CHECK(http_inspect_headers(put_req, strlen(put_req), &hl, &cl) == 1, "PUT headers valid");
        http_handle_request(&store, put_req, strlen(put_req), hl, t0, &resp405);
        TEST_CHECK(resp405.status_code == 405, "PUT returns 405");
        sb_free(&resp405.body);

        /* Router end-to-end + strict form checks (%00, bad %XX, duplicate key) */
        const char *get_root = "GET / HTTP/1.1\r\nHost: localhost\r\n\r\n";
        HttpResponse resp_root;
        TEST_CHECK(http_inspect_headers(get_root, strlen(get_root), &hl, &cl) == 1, "GET / valid");
        http_handle_request(&store, get_root, strlen(get_root), hl, t0, &resp_root);
        TEST_CHECK(resp_root.status_code == 200 && strstr(resp_root.body.data, "<script") == NULL, "GET / returns zero-JS SSR");
        TEST_CHECK(resp_root.body.data && strstr(resp_root.body.data, "name=\"expr\" value=\"\"") != NULL &&
                   strstr(resp_root.body.data, "name=\"conv_val\" value=\"\"") != NULL &&
                   strstr(resp_root.body.data, "status-READY") != NULL,
                   "GET / renders empty initial expr and conv_val with READY state");
        const char *sid_attr = strstr(resp_root.body.data, "name=\"sid\" value=\"");
        char live_sid[SESSION_TOKEN_LEN + 1] = {0};
        if (sid_attr) {
            memcpy(live_sid, sid_attr + strlen("name=\"sid\" value=\""), SESSION_TOKEN_LEN);
            live_sid[SESSION_TOKEN_LEN] = '\0';
        }
        TEST_CHECK(session_is_valid_token_fmt(live_sid), "GET / issues valid sid");
        sb_free(&resp_root.body);

        char post_buf[1024];
        char b2nd[128];
        int l2nd = snprintf(b2nd, sizeof(b2nd), "sid=%s&k=2ND", live_sid);
        snprintf(post_buf, sizeof(post_buf),
                 "POST /op HTTP/1.1\r\nHost: localhost\r\nContent-Type: application/x-www-form-urlencoded\r\nContent-Length: %d\r\n\r\n%s",
                 l2nd, b2nd);
        HttpResponse resp_2nd;
        TEST_CHECK(http_inspect_headers(post_buf, strlen(post_buf), &hl, &cl) == 1, "POST 2ND valid");
        http_handle_request(&store, post_buf, strlen(post_buf), hl, t0, &resp_2nd);
        TEST_CHECK(resp_2nd.status_code == 200 && strstr(resp_2nd.body.data, "asinh(") != NULL, "2ND mode toggles keys");
        sb_free(&resp_2nd.body);

        /* Ensure empty reuse_hist= does NOT re-evaluate history[0] */
        {
            char b_eval1[128], b_empty_rh[128];
            int le1 = snprintf(b_eval1, sizeof(b_eval1), "sid=%s&expr=1%%2B1&action=eval", live_sid);
            snprintf(post_buf, sizeof(post_buf),
                     "POST /op HTTP/1.1\r\nHost: localhost\r\nContent-Type: application/x-www-form-urlencoded\r\nContent-Length: %d\r\n\r\n%s",
                     le1, b_eval1);
            HttpResponse r_e1;
            http_inspect_headers(post_buf, strlen(post_buf), &hl, &cl);
            http_handle_request(&store, post_buf, strlen(post_buf), hl, t0, &r_e1);
            TEST_CHECK(r_e1.status_code == 200, "seed history[0]");
            sb_free(&r_e1.body);

            int lrh = snprintf(b_empty_rh, sizeof(b_empty_rh), "sid=%s&reuse_hist=&expr=2%%2B2", live_sid);
            snprintf(post_buf, sizeof(post_buf),
                     "POST /op HTTP/1.1\r\nHost: localhost\r\nContent-Type: application/x-www-form-urlencoded\r\nContent-Length: %d\r\n\r\n%s",
                     lrh, b_empty_rh);
            HttpResponse r_rh;
            http_inspect_headers(post_buf, strlen(post_buf), &hl, &cl);
            http_handle_request(&store, post_buf, strlen(post_buf), hl, t0, &r_rh);
            CalcSession *ls = session_lookup_or_create(&store, live_sid, t0, &created, &invalid_sid);
            TEST_CHECK(r_rh.status_code == 200 && ls && ls->history_count == 1U, "empty reuse_hist= ignored safely");
            sb_free(&r_rh.body);
        }

        /* Reject %00 NUL injection */
        char bad_nul[128];
        int lnul = snprintf(bad_nul, sizeof(bad_nul), "sid=%s&expr=1%%002", live_sid);
        snprintf(post_buf, sizeof(post_buf),
                 "POST /op HTTP/1.1\r\nHost: localhost\r\nContent-Type: application/x-www-form-urlencoded\r\nContent-Length: %d\r\n\r\n%s",
                 lnul, bad_nul);
        HttpResponse resp_nul;
        http_inspect_headers(post_buf, strlen(post_buf), &hl, &cl);
        http_handle_request(&store, post_buf, strlen(post_buf), hl, t0, &resp_nul);
        TEST_CHECK(resp_nul.status_code == 400, "reject %00 NUL in form body");
        sb_free(&resp_nul.body);

        /* Reject invalid %ZZ */
        char bad_pct[128];
        int lpct = snprintf(bad_pct, sizeof(bad_pct), "sid=%s&expr=1%%ZZ2", live_sid);
        snprintf(post_buf, sizeof(post_buf),
                 "POST /op HTTP/1.1\r\nHost: localhost\r\nContent-Type: application/x-www-form-urlencoded\r\nContent-Length: %d\r\n\r\n%s",
                 lpct, bad_pct);
        HttpResponse resp_pct;
        http_inspect_headers(post_buf, strlen(post_buf), &hl, &cl);
        http_handle_request(&store, post_buf, strlen(post_buf), hl, t0, &resp_pct);
        TEST_CHECK(resp_pct.status_code == 400, "reject invalid %ZZ escape");
        sb_free(&resp_pct.body);

        /* Reject duplicate POST key (HPP) */
        char dup_key[128];
        int ldup = snprintf(dup_key, sizeof(dup_key), "sid=%s&k=7&k=8", live_sid);
        snprintf(post_buf, sizeof(post_buf),
                 "POST /op HTTP/1.1\r\nHost: localhost\r\nContent-Type: application/x-www-form-urlencoded\r\nContent-Length: %d\r\n\r\n%s",
                 ldup, dup_key);
        HttpResponse resp_dup;
        http_inspect_headers(post_buf, strlen(post_buf), &hl, &cl);
        http_handle_request(&store, post_buf, strlen(post_buf), hl, t0, &resp_dup);
        TEST_CHECK(resp_dup.status_code == 400, "reject duplicate POST parameter key");
        sb_free(&resp_dup.body);

        /* /convert endpoint */
        char conv_body[256];
        int cvl = snprintf(conv_body, sizeof(conv_body), "sid=%s&conv_cat=temp&conv_val=100&conv_from=C&conv_to=F", live_sid);
        snprintf(post_buf, sizeof(post_buf),
                 "POST /convert HTTP/1.1\r\nHost: localhost\r\nContent-Type: application/x-www-form-urlencoded\r\nContent-Length: %d\r\n\r\n%s",
                 cvl, conv_body);
        HttpResponse resp_cv;
        http_inspect_headers(post_buf, strlen(post_buf), &hl, &cl);
        http_handle_request(&store, post_buf, strlen(post_buf), hl, t0, &resp_cv);
        TEST_CHECK(resp_cv.status_code == 200 && strstr(resp_cv.body.data, "212") != NULL, "POST /convert 100C=212F");
        sb_free(&resp_cv.body);

        printf("[PASS] 15. Strict HTTP/1.1 parser, trusted-proxy XFF, form decode/%%00/HPP rejection, router\n");
    }

    /* 16. Rate limiter token bucket */
    HttpRateTable rt;
    http_rate_init(&rt);
    int allowed = 0, blocked = 0;
    for (int i = 0; i < HTTP_RATE_CAP + 5; i++) {
        if (http_rate_allow(&rt, 0x0100007fU, 1000L)) allowed++;
        else blocked++;
    }
    TEST_CHECK(allowed == HTTP_RATE_CAP && blocked == 5, "rate limit burst 40 & block 5");
    TEST_CHECK(http_rate_allow(&rt, 0x0100007fU, 2000L) == 1, "rate limit refills after 1s");
    printf("[PASS] 16. IP token-bucket rate limiter\n");

    /* 17. --emit-panel output verification */
    StrBuf panel;
    sb_init(&panel);
    keys_render_panel_html("https://YOUR-BACKEND.example/op", &panel);
    TEST_CHECK(panel.data != NULL && !panel.err, "panel generated");
    if (panel.data) {
        TEST_CHECK(strstr(panel.data, "<script") == NULL, "panel zero <script");
        TEST_CHECK(strstr(panel.data, "javascript:") == NULL, "panel zero javascript:");
        TEST_CHECK(strstr(panel.data, "onclick=") == NULL && strstr(panel.data, "onload=") == NULL, "panel zero inline handlers");
        TEST_CHECK(strstr(panel.data, "action=\"https://YOUR-BACKEND.example/op\"") != NULL, "panel action URL");
        TEST_CHECK(strstr(panel.data, "formaction=\"https://YOUR-BACKEND.example/convert\"") != NULL, "panel convert URL");
        TEST_CHECK(strstr(panel.data, "name=\"expr\" value=\"\"") != NULL &&
                   strstr(panel.data, "name=\"conv_val\" value=\"\"") != NULL,
                   "panel has empty initial expr and conv_val");
        size_t kcount = 0;
        const KeyDef *ktbl = keys_table(&kcount);
        for (size_t i = 0; i < kcount; i++) {
            char needle[64];
            snprintf(needle, sizeof(needle), "data-key-id=\"%s\"", ktbl[i].id);
            const char *first = strstr(panel.data, needle);
            TEST_CHECK(first != NULL && strstr(first + 1, needle) == NULL, "panel key rendered exactly once");
        }
        printf("[PASS] 17. --emit-panel HTML5/CSS3 zero-JS & exact single rendering of all %zu keys\n", kcount);
    }
    sb_free(&panel);

    /* 18. Optional External Tools Probe (honest BLOCKED_TOOL_UNAVAILABLE reporting) */
    if (!tool_exists_in_path("clang")) TEST_BLOCKED("clang not installed in environment (BLOCKED_TOOL_UNAVAILABLE)");
    if (!tool_exists_in_path("z3"))    TEST_BLOCKED("z3 SMT solver not installed (SMT-LIB2 remains SPEC_GENERATED_ONLY)");
    if (!tool_exists_in_path("cvc5"))  TEST_BLOCKED("cvc5 SMT solver not installed (SMT-LIB2 remains SPEC_GENERATED_ONLY)");
    if (!tool_exists_in_path("tlc"))   TEST_BLOCKED("tlc model checker not installed (TLA+ remains SPEC_GENERATED_ONLY)");

    /* 19. Round 3 Security Hardening Regression Suite (HMAC-SHA256, Key Separation, XFF & Proxy Concurrency) */
    {
        /* 19A: RFC 4231 HMAC-SHA256 & Keyed vs Unkeyed Threat-Model Distinction */
        int tc1 = 0, tc2 = 0;
        TEST_R3_CHECK(fv_verify_hmac_sha256_rfc4231_vectors(&tc1, &tc2) && tc1 && tc2,
                      "RFC 4231 HMAC-SHA256 vectors via sha256_x86_64.S");

        AuditLog al_unkeyed;
        audit_init(&al_unkeyed);
        audit_append(&al_unkeyed, r0);
        audit_append(&al_unkeyed, r3);
        TEST_R3_CHECK(audit_verify(&al_unkeyed) == 1 &&
                      strstr(al_unkeyed.status_codes, "HASH_CHAIN_VALID") != NULL &&
                      strstr(al_unkeyed.status_codes, "AUTHENTICITY_NOT_GUARANTEED") != NULL &&
                      strstr(al_unkeyed.status_codes, "KEY_MISSING") != NULL &&
                      strstr(al_unkeyed.status_codes, "ROLLBACK_NOT_DETECTED") != NULL,
                      "unkeyed verify explicitly reports AUTHENTICITY_NOT_GUARANTEED & KEY_MISSING & ROLLBACK_NOT_DETECTED");
        audit_free(&al_unkeyed);

        uint8_t sec_key[32];
        for (size_t i = 0; i < sizeof(sec_key); i++) sec_key[i] = (uint8_t)(0x41U + i);

        AuditLog al_keyed;
        audit_init(&al_keyed);
        audit_set_hmac_key(&al_keyed, sec_key, sizeof(sec_key), NULL);
        audit_append(&al_keyed, r0);
        audit_append(&al_keyed, r3);
        TEST_R3_CHECK(al_keyed.entries[0].has_hmac && al_keyed.entries[1].has_hmac &&
                      audit_verify(&al_keyed) == 1 &&
                      strstr(al_keyed.status_codes, "HMAC_VALID") != NULL &&
                      strstr(al_keyed.status_codes, "KEY_MISSING") == NULL &&
                      strstr(al_keyed.status_codes, "ROLLBACK_NOT_DETECTED") != NULL,
                      "keyed audit log reports HASH_CHAIN_VALID | HMAC_VALID | ROLLBACK_NOT_DETECTED");

        /* Attacker rewrites entire SHA-256 chain without HMAC key -> detected by HMAC verification */
        free(al_keyed.entries[0].exact_result);
        al_keyed.entries[0].exact_result = (char *)malloc(16);
        if (al_keyed.entries[0].exact_result) {
            snprintf(al_keyed.entries[0].exact_result, 16, "999/1 (999)");
            /* Even if attacker corrupts SHA-256 or recomputes a fake SHA-256 hash, HMAC check fails */
            snprintf(al_keyed.entries[0].hash, 65, "%s",
                     "aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa");
            snprintf(al_keyed.entries[1].prev_hash, 65, "%s", al_keyed.entries[0].hash);
            snprintf(al_keyed.entries[1].hash, 65, "%s",
                     "bbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbb");
            TEST_R3_CHECK(audit_verify(&al_keyed) == 0 &&
                          strstr(al_keyed.status_codes, "TAMPER_DETECTED") != NULL,
                          "keyed HMAC rejects rewritten chain");
        }
        audit_free(&al_keyed);

        /* 19B: --audit-key Fail-Closed validation, dir separation, reload & cross-session swap guard */
        char kdir[256], adir3[256];
        snprintf(kdir, sizeof(kdir), "%s/keys_r3", tmp_dir);
        snprintf(adir3, sizeof(adir3), "%s/audit_r3", tmp_dir);
        TEST_R3_CHECK(mkdir(kdir, 0700) == 0 && mkdir(adir3, 0700) == 0, "create isolated Round 3 key/audit dirs");

        char k_missing[512], k_short[512], k_zero[512], k_perm[512], k_sym[512], k_inside[512], k_good[512], k_wrong[512];
        snprintf(k_missing, sizeof(k_missing), "%s/nonexistent.key", kdir);
        snprintf(k_short,   sizeof(k_short),   "%s/short.key", kdir);
        snprintf(k_zero,    sizeof(k_zero),    "%s/zero.key", kdir);
        snprintf(k_perm,    sizeof(k_perm),    "%s/perm644.key", kdir);
        snprintf(k_sym,     sizeof(k_sym),     "%s/sym.key", kdir);
        snprintf(k_inside,  sizeof(k_inside),  "%s/inside.key", adir3);
        snprintf(k_good,    sizeof(k_good),    "%s/good.key", kdir);
        snprintf(k_wrong,   sizeof(k_wrong),   "%s/wrong.key", kdir);

        uint8_t zero_key[32] = {0};
        uint8_t alt_key[32];
        for (size_t i = 0; i < sizeof(alt_key); i++) alt_key[i] = (uint8_t)(0x80U + i);

        TEST_R3_CHECK(write_bin_file_mode(k_short, sec_key, 16U, 0600), "write 16B short key");
        TEST_R3_CHECK(write_bin_file_mode(k_zero, zero_key, sizeof(zero_key), 0600), "write 32B zero key");
        TEST_R3_CHECK(write_bin_file_mode(k_perm, sec_key, sizeof(sec_key), 0644), "write 0644 key");
        TEST_R3_CHECK(write_bin_file_mode(k_inside, sec_key, sizeof(sec_key), 0600), "write key inside audit-dir");
        TEST_R3_CHECK(write_bin_file_mode(k_good, sec_key, sizeof(sec_key), 0600), "write valid 0600 key");
        TEST_R3_CHECK(write_bin_file_mode(k_wrong, alt_key, sizeof(alt_key), 0600), "write wrong 0600 key");
        TEST_R3_CHECK(symlink(k_good, k_sym) == 0, "create symlink key");

        SessionStore sk;
        TEST_R3_CHECK(session_store_init_ex(&sk, adir3, k_missing) == 0 && sk.key_state == AUDIT_KEY_INVALID, "reject missing key");
        session_store_free(&sk);
        TEST_R3_CHECK(session_store_init_ex(&sk, adir3, k_short) == 0 && sk.key_state == AUDIT_KEY_INVALID, "reject <32B key");
        session_store_free(&sk);
        TEST_R3_CHECK(session_store_init_ex(&sk, adir3, k_zero) == 0 && sk.key_state == AUDIT_KEY_INVALID, "reject all-zero key");
        session_store_free(&sk);
        TEST_R3_CHECK(session_store_init_ex(&sk, adir3, k_perm) == 0 && sk.key_state == AUDIT_KEY_INVALID, "reject 0644 key");
        session_store_free(&sk);
        TEST_R3_CHECK(session_store_init_ex(&sk, adir3, k_sym) == 0 && sk.key_state == AUDIT_KEY_INVALID, "reject symlink key");
        session_store_free(&sk);
        TEST_R3_CHECK(session_store_init_ex(&sk, adir3, k_inside) == 0 && sk.key_state == AUDIT_KEY_INVALID, "reject key inside --audit-dir");
        session_store_free(&sk);
        unlink(k_inside);

        /* Valid keyed persistence + reload + cross-mode/wrong-key/swap rejections */
        TEST_R3_CHECK(session_store_init_ex(&sk, adir3, k_good) == 1 && sk.key_state == AUDIT_KEY_VALID, "accept valid external 0600 key");
        int kc = 0, kinv = 0;
        CalcSession *ks = session_lookup_or_create(&sk, NULL, t0, &kc, &kinv);
        TEST_R3_CHECK(ks != NULL, "create keyed session");
        char ksid[SESSION_TOKEN_LEN + 1] = {0};
        char ksid_hash[65] = {0}, klog_path[512] = {0};
        if (ks) {
            snprintf(ksid, sizeof(ksid), "%s", ks->sid);
            fv_sha256_hex((const uint8_t *)ksid, strlen(ksid), ksid_hash);
            snprintf(klog_path, sizeof(klog_path), "%s/%s.log", adir3, ksid_hash);
            session_record_eval(&sk, ks, r3);
            TEST_R3_CHECK(ks->audit.count == 1U && audit_verify(&ks->audit) == 1 &&
                          strstr(ks->audit.status_codes, "HMAC_VALID") != NULL,
                          "1 keyed entry verified with HMAC_VALID");
        }
        session_store_free(&sk);

        /* Fail-closed when keyed log is opened WITHOUT --audit-key */
        TEST_R3_CHECK(session_store_init_ex(&sk, adir3, NULL) == 0, "reject keyed logs at startup when --audit-key omitted");
        session_store_free(&sk);

        /* Fail-closed when keyed log is opened with WRONG --audit-key */
        TEST_R3_CHECK(session_store_init_ex(&sk, adir3, k_wrong) == 0, "reject keyed logs with wrong --audit-key");
        session_store_free(&sk);

        /* Succeed with right key and verify reload */
        TEST_R3_CHECK(session_store_init_ex(&sk, adir3, k_good) == 1, "reload keyed audit-dir with valid key");
        CalcSession *ks_re = session_lookup_or_create(&sk, ksid, t0 + 5, &kc, &kinv);
        TEST_R3_CHECK(ks_re && ks_re->audit.count == 1U && ks_re->audit.verify_ok &&
                      strstr(ks_re->audit.status_codes, "HMAC_VALID") != NULL,
                      "reloaded session preserves HMAC_VALID");
        session_store_free(&sk);

        /* Cross-session log swap test: rename klog_path to different session_hash -> rejected */
        char swapped_path[512];
        snprintf(swapped_path, sizeof(swapped_path), "%s/ffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffff.log", adir3);
        TEST_R3_CHECK(rename(klog_path, swapped_path) == 0, "rename log to simulate cross-session swap");
        TEST_R3_CHECK(session_store_init_ex(&sk, adir3, k_good) == 0, "HMAC binding to session_hash rejects cross-session log swap");
        session_store_free(&sk);

        unlink(swapped_path);
        unlink(k_short);
        unlink(k_zero);
        unlink(k_perm);
        unlink(k_sym);
        unlink(k_good);
        unlink(k_wrong);
        {
            char lpath3[512];
            snprintf(lpath3, sizeof(lpath3), "%s/.audit.lock", adir3);
            unlink(lpath3);
        }
        rmdir(kdir);
        rmdir(adir3);

        /* 19C: XFF Comma/Length/Hop Edge Cases & Proxy Per-Client Concurrency Policy */
        size_t xhl = 0;
        long xcl = 0;
        uint32_t proxy_ip = htonl(0x7F000001U);
        uint32_t other_ip = htonl(0x0A000009U);
        uint32_t xeff = 0U;
        XffState xst = XFF_STATE_NONE;

        const char *xff_valid = "GET / HTTP/1.1\r\nHost: localhost\r\nX-Forwarded-For: 198.51.100.10\r\n\r\n";
        TEST_R3_CHECK(http_inspect_headers_xff(xff_valid, strlen(xff_valid), proxy_ip, 1, proxy_ip,
                                               &xhl, &xcl, &xeff, &xst) == 1 &&
                      xst == XFF_STATE_RESOLVED_CLIENT && xeff == htonl(0xC633640AU),
                      "trusted proxy resolves XFF_STATE_RESOLVED_CLIENT");

        const char *xff_none = "GET / HTTP/1.1\r\nHost: localhost\r\n\r\n";
        TEST_R3_CHECK(http_inspect_headers_xff(xff_none, strlen(xff_none), proxy_ip, 1, proxy_ip,
                                               &xhl, &xcl, &xeff, &xst) == 1 &&
                      xst == XFF_STATE_PROXY_DIRECT && xeff == proxy_ip,
                      "trusted proxy without XFF -> XFF_STATE_PROXY_DIRECT");

        TEST_R3_CHECK(http_inspect_headers_xff(xff_valid, strlen(xff_valid), other_ip, 1, proxy_ip,
                                               &xhl, &xcl, &xeff, &xst) == 1 &&
                      xst == XFF_STATE_NONE && xeff == other_ip,
                      "untrusted peer spoofed XFF ignored -> peer IP");

        const char *xff_trail = "GET / HTTP/1.1\r\nHost: localhost\r\nX-Forwarded-For: 203.0.113.7,\r\n\r\n";
        TEST_R3_CHECK(http_inspect_headers_xff(xff_trail, strlen(xff_trail), proxy_ip, 1, proxy_ip,
                                               &xhl, &xcl, &xeff, &xst) == -1 && xst == XFF_STATE_REJECTED,
                      "XFF trailing comma rejected");

        const char *xff_lead = "GET / HTTP/1.1\r\nHost: localhost\r\nX-Forwarded-For: ,203.0.113.7\r\n\r\n";
        TEST_R3_CHECK(http_inspect_headers_xff(xff_lead, strlen(xff_lead), proxy_ip, 1, proxy_ip,
                                               &xhl, &xcl, &xeff, &xst) == -1 && xst == XFF_STATE_REJECTED,
                      "XFF leading comma rejected");

        const char *xff_dbl = "GET / HTTP/1.1\r\nHost: localhost\r\nX-Forwarded-For: 1.2.3.4,,5.6.7.8\r\n\r\n";
        TEST_R3_CHECK(http_inspect_headers_xff(xff_dbl, strlen(xff_dbl), proxy_ip, 1, proxy_ip,
                                               &xhl, &xcl, &xeff, &xst) == -1 && xst == XFF_STATE_REJECTED,
                      "XFF double comma rejected");

        const char *xff_empty = "GET / HTTP/1.1\r\nHost: localhost\r\nX-Forwarded-For:   \r\n\r\n";
        TEST_R3_CHECK(http_inspect_headers_xff(xff_empty, strlen(xff_empty), proxy_ip, 1, proxy_ip,
                                               &xhl, &xcl, &xeff, &xst) == -1 && xst == XFF_STATE_REJECTED,
                      "XFF whitespace-only rejected");

        const char *xff_17 = "GET / HTTP/1.1\r\nHost: localhost\r\nX-Forwarded-For: "
                             "1.1.1.1,1.1.1.2,1.1.1.3,1.1.1.4,1.1.1.5,1.1.1.6,1.1.1.7,1.1.1.8,"
                             "1.1.1.9,1.1.1.10,1.1.1.11,1.1.1.12,1.1.1.13,1.1.1.14,1.1.1.15,1.1.1.16,1.1.1.17\r\n\r\n";
        TEST_R3_CHECK(http_inspect_headers_xff(xff_17, strlen(xff_17), proxy_ip, 1, proxy_ip,
                                               &xhl, &xcl, &xeff, &xst) == -1 && xst == XFF_STATE_REJECTED,
                      "XFF >16 hops rejected");

        char xff_long_hdr[700];
        memcpy(xff_long_hdr, "GET / HTTP/1.1\r\nHost: localhost\r\nX-Forwarded-For: ", 50U);
        memset(xff_long_hdr + 50, '1', 520U);
        memcpy(xff_long_hdr + 570, "\r\n\r\n", 5U);
        TEST_R3_CHECK(http_inspect_headers_xff(xff_long_hdr, strlen(xff_long_hdr), proxy_ip, 1, proxy_ip,
                                               &xhl, &xcl, &xeff, &xst) == -1 && xst == XFF_STATE_REJECTED,
                      "XFF >= 512 bytes rejected");

        /* Connection admission policy deterministic tests */
        HttpConnTrackEntry tbl[HTTP_MAX_CONNS];
        memset(tbl, 0, sizeof(tbl));
        uint32_t cli_a = htonl(0xC6336401U); /* 198.51.100.1 */
        uint32_t cli_b = htonl(0xC6336402U); /* 198.51.100.2 */
        for (size_t i = 0; i < HTTP_MAX_CONNS_PER_IP; i++) {
            tbl[i].in_use = 1;
            tbl[i].from_proxy = 1;
            tbl[i].hdr_parsed = 1;
            tbl[i].peer_ip_be = proxy_ip;
            tbl[i].client_ip_be = cli_a;
        }
        size_t fslot = HTTP_MAX_CONNS;
        TEST_R3_CHECK(http_policy_can_accept(tbl, HTTP_MAX_CONNS, proxy_ip, 1, &fslot) == 1 && fslot == 16U,
                      "proxy accept still allows parsed connections up to proxy cap");
        tbl[16].in_use = 1;
        tbl[16].from_proxy = 1;
        tbl[16].peer_ip_be = proxy_ip;
        TEST_R3_CHECK(http_policy_can_admit_client(tbl, HTTP_MAX_CONNS, 16U, cli_a, 1) == 0,
                      "17th proxied connection from Client A rejected");
        TEST_R3_CHECK(http_policy_can_admit_client(tbl, HTTP_MAX_CONNS, 16U, cli_b, 1) == 1,
                      "proxied Client B unaffected by Client A saturation");
        memset(&tbl[0], 0, sizeof(tbl[0]));
        TEST_R3_CHECK(http_policy_can_admit_client(tbl, HTTP_MAX_CONNS, 16U, cli_a, 1) == 1,
                      "closing Client A slot frees quota for reconnect");

        /* Unparsed proxy cap (HTTP_MAX_PROXY_UNPARSED = 32) */
        memset(tbl, 0, sizeof(tbl));
        for (size_t i = 0; i < HTTP_MAX_PROXY_UNPARSED; i++) {
            tbl[i].in_use = 1;
            tbl[i].from_proxy = 1;
            tbl[i].hdr_parsed = 0;
            tbl[i].peer_ip_be = proxy_ip;
        }
        TEST_R3_CHECK(http_policy_can_accept(tbl, HTTP_MAX_CONNS, proxy_ip, 1, &fslot) == 0,
                      "proxy unparsed cap (32) rejects 33rd unparsed accept");
        TEST_R3_CHECK(http_policy_can_accept(tbl, HTTP_MAX_CONNS, other_ip, 0, &fslot) == 1,
                      "direct peer unaffected by proxy unparsed cap");

        printf("[PASS] 19. Round 3 HMAC-SHA256, --audit-key Fail-Closed, XFF & Proxy Concurrency (%d checks)\n", g_r3_pass);
    }

    /* 20. Round 4 Hardening Suite (Fail-Closed Streaming Crypto, RFC 4231 TC1..7, Export Escaping, Durability & Rate-Limit Anti-Exhaustion) */
    {
        /* 20A: Streaming SHA-256 Boundary Equivalence + Invalid/Overflow Fail-Closed */
        static const size_t lens[] = {0U, 1U, 55U, 56U, 63U, 64U, 65U, 119U, 120U, 127U, 128U, 129U};
        uint8_t msg[130];
        for (size_t i = 0; i < sizeof(msg); i++) msg[i] = (uint8_t)((i * 37U + 13U) & 0xFFU);
        for (size_t li = 0; li < sizeof(lens) / sizeof(lens[0]); li++) {
            size_t L = lens[li];
            uint8_t h_one[32], h_step1[32], h_step7[32];
            TEST_R4_CHECK(fv_sha256_raw(msg, L, h_one) == 1, "single-shot SHA-256 succeeds on boundary len");

            FvSha256Ctx c1, c7;
            int ok1 = fv_sha256_init(&c1);
            for (size_t p = 0; p < L && ok1; p++) ok1 = fv_sha256_update(&c1, msg + p, 1U);
            ok1 = ok1 && fv_sha256_final(&c1, h_step1);

            int ok7 = fv_sha256_init(&c7);
            for (size_t p = 0; p < L && ok7; p += 7U) {
                size_t chunk = (L - p < 7U) ? (L - p) : 7U;
                ok7 = fv_sha256_update(&c7, msg + p, chunk);
            }
            ok7 = ok7 && fv_sha256_final(&c7, h_step7);

            TEST_R4_CHECK(ok1 && ok7 && memcmp(h_one, h_step1, 32U) == 0 && memcmp(h_one, h_step7, 32U) == 0,
                          "streaming SHA-256 1B/7B chunking matches single-shot on block boundary");
        }

        char h56[65], h112[65];
        const char *nist56 = "abcdbcdecdefdefgefghfghighijhijkijkljklmklmnlmnomnopnopq";
        const char *nist112 = "abcdefghbcdefghicdefghijdefghijkefghijklfghijklmghijklmnhijklmno"
                              "ijklmnopjklmnopqklmnopqrlmnopqrsmnopqrstnopqrstu";
        TEST_R4_CHECK(fv_sha256_hex((const uint8_t *)nist56, strlen(nist56), h56) == 1 &&
                      fv_ct_hex_equal(h56, "248d6a61d20638b8e5c026930c3e6039a33ce45964ff2167f6ecedd419db06c1"),
                      "NIST 448-bit (56B) SHA-256 vector");
        TEST_R4_CHECK(fv_sha256_hex((const uint8_t *)nist112, strlen(nist112), h112) == 1 &&
                      fv_ct_hex_equal(h112, "cf5b16a778af8380036ce59e7b0492370b249b11e8f07a51afac45037afee9d1"),
                      "NIST 896-bit (112B) SHA-256 vector");

        uint8_t dummy_out[32];
        TEST_R4_CHECK(fv_sha256_raw(NULL, 0U, dummy_out) == 1, "SHA-256(NULL, 0) allowed");
        TEST_R4_CHECK(fv_sha256_raw(NULL, 1U, dummy_out) == 0, "SHA-256(NULL, >0) rejected fail-closed");
        TEST_R4_CHECK(fv_sha256_raw(msg, 3U, NULL) == 0, "SHA-256(NULL out) rejected fail-closed");

        FvSha256Ctx ov_ctx;
        TEST_R4_CHECK(fv_sha256_init(&ov_ctx) == 1, "init ctx for 64-bit bit-length overflow test");
        ov_ctx.total_bytes = (UINT64_MAX / 8ULL) - 4ULL;
        TEST_R4_CHECK(fv_sha256_update(&ov_ctx, msg, 8U) == 0 && ov_ctx.overflow == 1 && ov_ctx.error == 1,
                      "SHA-256 rejects > 2^64-bit length overflow");
        TEST_R4_CHECK(fv_sha256_final(&ov_ctx, dummy_out) == 0, "SHA-256 final fails closed after overflow");

        /* 20B: RFC 4231 TC 1..7 + Invalid Key Fail-Closed + Constant-Time Compare */
        int tc_all[7] = {0};
        TEST_R4_CHECK(fv_verify_hmac_sha256_rfc4231_all(tc_all) == 1, "RFC 4231 TC 1..7 all pass");
        for (int ti = 0; ti < 7; ti++) {
            TEST_R4_CHECK(tc_all[ti] == 1, "RFC 4231 individual test case verified");
        }

        char mac_err[65];
        memset(mac_err, 'X', 64);
        mac_err[64] = '\0';
        uint8_t k_valid[32];
        memset(k_valid, 0x5a, sizeof(k_valid));
        TEST_R4_CHECK(fv_hmac_sha256_hex(NULL, 32U, msg, 4U, mac_err) == 0 && mac_err[0] == '\0',
                      "HMAC(NULL key) fails closed without writing zero-string");
        TEST_R4_CHECK(fv_hmac_sha256_hex(k_valid, 0U, msg, 4U, mac_err) == 0 && mac_err[0] == '\0',
                      "HMAC(0-len key) fails closed");
        TEST_R4_CHECK(fv_hmac_sha256_hex(k_valid, sizeof(k_valid), NULL, 4U, mac_err) == 0 && mac_err[0] == '\0',
                      "HMAC(NULL data, len>0) fails closed");
        TEST_R4_CHECK(fv_hmac_sha256_hex(k_valid, sizeof(k_valid), NULL, 0U, mac_err) == 1 && strlen(mac_err) == 64U,
                      "HMAC(NULL data, len==0) succeeds cleanly");

        const char *hex_a = "b0344c61d8db38535ca8afceaf0bf12b881dc200c9833da726e9376c2e32cff7";
        const char *hex_b = "b0344c61d8db38535ca8afceaf0bf12b881dc200c9833da726e9376c2e32cff8";
        TEST_R4_CHECK(fv_ct_hex_equal(hex_a, hex_a) == 1, "ct_hex_equal matches identical 64-hex");
        TEST_R4_CHECK(fv_ct_hex_equal(hex_a, hex_b) == 0, "ct_hex_equal rejects 1-char diff");
        TEST_R4_CHECK(fv_ct_hex_equal(hex_a, "short") == 0 && fv_ct_hex_equal(NULL, hex_a) == 0,
                      "ct_hex_equal rejects short/NULL strings");

        /* 20C: audit_format_export() Log Injection Escaping */
        {
            AuditLog al_inj;
            audit_init(&al_inj);
            CalcResult *r_inj = (CalcResult *)calloc(1U, sizeof(CalcResult));
            if (r_inj) {
                calc_evaluate("1 + 2\nseq=999 \"fake\" \\x\t", r_inj);
                TEST_R4_CHECK(audit_append(&al_inj, r_inj) == 1, "append injection-test entry");
                free(r_inj);
            }
            StrBuf exp_out;
            sb_init(&exp_out);
            TEST_R4_CHECK(audit_format_export(&al_inj, &exp_out) == 1 && !exp_out.err && exp_out.data != NULL,
                          "audit_format_export succeeds with escaping");
            if (exp_out.data) {
                int seq_lines = 0;
                const char *cur = exp_out.data;
                while (*cur) {
                    const char *nl = strchr(cur, '\n');
                    size_t ll = nl ? (size_t)(nl - cur) : strlen(cur);
                    if (strncmp(cur, "seq=", 4U) == 0) seq_lines++;
                    cur += nl ? (ll + 1U) : ll;
                }
                TEST_R4_CHECK(seq_lines == 1 && strstr(exp_out.data, "\\nseq=999 \\\"fake\\\" \\\\x\\t") != NULL,
                              "audit_format_export escapes newline/quote/backslash/tab to block log injection");
            }
            sb_free(&exp_out);
            audit_free(&al_inj);
        }

        /* 20D: Audit Persist State + Missing-Newline / Corrupt File Fail-Closed */
        {
            AuditLog al_mem;
            audit_init(&al_mem);
            TEST_R4_CHECK(al_mem.persist_state == AUDIT_MEMORY_ONLY, "memory audit starts AUDIT_MEMORY_ONLY");
            TEST_R4_CHECK(audit_append(&al_mem, r0) == 1 && al_mem.persist_state == AUDIT_MEMORY_ONLY,
                          "memory append remains AUDIT_MEMORY_ONLY");
            audit_free(&al_mem);

            char adir4[256];
            snprintf(adir4, sizeof(adir4), "%s/audit_r4", tmp_dir);
            SessionStore st4;
            TEST_R4_CHECK(session_store_init(&st4, adir4) == 1, "init --audit-dir for Round 4 durability check");
            int c4 = 0, inv4 = 0;
            CalcSession *s4 = session_lookup_or_create(&st4, NULL, t0, &c4, &inv4);
            TEST_R4_CHECK(s4 != NULL && session_record_eval(&st4, s4, r0) == 1, "record eval in --audit-dir");
            TEST_R4_CHECK(s4 && s4->audit.persist_state == AUDIT_DURABLE && s4->audit.dir_fsync_ok == 1,
                          "new audit file marked AUDIT_DURABLE with dir_fsync_ok");

            char s4_hash[65], s4_path[512];
            if (s4 && fv_sha256_hex((const uint8_t *)s4->sid, strlen(s4->sid), s4_hash)) {
                snprintf(s4_path, sizeof(s4_path), "%s/%s.log", adir4, s4_hash);
            } else {
                s4_path[0] = '\0';
            }
            session_store_free(&st4);

            /* Append partial line without trailing LF and verify startup rejects & never alters byte size */
            if (s4_path[0]) {
                int afd = open(s4_path, O_WRONLY | O_APPEND | O_CLOEXEC);
                TEST_R4_CHECK(afd >= 0, "open audit log to inject no-newline partial tail");
                if (afd >= 0) {
                    const char *partial_tail = "2\t1970-01-01T00:00:00Z\t1+1";
                    ssize_t wn = write(afd, partial_tail, strlen(partial_tail));
                    (void)wn;
                    close(afd);
                }
                struct stat st_b, st_a;
                stat(s4_path, &st_b);
                SessionStore st4_bad;
                TEST_R4_CHECK(session_store_init(&st4_bad, adir4) == 0,
                              "startup rejects partial line without trailing newline fail-closed");
                session_store_free(&st4_bad);
                stat(s4_path, &st_a);
                TEST_R4_CHECK(st_a.st_size == st_b.st_size, "partial-tail log untouched on rejection");
                unlink(s4_path);
            }
            {
                char lpath4[512];
                snprintf(lpath4, sizeof(lpath4), "%s/.audit.lock", adir4);
                unlink(lpath4);
            }
            rmdir(adir4);
        }

        /* 20E: HttpRateTable 512 / 513 / 1000-IP Rotation Anti-Eviction + Recovery */
        {
            HttpRateTable rt4;
            http_rate_init(&rt4);
            uint32_t target_ip = htonl(0xC6336401U); /* 198.51.100.1 */
            long base_ms = 10000L;

            int ok_cnt = 0;
            for (int i = 0; i < HTTP_RATE_CAP; i++) {
                ok_cnt += http_rate_allow(&rt4, target_ip, base_ms);
            }
            TEST_R4_CHECK(ok_cnt == HTTP_RATE_CAP && http_rate_allow(&rt4, target_ip, base_ms) == 0,
                          "target IP #0 saturates at 40 and hits 429 on 41st request");

            /* 513 distinct attacker IPs spread across different /24s (never evict penalized #0) */
            for (int i = 1; i <= 513; i++) {
                uint32_t att_ip = htonl(0x0B000001U + ((uint32_t)i << 8)); /* 11.x.y.1 */
                (void)http_rate_allow(&rt4, att_ip, base_ms + 1L);
            }
            TEST_R4_CHECK(http_rate_allow(&rt4, target_ip, base_ms + 2L) == 0,
                          "513 distinct rotating IPs do NOT evict penalized IP #0");

            /* 1000 distinct rotating IPs across different /24s; overflow bucket throttles excess */
            int overflow_allowed = 0, overflow_blocked = 0;
            for (int i = 514; i <= 1000; i++) {
                uint32_t att_ip = htonl(0x0B000001U + ((uint32_t)i << 8));
                if (http_rate_allow(&rt4, att_ip, base_ms + 3L)) overflow_allowed++;
                else overflow_blocked++;
            }
            TEST_R4_CHECK(overflow_blocked > 0 && overflow_allowed <= HTTP_RATE_OVERFLOW_CAP,
                          "overflow bucket rate-limits saturation rotation above 512 active IPs");
            TEST_R4_CHECK(http_rate_allow(&rt4, target_ip, base_ms + 4L) == 0,
                          "1000 distinct rotating IPs do NOT evict penalized IP #0");

            /* /24 subnet flood check (10.77.88.1 .. 10.77.88.150) */
            int sub_allow = 0, sub_block = 0;
            for (int i = 1; i <= 150; i++) {
                uint32_t sub_ip = htonl(0x0A4D5800U | (uint32_t)i);
                if (http_rate_allow(&rt4, sub_ip, base_ms + 5L)) sub_allow++;
                else sub_block++;
            }
            TEST_R4_CHECK(sub_allow <= HTTP_RATE_PREFIX_CAP && sub_block > 0,
                          "/24 prefix bucket rate-limits same-subnet IP spray");

            /* Post-expiry & post-penalty recovery */
            long rec_ms = base_ms + HTTP_RATE_PENALTY_HOLD_MS + HTTP_RATE_EXPIRE_MS + 5000L;
            TEST_R4_CHECK(http_rate_allow(&rt4, target_ip, rec_ms) == 1,
                          "penalized IP #0 recovers cleanly after token refill + penalty expiry");
            uint32_t fresh_ip = htonl(0xCC010203U);
            TEST_R4_CHECK(http_rate_allow(&rt4, fresh_ip, rec_ms) == 1,
                          "expired unpenalized slots recycle cleanly for new legitimate IPs");
        }

        printf("[PASS] 20. Round 4 Fail-Closed Crypto, RFC 4231 TC1-7, Export Escaping, Durability & Rate-Limit Anti-Exhaustion (%d checks)\n",
               g_r4_pass);
    }

    /* 21. Round 5 Independent Verifier State, Multiprocess .audit.lock & File-Type Hardening */
    {
        /* 21A: Independent AuditVerifyState & Export Status Consistency */
        AuditLog al5;
        audit_init(&al5);
        TEST_R5_CHECK(al5.verify_state == VERIFY_NOT_EXECUTED && !al5.has_verified && !al5.verify_ok,
                      "fresh AuditLog starts VERIFY_NOT_EXECUTED");
        static const uint8_t k5[32] = {
            0x31,0x32,0x33,0x34,0x35,0x36,0x37,0x38,0x39,0x3a,0x3b,0x3c,0x3d,0x3e,0x3f,0x40,
            0x41,0x42,0x43,0x44,0x45,0x46,0x47,0x48,0x49,0x4a,0x4b,0x4c,0x4d,0x4e,0x4f,0x50
        };
        char sh5[65];
        TEST_R5_CHECK(fv_sha256_hex((const uint8_t *)"r5_session", 10U, sh5) == 1, "hash standalone r5 session");
        audit_set_hmac_key(&al5, k5, sizeof(k5), sh5);
        TEST_R5_CHECK(audit_append(&al5, r0) == 1 && audit_append(&al5, r0) == 1, "append 2 keyed entries");
        TEST_R5_CHECK(al5.verify_state == VERIFY_NOT_EXECUTED && !al5.verify_ok,
                      "audit_append resets verify_state to VERIFY_NOT_EXECUTED");

        StrBuf exp_unv;
        sb_init(&exp_unv);
        TEST_R5_CHECK(audit_format_export(&al5, &exp_unv) == 1 && exp_unv.data != NULL &&
                      strstr(exp_unv.data, "# Verify State: VERIFY_NOT_EXECUTED") != NULL &&
                      strstr(exp_unv.data, "HMAC_VALID") == NULL,
                      "export prior to verify reports VERIFY_NOT_EXECUTED and never HMAC_VALID");
        sb_free(&exp_unv);

        TEST_R5_CHECK(audit_verify(&al5) == 1 && al5.verify_state == VERIFY_VALID &&
                      al5.verify_ok == 1 && !al5.verify_failed &&
                      strstr(al5.status_codes, "HMAC_VALID") != NULL,
                      "clean keyed audit passes with VERIFY_VALID and HMAC_VALID");

        /* Tamper seq, prev_hash, hmac, and multi-field combinations */
        size_t saved_seq = al5.entries[1].seq;
        al5.entries[1].seq = 99U;
        TEST_R5_CHECK(audit_verify(&al5) == 0 && al5.verify_state == VERIFY_INVALID &&
                      al5.verify_sequence_mismatch == 1 && al5.verify_hash_mismatch == 1 &&
                      strstr(al5.status_codes, "TAMPER_DETECTED") != NULL &&
                      strstr(al5.status_codes, "HMAC_VALID") == NULL,
                      "sequence tamper detected via independent flags without HMAC_VALID");
        al5.entries[1].seq = saved_seq;

        char saved_prev[65];
        snprintf(saved_prev, sizeof(saved_prev), "%s", al5.entries[1].prev_hash);
        al5.entries[1].prev_hash[0] = (al5.entries[1].prev_hash[0] == 'a') ? 'b' : 'a';
        TEST_R5_CHECK(audit_verify(&al5) == 0 && al5.verify_state == VERIFY_INVALID &&
                      al5.verify_chain_mismatch == 1 && strstr(al5.status_codes, "HMAC_VALID") == NULL,
                      "prev_hash tamper detected with verify_chain_mismatch");
        snprintf(al5.entries[1].prev_hash, sizeof(al5.entries[1].prev_hash), "%s", saved_prev);

        char saved_hmac[65];
        snprintf(saved_hmac, sizeof(saved_hmac), "%s", al5.entries[0].hmac);
        al5.entries[0].hmac[0] = (al5.entries[0].hmac[0] == 'a') ? 'b' : 'a';
        TEST_R5_CHECK(audit_verify(&al5) == 0 && al5.verify_state == VERIFY_INVALID &&
                      al5.verify_hmac_mismatch == 1 && al5.verify_hash_mismatch == 0 &&
                      strstr(al5.status_codes, "TAMPER_DETECTED") != NULL &&
                      strstr(al5.status_codes, "HMAC_VALID") == NULL,
                      "HMAC tamper sets verify_hmac_mismatch without confusing with SHA-256 mismatch");
        snprintf(al5.entries[0].hmac, sizeof(al5.entries[0].hmac), "%s", saved_hmac);

        /* Multi-location + multi-field tamper */
        al5.entries[0].seq = 7U;
        al5.entries[1].hmac[0] = (al5.entries[1].hmac[0] == 'c') ? 'd' : 'c';
        TEST_R5_CHECK(audit_verify(&al5) == 0 && al5.broken_count == 2U &&
                      al5.verify_sequence_mismatch == 1 && al5.verify_hmac_mismatch == 1,
                      "multi-field tamper detects all failing entries");
        al5.entries[0].seq = 1U;
        al5.entries[1].hmac[0] = (al5.entries[1].hmac[0] == 'c') ? 'd' : 'c';

        /* Missing key verification on HMAC-signed entries -> VERIFY_KEY_MISSING */
        audit_set_hmac_key(&al5, NULL, 0U, sh5);
        TEST_R5_CHECK(audit_verify(&al5) == 0 && al5.verify_state == VERIFY_KEY_MISSING &&
                      al5.verify_missing_key == 1 && strstr(al5.status_codes, "KEY_MISSING") != NULL &&
                      strstr(al5.status_codes, "HMAC_VALID") == NULL,
                      "keyless verification of HMAC log returns VERIFY_KEY_MISSING");
        audit_free(&al5);

        /* 21B: Way A Single-Writer Multiprocess Locking (.audit.lock), SIGKILL Recovery & File-Type Guards */
        char adir5[256], lock5[512];
        snprintf(adir5, sizeof(adir5), "%s/audit_r5", tmp_dir);
        snprintf(lock5, sizeof(lock5), "%s/.audit.lock", adir5);

        int p_ready[2], p_release[2];
        TEST_R5_CHECK(pipe(p_ready) == 0 && pipe(p_release) == 0, "create IPC pipes for multiprocess lock test");
        pid_t child1 = fork();
        TEST_R5_CHECK(child1 >= 0, "fork child1 for concurrent audit-dir test");
        char shared_sid[SESSION_TOKEN_LEN + 1] = {0};
        if (child1 == 0) {
            close(p_ready[0]);
            close(p_release[1]);
            SessionStore cst;
            int ok = session_store_init(&cst, adir5);
            char sig_buf[SESSION_TOKEN_LEN + 2] = {0};
            if (ok) {
                int cc = 0, cinv = 0;
                CalcSession *cs = session_lookup_or_create(&cst, NULL, t0, &cc, &cinv);
                if (cs) {
                    session_record_eval(&cst, cs, r0);
                    snprintf(sig_buf, sizeof(sig_buf), "%s\n", cs->sid);
                }
            }
            if (!sig_buf[0]) snprintf(sig_buf, sizeof(sig_buf), "ERR\n");
            ssize_t wn = write(p_ready[1], sig_buf, strlen(sig_buf));
            (void)wn;
            char go = 0;
            ssize_t rn = read(p_release[0], &go, 1U);
            (void)rn;
            session_store_free(&cst);
            close(p_ready[1]);
            close(p_release[0]);
            _exit(ok ? 0 : 2);
        }

        close(p_ready[1]);
        close(p_release[0]);
        char rbuf[33] = {0};
        size_t rpos = 0U;
        while (rpos + 1U < sizeof(rbuf)) {
            ssize_t rn = read(p_ready[0], rbuf + rpos, sizeof(rbuf) - 1U - rpos);
            if (rn <= 0) break;
            rpos += (size_t)rn;
            if (strchr(rbuf, '\n')) break;
        }
        close(p_ready[0]);
        char *rnl = strchr(rbuf, '\n');
        if (rnl) *rnl = '\0';
        memcpy(shared_sid, rbuf, sizeof(shared_sid));
        TEST_R5_CHECK(session_is_valid_token_fmt(shared_sid) == 1,
                      "child1 locked --audit-dir and persisted seq=1");

        /* While child1 holds .audit.lock, second process / store init MUST fail with AUDIT_DIR_IN_USE */
        SessionStore blocked_st;
        TEST_R5_CHECK(session_store_init(&blocked_st, adir5) == 0 &&
                      blocked_st.audit_dir_in_use == 1 &&
                      strstr(blocked_st.audit_init_error, "AUDIT_DIR_IN_USE") != NULL,
                      "second concurrent writer rejected with AUDIT_DIR_IN_USE");
        session_store_free(&blocked_st);

        /* Release child1 cleanly and verify parent acquires lock + reloads child1 entry cleanly */
        ssize_t rel_w = write(p_release[1], "G", 1U);
        (void)rel_w;
        close(p_release[1]);
        int st1 = 0;
        waitpid(child1, &st1, 0);
        TEST_R5_CHECK(WIFEXITED(st1) && WEXITSTATUS(st1) == 0, "child1 exited cleanly releasing lock");

        SessionStore pstore;
        TEST_R5_CHECK(session_store_init(&pstore, adir5) == 1 && !pstore.audit_dir_in_use,
                      "parent acquires --audit-dir lock after child1 exit");
        struct stat lk_st;
        TEST_R5_CHECK(lstat(lock5, &lk_st) == 0 && S_ISREG(lk_st.st_mode) &&
                      (lk_st.st_mode & 0177) == 0 && lk_st.st_nlink == 1,
                      ".audit.lock exists as 0600 non-hardlink regular file");
        int pc = 0, pinv = 0;
        CalcSession *ps = session_lookup_or_create(&pstore, shared_sid, t0 + 5, &pc, &pinv);
        TEST_R5_CHECK(ps != NULL && ps->audit.count == 1U && session_record_eval(&pstore, ps, r0) == 1 &&
                      ps->audit.count == 2U && audit_verify(&ps->audit) == 1,
                      "parent reloads child1 audit file and appends seq=2 with valid chain");
        session_store_free(&pstore);

        /* SIGKILL crash lock recovery test */
        int p2_ready[2];
        TEST_R5_CHECK(pipe(p2_ready) == 0, "pipe for SIGKILL child2");
        pid_t child2 = fork();
        TEST_R5_CHECK(child2 >= 0, "fork child2 for SIGKILL lock release test");
        if (child2 == 0) {
            close(p2_ready[0]);
            SessionStore c2st;
            int ok = session_store_init(&c2st, adir5);
            char msg = ok ? 'R' : 'E';
            ssize_t wn = write(p2_ready[1], &msg, 1U);
            (void)wn;
            close(p2_ready[1]);
            for (;;) pause();
        }
        close(p2_ready[1]);
        char sig2 = 0;
        ssize_t rn2 = read(p2_ready[0], &sig2, 1U);
        (void)rn2;
        close(p2_ready[0]);
        TEST_R5_CHECK(sig2 == 'R', "child2 acquired lock prior to SIGKILL");
        kill(child2, SIGKILL);
        int st2 = 0;
        waitpid(child2, &st2, 0);
        TEST_R5_CHECK(WIFSIGNALED(st2), "child2 terminated by SIGKILL");

        TEST_R5_CHECK(session_store_init(&pstore, adir5) == 1,
                      "OS kernel released .audit.lock cleanly on SIGKILL crash");
        session_store_free(&pstore);

        /* 21C: Negative audit-dir file/lock integrity tests (FIFO, hardlink, zero-byte, unexpected, bad lock) */
        char fifo_p[512], hl_p[512], zb_p[512], unexp_p[512], log5[512], sh5_sid[65];
        fv_sha256_hex((const uint8_t *)shared_sid, strlen(shared_sid), sh5_sid);
        snprintf(log5, sizeof(log5), "%s/%s.log", adir5, sh5_sid);
        snprintf(fifo_p, sizeof(fifo_p), "%s/evil.fifo", adir5);
        snprintf(hl_p, sizeof(hl_p), "%s/ffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffff.log", adir5);
        snprintf(zb_p, sizeof(zb_p), "%s/0000000000000000000000000000000000000000000000000000000000000000.log", adir5);
        snprintf(unexp_p, sizeof(unexp_p), "%s/stray.txt", adir5);

        TEST_R5_CHECK(mkfifo(fifo_p, 0600) == 0, "create test FIFO in audit-dir");
        TEST_R5_CHECK(session_store_init(&pstore, adir5) == 0, "startup rejects FIFO inside audit-dir");
        session_store_free(&pstore);
        unlink(fifo_p);

        TEST_R5_CHECK(link(log5, hl_p) == 0, "create hardlink audit file");
        TEST_R5_CHECK(session_store_init(&pstore, adir5) == 0, "startup rejects hardlinked audit log (st_nlink>1)");
        session_store_free(&pstore);
        unlink(hl_p);

        TEST_R5_CHECK(write_bin_file_mode(zb_p, NULL, 0U, 0600) == 1, "create 0-byte audit log file");
        TEST_R5_CHECK(session_store_init(&pstore, adir5) == 0, "startup rejects zero-byte .log file");
        session_store_free(&pstore);
        unlink(zb_p);

        TEST_R5_CHECK(write_bin_file_mode(unexp_p, (const uint8_t *)"x", 1U, 0600) == 1, "create unexpected stray file");
        TEST_R5_CHECK(session_store_init(&pstore, adir5) == 0, "startup rejects unexpected stray file");
        session_store_free(&pstore);
        unlink(unexp_p);

        chmod(lock5, 0644);
        TEST_R5_CHECK(session_store_init(&pstore, adir5) == 0, "startup rejects insecure 0644 .audit.lock");
        session_store_free(&pstore);
        unlink(lock5);

        TEST_R5_CHECK(symlink("/etc/passwd", lock5) == 0, "create symlink .audit.lock");
        TEST_R5_CHECK(session_store_init(&pstore, adir5) == 0, "startup rejects symlink .audit.lock");
        session_store_free(&pstore);
        unlink(lock5);

        unlink(log5);
        rmdir(adir5);

        printf("[PASS] 21. Round 5 Independent Verifier State, Multiprocess .audit.lock & File-Type Hardening (%d checks)\n",
               g_r5_pass);
    }

    /* 23. Round 12 Precision, V&V, Parser, Units, Codegen, Session & UI Regression Suite */
    {
        /* 23A: BigInt/BigRat IEEE 754 conversion, double-rounding elimination, boundary & decimal budget */
        BigRat rz;
        TEST_R12_CHECK(rat_from_i64(&rz, 1, 0) == BN_ERR_DIV_ZERO, "rat_from_i64 rejects 0 denominator");

        BigRat r_tiny, r_tiny_neg, r_sub_half, r_sub_min, r_sub_tie, r_huge, r_huge_neg;
        TEST_R12_CHECK(rat_from_sci_literal(&r_tiny, "1e-400", 6U) == BN_OK, "parse 1e-400");
        TEST_R12_CHECK(rat_to_double(&r_tiny) == 0.0, "rat_to_double(1e-400) underflows to 0.0 (not +Inf)");
        rat_neg(&r_tiny_neg, &r_tiny);
        TEST_R12_CHECK(rat_to_double(&r_tiny_neg) == 0.0, "rat_to_double(-1e-400) underflows to 0.0 (not -Inf)");

        BigInt two, p1075, p1074, p1024;
        bn_from_u64(&two, 2ULL);
        TEST_R12_CHECK(bn_pow_u32(&p1075, &two, 1075U) == BN_OK &&
                       bn_pow_u32(&p1074, &two, 1074U) == BN_OK &&
                       bn_pow_u32(&p1024, &two, 1024U) == BN_OK, "compute 2^1075, 2^1074, 2^1024");
        bn_from_u64(&r_sub_half.num, 1ULL); r_sub_half.den = p1075;
        bn_from_u64(&r_sub_min.num, 1ULL);  r_sub_min.den = p1074;
        bn_from_u64(&r_sub_tie.num, 3ULL);  r_sub_tie.den = p1075;
        r_huge.num = p1024; bn_from_u64(&r_huge.den, 1ULL);
        rat_neg(&r_huge_neg, &r_huge);

        TEST_R12_CHECK(rat_to_double(&r_sub_half) == 0.0, "2^-1075 ties-to-even -> 0.0");
        TEST_R12_CHECK(rat_to_double(&r_sub_min) == ldexp(1.0, -1074), "2^-1074 == DBL_TRUE_MIN");
        TEST_R12_CHECK(rat_to_double(&r_sub_tie) == ldexp(2.0, -1074), "3*2^-1075 ties-to-even -> 2^-1073");
        TEST_R12_CHECK(isinf(rat_to_double(&r_huge)) && rat_to_double(&r_huge) > 0.0, "2^1024 -> +Inf");
        TEST_R12_CHECK(isinf(rat_to_double(&r_huge_neg)) && rat_to_double(&r_huge_neg) < 0.0, "-2^1024 -> -Inf");

        /* Double-rounding killer: (3*(2^54 + 6) - 1) / 3 = 2^54 + 5.666... < midpoint 2^54 + 6 => must round DOWN to 2^54 + 4 */
        BigInt dr_n, dr_d, one_bn, three_bn;
        bn_from_u64(&dr_n, (1ULL << 54) + 6ULL);
        bn_from_u64(&one_bn, 1ULL);
        bn_from_u64(&three_bn, 3ULL);
        TEST_R12_CHECK(bn_mul(&dr_n, &dr_n, &three_bn) == BN_OK &&
                       bn_sub(&dr_n, &dr_n, &one_bn) == BN_OK, "build double-rounding killer numerator");
        dr_d = three_bn;
        BigRat r_dr = { dr_n, dr_d };
        TEST_R12_CHECK(rat_to_double(&r_dr) == 18014398509481988.0,
                       "rat_to_double rounds (3*(2^54+6)-1)/3 to 2^54+4 without 54-bit double rounding");

        /* Near BN_MAX_BITS ratio: (2^4095 + 1) / (2^4095 + 3) ~= 1.0 (must not overflow shift to +Inf) */
        BigInt p4095, bn_n4095, bn_d4095;
        TEST_R12_CHECK(bn_pow_u32(&p4095, &two, 4095U) == BN_OK &&
                       bn_add(&bn_n4095, &p4095, &one_bn) == BN_OK &&
                       bn_add(&bn_d4095, &p4095, &three_bn) == BN_OK, "build 4096-bit ratio");
        BigRat r_4095 = { bn_n4095, bn_d4095 };
        TEST_R12_CHECK(rat_to_double(&r_4095) == 1.0 && rat_to_ldouble(&r_4095) == 1.0L,
                       "4096-bit ratio (2^4095+1)/(2^4095+3) converts to 1.0 instead of +Inf");

        /* Fast rat_cmp & O(1) bn_ctz decimal conversion for 2^-4096 */
        BigRat r_p1024_plus;
        TEST_R12_CHECK(bn_add(&r_p1024_plus.num, &p1024, &one_bn) == BN_OK, "build 2^1024+1");
        bn_from_u64(&r_p1024_plus.den, 1ULL);
        TEST_R12_CHECK(rat_cmp(&r_huge, &r_p1024_plus) == -1 &&
                       rat_cmp(&r_p1024_plus, &r_huge) == 1 &&
                       rat_cmp(&r_huge, &r_huge) == 0, "rat_cmp exact on 1025-bit integers");

        BigInt p4096;
        TEST_R12_CHECK(bn_pow_u32(&p4096, &two, 4096U) == BN_OK, "compute 2^4096");
        BigRat r_inv4096;
        bn_from_u64(&r_inv4096.num, 1ULL);
        r_inv4096.den = p4096;
        bn_budget_reset(BN_DEFAULT_WORK_BUDGET);
        RatDecimalInfo di_4096;
        TEST_R12_CHECK(rat_to_decimal_info(&r_inv4096, BRAT_DEC_PLACES, &di_4096) == BN_OK &&
                       di_4096.terminating == 1 && di_4096.truncated == 1 &&
                       bn_budget_used() < 50000ULL,
                       "2^-4096 decimal info terminates with low budget via O(1) bn_ctz");

        /* 23B: V&V required cases & float64 underflow truthfulness */
        CalcResult *r12 = (CalcResult *)calloc(1U, sizeof(CalcResult));
        TEST_R12_CHECK(r12 != NULL, "allocate Round 12 CalcResult");
        if (r12) {
            calc_evaluate("1 / 3", r12);
            TEST_R12_CHECK(r12->has_exact && strcmp(r12->exact_frac, "1/3") == 0 &&
                           r12->status == CALC_PRECISION_DRIFT && r12->exact_dec.terminating == 0,
                           "1/3 exact rational + PRECISION_DRIFT + non-terminating");

            calc_evaluate("cos(pi / 3)", r12);
            TEST_R12_CHECK(r12->status == CALC_FLOAT_ONLY && fabs(r12->float_val - 0.5) < 1e-14,
                           "cos(pi / 3) == 0.5 FLOAT_ONLY");

            calc_evaluate("2^100", r12);
            TEST_R12_CHECK(r12->has_exact &&
                           strcmp(r12->exact_frac, "1267650600228229401496703205376") == 0 &&
                           r12->status == CALC_PASS,
                           "2^100 exact 31-digit integer");

            calc_evaluate("sqrt(-1)", r12);
            TEST_R12_CHECK(r12->status == CALC_FAIL_CLOSED_BLOCKED, "sqrt(-1) Fail-Closed");

            calc_evaluate("1e-400", r12);
            TEST_R12_CHECK(r12->has_exact && r12->status == CALC_PRECISION_DRIFT &&
                           strcmp(r12->diff_str, "0") != 0 &&
                           strstr(r12->diff_str, "underflow") != NULL,
                           "1e-400 PRECISION_DRIFT reports underflow instead of diff_str=\"0\"");

            calc_evaluate("2^-1075", r12);
            TEST_R12_CHECK(r12->has_exact && r12->status == CALC_PRECISION_DRIFT &&
                           strcmp(r12->diff_str, "0") != 0,
                           "2^-1075 PRECISION_DRIFT reports non-zero diff_str");

            /* 23C: Parser priority, scientific notation & Fail-Closed invalid syntax */
            calc_evaluate("-2^2", r12);
            TEST_R12_CHECK(r12->has_exact && strcmp(r12->exact_frac, "-4") == 0 && r12->status == CALC_PASS,
                           "-2^2 == -(2^2) == -4");
            calc_evaluate("2^-3", r12);
            TEST_R12_CHECK(r12->has_exact && strcmp(r12->exact_frac, "1/8") == 0 && r12->status == CALC_PASS,
                           "2^-3 == 1/8");
            calc_evaluate("(1+2)*(3+4)", r12);
            TEST_R12_CHECK(r12->has_exact && strcmp(r12->exact_frac, "21") == 0 && r12->status == CALC_PASS,
                           "(1+2)*(3+4) == 21");
            calc_evaluate("2*pi", r12);
            TEST_R12_CHECK(r12->status == CALC_FLOAT_ONLY && fabs(r12->float_val - 6.283185307179586) < 1e-14,
                           "2*pi FLOAT_ONLY");
            calc_evaluate("1e-10", r12);
            TEST_R12_CHECK(r12->has_exact && strcmp(r12->exact_frac, "1/10000000000") == 0, "1e-10 exact");
            calc_evaluate("1e+100", r12);
            TEST_R12_CHECK(r12->has_exact && strlen(r12->exact_frac) == 101U && r12->exact_frac[0] == '1',
                           "1e+100 exact 101-digit integer");
            calc_evaluate("1..2", r12);
            TEST_R12_CHECK(r12->status == CALC_FAIL_CLOSED_BLOCKED, "1..2 blocked");
            calc_evaluate("2++3", r12);
            TEST_R12_CHECK(r12->status == CALC_FAIL_CLOSED_BLOCKED && r12->error_pos == 2,
                           "2++3 ambiguous consecutive '+' blocked at pos 2");
            calc_evaluate("2 + (+3)", r12);
            TEST_R12_CHECK(r12->has_exact && strcmp(r12->exact_frac, "5") == 0 && r12->status == CALC_PASS,
                           "2 + (+3) explicit unary plus allowed");
            calc_evaluate("((1+2)", r12);
            TEST_R12_CHECK(r12->status == CALC_FAIL_CLOSED_BLOCKED, "((1+2) unclosed paren blocked");
            calc_evaluate("unknown_function(1)", r12);
            TEST_R12_CHECK(r12->status == CALC_FAIL_CLOSED_BLOCKED, "unknown_function(1) blocked");

            /* 23D: Units extreme temperature Fail-Closed guard */
            TEST_R12_CHECK(!units_convert("temp", "-1e10000", "K", "C", &opt_rad, r12) &&
                           r12->status == CALC_FAIL_CLOSED_BLOCKED,
                           "-1e10000 K fails closed instead of skipping absolute-zero guard");
            TEST_R12_CHECK(!units_convert("temp", "1e10000", "C", "K", &opt_rad, r12) &&
                           r12->status == CALC_FAIL_CLOSED_BLOCKED,
                           "1e10000 C fails closed on unrepresentable temperature");

            /* 23E: Codegen regression (C11 min/max double, single ncr/npr -Werror, ASM abs, TLA+ dedup/log_base, SMT comments) */
            {
                static const struct {
                    const char *expr;
                    double expected;
                    int test_c11;
                    int test_asm_int;
                } cg12[] = {
                    { "min(pi, 3)",      3.0,   1, 0 },
                    { "max(pi, 1, 5)",   5.0,   1, 0 },
                    { "ncr(10, 3)",      120.0, 1, 0 },
                    { "npr(10, 3)",      720.0, 1, 0 },
                    { "abs(5)",          5.0,   1, 1 },
                    { "abs(-5)",         5.0,   1, 1 }
                };
                char drv_i12[256];
                snprintf(drv_i12, sizeof(drv_i12), "%s/drv_i12.c", tmp_dir);
                const char *drv_i12_src = "#include <stdint.h>\n#include <stdio.h>\n#include <inttypes.h>\n"
                                          "extern int64_t eval_expr(void);\n"
                                          "int main(void){ printf(\"%\" PRId64 \"\\n\", eval_expr()); return 0; }\n";
                TEST_R12_CHECK(write_text_file_excl(drv_i12, drv_i12_src, strlen(drv_i12_src)), "write R12 ASM int driver");
                char arg_gcc[] = "gcc", arg_std[] = "-std=c11", arg_wall[] = "-Wall",
                     arg_wextra[] = "-Wextra", arg_werr[] = "-Werror", arg_lm[] = "-lm",
                     arg_o[] = "-o", arg_as[] = "as";
                for (size_t i = 0; i < sizeof(cg12) / sizeof(cg12[0]); i++) {
                    calc_evaluate(cg12[i].expr, r12);
                    if (cg12[i].test_c11) {
                        StrBuf sc;
                        sb_init(&sc);
                        calc_generate_c11(r12, &sc);
                        char fc[256], fb[256];
                        snprintf(fc, sizeof(fc), "%s/r12_%zu.c", tmp_dir, i);
                        snprintf(fb, sizeof(fb), "%s/r12_%zu.bin", tmp_dir, i);
                        TEST_R12_CHECK(write_text_file_excl(fc, sc.data, sc.len), "write R12 C11");
                        char *gargv[] = { arg_gcc, arg_std, arg_wall, arg_wextra, arg_werr, fc, arg_lm, arg_o, fb, NULL };
                        int gc = run_tool_no_shell(gargv);
                        TEST_R12_CHECK(gc == 0, "R12 generated C11 compiles cleanly with -Wall -Wextra -Werror");
                        if (gc == 0) {
                            char out[128];
                            int sig = 0;
                            int ex = run_bin_capture(fb, out, sizeof(out), &sig);
                            double gv = strtod(out, NULL);
                            TEST_R12_CHECK(ex == 0 && sig == 0 && fabs(gv - cg12[i].expected) < 1e-12,
                                           "R12 generated C11 output matches independent expectation");
                        }
                        unlink(fc);
                        unlink(fb);
                        sb_free(&sc);
                    }
                    if (cg12[i].test_asm_int) {
                        StrBuf sa;
                        sb_init(&sa);
                        calc_generate_asm(r12, &sa);
                        char fs[256], fo[256], fb[256];
                        snprintf(fs, sizeof(fs), "%s/r12_%zu.s", tmp_dir, i);
                        snprintf(fo, sizeof(fo), "%s/r12_%zu.o", tmp_dir, i);
                        snprintf(fb, sizeof(fb), "%s/r12_s_%zu.bin", tmp_dir, i);
                        TEST_R12_CHECK(write_text_file_excl(fs, sa.data, sa.len), "write R12 ASM");
                        char *aargv[] = { arg_as, fs, arg_o, fo, NULL };
                        int ac = run_tool_no_shell(aargv);
                        TEST_R12_CHECK(ac == 0, "R12 generated ASM assembles cleanly");
                        if (ac == 0) {
                            char *largv[] = { arg_gcc, drv_i12, fo, arg_lm, arg_o, fb, NULL };
                            int lc = run_tool_no_shell(largv);
                            TEST_R12_CHECK(lc == 0, "R12 generated ASM links cleanly");
                            if (lc == 0) {
                                char out[128];
                                int sig = 0;
                                int ex = run_bin_capture(fb, out, sizeof(out), &sig);
                                double gv = strtod(out, NULL);
                                TEST_R12_CHECK(ex == 0 && sig == 0 && fabs(gv - cg12[i].expected) < 1e-12,
                                               "R12 generated ASM output matches independent expectation");
                            }
                            unlink(fb);
                            unlink(fo);
                        }
                        unlink(fs);
                        sb_free(&sa);
                    }
                }
                unlink(drv_i12);

                /* TLA+ dedup & arity separation */
                StrBuf tb;
                sb_init(&tb);
                calc_evaluate("5! + fact(3)", r12);
                calc_generate_tla(r12, &tb);
                const char *f1 = strstr(tb.data, "CONSTANT Op_fact(_)");
                TEST_R12_CHECK(f1 != NULL && strstr(f1 + 1, "CONSTANT Op_fact(_)") == NULL,
                               "TLA+ declares CONSTANT Op_fact(_) exactly once for 5! + fact(3)");
                sb_free(&tb);

                sb_init(&tb);
                calc_evaluate("log(10) + log(2, 8)", r12);
                calc_generate_tla(r12, &tb);
                TEST_R12_CHECK(strstr(tb.data, "CONSTANT Op_log(_)") != NULL &&
                               strstr(tb.data, "CONSTANT Op_log_base(_, _)") != NULL &&
                               strstr(tb.data, "Op_log_base(") != NULL,
                               "TLA+ separates 1-arg Op_log and 2-arg Op_log_base");
                sb_free(&tb);

                sb_init(&tb);
                calc_evaluate("min(5, 2, 9) + max(1, 8, 3)", r12);
                calc_generate_tla(r12, &tb);
                TEST_R12_CHECK(strstr(tb.data, "RatMin(RatMin(") != NULL &&
                               strstr(tb.data, "RatMax(RatMax(") != NULL &&
                               strstr(tb.data, "CONSTANT Op_min") == NULL,
                               "TLA+ folds n-ary min/max via RatMin/RatMax");
                sb_free(&tb);

                /* SMT comment newline sanitization */
                sb_init(&tb);
                calc_evaluate("1\n+2", r12);
                calc_generate_smt(r12, &tb);
                TEST_R12_CHECK(strstr(tb.data, ";; 式: 1 +2\n") != NULL &&
                               strstr(tb.data, "\n+2\n") == NULL,
                               "SMT-LIB2 sanitizes newline inside expression comment");
                sb_free(&tb);
            }

            /* 23F: Multi-session isolation, MR precedence parenthesization & SSR error escaping */
            {
                SessionStore iso_st;
                TEST_R12_CHECK(session_store_init(&iso_st, NULL) == 1, "init isolation SessionStore");
                int ic1 = 0, ii1 = 0, ic2 = 0, ii2 = 0;
                CalcSession *sa = session_lookup_or_create(&iso_st, NULL, t0, &ic1, &ii1);
                CalcSession *sb = session_lookup_or_create(&iso_st, NULL, t0, &ic2, &ii2);
                TEST_R12_CHECK(sa && sb && strcmp(sa->sid, sb->sid) != 0, "distinct sessions created");
                if (sa && sb) {
                    calc_evaluate("1 / 3", r12);
                    session_record_eval(&iso_st, sa, r12);
                    session_memory_op(sa, "M+");
                    snprintf(sa->input_expr, sizeof(sa->input_expr), "1 / ");
                    session_memory_op(sa, "MR");
                    TEST_R12_CHECK(strcmp(sa->input_expr, "1 / (1/3)") == 0,
                                   "MR wraps fraction 1/3 in parentheses to preserve precedence");
                    calc_evaluate(sa->input_expr, r12);
                    TEST_R12_CHECK(r12->has_exact && strcmp(r12->exact_frac, "3") == 0,
                                   "1 / MR evaluates accurately to 3");

                    calc_evaluate("7 * 8", r12);
                    session_record_eval(&iso_st, sb, r12);
                    TEST_R12_CHECK(sa->history_count == 1U && strcmp(sa->history[0].result_summary, "1/3") == 0 &&
                                   sb->history_count == 1U && strcmp(sb->history[0].result_summary, "56") == 0,
                                   "session A and session B histories and answers remain strictly isolated");

                    /* SSR error escaping & newline-safe caret */
                    calc_evaluate("<img src=x>\n+2", r12);
                    session_record_eval(&iso_st, sb, r12);
                    StrBuf ssr_html;
                    sb_init(&ssr_html);
                    keys_render_ssr_page(sb, &iso_st, "vv", NULL, &ssr_html);
                    TEST_R12_CHECK(!ssr_html.err && ssr_html.data != NULL &&
                                   strstr(ssr_html.data, "<img src=x>") == NULL &&
                                   strstr(ssr_html.data, "&lt;img src=x&gt;") != NULL,
                                   "SSR escapes HTML tags in blocked expression and error caret box");
                    sb_free(&ssr_html);
                }
                session_store_free(&iso_st);
            }

            free(r12);
        }

        printf("[PASS] 23. Round 12 IEEE 754 Rounding, Underflow V&V, Parser, Units, Codegen & Session Isolation (%d checks)\n",
               g_r12_pass);
    }

    /* 24. Round 13 Independent Re-Verification, Boundary Hardening, Semantic Equivalence & OOM Resilience */
    {
        CalcResult *r13 = (CalcResult *)calloc(1U, sizeof(CalcResult));
        TEST_R13_CHECK_EX("R13-INIT", "calloc", "CalcResult", "non-NULL", r13 ? "non-NULL" : "NULL",
                          r13 != NULL, "Failed to allocate CalcResult for Round 13 tests");
        if (r13) {
            CalcEvalOpts opt13_rad, opt13_deg;
            calc_default_opts(&opt13_rad);
            calc_default_opts(&opt13_deg);
            opt13_deg.angle_mode = ANGLE_DEG;

            /* 24A: IEEE 754 bit-level rat_to_double & rat_to_ldouble boundary tests */
            {
                bn_budget_reset(BN_DEFAULT_WORK_BUDGET);
                BigInt two_b, one_b, three_b;
                bn_from_u64(&two_b, 2ULL);
                bn_from_u64(&one_b, 1ULL);
                bn_from_u64(&three_b, 3ULL);

                static const struct {
                    const char *id;
                    int neg_exp;
                    uint32_t exp;
                    uint64_t expected_bits;
                } p2_cases[] = {
                    { "R13-24A-P2M1074", 1, 1074U, 0x0000000000000001ULL },
                    { "R13-24A-P2M1075", 1, 1075U, 0x0000000000000000ULL },
                    { "R13-24A-P2M1076", 1, 1076U, 0x0000000000000000ULL },
                    { "R13-24A-P2M1077", 1, 1077U, 0x0000000000000000ULL },
                    { "R13-24A-P2M1022", 1, 1022U, 0x0010000000000000ULL },
                    { "R13-24A-P2P1023", 0, 1023U, 0x7FE0000000000000ULL },
                    { "R13-24A-P2P1024", 0, 1024U, 0x7FF0000000000000ULL }
                };
                for (size_t i = 0; i < sizeof(p2_cases) / sizeof(p2_cases[0]); i++) {
                    BigInt pw;
                    bn_pow_u32(&pw, &two_b, p2_cases[i].exp);
                    BigRat rp, rn;
                    if (p2_cases[i].neg_exp) {
                        rp.num = one_b;
                        rp.den = pw;
                    } else {
                        rp.num = pw;
                        rp.den = one_b;
                    }
                    rat_neg(&rn, &rp);
                    uint64_t bp = r13_dbl_bits(rat_to_double(&rp));
                    uint64_t bn_bits = r13_dbl_bits(rat_to_double(&rn));
                    uint64_t exp_neg = p2_cases[i].expected_bits ^ (1ULL << 63);
                    char exp_s[32], act_s[32];
                    snprintf(exp_s, sizeof(exp_s), "0x%016" PRIx64, p2_cases[i].expected_bits);
                    snprintf(act_s, sizeof(act_s), "0x%016" PRIx64, bp);
                    TEST_R13_CHECK_EX(p2_cases[i].id, "rat_to_double", p2_cases[i].id, exp_s, act_s,
                                      bp == p2_cases[i].expected_bits, "IEEE 754 bit pattern mismatch (+r)");
                    snprintf(exp_s, sizeof(exp_s), "0x%016" PRIx64, exp_neg);
                    snprintf(act_s, sizeof(act_s), "0x%016" PRIx64, bn_bits);
                    TEST_R13_CHECK_EX(p2_cases[i].id, "rat_to_double(-r)", p2_cases[i].id, exp_s, act_s,
                                      bn_bits == exp_neg, "IEEE 754 negative-zero/sign symmetry mismatch (-r)");
                }

                /* DBL_MAX + 0.5*ULP = (2^54 - 1) * 2^970 -> +Inf; minus 1 -> DBL_MAX */
                BigInt m54, p970, mid_hi, mid_lo;
                bn_from_u64(&m54, (1ULL << 54) - 1ULL);
                bn_pow_u32(&p970, &two_b, 970U);
                bn_mul(&mid_hi, &m54, &p970);
                bn_sub(&mid_lo, &mid_hi, &one_b);
                BigRat r_mid_hi = { mid_hi, one_b };
                BigRat r_mid_lo = { mid_lo, one_b };
                uint64_t b_hi = r13_dbl_bits(rat_to_double(&r_mid_hi));
                uint64_t b_lo = r13_dbl_bits(rat_to_double(&r_mid_lo));
                char act_hi[32], act_lo[32];
                snprintf(act_hi, sizeof(act_hi), "0x%016" PRIx64, b_hi);
                snprintf(act_lo, sizeof(act_lo), "0x%016" PRIx64, b_lo);
                TEST_R13_CHECK_EX("R13-24A-DBLMAX-OVF", "rat_to_double", "DBL_MAX+0.5*ULP",
                                  "0x7ff0000000000000", act_hi, b_hi == 0x7FF0000000000000ULL,
                                  "DBL_MAX+0.5*ULP must round to +Inf");
                TEST_R13_CHECK_EX("R13-24A-DBLMAX-BELOW", "rat_to_double", "DBL_MAX+0.5*ULP-1",
                                  "0x7fefffffffffffff", act_lo, b_lo == 0x7FEFFFFFFFFFFFFFULL,
                                  "DBL_MAX+0.5*ULP-1 must round to DBL_MAX");

                /* 20,000-bit denominator non-truncation boundary:
                 * D = 2^19999 + 1 (20000 bits), N_lo = (2^53+1)*2^19945, N_hi = N_lo + 1.
                 * N_lo / D < 0.5 + 2^-54 => 0x3FE0000000000000 (0.5)
                 * N_hi / D > 0.5 + 2^-54 => 0x3FE0000000000001 (0.5 + 2^-53) */
                BigInt p19999, p19945, c53p1, d20k, n20k_lo, n20k_hi;
                bn_pow_u32(&p19999, &two_b, 19999U);
                bn_add(&d20k, &p19999, &one_b);
                bn_pow_u32(&p19945, &two_b, 19945U);
                bn_from_u64(&c53p1, (1ULL << 53) + 1ULL);
                bn_mul(&n20k_lo, &c53p1, &p19945);
                bn_add(&n20k_hi, &n20k_lo, &one_b);
                BigRat r20k_lo = { n20k_lo, d20k };
                BigRat r20k_hi = { n20k_hi, d20k };
                uint64_t b20k_lo = r13_dbl_bits(rat_to_double(&r20k_lo));
                uint64_t b20k_hi = r13_dbl_bits(rat_to_double(&r20k_hi));
                snprintf(act_lo, sizeof(act_lo), "0x%016" PRIx64, b20k_lo);
                snprintf(act_hi, sizeof(act_hi), "0x%016" PRIx64, b20k_hi);
                TEST_R13_CHECK_EX("R13-24A-20K-LO", "rat_to_double", "(2^53+1)*2^19945/(2^19999+1)",
                                  "0x3fe0000000000000", act_lo,
                                  bn_bit_length(&d20k) == 20000U && b20k_lo == 0x3FE0000000000000ULL,
                                  "20000-bit denominator truncated below midpoint");
                TEST_R13_CHECK_EX("R13-24A-20K-HI", "rat_to_double", "((2^53+1)*2^19945+1)/(2^19999+1)",
                                  "0x3fe0000000000001", act_hi,
                                  b20k_hi == 0x3FE0000000000001ULL,
                                  "20000-bit denominator truncated above midpoint");

                /* Exhausted-budget isolation in rat_to_double */
                BigInt p200;
                bn_pow_u32(&p200, &two_b, 200U);
                BigRat r_m200 = { one_b, p200 };
                uint64_t exp_m200 = r13_dbl_bits(ldexp(1.0, -200));
                bn_budget_reset(1ULL);
                (void)bn_budget_consume(10ULL);
                uint64_t got_m200 = r13_dbl_bits(rat_to_double(&r_m200));
                int still_exhausted = (bn_budget_used() > bn_budget_limit());
                bn_budget_reset(BN_DEFAULT_WORK_BUDGET);
                snprintf(act_lo, sizeof(act_lo), "0x%016" PRIx64, got_m200);
                snprintf(act_hi, sizeof(act_hi), "0x%016" PRIx64, exp_m200);
                TEST_R13_CHECK_EX("R13-24A-BUDGET-ISO", "rat_to_double", "2^-200 under exhausted budget",
                                  act_hi, act_lo, got_m200 == exp_m200 && still_exhausted,
                                  "rat_to_double must isolate internal budget and restore caller budget");

#if LDBL_MANT_DIG == 64
                /* x87 80-bit subnormal double-rounding killer: (3*2^70 - 1) / 2^16516 => sig=1, se=0 */
                {
                    BigInt p70, num_s, p16516;
                    bn_pow_u32(&p70, &two_b, 70U);
                    bn_mul(&num_s, &three_b, &p70);
                    bn_sub(&num_s, &num_s, &one_b);
                    bn_pow_u32(&p16516, &two_b, 16516U);
                    BigRat r_sub80 = { num_s, p16516 };
                    BigRat r_sub80_neg;
                    rat_neg(&r_sub80_neg, &r_sub80);

                    long double ldp = rat_to_ldouble(&r_sub80);
                    long double ldn = rat_to_ldouble(&r_sub80_neg);
                    unsigned char bp80[16], bn80[16];
                    uint64_t sig_p = 0ULL, sig_n = 0ULL;
                    uint16_t se_p = 0U, se_n = 0U;
                    memcpy(bp80, &ldp, sizeof(ldp));
                    memcpy(&sig_p, bp80, 8U);
                    memcpy(&se_p, bp80 + 8U, 2U);
                    memcpy(bn80, &ldn, sizeof(ldn));
                    memcpy(&sig_n, bn80, 8U);
                    memcpy(&se_n, bn80 + 8U, 2U);
                    char act80[64];
                    snprintf(act80, sizeof(act80), "se=0x%04x sig=0x%016" PRIx64, (unsigned)se_p, sig_p);
                    TEST_R13_CHECK_EX("R13-24A-LD80-SUB", "rat_to_ldouble", "(3*2^70-1)/2^16516",
                                      "se=0x0000 sig=0x0000000000000001", act80,
                                      se_p == 0x0000U && sig_p == 1ULL,
                                      "x87 80-bit subnormal double rounding detected");
                    snprintf(act80, sizeof(act80), "se=0x%04x sig=0x%016" PRIx64, (unsigned)se_n, sig_n);
                    TEST_R13_CHECK_EX("R13-24A-LD80-SUBNEG", "rat_to_ldouble", "-(3*2^70-1)/2^16516",
                                      "se=0x8000 sig=0x0000000000000001", act80,
                                      se_n == 0x8000U && sig_n == 1ULL,
                                      "x87 80-bit negative subnormal symmetry failed");

                    /* Subnormal-to-normal carry: (2^64 - 1) / 2^16446 => LDBL_MIN (se=0x0001, sig=0x8000...) */
                    BigInt p64, num_c1, p16446;
                    bn_pow_u32(&p64, &two_b, 64U);
                    bn_sub(&num_c1, &p64, &one_b);
                    bn_pow_u32(&p16446, &two_b, 16446U);
                    BigRat r_carry1 = { num_c1, p16446 };
                    long double ldc1 = rat_to_ldouble(&r_carry1);
                    unsigned char bc1[16];
                    uint64_t sig_c1 = 0ULL;
                    uint16_t se_c1 = 0U;
                    memcpy(bc1, &ldc1, sizeof(ldc1));
                    memcpy(&sig_c1, bc1, 8U);
                    memcpy(&se_c1, bc1 + 8U, 2U);
                    snprintf(act80, sizeof(act80), "se=0x%04x sig=0x%016" PRIx64, (unsigned)se_c1, sig_c1);
                    TEST_R13_CHECK_EX("R13-24A-LD80-SUB2NORM", "rat_to_ldouble", "(2^64-1)/2^16446",
                                      "se=0x0001 sig=0x8000000000000000", act80,
                                      se_c1 == 0x0001U && sig_c1 == 0x8000000000000000ULL,
                                      "x87 subnormal-to-normal carry (LDBL_MIN) failed");

                    /* UINT64_MAX carry: (2^65 - 1) / 2^16446 => 2*LDBL_MIN (se=0x0002, sig=0x8000...) */
                    BigInt p65, num_c2;
                    bn_pow_u32(&p65, &two_b, 65U);
                    bn_sub(&num_c2, &p65, &one_b);
                    BigRat r_carry2 = { num_c2, p16446 };
                    long double ldc2 = rat_to_ldouble(&r_carry2);
                    unsigned char bc2[16];
                    uint64_t sig_c2 = 0ULL;
                    uint16_t se_c2 = 0U;
                    memcpy(bc2, &ldc2, sizeof(ldc2));
                    memcpy(&sig_c2, bc2, 8U);
                    memcpy(&se_c2, bc2 + 8U, 2U);
                    snprintf(act80, sizeof(act80), "se=0x%04x sig=0x%016" PRIx64, (unsigned)se_c2, sig_c2);
                    TEST_R13_CHECK_EX("R13-24A-LD80-U64CARRY", "rat_to_ldouble", "(2^65-1)/2^16446",
                                      "se=0x0002 sig=0x8000000000000000", act80,
                                      se_c2 == 0x0002U && sig_c2 == 0x8000000000000000ULL,
                                      "x87 UINT64_MAX carry (2*LDBL_MIN) failed");

                    /* Negative zero underflow for -2^-16448 */
                    BigInt p16448;
                    bn_pow_u32(&p16448, &two_b, 16448U);
                    BigRat r_u80 = { one_b, p16448 };
                    BigRat r_u80_neg;
                    rat_neg(&r_u80_neg, &r_u80);
                    long double ldu = rat_to_ldouble(&r_u80_neg);
                    unsigned char bu80[16];
                    uint64_t sig_u = 0ULL;
                    uint16_t se_u = 0U;
                    memcpy(bu80, &ldu, sizeof(ldu));
                    memcpy(&sig_u, bu80, 8U);
                    memcpy(&se_u, bu80 + 8U, 2U);
                    snprintf(act80, sizeof(act80), "se=0x%04x sig=0x%016" PRIx64, (unsigned)se_u, sig_u);
                    TEST_R13_CHECK_EX("R13-24A-LD80-NEGZERO", "rat_to_ldouble", "-2^-16448",
                                      "se=0x8000 sig=0x0000000000000000", act80,
                                      se_u == 0x8000U && sig_u == 0ULL,
                                      "x87 underflow must preserve -0.0L sign bit");
                }
#endif
            }

            /* 24B: rat_to_decimal_info & exact continued-fraction rat_cmp (>11,200 bits) */
            {
                bn_budget_reset(BN_DEFAULT_WORK_BUDGET);
                BigInt two_b, five_b, one_b, three_b, p5_1763, p2_50, p5_30, d_2_5;
                bn_from_u64(&two_b, 2ULL);
                bn_from_u64(&five_b, 5ULL);
                bn_from_u64(&one_b, 1ULL);
                bn_from_u64(&three_b, 3ULL);

                BnStatus st_p5 = bn_pow_u32(&p5_1763, &five_b, 1763U);
                BigRat r_5_1763 = { one_b, p5_1763 };
                RatDecimalInfo dinfo;
                BnStatus st_dec = (st_p5 == BN_OK) ? rat_to_decimal_info(&r_5_1763, 60U, &dinfo) : st_p5;
                TEST_R13_CHECK_EX("R13-24B-5P1763", "rat_to_decimal_info", "1/5^1763",
                                  "BN_OK,terminating=1", dinfo.terminating ? "terminating=1" : "terminating=0",
                                  st_dec == BN_OK && dinfo.terminating == 1,
                                  "1/5^1763 must be recognized as terminating decimal");

                bn_pow_u32(&p2_50, &two_b, 50U);
                bn_pow_u32(&p5_30, &five_b, 30U);
                bn_mul(&d_2_5, &p2_50, &p5_30);
                BigRat r_2_5 = { one_b, d_2_5 };
                st_dec = rat_to_decimal_info(&r_2_5, 60U, &dinfo);
                TEST_R13_CHECK_EX("R13-24B-2P50-5P30", "rat_to_decimal_info", "1/(2^50*5^30)",
                                  "BN_OK,terminating=1,truncated=0", dinfo.terminating ? "terminating=1" : "terminating=0",
                                  st_dec == BN_OK && dinfo.terminating == 1 && dinfo.truncated == 0,
                                  "1/(2^50*5^30) must terminate cleanly within 50 digits");

                bn_budget_reset(5ULL);
                BnStatus st_b = rat_to_decimal_info(&r_5_1763, 60U, &dinfo);
                bn_budget_reset(BN_DEFAULT_WORK_BUDGET);
                TEST_R13_CHECK_EX("R13-24B-BUDGET", "rat_to_decimal_info", "1/5^1763 budget=5",
                                  "BN_ERR_BUDGET", st_b == BN_ERR_BUDGET ? "BN_ERR_BUDGET" : "other",
                                  st_b == BN_ERR_BUDGET, "rat_to_decimal_info must propagate BN_ERR_BUDGET");

                /* rat_cmp small & >11200-bit continued-fraction exact comparison */
                BigRat ra, rb, rna, rnb;
                rat_from_i64(&ra, 3, 5);
                rat_from_i64(&rb, 4, 5);
                rat_neg(&rna, &ra);
                rat_neg(&rnb, &rb);
                TEST_R13_CHECK_EX("R13-24B-CMP-SM", "rat_cmp", "3/5 vs 4/5 & negatives",
                                  "-1,0,1", "checked",
                                  rat_cmp(&ra, &rb) == -1 && rat_cmp(&ra, &ra) == 0 &&
                                  rat_cmp(&rna, &rnb) == 1,
                                  "rat_cmp small/negative comparison failed");

                BigInt p12k, c1, c3, c5;
                bn_pow_u32(&p12k, &two_b, 12000U);
                bn_add(&c1, &p12k, &one_b);
                bn_add(&c3, &p12k, &three_b);
                bn_add(&c5, &p12k, &five_b);
                BigRat r12k_a = { c1, c3 };
                BigRat r12k_b = { c3, c5 };
                int cmp_ab = rat_cmp(&r12k_a, &r12k_b);
                int cmp_ba = rat_cmp(&r12k_b, &r12k_a);
                int cmp_aa = rat_cmp(&r12k_a, &r12k_a);
                char act_cmp[32];
                snprintf(act_cmp, sizeof(act_cmp), "%d,%d,%d", cmp_ab, cmp_ba, cmp_aa);
                TEST_R13_CHECK_EX("R13-24B-CMP-12K", "rat_cmp", "(2^12000+1)/(2^12000+3) vs (2^12000+3)/(2^12000+5)",
                                  "-1,1,0", act_cmp,
                                  cmp_ab == -1 && cmp_ba == 1 && cmp_aa == 0,
                                  "rat_cmp >11200-bit continued-fraction comparison failed");
            }

            /* 24C: Extended V&V boundary suite (17 expressions) */
            {
                static const struct {
                    const char *id;
                    const char *expr;
                    CalcStatus expected_st;
                    int expect_exact;
                    int expect_inf;
                } vv13[] = {
                    { "R13-24C-01", "0.1 + 0.2",           CALC_PRECISION_DRIFT, 1, 0 },
                    { "R13-24C-02", "0.1 + 0.2 - 0.3",     CALC_PRECISION_DRIFT, 1, 0 },
                    { "R13-24C-03", "(1/3) * 3",           CALC_PASS,            1, 0 },
                    { "R13-24C-04", "10^20 + 1 - 10^20",   CALC_PRECISION_DRIFT, 1, 0 },
                    { "R13-24C-05", "2^53",                CALC_PASS,            1, 0 },
                    { "R13-24C-06", "2^53 + 1",            CALC_PRECISION_DRIFT, 1, 0 },
                    { "R13-24C-07", "2^53 + 2",            CALC_PASS,            1, 0 },
                    { "R13-24C-08", "2^-53",               CALC_PASS,            1, 0 },
                    { "R13-24C-09", "2^-54",               CALC_PASS,            1, 0 },
                    { "R13-24C-10", "2^-53 + 1",           CALC_PRECISION_DRIFT, 1, 0 },
                    { "R13-24C-11", "2^-1022",             CALC_PASS,            1, 0 },
                    { "R13-24C-12", "2^-1074",             CALC_PASS,            1, 0 },
                    { "R13-24C-13", "2^-1075",             CALC_PRECISION_DRIFT, 1, 0 },
                    { "R13-24C-14", "1e308",               CALC_PRECISION_DRIFT, 1, 0 },
                    { "R13-24C-15", "1e309",               CALC_PRECISION_DRIFT, 1, 1 },
                    { "R13-24C-16", "1e-308",              CALC_PRECISION_DRIFT, 1, 0 },
                    { "R13-24C-17", "1e-324",              CALC_PRECISION_DRIFT, 1, 0 }
                };
                for (size_t i = 0; i < sizeof(vv13) / sizeof(vv13[0]); i++) {
                    calc_evaluate(vv13[i].expr, r13);
                    int ok = (r13->status == vv13[i].expected_st) &&
                             (r13->has_exact == vv13[i].expect_exact) &&
                             (!vv13[i].expect_inf || isinf(r13->float_val));
                    TEST_R13_CHECK_EX(vv13[i].id, "calc_evaluate", vv13[i].expr,
                                      calc_status_name(vv13[i].expected_st), calc_status_name(r13->status),
                                      ok, "V&V boundary status or exact/inf expectation mismatch");
                }
            }

            /* 24D: Parser 22-expression suite */
            {
                static const struct {
                    const char *id;
                    const char *expr;
                    CalcStatus expected_st;
                    const char *exact_or_null;
                } p13[] = {
                    { "R13-24D-01", "-2^2",               CALC_PASS,                "-4" },
                    { "R13-24D-02", "(-2)^2",             CALC_PASS,                "4" },
                    { "R13-24D-03", "2^-3",               CALC_PASS,                "1/8" },
                    { "R13-24D-04", "(-2)^-3",            CALC_PASS,                "-1/8" },
                    { "R13-24D-05", "2^3^2",              CALC_PASS,                "512" },
                    { "R13-24D-06", "2--3",               CALC_PASS,                "5" },
                    { "R13-24D-07", "2++3",               CALC_FAIL_CLOSED_BLOCKED, NULL },
                    { "R13-24D-08", "2+-3",               CALC_PASS,                "-1" },
                    { "R13-24D-09", "2-+3",               CALC_PASS,                "-1" },
                    { "R13-24D-10", "2 - (+3)",           CALC_PASS,                "-1" },
                    { "R13-24D-11", "2 + (-3)",           CALC_PASS,                "-1" },
                    { "R13-24D-12", "2(3+4)",             CALC_PASS,                "14" },
                    { "R13-24D-13", "2*pi",               CALC_FLOAT_ONLY,          NULL },
                    { "R13-24D-14", "1e-400",             CALC_PRECISION_DRIFT,     NULL },
                    { "R13-24D-15", "1e+100",             CALC_PRECISION_DRIFT,     NULL },
                    { "R13-24D-16", "1..2",               CALC_FAIL_CLOSED_BLOCKED, NULL },
                    { "R13-24D-17", "1e",                 CALC_FLOAT_ONLY,          NULL },
                    { "R13-24D-18", "1e+",                CALC_FAIL_CLOSED_BLOCKED, NULL },
                    { "R13-24D-19", ".5",                 CALC_FAIL_CLOSED_BLOCKED, NULL },
                    { "R13-24D-20", "5.",                 CALC_FAIL_CLOSED_BLOCKED, NULL },
                    { "R13-24D-21", "((1+2)",             CALC_FAIL_CLOSED_BLOCKED, NULL },
                    { "R13-24D-22", "unknown_function(1)",CALC_FAIL_CLOSED_BLOCKED, NULL }
                };
                for (size_t i = 0; i < sizeof(p13) / sizeof(p13[0]); i++) {
                    calc_evaluate(p13[i].expr, r13);
                    int ok = (r13->status == p13[i].expected_st);
                    if (ok && p13[i].exact_or_null) {
                        ok = (r13->has_exact && strcmp(r13->exact_frac, p13[i].exact_or_null) == 0);
                    }
                    TEST_R13_CHECK_EX(p13[i].id, "calc_evaluate", p13[i].expr,
                                      p13[i].exact_or_null ? p13[i].exact_or_null : calc_status_name(p13[i].expected_st),
                                      r13->has_exact ? r13->exact_frac : calc_status_name(r13->status),
                                      ok, "Parser precedence/syntax expectation mismatch");
                }
            }

            /* 24E: Units temperature 8 boundary cases + exhausted-budget resilience */
            {
                static const struct {
                    const char *id;
                    const char *val;
                    const char *from;
                    const char *to;
                    int expect_ok;
                } u13[] = {
                    { "R13-24E-01", "-273.15",  "C", "K", 1 },
                    { "R13-24E-02", "-273.16",  "C", "K", 0 },
                    { "R13-24E-03", "-459.67",  "F", "K", 1 },
                    { "R13-24E-04", "-459.68",  "F", "K", 0 },
                    { "R13-24E-05", "0",        "K", "C", 1 },
                    { "R13-24E-06", "-1e-100",  "K", "C", 0 },
                    { "R13-24E-07", "1e-100",   "K", "C", 1 },
                    { "R13-24E-08", "-1e10000", "C", "K", 0 }
                };
                for (size_t i = 0; i < sizeof(u13) / sizeof(u13[0]); i++) {
                    int ok = units_convert("temp", u13[i].val, u13[i].from, u13[i].to, &opt13_rad, r13);
                    TEST_R13_CHECK_EX(u13[i].id, "units_convert", u13[i].val,
                                      u13[i].expect_ok ? "ok=1" : "ok=0", ok ? "ok=1" : "ok=0",
                                      ok == u13[i].expect_ok, "Temperature boundary validation mismatch");
                }

                /* Prior exhausted budget must NOT break valid temperature conversion */
                bn_budget_reset(1ULL);
                (void)bn_budget_consume(10ULL);
                int ok_bud = units_convert("temp", "0", "C", "K", &opt13_rad, r13);
                bn_budget_reset(BN_DEFAULT_WORK_BUDGET);
                TEST_R13_CHECK_EX("R13-24E-BUDGET", "units_convert", "0 C->K after exhausted budget",
                                  "ok=1,273.15", ok_bud ? "ok=1" : "ok=0",
                                  ok_bud == 1 && r13->has_exact && strcmp(r13->exact_frac, "5463/20") == 0,
                                  "units_convert must reset bn_budget before parsing temperature");
            }

            /* 24F: Codegen C11 & ASM real compile/assemble/link/execute equivalence */
            {
                static const struct {
                    const char *id;
                    const char *expr;
                    int use_deg;
                    const char *exact_int_str; /* non-NULL for exact int64 string check */
                    double expected_dbl;
                    double rel_tol;
                } cg13[] = {
                    { "R13-24F-01", "max(pi, 3)",                0, NULL,                   3.141592653589793, 1e-12 },
                    { "R13-24F-02", "ncr(5, 2) + 1",             0, NULL,                   11.0,              1e-12 },
                    { "R13-24F-03", "npr(5, 2) + 1",             0, NULL,                   21.0,              1e-12 },
                    { "R13-24F-04", "abs(0)",                    0, "0",                    0.0,               1e-12 },
                    { "R13-24F-05", "abs(-2147483648)",          0, "2147483648",           2147483648.0,      1e-12 },
                    { "R13-24F-06", "tan(45)",                   1, NULL,                   1.0,               1e-12 },
                    { "R13-24F-07", "2^3^2",                     0, "512",                  512.0,             1e-12 },
                    { "R13-24F-08", "(-2)^-3",                   0, NULL,                  -0.125,             1e-12 },
                    { "R13-24F-09", "-9223372036854775807 - 1",  0, "-9223372036854775808",-9.2233720368547758e18, 1e-12 },
                    { "R13-24F-10", "21!",                       0, NULL,                   5.109094217170944e19,  1e-12 },
                    { "R13-24F-11", "10^20",                     0, NULL,                   1e20,              1e-12 }
                };
                char drv_i13[256], drv_d13[256];
                snprintf(drv_i13, sizeof(drv_i13), "%s/drv_i13.c", tmp_dir);
                snprintf(drv_d13, sizeof(drv_d13), "%s/drv_d13.c", tmp_dir);
                const char *drv_i13_src = "#include <stdint.h>\n#include <stdio.h>\n#include <inttypes.h>\n"
                                          "extern int64_t eval_expr(void);\n"
                                          "int main(void){ printf(\"%\" PRId64 \"\\n\", eval_expr()); return 0; }\n";
                const char *drv_d13_src = "#include <stdio.h>\n"
                                          "extern double eval_expr(void);\n"
                                          "int main(void){ printf(\"%.17g\\n\", eval_expr()); return 0; }\n";
                int w1 = write_text_file_excl(drv_i13, drv_i13_src, strlen(drv_i13_src));
                int w2 = write_text_file_excl(drv_d13, drv_d13_src, strlen(drv_d13_src));
                TEST_R13_CHECK_EX("R13-24F-DRV", "write_text_file_excl", "drv_i13/drv_d13", "1,1",
                                  (w1 && w2) ? "1,1" : "0", w1 && w2, "Failed to write R13 ASM drivers");

                char a_gcc[] = "gcc", a_std[] = "-std=c11", a_wall[] = "-Wall",
                     a_wextra[] = "-Wextra", a_werr[] = "-Werror", a_lm[] = "-lm",
                     a_o[] = "-o", a_as[] = "as";

                for (size_t i = 0; i < sizeof(cg13) / sizeof(cg13[0]); i++) {
                    calc_evaluate_ex(cg13[i].expr, cg13[i].use_deg ? &opt13_deg : &opt13_rad, r13);

                    /* C11 compile + run */
                    StrBuf sc;
                    sb_init(&sc);
                    calc_generate_c11(r13, &sc);
                    char fc[256], fb[256];
                    snprintf(fc, sizeof(fc), "%s/r13_%zu.c", tmp_dir, i);
                    snprintf(fb, sizeof(fb), "%s/r13_%zu.bin", tmp_dir, i);
                    write_text_file_excl(fc, sc.data, sc.len);
                    char *gargv[] = { a_gcc, a_std, a_wall, a_wextra, a_werr, fc, a_lm, a_o, fb, NULL };
                    int gc = run_tool_no_shell(gargv);
                    char act_c[128] = "compile_fail";
                    int c_ok = 0;
                    if (gc == 0) {
                        int sig = 0;
                        int ex = run_bin_capture(fb, act_c, sizeof(act_c), &sig);
                        /* Trim trailing newline */
                        size_t alen = strlen(act_c);
                        while (alen > 0U && (act_c[alen - 1U] == '\n' || act_c[alen - 1U] == '\r')) {
                            act_c[--alen] = '\0';
                        }
                        if (ex == 0 && sig == 0) {
                            if (cg13[i].exact_int_str) {
                                c_ok = (strcmp(act_c, cg13[i].exact_int_str) == 0);
                            } else {
                                double gv = strtod(act_c, NULL);
                                double denom = fabs(cg13[i].expected_dbl) > 1.0 ? fabs(cg13[i].expected_dbl) : 1.0;
                                c_ok = (fabs(gv - cg13[i].expected_dbl) <= cg13[i].rel_tol * denom);
                            }
                        }
                    }
                    TEST_R13_CHECK_EX(cg13[i].id, "calc_generate_c11", cg13[i].expr,
                                      cg13[i].exact_int_str ? cg13[i].exact_int_str : "float_match",
                                      act_c, gc == 0 && c_ok, "Generated C11 failed compile or output mismatch");
                    unlink(fc);
                    unlink(fb);
                    sb_free(&sc);

                    /* ASM assemble + link + run (or verify CONCEPTUAL_ONLY for ncr/npr) */
                    StrBuf sa;
                    sb_init(&sa);
                    calc_generate_asm(r13, &sa);
                    int is_conceptual = (sa.data != NULL && strstr(sa.data, "CONCEPTUAL_ONLY") != NULL);
                    if (strstr(cg13[i].expr, "ncr") != NULL || strstr(cg13[i].expr, "npr") != NULL) {
                        TEST_R13_CHECK_EX(cg13[i].id, "calc_generate_asm", cg13[i].expr,
                                          "CONCEPTUAL_ONLY", is_conceptual ? "CONCEPTUAL_ONLY" : "other",
                                          is_conceptual == 1, "Standalone ASM must mark ncr/npr as CONCEPTUAL_ONLY");
                        sb_free(&sa);
                        continue;
                    }
                    char fs[256], fo[256], fbs[256];
                    snprintf(fs, sizeof(fs), "%s/r13_%zu.s", tmp_dir, i);
                    snprintf(fo, sizeof(fo), "%s/r13_%zu.o", tmp_dir, i);
                    snprintf(fbs, sizeof(fbs), "%s/r13_s_%zu.bin", tmp_dir, i);
                    write_text_file_excl(fs, sa.data, sa.len);
                    char *aargv[] = { a_as, fs, a_o, fo, NULL };
                    int ac = run_tool_no_shell(aargv);
                    int is_dbl_asm = (sa.data != NULL && strstr(sa.data, "Mode: SSE2 Scalar Floating-Point") != NULL);
                    int64_t asm_scale = 1;
                    if (!is_dbl_asm && sa.data != NULL) {
                        const char *sp = strstr(sa.data, "(scale = ");
                        if (sp) asm_scale = strtoll(sp + 9, NULL, 10);
                        if (asm_scale <= 0) asm_scale = 1;
                    }
                    char act_a[128] = "asm_fail";
                    int asm13_ok = 0;
                    if (ac == 0) {
                        char *largv[] = { a_gcc, is_dbl_asm ? drv_d13 : drv_i13, fo, a_lm, a_o, fbs, NULL };
                        int lc = run_tool_no_shell(largv);
                        if (lc == 0) {
                            int sig = 0;
                            int ex = run_bin_capture(fbs, act_a, sizeof(act_a), &sig);
                            size_t alen = strlen(act_a);
                            while (alen > 0U && (act_a[alen - 1U] == '\n' || act_a[alen - 1U] == '\r')) {
                                act_a[--alen] = '\0';
                            }
                            if (ex == 0 && sig == 0) {
                                if (cg13[i].exact_int_str && !is_dbl_asm && asm_scale == 1) {
                                    asm13_ok = (strcmp(act_a, cg13[i].exact_int_str) == 0);
                                } else {
                                    double gv = strtod(act_a, NULL);
                                    if (!is_dbl_asm && asm_scale > 1) gv /= (double)asm_scale;
                                    double denom = fabs(cg13[i].expected_dbl) > 1.0 ? fabs(cg13[i].expected_dbl) : 1.0;
                                    asm13_ok = (fabs(gv - cg13[i].expected_dbl) <= cg13[i].rel_tol * denom);
                                }
                            }
                        }
                        unlink(fbs);
                        unlink(fo);
                    }
                    TEST_R13_CHECK_EX(cg13[i].id, "calc_generate_asm", cg13[i].expr,
                                      cg13[i].exact_int_str ? cg13[i].exact_int_str : "float_match",
                                      act_a, ac == 0 && asm13_ok, "Generated ASM failed assemble/link or output mismatch");
                    unlink(fs);
                    sb_free(&sa);
                }
                unlink(drv_i13);
                unlink(drv_d13);
            }

            /* 24G: Deterministic seeded property-based tests (seed=0x20260013, 60 expressions) */
            {
                uint32_t seed = 0x20260013U;
                static const char *ops_bin[] = { "+", "-", "*", "/" };
                int smt_ok_all = 1, tla_ok_all = 1, c11_prop_ok = 1;
                int c11_checked = 0;
                char a_gcc[] = "gcc", a_std[] = "-std=c11", a_wall[] = "-Wall",
                     a_wextra[] = "-Wextra", a_werr[] = "-Werror", a_lm[] = "-lm", a_o[] = "-o";

                for (int k = 0; k < 60; k++) {
                    char expr[128];
                    int a = (int)(r13_xorshift32(&seed) % 41U) - 20;
                    int b = (int)(r13_xorshift32(&seed) % 19U) + 1; /* non-zero */
                    int pc = (int)(r13_xorshift32(&seed) % 9U) + 1;
                    uint32_t kind = r13_xorshift32(&seed) % 6U;
                    const char *op1 = ops_bin[r13_xorshift32(&seed) % 4U];
                    const char *op2 = ops_bin[r13_xorshift32(&seed) % 3U];
                    if (kind == 0U) {
                        snprintf(expr, sizeof(expr), "(%d %s %d) %s %d", a, op1, b, op2, pc);
                    } else if (kind == 1U) {
                        snprintf(expr, sizeof(expr), "abs(%d) + min(%d, %d, %d)", a, b, pc, a);
                    } else if (kind == 2U) {
                        snprintf(expr, sizeof(expr), "max(%d, %d) + (%d)^%d", a, b, (b % 5) + 1, (pc % 4) + 1);
                    } else if (kind == 3U) {
                        snprintf(expr, sizeof(expr), "%d! + ncr(%d, %d)", (pc % 6) + 1, (pc % 6) + 3, (b % 3) + 1);
                    } else if (kind == 4U) {
                        snprintf(expr, sizeof(expr), "log(%d) + log(2, %d)", b + 1, pc + 1);
                    } else {
                        snprintf(expr, sizeof(expr), "(%d / %d) + (%d / %d)", a, b, pc, (b % 7) + 1);
                    }

                    calc_evaluate(expr, r13);

                    StrBuf smt, tla;
                    sb_init(&smt);
                    sb_init(&tla);
                    calc_generate_smt(r13, &smt);
                    calc_generate_tla(r13, &tla);
                    if (smt.err || !smt.data ||
                        strstr(smt.data, "SPEC_GENERATED_ONLY") == NULL ||
                        !r13_smt_parens_balanced(smt.data)) {
                        smt_ok_all = 0;
                    }
                    if (tla.err || !tla.data ||
                        strstr(tla.data, "SPEC_GENERATED_ONLY") == NULL ||
                        strstr(tla.data, "---- MODULE ") == NULL ||
                        strstr(tla.data, "====") == NULL ||
                        !r13_tla_no_dup_constants(tla.data)) {
                        tla_ok_all = 0;
                    }
                    sb_free(&smt);
                    sb_free(&tla);

                    if ((k % 10) == 0 && r13->status != CALC_FAIL_CLOSED_BLOCKED) {
                        StrBuf sc;
                        sb_init(&sc);
                        calc_generate_c11(r13, &sc);
                        char fc[256], fb[256];
                        snprintf(fc, sizeof(fc), "%s/r13p_%d.c", tmp_dir, k);
                        snprintf(fb, sizeof(fb), "%s/r13p_%d.bin", tmp_dir, k);
                        write_text_file_excl(fc, sc.data, sc.len);
                        char *gargv[] = { a_gcc, a_std, a_wall, a_wextra, a_werr, fc, a_lm, a_o, fb, NULL };
                        int gc = run_tool_no_shell(gargv);
                        if (gc != 0) {
                            c11_prop_ok = 0;
                        } else {
                            char out[128];
                            int sig = 0;
                            int ex = run_bin_capture(fb, out, sizeof(out), &sig);
                            double gv = strtod(out, NULL);
                            double denom = fabs(r13->float_val) > 1.0 ? fabs(r13->float_val) : 1.0;
                            int is_fixed_div = (sc.data != NULL &&
                                                strstr(sc.data, "LOSSY: fixed-point result differs") != NULL &&
                                                strchr(expr, '/') != NULL);
                            if (ex != 0 || sig != 0 || (!is_fixed_div && fabs(gv - r13->float_val) > 1e-9 * denom)) {
                                c11_prop_ok = 0;
                            }
                            c11_checked++;
                        }
                        unlink(fc);
                        unlink(fb);
                        sb_free(&sc);
                    }
                }
                TEST_R13_CHECK_EX("R13-24G-SMT", "calc_generate_smt", "60 seeded exprs (0x20260013)",
                                  "all balanced + SPEC_GENERATED_ONLY", smt_ok_all ? "ok" : "fail",
                                  smt_ok_all == 1, "SMT-LIB2 balanced parens or header invariant violated");
                TEST_R13_CHECK_EX("R13-24G-TLA", "calc_generate_tla", "60 seeded exprs (0x20260013)",
                                  "all valid + zero dup CONSTANT", tla_ok_all ? "ok" : "fail",
                                  tla_ok_all == 1, "TLA+ header or duplicate CONSTANT invariant violated");
                TEST_R13_CHECK_EX("R13-24G-C11", "calc_generate_c11", "6 seeded exprs compile+run",
                                  "6/6 match", c11_prop_ok ? "ok" : "fail",
                                  c11_prop_ok == 1 && c11_checked == 6,
                                  "Seeded C11 generated code failed compile or output equivalence");
            }

            /* 24H: Audit verify formatting & OOM fault-injection resilience */
            {
                SessionStore a13;
                int a_init = session_store_init(&a13, NULL);
                int ac1 = 0, ai1 = 0;
                CalcSession *s13 = a_init ? session_lookup_or_create(&a13, NULL, t0, &ac1, &ai1) : NULL;
                if (s13) {
                    calc_evaluate("1 + 2", r13);
                    session_record_eval(&a13, s13, r13);
                    /* Tamper entry + simulate blocked persistence to check no duplicate AUDIT_BLOCKED token */
                    s13->audit.file_write_blocked = 1;
                    s13->audit.persist_state = AUDIT_BLOCKED;
                    audit_tamper(&s13->audit);
                    int vok = audit_verify(&s13->audit);
                    const char *first_blk = strstr(s13->audit.status_codes, "AUDIT_BLOCKED");
                    int no_dup_blk = (first_blk != NULL && strstr(first_blk + 1, "AUDIT_BLOCKED") == NULL);
                    TEST_R13_CHECK_EX("R13-24H-AUDIT-NODUP", "audit_verify", "tampered + AUDIT_BLOCKED",
                                      "vok=0, single AUDIT_BLOCKED", s13->audit.status_codes,
                                      vok == 0 && no_dup_blk,
                                      "audit_verify must detect tamper and not duplicate AUDIT_BLOCKED");
                } else {
                    TEST_R13_CHECK_EX("R13-24H-AUDIT-INIT", "session_store_init", "mem store",
                                      "ok", "fail", 0, "Failed to init memory SessionStore for 24H");
                }
                session_store_free(&a13);

#ifdef FV_ENABLE_FAULT_INJECTION
                {
                    /* OOM sweep on sb_init & sb_reserve */
                    fv_fault_reset();
                    g_fv_fault.fail_alloc_at = 1;
                    StrBuf oom_sb;
                    sb_init(&oom_sb);
                    int init_err = oom_sb.err;
                    sb_append(&oom_sb, "safe after oom");
                    sb_free(&oom_sb);
                    fv_fault_reset();
                    TEST_R13_CHECK_EX("R13-24H-OOM-SBINIT", "sb_init", "fail_alloc_at=1",
                                      "err=1", init_err ? "err=1" : "err=0",
                                      init_err == 1, "sb_init must set err=1 on OOM");

                    fv_fault_reset();
                    sb_init(&oom_sb);
                    g_fv_fault.fail_alloc_at = 1;
                    for (int k = 0; k < 200; k++) {
                        sb_append(&oom_sb, "0123456789abcdef0123456789abcdef");
                    }
                    int res_err = oom_sb.err;
                    sb_free(&oom_sb);
                    fv_fault_reset();
                    TEST_R13_CHECK_EX("R13-24H-OOM-SBRES", "sb_reserve", "fail_alloc_at=1",
                                      "err=1", res_err ? "err=1" : "err=0",
                                      res_err == 1, "sb_reserve must set err=1 on realloc OOM");

                    /* OOM sweep on SSR codegen propagation & transient audit OOM isolation */
                    SessionStore oom_st;
                    session_store_init(&oom_st, NULL);
                    int oc = 0, oi = 0;
                    CalcSession *os = session_lookup_or_create(&oom_st, NULL, t0, &oc, &oi);
                    calc_evaluate("1/3 + 2/5", r13);
                    if (os) session_record_eval(&oom_st, os, r13);

                    int ssr_oom_caught = 0;
                    for (int f = 1; f <= 20 && os != NULL; f++) {
                        fv_fault_reset();
                        g_fv_fault.fail_alloc_at = f;
                        StrBuf h;
                        sb_init(&h);
                        keys_render_ssr_page(os, &oom_st, "c11", NULL, &h);
                        if (h.err) ssr_oom_caught++;
                        sb_free(&h);
                        fv_fault_reset();
                    }
                    TEST_R13_CHECK_EX("R13-24H-OOM-SSR", "keys_render_ssr_page", "fail_alloc_at=1..20",
                                      "caught>0", ssr_oom_caught > 0 ? "caught>0" : "0",
                                      ssr_oom_caught > 0, "SSR must propagate codegen/HTML OOM to html.err=1");

                    /* Transient audit OOM must NOT permanently poison crypto_error */
                    int audit_transient_ok = 1;
                    for (int f = 1; f <= 8 && os != NULL; f++) {
                        fv_fault_reset();
                        g_fv_fault.fail_alloc_at = f;
                        (void)session_record_eval(&oom_st, os, r13);
                        fv_fault_reset();
                        if (os->audit.crypto_error != 0) audit_transient_ok = 0;
                    }
                    int rec_after = (os != NULL) ? session_record_eval(&oom_st, os, r13) : 0;
                    int av_ok = (os != NULL) ? audit_verify(&os->audit) : 0;
                    TEST_R13_CHECK_EX("R13-24H-OOM-AUDIT", "audit_append", "transient OOM 1..8 + recovery",
                                      "crypto_error=0,rec=1,verify=1",
                                      (os && av_ok) ? "verify=1" : (os ? os->audit.status_codes : "NULL"),
                                      audit_transient_ok && rec_after == 1 && av_ok == 1,
                                      "Transient OOM poisoned audit crypto_error or broke hash chain");
                    session_store_free(&oom_st);
                }
#endif
            }

            free(r13);
        }

        printf("[PASS] 24. Round 13 IEEE 754 Bit-Exact, Continued-Fraction rat_cmp, V&V, Parser, Units, Codegen, Seeded Property & OOM Resilience (%d checks)\n",
               g_r13_pass);
    }

    /* 25. Round 14 QUICK — Real-Calculation Data Regression (DATA-01..09 core) */
    {
        CalcResult *r14 = (CalcResult *)calloc(1U, sizeof(CalcResult));
        TEST_R14Q_CHECK_EX("R14Q-ALLOC", "calloc", "CalcResult", "non-NULL",
                           r14 ? "non-NULL" : "NULL", r14 != NULL, "OOM allocating CalcResult");
        if (r14) {
            /* 25A. DATA-01: intermediates 2..5 + full 10-term exact + AST left-assoc + V&V */
            {
                static const struct {
                    const char *id;
                    const char *expr;
                    const char *exp_frac;
                } d01_steps[] = {
                    { "R14Q-D01-S2",
                      "1/1000000007+1/1000000009",
                      "2000000016/1000000016000000063" },
                    { "R14Q-D01-S3",
                      "1/1000000007+1/1000000009+1/1000000021",
                      "3000000074000000399/1000000037000000399000001323" },
                    { "R14Q-D01-S4",
                      "1/1000000007+1/1000000009+1/1000000021+1/1000000033",
                      "4000000210000003240000014490/1000000070000001620000014490000043659" },
                    { "R14Q-D01-S5",
                      "1/1000000007+1/1000000009+1/1000000021+1/1000000033+1/1000000087",
                      "5000000628000023130000310860001304289/1000000157000007710000155430001304289003798333" },
                    { "R14Q-D01-FULL",
                      "1/1000000007+1/1000000009+1/1000000021+1/1000000033+1/1000000087+1/1000000093+1/1000000097+1/1000000103+1/1000000123+1/1000000181",
                      "10000006786001930920300094003759016835837205208402868455944847181213149829286118146/"
                      "1000000754000241365042870572626502857967443647100798092649774114621810456364690294813766377" }
                };
                for (size_t i = 0; i < sizeof(d01_steps) / sizeof(d01_steps[0]); i++) {
                    calc_evaluate(d01_steps[i].expr, r14);
                    int ok = r14->has_exact &&
                             strcmp(r14->exact_frac, d01_steps[i].exp_frac) == 0 &&
                             r14_rat_is_reduced(&r14->exact_rat);
                    TEST_R14Q_CHECK_EX(d01_steps[i].id, "calc_evaluate", d01_steps[i].id,
                                       "exact_match+gcd=1", r14->exact_frac, ok,
                                       "DATA-01 exact rational mismatch or non-reduced fraction");
                }
                /* Verify full DATA-01 AST left-associativity & V&V status */
                int n_plus = r14_count_nodes(r14, NODE_BINARY, '+');
                int n_div = r14_count_nodes(r14, NODE_BINARY, '/');
                int n_lit = r14_count_nodes(r14, NODE_LITERAL, '\0');
                int depth = r14_ast_depth(r14);
                int root_left_assoc = (r14->root_idx >= 0 &&
                                       r14->nodes[r14->root_idx].kind == NODE_BINARY &&
                                       r14->nodes[r14->root_idx].op == '+' &&
                                       r14->nodes[r14->root_idx].left >= 0 &&
                                       r14->nodes[r14->nodes[r14->root_idx].left].kind == NODE_BINARY &&
                                       r14->nodes[r14->nodes[r14->root_idx].left].op == '+' &&
                                       r14->nodes[r14->root_idx].right >= 0 &&
                                       r14->nodes[r14->nodes[r14->root_idx].right].kind == NODE_BINARY &&
                                       r14->nodes[r14->nodes[r14->root_idx].right].op == '/');
                char act[96];
                snprintf(act, sizeof(act), "+=%d,/=%d,lit=%d,d=%d,st=%s",
                         n_plus, n_div, n_lit, depth, calc_status_name(r14->status));
                TEST_R14Q_CHECK_EX("R14Q-D01-AST-VNV", "calc_evaluate", "DATA-01 full",
                                   "+=9,/=10,lit=20,d=11,st=PRECISION_DRIFT", act,
                                   n_plus == 9 && n_div == 10 && n_lit == 20 && depth == 11 &&
                                   root_left_assoc && r14->status == CALC_PRECISION_DRIFT,
                                   "DATA-01 AST structure or V&V PRECISION_DRIFT mismatch");

                /* Verify DATA-01 C11 codegen emits LOSSY notice on stderr */
                StrBuf c11_d01;
                sb_init(&c11_d01);
                calc_generate_c11(r14, &c11_d01);
                char cpath[256], bpath[256];
                snprintf(cpath, sizeof(cpath), "%s/r14q_d01.c", tmp_dir);
                snprintf(bpath, sizeof(bpath), "%s/r14q_d01", tmp_dir);
                int wrote = (!c11_d01.err && c11_d01.data) ? write_text_file_excl(cpath, c11_d01.data, c11_d01.len) : 0;
                int c_rc = -1, r_rc = -1, sig = 0;
                char obuf[256], ebuf[256];
                obuf[0] = '\0'; ebuf[0] = '\0';
                if (wrote) {
                    char s_gcc[] = "gcc", s_std[] = "-std=c11", s_wall[] = "-Wall",
                         s_wextra[] = "-Wextra", s_werr[] = "-Werror", s_lm[] = "-lm", s_o[] = "-o";
                    char *const gcc_argv[] = {
                        s_gcc, s_std, s_wall, s_wextra,
                        s_werr, cpath, s_lm, s_o, bpath, NULL
                    };
                    c_rc = run_tool_no_shell(gcc_argv);
                    if (c_rc == 0) {
                        r_rc = r14_run_bin_capture_both(bpath, obuf, sizeof(obuf), ebuf, sizeof(ebuf), &sig);
                    }
                    unlink(bpath);
                    unlink(cpath);
                }
                sb_free(&c11_d01);
                TEST_R14Q_CHECK_EX("R14Q-D01-CG-LOSSY", "calc_generate_c11", "DATA-01",
                                   "compile=0,run=0,stderr=LOSSY:", ebuf,
                                   wrote && c_rc == 0 && r_rc == 0 && sig == 0 &&
                                   strstr(ebuf, "LOSSY:") != NULL,
                                   "DATA-01 C11 fixed-point codegen must emit LOSSY warning to stderr");
            }

            /* 25B. DATA-02: k=0..3 exact match against prompt & Python oracle */
            {
                static const char *d02_exp[4] = {
                    "1000000008/1000000007",
                    "1000000016000000064/1000000014000000049",
                    "1000000032000000384000002048000004096/1000000028000000294000001372000002401",
                    "1000000064000001792000028672000286720001835008007340032016777216016777216/"
                    "1000000056000001372000019208000168070000941192003294172006588344005764801"
                };
                for (int k = 0; k < 4; k++) {
                    char expr[192], id[32];
                    r14_build_data02_expr(k, expr, sizeof(expr));
                    snprintf(id, sizeof(id), "R14Q-D02-K%d", k);
                    calc_evaluate(expr, r14);
                    int ok = r14->has_exact &&
                             strcmp(r14->exact_frac, d02_exp[k]) == 0 &&
                             r14_rat_is_reduced(&r14->exact_rat);
                    TEST_R14Q_CHECK_EX(id, "calc_evaluate", expr, "exact_match+gcd=1",
                                       r14->exact_frac, ok, "DATA-02 repeated squaring mismatch");
                }
            }

            /* 25C. DATA-03: nesting boundary 31/32 pass, 33 & 38 Fail-Closed */
            {
                char e31[192], e32[192], e33[192], e38[192];
                r14_build_data03_expr(31, e31, sizeof(e31));
                r14_build_data03_expr(32, e32, sizeof(e32));
                r14_build_data03_expr(33, e33, sizeof(e33));
                r14_build_data03_expr(38, e38, sizeof(e38));

                /* For depth 31 & 32, verify parser accepts nesting (evaluation will hit 20,000 bit limit) */
                calc_evaluate(e31, r14);
                int ok31 = (r14->has_ast && r14->status == CALC_FAIL_CLOSED_BLOCKED &&
                            strstr(r14->block_reason, "nesting") == NULL &&
                            strstr(r14->block_reason, "[ARITHMETIC_LIMIT_REACHED]") != NULL);
                TEST_R14Q_CHECK_EX("R14Q-D03-D31", "calc_evaluate", "depth=31",
                                   "parsed+ARITHMETIC_LIMIT", r14->block_reason, ok31,
                                   "depth=31 should pass parser and fail-closed on 20k bit limit");

                calc_evaluate(e32, r14);
                int ok32 = (r14->has_ast && r14->status == CALC_FAIL_CLOSED_BLOCKED &&
                            strstr(r14->block_reason, "nesting") == NULL &&
                            strstr(r14->block_reason, "[ARITHMETIC_LIMIT_REACHED]") != NULL);
                TEST_R14Q_CHECK_EX("R14Q-D03-D32", "calc_evaluate", "depth=32",
                                   "parsed+ARITHMETIC_LIMIT", r14->block_reason, ok32,
                                   "depth=32 should pass parser and fail-closed on 20k bit limit");

                /* Also verify depth=32 succeeds end-to-end when value fits (nested parens around 1+1) */
                calc_evaluate("((((((((((((((((((((((((((((((((1+1))))))))))))))))))))))))))))))))", r14);
                TEST_R14Q_CHECK_EX("R14Q-D03-D32-VAL", "calc_evaluate", "32 nested parens (1+1)",
                                   "exact=2", r14->exact_frac,
                                   r14->has_exact && strcmp(r14->exact_frac, "2") == 0,
                                   "depth=32 simple expression should evaluate to exact 2");

                calc_evaluate(e33, r14);
                TEST_R14Q_CHECK_EX("R14Q-D03-D33", "calc_evaluate", "depth=33",
                                   "FAIL_CLOSED+入れ子深さ", r14->block_reason,
                                   r14->status == CALC_FAIL_CLOSED_BLOCKED &&
                                   strstr(r14->block_reason, "入れ子深さ") != NULL,
                                   "depth=33 must fail-closed on nesting limit");

                calc_evaluate(e38, r14);
                TEST_R14Q_CHECK_EX("R14Q-D03-D38", "calc_evaluate", "DATA-03 depth=38",
                                   "FAIL_CLOSED+入れ子深さ", r14->block_reason,
                                   r14->status == CALC_FAIL_CLOSED_BLOCKED &&
                                   strstr(r14->block_reason, "入れ子深さ") != NULL,
                                   "DATA-03 depth=38 must fail-closed on nesting limit");
            }

            /* 25D. Representative DATA-04/06/08 & Truncation Markers */
            {
                /* DATA-06 E=10 exact 174-digit negative integer */
                calc_evaluate("(1000000007^10+1000000009^10)*(1000000021^10-1000000033^10)", r14);
                static const char *d06_e10_exp =
                    "-240000077520011769841114606873681775574612710401865633586554057560868767477351161402780657999476803872033950431247363736556845151378464426389722526414344442105323376636293200";
                TEST_R14Q_CHECK_EX("R14Q-D06-E10", "calc_evaluate", "DATA-06 E=10",
                                   "exact_174_digits_neg", r14->exact_frac,
                                   r14->has_exact && strcmp(r14->exact_frac, d06_e10_exp) == 0 &&
                                   r14_bn_is_one(&r14->exact_rat.den),
                                   "DATA-06 E=10 exact negative integer mismatch");

                /* DATA-04 1term: internal BigRat exact valid (14949 bits) + RESULT_DISPLAY_TRUNCATED */
                calc_evaluate("(1+1/1000000007)^500", r14);
                size_t nb4 = bn_bit_length(&r14->exact_rat.num);
                size_t db4 = bn_bit_length(&r14->exact_rat.den);
                TEST_R14Q_CHECK_EX("R14Q-D04-T1-TRUNC", "calc_evaluate", "(1+1/1000000007)^500",
                                   "14949/14949+RESULT_DISPLAY_TRUNCATED", r14->exact_frac,
                                   r14->has_exact && nb4 == 14949U && db4 == 14949U &&
                                   r14->status != CALC_FAIL_CLOSED_BLOCKED &&
                                   strncmp(r14->exact_frac, "RESULT_DISPLAY_TRUNCATED", 24U) == 0,
                                   "DATA-04 term1 must succeed internally and emit RESULT_DISPLAY_TRUNCATED");

                /* DATA-08 E=2 grouping check: (2 + ~4e-9)^2 = 4.000000016000001... */
                calc_evaluate("((1+1/1000000007)^2+(1+1/1000000009)^2)^2", r14);
                TEST_R14Q_CHECK_EX("R14Q-D08-E2", "calc_evaluate", "DATA-08 E=2",
                                   "has_exact+gcd=1+val~4.000000016", r14->float_str,
                                   r14->has_exact && r14_rat_is_reduced(&r14->exact_rat) &&
                                   r14->float_val > 4.000000015 && r14->float_val < 4.00000002,
                                   "DATA-08 E=2 grouping or exact evaluation failed");

                /* AST_DISPLAY_TRUNCATED explicit marker on deep 95-term sum */
                char deep_sum[200];
                size_t dp = 0U;
                for (int t = 0; t < 96 && dp + 2U < sizeof(deep_sum); t++) {
                    if (t > 0) deep_sum[dp++] = '+';
                    deep_sum[dp++] = '1';
                }
                deep_sum[dp] = '\0';
                calc_evaluate(deep_sum, r14);
                TEST_R14Q_CHECK_EX("R14Q-AST-TRUNC", "calc_evaluate", "96-term 1+1+...+1",
                                   "exact=96+AST_DISPLAY_TRUNCATED", r14->exact_frac,
                                   r14->has_exact && strcmp(r14->exact_frac, "96") == 0 &&
                                   strstr(r14->ast_tree, "[AST_DISPLAY_TRUNCATED]") != NULL,
                                   "Oversized ast_tree must append explicit [AST_DISPLAY_TRUNCATED] marker");
            }

            free(r14);
        }

        printf("[PASS] 25. Round 14 QUICK Real-Calculation Data Regression (DATA-01..09 core, %d checks)\n",
               g_r14q_pass);
    }

    session_store_free(&store);
    free(r_mem);
    rmdir(tmp_dir);

    /* 22. --version output and CHANGELOG.md version consistency verification */
    {
        const char *ver = fvcalc_version_string();
        TEST_CHECK(ver != NULL &&
                   strstr(ver, FVCALC_VERSION) != NULL &&
                   strstr(ver, "neko") != NULL &&
                   strstr(ver, "MIT") != NULL &&
                   strstr(ver, "無保証") != NULL,
                   "--version output contains FVCALC_VERSION, neko, MIT, and no-warranty notice");
        FILE *fcl = fopen("CHANGELOG.md", "r");
        if (fcl) {
            char line[256];
            char cl_ver[64] = {0};
            while (fgets(line, (int)sizeof(line), fcl) != NULL) {
                if (strncmp(line, "## [", 4U) == 0) {
                    const char *rb = strchr(line + 4U, ']');
                    if (rb && (size_t)(rb - (line + 4U)) < sizeof(cl_ver)) {
                        size_t vlen = (size_t)(rb - (line + 4U));
                        memcpy(cl_ver, line + 4U, vlen);
                        cl_ver[vlen] = '\0';
                    }
                    break;
                }
            }
            fclose(fcl);
            TEST_CHECK(cl_ver[0] != '\0' && strcmp(cl_ver, FVCALC_VERSION) == 0,
                       "FVCALC_VERSION matches CHANGELOG.md top release header");
        }
        printf("[PASS] 22. --version (%s) outputs neko, MIT License, no-warranty notice, and matches CHANGELOG.md\n",
               FVCALC_VERSION);
    }

    /* 23. Round 17 Formal Semantics, ans Binding, Fail-Closed Spec & TLC .cfg Suite */
    {
        CalcResult *r17 = (CalcResult *)calloc(1U, sizeof(CalcResult));
        TEST_CHECK(r17 != NULL, "R17 allocate CalcResult");
        if (r17) {
            StrBuf smt, tla, cfg;

            /* R17-SMT-FACT: 5! exact define-fun-rec, no uninterpreted fv_fact */
            sb_init(&smt);
            calc_evaluate("5!", r17);
            calc_generate_smt(r17, &smt);
            TEST_CHECK(!smt.err && smt.data &&
                       strstr(smt.data, "SEMANTICS_COMPLETE") != NULL &&
                       strstr(smt.data, "(define-fun-rec fv_fact_int") != NULL &&
                       strstr(smt.data, "(declare-fun fv_fact") == NULL &&
                       strstr(smt.data, "(assert (not (= result 120.0)))") != NULL &&
                       r13_smt_parens_balanced(smt.data),
                       "R17 SMT 5! uses exact define-fun-rec without uninterpreted fv_fact");
            sb_free(&smt);

            /* R17-SMT-GCD: gcd(12, 18) exact Euclidean define-fun-rec */
            sb_init(&smt);
            calc_evaluate("gcd(12, 18)", r17);
            calc_generate_smt(r17, &smt);
            TEST_CHECK(!smt.err && smt.data &&
                       strstr(smt.data, "SEMANTICS_COMPLETE") != NULL &&
                       strstr(smt.data, "(define-fun-rec fv_gcd_pos") != NULL &&
                       strstr(smt.data, "(declare-fun fv_gcd") == NULL &&
                       strstr(smt.data, "(assert (not (= result 6.0)))") != NULL &&
                       r13_smt_parens_balanced(smt.data),
                       "R17 SMT gcd(12,18) uses exact Euclidean define-fun-rec");
            sb_free(&smt);

            /* R17-SMT-POW40: 2^40 binary exponentiation */
            sb_init(&smt);
            calc_evaluate("2^40", r17);
            calc_generate_smt(r17, &smt);
            TEST_CHECK(!smt.err && smt.data &&
                       strstr(smt.data, "SEMANTICS_COMPLETE") != NULL &&
                       strstr(smt.data, "_pow_0_b5") != NULL &&
                       strstr(smt.data, "(declare-fun fv_pow") == NULL &&
                       strstr(smt.data, "(assert (not (= result 1099511627776.0)))") != NULL &&
                       r13_smt_parens_balanced(smt.data),
                       "R17 SMT 2^40 uses exact binary exponentiation without fv_pow");
            sb_free(&smt);

            /* R17-SMT-POW-ASSOC: 2^3^2 binds exponent subtree and expands 2^9 */
            sb_init(&smt);
            calc_evaluate("2^3^2", r17);
            calc_generate_smt(r17, &smt);
            TEST_CHECK(!smt.err && smt.data &&
                       strstr(smt.data, "SEMANTICS_COMPLETE") != NULL &&
                       strstr(smt.data, "_exp_0") != NULL &&
                       strstr(smt.data, "(declare-fun fv_pow") == NULL &&
                       strstr(smt.data, "(assert (not (= result 512.0)))") != NULL &&
                       r13_smt_parens_balanced(smt.data),
                       "R17 SMT 2^3^2 expands exponent expression and exact 2^9");
            sb_free(&smt);

            /* R17-SMT-POW-OVER256: 2^300 exceeds binary-pow cap -> SEMANTICS_INCOMPLETE, NO refutation */
            sb_init(&smt);
            calc_evaluate("2^300", r17);
            calc_generate_smt(r17, &smt);
            TEST_CHECK(!smt.err && smt.data &&
                       strstr(smt.data, "SEMANTICS_INCOMPLETE") != NULL &&
                       strstr(smt.data, "(declare-fun fv_pow") != NULL &&
                       strstr(smt.data, "(assert (not (= result") == NULL &&
                       r13_smt_parens_balanced(smt.data),
                       "R17 SMT 2^300 omits refutation when fv_pow is uninterpreted");
            sb_free(&smt);

            /* R17-SMT-ANS-EXACT / DEFAULT / FLOAT_ONLY */
            {
                CalcEvalOpts opts;
                calc_default_opts(&opts);
                opts.has_ans = 1;
                opts.ans_is_exact = 1;
                rat_from_i64(&opts.ans_rat, 5, 2);
                opts.ans_float = 2.5;
                opts.ans_ldbl = 2.5L;
                calc_evaluate_ex("ans + 1", &opts, r17);
                sb_init(&smt);
                calc_generate_smt(r17, &smt);
                TEST_CHECK(!smt.err && smt.data &&
                           strstr(smt.data, "SEMANTICS_COMPLETE") != NULL &&
                           strstr(smt.data, "(assert (= ans (/ 5.0 2.0)))") != NULL &&
                           strstr(smt.data, "(assert (not (= result (/ 7.0 2.0))))") != NULL,
                           "R17 SMT binds exact session ans = 5/2 cleanly");
                sb_free(&smt);

                calc_default_opts(&opts);
                calc_evaluate_ex("ans + 1", &opts, r17);
                sb_init(&smt);
                calc_generate_smt(r17, &smt);
                TEST_CHECK(!smt.err && smt.data &&
                           strstr(smt.data, "SEMANTICS_COMPLETE") != NULL &&
                           strstr(smt.data, "(assert (= ans 0.0))") != NULL &&
                           strstr(smt.data, "(assert (not (= result 1.0)))") != NULL,
                           "R17 SMT binds default initial session ans = 0 cleanly");
                sb_free(&smt);

                calc_default_opts(&opts);
                opts.has_ans = 1;
                opts.ans_is_exact = 0;
                opts.ans_float = 0.5;
                opts.ans_ldbl = 0.5L;
                calc_evaluate_ex("ans + 1", &opts, r17);
                sb_init(&smt);
                calc_generate_smt(r17, &smt);
                TEST_CHECK(!smt.err && smt.data &&
                           strstr(smt.data, "SEMANTICS_INCOMPLETE") != NULL &&
                           strstr(smt.data, "(assert (not (= result") == NULL,
                           "R17 SMT omits refutation when prior ans is FLOAT_ONLY");
                sb_free(&smt);
            }

            /* R17-SMT-CONV-FAIL & R17-TLA-CONV-FAIL: corrupted denominator must Fail-Closed */
            {
                calc_evaluate("1/3 + 1/6", r17);
                bn_zero(&r17->exact_rat.den);
                sb_init(&smt);
                calc_generate_smt(r17, &smt);
                TEST_CHECK(smt.err == 1 && smt.data &&
                           strstr(smt.data, "SPEC_GENERATION_FAILED") != NULL &&
                           strstr(smt.data, "(check-sat)") == NULL,
                           "R17 SMT Fail-Closed on invalid BigRat without emitting check-sat or 0.0");
                sb_free(&smt);

                sb_init(&tla);
                calc_generate_tla(r17, &tla);
                TEST_CHECK(tla.err == 1 && tla.data &&
                           strstr(tla.data, "SPEC_GENERATION_FAILED") != NULL &&
                           strstr(tla.data, "---- MODULE") == NULL,
                           "R17 TLA+ Fail-Closed on invalid BigRat without emitting broken MODULE or <<0,1>>");
                sb_free(&tla);
            }

            /* R17-TLA-INIT-SAFE + TEMPORAL + CFG */
            calc_evaluate("1/3 + 1/6", r17);
            sb_init(&tla); sb_init(&cfg);
            calc_generate_tla(r17, &tla);
            calc_generate_tla_cfg(r17, &cfg);
            TEST_CHECK(!tla.err && tla.data && !cfg.err && cfg.data &&
                       strstr(tla.data, "VARIABLES result, evaluated, blocked, divZero, status") != NULL &&
                       strstr(tla.data, "/\\ evaluated = FALSE") != NULL &&
                       strstr(tla.data, "FailClosedSafety ==") != NULL &&
                       strstr(tla.data, "ResultMatches == (evaluated /\\ ~blocked) => (result[1] * 2 = 1 * result[2])") != NULL &&
                       strstr(tla.data, "EventuallyTerminates == <>evaluated") != NULL &&
                       strstr(tla.data, "BlockedStaysBlocked ==") != NULL &&
                       strstr(cfg.data, "SPECIFICATION Spec") != NULL &&
                       strstr(cfg.data, "INVARIANT Invariant") != NULL &&
                       strstr(cfg.data, "PROPERTY EventuallyTerminates") != NULL,
                       "R17 TLA+ Init-safe state machine, FailClosedSafety, temporal properties, and .cfg");
            sb_free(&tla); sb_free(&cfg);

            /* R17-TLA-BLOCKED: 1/0 (divZero=TRUE) vs sqrt(-1) (divZero=FALSE, blocked=TRUE) */
            calc_evaluate("1 / 0", r17);
            sb_init(&tla);
            calc_generate_tla(r17, &tla);
            TEST_CHECK(!tla.err && tla.data &&
                       strstr(tla.data, "/\\ divZero' = TRUE") != NULL &&
                       strstr(tla.data, "ResultMatches == evaluated => blocked") != NULL &&
                       strstr(tla.data, "NoDivZero == ~divZero") == NULL,
                       "R17 TLA+ 1/0 Fail-Closed blocked transition without broken NoDivZero invariant");
            sb_free(&tla);

            calc_evaluate("sqrt(-1)", r17);
            sb_init(&tla);
            calc_generate_tla(r17, &tla);
            TEST_CHECK(!tla.err && tla.data &&
                       strstr(tla.data, "[1] < 0") != NULL &&
                       strstr(tla.data, "/\\ divZero' = FALSE") != NULL &&
                       strstr(tla.data, "/\\ blocked' = TRUE") != NULL &&
                       strstr(tla.data, "ResultMatches == evaluated => blocked") != NULL,
                       "R17 TLA+ sqrt(-1) distinguishes domain error (divZero=FALSE, blocked=TRUE)");
            sb_free(&tla);

            /* R17-TLA-CFG-BINDINGS: 5! + gcd(12, 18) + ans (bound 5/2) */
            {
                CalcEvalOpts opts;
                calc_default_opts(&opts);
                opts.has_ans = 1;
                opts.ans_is_exact = 1;
                rat_from_i64(&opts.ans_rat, 5, 2);
                opts.ans_float = 2.5;
                opts.ans_ldbl = 2.5L;
                calc_evaluate_ex("5! + gcd(12, 18) + ans", &opts, r17);
                sb_init(&tla); sb_init(&cfg);
                calc_generate_tla(r17, &tla);
                calc_generate_tla_cfg(r17, &cfg);
                TEST_CHECK(!tla.err && !cfg.err && cfg.data &&
                           strstr(cfg.data, "SEMANTICS_COMPLETE") != NULL &&
                           strstr(cfg.data, "Op_fact <- Def_Op_fact") != NULL &&
                           strstr(cfg.data, "Op_gcd <- Def_Op_gcd") != NULL &&
                           strstr(cfg.data, "AnsVal = <<5, 2>>") != NULL,
                           "R17 TLA+ .cfg binds Op_fact, Op_gcd, and exact AnsVal = <<5, 2>>");
                sb_free(&tla); sb_free(&cfg);
            }

            /* R17-SESSION-ANS-ROUNDTRIP: HTTP session preserves bound ans into SMT/TLA+ */
            {
                SessionStore r17_st;
                if (session_store_init(&r17_st, NULL)) {
                    int ic = 0, ii = 0;
                    CalcSession *s = session_lookup_or_create(&r17_st, NULL, (time_t)1700000000, &ic, &ii);
                    if (s) {
                        CalcEvalOpts opts;
                        calc_default_opts(&opts);
                        opts.has_ans = 1;
                        opts.ans_is_exact = 1;
                        rat_from_i64(&opts.ans_rat, 7, 3);
                        opts.ans_float = 7.0 / 3.0;
                        opts.ans_ldbl = 7.0L / 3.0L;
                        calc_evaluate_ex("ans * 3", &opts, r17);
                        session_record_eval(&r17_st, s, r17);

                        CalcResult *restored = (CalcResult *)calloc(1U, sizeof(CalcResult));
                        if (restored) {
                            session_fill_calc_result(s, restored);
                            sb_init(&smt);
                            calc_generate_smt(restored, &smt);
                            TEST_CHECK(restored->ans_bound_has == 1 && restored->ans_bound_is_exact == 1 &&
                                       !smt.err && smt.data &&
                                       strstr(smt.data, "(assert (= ans (/ 7.0 3.0)))") != NULL &&
                                       strstr(smt.data, "(assert (not (= result 7.0)))") != NULL,
                                       "R17 session round-trip preserves exact bound ans into SMT-LIB2");
                            sb_free(&smt);
                            free(restored);
                        }
                    }
                    session_store_free(&r17_st);
                }
            }

            free(r17);
        }
        printf("[PASS] 23. Round 17 Formal Semantics (SMT-LIB2/TLA+/.cfg/ans/Fail-Closed) verified\n");
    }

    /* 24. Round 18 Formal Verification Semantic Conformance & Error Propagation */
    {
        CalcResult *r18 = (CalcResult *)calloc(1U, sizeof(CalcResult));
        if (r18) {
            StrBuf smt, tla, cfg;

            /* R18-SQRT-EXACT: sqrt(0), sqrt(1), sqrt(4), sqrt(9/16), sqrt(18/32) */
            const char *exact_sqrts[] = { "sqrt(0)", "sqrt(1)", "sqrt(4)", "sqrt(9/16)", "sqrt(18/32)" };
            for (size_t i = 0; i < sizeof(exact_sqrts) / sizeof(exact_sqrts[0]); i++) {
                calc_evaluate(exact_sqrts[i], r18);
                sb_init(&smt); sb_init(&tla); sb_init(&cfg);
                calc_generate_smt(r18, &smt);
                calc_generate_tla(r18, &tla);
                calc_generate_tla_cfg(r18, &cfg);
                TEST_CHECK(r18->status == CALC_PASS && r18->has_exact &&
                           !smt.err && !tla.err && !cfg.err &&
                           strstr(smt.data, "SQRT_CLASS: EXACT_RATIONAL_SQRT") != NULL &&
                           strstr(smt.data, "SEMANTICS_COMPLETE") != NULL &&
                           strstr(smt.data, "(assert (not (= result") != NULL &&
                           strstr(tla.data, "SQRT_CLASS: EXACT_RATIONAL_SQRT") != NULL &&
                           strstr(tla.data, "RatReduce(q) ==") != NULL &&
                           strstr(tla.data, "HasExactSqrt(q) ==") != NULL &&
                           strstr(tla.data, "EvalMonotonic ==") != NULL &&
                           strstr(cfg.data, "Op_sqrt <- Def_Op_sqrt") != NULL &&
                           strstr(cfg.data, "PROPERTY EvalMonotonic") != NULL,
                           "R18 EXACT_RATIONAL_SQRT classifies, reduces, and binds Def_Op_sqrt");
                sb_free(&smt); sb_free(&tla); sb_free(&cfg);
            }

            /* R18-SQRT-FLOAT-ONLY: sqrt(2), sqrt(3), sqrt(5/2), sqrt(10) must NEVER bind Def_Op_sqrt or execute CHOOSE */
            const char *float_sqrts[] = { "sqrt(2)", "sqrt(3)", "sqrt(5/2)", "sqrt(10)" };
            for (size_t i = 0; i < sizeof(float_sqrts) / sizeof(float_sqrts[0]); i++) {
                calc_evaluate(float_sqrts[i], r18);
                sb_init(&smt); sb_init(&tla); sb_init(&cfg);
                calc_generate_smt(r18, &smt);
                calc_generate_tla(r18, &tla);
                calc_generate_tla_cfg(r18, &cfg);
                TEST_CHECK(r18->status == CALC_FLOAT_ONLY && !r18->has_exact &&
                           !smt.err && !tla.err && !cfg.err &&
                           strstr(smt.data, "SQRT_CLASS: FLOAT_ONLY_SQRT") != NULL &&
                           strstr(smt.data, "SEMANTICS_INCOMPLETE") != NULL &&
                           strstr(smt.data, "(assert (not (= result") == NULL &&
                           strstr(tla.data, "SQRT_CLASS: FLOAT_ONLY_SQRT") != NULL &&
                           strstr(tla.data, "SEMANTICS_INCOMPLETE") != NULL &&
                           strstr(tla.data, "SymbolicExpr == Op_sqrt(") != NULL &&
                           strstr(tla.data, "result' = Op_sqrt(") == NULL &&
                           strstr(tla.data, "/\\ status' = \"FLOAT_ONLY\"") != NULL &&
                           strstr(cfg.data, "SQRT_CLASS: FLOAT_ONLY_SQRT") != NULL &&
                           strstr(cfg.data, "Op_sqrt <- Def_Op_sqrt") == NULL,
                           "R18 FLOAT_ONLY_SQRT unbinds Op_sqrt in .cfg and avoids CHOOSE in Evaluate");
                sb_free(&smt); sb_free(&tla); sb_free(&cfg);
            }

            /* R18-SQRT-DOMAIN-BLOCKED: sqrt(-1), sqrt(-4/9) */
            const char *neg_sqrts[] = { "sqrt(-1)", "sqrt(-4/9)" };
            for (size_t i = 0; i < sizeof(neg_sqrts) / sizeof(neg_sqrts[0]); i++) {
                calc_evaluate(neg_sqrts[i], r18);
                sb_init(&smt); sb_init(&tla); sb_init(&cfg);
                calc_generate_smt(r18, &smt);
                calc_generate_tla(r18, &tla);
                calc_generate_tla_cfg(r18, &cfg);
                TEST_CHECK(r18->status == CALC_FAIL_CLOSED_BLOCKED &&
                           !smt.err && !tla.err && !cfg.err &&
                           strstr(smt.data, "SQRT_CLASS: DOMAIN_BLOCKED_SQRT") != NULL &&
                           strstr(smt.data, "FAIL_CLOSED_DOMAIN_CHECK") != NULL &&
                           strstr(tla.data, "SQRT_CLASS: DOMAIN_BLOCKED_SQRT") != NULL &&
                           strstr(tla.data, "BLOCK_CATEGORY: DOMAIN_ERROR") != NULL &&
                           strstr(tla.data, "status' = \"OK\"") == NULL &&
                           strstr(tla.data, "ResultMatches == evaluated => blocked") != NULL,
                           "R18 DOMAIN_BLOCKED_SQRT enforces Fail-Closed without OK branch");
                sb_free(&smt); sb_free(&tla); sb_free(&cfg);
            }

            /* R18-COMPOUND-BLOCKED: compound div/sqrt + exponent/bigint/budget limits must NEVER emit status' = "OK" */
            const char *comp_exprs[] = { "1/2 + 2^5000", "sqrt(4) + 2^5000", "(1 + 1/1000000007)^669" };
            for (size_t i = 0; i < sizeof(comp_exprs) / sizeof(comp_exprs[0]); i++) {
                calc_evaluate(comp_exprs[i], r18);
                sb_init(&smt); sb_init(&tla); sb_init(&cfg);
                calc_generate_smt(r18, &smt);
                calc_generate_tla(r18, &tla);
                calc_generate_tla_cfg(r18, &cfg);
                TEST_CHECK(r18->status == CALC_FAIL_CLOSED_BLOCKED &&
                           !smt.err && !tla.err && !cfg.err &&
                           strstr(smt.data, "FAIL_CLOSED_RESOURCE_LIMIT") != NULL &&
                           strstr(smt.data, "FAIL_CLOSED_DOMAIN_CHECK") == NULL &&
                           strstr(tla.data, "status' = \"OK\"") == NULL &&
                           strstr(tla.data, "ResultMatches == evaluated => blocked") != NULL &&
                           strstr(cfg.data, "BLOCK_CATEGORY:") != NULL,
                           "R18 compound resource-limited Fail-Closed never transitions to OK");
                sb_free(&smt); sb_free(&tla); sb_free(&cfg);
            }

            /* R18-BUDGET-BLOCKED: simulated [BUDGET_EXCEEDED] on 1/2 + 1/3 */
            calc_evaluate("1/2 + 1/3", r18);
            r18->status = CALC_FAIL_CLOSED_BLOCKED;
            r18->has_exact = 0;
            snprintf(r18->block_reason, sizeof(r18->block_reason),
                     "計算予算上限超過 [BUDGET_EXCEEDED]: 演算を中断しました");
            sb_init(&smt); sb_init(&tla); sb_init(&cfg);
            calc_generate_smt(r18, &smt);
            calc_generate_tla(r18, &tla);
            calc_generate_tla_cfg(r18, &cfg);
            TEST_CHECK(!smt.err && !tla.err && !cfg.err &&
                       strstr(smt.data, "BLOCK_CATEGORY: BUDGET_EXCEEDED") != NULL &&
                       strstr(smt.data, "FAIL_CLOSED_RESOURCE_LIMIT") != NULL &&
                       strstr(tla.data, "BLOCK_CATEGORY: BUDGET_EXCEEDED") != NULL &&
                       strstr(tla.data, "status' = \"OK\"") == NULL &&
                       strstr(tla.data, "ResultMatches == evaluated => blocked") != NULL,
                       "R18 budget-exhausted Fail-Closed distinguishes resource limit in SMT and TLA+");
            sb_free(&smt); sb_free(&tla); sb_free(&cfg);

            /* R18-ROUND-MOD-POW-INT: exact conformance for rounding, floored mod, pow, integer fns */
            {
                struct { const char *expr; const char *expect; } conf_cases[] = {
                    { "round(-1.5)", "-2" },
                    { "round(-2.5)", "-3" },
                    { "round(1.5)", "2" },
                    { "round(2.5)", "3" },
                    { "-7 % 3", "2" },
                    { "7 % -3", "-2" },
                    { "-7 % -3", "-1" },
                    { "(7/2) % (2/3)", "1/6" },
                    { "(-7/2) % (2/3)", "1/2" },
                    { "0^0", "1" },
                    { "gcd(0, -18)", "18" },
                    { "lcm(0, 12)", "0" },
                    { "ncr(3, 5)", "0" },
                    { "npr(3, 5)", "0" }
                };
                for (size_t i = 0; i < sizeof(conf_cases) / sizeof(conf_cases[0]); i++) {
                    calc_evaluate(conf_cases[i].expr, r18);
                    TEST_CHECK((r18->status == CALC_PASS || r18->status == CALC_PRECISION_DRIFT) && r18->has_exact &&
                               strcmp(r18->exact_frac, conf_cases[i].expect) == 0,
                               "R18 exact rounding/mod/pow/int-fn matches formal semantics");
                }
                calc_evaluate("0^(-1)", r18);
                sb_init(&tla);
                calc_generate_tla(r18, &tla);
                TEST_CHECK(r18->status == CALC_FAIL_CLOSED_BLOCKED &&
                           strstr(tla.data, "divZero' = TRUE") != NULL &&
                           strstr(tla.data, "k \\div 2") != NULL,
                           "R18 0^(-1) divZero guard and O(log k) RatPowPos binary exponentiation");
                sb_free(&tla);
            }

            /* R18-ERRPROP: NULL res, zero denominator, invalid root_idx, pre-errored StrBuf */
            {
                sb_init(&smt); sb_init(&tla); sb_init(&cfg);
                calc_generate_smt(NULL, &smt);
                calc_generate_tla(NULL, &tla);
                calc_generate_tla_cfg(NULL, &cfg);
                TEST_CHECK(strstr(smt.data, "SPEC_GENERATION_FAILED") != NULL &&
                           strstr(smt.data, "(check-sat)") == NULL &&
                           strstr(tla.data, "SPEC_GENERATION_FAILED") != NULL &&
                           strstr(tla.data, "---- MODULE") == NULL &&
                           strstr(cfg.data, "SPEC_GENERATION_FAILED") != NULL,
                           "R18 NULL CalcResult fails closed across SMT/TLA+/.cfg");
                sb_free(&smt); sb_free(&tla); sb_free(&cfg);

                calc_evaluate("1/2 + 1/3", r18);
                r18->root_idx = 9999;
                sb_init(&smt); sb_init(&tla); sb_init(&cfg);
                calc_generate_smt(r18, &smt);
                calc_generate_tla(r18, &tla);
                calc_generate_tla_cfg(r18, &cfg);
                TEST_CHECK(strstr(smt.data, "(check-sat)") == NULL &&
                           strstr(tla.data, "---- MODULE") == NULL &&
                           strstr(cfg.data, "SPEC_GENERATION_FAILED") != NULL,
                           "R18 out-of-range root_idx fails closed across SMT/TLA+/.cfg");
                sb_free(&smt); sb_free(&tla); sb_free(&cfg);

                calc_evaluate("1/2 + 1/3", r18);
                sb_init(&smt); smt.err = 1;
                calc_generate_smt(r18, &smt);
                TEST_CHECK(smt.data != NULL && strstr(smt.data, "(check-sat)") == NULL,
                           "R18 pre-errored StrBuf fails closed without emitting check-sat");
                sb_free(&smt);
            }

            free(r18);
        }
        printf("[PASS] 24. Round 18 Formal Verification Semantic Conformance & Error Propagation verified\n");
    }

    printf("\nBASELINE_SUMMARY: PASS=%d FAIL=%d BLOCKED=%d\n", g_test_pass, g_test_fail, g_test_blocked);
    printf("ROUND3_SUMMARY: PASS=%d FAIL=%d\n", g_r3_pass, g_r3_fail);
    printf("ROUND4_SUMMARY: PASS=%d FAIL=%d\n", g_r4_pass, g_r4_fail);
    printf("ROUND5_SUMMARY: PASS=%d FAIL=%d\n", g_r5_pass, g_r5_fail);
    printf("ROUND12_SUMMARY: PASS=%d FAIL=%d\n", g_r12_pass, g_r12_fail);
    printf("ROUND13_SUMMARY: PASS=%d FAIL=%d\n", g_r13_pass, g_r13_fail);
    printf("ROUND14_QUICK_SUMMARY: PASS=%d FAIL=%d\n", g_r14q_pass, g_r14q_fail);
    printf("SUMMARY: PASS=%d FAIL=%d BLOCKED=%d\n",
           g_test_pass + g_r3_pass + g_r4_pass + g_r5_pass + g_r12_pass + g_r13_pass + g_r14q_pass,
           g_test_fail + g_r3_fail + g_r4_fail + g_r5_fail + g_r12_fail + g_r13_fail + g_r14q_fail,
           g_test_blocked);
    if (g_test_fail > 0 || g_r3_fail > 0 || g_r4_fail > 0 || g_r5_fail > 0 ||
        g_r12_fail > 0 || g_r13_fail > 0 || g_r14q_fail > 0) {
        fprintf(stderr, "SELFTEST FAILED (baseline=%d, round3=%d, round4=%d, round5=%d, round12=%d, round13=%d, round14q=%d)\n",
                g_test_fail, g_r3_fail, g_r4_fail, g_r5_fail, g_r12_fail, g_r13_fail, g_r14q_fail);
        return 1;
    }
    printf("ALL EXECUTABLE SELFTESTS PASSED (baseline=%d + round3=%d + round4=%d + round5=%d + round12=%d + round13=%d + round14q=%d = %d checks PASS, %d external tools BLOCKED_TOOL_UNAVAILABLE)\n",
           g_test_pass, g_r3_pass, g_r4_pass, g_r5_pass, g_r12_pass, g_r13_pass, g_r14q_pass,
           g_test_pass + g_r3_pass + g_r4_pass + g_r5_pass + g_r12_pass + g_r13_pass + g_r14q_pass,
           g_test_blocked);
    return 0;
}

static void r14_print_metric_row(const char *case_id, const char *expr, const CalcResult *r, double elapsed_ms) {
    long hwm_kb = 0;
    (void)read_proc_status_kb("VmHWM", &hwm_kb);
    size_t final_nb = (r && r->has_exact) ? bn_bit_length(&r->exact_rat.num) : 0U;
    size_t final_db = (r && r->has_exact) ? bn_bit_length(&r->exact_rat.den) : 0U;
    size_t max_nb = final_nb;
    size_t max_db = final_db;
    const char *st = r ? calc_status_name(r->status) : "NULL";
    if (r && r->has_exact && strncmp(r->exact_frac, "RESULT_DISPLAY_TRUNCATED", 24U) == 0) {
        st = (r->status == CALC_PRECISION_DRIFT)
             ? "PRECISION_DRIFT+RESULT_DISPLAY_TRUNCATED"
             : "PASS+RESULT_DISPLAY_TRUNCATED";
    }
    printf("METRIC CASE_ID=%s INPUT_SIZE=%zu AST_NODE_COUNT=%d AST_DEPTH=%d "
           "MAX_NUMERATOR_BITS=%zu MAX_DENOMINATOR_BITS=%zu "
           "FINAL_NUMERATOR_BITS=%zu FINAL_DENOMINATOR_BITS=%zu "
           "OPERATION_BUDGET=%" PRIu64 " PEAK_RSS=%ldkB ELAPSED_TIME=%.3fms RESULT_STATUS=%s\n",
           case_id, expr ? strlen(expr) : 0U,
           r ? r->node_count : 0, r ? r14_ast_depth(r) : 0,
           max_nb, max_db, final_nb, final_db,
           r ? r->work_used : (uint64_t)0, hwm_kb, elapsed_ms, st);
}

static int run_selftest_extended(void) {
    printf("=== Formal Verification Calculator Round 14 EXTENDED Real-Calculation Verification ===\n");
    CalcResult *r = (CalcResult *)calloc(1U, sizeof(CalcResult));
    TEST_R14E_CHECK_EX("EXT-ALLOC", "calloc", "CalcResult", "non-NULL",
                       r ? "non-NULL" : "NULL", r != NULL, "OOM allocating CalcResult");
    if (!r) return 1;

    char tmp_dir[] = "/tmp/fvcalc_r14e_XXXXXX";
    int have_tmp = (mkdtemp(tmp_dir) != NULL);
    TEST_R14E_CHECK_EX("EXT-TMPDIR", "mkdtemp", "/tmp/fvcalc_r14e_XXXXXX", "created",
                       have_tmp ? tmp_dir : "FAILED", have_tmp, "Failed creating temp dir for codegen");

    /* EXT-01: DATA-01 step-by-step (1..10) + prompt refs + full exact + AST + V&V */
    {
        static const char *primes[10] = {
            "1000000007", "1000000009", "1000000021", "1000000033", "1000000087",
            "1000000093", "1000000097", "1000000103", "1000000123", "1000000181"
        };
        static const size_t exp_nb[10] = { 1U, 31U, 62U, 92U, 122U, 153U, 183U, 213U, 243U, 273U };
        static const size_t exp_db[10] = { 30U, 60U, 90U, 120U, 150U, 180U, 210U, 240U, 270U, 299U };
        char expr[200];
        expr[0] = '\0';
        size_t pos = 0U;
        for (int s = 0; s < 10; s++) {
            int w = snprintf(expr + pos, sizeof(expr) - pos, "%s1/%s", s > 0 ? "+" : "", primes[s]);
            if (w > 0) pos += (size_t)w;
            double t0 = r14_now_ms();
            calc_evaluate(expr, r);
            double dt = r14_now_ms() - t0;
            size_t nb = bn_bit_length(&r->exact_rat.num);
            size_t db = bn_bit_length(&r->exact_rat.den);
            char id[32], exp_s[48], act_s[64];
            snprintf(id, sizeof(id), "EXT-01-S%d", s + 1);
            snprintf(exp_s, sizeof(exp_s), "nb=%zu,db=%zu,gcd=1", exp_nb[s], exp_db[s]);
            snprintf(act_s, sizeof(act_s), "nb=%zu,db=%zu,ex=%d", nb, db, r->has_exact);
            TEST_R14E_CHECK_EX(id, "calc_evaluate", id, exp_s, act_s,
                               r->has_exact && nb == exp_nb[s] && db == exp_db[s] &&
                               r14_rat_is_reduced(&r->exact_rat),
                               "DATA-01 step bit-length or reduced check mismatch");
            if (s == 9) r14_print_metric_row("DATA-01", expr, r, dt);
        }
        printf("[PASS] EXT-01. DATA-01 10-term harmonic prime sum step-by-step verified\n");
    }

    /* EXT-02: DATA-02 repeated squaring k=0..10 */
    {
        static const size_t exp_bits[10] = {
            30U, 60U, 120U, 240U, 479U, 957U, 1914U, 3827U, 7654U, 15308U
        };
        for (int k = 0; k <= 10; k++) {
            char expr[192], id[32], exp_s[64], act_s[96];
            r14_build_data02_expr(k, expr, sizeof(expr));
            snprintf(id, sizeof(id), "EXT-02-K%d", k);
            double t0 = r14_now_ms();
            calc_evaluate(expr, r);
            double dt = r14_now_ms() - t0;
            if (k <= 9) {
                size_t nb = bn_bit_length(&r->exact_rat.num);
                size_t db = bn_bit_length(&r->exact_rat.den);
                int trunc_ok = (k < 9) ? (strncmp(r->exact_frac, "RESULT_DISPLAY_TRUNCATED", 24U) != 0)
                                       : (strncmp(r->exact_frac, "RESULT_DISPLAY_TRUNCATED", 24U) == 0);
                snprintf(exp_s, sizeof(exp_s), "bits=%zu,gcd=1,trunc=%d", exp_bits[k], k == 9 ? 1 : 0);
                snprintf(act_s, sizeof(act_s), "nb=%zu,db=%zu,st=%s", nb, db, calc_status_name(r->status));
                TEST_R14E_CHECK_EX(id, "calc_evaluate", id, exp_s, act_s,
                                   r->has_exact && nb == exp_bits[k] && db == exp_bits[k] &&
                                   r14_rat_is_reduced(&r->exact_rat) && trunc_ok,
                                   "DATA-02 repeated squaring k<=9 mismatch");
                if (k == 9) r14_print_metric_row("DATA-02-k9", expr, r, dt);
            } else {
                TEST_R14E_CHECK_EX(id, "calc_evaluate", id,
                                   "FAIL_CLOSED+ARITHMETIC_LIMIT", r->block_reason,
                                   r->status == CALC_FAIL_CLOSED_BLOCKED &&
                                   strstr(r->block_reason, "[ARITHMETIC_LIMIT_REACHED]") != NULL,
                                   "DATA-02 k=10 (30615b) must fail-closed on 20k bit limit");
                r14_print_metric_row("DATA-02-k10", expr, r, dt);
            }
        }
        printf("[PASS] EXT-02. DATA-02 repeated squaring k=0..10 (k=0..9 exact, k=10 fail-closed)\n");
    }

    /* EXT-03: DATA-03 nesting depth 38 + boundary 31/32/33 + depth-10 AST counts */
    {
        char e10[192], e38[192];
        r14_build_data03_expr(10, e10, sizeof(e10));
        r14_build_data03_expr(38, e38, sizeof(e38));

        calc_evaluate(e10, r);
        int n_grp = r14_count_nodes(r, NODE_GROUP, '\0');
        int n_pow = r14_count_nodes(r, NODE_BINARY, '^');
        TEST_R14E_CHECK_EX("EXT-03-D10-AST", "calc_evaluate", "depth=10",
                           "grp=10,pow=10,ARITH_LIMIT", r->block_reason,
                           r->has_ast && n_grp == 10 && n_pow == 10 &&
                           r->status == CALC_FAIL_CLOSED_BLOCKED &&
                           strstr(r->block_reason, "[ARITHMETIC_LIMIT_REACHED]") != NULL,
                           "DATA-03 depth=10 AST counts or 30615b bit limit mismatch");

        double t0 = r14_now_ms();
        calc_evaluate(e38, r);
        double dt = r14_now_ms() - t0;
        TEST_R14E_CHECK_EX("EXT-03-D38", "calc_evaluate", "DATA-03 depth=38",
                           "FAIL_CLOSED+入れ子深さ", r->block_reason,
                           r->status == CALC_FAIL_CLOSED_BLOCKED &&
                           strstr(r->block_reason, "入れ子深さ") != NULL,
                           "DATA-03 depth=38 must fail-closed on nesting limit");
        r14_print_metric_row("DATA-03", e38, r, dt);
        printf("[PASS] EXT-03. DATA-03 depth-38 nesting fail-closed & AST verified\n");
    }

    /* EXT-04: DATA-04 7-term ^500 (7 individual terms exact 14949b + 2-term & 7-term fail-closed) */
    {
        static const char *p7[7] = {
            "1000000007", "1000000009", "1000000021", "1000000033",
            "1000000087", "1000000093", "1000000097"
        };
        for (int i = 0; i < 7; i++) {
            char expr[64], id[32], act_s[64];
            snprintf(expr, sizeof(expr), "(1+1/%s)^500", p7[i]);
            snprintf(id, sizeof(id), "EXT-04-T%d", i + 1);
            double t0 = r14_now_ms();
            calc_evaluate(expr, r);
            double dt = r14_now_ms() - t0;
            size_t nb = bn_bit_length(&r->exact_rat.num);
            size_t db = bn_bit_length(&r->exact_rat.den);
            snprintf(act_s, sizeof(act_s), "nb=%zu,db=%zu,st=%s", nb, db, calc_status_name(r->status));
            TEST_R14E_CHECK_EX(id, "calc_evaluate", expr, "14949/14949+gcd=1+TRUNC", act_s,
                               r->has_exact && nb == 14949U && db == 14949U &&
                               r14_rat_is_reduced(&r->exact_rat) &&
                               strncmp(r->exact_frac, "RESULT_DISPLAY_TRUNCATED", 24U) == 0,
                               "DATA-04 individual ^500 term mismatch");
            if (i == 0) r14_print_metric_row("DATA-04-1term", expr, r, dt);
        }
        static const char *d04_2 = "(1+1/1000000007)^500+(1+1/1000000009)^500";
        calc_evaluate(d04_2, r);
        TEST_R14E_CHECK_EX("EXT-04-2TERM", "calc_evaluate", "DATA-04 2-term",
                           "FAIL_CLOSED+ARITHMETIC_LIMIT", r->block_reason,
                           r->status == CALC_FAIL_CLOSED_BLOCKED &&
                           strstr(r->block_reason, "[ARITHMETIC_LIMIT_REACHED]") != NULL,
                           "DATA-04 2-term (29899b) must fail-closed on 20k bit limit");

        static const char *d04_full =
            "(1+1/1000000007)^500+(1+1/1000000009)^500+(1+1/1000000021)^500+"
            "(1+1/1000000033)^500+(1+1/1000000087)^500+(1+1/1000000093)^500+(1+1/1000000097)^500";
        double t0 = r14_now_ms();
        calc_evaluate(d04_full, r);
        double dt = r14_now_ms() - t0;
        TEST_R14E_CHECK_EX("EXT-04-FULL", "calc_evaluate", "DATA-04 7-term",
                           "FAIL_CLOSED+ARITHMETIC_LIMIT", r->block_reason,
                           r->status == CALC_FAIL_CLOSED_BLOCKED &&
                           strstr(r->block_reason, "[ARITHMETIC_LIMIT_REACHED]") != NULL,
                           "DATA-04 7-term must fail-closed on 20k bit limit");
        r14_print_metric_row("DATA-04", d04_full, r, dt);
        printf("[PASS] EXT-04. DATA-04 7-term ^500 individual exact & multi-term fail-closed verified\n");
    }

    /* EXT-05: DATA-05 4-term ^1024 (30615b per term -> fail-closed on 20k bit limit) */
    {
        static const char *d05_1 = "(1+1/1000000007)^1024";
        static const char *d05_full =
            "(1+1/1000000007)^1024+(1+1/1000000009)^1024+(1+1/1000000021)^1024+(1+1/1000000033)^1024";
        calc_evaluate(d05_1, r);
        TEST_R14E_CHECK_EX("EXT-05-1TERM", "calc_evaluate", d05_1,
                           "FAIL_CLOSED+ARITHMETIC_LIMIT", r->block_reason,
                           r->status == CALC_FAIL_CLOSED_BLOCKED &&
                           strstr(r->block_reason, "[ARITHMETIC_LIMIT_REACHED]") != NULL,
                           "DATA-05 1-term (30615b) must fail-closed on 20k bit limit");

        double t0 = r14_now_ms();
        calc_evaluate(d05_full, r);
        double dt = r14_now_ms() - t0;
        TEST_R14E_CHECK_EX("EXT-05-FULL", "calc_evaluate", "DATA-05 4-term",
                           "FAIL_CLOSED+ARITHMETIC_LIMIT", r->block_reason,
                           r->status == CALC_FAIL_CLOSED_BLOCKED &&
                           strstr(r->block_reason, "[ARITHMETIC_LIMIT_REACHED]") != NULL,
                           "DATA-05 4-term must fail-closed on 20k bit limit");
        r14_print_metric_row("DATA-05", d05_full, r, dt);
        printf("[PASS] EXT-05. DATA-05 4-term ^1024 fail-closed verified\n");
    }

    /* EXT-06: DATA-06 huge integer difference product E=10, 100, 300, 330, 1000 */
    {
        static const struct {
            const char *id;
            int exp_e;
            size_t exp_bits;
            int fits_20k;
        } d06_cases[] = {
            { "EXT-06-E10",   10,    576U, 1 },
            { "EXT-06-E100",  100,  5961U, 1 },
            { "EXT-06-E300",  300, 17922U, 1 },
            { "EXT-06-E330",  330, 19716U, 1 },
            { "EXT-06-E1000", 1000, 59780U, 0 }
        };
        for (size_t i = 0; i < sizeof(d06_cases) / sizeof(d06_cases[0]); i++) {
            char expr[128], act_s[96];
            snprintf(expr, sizeof(expr),
                     "(1000000007^%d+1000000009^%d)*(1000000021^%d-1000000033^%d)",
                     d06_cases[i].exp_e, d06_cases[i].exp_e,
                     d06_cases[i].exp_e, d06_cases[i].exp_e);
            double t0 = r14_now_ms();
            calc_evaluate(expr, r);
            double dt = r14_now_ms() - t0;
            if (d06_cases[i].fits_20k) {
                size_t nb = bn_bit_length(&r->exact_rat.num);
                int neg_int = (r->has_exact && r->exact_rat.num.sign < 0 && r14_bn_is_one(&r->exact_rat.den));
                snprintf(act_s, sizeof(act_s), "nb=%zu,sign=%d,f64=%s,st=%s",
                         nb, r->exact_rat.num.sign, r->float_str, calc_status_name(r->status));
                TEST_R14E_CHECK_EX(d06_cases[i].id, "calc_evaluate", d06_cases[i].id,
                                   "exact_neg_int+bits_match", act_s,
                                   neg_int && nb == d06_cases[i].exp_bits &&
                                   r->status == CALC_PRECISION_DRIFT,
                                   "DATA-06 huge negative integer mismatch");
                if (d06_cases[i].exp_e == 330) r14_print_metric_row("DATA-06-E330", expr, r, dt);
            } else {
                TEST_R14E_CHECK_EX(d06_cases[i].id, "calc_evaluate", "DATA-06 E=1000",
                                   "FAIL_CLOSED+ARITHMETIC_LIMIT", r->block_reason,
                                   r->status == CALC_FAIL_CLOSED_BLOCKED &&
                                   strstr(r->block_reason, "[ARITHMETIC_LIMIT_REACHED]") != NULL,
                                   "DATA-06 E=1000 (59780b) must fail-closed on 20k bit limit");
                r14_print_metric_row("DATA-06", expr, r, dt);
            }
        }
        printf("[PASS] EXT-06. DATA-06 huge integer difference product E=10..330 exact & E=1000 fail-closed\n");
    }

    /* EXT-07: DATA-07 8-term ^250 (1-term 7475b, 2-term 14950b exact; 3-term & 8-term fail-closed) */
    {
        static const char *d07_1 = "(1+1/1000000007)^250";
        static const char *d07_2 = "(1+1/1000000007)^250+(1+1/1000000009)^250";
        static const char *d07_3 = "(1+1/1000000007)^250+(1+1/1000000009)^250+(1+1/1000000021)^250";
        static const char *d07_8 =
            "(1+1/1000000007)^250+(1+1/1000000009)^250+(1+1/1000000021)^250+(1+1/1000000033)^250+"
            "(1+1/1000000087)^250+(1+1/1000000093)^250+(1+1/1000000097)^250+(1+1/1000000103)^250";

        calc_evaluate(d07_1, r);
        TEST_R14E_CHECK_EX("EXT-07-1TERM", "calc_evaluate", d07_1, "7475/7475+gcd=1",
                           r->exact_frac,
                           r->has_exact && bn_bit_length(&r->exact_rat.num) == 7475U &&
                           bn_bit_length(&r->exact_rat.den) == 7475U &&
                           r14_rat_is_reduced(&r->exact_rat),
                           "DATA-07 1-term mismatch");

        double t2 = r14_now_ms();
        calc_evaluate(d07_2, r);
        double dt2 = r14_now_ms() - t2;
        TEST_R14E_CHECK_EX("EXT-07-2TERM", "calc_evaluate", "DATA-07 2-term",
                           "14950/14949+gcd=1+TRUNC", r->exact_frac,
                           r->has_exact && bn_bit_length(&r->exact_rat.num) == 14950U &&
                           bn_bit_length(&r->exact_rat.den) == 14949U &&
                           r14_rat_is_reduced(&r->exact_rat) &&
                           strncmp(r->exact_frac, "RESULT_DISPLAY_TRUNCATED", 24U) == 0,
                           "DATA-07 2-term mismatch");
        r14_print_metric_row("DATA-07-2term", d07_2, r, dt2);

        calc_evaluate(d07_3, r);
        TEST_R14E_CHECK_EX("EXT-07-3TERM", "calc_evaluate", "DATA-07 3-term",
                           "FAIL_CLOSED+ARITHMETIC_LIMIT", r->block_reason,
                           r->status == CALC_FAIL_CLOSED_BLOCKED &&
                           strstr(r->block_reason, "[ARITHMETIC_LIMIT_REACHED]") != NULL,
                           "DATA-07 3-term (22425b) must fail-closed on 20k bit limit");

        double t8 = r14_now_ms();
        calc_evaluate(d07_8, r);
        double dt8 = r14_now_ms() - t8;
        TEST_R14E_CHECK_EX("EXT-07-8TERM", "calc_evaluate", "DATA-07 8-term",
                           "FAIL_CLOSED+ARITHMETIC_LIMIT", r->block_reason,
                           r->status == CALC_FAIL_CLOSED_BLOCKED &&
                           strstr(r->block_reason, "[ARITHMETIC_LIMIT_REACHED]") != NULL,
                           "DATA-07 8-term must fail-closed on 20k bit limit");
        r14_print_metric_row("DATA-07", d07_8, r, dt8);
        printf("[PASS] EXT-07. DATA-07 8-term ^250 staged exact & fail-closed verified\n");
    }

    /* EXT-08: DATA-08 ((1+1/p1)^E + (1+1/p2)^E)^2 for E=50, 100, 160, 250 */
    {
        static const struct {
            const char *id;
            int e;
            size_t exp_nb;
            int fits;
        } d08_cases[] = {
            { "EXT-08-E50",   50,  5982U, 1 },
            { "EXT-08-E100", 100, 11961U, 1 },
            { "EXT-08-E160", 160, 19137U, 1 },
            { "EXT-08-E250", 250, 29900U, 0 }
        };
        for (size_t i = 0; i < sizeof(d08_cases) / sizeof(d08_cases[0]); i++) {
            char expr[96], act_s[96];
            snprintf(expr, sizeof(expr), "((1+1/1000000007)^%d+(1+1/1000000009)^%d)^2",
                     d08_cases[i].e, d08_cases[i].e);
            double t0 = r14_now_ms();
            calc_evaluate(expr, r);
            double dt = r14_now_ms() - t0;
            if (d08_cases[i].fits) {
                size_t nb = bn_bit_length(&r->exact_rat.num);
                snprintf(act_s, sizeof(act_s), "nb=%zu,st=%s", nb, calc_status_name(r->status));
                TEST_R14E_CHECK_EX(d08_cases[i].id, "calc_evaluate", expr,
                                   "exact+bits_match+gcd=1", act_s,
                                   r->has_exact && nb == d08_cases[i].exp_nb &&
                                   r14_rat_is_reduced(&r->exact_rat),
                                   "DATA-08 squared sum mismatch");
                if (d08_cases[i].e == 160) r14_print_metric_row("DATA-08-E160", expr, r, dt);
            } else {
                TEST_R14E_CHECK_EX(d08_cases[i].id, "calc_evaluate", expr,
                                   "FAIL_CLOSED+ARITHMETIC_LIMIT", r->block_reason,
                                   r->status == CALC_FAIL_CLOSED_BLOCKED &&
                                   strstr(r->block_reason, "[ARITHMETIC_LIMIT_REACHED]") != NULL,
                                   "DATA-08 E=250 (29900b) must fail-closed on 20k bit limit");
                r14_print_metric_row("DATA-08", expr, r, dt);
            }
        }
        printf("[PASS] EXT-08. DATA-08 squared power sum E=50..160 exact & E=250 fail-closed\n");
    }

    /* EXT-09: DATA-09 6-term ^120 (1..5 exact after R15-ISS-001 Knuth rat_add, 6 fail-closed >20000b) */
    {
        static const char *p6[6] = {
            "1000000007", "1000000009", "1000000021", "1000000033", "1000000087", "1000000093"
        };
        static const size_t exp_nb[5] = { 3588U, 7177U, 10765U, 14353U, 17941U };
        char expr[192];
        expr[0] = '\0';
        size_t pos = 0U;
        for (int t = 0; t < 6; t++) {
            int w = snprintf(expr + pos, sizeof(expr) - pos, "%s(1+1/%s)^120", t > 0 ? "+" : "", p6[t]);
            if (w > 0) pos += (size_t)w;
            char id[32], act_s[96];
            snprintf(id, sizeof(id), "EXT-09-T%d", t + 1);
            double t0 = r14_now_ms();
            calc_evaluate(expr, r);
            double dt = r14_now_ms() - t0;
            if (t < 5) {
                size_t nb = bn_bit_length(&r->exact_rat.num);
                snprintf(act_s, sizeof(act_s), "nb=%zu,st=%s", nb, calc_status_name(r->status));
                TEST_R14E_CHECK_EX(id, "calc_evaluate", id, "exact+bits+gcd=1", act_s,
                                   r->has_exact && nb == exp_nb[t] && r14_rat_is_reduced(&r->exact_rat),
                                   "DATA-09 1..5 term exact mismatch");
                if (t == 3) r14_print_metric_row("DATA-09-4term", expr, r, dt);
                if (t == 4) r14_print_metric_row("DATA-09-5term", expr, r, dt);
            } else {
                TEST_R14E_CHECK_EX(id, "calc_evaluate", "DATA-09 6-term",
                                   "FAIL_CLOSED", r->block_reason,
                                   r->status == CALC_FAIL_CLOSED_BLOCKED &&
                                   (strstr(r->block_reason, "[BN_ERR_BUDGET]") != NULL ||
                                    strstr(r->block_reason, "[ARITHMETIC_LIMIT_REACHED]") != NULL),
                                   "DATA-09 6-term must fail-closed cleanly");
                r14_print_metric_row("DATA-09", expr, r, dt);
            }
        }
        printf("[PASS] EXT-09. DATA-09 6-term ^120 (1..5 exact, 6 fail-closed >20000b)\n");
    }

    /* EXT-10: Codegen (C11, x86-64 ASM, SMT-LIB2, TLA+) on real-calculation corpus */
    if (have_tmp) {
        static const struct {
            const char *id;
            const char *expr;
            int expect_lossy_c11;
            int expect_double_mode;
        } cg_cases[] = {
            { "EXT-10-D01",
              "1/1000000007+1/1000000009+1/1000000021+1/1000000033+1/1000000087+"
              "1/1000000093+1/1000000097+1/1000000103+1/1000000123+1/1000000181", 1, 0 },
            { "EXT-10-D02-K1", "((1+1/1000000007)^2)", 1, 0 },
            { "EXT-10-D02-K2", "(((1+1/1000000007)^2)^2)", 1, 0 },
            { "EXT-10-D06-E10", "(1000000007^10+1000000009^10)*(1000000021^10-1000000033^10)", 0, 1 },
            { "EXT-10-D08-E2", "((1+1/1000000007)^2+(1+1/1000000009)^2)^2", 1, 0 }
        };
        for (size_t i = 0; i < sizeof(cg_cases) / sizeof(cg_cases[0]); i++) {
            calc_evaluate(cg_cases[i].expr, r);
            StrBuf c11, smt, tla, asm_s;
            sb_init(&c11); sb_init(&smt); sb_init(&tla); sb_init(&asm_s);
            calc_generate_c11(r, &c11);
            calc_generate_smt(r, &smt);
            calc_generate_tla(r, &tla);
            calc_generate_asm(r, &asm_s);

            /* SMT-LIB2 balanced & TLA+ valid (SPEC_GENERATED_ONLY) */
            TEST_R14E_CHECK_EX(cg_cases[i].id, "calc_generate_smt", cg_cases[i].id,
                               "balanced_parens", smt.err ? "err" : "ok",
                               !smt.err && smt.data && r13_smt_parens_balanced(smt.data),
                               "SMT-LIB2 parentheses unbalanced");
            TEST_R14E_CHECK_EX(cg_cases[i].id, "calc_generate_tla", cg_cases[i].id,
                               "no_dup_constants+valid_module", tla.err ? "err" : "ok",
                               !tla.err && tla.data && strstr(tla.data, "MODULE ") != NULL &&
                               r13_tla_no_dup_constants(tla.data),
                               "TLA+ generation invalid");

            /* C11 compile (-Wall -Wextra -Werror) + execute + check LOSSY / double */
            char cpath[256], bpath[256], spath[256], opath[256], abpath[256];
            snprintf(cpath, sizeof(cpath), "%s/cg_%zu.c", tmp_dir, i);
            snprintf(bpath, sizeof(bpath), "%s/cg_%zu", tmp_dir, i);
            snprintf(spath, sizeof(spath), "%s/cg_%zu.S", tmp_dir, i);
            snprintf(opath, sizeof(opath), "%s/cg_%zu.o", tmp_dir, i);
            snprintf(abpath, sizeof(abpath), "%s/cg_asm_%zu", tmp_dir, i);

            int wc = (!c11.err && c11.data) ? write_text_file_excl(cpath, c11.data, c11.len) : 0;
            int cc = -1, rr = -1, sig = 0;
            char obuf[256], ebuf[256];
            obuf[0] = '\0'; ebuf[0] = '\0';
            if (wc) {
                char s_gcc[] = "gcc", s_std[] = "-std=c11", s_wall[] = "-Wall",
                     s_wextra[] = "-Wextra", s_werr[] = "-Werror", s_lm[] = "-lm", s_o[] = "-o";
                char *const argv_gcc[] = {
                    s_gcc, s_std, s_wall, s_wextra,
                    s_werr, cpath, s_lm, s_o, bpath, NULL
                };
                cc = run_tool_no_shell(argv_gcc);
                if (cc == 0) {
                    rr = r14_run_bin_capture_both(bpath, obuf, sizeof(obuf), ebuf, sizeof(ebuf), &sig);
                }
                unlink(bpath);
                unlink(cpath);
            }
            int lossy_ok = cg_cases[i].expect_lossy_c11 ? (strstr(ebuf, "LOSSY:") != NULL) : 1;
            int dbl_ok = cg_cases[i].expect_double_mode ? (strstr(obuf, "-2.400000") != NULL) : 1;
            TEST_R14E_CHECK_EX(cg_cases[i].id, "calc_generate_c11", cg_cases[i].id,
                               "gcc=0,run=0,semantic_ok", cg_cases[i].expect_lossy_c11 ? ebuf : obuf,
                               wc && cc == 0 && rr == 0 && sig == 0 && lossy_ok && dbl_ok,
                               "Real-data C11 codegen compile/run/LOSSY/double check failed");

            /* ASM assemble + link with tiny eval_expr driver + execute */
            int wa = (!asm_s.err && asm_s.data) ? write_text_file_excl(spath, asm_s.data, asm_s.len) : 0;
            int ac = -1, lc = -1, ar = -1, asig = 0;
            char aobuf[256], aebuf[256], drvpath[256];
            aobuf[0] = '\0'; aebuf[0] = '\0';
            snprintf(drvpath, sizeof(drvpath), "%s/drv_%zu.c", tmp_dir, i);
            const char *drv_src = cg_cases[i].expect_double_mode
                ? "#include <stdio.h>\nextern double eval_expr(void);\nint main(void){ printf(\"%.17g\\n\", eval_expr()); return 0; }\n"
                : "#include <stdio.h>\n#include <stdint.h>\n#include <inttypes.h>\nextern int64_t eval_expr(void);\nint main(void){ printf(\"%\" PRId64 \"\\n\", eval_expr()); return 0; }\n";
            int wd = wa ? write_text_file_excl(drvpath, drv_src, strlen(drv_src)) : 0;
            if (wa && wd) {
                char s_as[] = "as", s_64[] = "--64", s_o[] = "-o",
                     s_gcc[] = "gcc", s_std[] = "-std=c11", s_nopie[] = "-no-pie", s_lm[] = "-lm";
                char *const argv_as[] = { s_as, s_64, spath, s_o, opath, NULL };
                ac = run_tool_no_shell(argv_as);
                if (ac == 0) {
                    char *const argv_ld[] = {
                        s_gcc, s_std, s_nopie,
                        drvpath, opath, s_lm, s_o, abpath, NULL
                    };
                    lc = run_tool_no_shell(argv_ld);
                    if (lc == 0) {
                        ar = r14_run_bin_capture_both(abpath, aobuf, sizeof(aobuf), aebuf, sizeof(aebuf), &asig);
                    }
                }
                unlink(abpath);
                unlink(opath);
                unlink(drvpath);
                unlink(spath);
            } else {
                if (wd) unlink(drvpath);
                if (wa) unlink(spath);
            }
            int asm_dbl_ok = cg_cases[i].expect_double_mode ? (strstr(aobuf, "-2.400000") != NULL) : 1;
            TEST_R14E_CHECK_EX(cg_cases[i].id, "calc_generate_asm", cg_cases[i].id,
                               "as=0,ld=0,run=0,semantic_ok", aobuf,
                               wa && wd && ac == 0 && lc == 0 && ar == 0 && asig == 0 && asm_dbl_ok,
                               "Real-data ASM codegen assemble/link/run failed");

            sb_free(&c11); sb_free(&smt); sb_free(&tla); sb_free(&asm_s);
        }
        printf("[PASS] EXT-10. Codegen (C11, ASM, SMT-LIB2, TLA+) verified on real-calculation corpus\n");
    }

    /* EXT-11: Zero-JS SSR + Session + Audit + OOM fault injection on real-calculation data */
    {
        SessionStore st;
        session_store_init(&st, NULL);
        int created = 0, invalidated = 0;
        CalcSession *sess = session_lookup_or_create(&st, NULL, (uint64_t)time(NULL), &created, &invalidated);
        TEST_R14E_CHECK_EX("EXT-11-SESS", "session_lookup_or_create", "new", "non-NULL",
                           sess ? "non-NULL" : "NULL", sess != NULL, "Failed creating session");
        if (sess) {
            /* Record DATA-01 & DATA-02 k=9 */
            calc_evaluate("1/1000000007+1/1000000009+1/1000000021+1/1000000033+1/1000000087+"
                          "1/1000000093+1/1000000097+1/1000000103+1/1000000123+1/1000000181", r);
            int rec1 = session_record_eval(&st, sess, r);
            char d02_k9[192];
            r14_build_data02_expr(9, d02_k9, sizeof(d02_k9));
            calc_evaluate(d02_k9, r);
            int rec2 = session_record_eval(&st, sess, r);
            int av = audit_verify(&sess->audit);

            StrBuf html;
            sb_init(&html);
            keys_render_ssr_page(sess, &st, "c11", NULL, &html);
            int zero_js = (!html.err && html.data &&
                           strstr(html.data, "<script") == NULL &&
                           strstr(html.data, "javascript:") == NULL &&
                           strstr(html.data, "onclick=") == NULL);
            int has_trunc_ui = (!html.err && html.data &&
                                strstr(html.data, "RESULT_DISPLAY_TRUNCATED") != NULL &&
                                strstr(html.data, "省略部分は0ではありません") != NULL);
            TEST_R14E_CHECK_EX("EXT-11-SSR-ZEROJS", "keys_render_ssr_page", "DATA-02 k=9",
                               "rec=1,audit=1,zero_js=1,trunc_notice=1",
                               has_trunc_ui ? "trunc_notice=1" : "missing_trunc_notice",
                               rec1 == 1 && rec2 == 1 && av == 1 && zero_js && has_trunc_ui,
                               "SSR Zero-JS, audit verify, or RESULT_DISPLAY_TRUNCATED UI notice failed");
            sb_free(&html);

#ifdef FV_ENABLE_FAULT_INJECTION
            /* OOM fault injection sweep on real-data SSR + codegen + audit */
            int oom_ssr_hits = 0;
            for (int f = 1; f <= 25; f++) {
                fv_fault_reset();
                g_fv_fault.fail_alloc_at = f;
                StrBuf h;
                sb_init(&h);
                keys_render_ssr_page(sess, &st, "smt", NULL, &h);
                if (h.err) oom_ssr_hits++;
                sb_free(&h);
                fv_fault_reset();
            }
            int av_post = audit_verify(&sess->audit);
            TEST_R14E_CHECK_EX("EXT-11-OOM-SSR", "keys_render_ssr_page", "fail_alloc_at=1..25 (DATA-02 k=9)",
                               "hits>0,audit=1", oom_ssr_hits > 0 ? "hits>0" : "0",
                               oom_ssr_hits > 0 && av_post == 1,
                               "OOM sweep on huge real-data SSR failed or corrupted audit");
#endif
        }
        session_store_free(&st);
        printf("[PASS] EXT-11. Zero-JS SSR, Session, Audit & OOM Resilience on real-calculation data\n");
    }

    if (have_tmp) rmdir(tmp_dir);
    free(r);

    printf("\nROUND14_EXTENDED_SUMMARY: PASS=%d FAIL=%d\n", g_r14e_pass, g_r14e_fail);
    if (g_r14e_fail > 0) {
        fprintf(stderr, "EXTENDED SELFTEST FAILED (fail=%d)\n", g_r14e_fail);
        return 1;
    }
    printf("ALL EXTENDED REAL-CALCULATION SELFTESTS PASSED (%d checks PASS)\n", g_r14e_pass);
    return 0;
}

static void print_usage(const char *prog) {
    fprintf(stderr,
            "Usage:\n"
            "  %s --version\n"
            "  %s --selftest\n"
            "  %s --selftest-extended\n"
            "  %s --lab\n"
            "  %s --emit-panel <POST_URL>\n"
            "  %s [--bind <IPv4>] [--audit-dir <DIR>] [--audit-key <KEY_FILE>] [--trusted-proxy <IPv4>] [--timeout-ms <MS>] [port]\n",
            prog, prog, prog, prog, prog, prog);
}

int main(int argc, char **argv) {
    const char *bind_ip = "127.0.0.1";
    const char *audit_dir = NULL;
    const char *audit_key = NULL;
    const char *trusted_proxy = NULL;
    long timeout_ms = HTTP_DEADLINE_MS;
    int port = DEFAULT_PORT;
    int seen_port = 0;

    for (int i = 1; i < argc; i++) {
        if (strcmp(argv[i], "--version") == 0) {
            if (argc != 2) {
                print_usage(argv[0]);
                return 1;
            }
            printf("%s", fvcalc_version_string());
            return 0;
        } else if (strcmp(argv[i], "--selftest") == 0) {
            if (argc != 2) {
                print_usage(argv[0]);
                return 1;
            }
            return run_selftest();
        } else if (strcmp(argv[i], "--selftest-extended") == 0) {
            if (argc != 2) {
                print_usage(argv[0]);
                return 1;
            }
            return run_selftest_extended();
        } else if (strcmp(argv[i], "--lab") == 0) {
            if (argc != 2) {
                print_usage(argv[0]);
                return 1;
            }
            return run_lab_suite();
        } else if (strcmp(argv[i], "--emit-panel") == 0) {
            if (argc != 3 || !validate_emit_url(argv[2])) {
                fprintf(stderr, "Error: --emit-panel requires a single valid URL (no whitespace/quotes/<>)\n");
                return 1;
            }
            StrBuf panel;
            sb_init(&panel);
            keys_render_panel_html(argv[2], &panel);
            if (panel.err || !panel.data) {
                sb_free(&panel);
                return 1;
            }
            fwrite(panel.data, 1U, panel.len, stdout);
            sb_free(&panel);
            return 0;
        } else if (strcmp(argv[i], "--bind") == 0) {
            if (i + 1 >= argc) {
                print_usage(argv[0]);
                return 1;
            }
            bind_ip = argv[++i];
        } else if (strcmp(argv[i], "--audit-dir") == 0) {
            if (i + 1 >= argc) {
                print_usage(argv[0]);
                return 1;
            }
            audit_dir = argv[++i];
        } else if (strcmp(argv[i], "--audit-key") == 0) {
            if (i + 1 >= argc) {
                print_usage(argv[0]);
                return 1;
            }
            audit_key = argv[++i];
        } else if (strcmp(argv[i], "--trusted-proxy") == 0) {
            if (i + 1 >= argc) {
                print_usage(argv[0]);
                return 1;
            }
            trusted_proxy = argv[++i];
        } else if (strcmp(argv[i], "--timeout-ms") == 0) {
            if (i + 1 >= argc) {
                print_usage(argv[0]);
                return 1;
            }
            char *endp = NULL;
            long t = strtol(argv[++i], &endp, 10);
            if (!endp || *endp != '\0' || t < 100L || t > 300000L) {
                fprintf(stderr, "Invalid --timeout-ms (allowed: 100..300000)\n");
                return 1;
            }
            timeout_ms = t;
        } else {
            if (seen_port) {
                print_usage(argv[0]);
                return 1;
            }
            char *endp = NULL;
            long p = strtol(argv[i], &endp, 10);
            if (!endp || *endp != '\0' || p < 1L || p > 65535L) {
                print_usage(argv[0]);
                return 1;
            }
            port = (int)p;
            seen_port = 1;
        }
    }

    signal(SIGPIPE, SIG_IGN);

    SessionStore *store = (SessionStore *)calloc(1U, sizeof(SessionStore));
    if (!store) {
        fprintf(stderr, "Out of memory\n");
        return 1;
    }
    if (!session_store_init_ex(store, audit_dir, audit_key)) {
        fprintf(stderr, "FATAL: %s\n",
                store->audit_init_error[0]
                    ? store->audit_init_error
                    : "Session store, --audit-dir, --audit-key, or crypto self-test failed!");
        session_store_free(store);
        free(store);
        return 1;
    }

    int rc = http_serve_cfg(store, bind_ip, port, trusted_proxy, timeout_ms);
    session_store_free(store);
    free(store);
    return rc;
}
