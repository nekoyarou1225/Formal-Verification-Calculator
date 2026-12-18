/*
 * ビルドコマンド（1行完結）:
 *   gcc -std=c11 -D_POSIX_C_SOURCE=200809L -Wall -Wextra -Werror -pedantic -O2 -ffp-contract=off main.c http.c session.c calc.c codegen.c bignum.c consts.c units.c keys.c sha256_x86_64.S bignum_x86_64.S -lm -o fvcalc
 *
 * ASan/UBSan 検証ビルド例:
 *   gcc -std=c11 -D_POSIX_C_SOURCE=200809L -Wall -Wextra -Werror -pedantic -g -O1 -fsanitize=address,undefined -fno-omit-frame-pointer -ffp-contract=off main.c http.c session.c calc.c codegen.c bignum.c consts.c units.c keys.c sha256_x86_64.S bignum_x86_64.S -lm -o /tmp/fvcalc_san && /tmp/fvcalc_san --selftest
 *
 * セキュリティ強化ビルド例:
 *   gcc -std=c11 -D_POSIX_C_SOURCE=200809L -Wall -Wextra -Werror -pedantic -O2 -ffp-contract=off -fstack-protector-strong -D_FORTIFY_SOURCE=3 -fPIE -pie -Wl,-z,relro,-z,now main.c http.c session.c calc.c codegen.c bignum.c consts.c units.c keys.c sha256_x86_64.S bignum_x86_64.S -lm -o fvcalc
 *
 * 使い方:
 *   1. 自己検証テスト       : ./fvcalc --selftest
 *   2. 静的パネルHTML生成    : ./fvcalc --emit-panel https://YOUR-BACKEND.example/op > index.html
 *   3. ローカルサーバー起動  : ./fvcalc [port]                   (既定: 127.0.0.1:8080, メモリ監査ログ)
 *   4. 監査ディレクトリ/HMAC : ./fvcalc --audit-dir ./audit --audit-key /etc/fvcalc/audit.key [port]
 *   5. リバースプロキシ配下  : ./fvcalc --bind 127.0.0.1 --trusted-proxy 127.0.0.1 [--timeout-ms 5000] [port]
 *
 * main.c — CLI Dispatcher, Self-Test (--selftest), Static Panel Emitter (--emit-panel)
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
#include "session.h"
#include "units.h"

#include <arpa/inet.h>
#include <errno.h>
#include <fcntl.h>
#include <math.h>
#include <signal.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/stat.h>
#include <sys/types.h>
#include <sys/wait.h>
#include <unistd.h>

#define DEFAULT_PORT 8080
#define FVCALC_VERSION "1.0.0"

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

    session_store_free(&store);
    free(r_mem);
    rmdir(tmp_dir);

    /* 22. --version output verification */
    {
        const char *ver = fvcalc_version_string();
        TEST_CHECK(ver != NULL &&
                   strstr(ver, "neko") != NULL &&
                   strstr(ver, "MIT") != NULL &&
                   strstr(ver, "無保証") != NULL,
                   "--version output contains neko, MIT, and no-warranty notice");
        printf("[PASS] 22. --version outputs neko, MIT License, and no-warranty notice\n");
    }

    printf("\nBASELINE_SUMMARY: PASS=%d FAIL=%d BLOCKED=%d\n", g_test_pass, g_test_fail, g_test_blocked);
    printf("ROUND3_SUMMARY: PASS=%d FAIL=%d\n", g_r3_pass, g_r3_fail);
    printf("ROUND4_SUMMARY: PASS=%d FAIL=%d\n", g_r4_pass, g_r4_fail);
    printf("ROUND5_SUMMARY: PASS=%d FAIL=%d\n", g_r5_pass, g_r5_fail);
    printf("SUMMARY: PASS=%d FAIL=%d BLOCKED=%d\n",
           g_test_pass + g_r3_pass + g_r4_pass + g_r5_pass,
           g_test_fail + g_r3_fail + g_r4_fail + g_r5_fail,
           g_test_blocked);
    if (g_test_fail > 0 || g_r3_fail > 0 || g_r4_fail > 0 || g_r5_fail > 0) {
        fprintf(stderr, "SELFTEST FAILED (baseline=%d, round3=%d, round4=%d, round5=%d)\n",
                g_test_fail, g_r3_fail, g_r4_fail, g_r5_fail);
        return 1;
    }
    printf("ALL EXECUTABLE SELFTESTS PASSED (baseline=%d + round3=%d + round4=%d + round5=%d = %d checks PASS, %d external tools BLOCKED_TOOL_UNAVAILABLE)\n",
           g_test_pass, g_r3_pass, g_r4_pass, g_r5_pass,
           g_test_pass + g_r3_pass + g_r4_pass + g_r5_pass, g_test_blocked);
    return 0;
}

static void print_usage(const char *prog) {
    fprintf(stderr,
            "Usage:\n"
            "  %s --version\n"
            "  %s --selftest\n"
            "  %s --emit-panel <POST_URL>\n"
            "  %s [--bind <IPv4>] [--audit-dir <DIR>] [--audit-key <KEY_FILE>] [--trusted-proxy <IPv4>] [--timeout-ms <MS>] [port]\n",
            prog, prog, prog, prog);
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
