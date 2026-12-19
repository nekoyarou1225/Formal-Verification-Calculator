/*
 * SPDX-License-Identifier: MIT
 * Copyright (c) 2026 neko
 * 本ソフトウェアは現状のまま(AS IS)提供され、いかなる保証もありません。
 * 利用は自己責任で、作者(neko)は、法的に有効な範囲で、利用により生じた損害について責任を負いません。
 * 既知の制限は今後のアップデートで修正・改善する予定ですが、確約ではありません。
 */
#ifndef CALC_H
#define CALC_H

#include "bignum.h"
#include "consts.h"
#include <stddef.h>
#include <stdint.h>

#define CALC_MAX_INPUT_LEN  200
#define CALC_MAX_NUM_DIGITS 120
#define CALC_MAX_EXPONENT   4096
#define CALC_MAX_NESTING    32
#define CALC_MAX_TOKENS     320
#define CALC_MAX_NODES      512
#define CALC_MAX_CALL_ARGS  8

typedef struct {
    char *data;
    size_t len;
    size_t cap;
    int err;
} StrBuf;

void sb_init(StrBuf *sb);
void sb_free(StrBuf *sb);
void sb_append_n(StrBuf *sb, const char *s, size_t n);
void sb_append(StrBuf *sb, const char *s);
void sb_printf(StrBuf *sb, const char *fmt, ...);
void sb_append_html(StrBuf *sb, const char *s);

#ifdef FV_ENABLE_FAULT_INJECTION
void *fv_fi_malloc(size_t sz);
void *fv_fi_realloc(void *ptr, size_t sz);
void *fv_fi_calloc(size_t n, size_t sz);
#endif

typedef enum {
    ANGLE_RAD = 0,
    ANGLE_DEG = 1
} AngleMode;

typedef enum {
    FMT_NORMAL = 0,
    FMT_SCI    = 1,
    FMT_ENG    = 2
} DisplayFmt;

typedef enum {
    NODE_LITERAL = 0,
    NODE_IDENT,
    NODE_GROUP,
    NODE_UNARY,
    NODE_POSTFIX,
    NODE_BINARY,
    NODE_CALL
} AstNodeKind;

typedef struct {
    AstNodeKind kind;
    char op;
    int is_implicit;
    char raw[160];
    int left;
    int right;
    int args[CALC_MAX_CALL_ARGS];
    int arg_count;
    int pos;
    int has_rat;
    int is_float_only;
    char rat_label[96];
} AstNode;

typedef enum {
    CALC_PASS = 0,
    CALC_PRECISION_DRIFT = 1,
    CALC_FAIL_CLOSED_BLOCKED = 2,
    CALC_FLOAT_ONLY = 3
} CalcStatus;

typedef struct {
    AngleMode angle_mode;
    DisplayFmt disp_fmt;
    int disp_prec; /* 6, 10, 15, or 17 */
    int has_ans;
    int ans_is_exact;
    BigRat ans_rat;
    double ans_float;
    long double ans_ldbl;
} CalcEvalOpts;

typedef struct {
    char expr[CALC_MAX_INPUT_LEN + 64];
    AngleMode angle_mode;
    DisplayFmt disp_fmt;
    int disp_prec;
    int is_conversion;
    char convert_summary[256];

    AstNode nodes[CALC_MAX_NODES];
    int node_count;
    int root_idx;
    int has_ast;

    int has_exact;
    int used_measured_const;
    BigRat exact_rat;
    char exact_frac[7000];
    RatDecimalInfo exact_dec;

    int ans_bound_has;
    int ans_bound_is_exact;
    BigRat ans_bound_rat;
    double ans_bound_float;

    int has_float;
    double float_val;
    long double ldbl_val;
    char float_str[64];
    char float_disp_str[64];
    char ldbl_str[64];

    char diff_str[64];
    char diff_note[256];
    uint64_t work_used;

    CalcStatus status;
    char block_reason[512];
    int error_pos;
    int error_len;

    char ast_tree[16384];
} CalcResult;

const char *calc_status_name(CalcStatus st);
void calc_format_float64(double v, char *buf, size_t cap);
void calc_format_ldouble(long double v, char *buf, size_t cap);
void calc_format_display(double v, DisplayFmt fmt, int prec, char *buf, size_t cap);
void calc_default_opts(CalcEvalOpts *opts);

void calc_evaluate(const char *expr, CalcResult *out);
void calc_evaluate_ex(const char *expr, const CalcEvalOpts *opts, CalcResult *out);

void calc_generate_smt(const CalcResult *res, StrBuf *sb);
void calc_generate_tla(const CalcResult *res, StrBuf *sb);
void calc_generate_tla_cfg(const CalcResult *res, StrBuf *sb);
void calc_generate_c11(const CalcResult *res, StrBuf *sb);
void calc_generate_asm(const CalcResult *res, StrBuf *sb);

#endif /* CALC_H */
