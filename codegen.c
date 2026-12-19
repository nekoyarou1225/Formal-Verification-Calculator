/*
 * SPDX-License-Identifier: MIT
 * Copyright (c) 2026 neko
 * 本ソフトウェアは現状のまま(AS IS)提供され、いかなる保証もありません。
 * 利用は自己責任で、作者(neko)は、法的に有効な範囲で、利用により生じた損害について責任を負いません。
 * 既知の制限は今後のアップデートで修正・改善する予定ですが、確約ではありません。
 */
#include "calc.h"
#include <math.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>

/* =========================================================================
 * AST Analysis Helpers for Code Generation
 * ========================================================================= */
typedef struct {
    int uses_ans;
    int uses_float_only;
    int uses_floor;
    int uses_ceil;
    int uses_round;
    int uses_trunc;
    int uses_abs;
    int uses_sign;
    int uses_min;
    int uses_max;
    int uses_gcd;
    int uses_lcm;
    int uses_fact;
    int uses_ncr;
    int uses_npr;
    int uses_pct;
    int uses_sqrt;
    int uses_pow;
    int uses_mod;
    int uses_div;
    int uses_trig_deg;
    int uses_tan_deg;
    int uses_rad_conv;
    int uses_deg_conv;
    int uses_ln;
    int uses_log10;
    int uses_log2;
    int uses_logbase;
    int uses_asin;
    int uses_acos;
    int uses_acosh;
    int uses_atanh;
    int uses_pi;
    int uses_e;
    int uses_tau;
    int uses_hbar;
    int uses_uninterp_pow;
    int scale_digits;
} AstFeatures;

static int count_decimal_places(const char *raw) {
    const char *dot = strchr(raw, '.');
    if (!dot) return 0;
    int n = 0;
    for (const char *p = dot + 1; *p >= '0' && *p <= '9'; p++) {
        n++;
    }
    return n;
}

static int node_is_exact_int_literal(const CalcResult *res, int idx, long *out_val) {
    if (idx < 0 || idx >= res->node_count) return 0;
    const AstNode *n = &res->nodes[idx];
    if (n->kind == NODE_GROUP) return node_is_exact_int_literal(res, n->left, out_val);
    if (n->kind == NODE_UNARY) {
        long v = 0;
        if (!node_is_exact_int_literal(res, n->left, &v)) return 0;
        *out_val = (n->op == '-') ? -v : v;
        return 1;
    }
    if (n->kind == NODE_LITERAL) {
        if (strchr(n->raw, '.') || strchr(n->raw, 'e') || strchr(n->raw, 'E')) return 0;
        char *endp = NULL;
        long v = strtol(n->raw, &endp, 10);
        if (endp && *endp == '\0') {
            *out_val = v;
            return 1;
        }
    }
    return 0;
}

static void scan_ast_features(const CalcResult *res, int idx, AstFeatures *f) {
    if (idx < 0 || idx >= res->node_count) return;
    const AstNode *n = &res->nodes[idx];
    if (n->is_float_only) f->uses_float_only = 1;

    switch (n->kind) {
        case NODE_LITERAL: {
            int dp = count_decimal_places(n->raw);
            if (dp > f->scale_digits) f->scale_digits = dp;
            break;
        }
        case NODE_IDENT:
            if (strcmp(n->raw, "ans") == 0) f->uses_ans = 1;
            else if (strcmp(n->raw, "pi") == 0) { f->uses_pi = 1; f->uses_float_only = 1; }
            else if (strcmp(n->raw, "e") == 0) { f->uses_e = 1; f->uses_float_only = 1; }
            else if (strcmp(n->raw, "tau") == 0) { f->uses_tau = 1; f->uses_float_only = 1; }
            else if (strcmp(n->raw, "hbar") == 0) { f->uses_hbar = 1; f->uses_float_only = 1; }
            break;
        case NODE_GROUP:
        case NODE_UNARY:
            scan_ast_features(res, n->left, f);
            break;
        case NODE_POSTFIX:
            f->uses_fact = 1;
            scan_ast_features(res, n->left, f);
            break;
        case NODE_BINARY:
            if (n->op == '/') f->uses_div = 1;
            else if (n->op == '%') f->uses_mod = 1;
            else if (n->op == '^') {
                f->uses_pow = 1;
                long ev = 0;
                if (!node_is_exact_int_literal(res, n->right, &ev) || ev < -32L || ev > 32L) {
                    f->uses_uninterp_pow = 1;
                }
            }
            scan_ast_features(res, n->left, f);
            scan_ast_features(res, n->right, f);
            break;
        case NODE_CALL: {
            const char *fn = n->raw;
            if (strcmp(fn, "abs") == 0) f->uses_abs = 1;
            else if (strcmp(fn, "sign") == 0) f->uses_sign = 1;
            else if (strcmp(fn, "floor") == 0) f->uses_floor = 1;
            else if (strcmp(fn, "ceil") == 0) f->uses_ceil = 1;
            else if (strcmp(fn, "round") == 0) f->uses_round = 1;
            else if (strcmp(fn, "trunc") == 0) f->uses_trunc = 1;
            else if (strcmp(fn, "min") == 0) f->uses_min = 1;
            else if (strcmp(fn, "max") == 0) f->uses_max = 1;
            else if (strcmp(fn, "gcd") == 0) f->uses_gcd = 1;
            else if (strcmp(fn, "lcm") == 0) f->uses_lcm = 1;
            else if (strcmp(fn, "fact") == 0) f->uses_fact = 1;
            else if (strcmp(fn, "ncr") == 0) f->uses_ncr = 1;
            else if (strcmp(fn, "npr") == 0) f->uses_npr = 1;
            else if (strcmp(fn, "pct") == 0) f->uses_pct = 1;
            else if (strcmp(fn, "sqrt") == 0) f->uses_sqrt = 1;
            else {
                f->uses_float_only = 1;
                if (strcmp(fn, "ln") == 0) f->uses_ln = 1;
                else if (strcmp(fn, "log10") == 0) f->uses_log10 = 1;
                else if (strcmp(fn, "log2") == 0) f->uses_log2 = 1;
                else if (strcmp(fn, "log") == 0) {
                    if (n->arg_count == 1) f->uses_log10 = 1;
                    else f->uses_logbase = 1;
                } else if (strcmp(fn, "asin") == 0) f->uses_asin = 1;
                else if (strcmp(fn, "acos") == 0) f->uses_acos = 1;
                else if (strcmp(fn, "acosh") == 0) f->uses_acosh = 1;
                else if (strcmp(fn, "atanh") == 0) f->uses_atanh = 1;
                else if (strcmp(fn, "deg") == 0) f->uses_deg_conv = 1;
                else if (strcmp(fn, "rad") == 0) f->uses_rad_conv = 1;

                if (res->angle_mode == ANGLE_DEG) {
                    if (strcmp(fn, "sin") == 0 || strcmp(fn, "cos") == 0 || strcmp(fn, "tan") == 0) {
                        f->uses_trig_deg = 1;
                        f->uses_rad_conv = 1;
                        if (strcmp(fn, "tan") == 0) f->uses_tan_deg = 1;
                    } else if (strcmp(fn, "asin") == 0 || strcmp(fn, "acos") == 0 ||
                               strcmp(fn, "atan") == 0 || strcmp(fn, "atan2") == 0) {
                        f->uses_trig_deg = 1;
                        f->uses_deg_conv = 1;
                    }
                }
            }
            for (int k = 0; k < n->arg_count; k++) {
                scan_ast_features(res, n->args[k], f);
            }
            break;
        }
    }
}

/* =========================================================================
 * Comment Sanitizer & Fail-Closed StrBuf Reset Helper
 * ========================================================================= */
static void sb_append_comment_safe(StrBuf *sb, const char *s, int escape_c_close) {
    if (!s) return;
    for (const char *p = s; *p; p++) {
        unsigned char c = (unsigned char)*p;
        if (c == '\r' || c == '\n' || c == '\t') {
            sb_append(sb, " ");
        } else if (escape_c_close && c == '*' && p[1] == '/') {
            sb_append(sb, "* /");
            p++;
        } else if (c >= 0x20U) {
            char ch[2] = { (char)c, '\0' };
            sb_append(sb, ch);
        }
    }
}

static void sb_set_fail_closed_spec(StrBuf *sb, const char *msg) {
    sb_free(sb);
    sb_init(sb);
    sb_append(sb, msg);
    sb->err = 1;
}

/* =========================================================================
 * Small Constant Exact Integer Evaluator (for exact power exponent folding)
 * ========================================================================= */
static int ast_try_eval_small_int(const CalcResult *res, int idx, long *out_val, int depth) {
    if (!res || idx < 0 || idx >= res->node_count || depth > 32) return 0;
    const AstNode *n = &res->nodes[idx];
    if (n->kind == NODE_GROUP) return ast_try_eval_small_int(res, n->left, out_val, depth + 1);
    if (n->kind == NODE_UNARY) {
        long v = 0;
        if (!ast_try_eval_small_int(res, n->left, &v, depth + 1)) return 0;
        if (n->op == '-') {
            if (v < -100000L || v > 100000L) return 0;
            *out_val = -v;
        } else {
            *out_val = v;
        }
        return 1;
    }
    if (n->kind == NODE_LITERAL) {
        if (strchr(n->raw, '.') || strchr(n->raw, 'e') || strchr(n->raw, 'E')) return 0;
        char *endp = NULL;
        long v = strtol(n->raw, &endp, 10);
        if (endp && *endp == '\0' && v >= -100000L && v <= 100000L) {
            *out_val = v;
            return 1;
        }
        return 0;
    }
    if (n->kind == NODE_BINARY) {
        long a = 0, b = 0;
        if (!ast_try_eval_small_int(res, n->left, &a, depth + 1)) return 0;
        if (!ast_try_eval_small_int(res, n->right, &b, depth + 1)) return 0;
        if (n->op == '+') {
            long r = a + b;
            if (r < -100000L || r > 100000L) return 0;
            *out_val = r;
            return 1;
        }
        if (n->op == '-') {
            long r = a - b;
            if (r < -100000L || r > 100000L) return 0;
            *out_val = r;
            return 1;
        }
        if (n->op == '*') {
            if (a < -10000L || a > 10000L || b < -10000L || b > 10000L) return 0;
            long r = a * b;
            if (r < -100000L || r > 100000L) return 0;
            *out_val = r;
            return 1;
        }
        if (n->op == '^') {
            if (b < 0 || b > 16 || a < -256 || a > 256) return 0;
            long r = 1;
            for (long k = 0; k < b; k++) {
                r *= a;
                if (r < -100000L || r > 100000L) return 0;
            }
            *out_val = r;
            return 1;
        }
    }
    return 0;
}

/* =========================================================================
 * SMT-LIB2 Generator (External Z3 / cvc5 Solver)
 * ========================================================================= */
static int smt_append_rat(StrBuf *sb, const BigRat *r) {
    if (!sb || !r || bn_is_zero(&r->den)) return 0;
    char num_s[7000], den_s[7000];
    if (bn_to_dec_str(&r->num, num_s, sizeof(num_s)) != BN_OK ||
        bn_to_dec_str(&r->den, den_s, sizeof(den_s)) != BN_OK) {
        return 0;
    }
    if (den_s[0] == '-' || strcmp(den_s, "0") == 0) return 0;
    int is_neg = (num_s[0] == '-');
    const char *abs_num = is_neg ? num_s + 1 : num_s;
    int is_int = (strcmp(den_s, "1") == 0);

    if (is_neg) sb_append(sb, "(- ");
    if (is_int) {
        sb_printf(sb, "%s.0", abs_num);
    } else {
        sb_printf(sb, "(/ %s.0 %s.0)", abs_num, den_s);
    }
    if (is_neg) sb_append(sb, ")");
    return !sb->err;
}

typedef struct {
    StrBuf decls;
    StrBuf asserts;
    int sqrt_counter;
    int pow_counter;
    int exp_counter;
    int emitted_funcs[64];
    int emitted_consts[8];
    unsigned helper_mask; /* bit0:fact, bit1:iabs/gcd, bit2:lcm, bit3:ncr, bit4:npr */
    int has_uninterp;
    int conv_failed;
    char fail_reason[160];
} SmtCtx;

static void smt_mark_conv_fail(SmtCtx *ctx, const char *reason) {
    if (!ctx->conv_failed) {
        ctx->conv_failed = 1;
        snprintf(ctx->fail_reason, sizeof(ctx->fail_reason), "%s",
                 reason ? reason : "rational conversion failure");
    }
}

static void smt_ensure_helper_fact(SmtCtx *ctx) {
    if (ctx->helper_mask & 1U) return;
    ctx->helper_mask |= 1U;
    sb_append(&ctx->decls,
              "(define-fun-rec fv_fact_int ((n Int)) Int "
              "(ite (<= n 1) 1 (* n (fv_fact_int (- n 1)))))\n");
}

static void smt_ensure_helper_gcd(SmtCtx *ctx) {
    if (ctx->helper_mask & 2U) return;
    ctx->helper_mask |= 2U;
    sb_append(&ctx->decls,
              "(define-fun fv_iabs ((x Int)) Int (ite (< x 0) (- x) x))\n"
              "(define-fun-rec fv_gcd_pos ((a Int) (b Int)) Int "
              "(ite (= b 0) a (fv_gcd_pos b (mod a b))))\n"
              "(define-fun fv_gcd_int ((a Int) (b Int)) Int "
              "(fv_gcd_pos (fv_iabs a) (fv_iabs b)))\n");
}

static void smt_ensure_helper_lcm(SmtCtx *ctx) {
    if (ctx->helper_mask & 4U) return;
    smt_ensure_helper_gcd(ctx);
    ctx->helper_mask |= 4U;
    sb_append(&ctx->decls,
              "(define-fun fv_lcm_int ((a Int) (b Int)) Int "
              "(ite (or (= a 0) (= b 0)) 0 "
              "(div (* (fv_iabs a) (fv_iabs b)) (fv_gcd_int a b))))\n");
}

static void smt_ensure_helper_ncr(SmtCtx *ctx) {
    if (ctx->helper_mask & 8U) return;
    smt_ensure_helper_fact(ctx);
    ctx->helper_mask |= 8U;
    sb_append(&ctx->decls,
              "(define-fun fv_ncr_int ((n Int) (k Int)) Int "
              "(ite (or (< k 0) (> k n)) 0 "
              "(div (fv_fact_int n) (* (fv_fact_int k) (fv_fact_int (- n k))))))\n");
}

static void smt_ensure_helper_npr(SmtCtx *ctx) {
    if (ctx->helper_mask & 16U) return;
    smt_ensure_helper_fact(ctx);
    ctx->helper_mask |= 16U;
    sb_append(&ctx->decls,
              "(define-fun fv_npr_int ((n Int) (k Int)) Int "
              "(ite (or (< k 0) (> k n)) 0 "
              "(div (fv_fact_int n) (fv_fact_int (- n k)))))\n");
}

static void smt_emit_uninterp_decl(SmtCtx *ctx, const char *name, int argc) {
    static const char *const k_uninterp[] = {
        "sin", "cos", "tan", "asin", "acos", "atan", "atan2",
        "sinh", "cosh", "tanh", "asinh", "acosh", "atanh",
        "exp", "expm1", "ln", "log10", "log2", "log", "log_base",
        "cbrt", "hypot", "deg", "rad",
        "gcd", "lcm", "fact", "ncr", "npr", "pow"
    };
    ctx->has_uninterp = 1;
    int idx = -1;
    for (size_t i = 0; i < sizeof(k_uninterp) / sizeof(k_uninterp[0]); i++) {
        if (strcmp(k_uninterp[i], name) == 0) { idx = (int)i; break; }
    }
    if (idx >= 0) {
        if (ctx->emitted_funcs[idx]) return;
        ctx->emitted_funcs[idx] = 1;
    }
    sb_printf(&ctx->decls, "(declare-fun fv_%s (", name);
    for (int i = 0; i < argc; i++) {
        sb_append(&ctx->decls, i == 0 ? "Real" : " Real");
    }
    sb_append(&ctx->decls, ") Real) ;; 未解釈: ソルバーは近似の意味を持たない\n");
}

/* Emit exact binary-exponentiation power (|ev| <= 256) using O(log |ev|) Real constants */
static void smt_emit_binary_pow(SmtCtx *ctx, const char *base_smt, long ev, StrBuf *out) {
    if (ev == 0L) {
        sb_append(out, "1.0");
        return;
    }
    int is_neg = (ev < 0L);
    unsigned long ae = (unsigned long)(is_neg ? -ev : ev);
    if (is_neg) {
        sb_printf(&ctx->asserts, "(assert (distinct %s 0.0))\n", base_smt);
    }
    if (ae == 1UL) {
        if (is_neg) sb_printf(out, "(/ 1.0 %s)", base_smt);
        else sb_append(out, base_smt);
        return;
    }
    int pid = ctx->pow_counter++;
    int highest_bit = 0;
    for (unsigned long tmp = ae; tmp > 1UL; tmp >>= 1) highest_bit++;

    sb_printf(&ctx->decls, "(declare-const _pow_%d_b0 Real)\n", pid);
    sb_printf(&ctx->asserts, "(assert (= _pow_%d_b0 %s))\n", pid, base_smt);
    for (int b = 1; b <= highest_bit; b++) {
        sb_printf(&ctx->decls, "(declare-const _pow_%d_b%d Real)\n", pid, b);
        sb_printf(&ctx->asserts, "(assert (= _pow_%d_b%d (* _pow_%d_b%d _pow_%d_b%d)))\n",
                  pid, b, pid, b - 1, pid, b - 1);
    }

    int set_bits = 0;
    for (int b = 0; b <= highest_bit; b++) {
        if ((ae >> b) & 1UL) set_bits++;
    }

    if (is_neg) sb_append(out, "(/ 1.0 ");
    if (set_bits == 1) {
        sb_printf(out, "_pow_%d_b%d", pid, highest_bit);
    } else {
        sb_append(out, "(*");
        for (int b = 0; b <= highest_bit; b++) {
            if ((ae >> b) & 1UL) sb_printf(out, " _pow_%d_b%d", pid, b);
        }
        sb_append(out, ")");
    }
    if (is_neg) sb_append(out, ")");
}

static void smt_emit_node(const CalcResult *res, int idx, SmtCtx *ctx, StrBuf *out) {
    if (ctx->conv_failed || idx < 0 || idx >= res->node_count) {
        smt_mark_conv_fail(ctx, "invalid AST node index");
        return;
    }
    const AstNode *n = &res->nodes[idx];
    switch (n->kind) {
        case NODE_LITERAL: {
            BigRat r;
            if (rat_from_sci_literal(&r, n->raw, strlen(n->raw)) != BN_OK ||
                !smt_append_rat(out, &r)) {
                smt_mark_conv_fail(ctx, "literal rational conversion failed");
                return;
            }
            break;
        }
        case NODE_IDENT: {
            if (strcmp(n->raw, "ans") == 0) {
                if (!ctx->emitted_consts[0]) {
                    ctx->emitted_consts[0] = 1;
                    if (res->ans_bound_has && res->ans_bound_is_exact) {
                        StrBuf ans_smt;
                        sb_init(&ans_smt);
                        if (!smt_append_rat(&ans_smt, &res->ans_bound_rat)) {
                            sb_free(&ans_smt);
                            smt_mark_conv_fail(ctx, "bound ans rational conversion failed");
                            return;
                        }
                        sb_append(&ctx->decls,
                                  "(declare-const ans Real) ;; セッション前回厳密値に束縛\n");
                        sb_printf(&ctx->asserts, "(assert (= ans %s))\n", ans_smt.data);
                        sb_free(&ans_smt);
                    } else if (!res->ans_bound_has) {
                        sb_append(&ctx->decls,
                                  "(declare-const ans Real) ;; セッション未計算既定値 (ans = 0) に束縛\n");
                        sb_append(&ctx->asserts, "(assert (= ans 0.0))\n");
                    } else {
                        ctx->has_uninterp = 1;
                        sb_append(&ctx->decls,
                                  "(declare-const ans Real) ;; 未拘束: 前回ansがFLOAT_ONLYのため厳密値なし\n");
                    }
                }
                sb_append(out, "ans");
                break;
            }
            const PhysConst *c = consts_find(n->raw, strlen(n->raw));
            if (!c) {
                smt_mark_conv_fail(ctx, "unknown identifier in AST");
                return;
            }
            if (c->kind != CONST_MATH_FLOAT) {
                BigRat cr;
                if (!consts_get_exact_rat(c, &cr) || !smt_append_rat(out, &cr)) {
                    smt_mark_conv_fail(ctx, "physical constant rational conversion failed");
                    return;
                }
                break;
            }
            ctx->has_uninterp = 1;
            int cid = 1;
            if (strcmp(n->raw, "pi") == 0) cid = 1;
            else if (strcmp(n->raw, "e") == 0) cid = 2;
            else if (strcmp(n->raw, "tau") == 0) cid = 3;
            else if (strcmp(n->raw, "hbar") == 0) cid = 4;
            if (!ctx->emitted_consts[cid]) {
                ctx->emitted_consts[cid] = 1;
                sb_printf(&ctx->decls,
                          "(declare-const %s Real) ;; 未解釈定数: 無理数のためソルバーは厳密値を持たない\n",
                          n->raw);
            }
            sb_append(out, n->raw);
            break;
        }
        case NODE_GROUP:
            smt_emit_node(res, n->left, ctx, out);
            break;
        case NODE_UNARY:
            if (n->op == '-') {
                sb_append(out, "(- ");
                smt_emit_node(res, n->left, ctx, out);
                sb_append(out, ")");
            } else {
                smt_emit_node(res, n->left, ctx, out);
            }
            break;
        case NODE_POSTFIX: {
            StrBuf arg;
            sb_init(&arg);
            smt_emit_node(res, n->left, ctx, &arg);
            if (!ctx->conv_failed && !arg.err) {
                smt_ensure_helper_fact(ctx);
                sb_printf(&ctx->asserts, "(assert (= %s (to_real (to_int %s))))\n", arg.data, arg.data);
                sb_printf(&ctx->asserts, "(assert (>= (to_int %s) 0))\n", arg.data);
                sb_printf(&ctx->asserts, "(assert (<= (to_int %s) 1000))\n", arg.data);
                sb_printf(out, "(to_real (fv_fact_int (to_int %s)))", arg.data);
            }
            sb_free(&arg);
            break;
        }
        case NODE_BINARY: {
            StrBuf l, r;
            sb_init(&l);
            sb_init(&r);
            smt_emit_node(res, n->left, ctx, &l);
            smt_emit_node(res, n->right, ctx, &r);
            if (ctx->conv_failed || l.err || r.err) {
                sb_free(&l);
                sb_free(&r);
                return;
            }
            if (n->op == '+' || n->op == '-' || n->op == '*') {
                sb_printf(out, "(%c %s %s)", n->op, l.data, r.data);
            } else if (n->op == '/') {
                sb_printf(&ctx->asserts, "(assert (distinct %s 0.0))\n", r.data);
                sb_printf(out, "(/ %s %s)", l.data, r.data);
            } else if (n->op == '%') {
                sb_printf(&ctx->asserts, "(assert (distinct %s 0.0))\n", r.data);
                sb_printf(out, "(- %s (* %s (to_real (to_int (/ %s %s)))))",
                          l.data, r.data, l.data, r.data);
            } else if (n->op == '^') {
                long ev = 0;
                long lit_ev = 0;
                int is_lit = node_is_exact_int_literal(res, n->right, &lit_ev);
                if (ast_try_eval_small_int(res, n->right, &ev, 0) && ev >= -256L && ev <= 256L) {
                    if (!is_lit) {
                        int eid = ctx->exp_counter++;
                        sb_printf(&ctx->decls, "(declare-const _exp_%d Real)\n", eid);
                        sb_printf(&ctx->asserts, "(assert (= _exp_%d %s))\n", eid, r.data);
                        if (ev < 0L) {
                            sb_printf(&ctx->asserts, "(assert (= _exp_%d (- %ld.0)))\n", eid, -ev);
                        } else {
                            sb_printf(&ctx->asserts, "(assert (= _exp_%d %ld.0))\n", eid, ev);
                        }
                    }
                    smt_emit_binary_pow(ctx, l.data, ev, out);
                } else {
                    smt_emit_uninterp_decl(ctx, "pow", 2);
                    sb_printf(out, "(fv_pow %s %s)", l.data, r.data);
                }
            }
            sb_free(&l);
            sb_free(&r);
            break;
        }
        case NODE_CALL: {
            const char *fn = n->raw;
            StrBuf args[CALC_MAX_CALL_ARGS];
            for (int k = 0; k < n->arg_count; k++) {
                sb_init(&args[k]);
                smt_emit_node(res, n->args[k], ctx, &args[k]);
            }
            if (ctx->conv_failed) {
                for (int k = 0; k < n->arg_count; k++) sb_free(&args[k]);
                return;
            }

            if (strcmp(fn, "abs") == 0) {
                sb_printf(out, "(ite (>= %s 0.0) %s (- %s))", args[0].data, args[0].data, args[0].data);
            } else if (strcmp(fn, "sign") == 0) {
                sb_printf(out, "(ite (> %s 0.0) 1.0 (ite (< %s 0.0) (- 1.0) 0.0))", args[0].data, args[0].data);
            } else if (strcmp(fn, "floor") == 0) {
                sb_printf(out, "(to_real (to_int %s))", args[0].data);
            } else if (strcmp(fn, "ceil") == 0) {
                sb_printf(out, "(- (to_real (to_int (- %s))))", args[0].data);
            } else if (strcmp(fn, "trunc") == 0) {
                sb_printf(out, "(ite (>= %s 0.0) (to_real (to_int %s)) (- (to_real (to_int (- %s)))))",
                          args[0].data, args[0].data, args[0].data);
            } else if (strcmp(fn, "round") == 0) {
                sb_printf(out, "(ite (>= %s 0.0) (to_real (to_int (+ %s 0.5))) (- (to_real (to_int (+ (- %s) 0.5)))))",
                          args[0].data, args[0].data, args[0].data);
            } else if (strcmp(fn, "pct") == 0) {
                sb_printf(out, "(/ %s 100.0)", args[0].data);
            } else if (strcmp(fn, "min") == 0) {
                StrBuf cur;
                sb_init(&cur);
                sb_append(&cur, args[0].data);
                for (int k = 1; k < n->arg_count; k++) {
                    StrBuf next;
                    sb_init(&next);
                    sb_printf(&next, "(ite (<= %s %s) %s %s)", cur.data, args[k].data, cur.data, args[k].data);
                    sb_free(&cur);
                    cur = next;
                }
                sb_append(out, cur.data);
                sb_free(&cur);
            } else if (strcmp(fn, "max") == 0) {
                StrBuf cur;
                sb_init(&cur);
                sb_append(&cur, args[0].data);
                for (int k = 1; k < n->arg_count; k++) {
                    StrBuf next;
                    sb_init(&next);
                    sb_printf(&next, "(ite (>= %s %s) %s %s)", cur.data, args[k].data, cur.data, args[k].data);
                    sb_free(&cur);
                    cur = next;
                }
                sb_append(out, cur.data);
                sb_free(&cur);
            } else if (strcmp(fn, "sqrt") == 0) {
                int wid = ctx->sqrt_counter++;
                sb_printf(&ctx->decls, "(declare-const _sqrt_%d Real)\n", wid);
                sb_printf(&ctx->asserts, "(assert (>= %s 0.0))\n", args[0].data);
                sb_printf(&ctx->asserts, "(assert (>= _sqrt_%d 0.0))\n", wid);
                sb_printf(&ctx->asserts, "(assert (= (* _sqrt_%d _sqrt_%d) %s))\n", wid, wid, args[0].data);
                sb_printf(out, "_sqrt_%d", wid);
            } else if (strcmp(fn, "fact") == 0) {
                smt_ensure_helper_fact(ctx);
                sb_printf(&ctx->asserts, "(assert (= %s (to_real (to_int %s))))\n", args[0].data, args[0].data);
                sb_printf(&ctx->asserts, "(assert (>= (to_int %s) 0))\n", args[0].data);
                sb_printf(&ctx->asserts, "(assert (<= (to_int %s) 1000))\n", args[0].data);
                sb_printf(out, "(to_real (fv_fact_int (to_int %s)))", args[0].data);
            } else if (strcmp(fn, "gcd") == 0) {
                smt_ensure_helper_gcd(ctx);
                sb_printf(&ctx->asserts, "(assert (= %s (to_real (to_int %s))))\n", args[0].data, args[0].data);
                sb_printf(&ctx->asserts, "(assert (= %s (to_real (to_int %s))))\n", args[1].data, args[1].data);
                sb_printf(out, "(to_real (fv_gcd_int (to_int %s) (to_int %s)))", args[0].data, args[1].data);
            } else if (strcmp(fn, "lcm") == 0) {
                smt_ensure_helper_lcm(ctx);
                sb_printf(&ctx->asserts, "(assert (= %s (to_real (to_int %s))))\n", args[0].data, args[0].data);
                sb_printf(&ctx->asserts, "(assert (= %s (to_real (to_int %s))))\n", args[1].data, args[1].data);
                sb_printf(out, "(to_real (fv_lcm_int (to_int %s) (to_int %s)))", args[0].data, args[1].data);
            } else if (strcmp(fn, "ncr") == 0) {
                smt_ensure_helper_ncr(ctx);
                sb_printf(&ctx->asserts, "(assert (= %s (to_real (to_int %s))))\n", args[0].data, args[0].data);
                sb_printf(&ctx->asserts, "(assert (= %s (to_real (to_int %s))))\n", args[1].data, args[1].data);
                sb_printf(&ctx->asserts, "(assert (>= (to_int %s) 0))\n", args[0].data);
                sb_printf(&ctx->asserts, "(assert (<= (to_int %s) 1000))\n", args[0].data);
                sb_printf(&ctx->asserts, "(assert (>= (to_int %s) 0))\n", args[1].data);
                sb_printf(&ctx->asserts, "(assert (<= (to_int %s) 1000))\n", args[1].data);
                sb_printf(out, "(to_real (fv_ncr_int (to_int %s) (to_int %s)))", args[0].data, args[1].data);
            } else if (strcmp(fn, "npr") == 0) {
                smt_ensure_helper_npr(ctx);
                sb_printf(&ctx->asserts, "(assert (= %s (to_real (to_int %s))))\n", args[0].data, args[0].data);
                sb_printf(&ctx->asserts, "(assert (= %s (to_real (to_int %s))))\n", args[1].data, args[1].data);
                sb_printf(&ctx->asserts, "(assert (>= (to_int %s) 0))\n", args[0].data);
                sb_printf(&ctx->asserts, "(assert (<= (to_int %s) 1000))\n", args[0].data);
                sb_printf(&ctx->asserts, "(assert (>= (to_int %s) 0))\n", args[1].data);
                sb_printf(&ctx->asserts, "(assert (<= (to_int %s) 1000))\n", args[1].data);
                sb_printf(out, "(to_real (fv_npr_int (to_int %s) (to_int %s)))", args[0].data, args[1].data);
            } else if (strcmp(fn, "log") == 0 && n->arg_count == 2) {
                smt_emit_uninterp_decl(ctx, "log_base", 2);
                sb_printf(out, "(fv_log_base %s %s)", args[0].data, args[1].data);
            } else {
                smt_emit_uninterp_decl(ctx, fn, n->arg_count);
                sb_printf(out, "(fv_%s", fn);
                for (int k = 0; k < n->arg_count; k++) {
                    sb_printf(out, " %s", args[k].data);
                }
                sb_append(out, ")");
            }

            for (int k = 0; k < n->arg_count; k++) sb_free(&args[k]);
            break;
        }
    }
}

typedef enum {
    FV_SQRT_NONE = 0,
    FV_SQRT_EXACT_RATIONAL = 1,
    FV_SQRT_FLOAT_ONLY = 2,
    FV_SQRT_DOMAIN_BLOCKED = 3
} FvSqrtClass;

static void ast_scan_sqrt_flags(const CalcResult *res, int idx, int *has_sqrt, int *has_float_sqrt) {
    if (!res || idx < 0 || idx >= res->node_count) return;
    const AstNode *n = &res->nodes[idx];
    if (n->kind == NODE_GROUP || n->kind == NODE_UNARY || n->kind == NODE_POSTFIX) {
        ast_scan_sqrt_flags(res, n->left, has_sqrt, has_float_sqrt);
    } else if (n->kind == NODE_BINARY) {
        ast_scan_sqrt_flags(res, n->left, has_sqrt, has_float_sqrt);
        ast_scan_sqrt_flags(res, n->right, has_sqrt, has_float_sqrt);
    } else if (n->kind == NODE_CALL) {
        if (strcmp(n->raw, "sqrt") == 0) {
            *has_sqrt = 1;
            if (n->is_float_only) *has_float_sqrt = 1;
        }
        for (int k = 0; k < n->arg_count; k++) {
            ast_scan_sqrt_flags(res, n->args[k], has_sqrt, has_float_sqrt);
        }
    }
}

static FvSqrtClass classify_expr_sqrt(const CalcResult *res) {
    if (!res || !res->has_ast || res->root_idx < 0 || res->root_idx >= res->node_count) {
        return FV_SQRT_NONE;
    }
    int has_sqrt = 0, has_float_sqrt = 0;
    ast_scan_sqrt_flags(res, res->root_idx, &has_sqrt, &has_float_sqrt);
    if (!has_sqrt) return FV_SQRT_NONE;
    if (res->status == CALC_FAIL_CLOSED_BLOCKED &&
        strstr(res->block_reason, "sqrt") != NULL) {
        return FV_SQRT_DOMAIN_BLOCKED;
    }
    if (has_float_sqrt || res->status == CALC_FLOAT_ONLY) {
        return FV_SQRT_FLOAT_ONLY;
    }
    return FV_SQRT_EXACT_RATIONAL;
}

static const char *sqrt_class_name(FvSqrtClass sc) {
    switch (sc) {
        case FV_SQRT_EXACT_RATIONAL: return "EXACT_RATIONAL_SQRT";
        case FV_SQRT_FLOAT_ONLY:     return "FLOAT_ONLY_SQRT";
        case FV_SQRT_DOMAIN_BLOCKED: return "DOMAIN_BLOCKED_SQRT";
        default:                     return "NONE";
    }
}

static const char *classify_block_category(const CalcResult *res) {
    if (!res || res->status != CALC_FAIL_CLOSED_BLOCKED) return "NONE";
    const char *r = res->block_reason;
    if (strstr(r, "ゼロ除算") != NULL || strstr(r, "0^-k") != NULL) return "DIV_ZERO";
    if (strstr(r, "BUDGET_EXCEEDED") != NULL || strstr(r, "計算予算") != NULL) return "BUDGET_EXCEEDED";
    if (strstr(r, "ARITHMETIC_LIMIT_REACHED") != NULL || strstr(r, "20000 bit") != NULL ||
        strstr(r, "サイズ上限") != NULL) return "BIGINT_LIMIT";
    if (strstr(r, "指数が上限") != NULL) return "EXPONENT_LIMIT";
    if (strstr(r, "ネスト") != NULL || strstr(r, "ノード数") != NULL ||
        strstr(r, "入力文字数") != NULL) return "AST_LIMIT";
    if (strstr(r, "定義域") != NULL || strstr(r, "階乗") != NULL ||
        strstr(r, "整数") != NULL || strstr(r, "上限 (1000)") != NULL) return "DOMAIN_ERROR";
    return "OTHER_BLOCKED";
}

static int block_category_is_resource_limit(const char *cat) {
    return strcmp(cat, "BUDGET_EXCEEDED") == 0 ||
           strcmp(cat, "BIGINT_LIMIT") == 0 ||
           strcmp(cat, "EXPONENT_LIMIT") == 0 ||
           strcmp(cat, "AST_LIMIT") == 0;
}

void calc_generate_smt(const CalcResult *res, StrBuf *sb) {
    if (!sb) return;
    if (!res) {
        sb_set_fail_closed_spec(sb, ";; STATUS: SPEC_GENERATION_FAILED (NULL CalcResult)\n");
        return;
    }
    if (!res->has_ast || res->root_idx < 0 || res->root_idx >= res->node_count) {
        sb_append(sb, ";; STATUS: SPEC_GENERATED_ONLY (External solver required)\n");
        sb_append(sb, ";; Z3 / cvc5 等の外部SMTソルバーで検証してください（サーバー内では未証明）。\n");
        if (!res->expr[0] && !res->block_reason[0]) {
            sb_append(sb, ";; 待機中: 左の電卓で式を入力して「=」を押すと、SMT-LIB2 仕様がここに生成されます。\n");
        } else {
            sb_append(sb, ";; 生成不可: 構文エラーまたは入力不正のためASTが構築されませんでした。\n");
            if (res->block_reason[0]) {
                sb_append(sb, ";; 理由: ");
                sb_append_comment_safe(sb, res->block_reason, 0);
                sb_append(sb, "\n");
            }
        }
        return;
    }

    SmtCtx ctx;
    memset(&ctx, 0, sizeof(ctx));
    sb_init(&ctx.decls);
    sb_init(&ctx.asserts);

    StrBuf expr_smt;
    sb_init(&expr_smt);
    smt_emit_node(res, res->root_idx, &ctx, &expr_smt);

    StrBuf ex_smt;
    sb_init(&ex_smt);
    int emit_refutation = 0;
    if (!ctx.conv_failed && !ctx.has_uninterp &&
        res->status != CALC_FLOAT_ONLY && res->has_exact) {
        if (!smt_append_rat(&ex_smt, &res->exact_rat)) {
            smt_mark_conv_fail(&ctx, "exact result rational conversion failed");
        } else {
            emit_refutation = 1;
        }
    }

    if (ctx.conv_failed || ctx.decls.err || ctx.asserts.err || expr_smt.err || ex_smt.err || sb->err) {
        StrBuf err_msg;
        sb_init(&err_msg);
        sb_append(&err_msg, ";; STATUS: SPEC_GENERATION_FAILED (Fail-Closed: conversion or allocation error)\n");
        sb_append(&err_msg, ";; 数値変換失敗・メモリ不足・不正ASTのため、不完全なSMT-LIB2証明モデルは出力しません（check-sat 未出力）。\n");
        if (ctx.fail_reason[0]) {
            sb_append(&err_msg, ";; 原因: ");
            sb_append_comment_safe(&err_msg, ctx.fail_reason, 0);
            sb_append(&err_msg, "\n");
        }
        sb_set_fail_closed_spec(sb, err_msg.data ? err_msg.data
                                                 : ";; STATUS: SPEC_GENERATION_FAILED\n");
        sb_free(&err_msg);
        sb_free(&ex_smt);
        sb_free(&expr_smt);
        sb_free(&ctx.decls);
        sb_free(&ctx.asserts);
        return;
    }

    FvSqrtClass sc = classify_expr_sqrt(res);
    const char *bcat = classify_block_category(res);

    sb_append(sb, ";; STATUS: SPEC_GENERATED_ONLY (External solver required)\n");
    sb_append(sb, ";; Z3 / cvc5 等の外部SMTソルバーで検証してください（サーバー内では未証明）。\n");
    sb_append(sb, ";; 式: ");
    sb_append_comment_safe(sb, res->expr, 0);
    sb_append(sb, "\n");
    if (sc != FV_SQRT_NONE) {
        sb_printf(sb, ";; SQRT_CLASS: %s\n", sqrt_class_name(sc));
    }
    if (res->status == CALC_FAIL_CLOSED_BLOCKED) {
        sb_printf(sb, ";; BLOCK_CATEGORY: %s\n", bcat);
    }

    if (res->status == CALC_FAIL_CLOSED_BLOCKED) {
        if (block_category_is_resource_limit(bcat)) {
            sb_append(sb, ";; SEMANTICS: FAIL_CLOSED_RESOURCE_LIMIT (engine resource/policy limit blocked; mathematical Real formula may remain SAT)\n");
        } else if (ctx.has_uninterp) {
            sb_append(sb, ";; SEMANTICS: FAIL_CLOSED_DOMAIN_CHECK (domain/div-zero Fail-Closed; uninterpreted symbols also present)\n");
        } else {
            sb_append(sb, ";; SEMANTICS: FAIL_CLOSED_DOMAIN_CHECK (domain/div-zero guard UNSAT confirms Fail-Closed)\n");
        }
    } else if (ctx.has_uninterp || res->status == CALC_FLOAT_ONLY) {
        if (sc == FV_SQRT_FLOAT_ONLY && !ctx.has_uninterp) {
            sb_append(sb, ";; SEMANTICS: SEMANTICS_INCOMPLETE (FLOAT_ONLY_SQRT: algebraic Real witness is SAT over R; exact rational refutation omitted)\n");
        } else {
            sb_append(sb, ";; SEMANTICS: SEMANTICS_INCOMPLETE (uninterpreted symbols or FLOAT_ONLY present; exact refutation omitted)\n");
        }
    } else if (emit_refutation) {
        sb_append(sb, ";; SEMANTICS: SEMANTICS_COMPLETE (fully interpreted; refutation UNSAT confirms exact equality)\n");
    } else {
        sb_append(sb, ";; SEMANTICS: FAIL_CLOSED_DOMAIN_CHECK (domain/div-zero guard UNSAT confirms Fail-Closed)\n");
    }

    sb_append(sb, "(set-logic ALL)\n");
    sb_append(sb, "(declare-const result Real)\n");
    if (ctx.decls.len > 0) sb_append(sb, ctx.decls.data);
    if (ctx.asserts.len > 0) sb_append(sb, ctx.asserts.data);
    sb_printf(sb, "(assert (= result %s))\n", expr_smt.data);

    if (res->status == CALC_FAIL_CLOSED_BLOCKED) {
        sb_append(sb, ";; Fail-Closed遮断: ");
        sb_append_comment_safe(sb, res->block_reason, 0);
        sb_append(sb, "\n");
    } else if (res->status == CALC_FLOAT_ONLY) {
        sb_append(sb, ";; 厳密有理数なし (FLOAT_ONLY): 超越関数・無理数・非完全平方根を含むため、\n");
        sb_append(sb, ";; 厳密有理数値との一致反証アサーションは出力を省略します。\n");
    } else if (ctx.has_uninterp) {
        sb_append(sb, ";; 未解釈記号を含むため (SEMANTICS_INCOMPLETE): 偽SAT反例を防止し、\n");
        sb_append(sb, ";; 厳密値との一致反証アサーションは出力を省略します。\n");
    } else if (emit_refutation) {
        sb_append(sb, ";; 厳密値反証チェック: unsat であれば System B と理論一致\n");
        sb_printf(sb, "(assert (not (= result %s)))\n", ex_smt.data);
    }
    sb_append(sb, "(check-sat)\n");

    sb_free(&ex_smt);
    sb_free(&expr_smt);
    sb_free(&ctx.decls);
    sb_free(&ctx.asserts);
}

/* =========================================================================
 * TLA+ Generator & TLC .cfg Generator (External SANY / TLC Model Checker)
 * ========================================================================= */
typedef struct {
    int conv_failed;
    int has_float_only_const;
    int has_large_int;
    FvSqrtClass sqrt_class;
    int seen_mask[4];
    char fail_reason[160];
} TlaCtx;

static void tla_mark_fail(TlaCtx *ctx, const char *reason) {
    if (!ctx->conv_failed) {
        ctx->conv_failed = 1;
        snprintf(ctx->fail_reason, sizeof(ctx->fail_reason), "%s",
                 reason ? reason : "TLA+ rational conversion failure");
    }
}

static int tla_append_rat(StrBuf *sb, const BigRat *r, TlaCtx *ctx) {
    if (!sb || !r || bn_is_zero(&r->den)) {
        if (ctx) tla_mark_fail(ctx, "invalid BigRat (zero denominator)");
        return 0;
    }
    if (ctx && (bn_bit_length(&r->num) > 31U || bn_bit_length(&r->den) > 31U)) {
        ctx->has_large_int = 1;
    }
    char num_s[7000], den_s[7000];
    if (bn_to_dec_str(&r->num, num_s, sizeof(num_s)) != BN_OK ||
        bn_to_dec_str(&r->den, den_s, sizeof(den_s)) != BN_OK) {
        if (ctx) tla_mark_fail(ctx, "BigInt decimal serialization failed");
        return 0;
    }
    sb_printf(sb, "<<%s, %s>>", num_s, den_s);
    return !sb->err;
}

static void tla_emit_node(const CalcResult *res, int idx, StrBuf *sb, TlaCtx *ctx) {
    if (ctx->conv_failed || idx < 0 || idx >= res->node_count) {
        tla_mark_fail(ctx, "invalid AST node index");
        return;
    }
    const AstNode *n = &res->nodes[idx];
    switch (n->kind) {
        case NODE_LITERAL: {
            BigRat r;
            if (rat_from_sci_literal(&r, n->raw, strlen(n->raw)) != BN_OK ||
                !tla_append_rat(sb, &r, ctx)) {
                tla_mark_fail(ctx, "literal rational conversion failed");
                return;
            }
            break;
        }
        case NODE_IDENT: {
            if (strcmp(n->raw, "ans") == 0) {
                sb_append(sb, "AnsVal");
                break;
            }
            const PhysConst *c = consts_find(n->raw, strlen(n->raw));
            if (!c) {
                tla_mark_fail(ctx, "unknown identifier in AST");
                return;
            }
            if (c->kind != CONST_MATH_FLOAT) {
                BigRat cr;
                if (!consts_get_exact_rat(c, &cr) || !tla_append_rat(sb, &cr, ctx)) {
                    tla_mark_fail(ctx, "physical constant rational conversion failed");
                    return;
                }
                break;
            }
            sb_printf(sb, "Const_%s", n->raw);
            break;
        }
        case NODE_GROUP:
            tla_emit_node(res, n->left, sb, ctx);
            break;
        case NODE_UNARY:
            if (n->op == '-') {
                sb_append(sb, "RatNeg(");
                tla_emit_node(res, n->left, sb, ctx);
                sb_append(sb, ")");
            } else {
                tla_emit_node(res, n->left, sb, ctx);
            }
            break;
        case NODE_POSTFIX:
            sb_append(sb, "Op_fact(");
            tla_emit_node(res, n->left, sb, ctx);
            sb_append(sb, ")");
            break;
        case NODE_BINARY: {
            const char *fn = "RatAdd";
            if (n->op == '-') fn = "RatSub";
            else if (n->op == '*') fn = "RatMul";
            else if (n->op == '/') fn = "RatDiv";
            else if (n->op == '%') fn = "RatMod";
            else if (n->op == '^') fn = "RatPow";

            if (n->op == '^') {
                long ev = 0;
                if (node_is_exact_int_literal(res, n->right, &ev) && ev >= -32L && ev <= 32L) {
                    sb_append(sb, "RatPowInt(");
                    tla_emit_node(res, n->left, sb, ctx);
                    sb_printf(sb, ", %ld)", ev);
                    break;
                }
            }
            sb_printf(sb, "%s(", fn);
            tla_emit_node(res, n->left, sb, ctx);
            sb_append(sb, ", ");
            tla_emit_node(res, n->right, sb, ctx);
            sb_append(sb, ")");
            break;
        }
        case NODE_CALL: {
            const char *fn = n->raw;
            if ((strcmp(fn, "min") == 0 || strcmp(fn, "max") == 0) && n->arg_count >= 2) {
                const char *op = (strcmp(fn, "min") == 0) ? "RatMin" : "RatMax";
                for (int k = 0; k < n->arg_count - 1; k++) {
                    sb_printf(sb, "%s(", op);
                }
                tla_emit_node(res, n->args[0], sb, ctx);
                for (int k = 1; k < n->arg_count; k++) {
                    sb_append(sb, ", ");
                    tla_emit_node(res, n->args[k], sb, ctx);
                    sb_append(sb, ")");
                }
                break;
            }
            if (strcmp(fn, "abs") == 0) sb_append(sb, "RatAbs(");
            else if (strcmp(fn, "floor") == 0) sb_append(sb, "RatFloorRat(");
            else if (strcmp(fn, "pct") == 0) sb_append(sb, "RatPct(");
            else if (strcmp(fn, "log") == 0 && n->arg_count == 2) sb_append(sb, "Op_log_base(");
            else sb_printf(sb, "Op_%s(", fn);

            for (int k = 0; k < n->arg_count; k++) {
                if (k > 0) sb_append(sb, ", ");
                tla_emit_node(res, n->args[k], sb, ctx);
            }
            sb_append(sb, ")");
            break;
        }
    }
}

static const char *const k_tla_fns[] = {
    "sign", "ceil", "round", "trunc", "gcd", "lcm", "fact", "ncr", "npr", "sqrt",
    "sin", "cos", "tan", "asin", "acos", "atan", "atan2",
    "sinh", "cosh", "tanh", "asinh", "acosh", "atanh",
    "exp", "expm1", "ln", "log10", "log2", "log", "cbrt", "hypot", "deg", "rad"
};

static int tla_fn_is_exact_def(const char *fn) {
    return strcmp(fn, "sign") == 0 || strcmp(fn, "ceil") == 0 ||
           strcmp(fn, "round") == 0 || strcmp(fn, "trunc") == 0 ||
           strcmp(fn, "gcd") == 0 || strcmp(fn, "lcm") == 0 ||
           strcmp(fn, "fact") == 0 || strcmp(fn, "ncr") == 0 ||
           strcmp(fn, "npr") == 0 || strcmp(fn, "sqrt") == 0;
}

static void tla_collect_uninterp(const CalcResult *res, int idx, StrBuf *decl_sb, StrBuf *cfg_sb, TlaCtx *ctx) {
    if (idx < 0 || idx >= res->node_count) return;
    const AstNode *n = &res->nodes[idx];
    int *seen_mask = ctx->seen_mask;
    if (n->kind == NODE_IDENT) {
        if (strcmp(n->raw, "ans") == 0 && !(seen_mask[1] & 1)) {
            seen_mask[1] |= 1;
            if (decl_sb) sb_append(decl_sb, "CONSTANT AnsVal \\* セッションans束縛値 (.cfgで具象化)\n");
            if (res->ans_bound_has && res->ans_bound_is_exact) {
                StrBuf av;
                sb_init(&av);
                if (tla_append_rat(&av, &res->ans_bound_rat, ctx) && cfg_sb) {
                    sb_printf(cfg_sb, "    AnsVal = %s\n", av.data);
                }
                sb_free(&av);
            } else if (!res->ans_bound_has) {
                if (cfg_sb) sb_append(cfg_sb, "    AnsVal = <<0, 1>>\n");
            } else {
                ctx->has_float_only_const = 1;
            }
        } else if (strcmp(n->raw, "pi") == 0 && !(seen_mask[1] & 2)) {
            seen_mask[1] |= 2;
            ctx->has_float_only_const = 1;
            if (decl_sb) sb_append(decl_sb, "CONSTANT Const_pi \\* 未解釈定数: 無理数のためTLCは近似の意味を持たない\n");
        } else if (strcmp(n->raw, "e") == 0 && !(seen_mask[1] & 4)) {
            seen_mask[1] |= 4;
            ctx->has_float_only_const = 1;
            if (decl_sb) sb_append(decl_sb, "CONSTANT Const_e \\* 未解釈定数: 無理数のためTLCは近似の意味を持たない\n");
        } else if (strcmp(n->raw, "tau") == 0 && !(seen_mask[1] & 8)) {
            seen_mask[1] |= 8;
            ctx->has_float_only_const = 1;
            if (decl_sb) sb_append(decl_sb, "CONSTANT Const_tau \\* 未解釈定数: 無理数のためTLCは近似の意味を持たない\n");
        } else if (strcmp(n->raw, "hbar") == 0 && !(seen_mask[1] & 16)) {
            seen_mask[1] |= 16;
            ctx->has_float_only_const = 1;
            if (decl_sb) sb_append(decl_sb, "CONSTANT Const_hbar \\* 未解釈定数: 無理数のためTLCは近似の意味を持たない\n");
        }
    } else if (n->kind == NODE_GROUP || n->kind == NODE_UNARY) {
        tla_collect_uninterp(res, n->left, decl_sb, cfg_sb, ctx);
    } else if (n->kind == NODE_POSTFIX) {
        if (!(seen_mask[2] & (1 << 6))) {
            seen_mask[2] |= (1 << 6);
            if (decl_sb) sb_append(decl_sb, "CONSTANT Op_fact(_) \\* .cfgで Def_Op_fact へ束縛\n");
            if (cfg_sb) sb_append(cfg_sb, "    Op_fact <- Def_Op_fact\n");
        }
        tla_collect_uninterp(res, n->left, decl_sb, cfg_sb, ctx);
    } else if (n->kind == NODE_BINARY) {
        if (n->op == '^') {
            long ev = 0;
            if ((!node_is_exact_int_literal(res, n->right, &ev) || ev < -32L || ev > 32L) && !(seen_mask[1] & 32)) {
                seen_mask[1] |= 32;
                if (res->status == CALC_FLOAT_ONLY) {
                    ctx->has_float_only_const = 1;
                    if (decl_sb) sb_append(decl_sb, "CONSTANT RatPow(_, _) \\* 未解釈べき乗 (FLOAT_ONLY)\n");
                } else {
                    if (decl_sb) sb_append(decl_sb, "CONSTANT RatPow(_, _) \\* .cfgで Def_RatPow へ束縛\n");
                    if (cfg_sb) sb_append(cfg_sb, "    RatPow <- Def_RatPow\n");
                }
            }
        }
        tla_collect_uninterp(res, n->left, decl_sb, cfg_sb, ctx);
        tla_collect_uninterp(res, n->right, decl_sb, cfg_sb, ctx);
    } else if (n->kind == NODE_CALL) {
        if (strcmp(n->raw, "log") == 0 && n->arg_count == 2) {
            if (!(seen_mask[1] & (1 << 12))) {
                seen_mask[1] |= (1 << 12);
                ctx->has_float_only_const = 1;
                if (decl_sb) sb_append(decl_sb, "CONSTANT Op_log_base(_, _) \\* 未解釈関数: TLCは実数近似の意味を持たない\n");
            }
        } else if (strcmp(n->raw, "abs") != 0 && strcmp(n->raw, "floor") != 0 &&
                   strcmp(n->raw, "pct") != 0 && strcmp(n->raw, "min") != 0 && strcmp(n->raw, "max") != 0) {
            for (size_t i = 0; i < sizeof(k_tla_fns) / sizeof(k_tla_fns[0]); i++) {
                if (strcmp(k_tla_fns[i], n->raw) == 0) {
                    int word = (int)(i / 30);
                    int bit = (int)(i % 30);
                    if (!(seen_mask[word + 2] & (1 << bit))) {
                        seen_mask[word + 2] |= (1 << bit);
                        int exact_def = tla_fn_is_exact_def(n->raw);
                        if (strcmp(n->raw, "sqrt") == 0 &&
                            (n->is_float_only || ctx->sqrt_class == FV_SQRT_FLOAT_ONLY)) {
                            exact_def = 0;
                        }
                        if (!exact_def) ctx->has_float_only_const = 1;
                        if (decl_sb) {
                            sb_printf(decl_sb, "CONSTANT Op_%s(", n->raw);
                            for (int k = 0; k < n->arg_count; k++) sb_append(decl_sb, k == 0 ? "_" : ", _");
                            if (exact_def) {
                                sb_printf(decl_sb, ") \\* .cfgで Def_Op_%s へ束縛\n", n->raw);
                            } else if (strcmp(n->raw, "sqrt") == 0) {
                                sb_append(decl_sb, ") \\* FLOAT_ONLY_SQRT: 非完全平方数のため Def_Op_sqrt へ未束縛 (CHOOSE回避)\n");
                            } else {
                                sb_append(decl_sb, ") \\* 未解釈関数: TLCは実数近似の意味を持たない\n");
                            }
                        }
                        if (cfg_sb && exact_def) {
                            sb_printf(cfg_sb, "    Op_%s <- Def_Op_%s\n", n->raw, n->raw);
                        }
                    }
                    break;
                }
            }
        }
        for (int k = 0; k < n->arg_count; k++) {
            tla_collect_uninterp(res, n->args[k], decl_sb, cfg_sb, ctx);
        }
    }
}

static void tla_collect_div_guards(const CalcResult *res, int idx, StrBuf *sb, int *count, TlaCtx *ctx) {
    if (ctx->conv_failed || idx < 0 || idx >= res->node_count) return;
    const AstNode *n = &res->nodes[idx];
    if (n->kind == NODE_GROUP || n->kind == NODE_UNARY || n->kind == NODE_POSTFIX) {
        tla_collect_div_guards(res, n->left, sb, count, ctx);
    } else if (n->kind == NODE_BINARY) {
        tla_collect_div_guards(res, n->left, sb, count, ctx);
        tla_collect_div_guards(res, n->right, sb, count, ctx);
        if (n->op == '/' || n->op == '%') {
            if (*count > 0) sb_append(sb, " \\/ ");
            sb_append(sb, "(");
            tla_emit_node(res, n->right, sb, ctx);
            sb_append(sb, "[1] = 0)");
            (*count)++;
        } else if (n->op == '^') {
            long ev = 0;
            int known = ast_try_eval_small_int(res, n->right, &ev, 0);
            if (known && ev < 0) {
                if (*count > 0) sb_append(sb, " \\/ ");
                sb_append(sb, "(");
                tla_emit_node(res, n->left, sb, ctx);
                sb_append(sb, "[1] = 0)");
                (*count)++;
            } else if (!known && res->status != CALC_FLOAT_ONLY) {
                if (*count > 0) sb_append(sb, " \\/ ");
                sb_append(sb, "((");
                tla_emit_node(res, n->right, sb, ctx);
                sb_append(sb, "[1] < 0) /\\ (");
                tla_emit_node(res, n->left, sb, ctx);
                sb_append(sb, "[1] = 0))");
                (*count)++;
            }
        }
    } else if (n->kind == NODE_CALL) {
        for (int k = 0; k < n->arg_count; k++) {
            tla_collect_div_guards(res, n->args[k], sb, count, ctx);
        }
    }
}

static void tla_collect_domain_guards(const CalcResult *res, int idx, StrBuf *sb, int *count, TlaCtx *ctx) {
    if (ctx->conv_failed || idx < 0 || idx >= res->node_count) return;
    const AstNode *n = &res->nodes[idx];
    if (n->kind == NODE_GROUP || n->kind == NODE_UNARY) {
        tla_collect_domain_guards(res, n->left, sb, count, ctx);
    } else if (n->kind == NODE_POSTFIX) {
        tla_collect_domain_guards(res, n->left, sb, count, ctx);
        if (*count > 0) sb_append(sb, " \\/ ");
        sb_append(sb, "(~RatIsNonNegIntBounded(");
        tla_emit_node(res, n->left, sb, ctx);
        sb_append(sb, ", 1000))");
        (*count)++;
    } else if (n->kind == NODE_BINARY) {
        tla_collect_domain_guards(res, n->left, sb, count, ctx);
        tla_collect_domain_guards(res, n->right, sb, count, ctx);
        if (n->op == '^' && res->status != CALC_FLOAT_ONLY) {
            long ev = 0;
            int known = ast_try_eval_small_int(res, n->right, &ev, 0);
            if (!known || ev < -4096L || ev > 4096L) {
                if (*count > 0) sb_append(sb, " \\/ ");
                sb_append(sb, "(~RatIsInt(");
                tla_emit_node(res, n->right, sb, ctx);
                sb_append(sb, ") \\/ (RatToInt(");
                tla_emit_node(res, n->right, sb, ctx);
                sb_append(sb, ") < -4096) \\/ (RatToInt(");
                tla_emit_node(res, n->right, sb, ctx);
                sb_append(sb, ") > 4096))");
                (*count)++;
            }
        }
    } else if (n->kind == NODE_CALL) {
        for (int k = 0; k < n->arg_count; k++) {
            tla_collect_domain_guards(res, n->args[k], sb, count, ctx);
        }
        if (strcmp(n->raw, "sqrt") == 0) {
            if (*count > 0) sb_append(sb, " \\/ ");
            sb_append(sb, "(");
            tla_emit_node(res, n->args[0], sb, ctx);
            sb_append(sb, "[1] < 0)");
            (*count)++;
        } else if (strcmp(n->raw, "fact") == 0) {
            if (*count > 0) sb_append(sb, " \\/ ");
            sb_append(sb, "(~RatIsNonNegIntBounded(");
            tla_emit_node(res, n->args[0], sb, ctx);
            sb_append(sb, ", 1000))");
            (*count)++;
        } else if (strcmp(n->raw, "gcd") == 0 || strcmp(n->raw, "lcm") == 0) {
            if (*count > 0) sb_append(sb, " \\/ ");
            sb_append(sb, "(~RatIsInt(");
            tla_emit_node(res, n->args[0], sb, ctx);
            sb_append(sb, ") \\/ ~RatIsInt(");
            tla_emit_node(res, n->args[1], sb, ctx);
            sb_append(sb, "))");
            (*count)++;
        } else if (strcmp(n->raw, "ncr") == 0 || strcmp(n->raw, "npr") == 0) {
            if (*count > 0) sb_append(sb, " \\/ ");
            sb_append(sb, "(~RatIsNonNegIntBounded(");
            tla_emit_node(res, n->args[0], sb, ctx);
            sb_append(sb, ", 1000) \\/ ~RatIsNonNegIntBounded(");
            tla_emit_node(res, n->args[1], sb, ctx);
            sb_append(sb, ", 1000))");
            (*count)++;
        }
    }
}

static void tla_emit_else_branch(StrBuf *sb, int is_blocked_spec, int is_float_only_spec,
                                 const char *eval_expr, const char *indent) {
    if (is_blocked_spec) {
        sb_printf(sb, "%s/\\ evaluated' = TRUE\n", indent);
        sb_printf(sb, "%s/\\ divZero' = FALSE\n", indent);
        sb_printf(sb, "%s/\\ blocked' = TRUE\n", indent);
        sb_printf(sb, "%s/\\ status' = \"BLOCKED\"\n", indent);
        sb_printf(sb, "%s/\\ UNCHANGED result\n\n", indent);
    } else if (is_float_only_spec) {
        sb_printf(sb, "%s/\\ evaluated' = TRUE\n", indent);
        sb_printf(sb, "%s/\\ divZero' = FALSE\n", indent);
        sb_printf(sb, "%s/\\ blocked' = FALSE\n", indent);
        sb_printf(sb, "%s/\\ status' = \"FLOAT_ONLY\"\n", indent);
        sb_printf(sb, "%s/\\ UNCHANGED result\n\n", indent);
    } else {
        sb_printf(sb, "%s/\\ evaluated' = TRUE\n", indent);
        sb_printf(sb, "%s/\\ divZero' = FALSE\n", indent);
        sb_printf(sb, "%s/\\ blocked' = FALSE\n", indent);
        sb_printf(sb, "%s/\\ status' = \"OK\"\n", indent);
        sb_printf(sb, "%s/\\ result' = %s\n\n", indent, eval_expr);
    }
}

void calc_generate_tla(const CalcResult *res, StrBuf *sb) {
    if (!sb) return;
    if (!res) {
        sb_set_fail_closed_spec(sb, "\\* STATUS: SPEC_GENERATION_FAILED (NULL CalcResult)\n");
        return;
    }
    if (!res->has_ast || res->root_idx < 0 || res->root_idx >= res->node_count) {
        sb_append(sb, "\\* STATUS: SPEC_GENERATED_ONLY (TLC required)\n");
        sb_append(sb, "\\* 外部の TLC モデル検査器で検査してください（サーバー内では未証明）。\n");
        if (!res->expr[0] && !res->block_reason[0]) {
            sb_append(sb, "\\* 待機中: 左の電卓で式を入力して「=」を押すと、TLA+ モジュールがここに生成されます。\n");
        } else {
            sb_append(sb, "\\* 生成不可: 構文エラーまたは入力不正のためASTが構築されませんでした。\n");
            if (res->block_reason[0]) {
                sb_append(sb, "\\* 理由: ");
                sb_append_comment_safe(sb, res->block_reason, 0);
                sb_append(sb, "\n");
            }
        }
        return;
    }

    TlaCtx ctx;
    memset(&ctx, 0, sizeof(ctx));
    ctx.sqrt_class = classify_expr_sqrt(res);
    const char *bcat = classify_block_category(res);

    StrBuf uninterp, div_guards, dom_guards, eval_expr;
    sb_init(&uninterp);
    sb_init(&div_guards);
    sb_init(&dom_guards);
    sb_init(&eval_expr);

    tla_collect_uninterp(res, res->root_idx, &uninterp, NULL, &ctx);
    int dg_count = 0, dom_count = 0;
    tla_collect_div_guards(res, res->root_idx, &div_guards, &dg_count, &ctx);
    tla_collect_domain_guards(res, res->root_idx, &dom_guards, &dom_count, &ctx);
    tla_emit_node(res, res->root_idx, &eval_expr, &ctx);

    int is_blocked_spec = (res->status == CALC_FAIL_CLOSED_BLOCKED);
    int is_float_only_spec = (!is_blocked_spec && (res->status == CALC_FLOAT_ONLY || ctx.has_float_only_const));

    char exp_num[7000], exp_den[7000];
    exp_num[0] = '\0';
    exp_den[0] = '\0';
    int have_exact_match = 0;
    if (!ctx.conv_failed && !is_blocked_spec && !is_float_only_spec && res->has_exact) {
        if (bn_bit_length(&res->exact_rat.num) > 31U || bn_bit_length(&res->exact_rat.den) > 31U) {
            ctx.has_large_int = 1;
        }
        if (bn_to_dec_str(&res->exact_rat.num, exp_num, sizeof(exp_num)) != BN_OK ||
            bn_to_dec_str(&res->exact_rat.den, exp_den, sizeof(exp_den)) != BN_OK ||
            strcmp(exp_den, "0") == 0) {
            tla_mark_fail(&ctx, "exact result rational conversion failed");
        } else {
            have_exact_match = 1;
        }
    }

    if (ctx.conv_failed || uninterp.err || div_guards.err || dom_guards.err || eval_expr.err || sb->err) {
        StrBuf err_msg;
        sb_init(&err_msg);
        sb_append(&err_msg, "\\* STATUS: SPEC_GENERATION_FAILED (Fail-Closed: conversion or allocation error)\n");
        sb_append(&err_msg, "\\* 数値変換失敗またはメモリ不足のため、不完全なTLA+仕様は出力しません。\n");
        if (ctx.fail_reason[0]) {
            sb_append(&err_msg, "\\* 原因: ");
            sb_append_comment_safe(&err_msg, ctx.fail_reason, 0);
            sb_append(&err_msg, "\n");
        }
        sb_set_fail_closed_spec(sb, err_msg.data ? err_msg.data
                                                 : "\\* STATUS: SPEC_GENERATION_FAILED\n");
        sb_free(&err_msg);
        sb_free(&uninterp);
        sb_free(&div_guards);
        sb_free(&dom_guards);
        sb_free(&eval_expr);
        return;
    }

    sb_append(sb, "\\* STATUS: SPEC_GENERATED_ONLY (TLC required)\n");
    sb_append(sb, "\\* 外部の SANY / TLC モデル検査器で FormalCalcSpec.cfg と共に検査してください（サーバー内では未証明）。\n");
    sb_append(sb, "\\* 式: ");
    sb_append_comment_safe(sb, res->expr, 0);
    sb_append(sb, "\n");
    if (ctx.sqrt_class != FV_SQRT_NONE) {
        sb_printf(sb, "\\* SQRT_CLASS: %s\n", sqrt_class_name(ctx.sqrt_class));
    }
    if (is_blocked_spec) {
        sb_printf(sb, "\\* BLOCK_CATEGORY: %s\n", bcat);
    }
    if (ctx.has_float_only_const || res->status == CALC_FLOAT_ONLY) {
        sb_append(sb, "\\* SEMANTICS: SEMANTICS_INCOMPLETE (FLOAT_ONLY / uninterpreted symbols; exact numeric proof excluded)\n");
    } else {
        sb_append(sb, "\\* SEMANTICS: SEMANTICS_COMPLETE (all constants/operators bound via FormalCalcSpec.cfg)\n");
    }
    if (ctx.has_large_int) {
        sb_append(sb, "\\* TLC_RANGE_CAUTION: >31-bit integer present; verify TLC integer width on target runtime\n");
    }

    sb_append(sb, "---- MODULE FormalCalcSpec ----\n");
    sb_append(sb, "EXTENDS Integers\n\n");

    if (uninterp.len > 0) {
        sb_append(sb, uninterp.data);
        sb_append(sb, "\n");
    }

    sb_append(sb, "VARIABLES result, evaluated, blocked, divZero, status\n");
    sb_append(sb, "vars == <<result, evaluated, blocked, divZero, status>>\n\n");

    sb_append(sb, "IntAbs(x) == IF x < 0 THEN -x ELSE x\n");
    sb_append(sb, "RECURSIVE IntGcdPos(_, _)\n");
    sb_append(sb, "IntGcdPos(a, b) == IF b = 0 THEN a ELSE IntGcdPos(b, a % b)\n");
    sb_append(sb, "RatNorm(n, d) == IF d < 0 THEN <<-n, -d>> ELSE <<n, d>>\n");
    sb_append(sb, "RatReduce(q) == LET rn == RatNorm(q[1], q[2]) g == IF rn[2] = 0 THEN 1 ELSE IntGcdPos(IntAbs(rn[1]), rn[2]) IN\n");
    sb_append(sb, "    IF g <= 1 THEN rn ELSE <<rn[1] \\div g, rn[2] \\div g>>\n");
    sb_append(sb, "RatNeg(q) == <<-q[1], q[2]>>\n");
    sb_append(sb, "RatAbs(q) == <<IF q[1] < 0 THEN -q[1] ELSE q[1], q[2]>>\n");
    sb_append(sb, "RatAdd(a, b) == <<a[1] * b[2] + b[1] * a[2], a[2] * b[2]>>\n");
    sb_append(sb, "RatSub(a, b) == <<a[1] * b[2] - b[1] * a[2], a[2] * b[2]>>\n");
    sb_append(sb, "RatMul(a, b) == <<a[1] * b[1], a[2] * b[2]>>\n");
    sb_append(sb, "RatDiv(a, b) == IF b[1] = 0 THEN <<0, 1>> ELSE RatNorm(a[1] * b[2], a[2] * b[1])\n");
    sb_append(sb, "RatFloor(q) == LET rn == RatNorm(q[1], q[2]) IN IF rn[2] = 0 THEN 0 ELSE rn[1] \\div rn[2]\n");
    sb_append(sb, "RatFloorRat(q) == <<RatFloor(q), 1>>\n");
    sb_append(sb, "RatMod(a, b) == IF b[1] = 0 THEN <<0, 1>> ELSE RatSub(a, RatMul(b, RatFloorRat(RatDiv(a, b))))\n");
    sb_append(sb, "RatMin(a, b) == IF a[1] * b[2] <= b[1] * a[2] THEN a ELSE b\n");
    sb_append(sb, "RatMax(a, b) == IF a[1] * b[2] >= b[1] * a[2] THEN a ELSE b\n");
    sb_append(sb, "RatPct(q) == <<q[1], q[2] * 100>>\n");
    sb_append(sb, "RatIsInt(q) == LET rn == RatNorm(q[1], q[2]) IN (rn[2] > 0) /\\ (rn[1] % rn[2] = 0)\n");
    sb_append(sb, "RatToInt(q) == RatFloor(q)\n");
    sb_append(sb, "RatIsNonNegIntBounded(q, hi) == RatIsInt(q) /\\ (RatToInt(q) >= 0) /\\ (RatToInt(q) <= hi)\n");
    sb_append(sb, "RECURSIVE RatPowPos(_, _)\n");
    sb_append(sb, "RatPowPos(q, k) == IF k <= 0 THEN <<1, 1>> ELSE IF k % 2 = 0 THEN LET h == RatPowPos(q, k \\div 2) IN RatMul(h, h) ELSE RatMul(q, RatPowPos(q, k - 1))\n");
    sb_append(sb, "RatPowInt(q, k) == IF k >= 0 THEN RatPowPos(q, k) ELSE RatDiv(<<1, 1>>, RatPowPos(q, -k))\n");
    sb_append(sb, "Def_RatPow(a, b) == IF ~RatIsInt(b) \\/ (RatToInt(b) < -4096) \\/ (RatToInt(b) > 4096) THEN <<0, 1>> ELSE RatPowInt(a, RatToInt(b))\n");
    sb_append(sb, "Def_Op_sign(q) == IF q[1] > 0 THEN <<1, 1>> ELSE IF q[1] < 0 THEN <<-1, 1>> ELSE <<0, 1>>\n");
    sb_append(sb, "Def_Op_ceil(q) == RatNeg(RatFloorRat(RatNeg(q)))\n");
    sb_append(sb, "Def_Op_trunc(q) == IF q[1] >= 0 THEN RatFloorRat(q) ELSE Def_Op_ceil(q)\n");
    sb_append(sb, "Def_Op_round(q) == IF q[1] >= 0 THEN RatFloorRat(RatAdd(q, <<1, 2>>)) ELSE Def_Op_ceil(RatSub(q, <<1, 2>>))\n");
    sb_append(sb, "RECURSIVE IntFact(_)\n");
    sb_append(sb, "IntFact(n) == IF n <= 1 THEN 1 ELSE n * IntFact(n - 1)\n");
    sb_append(sb, "Def_Op_fact(q) == <<IntFact(RatToInt(q)), 1>>\n");
    sb_append(sb, "Def_Op_gcd(a, b) == <<IntGcdPos(IntAbs(RatToInt(a)), IntAbs(RatToInt(b))), 1>>\n");
    sb_append(sb, "Def_Op_lcm(a, b) == LET x == IntAbs(RatToInt(a)) y == IntAbs(RatToInt(b)) IN\n");
    sb_append(sb, "    IF x = 0 \\/ y = 0 THEN <<0, 1>> ELSE <<(x * y) \\div IntGcdPos(x, y), 1>>\n");
    sb_append(sb, "Def_Op_ncr(n, k) == LET nn == RatToInt(n) kk == RatToInt(k) IN\n");
    sb_append(sb, "    IF kk < 0 \\/ kk > nn THEN <<0, 1>> ELSE <<IntFact(nn) \\div (IntFact(kk) * IntFact(nn - kk)), 1>>\n");
    sb_append(sb, "Def_Op_npr(n, k) == LET nn == RatToInt(n) kk == RatToInt(k) IN\n");
    sb_append(sb, "    IF kk < 0 \\/ kk > nn THEN <<0, 1>> ELSE <<IntFact(nn) \\div IntFact(nn - kk), 1>>\n");
    sb_append(sb, "HasExactSqrt(q) == LET rq == RatReduce(q) IN\n");
    sb_append(sb, "    (rq[1] >= 0) /\\ (\\E rn \\in 0..rq[1] : rn * rn = rq[1]) /\\ (\\E rd \\in 1..rq[2] : rd * rd = rq[2])\n");
    sb_append(sb, "Def_Op_sqrt(q) == LET rq == RatReduce(q) IN IF ~HasExactSqrt(rq) THEN <<0, 1>> ELSE\n");
    sb_append(sb, "    <<CHOOSE rn \\in 0..rq[1] : rn * rn = rq[1], CHOOSE rd \\in 1..rq[2] : rd * rd = rq[2]>>\n\n");

    if (is_float_only_spec) {
        sb_printf(sb, "\\* 記号的AST参照 (Evaluate遷移では未解釈CONSTANT/CHOOSEを実行せず status=\"FLOAT_ONLY\" へ安全遷移)\n");
        sb_printf(sb, "SymbolicExpr == %s\n\n", eval_expr.data);
    }

    sb_append(sb, "Init ==\n");
    sb_append(sb, "    /\\ result = <<0, 1>>\n");
    sb_append(sb, "    /\\ evaluated = FALSE\n");
    sb_append(sb, "    /\\ blocked = FALSE\n");
    sb_append(sb, "    /\\ divZero = FALSE\n");
    sb_append(sb, "    /\\ status = \"IDLE\"\n\n");

    sb_append(sb, "Evaluate ==\n");
    sb_append(sb, "    /\\ ~evaluated\n");
    if (dg_count > 0 && dom_count > 0) {
        sb_printf(sb, "    /\\ IF %s THEN\n", div_guards.data);
        sb_append(sb, "           /\\ evaluated' = TRUE\n");
        sb_append(sb, "           /\\ divZero' = TRUE\n");
        sb_append(sb, "           /\\ blocked' = TRUE\n");
        sb_append(sb, "           /\\ status' = \"BLOCKED\"\n");
        sb_append(sb, "           /\\ UNCHANGED result\n");
        sb_printf(sb, "       ELSE IF %s THEN\n", dom_guards.data);
        sb_append(sb, "           /\\ evaluated' = TRUE\n");
        sb_append(sb, "           /\\ divZero' = FALSE\n");
        sb_append(sb, "           /\\ blocked' = TRUE\n");
        sb_append(sb, "           /\\ status' = \"BLOCKED\"\n");
        sb_append(sb, "           /\\ UNCHANGED result\n");
        sb_append(sb, "       ELSE\n");
        tla_emit_else_branch(sb, is_blocked_spec, is_float_only_spec, eval_expr.data, "           ");
    } else if (dg_count > 0) {
        sb_printf(sb, "    /\\ IF %s THEN\n", div_guards.data);
        sb_append(sb, "           /\\ evaluated' = TRUE\n");
        sb_append(sb, "           /\\ divZero' = TRUE\n");
        sb_append(sb, "           /\\ blocked' = TRUE\n");
        sb_append(sb, "           /\\ status' = \"BLOCKED\"\n");
        sb_append(sb, "           /\\ UNCHANGED result\n");
        sb_append(sb, "       ELSE\n");
        tla_emit_else_branch(sb, is_blocked_spec, is_float_only_spec, eval_expr.data, "           ");
    } else if (dom_count > 0) {
        sb_printf(sb, "    /\\ IF %s THEN\n", dom_guards.data);
        sb_append(sb, "           /\\ evaluated' = TRUE\n");
        sb_append(sb, "           /\\ divZero' = FALSE\n");
        sb_append(sb, "           /\\ blocked' = TRUE\n");
        sb_append(sb, "           /\\ status' = \"BLOCKED\"\n");
        sb_append(sb, "           /\\ UNCHANGED result\n");
        sb_append(sb, "       ELSE\n");
        tla_emit_else_branch(sb, is_blocked_spec, is_float_only_spec, eval_expr.data, "           ");
    } else {
        tla_emit_else_branch(sb, is_blocked_spec, is_float_only_spec, eval_expr.data, "    ");
    }

    sb_append(sb, "Done == evaluated /\\ UNCHANGED vars\n");
    sb_append(sb, "Next == Evaluate \\/ Done\n");
    sb_append(sb, "Spec == Init /\\ [][Next]_vars /\\ WF_vars(Evaluate)\n\n");

    sb_append(sb, "TypeOK ==\n");
    sb_append(sb, "    /\\ evaluated \\in BOOLEAN\n");
    sb_append(sb, "    /\\ blocked \\in BOOLEAN\n");
    sb_append(sb, "    /\\ divZero \\in BOOLEAN\n");
    sb_append(sb, "    /\\ status \\in {\"IDLE\", \"OK\", \"FLOAT_ONLY\", \"BLOCKED\"}\n");
    sb_append(sb, "    /\\ result[2] > 0\n\n");

    sb_append(sb, "Bounded == result[2] > 0\n");
    sb_append(sb, "FailClosedSafety ==\n");
    sb_append(sb, "    /\\ (divZero => blocked)\n");
    sb_append(sb, "    /\\ (blocked => (status = \"BLOCKED\" /\\ result = <<0, 1>>))\n");
    sb_append(sb, "    /\\ (status = \"FLOAT_ONLY\" => (evaluated /\\ ~blocked /\\ ~divZero /\\ result = <<0, 1>>))\n");
    sb_append(sb, "    /\\ (~evaluated => (status = \"IDLE\" /\\ ~blocked /\\ ~divZero))\n\n");

    if (is_blocked_spec) {
        sb_append(sb, "ResultMatches == evaluated => blocked\n");
    } else if (is_float_only_spec) {
        sb_append(sb, "\\* FLOAT_ONLY / 未解釈記号式のため厳密有理数との一致アサーションは省略\n");
        sb_append(sb, "ResultMatches == (evaluated /\\ ~blocked) => (status = \"FLOAT_ONLY\")\n");
    } else if (have_exact_match) {
        sb_printf(sb, "ResultMatches == (evaluated /\\ ~blocked) => (result[1] * %s = %s * result[2])\n",
                  exp_den, exp_num);
    } else {
        sb_append(sb, "ResultMatches == evaluated => blocked\n");
    }

    sb_append(sb, "Invariant == TypeOK /\\ Bounded /\\ FailClosedSafety /\\ ResultMatches\n");
    sb_append(sb, "EventuallyTerminates == <>evaluated\n");
    sb_append(sb, "BlockedStaysBlocked == [](blocked => [](blocked /\\ result = <<0, 1>>))\n");
    sb_append(sb, "EvalMonotonic == [](evaluated => []evaluated)\n");
    sb_append(sb, "====\n");

    sb_free(&uninterp);
    sb_free(&div_guards);
    sb_free(&dom_guards);
    sb_free(&eval_expr);
}

void calc_generate_tla_cfg(const CalcResult *res, StrBuf *sb) {
    if (!sb) return;
    if (!res || !res->has_ast || res->root_idx < 0 || res->root_idx >= res->node_count) {
        sb_set_fail_closed_spec(sb, "\\* STATUS: SPEC_GENERATION_FAILED (No valid AST for TLC .cfg)\n");
        return;
    }

    TlaCtx ctx;
    memset(&ctx, 0, sizeof(ctx));
    ctx.sqrt_class = classify_expr_sqrt(res);
    const char *bcat = classify_block_category(res);
    int is_blocked_spec = (res->status == CALC_FAIL_CLOSED_BLOCKED);

    StrBuf const_bindings;
    sb_init(&const_bindings);
    tla_collect_uninterp(res, res->root_idx, NULL, &const_bindings, &ctx);

    if (!is_blocked_spec && res->has_exact && res->status != CALC_FLOAT_ONLY && !ctx.has_float_only_const) {
        if (bn_is_zero(&res->exact_rat.den)) {
            tla_mark_fail(&ctx, "exact result rational conversion failed");
        } else {
            char tmp_n[7000], tmp_d[7000];
            if (bn_to_dec_str(&res->exact_rat.num, tmp_n, sizeof(tmp_n)) != BN_OK ||
                bn_to_dec_str(&res->exact_rat.den, tmp_d, sizeof(tmp_d)) != BN_OK) {
                tla_mark_fail(&ctx, "exact result rational conversion failed");
            }
        }
    }

    if (ctx.conv_failed || const_bindings.err || sb->err) {
        sb_set_fail_closed_spec(sb, "\\* STATUS: SPEC_GENERATION_FAILED (TLC .cfg binding or exact-result conversion failed)\n");
        sb_free(&const_bindings);
        return;
    }

    sb_append(sb, "\\* STATUS: SPEC_GENERATED_ONLY (TLC configuration for FormalCalcSpec.tla)\n");
    sb_append(sb, "\\* 式: ");
    sb_append_comment_safe(sb, res->expr, 0);
    sb_append(sb, "\n");
    if (ctx.sqrt_class != FV_SQRT_NONE) {
        sb_printf(sb, "\\* SQRT_CLASS: %s\n", sqrt_class_name(ctx.sqrt_class));
    }
    if (is_blocked_spec) {
        sb_printf(sb, "\\* BLOCK_CATEGORY: %s\n", bcat);
    }
    if (ctx.has_float_only_const || res->status == CALC_FLOAT_ONLY) {
        sb_append(sb, "\\* SEMANTICS: SEMANTICS_INCOMPLETE (FLOAT_ONLY uninterpreted constants present; not executable for exact proof)\n");
    } else {
        sb_append(sb, "\\* SEMANTICS: SEMANTICS_COMPLETE (all required CONSTANTs bound below)\n");
    }
    if (res->has_exact && (bn_bit_length(&res->exact_rat.num) > 31U || bn_bit_length(&res->exact_rat.den) > 31U)) {
        ctx.has_large_int = 1;
    }
    if (ctx.has_large_int) {
        sb_append(sb, "\\* TLC_RANGE_CAUTION: >31-bit integer present; verify TLC integer width on target runtime\n");
    }
    sb_append(sb, "SPECIFICATION Spec\n");
    sb_append(sb, "INVARIANT Invariant\n");
    sb_append(sb, "PROPERTY EventuallyTerminates\n");
    sb_append(sb, "PROPERTY BlockedStaysBlocked\n");
    sb_append(sb, "PROPERTY EvalMonotonic\n");
    if (const_bindings.len > 0) {
        sb_append(sb, "CONSTANT\n");
        sb_append(sb, const_bindings.data);
    }
    sb_free(&const_bindings);
}

/* =========================================================================
 * C11 Code Generator (Strict -std=c11 -Wall -Wextra -Werror)
 * ========================================================================= */
static void c11_emit_double_node(const CalcResult *res, int idx, StrBuf *sb) {
    const AstNode *n = &res->nodes[idx];
    switch (n->kind) {
        case NODE_LITERAL: {
            double v = strtod(n->raw, NULL);
            if (isfinite(v)) {
                char buf[64];
                calc_format_float64(v, buf, sizeof(buf));
                if (!strchr(buf, '.') && !strchr(buf, 'e') && !strchr(buf, 'E')) {
                    sb_printf(sb, "%s.0", buf);
                } else {
                    sb_append(sb, buf);
                }
            } else {
                sb_append(sb, "0.0");
            }
            break;
        }
        case NODE_IDENT: {
            if (strcmp(n->raw, "ans") == 0) {
                sb_append(sb, "NAN /* UNSUPPORTED: ans */");
                break;
            }
            const PhysConst *c = consts_find(n->raw, strlen(n->raw));
            if (c) {
                char buf[64];
                calc_format_float64(c->d_val, buf, sizeof(buf));
                if (!strchr(buf, '.') && !strchr(buf, 'e') && !strchr(buf, 'E')) {
                    sb_printf(sb, "%s.0 /* %s */", buf, n->raw);
                } else {
                    sb_printf(sb, "%s /* %s */", buf, n->raw);
                }
            } else {
                sb_append(sb, "NAN /* UNSUPPORTED */");
            }
            break;
        }
        case NODE_GROUP:
            sb_append(sb, "(");
            c11_emit_double_node(res, n->left, sb);
            sb_append(sb, ")");
            break;
        case NODE_UNARY:
            sb_printf(sb, "(%c", n->op);
            c11_emit_double_node(res, n->left, sb);
            sb_append(sb, ")");
            break;
        case NODE_POSTFIX:
            sb_append(sb, "fv_fact(");
            c11_emit_double_node(res, n->left, sb);
            sb_append(sb, ")");
            break;
        case NODE_BINARY:
            if (n->op == '/') {
                sb_append(sb, "fv_div(");
                c11_emit_double_node(res, n->left, sb);
                sb_append(sb, ", ");
                c11_emit_double_node(res, n->right, sb);
                sb_append(sb, ")");
            } else if (n->op == '%') {
                sb_append(sb, "fv_floor_mod(");
                c11_emit_double_node(res, n->left, sb);
                sb_append(sb, ", ");
                c11_emit_double_node(res, n->right, sb);
                sb_append(sb, ")");
            } else if (n->op == '^') {
                sb_append(sb, "fv_pow(");
                c11_emit_double_node(res, n->left, sb);
                sb_append(sb, ", ");
                c11_emit_double_node(res, n->right, sb);
                sb_append(sb, ")");
            } else {
                sb_append(sb, "(");
                c11_emit_double_node(res, n->left, sb);
                sb_printf(sb, " %c ", n->op);
                c11_emit_double_node(res, n->right, sb);
                sb_append(sb, ")");
            }
            break;
        case NODE_CALL: {
            const char *fn = n->raw;
            int deg = (res->angle_mode == ANGLE_DEG);
            if (strcmp(fn, "abs") == 0) sb_append(sb, "fabs(");
            else if (strcmp(fn, "sqrt") == 0) sb_append(sb, "fv_sqrt(");
            else if (strcmp(fn, "sign") == 0) sb_append(sb, "fv_sign(");
            else if (strcmp(fn, "ln") == 0) sb_append(sb, "fv_ln(");
            else if (strcmp(fn, "log10") == 0) sb_append(sb, "fv_log10(");
            else if (strcmp(fn, "log2") == 0) sb_append(sb, "fv_log2(");
            else if (strcmp(fn, "log") == 0 && n->arg_count == 1) sb_append(sb, "fv_log10(");
            else if (strcmp(fn, "log") == 0 && n->arg_count == 2) sb_append(sb, "fv_logbase(");
            else if (strcmp(fn, "asin") == 0 || strcmp(fn, "acos") == 0) {
                if (deg) {
                    sb_printf(sb, "fv_deg(fv_%s(", fn);
                    c11_emit_double_node(res, n->args[0], sb);
                    sb_append(sb, "))");
                    return;
                }
                sb_printf(sb, "fv_%s(", fn);
            } else if (strcmp(fn, "acosh") == 0 || strcmp(fn, "atanh") == 0) {
                sb_printf(sb, "fv_%s(", fn);
            } else if (strcmp(fn, "min") == 0 || strcmp(fn, "max") == 0) {
                /* Fold n-ary min/max as nested binary calls without duplicate prefix */
                for (int k = 0; k < n->arg_count - 1; k++) {
                    sb_printf(sb, "fv_%s(", fn);
                }
                c11_emit_double_node(res, n->args[0], sb);
                for (int k = 1; k < n->arg_count; k++) {
                    sb_append(sb, ", ");
                    c11_emit_double_node(res, n->args[k], sb);
                    sb_append(sb, ")");
                }
                return;
            } else if (strcmp(fn, "gcd") == 0 || strcmp(fn, "lcm") == 0 ||
                       strcmp(fn, "fact") == 0 || strcmp(fn, "ncr") == 0 ||
                       strcmp(fn, "npr") == 0 || strcmp(fn, "pct") == 0 ||
                       strcmp(fn, "deg") == 0 || strcmp(fn, "rad") == 0) {
                sb_printf(sb, "fv_%s(", fn);
            } else if (deg && strcmp(fn, "tan") == 0) {
                sb_append(sb, "fv_tan_deg(");
                c11_emit_double_node(res, n->args[0], sb);
                sb_append(sb, ")");
                return;
            } else if (deg && (strcmp(fn, "sin") == 0 || strcmp(fn, "cos") == 0)) {
                sb_printf(sb, "%s(fv_rad(", fn);
                c11_emit_double_node(res, n->args[0], sb);
                sb_append(sb, "))");
                return;
            } else if (deg && (strcmp(fn, "atan") == 0 || strcmp(fn, "atan2") == 0)) {
                sb_printf(sb, "fv_deg(%s(", fn);
                for (int k = 0; k < n->arg_count; k++) {
                    if (k > 0) sb_append(sb, ", ");
                    c11_emit_double_node(res, n->args[k], sb);
                }
                sb_append(sb, "))");
                return;
            } else {
                sb_printf(sb, "%s(", fn);
            }

            for (int k = 0; k < n->arg_count; k++) {
                if (k > 0) sb_append(sb, ", ");
                c11_emit_double_node(res, n->args[k], sb);
            }
            sb_append(sb, ")");
            break;
        }
    }
}

static int c11_scale_pow10(int digits, int64_t *out_scale) {
    if (digits < 0 || digits > 6) return 0;
    int64_t s = 1;
    for (int i = 0; i < digits; i++) s *= 10;
    *out_scale = s;
    return 1;
}

/* Returns 1 if AST is representable cleanly in int64_t fixed-point C11, 0 if fallback to double C11 needed */
static int c11_can_fixed(const CalcResult *res, int idx, int64_t scale) {
    const AstNode *n = &res->nodes[idx];
    switch (n->kind) {
        case NODE_LITERAL: {
            BigRat r;
            if (rat_from_sci_literal(&r, n->raw, strlen(n->raw)) != BN_OK) return 0;
            BigRat sr, prod;
            if (rat_from_i64(&sr, scale, 1) != BN_OK) return 0;
            if (rat_mul(&prod, &r, &sr) != BN_OK) return 0;
            int64_t v = 0;
            return rat_to_i64_exact(&prod, &v) == BN_OK;
        }
        case NODE_IDENT: {
            if (strcmp(n->raw, "ans") == 0) return 0;
            const PhysConst *c = consts_find(n->raw, strlen(n->raw));
            if (!c || c->kind == CONST_MATH_FLOAT) return 0;
            BigRat cr, sr, prod;
            if (!consts_get_exact_rat(c, &cr)) return 0;
            if (rat_from_i64(&sr, scale, 1) != BN_OK) return 0;
            if (rat_mul(&prod, &cr, &sr) != BN_OK) return 0;
            int64_t v = 0;
            return rat_to_i64_exact(&prod, &v) == BN_OK;
        }
        case NODE_GROUP:
        case NODE_UNARY:
            return c11_can_fixed(res, n->left, scale);
        case NODE_POSTFIX:
            return c11_can_fixed(res, n->left, scale);
        case NODE_BINARY:
            if (n->op == '^') {
                long ev = 0;
                if (!node_is_exact_int_literal(res, n->right, &ev) || ev < 0 || ev > 32) return 0;
            }
            return c11_can_fixed(res, n->left, scale) && c11_can_fixed(res, n->right, scale);
        case NODE_CALL: {
            const char *fn = n->raw;
            if (strcmp(fn, "abs") != 0 && strcmp(fn, "sign") != 0 && strcmp(fn, "floor") != 0 &&
                strcmp(fn, "ceil") != 0 && strcmp(fn, "round") != 0 && strcmp(fn, "trunc") != 0 &&
                strcmp(fn, "min") != 0 && strcmp(fn, "max") != 0) {
                return 0;
            }
            for (int k = 0; k < n->arg_count; k++) {
                if (!c11_can_fixed(res, n->args[k], scale)) return 0;
            }
            return 1;
        }
    }
    return 0;
}

static void c11_append_i64(StrBuf *sb, int64_t v) {
    if (v == INT64_MIN) {
        sb_append(sb, "INT64_MIN");
    } else {
        sb_printf(sb, "INT64_C(%lld)", (long long)v);
    }
}

static int c11_exact_fits_fixed(const CalcResult *res, int64_t scale) {
    if (!res->has_exact) return 1;
    BigRat sr, prod, tr;
    if (rat_from_i64(&sr, scale, 1) != BN_OK) return 0;
    if (rat_mul(&prod, &res->exact_rat, &sr) != BN_OK) return 0;
    if (rat_trunc(&tr, &prod) != BN_OK) return 0;
    int64_t tmp = 0;
    return rat_to_i64_exact(&tr, &tmp) == BN_OK;
}

static void c11_emit_fixed_node(const CalcResult *res, int idx, int64_t scale, StrBuf *sb) {
    const AstNode *n = &res->nodes[idx];
    switch (n->kind) {
        case NODE_LITERAL: {
            BigRat r, sr, prod;
            int64_t v = 0;
            rat_from_sci_literal(&r, n->raw, strlen(n->raw));
            rat_from_i64(&sr, scale, 1);
            rat_mul(&prod, &r, &sr);
            rat_to_i64_exact(&prod, &v);
            c11_append_i64(sb, v);
            break;
        }
        case NODE_IDENT: {
            const PhysConst *c = consts_find(n->raw, strlen(n->raw));
            BigRat cr, sr, prod;
            int64_t v = 0;
            consts_get_exact_rat(c, &cr);
            rat_from_i64(&sr, scale, 1);
            rat_mul(&prod, &cr, &sr);
            rat_to_i64_exact(&prod, &v);
            c11_append_i64(sb, v);
            sb_printf(sb, " /* %s */", n->raw);
            break;
        }
        case NODE_GROUP:
            c11_emit_fixed_node(res, n->left, scale, sb);
            break;
        case NODE_UNARY:
            if (n->op == '-') {
                sb_append(sb, "fx_neg(");
                c11_emit_fixed_node(res, n->left, scale, sb);
                sb_append(sb, ")");
            } else {
                c11_emit_fixed_node(res, n->left, scale, sb);
            }
            break;
        case NODE_POSTFIX:
            sb_append(sb, "fx_fact(");
            c11_emit_fixed_node(res, n->left, scale, sb);
            sb_append(sb, ")");
            break;
        case NODE_BINARY: {
            const char *fn = "fx_add";
            if (n->op == '-') fn = "fx_sub";
            else if (n->op == '*') fn = "fx_mul";
            else if (n->op == '/') fn = "fx_div";
            else if (n->op == '%') fn = "fx_mod";
            else if (n->op == '^') {
                long ev = 0;
                node_is_exact_int_literal(res, n->right, &ev);
                sb_append(sb, "fx_pow_u(");
                c11_emit_fixed_node(res, n->left, scale, sb);
                sb_printf(sb, ", %ldLL)", ev);
                break;
            }
            sb_printf(sb, "%s(", fn);
            c11_emit_fixed_node(res, n->left, scale, sb);
            sb_append(sb, ", ");
            c11_emit_fixed_node(res, n->right, scale, sb);
            sb_append(sb, ")");
            break;
        }
        case NODE_CALL: {
            const char *fn = n->raw;
            if (strcmp(fn, "min") == 0 || strcmp(fn, "max") == 0) {
                for (int k = 0; k < n->arg_count - 1; k++) sb_printf(sb, "fx_%s(", fn);
                c11_emit_fixed_node(res, n->args[0], scale, sb);
                for (int k = 1; k < n->arg_count; k++) {
                    sb_append(sb, ", ");
                    c11_emit_fixed_node(res, n->args[k], scale, sb);
                    sb_append(sb, ")");
                }
            } else {
                sb_printf(sb, "fx_%s(", fn);
                c11_emit_fixed_node(res, n->args[0], scale, sb);
                sb_append(sb, ")");
            }
            break;
        }
    }
}

void calc_generate_c11(const CalcResult *res, StrBuf *sb) {
    sb_append(sb, "/* STATUS: SPEC_GENERATED_ONLY (External C11 compiler required) */\n");
    if (!res->has_ast || res->root_idx < 0) {
        if (!res->expr[0] && !res->block_reason[0]) {
            sb_append(sb, "/* 待機中: 左の電卓で式を入力して「=」を押すと、C11 コードがここに生成されます */\n");
        } else {
            sb_append(sb, "/* 生成不可: 構文エラーまたは入力不正のためコードを生成できません */\n");
            if (res->block_reason[0]) {
                sb_append(sb, "/* 理由: ");
                sb_append_comment_safe(sb, res->block_reason, 1);
                sb_append(sb, " */\n");
            }
        }
        return;
    }

    AstFeatures feat;
    memset(&feat, 0, sizeof(feat));
    scan_ast_features(res, res->root_idx, &feat);

    if (feat.uses_ans) {
        sb_append(sb, "/* STATUS: UNSUPPORTED (式がセッション依存識別子 'ans' を含むため単体C11コードを生成できません) */\n");
        return;
    }

    int64_t scale = 1;
    int use_fixed = 0;
    if (res->status != CALC_FLOAT_ONLY && !feat.uses_float_only) {
        if (c11_scale_pow10(feat.scale_digits, &scale) &&
            c11_can_fixed(res, res->root_idx, scale) &&
            c11_exact_fits_fixed(res, scale)) {
            use_fixed = 1;
        }
    }

    if (!use_fixed) {
        sb_append(sb, "/* ビルド: gcc -std=c11 -Wall -Wextra -Werror calc.c -lm -o calc */\n");
        sb_append(sb, "/* モード: IEEE 754 double + libm (定義域/非有限値 Fail-Closed チェック付き) */\n");
        sb_append(sb, "#include <math.h>\n#include <stdint.h>\n#include <stdio.h>\n#include <stdlib.h>\n\n");
        sb_append(sb, "static void fv_fail(const char *msg) { fprintf(stderr, \"FAIL_CLOSED: %s\\n\", msg); exit(1); }\n");
        sb_append(sb, "static double fv_div(double a, double b) {\n"
                      "    if (!isfinite(a) || !isfinite(b) || b == 0.0) fv_fail(\"division by zero\");\n"
                      "    return a / b;\n}\n");
        sb_append(sb, "static double fv_floor_mod(double a, double b) {\n"
                      "    if (!isfinite(a) || !isfinite(b) || b == 0.0) fv_fail(\"modulo by zero\");\n"
                      "    return a - b * floor(a / b);\n}\n");
        sb_append(sb, "static double fv_pow(double a, double b) {\n"
                      "    if (fabs(b) > 4096.0 && b == floor(b)) fv_fail(\"exponent limit\");\n"
                      "    if (a == 0.0 && b < 0.0) fv_fail(\"0^-k division by zero\");\n"
                      "    if (a < 0.0 && b != floor(b)) fv_fail(\"complex power unsupported\");\n"
                      "    double r = pow(a, b);\n"
                      "    if (!isfinite(r)) fv_fail(\"non-finite power\");\n"
                      "    return r;\n}\n");
        if (feat.uses_sqrt) {
            sb_append(sb, "static double fv_sqrt(double x) {\n"
                          "    if (!isfinite(x) || x < 0.0) fv_fail(\"sqrt domain\");\n"
                          "    return sqrt(x);\n}\n");
        }
        if (feat.uses_ln) {
            sb_append(sb, "static double fv_ln(double x) {\n    if (!isfinite(x) || x <= 0.0) fv_fail(\"ln domain\");\n    return log(x);\n}\n");
        }
        if (feat.uses_log10) {
            sb_append(sb, "static double fv_log10(double x) {\n    if (!isfinite(x) || x <= 0.0) fv_fail(\"log10 domain\");\n    return log10(x);\n}\n");
        }
        if (feat.uses_log2) {
            sb_append(sb, "static double fv_log2(double x) {\n    if (!isfinite(x) || x <= 0.0) fv_fail(\"log2 domain\");\n    return log2(x);\n}\n");
        }
        if (feat.uses_asin) {
            sb_append(sb, "static double fv_asin(double x) {\n    if (!isfinite(x) || x < -1.0 || x > 1.0) fv_fail(\"asin domain\");\n    return asin(x);\n}\n");
        }
        if (feat.uses_acos) {
            sb_append(sb, "static double fv_acos(double x) {\n    if (!isfinite(x) || x < -1.0 || x > 1.0) fv_fail(\"acos domain\");\n    return acos(x);\n}\n");
        }
        if (feat.uses_acosh) {
            sb_append(sb, "static double fv_acosh(double x) {\n    if (!isfinite(x) || x < 1.0) fv_fail(\"acosh domain\");\n    return acosh(x);\n}\n");
        }
        if (feat.uses_atanh) {
            sb_append(sb, "static double fv_atanh(double x) {\n    if (!isfinite(x) || x <= -1.0 || x >= 1.0) fv_fail(\"atanh domain\");\n    return atanh(x);\n}\n");
        }
        if (feat.uses_sign) {
            sb_append(sb, "static double fv_sign(double x) { return (x > 0.0) ? 1.0 : ((x < 0.0) ? -1.0 : 0.0); }\n");
        }
        if (feat.uses_min) {
            sb_append(sb, "static double fv_min(double a, double b) { return a < b ? a : b; }\n");
        }
        if (feat.uses_max) {
            sb_append(sb, "static double fv_max(double a, double b) { return a > b ? a : b; }\n");
        }
        if (feat.uses_pct) {
            sb_append(sb, "static double fv_pct(double x) { return x / 100.0; }\n");
        }
        if (feat.uses_rad_conv) {
            sb_append(sb, "static double fv_rad(double d) { return d * (3.14159265358979323846 / 180.0); }\n");
        }
        if (feat.uses_deg_conv) {
            sb_append(sb, "static double fv_deg(double r) { return r * (180.0 / 3.14159265358979323846); }\n");
        }
        if (feat.uses_tan_deg) {
            sb_append(sb, "static double fv_tan_deg(double d) {\n"
                          "    double m = fabs(fmod(d, 180.0));\n"
                          "    if (fabs(m - 90.0) < 1e-12) fv_fail(\"tan(90 deg) undefined\");\n"
                          "    return tan(fv_rad(d));\n}\n");
        }
        if (feat.uses_fact) {
            sb_append(sb, "static double fv_fact(double x) {\n"
                          "    if (!isfinite(x) || x < 0.0 || x != floor(x) || x > 1000.0) fv_fail(\"fact domain\");\n"
                          "    double r = 1.0;\n"
                          "    for (unsigned i = 2U; i <= (unsigned)x; i++) r *= (double)i;\n"
                          "    return r;\n}\n");
        }
        if (feat.uses_gcd) {
            sb_append(sb, "static double fv_gcd(double a, double b) {\n"
                          "    if (!isfinite(a) || !isfinite(b) || a != floor(a) || b != floor(b) || fabs(a) > 9007199254740991.0 || fabs(b) > 9007199254740991.0) fv_fail(\"gcd domain\");\n"
                          "    uint64_t x = (uint64_t)fabs(a), y = (uint64_t)fabs(b);\n"
                          "    while (y) { uint64_t t = x % y; x = y; y = t; }\n"
                          "    return (double)x;\n}\n");
        }
        if (feat.uses_lcm) {
            sb_append(sb, "static double fv_lcm(double a, double b) {\n"
                          "    if (!isfinite(a) || !isfinite(b) || a != floor(a) || b != floor(b) || fabs(a) > 9007199254740991.0 || fabs(b) > 9007199254740991.0) fv_fail(\"lcm domain\");\n"
                          "    uint64_t x = (uint64_t)fabs(a), y = (uint64_t)fabs(b);\n"
                          "    if (x == 0 || y == 0) return 0.0;\n"
                          "    uint64_t gx = x, gy = y;\n"
                          "    while (gy) { uint64_t t = gx % gy; gx = gy; gy = t; }\n"
                          "    uint64_t q = x / gx;\n"
                          "    if (q > UINT64_MAX / y) fv_fail(\"lcm overflow\");\n"
                          "    return (double)(q * y);\n}\n");
        }
        if (feat.uses_ncr) {
            sb_append(sb, "static double fv_ncr(double n, double k) {\n"
                          "    if (!isfinite(n) || !isfinite(k) || n != floor(n) || k != floor(k) || n < 0.0 || k < 0.0 || n > 1000.0 || k > 1000.0) fv_fail(\"ncr domain\");\n"
                          "    int nn = (int)n, kk = (int)k;\n"
                          "    if (kk > nn) return 0.0;\n"
                          "    if (kk > nn - kk) kk = nn - kk;\n"
                          "    double r = 1.0;\n"
                          "    for (int i = 1; i <= kk; i++) r = (r * (double)(nn - kk + i)) / (double)i;\n"
                          "    return r;\n}\n");
        }
        if (feat.uses_npr) {
            sb_append(sb, "static double fv_npr(double n, double k) {\n"
                          "    if (!isfinite(n) || !isfinite(k) || n != floor(n) || k != floor(k) || n < 0.0 || k < 0.0 || n > 1000.0 || k > 1000.0) fv_fail(\"npr domain\");\n"
                          "    int nn = (int)n, kk = (int)k;\n"
                          "    if (kk > nn) return 0.0;\n"
                          "    double r = 1.0;\n"
                          "    for (int i = 0; i < kk; i++) r *= (double)(nn - i);\n"
                          "    return r;\n}\n");
        }
        if (feat.uses_logbase) {
            sb_append(sb, "static double fv_logbase(double b, double x) {\n"
                          "    if (!isfinite(b) || !isfinite(x) || b <= 0.0 || b == 1.0 || x <= 0.0) fv_fail(\"log domain\");\n"
                          "    return log(x) / log(b);\n}\n");
        }
        sb_append(sb, "int main(void) {\n");
        sb_append(sb, "    (void)fv_fail; (void)fv_div; (void)fv_floor_mod; (void)fv_pow;\n");
        sb_append(sb, "    double result = ");
        c11_emit_double_node(res, res->root_idx, sb);
        sb_append(sb, ";\n");
        sb_append(sb, "    if (!isfinite(result)) {\n"
                      "        fprintf(stderr, \"FAIL_CLOSED: non-finite IEEE 754 result\\n\");\n"
                      "        return 1;\n"
                      "    }\n"
                      "    printf(\"%.17g\\n\", result);\n"
                      "    return 0;\n}\n");
        return;
    }

    /* Fixed-point int64_t C11 code (exact integer/decimal verification + LOSSY division notice) */
    int64_t exp_num = 0, exp_den = 1;
    int has_i64_exp = 0;
    if (res->has_exact) {
        BigRat rn, rd;
        rn.num = res->exact_rat.num;
        bn_from_u64(&rn.den, 1ULL);
        rd.num = res->exact_rat.den;
        bn_from_u64(&rd.den, 1ULL);
        if (rat_to_i64_exact(&rn, &exp_num) == BN_OK &&
            rat_to_i64_exact(&rd, &exp_den) == BN_OK) {
            has_i64_exp = 1;
        }
    }

    sb_append(sb, "/* ビルド: gcc -std=c11 -Wall -Wextra -Werror calc.c -o calc */\n");
    sb_append(sb, "/* モード: 固定小数点 int64_t（__builtin_*_overflow + ゼロ除算遮断 + floor剰余） */\n");
    sb_append(sb, "#include <inttypes.h>\n#include <stdint.h>\n#include <stdio.h>\n#include <stdlib.h>\n\n");
    sb_printf(sb, "#define FX_SCALE INT64_C(%lld)\n", (long long)scale);
    if (has_i64_exp) {
        sb_append(sb, "#define EXPECTED_NUM ");
        c11_append_i64(sb, exp_num);
        sb_append(sb, "\n#define EXPECTED_DEN ");
        c11_append_i64(sb, exp_den);
        sb_append(sb, "\n\n");
    } else {
        sb_append(sb, "#define EXPECTED_NUM INT64_C(0)\n#define EXPECTED_DEN INT64_C(1)\n\n");
    }

    sb_append(sb,
        "static void fx_fail(const char *msg) { fprintf(stderr, \"FAIL_CLOSED: %s\\n\", msg); exit(1); }\n"
        "static int64_t fx_neg(int64_t a) {\n"
        "    int64_t r = 0; if (__builtin_sub_overflow(0, a, &r)) fx_fail(\"signed overflow\"); return r;\n}\n"
        "static int64_t fx_add(int64_t a, int64_t b) {\n"
        "    int64_t r = 0; if (__builtin_add_overflow(a, b, &r)) fx_fail(\"addition overflow\"); return r;\n}\n"
        "static int64_t fx_sub(int64_t a, int64_t b) {\n"
        "    int64_t r = 0; if (__builtin_sub_overflow(a, b, &r)) fx_fail(\"subtraction overflow\"); return r;\n}\n"
        "static int64_t fx_mul(int64_t a, int64_t b) {\n"
        "    int64_t p = 0; if (__builtin_mul_overflow(a, b, &p)) fx_fail(\"multiplication overflow\"); return p / FX_SCALE;\n}\n"
        "static int64_t fx_div(int64_t a, int64_t b) {\n"
        "    if (b == 0) fx_fail(\"division by zero\");\n"
        "    if (a == INT64_MIN && b == -1) fx_fail(\"signed division overflow\");\n"
        "    int64_t p = 0; if (__builtin_mul_overflow(a, FX_SCALE, &p)) fx_fail(\"division scale overflow\");\n"
        "    return p / b;\n}\n"
        "static int64_t fx_mod(int64_t a, int64_t b) {\n"
        "    if (b == 0) fx_fail(\"modulo by zero\");\n"
        "    if (a == INT64_MIN && b == -1) fx_fail(\"signed modulo overflow\");\n"
        "    int64_t rem = a % b;\n"
        "    if (rem != 0 && ((rem < 0) != (b < 0))) rem += b;\n"
        "    return rem;\n}\n"
        "static int64_t fx_pow_u(int64_t base, int64_t exp) {\n"
        "    int64_t res = FX_SCALE;\n"
        "    for (int64_t i = 0; i < exp; i++) res = fx_mul(res, base);\n"
        "    return res;\n}\n");

    if (feat.uses_abs) sb_append(sb, "static int64_t fx_abs(int64_t a) { return a < 0 ? fx_neg(a) : a; }\n");
    if (feat.uses_sign) sb_append(sb, "static int64_t fx_sign(int64_t a) { return a > 0 ? FX_SCALE : (a < 0 ? -FX_SCALE : 0); }\n");
    if (feat.uses_min) sb_append(sb, "static int64_t fx_min(int64_t a, int64_t b) { return a < b ? a : b; }\n");
    if (feat.uses_max) sb_append(sb, "static int64_t fx_max(int64_t a, int64_t b) { return a > b ? a : b; }\n");
    if (feat.uses_pct) sb_append(sb, "static int64_t fx_pct(int64_t a) { return fx_div(a, 100 * FX_SCALE); }\n");
    if (feat.uses_floor) {
        sb_append(sb, "static int64_t fx_floor(int64_t a) {\n"
                      "    int64_t rem = fx_mod(a, FX_SCALE); return fx_sub(a, rem);\n}\n");
    }
    if (feat.uses_ceil) {
        sb_append(sb, "static int64_t fx_ceil(int64_t a) {\n"
                      "    int64_t rem = fx_mod(a, FX_SCALE); return rem == 0 ? a : fx_add(fx_sub(a, rem), FX_SCALE);\n}\n");
    }
    if (feat.uses_trunc) {
        sb_append(sb, "static int64_t fx_trunc(int64_t a) { return (a / FX_SCALE) * FX_SCALE; }\n");
    }
    if (feat.uses_round) {
        sb_append(sb, "static int64_t fx_round(int64_t a) {\n"
                      "    int64_t h = FX_SCALE / 2, tmp = 0;\n"
                      "    if (a >= 0) { if (__builtin_add_overflow(a, h, &tmp)) fx_fail(\"round overflow\"); }\n"
                      "    else { if (__builtin_sub_overflow(a, h, &tmp)) fx_fail(\"round overflow\"); }\n"
                      "    return (tmp / FX_SCALE) * FX_SCALE;\n}\n");
    }
    if (feat.uses_fact) {
        sb_append(sb, "static int64_t fx_fact(int64_t a) {\n"
                      "    if (a < 0 || (a % FX_SCALE) != 0) fx_fail(\"factorial requires non-negative integer\");\n"
                      "    int64_t n = a / FX_SCALE, r = 1;\n"
                      "    for (int64_t i = 2; i <= n; i++) { if (__builtin_mul_overflow(r, i, &r)) fx_fail(\"fact overflow\"); }\n"
                      "    int64_t out = 0; if (__builtin_mul_overflow(r, FX_SCALE, &out)) fx_fail(\"fact scale overflow\");\n"
                      "    return out;\n}\n");
    }

    sb_append(sb, "\nint main(void) {\n");
    sb_append(sb, "    (void)fx_fail; (void)fx_neg; (void)fx_add; (void)fx_sub;\n"
                  "    (void)fx_mul; (void)fx_div; (void)fx_mod; (void)fx_pow_u;\n");
    sb_append(sb, "    int64_t fixed = ");
    c11_emit_fixed_node(res, res->root_idx, scale, sb);
    sb_append(sb, ";\n");
    if (has_i64_exp && res->has_exact) {
        sb_append(sb,
            "    int64_t lhs = 0, rhs_num = 0;\n"
            "    int ov1 = __builtin_mul_overflow(fixed, EXPECTED_DEN, &lhs);\n"
            "    int ov2 = __builtin_mul_overflow(EXPECTED_NUM, FX_SCALE, &rhs_num);\n"
            "    if (ov1 || ov2 || lhs != rhs_num) {\n"
            "        fprintf(stderr, \"LOSSY: fixed-point result differs from exact value (division truncation)\\n\");\n"
            "    }\n");
    } else if (res->has_exact) {
        sb_append(sb,
            "    fprintf(stderr, \"LOSSY: fixed-point result differs from exact value (huge rational denominator exceeds int64_t / division truncation)\\n\");\n");
    }
    sb_append(sb,
        "    if (FX_SCALE == 1) printf(\"%\" PRId64 \"\\n\", fixed);\n"
        "    else printf(\"%\" PRId64 \" (scale=%\" PRId64 \")\\n\", fixed, FX_SCALE);\n"
        "    return 0;\n}\n");
}

/* =========================================================================
 * x86-64 Assembly Generator (GNU as, .intel_syntax noprefix, System V ABI)
 * ========================================================================= */
typedef struct {
    StrBuf rodata;
    int lbl_id;
    int const_id;
    int div_label_used;
    int ov_label_used;
} AsmCtx;

static void asm_emit_sse_deg_to_rad(AsmCtx *ctx, StrBuf *code) {
    int cid = ctx->const_id++;
    sb_printf(&ctx->rodata, ".LC%d:\n    .double 0.017453292519943295\n", cid);
    sb_printf(code, "    mulsd xmm0, QWORD PTR [rip + .LC%d]\n", cid);
}

static void asm_emit_sse_rad_to_deg(AsmCtx *ctx, StrBuf *code) {
    int cid = ctx->const_id++;
    sb_printf(&ctx->rodata, ".LC%d:\n    .double 57.29577951308232\n", cid);
    sb_printf(code, "    mulsd xmm0, QWORD PTR [rip + .LC%d]\n", cid);
}

static void asm_emit_sse_factorial(AsmCtx *ctx, StrBuf *code) {
    int lid = ctx->lbl_id++;
    int c_one = ctx->const_id++;
    int c_max = ctx->const_id++;
    ctx->ov_label_used = 1;
    sb_printf(&ctx->rodata, ".LC%d:\n    .double 1.0\n", c_one);
    sb_printf(&ctx->rodata, ".LC%d:\n    .double 1000.0\n", c_max);
    sb_printf(code,
        "    pxor xmm1, xmm1\n"
        "    ucomisd xmm0, xmm1\n"
        "    jp .Loverflow_trap\n"
        "    jb .Loverflow_trap\n"
        "    ucomisd xmm0, QWORD PTR [rip + .LC%d]\n"
        "    ja .Loverflow_trap\n"
        "    cvttsd2si rcx, xmm0\n"
        "    cvtsi2sd xmm2, rcx\n"
        "    ucomisd xmm0, xmm2\n"
        "    jne .Loverflow_trap\n"
        "    movsd xmm0, QWORD PTR [rip + .LC%d]\n"
        "    cmp rcx, 2\n"
        "    jl .Lfact_done_%d\n"
        "    mov rdx, 2\n"
        ".Lfact_loop_%d:\n"
        "    cvtsi2sd xmm1, rdx\n"
        "    mulsd xmm0, xmm1\n"
        "    inc rdx\n"
        "    cmp rdx, rcx\n"
        "    jle .Lfact_loop_%d\n"
        ".Lfact_done_%d:\n",
        c_max, c_one, lid, lid, lid, lid);
}

static void asm_emit_sse_node(const CalcResult *res, int idx, AsmCtx *ctx, StrBuf *code) {
    const AstNode *n = &res->nodes[idx];
    switch (n->kind) {
        case NODE_LITERAL: {
            double v = strtod(n->raw, NULL);
            if (!isfinite(v)) v = 0.0;
            char buf[64];
            calc_format_float64(v, buf, sizeof(buf));
            int cid = ctx->const_id++;
            sb_printf(&ctx->rodata, ".LC%d:\n    .double %s\n", cid, buf);
            sb_printf(code, "    movsd xmm0, QWORD PTR [rip + .LC%d]\n", cid);
            break;
        }
        case NODE_IDENT: {
            double v = 0.0;
            const PhysConst *c = consts_find(n->raw, strlen(n->raw));
            if (c) v = c->d_val;
            char buf[64];
            calc_format_float64(v, buf, sizeof(buf));
            int cid = ctx->const_id++;
            sb_printf(&ctx->rodata, ".LC%d:\n    .double %s /* %s */\n", cid, buf, n->raw);
            sb_printf(code, "    movsd xmm0, QWORD PTR [rip + .LC%d]\n", cid);
            break;
        }
        case NODE_GROUP:
            asm_emit_sse_node(res, n->left, ctx, code);
            break;
        case NODE_UNARY:
            asm_emit_sse_node(res, n->left, ctx, code);
            if (n->op == '-') {
                int cid = ctx->const_id++;
                sb_printf(&ctx->rodata, ".balign 16\n.LC%d:\n    .quad 0x8000000000000000, 0\n", cid);
                sb_printf(code, "    xorpd xmm0, XMMWORD PTR [rip + .LC%d]\n", cid);
            }
            break;
        case NODE_POSTFIX:
            asm_emit_sse_node(res, n->left, ctx, code);
            asm_emit_sse_factorial(ctx, code);
            break;
        case NODE_BINARY: {
            asm_emit_sse_node(res, n->left, ctx, code);
            sb_append(code, "    sub rsp, 16\n    movsd QWORD PTR [rsp], xmm0\n");
            asm_emit_sse_node(res, n->right, ctx, code);
            sb_append(code, "    movsd xmm1, xmm0\n    movsd xmm0, QWORD PTR [rsp]\n    add rsp, 16\n");
            if (n->op == '+') sb_append(code, "    addsd xmm0, xmm1\n");
            else if (n->op == '-') sb_append(code, "    subsd xmm0, xmm1\n");
            else if (n->op == '*') sb_append(code, "    mulsd xmm0, xmm1\n");
            else if (n->op == '/') {
                ctx->div_label_used = 1;
                sb_append(code, "    pxor xmm2, xmm2\n    ucomisd xmm1, xmm2\n    jp .Ldiv_zero_trap\n    je .Ldiv_zero_trap\n    divsd xmm0, xmm1\n");
            } else if (n->op == '%') {
                ctx->div_label_used = 1;
                sb_append(code, "    pxor xmm2, xmm2\n    ucomisd xmm1, xmm2\n    jp .Ldiv_zero_trap\n    je .Ldiv_zero_trap\n");
                sb_append(code, "    sub rsp, 16\n    movsd QWORD PTR [rsp], xmm0\n    movsd QWORD PTR [rsp+8], xmm1\n"
                                "    divsd xmm0, xmm1\n    call floor@PLT\n"
                                "    movsd xmm1, QWORD PTR [rsp+8]\n    mulsd xmm0, xmm1\n"
                                "    movsd xmm1, xmm0\n    movsd xmm0, QWORD PTR [rsp]\n    add rsp, 16\n    subsd xmm0, xmm1\n");
            } else if (n->op == '^') {
                ctx->ov_label_used = 1;
                sb_append(code, "    call pow@PLT\n    ucomisd xmm0, xmm0\n    jp .Loverflow_trap\n");
            }
            break;
        }
        case NODE_CALL: {
            const char *fn = n->raw;
            int deg = (res->angle_mode == ANGLE_DEG);
            if (n->arg_count == 1) {
                asm_emit_sse_node(res, n->args[0], ctx, code);
                if (strcmp(fn, "sqrt") == 0) {
                    ctx->ov_label_used = 1;
                    sb_append(code, "    pxor xmm1, xmm1\n    ucomisd xmm0, xmm1\n    jp .Loverflow_trap\n    jb .Loverflow_trap\n    sqrtsd xmm0, xmm0\n");
                } else if (strcmp(fn, "abs") == 0) {
                    int cid = ctx->const_id++;
                    sb_printf(&ctx->rodata, ".balign 16\n.LC%d:\n    .quad 0x7fffffffffffffff, 0\n", cid);
                    sb_printf(code, "    andpd xmm0, XMMWORD PTR [rip + .LC%d]\n", cid);
                } else if (strcmp(fn, "fact") == 0) {
                    asm_emit_sse_factorial(ctx, code);
                } else if (strcmp(fn, "pct") == 0) {
                    int cid = ctx->const_id++;
                    sb_printf(&ctx->rodata, ".LC%d:\n    .double 100.0\n", cid);
                    sb_printf(code, "    divsd xmm0, QWORD PTR [rip + .LC%d]\n", cid);
                } else if (strcmp(fn, "deg") == 0) {
                    asm_emit_sse_rad_to_deg(ctx, code);
                } else if (strcmp(fn, "rad") == 0) {
                    asm_emit_sse_deg_to_rad(ctx, code);
                } else if (strcmp(fn, "sign") == 0) {
                    int lid = ctx->lbl_id++;
                    int c_pos = ctx->const_id++;
                    int c_neg = ctx->const_id++;
                    ctx->ov_label_used = 1;
                    sb_printf(&ctx->rodata, ".LC%d:\n    .double 1.0\n", c_pos);
                    sb_printf(&ctx->rodata, ".LC%d:\n    .double -1.0\n", c_neg);
                    sb_printf(code,
                        "    pxor xmm1, xmm1\n    ucomisd xmm0, xmm1\n    jp .Loverflow_trap\n    ja .Lsign_pos_%d\n"
                        "    jb .Lsign_neg_%d\n    pxor xmm0, xmm0\n    jmp .Lsign_done_%d\n"
                        ".Lsign_pos_%d:\n    movsd xmm0, QWORD PTR [rip + .LC%d]\n    jmp .Lsign_done_%d\n"
                        ".Lsign_neg_%d:\n    movsd xmm0, QWORD PTR [rip + .LC%d]\n"
                        ".Lsign_done_%d:\n",
                        lid, lid, lid, lid, c_pos, lid, lid, c_neg, lid);
                } else {
                    const char *libm_fn = fn;
                    if (strcmp(fn, "ln") == 0) libm_fn = "log";
                    else if (strcmp(fn, "log") == 0) libm_fn = "log10";
                    if (deg && strcmp(fn, "tan") == 0) {
                        int c180 = ctx->const_id++;
                        int c90 = ctx->const_id++;
                        int ceps = ctx->const_id++;
                        int cmask = ctx->const_id++;
                        ctx->ov_label_used = 1;
                        sb_printf(&ctx->rodata, ".LC%d:\n    .double 180.0\n", c180);
                        sb_printf(&ctx->rodata, ".LC%d:\n    .double 90.0\n", c90);
                        sb_printf(&ctx->rodata, ".LC%d:\n    .double 1e-12\n", ceps);
                        sb_printf(&ctx->rodata, ".balign 16\n.LC%d:\n    .quad 0x7fffffffffffffff, 0\n", cmask);
                        sb_printf(code,
                            "    sub rsp, 16\n    movsd QWORD PTR [rsp], xmm0\n"
                            "    movsd xmm1, QWORD PTR [rip + .LC%d]\n    call fmod@PLT\n"
                            "    andpd xmm0, XMMWORD PTR [rip + .LC%d]\n"
                            "    subsd xmm0, QWORD PTR [rip + .LC%d]\n"
                            "    andpd xmm0, XMMWORD PTR [rip + .LC%d]\n"
                            "    ucomisd xmm0, QWORD PTR [rip + .LC%d]\n"
                            "    jb .Loverflow_trap\n"
                            "    movsd xmm0, QWORD PTR [rsp]\n    add rsp, 16\n",
                            c180, cmask, c90, cmask, ceps);
                        asm_emit_sse_deg_to_rad(ctx, code);
                    } else if (deg && (strcmp(fn, "sin") == 0 || strcmp(fn, "cos") == 0)) {
                        asm_emit_sse_deg_to_rad(ctx, code);
                    }
                    if (strcmp(fn, "sin") == 0 || strcmp(fn, "cos") == 0 || strcmp(fn, "tan") == 0 ||
                        strcmp(fn, "asin") == 0 || strcmp(fn, "acos") == 0 || strcmp(fn, "atan") == 0 ||
                        strcmp(fn, "sinh") == 0 || strcmp(fn, "cosh") == 0 || strcmp(fn, "tanh") == 0 ||
                        strcmp(fn, "asinh") == 0 || strcmp(fn, "acosh") == 0 || strcmp(fn, "atanh") == 0 ||
                        strcmp(fn, "exp") == 0 || strcmp(fn, "expm1") == 0 ||
                        strcmp(libm_fn, "log") == 0 || strcmp(libm_fn, "log10") == 0 ||
                        strcmp(fn, "log2") == 0 || strcmp(fn, "cbrt") == 0 ||
                        strcmp(fn, "floor") == 0 || strcmp(fn, "ceil") == 0 ||
                        strcmp(fn, "round") == 0 || strcmp(fn, "trunc") == 0) {
                        ctx->ov_label_used = 1;
                        sb_printf(code, "    call %s@PLT\n    ucomisd xmm0, xmm0\n    jp .Loverflow_trap\n", libm_fn);
                        if (deg && (strcmp(fn, "asin") == 0 || strcmp(fn, "acos") == 0 || strcmp(fn, "atan") == 0)) {
                            asm_emit_sse_rad_to_deg(ctx, code);
                        }
                    }
                }
            } else if (n->arg_count >= 2) {
                asm_emit_sse_node(res, n->args[0], ctx, code);
                for (int k = 1; k < n->arg_count; k++) {
                    sb_append(code, "    sub rsp, 16\n    movsd QWORD PTR [rsp], xmm0\n");
                    asm_emit_sse_node(res, n->args[k], ctx, code);
                    sb_append(code, "    movsd xmm1, xmm0\n    movsd xmm0, QWORD PTR [rsp]\n    add rsp, 16\n");
                    if (strcmp(fn, "min") == 0) sb_append(code, "    minsd xmm0, xmm1\n");
                    else if (strcmp(fn, "max") == 0) sb_append(code, "    maxsd xmm0, xmm1\n");
                    else if (k == 1 && strcmp(fn, "log") == 0) {
                        ctx->div_label_used = 1;
                        ctx->ov_label_used = 1;
                        sb_append(code,
                            "    sub rsp, 16\n    movsd QWORD PTR [rsp+8], xmm0\n    movsd xmm0, xmm1\n"
                            "    call log@PLT\n    movsd QWORD PTR [rsp], xmm0\n    movsd xmm0, QWORD PTR [rsp+8]\n"
                            "    call log@PLT\n    movsd xmm1, xmm0\n"
                            "    movsd xmm0, QWORD PTR [rsp]\n    add rsp, 16\n"
                            "    pxor xmm2, xmm2\n    ucomisd xmm1, xmm2\n    jp .Ldiv_zero_trap\n    je .Ldiv_zero_trap\n"
                            "    divsd xmm0, xmm1\n    ucomisd xmm0, xmm0\n    jp .Loverflow_trap\n");
                    } else if (k == 1 && (strcmp(fn, "atan2") == 0 || strcmp(fn, "hypot") == 0)) {
                        ctx->ov_label_used = 1;
                        sb_printf(code, "    call %s@PLT\n    ucomisd xmm0, xmm0\n    jp .Loverflow_trap\n", fn);
                        if (deg && strcmp(fn, "atan2") == 0) {
                            asm_emit_sse_rad_to_deg(ctx, code);
                        }
                    }
                }
            }
            break;
        }
    }
}

static void asm_emit_int_node(const CalcResult *res, int idx, int64_t scale, AsmCtx *ctx, StrBuf *code) {
    const AstNode *n = &res->nodes[idx];
    switch (n->kind) {
        case NODE_LITERAL: {
            BigRat r, sr, prod;
            int64_t v = 0;
            rat_from_sci_literal(&r, n->raw, strlen(n->raw));
            rat_from_i64(&sr, scale, 1);
            rat_mul(&prod, &r, &sr);
            rat_to_i64_exact(&prod, &v);
            sb_printf(code, "    mov rax, %lld\n", (long long)v);
            break;
        }
        case NODE_IDENT: {
            const PhysConst *c = consts_find(n->raw, strlen(n->raw));
            BigRat cr, sr, prod;
            int64_t v = 0;
            consts_get_exact_rat(c, &cr);
            rat_from_i64(&sr, scale, 1);
            rat_mul(&prod, &cr, &sr);
            rat_to_i64_exact(&prod, &v);
            sb_printf(code, "    mov rax, %lld\n", (long long)v);
            break;
        }
        case NODE_GROUP:
            asm_emit_int_node(res, n->left, scale, ctx, code);
            break;
        case NODE_UNARY:
            asm_emit_int_node(res, n->left, scale, ctx, code);
            if (n->op == '-') {
                ctx->ov_label_used = 1;
                sb_append(code, "    neg rax\n    jo .Loverflow_trap\n");
            }
            break;
        case NODE_BINARY: {
            if (n->op == '^') {
                long ev = 0;
                node_is_exact_int_literal(res, n->right, &ev);
                int lid = ctx->lbl_id++;
                asm_emit_int_node(res, n->left, scale, ctx, code);
                sb_printf(code, "    mov rbx, rax\n    mov rax, %lld\n    mov rcx, %ld\n"
                                "    test rcx, rcx\n    jz .Lpow_done_%d\n",
                          (long long)scale, ev, lid);
                if (scale == 1) {
                    ctx->ov_label_used = 1;
                    sb_printf(code, ".Lpow_loop_%d:\n    imul rax, rbx\n    jo .Loverflow_trap\n    dec rcx\n    jnz .Lpow_loop_%d\n", lid, lid);
                } else {
                    ctx->ov_label_used = 1;
                    sb_printf(code, "    mov r12, %lld\n.Lpow_loop_%d:\n    imul rbx\n    jo .Loverflow_trap\n    idiv r12\n    dec rcx\n    jnz .Lpow_loop_%d\n",
                              (long long)scale, lid, lid);
                }
                sb_printf(code, ".Lpow_done_%d:\n", lid);
                break;
            }
            asm_emit_int_node(res, n->left, scale, ctx, code);
            sb_append(code, "    push rax\n");
            asm_emit_int_node(res, n->right, scale, ctx, code);
            sb_append(code, "    mov rcx, rax\n    pop rax\n");
            ctx->ov_label_used = 1;
            if (n->op == '+') {
                sb_append(code, "    add rax, rcx\n    jo .Loverflow_trap\n");
            } else if (n->op == '-') {
                sb_append(code, "    sub rax, rcx\n    jo .Loverflow_trap\n");
            } else if (n->op == '*') {
                sb_append(code, "    imul rcx\n    jo .Loverflow_trap\n");
                if (scale != 1) {
                    sb_printf(code, "    mov rbx, %lld\n    cqo\n    idiv rbx\n", (long long)scale);
                }
            } else if (n->op == '/') {
                ctx->div_label_used = 1;
                int lid = ctx->lbl_id++;
                sb_append(code, "    test rcx, rcx\n    jz .Ldiv_zero_trap\n");
                sb_printf(code, "    cmp rcx, -1\n    jne .Lidiv_ok_%d\n    mov rbx, -9223372036854775808\n    cmp rax, rbx\n    je .Loverflow_trap\n.Lidiv_ok_%d:\n", lid, lid);
                if (scale != 1) {
                    sb_printf(code, "    mov rbx, %lld\n    imul rbx\n    jo .Loverflow_trap\n", (long long)scale);
                } else {
                    sb_append(code, "    cqo\n");
                }
                sb_append(code, "    idiv rcx\n");
            } else if (n->op == '%') {
                ctx->div_label_used = 1;
                int lid = ctx->lbl_id++;
                sb_printf(code,
                    "    test rcx, rcx\n    jz .Ldiv_zero_trap\n"
                    "    cmp rcx, -1\n    jne .Lmod_div_ok_%d\n    mov rbx, -9223372036854775808\n    cmp rax, rbx\n    je .Loverflow_trap\n"
                    ".Lmod_div_ok_%d:\n"
                    "    cqo\n    idiv rcx\n"
                    "    mov rax, rdx\n"
                    "    test rax, rax\n    jz .Lmod_done_%d\n"
                    "    mov rbx, rax\n    xor rbx, rcx\n    jns .Lmod_done_%d\n"
                    "    add rax, rcx\n"
                    ".Lmod_done_%d:\n",
                    lid, lid, lid, lid, lid);
            }
            break;
        }
        case NODE_CALL: {
            if (strcmp(n->raw, "abs") == 0) {
                int lid = ctx->lbl_id++;
                ctx->ov_label_used = 1;
                asm_emit_int_node(res, n->args[0], scale, ctx, code);
                sb_printf(code, "    test rax, rax\n    jns .Labs_done_%d\n    neg rax\n    jo .Loverflow_trap\n.Labs_done_%d:\n", lid, lid);
            } else if ((strcmp(n->raw, "min") == 0 || strcmp(n->raw, "max") == 0) && n->arg_count >= 2) {
                asm_emit_int_node(res, n->args[0], scale, ctx, code);
                for (int k = 1; k < n->arg_count; k++) {
                    sb_append(code, "    push rax\n");
                    asm_emit_int_node(res, n->args[k], scale, ctx, code);
                    sb_append(code, "    pop rcx\n    cmp rcx, rax\n");
                    if (strcmp(n->raw, "min") == 0) sb_append(code, "    cmovl rax, rcx\n");
                    else sb_append(code, "    cmovg rax, rcx\n");
                }
            } else {
                asm_emit_int_node(res, n->args[0], scale, ctx, code);
            }
            break;
        }
        default:
            sb_append(code, "    xor eax, eax\n");
            break;
    }
}

void calc_generate_asm(const CalcResult *res, StrBuf *sb) {
    sb_append(sb, ".intel_syntax noprefix\n");
    sb_append(sb, "/* STATUS: SPEC_GENERATED_ONLY (GNU as / 教育的・概念コード: 実機最適化前) */\n");
    if (!res->has_ast || res->root_idx < 0) {
        if (!res->expr[0] && !res->block_reason[0]) {
            sb_append(sb, "/* 待機中: 左の電卓で式を入力して「=」を押すと、x86-64 アセンブリがここに生成されます */\n");
        } else {
            sb_append(sb, "/* 生成不可: 構文エラーまたは入力不正のためアセンブリを生成できません */\n");
        }
        return;
    }

    AstFeatures feat;
    memset(&feat, 0, sizeof(feat));
    scan_ast_features(res, res->root_idx, &feat);

    if (feat.uses_ans || feat.uses_gcd || feat.uses_lcm || feat.uses_ncr || feat.uses_npr) {
        sb_append(sb, "/* STATUS: CONCEPTUAL_ONLY / UNSUPPORTED (単体x86-64アセンブリで未実装の識別子/関数を含むため生成不可) */\n");
        return;
    }

    int64_t scale = 1;
    int use_fixed_int = 0;
    if (res->status != CALC_FLOAT_ONLY && !feat.uses_float_only &&
        !feat.uses_sign && !feat.uses_floor && !feat.uses_ceil &&
        !feat.uses_round && !feat.uses_trunc && !feat.uses_pct &&
        !feat.uses_fact && !feat.uses_gcd && !feat.uses_lcm &&
        !feat.uses_ncr && !feat.uses_npr && !feat.uses_sqrt) {
        if (c11_scale_pow10(feat.scale_digits, &scale) &&
            c11_can_fixed(res, res->root_idx, scale) &&
            c11_exact_fits_fixed(res, scale)) {
            use_fixed_int = 1;
        }
    }

    AsmCtx ctx;
    memset(&ctx, 0, sizeof(ctx));
    sb_init(&ctx.rodata);
    StrBuf code;
    sb_init(&code);

    if (use_fixed_int) {
        sb_printf(sb, "/* Mode: Fixed-point int64_t (scale = %lld), fixed-point division truncates fractional remainder */\n",
                  (long long)scale);
        sb_append(sb, "/* System V AMD64 ABI: saves/restores callee-saved rbx, r12; returns int64_t in rax */\n");
        asm_emit_int_node(res, res->root_idx, scale, &ctx, &code);
        sb_append(sb, ".text\n.globl eval_expr\n.type eval_expr, @function\neval_expr:\n");
        sb_append(sb, "    push rbx\n    push r12\n    sub rsp, 8\n");
        sb_append(sb, code.data);
        sb_append(sb, "    add rsp, 8\n    pop r12\n    pop rbx\n    ret\n");
    } else {
        sb_append(sb, "/* Mode: SSE2 Scalar Floating-Point (double in xmm0), 16-byte stack aligned for libm calls */\n");
        sb_append(sb, "/* System V AMD64 ABI: saves/restores callee-saved rbx, r12; returns double in xmm0 */\n");
        asm_emit_sse_node(res, res->root_idx, &ctx, &code);
        if (ctx.rodata.len > 0) {
            sb_append(sb, ".section .rodata\n.align 16\n");
            sb_append(sb, ctx.rodata.data);
        }
        sb_append(sb, "\n.text\n.globl eval_expr\n.type eval_expr, @function\neval_expr:\n");
        sb_append(sb, "    push rbx\n    push r12\n    sub rsp, 8\n");
        sb_append(sb, code.data);
        sb_append(sb, "    add rsp, 8\n    pop r12\n    pop rbx\n    ret\n");
    }

    if (ctx.div_label_used) {
        sb_append(sb, ".Ldiv_zero_trap:\n    ud2\n");
    }
    if (ctx.ov_label_used) {
        sb_append(sb, ".Loverflow_trap:\n    ud2\n");
    }
    sb_append(sb, "\n.section .note.GNU-stack,\"\",@progbits\n");

    sb_free(&ctx.rodata);
    sb_free(&code);
}
