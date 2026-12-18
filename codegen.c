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
 * SMT-LIB2 Generator (External Z3 / cvc5 Solver)
 * ========================================================================= */
static void smt_append_rat(StrBuf *sb, const BigRat *r) {
    char num_s[7000], den_s[7000];
    if (bn_to_dec_str(&r->num, num_s, sizeof(num_s)) != BN_OK ||
        bn_to_dec_str(&r->den, den_s, sizeof(den_s)) != BN_OK) {
        sb_append(sb, "0.0");
        return;
    }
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
}

typedef struct {
    StrBuf decls;
    StrBuf asserts;
    int sqrt_counter;
    int emitted_funcs[64];
    int emitted_consts[8];
} SmtCtx;

static void smt_emit_uninterp_decl(SmtCtx *ctx, const char *name, int argc) {
    /* Deduplicate by simple table */
    static const char *names[32];
    static int counts[32];
    (void)names;
    (void)counts;
    /* Use linear scan over ctx->asserts? Better: local fixed array inside SmtCtx?
     * Let's keep a small static list of known uninterpreted names indexed deterministically. */
    static const char *const k_uninterp[] = {
        "sin", "cos", "tan", "asin", "acos", "atan", "atan2",
        "sinh", "cosh", "tanh", "asinh", "acosh", "atanh",
        "exp", "expm1", "ln", "log10", "log2", "log", "log_base",
        "cbrt", "hypot", "deg", "rad",
        "gcd", "lcm", "fact", "ncr", "npr", "pow"
    };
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

static void smt_emit_node(const CalcResult *res, int idx, SmtCtx *ctx, StrBuf *out) {
    const AstNode *n = &res->nodes[idx];
    switch (n->kind) {
        case NODE_LITERAL: {
            BigRat r;
            if (rat_from_sci_literal(&r, n->raw, strlen(n->raw)) == BN_OK) {
                smt_append_rat(out, &r);
            } else {
                sb_printf(out, "%s", n->raw);
            }
            break;
        }
        case NODE_IDENT: {
            if (strcmp(n->raw, "ans") == 0) {
                if (!ctx->emitted_consts[0]) {
                    ctx->emitted_consts[0] = 1;
                    sb_append(&ctx->decls, "(declare-const ans Real)\n");
                }
                sb_append(out, "ans");
                break;
            }
            const PhysConst *c = consts_find(n->raw, strlen(n->raw));
            if (c && c->kind != CONST_MATH_FLOAT) {
                BigRat cr;
                if (consts_get_exact_rat(c, &cr)) {
                    smt_append_rat(out, &cr);
                    break;
                }
            }
            int cid = 1;
            if (strcmp(n->raw, "pi") == 0) cid = 1;
            else if (strcmp(n->raw, "e") == 0) cid = 2;
            else if (strcmp(n->raw, "tau") == 0) cid = 3;
            else if (strcmp(n->raw, "hbar") == 0) cid = 4;
            if (!ctx->emitted_consts[cid]) {
                ctx->emitted_consts[cid] = 1;
                sb_printf(&ctx->decls, "(declare-const %s Real) ;; 未解釈: ソルバーは近似の意味を持たない\n", n->raw);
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
            smt_emit_uninterp_decl(ctx, "fact", 1);
            sb_append(out, "(fv_fact ");
            smt_emit_node(res, n->left, ctx, out);
            sb_append(out, ")");
            break;
        }
        case NODE_BINARY: {
            StrBuf l, r;
            sb_init(&l);
            sb_init(&r);
            smt_emit_node(res, n->left, ctx, &l);
            smt_emit_node(res, n->right, ctx, &r);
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
                if (node_is_exact_int_literal(res, n->right, &ev) && ev >= -32L && ev <= 32L) {
                    if (ev == 0L) {
                        sb_append(out, "1.0");
                    } else if (ev > 0L) {
                        if (ev == 1L) sb_append(out, l.data);
                        else {
                            sb_append(out, "(*");
                            for (long k = 0; k < ev; k++) sb_printf(out, " %s", l.data);
                            sb_append(out, ")");
                        }
                    } else {
                        long ae = -ev;
                        sb_printf(&ctx->asserts, "(assert (distinct %s 0.0))\n", l.data);
                        if (ae == 1L) {
                            sb_printf(out, "(/ 1.0 %s)", l.data);
                        } else {
                            sb_append(out, "(/ 1.0 (*");
                            for (long k = 0; k < ae; k++) sb_printf(out, " %s", l.data);
                            sb_append(out, "))");
                        }
                    }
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

void calc_generate_smt(const CalcResult *res, StrBuf *sb) {
    sb_append(sb, ";; STATUS: SPEC_GENERATED_ONLY (External solver required)\n");
    sb_append(sb, ";; Z3 / cvc5 等の外部SMTソルバーで検証してください（サーバー内では未証明）。\n");
    if (!res->has_ast || res->root_idx < 0) {
        if (!res->expr[0] && !res->block_reason[0]) {
            sb_append(sb, ";; 待機中: 左の電卓で式を入力して「=」を押すと、SMT-LIB2 仕様がここに生成されます。\n");
        } else {
            sb_append(sb, ";; 生成不可: 構文エラーまたは入力不正のためASTが構築されませんでした。\n");
            if (res->block_reason[0]) sb_printf(sb, ";; 理由: %s\n", res->block_reason);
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

    sb_printf(sb, ";; 式: %s\n", res->expr);
    sb_append(sb, "(set-logic ALL)\n");
    sb_append(sb, "(declare-const result Real)\n");
    if (ctx.decls.len > 0) sb_append(sb, ctx.decls.data);
    if (ctx.asserts.len > 0) sb_append(sb, ctx.asserts.data);
    sb_printf(sb, "(assert (= result %s))\n", expr_smt.data);

    if (res->status == CALC_FLOAT_ONLY) {
        sb_append(sb, ";; 厳密有理数なし (FLOAT_ONLY): 超越関数・無理数・未解釈記号を含むため、\n");
        sb_append(sb, ";; 厳密値との一致反証アサーションは出力を省略します。\n");
    } else if (res->has_exact) {
        StrBuf ex_smt;
        sb_init(&ex_smt);
        smt_append_rat(&ex_smt, &res->exact_rat);
        sb_printf(sb, ";; 厳密値反証チェック: unsat であれば System B と理論一致\n");
        sb_printf(sb, "(assert (not (= result %s)))\n", ex_smt.data);
        sb_free(&ex_smt);
    } else {
        sb_printf(sb, ";; Fail-Closed遮断: %s\n", res->block_reason);
    }
    sb_append(sb, "(check-sat)\n");

    sb_free(&expr_smt);
    sb_free(&ctx.decls);
    sb_free(&ctx.asserts);
}

/* =========================================================================
 * TLA+ Generator (External TLC Model Checker)
 * ========================================================================= */
static void tla_append_rat(StrBuf *sb, const BigRat *r) {
    char num_s[7000], den_s[7000];
    if (bn_to_dec_str(&r->num, num_s, sizeof(num_s)) != BN_OK ||
        bn_to_dec_str(&r->den, den_s, sizeof(den_s)) != BN_OK) {
        sb_append(sb, "<<0, 1>>");
        return;
    }
    sb_printf(sb, "<<%s, %s>>", num_s, den_s);
}

static void tla_emit_node(const CalcResult *res, int idx, StrBuf *sb) {
    const AstNode *n = &res->nodes[idx];
    switch (n->kind) {
        case NODE_LITERAL: {
            BigRat r;
            if (rat_from_sci_literal(&r, n->raw, strlen(n->raw)) == BN_OK) {
                tla_append_rat(sb, &r);
            } else {
                sb_printf(sb, "<<0, 1>>");
            }
            break;
        }
        case NODE_IDENT: {
            if (strcmp(n->raw, "ans") == 0) {
                sb_append(sb, "AnsVal");
                break;
            }
            const PhysConst *c = consts_find(n->raw, strlen(n->raw));
            if (c && c->kind != CONST_MATH_FLOAT) {
                BigRat cr;
                if (consts_get_exact_rat(c, &cr)) {
                    tla_append_rat(sb, &cr);
                    break;
                }
            }
            sb_printf(sb, "Const_%s", n->raw);
            break;
        }
        case NODE_GROUP:
            tla_emit_node(res, n->left, sb);
            break;
        case NODE_UNARY:
            if (n->op == '-') {
                sb_append(sb, "RatNeg(");
                tla_emit_node(res, n->left, sb);
                sb_append(sb, ")");
            } else {
                tla_emit_node(res, n->left, sb);
            }
            break;
        case NODE_POSTFIX:
            sb_append(sb, "Op_fact(");
            tla_emit_node(res, n->left, sb);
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
                    tla_emit_node(res, n->left, sb);
                    sb_printf(sb, ", %ld)", ev);
                    break;
                }
            }
            sb_printf(sb, "%s(", fn);
            tla_emit_node(res, n->left, sb);
            sb_append(sb, ", ");
            tla_emit_node(res, n->right, sb);
            sb_append(sb, ")");
            break;
        }
        case NODE_CALL: {
            const char *fn = n->raw;
            if (strcmp(fn, "abs") == 0) sb_append(sb, "RatAbs(");
            else if (strcmp(fn, "floor") == 0) sb_append(sb, "RatFloorRat(");
            else if (strcmp(fn, "min") == 0 && n->arg_count == 2) sb_append(sb, "RatMin(");
            else if (strcmp(fn, "max") == 0 && n->arg_count == 2) sb_append(sb, "RatMax(");
            else if (strcmp(fn, "pct") == 0) sb_append(sb, "RatPct(");
            else sb_printf(sb, "Op_%s(", fn);

            for (int k = 0; k < n->arg_count; k++) {
                if (k > 0) sb_append(sb, ", ");
                tla_emit_node(res, n->args[k], sb);
            }
            sb_append(sb, ")");
            break;
        }
    }
}

static void tla_collect_uninterp(const CalcResult *res, int idx, StrBuf *sb, int *seen_mask) {
    /* Bitmask bits: 0..27 functions, 28..31 math constants */
    static const char *const k_fns[] = {
        "sign", "ceil", "round", "trunc", "gcd", "lcm", "fact", "ncr", "npr", "sqrt",
        "sin", "cos", "tan", "asin", "acos", "atan", "atan2",
        "sinh", "cosh", "tanh", "asinh", "acosh", "atanh",
        "exp", "expm1", "ln", "log10", "log2", "log", "cbrt", "hypot", "deg", "rad"
    };
    const AstNode *n = &res->nodes[idx];
    if (n->kind == NODE_IDENT) {
        if (strcmp(n->raw, "ans") == 0 && !(seen_mask[1] & 1)) {
            seen_mask[1] |= 1;
            sb_append(sb, "CONSTANT AnsVal\n");
        } else if (strcmp(n->raw, "pi") == 0 && !(seen_mask[1] & 2)) {
            seen_mask[1] |= 2;
            sb_append(sb, "CONSTANT Const_pi \\* 未解釈定数: 無理数のためTLCは近似の意味を持たない\n");
        } else if (strcmp(n->raw, "e") == 0 && !(seen_mask[1] & 4)) {
            seen_mask[1] |= 4;
            sb_append(sb, "CONSTANT Const_e \\* 未解釈定数: 無理数のためTLCは近似の意味を持たない\n");
        } else if (strcmp(n->raw, "tau") == 0 && !(seen_mask[1] & 8)) {
            seen_mask[1] |= 8;
            sb_append(sb, "CONSTANT Const_tau \\* 未解釈定数: 無理数のためTLCは近似の意味を持たない\n");
        } else if (strcmp(n->raw, "hbar") == 0 && !(seen_mask[1] & 16)) {
            seen_mask[1] |= 16;
            sb_append(sb, "CONSTANT Const_hbar \\* 未解釈定数: 無理数のためTLCは近似の意味を持たない\n");
        }
    } else if (n->kind == NODE_GROUP || n->kind == NODE_UNARY) {
        tla_collect_uninterp(res, n->left, sb, seen_mask);
    } else if (n->kind == NODE_POSTFIX) {
        if (!(seen_mask[0] & (1 << 6))) {
            seen_mask[0] |= (1 << 6);
            sb_append(sb, "CONSTANT Op_fact(_) \\* 未解釈演算子\n");
        }
        tla_collect_uninterp(res, n->left, sb, seen_mask);
    } else if (n->kind == NODE_BINARY) {
        if (n->op == '^') {
            long ev = 0;
            if ((!node_is_exact_int_literal(res, n->right, &ev) || ev < -32L || ev > 32L) && !(seen_mask[1] & 32)) {
                seen_mask[1] |= 32;
                sb_append(sb, "CONSTANT RatPow(_, _) \\* 未解釈べき乗\n");
            }
        }
        tla_collect_uninterp(res, n->left, sb, seen_mask);
        tla_collect_uninterp(res, n->right, sb, seen_mask);
    } else if (n->kind == NODE_CALL) {
        if ((strcmp(n->raw, "min") == 0 || strcmp(n->raw, "max") == 0) && n->arg_count > 2) {
            int bit = (strcmp(n->raw, "min") == 0) ? 10 : 11;
            if (!(seen_mask[1] & (1 << bit))) {
                seen_mask[1] |= (1 << bit);
                sb_printf(sb, "CONSTANT Op_%s(", n->raw);
                for (int k = 0; k < n->arg_count; k++) sb_append(sb, k == 0 ? "_" : ", _");
                sb_append(sb, ") \\* 未解釈多変数演算\n");
            }
        } else if (strcmp(n->raw, "abs") != 0 && strcmp(n->raw, "floor") != 0 &&
                   strcmp(n->raw, "pct") != 0 && strcmp(n->raw, "min") != 0 && strcmp(n->raw, "max") != 0) {
            for (size_t i = 0; i < sizeof(k_fns) / sizeof(k_fns[0]); i++) {
                if (strcmp(k_fns[i], n->raw) == 0) {
                    int word = (int)(i / 30);
                    int bit = (int)(i % 30);
                    if (!(seen_mask[word + 2] & (1 << bit))) {
                        seen_mask[word + 2] |= (1 << bit);
                        sb_printf(sb, "CONSTANT Op_%s(", n->raw);
                        for (int k = 0; k < n->arg_count; k++) sb_append(sb, k == 0 ? "_" : ", _");
                        sb_append(sb, ") \\* 未解釈関数: TLCは実数近似の意味を持たない\n");
                    }
                    break;
                }
            }
        }
        for (int k = 0; k < n->arg_count; k++) {
            tla_collect_uninterp(res, n->args[k], sb, seen_mask);
        }
    }
}

static void tla_collect_div_guards(const CalcResult *res, int idx, StrBuf *sb, int *count) {
    const AstNode *n = &res->nodes[idx];
    if (n->kind == NODE_GROUP || n->kind == NODE_UNARY || n->kind == NODE_POSTFIX) {
        tla_collect_div_guards(res, n->left, sb, count);
    } else if (n->kind == NODE_BINARY) {
        tla_collect_div_guards(res, n->left, sb, count);
        tla_collect_div_guards(res, n->right, sb, count);
        if (n->op == '/' || n->op == '%') {
            if (*count > 0) sb_append(sb, " \\/ ");
            sb_append(sb, "(");
            tla_emit_node(res, n->right, sb);
            sb_append(sb, "[1] = 0)");
            (*count)++;
        } else if (n->op == '^') {
            long ev = 0;
            if (node_is_exact_int_literal(res, n->right, &ev) && ev < 0) {
                if (*count > 0) sb_append(sb, " \\/ ");
                sb_append(sb, "(");
                tla_emit_node(res, n->left, sb);
                sb_append(sb, "[1] = 0)");
                (*count)++;
            }
        }
    } else if (n->kind == NODE_CALL) {
        for (int k = 0; k < n->arg_count; k++) {
            tla_collect_div_guards(res, n->args[k], sb, count);
        }
    }
}

void calc_generate_tla(const CalcResult *res, StrBuf *sb) {
    sb_append(sb, "\\* STATUS: SPEC_GENERATED_ONLY (TLC required)\n");
    sb_append(sb, "\\* 外部の TLC モデル検査器で検査してください（サーバー内では未証明）。\n");
    if (!res->has_ast || res->root_idx < 0) {
        if (!res->expr[0] && !res->block_reason[0]) {
            sb_append(sb, "\\* 待機中: 左の電卓で式を入力して「=」を押すと、TLA+ モジュールがここに生成されます。\n");
        } else {
            sb_append(sb, "\\* 生成不可: 構文エラーまたは入力不正のためASTが構築されませんでした。\n");
            if (res->block_reason[0]) sb_printf(sb, "\\* 理由: %s\n", res->block_reason);
        }
        return;
    }

    sb_append(sb, "---- MODULE FormalCalcSpec ----\n");
    sb_append(sb, "EXTENDS Integers\n\n");

    int mask[4] = {0, 0, 0, 0};
    StrBuf uninterp;
    sb_init(&uninterp);
    tla_collect_uninterp(res, res->root_idx, &uninterp, mask);
    if (uninterp.len > 0) {
        sb_append(sb, uninterp.data);
        sb_append(sb, "\n");
    }
    sb_free(&uninterp);

    sb_append(sb, "VARIABLES result, blocked, divZero\n");
    sb_append(sb, "vars == <<result, blocked, divZero>>\n\n");
    sb_append(sb, "RatNorm(n, d) == IF d < 0 THEN <<-n, -d>> ELSE <<n, d>>\n");
    sb_append(sb, "RatNeg(q) == <<-q[1], q[2]>>\n");
    sb_append(sb, "RatAbs(q) == <<IF q[1] < 0 THEN -q[1] ELSE q[1], q[2]>>\n");
    sb_append(sb, "RatAdd(a, b) == <<a[1] * b[2] + b[1] * a[2], a[2] * b[2]>>\n");
    sb_append(sb, "RatSub(a, b) == <<a[1] * b[2] - b[1] * a[2], a[2] * b[2]>>\n");
    sb_append(sb, "RatMul(a, b) == <<a[1] * b[1], a[2] * b[2]>>\n");
    sb_append(sb, "RatDiv(a, b) == IF b[1] = 0 THEN <<0, 1>> ELSE RatNorm(a[1] * b[2], a[2] * b[1])\n");
    sb_append(sb, "RatFloor(q) == IF q[2] = 0 THEN 0 ELSE q[1] \\div q[2]\n");
    sb_append(sb, "RatFloorRat(q) == <<RatFloor(q), 1>>\n");
    sb_append(sb, "RatMod(a, b) == IF b[1] = 0 THEN <<0, 1>> ELSE RatSub(a, RatMul(b, RatFloorRat(RatDiv(a, b))))\n");
    sb_append(sb, "RatMin(a, b) == IF a[1] * b[2] <= b[1] * a[2] THEN a ELSE b\n");
    sb_append(sb, "RatMax(a, b) == IF a[1] * b[2] >= b[1] * a[2] THEN a ELSE b\n");
    sb_append(sb, "RatPct(q) == <<q[1], q[2] * 100>>\n");
    sb_append(sb, "RECURSIVE RatPowPos(_, _)\n");
    sb_append(sb, "RatPowPos(q, k) == IF k <= 0 THEN <<1, 1>> ELSE RatMul(q, RatPowPos(q, k - 1))\n");
    sb_append(sb, "RatPowInt(q, k) == IF k >= 0 THEN RatPowPos(q, k) ELSE RatDiv(<<1, 1>>, RatPowPos(q, -k))\n\n");

    StrBuf div_guards;
    sb_init(&div_guards);
    int dg_count = 0;
    tla_collect_div_guards(res, res->root_idx, &div_guards, &dg_count);

    sb_append(sb, "Init ==\n");
    sb_append(sb, "    /\\ result = <<0, 1>>\n");
    sb_append(sb, "    /\\ blocked = FALSE\n");
    sb_append(sb, "    /\\ divZero = FALSE\n\n");

    sb_append(sb, "Evaluate ==\n");
    if (dg_count > 0) {
        sb_printf(sb, "    IF %s THEN\n", div_guards.data);
        sb_append(sb, "        /\\ divZero' = TRUE\n");
        sb_append(sb, "        /\\ blocked' = TRUE\n");
        sb_append(sb, "        /\\ UNCHANGED result\n");
        sb_append(sb, "    ELSE\n");
        sb_append(sb, "        /\\ divZero' = FALSE\n");
        sb_append(sb, "        /\\ blocked' = FALSE\n");
        sb_append(sb, "        /\\ result' = ");
        tla_emit_node(res, res->root_idx, sb);
        sb_append(sb, "\n\n");
    } else {
        sb_append(sb, "    /\\ divZero' = FALSE\n");
        sb_append(sb, "    /\\ blocked' = FALSE\n");
        sb_append(sb, "    /\\ result' = ");
        tla_emit_node(res, res->root_idx, sb);
        sb_append(sb, "\n\n");
    }
    sb_free(&div_guards);

    sb_append(sb, "Next == Evaluate \\/ UNCHANGED vars\n");
    sb_append(sb, "Spec == Init /\\ [][Next]_vars\n\n");
    sb_append(sb, "NoDivZero == ~divZero\n");
    sb_append(sb, "Bounded == result[2] > 0\n");
    if (res->status == CALC_FLOAT_ONLY) {
        sb_append(sb, "\\* FLOAT_ONLY 式のため厳密有理数との一致アサーションは省略\n");
        sb_append(sb, "ResultMatches == TRUE\n");
    } else if (res->has_exact) {
        char num_s[7000], den_s[7000];
        if (bn_to_dec_str(&res->exact_rat.num, num_s, sizeof(num_s)) == BN_OK &&
            bn_to_dec_str(&res->exact_rat.den, den_s, sizeof(den_s)) == BN_OK) {
            sb_printf(sb, "ResultMatches == (~blocked) => (result[1] * %s = %s * result[2])\n", den_s, num_s);
        } else {
            sb_append(sb, "ResultMatches == TRUE\n");
        }
    } else {
        sb_append(sb, "ResultMatches == blocked\n");
    }
    sb_append(sb, "Invariant == NoDivZero /\\ Bounded /\\ ResultMatches\n");
    sb_append(sb, "====\n");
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
            } else if (strcmp(fn, "min") == 0) sb_append(sb, "fv_min(");
            else if (strcmp(fn, "max") == 0) sb_append(sb, "fv_max(");
            else if (strcmp(fn, "gcd") == 0 || strcmp(fn, "lcm") == 0 ||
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

            if (strcmp(fn, "min") == 0 || strcmp(fn, "max") == 0) {
                /* Fold n-ary min/max as binary calls */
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
            sb_printf(sb, "INT64_C(%lld)", (long long)v);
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
            sb_printf(sb, "INT64_C(%lld) /* %s */", (long long)v, n->raw);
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
            if (res->block_reason[0]) sb_printf(sb, "/* 理由: %s */\n", res->block_reason);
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
        if (c11_scale_pow10(feat.scale_digits, &scale) && c11_can_fixed(res, res->root_idx, scale)) {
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
        if (feat.uses_ncr || feat.uses_npr) {
            sb_append(sb, "static double fv_ncr(double n, double k) {\n"
                          "    if (!isfinite(n) || !isfinite(k) || n != floor(n) || k != floor(k) || n < 0.0 || k < 0.0 || n > 1000.0 || k > 1000.0) fv_fail(\"ncr domain\");\n"
                          "    int nn = (int)n, kk = (int)k;\n"
                          "    if (kk > nn) return 0.0;\n"
                          "    if (kk > nn - kk) kk = nn - kk;\n"
                          "    double r = 1.0;\n"
                          "    for (int i = 1; i <= kk; i++) r = (r * (double)(nn - kk + i)) / (double)i;\n"
                          "    return r;\n}\n");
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
        sb_printf(sb, "#define EXPECTED_NUM INT64_C(%lld)\n", (long long)exp_num);
        sb_printf(sb, "#define EXPECTED_DEN INT64_C(%lld)\n\n", (long long)exp_den);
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
        if (c11_scale_pow10(feat.scale_digits, &scale) && c11_can_fixed(res, res->root_idx, scale)) {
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
