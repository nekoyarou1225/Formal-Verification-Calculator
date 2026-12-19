/*
 * SPDX-License-Identifier: MIT
 * Copyright (c) 2026 neko
 * 本ソフトウェアは現状のまま(AS IS)提供され、いかなる保証もありません。
 * 利用は自己責任で、作者(neko)は、法的に有効な範囲で、利用により生じた損害について責任を負いません。
 * 既知の制限は今後のアップデートで修正・改善する予定ですが、確約ではありません。
 */
#include "calc.h"
#include "perf.h"
#include <math.h>
#include <stdarg.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>

static const long double PI_L = 3.141592653589793238462643383279502884L;
static const double PI_D = 3.14159265358979323846;

static double c_fabs(double x) {
    return x < 0.0 ? -x : (x == 0.0 ? 0.0 : x);
}

static long double c_fabsl(long double x) {
    return x < 0.0L ? -x : (x == 0.0L ? 0.0L : x);
}

static double c_floor(double x) {
    if (!isfinite(x) || x == 0.0) return x;
    if (x >= 4503599627370496.0 || x <= -4503599627370496.0) return x;
    int64_t t = (int64_t)x;
    double d = (double)t;
    return (d > x) ? (d - 1.0) : d;
}

static long double c_floorl(long double x) {
    return floorl(x);
}

/* =========================================================================
 * Dynamic String Builder & HTML Escaper
 * ========================================================================= */
#ifdef FV_ENABLE_FAULT_INJECTION
#define FV_SB_MALLOC(sz)     fv_fi_malloc(sz)
#define FV_SB_REALLOC(p, sz) fv_fi_realloc((p), (sz))
#else
#define FV_SB_MALLOC(sz)     malloc(sz)
#define FV_SB_REALLOC(p, sz) realloc((p), (sz))
#endif

void sb_init(StrBuf *sb) {
    if (!sb) return;
    sb->cap = 4096U;
    sb->len = 0U;
    sb->err = 0;
    sb->data = (char *)FV_SB_MALLOC(sb->cap);
    if (!sb->data) {
        sb->cap = 0U;
        sb->err = 1;
        fv_perf_record_oom();
    } else {
        sb->data[0] = '\0';
        fv_perf_record_alloc(sb->cap);
    }
}

void sb_free(StrBuf *sb) {
    if (!sb) return;
    if (sb->data) {
        fv_perf_record_free(sb->cap);
    }
    free(sb->data);
    sb->data = NULL;
    sb->len = 0U;
    sb->cap = 0U;
    sb->err = 0;
}

static void sb_reserve(StrBuf *sb, size_t extra) {
    if (!sb || sb->err) return;
    if (extra > SIZE_MAX - sb->len - 1U) {
        sb->err = 1;
        return;
    }
    size_t needed = sb->len + extra + 1U;
    if (needed <= sb->cap) return;
    if (needed > (size_t)64U * 1024U * 1024U) {
        sb->err = 1;
        return;
    }
    size_t new_cap = sb->cap > 0U ? sb->cap : 4096U;
    while (new_cap < needed) {
        if (new_cap >= (size_t)64U * 1024U * 1024U) {
            sb->err = 1;
            return;
        }
        if (new_cap > (size_t)32U * 1024U * 1024U) {
            new_cap = (size_t)64U * 1024U * 1024U;
        } else {
            new_cap *= 2U;
        }
    }
    size_t old_cap = sb->cap;
    char *p = (char *)FV_SB_REALLOC(sb->data, new_cap);
    if (!p) {
        sb->err = 1;
        fv_perf_record_oom();
        return;
    }
    if (old_cap > 0U) fv_perf_record_free(old_cap);
    fv_perf_record_alloc(new_cap);
    sb->data = p;
    sb->cap = new_cap;
}

void sb_append_n(StrBuf *sb, const char *s, size_t n) {
    if (sb->err || !s || n == 0) return;
    sb_reserve(sb, n);
    if (sb->err) return;
    memcpy(sb->data + sb->len, s, n);
    sb->len += n;
    sb->data[sb->len] = '\0';
}

void sb_append(StrBuf *sb, const char *s) {
    if (!s) return;
    sb_append_n(sb, s, strlen(s));
}

void sb_printf(StrBuf *sb, const char *fmt, ...) {
    if (sb->err) return;
    va_list ap;
    va_start(ap, fmt);
    va_list ap2;
    va_copy(ap2, ap);
    int n = vsnprintf(NULL, 0, fmt, ap);
    va_end(ap);
    if (n < 0) {
        va_end(ap2);
        sb->err = 1;
        return;
    }
    sb_reserve(sb, (size_t)n);
    if (sb->err) {
        va_end(ap2);
        return;
    }
    vsnprintf(sb->data + sb->len, sb->cap - sb->len, fmt, ap2);
    va_end(ap2);
    sb->len += (size_t)n;
}

void sb_append_html(StrBuf *sb, const char *s) {
    if (!s) return;
    for (const char *p = s; *p; p++) {
        switch (*p) {
            case '&':  sb_append(sb, "&amp;"); break;
            case '<':  sb_append(sb, "&lt;"); break;
            case '>':  sb_append(sb, "&gt;"); break;
            case '"':  sb_append(sb, "&quot;"); break;
            case '\'': sb_append(sb, "&#39;"); break;
            default:   sb_append_n(sb, p, 1U); break;
        }
    }
}

/* =========================================================================
 * Status & Number Formatting
 * ========================================================================= */
const char *calc_status_name(CalcStatus st) {
    switch (st) {
        case CALC_PASS: return "PASS";
        case CALC_PRECISION_DRIFT: return "PRECISION_DRIFT";
        case CALC_FLOAT_ONLY: return "FLOAT_ONLY";
        case CALC_FAIL_CLOSED_BLOCKED:
        default: return "FAIL_CLOSED_BLOCKED";
    }
}

void calc_format_float64(double v, char *buf, size_t cap) {
    if (isnan(v)) {
        snprintf(buf, cap, "NaN");
        return;
    }
    if (isinf(v)) {
        snprintf(buf, cap, v < 0 ? "-Infinity" : "Infinity");
        return;
    }
    if (v == 0.0) {
        snprintf(buf, cap, signbit(v) ? "-0" : "0");
        return;
    }
    for (int prec = 1; prec <= 17; prec++) {
        snprintf(buf, cap, "%.*g", prec, v);
        char *endp = NULL;
        double back = strtod(buf, &endp);
        if (endp && *endp == '\0' && back == v) {
            return;
        }
    }
    snprintf(buf, cap, "%.17g", v);
}

void calc_format_ldouble(long double v, char *buf, size_t cap) {
    if (isnan(v)) {
        snprintf(buf, cap, "NaN");
        return;
    }
    if (isinf(v)) {
        snprintf(buf, cap, v < 0 ? "-Infinity" : "Infinity");
        return;
    }
    if (v == 0.0L) {
        snprintf(buf, cap, signbit(v) ? "-0" : "0");
        return;
    }
    snprintf(buf, cap, "%.21Lg", v);
}

void calc_format_display(double v, DisplayFmt fmt, int prec, char *buf, size_t cap) {
    if (prec != 6 && prec != 10 && prec != 15 && prec != 17) prec = 17;
    if (!isfinite(v) || v == 0.0 || (fmt == FMT_NORMAL && prec == 17)) {
        calc_format_float64(v, buf, cap);
        return;
    }
    if (fmt == FMT_SCI) {
        int frac = prec > 1 ? prec - 1 : 0;
        snprintf(buf, cap, "%.*e", frac, v);
        return;
    }
    if (fmt == FMT_ENG) {
        int neg = (v < 0.0);
        double av = neg ? -v : v;
        int e10 = (int)floor(log10(av));
        int eng_exp = (int)floor((double)e10 / 3.0) * 3;
        double mant = av;
        if (eng_exp < -300) {
            mant = av * pow(10.0, 300.0);
            mant = mant * pow(10.0, (double)(-eng_exp - 300));
        } else if (eng_exp > 300) {
            mant = av / pow(10.0, 300.0);
            mant = mant / pow(10.0, (double)(eng_exp - 300));
        } else if (eng_exp != 0) {
            mant = av / pow(10.0, (double)eng_exp);
        }
        while (mant > 0.0 && mant < 1.0) {
            mant *= 1000.0;
            eng_exp -= 3;
        }
        while (mant >= 1000.0) {
            mant *= 0.001;
            eng_exp += 3;
        }
        int int_digits = (mant >= 100.0) ? 3 : (mant >= 10.0 ? 2 : 1);
        int frac = prec > int_digits ? (prec - int_digits) : 0;
        char mbuf[64];
        snprintf(mbuf, sizeof(mbuf), "%.*f", frac, mant);
        double rmant = strtod(mbuf, NULL);
        if (rmant >= 1000.0) {
            mant *= 0.001;
            if (mant < 1.0) mant = 1.0;
            eng_exp += 3;
            int_digits = 1;
            frac = prec > 1 ? (prec - 1) : 0;
            snprintf(mbuf, sizeof(mbuf), "%.*f", frac, mant);
        } else {
            int new_digits = (rmant >= 100.0) ? 3 : (rmant >= 10.0 ? 2 : 1);
            if (new_digits != int_digits) {
                int_digits = new_digits;
                frac = prec > int_digits ? (prec - int_digits) : 0;
                snprintf(mbuf, sizeof(mbuf), "%.*f", frac, mant);
            }
        }
        snprintf(buf, cap, "%s%se%+d", neg ? "-" : "", mbuf, eng_exp);
        return;
    }
    snprintf(buf, cap, "%.*g", prec, v);
}

void calc_default_opts(CalcEvalOpts *opts) {
    memset(opts, 0, sizeof(*opts));
    opts->angle_mode = ANGLE_RAD;
    opts->disp_fmt = FMT_NORMAL;
    opts->disp_prec = 17;
}

/* =========================================================================
 * Built-in Functions Metadata
 * ========================================================================= */
typedef struct {
    const char *name;
    int min_args;
    int max_args;
    int is_exact_capable; /* 1 = exact rational possible, 0 = always FLOAT_ONLY */
} FuncSpec;

static const FuncSpec g_funcs[] = {
    { "abs",   1, 1, 1 },
    { "sign",  1, 1, 1 },
    { "floor", 1, 1, 1 },
    { "ceil",  1, 1, 1 },
    { "round", 1, 1, 1 },
    { "trunc", 1, 1, 1 },
    { "min",   2, CALC_MAX_CALL_ARGS, 1 },
    { "max",   2, CALC_MAX_CALL_ARGS, 1 },
    { "gcd",   2, 2, 1 },
    { "lcm",   2, 2, 1 },
    { "fact",  1, 1, 1 },
    { "ncr",   2, 2, 1 },
    { "npr",   2, 2, 1 },
    { "pct",   1, 1, 1 },
    { "sqrt",  1, 1, 1 }, /* exact when perfect rational square */

    { "sin",   1, 1, 0 },
    { "cos",   1, 1, 0 },
    { "tan",   1, 1, 0 },
    { "asin",  1, 1, 0 },
    { "acos",  1, 1, 0 },
    { "atan",  1, 1, 0 },
    { "atan2", 2, 2, 0 },
    { "sinh",  1, 1, 0 },
    { "cosh",  1, 1, 0 },
    { "tanh",  1, 1, 0 },
    { "asinh", 1, 1, 0 },
    { "acosh", 1, 1, 0 },
    { "atanh", 1, 1, 0 },
    { "exp",   1, 1, 0 },
    { "expm1", 1, 1, 0 },
    { "ln",    1, 1, 0 },
    { "log10", 1, 1, 0 },
    { "log2",  1, 1, 0 },
    { "log",   1, 2, 0 },
    { "cbrt",  1, 1, 0 },
    { "hypot", 2, 2, 0 },
    { "deg",   1, 1, 0 },
    { "rad",   1, 1, 0 }
};

static const FuncSpec *func_lookup(const char *name) {
    size_t n = sizeof(g_funcs) / sizeof(g_funcs[0]);
    for (size_t i = 0; i < n; i++) {
        if (strcmp(g_funcs[i].name, name) == 0) return &g_funcs[i];
    }
    return NULL;
}

/* =========================================================================
 * Tokenizer & Recursive-Descent Parser
 * ========================================================================= */
typedef enum {
    TOK_NUM = 0,
    TOK_IDENT,
    TOK_OP,
    TOK_BANG,
    TOK_LPAREN,
    TOK_RPAREN,
    TOK_COMMA,
    TOK_EOF
} TokenType;

typedef struct {
    TokenType type;
    char value[160];
    int pos;
    int len;
} Token;

typedef struct {
    Token tokens[CALC_MAX_TOKENS];
    int token_count;
    int cursor;
    CalcResult *res;
    int failed;
    int nest_depth;
} ParserCtx;

static void set_fail(CalcResult *res, int pos, int len, const char *fmt, ...) {
    res->status = CALC_FAIL_CLOSED_BLOCKED;
    res->error_pos = pos;
    res->error_len = len > 0 ? len : 1;
    char msg[440];
    va_list ap;
    va_start(ap, fmt);
    vsnprintf(msg, sizeof(msg), fmt, ap);
    va_end(ap);
    if (pos >= 0) {
        snprintf(res->block_reason, sizeof(res->block_reason), "[位置 %d] %s", pos + 1, msg);
    } else {
        snprintf(res->block_reason, sizeof(res->block_reason), "%s", msg);
    }
}

static int is_ident_start(char c) {
    return (c >= 'a' && c <= 'z') || (c >= 'A' && c <= 'Z') || c == '_';
}

static int is_ident_char(char c) {
    return is_ident_start(c) || (c >= '0' && c <= '9');
}

static int tokenize_expr(const char *input, ParserCtx *ctx) {
    size_t len = strlen(input);
    if (len > CALC_MAX_INPUT_LEN) {
        set_fail(ctx->res, CALC_MAX_INPUT_LEN, 1,
                 "入力長が上限 (%d 文字) を超過しています", CALC_MAX_INPUT_LEN);
        return 0;
    }

    ctx->token_count = 0;
    size_t i = 0;
    while (i < len) {
        char ch = input[i];
        if (ch == ' ' || ch == '\t' || ch == '\n' || ch == '\r') {
            i++;
            continue;
        }
        if (ctx->token_count >= CALC_MAX_TOKENS - 1) {
            set_fail(ctx->res, (int)i, 1, "トークン数が上限 (%d) を超えています", CALC_MAX_TOKENS);
            return 0;
        }
        if (ch >= '0' && ch <= '9') {
            size_t start = i;
            int dot_count = 0;
            size_t digit_count = 0;
            while (i < len) {
                char c = input[i];
                if (c >= '0' && c <= '9') {
                    digit_count++;
                    i++;
                } else if (c == '.') {
                    dot_count++;
                    if (dot_count > 1) {
                        set_fail(ctx->res, (int)i, 1, "数値リテラル内に複数の小数点 '.' があります");
                        return 0;
                    }
                    i++;
                } else {
                    break;
                }
            }
            if (input[i - 1] == '.') {
                set_fail(ctx->res, (int)(i - 1), 1, "小数点の後に数字がありません");
                return 0;
            }
            /* Optional scientific notation exponent if e/E followed by [+-]?[0-9] */
            if (i < len && (input[i] == 'e' || input[i] == 'E')) {
                size_t epos = i + 1U;
                if (epos < len && (input[epos] == '+' || input[epos] == '-')) {
                    epos++;
                }
                if (epos < len && input[epos] >= '0' && input[epos] <= '9') {
                    i = epos;
                    while (i < len && input[i] >= '0' && input[i] <= '9') {
                        i++;
                    }
                } else if (input[i] == 'E') {
                    set_fail(ctx->res, (int)i, 1, "科学表記 'E' の指数部に数字がありません");
                    return 0;
                }
            }
            size_t tok_len = i - start;
            if (digit_count > CALC_MAX_NUM_DIGITS) {
                set_fail(ctx->res, (int)start, (int)tok_len,
                         "数値リテラルの桁数が上限 (%d 桁) を超えています", CALC_MAX_NUM_DIGITS);
                return 0;
            }
            if (tok_len >= sizeof(ctx->tokens[0].value)) {
                set_fail(ctx->res, (int)start, (int)tok_len, "数値リテラルが長すぎます");
                return 0;
            }
            Token *t = &ctx->tokens[ctx->token_count++];
            t->type = TOK_NUM;
            memcpy(t->value, input + start, tok_len);
            t->value[tok_len] = '\0';
            t->pos = (int)start;
            t->len = (int)tok_len;
            continue;
        }
        if (is_ident_start(ch)) {
            size_t start = i;
            while (i < len && is_ident_char(input[i])) i++;
            size_t tok_len = i - start;
            if (tok_len >= sizeof(ctx->tokens[0].value)) {
                set_fail(ctx->res, (int)start, (int)tok_len, "識別子名が長すぎます");
                return 0;
            }
            Token *t = &ctx->tokens[ctx->token_count++];
            t->type = TOK_IDENT;
            memcpy(t->value, input + start, tok_len);
            t->value[tok_len] = '\0';
            t->pos = (int)start;
            t->len = (int)tok_len;
            continue;
        }
        if (ch == '.') {
            set_fail(ctx->res, (int)i, 1,
                     "先頭に整数部のない小数点 '.' は許可されていません（例: 0.5 を使用）");
            return 0;
        }
        if (ch == '+' || ch == '-' || ch == '*' || ch == '/' || ch == '%' || ch == '^') {
            Token *t = &ctx->tokens[ctx->token_count++];
            t->type = TOK_OP;
            t->value[0] = ch;
            t->value[1] = '\0';
            t->pos = (int)i;
            t->len = 1;
            i++;
            continue;
        }
        if (ch == '!' || ch == '(' || ch == ')' || ch == ',') {
            Token *t = &ctx->tokens[ctx->token_count++];
            t->type = (ch == '!') ? TOK_BANG : ((ch == '(') ? TOK_LPAREN : ((ch == ')') ? TOK_RPAREN : TOK_COMMA));
            t->value[0] = ch;
            t->value[1] = '\0';
            t->pos = (int)i;
            t->len = 1;
            i++;
            continue;
        }
        set_fail(ctx->res, (int)i, 1, "不正な文字 '%c' (0x%02X) が含まれています",
                 (unsigned char)ch >= 32 && (unsigned char)ch < 127 ? ch : '?',
                 (unsigned int)(unsigned char)ch);
        return 0;
    }

    if (ctx->token_count == 0) {
        set_fail(ctx->res, 0, 1, "式が空です。数値と演算子を入力してください");
        return 0;
    }

    Token *eof = &ctx->tokens[ctx->token_count++];
    eof->type = TOK_EOF;
    eof->value[0] = '\0';
    eof->pos = (int)len;
    eof->len = 1;
    return 1;
}

static const Token *peek_tok(const ParserCtx *ctx) {
    return &ctx->tokens[ctx->cursor];
}

static const Token *prev_tok(const ParserCtx *ctx) {
    return (ctx->cursor > 0) ? &ctx->tokens[ctx->cursor - 1] : &ctx->tokens[0];
}

static const Token *consume_tok(ParserCtx *ctx) {
    return &ctx->tokens[ctx->cursor++];
}

static int alloc_node(ParserCtx *ctx, AstNodeKind kind, char op, const char *raw, int left, int right, int pos) {
    if (ctx->res->node_count >= CALC_MAX_NODES) {
        ctx->failed = 1;
        set_fail(ctx->res, pos, 1, "ASTノード数が上限を超えました");
        return -1;
    }
    int idx = ctx->res->node_count++;
    AstNode *n = &ctx->res->nodes[idx];
    memset(n, 0, sizeof(*n));
    n->kind = kind;
    n->op = op;
    if (raw) {
        snprintf(n->raw, sizeof(n->raw), "%s", raw);
    }
    n->left = left;
    n->right = right;
    n->pos = pos;
    return idx;
}

static int parse_add_sub(ParserCtx *ctx);
static int parse_mul_div_mod(ParserCtx *ctx);
static int parse_unary(ParserCtx *ctx);
static int parse_power(ParserCtx *ctx);
static int parse_postfix(ParserCtx *ctx);
static int parse_primary(ParserCtx *ctx);

static int can_implicit_mul(const ParserCtx *ctx) {
    TokenType next_t = peek_tok(ctx)->type;
    if (next_t == TOK_LPAREN || next_t == TOK_IDENT) return 1;
    if (next_t == TOK_NUM) {
        TokenType prev_t = prev_tok(ctx)->type;
        if (prev_t == TOK_RPAREN || prev_t == TOK_BANG || prev_t == TOK_IDENT) return 1;
    }
    return 0;
}

static int parse_add_sub(ParserCtx *ctx) {
    int left = parse_mul_div_mod(ctx);
    if (ctx->failed || left < 0) return -1;
    while (peek_tok(ctx)->type == TOK_OP &&
           (peek_tok(ctx)->value[0] == '+' || peek_tok(ctx)->value[0] == '-')) {
        const Token *op = consume_tok(ctx);
        int right = parse_mul_div_mod(ctx);
        if (ctx->failed || right < 0) return -1;
        left = alloc_node(ctx, NODE_BINARY, op->value[0], NULL, left, right, op->pos);
        if (left < 0) return -1;
    }
    return left;
}

static int parse_mul_div_mod(ParserCtx *ctx) {
    int left = parse_unary(ctx);
    if (ctx->failed || left < 0) return -1;
    for (;;) {
        const Token *t = peek_tok(ctx);
        if (t->type == TOK_OP && (t->value[0] == '*' || t->value[0] == '/' || t->value[0] == '%')) {
            const Token *op = consume_tok(ctx);
            int right = parse_unary(ctx);
            if (ctx->failed || right < 0) return -1;
            left = alloc_node(ctx, NODE_BINARY, op->value[0], NULL, left, right, op->pos);
            if (left < 0) return -1;
        } else if (can_implicit_mul(ctx)) {
            int pos = t->pos;
            int right = parse_unary(ctx);
            if (ctx->failed || right < 0) return -1;
            left = alloc_node(ctx, NODE_BINARY, '*', NULL, left, right, pos);
            if (left < 0) return -1;
            ctx->res->nodes[left].is_implicit = 1;
        } else {
            break;
        }
    }
    return left;
}

static int parse_unary(ParserCtx *ctx) {
    if (peek_tok(ctx)->type == TOK_OP &&
        (peek_tok(ctx)->value[0] == '-' || peek_tok(ctx)->value[0] == '+')) {
        const Token *op = peek_tok(ctx);
        if (op->value[0] == '+' && ctx->cursor > 0 &&
            prev_tok(ctx)->type == TOK_OP && prev_tok(ctx)->value[0] == '+') {
            ctx->failed = 1;
            set_fail(ctx->res, op->pos, op->len,
                     "連続した '+' 演算子は曖昧なため遮断しました（明示的に 2 + (+3) のように括弧を付けてください）");
            return -1;
        }
        consume_tok(ctx);
        int arg = parse_unary(ctx);
        if (ctx->failed || arg < 0) return -1;
        return alloc_node(ctx, NODE_UNARY, op->value[0], NULL, arg, -1, op->pos);
    }
    return parse_power(ctx);
}

static int parse_power(ParserCtx *ctx) {
    int base = parse_postfix(ctx);
    if (ctx->failed || base < 0) return -1;
    if (peek_tok(ctx)->type == TOK_OP && peek_tok(ctx)->value[0] == '^') {
        const Token *op = consume_tok(ctx);
        int exp = parse_unary(ctx); /* right-associative; binds tighter than unary minus */
        if (ctx->failed || exp < 0) return -1;
        return alloc_node(ctx, NODE_BINARY, '^', NULL, base, exp, op->pos);
    }
    return base;
}

static int parse_postfix(ParserCtx *ctx) {
    int expr = parse_primary(ctx);
    if (ctx->failed || expr < 0) return -1;
    while (peek_tok(ctx)->type == TOK_BANG) {
        const Token *op = consume_tok(ctx);
        expr = alloc_node(ctx, NODE_POSTFIX, '!', NULL, expr, -1, op->pos);
        if (expr < 0) return -1;
    }
    return expr;
}

static int parse_primary(ParserCtx *ctx) {
    const Token *t = peek_tok(ctx);
    if (t->type == TOK_NUM) {
        consume_tok(ctx);
        return alloc_node(ctx, NODE_LITERAL, '\0', t->value, -1, -1, t->pos);
    }
    if (t->type == TOK_IDENT) {
        consume_tok(ctx);
        if (peek_tok(ctx)->type == TOK_LPAREN) {
            const FuncSpec *fn = func_lookup(t->value);
            if (!fn) {
                ctx->failed = 1;
                set_fail(ctx->res, t->pos, t->len, "未知の関数 '%s' です", t->value);
                return -1;
            }
            const Token *lp = consume_tok(ctx);
            ctx->nest_depth++;
            if (ctx->nest_depth > CALC_MAX_NESTING) {
                ctx->failed = 1;
                set_fail(ctx->res, lp->pos, 1,
                         "関数の入れ子深さが上限 (%d) を超過しています", CALC_MAX_NESTING);
                return -1;
            }
            if (peek_tok(ctx)->type == TOK_RPAREN) {
                ctx->failed = 1;
                set_fail(ctx->res, lp->pos, 2, "関数 '%s()' に引数がありません", t->value);
                return -1;
            }
            int args[CALC_MAX_CALL_ARGS];
            int argc = 0;
            for (;;) {
                if (argc >= CALC_MAX_CALL_ARGS) {
                    ctx->failed = 1;
                    set_fail(ctx->res, peek_tok(ctx)->pos, 1, "関数引数の数が上限を超えています");
                    return -1;
                }
                int a = parse_add_sub(ctx);
                if (ctx->failed || a < 0) return -1;
                args[argc++] = a;
                if (peek_tok(ctx)->type == TOK_COMMA) {
                    consume_tok(ctx);
                    continue;
                }
                break;
            }
            if (peek_tok(ctx)->type != TOK_RPAREN) {
                const Token *eof = peek_tok(ctx);
                ctx->failed = 1;
                set_fail(ctx->res, eof->pos, 1, "関数呼び出しの閉じ括弧 ')' が不足しています");
                return -1;
            }
            consume_tok(ctx);
            ctx->nest_depth--;

            if (argc < fn->min_args || argc > fn->max_args) {
                ctx->failed = 1;
                set_fail(ctx->res, t->pos, t->len,
                         "関数 '%s' の引数個数が不正です（受け取った数: %d）", t->value, argc);
                return -1;
            }
            int idx = alloc_node(ctx, NODE_CALL, '\0', t->value, -1, -1, t->pos);
            if (idx < 0) return -1;
            ctx->res->nodes[idx].arg_count = argc;
            for (int k = 0; k < argc; k++) ctx->res->nodes[idx].args[k] = args[k];
            return idx;
        }
        /* Variable / constant identifier */
        if (strcmp(t->value, "ans") != 0 && !consts_find(t->value, strlen(t->value))) {
            ctx->failed = 1;
            set_fail(ctx->res, t->pos, t->len, "未知の識別子 '%s' です", t->value);
            return -1;
        }
        return alloc_node(ctx, NODE_IDENT, '\0', t->value, -1, -1, t->pos);
    }
    if (t->type == TOK_LPAREN) {
        const Token *lp = consume_tok(ctx);
        ctx->nest_depth++;
        if (ctx->nest_depth > CALC_MAX_NESTING) {
            ctx->failed = 1;
            set_fail(ctx->res, lp->pos, 1,
                     "括弧の入れ子深さが上限 (%d) を超過しています", CALC_MAX_NESTING);
            return -1;
        }
        if (peek_tok(ctx)->type == TOK_RPAREN) {
            ctx->failed = 1;
            set_fail(ctx->res, lp->pos, 2, "空の括弧 '()' は無効です");
            return -1;
        }
        int inner = parse_add_sub(ctx);
        if (ctx->failed || inner < 0) return -1;
        if (peek_tok(ctx)->type != TOK_RPAREN) {
            const Token *eof = peek_tok(ctx);
            ctx->failed = 1;
            set_fail(ctx->res, eof->pos, 1, "対応する閉じ括弧 ')' が不足しています");
            return -1;
        }
        consume_tok(ctx);
        ctx->nest_depth--;
        return alloc_node(ctx, NODE_GROUP, '\0', NULL, inner, -1, lp->pos);
    }
    if (t->type == TOK_EOF) {
        ctx->failed = 1;
        set_fail(ctx->res, t->pos, 1, "式の途中で入力が終了しています（オペランド不足）");
        return -1;
    }
    ctx->failed = 1;
    set_fail(ctx->res, t->pos, t->len, "予期しないトークン '%s' です", t->value);
    return -1;
}

/* =========================================================================
 * System A Evaluator: IEEE 754 double + Reference long double
 * ========================================================================= */
typedef struct {
    int failed;
    int pos;
    int len;
    char reason[440];
} FloatErr;

static void set_flterr(FloatErr *fe, int pos, int len, const char *fmt, ...) {
    if (fe->failed) return;
    fe->failed = 1;
    fe->pos = pos;
    fe->len = len > 0 ? len : 1;
    va_list ap;
    va_start(ap, fmt);
    vsnprintf(fe->reason, sizeof(fe->reason), fmt, ap);
    va_end(ap);
}

static double eval_float_node(const CalcResult *res, int idx, const CalcEvalOpts *opts,
                              long double *ld_out, FloatErr *fe) {
    const AstNode *n = &res->nodes[idx];
    switch (n->kind) {
        case NODE_LITERAL: {
            double d = strtod(n->raw, NULL);
            if (ld_out) *ld_out = strtold(n->raw, NULL);
            return d;
        }
        case NODE_IDENT: {
            if (strcmp(n->raw, "ans") == 0) {
                double d = opts->has_ans ? opts->ans_float : 0.0;
                if (ld_out) *ld_out = opts->has_ans ? opts->ans_ldbl : 0.0L;
                return d;
            }
            const PhysConst *c = consts_find(n->raw, strlen(n->raw));
            if (!c) {
                set_flterr(fe, n->pos, (int)strlen(n->raw), "未知の定数 '%s'", n->raw);
                if (ld_out) *ld_out = NAN;
                return NAN;
            }
            if (ld_out) *ld_out = c->ld_val;
            return c->d_val;
        }
        case NODE_GROUP:
            return eval_float_node(res, n->left, opts, ld_out, fe);
        case NODE_UNARY: {
            long double ldv = 0.0L;
            double v = eval_float_node(res, n->left, opts, &ldv, fe);
            if (n->op == '-') {
                if (ld_out) *ld_out = -ldv;
                return -v;
            }
            if (ld_out) *ld_out = ldv;
            return v;
        }
        case NODE_POSTFIX: {
            long double ldv = 0.0L;
            double v = eval_float_node(res, n->left, opts, &ldv, fe);
            if (fe->failed) return NAN;
            if (!isfinite(v) || v < 0.0 || v != c_floor(v)) {
                set_flterr(fe, n->pos, 1, "階乗 '!' は0以上の整数のみ許可されています");
                return NAN;
            }
            if (v > 1000.0) {
                set_flterr(fe, n->pos, 1, "階乗の引数が上限 (1000) を超えています");
                return NAN;
            }
            unsigned n_val = (unsigned)v;
            double r = 1.0;
            long double ldr = 1.0L;
            for (unsigned i = 2U; i <= n_val; i++) {
                r *= (double)i;
                ldr *= (long double)i;
            }
            if (ld_out) *ld_out = ldr;
            return r;
        }
        case NODE_BINARY: {
            long double ldl = 0.0L, ldr = 0.0L;
            double a = eval_float_node(res, n->left, opts, &ldl, fe);
            double b = eval_float_node(res, n->right, opts, &ldr, fe);
            if (fe->failed) return NAN;

            if (n->op == '+') { if (ld_out) *ld_out = ldl + ldr; return a + b; }
            if (n->op == '-') { if (ld_out) *ld_out = ldl - ldr; return a - b; }
            if (n->op == '*') { if (ld_out) *ld_out = ldl * ldr; return a * b; }
            if (n->op == '/') {
                if (b == 0.0) {
                    set_flterr(fe, n->pos, 1, "ゼロ除算（0 による除算は Fail-Closed により遮断されます）");
                    return NAN;
                }
                if (ld_out) *ld_out = ldl / ldr;
                return a / b;
            }
            if (n->op == '%') {
                if (b == 0.0) {
                    set_flterr(fe, n->pos, 1, "ゼロ除算（0 による剰余演算は Fail-Closed により遮断されます）");
                    return NAN;
                }
                if (ld_out) *ld_out = ldl - ldr * c_floorl(ldl / ldr);
                return a - b * c_floor(a / b);
            }
            if (n->op == '^') {
                if (c_fabs(b) > (double)CALC_MAX_EXPONENT && b == c_floor(b)) {
                    set_flterr(fe, n->pos, 1, "指数が上限 (%d) を超過しています", CALC_MAX_EXPONENT);
                    return NAN;
                }
                if (a == 0.0 && b < 0.0) {
                    set_flterr(fe, n->pos, 1, "0 の負べき乗 (0^-k) はゼロ除算のため遮断されます");
                    return NAN;
                }
                if (a < 0.0 && b != c_floor(b)) {
                    set_flterr(fe, n->pos, 1, "負数の非整数べき乗（複素数）は非対応です");
                    return NAN;
                }
                if (ld_out) *ld_out = powl(ldl, ldr);
                return pow(a, b);
            }
            return NAN;
        }
        case NODE_CALL: {
            double av[CALC_MAX_CALL_ARGS];
            long double ldv[CALC_MAX_CALL_ARGS];
            for (int k = 0; k < n->arg_count; k++) {
                av[k] = eval_float_node(res, n->args[k], opts, &ldv[k], fe);
                if (fe->failed) return NAN;
            }
            const char *fn = n->raw;
            int is_deg = (opts->angle_mode == ANGLE_DEG);
            double d = NAN;
            long double ld = NAN;

            if (strcmp(fn, "abs") == 0) { d = fabs(av[0]); ld = fabsl(ldv[0]); }
            else if (strcmp(fn, "sign") == 0) {
                d = (av[0] > 0.0) ? 1.0 : (av[0] < 0.0 ? -1.0 : 0.0);
                ld = (ldv[0] > 0.0L) ? 1.0L : (ldv[0] < 0.0L ? -1.0L : 0.0L);
            } else if (strcmp(fn, "floor") == 0) { d = c_floor(av[0]); ld = floorl(ldv[0]); }
            else if (strcmp(fn, "ceil") == 0) { d = ceil(av[0]); ld = ceill(ldv[0]); }
            else if (strcmp(fn, "round") == 0) { d = round(av[0]); ld = roundl(ldv[0]); }
            else if (strcmp(fn, "trunc") == 0) { d = trunc(av[0]); ld = truncl(ldv[0]); }
            else if (strcmp(fn, "min") == 0) {
                d = av[0]; ld = ldv[0];
                for (int k = 1; k < n->arg_count; k++) {
                    if (av[k] < d) d = av[k];
                    if (ldv[k] < ld) ld = ldv[k];
                }
            } else if (strcmp(fn, "max") == 0) {
                d = av[0]; ld = ldv[0];
                for (int k = 1; k < n->arg_count; k++) {
                    if (av[k] > d) d = av[k];
                    if (ldv[k] > ld) ld = ldv[k];
                }
            } else if (strcmp(fn, "pct") == 0) {
                d = av[0] / 100.0; ld = ldv[0] / 100.0L;
            } else if (strcmp(fn, "sqrt") == 0) {
                if (av[0] < 0.0) { set_flterr(fe, n->pos, (int)strlen(fn), "定義域エラー: sqrt の引数は 0 以上が必要です（複素数は非対応）"); return NAN; }
                d = sqrt(av[0]); ld = sqrtl(ldv[0]);
            } else if (strcmp(fn, "cbrt") == 0) {
                d = cbrt(av[0]); ld = cbrtl(ldv[0]);
            } else if (strcmp(fn, "hypot") == 0) {
                d = hypot(av[0], av[1]); ld = hypotl(ldv[0], ldv[1]);
            } else if (strcmp(fn, "deg") == 0) {
                d = av[0] * (180.0 / PI_D); ld = ldv[0] * (180.0L / PI_L);
            } else if (strcmp(fn, "rad") == 0) {
                d = av[0] * (PI_D / 180.0); ld = ldv[0] * (PI_L / 180.0L);
            } else if (strcmp(fn, "sin") == 0) {
                double in_d = is_deg ? av[0] * (PI_D / 180.0) : av[0];
                long double in_l = is_deg ? ldv[0] * (PI_L / 180.0L) : ldv[0];
                d = sin(in_d); ld = sinl(in_l);
            } else if (strcmp(fn, "cos") == 0) {
                double in_d = is_deg ? av[0] * (PI_D / 180.0) : av[0];
                long double in_l = is_deg ? ldv[0] * (PI_L / 180.0L) : ldv[0];
                d = cos(in_d); ld = cosl(in_l);
            } else if (strcmp(fn, "tan") == 0) {
                if (is_deg) {
                    double m = fabs(fmod(av[0], 180.0));
                    if (fabs(m - 90.0) < 1e-12) {
                        set_flterr(fe, n->pos, 3, "定義域エラー: tan(90° + 180°k) は未定義です");
                        return NAN;
                    }
                }
                double in_d = is_deg ? av[0] * (PI_D / 180.0) : av[0];
                long double in_l = is_deg ? ldv[0] * (PI_L / 180.0L) : ldv[0];
                d = tan(in_d); ld = tanl(in_l);
            } else if (strcmp(fn, "asin") == 0) {
                if (av[0] < -1.0 || av[0] > 1.0) { set_flterr(fe, n->pos, 4, "定義域エラー: asin の引数は -1〜1 の範囲が必要です"); return NAN; }
                d = asin(av[0]); ld = asinl(ldv[0]);
                if (is_deg) { d *= (180.0 / PI_D); ld *= (180.0L / PI_L); }
            } else if (strcmp(fn, "acos") == 0) {
                if (av[0] < -1.0 || av[0] > 1.0) { set_flterr(fe, n->pos, 4, "定義域エラー: acos の引数は -1〜1 の範囲が必要です"); return NAN; }
                d = acos(av[0]); ld = acosl(ldv[0]);
                if (is_deg) { d *= (180.0 / PI_D); ld *= (180.0L / PI_L); }
            } else if (strcmp(fn, "atan") == 0) {
                d = atan(av[0]); ld = atanl(ldv[0]);
                if (is_deg) { d *= (180.0 / PI_D); ld *= (180.0L / PI_L); }
            } else if (strcmp(fn, "atan2") == 0) {
                d = atan2(av[0], av[1]); ld = atan2l(ldv[0], ldv[1]);
                if (is_deg) { d *= (180.0 / PI_D); ld *= (180.0L / PI_L); }
            } else if (strcmp(fn, "sinh") == 0) { d = sinh(av[0]); ld = sinhl(ldv[0]); }
            else if (strcmp(fn, "cosh") == 0) { d = cosh(av[0]); ld = coshl(ldv[0]); }
            else if (strcmp(fn, "tanh") == 0) { d = tanh(av[0]); ld = tanhl(ldv[0]); }
            else if (strcmp(fn, "asinh") == 0) { d = asinh(av[0]); ld = asinhl(ldv[0]); }
            else if (strcmp(fn, "acosh") == 0) {
                if (av[0] < 1.0) { set_flterr(fe, n->pos, 5, "定義域エラー: acosh の引数は 1 以上が必要です"); return NAN; }
                d = acosh(av[0]); ld = acoshl(ldv[0]);
            } else if (strcmp(fn, "atanh") == 0) {
                if (av[0] <= -1.0 || av[0] >= 1.0) { set_flterr(fe, n->pos, 5, "定義域エラー: atanh の引数は -1 < x < 1 が必要です"); return NAN; }
                d = atanh(av[0]); ld = atanhl(ldv[0]);
            } else if (strcmp(fn, "exp") == 0) { d = exp(av[0]); ld = expl(ldv[0]); }
            else if (strcmp(fn, "expm1") == 0) { d = expm1(av[0]); ld = expm1l(ldv[0]); }
            else if (strcmp(fn, "ln") == 0) {
                if (av[0] <= 0.0) { set_flterr(fe, n->pos, 2, "定義域エラー: ln の引数は正数が必要です"); return NAN; }
                d = log(av[0]); ld = logl(ldv[0]);
            } else if (strcmp(fn, "log10") == 0) {
                if (av[0] <= 0.0) { set_flterr(fe, n->pos, 5, "定義域エラー: log10 の引数は正数が必要です"); return NAN; }
                d = log10(av[0]); ld = log10l(ldv[0]);
            } else if (strcmp(fn, "log2") == 0) {
                if (av[0] <= 0.0) { set_flterr(fe, n->pos, 4, "定義域エラー: log2 の引数は正数が必要です"); return NAN; }
                d = log2(av[0]); ld = log2l(ldv[0]);
            } else if (strcmp(fn, "log") == 0) {
                if (n->arg_count == 1) {
                    if (av[0] <= 0.0) { set_flterr(fe, n->pos, 3, "定義域エラー: log の引数は正数が必要です"); return NAN; }
                    d = log10(av[0]); ld = log10l(ldv[0]);
                } else {
                    if (av[0] <= 0.0 || av[0] == 1.0 || av[1] <= 0.0) {
                        set_flterr(fe, n->pos, 3, "定義域エラー: log(base, x) は base>0, base!=1, x>0 が必要です");
                        return NAN;
                    }
                    d = log(av[1]) / log(av[0]);
                    ld = logl(ldv[1]) / logl(ldv[0]);
                }
            } else if (strcmp(fn, "fact") == 0) {
                if (!isfinite(av[0]) || av[0] < 0.0 || av[0] != c_floor(av[0]) || av[0] > 1000.0) {
                    set_flterr(fe, n->pos, 4, "fact の引数は 0〜1000 の整数が必要です");
                    return NAN;
                }
                d = 1.0; ld = 1.0L;
                for (unsigned i = 2U; i <= (unsigned)av[0]; i++) { d *= (double)i; ld *= (long double)i; }
            } else if (strcmp(fn, "gcd") == 0 || strcmp(fn, "lcm") == 0 ||
                       strcmp(fn, "ncr") == 0 || strcmp(fn, "npr") == 0) {
                /* Exact evaluator handles integer checks cleanly; guard float64 safe integer range */
                if (isnan(av[0]) || isnan(av[1]) ||
                    (isfinite(av[0]) && av[0] != c_floor(av[0])) ||
                    (isfinite(av[1]) && av[1] != c_floor(av[1]))) {
                    set_flterr(fe, n->pos, (int)strlen(fn), "関数 '%s' は整数引数が必要です", fn);
                    return NAN;
                }
                if (strcmp(fn, "gcd") == 0) {
                    if (!isfinite(av[0]) || !isfinite(av[1]) ||
                        c_fabs(av[0]) > 9007199254740991.0 || c_fabs(av[1]) > 9007199254740991.0) {
                        d = NAN; ld = NAN;
                    } else {
                        uint64_t a = (uint64_t)c_fabs(av[0]), b = (uint64_t)c_fabs(av[1]);
                        while (b) { uint64_t t = a % b; a = b; b = t; }
                        d = (double)a; ld = (long double)a;
                    }
                } else if (strcmp(fn, "lcm") == 0) {
                    if (!isfinite(av[0]) || !isfinite(av[1]) ||
                        c_fabs(av[0]) > 9007199254740991.0 || c_fabs(av[1]) > 9007199254740991.0) {
                        d = NAN; ld = NAN;
                    } else {
                        uint64_t a = (uint64_t)c_fabs(av[0]), b = (uint64_t)c_fabs(av[1]);
                        if (a == 0 || b == 0) { d = 0.0; ld = 0.0L; }
                        else {
                            uint64_t ga = a, gb = b;
                            while (gb) { uint64_t t = ga % gb; ga = gb; gb = t; }
                            uint64_t q = a / ga;
                            if (q > UINT64_MAX / b) {
                                d = (double)q * (double)b;
                                ld = (long double)q * (long double)b;
                            } else {
                                uint64_t prod = q * b;
                                d = (double)prod;
                                ld = (long double)prod;
                            }
                        }
                    }
                } else {
                    if (av[0] < 0.0 || av[1] < 0.0 || av[0] > 1000.0 || av[1] > 1000.0) {
                        set_flterr(fe, n->pos, 3, "関数 '%s' の引数は 0〜1000 の整数が必要です", fn);
                        return NAN;
                    }
                    int nn = (int)av[0], kk = (int)av[1];
                    if (kk > nn) { d = 0.0; ld = 0.0L; }
                    else if (strcmp(fn, "ncr") == 0) {
                        if (kk > nn - kk) kk = nn - kk;
                        d = 1.0; ld = 1.0L;
                        for (int i = 1; i <= kk; i++) {
                            d = (d * (double)(nn - kk + i)) / (double)i;
                            ld = (ld * (long double)(nn - kk + i)) / (long double)i;
                        }
                    } else {
                        d = 1.0; ld = 1.0L;
                        for (int i = 0; i < kk; i++) {
                            d *= (double)(nn - i);
                            ld *= (long double)(nn - i);
                        }
                    }
                }
            }

            if (ld_out) *ld_out = ld;
            return d;
        }
    }
    return NAN;
}

/* =========================================================================
 * System B Evaluator: BigRat Exact Rational + FLOAT_ONLY propagation
 * ========================================================================= */
static void record_node_rat_label(AstNode *n, const BigRat *r) {
    size_t nb = bn_bit_length(&r->num);
    size_t db = bn_bit_length(&r->den);
    char buf[96];
    if (nb <= 320U && db <= 320U && rat_to_frac_str(r, buf, sizeof(buf)) == BN_OK) {
        memcpy(n->rat_label, buf, sizeof(buf));
    } else {
        snprintf(n->rat_label, sizeof(n->rat_label), "(huge rational: %zu/%zu bits)", nb, db);
    }
    n->has_rat = 1;
}

static void mark_bn_failure(CalcResult *res, int pos, int len, BnStatus st, const char *ctx_msg) {
    if (res->status == CALC_FAIL_CLOSED_BLOCKED && res->block_reason[0]) return;
    if (st == BN_ERR_BUDGET) {
        set_fail(res, pos, len, "計算量上限 [BN_ERR_BUDGET]（Bignum 作業量予算を超過しました）");
    } else if (st == BN_ERR_DIV_ZERO) {
        set_fail(res, pos, len, "%s", ctx_msg ? ctx_msg : "ゼロ除算が発生しました");
    } else if (st == BN_ERR_OVERFLOW) {
        set_fail(res, pos, len, "有理数サイズ上限 [ARITHMETIC_LIMIT_REACHED]（安全上限 %d bit を超過しました）", BN_MAX_BITS);
    } else {
        set_fail(res, pos, len, "%s", ctx_msg ? ctx_msg : "無効な演算パラメータです");
    }
}

/* Returns 1 if node evaluated without Fail-Closed error (out valid iff !*is_float_only), 0 if Fail-Closed error */
static int eval_rat_node(CalcResult *res, int idx, const CalcEvalOpts *opts,
                         BigRat *out, int *is_float_only, int *used_measured, int record_errors) {
    AstNode *n = &res->nodes[idx];
    BnStatus st = BN_OK;
    *is_float_only = 0;

    switch (n->kind) {
        case NODE_LITERAL:
            st = rat_from_sci_literal(out, n->raw, strlen(n->raw));
            if (st != BN_OK) {
                if (record_errors) mark_bn_failure(res, n->pos, (int)strlen(n->raw), st, "数値リテラルが有理数上限を超えました");
                return 0;
            }
            if (record_errors) record_node_rat_label(n, out);
            return 1;

        case NODE_IDENT: {
            if (strcmp(n->raw, "ans") == 0) {
                if (!opts->has_ans) {
                    rat_zero(out);
                    if (record_errors) record_node_rat_label(n, out);
                    return 1;
                }
                if (!opts->ans_is_exact) {
                    *is_float_only = 1;
                    n->is_float_only = 1;
                    return 1;
                }
                *out = opts->ans_rat;
                if (record_errors) record_node_rat_label(n, out);
                return 1;
            }
            const PhysConst *c = consts_find(n->raw, strlen(n->raw));
            if (!c) {
                if (record_errors) set_fail(res, n->pos, (int)strlen(n->raw), "未知の識別子 '%s'", n->raw);
                return 0;
            }
            if (c->kind == CONST_MATH_FLOAT) {
                *is_float_only = 1;
                n->is_float_only = 1;
                return 1;
            }
            if (c->kind == CONST_MEASURED_DEC) *used_measured = 1;
            if (!consts_get_exact_rat(c, out)) {
                if (record_errors) set_fail(res, n->pos, (int)strlen(n->raw), "定数 '%s' の有理数変換に失敗しました", n->raw);
                return 0;
            }
            if (record_errors) record_node_rat_label(n, out);
            return 1;
        }

        case NODE_GROUP:
            if (!eval_rat_node(res, n->left, opts, out, is_float_only, used_measured, record_errors)) return 0;
            if (*is_float_only) { n->is_float_only = 1; return 1; }
            if (record_errors) record_node_rat_label(n, out);
            return 1;

        case NODE_UNARY: {
            BigRat arg;
            int fl = 0;
            if (!eval_rat_node(res, n->left, opts, &arg, &fl, used_measured, record_errors)) return 0;
            if (fl) { *is_float_only = 1; n->is_float_only = 1; return 1; }
            if (n->op == '-') rat_neg(out, &arg);
            else *out = arg;
            if (record_errors) record_node_rat_label(n, out);
            return 1;
        }

        case NODE_POSTFIX: {
            BigRat arg;
            int fl = 0;
            if (!eval_rat_node(res, n->left, opts, &arg, &fl, used_measured, record_errors)) return 0;
            if (fl) {
                if (record_errors) set_fail(res, n->pos, 1, "階乗 '!' には厳密な0以上の整数が必要です");
                return 0;
            }
            int err_kind = 0;
            st = rat_fact(out, &arg, &err_kind);
            if (st != BN_OK) {
                if (record_errors) {
                    if (err_kind == 1) set_fail(res, n->pos, 1, "階乗 '!' は0以上の整数のみ許可されています");
                    else if (err_kind == 2) set_fail(res, n->pos, 1, "階乗の引数が上限 (1000) を超えています");
                    else mark_bn_failure(res, n->pos, 1, st, NULL);
                }
                return 0;
            }
            if (record_errors) record_node_rat_label(n, out);
            return 1;
        }

        case NODE_BINARY: {
            BigRat l, r;
            int fl_l = 0, fl_r = 0;
            if (!eval_rat_node(res, n->left, opts, &l, &fl_l, used_measured, record_errors)) return 0;
            if (!eval_rat_node(res, n->right, opts, &r, &fl_r, used_measured, record_errors)) return 0;

            /* Explicit zero division guard even if other side is FLOAT_ONLY */
            if (!fl_r && (n->op == '/' || n->op == '%') && bn_is_zero(&r.num)) {
                if (record_errors) {
                    set_fail(res, n->pos, 1,
                             n->op == '/' ? "ゼロ除算（0 による除算は Fail-Closed により遮断されます）"
                                          : "ゼロ除算（0 による剰余演算は Fail-Closed により遮断されます）");
                }
                return 0;
            }

            if (fl_l || fl_r) {
                *is_float_only = 1;
                n->is_float_only = 1;
                return 1;
            }

            if (n->op == '+') st = rat_add(out, &l, &r);
            else if (n->op == '-') st = rat_sub(out, &l, &r);
            else if (n->op == '*') st = rat_mul(out, &l, &r);
            else if (n->op == '/') st = rat_div(out, &l, &r);
            else if (n->op == '%') st = rat_mod(out, &l, &r);
            else if (n->op == '^') {
                int err_kind = 0;
                if (!rat_is_int(&r)) {
                    *is_float_only = 1;
                    n->is_float_only = 1;
                    return 1;
                }
                st = rat_pow(out, &l, &r, &err_kind);
                if (st != BN_OK) {
                    if (record_errors) {
                        if (st == BN_ERR_DIV_ZERO) {
                            set_fail(res, n->pos, 1, "0 の負べき乗 (0^-k) はゼロ除算のため遮断されます");
                        } else if (err_kind == 3) {
                            set_fail(res, n->pos, 1, "指数が上限 (%d) を超過しています", CALC_MAX_EXPONENT);
                        } else {
                            mark_bn_failure(res, n->pos, 1, st, NULL);
                        }
                    }
                    return 0;
                }
            }

            if (st != BN_OK) {
                if (record_errors) mark_bn_failure(res, n->pos, 1, st, NULL);
                return 0;
            }
            if (record_errors) record_node_rat_label(n, out);
            return 1;
        }

        case NODE_CALL: {
            BigRat args_r[CALC_MAX_CALL_ARGS];
            int any_fl = 0;
            for (int k = 0; k < n->arg_count; k++) {
                int fl = 0;
                if (!eval_rat_node(res, n->args[k], opts, &args_r[k], &fl, used_measured, record_errors)) return 0;
                if (fl) any_fl = 1;
            }
            const FuncSpec *fn = func_lookup(n->raw);
            if (!fn) {
                if (record_errors) set_fail(res, n->pos, (int)strlen(n->raw), "未知の関数 '%s'", n->raw);
                return 0;
            }
            if (!fn->is_exact_capable || any_fl) {
                *is_float_only = 1;
                n->is_float_only = 1;
                return 1;
            }

            const char *name = n->raw;
            if (strcmp(name, "abs") == 0) st = rat_abs(out, &args_r[0]);
            else if (strcmp(name, "sign") == 0) st = rat_sign(out, &args_r[0]);
            else if (strcmp(name, "floor") == 0) st = rat_floor(out, &args_r[0]);
            else if (strcmp(name, "ceil") == 0) st = rat_ceil(out, &args_r[0]);
            else if (strcmp(name, "trunc") == 0) st = rat_trunc(out, &args_r[0]);
            else if (strcmp(name, "round") == 0) st = rat_round(out, &args_r[0]);
            else if (strcmp(name, "pct") == 0) st = rat_pct(out, &args_r[0]);
            else if (strcmp(name, "min") == 0) {
                *out = args_r[0];
                for (int k = 1; k < n->arg_count; k++) {
                    if (rat_cmp(&args_r[k], out) < 0) *out = args_r[k];
                }
            } else if (strcmp(name, "max") == 0) {
                *out = args_r[0];
                for (int k = 1; k < n->arg_count; k++) {
                    if (rat_cmp(&args_r[k], out) > 0) *out = args_r[k];
                }
            } else if (strcmp(name, "gcd") == 0) {
                st = rat_gcd(out, &args_r[0], &args_r[1]);
                if (st == BN_ERR_INVALID && record_errors) set_fail(res, n->pos, 3, "gcd は整数引数が必要です");
            } else if (strcmp(name, "lcm") == 0) {
                st = rat_lcm(out, &args_r[0], &args_r[1]);
                if (st == BN_ERR_INVALID && record_errors) set_fail(res, n->pos, 3, "lcm は整数引数が必要です");
            } else if (strcmp(name, "fact") == 0) {
                int ek = 0;
                st = rat_fact(out, &args_r[0], &ek);
                if (st != BN_OK && record_errors) {
                    set_fail(res, n->pos, 4, ek == 2 ? "fact の引数が上限 (1000) を超えています" : "fact は0以上の整数が必要です");
                }
            } else if (strcmp(name, "ncr") == 0) {
                int ek = 0;
                st = rat_ncr(out, &args_r[0], &args_r[1], &ek);
                if (st != BN_OK && record_errors) {
                    set_fail(res, n->pos, 3, ek == 2 ? "ncr の引数が上限 (1000) を超えています" : "ncr は0以上の整数が必要です");
                }
            } else if (strcmp(name, "npr") == 0) {
                int ek = 0;
                st = rat_npr(out, &args_r[0], &args_r[1], &ek);
                if (st != BN_OK && record_errors) {
                    set_fail(res, n->pos, 3, ek == 2 ? "npr の引数が上限 (1000) を超えています" : "npr は0以上の整数が必要です");
                }
            } else if (strcmp(name, "sqrt") == 0) {
                int is_perf = 0;
                st = rat_sqrt_exact(out, &args_r[0], &is_perf);
                if (st == BN_ERR_INVALID) {
                    if (record_errors) set_fail(res, n->pos, 4, "定義域エラー: sqrt の引数は 0 以上が必要です（複素数は非対応）");
                    return 0;
                }
                if (st != BN_OK) {
                    if (record_errors) mark_bn_failure(res, n->pos, 4, st, NULL);
                    return 0;
                }
                if (!is_perf) {
                    *is_float_only = 1;
                    n->is_float_only = 1;
                    return 1;
                }
            }

            if (st != BN_OK) {
                if (record_errors) mark_bn_failure(res, n->pos, (int)strlen(name), st, NULL);
                return 0;
            }
            if (record_errors) record_node_rat_label(n, out);
            return 1;
        }
    }
    return 0;
}

/* =========================================================================
 * AST Indented Tree Rendering
 * ========================================================================= */
static void walk_ast_tree(const CalcResult *res, int idx, const char *prefix, int is_last, int is_root, StrBuf *sb) {
    const AstNode *n = &res->nodes[idx];
    const char *conn = is_root ? "" : (is_last ? "└── " : "├── ");
    sb_append(sb, prefix);
    sb_append(sb, conn);

    if (n->kind == NODE_LITERAL) {
        sb_printf(sb, "Literal (%s)", n->raw);
    } else if (n->kind == NODE_IDENT) {
        sb_printf(sb, "Ident (%s)", n->raw);
    } else if (n->kind == NODE_GROUP) {
        sb_append(sb, "Group (...)");
    } else if (n->kind == NODE_UNARY) {
        sb_printf(sb, "UnaryOp (%c)", n->op);
    } else if (n->kind == NODE_POSTFIX) {
        sb_printf(sb, "PostfixOp (%c)", n->op);
    } else if (n->kind == NODE_BINARY) {
        if (n->is_implicit) sb_append(sb, "BinaryOp (* [implicit])");
        else sb_printf(sb, "BinaryOp (%c)", n->op);
    } else if (n->kind == NODE_CALL) {
        sb_printf(sb, "Call (%s, %d args)", n->raw, n->arg_count);
    }

    if (n->has_rat) {
        sb_printf(sb, "  => %s", n->rat_label);
    } else if (n->is_float_only) {
        sb_append(sb, "  => [FLOAT_ONLY]");
    }
    sb_append(sb, "\n");

    char child_prefix[1024];
    if (is_root) {
        child_prefix[0] = '\0';
    } else {
        snprintf(child_prefix, sizeof(child_prefix), "%s%s", prefix, is_last ? "    " : "│   ");
    }

    if (n->kind == NODE_GROUP || n->kind == NODE_UNARY || n->kind == NODE_POSTFIX) {
        walk_ast_tree(res, n->left, child_prefix, 1, 0, sb);
    } else if (n->kind == NODE_BINARY) {
        walk_ast_tree(res, n->left, child_prefix, 0, 0, sb);
        walk_ast_tree(res, n->right, child_prefix, 1, 0, sb);
    } else if (n->kind == NODE_CALL) {
        for (int k = 0; k < n->arg_count; k++) {
            walk_ast_tree(res, n->args[k], child_prefix, k == n->arg_count - 1, 0, sb);
        }
    }
}

static void build_ast_tree_str(CalcResult *res) {
    if (!res->has_ast || res->root_idx < 0) return;
    StrBuf sb;
    sb_init(&sb);
    walk_ast_tree(res, res->root_idx, "", 1, 1, &sb);
    if (!sb.err && sb.data) {
        size_t copy_len = sb.len;
        if (copy_len > 0 && sb.data[copy_len - 1] == '\n') copy_len--;
        if (copy_len >= sizeof(res->ast_tree)) {
            static const char trunc_mark[] = "\n... [AST_DISPLAY_TRUNCATED]";
            size_t mark_len = sizeof(trunc_mark) - 1U;
            size_t head_len = sizeof(res->ast_tree) - 1U - mark_len;
            memcpy(res->ast_tree, sb.data, head_len);
            memcpy(res->ast_tree + head_len, trunc_mark, mark_len);
            res->ast_tree[head_len + mark_len] = '\0';
        } else {
            memcpy(res->ast_tree, sb.data, copy_len);
            res->ast_tree[copy_len] = '\0';
        }
    }
    sb_free(&sb);
}

/* =========================================================================
 * Main Evaluator Entry Points
 * ========================================================================= */
void calc_evaluate(const char *expr, CalcResult *out) {
    CalcEvalOpts opts;
    calc_default_opts(&opts);
    calc_evaluate_ex(expr, &opts, out);
}

static int calc_ast_depth_rec(const CalcResult *res, int idx, int guard) {
    if (!res || !res->has_ast || idx < 0 || idx >= res->node_count || guard > CALC_MAX_NODES) return 0;
    const AstNode *n = &res->nodes[idx];
    int best = 0;
    if (n->left >= 0) {
        int d = calc_ast_depth_rec(res, n->left, guard + 1);
        if (d > best) best = d;
    }
    if (n->right >= 0) {
        int d = calc_ast_depth_rec(res, n->right, guard + 1);
        if (d > best) best = d;
    }
    for (int i = 0; i < n->arg_count && i < CALC_MAX_CALL_ARGS; i++) {
        if (n->args[i] >= 0) {
            int d = calc_ast_depth_rec(res, n->args[i], guard + 1);
            if (d > best) best = d;
        }
    }
    return 1 + best;
}

static void calc_evaluate_ex_core(const char *expr, const CalcEvalOpts *opts, CalcResult *out,
                                  uint64_t *out_ast_ns, uint64_t *out_rat_ns,
                                  uint64_t *out_vnv_ns, uint64_t *out_fmt_ns) {
    int perf_on = g_fv_perf.enabled;
    CalcEvalOpts def_opts;
    if (!opts) {
        calc_default_opts(&def_opts);
        opts = &def_opts;
    }

    memset(out, 0, sizeof(*out));
    out->root_idx = -1;
    out->error_pos = -1;
    out->error_len = 1;
    out->angle_mode = opts->angle_mode;
    out->disp_fmt = opts->disp_fmt;
    out->disp_prec = opts->disp_prec > 0 ? opts->disp_prec : 17;
    out->ans_bound_has = opts->has_ans ? 1 : 0;
    out->ans_bound_is_exact = (opts->has_ans && opts->ans_is_exact) ? 1 : 0;
    if (out->ans_bound_is_exact) out->ans_bound_rat = opts->ans_rat;
    else rat_zero(&out->ans_bound_rat);
    out->ans_bound_float = opts->has_ans ? opts->ans_float : 0.0;
    out->status = CALC_FAIL_CLOSED_BLOCKED;
    snprintf(out->diff_str, sizeof(out->diff_str), "-");
    snprintf(out->float_str, sizeof(out->float_str), "N/A");
    snprintf(out->float_disp_str, sizeof(out->float_disp_str), "N/A");
    snprintf(out->ldbl_str, sizeof(out->ldbl_str), "N/A");
    snprintf(out->exact_frac, sizeof(out->exact_frac), "BLOCKED");
    snprintf(out->exact_dec.text, sizeof(out->exact_dec.text), "N/A");

    if (!expr) expr = "";
    snprintf(out->expr, sizeof(out->expr), "%s", expr);
    if (strlen(expr) > CALC_MAX_INPUT_LEN) {
        set_fail(out, CALC_MAX_INPUT_LEN, 1,
                 "入力長が上限 (%d 文字) を超過しています", CALC_MAX_INPUT_LEN);
        return;
    }

    uint64_t t_ast0 = perf_on ? fv_perf_now_ns() : 0ULL;
    ParserCtx ctx;
    memset(&ctx, 0, sizeof(ctx));
    ctx.res = out;

    if (!tokenize_expr(expr, &ctx)) {
        if (perf_on) *out_ast_ns = fv_perf_now_ns() - t_ast0;
        return;
    }

    int root = parse_add_sub(&ctx);
    if (ctx.failed || root < 0) {
        if (perf_on) *out_ast_ns = fv_perf_now_ns() - t_ast0;
        return;
    }
    if (peek_tok(&ctx)->type != TOK_EOF) {
        const Token *extra = peek_tok(&ctx);
        set_fail(out, extra->pos, extra->len,
                 "余分なトークン '%s' があります（未対応の開き括弧または演算子不足）",
                 extra->value);
        if (perf_on) *out_ast_ns = fv_perf_now_ns() - t_ast0;
        return;
    }

    out->root_idx = root;
    out->has_ast = 1;
    if (perf_on) *out_ast_ns = fv_perf_now_ns() - t_ast0;

    /* System A: IEEE 754 double + Reference long double */
    uint64_t t_sysa0 = perf_on ? fv_perf_now_ns() : 0ULL;
    FloatErr fe;
    memset(&fe, 0, sizeof(fe));
    long double ldv = 0.0L;
    double dv = eval_float_node(out, root, opts, &ldv, &fe);
    if (perf_on) *out_vnv_ns += fv_perf_now_ns() - t_sysa0;

    uint64_t t_rat0 = perf_on ? fv_perf_now_ns() : 0ULL;
    bn_budget_reset(BN_DEFAULT_WORK_BUDGET);
    BigRat exact;
    int is_float_only = 0;
    int used_measured = 0;
    int rat_ok = eval_rat_node(out, root, opts, &exact, &is_float_only, &used_measured, 1);
    out->work_used = bn_budget_used();
    out->used_measured_const = used_measured;
    if (perf_on) *out_rat_ns = fv_perf_now_ns() - t_rat0;

    if (!rat_ok) {
        /* Exact evaluation already set block_reason */
        uint64_t t_f0 = perf_on ? fv_perf_now_ns() : 0ULL;
        if (!fe.failed) {
            out->float_val = dv;
            out->ldbl_val = ldv;
            out->has_float = 1;
            calc_format_float64(dv, out->float_str, sizeof(out->float_str));
            calc_format_display(dv, out->disp_fmt, out->disp_prec, out->float_disp_str, sizeof(out->float_disp_str));
            calc_format_ldouble(ldv, out->ldbl_str, sizeof(out->ldbl_str));
        }
        build_ast_tree_str(out);
        if (perf_on) *out_fmt_ns += fv_perf_now_ns() - t_f0;
        return;
    }

    if (fe.failed) {
        uint64_t t_f0 = perf_on ? fv_perf_now_ns() : 0ULL;
        set_fail(out, fe.pos, fe.len, "%s", fe.reason);
        build_ast_tree_str(out);
        if (perf_on) *out_fmt_ns += fv_perf_now_ns() - t_f0;
        return;
    }

    uint64_t t_fmt0 = perf_on ? fv_perf_now_ns() : 0ULL;
    out->has_float = 1;
    out->float_val = dv;
    out->ldbl_val = ldv;
    calc_format_float64(dv, out->float_str, sizeof(out->float_str));
    calc_format_display(dv, out->disp_fmt, out->disp_prec, out->float_disp_str, sizeof(out->float_disp_str));
    calc_format_ldouble(ldv, out->ldbl_str, sizeof(out->ldbl_str));

    if (is_float_only) {
        if (!isfinite(dv)) {
            set_fail(out, 0, 1,
                     "演算結果が非有限値（%s）となったため Fail-Closed により遮断しました",
                     out->float_str);
            out->has_float = 0;
            snprintf(out->float_str, sizeof(out->float_str), "N/A");
            snprintf(out->float_disp_str, sizeof(out->float_disp_str), "BLOCKED");
            build_ast_tree_str(out);
            if (perf_on) *out_fmt_ns += fv_perf_now_ns() - t_fmt0;
            return;
        }
        out->has_exact = 0;
        out->status = CALC_FLOAT_ONLY;
        snprintf(out->exact_frac, sizeof(out->exact_frac), "N/A");
        snprintf(out->exact_dec.text, sizeof(out->exact_dec.text),
                 "N/A（超越関数・無理数のため厳密有理数なし）");
        long double ref_diff = c_fabsl((long double)dv - ldv);
        calc_format_ldouble(ref_diff, out->diff_str, sizeof(out->diff_str));
        snprintf(out->diff_note, sizeof(out->diff_note),
                 "|double - long double| の参考値です（数学的厳密証明ではありません）");
        build_ast_tree_str(out);
        if (perf_on) *out_fmt_ns += fv_perf_now_ns() - t_fmt0;
        return;
    }

    /* Exact Rational System B succeeded; isolate post-eval display & V&V budget */
    out->has_exact = 1;
    out->exact_rat = exact;
    bn_budget_reset(BN_DEFAULT_WORK_BUDGET);
    uint64_t t_c0 = perf_on ? fv_perf_now_ns() : 0ULL;
    if (rat_to_frac_str(&exact, out->exact_frac, sizeof(out->exact_frac)) != BN_OK) {
        snprintf(out->exact_frac, sizeof(out->exact_frac),
                 "RESULT_DISPLAY_TRUNCATED (exact BigRat valid: num=%zu bits, den=%zu bits)",
                 bn_bit_length(&exact.num), bn_bit_length(&exact.den));
    }
    bn_budget_reset(BN_DEFAULT_WORK_BUDGET);
    if (rat_to_decimal_info(&exact, BRAT_DEC_PLACES, &out->exact_dec) != BN_OK) {
        snprintf(out->exact_dec.text, sizeof(out->exact_dec.text), "RESULT_DISPLAY_TRUNCATED (decimal formatting limit)");
        out->exact_dec.truncated = 1;
    }
    if (perf_on) g_fv_perf.ns_conv += fv_perf_now_ns() - t_c0;
    bn_budget_reset(BN_DEFAULT_WORK_BUDGET);
    build_ast_tree_str(out);
    if (perf_on) *out_fmt_ns += fv_perf_now_ns() - t_fmt0;

    if (perf_on) {
        g_fv_perf.state = FV_ENG_VNV;
        g_fv_perf.vnv_state = FV_VNV_RUNNING;
    }
    uint64_t t_vnv0 = perf_on ? fv_perf_now_ns() : 0ULL;

    if (!isfinite(out->float_val)) {
        out->status = CALC_PRECISION_DRIFT;
        snprintf(out->diff_str, sizeof(out->diff_str), "%s", out->float_str);
        if (isnan(out->float_val)) {
            snprintf(out->diff_note, sizeof(out->diff_note),
                     "IEEE 754 float64 では精度限界（2^53-1 等）により算出不可（厳密有理数は有効）");
        } else {
            snprintf(out->diff_note, sizeof(out->diff_note),
                     "IEEE 754 float64 の表現範囲（~1.8e308）を超過して %s になりました（厳密有理数は有効）",
                     out->float_str);
        }
        if (perf_on) *out_vnv_ns += fv_perf_now_ns() - t_vnv0;
        return;
    }

    double float_of_exact = rat_to_double(&exact);
    double ieee_diff = c_fabs(out->float_val - float_of_exact);

    BigRat rat_from_float;
    int finite_f = 0;
    BnStatus f_st = rat_from_double(&rat_from_float, out->float_val, &finite_f);
    int exact_match = (f_st == BN_OK && finite_f && rat_equal(&rat_from_float, &exact));

    if (exact_match && ieee_diff == 0.0) {
        out->status = CALC_PASS;
        snprintf(out->diff_str, sizeof(out->diff_str), "0");
        snprintf(out->diff_note, sizeof(out->diff_note),
                 used_measured
                     ? "系統A（IEEE 754）と系統B（実測定数は記載10進値を厳密読込）が一致しました"
                     : "系統A（IEEE 754）と系統B（厳密有理数）が完全に一致しました");
    } else {
        out->status = CALC_PRECISION_DRIFT;
        if (ieee_diff > 0.0) {
            calc_format_float64(ieee_diff, out->diff_str, sizeof(out->diff_str));
            if (f_st == BN_OK && finite_f) {
                BigRat true_diff;
                BnStatus td_st = BN_OK;
                if (bn_is_zero(&rat_from_float.num)) {
                    true_diff = exact;
                    if (!bn_is_zero(&true_diff.num)) true_diff.num.sign = 1;
                } else {
                    BigInt t1, t2, d_num, d_den;
                    td_st = bn_mul(&t1, &rat_from_float.num, &exact.den);
                    if (td_st == BN_OK) td_st = bn_mul(&t2, &exact.num, &rat_from_float.den);
                    if (td_st == BN_OK) td_st = bn_sub(&d_num, &t1, &t2);
                    if (td_st == BN_OK) td_st = bn_mul(&d_den, &rat_from_float.den, &exact.den);
                    if (td_st == BN_OK) {
                        if (!bn_is_zero(&d_num)) d_num.sign = 1;
                        true_diff.num = d_num;
                        true_diff.den = d_den;
                    }
                }
                if (td_st == BN_OK) {
                    double td = rat_to_double(&true_diff);
                    if (!bn_is_zero(&true_diff.num) && td == 0.0) {
                        snprintf(out->diff_note, sizeof(out->diff_note),
                                 "IEEE 754 浮動小数点丸め誤差を検出（厳密実数差 |A-B| < 2^-1074）");
                    } else {
                        char td_str[64];
                        calc_format_float64(td, td_str, sizeof(td_str));
                        snprintf(out->diff_note, sizeof(out->diff_note),
                                 "IEEE 754 浮動小数点丸め誤差を検出（厳密実数差 |A-B| ≈ %s）", td_str);
                    }
                } else {
                    snprintf(out->diff_note, sizeof(out->diff_note),
                             "IEEE 754 浮動小数点丸め誤差を検出（厳密差の分数表現は上限超過）");
                }
            } else {
                snprintf(out->diff_note, sizeof(out->diff_note),
                         "IEEE 754 浮動小数点丸め誤差を検出しました");
            }
        } else if (f_st == BN_OK && finite_f) {
            BigRat q_diff;
            int q_reduced = 0;
            BnStatus q_st = BN_OK;
            if (bn_is_zero(&rat_from_float.num)) {
                q_diff = exact;
                if (!bn_is_zero(&q_diff.num)) q_diff.num.sign = 1;
                q_reduced = 1;
            } else if (bn_bit_length(&rat_from_float.num) <= 256U &&
                       bn_bit_length(&rat_from_float.den) <= 256U &&
                       bn_bit_length(&exact.num) <= 256U &&
                       bn_bit_length(&exact.den) <= 256U) {
                q_st = rat_sub(&q_diff, &rat_from_float, &exact);
                if (q_st == BN_OK) {
                    if (!bn_is_zero(&q_diff.num)) q_diff.num.sign = 1;
                    q_reduced = 1;
                }
            } else {
                BigInt t1, t2, d_num, d_den;
                q_st = bn_mul(&t1, &rat_from_float.num, &exact.den);
                if (q_st == BN_OK) q_st = bn_mul(&t2, &exact.num, &rat_from_float.den);
                if (q_st == BN_OK) q_st = bn_sub(&d_num, &t1, &t2);
                if (q_st == BN_OK) q_st = bn_mul(&d_den, &rat_from_float.den, &exact.den);
                if (q_st == BN_OK) {
                    if (!bn_is_zero(&d_num)) d_num.sign = 1;
                    q_diff.num = d_num;
                    q_diff.den = d_den;
                    q_reduced = 0;
                }
            }
            if (q_st == BN_OK) {
                double qd = rat_to_double(&q_diff);
                char q_frac[128];
                int has_frac = (q_reduced && rat_to_frac_str(&q_diff, q_frac, sizeof(q_frac)) == BN_OK);
                if (!bn_is_zero(&q_diff.num) && qd == 0.0) {
                    snprintf(out->diff_str, sizeof(out->diff_str), "< 2^-1074 (float64 underflow)");
                    if (out->float_val == 0.0) {
                        if (has_frac) {
                            snprintf(out->diff_note, sizeof(out->diff_note),
                                     "IEEE 754 float64 が 0 へアンダーフローしました（真の差分数: %s）", q_frac);
                        } else {
                            snprintf(out->diff_note, sizeof(out->diff_note),
                                     "IEEE 754 float64 が 0 へアンダーフローしました（厳密有理数は非ゼロ）");
                        }
                    } else if (has_frac) {
                        snprintf(out->diff_note, sizeof(out->diff_note),
                                 "IEEE 754 float64 の丸め誤差が最小表現単位未満です（真の差分数: %s）", q_frac);
                    } else {
                        snprintf(out->diff_note, sizeof(out->diff_note),
                                 "IEEE 754 float64 との微小丸め誤差（< 2^-1074）を検出しました");
                    }
                } else {
                    calc_format_float64(qd, out->diff_str, sizeof(out->diff_str));
                    if (has_frac) {
                        snprintf(out->diff_note, sizeof(out->diff_note),
                                 "IEEE 754 は最寄りの2進浮動小数点へ丸められています（真の差分数: %s）", q_frac);
                    } else {
                        snprintf(out->diff_note, sizeof(out->diff_note),
                                 "IEEE 754 浮動小数点への変換に伴う丸め誤差を検出しました");
                    }
                }
            } else {
                snprintf(out->diff_str, sizeof(out->diff_str), "> 0 (exact diff > limit)");
                snprintf(out->diff_note, sizeof(out->diff_note),
                         "IEEE 754 float64 と厳密有理数が乖離しています（厳密差の分数表現は上限超過）");
            }
        } else {
            snprintf(out->diff_str, sizeof(out->diff_str), "> 0 (rational bits > limit)");
            snprintf(out->diff_note, sizeof(out->diff_note), "IEEE 754 float64 の表現精度と乖離しています");
        }
    }
    if (perf_on) *out_vnv_ns += fv_perf_now_ns() - t_vnv0;
}

void calc_evaluate_ex(const char *expr, const CalcEvalOpts *opts, CalcResult *out) {
    int perf_on = g_fv_perf.enabled;
    uint64_t t0 = 0ULL;
    uint64_t ast_ns = 0ULL, rat_ns = 0ULL, vnv_ns = 0ULL, fmt_ns = 0ULL;
    if (perf_on) {
        t0 = fv_perf_now_ns();
        g_fv_perf.state = FV_ENG_EVALUATING;
        g_fv_perf.vnv_state = FV_VNV_IDLE;
        g_fv_perf.current_op = FV_OP_EVAL;
        g_fv_perf.eval_start_mono_ns = t0;
    }
    calc_evaluate_ex_core(expr, opts, out, &ast_ns, &rat_ns, &vnv_ns, &fmt_ns);
    if (perf_on) {
        uint64_t elapsed = fv_perf_now_ns() - t0;
        int depth = out->has_ast ? calc_ast_depth_rec(out, out->root_idx, 0) : 0;
        fv_perf_record_eval_sample(elapsed, out->node_count, depth, (int)out->status,
                                   ast_ns, rat_ns, vnv_ns, fmt_ns);
        g_fv_perf.vnv_state = FV_VNV_DONE;
        g_fv_perf.state = FV_ENG_IDLE;
        g_fv_perf.current_op = FV_OP_NONE;
    }
}
