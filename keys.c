/*
 * SPDX-License-Identifier: MIT
 * Copyright (c) 2026 neko
 * 本ソフトウェアは現状のまま(AS IS)提供され、いかなる保証もありません。
 * 利用は自己責任で、作者(neko)は、法的に有効な範囲で、利用により生じた損害について責任を負いません。
 * 既知の制限は今後のアップデートで修正・改善する予定ですが、確約ではありません。
 */
#include "keys.h"
#include "consts.h"
#include "perf.h"
#include "units.h"
#include <inttypes.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <time.h>

/* =========================================================================
 * Single Source of Truth Keypad Definition Table
 * ========================================================================= */
static const KeyDef g_keys[] = {
    /* Basic 5x5 grid */
    { "k7",   KEY_GROUP_BASIC, KEY_STYLE_NUM,    "7",   "7",   "7",   NULL, NULL, NULL, "7" },
    { "k8",   KEY_GROUP_BASIC, KEY_STYLE_NUM,    "8",   "8",   "8",   NULL, NULL, NULL, "8" },
    { "k9",   KEY_GROUP_BASIC, KEY_STYLE_NUM,    "9",   "9",   "9",   NULL, NULL, NULL, "9" },
    { "kdiv", KEY_GROUP_BASIC, KEY_STYLE_OP,     "÷",   "DIV", " / ", NULL, NULL, NULL, "除算" },
    { "kbs",  KEY_GROUP_BASIC, KEY_STYLE_OP,     "⌫",   "BS",  "",    NULL, NULL, NULL, "1文字削除" },

    { "k4",   KEY_GROUP_BASIC, KEY_STYLE_NUM,    "4",   "4",   "4",   NULL, NULL, NULL, "4" },
    { "k5",   KEY_GROUP_BASIC, KEY_STYLE_NUM,    "5",   "5",   "5",   NULL, NULL, NULL, "5" },
    { "k6",   KEY_GROUP_BASIC, KEY_STYLE_NUM,    "6",   "6",   "6",   NULL, NULL, NULL, "6" },
    { "kmul", KEY_GROUP_BASIC, KEY_STYLE_OP,     "×",   "MUL", " * ", NULL, NULL, NULL, "乗算" },
    { "kc",   KEY_GROUP_BASIC, KEY_STYLE_DANGER, "C",   "C",   "",    NULL, NULL, NULL, "クリア" },

    { "k1",   KEY_GROUP_BASIC, KEY_STYLE_NUM,    "1",   "1",   "1",   NULL, NULL, NULL, "1" },
    { "k2",   KEY_GROUP_BASIC, KEY_STYLE_NUM,    "2",   "2",   "2",   NULL, NULL, NULL, "2" },
    { "k3",   KEY_GROUP_BASIC, KEY_STYLE_NUM,    "3",   "3",   "3",   NULL, NULL, NULL, "3" },
    { "ksub", KEY_GROUP_BASIC, KEY_STYLE_OP,     "−",   "SUB", " - ", NULL, NULL, NULL, "減算" },
    { "klp",  KEY_GROUP_BASIC, KEY_STYLE_OP,     "(",   "(",   "(",   NULL, NULL, NULL, "左括弧" },

    { "k0",   KEY_GROUP_BASIC, KEY_STYLE_NUM,    "0",   "0",   "0",   NULL, NULL, NULL, "0" },
    { "kdot", KEY_GROUP_BASIC, KEY_STYLE_NUM,    ".",   ".",   ".",   NULL, NULL, NULL, "小数点" },
    { "kee",  KEY_GROUP_BASIC, KEY_STYLE_OP,     "EE",  "EE",  "e",   NULL, NULL, NULL, "指数表記 E" },
    { "kadd", KEY_GROUP_BASIC, KEY_STYLE_OP,     "+",   "ADD", " + ", NULL, NULL, NULL, "加算" },
    { "krp",  KEY_GROUP_BASIC, KEY_STYLE_OP,     ")",   ")",   ")",   NULL, NULL, NULL, "右括弧" },

    { "keq",  KEY_GROUP_BASIC, KEY_STYLE_ACCENT, "=",   "EQ",  "",    NULL, NULL, NULL, "計算実行" },
    { "kans", KEY_GROUP_BASIC, KEY_STYLE_OP,     "ans", "ANS", "ans", NULL, NULL, NULL, "直前の結果 ans" },
    { "kneg", KEY_GROUP_BASIC, KEY_STYLE_OP,     "±",   "NEG", "-",   NULL, NULL, NULL, "符号反転" },
    { "kmod", KEY_GROUP_BASIC, KEY_STYLE_OP,     "%",   "MOD", " % ", NULL, NULL, NULL, "floor剰余" },
    { "kpow", KEY_GROUP_BASIC, KEY_STYLE_OP,     "^",   "POW", "^",   NULL, NULL, NULL, "べき乗" },

    /* Scientific 5x4 grid (2nd swaps trig/hyperbolic/combinatoric keys) */
    { "ssin",  KEY_GROUP_SCI, KEY_STYLE_SCI, "sin",   "sin(",   "sin(",   "asin",  "asin(",  "asin(",  "正弦 / 逆正弦" },
    { "scos",  KEY_GROUP_SCI, KEY_STYLE_SCI, "cos",   "cos(",   "cos(",   "acos",  "acos(",  "acos(",  "余弦 / 逆余弦" },
    { "stan",  KEY_GROUP_SCI, KEY_STYLE_SCI, "tan",   "tan(",   "tan(",   "atan",  "atan(",  "atan(",  "正接 / 逆正接" },
    { "sln",   KEY_GROUP_SCI, KEY_STYLE_SCI, "ln",    "ln(",    "ln(",    "log2",  "log2(",  "log2(",  "自然対数 / 2底対数" },
    { "slog",  KEY_GROUP_SCI, KEY_STYLE_SCI, "log10", "log10(", "log10(", "expm1", "expm1(", "expm1(", "常用対数 / exp(x)-1" },

    { "ssqrt", KEY_GROUP_SCI, KEY_STYLE_SCI, "√",    "sqrt(",  "sqrt(",  "sinh",  "sinh(",  "sinh(",  "平方根 / 双曲線正弦" },
    { "scbrt", KEY_GROUP_SCI, KEY_STYLE_SCI, "∛",    "cbrt(",  "cbrt(",  "cosh",  "cosh(",  "cosh(",  "立方根 / 双曲線余弦" },
    { "ssq",   KEY_GROUP_SCI, KEY_STYLE_SCI, "x²",   "SQ",     "^2",     "tanh",  "tanh(",  "tanh(",  "二乗 / 双曲線正接" },
    { "sxy",   KEY_GROUP_SCI, KEY_STYLE_SCI, "deg",  "deg(",   "deg(",   "asinh", "asinh(", "asinh(", "度変換 / 逆双曲線正弦" },
    { "sinv",  KEY_GROUP_SCI, KEY_STYLE_SCI, "1/x",  "INV",    "1/(",    "acosh", "acosh(", "acosh(", "逆数 / 逆双曲線余弦" },

    { "sfact", KEY_GROUP_SCI, KEY_STYLE_SCI, "n!",   "FACT",   "!",      "atanh", "atanh(", "atanh(", "階乗 / 逆双曲線正接" },
    { "sabs",  KEY_GROUP_SCI, KEY_STYLE_SCI, "|x|",  "abs(",   "abs(",   "gcd",   "gcd(",   "gcd(",   "絶対値 / 最大公約数" },
    { "spi",   KEY_GROUP_SCI, KEY_STYLE_SCI, "π",    "pi",     "pi",     "lcm",   "lcm(",   "lcm(",   "円周率 / 最小公倍数" },
    { "se",    KEY_GROUP_SCI, KEY_STYLE_SCI, "e",    "e",      "e",      "nCr",   "ncr(",   "ncr(",   "ネイピア数 / 組合せ" },
    { "sexp",  KEY_GROUP_SCI, KEY_STYLE_SCI, "exp",  "exp(",   "exp(",   "nPr",   "npr(",   "npr(",   "指数関数 / 順列" },

    { "srad",  KEY_GROUP_SCI, KEY_STYLE_SCI, "rad",   "rad(",   "rad(",   "floor", "floor(", "floor(", "ラジアン変換 / 床関数" },
    { "shyp",  KEY_GROUP_SCI, KEY_STYLE_SCI, "hypot", "hypot(", "hypot(", "ceil",  "ceil(",  "ceil(",  "斜辺 / 天井関数" },
    { "sat2",  KEY_GROUP_SCI, KEY_STYLE_SCI, "atan2", "atan2(", "atan2(", "round", "round(", "round(", "2引数逆正接 / 四捨五入" },
    { "spct",  KEY_GROUP_SCI, KEY_STYLE_SCI, "pct",   "pct(",   "pct(",   "min",   "min(",   "min(",   "百分率 / 最小値" },
    { "scom",  KEY_GROUP_SCI, KEY_STYLE_SCI, ",",     "COMMA",  ", ",     "max",   "max(",   "max(",   "引数区切り / 最大値" },

    /* Memory & Mode Row (5 keys) */
    { "m2nd",  KEY_GROUP_MEM, KEY_STYLE_OP,     "2nd", "2ND", "", NULL, NULL, NULL, "2nd関数切替" },
    { "mc",    KEY_GROUP_MEM, KEY_STYLE_DANGER, "MC",  "MC",  "", NULL, NULL, NULL, "メモリ消去" },
    { "mr",    KEY_GROUP_MEM, KEY_STYLE_OP,     "MR",  "MR",  "", NULL, NULL, NULL, "メモリ呼出" },
    { "mp",    KEY_GROUP_MEM, KEY_STYLE_OP,     "M+",  "M+",  "", NULL, NULL, NULL, "メモリ加算" },
    { "mm",    KEY_GROUP_MEM, KEY_STYLE_OP,     "M-",  "M-",  "", NULL, NULL, NULL, "メモリ減算" }
};

const KeyDef *keys_table(size_t *out_count) {
    if (out_count) *out_count = sizeof(g_keys) / sizeof(g_keys[0]);
    return g_keys;
}

const KeyDef *keys_find_by_k(const char *k_val, int second_mode) {
    if (!k_val || !k_val[0]) return NULL;
    size_t n = sizeof(g_keys) / sizeof(g_keys[0]);
    (void)second_mode;
    for (size_t i = 0; i < n; i++) {
        if (strcmp(g_keys[i].k_norm, k_val) == 0) return &g_keys[i];
        if (g_keys[i].k_2nd && strcmp(g_keys[i].k_2nd, k_val) == 0) return &g_keys[i];
    }
    return NULL;
}

int keys_is_allowed_k(const char *k_val) {
    return keys_find_by_k(k_val, 0) != NULL;
}

void keys_apply_backspace(char *expr) {
    if (!expr) return;
    size_t l = strlen(expr);
    if (l == 0U) return;

    /* If trailing token is a function call prefix like "asinh(" or "log10(", remove the whole prefix */
    if (expr[l - 1U] == '(' && l >= 2U) {
        size_t j = l - 1U;
        while (j > 0U && ((expr[j - 1U] >= 'a' && expr[j - 1U] <= 'z') ||
                          (expr[j - 1U] >= 'A' && expr[j - 1U] <= 'Z') ||
                          (expr[j - 1U] >= '0' && expr[j - 1U] <= '9') ||
                          expr[j - 1U] == '_')) {
            j--;
        }
        if (j < l - 1U && ((expr[j] >= 'a' && expr[j] <= 'z') || (expr[j] >= 'A' && expr[j] <= 'Z'))) {
            expr[j] = '\0';
            return;
        }
    }

    /* Otherwise remove trailing UTF-8 codepoint */
    do {
        l--;
    } while (l > 0U && (((unsigned char)expr[l] & 0xC0U) == 0x80U));
    expr[l] = '\0';
}

/* =========================================================================
 * Shared URL Origin Helper & Pure CSS Stylesheet
 * ========================================================================= */
static void extract_origin(const char *url, char *out, size_t cap) {
    if (!url || !url[0]) {
        snprintf(out, cap, "'self'");
        return;
    }
    const char *scheme = strstr(url, "://");
    if (!scheme) {
        snprintf(out, cap, "'self'");
        return;
    }
    const char *path_start = strchr(scheme + 3, '/');
    size_t len = path_start ? (size_t)(path_start - url) : strlen(url);
    if (len >= cap) len = cap - 1U;
    memcpy(out, url, len);
    out[len] = '\0';
}

static void derive_convert_url(const char *op_url, char *out, size_t cap) {
    if (!op_url || !op_url[0]) {
        snprintf(out, cap, "/convert");
        return;
    }
    size_t len = strlen(op_url);
    if (len >= 3U && strcmp(op_url + len - 3U, "/op") == 0) {
        snprintf(out, cap, "%.*s/convert", (int)(len - 3U), op_url);
    } else if (len > 0U && op_url[len - 1U] == '/') {
        snprintf(out, cap, "%sconvert", op_url);
    } else {
        char origin[256];
        extract_origin(op_url, origin, sizeof(origin));
        if (strcmp(origin, "'self'") == 0) snprintf(out, cap, "/convert");
        else snprintf(out, cap, "%s/convert", origin);
    }
}

static void append_shared_css(StrBuf *html) {
    sb_append(html, "<style>\n");
    sb_append(html,
        ":root {"
        "  --bg-light: #ffffff; --bg-light-subtle: #f5f5f7; --bg-light-hover: #eaeaef;"
        "  --border-light: #e2e2e7; --ink-primary: #111111; --ink-secondary: #4b5563; --ink-muted: #71717a;"
        "  --vsc-bg: #1e1e1e; --vsc-surface: #252526; --vsc-surface-2: #2d2d30;"
        "  --vsc-border: #3c3c3c; --vsc-ink: #d4d4d4; --vsc-ink-muted: #9ca3af;"
        "  --pass-bg: #ecfdf5; --pass-fg: #047857; --pass-border: #a7f3d0;"
        "  --drift-bg: #fffbeb; --drift-fg: #b45309; --drift-border: #fde68a;"
        "  --float-bg: #eff6ff; --float-fg: #1d4ed8; --float-border: #bfdbfe;"
        "  --block-bg: #fef2f2; --block-fg: #b91c1c; --block-border: #fecaca;"
        "  --font-sans: -apple-system, BlinkMacSystemFont, \"Segoe UI\", \"Hiragino Sans\", \"Yu Gothic UI\", sans-serif;"
        "  --font-mono: ui-monospace, \"SF Mono\", Menlo, Monaco, Consolas, \"Liberation Mono\", monospace;"
        "}\n"
        "*, *::before, *::after { box-sizing: border-box; }\n"
        "html, body { margin: 0; padding: 0; width: 100%; max-width: 100%; overflow-x: hidden;"
        "  background: var(--bg-light); color: var(--ink-primary); font-family: var(--font-sans); line-height: 1.5; }\n"
        "button, input, select, textarea { font-family: inherit; }\n"
        ".mono { font-family: var(--font-mono); font-variant-numeric: tabular-nums; }\n"
        ".app-shell { display: grid; grid-template-columns: minmax(0, 1fr); min-height: 100vh; width: 100%; }\n"
        ".panel-shell { max-width: 520px; margin: 0 auto; min-height: 100vh; border-left: 1px solid var(--border-light); border-right: 1px solid var(--border-light); background: var(--bg-light); }\n"
        "@media (max-width: 540px) { .panel-shell { border-left: none; border-right: none; } }\n"
        "@media (min-width: 1000px) { .app-shell { grid-template-columns: 460px minmax(0, 1fr); } }\n"
        ".left-pane { background: var(--bg-light); border-bottom: 1px solid var(--border-light); display: flex; flex-direction: column; min-width: 0; }\n"
        "@media (min-width: 1000px) { .left-pane { border-bottom: none; border-right: 1px solid var(--border-light); height: 100vh; position: sticky; top: 0; overflow-y: auto; } }\n"
        ".app-header { padding: 14px 16px; border-bottom: 1px solid var(--border-light); display: flex; align-items: center; justify-content: space-between; gap: 10px; }\n"
        ".brand-title { margin: 0; font-size: 15px; font-weight: 700; letter-spacing: -0.01em; }\n"
        ".brand-sub { margin: 2px 0 0; font-size: 11px; color: var(--ink-muted); }\n"
        ".offline-tag { font-size: 11px; font-weight: 600; color: var(--ink-secondary); border: 1px solid var(--border-light); background: var(--bg-light-subtle); padding: 3px 8px; border-radius: 6px; white-space: nowrap; }\n"
    );
    sb_append(html,
        ".header-tags { display: flex; align-items: center; gap: 6px; flex-shrink: 0; }\n"
        ".diag-link { text-decoration: none; color: var(--ink-primary); }\n"
        ".diag-link:hover { background: var(--bg-light-hover); border-color: #c4c4cc; }\n"
        ".diag-shell { max-width: 1120px; margin: 0 auto; padding: 18px 16px 32px; }\n"
        ".diag-topbar { display: flex; flex-wrap: wrap; align-items: center; justify-content: space-between; gap: 12px; padding-bottom: 14px; border-bottom: 1px solid var(--border-light); margin-bottom: 16px; }\n"
        ".diag-controls { display: flex; flex-wrap: wrap; align-items: center; gap: 6px; }\n"
        ".diag-pill { text-decoration: none; font-size: 11.5px; font-weight: 600; color: var(--ink-primary); border: 1px solid var(--border-light); background: var(--bg-light-subtle); padding: 4px 9px; border-radius: 6px; }\n"
        ".diag-pill:hover { background: var(--bg-light-hover); }\n"
        ".diag-pill.active { background: #111111; color: #ffffff; border-color: #111111; }\n"
        ".diag-grid { display: grid; grid-template-columns: repeat(auto-fit, minmax(300px, 1fr)); gap: 14px; margin-bottom: 14px; }\n"
        ".diag-card { border: 1px solid var(--border-light); border-radius: 10px; background: var(--bg-light); overflow: hidden; }\n"
        ".diag-card-wide { grid-column: 1 / -1; overflow-x: auto; }\n"
        ".diag-card-hdr { padding: 9px 12px; background: var(--bg-light-subtle); border-bottom: 1px solid var(--border-light); font-size: 12px; font-weight: 700; color: var(--ink-primary); display: flex; justify-content: space-between; align-items: center; gap: 8px; }\n"
        ".diag-table { width: 100%; border-collapse: collapse; font-size: 12px; }\n"
        ".diag-table th, .diag-table td { padding: 6px 10px; border-bottom: 1px solid var(--border-light); text-align: left; vertical-align: top; }\n"
        ".diag-table tr:last-child th, .diag-table tr:last-child td { border-bottom: none; }\n"
        ".diag-table th { color: var(--ink-muted); font-weight: 600; width: 46%; }\n"
        ".diag-table td { font-family: var(--font-mono); color: var(--ink-primary); word-break: break-word; }\n"
        ".diag-dist-table { width: 100%; border-collapse: collapse; font-size: 11.5px; }\n"
        ".diag-dist-table th, .diag-dist-table td { padding: 6px 8px; border-bottom: 1px solid var(--border-light); text-align: right; white-space: nowrap; }\n"
        ".diag-dist-table th:first-child, .diag-dist-table td:first-child { text-align: left; font-weight: 600; }\n"
        ".diag-dist-table thead th { background: var(--bg-light-subtle); color: var(--ink-muted); font-weight: 700; }\n"
        ".diag-dist-table td { font-family: var(--font-mono); color: var(--ink-primary); }\n"
        ".diag-unavail { text-align: left !important; color: var(--ink-muted) !important; font-style: italic; }\n"
        ".diag-note { font-size: 12px; color: var(--ink-secondary); background: var(--bg-light-subtle); border: 1px solid var(--border-light); border-radius: 8px; padding: 10px 12px; margin-top: 12px; line-height: 1.55; }\n"
        ".calc-section { padding: 14px 16px; border-bottom: 1px solid var(--border-light); position: relative; }\n"
        ".hidden-enter-btn { position: absolute; left: -9999px; width: 1px; height: 1px; overflow: hidden; border: 0; padding: 0; }\n"
    );
    sb_append(html,
        ".display-box { background: var(--bg-light-subtle); border: 1px solid var(--border-light); border-radius: 12px; padding: 11px 13px; margin-bottom: 8px; }\n"
        ".display-label-row { display: flex; justify-content: space-between; align-items: center; gap: 6px; margin-bottom: 4px; font-size: 11px; color: var(--ink-muted); }\n"
        ".expr-input { width: 100%; border: none; background: transparent; color: var(--ink-primary); font-family: var(--font-mono); font-size: 19px; font-weight: 600; outline: none; padding: 4px 0; text-align: right; min-width: 0; }\n"
        ".display-preview { margin-top: 6px; padding-top: 6px; border-top: 1px solid var(--border-light); display: flex; justify-content: space-between; align-items: baseline; gap: 8px; font-size: 12px; }\n"
        ".display-preview-label { color: var(--ink-muted); flex-shrink: 0; }\n"
        ".display-preview-val { font-family: var(--font-mono); font-weight: 600; color: var(--ink-primary); overflow: hidden; text-overflow: ellipsis; white-space: nowrap; text-align: right; }\n"
        ".mode-bar { display: flex; flex-wrap: wrap; align-items: center; justify-content: space-between; gap: 6px; margin-bottom: 10px; padding: 6px 8px; background: var(--bg-light-subtle); border: 1px solid var(--border-light); border-radius: 9px; font-size: 11.5px; }\n"
        ".mode-group { display: inline-flex; align-items: center; gap: 5px; flex-wrap: wrap; }\n"
        ".mode-btn { appearance: none; border: 1px solid var(--border-light); background: #fff; color: var(--ink-primary); border-radius: 6px; padding: 4px 9px; font-size: 11px; font-weight: 700; cursor: pointer; }\n"
        ".mode-btn.active { background: #111111; color: #ffffff; border-color: #111111; }\n"
        ".mode-select { border: 1px solid var(--border-light); background: #fff; color: var(--ink-primary); border-radius: 6px; padding: 3px 6px; font-size: 11px; font-weight: 600; }\n"
        ".limits-caption { font-size: 10.5px; color: var(--ink-muted); margin: 0 0 10px 2px; line-height: 1.4; }\n"
        ".presets-row { display: grid; grid-template-columns: repeat(2, minmax(0, 1fr)); gap: 6px; margin-bottom: 10px; }\n"
        ".preset-btn { appearance: none; background: var(--bg-light); border: 1px solid var(--border-light); border-radius: 8px; padding: 6px 8px; font-family: var(--font-mono); font-size: 11.5px; font-weight: 600; color: var(--ink-primary); cursor: pointer; text-align: center; white-space: nowrap; overflow: hidden; text-overflow: ellipsis; }\n"
        ".preset-btn:hover { background: var(--bg-light-subtle); border-color: #c4c4cc; }\n"
        ".keypad-5 { display: grid; grid-template-columns: repeat(5, minmax(0, 1fr)); gap: 6px; margin-bottom: 8px; }\n"
        ".key-btn { appearance: none; min-height: 41px; padding: 4px 2px; border-radius: 8px; border: 1px solid var(--border-light); background: var(--bg-light); color: var(--ink-primary); font-family: var(--font-mono); font-size: 14px; font-weight: 600; cursor: pointer; display: flex; align-items: center; justify-content: center; }\n"
        ".key-btn:hover { background: var(--bg-light-subtle); }\n"
        ".key-op { background: var(--bg-light-subtle); }\n"
        ".key-op:hover { background: var(--bg-light-hover); }\n"
        ".key-sci { background: #fafafa; font-size: 12.5px; color: #1f2937; }\n"
        ".key-sci:hover { background: #f0f0f5; }\n"
        ".key-2nd-on { background: #111111; color: #ffffff; border-color: #111111; }\n"
        ".key-danger { background: #fafafa; color: #b91c1c; }\n"
        ".key-eq { background: #111111; color: #ffffff; border-color: #111111; font-size: 16px; }\n"
        ".key-eq:hover { background: #27272a; }\n"
    );
    sb_append(html,
        ".details-box { border: 1px solid var(--border-light); border-radius: 10px; margin-top: 10px; overflow: hidden; background: var(--bg-light); }\n"
        ".details-box summary { padding: 9px 12px; font-size: 12px; font-weight: 700; cursor: pointer; background: var(--bg-light-subtle); color: var(--ink-primary); user-select: none; }\n"
        ".details-body { padding: 10px 12px; border-top: 1px solid var(--border-light); font-size: 12px; }\n"
        ".consts-table { width: 100%; border-collapse: collapse; font-size: 11px; }\n"
        ".consts-table th, .consts-table td { padding: 5px 6px; border-bottom: 1px solid var(--border-light); text-align: left; vertical-align: top; }\n"
        ".consts-table th { color: var(--ink-muted); font-weight: 600; }\n"
        ".consts-table td.mono { word-break: break-all; }\n"
        ".conv-grid { display: grid; grid-template-columns: minmax(0, 1fr) minmax(0, 1fr); gap: 8px; }\n"
        ".conv-full { grid-column: 1 / -1; }\n"
        ".conv-field label { display: block; font-size: 11px; color: var(--ink-muted); margin-bottom: 3px; }\n"
        ".conv-field input, .conv-field select { width: 100%; padding: 6px 8px; border: 1px solid var(--border-light); border-radius: 7px; background: #fff; color: var(--ink-primary); font-size: 12px; min-width: 0; }\n"
        ".conv-submit { width: 100%; min-height: 38px; border: 1px solid #111111; border-radius: 8px; background: #111111; color: #ffffff; font-size: 12.5px; font-weight: 700; cursor: pointer; }\n"
        ".history-list { display: flex; flex-direction: column; gap: 6px; }\n"
        ".history-item { display: flex; align-items: center; justify-content: space-between; gap: 8px; padding: 6px 8px; border: 1px solid var(--border-light); border-radius: 7px; background: var(--bg-light-subtle); }\n"
        ".history-meta { min-width: 0; flex: 1; }\n"
        ".history-expr { font-family: var(--font-mono); font-size: 11.5px; font-weight: 600; overflow: hidden; text-overflow: ellipsis; white-space: nowrap; }\n"
        ".history-res { font-family: var(--font-mono); font-size: 11px; color: var(--ink-secondary); overflow: hidden; text-overflow: ellipsis; white-space: nowrap; }\n"
        ".summary-section { padding: 14px 16px 24px; display: flex; flex-direction: column; gap: 10px; }\n"
        ".summary-header { display: flex; align-items: center; justify-content: space-between; gap: 8px; }\n"
        ".summary-title { font-size: 12px; font-weight: 700; color: var(--ink-secondary); margin: 0; }\n"
        ".status-badge { font-family: var(--font-mono); font-size: 11px; font-weight: 700; padding: 3px 8px; border-radius: 6px; border: 1px solid transparent; white-space: nowrap; }\n"
        ".status-PASS { background: var(--pass-bg); color: var(--pass-fg); border-color: var(--pass-border); }\n"
        ".status-PRECISION_DRIFT { background: var(--drift-bg); color: var(--drift-fg); border-color: var(--drift-border); }\n"
        ".status-FLOAT_ONLY { background: var(--float-bg); color: var(--float-fg); border-color: var(--float-border); }\n"
        ".status-FAIL_CLOSED_BLOCKED { background: var(--block-bg); color: var(--block-fg); border-color: var(--block-border); }\n"
        ".status-READY { background: var(--bg-light-subtle); color: var(--ink-secondary); border-color: var(--border-light); }\n"
        ".summary-grid { border: 1px solid var(--border-light); border-radius: 10px; overflow: hidden; }\n"
        ".summary-row { padding: 9px 12px; border-bottom: 1px solid var(--border-light); display: flex; flex-direction: column; gap: 2px; }\n"
        ".summary-row:last-child { border-bottom: none; }\n"
        ".summary-row.highlight-drift { background: #fffbeb; }\n"
        ".summary-row.highlight-float { background: #eff6ff; }\n"
        ".summary-row.highlight-block { background: #fef2f2; }\n"
        ".summary-key { font-size: 11px; font-weight: 600; color: var(--ink-muted); }\n"
        ".summary-val { font-family: var(--font-mono); font-size: 13px; font-weight: 600; color: var(--ink-primary); word-break: break-all; }\n"
        ".summary-sub { font-size: 11px; color: var(--ink-secondary); word-break: break-word; }\n"
        ".error-caret-box { font-family: var(--font-mono); font-size: 12px; background: #18181b; color: #fca5a5; padding: 8px 10px; border-radius: 6px; margin-top: 6px; overflow-x: auto; white-space: pre; }\n"
    );
    sb_append(html,
        ".right-pane { background: var(--vsc-bg); color: var(--vsc-ink); display: flex; flex-direction: column; min-width: 0; min-height: 540px; position: relative; }\n"
        "@media (min-width: 1000px) { .right-pane { height: 100vh; overflow: hidden; } }\n"
        ".tab-radio { position: absolute; opacity: 0; pointer-events: none; }\n"
        ".tab-bar { background: var(--vsc-surface); border-bottom: 1px solid var(--vsc-border); display: flex; flex-wrap: wrap; gap: 2px; padding: 6px 8px 0; }\n"
        ".tab-label { background: transparent; border: 1px solid transparent; border-bottom: none; border-radius: 6px 6px 0 0; color: var(--vsc-ink-muted); padding: 7px 10px; font-size: 12px; font-weight: 600; cursor: pointer; display: inline-flex; align-items: center; gap: 6px; white-space: nowrap; user-select: none; }\n"
        ".tab-label:hover { color: #ffffff; background: rgba(255,255,255,0.05); }\n"
        ".tab-micro-badge { font-size: 10px; font-weight: 700; padding: 1px 5px; border-radius: 4px; line-height: 1.3; }\n"
        ".badge-runtime { background: rgba(34,197,94,0.16); color: #4ade80; border: 1px solid rgba(74,222,128,0.35); }\n"
        ".badge-external { background: rgba(245,158,11,0.16); color: #fbbf24; border: 1px solid rgba(251,191,36,0.35); }\n"
        ".tab-panels { flex: 1; display: flex; flex-direction: column; min-height: 0; min-width: 0; }\n"
        ".tab-panel { display: none; min-height: 0; min-width: 0; }\n"
        "#tab-vv:checked ~ .tab-bar label[for=\"tab-vv\"],"
        "#tab-smt:checked ~ .tab-bar label[for=\"tab-smt\"],"
        "#tab-tla:checked ~ .tab-bar label[for=\"tab-tla\"],"
        "#tab-c11:checked ~ .tab-bar label[for=\"tab-c11\"],"
        "#tab-asm:checked ~ .tab-bar label[for=\"tab-asm\"],"
        "#tab-audit:checked ~ .tab-bar label[for=\"tab-audit\"] { background: var(--vsc-bg); color: #ffffff; border-color: var(--vsc-border); }\n"
        "#tab-vv:checked ~ .tab-panels #panel-vv,"
        "#tab-smt:checked ~ .tab-panels #panel-smt,"
        "#tab-tla:checked ~ .tab-panels #panel-tla,"
        "#tab-c11:checked ~ .tab-panels #panel-c11,"
        "#tab-asm:checked ~ .tab-panels #panel-asm,"
        "#tab-audit:checked ~ .tab-panels #panel-audit { display: flex; flex-direction: column; flex: 1; min-height: 0; }\n"
    );
    sb_append(html,
        ".inspector-toolbar { background: var(--vsc-surface-2); border-bottom: 1px solid var(--vsc-border); padding: 10px 14px; display: flex; flex-wrap: wrap; align-items: center; justify-content: space-between; gap: 10px; }\n"
        ".boundary-info { display: flex; flex-wrap: wrap; align-items: center; gap: 8px; min-width: 0; }\n"
        ".boundary-pill { font-size: 11px; font-weight: 700; padding: 3px 8px; border-radius: 5px; white-space: nowrap; }\n"
        ".boundary-desc { font-size: 12px; color: var(--vsc-ink-muted); }\n"
        ".toolbar-actions { display: flex; flex-wrap: wrap; gap: 8px; align-items: center; }\n"
        ".action-btn { appearance: none; background: #37373d; color: #f4f4f5; border: 1px solid #4c4c54; border-radius: 6px; padding: 5px 11px; font-size: 12px; font-weight: 600; cursor: pointer; white-space: nowrap; display: inline-flex; align-items: center; }\n"
        ".action-btn:hover { background: #45454d; }\n"
        ".action-btn.primary { background: #0e639c; border-color: #1177bb; color: #ffffff; }\n"
        ".action-btn.primary:hover { background: #1177bb; }\n"
        ".action-btn.warn { background: #7c2d12; border-color: #9a3412; color: #ffedd5; }\n"
        ".action-btn.warn:hover { background: #9a3412; }\n"
        ".inspector-body { flex: 1; overflow-y: auto; padding: 14px; min-width: 0; }\n"
        ".nojs-note { font-size: 11.5px; color: #cbd5e1; background: rgba(15, 23, 42, 0.55); border: 1px solid var(--vsc-border); border-radius: 6px; padding: 8px 10px; margin-bottom: 12px; }\n"
        ".panel-card { background: var(--vsc-surface); border: 1px solid var(--vsc-border); border-radius: 8px; margin-bottom: 12px; overflow: hidden; }\n"
        ".panel-card-header { padding: 8px 12px; background: var(--vsc-surface-2); border-bottom: 1px solid var(--vsc-border); font-size: 12px; font-weight: 700; color: #e5e7eb; display: flex; justify-content: space-between; align-items: center; gap: 8px; }\n"
        ".panel-card-body { padding: 11px; }\n"
        ".vv-table { width: 100%; table-layout: fixed; border-collapse: collapse; font-size: 12px; }\n"
        ".vv-table th, .vv-table td { padding: 7px 9px; border-bottom: 1px solid var(--vsc-border); text-align: left; vertical-align: top; }\n"
        ".vv-table tr:last-child th, .vv-table tr:last-child td { border-bottom: none; }\n"
        ".vv-table th { width: 34%; color: var(--vsc-ink-muted); font-weight: 600; }\n"
        ".vv-table td { font-family: var(--font-mono); color: #f3f4f6; word-break: break-all; }\n"
        ".global-alert { grid-column: 1 / -1; padding: 9px 14px; font-size: 12px; font-weight: 600; border-bottom: 1px solid transparent; word-break: break-word; }\n"
        ".global-alert-info { background: #fffbeb; color: #92400e; border-bottom-color: #fde68a; }\n"
    );
    sb_append(html,
        ".def-list { margin: 0; padding: 0 0 0 18px; font-size: 12px; color: #d4d4d4; line-height: 1.6; }\n"
        ".code-pre { margin: 0; padding: 12px; background: #141414; border: 1px solid var(--vsc-border); border-radius: 8px; font-family: var(--font-mono); font-size: 12px; line-height: 1.5; color: #d4d4d4; overflow-x: auto; white-space: pre; max-width: 100%; }\n"
        ".code-textarea { width: 100%; min-height: 420px; padding: 12px; background: #141414; border: 1px solid var(--vsc-border); border-radius: 8px; font-family: var(--font-mono); font-size: 12px; line-height: 1.5; color: #d4d4d4; resize: vertical; outline: none; -webkit-user-select: all; user-select: all; white-space: pre; overflow: auto; }\n"
        ".verify-banner { padding: 9px 12px; border-radius: 8px; margin-bottom: 12px; font-size: 12px; font-weight: 600; border: 1px solid transparent; }\n"
        ".verify-ok { background: rgba(22,163,74,0.14); border-color: rgba(74,222,128,0.4); color: #86efac; }\n"
        ".verify-fail { background: rgba(220,38,38,0.18); border-color: rgba(248,113,113,0.5); color: #fca5a5; }\n"
        ".verify-neutral { background: var(--vsc-surface); border-color: var(--vsc-border); color: var(--vsc-ink-muted); }\n"
        ".audit-list { display: flex; flex-direction: column; gap: 9px; }\n"
        ".audit-entry { background: var(--vsc-surface); border: 1px solid var(--vsc-border); border-radius: 8px; padding: 10px 12px; font-size: 12px; }\n"
        ".audit-entry.tampered { border-color: #ef4444; background: rgba(127,29,29,0.25); }\n"
        ".audit-entry-top { display: flex; flex-wrap: wrap; justify-content: space-between; align-items: center; gap: 6px; margin-bottom: 7px; padding-bottom: 5px; border-bottom: 1px solid var(--vsc-border); }\n"
        ".audit-seq { font-family: var(--font-mono); font-weight: 700; color: #93c5fd; }\n"
        ".audit-time { font-family: var(--font-mono); font-size: 11px; color: var(--vsc-ink-muted); }\n"
        ".audit-kv { display: grid; grid-template-columns: 100px minmax(0, 1fr); gap: 4px 8px; font-size: 11.5px; }\n"
        "@media (max-width: 480px) { .audit-kv { grid-template-columns: 80px minmax(0, 1fr); } .inspector-body { padding: 10px; } .calc-section, .summary-section { padding-left: 12px; padding-right: 12px; } }\n"
        ".audit-k { color: var(--vsc-ink-muted); }\n"
        ".audit-v { font-family: var(--font-mono); color: #e5e7eb; word-break: break-all; }\n"
        ".site-footer { grid-column: 1 / -1; padding: 10px 14px; font-size: 11px; color: var(--ink-muted); background: var(--bg-light-subtle); border-top: 1px solid var(--border-light); text-align: center; }\n"
    );
    sb_append(html, "</style>\n");
}

/* =========================================================================
 * Shared Keypad, Constants & Unit Converter Partial Renderers
 * ========================================================================= */
static const char *key_style_class(KeyStyle st, int is_2nd_btn) {
    if (is_2nd_btn) return "key-btn key-2nd-on";
    switch (st) {
        case KEY_STYLE_OP:     return "key-btn key-op";
        case KEY_STYLE_DANGER: return "key-btn key-danger";
        case KEY_STYLE_ACCENT: return "key-btn key-eq";
        case KEY_STYLE_SCI:    return "key-btn key-sci";
        case KEY_STYLE_NUM:
        default:               return "key-btn";
    }
}

static void render_key_group(StrBuf *html, KeyGroup grp, int second_mode, const char *aria) {
    size_t count = 0;
    const KeyDef *tbl = keys_table(&count);
    sb_printf(html, "<div class=\"keypad-5\" aria-label=\"%s\">\n", aria);
    for (size_t i = 0; i < count; i++) {
        const KeyDef *k = &tbl[i];
        if (k->group != grp) continue;
        int is_2nd_active = (second_mode && strcmp(k->k_norm, "2ND") == 0);
        const char *lbl = (second_mode && k->label_2nd) ? k->label_2nd : k->label_norm;
        const char *val = (second_mode && k->k_2nd) ? k->k_2nd : k->k_norm;
        const char *cls = key_style_class(k->style, is_2nd_active);
        if (strcmp(k->k_norm, "EQ") == 0) {
            sb_printf(html,
                      "<button type=\"submit\" class=\"%s\" data-key-id=\"%s\" name=\"action\" value=\"eval\" aria-label=\"%s\">",
                      cls, k->id, k->aria_label);
        } else {
            sb_printf(html,
                      "<button type=\"submit\" class=\"%s\" data-key-id=\"%s\" name=\"k\" value=\"",
                      cls, k->id);
            sb_append_html(html, val);
            sb_printf(html, "\" aria-label=\"%s\">", k->aria_label);
        }
        sb_append_html(html, lbl);
        sb_append(html, "</button>\n");
    }
    sb_append(html, "</div>\n");
}

static void render_constants_details(StrBuf *html) {
    size_t count = 0;
    const PhysConst *tbl = consts_table(&count);
    sb_append(html, "<details class=\"details-box\">\n<summary>物理定数・数学定数一覧 (CODATA 2018 · 区分表示)</summary>\n");
    sb_append(html, "<div class=\"details-body\">\n");
    sb_append(html, "<p class=\"limits-caption\">式入力欄に記号を直接入力するか「定数」キーを組み合わせて計算できます（例: <code>h * c / 500e-9</code>）。実測値定数は記載10進値を厳密読込、<code>pi/e/tau/hbar</code> は FLOAT_ONLY 扱いです。</p>\n");
    sb_append(html, "<table class=\"consts-table\">\n<thead><tr><th>記号</th><th>値 (単位)</th><th>区分・出典</th></tr></thead>\n<tbody>\n");
    for (size_t i = 0; i < count; i++) {
        sb_append(html, "<tr><td class=\"mono\"><strong>");
        sb_append_html(html, tbl[i].symbol);
        sb_append(html, "</strong></td><td class=\"mono\">");
        sb_append_html(html, tbl[i].value_str);
        if (tbl[i].unit[0] && strcmp(tbl[i].unit, "1") != 0) {
            sb_append(html, " ");
            sb_append_html(html, tbl[i].unit);
        }
        sb_append(html, "</td><td>");
        sb_append_html(html, tbl[i].category_label);
        sb_append(html, "<br><span style=\"color:#71717a;\">");
        sb_append_html(html, tbl[i].source);
        sb_append(html, "</span></td></tr>\n");
    }
    sb_append(html, "</tbody>\n</table>\n</div>\n</details>\n");
}

static void render_unit_converter_details(StrBuf *html, const char *convert_action,
                                        const char *sel_cat, const char *sel_val,
                                        const char *sel_from, const char *sel_to) {
    size_t ucount = 0;
    const UnitDef *utbl = units_table(&ucount);

    sb_append(html, "<details class=\"details-box\">\n<summary>単位換算フォーム (定義値ベース厳密有理数換算)</summary>\n");
    sb_append(html, "<div class=\"details-body\">\n");
    sb_append(html, "<div class=\"conv-grid\">\n");

    sb_append(html, "<div class=\"conv-field conv-full\"><label for=\"conv_cat\">カテゴリ</label><select id=\"conv_cat\" name=\"conv_cat\">\n");
    const char *seen_cat = NULL;
    for (size_t i = 0; i < ucount; i++) {
        if (!seen_cat || strcmp(seen_cat, utbl[i].cat_id) != 0) {
            seen_cat = utbl[i].cat_id;
            int selected = (sel_cat && strcmp(sel_cat, utbl[i].cat_id) == 0);
            sb_printf(html, "<option value=\"%s\"%s>", utbl[i].cat_id, selected ? " selected" : "");
            sb_append_html(html, utbl[i].cat_label);
            sb_append(html, "</option>\n");
        }
    }
    sb_append(html, "</select></div>\n");

    sb_append(html, "<div class=\"conv-field conv-full\"><label for=\"conv_val\">換算する数値</label>");
    sb_append(html, "<input id=\"conv_val\" type=\"text\" name=\"conv_val\" value=\"");
    sb_append_html(html, (sel_val && sel_val[0]) ? sel_val : "");
    sb_append(html, "\" placeholder=\"例: 100\" autocomplete=\"off\"></div>\n");

    sb_append(html, "<div class=\"conv-field\"><label for=\"conv_from\">変換元の単位</label><select id=\"conv_from\" name=\"conv_from\">\n");
    seen_cat = NULL;
    for (size_t i = 0; i < ucount; i++) {
        if (!seen_cat || strcmp(seen_cat, utbl[i].cat_id) != 0) {
            if (seen_cat) sb_append(html, "</optgroup>\n");
            seen_cat = utbl[i].cat_id;
            sb_append(html, "<optgroup label=\"");
            sb_append_html(html, utbl[i].cat_label);
            sb_append(html, "\">\n");
        }
        int selected = (sel_from && strcmp(sel_from, utbl[i].code) == 0);
        sb_printf(html, "<option value=\"%s\"%s>", utbl[i].code, selected ? " selected" : "");
        sb_append_html(html, utbl[i].label);
        sb_append(html, "</option>\n");
    }
    if (seen_cat) sb_append(html, "</optgroup>\n");
    sb_append(html, "</select></div>\n");

    sb_append(html, "<div class=\"conv-field\"><label for=\"conv_to\">変換先の単位</label><select id=\"conv_to\" name=\"conv_to\">\n");
    seen_cat = NULL;
    for (size_t i = 0; i < ucount; i++) {
        if (!seen_cat || strcmp(seen_cat, utbl[i].cat_id) != 0) {
            if (seen_cat) sb_append(html, "</optgroup>\n");
            seen_cat = utbl[i].cat_id;
            sb_append(html, "<optgroup label=\"");
            sb_append_html(html, utbl[i].cat_label);
            sb_append(html, "\">\n");
        }
        int selected = (sel_to && strcmp(sel_to, utbl[i].code) == 0);
        sb_printf(html, "<option value=\"%s\"%s>", utbl[i].code, selected ? " selected" : "");
        sb_append_html(html, utbl[i].label);
        sb_append(html, "</option>\n");
    }
    if (seen_cat) sb_append(html, "</optgroup>\n");
    sb_append(html, "</select></div>\n");

    sb_append(html, "<div class=\"conv-full\"><button type=\"submit\" class=\"conv-submit\" formaction=\"");
    sb_append_html(html, convert_action);
    sb_append(html, "\" name=\"action\" value=\"convert\">単位を換算して形式検証を実行</button></div>\n");
    sb_append(html, "</div>\n</div>\n</details>\n");
}

/* =========================================================================
 * Static Public Panel Generator (--emit-panel <URL>)
 * ========================================================================= */
void keys_render_panel_html(const char *post_url, StrBuf *html) {
    char origin[256];
    char conv_url[512];
    extract_origin(post_url, origin, sizeof(origin));
    derive_convert_url(post_url, conv_url, sizeof(conv_url));

    sb_append(html, "<!--\n");
    sb_append(html, "  Formal Verification Calculator — Static Front Panel (Zero JavaScript)\n");
    sb_append(html, "  設定箇所: バックエンドURLを変更する場合は以下の 2箇所 (form action / formaction) と\n");
    sb_append(html, "  meta Content-Security-Policy の form-action オリジン、または以下を再実行してください:\n");
    sb_append(html, "    ./fvcalc --emit-panel http://127.0.0.1:8080/op > index.html\n");
    sb_append(html, "-->\n");
    sb_append(html, "<!--\n");
    sb_append(html, "  SPDX-License-Identifier: MIT\n");
    sb_append(html, "  Copyright (c) 2026 neko\n");
    sb_append(html, "  本ソフトウェアは現状のまま(AS IS)提供され、いかなる保証もありません。\n");
    sb_append(html, "  利用は自己責任で、作者(neko)は、法的に有効な範囲で、利用により生じた損害について責任を負いません。\n");
    sb_append(html, "  既知の制限は今後のアップデートで修正・改善する予定ですが、確約ではありません。\n");
    sb_append(html, "-->\n");
    sb_append(html, "<!DOCTYPE html>\n<html lang=\"ja\">\n<head>\n");
    sb_append(html, "<meta charset=\"UTF-8\">\n");
    sb_append(html, "<meta name=\"viewport\" content=\"width=device-width, initial-scale=1.0\">\n");
    sb_append(html, "<meta http-equiv=\"Content-Security-Policy\" content=\"default-src 'none'; style-src 'unsafe-inline'; form-action ");
    sb_append_html(html, origin);
    sb_append(html, "\">\n");
    sb_append(html, "<title>Formal Verification Calculator — 形式検証・科学計算パネル</title>\n");
    append_shared_css(html);
    sb_append(html, "</head>\n<body>\n<main class=\"panel-shell\" aria-label=\"形式検証電卓パネル\">\n");

    sb_append(html, "<header class=\"app-header\">\n<div>\n");
    sb_append(html, "<h1 class=\"brand-title\">Formal Verification Calculator</h1>\n");
    sb_append(html, "<p class=\"brand-sub\">C11 + x86-64 ASM · 2系統V&amp;V · 科学関数/定数/単位換算 · No-JS</p>\n");
    sb_append(html, "</div>\n<span class=\"offline-tag\">Static Panel</span>\n</header>\n");

    sb_append(html, "<section class=\"calc-section\" aria-label=\"式入力とキーパッド\">\n");
    sb_append(html, "<form method=\"post\" action=\"");
    sb_append_html(html, post_url);
    sb_append(html, "\" accept-charset=\"utf-8\">\n");
    sb_append(html, "<button type=\"submit\" name=\"action\" value=\"eval\" class=\"hidden-enter-btn\" tabindex=\"-1\" aria-hidden=\"true\">=</button>\n");

    sb_append(html, "<div class=\"display-box\">\n");
    sb_append(html, "<div class=\"display-label-row\"><span>数式入力（Enter で送信・バックエンドで形式検証）</span><span class=\"mono\">POST /op</span></div>\n");
    sb_append(html, "<input class=\"expr-input\" type=\"text\" name=\"expr\" value=\"\" placeholder=\"例: sin(pi / 6) + 0.1 + 0.2\" autocomplete=\"off\" aria-label=\"数式入力欄\">\n");
    sb_append(html, "<div class=\"display-preview\"><span class=\"display-preview-label\">状態</span><span class=\"display-preview-val\">送信待機中（実数域のみ対応・複素数非対応）</span></div>\n");
    sb_append(html, "</div>\n");

    sb_append(html, "<div class=\"mode-bar\" aria-label=\"角度・表示設定\">\n");
    sb_append(html, "<div class=\"mode-group\">"
                    "<button type=\"submit\" class=\"mode-btn active\" name=\"angle\" value=\"RAD\">RAD</button>"
                    "<button type=\"submit\" class=\"mode-btn\" name=\"angle\" value=\"DEG\">DEG</button>"
                    "</div>\n");
    sb_append(html, "<div class=\"mode-group\">"
                    "<label for=\"disp_fmt\" class=\"mono\">形式</label>"
                    "<select id=\"disp_fmt\" name=\"disp_fmt\" class=\"mode-select\">"
                    "<option value=\"normal\" selected>Normal</option>"
                    "<option value=\"sci\">Sci</option>"
                    "<option value=\"eng\">Eng</option>"
                    "</select>"
                    "<label for=\"disp_prec\" class=\"mono\">桁</label>"
                    "<select id=\"disp_prec\" name=\"disp_prec\" class=\"mode-select\">"
                    "<option value=\"6\">6</option>"
                    "<option value=\"10\">10</option>"
                    "<option value=\"15\">15</option>"
                    "<option value=\"17\" selected>17</option>"
                    "</select>"
                    "</div>\n");
    sb_append(html, "</div>\n");

    sb_append(html, "<p class=\"limits-caption\">実数域のみ対応 · 定義域外や不正式は自動遮断 · べき乗は単項符号より高優先 (-2^2 = -4)</p>\n");

    sb_append(html, "<div class=\"presets-row\" aria-label=\"検証プリセット\">\n");
    sb_append(html, "<button type=\"submit\" class=\"preset-btn\" name=\"preset\" value=\"0.1 + 0.2\">0.1 + 0.2</button>\n");
    sb_append(html, "<button type=\"submit\" class=\"preset-btn\" name=\"preset\" value=\"1 / 0\">1 / 0</button>\n");
    sb_append(html, "<button type=\"submit\" class=\"preset-btn\" name=\"preset\" value=\"sin(pi / 6)\">sin(pi / 6)</button>\n");
    sb_append(html, "<button type=\"submit\" class=\"preset-btn\" name=\"preset\" value=\"sqrt(2)\">sqrt(2)</button>\n");
    sb_append(html, "<button type=\"submit\" class=\"preset-btn\" name=\"preset\" value=\"6.022e23 * 2\">6.022e23 * 2</button>\n");
    sb_append(html, "<button type=\"submit\" class=\"preset-btn\" name=\"preset\" value=\"7 % -3\">7 % -3</button>\n");
    sb_append(html, "</div>\n");

    render_key_group(html, KEY_GROUP_BASIC, 0, "基本キーパッド");
    render_key_group(html, KEY_GROUP_SCI, 0, "科学関数キーパッド");
    render_key_group(html, KEY_GROUP_MEM, 0, "メモリ・モードキー");

    render_constants_details(html);
    render_unit_converter_details(html, conv_url, "length", "", "in", "mm");

    sb_append(html, "</form>\n</section>\n</main>\n"
                    "<footer class=\"site-footer\">© 2026 neko / MIT License / 無保証・自己責任 / 既知の制限は今後のアップデートで修正予定です</footer>\n"
                    "</body>\n</html>\n");
}

/* =========================================================================
 * Server-Side Rendered Result + 6-Tab Inspector Page
 * ========================================================================= */
static void keys_render_ssr_page_core(const CalcSession *sess, const SessionStore *store,
                                      const char *active_tab, const char *notice_msg,
                                      StrBuf *html) {
    uint64_t fmt_t0 = fv_perf_is_enabled() ? fv_perf_now_ns() : 0U;
    CalcResult *ev = (CalcResult *)calloc(1U, sizeof(CalcResult));
    if (!ev) {
        html->err = 1;
        return;
    }
    session_fill_calc_result(sess, ev);
    int is_vv    = strcmp(active_tab, "vv") == 0;
    int is_smt   = strcmp(active_tab, "smt") == 0;
    int is_tla   = strcmp(active_tab, "tla") == 0;
    int is_c11   = strcmp(active_tab, "c11") == 0;
    int is_asm   = strcmp(active_tab, "asm") == 0;
    int is_audit = strcmp(active_tab, "audit") == 0;
    if (!is_vv && !is_smt && !is_tla && !is_c11 && !is_asm && !is_audit) is_vv = 1;

    StrBuf smt_code, tla_code, c11_code, asm_code;
    sb_init(&smt_code);
    sb_init(&tla_code);
    sb_init(&c11_code);
    sb_init(&asm_code);
    calc_generate_smt(ev, &smt_code);
    calc_generate_tla(ev, &tla_code);
    calc_generate_c11(ev, &c11_code);
    calc_generate_asm(ev, &asm_code);
    if (fv_perf_is_enabled()) {
        uint64_t fmt_t1 = fv_perf_now_ns();
        fv_perf_record_ssr_fmt(fmt_t1 >= fmt_t0 ? (fmt_t1 - fmt_t0) : 0U);
    }
    if (smt_code.err || tla_code.err || c11_code.err || asm_code.err) {
        html->err = 1;
        sb_free(&smt_code);
        sb_free(&tla_code);
        sb_free(&c11_code);
        sb_free(&asm_code);
        free(ev);
        return;
    }

    int is_idle = !sess->has_eval;
    const char *status_str = is_idle ? "READY" : calc_status_name(ev->status);

    sb_append(html, "<!DOCTYPE html>\n<html lang=\"ja\">\n<head>\n");
    sb_append(html, "<meta charset=\"UTF-8\">\n");
    sb_append(html, "<meta name=\"viewport\" content=\"width=device-width, initial-scale=1.0\">\n");
    sb_append(html, "<title>Formal Verification Calculator — 検証結果</title>\n");
    append_shared_css(html);
    sb_append(html, "</head>\n<body>\n<div class=\"app-shell\">\n");

    if (notice_msg && notice_msg[0]) {
        sb_append(html, "<div class=\"global-alert global-alert-info\" role=\"status\">");
        sb_append_html(html, notice_msg);
        sb_append(html, "</div>\n");
    }

    /* ---------------- Left Pane ---------------- */
    sb_append(html, "<aside class=\"left-pane\" aria-label=\"電卓と検証サマリー\">\n");
    sb_append(html, "<header class=\"app-header\">\n<div>\n");
    sb_append(html, "<h1 class=\"brand-title\">Formal Verification Calculator</h1>\n");
    sb_append(html, "<p class=\"brand-sub\">C11 + x86-64 ASM SSR · AST · 2系統V&amp;V · 形式仕様/低レイヤ · SHA-256</p>\n");
    sb_append(html, "</div>\n<div class=\"header-tags\"><a href=\"/diag\" class=\"offline-tag diag-link\">診断 /diag</a><span class=\"offline-tag\">SSR · No-JS</span></div>\n</header>\n");

    sb_append(html, "<section class=\"calc-section\" aria-label=\"式入力とキーパッド\">\n");
    sb_append(html, "<form method=\"post\" action=\"/op\" accept-charset=\"utf-8\">\n");
    sb_append(html, "<input type=\"hidden\" name=\"sid\" value=\"");
    sb_append_html(html, sess->sid);
    sb_append(html, "\">\n");
    sb_append(html, "<button type=\"submit\" name=\"action\" value=\"eval\" class=\"hidden-enter-btn\" tabindex=\"-1\" aria-hidden=\"true\">=</button>\n");

    sb_append(html, "<div class=\"display-box\">\n");
    sb_printf(html,
              "<div class=\"display-label-row\"><span>%s%s",
              sess->angle_mode == ANGLE_DEG ? "DEG" : "RAD",
              sess->second_mode ? " · 2nd" : "");
    if (sess->has_mem) {
        sb_append(html, " · M=");
        sb_append_html(html, sess->mem_disp);
    }
    sb_append(html, "</span><span class=\"mono\">POST /op</span></div>\n");
    sb_append(html, "<input class=\"expr-input\" type=\"text\" name=\"expr\" value=\"");
    sb_append_html(html, sess->input_expr);
    sb_append(html, "\" placeholder=\"例: sin(pi / 6) + 0.1 + 0.2\" autocomplete=\"off\" aria-label=\"数式入力欄\">\n");

    sb_append(html, "<div class=\"display-preview\"><span class=\"display-preview-label\">");
    if (is_idle) {
        sb_append(html, "状態</span><span class=\"display-preview-val\">送信待機中（実数域のみ対応・複素数非対応）");
    } else {
        sb_append(html, ev->status == CALC_FLOAT_ONLY ? "float64 (FLOAT_ONLY)" : "厳密有理数 (系統B)");
        sb_append(html, "</span><span class=\"display-preview-val\">");
        if (ev->status == CALC_FLOAT_ONLY) {
            sb_append_html(html, ev->float_disp_str);
        } else if (ev->has_exact) {
            if (ev->exact_rat.den.len == 1 && ev->exact_rat.den.limbs[0] == 1U) {
                sb_append_html(html, ev->exact_frac);
            } else {
                sb_append_html(html, ev->exact_frac);
                sb_append(html, " (");
                sb_append_html(html, ev->exact_dec.text);
                sb_append(html, ")");
            }
        } else {
            sb_append(html, "BLOCKED");
        }
    }
    sb_append(html, "</span></div>\n</div>\n");

    sb_append(html, "<div class=\"mode-bar\" aria-label=\"角度・表示設定\">\n<div class=\"mode-group\">");
    sb_printf(html, "<button type=\"submit\" class=\"mode-btn%s\" name=\"angle\" value=\"RAD\">RAD</button>",
              sess->angle_mode == ANGLE_RAD ? " active" : "");
    sb_printf(html, "<button type=\"submit\" class=\"mode-btn%s\" name=\"angle\" value=\"DEG\">DEG</button>",
              sess->angle_mode == ANGLE_DEG ? " active" : "");
    sb_append(html, "</div>\n<div class=\"mode-group\">");
    sb_append(html, "<label for=\"disp_fmt\" class=\"mono\">形式</label><select id=\"disp_fmt\" name=\"disp_fmt\" class=\"mode-select\">");
    sb_printf(html, "<option value=\"normal\"%s>Normal</option>", sess->disp_fmt == FMT_NORMAL ? " selected" : "");
    sb_printf(html, "<option value=\"sci\"%s>Sci</option>", sess->disp_fmt == FMT_SCI ? " selected" : "");
    sb_printf(html, "<option value=\"eng\"%s>Eng</option>", sess->disp_fmt == FMT_ENG ? " selected" : "");
    sb_append(html, "</select>");
    sb_append(html, "<label for=\"disp_prec\" class=\"mono\">桁</label><select id=\"disp_prec\" name=\"disp_prec\" class=\"mode-select\">");
    sb_printf(html, "<option value=\"6\"%s>6</option>", sess->disp_prec == 6 ? " selected" : "");
    sb_printf(html, "<option value=\"10\"%s>10</option>", sess->disp_prec == 10 ? " selected" : "");
    sb_printf(html, "<option value=\"15\"%s>15</option>", sess->disp_prec == 15 ? " selected" : "");
    sb_printf(html, "<option value=\"17\"%s>17</option>", sess->disp_prec == 17 ? " selected" : "");
    sb_append(html, "</select>");
    sb_append(html, "<button type=\"submit\" class=\"mode-btn\" name=\"action\" value=\"apply_fmt\">適用</button>");
    sb_append(html, "</div>\n</div>\n");

    sb_append(html, "<p class=\"limits-caption\">実数域のみ対応 · 定義域外や不正式は自動遮断 · べき乗は単項符号より高優先 (-2^2 = -4)</p>\n");

    sb_append(html, "<div class=\"presets-row\" aria-label=\"検証プリセット\">\n");
    sb_append(html, "<button type=\"submit\" class=\"preset-btn\" name=\"preset\" value=\"0.1 + 0.2\">0.1 + 0.2</button>\n");
    sb_append(html, "<button type=\"submit\" class=\"preset-btn\" name=\"preset\" value=\"1 / 0\">1 / 0</button>\n");
    sb_append(html, "<button type=\"submit\" class=\"preset-btn\" name=\"preset\" value=\"sin(pi / 6)\">sin(pi / 6)</button>\n");
    sb_append(html, "<button type=\"submit\" class=\"preset-btn\" name=\"preset\" value=\"sqrt(2)\">sqrt(2)</button>\n");
    sb_append(html, "<button type=\"submit\" class=\"preset-btn\" name=\"preset\" value=\"6.022e23 * 2\">6.022e23 * 2</button>\n");
    sb_append(html, "<button type=\"submit\" class=\"preset-btn\" name=\"preset\" value=\"7 % -3\">7 % -3</button>\n");
    sb_append(html, "</div>\n");

    render_key_group(html, KEY_GROUP_BASIC, sess->second_mode, "基本キーパッド");
    render_key_group(html, KEY_GROUP_SCI, sess->second_mode, "科学関数キーパッド");
    render_key_group(html, KEY_GROUP_MEM, sess->second_mode, "メモリ・モードキー");

    render_constants_details(html);
    render_unit_converter_details(html, "/convert", sess->conv_cat, sess->conv_val, sess->conv_from, sess->conv_to);

    if (sess->history_count > 0U) {
        sb_printf(html, "<details class=\"details-box\">\n<summary>計算・換算履歴 (直近 %zu 件 · 再利用)</summary>\n", sess->history_count);
        sb_append(html, "<div class=\"details-body\"><div class=\"history-list\">\n");
        for (size_t i = 0; i < sess->history_count; i++) {
            const HistoryItem *hi = &sess->history[i];
            sb_append(html, "<div class=\"history-item\"><div class=\"history-meta\"><div class=\"history-expr\">");
            sb_append_html(html, hi->expr);
            sb_append(html, "</div><div class=\"history-res\">");
            sb_append_html(html, hi->status);
            sb_append(html, ": ");
            sb_append_html(html, hi->result_summary);
            sb_printf(html, "</div></div><button type=\"submit\" class=\"mode-btn\" name=\"reuse_hist\" value=\"%zu\">再利用</button></div>\n", i);
        }
        sb_append(html, "</div></div>\n</details>\n");
    }

    sb_append(html, "</form>\n</section>\n");

    /* Verification Summary */
    sb_append(html, "<section class=\"summary-section\" aria-label=\"2系統V&amp;V検証サマリー\">\n");
    sb_append(html, "<div class=\"summary-header\"><h2 class=\"summary-title\">独立2系統 V&amp;V 検証サマリー</h2>");
    sb_printf(html, "<span class=\"status-badge status-%s\">%s</span></div>\n", status_str, status_str);
    sb_append(html, "<div class=\"summary-grid\">\n");

    if (ev->is_conversion && ev->convert_summary[0]) {
        sb_append(html, "<div class=\"summary-row\"><span class=\"summary-key\">単位換算対象</span><span class=\"summary-val\">");
        sb_append_html(html, ev->convert_summary);
        sb_append(html, "</span></div>\n");
    }

    if (is_idle) {
        sb_append(html, "<div class=\"summary-row\"><span class=\"summary-key\">厳密値（系統B: BigInt有理数）</span><span class=\"summary-val\">—（数式を入力して「=」を押してください）</span></div>\n");
        sb_append(html, "<div class=\"summary-row\"><span class=\"summary-key\">IEEE 754 float64（系統A: C double）</span><span class=\"summary-val\">—</span></div>\n");
        sb_append(html, "<div class=\"summary-row\"><span class=\"summary-key\">誤差 |A - B|</span><span class=\"summary-val\">—</span></div>\n");
    } else {
        sb_append(html, "<div class=\"summary-row\"><span class=\"summary-key\">厳密値（系統B: BigInt有理数）</span><span class=\"summary-val\">");
        if (ev->status == CALC_FLOAT_ONLY) {
            sb_append_html(html, ev->exact_dec.text);
            sb_append(html, "</span>");
        } else if (ev->has_exact) {
            sb_append_html(html, ev->exact_frac);
            if (!(ev->exact_rat.den.len == 1 && ev->exact_rat.den.limbs[0] == 1U)) {
                sb_append(html, "  =  ");
                sb_append_html(html, ev->exact_dec.text);
            }
            sb_append(html, "</span><span class=\"summary-sub\">");
            if (strncmp(ev->exact_frac, "RESULT_DISPLAY_TRUNCATED", 24U) == 0) {
                sb_append(html, "内部BigInt有理数は厳密算出済みですが、分数表示バッファ上限超過のため表示を省略しています（省略部分は0ではありません）。");
            } else if (!ev->exact_dec.terminating) {
                sb_append(html, "割り切れない値のため小数は近似値を併記（分数は完全厳密値）。");
            } else if (ev->exact_dec.truncated) {
                sb_append(html, "桁数が大きいため小数は打ち切り近似を表示（分数は完全厳密値）。");
            } else if (ev->used_measured_const) {
                sb_append(html, "実測定数は記載10進値を厳密有理数として読込・約分しました。");
            } else {
                sb_append(html, "BigInt分数（GCD約分済み）による誤差ゼロの厳密値。");
            }
            sb_append(html, "</span>");
        } else {
            sb_append(html, "BLOCKED (算出停止)</span>");
        }
        sb_append(html, "</div>\n");

        sb_append(html, "<div class=\"summary-row\"><span class=\"summary-key\">IEEE 754 float64（系統A: C double）</span><span class=\"summary-val\">");
        sb_append_html(html, ev->has_float ? ev->float_disp_str : "N/A");
        if (ev->has_float && strcmp(ev->float_disp_str, ev->float_str) != 0) {
            sb_append(html, "</span><span class=\"summary-sub\">内部最短ラウンドトリップ値: ");
            sb_append_html(html, ev->float_str);
            sb_append(html, "</span>");
        } else {
            sb_append(html, "</span>");
        }
        sb_append(html, "</div>\n");

        if (ev->status == CALC_FLOAT_ONLY && ev->has_float) {
            sb_append(html, "<div class=\"summary-row highlight-float\"><span class=\"summary-key\">参考: C long double (80-bit)</span><span class=\"summary-val\">");
            sb_append_html(html, ev->ldbl_str);
            sb_append(html, "</span></div>\n");
        }

        sb_printf(html, "<div class=\"summary-row%s\"><span class=\"summary-key\">%s</span><span class=\"summary-val\">",
                  ev->status == CALC_PRECISION_DRIFT ? " highlight-drift" : (ev->status == CALC_FLOAT_ONLY ? " highlight-float" : ""),
                  ev->status == CALC_FLOAT_ONLY ? "参考差 |double - long double|" : "誤差 |A - B|");
        sb_append_html(html, ev->diff_str);
        sb_append(html, "</span>");
        if (ev->diff_note[0]) {
            sb_append(html, "<span class=\"summary-sub\">");
            sb_append_html(html, ev->diff_note);
            sb_append(html, "</span>");
        }
        sb_append(html, "</div>\n");
    }

    if (!is_idle && ev->status == CALC_FAIL_CLOSED_BLOCKED) {
        sb_append(html, "<div class=\"summary-row highlight-block\"><span class=\"summary-key\">Fail-Closed 遮断理由</span>");
        sb_append(html, "<span class=\"summary-val\" style=\"color:#b91c1c;\">");
        sb_append_html(html, ev->block_reason);
        sb_append(html, "</span>");
        if (ev->error_pos >= 0 && ev->expr[0]) {
            char flat_expr[sizeof(ev->expr)];
            size_t elen = strlen(ev->expr);
            if (elen >= sizeof(flat_expr)) elen = sizeof(flat_expr) - 1U;
            for (size_t i = 0; i < elen; i++) {
                char ch = ev->expr[i];
                flat_expr[i] = (ch == '\r' || ch == '\n' || ch == '\t') ? ' ' : ch;
            }
            flat_expr[elen] = '\0';
            sb_append(html, "<div class=\"error-caret-box\">");
            sb_append_html(html, flat_expr);
            sb_append(html, "\n");
            size_t pos = (size_t)ev->error_pos;
            if (pos > elen) pos = elen;
            for (size_t i = 0; i < pos; i++) sb_append(html, " ");
            int clen = ev->error_len > 0 ? ev->error_len : 1;
            for (int i = 0; i < clen; i++) sb_append(html, "^");
            sb_append(html, "</div>");
        }
        sb_append(html, "</div>\n");
    }

    sb_append(html, "</div>\n</section>\n</aside>\n");

    /* ---------------- Right Pane: Pure CSS Tabs ---------------- */
    sb_append(html, "<main class=\"right-pane\" aria-label=\"コード・形式検証インスペクター\">\n");
    sb_printf(html, "<input class=\"tab-radio\" type=\"radio\" name=\"inspector_tab\" id=\"tab-vv\"%s>\n", is_vv ? " checked" : "");
    sb_printf(html, "<input class=\"tab-radio\" type=\"radio\" name=\"inspector_tab\" id=\"tab-smt\"%s>\n", is_smt ? " checked" : "");
    sb_printf(html, "<input class=\"tab-radio\" type=\"radio\" name=\"inspector_tab\" id=\"tab-tla\"%s>\n", is_tla ? " checked" : "");
    sb_printf(html, "<input class=\"tab-radio\" type=\"radio\" name=\"inspector_tab\" id=\"tab-c11\"%s>\n", is_c11 ? " checked" : "");
    sb_printf(html, "<input class=\"tab-radio\" type=\"radio\" name=\"inspector_tab\" id=\"tab-asm\"%s>\n", is_asm ? " checked" : "");
    sb_printf(html, "<input class=\"tab-radio\" type=\"radio\" name=\"inspector_tab\" id=\"tab-audit\"%s>\n", is_audit ? " checked" : "");

    sb_append(html, "<nav class=\"tab-bar\" aria-label=\"検証・コード生成タブ\">\n");
    sb_append(html, "<label class=\"tab-label\" for=\"tab-vv\"><span>V&amp;V/AST</span><span class=\"tab-micro-badge badge-runtime\">サーバー内で実実行</span></label>\n");
    sb_append(html, "<label class=\"tab-label\" for=\"tab-smt\"><span>SMT-LIB2</span><span class=\"tab-micro-badge badge-external\">外部ツール前提</span></label>\n");
    sb_append(html, "<label class=\"tab-label\" for=\"tab-tla\"><span>TLA+</span><span class=\"tab-micro-badge badge-external\">外部ツール前提</span></label>\n");
    sb_append(html, "<label class=\"tab-label\" for=\"tab-c11\"><span>C11</span><span class=\"tab-micro-badge badge-external\">外部ツール前提</span></label>\n");
    sb_append(html, "<label class=\"tab-label\" for=\"tab-asm\"><span>x86-64 ASM</span><span class=\"tab-micro-badge badge-external\">外部ツール前提</span></label>\n");
    sb_append(html, "<label class=\"tab-label\" for=\"tab-audit\"><span>Audit Log</span><span class=\"tab-micro-badge badge-runtime\">サーバー内で実実行</span></label>\n");
    sb_append(html, "</nav>\n");

    sb_append(html, "<div class=\"tab-panels\">\n");

    /* Panel 1: V&V/AST */
    sb_append(html, "<section id=\"panel-vv\" class=\"tab-panel\">\n");
    sb_append(html, "<div class=\"inspector-toolbar\"><div class=\"boundary-info\">");
    sb_append(html, "<span class=\"boundary-pill badge-runtime\">サーバー内で実実行</span>");
    sb_append(html, "<span class=\"boundary-desc\">C11再帰下降パーサー・x86-64多倍長有理数演算・double/long double比較をサーバー内で実際に実行しました。</span>");
    sb_append(html, "</div></div>\n<div class=\"inspector-body\">\n");

    sb_append(html, "<div class=\"panel-card\"><div class=\"panel-card-header\"><span>独立2系統 交差検証 (V&amp;V)</span>");
    sb_printf(html, "<span class=\"mono\">%s</span></div><table class=\"vv-table\">", status_str);
    if (is_idle) {
        sb_append(html, "<tr><th>評価対象式</th><td>—（未計算）</td></tr>");
        sb_append(html, "<tr><th>検証ステータス</th><td>READY</td></tr>");
        const char *fmt_label = (sess->disp_fmt == FMT_SCI) ? "Sci" : (sess->disp_fmt == FMT_ENG ? "Eng" : "Normal");
        sb_printf(html, "<tr><th>角度・表示設定</th><td>%s / %s / %d桁</td></tr>",
                  sess->angle_mode == ANGLE_DEG ? "DEG" : "RAD", fmt_label, sess->disp_prec);
        sb_append(html, "<tr><th>系統A: IEEE 754 float64</th><td>—</td></tr>");
        sb_append(html, "<tr><th>系統B: 厳密有理数 (分数)</th><td>—</td></tr>");
        sb_append(html, "<tr><th>誤差 / 参考差</th><td>—</td></tr>");
        sb_append(html, "</table></div>\n");

        sb_append(html, "<div class=\"panel-card\"><div class=\"panel-card-header\"><span>構文解析 AST (Tokenizer → 再帰下降パーサー)</span><span class=\"mono\">C11 · eval不使用</span></div><div class=\"panel-card-body\">");
        sb_append(html, "<pre class=\"code-pre\">まだ式が評価されていません。左の入力欄またはキーパッドから数式を入力し、「=」または Enter で検証を実行してください。</pre>");
        sb_append(html, "</div></div>\n</div>\n</section>\n");
    } else {
        sb_append(html, "<tr><th>評価対象式</th><td>");
        sb_append_html(html, ev->expr);
        sb_append(html, "</td></tr>");
        sb_printf(html, "<tr><th>検証ステータス</th><td>%s</td></tr>", status_str);
        const char *fmt_label = (ev->disp_fmt == FMT_SCI) ? "Sci" : (ev->disp_fmt == FMT_ENG ? "Eng" : "Normal");
        sb_printf(html, "<tr><th>角度・表示設定</th><td>%s / %s / %d桁</td></tr>",
                  ev->angle_mode == ANGLE_DEG ? "DEG" : "RAD", fmt_label, ev->disp_prec);
        sb_append(html, "<tr><th>系統A: IEEE 754 float64</th><td>");
        sb_append_html(html, ev->has_float ? ev->float_str : "N/A");
        sb_append(html, "</td></tr>");
        sb_append(html, "<tr><th>系統B: 厳密有理数 (分数)</th><td>");
        sb_append_html(html, ev->has_exact ? ev->exact_frac : (ev->status == CALC_FLOAT_ONLY ? "N/A (FLOAT_ONLY)" : "BLOCKED"));
        sb_append(html, "</td></tr>");
        sb_append(html, "<tr><th>系統B: 小数展開</th><td>");
        sb_append_html(html, ev->has_exact ? ev->exact_dec.text : (ev->status == CALC_FLOAT_ONLY ? ev->exact_dec.text : "N/A"));
        sb_append(html, "</td></tr>");
        sb_append(html, "<tr><th>誤差 / 参考差</th><td>");
        sb_append_html(html, ev->diff_str);
        if (ev->diff_note[0]) {
            sb_append(html, "<br><span style=\"color:#9ca3af;font-family:var(--font-sans);font-size:11px;\">");
            sb_append_html(html, ev->diff_note);
            sb_append(html, "</span>");
        }
        sb_append(html, "</td></tr>");
        if (ev->block_reason[0]) {
            sb_append(html, "<tr><th>Fail-Closed 遮断理由</th><td style=\"color:#fca5a5;\">");
            sb_append_html(html, ev->block_reason);
            sb_append(html, "</td></tr>");
        }
        sb_append(html, "</table></div>\n");

        sb_append(html, "<div class=\"panel-card\"><div class=\"panel-card-header\"><span>構文解析 AST (Tokenizer → 再帰下降パーサー)</span><span class=\"mono\">C11 · eval不使用</span></div><div class=\"panel-card-body\">");
        if (ev->has_ast && ev->ast_tree[0]) {
            sb_append(html, "<pre class=\"code-pre\">");
            sb_append_html(html, ev->ast_tree);
            sb_append(html, "</pre>");
        } else {
            sb_append(html, "<pre class=\"code-pre\" style=\"color:#fca5a5;\">AST構築失敗 (Fail-Closed)\n");
            sb_append_html(html, ev->block_reason);
            sb_append(html, "</pre>");
        }
        sb_append(html, "</div></div>\n</div>\n</section>\n");
    }

    const char *copy_note =
        "<div class=\"nojs-note\">JavaScript不使用構成のため、クリップボード用コピーボタンの代わりに"
        "クリックで全選択できる読み取り専用テキストエリア（<code>user-select: all</code>）と"
        "POST経由の <code>Content-Disposition</code> ファイル保存を提供しています（セッショントークンをURLに露出しません）。</div>";

    /* Panels 2..5 via POST download form */
    const struct {
        const char *id;
        const char *kind;
        const char *btn_lbl;
        const char *desc;
        const char *aria;
        const char *code;
    } code_tabs[4] = {
        { "panel-smt", "smt", "calc.smt2 を保存", "STATUS: SPEC_GENERATED_ONLY — Z3 / cvc5 等の外部実行が必要です（サーバー内未証明）。", "SMT-LIB2 仕様", smt_code.data },
        { "panel-tla", "tla", "FormalCalcSpec.tla を保存", "STATUS: SPEC_GENERATED_ONLY — TLC モデル検査器の外部実行が必要です（サーバー内未証明）。", "TLA+ モジュール", tla_code.data },
        { "panel-c11", "c11", "calc.c を保存", "外部C11コンパイラ (-std=c11 -Wall -Wextra -Werror) 前提の生成コードです。", "C11 コード", c11_code.data },
        { "panel-asm", "asm", "calc.s を保存", "教育的・概念コード（実機最適化前）。GNU as (.intel_syntax noprefix) 前提です。", "x86-64 アセンブリ", asm_code.data }
    };

    for (int t = 0; t < 4; t++) {
        sb_printf(html, "<section id=\"%s\" class=\"tab-panel\">\n", code_tabs[t].id);
        sb_append(html, "<div class=\"inspector-toolbar\"><div class=\"boundary-info\">");
        sb_append(html, "<span class=\"boundary-pill badge-external\">外部ツール前提</span>");
        sb_printf(html, "<span class=\"boundary-desc\">%s</span>", code_tabs[t].desc);
        sb_append(html, "</div><div class=\"toolbar-actions\">"
                        "<form method=\"post\" action=\"/op\" style=\"display:inline-flex;\">"
                        "<input type=\"hidden\" name=\"sid\" value=\"");
        sb_append_html(html, sess->sid);
        sb_printf(html, "\"><button type=\"submit\" class=\"action-btn primary\" name=\"dl\" value=\"%s\">%s</button>"
                        "</form></div></div>\n", code_tabs[t].kind, code_tabs[t].btn_lbl);
        sb_append(html, "<div class=\"inspector-body\">\n");
        sb_append(html, copy_note);
        sb_printf(html, "<textarea class=\"code-textarea\" readonly aria-label=\"%s\">", code_tabs[t].aria);
        sb_append_html(html, code_tabs[t].code);
        sb_append(html, "</textarea>\n</div>\n</section>\n");
    }

    /* Panel 6: Audit Log */
    sb_append(html, "<section id=\"panel-audit\" class=\"tab-panel\">\n");
    sb_append(html, "<div class=\"inspector-toolbar\"><div class=\"boundary-info\">");
    sb_append(html, "<span class=\"boundary-pill badge-runtime\">サーバー内で実実行</span>");
    sb_printf(html,
              "<span class=\"boundary-desc\">x86-64 ASM SHA-256 (NIST: 空=%s, \"abc\"=%s) / RFC 4231 HMAC (%s) — 鍵状態: %s</span>",
              store->sha_empty_ok ? "OK" : "NG",
              store->sha_abc_ok ? "OK" : "NG",
              store->hmac_self_ok ? "OK" : "NG",
              (store->key_state == AUDIT_KEY_VALID)
                  ? "HMAC-SHA256 KEYED"
                  : "KEY_MISSING (AUTHENTICITY_NOT_GUARANTEED)");
    sb_append(html, "</div><div class=\"toolbar-actions\">\n");
    sb_append(html, "<form method=\"post\" action=\"/op\" style=\"display:inline-flex;gap:8px;flex-wrap:wrap;\">\n");
    sb_append(html, "<input type=\"hidden\" name=\"sid\" value=\"");
    sb_append_html(html, sess->sid);
    sb_append(html, "\"><input type=\"hidden\" name=\"expr\" value=\"");
    sb_append_html(html, sess->input_expr);
    sb_append(html, "\">\n");
    sb_append(html, "<button type=\"submit\" class=\"action-btn primary\" name=\"action\" value=\"verify\">チェーン検証</button>\n");
    if (!sess->audit.tamper_active) {
        sb_append(html, "<button type=\"submit\" class=\"action-btn warn\" name=\"action\" value=\"tamper\">改ざんテスト</button>\n");
    } else {
        sb_append(html, "<button type=\"submit\" class=\"action-btn\" name=\"action\" value=\"restore\">改ざんを元に戻す</button>\n");
    }
    sb_append(html, "<button type=\"submit\" class=\"action-btn\" name=\"dl\" value=\"audit\">audit_log.txt を保存</button>\n");
    sb_append(html, "</form></div></div>\n");

    sb_append(html, "<div class=\"inspector-body\">\n");
    const char *pstate_label = audit_persist_state_name(sess->audit.persist_state);
    if (sess->audit.crypto_error || sess->audit.file_write_blocked) {
        sb_printf(html, "<div class=\"verify-banner verify-fail\">%s (%s / Fail-Closed): ",
                  sess->audit.crypto_error ? "暗号処理エラー (CRYPTO_ERROR)" : "永続化停止",
                  pstate_label);
        sb_append_html(html, sess->audit.file_error_msg[0] ? sess->audit.file_error_msg : "書き込み・fsync・または暗号検証エラー");
        sb_append(html, " — Fail-Closed により書き込み/更新を拒否しました。</div>\n");
    } else if (sess->audit.persist_to_file) {
        sb_printf(html,
                  "<div class=\"nojs-note\">永続化状態 [%s]: <code>--audit-dir</code> 指定先へトークンSHA-256ハッシュ名で追記・fsync保存中（%s / ROLLBACK_NOT_DETECTED）。</div>\n",
                  pstate_label,
                  (store->key_state == AUDIT_KEY_VALID)
                      ? "HMAC-SHA256 署名有効"
                      : "KEY_MISSING: 連鎖のみ・全体再計算偽造は未防御");
    } else {
        sb_printf(html,
                  "<div class=\"nojs-note\">永続化状態 [%s]: セッション単位のサーバーメモリ保持モード（既定ではファイル書き出しなし / <code>--audit-key</code> 未指定時は真正性未保証）。</div>\n",
                  pstate_label);
    }

    const char *vstate_label = audit_verify_state_name(sess->audit.verify_state);
    if (sess->audit.has_verified) {
        int banner_ok = (sess->audit.verify_ok && sess->audit.verify_state == VERIFY_VALID &&
                         !sess->audit.verify_failed && !sess->audit.verify_resource_failed &&
                         !sess->audit.verify_crypto_failed);
        sb_printf(html, "<div class=\"verify-banner %s\">[%s] ", banner_ok ? "verify-ok" : "verify-fail", vstate_label);
        sb_append_html(html, sess->audit.verify_banner);
        if (sess->audit.verify_resource_failed) {
            sb_append(html, " — [注意: 診断配列 broken_seqs または詳細領域がメモリ不足のため位置情報の一部が省略されています (VERIFY_RESOURCE_ERROR)]");
        }
        sb_append(html, "</div>\n");
    } else if (sess->audit.tamper_active && sess->audit.tamper_index < sess->audit.count) {
        sb_printf(html,
                  "<div class=\"verify-banner verify-fail\">[VERIFY_NOT_EXECUTED] 注意: seq #%zu が改ざんテスト状態です。「チェーン検証」をクリックして検知を確認するか、「改ざんを元に戻す」を押してください。</div>\n",
                  sess->audit.entries[sess->audit.tamper_index].seq);
    } else {
        sb_printf(html,
                  "<div class=\"verify-banner verify-neutral\">[VERIFY_NOT_EXECUTED] 記録件数: %zu 件（脅威モデル注意: 外部単調増加カウンタ等がないためロールバックは ROLLBACK_NOT_DETECTED）</div>\n",
                  sess->audit.count);
    }

    sb_append(html, "<div class=\"audit-list\">\n");
    for (size_t idx = sess->audit.count; idx > 0; idx--) {
        const AuditEntry *e = &sess->audit.entries[idx - 1U];
        int is_broken = 0;
        if (sess->audit.has_verified && sess->audit.broken_seqs) {
            for (size_t b = 0; b < sess->audit.broken_count; b++) {
                if (sess->audit.broken_seqs[b] == e->seq) { is_broken = 1; break; }
            }
        }
        int is_tampered = (sess->audit.tamper_active && sess->audit.tamper_index == idx - 1U);
        sb_printf(html, "<div class=\"audit-entry%s\">\n", (is_broken || is_tampered) ? " tampered" : "");
        sb_printf(html, "<div class=\"audit-entry-top\"><span class=\"audit-seq\">seq #%zu · %s</span><span class=\"audit-time\">%s</span></div>\n",
                  e->seq, e->status, e->timestamp_iso);
        sb_append(html, "<div class=\"audit-kv\">");
        sb_append(html, "<span class=\"audit-k\">expr</span><span class=\"audit-v\">");
        sb_append_html(html, e->expr);
        sb_append(html, "</span><span class=\"audit-k\">exact_result</span><span class=\"audit-v\">");
        sb_append_html(html, e->exact_result ? e->exact_result : "");
        sb_append(html, "</span><span class=\"audit-k\">float_result</span><span class=\"audit-v\">");
        sb_append_html(html, e->float_result);
        sb_printf(html, "</span><span class=\"audit-k\">prev_hash</span><span class=\"audit-v\">%s</span>", e->prev_hash);
        sb_printf(html, "<span class=\"audit-k\">hash</span><span class=\"audit-v\">%s</span>", e->hash);
        if (e->has_hmac) {
            sb_printf(html, "<span class=\"audit-k\">hmac_sha256</span><span class=\"audit-v\">%s</span>", e->hmac);
        }
        sb_append(html, "</div></div>\n");
    }
    sb_append(html, "</div>\n</div>\n</section>\n");

    sb_append(html, "</div>\n</main>\n"
                    "<footer class=\"site-footer\">© 2026 neko / MIT License / 無保証・自己責任 / 既知の制限は今後のアップデートで修正予定です</footer>\n"
                    "</div>\n</body>\n</html>\n");

    sb_free(&smt_code);
    sb_free(&tla_code);
    sb_free(&c11_code);
    sb_free(&asm_code);
    free(ev);
}

void keys_render_ssr_page(const CalcSession *sess, const SessionStore *store,
                          const char *active_tab, const char *notice_msg,
                          StrBuf *html) {
    uint64_t t0 = 0U;
    int perf_on = fv_perf_is_enabled();
    if (perf_on) {
        g_fv_perf.state = FV_ENG_SSR;
        t0 = fv_perf_now_ns();
    }
    keys_render_ssr_page_core(sess, store, active_tab, notice_msg, html);
    if (perf_on) {
        uint64_t t1 = fv_perf_now_ns();
        fv_perf_record_ssr(t1 >= t0 ? (t1 - t0) : 0U);
        g_fv_perf.state = FV_ENG_IDLE;
    }
}

static void format_utc_iso(time_t t, char *buf, size_t cap) {
    if (t == 0) {
        snprintf(buf, cap, "NONE");
        return;
    }
    struct tm tm_utc;
    if (gmtime_r(&t, &tm_utc) == NULL) {
        snprintf(buf, cap, "UNAVAILABLE");
        return;
    }
    strftime(buf, cap, "%Y-%m-%d %H:%M:%S UTC", &tm_utc);
}

static void render_diag_ring_row(StrBuf *html, const char *label, const FvLatencyRing *ring) {
    FvLatencySummary s;
    FvLatencyStatus st = fv_perf_get_named_ring_summary(ring, &s);
    sb_append(html, "<tr><td>");
    sb_append_html(html, label);
    sb_printf(html, "</td><td>%zu (%" PRIu64 ")</td>",
              ring ? ring->count : 0U, ring ? ring->total_seen : 0ULL);
    if (st == FV_LATENCY_OK && s.count > 0U) {
        sb_printf(html, "<td>%.2f</td><td>%.2f</td><td>%.2f</td><td>%.2f</td><td>%.2f</td><td>%.2f</td><td>%.2f</td></tr>\n",
                  s.min_us, s.median_us, s.mean_us, s.p90_us, s.p95_us, s.p99_us, s.max_us);
    } else {
        sb_printf(html, "<td colspan=\"7\" class=\"diag-unavail\">UNAVAILABLE (%s)</td></tr>\n",
                  fv_perf_latency_status_name(st));
    }
}

void keys_render_diag_page(const SessionStore *store, int refresh_sec,
                           int invalid_refresh, StrBuf *html) {
    FvLatencySummary lat;
    FvOsSnapshot os;
    FvLatencyStatus lat_st = fv_perf_get_ring_summary(&lat);
    fv_perf_sample_os(&os);

    time_t now_wall = time(NULL);
    char now_iso[40], last_iso[40];
    format_utc_iso(now_wall, now_iso, sizeof(now_iso));
    format_utc_iso(g_fv_perf.last_update_wall, last_iso, sizeof(last_iso));

    size_t active_sessions = store ? store->active_count : 0U;
    size_t session_cap = store ? store->capacity : (size_t)SESSION_MAX_COUNT;

    const char *last_status_str = (g_fv_perf.completed_evals == 0U)
        ? "READY"
        : calc_status_name((CalcStatus)g_fv_perf.last_status);

    sb_append(html, "<!DOCTYPE html>\n<html lang=\"ja\">\n<head>\n");
    sb_append(html, "<meta charset=\"UTF-8\">\n");
    sb_append(html, "<meta name=\"viewport\" content=\"width=device-width, initial-scale=1.0\">\n");
    if (refresh_sec >= 2 && refresh_sec <= 60) {
        sb_printf(html, "<meta http-equiv=\"refresh\" content=\"%d\">\n", refresh_sec);
    }
    sb_append(html, "<title>Formal Verification Calculator v1.0.5 — Engine Diagnostics (/diag)</title>\n");
    append_shared_css(html);
    sb_append(html, "</head>\n<body>\n<div class=\"diag-shell\">\n");

    sb_append(html, "<header class=\"diag-topbar\">\n<div>\n");
    sb_append(html, "<h1 class=\"brand-title\">Engine &amp; OS Real-Time Diagnostics (/diag)</h1>\n");
    sb_printf(html, "<p class=\"brand-sub\">Zero-JavaScript Read-Only Snapshot · v1.0.5 · Updated: <span class=\"mono\">%s</span></p>\n", now_iso);
    sb_append(html, "</div>\n<nav class=\"diag-controls\" aria-label=\"更新間隔とナビゲーション\">\n");
    sb_append(html, "<a href=\"/\" class=\"diag-pill\">← 電卓へ戻る</a>\n");
    sb_printf(html, "<a href=\"/diag?refresh=0\" class=\"diag-pill%s\">Manual (Off)</a>\n", refresh_sec == 0 ? " active" : "");
    sb_printf(html, "<a href=\"/diag?refresh=3\" class=\"diag-pill%s\">3s</a>\n", refresh_sec == 3 ? " active" : "");
    sb_printf(html, "<a href=\"/diag?refresh=5\" class=\"diag-pill%s\">5s</a>\n", refresh_sec == 5 ? " active" : "");
    sb_printf(html, "<a href=\"/diag?refresh=10\" class=\"diag-pill%s\">10s</a>\n", refresh_sec == 10 ? " active" : "");
    sb_printf(html, "<a href=\"/diag?refresh=30\" class=\"diag-pill%s\">30s</a>\n", refresh_sec == 30 ? " active" : "");
    sb_append(html, "</nav>\n</header>\n");

    if (invalid_refresh) {
        sb_append(html, "<div class=\"global-alert global-alert-info\" role=\"status\">");
        sb_append(html, "無効な refresh パラメータが指定されたため、安全な既定値（3秒）へクランプしました（許可範囲: 0 または 2〜60 秒）。");
        sb_append(html, "</div>\n");
    }

    sb_append(html, "<div class=\"diag-grid\">\n");

    /* Card 1: Engine & Evaluation State */
    sb_append(html, "<section class=\"diag-card\" aria-label=\"エンジン状態\">\n");
    sb_printf(html, "<div class=\"diag-card-hdr\"><span>エンジン・V&amp;V状態</span><span class=\"status-badge status-%s\">%s</span></div>\n",
              last_status_str, last_status_str);
    sb_append(html, "<table class=\"diag-table\">\n");
    sb_printf(html, "<tr><th>Engine State</th><td>%s</td></tr>\n", fv_perf_engine_state_name(g_fv_perf.state));
    sb_printf(html, "<tr><th>V&amp;V State</th><td>%s</td></tr>\n", fv_perf_vnv_state_name(g_fv_perf.vnv_state));
    sb_printf(html, "<tr><th>Current Operation</th><td>%s</td></tr>\n", fv_perf_op_kind_name(g_fv_perf.current_op));
    if (g_fv_perf.eval_seq_id > 0U) {
        sb_printf(html, "<tr><th>Last Eval ID</th><td>#eval-%" PRIu64 " (式本文はプライバシー保護のため非表示)</td></tr>\n",
                  g_fv_perf.eval_seq_id);
    } else {
        sb_append(html, "<tr><th>Last Eval ID</th><td>NONE (式本文はプライバシー保護のため非表示)</td></tr>\n");
    }
    sb_printf(html, "<tr><th>Last Eval Time</th><td>%.3f ms (%" PRIu64 " ns)</td></tr>\n",
              (double)g_fv_perf.last_elapsed_ns / 1e6, g_fv_perf.last_elapsed_ns);
    sb_printf(html, "<tr><th>Total Eval Time</th><td>%.3f ms</td></tr>\n",
              (double)g_fv_perf.ns_total / 1e6);
    sb_printf(html, "<tr><th>Last AST (Nodes / Depth)</th><td>%d nodes / depth %d</td></tr>\n",
              g_fv_perf.last_ast_nodes, g_fv_perf.last_ast_depth);
    sb_printf(html, "<tr><th>Last Eval Update</th><td>%s</td></tr>\n", last_iso);
    sb_printf(html, "<tr><th>Telemetry Enabled</th><td>%s</td></tr>\n", g_fv_perf.enabled ? "YES" : "NO");
    sb_printf(html, "<tr><th>Auto Refresh</th><td>%s</td></tr>\n",
              refresh_sec == 0 ? "OFF (Manual)" : (refresh_sec == 3 ? "3s (meta refresh)" : "Custom (meta refresh)"));
    sb_append(html, "</table>\n</section>\n");

    /* Card 2: OS CPU & Memory Monitor */
    sb_append(html, "<section class=\"diag-card\" aria-label=\"CPUとメモリ監視\">\n");
    sb_append(html, "<div class=\"diag-card-hdr\"><span>プロセス CPU / メモリ監視 (OS実測)</span><span class=\"mono\">/proc + getrusage</span></div>\n");
    sb_append(html, "<table class=\"diag-table\">\n");
    if (os.has_cpu_pct) {
        sb_printf(html, "<tr><th>Process CPU %%</th><td>%.2f%% (window %.0f ms)</td></tr>\n",
                  os.cpu_pct, os.sample_window_ms);
    } else {
        sb_append(html, "<tr><th>Process CPU %</th><td>UNAVAILABLE (delta window &lt; 50 ms)</td></tr>\n");
    }
    if (os.has_cpu_time) {
        sb_printf(html, "<tr><th>CPU Time (User / Sys)</th><td>%.3f ms / %.3f ms (total %.3f ms)</td></tr>\n",
                  os.cpu_user_ms, os.cpu_sys_ms, os.cpu_total_ms);
    } else {
        sb_append(html, "<tr><th>CPU Time (User / Sys)</th><td>UNAVAILABLE</td></tr>\n");
    }
    if (os.has_rss) {
        sb_printf(html, "<tr><th>Current RSS (VmRSS)</th><td>%ld KB (%.2f MB)</td></tr>\n",
                  os.rss_kb, (double)os.rss_kb / 1024.0);
    } else {
        sb_append(html, "<tr><th>Current RSS (VmRSS)</th><td>UNAVAILABLE</td></tr>\n");
    }
    if (os.has_peak_rss) {
        sb_printf(html, "<tr><th>Peak RSS (VmHWM)</th><td>%ld KB (%.2f MB)</td></tr>\n",
                  os.peak_rss_kb, (double)os.peak_rss_kb / 1024.0);
    } else {
        sb_append(html, "<tr><th>Peak RSS (VmHWM)</th><td>UNAVAILABLE</td></tr>\n");
    }
    if (os.has_vsize) {
        sb_printf(html, "<tr><th>Virtual Memory (VmSize)</th><td>%ld KB (%.2f MB)</td></tr>\n",
                  os.vsize_kb, (double)os.vsize_kb / 1024.0);
    } else {
        sb_append(html, "<tr><th>Virtual Memory (VmSize)</th><td>UNAVAILABLE</td></tr>\n");
    }
    if (os.has_threads) {
        sb_printf(html, "<tr><th>Threads</th><td>%ld</td></tr>\n", os.threads);
    } else {
        sb_append(html, "<tr><th>Threads</th><td>UNAVAILABLE</td></tr>\n");
    }
    if (os.has_state) {
        sb_append(html, "<tr><th>Process State</th><td>");
        sb_append_html(html, os.proc_state);
        sb_append(html, "</td></tr>\n");
    } else {
        sb_append(html, "<tr><th>Process State</th><td>UNAVAILABLE</td></tr>\n");
    }
    sb_printf(html, "<tr><th>Heap Alloc / Free (StrBuf)</th><td>%" PRIu64 " / %" PRIu64 " (OOM: %" PRIu64 ")</td></tr>\n",
              g_fv_perf.alloc_count, g_fv_perf.free_count, g_fv_perf.oom_count);
    sb_printf(html, "<tr><th>Tracked Live / Peak Bytes</th><td>%" PRIu64 " B / %" PRIu64 " B</td></tr>\n",
              g_fv_perf.live_bytes, g_fv_perf.max_live_bytes);
    sb_printf(html, "<tr><th>Active Sessions</th><td>%zu / %zu</td></tr>\n",
              active_sessions, session_cap);
    sb_append(html, "</table>\n</section>\n");

    /* Card 3: Operation & Outcome Counters */
    sb_append(html, "<section class=\"diag-card\" aria-label=\"演算カウンタ\">\n");
    sb_append(html, "<div class=\"diag-card-hdr\"><span>演算・V&amp;V判定カウンタ</span><span class=\"mono\">Cumulative</span></div>\n");
    sb_append(html, "<table class=\"diag-table\">\n");
    sb_printf(html, "<tr><th>Completed Evals</th><td>%" PRIu64 "</td></tr>\n", g_fv_perf.completed_evals);
    sb_printf(html, "<tr><th>PASS / DRIFT / FLOAT_ONLY</th><td>%" PRIu64 " / %" PRIu64 " / %" PRIu64 "</td></tr>\n",
              g_fv_perf.pass_evals, g_fv_perf.drift_evals, g_fv_perf.float_only_evals);
    sb_printf(html, "<tr><th>FAIL_CLOSED_BLOCKED</th><td>%" PRIu64 " (Interrupted/Budget: %" PRIu64 ")</td></tr>\n",
              g_fv_perf.failed_evals, g_fv_perf.interrupted_evals);
    sb_printf(html, "<tr><th>BigInt Ops</th><td>%" PRIu64 "</td></tr>\n", g_fv_perf.bigint_ops);
    sb_printf(html, "<tr><th>BigRat Ops</th><td>%" PRIu64 "</td></tr>\n", g_fv_perf.bigrat_ops);
    sb_printf(html, "<tr><th>GCD Ops</th><td>%" PRIu64 "</td></tr>\n", g_fv_perf.gcd_ops);
    sb_printf(html, "<tr><th>Power Ops</th><td>%" PRIu64 "</td></tr>\n", g_fv_perf.pow_ops);
    sb_printf(html, "<tr><th>Div / Cmp Ops</th><td>%" PRIu64 " / %" PRIu64 "</td></tr>\n",
              g_fv_perf.div_ops, g_fv_perf.cmp_ops);
    sb_printf(html, "<tr><th>SSR Renders / HTTP Reqs</th><td>%" PRIu64 " / %" PRIu64 "</td></tr>\n",
              g_fv_perf.ssr_renders, g_fv_perf.http_requests);
    sb_append(html, "</table>\n</section>\n");

    /* Card 4: Rolling Latency & Phase Breakdown */
    sb_append(html, "<section class=\"diag-card\" aria-label=\"レイテンシと処理内訳\">\n");
    sb_printf(html, "<div class=\"diag-card-hdr\"><span>レイテンシ統計・フェーズ内訳</span><span class=\"mono\">Ring %zu/%u (seen %" PRIu64 ")</span></div>\n",
              lat.count, (unsigned)FV_PERF_RING_CAP, g_fv_perf.ring_total_seen);
    sb_append(html, "<table class=\"diag-table\">\n");
    if (lat_st == FV_LATENCY_OK && lat.count > 0U) {
        sb_printf(html, "<tr><th>Min / Median / Mean</th><td>%.2f / %.2f / %.2f us</td></tr>\n",
                  lat.min_us, lat.median_us, lat.mean_us);
        sb_printf(html, "<tr><th>P90 / P95 / P99 / Max</th><td>%.2f / %.2f / %.2f / %.2f us</td></tr>\n",
                  lat.p90_us, lat.p95_us, lat.p99_us, lat.max_us);
        sb_printf(html, "<tr><th>Effective Throughput</th><td>%.1f ops/sec (total %.3f ms)</td></tr>\n",
                  lat.ops_per_sec, lat.total_ms);
    } else {
        sb_printf(html, "<tr><th>Latency Percentiles</th><td>UNAVAILABLE (%s)</td></tr>\n",
                  fv_perf_latency_status_name(lat_st));
    }
    sb_printf(html, "<tr><th>AST Parse (Last / Cum)</th><td>%.3f ms / %.3f ms</td></tr>\n",
              (double)g_fv_perf.last_ns_ast / 1e6, (double)g_fv_perf.ns_ast / 1e6);
    sb_printf(html, "<tr><th>Exact BigRat (Last / Cum)</th><td>%.3f ms / %.3f ms</td></tr>\n",
              (double)g_fv_perf.last_ns_bigrat / 1e6, (double)g_fv_perf.ns_bigrat / 1e6);
    sb_printf(html, "<tr><th>GCD / Pow (Cum)</th><td>%.3f ms / %.3f ms</td></tr>\n",
              (double)g_fv_perf.ns_gcd / 1e6, (double)g_fv_perf.ns_pow / 1e6);
    sb_printf(html, "<tr><th>Float Conv (Cum)</th><td>%.3f ms</td></tr>\n",
              (double)g_fv_perf.ns_conv / 1e6);
    sb_printf(html, "<tr><th>V&amp;V Compare (Last / Cum)</th><td>%.3f ms / %.3f ms</td></tr>\n",
              (double)g_fv_perf.last_ns_vnv / 1e6, (double)g_fv_perf.ns_vnv / 1e6);
    sb_printf(html, "<tr><th>Format (Last / Cum)</th><td>%.3f ms / %.3f ms</td></tr>\n",
              (double)g_fv_perf.last_ns_fmt / 1e6, (double)g_fv_perf.ns_fmt / 1e6);
    sb_printf(html, "<tr><th>SSR / SSR-Fmt / HTTP (Last)</th><td>%.3f / %.3f / %.3f ms</td></tr>\n",
              (double)g_fv_perf.last_ns_ssr / 1e6,
              (double)g_fv_perf.last_ns_ssr_fmt / 1e6,
              (double)g_fv_perf.last_ns_http / 1e6);
    sb_append(html, "</table>\n</section>\n");

    /* Card 5: Independent SSR & HTTP Per-Route Latency Distribution */
    sb_append(html, "<section class=\"diag-card diag-card-wide\" aria-label=\"SSRとHTTPルート別レイテンシ分布\">\n");
    sb_printf(html, "<div class=\"diag-card-hdr\"><span>SSR / HTTP ルート別レイテンシ分布 (us)</span><span class=\"mono\">Independent Rings (cap %u)</span></div>\n",
              (unsigned)FV_PERF_RING_CAP);
    sb_append(html, "<table class=\"diag-dist-table\">\n<thead><tr>"
                    "<th>Target</th><th>Samples (Seen)</th><th>Min</th><th>Median</th><th>Mean</th>"
                    "<th>P90</th><th>P95</th><th>P99</th><th>Max</th></tr></thead>\n<tbody>\n");
    render_diag_ring_row(html, "GET /", &g_fv_perf.ring_http_route[FV_HTTP_ROUTE_ROOT]);
    render_diag_ring_row(html, "GET /diag", &g_fv_perf.ring_http_route[FV_HTTP_ROUTE_DIAG]);
    render_diag_ring_row(html, "POST /op", &g_fv_perf.ring_http_route[FV_HTTP_ROUTE_OP]);
    render_diag_ring_row(html, "POST /convert", &g_fv_perf.ring_http_route[FV_HTTP_ROUTE_CONVERT]);
    render_diag_ring_row(html, "SSR Render", &g_fv_perf.ring_ssr);
    render_diag_ring_row(html, "SSR Format", &g_fv_perf.ring_ssr_fmt);
    render_diag_ring_row(html, "HTTP Total", &g_fv_perf.ring_http_total);
    sb_append(html, "</tbody>\n</table>\n</section>\n");

    sb_append(html, "</div>\n");

    sb_append(html, "<div class=\"diag-note\">\n");
    sb_append(html, "<strong>Zero-JavaScript 監視設計に関する注記:</strong> "
                    "本画面は JavaScript（EventSource / WebSocket / fetch）を一切使用せず、HTML5 の "
                    "<code>&lt;meta http-equiv=\"refresh\"&gt;</code> による定期ポーリングとサーバー側読み取り専用スナップショットのみでリアルタイム監視を実現しています。"
                    "<code>GET /diag</code> の再読込は計算エンジンを再実行せず、監査ログにも影響しません。"
                    "また、他セッションの数式漏洩を防ぐため、直近計算は不透明な連番ID（<code>#eval-N</code>）のみを表示し、生の数式文字列は出力しません。\n");
    sb_append(html, "</div>\n");

    sb_append(html, "<footer class=\"site-footer\">© 2026 neko / MIT License / v1.0.5 / Zero-JS SSR Diagnostics</footer>\n");
    sb_append(html, "</div>\n</body>\n</html>\n");
}
