/*
 * SPDX-License-Identifier: MIT
 * Copyright (c) 2026 neko
 * 本ソフトウェアは現状のまま(AS IS)提供され、いかなる保証もありません。
 * 利用は自己責任で、作者(neko)は、法的に有効な範囲で、利用により生じた損害について責任を負いません。
 * 既知の制限は今後のアップデートで修正・改善する予定ですが、確約ではありません。
 */
#include "consts.h"
#include <string.h>

static const PhysConst g_consts[] = {
    {
        "c", "299792458", "m/s", CONST_SI_EXACT,
        "SI定義値（厳密）", "CODATA 2018",
        299792458.0, 299792458.0L
    },
    {
        "h", "6.62607015e-34", "J·s", CONST_SI_EXACT,
        "SI定義値（厳密）", "CODATA 2018",
        6.62607015e-34, 6.62607015e-34L
    },
    {
        "kB", "1.380649e-23", "J/K", CONST_SI_EXACT,
        "SI定義値（厳密）", "CODATA 2018",
        1.380649e-23, 1.380649e-23L
    },
    {
        "qe", "1.602176634e-19", "C", CONST_SI_EXACT,
        "SI定義値（厳密）", "CODATA 2018",
        1.602176634e-19, 1.602176634e-19L
    },
    {
        "NA", "6.02214076e23", "mol^-1", CONST_SI_EXACT,
        "SI定義値（厳密）", "CODATA 2018",
        6.02214076e23, 6.02214076e23L
    },
    {
        "g0", "9.80665", "m/s^2", CONST_CONVENTIONAL,
        "慣用基準値（CGPM標準重力・厳密規約値）", "CGPM 1901 / CODATA 2018",
        9.80665, 9.80665L
    },
    {
        "R", "8.31446261815324", "J/(mol·K)", CONST_SI_DERIVED,
        "SI導出厳密値（NA·kB の積）", "CODATA 2018",
        8.31446261815324, 8.31446261815324L
    },
    {
        "G", "6.67430e-11", "m^3/(kg·s^2)", CONST_MEASURED_DEC,
        "実測値（不確かさあり・記載10進値を厳密読込）", "CODATA 2018",
        6.67430e-11, 6.67430e-11L
    },
    {
        "me", "9.1093837015e-31", "kg", CONST_MEASURED_DEC,
        "実測値（不確かさあり・記載10進値を厳密読込）", "CODATA 2018",
        9.1093837015e-31, 9.1093837015e-31L
    },
    {
        "mp", "1.67262192369e-27", "kg", CONST_MEASURED_DEC,
        "実測値（不確かさあり・記載10進値を厳密読込）", "CODATA 2018",
        1.67262192369e-27, 1.67262192369e-27L
    },
    {
        "mn", "1.67492749804e-27", "kg", CONST_MEASURED_DEC,
        "実測値（不確かさあり・記載10進値を厳密読込）", "CODATA 2018",
        1.67492749804e-27, 1.67492749804e-27L
    },
    {
        "eps0", "8.8541878128e-12", "F/m", CONST_MEASURED_DEC,
        "実測値（不確かさあり・記載10進値を厳密読込）", "CODATA 2018",
        8.8541878128e-12, 8.8541878128e-12L
    },
    {
        "mu0", "1.25663706212e-6", "N/A^2", CONST_MEASURED_DEC,
        "実測値（不確かさあり・記載10進値を厳密読込）", "CODATA 2018",
        1.25663706212e-6, 1.25663706212e-6L
    },
    {
        "alpha", "7.2973525693e-3", "無次元", CONST_MEASURED_DEC,
        "実測値（不確かさあり・記載10進値を厳密読込）", "CODATA 2018",
        7.2973525693e-3, 7.2973525693e-3L
    },
    {
        "pi", "3.14159265358979323846", "無次元", CONST_MATH_FLOAT,
        "数学定数（FLOAT_ONLY・無理数）", "数学定数",
        3.14159265358979323846, 3.141592653589793238462643383279502884L
    },
    {
        "e", "2.71828182845904523536", "無次元", CONST_MATH_FLOAT,
        "数学定数（FLOAT_ONLY・無理数）", "数学定数",
        2.71828182845904523536, 2.718281828459045235360287471352662498L
    },
    {
        "tau", "6.28318530717958647692", "無次元", CONST_MATH_FLOAT,
        "数学定数（FLOAT_ONLY・2π）", "数学定数",
        6.28318530717958647692, 6.283185307179586476925286766559005768L
    },
    {
        "hbar", "h/(2*pi) ≈ 1.0545718176e-34", "J·s", CONST_MATH_FLOAT,
        "換算物理定数（FLOAT_ONLY・πを含む）", "CODATA 2018 (h/2π)",
        6.62607015e-34 / (2.0 * 3.14159265358979323846),
        6.62607015e-34L / (2.0L * 3.141592653589793238462643383279502884L)
    }
};

const PhysConst *consts_table(size_t *out_count) {
    if (out_count) *out_count = sizeof(g_consts) / sizeof(g_consts[0]);
    return g_consts;
}

const PhysConst *consts_find(const char *name, size_t len) {
    if (!name || len == 0U) return NULL;
    size_t n = sizeof(g_consts) / sizeof(g_consts[0]);
    for (size_t i = 0; i < n; i++) {
        if (strlen(g_consts[i].symbol) == len && strncmp(g_consts[i].symbol, name, len) == 0) {
            return &g_consts[i];
        }
    }
    return NULL;
}

int consts_get_exact_rat(const PhysConst *c, BigRat *out) {
    if (!c || c->kind == CONST_MATH_FLOAT) return 0;
    return rat_from_sci_literal(out, c->value_str, strlen(c->value_str)) == BN_OK;
}
