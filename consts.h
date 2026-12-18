/*
 * SPDX-License-Identifier: MIT
 * Copyright (c) 2026 neko
 * 本ソフトウェアは現状のまま(AS IS)提供され、いかなる保証もありません。
 * 利用は自己責任で、作者(neko)は、法的に有効な範囲で、利用により生じた損害について責任を負いません。
 * 既知の制限は今後のアップデートで修正・改善する予定ですが、確約ではありません。
 */
#ifndef CONSTS_H
#define CONSTS_H

#include "bignum.h"
#include <stddef.h>

typedef enum {
    CONST_SI_EXACT = 0,     /* SI defining constant (exact by 2019 SI redefinition) */
    CONST_SI_DERIVED = 1,   /* Exact value derived from SI defining constants (e.g., R = NA * kB) */
    CONST_CONVENTIONAL = 2, /* Conventional exact standard reference (e.g., g0 standard gravity) */
    CONST_MEASURED_DEC = 3, /* Measured value with experimental uncertainty (decimal digits read as exact rational in System B) */
    CONST_MATH_FLOAT = 4    /* Irrational / pi-dependent (FLOAT_ONLY) */
} ConstKind;

typedef struct {
    const char *symbol;
    const char *value_str;
    const char *unit;
    ConstKind kind;
    const char *category_label;
    const char *source;
    double d_val;
    long double ld_val;
} PhysConst;

const PhysConst *consts_table(size_t *out_count);
const PhysConst *consts_find(const char *name, size_t len);
int consts_get_exact_rat(const PhysConst *c, BigRat *out);

#endif /* CONSTS_H */
