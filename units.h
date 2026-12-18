/*
 * SPDX-License-Identifier: MIT
 * Copyright (c) 2026 neko
 * 本ソフトウェアは現状のまま(AS IS)提供され、いかなる保証もありません。
 * 利用は自己責任で、作者(neko)は、法的に有効な範囲で、利用により生じた損害について責任を負いません。
 * 既知の制限は今後のアップデートで修正・改善する予定ですが、確約ではありません。
 */
#ifndef UNITS_H
#define UNITS_H

#include "calc.h"
#include <stddef.h>

typedef struct {
    const char *cat_id;
    const char *cat_label;
    const char *code;
    const char *label;
    const char *factor_num; /* factor to SI/base unit, NULL for affine temp or pi-scaled rad */
    const char *factor_den;
    int is_pi_unit;         /* 1 for angle 'rad' vs degree-family */
    int is_temp_unit;       /* 1 for temperature K / C / F */
    int is_measured;        /* 1 if factor relies on measured constant (e.g., Dalton u) */
} UnitDef;

const UnitDef *units_table(size_t *out_count);
const UnitDef *units_find(const char *cat_id, const char *code);

/*
 * Performs exact rational + IEEE 754 unit conversion, populating CalcResult
 * (including AST, V&V status, and summary string) cleanly.
 * Returns 1 if conversion succeeded (PASS / PRECISION_DRIFT / FLOAT_ONLY),
 * 0 if blocked (invalid input / category mismatch / unknown unit / Fail-Closed).
 */
int units_convert(const char *cat_id, const char *val_str, const char *from_code,
                  const char *to_code, const CalcEvalOpts *opts, CalcResult *out);

#endif /* UNITS_H */
