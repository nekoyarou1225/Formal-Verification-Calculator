/*
 * SPDX-License-Identifier: MIT
 * Copyright (c) 2026 neko
 * 本ソフトウェアは現状のまま(AS IS)提供され、いかなる保証もありません。
 * 利用は自己責任で、作者(neko)は、法的に有効な範囲で、利用により生じた損害について責任を負いません。
 * 既知の制限は今後のアップデートで修正・改善する予定ですが、確約ではありません。
 */
#include "units.h"
#include <ctype.h>
#include <stdio.h>
#include <string.h>

static const UnitDef g_units[] = {
    /* 1. Length (base: m) */
    { "length", "長さ (Length)", "m",   "m (メートル)",         "1", "1", 0, 0, 0 },
    { "length", "長さ (Length)", "km",  "km (キロメートル)",    "1000", "1", 0, 0, 0 },
    { "length", "長さ (Length)", "cm",  "cm (センチメートル)",  "1", "100", 0, 0, 0 },
    { "length", "長さ (Length)", "mm",  "mm (ミリメートル)",    "1", "1000", 0, 0, 0 },
    { "length", "長さ (Length)", "um",  "um (マイクロメートル)", "1", "1000000", 0, 0, 0 },
    { "length", "長さ (Length)", "nm",  "nm (ナノメートル)",    "1", "1000000000", 0, 0, 0 },
    { "length", "長さ (Length)", "in",  "in (インチ = 0.0254m)", "254", "10000", 0, 0, 0 },
    { "length", "長さ (Length)", "ft",  "ft (フィート = 0.3048m)", "3048", "10000", 0, 0, 0 },
    { "length", "長さ (Length)", "yd",  "yd (ヤード = 0.9144m)", "9144", "10000", 0, 0, 0 },
    { "length", "長さ (Length)", "mi",  "mi (マイル = 1609.344m)", "1609344", "1000", 0, 0, 0 },
    { "length", "長さ (Length)", "nmi", "nmi (海里 = 1852m)",   "1852", "1", 0, 0, 0 },
    { "length", "長さ (Length)", "au",  "au (天文単位)",         "149597870700", "1", 0, 0, 0 },
    { "length", "長さ (Length)", "ly",  "ly (光年 Julian)",     "9460730472580800", "1", 0, 0, 0 },

    /* 2. Mass (base: kg) */
    { "mass", "質量 (Mass)", "kg", "kg (キログラム)",          "1", "1", 0, 0, 0 },
    { "mass", "質量 (Mass)", "g",  "g (グラム)",               "1", "1000", 0, 0, 0 },
    { "mass", "質量 (Mass)", "mg", "mg (ミリグラム)",          "1", "1000000", 0, 0, 0 },
    { "mass", "質量 (Mass)", "ug", "ug (マイクログラム)",      "1", "1000000000", 0, 0, 0 },
    { "mass", "質量 (Mass)", "t",  "t (トン = 1000kg)",        "1000", "1", 0, 0, 0 },
    { "mass", "質量 (Mass)", "lb", "lb (ポンド = 0.45359237kg)", "45359237", "100000000", 0, 0, 0 },
    { "mass", "質量 (Mass)", "oz", "oz (オンス = lb/16)",      "45359237", "1600000000", 0, 0, 0 },
    { "mass", "質量 (Mass)", "u",  "u (統一原子質量単位 CODATA)", "166053906660", "100000000000000000000000000000000000000", 0, 0, 1 },

    /* 3. Time (base: s) */
    { "time", "時間 (Time)", "s",   "s (秒)",                  "1", "1", 0, 0, 0 },
    { "time", "時間 (Time)", "ms",  "ms (ミリ秒)",             "1", "1000", 0, 0, 0 },
    { "time", "時間 (Time)", "us",  "us (マイクロ秒)",         "1", "1000000", 0, 0, 0 },
    { "time", "時間 (Time)", "ns",  "ns (ナノ秒)",             "1", "1000000000", 0, 0, 0 },
    { "time", "時間 (Time)", "min", "min (分 = 60s)",          "60", "1", 0, 0, 0 },
    { "time", "時間 (Time)", "h",   "h (時 = 3600s)",          "3600", "1", 0, 0, 0 },
    { "time", "時間 (Time)", "d",   "d (日 = 86400s)",         "86400", "1", 0, 0, 0 },
    { "time", "時間 (Time)", "wk",  "wk (週 = 7d)",            "604800", "1", 0, 0, 0 },
    { "time", "時間 (Time)", "yr",  "yr (ユリウス年 = 365.25d)", "31557600", "1", 0, 0, 0 },

    /* 4. Temperature (affine absolute temperature point) */
    { "temp", "温度 (絶対温度)", "C", "degC (セルシウス度 · 絶対温度)", "1", "1", 0, 1, 0 },
    { "temp", "温度 (絶対温度)", "K", "K (ケルビン · 絶対温度)",        "1", "1", 0, 1, 0 },
    { "temp", "温度 (絶対温度)", "F", "degF (ファーレンハイト度 · 絶対温度)", "1", "1", 0, 1, 0 },

    /* 5. Energy (base: J) */
    { "energy", "エネルギー (Energy)", "J",    "J (ジュール)",        "1", "1", 0, 0, 0 },
    { "energy", "エネルギー (Energy)", "kJ",   "kJ (キロジュール)",   "1000", "1", 0, 0, 0 },
    { "energy", "エネルギー (Energy)", "MJ",   "MJ (メガジュール)",   "1000000", "1", 0, 0, 0 },
    { "energy", "エネルギー (Energy)", "cal",  "cal (熱化学カロリー = 4.184J)", "4184", "1000", 0, 0, 0 },
    { "energy", "エネルギー (Energy)", "kcal", "kcal (キロカロリー = 4184J)", "4184", "1", 0, 0, 0 },
    { "energy", "エネルギー (Energy)", "Wh",   "Wh (ワット時 = 3600J)", "3600", "1", 0, 0, 0 },
    { "energy", "エネルギー (Energy)", "kWh",  "kWh (キロワット時 = 3.6MJ)", "3600000", "1", 0, 0, 0 },
    { "energy", "エネルギー (Energy)", "eV",   "eV (電子ボルト SI定義値)", "1602176634", "10000000000000000000000000000", 0, 0, 0 },
    { "energy", "エネルギー (Energy)", "BTU",  "BTU (英熱量 ISO = 1055.05585262J)", "105505585262", "100000000", 0, 0, 0 },

    /* 6. Pressure (base: Pa) */
    { "pressure", "圧力 (Pressure)", "Pa",   "Pa (パスカル)",         "1", "1", 0, 0, 0 },
    { "pressure", "圧力 (Pressure)", "kPa",  "kPa (キロパスカル)",    "1000", "1", 0, 0, 0 },
    { "pressure", "圧力 (Pressure)", "MPa",  "MPa (メガパスカル)",    "1000000", "1", 0, 0, 0 },
    { "pressure", "圧力 (Pressure)", "bar",  "bar (バール = 10^5 Pa)", "100000", "1", 0, 0, 0 },
    { "pressure", "圧力 (Pressure)", "mbar", "mbar / hPa (100 Pa)",   "100", "1", 0, 0, 0 },
    { "pressure", "圧力 (Pressure)", "atm",  "atm (標準大気圧 = 101325 Pa)", "101325", "1", 0, 0, 0 },
    { "pressure", "圧力 (Pressure)", "psi",  "psi (重量ポンド毎平方インチ)", "8896443230521", "1290320000", 0, 0, 0 },
    { "pressure", "圧力 (Pressure)", "Torr", "Torr / mmHg (101325/760 Pa)", "101325", "760", 0, 0, 0 },

    /* 7. Speed (base: m/s) */
    { "speed", "速度 (Speed)", "m/s",  "m/s (メートル毎秒)",       "1", "1", 0, 0, 0 },
    { "speed", "速度 (Speed)", "km/h", "km/h (キロメートル毎時)",  "5", "18", 0, 0, 0 },
    { "speed", "速度 (Speed)", "mph",  "mph (マイル毎時)",         "1397", "3125", 0, 0, 0 },
    { "speed", "速度 (Speed)", "kn",   "kn (ノット = 1852/3600 m/s)", "463", "900", 0, 0, 0 },
    { "speed", "速度 (Speed)", "ft/s", "ft/s (フィート毎秒)",      "3048", "10000", 0, 0, 0 },
    { "speed", "速度 (Speed)", "c",    "c (光速 = 299792458 m/s)", "299792458", "1", 0, 0, 0 },

    /* 8. Angle (base: deg-rational = 1; rad uses pi -> FLOAT_ONLY) */
    { "angle", "角度 (Angle)", "rad",    "rad (ラジアン)",           "1", "1", 1, 0, 0 },
    { "angle", "角度 (Angle)", "deg",    "deg (度 = pi/180 rad)",    "1", "1", 0, 0, 0 },
    { "angle", "角度 (Angle)", "arcmin", "arcmin (分 = 1/60 deg)",   "1", "60", 0, 0, 0 },
    { "angle", "角度 (Angle)", "arcsec", "arcsec (秒 = 1/3600 deg)", "1", "3600", 0, 0, 0 },
    { "angle", "角度 (Angle)", "rev",    "rev (回転 = 360 deg)",     "360", "1", 0, 0, 0 },

    /* 9. Data Size (base: B) */
    { "data", "データ量 (Data)", "B",   "B (バイト)",              "1", "1", 0, 0, 0 },
    { "data", "データ量 (Data)", "bit", "bit (ビット = 1/8 B)",    "1", "8", 0, 0, 0 },
    { "data", "データ量 (Data)", "KB",  "KB (1000 B)",             "1000", "1", 0, 0, 0 },
    { "data", "データ量 (Data)", "MB",  "MB (10^6 B)",             "1000000", "1", 0, 0, 0 },
    { "data", "データ量 (Data)", "GB",  "GB (10^9 B)",             "1000000000", "1", 0, 0, 0 },
    { "data", "データ量 (Data)", "TB",  "TB (10^12 B)",            "1000000000000", "1", 0, 0, 0 },
    { "data", "データ量 (Data)", "KiB", "KiB (1024 B)",            "1024", "1", 0, 0, 0 },
    { "data", "データ量 (Data)", "MiB", "MiB (1024^2 B)",          "1048576", "1", 0, 0, 0 },
    { "data", "データ量 (Data)", "GiB", "GiB (1024^3 B)",          "1073741824", "1", 0, 0, 0 },
    { "data", "データ量 (Data)", "TiB", "TiB (1024^4 B)",          "1099511627776", "1", 0, 0, 0 }
};

const UnitDef *units_table(size_t *out_count) {
    if (out_count) *out_count = sizeof(g_units) / sizeof(g_units[0]);
    return g_units;
}

const UnitDef *units_find(const char *cat_id, const char *code) {
    if (!code) return NULL;
    size_t n = sizeof(g_units) / sizeof(g_units[0]);
    for (size_t i = 0; i < n; i++) {
        if (strcmp(g_units[i].code, code) == 0) {
            if (!cat_id || !cat_id[0] || strcmp(g_units[i].cat_id, cat_id) == 0) {
                return &g_units[i];
            }
        }
    }
    return NULL;
}

static int validate_numeric_trim(const char *raw, char *out_buf, size_t cap) {
    if (!raw) return 0;
    while (*raw && isspace((unsigned char)*raw)) raw++;
    size_t len = strlen(raw);
    while (len > 0U && isspace((unsigned char)raw[len - 1U])) len--;
    if (len == 0U || len >= cap) return 0;
    size_t i = 0;
    if (raw[i] == '+' || raw[i] == '-') i++;
    int saw_digit = 0, saw_dot = 0, saw_exp = 0, exp_digits = 0;
    for (; i < len; i++) {
        unsigned char c = (unsigned char)raw[i];
        if (c >= '0' && c <= '9') {
            if (saw_exp) exp_digits = 1;
            else saw_digit = 1;
        } else if (c == '.' && !saw_dot && !saw_exp) {
            saw_dot = 1;
        } else if ((c == 'e' || c == 'E') && !saw_exp && saw_digit) {
            saw_exp = 1;
            if (i + 1U < len && (raw[i + 1U] == '+' || raw[i + 1U] == '-')) i++;
        } else {
            return 0;
        }
    }
    if (!saw_digit || (saw_exp && !exp_digits)) return 0;
    memcpy(out_buf, raw, len);
    out_buf[len] = '\0';
    return 1;
}

static void init_blocked_unit(CalcResult *out, const char *expr_text, const char *reason) {
    memset(out, 0, sizeof(*out));
    out->root_idx = -1;
    out->error_pos = 0;
    out->error_len = 1;
    out->status = CALC_FAIL_CLOSED_BLOCKED;
    out->is_conversion = 1;
    snprintf(out->expr, sizeof(out->expr), "%s", expr_text ? expr_text : "");
    snprintf(out->block_reason, sizeof(out->block_reason), "%s", reason);
    snprintf(out->exact_frac, sizeof(out->exact_frac), "BLOCKED");
    snprintf(out->exact_dec.text, sizeof(out->exact_dec.text), "N/A");
    snprintf(out->float_str, sizeof(out->float_str), "N/A");
    snprintf(out->float_disp_str, sizeof(out->float_disp_str), "BLOCKED");
    snprintf(out->ldbl_str, sizeof(out->ldbl_str), "N/A");
    snprintf(out->diff_str, sizeof(out->diff_str), "-");
}

int units_convert(const char *cat_id, const char *val_str, const char *from_code,
                  const char *to_code, const CalcEvalOpts *opts, CalcResult *out) {
    char clean_val[80];
    if (!validate_numeric_trim(val_str, clean_val, sizeof(clean_val))) {
        init_blocked_unit(out, val_str ? val_str : "", "単位換算の入力数値が不正です（数値または科学表記のみ許可）");
        return 0;
    }

    const UnitDef *uf = units_find(cat_id, from_code);
    const UnitDef *ut = units_find(cat_id, to_code);
    if (!uf || !ut) {
        init_blocked_unit(out, clean_val, "未知の単位またはカテゴリ不整合のため換算を遮断しました");
        return 0;
    }
    if (strcmp(uf->cat_id, ut->cat_id) != 0) {
        init_blocked_unit(out, clean_val, "異なる物理カテゴリ間の単位換算はできません");
        return 0;
    }

    char expr_buf[256];
    if (uf->is_temp_unit) {
        /* Enforce physical absolute temperature domain: T >= 0 K */
        bn_budget_reset(BN_DEFAULT_WORK_BUDGET);
        BigRat val_r, min_r;
        const char *abs_zero_str = "0";
        if (strcmp(uf->code, "C") == 0) abs_zero_str = "-273.15";
        else if (strcmp(uf->code, "F") == 0) abs_zero_str = "-459.67";
        if (rat_from_sci_literal(&val_r, clean_val, strlen(clean_val)) != BN_OK ||
            rat_from_sci_literal(&min_r, abs_zero_str, strlen(abs_zero_str)) != BN_OK) {
            init_blocked_unit(out, clean_val,
                              "温度値が表現上限を超過または解析不可のため絶対零度検査を完了できず遮断しました");
            return 0;
        }
        if (rat_cmp(&val_r, &min_r) < 0) {
            init_blocked_unit(out, clean_val,
                              "絶対温度が絶対零度 (0 K / -273.15 °C / -459.67 °F) 未満のため物理的に無効です");
            return 0;
        }
        if (strcmp(uf->code, ut->code) == 0) {
            snprintf(expr_buf, sizeof(expr_buf), "(%s)", clean_val);
        } else if (strcmp(uf->code, "C") == 0 && strcmp(ut->code, "K") == 0) {
            snprintf(expr_buf, sizeof(expr_buf), "(%s) + 273.15", clean_val);
        } else if (strcmp(uf->code, "K") == 0 && strcmp(ut->code, "C") == 0) {
            snprintf(expr_buf, sizeof(expr_buf), "(%s) - 273.15", clean_val);
        } else if (strcmp(uf->code, "C") == 0 && strcmp(ut->code, "F") == 0) {
            snprintf(expr_buf, sizeof(expr_buf), "(%s) * 9 / 5 + 32", clean_val);
        } else if (strcmp(uf->code, "F") == 0 && strcmp(ut->code, "C") == 0) {
            snprintf(expr_buf, sizeof(expr_buf), "((%s) - 32) * 5 / 9", clean_val);
        } else if (strcmp(uf->code, "K") == 0 && strcmp(ut->code, "F") == 0) {
            snprintf(expr_buf, sizeof(expr_buf), "((%s) - 273.15) * 9 / 5 + 32", clean_val);
        } else { /* F -> K */
            snprintf(expr_buf, sizeof(expr_buf), "((%s) - 32) * 5 / 9 + 273.15", clean_val);
        }
    } else if (strcmp(uf->cat_id, "angle") == 0) {
        if (strcmp(uf->code, ut->code) == 0) {
            snprintf(expr_buf, sizeof(expr_buf), "(%s)", clean_val);
        } else if (uf->is_pi_unit && !ut->is_pi_unit) {
            /* rad -> deg-family: x * (180 / pi) * (ut_den / ut_num) */
            snprintf(expr_buf, sizeof(expr_buf), "(%s) * (180 / pi) * (%s / %s)",
                     clean_val, ut->factor_den, ut->factor_num);
        } else if (!uf->is_pi_unit && ut->is_pi_unit) {
            /* deg-family -> rad: x * (uf_num / uf_den) * (pi / 180) */
            snprintf(expr_buf, sizeof(expr_buf), "(%s) * (%s / %s) * (pi / 180)",
                     clean_val, uf->factor_num, uf->factor_den);
        } else {
            snprintf(expr_buf, sizeof(expr_buf), "(%s) * (%s / %s) / (%s / %s)",
                     clean_val, uf->factor_num, uf->factor_den, ut->factor_num, ut->factor_den);
        }
    } else {
        if (strcmp(uf->code, ut->code) == 0) {
            snprintf(expr_buf, sizeof(expr_buf), "(%s)", clean_val);
        } else if (strcmp(uf->factor_den, "1") == 0 && strcmp(ut->factor_num, "1") == 0 &&
                   strcmp(ut->factor_den, "1") == 0) {
            snprintf(expr_buf, sizeof(expr_buf), "(%s) * %s", clean_val, uf->factor_num);
        } else {
            snprintf(expr_buf, sizeof(expr_buf), "(%s) * (%s / %s) / (%s / %s)",
                     clean_val, uf->factor_num, uf->factor_den, ut->factor_num, ut->factor_den);
        }
    }

    if (strlen(expr_buf) > CALC_MAX_INPUT_LEN) {
        init_blocked_unit(out, clean_val, "換算式が入力長上限を超過しました");
        return 0;
    }

    calc_evaluate_ex(expr_buf, opts, out);
    out->is_conversion = 1;
    if (uf->is_measured || ut->is_measured) {
        out->used_measured_const = 1;
    }
    snprintf(out->convert_summary, sizeof(out->convert_summary),
             "%s %s -> %s (%s)", clean_val, uf->code, ut->code, uf->cat_label);
    return (out->status != CALC_FAIL_CLOSED_BLOCKED);
}
