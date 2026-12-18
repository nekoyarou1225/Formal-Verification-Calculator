/*
 * SPDX-License-Identifier: MIT
 * Copyright (c) 2026 neko
 * 本ソフトウェアは現状のまま(AS IS)提供され、いかなる保証もありません。
 * 利用は自己責任で、作者(neko)は、法的に有効な範囲で、利用により生じた損害について責任を負いません。
 * 既知の制限は今後のアップデートで修正・改善する予定ですが、確約ではありません。
 */
#ifndef BIGNUM_H
#define BIGNUM_H

#include <stddef.h>
#include <stdint.h>

#define BN_MAX_BITS      20000
#define BN_MAX_LIMBS     700
#define BRAT_DEC_PLACES  30
#define BRAT_TERM_MAX    60
#define BN_DEFAULT_WORK_BUDGET 5000000ULL

typedef enum {
    BN_OK = 0,
    BN_ERR_DIV_ZERO = 1,
    BN_ERR_OVERFLOW = 2,
    BN_ERR_INVALID  = 3,
    BN_ERR_BUDGET   = 4
} BnStatus;

/* Arbitrary-precision signed integer: value = sign * sum(limbs[i] * 2^(32*i)) */
typedef struct {
    int sign; /* 0 for zero, 1 for positive, -1 for negative */
    size_t len;
    uint32_t limbs[BN_MAX_LIMBS];
} BigInt;

/* Exact reduced rational number: num / den, den > 0, gcd(|num|, den) == 1 */
typedef struct {
    BigInt num;
    BigInt den;
} BigRat;

typedef struct {
    int terminating;
    int truncated;
    char text[8192];
} RatDecimalInfo;

/* Assembly routines from bignum_x86_64.S */
extern uint32_t bn_asm_add_limbs(uint32_t *dst, const uint32_t *a, const uint32_t *b, size_t len);
extern uint32_t bn_asm_sub_limbs(uint32_t *dst, const uint32_t *a, const uint32_t *b, size_t len);

/* Computation work budget guard */
void bn_budget_reset(uint64_t limit);
uint64_t bn_budget_used(void);
uint64_t bn_budget_limit(void);
int bn_budget_consume(uint64_t cost);

/* BigInt API */
void bn_zero(BigInt *a);
void bn_from_u64(BigInt *a, uint64_t v);
void bn_from_i64(BigInt *a, int64_t v);
BnStatus bn_from_dec_str(BigInt *a, const char *s, size_t len);
int bn_is_zero(const BigInt *a);
size_t bn_bit_length(const BigInt *a);
int bn_cmp_abs(const BigInt *a, const BigInt *b);
int bn_cmp(const BigInt *a, const BigInt *b);
void bn_neg(BigInt *a);

BnStatus bn_add(BigInt *out, const BigInt *a, const BigInt *b);
BnStatus bn_sub(BigInt *out, const BigInt *a, const BigInt *b);
BnStatus bn_mul(BigInt *out, const BigInt *a, const BigInt *b);
BnStatus bn_mul_u32(BigInt *out, const BigInt *a, uint32_t m);
BnStatus bn_divmod(BigInt *q_out, BigInt *r_out, const BigInt *a, const BigInt *b);
BnStatus bn_floor_div(BigInt *q_out, const BigInt *a, const BigInt *b);
BnStatus bn_gcd(BigInt *out, const BigInt *a, const BigInt *b);
BnStatus bn_pow_u32(BigInt *out, const BigInt *base, uint32_t exp);
BnStatus bn_isqrt_exact(BigInt *root_out, const BigInt *n, int *is_exact);
BnStatus bn_to_dec_str(const BigInt *a, char *buf, size_t cap);

/* BigRat API */
void rat_zero(BigRat *r);
int rat_is_int(const BigRat *r);
BnStatus rat_to_i64_exact(const BigRat *r, int64_t *out);
BnStatus rat_make(BigRat *out, const BigInt *num, const BigInt *den);
BnStatus rat_from_i64(BigRat *out, int64_t num, int64_t den);
BnStatus rat_from_decimal_literal(BigRat *out, const char *raw, size_t len);
BnStatus rat_from_sci_literal(BigRat *out, const char *raw, size_t len);
BnStatus rat_from_double(BigRat *out, double x, int *ok_finite);
int rat_equal(const BigRat *a, const BigRat *b);
int rat_cmp(const BigRat *a, const BigRat *b);
double rat_to_double(const BigRat *r);
long double rat_to_ldouble(const BigRat *r);

BnStatus rat_neg(BigRat *out, const BigRat *a);
BnStatus rat_abs(BigRat *out, const BigRat *a);
BnStatus rat_sign(BigRat *out, const BigRat *a);
BnStatus rat_add(BigRat *out, const BigRat *a, const BigRat *b);
BnStatus rat_sub(BigRat *out, const BigRat *a, const BigRat *b);
BnStatus rat_mul(BigRat *out, const BigRat *a, const BigRat *b);
BnStatus rat_div(BigRat *out, const BigRat *a, const BigRat *b);
BnStatus rat_mod(BigRat *out, const BigRat *a, const BigRat *b);
BnStatus rat_pow(BigRat *out, const BigRat *base, const BigRat *exp, int *err_kind);
BnStatus rat_sqrt_exact(BigRat *out, const BigRat *a, int *is_perfect_square);

BnStatus rat_floor(BigRat *out, const BigRat *a);
BnStatus rat_ceil(BigRat *out, const BigRat *a);
BnStatus rat_trunc(BigRat *out, const BigRat *a);
BnStatus rat_round(BigRat *out, const BigRat *a);
BnStatus rat_gcd(BigRat *out, const BigRat *a, const BigRat *b);
BnStatus rat_lcm(BigRat *out, const BigRat *a, const BigRat *b);
BnStatus rat_fact(BigRat *out, const BigRat *a, int *err_kind);
BnStatus rat_ncr(BigRat *out, const BigRat *n, const BigRat *k, int *err_kind);
BnStatus rat_npr(BigRat *out, const BigRat *n, const BigRat *k, int *err_kind);
BnStatus rat_pct(BigRat *out, const BigRat *a);

BnStatus rat_to_frac_str(const BigRat *r, char *buf, size_t cap);
BnStatus rat_to_decimal_info(const BigRat *r, size_t max_places, RatDecimalInfo *info);

#endif /* BIGNUM_H */
