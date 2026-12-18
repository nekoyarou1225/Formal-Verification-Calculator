/*
 * SPDX-License-Identifier: MIT
 * Copyright (c) 2026 neko
 * 本ソフトウェアは現状のまま(AS IS)提供され、いかなる保証もありません。
 * 利用は自己責任で、作者(neko)は、法的に有効な範囲で、利用により生じた損害について責任を負いません。
 * 既知の制限は今後のアップデートで修正・改善する予定ですが、確約ではありません。
 */
#include "bignum.h"
#include <math.h>
#include <stdio.h>
#include <string.h>

static uint64_t g_bn_work_used = 0ULL;
static uint64_t g_bn_work_limit = BN_DEFAULT_WORK_BUDGET;

void bn_budget_reset(uint64_t limit) {
    g_bn_work_used = 0ULL;
    g_bn_work_limit = (limit > 0ULL) ? limit : BN_DEFAULT_WORK_BUDGET;
}

uint64_t bn_budget_used(void) {
    return g_bn_work_used;
}

uint64_t bn_budget_limit(void) {
    return g_bn_work_limit;
}

int bn_budget_consume(uint64_t cost) {
    if (cost == 0ULL) cost = 1ULL;
    if (g_bn_work_used > g_bn_work_limit || cost > g_bn_work_limit - g_bn_work_used) {
        g_bn_work_used = g_bn_work_limit + 1ULL;
        return 0;
    }
    g_bn_work_used += cost;
    return 1;
}

static double c_ldexp(double x, int exp) {
    if (x == 0.0 || !isfinite(x)) return x;
    while (exp >= 512) {
        x *= 1.3407807929942597e+154; /* 2^512 */
        exp -= 512;
    }
    while (exp <= -512) {
        x *= 7.4583407312002067e-155; /* 2^-512 */
        exp += 512;
    }
    while (exp >= 32) {
        x *= 4294967296.0; /* 2^32 */
        exp -= 32;
    }
    while (exp <= -32) {
        x *= 2.3283064365386963e-10; /* 2^-32 */
        exp += 32;
    }
    while (exp > 0) {
        x *= 2.0;
        exp--;
    }
    while (exp < 0) {
        x *= 0.5;
        exp++;
    }
    return x;
}

static long double c_ldexpl(long double x, int exp) {
    if (x == 0.0L || !isfinite(x)) return x;
    return ldexpl(x, exp);
}

#define BN_WORK_LIMBS (BN_MAX_LIMBS * 2 + 4)

static void bn_trim(BigInt *a) {
    while (a->len > 0 && a->limbs[a->len - 1] == 0U) {
        a->len--;
    }
    if (a->len == 0) {
        a->sign = 0;
    }
}

static unsigned clz32(uint32_t x) {
    unsigned n = 0;
    if (x == 0U) return 32U;
    if ((x & 0xFFFF0000U) == 0U) { n += 16U; x <<= 16; }
    if ((x & 0xFF000000U) == 0U) { n += 8U;  x <<= 8; }
    if ((x & 0xF0000000U) == 0U) { n += 4U;  x <<= 4; }
    if ((x & 0xC0000000U) == 0U) { n += 2U;  x <<= 2; }
    if ((x & 0x80000000U) == 0U) { n += 1U; }
    return n;
}

static unsigned ctz32(uint32_t x) {
    unsigned n = 0;
    if (x == 0U) return 32U;
    if ((x & 0x0000FFFFU) == 0U) { n += 16U; x >>= 16; }
    if ((x & 0x000000FFU) == 0U) { n += 8U;  x >>= 8; }
    if ((x & 0x0000000FU) == 0U) { n += 4U;  x >>= 4; }
    if ((x & 0x00000003U) == 0U) { n += 2U;  x >>= 2; }
    if ((x & 0x00000001U) == 0U) { n += 1U; }
    return n;
}

void bn_zero(BigInt *a) {
    a->sign = 0;
    a->len = 0;
    memset(a->limbs, 0, sizeof(a->limbs));
}

void bn_from_u64(BigInt *a, uint64_t v) {
    bn_zero(a);
    if (v == 0ULL) return;
    a->sign = 1;
    a->limbs[0] = (uint32_t)(v & 0xFFFFFFFFULL);
    if (v >> 32) {
        a->limbs[1] = (uint32_t)(v >> 32);
        a->len = 2;
    } else {
        a->len = 1;
    }
}

void bn_from_i64(BigInt *a, int64_t v) {
    if (v == 0) {
        bn_zero(a);
        return;
    }
    uint64_t mag;
    int s;
    if (v < 0) {
        s = -1;
        mag = (uint64_t)(-(v + 1)) + 1ULL;
    } else {
        s = 1;
        mag = (uint64_t)v;
    }
    bn_from_u64(a, mag);
    a->sign = s;
}

int bn_is_zero(const BigInt *a) {
    return a->sign == 0 || a->len == 0;
}

size_t bn_bit_length(const BigInt *a) {
    if (bn_is_zero(a)) return 0;
    uint32_t top = a->limbs[a->len - 1];
    return (a->len - 1) * 32U + (32U - clz32(top));
}

int bn_cmp_abs(const BigInt *a, const BigInt *b) {
    if (a->len != b->len) {
        return a->len < b->len ? -1 : 1;
    }
    for (size_t i = a->len; i > 0; i--) {
        uint32_t va = a->limbs[i - 1];
        uint32_t vb = b->limbs[i - 1];
        if (va != vb) {
            return va < vb ? -1 : 1;
        }
    }
    return 0;
}

int bn_cmp(const BigInt *a, const BigInt *b) {
    if (a->sign != b->sign) {
        return a->sign < b->sign ? -1 : 1;
    }
    if (a->sign == 0) return 0;
    int c = bn_cmp_abs(a, b);
    return a->sign > 0 ? c : -c;
}

void bn_neg(BigInt *a) {
    if (!bn_is_zero(a)) {
        a->sign = -a->sign;
    }
}

static size_t bn_ctz(const BigInt *a) {
    if (bn_is_zero(a)) return 0;
    size_t i = 0;
    while (i < a->len && a->limbs[i] == 0U) {
        i++;
    }
    if (i == a->len) return 0;
    return i * 32U + ctz32(a->limbs[i]);
}

static void bn_rshift_bits(BigInt *a, size_t bits) {
    if (bits == 0 || bn_is_zero(a)) return;
    size_t word_shift = bits / 32U;
    unsigned bit_shift = (unsigned)(bits % 32U);
    if (word_shift >= a->len) {
        bn_zero(a);
        return;
    }
    size_t new_len = a->len - word_shift;
    if (bit_shift == 0U) {
        for (size_t i = 0; i < new_len; i++) {
            a->limbs[i] = a->limbs[i + word_shift];
        }
    } else {
        for (size_t i = 0; i < new_len; i++) {
            uint32_t lo = a->limbs[i + word_shift] >> bit_shift;
            uint32_t hi = (i + word_shift + 1 < a->len)
                ? (a->limbs[i + word_shift + 1] << (32U - bit_shift))
                : 0U;
            a->limbs[i] = lo | hi;
        }
    }
    for (size_t i = new_len; i < a->len; i++) {
        a->limbs[i] = 0U;
    }
    a->len = new_len;
    bn_trim(a);
}

static BnStatus bn_lshift_bits(BigInt *a, size_t bits) {
    if (bits == 0 || bn_is_zero(a)) return BN_OK;
    if (!bn_budget_consume((bits / 32U) + 1ULL)) return BN_ERR_BUDGET;
    size_t cur_bits = bn_bit_length(a);
    if (cur_bits + bits > (size_t)BN_MAX_LIMBS * 32U) {
        return BN_ERR_OVERFLOW;
    }
    size_t word_shift = bits / 32U;
    unsigned bit_shift = (unsigned)(bits % 32U);
    size_t old_len = a->len;
    size_t new_len = old_len + word_shift + (bit_shift ? 1U : 0U);
    if (new_len > BN_MAX_LIMBS) {
        return BN_ERR_OVERFLOW;
    }
    if (bit_shift == 0U) {
        for (size_t i = old_len; i > 0; i--) {
            a->limbs[i - 1 + word_shift] = a->limbs[i - 1];
        }
    } else {
        for (size_t i = old_len; i > 0; i--) {
            uint32_t v = a->limbs[i - 1];
            uint32_t top = v >> (32U - bit_shift);
            if (i == old_len) {
                a->limbs[old_len + word_shift] = top;
            } else {
                a->limbs[i + word_shift] |= top;
            }
            a->limbs[i - 1 + word_shift] = (v << bit_shift);
        }
    }
    for (size_t i = 0; i < word_shift; i++) {
        a->limbs[i] = 0U;
    }
    a->len = new_len;
    bn_trim(a);
    return BN_OK;
}

static BnStatus bn_add_abs(BigInt *out, const BigInt *a, const BigInt *b) {
    uint32_t ta[BN_MAX_LIMBS];
    uint32_t tb[BN_MAX_LIMBS];
    size_t n = a->len > b->len ? a->len : b->len;
    if (n == 0) {
        bn_zero(out);
        return BN_OK;
    }
    if (!bn_budget_consume((uint64_t)n + 1ULL)) return BN_ERR_BUDGET;
    memset(ta, 0, n * sizeof(uint32_t));
    memset(tb, 0, n * sizeof(uint32_t));
    if (a->len > 0) memcpy(ta, a->limbs, a->len * sizeof(uint32_t));
    if (b->len > 0) memcpy(tb, b->limbs, b->len * sizeof(uint32_t));

    memset(out->limbs, 0, sizeof(out->limbs));
    uint32_t carry = bn_asm_add_limbs(out->limbs, ta, tb, n);
    if (carry != 0U) {
        if (n >= BN_MAX_LIMBS) {
            return BN_ERR_OVERFLOW;
        }
        out->limbs[n] = carry;
        out->len = n + 1;
    } else {
        out->len = n;
    }
    out->sign = 1;
    bn_trim(out);
    return BN_OK;
}

/* Requires |a| >= |b| */
static void bn_sub_abs(BigInt *out, const BigInt *a, const BigInt *b) {
    uint32_t ta[BN_MAX_LIMBS];
    uint32_t tb[BN_MAX_LIMBS];
    size_t n = a->len;
    if (n == 0) {
        bn_zero(out);
        return;
    }
    memset(ta, 0, n * sizeof(uint32_t));
    memset(tb, 0, n * sizeof(uint32_t));
    memcpy(ta, a->limbs, a->len * sizeof(uint32_t));
    if (b->len > 0) memcpy(tb, b->limbs, b->len * sizeof(uint32_t));

    memset(out->limbs, 0, sizeof(out->limbs));
    (void)bn_asm_sub_limbs(out->limbs, ta, tb, n);
    out->len = n;
    out->sign = 1;
    bn_trim(out);
}

BnStatus bn_add(BigInt *out, const BigInt *a, const BigInt *b) {
    if (bn_is_zero(a)) {
        *out = *b;
        return BN_OK;
    }
    if (bn_is_zero(b)) {
        *out = *a;
        return BN_OK;
    }
    if (a->sign == b->sign) {
        int s = a->sign;
        BnStatus st = bn_add_abs(out, a, b);
        if (st != BN_OK) return st;
        if (!bn_is_zero(out)) out->sign = s;
        return BN_OK;
    }
    int c = bn_cmp_abs(a, b);
    if (c == 0) {
        bn_zero(out);
        return BN_OK;
    } else if (c > 0) {
        int s = a->sign;
        if (!bn_budget_consume((uint64_t)a->len + 1ULL)) return BN_ERR_BUDGET;
        bn_sub_abs(out, a, b);
        out->sign = s;
        return BN_OK;
    } else {
        int s = b->sign;
        if (!bn_budget_consume((uint64_t)b->len + 1ULL)) return BN_ERR_BUDGET;
        bn_sub_abs(out, b, a);
        out->sign = s;
        return BN_OK;
    }
}

BnStatus bn_sub(BigInt *out, const BigInt *a, const BigInt *b) {
    BigInt nb = *b;
    bn_neg(&nb);
    return bn_add(out, a, &nb);
}

BnStatus bn_mul_u32(BigInt *out, const BigInt *a, uint32_t m) {
    if (bn_is_zero(a) || m == 0U) {
        bn_zero(out);
        return BN_OK;
    }
    if (!bn_budget_consume((uint64_t)a->len + 1ULL)) return BN_ERR_BUDGET;
    BigInt res;
    bn_zero(&res);
    uint64_t carry = 0ULL;
    for (size_t i = 0; i < a->len; i++) {
        uint64_t prod = (uint64_t)a->limbs[i] * (uint64_t)m + carry;
        res.limbs[i] = (uint32_t)(prod & 0xFFFFFFFFULL);
        carry = prod >> 32;
    }
    res.len = a->len;
    if (carry != 0ULL) {
        if (res.len >= BN_MAX_LIMBS) return BN_ERR_OVERFLOW;
        res.limbs[res.len++] = (uint32_t)carry;
    }
    res.sign = a->sign;
    bn_trim(&res);
    *out = res;
    return BN_OK;
}

BnStatus bn_mul(BigInt *out, const BigInt *a, const BigInt *b) {
    if (bn_is_zero(a) || bn_is_zero(b)) {
        bn_zero(out);
        return BN_OK;
    }
    if (!bn_budget_consume((uint64_t)a->len * (uint64_t)b->len + 1ULL)) {
        return BN_ERR_BUDGET;
    }
    size_t bits_a = bn_bit_length(a);
    size_t bits_b = bn_bit_length(b);
    if (bits_a + bits_b > (size_t)BN_MAX_LIMBS * 32U) {
        return BN_ERR_OVERFLOW;
    }

    uint32_t prod[BN_WORK_LIMBS];
    memset(prod, 0, sizeof(prod));
    for (size_t i = 0; i < a->len; i++) {
        uint64_t carry = 0ULL;
        uint64_t ai = (uint64_t)a->limbs[i];
        for (size_t j = 0; j < b->len; j++) {
            uint64_t cur = (uint64_t)prod[i + j] + ai * (uint64_t)b->limbs[j] + carry;
            prod[i + j] = (uint32_t)(cur & 0xFFFFFFFFULL);
            carry = cur >> 32;
        }
        prod[i + b->len] += (uint32_t)carry;
    }

    size_t total_len = a->len + b->len;
    while (total_len > 0 && prod[total_len - 1] == 0U) {
        total_len--;
    }
    if (total_len > BN_MAX_LIMBS) {
        return BN_ERR_OVERFLOW;
    }

    BigInt res;
    bn_zero(&res);
    res.len = total_len;
    if (total_len > 0) {
        memcpy(res.limbs, prod, total_len * sizeof(uint32_t));
        res.sign = (a->sign == b->sign) ? 1 : -1;
    }
    *out = res;
    return BN_OK;
}

static BnStatus bn_divmod_u32_abs(BigInt *q_out, uint32_t *r_out, const BigInt *a, uint32_t d) {
    if (d == 0U) return BN_ERR_DIV_ZERO;
    BigInt q;
    bn_zero(&q);
    if (bn_is_zero(a)) {
        if (q_out) *q_out = q;
        if (r_out) *r_out = 0U;
        return BN_OK;
    }
    if (!bn_budget_consume((uint64_t)a->len + 1ULL)) return BN_ERR_BUDGET;
    uint64_t rem = 0ULL;
    for (size_t i = a->len; i > 0; i--) {
        uint64_t cur = (rem << 32) | (uint64_t)a->limbs[i - 1];
        q.limbs[i - 1] = (uint32_t)(cur / (uint64_t)d);
        rem = cur % (uint64_t)d;
    }
    q.len = a->len;
    q.sign = 1;
    bn_trim(&q);
    if (q_out) *q_out = q;
    if (r_out) *r_out = (uint32_t)rem;
    return BN_OK;
}

static BnStatus bn_divmod_abs(BigInt *q_out, BigInt *r_out, const BigInt *a, const BigInt *b) {
    if (bn_is_zero(b)) return BN_ERR_DIV_ZERO;

    int cmp = bn_cmp_abs(a, b);
    if (cmp < 0) {
        if (q_out) bn_zero(q_out);
        if (r_out) {
            *r_out = *a;
            if (!bn_is_zero(r_out)) r_out->sign = 1;
        }
        return BN_OK;
    }
    if (b->len == 1) {
        BigInt q;
        uint32_t rem = 0U;
        BnStatus st = bn_divmod_u32_abs(&q, &rem, a, b->limbs[0]);
        if (st != BN_OK) return st;
        if (q_out) *q_out = q;
        if (r_out) bn_from_u64(r_out, (uint64_t)rem);
        return BN_OK;
    }

    size_t n = b->len;
    size_t m = a->len - n;
    if (!bn_budget_consume((uint64_t)(m + 1U) * (uint64_t)n + 4ULL)) {
        return BN_ERR_BUDGET;
    }

    unsigned shift = clz32(b->limbs[n - 1]);
    uint32_t u_norm[BN_WORK_LIMBS];
    uint32_t v_norm[BN_MAX_LIMBS];
    uint32_t q_limbs[BN_MAX_LIMBS];
    memset(u_norm, 0, sizeof(u_norm));
    memset(v_norm, 0, sizeof(v_norm));
    memset(q_limbs, 0, sizeof(q_limbs));

    if (shift == 0U) {
        memcpy(v_norm, b->limbs, n * sizeof(uint32_t));
        memcpy(u_norm, a->limbs, a->len * sizeof(uint32_t));
    } else {
        for (size_t i = n - 1; i > 0; i--) {
            v_norm[i] = (b->limbs[i] << shift) | (b->limbs[i - 1] >> (32U - shift));
        }
        v_norm[0] = b->limbs[0] << shift;

        u_norm[a->len] = a->limbs[a->len - 1] >> (32U - shift);
        for (size_t i = a->len - 1; i > 0; i--) {
            u_norm[i] = (a->limbs[i] << shift) | (a->limbs[i - 1] >> (32U - shift));
        }
        u_norm[0] = a->limbs[0] << shift;
    }

    const uint64_t BASE = 0x100000000ULL;
    for (size_t j_idx = m + 1; j_idx > 0; j_idx--) {
        size_t j = j_idx - 1;
        uint64_t hi2 = ((uint64_t)u_norm[j + n] << 32) | (uint64_t)u_norm[j + n - 1];
        uint64_t qhat = hi2 / (uint64_t)v_norm[n - 1];
        uint64_t rhat = hi2 % (uint64_t)v_norm[n - 1];

        for (;;) {
            if (qhat >= BASE) {
                qhat--;
                rhat += (uint64_t)v_norm[n - 1];
                if (rhat >= BASE) break;
                continue;
            }
            if (qhat * (uint64_t)v_norm[n - 2] > ((rhat << 32) | (uint64_t)u_norm[j + n - 2])) {
                qhat--;
                rhat += (uint64_t)v_norm[n - 1];
                if (rhat >= BASE) break;
                continue;
            }
            break;
        }

        uint64_t k_carry = 0ULL;
        for (size_t i = 0; i < n; i++) {
            uint64_t prod = qhat * (uint64_t)v_norm[i] + k_carry;
            uint32_t p_lo = (uint32_t)(prod & 0xFFFFFFFFULL);
            k_carry = prod >> 32;
            uint32_t ui = u_norm[j + i];
            if (ui < p_lo) {
                k_carry++;
            }
            u_norm[j + i] = ui - p_lo;
        }
        uint64_t top = (uint64_t)u_norm[j + n];
        int negative = (top < k_carry);
        u_norm[j + n] = (uint32_t)(top - k_carry);

        q_limbs[j] = (uint32_t)qhat;
        if (negative) {
            q_limbs[j]--;
            uint64_t c = 0ULL;
            for (size_t i = 0; i < n; i++) {
                uint64_t sum = (uint64_t)u_norm[j + i] + (uint64_t)v_norm[i] + c;
                u_norm[j + i] = (uint32_t)(sum & 0xFFFFFFFFULL);
                c = sum >> 32;
            }
            u_norm[j + n] += (uint32_t)c;
        }
    }

    if (q_out) {
        bn_zero(q_out);
        memcpy(q_out->limbs, q_limbs, (m + 1) * sizeof(uint32_t));
        q_out->len = m + 1;
        q_out->sign = 1;
        bn_trim(q_out);
    }

    if (r_out) {
        bn_zero(r_out);
        if (shift == 0U) {
            memcpy(r_out->limbs, u_norm, n * sizeof(uint32_t));
        } else {
            for (size_t i = 0; i < n - 1; i++) {
                r_out->limbs[i] = (u_norm[i] >> shift) | (u_norm[i + 1] << (32U - shift));
            }
            r_out->limbs[n - 1] = u_norm[n - 1] >> shift;
        }
        r_out->len = n;
        r_out->sign = 1;
        bn_trim(r_out);
    }

    return BN_OK;
}

BnStatus bn_divmod(BigInt *q_out, BigInt *r_out, const BigInt *a, const BigInt *b) {
    if (bn_is_zero(b)) return BN_ERR_DIV_ZERO;
    if (bn_is_zero(a)) {
        if (q_out) bn_zero(q_out);
        if (r_out) bn_zero(r_out);
        return BN_OK;
    }

    BigInt q_mag, r_mag;
    BnStatus st = bn_divmod_abs(&q_mag, &r_mag, a, b);
    if (st != BN_OK) return st;

    if (!bn_is_zero(&q_mag)) {
        q_mag.sign = (a->sign == b->sign) ? 1 : -1;
    }
    if (!bn_is_zero(&r_mag)) {
        r_mag.sign = a->sign;
    }
    if (q_out) *q_out = q_mag;
    if (r_out) *r_out = r_mag;
    return BN_OK;
}

BnStatus bn_floor_div(BigInt *q_out, const BigInt *a, const BigInt *b) {
    BigInt q, r;
    BnStatus st = bn_divmod(&q, &r, a, b);
    if (st != BN_OK) return st;
    if (!bn_is_zero(&r) && (r.sign != b->sign)) {
        BigInt one;
        bn_from_u64(&one, 1ULL);
        st = bn_sub(&q, &q, &one);
        if (st != BN_OK) return st;
    }
    *q_out = q;
    return BN_OK;
}

BnStatus bn_gcd(BigInt *out, const BigInt *a, const BigInt *b) {
    if (bn_is_zero(a)) {
        *out = *b;
        if (!bn_is_zero(out)) out->sign = 1;
        return BN_OK;
    }
    if (bn_is_zero(b)) {
        *out = *a;
        if (!bn_is_zero(out)) out->sign = 1;
        return BN_OK;
    }

    BigInt u = *a;
    BigInt v = *b;
    u.sign = 1;
    v.sign = 1;

    size_t tz_u = bn_ctz(&u);
    size_t tz_v = bn_ctz(&v);
    size_t k = tz_u < tz_v ? tz_u : tz_v;

    bn_rshift_bits(&u, tz_u);
    bn_rshift_bits(&v, tz_v);

    for (;;) {
        if (!bn_budget_consume((uint64_t)(u.len > v.len ? u.len : v.len) + 1ULL)) {
            return BN_ERR_BUDGET;
        }
        if (bn_cmp_abs(&u, &v) < 0) {
            BigInt tmp = u;
            u = v;
            v = tmp;
        }
        bn_sub_abs(&u, &u, &v);
        if (bn_is_zero(&u)) {
            break;
        }
        bn_rshift_bits(&u, bn_ctz(&u));
    }

    BnStatus st = bn_lshift_bits(&v, k);
    if (st != BN_OK) return st;
    *out = v;
    return BN_OK;
}

BnStatus bn_pow_u32(BigInt *out, const BigInt *base, uint32_t exp) {
    if (exp == 0U) {
        bn_from_u64(out, 1ULL);
        return BN_OK;
    }
    if (bn_is_zero(base)) {
        bn_zero(out);
        return BN_OK;
    }
    size_t bbits = bn_bit_length(base);
    if (bbits > 1U && (uint64_t)(bbits - 1U) * (uint64_t)exp > (uint64_t)BN_MAX_BITS + 64ULL) {
        return BN_ERR_OVERFLOW;
    }

    BigInt result, cur;
    bn_from_u64(&result, 1ULL);
    cur = *base;
    uint32_t e = exp;
    while (e > 0U) {
        if (e & 1U) {
            BnStatus st = bn_mul(&result, &result, &cur);
            if (st != BN_OK) return st;
            if (bn_bit_length(&result) > BN_MAX_BITS + 32U) return BN_ERR_OVERFLOW;
        }
        e >>= 1;
        if (e > 0U) {
            BnStatus st = bn_mul(&cur, &cur, &cur);
            if (st != BN_OK) return st;
            if (bn_bit_length(&cur) > BN_MAX_BITS + 32U) return BN_ERR_OVERFLOW;
        }
    }
    *out = result;
    return BN_OK;
}

BnStatus bn_isqrt_exact(BigInt *root_out, const BigInt *n, int *is_exact) {
    if (is_exact) *is_exact = 0;
    if (n->sign < 0) return BN_ERR_INVALID;
    if (bn_is_zero(n)) {
        bn_zero(root_out);
        if (is_exact) *is_exact = 1;
        return BN_OK;
    }
    if (n->len == 1 && n->limbs[0] == 1U) {
        bn_from_u64(root_out, 1ULL);
        if (is_exact) *is_exact = 1;
        return BN_OK;
    }

    size_t bits = bn_bit_length(n);
    BigInt x;
    bn_from_u64(&x, 1ULL);
    BnStatus st = bn_lshift_bits(&x, (bits + 1U) / 2U);
    if (st != BN_OK) return st;

    for (size_t iter = 0; iter < 128U; iter++) {
        BigInt q, sum;
        st = bn_divmod(&q, NULL, n, &x);
        if (st != BN_OK) return st;
        st = bn_add(&sum, &x, &q);
        if (st != BN_OK) return st;
        bn_rshift_bits(&sum, 1U);
        if (bn_cmp(&sum, &x) >= 0) {
            break;
        }
        x = sum;
    }

    BigInt sq;
    st = bn_mul(&sq, &x, &x);
    if (st != BN_OK) return st;
    if (bn_cmp(&sq, n) == 0) {
        *root_out = x;
        if (is_exact) *is_exact = 1;
    }
    return BN_OK;
}

BnStatus bn_from_dec_str(BigInt *a, const char *s, size_t len) {
    bn_zero(a);
    if (!s || len == 0) return BN_ERR_INVALID;

    size_t idx = 0;
    int sign = 1;
    if (s[idx] == '-') {
        sign = -1;
        idx++;
    } else if (s[idx] == '+') {
        idx++;
    }
    if (idx >= len) return BN_ERR_INVALID;

    while (idx < len) {
        size_t chunk_len = len - idx;
        if (chunk_len > 9U) chunk_len = 9U;
        uint32_t chunk_val = 0U;
        uint32_t mult = 1U;
        for (size_t k = 0; k < chunk_len; k++) {
            char c = s[idx + k];
            if (c < '0' || c > '9') return BN_ERR_INVALID;
            chunk_val = chunk_val * 10U + (uint32_t)(c - '0');
            mult *= 10U;
        }
        BnStatus st = bn_mul_u32(a, a, mult);
        if (st != BN_OK) return st;

        BigInt addend;
        bn_from_u64(&addend, (uint64_t)chunk_val);
        st = bn_add(a, a, &addend);
        if (st != BN_OK) return st;
        idx += chunk_len;
    }

    if (!bn_is_zero(a)) {
        a->sign = sign;
    }
    return BN_OK;
}

BnStatus bn_to_dec_str(const BigInt *a, char *buf, size_t cap) {
    if (!buf || cap < 2) return BN_ERR_INVALID;
    if (bn_is_zero(a)) {
        buf[0] = '0';
        buf[1] = '\0';
        return BN_OK;
    }

    uint32_t chunks[800];
    size_t chunk_cnt = 0;
    BigInt tmp = *a;
    tmp.sign = 1;

    while (!bn_is_zero(&tmp)) {
        uint32_t rem = 0U;
        if (chunk_cnt >= sizeof(chunks) / sizeof(chunks[0])) {
            return BN_ERR_OVERFLOW;
        }
        BnStatus st = bn_divmod_u32_abs(&tmp, &rem, &tmp, 1000000000U);
        if (st != BN_OK) return st;
        chunks[chunk_cnt++] = rem;
    }

    size_t pos = 0;
    if (a->sign < 0) {
        if (pos + 1 >= cap) return BN_ERR_OVERFLOW;
        buf[pos++] = '-';
    }

    char part[16];
    int n = snprintf(part, sizeof(part), "%u", chunks[chunk_cnt - 1]);
    if (n < 0 || pos + (size_t)n >= cap) return BN_ERR_OVERFLOW;
    memcpy(buf + pos, part, (size_t)n);
    pos += (size_t)n;

    for (size_t i = chunk_cnt - 1; i > 0; i--) {
        n = snprintf(part, sizeof(part), "%09u", chunks[i - 1]);
        if (n < 0 || pos + (size_t)n >= cap) return BN_ERR_OVERFLOW;
        memcpy(buf + pos, part, (size_t)n);
        pos += (size_t)n;
    }
    buf[pos] = '\0';
    return BN_OK;
}

/* =========================================================================
 * BigRat Implementation
 * ========================================================================= */
void rat_zero(BigRat *r) {
    bn_zero(&r->num);
    bn_from_u64(&r->den, 1ULL);
}

int rat_is_int(const BigRat *r) {
    return r->den.len == 1U && r->den.limbs[0] == 1U;
}

BnStatus rat_to_i64_exact(const BigRat *r, int64_t *out) {
    if (!rat_is_int(r)) return BN_ERR_INVALID;
    if (bn_is_zero(&r->num)) {
        *out = 0;
        return BN_OK;
    }
    if (r->num.len > 2U) return BN_ERR_OVERFLOW;
    uint64_t mag = (uint64_t)r->num.limbs[0];
    if (r->num.len == 2U) {
        mag |= ((uint64_t)r->num.limbs[1] << 32);
    }
    if (r->num.sign > 0) {
        if (mag > (uint64_t)INT64_MAX) return BN_ERR_OVERFLOW;
        *out = (int64_t)mag;
        return BN_OK;
    }
    uint64_t abs_min = (uint64_t)INT64_MAX + 1ULL;
    if (mag > abs_min) return BN_ERR_OVERFLOW;
    *out = (mag == abs_min) ? INT64_MIN : -(int64_t)mag;
    return BN_OK;
}

BnStatus rat_make(BigRat *out, const BigInt *num, const BigInt *den) {
    if (bn_is_zero(den)) return BN_ERR_DIV_ZERO;
    if (bn_is_zero(num)) {
        rat_zero(out);
        return BN_OK;
    }

    BigInt n = *num;
    BigInt d = *den;
    if (d.sign < 0) {
        bn_neg(&n);
        bn_neg(&d);
    }

    BigInt g;
    BnStatus st = bn_gcd(&g, &n, &d);
    if (st != BN_OK) return st;

    BigInt rn, rd;
    st = bn_divmod(&rn, NULL, &n, &g);
    if (st != BN_OK) return st;
    st = bn_divmod(&rd, NULL, &d, &g);
    if (st != BN_OK) return st;

    if (bn_bit_length(&rn) > BN_MAX_BITS || bn_bit_length(&rd) > BN_MAX_BITS) {
        return BN_ERR_OVERFLOW;
    }

    out->num = rn;
    out->den = rd;
    return BN_OK;
}

BnStatus rat_from_i64(BigRat *out, int64_t num, int64_t den) {
    BigInt n, d;
    bn_from_i64(&n, num);
    bn_from_i64(&d, den);
    return rat_make(out, &n, &d);
}

BnStatus rat_from_decimal_literal(BigRat *out, const char *raw, size_t len) {
    return rat_from_sci_literal(out, raw, len);
}

BnStatus rat_from_sci_literal(BigRat *out, const char *raw, size_t len) {
    if (!raw || len == 0U) return BN_ERR_INVALID;

    const char *exp_ptr = NULL;
    for (size_t i = 0; i < len; i++) {
        if (raw[i] == 'e' || raw[i] == 'E') {
            exp_ptr = raw + i;
            break;
        }
    }

    size_t mant_len = exp_ptr ? (size_t)(exp_ptr - raw) : len;
    int64_t sci_exp = 0;
    if (exp_ptr) {
        size_t ep_off = (size_t)(exp_ptr - raw) + 1U;
        if (ep_off >= len) return BN_ERR_INVALID;
        int esign = 1;
        if (raw[ep_off] == '+') {
            ep_off++;
        } else if (raw[ep_off] == '-') {
            esign = -1;
            ep_off++;
        }
        if (ep_off >= len) return BN_ERR_INVALID;
        for (size_t i = ep_off; i < len; i++) {
            if (raw[i] < '0' || raw[i] > '9') return BN_ERR_INVALID;
            sci_exp = sci_exp * 10 + (raw[i] - '0');
            if (sci_exp > 10000) return BN_ERR_OVERFLOW;
        }
        sci_exp *= esign;
    }

    const char *dot = memchr(raw, '.', mant_len);
    size_t int_len = dot ? (size_t)(dot - raw) : mant_len;
    size_t frac_len = dot ? (mant_len - int_len - 1U) : 0U;
    if (int_len + frac_len > 256U || int_len + frac_len == 0U) return BN_ERR_OVERFLOW;

    char digits[260];
    memcpy(digits, raw, int_len);
    if (dot && frac_len > 0U) {
        memcpy(digits + int_len, dot + 1, frac_len);
    }

    BigInt n, ten, d;
    BnStatus st = bn_from_dec_str(&n, digits, int_len + frac_len);
    if (st != BN_OK) return st;
    if (bn_is_zero(&n)) {
        rat_zero(out);
        return BN_OK;
    }

    int64_t net_exp = sci_exp - (int64_t)frac_len;
    if (net_exp > 6000 || net_exp < -6000) return BN_ERR_OVERFLOW;

    bn_from_u64(&ten, 10ULL);
    if (net_exp >= 0) {
        BigInt scale;
        st = bn_pow_u32(&scale, &ten, (uint32_t)net_exp);
        if (st != BN_OK) return st;
        st = bn_mul(&n, &n, &scale);
        if (st != BN_OK) return st;
        bn_from_u64(&d, 1ULL);
    } else {
        st = bn_pow_u32(&d, &ten, (uint32_t)(-net_exp));
        if (st != BN_OK) return st;
    }
    return rat_make(out, &n, &d);
}

BnStatus rat_from_double(BigRat *out, double x, int *ok_finite) {
    if (!isfinite(x)) {
        if (ok_finite) *ok_finite = 0;
        return BN_OK;
    }
    if (ok_finite) *ok_finite = 1;
    if (x == 0.0) {
        rat_zero(out);
        return BN_OK;
    }

    uint64_t bits = 0ULL;
    memcpy(&bits, &x, sizeof(bits));
    int sign = ((bits >> 63) & 1ULL) ? -1 : 1;
    int exp_bits = (int)((bits >> 52) & 0x7FFULL);
    uint64_t frac_bits = bits & ((1ULL << 52) - 1ULL);

    uint64_t mant;
    int exp;
    if (exp_bits == 0) {
        mant = frac_bits;
        exp = 1 - 1023 - 52;
    } else {
        mant = (1ULL << 52) | frac_bits;
        exp = exp_bits - 1023 - 52;
    }

    BigInt num, den;
    bn_from_u64(&num, mant);
    num.sign = sign;
    bn_from_u64(&den, 1ULL);

    if (exp >= 0) {
        BnStatus st = bn_lshift_bits(&num, (size_t)exp);
        if (st != BN_OK) return st;
    } else {
        BnStatus st = bn_lshift_bits(&den, (size_t)(-exp));
        if (st != BN_OK) return st;
    }
    return rat_make(out, &num, &den);
}

int rat_equal(const BigRat *a, const BigRat *b) {
    return bn_cmp(&a->num, &b->num) == 0 && bn_cmp(&a->den, &b->den) == 0;
}

int rat_cmp(const BigRat *a, const BigRat *b) {
    BigRat diff;
    if (rat_sub(&diff, a, b) == BN_OK) {
        return diff.num.sign;
    }
    double da = rat_to_double(a);
    double db = rat_to_double(b);
    return (da > db) ? 1 : (da < db ? -1 : 0);
}

double rat_to_double(const BigRat *r) {
    if (bn_is_zero(&r->num)) return 0.0;

    size_t bn_n = bn_bit_length(&r->num);
    size_t bn_d = bn_bit_length(&r->den);
    if (bn_n <= 53U && bn_d <= 53U) {
        uint64_t n64 = r->num.limbs[0] | (r->num.len > 1 ? ((uint64_t)r->num.limbs[1] << 32) : 0ULL);
        uint64_t d64 = r->den.limbs[0] | (r->den.len > 1 ? ((uint64_t)r->den.limbs[1] << 32) : 0ULL);
        double res = (double)n64 / (double)d64;
        return r->num.sign < 0 ? -res : res;
    }

    int exp_diff = (int)bn_n - (int)bn_d;
    BigInt abs_n = r->num;
    BigInt abs_d = r->den;
    abs_n.sign = 1;
    abs_d.sign = 1;

    int shift = 54 - exp_diff;
    if (shift > 0) {
        if (bn_lshift_bits(&abs_n, (size_t)shift) != BN_OK) {
            return r->num.sign < 0 ? -HUGE_VAL : HUGE_VAL;
        }
    } else if (shift < 0) {
        if (bn_lshift_bits(&abs_d, (size_t)(-shift)) != BN_OK) {
            return 0.0;
        }
    }

    BigInt q, rem;
    if (bn_divmod(&q, &rem, &abs_n, &abs_d) != BN_OK) {
        return NAN;
    }

    size_t q_bits = bn_bit_length(&q);
    int adjust_exp = 0;
    if (q_bits > 54U) {
        int extra = (int)(q_bits - 54U);
        int sticky = !bn_is_zero(&rem);
        for (int i = 0; i < extra - 1; i++) {
            if (q.limbs[0] & 1U) sticky = 1;
            bn_rshift_bits(&q, 1U);
        }
        int guard = (int)(q.limbs[0] & 1U);
        bn_rshift_bits(&q, 1U);
        uint64_t sig = q.limbs[0] | (q.len > 1 ? ((uint64_t)q.limbs[1] << 32) : 0ULL);
        if (guard && (sticky || (sig & 1ULL))) {
            sig++;
        }
        adjust_exp = extra - shift;
        double val = c_ldexp((double)sig, adjust_exp);
        return r->num.sign < 0 ? -val : val;
    }

    uint64_t q64 = q.limbs[0] | (q.len > 1 ? ((uint64_t)q.limbs[1] << 32) : 0ULL);
    if (q_bits == 54U) {
        int guard = (int)(q64 & 1ULL);
        int sticky = !bn_is_zero(&rem);
        uint64_t sig = q64 >> 1;
        if (guard && (sticky || (sig & 1ULL))) {
            sig++;
        }
        double val = c_ldexp((double)sig, 1 - shift);
        return r->num.sign < 0 ? -val : val;
    }

    double val = c_ldexp((double)q64, -shift);
    return r->num.sign < 0 ? -val : val;
}

long double rat_to_ldouble(const BigRat *r) {
    if (bn_is_zero(&r->num)) return 0.0L;
    size_t bn_n = bn_bit_length(&r->num);
    size_t bn_d = bn_bit_length(&r->den);
    if (bn_n <= 64U && bn_d <= 64U) {
        uint64_t n64 = r->num.limbs[0] | (r->num.len > 1 ? ((uint64_t)r->num.limbs[1] << 32) : 0ULL);
        uint64_t d64 = r->den.limbs[0] | (r->den.len > 1 ? ((uint64_t)r->den.limbs[1] << 32) : 0ULL);
        long double res = (long double)n64 / (long double)d64;
        return r->num.sign < 0 ? -res : res;
    }
    int exp_diff = (int)bn_n - (int)bn_d;
    BigInt abs_n = r->num;
    BigInt abs_d = r->den;
    abs_n.sign = 1;
    abs_d.sign = 1;
    int shift = 65 - exp_diff;
    if (shift > 0) {
        if (bn_lshift_bits(&abs_n, (size_t)shift) != BN_OK) {
            return r->num.sign < 0 ? -HUGE_VALL : HUGE_VALL;
        }
    } else if (shift < 0) {
        if (bn_lshift_bits(&abs_d, (size_t)(-shift)) != BN_OK) return 0.0L;
    }
    BigInt q, rem;
    if (bn_divmod(&q, &rem, &abs_n, &abs_d) != BN_OK) return NAN;
    int extra_shift = -shift;
    while (bn_bit_length(&q) > 64U) {
        bn_rshift_bits(&q, 1U);
        extra_shift++;
    }
    uint64_t sig = q.limbs[0] | (q.len > 1 ? ((uint64_t)q.limbs[1] << 32) : 0ULL);
    long double val = c_ldexpl((long double)sig, extra_shift);
    return r->num.sign < 0 ? -val : val;
}

BnStatus rat_neg(BigRat *out, const BigRat *a) {
    *out = *a;
    bn_neg(&out->num);
    return BN_OK;
}

BnStatus rat_abs(BigRat *out, const BigRat *a) {
    *out = *a;
    if (!bn_is_zero(&out->num)) out->num.sign = 1;
    return BN_OK;
}

BnStatus rat_sign(BigRat *out, const BigRat *a) {
    return rat_from_i64(out, (int64_t)a->num.sign, 1);
}

BnStatus rat_add(BigRat *out, const BigRat *a, const BigRat *b) {
    BigInt t1, t2, num, den;
    BnStatus st = bn_mul(&t1, &a->num, &b->den);
    if (st != BN_OK) return st;
    st = bn_mul(&t2, &b->num, &a->den);
    if (st != BN_OK) return st;
    st = bn_add(&num, &t1, &t2);
    if (st != BN_OK) return st;
    st = bn_mul(&den, &a->den, &b->den);
    if (st != BN_OK) return st;
    return rat_make(out, &num, &den);
}

BnStatus rat_sub(BigRat *out, const BigRat *a, const BigRat *b) {
    BigInt t1, t2, num, den;
    BnStatus st = bn_mul(&t1, &a->num, &b->den);
    if (st != BN_OK) return st;
    st = bn_mul(&t2, &b->num, &a->den);
    if (st != BN_OK) return st;
    st = bn_sub(&num, &t1, &t2);
    if (st != BN_OK) return st;
    st = bn_mul(&den, &a->den, &b->den);
    if (st != BN_OK) return st;
    return rat_make(out, &num, &den);
}

BnStatus rat_mul(BigRat *out, const BigRat *a, const BigRat *b) {
    BigInt num, den;
    BnStatus st = bn_mul(&num, &a->num, &b->num);
    if (st != BN_OK) return st;
    st = bn_mul(&den, &a->den, &b->den);
    if (st != BN_OK) return st;
    return rat_make(out, &num, &den);
}

BnStatus rat_div(BigRat *out, const BigRat *a, const BigRat *b) {
    if (bn_is_zero(&b->num)) return BN_ERR_DIV_ZERO;
    BigInt num, den;
    BnStatus st = bn_mul(&num, &a->num, &b->den);
    if (st != BN_OK) return st;
    st = bn_mul(&den, &a->den, &b->num);
    if (st != BN_OK) return st;
    return rat_make(out, &num, &den);
}

BnStatus rat_mod(BigRat *out, const BigRat *a, const BigRat *b) {
    if (bn_is_zero(&b->num)) return BN_ERR_DIV_ZERO;
    BigInt lhs, rhs, q;
    BnStatus st = bn_mul(&lhs, &a->num, &b->den);
    if (st != BN_OK) return st;
    st = bn_mul(&rhs, &a->den, &b->num);
    if (st != BN_OK) return st;
    st = bn_floor_div(&q, &lhs, &rhs);
    if (st != BN_OK) return st;

    BigInt q_num;
    st = bn_mul(&q_num, &b->num, &q);
    if (st != BN_OK) return st;

    BigRat prod;
    st = rat_make(&prod, &q_num, &b->den);
    if (st != BN_OK) return st;
    return rat_sub(out, a, &prod);
}

BnStatus rat_pow(BigRat *out, const BigRat *base, const BigRat *exp, int *err_kind) {
    if (err_kind) *err_kind = 0;
    if (!rat_is_int(exp)) {
        if (err_kind) *err_kind = 1; /* fractional exponent */
        return BN_ERR_INVALID;
    }
    if (bn_is_zero(&exp->num)) {
        return rat_from_i64(out, 1, 1);
    }
    if (exp->num.len > 1 || exp->num.limbs[0] > 4096U) {
        if (err_kind) *err_kind = 3; /* |exp| > 4096 */
        return BN_ERR_OVERFLOW;
    }

    uint32_t e = exp->num.limbs[0];
    BigRat eff_base = *base;
    if (exp->num.sign < 0) {
        if (bn_is_zero(&base->num)) {
            return BN_ERR_DIV_ZERO; /* 0^(-n) is Fail-Closed blocked */
        }
        BnStatus st = rat_make(&eff_base, &base->den, &base->num);
        if (st != BN_OK) return st;
    }

    if (bn_is_zero(&eff_base.num)) {
        rat_zero(out);
        return BN_OK;
    }

    size_t b_max = bn_bit_length(&eff_base.num);
    size_t d_bits = bn_bit_length(&eff_base.den);
    if (d_bits > b_max) b_max = d_bits;
    if (b_max > 1U && (uint64_t)(b_max - 1U) * (uint64_t)e > (uint64_t)BN_MAX_BITS) {
        if (err_kind) *err_kind = 4;
        return BN_ERR_OVERFLOW;
    }

    BigInt rn, rd;
    BnStatus st = bn_pow_u32(&rn, &eff_base.num, e);
    if (st != BN_OK) return st;
    st = bn_pow_u32(&rd, &eff_base.den, e);
    if (st != BN_OK) return st;
    return rat_make(out, &rn, &rd);
}

BnStatus rat_sqrt_exact(BigRat *out, const BigRat *a, int *is_perfect_square) {
    if (is_perfect_square) *is_perfect_square = 0;
    if (a->num.sign < 0) return BN_ERR_INVALID;
    if (bn_is_zero(&a->num)) {
        rat_zero(out);
        if (is_perfect_square) *is_perfect_square = 1;
        return BN_OK;
    }
    BigInt rn, rd;
    int ok_n = 0, ok_d = 0;
    BnStatus st = bn_isqrt_exact(&rn, &a->num, &ok_n);
    if (st != BN_OK) return st;
    if (!ok_n) return BN_OK;
    st = bn_isqrt_exact(&rd, &a->den, &ok_d);
    if (st != BN_OK) return st;
    if (!ok_d) return BN_OK;
    st = rat_make(out, &rn, &rd);
    if (st != BN_OK) return st;
    if (is_perfect_square) *is_perfect_square = 1;
    return BN_OK;
}

BnStatus rat_floor(BigRat *out, const BigRat *a) {
    if (rat_is_int(a)) {
        *out = *a;
        return BN_OK;
    }
    BigInt q, one;
    BnStatus st = bn_floor_div(&q, &a->num, &a->den);
    if (st != BN_OK) return st;
    bn_from_u64(&one, 1ULL);
    return rat_make(out, &q, &one);
}

BnStatus rat_ceil(BigRat *out, const BigRat *a) {
    BigRat neg_a, fl;
    rat_neg(&neg_a, a);
    BnStatus st = rat_floor(&fl, &neg_a);
    if (st != BN_OK) return st;
    return rat_neg(out, &fl);
}

BnStatus rat_trunc(BigRat *out, const BigRat *a) {
    if (rat_is_int(a)) {
        *out = *a;
        return BN_OK;
    }
    BigInt q, one;
    BnStatus st = bn_divmod(&q, NULL, &a->num, &a->den);
    if (st != BN_OK) return st;
    bn_from_u64(&one, 1ULL);
    return rat_make(out, &q, &one);
}

BnStatus rat_round(BigRat *out, const BigRat *a) {
    BigRat half;
    BnStatus st = rat_from_i64(&half, 1, 2);
    if (st != BN_OK) return st;
    if (a->num.sign >= 0) {
        BigRat tmp;
        st = rat_add(&tmp, a, &half);
        if (st != BN_OK) return st;
        return rat_floor(out, &tmp);
    } else {
        BigRat tmp;
        st = rat_sub(&tmp, a, &half);
        if (st != BN_OK) return st;
        return rat_ceil(out, &tmp);
    }
}

BnStatus rat_gcd(BigRat *out, const BigRat *a, const BigRat *b) {
    if (!rat_is_int(a) || !rat_is_int(b)) return BN_ERR_INVALID;
    BigInt g, one;
    BnStatus st = bn_gcd(&g, &a->num, &b->num);
    if (st != BN_OK) return st;
    bn_from_u64(&one, 1ULL);
    return rat_make(out, &g, &one);
}

BnStatus rat_lcm(BigRat *out, const BigRat *a, const BigRat *b) {
    if (!rat_is_int(a) || !rat_is_int(b)) return BN_ERR_INVALID;
    if (bn_is_zero(&a->num) || bn_is_zero(&b->num)) {
        rat_zero(out);
        return BN_OK;
    }
    BigInt g, q, prod, one;
    BnStatus st = bn_gcd(&g, &a->num, &b->num);
    if (st != BN_OK) return st;
    st = bn_divmod(&q, NULL, &a->num, &g);
    if (st != BN_OK) return st;
    st = bn_mul(&prod, &q, &b->num);
    if (st != BN_OK) return st;
    prod.sign = 1;
    bn_from_u64(&one, 1ULL);
    return rat_make(out, &prod, &one);
}

BnStatus rat_fact(BigRat *out, const BigRat *a, int *err_kind) {
    if (err_kind) *err_kind = 0;
    if (!rat_is_int(a) || a->num.sign < 0) {
        if (err_kind) *err_kind = 1;
        return BN_ERR_INVALID;
    }
    int64_t n = 0;
    if (rat_to_i64_exact(a, &n) != BN_OK || n > 1000) {
        if (err_kind) *err_kind = 2;
        return BN_ERR_OVERFLOW;
    }
    BigInt res, one;
    bn_from_u64(&res, 1ULL);
    for (uint32_t i = 2U; i <= (uint32_t)n; i++) {
        BnStatus st = bn_mul_u32(&res, &res, i);
        if (st != BN_OK) return st;
        if (bn_bit_length(&res) > BN_MAX_BITS) return BN_ERR_OVERFLOW;
    }
    bn_from_u64(&one, 1ULL);
    return rat_make(out, &res, &one);
}

BnStatus rat_ncr(BigRat *out, const BigRat *n_r, const BigRat *k_r, int *err_kind) {
    if (err_kind) *err_kind = 0;
    if (!rat_is_int(n_r) || !rat_is_int(k_r) || n_r->num.sign < 0 || k_r->num.sign < 0) {
        if (err_kind) *err_kind = 1;
        return BN_ERR_INVALID;
    }
    int64_t n = 0, k = 0;
    if (rat_to_i64_exact(n_r, &n) != BN_OK || rat_to_i64_exact(k_r, &k) != BN_OK || n > 1000 || k > 1000) {
        if (err_kind) *err_kind = 2;
        return BN_ERR_OVERFLOW;
    }
    if (k > n) {
        rat_zero(out);
        return BN_OK;
    }
    if (k > n - k) k = n - k;
    BigInt res, one;
    bn_from_u64(&res, 1ULL);
    for (int64_t i = 1; i <= k; i++) {
        BnStatus st = bn_mul_u32(&res, &res, (uint32_t)(n - k + i));
        if (st != BN_OK) return st;
        uint32_t rem = 0U;
        st = bn_divmod_u32_abs(&res, &rem, &res, (uint32_t)i);
        if (st != BN_OK) return st;
    }
    bn_from_u64(&one, 1ULL);
    return rat_make(out, &res, &one);
}

BnStatus rat_npr(BigRat *out, const BigRat *n_r, const BigRat *k_r, int *err_kind) {
    if (err_kind) *err_kind = 0;
    if (!rat_is_int(n_r) || !rat_is_int(k_r) || n_r->num.sign < 0 || k_r->num.sign < 0) {
        if (err_kind) *err_kind = 1;
        return BN_ERR_INVALID;
    }
    int64_t n = 0, k = 0;
    if (rat_to_i64_exact(n_r, &n) != BN_OK || rat_to_i64_exact(k_r, &k) != BN_OK || n > 1000 || k > 1000) {
        if (err_kind) *err_kind = 2;
        return BN_ERR_OVERFLOW;
    }
    if (k > n) {
        rat_zero(out);
        return BN_OK;
    }
    BigInt res, one;
    bn_from_u64(&res, 1ULL);
    for (int64_t i = 0; i < k; i++) {
        BnStatus st = bn_mul_u32(&res, &res, (uint32_t)(n - i));
        if (st != BN_OK) return st;
        if (bn_bit_length(&res) > BN_MAX_BITS) return BN_ERR_OVERFLOW;
    }
    bn_from_u64(&one, 1ULL);
    return rat_make(out, &res, &one);
}

BnStatus rat_pct(BigRat *out, const BigRat *a) {
    BigRat hundred;
    BnStatus st = rat_from_i64(&hundred, 100, 1);
    if (st != BN_OK) return st;
    return rat_div(out, a, &hundred);
}

BnStatus rat_to_frac_str(const BigRat *r, char *buf, size_t cap) {
    if (r->den.len == 1 && r->den.limbs[0] == 1U) {
        return bn_to_dec_str(&r->num, buf, cap);
    }
    char nbuf[7000];
    char dbuf[7000];
    BnStatus st = bn_to_dec_str(&r->num, nbuf, sizeof(nbuf));
    if (st != BN_OK) return st;
    st = bn_to_dec_str(&r->den, dbuf, sizeof(dbuf));
    if (st != BN_OK) return st;
    int written = snprintf(buf, cap, "%s/%s", nbuf, dbuf);
    if (written < 0 || (size_t)written >= cap) return BN_ERR_OVERFLOW;
    return BN_OK;
}

BnStatus rat_to_decimal_info(const BigRat *r, size_t max_places, RatDecimalInfo *info) {
    memset(info, 0, sizeof(*info));
    size_t places_limit = max_places > 0 ? max_places : BRAT_DEC_PLACES;

    BigInt abs_num = r->num;
    abs_num.sign = abs_num.sign == 0 ? 0 : 1;

    BigInt int_part, rem;
    BnStatus st = bn_divmod(&int_part, &rem, &abs_num, &r->den);
    if (st != BN_OK) return st;

    char int_str[7000];
    st = bn_to_dec_str(&int_part, int_str, sizeof(int_str));
    if (st != BN_OK) return st;

    size_t pos = 0;
    if (r->num.sign < 0) {
        info->text[pos++] = '-';
    }
    size_t ilen = strlen(int_str);
    if (pos + ilen + 4 >= sizeof(info->text)) return BN_ERR_OVERFLOW;
    memcpy(info->text + pos, int_str, ilen);
    pos += ilen;

    if (bn_is_zero(&rem)) {
        info->text[pos] = '\0';
        info->terminating = 1;
        info->truncated = 0;
        return BN_OK;
    }

    BigInt d = r->den;
    size_t twos = 0;
    size_t fives = 0;
    for (;;) {
        uint32_t r2 = 0U;
        BigInt q2;
        if (bn_divmod_u32_abs(&q2, &r2, &d, 2U) != BN_OK || r2 != 0U) break;
        d = q2;
        twos++;
    }
    for (;;) {
        uint32_t r5 = 0U;
        BigInt q5;
        if (bn_divmod_u32_abs(&q5, &r5, &d, 5U) != BN_OK || r5 != 0U) break;
        d = q5;
        fives++;
    }

    int terminating = (d.len == 1 && d.limbs[0] == 1U);
    size_t exact_places = twos > fives ? twos : fives;
    size_t target_places = terminating
        ? (exact_places < BRAT_TERM_MAX ? exact_places : BRAT_TERM_MAX)
        : places_limit;

    info->text[pos++] = '.';
    for (size_t i = 0; i < target_places; i++) {
        st = bn_mul_u32(&rem, &rem, 10U);
        if (st != BN_OK) return st;
        BigInt digit, next_rem;
        st = bn_divmod(&digit, &next_rem, &rem, &r->den);
        if (st != BN_OK) return st;
        uint32_t dig = bn_is_zero(&digit) ? 0U : digit.limbs[0];
        if (pos + 5 >= sizeof(info->text)) return BN_ERR_OVERFLOW;
        info->text[pos++] = (char)('0' + dig);
        rem = next_rem;
        if (bn_is_zero(&rem)) break;
    }

    int truncated = !bn_is_zero(&rem);
    if (truncated) {
        memcpy(info->text + pos, "...", 3);
        pos += 3;
    }
    info->text[pos] = '\0';
    info->terminating = terminating;
    info->truncated = truncated;
    return BN_OK;
}
