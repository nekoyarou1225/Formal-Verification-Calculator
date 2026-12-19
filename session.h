/*
 * SPDX-License-Identifier: MIT
 * Copyright (c) 2026 neko
 * 本ソフトウェアは現状のまま(AS IS)提供され、いかなる保証もありません。
 * 利用は自己責任で、作者(neko)は、法的に有効な範囲で、利用により生じた損害について責任を負いません。
 * 既知の制限は今後のアップデートで修正・改善する予定ですが、確約ではありません。
 */
#ifndef SESSION_H
#define SESSION_H

#include "calc.h"
#include <stddef.h>
#include <stdint.h>
#include <time.h>

#define SESSION_TOKEN_LEN   32
#define SESSION_MAX_COUNT   1000
#define SESSION_TTL_SEC     1800
#define SESSION_HISTORY_MAX 20
#define AUDIT_MAX_ENTRIES   1000
#define AUDIT_FILE_MAX_BYTES (16U * 1024U * 1024U)
#define GENESIS_HASH        "0000000000000000000000000000000000000000000000000000000000000000"

/* Streaming SHA-256 context (FIPS 180-4 over x86-64 sha256_compress) */
typedef struct {
    uint32_t state[8];
    uint8_t buf[64];
    size_t buf_len;
    uint64_t total_bytes;
    int overflow;
    int error;
} FvSha256Ctx;

int fv_sha256_init(FvSha256Ctx *ctx);
int fv_sha256_update(FvSha256Ctx *ctx, const uint8_t *data, size_t len);
int fv_sha256_final(FvSha256Ctx *ctx, uint8_t out_hash[32]);
void fv_sha256_ctx_zero(FvSha256Ctx *ctx);

/* Fail-closed SHA-256 & HMAC-SHA256 wrappers (return 1 on success, 0 on error) */
int fv_sha256_raw(const uint8_t *data, size_t len, uint8_t out_hash[32]);
int fv_sha256_hex(const uint8_t *data, size_t len, char out_hex[65]);
int fv_hmac_sha256_hex(const uint8_t *key, size_t key_len,
                       const uint8_t *data, size_t len, char out_hex[65]);
int fv_ct_hex_equal(const char *a, const char *b);
int fv_verify_sha256_nist_vectors(int *ok_empty, int *ok_abc);
int fv_verify_hmac_sha256_rfc4231_all(int out_cases[7]);
int fv_verify_hmac_sha256_rfc4231_vectors(int *ok_tc1, int *ok_tc2);

typedef enum {
    AUDIT_KEY_NONE = 0,     /* --audit-key not provided (KEY_MISSING) */
    AUDIT_KEY_VALID = 1,    /* Key verified & loaded */
    AUDIT_KEY_INVALID = 2   /* Key file validation failed (KEY_INVALID) */
} AuditKeyState;

typedef enum {
    AUDIT_MEMORY_ONLY = 0,
    AUDIT_PENDING = 1,
    AUDIT_DURABLE = 2,
    AUDIT_WRITE_FAILED = 3,
    AUDIT_PARTIAL_WRITE = 4,
    AUDIT_FSYNC_FAILED = 5,
    AUDIT_BLOCKED = 6
} AuditPersistState;

typedef enum {
    VERIFY_NOT_EXECUTED = 0,
    VERIFY_VALID = 1,
    VERIFY_INVALID = 2,
    VERIFY_RESOURCE_ERROR = 3,
    VERIFY_CRYPTO_ERROR = 4,
    VERIFY_KEY_MISSING = 5
} AuditVerifyState;

typedef struct {
    size_t seq;
    char timestamp_iso[32];
    char expr[CALC_MAX_INPUT_LEN + 64];
    char *exact_result;
    char float_result[64];
    char status[32];
    char prev_hash[65];
    char hash[65];
    int has_hmac;
    char hmac[65];
} AuditEntry;

typedef struct {
    AuditEntry *entries;
    size_t count;
    size_t cap;
    size_t total_seq;
    char chain_anchor_hash[65];
    size_t chain_start_seq;

    int tamper_active;
    size_t tamper_index;
    char *tamper_orig_exact;

    int has_verified;
    int verify_ok;
    AuditVerifyState verify_state;
    int verify_failed;
    int verify_crypto_failed;
    int verify_resource_failed;
    int verify_missing_key;
    int verify_hash_mismatch;
    int verify_hmac_mismatch;
    int verify_sequence_mismatch;
    int verify_chain_mismatch;
    size_t *broken_seqs;
    size_t broken_count;
    char status_codes[224];
    char verify_banner[640];

    const uint8_t *hmac_key; /* borrowed from SessionStore (NULL if unkeyed) */
    size_t hmac_key_len;
    char session_hash[65];   /* sha256(sid) or GENESIS_HASH for standalone tests */
    int crypto_error;

    int persist_to_file;
    int file_write_blocked;
    int dir_fsync_ok;
    AuditPersistState persist_state;
    int audit_dir_fd; /* borrowed from SessionStore (-1 if memory-only) */
    char file_error_msg[160];
    char file_name[80]; /* <sha256(sid)>.log — never contains raw sid */
} AuditLog;

typedef struct {
    char expr[CALC_MAX_INPUT_LEN + 64];
    char result_summary[128];
    char status[32];
    int is_conversion;
    char conv_cat[16];
    char conv_val[64];
    char conv_from[16];
    char conv_to[16];
} HistoryItem;

/* Compact per-session evaluation cache (preserves full CalcResult precision/AST without 200KB fixed arrays) */
typedef struct {
    char expr[CALC_MAX_INPUT_LEN + 64];
    AngleMode angle_mode;
    DisplayFmt disp_fmt;
    int disp_prec;
    int is_conversion;
    char convert_summary[256];

    AstNode *nodes;
    int node_count;
    int root_idx;
    int has_ast;

    int has_exact;
    int used_measured_const;
    BigRat exact_rat;
    char *exact_frac;
    char *exact_dec_text;
    int exact_dec_terminating;
    int exact_dec_truncated;

    int ans_bound_has;
    int ans_bound_is_exact;
    BigRat ans_bound_rat;
    double ans_bound_float;

    int has_float;
    double float_val;
    long double ldbl_val;
    char float_str[64];
    char float_disp_str[64];
    char ldbl_str[64];

    char diff_str[64];
    char diff_note[256];
    uint64_t work_used;

    CalcStatus status;
    char block_reason[512];
    int error_pos;
    int error_len;

    char *ast_tree;
} CompactEval;

typedef struct {
    int in_use;
    char sid[SESSION_TOKEN_LEN + 1];
    time_t last_access;
    uint64_t lru_tick;

    char input_expr[512];
    CompactEval saved_eval;
    int has_eval;

    int has_ans;
    int ans_is_exact;
    BigRat ans_rat;
    double ans_float;
    long double ans_ldbl;

    int has_mem;
    int mem_is_exact;
    BigRat mem_rat;
    double mem_float;
    long double mem_ldbl;
    char mem_disp[64];

    AngleMode angle_mode;
    DisplayFmt disp_fmt;
    int disp_prec;
    int second_mode;

    char conv_cat[16];
    char conv_val[64];
    char conv_from[16];
    char conv_to[16];

    HistoryItem history[SESSION_HISTORY_MAX];
    size_t history_count;

    AuditLog audit;
} CalcSession;

typedef struct {
    CalcSession **slots;
    size_t capacity;
    size_t active_count;
    uint64_t tick_counter;
    char audit_dir[384];
    int audit_dir_fd;
    int audit_lock_fd;
    int audit_dir_in_use;
    char audit_init_error[256];
    int sha_empty_ok;
    int sha_abc_ok;
    int sha_self_ok;

    AuditKeyState key_state;
    uint8_t hmac_key[256];
    size_t hmac_key_len;
    int hmac_tc1_ok;
    int hmac_tc2_ok;
    int hmac_self_ok;
} SessionStore;

/* Audit API */
const char *audit_persist_state_name(AuditPersistState st);
const char *audit_verify_state_name(AuditVerifyState st);
void audit_init(AuditLog *log);
void audit_free(AuditLog *log);
void audit_set_hmac_key(AuditLog *log, const uint8_t *key, size_t key_len, const char *session_hash);
int audit_append(AuditLog *log, const CalcResult *res);
int audit_verify(AuditLog *log);
void audit_tamper(AuditLog *log);
void audit_restore(AuditLog *log);
int audit_format_export(const AuditLog *log, StrBuf *out);
int audit_load_verified_file(int dir_fd, const char *filename,
                             const uint8_t *hmac_key, size_t hmac_key_len,
                             AuditLog *out_log, char *err_buf, size_t err_cap);

/* Session Store API */
int session_store_init_ex(SessionStore *store, const char *audit_dir_opt, const char *audit_key_path_opt);
int session_store_init(SessionStore *store, const char *audit_dir_opt);
void session_store_free(SessionStore *store);
int session_is_valid_token_fmt(const char *sid);
CalcSession *session_lookup_or_create(SessionStore *store, const char *sid_opt, time_t now,
                                      int *out_created, int *out_invalid_sid);
void session_fill_eval_opts(const CalcSession *s, CalcEvalOpts *opts);
void session_fill_calc_result(const CalcSession *s, CalcResult *out);
void session_update_eval_display(CalcSession *s);
int session_record_eval(SessionStore *store, CalcSession *s, const CalcResult *res);
void session_memory_op(CalcSession *s, const char *op);

#ifdef FV_ENABLE_FAULT_INJECTION
typedef struct {
    int fail_alloc_at;       /* >0: fail when alloc_calls reaches this 1-based count */
    int alloc_calls;
    int fail_hmac;           /* 1: simulate HMAC calculation failure */
    int fail_sha256;         /* 1: simulate SHA-256 calculation failure */
    int fail_write_errno;    /* !=0: fail write() with this errno */
    int partial_write_bytes; /* >0: write at most this many bytes then fail with fail_write_errno */
    int eintr_write_once;    /* >0: inject EINTR N times on write() */
    int fail_fsync_errno;    /* !=0: fail fsync(file_fd) with this errno */
    int eintr_fsync_once;    /* >0: inject EINTR N times on fsync(file_fd) */
    int fail_dir_fsync_errno;/* !=0: fail fsync(dir_fd) with this errno */
    int fail_close_errno;    /* !=0: fail close(file_fd) with this errno */
    int fail_flock_errno;    /* !=0: fail flock(audit_lock_fd) with this errno */
} FvFaultConfig;

extern FvFaultConfig g_fv_fault;
void fv_fault_reset(void);
#endif

#endif /* SESSION_H */
