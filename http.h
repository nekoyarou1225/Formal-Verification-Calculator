/*
 * SPDX-License-Identifier: MIT
 * Copyright (c) 2026 neko
 * 本ソフトウェアは現状のまま(AS IS)提供され、いかなる保証もありません。
 * 利用は自己責任で、作者(neko)は、法的に有効な範囲で、利用により生じた損害について責任を負いません。
 * 既知の制限は今後のアップデートで修正・改善する予定ですが、確約ではありません。
 */
#ifndef HTTP_H
#define HTTP_H

#include "session.h"
#include <stddef.h>
#include <stdint.h>

#define HTTP_MAX_HDR_BYTES          8192
#define HTTP_MAX_REQLINE_LEN        2048
#define HTTP_MAX_BODY_BYTES         8192
#define HTTP_MAX_CONNS              256
#define HTTP_MAX_CONNS_PER_IP       16
#define HTTP_MAX_UNPARSED_CONNS     64
#define HTTP_MAX_PROXY_CONNS        192
#define HTTP_MAX_PROXY_UNPARSED     32
#define HTTP_DEADLINE_MS            5000L
#define HTTP_RATE_SLOTS             512
#define HTTP_RATE_CAP               40
#define HTTP_RATE_REFILL_PS         20
#define HTTP_RATE_EXPIRE_MS         30000L
#define HTTP_RATE_PENALTY_HOLD_MS   60000L
#define HTTP_RATE_PREFIX_BUCKETS    256
#define HTTP_RATE_PREFIX_CAP        80
#define HTTP_RATE_PREFIX_REFILL_PS  30
#define HTTP_RATE_OVERFLOW_CAP      8
#define HTTP_RATE_OVERFLOW_REFILL_PS 4
#define HTTP_RATE_GLOBAL_CAP        600
#define HTTP_RATE_GLOBAL_REFILL_PS  250

typedef enum {
    XFF_STATE_NONE = 0,         /* Direct connection (not from trusted proxy) */
    XFF_STATE_PENDING,          /* From trusted proxy, headers not parsed yet */
    XFF_STATE_RESOLVED_CLIENT,  /* Trusted proxy + valid X-Forwarded-For */
    XFF_STATE_PROXY_DIRECT,     /* Trusted proxy without X-Forwarded-For header */
    XFF_STATE_REJECTED          /* Invalid X-Forwarded-For rejected */
} XffState;

typedef struct {
    int initialized;
    double tokens;
    long last_ms;
} HttpTokenBucket;

typedef struct {
    uint32_t ip_be;
    int in_use;
    double tokens;
    long last_ms;
    long throttled_until_ms;
    uint64_t lru_tick;
} HttpRateSlot;

typedef struct {
    HttpRateSlot slots[HTTP_RATE_SLOTS];
    HttpTokenBucket prefix_buckets[HTTP_RATE_PREFIX_BUCKETS];
    HttpTokenBucket overflow_bucket;
    HttpTokenBucket global_bucket;
    uint64_t tick;
} HttpRateTable;

typedef struct {
    int status_code;
    const char *status_text;
    const char *content_type;
    char disposition_filename[64];
    StrBuf body;
} HttpResponse;

void http_rate_init(HttpRateTable *rt);
int http_rate_allow(HttpRateTable *rt, uint32_t ip_be, long now_ms);

/* Strict HTTP/1.1 header inspector.
 * Returns:
 *   0  = need more header bytes
 *   1  = headers valid (sets out_hdr_len, out_content_len, optional out_client_ip_be, optional out_xff_state)
 *  -1  = 400 Bad Request
 *  -2  = 413 Payload Too Large / Headers Too Large
 *  -3  = 414 URI Too Long
 *  -4  = 415 Unsupported Media Type
 */
int http_inspect_headers_xff(const char *buf, size_t len, uint32_t peer_ip_be,
                             int has_trusted_proxy, uint32_t trusted_proxy_be,
                             size_t *out_hdr_len, long *out_content_len,
                             uint32_t *out_client_ip_be, XffState *out_xff_state);

int http_inspect_headers_ex(const char *buf, size_t len, uint32_t peer_ip_be,
                            int has_trusted_proxy, uint32_t trusted_proxy_be,
                            size_t *out_hdr_len, long *out_content_len,
                            uint32_t *out_client_ip_be);

/* Convenience wrapper (no trusted proxy) */
int http_inspect_headers(const char *buf, size_t len, size_t *out_hdr_len, long *out_content_len);

/* Handles a complete HTTP request buffer and builds HttpResponse (caller calls sb_free(&resp->body)) */
void http_handle_request(SessionStore *store, const char *req_buf, size_t req_len,
                         size_t hdr_len, time_t now, HttpResponse *resp);

/* Starts non-blocking poll() HTTP/1.1 server on bind_ip:port */
int http_serve_cfg(SessionStore *store, const char *bind_ip, int port,
                   const char *trusted_proxy_ip, long timeout_ms);
int http_serve_ex(SessionStore *store, const char *bind_ip, int port, const char *trusted_proxy_ip);
int http_serve(SessionStore *store, const char *bind_ip, int port);

/* Standalone connection-table policy helper (exposed for deterministic self-testing) */
typedef struct {
    int in_use;
    int from_proxy;
    int hdr_parsed;
    int rejected;
    uint32_t peer_ip_be;
    uint32_t client_ip_be;
} HttpConnTrackEntry;

int http_policy_can_accept(const HttpConnTrackEntry *entries, size_t cap,
                           uint32_t peer_ip_be, int from_proxy, size_t *out_free_idx);
int http_policy_can_admit_client(const HttpConnTrackEntry *entries, size_t cap,
                                 size_t self_idx, uint32_t client_ip_be, int from_proxy);

#endif /* HTTP_H */
