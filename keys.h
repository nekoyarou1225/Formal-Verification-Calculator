/*
 * SPDX-License-Identifier: MIT
 * Copyright (c) 2026 neko
 * 本ソフトウェアは現状のまま(AS IS)提供され、いかなる保証もありません。
 * 利用は自己責任で、作者(neko)は、法的に有効な範囲で、利用により生じた損害について責任を負いません。
 * 既知の制限は今後のアップデートで修正・改善する予定ですが、確約ではありません。
 */
#ifndef KEYS_H
#define KEYS_H

#include "session.h"
#include <stddef.h>

typedef enum {
    KEY_GROUP_BASIC = 0,
    KEY_GROUP_SCI   = 1,
    KEY_GROUP_MEM   = 2
} KeyGroup;

typedef enum {
    KEY_STYLE_NUM = 0,
    KEY_STYLE_OP,
    KEY_STYLE_DANGER,
    KEY_STYLE_ACCENT,
    KEY_STYLE_SCI
} KeyStyle;

typedef struct {
    const char *id;
    KeyGroup group;
    KeyStyle style;
    const char *label_norm;
    const char *k_norm;
    const char *insert_norm;
    const char *label_2nd;
    const char *k_2nd;
    const char *insert_2nd;
    const char *aria_label;
} KeyDef;

const KeyDef *keys_table(size_t *out_count);
const KeyDef *keys_find_by_k(const char *k_val, int second_mode);
int keys_is_allowed_k(const char *k_val);
void keys_apply_backspace(char *expr);

/* Renders static public HTML5+CSS3 panel (--emit-panel <URL>), zero JS */
void keys_render_panel_html(const char *post_url, StrBuf *html);

/* Renders full SSR Calculator + 6-tab Formal Inspector page, zero JS */
void keys_render_ssr_page(const CalcSession *sess, const SessionStore *store,
                          const char *active_tab, const char *notice_msg,
                          StrBuf *html);

/* Renders read-only Zero-JS /diag real-time engine & OS diagnostic page */
void keys_render_diag_page(const SessionStore *store, int refresh_sec,
                           int invalid_refresh, StrBuf *html);

#endif /* KEYS_H */
