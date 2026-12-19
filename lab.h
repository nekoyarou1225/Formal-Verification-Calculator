/*
 * SPDX-License-Identifier: MIT
 * Copyright (c) 2026 neko
 * 本ソフトウェアは現状のまま(AS IS)提供され、いかなる保証もありません。
 * 利用は自己責任で、作者(neko)は、法的に有効な範囲で、利用により生じた損害について責任を負いません。
 * 既知の制限は今後のアップデートで修正・改善する予定ですが、確約ではありません。
 */
#ifndef LAB_H
#define LAB_H

/* Executes the Round 15 Ultimate Mathematical Engine Laboratory (--lab).
 * Returns 0 if all verification assertions pass (blocked limit checks are expected
 * and recorded honestly), or 1 if any unexpected failure occurs. */
int run_lab_suite(void);

#endif /* LAB_H */
