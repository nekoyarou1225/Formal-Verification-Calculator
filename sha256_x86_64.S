.intel_syntax noprefix

/*
 * sha256_x86_64.S — FIPS 180-4 SHA-256 single-block compression in x86-64 (GNU as)
 * void sha256_compress(uint32_t state[8], const uint8_t block[64]);
 *
 * System V AMD64 ABI レジスタ使用方針:
 *   - 引数: rdi = state, rsi = block
 *   - 呼び出し先保存レジスタ (callee-saved): rbx, rbp, r12, r13, r14, r15 を先頭で push し、
 *     ret 直前で逆順に pop して完全に保存・復元する (r12d..r15d をワーキング変数 e..h に使用)
 *   - 呼び出し元保存レジスタ (caller-saved): rax, rcx, rdx, rsi, rdi(退避後再利用), r8..r11
 *   - ローカル作業領域: スタック上に W[0..63] (256 bytes) を確保して終了時に解放する
 */
/*
 * SPDX-License-Identifier: MIT
 * Copyright (c) 2026 neko
 * 本ソフトウェアは現状のまま(AS IS)提供され、いかなる保証もありません。
 * 利用は自己責任で、作者(neko)は、法的に有効な範囲で、利用により生じた損害について責任を負いません。
 * 既知の制限は今後のアップデートで修正・改善する予定ですが、確約ではありません。
 */

.section .rodata
.align 32
sha256_k:
    .long 0x428a2f98, 0x71374491, 0xb5c0fbcf, 0xe9b5dba5
    .long 0x3956c25b, 0x59f111f1, 0x923f82a4, 0xab1c5ed5
    .long 0xd807aa98, 0x12835b01, 0x243185be, 0x550c7dc3
    .long 0x72be5d74, 0x80deb1fe, 0x9bdc06a7, 0xc19bf174
    .long 0xe49b69c1, 0xefbe4786, 0x0fc19dc6, 0x240ca1cc
    .long 0x2de92c6f, 0x4a7484aa, 0x5cb0a9dc, 0x76f988da
    .long 0x983e5152, 0xa831c66d, 0xb00327c8, 0xbf597fc7
    .long 0xc6e00bf3, 0xd5a79147, 0x06ca6351, 0x14292967
    .long 0x27b70a85, 0x2e1b2138, 0x4d2c6dfc, 0x53380d13
    .long 0x650a7354, 0x766a0abb, 0x81c2c92e, 0x92722c85
    .long 0xa2bfe8a1, 0xa81a664b, 0xc24b8b70, 0xc76c51a3
    .long 0xd192e819, 0xd6990624, 0xf40e3585, 0x106aa070
    .long 0x19a4c116, 0x1e376c08, 0x2748774c, 0x34b0bcb5
    .long 0x391c0cb3, 0x4ed8aa4a, 0x5b9cca4f, 0x682e6ff3
    .long 0x748f82ee, 0x78a5636f, 0x84c87814, 0x8cc70208
    .long 0x90befffa, 0xa4506ceb, 0xbef9a3f7, 0xc67178f2

.text
.globl sha256_compress
.type sha256_compress, @function
sha256_compress:
    push rbx
    push rbp
    push r12
    push r13
    push r14
    push r15
    push rdi
    sub rsp, 256

    /* 1. Load 16 big-endian 32-bit words into W[0..15] on stack */
    xor rcx, rcx
.Lload_w:
    mov eax, DWORD PTR [rsi + rcx * 4]
    bswap eax
    mov DWORD PTR [rsp + rcx * 4], eax
    inc rcx
    cmp rcx, 16
    jb .Lload_w

    /* 2. Expand W[16..63] */
    mov rcx, 16
.Lexpand_w:
    mov eax, DWORD PTR [rsp + rcx * 4 - 60]
    mov edx, eax
    mov ebx, eax
    ror eax, 7
    ror edx, 18
    shr ebx, 3
    xor eax, edx
    xor eax, ebx        /* eax = sigma0(W[t-15]) */

    mov edx, DWORD PTR [rsp + rcx * 4 - 8]
    mov ebx, edx
    mov ebp, edx
    ror edx, 17
    ror ebx, 19
    shr ebp, 10
    xor edx, ebx
    xor edx, ebp        /* edx = sigma1(W[t-2]) */

    add eax, DWORD PTR [rsp + rcx * 4 - 64]
    add eax, DWORD PTR [rsp + rcx * 4 - 28]
    add eax, edx
    mov DWORD PTR [rsp + rcx * 4], eax

    inc rcx
    cmp rcx, 64
    jb .Lexpand_w

    /* 3. Load working state a..h into r8d..r15d */
    mov rax, QWORD PTR [rsp + 256]
    mov r8d,  DWORD PTR [rax + 0]
    mov r9d,  DWORD PTR [rax + 4]
    mov r10d, DWORD PTR [rax + 8]
    mov r11d, DWORD PTR [rax + 12]
    mov r12d, DWORD PTR [rax + 16]
    mov r13d, DWORD PTR [rax + 20]
    mov r14d, DWORD PTR [rax + 24]
    mov r15d, DWORD PTR [rax + 28]

    /* 4. Execute 64 compression rounds */
    lea rbx, [rip + sha256_k]
    xor rcx, rcx
.Lround_loop:
    /* S1 = rotr(e, 6) ^ rotr(e, 11) ^ rotr(e, 25) */
    mov eax, r12d
    mov edx, r12d
    mov esi, r12d
    ror eax, 6
    ror edx, 11
    ror esi, 25
    xor eax, edx
    xor eax, esi

    /* ch = (e & f) ^ (~e & g) */
    mov edx, r12d
    and edx, r13d
    mov esi, r12d
    not esi
    and esi, r14d
    xor edx, esi

    /* temp1 = h + S1 + ch + K[t] + W[t] */
    add eax, r15d
    add eax, edx
    add eax, DWORD PTR [rbx + rcx * 4]
    add eax, DWORD PTR [rsp + rcx * 4]

    /* S0 = rotr(a, 2) ^ rotr(a, 13) ^ rotr(a, 22) */
    mov edx, r8d
    mov esi, r8d
    mov edi, r8d
    ror edx, 2
    ror esi, 13
    ror edi, 22
    xor edx, esi
    xor edx, edi

    /* maj = (a & b) | (c & (a | b)) */
    mov esi, r8d
    and esi, r9d
    mov edi, r8d
    or  edi, r9d
    and edi, r10d
    or  esi, edi

    /* temp2 = S0 + maj */
    add edx, esi

    /* Shift working state */
    mov r15d, r14d
    mov r14d, r13d
    mov r13d, r12d
    mov r12d, r11d
    add r12d, eax
    mov r11d, r10d
    mov r10d, r9d
    mov r9d,  r8d
    mov r8d,  eax
    add r8d,  edx

    inc rcx
    cmp rcx, 64
    jb .Lround_loop

    /* 5. Add compressed chunk to current state */
    mov rax, QWORD PTR [rsp + 256]
    add DWORD PTR [rax + 0],  r8d
    add DWORD PTR [rax + 4],  r9d
    add DWORD PTR [rax + 8],  r10d
    add DWORD PTR [rax + 12], r11d
    add DWORD PTR [rax + 16], r12d
    add DWORD PTR [rax + 20], r13d
    add DWORD PTR [rax + 24], r14d
    add DWORD PTR [rax + 28], r15d

    add rsp, 264
    pop r15
    pop r14
    pop r13
    pop r12
    pop rbp
    pop rbx
    ret

.section .note.GNU-stack,"",@progbits
