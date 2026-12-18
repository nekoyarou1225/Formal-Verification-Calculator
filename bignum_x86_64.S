.intel_syntax noprefix

/*
 * bignum_x86_64.S — Multi-precision unsigned 32-bit limb addition & subtraction
 *
 * System V AMD64 ABI レジスタ使用方針:
 *   - 呼び出し先保存レジスタ (rbx, rbp, r12..r15) は一切使用しないため push/pop 不要
 *   - 使用レジスタはすべて呼び出し元保存 (rax, rcx, rdx, rsi, rdi, r8, r9) のみ
 *
 * uint32_t bn_asm_add_limbs(uint32_t *dst, const uint32_t *a, const uint32_t *b, size_t len);
 *   rdi = dst, rsi = a, rdx = b, rcx = len -> returns carry out (0 or 1) in eax
 *
 * uint32_t bn_asm_sub_limbs(uint32_t *dst, const uint32_t *a, const uint32_t *b, size_t len);
 *   rdi = dst, rsi = a, rdx = b, rcx = len -> returns borrow out (0 or 1) in eax
 */

.text
.globl bn_asm_add_limbs
.type bn_asm_add_limbs, @function
bn_asm_add_limbs:
    xor eax, eax
    test rcx, rcx
    jz .Ladd_done
    xor r8, r8
.Ladd_loop:
    mov r9d, DWORD PTR [rsi + r8 * 4]
    adc r9d, DWORD PTR [rdx + r8 * 4]
    mov DWORD PTR [rdi + r8 * 4], r9d
    inc r8
    dec rcx
    jnz .Ladd_loop
    setc al
.Ladd_done:
    ret

.globl bn_asm_sub_limbs
.type bn_asm_sub_limbs, @function
bn_asm_sub_limbs:
    xor eax, eax
    test rcx, rcx
    jz .Lsub_done
    xor r8, r8
.Lsub_loop:
    mov r9d, DWORD PTR [rsi + r8 * 4]
    sbb r9d, DWORD PTR [rdx + r8 * 4]
    mov DWORD PTR [rdi + r8 * 4], r9d
    inc r8
    dec rcx
    jnz .Lsub_loop
    setc al
.Lsub_done:
    ret

.section .note.GNU-stack,"",@progbits
