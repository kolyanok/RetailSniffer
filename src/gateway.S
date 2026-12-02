/* SPDX-License-Identifier: MIT
 * Copyright (c) 2026 RetailSniffer contributors
 *
 * Entry observer gateways for macOS ARM64. The original function receives its
 * original arguments and return address through a tail call to its trampoline.
 * x16 is the ABI scratch register used by the entry detour and final branch.
 *
 * Stack layout passed to capture_registers:
 *   0x000..0x0f0  x0..x30 (31 eight-byte values)
 *   0x0f8         NZCV
 *   0x100..0x2f0  q0..q31 (32 sixteen-byte values)
 *   0x300         FPCR
 *   0x308         FPSR
 */

#if !defined(__APPLE__) || !defined(__aarch64__) || defined(__arm64e__)
#error "gateway.S requires macOS ARM64, compiled with -arch arm64"
#endif

.text
.p2align 2

.macro capture_gateway name, original, direction
.globl \name
\name:
    sub sp, sp, #0x310
    stp x0, x1, [sp, #0x000]
    stp x2, x3, [sp, #0x010]
    stp x4, x5, [sp, #0x020]
    stp x6, x7, [sp, #0x030]
    stp x8, x9, [sp, #0x040]
    stp x10, x11, [sp, #0x050]
    stp x12, x13, [sp, #0x060]
    stp x14, x15, [sp, #0x070]
    stp x16, x17, [sp, #0x080]
    stp x18, x19, [sp, #0x090]
    stp x20, x21, [sp, #0x0a0]
    stp x22, x23, [sp, #0x0b0]
    stp x24, x25, [sp, #0x0c0]
    stp x26, x27, [sp, #0x0d0]
    stp x28, x29, [sp, #0x0e0]
    str x30, [sp, #0x0f0]
    mrs x16, nzcv
    str x16, [sp, #0x0f8]
    mrs x16, fpcr
    str x16, [sp, #0x300]
    mrs x16, fpsr
    str x16, [sp, #0x308]

    stp q0, q1, [sp, #0x100]
    stp q2, q3, [sp, #0x120]
    stp q4, q5, [sp, #0x140]
    stp q6, q7, [sp, #0x160]
    stp q8, q9, [sp, #0x180]
    stp q10, q11, [sp, #0x1a0]
    stp q12, q13, [sp, #0x1c0]
    stp q14, q15, [sp, #0x1e0]
    stp q16, q17, [sp, #0x200]
    stp q18, q19, [sp, #0x220]
    stp q20, q21, [sp, #0x240]
    stp q22, q23, [sp, #0x260]
    stp q24, q25, [sp, #0x280]
    stp q26, q27, [sp, #0x2a0]
    stp q28, q29, [sp, #0x2c0]
    stp q30, q31, [sp, #0x2e0]

    mov x0, sp
    mov w1, #\direction
    bl _capture_registers

    ldp q0, q1, [sp, #0x100]
    ldp q2, q3, [sp, #0x120]
    ldp q4, q5, [sp, #0x140]
    ldp q6, q7, [sp, #0x160]
    ldp q8, q9, [sp, #0x180]
    ldp q10, q11, [sp, #0x1a0]
    ldp q12, q13, [sp, #0x1c0]
    ldp q14, q15, [sp, #0x1e0]
    ldp q16, q17, [sp, #0x200]
    ldp q18, q19, [sp, #0x220]
    ldp q20, q21, [sp, #0x240]
    ldp q22, q23, [sp, #0x260]
    ldp q24, q25, [sp, #0x280]
    ldp q26, q27, [sp, #0x2a0]
    ldp q28, q29, [sp, #0x2c0]
    ldp q30, q31, [sp, #0x2e0]

    ldr x16, [sp, #0x300]
    msr fpcr, x16
    ldr x16, [sp, #0x308]
    msr fpsr, x16
    ldr x16, [sp, #0x0f8]
    msr nzcv, x16
    ldp x0, x1, [sp, #0x000]
    ldp x2, x3, [sp, #0x010]
    ldp x4, x5, [sp, #0x020]
    ldp x6, x7, [sp, #0x030]
    ldp x8, x9, [sp, #0x040]
    ldp x10, x11, [sp, #0x050]
    ldp x12, x13, [sp, #0x060]
    ldp x14, x15, [sp, #0x070]
    ldr x17, [sp, #0x088]
    ldp x18, x19, [sp, #0x090]
    ldp x20, x21, [sp, #0x0a0]
    ldp x22, x23, [sp, #0x0b0]
    ldp x24, x25, [sp, #0x0c0]
    ldp x26, x27, [sp, #0x0d0]
    ldp x28, x29, [sp, #0x0e0]
    ldr x30, [sp, #0x0f0]
    adrp x16, \original@PAGE
    ldr x16, [x16, \original@PAGEOFF]
    add sp, sp, #0x310
    br x16
.endmacro

capture_gateway _send_gateway, _send_original, 0
capture_gateway _receive_gateway, _receive_original, 1

.subsections_via_symbols
