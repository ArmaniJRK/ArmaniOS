/* ARM 32-bit (QEMU virt, Cortex-A15): stos i skok do C. */
.section .text
.global _start
_start:
    ldr sp, =stack_top
    /* Stack canary: guard z licznika timera CNTPCT (ROBIN 7.1). */
    mrrc p15, 0, r0, r1, c14
    ldr r2, =0xA5C3F00D
    eor r0, r0, r2
    ldr r2, =0x12345678
    eor r1, r1, r2
    ldr r2, =__stack_chk_guard
    str r0, [r2]
    str r1, [r2, #4]
    bl kernel_main
1:  wfi
    b 1b

.section .bss
.align 4
stack_bottom: .skip 16384
stack_top:
