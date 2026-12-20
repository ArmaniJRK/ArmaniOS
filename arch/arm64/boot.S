/* ARM64 / AArch64 (QEMU virt, Cortex-A57): stos i skok do C. */
.section .text
.global _start
_start:
    ldr x0, =stack_top
    mov sp, x0
    /* Stack canary: guard z licznika timera (ROBIN 7.1). */
    mrs x0, cntvct_el0
    ldr x1, =0xA5C3F00D12345678
    eor x0, x0, x1
    ldr x1, =__stack_chk_guard
    str x0, [x1]
    bl kernel_main
1:  wfi
    b 1b

.section .bss
.align 4
stack_bottom: .skip 16384
stack_top:
