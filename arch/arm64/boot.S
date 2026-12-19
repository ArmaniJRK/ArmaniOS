/* ARM64 / AArch64 (QEMU virt, Cortex-A57): stos i skok do C. */
.section .text
.global _start
_start:
    ldr x0, =stack_top
    mov sp, x0
    bl kernel_main
1:  wfi
    b 1b

.section .bss
.align 4
stack_bottom: .skip 16384
stack_top:
