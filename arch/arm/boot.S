/* ARM 32-bit (QEMU virt, Cortex-A15): stos i skok do C. */
.section .text
.global _start
_start:
    ldr sp, =stack_top
    bl kernel_main
1:  wfi
    b 1b

.section .bss
.align 4
stack_bottom: .skip 16384
stack_top:
