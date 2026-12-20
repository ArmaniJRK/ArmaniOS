/* x86_64 userspace (ROBIN 6.6): stuby wyjatkow IDT 0-31,
   bramka syscall int 0x80 oraz wejscie/powrot ring 3.
   Ramka pulapki (struct trap_frame w kernel/usermode.c):
   rejestry ogolne, potem vector, error, rip, cs, rflags
   oraz (tylko z ring 3) user rsp/ss. Handler C decyduje:
   usermode_trap_action=0 -> iretq do procesu (syscall write),
   =1 -> powrot do kernela (exit albo wyjatek procesu). */
.code64
.section .text

.macro ISR_NOERR n
.global usermode_isr_\n
usermode_isr_\n:
    pushq $0
    pushq $\n
    jmp usermode_trap_common
.endm

.macro ISR_ERR n
.global usermode_isr_\n
usermode_isr_\n:
    pushq $\n
    jmp usermode_trap_common
.endm

ISR_NOERR 0
ISR_NOERR 1
ISR_NOERR 2
ISR_NOERR 3
ISR_NOERR 4
ISR_NOERR 5
ISR_NOERR 6
ISR_NOERR 7
ISR_ERR   8
ISR_NOERR 9
ISR_ERR   10
ISR_ERR   11
ISR_ERR   12
ISR_ERR   13
ISR_ERR   14
ISR_NOERR 15
ISR_NOERR 16
ISR_ERR   17
ISR_NOERR 18
ISR_NOERR 19
ISR_NOERR 20
ISR_ERR   21
ISR_NOERR 22
ISR_NOERR 23
ISR_NOERR 24
ISR_NOERR 25
ISR_NOERR 26
ISR_NOERR 27
ISR_NOERR 28
ISR_ERR   29
ISR_ERR   30
ISR_NOERR 31

.macro IRQ_STUB n
.global usermode_irq_\n
usermode_irq_\n:
    pushq $0
    pushq $\n
    jmp usermode_trap_common
.endm
IRQ_STUB 32
IRQ_STUB 33
IRQ_STUB 34
IRQ_STUB 35
IRQ_STUB 36
IRQ_STUB 37
IRQ_STUB 38
IRQ_STUB 39
IRQ_STUB 40
IRQ_STUB 41
IRQ_STUB 42
IRQ_STUB 43
IRQ_STUB 44
IRQ_STUB 45
IRQ_STUB 46
IRQ_STUB 47

.global usermode_syscall_stub
usermode_syscall_stub:
    pushq $0
    pushq $0x80
    jmp usermode_trap_common

usermode_trap_common:
    pushq %rax
    pushq %rbx
    pushq %rcx
    pushq %rdx
    pushq %rsi
    pushq %rdi
    pushq %rbp
    pushq %r8
    pushq %r9
    pushq %r10
    pushq %r11
    pushq %r12
    pushq %r13
    pushq %r14
    pushq %r15
    movq %rsp, %rdi
    call usermode_trap_handler
    cmpl $0, usermode_trap_action(%rip)
    jne usermode_return_to_kernel
    popq %r15
    popq %r14
    popq %r13
    popq %r12
    popq %r11
    popq %r10
    popq %r9
    popq %r8
    popq %rbp
    popq %rdi
    popq %rsi
    popq %rdx
    popq %rcx
    popq %rbx
    popq %rax
    addq $16, %rsp
    iretq

/* int usermode_enter(u64 entry, u64 user_rsp)
   Zapisuje kontekst kernela (callee-saved + rsp), buduje ramke
   iretq do ring 3 (CS=0x1b user code, SS=0x23 user data,
   RFLAGS=IF|bit1) i zeruje rejestry procesu. Powrot tylko
   przez pulapke exit/wyjatek -> usermode_return_to_kernel. */
.global usermode_enter
usermode_enter:
    pushq %rbx
    pushq %rbp
    pushq %r12
    pushq %r13
    pushq %r14
    pushq %r15
    movq %rsp, usermode_saved_rsp(%rip)
    pushq $0x23
    pushq %rsi
    pushq $0x202
    pushq $0x1b
    pushq %rdi
    xorl %eax, %eax
    xorl %ebx, %ebx
    xorl %ecx, %ecx
    xorl %edx, %edx
    xorl %esi, %esi
    xorl %edi, %edi
    xorl %ebp, %ebp
    xorl %r8d, %r8d
    xorl %r9d, %r9d
    xorl %r10d, %r10d
    xorl %r11d, %r11d
    xorl %r12d, %r12d
    xorl %r13d, %r13d
    xorl %r14d, %r14d
    xorl %r15d, %r15d
    iretq

usermode_return_to_kernel:
    movq usermode_saved_rsp(%rip), %rsp
    popq %r15
    popq %r14
    popq %r13
    popq %r12
    popq %rbp
    popq %rbx
    movl usermode_result(%rip), %eax
    ret

.section .rodata
.align 8
.global usermode_isr_table
usermode_isr_table:
    .quad usermode_isr_0, usermode_isr_1, usermode_isr_2, usermode_isr_3
    .quad usermode_isr_4, usermode_isr_5, usermode_isr_6, usermode_isr_7
    .quad usermode_isr_8, usermode_isr_9, usermode_isr_10, usermode_isr_11
    .quad usermode_isr_12, usermode_isr_13, usermode_isr_14, usermode_isr_15
    .quad usermode_isr_16, usermode_isr_17, usermode_isr_18, usermode_isr_19
    .quad usermode_isr_20, usermode_isr_21, usermode_isr_22, usermode_isr_23
    .quad usermode_isr_24, usermode_isr_25, usermode_isr_26, usermode_isr_27
    .quad usermode_isr_28, usermode_isr_29, usermode_isr_30, usermode_isr_31
.global usermode_irq_table
usermode_irq_table:
    .quad usermode_irq_32, usermode_irq_33, usermode_irq_34, usermode_irq_35
    .quad usermode_irq_36, usermode_irq_37, usermode_irq_38, usermode_irq_39
    .quad usermode_irq_40, usermode_irq_41, usermode_irq_42, usermode_irq_43
    .quad usermode_irq_44, usermode_irq_45, usermode_irq_46, usermode_irq_47
