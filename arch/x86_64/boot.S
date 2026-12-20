/* x86_64: wejscia kernela.
   _start   - 32-bit protected mode: Multiboot1 (QEMU -kernel)
              oraz HOOD BIOS (stage2). EBX = wskaznik bootinfo
              (przy Multiboot to struktura MB, magic sie nie zgadza).
   _start64 - 64-bit long mode: HOOD UEFI po ExitBootServices.
              RDI = wskaznik bootinfo.
   Oba buduja wlasne tablice stron (identyczne mapowanie 4 GiB,
   strony 2 MiB), GDT 64-bit, potem skok do kernel_main w C.
   Naglowek .entry na poczatku obrazu pozwala loaderom HOOD
   znalezc offsety wejsc bez zgadywania. */
.set MB_MAGIC, 0x1BADB002
.set MB_FLAGS, 0x00010000   /* a.out kludge: adresy ponizej, obraz binarny */

.section .entry, "a"
.align 4
.long 0x444f4f48           /* 'HOOD' */
.long _start - 0x100000
.long _start64 - 0x100000
.long _bss_end - 0x100000   /* calkowity rozmiar w RAM (z .bss) */

.section .multiboot, "a"
.align 4
.long MB_MAGIC
.long MB_FLAGS
.long -(MB_MAGIC + MB_FLAGS)
.long _mb_header     /* header_addr */
.long _load_start    /* load_addr */
.long _load_end      /* load_end_addr */
.long _bss_end       /* bss_end_addr */
.long _start         /* entry_addr */
_mb_header = . - 32

.section .bss
.align 4096
pml4:  .skip 4096
pdpt:  .skip 4096
pd:    .skip 16384   /* 4x PD = mapowanie 4 GiB (MMIO PCI) */
.align 16
stack_bottom: .skip 16384
stack_top:

.section .rodata
.align 8
gdt64:
    .quad 0
    .quad 0x00AF9A000000FFFF   /* kod 64-bit */
    .quad 0x00CF92000000FFFF   /* dane */
gdt64_ptr:
    .word gdt64_ptr - gdt64 - 1
    .long gdt64
gdt64_ptr64:
    .word gdt64_ptr - gdt64 - 1
    .quad gdt64

.section .text
.code32
.global _start
_start:
    mov $stack_top, %esp
    mov %ebx, g_boot_info
    /* Stack canary: guard losowany z TSC przy kazdym boocie
       (ROBIN 7.1), przed pierwszym kodem C. */
    rdtsc
    xor $0xA5C3F00D, %eax
    xor $0x12345678, %edx
    mov %eax, __stack_chk_guard
    mov %edx, __stack_chk_guard+4

    /* PML4[0] -> PDPT, PDPT[0] -> PD, PD[i] = i*2MiB | present|write|huge */
    mov $pdpt, %eax
    or $0x3, %eax
    mov %eax, pml4
    xor %ecx, %ecx
2:
    mov $pd, %eax
    mov %ecx, %edx
    shl $12, %edx
    add %edx, %eax
    or $0x3, %eax
    mov %eax, pdpt(, %ecx, 8)
    inc %ecx
    cmp $4, %ecx
    jne 2b
    xor %ecx, %ecx
1:
    mov %ecx, %eax
    shl $21, %eax
    or $0x83, %eax
    mov %eax, pd(, %ecx, 8)
    inc %ecx
    cmp $2048, %ecx
    jne 1b

    mov $pml4, %eax
    mov %eax, %cr3
    mov %cr4, %eax
    or $0x20, %eax          /* PAE */
    mov %eax, %cr4
    mov $0xC0000080, %ecx   /* EFER */
    rdmsr
    or $0x100, %eax         /* LME */
    wrmsr
    mov %cr0, %eax
    or $0x80000000, %eax    /* PG */
    mov %eax, %cr0

    lgdt gdt64_ptr
    ljmp $0x08, $long_mode

.code64
.global _start64
_start64:
    cli
    mov $stack_top, %rsp
    mov %rdi, g_boot_info(%rip)

    /* Wlasne tablice stron jak w _start (UEFI mapowanie znika
       jako zaufane po ExitBootServices). */
    lea pdpt(%rip), %rax
    or $0x3, %rax
    mov %rax, pml4(%rip)
    xor %ecx, %ecx
2:
    lea pd(%rip), %rax
    mov %ecx, %edx
    shl $12, %edx
    add %rdx, %rax
    or $0x3, %rax
    lea pdpt(%rip), %rdx
    mov %rax, (%rdx, %rcx, 8)
    inc %ecx
    cmp $4, %ecx
    jne 2b
    xor %ecx, %ecx
1:
    mov %ecx, %eax
    shl $21, %eax
    or $0x83, %eax
    lea pd(%rip), %rdx
    mov %rax, (%rdx, %rcx, 8)
    inc %ecx
    cmp $2048, %ecx
    jne 1b

    lea pml4(%rip), %rax
    mov %rax, %cr3
    lgdt gdt64_ptr64(%rip)
    /* Daleki powrot do long_mode z nowym selektorem kodu. */
    pushq $0x08
    lea long_mode(%rip), %rax
    pushq %rax
    lretq

long_mode:
    mov $0x10, %ax
    mov %ax, %ds
    mov %ax, %es
    mov %ax, %ss
    mov $stack_top, %rsp
    /* Stack canary: guard z TSC (sciezka UEFI _start64 tez tu
       trafia; sciezka BIOS nadpisuje wartosc drugi raz). */
    rdtsc
    shl $32, %rdx
    or %rdx, %rax
    movabs $0xA5C3F00D12345678, %rdx
    xor %rdx, %rax
    mov %rax, __stack_chk_guard(%rip)
    call kernel_main
2:  hlt
    jmp 2b
