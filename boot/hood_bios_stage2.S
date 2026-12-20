/* HOOD BIOS stage2: menu startowe w stylu GRUB (serial + ekran BIOS),
   lista dyskow z INT 13h, ladowanie kernela z dysku (LBA 33)
   pod 0x100000 i skok do wejscia 32-bit kernela.
   Uklad dysku live: LBA0 MBR/stage1, LBA1..32 stage2,
   LBA33.. kernel, LBA8192 partycja ESP (UEFI). */
.code16
.section .text
.global _start
_start:
    cli
    xorw %ax, %ax
    movw %ax, %ds
    movw %ax, %es
    movw %ax, %ss
    movw $0x7c00, %sp
    sti
    movb %dl, boot_drive
    movb $0x41, %ah
    movw $0x55aa, %bx
    int $0x13
    jc 1f
    cmpw $0xaa55, %bx
    jne 1f
    movb $1, edd_ok
1:
    call query_disks
    call query_memory
    call fill_bootinfo

menu:
    movw $msg_banner, %si
    call print
    movw $msg_entry1, %si
    call print_sel1
    movw $msg_entry2, %si
    call print_sel2
    movw $msg_entry3, %si
    call print_sel3
    movw $msg_keys, %si
    call print
    movw $msg_cmdline, %si
    call print
    movw $cmdline, %si
    call print
    movw $msg_nl, %si
    call print

    /* timeout 5 s = 91 tickow BIOS (18.2 Hz), tylko gdy >0 */
    cmpb $0, timeout_on
    je wait_key_forever
    call get_ticks
    movw %dx, tick_start
    movb $6, last_sec
wait_loop:
    call poll_key
    testb %al, %al
    jnz handle_key
    call get_ticks
    subw tick_start, %dx
    cmpw $91, %dx
    jae timeout_boot
    /* odliczanie co sekunde */
    movw %dx, %ax
    xorw %dx, %dx
    movw $18, %bx
    divw %bx              /* ax = uplyniete sekundy */
    movb $5, %bl
    subb %al, %bl         /* bl = zostalo */
    cmpb last_sec, %bl
    je wait_loop
    movb %bl, last_sec
    movw $msg_timeout, %si
    call print
    movb %bl, %al
    addb $0x30, %al
    call putc
    movw $msg_nl, %si
    call print
    jmp wait_loop

timeout_boot:
    movw $msg_timeout_boot, %si
    call print
    jmp boot_live

wait_key_forever:
    call poll_key
    testb %al, %al
    jz wait_key_forever
    /* fallthrough */

handle_key:
    movb $0, timeout_on
    cmpb $0x0d, %al
    je choose_sel
    cmpb $0x0a, %al
    je choose_sel
    cmpb $'1', %al
    je boot_live
    cmpb $'2', %al
    je show_info
    cmpb $'3', %al
    je do_halt
    cmpb $'e', %al
    je edit_cmdline
    cmpb $'E', %al
    je edit_cmdline
    cmpb $0x80, %al       /* strzalka w gore */
    je sel_up
    cmpb $0x81, %al       /* strzalka w dol */
    je sel_down
    jmp menu

sel_up:
    cmpb $1, selection
    jbe menu
    decb selection
    jmp menu
sel_down:
    cmpb $3, selection
    jae menu
    incb selection
    jmp menu

choose_sel:
    cmpb $1, selection
    je boot_live
    cmpb $2, selection
    je show_info
    jmp do_halt

show_info:
    movw $msg_info_head, %si
    call print
    call print_disks
    movw $msg_info_note, %si
    call print
    movw $msg_press, %si
    call print
1:  call poll_key
    testb %al, %al
    jz 1b
    jmp menu

edit_cmdline:
    movw $msg_edit, %si
    call print
    movw $cmdline, %di
    xorb %cl, %cl
1:  call poll_key
    testb %al, %al
    jz 1b
    cmpb $0x0d, %al
    je 3f
    cmpb $0x0a, %al
    je 3f
    cmpb $0x08, %al
    je 2f
    cmpb $0x7f, %al
    je 2f
    cmpb $32, %al
    jb 1b
    cmpb $63, %cl
    jae 1b
    movb %al, (%di)
    incw %di
    incb %cl
    call putc
    jmp 1b
2:  testb %cl, %cl
    jz 1b
    decw %di
    decb %cl
    movb $0x08, %al
    call putc
    movb $' ', %al
    call putc
    movb $0x08, %al
    call putc
    jmp 1b
3:  movb $0, (%di)
    movw $msg_nl, %si
    call print
    call fill_bootinfo
    jmp menu

do_halt:
    movw $msg_halt, %si
    call print
1:  cli
    hlt
    jmp 1b

/* --- ladowanie kernela i przejscie do protected mode --- */
boot_live:
    movw $msg_loading, %si
    call print
    call fill_bootinfo

    movl kernel_sectors, %eax
    movl %eax, sectors_left
    movl $33, lba_cur
    movw $0x1000, buf_seg
    movl $0x100000, dest_cur
    /* A20 wlaczony przed kopiowaniem porcji pod 0x100000 */
    inb $0x92, %al
    orb $0x02, %al
    andb $0xfe, %al
    outb %al, $0x92
    cmpb $0, edd_ok
    je chs_load_kernel
load_loop:
    cmpl $0, sectors_left
    je load_done
    movl sectors_left, %eax
    cmpl $32, %eax
    jbe 1f
    movl $32, %eax
1:  movw %ax, dap_count
    movw buf_seg, %ax
    movw %ax, dap_seg
    movl lba_cur, %eax
    movl %eax, dap_lba
    movw $dap, %si
    movb boot_drive, %dl
    movb $0x42, %ah
    int $0x13
    jc load_fail
    movzwl dap_count, %eax
    subl %eax, sectors_left
    addl %eax, lba_cur
    /* Kernel ladujemy porcjami do stagingu 0x10000 i kopiujemy
       pod 0x100000 (unreal mode). Caly kernel w stagingu
       przekraczalby 0xA0000 (pamiec VGA) i koncowka obrazu
       (.data) ginela - bug wykryty przy kernelu 3.1. */
    movzwl dap_count, %eax
    call copy_chunk
    jmp load_loop
chs_load_kernel:
    movb boot_drive, %dl
    movb $0x08, %ah
    int $0x13
    jc load_fail
    movb %cl, %al
    andb $0x3f, %al
    movb %al, spt
    incb %dh
    movb %dh, heads
chs_k_loop:
    cmpl $0, sectors_left
    je load_done
    movl lba_cur, %eax
    xorl %edx, %edx
    movzbl spt, %ebx
    divl %ebx
    incb %dl
    movb %dl, sector
    xorl %edx, %edx
    movzbl heads, %ebx
    divl %ebx             /* eax=cylinder, edx=glowica */
    movb %dl, %dh
    movb %al, %ch
    movb sector, %cl
    movb %ah, %al
    shlb $6, %al
    orb %al, %cl
    movb boot_drive, %dl
    movw buf_seg, %ax
    movw %ax, %es
    xorw %bx, %bx
    movw $0x0201, %ax
    int $0x13
    jc load_fail
    xorw %ax, %ax
    movw %ax, %es
    incl lba_cur
    decl sectors_left
    movl $1, %eax
    call copy_chunk
    jmp chs_k_loop
/* copy_chunk: EAX = liczba sektorow w stagingu 0x10000.
   Kopiuje pod dest_cur w unreal mode (limit segmentow 4 GiB),
   potem przywraca segmenty real mode dla BIOS INT 13h. */
copy_chunk:
    pushl %eax
    cli
    lgdt gdt_ptr
    movl %cr0, %eax
    orl $0x1, %eax
    movl %eax, %cr0
    movw $0x10, %ax
    movw %ax, %ds
    movw %ax, %es
    movl %cr0, %eax
    andl $~0x1, %eax
    movl %eax, %cr0
    popl %ecx
    shll $7, %ecx         /* sektory -> dwords */
    movl $0x10000, %esi
    movl dest_cur, %edi
    .byte 0x67            /* addr32: rep movsl po ESI/EDI, nie SI/DI */
    rep movsl
    movl %edi, dest_cur
    xorw %ax, %ax
    movw %ax, %ds
    movw %ax, %es
    sti
    ret
load_fail:
    movw $msg_load_fail, %si
    call print
    jmp do_halt
load_done:
    /* A20: szybka metoda port 0x92 */
    inb $0x92, %al
    orb $0x02, %al
    andb $0xfe, %al
    outb %al, $0x92

    cli
    lgdt gdt_ptr
    movl %cr0, %eax
    orl $0x1, %eax
    movl %eax, %cr0
    ljmpl $0x08, $pm32

.code32
pm32:
    movw $0x10, %ax
    movw %ax, %ds
    movw %ax, %es
    movw %ax, %ss
    movl $0x90000, %esp
    /* kernel juz skopiowany porcjami pod 0x100000 (copy_chunk).
       Zeruj .bss: od konca obrazu do calkowitego rozmiaru
       z naglowka HOOD (offset 12), nie sztywne 128 KiB. */
    movl kernel_sectors, %ecx
    shll $9, %ecx         /* bajty obrazu */
    movl $0x100000, %edi
    addl %ecx, %edi
    movl 0x10000c, %ecx   /* calkowity rozmiar w RAM z .bss */
    movl kernel_sectors, %eax
    shll $9, %eax
    subl %eax, %ecx
    jbe 1f
    shrl $2, %ecx
    xorl %eax, %eax
    rep stosl
1:
    movl $0x7000, %ebx    /* bootinfo */
    movl 0x100004, %eax   /* offset wejscia 32-bit z naglowka HOOD */
    addl $0x100000, %eax
    jmpl *%eax
.code16

/* --- dyski z BIOS INT 13h AH=48h --- */
query_disks:
    movb $0, disk_count
    cmpb $0, edd_ok
    jne 1f
    movb boot_drive, %dl
    jmp chs_query
1:  movb $0x80, %dl
1:  pushw %dx
    movw $0x6000, %si
    movw $30, (%si)
    movb $0x48, %ah
    int $0x13
    popw %dx
    jc chs_query
    /* zapisz: blocks qword @0x6010, sector size word @0x6018 */
    movzbw disk_count, %bx
    cmpw $8, %bx
    jae 2f
    shlw $4, %bx          /* *16 */
    addw $disk_table, %bx
    movl 0x6010, %eax
    movl %eax, (%bx)
    movl 0x6014, %eax
    movl %eax, 4(%bx)
    movzwl 0x6018, %eax
    testl %eax, %eax
    jnz 3f
    movl $512, %eax
3:  movl %eax, 8(%bx)
    movzbw %dl, %ax
    movl %eax, 12(%bx)
    incb disk_count
2:  incb %dl
    cmpb $0x88, %dl
    jb 1b
    ret
chs_query:
    cmpb boot_drive, %dl
    je 1f
    cmpb $0, edd_ok
    jne 2b
    ret
1:
    movb %dl, query_drive
    movb $0x08, %ah
    int $0x13
    jc 2b
    /* total = cylindry * glowice * sektory/sciezke */
    movzbw %cl, %ax
    andw $0x3f, %ax
    movw %ax, spt_w
    movzbw %dh, %ax
    incw %ax
    movw %ax, heads_w
    movzbw %cl, %ax
    andw $0xc0, %ax
    shlw $2, %ax
    movzbw %ch, %bx
    orw %bx, %ax
    incw %ax              /* cylindry */
    mulw heads_w
    mulw spt_w            /* dx:ax = sektory (obrazy live sa male) */
    movzbw disk_count, %bx
    cmpw $8, %bx
    jae 2b
    shlw $4, %bx
    addw $disk_table, %bx
    movw %ax, (%bx)
    movw %dx, 2(%bx)
    movl $0, 4(%bx)
    movl $512, 8(%bx)
    movzbw query_drive, %ax
    movl %eax, 12(%bx)
    incb disk_count
    cmpb $0, edd_ok
    jne 2b
    ret

/* --- mapa pamieci BIOS INT 15h E820 -> bootinfo v2 ---
   Regiony (24 B: base,length,type,attrs) laduje wprost pod
   0x70f8, max 64; wpisy o zerowej dlugosci pomija. */
query_memory:
    movb $0, mem_count
    xorl %ebx, %ebx
    movw $0x70f8, %di
1:  pushw %di
    movl $0x534d4150, %edx   /* 'SMAP' */
    movl $0xe820, %eax
    movl $24, %ecx
    int $0x15
    popw %di
    jc 9f
    cmpl $0x534d4150, %eax
    jne 9f
    cmpl $0, 8(%di)
    jne 2f
    cmpl $0, 12(%di)
    je 3f                    /* zerowa dlugosc: nadpisz wpis */
2:  incb mem_count
    addw $24, %di
    cmpb $64, mem_count
    jae 9f
3:  testl %ebx, %ebx
    jnz 1b
9:  ret

print_disks:
    movw $msg_disks, %si
    call print
    movzbw disk_count, %ax
    call print_u32
    movw $msg_nl, %si
    call print
    xorb %cl, %cl
1:  cmpb disk_count, %cl
    jae 9f
    pushw %cx
    movw $msg_disk, %si
    call print
    popw %cx
    pushw %cx
    movzbw %cl, %ax
    call print_u32
    movw $msg_bios_drive, %si
    call print
    popw %cx
    movzbw %cl, %bx
    shlw $4, %bx
    addw $disk_table, %bx
    pushw %bx
    pushw %cx
    movl 12(%bx), %eax
    call print_hex8
    movw $msg_colon, %si
    call print
    popw %cx
    popw %bx
    pushw %cx
    movl (%bx), %eax      /* bloki (32-bit wystarcza dla obrazow live) */
    call print_u32
    movw $msg_blocks, %si
    call print
    popw %cx
    incb %cl
    jmp 1b
9:  ret

/* bootinfo pod 0x7000, uklad jak kernel/bootinfo.h */
fill_bootinfo:
    pushw %di
    pushw %si
    pushw %cx
    movw $0x7000, %di
    movl $0x484f4f44, (%di)
    movl $2, 4(%di)       /* bootinfo v2: mapa E820 */
    movl $1, 8(%di)       /* BOOT_TYPE_BIOS */
    movzbw boot_drive, %ax
    movl %eax, 12(%di)
    movzbw disk_count, %ax
    movl %eax, 16(%di)
    movl $0, 20(%di)
    /* dyski: 8*16 B z disk_table */
    movw $disk_table, %si
    movw $0x7018, %di
    movw $64, %cx         /* 128 B / 2 */
    rep movsw
    /* loader */
    movw $loader_name, %si
    movw $0x7098, %di
    movw $24, %cx
    rep movsb
    /* cmdline */
    movw $cmdline, %si
    movw $0x70b0, %di
    movw $64, %cx
    rep movsb
    /* v2: liczba regionow E820 pod 0x70f0, regiony od 0x70f8
       (wypelnia query_memory, tu tylko licznik) */
    movzbw mem_count, %ax
    movl %eax, 0x70f0
    movl $0, 0x70f4
    popw %cx
    popw %si
    popw %di
    ret

/* --- wejscie: serial COM1 + klawiatura BIOS --- */
/* poll_key: AL=znak albo 0; 0x80=up, 0x81=down */
poll_key:
    movw $0x3fd, %dx
    inb %dx, %al
    testb $0x01, %al
    jz 1f
    movw $0x3f8, %dx
    inb %dx, %al
    cmpb $0x1b, %al
    je esc_seq
    ret
1:  movb $0x01, %ah
    int $0x16
    jz 2f
    movb $0x00, %ah
    int $0x16             /* AH=scancode, AL=ascii */
    testb %al, %al
    jnz 3f
    cmpb $0x48, %ah
    je 4f
    cmpb $0x50, %ah
    je 5f
    xorb %al, %al
    ret
4:  movb $0x80, %al
    ret
5:  movb $0x81, %al
    ret
3:  ret
2:  xorb %al, %al
    ret
esc_seq:
    /* ESC [ A/B ze strzalek w terminalu szeregowym */
    movw $0xffff, %cx
1:  movw $0x3fd, %dx
    inb %dx, %al
    testb $0x01, %al
    jnz 2f
    loop 1b
    xorb %al, %al
    ret
2:  movw $0x3f8, %dx
    inb %dx, %al
    cmpb $'[', %al
    jne 3f
    movw $0xffff, %cx
1:  movw $0x3fd, %dx
    inb %dx, %al
    testb $0x01, %al
    jnz 2f
    loop 1b
    xorb %al, %al
    ret
2:  movw $0x3f8, %dx
    inb %dx, %al
    cmpb $'A', %al
    je 4f
    cmpb $'B', %al
    je 5f
3:  xorb %al, %al
    ret
4:  movb $0x80, %al
    ret
5:  movb $0x81, %al
    ret

get_ticks:
    xorb %ah, %ah
    int $0x1a             /* CX:DX ticki od polnocy */
    ret

/* --- wyjscie: serial + BIOS teletype --- */
putc:
    pushw %bx
    pushw %dx
    movb %al, %bl
    movw $0x3fd, %dx
1:  inb %dx, %al
    testb $0x20, %al
    jz 1b
    movb %bl, %al
    movw $0x3f8, %dx
    outb %al, %dx
    movb %bl, %al
    cmpb $0x0a, %al
    jne 2f
    pushw %ax
    movb $0x0d, %al
    movb $0x0e, %ah
    xorw %bx, %bx
    int $0x10
    popw %ax
2:  movb $0x0e, %ah
    xorw %bx, %bx
    int $0x10
    popw %dx
    popw %bx
    ret

print:
    pushw %ax
    pushw %si
1:  lodsb
    testb %al, %al
    jz 2f
    call putc
    jmp 1b
2:  popw %si
    popw %ax
    ret

print_sel1:
    cmpb $1, selection
    jne print
    pushw %si
    movw $msg_sel, %si
    call print
    popw %si
    jmp print
print_sel2:
    cmpb $2, selection
    jne print
    pushw %si
    movw $msg_sel, %si
    call print
    popw %si
    jmp print
print_sel3:
    cmpb $3, selection
    jne print
    pushw %si
    movw $msg_sel, %si
    call print
    popw %si
    jmp print

/* print_u32: EAX dziesietnie */
print_u32:
    pushl %ebx
    pushl %ecx
    pushl %edx
    movl $10, %ebx
    xorl %ecx, %ecx
1:  xorl %edx, %edx
    divl %ebx
    pushw %dx
    incl %ecx
    testl %eax, %eax
    jnz 1b
2:  popw %ax
    addb $0x30, %al
    pushl %ecx
    call putc
    popl %ecx
    decl %ecx
    jnz 2b
    popl %edx
    popl %ecx
    popl %ebx
    ret

/* print_hex8: AL jako 0xNN */
print_hex8:
    pushw %bx
    movb %al, %bl
    movb $'0', %al
    call putc
    movb $'x', %al
    call putc
    movb %bl, %al
    shrb $4, %al
    call hex_digit
    movb %bl, %al
    andb $0x0f, %al
    call hex_digit
    popw %bx
    ret
hex_digit:
    cmpb $10, %al
    jb 1f
    addb $0x57, %al
    jmp putc
1:  addb $0x30, %al
    jmp putc

/* --- dane --- */
msg_banner: .asciz "\n====================================\n  HOOD - program startowy ArmaniOS\n====================================\n"
msg_entry1: .asciz "  1. ArmaniOS Live (w live: ikona Zainstaluj ArmaniOS)\n"
msg_entry2: .asciz "  2. Informacje HOOD (dyski)\n"
msg_entry3: .asciz "  3. Wylacz (halt)\n"
msg_sel:    .asciz " >"
msg_keys:   .asciz "Strzalki/cyfry + Enter, 'e' = edycja argumentow wpisu\n"
msg_cmdline:.asciz "argumenty: "
msg_nl:     .asciz "\n"
msg_timeout:.asciz "HOOD: start domyslny za "
msg_timeout_boot: .asciz "HOOD: timeout, startuje ArmaniOS Live\n"
msg_info_head: .asciz "\nHOOD informacje (BIOS):\n"
msg_disks:  .asciz "dyski widziane przez BIOS: "
msg_disk:   .asciz "  dysk "
msg_bios_drive: .asciz " (BIOS "
msg_colon:  .asciz "): "
msg_blocks: .asciz " blokow\n"
msg_info_note: .asciz "Kernel nie ma sterownika dysku; to dane z firmware.\n"
msg_press:  .asciz "Nacisnij klawisz, aby wrocic do menu...\n"
msg_edit:   .asciz "argumenty wpisu (Enter zatwierdza): "
msg_halt:   .asciz "HOOD: zatrzymuje CPU. Czesc!\n"
msg_loading:.asciz "HOOD: laduje ArmaniOS Live z dysku...\n"
msg_load_fail: .asciz "HOOD: blad odczytu kernela z dysku\n"
loader_name: .asciz "HOOD BIOS"
    .skip 24 - (. - loader_name)

boot_drive: .byte 0
selection:  .byte 1
timeout_on: .byte 1
disk_count: .byte 0
mem_count:  .byte 0
edd_ok: .byte 0
spt: .byte 63
heads: .byte 16
sector: .byte 1
query_drive: .byte 0
last_sec:   .byte 0
.align 2
tick_start: .word 0
spt_w: .word 63
heads_w: .word 16
buf_seg:    .word 0
.align 4
sectors_left: .long 0
lba_cur:      .long 0
dest_cur:     .long 0x100000
/* unikalny znacznik 8 B + liczba sektorow kernela, patchowane
   przez make_images.py (sam 'HOOD' wystepuje tez jako immediate
   w fill_bootinfo i przy innym ukladzie linkera rfind mogl
   trafic w kod zamiast w dane) */
.ascii "HOODKSEC"
kernel_sectors: .long 64
.align 4
dap:
    .byte 16
    .byte 0
dap_count: .word 0
    .word 0x0000          /* offset bufora */
dap_seg:   .word 0x1000
dap_lba:   .quad 0
.align 4
disk_table: .skip 128
cmdline:    .asciz "live"
    .skip 64 - (. - cmdline)

.align 8
gdt:
    .quad 0
    .quad 0x00CF9A000000FFFF   /* kod 32-bit */
    .quad 0x00CF92000000FFFF   /* dane 32-bit */
gdt_ptr:
    .word gdt_ptr - gdt - 1
    .long gdt
