/* HOOD BIOS stage1: MBR (512 B). Laduje stage2 z LBA 1
   (32 sektory) pod 0x8000 przez INT 13h EDD i skacze tam.
   DL = dysk startowy z BIOS. Tablica partycji (offset 446)
   jest wypelniana przez tools/make_images.py. */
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

    /* COM1 115200 8N1 */
    movw $0x3f9, %dx
    xorb %al, %al
    outb %al, %dx
    movw $0x3fb, %dx
    movb $0x80, %al
    outb %al, %dx
    movw $0x3f8, %dx
    movb $0x01, %al
    outb %al, %dx
    movw $0x3f9, %dx
    xorb %al, %al
    outb %al, %dx
    movw $0x3fb, %dx
    movb $0x03, %al
    outb %al, %dx
    movw $0x3fa, %dx
    movb $0xc7, %al
    outb %al, %dx
    movw $0x3fc, %dx
    movb $0x0b, %al
    outb %al, %dx

    movw $msg, %si
    call print

    /* EDD dostepne? INT 13h AH=41h BX=55AAh */
    movb boot_drive, %dl
    movb $0x41, %ah
    movw $0x55aa, %bx
    int $0x13
    jc chs_load
    cmpw $0xaa55, %bx
    jne chs_load

    /* DAP: 32 sektory z LBA 1 pod 0000:8000 */
    movw $dap, %si
    movb boot_drive, %dl
    movb $0x42, %ah
    int $0x13
    jc fail

    movb boot_drive, %dl
    jmp 0x8000

/* Brak EDD (np. emulacja El Torito z ISO): odczyt CHS, sektor po sektorze. */
chs_load:
    movb boot_drive, %dl
    movb $0x08, %ah
    int $0x13
    jc fail
    movb %cl, %al
    andb $0x3f, %al
    movb %al, spt
    incb %dh
    movb %dh, heads
    movw $1, lba
    movw $0x8000, buf
    movw $32, count
chs_loop:
    /* LBA -> CHS: sektor = LBA%spt+1, glowica/cylinder z dzielenia */
    movw lba, %ax
    xorw %dx, %dx
    movzbw spt, %bx
    divw %bx              /* ax=LBA/spt, dx=reszta */
    incb %dl
    movb %dl, sector
    xorw %dx, %dx
    movzbw heads, %bx
    divw %bx              /* ax=cylinder, dx=glowica */
    movb %dl, %dh
    movb %al, %ch
    movb sector, %cl
    movb %ah, %al
    shlb $6, %al
    orb %al, %cl
    movb boot_drive, %dl
    movw buf, %bx
    movw $0x0201, %ax
    int $0x13
    jc fail
    incw lba
    addw $512, buf
    decw count
    jnz chs_loop
    movb boot_drive, %dl
    jmp 0x8000
fail:
    movw $msg_fail, %si
    call print
fail_halt:
1:  cli
    hlt
    jmp 1b

/* print: DS:SI, zero-terminated; serial + BIOS teletype */
print:
    lodsb
    testb %al, %al
    jz 2f
    movb %al, %bl
    movw $0x3fd, %dx
3:  inb %dx, %al
    testb $0x20, %al
    jz 3b
    movb %bl, %al
    movw $0x3f8, %dx
    outb %al, %dx
    movb %bl, %al
    cmpb $0x0a, %al
    jne 4f
    movb $0x0d, %al
    movb $0x0e, %ah
    xorw %bx, %bx
    int $0x10
    movb $0x0a, %al
4:  movb $0x0e, %ah
    xorw %bx, %bx
    int $0x10
    jmp print
2:  ret

msg:      .asciz "HOOD stage1 (BIOS MBR)\n"
msg_fail: .asciz "HOOD: blad odczytu dysku\n"
boot_drive: .byte 0
spt: .byte 63
heads: .byte 16
sector: .byte 1
.align 2
lba: .word 0
buf: .word 0
count: .word 0
.align 4
dap:
    .byte 16          /* rozmiar DAP */
    .byte 0
    .word 32          /* sektory */
    .word 0x8000      /* offset bufora */
    .word 0x0000      /* segment bufora */
    .quad 1           /* LBA */
