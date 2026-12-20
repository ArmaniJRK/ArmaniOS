/* Linker script runtime przegladarki: statyczny ELF64 ET_EXEC
   w przestrzeni procesu ring 3 (USER_BASE 0x40000000, W^X:
   text R+X, data/bss RW+NX). */
ENTRY(_start)
PHDRS {
    text PT_LOAD FLAGS(5);
    data PT_LOAD FLAGS(6);
}
SECTIONS {
    . = 0x40000000;
    .text : {
        *(.text.start)
        *(.text*)
    } :text
    .rodata : {
        *(.rodata*)
    } :text
    . = ALIGN(0x1000);
    .data : {
        *(.data*)
    } :data
    .bss : {
        *(.bss*)
        *(COMMON)
    } :data
    /DISCARD/ : {
        *(.eh_frame*)
        *(.note*)
        *(.comment)
    }
}
