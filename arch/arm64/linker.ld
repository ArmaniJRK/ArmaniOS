ENTRY(_start)
SECTIONS {
    . = 0x40000000;
    _load_start = .;
    .text : { *(.text*) }
    .rodata : { *(.rodata*) }
    .data : { *(.data*) }
    .bss : { *(.bss*) *(COMMON) }
    _bss_end = .;
}
