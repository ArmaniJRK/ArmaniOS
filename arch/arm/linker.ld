ENTRY(_start)
SECTIONS {
    . = 0x40000000;
    _load_start = .;
    _text_start = .;
    .text : { *(.text*) }
    _rodata_start = .;
    .rodata : { *(.rodata*) }
    _rodata_end = .;
    .data : { *(.data*) }
    .bss : { *(.bss*) *(COMMON) }
    _bss_end = .;
}
