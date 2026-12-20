ENTRY(_start)
SECTIONS {
    . = 0x100000;
    _load_start = .;
    .entry : { *(.entry) }
    .multiboot : { *(.multiboot) }
    . = ALIGN(4096);
    _text_start = .;
    .text : { *(.text*) }
    . = ALIGN(4096);
    _rodata_start = .;
    .rodata : { *(.rodata*) }
    . = ALIGN(4096);
    _rodata_end = .;
    .data : { *(.data*) }
    _load_end = .;
    . = ALIGN(4096);
    .bss : { *(.bss*) *(COMMON) }
    _bss_end = .;
}
