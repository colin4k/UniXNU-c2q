ENTRY(_start)
SECTIONS {
    . = 0;
    .text : { KEEP(*(.text.entry)) *(.text*) }
    .rodata : { *(.rodata*) }
    .data : { *(.data*) }
    .bss (NOLOAD) : { *(.bss*) . = ALIGN(16); . += 16384; stack_top = .; }
    image_size = ALIGN(4096);
    image_end = image_size;
    /DISCARD/ : { *(.comment) *(.note*) *(.eh_frame*) }
}
