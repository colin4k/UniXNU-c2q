ENTRY(_start)
SECTIONS {
    . = 0;
    .text : { KEEP(*(.text.entry)) *(.text*) }
    . = ALIGN(4096); ro_start = .;
    .rodata : { *(.rodata*) }
    . = ALIGN(4096); rw_start = .;
    .got : { *(.got*) }
    ASSERT(SIZEOF(.got) == 0, "raw Image cannot relocate GOT addresses")
    .data : { *(.data*) }
    .bss (NOLOAD) : { *(.bss*) . = ALIGN(16); . += 16384; stack_top = .; }
    image_size = ALIGN(4096);
    image_end = image_size;
    /DISCARD/ : { *(.comment) *(.note*) *(.eh_frame*) }
}
