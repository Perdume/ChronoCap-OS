OUTPUT_ARCH(riscv)
ENTRY(_start)

SECTIONS
{
    /* User VA space begins at 4 GiB (Sv39 L2[4]), strictly separated from kernel L2[0]/L2[2] */
    . = 0x0000000100000000;

    . = ALIGN(4096);
    .text : {
        *(.text.entry)
        *(.text .text.*)
    }

    . = ALIGN(4096);
    .rodata : {
        *(.rodata .rodata.*)
        *(.srodata .srodata.*)
    }

    . = ALIGN(4096);
    .data : {
        *(.data .data.*)
        *(.sdata .sdata.*)
    }

    .bss : {
        *(.bss .bss.*)
        *(.sbss .sbss.*)
        *(COMMON)
    }

    /DISCARD/ : {
        *(.eh_frame*)
        *(.comment*)
    }
}
