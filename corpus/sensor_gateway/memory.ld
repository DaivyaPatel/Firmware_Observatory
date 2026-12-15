/* STM32F407VG. Startup copies [_sdata, _edata) from _sidata and
 * clears [_sbss, _ebss). The initial MSP is _estack.
 */
ENTRY(Reset_Handler)

MEMORY
{
    FLASH (rx)  : ORIGIN = 0x08000000, LENGTH = 1M
    RAM   (rwx) : ORIGIN = 0x20000000, LENGTH = 128K
}

/* Place --defsym=_stack_size=<bytes> before -T to override the default. */
PROVIDE(_stack_size = 4K);
_estack = ORIGIN(RAM) + LENGTH(RAM);
_stack_limit = _estack - _stack_size;

SECTIONS
{
    .isr_vector ORIGIN(FLASH) :
    {
        . = ALIGN(512);
        KEEP(*(.isr_vector))
        . = ALIGN(4);
    } > FLASH

    .text :
    {
        *(.text .text.*)
        *(.rodata .rodata.*)
        . = ALIGN(4);
    } > FLASH

    .gateway_config :
    {
        . = ALIGN(4);
        KEEP(*(.gateway_config))
    } > FLASH

    .ARM.extab :
    {
        *(.ARM.extab* .gnu.linkonce.armextab.*)
    } > FLASH

    .ARM.exidx :
    {
        __exidx_start = .;
        *(.ARM.exidx* .gnu.linkonce.armexidx.*)
        __exidx_end = .;
    } > FLASH

    .data :
    {
        . = ALIGN(4);
        _sdata = .;
        *(.data .data.*)
        . = ALIGN(4);
        _edata = .;
    } > RAM AT> FLASH
    _sidata = LOADADDR(.data);

    .bss (NOLOAD) :
    {
        . = ALIGN(4);
        _sbss = .;
        *(.bss .bss.*)
        *(COMMON)
        . = ALIGN(4);
        _ebss = .;
    } > RAM

    .stack _stack_limit (NOLOAD) :
    {
        . += _stack_size;
    } > RAM

    /DISCARD/ :
    {
        *(.comment)
        *(.note.GNU-stack)
    }
}

ASSERT(SIZEOF(.isr_vector) > 0, "vector table is required")
ASSERT(_stack_size > 0 && (_stack_size % 8) == 0, "stack size must be positive and 8-byte aligned")
ASSERT(_ebss <= _stack_limit, "static RAM overlaps the reserved stack")
