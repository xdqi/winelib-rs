/* Keep the runtime SONAME off every other string table page. */
SECTIONS {
    .dynstr (READONLY) : {
        *(.dynstr)
        . = ALIGN(4096);
        HIDDEN(winelib_name_slot = .);
        KEEP(*(.winelib_name))
        HIDDEN(winelib_name_limit = .);
    }
}
INSERT AFTER .dynsym;
