.section .rodata.winelib_guest,"a",@progbits
.balign 16
.hidden guest_begin, guest_end
.global guest_begin, guest_end
guest_begin:
.incbin "guest.exe"
guest_end:
.section .note.GNU-stack,"",@progbits
