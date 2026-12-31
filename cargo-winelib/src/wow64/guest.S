#ifdef __APPLE__
.section __TEXT,__const
.balign 16
.private_extern _guest_begin, _guest_end
_guest_begin:
.incbin "guest.exe"
_guest_end:
#else
.section .rodata.winelib_guest,"a",@progbits
.balign 16
.hidden guest_begin, guest_end
.global guest_begin, guest_end
guest_begin:
.incbin "guest.exe"
guest_end:
.section .note.GNU-stack,"",@progbits
#endif
