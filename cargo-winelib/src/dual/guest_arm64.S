.section .rodata.winelib_guest,"a",@progbits
.balign 16
.hidden guest_win64_begin, guest_win64_end
.global guest_win64_begin, guest_win64_end
guest_win64_begin:
.incbin "guest_win64.exe"
guest_win64_end:
.balign 16
.hidden guest_wow64_begin, guest_wow64_end
.global guest_wow64_begin, guest_wow64_end
guest_wow64_begin:
.incbin "guest_wow64.exe"
guest_wow64_end:
.balign 16
.hidden guest_aarch64_begin, guest_aarch64_end
.global guest_aarch64_begin, guest_aarch64_end
guest_aarch64_begin:
.incbin "guest_aarch64.exe"
guest_aarch64_end:
.section .note.GNU-stack,"",@progbits
