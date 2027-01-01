.section __TEXT,__const
.balign 16
.private_extern _guest_win64_begin, _guest_win64_end
_guest_win64_begin:
.incbin "guest_win64.exe"
_guest_win64_end:
.balign 16
.private_extern _guest_wow64_begin, _guest_wow64_end
_guest_wow64_begin:
.incbin "guest_wow64.exe"
_guest_wow64_end:
