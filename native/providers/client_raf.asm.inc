; The upper half of the saved operation slot survives path conversion.
; Only regular read, read/write and write-through JDK modes are accepted.
CLIENT_RAF_IO EQU 1
CLIENT_RAF_VALIDATE_MODE MACRO
 mov ecx,DWORD PTR [rsi+16]
 mov DWORD PTR [rsp+260],ecx
 call boom_raf_regular_mode
 test eax,eax
 jz rfs_unsupported
ENDM
CLIENT_RAF_OPEN_HANDLE MACRO
 mov rcx,rax
 mov edx,DWORD PTR [rsp+260]
 call boom_raf_open_regular
 cmp rax,-1
 je rfs_open_failed
ENDM
