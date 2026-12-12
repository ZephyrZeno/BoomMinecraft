; Translate the original Java open mode to Win32 parameters.
; ECX = Java flags. EAX = disposition (0 means unsupported), EDX = access,
; R8D = attributes. Temporary/delete-on-close modes have their own lifetime
; requirements and never enter the regular open path.
.code
PUBLIC boom_raf_regular_mode
boom_raf_regular_mode PROC
 mov r8d,128
 cmp ecx,1
 je rafm_read_only
 cmp ecx,2
 je rafm_read_write
 cmp ecx,6
 je rafm_sync
 cmp ecx,10
 jne rafm_unavailable
rafm_sync:
 or r8d,080000000h
rafm_read_write:
 mov edx,0C0000000h
 mov eax,4
 ret
rafm_read_only:
 mov edx,080000000h
 mov eax,3
 ret
rafm_unavailable:
 xor eax,eax
 xor edx,edx
 xor r8d,r8d
 ret
boom_raf_regular_mode ENDP

; RCX = validated UTF-16 path from fir_path, EDX = accepted mode.
; OPEN_ALWAYS preserves any existing content and grants no sharing of deletion.
PUBLIC boom_raf_open_regular
boom_raf_open_regular PROC FRAME
 sub rsp,72
 .allocstack 72
 .endprolog
 mov QWORD PTR [rsp+56],rcx
 mov ecx,edx
 call boom_raf_regular_mode
 test eax,eax
 jz rafo_unavailable
 mov DWORD PTR [rsp+32],eax
 mov DWORD PTR [rsp+40],r8d
 mov QWORD PTR [rsp+48],0
 mov rcx,QWORD PTR [rsp+56]
 mov r8d,3
 xor r9d,r9d
 call CreateFileW
 add rsp,72
 ret
rafo_unavailable:
 mov rax,-1
 add rsp,72
 ret
boom_raf_open_regular ENDP
