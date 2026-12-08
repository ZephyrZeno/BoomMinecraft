; Controlled atomic mode callbacks; NOT the original Java/Unsafe mode bodies.
; The companion reference-access fixture supplies the test heap layout peers.
option casemap:none
EXTERN fixture_callback_kind:DWORD
.data?
ALIGN 8
PUBLIC fixture_cas_mode_calls
fixture_cas_mode_calls QWORD 5 DUP(?)
.code
PUBLIC fixture_cas_mode1
fixture_cas_mode1 PROC
 mov r10d,1
 jmp fixture_cas_common
fixture_cas_mode1 ENDP
PUBLIC fixture_cas_mode2
fixture_cas_mode2 PROC
 mov r10d,2
 jmp fixture_cas_common
fixture_cas_mode2 ENDP
PUBLIC fixture_cas_mode3
fixture_cas_mode3 PROC
 mov r10d,3
 jmp fixture_cas_common
fixture_cas_mode3 ENDP
PUBLIC fixture_cas_mode4
fixture_cas_mode4 PROC
 mov r10d,4
 jmp fixture_cas_common
fixture_cas_mode4 ENDP
PUBLIC fixture_cas_mode5
fixture_cas_mode5 PROC
 mov r10d,5
 jmp fixture_cas_common
fixture_cas_mode5 ENDP
fixture_cas_common PROC
 lea r11,fixture_cas_mode_calls
 dec r10d
 lock inc QWORD PTR [r11+r10*8]
 mov eax,DWORD PTR [fixture_callback_kind]
 test eax,eax
 jnz fixture_cas_failed
 mov r8,QWORD PTR [rdx+8]
 mov rax,QWORD PTR [rdx+16]
 mov r9,QWORD PTR [rdx+24]
 lock cmpxchg QWORD PTR [r8],r9
 sete al
 movzx eax,al
 ret
fixture_cas_failed:
 mov DWORD PTR [rcx],eax
 xor eax,eax
 ret
fixture_cas_common ENDP
END
