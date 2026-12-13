; Controlled replacement for the selected FieldStaticReadWrite callback.
option casemap:none
EXTERN fixture_callback_kind:DWORD
.data?
ALIGN 8
PUBLIC fixture_static_cell
fixture_static_cell QWORD ?
PUBLIC fixture_static_calls
fixture_static_calls QWORD ?
.code
PUBLIC fixture_static_cas
fixture_static_cas PROC
 lock inc QWORD PTR [fixture_static_calls]
 mov eax,DWORD PTR [fixture_callback_kind]
 test eax,eax
 jnz static_failure
 mov rax,QWORD PTR [rdx+8]
 mov r8,QWORD PTR [rdx+16]
 lock cmpxchg QWORD PTR [fixture_static_cell],r8
 sete al
 movzx eax,al
 ret
static_failure:
 mov DWORD PTR [rcx],eax
 xor eax,eax
 ret
fixture_static_cas ENDP
END
