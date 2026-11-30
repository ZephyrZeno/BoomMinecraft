option casemap:none
EXTERN boom_class_ensure32:PROC
EXTERN boom_heap_collect:PROC
EXTERN boom_heap_contains:PROC
EXTERN boom_mhn_resolved_method_roots:BYTE
EXTERN fixture_holder_descriptor:BYTE
EXTERN fixture_link_static_state:BYTE
EXTERN fixture_link_static_initialize:PROC
.code
; Controlled raw Java entry, not an original Java implementation.
PUBLIC fixture_link_void_entry
fixture_link_void_entry PROC FRAME
 push rbx
 .pushreg rbx
 push rsi
 .pushreg rsi
 sub rsp,40
 .allocstack 40
 .endprolog
 mov rbx,rcx
 mov rsi,rdx
 lea rcx,fixture_holder_descriptor
 mov rdx,rbx
 call boom_class_ensure32
 test eax,eax
 jnz fixture_link_void_fail
 inc DWORD PTR [fixture_link_static_state+8]
 mov rax,QWORD PTR [rsi]
 mov QWORD PTR [fixture_link_static_state+104],rax
 mov rax,QWORD PTR [rsi+8]
 mov QWORD PTR [fixture_link_static_state+112],rax
 mov rax,QWORD PTR [rsi+16]
 mov QWORD PTR [fixture_link_static_state+120],rax
 test DWORD PTR [fixture_link_static_state],2
 jz fixture_link_void_pending
 mov rcx,QWORD PTR [fixture_link_static_state+16]
 lea rdx,boom_mhn_resolved_method_roots
 mov r8d,8192
 call boom_heap_collect
 mov QWORD PTR [fixture_link_static_state+48],rax
 mov rcx,QWORD PTR [fixture_link_static_state+16]
 mov rdx,QWORD PTR [fixture_link_static_state+168]
 call boom_heap_contains
 mov DWORD PTR [fixture_link_static_state+164],eax
 mov rcx,QWORD PTR [fixture_link_static_state+16]
 mov rdx,QWORD PTR [fixture_link_static_state+24]
 call boom_heap_contains
 mov DWORD PTR [fixture_link_static_state+64],eax
 mov rcx,QWORD PTR [fixture_link_static_state+16]
 mov rdx,QWORD PTR [fixture_link_static_state+32]
 call boom_heap_contains
 mov DWORD PTR [fixture_link_static_state+68],eax
fixture_link_void_pending:
 test DWORD PTR [fixture_link_static_state],8
 jz fixture_link_void_effect
 mov rax,QWORD PTR [fixture_link_static_state+128]
 mov QWORD PTR [rbx],rax
 mov rax,QWORD PTR [fixture_link_static_state+136]
 mov QWORD PTR [rbx+8],rax
 mov rax,QWORD PTR [fixture_link_static_state+144]
 mov QWORD PTR [rbx+16],rax
 mov rax,QWORD PTR [fixture_link_static_state+152]
 mov QWORD PTR [rbx+24],rax
fixture_link_void_effect:
 mov rax,QWORD PTR [rsi+16]
 mov edx,DWORD PTR [rsi+8]
 mov DWORD PTR [rax],edx
 ; An unusable reference sentinel proves that V is not checked/rooted as oop.
 mov rax,0BAD0BAD0BAD0BAD0h
 jmp fixture_link_void_done
fixture_link_void_fail:
 xor eax,eax
fixture_link_void_done:
 add rsp,40
 pop rsi
 pop rbx
 ret
fixture_link_void_entry ENDP

PUBLIC fixture_link_void_initialize
fixture_link_void_initialize PROC FRAME
 sub rsp,40
 .allocstack 40
 .endprolog
 call fixture_link_static_initialize
 test DWORD PTR [fixture_link_static_state],1
 jz fixture_link_void_initialize_done
 mov rcx,QWORD PTR [fixture_link_static_state+16]
 mov rdx,QWORD PTR [fixture_link_static_state+168]
 call boom_heap_contains
 mov DWORD PTR [fixture_link_static_state+160],eax
fixture_link_void_initialize_done:
 xor eax,eax
 add rsp,40
 ret
fixture_link_void_initialize ENDP
END
