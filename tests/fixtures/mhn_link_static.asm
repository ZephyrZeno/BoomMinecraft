option casemap:none
EXTERN boom_class_ensure32:PROC
EXTERN boom_heap_collect:PROC
EXTERN boom_heap_contains:PROC
EXTERN boom_mhn_method_owner:BYTE
EXTERN boom_mhn_intrinsic_owner:BYTE
EXTERN boom_mhn_resolved_method_roots:BYTE
EXTERN fixture_holder_descriptor:BYTE
.data
ALIGN 8
PUBLIC fixture_link_static_state
fixture_link_static_state BYTE 192 DUP(0)
.code
; Controlled ordinary Java entry ABI. Original Java code is not claimed.
PUBLIC fixture_link_static_entry
fixture_link_static_entry PROC FRAME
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
 jnz fixture_link_static_entry_fail
 inc DWORD PTR [fixture_link_static_state+8]
 mov rax,QWORD PTR [rsi]
 mov QWORD PTR [fixture_link_static_state+72],rax
 mov rax,QWORD PTR [rsi+8]
 mov QWORD PTR [fixture_link_static_state+80],rax
 mov eax,DWORD PTR [boom_mhn_method_owner+72]
 mov QWORD PTR [fixture_link_static_state+88],rax
 mov eax,DWORD PTR [boom_mhn_intrinsic_owner+64]
 mov QWORD PTR [fixture_link_static_state+96],rax
 test DWORD PTR [fixture_link_static_state],2
 jz fixture_link_static_target_pending
 mov rcx,rbx
 mov edx,1
 call fixture_link_static_gc
fixture_link_static_target_pending:
 test DWORD PTR [fixture_link_static_state],8
 jz fixture_link_static_target_result
 mov rax,QWORD PTR [fixture_link_static_state+128]
 mov QWORD PTR [rbx],rax
 mov rax,QWORD PTR [fixture_link_static_state+136]
 mov QWORD PTR [rbx+8],rax
 mov rax,QWORD PTR [fixture_link_static_state+144]
 mov QWORD PTR [rbx+16],rax
 mov rax,QWORD PTR [fixture_link_static_state+152]
 mov QWORD PTR [rbx+24],rax
fixture_link_static_target_result:
 mov rax,QWORD PTR [rsi]
 jmp fixture_link_static_entry_done
fixture_link_static_entry_fail:
 xor eax,eax
fixture_link_static_entry_done:
 add rsp,40
 pop rsi
 pop rbx
 ret
fixture_link_static_entry ENDP

PUBLIC fixture_link_static_initialize
fixture_link_static_initialize PROC FRAME
 push rbx
 .pushreg rbx
 sub rsp,32
 .allocstack 32
 .endprolog
 mov rbx,rcx
 inc DWORD PTR [fixture_link_static_state+4]
 test DWORD PTR [fixture_link_static_state],1
 jz fixture_link_static_init_pending
 xor edx,edx
 call fixture_link_static_gc
fixture_link_static_init_pending:
 test DWORD PTR [fixture_link_static_state],4
 jz fixture_link_static_init_done
 mov rax,QWORD PTR [fixture_link_static_state+128]
 mov QWORD PTR [rbx],rax
 mov rax,QWORD PTR [fixture_link_static_state+136]
 mov QWORD PTR [rbx+8],rax
 mov rax,QWORD PTR [fixture_link_static_state+144]
 mov QWORD PTR [rbx+16],rax
 mov rax,QWORD PTR [fixture_link_static_state+152]
 mov QWORD PTR [rbx+24],rax
fixture_link_static_init_done:
 xor eax,eax
 add rsp,32
 pop rbx
 ret
fixture_link_static_initialize ENDP

fixture_link_static_gc PROC PRIVATE FRAME
 push rbx
 .pushreg rbx
 push rsi
 .pushreg rsi
 sub rsp,40
 .allocstack 40
 .endprolog
 mov ebx,edx
 mov rcx,QWORD PTR [fixture_link_static_state+16]
 lea rdx,boom_mhn_resolved_method_roots
 mov r8d,8192
 call boom_heap_collect
 lea rsi,fixture_link_static_state
 mov QWORD PTR [rsi+rbx*8+40],rax
 mov rcx,QWORD PTR [rsi+16]
 mov rdx,QWORD PTR [rsi+24]
 call boom_heap_contains
 mov DWORD PTR [rsi+rbx*8+56],eax
 mov rcx,QWORD PTR [rsi+16]
 mov rdx,QWORD PTR [rsi+32]
 call boom_heap_contains
 mov DWORD PTR [rsi+rbx*8+60],eax
 add rsp,40
 pop rsi
 pop rbx
 ret
fixture_link_static_gc ENDP
END
