; Win64 entry for java.lang.runtime.SwitchBootstraps.typeSwitch with only
; Class constants. RCX=context, RDX=arguments [selector, restart], R8=table.
; Keep the original bootstrap initialization boundary ahead of matching.
.code
boom_client_type_switch PROC FRAME
 sub rsp,56
 .allocstack 56
 .endprolog
 mov QWORD PTR [rsp+32],rcx
 mov QWORD PTR [rsp+40],rdx
 mov QWORD PTR [rsp+48],r8
 test rcx,rcx
 jz ts_exit
 cmp DWORD PTR [rcx],0
 jne ts_exit
 cmp QWORD PTR [rcx+16],0
 jne ts_exit
 mov rdx,rcx
 lea rcx,boom_class@OWNER@
 call boom_class_ensure32
 test eax,eax
 jnz ts_exit
 mov rcx,QWORD PTR [rsp+32]
 mov rdx,QWORD PTR [rsp+40]
 mov r8,QWORD PTR [rsp+48]
 add rsp,56
 jmp boom_client_switch_match
ts_exit:
 xor eax,eax
 add rsp,56
 ret
boom_client_type_switch ENDP

; The comparison sequence preserves repeated labels and their source order.
; Resolve the selector's runtime type once, including array and interface
; ancestry. The restart index is checked before the null selector case.
boom_client_switch_match PROC FRAME
 push rbx
 .pushreg rbx
 push rsi
 .pushreg rsi
 push rdi
 .pushreg rdi
 push r12
 .pushreg r12
 push r13
 .pushreg r13
 sub rsp,48
 .allocstack 48
 .endprolog
 mov rbx,rcx
 test rcx,rcx
 jz ts_zero
 cmp DWORD PTR [rcx],0
 jne ts_zero
 cmp QWORD PTR [rcx+16],0
 jne ts_zero
 test rdx,rdx
 jz ts_bad
 test r8,r8
 jz ts_bad
 cmp DWORD PTR [r8+4],0
 jne ts_bad
 mov r13d,DWORD PTR [r8]
 cmp r13d,65535
 ja ts_bad
 lea rdi,[r8+8]
 mov esi,DWORD PTR [rdx+8]
 cmp esi,r13d
 ja ts_bounds
 mov r12,QWORD PTR [rdx]
 test r12,r12
 jz ts_null
 cmp esi,r13d
 je ts_index
 mov rcx,QWORD PTR [boom_heap_ptr]
 mov rdx,r12
 call boom_heap_contains
 test eax,eax
 jz ts_bad
 mov rcx,r12
 lea rdx,boom_runtime_type_map
 mov r8,rbx
 call boom_runtime_type
 cmp DWORD PTR [rbx],0
 jne ts_zero
 test rax,rax
 jz ts_bad
 mov r12,rax
ts_compare:
 mov rcx,r12
 mov rdx,QWORD PTR [rdi+rsi*8]
 call boom_type_assignable
 test eax,eax
 jnz ts_index
 inc esi
 cmp esi,r13d
 jb ts_compare
ts_index:
 mov eax,esi
 jmp ts_done
ts_bounds:
 ; Keep the original Objects.checkIndex exception and message.
 movsxd rax,esi
 mov QWORD PTR [rsp+32],rax
 inc r13d
 mov QWORD PTR [rsp+40],r13
 mov rcx,rbx
 lea rdx,[rsp+32]
 call boom_m@CHECK@
 cmp DWORD PTR [rbx],0
 jne ts_zero
 cmp QWORD PTR [rbx+16],0
 jne ts_zero
ts_bad:
 mov DWORD PTR [rbx],7
ts_zero:
 xor eax,eax
 jmp ts_done
ts_null:
 mov rax,-1
ts_done:
 add rsp,48
 pop r13
 pop r12
 pop rdi
 pop rsi
 pop rbx
 ret
boom_client_switch_match ENDP
